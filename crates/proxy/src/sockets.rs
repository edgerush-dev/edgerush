//! What the data plane asks of the kernel for its TCP sockets, so that what the kernel holds
//! for them stays small and is not kept long ([03 §9](../../../docs/03-data-plane.md)).
//!
//! **The mark** (`TCP_NOTSENT_LOWAT`), on every socket the data plane serves a client on or
//! makes to an upstream, for its whole life: a socket reports itself full once this much of
//! what it was given is still unsent, so what waits for a peer waits in the proxy, where
//! storage counts it, rather than in the kernel's send queue, which nothing counts and which
//! grows by itself to `tcp_wmem`'s maximum (4 MiB by default) for a peer that has stopped
//! reading. A client's socket has it from the socket it was accepted on, which the kernel
//! copies it from; an upstream's is given it as it is made.
//!
//! **The user timeout** (`TCP_USER_TIMEOUT`), only as the proxy lets go of a socket in
//! order: the kernel aborts a connection whose sent bytes go unacknowledged for that long,
//! or whose peer keeps its window shut for that long, so that a socket closed behind a peer
//! that has gone does not keep what it holds for minutes. Never while the proxy serves or
//! carries on a socket: there it would end connections the proxy's own bounds keep, a slow
//! stream through a loss of signal among them, which TCP would carry on with.
//!
//! **The receive buffer** (`SO_RCVBUF`), on an HTTP/1 upstream's socket and a tunnel's
//! backend's, before it connects: what the upstream may send ahead of the proxy reading it,
//! which the proxy reads only as fast as its client takes it, is held to 1 MiB rather than
//! grown by the kernel to `tcp_rmem`'s maximum. Not an HTTP/2 upstream's: h2 holds what each
//! stream is sent within the stream's window, in its own buffers, and all a worker's streams
//! to an upstream share one connection, which a fixed buffer would hold to 1 MiB a round
//! trip together. The node's `net.core.rmem_max`, which the pod cannot raise, may allow less:
//! what it allows is taken, and said at the start.
//!
//! Linux only; elsewhere nothing is asked. A socket that refuses any of them goes without
//! it, as it would on a kernel that has none.

use socket2::SockRef;
#[cfg(target_os = "linux")]
use std::time::Duration;

/// How much of what a socket was given may be unsent before it reports itself full. 16 KiB,
/// as HAProxy suggests for `tune.notsent-lowat`: no slower at 0, 20 or 100 ms round trips
/// than the kernel's own unbounded queue, and a socket whose peer stops reading then holds
/// the mark and one write.
#[cfg(target_os = "linux")]
pub const MARK: u32 = 16 * 1024;

/// How long a socket the proxy has let go of may have sent bytes unacknowledged, or its
/// peer's window shut, before the kernel aborts it: the 30 s the proxy's own bounds give a
/// client that takes nothing it is sent and a connection kept alive
/// ([14 §8](../../../docs/14-downstream-server.md)).
#[cfg(target_os = "linux")]
pub(crate) const USER_TIMEOUT: Duration = Duration::from_secs(30);

/// What an upstream socket held to it may be sent ahead of the proxy reading it, which the
/// kernel doubles for its own bookkeeping: 1 MiB, 2 MiB of memory. A download is held to
/// this a round trip: no slower from an upstream in the cluster than the kernel's own
/// growing buffer, ~50 MB/s from one 20 ms away.
pub const RECEIVE_BUFFER: usize = 1024 * 1024;

/// Gives `socket` the mark: a socket made to connect to an upstream, or one listened on,
/// whose connections the kernel gives it as it accepts them.
pub fn mark(socket: SockRef<'_>) {
    #[cfg(target_os = "linux")]
    let _unmarked = socket.set_tcp_notsent_lowat(MARK);
    #[cfg(not(target_os = "linux"))]
    let _ = socket;
}

/// Gives `socket` the user timeout, as the proxy lets go of it in order: closes it, or
/// starts the lingering close that ends in its close.
pub(crate) fn let_go(socket: SockRef<'_>) {
    #[cfg(target_os = "linux")]
    let _untimed = socket.set_tcp_user_timeout(Some(USER_TIMEOUT));
    #[cfg(not(target_os = "linux"))]
    let _ = socket;
}

/// Holds `socket`'s receive buffer to [`RECEIVE_BUFFER`], or to what the node's
/// `net.core.rmem_max` allows: before it connects, so that the window it offers is scaled
/// for that buffer.
pub(crate) fn hold_receive(socket: SockRef<'_>) {
    #[cfg(target_os = "linux")]
    let _unheld = socket.set_recv_buffer_size(RECEIVE_BUFFER);
    #[cfg(not(target_os = "linux"))]
    let _ = socket;
}

/// What a socket held to [`RECEIVE_BUFFER`] may be sent ahead on this node: all of it, or
/// the node's `net.core.rmem_max` where that is less. Read back once in the process's life
/// from a socket made for it, since the pod cannot see the node's sysctl. Nothing off
/// Linux, where none is held, or where no socket could be made.
pub fn receive_buffer() -> Option<usize> {
    static GIVEN: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    *GIVEN.get_or_init(receive_buffer_read_back)
}

/// [`receive_buffer`], read back from a socket made for it.
#[cfg(target_os = "linux")]
fn receive_buffer_read_back() -> Option<usize> {
    use socket2::{Domain, Protocol, Socket, Type};
    let tcp = |domain| Socket::new(domain, Type::STREAM, Some(Protocol::TCP));
    let socket = tcp(Domain::IPV4).or_else(|_| tcp(Domain::IPV6)).ok()?;
    hold_receive(SockRef::from(&socket));
    // The kernel reports twice what it allowed.
    socket.recv_buffer_size().ok().map(|held| held / 2)
}

/// Nothing is held off Linux.
#[cfg(not(target_os = "linux"))]
const fn receive_buffer_read_back() -> Option<usize> {
    None
}

/// What the start says of upstream sockets' receive buffers, `given` being
/// [`receive_buffer`]'s: what the node allows, and where that is less than asked, the
/// sysctl and the value that would allow it all. Nothing where none is held.
pub fn described_receive_buffer(given: Option<usize>) -> Option<String> {
    const KIB: usize = 1024;
    let given = given?;
    let size = if given % (KIB * KIB) == 0 {
        format!("{} MiB", given / (KIB * KIB))
    } else {
        format!("{} KiB", given / KIB)
    };
    Some(if given >= RECEIVE_BUFFER {
        format!("upstream receive buffers: {size}, HTTP/1's and tunnels'")
    } else {
        format!(
            "upstream receive buffers: {size} of the {} MiB asked, HTTP/1's and tunnels': the node's net.core.rmem_max is {given}, and {RECEIVE_BUFFER} would allow it all",
            RECEIVE_BUFFER / (KIB * KIB)
        )
    })
}

#[cfg(test)]
mod said {
    use super::*;

    /// The start says what the node allows; where that is less than asked, it names the
    /// sysctl, what it is, and what would allow it all.
    #[test]
    fn the_start_says_what_the_node_allows_upstream_receive_buffers() {
        assert_eq!(
            described_receive_buffer(Some(RECEIVE_BUFFER)).unwrap(),
            "upstream receive buffers: 1 MiB, HTTP/1's and tunnels'"
        );
        // A kernel before 6.18 that its image leaves as it is.
        assert_eq!(
            described_receive_buffer(Some(212_992)).unwrap(),
            "upstream receive buffers: 208 KiB of the 1 MiB asked, HTTP/1's and tunnels': the node's net.core.rmem_max is 212992, and 1048576 would allow it all"
        );
        assert_eq!(described_receive_buffer(None), None);
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    /// What a socket was given: the mark, and the user timeout or none.
    fn asked(socket: SockRef<'_>) -> (u32, Option<Duration>) {
        (
            socket.tcp_notsent_lowat().unwrap(),
            socket.tcp_user_timeout().unwrap(),
        )
    }

    #[test]
    fn a_socket_marked_has_the_mark_and_no_user_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        assert_eq!(asked(SockRef::from(&stream)), (0, None), "the kernel's own");
        mark(SockRef::from(&stream));
        assert_eq!(asked(SockRef::from(&stream)), (MARK, None));
    }

    #[test]
    fn a_socket_let_go_of_has_the_user_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let_go(SockRef::from(&stream));
        assert_eq!(asked(SockRef::from(&stream)), (0, Some(USER_TIMEOUT)));
    }

    /// The kernel gives a connection the mark of the socket it was accepted on, which is
    /// why a client's socket needs no call of its own.
    #[test]
    fn a_connection_accepted_has_its_listeners_mark() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        mark(SockRef::from(&listener));
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        assert_eq!(asked(SockRef::from(&accepted)), (MARK, None));
    }

    /// What this machine's `net.core.rmem_max` allows of [`RECEIVE_BUFFER`]: the test runs
    /// where the sysctl can be read, as a pod cannot.
    fn allowed() -> usize {
        let most = std::fs::read_to_string("/proc/sys/net/core/rmem_max").unwrap();
        RECEIVE_BUFFER.min(most.trim().parse().unwrap())
    }

    #[test]
    fn a_socket_held_has_the_receive_buffer_the_node_allows() {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        hold_receive(SockRef::from(&socket));
        assert_eq!(socket.recv_buffer_size().unwrap(), 2 * allowed());
    }

    #[test]
    fn the_receive_buffer_read_back_is_what_the_node_allows() {
        assert_eq!(receive_buffer(), Some(allowed()));
    }
}
