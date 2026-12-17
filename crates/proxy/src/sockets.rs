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
//! **The first receive size**, which every other TCP socket's buffer starts at, a client's
//! above all: a data plane's pod sets `net.ipv4.tcp_rmem` so that it is 32 KiB rather than the
//! kernel's 128 KiB, as nothing in the process can. A socket nobody reads holds its whole
//! buffer, and that is the first size until it is read. The start says what this network
//! namespace has, which elsewhere (host networking, a standalone run) is the node's.
//!
//! **What a socket has had acknowledged** (`TCP_INFO`), read for what storage charges each
//! socket for what it holds unacknowledged (`crate::unacked`): the bytes its peer has
//! acknowledged all told, and its smoothed round trip. No safe crate reads it (socket2,
//! nix and rustix were checked), so `acknowledged` is one of the crate's two `unsafe` calls,
//! allowed where it stands (the other offers a TLS session to resume).
//!
//! Linux only; elsewhere nothing is asked. A socket that refuses any of them goes without
//! it, as it would on a kernel that has none.

use socket2::SockRef;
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

/// What a TCP socket's receive buffer starts at in a data plane's pod, which sets
/// `net.ipv4.tcp_rmem` to have it so: 32 KiB, a quarter of the kernel's own, for 15–30 ms
/// once on an upload over 64 KiB from a client 20–100 ms away, while autotuning grows it.
pub const FIRST_RECEIVE: usize = 32 * 1024;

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
    let socket = probe()?;
    hold_receive(SockRef::from(&socket));
    // The kernel reports twice what it allowed.
    socket.recv_buffer_size().ok().map(|held| held / 2)
}

/// Nothing is held off Linux.
#[cfg(not(target_os = "linux"))]
const fn receive_buffer_read_back() -> Option<usize> {
    None
}

/// What a TCP socket's receive buffer starts at in this network namespace, which a socket
/// nobody reads holds until it is read: `net.ipv4.tcp_rmem`'s second value,
/// [`FIRST_RECEIVE`] in a data plane's pod. Read once in the process's life from a socket
/// made for it, which starts there. Nothing off Linux, or where no socket could be made.
pub fn first_receive() -> Option<usize> {
    static FIRST: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    *FIRST.get_or_init(first_receive_read_back)
}

/// [`first_receive`], read back from a socket made for it, as the kernel gave it: a size
/// it gives, not one asked, is not doubled.
#[cfg(target_os = "linux")]
fn first_receive_read_back() -> Option<usize> {
    probe()?.recv_buffer_size().ok()
}

/// Off Linux, the kernel's sizes are not the ones the proxy counts with.
#[cfg(not(target_os = "linux"))]
const fn first_receive_read_back() -> Option<usize> {
    None
}

/// A socket as the kernel numbers it.
#[cfg(unix)]
pub(crate) type Raw = std::os::fd::RawFd;
/// A socket as the kernel numbers it.
#[cfg(windows)]
pub(crate) type Raw = std::os::windows::io::RawSocket;

/// What a socket's peer has acknowledged, as `TCP_INFO` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(any(target_os = "linux", test)),
    allow(dead_code, reason = "only Linux says it")
)]
pub(crate) struct Acknowledged {
    /// The bytes acknowledged since the connection began.
    pub(crate) bytes: u64,
    /// The smoothed round trip.
    pub(crate) round_trip: Duration,
}

/// What `socket`'s peer has acknowledged, from `TCP_INFO`: about 0.5 µs a call. None where
/// the kernel does not say: a socket that is not TCP, or one already closed.
///
/// `socket` should be open for as long as this is called with it: one closed and its number
/// handed to another socket would be answered for that socket. Asking never writes past
/// what it is given, whatever the number names.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub(crate) fn acknowledged(socket: Raw) -> Option<Acknowledged> {
    use nix::libc;
    // SAFETY: `tcp_info` is plain integers, for which all zeroes is a value.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::tcp_info>();
    let mut length = libc::socklen_t::try_from(size).ok()?;
    // SAFETY: the pointer and the length describe `info`, which outlives the call; the
    // kernel writes no more than `length` bytes of it, and says how many it wrote.
    let done = unsafe {
        libc::getsockopt(
            socket,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut info).cast(),
            &raw mut length,
        )
    };
    // An older kernel writes less, and one without the count of bytes acknowledged (before
    // 4.1) is no use here.
    let reaches = std::mem::offset_of!(libc::tcp_info, tcpi_bytes_acked)
        + std::mem::size_of_val(&info.tcpi_bytes_acked);
    let written = usize::try_from(length).ok()?;
    (done == 0 && written >= reaches).then(|| Acknowledged {
        bytes: info.tcpi_bytes_acked,
        round_trip: Duration::from_micros(u64::from(info.tcpi_rtt)),
    })
}

/// Never anything: only Linux says what a socket has had acknowledged.
#[cfg(not(target_os = "linux"))]
pub(crate) const fn acknowledged(_socket: Raw) -> Option<Acknowledged> {
    None
}

/// A TCP socket made to read back what the kernel gives one: IPv4's, or IPv6's on a host
/// without IPv4.
#[cfg(target_os = "linux")]
fn probe() -> Option<socket2::Socket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let tcp = |domain| Socket::new(domain, Type::STREAM, Some(Protocol::TCP));
    tcp(Domain::IPV4).or_else(|_| tcp(Domain::IPV6)).ok()
}

/// `bytes` as the start says a buffer's size: in MiB where it is whole MiB, else in KiB.
fn size(bytes: usize) -> String {
    const KIB: usize = 1024;
    if bytes.is_multiple_of(KIB * KIB) {
        format!("{} MiB", bytes / (KIB * KIB))
    } else {
        format!("{} KiB", bytes / KIB)
    }
}

/// What the start says of upstream sockets' receive buffers, `given` being
/// [`receive_buffer`]'s: what the node allows, and where that is less than asked, the
/// sysctl and the value that would allow it all. Nothing where none is held.
pub fn described_receive_buffer(given: Option<usize>) -> Option<String> {
    let given = given?;
    let held = size(given);
    Some(if given >= RECEIVE_BUFFER {
        format!("upstream receive buffers: {held}, HTTP/1's and tunnels'")
    } else {
        format!(
            "upstream receive buffers: {held} of the {} asked, HTTP/1's and tunnels': the node's net.core.rmem_max is {given}, and {RECEIVE_BUFFER} would allow it all",
            size(RECEIVE_BUFFER)
        )
    })
}

/// What the start says of the other sockets' receive buffers, `first` being
/// [`first_receive`]'s: the size they start at, and where that is not a data plane's pod's,
/// the sysctl it comes from and what the pod sets. Nothing off Linux.
pub fn described_first_receive(first: Option<usize>) -> Option<String> {
    let first = first?;
    let said = format!(
        "client and HTTP/2 upstream receive buffers: {} at first",
        size(first)
    );
    Some(if first == FIRST_RECEIVE {
        said
    } else {
        format!(
            "{said}: net.ipv4.tcp_rmem's second value in this network namespace is {first}, and a data plane's pod sets {FIRST_RECEIVE}"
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

    /// The start says the size the other sockets' buffers start at; where it is not a data
    /// plane's pod's, it names the sysctl, what it is, and what the pod sets.
    #[test]
    fn the_start_says_what_the_other_receive_buffers_start_at() {
        assert_eq!(
            described_first_receive(Some(FIRST_RECEIVE)).unwrap(),
            "client and HTTP/2 upstream receive buffers: 32 KiB at first"
        );
        // The kernel's own, as on a standalone run or with host networking.
        assert_eq!(
            described_first_receive(Some(131_072)).unwrap(),
            "client and HTTP/2 upstream receive buffers: 128 KiB at first: net.ipv4.tcp_rmem's second value in this network namespace is 131072, and a data plane's pod sets 32768"
        );
        assert_eq!(described_first_receive(None), None);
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

    /// What a peer has read is acknowledged, and said with a round trip; a socket that is
    /// not TCP is not answered for.
    #[test]
    fn a_socket_says_what_its_peer_has_acknowledged() {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut accepted, _) = listener.accept().unwrap();
        let before = acknowledged(stream.as_raw_fd()).unwrap().bytes;
        stream.write_all(&[7; 100_000]).unwrap();
        let mut read = vec![0; 100_000];
        accepted.read_exact(&mut read).unwrap();
        let waited = std::time::Instant::now();
        let told = loop {
            let told = acknowledged(stream.as_raw_fd()).unwrap();
            if told.bytes >= before + 100_000 || waited.elapsed() > Duration::from_secs(5) {
                break told;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        assert_eq!(told.bytes - before, 100_000);
        assert!(told.round_trip > Duration::ZERO, "{told:?}");
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert_eq!(acknowledged(udp.as_raw_fd()), None);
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

    /// The first size read back is `net.ipv4.tcp_rmem`'s second value here: the test runs
    /// where the sysctl can be read.
    #[test]
    fn the_first_receive_size_read_back_is_the_namespaces() {
        let rmem = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_rmem").unwrap();
        let second = rmem.split_whitespace().nth(1).unwrap().parse().unwrap();
        assert_eq!(first_receive(), Some(second));
    }
}
