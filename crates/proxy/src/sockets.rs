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
//! Linux only; elsewhere nothing is asked. A socket that refuses either goes without it, as
//! it would on a kernel that has neither.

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
}
