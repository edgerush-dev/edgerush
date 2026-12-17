use super::*;
use socket2::SockRef;
use std::net::TcpStream;

/// What a connection `listener` takes has as its receive buffer and as its send buffer.
fn taken(listener: &std::net::TcpListener) -> (usize, usize) {
    listener.set_nonblocking(false).unwrap();
    let _caller = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (taken, _) = listener.accept().unwrap();
    let taken = SockRef::from(&taken);
    (
        taken.recv_buffer_size().unwrap(),
        taken.send_buffer_size().unwrap(),
    )
}

/// A listener asked for a receive buffer gives it to the connections it takes: the kernel
/// keeps twice what is asked for on Linux, for its own bookkeeping, and what is asked for
/// elsewhere. One not asked for any leaves them the system's own, many times that.
#[test]
fn a_listeners_receive_buffer_is_its_connections() {
    let small = listen("127.0.0.1:0".parse().unwrap(), 16, Some(4096), None).unwrap();
    let (held, _) = taken(&small);
    assert!((4096..=8192).contains(&held), "{held}");
    let usual = listen("127.0.0.1:0".parse().unwrap(), 16, None, None).unwrap();
    let (held, _) = taken(&usual);
    assert!(held >= 32 * 1024, "{held}");
}

/// A listener asked for a send buffer gives it to the connections it takes, as it does a
/// receive buffer; one not asked for any leaves them the system's own, larger.
#[test]
fn a_listeners_send_buffer_is_its_connections() {
    let small = listen("127.0.0.1:0".parse().unwrap(), 16, None, Some(4096)).unwrap();
    let (_, held) = taken(&small);
    assert!((4096..=8192).contains(&held), "{held}");
    let usual = listen("127.0.0.1:0".parse().unwrap(), 16, None, None).unwrap();
    let (_, held) = taken(&usual);
    assert!(held > 8192, "{held}");
}

/// It is bound where asked, not blocking, and takes connections.
#[tokio::test]
async fn it_is_bound_as_asked_and_takes_connections() {
    let listener = listen("127.0.0.1:0".parse().unwrap(), 16, Some(4096), None).unwrap();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    let address = listener.local_addr().unwrap();
    assert!(address.ip().is_loopback());
    let _caller = tokio::net::TcpStream::connect(address).await.unwrap();
    assert!(listener.accept().await.is_ok());
}
