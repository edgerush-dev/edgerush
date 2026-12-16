use super::*;
use socket2::SockRef;
use std::net::TcpStream;

/// What a connection `listener` takes has as its receive buffer.
fn taken(listener: &std::net::TcpListener) -> usize {
    listener.set_nonblocking(false).unwrap();
    let _caller = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (taken, _) = listener.accept().unwrap();
    SockRef::from(&taken).recv_buffer_size().unwrap()
}

/// A listener asked for a receive buffer gives it to the connections it takes: the kernel
/// keeps twice what is asked for on Linux, for its own bookkeeping, and what is asked for
/// elsewhere. One not asked for any leaves them the system's own, many times that.
#[test]
fn a_listeners_receive_buffer_is_its_connections() {
    let small = listen("127.0.0.1:0".parse().unwrap(), 16, Some(4096)).unwrap();
    let held = taken(&small);
    assert!((4096..=8192).contains(&held), "{held}");
    let usual = listen("127.0.0.1:0".parse().unwrap(), 16, None).unwrap();
    let held = taken(&usual);
    assert!(held >= 32 * 1024, "{held}");
}

/// It is bound where asked, not blocking, and takes connections.
#[tokio::test]
async fn it_is_bound_as_asked_and_takes_connections() {
    let listener = listen("127.0.0.1:0".parse().unwrap(), 16, Some(4096)).unwrap();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    let address = listener.local_addr().unwrap();
    assert!(address.ip().is_loopback());
    let _caller = tokio::net::TcpStream::connect(address).await.unwrap();
    assert!(listener.accept().await.is_ok());
}
