//! What is asked of the kernel for a worker's sockets (03 §9). For a client's, the user
//! timeout only once the worker lets go of it in order, never while it serves or carries on
//! it, and a reset where it gives the client up part way through an answer: read back
//! through a second handle on the worker's end of the connection, which outlives the
//! worker's. For an upstream's, the receive buffer held for HTTP/1 and tunnels and not for
//! HTTP/2: read back as each connection is made. For every socket a worker under a memory
//! limit writes to, what it is handed charged to storage until the kernel says it was
//! acknowledged; for every socket it reads, what the kernel holds unread for it charged
//! while it is not read, or reserved where that is known up front.

use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A connection from a client to `worker`'s first listener, handed to the worker as its
/// accept loop would: the client's end, and a second handle on the worker's.
async fn handed(worker: &Rc<Worker>) -> (TcpStream, std::net::TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    let accepted = accepted.into_std().unwrap();
    let kept = accepted.try_clone().unwrap();
    let accepted = TcpStream::from_std(accepted).unwrap();
    let _timing = tokio::task::spawn_local(Rc::clone(&worker.timers).run());
    let _serving = tokio::task::spawn_local(Rc::clone(worker).serve_connection(0, accepted));
    (client, kept)
}

/// The user timeout `socket` has, if any.
fn user_timeout(socket: &std::net::TcpStream) -> Option<Duration> {
    socket2::SockRef::from(socket).tcp_user_timeout().unwrap()
}

/// The linger `socket` has, if any: zero where it is reset as it closes.
fn linger(socket: &std::net::TcpStream) -> Option<Duration> {
    socket2::SockRef::from(socket).linger().unwrap()
}

/// A worker for `config`, with deadlines short enough to wait for.
fn worker_for(config: &Config) -> Rc<Worker> {
    let proxy = Proxy::new(compile(config).unwrap(), NonZeroUsize::MIN).unwrap();
    Worker::with_deadlines(Arc::new(proxy), H1Limits::default(), SHORT)
}

/// A connection served goes without the user timeout while it is, kept between requests
/// included, and is given it as it closes: its lingering close.
#[tokio::test]
async fn a_connection_served_is_given_the_user_timeout_only_as_it_closes() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            let worker = worker_for(&everything_config(upstream));
            let (mut client, kept) = handed(&worker).await;
            client.write_all(ASKED).await.unwrap();
            answered(&mut client).await;
            assert_eq!(user_timeout(&kept), None, "while it is served");
            drop(client);
            until(|| user_timeout(&kept).is_some()).await;
            assert_eq!(user_timeout(&kept), Some(crate::sockets::USER_TIMEOUT));
            assert_eq!(linger(&kept), None, "closed in order, not reset");
        })
        .await;
}

/// A connection that asks nothing before its first request's deadline is closed, and
/// given the user timeout as it is.
#[tokio::test]
async fn a_connection_cut_off_before_its_first_request_is_given_the_user_timeout() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            let worker = worker_for(&everything_config(upstream));
            // The second handle keeps the socket open past the worker's close, so the
            // client hears no end: what the worker asked of the socket is all there is.
            let (_client, kept) = handed(&worker).await;
            assert_eq!(user_timeout(&kept), None, "while it is waited for");
            until(|| user_timeout(&kept).is_some()).await;
            assert_eq!(user_timeout(&kept), Some(crate::sockets::USER_TIMEOUT));
        })
        .await;
}

/// A `tcp` listener's connection goes without the user timeout while it is carried, and
/// is given it as its tunnel ends.
#[tokio::test]
async fn a_carried_connection_is_given_the_user_timeout_as_its_tunnel_ends() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // Says `a`, then reads to the end and closes.
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend = socket.local_addr().unwrap();
            tokio::task::spawn_local(async move {
                while let Ok((mut stream, _)) = socket.accept().await {
                    tokio::task::spawn_local(async move {
                        stream.write_all(b"a").await.unwrap();
                        let mut rest = Vec::new();
                        let _ended = stream.read_to_end(&mut rest).await;
                    });
                }
            });
            let config: Config = serde_saphyr::from_str(&tcp_to(backend, "")).unwrap();
            let worker = worker_for(&config);
            let (mut client, kept) = handed(&worker).await;
            let mut said = [0; 1];
            within(client.read_exact(&mut said)).await.unwrap();
            assert_eq!(&said, b"a");
            assert_eq!(user_timeout(&kept), None, "while it is carried");
            // The client ends its side; the backend, having read to the end, its own.
            client.shutdown().await.unwrap();
            let mut rest = Vec::new();
            within(client.read_to_end(&mut rest)).await.unwrap();
            until(|| user_timeout(&kept).is_some()).await;
            assert_eq!(user_timeout(&kept), Some(crate::sockets::USER_TIMEOUT));
            assert_eq!(linger(&kept), None, "closed in order, not reset");
        })
        .await;
}

/// The receive buffer a connection held to it has, as the kernel reports it: twice what the
/// node allows.
fn held() -> usize {
    2 * crate::sockets::receive_buffer().unwrap()
}

/// An HTTP/1 upstream's connection is held to the receive buffer, set before it connected.
#[tokio::test]
async fn an_http1_upstreams_connection_is_held_to_the_receive_buffer() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            let front = serving_worker(upstream).await;
            let answer = h1_answer(front, CLOSING_GET).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            assert_eq!(crate::upstream::dial::receiving(), [held()]);
        })
        .await;
}

/// A tunnel's backend connection is held to the receive buffer, as an HTTP/1 upstream's is.
#[tokio::test]
async fn a_tunnels_backend_connection_is_held_to_the_receive_buffer() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // Says `a`, then reads to the end.
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend = socket.local_addr().unwrap();
            tokio::task::spawn_local(async move {
                while let Ok((mut stream, _)) = socket.accept().await {
                    tokio::task::spawn_local(async move {
                        stream.write_all(b"a").await.unwrap();
                        let mut rest = Vec::new();
                        let _ended = stream.read_to_end(&mut rest).await;
                    });
                }
            });
            let config: Config = serde_saphyr::from_str(&tcp_to(backend, "")).unwrap();
            let worker = worker_for(&config);
            let (mut client, _kept) = handed(&worker).await;
            let mut said = [0; 1];
            within(client.read_exact(&mut said)).await.unwrap();
            assert_eq!(&said, b"a");
            assert_eq!(crate::upstream::dial::receiving(), [held()]);
        })
        .await;
}

/// An HTTP/2 upstream's connection keeps the kernel's own receive buffer: h2 holds each
/// stream to its window, and a fixed buffer would hold all the worker's streams to it.
#[tokio::test]
async fn an_http2_upstreams_connection_keeps_the_kernels_receive_buffer() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _seen, _gate) = h2_upstream(UpstreamH2::default()).await;
            let (front, _worker) = serving_worker_to_h2(upstream, H1Limits::default()).await;
            let answer = h1_answer(front, CLOSING_GET).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            let receiving = crate::upstream::dial::receiving();
            assert_eq!(receiving.len(), 1, "{receiving:?}");
            assert_ne!(receiving[0], held());
        })
        .await;
}

/// An HTTP/1 upstream that answers each request with a body far larger than anybody takes,
/// and writes it until the proxy stops taking it. Bounded: nothing is held past ten seconds.
async fn endless_upstream() -> SocketAddr {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::task::spawn_local(async move {
        while let Ok((mut stream, _)) = socket.accept().await {
            tokio::task::spawn_local(async move {
                let mut head = [0; 4096];
                let _read = stream.read(&mut head).await;
                let answer = "HTTP/1.1 200 OK\r\ncontent-length: 1073741824\r\n\r\n";
                let _ = tokio::time::timeout(Duration::from_secs(10), async {
                    if stream.write_all(answer.as_bytes()).await.is_err() {
                        return;
                    }
                    let block = vec![b'x'; 64 * 1024];
                    while stream.write_all(&block).await.is_ok() {}
                })
                .await;
            });
        }
    });
    address
}

/// An HTTP/1 upstream that reads each request and never answers. Bounded: nothing is held
/// past ten seconds.
async fn silent_upstream() -> SocketAddr {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::task::spawn_local(async move {
        while let Ok((mut stream, _)) = socket.accept().await {
            tokio::task::spawn_local(async move {
                let mut read = [0; 4096];
                let _ = tokio::time::timeout(Duration::from_secs(10), async {
                    while matches!(stream.read(&mut read).await, Ok(n) if n > 0) {}
                })
                .await;
            });
        }
    });
    address
}

/// A client that stops taking its answer is reset at the write bound, not closed in order
/// behind what it has not taken.
#[tokio::test]
async fn a_client_that_stops_taking_its_answer_is_reset_at_the_write_bound() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let worker = worker_for(&everything_config(endless_upstream().await));
            let (mut client, kept) = handed(&worker).await;
            client.write_all(ASKED).await.unwrap();
            // Nothing read: the answer stops moving.
            until(|| linger(&kept).is_some()).await;
            assert_eq!(linger(&kept), Some(Duration::ZERO));
            drop(client);
        })
        .await;
}

/// A request still under way at the drain's bound resets its connection, over HTTP/1.
#[tokio::test]
async fn an_http1_request_under_way_at_the_drains_bound_resets_its_connection() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let worker = worker_for(&everything_config(silent_upstream().await));
            let (mut client, kept) = handed(&worker).await;
            client.write_all(ASKED).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            worker.drain();
            until(|| linger(&kept).is_some()).await;
            assert_eq!(linger(&kept), Some(Duration::ZERO));
        })
        .await;
}

/// And over HTTP/2: a connection with a stream still under way at the drain's bound is
/// reset as it closes.
#[tokio::test]
async fn an_http2_connection_under_way_at_the_drains_bound_is_reset() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let worker = worker_for(&everything_config(silent_upstream().await));
            let (client, kept) = handed(&worker).await;
            let (mut send, connection) = ::h2::client::handshake(client).await.unwrap();
            tokio::task::spawn_local(connection);
            let request = Request::get("http://example.test/").body(()).unwrap();
            let (_answer, _) = send.send_request(request, true).unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            worker.drain();
            until(|| linger(&kept).is_some()).await;
            assert_eq!(linger(&kept), Some(Duration::ZERO));
        })
        .await;
}

/// A `tcp` tunnel ended by its backend failing resets its client too.
#[tokio::test]
async fn a_tunnel_whose_backend_failed_resets_its_client() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // Says `a`, then resets its connection once told to: once the tunnel carries,
            // not while the proxy is still connecting, which would see the reset as a
            // connect that failed.
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend = socket.local_addr().unwrap();
            let failing = Rc::new(tokio::sync::Notify::new());
            let told = Rc::clone(&failing);
            tokio::task::spawn_local(async move {
                if let Ok((mut stream, _)) = socket.accept().await {
                    stream.write_all(b"a").await.unwrap();
                    told.notified().await;
                    stream.set_zero_linger().unwrap();
                    drop(stream);
                }
            });
            let config: Config = serde_saphyr::from_str(&tcp_to(backend, "")).unwrap();
            let worker = worker_for(&config);
            let (mut client, kept) = handed(&worker).await;
            let mut said = [0; 1];
            within(client.read_exact(&mut said)).await.unwrap();
            assert_eq!(linger(&kept), None, "while it is carried");
            failing.notify_one();
            until(|| linger(&kept).is_some()).await;
            assert_eq!(linger(&kept), Some(Duration::ZERO));
            // And its backend's connection, the tunnel having failed, is reset and counted
            // so.
            let reset = "edgerush_upstream_connections_reset_total{upstream=\"up\"} 1";
            until(|| worker.proxy.metrics().lines().any(|line| line == reset)).await;
        })
        .await;
}

/// A worker for `config` under a memory limit, as a pod's worker is: what its sockets are
/// handed is charged to its storage, `storage` bytes, until acknowledged (03 §9).
fn charging_for(config: &Config, storage: usize) -> Rc<Worker> {
    let proxy = Proxy::new(compile(config).unwrap(), NonZeroUsize::MIN).unwrap();
    let limits = H1Limits {
        storage,
        ..H1Limits::default()
    };
    let loads = Loads::new(1, 64, Some(1 << 30), 1);
    Worker::made(Arc::new(proxy), limits, SHORT, 0, Some(loads))
}

/// Reads from `client` until its answer's body, `ok`, has come.
async fn until_ok(client: &mut TcpStream) -> String {
    let mut seen = Vec::new();
    let mut read = [0; 4096];
    while !seen.windows(2).any(|two| two == b"ok") {
        let count = within(client.read(&mut read)).await.unwrap();
        assert_ne!(count, 0, "closed: {}", String::from_utf8_lossy(&seen));
        seen.extend_from_slice(&read[..count]);
    }
    String::from_utf8_lossy(&seen).into_owned()
}

/// Under a memory limit, what a client's connection is handed and what its HTTP/1
/// upstream's is are charged to the worker's storage until acknowledged; an answer that
/// small never asks, so both still hold theirs. With no memory limit, nothing is charged.
#[tokio::test]
async fn under_a_memory_limit_a_client_and_its_upstream_are_charged() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            let config = everything_config(upstream);
            let storage = H1Limits::default().storage;
            for (worker, sockets) in [
                (worker_for(&config), 0),
                (charging_for(&config, storage), 2),
            ] {
                let (mut client, _kept) = handed(&worker).await;
                client.write_all(ASKED).await.unwrap();
                answered(&mut client).await;
                assert_eq!(worker.unacked.sockets(), sockets);
                assert_eq!(worker.unacked.charged() > 0, sockets > 0);
            }
        })
        .await;
}

/// Under a memory limit, what an HTTP/2 upstream's connection is handed is charged too.
#[tokio::test]
async fn under_a_memory_limit_an_http2_upstreams_connection_is_charged() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _seen, _gate) = h2_upstream(UpstreamH2::default()).await;
            let mut config = everything_config(upstream);
            config.upstreams.get_mut("up").unwrap().protocol = UpstreamProtocol::Http2;
            let worker = charging_for(&config, H1Limits::default().storage);
            let (mut client, _kept) = handed(&worker).await;
            client.write_all(ASKED).await.unwrap();
            let answer = until_ok(&mut client).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            assert_eq!(
                worker.unacked.sockets(),
                2,
                "the client's and the upstream's"
            );
        })
        .await;
}

/// Under a memory limit, what a passed-through client and its backend are handed is
/// charged, each side's.
#[tokio::test]
async fn under_a_memory_limit_a_passed_through_client_and_its_backend_are_charged() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // Says `a`, then reads to the end.
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend = socket.local_addr().unwrap();
            tokio::task::spawn_local(async move {
                while let Ok((mut stream, _)) = socket.accept().await {
                    tokio::task::spawn_local(async move {
                        stream.write_all(b"a").await.unwrap();
                        let mut rest = Vec::new();
                        let _ended = stream.read_to_end(&mut rest).await;
                    });
                }
            });
            let config: Config = serde_saphyr::from_str(&tcp_to(backend, "")).unwrap();
            let worker = charging_for(&config, H1Limits::default().storage);
            let (mut client, _kept) = handed(&worker).await;
            let mut said = [0; 1];
            within(client.read_exact(&mut said)).await.unwrap();
            client.write_all(b"b").await.unwrap();
            until(|| worker.unacked.sockets() == 2).await;
        })
        .await;
}

/// A socket of a worker whose storage is full waits to be handed anything, and is handed
/// it once there is room, asking again after its round trip; the wait is counted, and what
/// the worker's sockets hold said, at its sweep.
#[tokio::test]
async fn at_full_storage_a_socket_waits_for_room_and_goes_on_once_there_is() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            let worker = charging_for(&everything_config(upstream), H1Limits::default().storage);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (accepted, _) = listener.accept().await.unwrap();
            let sending = worker.unacked.sending(&accepted);
            let (mut lent, _back) = Lent::new(accepted, sending, crate::unread::Receiving::off());
            let storage = Rc::clone(worker.blocks.borrow().storage());
            let full = storage.reserve(storage.room()).unwrap();
            let mut writing = Box::pin(lent.write_all(b"hello"));
            let early = tokio::time::timeout(Duration::from_millis(300), &mut writing).await;
            assert!(early.is_err(), "handed to the kernel at full storage");
            assert_eq!(worker.unacked.waits(), 1);
            drop(full);
            within(writing).await.unwrap();
            let mut said = [0; 5];
            within(client.read_exact(&mut said)).await.unwrap();
            assert_eq!(&said, b"hello");
            worker.look_over(false);
            let scrape = worker.proxy().metrics();
            assert!(
                scrape.contains("\nedgerush_worker_unacknowledged_waits_total 1\n"),
                "{scrape}"
            );
            assert!(
                scrape.contains("\nedgerush_worker_unacknowledged_bytes 5\n"),
                "{scrape}"
            );
        })
        .await;
}

/// An HTTP/1 upstream that answers each request with `length` bytes.
async fn sized_upstream(length: usize) -> SocketAddr {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::task::spawn_local(async move {
        while let Ok((mut stream, _)) = socket.accept().await {
            tokio::task::spawn_local(async move {
                let mut head = [0; 4096];
                let _read = stream.read(&mut head).await;
                let answer = format!("HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n\r\n");
                if stream.write_all(answer.as_bytes()).await.is_ok() {
                    let _sent = stream.write_all(&vec![b'x'; length]).await;
                }
            });
        }
    });
    address
}

/// A download four times the worker's storage goes through under a memory limit: what the
/// client acknowledges is given back as it goes, learned from the kernel, so its socket
/// never holds more than storage allows. Storage has room for its upstream socket's buffer,
/// which a counted answer reserves.
#[tokio::test]
async fn a_download_larger_than_storage_goes_through_as_it_is_acknowledged() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let length = 16 << 20;
            let upstream = sized_upstream(length).await;
            let worker = charging_for(&everything_config(upstream), 4 << 20);
            let (mut client, _kept) = handed(&worker).await;
            client.write_all(ASKED).await.unwrap();
            let mut taken = 0;
            let mut read = vec![0; 64 << 10];
            let mut head = Vec::new();
            loop {
                let count = within(client.read(&mut read)).await.unwrap();
                assert_ne!(count, 0, "closed after {taken} bytes");
                if head.windows(4).any(|end| end == b"\r\n\r\n") {
                    taken += count;
                } else {
                    head.extend_from_slice(&read[..count]);
                    if let Some(at) = head.windows(4).position(|end| end == b"\r\n\r\n") {
                        taken += head.len() - at - 4;
                    }
                }
                if taken >= length {
                    break;
                }
            }
            assert_eq!(taken, length);
            assert!(
                worker.unacked.charged() < 4 << 20,
                "{}",
                worker.unacked.charged()
            );
        })
        .await;
}

/// What a client socket's receive buffer starts at in this network namespace.
fn first() -> usize {
    crate::sockets::first_receive().unwrap()
}

/// An HTTP/1 upstream that answers each request chunked, without end, writing until the
/// proxy stops taking it, and reads nothing more. Bounded: nothing is held past ten seconds.
async fn chunked_upstream() -> SocketAddr {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::task::spawn_local(async move {
        while let Ok((mut stream, _)) = socket.accept().await {
            tokio::task::spawn_local(async move {
                let mut head = [0; 4096];
                let _read = stream.read(&mut head).await;
                let _ = tokio::time::timeout(Duration::from_secs(10), async {
                    let answer = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";
                    if stream.write_all(answer.as_bytes()).await.is_err() {
                        return;
                    }
                    let mut chunk = b"10000\r\n".to_vec();
                    chunk.extend_from_slice(&[b'x'; 0x10000]);
                    chunk.extend_from_slice(b"\r\n");
                    while stream.write_all(&chunk).await.is_ok() {}
                })
                .await;
            });
        }
    });
    address
}

/// An HTTP/1 upstream that reads a request's head and then nothing more, holding its
/// connection open. Bounded: nothing is held past ten seconds.
async fn stalled_upstream() -> SocketAddr {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::task::spawn_local(async move {
        while let Ok((mut stream, _)) = socket.accept().await {
            tokio::task::spawn_local(async move {
                let mut head = Vec::new();
                let mut byte = [0; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte).await {
                        Ok(1) => head.push(byte[0]),
                        _ => return,
                    }
                }
                tokio::time::sleep(Duration::from_secs(10)).await;
                drop(stream);
            });
        }
    });
    address
}

/// Reads from `client` until a head has come, and says it.
async fn head_of(client: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0; 1];
    while !head.ends_with(b"\r\n\r\n") {
        within(client.read_exact(&mut byte)).await.unwrap();
        head.push(byte[0]);
    }
    String::from_utf8(head).unwrap()
}

/// The sample `name` has in `scrape`, if any.
fn sample(scrape: &str, name: &str) -> Option<u64> {
    scrape
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
}

/// Under a memory limit, an answer counted at over 128 KiB reserves its upstream socket's
/// buffer for what is left of it, before its head goes on — all of the buffer, for an answer
/// far larger than it — and gives it back as it is read: nothing once it is all read. The
/// sweep says what is reserved. With no memory limit, nothing is.
#[tokio::test]
async fn under_a_memory_limit_a_counted_answer_reserves_its_upstream_buffer() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let length = 64 << 20;
            let upstream = sized_upstream(length).await;
            let config = everything_config(upstream);
            for (worker, on) in [
                (worker_for(&config), false),
                (charging_for(&config, 64 << 20), true),
            ] {
                let (mut client, _kept) = handed(&worker).await;
                client.write_all(ASKED).await.unwrap();
                let head = head_of(&mut client).await;
                assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
                // More is left of it than the buffer holds, however much the proxy has read
                // since: its client's socket takes a few MiB at most.
                let reserved = worker.unread.charged();
                if on {
                    assert_eq!(reserved, held());
                    worker.look_over(false);
                    let scrape = worker.proxy().metrics();
                    assert_eq!(
                        sample(&scrape, "edgerush_worker_unread_bytes"),
                        u64::try_from(reserved).ok(),
                        "{scrape}"
                    );
                } else {
                    assert_eq!(reserved, 0);
                }
                let mut body = vec![0; length];
                within(client.read_exact(&mut body)).await.unwrap();
                until(|| worker.unread.charged() == 0).await;
            }
        })
        .await;
}

/// Under a memory limit, an answer counted at over 128 KiB that storage has no room to
/// reserve for, as far as seven eighths, is answered 503 for the worker's shortage.
#[tokio::test]
async fn under_a_memory_limit_a_counted_answer_with_no_room_is_answered_503() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let upstream = sized_upstream(4 << 20).await;
            let worker = charging_for(&everything_config(upstream), 1 << 20);
            let (mut client, _kept) = handed(&worker).await;
            client.write_all(ASKED).await.unwrap();
            let head = head_of(&mut client).await;
            assert!(head.starts_with("HTTP/1.1 503 "), "{head}");
            let scrape = worker.proxy().metrics();
            assert_eq!(
                sample(
                    &scrape,
                    "edgerush_listener_local_answers_total{listener=\"web\",reason=\"exhausted\"}"
                ),
                Some(1),
                "{scrape}"
            );
        })
        .await;
}

/// Under a memory limit, an answer counted at over 128 KiB and smaller than its upstream
/// socket's buffer reserves no more than it has left, and its stops charge nothing besides:
/// it goes through to its end where storage has no room for the whole buffer.
#[tokio::test]
async fn under_a_memory_limit_a_counted_answer_reserves_no_more_than_it_has_left() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // Storage of one buffer, whose seven eighths have no room for it, and room for
            // half of it besides what the exchange holds.
            let length = held() / 2;
            assert!(length > 128 * 1024, "a buffer of {}", held());
            let upstream = sized_upstream(length).await;
            let worker = charging_for(&everything_config(upstream), held());
            let (mut client, _kept) = handed(&worker).await;
            client.write_all(ASKED).await.unwrap();
            let head = head_of(&mut client).await;
            assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
            let mut body = vec![0; length];
            within(client.read_exact(&mut body)).await.unwrap();
            until(|| worker.unread.charged() == 0).await;
        })
        .await;
}

/// `config`, its rule held to a request timeout and its listener logging to a file in
/// `directory`: an answer then held back reaches its upstream's through both.
fn timed_and_logged(mut config: Config, directory: &std::path::Path) -> Config {
    config.routes[0].rules[0]
        .forward
        .as_mut()
        .expect("the rule forwards")
        .timeouts = Some(edgerush_config::Timeouts {
        request_ms: Some(60_000),
        backend_request_ms: None,
        tunnel_idle_ms: None,
    });
    config.listeners.get_mut("web").unwrap().access_log = Some(edgerush_config::AccessLog::File(
        directory.join("access.log"),
    ));
    config
}

/// A directory of the test's own.
fn scratch(test: &str) -> std::path::PathBuf {
    let directory = std::env::temp_dir().join(format!("edgerush-{test}-{}", std::process::id()));
    let _made = std::fs::create_dir_all(&directory);
    directory
}

/// Under a memory limit, an answer of unknown length whose client takes no more for now has
/// its upstream socket charged its buffer, whatever it is wrapped in: timed and logged.
#[tokio::test]
async fn under_a_memory_limit_an_answer_held_back_charges_its_upstream_socket() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let upstream = chunked_upstream().await;
            let directory = scratch("held-back");
            let config = timed_and_logged(everything_config(upstream), &directory);
            let worker = charging_for(&config, 64 << 20);
            let (mut client, _kept) = handed(&worker).await;
            client.write_all(ASKED).await.unwrap();
            let head = head_of(&mut client).await;
            assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
            // And then nothing read.
            until(|| worker.unread.charged() >= held()).await;
            drop(client);
            let _cleared = std::fs::remove_dir_all(&directory);
        })
        .await;
}

/// An HTTP/1 upstream that answers each request chunked with 128 KiB at once, its head and
/// all in one write, and then more without end. Bounded: nothing is held past ten seconds.
async fn burst_upstream() -> SocketAddr {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::task::spawn_local(async move {
        while let Ok((mut stream, _)) = socket.accept().await {
            tokio::task::spawn_local(async move {
                let mut head = [0; 4096];
                let _read = stream.read(&mut head).await;
                let mut chunk = b"10000\r\n".to_vec();
                chunk.extend_from_slice(&[b'x'; 0x10000]);
                chunk.extend_from_slice(b"\r\n");
                let mut burst = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
                burst.extend_from_slice(&chunk);
                burst.extend_from_slice(&chunk);
                let _ = tokio::time::timeout(Duration::from_secs(10), async {
                    if stream.write_all(&burst).await.is_err() {
                        return;
                    }
                    while stream.write_all(&chunk).await.is_ok() {}
                })
                .await;
            });
        }
    });
    address
}

/// Under a memory limit, an answer of unknown length held back with no room for its
/// upstream socket's buffer under seven eighths of storage, before any of its head has gone,
/// is answered 503 in its place: the client gets it, and the record and the scrape say it.
#[tokio::test]
async fn under_a_memory_limit_an_answer_held_back_with_no_room_is_answered_503() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let upstream = burst_upstream().await;
            let directory = scratch("held-back-short");
            let path = directory.join("access.log");
            let mut config = everything_config(upstream);
            config.listeners.get_mut("web").unwrap().access_log =
                Some(edgerush_config::AccessLog::File(path.clone()));
            let worker = charging_for(&config, 1 << 20);
            let (mut client, _kept) = handed(&worker).await;
            client.write_all(ASKED).await.unwrap();
            let head = head_of(&mut client).await;
            assert!(head.starts_with("HTTP/1.1 503 "), "{head}");
            let record = within(async {
                loop {
                    worker.look_over(false);
                    let written = std::fs::read_to_string(&path).unwrap_or_default();
                    if let Some(line) = written.lines().next() {
                        return serde_json::from_str::<serde_json::Value>(line).unwrap();
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await;
            assert_eq!(record["status"], 503, "{record}");
            assert_eq!(record["reason"], "exhausted", "{record}");
            let _cleared = std::fs::remove_dir_all(&directory);
        })
        .await;
}

/// Under a memory limit, an upload its upstream takes no more of has its client's socket
/// charged its buffer, whatever its body is wrapped in: counted for a log, kept for a
/// retry, copied to a mirror. What its head reserved is let go of first, as its socket is
/// read empty, so that only the stop charges it.
#[tokio::test]
async fn under_a_memory_limit_an_upload_held_back_charges_its_client_socket() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let upstream = stalled_upstream().await;
            let directory = scratch("upload-held-back");
            let plain = everything_config(upstream);
            let mut logged = plain.clone();
            logged.listeners.get_mut("web").unwrap().access_log = Some(
                edgerush_config::AccessLog::File(directory.join("access.log")),
            );
            let mut retried = plain.clone();
            retried.routes[0].rules[0]
                .forward
                .as_mut()
                .expect("the rule forwards")
                .retry = Some(retrying(1, &[503], &[], 1));
            let mut mirrored = plain.clone();
            mirrored
                .upstreams
                .insert("copy".to_owned(), plain.upstreams["up"].clone());
            mirrored.routes[0].rules[0]
                .filters
                .push(edgerush_config::Filter::RequestMirror(
                    edgerush_config::Mirror {
                        upstream: "copy".to_owned(),
                        fraction: edgerush_config::Fraction {
                            numerator: 1,
                            denominator: 1,
                        },
                    },
                ));
            for (case, config) in [
                ("plain", plain),
                ("logged", logged),
                ("retried", retried),
                ("mirrored", mirrored),
            ] {
                let worker = charging_for(&config, 64 << 20);
                let (client, _kept) = handed(&worker).await;
                let (_reading, mut writing) = client.into_split();
                let head =
                    b"POST / HTTP/1.1\r\nhost: example.test\r\ncontent-length: 67108864\r\n\r\n";
                writing.write_all(head).await.unwrap();
                writing.write_all(&[b'u'; 16 * 1024]).await.unwrap();
                until(|| worker.unread.charged() >= first()).await;
                tokio::time::timeout(
                    Duration::from_secs(10),
                    until(|| worker.unread.charged() == 0),
                )
                .await
                .unwrap_or_else(|_| panic!("{case}: what its head reserved kept"));
                let _uploading = tokio::task::spawn_local(async move {
                    let block = vec![b'u'; 64 * 1024];
                    while writing.write_all(&block).await.is_ok() {}
                });
                tokio::time::timeout(
                    Duration::from_secs(10),
                    until(|| worker.unread.charged() >= first()),
                )
                .await
                .unwrap_or_else(|_| panic!("{case}: never charged"));
            }
            let _cleared = std::fs::remove_dir_all(&directory);
        })
        .await;
}

/// Under a memory limit, a request whose body is not here with its head, which storage has
/// no room to reserve its socket's buffer for, is refused 503 before any upstream is asked.
#[tokio::test]
async fn under_a_memory_limit_a_body_with_no_room_for_its_socket_buffer_is_refused_503() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, asked) = counting_upstream().await;
            // Room for the block the head is read into, and not for the buffer besides.
            let worker = charging_for(&everything_config(upstream), 40 * 1024);
            let (mut client, _kept) = handed(&worker).await;
            client
                .write_all(b"POST / HTTP/1.1\r\nhost: example.test\r\ncontent-length: 5\r\n\r\n")
                .await
                .unwrap();
            let head = head_of(&mut client).await;
            assert!(head.starts_with("HTTP/1.1 503 "), "{head}");
            assert_eq!(asked.load(Ordering::Relaxed), 0, "an upstream was asked");
            let scrape = worker.proxy().metrics();
            assert_eq!(
                sample(
                    &scrape,
                    "edgerush_listener_local_answers_total{listener=\"web\",reason=\"exhausted\"}"
                ),
                Some(1),
                "{scrape}"
            );
        })
        .await;
}

/// Under a memory limit, a passed-through client whose backend takes no more has its socket
/// charged its buffer, and a backend whose client takes no more has its socket charged its.
#[tokio::test]
async fn under_a_memory_limit_a_passed_through_side_held_back_is_charged() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // Writes without end and reads nothing.
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend = socket.local_addr().unwrap();
            tokio::task::spawn_local(async move {
                while let Ok((mut stream, _)) = socket.accept().await {
                    tokio::task::spawn_local(async move {
                        let block = vec![b'b'; 64 * 1024];
                        let _ = tokio::time::timeout(Duration::from_secs(10), async {
                            while stream.write_all(&block).await.is_ok() {}
                        })
                        .await;
                    });
                }
            });
            let config: Config = serde_saphyr::from_str(&tcp_to(backend, "")).unwrap();
            let worker = charging_for(&config, 64 << 20);
            let (client, _kept) = handed(&worker).await;
            let (_reading, mut writing) = client.into_split();
            let _sending = tokio::task::spawn_local(async move {
                let block = vec![b'c'; 64 * 1024];
                while writing.write_all(&block).await.is_ok() {}
            });
            until(|| worker.unread.charged() >= first() + held()).await;
        })
        .await;
}

/// Under a memory limit, a WebSocket's client whose backend takes no more has its socket
/// charged its buffer, and its backend whose client takes no more has its own charged.
#[tokio::test]
async fn under_a_memory_limit_a_websocket_side_held_back_is_charged() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // Switches, then writes without end and reads nothing.
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend = socket.local_addr().unwrap();
            tokio::task::spawn_local(async move {
                while let Ok((mut stream, _)) = socket.accept().await {
                    tokio::task::spawn_local(async move {
                        let mut head = Vec::new();
                        let mut byte = [0; 1];
                        while !head.ends_with(b"\r\n\r\n") {
                            match stream.read(&mut byte).await {
                                Ok(1) => head.push(byte[0]),
                                _ => return,
                            }
                        }
                        let head = String::from_utf8(head).unwrap();
                        let key = head
                            .split("\r\n")
                            .find_map(|line| line.strip_prefix("sec-websocket-key: "))
                            .and_then(|key| Key::read(key.as_bytes()))
                            .unwrap();
                        let accept = String::from_utf8(key.accept().to_vec()).unwrap();
                        let switched = format!(
                            "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\n\
                             connection: upgrade\r\nsec-websocket-accept: {accept}\r\n\r\n"
                        );
                        if stream.write_all(switched.as_bytes()).await.is_err() {
                            return;
                        }
                        let block = vec![b'b'; 64 * 1024];
                        let _ = tokio::time::timeout(Duration::from_secs(10), async {
                            while stream.write_all(&block).await.is_ok() {}
                        })
                        .await;
                    });
                }
            });
            let worker = charging_for(&everything_config(backend), 64 << 20);
            let (mut client, _kept) = handed(&worker).await;
            client
                .write_all(
                    b"GET /chat HTTP/1.1\r\nhost: a.test\r\nupgrade: websocket\r\n\
                      connection: upgrade\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                      sec-websocket-version: 13\r\n\r\n",
                )
                .await
                .unwrap();
            let head = head_of(&mut client).await;
            assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
            let (_reading, mut writing) = client.into_split();
            let _sending = tokio::task::spawn_local(async move {
                let block = vec![b'c'; 64 * 1024];
                while writing.write_all(&block).await.is_ok() {}
            });
            until(|| worker.unread.charged() >= first() + held()).await;
        })
        .await;
}

/// A client's HTTP/2 connection closed for owing it more than a thousand replies it takes
/// none of is reset as it closes: the client is not reading, and an orderly close would wait
/// on it. The scrape says why it went.
#[tokio::test]
async fn an_http2_connection_owing_its_client_too_many_replies_is_reset() {
    use crate::h2_peer::{self, Peer, flag, kind};
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            let worker = worker_for(&everything_config(upstream));
            let (client, kept) = handed(&worker).await;
            // Marked, as every socket a worker serves a client on is from its listener (03 §9):
            // without the mark the kernel would take megabytes of acks before any is owed.
            crate::sockets::mark(socket2::SockRef::from(&kept));
            let mut peer = Peer::open_as_client(client, &[]).await;
            within(peer.until(|frame| frame.kind == kind::SETTINGS && !frame.has(flag::ACK)))
                .await;
            peer.send(&h2_peer::settings_ack()).await;
            // Nothing read from here: PINGs until the worker lets the connection go.
            let io = peer.io_mut();
            within(async {
                for n in 0..200_000_u64 {
                    if linger(&kept) == Some(Duration::ZERO)
                        || io
                            .write_all(&h2_peer::ping(n.to_be_bytes()).encode())
                            .await
                            .is_err()
                    {
                        return;
                    }
                }
            })
            .await;
            until(|| linger(&kept) == Some(Duration::ZERO)).await;
            let scrape = worker.proxy().metrics();
            assert!(
                scrape.contains(
                    "edgerush_listener_connections_closed_total{listener=\"web\",reason=\"too_many_owed\"} 1\n"
                ),
                "{scrape}"
            );
        })
        .await;
}
