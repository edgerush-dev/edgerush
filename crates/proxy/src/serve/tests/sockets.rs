//! What is asked of the kernel for a worker's sockets (03 §9). For a client's, the user
//! timeout only once the worker lets go of it in order, never while it serves or carries on
//! it, and a reset where it gives the client up part way through an answer: read back
//! through a second handle on the worker's end of the connection, which outlives the
//! worker's. For an upstream's, the receive buffer held for HTTP/1 and tunnels and not for
//! HTTP/2: read back as each connection is made.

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
        })
        .await;
}
