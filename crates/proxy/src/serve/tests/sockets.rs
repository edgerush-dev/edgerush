//! What is asked of the kernel for a worker's sockets (03 §9). For a client's, the user
//! timeout only once the worker lets go of it in order, never while it serves or carries on
//! it: read back through a second handle on the worker's end of the connection, which
//! outlives the worker's. For an upstream's, the receive buffer held for HTTP/1 and tunnels
//! and not for HTTP/2: read back as each connection is made.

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
