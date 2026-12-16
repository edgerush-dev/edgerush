//! What becomes of a connection to an upstream as the worker lets go of it (03 §9): closed
//! in order where nothing is owing on it — an exchange finished, a tunnel both sides of
//! which closed, an HTTP/2 connection h2 ended itself — and reset otherwise, so that the
//! kernel frees what it holds at once. Read from what each connection recorded as it was
//! dropped: a peer that has closed hears neither.

use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// How the connections to upstreams this thread let go of ended, once `count` have: `true`
/// closed in order, `false` reset.
async fn ended(count: usize) -> Vec<bool> {
    let mut ended = Vec::new();
    until(|| {
        ended.extend(crate::upstream::dial::ended());
        ended.len() >= count
    })
    .await;
    ended
}

/// An HTTP/1 upstream that reads each request's head and answers the first `answered` of
/// them on a connection with `answer`, then reads on without answering until the proxy
/// lets go of it. Bounded: nothing is held longer than ten seconds.
async fn upstream_answering_first(answered: usize, answer: &'static str) -> SocketAddr {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let _accepting = tokio::task::spawn_local(async move {
        while let Ok((mut stream, _)) = socket.accept().await {
            let _serving = tokio::task::spawn_local(async move {
                let held = Duration::from_secs(10);
                let mut read = Vec::new();
                let mut chunk = [0; 4096];
                let mut answers = 0;
                loop {
                    match tokio::time::timeout(held, stream.read(&mut chunk)).await {
                        Ok(Ok(n)) if n > 0 => read.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                    if answers < answered && read.windows(4).any(|four| four == b"\r\n\r\n") {
                        read.clear();
                        answers += 1;
                        if stream.write_all(answer.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    address
}

/// A worker for `upstream` whose wait for an answer's head is 300 ms.
async fn impatient_worker(upstream: SocketAddr) -> SocketAddr {
    let limits = H1Limits {
        final_head: Duration::from_millis(300),
        ..H1Limits::default()
    };
    let (front, _worker) =
        serving_worker_with(upstream, UpstreamProtocol::Http1, None, limits).await;
    front
}

/// An HTTP/1 exchange given up on before its answer came is reset.
#[tokio::test]
async fn an_http1_upstream_given_up_on_part_way_is_reset() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let upstream = upstream_answering_first(0, "").await;
            let front = impatient_worker(upstream).await;
            let answer = h1_answer(front, CLOSING_GET).await;
            assert!(answer.starts_with("HTTP/1.1 504 "), "{answer}");
            assert_eq!(ended(1).await, [false]);
        })
        .await;
}

/// An exchange finished on a connection that may not be kept — its upstream said `close`
/// and keeps it open — is closed in order.
#[tokio::test]
async fn an_http1_upstream_that_said_close_is_closed_in_order() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let answer = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";
            let upstream = upstream_answering_first(1, answer).await;
            let front = serving_worker(upstream).await;
            let answer = h1_answer(front, CLOSING_GET).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            assert_eq!(ended(1).await, [true]);
        })
        .await;
}

/// A connection kept between exchanges, taken out for the next and given up on part way
/// through it, is reset: kept, it would have closed in order.
#[tokio::test]
async fn a_kept_connection_given_up_on_in_its_next_exchange_is_reset() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let answer = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
            let upstream = upstream_answering_first(1, answer).await;
            let front = impatient_worker(upstream).await;
            let first = h1_answer(front, CLOSING_GET).await;
            assert!(first.starts_with("HTTP/1.1 200 OK\r\n"), "{first}");
            let second = h1_answer(front, CLOSING_GET).await;
            assert!(second.starts_with("HTTP/1.1 504 "), "{second}");
            assert_eq!(ended(1).await, [false], "the one connection, reset");
        })
        .await;
}

/// A backend that says `a`, then reads to its client's end and ends its own side.
async fn saying_backend() -> SocketAddr {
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
    backend
}

/// A `tcp` tunnel that ends with both sides closed closes its backend's connection in
/// order.
#[tokio::test]
async fn a_tunnel_both_sides_of_which_closed_closes_its_backend_in_order() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let backend = saying_backend().await;
            let (front, _worker) = passing(&tcp_to(backend, "")).await;
            let mut client = TcpStream::connect(front).await.unwrap();
            let mut said = [0; 1];
            within(client.read_exact(&mut said)).await.unwrap();
            client.shutdown().await.unwrap();
            let mut rest = Vec::new();
            within(client.read_to_end(&mut rest)).await.unwrap();
            assert_eq!(ended(1).await, [true]);
        })
        .await;
}

/// A `tcp` tunnel that ends any other way — here its client's reset — resets its
/// backend's connection.
#[tokio::test]
async fn a_tunnel_that_failed_resets_its_backend() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let backend = saying_backend().await;
            let (front, _worker) = passing(&tcp_to(backend, "")).await;
            let mut client = TcpStream::connect(front).await.unwrap();
            let mut said = [0; 1];
            within(client.read_exact(&mut said)).await.unwrap();
            client.set_zero_linger().unwrap();
            drop(client);
            assert_eq!(ended(1).await, [false]);
        })
        .await;
}

/// A WebSocket over HTTP/1 that ends with both sides closed closes its backend's
/// connection in order; it was never kept.
#[tokio::test]
async fn a_websocket_both_sides_of_which_closed_closes_its_backend_in_order() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let upstream = echoing_websocket_backend().await;
            let front = serving_worker(upstream).await;
            let mut client = TcpStream::connect(front).await.unwrap();
            client
                .write_all(
                    b"GET /chat HTTP/1.1\r\nhost: a.test\r\nupgrade: websocket\r\n\
                      connection: upgrade\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                      sec-websocket-version: 13\r\n\r\n",
                )
                .await
                .unwrap();
            let mut head = Vec::new();
            let mut byte = [0; 1];
            while !head.ends_with(b"\r\n\r\n") {
                within(client.read_exact(&mut byte)).await.unwrap();
                head.push(byte[0]);
            }
            assert!(head.starts_with(b"HTTP/1.1 101 "));
            client.shutdown().await.unwrap();
            let mut rest = Vec::new();
            within(client.read_to_end(&mut rest)).await.unwrap();
            assert!(rest.ends_with(b"bye"), "{rest:?}");
            assert_eq!(ended(1).await, [true]);
        })
        .await;
}

/// An HTTP/2 connection h2 ended itself — here at its upstream's GOAWAY, its streams done
/// — is closed in order.
#[tokio::test]
async fn an_http2_connection_its_upstream_sent_away_is_closed_in_order() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let how = UpstreamH2 {
                away_after: Some(1),
                ..UpstreamH2::default()
            };
            let (upstream, _seen, _gate) = h2_upstream(how).await;
            let (front, worker) = serving_worker_to_h2(upstream, H1Limits::default()).await;
            let answer = h1_answer(front, CLOSING_GET).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            until(|| worker.h2_connections() == 0).await;
            assert_eq!(ended(1).await, [true]);
        })
        .await;
}
