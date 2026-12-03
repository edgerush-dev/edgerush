//! A request whose kept connection the upstream closed as it was sent: sent once more on a
//! fresh connection where nothing of an answer came and all of it can be sent again
//! (13 §6).

use super::*;

/// How an upstream ends a connection once it has answered what it answers on it.
#[derive(Debug, Clone, Copy)]
enum Ending {
    /// The next request read, and the connection closed on it.
    Closed,
    /// The same, closed with a reset.
    Reset,
    /// The next request read, these bytes of an answer sent, and the connection closed.
    Begun(&'static [u8]),
    /// The next request read, and nothing said, for as long as the test runs.
    Silent,
}

/// What an upstream was sent: the connection it came on, counted from 0, its method and
/// its body.
type Sent = Rc<RefCell<Vec<(usize, String, Vec<u8>)>>>;

/// An HTTP/1 upstream whose connections in turn answer `answering[n]` requests each, the
/// last of them from then on, and then read one more and end as `ending` says. Its answers
/// keep the connection open and are `statuses` in turn, the last of them from then on.
async fn stale_upstream(
    answering: Vec<usize>,
    ending: Ending,
    statuses: Vec<u16>,
) -> (SocketAddr, Sent) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let sent: Sent = Rc::new(RefCell::new(Vec::new()));
    let seen = Rc::clone(&sent);
    let answered = Rc::new(Cell::new(0));
    let _accepting = tokio::task::spawn_local(async move {
        let mut connections = 0;
        while let Ok((mut stream, _)) = socket.accept().await {
            let connection = connections;
            connections += 1;
            let answers = answering[connection.min(answering.len() - 1)];
            let seen = Rc::clone(&seen);
            let answered = Rc::clone(&answered);
            let statuses = statuses.clone();
            let _answering = tokio::task::spawn_local(async move {
                let mut read = Vec::new();
                let mut chunk = [0; 16 * 1024];
                for turn in 0..=answers {
                    let head_end = loop {
                        if let Some(at) = read.windows(4).position(|four| four == b"\r\n\r\n") {
                            break at + 4;
                        }
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => read.extend_from_slice(&chunk[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&read[..head_end]).to_lowercase();
                    let method = head.split(' ').next().unwrap_or_default().to_uppercase();
                    let length: usize = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .map_or(0, |length| length.trim().parse().unwrap());
                    while read.len() < head_end + length {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => read.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let body = read[head_end..head_end + length].to_vec();
                    read.drain(..head_end + length);
                    seen.borrow_mut().push((connection, method, body));
                    if turn < answers {
                        let status = statuses[answered.get().min(statuses.len() - 1)];
                        answered.set(answered.get() + 1);
                        let answer = format!("HTTP/1.1 {status} X\r\ncontent-length: 2\r\n\r\nok");
                        if stream.write_all(answer.as_bytes()).await.is_err() {
                            return;
                        }
                        continue;
                    }
                    match ending {
                        Ending::Closed => {}
                        Ending::Reset => {
                            let _abortive = stream.set_zero_linger();
                        }
                        Ending::Begun(bytes) => {
                            let _said = stream.write_all(bytes).await;
                        }
                        Ending::Silent => std::future::pending::<()>().await,
                    }
                    return;
                }
            });
        }
    });
    (address, sent)
}

const WARMING: &[u8] = b"GET /warm HTTP/1.1\r\nhost: a.test\r\nconnection: close\r\n\r\n";
const GETTING: &[u8] = b"GET / HTTP/1.1\r\nhost: a.test\r\nconnection: close\r\n\r\n";
const PUTTING: &[u8] =
    b"PUT / HTTP/1.1\r\nhost: a.test\r\nconnection: close\r\ncontent-length: 5\r\n\r\nhello";
const POSTING: &[u8] =
    b"POST / HTTP/1.1\r\nhost: a.test\r\nconnection: close\r\ncontent-length: 5\r\n\r\nhello";

/// A worker for an upstream at `upstream` over HTTP/1 with `limits`, given one request
/// that leaves it a connection kept, and then `request`: what the client got for that,
/// and the worker.
async fn after_one_kept(
    upstream: SocketAddr,
    request: &[u8],
    retry: Option<edgerush_config::Retry>,
    limits: H1Limits,
) -> (String, Rc<Worker>) {
    let (front, worker) =
        serving_worker_with(upstream, UpstreamProtocol::Http1, retry, limits).await;
    let warmed = h1_answer(front, WARMING).await;
    assert!(warmed.starts_with("HTTP/1.1 200 "), "{warmed}");
    // Kept once its answer was read to the end: the next request takes it.
    assert_eq!(
        worker.pool.borrow().idle(),
        1,
        "the first connection was not kept"
    );
    (h1_answer(front, request).await, worker)
}

/// The value of the one series of `scrape` named `series`, labels and all.
fn counted(scrape: &str, series: &str) -> u64 {
    scrape
        .lines()
        .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| panic!("no {series} in {scrape}"))
}

const STALE: &str = "edgerush_upstream_connections_total{state=\"stale\"}";
const RETRIES: &str = "edgerush_upstream_retries_total{upstream=\"up\"}";

/// A GET on a kept connection that the upstream closes as it is sent, cleanly or with a
/// reset, goes once more on a connection opened for it, and is answered.
#[tokio::test]
async fn a_get_whose_kept_connection_closed_as_it_was_sent_goes_again() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            for ending in [Ending::Closed, Ending::Reset] {
                let (upstream, sent) = stale_upstream(vec![1], ending, vec![200]).await;
                let (answer, worker) =
                    after_one_kept(upstream, GETTING, None, H1Limits::default()).await;
                assert!(answer.starts_with("HTTP/1.1 200 "), "{ending:?}: {answer}");
                let connections: Vec<_> = sent.borrow().iter().map(|sent| sent.0).collect();
                assert_eq!(connections, vec![0, 0, 1], "{ending:?}");
                let scrape = worker.proxy().metrics();
                assert_eq!(counted(&scrape, STALE), 1, "{ending:?}");
                assert_eq!(counted(&scrape, RETRIES), 1, "{ending:?}");
            }
        })
        .await;
}

/// A PUT is idempotent, and its body kept: it goes again whole.
#[tokio::test]
async fn a_put_goes_again_with_its_body_whole() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, sent) = stale_upstream(vec![1], Ending::Closed, vec![200]).await;
            let (answer, _worker) =
                after_one_kept(upstream, PUTTING, None, H1Limits::default()).await;
            assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
            let sent = sent.borrow();
            assert_eq!(sent.len(), 3);
            for (connection, method, body) in &sent[1..] {
                assert_eq!(method, "PUT", "on {connection}");
                assert_eq!(body, b"hello", "on {connection}");
            }
            assert_eq!(sent[2].0, 1, "not on a connection of its own");
        })
        .await;
}

/// A POST that went out may have been acted on: it is not sent again, and its client is
/// answered 502 as before.
#[tokio::test]
async fn a_post_that_went_out_does_not_go_again() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, sent) = stale_upstream(vec![1], Ending::Closed, vec![200]).await;
            let (answer, worker) =
                after_one_kept(upstream, POSTING, None, H1Limits::default()).await;
            assert!(answer.starts_with("HTTP/1.1 502 "), "{answer}");
            assert_eq!(sent.borrow().len(), 2);
            let scrape = worker.proxy().metrics();
            assert_eq!(counted(&scrape, STALE), 0);
            assert_eq!(counted(&scrape, RETRIES), 0);
        })
        .await;
}

/// A PUT whose body is past what is kept cannot be sent again whole, and is not.
#[tokio::test]
async fn a_body_past_what_is_kept_does_not_go_again() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, sent) = stale_upstream(vec![1], Ending::Closed, vec![200]).await;
            let size = crate::retry::replay::MOST + 1;
            let mut request = format!(
                "PUT / HTTP/1.1\r\nhost: a.test\r\nconnection: close\r\ncontent-length: {size}\r\n\r\n"
            )
            .into_bytes();
            request.resize(request.len() + size, b'x');
            let (answer, worker) =
                after_one_kept(upstream, &request, None, H1Limits::default()).await;
            assert!(answer.starts_with("HTTP/1.1 502 "), "{answer}");
            assert_eq!(sent.borrow().len(), 2);
            // The upstream records only what reached it whole, so a request sent again
            // short of its body would not show there: the counts say nothing went again.
            let scrape = worker.proxy().metrics();
            assert_eq!(counted(&scrape, STALE), 0);
            assert_eq!(counted(&scrape, RETRIES), 0);
        })
        .await;
}

/// A connection opened for the request that closes without answering is the upstream's
/// failure, not a kept connection gone stale: nothing goes again.
#[tokio::test]
async fn a_fresh_connection_that_closes_unanswered_is_not_tried_again() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, sent) = stale_upstream(vec![0], Ending::Closed, vec![200]).await;
            let (front, worker) =
                serving_worker_with(upstream, UpstreamProtocol::Http1, None, H1Limits::default())
                    .await;
            let answer = h1_answer(front, GETTING).await;
            assert!(answer.starts_with("HTTP/1.1 502 "), "{answer}");
            assert_eq!(sent.borrow().len(), 1);
            assert_eq!(counted(&worker.proxy().metrics(), STALE), 0);
        })
        .await;
}

/// Once any of an answer has come — part of a head, or an interim one, which may have gone
/// on to the client — the request is not sent again.
#[tokio::test]
async fn an_answer_begun_is_not_sent_again() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let begun: [&'static [u8]; 2] = [
                b"HTTP/1.1 2",
                b"HTTP/1.1 103 Early Hints\r\nlink: </a.css>; rel=preload\r\n\r\n",
            ];
            for bytes in begun {
                let (upstream, sent) =
                    stale_upstream(vec![1], Ending::Begun(bytes), vec![200]).await;
                let (answer, worker) =
                    after_one_kept(upstream, GETTING, None, H1Limits::default()).await;
                let begun = String::from_utf8_lossy(bytes);
                assert!(answer.contains("HTTP/1.1 502 "), "{begun:?}: {answer}");
                assert!(!answer.contains("HTTP/1.1 200 "), "{begun:?}: {answer}");
                assert_eq!(sent.borrow().len(), 2, "{begun:?}");
                assert_eq!(counted(&worker.proxy().metrics(), STALE), 0, "{begun:?}");
            }
        })
        .await;
}

/// The request goes again once: a second connection that closes on it too is answered 502.
#[tokio::test]
async fn a_request_goes_again_once() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, sent) = stale_upstream(vec![1, 0], Ending::Closed, vec![200]).await;
            let (answer, worker) =
                after_one_kept(upstream, GETTING, None, H1Limits::default()).await;
            assert!(answer.starts_with("HTTP/1.1 502 "), "{answer}");
            let connections: Vec<_> = sent.borrow().iter().map(|sent| sent.0).collect();
            assert_eq!(connections, vec![0, 0, 1]);
            assert_eq!(counted(&worker.proxy().metrics(), STALE), 1);
        })
        .await;
}

/// An upstream that says nothing may be working on the request: running out of time for
/// its answer is not a stale connection, and nothing goes again.
#[tokio::test]
async fn an_upstream_out_of_time_is_not_tried_again() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, sent) = stale_upstream(vec![1], Ending::Silent, vec![200]).await;
            let limits = H1Limits {
                final_head: Duration::from_millis(200),
                ..H1Limits::default()
            };
            let (answer, worker) = after_one_kept(upstream, GETTING, None, limits).await;
            assert!(answer.starts_with("HTTP/1.1 504 "), "{answer}");
            assert_eq!(sent.borrow().len(), 2);
            assert_eq!(counted(&worker.proxy().metrics(), STALE), 0);
        })
        .await;
}

/// Sending again after a stale connection is not one of the rule's tries: a rule that
/// retries once still has its try for the answer that comes on the fresh connection.
#[tokio::test]
async fn going_again_takes_none_of_the_rules_tries() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // The warming answer, then 503 on the fresh connection, then 200.
            let (upstream, sent) =
                stale_upstream(vec![1, 2], Ending::Closed, vec![200, 503, 200]).await;
            let retry = retrying(1, &[503], &[], 1);
            let (answer, worker) =
                after_one_kept(upstream, GETTING, Some(retry), H1Limits::default()).await;
            assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
            assert_eq!(sent.borrow().len(), 4);
            let scrape = worker.proxy().metrics();
            assert_eq!(counted(&scrape, STALE), 1);
            assert_eq!(counted(&scrape, RETRIES), 2);
        })
        .await;
}
