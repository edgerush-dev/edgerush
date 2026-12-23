//! Answers compressed at a worker's sockets ([03 §5] in the docs): what a client of each
//! protocol gets of an upstream's answer under a rule with `compression`.
//!
//! [03 §5]: ../../../../../docs/03-data-plane.md

use super::access_logs::recording;
use super::*;
use crate::compression::testing::Reader;
use crate::downstream::h3::testing::{Answer as H3Answer, Client as H3Client};
use edgerush_filters::compression::Coding;
use http::HeaderMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The protocol a client of the tests speaks.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Over {
    H1,
    H2,
    H3,
}

const EACH: [Over; 3] = [Over::H1, Over::H2, Over::H3];

/// `config` with its one rule, of every path, compressing as `compression` says.
fn compressing(mut config: Config, compression: &str) -> Config {
    config.routes[0].rules[0].compression = Some(serde_saphyr::from_str(compression).unwrap());
    config
}

/// A worker serving `config`, whose one upstream is at `upstream`, to clients that speak
/// `over`.
async fn serving_over(over: Over, config: Config) -> (SocketAddr, Arc<Proxy>) {
    if over == Over::H3 {
        let mut config = config;
        secured(
            &mut config,
            vec![crate::tls::testing::certificate(&["a.test"])],
            None,
        );
        config.listeners.get_mut("web").unwrap().http3 = Some(edgerush_config::Http3 {
            alt_svc_max_age: 60,
            force_retry: false,
        });
        return serving_h3(&config).await;
    }
    let (front, worker) = serving_config(&config).await;
    (front, Arc::clone(worker.proxy()))
}

/// An answer as a client got it.
#[derive(Debug)]
struct Got {
    status: u16,
    head: HeaderMap,
    body: Vec<u8>,
    trailers: Option<HeaderMap>,
    /// It ended as its protocol says a whole one ends.
    whole: bool,
}

impl Got {
    fn field(&self, name: &str) -> Option<&str> {
        self.head.get(name).map(|value| value.to_str().unwrap())
    }

    /// Its body, read as gzip to its end.
    fn unzipped(&self) -> Vec<u8> {
        self.read_as(Coding::Gzip)
    }

    /// Its body, read as `coding` to its end.
    fn read_as(&self, coding: Coding) -> Vec<u8> {
        let mut reader = Reader::new(coding);
        reader.read(&self.body);
        assert!(reader.ended, "its {} never ended", coding.name());
        reader.body
    }
}

fn map_of<'a>(fields: impl Iterator<Item = (&'a str, &'a str)>) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in fields {
        map.append(
            http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    map
}

/// The body of an HTTP/1.1 answer in chunks, and whether its last chunk came.
fn unchunked(mut rest: &[u8]) -> (Vec<u8>, bool) {
    let mut body = Vec::new();
    loop {
        let Some(line) = rest.windows(2).position(|two| two == b"\r\n") else {
            return (body, false);
        };
        let size = usize::from_str_radix(std::str::from_utf8(&rest[..line]).unwrap(), 16).unwrap();
        rest = &rest[line + 2..];
        if size == 0 {
            return (body, true);
        }
        let here = size.min(rest.len());
        body.extend_from_slice(&rest[..here]);
        if rest.len() < size + 2 {
            return (body, false);
        }
        rest = &rest[size + 2..];
    }
}

/// What an HTTP/1.1 connection carried back for one request, read to its end.
fn h1_got(answer: &[u8], method: &str) -> Got {
    let end = answer
        .windows(4)
        .position(|four| four == b"\r\n\r\n")
        .expect("no head");
    let text = std::str::from_utf8(&answer[..end]).unwrap();
    let mut lines = text.split("\r\n");
    let status = lines.next().unwrap().split(' ').nth(1).unwrap();
    let head = map_of(lines.map(|line| line.split_once(": ").unwrap()));
    let rest = &answer[end + 4..];
    let (body, whole) = if head.contains_key("transfer-encoding") && method != "HEAD" {
        unchunked(rest)
    } else {
        let stated = head
            .get("content-length")
            .map(|length| length.to_str().unwrap().parse::<usize>().unwrap());
        let whole = method == "HEAD" || stated.is_none_or(|stated| stated == rest.len());
        (rest.to_vec(), whole)
    };
    Got {
        status: status.parse().unwrap(),
        head,
        body,
        trailers: None,
        whole,
    }
}

/// Asks `front`, over `over`, for `/` with `method` and `fields`, and reads its answer to its
/// end.
async fn asked(over: Over, front: SocketAddr, method: &str, fields: &[(&str, &str)]) -> Got {
    asked_noting(over, front, method, fields, || {}).await
}

/// The same, calling `headed` once the answer's head has come.
async fn asked_noting(
    over: Over,
    front: SocketAddr,
    method: &str,
    fields: &[(&str, &str)],
    headed: impl FnOnce(),
) -> Got {
    match over {
        Over::H1 => {
            let mut request =
                format!("{method} / HTTP/1.1\r\nhost: a.test\r\nconnection: close\r\n");
            for (name, value) in fields {
                request.push_str(&format!("{name}: {value}\r\n"));
            }
            request.push_str("\r\n");
            let mut stream = TcpStream::connect(front).await.unwrap();
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut answer = Vec::new();
            let mut headed = Some(headed);
            // To its end, or to a reset.
            while let Ok(1..) = within(stream.read_buf(&mut answer)).await {
                if answer.windows(4).any(|four| four == b"\r\n\r\n")
                    && let Some(headed) = headed.take()
                {
                    headed();
                }
            }
            h1_got(&answer, method)
        }
        Over::H2 => {
            let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;
            let mut request = Request::builder().method(method).uri("http://a.test/");
            for (name, value) in fields {
                request = request.header(*name, *value);
            }
            let (answer, _) = send.send_request(request.body(()).unwrap(), true).unwrap();
            let (head, mut body) = within(answer).await.unwrap().into_parts();
            headed();
            let (mut read, mut whole) = (Vec::new(), true);
            while let Some(data) = within(body.data()).await {
                let Ok(data) = data else {
                    whole = false;
                    break;
                };
                let _released = body.flow_control().release_capacity(data.len());
                read.extend_from_slice(&data);
            }
            let trailers = match whole {
                true => within(std::future::poll_fn(|cx| body.poll_trailers(cx)))
                    .await
                    .unwrap(),
                false => None,
            };
            Got {
                status: head.status.as_u16(),
                head: head.headers,
                body: read,
                trailers,
                whole,
            }
        }
        Over::H3 => {
            let mut client = H3Client::connect(front, "a.test").await;
            let mut request = vec![
                (":method", method),
                (":scheme", "https"),
                (":authority", "a.test"),
                (":path", "/"),
            ];
            request.extend_from_slice(fields);
            let id = client.request(&request, true);
            let so_far = |client: &H3Client, is: fn(&H3Answer) -> bool| {
                client.answers.get(&id).is_some_and(is)
            };
            client
                .until(|client| so_far(client, |answer| !answer.heads.is_empty()))
                .await;
            headed();
            client
                .until(|client| so_far(client, |answer| answer.finished || answer.reset.is_some()))
                .await;
            let answer = client.answers.remove(&id).unwrap();
            let map = |fields: &Vec<(String, String)>| {
                map_of(
                    fields
                        .iter()
                        .filter(|(name, _)| !name.starts_with(':'))
                        .map(|(name, value)| (name.as_str(), value.as_str())),
                )
            };
            Got {
                status: answer.final_status().unwrap().parse().unwrap(),
                head: map(&answer.heads[0]),
                trailers: answer.heads.get(1).map(map),
                whole: answer.finished,
                body: answer.body,
            }
        }
    }
}

/// An HTTP/1.1 upstream that answers each request, one to a connection, with `says`, and
/// closes. What it is asked is kept, in lower case.
async fn saying(says: Vec<u8>) -> (SocketAddr, Rc<RefCell<Vec<String>>>) {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let asked = Rc::new(RefCell::new(Vec::new()));
    let hearing = Rc::clone(&asked);
    let _accepting = tokio::task::spawn_local(async move {
        while let Ok((mut stream, _)) = socket.accept().await {
            let (says, hearing) = (says.clone(), Rc::clone(&hearing));
            let _answering = tokio::task::spawn_local(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let Ok(byte) = stream.read_u8().await else {
                        return;
                    };
                    head.push(byte);
                }
                let head = String::from_utf8(head).unwrap().to_lowercase();
                let bodyless = head.starts_with("head ");
                hearing.borrow_mut().push(head);
                let end = says
                    .windows(4)
                    .position(|four| four == b"\r\n\r\n")
                    .unwrap()
                    + 4;
                let said = if bodyless { &says[..end] } else { &says[..] };
                let _ = stream.write_all(said).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (address, asked)
}

/// An upstream that answers one request with `says`, and then, once `cut` is told to, closes.
async fn stopping_after(says: Vec<u8>, cut: Rc<tokio::sync::Notify>) -> SocketAddr {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let _answering = tokio::task::spawn_local(async move {
        let (mut stream, _) = socket.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        stream.write_all(&says).await.unwrap();
        cut.notified().await;
        stream.shutdown().await.unwrap();
    });
    address
}

/// A JSON body of some 60 kB.
fn json() -> String {
    let rows: Vec<String> = (0..1000)
        .map(|at| format!("{{\"id\":{},\"name\":\"item {at}\"}}", at * 7919 % 100_003))
        .collect();
    format!("[{}]", rows.join(",\n"))
}

/// An answer of [`json`], its length stated, with `fields` more.
fn json_answer(fields: &str) -> Vec<u8> {
    let body = json();
    format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
         connection: close\r\n{fields}\r\n{body}",
        body.len()
    )
    .into_bytes()
}

const GZIP: &[(&str, &str)] = &[("accept-encoding", "gzip, deflate, br")];

/// What `proxy` counts of `web`'s compressions: those done, those there was no room for, and
/// the bytes read and written.
fn counted(proxy: &Proxy) -> [u64; 4] {
    let scrape = proxy.metrics();
    [
        "edgerush_listener_compressions_total{listener=\"web\",outcome=\"gzip\"} ",
        "edgerush_listener_compressions_total{listener=\"web\",outcome=\"no_room\"} ",
        "edgerush_listener_compression_read_bytes_total{listener=\"web\"} ",
        "edgerush_listener_compression_written_bytes_total{listener=\"web\"} ",
    ]
    .map(|name| {
        scrape
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .unwrap_or_else(|| panic!("no {name}"))
            .parse()
            .unwrap()
    })
}

/// Over each protocol a client that takes both codings has its answer in zstd, HEAD's too,
/// counted as such.
#[tokio::test]
async fn an_answer_goes_in_zstd_to_a_client_that_takes_it_too() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            const BOTH: &[(&str, &str)] = &[("accept-encoding", "gzip, deflate, br, zstd")];
            for over in EACH {
                let (upstream, _) = saying(json_answer("etag: \"v1\"\r\n")).await;
                let config = compressing(everything_config(upstream), "{}");
                let (front, proxy) = serving_over(over, config).await;
                for method in ["GET", "HEAD"] {
                    let got = asked(over, front, method, BOTH).await;
                    assert_eq!((got.status, got.whole), (200, true), "{over:?}");
                    assert_eq!(got.field("content-encoding"), Some("zstd"), "{over:?}");
                    assert_eq!(got.field("vary"), Some("Accept-Encoding"), "{over:?}");
                    assert_eq!(got.field("etag"), Some("W/\"v1\""), "{over:?}");
                    assert_eq!(got.field("content-length"), None, "{over:?}");
                    if method == "GET" {
                        assert_eq!(got.read_as(Coding::Zstd), json().as_bytes(), "{over:?}");
                        assert!(got.body.len() * 3 < json().len(), "{}", got.body.len());
                    }
                }
                assert_eq!(counted(&proxy)[..2], [0, 0], "{over:?}");
                let counts =
                    "edgerush_listener_compressions_total{listener=\"web\",outcome=\"zstd\"} 1\n";
                assert!(proxy.metrics().contains(counts), "{over:?}");
            }
        })
        .await;
}

/// Over each protocol an answer a rule has compressed goes in gzip to a client that takes it,
/// its head saying so and nothing of its bytes as they were; to one that does not, it goes as
/// it came, but for saying that it depends on who asks. HEAD is answered with GET's head.
#[tokio::test]
async fn an_answer_is_compressed_for_a_client_that_takes_it() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            for over in EACH {
                let answer = json_answer("etag: \"v1\"\r\naccept-ranges: bytes\r\n");
                let (upstream, heard) = saying(answer).await;
                let config = compressing(everything_config(upstream), "{}");
                let (front, proxy) = serving_over(over, config).await;

                let got = asked(over, front, "GET", GZIP).await;
                assert_eq!(got.status, 200, "{over:?}");
                assert!(got.whole, "{over:?}");
                assert_eq!(got.unzipped(), json().as_bytes(), "{over:?}");
                assert!(got.body.len() * 3 < json().len(), "{}", got.body.len());
                let coded = |got: &Got| {
                    assert_eq!(got.field("content-encoding"), Some("gzip"), "{over:?}");
                    assert_eq!(got.field("vary"), Some("Accept-Encoding"), "{over:?}");
                    assert_eq!(got.field("etag"), Some("W/\"v1\""), "{over:?}");
                    assert_eq!(got.field("content-type"), Some("application/json"));
                    assert_eq!(got.field("content-length"), None, "{over:?}");
                    assert_eq!(got.field("accept-ranges"), None, "{over:?}");
                };
                coded(&got);
                let written = u64::try_from(got.body.len()).unwrap();
                let read = u64::try_from(json().len()).unwrap();
                assert_eq!(counted(&proxy), [1, 0, read, written], "{over:?}");

                let got = asked(over, front, "HEAD", GZIP).await;
                assert_eq!((got.status, got.whole), (200, true), "{over:?}");
                assert!(got.body.is_empty(), "{over:?}");
                coded(&got);

                let got = asked(over, front, "GET", &[]).await;
                assert_eq!(got.body, json().as_bytes(), "{over:?}");
                assert_eq!(got.field("content-encoding"), None, "{over:?}");
                assert_eq!(got.field("vary"), Some("Accept-Encoding"), "{over:?}");
                assert_eq!(got.field("etag"), Some("\"v1\""), "{over:?}");
                assert_eq!(got.field("accept-ranges"), Some("bytes"), "{over:?}");
                let length = json().len().to_string();
                assert_eq!(got.field("content-length"), Some(&*length), "{over:?}");
                assert_eq!(counted(&proxy), [1, 0, read, written], "{over:?}");

                // Its backend is asked as the client asked, so that it may compress itself.
                let heard = heard.borrow();
                assert!(heard[0].contains("\r\naccept-encoding: gzip, deflate, br\r\n"));
                assert!(!heard[2].contains("accept-encoding"));
            }
        })
        .await;
}

/// An answer that is not the rule's to compress goes as it came, saying nothing of coding:
/// short of its least length, compressed by its backend, or under a rule that says nothing.
#[tokio::test]
async fn an_answer_not_to_be_compressed_goes_as_it_came() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let cases = [
                (json_answer(""), None),
                (json_answer(""), Some("{ min_length: 1000000 }")),
                (json_answer(""), Some("{ content_types: [text/html] }")),
                (json_answer("content-encoding: br\r\n"), Some("{}")),
                (json_answer("cache-control: no-transform\r\n"), Some("{}")),
            ];
            for (answer, compression) in cases {
                let (upstream, _) = saying(answer).await;
                let mut config = everything_config(upstream);
                if let Some(compression) = compression {
                    config = compressing(config, compression);
                }
                let (front, proxy) = serving_over(Over::H1, config).await;
                let got = asked(Over::H1, front, "GET", GZIP).await;
                assert_eq!(got.body, json().as_bytes(), "{compression:?}");
                assert_eq!(got.field("vary"), None, "{compression:?}");
                assert_ne!(got.field("content-encoding"), Some("gzip"));
                assert!(got.field("content-length").is_some(), "{compression:?}");
                assert_eq!(counted(&proxy), [0; 4]);
            }
        })
        .await;
}

/// The gateway's own answers are never compressed, nor say anything of it.
#[tokio::test]
async fn the_gateways_own_answer_is_not_compressed() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // Nothing listens there once it is dropped.
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream = socket.local_addr().unwrap();
            drop(socket);
            let config = compressing(everything_config(upstream), "{ min_length: 0 }");
            let (front, proxy) = serving_over(Over::H1, config).await;
            let got = asked(Over::H1, front, "GET", GZIP).await;
            assert_eq!(got.status, 502);
            assert_eq!(got.field("vary"), None);
            assert_eq!(got.field("content-encoding"), None);
            assert_eq!(counted(&proxy), [0; 4]);
        })
        .await;
}

/// An HTTP/1.0 client is sent nothing compressed: only its connection's closing could tell
/// it where the body ends.
#[tokio::test]
async fn an_http10_client_is_answered_uncompressed() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = saying(json_answer("")).await;
            let config = compressing(everything_config(upstream), "{}");
            let (front, _) = serving_over(Over::H1, config).await;
            let request = b"GET / HTTP/1.0\r\nhost: a.test\r\naccept-encoding: gzip\r\n\r\n";
            let got = h1_got(h1_answer(front, request).await.as_bytes(), "GET");
            assert_eq!(got.body, json().as_bytes());
            assert_eq!(got.field("content-encoding"), None);
            assert_eq!(got.field("vary"), Some("Accept-Encoding"));
        })
        .await;
}

/// A request another site may have had a browser make, with its user's cookies, is answered
/// uncompressed over each protocol, so that the answer's size tells the site nothing (BREACH);
/// the same without them, or from the site's own page, is compressed.
#[tokio::test]
async fn what_another_site_asks_for_with_cookies_is_not_compressed() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = saying(json_answer("")).await;
            for over in EACH {
                let config = compressing(everything_config(upstream), "{}");
                let (front, proxy) = serving_over(over, config).await;
                let cookie = ("cookie", "session=1");
                let cases = [
                    (vec![("sec-fetch-site", "cross-site"), cookie], None),
                    (vec![("sec-fetch-site", "cross-site")], Some("gzip")),
                    (
                        vec![("sec-fetch-site", "same-origin"), cookie],
                        Some("gzip"),
                    ),
                    (vec![cookie], Some("gzip")),
                ];
                for (fields, coding) in cases {
                    let fields = [GZIP, &fields[..]].concat();
                    let got = asked(over, front, "GET", &fields).await;
                    assert_eq!(got.field("content-encoding"), coding, "{over:?} {fields:?}");
                    assert_eq!(got.field("vary"), Some("Accept-Encoding"));
                    if coding.is_none() {
                        assert_eq!(got.body, json().as_bytes(), "{over:?}");
                    }
                }
                assert_eq!(counted(&proxy)[..2], [3, 0], "{over:?}");
            }
        })
        .await;
}

/// The client's `Accept-Encoding` is what counts, though the rule keeps it from the backend.
#[tokio::test]
async fn a_rule_may_keep_the_backend_from_compressing() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, heard) = saying(json_answer("")).await;
            let mut config = compressing(everything_config(upstream), "{}");
            config.routes[0].rules[0].filters = serde_saphyr::from_str(
                "[{ type: request_header_modifier, remove: [accept-encoding] }]",
            )
            .unwrap();
            let (front, _) = serving_over(Over::H1, config).await;
            let got = asked(Over::H1, front, "GET", GZIP).await;
            assert_eq!(got.unzipped(), json().as_bytes());
            assert!(!heard.borrow()[0].contains("accept-encoding"));
        })
        .await;
}

/// An HTTP/2 upstream's answer is compressed as an HTTP/1 one's is, and its trailers follow
/// the body to a client that can have them.
#[tokio::test]
async fn trailers_follow_a_compressed_body() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let script: Script = Rc::new(|_request, mut respond| {
                Box::pin(async move {
                    let head = Response::builder()
                        .header("content-type", "text/plain; charset=utf-8")
                        .body(())
                        .unwrap();
                    let mut sending = respond.send_response(head, false).unwrap();
                    sending.send_data(Bytes::from(json()), false).unwrap();
                    let mut trailers = HeaderMap::new();
                    trailers.insert("x-sum", HeaderValue::from_static("7"));
                    sending.send_trailers(trailers).unwrap();
                })
            });
            let upstream = scripted_h2_upstream(script).await;
            for over in [Over::H2, Over::H3] {
                let mut config = compressing(everything_config(upstream), "{}");
                config.upstreams.get_mut("up").unwrap().protocol = UpstreamProtocol::Http2;
                let (front, _) = serving_over(over, config).await;
                let got = asked(over, front, "GET", GZIP).await;
                assert_eq!(got.field("content-encoding"), Some("gzip"), "{over:?}");
                assert_eq!(got.unzipped(), json().as_bytes(), "{over:?}");
                assert_eq!(got.trailers.unwrap()["x-sum"], "7", "{over:?}");
            }
        })
        .await;
}

/// A WebSocket handshake's answer is left alone, a refusal with a body of its own among them:
/// what follows it may be the connection itself.
#[tokio::test]
async fn a_websocket_handshakes_answer_is_not_compressed() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let refusal = String::from_utf8(json_answer("")).unwrap();
            let refusal = refusal.replacen("200 OK", "403 Forbidden", 1);
            let (upstream, _) = saying(refusal.into_bytes()).await;
            let config = compressing(everything_config(upstream), "{}");
            let (front, _) = serving_over(Over::H1, config).await;
            let request = b"GET / HTTP/1.1\r\nhost: a.test\r\nupgrade: websocket\r\n\
                            connection: upgrade\r\nsec-websocket-version: 13\r\n\
                            sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                            accept-encoding: gzip\r\n\r\n";
            let mut stream = TcpStream::connect(front).await.unwrap();
            stream.write_all(request).await.unwrap();
            let mut answer = Vec::new();
            // Its connection may be kept: read until all of it has come.
            within(async {
                while !answer.ends_with(json().as_bytes()) {
                    assert!(stream.read_buf(&mut answer).await.unwrap() > 0, "cut");
                }
            })
            .await;
            let got = h1_got(&answer, "GET");
            assert_eq!(got.status, 403);
            assert_eq!(got.field("content-encoding"), None);
        })
        .await;
}

/// An answer of no body at all has nothing to compress, and is not made to have, whether its
/// length says so or, over HTTP/2, its head ends it.
#[tokio::test]
async fn an_answer_with_no_body_is_not_compressed() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let empty = "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 0\r\n\
                         connection: close\r\n\r\n";
            let (stating, _) = saying(empty.into()).await;
            let script: Script = Rc::new(|_request, mut respond| {
                Box::pin(async move {
                    let head = Response::builder()
                        .header("content-type", "text/plain")
                        .body(())
                        .unwrap();
                    let _ended = respond.send_response(head, true).unwrap();
                })
            });
            let ending = scripted_h2_upstream(script).await;
            for (upstream, protocol) in [
                (stating, UpstreamProtocol::Http1),
                (ending, UpstreamProtocol::Http2),
            ] {
                let mut config = compressing(everything_config(upstream), "{ min_length: 0 }");
                config.upstreams.get_mut("up").unwrap().protocol = protocol;
                let (front, proxy) = serving_over(Over::H1, config).await;
                let got = asked(Over::H1, front, "GET", GZIP).await;
                assert_eq!(got.status, 200, "{protocol:?}");
                assert_eq!(got.field("content-encoding"), None, "{protocol:?}");
                assert!(got.body.is_empty(), "{protocol:?}");
                assert_eq!(counted(&proxy), [0; 4], "{protocol:?}");
            }
        })
        .await;
}

/// A gRPC call's answer is not compressed as a whole, even one its backend gave in place of
/// gRPC's own: its rule's compression is for the rest of its requests.
#[tokio::test]
async fn a_grpc_calls_answer_is_not_compressed() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let script: Script = Rc::new(|_request, mut respond| {
                Box::pin(async move {
                    let head = Response::builder()
                        .header("content-type", "application/json")
                        .body(())
                        .unwrap();
                    let mut sending = respond.send_response(head, false).unwrap();
                    sending.send_data(Bytes::from(json()), true).unwrap();
                })
            });
            let upstream = scripted_h2_upstream(script).await;
            let mut config = compressing(everything_config(upstream), "{}");
            config.upstreams.get_mut("up").unwrap().protocol = UpstreamProtocol::Http2;
            let (front, _) = serving_over(Over::H2, config).await;
            let mut fields = GZIP.to_vec();
            fields.extend([("content-type", "application/grpc"), ("te", "trailers")]);
            let got = asked(Over::H2, front, "POST", &fields).await;
            assert_eq!(got.body, json().as_bytes());
            assert_eq!(got.field("content-encoding"), None);
        })
        .await;
}

/// A backend that pauses holds nothing up: what it said before is with the client, to be
/// read, before it goes on.
#[tokio::test]
async fn what_came_before_a_pause_reaches_the_client_in_it() {
    const FIRST: &[u8] =
        b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\nconnection: close\r\n\r\n\
                           the first of it, ";
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            for over in EACH {
                let (open, gate) = tokio::sync::oneshot::channel();
                let upstream = gated_upstream(FIRST, gate, b"and the rest").await;
                let config = compressing(everything_config(upstream), "{}");
                let (front, _) = serving_over(over, config).await;
                // Whether `body` so far reads as what came first.
                let first = |body: &[u8]| {
                    let mut reader = Reader::new(Coding::Gzip);
                    reader.read(body);
                    reader.body == b"the first of it, "
                };
                match over {
                    Over::H1 => {
                        let mut stream = TcpStream::connect(front).await.unwrap();
                        let request =
                            b"GET / HTTP/1.1\r\nhost: a.test\r\naccept-encoding: gzip\r\n\
                                        connection: close\r\n\r\n";
                        stream.write_all(request).await.unwrap();
                        let mut came = Vec::new();
                        within(async {
                            loop {
                                stream.read_buf(&mut came).await.unwrap();
                                let end = came.windows(4).position(|four| four == b"\r\n\r\n");
                                if end.is_some_and(|end| first(&unchunked(&came[end + 4..]).0)) {
                                    break;
                                }
                            }
                        })
                        .await;
                    }
                    Over::H2 => {
                        let mut send =
                            h2_library_client(front, &::h2::client::Builder::new()).await;
                        let request = Request::get("http://a.test/")
                            .header("accept-encoding", "gzip")
                            .body(())
                            .unwrap();
                        let (answer, _) = send.send_request(request, true).unwrap();
                        let mut body = within(answer).await.unwrap().into_body();
                        let data = within(body.data()).await.unwrap().unwrap();
                        assert!(first(&data));
                    }
                    Over::H3 => {
                        let mut client = H3Client::connect(front, "a.test").await;
                        let mut request = crate::downstream::h3::testing::get("a.test", "/");
                        request.push(("accept-encoding", "gzip"));
                        let id = client.request(&request, true);
                        client
                            .until(|client| {
                                client
                                    .answers
                                    .get(&id)
                                    .is_some_and(|answer| first(&answer.body))
                            })
                            .await;
                    }
                }
                // Not until now.
                open.send(()).unwrap();
            }
        })
        .await;
}

/// An answer its upstream cuts short is cut short to its client too, over each protocol,
/// and never ended as gzip ends: what came of it does not pass for the whole.
#[tokio::test]
async fn an_answer_cut_short_is_not_ended() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            for over in EACH {
                let mut answer = json_answer("");
                answer.truncate(answer.len() - 100);
                // Once its head has come: a client whose connection is reset may lose what it
                // has not read.
                let cut = Rc::new(tokio::sync::Notify::new());
                let upstream = stopping_after(answer, Rc::clone(&cut)).await;
                let config = compressing(everything_config(upstream), "{}");
                let (front, proxy) = serving_over(over, config).await;
                let got = asked_noting(over, front, "GET", GZIP, || cut.notify_one()).await;
                assert_eq!(got.field("content-encoding"), Some("gzip"), "{over:?}");
                assert!(!got.whole, "{over:?}: passed for whole");
                let mut reader = Reader::new(Coding::Gzip);
                reader.read(&got.body);
                assert!(!reader.ended, "{over:?}: ended");
                let failed = "edgerush_upstream_body_failures_total{upstream=\"up\"} 1";
                let scrape = proxy.metrics();
                assert!(scrape.lines().any(|line| line == failed), "{over:?}");
            }
        })
        .await;
}

/// A worker with no room for another compressor sends the answer as it came, and counts it:
/// no request fails for want of one. Once there is room again, the next is compressed.
#[tokio::test]
async fn an_answer_there_is_no_room_to_compress_goes_as_it_came() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = saying(json_answer("etag: \"v1\"\r\n")).await;
            let config = compressing(everything_config(upstream), "{}");
            let proxy = Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap();
            let limits = H1Limits {
                storage: 4 << 20,
                ..H1Limits::default()
            };
            let worker = Worker::with_deadlines(Arc::new(proxy), limits, SHORT);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _serving = serving(&worker, socket);

            let storage = Rc::clone(worker.blocks.borrow().storage());
            let others = storage.reserve_compressor(2 << 20).unwrap();
            let got = asked(Over::H1, front, "GET", GZIP).await;
            assert_eq!(got.status, 200);
            assert_eq!(got.body, json().as_bytes());
            assert_eq!(got.field("content-encoding"), None);
            assert_eq!(got.field("vary"), Some("Accept-Encoding"));
            assert_eq!(got.field("etag"), Some("\"v1\""));
            assert_eq!(counted(worker.proxy()), [0, 1, 0, 0]);

            drop(others);
            let got = asked(Over::H1, front, "GET", GZIP).await;
            assert_eq!(got.unzipped(), json().as_bytes());
            assert_eq!(counted(worker.proxy())[..2], [1, 1]);
        })
        .await;
}

/// A listener that logs says of each answer its rule would have had compressed what became
/// of it, and of one that was what it came to before; of any other, nothing.
#[tokio::test]
async fn the_access_log_says_what_was_compressed() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = saying(json_answer("")).await;
            let config = compressing(everything_config(upstream), "{}");
            let logged = recording("compressed", config).await;
            let coded = asked(Over::H1, logged.front, "GET", GZIP).await;
            let _plain = asked(Over::H1, logged.front, "GET", &[]).await;
            let _head = asked(Over::H1, logged.front, "HEAD", GZIP).await;
            // And one there is no room for: others hold all that compressors may.
            let storage = Rc::clone(logged.worker.blocks.borrow().storage());
            let mut others = Vec::new();
            while let Ok(charge) = storage.reserve_compressor(256 << 10) {
                others.push(charge);
            }
            let _plain = asked(Over::H1, logged.front, "GET", GZIP).await;
            let records = logged.records(4).await;
            let said = |at: usize| {
                let record = &records[at];
                assert_eq!(record["status"], 200, "{record}");
                (
                    record["compression"].as_str(),
                    record["bytes_uncompressed"].as_u64(),
                    usize::try_from(record["bytes_out"].as_u64().unwrap()).unwrap(),
                )
            };
            let whole = json().len();
            let before = u64::try_from(whole).unwrap();
            assert_eq!(said(0), (Some("gzip"), Some(before), coded.body.len()));
            assert_eq!(said(1), (None, None, whole));
            assert_eq!(said(2), (None, None, 0));
            assert_eq!(said(3), (Some("no_room"), None, whole));
        })
        .await;
}

/// A large answer to a client that takes it slowly is held back as any other is: what the
/// worker holds for it stays small, and comes back once it has gone.
#[tokio::test]
async fn a_large_answer_to_a_slow_client_is_held_back() {
    // Some three times what the sockets between take in; the tests' unoptimised compressor
    // does 2 MB a second.
    const SIZE: usize = 8 << 20;
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // Of what does not compress, so that as much goes out as comes in.
            let mut state = 1_u32;
            let noise: Vec<u8> = std::iter::repeat_with(|| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                state.to_be_bytes()[0]
            })
            .take(SIZE)
            .collect();
            let mut answer = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {SIZE}\r\n\
                 connection: close\r\n\r\n"
            )
            .into_bytes();
            answer.extend_from_slice(&noise);
            let (upstream, _) = saying(answer).await;
            let config = compressing(everything_config(upstream), "{}");
            let (front, worker) = serving_config(&config).await;
            let storage = Rc::clone(worker.blocks.borrow().storage());

            let mut stream = TcpStream::connect(front).await.unwrap();
            let request = b"GET / HTTP/1.1\r\nhost: a.test\r\naccept-encoding: gzip\r\n\
                            connection: close\r\n\r\n";
            stream.write_all(request).await.unwrap();
            // Taking nothing: it stops, with the compressor and little else held.
            let read = || counted(worker.proxy())[2];
            let mut before = 0;
            within(async {
                loop {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    if read() > 0 && read() == before {
                        break;
                    }
                    before = read();
                }
            })
            .await;
            assert!(before < u64::try_from(SIZE).unwrap(), "all of it taken");
            assert!(storage.used() < 4 << 20, "{} held", storage.used());

            let mut answer = Vec::new();
            within(stream.read_to_end(&mut answer)).await.unwrap();
            let got = h1_got(&answer, "GET");
            assert!(got.whole);
            assert!(got.unzipped() == noise, "not what was sent");
            until(|| storage.used() < 1 << 18).await;
        })
        .await;
}
