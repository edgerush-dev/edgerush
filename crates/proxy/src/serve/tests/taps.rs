//! Requests shown to someone watching, over real sockets ([08 §4] in the docs).
//!
//! [08 §4]: ../../../../../docs/08-observability.md

use super::access_logs::{drained, recording_h3, talking_websocket_backend, websocket_to};
use super::*;
use crate::serve::tapped::KEPT;
use crate::serve::{TapRefused, Watching};
use edgerush_tap::{Ask, Word};
use serde_json::Value;

/// The next `count` lines a tap is shown.
async fn shown(watching: &mut Watching, count: usize) -> Vec<Value> {
    let mut lines = Vec::new();
    for _ in 0..count {
        let line = within(watching.line()).await;
        assert!(line.ends_with(b"\n"));
        lines.push(serde_json::from_slice(&line).unwrap());
    }
    lines
}

/// That a tap has nothing more to show, once every request sent has been answered.
async fn no_more(watching: &mut Watching) {
    let more = tokio::time::timeout(Duration::from_millis(100), watching.line()).await;
    if let Ok(line) = more {
        panic!("{}", String::from_utf8_lossy(&line));
    }
}

/// What `line` says of the header `name` in `which`: its value, `Null` for one hidden.
fn header(line: &Value, which: &str, name: &str) -> Option<Value> {
    let fields = line.get(which)?.as_array()?;
    let field = fields.iter().find(|field| field["name"] == name)?;
    assert_ne!(field.get("value").is_some(), field.get("bytes").is_some());
    Some(field.get("value").cloned().unwrap_or(Value::Null))
}

fn asking(change: impl FnOnce(&mut Ask)) -> Ask {
    let mut ask = Ask::default();
    change(&mut ask);
    ask
}

fn get(path: &str, fields: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nhost: example.test\r\nconnection: close\r\n{fields}\r\n")
        .into_bytes()
}

/// An HTTP/1 upstream that answers every request `answer`, as it is written, and then holds
/// the connection open, so that an answer that breaks off breaks on what it says.
async fn answering(answer: &'static [u8]) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let _accepting = tokio::task::spawn_local(async move {
        while let Ok((mut stream, _)) = socket.accept().await {
            let _answering = tokio::task::spawn_local(async move {
                let mut seen = Vec::new();
                while let Ok(byte) = stream.read_u8().await {
                    seen.push(byte);
                    if seen.ends_with(b"\r\n\r\n") {
                        seen.clear();
                        let _said = stream.write_all(answer).await;
                    }
                }
            });
        }
    });
    address
}

/// A request of a listener that logs nothing is shown as it came and its answer as it went,
/// with what may be a secret hidden: the gateway's own `X-Request-ID` is not the client's
/// to have sent, and is on the answer.
#[tokio::test]
async fn an_http1_request_is_shown_as_it_came_and_its_answer_as_it_went() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, heads) =
                recording_upstream("200 OK\r\nx-secret: s3cret\r\nserver: backend");
            let (front, worker) =
                serving_swept(compile(&everything_config(upstream)).unwrap()).await;
            let mut watching = worker.proxy.tap(&Ask::default()).unwrap();
            assert!(!watching.is_route_unknown());
            let sent = "authorization: Bearer hunter2\r\nx-tenant: acme\r\naccept: a/b\r\n";
            let answer = h1_answer(front, &get("/a/ok?sig=9f8a", sent)).await;
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
            let line = &shown(&mut watching, 1).await[0];
            assert_eq!(line["path"], "/a/ok?sig=<hidden, 4 bytes>");
            assert_eq!(line["route"], "everything");
            assert_eq!(line["status"], 200);
            assert_eq!(line["endpoint"], upstream.to_string());
            let request = |name| header(line, "request_headers", name);
            assert_eq!(request("accept"), Some("a/b".into()));
            assert_eq!(request("host"), Some("example.test".into()));
            assert_eq!(request("connection"), Some("close".into()));
            assert_eq!(request("authorization"), Some(Value::Null));
            assert_eq!(request("x-tenant"), Some(Value::Null));
            assert_eq!(request("x-request-id"), None, "{line}");
            let response = |name| header(line, "response_headers", name);
            assert_eq!(response("server"), Some("backend".into()));
            assert_eq!(response("x-secret"), Some(Value::Null));
            assert_eq!(response("x-request-id"), Some(line["id"].clone()));
            let written = line.to_string();
            for secret in ["hunter2", "acme", "s3cret", "9f8a"] {
                assert!(!written.contains(secret), "{secret}: {written}");
            }
            // The backend is sent what it would be with nobody watching.
            assert!(heads.borrow()[0].contains("hunter2"));
            assert_eq!(watching.skipped(), None);
        })
        .await;
}

/// That `line` is of a request of `protocol` for a path with the query `b=c`, sent with the
/// fields of [`COMMON`].
fn is_shown_over(line: &Value, protocol: &str) {
    assert_eq!(line["protocol"], protocol);
    assert_eq!(line["status"], 200, "{line}");
    let path = line["path"].as_str().unwrap();
    assert!(path.ends_with("?b=<hidden, 1 byte>"), "{path}");
    assert_eq!(
        header(line, "request_headers", "accept"),
        Some("a/b".into())
    );
    assert_eq!(header(line, "request_headers", "cookie"), Some(Value::Null));
    assert!(
        header(line, "response_headers", "x-request-id").is_some(),
        "{line}"
    );
    assert!(!line.to_string().contains("hunter2"));
}

const COMMON: [(&str, &str); 2] = [("accept", "a/b"), ("cookie", "session=hunter2")];

/// The same over HTTP/2, whose fields come and go another way.
#[tokio::test]
async fn an_http2_request_is_shown() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let upstream = answering(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;
            let (front, worker) =
                serving_swept(compile(&everything_config(upstream)).unwrap()).await;
            let mut watching = worker.proxy.tap(&Ask::default()).unwrap();
            let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;
            let mut request = Request::get("http://example.test/a/ok?b=c");
            for (name, value) in COMMON {
                request = request.header(name, value);
            }
            let request = request.body(()).unwrap();
            let (answer, _) = send.send_request(request, true).unwrap();
            assert_eq!(drained(answer).await, StatusCode::OK);
            is_shown_over(&shown(&mut watching, 1).await[0], "2");
        })
        .await;
}

/// And over HTTP/3.
#[tokio::test]
async fn an_http3_request_is_shown() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::{Client, get};
            let (upstream, _) = counting_upstream().await;
            let http3 = edgerush_config::Http3 {
                alt_svc_max_age: 60,
                force_retry: false,
            };
            let served = recording_h3("tap-h3", h3_config(upstream, http3)).await;
            let mut watching = served.worker.proxy.tap(&Ask::default()).unwrap();
            let mut client = Client::connect(served.front, "a.test").await;
            let mut fields = get("a.test", "/x?b=c");
            fields.extend(COMMON);
            let id = client.request(&fields, true);
            let answer = within(client.answer(id)).await;
            assert_eq!(answer.final_status(), Some("200"));
            is_shown_over(&shown(&mut watching, 1).await[0], "3");
        })
        .await;
}

/// Once its watcher lets go of it a tap is over: nothing is looked at for it, and nothing
/// that was kept for it stays.
#[tokio::test]
async fn a_tap_ends_as_its_watcher_lets_go_and_nothing_is_kept_after() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, held) = scripted_upstream().await;
            let (front, worker) =
                serving_swept(compile(&everything_config(upstream)).unwrap()).await;
            assert!(!worker.proxy.taps.on());
            let watching = worker.proxy.tap(&Ask::default()).unwrap();
            assert!(worker.proxy.taps.on());
            let client = held_request(front, &held).await;
            assert!(worker.keeping.0.get() > 0, "its headers are not counted");
            drop(watching);
            assert!(!worker.proxy.taps.on());
            drop(client);
            until(|| worker.keeping.0.get() == 0).await;
            let answer = h1_answer(front, &get("/a/ok", "")).await;
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
            assert_eq!(worker.keeping.0.get(), 0);
        })
        .await;
}

/// Sends a request the upstream holds, and gives back its connection once it is there.
async fn held_request(front: SocketAddr, held: &RefCell<Vec<TcpStream>>) -> TcpStream {
    let before = held.borrow().len();
    let mut client = TcpStream::connect(front).await.unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut client, &get("/a/held", ""))
        .await
        .unwrap();
    until(|| held.borrow().len() > before).await;
    client
}

/// What a tap will not show is not kept for it while the request is served: one of another
/// route, and any that comes once the tap has shown its most for the second, which is what
/// bounds the cost of a tap on a busy route.
#[tokio::test]
async fn nothing_is_kept_of_a_request_that_will_not_be_shown() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, held) = scripted_upstream().await;
            let (front, worker) =
                serving_swept(compile(&everything_config(upstream)).unwrap()).await;
            let another = worker
                .proxy
                .tap(&asking(|ask| ask.route = Some("another".to_owned())))
                .unwrap();
            let _client = held_request(front, &held).await;
            assert_eq!(worker.keeping.0.get(), 0, "of another route");
            drop(another);
            // Only a try that is over within the tap's first second says anything.
            for _ in 0..20 {
                let began = Instant::now();
                let mut watching = worker
                    .proxy
                    .tap(&asking(|ask| ask.max_per_second = 1))
                    .unwrap();
                let _served = h1_answer(front, &get("/a/ok", "")).await;
                let _line = shown(&mut watching, 1).await;
                let _client = held_request(front, &held).await;
                let kept = worker.keeping.0.get();
                if began.elapsed() < Duration::from_secs(1) {
                    assert_eq!(kept, 0, "past the rate");
                    return;
                }
            }
            panic!("no try took under a second");
        })
        .await;
}

/// `everything_config` with an API key asked under `/keyed`, by a route of its own.
fn keyed(upstream: SocketAddr) -> Config {
    let yaml = format!(
        r#"
listeners:
  web: {{ address: "127.0.0.1:0", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: ["127.0.0.0/8"], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: httproute/shop/keyed/web
    listeners: [web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules:
      - matches: [{{ path: {{ prefix: /keyed }} }}]
        auth: {{ api_key: {{ keys: shop, header: x-shop-key }} }}
        forward: {{ backends: [{{ upstream: up, weight: 1 }}] }}
  - name: httproute/shop/open/web
    listeners: [web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules:
      - matches: [{{ path: {{ prefix: /open }} }}]
        forward: {{ backends: [{{ upstream: up, weight: 1 }}] }}
upstreams:
  up: {{ load_balancer: p2c, endpoints: {{ listed: ["{upstream}"] }} }}
"#
    );
    let mut config: Config = serde_saphyr::from_str(&yaml).unwrap();
    config.api_keys.insert(
        "shop".to_owned(),
        crate::api_key::line("partner", "partner-key-0123456789"),
    );
    config
}

/// Each filter leaves the requests it does not take; a request its route's auth refused is
/// its route's, and one no route takes is shown to a tap that asks for none.
#[tokio::test]
async fn a_tap_is_shown_only_what_its_filters_take() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _held) = scripted_upstream().await;
            let (front, worker) = serving_swept(compile(&keyed(upstream)).unwrap()).await;
            let tap = |change: fn(&mut Ask)| worker.proxy.tap(&asking(change)).unwrap();
            let mut route = tap(|ask| ask.route = Some("httproute/shop/keyed".to_owned()));
            let mut path = tap(|ask| ask.path = Some("/open".to_owned()));
            let mut status = tap(|ask| ask.status = Some("4xx".parse().unwrap()));
            let mut client = tap(|ask| ask.client = Some("192.0.2.0/24".to_owned()));
            for (path, fields, status) in [
                ("/keyed/ok", "x-shop-key: partner-key-0123456789\r\n", 200),
                ("/keyed/ok", "x-shop-key: wrong\r\n", 401),
                ("/open/ok", "x-forwarded-for: 192.0.2.7\r\n", 200),
                ("/nowhere", "", 404),
            ] {
                let answer = h1_answer(front, &get(path, fields)).await;
                assert!(
                    answer.starts_with(&format!("HTTP/1.1 {status}")),
                    "{answer}"
                );
            }
            let seen = |lines: Vec<Value>| -> Vec<(String, u64)> {
                lines
                    .iter()
                    .map(|line| {
                        let path = line["path"].as_str().unwrap().to_owned();
                        (path, line["status"].as_u64().unwrap())
                    })
                    .collect()
            };
            let of = |path: &str, status| (path.to_owned(), status);
            assert_eq!(
                seen(shown(&mut route, 2).await),
                [of("/keyed/ok", 200), of("/keyed/ok", 401)]
            );
            assert_eq!(seen(shown(&mut path, 1).await), [of("/open/ok", 200)]);
            assert_eq!(
                seen(shown(&mut status, 2).await),
                [of("/keyed/ok", 401), of("/nowhere", 404)]
            );
            assert_eq!(seen(shown(&mut client, 1).await), [of("/open/ok", 200)]);
            for watching in [&mut route, &mut path, &mut status, &mut client] {
                no_more(watching).await;
                assert_eq!(watching.skipped(), None);
            }
            assert_eq!(worker.keeping.0.get(), 0);
        })
        .await;
}

/// A header the config takes API keys in is hidden from a tap that asked for it, on a
/// request of any route and on an answer; and one a reload makes such a header is hidden
/// from then on, under a tap that goes on.
#[tokio::test]
async fn an_api_keys_header_is_hidden_from_the_reload_that_names_it() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let upstream =
                answering(b"HTTP/1.1 200 OK\r\nx-shop-key: k_echoed\r\ncontent-length: 0\r\n\r\n")
                    .await;
            let mut open = keyed(upstream);
            for route in &mut open.routes {
                route.rules[0].auth = None;
            }
            let (front, worker) = serving_swept(compile(&open).unwrap()).await;
            let mut watching = worker
                .proxy
                .tap(&asking(|ask| {
                    ask.show_headers = vec!["X-Shop-Key".to_owned()]
                }))
                .unwrap();
            let request = get("/open/ok", "X-Shop-Key: k_93\r\n");
            let mut seen = Vec::new();
            for reload in [None, Some(keyed(upstream))] {
                if let Some(config) = reload {
                    worker.proxy.reload(compile(&config).unwrap()).unwrap();
                }
                let answer = h1_answer(front, &request).await;
                assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
                let line = shown(&mut watching, 1).await.remove(0);
                seen.push((
                    header(&line, "request_headers", "x-shop-key").unwrap(),
                    header(&line, "response_headers", "x-shop-key").unwrap(),
                ));
            }
            assert_eq!(
                seen,
                [
                    ("k_93".into(), "k_echoed".into()),
                    (Value::Null, Value::Null)
                ]
            );
            // Asked for under the config that takes keys in it, it is refused; and under one
            // whose keys cannot be read, as its clients send theirs all the same.
            let mut broken = keyed(upstream);
            for route in &mut broken.routes {
                let auth = route.rules[0].auth.as_ref();
                route.rules[0].auth = auth.map(|auth| auth.invalidated("its Secret is gone"));
            }
            for reload in [None, Some(broken)] {
                if let Some(config) = reload {
                    worker.proxy.reload(compile(&config).unwrap()).unwrap();
                }
                let asked = asking(|ask| ask.show_headers = vec!["X-Shop-Key".to_owned()]);
                assert_eq!(
                    worker.proxy.tap(&asked).unwrap_err().to_string(),
                    "X-Shop-Key carries credentials, which are never shown"
                );
            }
            let refused = get("/keyed/ok", "X-Shop-Key: k_93\r\n");
            let answer = h1_answer(front, &refused).await;
            assert!(answer.starts_with("HTTP/1.1 500"), "{answer}");
            let line = shown(&mut watching, 1).await.remove(0);
            assert_eq!(
                header(&line, "request_headers", "x-shop-key"),
                Some(Value::Null)
            );
        })
        .await;
}

/// A tap for a route the config does not have says so, and is shown its requests once a
/// reload brings it.
#[tokio::test]
async fn a_tap_waits_for_a_route_a_reload_brings() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _held) = scripted_upstream().await;
            let (front, worker) =
                serving_swept(compile(&everything_config(upstream)).unwrap()).await;
            let mut watching = worker
                .proxy
                .tap(&asking(|ask| {
                    ask.route = Some("httproute/shop/open".to_owned())
                }))
                .unwrap();
            assert!(watching.is_route_unknown());
            let _before = h1_answer(front, &get("/open/ok", "")).await;
            worker
                .proxy
                .reload(compile(&keyed(upstream)).unwrap())
                .unwrap();
            let _after = h1_answer(front, &get("/open/ok", "")).await;
            let line = &shown(&mut watching, 1).await[0];
            assert_eq!(line["route"], "httproute/shop/open/web");
            no_more(&mut watching).await;
        })
        .await;
}

/// Four taps at most; one let go of makes room for another.
#[tokio::test]
async fn a_fifth_tap_is_refused_until_one_ends() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _held) = scripted_upstream().await;
            let (_front, worker) =
                serving_swept(compile(&everything_config(upstream)).unwrap()).await;
            let mut taps: Vec<Watching> = (0..4)
                .map(|_| worker.proxy.tap(&Ask::default()).unwrap())
                .collect();
            assert_eq!(
                worker.proxy.tap(&Ask::default()).unwrap_err(),
                TapRefused::Full
            );
            drop(taps.pop());
            let _fourth = worker.proxy.tap(&Ask::default()).unwrap();
            let refused = worker.proxy.tap(&asking(|ask| ask.max_per_second = 0));
            assert!(matches!(refused, Err(TapRefused::Ask(_))));
        })
        .await;
}

/// Past its most a second a tap is shown no more, nothing is kept for it, and what it was
/// not shown is counted; every request is served.
#[tokio::test]
async fn requests_past_the_rate_are_served_and_counted() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _held) = scripted_upstream().await;
            let (front, worker) =
                serving_swept(compile(&everything_config(upstream)).unwrap()).await;
            let mut watching = worker
                .proxy
                .tap(&asking(|ask| ask.max_per_second = 2))
                .unwrap();
            for _ in 0..12 {
                let answer = h1_answer(front, &get("/a/ok", "")).await;
                assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
            }
            let mut seen = 0;
            while let Ok(_line) =
                tokio::time::timeout(Duration::from_millis(100), watching.line()).await
            {
                seen += 1;
            }
            let Some(Word::Skipped {
                over_rate,
                no_room: 0,
                slow: 0,
            }) = watching.skipped()
            else {
                panic!("none counted past the rate, {seen} shown");
            };
            // However many seconds the twelve took, two in each at most.
            assert_eq!(seen + over_rate, 12);
            assert!(seen >= 2 && over_rate > 0, "{seen} shown");
            assert_eq!(watching.skipped(), None, "counted twice");
        })
        .await;
}

/// A worker with no room to keep a request's headers serves it all the same, shows nothing
/// of it and counts it.
#[tokio::test]
async fn a_request_there_is_no_room_for_is_served_and_counted() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, held) = scripted_upstream().await;
            let (front, worker) =
                serving_swept(compile(&everything_config(upstream)).unwrap()).await;
            let mut watching = worker.proxy.tap(&Ask::default()).unwrap();
            worker.keeping.0.set(KEPT);
            let answer = h1_answer(front, &get("/a/ok", "")).await;
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
            no_more(&mut watching).await;
            let skipped = Word::Skipped {
                over_rate: 0,
                no_room: 1,
                slow: 0,
            };
            assert_eq!(watching.skipped(), Some(skipped));
            assert_eq!(
                worker.keeping.0.get(),
                KEPT,
                "given back what was not taken"
            );
            // Nor while it waits for its answer, before there is one to keep the headers of.
            let _client = held_request(front, &held).await;
            assert_eq!(worker.keeping.0.get(), KEPT, "kept past the bound");
            worker.keeping.0.set(0);
            let _served = h1_answer(front, &get("/a/ok", "")).await;
            assert_eq!(shown(&mut watching, 1).await.len(), 1);
        })
        .await;
}

/// A watcher that takes nothing holds no more than its bound: past it, requests are served
/// and counted, and what waited is still there to take.
#[tokio::test]
async fn a_slow_watcher_is_owed_a_bounded_number_of_lines() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _held) = scripted_upstream().await;
            let (front, worker) =
                serving_swept(compile(&everything_config(upstream)).unwrap()).await;
            let ask = asking(|ask| {
                ask.show_headers = vec!["x-big".to_owned()];
                ask.max_per_second = 10_000;
            });
            let mut watching = worker.proxy.tap(&ask).unwrap();
            let big = format!("x-big: {}\r\n", "b".repeat(12_000));
            let sent = 100;
            for _ in 0..sent {
                let answer = h1_answer(front, &get("/a/ok", &big)).await;
                assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
            }
            let mut waited = 0;
            let mut bytes = 0;
            while let Ok(line) =
                tokio::time::timeout(Duration::from_millis(100), watching.line()).await
            {
                waited += 1;
                bytes += line.len();
            }
            assert!(bytes <= 1024 * 1024, "{bytes}");
            let Some(Word::Skipped { slow, .. }) = watching.skipped() else {
                panic!("none counted, {waited} waited");
            };
            assert_eq!(waited + slow, sent);
            let _served = h1_answer(front, &get("/a/ok", &big)).await;
            assert_eq!(shown(&mut watching, 1).await.len(), 1);
        })
        .await;
}

/// A WebSocket is shown as its handshake is answered, and again at its end.
#[tokio::test]
async fn a_websocket_is_shown_twice() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let upstream = talking_websocket_backend().await;
            let (front, worker) =
                serving_swept(compile(&everything_config(upstream)).unwrap()).await;
            let mut watching = worker.proxy.tap(&Ask::default()).unwrap();
            let mut client = websocket_to(front).await;
            let opened = shown(&mut watching, 1).await.remove(0);
            client.shutdown().await.unwrap();
            let mut rest = Vec::new();
            let _closed = within(client.read_to_end(&mut rest)).await;
            let closed = shown(&mut watching, 1).await.remove(0);
            for (line, kind) in [(opened, "websocket_open"), (closed, "websocket_close")] {
                assert_eq!(line["kind"], kind, "{line}");
                assert_eq!(line["status"], 101);
                let upgrade = header(&line, "request_headers", "upgrade");
                assert_eq!(upgrade, Some("websocket".into()));
                assert!(
                    header(&line, "response_headers", "upgrade").is_some(),
                    "{line}"
                );
            }
            until(|| worker.keeping.0.get() == 0).await;
        })
        .await;
}

/// A head refused before it was a request is shown to a tap that asks for no route or path,
/// with no headers, as nothing was read of it that could be believed.
#[tokio::test]
async fn a_refused_head_is_shown_with_no_headers() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _held) = scripted_upstream().await;
            let (front, worker) =
                serving_swept(compile(&everything_config(upstream)).unwrap()).await;
            let mut every = worker.proxy.tap(&Ask::default()).unwrap();
            let mut route = worker
                .proxy
                .tap(&asking(|ask| ask.route = Some("everything".to_owned())))
                .unwrap();
            let mut path = worker
                .proxy
                .tap(&asking(|ask| ask.path = Some("/".to_owned())))
                .unwrap();
            let twice = "content-length: 1\r\ncontent-length: 1\r\n";
            let answer = h1_answer(front, &get("/a", twice)).await;
            assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
            let line = &shown(&mut every, 1).await[0];
            assert_eq!(line["status"], 400);
            assert_eq!(line["reason"], "repeated_length");
            assert!(line.get("request_headers").is_none(), "{line}");
            assert!(line.get("response_headers").is_none(), "{line}");
            no_more(&mut route).await;
            no_more(&mut path).await;
        })
        .await;
}

/// An answer the server put a 502 in the place of is shown as the 502, without the headers
/// of the answer that did not go.
#[tokio::test]
async fn an_answer_replaced_is_shown_without_the_first_ones_headers() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // Its body is broken from its first byte: a chunk size that is not one.
            let upstream = answering(
                b"HTTP/1.1 200 OK\r\nserver: first\r\ntransfer-encoding: chunked\r\n\r\nZ\r\n",
            )
            .await;
            let (front, worker) =
                serving_swept(compile(&everything_config(upstream)).unwrap()).await;
            let mut watching = worker.proxy.tap(&Ask::default()).unwrap();
            let answer = h1_answer(front, &get("/a", "")).await;
            let line = shown(&mut watching, 1).await.remove(0);
            assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
            assert_eq!(line["status"], 502, "{line}");
            assert_eq!(line["reason"], "upstream_failed");
            assert!(line.get("response_headers").is_none(), "{line}");
            assert!(line.get("request_headers").is_some(), "{line}");
        })
        .await;
}
