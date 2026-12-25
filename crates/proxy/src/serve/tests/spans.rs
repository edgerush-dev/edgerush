//! The spans of sampled requests, as a collector gets them ([08 §3] in the docs), and what
//! becomes of requests and spans when it does not.
//!
//! [08 §3]: ../../../../../docs/08-observability.md

use super::external_auth::auth_service;
use super::tracing::{ALL, NONE, filtered, get, on_one_thread, parent, tracing};
use super::*;
use edgerush_config::Parents;
use edgerush_otlp::reference::{self, ExportRequest, Value};
use std::collections::BTreeMap;

/// How a stand-in collector takes an export.
#[derive(Debug, Clone, Copy)]
enum Takes {
    /// All but this many of its spans.
    AllBut(i64),
    /// Not at all: it answers with this gRPC status.
    Refuses(&'static str),
    /// It never answers.
    Never,
}

type Exports = Rc<RefCell<Vec<ExportRequest>>>;

/// A collector that takes every export as `takes` says, and what it was sent.
async fn collector(takes: Takes) -> (SocketAddr, Exports) {
    let exports = Exports::default();
    let noting = Rc::clone(&exports);
    let script: Script = Rc::new(move |request, mut respond| {
        let noting = Rc::clone(&noting);
        Box::pin(async move {
            assert_eq!(request.method(), Method::POST);
            assert_eq!(request.uri().path(), edgerush_otlp::PATH);
            assert_eq!(request.headers()["content-type"], "application/grpc");
            let mut body = request.into_body();
            let mut read = Vec::new();
            while let Some(Ok(chunk)) = body.data().await {
                let _ = body.flow_control().release_capacity(chunk.len());
                read.extend_from_slice(&chunk);
            }
            let message = edgerush_ext_authz::unframed(&read).unwrap();
            noting.borrow_mut().push(reference::read(message).unwrap());
            let (status, rejected) = match takes {
                Takes::AllBut(rejected) => ("0", rejected),
                Takes::Refuses(status) => (status, 0),
                Takes::Never => return std::future::pending().await,
            };
            let head = Response::builder()
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let Ok(mut sending) = respond.send_response(head, false) else {
                return;
            };
            let message = reference::rejecting(rejected);
            let mut framed = vec![0, 0, 0, 0, u8::try_from(message.len()).unwrap()];
            framed.extend_from_slice(&message);
            let _ = sending.send_data(Bytes::from(framed), false);
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", HeaderValue::from_static(status));
            let _ = sending.send_trailers(trailers);
        })
    });
    (scripted_h2_upstream(script).await, exports)
}

/// `config`, tracing every request to the collector at `collector`.
fn traced_to(config: Config, collector: SocketAddr) -> Config {
    let mut config = tracing(config, ALL, Parents::Obeyed(ALL));
    config.upstreams.get_mut("otel").unwrap().endpoints =
        edgerush_config::Endpoints::Listed(vec![collector]);
    config
}

/// A span as a collector got it.
#[derive(Debug, Clone)]
struct Got {
    span: reference::Span,
    attributes: BTreeMap<String, String>,
}

impl Got {
    fn said(&self, name: &str) -> Option<&str> {
        self.attributes.get(name).map(String::as_str)
    }

    fn failed(&self) -> bool {
        self.span
            .status
            .as_ref()
            .is_some_and(|status| status.code == 2)
    }

    fn is_server(&self) -> bool {
        self.span.kind == 2
    }
}

/// Every span in `exports`, in the order they came.
fn got(exports: &Exports) -> Vec<Got> {
    let exports = exports.borrow();
    let scopes = exports
        .iter()
        .flat_map(|export| &export.resource_spans)
        .flat_map(|resource| &resource.scope_spans);
    scopes
        .flat_map(|scope| &scope.spans)
        .map(|span| Got {
            span: span.clone(),
            attributes: span
                .attributes
                .iter()
                .map(|attribute| {
                    let value = attribute
                        .value
                        .as_ref()
                        .and_then(|value| value.value.clone());
                    let value = match value.unwrap() {
                        Value::Text(text) => text,
                        Value::Number(number) => number.to_string(),
                    };
                    (attribute.key.clone(), value)
                })
                .collect(),
        })
        .collect()
}

/// The spans in `exports` once there are `many`: the request's own, and the rest.
async fn spans(exports: &Exports, many: usize) -> (Got, Vec<Got>) {
    until(|| got(exports).len() >= many).await;
    let mut got = got(exports);
    assert_eq!(got.len(), many, "{got:#?}");
    let at = got.iter().position(Got::is_server).unwrap();
    let server = got.remove(at);
    for client in &got {
        assert_eq!(client.span.kind, 3);
        assert_eq!(client.span.trace_id, server.span.trace_id);
        assert_eq!(client.span.parent_span_id, server.span.span_id);
        assert!(client.span.start_time_unix_nano >= server.span.start_time_unix_nano);
        assert!(client.span.end_time_unix_nano >= client.span.start_time_unix_nano);
    }
    (server, got)
}

fn counted(worker: &Worker, line: &str) -> bool {
    worker.proxy().metrics().contains(&format!("{line}\n"))
}

/// Waits until `worker` has dropped `many` spans for `why`.
async fn dropped(worker: &Worker, why: &str, many: u64) {
    let line = format!("edgerush_trace_spans_dropped_total{{reason=\"{why}\"}} {many}");
    until(|| counted(worker, &line)).await;
}

const SAMPLED: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

/// A sampled request's span says what it was, whose it was and how it went, but for its
/// query; its try's says where it went, and is the span its upstream was told of.
#[tokio::test]
async fn a_sampled_request_has_a_span_and_its_try_another() {
    on_one_thread(async {
        let (upstream, heads) = recording_upstream("200 OK");
        let (at, exports) = collector(Takes::AllBut(0)).await;
        let mut config = traced_to(everything_config(upstream), at);
        config.listeners.get_mut("web").unwrap().request_id =
            Some(edgerush_config::RequestId::Generate);
        let (front, worker) = serving_swept(compile(&config).unwrap()).await;
        let request = format!(
            "GET /a/b?token=secret HTTP/1.1\r\nhost: shop.example.com:8080\r\n\
             connection: close\r\ntraceparent: {SAMPLED}\r\n\r\n"
        );
        let answer = h1_answer(front, request.as_bytes()).await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");

        let (server, tries) = spans(&exports, 2).await;
        assert_eq!(server.span.name, "GET /");
        assert_eq!(
            server.span.trace_id,
            0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736_u128.to_be_bytes()
        );
        assert_eq!(
            server.span.parent_span_id,
            0x00f0_67aa_0ba9_02b7_u64.to_be_bytes()
        );
        assert!(!server.failed());
        for (name, value) in [
            ("http.request.method", "GET"),
            ("url.scheme", "http"),
            ("url.path", "/a/b"),
            ("server.address", "shop.example.com"),
            ("server.port", "8080"),
            ("network.protocol.version", "1.1"),
            ("client.address", "127.0.0.1"),
            ("network.peer.address", "127.0.0.1"),
            ("http.route", "/"),
            ("http.response.status_code", "200"),
            ("edgerush.listener", "web"),
            ("edgerush.route", "everything"),
            ("edgerush.rule", "0"),
            ("edgerush.upstream", "up"),
            ("edgerush.tries", "1"),
        ] {
            assert_eq!(server.said(name), Some(value), "{name}: {server:#?}");
        }
        for name in ["error.type", "edgerush.reason", "url.query"] {
            assert_eq!(server.said(name), None, "{name}: {server:#?}");
        }
        assert!(!format!("{server:?}").contains("secret"));
        let head = heads.borrow()[0].clone();
        let id = head
            .lines()
            .find_map(|line| line.strip_prefix("x-request-id: "));
        assert_eq!(server.said("edgerush.request_id"), id);

        let [tried] = tries.as_slice() else {
            panic!("not one try: {tries:#?}");
        };
        assert_eq!(tried.span.name, "GET");
        assert_eq!(tried.span.span_id, parent(&head).span.bytes());
        assert_eq!(tried.said("server.address"), Some("127.0.0.1"));
        let port = upstream.port().to_string();
        assert_eq!(tried.said("server.port"), Some(port.as_str()));
        assert_eq!(tried.said("http.response.status_code"), Some("200"));
        assert_eq!(tried.said("http.request.resend_count"), None);
        assert_eq!(tried.said("edgerush.upstream"), Some("up"));
        assert!(tried.span.end_time_unix_nano <= server.span.end_time_unix_nano);

        let export = exports.borrow()[0].clone();
        let resource = export.resource_spans[0].resource.as_ref().unwrap();
        assert_eq!(resource.attributes[0].key, "service.name");
        until(|| counted(&worker, "edgerush_trace_spans_sent_total 2")).await;
    })
    .await;
}

/// Each try has its span: one set aside is over before the next begins, and failed.
#[tokio::test]
async fn each_try_says_how_it_went() {
    on_one_thread(async {
        let (upstream, heads) = recording_upstream("503 Service Unavailable");
        let (at, exports) = collector(Takes::AllBut(0)).await;
        let mut config = traced_to(everything_config(upstream), at);
        let forward = config.routes[0].rules[0].forward.as_mut().unwrap();
        forward.retry = Some(retrying(2, &[503], &[], 20));
        let (front, _worker) = serving_swept(compile(&config).unwrap()).await;
        let answer = h1_answer(front, &get("")).await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");

        let (server, tries) = spans(&exports, 3).await;
        assert!(!server.failed());
        assert_eq!(server.said("edgerush.tries"), Some("2"));
        let [first, second] = tries.as_slice() else {
            panic!("not two tries: {tries:#?}");
        };
        let told: Vec<_> = heads
            .borrow()
            .iter()
            .map(|head| parent(head).span.bytes().to_vec())
            .collect();
        assert_eq!(told, [&*first.span.span_id, &*second.span.span_id]);
        assert!(first.failed());
        assert_eq!(first.said("error.type"), Some("503"));
        assert!(!second.failed());
        assert_eq!(second.said("http.request.resend_count"), Some("1"));
        // The backoff between them is neither's.
        assert!(first.span.end_time_unix_nano < second.span.start_time_unix_nano);
    })
    .await;
}

/// A try that never got an answer says why, and so does its request's span.
#[tokio::test]
async fn a_try_nothing_answered_says_why() {
    on_one_thread(async {
        let (_refusing, upstream) = refusing();
        let (at, exports) = collector(Takes::AllBut(0)).await;
        let config = traced_to(everything_config(upstream), at);
        let (front, _worker) = serving_swept(compile(&config).unwrap()).await;
        let answer = h1_answer(front, &get("")).await;
        assert!(answer.starts_with("HTTP/1.1 502 "), "{answer}");
        let (server, tries) = spans(&exports, 2).await;
        assert!(server.failed() && tries[0].failed());
        assert_eq!(server.said("http.response.status_code"), Some("502"));
        assert_eq!(tries[0].said("http.response.status_code"), None);
        assert!(server.said("error.type").is_some());
        assert_eq!(tries[0].said("error.type"), server.said("error.type"));
        assert_eq!(server.said("edgerush.reason"), server.said("error.type"));
    })
    .await;
}

/// A request the gateway answers itself has a span and no try; what is its client's fault
/// did not fail.
#[tokio::test]
async fn a_request_no_route_takes_has_a_span() {
    on_one_thread(async {
        let (upstream, _heads) = recording_upstream("200 OK");
        let (at, exports) = collector(Takes::AllBut(0)).await;
        let mut config = traced_to(everything_config(upstream), at);
        config.routes.clear();
        let (front, _worker) = serving_swept(compile(&config).unwrap()).await;
        let request = b"BREW /a HTTP/1.1\r\nhost: a.test\r\nconnection: close\r\n\r\n";
        let answer = h1_answer(front, request).await;
        assert!(answer.starts_with("HTTP/1.1 404 "), "{answer}");
        let (server, _) = spans(&exports, 1).await;
        assert!(server.span.parent_span_id.is_empty());
        // A client cannot make names of its own.
        assert_eq!(server.span.name, "HTTP");
        assert_eq!(server.said("http.request.method"), Some("_OTHER"));
        assert_eq!(server.said("http.request.method_original"), Some("BREW"));
        assert_eq!(server.said("http.response.status_code"), Some("404"));
        assert_eq!(server.said("edgerush.reason"), Some("no_route"));
        assert_eq!(server.said("error.type"), None);
        assert!(!server.failed());
    })
    .await;
}

/// A mirror's copy and an auth check have spans of their own, those their services are told
/// of; a request not sampled has none at all.
#[tokio::test]
async fn everything_sent_for_a_sampled_request_has_a_span() {
    on_one_thread(async {
        let (upstream, _heads) = recording_upstream("200 OK");
        let (mirror, copied) = recording_upstream("204 No Content");
        let (service, checks) = auth_service(Rc::new(|_: &str| {
            let allow = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
            (Duration::ZERO, allow.to_vec())
        }));
        let (at, exports) = collector(Takes::AllBut(0)).await;
        let mut config = traced_to(everything_config(upstream), at);
        for (name, address) in [("mirror", mirror), ("authz", service)] {
            let mut other = config.upstreams["up"].clone();
            other.endpoints = edgerush_config::Endpoints::Listed(vec![address]);
            config.upstreams.insert(name.to_owned(), other);
        }
        config.routes[0].rules[0].auth = Some(
            serde_saphyr::from_str("{ external: { upstream: authz, protocol: http, http: {} } }")
                .unwrap(),
        );
        let config = filtered(
            config,
            &["{ type: request_mirror, upstream: mirror, fraction: { numerator: 1, denominator: 1 } }"],
        );
        let (front, _worker) = serving_swept(compile(&config).unwrap()).await;
        let unsampled = format!("traceparent: {}0\r\n", &SAMPLED[..SAMPLED.len() - 1]);
        let answer = h1_answer(front, &get(&unsampled)).await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        until(|| copied.borrow().len() == 1).await;
        let answer = h1_answer(front, &get("")).await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");

        // The sampled one's alone.
        let (_, sent) = spans(&exports, 4).await;
        let named = |name: &str| sent.iter().find(|sent| sent.span.name == name).unwrap();
        let (check, copy) = (named("auth check"), named("mirror GET"));
        assert_eq!(check.said("edgerush.upstream"), Some("authz"));
        assert_eq!(check.said("http.response.status_code"), Some("200"));
        assert_eq!(check.span.span_id, parent(&checks.borrow()[1]).span.bytes());
        assert_eq!(copy.said("edgerush.upstream"), Some("mirror"));
        assert_eq!(copy.said("http.response.status_code"), Some("200"));
        assert_eq!(copy.span.span_id, parent(&copied.borrow()[1]).span.bytes());
    })
    .await;
}

/// A rule that keeps `traceparent` from its backend has its requests' spans all the same.
#[tokio::test]
async fn a_backend_told_nothing_is_traced_all_the_same() {
    on_one_thread(async {
        let (upstream, heads) = recording_upstream("200 OK");
        let (at, exports) = collector(Takes::AllBut(0)).await;
        let config = filtered(
            traced_to(everything_config(upstream), at),
            &["{ type: request_header_modifier, remove: [traceparent] }"],
        );
        let (front, _worker) = serving_swept(compile(&config).unwrap()).await;
        let answer = h1_answer(front, &get("")).await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        assert!(!heads.borrow()[0].contains("traceparent"));
        let (_, tries) = spans(&exports, 2).await;
        assert_eq!(tries[0].said("http.response.status_code"), Some("200"));
    })
    .await;
}

/// Whatever becomes of an export, requests are answered as ever, and every span is counted
/// for what became of it.
#[tokio::test]
async fn a_collector_that_fails_costs_its_spans_and_no_request() {
    on_one_thread(async {
        let (_refusing, nobody) = refusing();
        let (refuses, _) = collector(Takes::Refuses("14")).await;
        let (rejects, _) = collector(Takes::AllBut(1)).await;
        for (at, why, many, sent) in [
            (nobody, "failed", 2, 0),
            (refuses, "failed", 2, 0),
            (rejects, "rejected", 1, 1),
        ] {
            let (upstream, _heads) = recording_upstream("200 OK");
            let config = traced_to(everything_config(upstream), at);
            let (front, worker) = serving_swept(compile(&config).unwrap()).await;
            let answer = h1_answer(front, &get("")).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            dropped(&worker, why, many).await;
            assert!(counted(
                &worker,
                &format!("edgerush_trace_spans_sent_total {sent}")
            ));
        }
    })
    .await;
}

/// While a collector that never answers holds an export, the next batch fills to its bound
/// and no further: what finds no room is dropped, what is held is charged to the worker's
/// storage, and requests are answered.
#[tokio::test]
async fn a_collector_that_stalls_is_held_to_a_bound() {
    on_one_thread(async {
        let (upstream, _heads) = recording_upstream("200 OK");
        let (at, exports) = collector(Takes::Never).await;
        let config = traced_to(everything_config(upstream), at);
        let (front, worker) = serving_swept(compile(&config).unwrap()).await;
        let answer = h1_answer(front, &get("")).await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        until(|| exports.borrow().len() == 1).await;
        let before = worker.blocks.borrow().storage().used();
        // 1,000 bytes each, of which 512 KiB take 524.
        for _ in 0..600 {
            worker.span(|batch| batch.extend_from_slice(&[0; 1000]));
        }
        dropped(&worker, "behind", 76).await;
        let held = worker.blocks.borrow().storage().used() - before;
        assert!((524_000..=1024 * 1024).contains(&held), "{held}");
        let answer = h1_answer(front, &get("")).await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    })
    .await;
}

/// A worker whose storage has no room holds no span, and gives back what it took to try.
#[tokio::test]
async fn a_worker_with_no_storage_drops_the_span() {
    on_one_thread(async {
        let (upstream, _heads) = recording_upstream("200 OK");
        let (_front, worker) = serving_worker_and(upstream).await;
        let storage = Rc::clone(worker.blocks.borrow().storage());
        let _all = storage.reserve(storage.room()).unwrap();
        let before = storage.used();
        worker.span(|batch| batch.extend_from_slice(&[0; 1000]));
        dropped(&worker, "no_room", 1).await;
        assert_eq!(storage.used(), before);
    })
    .await;
}

/// A worker with some room, but not for the span, holds nothing after it: no room taken, and
/// no empty batch left for the sweep to send.
#[tokio::test]
async fn a_span_too_large_for_what_room_there_is_leaves_nothing() {
    on_one_thread(async {
        let (upstream, _heads) = recording_upstream("200 OK");
        let (_front, worker) = serving_worker_and(upstream).await;
        let storage = Rc::clone(worker.blocks.borrow().storage());
        let most = storage.room_within_seven_eighths() - 100;
        let most = storage.reserve_within_seven_eighths(most).unwrap();
        let before = storage.used();
        worker.span(|batch| batch.extend_from_slice(&[0; 1000]));
        dropped(&worker, "no_room", 1).await;
        assert_eq!(storage.used(), before);
        assert!(!worker.holds_spans());
        // With room again, the next is held, and after it one too large leaves it be.
        drop(most);
        worker.span(|batch| batch.extend_from_slice(&[0; 1000]));
        assert!(worker.holds_spans());
        let _most = storage
            .reserve_within_seven_eighths(storage.room_within_seven_eighths() - 100)
            .unwrap();
        let full = storage.used();
        worker.span(|batch| batch.extend_from_slice(&[0; 10_000]));
        dropped(&worker, "no_room", 2).await;
        assert!(worker.holds_spans());
        assert_eq!(storage.used(), full);
    })
    .await;
}

/// Spans whose config is gone by the time they would be sent, and the one after it traces
/// no more, are dropped.
#[tokio::test]
async fn spans_with_nowhere_to_go_are_dropped() {
    on_one_thread(async {
        let (upstream, _heads) = recording_upstream("200 OK");
        let (front, worker) = serving_swept(compile(&everything_config(upstream)).unwrap()).await;
        worker.span(|batch| batch.extend_from_slice(&[0; 10]));
        dropped(&worker, "no_collector", 1).await;
        let answer = h1_answer(front, &get("")).await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    })
    .await;
}

/// At the end of a drain the spans a worker holds are sent at once, not at its next sweep;
/// and a collector that stalls keeps the end waiting no longer than its part of the wait.
#[tokio::test]
async fn the_end_sends_what_is_left() {
    on_one_thread(async {
        for takes in [Takes::AllBut(0), Takes::Never] {
            let (upstream, _heads) = recording_upstream("200 OK");
            let (at, exports) = collector(takes).await;
            let config = traced_to(everything_config(upstream), at);
            let proxy = Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap();
            let proxy = Arc::new(proxy);
            let limits = H1Limits {
                sweep: Duration::from_secs(60),
                ..H1Limits::default()
            };
            let worker = Worker::with_limits(Arc::clone(&proxy), limits);
            let _maintained = tokio::task::spawn_local(Rc::clone(&worker).maintain());
            tokio::task::yield_now().await;
            // One request's worth, empty but well formed: a span of no fields.
            worker.span(|batch| batch.extend_from_slice(&[0x12, 0]));
            let started = Instant::now();
            let finishing = Arc::clone(&proxy);
            let finished =
                tokio::task::spawn_blocking(move || finishing.finish_logs(Duration::from_secs(10)))
                    .await
                    .unwrap();
            assert!(finished);
            assert!(started.elapsed() < Duration::from_secs(5));
            assert_eq!(got(&exports).len(), 1);
        }
    })
    .await;
}

/// A client that leaves before its answer is said to have, and the gateway did not fail.
#[tokio::test]
async fn a_client_that_leaves_is_no_failure() {
    use tokio::io::AsyncWriteExt;
    on_one_thread(async {
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (at, exports) = collector(Takes::AllBut(0)).await;
        let config = traced_to(everything_config(silent.local_addr().unwrap()), at);
        let (front, _worker) = serving_swept(compile(&config).unwrap()).await;
        let mut stream = TcpStream::connect(front).await.unwrap();
        stream.write_all(&get("")).await.unwrap();
        let _held = silent.accept().await.unwrap();
        drop(stream);
        let (server, tries) = spans(&exports, 2).await;
        assert_eq!(server.said("edgerush.reason"), Some("client_closed"));
        assert_eq!(server.said("http.response.status_code"), None);
        assert!(!server.failed() && !tries[0].failed());
    })
    .await;
}

/// No request is sampled at a rate of none, and nothing is ever sent.
#[tokio::test]
async fn an_unsampled_request_makes_no_span() {
    on_one_thread(async {
        let (upstream, _heads) = recording_upstream("200 OK");
        let (at, exports) = collector(Takes::AllBut(0)).await;
        let mut config = traced_to(everything_config(upstream), at);
        config.tracing.as_mut().unwrap().sampling_rate = NONE;
        let (front, worker) = serving_swept(compile(&config).unwrap()).await;
        let answer = h1_answer(front, &get("")).await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        // A few sweeps.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(exports.borrow().is_empty());
        assert!(counted(&worker, "edgerush_trace_spans_sent_total 0"));
    })
    .await;
}
