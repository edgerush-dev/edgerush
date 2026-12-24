//! Instruction counts for taking a request's head down and deciding on it, both ways (14 §6):
//! as a raw head, the way our own server reads it, and as the header map the engine's
//! server builds. The same bytes and the same requests as the `decide` benchmark; what is
//! measured is everything from the parser's reading of them to the decision. And the same
//! for an upstream's answer, from its bytes to what the client is to be sent.
//!
//! Linux only (valgrind):
//! `cargo bench -p edgerush-proxy --features fuzzing --bench raw_head`, see the repository
//! README.

#![allow(
    clippy::expect_used,
    reason = "benchmark set-up over fixed inputs, not production code"
)]
#![allow(
    missing_docs,
    reason = "the iai-callgrind macros generate public items without docs"
)]

/// What is measured runs on the binary's allocator (`edgerush`'s `main.rs`), as a data
/// plane does, not the system's.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use bytes::Bytes;
use edgerush_bench_support::warmed;
use edgerush_config::{Compiled, Config, compile};
use edgerush_filters::HeaderModifier;
use edgerush_proxy::fields::FieldLines;
use edgerush_proxy::head::Head;
use edgerush_proxy::raw::{RawAnswer, RawHead};
use edgerush_proxy::upstream::auth::challenges;
use edgerush_proxy::upstream::h1::H1Limits;
use edgerush_proxy::upstream::h1::codec::{Sending, head_len, write_head};
use edgerush_proxy::way_back::{Way, every_answer, upstream_answer};
use edgerush_proxy::{Client, JwtKeys, decide};
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::request::Parts;
use http::{Method, Request, Response, StatusCode, Uri};
use iai_callgrind::{library_benchmark, library_benchmark_group, main};
use std::hint::black_box;

/// The ID a listener that generates them gives the request, made beforehand: making one is
/// the filters crate's `request_id` benchmark.
const ID: HeaderValue = HeaderValue::from_static("0199e8a4-7c1b-7d2e-9a57-3f1c2b4d5e6f");

const SHOP: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [Forwarded, X-Real-IP, "X-Forwarded-*"] }, request_id: generate }
routes:
  - name: shop
    listeners: [web]
    hostnames:
      - { name: shop.example.com, falls_through: true }
    rules:
      - matches:
          - path: { prefix: /cart }
        filters:
          - type: request_header_modifier
            set: [{ name: X-Gateway, value: edgerush }]
            remove: [x-debug]
        forward:
          backends:
            - { upstream: cart, weight: 9 }
            - { upstream: cart-canary, weight: 1 }
      - matches:
          - path: { prefix: / }
        forward:
          backends:
            - { upstream: pages, weight: 1 }
upstreams:
  cart: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9002"] } }
  cart-canary: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9003"] } }
  pages: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9004"] } }
"#;

/// A client that is no trusted proxy, as most are.
fn peer() -> Client {
    Client::new("203.0.113.7".parse().expect("an address"))
}

fn shop() -> Compiled {
    let config: Config = serde_saphyr::from_str(SHOP).expect("valid YAML");
    compile(&config).expect("valid config")
}

/// A request with a browser's worth of headers.
fn sent(target: &str, host: Option<&str>) -> Bytes {
    sent_with(target, host, &[])
}

/// The same request as the `decide` benchmark's, as the bytes our server reads.
fn sent_with(target: &str, host: Option<&str>, more: &[(&'static str, &'static str)]) -> Bytes {
    let fields = [
        (
            "user-agent",
            "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
        ),
        ("accept", "application/json, text/plain, */*"),
        ("accept-language", "en-GB,en;q=0.5"),
        ("accept-encoding", "gzip, deflate, br, zstd"),
        ("origin", "https://app.example.com"),
        ("referer", "https://app.example.com/orders"),
        ("x-request-id", "0199e8a4-7c1b-7d2e-9a57-3f1c2b4d5e6f"),
        (
            "cookie",
            "session=8f14e45fceea167a5a36dedd4bea2543; theme=dark",
        ),
    ];
    let mut sent = format!("GET {target} HTTP/1.1\r\n").into_bytes();
    let fields = fields.into_iter().chain(more.iter().copied());
    for (name, value) in host.map(|host| ("host", host)).into_iter().chain(fields) {
        sent.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    sent.extend_from_slice(b"\r\n");
    Bytes::from(sent)
}

/// The core's random draw. A function of its own, not a closure written in a benchmark:
/// the core is generic over it, and a closure's type would put the benchmark's path into the
/// names of the core's own functions, which iai-callgrind stops counting in (10 §3).
fn draw() -> u64 {
    0x9E37_79B9_7F4A_7C15
}

/// The clock a rule with auth reads. A function of its own, as [`draw`] is: a closure written
/// in a benchmark names the request core's routing closure after the benchmark, and routing
/// is then counted only while the compiler inlines it.
fn clock() -> u64 {
    0
}

// Both are measured from the same bytes to the same decision: the parser's reading, then a
// header map built of it or its lines taken down, then the request core. The config and
// what was made are handed back so that dropping them is not measured.
#[library_benchmark]
#[benches::requests(
    args = [
        (shop(), peer(), warmed(sent("/pages/about?lang=en", Some("shop.example.com")))),
        (shop(), peer(), warmed(sent("/cart/items?page=3", Some("shop.example.com")))),
        (shop(), peer(), warmed(sent("/pages/./a/../about?lang=en", Some("shop.example.com")))),
        (shop(), peer(), warmed(sent("http://shop.example.com/pages/about?lang=en", Some("shop.example.com")))),
        (shop(), peer(), warmed(sent_with(
            "/pages/about?lang=en",
            Some("shop.example.com"),
            &[("connection", "keep-alive"), ("keep-alive", "timeout=5"), ("te", "trailers")]
        ))),
        (shop(), peer(), warmed(sent_with(
            "http://shop.example.com/pages.Pages/About",
            Some("shop.example.com"),
            &[("te", "trailers"), ("content-type", "application/grpc")]
        ))),
        (shop(), peer(), warmed(sent("/pages/about", Some("other.example.org")))),
    ]
)]
fn by_raw(
    snapshot: Compiled,
    client: Client,
    head: Bytes,
) -> (Compiled, Client, Option<RawHead>, bool) {
    let mut room = [httparse::EMPTY_HEADER; 32];
    let mut request = httparse::Request::new(&mut room);
    let parsed = request.parse(black_box(&head));
    let raw = match (parsed, request.method, request.path) {
        (Ok(httparse::Status::Complete(_)), Some(method), Some(target)) => {
            let method = Method::from_bytes(method.as_bytes()).ok();
            let uri = target.parse::<Uri>().ok();
            let lines = FieldLines::new(&head, request.headers).ok();
            match (method, uri, lines) {
                (Some(method), Some(uri), Some(lines)) => Some(RawHead::new(
                    method,
                    uri,
                    http::Version::HTTP_11,
                    head.clone(),
                    lines,
                )),
                _ => None,
            }
        }
        _ => None,
    };
    let mut raw = raw;
    let forwarded = match (snapshot.listeners().first(), raw.as_mut()) {
        (Some(listener), Some(head)) => decide(
            black_box(&snapshot),
            &JwtKeys::default(),
            listener,
            head,
            black_box(&client),
            &mut draw,
            &mut clock,
            Some(&ID),
        )
        .is_ok(),
        _ => false,
    };
    (snapshot, client, raw, forwarded)
}

#[library_benchmark]
#[benches::requests(
    args = [
        (shop(), peer(), warmed(sent("/pages/about?lang=en", Some("shop.example.com")))),
        (shop(), peer(), warmed(sent("/cart/items?page=3", Some("shop.example.com")))),
        (shop(), peer(), warmed(sent("/pages/./a/../about?lang=en", Some("shop.example.com")))),
        (shop(), peer(), warmed(sent("http://shop.example.com/pages/about?lang=en", Some("shop.example.com")))),
        (shop(), peer(), warmed(sent_with(
            "/pages/about?lang=en",
            Some("shop.example.com"),
            &[("connection", "keep-alive"), ("keep-alive", "timeout=5"), ("te", "trailers")]
        ))),
        (shop(), peer(), warmed(sent_with(
            "http://shop.example.com/pages.Pages/About",
            Some("shop.example.com"),
            &[("te", "trailers"), ("content-type", "application/grpc")]
        ))),
        (shop(), peer(), warmed(sent("/pages/about", Some("other.example.org")))),
    ]
)]
fn by_map(
    snapshot: Compiled,
    client: Client,
    head: Bytes,
) -> (Compiled, Client, Option<Parts>, bool) {
    let mut room = [httparse::EMPTY_HEADER; 32];
    let mut request = httparse::Request::new(&mut room);
    let parsed = request.parse(black_box(&head));
    let parts = match (parsed, request.method, request.path) {
        (Ok(httparse::Status::Complete(_)), Some(method), Some(target)) => {
            let method = Method::from_bytes(method.as_bytes()).ok();
            let uri = target.parse::<Uri>().ok();
            // As the downstream parser builds its map.
            let mut headers = HeaderMap::with_capacity(request.headers.len());
            for field in request.headers.iter() {
                if let (Ok(name), Ok(value)) = (
                    HeaderName::from_bytes(field.name.as_bytes()),
                    HeaderValue::from_bytes(field.value),
                ) {
                    headers.append(name, value);
                }
            }
            match (method, uri) {
                (Some(method), Some(uri)) => {
                    let (mut parts, ()) = Request::new(()).into_parts();
                    parts.method = method;
                    parts.uri = uri;
                    parts.headers = headers;
                    Some(parts)
                }
                _ => None,
            }
        }
        _ => None,
    };
    let mut parts = parts;
    let forwarded = match (snapshot.listeners().first(), parts.as_mut()) {
        (Some(listener), Some(head)) => decide(
            black_box(&snapshot),
            &JwtKeys::default(),
            listener,
            head,
            black_box(&client),
            &mut draw,
            &mut clock,
            Some(&ID),
        )
        .is_ok(),
        _ => false,
    };
    (snapshot, client, parts, forwarded)
}

/// A request decided on as a raw head, ready to be written upstream.
fn decided_raw(sent: &Bytes) -> RawHead {
    let mut room = [httparse::EMPTY_HEADER; 32];
    let mut request = httparse::Request::new(&mut room);
    request.parse(sent).expect("a request");
    let lines = FieldLines::new(sent, request.headers).expect("lines of the head");
    let uri: Uri = request.path.expect("a target").parse().expect("a target");
    let mut head = RawHead::new(
        Method::GET,
        uri,
        http::Version::HTTP_11,
        sent.clone(),
        lines,
    );
    let snapshot = shop();
    let listener = snapshot.listeners().first().expect("a listener");
    decide(
        &snapshot,
        &JwtKeys::default(),
        listener,
        &mut head,
        &peer(),
        &mut draw,
        &mut clock,
        Some(&ID),
    )
    .expect("decided");
    head
}

/// The same, as a header map.
fn decided_map(sent: &Bytes) -> Parts {
    let mut room = [httparse::EMPTY_HEADER; 32];
    let mut request = httparse::Request::new(&mut room);
    request.parse(sent).expect("a request");
    let mut headers = HeaderMap::new();
    for field in request.headers.iter() {
        headers.append(
            HeaderName::from_bytes(field.name.as_bytes()).expect("a name"),
            HeaderValue::from_bytes(field.value).expect("a value"),
        );
    }
    let (mut parts, ()) = Request::new(()).into_parts();
    parts.uri = request.path.expect("a target").parse().expect("a target");
    parts.headers = headers;
    let snapshot = shop();
    let listener = snapshot.listeners().first().expect("a listener");
    decide(
        &snapshot,
        &JwtKeys::default(),
        listener,
        &mut parts,
        &peer(),
        &mut draw,
        &mut clock,
        Some(&ID),
    )
    .expect("decided");
    parts
}

// Writing a decided request's head for the upstream, both ways: the usual request, and one
// the rule changes. Its length worked out first and room made for it, as the exchange does.
#[library_benchmark]
#[bench::usual_form(warmed(decided_raw(&sent("/pages/about?lang=en", Some("shop.example.com")))))]
#[bench::with_header_changes(warmed(decided_raw(&sent("/cart/items?page=3", Some("shop.example.com")))))]
fn write_raw(head: RawHead) -> (RawHead, Vec<u8>) {
    let mut out = Vec::with_capacity(2048);
    let len = head_len(head.method(), head.uri(), black_box(&head), Sending::None);
    let written = write_head(
        &mut out,
        head.method(),
        head.uri(),
        black_box(&head),
        Sending::None,
        len,
        &H1Limits::default(),
    );
    assert!(written.is_ok(), "written");
    (head, out)
}

#[library_benchmark]
#[bench::usual_form(warmed(decided_map(&sent("/pages/about?lang=en", Some("shop.example.com")))))]
#[bench::with_header_changes(warmed(decided_map(&sent("/cart/items?page=3", Some("shop.example.com")))))]
fn write_map(head: Parts) -> (Parts, Vec<u8>) {
    let mut out = Vec::with_capacity(2048);
    let len = head_len(
        &head.method,
        &head.uri,
        black_box(&head.headers),
        Sending::None,
    );
    let written = write_head(
        &mut out,
        &head.method,
        &head.uri,
        black_box(&head.headers),
        Sending::None,
        len,
        &H1Limits::default(),
    );
    assert!(written.is_ok(), "written");
    (head, out)
}

/// An upstream's answer with a server's usual fields, and any more.
fn answer(more: &[(&'static str, &'static str)]) -> Bytes {
    let fields = [
        ("date", "Tue, 23 Sep 2026 10:15:00 GMT"),
        ("server", "gunicorn"),
        ("content-type", "application/json; charset=utf-8"),
        ("content-length", "1432"),
        ("cache-control", "private, max-age=0, must-revalidate"),
        ("etag", "\"33a64df551425fcc55e4d42a148795d9f25f89d4\""),
        ("vary", "Accept-Encoding, Origin"),
        ("x-request-id", "0199e8a4-7c1b-7d2e-9a57-3f1c2b4d5e6f"),
    ];
    let mut sent = b"HTTP/1.1 200 OK\r\n".to_vec();
    for (name, value) in fields.into_iter().chain(more.iter().copied()) {
        sent.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    sent.extend_from_slice(b"\r\n");
    Bytes::from(sent)
}

/// What an answer to an HTTP/1.1 client's request, not a WebSocket's, is edited by.
fn way(changes: Option<&HeaderModifier>) -> Way<'_> {
    Way {
        changes,
        own: None,
        upgradable: true,
        websocket: None,
        cors: None,
    }
}

/// A rule's response header changes.
fn response_changes() -> Option<HeaderModifier> {
    Some(
        HeaderModifier::new(
            [("x-served-by", "edgerush")],
            [("cache-tag", "orders")],
            ["server"],
        )
        .expect("a modifier"),
    )
}

// Both from the same bytes to the answer the client is to be sent, as the way back puts it
// through: the parser's reading, its fields taken down and the challenge check, then what
// every path does to an upstream's answer (the `Trailer` declaration, the hop-by-hop fields
// taken off, the rule's changes) and what every answer says last, for an HTTP/1.1 client.
#[library_benchmark]
#[bench::usual(answer(&[]), warmed(None))]
#[bench::keep_alive(answer(&[("connection", "keep-alive"), ("keep-alive", "timeout=5")]), warmed(None))]
#[bench::with_header_changes(answer(&[]), warmed(response_changes()))]
fn answer_raw(
    sent: Bytes,
    changes: Option<HeaderModifier>,
) -> (Option<HeaderModifier>, Option<RawAnswer>) {
    let mut room = [httparse::EMPTY_HEADER; 32];
    let mut response = httparse::Response::new(&mut room);
    let parsed = response.parse(black_box(&sent));
    let status = match response.code {
        Some(code) => StatusCode::from_u16(code).ok(),
        None => None,
    };
    let lines = FieldLines::new(&sent, response.headers).ok();
    let answer = match (parsed, status, lines) {
        (Ok(httparse::Status::Complete(_)), Some(status), Some(lines)) => {
            let mut raw = RawAnswer::new(status, sent.clone(), lines);
            let _challenged = black_box(challenges(status, &raw));
            let edited = upstream_answer(&mut raw, &way(changes.as_ref())).is_ok();
            // The request's ID, told the client as a generating listener does.
            every_answer(&mut raw, None, Some(ID));
            edited.then_some(raw)
        }
        _ => None,
    };
    (changes, answer)
}

#[library_benchmark]
#[bench::usual(answer(&[]), warmed(None))]
#[bench::keep_alive(answer(&[("connection", "keep-alive"), ("keep-alive", "timeout=5")]), warmed(None))]
#[bench::with_header_changes(answer(&[]), warmed(response_changes()))]
fn answer_map(
    sent: Bytes,
    changes: Option<HeaderModifier>,
) -> (Option<HeaderModifier>, Option<Response<()>>) {
    let mut room = [httparse::EMPTY_HEADER; 32];
    let mut response = httparse::Response::new(&mut room);
    let parsed = response.parse(black_box(&sent));
    let status = match response.code {
        Some(code) => StatusCode::from_u16(code).ok(),
        None => None,
    };
    let answer = match (parsed, status) {
        (Ok(httparse::Status::Complete(_)), Some(status)) => {
            // As our client's codec builds its map.
            let mut headers = HeaderMap::with_capacity(response.headers.len());
            for field in response.headers.iter() {
                if let (Ok(name), Ok(value)) = (
                    HeaderName::from_bytes(field.name.as_bytes()),
                    HeaderValue::from_bytes(field.value),
                ) {
                    headers.append(name, value);
                }
            }
            let _challenged = black_box(challenges(status, &headers));
            let mut answer = Response::new(());
            *answer.status_mut() = status;
            *answer.headers_mut() = headers;
            let edited = upstream_answer(&mut answer, &way(changes.as_ref())).is_ok();
            // The request's ID, told the client as a generating listener does.
            every_answer(&mut answer, None, Some(ID));
            edited.then_some(answer)
        }
        _ => None,
    };
    (changes, answer)
}

library_benchmark_group!(
    name = raw;
    benchmarks = by_raw, by_map, write_raw, write_map, answer_raw, answer_map
);
main!(library_benchmark_groups = raw);
