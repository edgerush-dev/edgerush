//! The proxy over real sockets: a client, the proxy and upstreams, all on the loopback
//! interface and on ports the operating system hands out.
//!
//! The upstream answers every request with a description of what it saw, which is how the
//! tests look at the upstream's side; requests to `/echo` get their own body back, frame by
//! frame as it arrives.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test set-up: the helpers around the tests fail them the way the tests would"
)]

/// Its proxies run on the binary's allocator (`edgerush`'s `main.rs`), as a data plane does,
/// not the system's.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use edgerush_config::{Compiled, Config, compile};
use edgerush_proxy::{Proxy, Worker};
use http::{HeaderMap, Method, Request, Response, StatusCode, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Either, Empty, Full};
use hyper::body::{Body, Bytes, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

type ClientBody = BoxBody<Bytes, Infallible>;

/// Starts an upstream that says `name` in an `x-upstream` field of every answer.
async fn upstream(name: &'static str) -> SocketAddr {
    counted_upstream(name).await.0
}

/// The same, with a count of the connections it has accepted.
///
/// Which backend answered is in the answer; which socket carried the question is not, and
/// a reload that moved an upstream along would be invisible without this
/// ([13 §3](../../../docs/13-http1-upstream.md)).
async fn counted_upstream(name: &'static str) -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let counting = Arc::clone(&accepts);
    tokio::spawn(async move {
        loop {
            let (stream, _) = socket.accept().await.unwrap();
            counting.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let service = service_fn(move |request| async move {
                    Ok::<_, Infallible>(upstream_answer(name, request))
                });
                let _closed = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (address, accepts)
}

fn upstream_answer(
    name: &'static str,
    request: Request<Incoming>,
) -> Response<Either<Incoming, Full<Bytes>>> {
    let (head, body) = request.into_parts();
    let body = if head.uri.path() == "/echo" {
        Either::Left(body)
    } else {
        let mut seen = format!("{} {} {:?}\n", head.method, head.uri, head.version);
        for (name, value) in &head.headers {
            seen.push_str(&format!("{name}: {}\n", value.to_str().unwrap()));
        }
        Either::Right(Full::new(Bytes::from(seen)))
    };
    let mut response = Response::builder()
        .header("x-upstream", name)
        .header("x-powered-by", "upstream");
    if head.uri.path() == "/hop" {
        // An upstream that talks about its connection to the proxy, and as if it were a
        // proxy that the gateway has to authenticate to.
        response = response
            .header("connection", "x-upstream-hop")
            .header("x-upstream-hop", "1")
            .header("keep-alive", "timeout=5")
            .header("proxy-authenticate", "Basic realm=\"upstream\"")
            .header("proxy-authentication-info", "nextnonce=\"abc\"")
            .header("www-authenticate", "Basic realm=\"origin\"");
    }
    response.body(body).unwrap()
}

/// An endpoint that takes a connection and closes it at once, so nothing asked of it is
/// ever answered, and that holds its port for as long as the run lasts.
///
/// **Not a port that was just given up.** Reading a port from a socket and then dropping
/// the socket hands the port back for the operating system to give to whatever asks next,
/// and on Linux it does: an upstream started later took the port this had called dead,
/// answered a request meant for nowhere, and failed both the test that expected 502 and
/// the test whose connections it had quietly added to.
///
/// Holding the port by listening on it costs the one thing the dropped socket gave, which
/// was a connection *refused* rather than a connection closed. A low port outside the
/// ephemeral range is filtered and not refused under WSL, and a second loopback address is
/// unanswered on Windows; a socket bound and never listening does refuse on both, and is
/// what the worker's own tests use. What these tests place a request on is an upstream
/// that answers nothing, which reaches a client as the same 502.
async fn dead_endpoint() -> SocketAddr {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (taken, _) = socket.accept().await.unwrap();
            // Closed without a word, which is all this endpoint ever does.
            drop(taken);
        }
    });
    address
}

/// Starts a proxy for the config, with every listener on a port of its own choosing; the
/// addresses by the listeners' names.
async fn proxy(yaml: &str) -> BTreeMap<String, SocketAddr> {
    reloadable_proxy(yaml).await.1
}

/// A data plane of `config`, on one worker.
fn under_test(config: edgerush_config::Compiled) -> Proxy {
    Proxy::new(config, NonZeroUsize::MIN).unwrap()
}

/// The same, with the proxy itself for reloading it.
async fn reloadable_proxy(yaml: &str) -> (Arc<Proxy>, BTreeMap<String, SocketAddr>) {
    let proxy = Arc::new(under_test(compiled(yaml)));
    let mut addresses = BTreeMap::new();
    let mut sockets = Vec::new();
    for (position, listener) in proxy.listeners().iter().enumerate() {
        let Some(listener) = listener else {
            continue;
        };
        // Of the standard library's kind, to be handed to the worker's runtime and to no
        // other, exactly as the harness hands its listeners over.
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        addresses.insert(listener.clone(), socket.local_addr().unwrap());
        sockets.push((position, socket));
    }
    on_a_worker(Arc::clone(&proxy), sockets);
    (proxy, addresses)
}

/// Serves the listeners the way a data plane does: a thread of its own, a single-threaded
/// runtime and a `LocalSet`, with the worker's share of the data plane made on that
/// thread — the shape the proxy really runs in, and not one where a connection may wander
/// between threads.
fn on_a_worker(proxy: Arc<Proxy>, sockets: Vec<(usize, std::net::TcpListener)>) {
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        let entered = runtime.enter();
        let worker = Worker::new(proxy);
        local.spawn_local(Rc::clone(&worker).maintain());
        for (position, socket) in sockets {
            let socket = TcpListener::from_std(socket).unwrap();
            local.spawn_local(Rc::clone(&worker).serve(position, socket));
        }
        drop(entered);
        // Accepting never ends, so neither does this: the thread goes with the process.
        runtime.block_on(local);
    });
}

fn compiled(yaml: &str) -> Compiled {
    let config: Config = serde_saphyr::from_str(yaml).unwrap();
    compile(&config).unwrap()
}

/// A config with the named listeners, each sending every request to the upstream it is
/// paired with and saying which config it is in an `x-config` field of the response.
fn everything_to(listeners: &[(&str, SocketAddr)], config: &str) -> String {
    let mut yaml = String::from("listeners:\n");
    for (at, (listener, _)) in listeners.iter().enumerate() {
        yaml += &format!(
            "  {listener}: {{ address: \"127.0.0.1:{at}\", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}\n"
        );
    }
    yaml += "routes:\n";
    for (listener, _) in listeners {
        yaml += &format!(
            r#"  - name: {listener}
    listeners: [{listener}]
    hostnames:
      - {{ name: "*", falls_through: true }}
    rules:
      - matches:
          - path: {{ prefix: / }}
        filters:
          - type: response_header_modifier
            set: [{{ name: x-config, value: "{config}" }}]
        forward:
          backends:
            - {{ upstream: {listener}, weight: 1 }}
"#
        );
    }
    yaml += "upstreams:\n";
    for (listener, upstream) in listeners {
        yaml += &format!(
            "  {listener}: {{ load_balancer: p2c, endpoints: {{ listed: [\"{upstream}\"] }} }}\n"
        );
    }
    yaml
}

/// A shop with a cart, as far as the tests share a config.
async fn shop() -> SocketAddr {
    let cart = upstream("cart").await;
    let pages = upstream("pages").await;
    let dead = dead_endpoint().await;
    let yaml = format!(
        r#"
listeners:
  web: {{ address: "127.0.0.1:0", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: shop
    listeners: [web]
    hostnames:
      - {{ name: shop.example.com, falls_through: true }}
    rules:
      - matches:
          - path: {{ prefix: /cart }}
        filters:
          - type: request_header_modifier
            set: [{{ name: X-Gateway, value: edgerush }}]
            remove: [x-debug]
          - type: response_header_modifier
            add: [{{ name: X-Served-By, value: edgerush }}]
            remove: [x-powered-by]
        forward:
          backends:
            - {{ upstream: cart, weight: 1 }}
      - matches:
          - path: {{ exact: /closed }}
        forward:
          backends:
            - {{ upstream: cart, weight: 0 }}
      - matches:
          - path: {{ exact: /empty }}
        forward:
          backends:
            - {{ upstream: empty, weight: 1 }}
      - matches:
          - path: {{ exact: /dead }}
        forward:
          backends:
            - {{ upstream: dead, weight: 1 }}
      - matches:
          - path: {{ prefix: / }}
        forward:
          backends:
            - {{ upstream: pages, weight: 1 }}
upstreams:
  cart: {{ load_balancer: p2c, endpoints: {{ listed: ["{cart}"] }} }}
  dead: {{ load_balancer: p2c, endpoints: {{ listed: ["{dead}"] }} }}
  empty: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }}
  pages: {{ load_balancer: p2c, endpoints: {{ listed: ["{pages}"] }} }}
"#
    );
    proxy(&yaml).await["web"]
}

fn client(http2: bool) -> Client<HttpConnector, ClientBody> {
    let mut builder = Client::builder(TokioExecutor::new());
    builder.http2_only(http2);
    builder.build(HttpConnector::new())
}

fn request(method: Method, proxy: SocketAddr, target: &str) -> http::request::Builder {
    Request::builder()
        .method(method)
        .uri(format!("http://{proxy}{target}"))
        .header("host", "shop.example.com")
}

fn get(proxy: SocketAddr, target: &str) -> Request<ClientBody> {
    request(Method::GET, proxy, target)
        .body(Empty::new().boxed())
        .unwrap()
}

/// `request` as sent in `version`. An HTTP/2 client names its host in `:authority` alone:
/// the `Host` the builders above give, which is not the address dialled, would be a `Host`
/// naming another entity, which is refused (RFC 9113 §8.3.1; 15 §5).
fn in_version(mut request: Request<ClientBody>, version: Version) -> Request<ClientBody> {
    *request.version_mut() = version;
    if version == Version::HTTP_2 {
        request.headers_mut().remove("host");
    }
    request
}

/// Sends the request and reads the whole answer: status, headers and body as text.
async fn send(request: Request<ClientBody>) -> (StatusCode, HeaderMap, String) {
    let http2 = request.version() == Version::HTTP_2;
    send_with(&client(http2), request).await
}

/// The same with a client of the caller's, whose connections are kept between requests.
async fn send_with(
    client: &Client<HttpConnector, ClientBody>,
    request: Request<ClientBody>,
) -> (StatusCode, HeaderMap, String) {
    let response = within(client.request(request)).await.unwrap();
    let (head, body) = response.into_parts();
    let body = within(body.collect()).await.unwrap().to_bytes();
    (
        head.status,
        head.headers,
        String::from_utf8(body.to_vec()).unwrap(),
    )
}

/// A test that waits for what never comes should fail, not hang.
async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), future)
        .await
        .expect("timed out")
}

/// Writes raw bytes to the proxy and reads until it closes the connection.
async fn raw(proxy: SocketAddr, bytes: &str) -> String {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(bytes.as_bytes()).await.unwrap();
    let mut answer = String::new();
    within(stream.read_to_string(&mut answer)).await.unwrap();
    answer
}

/// A request body that is written to from the test, a frame at a time.
struct ChannelBody(mpsc::Receiver<Bytes>);

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0
            .poll_recv(context)
            .map(|data| data.map(|data| Ok(Frame::data(data))))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_goes_to_its_upstream_and_the_answer_comes_back() {
    let proxy = shop().await;
    let (status, headers, seen) = send(get(proxy, "/about?lang=en")).await;
    assert_eq!(status, 200);
    assert_eq!(headers["x-upstream"], "pages");
    assert!(seen.starts_with("GET /about?lang=en HTTP/1.1\n"), "{seen}");
    assert!(seen.contains("host: shop.example.com\n"), "{seen}");

    let (status, headers, _) = send(get(proxy, "/cart/items")).await;
    assert_eq!(status, 200);
    assert_eq!(headers["x-upstream"], "cart");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_upstream_sees_the_normal_form_of_the_path() {
    let proxy = shop().await;
    let (status, headers, seen) = send(get(proxy, "/pages/../cart//items/%7e?next=/a/../b")).await;
    assert_eq!(status, 200);
    assert_eq!(headers["x-upstream"], "cart");
    assert!(
        seen.starts_with("GET /cart/items/~?next=/a/../b "),
        "{seen}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_rule_changes_the_headers_of_request_and_response() {
    let proxy = shop().await;
    let request = request(Method::GET, proxy, "/cart")
        .header("x-debug", "1")
        .header("x-gateway", "spoofed")
        .header("x-other", "kept")
        .body(Empty::new().boxed())
        .unwrap();
    let (status, headers, seen) = send(request).await;
    assert_eq!(status, 200);
    assert!(seen.contains("x-gateway: edgerush\n"), "{seen}");
    assert!(seen.contains("x-other: kept\n"), "{seen}");
    assert!(!seen.contains("x-debug"), "{seen}");
    assert!(!seen.contains("spoofed"), "{seen}");
    assert_eq!(headers["x-served-by"], "edgerush");
    assert!(!headers.contains_key("x-powered-by"));

    // A rule without changes leaves both as they are.
    let (_, headers, _) = send(get(proxy, "/about")).await;
    assert_eq!(headers["x-powered-by"], "upstream");
    assert!(!headers.contains_key("x-served-by"));
}

#[tokio::test(flavor = "multi_thread")]
async fn bodies_stream_in_both_directions() {
    let proxy = shop().await;
    let (frames, body) = mpsc::channel(1);
    let request = request(Method::POST, proxy, "/echo")
        .body(ChannelBody(body).boxed())
        .unwrap();
    let response = within(client(false).request(request)).await.unwrap();
    assert_eq!(response.status(), 200);
    let mut echo = response.into_body();

    // Every frame comes back before the next is sent: nothing waits for the whole body.
    for text in ["one", "two", "three"] {
        frames.send(Bytes::from(text)).await.unwrap();
        let frame = within(echo.frame()).await.unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), text);
    }
    drop(frames);
    assert!(within(echo.frame()).await.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_large_body_comes_through_whole() {
    let proxy = shop().await;
    let sent: Vec<u8> = (0..4_000_000_u32).map(|at| at.to_le_bytes()[0]).collect();
    let request = request(Method::POST, proxy, "/echo")
        .body(Full::new(Bytes::from(sent.clone())).boxed())
        .unwrap();
    let response = within(client(false).request(request)).await.unwrap();
    let echoed = within(response.into_body().collect()).await.unwrap();
    assert!(echoed.to_bytes() == sent);
}

#[tokio::test(flavor = "multi_thread")]
async fn what_cannot_be_placed_is_answered_here() {
    let proxy = shop().await;
    for (target, status) in [
        ("/cart/..%2Fadmin", StatusCode::BAD_REQUEST),
        ("/closed", StatusCode::INTERNAL_SERVER_ERROR),
        ("/empty", StatusCode::SERVICE_UNAVAILABLE),
        ("/dead", StatusCode::BAD_GATEWAY),
    ] {
        let (answered, headers, body) = send(get(proxy, target)).await;
        assert_eq!(answered, status, "{target}");
        assert!(!headers.contains_key("x-upstream"), "{target}");
        assert_eq!(body, "", "{target}");
    }

    let mut elsewhere = get(proxy, "/about");
    elsewhere
        .headers_mut()
        .insert("host", "other.example.org".parse().unwrap());
    assert_eq!(send(elsewhere).await.0, StatusCode::NOT_FOUND);
}

/// A shop some of whose pages have moved, beside a rule that forwards; the proxy, where it
/// listens, and how many requests reached the upstream.
async fn moved() -> (Arc<Proxy>, SocketAddr, Arc<AtomicUsize>) {
    let (pages, reached) = counted_upstream("pages").await;
    let yaml = format!(
        r#"
listeners:
  web: {{ address: "127.0.0.1:0", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: moved
    listeners: [web]
    hostnames:
      - {{ name: "*", falls_through: true }}
    rules:
      - matches:
          - path: {{ prefix: /old }}
        filters:
          - type: response_header_modifier
            set: [{{ name: cache-control, value: no-store }}]
        redirect: {{ status: 301, path: {{ replace_prefix: /new }}, query: keep }}
      - matches:
          - path: {{ prefix: /secure }}
        redirect: {{ status: 308, scheme: https, query: drop }}
      - matches:
          - path: {{ prefix: / }}
        forward: {{ backends: [{{ upstream: pages, weight: 1 }}] }}
upstreams:
  pages: {{ load_balancer: p2c, endpoints: {{ listed: ["{pages}"] }} }}
"#
    );
    let (proxy, addresses) = reloadable_proxy(&yaml).await;
    (proxy, addresses["web"], reached)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_is_answered_here_over_either_protocol() {
    let (proxy, web, reached) = moved().await;
    for version in [Version::HTTP_11, Version::HTTP_2] {
        let old = in_version(get(web, "/old/./a%61?x=%2f&y"), version);
        let (status, headers, body) = send(old).await;
        assert_eq!(status, StatusCode::MOVED_PERMANENTLY, "{version:?}");
        assert_eq!(headers["location"], "/new/aa?x=%2f&y", "{version:?}");
        assert_eq!(headers["cache-control"], "no-store", "{version:?}");
        assert_eq!(body, "", "{version:?}");

        let secure = in_version(get(web, "/secure/p?q=1"), version);
        let (status, headers, _) = send(secure).await;
        assert_eq!(status, StatusCode::PERMANENT_REDIRECT, "{version:?}");
        // The host routed on: over HTTP/2 the client's `:authority`, the address it dialled.
        let host = if version == Version::HTTP_2 {
            "127.0.0.1".to_owned()
        } else {
            "shop.example.com".to_owned()
        };
        assert_eq!(
            headers["location"],
            format!("https://{host}/secure/p").as_str(),
            "{version:?}"
        );
        assert!(!headers.contains_key("cache-control"), "{version:?}");
    }
    // Nothing went upstream, and each redirect is counted as the gateway's own answer.
    assert_eq!(reached.load(Ordering::SeqCst), 0);
    let answers = "edgerush_listener_local_answers_total{listener=\"web\",reason=\"redirected\"}";
    assert_eq!(sample(&proxy.metrics(), answers), 4);
    let (status, _, _) = send(get(web, "/elsewhere")).await;
    assert_eq!(status, 200);
    assert_eq!(reached.load(Ordering::SeqCst), 1);
}

/// No gRPC client follows a redirect: a call that reaches one is answered as one, as with
/// the gateway's other answers (15 §6).
#[tokio::test(flavor = "multi_thread")]
async fn a_grpc_call_that_meets_a_redirect_is_told_so_as_a_call() {
    let (_, web, reached) = moved().await;
    let call = request(Method::POST, web, "/old/pkg.Service/Method")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Empty::new().boxed())
        .unwrap();
    let call = in_version(call, Version::HTTP_2);
    let (status, headers, _) = send(call).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["grpc-status"], "12");
    assert!(!headers.contains_key("location"));
    assert_eq!(reached.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_has_no_body_and_leaves_the_connection_as_the_gateways_answers_do() {
    let (_, web, reached) = moved().await;
    // A connection goes on after a redirect, as after any answer without a body.
    let answer = raw(
        web,
        "GET /old/a HTTP/1.1\r\nHost: shop.example.com\r\n\r\n\
         HEAD /old/b HTTP/1.1\r\nHost: shop.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    let heads: Vec<&str> = answer
        .split("\r\n\r\n")
        .filter(|head| !head.is_empty())
        .collect();
    assert_eq!(heads.len(), 2, "{answer}");
    for (head, to) in heads.iter().zip(["/new/a", "/new/b"]) {
        assert!(head.starts_with("HTTP/1.1 301 "), "{answer}");
        assert!(
            head.to_ascii_lowercase()
                .contains(&format!("\r\nlocation: {to}")),
            "{answer}"
        );
    }
    // The GET's answer says it has no body; the HEAD's may say nothing (RFC 9110 §8.6).
    assert!(
        heads[0]
            .to_ascii_lowercase()
            .contains("\r\ncontent-length: 0"),
        "{answer}"
    );
    // A body left unread ends the connection, and what was left is never read as a request.
    let answer = raw(
        web,
        "POST /old/a HTTP/1.1\r\nHost: shop.example.com\r\nContent-Length: 38\r\n\r\n\
         GET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n",
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 301 "), "{answer}");
    assert_eq!(answer.matches("HTTP/1.1").count(), 1, "{answer}");
    assert_eq!(reached.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_has_one_host_for_everything_that_looks_at_it() {
    let (evil, rest) = (upstream("evil").await, upstream("rest").await);
    let yaml = format!(
        r#"
listeners:
  web: {{ address: "127.0.0.1:0", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: by-host-header
    listeners: [web]
    hostnames:
      - {{ name: "*", falls_through: true }}
    rules:
      - matches:
          - path: {{ prefix: / }}
            headers: [{{ name: Host, value: {{ exact: evil.example }} }}]
        forward:
          backends:
            - {{ upstream: evil, weight: 1 }}
      - matches:
          - path: {{ prefix: / }}
        forward:
          backends:
            - {{ upstream: rest, weight: 1 }}
upstreams:
  evil: {{ load_balancer: p2c, endpoints: {{ listed: ["{evil}"] }} }}
  rest: {{ load_balancer: p2c, endpoints: {{ listed: ["{rest}"] }} }}
"#
    );
    let proxy = proxy(&yaml).await["web"];

    // The target says one host and the `Host` field another: the target's is the host,
    // for the rule that looks at the `Host` header as for the upstream (RFC 9112 §3.2.2).
    let spoofed = "GET http://good.example/about HTTP/1.1\r\nHost: evil.example\r\n\
                   Connection: close\r\n\r\n";
    let answer = raw(proxy, spoofed).await;
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    assert!(answer.contains("x-upstream: rest"), "{answer}");
    assert!(answer.contains("host: good.example\n"), "{answer}");
    assert!(!answer.contains("evil.example"), "{answer}");

    // A request that is for that host reaches the rule, by either way of saying so.
    let by_target = "GET http://evil.example/about HTTP/1.1\r\nHost: good.example\r\n\
                     Connection: close\r\n\r\n";
    let by_field = "GET /about HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n";
    for request in [by_target, by_field] {
        let answer = raw(proxy, request).await;
        assert!(answer.contains("x-upstream: evil"), "{answer}");
        assert!(answer.contains("host: evil.example\n"), "{answer}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_names_no_host_is_rejected() {
    let proxy = shop().await;
    let answer = raw(proxy, "GET /about HTTP/1.1\r\nConnection: close\r\n\r\n").await;
    assert!(answer.starts_with("HTTP/1.1 400 "), "{answer}");
    let twice = "GET /about HTTP/1.1\r\nHost: shop.example.com\r\nHost: shop.example.com\r\n\
                 Connection: close\r\n\r\n";
    let answer = raw(proxy, twice).await;
    assert!(answer.starts_with("HTTP/1.1 400 "), "{answer}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_serves_one_request_after_another() {
    let proxy = shop().await;
    let requests = "GET /about HTTP/1.1\r\nHost: shop.example.com\r\n\r\n\
                    GET /cart HTTP/1.1\r\nHost: shop.example.com\r\n\r\n\
                    GET /nowhere HTTP/1.1\r\nHost: other.example.org\r\nConnection: close\r\n\r\n";
    let answers = raw(proxy, requests).await;
    let statuses: Vec<&str> = answers
        .lines()
        .filter(|line| line.starts_with("HTTP/1.1 "))
        .collect();
    assert_eq!(
        statuses,
        [
            "HTTP/1.1 200 OK",
            "HTTP/1.1 200 OK",
            "HTTP/1.1 404 Not Found"
        ]
    );
    assert!(answers.contains("x-upstream: pages"), "{answers}");
    assert!(answers.contains("x-upstream: cart"), "{answers}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cookie_string_split_by_http2_leaves_whole_over_http1() {
    let any = upstream("any").await;
    let proxy = proxy(&everything_to(&[("web", any)], "0")).await["web"];
    // Two cookie fields, which HTTP/2 allows and HTTP/1.1 does not: RFC 9113 §8.2.3.
    let request = Request::builder()
        .version(Version::HTTP_2)
        .uri(format!("http://{proxy}/account"))
        .header("cookie", "a=1")
        .header("x-between", "1")
        .header("cookie", "b=2")
        .body(Empty::new().boxed())
        .unwrap();
    let (status, _, seen) = send(request).await;
    assert_eq!(status, 200);
    assert!(seen.contains("cookie: a=1; b=2\n"), "{seen}");
    assert_eq!(seen.matches("cookie:").count(), 1, "{seen}");
    assert!(seen.contains("x-between: 1\n"), "{seen}");
}

#[tokio::test(flavor = "multi_thread")]
async fn http2_comes_in_and_http1_goes_out() {
    let proxy = shop().await;
    let request = Request::builder()
        .version(Version::HTTP_2)
        .uri(format!("http://{proxy}/cart/items?page=3"))
        .body(Empty::new().boxed())
        .unwrap();
    // The authority is the proxy's address, which no route is for.
    assert_eq!(send(request).await.0, StatusCode::NOT_FOUND);

    let any_host = upstream("any").await;
    let yaml = format!(
        r#"
listeners:
  web: {{ address: "127.0.0.1:0", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: everything
    listeners: [web]
    hostnames:
      - {{ name: "*", falls_through: true }}
    rules:
      - matches:
          - path: {{ prefix: / }}
        forward:
          backends:
            - {{ upstream: any, weight: 1 }}
upstreams:
  any: {{ load_balancer: p2c, endpoints: {{ listed: ["{any_host}"] }} }}
"#
    );
    let proxy = self::proxy(&yaml).await["web"];
    let request = Request::builder()
        .version(Version::HTTP_2)
        .uri(format!("http://{proxy}/cart/./items?page=3"))
        .body(Empty::new().boxed())
        .unwrap();
    let (status, headers, seen) = send(request).await;
    assert_eq!(status, 200);
    assert_eq!(headers["x-upstream"], "any");
    assert!(
        seen.starts_with("GET /cart/items?page=3 HTTP/1.1\n"),
        "{seen}"
    );
    // The host that was routed on is the host the upstream is told.
    assert!(seen.contains(&format!("host: {proxy}\n")), "{seen}");
}

#[tokio::test(flavor = "multi_thread")]
async fn every_listener_serves_its_own_routes_and_every_endpoint_gets_requests() {
    let (one, two, admin) = (
        upstream("one").await,
        upstream("two").await,
        upstream("admin").await,
    );
    let yaml = format!(
        r#"
listeners:
  admin: {{ address: "127.0.0.1:0", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
  web: {{ address: "127.0.0.1:1", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: web
    listeners: [web]
    hostnames:
      - {{ name: "*", falls_through: true }}
    rules:
      - matches:
          - path: {{ prefix: / }}
        forward:
          backends:
            - {{ upstream: web, weight: 1 }}
  - name: admin
    listeners: [admin]
    hostnames:
      - {{ name: "*", falls_through: true }}
    rules:
      - matches:
          - path: {{ prefix: /status }}
        forward:
          backends:
            - {{ upstream: admin, weight: 1 }}
upstreams:
  admin: {{ load_balancer: p2c, endpoints: {{ listed: ["{admin}"] }} }}
  web: {{ load_balancer: p2c, endpoints: {{ listed: ["{one}", "{two}"] }} }}
"#
    );
    let listeners = proxy(&yaml).await;

    let (status, headers, _) = send(get(listeners["admin"], "/status")).await;
    assert_eq!(
        (status, &headers["x-upstream"]),
        (StatusCode::OK, &"admin".parse().unwrap())
    );
    assert_eq!(
        send(get(listeners["admin"], "/")).await.0,
        StatusCode::NOT_FOUND
    );

    // Forty requests that all go to one of two endpoints: once in 2³⁹ runs.
    let mut served = BTreeMap::new();
    for _ in 0..40 {
        let (status, headers, _) = send(get(listeners["web"], "/status")).await;
        assert_eq!(status, 200);
        *served
            .entry(headers["x-upstream"].to_str().unwrap().to_owned())
            .or_insert(0) += 1;
    }
    assert_eq!(
        served.keys().collect::<Vec<_>>(),
        ["one", "two"],
        "{served:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_said_about_one_connection_does_not_reach_the_next() {
    let proxy = shop().await;
    let request = "GET /hop HTTP/1.1\r\nHost: shop.example.com\r\nConnection: close, x-hop\r\n\
                   X-Hop: 1\r\nKeep-Alive: timeout=5\r\nTE: trailers, gzip\r\nX-Kept: 1\r\n\r\n";
    let answer = raw(proxy, request).await;
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    let (head, seen) = answer.split_once("\r\n\r\n").unwrap();

    // What the upstream saw of the request.
    assert!(seen.contains("x-kept: 1\n"), "{seen}");
    assert!(seen.contains("te: trailers\n"), "{seen}");
    // The one `Connection` it saw is the gateway's, naming the `TE` it sent (RFC 9112 §7.4).
    assert!(seen.contains("connection: te\n"), "{seen}");
    assert_eq!(seen.matches("connection").count(), 1, "{seen}");
    for gone in ["x-hop", "keep-alive", "close", "gzip"] {
        assert!(!seen.contains(gone), "{gone} in {seen}");
    }
    // What the client sees of the response; its own connection is closed as it asked.
    assert!(head.contains("x-upstream: pages"), "{head}");
    assert!(head.contains("connection: close"), "{head}");
    for gone in ["x-upstream-hop", "keep-alive"] {
        assert!(!head.contains(gone), "{gone} in {head}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn proxy_authentication_is_between_the_client_and_the_gateway_only() {
    let proxy = shop().await;
    let request = "GET /hop HTTP/1.1\r\nHost: shop.example.com\r\nConnection: close\r\n\
                   Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\
                   Authorization: Bearer for-the-origin\r\n\r\n";
    let answer = raw(proxy, request).await;
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    let (head, seen) = answer.split_once("\r\n\r\n").unwrap();

    // The application behind the gateway is not the proxy those credentials are for.
    assert!(
        seen.contains("authorization: Bearer for-the-origin\n"),
        "{seen}"
    );
    assert!(!seen.contains("proxy-authorization"), "{seen}");
    assert!(!seen.contains("dXNlcjpwYXNz"), "{seen}");
    // And what it says about proxy authentication is not for the gateway's client.
    assert!(
        head.contains("www-authenticate: Basic realm=\"origin\""),
        "{head}"
    );
    assert!(!head.contains("proxy-authenticate"), "{head}");
    assert!(!head.contains("proxy-authentication-info"), "{head}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_header_that_would_take_the_host_away_is_rejected() {
    let proxy = shop().await;
    let request =
        "GET /about HTTP/1.1\r\nHost: shop.example.com\r\nConnection: close, host\r\n\r\n";
    let answer = raw(proxy, request).await;
    assert!(answer.starts_with("HTTP/1.1 400 "), "{answer}");

    // The same request without that option is served: it was the option that was refused.
    let request = "GET /about HTTP/1.1\r\nHost: shop.example.com\r\nConnection: close\r\n\r\n";
    let answer = raw(proxy, request).await;
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reload_under_load_drops_nothing() {
    let (old, new) = (upstream("old").await, upstream("new").await);
    let (proxy, addresses) = reloadable_proxy(&everything_to(&[("web", old)], "0")).await;
    let web = addresses["web"];

    // Clients that ask as fast as they are answered, each on a connection it keeps.
    let stop = Arc::new(AtomicBool::new(false));
    let clients: Vec<_> = (0..8)
        .map(|_| {
            let stop = Arc::clone(&stop);
            tokio::spawn(async move {
                let client = client(false);
                let (mut answered, mut upstreams) = (0_u32, BTreeSet::new());
                while !stop.load(Ordering::Relaxed) {
                    let (status, headers, _) = send_with(&client, get(web, "/")).await;
                    assert_eq!(status, 200, "after {answered} requests");
                    assert!(headers.contains_key("x-config"));
                    upstreams.insert(headers["x-upstream"].to_str().unwrap().to_owned());
                    answered += 1;
                }
                (answered, upstreams)
            })
        })
        .collect();

    // Meanwhile the config changes back and forth, and ends at the new upstream.
    for round in 1..=51 {
        let upstream = if round % 2 == 1 { new } else { old };
        let config = everything_to(&[("web", upstream)], &round.to_string());
        proxy.reload(compiled(&config)).unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // A reload is whole at once: the first request after it is served by the new config.
    let (status, headers, _) = send(get(web, "/")).await;
    assert_eq!(status, 200);
    assert_eq!(headers["x-upstream"], "new");
    assert_eq!(headers["x-config"], "51");

    stop.store(true, Ordering::Relaxed);
    let mut seen = BTreeSet::new();
    for client in clients {
        let (answered, upstreams) = within(client).await.unwrap();
        assert!(answered > 0);
        seen.extend(upstreams);
    }
    assert_eq!(seen.into_iter().collect::<Vec<_>>(), ["new", "old"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_listener_keeps_its_socket_whatever_happens_to_the_listeners_around_it() {
    let (first, second, admin) = (
        upstream("first").await,
        upstream("second").await,
        upstream("admin").await,
    );
    let (proxy, addresses) = reloadable_proxy(&everything_to(&[("web", first)], "0")).await;
    let web = addresses["web"];
    assert_eq!(send(get(web, "/")).await.1["x-upstream"], "first");

    // A listener that sorts before it moves it down the list; its socket stays its own.
    let with_admin = everything_to(&[("admin", admin), ("web", second)], "1");
    proxy.reload(compiled(&with_admin)).unwrap();
    assert_eq!(send(get(web, "/")).await.1["x-upstream"], "second");

    // Without the listener in the config there is no route for what comes in on its socket.
    proxy
        .reload(compiled(&everything_to(&[("admin", admin)], "2")))
        .unwrap();
    assert_eq!(send(get(web, "/")).await.0, StatusCode::NOT_FOUND);

    proxy
        .reload(compiled(&everything_to(&[("web", first)], "3")))
        .unwrap();
    assert_eq!(send(get(web, "/")).await.1["x-upstream"], "first");
}

/// The value of the sample that begins with `series`, which is its name and labels.
fn sample(scrape: &str, series: &str) -> u64 {
    let line = scrape
        .lines()
        .find(|line| line.starts_with(series))
        .unwrap_or_else(|| panic!("{series} is not in\n{scrape}"));
    line.rsplit(' ').next().unwrap().parse().unwrap()
}

/// `proxy`'s scrape once each of `expected` reads its value, or, after a while, the series
/// that do not, failed. An answer is counted as it goes, which a client that has read all
/// of it can come before; and a scrape reads one series after another, so one that has its
/// value says nothing of another. Every series a test reads from the scrape goes in
/// `expected`.
async fn scrape_when(proxy: &Proxy, expected: &[(&str, u64)]) -> String {
    let began = Instant::now();
    loop {
        let scrape = proxy.metrics();
        let settled = expected
            .iter()
            .all(|(series, value)| sample(&scrape, series) == *value);
        if settled || began.elapsed() > Duration::from_secs(10) {
            for (series, value) in expected {
                assert_eq!(sample(&scrape, series), *value, "{series}");
            }
            return scrape;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn what_happens_is_counted_and_a_reload_resets_nothing() {
    let (up, nowhere) = (upstream("up").await, dead_endpoint().await);
    let config = everything_to(&[("dead", nowhere), ("web", up)], "0");
    let (proxy, addresses) = reloadable_proxy(&config).await;
    let (web, dead) = (addresses["web"], addresses["dead"]);

    for _ in 0..3 {
        assert_eq!(send(get(web, "/")).await.0, 200);
    }
    assert_eq!(send(get(web, "/..%2f")).await.0, 400);
    assert_eq!(send(get(dead, "/")).await.0, 502);

    let head_time = "edgerush_listener_time_to_response_head_seconds";
    let web_counted = format!("{head_time}_count{{listener=\"web\"}}");
    let web_responses = "edgerush_listener_responses_total{listener=\"web\",class=";
    let answers = "edgerush_listener_local_answers_total{listener=";
    scrape_when(
        &proxy,
        &[
            (&format!("{web_responses}\"2xx\"}}"), 3),
            (&format!("{web_responses}\"4xx\"}}"), 1),
            (&format!("{web_responses}\"5xx\"}}"), 0),
            (&format!("{answers}\"web\",reason=\"bad_path\"}}"), 1),
            (
                &format!("{answers}\"dead\",reason=\"upstream_failed\"}}"),
                1,
            ),
            (&web_counted, 4),
            (
                &format!("{head_time}_bucket{{listener=\"web\",le=\"+Inf\"}}"),
                4,
            ),
            (&format!("{head_time}_count{{listener=\"dead\"}}"), 1),
            ("edgerush_upstream_requests_total{upstream=\"web\"}", 3),
            (
                "edgerush_upstream_responses_total{upstream=\"web\",class=\"2xx\"}",
                3,
            ),
            ("edgerush_upstream_failures_total{upstream=\"web\"}", 0),
            ("edgerush_upstream_requests_total{upstream=\"dead\"}", 1),
            ("edgerush_upstream_failures_total{upstream=\"dead\"}", 1),
            // Every request came on a connection of its own.
            (
                "edgerush_listener_connections_accepted_total{listener=\"web\"}",
                4,
            ),
        ],
    )
    .await;
    // And the clients are gone again.
    let active = "edgerush_listener_connections_active{listener=\"web\"}";
    within(async {
        while sample(&proxy.metrics(), active) != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;

    // Another config, with the same names: counting goes on from where it was.
    let reloaded = everything_to(&[("dead", nowhere), ("web", up)], "1");
    proxy.reload(compiled(&reloaded)).unwrap();
    assert_eq!(send(get(web, "/")).await.0, 200);
    let scrape = scrape_when(
        &proxy,
        &[
            (&web_counted, 5),
            (&format!("{web_responses}\"2xx\"}}"), 4),
            ("edgerush_upstream_requests_total{upstream=\"web\"}", 4),
            ("edgerush_config_reloads_total", 1),
        ],
    )
    .await;
    assert!(sample(&scrape, "edgerush_config_last_reload_timestamp_seconds") > 1_700_000_000);
}

/// Serves scrapes of `proxy` as the data plane does: a thread of its own, a single-threaded
/// runtime and a `LocalSet`. Returns where.
fn scraped(proxy: Arc<Proxy>) -> SocketAddr {
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let scrape = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        let socket = {
            let _entered = runtime.enter();
            TcpListener::from_std(socket).unwrap()
        };
        // Serving never ends, so neither does this: the thread goes with the process.
        local.block_on(&runtime, proxy.serve_metrics(socket));
    });
    scrape
}

#[tokio::test(flavor = "multi_thread")]
async fn the_scrape_endpoint_serves_what_was_counted_and_nothing_else() {
    let up = upstream("up").await;
    let (proxy, addresses) = reloadable_proxy(&everything_to(&[("web", up)], "0")).await;
    let scrape = scraped(Arc::clone(&proxy));
    assert_eq!(send(get(addresses["web"], "/")).await.0, 200);

    // An HTTP/1 answer is counted once its head has gone (14 §4), on the worker's thread,
    // and the client may read it, and scrape, first: the scrape is asked again until the
    // count has come, a few seconds at most.
    let web_2xx = "edgerush_listener_responses_total{listener=\"web\",class=\"2xx\"}";
    let deadline = Instant::now() + Duration::from_secs(5);
    let (status, headers, body) = loop {
        let scraped = send(get(scrape, "/metrics")).await;
        if sample(&scraped.2, web_2xx) == 1 || Instant::now() > deadline {
            break scraped;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(status, 200);
    assert_eq!(
        headers["content-type"],
        "text/plain; version=0.0.4; charset=utf-8"
    );
    assert_eq!(sample(&body, web_2xx), 1);

    // A query is the scraper's business; any other path or method is not served.
    assert_eq!(send(get(scrape, "/metrics?name=x")).await.0, 200);
    let head = request(Method::HEAD, scrape, "/metrics");
    let (status, _, body) = send(head.body(Empty::new().boxed()).unwrap()).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, ""));
    assert_eq!(send(get(scrape, "/")).await.0, 404);
    assert_eq!(send(get(scrape, "/metrics/")).await.0, 404);
    let post = request(Method::POST, scrape, "/metrics");
    let (status, headers, _) = send(post.body(Empty::new().boxed()).unwrap()).await;
    assert_eq!(status, 405);
    assert_eq!(headers["allow"], "GET, HEAD");

    // Scrapes are not traffic: no listener counts them.
    assert_eq!(sample(&proxy.metrics(), web_2xx), 1);
}

/// A scrape that starts within a second of the last render is given the same text, what
/// was counted since included or not; one that starts later is given a new one (08 §4).
#[tokio::test(flavor = "multi_thread")]
async fn scrapes_within_a_second_share_one_render() {
    let up = upstream("up").await;
    let (proxy, addresses) = reloadable_proxy(&everything_to(&[("web", up)], "0")).await;
    let scrape = scraped(Arc::clone(&proxy));
    let web_2xx = "edgerush_listener_responses_total{listener=\"web\",class=\"2xx\"}";

    let rendered = Instant::now();
    let first = send(get(scrape, "/metrics")).await.2;
    assert_eq!(sample(&first, web_2xx), 0);
    assert_eq!(send(get(addresses["web"], "/")).await.0, 200);
    // Counted once its head has gone, on the worker's thread (14 §4).
    while sample(&proxy.metrics(), web_2xx) != 1 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let second = send(get(scrape, "/metrics")).await.2;
    // A machine slow enough to take a second over this has started a new render, and the
    // test cannot tell: it holds the text to the first only when inside the second.
    if rendered.elapsed() < Duration::from_millis(900) {
        assert_eq!(second, first);
    }

    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let third = send(get(scrape, "/metrics")).await.2;
    assert_eq!(sample(&third, web_2xx), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_scrape_endpoint_speaks_http1_only() {
    let up = upstream("up").await;
    let (proxy, _) = reloadable_proxy(&everything_to(&[("web", up)], "0")).await;
    let scrape = scraped(proxy);

    // Our own HTTP/1 server serves it, so a client that starts HTTP/2 with prior knowledge
    // is told the version is not spoken, and the connection closes rather than being
    // taken up.
    let mut http2 = get(scrape, "/metrics");
    *http2.version_mut() = Version::HTTP_2;
    let answer = within(client(true).request(http2)).await;
    assert!(answer.is_err(), "{answer:?} was answered over HTTP/2");
    let answer = raw(scrape, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await;
    assert!(
        answer.starts_with("HTTP/1.1 505 "),
        "{answer:?} is not a 505"
    );
}

/// The scrape socket serves ten connections at once: an eleventh waits in the backlog,
/// unanswered, until one of the ten ends, and is served then (08 §4).
#[tokio::test(flavor = "multi_thread")]
async fn a_scrape_past_ten_connections_waits_until_one_ends() {
    let up = upstream("up").await;
    let (proxy, _) = reloadable_proxy(&everything_to(&[("web", up)], "0")).await;
    let scrape = scraped(proxy);
    let mut idle = Vec::new();
    for _ in 0..10 {
        let mut stream = TcpStream::connect(scrape).await.unwrap();
        // Answered, so certainly taken from the backlog before the eleventh is in it: a
        // connect returns when the client has its handshake's answer, which can be before
        // the server has queued the connection. Then idle, kept alive.
        stream
            .write_all(b"HEAD /metrics HTTP/1.1\r\nhost: scrape.test\r\n\r\n")
            .await
            .unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0; 1];
            assert_eq!(within(stream.read(&mut byte)).await.unwrap(), 1, "closed");
            head.push(byte[0]);
        }
        assert!(head.starts_with(b"HTTP/1.1 200 "));
        idle.push(stream);
    }
    let mut eleventh = TcpStream::connect(scrape).await.unwrap();
    eleventh
        .write_all(b"GET /metrics HTTP/1.1\r\nhost: scrape.test\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    // Well inside the ten's first-request deadline, which would end them anyway.
    let mut first = [0; 1];
    let early = tokio::time::timeout(Duration::from_millis(500), eleventh.read(&mut first)).await;
    assert!(early.is_err(), "answered while ten were open: {early:?}");

    drop(idle.pop());
    let mut answer = Vec::new();
    within(eleventh.read_to_end(&mut answer)).await.unwrap();
    let answer = String::from_utf8_lossy(&answer);
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
}

/// Every scrape the cap lets in is served at once, each with a head of nearly the largest
/// size the server reads: the scrapes' storage is sized to hold them all.
#[tokio::test(flavor = "multi_thread")]
async fn ten_scrapes_with_the_largest_heads_are_served_at_once() {
    let up = upstream("up").await;
    let (proxy, _) = reloadable_proxy(&everything_to(&[("web", up)], "0")).await;
    let scrape = scraped(proxy);
    let padding = "a".repeat(60 * 1024);
    let mut scrapes = Vec::new();
    for _ in 0..10 {
        let mut stream = TcpStream::connect(scrape).await.unwrap();
        // The head all but its end, so that every one is held at once.
        let head =
            format!("GET /metrics HTTP/1.1\r\nhost: scrape.test\r\nx-padding: {padding}\r\n");
        stream.write_all(head.as_bytes()).await.unwrap();
        scrapes.push(stream);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    for stream in &mut scrapes {
        stream
            .write_all(b"connection: close\r\n\r\n")
            .await
            .unwrap();
    }
    for (at, mut stream) in scrapes.into_iter().enumerate() {
        let mut answer = Vec::new();
        within(stream.read_to_end(&mut answer)).await.unwrap();
        let answer = String::from_utf8_lossy(&answer);
        assert!(
            answer.starts_with("HTTP/1.1 200 "),
            "scrape {at}: {}",
            answer.lines().next().unwrap_or("closed unanswered")
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_accepted_on_one_thread_is_served_on_another() {
    let up = upstream("up").await;
    let config = compiled(&everything_to(&[("web", up)], "0"));
    let proxy = Arc::new(under_test(config));
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();

    // A worker of its own: a thread with a runtime that is given connections, and serves
    // each to its end.
    let (hand_over, mut handed) = mpsc::channel::<std::net::TcpStream>(4);
    let (served, was_served) = std::sync::mpsc::channel();
    let shared = Arc::clone(&proxy);
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        runtime.block_on(local.run_until(async move {
            let worker = Worker::new(shared);
            while let Some(stream) = handed.recv().await {
                let stream = TcpStream::from_std(stream).unwrap();
                Rc::clone(&worker).serve_connection(0, stream).await;
                served.send(std::thread::current().id()).unwrap();
            }
        }));
    });

    // Accepted here, on the test's runtime, and handed over as a socket of the standard
    // library's, which belongs to no runtime.
    tokio::spawn(async move {
        loop {
            let (stream, _) = socket.accept().await.unwrap();
            hand_over.send(stream.into_std().unwrap()).await.unwrap();
        }
    });

    let (status, headers, _) = send(get(address, "/")).await;
    assert_eq!(status, 200);
    assert_eq!(headers["x-upstream"], "up");
    // The client is gone, so the connection came to its end, where it was served.
    let served_by = was_served.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_ne!(served_by, std::thread::current().id());
    let accepted = "edgerush_listener_connections_accepted_total{listener=\"web\"}";
    assert_eq!(sample(&proxy.metrics(), accepted), 1);
}

#[test]
fn a_failure_to_accept_is_counted_and_only_some_are_waited_after() {
    let config = compiled(&everything_to(
        &[("web", "127.0.0.1:1".parse().unwrap())],
        "0",
    ));
    let proxy = under_test(config);
    let gone = std::io::Error::from(std::io::ErrorKind::ConnectionAborted);
    assert_eq!(proxy.accept_failed(0, &gone), None);
    // Out of file descriptors: accepting again at once would fail again at once.
    let exhausted = std::io::Error::other("too many open files");
    assert!(proxy.accept_failed(0, &exhausted).is_some());
    let errors = "edgerush_listener_accept_errors_total{listener=\"web\"}";
    assert_eq!(sample(&proxy.metrics(), errors), 2);
}

// ---- what a reload does to the connections a worker is keeping ----

/// One listener, and a rule per upstream chosen by the first segment of the path, so that
/// several upstreams are reachable through one proxy and told apart by the answer.
fn routed_to(upstreams: &[(&str, SocketAddr)]) -> String {
    let mut yaml = String::from(
        "listeners:\n  web: { address: \"127.0.0.1:0\", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }\nroutes:\n  \
         - name: everything\n    listeners: [web]\n    hostnames:\n      \
         - { name: \"*\", falls_through: true }\n    rules:\n",
    );
    for (name, _) in upstreams {
        yaml += &format!(
            "      - matches:\n          - path: {{ prefix: /{name} }}\n        \
             forward: {{ backends: [{{ upstream: {name}, weight: 1 }}] }}\n"
        );
    }
    yaml += "upstreams:\n";
    for (name, address) in upstreams {
        yaml += &format!(
            "  {name}: {{ load_balancer: p2c, endpoints: {{ listed: [\"{address}\"] }} }}\n"
        );
    }
    yaml
}

/// Asks through `client` and gives back which upstream answered.
async fn answered_by(
    client: &Client<HttpConnector, ClientBody>,
    web: SocketAddr,
    path: &str,
) -> String {
    let (status, headers, _) = send_with(client, get(web, path)).await;
    assert_eq!(status, StatusCode::OK, "asking for {path}");
    headers["x-upstream"].to_str().unwrap().to_owned()
}

/// A compiled config orders upstreams by name, so one called `aaa` moves every other
/// upstream along by one. Connections are kept for the destination and not for where it
/// sat, so they stay with the upstream they were opened for
/// ([13 §3](../../../docs/13-http1-upstream.md)).
///
/// **The answer alone would not show this.** A worker that handed `alpha`'s request the
/// socket it had opened for `beta` would deliver an answer from the wrong backend and say
/// nothing about it, which is why the backend is named in the answer and the connections
/// are counted.
#[tokio::test(flavor = "multi_thread")]
async fn a_reload_that_moves_an_upstream_along_leaves_its_connections_where_they_were() {
    let (alpha, alpha_opened) = counted_upstream("alpha").await;
    let (beta, beta_opened) = counted_upstream("beta").await;
    let (shifter, _) = counted_upstream("shifter").await;
    let (proxy, addresses) =
        reloadable_proxy(&routed_to(&[("alpha", alpha), ("beta", beta)])).await;
    let web = addresses["web"];
    let client = client(false);

    assert_eq!(answered_by(&client, web, "/alpha").await, "alpha");
    assert_eq!(answered_by(&client, web, "/beta").await, "beta");
    assert_eq!(alpha_opened.load(Ordering::SeqCst), 1);
    assert_eq!(beta_opened.load(Ordering::SeqCst), 1);

    // `aaa` sorts before both, so both move along by one.
    let moved = routed_to(&[("aaa", shifter), ("alpha", alpha), ("beta", beta)]);
    proxy.reload(compiled(&moved)).unwrap();

    assert_eq!(answered_by(&client, web, "/alpha").await, "alpha");
    assert_eq!(answered_by(&client, web, "/beta").await, "beta");
    assert_eq!(answered_by(&client, web, "/aaa").await, "shifter");
    // On the very sockets opened before the reload: neither destination changed, so what
    // was kept for each is still theirs to use.
    assert_eq!(
        alpha_opened.load(Ordering::SeqCst),
        1,
        "alpha opened another"
    );
    assert_eq!(beta_opened.load(Ordering::SeqCst), 1, "beta opened another");
}

/// A destination taken out of a config and put back is a new destination, whatever it is
/// called and wherever it points. Nothing here can tell whether what answers at that
/// address is what answered before, so nothing kept for the old one is used for the new.
#[tokio::test(flavor = "multi_thread")]
async fn an_upstream_that_goes_and_comes_back_is_not_the_one_that_left() {
    let (alpha, opened) = counted_upstream("alpha").await;
    let (beta, _) = counted_upstream("beta").await;
    let (proxy, addresses) =
        reloadable_proxy(&routed_to(&[("alpha", alpha), ("beta", beta)])).await;
    let web = addresses["web"];
    let client = client(false);

    assert_eq!(answered_by(&client, web, "/alpha").await, "alpha");
    assert_eq!(opened.load(Ordering::SeqCst), 1);

    // Gone. What was kept for it is kept for nothing now.
    proxy
        .reload(compiled(&routed_to(&[("beta", beta)])))
        .unwrap();
    let (status, _, _) = send_with(&client, get(web, "/alpha")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // And back, at the address it had before.
    let back = routed_to(&[("alpha", alpha), ("beta", beta)]);
    proxy.reload(compiled(&back)).unwrap();
    assert_eq!(answered_by(&client, web, "/alpha").await, "alpha");

    // The recreated destination has a key of its own, so the connection retired with the
    // old one is not used for it ([13 §3](../../../docs/13-http1-upstream.md)).
    assert_eq!(
        opened.load(Ordering::SeqCst),
        2,
        "a retired connection was used again"
    );
}

/// Two upstreams that point at one address are two destinations. What they are for
/// differs, whatever they currently resolve to, and a socket opened for one is never lent
/// to the other ([13 §3](../../../docs/13-http1-upstream.md)).
#[tokio::test(flavor = "multi_thread")]
async fn two_upstreams_at_one_address_do_not_share_a_connection() {
    let (backend, opened) = counted_upstream("shared").await;
    let (_proxy, addresses) =
        reloadable_proxy(&routed_to(&[("alpha", backend), ("beta", backend)])).await;
    let web = addresses["web"];
    let client = client(false);

    assert_eq!(answered_by(&client, web, "/alpha").await, "shared");
    assert_eq!(answered_by(&client, web, "/beta").await, "shared");
    // Asked again, so that what is counted is two destinations and not two first requests.
    assert_eq!(answered_by(&client, web, "/alpha").await, "shared");
    assert_eq!(answered_by(&client, web, "/beta").await, "shared");

    // One connection each, kept and reused: separate, and separately reused.
    assert_eq!(
        opened.load(Ordering::SeqCst),
        2,
        "two upstreams shared a connection"
    );
}

// ---- an HTTP/2 client in front of it ----

/// Says so when it is dropped, which is how a test sees a request being let go of.
struct Tells(mpsc::UnboundedSender<()>);

impl Drop for Tells {
    fn drop(&mut self) {
        let _told = self.0.send(());
    }
}

/// An upstream that answers `/quick` at once and never answers `/hang`.
///
/// It says when it has been asked to hang and again when that request is let go of, so
/// that a test waits for what it means rather than sleeping and hoping.
struct Hanging {
    address: SocketAddr,
    asked: mpsc::UnboundedReceiver<()>,
    released: mpsc::UnboundedReceiver<()>,
}

async fn hanging_upstream() -> Hanging {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let (saw, asked) = mpsc::unbounded_channel();
    let (gone, released) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (stream, _) = socket.accept().await.unwrap();
            let (saw, gone) = (saw.clone(), gone.clone());
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let (saw, gone) = (saw.clone(), gone.clone());
                    async move {
                        if request.uri().path() == "/hang" {
                            let _told = saw.send(());
                            // Dropped when this request is dropped, which happens when the
                            // connection carrying it goes.
                            let _releases = Tells(gone);
                            // Never answered, so the exchange in front of it stays open
                            // until something cancels it.
                            std::future::pending::<()>().await;
                        }
                        Ok::<_, Infallible>(upstream_answer("quick", request))
                    }
                });
                let _closed = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    Hanging {
        address,
        asked,
        released,
    }
}

/// A stream cancelled takes nothing with it but itself: another stream on the same
/// connection is answered while it is still waiting, and the connection goes on carrying
/// streams after it is gone.
///
/// **The connection is made here rather than taken from a client's pool.** A pooled client
/// that quietly opened a second connection would make a test of "the same connection" pass
/// without one, so there is one here and every stream is on it
/// ([13 §5](../../../docs/13-http1-upstream.md)).
#[tokio::test(flavor = "multi_thread")]
async fn cancelling_one_http2_stream_leaves_the_rest_of_its_connection_alone() {
    let mut upstream = hanging_upstream().await;
    let backend = upstream.address;
    let (_proxy, addresses) = reloadable_proxy(&everything_to(&[("web", backend)], "0")).await;
    let web = addresses["web"];

    let stream = TcpStream::connect(web).await.unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    let _pumping = tokio::spawn(connection);

    // A stream that will never be answered, left in flight.
    let hanging = {
        let mut sender = sender.clone();
        tokio::spawn(async move {
            let hang = in_version(get(web, "/hang"), Version::HTTP_2);
            sender.send_request(hang).await
        })
    };
    // Waited for rather than slept on: the upstream says when it has the request.
    within(upstream.asked.recv()).await.unwrap();

    // Another stream on that same connection, answered while the first still waits.
    let answered = within(sender.send_request(in_version(get(web, "/quick"), Version::HTTP_2)))
        .await
        .unwrap();
    assert_eq!(answered.status(), StatusCode::OK);
    assert_eq!(answered.headers()["x-upstream"], "quick");
    let body = within(answered.into_body().collect()).await.unwrap();
    assert!(!body.to_bytes().is_empty());

    // And now the first is cancelled.
    hanging.abort();
    let _ended = hanging.await;

    // The cancel reaches the upstream: the request it was still holding is let go of.
    // Without this the test would pass on a proxy that quietly kept the exchange alive
    // for as long as the upstream cared to hold it.
    within(upstream.released.recv()).await.unwrap();

    // And the connection is still the connection.
    let answered = within(sender.send_request(in_version(get(web, "/quick"), Version::HTTP_2)))
        .await
        .unwrap();
    assert_eq!(
        answered.status(),
        StatusCode::OK,
        "the cancel took the connection with it"
    );
    assert_eq!(answered.headers()["x-upstream"], "quick");
    let body = within(answered.into_body().collect()).await.unwrap();
    assert!(!body.to_bytes().is_empty());
}

// ===== HTTP/2 clients, served by EdgeRush's own server over h2 (15 step 2) =====

/// An HTTP/2 request to `target` on the everything-to-`any` proxy at `proxy`.
fn h2(method: Method, proxy: SocketAddr, target: &str, body: ClientBody) -> Request<ClientBody> {
    Request::builder()
        .method(method)
        .version(Version::HTTP_2)
        .uri(format!("http://{proxy}{target}"))
        .body(body)
        .unwrap()
}

/// An upstream that reads a request's head and answers every request with `answer`, as
/// written, and then closes.
async fn saying(answer: &'static [u8]) -> SocketAddr {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = socket.accept().await.unwrap();
            tokio::spawn(async move {
                let mut seen = Vec::new();
                let mut byte = [0u8; 1];
                while !seen.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                        return;
                    }
                    seen.push(byte[0]);
                }
                let _ = stream.write_all(answer).await;
            });
        }
    });
    address
}

/// An upload over HTTP/2 reaches the upstream whole, and so does the answer that echoes it:
/// both directions stream through the one server, a megabyte each way.
#[tokio::test(flavor = "multi_thread")]
async fn an_http2_upload_and_its_echo_go_through_whole() {
    let any = upstream("any").await;
    let proxy = proxy(&everything_to(&[("web", any)], "0")).await["web"];
    let upload: Vec<u8> = (0..1 << 20).map(|n| (n % 251) as u8).collect();
    let body = Full::new(Bytes::from(upload.clone())).boxed();
    let response = within(client(true).request(h2(Method::POST, proxy, "/echo", body)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let echoed = within(response.into_body().collect()).await.unwrap();
    assert!(echoed.to_bytes() == upload, "the echo is not the upload");
}

/// What an upstream says about its connection to us never reaches an HTTP/2 client — h2
/// would refuse to send it — and the answer arrives all the same.
#[tokio::test(flavor = "multi_thread")]
async fn an_upstream_s_connection_fields_never_reach_an_http2_client() {
    let any = upstream("any").await;
    let proxy = proxy(&everything_to(&[("web", any)], "0")).await["web"];
    let request = h2(Method::GET, proxy, "/hop", Empty::new().boxed());
    let (status, headers, _) = send(request).await;
    assert_eq!(status, StatusCode::OK);
    for hop in ["connection", "keep-alive", "x-upstream-hop"] {
        assert!(
            !headers.contains_key(hop),
            "{hop} reached the client: {headers:?}"
        );
    }
    assert_eq!(headers["www-authenticate"], "Basic realm=\"origin\"");
}

/// An upstream's trailers reach an HTTP/2 client as trailers, after the body.
#[tokio::test(flavor = "multi_thread")]
async fn an_upstream_s_trailers_reach_an_http2_client() {
    let upstream = saying(
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ntrailer: x-sum\r\n\r\n\
          5\r\nhello\r\n0\r\nx-sum: 7\r\n\r\n",
    )
    .await;
    let proxy = proxy(&everything_to(&[("web", upstream)], "0")).await["web"];
    let request = h2(Method::GET, proxy, "/", Empty::new().boxed());
    let response = within(client(true).request(request)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let collected = within(response.into_body().collect()).await.unwrap();
    let trailers = collected.trailers().cloned();
    assert_eq!(collected.to_bytes(), Bytes::from_static(b"hello"));
    assert_eq!(
        trailers.map(|t| t["x-sum"].clone()),
        Some("7".parse().unwrap())
    );
}

/// An answer of the proxy's own, over HTTP/2, carries a date as every answer does.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_of_the_proxy_s_own_over_http2_is_dated() {
    let proxy = shop().await;
    // The authority is the proxy's address, which no route is for.
    let (status, headers, _) = send(h2(Method::GET, proxy, "/", Empty::new().boxed())).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(headers.contains_key("date"), "{headers:?}");
}

/// Twice the streams the server allows at once, on one connection: the client holds back
/// what does not fit, and every one is answered.
#[tokio::test(flavor = "multi_thread")]
async fn two_hundred_streams_on_one_connection_are_all_answered() {
    let any = upstream("any").await;
    let proxy = proxy(&everything_to(&[("web", any)], "0")).await["web"];
    let stream = TcpStream::connect(proxy).await.unwrap();
    let (sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    let _pumping = tokio::spawn(connection);
    let asked: Vec<_> = (0..200)
        .map(|n| {
            let mut sender = sender.clone();
            let request = h2(Method::GET, proxy, &format!("/n/{n}"), Empty::new().boxed());
            tokio::spawn(async move {
                let response = sender.send_request(request).await.unwrap();
                let status = response.status();
                let body = response.into_body().collect().await.unwrap().to_bytes();
                (status, body)
            })
        })
        .collect();
    for (n, asking) in asked.into_iter().enumerate() {
        let (status, body) = within(asking).await.unwrap();
        assert_eq!(status, StatusCode::OK);
        let seen = String::from_utf8(body.to_vec()).unwrap();
        assert!(seen.starts_with(&format!("GET /n/{n} ")), "{seen}");
    }
}

/// A config whose one rule sends everything to `web`, of `endpoints` balanced by
/// `balancer`, and sends a request up to twice more if it is answered 502 when `retry` is
/// set.
fn balanced(endpoints: &[SocketAddr], balancer: &str, retry: bool) -> String {
    let listed: Vec<String> = endpoints.iter().map(|at| format!("\"{at}\"")).collect();
    let retry = if retry {
        ", retry: { attempts: 2, http_statuses: [502], on_timeout: false, backoff_base_ms: 1, backoff_max_ms: 1 }"
    } else {
        ""
    };
    format!(
        "listeners:\n  web: {{ address: \"127.0.0.1:0\", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}\n\
         routes:\n  - name: everything\n    listeners: [web]\n    hostnames:\n      - {{ name: \"*\", falls_through: true }}\n    rules:\n      \
         - matches:\n          - path: {{ prefix: / }}\n        forward: {{ backends: [{{ upstream: web, weight: 1 }}]{retry} }}\n\
         upstreams:\n  web: {{ load_balancer: {balancer}, endpoints: {{ listed: [{}] }} }}\n",
        listed.join(", ")
    )
}

/// `p2c` sends a pod that has stopped answering almost nothing more once it holds a request:
/// its count stays up while the other's comes back down (03 §6). Picked at random, it would
/// be sent half of them.
#[tokio::test(flavor = "multi_thread")]
async fn p2c_keeps_away_from_a_pod_that_has_stopped_answering() {
    let mut stalled = hanging_upstream().await;
    let answering = upstream("answering").await;
    let listeners = proxy(&balanced(&[stalled.address, answering], "p2c", false)).await;

    let mut held = Vec::new();
    for _ in 0..20 {
        let asking = tokio::spawn(send(get(listeners["web"], "/hang")));
        // Answered at once by the pod that answers; still waiting after this long, held by
        // the one that does not — and left waiting, so that it stays in flight.
        tokio::time::sleep(Duration::from_millis(100)).await;
        if asking.is_finished() {
            let (status, headers, _) = asking.await.unwrap();
            assert_eq!(status, StatusCode::OK);
            assert_eq!(headers["x-upstream"], "answering");
        } else {
            held.push(asking);
        }
    }
    let mut asked = 0;
    while stalled.asked.try_recv().is_ok() {
        asked += 1;
    }
    assert_eq!(asked, held.len());
    // The first to land there, and at most a tie or two while an answer's count was still
    // coming off: random would have sent ten.
    assert!(
        (1..=3).contains(&asked),
        "the stalled pod was sent {asked} of 20"
    );
}

/// `round_robin` takes each endpoint in turn: nine requests to three endpoints are three
/// each, whichever the worker started at (03 §6).
#[tokio::test(flavor = "multi_thread")]
async fn round_robin_gives_each_endpoint_its_turn() {
    let endpoints = [
        upstream("one").await,
        upstream("two").await,
        upstream("three").await,
    ];
    let listeners = proxy(&balanced(&endpoints, "round_robin", false)).await;
    let mut served: BTreeMap<String, usize> = BTreeMap::new();
    for _ in 0..9 {
        let (status, headers, _) = send(get(listeners["web"], "/")).await;
        assert_eq!(status, StatusCode::OK);
        *served
            .entry(headers["x-upstream"].to_str().unwrap().to_owned())
            .or_default() += 1;
    }
    let expected: BTreeMap<String, usize> = [("one", 3), ("three", 3), ("two", 3)]
        .map(|(name, n)| (name.to_owned(), n))
        .into();
    assert_eq!(served, expected);
}

/// A retry keeps away from every endpoint that has failed it (03 §6): with two of three
/// endpoints answering nothing, two retries always reach the third. Drawn afresh, a
/// request would end on one of the silent two about one time in five.
#[tokio::test(flavor = "multi_thread")]
async fn a_retry_keeps_away_from_the_endpoints_that_failed_it() {
    let silent = [dead_endpoint().await, dead_endpoint().await];
    let answering = upstream("answering").await;
    for balancer in ["p2c", "round_robin"] {
        let endpoints = [silent[0], silent[1], answering];
        let listeners = proxy(&balanced(&endpoints, balancer, true)).await;
        for _ in 0..30 {
            let (status, headers, _) = send(get(listeners["web"], "/")).await;
            assert_eq!(status, StatusCode::OK, "{balancer}");
            assert_eq!(headers["x-upstream"], "answering");
        }
    }
}

/// A mirror's copy is load on the mirror's backend like any exchange (03 §6): with the
/// mirror's two endpoints holding every copy unanswered, `p2c` sends each copy to the one
/// with fewer, so after every second request both have as many.
#[tokio::test(flavor = "multi_thread")]
async fn a_mirrors_copy_counts_against_the_mirrors_backend() {
    let mut one = hanging_upstream().await;
    let mut two = hanging_upstream().await;
    let primary = upstream("primary").await;
    let yaml = balanced(&[primary], "p2c", false)
        .replace(
            "        forward:",
            "        filters: [{ type: request_mirror, upstream: shadow, fraction: { numerator: 1, denominator: 1 } }]\n        forward:",
        )
        + &format!(
            "  shadow: {{ load_balancer: p2c, endpoints: {{ listed: [\"{}\", \"{}\"] }} }}\n",
            one.address, two.address
        );
    let listeners = proxy(&yaml).await;
    let (mut at_one, mut at_two) = (0, 0);
    for sent in 1..=20 {
        let (status, headers, _) = send(get(listeners["web"], "/hang")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["x-upstream"], "primary");
        // The copy reaches its endpoint after the request's own answer, or about then.
        within(async {
            while at_one + at_two < sent {
                while one.asked.try_recv().is_ok() {
                    at_one += 1;
                }
                while two.asked.try_recv().is_ok() {
                    at_two += 1;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        if sent % 2 == 0 {
            assert_eq!(at_one, at_two, "after {sent}");
        }
    }
}

/// An endpoint a reload adds beside two its upstream keeps starts its slow start (03 §6):
/// an hour into a ramp of an hour, it counts for a tenth of the others, and takes about one
/// request in twenty-one where it would otherwise take one in three — but it does take some,
/// from the first.
#[tokio::test(flavor = "multi_thread")]
async fn an_endpoint_added_by_a_reload_ramps_up_slowly() {
    let kept = [upstream("kept").await, upstream("kept").await];
    let added = upstream("added").await;
    let slow = |yaml: String| {
        yaml.replace(
            "  web: { load_balancer: p2c,",
            "  web: { load_balancer: p2c, slow_start: { window_ms: 3600000 },",
        )
    };
    let (proxy, listeners) = reloadable_proxy(&slow(balanced(&kept, "p2c", false))).await;
    proxy
        .reload(compiled(&slow(balanced(
            &[kept[0], kept[1], added],
            "p2c",
            false,
        ))))
        .unwrap();
    let mut to_added = 0;
    for _ in 0..300 {
        let (status, headers, _) = send(get(listeners["web"], "/")).await;
        assert_eq!(status, StatusCode::OK);
        if headers["x-upstream"] == "added" {
            to_added += 1;
        }
    }
    // About 14 of 300; a third would be 100.
    assert!((1..=40).contains(&to_added), "{to_added} of 300");
}
