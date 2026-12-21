//! gRPC through the data plane, as a real gRPC client and server see it
//! ([15 §6](../../../docs/15-http2-and-grpc.md)).
//!
//! tonic on both sides, its client calling through the proxy to its server over HTTP/2
//! without TLS: all four call shapes, a status of the upstream's own, and a deadline the
//! gateway enforces. Messages are opaque bytes to all three, as they are to the gateway.
//!
//! And a browser's grpc-web calls, bridged by a rule that says so
//! ([03 §5](../../../docs/03-data-plane.md)), to the same server: written as a browser's
//! client writes them, over HTTP/1.1 and HTTP/2, binary and text.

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

use bytes::{Buf, BufMut, Bytes};
use edgerush_config::{Config, compile};
use edgerush_proxy::{H1Limits, Proxy, Worker};
use http::uri::PathAndQuery;
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_stream::StreamExt;
use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
use tonic::transport::Channel;
use tonic::{Code, Request, Response, Status, Streaming};

/// Messages as they come: bytes, encoded and decoded as themselves.
#[derive(Debug, Clone, Copy, Default)]
struct Raw;

impl Codec for Raw {
    type Encode = Bytes;
    type Decode = Bytes;
    type Encoder = Raw;
    type Decoder = Raw;
    fn encoder(&mut self) -> Raw {
        Raw
    }
    fn decoder(&mut self) -> Raw {
        Raw
    }
}

impl Encoder for Raw {
    type Item = Bytes;
    type Error = Status;
    fn encode(&mut self, item: Bytes, dst: &mut EncodeBuf<'_>) -> Result<(), Status> {
        dst.put(item);
        Ok(())
    }
}

impl Decoder for Raw {
    type Item = Bytes;
    type Error = Status;
    fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Bytes>, Status> {
        let length = src.remaining();
        Ok(Some(src.copy_to_bytes(length)))
    }
}

type Boxed<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type Messages = Pin<Box<dyn tokio_stream::Stream<Item = Result<Bytes, Status>> + Send>>;

/// The upstream: one service, `test.Echo`, with a method of every shape.
#[derive(Debug, Clone, Copy)]
struct Echo;

/// Unary: the message back. `Fail` answers `NOT_FOUND`; `Slow` takes a second.
struct Unary;
impl tonic::server::UnaryService<Bytes> for Unary {
    type Response = Bytes;
    type Future = Boxed<Result<Response<Bytes>, Status>>;
    fn call(&mut self, request: Request<Bytes>) -> Self::Future {
        Box::pin(async move { Ok(Response::new(request.into_inner())) })
    }
}

struct Fail;
impl tonic::server::UnaryService<Bytes> for Fail {
    type Response = Bytes;
    type Future = Boxed<Result<Response<Bytes>, Status>>;
    fn call(&mut self, _request: Request<Bytes>) -> Self::Future {
        Box::pin(async {
            Err(Status::with_details(
                Code::NotFound,
                "nobody by that name",
                Bytes::from_static(b"details"),
            ))
        })
    }
}

struct Slow;
impl tonic::server::UnaryService<Bytes> for Slow {
    type Response = Bytes;
    type Future = Boxed<Result<Response<Bytes>, Status>>;
    fn call(&mut self, request: Request<Bytes>) -> Self::Future {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Ok(Response::new(request.into_inner()))
        })
    }
}

/// Client streaming: every message, joined.
struct Gather;
impl tonic::server::ClientStreamingService<Bytes> for Gather {
    type Response = Bytes;
    type Future = Boxed<Result<Response<Bytes>, Status>>;
    fn call(&mut self, request: Request<Streaming<Bytes>>) -> Self::Future {
        Box::pin(async move {
            let mut messages = request.into_inner();
            let mut joined = Vec::new();
            while let Some(message) = messages.next().await {
                joined.extend_from_slice(&message?);
            }
            Ok(Response::new(Bytes::from(joined)))
        })
    }
}

/// Server streaming: the message, a byte at a time.
struct Scatter;
impl tonic::server::ServerStreamingService<Bytes> for Scatter {
    type Response = Bytes;
    type ResponseStream = Messages;
    type Future = Boxed<Result<Response<Messages>, Status>>;
    fn call(&mut self, request: Request<Bytes>) -> Self::Future {
        Box::pin(async move {
            let bytes: Vec<Result<Bytes, Status>> = request
                .into_inner()
                .iter()
                .map(|byte| Ok(Bytes::copy_from_slice(&[*byte])))
                .collect();
            let messages: Messages = Box::pin(tokio_stream::iter(bytes));
            Ok(Response::new(messages))
        })
    }
}

/// Server streaming: the message back three times.
struct Thrice;
impl tonic::server::ServerStreamingService<Bytes> for Thrice {
    type Response = Bytes;
    type ResponseStream = Messages;
    type Future = Boxed<Result<Response<Messages>, Status>>;
    fn call(&mut self, request: Request<Bytes>) -> Self::Future {
        Box::pin(async move {
            let message = request.into_inner();
            let messages: Messages = Box::pin(tokio_stream::iter(vec![Ok(message); 3]));
            Ok(Response::new(messages))
        })
    }
}

/// Bidirectional: each message back as it comes.
struct Mirror;
impl tonic::server::StreamingService<Bytes> for Mirror {
    type Response = Bytes;
    type ResponseStream = Messages;
    type Future = Boxed<Result<Response<Messages>, Status>>;
    fn call(&mut self, request: Request<Streaming<Bytes>>) -> Self::Future {
        Box::pin(async move {
            let messages: Messages = Box::pin(request.into_inner());
            Ok(Response::new(messages))
        })
    }
}

impl tower_service::Service<http::Request<hyper::body::Incoming>> for Echo {
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = Boxed<Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<hyper::body::Incoming>) -> Self::Future {
        let request = request.map(tonic::body::Body::new);
        let path = request.uri().path().to_owned();
        Box::pin(async move {
            let mut grpc = tonic::server::Grpc::new(Raw);
            Ok(match path.as_str() {
                "/test.Echo/Unary" => grpc.unary(Unary, request).await,
                "/test.Echo/Fail" => grpc.unary(Fail, request).await,
                "/test.Echo/Slow" => grpc.unary(Slow, request).await,
                "/test.Echo/Gather" => grpc.client_streaming(Gather, request).await,
                "/test.Echo/Scatter" => grpc.server_streaming(Scatter, request).await,
                "/test.Echo/Thrice" => grpc.server_streaming(Thrice, request).await,
                "/test.Echo/Mirror" => grpc.streaming(Mirror, request).await,
                _ => Status::unimplemented("no such method").into_http(),
            })
        })
    }
}

/// Serves `Echo` over HTTP/2 without TLS, and says where.
async fn upstream() -> SocketAddr {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder;
    use hyper_util::service::TowerToHyperService;
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = socket.accept().await {
            tokio::spawn(async move {
                let _served = Builder::new(TokioExecutor::new())
                    .http2_only()
                    .serve_connection(TokioIo::new(stream), TowerToHyperService::new(Echo))
                    .await;
            });
        }
    });
    address
}

/// A data plane of one worker whose every request goes to `upstream`, spoken to in
/// HTTP/2, and where it listens.
async fn proxy_to(upstream: SocketAddr) -> SocketAddr {
    proxy_with(upstream, "").await
}

/// The same, its rule's `forward` saying `forward` besides its backends.
async fn proxy_with(upstream: SocketAddr, forward: &str) -> SocketAddr {
    let yaml = format!(
        r#"
listeners:
  web: {{ address: "127.0.0.1:0", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: echo
    listeners: [web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules:
      - matches: [{{ grpc: {{ service: test.Echo }} }}]
        forward: {{ backends: [{{ upstream: echo, weight: 1 }}]{forward} }}
upstreams:
  echo: {{ load_balancer: p2c, endpoints: {{ listed: ["{upstream}"] }}, protocol: http2 }}
"#
    );
    let config: Config = serde_saphyr::from_str(&yaml).unwrap();
    let proxy = Arc::new(Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap());
    let worker = Worker::with_limits(proxy, H1Limits::default());
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front = socket.local_addr().unwrap();
    let _serving = tokio::task::spawn_local(Rc::clone(&worker).serve(0, socket));
    let _sweeping = tokio::task::spawn_local(worker.maintain());
    front
}

/// A tonic client of `front`.
async fn client(front: SocketAddr) -> tonic::client::Grpc<Channel> {
    let channel = Channel::from_shared(format!("http://{front}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    tonic::client::Grpc::new(channel)
}

fn method(path: &'static str) -> PathAndQuery {
    PathAndQuery::from_static(path)
}

/// Bounded, so that a call nobody answers fails the test rather than hangs it.
async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(10), future)
        .await
        .expect("did not finish")
}

#[tokio::test]
async fn all_four_call_shapes_go_through() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let front = proxy_to(upstream().await).await;
            let mut grpc = client(front).await;

            within(grpc.ready()).await.unwrap();
            let unary = within(grpc.unary(
                Request::new(Bytes::from_static(b"hello")),
                method("/test.Echo/Unary"),
                Raw,
            ))
            .await
            .unwrap();
            assert_eq!(unary.into_inner(), "hello");

            within(grpc.ready()).await.unwrap();
            let parts = tokio_stream::iter([
                Bytes::from_static(b"a"),
                Bytes::from_static(b"b"),
                Bytes::from_static(b"c"),
            ]);
            let gathered = within(grpc.client_streaming(
                Request::new(parts),
                method("/test.Echo/Gather"),
                Raw,
            ))
            .await
            .unwrap();
            assert_eq!(gathered.into_inner(), "abc");

            within(grpc.ready()).await.unwrap();
            let scattered = within(grpc.server_streaming(
                Request::new(Bytes::from_static(b"xyz")),
                method("/test.Echo/Scatter"),
                Raw,
            ))
            .await
            .unwrap();
            let mut scattered = scattered.into_inner();
            let mut pieces = Vec::new();
            while let Some(piece) = within(scattered.next()).await {
                pieces.push(piece.unwrap());
            }
            assert_eq!(pieces, ["x", "y", "z"]);

            within(grpc.ready()).await.unwrap();
            let (sending, sent) = tokio::sync::mpsc::channel::<Bytes>(4);
            let outgoing = tokio_stream::wrappers::ReceiverStream::new(sent);
            let mirrored =
                within(grpc.streaming(Request::new(outgoing), method("/test.Echo/Mirror"), Raw));
            sending.send(Bytes::from_static(b"one")).await.unwrap();
            let mut mirrored = mirrored.await.unwrap().into_inner();
            assert_eq!(within(mirrored.next()).await.unwrap().unwrap(), "one");
            // Each goes back before the next is sent: the stream is carried both ways at
            // once, not gathered and handed over.
            sending.send(Bytes::from_static(b"two")).await.unwrap();
            assert_eq!(within(mirrored.next()).await.unwrap().unwrap(), "two");
            drop(sending);
            assert!(within(mirrored.next()).await.is_none());
        })
        .await;
}

#[tokio::test]
async fn the_upstreams_status_and_the_gateways_deadline_reach_the_client() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let front = proxy_to(upstream().await).await;
            let mut grpc = client(front).await;

            within(grpc.ready()).await.unwrap();
            let failed =
                within(grpc.unary(Request::new(Bytes::new()), method("/test.Echo/Fail"), Raw))
                    .await
                    .unwrap_err();
            assert_eq!(failed.code(), Code::NotFound);
            assert_eq!(failed.message(), "nobody by that name");
            // Its details, as binary metadata, as they came.
            assert_eq!(failed.details(), b"details");

            // The client's deadline goes up as `grpc-timeout` and ends the call long before
            // the upstream's second. tonic's client keeps the same deadline itself, from
            // before the call was sent, so it is usually first to give up and reports it
            // as CANCELLED; the gateway's own DEADLINE_EXCEEDED is pinned in its unit
            // tests (`a_grpc_calls_deadline_bounds_it_…`).
            within(grpc.ready()).await.unwrap();
            let mut call = Request::new(Bytes::new());
            call.set_timeout(Duration::from_millis(200));
            let asked = tokio::time::Instant::now();
            let exceeded = within(grpc.unary(call, method("/test.Echo/Slow"), Raw))
                .await
                .unwrap_err();
            assert!(
                matches!(exceeded.code(), Code::DeadlineExceeded | Code::Cancelled),
                "{exceeded:?}"
            );
            assert!(
                asked.elapsed() < Duration::from_millis(800),
                "{:?}",
                asked.elapsed()
            );

            // A method no route serves is one the gateway does not implement.
            within(grpc.ready()).await.unwrap();
            let unrouted =
                within(grpc.unary(Request::new(Bytes::new()), method("/other.Service/Do"), Raw))
                    .await
                    .unwrap_err();
            assert_eq!(unrouted.code(), Code::Unimplemented);
        })
        .await;
}

/// A message's frame, as gRPC and grpc-web write one: flag 0, its length, itself.
fn frame(message: &[u8]) -> Vec<u8> {
    let mut out = vec![0];
    out.extend_from_slice(&u32::try_from(message.len()).unwrap().to_be_bytes());
    out.extend_from_slice(message);
    out
}

/// A grpc-web body's frames: each one's flag byte and what it holds.
fn frames(mut body: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while !body.is_empty() {
        let length = u32::from_be_bytes(body[1..5].try_into().unwrap()) as usize;
        out.push((body[0], body[5..5 + length].to_vec()));
        body = &body[5 + length..];
    }
    out
}

fn base64(bytes: &[u8]) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .encode(bytes)
        .into_bytes()
}

/// A text body as a browser's client reads it: each group of four on its own.
fn unbase64(text: &[u8]) -> Vec<u8> {
    use base64::Engine;
    text.chunks(4)
        .flat_map(|group| {
            base64::engine::general_purpose::STANDARD
                .decode(group)
                .unwrap()
        })
        .collect()
}

/// What came back to a call: its status, its head and its whole body.
struct Answer {
    status: http::StatusCode,
    head: http::HeaderMap,
    body: Bytes,
}

impl Answer {
    fn says(&self, name: &str) -> Option<&str> {
        self.head.get(name).map(|value| value.to_str().unwrap())
    }
}

/// Sends `body` to `path` on `front` as a browser's client would, over `version`, with
/// `fields`.
async fn web_call(
    front: SocketAddr,
    version: http::Version,
    path: &str,
    fields: &[(&str, &str)],
    body: Vec<u8>,
) -> Answer {
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    let stream = tokio::net::TcpStream::connect(front).await.unwrap();
    let io = TokioIo::new(stream);
    let mut request = http::Request::post(match version {
        http::Version::HTTP_11 => path.to_owned(),
        _ => format!("http://{front}{path}"),
    })
    .header("x-grpc-web", "1");
    if version == http::Version::HTTP_11 {
        request = request.header("host", front.to_string());
    }
    for (name, value) in fields {
        request = request.header(*name, *value);
    }
    let request = request.body(Full::new(Bytes::from(body))).unwrap();
    let response = if version == http::Version::HTTP_11 {
        let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await.unwrap();
        tokio::spawn(connection);
        within(sender.send_request(request)).await.unwrap()
    } else {
        let (mut sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                .await
                .unwrap();
        tokio::spawn(connection);
        within(sender.send_request(request)).await.unwrap()
    };
    let (parts, body) = response.into_parts();
    let body = within(body.collect()).await.unwrap().to_bytes();
    Answer {
        status: parts.status,
        head: parts.headers,
        body,
    }
}

const BINARY: &[(&str, &str)] = &[
    ("content-type", "application/grpc-web+proto"),
    ("accept", "application/grpc-web"),
];
const TEXT: &[(&str, &str)] = &[
    ("content-type", "application/grpc-web-text"),
    ("accept", "application/grpc-web-text"),
];

/// A browser's grpc-web calls reach a gRPC server through a rule that bridges them, over
/// HTTP/1.1 and HTTP/2, binary and text: the messages as they were, the answer's trailers
/// as its last frame, a text answer padded at each message's end.
#[tokio::test]
async fn a_browsers_grpc_web_calls_reach_a_grpc_server() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let front = proxy_with(upstream().await, ", grpc_web: true").await;
            for version in [http::Version::HTTP_11, http::Version::HTTP_2] {
                let binary =
                    web_call(front, version, "/test.Echo/Unary", BINARY, frame(b"hello")).await;
                assert_eq!(binary.status, 200, "{version:?}");
                // The upstream's own type made grpc-web's: `application/grpc`, no suffix.
                assert_eq!(binary.says("content-type"), Some("application/grpc-web"));
                let read = frames(&binary.body);
                assert_eq!(read[0], (0, b"hello".to_vec()), "{version:?}");
                assert_eq!(read[1].0, 0x80);
                assert!(
                    String::from_utf8_lossy(&read[1].1).contains("grpc-status:0\r\n"),
                    "{:?}",
                    String::from_utf8_lossy(&read[1].1)
                );
                assert_eq!(read.len(), 2);

                // Streamed back a message at a time, in base64, each padded alone.
                let text = web_call(
                    front,
                    version,
                    "/test.Echo/Scatter",
                    TEXT,
                    base64(&frame(b"xyz")),
                )
                .await;
                assert_eq!(text.status, 200);
                assert_eq!(text.says("content-type"), Some("application/grpc-web-text"));
                let body = unbase64(&text.body);
                let read = frames(&body);
                let messages: Vec<&[u8]> = read
                    .iter()
                    .filter(|(flag, _)| *flag == 0)
                    .map(|(_, message)| &message[..])
                    .collect();
                assert_eq!(messages, [b"x", b"y", b"z"]);
                assert_eq!(read.last().unwrap().0, 0x80);
                let padded: Vec<u8> = read
                    .iter()
                    .flat_map(|(flag, message)| {
                        let mut whole = frame(message);
                        whole[0] = *flag;
                        base64(&whole)
                    })
                    .collect();
                assert_eq!(&text.body[..], &padded[..], "each frame padded alone");

                // The upstream's own status: a failure before any message is tonic's
                // trailers-only answer, its status in the head, passed on as it is.
                let failed = web_call(front, version, "/test.Echo/Fail", BINARY, frame(b"")).await;
                assert_eq!(failed.says("content-type"), Some("application/grpc-web"));
                assert_eq!(failed.says("grpc-status"), Some("5"), "{version:?}");
                // Percent-encoded, as gRPC says it on the wire.
                assert_eq!(
                    failed.says("grpc-message"),
                    Some("nobody%20by%20that%20name")
                );
                assert!(failed.body.is_empty());
            }
        })
        .await;
}

/// The gateway's own answers to a bridged call are gRPC's, trailers-only, in the content
/// type its client reads: a text body that is not base64 `INTERNAL`, a deadline already
/// past `DEADLINE_EXCEEDED`.
#[tokio::test]
async fn the_gateways_own_answers_to_a_bridged_call_are_grpc_webs() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let front = proxy_with(upstream().await, ", grpc_web: true").await;
            for version in [http::Version::HTTP_11, http::Version::HTTP_2] {
                let malformed = web_call(
                    front,
                    version,
                    "/test.Echo/Unary",
                    TEXT,
                    b"AAAA@AAA".to_vec(),
                )
                .await;
                assert_eq!(malformed.status, 200, "{version:?}");
                assert_eq!(
                    malformed.says("content-type"),
                    Some("application/grpc-web-text")
                );
                assert_eq!(malformed.says("grpc-status"), Some("13"), "{version:?}");
                // The gateway's own, not a backend's reading of a body cut short.
                assert_eq!(
                    malformed.says("grpc-message"),
                    Some("the call's grpc-web text is not base64")
                );
                assert!(malformed.body.is_empty());

                let mut late = BINARY.to_vec();
                late.push(("grpc-timeout", "0n"));
                let late = web_call(front, version, "/test.Echo/Unary", &late, frame(b"x")).await;
                assert_eq!(late.says("content-type"), Some("application/grpc-web"));
                assert_eq!(late.says("grpc-status"), Some("4"), "{version:?}");
            }
        })
        .await;
}

/// A rule that does not say so bridges nothing: the grpc-web call reaches the server as it
/// came, and its answer comes back as the server sent it, native gRPC's, its status in
/// HTTP trailers no browser can read. (tonic's server takes a binary grpc-web call as its
/// own, since its content type starts as gRPC's.) Native gRPC on a rule that bridges goes
/// through as ever.
#[tokio::test]
async fn only_a_rule_that_says_so_bridges_and_native_calls_are_untouched() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let upstream = upstream().await;
            let plain = proxy_to(upstream).await;
            let unbridged = web_call(
                plain,
                http::Version::HTTP_2,
                "/test.Echo/Unary",
                BINARY,
                frame(b"hello"),
            )
            .await;
            assert_eq!(unbridged.says("content-type"), Some("application/grpc"));
            assert!(
                frames(&unbridged.body).iter().all(|(flag, _)| *flag == 0),
                "no trailers' frame in the body"
            );

            let bridging = proxy_with(upstream, ", grpc_web: true").await;
            let mut grpc = client(bridging).await;
            within(grpc.ready()).await.unwrap();
            let unary = within(grpc.unary(
                Request::new(Bytes::from_static(b"native")),
                method("/test.Echo/Unary"),
                Raw,
            ))
            .await
            .unwrap();
            assert_eq!(unary.into_inner(), "native");
        })
        .await;
}

/// A request a real grpc-web client sent, recorded from it with its network stubbed out
/// (`tests/grpc-web/`): grpc-web's own JavaScript client, text and binary, and
/// connect-web's grpc-web transport. Each says `BytesValue { value: "hello" }`.
struct Recorded {
    path: String,
    fields: Vec<(String, String)>,
    body: Vec<u8>,
}

fn recorded(name: &'static str) -> Recorded {
    let at = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/grpc-web/");
    let head: serde_json::Value =
        serde_json::from_slice(&std::fs::read(format!("{at}{name}.head.json")).unwrap()).unwrap();
    Recorded {
        path: head["path"].as_str().unwrap().to_owned(),
        fields: head["headers"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, value)| (name.clone(), value.as_str().unwrap().to_owned()))
            .collect(),
        body: std::fs::read(format!("{at}{name}.body")).unwrap(),
    }
}

/// What real grpc-web clients send is bridged to the server and answered in the form each
/// asked for: its messages, as many as the method sends, and a status of OK in the
/// trailers' frame. With `EDGERUSH_WRITE_GRPC_WEB_ANSWERS` naming a directory, each answer
/// is written there, head and body, for the clients to read back.
#[tokio::test]
async fn real_grpc_web_clients_calls_are_bridged() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let front = proxy_with(upstream().await, ", grpc_web: true").await;
            let message = [0x0a, 5, b'h', b'e', b'l', b'l', b'o'];
            let write = std::env::var_os("EDGERUSH_WRITE_GRPC_WEB_ANSWERS");
            for name in [
                "binary_unary",
                "text_unary",
                "text_thrice",
                "connect_unary",
                "connect_thrice",
            ] {
                let call = recorded(name);
                let fields: Vec<(&str, &str)> = call
                    .fields
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str()))
                    .collect();
                // The same call to a method that fails, for its status.
                let failing = call.path.replace("Unary", "Fail").replace("Thrice", "Fail");
                for (path, suffix) in [(call.path.as_str(), ""), (failing.as_str(), "_fail")] {
                    let answer = web_call(
                        front,
                        http::Version::HTTP_11,
                        path,
                        &fields,
                        call.body.clone(),
                    )
                    .await;
                    assert_eq!(answer.status, 200, "{name}{suffix}");
                    let text = name.starts_with("text");
                    let content_type = answer.says("content-type").unwrap();
                    assert_eq!(
                        content_type.ends_with("-text"),
                        text,
                        "{name}: {content_type}"
                    );
                    if let Some(directory) = &write {
                        let directory = std::path::Path::new(directory);
                        let head: serde_json::Map<String, serde_json::Value> = answer
                            .head
                            .iter()
                            .map(|(name, value)| (name.to_string(), value.to_str().unwrap().into()))
                            .collect();
                        std::fs::write(
                            directory.join(format!("{name}{suffix}.head.json")),
                            serde_json::to_vec(&head).unwrap(),
                        )
                        .unwrap();
                        std::fs::write(
                            directory.join(format!("{name}{suffix}.body")),
                            &answer.body,
                        )
                        .unwrap();
                    }
                    if !suffix.is_empty() {
                        assert_eq!(answer.says("grpc-status"), Some("5"), "{name}{suffix}");
                        continue;
                    }
                    let body = if text {
                        unbase64(&answer.body)
                    } else {
                        answer.body.to_vec()
                    };
                    let read = frames(&body);
                    let messages: Vec<&[u8]> = read
                        .iter()
                        .filter(|(flag, _)| *flag == 0)
                        .map(|(_, message)| &message[..])
                        .collect();
                    let times = if call.path.ends_with("Thrice") { 3 } else { 1 };
                    assert_eq!(messages, vec![&message[..]; times], "{name}");
                    let (flag, trailers) = read.last().unwrap();
                    assert_eq!(*flag, 0x80, "{name}");
                    assert!(
                        String::from_utf8_lossy(trailers).contains("grpc-status:0\r\n"),
                        "{name}"
                    );
                }
            }
        })
        .await;
}

/// A text body found not to be base64 once its answer has begun ends the call `INTERNAL`
/// in the trailers' frame, the only place left to say it, as the gateway ends any call
/// whose upstream failed part way.
#[tokio::test]
async fn a_text_body_found_malformed_after_the_answer_began_ends_the_call_internal() {
    use http_body_util::{BodyExt, StreamBody};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let front = proxy_with(upstream().await, ", grpc_web: true").await;
            let stream = tokio::net::TcpStream::connect(front).await.unwrap();
            let (mut sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                    .await
                    .unwrap();
            tokio::spawn(connection);
            let (pieces, piece) =
                tokio::sync::mpsc::channel::<Result<http_body::Frame<Bytes>, Infallible>>(4);
            let body = StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(piece));
            let request = http::Request::post(format!("http://{front}/test.Echo/Mirror"))
                .header("content-type", "application/grpc-web-text")
                .header("accept", "application/grpc-web-text")
                .body(body)
                .unwrap();
            pieces
                .send(Ok(http_body::Frame::data(Bytes::from(base64(&frame(
                    b"one",
                ))))))
                .await
                .unwrap();
            let response = within(sender.send_request(request)).await.unwrap();
            assert_eq!(response.status(), 200);
            let mut answer = response.into_body();
            // The first message's echo: the answer has begun.
            let first = within(answer.frame())
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap();
            assert_eq!(frames(&unbase64(&first)), [(0, b"one".to_vec())]);
            pieces
                .send(Ok(http_body::Frame::data(Bytes::from_static(b"@@@@"))))
                .await
                .unwrap();
            let mut rest = Vec::new();
            while let Some(frame) = within(answer.frame()).await {
                match frame {
                    Ok(frame) => {
                        if let Ok(data) = frame.into_data() {
                            rest.extend_from_slice(&data);
                        }
                    }
                    Err(error) => panic!("the answer was cut, not ended: {error}"),
                }
            }
            let read = frames(&unbase64(&rest));
            let (flag, trailers) = read.last().expect("a trailers' frame");
            assert_eq!(*flag, 0x80);
            let trailers = String::from_utf8_lossy(trailers);
            assert!(trailers.contains("grpc-status:13\r\n"), "{trailers}");
        })
        .await;
}
