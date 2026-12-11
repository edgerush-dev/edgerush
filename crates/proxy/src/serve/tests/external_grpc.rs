//! A request's rule's external authorization service asked over gRPC, Envoy's protocol
//! ([03 §5] in the docs), over the wire: the request described in a `CheckRequest`, called
//! over the data plane's own HTTP/2 client; an OK sends the request on, changed as the
//! allow says but for the gateway's own headers; a denial is passed to the client as the
//! service gave it; a call that fails, or an answer that cannot be read, refuses the
//! request 503, by why.
//!
//! [03 §5]: ../../../../../docs/03-data-plane.md

use super::external_auth::{answered_for, bodies_upstream, get, post, post_in_chunks};
use super::*;
use edgerush_ext_authz::wire::{
    BoolValue, CheckRequest, CheckResponse, DeniedHttpResponse, HeaderValue as Header,
    HeaderValueOption, HttpRequest, HttpResponse, HttpStatus, OkHttpResponse, Status,
};
use edgerush_ext_authz::{PATH, decoded, framed, unframed};

/// How the fixture service ends a call.
enum Ends {
    /// With this message, and OK.
    With(CheckResponse),
    /// With this status, trailers-only.
    Status(u32),
    /// As said: an answer of this status and content type, and this `grpc-status` in its
    /// head, if any; these bytes for its body; then trailers with this `grpc-status`, or
    /// none, the body ending the stream.
    Raw {
        status: u16,
        content_type: &'static str,
        in_head: Option<&'static str>,
        body: Vec<u8>,
        status_after: Option<&'static str>,
    },
}

/// What the service was sent of a call: its path, its head's fields, its check.
struct Called {
    path: String,
    head: http::HeaderMap,
    check: CheckRequest,
}

type Calls = Rc<RefCell<Vec<Called>>>;

/// How the fixture service answers a check: after a wait, as said.
type Answering = Rc<dyn Fn(&HttpRequest) -> (Duration, Ends)>;

/// A gRPC authorization service, spoken to in HTTP/2, answering each check as `answer`
/// says of the request it describes; and every call it took.
async fn grpc_service(answer: Answering) -> (SocketAddr, Calls) {
    let calls: Calls = Rc::new(RefCell::new(Vec::new()));
    let noting = Rc::clone(&calls);
    let script: Script = Rc::new(move |request, respond| {
        let answer = Rc::clone(&answer);
        let noting = Rc::clone(&noting);
        Box::pin(async move {
            let (parts, mut body) = request.into_parts();
            let mut read = Vec::new();
            while let Some(Ok(chunk)) = body.data().await {
                let _ = body.flow_control().release_capacity(chunk.len());
                read.extend_from_slice(&chunk);
            }
            let check: CheckRequest = decoded(unframed(&read).unwrap()).unwrap();
            let described = check
                .attributes
                .clone()
                .and_then(|attributes| attributes.request)
                .and_then(|request| request.http)
                .unwrap_or_default();
            let (wait, ends) = answer(&described);
            noting.borrow_mut().push(Called {
                path: parts.uri.path().to_owned(),
                head: parts.headers,
                check,
            });
            tokio::time::sleep(wait).await;
            end(respond, ends);
        })
    });
    (scripted_h2_upstream(script).await, calls)
}

/// Ends a call as `ends` says.
fn end(mut respond: ::h2::server::SendResponse<Bytes>, ends: Ends) {
    let head = |status: u16, content_type: &str| {
        Response::builder()
            .status(status)
            .header("content-type", content_type)
            .body(())
            .unwrap()
    };
    let status = |code: &str| {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", HeaderValue::from_str(code).unwrap());
        trailers
    };
    match ends {
        Ends::With(response) => {
            let Ok(mut sending) = respond.send_response(head(200, "application/grpc"), false)
            else {
                return;
            };
            let _ = sending.send_data(Bytes::from(framed(&response).unwrap()), false);
            let _ = sending.send_trailers(status("0"));
        }
        Ends::Status(code) => {
            let mut only = head(200, "application/grpc");
            only.headers_mut()
                .insert("grpc-status", HeaderValue::from(code));
            let _ = respond.send_response(only, true);
        }
        Ends::Raw {
            status: code,
            content_type,
            in_head,
            body,
            status_after,
        } => {
            let mut answer = head(code, content_type);
            if let Some(code) = in_head {
                answer
                    .headers_mut()
                    .insert("grpc-status", HeaderValue::from_static(code));
            }
            let Ok(mut sending) = respond.send_response(answer, false) else {
                return;
            };
            let _ = sending.send_data(Bytes::from(body), status_after.is_none());
            if let Some(after) = status_after {
                let _ = sending.send_trailers(status(after));
            }
        }
    }
}

/// A config whose one rule asks `service` over gRPC of every request to `upstream`, as
/// `external` adds, and is under `more`.
fn asking(upstream: SocketAddr, service: SocketAddr, external: &str, more: &str) -> Config {
    let yaml = format!(
        r#"
listeners:
  web: {{ address: "127.0.0.1:0", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: api
    listeners: [web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules:
      - matches: [{{ path: {{ prefix: / }} }}]
        auth: {{ external: {{ upstream: authz, protocol: grpc{external} }} }}
        forward: {{ backends: [{{ upstream: up, weight: 1 }}] }}
upstreams:
  up: {{ load_balancer: p2c, endpoints: {{ listed: ["{upstream}"] }} }}
  authz: {{ protocol: http2, load_balancer: p2c, endpoints: {{ listed: ["{service}"] }} }}
{more}
"#
    );
    serde_saphyr::from_str(&yaml).unwrap_or_else(|error| panic!("{error}\n{yaml}"))
}

fn option(key: &str, value: &str, append: Option<bool>) -> HeaderValueOption {
    HeaderValueOption {
        header: Some(Header {
            key: key.into(),
            value: value.into(),
        }),
        append: append.map(|value| BoolValue { value }),
    }
}

/// The status OK, said.
fn ok() -> Option<Status> {
    Some(Status {
        code: 0,
        message: String::new(),
    })
}

/// An allow changing the request so.
fn allowing(headers: Vec<HeaderValueOption>, removed: &[&str]) -> Ends {
    Ends::With(CheckResponse {
        status: ok(),
        http_response: Some(HttpResponse::OkResponse(OkHttpResponse {
            headers,
            headers_to_remove: removed.iter().map(|name| (*name).to_owned()).collect(),
        })),
    })
}

/// A denial with this check status and what goes with it.
fn denying(code: i32, http_response: Option<HttpResponse>) -> Ends {
    Ends::With(CheckResponse {
        status: Some(Status {
            code,
            message: String::new(),
        }),
        http_response,
    })
}

/// How many headers the service's answers named that the gateway skipped.
fn skipped(worker: &Worker) -> u64 {
    let series = "edgerush_upstream_external_auth_headers_skipped_total{upstream=\"authz\"} ";
    worker
        .proxy()
        .metrics()
        .lines()
        .find_map(|line| line.strip_prefix(series))
        .map_or(0, |count| count.trim().parse().unwrap())
}

/// The request the service was told of in its `at`th call.
fn told(calls: &Calls, at: usize) -> HttpRequest {
    calls.borrow()[at]
        .check
        .attributes
        .clone()
        .and_then(|attributes| attributes.request)
        .and_then(|request| request.http)
        .unwrap()
}

/// The service is called as Envoy calls one: `Authorization/Check` in HTTP/2, told how long
/// it is waited for, the request described — its ID, method, normalised path and query,
/// host, scheme, version, size, its two ends, its headers as an HTTP/2 request's but those
/// of hop and framing. Its allow's headers are set, appended where the request has the name,
/// and removed, in that order, before the request goes on; those naming the gateway's own
/// headers, or pseudo-headers, are skipped and counted.
#[tokio::test]
async fn a_grpc_service_is_told_the_request_and_its_allow_changes_it() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, heads) = recording_upstream("200 OK");
            let (service, calls) = grpc_service(Rc::new(|_: &HttpRequest| {
                let allow = allowing(
                    vec![
                        option("x-account", "acme", None),
                        option("x-tier", "gold", Some(false)),
                        option("x-trace", "b", Some(true)),
                        option("x-missing", "m", Some(true)),
                        option("host", "evil.example.com", None),
                        option("x-request-id", "mine", None),
                        option(":path", "/admin", None),
                    ],
                    &["authorization", ":authority"],
                );
                (Duration::ZERO, allow)
            }))
            .await;
            let config = asking(upstream, service, "", "");
            let (front, worker) = serving_config(&config).await;
            let answer = h1_answer(
                front,
                &get(
                    "/orders/./7?q=1",
                    "authorization: Bearer outer\r\nx-tenant: t1\r\ncookie: c=1\r\nx-account: forged\r\nx-trace: a\r\nproxy-authorization: Basic eA==\r\n",
                ),
            )
            .await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");

            let call = &calls.borrow()[0];
            assert_eq!(call.path, PATH);
            assert_eq!(call.head["content-type"], "application/grpc");
            assert_eq!(call.head["te"], "trailers");
            let told = crate::grpc::timeout::parse(call.head["grpc-timeout"].as_bytes()).unwrap();
            assert!(told <= Duration::from_millis(200) && !told.is_zero(), "{told:?}");
            let attributes = call.check.attributes.clone().unwrap();
            let source = attributes.source.unwrap().address.unwrap().socket_address.unwrap();
            assert_eq!((source.address.as_str(), source.protocol), ("127.0.0.1", 0));
            assert_ne!(source.port_value, 0);
            let destination = attributes.destination.unwrap().address.unwrap();
            assert_eq!(destination.socket_address.unwrap().address, "127.0.0.1");
            let request = attributes.request.unwrap().http.unwrap();
            assert_eq!(request.method, "GET");
            assert_eq!(request.path, "/orders/7?q=1");
            assert_eq!(request.host, "api.example.com");
            assert_eq!(request.scheme, "http");
            assert_eq!(request.protocol, "HTTP/1.1");
            assert_eq!(request.size, 0);
            assert!(request.raw_body.is_empty());
            assert!(!request.id.is_empty());
            let headers = &request.headers;
            assert_eq!(headers["x-request-id"], request.id);
            for (name, value) in [
                (":authority", "api.example.com"),
                (":method", "GET"),
                (":path", "/orders/7?q=1"),
                (":scheme", "http"),
                ("authorization", "Bearer outer"),
                ("x-tenant", "t1"),
                ("cookie", "c=1"),
                ("x-account", "forged"),
            ] {
                assert_eq!(headers.get(name).map(String::as_str), Some(value), "{name}");
            }
            for unsaid in ["host", "connection", "content-length", "te", "proxy-authorization"] {
                assert!(!headers.contains_key(unsaid), "{unsaid} in {headers:?}");
            }

            let head = heads.borrow()[0].clone();
            assert!(head.starts_with("get /orders/7?q=1 http/1.1\r\n"), "{head}");
            for said in [
                "\r\nx-account: acme\r\n",
                "\r\nx-tier: gold\r\n",
                "\r\nx-trace: a\r\n",
                "\r\nx-trace: b\r\n",
                "\r\nhost: api.example.com\r\n",
                "\r\ncookie: c=1\r\n",
            ] {
                assert!(head.contains(said), "{said} not in {head}");
            }
            for unsaid in ["forged", "x-missing", "authorization", "evil", "mine", "/admin"] {
                assert!(!head.contains(unsaid), "{unsaid} in {head}");
            }
            assert_eq!(skipped(&worker), 4);
        })
        .await;
}

/// A rule listing headers sends the service those alone, values of a name given more than
/// once joined by `,`, and no pseudo-header, as Envoy's list does.
#[tokio::test]
async fn a_grpc_service_is_sent_the_headers_listed_alone() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _heads) = recording_upstream("200 OK");
            let (service, calls) = grpc_service(Rc::new(|_: &HttpRequest| {
                (Duration::ZERO, allowing(Vec::new(), &[]))
            }))
            .await;
            let config = asking(
                upstream,
                service,
                ", grpc: { allowed_headers: [x-tenant, x-absent] }",
                "",
            );
            let (front, _worker) = serving_config(&config).await;
            let answer = h1_answer(
                front,
                &get(
                    "/",
                    "authorization: Bearer t\r\nx-tenant: t1\r\nx-tenant: t2\r\n",
                ),
            )
            .await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            let request = told(&calls, 0);
            assert_eq!(
                request.headers.into_iter().collect::<Vec<_>>(),
                [("x-tenant".to_owned(), "t1,t2".to_owned())]
            );
            assert_eq!(request.host, "api.example.com");
        })
        .await;
}

/// A status other than OK denies, the client given the service's answer: its status, 403
/// where it gives none, its headers and its body. A denial's 5xx, an error, a call that
/// fails, or an answer of another HTTP status is the service unavailable; a call that ends
/// OK with no message, a message that is not one, a compressed one, one not of gRPC, one
/// with no status, or a change no header can be, cannot be read; so cannot a message that
/// gives no verdict, which protobuf would read as OK. An OK with nothing to change allows.
#[tokio::test]
async fn a_grpc_denial_is_passed_on_and_what_cannot_decide_refused() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _heads) = recording_upstream("200 OK");
            let (service, calls) = grpc_service(Rc::new(|request: &HttpRequest| {
                let denied = |code: i32, headers: Vec<HeaderValueOption>, body: &str| {
                    Some(HttpResponse::DeniedResponse(DeniedHttpResponse {
                        status: Some(HttpStatus { code }),
                        headers,
                        body: body.into(),
                    }))
                };
                let allowed = framed(&CheckResponse {
                    status: ok(),
                    http_response: None,
                })
                .unwrap();
                let ends = match request.path.as_str() {
                    "/denied" => denying(
                        16,
                        denied(
                            401,
                            vec![
                                option("www-authenticate", "Bearer", None),
                                option("set-cookie", "a=1", None),
                                option("set-cookie", "b=2", Some(true)),
                                option("content-length", "999", None),
                            ],
                            "who are you?",
                        ),
                    ),
                    "/bare" => denying(7, None),
                    "/redirect" => denying(
                        7,
                        denied(302, vec![option("location", "/sign-in", None)], ""),
                    ),
                    "/fivexx" => denying(7, denied(503, Vec::new(), "busy")),
                    "/error" => denying(
                        14,
                        Some(HttpResponse::ErrorResponse(DeniedHttpResponse::default())),
                    ),
                    "/failed" => Ends::Status(14),
                    "/http500" => Ends::Raw {
                        status: 500,
                        content_type: "text/plain",
                        in_head: None,
                        body: Vec::new(),
                        status_after: None,
                    },
                    "/no-message" => Ends::Status(0),
                    "/garbage" => Ends::Raw {
                        status: 200,
                        content_type: "application/grpc",
                        in_head: None,
                        body: vec![0, 0, 0, 0, 2, 0xff, 0xff],
                        status_after: Some("0"),
                    },
                    "/compressed" => Ends::Raw {
                        status: 200,
                        content_type: "application/grpc",
                        in_head: None,
                        body: vec![1, 0, 0, 0, 0],
                        status_after: Some("0"),
                    },
                    "/not-grpc" => Ends::Raw {
                        status: 200,
                        content_type: "text/plain",
                        in_head: None,
                        body: allowed.clone(),
                        status_after: Some("0"),
                    },
                    "/no-status" => Ends::Raw {
                        status: 200,
                        content_type: "application/grpc",
                        in_head: None,
                        body: allowed.clone(),
                        status_after: None,
                    },
                    // A status in a head a body follows is not the call's.
                    "/status-in-head" => Ends::Raw {
                        status: 200,
                        content_type: "application/grpc",
                        in_head: Some("0"),
                        body: allowed,
                        status_after: None,
                    },
                    "/bad-header" => allowing(vec![option("x-a", "two\r\nlines", None)], &[]),
                    // A message of no verdict at all.
                    "/empty" => Ends::With(CheckResponse::default()),
                    _ => Ends::With(CheckResponse {
                        status: ok(),
                        http_response: None,
                    }),
                };
                (Duration::ZERO, ends)
            }))
            .await;
            let config = asking(upstream, service, "", "");
            let (front, worker) = serving_config(&config).await;

            let answer = h1_answer(front, &get("/denied", "")).await;
            assert!(
                answer.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
                "{answer}"
            );
            let lower = answer.to_lowercase();
            for said in [
                "\r\nwww-authenticate: bearer\r\n",
                "\r\nset-cookie: a=1\r\n",
                "\r\nset-cookie: b=2\r\n",
                "\r\ncontent-length: 12\r\n",
            ] {
                assert!(lower.contains(said), "{said} not in {answer}");
            }
            assert!(answer.ends_with("\r\n\r\nwho are you?"), "{answer}");
            let answer = h1_answer(front, &get("/bare", "")).await;
            assert!(answer.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{answer}");
            let answer = h1_answer(front, &get("/redirect", "")).await;
            assert!(answer.starts_with("HTTP/1.1 302 Found\r\n"), "{answer}");
            assert!(answer.contains("\r\nlocation: /sign-in\r\n"), "{answer}");
            assert_eq!(answered_for(&worker, "auth_external_denied"), 3);

            for path in ["/fivexx", "/error", "/failed", "/http500"] {
                let answer = h1_answer(front, &get(path, "")).await;
                assert!(answer.starts_with("HTTP/1.1 503 "), "{path}: {answer}");
            }
            assert_eq!(answered_for(&worker, "auth_external_unavailable"), 4);
            for path in [
                "/no-message",
                "/garbage",
                "/compressed",
                "/not-grpc",
                "/no-status",
                "/status-in-head",
                "/bad-header",
                "/empty",
            ] {
                let answer = h1_answer(front, &get(path, "")).await;
                assert!(answer.starts_with("HTTP/1.1 503 "), "{path}: {answer}");
            }
            assert_eq!(answered_for(&worker, "auth_external_invalid"), 8);

            let answer = h1_answer(front, &get("/ok", "")).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            assert_eq!(calls.borrow().len(), 16);
        })
        .await;
}

/// A service is told the time it has, its own timeout or the request's deadline, whichever
/// is first; one slower is the check out of time.
#[tokio::test]
async fn a_grpc_service_is_told_its_time_and_held_to_it() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _heads) = recording_upstream("200 OK");
            let (service, calls) = grpc_service(Rc::new(|_: &HttpRequest| {
                (Duration::from_secs(2), allowing(Vec::new(), &[]))
            }))
            .await;
            let config = asking(upstream, service, ", timeout_ms: 100", "");
            let (front, worker) = serving_config(&config).await;
            let answer = h1_answer(front, &get("/", "")).await;
            assert!(answer.starts_with("HTTP/1.1 503 "), "{answer}");
            assert_eq!(answered_for(&worker, "auth_external_timeout"), 1);
            let told = calls.borrow()[0].head["grpc-timeout"].clone();
            let told = crate::grpc::timeout::parse(told.as_bytes()).unwrap();
            assert!(
                told <= Duration::from_millis(100) && !told.is_zero(),
                "{told:?}"
            );
        })
        .await;
}

/// A body the rule forwards is sent the service as `raw_body`, its length as `size`, then
/// to the backend as it came. One it does not forward is not sent; its size is said where
/// its length is, and is -1 where it is not.
#[tokio::test]
async fn a_forwarded_body_goes_to_a_grpc_service_as_its_raw_body() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, sent) = bodies_upstream();
            let (service, calls) = grpc_service(Rc::new(|_: &HttpRequest| {
                (Duration::ZERO, allowing(Vec::new(), &[]))
            }))
            .await;
            let config = asking(upstream, service, ", forward_body: { max_size: 64 }", "");
            let (front, _worker) = serving_config(&config).await;
            let answer = h1_answer(front, &post("hello", "")).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            let request = told(&calls, 0);
            assert_eq!(
                (request.raw_body.as_slice(), request.size),
                (&b"hello"[..], 5)
            );
            assert_eq!(request.method, "POST");
            assert_eq!(sent.borrow()[0].1, b"hello");

            let (upstream, sent) = bodies_upstream();
            let (service, calls) = grpc_service(Rc::new(|_: &HttpRequest| {
                (Duration::ZERO, allowing(Vec::new(), &[]))
            }))
            .await;
            let config = asking(upstream, service, "", "");
            let (front, _worker) = serving_config(&config).await;
            let answer = h1_answer(front, &post("hello", "")).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            let answer = h1_answer(front, &post_in_chunks(&["he", "llo"])).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            let (stated, chunked) = (told(&calls, 0), told(&calls, 1));
            assert_eq!((stated.raw_body.len(), stated.size), (0, 5));
            assert_eq!((chunked.raw_body.len(), chunked.size), (0, -1));
            assert_eq!(sent.borrow()[0].1, b"hello");
            assert_eq!(sent.borrow()[1].1, b"hello");
        })
        .await;
}

/// Over HTTP/2 the service is told so; and a gRPC call it denies ends as gRPC answers,
/// trailers-only, its status read from the service's.
#[tokio::test]
async fn an_http2_request_is_described_so_and_a_denied_call_ends_as_grpc() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _heads) = recording_upstream("200 OK");
            let (service, calls) = grpc_service(Rc::new(|request: &HttpRequest| {
                let ends = if request.method == "POST" {
                    denying(
                        16,
                        Some(HttpResponse::DeniedResponse(DeniedHttpResponse {
                            status: Some(HttpStatus { code: 401 }),
                            ..DeniedHttpResponse::default()
                        })),
                    )
                } else {
                    allowing(Vec::new(), &[])
                };
                (Duration::ZERO, ends)
            }))
            .await;
            let config = asking(upstream, service, "", "");
            let (front, _worker) = serving_config(&config).await;
            let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;
            let request = Request::get("http://api.example.com/orders")
                .body(())
                .unwrap();
            let (answer, _) = send.send_request(request, true).unwrap();
            assert_eq!(within(answer).await.unwrap().status(), StatusCode::OK);
            let request = told(&calls, 0);
            assert_eq!(request.protocol, "HTTP/2");
            assert_eq!(request.headers[":authority"], "api.example.com");

            let (answer, _) = send
                .send_request(grpc_call("/shop.Orders/Get", None), true)
                .unwrap();
            assert_eq!(
                grpc_outcome(answer).await,
                (StatusCode::OK, "16".to_owned(), true)
            );
        })
        .await;
}

/// A limit keyed by what the service's allow sets counts each value apart: a parent account
/// over its limit is refused, another is not. A client's own header of that name, which the
/// service did not set, is never read: such a request is not counted.
#[tokio::test]
async fn a_limit_keyed_by_what_a_grpc_allow_sets_counts_by_it() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _heads) = recording_upstream("200 OK");
            let (service, _calls) = grpc_service(Rc::new(|request: &HttpRequest| {
                let account = match request.headers.get("x-user").map(String::as_str) {
                    Some("a1" | "a2") => Some("acme"),
                    Some("b1") => Some("other"),
                    _ => None,
                };
                let headers = account
                    .map(|account| vec![option("x-account", account, None)])
                    .unwrap_or_default();
                (Duration::ZERO, allowing(headers, &[]))
            }))
            .await;
            let mut config = asking(upstream, service, "", "rate_limiting: { mode: local }");
            config.routes[0].rules[0].rate_limits = vec!["per-account".to_owned()];
            config.limits = Some(
                serde_saphyr::from_str(
                    r#"
limits:
  - { name: per-account, key: 'auth.external["x-account"]', model: { bucket: { rate: 1/h, burst: 1 } } }
"#,
                )
                .unwrap(),
            );
            let proxy = Arc::new(Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap());
            proxy.start_rate_limits(|| {}).unwrap();
            let worker = Worker::with_deadlines(proxy, H1Limits::default(), SHORT);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _serving = serving(&worker, socket);
            let first = h1_answer(front, &get("/", "x-user: a1\r\n")).await;
            assert!(first.starts_with("HTTP/1.1 200 OK\r\n"), "{first}");
            let second = h1_answer(front, &get("/", "x-user: a2\r\n")).await;
            assert!(second.starts_with("HTTP/1.1 429 "), "{second}");
            let third = h1_answer(front, &get("/", "x-user: b1\r\n")).await;
            assert!(third.starts_with("HTTP/1.1 200 OK\r\n"), "{third}");
            // The service sets no account: the client's own is not the account.
            for _ in 0..2 {
                let forged = h1_answer(front, &get("/", "x-user: c1\r\nx-account: acme\r\n")).await;
                assert!(forged.starts_with("HTTP/1.1 200 OK\r\n"), "{forged}");
            }
            assert_eq!(answered_for(&worker, "rate_limited"), 1);
        })
        .await;
}
