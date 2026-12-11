//! A request's rule's external authorization service ([03 §5] in the docs), over the wire:
//! asked once the rest of the rule's auth has passed, with the request's method, path, host,
//! credential and the headers its rule names; an allow sends the request on with the
//! headers the rule copies in place of the client's own; a denial is passed to the client
//! as the service gave it; a service that cannot decide refuses the request 503, by why.
//!
//! [03 §5]: ../../../../../docs/03-data-plane.md

use super::*;
use std::time::Duration;

/// How the fixture service answers a check: after a wait, these bytes, its connection
/// closed after them.
type Answering = Rc<dyn Fn(&str) -> (Duration, Vec<u8>)>;

/// An HTTP/1 authorization service answering each check as `answer` says of its head, in
/// lower case, one check to a connection; and every head it was sent.
fn auth_service(answer: Answering) -> (SocketAddr, Rc<RefCell<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let address = socket.local_addr().unwrap();
    let socket = TcpListener::from_std(socket).unwrap();
    let heads = Rc::new(RefCell::new(Vec::<String>::new()));
    let seen = Rc::clone(&heads);
    let _accepting = tokio::task::spawn_local(async move {
        while let Ok((mut stream, _)) = socket.accept().await {
            let answer = Rc::clone(&answer);
            let seen = Rc::clone(&seen);
            let _answering = tokio::task::spawn_local(async move {
                let mut read = Vec::new();
                let mut chunk = [0; 4096];
                while !read.windows(4).any(|four| four == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => read.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&read).to_lowercase();
                seen.borrow_mut().push(head.clone());
                let (wait, answer) = answer(&head);
                tokio::time::sleep(wait).await;
                let _ = stream.write_all(&answer).await;
            });
        }
    });
    (address, heads)
}

/// A service answering every check at once with `answer`, which closes its connection.
fn answering(answer: &'static str) -> Answering {
    Rc::new(move |_| (Duration::ZERO, answer.as_bytes().to_vec()))
}

/// A config whose one rule asks `service` of every request to `upstream`, as `external`
/// says beside `upstream` and `protocol`, and is under the rate limits `limits`, if any.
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
        auth: {{ external: {{ upstream: authz, protocol: http, {external} }} }}
        forward: {{ backends: [{{ upstream: up, weight: 1 }}] }}
upstreams:
  up: {{ load_balancer: p2c, endpoints: {{ listed: ["{upstream}"] }} }}
  authz: {{ load_balancer: p2c, endpoints: {{ listed: ["{service}"] }} }}
{more}
"#
    );
    serde_saphyr::from_str(&yaml).unwrap_or_else(|error| panic!("{error}\n{yaml}"))
}

/// An HTTP/1.1 GET of `target` with `fields`, closing its connection.
fn get(target: &str, fields: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nhost: api.example.com\r\nconnection: close\r\n{fields}\r\n")
        .into_bytes()
}

/// How many requests of `listener` `web` the gateway answered itself for `reason`.
fn answered_for(worker: &Worker, reason: &str) -> u64 {
    let scrape = worker.proxy().metrics();
    let series =
        format!("edgerush_listener_local_answers_total{{listener=\"web\",reason=\"{reason}\"}} ");
    scrape
        .lines()
        .find_map(|line| line.strip_prefix(&series))
        .map_or(0, |count| count.trim().parse().unwrap())
}

/// The service is asked with the request's method, its path after the rule's prefix and
/// its query, its host, its credential and the headers the rule names, and nothing else;
/// its allow sends the request on with the headers the rule copies, in place of the
/// client's own of those names, whether or not the allow has one.
#[tokio::test]
async fn an_allow_sends_the_request_on_with_what_the_service_gave() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, heads) = recording_upstream("200 OK");
            let (service, asked) = auth_service(answering(
                "HTTP/1.1 200 OK\r\nx-account: acme\r\nauthorization: Bearer inner\r\nx-not-copied: no\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            ));
            let config = asking(
                upstream,
                service,
                "http: { path: /check, allowed_headers: [x-tenant], allowed_response_headers: [x-account, authorization, x-tier] }",
                "",
            );
            let (front, worker) = serving_config(&config).await;
            let answer = h1_answer(
                front,
                &get(
                    "/orders/./7?q=1",
                    "authorization: Bearer outer\r\nx-tenant: t1\r\ncookie: c=1\r\nx-tier: gold\r\nx-account: forged\r\n",
                ),
            )
            .await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");

            let check = asked.borrow()[0].clone();
            assert!(check.starts_with("get /check/orders/7?q=1 http/1.1\r\n"), "{check}");
            for said in [
                "\r\nhost: api.example.com\r\n",
                "\r\nauthorization: bearer outer\r\n",
                "\r\nx-tenant: t1\r\n",
                "\r\ncontent-length: 0\r\n",
            ] {
                assert!(check.contains(said), "{said} not in {check}");
            }
            for unsaid in ["cookie", "x-tier", "x-account"] {
                assert!(!check.contains(unsaid), "{unsaid} in {check}");
            }

            let head = heads.borrow()[0].clone();
            assert!(head.contains("\r\nx-account: acme\r\n"), "{head}");
            assert!(head.contains("\r\nauthorization: bearer inner\r\n"), "{head}");
            assert!(!head.contains("forged"), "{head}");
            assert!(!head.contains("outer"), "{head}");
            // Named by the rule, sent by the client, not given by the service: gone.
            assert!(!head.contains("x-tier"), "{head}");
            assert!(!head.contains("x-not-copied"), "{head}");
            assert!(head.contains("\r\ncookie: c=1\r\n"), "{head}");
            assert_eq!(answered_for(&worker, "auth_external_denied"), 0);
        })
        .await;
}

/// A denial is the client's answer: the service's status, its headers and its body,
/// whatever the status — a challenge, a refusal, a way to sign in — counted as the
/// gateway's own, and nothing goes upstream.
#[tokio::test]
async fn a_denial_is_passed_on_as_the_service_gave_it() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, heads) = recording_upstream("200 OK");
            let (service, _asked) = auth_service(Rc::new(|head: &str| {
                let answer: &str = if head.starts_with("get /challenge") {
                    "HTTP/1.1 401 Unauthorized\r\nwww-authenticate: Bearer realm=\"shop\"\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                } else if head.starts_with("get /forbidden") {
                    "HTTP/1.1 403 Forbidden\r\nx-reason: suspended\r\ncontent-type: text/plain\r\ncontent-length: 9\r\nconnection: close\r\n\r\nsuspended"
                } else {
                    "HTTP/1.1 302 Found\r\nlocation: https://sso.example.com/?rd=x\r\nset-cookie: csrf=1\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n0\r\n\r\n"
                };
                (Duration::ZERO, answer.as_bytes().to_vec())
            }));
            let config = asking(upstream, service, "", "");
            let (front, worker) = serving_config(&config).await;

            let challenged = h1_answer(front, &get("/challenge", "")).await;
            assert!(challenged.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "{challenged}");
            assert!(
                challenged.contains("\r\nwww-authenticate: Bearer realm=\"shop\"\r\n"),
                "{challenged}"
            );
            let forbidden = h1_answer(front, &get("/forbidden", "")).await;
            assert!(forbidden.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{forbidden}");
            assert!(forbidden.contains("\r\nx-reason: suspended\r\n"), "{forbidden}");
            assert!(forbidden.contains("\r\ncontent-length: 9\r\n"), "{forbidden}");
            assert!(forbidden.ends_with("\r\n\r\nsuspended"), "{forbidden}");
            let sent = h1_answer(front, &get("/sign-in", "")).await;
            assert!(sent.starts_with("HTTP/1.1 302 Found\r\n"), "{sent}");
            assert!(
                sent.contains("\r\nlocation: https://sso.example.com/?rd=x\r\n"),
                "{sent}"
            );
            assert!(sent.contains("\r\nset-cookie: csrf=1\r\n"), "{sent}");
            assert!(!sent.contains("transfer-encoding"), "{sent}");

            assert!(heads.borrow().is_empty(), "a denied request went upstream");
            assert_eq!(answered_for(&worker, "auth_external_denied"), 3);
        })
        .await;
}

/// A service that cannot decide refuses the request 503, by why: one that fails (a 5xx),
/// one that answers neither an allow nor a denial, one whose denial is longer than is read,
/// one that is not there, and one out of time. Nothing goes upstream.
#[tokio::test]
async fn a_service_that_cannot_decide_refuses_the_request() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, heads) = recording_upstream("200 OK");
            let long = format!(
                "HTTP/1.1 403 Forbidden\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                64 * 1024 + 1,
                "x".repeat(64 * 1024 + 1)
            );
            let (service, _asked) = auth_service(Rc::new(move |head: &str| {
                if head.starts_with("get /failing") {
                    return (
                        Duration::ZERO,
                        b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec(),
                    );
                }
                if head.starts_with("get /neither") {
                    return (
                        Duration::ZERO,
                        b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n".to_vec(),
                    );
                }
                if head.starts_with("get /long") {
                    return (Duration::ZERO, long.clone().into_bytes());
                }
                (
                    Duration::from_secs(2),
                    b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec(),
                )
            }));
            let config = asking(upstream, service, "timeout_ms: 300", "");
            let (front, worker) = serving_config(&config).await;
            // Each refusal counted by its reason, the counts adding up.
            for (target, reason, counted) in [
                ("/failing", "auth_external_unavailable", 1),
                ("/neither", "auth_external_invalid", 1),
                ("/long", "auth_external_invalid", 2),
                ("/slow", "auth_external_timeout", 1),
            ] {
                let answer = h1_answer(front, &get(target, "")).await;
                assert!(
                    answer.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
                    "{target}: {answer}"
                );
                assert_eq!(answered_for(&worker, reason), counted, "{target}");
            }
            assert!(heads.borrow().is_empty(), "a refused request went upstream");

            // A service that is not there: given time enough for its refusal to be heard,
            // which Windows takes seconds to report on a port nothing listens on.
            let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let nowhere = gone.local_addr().unwrap();
            drop(gone);
            let config = asking(upstream, nowhere, "timeout_ms: 10000", "");
            let (front, worker) = serving_config(&config).await;
            let answer = h1_answer(front, &get("/", "")).await;
            assert!(
                answer.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
                "{answer}"
            );
            assert_eq!(answered_for(&worker, "auth_external_unavailable"), 1);
        })
        .await;
}

/// A request whose own deadline comes before the service's timeout is refused by its own
/// deadline, as anywhere.
#[tokio::test]
async fn the_requests_deadline_comes_before_the_services_timeout() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _heads) = recording_upstream("200 OK");
            let (service, _asked) = auth_service(Rc::new(|_: &str| {
                (
                    Duration::from_secs(2),
                    b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec(),
                )
            }));
            let mut config = asking(upstream, service, "timeout_ms: 5000", "");
            if let Some(forward) = &mut config.routes[0].rules[0].forward {
                forward.timeouts = Some(edgerush_config::Timeouts {
                    request_ms: Some(200),
                    backend_request_ms: None,
                    tunnel_idle_ms: None,
                });
            }
            let (front, worker) = serving_config(&config).await;
            let answer = h1_answer(front, &get("/", "")).await;
            assert!(
                answer.starts_with("HTTP/1.1 504 Gateway Timeout\r\n"),
                "{answer}"
            );
            assert_eq!(answered_for(&worker, "deadline_exceeded"), 1);
            assert_eq!(answered_for(&worker, "auth_external_timeout"), 0);
        })
        .await;
}

/// The service is asked last: a request its token does not let through is refused before
/// any check is made.
#[tokio::test]
async fn the_service_is_asked_only_once_the_rest_has_passed() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, heads) = recording_upstream("200 OK");
            let (service, asked) = auth_service(answering(
                "HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            ));
            let mut config = asking(upstream, service, "", "");
            let issuing = crate::jwt::testing::Issuing::new("k1");
            config.issuers = serde_saphyr::from_str(&format!(
                "idp: {{ issuer: \"https://idp.example.com/\", keys: {{ jwks: '{}' }} }}",
                issuing.jwks()
            ))
            .unwrap();
            if let Some(auth) = &mut config.routes[0].rules[0].auth {
                auth.method = serde_saphyr::from_str::<edgerush_config::RuleAuth>(
                    "{ jwt: { issuers: [idp] } }",
                )
                .unwrap()
                .method;
            }
            let (front, worker) = serving_config(&config).await;
            let answer = h1_answer(front, &get("/", "authorization: Bearer nonsense\r\n")).await;
            assert!(
                answer.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
                "{answer}"
            );
            assert!(asked.borrow().is_empty(), "the service was asked");
            assert!(heads.borrow().is_empty());
            assert_eq!(answered_for(&worker, "auth_malformed"), 1);
        })
        .await;
}

/// A limit keyed by what the service's allow gave counts each value apart: a parent account
/// over its limit is refused, another is not.
#[tokio::test]
async fn a_limit_keyed_by_what_the_allow_gave_counts_by_it() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _heads) = recording_upstream("200 OK");
            let (service, _asked) = auth_service(Rc::new(|head: &str| {
                let account = if head.contains("\r\nx-user: a1\r\n") || head.contains("\r\nx-user: a2\r\n") {
                    "acme"
                } else {
                    "other"
                };
                (
                    Duration::ZERO,
                    format!("HTTP/1.1 200 OK\r\nx-account: {account}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                        .into_bytes(),
                )
            }));
            let mut config = asking(
                upstream,
                service,
                "http: { allowed_headers: [x-user], allowed_response_headers: [x-account] }",
                "rate_limiting: { mode: local }",
            );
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
            // As the binary starts them: the local limiter's thread.
            let proxy = Arc::new(Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap());
            proxy.start_rate_limits(|| {}).unwrap();
            let worker = Worker::with_deadlines(proxy, H1Limits::default(), SHORT);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _serving = serving(&worker, socket);
            let first = h1_answer(front, &get("/", "x-user: a1\r\n")).await;
            assert!(first.starts_with("HTTP/1.1 200 OK\r\n"), "{first}");
            // Another user of the same account: the account is over its limit.
            let second = h1_answer(front, &get("/", "x-user: a2\r\n")).await;
            assert!(second.starts_with("HTTP/1.1 429 "), "{second}");
            // Another account is not.
            let third = h1_answer(front, &get("/", "x-user: b1\r\n")).await;
            assert!(third.starts_with("HTTP/1.1 200 OK\r\n"), "{third}");
            assert_eq!(answered_for(&worker, "rate_limited"), 1);
        })
        .await;
}

/// A gRPC call the service denies is answered as gRPC answers, trailers-only, its status
/// read from the service's.
#[tokio::test]
async fn a_denied_grpc_call_ends_with_the_status_read_from_the_services() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _heads) = recording_upstream("200 OK");
            let (service, _asked) = auth_service(Rc::new(|head: &str| {
                let status = if head.contains("/shop.orders/get") {
                    "401 Unauthorized"
                } else {
                    "403 Forbidden"
                };
                (
                    Duration::ZERO,
                    format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                        .into_bytes(),
                )
            }));
            let (front, _worker) = serving_config(&asking(upstream, service, "", "")).await;
            let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;
            for (method, code) in [("/shop.Orders/Get", "16"), ("/shop.Orders/Put", "7")] {
                let (answer, _) = send.send_request(grpc_call(method, None), true).unwrap();
                assert_eq!(
                    grpc_outcome(answer).await,
                    (StatusCode::OK, code.to_owned(), true),
                    "{method}"
                );
            }
        })
        .await;
}
