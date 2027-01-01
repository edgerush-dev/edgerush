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
pub(super) type Answering = Rc<dyn Fn(&str) -> (Duration, Vec<u8>)>;

/// An HTTP/1 authorization service answering each check as `answer` says of it, in lower
/// case, one check to a connection; and every check it was sent, its head and the body its
/// length says.
pub(super) fn auth_service(answer: Answering) -> (SocketAddr, Rc<RefCell<Vec<String>>>) {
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
                let head_end = loop {
                    if let Some(at) = read.windows(4).position(|four| four == b"\r\n\r\n") {
                        break at + 4;
                    }
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => read.extend_from_slice(&chunk[..n]),
                    }
                };
                let length = length_of(&String::from_utf8_lossy(&read[..head_end]));
                while read.len() < head_end + length {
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

/// The length a head says its body is: none said, nothing.
fn length_of(head: &str) -> usize {
    head.to_lowercase()
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "))
        .map_or(0, |length| length.trim().parse().unwrap())
}

/// The body `rest` holds in chunks, once it holds them all to the last.
fn dechunked(mut rest: &[u8]) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line = rest.windows(2).position(|two| two == b"\r\n")?;
        let size = std::str::from_utf8(&rest[..line]).ok()?;
        let size = usize::from_str_radix(size.trim(), 16).ok()?;
        rest = &rest[line + 2..];
        if size == 0 {
            return rest.starts_with(b"\r\n").then_some(body);
        }
        if rest.len() < size + 2 {
            return None;
        }
        body.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// Every request an upstream was sent: its head in lower case, and its body.
pub(super) type Sent = Rc<RefCell<Vec<(String, Vec<u8>)>>>;

/// An HTTP/1 upstream answering every request 200, one to a connection; and every request
/// it was sent, its head in lower case and its body read whole, by its length or in chunks.
pub(super) fn bodies_upstream() -> (SocketAddr, Sent) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let address = socket.local_addr().unwrap();
    let socket = TcpListener::from_std(socket).unwrap();
    let sent = Rc::new(RefCell::new(Vec::new()));
    let seen = Rc::clone(&sent);
    let _accepting = tokio::task::spawn_local(async move {
        while let Ok((mut stream, _)) = socket.accept().await {
            let seen = Rc::clone(&seen);
            let _answering = tokio::task::spawn_local(async move {
                let mut read = Vec::new();
                let mut chunk = [0; 4096];
                let body = loop {
                    if let Some(at) = read.windows(4).position(|four| four == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&read[..at + 4]).to_lowercase();
                        let rest = &read[at + 4..];
                        let body = if head.contains("\r\ntransfer-encoding: chunked\r\n") {
                            dechunked(rest)
                        } else {
                            let length = length_of(&head);
                            (rest.len() >= length).then(|| rest[..length].to_vec())
                        };
                        if let Some(body) = body {
                            break (head, body);
                        }
                    }
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => read.extend_from_slice(&chunk[..n]),
                    }
                };
                seen.borrow_mut().push(body);
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
            });
        }
    });
    (address, sent)
}

/// An allow, which closes its connection.
const ALLOWS: &str = "HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";

/// A POST of `body` to `/orders`, its length said, with `fields`, closing its connection.
pub(super) fn post(body: &str, fields: &str) -> Vec<u8> {
    format!(
        "POST /orders HTTP/1.1\r\nhost: api.example.com\r\nconnection: close\r\ncontent-length: {}\r\n{fields}\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// A POST of `chunks` to `/orders`, in chunks, no length said, closing its connection.
pub(super) fn post_in_chunks(chunks: &[&str]) -> Vec<u8> {
    let mut request = b"POST /orders HTTP/1.1\r\nhost: api.example.com\r\nconnection: close\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
    for chunk in chunks {
        request.extend_from_slice(format!("{:x}\r\n{chunk}\r\n", chunk.len()).as_bytes());
    }
    request.extend_from_slice(b"0\r\n\r\n");
    request
}

/// A service answering every check at once with `answer`, which closes its connection.
pub(super) fn answering(answer: &'static str) -> Answering {
    Rc::new(move |_| (Duration::ZERO, answer.as_bytes().to_vec()))
}

/// A config whose one rule asks `service` of every request to `upstream`, as `external`
/// says beside `upstream` and `protocol`, and is under the rate limits `limits`, if any.
pub(super) fn asking(
    upstream: SocketAddr,
    service: SocketAddr,
    external: &str,
    more: &str,
) -> Config {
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
pub(super) fn get(target: &str, fields: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nhost: api.example.com\r\nconnection: close\r\n{fields}\r\n")
        .into_bytes()
}

/// How many requests of `listener` `web` the gateway answered itself for `reason`.
pub(super) fn answered_for(worker: &Worker, reason: &str) -> u64 {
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

/// Under a rule with CORS a denial says of CORS what the rule says, whatever the service
/// said of it: a page of an origin the rule allows reads the denial, its body and all, and
/// one of another origin is told nothing of CORS (03 §5).
#[tokio::test]
async fn a_denial_under_cors_says_what_the_rule_s_cors_says() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, heads) = recording_upstream("200 OK");
            let (service, _asked) = auth_service(answering(
                "HTTP/1.1 403 Forbidden\r\naccess-control-allow-origin: *\r\nx-reason: suspended\r\ncontent-length: 9\r\nconnection: close\r\n\r\nsuspended",
            ));
            let mut config = asking(upstream, service, "", "");
            config.routes[0].rules[0].cors = Some("app".to_owned());
            config.cors = serde_saphyr::from_str(
                r#"{ app: { allow_origins: ["https://app.example"], allow_credentials: false, max_age_s: 5 } }"#,
            )
            .unwrap();
            let (front, _worker) = serving_config(&config).await;

            let denied = h1_answer(front, &get("/x", "origin: https://app.example\r\n")).await;
            assert!(denied.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{denied}");
            assert!(denied.ends_with("\r\n\r\nsuspended"), "{denied}");
            assert!(denied.contains("\r\nx-reason: suspended\r\n"), "{denied}");
            let lower = denied.to_ascii_lowercase();
            assert!(
                lower.contains("\r\naccess-control-allow-origin: https://app.example\r\n"),
                "{denied}"
            );
            assert_eq!(lower.matches("access-control-").count(), 1, "{denied}");
            assert!(lower.contains("\r\nvary: origin\r\n"), "{denied}");

            let denied = h1_answer(front, &get("/x", "origin: https://evil.example\r\n")).await;
            assert!(denied.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{denied}");
            let lower = denied.to_ascii_lowercase();
            assert_eq!(lower.matches("access-control-").count(), 0, "{denied}");
            assert!(lower.contains("\r\nvary: origin\r\n"), "{denied}");
            assert!(heads.borrow().is_empty(), "sent upstream");
        })
        .await;
}

/// A rule with CORS that redirects, its service allowing the request first: the redirect
/// says what the rule's CORS says once, as it is made, and not again on its way out.
#[tokio::test]
async fn a_redirect_after_an_allow_says_its_rule_s_cors_once() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _heads) = recording_upstream("200 OK");
            let (service, asked) = auth_service(answering(ALLOWS));
            let mut config = asking(upstream, service, "", "");
            let rule = &mut config.routes[0].rules[0];
            rule.forward = None;
            rule.redirect = Some(serde_saphyr::from_str("{ status: 302, query: keep }").unwrap());
            rule.cors = Some("app".to_owned());
            config.cors = serde_saphyr::from_str(
                r#"{ app: { allow_origins: ["https://app.example"], allow_credentials: false, max_age_s: 5 } }"#,
            )
            .unwrap();
            let (front, _worker) = serving_config(&config).await;
            let sent = h1_answer(front, &get("/x", "origin: https://app.example\r\n")).await;
            assert!(sent.starts_with("HTTP/1.1 302 Found\r\n"), "{sent}");
            assert_eq!(asked.borrow().len(), 1, "not asked");
            let lower = sent.to_ascii_lowercase();
            assert!(
                lower.contains("\r\naccess-control-allow-origin: https://app.example\r\n"),
                "{sent}"
            );
            // Counted by lines: two together share the line end between them.
            let varies = lower.split("\r\n").filter(|line| *line == "vary: origin");
            assert_eq!(varies.count(), 1, "{sent}");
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
            // which Windows takes seconds to report on a port nothing listens on. Its port is
            // held, never listened on, until the test ends: let go of, it could be given to
            // whatever asks for a port next, the worker's own front among them.
            let (_held, nowhere) = refusing();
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

/// A rule that forwards the body has it read whole and sent to the service with its length,
/// whether the client said one or sent it in chunks, up to its most; then to the backend as
/// it came. A rule whose most is 0 sends the service none, and the backend all of it.
#[tokio::test]
async fn a_forwarded_body_goes_to_the_service_and_then_to_the_backend() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, sent) = bodies_upstream();
            let (service, asked) = auth_service(answering(ALLOWS));
            let config = asking(upstream, service, "forward_body: { max_size: 11 }", "");
            let (front, _worker) = serving_config(&config).await;
            let answer = h1_answer(front, &post("hello world", "")).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            let answer = h1_answer(front, &post_in_chunks(&["hello", " ", "world"])).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");

            {
                let asked = asked.borrow();
                assert_eq!(asked.len(), 2);
                for check in asked.iter() {
                    assert!(check.starts_with("post /orders http/1.1\r\n"), "{check}");
                    assert!(check.contains("\r\ncontent-length: 11\r\n"), "{check}");
                    assert!(!check.contains("transfer-encoding"), "{check}");
                    assert!(check.ends_with("\r\n\r\nhello world"), "{check}");
                }
                let sent = sent.borrow();
                assert_eq!(sent.len(), 2);
                assert!(
                    sent[0].0.contains("\r\ncontent-length: 11\r\n"),
                    "{}",
                    sent[0].0
                );
                assert!(
                    sent[1].0.contains("\r\ntransfer-encoding: chunked\r\n"),
                    "{}",
                    sent[1].0
                );
                for (_, body) in sent.iter() {
                    assert_eq!(body, b"hello world");
                }
            }

            let (upstream, sent) = bodies_upstream();
            let (service, asked) = auth_service(answering(ALLOWS));
            let config = asking(upstream, service, "forward_body: { max_size: 0 }", "");
            let (front, _worker) = serving_config(&config).await;
            let answer = h1_answer(front, &post("hello world", "")).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            let check = asked.borrow()[0].clone();
            assert!(
                check.contains("\r\ncontent-length: 0\r\n") && check.ends_with("\r\n\r\n"),
                "{check}"
            );
            assert_eq!(sent.borrow()[0].1, b"hello world");
        })
        .await;
}

/// A body longer than its rule sends the service is refused 413, the service never asked
/// and nothing sent on: at once and unread where its length says so, a client waiting for
/// leave to send it never given it; once a byte past the most has come, where it comes in
/// chunks. A body of exactly the most goes.
#[tokio::test]
async fn a_body_longer_than_the_service_is_sent_is_refused() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, sent) = bodies_upstream();
            let (service, asked) = auth_service(answering(ALLOWS));
            let config = asking(upstream, service, "forward_body: { max_size: 10 }", "");
            let (front, worker) = serving_config(&config).await;
            let waiting = b"POST /orders HTTP/1.1\r\nhost: api.example.com\r\nconnection: close\r\nexpect: 100-continue\r\ncontent-length: 11\r\n\r\n";
            let answer = h1_answer(front, waiting).await;
            assert!(answer.starts_with("HTTP/1.1 413 "), "{answer}");
            let answer = h1_answer(front, &post_in_chunks(&["hello", " ", "world"])).await;
            assert!(answer.starts_with("HTTP/1.1 413 "), "{answer}");
            assert!(asked.borrow().is_empty(), "the service was asked");
            assert!(sent.borrow().is_empty(), "the backend was sent it");
            assert_eq!(answered_for(&worker, "auth_external_body_too_large"), 2);

            let answer = h1_answer(front, &post_in_chunks(&["hello", " ", "worl"])).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            assert!(asked.borrow()[0].ends_with("\r\n\r\nhello worl"));
            assert_eq!(sent.borrow()[0].1, b"hello worl");
        })
        .await;
}

/// A client waiting for leave to send its body is given it once the rest of its rule's
/// auth has passed, as the body is read for the service, which is asked only once it has
/// come; the backend is not asked for leave again. One the rest refuses is answered
/// without it, and its body is never read.
#[tokio::test]
async fn a_client_waiting_to_send_its_body_is_told_to_once_the_rest_has_passed() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, sent) = bodies_upstream();
            let (service, asked) = auth_service(answering(ALLOWS));
            let mut config = asking(upstream, service, "forward_body: { max_size: 64 }", "");
            let (front, _worker) = serving_config(&config).await;
            let mut stream = TcpStream::connect(front).await.unwrap();
            stream
                .write_all(b"POST /orders HTTP/1.1\r\nhost: api.example.com\r\nconnection: close\r\nexpect: 100-continue\r\ncontent-length: 5\r\n\r\n")
                .await
                .unwrap();
            let mut told = Vec::new();
            let mut byte = [0; 1];
            while !told.ends_with(b"\r\n\r\n") {
                let read = within(stream.read(&mut byte)).await.unwrap();
                assert_ne!(read, 0, "closed: {}", String::from_utf8_lossy(&told));
                told.push(byte[0]);
            }
            let told = String::from_utf8(told).unwrap();
            assert!(told.starts_with("HTTP/1.1 100 "), "{told}");
            assert!(asked.borrow().is_empty(), "asked before the body came");
            stream.write_all(b"hello").await.unwrap();
            let mut answer = Vec::new();
            let _ended = within(stream.read_to_end(&mut answer)).await;
            let answer = String::from_utf8_lossy(&answer);
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            assert!(asked.borrow()[0].ends_with("\r\n\r\nhello"));
            let (head, body) = sent.borrow()[0].clone();
            assert_eq!(body, b"hello");
            assert!(!head.contains("expect"), "{head}");

            // Its token refused: no leave to send, and nothing read.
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
            let answer = h1_answer(
                front,
                b"POST /orders HTTP/1.1\r\nhost: api.example.com\r\nconnection: close\r\nauthorization: Bearer nonsense\r\nexpect: 100-continue\r\ncontent-length: 5\r\n\r\n",
            )
            .await;
            assert!(
                answer.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
                "{answer}"
            );
            assert_eq!(asked.borrow().len(), 1, "the service was asked");
            assert_eq!(answered_for(&worker, "auth_malformed"), 1);
        })
        .await;
}

/// A rule that sends a request again sends the body read for the service, from what was
/// kept of it then: the service is asked once.
#[tokio::test]
async fn a_retry_sends_again_the_body_read_for_the_service() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, bodies) = statuses_upstream(vec![503, 200]).await;
            let (service, asked) = auth_service(answering(ALLOWS));
            let mut config = asking(upstream, service, "forward_body: { max_size: 64 }", "");
            if let Some(forward) = &mut config.routes[0].rules[0].forward {
                forward.retry = Some(retrying(1, &[503], &[], 1));
            }
            let (front, worker) = serving_config(&config).await;
            let answer = h1_answer(front, &post("hello", "")).await;
            assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
            assert_eq!(*bodies.borrow(), vec![b"hello".to_vec(), b"hello".to_vec()]);
            assert_eq!(asked.borrow().len(), 1);
            let scrape = worker.proxy().metrics();
            assert!(
                scrape.contains("edgerush_upstream_retries_total{upstream=\"up\"} 1\n"),
                "{scrape}"
            );
        })
        .await;
}

/// A body the worker cannot pay to hold for the service refuses the request 503, as a
/// service unable to decide would: the service is never asked, and nothing is sent on. The
/// worker's storage is room for the block the request is read into and none for a copy of
/// its body's small chunks.
#[tokio::test]
async fn a_body_the_worker_cannot_pay_to_hold_refuses_the_request() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, sent) = bodies_upstream();
            let (service, asked) = auth_service(answering(ALLOWS));
            let config = asking(upstream, service, "forward_body: { max_size: 64 }", "");
            let proxy = Arc::new(Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap());
            let limits = H1Limits {
                storage: crate::upstream::h1::blocks::SMALL,
                ..H1Limits::default()
            };
            let worker = Worker::with_limits(proxy, limits);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _serving = serving(&worker, socket);
            let answer = h1_answer(front, &post_in_chunks(&["a", "b", "c"])).await;
            assert!(
                answer.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
                "{answer}"
            );
            assert_eq!(answered_for(&worker, "auth_external_unavailable"), 1);
            assert!(asked.borrow().is_empty(), "the service was asked");
            assert!(sent.borrow().is_empty(), "the backend was sent it");
        })
        .await;
}

/// Over HTTP/2, a body with no length said is sent the service with its length; a gRPC
/// call longer than the most ends `RESOURCE_EXHAUSTED`, trailers-only; and one whose
/// messages have not ended is waited for until its deadline, as any call is.
#[tokio::test]
async fn an_http2_body_is_held_to_the_most_and_to_its_deadline() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, sent) = bodies_upstream();
            let (service, asked) = auth_service(answering(ALLOWS));
            let config = asking(upstream, service, "forward_body: { max_size: 11 }", "");
            let (front, worker) = serving_config(&config).await;
            let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;

            let posted = Request::post("http://api.example.com/orders")
                .body(())
                .unwrap();
            let (answer, mut body) = send.send_request(posted, false).unwrap();
            body.send_data(Bytes::from_static(b"hello world"), true)
                .unwrap();
            assert_eq!(within(answer).await.unwrap().status(), StatusCode::OK);
            let check = asked.borrow()[0].clone();
            assert!(check.contains("\r\ncontent-length: 11\r\n"), "{check}");
            assert!(check.ends_with("\r\n\r\nhello world"), "{check}");
            assert_eq!(sent.borrow()[0].1, b"hello world");

            let (answer, mut body) = send
                .send_request(grpc_call("/shop.Orders/Put", None), false)
                .unwrap();
            body.send_data(Bytes::from_static(b"\0\0\0\0\x07message"), true)
                .unwrap();
            assert_eq!(
                grpc_outcome(answer).await,
                (StatusCode::OK, "8".to_owned(), true)
            );
            let (answer, mut body) = send
                .send_request(grpc_call("/shop.Orders/Put", Some("200m")), false)
                .unwrap();
            body.send_data(Bytes::from_static(b"\0\0\0\0\x01x"), false)
                .unwrap();
            assert_eq!(
                grpc_outcome(answer).await,
                (StatusCode::OK, "4".to_owned(), true)
            );
            assert_eq!(asked.borrow().len(), 1);
            assert_eq!(answered_for(&worker, "auth_external_body_too_large"), 1);
            assert_eq!(answered_for(&worker, "deadline_exceeded"), 1);
            drop(body);
        })
        .await;
}

/// Reload after routing, while the external authorization service decides.
/// The request still has the original rule and must use that rule's store.
#[tokio::test]
async fn a_limit_keeps_its_routing_generation_across_an_external_check() {
    tokio::task::LocalSet::new().run_until(async {
        let (upstream, _heads) = recording_upstream("200 OK");
        let reload = Rc::new(RefCell::new(None::<(Rc<Worker>, Config)>));
        let when_asked = Rc::clone(&reload);
        let (service, _asked) = auth_service(Rc::new(move |_| {
            if let Some((worker, config)) = when_asked.borrow_mut().take() {
                worker.proxy.reload(compile(&config).unwrap()).unwrap();
                worker.look_over();
            }
            (Duration::ZERO, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec())
        }));
        let mut config = asking(upstream, service, "http: {}", "rate_limiting: { mode: local }");
        config.routes[0].rules[0].rate_limits = vec!["per-client".to_owned()];
        config.limits = Some(serde_saphyr::from_str(
            "limits:\n  - { name: per-client, key: client, model: { bucket: { rate: 1/h, burst: 1 } } }\n"
        ).unwrap());
        let proxy = Arc::new(Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap());
        proxy.start_rate_limits(|| {}).unwrap();
        let worker = Worker::with_deadlines(proxy, H1Limits::default(), SHORT);
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front = socket.local_addr().unwrap();
        let _serving = serving(&worker, socket);
        let request = get("/", "");
        assert!(h1_answer(front, &request).await.starts_with("HTTP/1.1 200 "));
        config.rate_limiting = None;
        config.routes[0].rules[0].rate_limits.clear();
        config.limits = None;
        *reload.borrow_mut() = Some((Rc::clone(&worker), config));
        let held = h1_answer(front, &request).await;
        assert!(held.starts_with("HTTP/1.1 429 "), "{held}");
        assert!(reload.borrow().is_none());
        assert!(h1_answer(front, &request).await.starts_with("HTTP/1.1 200 "));
    }).await;
}
