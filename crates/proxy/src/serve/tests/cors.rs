//! CORS at a worker's sockets ([03 §5] in the docs): a rule's preflights answered by the
//! gateway over each protocol, counted and logged, and nothing of them sent on.
//!
//! [03 §5]: ../../../../../docs/03-data-plane.md

use super::access_logs::{recording, recording_h3};
use super::*;
use edgerush_config::PathMatch;

/// `config` with its one rule, of every path, under CORS for `https://app.example`, and a
/// rule beside it for `/plain` that says nothing of CORS.
fn corsed(mut config: Config) -> Config {
    let rules = &mut config.routes[0].rules;
    let mut plain = rules[0].clone();
    plain.matches[0].path = Some(PathMatch::Prefix("/plain".to_owned()));
    rules[0].cors = Some("app".to_owned());
    rules.push(plain);
    config.cors = serde_saphyr::from_str(
        r#"{ app: { allow_origins: ["https://app.example"], allow_methods: [GET, PUT], allow_headers: [content-type], expose_headers: [x-total], allow_credentials: true, max_age_s: 600 } }"#,
    )
    .unwrap();
    config
}

/// A preflight for a `PUT` to `path` from `origin`, over HTTP/1.1.
fn h1_preflight(path: &str, origin: &str) -> Vec<u8> {
    format!(
        "OPTIONS {path} HTTP/1.1\r\nhost: a.test\r\norigin: {origin}\r\n\
         access-control-request-method: PUT\r\naccess-control-request-headers: content-type\r\n\
         connection: close\r\n\r\n"
    )
    .into_bytes()
}

/// What an allowed preflight of [`corsed`]'s rule is told, each as a field line in lower
/// case.
const ALLOWED: [&str; 7] = [
    "access-control-allow-origin: https://app.example",
    "access-control-allow-credentials: true",
    "access-control-allow-methods: get, put",
    "access-control-allow-headers: content-type",
    "access-control-expose-headers: x-total",
    "access-control-max-age: 600",
    "vary: origin",
];

/// A rule with CORS answers its preflights itself, over HTTP/1.1 and HTTP/2 alike: 200 with
/// what the rule allows an origin it lists, 200 with nothing of CORS for any other, each
/// one of the gateway's own answers by its reason, and nothing sent upstream. A preflight
/// to a rule that says nothing of CORS goes to its backend, as any request does.
#[tokio::test]
async fn a_rule_with_cors_answers_its_preflights_itself() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, asked) = counting_upstream().await;
            let logged = recording("cors", corsed(everything_config(upstream))).await;

            let answer = h1_answer(logged.front, &h1_preflight("/api/items/7", "https://app.example")).await;
            assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
            let lower = answer.to_ascii_lowercase();
            for said in ALLOWED {
                assert!(lower.contains(&format!("\r\n{said}\r\n")), "{said} in {answer}");
            }
            // An `OPTIONS` answered with nothing says so (RFC 9110 §9.3.7).
            assert!(lower.contains("\r\ncontent-length: 0\r\n"), "{answer}");
            assert!(answer.ends_with("\r\n\r\n"), "a body: {answer}");

            let answer = h1_answer(logged.front, &h1_preflight("/api/items/7", "https://evil.example")).await;
            assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
            let lower = answer.to_ascii_lowercase();
            assert!(!lower.contains("access-control-"), "{answer}");
            assert!(lower.contains("\r\nvary: origin\r\n"), "{answer}");
            assert_eq!(lines_starting(&lower, "vary:"), 1, "{answer}");
            assert!(lower.contains("\r\ncontent-length: 0\r\n"), "{answer}");

            let mut send = h2_library_client(logged.front, &::h2::client::Builder::new()).await;
            let request = Request::builder()
                .method(Method::OPTIONS)
                .uri("http://a.test/api")
                .version(Version::HTTP_2)
                .header("origin", "https://app.example")
                .header("access-control-request-method", "PUT")
                .body(())
                .unwrap();
            let (response, _) = send.send_request(request, true).unwrap();
            let response = within(response).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let headers = response.headers();
            assert_eq!(headers["access-control-allow-origin"], "https://app.example");
            assert_eq!(headers["access-control-allow-credentials"], "true");
            assert_eq!(headers["access-control-allow-methods"], "GET, PUT");
            assert_eq!(headers["access-control-allow-headers"], "content-type");
            assert_eq!(headers["access-control-expose-headers"], "x-total");
            assert_eq!(headers["access-control-max-age"], "600");
            assert_eq!(headers["vary"], "Origin");
            assert!(within(response.into_body().data()).await.is_none(), "a body");

            let records = logged.records(3).await;
            let reasons: Vec<&str> = records
                .iter()
                .map(|record| record["reason"].as_str().unwrap())
                .collect();
            assert_eq!(
                reasons,
                ["cors_preflight", "cors_preflight_refused", "cors_preflight"]
            );
            for record in &records {
                assert_eq!(record["status"], 200, "{record}");
                assert_eq!(record["route"], "everything", "{record}");
                assert_eq!(record["rule"], 0, "{record}");
                assert!(record.get("upstream").is_none(), "{record}");
            }
            assert_eq!(asked.load(Ordering::SeqCst), 0, "sent upstream");
            let scrape = logged.worker.proxy.metrics();
            for line in [
                "edgerush_listener_local_answers_total{listener=\"web\",reason=\"cors_preflight\"} 2",
                "edgerush_listener_local_answers_total{listener=\"web\",reason=\"cors_preflight_refused\"} 1",
            ] {
                assert!(scrape.lines().any(|shown| shown == line), "{line}");
            }

            // The rule beside it says nothing of CORS: its preflight is its backend's.
            let answer = h1_answer(logged.front, &h1_preflight("/plain", "https://app.example")).await;
            assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
            assert!(!answer.to_ascii_lowercase().contains("access-control-"), "{answer}");
            assert_eq!(asked.load(Ordering::SeqCst), 1, "not sent upstream");
            let records = logged.records(4).await;
            assert!(records[3].get("reason").is_none(), "{}", records[3]);
            assert_eq!(records[3]["upstream"], "up");
        })
        .await;
}

/// Over HTTP/3 a preflight is answered as over the others.
#[tokio::test]
async fn a_preflight_is_answered_over_http3() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::Client;
            let (upstream, asked) = counting_upstream().await;
            let http3 = edgerush_config::Http3 {
                alt_svc_max_age: 60,
                force_retry: false,
            };
            let logged = recording_h3("cors-h3", corsed(h3_config(upstream, http3))).await;
            let mut client = Client::connect(logged.front, "a.test").await;
            let preflight = |origin| {
                vec![
                    (":method", "OPTIONS"),
                    (":scheme", "https"),
                    (":authority", "a.test"),
                    (":path", "/api"),
                    ("origin", origin),
                    ("access-control-request-method", "PUT"),
                ]
            };
            let stream = client.request(&preflight("https://app.example"), true);
            let answer = client.answer(stream).await;
            assert_eq!(answer.final_status(), Some("200"));
            let head = answer.heads.last().unwrap();
            let said = |name: &str| {
                head.iter()
                    .find(|(named, _)| named == name)
                    .map(|(_, value)| value.as_str())
            };
            assert_eq!(
                said("access-control-allow-origin"),
                Some("https://app.example")
            );
            assert_eq!(said("access-control-allow-credentials"), Some("true"));
            assert_eq!(said("access-control-allow-methods"), Some("GET, PUT"));
            assert_eq!(said("access-control-max-age"), Some("600"));
            assert_eq!(said("vary"), Some("Origin"));
            assert!(answer.body.is_empty(), "a body");

            let stream = client.request(&preflight("https://evil.example"), true);
            let answer = client.answer(stream).await;
            assert_eq!(answer.final_status(), Some("200"));
            let head = answer.heads.last().unwrap();
            assert!(
                !head
                    .iter()
                    .any(|(name, _)| name.starts_with("access-control-")),
                "{head:?}"
            );

            let records = logged.records(2).await;
            assert_eq!(records[0]["reason"], "cors_preflight");
            assert_eq!(records[0]["protocol"], "3");
            assert_eq!(records[1]["reason"], "cors_preflight_refused");
            assert_eq!(asked.load(Ordering::SeqCst), 0, "sent upstream");
        })
        .await;
}

/// A preflight is charged to none of its rule's rate limits: under a limit of one request,
/// three preflights are answered, and the one request after them still goes.
#[tokio::test]
async fn a_preflight_is_charged_to_no_rate_limit() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (upstream, _asked) = counting_upstream().await;
            let mut config = corsed(everything_config(upstream));
            config.routes[0].rules[0].rate_limits = vec!["per-client".to_owned()];
            config.limits = Some(
                serde_saphyr::from_str(
                    "limits:\n  - { name: per-client, key: client, model: { bucket: { rate: 1/h, burst: 1 } } }\n",
                )
                .unwrap(),
            );
            config.rate_limiting = Some(edgerush_config::RateLimiting {
                mode: edgerush_config::RateLimitMode::Local,
                max_key_bytes: None,
                synchronous: None,
                experimental_header_keys: None,
                service: None,
            });
            let proxy = Arc::new(Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap());
            proxy.start_rate_limits(|| {}).unwrap();
            let worker = Worker::made(Arc::clone(&proxy), H1Limits::default(), SHORT, 0, None);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _serving = tokio::task::spawn_local(Rc::clone(&worker).serve(0, socket));

            for _ in 0..3 {
                let answer = h1_answer(front, &h1_preflight("/api", "https://app.example")).await;
                assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
                assert!(
                    answer.to_ascii_lowercase().contains("access-control-allow-origin"),
                    "{answer}"
                );
            }
            let get = b"GET /api HTTP/1.1\r\nhost: a.test\r\norigin: https://app.example\r\nconnection: close\r\n\r\n";
            let answer = h1_answer(front, get).await;
            assert!(answer.starts_with("HTTP/1.1 200 "), "the one request its limit allows: {answer}");
            let answer = h1_answer(front, get).await;
            assert!(answer.starts_with("HTTP/1.1 429 "), "the limit is not enforced: {answer}");
        })
        .await;
}

/// A backend of its own mind about CORS: it answers every request, one to a connection,
/// allowing every origin with credentials, and says what it was sent, each head in lower
/// case.
fn opinionated_upstream() -> (SocketAddr, Rc<RefCell<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let address = socket.local_addr().unwrap();
    let socket = TcpListener::from_std(socket).unwrap();
    let heads = Rc::new(RefCell::new(Vec::<String>::new()));
    let seen = Rc::clone(&heads);
    let _accepting = tokio::task::spawn_local(async move {
        while let Ok((mut stream, _)) = socket.accept().await {
            let mut read = Vec::new();
            let mut chunk = [0; 4096];
            while !read.windows(4).any(|four| four == b"\r\n\r\n") {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => read.extend_from_slice(&chunk[..n]),
                }
            }
            seen.borrow_mut()
                .push(String::from_utf8_lossy(&read).to_lowercase());
            let answer = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\n\
                ACCESS-CONTROL-ALLOW-CREDENTIALS: true\r\nAccess-Control-Max-Age: 1\r\n\
                Vary: Accept-Encoding\r\nx-total: 3\r\ncontent-length: 2\r\n\
                connection: close\r\n\r\nok";
            let _ = stream.write_all(answer).await;
        }
    });
    (address, heads)
}

/// A `GET` of `path` from `origin`, if it says one, over HTTP/1.1.
fn h1_get(path: &str, origin: Option<&str>) -> Vec<u8> {
    let origin = origin.map_or_else(String::new, |origin| format!("origin: {origin}\r\n"));
    format!("GET {path} HTTP/1.1\r\nhost: a.test\r\n{origin}connection: close\r\n\r\n").into_bytes()
}

/// How many field lines of `answer`, an HTTP/1.1 answer in lower case, start with `start`.
fn lines_starting(answer: &str, start: &str) -> usize {
    answer
        .split("\r\n")
        .filter(|line| line.starts_with(start))
        .count()
}

/// On a rule with CORS, what an answer says of CORS is the rule's and never its backend's:
/// an origin the rule lists is told itself, any other nothing, though its request goes to
/// the backend all the same, and each that the answer depends on who asked. The request is
/// sent on as it came. A rule without CORS leaves what its backend says.
#[tokio::test]
async fn a_rule_s_cors_is_all_its_answers_say_of_cors() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, heads) = opinionated_upstream();
            let config = corsed(everything_config(upstream));
            let (front, _worker) = serving_swept(compile(&config).unwrap()).await;

            let answer = h1_answer(front, &h1_get("/api/items", Some("https://app.example"))).await;
            assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
            assert!(answer.ends_with("\r\n\r\nok"), "{answer}");
            let lower = answer.to_ascii_lowercase();
            for said in [
                "access-control-allow-origin: https://app.example",
                "access-control-allow-credentials: true",
                "access-control-expose-headers: x-total",
                "vary: accept-encoding",
                "vary: origin",
                "x-total: 3",
            ] {
                assert!(
                    lower.contains(&format!("\r\n{said}\r\n")),
                    "{said} in {answer}"
                );
            }
            // Those three and no more: the backend's own are gone, and what only a preflight
            // is told is not said.
            assert_eq!(lines_starting(&lower, "access-control-"), 3, "{answer}");
            assert!(heads.borrow()[0].contains("\r\norigin: https://app.example\r\n"));

            // Another origin's request is served, and its answer says nothing of CORS.
            let answer =
                h1_answer(front, &h1_get("/api/items", Some("https://evil.example"))).await;
            assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
            assert!(answer.ends_with("\r\n\r\nok"), "{answer}");
            let lower = answer.to_ascii_lowercase();
            assert_eq!(lines_starting(&lower, "access-control-"), 0, "{answer}");
            assert!(lower.contains("\r\nvary: origin\r\n"), "{answer}");
            assert_eq!(heads.borrow().len(), 2, "not sent upstream");

            // And so does that of a request that says no origin.
            let answer = h1_answer(front, &h1_get("/api/items", None)).await;
            let lower = answer.to_ascii_lowercase();
            assert_eq!(lines_starting(&lower, "access-control-"), 0, "{answer}");
            assert!(lower.contains("\r\nvary: origin\r\n"), "{answer}");

            // Over HTTP/2 the same.
            let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;
            let request = Request::get("http://a.test/api/items")
                .version(Version::HTTP_2)
                .header("origin", "https://app.example")
                .body(())
                .unwrap();
            let (response, _) = send.send_request(request, true).unwrap();
            let response = within(response).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let all = |name: &str| -> Vec<String> {
                response
                    .headers()
                    .get_all(name)
                    .iter()
                    .map(|value| value.to_str().unwrap().to_owned())
                    .collect()
            };
            assert_eq!(all("access-control-allow-origin"), ["https://app.example"]);
            assert_eq!(all("access-control-allow-credentials"), ["true"]);
            assert_eq!(all("access-control-expose-headers"), ["x-total"]);
            assert_eq!(all("access-control-max-age"), [""; 0]);
            assert_eq!(all("vary"), ["Accept-Encoding", "Origin"]);

            // A rule that says nothing of CORS leaves its backend's word.
            let answer = h1_answer(front, &h1_get("/plain", Some("https://evil.example"))).await;
            let lower = answer.to_ascii_lowercase();
            assert!(
                lower.contains("\r\naccess-control-allow-origin: *\r\n"),
                "{answer}"
            );
            assert_eq!(lines_starting(&lower, "access-control-"), 3, "{answer}");
            assert!(!lower.contains("\r\nvary: origin\r\n"), "{answer}");
        })
        .await;
}

/// A rule that redirects says of CORS what its CORS says, on the redirect itself.
#[tokio::test]
async fn a_redirect_says_what_its_rule_s_cors_says() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let yaml = r#"
listeners:
  web: { address: "127.0.0.1:0", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: moved
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /old } }]
        redirect: { status: 302, path: { replace_prefix: /new }, query: keep }
        cors: app
cors:
  app: { allow_origins: ["https://app.example"], allow_credentials: false, max_age_s: 5 }
upstreams: {}
"#;
            let config: Config = serde_saphyr::from_str(yaml).unwrap();
            let (front, _worker) = serving_swept(compile(&config).unwrap()).await;
            let answer = h1_answer(front, &h1_get("/old/a", Some("https://app.example"))).await;
            assert!(answer.starts_with("HTTP/1.1 302 "), "{answer}");
            let lower = answer.to_ascii_lowercase();
            assert!(lower.contains("\r\nlocation: /new/a\r\n"), "{answer}");
            assert!(
                lower.contains("\r\naccess-control-allow-origin: https://app.example\r\n"),
                "{answer}"
            );
            assert!(lower.contains("\r\nvary: origin\r\n"), "{answer}");
            assert_eq!(lines_starting(&lower, "vary:"), 1, "{answer}");
            let answer = h1_answer(front, &h1_get("/old/a", Some("https://evil.example"))).await;
            assert!(answer.starts_with("HTTP/1.1 302 "), "{answer}");
            let lower = answer.to_ascii_lowercase();
            assert_eq!(lines_starting(&lower, "access-control-"), 0, "{answer}");
            assert!(lower.contains("\r\nvary: origin\r\n"), "{answer}");
        })
        .await;
}

/// [`corsed`], each of its two rules asking an API key in `x-api-key`, `acme`'s being
/// `acme-key-0123456789`; a third rule under CORS, `/gone`, whose backend is invalid; and
/// a fourth, `/admin`, asking basic credentials.
fn corsed_and_keyed(upstream: SocketAddr) -> Config {
    let mut config = corsed(everything_config(upstream));
    config.api_keys.insert(
        "callers".to_owned(),
        crate::api_key::line("acme", "acme-key-0123456789"),
    );
    let rules = &mut config.routes[0].rules;
    let mut gone = rules[0].clone();
    gone.matches[0].path = Some(PathMatch::Prefix("/gone".to_owned()));
    gone.forward = Some(
        serde_saphyr::from_str(
            "{ backends: [{ invalid: Service shop/gone does not exist, weight: 1 }] }",
        )
        .unwrap(),
    );
    for rule in rules.iter_mut() {
        rule.auth = Some(
            serde_saphyr::from_str("{ api_key: { keys: callers, header: x-api-key } }").unwrap(),
        );
    }
    let mut admin = rules[0].clone();
    admin.matches[0].path = Some(PathMatch::Prefix("/admin".to_owned()));
    admin.auth = Some(serde_saphyr::from_str("{ basic: { users: admins, realm: shop } }").unwrap());
    rules.push(gone);
    rules.push(admin);
    config.users.insert(
        "admins".to_owned(),
        "bob:$5$rounds=1000$saltstring$z/y8l95GSjij6uHx2xAJer7YCODLtrhIxItWC13D4g5\n".to_owned(),
    );
    config
}

/// A `GET` of `path` with `fields`, each a whole field line, over HTTP/1.1.
fn h1_get_with(path: &str, fields: &[&str]) -> Vec<u8> {
    let fields: String = fields.iter().map(|field| format!("{field}\r\n")).collect();
    format!("GET {path} HTTP/1.1\r\nhost: a.test\r\n{fields}connection: close\r\n\r\n").into_bytes()
}

/// What an answer to an origin [`corsed`]'s rule allows says of CORS, on an answer that is
/// no preflight's.
const SHARED: [&str; 4] = [
    "access-control-allow-origin: https://app.example",
    "access-control-allow-credentials: true",
    "access-control-expose-headers: x-total",
    "vary: origin",
];

/// The answers the gateway gives itself to a request that reached a rule with CORS say what
/// the rule's CORS says, as its backend's would: a page of an origin it allows reads the
/// 401, the 500 or the 502 it is. An origin it does not allow is told nothing of CORS, a
/// rule without CORS says nothing of it, and a request refused before it reached any rule
/// is answered as ever.
#[tokio::test]
async fn the_gateway_s_own_answers_say_what_the_rule_s_cors_says() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_refusing, upstream) = refusing();
            let config = corsed_and_keyed(upstream);
            let (front, _worker) = serving_swept(compile(&config).unwrap()).await;
            let app = "origin: https://app.example";
            let key = "x-api-key: acme-key-0123456789";
            let shared = |answer: &str| {
                let lower = answer.to_ascii_lowercase();
                for said in SHARED {
                    assert!(
                        lower.contains(&format!("\r\n{said}\r\n")),
                        "{said} in {answer}"
                    );
                }
                assert_eq!(lines_starting(&lower, "access-control-"), 3, "{answer}");
            };

            // No key: 401, and its challenge, read by the page.
            let answer = h1_answer(front, &h1_get_with("/api", &[app])).await;
            assert!(answer.starts_with("HTTP/1.1 401 "), "{answer}");
            assert!(
                answer
                    .to_ascii_lowercase()
                    .contains("\r\nwww-authenticate: key\r\n"),
                "{answer}"
            );
            shared(&answer);
            // The same from an origin not allowed, or from none: nothing of CORS but `Vary`.
            for origin in [&["origin: https://evil.example"][..], &[]] {
                let answer = h1_answer(front, &h1_get_with("/api", origin)).await;
                assert!(answer.starts_with("HTTP/1.1 401 "), "{answer}");
                let lower = answer.to_ascii_lowercase();
                assert_eq!(lines_starting(&lower, "access-control-"), 0, "{answer}");
                assert!(lower.contains("\r\nvary: origin\r\n"), "{answer}");
            }
            // No credentials where the rule asks basic ones: its challenge names the realm.
            let answer = h1_answer(front, &h1_get_with("/admin", &[app])).await;
            assert!(answer.starts_with("HTTP/1.1 401 "), "{answer}");
            assert!(
                answer
                    .to_ascii_lowercase()
                    .contains("\r\nwww-authenticate: basic realm=\"shop\""),
                "{answer}"
            );
            shared(&answer);
            // A backend that cannot be reached, and one that is invalid.
            let answer = h1_answer(front, &h1_get_with("/api", &[app, key])).await;
            assert!(answer.starts_with("HTTP/1.1 502 "), "{answer}");
            shared(&answer);
            let answer = h1_answer(front, &h1_get_with("/gone", &[app, key])).await;
            assert!(answer.starts_with("HTTP/1.1 500 "), "{answer}");
            shared(&answer);
            // Refused by its rule for its path: it reached the rule.
            let answer = h1_answer(front, &h1_get_with("/api/a%2Fb", &[app, key])).await;
            assert!(answer.starts_with("HTTP/1.1 400 "), "{answer}");
            shared(&answer);

            // Over HTTP/2 the same.
            let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;
            let request = Request::get("http://a.test/api")
                .version(Version::HTTP_2)
                .header("origin", "https://app.example")
                .body(())
                .unwrap();
            let (response, _) = send.send_request(request, true).unwrap();
            let response = within(response).await.unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                response.headers()["access-control-allow-origin"],
                "https://app.example"
            );
            assert_eq!(
                response.headers()["access-control-allow-credentials"],
                "true"
            );
            assert_eq!(response.headers()["vary"], "Origin");

            // A rule without CORS says nothing of it, on its own answers either.
            let answer = h1_answer(front, &h1_get_with("/plain", &[app])).await;
            assert!(answer.starts_with("HTTP/1.1 401 "), "{answer}");
            let lower = answer.to_ascii_lowercase();
            assert_eq!(lines_starting(&lower, "access-control-"), 0, "{answer}");
            assert!(!lower.contains("\r\nvary:"), "{answer}");
            // Nor does a request refused before it reached a rule.
            let answer = h1_answer(front, &h1_get_with("/api/../../x", &[app, key])).await;
            assert!(answer.starts_with("HTTP/1.1 400 "), "{answer}");
            let lower = answer.to_ascii_lowercase();
            assert_eq!(lines_starting(&lower, "access-control-"), 0, "{answer}");
            assert!(!lower.contains("\r\nvary:"), "{answer}");
        })
        .await;
}

/// A request over its rule's rate limit is told so in an answer its page can read.
#[tokio::test]
async fn a_rate_limit_s_refusal_says_what_the_rule_s_cors_says() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (upstream, _asked) = counting_upstream().await;
            let mut config = corsed(everything_config(upstream));
            config.routes[0].rules[0].rate_limits = vec!["per-client".to_owned()];
            config.limits = Some(
                serde_saphyr::from_str(
                    "limits:\n  - { name: per-client, key: client, model: { bucket: { rate: 1/h, burst: 1 } } }\n",
                )
                .unwrap(),
            );
            config.rate_limiting = Some(edgerush_config::RateLimiting {
                mode: edgerush_config::RateLimitMode::Local,
                max_key_bytes: None,
                synchronous: None,
                experimental_header_keys: None,
                service: None,
            });
            let proxy = Arc::new(Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap());
            proxy.start_rate_limits(|| {}).unwrap();
            let worker = Worker::made(Arc::clone(&proxy), H1Limits::default(), SHORT, 0, None);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _serving = tokio::task::spawn_local(Rc::clone(&worker).serve(0, socket));

            let get = h1_get("/api", Some("https://app.example"));
            let answer = h1_answer(front, &get).await;
            assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
            let answer = h1_answer(front, &get).await;
            assert!(answer.starts_with("HTTP/1.1 429 "), "{answer}");
            let lower = answer.to_ascii_lowercase();
            for said in SHARED {
                assert!(lower.contains(&format!("\r\n{said}\r\n")), "{said} in {answer}");
            }
            assert!(lower.contains("\r\nretry-after: "), "{answer}");
        })
        .await;
}
