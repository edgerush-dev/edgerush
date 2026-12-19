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
    rules[0].cors = Some(
        serde_saphyr::from_str(
            r#"{ allow_origins: ["https://app.example"], allow_methods: [GET, PUT], allow_headers: [content-type], expose_headers: [x-total], allow_credentials: true, max_age_s: 600 }"#,
        )
        .unwrap(),
    );
    rules.push(plain);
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
