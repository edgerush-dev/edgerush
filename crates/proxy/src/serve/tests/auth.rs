//! Who a request must be ([03 §5] in the docs), over the wire: a token refused is answered
//! 401 or 403 with what `WWW-Authenticate` says of it, a gRPC call with gRPC's status, each
//! counted by its reason; one that passes reaches its backend without it.
//!
//! [03 §5]: ../../../../../docs/03-data-plane.md

use super::*;
use crate::jwt::testing::Issuing;
use std::time::{SystemTime, UNIX_EPOCH};

/// A config whose one rule sends what `idp`'s tokens for `orders` let through to
/// `upstream`, `idp`'s keys those of `issuing`.
fn under_auth(upstream: SocketAddr, issuing: &Issuing) -> Config {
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
        auth: {{ jwt: {{ issuers: [idp] }} }}
        forward: {{ backends: [{{ upstream: up, weight: 1 }}] }}
upstreams:
  up: {{ load_balancer: p2c, endpoints: {{ listed: ["{upstream}"] }} }}
issuers:
  idp: {{ issuer: "https://idp.example.com/", audiences: [orders], keys: {{ jwks: '{}' }} }}
"#,
        issuing.jwks()
    );
    serde_saphyr::from_str(&yaml).unwrap()
}

/// Claims of `idp`'s for `audience`, expiring `from_now` seconds from now.
fn claims(audience: &str, from_now: i64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    format!(
        r#"{{"iss":"https://idp.example.com/","aud":"{audience}","exp":{}}}"#,
        now.checked_add_signed(from_now).unwrap()
    )
}

/// An HTTP/1.1 GET with `fields`, closing its connection.
fn get(fields: &str) -> Vec<u8> {
    format!("GET /orders HTTP/1.1\r\nhost: api.example.com\r\nconnection: close\r\n{fields}\r\n")
        .into_bytes()
}

/// A token refused is answered as RFC 6750 §3 has it, its reason counted, and nothing goes
/// upstream; a token that passes goes no further than the gateway.
#[tokio::test]
async fn a_token_refused_says_so_and_one_that_passes_is_taken_off() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let issuing = Issuing::new("k1");
            let (upstream, heads) = recording_upstream("200 OK");
            let (front, worker) = serving_config(&under_auth(upstream, &issuing)).await;

            let missing = h1_answer(front, &get("")).await;
            assert!(missing.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "{missing}");
            assert!(missing.contains("\r\nwww-authenticate: Bearer\r\n"), "{missing}");
            let expired = format!("authorization: Bearer {}\r\n", issuing.token(&claims("orders", -61)));
            let expired = h1_answer(front, &get(&expired)).await;
            assert!(expired.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "{expired}");
            assert!(
                expired.contains("\r\nwww-authenticate: Bearer error=\"invalid_token\"\r\n"),
                "{expired}"
            );
            let elsewhere = format!("authorization: Bearer {}\r\n", issuing.token(&claims("mail", 60)));
            let forbidden = h1_answer(front, &get(&elsewhere)).await;
            assert!(forbidden.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{forbidden}");
            assert!(
                forbidden.contains("\r\nwww-authenticate: Bearer error=\"insufficient_scope\"\r\n"),
                "{forbidden}"
            );
            assert!(heads.borrow().is_empty(), "a refused request went upstream");

            let good = format!(
                "authorization: Bearer {}\r\nx-other: kept\r\n",
                issuing.token(&claims("orders", 60))
            );
            let passed = h1_answer(front, &get(&good)).await;
            assert!(passed.starts_with("HTTP/1.1 200 OK\r\n"), "{passed}");
            assert!(!passed.contains("www-authenticate"), "{passed}");
            let head = heads.borrow()[0].clone();
            assert!(!head.contains("authorization"), "{head}");
            assert!(head.contains("\r\nx-other: kept\r\n"), "{head}");

            let scrape = worker.proxy().metrics();
            for (reason, count) in [
                ("auth_missing", 1),
                ("auth_expired", 1),
                ("auth_audience", 1),
                ("auth_signature", 0),
            ] {
                let line = format!(
                    "edgerush_listener_local_answers_total{{listener=\"web\",reason=\"{reason}\"}} {count}\n"
                );
                assert!(scrape.contains(&line), "{line}{scrape}");
            }
        })
        .await;
}

/// A gRPC call refused for its token is answered as gRPC answers: `UNAUTHENTICATED`, and
/// `PERMISSION_DENIED` for a token for another audience.
#[tokio::test]
async fn a_grpc_call_refused_for_its_token_is_unauthenticated() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let issuing = Issuing::new("k1");
            let (upstream, _heads) = recording_upstream("200 OK");
            let (front, _worker) = serving_config(&under_auth(upstream, &issuing)).await;
            let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;

            let (answer, _) = send
                .send_request(grpc_call("/shop.Orders/Get", None), true)
                .unwrap();
            assert_eq!(
                grpc_outcome(answer).await,
                (StatusCode::OK, "16".to_owned(), true)
            );
            let mut call = grpc_call("/shop.Orders/Get", None);
            let elsewhere = format!("Bearer {}", issuing.token(&claims("mail", 60)));
            call.headers_mut()
                .insert(http::header::AUTHORIZATION, elsewhere.parse().unwrap());
            let (answer, _) = send.send_request(call, true).unwrap();
            assert_eq!(
                grpc_outcome(answer).await,
                (StatusCode::OK, "7".to_owned(), true)
            );
        })
        .await;
}

/// A config whose one rule sends what the keys of the set `shop`, read from `x-api-key`,
/// let through to `upstream`: `acme`'s key and `partner`'s.
fn under_keys(upstream: SocketAddr) -> Config {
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
        auth: {{ api_key: {{ keys: shop, header: x-api-key }} }}
        forward: {{ backends: [{{ upstream: up, weight: 1 }}] }}
upstreams:
  up: {{ load_balancer: p2c, endpoints: {{ listed: ["{upstream}"] }} }}
"#
    );
    let mut config: Config = serde_saphyr::from_str(&yaml).unwrap();
    let shop = [
        crate::api_key::line("acme", "acme-key-0123456789"),
        crate::api_key::line("partner", "partner-key-0123456789"),
    ]
    .concat();
    config.api_keys.insert("shop".to_owned(), shop);
    config
}

/// An API key refused is answered 401 with the challenge `Key`, its reason counted, and
/// nothing goes upstream; a key that passes goes no further than the gateway; a gRPC call
/// with none is `UNAUTHENTICATED`.
#[tokio::test]
async fn an_api_key_refused_says_so_and_one_that_passes_is_taken_off() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, heads) = recording_upstream("200 OK");
            let (front, worker) = serving_config(&under_keys(upstream)).await;

            for fields in ["", "authorization: Bearer acme-key-0123456789\r\n", "x-api-key: not-a-key-of-anyone\r\n"] {
                let refused = h1_answer(front, &get(fields)).await;
                assert!(refused.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "{refused}");
                assert!(refused.contains("\r\nwww-authenticate: Key\r\n"), "{refused}");
            }
            assert!(heads.borrow().is_empty(), "a refused request went upstream");

            let good = "x-api-key: partner-key-0123456789\r\nx-other: kept\r\n";
            let passed = h1_answer(front, &get(good)).await;
            assert!(passed.starts_with("HTTP/1.1 200 OK\r\n"), "{passed}");
            assert!(!passed.contains("www-authenticate"), "{passed}");
            let head = heads.borrow()[0].clone();
            assert!(!head.contains("x-api-key"), "{head}");
            assert!(head.contains("\r\nx-other: kept\r\n"), "{head}");

            let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;
            let (answer, _) = send
                .send_request(grpc_call("/shop.Orders/Get", None), true)
                .unwrap();
            assert_eq!(
                grpc_outcome(answer).await,
                (StatusCode::OK, "16".to_owned(), true)
            );

            let scrape = worker.proxy().metrics();
            for (reason, count) in [
                ("auth_api_key_missing", 3),
                ("auth_api_key_unknown", 1),
                ("auth_missing", 0),
            ] {
                let line = format!(
                    "edgerush_listener_local_answers_total{{listener=\"web\",reason=\"{reason}\"}} {count}\n"
                );
                assert!(scrape.contains(&line), "{line}{scrape}");
            }
        })
        .await;
}

/// A config whose one rule sends what the users of the set `admins` let through to
/// `upstream`, in the realm `shop admin`: `ann`, whose password is `Hello world!`.
fn under_users(upstream: SocketAddr) -> Config {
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
        auth: {{ basic: {{ users: admins, realm: shop admin }} }}
        forward: {{ backends: [{{ upstream: up, weight: 1 }}] }}
upstreams:
  up: {{ load_balancer: p2c, endpoints: {{ listed: ["{upstream}"] }} }}
"#
    );
    let mut config: Config = serde_saphyr::from_str(&yaml).unwrap();
    config.users.insert(
        "admins".to_owned(),
        "ann:$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5\n".to_owned(),
    );
    config
}

/// Basic credentials refused are answered 401 with a challenge naming the rule's realm,
/// whatever was wrong, each counted by its reason, and nothing goes upstream; credentials
/// that pass go no further than the gateway; a gRPC call with none is `UNAUTHENTICATED`.
#[tokio::test]
async fn basic_credentials_refused_name_the_realm_and_those_that_pass_are_taken_off() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, heads) = recording_upstream("200 OK");
            let (front, worker) = serving_config(&under_users(upstream)).await;

            let wrong = format!("authorization: {}\r\n", crate::basic::field("ann", "Hello"));
            let unknown = format!(
                "authorization: {}\r\n",
                crate::basic::field("carol", "Hello world!")
            );
            for fields in ["", wrong.as_str(), unknown.as_str()] {
                let refused = h1_answer(front, &get(fields)).await;
                assert!(refused.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "{refused}");
                assert!(
                    refused.contains(
                        "\r\nwww-authenticate: Basic realm=\"shop admin\", charset=\"UTF-8\"\r\n"
                    ),
                    "{refused}"
                );
            }
            assert!(heads.borrow().is_empty(), "a refused request went upstream");

            let good = format!(
                "authorization: {}\r\nx-other: kept\r\n",
                crate::basic::field("ann", "Hello world!")
            );
            let passed = h1_answer(front, &get(&good)).await;
            assert!(passed.starts_with("HTTP/1.1 200 OK\r\n"), "{passed}");
            let head = heads.borrow()[0].clone();
            assert!(!head.contains("authorization"), "{head}");
            assert!(head.contains("\r\nx-other: kept\r\n"), "{head}");

            let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;
            let (answer, _) = send
                .send_request(grpc_call("/shop.Orders/Get", None), true)
                .unwrap();
            assert_eq!(
                grpc_outcome(answer).await,
                (StatusCode::OK, "16".to_owned(), true)
            );

            let scrape = worker.proxy().metrics();
            for (reason, count) in [
                ("auth_basic_missing", 2),
                ("auth_basic_wrong_password", 1),
                ("auth_basic_unknown_user", 1),
            ] {
                let line = format!(
                    "edgerush_listener_local_answers_total{{listener=\"web\",reason=\"{reason}\"}} {count}\n"
                );
                assert!(scrape.contains(&line), "{line}{scrape}");
            }
        })
        .await;
}
