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

/// A config of one `https` listener, `web`, presenting a certificate for `a.test` and
/// validating clients against `authority` in the insecure fallback, so that every client is
/// served what is open to it: `/partner` takes the certificates of acme's billing and of any
/// of beta's, `/staff` any certificate the listener verifies, `/keyed` any such certificate
/// and an API key of `shop`'s beside it, and `/` anyone.
pub(super) fn under_certificates(upstream: SocketAddr, authority: &str) -> Config {
    let yaml = format!(
        r#"
listeners:
  web: {{ address: "127.0.0.1:0", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: api
    listeners: [web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules:
      - matches: [{{ path: {{ prefix: /partner }} }}]
        auth: {{ client_certificate: {{ names: [{{ uri: "spiffe://partners.example/acme/billing" }}, {{ uri_prefix: "spiffe://partners.example/beta/" }}] }} }}
        forward: {{ backends: [{{ upstream: up, weight: 1 }}] }}
      - matches: [{{ path: {{ prefix: /staff }} }}]
        auth: {{ client_certificate: {{}} }}
        forward: {{ backends: [{{ upstream: up, weight: 1 }}] }}
      - matches: [{{ path: {{ prefix: /keyed }} }}]
        auth: {{ client_certificate: {{}}, api_key: {{ keys: shop, header: x-api-key }} }}
        forward: {{ backends: [{{ upstream: up, weight: 1 }}] }}
      - matches: [{{ path: {{ prefix: / }} }}]
        forward: {{ backends: [{{ upstream: up, weight: 1 }}] }}
upstreams:
  up: {{ load_balancer: p2c, endpoints: {{ listed: ["{upstream}"] }} }}
"#
    );
    let mut config: Config = serde_saphyr::from_str(&yaml).unwrap();
    config.api_keys.insert(
        "shop".to_owned(),
        crate::api_key::line("acme", "acme-key-0123456789"),
    );
    secured(
        &mut config,
        vec![crate::tls::testing::certificate(&["a.test"])],
        Some(edgerush_config::ClientValidation {
            authorities: vec![authority.to_owned()],
            mode: edgerush_config::ClientValidationMode::AllowInsecureFallback,
        }),
    );
    config
}

/// What an HTTP/1.1 GET of `path` with `fields` over a TLS connection to `front`, its
/// client showing `shown`, is answered: its status line.
pub(super) async fn status_showing(
    front: SocketAddr,
    shown: Option<&edgerush_config::Certificate>,
    path: &str,
    fields: &str,
) -> String {
    let stream = tls_client(front, "a.test", Some(b"\x08http/1.1"), |builder| {
        if let Some(shown) = shown {
            showing(shown)(builder);
        }
    })
    .await
    .unwrap();
    let request =
        format!("GET {path} HTTP/1.1\r\nhost: a.test\r\nconnection: close\r\n{fields}\r\n");
    let answer = h1_request_over(stream, request.as_bytes()).await;
    answer.lines().next().unwrap_or_default().to_owned()
}

/// Sets a TLS client up to show `shown` when asked who it is.
pub(super) fn showing(
    shown: &edgerush_config::Certificate,
) -> impl Fn(&mut boring::ssl::SslConnectorBuilder) + Copy + '_ {
    move |builder| {
        let chain = boring::x509::X509::from_pem(shown.chain.as_bytes()).unwrap();
        let key = boring::pkey::PKey::private_key_from_pem(shown.key.as_bytes()).unwrap();
        builder.set_certificate(&chain).unwrap();
        builder.set_private_key(&key).unwrap();
    }
}

/// A rule asking a client certificate takes a client whose certificate its listener
/// verified, of a name it lists, or of any name where it lists none; a client of no
/// certificate, of one nobody vouches for, or of a name not listed is answered 403, with no
/// challenge and nothing sent upstream, counted by its reason. Rules that ask nothing serve
/// every client on the same listener; a certificate is checked before an API key beside it.
#[tokio::test]
async fn a_client_certificate_is_taken_by_its_name_and_refused_otherwise() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let authority = edgerush_certificates::testing::Authority::new("partners");
            let billing = authority.issue(&["spiffe://partners.example/acme/billing", "billing.acme.example"]);
            let beta = authority.issue(&["spiffe://partners.example/beta/x"]);
            let device = authority.issue(&["device.acme.example"]);
            // Vouched for by no authority the listener trusts, naming what is listed.
            let stranger = crate::tls::testing::certificate(&["spiffe://partners.example/acme/billing"]);
            let (upstream, heads) = recording_upstream("200 OK");
            let (front, worker) =
                serving_config(&under_certificates(upstream, &authority.pem())).await;
            let ok = "HTTP/1.1 200 OK";
            let forbidden = "HTTP/1.1 403 Forbidden";
            for (shown, who, partner, staff) in [
                (Some(&billing), "acme's billing", ok, ok),
                (Some(&beta), "one of beta's", ok, ok),
                (Some(&device), "a device", forbidden, ok),
                (Some(&stranger), "a stranger", forbidden, forbidden),
                (None, "no certificate", forbidden, forbidden),
            ] {
                assert_eq!(status_showing(front, shown, "/partner", "").await, partner, "{who}");
                assert_eq!(status_showing(front, shown, "/staff", "").await, staff, "{who}");
                assert_eq!(status_showing(front, shown, "/", "").await, ok, "{who}");
            }
            let key = "x-api-key: acme-key-0123456789\r\n";
            assert_eq!(status_showing(front, Some(&device), "/keyed", key).await, ok);
            assert_eq!(
                status_showing(front, Some(&device), "/keyed", "").await,
                "HTTP/1.1 401 Unauthorized"
            );
            assert_eq!(status_showing(front, None, "/keyed", key).await, forbidden);
            // Neither: the certificate is checked first.
            assert_eq!(status_showing(front, None, "/keyed", "").await, forbidden);
            // A refusal carries no challenge: there is none to answer over a connection.
            let stream = tls_client(front, "a.test", None, |_| {}).await.unwrap();
            let refused = h1_request_over(
                stream,
                b"GET /staff HTTP/1.1\r\nhost: a.test\r\nconnection: close\r\n\r\n",
            )
            .await;
            assert!(!refused.contains("www-authenticate"), "{refused}");
            // Only what passed went upstream: ten of the fifteen, and the device's with its key.
            let sent: Vec<String> = heads
                .borrow()
                .iter()
                .map(|head| head.lines().next().unwrap_or_default().to_owned())
                .collect();
            assert_eq!(sent.len(), 10 + 1, "{sent:?}");

            let scrape = worker.proxy().metrics();
            for (reason, count) in [
                ("auth_certificate_missing", 5),
                ("auth_certificate_unverified", 2),
                ("auth_certificate_not_taken", 1),
                ("auth_api_key_missing", 1),
            ] {
                let line = format!(
                    "edgerush_listener_local_answers_total{{listener=\"web\",reason=\"{reason}\"}} {count}\n"
                );
                assert!(scrape.contains(&line), "{line}{scrape}");
            }
        })
        .await;
}

/// Over HTTP/2 as over HTTP/1: a call of a client whose certificate is not taken is
/// answered 403, and a gRPC call `PERMISSION_DENIED`.
#[tokio::test]
async fn a_client_certificate_refused_over_http2_is_forbidden_and_a_call_permission_denied() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let authority = edgerush_certificates::testing::Authority::new("partners");
            let device = authority.issue(&["device.acme.example"]);
            let (upstream, _heads) = recording_upstream("200 OK");
            let (front, _worker) =
                serving_config(&under_certificates(upstream, &authority.pem())).await;
            let stream = tls_client(front, "a.test", Some(b"\x02h2"), showing(&device))
                .await
                .unwrap();
            let (mut send, connection) = within(::h2::client::handshake(stream)).await.unwrap();
            let _driving = tokio::task::spawn_local(async move {
                let _ended = connection.await;
            });
            for (path, status) in [
                ("/partner", StatusCode::FORBIDDEN),
                ("/staff", StatusCode::OK),
            ] {
                let request = Request::get(format!("https://a.test{path}"))
                    .body(())
                    .unwrap();
                let (answer, _) = send.send_request(request, true).unwrap();
                assert_eq!(within(answer).await.unwrap().status(), status, "{path}");
            }
            // The service `partner`, under the rule `/partner`.
            let mut call = grpc_call("/partner/Pay", None);
            *call.uri_mut() = "https://a.test/partner/Pay".parse().unwrap();
            let (answer, _) = send.send_request(call, true).unwrap();
            assert_eq!(
                grpc_outcome(answer).await,
                (StatusCode::OK, "7".to_owned(), true)
            );
        })
        .await;
}

/// A listener that validates no clients asks for no certificate, so a rule asking one
/// refuses every request there, as one of no certificate.
#[tokio::test]
async fn a_rule_asking_a_certificate_refuses_all_on_a_listener_that_validates_none() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, heads) = recording_upstream("200 OK");
            let mut config = everything_config(upstream);
            config.routes[0].rules[0].auth = Some(edgerush_config::RuleAuth {
                client_certificate: Some(edgerush_config::ClientCertificateAuth::default()),
                method: None,
                external: None,
            });
            let (front, worker) = serving_config(&config).await;
            let answer = h1_answer(
                front,
                b"GET / HTTP/1.1\r\nhost: a.test\r\nconnection: close\r\n\r\n",
            )
            .await;
            assert!(answer.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{answer}");
            assert!(heads.borrow().is_empty());
            let line = "edgerush_listener_local_answers_total{listener=\"web\",reason=\"auth_certificate_missing\"} 1\n";
            assert!(worker.proxy().metrics().contains(line));
        })
        .await;
}

/// What a request on a connection kept open, `client`, for `path` is answered: its status
/// line, the answer read to its end by its length.
async fn kept_status<S>(client: &mut S, path: &str) -> String
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    client
        .write_all(format!("GET {path} HTTP/1.1\r\nhost: a.test\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut answer = Vec::new();
    loop {
        let text = String::from_utf8_lossy(&answer).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .and_then(|length| length.parse::<usize>().ok())
                .unwrap_or(0);
            if body.len() >= length {
                return head.lines().next().unwrap_or_default().to_owned();
            }
        }
        let mut some = [0; 512];
        let got = within(client.read(&mut some)).await.unwrap();
        assert_ne!(got, 0, "{text:?}");
        answer.extend_from_slice(&some[..got]);
    }
}

/// A name is checked on every request, against the config the request is routed by: a
/// reload that takes a name away refuses the next request on a connection already open,
/// with no drain, and one that gives it back takes it again.
#[tokio::test]
async fn a_name_taken_away_by_a_reload_is_refused_on_a_connection_already_open() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let authority = edgerush_certificates::testing::Authority::new("partners");
            let billing = authority.issue(&["spiffe://partners.example/acme/billing"]);
            let (upstream, _heads) = recording_upstream("200 OK");
            let config = under_certificates(upstream, &authority.pem());
            let (front, worker) = serving_swept(compile(&config).unwrap()).await;
            let mut client = tls_client(front, "a.test", Some(b"\x08http/1.1"), showing(&billing))
                .await
                .unwrap();
            assert_eq!(
                kept_status(&mut client, "/partner").await,
                "HTTP/1.1 200 OK"
            );
            let mut without = config.clone();
            if let Some(certificate) = without.routes[0].rules[0]
                .auth
                .as_mut()
                .and_then(|auth| auth.client_certificate.as_mut())
            {
                certificate.names = Some(vec![edgerush_config::CertificateName::UriPrefix(
                    "spiffe://partners.example/beta/".to_owned(),
                )]);
            }
            worker.proxy().reload(compile(&without).unwrap()).unwrap();
            tokio::time::sleep(worker.limits.sweep * 4).await;
            assert_eq!(
                kept_status(&mut client, "/partner").await,
                "HTTP/1.1 403 Forbidden"
            );
            worker.proxy().reload(compile(&config).unwrap()).unwrap();
            assert_eq!(
                kept_status(&mut client, "/partner").await,
                "HTTP/1.1 200 OK"
            );
        })
        .await;
}

/// Over HTTP/3 as over TCP: what the client showed in the QUIC handshake is checked on each
/// request, a name listed taken, one not listed, one nobody vouches for and none refused 403.
#[tokio::test]
async fn a_client_certificate_is_checked_over_http3() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::Client;
            let authority = edgerush_certificates::testing::Authority::new("partners");
            let billing = authority.issue(&["spiffe://partners.example/acme/billing"]);
            let device = authority.issue(&["device.acme.example"]);
            let stranger = crate::tls::testing::certificate(&["spiffe://partners.example/acme/billing"]);
            let (upstream, _heads) = recording_upstream("200 OK");
            let mut config = under_certificates(upstream, &authority.pem());
            config.listeners.get_mut("web").unwrap().http3 = Some(edgerush_config::Http3 {
                alt_svc_max_age: 60,
                force_retry: false,
            });
            let (front, proxy) = serving_h3(&config).await;
            for (shown, who, partner, staff) in [
                (Some(&billing), "acme's billing", "200", "200"),
                (Some(&device), "a device", "403", "200"),
                (Some(&stranger), "a stranger", "403", "403"),
                (None, "no certificate", "403", "403"),
            ] {
                let mut client = match shown {
                    Some(shown) => Client::connect_showing(front, "a.test", shown).await,
                    None => Client::connect(front, "a.test").await,
                };
                for (path, status) in [("/partner", partner), ("/staff", staff), ("/", "200")] {
                    let answer = client.get("a.test", path).await;
                    assert_eq!(answer.final_status(), Some(status), "{who} {path}");
                }
            }
            let scrape = proxy.metrics();
            for (reason, count) in [
                ("auth_certificate_missing", 2),
                ("auth_certificate_unverified", 2),
                ("auth_certificate_not_taken", 1),
            ] {
                let line = format!(
                    "edgerush_listener_local_answers_total{{listener=\"web\",reason=\"{reason}\"}} {count}\n"
                );
                assert!(scrape.contains(&line), "{line}{scrape}");
            }
        })
        .await;
}

/// A session resumed by ticket keeps the certificate its first handshake verified, and
/// the verification's result: its client, showing none of its own, is taken by its name.
#[tokio::test]
async fn a_resumed_session_keeps_the_certificate_it_was_made_with() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::Client;
            let authority = edgerush_certificates::testing::Authority::new("partners");
            let billing = authority.issue(&["spiffe://partners.example/acme/billing"]);
            let (upstream, _heads) = recording_upstream("200 OK");
            let mut config = under_certificates(upstream, &authority.pem());
            config.listeners.get_mut("web").unwrap().http3 = Some(edgerush_config::Http3 {
                alt_svc_max_age: 60,
                force_retry: false,
            });
            let (front, _proxy) = serving_h3(&config).await;
            let mut first = Client::connect_showing(front, "a.test", &billing).await;
            let answer = first.get("a.test", "/partner").await;
            assert_eq!(answer.final_status(), Some("200"));
            first.until(|client| client.quic.session().is_some()).await;
            let session = first.quic.session().unwrap().to_vec();
            let mut again = Client::resumed(front, "a.test", &session).await;
            assert!(again.quic.is_resumed());
            let answer = again.get("a.test", "/partner").await;
            assert_eq!(answer.final_status(), Some("200"));
            // A client that shows nothing and resumes nothing is refused, as ever.
            let mut stranger = Client::connect(front, "a.test").await;
            let answer = stranger.get("a.test", "/partner").await;
            assert_eq!(answer.final_status(), Some("403"));
        })
        .await;
}

/// A limit keyed by `auth.certificate` counts each client by the name its certificate gives
/// it: two certificates of one name are one client, two names two; it is left off a rule
/// that asks no certificate, where no request has the name.
#[tokio::test]
async fn a_limit_keyed_by_a_certificates_name_counts_each_name_once() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let authority = edgerush_certificates::testing::Authority::new("partners");
            let billing = authority.issue(&["spiffe://partners.example/acme/billing"]);
            let billing_again = authority.issue(&["spiffe://partners.example/acme/billing"]);
            let device = authority.issue(&["device.acme.example"]);
            let (upstream, _heads) = recording_upstream("200 OK");
            let mut config = under_certificates(upstream, &authority.pem());
            for rule in &mut config.routes[0].rules {
                rule.rate_limits = vec!["per-certificate".to_owned()];
            }
            config.limits = Some(
                serde_saphyr::from_str(
                    "limits:\n  - { name: per-certificate, key: auth.certificate, model: { bucket: { rate: 1/h, burst: 1 } } }\n",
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
            // As the binary starts them: the local limiter's thread.
            let proxy = Arc::new(Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap());
            proxy.start_rate_limits(|| {}).unwrap();
            let worker = Worker::with_deadlines(proxy, H1Limits::default(), SHORT);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _serving = serving(&worker, socket);
            let ok = "HTTP/1.1 200 OK";
            let over = "HTTP/1.1 429 Too Many Requests";
            assert_eq!(status_showing(front, Some(&billing), "/staff", "").await, ok);
            assert_eq!(status_showing(front, Some(&billing), "/staff", "").await, over);
            assert_eq!(status_showing(front, Some(&billing_again), "/partner", "").await, over);
            assert_eq!(status_showing(front, Some(&device), "/staff", "").await, ok);
            // Under no certificate, the rule is under no such limit.
            for _ in 0..3 {
                assert_eq!(status_showing(front, Some(&billing), "/", "").await, ok);
            }
        })
        .await;
}
