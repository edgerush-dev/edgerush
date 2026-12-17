#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test set-up: an issuer that cannot be started is a broken test"
)]

use super::*;
use boring::pkey::PKey;
use boring::ssl::SslAcceptor;
use edgerush_certificates::testing::Authority;
use edgerush_egress::Denied;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// What an issuer answers a request: the bytes written back, or none, to hold the
/// connection open and say nothing.
type Answer = Option<Vec<u8>>;

/// An issuer on a port of 127.0.0.1, its certificate signed by `authority` for `names`,
/// answering every request as `answer` says; the heads of the requests it was sent, as
/// sent.
struct Issuer {
    port: u16,
    heads: Arc<Mutex<Vec<String>>>,
}

async fn issuer(
    authority: &Authority,
    names: &[&str],
    answer: impl Fn() -> Answer + Send + Sync + 'static,
) -> Issuer {
    let certificate = authority.issue(names);
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor
        .set_certificate(&X509::from_pem(certificate.chain.as_bytes()).unwrap())
        .unwrap();
    acceptor
        .set_private_key(&PKey::private_key_from_pem(certificate.key.as_bytes()).unwrap())
        .unwrap();
    let acceptor = Arc::new(acceptor.build());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let (seen, answer) = (Arc::clone(&heads), Arc::new(answer));
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let (acceptor, seen, answer) = (
                Arc::clone(&acceptor),
                Arc::clone(&seen),
                Arc::clone(&answer),
            );
            tokio::spawn(async move {
                let Ok(mut secured) = tokio_boring::accept(&acceptor, socket).await else {
                    return;
                };
                let mut head = Vec::new();
                let mut byte = [0; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if secured.read(&mut byte).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&head).into_owned());
                match answer() {
                    Some(bytes) => {
                        let _written = secured.write_all(&bytes).await;
                        let _closed = secured.shutdown().await;
                    }
                    None => tokio::time::sleep(Duration::from_secs(60)).await,
                }
            });
        }
    });
    Issuer { port, heads }
}

/// An answer of `status`, with `body` and its length.
fn answered(status: &str, body: &str) -> Answer {
    Some(
        format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
    )
}

/// A key set of one RSA key of 2048 bits, `kid` `k1`, with a member not read.
fn key_set() -> String {
    format!(
        r#"{{"keys":[{{"kty":"RSA","kid":"k1","x5t":"abc","n":"{}wQ","e":"AQAB"}}]}}"#,
        "wcHB".repeat(85)
    )
}

/// No address refused: the issuers of these tests are on loopback.
fn none_refused(_: IpAddr) -> Option<Refusal> {
    None
}

/// A fetcher trusting `authority` alone.
fn fetcher(authority: &Authority) -> Fetcher {
    Fetcher::new(&authority.pem()).unwrap()
}

/// A key set is fetched with one GET of the URL's path and query, its `Host` the URL's
/// authority, and read as the data plane reads one: its keys, written back without what
/// else it was sent.
#[tokio::test]
async fn a_key_set_is_fetched_and_read() {
    let authority = Authority::new("issuers");
    let issuer = issuer(&authority, &["localhost", "127.0.0.1"], || {
        answered("200 OK", &key_set())
    })
    .await;
    let uri = format!("https://127.0.0.1:{}/keys?v=1", issuer.port);
    let fetched = fetcher(&authority)
        .fetch(&uri, &none_refused, false)
        .await
        .unwrap();
    assert_eq!(fetched.keys.keys().len(), 1);
    assert_eq!(fetched.keys.keys()[0].kid(), Some("k1"));
    assert!(fetched.passed_over.is_empty());
    assert!(!fetched.keys.document().contains("x5t"));
    let heads = issuer.heads.lock().unwrap().clone();
    assert_eq!(heads.len(), 1);
    let head = heads[0].to_ascii_lowercase();
    assert!(head.starts_with("get /keys?v=1 http/1.1\r\n"), "{head}");
    assert!(
        head.contains(&format!("\r\nhost: 127.0.0.1:{}\r\n", issuer.port)),
        "{head}"
    );
    assert!(head.contains("\r\naccept: application/json\r\n"), "{head}");
    assert!(!head.contains("authorization"), "{head}");
}

/// A name is resolved, an address refused passed over and said, and the connection made
/// to one allowed.
#[tokio::test]
async fn a_name_is_resolved_and_an_address_refused_passed_over() {
    let authority = Authority::new("issuers");
    let issuer = issuer(&authority, &["localhost"], || {
        answered("200 OK", &key_set())
    })
    .await;
    let uri = format!("https://localhost:{}/", issuer.port);
    // The issuer listens on IPv4 alone: IPv6's loopback, where the name gives it, is
    // passed over.
    let no_v6 = |address: IpAddr| address.is_ipv6().then_some(Refusal::Loopback);
    let fetched = fetcher(&authority)
        .fetch(&uri, &no_v6, false)
        .await
        .unwrap();
    assert_eq!(fetched.keys.keys().len(), 1);
    assert!(
        fetched
            .passed_over
            .iter()
            .all(|(address, why)| address.is_ipv6() && *why == Refusal::Loopback),
        "{:?}",
        fetched.passed_over
    );
}

/// The gateway's egress rules hold: an issuer on loopback is never connected to.
#[tokio::test]
async fn an_address_the_gateway_never_sends_to_is_never_connected_to() {
    let authority = Authority::new("issuers");
    let issuer = issuer(&authority, &["127.0.0.1"], || {
        answered("200 OK", &key_set())
    })
    .await;
    let uri = format!("https://127.0.0.1:{}/", issuer.port);
    let denied = Denied::default();
    let refused = fetcher(&authority)
        .fetch(&uri, &|address| denied.refusal(address), false)
        .await
        .unwrap_err();
    assert_eq!(
        refused,
        Failure::RefusedAddress(vec![(IpAddr::from([127, 0, 0, 1]), Refusal::Loopback)])
    );
    assert_eq!(refused.label(), "refused_address");
    assert!(
        refused.to_string().contains("127.0.0.1 (loopback)"),
        "{refused}"
    );
    assert!(issuer.heads.lock().unwrap().is_empty());
}

/// An answer other than 200 is a failure, a redirect among them, never followed.
#[tokio::test]
async fn an_answer_other_than_200_is_a_failure_and_a_redirect_not_followed() {
    let authority = Authority::new("issuers");
    for (status, code) in [
        ("404 Not Found", 404),
        ("302 Found", 302),
        ("500 Oops", 500),
    ] {
        let issuer = issuer(&authority, &["127.0.0.1"], move || {
            Some(
                format!(
                    "HTTP/1.1 {status}\r\nlocation: https://127.0.0.1:1/keys\r\ncontent-length: 0\r\n\r\n"
                )
                .into_bytes(),
            )
        })
        .await;
        let uri = format!("https://127.0.0.1:{}/", issuer.port);
        let failed = fetcher(&authority)
            .fetch(&uri, &none_refused, false)
            .await
            .unwrap_err();
        assert_eq!(failed, Failure::Status(code));
        assert_eq!(issuer.heads.lock().unwrap().len(), 1, "{status}");
    }
}

/// An answer of more than 1 MiB is refused, as its length says it or as it comes.
#[tokio::test]
async fn an_answer_too_large_is_refused() {
    let authority = Authority::new("issuers");
    let stated = issuer(&authority, &["127.0.0.1"], || {
        Some(b"HTTP/1.1 200 OK\r\ncontent-length: 2097152\r\n\r\n{".to_vec())
    })
    .await;
    let uri = format!("https://127.0.0.1:{}/", stated.port);
    let failed = fetcher(&authority)
        .fetch(&uri, &none_refused, false)
        .await
        .unwrap_err();
    assert_eq!(failed, Failure::TooLarge);
    let chunk = "a".repeat(64 << 10);
    let chunked = issuer(&authority, &["127.0.0.1"], move || {
        let mut answer = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
        for _ in 0..17 {
            answer.extend_from_slice(format!("{:x}\r\n{chunk}\r\n", chunk.len()).as_bytes());
        }
        answer.extend_from_slice(b"0\r\n\r\n");
        Some(answer)
    })
    .await;
    let uri = format!("https://127.0.0.1:{}/", chunked.port);
    let failed = fetcher(&authority)
        .fetch(&uri, &none_refused, false)
        .await
        .unwrap_err();
    assert_eq!(failed, Failure::TooLarge);
    assert_eq!(failed.label(), "too_large");
}

/// An answer that is no key set, or one the data plane refuses, is a failure that says so
/// and never repeats it.
#[tokio::test]
async fn an_answer_that_is_no_key_set_is_refused_without_repeating_it() {
    let authority = Authority::new("issuers");
    let private = key_set().replace(r#""e":"AQAB""#, r#""e":"AQAB","d":"AQAB""#);
    for body in [
        "<html>secret-page</html>".to_owned(),
        r#"{"keys":[]}"#.to_owned(),
        private,
    ] {
        let answer = body.clone();
        let issuer = issuer(&authority, &["127.0.0.1"], move || {
            answered("200 OK", &answer)
        })
        .await;
        let uri = format!("https://127.0.0.1:{}/", issuer.port);
        let failed = fetcher(&authority)
            .fetch(&uri, &none_refused, false)
            .await
            .unwrap_err();
        assert!(
            matches!(failed, Failure::NotAKeySet(_)),
            "{body}: {failed:?}"
        );
        assert!(!failed.to_string().contains("secret-page"), "{failed}");
    }
}

/// An issuer that says nothing is given up on once the fetch's time has passed.
#[tokio::test]
async fn an_issuer_that_says_nothing_is_given_up_on_in_time() {
    let authority = Authority::new("issuers");
    let issuer = issuer(&authority, &["127.0.0.1"], || None).await;
    let uri = format!("https://127.0.0.1:{}/", issuer.port);
    let failed = fetcher(&authority)
        .waiting(Duration::from_millis(300))
        .fetch(&uri, &none_refused, false)
        .await
        .unwrap_err();
    assert_eq!(failed, Failure::Timeout);
}

/// A certificate of an authority not trusted, or not for the URL's host, fails TLS.
#[tokio::test]
async fn a_certificate_not_trusted_or_not_the_hosts_fails() {
    let trusted = Authority::new("issuers");
    let other = Authority::new("another");
    let theirs = issuer(&other, &["127.0.0.1"], || answered("200 OK", &key_set())).await;
    let uri = format!("https://127.0.0.1:{}/", theirs.port);
    let failed = fetcher(&trusted)
        .fetch(&uri, &none_refused, false)
        .await
        .unwrap_err();
    assert!(matches!(failed, Failure::Tls(_)), "{failed:?}");
    let elsewhere = issuer(&trusted, &["idp.example"], || {
        answered("200 OK", &key_set())
    })
    .await;
    let uri = format!("https://127.0.0.1:{}/", elsewhere.port);
    let failed = fetcher(&trusted)
        .fetch(&uri, &none_refused, false)
        .await
        .unwrap_err();
    assert!(matches!(failed, Failure::Tls(_)), "{failed:?}");
    assert!(theirs.heads.lock().unwrap().is_empty());
    assert!(elsewhere.heads.lock().unwrap().is_empty());
}

/// Nothing listening is a failure to connect.
#[tokio::test]
async fn nothing_listening_is_a_failure_to_connect() {
    let authority = Authority::new("issuers");
    // Held, bound and never listening, until the test ends: a port let go of could be given
    // to whatever asks for one next, and answer.
    let held = tokio::net::TcpSocket::new_v4().unwrap();
    held.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let port = held.local_addr().unwrap().port();
    let uri = format!("https://127.0.0.1:{port}/");
    let failed = fetcher(&authority)
        .fetch(&uri, &none_refused, false)
        .await
        .unwrap_err();
    assert!(matches!(failed, Failure::Connect(_)), "{failed:?}");
}

/// Only an absolute https URL naming no user and no fragment is fetched.
#[tokio::test]
async fn only_an_https_url_of_no_user_or_fragment_is_fetched() {
    let authority = Authority::new("issuers");
    for uri in [
        "http://127.0.0.1/keys",
        "https://user@127.0.0.1/keys",
        "https://127.0.0.1/keys#part",
        "/keys",
        "not a url",
        "https:///keys",
    ] {
        let failed = fetcher(&authority)
            .fetch(uri, &none_refused, false)
            .await
            .unwrap_err();
        assert!(matches!(failed, Failure::Uri(_)), "{uri}: {failed:?}");
    }
}

/// A target's host, port and authority, as a URL names them.
#[test]
fn a_url_is_taken_apart() {
    let target = Target::of("https://[::1]:8443/a/b?c=d", false).unwrap();
    assert_eq!(target.host, "::1");
    assert_eq!(target.port, 8443);
    assert_eq!(target.authority, "[::1]:8443");
    assert_eq!(target.path, "/a/b?c=d");
    let target = Target::of("https://idp.example", false).unwrap();
    assert_eq!((target.host.as_str(), target.port), ("idp.example", 443));
    assert_eq!(target.path, "/");
}

/// A fetcher of authorities holding no certificate, as a system with no bundle has, trusts
/// none: every fetch fails, saying so.
#[tokio::test]
async fn a_fetcher_trusting_no_authority_says_so_of_every_fetch() {
    let authority = Authority::new("issuers");
    let issuer = issuer(&authority, &["127.0.0.1"], || {
        answered("200 OK", &key_set())
    })
    .await;
    let uri = format!("https://127.0.0.1:{}/", issuer.port);
    for none in ["", "not a certificate"] {
        let failed = Fetcher::new(none)
            .unwrap()
            .fetch(&uri, &none_refused, false)
            .await
            .unwrap_err();
        assert_eq!(
            failed,
            Failure::Tls("no authority is trusted to sign its certificate".to_owned())
        );
    }
    assert!(issuer.heads.lock().unwrap().is_empty());
}

/// An issuer on a port of 127.0.0.1 over plain http, answering every request as `answer`
/// says.
async fn plain_issuer(answer: impl Fn() -> Answer + Send + Sync + 'static) -> Issuer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let (seen, answer) = (Arc::clone(&heads), Arc::new(answer));
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let (seen, answer) = (Arc::clone(&seen), Arc::clone(&answer));
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if socket.read(&mut byte).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&head).into_owned());
                if let Some(bytes) = answer() {
                    let _written = socket.write_all(&bytes).await;
                    let _closed = socket.shutdown().await;
                }
            });
        }
    });
    Issuer { port, heads }
}

/// Plain http is fetched where the caller says it may be, with no TLS, so trusting no
/// authority at all; and refused where it may not be, nothing dialled.
#[tokio::test]
async fn plain_http_is_fetched_only_where_allowed() {
    let issuer = plain_issuer(|| answered("200 OK", &key_set())).await;
    let uri = format!("http://127.0.0.1:{}/keys", issuer.port);
    let refused = Fetcher::new("")
        .unwrap()
        .fetch(&uri, &none_refused, false)
        .await
        .unwrap_err();
    assert_eq!(
        refused,
        Failure::Uri("plain http is not allowed".to_owned())
    );
    assert!(issuer.heads.lock().unwrap().is_empty());
    let fetched = Fetcher::new("")
        .unwrap()
        .fetch(&uri, &none_refused, true)
        .await
        .unwrap();
    assert_eq!(fetched.keys.keys().len(), 1);
    let heads = issuer.heads.lock().unwrap().clone();
    assert_eq!(heads.len(), 1);
    assert!(
        heads[0]
            .to_ascii_lowercase()
            .starts_with("get /keys http/1.1\r\n")
    );
    // The gateway's egress rules hold over plain http too.
    let denied = Denied::default();
    let refused = Fetcher::new("")
        .unwrap()
        .fetch(&uri, &|address| denied.refusal(address), true)
        .await
        .unwrap_err();
    assert_eq!(refused.label(), "refused_address");
}

/// A plain http URL's port is 80 unless it states one.
#[test]
fn a_plain_url_is_of_port_80() {
    let target = Target::of("http://keycloak.auth.svc/certs", true).unwrap();
    assert_eq!((target.port, target.plain), (80, true));
    assert_eq!(target.authority, "keycloak.auth.svc");
}
