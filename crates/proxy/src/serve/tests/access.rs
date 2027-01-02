//! Which clients reach a rule, by address, at a worker's sockets ([03 §5] in the docs): one
//! refused is answered by the gateway over each protocol, counted and logged by which list
//! refused it, and nothing of its request is sent on; and which reach a TCP, TLS or UDP
//! route ([03 §7]), one refused being closed or its datagrams dropped.
//!
//! [03 §5]: ../../../../../docs/03-data-plane.md
//! [03 §7]: ../../../../../docs/03-data-plane.md

use super::access_logs::{recording, recording_h3, scratch};
use super::passthrough::HELLO;
use super::*;
use edgerush_config::RuleAccess;

/// `config` with its one rule allowing the office's addresses, but one, and its listener
/// trusting the loopback addresses its clients here come from to say who theirs are.
fn guarded(mut config: Config) -> Config {
    config.routes[0].rules[0].access = Some(RuleAccess {
        allow: Some("office".to_owned()),
        deny: vec!["bad".to_owned()],
        invalid: None,
    });
    config.address_lists =
        serde_saphyr::from_str("{ office: [203.0.113.0/24], bad: [203.0.113.66/32] }").unwrap();
    let web = config.listeners.get_mut("web").unwrap();
    web.forwarding.as_mut().unwrap().trusted_proxies = vec!["127.0.0.0/8".to_owned()];
    config
}

/// An HTTP/1.1 client is let through by its address or answered 403, which says nothing of
/// why, and a gRPC call is answered as gRPC answers: `PERMISSION_DENIED`.
#[tokio::test]
async fn a_client_is_let_through_or_answered_403_by_its_address() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, asked) = counting_upstream().await;
            let logged = recording("access", guarded(everything_config(upstream))).await;
            let from = |client: &str| {
                let request = format!(
                    "GET /items HTTP/1.1\r\nhost: a.test\r\nx-forwarded-for: {client}\r\n\
                     connection: close\r\n\r\n"
                )
                .into_bytes();
                async move { h1_answer(logged.front, &request).await }
            };
            let inside = from("203.0.113.7").await;
            assert!(inside.starts_with("HTTP/1.1 200 "), "{inside}");
            assert_eq!(asked.load(Ordering::SeqCst), 1);
            for client in ["203.0.113.66", "198.51.100.9"] {
                let refused = from(client).await;
                assert!(
                    refused.starts_with("HTTP/1.1 403 Forbidden\r\n"),
                    "{client}: {refused}"
                );
                assert!(!refused.contains(client), "{refused}");
            }

            let mut send = h2_library_client(logged.front, &::h2::client::Builder::new()).await;
            let mut call = grpc_call("/shop.Orders/Get", None);
            call.headers_mut()
                .insert("x-forwarded-for", "198.51.100.9".parse().unwrap());
            let (answer, _) = send.send_request(call, true).unwrap();
            assert_eq!(
                grpc_outcome(answer).await,
                (StatusCode::OK, "7".to_owned(), true)
            );
            assert_eq!(asked.load(Ordering::SeqCst), 1, "a refused request went upstream");

            let records = logged.records(4).await;
            assert!(records[0].get("reason").is_none(), "{}", records[0]);
            for (record, client, reason) in [
                (&records[1], "203.0.113.66", "access_denied"),
                (&records[2], "198.51.100.9", "access_not_allowed"),
                (&records[3], "198.51.100.9", "access_not_allowed"),
            ] {
                assert_eq!(record["reason"], reason, "{record}");
                assert_eq!(record["client"], client, "{record}");
                assert_eq!(record["route"], "everything", "{record}");
            }
            let scrape = logged.worker.proxy.metrics();
            for (reason, count) in [
                ("access_denied", 1),
                ("access_not_allowed", 2),
                ("access_invalid", 0),
            ] {
                let line = format!(
                    "edgerush_listener_local_answers_total{{listener=\"web\",reason=\"{reason}\"}} {count}"
                );
                assert!(scrape.lines().any(|shown| shown == line), "{line}");
            }
        })
        .await;
}

/// Over HTTP/3 a client is judged as over the others, by the address its connection came
/// from or the one a trusted proxy names.
#[tokio::test]
async fn a_client_is_judged_by_its_address_over_http3() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::Client;
            let (upstream, asked) = counting_upstream().await;
            let http3 = edgerush_config::Http3 {
                alt_svc_max_age: 60,
                force_retry: false,
            };
            let logged = recording_h3("access-h3", guarded(h3_config(upstream, http3))).await;
            let mut client = Client::connect(logged.front, "a.test").await;
            let plain = vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a.test"),
                (":path", "/items"),
            ];
            let stream = client.request(&plain, true);
            let answer = client.answer(stream).await;
            assert_eq!(answer.final_status(), Some("403"));
            assert_eq!(asked.load(Ordering::SeqCst), 0, "sent upstream");
            let mut named = plain;
            named.push(("x-forwarded-for", "203.0.113.7"));
            let stream = client.request(&named, true);
            let answer = client.answer(stream).await;
            assert_eq!(answer.final_status(), Some("200"));
            let records = logged.records(2).await;
            assert_eq!(records[0]["reason"], "access_not_allowed");
            assert_eq!(records[0]["protocol"], "3");
            assert!(records[1].get("reason").is_none(), "{}", records[1]);
        })
        .await;
}

/// A `tcp` listener's client is judged by the address its PROXY header names, or its own
/// where it sends none: one refused is closed, its backend never dialled, counted and
/// logged by why.
#[tokio::test]
async fn a_tcp_client_is_carried_or_closed_by_its_address() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let yaml = tcp_to(backend.local_addr().unwrap(), "")
                .replace(
                    "proxy_protocol: off",
                    "proxy_protocol: { senders: [\"127.0.0.0/8\"] }",
                )
                .replace(
                    "name: db, listeners: [db],",
                    "name: db, listeners: [db], access: { allow: office, deny: [bad] },",
                )
                + "address_lists: { office: [203.0.113.0/24], bad: [203.0.113.66/32] }\n";
            let directory = scratch("access-tcp");
            let path = directory.join("access.log");
            let mut config: Config = serde_saphyr::from_str(&yaml).unwrap();
            config.listeners.get_mut("db").unwrap().access_log =
                Some(edgerush_config::AccessLog::File(path.clone()));
            let (front, worker) = serving_swept(compile(&config).unwrap()).await;
            let from = |client: &str| {
                let header = format!("PROXY TCP4 {client} 192.0.2.1 4000 5432\r\nhello");
                async move {
                    let mut stream = TcpStream::connect(front).await.unwrap();
                    stream.write_all(header.as_bytes()).await.unwrap();
                    stream
                }
            };
            for (client, reason) in [
                ("203.0.113.66", "access_denied"),
                ("198.51.100.9", "access_not_allowed"),
            ] {
                let mut refused = from(client).await;
                let mut rest = Vec::new();
                // A reset is as good an end: what it sent was never read.
                let _ended = bounded(refused.read_to_end(&mut rest)).await;
                assert!(rest.is_empty(), "{client}: {rest:?}");
                tunnel_ended(&worker, "db", reason).await;
            }
            // The one connection the backend ever gets is the first of a client let through.
            let mut inside = from("203.0.113.7").await;
            let (mut carried, _) = within(backend.accept()).await.unwrap();
            let mut said = [0; 5];
            bounded(carried.read_exact(&mut said)).await.unwrap();
            assert_eq!(&said, b"hello");
            drop(carried);
            inside.shutdown().await.unwrap();
            let logged = || {
                std::fs::read_to_string(&path)
                    .unwrap_or_default()
                    .lines()
                    .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                    .collect::<Vec<_>>()
            };
            until(|| logged().len() >= 2).await;
            let records = logged();
            for (record, client, reason) in [
                (&records[0], "203.0.113.66", "access_denied"),
                (&records[1], "198.51.100.9", "access_not_allowed"),
            ] {
                assert_eq!(record["client"], client, "{record}");
                assert_eq!(record["reason"], reason, "{record}");
                assert_eq!(record["route"], "db", "{record}");
                assert!(record.get("upstream").is_none(), "{record}");
            }
        })
        .await;
}

/// A `tls` listener's client is judged by the route its ClientHello names, each by its own
/// lists, and by the socket's own address where no PROXY header comes.
#[tokio::test]
async fn a_tls_client_is_judged_by_the_route_it_asks_for() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = backend.local_addr().unwrap();
            // The ClientHello asks for api.example.com; the other route's lists are its own.
            let config = |api: &str, other: &str| {
                format!(
                    "listeners: {{ sni: {{ address: \"127.0.0.1:0\", protocol: tls, proxy_protocol: off }} }}\n\
                     routes: []\n\
                     tls_routes:\n\
                     \x20 - {{ name: api, listeners: [sni], hostnames: [{{ name: api.example.com, falls_through: true }}], access: {api}, backends: [{{ upstream: up, weight: 1 }}] }}\n\
                     \x20 - {{ name: other, listeners: [sni], hostnames: [{{ name: other.example.com, falls_through: true }}], access: {other}, backends: [{{ upstream: up, weight: 1 }}] }}\n\
                     upstreams: {{ up: {{ load_balancer: p2c, endpoints: {{ listed: [\"{address}\"] }} }} }}\n\
                     address_lists: {{ here: [127.0.0.0/8], office: [203.0.113.0/24] }}\n"
                )
            };
            let (refusing, worker) = passing(&config("{ deny: [here] }", "{ allow: here }")).await;
            let mut client = TcpStream::connect(refusing).await.unwrap();
            client.write_all(HELLO).await.unwrap();
            let mut rest = Vec::new();
            let _ended = bounded(client.read_to_end(&mut rest)).await;
            assert!(rest.is_empty(), "{rest:?}");
            tunnel_ended(&worker, "sni", "access_denied").await;

            let (taking, _worker) = passing(&config("{ allow: here }", "{ deny: [here] }")).await;
            let mut client = TcpStream::connect(taking).await.unwrap();
            client.write_all(HELLO).await.unwrap();
            let (mut carried, _) = within(backend.accept()).await.unwrap();
            let mut said = vec![0; HELLO.len()];
            bounded(carried.read_exact(&mut said)).await.unwrap();
            assert_eq!(said, HELLO);
        })
        .await;
}
