//! Clients that speak HTTP/3.

use super::*;

/// A worker serving HTTP/3 for `upstream` on a UDP socket of its own, beside its TCP
/// listener's configuration: an `https` listener with HTTP/3, for `a.test`.
async fn serving_h3_worker(upstream: SocketAddr) -> SocketAddr {
    let http3 = edgerush_config::Http3 {
        alt_svc_max_age: 60,
        force_retry: false,
    };
    serving_h3(&h3_config(upstream, http3)).await.0
}

/// A redirect is answered over HTTP/3 as over TCP, and a scheme it does not state is the
/// listener's, `https` (18 §3).
#[tokio::test]
async fn a_redirect_is_answered_over_http3_with_the_listeners_scheme() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::{Answer, Client};
            let field = |answer: &Answer, name: &str| {
                answer.heads.last().and_then(|head| {
                    head.iter()
                        .find(|(field, _)| field == name)
                        .map(|(_, value)| value.clone())
                })
            };
            let (upstream, opened) = counting_upstream().await;
            let http3 = edgerush_config::Http3 {
                alt_svc_max_age: 60,
                force_retry: false,
            };
            let mut config = h3_config(upstream, http3);
            let redirects = [
                "matches: [{ path: { prefix: /old } }]\n\
                     redirect: { status: 301, path: { replace_prefix: /new }, query: keep }",
                "matches: [{ path: { prefix: /away } }]\n\
                     redirect: { status: 302, host: www.example.org, query: drop }",
            ];
            for (at, rule) in redirects.into_iter().enumerate() {
                config.routes[0]
                    .rules
                    .insert(at, serde_saphyr::from_str(rule).unwrap());
            }
            let (front, _) = serving_h3(&config).await;
            let mut client = Client::connect(front, "a.test").await;

            let moved = client.get("a.test", "/old/a?x=1").await;
            assert_eq!(moved.final_status(), Some("301"));
            assert_eq!(field(&moved, "location").as_deref(), Some("/new/a?x=1"));
            assert!(moved.body.is_empty());
            let away = client.get("a.test", "/away/b?y").await;
            assert_eq!(away.final_status(), Some("302"));
            assert_eq!(
                field(&away, "location").as_deref(),
                Some("https://www.example.org/away/b")
            );
            assert_eq!(opened.load(Ordering::SeqCst), 0);
        })
        .await;
}

/// A listener whose config forces Retry has every client prove its address first,
/// however few handshakes are under way, and is served after; a config that stops
/// forcing it applies to the next client, with no new socket (16 §3).
#[tokio::test]
async fn an_http3_listener_forces_retry_as_the_config_in_force_says() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::Client;
            // A long header whose type is Retry (RFC 9000 §17.2.5).
            let retry = |datagram: &[u8]| datagram[0] & 0xf0 == 0xf0;
            let (upstream, _) = counting_upstream().await;
            let mut http3 = edgerush_config::Http3 {
                alt_svc_max_age: 60,
                force_retry: true,
            };
            let (front, proxy) = serving_h3(&h3_config(upstream, http3)).await;
            let mut client = Client::connect(front, "a.test").await;
            assert!(retry(&client.received[0]), "no Retry first");
            assert_eq!(client.get("a.test", "/").await.final_status(), Some("200"));

            http3.force_retry = false;
            proxy
                .reload(compile(&h3_config(upstream, http3)).unwrap())
                .unwrap();
            let mut client = Client::connect(front, "a.test").await;
            assert!(!client.received.iter().any(|datagram| retry(datagram)));
            assert_eq!(client.get("a.test", "/").await.final_status(), Some("200"));
        })
        .await;
}

/// Live HTTP/3 connections carry on across reloads, as TCP ones do (a reload under load
/// drops nothing): a request held open through 51 of them is answered, and a client asking
/// once after each is served every time by the config that reload set, the route moving
/// between two upstreams.
#[tokio::test]
async fn http3_connections_carry_on_across_reloads() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::{Client, get};
            let (open, gate) = tokio::sync::oneshot::channel();
            let holding =
                gated_upstream(b"", gate, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;
            let (old, to_old) = recording_upstream("200 OK");
            let (new, to_new) = recording_upstream("200 OK");
            let http3 = edgerush_config::Http3 {
                alt_svc_max_age: 60,
                force_retry: false,
            };
            let (front, proxy) = serving_h3(&h3_config(holding, http3)).await;
            let mut held = Client::connect(front, "a.test").await;
            let id = held.request(&get("a.test", "/held"), true);
            held.for_a_while(Duration::from_millis(100)).await;

            let mut asking = Client::connect(front, "a.test").await;
            for round in 1..=51 {
                let upstream = if round % 2 == 1 { new } else { old };
                proxy
                    .reload(compile(&h3_config(upstream, http3)).unwrap())
                    .unwrap();
                let answer = asking.get("a.test", "/").await;
                assert_eq!(answer.final_status(), Some("200"), "round {round}");
                held.for_a_while(Duration::from_millis(5)).await;
            }
            assert_eq!((to_new.borrow().len(), to_old.borrow().len()), (26, 25));

            open.send(()).unwrap();
            let answer = held.answer(id).await;
            assert_eq!(answer.final_status(), Some("200"));
            assert_eq!(answer.body, b"ok");
        })
        .await;
}

/// An HTTP/3 request goes through the request core to an HTTP/1 upstream, and its
/// answer comes back, as any request's does.
#[tokio::test]
async fn an_http3_request_is_answered_by_the_upstream() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::Client;
            let (upstream, _) = counting_upstream().await;
            let front = serving_h3_worker(upstream).await;
            let mut client = Client::connect(front, "a.test").await;
            for path in ["/", "/again"] {
                let answer = client.get("a.test", path).await;
                assert_eq!(answer.final_status(), Some("200"), "{path}");
                assert_eq!(answer.body, b"ok");
            }
        })
        .await;
}

/// Over HTTP/3, as over TCP, a listener that forwards client certificates tells an
/// upstream of the one its client showed where it verified, and of nothing else: under the
/// insecure fallback, not of one nobody vouches for, nor of a client that showed none; what
/// the request came with is taken off.
#[tokio::test]
async fn only_a_verified_client_certificate_is_forwarded_over_http3() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::{Client, get};
            use crate::tls::testing::certificate;
            let (trusted, stranger) = (certificate(&["client"]), certificate(&["client"]));
            let told = crate::client_certificate::value(
                &boring::x509::X509::from_pem(trusted.chain.as_bytes()).unwrap(),
            )
            .unwrap();
            let told = format!(
                "x-forwarded-client-cert: {}",
                told.to_str().unwrap().to_lowercase()
            );
            let (upstream, heads) = recording_upstream("200 OK");
            let http3 = edgerush_config::Http3 {
                alt_svc_max_age: 60,
                force_retry: false,
            };
            let mut config = h3_config(upstream, http3);
            let web = config.listeners.get_mut("web").unwrap();
            web.forward_client_certificate = true;
            web.tls.as_mut().unwrap().client_validation = Some(edgerush_config::ClientValidation {
                authorities: vec![trusted.chain.clone()],
                mode: edgerush_config::ClientValidationMode::AllowInsecureFallback,
            });
            let front = serving_h3(&config).await.0;
            for (shown, who, expected) in [
                (Some(&trusted), "a trusted client", Some(told.as_str())),
                (None, "a client of no certificate", None),
                (Some(&stranger), "a client nobody vouches for", None),
            ] {
                let mut client = match shown {
                    Some(shown) => Client::connect_showing(front, "a.test", shown).await,
                    None => Client::connect(front, "a.test").await,
                };
                let mut fields = get("a.test", "/");
                fields.push(("x-forwarded-client-cert", "Hash=forged"));
                let id = client.request(&fields, true);
                let answer = client.answer(id).await;
                assert_eq!(answer.final_status(), Some("200"), "{who}");
                let head = heads.borrow().last().cloned().unwrap();
                let forwarded: Vec<&str> = head
                    .lines()
                    .filter(|line| line.starts_with("x-forwarded-client-cert:"))
                    .collect();
                assert_eq!(forwarded, Vec::from_iter(expected), "{who}");
            }
        })
        .await;
}

/// An HTTP/3 connection is open, as a TCP one is, until it has gone: a request held
/// through the drain keeps it so, and a draining process waits on it (03 §10).
#[tokio::test]
async fn an_http3_connection_is_open_until_it_has_gone() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::{Client, get};
            let (open, gate) = tokio::sync::oneshot::channel();
            let upstream =
                gated_upstream(b"", gate, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;
            let http3 = edgerush_config::Http3 {
                alt_svc_max_age: 60,
                force_retry: false,
            };
            let config = h3_config(upstream, http3);
            let proxy = Arc::new(Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap());
            let worker = Worker::with_deadlines(Arc::clone(&proxy), H1Limits::default(), SHORT);
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _timing = tokio::task::spawn_local(Rc::clone(&worker.timers).run());
            let alone = Forwarding::group(1).remove(0);
            let _serving =
                tokio::task::spawn_local(Rc::clone(&worker).serve_h3(0, socket, alone).unwrap());
            assert_eq!(proxy.open_connections(), 0);

            let mut client = Client::connect(front, "a.test").await;
            let id = client.request(&get("a.test", "/"), true);
            // Sent, and in the upstream's hands, before the drain begins.
            client.for_a_while(Duration::from_millis(100)).await;
            assert_eq!(proxy.open_connections(), 1);
            worker.drain();
            // Draining, with the request still held by the upstream: still open.
            client.for_a_while(Duration::from_millis(200)).await;
            assert_eq!(proxy.open_connections(), 1);
            open.send(()).unwrap();
            let answer = client.answer(id).await;
            assert_eq!(answer.final_status(), Some("200"));
            assert_eq!(answer.body, b"ok");
            // Answered, and drained: the connection goes, and with it the count.
            client.until(|_| proxy.open_connections() == 0).await;
        })
        .await;
}

/// An upstream's 103 reaches an HTTP/3 client before its final answer, as over HTTP/2.
#[tokio::test]
async fn an_upstream_103_reaches_an_http3_client_before_its_answer() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::Client;
            let (open, gate) = tokio::sync::oneshot::channel();
            let upstream = gated_upstream(
                b"HTTP/1.1 103 Early Hints\r\nlink: </a.css>; rel=preload\r\n\r\n",
                gate,
                b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok",
            )
            .await;
            let front = serving_h3_worker(upstream).await;
            let mut client = Client::connect(front, "a.test").await;
            let id = client.request(&crate::downstream::h3::testing::get("a.test", "/"), true);
            // Heard while the upstream is still working on its answer.
            client
                .until(|client| client.answers.get(&id).is_some_and(|a| !a.heads.is_empty()))
                .await;
            let hint = client.answers[&id].clone();
            assert_eq!(hint.status(0), Some("103"));
            assert!(
                hint.heads[0]
                    .iter()
                    .any(|(name, value)| name == "link" && value == "</a.css>; rel=preload")
            );
            open.send(()).unwrap();
            let answer = client.answer(id).await;
            assert_eq!(answer.final_status(), Some("200"));
            assert_eq!(answer.body, b"ok");
        })
        .await;
}

/// An HTTPS listener that serves HTTP/3 says so on its TCP answers, with the port its
/// config gives and for as long as it says (RFC 7838); one that does not, says nothing.
/// The gateway's own answers say so too: here a 502 for an upstream that refuses.
#[tokio::test]
async fn an_http3_listener_says_so_on_its_tcp_answers() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (answering, _) = counting_upstream().await;
            let (_held, refusing) = super::upstreams::refusing();
            for (upstream, status, http3) in [
                (answering, "200 ok", true),
                (answering, "200 ok", false),
                (refusing, "502 bad gateway", true),
            ] {
                let mut config = everything_config(upstream);
                let web = config.listeners.get_mut("web").unwrap();
                // What Alt-Svc names: the port the config gives, whatever socket the
                // test serves on.
                web.address = "127.0.0.1:8443".parse().unwrap();
                web.http3 = http3.then_some(edgerush_config::Http3 {
                    alt_svc_max_age: 60,
                    force_retry: false,
                });
                secured(
                    &mut config,
                    vec![crate::tls::testing::certificate(&["a.test"])],
                    None,
                );
                let proxy = Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap();
                let worker = Worker::with_deadlines(Arc::new(proxy), H1Limits::default(), SHORT);
                let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let front = socket.local_addr().unwrap();
                let _serving = serving(&worker, socket);
                let stream = tls_client(front, "a.test", None, |_| {}).await.unwrap();
                let answer = h1_over_or_nothing(stream).await.to_ascii_lowercase();
                assert!(
                    answer.starts_with(&format!("http/1.1 {status}\r\n")),
                    "{answer}"
                );
                assert_eq!(
                    answer.contains("\r\nalt-svc: h3=\":8443\"; ma=60\r\n"),
                    http3,
                    "{answer}"
                );
            }
        })
        .await;
}

/// What a listener advertises follows the sockets it has, which a reload does not change
/// (03 §4): one that turns HTTP/3 on for a listener started without it advertises nothing,
/// as no UDP socket is there; one that moves the listener advertises the port it still
/// listens on; one that turns HTTP/3 off stops advertising it at once.
#[tokio::test]
async fn a_reload_advertises_only_the_http3_a_listener_has_a_socket_for() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            let with = |http3: bool, port: u16| {
                let mut config = everything_config(upstream);
                let web = config.listeners.get_mut("web").unwrap();
                web.address = format!("127.0.0.1:{port}").parse().unwrap();
                web.http3 = http3.then_some(edgerush_config::Http3 {
                    alt_svc_max_age: 60,
                    force_retry: false,
                });
                secured(
                    &mut config,
                    vec![crate::tls::testing::certificate(&["a.test"])],
                    None,
                );
                compile(&config).unwrap()
            };
            let advertised = async |proxy: &Arc<Proxy>| {
                let worker = Worker::with_deadlines(Arc::clone(proxy), H1Limits::default(), SHORT);
                let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let front = socket.local_addr().unwrap();
                let _serving = serving(&worker, socket);
                let stream = tls_client(front, "a.test", None, |_| {}).await.unwrap();
                let answer = h1_over_or_nothing(stream).await.to_ascii_lowercase();
                assert!(answer.starts_with("http/1.1 200 ok\r\n"), "{answer}");
                answer
                    .lines()
                    .find_map(|line| line.strip_prefix("alt-svc: "))
                    .map(str::to_owned)
            };

            let started_without =
                Arc::new(Proxy::new(with(false, 8443), NonZeroUsize::MIN).unwrap());
            started_without.reload(with(true, 8443)).unwrap();
            assert_eq!(advertised(&started_without).await, None);

            let started_with = Arc::new(Proxy::new(with(true, 8443), NonZeroUsize::MIN).unwrap());
            started_with.reload(with(true, 8444)).unwrap();
            assert_eq!(
                advertised(&started_with).await.as_deref(),
                Some("h3=\":8443\"; ma=60")
            );
            started_with.reload(with(false, 8443)).unwrap();
            assert_eq!(advertised(&started_with).await, None);
        })
        .await;
}

/// A listener whose sockets are opened at a reload is served in the slot it takes, over
/// HTTP/3 too, and its TCP answers advertise the port its UDP socket is on (16 §5).
#[tokio::test]
async fn a_listener_opened_at_a_reload_is_served_over_http3_and_says_where() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::Client;
            let (upstream, _) = counting_upstream().await;
            let mut config = everything_config(upstream);
            config.listeners.get_mut("web").unwrap().http3 = Some(edgerush_config::Http3 {
                alt_svc_max_age: 60,
                force_retry: false,
            });
            secured(
                &mut config,
                vec![crate::tls::testing::certificate(&["a.test"])],
                None,
            );
            // Made with another listener alone, in the first slot.
            let admin: Config = serde_saphyr::from_str(
                "routes: []\nupstreams: {}\nlisteners:\n  admin: { address: \"127.0.0.1:1\", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }\n",
            )
            .unwrap();
            let proxy = Arc::new(Proxy::new(compile(&admin).unwrap(), NonZeroUsize::MIN).unwrap());
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let quic = udp.local_addr().unwrap();
            let opened = Opened {
                name: "web".to_owned(),
                quic: Some(quic.port()),
            };
            let slots = proxy
                .reload_with(
                    compile(&config).unwrap(),
                    &Changes {
                        opened: vec![opened],
                        ..Changes::default()
                    },
                )
                .unwrap();
            assert_eq!(slots.opened, [1]);

            let worker = Worker::with_deadlines(Arc::clone(&proxy), H1Limits::default(), SHORT);
            let _timing = tokio::task::spawn_local(Rc::clone(&worker.timers).run());
            let alone = Forwarding::group(1).remove(0);
            let _quic = tokio::task::spawn_local(Rc::clone(&worker).serve_h3(1, udp, alone).unwrap());
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = tcp.local_addr().unwrap();
            let _tcp = tokio::task::spawn_local(Rc::clone(&worker).serve(1, tcp));

            let stream = tls_client(front, "a.test", None, |_| {}).await.unwrap();
            let answer = h1_over_or_nothing(stream).await.to_ascii_lowercase();
            assert!(answer.starts_with("http/1.1 200 ok\r\n"), "{answer}");
            let advertised = format!("\r\nalt-svc: h3=\":{}\"; ma=60\r\n", quic.port());
            assert!(answer.contains(&advertised), "{answer}");
            let mut client = Client::connect(quic, "a.test").await;
            assert_eq!(client.get("a.test", "/").await.final_status(), Some("200"));
            let counted = "edgerush_listener_responses_total{listener=\"web\",class=\"2xx\"} 2\n";
            let scrape = proxy.metrics();
            assert!(scrape.contains(counted), "{scrape}");
        })
        .await;
}

/// A listener taken away takes no new QUIC connection, and its HTTP/3 listener ends,
/// its UDP socket with it, once its last connection has: drained as at shutdown, a request
/// under way answered first (03 §10).
#[tokio::test]
async fn a_listener_taken_away_ends_its_http3_once_its_last_connection_has() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::{Client, get};
            let (upstream, held) = scripted_upstream().await;
            let http3 = edgerush_config::Http3 {
                alt_svc_max_age: 60,
                force_retry: false,
            };
            let config = compile(&h3_config(upstream, http3)).unwrap();
            let proxy = Arc::new(Proxy::new(config, NonZeroUsize::MIN).unwrap());
            let worker = Worker::with_deadlines(proxy, H1Limits::default(), SHORT);
            let _timing = tokio::task::spawn_local(Rc::clone(&worker.timers).run());
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let alone = Forwarding::group(1).remove(0);
            let serving =
                tokio::task::spawn_local(Rc::clone(&worker).serve_h3(0, socket, alone).unwrap());
            let mut client = Client::connect(front, "a.test").await;
            assert_eq!(
                client.get("a.test", "/ok").await.final_status(),
                Some("200")
            );
            let under_way = client.request(&get("a.test", "/held"), true);
            client.flush().await;
            while held.borrow().is_empty() {
                client.hear_for(Duration::from_millis(20)).await;
            }

            worker.stop(0);
            let mut late = Client::new(front, "a.test").await;
            late.flush().await;
            late.hear_for(Duration::from_millis(300)).await;
            assert!(!late.quic.is_established(), "a new connection was taken");
            assert!(!serving.is_finished(), "ended with a request under way");
            // The upstream goes; the gateway answers for it, and the connection closes. The
            // request went out on the connection `/ok` left kept, and none of an answer had
            // come, so it goes once more on a new one (13 §6): that one goes too.
            held.borrow_mut().clear();
            while held.borrow().is_empty() {
                client.hear_for(Duration::from_millis(20)).await;
            }
            held.borrow_mut().clear();
            let answer = client.answer(under_way).await;
            assert_eq!(answer.final_status(), Some("502"));
            client
                .until(|client| client.quic.is_closed() || client.quic.is_draining())
                .await;
            within(serving).await.unwrap();
        })
        .await;
}

/// A listener whose HTTP/3 is turned off drains its QUIC connections and takes no new one,
/// its HTTP/3 listener ending once its last has gone, while its TCP side is served on;
/// turned on again, a new UDP socket of its is served (03 §10).
#[tokio::test]
async fn a_listener_whose_http3_is_turned_off_drains_its_quic_connections_alone() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::{Client, get};
            let (upstream, _) = counting_upstream().await;
            let (holding, held) = scripted_upstream().await;
            let http3 = edgerush_config::Http3 {
                alt_svc_max_age: 60,
                force_retry: false,
            };
            // `/held` to an upstream that holds it, the rest to one that answers.
            let mut config = h3_config(upstream, http3);
            config.upstreams.insert(
                "held".to_owned(),
                serde_saphyr::from_str(&format!(
                    "{{ load_balancer: p2c, endpoints: {{ listed: [\"{holding}\"] }} }}"
                ))
                .unwrap(),
            );
            config.routes[0].rules.insert(
                0,
                serde_saphyr::from_str(
                    "matches: [{ path: { prefix: /held } }]\nforward: { backends: [{ upstream: held, weight: 1 }] }",
                )
                .unwrap(),
            );
            let proxy = Arc::new(Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap());
            // The default deadlines: no timer of the connection's own wakes it to hear the
            // drain before its listener does.
            let worker = Worker::with_deadlines(proxy, H1Limits::default(), Deadlines::default());
            let _timing = tokio::task::spawn_local(Rc::clone(&worker.timers).run());
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = tcp.local_addr().unwrap();
            let _tcp = tokio::task::spawn_local(Rc::clone(&worker).serve(0, tcp));
            let serve_udp = async || {
                let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let quic = udp.local_addr().unwrap();
                let alone = Forwarding::group(1).remove(0);
                let serving = Rc::clone(&worker).serve_h3(0, udp, alone).unwrap();
                (quic, tokio::task::spawn_local(serving))
            };
            let (quic, serving) = serve_udp().await;
            let mut client = Client::connect(quic, "a.test").await;
            assert_eq!(client.get("a.test", "/").await.final_status(), Some("200"));
            let under_way = client.request(&get("a.test", "/held"), true);
            client.flush().await;
            while held.borrow().is_empty() {
                client.hear_for(Duration::from_millis(20)).await;
            }

            // Quiet, what the client owes sent first, so that nothing but the listener's
            // drain is there to wake it.
            client.flush().await;
            client.hear_for(Duration::from_millis(500)).await;
            client.flush().await;
            // Told to go at once, with its request under way, which is answered first.
            worker.stop_http3(0);
            let began = tokio::time::Instant::now();
            client.until(|client| client.goaway.is_some()).await;
            let took = began.elapsed();
            assert!(took < SLACK, "told to go {took:?} after HTTP/3 was turned off");
            let mut late = Client::new(quic, "a.test").await;
            late.flush().await;
            late.hear_for(Duration::from_millis(300)).await;
            assert!(!late.quic.is_established(), "a new connection was taken");
            assert!(!serving.is_finished(), "ended with a request under way");
            held.borrow_mut().clear();
            assert_eq!(client.answer(under_way).await.final_status(), Some("502"));
            client
                .until(|client| client.quic.is_closed() || client.quic.is_draining())
                .await;
            within(serving).await.unwrap();
            let stream = tls_client(front, "a.test", None, |_| {}).await.unwrap();
            let answer = h1_over_or_nothing(stream).await.to_ascii_lowercase();
            assert!(answer.starts_with("http/1.1 200 ok\r\n"), "{answer}");

            worker.open_http3(0);
            let (quic, _serving) = serve_udp().await;
            let mut again = Client::connect(quic, "a.test").await;
            assert_eq!(again.get("a.test", "/").await.final_status(), Some("200"));
        })
        .await;
}

/// What a listener kept advertises follows its HTTP/3 turned on or off with the UDP socket
/// opened or closed for it (16 §5); turned on or off for a listener without sockets, it is
/// refused, and nothing changes.
#[tokio::test]
async fn a_kept_listener_advertises_the_http3_it_is_turned_to() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            let with = |http3: bool| {
                let mut config = everything_config(upstream);
                let web = config.listeners.get_mut("web").unwrap();
                web.address = "127.0.0.1:8443".parse().unwrap();
                web.http3 = http3.then_some(edgerush_config::Http3 {
                    alt_svc_max_age: 60,
                    force_retry: false,
                });
                secured(
                    &mut config,
                    vec![crate::tls::testing::certificate(&["a.test"])],
                    None,
                );
                compile(&config).unwrap()
            };
            let advertised = async |proxy: &Arc<Proxy>| {
                let worker = Worker::with_deadlines(Arc::clone(proxy), H1Limits::default(), SHORT);
                let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let front = socket.local_addr().unwrap();
                let _serving = serving(&worker, socket);
                let stream = tls_client(front, "a.test", None, |_| {}).await.unwrap();
                let answer = h1_over_or_nothing(stream).await.to_ascii_lowercase();
                assert!(answer.starts_with("http/1.1 200 ok\r\n"), "{answer}");
                answer
                    .lines()
                    .find_map(|line| line.strip_prefix("alt-svc: "))
                    .map(str::to_owned)
            };
            let turned = |port: Option<u16>| Changes {
                http3: vec![("web".to_owned(), port)],
                ..Changes::default()
            };
            let proxy = Arc::new(Proxy::new(with(true), NonZeroUsize::MIN).unwrap());
            assert_eq!(
                advertised(&proxy).await.as_deref(),
                Some("h3=\":8443\"; ma=60")
            );
            proxy.reload_with(with(false), &turned(None)).unwrap();
            assert_eq!(advertised(&proxy).await, None);
            proxy.reload_with(with(true), &turned(Some(9443))).unwrap();
            assert_eq!(
                advertised(&proxy).await.as_deref(),
                Some("h3=\":9443\"; ma=60")
            );
            let unknown = Changes {
                http3: vec![("other".to_owned(), None)],
                ..Changes::default()
            };
            let refused = proxy.listen(&unknown).unwrap_err();
            assert_eq!(
                refused.to_string(),
                "listener `other` has no sockets to close"
            );
            assert_eq!(
                advertised(&proxy).await.as_deref(),
                Some("h3=\":9443\"; ma=60")
            );
        })
        .await;
}

/// A worker counts the handshakes under way on all its HTTP/3 listeners as one, which
/// is what its Retry threshold is held to (16 §6).
#[tokio::test]
async fn a_workers_http3_listeners_share_its_count_of_handshakes() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::Client;
            let upstream = echoing_websocket_backend().await;
            let http3 = edgerush_config::Http3 {
                alt_svc_max_age: 60,
                force_retry: false,
            };
            let config = compile(&h3_config(upstream, http3)).unwrap();
            let proxy = Arc::new(Proxy::new(config, NonZeroUsize::MIN).unwrap());
            let worker = Worker::made(proxy, H1Limits::default(), SHORT, 0, None);
            let _timing = tokio::task::spawn_local(Rc::clone(&worker.timers).run());
            let mut clients = Vec::new();
            for _ in 0..2 {
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let front = socket.local_addr().unwrap();
                let alone = Forwarding::group(1).remove(0);
                let _serving = tokio::task::spawn_local(
                    Rc::clone(&worker).serve_h3(0, socket, alone).unwrap(),
                );
                let mut client = Client::new(front, "a.test").await;
                client.flush().await;
                client.hear_for(Duration::from_millis(300)).await;
                clients.push(client);
            }
            assert_eq!(worker.h3_listeners.handshakes.get(), 2);
            for client in &mut clients {
                client.until(|client| client.quic.is_established()).await;
            }
            until(|| worker.h3_listeners.handshakes.get() == 0).await;
        })
        .await;
}

/// An HTTP/3 connection lives in the half of the pod's memory beside storage, as a TCP
/// connection does, so a worker's connection cap, sized from that half (03 §9), holds its
/// HTTP/3 connections too, each at what it costs: with room for one, a second client is
/// not admitted until the first has gone.
#[tokio::test]
async fn http3_connections_are_held_to_their_workers_connection_cap() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::Client;
            let upstream = echoing_websocket_backend().await;
            let http3 = edgerush_config::Http3 {
                alt_svc_max_age: 60,
                force_retry: false,
            };
            let config = compile(&h3_config(upstream, http3)).unwrap();
            let proxy = Arc::new(Proxy::new(config, NonZeroUsize::MIN).unwrap());
            // Room for one connection.
            let connections = Loads::new(1, 1, None, 1);
            // The first client asks for nothing, and must stay until it goes: under `SHORT`
            // it would be closed for that within the second's wait, and the second let in
            // or not as its next Initial happened to fall.
            let worker = Worker::made(
                Arc::clone(&proxy),
                H1Limits::default(),
                Deadlines::default(),
                0,
                Some(Arc::clone(&connections)),
            );
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _timing = tokio::task::spawn_local(Rc::clone(&worker.timers).run());
            let alone = Forwarding::group(1).remove(0);
            let _serving =
                tokio::task::spawn_local(Rc::clone(&worker).serve_h3(0, socket, alone).unwrap());
            let mut first = Client::connect(front, "a.test").await;
            assert_eq!(connections.now(), [1]);
            let mut second = Client::new(front, "a.test").await;
            second.for_a_while(Duration::from_secs(1)).await;
            assert!(
                !second.quic.is_established(),
                "a second HTTP/3 connection admitted on a worker with room for one \
                     (the worker counts {:?})",
                connections.now()
            );
            // Each Initial dropped for want of room is counted.
            let dropped = proxy.metrics().lines().find_map(|line| {
                line.strip_prefix(
                    "edgerush_listener_quic_datagrams_total{listener=\"web\",event=\"no_room\"} ",
                )
                .and_then(|count| count.parse::<u64>().ok())
            });
            assert!(dropped.is_some_and(|count| count > 0), "{dropped:?}");

            // The first goes, and with it what it was counted: once its connection has
            // drained, three probe timeouts after the close (RFC 9000 §10.2), which are
            // made of the round trips measured, seconds long each on a loaded machine. So
            // the wait is bounded by far more than `until`'s ten seconds.
            first.quic.close(true, 0x100, b"").unwrap();
            first.flush().await;
            tokio::time::timeout(Duration::from_secs(60), async {
                while connections.now() != [0] {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the first connection was never let go of");
            second.until(|client| client.quic.is_established()).await;
            assert_eq!(connections.now(), [1]);
        })
        .await;
}

/// A field an HTTP/3 client sends never to be indexed goes to an HTTP/2 upstream never
/// indexed, out of the dynamic table of a connection other clients' requests share (RFC
/// 9204 §7.1.3, 15 §3): the upstream's h2 decoder marks such a field sensitive, so the mark
/// it sees is the representation the field came in.
#[tokio::test]
async fn a_field_an_http3_client_sends_never_indexed_stays_so_to_an_http2_upstream() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::Client;
            let heard = Rc::new(RefCell::new(None::<(bool, bool)>));
            let hearing = Rc::clone(&heard);
            let script: Script = Rc::new(move |request, mut respond| {
                let hearing = Rc::clone(&hearing);
                Box::pin(async move {
                    let fields = request.headers();
                    *hearing.borrow_mut() = Some((
                        fields["x-api-key"].is_sensitive(),
                        fields["x-plain"].is_sensitive(),
                    ));
                    let _ = respond.send_response(ok_head(), true);
                })
            });
            let upstream = scripted_h2_upstream(script).await;
            let http3 = edgerush_config::Http3 {
                alt_svc_max_age: 60,
                force_retry: false,
            };
            let mut config = h3_config(upstream, http3);
            config.upstreams.get_mut("up").unwrap().protocol = UpstreamProtocol::Http2;
            let (front, _proxy) = serving_h3(&config).await;
            let mut client = Client::connect(front, "a.test").await;
            let fields = [
                quiche::h3::Header::new(b":method", b"GET"),
                quiche::h3::Header::new(b":scheme", b"https"),
                quiche::h3::Header::new(b":authority", b"a.test"),
                quiche::h3::Header::new(b":path", b"/"),
                quiche::h3::Header::never_indexed(b"x-api-key", b"secret"),
                quiche::h3::Header::new(b"x-plain", b"a"),
            ];
            let id = client.request_of(&fields, true);
            let answer = client.answer(id).await;
            assert_eq!(answer.final_status(), Some("200"), "{answer:?}");
            assert_eq!(*heard.borrow(), Some((true, false)));
        })
        .await;
}

/// An HTTP/3 upload that states its length goes to an HTTP/1.1 upstream with that length,
/// as an HTTP/1.1 client's does; one that states none goes in chunks (13 §4). Its trailers,
/// which a length could not carry, go no further than the gateway anyway (03 §11).
#[tokio::test]
async fn an_http3_upload_goes_up_with_the_length_it_stated() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::{Client, get};
            let (upstream, requests) = whole_reading_upstream();
            let http3 = edgerush_config::Http3 {
                alt_svc_max_age: 60,
                force_retry: false,
            };
            let (front, _) = serving_h3(&h3_config(upstream, http3)).await;
            let mut client = Client::connect(front, "a.test").await;
            for (at, length) in [Some("5"), None].into_iter().enumerate() {
                let mut fields = get("a.test", "/up");
                fields[0].1 = "POST";
                if let Some(length) = length {
                    fields.push(("content-length", length));
                }
                let id = client.request(&fields, false);
                client.body(id, b"hello", true).await;
                let answer = client.answer(id).await;
                assert_eq!(answer.final_status(), Some("200"), "{length:?}");
                let request = requests.borrow()[at].clone();
                if length.is_some() {
                    assert!(request.contains("\r\ncontent-length: 5\r\n"), "{request}");
                    assert!(!request.contains("transfer-encoding"), "{request}");
                    assert!(request.ends_with("\r\n\r\nhello"), "{request}");
                } else {
                    assert!(
                        request.contains("\r\ntransfer-encoding: chunked\r\n"),
                        "{request}"
                    );
                    assert!(!request.contains("content-length"), "{request}");
                    assert!(
                        request.ends_with("\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
                        "{request}"
                    );
                }
            }
        })
        .await;
}

/// An upstream that reads each request whole, its body by the length its head states or to
/// its last chunk, before it answers 200 and closes; and keeps each request as text.
/// Answering first and closing on an upload still coming has the socket reset, and the reset
/// can take the answer with it, which is a 502 and not what these tests ask about.
fn whole_reading_upstream() -> (SocketAddr, Rc<RefCell<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let address = socket.local_addr().unwrap();
    let socket = TcpListener::from_std(socket).unwrap();
    let requests = Rc::new(RefCell::new(Vec::new()));
    let seen = Rc::clone(&requests);
    let _accepting = tokio::task::spawn_local(async move {
        while let Ok((mut stream, _)) = socket.accept().await {
            let whole = |read: &[u8]| {
                let Some(end) = read.windows(4).position(|four| four == b"\r\n\r\n") else {
                    return false;
                };
                let head = String::from_utf8_lossy(&read[..end]).to_lowercase();
                let body = &read[end + 4..];
                match head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                {
                    Some(length) => body.len() >= length.trim().parse::<usize>().unwrap(),
                    None if head.contains("transfer-encoding: chunked") => {
                        body.ends_with(b"0\r\n\r\n")
                    }
                    None => true,
                }
            };
            let mut read = Vec::new();
            let mut chunk = [0; 4096];
            while !whole(&read) {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => read.extend_from_slice(&chunk[..n]),
                }
            }
            seen.borrow_mut()
                .push(String::from_utf8_lossy(&read).to_lowercase());
            let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
            let _ = stream.write_all(answer).await;
        }
    });
    (address, requests)
}
