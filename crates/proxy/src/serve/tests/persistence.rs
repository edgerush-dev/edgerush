//! Session persistence ([03 §6](../../../../docs/03-data-plane.md)): a client given a cookie
//! that names the endpoint that answered it, and sent there for as long as it can be.

use super::*;

/// What a pod was sent: each request's head.
type Asked = Rc<RefCell<Vec<String>>>;

/// An HTTP/1.1 pod that answers every request with `status` and `fields`, one request to a
/// connection.
async fn pod(status: u16, fields: &'static str) -> (SocketAddr, Asked) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let asked = Asked::default();
    let heads = Rc::clone(&asked);
    let _accepting = tokio::task::spawn_local(async move {
        while let Ok((mut stream, _)) = socket.accept().await {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                match stream.read_u8().await {
                    Ok(byte) => head.push(byte),
                    Err(_) => break,
                }
            }
            heads.borrow_mut().push(String::from_utf8(head).unwrap());
            let answer = format!(
                "HTTP/1.1 {status} X\r\n{fields}content-length: 0\r\nconnection: close\r\n\r\n"
            );
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    });
    (address, asked)
}

/// `up` at `endpoints`, each in turn, its clients kept by the cookie `pin`.
fn persisting(endpoints: &[SocketAddr]) -> Config {
    let mut config = everything_config("127.0.0.1:1".parse().unwrap());
    let up = config.upstreams.get_mut("up").unwrap();
    up.endpoints = edgerush_config::Endpoints::Listed(endpoints.to_vec());
    up.load_balancer = edgerush_config::LoadBalancer::RoundRobin;
    up.session_persistence = Some(edgerush_config::SessionPersistence {
        cookie: "pin".to_owned(),
        path: "/".to_owned(),
        max_age_seconds: None,
    });
    config
}

/// `config` with `up` protected to one request a pod, a request waiting for one if
/// `queued`.
fn one_each(mut config: Config, queued: bool) -> Config {
    config.upstreams.get_mut("up").unwrap().protection = Some(edgerush_config::Protection {
        max_in_flight: std::num::NonZeroU32::MIN,
        queue: queued.then_some(edgerush_config::ProtectionQueue {
            size: std::num::NonZeroU32::new(4).unwrap(),
            timeout_ms: std::num::NonZeroU64::new(10_000).unwrap(),
        }),
    });
    config
}

/// The slot of `up`'s pod at `at`, held as an exchange would hold it.
fn hold(proxy: &Proxy, at: usize) -> edgerush_protection::Slot {
    let snapshot = proxy.current.load();
    let protected = snapshot.protected[0].as_ref().unwrap();
    edgerush_protection::PodCount::take(&protected.counts[at], protected.cap).unwrap()
}

/// What a client sending `cookies` is answered, each `Cookie` field one of them.
async fn asks(front: SocketAddr, cookies: &[&str]) -> String {
    let cookies: String = cookies
        .iter()
        .map(|cookie| format!("cookie: {cookie}\r\n"))
        .collect();
    let request =
        format!("GET / HTTP/1.1\r\nhost: example.test\r\n{cookies}connection: close\r\n\r\n");
    h1_answer(front, request.as_bytes()).await
}

/// The values of the `name` fields of `answer`'s head.
fn fields<'a>(answer: &'a str, name: &str) -> Vec<&'a str> {
    answer
        .lines()
        .filter_map(|line| line.split_once(": "))
        .filter(|(field, _)| field.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
        .collect()
}

/// The cookie `answer` gives, as its client sends it back: none if it gives none.
fn given(answer: &str) -> Option<String> {
    let cookies = fields(answer, "set-cookie");
    assert!(cookies.len() < 2, "{answer}");
    let cookie = cookies.first()?.split(';').next()?;
    assert!(cookie.starts_with("pin="), "{answer}");
    Some(cookie.to_owned())
}

/// The cookie that names `address`.
fn naming(address: SocketAddr) -> String {
    let config: Config = persisting(&[address]);
    let persistence = config.upstreams["up"].session_persistence.as_ref().unwrap();
    let pin = crate::persistence::Pin::of_address(address);
    let none = crate::persistence::Pins::read(std::iter::empty(), b"pin");
    let said = crate::persistence::Persisting::new(persistence, vec![pin])
        .set_cookie(&none, 0, false)
        .unwrap();
    said.to_str().unwrap().split(';').next().unwrap().to_owned()
}

/// How many requests the scrape says ended as `outcome`.
fn outcomes(proxy: &Proxy, outcome: &str) -> u64 {
    let name = format!(
        "edgerush_upstream_session_persistence_total{{upstream=\"up\",outcome=\"{outcome}\"}} "
    );
    let scrape = proxy.metrics();
    scrape
        .lines()
        .find_map(|line| line.strip_prefix(&name)?.parse().ok())
        .unwrap_or_else(|| panic!("no {name} in {scrape}"))
}

/// A client with no cookie is balanced as any other and given one; bringing it back, it goes
/// to the same pod every time, however the balancer turns, and is given no other. Its pod is
/// sent the cookie with the rest.
#[tokio::test]
async fn a_client_is_kept_on_the_pod_that_answered_it_first() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let pods = [pod(200, "").await, pod(200, "").await, pod(200, "").await];
            let addresses = pods.each_ref().map(|(address, _)| *address);
            let (front, worker) = serving_config(&persisting(&addresses)).await;

            for _ in 0..3 {
                let first = asks(front, &["theme=dark"]).await;
                let cookie = given(&first).expect("a new client is given a cookie");
                assert_eq!(
                    fields(&first, "set-cookie"),
                    [format!("{cookie}; Path=/; HttpOnly; SameSite=Lax")]
                );
                assert_eq!(fields(&first, "cache-control"), ["private"]);
                let named = addresses
                    .iter()
                    .position(|address| naming(*address) == cookie)
                    .expect("it names a pod");
                let before = pods[named].1.borrow().len();
                for _ in 0..5 {
                    let again = asks(front, &[&format!("theme=dark; {cookie}")]).await;
                    assert!(again.starts_with("HTTP/1.1 200"), "{again}");
                    assert_eq!(given(&again), None);
                    assert!(fields(&again, "cache-control").is_empty(), "{again}");
                }
                let asked = pods[named].1.borrow();
                assert_eq!(asked.len(), before + 5, "all to the pod it names");
                assert_eq!(
                    fields(asked.last().unwrap(), "cookie"),
                    [format!("theme=dark; {cookie}")]
                );
            }
            assert_eq!(outcomes(worker.proxy(), "new"), 3);
            assert_eq!(outcomes(worker.proxy(), "kept"), 15);
        })
        .await;
}

/// The cookie is read as the client sent it, before its rule changes anything: a rule may
/// keep it from the backend.
#[tokio::test]
async fn a_rule_that_takes_cookies_off_still_keeps_its_clients() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let pods = [pod(200, "").await, pod(200, "").await];
            let mut config = persisting(&[pods[0].0, pods[1].0]);
            config.routes[0].rules[0].filters.push(
                serde_saphyr::from_str("{ type: request_header_modifier, remove: [cookie] }")
                    .unwrap(),
            );
            let (front, _worker) = serving_config(&config).await;
            for _ in 0..4 {
                let answer = asks(front, &[&naming(pods[1].0)]).await;
                assert_eq!(given(&answer), None, "{answer}");
            }
            assert_eq!(pods[1].1.borrow().len(), 4);
            assert!(!pods[1].1.borrow()[0].contains("cookie"));
        })
        .await;
}

/// An answer that gives a cookie is kept out of shared caches, and what its pod said beside
/// that is left as it came.
#[tokio::test]
async fn an_answer_given_a_cookie_is_private() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            for (said, expected) in [
                (
                    "cache-control: public, max-age=60\r\nset-cookie: own=1\r\n",
                    vec!["public, max-age=60", "private"],
                ),
                (
                    "cache-control: max-age=60, Private\r\n",
                    vec!["max-age=60, Private"],
                ),
                ("cache-control: no-store\r\n", vec!["no-store"]),
                (
                    "cache-control: private=\"x-a\"\r\n",
                    vec!["private=\"x-a\"", "private"],
                ),
            ] {
                let (address, _) = pod(200, said).await;
                let (front, _worker) = serving_config(&persisting(&[address])).await;
                let answer = asks(front, &[]).await;
                assert_eq!(fields(&answer, "cache-control"), expected);
                let cookies = fields(&answer, "set-cookie");
                assert!(
                    cookies.last().unwrap().starts_with(&naming(address)),
                    "{answer}"
                );
                assert_eq!(cookies.len(), 1 + usize::from(said.contains("own=1")));
            }
        })
        .await;
}

/// A client whose pod has gone is sent to another and pinned there; one that sends several
/// cookies of the name goes by the first that names a pod.
#[tokio::test]
async fn a_client_whose_pod_is_gone_is_pinned_to_another() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let pods = [pod(200, "").await, pod(200, "").await];
            let (front, worker) = serving_config(&persisting(&[pods[0].0, pods[1].0])).await;
            let gone = naming("127.0.0.1:9".parse().unwrap());

            let answer = asks(front, &[&gone]).await;
            let cookie = given(&answer).expect("pinned again");
            assert_ne!(cookie, gone);
            assert_eq!(outcomes(worker.proxy(), "gone"), 1);

            let second = naming(pods[1].0);
            let before = pods[1].1.borrow().len();
            for _ in 0..3 {
                let answer = asks(front, &[&gone, "pin=nonsense", &second]).await;
                assert_eq!(given(&answer), None, "{answer}");
            }
            assert_eq!(pods[1].1.borrow().len(), before + 3);

            // A reload that takes its pod away.
            worker
                .proxy()
                .reload(compile(&persisting(&[pods[0].0])).unwrap())
                .unwrap();
            let answer = asks(front, &[&second]).await;
            assert_eq!(given(&answer), Some(naming(pods[0].0)));
        })
        .await;
}

/// A pinned request whose pod cannot be connected to is treated as any other: answered 502,
/// which pins no one; and the pod is set aside, so its client's next request goes to
/// another, and pins it there.
#[tokio::test]
async fn a_client_whose_pod_cannot_be_reached_moves_at_its_next_request() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_held, dead) = refusing();
            let (live, _) = pod(200, "").await;
            let (front, worker) = serving_config(&persisting(&[dead, live])).await;
            let answer = asks(front, &[&naming(dead)]).await;
            assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
            assert_eq!(given(&answer), None);

            let answer = asks(front, &[&naming(dead)]).await;
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
            assert_eq!(given(&answer), Some(naming(live)));
            assert_eq!(outcomes(worker.proxy(), "kept"), 1);
            assert_eq!(outcomes(worker.proxy(), "not_serving"), 1);
        })
        .await;
}

/// Under a rule's retry it is sent on at once, and its client pinned to the pod that
/// answered.
#[tokio::test]
async fn a_client_whose_pod_cannot_be_reached_moves_at_once_with_a_retry() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_held, dead) = refusing();
            let (live, _) = pod(200, "").await;
            let mut config = persisting(&[dead, live]);
            config.routes[0].rules[0].forward.as_mut().unwrap().retry =
                Some(retrying(1, &[], &[], 1));
            let (front, _worker) = serving_config(&config).await;
            let answer = asks(front, &[&naming(dead)]).await;
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
            assert_eq!(given(&answer), Some(naming(live)));
        })
        .await;
}

/// With most of an upstream unreachable, when health is ignored, a client is still not kept
/// on a pod nothing connects to.
#[tokio::test]
async fn a_client_is_not_kept_on_an_unreachable_pod_when_most_are() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let dead = [refusing(), refusing(), refusing()];
            let (live, _) = pod(200, "").await;
            let config = persisting(&[dead[0].1, dead[1].1, dead[2].1, live]);
            let (front, worker) = serving_config(&config).await;
            for at in 0..3 {
                worker.proxy().current.load().destinations.of(0)[at]
                    .set_aside(crate::upstream::destination::Aside::Connect);
            }
            // Every pick in turn: the live one within a round.
            let mut answers = Vec::new();
            for _ in 0..4 {
                answers.push(given(&asks(front, &[&naming(dead[0].1)]).await));
            }
            assert!(answers.contains(&Some(naming(live))), "{answers:?}");
            // One turn came to its own pod, as it would for any client.
            assert_eq!(outcomes(worker.proxy(), "not_serving"), 3);
            assert_eq!(outcomes(worker.proxy(), "kept"), 1);
        })
        .await;
}

/// A retry goes to another pod, and its client is pinned to the one whose answer it gets.
#[tokio::test]
async fn a_client_is_pinned_to_the_pod_that_answered_its_retry() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (failing, _) = pod(503, "").await;
            let (live, _) = pod(200, "").await;
            let mut config = persisting(&[failing, live]);
            config.routes[0].rules[0].forward.as_mut().unwrap().retry =
                Some(retrying(1, &[503], &[], 1));
            let (front, _worker) = serving_config(&config).await;
            let answer = asks(front, &[&naming(failing)]).await;
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
            assert_eq!(given(&answer), Some(naming(live)));
        })
        .await;
}

/// A client whose pod is full is sent to another with room and pinned there; every pod
/// full, it is refused as any request is, and given nothing. So too where a rate limit has
/// its request look before it takes its slot.
#[tokio::test]
async fn a_client_whose_pod_is_full_moves() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            for limited in [false, true] {
                let pods = [pod(200, "").await, pod(200, "").await];
                let mut config = one_each(persisting(&[pods[0].0, pods[1].0]), false);
                if limited {
                    under(&mut config, "{ name: all, key: client, model: { bucket: { rate: 100/h, burst: 100 } } }");
                    config.rate_limiting = Some(edgerush_config::RateLimiting {
                        mode: edgerush_config::RateLimitMode::Local,
                        max_key_bytes: None,
                        synchronous: None,
                        experimental_header_keys: None,
                        service: None,
                    });
                }
                let (front, worker) = serving_config(&config).await;
                worker.proxy().start_rate_limits(|| {}).unwrap();
                let pinned = naming(pods[0].0);
                for _ in 0..3 {
                    assert_eq!(given(&asks(front, &[&pinned]).await), None);
                }
                assert_eq!(pods[0].1.borrow().len(), 3, "limited {limited}");

                let slot = hold(worker.proxy(), 0);
                let answer = asks(front, &[&pinned]).await;
                assert_eq!(given(&answer), Some(naming(pods[1].0)), "limited {limited}");
                assert_eq!(outcomes(worker.proxy(), "full"), 1);

                let _other = hold(worker.proxy(), 1);
                let answer = asks(front, &[&pinned]).await;
                assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
                assert_eq!(given(&answer), None);
                drop(slot);
            }
        })
        .await;
}

/// A pinned request that waits in its backend's queue takes its own pod's slot when both are
/// free by its call, and any other's when that is the one with room; on a reload it goes by
/// the pods there are then.
#[tokio::test]
async fn a_client_that_waited_goes_to_its_own_pod_if_it_can() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let pods = [pod(200, "").await, pod(200, "").await, pod(200, "").await];
            let [first, second, third] = pods.each_ref().map(|(address, _)| *address);
            let config = one_each(persisting(&[first, second]), true);
            let (front, worker) = serving_config(&config).await;
            let proxy = Arc::clone(worker.proxy());
            let waiting = || {
                let snapshot = proxy.current.load();
                snapshot.protected[0].as_ref().unwrap().line.waiting()
            };
            let asking = |pinned: SocketAddr| {
                tokio::task::spawn_local(async move { asks(front, &[&naming(pinned)]).await })
            };

            for _ in 0..4 {
                let slots = [hold(&proxy, 0), hold(&proxy, 1)];
                let asked = asking(second);
                until(|| waiting() == 1).await;
                drop(slots);
                assert_eq!(given(&asked.await.unwrap()), None, "kept on its own");
            }

            let (its_own, others) = (hold(&proxy, 1), hold(&proxy, 0));
            let asked = asking(second);
            until(|| waiting() == 1).await;
            drop(others);
            assert_eq!(given(&asked.await.unwrap()), Some(naming(first)));

            // The reload keeps its pod, at another place in the list, and another is where it
            // was, full.
            let others = hold(&proxy, 0);
            let asked = asking(second);
            until(|| waiting() == 1).await;
            let reloaded = one_each(persisting(&[second, third]), true);
            proxy.reload(compile(&reloaded).unwrap()).unwrap();
            let taken = hold(&proxy, 1);
            drop((its_own, others));
            assert_eq!(given(&asked.await.unwrap()), None, "found where it is now");
            drop(taken);
        })
        .await;
}

/// The cookie goes with an answer whatever protocol its client and its pod speak, and is
/// `Secure` where the client came by HTTPS.
#[tokio::test]
async fn a_client_is_pinned_over_every_protocol() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (h1, _) = pod(200, "").await;
            let (h2, _, _) = h2_upstream(UpstreamH2::default()).await;
            for (address, protocol) in
                [(h1, UpstreamProtocol::Http1), (h2, UpstreamProtocol::Http2)]
            {
                let mut config = persisting(&[address]);
                config.upstreams.get_mut("up").unwrap().protocol = protocol;
                let plain = format!("{}; Path=/; HttpOnly; SameSite=Lax", naming(address));
                let (front, _worker) = serving_config(&config).await;

                let answer = asks(front, &[]).await;
                assert_eq!(fields(&answer, "set-cookie"), [&plain], "{protocol:?}");

                let mut client = h2_library_client(front, &::h2::client::Builder::new()).await;
                let request = Request::get("http://example.test/").body(()).unwrap();
                let (answer, _) = client.send_request(request, true).unwrap();
                let answer = within(answer).await.unwrap();
                assert_eq!(answer.headers()["set-cookie"], plain, "{protocol:?}");

                secured(
                    &mut config,
                    vec![crate::tls::testing::certificate(&["a.test"])],
                    None,
                );
                let (front, _worker) = serving_config(&config).await;
                let stream = tls_client(front, "a.test", None, |_| {}).await.unwrap();
                let answer = h1_over(stream).await;
                let secure = format!("{plain}; Secure");
                assert_eq!(fields(&answer, "set-cookie"), [&secure], "{protocol:?}");

                config.listeners.get_mut("web").unwrap().http3 = Some(edgerush_config::Http3 {
                    alt_svc_max_age: 60,
                    force_retry: false,
                });
                let (front, _proxy) = serving_h3(&config).await;
                let mut client =
                    crate::downstream::h3::testing::Client::connect(front, "a.test").await;
                let answer = client.get("a.test", "/").await;
                let given: Vec<_> = answer.heads[0]
                    .iter()
                    .filter(|(name, _)| name == "set-cookie")
                    .map(|(_, value)| value.clone())
                    .collect();
                assert_eq!(given, [secure], "{protocol:?}");
            }
        })
        .await;
}

/// A WebSocket's client is pinned by the switch it is told of.
#[tokio::test]
async fn a_websockets_client_is_pinned_by_its_handshake() {
    use tokio::io::AsyncWriteExt;
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let upstream = echoing_websocket_backend().await;
            let (front, _worker) = serving_config(&persisting(&[upstream])).await;
            let mut client = TcpStream::connect(front).await.unwrap();
            client
                .write_all(
                    b"GET / HTTP/1.1\r\nhost: example.test\r\nupgrade: websocket\r\n\
                      connection: upgrade\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                      sec-websocket-version: 13\r\n\r\n",
                )
                .await
                .unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                use tokio::io::AsyncReadExt;
                head.push(within(client.read_u8()).await.unwrap());
            }
            let head = String::from_utf8(head).unwrap();
            assert!(head.starts_with("HTTP/1.1 101"), "{head}");
            assert_eq!(given(&head), Some(naming(upstream)));
        })
        .await;
}

/// A copy is balanced as any request, whatever its request's cookies, and gives nothing: its
/// answer goes to no one. The upstream the client's answer is from has no persistence, and
/// neither gives a cookie nor shows in the metrics.
#[tokio::test]
async fn a_mirrors_copy_pins_no_one() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (primary, _) = pod(200, "").await;
            let copies = [pod(200, "").await, pod(200, "").await];
            let mut config = persisting(&[copies[0].0, copies[1].0]);
            let copied = config.upstreams["up"].clone();
            config.upstreams.insert("copies".to_owned(), copied);
            let up = config.upstreams.get_mut("up").unwrap();
            up.endpoints = edgerush_config::Endpoints::Listed(vec![primary]);
            up.session_persistence = None;
            config.routes[0].rules[0].filters.push(
                serde_saphyr::from_str(
                    "{ type: request_mirror, upstream: copies, fraction: { numerator: 1, denominator: 1 } }",
                )
                .unwrap(),
            );
            let (front, worker) = serving_config(&config).await;
            for _ in 0..4 {
                let answer = asks(front, &[&naming(copies[0].0)]).await;
                assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
                assert_eq!(given(&answer), None);
            }
            until(|| copies.iter().map(|(_, asked)| asked.borrow().len()).sum::<usize>() == 4)
                .await;
            assert_eq!(copies[1].1.borrow().len(), 2, "each in turn");
            let scrape = worker.proxy().metrics();
            let series = "edgerush_upstream_session_persistence_total{upstream=";
            assert!(!scrape.contains(&format!("{series}\"up\"")), "{scrape}");
            assert!(scrape.contains(&format!("{series}\"copies\"")), "{scrape}");
        })
        .await;
}
