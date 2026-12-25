//! Session persistence ([03 §6](../../../../docs/03-data-plane.md)): a client given a cookie
//! that names the endpoint that answered it, and sent there for as long as it can be.

use super::*;

/// What a pod was sent: each request's head.
pub(super) type Asked = Rc<RefCell<Vec<String>>>;

/// An HTTP/1.1 pod that answers every request with `status` and `fields`, one request to a
/// connection.
pub(super) async fn pod(status: u16, fields: &'static str) -> (SocketAddr, Asked) {
    pod_at([127, 0, 0, 1], status, fields).await
}

/// [`pod`], at `ip`.
pub(super) async fn pod_at(ip: [u8; 4], status: u16, fields: &'static str) -> (SocketAddr, Asked) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let socket = TcpListener::bind(SocketAddr::from((ip, 0))).await.unwrap();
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
pub(super) fn persisting(endpoints: &[SocketAddr]) -> Config {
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
pub(super) fn one_each(mut config: Config, queued: bool) -> Config {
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
pub(super) fn hold(proxy: &Proxy, at: usize) -> edgerush_protection::Slot {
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
pub(super) fn fields<'a>(answer: &'a str, name: &str) -> Vec<&'a str> {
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
pub(super) fn naming(address: SocketAddr) -> String {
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

/// What an endpoint's slice says of a pod that drains and still serves.
pub(super) const DRAINING: &str = "conditions: { ready: false, serving: true, terminating: true }";

/// `config`, whose `up` follows Service `up` of `shop`.
pub(super) fn followed(mut config: Config) -> Config {
    discovering_up(&mut config);
    config
}

/// Tells `proxy` that Service `up`'s pods are `pods`, each by its address, its UID and what
/// else its slice says of it.
pub(super) fn found(proxy: &Proxy, pods: &[(SocketAddr, &str, &str)]) {
    // A slice for each, since a slice's endpoints share a port.
    let slices: Vec<k8s_openapi::api::discovery::v1::EndpointSlice> = pods
        .iter()
        .map(|(address, uid, extra)| {
            let (ip, port) = (address.ip(), address.port());
            let slice = format!(
                "metadata: {{ name: up-{port}, namespace: shop, labels: {{ kubernetes.io/service-name: up }} }}\naddressType: IPv4\nports: [{{ name: http, port: {port} }}]\nendpoints: [{{ addresses: [{ip}], targetRef: {{ kind: Pod, uid: {uid} }}, {extra} }}]\n"
            );
            serde_saphyr::from_str(&slice).unwrap()
        })
        .collect();
    let changed = proxy.rediscover([("shop".to_owned(), Some(slices.into()))]);
    assert!(changed.unwrap(), "nothing new in {pods:?}");
}

/// The cookie that names the pod whose UID is `uid`.
fn naming_pod(uid: &str) -> String {
    let config = persisting(&[]);
    let persistence = config.upstreams["up"].session_persistence.as_ref().unwrap();
    let none = crate::persistence::Pins::read(std::iter::empty(), b"pin");
    let pins = vec![crate::persistence::Pin::of_pod(uid)];
    let said = crate::persistence::Persisting::new(persistence, pins)
        .set_cookie(&none, 0, false)
        .unwrap();
    said.to_str().unwrap().split(';').next().unwrap().to_owned()
}

/// What the scrape says of `up` under `name`.
fn gauge(proxy: &Proxy, name: &str) -> Option<u64> {
    let name = format!("{name}{{upstream=\"up\"}} ");
    let scrape = proxy.metrics();
    scrape
        .lines()
        .find_map(|line| line.strip_prefix(&name)?.parse().ok())
}

/// A pod's clients stay with it while it drains and serves, and it is given no others; once
/// it has gone they are pinned to another. The pod is named by its UID.
#[tokio::test]
async fn a_draining_pod_keeps_its_clients_and_takes_no_others() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (a, b) = (pod(200, "").await, pod(200, "").await);
            let (front, worker) = serving_config(&followed(persisting(&[]))).await;
            let proxy = worker.proxy();
            found(proxy, &[(a.0, "a", ""), (b.0, "b", "")]);
            let mut given_to = Vec::new();
            for _ in 0..2 {
                given_to.extend(given(&asks(front, &[]).await));
            }
            given_to.sort();
            let mut both = [naming_pod("a"), naming_pod("b")];
            both.sort();
            assert_eq!(given_to, both);
            assert_eq!(
                gauge(proxy, "edgerush_upstream_draining_endpoints"),
                Some(0)
            );

            found(proxy, &[(a.0, "a", ""), (b.0, "b", DRAINING)]);
            let before = b.1.borrow().len();
            for _ in 0..4 {
                assert_eq!(given(&asks(front, &[]).await), Some(naming_pod("a")));
            }
            assert_eq!(b.1.borrow().len(), before, "a new client sent to it");
            for _ in 0..3 {
                assert_eq!(given(&asks(front, &[&naming_pod("b")]).await), None);
            }
            assert_eq!(b.1.borrow().len(), before + 3);
            assert_eq!(outcomes(proxy, "kept"), 3);
            assert_eq!(
                gauge(proxy, "edgerush_upstream_draining_endpoints"),
                Some(1)
            );
            assert_eq!(gauge(proxy, "edgerush_upstream_healthy_endpoints"), Some(1));

            found(proxy, &[(a.0, "a", "")]);
            let answer = asks(front, &[&naming_pod("b")]).await;
            assert_eq!(given(&answer), Some(naming_pod("a")));
            assert_eq!(outcomes(proxy, "gone"), 1);
            assert_eq!(
                gauge(proxy, "edgerush_upstream_draining_endpoints"),
                Some(0)
            );
        })
        .await;
}

/// While a Service has no pod ready, one that drains takes every request, as without
/// persistence; the clients it was given then stay with it once another is ready.
#[tokio::test]
async fn clients_of_a_service_with_none_ready_stay_with_the_pod_that_drained() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (old, new) = (pod(200, "").await, pod(200, "").await);
            let (front, worker) = serving_config(&followed(persisting(&[]))).await;
            found(worker.proxy(), &[(old.0, "old", DRAINING)]);
            let cookie = given(&asks(front, &[]).await).unwrap();
            assert_eq!(cookie, naming_pod("old"));
            // In use, it is not one kept for its own clients.
            assert_eq!(
                gauge(worker.proxy(), "edgerush_upstream_draining_endpoints"),
                Some(0)
            );

            found(
                worker.proxy(),
                &[(old.0, "old", DRAINING), (new.0, "new", "")],
            );
            assert_eq!(given(&asks(front, &[&cookie]).await), None);
            assert_eq!(given(&asks(front, &[]).await), Some(naming_pod("new")));
            assert_eq!((old.1.borrow().len(), new.1.borrow().len()), (2, 1));
        })
        .await;
}

/// A pod given the address of one that has gone is not taken for it: the old pod's clients
/// are new to it.
#[tokio::test]
async fn a_pod_at_anothers_address_does_not_inherit_its_clients() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (address, asked) = pod(200, "").await;
            let (front, worker) = serving_config(&followed(persisting(&[]))).await;
            found(worker.proxy(), &[(address, "old", "")]);
            let old = given(&asks(front, &[]).await).unwrap();

            found(worker.proxy(), &[(address, "new", "")]);
            let answer = asks(front, &[&old]).await;
            assert_eq!(given(&answer), Some(naming_pod("new")));
            assert_eq!(outcomes(worker.proxy(), "gone"), 1);
            assert_eq!(asked.borrow().len(), 2);
        })
        .await;
}

/// A retry never goes to a pod that drains, though every other has failed; and a pinned
/// request whose own draining pod cannot be connected to is sent on to one that takes
/// requests, and its client pinned there.
#[tokio::test]
async fn a_retry_never_goes_to_a_draining_pod() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut config = followed(persisting(&[]));
            config.routes[0].rules[0].forward.as_mut().unwrap().retry =
                Some(retrying(3, &[], &[], 1));
            let (_held, dead) = refusing();
            let (live, asked) = pod(200, "").await;
            let (front, worker) = serving_config(&config).await;

            found(
                worker.proxy(),
                &[(dead, "dead", ""), (live, "live", DRAINING)],
            );
            let answer = asks(front, &[]).await;
            assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
            assert!(asked.borrow().is_empty(), "sent to the draining pod");

            // Another, not yet set aside.
            let (_held, dead) = refusing();
            found(
                worker.proxy(),
                &[(dead, "dead", DRAINING), (live, "live", "")],
            );
            let answer = asks(front, &[&naming_pod("dead")]).await;
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
            assert_eq!(given(&answer), Some(naming_pod("live")));
        })
        .await;
}

/// A client whose draining pod is full is moved, and one that waits in the backend's queue
/// is called to its own draining pod once that has room.
#[tokio::test]
async fn a_full_draining_pod_is_as_any_full_pod() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // A Service's pods are counted by their IP addresses.
            let a = pod_at([127, 0, 0, 1], 200, "").await;
            let b = pod_at([127, 0, 0, 2], 200, "").await;
            let config = followed(one_each(persisting(&[]), true));
            let (front, worker) = serving_config(&config).await;
            let proxy = Arc::clone(worker.proxy());
            found(&proxy, &[(a.0, "a", ""), (b.0, "b", DRAINING)]);
            let full = hold(&proxy, 1);
            let answer = asks(front, &[&naming_pod("b")]).await;
            assert_eq!(given(&answer), Some(naming_pod("a")));

            let _also = hold(&proxy, 0);
            let asked =
                tokio::task::spawn_local(async move { asks(front, &[&naming_pod("b")]).await });
            let waiting = || {
                let snapshot = proxy.current.load();
                snapshot.protected[0].as_ref().unwrap().line.waiting()
            };
            until(|| waiting() == 1).await;
            drop(full);
            assert_eq!(given(&asked.await.unwrap()), None, "called to its own");
        })
        .await;
}

/// The zone's pods come first, then the rest that take requests, then those that drain,
/// kept only for an upstream with persistence, and one refused is neither.
#[test]
fn draining_pods_are_kept_last_and_only_for_an_upstream_with_persistence() {
    let slices: Vec<k8s_openapi::api::discovery::v1::EndpointSlice> = vec![
        serde_saphyr::from_str(&format!(
            "metadata: {{ name: up-1, namespace: shop, labels: {{ kubernetes.io/service-name: up }} }}\naddressType: IPv4\nports: [{{ name: http, port: 80 }}]\nendpoints:\n  - {{ addresses: [10.0.0.1], {DRAINING} }}\n  - {{ addresses: [10.0.0.2], hints: {{ forZones: [{{ name: b }}] }} }}\n  - {{ addresses: [10.0.0.3], hints: {{ forZones: [{{ name: a }}] }} }}\n  - {{ addresses: [169.254.0.1], {DRAINING} }}\n"
        ))
        .unwrap(),
    ];
    let edge: k8s_openapi::api::discovery::v1::EndpointSlice = serde_saphyr::from_str(
        "metadata: { name: e, namespace: edge, labels: { kubernetes.io/service-name: edgerush } }\naddressType: IPv4\nports: []\nendpoints: [{ addresses: [10.9.0.1], zone: a }]\n",
    )
    .unwrap();
    for persists in [true, false] {
        let mut config = followed(persisting(&[]));
        config.data_plane.experimental_unrestricted_egress = None;
        if !persists {
            let up = config.upstreams.get_mut("up").unwrap();
            up.session_persistence = None;
            // Its pods are named for its keys, and one that drains is no key's.
            up.consistent_hash = Some(edgerush_config::ConsistentHash::Client);
        }
        let proxy = Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap();
        proxy.deny(
            crate::egress::Denied {
                own: vec!["10.9.0.1".parse().unwrap()],
                ..crate::egress::Denied::default()
            },
            |_, _, _| {},
        );
        let namespaces = [
            ("shop".to_owned(), Some(slices.clone().into())),
            ("edge".to_owned(), Some(vec![edge.clone()].into())),
        ];
        proxy.rediscover(namespaces).unwrap();
        let snapshot = proxy.current.load();
        let addresses: Vec<String> = snapshot
            .destinations
            .of(0)
            .iter()
            .map(|destination| destination.address().to_string())
            .collect();
        let kept: &[&str] = if persists {
            &["10.0.0.3:80", "10.0.0.2:80", "10.0.0.1:80"]
        } else {
            &["10.0.0.3:80", "10.0.0.2:80"]
        };
        assert_eq!(addresses, kept);
        assert_eq!((snapshot.destinations.taking(0), snapshot.zoned[0]), (2, 1));
        assert_eq!(snapshot.endpoints[0].len(), kept.len());
        assert_eq!(snapshot.refused[0].len(), usize::from(persists));
    }
}
