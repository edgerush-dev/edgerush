//! The rate limits route rules are under, over HTTP/2 and HTTP/3 as over HTTP/1.1
//! (`tests/ratelimit.rs`): the request core decides them whatever a request came by, with
//! three pods of the store, asynchronous, on real sockets, formed in-process as the bench's
//! example program forms them, and refuses what is over with 429.

use super::*;
use edgerush_certificates::testing::Authority;
use edgerush_cluster::Config as StoreConfig;
use edgerush_cluster_modes::Pod;
use edgerush_config::KeySecret;
use edgerush_ratelimit_service::cluster::forming::Forming;
use edgerush_ratelimit_service::cluster::link::Dial;
use edgerush_ratelimit_service::cluster::pod::{StorePod, StoreServer};
use edgerush_ratelimit_service::secure;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;
use tonic::transport::server::TcpIncoming;

/// The secret the tests' data planes hash their keys under, as their config says it.
const SECRET: &str = "00112233445566778899aabbccddeeff";

/// Three pods of the store, once ready on one table: their addresses, the data planes' seeds.
async fn service() -> Vec<String> {
    held_service(&Arc::new(Mutex::new(None)), None).await
}

/// A naming file of the scratch directory's, apart from every other test's, and empty: the
/// directory is named by the process's ID, which an earlier process may have had and left a
/// naming under, and `Forming` would take that naming up as its own.
fn naming_file() -> std::path::PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let directory =
        std::env::temp_dir().join(format!("edgerush-async-limits-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join(NEXT.fetch_add(1, Ordering::Relaxed).to_string());
    let _ = std::fs::remove_file(&file);
    file
}

/// The seeds of the pod at `own`: every other address of `all`. `Forming` names only the pods
/// that have answered it, so one whose first answer comes after it has named the rest, as
/// under load, is left to join by its seeds, as in Kubernetes; with none, it never would.
fn seeds(all: &[String], own: &str) -> Vec<String> {
    all.iter().filter(|seed| *seed != own).cloned().collect()
}

/// The same, what each pod tells a data plane's stream before `hold` held back for [`HELD`],
/// and all that follows it on the stream behind it; served with mutual TLS if `tls` gives the
/// authority that issues the pods' certificates, carrying [`POD_ID`], to serve the data plane
/// [`PLANE_ID`]. The pods run for the rest of the test's runtime.
async fn held_service(hold: &Arc<Mutex<Option<Instant>>>, tls: Option<&Authority>) -> Vec<String> {
    let holds = [Arc::clone(hold), Arc::clone(hold), Arc::clone(hold)];
    held_pods(&holds, tls).await.0
}

/// Three pods of the store, pod `id` holding back what it tells a data planes' stream as
/// `holds[id - 1]` says, as [`held_service`] holds it, each seeded with the others as the
/// bench's pods are: their addresses, and the pods.
async fn held_pods(
    holds: &[Arc<Mutex<Option<Instant>>>; 3],
    tls: Option<&Authority>,
) -> (Vec<String>, Vec<StorePod>) {
    let mut listeners = Vec::new();
    for _ in 0..3 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        listeners.push((listener, address));
    }
    let secured = tls.map(secured_pods);
    let dial = secured.as_ref().map_or(Dial::Plain, |secured| {
        Dial::Secured(tokio::sync::watch::channel(secured.tls.connector().clone()).1)
    });
    let forming_dial = secured
        .as_ref()
        .map_or(Dial::Plain, |secured| secured.forming.clone());
    let serving = secured.map(|secured| tokio::sync::watch::channel(Arc::new(secured.tls)).1);
    let config = StoreConfig {
        shards: 16,
        ..StoreConfig::defaults()
    };
    let all: Vec<String> = listeners
        .iter()
        .map(|(_, address)| address.clone())
        .collect();
    let mut pods = Vec::new();
    let mut addresses = Vec::new();
    for ((id, (listener, address)), hold) in (1..).zip(listeners).zip(holds) {
        let mut mode = Pod::new(id, address.clone(), config, []);
        mode.set_life(id);
        let pod =
            StorePod::start(mode, address.clone(), dial.clone(), seeds(&all, &address)).unwrap();
        let server = Held {
            server: StoreServer::new(pod.clone()),
            hold: Arc::clone(hold),
        };
        match &serving {
            Some(tls) => {
                tokio::spawn(secure::serve(
                    listener,
                    tls.clone(),
                    secure::Listening::secured(None, || 0),
                    secure::Stalls::new(Duration::from_secs(10), |_| {}),
                    server,
                    |_| {},
                    std::future::pending(),
                ));
            }
            None => {
                tokio::spawn(async move {
                    let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
                    let _ended = tonic::transport::Server::builder()
                        .serve_with_incoming(server, incoming)
                        .await;
                });
            }
        }
        pods.push(pod);
        addresses.push(address);
    }
    let forming = Forming::new(&config, naming_file())
        .unwrap()
        .dialling(forming_dial);
    let forming_at = addresses.clone();
    tokio::spawn(async move {
        let _stopped = forming.run(forming_at).await;
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut stamps = Vec::new();
        for pod in &pods {
            stamps.push(
                pod.with(|node, now| node.ready(now).then(|| node.committed_stamp()))
                    .await
                    .flatten(),
            );
        }
        if stamps.iter().all(Option::is_some) && stamps.windows(2).all(|pair| pair[0] == pair[1]) {
            break;
        }
        assert!(Instant::now() < deadline, "the pods never formed");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    (addresses, pods)
}

/// How long what a pod tells a data plane is held back.
const HELD: Duration = Duration::from_millis(600);

/// A store pod's server that holds back what it tells a data plane's stream before its
/// `hold`: each piece of the stream's body read while it lasts, for [`HELD`], and what follows
/// it behind it, as a stream keeps its order.
#[derive(Clone)]
struct Held {
    server: StoreServer,
    hold: Arc<Mutex<Option<Instant>>>,
}

impl tonic::server::NamedService for Held {
    const NAME: &'static str = <StoreServer as tonic::server::NamedService>::NAME;
}

impl tower_service::Service<http::Request<tonic::body::Body>> for Held {
    type Response = http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.server.poll_ready(cx)
    }

    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        let exchange = request.uri().path().ends_with("/Exchange");
        let hold = Arc::clone(&self.hold);
        let answer = self.server.call(request);
        Box::pin(async move {
            let answer = answer.await?;
            if !exchange {
                return Ok(answer);
            }
            Ok(answer.map(|body| {
                tonic::body::Body::new(HeldBody {
                    inner: body,
                    hold,
                    waiting: None,
                })
            }))
        })
    }
}

/// A stream's body, each piece read while `hold` lasts given out [`HELD`] later.
struct HeldBody {
    inner: tonic::body::Body,
    hold: Arc<Mutex<Option<Instant>>>,
    waiting: Option<(
        std::pin::Pin<Box<tokio::time::Sleep>>,
        http_body::Frame<Bytes>,
    )>,
}

impl http_body::Body for HeldBody {
    type Data = Bytes;
    type Error = tonic::Status;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        use std::task::Poll;
        loop {
            if let Some((sleep, _)) = &mut self.waiting {
                if sleep.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                let (_, frame) = self.waiting.take().unwrap();
                return Poll::Ready(Some(Ok(frame)));
            }
            let polled = std::pin::Pin::new(&mut self.inner).poll_frame(cx);
            let Poll::Ready(Some(Ok(frame))) = polled else {
                return polled;
            };
            let held = self
                .hold
                .lock()
                .unwrap()
                .is_some_and(|until| Instant::now() < until);
            if !held {
                return Poll::Ready(Some(Ok(frame)));
            }
            self.waiting = Some((Box::pin(tokio::time::sleep(HELD)), frame));
        }
    }
}

/// The batches `hub` has sent the service's pods.
fn exchanges(hub: &crate::ratelimit::Hub) -> u64 {
    let stats = hub.render_stats();
    stats
        .lines()
        .find_map(|line| line.strip_prefix("edgerush_rate_limit_hub_exchanges_total "))
        .and_then(|count| count.parse().ok())
        .unwrap_or_else(|| panic!("no exchanges counted: {stats}"))
}

/// `hub`'s measure `name` of its exchanges with the pod at `address`.
fn pod_measure(hub: &crate::ratelimit::Hub, name: &str, address: &str) -> u64 {
    let stats = hub.render_stats();
    let prefix = format!("edgerush_rate_limit_hub_pod_{name}{{pod=\"{address}\"}} ");
    stats
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| panic!("no {prefix}: {stats}"))
}

/// Until `hub` has been told the store's table, which it names its pods by.
async fn told_the_table(hub: &crate::ratelimit::Hub) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !hub
        .render_stats()
        .contains("edgerush_rate_limit_hub_pod_unanswered{")
    {
        assert!(Instant::now() < deadline, "never told the table");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// `config` with its first route's first rule under ten requests an hour for each client,
/// a burst of ten, shared through `service`.
fn limited(mut config: Config, service: &[String]) -> Config {
    config.routes[0].rules[0].rate_limits = vec!["per-client".to_owned()];
    config.limits = Some(
        serde_saphyr::from_str(
            "limits:\n  - { name: per-client, key: client, model: { bucket: { rate: 10/h, burst: 10 } } }\n",
        )
        .unwrap(),
    );
    config.rate_limiting = Some(edgerush_config::RateLimiting {
        mode: edgerush_config::RateLimitMode::Asynchronous,
        max_key_bytes: None,
        synchronous: None,
        experimental_header_keys: None,
        service: Some(edgerush_config::RateLimitService {
            addresses: service.to_vec(),
            cycle_ms: Some(10),
            schedule_keys: None,
            tls: None,
            key_secret: Some(SECRET.to_owned()),
        }),
    });
    config
}

/// The rate-limiting service `config` names, if it names one.
fn service_of(config: &mut Config) -> Option<&mut edgerush_config::RateLimitService> {
    config
        .rate_limiting
        .as_mut()
        .and_then(|limiting| limiting.service.as_mut())
}

/// A refusal under ten an hour says to come back in six minutes — or a second more, a key's
/// wait being padded so that it is never short and rounded up to whole seconds — and the
/// `RateLimit` field says the same.
fn comes_back(headers: &http::HeaderMap) {
    let after = headers["retry-after"].to_str().unwrap();
    assert!(after == "360" || after == "361", "retry-after {after}");
    assert_eq!(
        headers["ratelimit"],
        format!(r#""per-client";r=0;t={after}"#).as_str()
    );
}

/// A data plane for `config` on `workers`, its rate limits started as the binary starts
/// them.
fn started(config: &Config, workers: NonZeroUsize) -> Proxy {
    let proxy = Proxy::new(compile(config).unwrap(), workers).unwrap();
    proxy.start_rate_limits(|| {}).unwrap();
    proxy
}

/// A request's client at `address`, no trusted proxy's.
fn requester(address: &str) -> crate::forwarding::Requester {
    crate::forwarding::Requester {
        address: address.parse().unwrap(),
        peer: None,
    }
}

fn tally(statuses: &[u16]) -> (usize, usize) {
    (
        statuses.iter().filter(|s| **s == 200).count(),
        statuses.iter().filter(|s| **s == 429).count(),
    )
}

/// Fifteen requests over HTTP/2 from one client, on one connection: ten admitted, the
/// rest refused 429, saying when to come back; then a gRPC call, refused as gRPC is.
#[tokio::test]
async fn http2_requests_are_held_to_their_limit() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let service = service().await;
            let (upstream, _) = counting_upstream().await;
            let config = limited(everything_config(upstream), &service);
            let proxy = started(&config, NonZeroUsize::MIN);
            let worker = Worker::with_deadlines(Arc::new(proxy), H1Limits::default(), SHORT);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _serving = serving(&worker, socket);
            let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;
            let mut statuses = Vec::new();
            for _ in 0..15 {
                send = within(send.ready()).await.unwrap();
                let request = Request::get("http://example.test/")
                    .version(Version::HTTP_2)
                    .body(())
                    .unwrap();
                let (response, _) = send.send_request(request, true).unwrap();
                let response = within(response).await.unwrap();
                if response.status() == StatusCode::TOO_MANY_REQUESTS {
                    comes_back(response.headers());
                }
                statuses.push(response.status().as_u16());
            }
            assert_eq!(tally(&statuses), (10, 5), "{statuses:?}");
            // A gRPC call is told its status, and nothing of when to come back.
            send = within(send.ready()).await.unwrap();
            let (answer, _) = send.send_request(grpc_call("/", None), true).unwrap();
            let answer = within(answer).await.unwrap();
            assert_eq!(answer.headers()["grpc-status"], "8");
            assert!(answer.headers().get("retry-after").is_none());
            assert!(answer.headers().get("ratelimit").is_none());
        })
        .await;
}

/// A limit with no key in the asynchronous mode refuses as it says, before a client's own
/// limit ([`keyless`]).
#[tokio::test]
async fn a_limit_with_no_key_refuses_as_it_says_in_the_asynchronous_mode() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            for case in keyless() {
                // Pods of their own: another case's spent keys are held there.
                let service = service().await;
                let mut config = limited(everything_config(upstream), &service);
                under_keyless(&mut config, &case);
                let proxy = started(&config, NonZeroUsize::MIN);
                let worker = Worker::with_deadlines(Arc::new(proxy), H1Limits::default(), SHORT);
                let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let front = socket.local_addr().unwrap();
                let _serving = serving(&worker, socket);
                let send = h2_library_client(front, &::h2::client::Builder::new()).await;
                held_as(send, &case, true).await;
            }
        })
        .await;
}

/// Behind a trusted proxy each of its clients is held to a bucket of its own, the client
/// being whom its `X-Forwarded-For` names, as forwarding works it out (03 §11, 06 §2): the
/// eleventh request of each is refused. From a peer that is no trusted proxy the field is
/// not believed, and every request counts as the peer's. Over HTTP/1.1 and HTTP/2, the
/// clients' requests coming on one connection.
#[tokio::test]
async fn a_trusted_proxys_clients_are_each_held_to_their_own_limit() {
    let mut forwarded_for = vec!["198.51.100.1"; 11];
    forwarded_for.extend(["2001:db8::1"; 11]);
    let mut each_their_own = vec![200; 22];
    each_their_own[10] = 429;
    each_their_own[21] = 429;
    let mut all_the_peers = vec![429; 22];
    all_the_peers[..10].fill(200);
    for version in [Version::HTTP_11, Version::HTTP_2] {
        assert_eq!(
            statuses_from(version, &["127.0.0.0/8"], &forwarded_for).await,
            each_their_own,
            "trusted, {version:?}"
        );
        assert_eq!(
            statuses_from(version, &[], &forwarded_for).await,
            all_the_peers,
            "not trusted, {version:?}"
        );
    }
}

/// The statuses of requests from 127.0.0.1, one for each of `forwarded_for`, which each
/// says as its `X-Forwarded-For`, all on one connection of `version`, to a listener trusting
/// `trusted` under ten requests an hour for each client.
async fn statuses_from(version: Version, trusted: &[&str], forwarded_for: &[&str]) -> Vec<u16> {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let service = service().await;
            let (upstream, _) = counting_upstream().await;
            let config = limited(forwarding_config(upstream, trusted), &service);
            let proxy = started(&config, NonZeroUsize::MIN);
            let worker = Worker::with_deadlines(Arc::new(proxy), H1Limits::default(), SHORT);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _serving = serving(&worker, socket);
            let mut statuses = Vec::new();
            if version == Version::HTTP_2 {
                let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;
                for client in forwarded_for {
                    send = within(send.ready()).await.unwrap();
                    let request = Request::get("http://example.test/")
                        .version(Version::HTTP_2)
                        .header("x-forwarded-for", *client)
                        .body(())
                        .unwrap();
                    let (response, _) = send.send_request(request, true).unwrap();
                    statuses.push(within(response).await.unwrap().status().as_u16());
                }
            } else {
                let stream = TcpStream::connect(front).await.unwrap();
                let (mut sender, connection) =
                    hyper::client::conn::http1::handshake(TokioIo::new(stream))
                        .await
                        .unwrap();
                let _driving = tokio::task::spawn_local(async move {
                    let _closed = connection.await;
                });
                for client in forwarded_for {
                    within(sender.ready()).await.unwrap();
                    let request = Request::get("/")
                        .header("host", "example.test")
                        .header("x-forwarded-for", *client)
                        .body(Empty::<Bytes>::new())
                        .unwrap();
                    let response = within(sender.send_request(request)).await.unwrap();
                    statuses.push(response.status().as_u16());
                    // Read to its end, so that the connection is free for the next.
                    let _body = within(response.into_body().collect()).await.unwrap();
                }
            }
            statuses
        })
        .await
}

/// Two workers of one data plane share a client's bucket through each key's one entry: a
/// client with a connection to each is held to the one bucket, refusals say when to come
/// back, and the process's keys are counted once — with the levers left out, and with every
/// key visited every cycle.
#[tokio::test]
async fn workers_share_a_clients_bucket() {
    two_workers_share_a_clients_bucket(|_| {}).await;
    two_workers_share_a_clients_bucket(|service| service.schedule_keys = Some(false)).await;
}

/// Pooled, a new key is decided at once, by the worker, from an entry it makes with a full
/// bucket, no service pod being there to answer: no request waits on the service.
#[tokio::test]
async fn a_cold_key_decided_locally_does_not_wait_for_the_service() {
    use crate::ratelimit::{Hub, Limited, Limiter};
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let config = limited(
                everything_config("127.0.0.1:9".parse().unwrap()),
                &["127.0.0.1:9".to_owned()],
            );
            let compiled = compile(&config).unwrap();
            let service = compiled.rate_limit_service().unwrap().clone();
            let hub = Hub::start(&service, 1, 1 << 20, None, None).unwrap();
            let limiter = Limiter::new(&service, hub, 0);
            let rule = Arc::clone(&compiled.rules_of(0)[0]);
            let client = requester("203.0.113.9");
            assert!(
                matches!(
                    limiter.decide_all(&rule.limits, 0b1, client),
                    Limited::Admit
                ),
                "decided by the worker at once"
            );
            assert!(matches!(
                limiter.decide_all(&rule.limits, 0b1, client),
                Limited::Admit
            ));
            // The process keeps the worker's entry, to report what it admitted.
            let deadline = Instant::now() + Duration::from_secs(2);
            while limiter.usage().keys != 1 {
                assert!(Instant::now() < deadline, "the process never kept the key");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            limiter.stop();
        })
        .await;
}

/// Pooled, keys visited only when they need it: a key the process has reported and heard
/// back about, and polled once after, is left alone; a worker's next admission under it
/// signals it, and that reaches the process, which reports it.
#[tokio::test]
async fn scheduled_a_workers_admission_reaches_the_service() {
    use crate::ratelimit::{Hub, Limited, Limiter};
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let service = service().await;
            let mut config = limited(everything_config("127.0.0.1:9".parse().unwrap()), &service);
            if let Some(service) = service_of(&mut config) {
                service.schedule_keys = Some(true);
            }
            let compiled = compile(&config).unwrap();
            let service = compiled.rate_limit_service().unwrap().clone();
            let hub = Hub::start(&service, 1, 1 << 20, None, None).unwrap();
            let limiter = Limiter::new(&service, Arc::clone(&hub), 0);
            let rule = Arc::clone(&compiled.rules_of(0)[0]);
            let client = requester("203.0.113.9");
            told_the_table(&hub).await;
            let settle = || async {
                // Quiet once a few cycles pass with no exchange.
                let mut last = exchanges(&hub);
                loop {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let now = exchanges(&hub);
                    if now == last {
                        return now;
                    }
                    last = now;
                }
            };
            assert!(matches!(
                limiter.decide_all(&rule.limits, 0b1, client),
                Limited::Admit
            ));
            let quiet = within(settle()).await;
            assert!(quiet > 0, "the new key reported");
            assert!(matches!(
                limiter.decide_all(&rule.limits, 0b1, client),
                Limited::Admit
            ));
            let deadline = Instant::now() + Duration::from_secs(2);
            while exchanges(&hub) == quiet {
                assert!(Instant::now() < deadline, "the admission never reported");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let stats = hub.render_stats();
            for line in [
                "edgerush_rate_limit_hub_visits_total ",
                "edgerush_rate_limit_hub_keys_left_out_total 0\n",
                "edgerush_rate_limit_hub_batches_too_long_total 0\n",
            ] {
                assert!(stats.contains(line), "{line}{stats}");
            }
            let answered: u64 = stats
                .lines()
                .filter(|line| {
                    line.starts_with("edgerush_rate_limit_hub_pod_exchanges_answered_total{")
                })
                .filter_map(|line| line.rsplit(' ').next()?.parse::<u64>().ok())
                .sum();
            assert!(answered > 0, "no answer counted: {stats}");
            limiter.stop();
        })
        .await;
}

/// Pooled, keys visited only when they need it: a signal a worker has no room to keep
/// asks for every key to be visited instead, and gives its key back, so that the key's
/// next signal is sent — not taken as carried by the one that never went.
#[tokio::test]
async fn scheduled_a_signal_with_no_room_leaves_the_next_free_to_go() {
    use crate::ratelimit::{Hub, Limited, Limiter, MOST_SIGNALLED};
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let service = service().await;
            let mut config = limited(everything_config("127.0.0.1:9".parse().unwrap()), &service);
            if let Some(service) = service_of(&mut config) {
                service.schedule_keys = Some(true);
            }
            let compiled = compile(&config).unwrap();
            let service = compiled.rate_limit_service().unwrap().clone();
            let hub = Hub::start(&service, 1, 1 << 20, None, None).unwrap();
            let limiter = Limiter::new(&service, Arc::clone(&hub), 0);
            let rule = Arc::clone(&compiled.rules_of(0)[0]);
            let client = requester("203.0.113.9");
            told_the_table(&hub).await;
            let settle = || async {
                // Quiet once a few cycles pass with no exchange.
                let mut last = exchanges(&hub);
                loop {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let now = exchanges(&hub);
                    if now == last {
                        return now;
                    }
                    last = now;
                }
            };
            // The new key's signal finds no room: every key visited, the key reported.
            limiter.set_most_signalled(0);
            assert!(matches!(
                limiter.decide_all(&rule.limits, 0b1, client),
                Limited::Admit
            ));
            let quiet = within(settle()).await;
            assert!(quiet > 0, "the new key reported");
            limiter.set_most_signalled(MOST_SIGNALLED);
            assert!(matches!(
                limiter.decide_all(&rule.limits, 0b1, client),
                Limited::Admit
            ));
            let deadline = Instant::now() + Duration::from_secs(2);
            while exchanges(&hub) == quiet {
                assert!(Instant::now() < deadline, "the next signal never went");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            limiter.stop();
        })
        .await;
}

/// An exchange given up and answered after the one that replaced it was sent: its bucket is
/// the older, and the reports still out are charged against it, however the answers come —
/// in order on the owner's stream, or relayed through a replica sent to once the owner went
/// unanswered. A client that spent its bucket while the first exchange's answer was held
/// back stays refused once that answer comes.
#[tokio::test]
async fn a_late_answer_does_not_give_back_a_spent_bucket() {
    use crate::ratelimit::{Hub, Limited, Limiter};
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let hold = Arc::new(Mutex::new(None));
            let service = held_service(&hold, None).await;
            let config = limited(everything_config("127.0.0.1:9".parse().unwrap()), &service);
            let compiled = compile(&config).unwrap();
            let service = compiled.rate_limit_service().unwrap().clone();
            let hub = Hub::start(&service, 1, 1 << 20, None, None).unwrap();
            let limiter = Limiter::new(&service, Arc::clone(&hub), 0);
            let rule = Arc::clone(&compiled.rules_of(0)[0]);
            let client = requester("203.0.113.9");
            told_the_table(&hub).await;
            let admitted = || {
                (0..5)
                    .map(|_| limiter.decide_all(&rule.limits, 0b1, client))
                    .filter(|limited| matches!(limited, Limited::Admit))
                    .count()
            };
            // The exchange reporting the first five is answered late.
            let started = Instant::now();
            *hold.lock().unwrap() = Some(started + Duration::from_millis(100));
            assert_eq!(admitted(), 5);
            // Five more from the copy while it is out, the bucket spent. Given up after
            // 300 ms, the next exchange carries all ten, and its answer says so.
            tokio::time::sleep_until(started + Duration::from_millis(150)).await;
            assert_eq!(admitted(), 5);
            // The held answer, a bucket with five left, has come.
            tokio::time::sleep_until(started + HELD + Duration::from_millis(300)).await;
            assert_eq!(admitted(), 0, "the late answer's bucket taken");
            limiter.stop();
        })
        .await;
}

/// A process of its own, `hub`, its one worker joined: where its answers come.
fn joined(
    hub: &crate::ratelimit::Hub,
) -> tokio::sync::mpsc::UnboundedReceiver<crate::ratelimit::FromHub> {
    let (answers, answered) = tokio::sync::mpsc::unbounded_channel();
    hub.to
        .send(crate::ratelimit::ToHub::Join { worker: 0, answers })
        .unwrap();
    answered
}

/// How many of `count` asks of `hub`'s process about `key`, under ten an hour and a bucket
/// of ten, it admits, each waited for.
async fn admits(
    hub: &crate::ratelimit::Hub,
    answered: &mut tokio::sync::mpsc::UnboundedReceiver<crate::ratelimit::FromHub>,
    key: &[u8],
    count: usize,
) -> usize {
    use edgerush_ratelimit::service::Contract;
    use std::num::NonZeroU64;
    let contract = Contract {
        limit: NonZeroU64::new(10).unwrap(),
        window: NonZeroU64::new(3_600_000_000_000).unwrap(),
        burst: NonZeroU64::new(10).unwrap(),
    };
    let mut admitted = 0;
    for id in 0..count {
        let (decided, _waits) = tokio::sync::oneshot::channel();
        hub.to
            .send(crate::ratelimit::ToHub::Ask {
                worker: 0,
                id: id as u64,
                keys: vec![(key.into(), contract)],
                sent: 0,
                until: u64::MAX,
                decided,
            })
            .unwrap();
        if within(answered.recv()).await.unwrap().admitted {
            admitted += 1;
        }
    }
    admitted
}

/// A data plane cut off from a key's owner — the owner telling its streams nothing — reaches
/// it through one of the key's replicas once the owner has gone unanswered for four cycles:
/// the replica forwards its reports to the owner and relays the owner's answers back, which
/// the data plane takes as the owner's. Two data planes cut off so each hear what the other
/// admitted, and are held to it; neither forgives a hit. The scrape shows the owner
/// unanswered, and the other pods not.
#[tokio::test]
async fn a_data_plane_cut_off_from_an_owner_reaches_it_through_a_replica() {
    use crate::ratelimit::Hub;
    use std::hash::{BuildHasher, Hasher};
    let holds = [(); 3].map(|()| Arc::new(Mutex::new(None)));
    let (seeds, pods) = held_pods(&holds, None).await;
    let service = edgerush_config::CompiledRateLimitService {
        addresses: seeds,
        key_secret: KeySecret::parse(SECRET).unwrap(),
        cycle: Duration::from_millis(10),
        max_key_bytes: Some(1 << 20),
        schedule_keys: true,
        tls: None,
    };
    let key = b"cut-off".as_slice();
    // The key's owner, as every data plane finds it: by its hash under the secret.
    let table = pods[0]
        .with(|node, _| node.committed().cloned())
        .await
        .flatten()
        .unwrap();
    let mut hasher = edgerush_ratelimit::service::Keyed::new(service.key_secret.0).build_hasher();
    hasher.write(key);
    let routed = edgerush_cluster_asynchronous::Routed::new(service.key_secret.0);
    let shard = edgerush_cluster::table::shard_of(routed.store_key(key, hasher.finish()), 16);
    let owner = table.owner(shard).unwrap();
    let owner_at = &table.members[&owner];
    *holds[usize::try_from(owner - 1).unwrap()].lock().unwrap() =
        Some(Instant::now() + Duration::from_secs(60));
    let (first, second) = (
        Hub::start(&service, 1, 1 << 20, None, None).unwrap(),
        Hub::start(&service, 1, 1 << 20, None, None).unwrap(),
    );
    let (mut to_first, mut to_second) = (joined(&first), joined(&second));
    told_the_table(&first).await;
    told_the_table(&second).await;
    // Each admits one from its copy, and hears of the other's through a replica.
    assert_eq!(admits(&first, &mut to_first, key, 1).await, 1);
    assert_eq!(admits(&second, &mut to_second, key, 1).await, 1);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let stats = first.render_stats();
    for (id, address) in &table.members {
        let unanswered = u8::from(*id == owner);
        let line =
            format!("edgerush_rate_limit_hub_pod_unanswered{{pod=\"{address}\"}} {unanswered}\n");
        assert!(stats.contains(&line), "{line}{stats}");
    }
    // The owner's exchanges go unanswered for their timeout, none answered.
    let deadline = Instant::now() + Duration::from_secs(5);
    while pod_measure(&first, "exchanges_timed_out_total", owner_at) == 0 {
        assert!(
            Instant::now() < deadline,
            "no exchange with the owner timed out"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(pod_measure(&first, "exchanges_answered_total", owner_at), 0);
    // Each spends what it may, having heard the other's, through a replica: fewer than the
    // nine its copy alone would let through, which is what each spends if it never hears
    // (measured: five each, and nine each with relayed answers not taken as the owner's).
    let spent = admits(&first, &mut to_first, key, 20).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let then = admits(&second, &mut to_second, key, 20).await;
    assert!(
        spent < 9 && then < 9,
        "spent {spent}, then {then}: unheard, the owner at {owner_at} cut off"
    );
    assert_eq!((first.usage().forgiven, second.usage().forgiven), (0, 0));
}

/// A data plane whose table names an owner gone hears the table that moves the key on,
/// though nothing it already reaches tells it — its one seed the owner itself, the third pod
/// never sent anything — and though it asks no pod for it: sending the key through the
/// replica, once the owner has gone unanswered four cycles, opens a stream to the replica,
/// which tells it its table (#305).
#[tokio::test]
async fn a_data_plane_hears_the_table_from_the_replica_it_sends_through() {
    use crate::ratelimit::{Hub, ToHub};
    use std::hash::{BuildHasher, Hasher};
    let holds = [(); 3].map(|()| Arc::new(Mutex::new(None)));
    let (_seeds, pods) = held_pods(&holds, None).await;
    let table = pods[0]
        .with(|node, _| node.committed().cloned())
        .await
        .flatten()
        .unwrap();
    let key = b"moved-on".as_slice();
    let secret = KeySecret::parse(SECRET).unwrap();
    let mut hasher = edgerush_ratelimit::service::Keyed::new(secret.0).build_hasher();
    hasher.write(key);
    let routed = edgerush_cluster_asynchronous::Routed::new(secret.0);
    let shard = edgerush_cluster::table::shard_of(routed.store_key(key, hasher.finish()), 16);
    let owner = table.owner(shard).unwrap();
    let service = edgerush_config::CompiledRateLimitService {
        addresses: vec![table.members[&owner].clone()],
        key_secret: secret,
        cycle: Duration::from_millis(10),
        max_key_bytes: Some(1 << 20),
        schedule_keys: true,
        tls: None,
    };
    let hub = Hub::start(&service, 1, 1 << 20, None, None).unwrap();
    let mut answered = joined(&hub);
    told_the_table(&hub).await;
    assert_eq!(admits(&hub, &mut answered, key, 1).await, 1);
    pods[usize::try_from(owner - 1).unwrap()].stop().await;
    // The key's owner as the data plane's table names it.
    let owned = || async {
        let (told, telling) = tokio::sync::oneshot::channel();
        hub.to.send(ToHub::Table(told)).unwrap();
        telling.await.unwrap().and_then(|table| table.owner(shard))
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while owned().await == Some(owner) {
        assert!(
            Instant::now() < deadline,
            "still on the table naming member {owner}, gone, the key's owner"
        );
        // What it admits goes to the owner, and through the replica once the owner is
        // unanswered.
        let _admitted = admits(&hub, &mut answered, key, 1).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A config with rate limits kept in 128-bit words is refused where 128-bit atomics are not
/// native, at start and at a reload alike: the asynchronous mode's, local mode's, and the
/// synchronous mode's deciding for itself where owners cannot be reached. One without, or
/// a synchronous one denying instead, runs anywhere.
#[test]
fn rate_limits_need_native_128_bit_atomics() {
    use crate::serve::plane::runs_rate_limits;
    let unlimited = compile(&everything_config("127.0.0.1:1".parse().unwrap())).unwrap();
    assert_eq!(runs_rate_limits(&unlimited, false), Ok(()));
    let config = limited(
        everything_config("127.0.0.1:1".parse().unwrap()),
        &["127.0.0.1:1".to_owned()],
    );
    let limited = compile(&config).unwrap();
    assert_eq!(runs_rate_limits(&limited, true), Ok(()));
    assert_eq!(
        runs_rate_limits(&limited, false),
        Err(ProxyError::RateLimitsUnsupported)
    );
    let mut local = config.clone();
    local.rate_limiting = Some(edgerush_config::RateLimiting {
        mode: edgerush_config::RateLimitMode::Local,
        max_key_bytes: None,
        synchronous: None,
        experimental_header_keys: None,
        service: None,
    });
    let local = compile(&local).unwrap();
    assert_eq!(runs_rate_limits(&local, true), Ok(()));
    assert_eq!(
        runs_rate_limits(&local, false),
        Err(ProxyError::RateLimitsUnsupported)
    );
    for (when_unreachable, refused) in [("local", true), ("deny", false)] {
        let mut synchronous = config.clone();
        synchronous.rate_limiting = Some(
            serde_saphyr::from_str(&format!(
                "{{ mode: synchronous, service: {{ addresses: [\"127.0.0.1:1\"], key_secret: {SECRET} }}, synchronous: {{ timeout_ms: 100, when_unreachable: {when_unreachable}, health_check: {{ interval_ms: 100, timeout_ms: 1000, misses: 3 }} }} }}"
            ))
            .unwrap(),
        );
        let synchronous = compile(&synchronous).unwrap();
        let want = if refused {
            Err(ProxyError::RateLimitsUnsupported)
        } else {
            Ok(())
        };
        assert_eq!(
            runs_rate_limits(&synchronous, false),
            want,
            "{when_unreachable}"
        );
    }
}

/// The process's rate-limiting thread the running config's limits are decided with.
fn hub_of(proxy: &Proxy) -> Arc<crate::ratelimit::Hub> {
    proxy.hub().1.expect("a thread")
}

/// `config` without its limits or its rate-limiting service.
fn unlimited(mut config: Config) -> Config {
    config.routes[0].rules[0].rate_limits.clear();
    config.limits = None;
    config.rate_limiting = None;
    config
}

/// A reload that changes a lever, the cycle, the seeds or the secret starts the process's thread
/// afresh; one that changes nothing, or only what its keys may hold, keeps it; one with no
/// rate-limiting service lets it go, and one with a service again starts one.
#[tokio::test]
async fn a_changed_service_starts_the_process_afresh() {
    let config = limited(
        everything_config("127.0.0.1:1".parse().unwrap()),
        &["127.0.0.1:1".to_owned()],
    );
    let proxy = started(&config, NonZeroUsize::MIN);
    let first = hub_of(&proxy);
    proxy.reload(compile(&config).unwrap()).unwrap();
    assert!(Arc::ptr_eq(&first, &hub_of(&proxy)), "nothing changed");
    let mut bigger = config.clone();
    if let Some(limiting) = &mut bigger.rate_limiting {
        limiting.max_key_bytes = Some(1 << 30);
    }
    proxy.reload(compile(&bigger).unwrap()).unwrap();
    assert!(Arc::ptr_eq(&first, &hub_of(&proxy)), "only its keys' bytes");
    let changes: [fn(&mut edgerush_config::RateLimitService); 4] = [
        |service| service.schedule_keys = Some(false),
        |service| service.cycle_ms = Some(20),
        |service| service.addresses.push("127.0.0.1:2".to_owned()),
        |service| service.key_secret = Some("ffeeddccbbaa99887766554433221100".to_owned()),
    ];
    for (at, change) in changes.into_iter().enumerate() {
        // From the config itself, so that the change is the only one.
        proxy.reload(compile(&config).unwrap()).unwrap();
        let current = hub_of(&proxy);
        let mut changed = config.clone();
        if let Some(service) = service_of(&mut changed) {
            change(service);
        }
        proxy.reload(compile(&changed).unwrap()).unwrap();
        assert!(!Arc::ptr_eq(&current, &hub_of(&proxy)), "change {at}");
    }
    proxy
        .reload(compile(&unlimited(config.clone())).unwrap())
        .unwrap();
    assert!(proxy.hub().1.is_none(), "no service, no thread");
    proxy.reload(compile(&config).unwrap()).unwrap();
    assert!(proxy.hub().1.is_some(), "a service again");
}

/// Pods served with mutual TLS are sent no exchange by a data plane whose certificate,
/// though their authority issued it, carries another workload's ID: each stream is refused
/// once its handshake is done, and no table is told. A reload showing one with the data
/// plane's ID keeps the process's thread, keys and all, and its next streams show that: what
/// waited is reported. One that drops TLS starts the thread afresh, as its streams dial
/// otherwise.
#[tokio::test]
async fn pods_are_reached_with_the_certificate_the_config_shows() {
    use crate::ratelimit::{Limited, Limiter};
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let authority = Authority::new("workloads");
            let service = held_service(&Arc::new(Mutex::new(None)), Some(&authority)).await;
            let plain = limited(everything_config("127.0.0.1:9".parse().unwrap()), &service);
            let stranger = authority.issue(&["plane", "spiffe://cluster.test/ns/edge/sa/other"]);
            let refused = service_tls(plain.clone(), &authority.pem(), POD_ID, stranger);
            let proxy = started(&refused, NonZeroUsize::MIN);
            let hub = hub_of(&proxy);
            let compiled = compile(&refused).unwrap();
            let limiter = Limiter::new(compiled.rate_limit_service().unwrap(), Arc::clone(&hub), 0);
            let rule = Arc::clone(&compiled.rules_of(0)[0]);
            assert!(matches!(
                limiter.decide_all(&rule.limits, 0b1, requester("203.0.113.9")),
                Limited::Admit
            ));
            // Thirty cycles, each reporting the admission again.
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(exchanges(&hub), 0, "refused once its handshake is done");

            let ours = authority.issue(&["plane", PLANE_ID]);
            let shown = service_tls(plain.clone(), &authority.pem(), POD_ID, ours);
            proxy.reload(compile(&shown).unwrap()).unwrap();
            assert!(Arc::ptr_eq(&hub, &hub_of(&proxy)), "the thread kept");
            let deadline = Instant::now() + Duration::from_secs(5);
            while exchanges(&hub) == 0 {
                assert!(Instant::now() < deadline, "never reported");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            proxy.reload(compile(&plain).unwrap()).unwrap();
            assert!(!Arc::ptr_eq(&hub, &hub_of(&proxy)), "plain, afresh");
            proxy.reload(compile(&shown).unwrap()).unwrap();
            limiter.stop();
        })
        .await;
}

/// A config whose certificate for the rate-limiting service cannot be used is refused, at
/// start and on a reload alike, whether or not its rate limits have been started.
#[test]
fn a_service_certificate_that_cannot_be_used_is_refused() {
    let service = ["127.0.0.1:1".to_owned()];
    let plain = limited(everything_config("127.0.0.1:1".parse().unwrap()), &service);
    let authority = Authority::new("workloads");
    let broken = edgerush_config::Certificate {
        chain: "not a certificate".to_owned(),
        key: "nor a key".to_owned(),
    };
    let unusable = service_tls(plain.clone(), &authority.pem(), POD_ID, broken);
    assert!(matches!(
        Proxy::new(compile(&unusable).unwrap(), NonZeroUsize::MIN),
        Err(ProxyError::RateLimitServiceTls(_))
    ));
    let proxy = Proxy::new(compile(&plain).unwrap(), NonZeroUsize::MIN).unwrap();
    assert!(matches!(
        proxy.reload(compile(&unusable).unwrap()),
        Err(ProxyError::RateLimitServiceTls(_))
    ));
}

/// Rate limits whose thread cannot be started refuse the config: at start, which the data
/// plane then cannot run, and on a reload, after which it runs on as it was, the thread
/// it had deciding its limits still, and the destinations it has kept. A reload before they
/// are started starts none; starting them starts the thread of the config running then,
/// once.
#[tokio::test]
async fn rate_limits_that_cannot_start_refuse_the_config() {
    use crate::ratelimit::REFUSE_START;

    let config = limited(
        everything_config("127.0.0.1:1".parse().unwrap()),
        &["127.0.0.1:1".to_owned()],
    );
    let proxy = Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap();
    let mut changed = config.clone();
    if let Some(service) = service_of(&mut changed) {
        service.cycle_ms = Some(20);
    }
    proxy.reload(compile(&changed).unwrap()).unwrap();
    assert!(proxy.hub().1.is_none(), "not started");

    REFUSE_START.with(|refuse| refuse.set(true));
    assert!(matches!(
        proxy.start_rate_limits(|| {}),
        Err(ProxyError::RateLimitThread(_))
    ));
    assert!(proxy.hub().1.is_none(), "refused");
    proxy.start_rate_limits(|| {}).unwrap();
    let running = hub_of(&proxy);
    let service = proxy.current.load().config.rate_limit_service().cloned();
    assert_eq!(
        service.map(|service| service.cycle),
        Some(Duration::from_millis(20))
    );
    let generation = proxy.current.load().generation;
    let destination = proxy.current.load().destinations.at(0, 0).cloned().unwrap();

    // Its upstream elsewhere too: a config taken in would retire where it is now.
    let moved = limited(
        everything_config("127.0.0.1:2".parse().unwrap()),
        &["127.0.0.1:1".to_owned()],
    );
    REFUSE_START.with(|refuse| refuse.set(true));
    assert!(matches!(
        proxy.reload(compile(&moved).unwrap()),
        Err(ProxyError::RateLimitThread(_))
    ));
    assert_eq!(
        proxy.current.load().generation,
        generation,
        "runs on as it was"
    );
    assert!(Arc::ptr_eq(&running, &hub_of(&proxy)), "its thread kept");
    assert!(!destination.is_retired(), "its destination kept");

    // Started already: nothing more is started, though it would be refused.
    REFUSE_START.with(|refuse| refuse.set(true));
    proxy.start_rate_limits(|| {}).unwrap();
    assert!(Arc::ptr_eq(&running, &hub_of(&proxy)));
    REFUSE_START.with(|refuse| refuse.set(false));

    proxy.reload(compile(&moved).unwrap()).unwrap();
    assert!(destination.is_retired(), "taken in, it retires");
}

/// A worker follows the thread a reload starts: its limiter is made afresh on the new one,
/// and the thread replaced, held by nothing then, ends.
#[tokio::test]
async fn a_worker_moves_to_the_thread_a_reload_starts() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let service = service().await;
            let (upstream, _) = counting_upstream().await;
            let mut config = limited(everything_config(upstream), &service);
            let proxy = Arc::new(started(&config, NonZeroUsize::MIN));
            let worker = Worker::with_deadlines(Arc::clone(&proxy), H1Limits::default(), SHORT);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _serving = serving(&worker, socket);
            let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;
            let first = hub_of(&proxy);
            let ended = first.ended();
            drop(first);
            for at in 0..2 {
                if at == 1 {
                    if let Some(service) = service_of(&mut config) {
                        service.cycle_ms = Some(20);
                    }
                    proxy.reload(compile(&config).unwrap()).unwrap();
                }
                send = within(send.ready()).await.unwrap();
                let request = Request::get("http://example.test/")
                    .version(Version::HTTP_2)
                    .body(())
                    .unwrap();
                let (response, _) = send.send_request(request, true).unwrap();
                let response = within(response).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK, "request {at}");
            }
            until(ended).await;
        })
        .await;
}

/// A request under a limit that comes before the data plane's rate limits are started is
/// refused as one they cannot decide, 503, never let through unlimited; once they are
/// started, the limit holds it.
#[tokio::test]
async fn a_limit_not_started_refuses_rather_than_admits() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let service = service().await;
            let (upstream, _) = counting_upstream().await;
            let config = limited(everything_config(upstream), &service);
            let proxy = Arc::new(Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap());
            let worker = Worker::with_deadlines(Arc::clone(&proxy), H1Limits::default(), SHORT);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _serving = serving(&worker, socket);
            let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;
            let mut statuses = Vec::new();
            for at in 0..15 {
                if at == 3 {
                    proxy.start_rate_limits(|| {}).unwrap();
                }
                send = within(send.ready()).await.unwrap();
                let request = Request::get("http://example.test/")
                    .version(Version::HTTP_2)
                    .body(())
                    .unwrap();
                let (response, _) = send.send_request(request, true).unwrap();
                let response = within(response).await.unwrap();
                statuses.push(response.status().as_u16());
            }
            assert_eq!(statuses[..3], [503; 3], "{statuses:?}");
            assert_eq!(tally(&statuses[3..]), (10, 2), "{statuses:?}");
            let scrape = worker.proxy().metrics();
            assert!(
                scrape.contains(r#"reason="rate_limit_unavailable"} 3"#),
                "{scrape}"
            );
        })
        .await;
}

/// A request still waiting on its process when the rate-limiting thread goes is told it is
/// unavailable, at once, rather than left waiting for an answer that cannot come; one made
/// after is too. Here the worker has no room to make keys, so it asks its process, held up
/// meanwhile, and the thread panics before it takes the ask.
#[tokio::test]
async fn an_ask_waiting_when_the_thread_goes_is_told_it_is_unavailable() {
    use crate::ratelimit::{Hub, Limited, Limiter, ToHub, Undecided};

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let config = limited(
                everything_config("127.0.0.1:9".parse().unwrap()),
                &["127.0.0.1:9".to_owned()],
            );
            let compiled = compile(&config).unwrap();
            let service = compiled.rate_limit_service().unwrap().clone();
            let (failed, failures) = told_failures();
            let failed = crate::ratelimit::Failed(Arc::new(failed));
            let hub = Hub::start(&service, 1, 1 << 20, Some(failed), None).unwrap();
            let limiter = Limiter::new(&service, Arc::clone(&hub), 0);
            limiter.set_most_made(0, 0);
            let rule = Arc::clone(&compiled.rules_of(0)[0]);
            let (release, stalled) = std::sync::mpsc::channel();
            hub.to.send(ToHub::Stall(stalled)).unwrap();
            hub.to.send(ToHub::Panic { in_exchange: false }).unwrap();
            let Limited::Later(waiting) =
                limiter.decide_all(&rule.limits, 0b1, requester("203.0.113.7"))
            else {
                panic!("not asked about");
            };
            release.send(()).unwrap();
            until(|| failures() > 0).await;
            assert_eq!(within(waiting.decided()).await, Err(Undecided::Unavailable));
            assert!(matches!(
                limiter.decide_all(&rule.limits, 0b1, requester("203.0.113.8")),
                Limited::Undecided(Undecided::Unavailable)
            ));
            limiter.stop();
        })
        .await;
}

/// A limiter of one worker that decides new clients itself, no service pod answering or
/// asked, with a rule under one limit of a single token, and its process's thread.
async fn one_token_limiter() -> (
    Rc<crate::ratelimit::Limiter>,
    Arc<edgerush_config::CompiledRule>,
    Arc<crate::ratelimit::Hub>,
) {
    let mut config = limited(
        everything_config("127.0.0.1:9".parse().unwrap()),
        &["127.0.0.1:9".to_owned()],
    );
    config.routes[0].rules[0].rate_limits = vec!["one".to_owned()];
    config.limits = Some(
        serde_saphyr::from_str(
            "limits:
  - { name: one, key: client, model: { bucket: { rate: 1/h, burst: 1 } } }
",
        )
        .unwrap(),
    );
    let compiled = compile(&config).unwrap();
    let service = compiled.rate_limit_service().unwrap().clone();
    let hub = crate::ratelimit::Hub::start(&service, 1, 1 << 20, None, None).unwrap();
    let limiter = crate::ratelimit::Limiter::new(&service, Arc::clone(&hub), 0);
    (limiter, Arc::clone(&compiled.rules_of(0)[0]), hub)
}

/// A worker makes a new client's key only with room for it — so many keys, and so many
/// bytes of what they hold, made and not yet taken in by its process — and asks its
/// process about the client without: here while its process is held up, the one key it
/// made still queued. The room comes back once the process takes the key in.
#[tokio::test]
async fn a_worker_makes_new_keys_only_with_room_and_asks_without() {
    use crate::ratelimit::{Limited, MOST_MADE, MOST_MADE_BYTES, ToHub};

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (limiter, rule, hub) = one_token_limiter().await;
            let decide = |client: &str| limiter.decide_all(&rule.limits, 0b1, requester(client));
            let (release, stalled) = std::sync::mpsc::channel();
            hub.to.send(ToHub::Stall(stalled)).unwrap();
            limiter.set_most_made(1, MOST_MADE_BYTES);
            assert!(matches!(decide("203.0.113.1"), Limited::Admit), "made");
            let Limited::Later(asked) = decide("203.0.113.2") else {
                panic!("made with no room");
            };
            release.send(()).unwrap();
            // The process released, it makes the key itself, from a full bucket.
            assert!(within(asked.decided()).await.unwrap().admitted);
            // The first key taken in: room again.
            within(async {
                let mut client = 3;
                while !matches!(decide(&format!("203.0.113.{client}")), Limited::Admit) {
                    client += 1;
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await;
            // Room for keys, none for their bytes.
            limiter.set_most_made(MOST_MADE, 1);
            assert!(
                matches!(decide("203.0.113.200"), Limited::Later(_)),
                "made with no room for its bytes"
            );
            limiter.stop();
        })
        .await;
}

/// A decision made in time but taken up once the request's time is up — its worker held up
/// meanwhile — is answered out of time: nothing goes on past its time to wait.
#[tokio::test]
async fn a_decision_taken_up_after_its_time_is_out_of_time() {
    use crate::ratelimit::{Limited, Undecided};

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (limiter, rule, release) = asking_limiter().await;
            limiter.set_wait(Duration::from_millis(100));
            let client = requester("203.0.113.1");
            let Limited::Later(later) = limiter.decide_all(&rule.limits, 0b1, client) else {
                panic!("not asked about");
            };
            // Its process decides it at once; its answer is there well before its time is up.
            release.send(()).unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            std::thread::sleep(Duration::from_millis(150));
            assert_eq!(
                later.decided().await.map(|d| d.admitted),
                Err(Undecided::Timeout)
            );
            limiter.stop();
        })
        .await;
}

/// An ask's wait is timed from when its worker asked to when its process took it: here
/// behind its process, held up, which the wait counts in, and none of the time before the
/// worker asked; the slowest is since the last scrape.
#[tokio::test]
async fn an_asks_wait_is_timed_from_when_its_worker_asked() {
    use crate::ratelimit::{Hub, Limited, Limiter, ToHub};

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let config = limited(
                everything_config("127.0.0.1:9".parse().unwrap()),
                &["127.0.0.1:9".to_owned()],
            );
            let compiled = compile(&config).unwrap();
            let service = compiled.rate_limit_service().unwrap().clone();
            let hub = Hub::start(&service, 1, 1 << 20, None, None).unwrap();
            let limiter = Limiter::new(&service, Arc::clone(&hub), 0);
            limiter.set_most_made(0, 0);
            limiter.set_wait(Duration::from_secs(60));
            let rule = Arc::clone(&compiled.rules_of(0)[0]);
            let (release, stalled) = std::sync::mpsc::channel();
            hub.to.send(ToHub::Stall(stalled)).unwrap();
            let held = Duration::from_millis(50);
            // Time before the ask that a wait timed from anything earlier would count.
            std::thread::sleep(held);
            let asked = Instant::now();
            let Limited::Later(waiting) =
                limiter.decide_all(&rule.limits, 0b1, requester("203.0.113.7"))
            else {
                panic!("not asked about");
            };
            std::thread::sleep(held);
            release.send(()).unwrap();
            assert!(within(waiting.decided()).await.unwrap().admitted);
            let at_most = u64::try_from(asked.elapsed().as_nanos()).unwrap();
            let measure = |scrape: &str, name: &str| -> u64 {
                let line = format!("edgerush_rate_limit_hub_{name} ");
                scrape
                    .lines()
                    .find_map(|l| l.strip_prefix(line.as_str()))
                    .and_then(|value| value.parse().ok())
                    .unwrap_or_else(|| panic!("no {name}: {scrape}"))
            };
            let scrape = hub.render_stats();
            let held = u64::try_from(held.as_nanos()).unwrap();
            assert_eq!(measure(&scrape, "asks_answered_total"), 1, "{scrape}");
            assert!(measure(&scrape, "ask_ns_total") >= held, "{scrape}");
            let most = measure(&scrape, "ask_ns_most");
            assert!((held..=at_most).contains(&most), "{at_most}: {scrape}");
            let again = hub.render_stats();
            assert_eq!(measure(&again, "ask_ns_most"), 0, "{again}");
            limiter.stop();
        })
        .await;
}

/// A limiter of one worker with no room to make keys, so that it asks its process about
/// every new client, and its process held up until the sender returned is told to go on —
/// so that each ask waits there until then, and is decided from a full bucket after —
/// with the rule it limits.
async fn asking_limiter() -> (
    Rc<crate::ratelimit::Limiter>,
    Arc<edgerush_config::CompiledRule>,
    std::sync::mpsc::Sender<()>,
) {
    let config = limited(
        everything_config("127.0.0.1:9".parse().unwrap()),
        &["127.0.0.1:9".to_owned()],
    );
    let compiled = compile(&config).unwrap();
    let service = compiled.rate_limit_service().unwrap().clone();
    let hub = crate::ratelimit::Hub::start(&service, 1, 1 << 20, None, None).unwrap();
    let limiter = crate::ratelimit::Limiter::new(&service, Arc::clone(&hub), 0);
    limiter.set_most_made(0, 0);
    let (release, stalled) = std::sync::mpsc::channel();
    hub.to
        .send(crate::ratelimit::ToHub::Stall(stalled))
        .unwrap();
    (limiter, Arc::clone(&compiled.rules_of(0)[0]), release)
}

/// A worker has so many places for requests waiting on its rate limits, asked about: past
/// them a request is answered full at once, never queued; a place is given back
/// once its ask is answered. Asks here wait on their process, held up.
#[tokio::test]
async fn a_worker_holds_no_more_requests_waiting_than_it_has_places() {
    use crate::ratelimit::{Limited, Undecided};

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (limiter, rule, release) = asking_limiter().await;
            limiter.set_most_waiting(2);
            let ask = |client: &str| limiter.decide_all(&rule.limits, 0b1, requester(client));
            let Limited::Later(first) = ask("203.0.113.1") else {
                panic!("not asked about");
            };
            let Limited::Later(second) = ask("203.0.113.2") else {
                panic!("not asked about");
            };
            assert!(matches!(
                ask("203.0.113.3"),
                Limited::Undecided(Undecided::Full)
            ));
            // The process goes on and decides them: admitted, and their places given back.
            release.send(()).unwrap();
            assert!(within(first.decided()).await.unwrap().admitted);
            assert!(within(second.decided()).await.unwrap().admitted);
            assert!(matches!(ask("203.0.113.4"), Limited::Later(_)));
            limiter.stop();
        })
        .await;
}

/// A place holds the bytes its request carries — its keys and its message — as well as a
/// place: a request whose bytes do not fit is answered full at once, however many places
/// are free, and the bytes come back with the place. Dry runs' bytes are their own too.
#[tokio::test]
async fn a_place_holds_its_requests_bytes_too() {
    use crate::ratelimit::{Limited, MOST_WAITING_BYTES, Undecided};

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (limiter, rule, release) = asking_limiter().await;
            let ask = |client: &str| limiter.decide_all(&rule.limits, 0b1, requester(client));
            let Limited::Later(first) = ask("203.0.113.1") else {
                panic!("not asked about");
            };
            // Room for the bytes of one such request alone.
            limiter.set_most_waiting_bytes(limiter.waiting_bytes());
            assert!(matches!(
                ask("203.0.113.2"),
                Limited::Undecided(Undecided::Full)
            ));
            limiter.set_most_dry_runs_waiting_bytes(1);
            assert!(matches!(
                limiter.decide_dry_run(&rule.limits, 0b1, requester("203.0.113.3")),
                Limited::Undecided(Undecided::Full)
            ));
            // Its ask answered: its bytes given back.
            release.send(()).unwrap();
            assert!(within(first.decided()).await.unwrap().admitted);
            assert!(matches!(ask("203.0.113.4"), Limited::Later(_)));
            limiter.set_most_waiting_bytes(MOST_WAITING_BYTES);
            limiter.stop();
        })
        .await;
}

/// Dry runs wait in places of their own: however many they fill, the limits that refuse
/// keep every one of theirs, and the other way about.
#[tokio::test]
async fn dry_runs_wait_in_places_of_their_own() {
    use crate::ratelimit::{Limited, Undecided};

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (limiter, rule, release) = asking_limiter().await;
            limiter.set_most_waiting(1);
            limiter.set_most_dry_runs_waiting(1);
            let ask = |client: &str| limiter.decide_all(&rule.limits, 0b1, requester(client));
            let dry_run =
                |client: &str| limiter.decide_dry_run(&rule.limits, 0b1, requester(client));
            let Limited::Later(dry) = dry_run("203.0.113.1") else {
                panic!("not asked about");
            };
            assert!(matches!(
                dry_run("203.0.113.2"),
                Limited::Undecided(Undecided::Full)
            ));
            let Limited::Later(enforced) = ask("203.0.113.3") else {
                panic!("a dry run took an enforced limit's place");
            };
            assert!(matches!(
                ask("203.0.113.4"),
                Limited::Undecided(Undecided::Full)
            ));
            assert!(matches!(
                dry_run("203.0.113.5"),
                Limited::Undecided(Undecided::Full)
            ));
            release.send(()).unwrap();
            assert!(within(dry.decided()).await.unwrap().admitted);
            assert!(within(enforced.decided()).await.unwrap().admitted);
            limiter.stop();
        })
        .await;
}

/// A request waits on its rate limits no longer than its time, wherever it waits — here on
/// its process, held up — and is then answered as out of time; its place is kept until the
/// ask is answered, though nothing waits for it any more, so that what is still queued is
/// within the places too.
#[tokio::test]
async fn a_request_out_of_time_is_answered_and_its_place_kept_until_its_ask_is() {
    use crate::ratelimit::{Limited, Undecided};

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (limiter, rule, release) = asking_limiter().await;
            limiter.set_most_waiting(1);
            limiter.set_wait(Duration::from_millis(50));
            let ask = |client: &str| limiter.decide_all(&rule.limits, 0b1, requester(client));
            let Limited::Later(first) = ask("203.0.113.1") else {
                panic!("not asked about");
            };
            let started = Instant::now();
            assert_eq!(within(first.decided()).await, Err(Undecided::Timeout));
            let waited = started.elapsed();
            assert!(
                waited < Duration::from_millis(250),
                "waited {waited:?}, as long as its ask"
            );
            // Its ask not yet answered: no place for another.
            assert!(matches!(
                ask("203.0.113.2"),
                Limited::Undecided(Undecided::Full)
            ));
            // Its ask answered: its place given back.
            release.send(()).unwrap();
            within(async {
                while matches!(ask("203.0.113.3"), Limited::Undecided(Undecided::Full)) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await;
            limiter.stop();
        })
        .await;
}

/// A request that goes while its ask waits on its process is left to settle, not taken
/// back: its place is held until the ask is answered, though nothing waits for it any
/// more, so that work its process still has is within the places too.
#[tokio::test]
async fn a_request_gone_keeps_its_place_while_its_ask_is_out() {
    use crate::ratelimit::{Limited, Undecided};

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (limiter, rule, release) = asking_limiter().await;
            limiter.set_most_waiting(1);
            let ask = |client: &str| limiter.decide_all(&rule.limits, 0b1, requester(client));
            let Limited::Later(first) = ask("203.0.113.1") else {
                panic!("not asked about");
            };
            // The request goes; its ask waits on its process.
            drop(first);
            assert!(matches!(
                ask("203.0.113.2"),
                Limited::Undecided(Undecided::Full)
            ));
            // Its ask answered: its place given back.
            release.send(()).unwrap();
            within(async {
                while matches!(ask("203.0.113.3"), Limited::Undecided(Undecided::Full)) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await;
            limiter.stop();
        })
        .await;
}

/// An ask its process takes once its time is up is answered as out of time, undecided; one
/// whose request has gone is let go, its place given back and nothing told, and counted:
/// neither is decided, or charged, so neither is reported to a service pod.
#[tokio::test]
async fn an_ask_gone_or_out_of_time_when_taken_is_not_asked_of_the_service() {
    use crate::ratelimit::{FromHub, Hub, ToHub, Undecided};
    use edgerush_ratelimit::service::Contract;
    use std::num::NonZeroU64;

    let service = service().await;
    let compiled = edgerush_config::CompiledRateLimitService {
        addresses: service,
        key_secret: KeySecret::parse(SECRET).unwrap(),
        // A cycle longer than the test: nothing is reported in it.
        cycle: Duration::from_secs(60),
        max_key_bytes: Some(1 << 20),
        schedule_keys: false,
        tls: None,
    };
    let hub = Hub::start(&compiled, 1, 1 << 20, None, None).unwrap();
    let (answers, mut answered) = tokio::sync::mpsc::unbounded_channel();
    hub.to.send(ToHub::Join { worker: 0, answers }).unwrap();
    told_the_table(&hub).await;
    let before = exchanges(&hub);
    let ask = |id: u64, until: u64, decided| ToHub::Ask {
        worker: 0,
        id,
        keys: vec![(
            format!("cold-{id}").into_bytes().into(),
            Contract {
                limit: NonZeroU64::new(10).unwrap(),
                window: NonZeroU64::new(3_600_000_000_000).unwrap(),
                burst: NonZeroU64::new(10).unwrap(),
            },
        )],
        sent: 0,
        until,
        decided,
    };
    // Out of time, its request still waiting for it: told so.
    let (decided, waits) = tokio::sync::oneshot::channel();
    hub.to.send(ask(7, 0, decided)).unwrap();
    let FromHub {
        id, to, undecided, ..
    } = within(answered.recv()).await.unwrap();
    assert_eq!((id, undecided), (7, Some(Undecided::Timeout)));
    assert!(to.is_some(), "not told where to go");
    drop(waits);
    // Its request gone, with time left: let go, nowhere to go.
    let (decided, waits) = tokio::sync::oneshot::channel();
    drop(waits);
    hub.to.send(ask(8, u64::MAX, decided)).unwrap();
    let FromHub { id, to, .. } = within(answered.recv()).await.unwrap();
    assert_eq!(id, 8);
    assert!(to.is_none(), "a request gone was decided");
    assert!(
        hub.render_stats()
            .contains("edgerush_rate_limit_hub_asks_abandoned_total 1\n"),
        "{}",
        hub.render_stats()
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(exchanges(&hub), before, "decided and reported all the same");
}

/// What a rate-limiting thread tells if it fails, counted.
fn told_failures() -> (
    impl Fn() + Send + Sync + 'static,
    impl Fn() -> usize + 'static,
) {
    let failures = Arc::new(AtomicUsize::new(0));
    let counting = Arc::clone(&failures);
    (
        move || {
            counting.fetch_add(1, Ordering::Relaxed);
        },
        move || failures.load(Ordering::Relaxed),
    )
}

/// Until `done`, looking every few milliseconds.
async fn until(done: impl Fn() -> bool) {
    within(async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

/// The data plane's rate-limiting thread is watched (03 §2): one that panics tells what the
/// data plane was given to call; one that a reload replaced ends without telling it, though
/// an exchange of its is still in flight.
#[tokio::test]
async fn a_rate_limiting_thread_that_panics_is_told_and_one_replaced_is_not() {
    use crate::ratelimit::ToHub;
    use edgerush_ratelimit::service::Contract;
    use std::num::NonZeroU64;

    let hold = Arc::new(Mutex::new(None));
    let pods = held_service(&hold, None).await;
    let mut config = limited(everything_config("127.0.0.1:1".parse().unwrap()), &pods);
    // A new key asked about, decided by the process and reported next cycle: an exchange.
    let proxy = Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap();
    let (failed, failures) = told_failures();
    proxy.start_rate_limits(failed).unwrap();
    let first = hub_of(&proxy);
    let ended = first.ended();
    let (answers, _answered) = tokio::sync::mpsc::unbounded_channel();
    first.to.send(ToHub::Join { worker: 0, answers }).unwrap();
    // Told the table, then every answer held back past the replacing.
    told_the_table(&first).await;
    *hold.lock().unwrap() = Some(Instant::now() + Duration::from_secs(60));
    let before = exchanges(&first);
    let (decided, _waits) = tokio::sync::oneshot::channel();
    first
        .to
        .send(ToHub::Ask {
            worker: 0,
            id: 0,
            keys: vec![(
                b"cold".as_slice().into(),
                Contract {
                    limit: NonZeroU64::new(10).unwrap(),
                    window: NonZeroU64::new(3_600_000_000_000).unwrap(),
                    burst: NonZeroU64::new(10).unwrap(),
                },
            )],
            sent: 0,
            until: u64::MAX,
            decided,
        })
        .unwrap();
    until(|| exchanges(&first) > before).await;
    if let Some(service) = service_of(&mut config) {
        service.cycle_ms = Some(20);
    }
    proxy.reload(compile(&config).unwrap()).unwrap();
    let second = hub_of(&proxy);
    drop(first);
    until(ended).await;
    assert_eq!(failures(), 0, "the replaced thread told");

    second.to.send(ToHub::Panic { in_exchange: false }).unwrap();
    until(|| failures() > 0).await;
    assert_eq!(failures(), 1);
}

/// A thread whose exchanges are answered tells nothing; one that panicked, or whose
/// exchange's task did, tells once: once it has ended, its handles let go of, it has told
/// nothing more.
#[tokio::test]
async fn a_failed_rate_limiting_thread_tells_once() {
    use crate::ratelimit::{Hub, ToHub};
    use edgerush_ratelimit::service::Contract;
    use std::num::NonZeroU64;

    let pods = service().await;
    for in_exchange in [false, true] {
        let compiled = edgerush_config::CompiledRateLimitService {
            addresses: pods.clone(),
            key_secret: KeySecret::parse(SECRET).unwrap(),
            cycle: Duration::from_millis(10),
            max_key_bytes: Some(1 << 20),
            schedule_keys: false,
            tls: None,
        };
        let (failed, failures) = told_failures();
        let failed = crate::ratelimit::Failed(Arc::new(failed));
        let hub = Hub::start(&compiled, 1, 1 << 20, Some(failed), None).unwrap();
        let ended = hub.ended();
        let (answers, mut answered) = tokio::sync::mpsc::unbounded_channel();
        hub.to.send(ToHub::Join { worker: 0, answers }).unwrap();
        let contract = Contract {
            limit: NonZeroU64::new(10).unwrap(),
            window: NonZeroU64::new(3_600_000_000_000).unwrap(),
            burst: NonZeroU64::new(10).unwrap(),
        };
        // Each decision waited for, as a request there still waits for its own.
        let waiting = RefCell::new(Vec::new());
        let ask = |id: u64| {
            let (decided, waits) = tokio::sync::oneshot::channel();
            waiting.borrow_mut().push(waits);
            ToHub::Ask {
                worker: 0,
                id,
                keys: vec![(format!("cold-{id}").into_bytes().into(), contract)],
                sent: 0,
                until: u64::MAX,
                decided,
            }
        };
        // A new key asked about, decided by the process and reported next cycle: an
        // exchange.
        hub.to.send(ask(0)).unwrap();
        assert!(within(answered.recv()).await.unwrap().admitted);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(failures(), 0, "an exchange answered");

        hub.to.send(ToHub::Panic { in_exchange }).unwrap();
        // Not taken once the thread itself has panicked.
        let _gone = hub.to.send(ask(1));
        until(|| failures() > 0).await;
        drop(hub);
        until(ended).await;
        assert_eq!(failures(), 1, "in an exchange: {in_exchange}");
    }
}

/// Two workers of one data plane sharing as `sharing` sets the service, a client with a
/// connection to each.
async fn two_workers_share_a_clients_bucket(
    sharing: impl Fn(&mut edgerush_config::RateLimitService),
) {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let service = service().await;
            let (upstream, _) = counting_upstream().await;
            let mut config = limited(everything_config(upstream), &service);
            if let Some(service) = service_of(&mut config) {
                sharing(service);
            }
            let workers = NonZeroUsize::new(2).unwrap();
            let proxy = Arc::new(started(&config, workers));
            let limits = H1Limits {
                sweep: Duration::from_millis(20),
                ..H1Limits::default()
            };
            let mut sends = Vec::new();
            for position in 0..2 {
                let worker = Worker::made(Arc::clone(&proxy), limits, SHORT, position, None);
                let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let front = socket.local_addr().unwrap();
                let _maintained = tokio::task::spawn_local(Rc::clone(&worker).maintain());
                let _serving = tokio::task::spawn_local(Rc::clone(&worker).serve(0, socket));
                sends.push(h2_library_client(front, &::h2::client::Builder::new()).await);
            }
            let mut statuses = Vec::new();
            for _ in 0..16 {
                let send = sends.remove(0);
                let mut send = within(send.ready()).await.unwrap();
                let request = Request::get("http://example.test/")
                    .version(Version::HTTP_2)
                    .body(())
                    .unwrap();
                let (response, _) = send.send_request(request, true).unwrap();
                let response = within(response).await.unwrap();
                if response.status() == StatusCode::TOO_MANY_REQUESTS {
                    comes_back(response.headers());
                }
                statuses.push(response.status().as_u16());
                sends.push(send);
                // The workers sync every millisecond: a few between requests, as a client's
                // come over a network.
                tokio::time::sleep(Duration::from_millis(3)).await;
            }
            assert_eq!(tally(&statuses), (10, 6), "{statuses:?}");
            let deadline = Instant::now() + Duration::from_secs(5);
            let scrape = loop {
                let scrape = proxy.metrics();
                if scrape.contains("edgerush_rate_limit_keys 1\n") || Instant::now() > deadline {
                    break scrape;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            };
            assert!(scrape.contains("edgerush_rate_limit_keys 1\n"), "{scrape}");
        })
        .await;
}

/// A dry run never refuses: beside a limit that does, the requests that one admits all go
/// on, the dry run charged for those it has room for and counting the rest
/// `dry_run_refused`; the 429s name the limit that refused alone.
#[tokio::test]
async fn a_dry_run_counts_what_it_would_refuse_and_refuses_nothing() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let service = service().await;
            let (upstream, _) = counting_upstream().await;
            let mut config = limited(everything_config(upstream), &service);
            config.routes[0].rules[0].rate_limits =
                vec!["per-client".to_owned(), "trial".to_owned()];
            config.limits = Some(
                serde_saphyr::from_str(
                    "limits:
  - { name: per-client, key: client, model: { bucket: { rate: 10/h, burst: 10 } } }
  - { name: trial, key: client, model: { bucket: { rate: 4/h, burst: 4 } }, dry_run: true }
",
                )
                .unwrap(),
            );
            let proxy = started(&config, NonZeroUsize::MIN);
            let worker = Worker::with_deadlines(Arc::new(proxy), H1Limits::default(), SHORT);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _serving = serving(&worker, socket);
            let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;
            let mut statuses = Vec::new();
            for _ in 0..12 {
                send = within(send.ready()).await.unwrap();
                let request = Request::get("http://example.test/")
                    .version(Version::HTTP_2)
                    .body(())
                    .unwrap();
                let (response, _) = send.send_request(request, true).unwrap();
                let response = within(response).await.unwrap();
                if response.status() == StatusCode::TOO_MANY_REQUESTS {
                    comes_back(response.headers());
                }
                statuses.push(response.status().as_u16());
            }
            assert_eq!(tally(&statuses), (10, 2), "{statuses:?}");
            // A dry run asked about a cold key is counted when the answer comes.
            let line = |limit: &str, outcome: &str, count: u64| {
                format!("edgerush_rate_limit_decisions_total{{limit=\"{limit}\",outcome=\"{outcome}\"}} {count}\n")
            };
            let deadline = Instant::now() + Duration::from_secs(5);
            let scrape = loop {
                let scrape = worker.proxy().metrics();
                if scrape.contains(&line("trial", "dry_run_refused", 6)) || Instant::now() > deadline {
                    break scrape;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            };
            for expected in [
                line("per-client", "admitted", 10),
                line("per-client", "refused", 2),
                line("trial", "admitted", 4),
                line("trial", "refused", 0),
                line("trial", "dry_run_refused", 6),
            ] {
                assert!(scrape.contains(&expected), "{expected}{scrape}");
            }
            assert!(scrape.contains(&line("trial", "dry_run_uncounted", 0)), "{scrape}");
            for outcome in ["dry_run_refused", "dry_run_uncounted"] {
                assert!(
                    !scrape.contains(&format!("limit=\"per-client\",outcome=\"{outcome}\"")),
                    "{scrape}"
                );
            }
        })
        .await;
}

/// A dry run its rate limits cannot decide — here, before they are started — lets the
/// request go on as ever, and counts it `dry_run_uncounted`, neither admitted nor refused.
#[tokio::test]
async fn a_dry_run_not_decided_lets_the_request_go_on_and_says_so() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let service = service().await;
            let (upstream, _) = counting_upstream().await;
            let mut config = limited(everything_config(upstream), &service);
            config.routes[0].rules[0].rate_limits = vec!["trial".to_owned()];
            config.limits = Some(
                serde_saphyr::from_str(
                    "limits:
  - { name: trial, key: client, model: { bucket: { rate: 4/h, burst: 4 } }, dry_run: true }
",
                )
                .unwrap(),
            );
            let proxy = Arc::new(Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap());
            let worker = Worker::with_deadlines(Arc::clone(&proxy), H1Limits::default(), SHORT);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _serving = serving(&worker, socket);
            let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;
            let mut statuses = Vec::new();
            for _ in 0..3 {
                send = within(send.ready()).await.unwrap();
                let request = Request::get("http://example.test/")
                    .version(Version::HTTP_2)
                    .body(())
                    .unwrap();
                let (response, _) = send.send_request(request, true).unwrap();
                let response = within(response).await.unwrap();
                statuses.push(response.status().as_u16());
            }
            assert_eq!(statuses, [200; 3]);
            let line = |outcome: &str, count: u64| {
                format!("edgerush_rate_limit_decisions_total{{limit=\"trial\",outcome=\"{outcome}\"}} {count}\n")
            };
            let scrape = worker.proxy().metrics();
            for expected in [
                line("admitted", 0),
                line("dry_run_refused", 0),
                line("dry_run_uncounted", 3),
            ] {
                assert!(scrape.contains(&expected), "{expected}{scrape}");
            }
        })
        .await;
}

/// The scrape shows what the keys hold against the data plane's bound; a bound too small to
/// keep any key evicts each once its requests are over; and the bound is the process's,
/// its keys held once for all its workers: one and a half keys' worth on two workers keeps
/// the one key. A bound a reload sets before any request is held to as one set at start.
#[tokio::test]
async fn the_keys_held_are_shown_and_kept_within_their_bound() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let service = service().await;
            let (upstream, _) = counting_upstream().await;
            // What the one key holds, as the first case's scrape says.
            let mut one_key = 0;
            for (case, workers, held) in [(0, 1, true), (1, 1, false), (2, 2, true), (3, 1, false)]
            {
                let max = match case {
                    0 => None,
                    1 | 3 => Some(1),
                    _ => Some(one_key * 3 / 2),
                };
                let mut config = limited(everything_config(upstream), &service);
                let workers = NonZeroUsize::new(workers).unwrap();
                let proxy = if case == 3 {
                    let proxy = started(&config, workers);
                    if let Some(limiting) = &mut config.rate_limiting {
                        limiting.max_key_bytes = max;
                    }
                    proxy.reload(compile(&config).unwrap()).unwrap();
                    proxy
                } else {
                    if let Some(limiting) = &mut config.rate_limiting {
                        limiting.max_key_bytes = max;
                    }
                    started(&config, workers)
                };
                // Swept often: the sweep is what says what the keys hold.
                let limits = H1Limits {
                    sweep: Duration::from_millis(20),
                    ..H1Limits::default()
                };
                let worker = Worker::with_deadlines(Arc::new(proxy), limits, SHORT);
                let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let front = socket.local_addr().unwrap();
                let _maintained = tokio::task::spawn_local(Rc::clone(&worker).maintain());
                let _serving = tokio::task::spawn_local(Rc::clone(&worker).serve(0, socket));
                let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;
                for _ in 0..3 {
                    send = within(send.ready()).await.unwrap();
                    let request = Request::get("http://example.test/")
                        .version(Version::HTTP_2)
                        .body(())
                        .unwrap();
                    let (response, _) = send.send_request(request, true).unwrap();
                    within(response).await.unwrap();
                }
                let sample = |scrape: &str, name: &str| -> u64 {
                    scrape
                        .lines()
                        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(0)
                };
                // Held: the one key, never evicted. Bounded below one key: none held, and
                // evicted at least once — a slow run may evict it between the requests and
                // make it again.
                let wanted = |scrape: &str| {
                    let keys = sample(scrape, "edgerush_rate_limit_keys");
                    let evicted = sample(scrape, "edgerush_rate_limit_keys_evicted_total");
                    if held {
                        keys == 1 && evicted == 0
                    } else {
                        keys == 0 && evicted >= 1
                    }
                };
                let deadline = Instant::now() + Duration::from_secs(5);
                let scrape = loop {
                    let scrape = worker.proxy().metrics();
                    if wanted(&scrape) || Instant::now() > deadline {
                        break scrape;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                };
                assert!(wanted(&scrape), "{scrape}");
                let bound = format!(
                    "edgerush_rate_limit_max_key_bytes {}\n",
                    max.unwrap_or(256 << 20)
                );
                assert!(scrape.contains(&bound), "{bound}{scrape}");
                if case == 0 {
                    one_key = sample(&scrape, "edgerush_rate_limit_key_bytes");
                    assert!(one_key > 0, "{scrape}");
                }
            }
        })
        .await;
}

/// What a reload does to a client's spent bucket, by what it changed (06 §2, #690): an edit
/// elsewhere, or of what the keys may hold, keeps it; so does a change of the limit's
/// numbers, which carries over what the client used — lowered, the next request is still
/// refused; raised, the room it gives comes within a cycle; a change of its condition or its
/// name starts it afresh.
#[tokio::test]
async fn a_reload_carries_a_limits_count_and_starts_a_changed_one_afresh() {
    let mut cases = reloads(false);
    cases.extend([
        Reload {
            what: "a limit added that no rule names",
            before: BUCKET_PER_CLIENT,
            steps: vec![(
                Box::new(|config: &mut Config| {
                    config.limits = Some(serde_saphyr::from_str(&format!(
                        "limits:\n  - {BUCKET_PER_CLIENT}\n  - {{ name: other, key: client, model: {{ bucket: {{ rate: 1/s, burst: 1 }} }} }}\n"
                    )).unwrap());
                }),
                429,
            )],
        },
        Reload {
            what: "what the keys may hold",
            before: BUCKET_PER_CLIENT,
            steps: vec![(
                Box::new(|config: &mut Config| {
                    if let Some(limiting) = &mut config.rate_limiting {
                        limiting.max_key_bytes = Some(128 << 20);
                    }
                }),
                429,
            )],
        },
    ]);
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            for Reload {
                what,
                before,
                steps,
            } in cases
            {
                // Pods of its own: another case's spent bucket is held there for the client.
                let service = service().await;
                let mut config = limited(everything_config(upstream), &service);
                under(&mut config, before);
                let proxy = started(&config, NonZeroUsize::MIN);
                let worker = Worker::with_deadlines(Arc::new(proxy), H1Limits::default(), SHORT);
                let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let front = socket.local_addr().unwrap();
                let _serving = serving(&worker, socket);
                let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;
                let ask = async |send: ::h2::client::SendRequest<bytes::Bytes>| {
                    let mut send = within(send.ready()).await.unwrap();
                    let request = Request::get("http://example.test/")
                        .version(Version::HTTP_2)
                        .body(())
                        .unwrap();
                    let (response, _) = send.send_request(request, true).unwrap();
                    (send, within(response).await.unwrap().status().as_u16())
                };
                // The bucket spent: requests until one is refused. A loaded machine may have
                // an ask given up and its request counted twice, refusing one within the ten
                // (06 §4); what is under test is the spent bucket, not how it was spent.
                let mut statuses = Vec::new();
                while !statuses.contains(&429) && statuses.len() < 20 {
                    let status;
                    (send, status) = ask(send).await;
                    statuses.push(status);
                }
                let (admitted, refused) = tally(&statuses);
                assert!(
                    (9..=10).contains(&admitted) && refused == 1,
                    "{what}: {statuses:?}"
                );
                let mut reloaded = config.clone();
                for (step, (change, after)) in steps.into_iter().enumerate() {
                    change(&mut reloaded);
                    worker.proxy().reload(compile(&reloaded).unwrap()).unwrap();
                    let mut status;
                    (send, status) = ask(send).await;
                    // Room a change gives is the copy's from its next cycle at the latest: the
                    // cycle's share of it was set under the old numbers (06 §2). A refusal
                    // charges nothing.
                    let deadline = Instant::now() + Duration::from_millis(500);
                    while status != after && after == 200 && Instant::now() < deadline {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        (send, status) = ask(send).await;
                    }
                    assert_eq!(status, after, "after a reload that changed {what}, {step}");
                }
            }
        })
        .await;
}

/// Each limit counts what it decided: a request admitted under every limit it was under, a
/// refusal under the limits that were out of room alone, gRPC calls too. A config with no
/// limit shows none.
#[tokio::test]
async fn each_limit_counts_what_it_admitted_and_refused() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let service = service().await;
            let (upstream, _) = counting_upstream().await;
            let quiet = everything_config(upstream);
            let proxy = started(&quiet, NonZeroUsize::MIN);
            assert!(!proxy.metrics().contains("edgerush_rate_limit"));
            let mut config = limited(everything_config(upstream), &service);
            config.routes[0].rules[0].rate_limits =
                vec!["per-client".to_owned(), "wide".to_owned()];
            config.limits = Some(
                serde_saphyr::from_str(
                    "limits:
  - { name: per-client, key: client, model: { bucket: { rate: 10/h, burst: 10 } } }
  - { name: wide, key: client, model: { bucket: { rate: 100/h, burst: 100 } } }
  - { name: unused, key: client, model: { bucket: { rate: 1/h, burst: 1 } } }
",
                )
                .unwrap(),
            );
            let proxy = started(&config, NonZeroUsize::MIN);
            let worker = Worker::with_deadlines(Arc::new(proxy), H1Limits::default(), SHORT);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _serving = serving(&worker, socket);
            let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;
            for _ in 0..12 {
                send = within(send.ready()).await.unwrap();
                let request = Request::get("http://example.test/")
                    .version(Version::HTTP_2)
                    .body(())
                    .unwrap();
                let (response, _) = send.send_request(request, true).unwrap();
                within(response).await.unwrap();
            }
            send = within(send.ready()).await.unwrap();
            let (answer, _) = send.send_request(grpc_call("/", None), true).unwrap();
            assert_eq!(within(answer).await.unwrap().headers()["grpc-status"], "8");
            let scrape = worker.proxy().metrics();
            for line in [
                "edgerush_rate_limit_decisions_total{limit=\"per-client\",outcome=\"admitted\"} 10
",
                "edgerush_rate_limit_decisions_total{limit=\"per-client\",outcome=\"refused\"} 3
",
                "edgerush_rate_limit_decisions_total{limit=\"wide\",outcome=\"admitted\"} 10
",
                "edgerush_rate_limit_decisions_total{limit=\"wide\",outcome=\"refused\"} 0
",
                "edgerush_rate_limit_decisions_total{limit=\"unused\",outcome=\"admitted\"} 0
",
            ] {
                assert!(scrape.contains(line), "{line}{scrape}");
            }
        })
        .await;
}

/// Fifteen requests over HTTP/3 from one client, on one connection: ten admitted, the
/// rest refused 429.
#[tokio::test]
async fn http3_requests_are_held_to_their_limit() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use crate::downstream::h3::testing::Client as H3Client;
            let service = service().await;
            let (upstream, _) = counting_upstream().await;
            let http3 = edgerush_config::Http3 {
                alt_svc_max_age: 60,
                force_retry: false,
            };
            let config = limited(h3_config(upstream, http3), &service);
            let (front, _) = serving_h3(&config).await;
            let mut client = H3Client::connect(front, "a.test").await;
            let mut statuses = Vec::new();
            for _ in 0..15 {
                let answer = client.get("a.test", "/").await;
                let status = answer.final_status().and_then(|s| s.parse().ok());
                statuses.push(status.unwrap_or(0));
            }
            assert_eq!(tally(&statuses), (10, 5), "{statuses:?}");
        })
        .await;
}

/// A refusal a service pod decided is put down to the limits the pod said refused it, by
/// their keys' positions, whatever the worker's copies show: here they know nothing of
/// either key.
#[tokio::test]
async fn a_refusal_is_put_down_to_the_limits_the_pod_named() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut config = limited(
                everything_config("127.0.0.1:9".parse().unwrap()),
                &["127.0.0.1:9".to_owned()],
            );
            config.routes[0].rules[0].rate_limits =
                vec!["per-client".to_owned(), "wide".to_owned()];
            config.limits = Some(
                serde_saphyr::from_str(
                    "limits:
  - { name: per-client, key: client, model: { bucket: { rate: 10/h, burst: 10 } } }
  - { name: wide, key: client, model: { bucket: { rate: 100/h, burst: 100 } } }
",
                )
                .unwrap(),
            );
            let compiled = compile(&config).unwrap();
            let service = compiled.rate_limit_service().unwrap().clone();
            let hub = crate::ratelimit::Hub::start(&service, 1, u64::MAX, None, None).unwrap();
            let limiter = crate::ratelimit::Limiter::new(&service, hub, 0);
            let rule = Arc::clone(&compiled.rules_of(0)[0]);
            let client = requester("203.0.113.7");
            let told = [(1, 5_000_000_000)];
            let refusal = limiter.refusal(&rule.limits, 0b11, client, &told);
            assert_eq!(refusal.by, 0b10, "wide, the second");
            let (limit, wait) = refusal.longest.unwrap();
            assert_eq!(limit.name, "wide");
            assert_eq!(wait, Duration::from_secs(5));
            let unsaid = limiter.refusal(&rule.limits, 0b11, client, &[]);
            assert_eq!(unsaid.by, 0, "the entries know nothing");
            limiter.stop();
        })
        .await;
}

#[tokio::test]
async fn a_sweep_releases_the_async_and_local_stores_without_another_request() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            let mut config = limited(everything_config(upstream), &["127.0.0.1:9".to_owned()]);
            let proxy = Arc::new(started(&config, NonZeroUsize::MIN));
            let worker = Worker::with_deadlines(Arc::clone(&proxy), H1Limits::default(), SHORT);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _serving = serving(&worker, socket);
            let get = super::external_auth::get("/", "");
            let ended = hub_of(&proxy).ended();
            assert!(h1_answer(front, &get).await.starts_with("HTTP/1.1 200 "));
            until(|| {
                worker.look_over();
                proxy.metrics().contains("edgerush_rate_limit_keys 1\n")
            })
            .await;

            config.rate_limiting = Some(serde_saphyr::from_str("{ mode: local }").unwrap());
            proxy.reload(compile(&config).unwrap()).unwrap();
            worker.look_over();
            assert!(proxy.metrics().contains("edgerush_rate_limit_keys 0\n"));
            until(ended).await;
            let keys = Arc::downgrade(&proxy.local_limits().1.unwrap());
            assert!(h1_answer(front, &get).await.starts_with("HTTP/1.1 200 "));
            until(|| {
                worker.look_over();
                proxy.metrics().contains("edgerush_rate_limit_keys 1\n")
            })
            .await;

            proxy.reload(compile(&unlimited(config)).unwrap()).unwrap();
            worker.look_over();
            assert!(keys.upgrade().is_none(), "worker kept the local process");
        })
        .await;
}

/// The old hub has accepted an ask. The next request makes a limiter on
/// another hub before the first hub is allowed to answer.
#[tokio::test]
async fn replacing_the_hub_lets_an_outstanding_ask_finish() {
    replace_while_waiting(false).await;
}

#[tokio::test]
async fn replacing_the_hub_lets_an_outstanding_dry_run_finish() {
    replace_while_waiting(true).await;
}

async fn replace_while_waiting(dry_run: bool) {
    use crate::ratelimit::{Limiter, ToHub};
    tokio::task::LocalSet::new()
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            let mut config = limited(everything_config(upstream), &["127.0.0.1:9".to_owned()]);
            config.limits.as_mut().unwrap().limits[0].dry_run = dry_run;
            let proxy = Arc::new(started(&config, NonZeroUsize::MIN));
            let worker = Worker::with_deadlines(Arc::clone(&proxy), H1Limits::default(), SHORT);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _serving = serving(&worker, socket);
            let (snapshot, hub) = proxy.hub();
            let hub = hub.unwrap();
            let ended = hub.ended();
            let limiter = Limiter::new(
                snapshot.config.rate_limit_service().unwrap(),
                Arc::clone(&hub),
                0,
            );
            limiter.set_most_made(0, 0);
            limiter.set_wait(Duration::from_secs(3));
            *worker.limiter.borrow_mut() = Some((
                snapshot.generation,
                Rc::new(crate::serve::respond::Limiting::Asynchronous(Rc::clone(
                    &limiter,
                ))),
            ));
            let (release, stalled) = std::sync::mpsc::channel();
            hub.to.send(ToHub::Stall(stalled)).unwrap();
            drop((hub, snapshot));
            let first = tokio::task::spawn_local(async move {
                h1_answer(front, &super::external_auth::get("/", "")).await
            });
            if dry_run {
                // The response finishes while its decision is still pending.
                until(|| first.is_finished()).await;
            } else {
                until(|| limiter.waiting_bytes() > 0).await;
            }
            drop(limiter);
            service_of(&mut config).unwrap().cycle_ms = Some(20);
            proxy.reload(compile(&config).unwrap()).unwrap();
            let second = h1_answer(front, &super::external_auth::get("/", "")).await;
            assert!(second.starts_with("HTTP/1.1 200 "), "{second}");
            release.send(()).unwrap();
            let first = within(first).await.unwrap();
            assert!(first.starts_with("HTTP/1.1 200 "), "{first}");
            until(ended).await;
            if dry_run {
                let scrape = proxy.metrics();
                assert!(
                    scrape.contains("limit=\"per-client\",outcome=\"admitted\"} 2\n"),
                    "{scrape}"
                );
                assert!(
                    scrape.contains("limit=\"per-client\",outcome=\"dry_run_uncounted\"} 0\n"),
                    "{scrape}"
                );
            }
        })
        .await;
}
