//! The rate limits route rules are under, in the synchronous mode (06 §4): every request
//! asked of its keys' owners, the store's pods (`edgerush_ratelimit_service::cluster`) on real
//! sockets, formed in-process as the bench's example program forms them.

use super::*;
use edgerush_certificates::testing::Authority;
use edgerush_cluster::{Config as StoreConfig, Table};
use edgerush_config::KeySecret;
use edgerush_ratelimit_service::cluster::forming::Forming;
use edgerush_ratelimit_service::cluster::link::Dial;
use edgerush_ratelimit_service::cluster::plane::{Answer, Plane, Rule, Told};
use edgerush_ratelimit_service::cluster::pod::{StorePod, StoreServer, decide_stream};
use edgerush_ratelimit_service::secure;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::AtomicUsize;
use tokio::task::JoinHandle;
use tonic::transport::server::TcpIncoming;

/// The secret the tests' data planes hash their keys under, as their config says it.
const SECRET: &str = "00112233445566778899aabbccddeeff";

/// Few shards, so that the tests find keys of every pod.
fn store_config() -> StoreConfig {
    StoreConfig {
        shards: 16,
        ..StoreConfig::defaults()
    }
}

/// The same, slow to take a pod out: a pod stopped keeps its shards for a minute, its keys out
/// of reach rather than moved to another.
fn holding_config() -> StoreConfig {
    StoreConfig {
        silence: 60_000_000_000,
        ..store_config()
    }
}

/// A store pod serving on a socket of its own, and where it is reached, as it gives it.
struct ServedPod {
    pod: StorePod,
    server: JoinHandle<()>,
    address: String,
}

/// Store pods and the `Forming` that formed them, both stopped once dropped.
struct Store {
    pods: Vec<ServedPod>,
    forming: JoinHandle<()>,
}

impl Drop for Store {
    fn drop(&mut self) {
        self.forming.abort();
        for pod in &self.pods {
            pod.server.abort();
        }
    }
}

/// A naming file of the scratch directory's, apart from every other test's, and empty: the
/// directory is named by the process's ID, which an earlier process may have had and left a
/// naming under, and `Forming` would take that naming up as its own.
fn naming_file() -> std::path::PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let directory =
        std::env::temp_dir().join(format!("edgerush-sync-limits-{}", std::process::id()));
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

impl Store {
    /// Pods served on `listeners`, each giving the address beside its listener — its own, or a
    /// relay's in front of it — with `config`, forwarding as the service's binary has them,
    /// each seeded with the others as the bench's pods are, and formed into one cluster by
    /// `Forming` at those addresses; once every pod is ready on one table. Served plain, or
    /// with `tls`'s, which `Forming` dials as the controller.
    async fn formed(
        listeners: Vec<(TcpListener, String)>,
        config: &StoreConfig,
        tls: Option<SecuredPods>,
    ) -> Self {
        let dial = tls.as_ref().map_or(Dial::Plain, |secured| {
            Dial::Secured(tokio::sync::watch::channel(secured.tls.connector().clone()).1)
        });
        let forming_dial = tls
            .as_ref()
            .map_or(Dial::Plain, |secured| secured.forming.clone());
        let serving = tls.map(|secured| tokio::sync::watch::channel(Arc::new(secured.tls)).1);
        let all: Vec<String> = listeners
            .iter()
            .map(|(_, address)| address.clone())
            .collect();
        let mut pods = Vec::new();
        for (id, (listener, address)) in (1..).zip(listeners) {
            let pod = StorePod::spawn(
                id,
                address.clone(),
                *config,
                dial.clone(),
                seeds(&all, &address),
            )
            .unwrap();
            pod.set_forwarding(true).await;
            let service = StoreServer::new(pod.clone());
            let server = match &serving {
                Some(tls) => {
                    let tls = tls.clone();
                    tokio::spawn(async move {
                        let _ended = secure::serve(
                            listener,
                            tls,
                            secure::Listening::secured(None, || 0),
                            secure::Stalls::new(Duration::from_secs(10), |_| {}),
                            service,
                            |_| {},
                            std::future::pending(),
                        )
                        .await;
                    })
                }
                None => tokio::spawn(async move {
                    let _ended = tonic::transport::Server::builder()
                        .serve_with_incoming(service, TcpIncoming::from(listener))
                        .await;
                }),
            };
            pods.push(ServedPod {
                pod,
                server,
                address,
            });
        }
        let addresses = pods.iter().map(|pod| pod.address.clone()).collect();
        let forming = Forming::new(config, naming_file())
            .unwrap()
            .dialling(forming_dial);
        let forming = tokio::spawn(async move {
            let _stopped = forming.run(addresses).await;
        });
        let store = Self { pods, forming };
        let deadline = Instant::now() + Duration::from_secs(10);
        while !store.settled().await {
            assert!(Instant::now() < deadline, "the pods never formed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        store
    }

    /// `count` pods served plain, each at its own address.
    async fn plain(count: usize) -> Self {
        let mut listeners = Vec::new();
        for _ in 0..count {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap().to_string();
            listeners.push((listener, address));
        }
        Self::formed(listeners, &store_config(), None).await
    }

    /// Whether every pod is ready, on the same table.
    async fn settled(&self) -> bool {
        let mut stamps = Vec::new();
        for pod in &self.pods {
            if !pod.pod.ready().await {
                return false;
            }
            stamps.push(
                pod.pod
                    .with(|node, _| node.committed_stamp())
                    .await
                    .unwrap_or_default(),
            );
        }
        stamps.windows(2).all(|pair| pair[0] == pair[1])
    }

    fn addresses(&self) -> Vec<String> {
        self.pods.iter().map(|pod| pod.address.clone()).collect()
    }

    /// The table the pods have committed.
    async fn table(&self) -> Table {
        self.pods[0]
            .pod
            .with(|node, _| node.committed().cloned())
            .await
            .flatten()
            .unwrap()
    }

    /// The place among the pods of the one owning the data plane's key `key`.
    async fn owner_of(&self, key: &[u8]) -> usize {
        let mut plane = plane();
        assert!(plane.learn(self.table().await));
        let owner = plane.owner(plane.key(key)).unwrap();
        usize::try_from(owner - 1).unwrap()
    }

    /// Stops the pod at `at` as a crash does: its store, its server, its connections.
    async fn stop(&self, at: usize) {
        self.pods[at].pod.stop().await;
        self.pods[at].server.abort();
    }

    /// Stops forming, its pods formed: its connections close.
    fn stop_forming(&self) {
        self.forming.abort();
    }
}

/// A data plane's plane, under the tests' secret.
fn plane() -> Plane {
    Plane::new(KeySecret::parse(SECRET).unwrap().0)
}

/// What the tests' limits of ten an hour and a bucket of five are held to at the store.
const FIVE: Rule = Rule::Bucket {
    per: 10,
    period: 3_600_000_000_000,
    burst: 5,
};

/// Asks the pod at `address` directly, as a data plane does, what `make` makes of a plane, a
/// number and the store's key for `key`, `count` times: each answer.
async fn directly(
    address: &str,
    key: &[u8],
    count: u64,
    make: impl Fn(
        &Plane,
        u64,
        edgerush_cluster::Key,
    ) -> Option<edgerush_ratelimit_service::cluster::wire::Asking>,
) -> Vec<Answer> {
    let mut stream = decide_stream(address, &Dial::Plain).await.unwrap();
    let mut plane = plane();
    let key = plane.key(key);
    let mut answers = Vec::new();
    for id in 0..count {
        stream
            .up
            .send(make(&plane, id, key).unwrap())
            .await
            .unwrap();
        loop {
            let told = within(stream.down.message()).await.unwrap().unwrap();
            if let Ok(Told::Answer {
                id: answered,
                answer,
            }) = plane.told(told)
                && answered == id
            {
                answers.push(answer);
                break;
            }
        }
    }
    answers
}

/// Requests under `key` held to [`FIVE`], `count` of them, asked of the pod at `address`
/// directly: how many it admitted.
async fn ask_directly(address: &str, key: &[u8], count: u64) -> usize {
    directly(address, key, count, |plane, id, key| {
        plane.request(id, key, Some(FIVE))
    })
    .await
    .iter()
    .filter(|answer| matches!(answer, Answer::Admitted(_)))
    .count()
}

/// Gives `count` charges under `key` held to [`FIVE`] back to the pod at `address`, directly:
/// a bucket's give-back takes no receipt.
async fn give_back_directly(address: &str, key: &[u8], count: u64) {
    let answers = directly(address, key, count, |plane, id, key| {
        plane.give_back(id, key, Some(FIVE), 0)
    })
    .await;
    assert!(
        answers
            .iter()
            .all(|answer| matches!(answer, Answer::Counted(_))),
        "{answers:?}"
    );
}

/// `config` with its pods checked every `interval_ms`, each check waiting `timeout_ms`, and
/// `misses` in a row marking a pod down.
fn with_checks(mut config: Config, interval_ms: u64, timeout_ms: u64, misses: u32) -> Config {
    let synchronous = config
        .rate_limiting
        .as_mut()
        .and_then(|limiting| limiting.synchronous.as_mut())
        .unwrap();
    synchronous.health_check = edgerush_config::RateLimitHealthCheck {
        interval_ms,
        timeout_ms,
        misses,
    };
    config
}

/// `config` with checks quick to mark a pod down: every 50 ms, missed past 100 ms, two in a
/// row.
fn quick_checks(config: Config) -> Config {
    with_checks(config, 50, 100, 2)
}

/// The value of the metric `name` of the pod at `address` in `scrape`.
fn of_pod(scrape: &str, name: &str, address: &str) -> Option<u64> {
    metric(
        scrape,
        &format!(r#"edgerush_rate_limit_{name}{{pod="{address}"}}"#),
    )
}

/// Waits, five seconds at most, until `proxy`'s checks have marked the pod at `address`
/// down, or up: how long that took.
async fn marked(proxy: &Proxy, address: &str, down: bool) -> Duration {
    let began = Instant::now();
    while of_pod(&proxy.metrics(), "pod_down", address) != Some(u64::from(down)) {
        assert!(
            began.elapsed() < Duration::from_secs(5),
            "{address} never marked {}",
            if down { "down" } else { "up" }
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    began.elapsed()
}

/// The line of `scrape` that begins `name`, and its value.
fn metric(scrape: &str, name: &str) -> Option<u64> {
    scrape
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
}

/// The name of the metric of what was asked of the pod at `address` and came to `outcome`.
fn asks(address: &str, outcome: &str) -> String {
    format!(r#"edgerush_rate_limit_pod_asks_total{{pod="{address}",outcome="{outcome}"}}"#)
}

/// `config` with its first route's first rule under `limits`, each `(name, burst)` keyed by
/// the client at ten an hour, in the synchronous mode with the pods at `addresses` for seeds,
/// waiting `timeout_ms` for them and `when_unreachable` as said.
fn synchronous_in(
    mut config: Config,
    limits: &[(&str, u64)],
    addresses: &[String],
    timeout_ms: u64,
    when_unreachable: &str,
) -> Config {
    config.routes[0].rules[0].rate_limits =
        limits.iter().map(|(name, _)| (*name).to_owned()).collect();
    let written: String = limits
        .iter()
        .map(|(name, burst)| {
            format!("  - {{ name: {name}, key: client, model: {{ bucket: {{ rate: 10/h, burst: {burst} }} }} }}\n")
        })
        .collect();
    config.limits = Some(serde_saphyr::from_str(&format!("limits:\n{written}")).unwrap());
    let addresses: Vec<String> = addresses.iter().map(|a| format!("\"{a}\"")).collect();
    config.rate_limiting = Some(
        serde_saphyr::from_str(&format!(
            "{{ mode: synchronous, service: {{ addresses: [{}], key_secret: {SECRET} }}, synchronous: {{ timeout_ms: {timeout_ms}, when_unreachable: {when_unreachable}, health_check: {{ interval_ms: 100, timeout_ms: 1000, misses: 3 }} }} }}",
            addresses.join(", ")
        ))
        .unwrap(),
    );
    config
}

/// `workers` workers of a data plane for `config`, its rate limits started, each serving a
/// connection of its own: the data plane, and a client's connection to each.
async fn serving(
    config: &Config,
    workers: usize,
) -> (Arc<Proxy>, Vec<::h2::client::SendRequest<Bytes>>) {
    let (proxy, sends, _) = serving_at(config, workers).await;
    (proxy, sends)
}

/// The same, and where each worker listens, for a client to connect again.
async fn serving_at(
    config: &Config,
    workers: usize,
) -> (
    Arc<Proxy>,
    Vec<::h2::client::SendRequest<Bytes>>,
    Vec<SocketAddr>,
) {
    workers_of(started(config, workers), workers).await
}

/// The same behind `relay`, its pod's only way in: the checking thread's connection first,
/// connection 0, so that the workers' are counted from 1. Connection 0 is the one its first
/// check was answered on: a check that timed out while its stream was opening, as one may
/// under load, left a connection before it, which counts for nothing.
async fn serving_behind(
    config: &Config,
    workers: usize,
    relay: &GatedRelay,
) -> (
    Arc<Proxy>,
    Vec<::h2::client::SendRequest<Bytes>>,
    Vec<SocketAddr>,
) {
    let proxy = started(config, workers);
    let answered = format!(
        r#"edgerush_rate_limit_pod_checks_total{{pod="{}",outcome="answered"}}"#,
        relay.address
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while metric(&proxy.metrics(), &answered) < Some(1) {
        assert!(Instant::now() < deadline, "never checked");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Before any request only the checks connect, one connection at a time: the last one
    // accepted is the one answered on.
    relay.count_from_last();
    workers_of(proxy, workers).await
}

/// A data plane for `config` of `workers` workers, its rate limits started.
fn started(config: &Config, workers: usize) -> Arc<Proxy> {
    let proxy = Proxy::new(
        compile(config).unwrap(),
        NonZeroUsize::new(workers).unwrap(),
    )
    .unwrap();
    proxy.start_rate_limits(|| {}).unwrap();
    Arc::new(proxy)
}

/// `workers` workers of `proxy`, each serving a connection of its own: the data plane, a
/// client's connection to each, and where each listens.
async fn workers_of(
    proxy: Arc<Proxy>,
    workers: usize,
) -> (
    Arc<Proxy>,
    Vec<::h2::client::SendRequest<Bytes>>,
    Vec<SocketAddr>,
) {
    let mut sends = Vec::new();
    let mut fronts = Vec::new();
    for position in 0..u16::try_from(workers).unwrap() {
        let worker = Worker::made(
            Arc::clone(&proxy),
            H1Limits::default(),
            SHORT,
            position,
            None,
        );
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front = socket.local_addr().unwrap();
        let _maintained = tokio::task::spawn_local(Rc::clone(&worker).maintain());
        let _serving = tokio::task::spawn_local(Rc::clone(&worker).serve(0, socket));
        sends.push(h2_library_client(front, &::h2::client::Builder::new()).await);
        fronts.push(front);
    }
    (proxy, sends, fronts)
}

/// `count` requests, alternating between the workers that `sends` reach, one at a time:
/// each one's answer.
async fn send_round(
    sends: &mut Vec<::h2::client::SendRequest<Bytes>>,
    count: usize,
) -> Vec<Response<::h2::RecvStream>> {
    let mut answers = Vec::new();
    for _ in 0..count {
        let send = sends.remove(0);
        let mut send = within(send.ready()).await.unwrap();
        let request = Request::get("http://example.test/")
            .version(Version::HTTP_2)
            .body(())
            .unwrap();
        let (response, _) = send.send_request(request, true).unwrap();
        answers.push(within(response).await.unwrap());
        sends.push(send);
    }
    answers
}

/// A client's connection to each worker listening at `fronts`, made now: after a wait on a
/// pod's checks, as a worker closes a connection that waits long for its first or next
/// request.
async fn connected(fronts: &[SocketAddr]) -> Vec<::h2::client::SendRequest<Bytes>> {
    let mut sends = Vec::new();
    for front in fronts {
        sends.push(h2_library_client(*front, &::h2::client::Builder::new()).await);
    }
    sends
}

fn statuses(answers: &[Response<::h2::RecvStream>]) -> Vec<u16> {
    answers.iter().map(|a| a.status().as_u16()).collect()
}

/// Each limit of `config`'s first route's first rule, by name, with the key a request from
/// this machine has under it: in the order the data plane builds a request's keys in.
fn keys_of(config: &Config) -> Vec<(String, Vec<u8>)> {
    let compiled = compile(config).unwrap();
    let rule = compiled
        .rule(edgerush_config::RuleId { route: 0, rule: 0 })
        .unwrap();
    let client = crate::forwarding::Requester {
        address: std::net::Ipv4Addr::LOCALHOST.into(),
        peer: Some(std::net::Ipv4Addr::LOCALHOST.into()),
    };
    let every = u64::MAX >> (64 - rule.limits.len());
    let keys = crate::ratelimit::with_keys(
        &RefCell::new(Vec::new()),
        &RefCell::new(Vec::<edgerush_ratelimit::service::Contract>::new()),
        &rule.limits,
        every,
        client.into(),
        |keys, _| keys.iter().map(|(key, _)| key.to_vec()).collect::<Vec<_>>(),
    );
    rule.limits
        .iter()
        .map(|limit| limit.name.clone())
        .zip(keys)
        .collect()
}

/// A config of two limits of buckets of five whose keys `store` has two different pods own,
/// each with its key, by trying pairs of names; the first's then the second's.
async fn two_owners(
    store: &Store,
    upstream: SocketAddr,
    seeds: &[String],
    timeout_ms: u64,
    when: &str,
) -> (Config, Vec<(String, Vec<u8>)>) {
    let names = ["a", "b", "c", "d", "e", "f", "g", "h"];
    for first in names {
        for second in names {
            if first == second {
                continue;
            }
            let config = synchronous_in(
                everything_config(upstream),
                &[(first, 5), (second, 5)],
                seeds,
                timeout_ms,
                when,
            );
            let keys = keys_of(&config);
            if store.owner_of(&keys[0].1).await != store.owner_of(&keys[1].1).await {
                return (config, keys);
            }
        }
    }
    panic!("no two limits with different owners");
}

/// Two workers asking one owner hold a client to its one bucket of ten; refusals say when
/// to come back, as the owner told.
#[tokio::test]
async fn the_owner_holds_a_client_to_one_bucket_across_workers() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let store = Store::plain(1).await;
            let (upstream, _) = counting_upstream().await;
            let config = synchronous_in(
                everything_config(upstream),
                &[("per-client", 10)],
                &store.addresses(),
                1_000,
                "deny",
            );
            let (proxy, mut sends) = serving(&config, 2).await;
            let answers = send_round(&mut sends, 16).await;
            let statuses = statuses(&answers);
            assert_eq!(
                statuses.iter().filter(|s| **s == 200).count(),
                10,
                "{statuses:?}"
            );
            for refused in answers.iter().filter(|a| a.status() == 429) {
                let after = refused.headers()["retry-after"].to_str().unwrap();
                assert!(after == "360" || after == "361", "retry-after {after}");
                assert_eq!(
                    refused.headers()["ratelimit"],
                    format!(r#""per-client";r=0;t={after}"#).as_str()
                );
            }
            assert!(
                proxy.metrics().contains(
                    r#"edgerush_rate_limit_decisions_total{limit="per-client",outcome="refused"} 6"#
                ),
                "{}",
                proxy.metrics()
            );
        })
        .await;
}

/// A fixed window is held at its owner: three in the window admitted, the rest refused, told
/// to come back once it ends.
#[tokio::test]
async fn a_fixed_window_is_held_at_its_owner() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let store = Store::plain(1).await;
            let (upstream, _) = counting_upstream().await;
            let mut config = synchronous_in(
                everything_config(upstream),
                &[("per-client", 10)],
                &store.addresses(),
                1_000,
                "deny",
            );
            config.limits = Some(
                serde_saphyr::from_str(
                    "limits:\n  - { name: per-client, key: client, model: { fixed_window: { limit: 3, window: 1h } } }\n",
                )
                .unwrap(),
            );
            let (_proxy, mut sends) = serving(&config, 1).await;
            let answers = send_round(&mut sends, 5).await;
            assert_eq!(statuses(&answers), [200, 200, 200, 429, 429]);
            let after: u64 = answers[3].headers()["retry-after"]
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            assert!((1..=3_600).contains(&after), "retry-after {after}");
        })
        .await;
}

/// What a reload in the synchronous mode does to a client's spent limit, held at its owner,
/// by what it changed (06 §2, #690): its numbers changed carry over what the client used, the
/// owner converting the key; its model, condition or name changed starts it afresh
/// ([`reloads`]).
#[tokio::test]
async fn a_reload_in_the_synchronous_mode_carries_a_limits_count() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            for Reload {
                what,
                before,
                steps,
            } in reloads(true)
            {
                // A pod of its own: another case's spent key is held there for the client.
                let store = Store::plain(1).await;
                let mut config = synchronous_in(
                    everything_config(upstream),
                    &[("per-client", 10)],
                    &store.addresses(),
                    1_000,
                    "deny",
                );
                under(&mut config, before);
                let (proxy, mut sends) = serving(&config, 1).await;
                let spent = statuses(&send_round(&mut sends, 11).await);
                assert_eq!(spent[..10], [200; 10], "{what}: {spent:?}");
                assert_eq!(spent[10], 429, "{what}: {spent:?}");
                let mut reloaded = config.clone();
                for (step, (change, after)) in steps.into_iter().enumerate() {
                    change(&mut reloaded);
                    proxy.reload(compile(&reloaded).unwrap()).unwrap();
                    let next = statuses(&send_round(&mut sends, 1).await);
                    assert_eq!(next, [after], "after a reload that changed {what}, {step}");
                }
            }
        })
        .await;
}

/// A limit with no key in the synchronous mode refuses as it says, its refusal answering
/// before a client's own though every owner is asked at once ([`keyless`]).
#[tokio::test]
async fn a_limit_with_no_key_refuses_as_it_says_in_the_synchronous_mode() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            for case in keyless() {
                // A pod of its own: another case's spent keys are held there.
                let store = Store::plain(1).await;
                let mut config = synchronous_in(
                    everything_config(upstream),
                    &[("per-client", 10)],
                    &store.addresses(),
                    1_000,
                    "deny",
                );
                under_keyless(&mut config, &case);
                let (_proxy, mut sends) = serving(&config, 1).await;
                held_as(sends.remove(0), &case, false).await;
            }
        })
        .await;
}

/// A request under limits owned by two pods is asked of both at once; refused by one, the
/// other's charge is given back: the limit that had room is charged only for the requests
/// admitted. The refusal names the limit that refused, whose key is the request's second.
#[tokio::test]
async fn a_charge_admitted_by_one_owner_is_given_back_when_another_refuses() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let store = Store::plain(2).await;
            let (upstream, _) = counting_upstream().await;
            let (config, keys) =
                two_owners(&store, upstream, &store.addresses(), 1_000, "deny").await;
            let ((roomy, roomy_key), (tight, tight_key)) = (&keys[0], &keys[1]);
            let roomy_at = store.pods[store.owner_of(roomy_key).await].address.clone();
            let tight_at = store.pods[store.owner_of(tight_key).await].address.clone();
            // The second has two left, the first all five.
            assert_eq!(ask_directly(&tight_at, tight_key, 3).await, 3);
            let (_proxy, mut sends) = serving(&config, 1).await;
            let answers = send_round(&mut sends, 6).await;
            assert_eq!(statuses(&answers), [200, 200, 429, 429, 429, 429]);
            let named = answers[2].headers()["ratelimit"].to_str().unwrap();
            assert!(named.starts_with(&format!(r#""{tight}";"#)), "{named}");
            // The first's owner has the three it was not charged for, once its give-backs
            // are in.
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(
                ask_directly(&roomy_at, roomy_key, 5).await,
                3,
                "`{roomy}` charged for the two admitted alone"
            );
        })
        .await;
}

/// A request whose stream is reset while its owners decide counts as refused (06 §2, #799):
/// the charge of the owner that admitted it is given back, and that of the owner whose answer
/// was held, once it comes. In both orders of its keys: the admission in already read, or
/// still to be read, when the request goes.
#[tokio::test]
async fn a_request_reset_while_its_owners_decide_has_their_charges_given_back() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            for held_first in [false, true] {
                let held_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let held_direct = held_listener.local_addr().unwrap();
                let relay = GatedRelay::to(held_direct).await;
                let other_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let other_direct = other_listener.local_addr().unwrap().to_string();
                let store = Store::formed(
                    vec![
                        (held_listener, relay.address.clone()),
                        (other_listener, other_direct.clone()),
                    ],
                    &store_config(),
                    None,
                )
                .await;
                let (upstream, _) = counting_upstream().await;
                let seeds = store.addresses();
                let (config, keys) = two_owners(&store, upstream, &seeds, 1_000, "deny").await;
                let held = |key: Vec<u8>| {
                    let store = &store;
                    let relay = relay.address.clone();
                    async move { store.pods[store.owner_of(&key).await].address == relay }
                };
                // Its keys in the order wanted: the held owner's first, or second.
                let config = if held(keys[0].1.clone()).await == held_first {
                    config
                } else {
                    let names = [(keys[1].0.as_str(), 5), (keys[0].0.as_str(), 5)];
                    synchronous_in(everything_config(upstream), &names, &seeds, 1_000, "deny")
                };
                let keys = keys_of(&config);
                assert_eq!(held(keys[0].1.clone()).await, held_first);
                let (held_key, other_key) = if held_first {
                    (&keys[0].1, &keys[1].1)
                } else {
                    (&keys[1].1, &keys[0].1)
                };
                let (_proxy, mut sends) = serving(&config, 1).await;
                // One admitted, a stream to each owner open.
                assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
                relay.shut_all();
                let mut send = within(sends.remove(0).ready()).await.unwrap();
                let request = Request::get("http://example.test/")
                    .version(Version::HTTP_2)
                    .body(())
                    .unwrap();
                let (answer, mut stream) = send.send_request(request, true).unwrap();
                // The other owner's admission in, the held one's held; then the client goes.
                tokio::time::sleep(Duration::from_millis(200)).await;
                stream.send_reset(::h2::Reason::CANCEL);
                drop(answer);
                tokio::time::sleep(Duration::from_millis(100)).await;
                relay.open_all();
                // The held admission in, and both given back: the first request's charge
                // alone stands.
                tokio::time::sleep(Duration::from_millis(500)).await;
                assert_eq!(
                    ask_directly(&other_direct, other_key, 5).await,
                    4,
                    "the owner that answered, held first: {held_first}"
                );
                assert_eq!(
                    ask_directly(&held_direct.to_string(), held_key, 5).await,
                    4,
                    "the owner held, held first: {held_first}"
                );
            }
        })
        .await;
}

/// A seed out of reach — its port closed, or silent past the wait — leaves each request to
/// `when_unreachable`: `allow` lets it on, `deny` answers 503 with `Retry-After: 1`, never
/// 429; a silent seed after the wait, a closed one at once.
#[tokio::test]
async fn an_owner_out_of_reach_is_allowed_or_denied_as_said() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_held, closed) = refusing();
            let closed = closed.to_string();
            // Accepts and says nothing.
            let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let silent_address = silent.local_addr().unwrap().to_string();
            tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((socket, _)) = silent.accept().await {
                    held.push(socket);
                }
            });
            let (upstream, _) = counting_upstream().await;
            for (address, quick) in [(&closed, true), (&silent_address, false)] {
                for (when, status) in [("allow", 200), ("deny", 503)] {
                    let config = synchronous_in(
                        everything_config(upstream),
                        &[("per-client", 10)],
                        std::slice::from_ref(address),
                        200,
                        when,
                    );
                    let (_proxy, mut sends) = serving(&config, 1).await;
                    let began = Instant::now();
                    let answers = send_round(&mut sends, 2).await;
                    let took = began.elapsed();
                    assert_eq!(statuses(&answers), [status, status], "{address} {when}");
                    if status == 503 {
                        assert_eq!(answers[0].headers()["retry-after"], "1");
                    }
                    if !quick {
                        assert!(took >= Duration::from_millis(400), "waited out: {took:?}");
                    }
                }
            }
        })
        .await;
}

/// An owner that stops is failed over by the others, a majority of the three, which tell the
/// worker's streams of their new table: its keys go to their new owner, and requests are
/// decided again rather than left to `when_unreachable`.
#[tokio::test]
async fn the_keys_of_an_owner_that_stops_go_to_the_next() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let store = Store::plain(3).await;
            let (upstream, _) = counting_upstream().await;
            let config = synchronous_in(
                everything_config(upstream),
                &[("per-client", 10)],
                &store.addresses(),
                200,
                "deny",
            );
            let (_, key) = keys_of(&config).remove(0);
            let owner = store.owner_of(&key).await;
            let (_proxy, mut sends) = serving(&config, 1).await;
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            store.stop(owner).await;
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let status = statuses(&send_round(&mut sends, 1).await)[0];
                if status == 200 {
                    break;
                }
                assert_eq!(status, 503, "denied while the owner is gone");
                assert!(Instant::now() < deadline, "its keys never moved");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
}

/// An owner that stops and is not taken out — the pods slow to — has its key decided, with
/// the store set to, by the replica its asks go through once it has gone unheard for
/// `stop_serving`, from that replica's copy: the key held to its bucket, what the owner
/// admitted counted, where a store not set to leaves it to `when_unreachable` throughout.
#[tokio::test]
async fn a_replica_decides_the_keys_of_an_owner_gone_unheard_with_the_store_set_to() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            for decides in [false, true] {
                let mut listeners = Vec::new();
                for _ in 0..3 {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let address = listener.local_addr().unwrap().to_string();
                    listeners.push((listener, address));
                }
                let store = Store::formed(listeners, &holding_config(), None).await;
                for pod in &store.pods {
                    pod.pod.set_forwarder_decides(decides).await;
                }
                let (upstream, _) = counting_upstream().await;
                // Checks quick to mark the stopped pod down, wherever its connections are
                // refused only after retrying (Windows).
                let config = quick_checks(synchronous_in(
                    everything_config(upstream),
                    &[("per-client", 5)],
                    &store.addresses(),
                    200,
                    "deny",
                ));
                let (_, key) = keys_of(&config).remove(0);
                let owner = store.owner_of(&key).await;
                let (_proxy, mut sends) = serving(&config, 1).await;
                assert_eq!(statuses(&send_round(&mut sends, 2).await), [200, 200]);
                // Copied to the replicas within a cycle or two.
                tokio::time::sleep(Duration::from_millis(100)).await;
                store.stop(owner).await;
                let stopped = Instant::now();
                let mut after = Vec::new();
                while stopped.elapsed() < Duration::from_millis(1_500) {
                    after.extend(statuses(&send_round(&mut sends, 1).await));
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                let decided: Vec<u16> = after.iter().copied().filter(|s| *s != 503).collect();
                if decides {
                    // Three left of the five, then refused: the owner's two counted.
                    assert!(decided.len() >= 4, "{after:?}");
                    assert_eq!(decided[..4], [200, 200, 200, 429], "{after:?}");
                    assert!(decided[4..].iter().all(|s| *s == 429), "{after:?}");
                    let decided_from_copy: u64 = {
                        let mut sum = 0;
                        for (at, pod) in store.pods.iter().enumerate() {
                            if at != owner {
                                sum += pod.pod.observed().await.unwrap().mode.decided_from_copy;
                            }
                        }
                        sum
                    };
                    assert_eq!(decided_from_copy, u64::try_from(decided.len()).unwrap());
                } else {
                    assert!(decided.is_empty(), "decided with the owner gone: {after:?}");
                }
            }
        })
        .await;
}

/// A pod that accepts and answers nothing is marked down by its checks alone, checked again
/// at once after each miss, within about misses x timeout: from then on its requests go to
/// `when_unreachable` at once, with no wait. Before that, a request waits its timeout and
/// marks nothing.
#[tokio::test]
async fn a_pod_that_answers_nothing_is_marked_down_by_its_checks() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // Accepts and says nothing.
            let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = silent.local_addr().unwrap().to_string();
            tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((socket, _)) = silent.accept().await {
                    held.push(socket);
                }
            });
            let (upstream, _) = counting_upstream().await;
            let config = quick_checks(synchronous_in(
                everything_config(upstream),
                &[("per-client", 10)],
                std::slice::from_ref(&address),
                200,
                "deny",
            ));
            let (proxy, _, fronts) = serving_at(&config, 1).await;
            let took = marked(&proxy, &address, true).await;
            let mut sends = connected(&fronts).await;
            assert!(took < Duration::from_secs(1), "marked down after {took:?}");
            let began = Instant::now();
            assert_eq!(
                statuses(&send_round(&mut sends, 5).await),
                [503, 503, 503, 503, 503]
            );
            assert!(
                began.elapsed() < Duration::from_millis(200),
                "none waited: {:?}",
                began.elapsed()
            );
            let scrape = proxy.metrics();
            let line = |name: &str| metric(&scrape, name);
            assert_eq!(line(&asks(&address, "timed_out")), Some(0), "{scrape}");
            assert_eq!(of_pod(&scrape, "pod_marked_down_total", &address), Some(1));
            let missed = format!(
                r#"edgerush_rate_limit_pod_checks_total{{pod="{address}",outcome="missed"}}"#
            );
            assert!(line(&missed) >= Some(2), "{scrape}");
            assert_eq!(
                line(r#"edgerush_rate_limit_unreachable_total{action="deny"}"#),
                Some(5)
            );
        })
        .await;
}

/// After a miss, a pod is checked again at once, back to back, as HAProxy's `fastinter`
/// checks a server going down; after an answer, an interval on. Each check of a pod that
/// accepts and says nothing opens a connection of its own, its stream never opened, so the
/// connections accepted show when each began: a check's timeout apart, not its interval.
#[tokio::test]
async fn after_a_miss_a_pod_is_checked_again_at_once() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = silent.local_addr().unwrap().to_string();
            let began = Arc::new(std::sync::Mutex::new(Vec::new()));
            let held_began = Arc::clone(&began);
            tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((socket, _)) = silent.accept().await {
                    held_began.lock().unwrap().push(Instant::now());
                    held.push(socket);
                }
            });
            let (upstream, _) = counting_upstream().await;
            let config = with_checks(
                synchronous_in(
                    everything_config(upstream),
                    &[("per-client", 10)],
                    std::slice::from_ref(&address),
                    200,
                    "deny",
                ),
                1_000,
                200,
                100,
            );
            // No request: only the checks connect.
            let _serving = serving(&config, 1).await;
            tokio::time::sleep(Duration::from_millis(1_100)).await;
            let began = began.lock().unwrap().clone();
            assert!(began.len() >= 4, "{} checks", began.len());
            for pair in began.windows(2) {
                let gap = pair[1] - pair[0];
                // A timeout, a timer's tick short at most; an interval on, over a second.
                assert!(gap >= Duration::from_millis(180), "{gap:?} between checks");
                assert!(gap < Duration::from_millis(700), "{gap:?} between checks");
            }
        })
        .await;
}

/// A worker's ask that times out has its pod checked at once, though its interval is ten
/// seconds: a pod gone silent after its first check answered is marked down within about
/// misses x timeout of the ask, not at its next check due.
#[tokio::test]
async fn a_workers_timeout_has_its_pod_checked_at_once() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_store, relay) = behind_a_relay(None).await;
            let (upstream, _) = counting_upstream().await;
            let config = with_checks(
                synchronous_in(
                    everything_config(upstream),
                    &[("per-client", 100)],
                    std::slice::from_ref(&relay.address),
                    100,
                    "deny",
                ),
                10_000,
                200,
                3,
            );
            let (proxy, mut sends) = serving(&config, 1).await;
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            let answered = format!(
                r#"edgerush_rate_limit_pod_checks_total{{pod="{}",outcome="answered"}}"#,
                relay.address
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            while metric(&proxy.metrics(), &answered) < Some(1) {
                assert!(Instant::now() < deadline, "its first check never answered");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            relay.shut_all();
            let asked = Instant::now();
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [503]);
            let took = marked(&proxy, &relay.address, true).await;
            assert!(
                asked.elapsed() < Duration::from_secs(2),
                "marked down {took:?} on, {:?} after the ask",
                asked.elapsed()
            );
        })
        .await;
}

/// Workers whose every ask of a pod that answers times out have it checked at once, but at
/// most once each interval: its checks stay a few a second, not back to back.
#[tokio::test]
async fn workers_asking_for_checks_have_them_once_each_interval() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let owner = listener.local_addr().unwrap();
            let relay = slow_relay(owner, Duration::from_millis(60)).await;
            let _store =
                Store::formed(vec![(listener, relay.clone())], &store_config(), None).await;
            let (upstream, _) = counting_upstream().await;
            let config = with_checks(
                synchronous_in(
                    everything_config(upstream),
                    &[("per-client", 1_000)],
                    std::slice::from_ref(&relay),
                    20,
                    "deny",
                ),
                500,
                1_000,
                3,
            );
            let (proxy, _, fronts) = serving_at(&config, 1).await;
            let answered = format!(
                r#"edgerush_rate_limit_pod_checks_total{{pod="{relay}",outcome="answered"}}"#
            );
            // Its first check answered, every ask then times out for 2 s.
            let deadline = Instant::now() + Duration::from_secs(5);
            while metric(&proxy.metrics(), &answered) < Some(1) {
                assert!(Instant::now() < deadline, "never checked");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let before = metric(&proxy.metrics(), &answered).unwrap();
            let mut sends = connected(&fronts).await;
            let began = Instant::now();
            let mut asks = 0;
            while began.elapsed() < Duration::from_secs(2) {
                assert_eq!(statuses(&send_round(&mut sends, 1).await), [503]);
                asks += 1;
            }
            let checks = metric(&proxy.metrics(), &answered).unwrap() - before;
            // One asked for once each interval, and an interval after each: about one every
            // 500 ms over 2 s; back to back, one every 60 ms or so.
            assert!(asks >= 20, "{asks} asks");
            assert!(checks <= 9, "{checks} checks in 2 s");
            assert_eq!(of_pod(&proxy.metrics(), "pod_down", &relay), Some(0));
        })
        .await;
}

/// A pod whose connections are refused, here dropped as they are accepted, is marked down at
/// its first check, its stream never opened: no misses are waited for.
#[tokio::test]
async fn a_pod_that_refuses_is_marked_down_at_once() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // Accepts and drops every connection: each stream broken as it opens.
            let closing = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let closed = closing.local_addr().unwrap().to_string();
            tokio::spawn(async move {
                while let Ok((socket, _)) = closing.accept().await {
                    drop(socket);
                }
            });
            let (upstream, _) = counting_upstream().await;
            let config = with_checks(
                synchronous_in(
                    everything_config(upstream),
                    &[("per-client", 10)],
                    std::slice::from_ref(&closed),
                    200,
                    "deny",
                ),
                // A check a second: at the first, refused; by misses, the third, two seconds on.
                1_000,
                1_000,
                3,
            );
            let (proxy, _) = serving(&config, 1).await;
            let took = marked(&proxy, &closed, true).await;
            assert!(took < Duration::from_millis(500), "after {took:?}");
            let refused = format!(
                r#"edgerush_rate_limit_pod_checks_total{{pod="{closed}",outcome="refused"}}"#
            );
            assert!(metric(&proxy.metrics(), &refused) >= Some(1));
        })
        .await;
}

/// A pod slow to answer, past the requests' timeout but within the checks', is not marked
/// down: its requests each wait their timeout and go to `when_unreachable`, its checks are
/// answered, and the metrics show it slow.
#[tokio::test]
async fn a_slow_pod_is_asked_and_never_marked_down() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let owner = listener.local_addr().unwrap();
            let relay = slow_relay(owner, Duration::from_millis(150)).await;
            let _store =
                Store::formed(vec![(listener, relay.clone())], &store_config(), None).await;
            let (upstream, _) = counting_upstream().await;
            let config = with_checks(
                synchronous_in(
                    everything_config(upstream),
                    &[("per-client", 100)],
                    std::slice::from_ref(&relay),
                    50,
                    "deny",
                ),
                50,
                1_000,
                2,
            );
            let (proxy, mut sends) = serving(&config, 1).await;
            for _ in 0..4 {
                let began = Instant::now();
                assert_eq!(statuses(&send_round(&mut sends, 1).await), [503]);
                assert!(began.elapsed() >= Duration::from_millis(50), "it waited");
            }
            // Checked meanwhile, each answer as slow as the requests'.
            let answered = format!(
                r#"edgerush_rate_limit_pod_checks_total{{pod="{relay}",outcome="answered"}}"#
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            while metric(&proxy.metrics(), &answered) < Some(3) {
                assert!(Instant::now() < deadline, "its checks never answered");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let scrape = proxy.metrics();
            assert_eq!(of_pod(&scrape, "pod_down", &relay), Some(0), "{scrape}");
            assert_eq!(of_pod(&scrape, "pod_marked_down_total", &relay), Some(0));
            assert_eq!(metric(&scrape, &asks(&relay, "timed_out")), Some(4));
        })
        .await;
}

/// A pod served with mutual TLS is asked by a data plane whose certificate carries the data
/// plane's ID it is given. One whose certificate carries another workload's ID, though their
/// authority issued it, reaches no pod, nor does one that checks the pods for an ID they do
/// not carry: their requests are decided as `when_unreachable` says.
#[tokio::test]
async fn owners_are_asked_with_the_certificate_the_config_shows() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let authority = Authority::new("workloads");
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let owner = listener.local_addr().unwrap().to_string();
            let tls = secured_pods(&authority);
            let _store =
                Store::formed(vec![(listener, owner.clone())], &store_config(), Some(tls)).await;
            let (upstream, _) = counting_upstream().await;
            let config = synchronous_in(
                everything_config(upstream),
                &[("per-client", 10)],
                std::slice::from_ref(&owner),
                500,
                "deny",
            );
            let other = "spiffe://cluster.test/ns/edge/sa/other";
            for (shown, pod_id, status, answered) in [
                (PLANE_ID, POD_ID, 200, Some(1)),
                (other, POD_ID, 503, None),
                (PLANE_ID, other, 503, None),
            ] {
                let shown = authority.issue(&["plane", shown]);
                let secured = service_tls(config.clone(), &authority.pem(), pod_id, shown);
                let (proxy, mut sends) = serving(&secured, 1).await;
                assert_eq!(statuses(&send_round(&mut sends, 1).await), [status]);
                assert_eq!(
                    metric(&proxy.metrics(), &asks(&owner, "answered")),
                    answered.or(Some(0)),
                );
            }
        })
        .await;
}

/// A relay to `to` whose connections each have a gate on what `to` sends: open, it passes;
/// shut, it is held until the gate opens again. Says how many connections it accepted and
/// which have ended, since it was last told to forget them.
struct GatedRelay {
    address: String,
    gates: Arc<std::sync::Mutex<Vec<tokio::sync::watch::Sender<bool>>>>,
    /// Each connection's switch that cuts it, both ways, as a connection lost.
    cuts: Arc<std::sync::Mutex<Vec<tokio::sync::watch::Sender<bool>>>>,
    /// Whether a connection's gate is open when it is accepted.
    open_at_first: Arc<std::sync::atomic::AtomicBool>,
    accepted: Arc<AtomicUsize>,
    /// The connections that have ended, by the order they were accepted in.
    ended: Arc<std::sync::Mutex<Vec<usize>>>,
    /// Raised at each forgetting: a connection accepted before counts for nothing after.
    epoch: Arc<AtomicUsize>,
    /// The place, among those accepted since the last forgetting, of the connection counted
    /// as 0: those before it count for nothing.
    first: AtomicUsize,
}

impl GatedRelay {
    /// One whose gates are open, at `ip`.
    async fn to(to: SocketAddr) -> Self {
        Self::at(IpAddr::V4(Ipv4Addr::LOCALHOST), to).await
    }

    async fn at(ip: IpAddr, to: SocketAddr) -> Self {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind((ip, 0)).await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let gates = Arc::new(std::sync::Mutex::new(Vec::new()));
        let cuts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let held_cuts = Arc::clone(&cuts);
        let open_at_first = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let held_open_at_first = Arc::clone(&open_at_first);
        let accepted = Arc::new(AtomicUsize::new(0));
        let ended = Arc::new(std::sync::Mutex::new(Vec::new()));
        let epoch = Arc::new(AtomicUsize::new(0));
        let (held_gates, held_accepted, held_ended, held_epoch) = (
            Arc::clone(&gates),
            Arc::clone(&accepted),
            Arc::clone(&ended),
            Arc::clone(&epoch),
        );
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let Ok(server) = TcpStream::connect(to).await else {
                    continue;
                };
                let (gate, mut open) =
                    tokio::sync::watch::channel(held_open_at_first.load(Ordering::Relaxed));
                held_gates.lock().unwrap().push(gate);
                let (cut, cutting) = tokio::sync::watch::channel(false);
                held_cuts.lock().unwrap().push(cut);
                let nth = held_accepted.fetch_add(1, Ordering::Relaxed);
                let accepted_in = held_epoch.load(Ordering::Relaxed);
                let (mut from_client, mut to_client) = client.into_split();
                let (mut from_server, mut to_server) = server.into_split();
                let mut cut_up = cutting.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        _ = tokio::io::copy(&mut from_client, &mut to_server) => {}
                        // A switch let go of, forgotten, cuts nothing.
                        Ok(_) = cut_up.wait_for(|cut| *cut) => {}
                    }
                });
                let mut cut_down = cutting;
                let (ended, epoch) = (Arc::clone(&held_ended), Arc::clone(&held_epoch));
                tokio::spawn(async move {
                    let mut buffer = vec![0; 16_384];
                    loop {
                        let read = tokio::select! {
                            read = from_server.read(&mut buffer) => read,
                            Ok(_) = cut_down.wait_for(|cut| *cut) => break,
                        };
                        let Ok(read) = read else { break };
                        if read == 0
                            || open.wait_for(|open| *open).await.is_err()
                            || to_client.write_all(&buffer[..read]).await.is_err()
                        {
                            break;
                        }
                    }
                    if epoch.load(Ordering::Relaxed) == accepted_in {
                        ended.lock().unwrap().push(nth);
                    }
                });
            }
        });
        Self {
            address,
            gates,
            cuts,
            open_at_first,
            accepted,
            ended,
            epoch,
            first: AtomicUsize::new(0),
        }
    }

    /// Forgets every connection it has accepted, open or ended: those it accepts from now on
    /// are counted from 0. Their gates are let go of, open.
    fn forget(&self) {
        self.epoch.fetch_add(1, Ordering::Relaxed);
        let mut gates = self.gates.lock().unwrap();
        for gate in gates.iter() {
            gate.send_replace(true);
        }
        gates.clear();
        self.cuts.lock().unwrap().clear();
        self.accepted.store(0, Ordering::Relaxed);
        self.first.store(0, Ordering::Relaxed);
        self.ended.lock().unwrap().clear();
    }

    /// Counts the last connection it accepted as 0, and those after it from 1: those before
    /// it count for nothing.
    fn count_from_last(&self) {
        let accepted = self.accepted.load(Ordering::Relaxed);
        self.first
            .store(accepted.saturating_sub(1), Ordering::Relaxed);
    }

    /// The place among all those accepted since the last forgetting of the `nth` counted.
    fn place(&self, nth: usize) -> usize {
        self.first.load(Ordering::Relaxed) + nth
    }

    /// Shuts every gate, and those of connections accepted from now on: `to` as an owner that
    /// accepts and says nothing, until it is back.
    fn shut_all(&self) {
        self.open_at_first.store(false, Ordering::Relaxed);
        for gate in self.gates.lock().unwrap().iter() {
            gate.send_replace(false);
        }
    }

    /// Opens every gate, and those of connections accepted from now on.
    fn open_all(&self) {
        self.open_at_first.store(true, Ordering::Relaxed);
        for gate in self.gates.lock().unwrap().iter() {
            gate.send_replace(true);
        }
    }

    /// Cuts the `nth` connection accepted, from 0, both ways.
    fn cut(&self, nth: usize) {
        self.cuts.lock().unwrap()[self.place(nth)].send_replace(true);
    }

    /// Opens or shuts the gate of the `nth` connection accepted, from 0.
    fn gate(&self, nth: usize, open: bool) {
        self.gates.lock().unwrap()[self.place(nth)].send_replace(open);
    }

    /// How many connections it accepted, as counted.
    fn accepted(&self) -> usize {
        self.accepted
            .load(Ordering::Relaxed)
            .saturating_sub(self.first.load(Ordering::Relaxed))
    }

    /// Whether the `nth` connection accepted has ended.
    fn has_ended(&self, nth: usize) -> bool {
        self.ended.lock().unwrap().contains(&self.place(nth))
    }
}

/// A pod alone behind a gated relay, the relay's address the one it gives, so that every
/// connection to it goes through the relay: formed, then with every connection forming made
/// forgotten. Served plain, or with `tls`.
async fn behind_a_relay(tls: Option<SecuredPods>) -> (Store, GatedRelay) {
    let (store, relay, _) = behind_a_relay_reached(tls).await;
    (store, relay)
}

/// The same, and where the pod itself is reached, past the relay, to be asked directly.
async fn behind_a_relay_reached(tls: Option<SecuredPods>) -> (Store, GatedRelay, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct = listener.local_addr().unwrap();
    let relay = GatedRelay::to(direct).await;
    let store = Store::formed(
        vec![(listener, relay.address.clone())],
        &store_config(),
        tls,
    )
    .await;
    store.stop_forming();
    tokio::time::sleep(Duration::from_millis(50)).await;
    relay.forget();
    (store, relay, direct.to_string())
}

/// A pod marked down is marked up by its next check answered, once it is back, and
/// requests are asked of it again. Plain, and with mutual TLS, which the checks dial with as
/// the workers' streams do.
#[tokio::test]
async fn a_pod_marked_down_is_marked_up_once_a_check_is_answered() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            for secured in [false, true] {
                let authority = Authority::new("workloads");
                let tls = secured.then(|| secured_pods(&authority));
                let (_store, relay) = behind_a_relay(tls).await;
                relay.shut_all();
                let (upstream, _) = counting_upstream().await;
                let mut config = quick_checks(synchronous_in(
                    everything_config(upstream),
                    &[("per-client", 10)],
                    std::slice::from_ref(&relay.address),
                    100,
                    "deny",
                ));
                if secured {
                    let shown = authority.issue(&["plane", PLANE_ID]);
                    config = service_tls(config, &authority.pem(), POD_ID, shown);
                }
                let (proxy, _, fronts) = serving_at(&config, 1).await;
                marked(&proxy, &relay.address, true).await;
                let mut sends = connected(&fronts).await;
                assert_eq!(statuses(&send_round(&mut sends, 1).await), [503]);
                relay.open_all();
                let took = marked(&proxy, &relay.address, false).await;
                let mut sends = connected(&fronts).await;
                assert!(
                    took < Duration::from_secs(1),
                    "up after {took:?}, secured {secured}"
                );
                assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
                assert_eq!(
                    metric(&proxy.metrics(), &asks(&relay.address, "answered")),
                    Some(1)
                );
            }
        })
        .await;
}

/// The checks' stream lost, and opened again at once, marks nothing: the pod is down only if
/// it cannot be opened again, and its checks are answered on the new one.
#[tokio::test]
async fn a_checks_stream_lost_and_opened_again_marks_nothing() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_store, relay) = behind_a_relay(None).await;
            let (upstream, _) = counting_upstream().await;
            let config = quick_checks(synchronous_in(
                everything_config(upstream),
                &[("per-client", 100)],
                std::slice::from_ref(&relay.address),
                200,
                "deny",
            ));
            let (proxy, mut sends, _) = serving_behind(&config, 1, &relay).await;
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            assert_eq!(relay.accepted(), 2, "the checks' and the worker's");
            relay.cut(0);
            let deadline = Instant::now() + Duration::from_secs(5);
            while relay.accepted() < 3 {
                assert!(
                    Instant::now() < deadline,
                    "the checks' stream never opened again"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // A few checks on the new stream.
            tokio::time::sleep(Duration::from_millis(300)).await;
            let scrape = proxy.metrics();
            let checks = |outcome: &str| {
                metric(
                    &scrape,
                    &format!(
                        r#"edgerush_rate_limit_pod_checks_total{{pod="{}",outcome="{outcome}"}}"#,
                        relay.address
                    ),
                )
            };
            assert_eq!(checks("refused"), Some(0), "{scrape}");
            assert!(checks("answered") >= Some(3), "{scrape}");
            assert_eq!(
                of_pod(&scrape, "pod_marked_down_total", &relay.address),
                Some(0),
                "{scrape}"
            );
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
        })
        .await;
}

/// A pod the store takes out of its table, no longer live, is checked no more once the
/// worker's table and the checks' leave it out: its metric lines go, and its address is
/// dialled no more, even with every connection to it cut. The seed is checked still. Each pod
/// is behind a relay, which counts the connections to it; the one stopped is its store alone,
/// its server still accepting, so that a check would reach it. Four pods, so that the three
/// left vote without it and forget it, dialling it no more themselves: three would keep it
/// voting, counted absent.
#[tokio::test]
async fn a_pod_taken_out_of_the_table_is_checked_no_more() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut listeners = Vec::new();
            let mut relays = Vec::new();
            for _ in 0..4 {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let relay = GatedRelay::to(listener.local_addr().unwrap()).await;
                listeners.push((listener, relay.address.clone()));
                relays.push(relay);
            }
            let store = Store::formed(listeners, &store_config(), None).await;
            store.stop_forming();
            let (upstream, _) = counting_upstream().await;
            let config = |seed: &str| {
                quick_checks(synchronous_in(
                    everything_config(upstream),
                    &[("per-client", 100)],
                    &[seed.to_owned()],
                    200,
                    "deny",
                ))
            };
            let (_, key) = keys_of(&config("127.0.0.1:1")).remove(0);
            let owner = store.owner_of(&key).await;
            let gone = &relays[owner].address;
            let seed = &relays[(owner + 1) % 4].address;
            let (proxy, _, fronts) = serving_at(&config(seed), 1).await;
            let mut sends = connected(&fronts).await;
            // Asked through the seed until the worker has its table, then of the owner, which
            // it meets then.
            let deadline = Instant::now() + Duration::from_secs(5);
            while of_pod(&proxy.metrics(), "pod_down", gone).is_none() {
                assert!(Instant::now() < deadline, "the owner never checked");
                assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            store.pods[owner].pod.stop().await;
            let deadline = Instant::now() + Duration::from_secs(10);
            while of_pod(&proxy.metrics(), "pod_down", gone).is_some() {
                assert!(Instant::now() < deadline, "the owner gone still checked");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let id = u64::try_from(owner + 1).unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            for (at, pod) in store.pods.iter().enumerate().filter(|(at, _)| *at != owner) {
                while pod
                    .pod
                    .with(move |node, _| node.peers().contains(&id))
                    .await
                    .unwrap()
                {
                    assert!(Instant::now() < deadline, "pod {at} never forgot it");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
            // A check under way when it was dropped has ended.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let dialled = relays[owner].accepted();
            for nth in 0..dialled {
                relays[owner].cut(nth);
            }
            // Several intervals, each of which would open a check's stream again.
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(relays[owner].accepted(), dialled, "dialled again");
            let scrape = proxy.metrics();
            assert!(!scrape.contains(gone.as_str()), "{scrape}");
            assert_eq!(of_pod(&scrape, "pod_down", seed), Some(0), "{scrape}");
        })
        .await;
}

/// A request to a protected upstream holds no slot of its backend while its owner decides
/// it: one whose answer the relay holds back leaves the backend's one slot free, and takes
/// it once admitted (25 §5). A slot held while waiting would fill a backend with requests
/// their limits may yet refuse, and refuse the others as `backend_full` meanwhile.
#[tokio::test]
async fn a_request_waiting_on_its_owner_holds_no_slot_of_its_backend() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_store, relay) = behind_a_relay(None).await;
            let (upstream, held) = scripted_upstream().await;
            let mut config = synchronous_in(
                everything_config(upstream),
                &[("per-client", 10)],
                std::slice::from_ref(&relay.address),
                10_000,
                "deny",
            );
            config.upstreams.get_mut("up").unwrap().protection =
                Some(edgerush_config::Protection {
                    max_in_flight: std::num::NonZeroU32::MIN,
                    queue: None,
                });
            let (proxy, mut sends) = serving(&config, 1).await;
            let in_flight = || {
                let snapshot = proxy.current.load();
                let protected = snapshot.protected[0].as_ref().expect("`up` is protected");
                protected.counts[0].in_flight()
            };
            relay.shut_all();
            let send = sends.remove(0);
            let mut send = within(send.ready()).await.unwrap();
            let request = Request::get("http://example.test/silent")
                .version(Version::HTTP_2)
                .body(())
                .unwrap();
            let (_response, _) = send.send_request(request, true).unwrap();
            // Long past its routing, and well short of its owner's 10 s.
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert!(held.borrow().is_empty(), "sent before its owner answered");
            assert_eq!(in_flight(), 0, "a slot held while its limits decide");
            relay.open_all();
            until(|| held.borrow().len() == 1).await;
            assert_eq!(in_flight(), 1, "admitted, it takes its slot");
        })
        .await;
}

/// A client pinned to a pod that fills while its limits decide is sent to one with room, as
/// it would have been had the pod been full from the start, and pinned there (03 §6).
#[tokio::test]
async fn a_client_whose_pod_fills_while_its_owner_decides_is_pinned_to_another() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_store, relay) = behind_a_relay(None).await;
            let (first, _) = counting_upstream().await;
            let (second, _) = counting_upstream().await;
            let mut config = synchronous_in(
                everything_config(first),
                &[("per-client", 10)],
                std::slice::from_ref(&relay.address),
                10_000,
                "deny",
            );
            let up = config.upstreams.get_mut("up").unwrap();
            up.endpoints = edgerush_config::Endpoints::Listed(vec![first, second]);
            up.protection = Some(edgerush_config::Protection {
                max_in_flight: std::num::NonZeroU32::MIN,
                queue: None,
            });
            up.session_persistence = Some(edgerush_config::SessionPersistence {
                cookie: "pin".to_owned(),
                path: "/".to_owned(),
                max_age_seconds: None,
            });
            let (proxy, mut sends) = serving(&config, 1).await;
            let snapshot = proxy.current.load_full();
            let persisting = snapshot.persisting(0).unwrap();
            let none = crate::persistence::Pins::read(std::iter::empty(), b"pin");
            let cookies = [0, 1].map(|at| {
                let cookie = persisting.set_cookie(&none, at, false).unwrap();
                cookie.to_str().unwrap().to_owned()
            });
            let pinned = cookies[0].split(';').next().unwrap();

            let protected = snapshot.protected[0].as_ref().unwrap();
            let hold = |at: usize| {
                edgerush_protection::PodCount::take(&protected.counts[at], protected.cap).unwrap()
            };

            let send = sends.remove(0);
            for (brought, outcome) in [(pinned, "full"), ("theme=dark", "new")] {
                relay.shut_all();
                // The first pod alone has room, for whichever client looks.
                let other = hold(1);
                let mut send = within(send.clone().ready()).await.unwrap();
                let request = Request::get("http://example.test/")
                    .version(Version::HTTP_2)
                    .header("cookie", brought)
                    .body(())
                    .unwrap();
                let (response, _) = send.send_request(request, true).unwrap();
                // Long past its routing, and well short of its owner's 10 s.
                tokio::time::sleep(Duration::from_millis(300)).await;
                drop(other);
                let _full = hold(0);
                relay.open_all();
                let response = within(response).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK, "{outcome}");
                assert_eq!(response.headers()["set-cookie"], cookies[1], "{outcome}");
                let counted = format!(
                    r#"edgerush_upstream_session_persistence_total{{upstream="up",outcome="{outcome}"}}"#
                );
                assert_eq!(metric(&proxy.metrics(), &counted), Some(1), "{outcome}");
            }
        })
        .await;
}

/// A key whose pod fills while its limits decide goes to the next in line for it, as it would
/// have had the pod been full from the start (03 §6).
#[tokio::test]
async fn a_key_whose_pod_fills_while_its_owner_decides_goes_to_the_next_in_line() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_store, relay) = behind_a_relay(None).await;
            let mut pods = Vec::new();
            for _ in 0..4 {
                pods.push(counting_upstream().await);
            }
            let mut config = synchronous_in(
                everything_config(pods[0].0),
                &[("per-client", 10)],
                std::slice::from_ref(&relay.address),
                10_000,
                "deny",
            );
            let up = config.upstreams.get_mut("up").unwrap();
            up.endpoints =
                edgerush_config::Endpoints::Listed(pods.iter().map(|(pod, _)| *pod).collect());
            up.protection = Some(edgerush_config::Protection {
                max_in_flight: std::num::NonZeroU32::MIN,
                queue: None,
            });
            up.consistent_hash = Some(edgerush_config::ConsistentHash::Header("x-tenant".into()));
            let (proxy, mut sends) = serving(&config, 1).await;
            let snapshot = proxy.current.load_full();
            let key = crate::hashing::Key::of(b"acme");
            let scores: Vec<u64> = snapshot.hashing(0).unwrap().scores(key).collect();
            let mut line = [0, 1, 2, 3];
            line.sort_by_key(|at| std::cmp::Reverse(scores[*at]));
            let protected = snapshot.protected[0].as_ref().unwrap();

            let send = sends.remove(0);
            for n in 1..=4 {
                relay.shut_all();
                let mut send = within(send.clone().ready()).await.unwrap();
                let request = Request::get("http://example.test/")
                    .version(Version::HTTP_2)
                    .header("x-tenant", "acme")
                    .body(())
                    .unwrap();
                let (response, _) = send.send_request(request, true).unwrap();
                // Long past its routing, and well short of its owner's 10 s.
                tokio::time::sleep(Duration::from_millis(300)).await;
                let own = &protected.counts[line[0]];
                let _full = edgerush_protection::PodCount::take(own, protected.cap).unwrap();
                relay.open_all();
                assert_eq!(within(response).await.unwrap().status(), StatusCode::OK);
                let counted =
                    r#"edgerush_upstream_consistent_hash_total{upstream="up",outcome="full"}"#;
                assert_eq!(metric(&proxy.metrics(), counted), Some(n));
            }
            // Each counts its connections, which carry one request after another.
            let opened = line.map(|at| pods[at].1.load(std::sync::atomic::Ordering::SeqCst));
            assert_eq!(opened, [0, 1, 0, 0], "each to the next in line");
        })
        .await;
}

/// `config` with its first route's first rule under one limit, the dry run `trial`: a bucket
/// of a thousand keyed by the client.
fn under_a_dry_run(mut config: Config) -> Config {
    config.routes[0].rules[0].rate_limits = vec!["trial".to_owned()];
    config.limits = Some(
        serde_saphyr::from_str(
            "limits:\n  - { name: trial, key: client, model: { bucket: { rate: 10/h, burst: 1000 } }, dry_run: true }\n",
        )
        .unwrap(),
    );
    config
}

/// How many requests under the dry run `trial` came to `outcome`, as `proxy` counts them.
fn trial(proxy: &Proxy, outcome: &str) -> Option<u64> {
    let name =
        format!(r#"edgerush_rate_limit_decisions_total{{limit="trial",outcome="{outcome}"}}"#);
    metric(&proxy.metrics(), &name)
}

/// Dry runs wait on their owners in places of their own, so many a worker (06 §2): with an
/// owner that says nothing, every request goes on at once, its dry run waiting, and past
/// the places a dry run is not asked at all, counted `dry_run_uncounted` there and then.
/// Those asked are counted when the owner answers. Nothing else bounds them: a dry run holds
/// up no request, and they are asked on the streams the limits that refuse ask on.
#[tokio::test]
async fn a_dry_run_with_no_place_to_wait_in_is_not_asked() {
    use crate::ratelimit::MOST_DRY_RUNS_WAITING;

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_store, relay) = behind_a_relay(None).await;
            let (upstream, _) = counting_upstream().await;
            let config = synchronous_in(
                everything_config(upstream),
                &[("trial", 1)],
                std::slice::from_ref(&relay.address),
                10_000,
                "deny",
            );
            // Checks slow to miss: the pod stays up while it says nothing.
            let config = with_checks(under_a_dry_run(config), 100, 5_000, 3);
            let (proxy, mut sends) = serving(&config, 1).await;
            // One answered first: the worker's stream is open, and the pod's table told.
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            until(|| trial(&proxy, "admitted") == Some(1)).await;
            relay.shut_all();
            let answers = send_round(&mut sends, MOST_DRY_RUNS_WAITING + 40).await;
            assert!(statuses(&answers).iter().all(|status| *status == 200));
            assert_eq!(trial(&proxy, "dry_run_uncounted"), Some(40));
            assert_eq!(trial(&proxy, "admitted"), Some(1), "none answered yet");
            relay.open_all();
            let asked = 1 + u64::try_from(MOST_DRY_RUNS_WAITING).unwrap();
            until(|| trial(&proxy, "admitted") == Some(asked)).await;
            assert_eq!(trial(&proxy, "dry_run_uncounted"), Some(40));
            assert_eq!(trial(&proxy, "dry_run_refused"), Some(0));
        })
        .await;
}

/// A dry run's place is its own, with the bytes its keys carry: a limit that refuses is
/// asked however many dry runs wait, and a dry run whose bytes do not fit is not asked
/// though a place is free. The place comes back when the dry run is let go of.
#[tokio::test]
async fn a_synchronous_dry_runs_place_is_its_own_and_comes_back() {
    use crate::ratelimit::synchronous::SyncLimiter;
    use crate::ratelimit::{Limited, Undecided};

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_store, relay) = behind_a_relay(None).await;
            let (upstream, _) = counting_upstream().await;
            let config = synchronous_in(
                everything_config(upstream),
                &[("trial", 1)],
                std::slice::from_ref(&relay.address),
                10_000,
                "deny",
            );
            let config = with_checks(under_a_dry_run(config), 100, 5_000, 3);
            let proxy = started(&config, 1);
            let (snapshot, process) = proxy.sync_limits();
            let limiter = SyncLimiter::new(process.unwrap(), 0);
            let rule = Arc::clone(&snapshot.config.rules_of(0)[0]);
            relay.shut_all();
            let client = |last: u8| crate::forwarding::Requester {
                address: Ipv4Addr::new(203, 0, 113, last).into(),
                peer: Some(Ipv4Addr::new(203, 0, 113, last).into()),
            };
            let dry_run = |last: u8| limiter.decide_dry_run(&rule.limits, 0b1, client(last));
            limiter.set_most_dry_runs_waiting(1);
            let Limited::Later(first) = dry_run(1) else {
                panic!("not asked about");
            };
            assert!(matches!(dry_run(2), Limited::Undecided(Undecided::Full)));
            assert!(
                matches!(
                    limiter.decide_all(&rule.limits, 0b1, client(3)),
                    Limited::Later(_)
                ),
                "a limit that refuses waits in no dry run's place"
            );
            drop(first);
            let Limited::Later(_again) = dry_run(4) else {
                panic!("its place not given back");
            };
            // A place free, and room for no key.
            limiter.set_most_dry_runs_waiting(2);
            limiter.set_most_dry_runs_waiting_bytes(1);
            assert!(matches!(dry_run(5), Limited::Undecided(Undecided::Full)));
        })
        .await;
}

/// The pod a look chose fills while the request's owner decides it: admitted, the request
/// takes another pod with room, as its pick would have (25 §4). With every pod full by
/// then, it is refused `backend_full` — charged, the rare refusal a look cannot rule out
/// (25 §5).
#[tokio::test]
async fn a_pod_that_fills_while_its_owner_decides_is_passed_over_at_the_take() {
    use edgerush_protection::PodCount;
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_store, relay) = behind_a_relay(None).await;
            let (a, held_at_a) = scripted_upstream().await;
            let (b, held_at_b) = scripted_upstream().await;
            let mut config = synchronous_in(
                everything_config(a),
                &[("per-client", 10)],
                std::slice::from_ref(&relay.address),
                10_000,
                "deny",
            );
            let up = config.upstreams.get_mut("up").unwrap();
            up.endpoints = edgerush_config::Endpoints::Listed(vec![a, b]);
            up.protection = Some(edgerush_config::Protection {
                max_in_flight: std::num::NonZeroU32::MIN,
                queue: None,
            });
            let (proxy, mut sends) = serving(&config, 1).await;
            let counts = Arc::clone(proxy.current.load().protected[0].as_ref().unwrap());
            let fill = |at: usize| PodCount::take(&counts.counts[at], std::num::NonZeroU32::MIN);
            let mut send = within(sends.remove(0).ready()).await.unwrap();
            let mut ask = || {
                let request = Request::get("http://example.test/silent")
                    .version(Version::HTTP_2)
                    .body(())
                    .unwrap();
                send.send_request(request, true).unwrap().0
            };
            let passed = r#"edgerush_upstream_protection_passed_over_total{upstream="up"}"#;

            // `b` full at the look, which chooses `a`; `a` full and `b` free by the take.
            let held = fill(1).expect("`b` has room");
            relay.shut_all();
            let _first = ask();
            tokio::time::sleep(Duration::from_millis(300)).await;
            let also = fill(0).expect("the look took nothing at `a`");
            drop(held);
            relay.open_all();
            until(|| held_at_b.borrow().len() == 1).await;
            assert!(held_at_a.borrow().is_empty());
            assert_eq!(
                metric(&proxy.metrics(), passed),
                Some(2),
                "at the look and the take"
            );

            // Room at `a` at the look, none anywhere by the take.
            drop(also);
            relay.shut_all();
            let second = ask();
            tokio::time::sleep(Duration::from_millis(300)).await;
            let _also = fill(0).expect("the look took nothing at `a`");
            relay.open_all();
            let answer = within(second).await.unwrap();
            assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
            let scrape = proxy.metrics();
            let refused =
                r#"edgerush_upstream_protection_refused_total{upstream="up",reason="backend_full"}"#;
            assert_eq!(metric(&scrape, refused), Some(1), "{scrape}");
            let admitted =
                r#"edgerush_rate_limit_decisions_total{limit="per-client",outcome="admitted"}"#;
            assert_eq!(metric(&scrape, admitted), Some(2), "charged: {scrape}");
            assert!(held_at_a.borrow().is_empty() && held_at_b.borrow().len() == 1);
        })
        .await;
}

/// With `when_unreachable: local`, a seed out of reach leaves its keys to the process's own
/// buckets, which its workers share: a client is held to one bucket of ten across two
/// workers, refusals say when to come back, and the metrics count the requests decided
/// there and the process's one key.
#[tokio::test]
async fn with_local_an_owner_out_of_reach_is_decided_by_the_process_buckets() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_held, closed) = refusing();
            let closed = closed.to_string();
            let (upstream, _) = counting_upstream().await;
            let config = quick_checks(synchronous_in(
                everything_config(upstream),
                &[("per-client", 10)],
                std::slice::from_ref(&closed),
                100,
                "local",
            ));
            let (proxy, _, fronts) = serving_at(&config, 2).await;
            // Marked down first, so that no request waits for it and the buckets' waits are
            // exact; the clients connect only then, as a connection waiting that long for its
            // first request is closed.
            marked(&proxy, &closed, true).await;
            let mut sends = Vec::new();
            for front in fronts {
                sends.push(h2_library_client(front, &::h2::client::Builder::new()).await);
            }
            let answers = send_round(&mut sends, 16).await;
            let statuses = statuses(&answers);
            assert_eq!(
                statuses.iter().filter(|s| **s == 200).count(),
                10,
                "{statuses:?}"
            );
            assert_eq!(
                statuses.iter().filter(|s| **s == 429).count(),
                6,
                "{statuses:?}"
            );
            for refused in answers.iter().filter(|a| a.status() == 429) {
                let after = refused.headers()["retry-after"].to_str().unwrap();
                assert!(after == "360" || after == "361", "retry-after {after}");
                assert_eq!(
                    refused.headers()["ratelimit"],
                    format!(r#""per-client";r=0;t={after}"#).as_str()
                );
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            let scrape = loop {
                let scrape = proxy.metrics();
                if metric(&scrape, "edgerush_rate_limit_keys") == Some(1)
                    || Instant::now() > deadline
                {
                    break scrape;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            };
            assert_eq!(
                metric(&scrape, "edgerush_rate_limit_keys"),
                Some(1),
                "{scrape}"
            );
            assert_eq!(
                metric(
                    &scrape,
                    r#"edgerush_rate_limit_unreachable_total{action="local"}"#
                ),
                Some(16)
            );
        })
        .await;
}

/// With `when_unreachable: local`, a rolling window is decided by the process's own keys
/// too, in the limit's slots: ten an hour in 60 slots, across two workers, the rest told to
/// come back once the oldest admission's slot has left the window, up to a minute early.
#[tokio::test]
async fn with_local_an_owner_out_of_reach_decides_a_rolling_window_locally() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_held, closed) = refusing();
            let closed = closed.to_string();
            let (upstream, _) = counting_upstream().await;
            let mut config = synchronous_in(
                    everything_config(upstream),
                    &[("per-client", 10)],
                    &[closed],
                    100,
                    "local",
                );
            config.limits = Some(serde_saphyr::from_str("limits:\n  - { name: per-client, key: client, model: { rolling_window: { limit: 10, window: 1h, slots: 60 } } }\n").unwrap());
            let (proxy, mut sends) = serving(&config, 2).await;
            let answers = send_round(&mut sends, 16).await;
            let statuses = statuses(&answers);
            assert_eq!(
                statuses.iter().filter(|s| **s == 200).count(),
                10,
                "{statuses:?}"
            );
            assert_eq!(
                statuses.iter().filter(|s| **s == 429).count(),
                6,
                "{statuses:?}"
            );
            for refused in answers.iter().filter(|a| a.status() == 429) {
                let after = refused.headers()["retry-after"].to_str().unwrap();
                let seconds: u64 = after.parse().unwrap();
                assert!((3_540..=3_600).contains(&seconds), "retry-after {after}");
                assert_eq!(
                    refused.headers()["ratelimit"],
                    format!(r#""per-client";r=0;t={after}"#).as_str()
                );
            }
            assert_eq!(
                metric(
                    &proxy.metrics(),
                    r#"edgerush_rate_limit_unreachable_total{action="local"}"#
                ),
                Some(16)
            );
        })
        .await;
}

/// The process's own buckets are kept from one outage to the next: a client that spent its
/// bucket while its owner was out of reach, then was decided by the owner once it was back,
/// finds the bucket still spent when the owner goes again — not a fresh one.
#[tokio::test]
async fn local_buckets_carry_over_from_one_outage_to_the_next() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (store, relay) = behind_a_relay(None).await;
            relay.shut_all();
            let (upstream, _) = counting_upstream().await;
            let config = quick_checks(synchronous_in(
                everything_config(upstream),
                &[("per-client", 10)],
                std::slice::from_ref(&relay.address),
                100,
                "local",
            ));
            let (proxy, mut sends, fronts) = serving_at(&config, 1).await;
            let first = statuses(&send_round(&mut sends, 11).await);
            assert_eq!(first[..10], [200; 10], "{first:?}");
            assert_eq!(first[10], 429, "the local bucket spent");
            relay.open_all();
            marked(&proxy, &relay.address, false).await;
            let mut sends = connected(&fronts).await;
            assert_eq!(
                statuses(&send_round(&mut sends, 1).await),
                [200],
                "the owner's own bucket"
            );
            store.stop(0).await;
            assert_eq!(
                statuses(&send_round(&mut sends, 2).await),
                [429, 429],
                "the local bucket as the last outage left it"
            );
        })
        .await;
}

/// With `when_unreachable: local` and one owner out of reach, only its keys are decided
/// locally, the others asked of their owners: refused locally, the refusal names the limit
/// whose key that was, by its place among the request's, and the owner that admitted is
/// given its charge back.
#[tokio::test]
async fn with_local_only_the_keys_out_of_reach_are_decided_locally() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // Slow to take a pod out, so that the one stopped keeps its keys, out of reach;
            // three, so that the two left are a majority and serve.
            let mut listeners = Vec::new();
            for _ in 0..3 {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap().to_string();
                listeners.push((listener, address));
            }
            let store = Store::formed(listeners, &holding_config(), None).await;
            let (upstream, _) = counting_upstream().await;
            let (config, keys) =
                two_owners(&store, upstream, &store.addresses(), 200, "local").await;
            let ((_, answered_key), (out_of_reach, out_key)) = (&keys[0], &keys[1]);
            let answering = store.owner_of(answered_key).await;
            store.stop(store.owner_of(out_key).await).await;
            // A key sent through the answering pod to the one stopped times out there,
            // which marks nothing down: the one stopped is marked down by its checks.
            let (_proxy, mut sends) = serving(&config, 1).await;
            assert_eq!(statuses(&send_round(&mut sends, 5).await), [200; 5]);
            // The answering owner's bucket full again; the local one spent.
            let address = &store.pods[answering].address;
            give_back_directly(address, answered_key, 5).await;
            let answers = send_round(&mut sends, 1).await;
            assert_eq!(statuses(&answers), [429]);
            let named = answers[0].headers()["ratelimit"].to_str().unwrap();
            assert!(
                named.starts_with(&format!(r#""{out_of_reach}";"#)),
                "{named}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(
                ask_directly(address, answered_key, 5).await,
                5,
                "its charge given back"
            );
        })
        .await;
}

/// The process's own buckets are swept, on their own thread: a key full and unused for a
/// second is forgotten. Read from the process itself, not from the metrics a worker writes
/// once a sweep: the key could come and go between two of those.
#[tokio::test]
async fn the_local_buckets_are_swept() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_held, closed) = refusing();
            let closed = closed.to_string();
            let (upstream, _) = counting_upstream().await;
            let mut config = synchronous_in(
                    everything_config(upstream),
                    &[("per-client", 10)],
                    &[closed],
                    100,
                    "local",
                );
            // A thousand a second, a bucket of one: full again a millisecond after its
            // request.
            config.limits = Some(
                serde_saphyr::from_str(
                    "limits:\n  - { name: per-client, key: client, model: { bucket: { rate: 1000/s, burst: 1 } } }\n",
                )
                .unwrap(),
            );
            let (proxy, mut sends) = serving(&config, 1).await;
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            let keys = |proxy: &Proxy| {
                let (_, process) = proxy.sync_limits();
                process.map(|process| process.usage().keys)
            };
            // Nothing forgets a key before it has gone a second unused.
            assert_eq!(keys(&proxy), Some(1), "the key made");
            let deadline = Instant::now() + Duration::from_secs(5);
            while keys(&proxy) != Some(0) {
                assert!(Instant::now() < deadline, "the key never forgotten");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
}

/// A relay to `to` that holds up everything `to` sends by `delay`: an owner whose answers
/// come late.
async fn slow_relay(to: SocketAddr, delay: Duration) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let Ok(server) = TcpStream::connect(to).await else {
                continue;
            };
            let (mut from_client, mut to_client) = client.into_split();
            let (mut from_server, mut to_server) = server.into_split();
            tokio::spawn(async move {
                let _ended = tokio::io::copy(&mut from_client, &mut to_server).await;
            });
            tokio::spawn(async move {
                let mut buffer = vec![0; 16_384];
                while let Ok(read) = from_server.read(&mut buffer).await
                    && read > 0
                {
                    tokio::time::sleep(delay).await;
                    if to_client.write_all(&buffer[..read]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    address
}

/// An owner whose answers come after the data plane gave up: its admission of a request
/// the data plane then refused is given back when it comes, and its admission of one the
/// data plane let on is kept, the charge counting a request that went on.
#[tokio::test]
async fn an_admission_that_comes_too_late_is_given_back_if_the_request_was_refused() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            for (when, status, left) in [("deny", 503, 5), ("allow", 200, 4)] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let owner = listener.local_addr().unwrap();
                let relay = slow_relay(owner, Duration::from_millis(300)).await;
                let _store =
                    Store::formed(vec![(listener, relay.clone())], &store_config(), None).await;
                let (upstream, _) = counting_upstream().await;
                let config = synchronous_in(
                    everything_config(upstream),
                    &[("per-client", 5)],
                    std::slice::from_ref(&relay),
                    100,
                    when,
                );
                let (_, key) = keys_of(&config).remove(0);
                let (proxy, mut sends) = serving(&config, 1).await;
                assert_eq!(
                    statuses(&send_round(&mut sends, 1).await),
                    [status],
                    "{when}"
                );
                assert_eq!(
                    metric(&proxy.metrics(), &asks(&relay, "timed_out")),
                    Some(1),
                    "given up on, not broken: {when}"
                );
                // Its late answer in, and anything given back with it.
                tokio::time::sleep(Duration::from_secs(2)).await;
                assert_eq!(
                    ask_directly(&owner.to_string(), &key, 5).await,
                    left,
                    "{when}"
                );
            }
        })
        .await;
}

/// A reload mid-outage carries its state across: one that changes `timeout_ms` keeps the
/// seed marked down, so requests are not made to wait again, nor is it marked down twice,
/// and the process's own buckets as they were spent, not full; one that leaves `local`
/// lets them go.
#[tokio::test]
async fn a_reload_mid_outage_keeps_the_pods_down_and_the_local_buckets() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // Accepts and says nothing.
            let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = silent.local_addr().unwrap().to_string();
            tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((socket, _)) = silent.accept().await {
                    held.push(socket);
                }
            });
            let (upstream, _) = counting_upstream().await;
            let in_mode = |timeout_ms, when| {
                quick_checks(synchronous_in(
                    everything_config(upstream),
                    &[("per-client", 10)],
                    std::slice::from_ref(&address),
                    timeout_ms,
                    when,
                ))
            };
            let (proxy, _, fronts) = serving_at(&in_mode(200, "local"), 1).await;
            marked(&proxy, &address, true).await;
            let mut sends = connected(&fronts).await;
            let first = statuses(&send_round(&mut sends, 11).await);
            assert_eq!(first[..10], [200; 10], "{first:?}");
            assert_eq!(first[10], 429);
            proxy
                .reload(compile(&in_mode(300, "local")).unwrap())
                .unwrap();
            let began = Instant::now();
            assert_eq!(
                statuses(&send_round(&mut sends, 1).await),
                [429],
                "still spent"
            );
            assert!(
                began.elapsed() < Duration::from_millis(300),
                "still marked down: {:?}",
                began.elapsed()
            );
            // Its checks go on missing under the new process: down still, marked once.
            tokio::time::sleep(Duration::from_millis(300)).await;
            let scrape = proxy.metrics();
            assert_eq!(of_pod(&scrape, "pod_down", &address), Some(1), "{scrape}");
            assert_eq!(
                of_pod(&scrape, "pod_marked_down_total", &address),
                Some(1),
                "{scrape}"
            );
            proxy
                .reload(compile(&in_mode(300, "deny")).unwrap())
                .unwrap();
            let mut sends = connected(&fronts).await;
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [503]);
        })
        .await;
}

/// A stream let go of while its pod was marked down ends only later, after the worker has
/// opened another to the same pod: its end is its own, and leaves the stream that replaced it
/// as it is — no request fails on it, and none has to open yet another.
#[tokio::test]
async fn a_stream_let_go_of_ends_without_touching_the_one_that_replaced_it() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_store, relay) = behind_a_relay(None).await;
            let (upstream, _) = counting_upstream().await;
            let config = quick_checks(synchronous_in(
                everything_config(upstream),
                &[("per-client", 100)],
                std::slice::from_ref(&relay.address),
                300,
                "deny",
            ));
            let (proxy, mut sends, fronts) = serving_behind(&config, 1, &relay).await;
            // Connection 1, opened with the limiter, answers.
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            // Then it and the checks' connection, 0, hold their answers: the pod is marked
            // down.
            relay.gate(1, false);
            relay.gate(0, false);
            marked(&proxy, &relay.address, true).await;
            let mut sends = connected(&fronts).await;
            // The worker lets go of connection 1, whose end the gate holds.
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [503]);
            // The checks answered again, the pod is up; a request opens connection 2.
            relay.gate(0, true);
            marked(&proxy, &relay.address, false).await;
            let mut sends = connected(&fronts).await;
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            assert_eq!(
                relay.accepted(),
                3,
                "the checks', the first, and the new one"
            );
            // Connection 1's end reaches its reader now.
            let deadline = Instant::now() + Duration::from_secs(5);
            relay.gate(1, true);
            while !relay.has_ended(1) {
                assert!(Instant::now() < deadline, "connection 1 never ended");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(statuses(&send_round(&mut sends, 3).await), [200, 200, 200]);
            assert_eq!(relay.accepted(), 3, "connection 2 carried on");
        })
        .await;
}

/// A connection the worker let go of while it was still being opened, opened only later,
/// after the worker had opened another to the same pod: it is closed, and the one that
/// replaced it carries on.
#[tokio::test]
async fn a_stream_let_go_of_while_opening_does_not_replace_the_one_after_it() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_store, relay) = behind_a_relay(None).await;
            let (upstream, _) = counting_upstream().await;
            let config = quick_checks(synchronous_in(
                everything_config(upstream),
                &[("per-client", 100)],
                std::slice::from_ref(&relay.address),
                300,
                "deny",
            ));
            let (proxy, mut sends, fronts) = serving_behind(&config, 1, &relay).await;
            // The limiter is made, and connection 1 opened, at the first request; its gate
            // is shut as soon as it is accepted, so its opening hangs and the ask times out.
            let first = send_round(&mut sends, 1);
            let shut_early = async {
                let deadline = Instant::now() + Duration::from_secs(5);
                while relay.accepted() < 2 {
                    assert!(Instant::now() < deadline, "connection 1 never came");
                    tokio::task::yield_now().await;
                }
                relay.gate(1, false);
            };
            let (first, ()) = tokio::join!(first, shut_early);
            assert_eq!(statuses(&first), [503]);
            // The checks' connection holds its answers too: the pod is marked down, and the
            // worker lets go of connection 1 while it is still opening.
            relay.gate(0, false);
            marked(&proxy, &relay.address, true).await;
            let mut sends = connected(&fronts).await;
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [503]);
            relay.gate(0, true);
            marked(&proxy, &relay.address, false).await;
            let mut sends = connected(&fronts).await;
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            assert_eq!(
                relay.accepted(),
                3,
                "the checks', the first, and the new one"
            );
            // Connection 1 opens now: it is closed, and connection 2 kept.
            let deadline = Instant::now() + Duration::from_secs(5);
            relay.gate(1, true);
            while !relay.has_ended(1) {
                assert!(Instant::now() < deadline, "connection 1 was kept");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(!relay.has_ended(2), "connection 2 let go of");
            assert_eq!(statuses(&send_round(&mut sends, 2).await), [200, 200]);
            assert_eq!(relay.accepted(), 3);
        })
        .await;
}

/// A reload that changes the synchronous section, or leaves the mode, has each worker let
/// go of its old limiter at its next sweep, with no request needed: its streams to the pods
/// close, and with them its hold on the old process, whose checks end with it.
#[tokio::test]
async fn a_reload_lets_go_of_the_old_limiter_and_its_streams() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_store, relay) = behind_a_relay(None).await;
            let (upstream, _) = counting_upstream().await;
            let in_mode = |timeout_ms| {
                synchronous_in(
                    everything_config(upstream),
                    &[("per-client", 100)],
                    std::slice::from_ref(&relay.address),
                    timeout_ms,
                    "deny",
                )
            };
            let (proxy, mut sends, fronts) = serving_behind(&in_mode(200), 1, &relay).await;
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            assert_eq!(relay.accepted(), 2, "the checks' and the limiter's");
            // The section changed: the old limiter's stream ends, though nothing asks, and
            // so do the old process's checks; the new process checks on a stream of its own.
            proxy.reload(compile(&in_mode(300)).unwrap()).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while !(relay.has_ended(1) && relay.has_ended(0)) {
                assert!(Instant::now() < deadline, "the old limiter was kept");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(relay.accepted(), 3, "the new checks'");
            // The client's connection went idle meanwhile: another.
            let mut sends = vec![h2_library_client(fronts[0], &::h2::client::Builder::new()).await];
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            assert_eq!(relay.accepted(), 4, "the new limiter's stream");
            // The mode left: the limiter goes, and its stream and checks with it.
            let mut local_mode = in_mode(300);
            local_mode.rate_limiting = Some(edgerush_config::RateLimiting {
                mode: edgerush_config::RateLimitMode::Local,
                max_key_bytes: None,
                service: None,
                synchronous: None,
                experimental_header_keys: None,
            });
            proxy.reload(compile(&local_mode).unwrap()).unwrap();
            while !(relay.has_ended(3) && relay.has_ended(2)) {
                assert!(Instant::now() < deadline, "the limiter outlived its mode");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
}

/// A reload that changes only the details of the section's TLS keeps the process and every
/// connection open to the pods, the checks' and the workers', so that a renewed certificate
/// does not have each worker dial every pod again (GitHub #847): only the connections dialled
/// after it show the new certificate. One that leaves TLS starts the process afresh, as its
/// streams dial otherwise.
#[tokio::test]
async fn a_renewed_certificate_keeps_the_connections_and_shows_on_the_next() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let authority = Authority::new("workloads");
            let (_store, relay) = behind_a_relay(Some(secured_pods(&authority))).await;
            let (upstream, _) = counting_upstream().await;
            let plain = synchronous_in(
                everything_config(upstream),
                &[("per-client", 100)],
                std::slice::from_ref(&relay.address),
                200,
                "deny",
            );
            let showing = |id: &str| {
                let shown = authority.issue(&["plane", id]);
                service_tls(plain.clone(), &authority.pem(), POD_ID, shown)
            };
            let (proxy, _, fronts) = serving_behind(&showing(PLANE_ID), 2, &relay).await;
            let mut first = connected(&fronts[..1]).await;
            assert_eq!(statuses(&send_round(&mut first, 1).await), [200]);
            assert_eq!(relay.accepted(), 2, "the checks' and the first worker's");
            let process = proxy.sync_limits().1.unwrap();
            let kept = || Arc::ptr_eq(&process, &proxy.sync_limits().1.unwrap());
            // Renewed: asked on the same connections, none dialled or ended.
            proxy.reload(compile(&showing(PLANE_ID)).unwrap()).unwrap();
            assert!(kept(), "kept");
            assert_eq!(statuses(&send_round(&mut first, 1).await), [200]);
            assert_eq!(relay.accepted(), 2, "none dialled");
            assert!(!relay.has_ended(0) && !relay.has_ended(1), "none ended");
            // Renewed with one the pods refuse: the second worker's first connection shows
            // it and is refused, while the first worker is answered on its own still.
            let other = "spiffe://cluster.test/ns/edge/sa/other";
            proxy.reload(compile(&showing(other)).unwrap()).unwrap();
            assert!(kept(), "kept");
            let mut second = connected(&fronts[1..]).await;
            assert_eq!(statuses(&send_round(&mut second, 1).await), [503]);
            assert_eq!(statuses(&send_round(&mut first, 1).await), [200]);
            // TLS left: afresh.
            proxy.reload(compile(&plain).unwrap()).unwrap();
            assert!(!kept(), "afresh");
        })
        .await;
}

/// The name of the metric of the times a worker gave a connection to the pod at `address`
/// up for a new one.
fn reconnects(address: &str) -> String {
    format!(r#"edgerush_rate_limit_pod_reconnects_total{{pod="{address}"}}"#)
}

/// `config` for a worker behind `relay`, one limit of a bucket of `burst`, waiting
/// `timeout_ms` and denying what is out of reach: `timeouts_before_reconnect` left out, at
/// 2.
fn reconnecting(upstream: SocketAddr, relay: &GatedRelay, burst: u64, timeout_ms: u64) -> Config {
    synchronous_in(
        everything_config(upstream),
        &[("per-client", burst)],
        std::slice::from_ref(&relay.address),
        timeout_ms,
        "deny",
    )
}

/// A worker whose asks time out twice in a row on its connection asks on a new one, and its
/// requests are answered again, the pod marked down for no one. The connection given up is
/// still read: the admissions its pod sent too late are given back when they come, and once
/// the last is read it is let go of, before its asks' waits and a second past are over. (The
/// gate is shut for well under the connection's keepalive, 1 s, which would drop it.)
#[tokio::test]
async fn a_connection_that_keeps_timing_out_is_replaced_and_drained() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_store, relay, direct) = behind_a_relay_reached(None).await;
            let (upstream, _) = counting_upstream().await;
            let config = reconnecting(upstream, &relay, 5, 300);
            let (_, key) = keys_of(&config).remove(0);
            let (proxy, mut sends, _) = serving_behind(&config, 1, &relay).await;
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            relay.gate(1, false);
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [503]);
            assert_eq!(relay.accepted(), 2, "one timeout: the same connection");
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [503]);
            let replaced = Instant::now();
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            assert_eq!(relay.accepted(), 3, "a new connection after the second");
            let scrape = proxy.metrics();
            assert_eq!(
                metric(
                    &scrape,
                    &format!(r#"edgerush_rate_limit_pod_down{{pod="{}"}}"#, relay.address)
                ),
                Some(0),
                "down for no one: {scrape}"
            );
            assert_eq!(metric(&scrape, &reconnects(&relay.address)), Some(1));
            // The two late admissions come through on connection 1, and it is let go of.
            relay.gate(1, true);
            while !relay.has_ended(1) {
                assert!(
                    replaced.elapsed() < Duration::from_millis(1_000),
                    "connection 1 kept until its bound (1.3 s), or for good"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(!relay.has_ended(2), "the new one carries on");
            tokio::time::sleep(Duration::from_millis(300)).await;
            // Charged for the two answered alone: the late two given back.
            assert_eq!(ask_directly(&direct, &key, 5).await, 3);
        })
        .await;
}

/// An answer read between two timeouts starts the count again: a timeout, an answer, a
/// timeout keeps the connection; a second timeout in a row replaces it.
#[tokio::test]
async fn an_answer_between_timeouts_keeps_the_connection() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_store, relay) = behind_a_relay(None).await;
            let (upstream, _) = counting_upstream().await;
            let (proxy, mut sends, _) =
                serving_behind(&reconnecting(upstream, &relay, 100, 100), 1, &relay).await;
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            relay.gate(1, false);
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [503]);
            relay.gate(1, true);
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            relay.gate(1, false);
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [503]);
            // Kept: this one goes on connection 1 too, and times out.
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [503]);
            assert_eq!(relay.accepted(), 2, "the count began again at the answer");
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            assert_eq!(relay.accepted(), 3, "two in a row: replaced");
            assert_eq!(
                metric(&proxy.metrics(), &reconnects(&relay.address)),
                Some(1)
            );
        })
        .await;
}

/// One connection drains at a time: while the one given up is still read, timeouts on its
/// replacement open no third; once it is gone (at its bound, or dropped by its keepalive
/// first, its gate shut; the bound alone is the unit tests'), two timeouts in a row replace
/// the second.
#[tokio::test]
async fn one_connection_drains_at_a_time() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_store, relay) = behind_a_relay(None).await;
            let (upstream, _) = counting_upstream().await;
            let (proxy, mut sends, fronts) =
                serving_behind(&reconnecting(upstream, &relay, 100, 100), 1, &relay).await;
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            relay.gate(1, false);
            assert_eq!(statuses(&send_round(&mut sends, 2).await), [503, 503]);
            let replaced = Instant::now();
            // Connection 2 opens and answers (one still opening is new already, and its
            // timeouts count for nothing), then holds its answers too.
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            relay.gate(2, false);
            assert_eq!(statuses(&send_round(&mut sends, 3).await), [503, 503, 503]);
            assert!(
                replaced.elapsed() < Duration::from_millis(1_100),
                "still draining: {:?}",
                replaced.elapsed()
            );
            assert_eq!(
                relay.accepted(),
                3,
                "no third of the worker's while the first drains"
            );
            // Connection 2 answers meanwhile, so that its keepalive keeps it, and its count
            // begins again; connection 1, still shut, goes.
            relay.gate(2, true);
            tokio::time::sleep(Duration::from_millis(1_300).saturating_sub(replaced.elapsed()))
                .await;
            // The client's connection went idle meanwhile: another.
            let mut sends = vec![h2_library_client(fronts[0], &::h2::client::Builder::new()).await];
            relay.gate(2, false);
            assert_eq!(statuses(&send_round(&mut sends, 2).await), [503, 503]);
            assert_eq!(relay.accepted(), 3);
            relay.open_all();
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            assert_eq!(relay.accepted(), 4, "replaced, none draining now");
            assert_eq!(
                metric(&proxy.metrics(), &reconnects(&relay.address)),
                Some(2)
            );
        })
        .await;
}

/// A relay in front of a pod, at a loopback IP of its own, that drops every connection a
/// data plane makes to it — from 127.0.0.1, where the pods dial from theirs — once told:
/// a data plane cut off from one pod alone (membership-design.md, F12).
struct CutRelay {
    address: String,
    cut: Arc<std::sync::atomic::AtomicBool>,
}

impl CutRelay {
    async fn at(ip: IpAddr, to: SocketAddr) -> Self {
        let listener = TcpListener::bind((ip, 0)).await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let cut = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cutting = Arc::clone(&cut);
        tokio::spawn(async move {
            while let Ok((mut client, from)) = listener.accept().await {
                if cutting.load(Ordering::Relaxed) && from.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) {
                    continue;
                }
                tokio::spawn(async move {
                    if let Ok(mut server) = TcpStream::connect(to).await {
                        let _ended = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                    }
                });
            }
        });
        Self { address, cut }
    }
}

/// A data plane cut off from a key's owner alone, the pods hearing each other, sends the key
/// through another pod, which forwards it: counted once, at the owner, not left to
/// `when_unreachable`.
#[tokio::test]
async fn a_key_whose_owner_is_cut_off_from_the_data_plane_is_forwarded() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut relays = Vec::new();
            let mut listeners = Vec::new();
            let mut direct = Vec::new();
            for at in 0..3_u8 {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let to = listener.local_addr().unwrap();
                let relay = CutRelay::at(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 20 + at)), to).await;
                listeners.push((listener, relay.address.clone()));
                direct.push(to.to_string());
                relays.push(relay);
            }
            let store = Store::formed(listeners, &store_config(), None).await;
            let (upstream, _) = counting_upstream().await;
            let config = synchronous_in(
                everything_config(upstream),
                &[("per-client", 5)],
                &store.addresses(),
                1_000,
                "deny",
            );
            let (_, key) = keys_of(&config).remove(0);
            let owner = store.owner_of(&key).await;
            relays[owner].cut.store(true, Ordering::Relaxed);
            let (_proxy, mut sends) = serving(&config, 1).await;
            // The first request makes the worker's limiter, whose seeds tell it the table as
            // their streams open; asked of a seed before that, it is forwarded all the same.
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            // The table in, the next is asked of its owner, never reached, and sent another way.
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            // Each counted once, at the owner: three left of its five.
            assert_eq!(ask_directly(&direct[owner], &key, 5).await, 3);
        })
        .await;
}

/// A key whose owner is gone, not yet failed over, is forwarded through a pod that serves,
/// and times out there: the owner gone is marked down by its checks, and the pods that
/// forward its keys are not, however their asks time out.
#[tokio::test]
async fn an_owner_gone_is_marked_down_and_the_pods_forwarding_its_keys_are_not() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut listeners = Vec::new();
            for _ in 0..3 {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap().to_string();
                listeners.push((listener, address));
            }
            // Slow to take a pod out, so that the one stopped keeps its shards.
            let store = Store::formed(listeners, &holding_config(), None).await;
            let (upstream, _) = counting_upstream().await;
            let config = quick_checks(synchronous_in(
                everything_config(upstream),
                &[("per-client", 100)],
                &store.addresses(),
                200,
                "deny",
            ));
            let (_, key) = keys_of(&config).remove(0);
            let owner = store.owner_of(&key).await;
            let (proxy, mut sends, fronts) = serving_at(&config, 1).await;
            // The worker's table in, from its first request.
            assert_eq!(statuses(&send_round(&mut sends, 1).await), [200]);
            tokio::time::sleep(Duration::from_millis(300)).await;
            store.stop(owner).await;
            marked(&proxy, &store.pods[owner].address, true).await;
            let mut sends = connected(&fronts).await;
            assert_eq!(statuses(&send_round(&mut sends, 4).await), [503; 4]);
            let scrape = proxy.metrics();
            let forwarders: Vec<&ServedPod> = (0..3)
                .filter(|at| *at != owner)
                .map(|at| &store.pods[at])
                .collect();
            let timed_out: u64 = forwarders
                .iter()
                .filter_map(|pod| metric(&scrape, &asks(&pod.address, "timed_out")))
                .sum();
            assert!(timed_out >= 2, "forwarded and timed out: {scrape}");
            for pod in forwarders {
                assert_eq!(
                    of_pod(&scrape, "pod_down", &pod.address),
                    Some(0),
                    "{}: {scrape}",
                    pod.address
                );
            }
        })
        .await;
}

/// The asks of a key whose owner is gone and not yet failed over, forwarded by a pod that
/// answers nothing for them, are forgotten a while after their requests were refused: the
/// worker's stream to that pod stays open, so nothing else would ever let go of them, for as
/// long as the store has no majority to name another owner.
#[tokio::test]
async fn asks_forwarded_to_an_owner_gone_are_forgotten_after_their_refusals() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut listeners = Vec::new();
            for _ in 0..3 {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap().to_string();
                listeners.push((listener, address));
            }
            let store = Store::formed(listeners, &holding_config(), None).await;
            // Every ask forwarded, none decided from a copy.
            for pod in &store.pods {
                pod.pod.set_forwarder_decides(false).await;
            }
            let (upstream, _) = counting_upstream().await;
            let mut config = quick_checks(synchronous_in(
                everything_config(upstream),
                &[("per-client", 100)],
                &store.addresses(),
                50,
                "deny",
            ));
            // The stream kept however many time out in a row, as answers for other keys
            // between them keep it.
            config
                .rate_limiting
                .as_mut()
                .and_then(|limiting| limiting.synchronous.as_mut())
                .unwrap()
                .timeouts_before_reconnect = Some(1_000);
            let (_, key) = keys_of(&config).remove(0);
            let owner = store.owner_of(&key).await;
            let proxy = started(&config, 1);
            let worker = Worker::made(Arc::clone(&proxy), H1Limits::default(), SHORT, 0, None);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _maintained = tokio::task::spawn_local(Rc::clone(&worker).maintain());
            let _serving = tokio::task::spawn_local(Rc::clone(&worker).serve(0, socket));
            // The worker's table in, from its first request.
            let mut sends = connected(&[front]).await;
            send_round(&mut sends, 1).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            store.stop(owner).await;
            marked(&proxy, &store.pods[owner].address, true).await;
            let waiting = || {
                let held = worker.limiter.borrow();
                let crate::serve::respond::Limiting::Synchronous(limiter) =
                    held.as_ref().unwrap().1.as_ref()
                else {
                    panic!("expected a synchronous limiter");
                };
                limiter.asks_waiting()
            };
            let mut sends = connected(&[front]).await;
            let asked = Instant::now();
            assert_eq!(statuses(&send_round(&mut sends, 5).await), [503; 5]);
            assert!(waiting() >= 5, "given up on, an answer may come yet");
            // A second past each one's wait, and the sweep after it, every second.
            while waiting() > 0 {
                assert!(
                    asked.elapsed() < Duration::from_secs(10),
                    "{} asks never forgotten",
                    waiting()
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let scrape = proxy.metrics();
            for pod in &store.pods {
                assert_eq!(
                    of_pod(&scrape, "pod_reconnects_total", &pod.address),
                    Some(0),
                    "its stream never replaced"
                );
            }
        })
        .await;
}
