use super::*;
use edgerush_cluster::generation_of;
use edgerush_kubernetes::Scope;
use edgerush_kubernetes::testing::{Answer, Fake, answer, token};
use edgerush_ratelimit_service::cluster::pod::{StorePod, StoreServer};
use edgerush_ratelimit_service::secure;
use k8s_openapi::api::core::v1::{PodCondition, PodStatus};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time};
use k8s_openapi::jiff::{SignedDuration, Timestamp};
use std::cell::RefCell;

fn now() -> Timestamp {
    "2026-11-29T12:00:00Z".parse().unwrap()
}

fn ago(seconds: i64) -> Time {
    Time(now() - SignedDuration::from_secs(seconds))
}

/// A pod at `ip`, of `phase`.
fn pod(name: &str, ip: Option<&str>, phase: &str) -> Pod {
    Pod {
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            ..ObjectMeta::default()
        },
        status: Some(PodStatus {
            phase: Some(phase.to_owned()),
            pod_ip: ip.map(str::to_owned),
            ..PodStatus::default()
        }),
        ..Pod::default()
    }
}

fn condition(kind: &str, status: &str, reason: Option<&str>, since: Time) -> PodCondition {
    PodCondition {
        type_: kind.to_owned(),
        status: status.to_owned(),
        reason: reason.map(str::to_owned),
        last_transition_time: Some(since),
        ..PodCondition::default()
    }
}

/// `pod` Terminating since a minute ago.
fn terminating(mut pod: Pod) -> Pod {
    pod.metadata.deletion_timestamp = Some(ago(60));
    pod
}

/// `pod` with `conditions`.
fn with(mut pod: Pod, conditions: Vec<PodCondition>) -> Pod {
    if let Some(status) = pod.status.as_mut() {
        status.conditions = Some(conditions);
    }
    pod
}

/// `pod` as the taint manager leaves one on a node not ready: Terminating, a disruption
/// target for it, and not Ready for `seconds`.
fn on_a_lost_node(pod: Pod, seconds: i64) -> Pod {
    with(
        terminating(pod),
        vec![
            condition(
                "DisruptionTarget",
                "True",
                Some("DeletionByTaintManager"),
                ago(seconds),
            ),
            condition("Ready", "False", None, ago(seconds)),
        ],
    )
}

/// A pod runs while it has an IP and has not ended, reached at its IP and the service's port,
/// an IPv6 one in brackets.
#[test]
fn a_pod_runs_at_its_ip_while_it_has_one_and_has_not_ended() {
    let pods = [
        pod("a", Some("10.1.2.3"), "Running"),
        pod("b", Some("fd00::7"), "Running"),
        pod("c", None, "Pending"),
        pod("d", Some("10.1.2.4"), "Pending"),
        pod("e", Some("10.1.2.5"), "Failed"),
        pod("f", Some("10.1.2.6"), "Succeeded"),
    ];
    assert_eq!(
        running(&pods, now(), 7000),
        ["10.1.2.3:7000", "[fd00::7]:7000", "10.1.2.4:7000"]
    );
}

/// A pod Terminating still runs, draining, until it is gone from the API; unless the taint
/// manager deletes it on a node not ready, where it is gone once not Ready for 60 s.
#[test]
fn a_pod_terminating_runs_unless_on_a_node_lost_for_a_minute() {
    let draining = terminating(pod("a", Some("10.0.0.1"), "Running"));
    assert_eq!(running(&[draining], now(), 7000), ["10.0.0.1:7000"]);
    let lost = |seconds| on_a_lost_node(pod("b", Some("10.0.0.2"), "Running"), seconds);
    assert_eq!(running(&[lost(59)], now(), 7000), ["10.0.0.2:7000"]);
    assert!(running(&[lost(60)], now(), 7000).is_empty());
    assert!(running(&[lost(600)], now(), 7000).is_empty());
}

/// Only the taint manager's deletion on a node not ready lets a pod go before it is gone from
/// the API: one evicted through the API drains as any other, and one on a node not ready that
/// is not yet deleted, or that is Ready again, still runs.
#[test]
fn only_a_deletion_on_a_node_not_ready_lets_a_pod_go_early() {
    let evicted = with(
        terminating(pod("a", Some("10.0.0.1"), "Running")),
        vec![
            condition(
                "DisruptionTarget",
                "True",
                Some("EvictionByEvictionAPI"),
                ago(600),
            ),
            condition("Ready", "False", None, ago(600)),
        ],
    );
    let not_deleted = with(
        pod("b", Some("10.0.0.2"), "Running"),
        vec![
            condition(
                "DisruptionTarget",
                "True",
                Some("DeletionByTaintManager"),
                ago(600),
            ),
            condition("Ready", "False", None, ago(600)),
        ],
    );
    let ready = with(
        terminating(pod("c", Some("10.0.0.3"), "Running")),
        vec![
            condition(
                "DisruptionTarget",
                "True",
                Some("DeletionByTaintManager"),
                ago(600),
            ),
            condition("Ready", "True", None, ago(600)),
        ],
    );
    let unknown = with(
        terminating(pod("d", Some("10.0.0.4"), "Running")),
        vec![condition(
            "DisruptionTarget",
            "True",
            Some("DeletionByTaintManager"),
            ago(600),
        )],
    );
    assert_eq!(
        running(&[evicted, not_deleted, ready, unknown], now(), 7000),
        [
            "10.0.0.1:7000",
            "10.0.0.2:7000",
            "10.0.0.3:7000",
            "10.0.0.4:7000"
        ]
    );
}

fn naming() -> Naming {
    Naming {
        generation: 3,
        named: [
            (17, "10.0.0.1:7000".to_owned()),
            (u64::MAX - 1, "[fd00::7]:7000".to_owned()),
        ]
        .into(),
        latest: ((3 << 32) | 5, 9),
    }
}

/// A naming kept in status comes back whole, each member's id in decimal, past the 2^53 a
/// tool reading numbers as JavaScript's would round.
#[test]
fn a_naming_kept_in_status_comes_back_whole() {
    let kept = status_of(&naming()).unwrap();
    assert_eq!(kept.generation, 3);
    assert_eq!(kept.latest.term, (3 << 32) | 5);
    assert_eq!(kept.latest.version, 9);
    assert_eq!(
        kept.named
            .iter()
            .map(|named| (named.member.as_str(), named.address.as_str()))
            .collect::<Vec<_>>(),
        [
            ("17", "10.0.0.1:7000"),
            ("18446744073709551614", "[fd00::7]:7000")
        ]
    );
    assert_eq!(naming_of(&kept).unwrap(), naming());
}

/// What is not a naming the controller wrote is refused, saying why, rather than formed from.
#[test]
fn a_status_that_is_not_a_naming_is_refused() {
    let kept = status_of(&naming()).unwrap();
    let mut member = kept.clone();
    member.named[0].member = "0x11".to_owned();
    assert_eq!(
        naming_of(&member).unwrap_err().to_string(),
        "member `0x11` is not a member id"
    );
    let mut twice = kept.clone();
    twice.named[1].member = "17".to_owned();
    assert_eq!(
        naming_of(&twice).unwrap_err().to_string(),
        "member 17 is named twice"
    );
    let mut negative = kept;
    negative.latest.version = -1;
    assert_eq!(
        naming_of(&negative).unwrap_err().to_string(),
        "latest.version -1 is below 0"
    );
}

/// A naming whose numbers status cannot hold is refused before it is kept, so never told.
#[test]
fn a_naming_too_large_for_status_is_not_kept() {
    let mut large = naming();
    large.latest.0 = u64::MAX;
    assert_eq!(
        status_of(&large).unwrap_err().to_string(),
        "latest.term 18446744073709551615 is past what status holds"
    );
}

/// Store pods served plain on three loopback addresses of their own and a port drawn for
/// them, members 1 to 3, as a ControlPlane's service's pods would run at their pod IPs.
struct Pods {
    pods: Vec<StorePod>,
    ips: Vec<String>,
    port: u16,
}

impl Pods {
    /// Each seeded with the others, as in Kubernetes. Forming names only the pods that have
    /// answered it, so one whose first answer comes after it has named the rest, as under
    /// load, joins through its seeds (06 §4); with none, it never would.
    async fn seeded(base: u8) -> Self {
        Self::start(base, true).await
    }

    /// With no seeds: a pod left out of a naming stays out, told nothing.
    async fn unseeded(base: u8) -> Self {
        Self::start(base, false).await
    }

    /// At `127.0.0.<base + 1>` to `<base + 3>`, apart from every other test's, each seeded
    /// with the others or not.
    async fn start(base: u8, seeded: bool) -> Self {
        let ips: Vec<String> = (1..=3).map(|at| format!("127.0.0.{}", base + at)).collect();
        let keys = std::hash::RandomState::new();
        // Drawn below every system's ephemeral range, as the CLI's tests draw theirs (#594),
        // again where any of the three addresses has it taken.
        let (port, listeners) = (0..32u64)
            .find_map(|draw| {
                use std::hash::BuildHasher;
                let port = 16384 + u16::try_from(keys.hash_one(draw) % 16384).ok()?;
                let listeners: Option<Vec<std::net::TcpListener>> = ips
                    .iter()
                    .map(|ip| std::net::TcpListener::bind((ip.as_str(), port)).ok())
                    .collect();
                Some((port, listeners?))
            })
            .expect("no port free on all three addresses");
        let mut pods = Vec::new();
        for ((id, ip), listener) in (1..).zip(&ips).zip(listeners) {
            listener.set_nonblocking(true).unwrap();
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let seeds = if seeded {
                ips.iter()
                    .filter(|seed| *seed != ip)
                    .map(|seed| format!("{seed}:{port}"))
                    .collect()
            } else {
                Vec::new()
            };
            let pod = StorePod::spawn(
                id,
                format!("{ip}:{port}"),
                Config::defaults(),
                Dial::Plain,
                seeds,
            )
            .unwrap();
            let service = StoreServer::new(pod.clone());
            tokio::spawn(async move {
                let _ended = secure::serve_plain(listener, service, std::future::pending()).await;
            });
            pods.push(pod);
        }
        Self { pods, ips, port }
    }

    /// The Pods the API would list for them, running at their addresses.
    fn listed(&self) -> Arc<Listed<Pod>> {
        Arc::new(Listed {
            listed: true,
            objects: self
                .ips
                .iter()
                .zip(1..)
                .map(|(ip, at)| {
                    pod(
                        &format!("edgerush-ratelimit-payments-{at}"),
                        Some(ip),
                        "Running",
                    )
                })
                .collect(),
        })
    }

    /// The generation and voting set each pod's committed table has, if any.
    async fn tables(&self) -> Vec<Option<(u64, Vec<NodeId>)>> {
        let mut tables = Vec::new();
        for pod in &self.pods {
            tables.push(
                pod.with(|node, _| {
                    node.committed()
                        .map(|table| (generation_of(table.term), table.voting.clone()))
                })
                .await
                .flatten(),
            );
        }
        tables
    }

    /// Member `member`'s address.
    fn address(&self, member: usize) -> String {
        format!("{}:{}", self.ips[member - 1], self.port)
    }
}

/// ControlPlane `payments` of `edge`, accepted at generation 2, at `version`, declaring the
/// rate-limiting service or not, its status holding `naming` if any.
fn control_plane(service: bool, version: &str, naming: Option<&Naming>) -> ControlPlane {
    let spec = if service {
        serde_json::json!({ "rateLimiting": { "service": {} } })
    } else {
        serde_json::json!({})
    };
    let mut status = serde_json::json!({ "conditions": [{ "type": "Accepted", "status": "True", "reason": "Accepted", "message": "", "lastTransitionTime": "2026-11-13T10:00:00Z", "observedGeneration": 2 }] });
    if let Some(naming) = naming {
        status["rateLimiting"] = serde_json::json!({ "naming": status_of(naming).unwrap() });
    }
    serde_json::from_value(serde_json::json!({
        "apiVersion": "gateway.edgerush.dev/v1alpha1",
        "kind": "ControlPlane",
        "metadata": { "name": "payments", "namespace": "edge", "generation": 2, "resourceVersion": version },
        "spec": spec,
        "status": status,
    }))
    .unwrap()
}

fn listed(control_plane: ControlPlane) -> Arc<Listed<ControlPlane>> {
    Arc::new(Listed {
        listed: true,
        objects: vec![control_plane],
    })
}

fn issuer() -> Issuer {
    Issuer {
        namespace: "edge".to_owned(),
        scope: crate::WatchScope::Parts(vec![Scope::Namespace("edge".to_owned())]),
        control_plane: "payments".to_owned(),
        cluster_domain: "cluster.local".to_owned(),
        authority: "edgerush-controller-payments-authority".to_owned(),
        kind: edgerush_certificates::authority::Kind::Made,
    }
}

/// Where the naming is applied, under its own field manager.
const NAMING: &str = "/apis/gateway.edgerush.dev/v1alpha1/namespaces/edge/controlplanes/payments/status?fieldManager=edgerush-controller-forming&force=true";

/// Each naming applied, as the body of its request.
fn applied(fake: &Fake) -> Vec<serde_json::Value> {
    fake.seen()
        .into_iter()
        .filter(|seen| seen.method == "PATCH" && seen.path == NAMING)
        .map(|seen| serde_json::from_str(&seen.body).unwrap())
        .collect()
}

/// The naming `body` applies.
fn naming_in(body: &serde_json::Value) -> Naming {
    naming_of(&serde_json::from_value(body["status"]["rateLimiting"]["naming"].clone()).unwrap())
        .unwrap()
}

/// What the shell is handed, and what it has said.
struct Shelled {
    control_planes: watch::Sender<Arc<Listed<ControlPlane>>>,
    lead: watch::Sender<bool>,
    said: Rc<RefCell<Vec<String>>>,
}

/// Runs [`form`] against `pods`, a fake answering each naming applied as `answers` says,
/// `control_plane` listed and this replica leading as `leads` says, until `done` holds, or
/// for `at_least` if it is to hold throughout, whatever `step` does meanwhile.
async fn run(
    pods: &Pods,
    control_plane: ControlPlane,
    leads: bool,
    answers: impl Fn(&str, &str) -> Answer + Send + Sync + 'static,
    mut step: impl AsyncFnMut(&Shelled, &Fake, &Pods) -> bool,
) -> (Fake, Vec<String>) {
    let fake = Fake::start_by_method(&["127.0.0.1"], answers).await;
    let api = Rc::new(fake.client(
        &token("forming", "secret"),
        edgerush_kubernetes::Timing::default(),
    ));
    let (control_planes, followed) = watch::channel(listed(control_plane));
    let (_pods_out, pods_followed) = watch::channel(pods.listed());
    let (lead, leading) = watch::channel(leads);
    let shelled = Shelled {
        control_planes,
        lead,
        said: Rc::default(),
    };
    let heard = Rc::clone(&shelled.said);
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let forming = tokio::task::spawn_local(form(
                api,
                issuer(),
                Config::defaults(),
                pods.port,
                Dial::Plain,
                followed,
                pods_followed,
                Some(leading),
                move |line| heard.borrow_mut().push(line.to_owned()),
            ));
            tokio::time::timeout(Duration::from_secs(20), async {
                while !step(&shelled, &fake, pods).await {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("never done: {:?}", shelled.said.borrow()));
            forming.abort();
        })
        .await;
    let said = shelled.said.borrow().clone();
    (fake, said)
}

/// Every pod's table of `generation`, its voting set `voting`.
async fn formed(pods: &Pods, generation: u64, voting: &[NodeId]) -> bool {
    pods.tables().await.iter().all(|table| {
        table
            .as_ref()
            .is_some_and(|(of, set)| *of == generation && set == voting)
    })
}

/// The pods running, none named yet, are named, the naming applied as of the ControlPlane's
/// version under its own field manager, and form once it is kept: those that have answered by
/// then named, any after joining through its seeds (06 §4).
#[tokio::test]
async fn the_pods_running_form_once_their_naming_is_kept() {
    let pods = Pods::seeded(20).await;
    let (fake, said) = run(
        &pods,
        control_plane(true, "7", None),
        true,
        |_, _| answer(200, "{}"),
        async |_, _, pods| formed(pods, 1, &[1, 2, 3]).await,
    )
    .await;
    let applied = applied(&fake);
    assert_eq!(applied.len(), 1, "{applied:?}");
    // Which pods have answered when it names is not fixed, a pod's first answer late under
    // load: each named is one of them, at its own address.
    let named = applied[0]["status"]["rateLimiting"]["naming"]["named"].clone();
    let running: Vec<serde_json::Value> = (1..=3)
        .map(|member| {
            serde_json::json!({ "member": member.to_string(), "address": pods.address(member) })
        })
        .filter(|pod| named.as_array().is_some_and(|named| named.contains(pod)))
        .collect();
    assert!(
        !running.is_empty() && named == serde_json::Value::Array(running),
        "named other than the pods at their addresses: {named:?}"
    );
    assert_eq!(
        applied[0],
        serde_json::json!({
            "apiVersion": "gateway.edgerush.dev/v1alpha1",
            "kind": "ControlPlane",
            "metadata": { "name": "payments", "namespace": "edge", "resourceVersion": "7" },
            "status": { "rateLimiting": { "naming": {
                "generation": 1,
                "latest": { "term": 0, "version": 0 },
                "named": named,
            } } },
        })
    );
    assert!(
        said.iter()
            .any(|line| line
                .starts_with("generation 1 of the rate-limiting service's cluster named")),
        "{said:?}"
    );
}

/// A naming that cannot be kept is told to no pod: none forms, and it is applied again.
#[tokio::test]
async fn a_naming_that_cannot_be_kept_is_told_to_no_pod() {
    let pods = Pods::seeded(30).await;
    let (fake, said) = run(
        &pods,
        control_plane(true, "7", None),
        true,
        |_, _| answer(500, "{}"),
        async |_, fake, _| applied(fake).len() >= 2,
    )
    .await;
    assert!(
        pods.tables().await.iter().all(Option::is_none),
        "a pod was told"
    );
    assert!(
        applied(&fake)
            .iter()
            .all(|body| body["status"]["rateLimiting"]["naming"]["generation"] == 1)
    );
    assert!(
        said.iter().any(|line| line.contains(
            "cannot be kept in the status of ControlPlane edge/payments, so no pod is told of it"
        )),
        "{said:?}"
    );
}

/// Its naming refused as of a version another replica has moved past, keeping a naming of
/// its own, it goes on from that one: the pods it names form, one its own named alone is told
/// nothing, and it applies no other.
#[tokio::test]
async fn a_naming_another_kept_first_is_gone_on_from() {
    // With no seeds, so that the pod left out of the other's naming is not let in by them.
    let pods = Pods::unseeded(40).await;
    let mut theirs: Option<Naming> = None;
    let (fake, said) = run(
        &pods,
        control_plane(true, "7", None),
        true,
        |_, _| answer(409, r#"{"kind":"Status","code":409}"#),
        async |shelled, fake, pods| {
            if theirs.is_none()
                && let Some(ours) = applied(fake).first()
            {
                // The other's names those its own does but the last: each has answered this
                // replica, as its own names no other. A pod that had not would run no member
                // for it yet, so a naming of it would be mostly gone, and named again.
                let mut named = naming_in(ours).named;
                assert!(named.len() > 1, "two pods answered late: {named:?}");
                named.pop_last();
                let other = Naming {
                    generation: 1,
                    named,
                    latest: (0, 0),
                };
                shelled
                    .control_planes
                    .send_replace(listed(control_plane(true, "8", Some(&other))));
                theirs = Some(other);
            }
            let Some(other) = theirs.as_ref() else {
                return false;
            };
            let tables = pods.tables().await;
            other.named.keys().all(|member| {
                tables[usize::try_from(*member).unwrap() - 1]
                    .as_ref()
                    .is_some_and(|(of, _)| *of == 1)
            })
        },
    )
    .await;
    let applied = applied(&fake);
    // The pod in its own naming alone was told nothing.
    let alone = *naming_in(&applied[0]).named.keys().last().unwrap();
    assert_eq!(
        pods.tables().await[usize::try_from(alone).unwrap() - 1],
        None
    );
    assert!(
        applied.iter().all(|body| *body == applied[0])
            && applied[0]["metadata"]["resourceVersion"] == "7",
        "applied other than its own naming as of the version it read: {applied:?}"
    );
    assert!(
        said.iter()
            .any(|line| line.contains("by another replica, gone on from in place of this one's")),
        "{said:?}"
    );
}

/// A naming in the status, as a replica before it kept it, is gone on from: the pods it
/// names, none of them with a table yet, are told it, and nothing is applied.
#[tokio::test]
async fn a_naming_in_the_status_is_gone_on_from_unwritten() {
    let pods = Pods::seeded(50).await;
    let kept = Naming {
        generation: 1,
        named: (1..=3)
            .map(|member| (member, pods.address(usize::try_from(member).unwrap())))
            .collect(),
        latest: (0, 0),
    };
    let (fake, said) = run(
        &pods,
        control_plane(true, "7", Some(&kept)),
        true,
        |_, _| answer(200, "{}"),
        async |_, _, pods| formed(pods, 1, &[1, 2, 3]).await,
    )
    .await;
    assert!(applied(&fake).is_empty(), "{:?}", applied(&fake));
    assert!(
        said.iter()
            .any(|line| line.contains("on from generation 1, as kept in the status")),
        "{said:?}"
    );
}

/// A replica that does not lead asks no pod and applies nothing; once it leads, it forms.
#[tokio::test]
async fn a_replica_forms_only_while_it_leads() {
    let pods = Pods::seeded(60).await;
    let started = Instant::now();
    let mut leads = false;
    let (fake, _) = run(
        &pods,
        control_plane(true, "7", None),
        false,
        |_, _| answer(200, "{}"),
        async |shelled, fake, pods| {
            if !leads {
                assert!(applied(fake).is_empty(), "applied while not leading");
                if started.elapsed() > Duration::from_secs(1) {
                    assert!(pods.tables().await.iter().all(Option::is_none));
                    shelled.lead.send_replace(true);
                    leads = true;
                }
                return false;
            }
            formed(pods, 1, &[1, 2, 3]).await
        },
    )
    .await;
    assert_eq!(applied(&fake).len(), 1);
}

/// Its ControlPlane declaring no service, the naming is dropped from its status, applied
/// without it under its field manager, and no pod is asked.
#[tokio::test]
async fn a_naming_is_dropped_once_no_service_is_declared() {
    let pods = Pods::seeded(70).await;
    let kept = Naming {
        generation: 1,
        named: [(1, pods.address(1))].into(),
        latest: (0, 0),
    };
    // Done once the drop is said, not once it is applied: it is said only when the apply is
    // answered, and a run ended between the two would never say it.
    let (fake, _) = run(
        &pods,
        control_plane(false, "7", Some(&kept)),
        true,
        |_, _| answer(200, "{}"),
        async |shelled, _, _| {
            shelled.said.borrow().iter().any(|line| {
                line.contains("naming dropped from the status of ControlPlane edge/payments")
            })
        },
    )
    .await;
    assert_eq!(
        applied(&fake)[0],
        serde_json::json!({
            "apiVersion": "gateway.edgerush.dev/v1alpha1",
            "kind": "ControlPlane",
            "metadata": { "name": "payments", "namespace": "edge" },
            "status": {},
        })
    );
    assert!(pods.tables().await.iter().all(Option::is_none));
}
