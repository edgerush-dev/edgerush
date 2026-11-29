//! The control plane forming its rate-limiting service's cluster ([06 §4](../../../docs/06-rate-limiting.md)):
//! its leading replica plays the store's `Authority`, as the bench's example program does
//! before Kubernetes, against the service's pods the API shows running, its naming kept in the
//! ControlPlane's status (`status.rateLimiting.naming`) before any pod is told.

use crate::issuing::{Issuer, declared as declared_of};
use edgerush_certificates::authority::Written;
use edgerush_cluster::{Config, Naming, NodeId, Time};
use edgerush_config::Certificate;
use edgerush_kubernetes::lease::wall_clock;
use edgerush_kubernetes::{ApiError, ApiServer, Listed, Retry, Scope, follow};
use edgerush_planes::control_plane::{
    ControlPlane, ControlPlaneStatusRateLimitingNaming, ControlPlaneStatusRateLimitingNamingLatest,
    ControlPlaneStatusRateLimitingNamingNamed,
};
use edgerush_planes::objects::ratelimit::{RATELIMIT_PORT, rate_limiting_labels, ratelimit_name};
use edgerush_planes::objects::spiffe_id;
use edgerush_ratelimit_service::cluster::forming::{Asker, Formation, Heard};
use edgerush_ratelimit_service::cluster::link::Dial;
use edgerush_ratelimit_service::cluster::pod::TICK;
use edgerush_ratelimit_service::secure;
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::jiff::{SignedDuration, Timestamp};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

/// How long a pod the taint manager deleted on a node not ready is to have been not Ready
/// before it is gone (06 §4): its node lost, it will not answer again, and the API keeps it
/// Terminating until the node comes back.
pub const LOST_AFTER: SignedDuration = SignedDuration::from_secs(60);

/// The reason of the `DisruptionTarget` condition the taint manager gives a pod it deletes, as
/// on a node not ready or unreachable once its toleration has run out.
const DELETION_BY_TAINT_MANAGER: &str = "DeletionByTaintManager";

/// The address each of `pods` that runs at `now` is reached at, `<pod IP>:<port>`, the
/// service's port (`RATELIMIT_PORT`), an IPv6 address in brackets: a pod runs
/// while it has an IP and has not ended, Terminating as any other — draining, until it is gone
/// from the API — unless the taint manager deleted it on a node not ready and it has not been
/// Ready for [`LOST_AFTER`]. A container restarted runs on at its address, as another member.
#[must_use]
pub fn running(pods: &[Pod], now: Timestamp, port: u16) -> Vec<String> {
    pods.iter()
        .filter(|pod| !lost(pod, now))
        .filter_map(|pod| {
            let status = pod.status.as_ref()?;
            let ended = matches!(status.phase.as_deref(), Some("Failed" | "Succeeded"));
            let ip = status
                .pod_ip
                .as_deref()
                .filter(|ip| !ip.is_empty() && !ended)?;
            Some(if ip.contains(':') {
                format!("[{ip}]:{port}")
            } else {
                format!("{ip}:{port}")
            })
        })
        .collect()
}

/// Whether `pod` is lost with its node at `now`: deleted by the taint manager, and not Ready
/// for [`LOST_AFTER`] by its condition's last transition.
fn lost(pod: &Pod, now: Timestamp) -> bool {
    let conditions = pod
        .status
        .as_ref()
        .and_then(|status| status.conditions.as_deref())
        .unwrap_or_default();
    let of = |kind: &str| conditions.iter().find(|condition| condition.type_ == kind);
    let deleted = pod.metadata.deletion_timestamp.is_some()
        && of("DisruptionTarget").is_some_and(|target| {
            target.status == "True" && target.reason.as_deref() == Some(DELETION_BY_TAINT_MANAGER)
        });
    deleted
        && of("Ready").is_some_and(|ready| {
            ready.status != "True"
                && ready
                    .last_transition_time
                    .as_ref()
                    .is_some_and(|since| now.duration_since(since.0) >= LOST_AFTER)
        })
}

/// Why what the status holds is not a naming, or a naming cannot be held there.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum NamingError {
    /// A member's id that is not one, in decimal.
    #[error("member `{0}` is not a member id")]
    Member(String),
    /// A member named twice.
    #[error("member {0} is named twice")]
    Twice(NodeId),
    /// A number below 0.
    #[error("{field} {value} is below 0")]
    Negative {
        /// Which.
        field: &'static str,
        /// What it is.
        value: i64,
    },
    /// A number past what status holds, an integer of 64 bits with a sign.
    #[error("{field} {value} is past what status holds")]
    Large {
        /// Which.
        field: &'static str,
        /// What it is.
        value: u64,
    },
}

/// The naming `kept` holds.
///
/// # Errors
///
/// A [`NamingError`] for what is not one the controller wrote.
pub fn naming_of(kept: &ControlPlaneStatusRateLimitingNaming) -> Result<Naming, NamingError> {
    let unsigned = |field, value: i64| {
        u64::try_from(value).map_err(|_| NamingError::Negative { field, value })
    };
    let mut naming = Naming {
        generation: unsigned("generation", kept.generation)?,
        named: std::collections::BTreeMap::new(),
        latest: (
            unsigned("latest.term", kept.latest.term)?,
            unsigned("latest.version", kept.latest.version)?,
        ),
    };
    for named in &kept.named {
        // Decimal digits alone, as written: `u64`'s parse would also take a leading `+`.
        let member: NodeId = named
            .member
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| named.member.parse().ok())
            .flatten()
            .ok_or_else(|| NamingError::Member(named.member.clone()))?;
        if naming.named.insert(member, named.address.clone()).is_some() {
            return Err(NamingError::Twice(member));
        }
    }
    Ok(naming)
}

/// `naming` as status holds it.
///
/// # Errors
///
/// [`NamingError::Large`] for a number status cannot hold.
pub fn status_of(naming: &Naming) -> Result<ControlPlaneStatusRateLimitingNaming, NamingError> {
    let signed =
        |field, value: u64| i64::try_from(value).map_err(|_| NamingError::Large { field, value });
    Ok(ControlPlaneStatusRateLimitingNaming {
        generation: signed("generation", naming.generation)?,
        latest: ControlPlaneStatusRateLimitingNamingLatest {
            term: signed("latest.term", naming.latest.0)?,
            version: signed("latest.version", naming.latest.1)?,
        },
        named: naming
            .named
            .iter()
            .map(
                |(member, address)| ControlPlaneStatusRateLimitingNamingNamed {
                    address: address.clone(),
                    member: member.to_string(),
                },
            )
            .collect(),
    })
}

/// The field manager the naming is applied under, its own: the bundle the control plane
/// publishes beside it is applied under another, and an apply of either leaves the other.
pub const NAMING_MANAGER: &str = "edgerush-controller-forming";

/// How long a naming that could not be applied, for any reason but a conflict, is waited on
/// before it is applied again.
const APPLY_AGAIN_AFTER: Duration = Duration::from_secs(1);

/// What the leader is forming with, for as long as it leads while the service is declared.
struct Leading {
    formation: Formation,
    asker: Asker,
    /// The naming status held when this began, or since kept by it or found there: what a
    /// naming of its own is applied over.
    kept: Naming,
    /// An apply in flight, and not before when the next may go.
    applying: bool,
    not_before: Instant,
    started: Instant,
}

/// What came of applying a naming, for the leadership that applied it.
struct Applied {
    of: u64,
    naming: Naming,
    result: Result<(), ApiError>,
}

/// Forms `issuer`'s ControlPlane's rate-limiting service's cluster, while this replica leads
/// (always, without `leading`) and the ControlPlane, among `control_planes` as followed in its
/// namespace, declares the service: the pods running are those of `pods`, its service's pods
/// as followed, each reached at its IP and `port` and dialled as `dial` says; the store's
/// timings are `config`'s. Each naming is applied to the ControlPlane's status
/// (`status.rateLimiting.naming`) as of the version the naming before was read at, and only
/// then told: where the status holds another's since, a replica that also thought it led,
/// it goes on from that one, telling no one of its own. While the service is not declared,
/// the naming is dropped from the status, so that one declared again starts afresh (06 §4).
/// Nothing is done until both have been listed. What happens is said to `say`. For a
/// `LocalSet`.
#[expect(clippy::too_many_arguments)]
pub async fn form(
    api: Rc<ApiServer>,
    issuer: Issuer,
    config: Config,
    port: u16,
    dial: Dial,
    control_planes: watch::Receiver<Arc<Listed<ControlPlane>>>,
    pods: watch::Receiver<Arc<Listed<Pod>>>,
    leading: Option<watch::Receiver<bool>>,
    say: impl Fn(&str) + 'static,
) {
    let say: Rc<dyn Fn(&str)> = Rc::new(say);
    let (applied_out, mut applied) = mpsc::unbounded_channel::<Applied>();
    let mut ticks = tokio::time::interval(TICK);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut declared = None;
    let mut forming: Option<Leading> = None;
    // Each leadership apart, so that what an apply of the last comes to is not taken as this
    // one's.
    let mut leadership = 0_u64;
    let mut dropping = false;
    let mut unreadable: Option<String> = None;
    let control_plane = format!("ControlPlane {}/{}", issuer.namespace, issuer.control_plane);
    loop {
        enum Event {
            Tick,
            Heard(Heard),
            Applied(Applied),
        }
        let event = {
            let heard = async {
                match forming.as_mut() {
                    Some(leading) => leading.asker.heard().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = ticks.tick() => Event::Tick,
                news = heard => Event::Heard(news),
                Some(done) = applied.recv() => Event::Applied(done),
            }
        };
        match event {
            Event::Tick => {}
            Event::Heard(news) => {
                if let Some(leading) = forming.as_mut() {
                    leading.formation.hear(news);
                }
                continue;
            }
            Event::Applied(done) => {
                if done.of == leadership
                    && let Some(leading) = forming.as_mut()
                {
                    leading.applying = false;
                    match done.result {
                        Ok(()) => {
                            leading.kept = done.naming;
                            let told = leading.formation.kept();
                            leading.asker.send(told);
                            say(&format!(
                                "generation {} of the rate-limiting service's cluster named, \
                                 kept in the status of {control_plane}: {}",
                                leading.kept.generation,
                                named(&leading.kept)
                            ));
                        }
                        // Another write since the version it was read at: the status is
                        // looked at again once the follow has it.
                        Err(error) if error.is_conflict() => {}
                        Err(error) => {
                            leading.not_before = Instant::now() + APPLY_AGAIN_AFTER;
                            say(&format!(
                                "generation {} of the rate-limiting service's cluster cannot \
                                 be kept in the status of {control_plane}, so no pod is told \
                                 of it: {error}",
                                done.naming.generation
                            ));
                        }
                    }
                }
                continue;
            }
        }
        let (listed, running_pods) = (
            Arc::clone(&control_planes.borrow()),
            Arc::clone(&pods.borrow()),
        );
        if !listed.listed || !running_pods.listed {
            continue;
        }
        declared = declared_of(&issuer, &listed.objects, declared);
        let leads = leading.as_ref().is_none_or(|leading| *leading.borrow());
        let ours = listed
            .objects
            .iter()
            .find(|object| object.metadata.name.as_deref() == Some(issuer.control_plane.as_str()));
        let in_status = ours
            .and_then(|object| object.status.as_ref())
            .and_then(|status| status.rate_limiting.as_ref())
            .and_then(|limiting| limiting.naming.as_ref());
        if !leads || declared != Some(true) {
            if forming.take().is_some() {
                leadership += 1;
            }
            // Dropped once the service is not declared, by the leader: the field is its.
            if leads
                && declared == Some(false)
                && in_status.is_some()
                && ours.is_some()
                && !dropping
            {
                dropping = true;
                let (api, say, control_plane) =
                    (Rc::clone(&api), Rc::clone(&say), control_plane.clone());
                let (namespace, name) = (issuer.namespace.clone(), issuer.control_plane.clone());
                tokio::task::spawn_local(async move {
                    match api
                        .apply_status::<ControlPlane>(
                            NAMING_MANAGER,
                            &namespace,
                            &name,
                            &serde_json::json!({}),
                        )
                        .await
                    {
                        Ok(()) => say(&format!(
                            "the rate-limiting service's naming dropped from the status of \
                             {control_plane}, as it declares no service"
                        )),
                        Err(error) => say(&format!(
                            "the rate-limiting service's naming cannot be dropped from the status \
                             of {control_plane}: {error}"
                        )),
                    }
                });
            }
            if in_status.is_none() {
                dropping = false;
            }
            continue;
        }
        let Some(ours) = ours else {
            continue;
        };
        let kept = match in_status.map(naming_of).transpose() {
            Ok(kept) => {
                unreadable = None;
                kept.unwrap_or_default()
            }
            Err(error) => {
                let why = error.to_string();
                if unreadable.as_deref() != Some(why.as_str()) {
                    say(&format!(
                        "the rate-limiting service's cluster is not formed: the status of \
                         {control_plane} holds no naming the controller could have kept: {why}"
                    ));
                    unreadable = Some(why);
                }
                continue;
            }
        };
        let leading = forming.get_or_insert_with(|| {
            leadership += 1;
            if kept.generation > 0 {
                say(&format!(
                    "forming the rate-limiting service's cluster on from generation {}, as \
                     kept in the status of {control_plane}",
                    kept.generation
                ));
            }
            Leading {
                formation: Formation::new(&config, (kept.generation > 0).then(|| kept.clone())),
                asker: Asker::new(dial.clone()),
                kept: kept.clone(),
                applying: false,
                not_before: Instant::now(),
                started: Instant::now(),
            }
        });
        let addresses = running(&running_pods.objects, wall_clock(), port);
        leading.asker.keep_only(&addresses);
        let now = Time::try_from(leading.started.elapsed().as_nanos()).unwrap_or(Time::MAX);
        let tick = leading.formation.tick(now, &addresses);
        leading.asker.send(tick.send);
        let Some(naming) = tick.keep else {
            continue;
        };
        if leading.applying || Instant::now() < leading.not_before {
            continue;
        }
        if kept != leading.kept {
            // Another kept a naming since: its own is told to no one.
            say(&format!(
                "generation {} of the rate-limiting service's cluster, kept in the status of \
                 {control_plane} by another replica, gone on from in place of this one's",
                kept.generation
            ));
            leading.formation.resume(kept.clone());
            leading.kept = kept;
            continue;
        }
        let status = match status_of(&naming) {
            Ok(status) => serde_json::json!({ "rateLimiting": { "naming": status } }),
            Err(error) => {
                leading.not_before = Instant::now() + APPLY_AGAIN_AFTER;
                say(&format!(
                    "generation {} of the rate-limiting service's cluster cannot be kept: {error}",
                    naming.generation
                ));
                continue;
            }
        };
        let Some(version) = ours.metadata.resource_version.clone() else {
            continue;
        };
        leading.applying = true;
        let (api, out, of) = (Rc::clone(&api), applied_out.clone(), leadership);
        let (namespace, name) = (issuer.namespace.clone(), issuer.control_plane.clone());
        tokio::task::spawn_local(async move {
            let result = api
                .apply_status_at::<ControlPlane>(
                    NAMING_MANAGER,
                    &namespace,
                    &name,
                    &version,
                    &status,
                )
                .await;
            let _ended = out.send(Applied { of, naming, result });
        });
    }
}

/// [`form`] in a control plane that signs certificates, as one in Kubernetes does: its
/// ControlPlane followed among its namespace's, its service's pods among its namespace's by
/// their labels, each pod dialled at its IP and the service's port with mutual TLS, by its own
/// certificate, `own`, as the issuer signs it, a caller the pods know as the controller by its
/// ID (06 §4), and checked against its bundle for the pods' ID. Nothing is formed until its
/// first certificate is signed. For a `LocalSet`.
pub async fn form_signed(
    api: ApiServer,
    issuer: Issuer,
    mut own: watch::Receiver<Option<Written>>,
    leading: Option<watch::Receiver<bool>>,
    say: impl Fn(&str) + 'static,
) {
    let say: Rc<dyn Fn(&str)> = Rc::new(say);
    let Ok(port) = u16::try_from(RATELIMIT_PORT) else {
        // The service's port is a constant that fits.
        return;
    };
    let (namespace, control_plane) = (issuer.namespace.clone(), issuer.control_plane.clone());
    let pods_scope = match Scope::labelled_in(
        &namespace,
        &rate_limiting_labels(&namespace, &control_plane),
    ) {
        Ok(scope) => scope,
        Err(error) => {
            say(&format!(
                "the rate-limiting service's pods cannot be followed: {error}"
            ));
            return;
        }
    };
    let api = Rc::new(api);
    let mut tasks = JoinSet::new();
    let (control_planes_out, control_planes) =
        watch::channel(Arc::new(Listed::<ControlPlane>::default()));
    {
        let (client, failing) = (Rc::clone(&api), Rc::clone(&say));
        let part = Scope::Namespace(namespace.clone());
        tasks.spawn_local(async move {
            follow(
                &client,
                &part,
                Retry::default(),
                control_planes_out,
                |failure| {
                    failing(&format!(
                        "controlplanes, for forming the rate-limiting service: {failure}"
                    ));
                },
            )
            .await;
        });
    }
    let (pods_out, pods) = watch::channel(Arc::new(Listed::<Pod>::default()));
    {
        let (client, failing) = (Rc::clone(&api), Rc::clone(&say));
        tasks.spawn_local(async move {
            follow(
                &client,
                &pods_scope,
                Retry::default(),
                pods_out,
                |failure| {
                    failing(&format!(
                        "the rate-limiting service's pods, to form its cluster: {failure}"
                    ));
                },
            )
            .await;
        });
    }
    let pods_id = spiffe_id(
        &control_plane,
        &issuer.cluster_domain,
        &namespace,
        &ratelimit_name(&control_plane),
    );
    let connector = move |written: &Written| {
        secure::controller(
            &Certificate {
                chain: written.certificate.clone(),
                key: written.key.clone(),
            },
            std::slice::from_ref(&written.bundle),
            &pods_id,
        )
    };
    // The first it can dial with: one it cannot is said, and the next waited for.
    let first = loop {
        let signed = own.borrow_and_update().clone();
        if let Some(written) = signed {
            match connector(&written) {
                Ok(first) => break first,
                Err(error) => say(&format!(
                    "the controller's certificate cannot dial the rate-limiting service's pods: \
                     {error}"
                )),
            }
        }
        if own.changed().await.is_err() {
            return;
        }
    };
    let (connector_out, dialling) = watch::channel(first);
    {
        let failing = Rc::clone(&say);
        tasks.spawn_local(async move {
            while own.changed().await.is_ok() {
                let signed = own.borrow_and_update().clone();
                if let Some(written) = signed {
                    match connector(&written) {
                        Ok(next) => {
                            connector_out.send_replace(next);
                        }
                        Err(error) => failing(&format!(
                            "the controller's renewed certificate cannot dial the rate-limiting \
                             service's pods: {error}"
                        )),
                    }
                }
            }
        });
    }
    let telling = Rc::clone(&say);
    form(
        api,
        issuer,
        Config::defaults(),
        port,
        Dial::Secured(dialling),
        control_planes,
        pods,
        leading,
        move |line| telling(line),
    )
    .await;
}

/// The pods `naming` names, as said: `17 at 10.0.0.1:7000, 42 at 10.0.0.2:7000`.
fn named(naming: &Naming) -> String {
    let each: Vec<String> = naming
        .named
        .iter()
        .map(|(member, address)| format!("{member} at {address}"))
        .collect();
    each.join(", ")
}

#[cfg(test)]
mod tests;
