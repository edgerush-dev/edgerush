//! The data planes' settings as their `DataPlane`s state them
//! ([05 §3](../../../docs/05-operator.md)): which of the DataPlanes naming the control
//! plane's ControlPlane are served, each on its own, and what translation is given of each:
//! those of its own namespace, and those the operator generates for Gateways of its class
//! across its watch scope, each in its Gateway's namespace. The choice is made of the
//! DataPlanes as they are handed to it, without I/O; [`follow_data_planes`] is the follow
//! that hands them on.
//!
//! **Every change goes through the operator** (05 §3): a generation of a DataPlane is acted
//! on only once the operator's `Accepted` condition is of it. Until then its last accepted
//! is kept; with none, as after a restart, it is not served until it is. What a DataPlane has no field
//! for stays at its default: the authorities trusted for `wss` backends none, and the data
//! plane's own settings the config's defaults, but for the Service of its own pods, which
//! says its zone: the data plane's Service, of the name the control plane gives it, and
//! writes as the DataPlane shapes it (05 §2).
//!
//! A DataPlane of a mode that shares counts is given its ControlPlane's rate-limiting
//! service: the ClusterIP Service it first asks, its key secret, and TLS to the pods by its
//! own certificate. Where none is declared, which the operator refuses it for (05 §1), it
//! waits, its last accepted served meanwhile.

use edgerush_config::{
    AccessLog, Certificate, Forwarding, Fraction, Http3, ListenerProxyProtocol, Parents,
    PathParameters, RateLimitHealthCheck, RateLimitService, RateLimitServiceTls,
    RateLimitSynchronous, RequestId, Share, WhenUnreachable,
};
use edgerush_kubernetes::{ApiServer, Scope};
use edgerush_planes::data_plane::{
    DataPlane, DataPlanePorts, DataPlaneRateLimiting, DataPlaneRateLimitingSynchronous,
    DataPlaneResources, DataPlaneTracing,
};
use edgerush_planes::objects::ratelimit::{RATELIMIT_PORT, ratelimit_name};
use edgerush_planes::objects::{
    ProxyService, data_plane_id, identity_secret, key_secret_secret, proxy_name, spiffe_id,
};
use edgerush_translate::{
    GatewayName, IpFamily, Plane, PlaneCollector, PlaneRateLimitMode, PlaneRateLimiting,
    PlaneTracing, PortSettings, data_plane_limit,
};

use crate::across::{Across, follow_across, watch_parts};
use crate::issuing::{KeySecret, Sharing};
use crate::snapshot::Snapshot;
use crate::{DataPlaneOf, Planes, Settings, WatchScope};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::rc::Rc;
use std::sync::Arc;
use tokio::sync::watch;

/// The condition the operator says a DataPlane is accepted by.
const ACCEPTED: &str = "Accepted";

/// What the control plane knows of itself, which a DataPlane does not say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Own {
    /// The name of its ControlPlane, which the DataPlanes it serves name.
    pub control_plane: String,
    /// Its ControlPlane's namespace, its own: what a DataPlane of another namespace names
    /// beside the name (05 §3).
    pub namespace: String,
    /// The cluster's DNS domain, the operator's install setting.
    pub cluster_domain: String,
    /// The certificates, in PEM, of the authorities its own system trusts.
    pub system_authorities: Vec<String>,
    /// What the DataPlanes that share counts are given of its ControlPlane and their
    /// Secrets, as its certificates' issuing reads them ([`crate::issuing::issue`]); none
    /// where it signs no certificates, and so has none to give them.
    pub sharing: Option<Arc<Sharing>>,
}

/// What the operator says of a DataPlane's generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Accepted, as of this generation.
    Accepted,
    /// Refused, as of this generation.
    Refused,
    /// Not looked at yet, as of this generation.
    Pending,
}

/// Whether the operator accepted `data_plane` as it now is.
#[must_use]
pub fn verdict(data_plane: &DataPlane) -> Verdict {
    verdict_of(
        data_plane.metadata.generation,
        data_plane
            .status
            .as_ref()
            .and_then(|status| status.conditions.as_deref()),
    )
}

/// Whether the operator accepted a resource of `conditions` at `generation`, a DataPlane or
/// a ControlPlane, as it now is.
pub(crate) fn verdict_of(generation: Option<i64>, conditions: Option<&[Condition]>) -> Verdict {
    let condition =
        conditions.and_then(|conditions| conditions.iter().find(|c| c.type_ == ACCEPTED));
    match condition {
        Some(condition) if generation.is_some() && condition.observed_generation == generation => {
            match condition.status.as_str() {
                "True" => Verdict::Accepted,
                "False" => Verdict::Refused,
                _ => Verdict::Pending,
            }
        }
        _ => Verdict::Pending,
    }
}

/// Whether the operator has accepted `data_plane` as of any generation: one served, if
/// not yet as it now is.
#[must_use]
pub fn accepted_ever(data_plane: &DataPlane) -> bool {
    data_plane
        .status
        .as_ref()
        .and_then(|status| status.conditions.as_ref())
        .is_some_and(|conditions| {
            conditions
                .iter()
                .any(|condition| condition.type_ == ACCEPTED && condition.status == "True")
        })
}

/// Why a DataPlane is not served as it now is, or why none is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Waiting {
    /// No DataPlane names this control plane.
    None,
    /// The operator has yet to accept this DataPlane as it now is.
    Pending(String),
    /// The operator refused this DataPlane as it now is.
    Refused(String),
    /// Accepted, but of a value the data plane cannot take.
    Unusable(Unusable),
    /// Accepted, of a mode that shares counts, but what it needs of the rate-limiting
    /// service is not there yet.
    Sharing(Unshared),
}

impl Waiting {
    /// The DataPlane it is of, as it is said, where it is of one.
    #[must_use]
    pub fn data_plane(&self) -> Option<&str> {
        match self {
            Self::None => None,
            Self::Pending(name) | Self::Refused(name) => Some(name),
            Self::Unusable(unusable) => Some(&unusable.data_plane),
            Self::Sharing(unshared) => Some(&unshared.data_plane),
        }
    }
}

impl fmt::Display for Waiting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => write!(f, "no DataPlane names this control plane"),
            Self::Pending(name) => write!(f, "{name}: the operator has yet to accept it"),
            Self::Refused(name) => write!(f, "{name}: the operator did not accept it"),
            Self::Unusable(unusable) => write!(f, "{unusable}"),
            Self::Sharing(unshared) => write!(f, "{unshared}"),
        }
    }
}

/// What is served of the DataPlanes, and why any is not as it now is.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Choice {
    /// The settings of each DataPlane served, by the DataPlane as it is said.
    pub served: Planes,
    /// Why each DataPlane naming this control plane that is not served as it now is is
    /// not, in the operator's order; [`Waiting::None`] alone where none names it.
    pub waiting: Vec<Waiting>,
}

impl Choice {
    /// What is said of each DataPlane not served as it now is: whether its last accepted
    /// generation is served meanwhile.
    #[must_use]
    pub fn told(&self) -> Vec<String> {
        self.waiting
            .iter()
            .map(|waiting| match waiting.data_plane() {
                Some(name) if self.served.contains_key(name) => {
                    format!("{waiting}; the DataPlane last accepted is served")
                }
                Some(_) if matches!(waiting, Waiting::Sharing(_)) => {
                    format!("{waiting}; it is not served until then")
                }
                Some(_) => format!("{waiting}; it is not served until it is accepted"),
                None => format!("{waiting}; nothing is served until one is accepted"),
            })
            .collect()
    }
}

/// Which DataPlanes are served, as they change: each on its own, by its own last accepted
/// generation (05 §3).
#[derive(Debug, Default)]
pub struct Chooser {
    /// The settings last served of each DataPlane served, by the DataPlane as it is said.
    pub last: Planes,
    /// The settings of each DataPlane as the leader's snapshot holds it last accepted
    /// (04 §2), by the DataPlane as it is said: what one the operator has yet to look at is
    /// served as, before its own last, so that a replica started afresh serves what the
    /// leader does.
    pub leaders: Planes,
}

impl Chooser {
    /// What to serve of `data_planes`, those the control plane reads, as they are now.
    /// Each naming this control plane's ControlPlane is served as its generation the operator
    /// accepted; one it has yet to look at, or accepted of a value the data plane cannot
    /// take, as its last accepted, the leader's where its snapshot holds one, where there is
    /// one, and else not; one it refused, or gone, not at all, nothing kept of it for a later
    /// edit.
    pub fn next(&mut self, data_planes: &[DataPlane], own: &Own) -> Choice {
        let mut ours: Vec<&DataPlane> = data_planes
            .iter()
            .filter(|data_plane| names_us(data_plane, own))
            .collect();
        // Oldest first, then by namespace and name: the operator's own order (05 §3).
        ours.sort_by(|a, b| {
            let key = |d: &&DataPlane| {
                (
                    d.metadata.creation_timestamp.clone(),
                    d.metadata.namespace.clone(),
                    d.metadata.name.clone(),
                )
            };
            key(a).cmp(&key(b))
        });
        let mut choice = Choice::default();
        if ours.is_empty() {
            choice.waiting.push(Waiting::None);
        }
        for data_plane in ours {
            let name = named(data_plane);
            let kept = || self.leaders.get(&name).or(self.last.get(&name)).cloned();
            let (served, waiting) = match verdict(data_plane) {
                Verdict::Accepted => match settings(data_plane, own) {
                    Ok(settings) => (Some(settings), None),
                    Err(Unserved::Unusable(unusable)) => {
                        (kept(), Some(Waiting::Unusable(unusable)))
                    }
                    Err(Unserved::Sharing(unshared)) => (kept(), Some(Waiting::Sharing(unshared))),
                },
                Verdict::Pending => (kept(), Some(Waiting::Pending(name.clone()))),
                Verdict::Refused => (None, Some(Waiting::Refused(name.clone()))),
            };
            if let Some(settings) = served {
                choice.served.insert(name, settings);
            }
            choice.waiting.extend(waiting);
        }
        self.last.clone_from(&choice.served);
        choice
    }
}

/// Whether `data_plane` names the control plane's ControlPlane, of its name and namespace,
/// a `controlPlaneRef` of no namespace naming one of the DataPlane's own.
#[must_use]
pub fn names_us(data_plane: &DataPlane, own: &Own) -> bool {
    let of = &data_plane.spec.control_plane_ref;
    let namespace = of
        .namespace
        .as_deref()
        .or(data_plane.metadata.namespace.as_deref());
    of.name == own.control_plane && namespace == Some(own.namespace.as_str())
}

/// The IngressClasses of the control plane's own, `<controlplane>.<dataplane>`, that a
/// DataPlane of `data_planes` may still serve (04 §6), `served` as [`Chooser::next`] chose:
/// each served one's, where it serves Ingress, and that of each naming it and not served,
/// one waiting on the operator or refused, whose pods serve their last config. Only a
/// DataPlane of the ControlPlane's own namespace has a class (05 §3).
#[must_use]
pub fn kept(data_planes: &[DataPlane], served: &Planes, own: &Own) -> BTreeSet<String> {
    data_planes
        .iter()
        .filter(|data_plane| names_us(data_plane, own))
        .filter_map(|data_plane| match served.get(&named(data_plane)) {
            Some(settings) => settings.plane.ingress_class.clone(),
            None if data_plane.metadata.namespace.as_deref() != Some(own.namespace.as_str()) => {
                None
            }
            None => Some(format!(
                "{}.{}",
                own.control_plane,
                data_plane.metadata.name.as_deref().unwrap_or_default()
            )),
        })
        .collect()
}

/// Follows through `api` the DataPlanes of the control plane's own namespace and of its
/// watch scope `scope`, where the operator generates them for Gateways of its class
/// (05 §3), handing `out` the settings of each served each time they change, none while
/// none is accepted, and `keeping` the classes [`kept`] of them, once they are listed; and
/// saying to `say` why one is not served as it now is, once each time that changes, and
/// each failure of the follow. With `snapshots`, one the operator has yet to look at is
/// served as the latest snapshot holds it last accepted ([`Chooser::leaders`]). A namespace
/// that joins the scope is not waited on: its DataPlanes are taken once listed. With
/// `sharing`, what DataPlanes that share counts are given of the rate-limiting service is
/// taken from it as it changes ([`Own::sharing`]). Runs until no one holds a receiver of
/// `out`. For a `LocalSet`.
#[expect(
    clippy::too_many_arguments,
    reason = "each a follow it takes or hands on"
)]
pub async fn follow_data_planes(
    api: ApiServer,
    scope: WatchScope,
    mut own: Own,
    out: watch::Sender<Planes>,
    keeping: watch::Sender<Option<BTreeSet<String>>>,
    mut snapshots: Option<watch::Receiver<Option<Arc<Snapshot>>>>,
    mut sharing: Option<watch::Receiver<Arc<Sharing>>>,
    say: impl Fn(&str) + 'static,
) {
    let say: Rc<dyn Fn(&str)> = Rc::new(say);
    let mut listed = follow_ours(Rc::new(api), scope, &own.namespace, &say);
    let mut chooser = Chooser::default();
    let mut said: Vec<String> = Vec::new();
    loop {
        tokio::select! {
            changed = listed.changed() => if changed.is_err() { return },
            () = out.closed() => return,
            changed = taken(&mut snapshots) => if !changed { snapshots = None },
            changed = taken(&mut sharing) => if !changed { sharing = None },
        }
        if let Some(sharing) = &sharing {
            own.sharing = Some(Arc::clone(&sharing.borrow()));
        }
        if let Some(snapshots) = &snapshots {
            chooser.leaders = leaders(snapshots.borrow().as_deref(), &own);
        }
        let now = Arc::clone(&listed.borrow_and_update());
        if !now.listed {
            continue;
        }
        let objects = now.objects();
        let choice = chooser.next(&objects, &own);
        let told = choice.told();
        // Handed on beside the settings, in either order: a class is let go of only once
        // neither serves nor keeps it (04 §6).
        let classes = Some(kept(&objects, &choice.served, &own));
        keeping.send_if_modified(|kept| {
            let changed = *kept != classes;
            if changed {
                *kept = classes;
            }
            changed
        });
        out.send_if_modified(|served| {
            let changed = *served != choice.served;
            if changed {
                *served = choice.served;
            }
            changed
        });
        // Each once, until it changes.
        for line in told.iter().filter(|line| !said.contains(line)) {
            say(line);
        }
        said = told;
    }
}

/// Whether `followed` changed, once it does: false once nobody sends on it, and never
/// without it.
async fn taken<T>(followed: &mut Option<watch::Receiver<T>>) -> bool {
    match followed {
        Some(followed) => followed.changed().await.is_ok(),
        None => std::future::pending().await,
    }
}

/// The settings of each DataPlane `snapshot` holds last accepted, as [`settings`] makes
/// them: none of one it cannot make them of.
fn leaders(snapshot: Option<&Snapshot>, own: &Own) -> Planes {
    snapshot
        .into_iter()
        .flat_map(|snapshot| &snapshot.planes)
        .filter_map(|(name, record)| {
            let accepted = record.accepted.as_ref()?;
            Some((name.clone(), settings(accepted, own).ok()?))
        })
        .collect()
}

/// Follows through `api` the DataPlanes the control plane reads, of its own namespace
/// `namespace` and its watch scope `scope`, on tasks of the `LocalSet` it is called on,
/// which end once no one holds the receiver it returns; each failure said to `say`.
#[must_use]
pub fn follow_ours(
    api: Rc<ApiServer>,
    scope: WatchScope,
    namespace: &str,
    say: &Rc<dyn Fn(&str)>,
) -> watch::Receiver<Arc<Across<DataPlane>>> {
    let (parts_out, parts) = watch::channel(None);
    let (out, listed) = watch::channel(Arc::new(Across::default()));
    let (client, failing) = (Rc::clone(&api), Rc::clone(say));
    tokio::task::spawn_local(watch_parts(
        client,
        scope,
        Scope::Namespace(namespace.to_owned()),
        parts_out,
        move |failure| failing(&format!("namespaces of the watch scope: {failure}")),
    ));
    let failing = Rc::clone(say);
    tokio::task::spawn_local(follow_across(api, parts, out, move |part, failure| {
        failing(&format!("dataplanes {}: {failure}", in_part(part)));
    }));
    listed
}

/// Where `part` is, as said: `in shop`, `in the cluster`.
pub(crate) fn in_part(part: &Scope) -> String {
    match part {
        Scope::Namespace(namespace) => format!("in {namespace}"),
        Scope::Cluster => "in the cluster".to_owned(),
        Scope::Named(name) => format!("named {name}"),
        Scope::Labelled(labels) => format!("labelled {labels}"),
        Scope::LabelledIn(namespace, labels) => format!("in {namespace} labelled {labels}"),
    }
}

/// `DataPlane <namespace>/<name>`, as it is said.
fn named(data_plane: &DataPlane) -> String {
    format!(
        "DataPlane {}/{}",
        data_plane.metadata.namespace.as_deref().unwrap_or_default(),
        data_plane.metadata.name.as_deref().unwrap_or_default()
    )
}

/// A DataPlane's value the data plane cannot take, which its schema let through.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{data_plane}: {field}: {why}")]
pub struct Unusable {
    /// The DataPlane, as it is said.
    pub data_plane: String,
    /// The field, as the DataPlane writes it.
    pub field: String,
    /// What is wrong with its value.
    pub why: String,
}

/// What a DataPlane of a mode that shares counts waits on, of its ControlPlane's
/// rate-limiting service, before it is served as it now is.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{data_plane}: {why}")]
pub struct Unshared {
    /// The DataPlane, as it is said.
    pub data_plane: String,
    /// What it waits on.
    pub why: String,
}

/// Why a DataPlane accepted is not served as it now is.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unserved {
    /// Of a value the data plane cannot take.
    #[error(transparent)]
    Unusable(#[from] Unusable),
    /// Of a mode that shares counts, waiting on the rate-limiting service.
    #[error(transparent)]
    Sharing(#[from] Unshared),
}

/// What is served of `data_plane`, as it now is: the settings translation is given, and
/// the data plane's Service as it shapes it (05 §2). Of a mode that shares counts, given
/// its ControlPlane's rate-limiting service as [`share`] says.
///
/// # Errors
///
/// [`Unserved::Unusable`] for a value its schema let through that the data plane cannot
/// take; [`Unserved::Sharing`] for one waiting on what the rate-limiting service needs.
pub fn settings(data_plane: &DataPlane, own: &Own) -> Result<Settings, Unserved> {
    let mut plane = plane(data_plane, own)?;
    share(&mut plane, data_plane, own)?;
    let service = ProxyService::of(data_plane).map_err(|error| Unusable {
        data_plane: named(data_plane),
        field: "service".to_owned(),
        why: error.to_string(),
    })?;
    Ok(Settings {
        plane,
        service: Some(service),
        generated: data_plane.spec.gateway_ref.is_some(),
        data_plane: Some(DataPlaneOf {
            namespace: data_plane.metadata.namespace.clone().unwrap_or_default(),
            name: data_plane.metadata.name.clone().unwrap_or_default(),
            generation: data_plane.metadata.generation.unwrap_or_default(),
            object: Arc::new(of_its_generation(data_plane)),
        }),
    })
}

/// `data_plane` as of its generation: its spec and metadata, without its status, which
/// says what is made of it now, nor its resourceVersion and managedFields, which every
/// write to it changes, a status written as much as an edit.
#[must_use]
pub fn of_its_generation(data_plane: &DataPlane) -> DataPlane {
    let mut metadata = data_plane.metadata.clone();
    metadata.resource_version = None;
    metadata.managed_fields = None;
    DataPlane {
        metadata,
        spec: data_plane.spec.clone(),
        status: None,
    }
}

/// The settings translation is given of `data_plane`, as it now is (05 §3): the ID its
/// certificate carries, which the stream knows its data plane by; its IngressClass,
/// `<controlplane>.<dataplane>`, with `ingress` alone; its Gateway, of its own name and
/// namespace with `gateway`, or the one `gatewayRef` names in its namespace, where it was
/// generated for that Gateway; and the Service of its own pods, which says its zone, its own
/// Service's name (05 §3).
///
/// # Errors
///
/// [`Unusable`] for a value its schema let through that the data plane cannot take.
pub fn plane(data_plane: &DataPlane, own: &Own) -> Result<Plane, Unusable> {
    let name = data_plane.metadata.name.clone().unwrap_or_default();
    let namespace = data_plane.metadata.namespace.clone().unwrap_or_default();
    let unusable = |field: String, why: String| Unusable {
        data_plane: named(data_plane),
        field,
        why,
    };
    let spec = &data_plane.spec;
    // The IngressClass name carries no namespace.
    if spec.ingress.is_some() && namespace != own.namespace {
        return Err(unusable(
            "ingress".to_owned(),
            "only a DataPlane in its ControlPlane's namespace can serve an IngressClass".to_owned(),
        ));
    }
    let ip_family = match spec.ip_family.as_str() {
        "IPv4" => IpFamily::Ipv4,
        "IPv6" => IpFamily::Ipv6,
        "Dual" => IpFamily::Dual,
        other => {
            return Err(unusable(
                "ipFamily".to_owned(),
                format!("`{other}` is not IPv4, IPv6 or Dual"),
            ));
        }
    };
    let mut ports = BTreeMap::new();
    for settings in spec.ports.iter().flatten() {
        let at = |field: &str| format!("ports[{}].{field}", settings.port);
        let port = number(settings.port, 1)
            .ok_or_else(|| unusable(at("port"), format!("{} is out of range", settings.port)))?;
        ports.insert(
            port,
            port_settings(settings).map_err(|(field, why)| unusable(at(&field), why))?,
        );
    }
    let mut rate_limiting = spec
        .rate_limiting
        .as_ref()
        .map(rate_limiting)
        .transpose()
        .map_err(|(field, why)| unusable(format!("rateLimiting.{field}"), why))?;
    // Stated where keys are kept and the DataPlane declares its pods' memory limit, so that a
    // proxy which cannot read its cgroup still sizes by that limit; left to the proxies where
    // it declares none, as only their cgroups then know the limit, a LimitRange's if one gave
    // it (06 §8, #796).
    if let Some(limiting) = rate_limiting.as_mut()
        && limiting.mode != PlaneRateLimitMode::Off
        && limiting.max_key_bytes.is_none()
    {
        limiting.max_key_bytes = default_max_key_bytes(spec.resources.as_ref())
            .map_err(|(field, why)| unusable(format!("resources.{field}"), why))?;
    }
    let tracing = spec
        .tracing
        .as_ref()
        .map(|asked| tracing(asked, &namespace, &name).map(Box::new))
        .transpose()
        .map_err(|(field, why)| unusable(format!("tracing.{field}"), why))?;
    let ingress = spec.ingress.as_ref();
    let (http_port, https_port) = match ingress {
        Some(ingress) => {
            let port = |value: i32, field: &str| {
                number(value, 1).ok_or_else(|| {
                    unusable(
                        format!("ingress.{field}"),
                        format!("{value} is out of range"),
                    )
                })
            };
            (
                port(ingress.http_port, "httpPort")?,
                port(ingress.https_port, "httpsPort")?,
            )
        }
        // Never bound, as no Ingress is served.
        None => (80, 443),
    };
    let max_age = match ingress {
        Some(ingress) => number(ingress.https_redirect_max_age, 0).ok_or_else(|| {
            unusable(
                "ingress.httpsRedirectMaxAge".to_owned(),
                format!("{} is out of range", ingress.https_redirect_max_age),
            )
        })?,
        None => 30,
    };
    let own_service = format!(
        "{}.{namespace}.svc.{}",
        proxy_name(&name),
        own.cluster_domain
    );
    Ok(Plane {
        id: Some(data_plane_id(
            &own.control_plane,
            &own.cluster_domain,
            &namespace,
            &name,
        )),
        ingress_class: ingress.map(|_| format!("{}.{name}", own.control_plane)),
        gateway: match (&spec.gateway, &spec.gateway_ref) {
            (_, Some(gateway)) => Some(GatewayName {
                namespace,
                name: gateway.name.clone(),
            }),
            (Some(_), None) => Some(GatewayName { namespace, name }),
            (None, None) => None,
        },
        ports,
        ip_family,
        ingress_http_port: http_port,
        ingress_https_port: https_port,
        cluster_domain: own.cluster_domain.clone(),
        ingress_hosts_fall_through: ingress.is_some_and(|ingress| ingress.host_fall_through),
        ingress_https_redirect: ingress.is_none_or(|ingress| ingress.https_redirect),
        ingress_https_redirect_max_age: max_age,
        backend_authorities: Vec::new(),
        system_authorities: own.system_authorities.clone(),
        data_plane: edgerush_config::DataPlane {
            own_service: Some(own_service),
            ..edgerush_config::DataPlane::default()
        },
        rate_limiting,
        tracing,
    })
}

/// How the data plane `name` of `namespace` traces its requests, as `asked` states it; or the
/// field, below `tracing`, and why it cannot be.
fn tracing(
    asked: &DataPlaneTracing,
    namespace: &str,
    name: &str,
) -> Result<PlaneTracing, (String, String)> {
    let share = |field: &str, numerator: i32, denominator: i32| {
        let fraction =
            number(numerator, 0)
                .zip(number(denominator, 1))
                .map(|(numerator, denominator)| Fraction {
                    numerator,
                    denominator,
                });
        fraction
            .filter(|fraction| Share::of(*fraction).is_some())
            .ok_or_else(|| {
                (
                    field.to_owned(),
                    format!("{numerator}/{denominator} is not a share"),
                )
            })
    };
    let rate = &asked.sampling_rate;
    let callers = &asked.parent_based_sampling;
    let parents = match callers.mode.as_str() {
        "Enabled" => Parents::Obeyed(match &callers.sampling_rate {
            Some(rate) => share(
                "parentBasedSampling.samplingRate",
                rate.numerator,
                rate.denominator,
            )?,
            None => Fraction {
                numerator: 1,
                denominator: 1,
            },
        }),
        "Disabled" => Parents::Ignored,
        other => {
            return Err((
                "parentBasedSampling.mode".to_owned(),
                format!("`{other}` is not Enabled or Disabled"),
            ));
        }
    };
    let backend = &asked.provider.backend_ref;
    Ok(PlaneTracing {
        collector: PlaneCollector {
            group: backend.group.clone(),
            kind: backend.kind.clone(),
            name: backend.name.clone(),
            namespace: backend
                .namespace
                .clone()
                .unwrap_or_else(|| namespace.to_owned()),
            port: backend.port,
            from: namespace.to_owned(),
        },
        service_name: asked
            .service_name
            .clone()
            .unwrap_or_else(|| format!("{name}.{namespace}")),
        sampling_rate: share("samplingRate", rate.numerator, rate.denominator)?,
        parents,
    })
}

/// How the data plane enforces its rate limits, as `limiting` states it, and its global
/// limits, each the limits file's own (05 §1); or the field, below `rateLimiting`, and why it
/// cannot be. Of a mode that shares counts, its own settings for the service, which
/// [`share`] completes.
fn rate_limiting(limiting: &DataPlaneRateLimiting) -> Result<PlaneRateLimiting, (String, String)> {
    let mode = match limiting.mode.as_str() {
        "Disabled" => PlaneRateLimitMode::Off,
        "Local" => PlaneRateLimitMode::Local,
        "Synchronous" => PlaneRateLimitMode::Synchronous,
        "Asynchronous" => PlaneRateLimitMode::Asynchronous,
        other => {
            return Err((
                "mode".to_owned(),
                format!("`{other}` is not Disabled, Local, Synchronous or Asynchronous"),
            ));
        }
    };
    let synchronous = match (mode, &limiting.synchronous) {
        (PlaneRateLimitMode::Synchronous, Some(synchronous)) => Some(
            synchronous_of(synchronous)
                .map_err(|(field, why)| (format!("synchronous.{field}"), why))?,
        ),
        // The schema's rule, held to as a pod would hold its config to it.
        (PlaneRateLimitMode::Synchronous, None) => {
            return Err((
                "synchronous".to_owned(),
                "the Synchronous mode needs it".to_owned(),
            ));
        }
        _ => None,
    };
    // Its own levers, which the service's addresses, key secret and TLS join (05 §2).
    let service = match mode {
        PlaneRateLimitMode::Synchronous => Some(RateLimitService {
            addresses: Vec::new(),
            cycle_ms: None,
            schedule_keys: None,
            tls: None,
            key_secret: None,
        }),
        PlaneRateLimitMode::Asynchronous => {
            let levers = limiting.asynchronous.clone().unwrap_or_default();
            Some(RateLimitService {
                addresses: Vec::new(),
                cycle_ms: levers
                    .cycle_ms
                    .map(|cycle| {
                        number(cycle, 1).ok_or_else(|| {
                            (
                                "asynchronous.cycleMs".to_owned(),
                                format!("{cycle} is out of range"),
                            )
                        })
                    })
                    .transpose()?,
                schedule_keys: levers.schedule_keys,
                tls: None,
                key_secret: None,
            })
        }
        PlaneRateLimitMode::Off | PlaneRateLimitMode::Local => None,
    };
    let max_key_bytes = limiting
        .max_key_bytes
        .map(|bytes| {
            number(bytes, 1)
                .ok_or_else(|| ("maxKeyBytes".to_owned(), format!("{bytes} is out of range")))
        })
        .transpose()?;
    let global = limiting
        .global
        .iter()
        .flatten()
        .map(|limit| {
            data_plane_limit(limit)
                .map_err(|(field, why)| (format!("global[{}].{field}", limit.name), why))
        })
        .collect::<Result<_, _>>()?;
    Ok(PlaneRateLimiting {
        mode,
        max_key_bytes,
        global,
        service,
        synchronous,
        certificate: None,
    })
}

/// How a request waits for its owner, as a Synchronous DataPlane's `synchronous` states it;
/// or the field, below it, and why it cannot be.
fn synchronous_of(
    synchronous: &DataPlaneRateLimitingSynchronous,
) -> Result<RateLimitSynchronous, (String, String)> {
    /// `value` of `field` as a number of `T`, if it is one and at least 1.
    fn at_least_one<T: TryFrom<i64>>(value: i64, field: &str) -> Result<T, (String, String)> {
        number(value, 1).ok_or_else(|| (field.to_owned(), format!("{value} is out of range")))
    }
    let check = &synchronous.health_check;
    Ok(RateLimitSynchronous {
        timeout_ms: at_least_one(synchronous.timeout_ms, "timeoutMs")?,
        when_unreachable: match synchronous.when_unreachable.as_str() {
            "Allow" => WhenUnreachable::Allow,
            "Deny" => WhenUnreachable::Deny,
            "Local" => WhenUnreachable::Local,
            other => {
                return Err((
                    "whenUnreachable".to_owned(),
                    format!("`{other}` is not Allow, Deny or Local"),
                ));
            }
        },
        timeouts_before_reconnect: Some(at_least_one(
            synchronous.timeouts_before_reconnect.into(),
            "timeoutsBeforeReconnect",
        )?),
        health_check: RateLimitHealthCheck {
            interval_ms: at_least_one(check.interval_ms, "healthCheck.intervalMs")?,
            timeout_ms: at_least_one(check.timeout_ms, "healthCheck.timeoutMs")?,
            misses: at_least_one(check.misses.into(), "healthCheck.misses")?,
        },
    })
}

/// The name of the config's certificate the data plane of DataPlane `name` of `namespace`
/// shows the rate-limiting service's pods: its identity Secret's, as a listener's
/// certificate is named by its Secret.
#[must_use]
pub fn service_certificate(namespace: &str, name: &str) -> String {
    format!("{namespace}/{}", identity_secret(name))
}

/// Gives `plane`, of `data_plane`, of a mode that shares counts, its ControlPlane's
/// rate-limiting service, as `own` holds what it needs (05 §2): the ClusterIP Service it
/// first asks, its key secret, and mutual TLS to the pods by its own certificate, checking
/// each for the pods' ID against its bundle. Of another mode, it is left as it is.
///
/// # Errors
///
/// [`Unshared`] where what it needs is not there yet: whether the service is declared, the
/// service, its certificate or its key secret; or where the control plane signs no
/// certificates. One whose ControlPlane declares no service the operator refuses (05 §1):
/// here it only waits, as for the rest, the DataPlane last accepted served meanwhile.
pub fn share(plane: &mut Plane, data_plane: &DataPlane, own: &Own) -> Result<(), Unshared> {
    let Some(limiting) = plane.rate_limiting.as_mut() else {
        return Ok(());
    };
    if !matches!(
        limiting.mode,
        PlaneRateLimitMode::Synchronous | PlaneRateLimitMode::Asynchronous
    ) {
        return Ok(());
    }
    let namespace = data_plane.metadata.namespace.clone().unwrap_or_default();
    let name = data_plane.metadata.name.clone().unwrap_or_default();
    let unshared = |why: String| Unshared {
        data_plane: named(data_plane),
        why,
    };
    let Some(sharing) = &own.sharing else {
        return Err(unshared(
            "a mode that shares counts needs the control plane to sign certificates, which it does not here".to_owned(),
        ));
    };
    match sharing.declared {
        None => Err(unshared(
            "whether its ControlPlane declares a rate-limiting service is not known yet".to_owned(),
        )),
        Some(false) => Err(unshared(
            "its ControlPlane declares no rate-limiting service".to_owned(),
        )),
        Some(true) => {
            let held = sharing
                .planes
                .get(&(namespace.clone(), name.clone()))
                .ok_or_else(|| unshared("its Secrets are not read yet".to_owned()))?;
            let identity = held.identity.as_ref().ok_or_else(|| {
                unshared(format!(
                    "its certificate, Secret {namespace}/{}, is not written yet",
                    identity_secret(&name)
                ))
            })?;
            let key_secret = match &held.key_secret {
                KeySecret::Held(key_secret) => key_secret.clone(),
                KeySecret::Missing => {
                    return Err(unshared(format!(
                        "its key secret, Secret {namespace}/{}, is not made yet",
                        key_secret_secret(&name)
                    )));
                }
                KeySecret::Unreadable => {
                    return Err(unshared(format!(
                        "its key secret, Secret {namespace}/{}, holds no 32 hex digits under `key-secret`, and is never written again: delete it for one to be made afresh",
                        key_secret_secret(&name)
                    )));
                }
            };
            let service_name = ratelimit_name(&own.control_plane);
            let certificate = service_certificate(&namespace, &name);
            if let Some(service) = limiting.service.as_mut() {
                service.addresses = vec![format!(
                    "{service_name}.{}.svc.{}:{RATELIMIT_PORT}",
                    own.namespace, own.cluster_domain
                )];
                service.key_secret = Some(key_secret);
                service.tls = Some(RateLimitServiceTls {
                    authorities: vec![identity.bundle.clone()],
                    pod_id: spiffe_id(
                        &own.control_plane,
                        &own.cluster_domain,
                        &own.namespace,
                        &service_name,
                    ),
                    certificate,
                });
            }
            limiting.certificate = Some(Certificate {
                chain: identity.certificate.clone(),
                key: identity.key.clone(),
            });
            Ok(())
        }
    }
}

/// The key cap of a DataPlane whose `rateLimiting` leaves it out: worked out from its pods'
/// memory limit and workers as its proxies would from their cgroup
/// ([`edgerush_config::memory`]); none where it declares no limit, for each proxy to work
/// out from its own; or the field, below `resources`, and why it cannot be.
fn default_max_key_bytes(
    resources: Option<&DataPlaneResources>,
) -> Result<Option<u64>, (String, String)> {
    let limits = resources.and_then(|r| r.limits.as_ref());
    let workers = edgerush_planes::workers(resources.and_then(|r| r.requests.as_ref()), limits)
        .map_err(|cpu| ("cpu".to_owned(), format!("{cpu} is not a number of CPUs")))?;
    let limit = edgerush_planes::memory_limit(limits).map_err(|memory| {
        (
            "limits.memory".to_owned(),
            format!("{memory} is not a number of bytes"),
        )
    })?;
    let workers = std::num::NonZeroU64::new(workers).unwrap_or(std::num::NonZeroU64::MIN);
    Ok(limit.map(|limit| edgerush_config::memory::default_max_key_bytes(Some(limit), workers)))
}

/// `value` as a number of `T`, if it is one and no less than `least`.
fn number<V: Copy + Into<i64>, T: TryFrom<i64>>(value: V, least: i64) -> Option<T> {
    let value: i64 = value.into();
    if value < least {
        return None;
    }
    T::try_from(value).ok()
}

/// What a port's listener is set up with, as `settings` states it; or the field, below
/// `ports[<port>]`, and why it cannot be.
fn port_settings(settings: &DataPlanePorts) -> Result<PortSettings, (String, String)> {
    let range = |field: &str, value: i64| (field.to_owned(), format!("{value} is out of range"));
    let http3 = match &settings.http3 {
        Some(http3) => {
            // Built through serde, so that what is left out takes the config's own default.
            let mut stated = serde_json::Map::new();
            if let Some(age) = http3.alt_svc_max_age {
                let age: u32 = number(age, 0).ok_or_else(|| range("http3.altSvcMaxAge", age))?;
                stated.insert("alt_svc_max_age".to_owned(), age.into());
            }
            if let Some(force) = http3.force_retry {
                stated.insert("force_retry".to_owned(), force.into());
            }
            Some(
                serde_json::from_value::<Http3>(serde_json::Value::Object(stated))
                    .map_err(|error| ("http3".to_owned(), error.to_string()))?,
            )
        }
        None => None,
    };
    let request_id = match settings.request_id.as_deref() {
        None => None,
        Some("Generate") => Some(RequestId::Generate),
        Some("Pass") => Some(RequestId::Pass),
        Some(other) => {
            return Err((
                "requestId".to_owned(),
                format!("`{other}` is not Generate or Pass"),
            ));
        }
    };
    let access_log = match &settings.access_log {
        None => None,
        Some(log) => Some(match (log.r#type.as_str(), &log.path) {
            ("Stdout", _) => AccessLog::Stdout,
            ("File", Some(path)) => AccessLog::File(path.into()),
            ("File", None) => {
                return Err(("accessLog.path".to_owned(), "a File needs one".to_owned()));
            }
            (other, _) => {
                return Err((
                    "accessLog.type".to_owned(),
                    format!("`{other}` is not Stdout or File"),
                ));
            }
        }),
    };
    let seconds = |value: Option<i64>, field: &str| -> Result<Option<u64>, (String, String)> {
        value
            .map(|value| number(value, 0).ok_or_else(|| range(field, value)))
            .transpose()
    };
    let path_parameters = match settings.path_parameters.as_deref() {
        None | Some("Match") => PathParameters::Match,
        Some("Ignore") => PathParameters::Ignore,
        Some(other) => {
            return Err((
                "pathParameters".to_owned(),
                format!("`{other}` is not Match or Ignore"),
            ));
        }
    };
    Ok(PortSettings {
        http3,
        proxy_protocol: settings
            .proxy_protocol
            .as_ref()
            .map(|proxy| ListenerProxyProtocol::Senders(proxy.senders.clone())),
        forwarding: settings.forwarding.as_ref().map(|forwarding| Forwarding {
            trusted_proxies: forwarding.trusted_proxies.clone(),
            trusted_only_headers: forwarding.trusted_only_headers.clone(),
        }),
        request_id,
        forward_client_certificate: settings.forward_client_certificate.unwrap_or(false),
        path_parameters,
        access_log,
        tunnel_idle_seconds: seconds(settings.tunnel_idle_seconds, "tunnelIdleSeconds")?,
        session_idle_seconds: seconds(settings.session_idle_seconds, "sessionIdleSeconds")?,
        session_answers: settings
            .session_answers
            .map(|value| number(value, 0).ok_or_else(|| range("sessionAnswers", value)))
            .transpose()?,
    })
}

#[cfg(test)]
mod tests;
