//! The control plane as its planes' certificate authority
//! ([05 §2](../../../docs/05-operator.md), [12](../../../docs/12-open-questions.md) item 22).
//!
//! Its authority is a Secret of its own namespace: one its leader makes on first start,
//! and signs again when a fifth of its life is left, or the platform's, which it is given
//! and never writes. Every replica reads it and signs its own certificate for the stream
//! in memory, again at half its life, as istiod does: on first start there is no Secret
//! for it to mount. The leader writes each DataPlane's certificate into a Secret its pods
//! mount, in the DataPlane's namespace, owned by it, and writes it again at half its life,
//! or once the authority's bundle changes: those of its own namespace, and those the
//! operator generates for Gateways of its class across its watch scope
//! ([05 §3](../../../docs/05-operator.md)), each Secret labelled with its ControlPlane's name
//! and namespace, as the shipped admission policy asks of what it writes beyond its own.
//! Each workload is known by the SPIFFE ID of its ServiceAccount, in its ControlPlane's own
//! trust domain. The leader publishes that bundle
//! in its ControlPlane's status too, under a field manager of its own, for the operator to
//! register its webhook with: the webhook is served with its own certificate.
//!
//! While its ControlPlane declares a rate-limiting service, the leader writes the service's
//! certificate too, the one its pods share; and for each DataPlane of a mode that shares
//! counts it makes a key secret once, which it never writes again (05 §2). Every replica
//! hands on what the configs of those DataPlanes need of it, [`Sharing`]: whether the
//! service is declared, and each DataPlane's certificate and key secret.
//!
//! What to write is decided without I/O, of the Secrets and DataPlanes as they are and a
//! time passed in; [`issue`] is the loop that follows them and writes.

use crate::WatchScope;
use crate::across::{Across, follow_across};
use crate::data_plane::{Verdict, accepted_ever, follow_ours, in_part, verdict_of};
use edgerush_certificates::authority::{Authority, Kind, Leaf, Written, key_secret, renewal_due};
use edgerush_kubernetes::{ApiServer, Listed, Retry, Scope, follow};
use edgerush_planes::control_plane::ControlPlane;
use edgerush_planes::data_plane::DataPlane;
use edgerush_planes::objects::ratelimit::{
    ratelimit_identity_secret, ratelimit_name, ratelimit_peers,
};
use edgerush_planes::objects::{
    CONTROL_PLANE_LABEL, CONTROL_PLANE_NAMESPACE_LABEL, MANAGED_BY_LABEL, SERVICE_MANAGED_BY,
    controller_name, data_plane_id, identity_secret, key_secret_secret, proxy_name, spiffe_id,
};
use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, OwnerReference};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;

/// How often what is due is looked at, besides each change.
const LOOK: Duration = Duration::from_secs(60);

/// The type of every Secret of a certificate it writes, as cert-manager writes one.
const TLS: &str = "kubernetes.io/tls";

/// The type of a key secret's Secret, which holds no certificate.
const OPAQUE: &str = "Opaque";

/// The key a key secret's Secret holds its 32 hex digits under, one the Secrets' follow
/// keeps.
pub use edgerush_kubernetes::KEY_SECRET;

/// The field manager it publishes its bundle under, its own, as it writes the data plane's
/// Service: the operator's conditions beside it are the operator's.
const MANAGER: &str = SERVICE_MANAGED_BY;

/// How long, once a provided authority is replaced, the control plane keeps its own
/// certificate of the one before: time for the kubelet to put each workload's new bundle,
/// which trusts both, into its pods, so that none refuses the control plane meanwhile
/// (05 §2). The kubelet takes some two minutes at most.
pub const SWITCH_AFTER: i64 = 300;

/// What is to be done of the control plane's own certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Own {
    /// Kept as it is.
    Keep,
    /// Kept, trusting this bundle now.
    Rebundle(Written),
    /// Signed anew.
    Issue,
}

/// What is to be done of the control plane's own certificate `current` at `now`, by
/// `authority`, where its predecessor's is kept until `switch_at`: none, one it does not
/// trust, or one past half its life is signed anew; one of its predecessor's is kept until
/// then; one whose bundle is no longer what it trusts is given the new.
#[must_use]
pub fn own_step(
    current: Option<&Written>,
    authority: &Authority,
    now: i64,
    switch_at: Option<i64>,
) -> Own {
    let Some(current) = current else {
        return Own::Issue;
    };
    let due = current
        .validity()
        .is_none_or(|dates| renewal_due(dates, now));
    if due || !authority.trusts(current, now) {
        return Own::Issue;
    }
    if !authority.signed(current, now) && switch_at.is_none_or(|at| now >= at) {
        return Own::Issue;
    }
    let trusted = authority.trusted_pem();
    if current.bundle == trusted {
        Own::Keep
    } else {
        Own::Rebundle(Written {
            bundle: trusted,
            ..current.clone()
        })
    }
}

/// Who it is, and the authority it signs with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issuer {
    /// Its own namespace, where its authority is, and its DataPlanes but those generated.
    pub namespace: String,
    /// Its watch scope, where the DataPlanes generated for Gateways of its class are
    /// (05 §3).
    pub scope: WatchScope,
    /// Its ControlPlane's name.
    pub control_plane: String,
    /// The cluster's DNS domain, which its trust domain ends in.
    pub cluster_domain: String,
    /// The Secret its authority is kept in.
    pub authority: String,
    /// Whether that is its own or the platform's.
    pub kind: Kind,
}

impl Issuer {
    /// What its own certificate is for: the names data planes dial it by, its Service's,
    /// and its ServiceAccount's ID.
    #[must_use]
    pub fn own_leaf(&self) -> Leaf {
        let name = controller_name(&self.control_plane);
        let service = format!("{name}.{}.svc", self.namespace);
        Leaf {
            common_name: name.clone(),
            dns: vec![
                service.clone(),
                format!("{service}.{}", self.cluster_domain),
            ],
            spiffe_id: spiffe_id(
                &self.control_plane,
                &self.cluster_domain,
                &self.namespace,
                &name,
            ),
        }
    }

    /// What DataPlane `data_plane` of `namespace`'s certificate is for: its
    /// ServiceAccount's ID, of that namespace.
    #[must_use]
    pub fn data_plane_leaf(&self, namespace: &str, data_plane: &str) -> Leaf {
        Leaf {
            common_name: proxy_name(data_plane),
            dns: Vec::new(),
            spiffe_id: data_plane_id(
                &self.control_plane,
                &self.cluster_domain,
                namespace,
                data_plane,
            ),
        }
    }

    /// What its ControlPlane's rate-limiting service's certificate is for, the one its pods
    /// share: the names of both Services a pod is dialled by, the peers' and the one data
    /// planes first ask, as a dial by name checks the host as well as the ID (06 §4), and
    /// its ServiceAccount's ID.
    #[must_use]
    pub fn service_leaf(&self) -> Leaf {
        let name = ratelimit_name(&self.control_plane);
        let dns = [ratelimit_peers(&self.control_plane), name.clone()]
            .iter()
            .flat_map(|service| {
                let service = format!("{service}.{}.svc", self.namespace);
                [
                    service.clone(),
                    format!("{service}.{}", self.cluster_domain),
                ]
            })
            .collect();
        Leaf {
            common_name: name.clone(),
            dns,
            spiffe_id: spiffe_id(
                &self.control_plane,
                &self.cluster_domain,
                &self.namespace,
                &name,
            ),
        }
    }

    /// What every Secret it writes is labelled with: written by the control plane, for its
    /// ControlPlane, of its name and namespace (05 §2).
    #[must_use]
    pub fn labels(&self) -> BTreeMap<String, String> {
        BTreeMap::from([
            (MANAGED_BY_LABEL.to_owned(), SERVICE_MANAGED_BY.to_owned()),
            (CONTROL_PLANE_LABEL.to_owned(), self.control_plane.clone()),
            (
                CONTROL_PLANE_NAMESPACE_LABEL.to_owned(),
                self.namespace.clone(),
            ),
        ])
    }
}

/// What `secret` holds, if it holds all three of a certificate, its key and a bundle.
#[must_use]
pub fn written(secret: &Secret) -> Option<Written> {
    let data = secret.data.as_ref()?;
    let text = |key: &str| {
        data.get(key)
            .and_then(|bytes| String::from_utf8(bytes.0.clone()).ok())
    };
    Some(Written {
        certificate: text("tls.crt")?,
        key: text("tls.key")?,
        bundle: text("ca.crt")?,
    })
}

/// Secret `name` in `namespace`, of `written`, as `issuer` writes it, owned by `owner` if
/// any, as of `version` if it is there already.
#[must_use]
pub fn secret(
    issuer: &Issuer,
    name: &str,
    namespace: &str,
    written: &Written,
    owner: Option<OwnerReference>,
    version: Option<String>,
) -> Secret {
    let bytes = |text: &str| ByteString(text.as_bytes().to_vec());
    Secret {
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            namespace: Some(namespace.to_owned()),
            resource_version: version,
            labels: Some(issuer.labels()),
            owner_references: owner.map(|owner| vec![owner]),
            ..ObjectMeta::default()
        },
        type_: Some(TLS.to_owned()),
        data: Some(BTreeMap::from([
            ("tls.crt".to_owned(), bytes(&written.certificate)),
            ("tls.key".to_owned(), bytes(&written.key)),
            ("ca.crt".to_owned(), bytes(&written.bundle)),
        ])),
        ..Secret::default()
    }
}

/// Whether a certificate written as `current` is to be issued again by `authority` at
/// `now`: there is none, or it cannot be read; its authority is not trusted; it names
/// another bundle; or it is past half its life.
#[must_use]
pub fn reissue(current: Option<&Written>, authority: &Authority, now: i64) -> bool {
    let Some(current) = current else {
        return true;
    };
    if current.bundle != authority.trusted_pem() || !authority.trusts(current, now) {
        return true;
    }
    current
        .validity()
        .is_none_or(|dates| renewal_due(dates, now))
}

/// Whether `data_plane`, as it now is, shares its counts through its ControlPlane's
/// rate-limiting service: of the Synchronous or the Asynchronous mode.
#[must_use]
pub fn shares_counts(data_plane: &DataPlane) -> bool {
    data_plane
        .spec
        .rate_limiting
        .as_ref()
        .is_some_and(|limiting| matches!(limiting.mode.as_str(), "Synchronous" | "Asynchronous"))
}

/// Secret `name` in `namespace` holding key secret `value`, as `issuer` writes it, owned by
/// `owner`: immutable, as it is never written again (05 §2).
#[must_use]
pub fn key_secret_object(
    issuer: &Issuer,
    name: &str,
    namespace: &str,
    value: &str,
    owner: Option<OwnerReference>,
) -> Secret {
    Secret {
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            namespace: Some(namespace.to_owned()),
            labels: Some(issuer.labels()),
            owner_references: owner.map(|owner| vec![owner]),
            ..ObjectMeta::default()
        },
        type_: Some(OPAQUE.to_owned()),
        immutable: Some(true),
        data: Some(BTreeMap::from([(
            KEY_SECRET.to_owned(),
            ByteString(value.as_bytes().to_vec()),
        )])),
        ..Secret::default()
    }
}

/// A DataPlane's key secret, as its Secret holds it.
#[derive(Clone, PartialEq, Eq)]
pub enum KeySecret {
    /// No Secret holds it yet.
    Missing,
    /// Its Secret holds no 32 hex digits under [`KEY_SECRET`]: never written again, so not
    /// used until someone deletes it, and one is made afresh.
    Unreadable,
    /// The 32 hex digits it holds.
    Held(String),
}

impl std::fmt::Debug for KeySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Whatever prints it, a log or a test's failure, must not print the secret.
        match self {
            Self::Missing => write!(f, "Missing"),
            Self::Unreadable => write!(f, "Unreadable"),
            Self::Held(_) => write!(f, "Held(not shown)"),
        }
    }
}

/// What `secret`, a key secret's Secret if there is one, holds.
#[must_use]
pub fn key_secret_of(secret: Option<&Secret>) -> KeySecret {
    let Some(secret) = secret else {
        return KeySecret::Missing;
    };
    secret
        .data
        .as_ref()
        .and_then(|data| data.get(KEY_SECRET))
        .and_then(|bytes| String::from_utf8(bytes.0.clone()).ok())
        .filter(|held| held.len() == 32 && held.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .map_or(KeySecret::Unreadable, KeySecret::Held)
}

/// What the configs of the DataPlanes that share counts need of the control plane, as
/// every replica reads it (05 §2): whether its ControlPlane declares the rate-limiting
/// service, and each served DataPlane's certificate and key secret.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sharing {
    /// Whether its ControlPlane declares `rateLimiting.service`, as [`declared`] says it;
    /// none until that is known.
    pub declared: Option<bool>,
    /// Each DataPlane whose certificate is kept ([`served`]), by its namespace and name,
    /// once its namespace's Secrets are listed.
    pub planes: BTreeMap<(String, String), Held>,
}

/// What a DataPlane's config needs of its Secrets to share counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// Its certificate, as its identity Secret holds it: what it shows the service's pods,
    /// its bundle what they are checked against. None until one is written.
    pub identity: Option<Written>,
    /// Its key secret.
    pub key_secret: KeySecret,
}

/// Whether `issuer`'s ControlPlane, among `control_planes` as listed in its namespace,
/// declares its rate-limiting service: as of the generation the operator accepted, as the
/// operator makes the service of that; `last`, what was found before, while it has yet to
/// look at one or refused it, as a DataPlane's last accepted is kept (05 §3), none while
/// none has been found. One gone declares none.
#[must_use]
pub fn declared(
    issuer: &Issuer,
    control_planes: &[ControlPlane],
    last: Option<bool>,
) -> Option<bool> {
    let Some(ours) = control_planes.iter().find(|control_plane| {
        control_plane.metadata.name.as_deref() == Some(issuer.control_plane.as_str())
    }) else {
        return Some(false);
    };
    let conditions = ours
        .status
        .as_ref()
        .and_then(|status| status.conditions.as_deref());
    match verdict_of(ours.metadata.generation, conditions) {
        Verdict::Accepted => Some(
            ours.spec
                .rate_limiting
                .as_ref()
                .is_some_and(|limiting| limiting.service.is_some()),
        ),
        Verdict::Pending | Verdict::Refused => last,
    }
}

/// What the configs of `served`, the DataPlanes whose certificates are kept, need of
/// `secrets`, the Secrets listed, those of a namespace whose Secrets are not listed yet,
/// as `listed_in` says, left out; its ControlPlane declaring the service as `declared`
/// says.
#[must_use]
pub fn sharing(
    served: &[&DataPlane],
    secrets: &[Secret],
    listed_in: impl Fn(&str) -> bool,
    declared: Option<bool>,
) -> Sharing {
    let find = |namespace: &str, name: &str| {
        secrets.iter().find(|secret| {
            secret.metadata.namespace.as_deref() == Some(namespace)
                && secret.metadata.name.as_deref() == Some(name)
        })
    };
    let planes = served
        .iter()
        .filter_map(|data_plane| {
            let metadata = &data_plane.metadata;
            Some((metadata.namespace.as_deref()?, metadata.name.as_deref()?))
        })
        .filter(|(namespace, _)| listed_in(namespace))
        .map(|(namespace, name)| {
            let held = Held {
                identity: find(namespace, &identity_secret(name)).and_then(written),
                key_secret: key_secret_of(find(namespace, &key_secret_secret(name))),
            };
            ((namespace.to_owned(), name.to_owned()), held)
        })
        .collect();
    Sharing { declared, planes }
}

/// What is to be done of the authority, its Secret as it is.
#[derive(Debug)]
pub enum Step {
    /// There to sign with.
    Ready(Authority),
    /// Made now, its Secret to be created.
    Make(Authority),
    /// Signed again now, its Secret, at this version, to be replaced.
    Resign(Authority, Option<String>),
    /// Nothing to sign with, and why.
    Wait(String),
}

/// What is to be done of `issuer`'s authority at `now`, its Secret `found`, by a replica
/// that leads or not: only a leader makes it or signs it again.
#[must_use]
pub fn step(issuer: &Issuer, found: Option<&Secret>, now: i64, leads: bool) -> Step {
    let Some(found) = found else {
        return match (issuer.kind, leads) {
            (Kind::Made, true) => match Authority::make(&issuer.control_plane, now) {
                Ok(authority) => Step::Make(authority),
                Err(error) => Step::Wait(format!("the authority cannot be made: {error}")),
            },
            (Kind::Made, false) => Step::Wait(format!(
                "Secret {}/{}: the authority, which the leader makes, is not there yet",
                issuer.namespace, issuer.authority
            )),
            (Kind::Provided, _) => Step::Wait(format!(
                "Secret {}/{}: the authority provided is not there",
                issuer.namespace, issuer.authority
            )),
        };
    };
    let read = written(found)
        .ok_or_else(|| "it holds no tls.crt, tls.key and ca.crt".to_owned())
        .and_then(|held| {
            Authority::read(&held, issuer.kind, now).map_err(|error| error.to_string())
        });
    match read {
        Ok(authority) if leads && authority.due(now) => match authority.resign(now) {
            Ok(again) => Step::Resign(again, found.metadata.resource_version.clone()),
            Err(error) => Step::Wait(format!("the authority cannot be signed again: {error}")),
        },
        Ok(authority) => Step::Ready(authority),
        Err(why) => Step::Wait(format!(
            "Secret {}/{}: the authority cannot be read: {why}",
            issuer.namespace, issuer.authority
        )),
    }
}

/// The DataPlanes of `data_planes` whose certificates `issuer` keeps: those that name its
/// ControlPlane, of its name and namespace, and that the operator has ever accepted.
#[must_use]
pub fn served<'a>(issuer: &Issuer, data_planes: &'a [DataPlane]) -> Vec<&'a DataPlane> {
    data_planes
        .iter()
        .filter(|data_plane| {
            let of = &data_plane.spec.control_plane_ref;
            let namespace = of
                .namespace
                .as_deref()
                .or(data_plane.metadata.namespace.as_deref());
            of.name == issuer.control_plane && namespace == Some(issuer.namespace.as_str())
        })
        .filter(|data_plane| accepted_ever(data_plane))
        .collect()
}

/// Where the Secrets `issuer` reads are: its own namespace, where its authority is, and
/// that of each DataPlane of `served`.
fn secret_parts(issuer: &Issuer, served: &[&DataPlane]) -> BTreeSet<Scope> {
    std::iter::once(issuer.namespace.clone())
        .chain(
            served
                .iter()
                .filter_map(|data_plane| data_plane.metadata.namespace.clone()),
        )
        .map(Scope::Namespace)
        .collect()
}

/// An owner reference to `data_plane`, which its certificate's Secret goes with.
fn owner(data_plane: &DataPlane) -> Option<OwnerReference> {
    Some(OwnerReference {
        api_version: "gateway.edgerush.dev/v1alpha1".to_owned(),
        kind: "DataPlane".to_owned(),
        name: data_plane.metadata.name.clone()?,
        uid: data_plane.metadata.uid.clone()?,
        ..OwnerReference::default()
    })
}

/// An owner reference to `control_plane`, which its rate-limiting service's certificate
/// goes with.
fn control_plane_owner(control_plane: &ControlPlane) -> Option<OwnerReference> {
    Some(OwnerReference {
        api_version: "gateway.edgerush.dev/v1alpha1".to_owned(),
        kind: "ControlPlane".to_owned(),
        name: control_plane.metadata.name.clone()?,
        uid: control_plane.metadata.uid.clone()?,
        ..OwnerReference::default()
    })
}

/// Where a certificate's Secret is, its namespace and name.
type At<'a> = (&'a str, &'a str);

/// Writes a certificate `authority` issues at `now` for `leaf` into Secret `at`, owned by
/// `owner`, as `issuer` writes it, where the one `found` there is to be issued again;
/// `whose` says whose it is to `say`, with what becomes of it.
#[expect(
    clippy::too_many_arguments,
    reason = "each says where, whose or by what"
)]
async fn keep_certificate(
    api: &ApiServer,
    issuer: &Issuer,
    authority: &Authority,
    now: i64,
    (namespace, name): At<'_>,
    found: Option<&Secret>,
    (leaf, owner): (&Leaf, Option<OwnerReference>),
    whose: &str,
    say: &dyn Fn(&str),
) {
    if !reissue(found.and_then(written).as_ref(), authority, now) {
        return;
    }
    let issued = match authority.issue(leaf, now) {
        Ok(issued) => issued,
        Err(error) => {
            say(&format!("certificate of {whose} cannot be signed: {error}"));
            return;
        }
    };
    let version = found.and_then(|found| found.metadata.resource_version.clone());
    let object = secret(issuer, name, namespace, &issued, owner, version.clone());
    let written = match version {
        Some(_) => api.replace(namespace, name, &object).await.map(|_| ()),
        None => api.create(namespace, &object).await.map(|_| ()),
    };
    match written {
        Ok(()) => say(&format!("certificate of {whose} written, Secret {name}")),
        Err(error) if error.is_conflict() => {}
        Err(error) => say(&format!(
            "Secret {namespace}/{name}: the certificate of {whose} cannot be written: {error}"
        )),
    }
}

/// Now, in seconds since the Unix epoch.
fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Keeps `issuer`'s authority, its own certificate and its DataPlanes' through `api`: the
/// DataPlanes of its namespace and its watch scope followed, its ControlPlane, and the
/// Secrets of its namespace and of each served DataPlane's, its own certificate handed to
/// `own` each time it is signed, the leader alone writing, where `leading` says this
/// replica leads (always, without it). A DataPlane's certificate and key secret are looked
/// at once its namespace's Secrets are listed; the rate-limiting service's certificate
/// while its ControlPlane declares the service. What the configs of DataPlanes that share
/// counts need of them is handed to `sharing_out` each time it changes, once the
/// DataPlanes and Secrets are listed. What it does and what fails is said to `say`. Runs
/// until no one holds a receiver of `own`. For a `LocalSet`.
pub async fn issue(
    api: ApiServer,
    issuer: Issuer,
    leading: Option<watch::Receiver<bool>>,
    own: watch::Sender<Option<Written>>,
    sharing_out: watch::Sender<Arc<Sharing>>,
    say: impl Fn(&str) + 'static,
) {
    let api = Rc::new(api);
    let say: Rc<dyn Fn(&str)> = Rc::new(say);
    let changed = Rc::new(Notify::new());
    let mut tasks = JoinSet::new();
    if Scope::namespace(&issuer.namespace).is_err() {
        say(&format!("`{}` is not a namespace", issuer.namespace));
        return;
    }
    let (secrets_out, secrets) = watch::channel(Arc::new(Across::<Secret>::default()));
    let (parting, held) = watch::channel(Some(secret_parts(&issuer, &[])));
    {
        let failing = Rc::clone(&say);
        tasks.spawn_local(follow_across(
            Rc::clone(&api),
            held,
            secrets_out,
            move |part, failure| {
                failing(&format!(
                    "secrets {}, for the certificates: {failure}",
                    in_part(part)
                ));
            },
        ));
    }
    // Its ControlPlane, among its namespace's, for whether it declares the rate-limiting
    // service.
    let (control_planes_out, control_planes) =
        watch::channel(Arc::new(Listed::<ControlPlane>::default()));
    {
        let (client, failing) = (Rc::clone(&api), Rc::clone(&say));
        let part = Scope::Namespace(issuer.namespace.clone());
        tasks.spawn_local(async move {
            follow(
                &client,
                &part,
                Retry::default(),
                control_planes_out,
                |failure| {
                    failing(&format!(
                        "controlplanes {}, for the rate-limiting service: {failure}",
                        in_part(&part)
                    ));
                },
            )
            .await;
        });
    }
    let failing = Rc::clone(&say);
    let telling: Rc<dyn Fn(&str)> =
        Rc::new(move |line: &str| failing(&format!("{line}, for their certificates")));
    let planes = follow_ours(
        Rc::clone(&api),
        issuer.scope.clone(),
        &issuer.namespace,
        &telling,
    );
    // Each change to either is a change to look at.
    {
        let (mut told, notify) = (secrets.clone(), Rc::clone(&changed));
        tasks.spawn_local(async move {
            while told.changed().await.is_ok() {
                notify.notify_one();
            }
        });
        let (mut told, notify) = (planes.clone(), Rc::clone(&changed));
        tasks.spawn_local(async move {
            while told.changed().await.is_ok() {
                notify.notify_one();
            }
        });
        let (mut told, notify) = (control_planes.clone(), Rc::clone(&changed));
        tasks.spawn_local(async move {
            while told.changed().await.is_ok() {
                notify.notify_one();
            }
        });
    }
    if let Some(leading) = &leading {
        let (mut told, changed) = (leading.clone(), Rc::clone(&changed));
        tasks.spawn_local(async move {
            while told.changed().await.is_ok() {
                changed.notify_one();
            }
        });
    }
    let mut said: Option<String> = None;
    // Until when its own certificate of a provided authority's predecessor is kept.
    let mut switch_at: Option<i64> = None;
    // The bundle this replica last published while it led, if it leads still, and the
    // version its ControlPlane was read at then.
    let mut published: Option<(String, Option<String>)> = None;
    // Whether its ControlPlane declares the rate-limiting service, as last found.
    let mut declaring: Option<bool> = None;
    loop {
        if own.is_closed() {
            return;
        }
        let (secrets_now, planes_now) =
            (Arc::clone(&secrets.borrow()), Arc::clone(&planes.borrow()));
        let planes_now = planes_now.objects_if_listed();
        let control_planes_now = Arc::clone(&control_planes.borrow());
        if control_planes_now.listed {
            declaring = declared(&issuer, &control_planes_now.objects, declaring);
        }
        let control_plane = control_planes_now.objects.iter().find(|control_plane| {
            control_plane.metadata.name.as_deref() == Some(issuer.control_plane.as_str())
        });
        // The Secrets of each served DataPlane's namespace, followed as they come and go.
        if let Some(planes_now) = &planes_now {
            let parts = secret_parts(&issuer, &served(&issuer, planes_now));
            parting.send_if_modified(|held| {
                let changed = held.as_ref() != Some(&parts);
                if changed {
                    *held = Some(parts);
                }
                changed
            });
        }
        if let (true, Some(planes_now)) = (secrets_now.listed, planes_now) {
            let now = unix_now();
            // Asked again before each write: another may lead by the time one before it is
            // answered.
            let leads = || leading.as_ref().is_none_or(|leads| *leads.borrow());
            if !leads() {
                // Another may publish meanwhile: published again on leading again.
                published = None;
            }
            let secrets_listed = secrets_now.objects();
            let find_in = |namespace: &str, name: &str| {
                secrets_listed.iter().find(|secret| {
                    secret.metadata.namespace.as_deref() == Some(namespace)
                        && secret.metadata.name.as_deref() == Some(name)
                })
            };
            let find = |name: &str| find_in(&issuer.namespace, name);
            let listed_in =
                |namespace: &str| secrets_now.listed_in(&Scope::Namespace(namespace.to_owned()));
            // Each key secret a DataPlane that shares counts has yet to have: made once, by
            // the leader, and never written again (05 §2).
            if leads() {
                for data_plane in served(&issuer, &planes_now) {
                    if !leads() {
                        break;
                    }
                    let metadata = &data_plane.metadata;
                    let (Some(namespace), Some(name)) =
                        (metadata.namespace.as_deref(), metadata.name.as_deref())
                    else {
                        continue;
                    };
                    let secret_name = key_secret_secret(name);
                    if !shares_counts(data_plane)
                        || !listed_in(namespace)
                        || find_in(namespace, &secret_name).is_some()
                    {
                        continue;
                    }
                    let drawn = match key_secret() {
                        Ok(drawn) => drawn,
                        Err(error) => {
                            say(&format!(
                                "key secret of DataPlane {namespace}/{name} cannot be drawn: {error}"
                            ));
                            continue;
                        }
                    };
                    let object = key_secret_object(
                        &issuer,
                        &secret_name,
                        namespace,
                        &drawn,
                        owner(data_plane),
                    );
                    match api.create(namespace, &object).await {
                        Ok(_) => say(&format!(
                            "key secret of DataPlane {namespace}/{name} made, Secret {secret_name}"
                        )),
                        // Another leader's, a moment before: read on the next change.
                        Err(error) if error.is_conflict() => {}
                        Err(error) => say(&format!(
                            "Secret {namespace}/{secret_name}: the key secret of DataPlane {name} cannot be written: {error}"
                        )),
                    }
                }
            }
            let shared = sharing(
                &served(&issuer, &planes_now),
                &secrets_listed,
                listed_in,
                declaring,
            );
            sharing_out.send_if_modified(|held| {
                let changed = **held != shared;
                if changed {
                    *held = Arc::new(shared);
                }
                changed
            });
            let waiting = match step(&issuer, find(&issuer.authority), now, leads()) {
                Step::Wait(why) => Some(why),
                Step::Make(authority) => {
                    let made = secret(
                        &issuer,
                        &issuer.authority,
                        &issuer.namespace,
                        &authority.written(),
                        None,
                        None,
                    );
                    match api.create(&issuer.namespace, &made).await {
                        Ok(_) => say(&format!(
                            "authority made, Secret {}/{}",
                            issuer.namespace, issuer.authority
                        )),
                        // Another leader's, a moment before: read on the next change.
                        Err(error) if error.is_conflict() => {}
                        Err(error) => say(&format!(
                            "Secret {}/{}: the authority cannot be written: {error}",
                            issuer.namespace, issuer.authority
                        )),
                    }
                    None
                }
                Step::Resign(authority, version) => {
                    let again = secret(
                        &issuer,
                        &issuer.authority,
                        &issuer.namespace,
                        &authority.written(),
                        None,
                        version,
                    );
                    match api
                        .replace(&issuer.namespace, &issuer.authority, &again)
                        .await
                    {
                        Ok(_) => say(&format!(
                            "authority signed again, Secret {}/{}",
                            issuer.namespace, issuer.authority
                        )),
                        Err(error) if error.is_conflict() => {}
                        Err(error) => say(&format!(
                            "Secret {}/{}: the authority cannot be written: {error}",
                            issuer.namespace, issuer.authority
                        )),
                    }
                    None
                }
                Step::Ready(authority) => {
                    // A provided authority's predecessors, as the Secrets it wrote and its
                    // own certificate remember them, trusted until they expire (05 §2).
                    let remembered: Vec<String> = served(&issuer, &planes_now)
                        .iter()
                        .filter_map(|data_plane| {
                            let metadata = &data_plane.metadata;
                            Some((metadata.namespace.as_deref()?, metadata.name.as_deref()?))
                        })
                        .filter_map(|(namespace, name)| {
                            find_in(namespace, &identity_secret(name)).and_then(written)
                        })
                        .map(|held| held.bundle)
                        .chain(own.borrow().as_ref().map(|held| held.bundle.clone()))
                        .collect();
                    let remembered: Vec<&str> = remembered.iter().map(String::as_str).collect();
                    let authority = authority.trusting(&remembered, now);
                    // What its own certificate is trusted by, in its ControlPlane's status
                    // for the operator to register its webhook with (05 §2): the leader's
                    // to publish, again only once it changes, or its ControlPlane is seen
                    // to have been written since and to say another: what a leader before
                    // this one had under way. And only once its ControlPlane is read, as
                    // published before, it would seem written since when first read.
                    let bundle = authority.trusted_pem();
                    let (version, says) = control_plane.map_or((None, None), |control_plane| {
                        let status = control_plane.status.as_ref();
                        (
                            control_plane.metadata.resource_version.clone(),
                            status
                                .and_then(|status| status.authority.as_ref())
                                .and_then(|authority| authority.bundle.as_deref()),
                        )
                    });
                    let stands = published.as_ref().is_some_and(|(last, read_at)| {
                        *last == bundle && (*read_at == version || says == Some(bundle.as_str()))
                    });
                    if leads() && control_planes_now.listed && !stands {
                        let status = serde_json::json!({ "authority": { "bundle": bundle } });
                        let control_plane =
                            format!("ControlPlane {}/{}", issuer.namespace, issuer.control_plane);
                        match api
                            .apply_status::<ControlPlane>(
                                MANAGER,
                                &issuer.namespace,
                                &issuer.control_plane,
                                &status,
                            )
                            .await
                        {
                            Ok(()) => {
                                say(&format!(
                                    "authority's bundle published in the status of {control_plane}"
                                ));
                                published = Some((bundle, version));
                            }
                            Err(error) => say(&format!(
                                "{control_plane}: its authority's bundle cannot be published: {error}"
                            )),
                        }
                    }
                    // Its own, every replica: one of a predecessor's is kept a while, for
                    // its workloads to be given the new bundle first.
                    let current = own.borrow().clone();
                    if let Some(current) = &current {
                        if authority.signed(current, now) {
                            switch_at = None;
                        } else if switch_at.is_none() {
                            switch_at = Some(now + SWITCH_AFTER);
                        }
                    }
                    match own_step(current.as_ref(), &authority, now, switch_at) {
                        Own::Keep => {}
                        Own::Rebundle(kept) => {
                            own.send_replace(Some(kept));
                            say("own certificate kept, trusting the authority's new bundle");
                        }
                        Own::Issue => match authority.issue(&issuer.own_leaf(), now) {
                            Ok(issued) => {
                                own.send_replace(Some(issued));
                                switch_at = None;
                                say("own certificate signed");
                            }
                            Err(error) => {
                                say(&format!("own certificate cannot be signed: {error}"))
                            }
                        },
                    }
                    if leads() {
                        // The rate-limiting service's, while its ControlPlane declares it:
                        // one left once it no longer does goes with the ControlPlane, and
                        // is signed again if the service is declared again.
                        if let (Some(true), Some(control_plane)) = (declaring, control_plane) {
                            let secret_name = ratelimit_identity_secret(&issuer.control_plane);
                            keep_certificate(
                                &api,
                                &issuer,
                                &authority,
                                now,
                                (&issuer.namespace, &secret_name),
                                find(&secret_name),
                                (&issuer.service_leaf(), control_plane_owner(control_plane)),
                                &format!(
                                    "the rate-limiting service of ControlPlane {}/{}",
                                    issuer.namespace, issuer.control_plane
                                ),
                                &*say,
                            )
                            .await;
                        }
                        // Each DataPlane's, once its namespace's Secrets are listed: one not
                        // listed yet is not taken for missing.
                        for data_plane in served(&issuer, &planes_now) {
                            if !leads() {
                                break;
                            }
                            let metadata = &data_plane.metadata;
                            let (Some(namespace), Some(name)) =
                                (metadata.namespace.as_deref(), metadata.name.as_deref())
                            else {
                                continue;
                            };
                            if !listed_in(namespace) {
                                continue;
                            }
                            let secret_name = identity_secret(name);
                            keep_certificate(
                                &api,
                                &issuer,
                                &authority,
                                now,
                                (namespace, &secret_name),
                                find_in(namespace, &secret_name),
                                (&issuer.data_plane_leaf(namespace, name), owner(data_plane)),
                                &format!("DataPlane {namespace}/{name}"),
                                &*say,
                            )
                            .await;
                        }
                    }
                    None
                }
            };
            if waiting != said {
                if let Some(why) = &waiting {
                    say(why);
                }
                said = waiting;
            }
        }
        tokio::select! {
            () = changed.notified() => {}
            () = tokio::time::sleep(LOOK) => {}
            () = own.closed() => return,
        }
    }
}

#[cfg(test)]
mod tests;
