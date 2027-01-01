//! Gateway-first ([05 §3, §4](../../../docs/05-operator.md)): which Gateways written alone
//! get a DataPlane generated, which are refused, and which DataPlanes are the operator's
//! generated ones. No I/O.
//!
//! A Gateway of an accepted ControlPlane's class, the class the operator made for it,
//! whose `PlatformDefaults` entry there is, in the ControlPlane's watch scope, and not one
//! the operator made from a DataPlane, gets the DataPlane `edgerush-planes` generates for
//! it. The rest of that class's the operator refuses, its status saying why, and a
//! DataPlane one already has is left as it is, neither applied again nor deleted: one
//! beyond the scope, `Invalid`, its control plane unable to read it, so that only the pods
//! running serve, their last config; one that sets `infrastructure.parametersRef`,
//! `InvalidParameters`, its control plane holding its last config until the field is taken
//! away; and one whose class has no entry, `Invalid`, where it has no DataPlane. One that
//! has, made before the entry was taken away, is served as it was last applied, its status
//! its controller's: an entry taken away makes no more. A Gateway whose generated DataPlane
//! the API server refuses is told so too ([`conditions_after`]): `Programmed` false,
//! `NoResources`, where there is none, no controller serving it; and, where there is one,
//! served as last applied, a condition of EdgeRush's own beside its controller's,
//! [`NOT_APPLIED`]. So is one whose generated DataPlane's name another DataPlane holds,
//! never taken over: `Programmed` false, `NoResources`, naming whose it is, unless it is on
//! its way out ([`Holder::Leaving`]), waited for. Once allowed and its DataPlane applied, or
//! no longer applied, a Gateway has the operator's conditions taken back, for its
//! controller to write. A generated DataPlane whose Gateway has moved to another class is
//! another name, so it is deleted, and the Gateway gets another; one whose Gateway is
//! deleted goes with it, by its owner reference.
//!
//! A generated DataPlane is told apart by its owner, its Gateway, and its name, which that
//! Gateway's name and class make: the shipped admission policy lets no one but the
//! operator write a DataPlane that names a Gateway or a ControlPlane of another namespace,
//! so none written otherwise carries them.

use crate::allowance::{self, Labels};
use crate::status::{ACCEPTED, PROGRAMMED, differs};
use edgerush_gateway_api::gateway::Gateway;
use edgerush_gateway_api::gateway_class::GatewayClass;
use edgerush_planes::control_plane::ControlPlane;
use edgerush_planes::data_plane::DataPlane;
use edgerush_planes::gateway_first::{self as planes, data_plane_name};
use edgerush_planes::objects::{MANAGED_BY, MANAGED_BY_LABEL, control_plane_labels};
use edgerush_planes::platform_defaults::PlatformDefaults;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, ObjectMeta, Time};
use std::collections::BTreeMap;

/// The reason a Gateway with parameters is not accepted for, Gateway API's own.
pub const INVALID_PARAMETERS: &str = "InvalidParameters";

/// The reason a Gateway not allowed a data plane is not accepted for: Gateway API's for
/// one invalid, as it has none for one valid but not allowed (05 §4).
pub const INVALID: &str = "Invalid";

/// The reason a Gateway whose generated DataPlane cannot be created is not programmed for:
/// Gateway API's for a Gateway whose infrastructure is not there (05 §4).
pub const NO_RESOURCES: &str = "NoResources";

/// The condition a Gateway holds while its generated DataPlane, there, cannot be applied
/// as its entry and the Gateway now make it (05 §4): the operator's own, of EdgeRush's
/// domain and true only while it holds, as GEP-1364 has an implementation's own conditions,
/// beside its controller's, which keeps a type not its own (04 §6).
pub const NOT_APPLIED: &str = "gateway.edgerush.dev/DataPlaneNotApplied";

/// [`NOT_APPLIED`]'s reason: a DataPlane's for an object the API server refused (05 §1).
pub const APPLY_REFUSED: &str = "ApplyRefused";

/// How the message of a Gateway's `Programmed` starts where its generated DataPlane cannot
/// be created: what tells the operator's condition from its controller's of that reason.
const NOT_CREATED: &str = "No data plane is made for this Gateway: ";

/// The most bytes a condition's message holds, as Gateway API's CRDs have it.
const MOST_MESSAGE: usize = 32_768;

/// What a Gateway with parameters is told.
const PARAMETERS: &str = "spec.infrastructure.parametersRef names no kind EdgeRush reads: a \
                          generated data plane is its class's PlatformDefaults entry and \
                          nothing else, so this Gateway gets none; one it already has is left \
                          as it is, serving its last config, until the field is taken away.";

/// What a Gateway of a class with no entry, and with no data plane, is told.
const NO_ENTRY: &str = "Gateway-first is not on for this Gateway's class: PlatformDefaults \
                        default has no gatewayClasses entry for it, so no data plane is \
                        made for it.";

/// What a Gateway beyond its ControlPlane's watch scope is told.
const BEYOND_SCOPE: &str = "This Gateway's namespace is beyond its ControlPlane's watch scope, \
                            which its control plane cannot read: no data plane is made for \
                            it, and one it already has is left as it is, its running pods \
                            serving their last config and a pod that replaces one getting \
                            none, until the scope takes the namespace in.";

/// Why the operator refuses a Gateway written alone, of its ControlPlane's class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// Its namespace is beyond the ControlPlane's watch scope.
    BeyondScope,
    /// It sets `infrastructure.parametersRef`.
    Parameters,
    /// Its class has no entry, and it no DataPlane.
    NoEntry,
}

impl Refusal {
    /// Every refusal, by which a status is known to hold one.
    const ALL: [Self; 3] = [Self::BeyondScope, Self::Parameters, Self::NoEntry];

    /// Its conditions' reason.
    fn reason(self) -> &'static str {
        match self {
            Self::Parameters => INVALID_PARAMETERS,
            Self::BeyondScope | Self::NoEntry => INVALID,
        }
    }

    /// Its conditions' message.
    fn message(self) -> &'static str {
        match self {
            Self::BeyondScope => BEYOND_SCOPE,
            Self::Parameters => PARAMETERS,
            Self::NoEntry => NO_ENTRY,
        }
    }
}

/// How the apply of a Gateway's generated DataPlane went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applied {
    /// Nothing refused: applied, or as it was last applied, nothing of it changed since,
    /// or one of its name on its way out waited for ([`Holder::Leaving`]).
    Done,
    /// There was none, and the API server refused it, as said.
    NotCreated(String),
    /// There is one, served as last applied, and the API server refused it as it now is,
    /// as said.
    NotUpdated(String),
    /// One of its name is another's, left alone: generated for the Gateway named, or
    /// written by hand where none is ([`Holder::Other`]).
    Taken(Option<String>),
}

/// Whose the DataPlane of the name a Gateway's generated one takes is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Holder {
    /// The Gateway's own, owned by it: applied.
    Own,
    /// On its way out, whoever's: being deleted, or owned by Gateways alone, none of them
    /// there any more, which Kubernetes' garbage collector deletes it for. Waited for,
    /// nothing said: the Gateway's own is made once it is gone.
    Leaving,
    /// Another's, never taken over (05 §2): generated for the Gateway named, or written by
    /// hand where none is, as only the operator writes a DataPlane naming a Gateway.
    Other(Option<String>),
}

/// What a step does for Gateway-first.
#[derive(Debug, Default)]
pub struct Generation<'a> {
    /// Each DataPlane to apply, beside the Gateway it is generated for.
    pub data_planes: Vec<(&'a Gateway, DataPlane)>,
    /// Each Gateway refused whose status does not say so yet, with the conditions it is
    /// to hold: one beyond the scope, one of parameters, or one of a class with no entry
    /// that has no DataPlane.
    pub refused: Vec<(&'a Gateway, Vec<Condition>)>,
    /// Each Gateway neither refused nor given a DataPlane to apply whose status still
    /// holds conditions of the operator's: they are taken back, for its controller to
    /// write. One given a DataPlane has its status judged once the apply is done
    /// ([`conditions_after`]).
    pub released: Vec<&'a Gateway>,
    /// Each generated DataPlane whose Gateway has moved to another class.
    pub stale: Vec<&'a DataPlane>,
    /// What could not be generated, as said.
    pub problems: Vec<String>,
}

/// What the operator makes of `gateways` for Gateway-first: from `control_planes`, each
/// beside whether it is accepted, `classes`, the cluster's GatewayClasses, `platform`, its
/// entries, and `namespaces`, each namespace's labels, which a scope selects by; the
/// generated among `data_planes` judged against them; at `now`.
#[must_use]
pub fn generation<'a>(
    gateways: &'a [Gateway],
    data_planes: &'a [DataPlane],
    control_planes: &[(&ControlPlane, bool)],
    classes: &[GatewayClass],
    platform: Option<&PlatformDefaults>,
    namespaces: &BTreeMap<String, Labels>,
    now: &Time,
) -> Generation<'a> {
    let mut generation = Generation::default();
    let entries = platform
        .and_then(|platform| platform.spec.gateway_classes.as_deref())
        .unwrap_or_default();
    for gateway in gateways {
        if gateway.metadata.deletion_timestamp.is_some() || made_from_a_data_plane(gateway) {
            continue;
        }
        let mut generated = false;
        let refusal = class_of(gateway, control_planes, classes).and_then(|control_plane| {
            let parameters = gateway
                .spec
                .infrastructure
                .as_ref()
                .is_some_and(|infrastructure| infrastructure.parameters_ref.is_some());
            let class = &gateway.spec.gateway_class_name;
            if !watches(control_plane, &gateway.metadata, namespaces) {
                Some(Refusal::BeyondScope)
            } else if parameters {
                Some(Refusal::Parameters)
            } else if let Some(entry) = entries.iter().find(|entry| &entry.name == class) {
                match planes::data_plane(gateway, &entry.data_plane, control_plane) {
                    Ok(data_plane) => {
                        generation.data_planes.push((gateway, data_plane));
                        generated = true;
                    }
                    Err(error) => generation
                        .problems
                        .push(format!("{}: {error}", described(&gateway.metadata))),
                }
                None
            } else if has_data_plane(gateway, gateways, data_planes) {
                None
            } else {
                Some(Refusal::NoEntry)
            }
        });
        match refusal {
            Some(refusal) => {
                let conditions = refused(gateway, refusal, now);
                if differs(held(gateway), &conditions) {
                    generation.refused.push((gateway, conditions));
                }
            }
            // Judged once its DataPlane is applied, or refused.
            None if generated => {}
            None if held(gateway).iter().any(is_ours) => generation.released.push(gateway),
            None => {}
        }
    }
    generation.stale = data_planes
        .iter()
        .filter(|data_plane| data_plane.metadata.deletion_timestamp.is_none())
        .filter(|data_plane| {
            owner(data_plane, gateways).is_some_and(|gateway| {
                let wanted = data_plane_name(
                    gateway.metadata.name.as_deref().unwrap_or_default(),
                    &gateway.spec.gateway_class_name,
                );
                data_plane.metadata.name.as_deref() != Some(wanted.as_str())
            })
        })
        .collect();
    generation
}

/// The conditions the operator is to write of `gateway`'s status, its generated DataPlane
/// `applied` so, at `now`, where they are not what it holds of the operator's: none, to take
/// those back, where it is applied; `Programmed` false, [`NO_RESOURCES`], where none could
/// be created, or one of its name is another's, its `Accepted` left as it is, as no
/// controller has judged its listeners; and [`NOT_APPLIED`] where the one there could not
/// be applied, its `Programmed` its controller's, which serves it as last applied. Each
/// says what the API server answered, or whose the one of its name is, and keeps the time
/// of the one it holds of its type and status. `None` where it holds them already.
#[must_use]
pub fn conditions_after(
    gateway: &Gateway,
    applied: &Applied,
    now: &Time,
) -> Option<Vec<Condition>> {
    let namespace = gateway.metadata.namespace.as_deref().unwrap_or_default();
    let data_plane = data_plane_name(
        gateway.metadata.name.as_deref().unwrap_or_default(),
        &gateway.spec.gateway_class_name,
    );
    let wanted = match applied {
        Applied::Done => Vec::new(),
        Applied::NotCreated(error) => vec![condition(
            gateway,
            PROGRAMMED,
            false,
            NO_RESOURCES,
            &format!(
                "{NOT_CREATED}DataPlane {namespace}/{data_plane}, generated from its class's \
                 PlatformDefaults entry, cannot be created: {error}. It is tried again."
            ),
            now,
        )],
        Applied::NotUpdated(error) => vec![condition(
            gateway,
            NOT_APPLIED,
            true,
            APPLY_REFUSED,
            &format!(
                "DataPlane {namespace}/{data_plane}, generated for this Gateway, cannot be \
                 applied as its class's PlatformDefaults entry and this Gateway now make it: \
                 {error}. It serves as last applied, and is tried again."
            ),
            now,
        )],
        Applied::Taken(generated_for) => {
            let holder = generated_for.as_ref().map_or_else(
                || "a DataPlane written by hand".to_owned(),
                |other| format!("the DataPlane generated for Gateway {namespace}/{other}"),
            );
            vec![condition(
                gateway,
                PROGRAMMED,
                false,
                NO_RESOURCES,
                &format!(
                    "{NOT_CREATED}DataPlane {namespace}/{data_plane}, the name of the one \
                     generated for it from its class's PlatformDefaults entry, is held by \
                     {holder}, which the operator does not take over. Delete that DataPlane, \
                     or write this Gateway under another name, for one to be made."
                ),
                now,
            )]
        }
    };
    let held = held(gateway);
    let stale = held
        .iter()
        .filter(|condition| is_ours(condition))
        .any(|condition| !wanted.iter().any(|wanted| wanted.type_ == condition.type_));
    (stale || differs(held, &wanted)).then_some(wanted)
}

/// Whose `there`, the DataPlane of the name `gateway`'s generated one takes, is, of
/// `gateways`, every Gateway in the cluster.
#[must_use]
pub fn holder(there: &DataPlane, gateway: &Gateway, gateways: &[Gateway]) -> Holder {
    if there.metadata.deletion_timestamp.is_some() {
        return Holder::Leaving;
    }
    let owners = there
        .metadata
        .owner_references
        .as_deref()
        .unwrap_or_default();
    if owner(there, gateways).is_some_and(|held| held.metadata.uid == gateway.metadata.uid) {
        return Holder::Own;
    }
    let orphaned = !owners.is_empty()
        && owners.iter().all(|owner| {
            owner.kind == "Gateway"
                && owner.api_version.starts_with("gateway.networking.k8s.io/")
                && !gateways
                    .iter()
                    .any(|other| other.metadata.uid.as_deref() == Some(owner.uid.as_str()))
        });
    if orphaned {
        return Holder::Leaving;
    }
    Holder::Other(
        there
            .spec
            .gateway_ref
            .as_ref()
            .map(|named| named.name.clone()),
    )
}

/// Whether `data_plane` is the one the operator generated for a Gateway of `gateways` as
/// that Gateway now is: made by it, owned by the Gateway, naming it, of its name, for the
/// ControlPlane whose class the Gateway is of. What its ControlPlane's namespace is, and
/// whether that one holds the name, the judge says, as of any DataPlane.
#[must_use]
pub fn is_generated(data_plane: &DataPlane, gateways: &[Gateway]) -> bool {
    owner(data_plane, gateways).is_some_and(|gateway| {
        let name = gateway.metadata.name.as_deref().unwrap_or_default();
        let class = &gateway.spec.gateway_class_name;
        data_plane.spec.control_plane_ref.name == *class
            && data_plane.spec.control_plane_ref.namespace.is_some()
            && data_plane.metadata.name.as_deref() == Some(data_plane_name(name, class).as_str())
    })
}

/// Whether `gateway`, of `gateways`, has the DataPlane of `data_planes` generated for it as
/// it now is, not being deleted.
fn has_data_plane(gateway: &Gateway, gateways: &[Gateway], data_planes: &[DataPlane]) -> bool {
    data_planes.iter().any(|data_plane| {
        data_plane.metadata.deletion_timestamp.is_none()
            && is_generated(data_plane, gateways)
            && owner(data_plane, gateways).is_some_and(|owner| std::ptr::eq(owner, gateway))
    })
}

/// The Gateway of `gateways` that `data_plane`, made by the operator and naming it, is
/// owned by: of its namespace and name, and of the UID its owner reference holds.
fn owner<'a>(data_plane: &DataPlane, gateways: &'a [Gateway]) -> Option<&'a Gateway> {
    let named = data_plane.spec.gateway_ref.as_ref()?;
    let made = data_plane
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(MANAGED_BY_LABEL))
        .is_some_and(|by| by == MANAGED_BY);
    if !made {
        return None;
    }
    let uid = data_plane
        .metadata
        .owner_references
        .iter()
        .flatten()
        .find(|owner| {
            owner.kind == "Gateway"
                && owner.api_version.starts_with("gateway.networking.k8s.io/")
                && owner.controller == Some(true)
                && owner.name == named.name
        })
        .map(|owner| owner.uid.as_str())?;
    gateways.iter().find(|gateway| {
        gateway.metadata.uid.as_deref() == Some(uid)
            && gateway.metadata.namespace == data_plane.metadata.namespace
            && gateway.metadata.name.as_deref() == Some(named.name.as_str())
    })
}

/// Whether the operator made `gateway`, from a DataPlane with `gateway` (05 §3): those it
/// keeps as their DataPlane states them, never given a DataPlane of their own.
fn made_from_a_data_plane(gateway: &Gateway) -> bool {
    gateway
        .metadata
        .owner_references
        .iter()
        .flatten()
        .any(|owner| {
            owner.controller == Some(true)
                && owner.kind == "DataPlane"
                && owner.api_version.starts_with("gateway.edgerush.dev/")
                && Some(&owner.name) == gateway.metadata.name.as_ref()
        })
}

/// The accepted ControlPlane of `control_planes` whose class `gateway` is of: of the
/// class's name, the class there and carrying the labels the operator made it with for
/// that one (05 §3).
fn class_of<'a>(
    gateway: &Gateway,
    control_planes: &[(&'a ControlPlane, bool)],
    classes: &[GatewayClass],
) -> Option<&'a ControlPlane> {
    let name = &gateway.spec.gateway_class_name;
    let class = classes
        .iter()
        .find(|class| class.metadata.name.as_ref() == Some(name))?;
    let held = class.metadata.labels.clone().unwrap_or_default();
    control_planes
        .iter()
        .filter(|(_, accepted)| *accepted)
        .map(|(control_plane, _)| *control_plane)
        .find(|control_plane| {
            let metadata = &control_plane.metadata;
            let (Some(cp), Some(namespace)) = (&metadata.name, &metadata.namespace) else {
                return false;
            };
            cp == name
                && control_plane_labels(namespace, cp)
                    .iter()
                    .all(|(key, value)| held.get(key) == Some(value))
        })
}

/// Whether `control_plane` watches the namespace of the object of `metadata`, its scope as
/// it is written, its selector's by `namespaces`' labels: a Gateway beyond it is one its
/// control plane cannot read (05 §4).
pub(crate) fn watches(
    control_plane: &ControlPlane,
    metadata: &ObjectMeta,
    namespaces: &BTreeMap<String, Labels>,
) -> bool {
    let Some(namespace) = metadata.namespace.as_ref() else {
        return false;
    };
    let scope = &control_plane.spec.watch.namespaces;
    match scope.from.as_str() {
        "All" => true,
        "Selector" => allowance::selected(scope, namespaces).contains(namespace),
        // `Same`, and anything a newer CRD may allow that this does not know: the narrowest.
        _ => control_plane.metadata.namespace.as_ref() == Some(namespace),
    }
}

/// `gateway`'s conditions, as its status holds them.
fn held(gateway: &Gateway) -> &[Condition] {
    gateway
        .status
        .as_ref()
        .and_then(|status| status.conditions.as_deref())
        .unwrap_or_default()
}

/// Whether `condition`, of a Gateway's status, is the operator's: a refusal's, one saying
/// its generated DataPlane cannot be created, or [`NOT_APPLIED`].
fn is_ours(condition: &Condition) -> bool {
    condition.type_ == NOT_APPLIED
        || (condition.reason == NO_RESOURCES && condition.message.starts_with(NOT_CREATED))
        || Refusal::ALL.iter().any(|refusal| {
            condition.reason == refusal.reason() && condition.message == refusal.message()
        })
}

/// The conditions `gateway`, refused for `refusal`, is to hold: `Accepted` and
/// `Programmed` false, of its generation, each keeping the time of the one it holds where
/// that is already false, else `now`.
fn refused(gateway: &Gateway, refusal: Refusal, now: &Time) -> Vec<Condition> {
    [ACCEPTED, PROGRAMMED]
        .into_iter()
        .map(|type_| {
            condition(
                gateway,
                type_,
                false,
                refusal.reason(),
                refusal.message(),
                now,
            )
        })
        .collect()
}

/// `gateway`'s condition of `type_`, `status`, `reason` and `message`, cut to what a
/// condition holds, of its generation, keeping the time of the one it holds of that type
/// and status, else `now`.
fn condition(
    gateway: &Gateway,
    type_: &str,
    status: bool,
    reason: &str,
    message: &str,
    now: &Time,
) -> Condition {
    let status = if status { "True" } else { "False" };
    let since = held(gateway)
        .iter()
        .find(|condition| condition.type_ == type_ && condition.status == status)
        .map_or_else(
            || now.clone(),
            |condition| condition.last_transition_time.clone(),
        );
    Condition {
        type_: type_.to_owned(),
        status: status.to_owned(),
        reason: reason.to_owned(),
        message: cut(message).to_owned(),
        observed_generation: gateway.metadata.generation,
        last_transition_time: since,
    }
}

/// `message` as a condition takes it: at most [`MOST_MESSAGE`] bytes, cut at a
/// character's start.
fn cut(message: &str) -> &str {
    if message.len() <= MOST_MESSAGE {
        return message;
    }
    let mut end = MOST_MESSAGE;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    &message[..end]
}

/// An object as `<namespace>/<name>`, as said: `Gateway shop/web`.
fn described(metadata: &ObjectMeta) -> String {
    format!(
        "Gateway {}/{}",
        metadata.namespace.as_deref().unwrap_or_default(),
        metadata.name.as_deref().unwrap_or_default()
    )
}

#[cfg(test)]
mod tests;
