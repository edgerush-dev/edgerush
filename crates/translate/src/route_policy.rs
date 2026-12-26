//! RoutePolicies ([04 §4](../../../docs/04-control-plane.md)): what each rule has of the
//! settings they state, `compression` the one there is.
//!
//! **Each setting is inherited by itself**: a rule has it from the most specific policy that
//! states it, its own, then its route's, its listener's, its ListenerSet's and its
//! Gateway's, whole. An Ingress has only the policies that name it, and a GRPCRoute none, as
//! gRPC is never compressed.
//!
//! **Of two stating one setting on one target, the older holds it there**, then the first by
//! name; the other's other targets, and other settings, are its own still.
//!
//! **One that cannot be served applies nothing**, and holds its targets all the same: what a
//! less specific policy states is not what its writer asked for, so their answers go as
//! their backends sent them, and its status says why.

use crate::auth::{Key, Reachable, full_elsewhere, key};
use crate::cluster::Indexed;
use crate::gateway::GatewayOutcome;
use crate::http_route::RouteOutcome;
use crate::rate_limits::{
    GATEWAY_GROUP, INGRESS_GROUP, Place, RateLimits, Target, not_there, sections_of,
};
use crate::status::{Condition, GatewayStatus, RoutePolicyStatus, RouteStatus};
use crate::{Finding, Object, Problem, namespace};
use edgerush_config::Compression;
use edgerush_planes::route_policy::{RoutePolicy, RoutePolicyCompression, RoutePolicySpec};
use std::cell::RefCell;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

/// The condition on an object a RoutePolicy that applies targets, as GEP-713 has a policy
/// say so on its target, so that `kubectl describe` shows it (04 §6).
pub const ROUTE_AFFECTED: &str = "gateway.edgerush.dev/RoutePolicyAffected";

/// What became of one of a policy's targets.
#[derive(Debug)]
enum CameTo {
    /// The policy holds it.
    Holds,
    /// An older policy states `compression` on it too, and holds it there.
    Conflicted(Object),
    /// It is not there, and why.
    NotFound(String),
}

/// A policy, judged.
#[derive(Debug)]
struct Judged {
    object: Object,
    generation: i64,
    /// What the rules it applies to have for `compression`: none where it disables it, or
    /// cannot be served.
    compression: Option<Compression>,
    /// Why it cannot be served, if it cannot.
    invalid: Option<String>,
    /// Why it cannot be implemented here, if it cannot.
    unimplementable: Option<String>,
    /// Each target, as it is written, and what became of it.
    targets: Vec<(Target, String, CameTo)>,
    /// The ancestors of this data plane its targets reach.
    ancestors: Vec<Object>,
}

/// The policies, judged, and which holds each target.
#[derive(Debug, Default)]
pub(crate) struct RoutePolicies {
    /// The data plane's Gateway, where it is one.
    gateway: Option<Object>,
    /// Every policy, oldest first, then by namespace and name.
    judged: Vec<Judged>,
    /// The policy whose `compression` each target there has, by its position in `judged`.
    compression: BTreeMap<Key, usize>,
    /// Of each policy, the more specific ones whose `compression` replaces its own on some
    /// rule it would apply to, as rules are translated.
    overridden: RefCell<BTreeMap<usize, BTreeSet<usize>>>,
}

/// `spec`'s `compression` as a rule has it: none where it is disabled.
///
/// # Errors
///
/// Why the data plane would refuse it, by the code it checks its config with.
fn compression_of(spec: &RoutePolicySpec) -> Result<Option<Compression>, String> {
    // Its CRD has it state a setting; one that states none asks nothing.
    let Some(RoutePolicyCompression {
        content_types,
        disabled,
        min_length,
    }) = &spec.compression
    else {
        return Err("it states no setting".to_owned());
    };
    if disabled.unwrap_or_default() {
        if content_types.is_some() || min_length.is_some() {
            return Err("compression is disabled, and says what to compress".to_owned());
        }
        return Ok(None);
    }
    let min_length = min_length
        .map(|length| u64::try_from(length).map_err(|_| format!("minLength {length} is below 0")))
        .transpose()?;
    let types = content_types.as_ref();
    edgerush_filters::compression::Compression::new(
        types.map(|types| types.iter().map(String::as_str)),
        min_length,
    )
    .map_err(|why| why.to_string())?;
    Ok(Some(Compression {
        content_types: content_types.clone(),
        min_length,
    }))
}

/// Why a RoutePolicy of `spec`, judged alone, could not be served, if it could not: the
/// reason its status would give. What its webhook refuses it for (04 §3).
#[must_use]
pub fn route_policy_refused_alone(spec: &RoutePolicySpec) -> Option<String> {
    compression_of(spec).err()
}

impl RoutePolicies {
    /// Every RoutePolicy of `cluster`, judged, oldest first, then by namespace and name:
    /// what each states, which targets it holds, and the ancestors of this data plane it
    /// reaches, as [`Reachable`] has them of `gateway`, `routes` and `claimed`. What keeps one
    /// from applying is said in `report`.
    pub(crate) fn of(
        cluster: &Indexed<'_>,
        gateway: Option<&GatewayOutcome>,
        routes: &[&RouteOutcome],
        claimed: &[Object],
        report: &mut Vec<Finding>,
    ) -> Self {
        let mut policies: Vec<&RoutePolicy> = cluster.route_policies.iter().collect();
        policies.sort_by_key(|policy| {
            let metadata = &policy.metadata;
            (
                metadata.creation_timestamp.clone(),
                namespace(metadata).to_owned(),
                metadata.name.clone(),
            )
        });
        let mut all = Self {
            gateway: gateway.map(|gateway| gateway.gateway.clone()),
            ..Self::default()
        };
        let reachable = Reachable::of(gateway, routes.iter().copied(), claimed);
        for policy in policies {
            let at = all.judged.len();
            let object = Object::of("RoutePolicy", &policy.metadata);
            let in_namespace = object.namespace.clone();
            let mut say = |problem| {
                report.push(Finding {
                    object: object.clone(),
                    problem,
                });
            };
            let mut targets = Vec::new();
            let mut ancestors: Vec<Object> = Vec::new();
            for target in &policy.spec.target_refs {
                let target = Target {
                    group: target.group.clone(),
                    kind: target.kind.clone(),
                    name: target.name.clone(),
                    section: target.section_name.clone(),
                };
                let written = target.said(&in_namespace);
                let came_to = match not_there(cluster, &in_namespace, &target) {
                    Some(why) => {
                        say(Problem::RouteTargetNotFound {
                            target: written.clone(),
                            why: why.clone(),
                        });
                        CameTo::NotFound(why)
                    }
                    None => match all.compression.entry(key(&target, &in_namespace)) {
                        Entry::Vacant(free) => {
                            free.insert(at);
                            CameTo::Holds
                        }
                        // Its own already, where it names one target twice, which its CRD
                        // refuses.
                        Entry::Occupied(held) if *held.get() == at => CameTo::Holds,
                        Entry::Occupied(held) => {
                            let by = all.judged[*held.get()].object.clone();
                            say(Problem::RouteConflicted {
                                target: written.clone(),
                                setting: "compression",
                                by: by.clone(),
                            });
                            CameTo::Conflicted(by)
                        }
                    },
                };
                if let Some(reached) = reachable.reached(&target, &in_namespace)
                    && !ancestors.contains(reached)
                {
                    ancestors.push(reached.clone());
                }
                targets.push((target, written, came_to));
            }
            // No object it names there at all is likely a mistake, and no status can say it:
            // reaching nothing, it has none, as a RateLimitPolicy's.
            let none_there = targets
                .iter()
                .all(|(target, ..)| sections_of(cluster, &in_namespace, target).is_none());
            if !targets.is_empty() && none_there {
                say(Problem::RouteTargetsNoneThere);
            }
            let held = policy
                .status
                .as_ref()
                .map(|status| status.ancestors.as_slice())
                .unwrap_or_default()
                .iter()
                .map(|ancestor| {
                    let to = &ancestor.ancestor_ref;
                    let of = (
                        to.kind.as_deref(),
                        to.namespace.as_deref(),
                        to.name.as_str(),
                    );
                    (ancestor.controller_name.as_str(), of)
                });
            let unimplementable = full_elsewhere(&in_namespace, held, &ancestors);
            let (compression, invalid) = match compression_of(&policy.spec) {
                Ok(compression) => (compression, None),
                Err(why) => (None, Some(why)),
            };
            if let Some(why) = unimplementable.as_ref().or(invalid.as_ref()) {
                say(Problem::RoutePolicyUnserved(why.clone()));
            }
            all.judged.push(Judged {
                generation: policy.metadata.generation.unwrap_or_default(),
                object,
                compression: compression.filter(|_| unimplementable.is_none()),
                invalid,
                unimplementable,
                targets,
                ancestors,
            });
        }
        all
    }

    /// The `compression` a rule of a route of the Gateway API, served at `place`, has: that
    /// of the policy on the rule, else the route, the listener, its ListenerSet if one
    /// states it, and the data plane's Gateway. None of a GRPCRoute's.
    pub(crate) fn compression_of_rule(&self, place: &Place<'_>) -> Option<Compression> {
        let route = place.route;
        if route.kind != "HTTPRoute" {
            return None;
        }
        let on = |object: &Object, section: Option<&str>| {
            self.holder((GATEWAY_GROUP, object.kind), object, section)
        };
        let listener = Some(place.attachment.listener.as_str());
        let gateway = self.gateway.as_ref();
        let set = place.attachment.set.as_ref();
        self.most_specific(&[
            place.rule.and_then(|rule| on(route, Some(rule))),
            on(route, None),
            set.or(gateway).and_then(|states| on(states, listener)),
            set.and_then(|set| on(set, None)),
            gateway.and_then(|gateway| on(gateway, None)),
        ])
    }

    /// The `compression` the rules of the Ingress `ingress` have: that of the policy that
    /// names it.
    pub(crate) fn compression_of_ingress(&self, ingress: &Object) -> Option<Compression> {
        self.most_specific(&[self.holder((INGRESS_GROUP, "Ingress"), ingress, None)])
    }

    /// The policy whose `compression` the object `object`, of `kind` of `group`, has, or its
    /// section `section`.
    fn holder(
        &self,
        (group, kind): (&str, &str),
        object: &Object,
        section: Option<&str>,
    ) -> Option<usize> {
        let key = (
            group.to_owned(),
            kind.to_owned(),
            object.namespace.clone(),
            object.name.clone(),
            section.map(str::to_owned),
        );
        self.compression.get(&key).copied()
    }

    /// What a rule has under the policies that hold `levels`, most specific first: the
    /// first's, each other one said to be replaced by it.
    fn most_specific(&self, levels: &[Option<usize>]) -> Option<Compression> {
        let mut held = levels.iter().flatten().copied();
        let applies = held.next()?;
        for replaced in held {
            self.overridden
                .borrow_mut()
                .entry(replaced)
                .or_default()
                .insert(applies);
        }
        self.judged[applies].compression.clone()
    }

    /// Says in `report` each target a policy holds that forwards nothing, as `rate_limits`
    /// noted of the routes: a rule that redirects, or a route none of whose rules forwards,
    /// which has no backend's answers. Once every route is translated.
    pub(crate) fn say_targets(&self, rate_limits: &RateLimits, report: &mut Vec<Finding>) {
        for judged in &self.judged {
            for written in judged.forwarding_nothing(rate_limits) {
                report.push(Finding {
                    object: judged.object.clone(),
                    problem: Problem::RouteNotForwarding(written.to_owned()),
                });
            }
        }
    }

    /// Says on each object of the Gateway API a policy applies to that it does, as GEP-713
    /// has it: `RoutePolicyAffected` on the data plane's Gateway, `gateway`, its listeners,
    /// its ListenerSets and theirs, and on each parent of the data plane's that accepted it
    /// of each route of `routes` a policy holds, or a rule of. The policies named, oldest
    /// first; none that cannot be served, nor for a target that forwards nothing.
    pub(crate) fn mark_affected(
        &self,
        rate_limits: &RateLimits,
        gateway: Option<&mut GatewayStatus>,
        routes: &mut [RouteStatus],
    ) {
        // The policies that hold each object, and the section each names.
        let mut holders = BTreeMap::<(&str, &str, &str), Vec<_>>::new();
        for (at, judged) in self.judged.iter().enumerate() {
            if judged.invalid.is_some() || judged.unimplementable.is_some() {
                continue;
            }
            let nothing = judged.forwarding_nothing(rate_limits);
            for (target, written, came_to) in &judged.targets {
                if matches!(came_to, CameTo::Holds)
                    && target.group == GATEWAY_GROUP
                    && !nothing.contains(&written.as_str())
                {
                    let namespace = judged.object.namespace.as_str();
                    let of = (target.kind.as_str(), namespace, target.name.as_str());
                    let holding = holders.entry(of).or_default();
                    holding.push((at, target.section.as_deref()));
                }
            }
        }
        // Those that hold `object`, of the sections `section` says.
        let holding = |object: &Object, section: &dyn Fn(Option<&str>) -> bool| {
            let of = (object.kind, object.namespace.as_str(), object.name.as_str());
            let held = holders.get(&of).into_iter().flatten();
            let by: BTreeSet<usize> = held
                .filter(|(_, named)| section(*named))
                .map(|(at, _)| *at)
                .collect();
            let names: Vec<String> = by
                .iter()
                .map(|&at| self.judged[at].object.to_string())
                .collect();
            (!names.is_empty()).then(|| {
                Condition::new(
                    ROUTE_AFFECTED,
                    true,
                    "Accepted",
                    format!("affected by {}", names.join(", ")),
                )
            })
        };
        let whole = |object: &Object| holding(object, &|section| section.is_none());
        let listener =
            |object: &Object, name: &str| holding(object, &|section| section == Some(name));
        if let (Some(status), Some(object)) = (gateway, &self.gateway) {
            status.conditions.extend(whole(object));
            for on in &mut status.listeners {
                on.conditions.extend(listener(object, &on.name));
            }
            for set in &mut status.listener_sets {
                set.conditions.extend(whole(&set.set));
                for on in &mut set.listeners {
                    on.conditions.extend(listener(&set.set, &on.name));
                }
            }
        }
        for route in routes {
            // A rule has no status of its own: a policy on one says so on its route.
            let Some(affected) = holding(&route.route, &|_| true) else {
                continue;
            };
            for parent in &mut route.parents {
                let accepted = parent
                    .conditions
                    .iter()
                    .any(|c| c.kind == "Accepted" && c.status);
                if accepted {
                    parent.conditions.push(affected.clone());
                }
            }
        }
    }

    /// What each policy's status is to say of the ancestors of this data plane it reaches,
    /// oldest first, then by namespace and name; none for one that reaches none, or that
    /// cannot be implemented here, whose status has no room to say so (04 §6). Once every
    /// rule is translated.
    pub(crate) fn statuses(&self, rate_limits: &RateLimits) -> Vec<RoutePolicyStatus> {
        let overridden = self.overridden.borrow();
        self.judged
            .iter()
            .enumerate()
            .filter(|(_, judged)| !judged.ancestors.is_empty())
            .filter(|(_, judged)| judged.unimplementable.is_none())
            .map(|(at, judged)| {
                let mut conditions = vec![judged.accepted(rate_limits)];
                if let Some(by) = overridden.get(&at) {
                    let names: Vec<String> = by
                        .iter()
                        .map(|&at| self.judged[at].object.to_string())
                        .collect();
                    conditions.push(Condition::new(
                        "Overridden",
                        true,
                        "Overridden",
                        format!("its compression replaced by {}", names.join(", ")),
                    ));
                }
                RoutePolicyStatus {
                    policy: judged.object.clone(),
                    generation: judged.generation,
                    ancestors: judged.ancestors.clone(),
                    conditions,
                }
            })
            .collect()
    }
}

impl Judged {
    /// The targets it holds that forward nothing, as they are written.
    fn forwarding_nothing(&self, rate_limits: &RateLimits) -> Vec<&str> {
        self.targets
            .iter()
            .filter(|(_, _, came_to)| matches!(came_to, CameTo::Holds))
            .filter(|(target, ..)| rate_limits.forwards_nothing(target, &self.object.namespace))
            .map(|(_, written, _)| written.as_str())
            .collect()
    }

    /// Its `Accepted`: false `Invalid` where it cannot be served, else `Conflicted`, naming
    /// each target an older policy holds and that policy, of its own namespace, else
    /// `TargetNotFound`, else `NotForwarding`, else true.
    fn accepted(&self, rate_limits: &RateLimits) -> Condition {
        let refused = |reason, whys: Vec<String>| {
            (!whys.is_empty()).then(|| Condition::new("Accepted", false, reason, whys.join("; ")))
        };
        let of = |pick: fn(&CameTo, String) -> Option<Problem>| -> Vec<String> {
            self.targets
                .iter()
                .filter_map(|(_, written, came_to)| pick(came_to, written.clone()))
                .map(|problem| problem.to_string())
                .collect()
        };
        refused("Invalid", self.invalid.iter().cloned().collect())
            .or_else(|| {
                let conflicted = of(|came_to, target| match came_to {
                    CameTo::Conflicted(by) => Some(Problem::RouteConflicted {
                        target,
                        setting: "compression",
                        by: by.clone(),
                    }),
                    _ => None,
                });
                refused("Conflicted", conflicted)
            })
            .or_else(|| {
                let not_found = of(|came_to, target| match came_to {
                    CameTo::NotFound(why) => Some(Problem::RouteTargetNotFound {
                        target,
                        why: why.clone(),
                    }),
                    _ => None,
                });
                refused("TargetNotFound", not_found)
            })
            .or_else(|| {
                let nothing = self.forwarding_nothing(rate_limits);
                let said = |written: &str| Problem::RouteNotForwarding(written.to_owned());
                refused(
                    "NotForwarding",
                    nothing.iter().map(|at| said(at).to_string()).collect(),
                )
            })
            .unwrap_or_else(|| Condition::new("Accepted", true, "Accepted", String::new()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Cluster;

    fn alone(compression: &str) -> Option<String> {
        let spec = serde_saphyr::from_str(&format!("{{ targetRefs: [], {compression} }}"));
        route_policy_refused_alone(&spec.unwrap())
    }

    /// A target not there or forwarding nothing is a note, as it may come to be; what the
    /// policy's writer is to mend is not.
    #[test]
    fn only_what_may_mend_itself_is_a_note() {
        let target = || "HTTPRoute shop/web".to_owned();
        let not_there = Problem::RouteTargetNotFound {
            target: target(),
            why: "it is not there".to_owned(),
        };
        assert!(not_there.is_note());
        assert!(Problem::RouteNotForwarding(target()).is_note());
        assert!(!Problem::RouteTargetsNoneThere.is_note());
        assert!(!Problem::RoutePolicyUnserved("why".to_owned()).is_note());
    }

    /// A policy that names a target twice holds it. Its CRD refuses one, and one it let by
    /// must not end the control plane.
    #[test]
    fn a_target_named_twice_is_held_once() {
        let target = "{ group: networking.k8s.io, kind: Ingress, name: web }";
        let cluster = Cluster {
            ingresses: serde_saphyr::from_str("[{ metadata: { name: web, namespace: shop } }]")
                .unwrap(),
            route_policies: serde_saphyr::from_str(&format!(
                "[{{ metadata: {{ name: twice, namespace: shop }},
                    spec: {{ targetRefs: [{target}, {target}], compression: {{}} }} }}]"
            ))
            .unwrap(),
            ..Cluster::default()
        };
        let mut report = Vec::new();
        let policies = RoutePolicies::of(&Indexed::of(&cluster), None, &[], &[], &mut report);
        assert_eq!(report, []);
        let ingress = Object::of("Ingress", &cluster.ingresses[0].metadata);
        assert!(policies.compression_of_ingress(&ingress).is_some());
    }

    /// A policy judged alone is refused for what the data plane would refuse, as its status
    /// says it, and for what its CRD refuses first.
    #[test]
    fn a_policy_alone_is_refused_for_what_the_data_plane_would_refuse() {
        for served in [
            "compression: {}",
            "compression: { contentTypes: [text/event-stream], minLength: 0 }",
            "compression: { disabled: true }",
            "compression: { disabled: false, minLength: 5 }",
        ] {
            assert_eq!(alone(served), None, "{served}");
        }
        for (refused, why) in [
            ("", "it states no setting"),
            (
                "compression: { disabled: true, minLength: 5 }",
                "compression is disabled, and says what to compress",
            ),
            ("compression: { minLength: -1 }", "minLength -1 is below 0"),
            (
                "compression: { contentTypes: [\"text/*\"] }",
                "compression content type `text/*`: `type/subtype` in lower case, with no \
                 parameters and no `*`",
            ),
            (
                "compression: { contentTypes: [application/grpc+proto] }",
                "compression content type `application/grpc+proto`: gRPC is never compressed",
            ),
        ] {
            assert_eq!(alone(refused).as_deref(), Some(why), "{refused}");
        }
    }
}
