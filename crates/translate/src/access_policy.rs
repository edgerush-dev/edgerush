//! AccessPolicies ([04 §4](../../../docs/04-control-plane.md)): which clients each rule and
//! each TCP, TLS and UDP route lets through, by address.
//!
//! **Denies add up, and the nearest allow decides.** A rule is under every policy over it: on
//! itself, its route, its listener, its ListenerSet and the data plane's Gateway. A client in
//! the `deny` of any is refused; and, where any states `allow`, so is one not in the allow of
//! the most specific that does, in place of the others'. A Gateway's covers the Ingresses its
//! data plane serves too, each beneath the policies that name it: closed by default across
//! the data plane, as an AuthPolicy's is.
//!
//! **Of two stating `allow` on one target, the older's holds there**, then the first by name;
//! the `deny` of both does, as denies add up.
//!
//! **A policy fails closed, never open.** What one that cannot be served would have refused
//! is not known, so whatever it states for lets nobody through: every rule under its `deny`,
//! and every rule its `allow` would have decided.
//!
//! Each policy's lists are written into the config once, `<namespace>/<name>/allow` and
//! `…/deny`, and named by what is under them: a Gateway's is over every rule there is.

use crate::auth::{Key, Reachable, full_elsewhere, key};
use crate::cluster::Indexed;
use crate::gateway::GatewayOutcome;
use crate::http_route::RouteOutcome;
use crate::rate_limits::{GATEWAY_GROUP, INGRESS_GROUP, Place, Target, not_there, sections_of};
use crate::status::{AccessPolicyStatus, Condition, GatewayStatus, Holding, RouteStatus};
use crate::{Finding, Object, Problem, namespace, status};
use edgerush_config::{AddressRanges, RuleAccess};
use edgerush_filters::address_list::AddressList;
use edgerush_planes::access_policy::{AccessPolicy, AccessPolicySpec};
use std::cell::RefCell;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

/// The condition on an object an AccessPolicy targets, as GEP-713 has a policy say so on its
/// target, so that `kubectl describe` shows it (04 §6).
pub const ACCESS_AFFECTED: &str = "gateway.edgerush.dev/AccessPolicyAffected";

/// The most Ingresses a Gateway's policy names in its status as covered: the rest are
/// counted.
const MOST_NAMED: usize = 8;

/// What became of one of a policy's targets.
#[derive(Debug)]
enum CameTo {
    /// What the policy states holds there.
    Holds,
    /// An older policy states `allow` on it too, and holds that there.
    Conflicted(Object),
    /// It is not there, and why.
    NotFound(String),
}

/// A policy, judged.
#[derive(Debug)]
struct Judged {
    object: Object,
    generation: i64,
    allow: Option<Vec<String>>,
    deny: Option<Vec<String>>,
    /// Why it cannot be served, if it cannot.
    invalid: Option<String>,
    /// Why it cannot be implemented here, if it cannot.
    unimplementable: Option<String>,
    /// Each target, as it is written, and what became of it.
    targets: Vec<(Target, String, CameTo)>,
    /// The ancestors of this data plane its targets reach.
    ancestors: Vec<Object>,
}

impl Judged {
    /// Why nobody is let through under it, if nobody is.
    fn failing(&self) -> Option<&String> {
        self.unimplementable.as_ref().or(self.invalid.as_ref())
    }
}

/// The policies, judged, and which hold each target.
#[derive(Debug, Default)]
pub(crate) struct AccessPolicies {
    /// The data plane's Gateway, where it is one.
    gateway: Option<Object>,
    /// Every policy, oldest first, then by namespace and name.
    judged: Vec<Judged>,
    /// The policy whose `allow` each target there has, by its position in `judged`.
    allowing: BTreeMap<Key, usize>,
    /// The policies whose `deny` each target there is under, oldest first.
    denying: BTreeMap<Key, Vec<usize>>,
    /// Of each policy, the more specific ones whose `allow` is in place of its own on some
    /// rule or route beneath it, as those are translated.
    overridden: RefCell<BTreeMap<usize, BTreeSet<usize>>>,
    /// Of each of the Gateway's policies, the Ingresses it covers, as they are translated.
    covered: RefCell<BTreeMap<usize, BTreeSet<Object>>>,
}

/// Why an AccessPolicy of `spec`, judged alone, could not be served, if it could not, by the
/// code the data plane checks its config with: what its webhook refuses it for (04 §3).
#[must_use]
pub fn access_policy_refused_alone(spec: &AccessPolicySpec) -> Option<String> {
    let AccessPolicySpec {
        allow,
        deny,
        target_refs: _,
    } = spec;
    if allow.is_none() && deny.is_none() {
        return Some("it states neither allow nor deny".to_owned());
    }
    [("allow", allow), ("deny", deny)]
        .into_iter()
        .filter_map(|(which, ranges)| Some((which, ranges.as_ref()?)))
        .find_map(|(which, ranges)| {
            let why = AddressList::new(ranges.iter().map(String::as_str)).err()?;
            Some(format!("{which}: {why}"))
        })
}

/// The config's name for a list of `policy`'s, its `allow` or its `deny`.
fn named(policy: &Object, which: &str) -> String {
    format!("{}/{}/{which}", policy.namespace, policy.name)
}

/// Whether `target` is a TCPRoute, a TLSRoute or a UDPRoute of the Gateway API: what this
/// policy alone targets.
fn carried(target: &Target) -> bool {
    target.group == GATEWAY_GROUP
        && matches!(target.kind.as_str(), "TCPRoute" | "TLSRoute" | "UDPRoute")
}

/// Whether the object `target`, of a policy of `in_namespace`, names is in `cluster`.
fn is_there(cluster: &Indexed<'_>, in_namespace: &str, target: &Target) -> bool {
    if !carried(target) {
        return sections_of(cluster, in_namespace, target).is_some();
    }
    match target.kind.as_str() {
        "TCPRoute" => cluster.tcp_route.get(in_namespace, &target.name).is_some(),
        "TLSRoute" => cluster.tls_route.get(in_namespace, &target.name).is_some(),
        _ => cluster.udp_route.get(in_namespace, &target.name).is_some(),
    }
}

impl AccessPolicies {
    /// Every AccessPolicy of `cluster`, judged, oldest first, then by namespace and name:
    /// what each states, which targets it holds, and the ancestors of this data plane it
    /// reaches, as [`Reachable`] has them of `gateway`, `routes` of every kind and `claimed`.
    /// What keeps one from applying is said in `report`.
    pub(crate) fn of(
        cluster: &Indexed<'_>,
        gateway: Option<&GatewayOutcome>,
        routes: &[&RouteOutcome],
        claimed: &[Object],
        report: &mut Vec<Finding>,
    ) -> Self {
        let mut policies: Vec<&AccessPolicy> = cluster.access_policies.iter().collect();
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
            let object = Object::of("AccessPolicy", &policy.metadata);
            let in_namespace = object.namespace.clone();
            let spec = &policy.spec;
            let mut say = |problem| {
                report.push(Finding {
                    object: object.clone(),
                    problem,
                });
            };
            let mut targets = Vec::new();
            let mut ancestors: Vec<Object> = Vec::new();
            for target in &spec.target_refs {
                let target = Target {
                    group: target.group.clone(),
                    kind: target.kind.clone(),
                    name: target.name.clone(),
                    section: target.section_name.clone(),
                };
                let written = target.said(&in_namespace);
                let missing = if carried(&target) {
                    (!is_there(cluster, &in_namespace, &target))
                        .then(|| "it is not there".to_owned())
                } else {
                    not_there(cluster, &in_namespace, &target)
                };
                let came_to = match missing {
                    Some(why) => {
                        say(Problem::AccessTargetNotFound {
                            target: written.clone(),
                            why: why.clone(),
                        });
                        CameTo::NotFound(why)
                    }
                    None => match all.hold(at, spec, key(&target, &in_namespace)) {
                        None => CameTo::Holds,
                        Some(by) => {
                            say(Problem::AccessConflicted {
                                target: written.clone(),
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
                .all(|(target, ..)| !is_there(cluster, &in_namespace, target));
            if !targets.is_empty() && none_there {
                say(Problem::AccessTargetsNoneThere);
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
            let judged = Judged {
                generation: policy.metadata.generation.unwrap_or_default(),
                allow: spec.allow.clone(),
                deny: spec.deny.clone(),
                invalid: access_policy_refused_alone(spec),
                unimplementable: full_elsewhere(&in_namespace, held, &ancestors),
                targets,
                ancestors,
                object: object.clone(),
            };
            if let Some(why) = judged.failing() {
                say(Problem::AccessPolicyFailing(why.clone()));
            }
            all.judged.push(judged);
        }
        all
    }

    /// Has the policy at `at`, of `spec`, hold `target`: its `deny` beside any other's, and
    /// its `allow` unless an older policy's holds there, which is given back. One that states
    /// neither, which its CRD refuses, is held as a deny is, so that it fails closed.
    fn hold(&mut self, at: usize, spec: &AccessPolicySpec, target: Key) -> Option<Object> {
        if spec.deny.is_some() || spec.allow.is_none() {
            let denying = self.denying.entry(target.clone()).or_default();
            // Its own already, where it names one target twice, which its CRD refuses.
            if denying.last() != Some(&at) {
                denying.push(at);
            }
        }
        spec.allow.as_ref()?;
        match self.allowing.entry(target) {
            Entry::Vacant(free) => {
                free.insert(at);
                None
            }
            Entry::Occupied(held) if *held.get() == at => None,
            Entry::Occupied(held) => Some(self.judged[*held.get()].object.clone()),
        }
    }

    /// Which clients a rule of a route of the Gateway API, or a TCP, TLS or UDP route, of no
    /// rule named, lets through where it is served at `place`.
    pub(crate) fn of_rule(&self, place: &Place<'_>) -> Option<RuleAccess> {
        let route = place.route;
        let on = |object: &Object, section: Option<&str>| {
            on((GATEWAY_GROUP, object.kind), object, section)
        };
        let listener = Some(place.attachment.listener.as_str());
        let gateway = self.gateway.as_ref();
        let set = place.attachment.set.as_ref();
        let levels = [
            place.rule.map(|rule| on(route, Some(rule))),
            Some(on(route, None)),
            set.or(gateway).map(|states| on(states, listener)),
            set.map(|set| on(set, None)),
            gateway.map(|gateway| on(gateway, None)),
        ];
        self.under(levels.into_iter().flatten()).0
    }

    /// Which clients the rules of the Ingress `ingress` let through: by the policies that
    /// name it, and beneath them the data plane's Gateway's, which cover it too.
    pub(crate) fn of_ingress(&self, ingress: &Object) -> Option<RuleAccess> {
        let own = on((INGRESS_GROUP, "Ingress"), ingress, None);
        let gateway = self
            .gateway
            .as_ref()
            .map(|gateway| on((GATEWAY_GROUP, gateway.kind), gateway, None));
        let (access, applied) = self.under([own].into_iter().chain(gateway.clone()));
        let on_gateway = |at: usize| {
            gateway.as_ref().is_some_and(|gateway| {
                self.allowing.get(gateway) == Some(&at)
                    || self
                        .denying
                        .get(gateway)
                        .is_some_and(|held| held.contains(&at))
            })
        };
        let mut covered = self.covered.borrow_mut();
        for at in applied.into_iter().filter(|at| on_gateway(*at)) {
            covered.entry(at).or_default().insert(ingress.clone());
        }
        access
    }

    /// Whom what is under the policies that hold `levels`, most specific first, lets
    /// through, and the policies that say so: every `deny`, and the first `allow`, each other
    /// one said to be replaced by it.
    fn under(&self, levels: impl IntoIterator<Item = Key>) -> (Option<RuleAccess>, Vec<usize>) {
        let mut denied = Vec::new();
        let mut allowed = None;
        for level in levels {
            denied.extend(self.denying.get(&level).into_iter().flatten().copied());
            let Some(&at) = self.allowing.get(&level) else {
                continue;
            };
            let first = *allowed.get_or_insert(at);
            if first != at {
                let mut overridden = self.overridden.borrow_mut();
                overridden.entry(at).or_default().insert(first);
            }
        }
        let mut applied = denied.clone();
        applied.extend(allowed.filter(|at| !denied.contains(at)));
        if applied.is_empty() {
            return (None, applied);
        }
        let failing = applied.iter().find_map(|&at| {
            let judged = &self.judged[at];
            Some(format!("{}: {}", judged.object, judged.failing()?))
        });
        let access = match failing {
            Some(why) => RuleAccess {
                invalid: Some(why),
                ..RuleAccess::default()
            },
            None => RuleAccess {
                allow: allowed.map(|at| named(&self.judged[at].object, "allow")),
                deny: denied
                    .iter()
                    .map(|&at| named(&self.judged[at].object, "deny"))
                    .collect(),
                invalid: None,
            },
        };
        (Some(access), applied)
    }

    /// The lists of the names `used`, as the config states them.
    pub(crate) fn lists(&self, used: &BTreeSet<&str>) -> BTreeMap<String, AddressRanges> {
        self.judged
            .iter()
            .flat_map(|judged| {
                [("allow", &judged.allow), ("deny", &judged.deny)]
                    .into_iter()
                    .filter_map(|(which, ranges)| {
                        Some((named(&judged.object, which), ranges.as_ref()?))
                    })
            })
            .filter(|(name, _)| used.contains(name.as_str()))
            .map(|(name, ranges)| (name, AddressRanges(ranges.clone())))
            .collect()
    }

    /// Says on each object of the Gateway API a policy applies to that it does, as GEP-713
    /// has it: `AccessPolicyAffected` on the data plane's Gateway, `gateway`, its listeners,
    /// its ListenerSets and theirs, and on each parent of the data plane's that accepted it
    /// of each route of `routes` a policy holds, or a rule of. The policies named, oldest
    /// first, one that cannot be served among them, as it lets nobody through there.
    pub(crate) fn mark_affected(
        &self,
        gateway: Option<&mut GatewayStatus>,
        routes: &mut [RouteStatus],
    ) {
        let mut holding = Holding::default();
        for (at, judged) in self.judged.iter().enumerate() {
            for (target, _, came_to) in &judged.targets {
                let applies = match came_to {
                    CameTo::Holds => true,
                    CameTo::Conflicted(_) => judged.deny.is_some(),
                    CameTo::NotFound(_) => false,
                };
                if applies && target.group == GATEWAY_GROUP {
                    holding.add(
                        at,
                        (&target.kind, &judged.object.namespace, &target.name),
                        target.section.as_deref(),
                    );
                }
            }
        }
        let said = |at: usize| self.judged[at].object.to_string();
        let gateway = self.gateway.as_ref().zip(gateway);
        status::mark_affected(ACCESS_AFFECTED, &holding, &said, gateway, routes);
    }

    /// What each policy's status is to say of the ancestors of this data plane it reaches,
    /// oldest first, then by namespace and name; none for one that reaches none, or that
    /// cannot be implemented here, whose status has no room to say so (04 §6). Once every
    /// rule and route is translated.
    pub(crate) fn statuses(&self) -> Vec<AccessPolicyStatus> {
        let overridden = self.overridden.borrow();
        let covered = self.covered.borrow();
        self.judged
            .iter()
            .enumerate()
            .filter(|(_, judged)| !judged.ancestors.is_empty())
            .filter(|(_, judged)| judged.unimplementable.is_none())
            .map(|(at, judged)| {
                let mut conditions = vec![judged.accepted(covered.get(&at))];
                if let Some(by) = overridden.get(&at) {
                    let names: Vec<String> = by
                        .iter()
                        .map(|&at| self.judged[at].object.to_string())
                        .collect();
                    conditions.push(Condition::new(
                        "Overridden",
                        true,
                        "Overridden",
                        format!("its allow replaced by {}", names.join(", ")),
                    ));
                }
                AccessPolicyStatus {
                    policy: judged.object.clone(),
                    generation: judged.generation,
                    ancestors: judged.ancestors.clone(),
                    conditions,
                }
            })
            .collect()
    }
}

/// The key of `object`, of `kind` of `group`, or of its section `section`.
fn on((group, kind): (&str, &str), object: &Object, section: Option<&str>) -> Key {
    (
        group.to_owned(),
        kind.to_owned(),
        object.namespace.clone(),
        object.name.clone(),
        section.map(str::to_owned),
    )
}

impl Judged {
    /// Its `Accepted`: false `Invalid` where it cannot be served, else `Conflicted`, naming
    /// each target an older policy's `allow` holds and that policy, of its own namespace,
    /// else `TargetNotFound`, else true, naming the Ingresses `covered`: a Gateway's author
    /// may not have them in mind.
    fn accepted(&self, covered: Option<&BTreeSet<Object>>) -> Condition {
        if let Some(why) = &self.invalid {
            let why = Problem::AccessPolicyFailing(why.clone()).to_string();
            return Condition::new("Accepted", false, "Invalid", why);
        }
        let of = |pick: fn(&CameTo, String) -> Option<Problem>| -> Option<String> {
            let whys: Vec<String> = self
                .targets
                .iter()
                .filter_map(|(_, written, came_to)| pick(came_to, written.clone()))
                .map(|problem| problem.to_string())
                .collect();
            (!whys.is_empty()).then(|| whys.join("; "))
        };
        let conflicted = of(|came_to, target| match came_to {
            CameTo::Conflicted(by) => Some(Problem::AccessConflicted {
                target,
                by: by.clone(),
            }),
            _ => None,
        });
        if let Some(why) = conflicted {
            return Condition::new("Accepted", false, "Conflicted", why);
        }
        let not_found = of(|came_to, target| match came_to {
            CameTo::NotFound(why) => Some(Problem::AccessTargetNotFound {
                target,
                why: why.clone(),
            }),
            _ => None,
        });
        if let Some(why) = not_found {
            return Condition::new("Accepted", false, "TargetNotFound", why);
        }
        let covers = covered.map_or_else(String::new, |covered| {
            let mut names: Vec<String> = covered
                .iter()
                .take(MOST_NAMED)
                .map(ToString::to_string)
                .collect();
            match covered.len().saturating_sub(MOST_NAMED) {
                0 => {}
                more => names.push(format!("{more} more")),
            }
            format!("covers {} too", names.join(", "))
        });
        Condition::new("Accepted", true, "Accepted", covers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(yaml: &str) -> AccessPolicySpec {
        serde_saphyr::from_str(yaml).unwrap()
    }

    #[test]
    fn a_policy_alone_is_refused_for_what_the_data_plane_would_refuse() {
        let many: Vec<String> = (0..1025)
            .map(|n| format!("10.{}.{}.0/24", n / 256, n % 256))
            .collect();
        for (yaml, why) in [
            ("allow: [203.0.113.0/24, '2001:db8::/32']", None),
            ("deny: [0.0.0.0/0]", None),
            (
                "targetRefs: []",
                Some("it states neither allow nor deny".to_owned()),
            ),
            (
                "{ allow: [203.0.113.0/24], deny: [10.1.2.3/8] }",
                Some(
                    "deny: `10.1.2.3/8` has bits set past its prefix; the range is `10.0.0.0/8`"
                        .to_owned(),
                ),
            ),
            (
                "allow: []",
                Some(
                    "allow: no ranges; a list has at least one, and every address is `0.0.0.0/0` \
                     and `::/0`"
                        .to_owned(),
                ),
            ),
            (
                &format!("allow: [{}]", many.join(", ")),
                Some("allow: 1025 ranges; a list has at most 1024".to_owned()),
            ),
        ] {
            assert_eq!(access_policy_refused_alone(&spec(yaml)), why, "{yaml:.60}");
        }
    }

    /// An `Accepted` names a few of the Ingresses covered and counts the rest, as a data
    /// plane may serve thousands.
    #[test]
    fn a_status_names_a_few_of_the_ingresses_covered() {
        let judged = Judged {
            object: Object::of("AccessPolicy", &Default::default()),
            generation: 1,
            allow: Some(vec!["203.0.113.0/24".to_owned()]),
            deny: None,
            invalid: None,
            unimplementable: None,
            targets: Vec::new(),
            ancestors: Vec::new(),
        };
        let ingresses = |count: usize| -> BTreeSet<Object> {
            (0..count)
                .map(|n| {
                    let metadata =
                        serde_saphyr::from_str(&format!("{{ name: app-{n:02}, namespace: shop }}"));
                    Object::of("Ingress", &metadata.unwrap())
                })
                .collect()
        };
        let said = |count| judged.accepted(Some(&ingresses(count))).message;
        assert_eq!(said(1), "covers Ingress shop/app-00 too");
        assert!(said(8).ends_with("Ingress shop/app-07 too"), "{}", said(8));
        assert!(
            said(5000).ends_with("Ingress shop/app-07, 4992 more too"),
            "{}",
            said(5000)
        );
        assert_eq!(judged.accepted(None).message, "");
    }
}
