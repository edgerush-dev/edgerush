//! AuthPolicies ([04 §4](../../../docs/04-control-plane.md)): which one applies to each
//! rule, and what it asks there.
//!
//! **The most specific applies, whole**: a rule's, then its route's (an HTTPRoute's or a
//! GRPCRoute's) or its Ingress's, then the data plane's Gateway's, which covers the
//! Ingresses the data plane serves too; nothing of a less specific one is merged into it.
//! One that says `anonymous` asks nothing of what it applies to.
//!
//! **Of two on one target, the older holds it**, then the first by name; the other is
//! conflicted there, and applies to its other targets still. Age alone decides: one that
//! cannot be served holds its target as any other does, and fails closed there.
//!
//! **A policy fails closed, never open.** One none of whose issuers can be served answers
//! 500 on what it applies to; one some of whose issuers cannot be served has their tokens
//! answered 503, each written into the config as an issuer whose keys are not known, and
//! the others' checked as ever. An issuer cannot be served where its key set is not one
//! the data plane takes, holding private material or no key that can check a token, or
//! where BoringSSL takes none of its keys, judged by the code the data plane checks with.
//! An issuer whose key set is fetched from its `uri`, and was never fetched yet, is written
//! likewise without keys, its tokens answered 503, but is no fault of the policy's: it is
//! not counted among those that cannot be served. Keys fetched once serve on while a
//! refresh fails, said in status.
//! And one whose status holds as many ancestors as it can, none of them one this data plane
//! writes, cannot be implemented here (GEP-713), and answers 500 on what it targets. No
//! version last accepted is kept, as a RateLimitPolicy's is.

use crate::gateway::GatewayOutcome;
use crate::http_route::RouteOutcome;
use crate::key_fetch::KeyFetch;
use crate::rate_limits::{GATEWAY_GROUP, INGRESS_GROUP, Place, Target, not_there, sections_of};
use crate::status::{AuthPolicyStatus, Condition, GatewayStatus, RouteStatus};
use crate::{Cluster, Finding, GATEWAY_CONTROLLER, Object, Problem, namespace};
use edgerush_config::{IssuerKeys, JwtAuth, JwtIssuer, MOST_ISSUERS, RuleAuth};
use edgerush_jwt::KeySet;
use edgerush_planes::auth_policy::{AuthPolicy, AuthPolicyJwtIssuers, AuthPolicySpec};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

/// The condition on an object an AuthPolicy that applies targets, as GEP-713 has a policy
/// say so on its target, so that `kubectl describe` shows it (04 §6).
pub const AUTH_AFFECTED: &str = "gateway.edgerush.dev/AuthPolicyAffected";

/// The most ancestors a policy's status holds, as its CRD has it.
const MOST_ANCESTORS: usize = 16;

/// What a policy asks, judged alone.
#[derive(Debug)]
struct Asked {
    /// What the rules it applies to carry: none for `anonymous`.
    auth: Option<RuleAuth>,
    /// Its issuers, as the config writes them, by name.
    issuers: Vec<(String, JwtIssuer)>,
    /// Each of its issuers that cannot be served, by its `iss`, and why.
    unusable: Vec<(String, String)>,
    /// Each of its issuers whose fetched key set was never fetched yet, and why.
    unavailable: Vec<(String, String)>,
    /// Each of its issuers whose key set may not be fetched from where it says, as the
    /// platform allows, and why.
    not_permitted: Vec<(String, String)>,
    /// Each of its issuers whose keys, fetched once, serve on while a refresh fails, and
    /// what is said of them.
    stale: Vec<(String, String)>,
    /// Why it cannot be served at all, if it cannot.
    invalid: Option<String>,
    /// Whether it asks a token, so that its status says whether its keys can be used.
    jwt: bool,
}

/// What became of one of a policy's targets.
#[derive(Debug)]
enum CameTo {
    /// The policy holds it.
    Holds,
    /// An older policy holds it.
    Conflicted(Object),
    /// It is not there, and why.
    NotFound(String),
}

/// A policy, judged.
#[derive(Debug)]
struct Judged {
    object: Object,
    generation: i64,
    asked: Asked,
    /// Why it cannot be implemented here, if it cannot.
    unimplementable: Option<String>,
    /// Each target, as it is written, and what became of it.
    targets: Vec<(Target, String, CameTo)>,
    /// The ancestors of this data plane its targets reach.
    ancestors: Vec<Object>,
}

impl Judged {
    /// What a rule it applies to carries.
    fn rule_auth(&self) -> Option<RuleAuth> {
        match &self.unimplementable {
            Some(why) => Some(RuleAuth::Invalid(why.clone())),
            None => self.asked.auth.clone(),
        }
    }
}

/// A target's key: its group, kind, namespace, name and section.
type Key = (String, String, String, String, Option<String>);

/// The policies, judged, and which holds each target.
#[derive(Debug, Default)]
pub(crate) struct Auth {
    /// The data plane's Gateway, where it is one.
    gateway: Option<Object>,
    /// Every policy, oldest first, then by namespace and name.
    judged: Vec<Judged>,
    /// The policy that holds each target there, by its position in `judged`.
    holders: BTreeMap<Key, usize>,
    /// Of each policy, the more specific ones that replace it on some rule it would apply
    /// to, as rules are translated.
    overridden: RefCell<BTreeMap<usize, BTreeSet<usize>>>,
    /// The policies that apply to some rule, as rules are translated.
    applied: RefCell<BTreeSet<usize>>,
}

impl Auth {
    /// Every AuthPolicy of `cluster`, judged, oldest first, then by namespace and name: what
    /// each asks, which targets it holds, and the ancestors of this data plane it reaches,
    /// its Gateway, `gateway`, where a target is that Gateway or a route of `routes`
    /// attached to it, or a rule of one, and each Ingress of `claimed`, those of the data
    /// plane's class, that it targets. What keeps one from applying is said in `report`.
    pub(crate) fn of(
        cluster: &Cluster,
        gateway: Option<&GatewayOutcome>,
        routes: &[&RouteOutcome],
        claimed: &[Object],
        report: &mut Vec<Finding>,
    ) -> Self {
        let mut policies: Vec<&AuthPolicy> = cluster.auth_policies.iter().collect();
        policies.sort_by_key(|policy| {
            let metadata = &policy.metadata;
            (
                metadata.creation_timestamp.clone(),
                namespace(metadata).to_owned(),
                metadata.name.clone(),
            )
        });
        let mut auth = Self {
            gateway: gateway.map(|gateway| gateway.gateway.clone()),
            ..Self::default()
        };
        for policy in policies {
            let at = auth.judged.len();
            let object = Object::of("AuthPolicy", &policy.metadata);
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
                        say(Problem::AuthTargetNotFound {
                            target: written.clone(),
                            why: why.clone(),
                        });
                        CameTo::NotFound(why)
                    }
                    None => match auth.holders.entry(key(&target, &in_namespace)) {
                        std::collections::btree_map::Entry::Vacant(free) => {
                            free.insert(at);
                            CameTo::Holds
                        }
                        std::collections::btree_map::Entry::Occupied(held) => {
                            let by = auth.judged[*held.get()].object.clone();
                            say(Problem::AuthConflicted {
                                target: written.clone(),
                                by: by.clone(),
                            });
                            CameTo::Conflicted(by)
                        }
                    },
                };
                if let Some(reached) = reached(&target, &in_namespace, gateway, routes, claimed)
                    && !ancestors.contains(&reached)
                {
                    ancestors.push(reached);
                }
                targets.push((target, written, came_to));
            }
            // No object it names there at all is likely a mistake, and no status can say it:
            // reaching nothing, it has none, as a RateLimitPolicy's. A section not there is
            // said on the ancestor its object reaches.
            let none_there = targets
                .iter()
                .all(|(target, ..)| sections_of(cluster, &in_namespace, target).is_none());
            if !targets.is_empty() && none_there {
                say(Problem::AuthTargetsNoneThere);
            }
            let asked = asked(&object, &policy.spec, &cluster.fetched, &cluster.key_fetch);
            let unimplementable = unimplementable(policy, &ancestors);
            if let Some(why) = &unimplementable {
                say(Problem::AuthPolicyUnimplementable(why.clone()));
            } else if let Some(why) = &asked.invalid {
                say(Problem::AuthPolicyFailing(why.clone()));
            } else {
                let unserved = asked.unusable.iter().chain(&asked.not_permitted);
                for (issuer, why) in unserved.chain(&asked.unavailable) {
                    say(Problem::AuthIssuerUnusable {
                        issuer: issuer.clone(),
                        why: why.clone(),
                    });
                }
                for (issuer, why) in &asked.stale {
                    say(Problem::AuthKeysStale {
                        issuer: issuer.clone(),
                        why: why.clone(),
                    });
                }
            }
            auth.judged.push(Judged {
                generation: policy.metadata.generation.unwrap_or_default(),
                object,
                asked,
                unimplementable,
                targets,
                ancestors,
            });
        }
        auth
    }

    /// What a rule of a route of the Gateway API, served at `place`, asks: the policy that
    /// holds the rule, else the route, else the data plane's Gateway; none where none does,
    /// or the one that does says `anonymous`.
    pub(crate) fn of_rule(&self, place: &Place<'_>) -> Option<RuleAuth> {
        let route = place.route;
        let on_route = |section: Option<&str>| {
            self.holder(
                GATEWAY_GROUP,
                route.kind,
                &route.namespace,
                &route.name,
                section,
            )
        };
        let rule = place.rule.and_then(|rule| on_route(Some(rule)));
        self.most_specific(&[rule, on_route(None), self.on_gateway()])
    }

    /// What a rule of an Ingress `ingress` asks: the policy that holds the Ingress, else the
    /// data plane's Gateway, which covers the Ingresses it serves too.
    pub(crate) fn of_ingress(&self, ingress: &Object) -> Option<RuleAuth> {
        let own = self.holder(
            INGRESS_GROUP,
            "Ingress",
            &ingress.namespace,
            &ingress.name,
            None,
        );
        self.most_specific(&[own, self.on_gateway()])
    }

    /// The issuers the rules translated trust, as the config names them: those of each
    /// policy that applies to one, and asks a token of an issuer it can serve or not.
    pub(crate) fn issuers(&self) -> BTreeMap<String, JwtIssuer> {
        self.applied
            .borrow()
            .iter()
            .map(|&at| &self.judged[at])
            .filter(|judged| judged.unimplementable.is_none() && judged.asked.invalid.is_none())
            .flat_map(|judged| judged.asked.issuers.iter().cloned())
            .collect()
    }

    /// Says on each object of the Gateway API a policy holds that it does, as GEP-713 has
    /// it: `AuthPolicyAffected` on the data plane's Gateway, `gateway`, and on each parent
    /// of the data plane's that accepted it of each route of `routes` a policy holds, or a
    /// rule of. The policies named, oldest first.
    pub(crate) fn mark_affected(
        &self,
        gateway: Option<&mut GatewayStatus>,
        routes: &mut [RouteStatus],
    ) {
        let affected = |names: Vec<String>| {
            (!names.is_empty()).then(|| {
                Condition::new(
                    AUTH_AFFECTED,
                    true,
                    "Accepted",
                    format!("affected by {}", names.join(", ")),
                )
            })
        };
        // The policies that hold `object`, or a section of it.
        let holding = |object: &Object| -> Vec<String> {
            self.judged
                .iter()
                .filter(|judged| {
                    judged.object.namespace == object.namespace
                        && judged.targets.iter().any(|(target, _, came_to)| {
                            matches!(came_to, CameTo::Holds)
                                && target.group == GATEWAY_GROUP
                                && target.kind == object.kind
                                && target.name == object.name
                        })
                })
                .map(|judged| judged.object.to_string())
                .collect()
        };
        if let (Some(status), Some(object)) = (gateway, &self.gateway) {
            status.conditions.extend(affected(holding(object)));
        }
        for route in routes {
            if !matches!(route.route.kind, "HTTPRoute" | "GRPCRoute") {
                continue;
            }
            // A rule has no status of its own: a policy on one says so on its route.
            let Some(affected) = affected(holding(&route.route)) else {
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
    pub(crate) fn statuses(&self) -> Vec<AuthPolicyStatus> {
        let overridden = self.overridden.borrow();
        self.judged
            .iter()
            .enumerate()
            .filter(|(_, judged)| !judged.ancestors.is_empty())
            .filter(|(_, judged)| judged.unimplementable.is_none())
            .map(|(at, judged)| {
                let mut conditions = vec![accepted(judged)];
                if judged.asked.jwt {
                    conditions.push(resolved(&judged.asked));
                }
                if let Some(by) = overridden.get(&at) {
                    let names: Vec<String> = by
                        .iter()
                        .map(|&at| self.judged[at].object.to_string())
                        .collect();
                    conditions.push(Condition::new(
                        "Overridden",
                        true,
                        "Overridden",
                        format!("replaced, whole, by {}", names.join(", ")),
                    ));
                }
                AuthPolicyStatus {
                    policy: judged.object.clone(),
                    generation: judged.generation,
                    ancestors: judged.ancestors.clone(),
                    conditions,
                }
            })
            .collect()
    }

    /// The policy that holds the target of `kind` of `group` named `name` in `namespace`,
    /// with the section `section` or, for `None`, the whole of it.
    fn holder(
        &self,
        group: &str,
        kind: &str,
        namespace: &str,
        name: &str,
        section: Option<&str>,
    ) -> Option<usize> {
        let key = (
            group.to_owned(),
            kind.to_owned(),
            namespace.to_owned(),
            name.to_owned(),
            section.map(str::to_owned),
        );
        self.holders.get(&key).copied()
    }

    /// The policy that holds the data plane's Gateway, where it is one.
    fn on_gateway(&self) -> Option<usize> {
        let gateway = self.gateway.as_ref()?;
        self.holder(
            GATEWAY_GROUP,
            "Gateway",
            &gateway.namespace,
            &gateway.name,
            None,
        )
    }

    /// What a rule asks under the policies that hold `levels`, most specific first: the
    /// first's, each other one said to be replaced by it.
    fn most_specific(&self, levels: &[Option<usize>]) -> Option<RuleAuth> {
        let mut held = levels.iter().flatten().copied();
        let applies = held.next()?;
        for replaced in held {
            self.overridden
                .borrow_mut()
                .entry(replaced)
                .or_default()
                .insert(applies);
        }
        self.applied.borrow_mut().insert(applies);
        self.judged[applies].rule_auth()
    }
}

/// The key of `target`, of a policy of `namespace`.
fn key(target: &Target, namespace: &str) -> Key {
    (
        target.group.clone(),
        target.kind.clone(),
        namespace.to_owned(),
        target.name.clone(),
        target.section.clone(),
    )
}

/// The ancestor of this data plane `target`, of a policy of `namespace`, reaches, if it
/// reaches one: its Gateway, `gateway`, where the target is that Gateway or a route of
/// `routes` attached to it, or a rule of one; or an Ingress of `claimed`.
fn reached(
    target: &Target,
    namespace: &str,
    gateway: Option<&GatewayOutcome>,
    routes: &[&RouteOutcome],
    claimed: &[Object],
) -> Option<Object> {
    let is = |object: &Object| {
        object.namespace == namespace && object.name == target.name && object.kind == target.kind
    };
    match (target.group.as_str(), target.kind.as_str()) {
        (GATEWAY_GROUP, "Gateway") => gateway
            .filter(|gateway| is(&gateway.gateway))
            .map(|gateway| gateway.gateway.clone()),
        (GATEWAY_GROUP, "HTTPRoute" | "GRPCRoute") => gateway
            .filter(|_| {
                routes.iter().any(|route| {
                    is(&route.route) && route.parents.iter().any(|p| p.attached.is_ok())
                })
            })
            .map(|gateway| gateway.gateway.clone()),
        (INGRESS_GROUP, "Ingress") => claimed.iter().find(|ingress| is(ingress)).cloned(),
        _ => None,
    }
}

/// Why `policy` cannot be implemented on this data plane, if it cannot: its status holds as
/// many ancestors as it can, none of them one of `ancestors`, those it reaches here, as this
/// controller's, so that it may not add its own (GEP-713).
fn unimplementable(policy: &AuthPolicy, ancestors: &[Object]) -> Option<String> {
    if ancestors.is_empty() {
        return None;
    }
    let in_namespace = namespace(&policy.metadata);
    let held = policy
        .status
        .as_ref()
        .map(|status| status.ancestors.as_slice())
        .unwrap_or_default();
    let ours = held.iter().any(|ancestor| {
        let to = &ancestor.ancestor_ref;
        ancestor.controller_name == GATEWAY_CONTROLLER
            && ancestors.iter().any(|reached| {
                to.kind.as_deref().unwrap_or("Gateway") == reached.kind
                    && to.namespace.as_deref().unwrap_or(in_namespace) == reached.namespace
                    && to.name == reached.name
            })
    });
    (!ours && held.len() >= MOST_ANCESTORS).then(|| {
        let named: Vec<String> = ancestors.iter().map(ToString::to_string).collect();
        format!(
            "its status holds {MOST_ANCESTORS} ancestors already, none of them {}, so it \
             cannot be implemented there",
            named.join(" or ")
        )
    })
}

/// What `spec`, of the policy `object`, asks, judged alone, its fetched key sets as
/// `fetched` holds them: its issuers named for the config as `<namespace>/<name>/<position>`.
fn asked(
    object: &Object,
    spec: &AuthPolicySpec,
    fetched: &BTreeMap<String, FetchedKeys>,
    platform: &KeyFetch,
) -> Asked {
    let invalid = |why: &str| Asked {
        auth: Some(RuleAuth::Invalid(why.to_owned())),
        issuers: Vec::new(),
        unusable: Vec::new(),
        unavailable: Vec::new(),
        not_permitted: Vec::new(),
        stale: Vec::new(),
        invalid: Some(why.to_owned()),
        jwt: false,
    };
    // Its CRD has it say exactly one; a policy that says neither never opens anything.
    let jwt = match (&spec.jwt, &spec.anonymous) {
        (Some(jwt), None) => jwt,
        (None, Some(_)) => {
            return Asked {
                auth: None,
                issuers: Vec::new(),
                unusable: Vec::new(),
                unavailable: Vec::new(),
                not_permitted: Vec::new(),
                stale: Vec::new(),
                invalid: None,
                jwt: false,
            };
        }
        (Some(_), Some(_)) => return invalid("it says both jwt and anonymous"),
        (None, None) => return invalid("it says neither jwt nor anonymous"),
    };
    let mut issuers = Vec::new();
    let mut unusable = Vec::new();
    let mut unavailable = Vec::new();
    let mut not_permitted = Vec::new();
    let mut stale = Vec::new();
    for (at, issuer) in jwt.issuers.iter().enumerate() {
        let name = format!("{}/{}/{at}", object.namespace, object.name);
        let keys = match material(issuer, fetched, platform) {
            Material::Document(document) => match usable(&issuer.issuer, &document) {
                Ok(()) => IssuerKeys::Jwks(document),
                Err(why) => {
                    unusable.push((issuer.issuer.clone(), why));
                    IssuerKeys::Unknown
                }
            },
            Material::Unusable(why) => {
                unusable.push((issuer.issuer.clone(), why));
                IssuerKeys::Unknown
            }
            Material::Unavailable(why) => {
                unavailable.push((issuer.issuer.clone(), why));
                IssuerKeys::Unknown
            }
            Material::NotPermitted(why) => {
                not_permitted.push((issuer.issuer.clone(), why));
                IssuerKeys::Unknown
            }
        };
        stale.extend(stale_of(issuer, fetched).map(|why| (issuer.issuer.clone(), why)));
        issuers.push((
            name,
            JwtIssuer {
                issuer: issuer.issuer.clone(),
                audiences: issuer.audiences.clone().unwrap_or_default(),
                keys,
            },
        ));
    }
    // Its CRD has each issuer named once, and at most sixteen: one that came otherwise
    // would have the data plane refuse the whole config.
    let mut seen = BTreeSet::new();
    let twice = jwt
        .issuers
        .iter()
        .find(|issuer| !seen.insert(issuer.issuer.as_str()));
    let refused = if let Some(issuer) = twice {
        Some(format!("its issuer {} is named twice", issuer.issuer))
    } else if jwt.issuers.len() > MOST_ISSUERS {
        Some(format!(
            "it names {} issuers, more than the {MOST_ISSUERS} a policy may",
            jwt.issuers.len()
        ))
    } else if unusable.len() + not_permitted.len() == issuers.len() {
        let whys: Vec<String> = unusable
            .iter()
            .chain(&not_permitted)
            .map(|(issuer, why)| format!("{issuer}: {why}"))
            .collect();
        Some(format!(
            "none of its issuers can be served ({})",
            whys.join("; ")
        ))
    } else {
        None
    };
    if let Some(why) = refused {
        return Asked {
            jwt: true,
            unusable,
            unavailable,
            not_permitted,
            ..invalid(&why)
        };
    }
    Asked {
        auth: Some(RuleAuth::Jwt(JwtAuth {
            issuers: issuers.iter().map(|(name, _)| name.clone()).collect(),
            forward_token: jwt.forward_token.unwrap_or(false),
        })),
        issuers,
        unusable,
        unavailable,
        not_permitted,
        stale,
        invalid: None,
        jwt: true,
    }
}

/// An issuer's key set, as its policy writes it or `fetched` holds it.
enum Material {
    /// The key set, as it is written or was fetched.
    Document(String),
    /// None that can be had, by fault of the policy's, and why.
    Unusable(String),
    /// None fetched yet, and why.
    Unavailable(String),
    /// None that may be fetched, as the platform's PlatformDefaults says, and why.
    NotPermitted(String),
}

/// `issuer`'s key set: written inline, or fetched from its `uri`, where `platform` permits
/// it, as `fetched` holds it.
fn material(
    issuer: &AuthPolicyJwtIssuers,
    fetched: &BTreeMap<String, FetchedKeys>,
    platform: &KeyFetch,
) -> Material {
    let jwks = &issuer.jwks;
    match (&jwks.inline, &jwks.uri) {
        (Some(inline), None) => Material::Document(inline.clone()),
        (None, Some(uri)) => {
            if let Err(why) = platform.permits(uri, plain_http(issuer)) {
                return Material::NotPermitted(format!(
                    "its keys at {uri} may not be fetched: {why}"
                ));
            }
            let held = fetched.get(uri);
            match (
                held.and_then(|held| held.keys.clone()),
                held.and_then(|held| held.failing.as_ref()),
            ) {
                (Some(keys), _) => Material::Document(keys),
                (None, Some(failing)) => Material::Unavailable(format!(
                    "its keys at {uri} were never fetched, failing since {}: {}",
                    failing.since, failing.why
                )),
                (None, None) => {
                    Material::Unavailable(format!("its keys at {uri} are not fetched yet"))
                }
            }
        }
        // Its CRD has it say exactly one.
        (Some(_), Some(_)) => Material::Unusable("its jwks says both inline and uri".to_owned()),
        (None, None) => Material::Unusable("its jwks says neither inline nor uri".to_owned()),
    }
}

/// What is said of `issuer`'s keys, fetched once, where they serve on while a refresh
/// fails, as `fetched` holds them.
fn stale_of(
    issuer: &AuthPolicyJwtIssuers,
    fetched: &BTreeMap<String, FetchedKeys>,
) -> Option<String> {
    let uri = issuer.jwks.uri.as_ref()?;
    let held = fetched.get(uri)?;
    let failing = held.failing.as_ref()?;
    held.keys.as_ref()?;
    let when = held.fetched.as_deref().unwrap_or("before");
    Some(format!(
        "its keys at {uri}, fetched {when}, serve on: no refresh since {}: {}",
        failing.since, failing.why
    ))
}

/// The URLs every policy of `policies` names an issuer's key set at that `platform`
/// permits: the key sets the control plane fetches, whether or not the policy applies
/// anywhere yet, so that its keys are there once its target is. One not permitted is never
/// fetched.
#[must_use]
pub fn fetched_urls(policies: &[AuthPolicy], platform: &KeyFetch) -> BTreeSet<String> {
    policies
        .iter()
        .filter_map(|policy| policy.spec.jwt.as_ref())
        .flat_map(|jwt| &jwt.issuers)
        .filter_map(|issuer| {
            let uri = issuer.jwks.uri.as_ref()?;
            platform.permits(uri, plain_http(issuer)).ok()?;
            Some(uri.clone())
        })
        .collect()
}

/// Whether `issuer` allows its key set to be fetched over plain http.
fn plain_http(issuer: &AuthPolicyJwtIssuers) -> bool {
    issuer.jwks.plain_http.as_deref() == Some("Allow")
}

/// What the control plane holds of a key set it fetches, by its URL
/// ([04 §4](../../../docs/04-control-plane.md)): what translation is given of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FetchedKeys {
    /// The key set last fetched, as it was read and written back, never the bytes sent;
    /// none before one is.
    pub keys: Option<String>,
    /// When it was fetched, as status says it.
    pub fetched: Option<String>,
    /// Why its fetches fail, since the last that did not; none where the last did not.
    pub failing: Option<Failing>,
}

/// Why a key set's fetches fail, and since when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failing {
    /// Why the last failed: its kind, never what was sent.
    pub why: String,
    /// When the first of those failing failed, as status says it.
    pub since: String,
}

/// Whether the issuer `issuer` of the key set `document` can be served, or why not: its
/// `iss` stated, its key set one the data plane takes, and some key of it one BoringSSL
/// takes.
fn usable(issuer: &str, document: &str) -> Result<(), String> {
    if issuer.is_empty() {
        return Err("its issuer is empty".to_owned());
    }
    let set = KeySet::parse(document).map_err(|error| error.to_string())?;
    let refused = edgerush_certificates::jwt::refused(&set);
    if refused.len() == set.keys().len() {
        let whys: Vec<String> = refused
            .iter()
            .map(|(at, why)| format!("usable key {at}: {why}"))
            .collect();
        return Err(format!(
            "BoringSSL takes none of its keys ({})",
            whys.join("; ")
        ));
    }
    Ok(())
}

/// Why `spec` cannot be served as written, judged alone but for `platform`, what the
/// platform allows of the key sets fetched, as the admission webhook judges a policy
/// (04 §3): it says both `jwt` and `anonymous`, or neither; or an issuer of it cannot be
/// served, or may not be fetched from where it says, each said. A key set fetched from a
/// `uri` is not fetched here, and not judged. None where it can.
#[must_use]
pub fn auth_policy_refused_alone(spec: &AuthPolicySpec, platform: &KeyFetch) -> Option<String> {
    let object = Object {
        kind: "AuthPolicy",
        namespace: String::new(),
        name: String::new(),
    };
    let asked = asked(&object, spec, &BTreeMap::new(), platform);
    if let Some(why) = asked.invalid {
        return Some(why);
    }
    let whys: Vec<String> = asked
        .unusable
        .iter()
        .chain(&asked.not_permitted)
        .map(|(issuer, why)| format!("its issuer {issuer} cannot be served: {why}"))
        .collect();
    (!whys.is_empty()).then(|| whys.join("; "))
}

/// A policy's `Accepted`: false `Invalid` where it cannot be served, else `Conflicted`
/// where an older one holds a target of it, else `TargetNotFound` where a target is not
/// there, each named; else true.
fn accepted(judged: &Judged) -> Condition {
    if let Some(why) = &judged.asked.invalid {
        return Condition::new("Accepted", false, "Invalid", why.clone());
    }
    let of = |pick: fn(&CameTo) -> Option<String>| -> Vec<String> {
        judged
            .targets
            .iter()
            .filter_map(|(_, written, came_to)| {
                pick(came_to).map(|why| format!("applies nothing to {written}: {why}"))
            })
            .collect()
    };
    let conflicted = of(|came_to| match came_to {
        CameTo::Conflicted(by) => Some(format!("{by} targets it, and is older")),
        _ => None,
    });
    if !conflicted.is_empty() {
        return Condition::new("Accepted", false, "Conflicted", conflicted.join("; "));
    }
    let not_found = of(|came_to| match came_to {
        CameTo::NotFound(why) => Some(why.clone()),
        _ => None,
    });
    if !not_found.is_empty() {
        return Condition::new("Accepted", false, "TargetNotFound", not_found.join("; "));
    }
    Condition::new("Accepted", true, "Accepted", String::new())
}

/// A policy's `ResolvedRefs`, of one that asks a token: false `InvalidKeys` naming each
/// issuer that cannot be served and why, as BackendTLSPolicy's of its CA certificates, then
/// each whose key set may not be fetched from where it says and each whose fetched keys
/// were never fetched; else false `RefNotPermitted`, Gateway API's own, naming those not
/// permitted, then those never fetched; else false `KeysUnavailable` naming those; else
/// true, naming each whose keys, fetched once, serve on while a refresh fails.
fn resolved(asked: &Asked) -> Condition {
    let said = |issuers: &[(String, String)]| -> Vec<String> {
        issuers
            .iter()
            .map(|(issuer, why)| format!("issuer {issuer}: {why}"))
            .collect()
    };
    let (unusable, unavailable) = (said(&asked.unusable), said(&asked.unavailable));
    let not_permitted = said(&asked.not_permitted);
    if !unusable.is_empty() {
        let whys = [unusable, not_permitted, unavailable].concat();
        return Condition::new("ResolvedRefs", false, "InvalidKeys", whys.join("; "));
    }
    if !not_permitted.is_empty() {
        let whys = [not_permitted, unavailable].concat();
        return Condition::new("ResolvedRefs", false, "RefNotPermitted", whys.join("; "));
    }
    if !unavailable.is_empty() {
        return Condition::new(
            "ResolvedRefs",
            false,
            "KeysUnavailable",
            unavailable.join("; "),
        );
    }
    Condition::new(
        "ResolvedRefs",
        true,
        "ResolvedRefs",
        said(&asked.stale).join("; "),
    )
}

#[cfg(test)]
mod tests;
