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
//!
//! **A policy asking an API key or a user reads its Secret whole**, in its own namespace,
//! labelled for what it holds (04 §1): one that cannot be used answers 500 on what the
//! policy applies to, never line by line; one of none refuses every request, 401. Each set
//! is named in the config as its Secret, `<namespace>/<name>`, so that policies naming one
//! Secret share one set; a key leaves as its SHA-256 alone. What two of the Secrets of the
//! policies applied both hold, a caller's name, a key or a user, is set aside in each, as
//! the data plane would set it aside, and said in their status.

use crate::backend_tls::Policies;
use crate::cluster::{ByName, Indexed};
use crate::gateway::GatewayOutcome;
use crate::http_route::{Reference, RouteOutcome, service_backend};
use crate::key_fetch::KeyFetch;
use crate::protection::Unprotected;
use crate::rate_limits::{GATEWAY_GROUP, INGRESS_GROUP, Place, Target, not_there, sections_of};
use crate::status::{AuthPolicyStatus, Condition, GatewayStatus, RouteStatus};
use crate::{
    Calls, Finding, GATEWAY_CONTROLLER, Object, Plane, Problem, RefProblem, RefReason, namespace,
};
use edgerush_config::{
    ApiKeyAuth, BasicAuth, CertificateName, Clash, ClientCertificateAuth, CompiledApiKeys,
    CompiledUsers, ExternalAuth, ExternalGrpc, ExternalHttp, ExternalProtocol, ForwardBody,
    IssuerKeys, JwtAuth, JwtIssuer, MOST_API_KEYS, MOST_CERTIFICATE_NAMES, MOST_ISSUERS, RuleAuth,
    RuleMethod, Upstream, certificate_name_fault, external_problems, is_key_header, is_realm,
    set_aside_shared,
};
use edgerush_jwt::KeySet;
use edgerush_planes::auth_policy::{
    AuthPolicy, AuthPolicyApiKey, AuthPolicyBasic, AuthPolicyClientCertificate, AuthPolicyExternal,
    AuthPolicyJwt, AuthPolicyJwtIssuers, AuthPolicySpec,
};
use edgerush_planes::credentials;
use k8s_openapi::api::core::v1::Secret;
use std::cell::RefCell;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// The condition on an object an AuthPolicy that applies targets, as GEP-713 has a policy
/// say so on its target, so that `kubectl describe` shows it (04 §6).
pub const AUTH_AFFECTED: &str = "gateway.edgerush.dev/AuthPolicyAffected";

/// The most ancestors a policy's status holds, as its CRD has it.
const MOST_ANCESTORS: usize = 16;

/// The fewest characters an API key may be.
const SHORTEST_KEY: usize = 16;

/// The most characters an API key may be: the most a data plane reads of one a request
/// brings (03 §5).
const LONGEST_KEY: usize = 256;

/// What a policy asks, judged alone.
#[derive(Debug, Default)]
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
    /// What its Secret holds, where it asks an API key or a user and its Secret is looked
    /// at: by translation, never by the webhook.
    credentials: Option<Credentials>,
    /// Whether it asks a client certificate and lists no names, taking any its port
    /// verifies: said in its status.
    any_certificate: bool,
    /// Whether it asks an external service, so that its status says whether the service's
    /// `backendRef` resolves.
    external: bool,
    /// The upstream its external service is, by name, where its `backendRef` resolves:
    /// written into the config where the policy applies.
    upstream: Option<(String, Upstream)>,
    /// Why its external service's `backendRef` does not resolve, where it does not.
    unresolved: Option<RefProblem>,
}

/// What an AuthPolicy's external service is reached through, as a route's backend is: the
/// cluster, the data plane's settings, the BackendTLSPolicies chosen, and what keeps a
/// Service's protection from being read. The webhook, judging a policy alone, has none.
pub(crate) struct Reaching<'a> {
    pub(crate) cluster: &'a Indexed<'a>,
    pub(crate) plane: &'a Plane,
    pub(crate) policies: &'a Policies<'a>,
    pub(crate) unprotected: &'a Unprotected,
}

/// What a policy's Secret of credentials holds, read.
#[derive(Debug)]
struct Credentials {
    /// Which kind of set it is.
    held: Held,
    /// The Secret, `<namespace>/<name>`: the set's name in the config.
    secret: String,
    /// The set as the data plane reads it, and how many it holds; or why the Secret cannot
    /// be used.
    read: Result<(String, usize), String>,
}

/// Which kind of set a Secret of credentials holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// API keys, by their callers' names.
    ApiKeys,
    /// Users, by basic authentication.
    Users,
}

impl Held {
    /// What it holds, as said.
    fn said(self) -> &'static str {
        match self {
            Self::ApiKeys => "keys",
            Self::Users => "users",
        }
    }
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
            Some(why) => Some(invalidated(self.asked.auth.as_ref(), why.clone())),
            None => self.asked.auth.clone(),
        }
    }
}

/// What a rule carries whose policy would have asked `auth`, and cannot be served for `why`:
/// nothing that can pass, and the header it takes API keys in, if it takes any.
fn invalidated(auth: Option<&RuleAuth>, why: String) -> RuleAuth {
    match auth {
        Some(auth) => auth.invalidated(why),
        None => RuleAuth::invalid(why),
    }
}

/// A target's key: its group, kind, namespace, name and section.
pub(crate) type Key = (String, String, String, String, Option<String>);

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
    /// Of each policy asking a client certificate, the ports it applies to a rule on that
    /// validate no clients, so that every request there is refused, as rules are
    /// translated: said in its status.
    unvalidated: RefCell<BTreeMap<usize, BTreeSet<u16>>>,
    /// What two of the sets of the policies applied both hold, set aside in each, once
    /// [`Auth::sets`] has written them.
    clashes: RefCell<Vec<Clash>>,
    /// Each Secret a policy names, said with the policies that name it.
    secrets_said: BTreeMap<String, String>,
}

impl Auth {
    /// Every AuthPolicy of `cluster`, judged, oldest first, then by namespace and name: what
    /// each asks, which targets it holds, and the ancestors of this data plane it reaches,
    /// its Gateway, `gateway`, where a target is that Gateway or a route of `routes`
    /// attached to it, or a rule of one, and each Ingress of `claimed`, those of the data
    /// plane's class, that it targets. What keeps one from applying is said in `report`.
    pub(crate) fn of(
        reaching: &Reaching<'_>,
        gateway: Option<&GatewayOutcome>,
        routes: &[&RouteOutcome],
        claimed: &[Object],
        report: &mut Vec<Finding>,
    ) -> Self {
        let cluster = reaching.cluster;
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
        let reachable = Reachable::of(gateway, routes.iter().copied(), claimed);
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
                        // Its own already, where it names one target twice, which its CRD
                        // refuses.
                        std::collections::btree_map::Entry::Occupied(held) if *held.get() == at => {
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
                if let Some(reached) = reachable.reached(&target, &in_namespace)
                    && !ancestors.contains(reached)
                {
                    ancestors.push(reached.clone());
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
            let asked = asked(
                &object,
                &policy.spec,
                &cluster.fetched,
                &cluster.key_fetch,
                Some(&cluster.secret),
                Some(reaching),
            );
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
                if let Some(Credentials {
                    held,
                    secret,
                    read: Ok((_, 0)),
                }) = &asked.credentials
                {
                    say(Problem::AuthCredentialsNone {
                        secret: secret.clone(),
                        what: held.said(),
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
        let mut naming: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for judged in &auth.judged {
            if let Some(credentials) = &judged.asked.credentials {
                let by = naming.entry(&credentials.secret).or_default();
                by.push(judged.object.to_string());
            }
        }
        auth.secrets_said = naming
            .into_iter()
            .map(|(secret, by)| {
                let said = format!("Secret {secret} ({})", by.join(", "));
                (secret.to_owned(), said)
            })
            .collect();
        auth
    }

    /// What a rule of a route of the Gateway API, served at `place`, asks: the policy that
    /// holds the rule, else the route, else the data plane's Gateway; none where none does,
    /// or the one that does says `anonymous`. `unvalidated` is the rule's port where that
    /// validates no clients and the rule asks its requests: a policy asking a client
    /// certificate refuses every request there, and says so.
    pub(crate) fn of_rule(&self, place: &Place<'_>, unvalidated: &[u16]) -> Option<RuleAuth> {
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
        self.most_specific(&[rule, on_route(None), self.on_gateway()], unvalidated)
    }

    /// What a rule of an Ingress `ingress` asks: the policy that holds the Ingress, else the
    /// data plane's Gateway, which covers the Ingresses it serves too. `unvalidated` are the
    /// ports it is served and asked on that validate no clients, as [`Auth::of_rule`]'s.
    pub(crate) fn of_ingress(&self, ingress: &Object, unvalidated: &[u16]) -> Option<RuleAuth> {
        let own = self.holder(
            INGRESS_GROUP,
            "Ingress",
            &ingress.namespace,
            &ingress.name,
            None,
        );
        self.most_specific(&[own, self.on_gateway()], unvalidated)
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

    /// The upstreams of the external services of the policies that apply to some rule and
    /// can be served, by name: written into the config beside the routes' (04 §4).
    pub(crate) fn upstreams(&self) -> BTreeMap<String, Upstream> {
        self.applied
            .borrow()
            .iter()
            .map(|&at| &self.judged[at])
            .filter(|judged| judged.unimplementable.is_none() && judged.asked.invalid.is_none())
            .filter_map(|judged| judged.asked.upstream.clone())
            .collect()
    }

    /// The sets of API keys and of users the rules translated take, by their names in the
    /// config, their Secrets': those of each policy that applies to one and can be served,
    /// what two of them hold set aside in each, as the data plane would (03 §5), and said in
    /// `report` on each policy naming one, and later in its status. Once every rule is
    /// translated.
    pub(crate) fn sets(
        &self,
        report: &mut Vec<Finding>,
    ) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
        let (mut api_keys, mut users) = (BTreeMap::new(), BTreeMap::new());
        let applied = self.applied.borrow();
        let served = applied
            .iter()
            .map(|&at| &self.judged[at])
            .filter(|judged| judged.unimplementable.is_none() && judged.asked.invalid.is_none());
        for judged in served {
            let Some(Credentials {
                held,
                secret,
                read: Ok((text, _)),
            }) = &judged.asked.credentials
            else {
                continue;
            };
            let sets = match held {
                Held::ApiKeys => &mut api_keys,
                Held::Users => &mut users,
            };
            sets.insert(secret.clone(), text.clone());
        }
        let clashes = set_aside_shared(&mut api_keys, &mut users);
        for judged in &self.judged {
            let Some(credentials) = &judged.asked.credentials else {
                continue;
            };
            for said in self.set_aside_from(&clashes, &credentials.secret) {
                report.push(Finding {
                    object: judged.object.clone(),
                    problem: Problem::AuthSetAside(said),
                });
            }
        }
        *self.clashes.borrow_mut() = clashes;
        (api_keys, users)
    }

    /// What of `clashes` is set aside from the set of the Secret `secret`, each said as its
    /// policy's status says it: with the other Secrets that hold it, and the policies that
    /// name them.
    fn set_aside_from(&self, clashes: &[Clash], secret: &str) -> Vec<String> {
        let mut said = Vec::new();
        for clash in clashes {
            match clash {
                Clash::Caller { name, sets } | Clash::User { name, sets }
                    if sets.iter().any(|set| set == secret) =>
                {
                    let others: Vec<String> = sets
                        .iter()
                        .filter(|set| *set != secret)
                        .map(|set| self.secret_said(set))
                        .collect();
                    let (who, refused) = match clash {
                        Clash::Caller { .. } => ("caller", ", all its keys refused"),
                        _ => ("user", ""),
                    };
                    said.push(format!(
                        "the {who} `{name}` is in {} too: set aside in {}{refused}",
                        listed(&others),
                        in_each(others.len())
                    ));
                }
                Clash::Key { holders } => {
                    let Some((_, caller)) = holders.iter().find(|(set, _)| set == secret) else {
                        continue;
                    };
                    let others: Vec<String> = holders
                        .iter()
                        .filter(|(set, _)| set != secret)
                        .map(|(set, other)| format!("`{other}`'s in {}", self.secret_said(set)))
                        .collect();
                    said.push(format!(
                        "a key of the caller `{caller}` is {} too: that key set aside in {}, \
                         `{caller}`'s other keys served",
                        listed(&others),
                        in_each(others.len())
                    ));
                }
                _ => {}
            }
        }
        said
    }

    /// The Secret `set`, a policy's, said with the policies that name it.
    fn secret_said(&self, set: &str) -> String {
        let said = self.secrets_said.get(set).cloned();
        said.unwrap_or_else(|| format!("Secret {set}"))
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
        // The policies that hold each object, or a section of it.
        let mut holders: BTreeMap<(&str, &str, &str), BTreeSet<usize>> = BTreeMap::new();
        for (at, judged) in self.judged.iter().enumerate() {
            for (target, _, came_to) in &judged.targets {
                if matches!(came_to, CameTo::Holds) && target.group == GATEWAY_GROUP {
                    let of = (target.kind.as_str(), judged.object.namespace.as_str());
                    let holding = holders.entry((of.0, of.1, &target.name)).or_default();
                    holding.insert(at);
                }
            }
        }
        let holding = |object: &Object| -> Vec<String> {
            holders
                .get(&(object.kind, object.namespace.as_str(), object.name.as_str()))
                .into_iter()
                .flatten()
                .map(|&at| self.judged[at].object.to_string())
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
                let mut accepted = accepted(judged);
                if accepted.status {
                    accepted.message = self.certificate_notes(at, judged).join("; ");
                }
                let mut conditions = vec![accepted];
                if let Some(problem) = &judged.asked.unresolved {
                    conditions.push(unresolved_service(problem));
                } else if judged.asked.jwt {
                    conditions.push(resolved(&judged.asked));
                } else if let Some(credentials) = &judged.asked.credentials {
                    let set_aside =
                        self.set_aside_from(&self.clashes.borrow(), &credentials.secret);
                    conditions.push(resolved_credentials(credentials, set_aside));
                } else if judged.asked.external {
                    conditions.push(Condition::new(
                        "ResolvedRefs",
                        true,
                        "ResolvedRefs",
                        String::new(),
                    ));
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

    /// What the status of `judged`, at `at`, says of the client certificate it asks, if it
    /// asks one: that it takes any its port verifies, where it lists no names, and each port
    /// it applies to a rule on that validates no clients, every request there refused.
    fn certificate_notes(&self, at: usize, judged: &Judged) -> Vec<String> {
        let mut notes = Vec::new();
        if judged.asked.any_certificate {
            notes.push("takes any certificate its port verifies".to_owned());
        }
        let on = match &self.gateway {
            Some(gateway) => format!(" of {gateway}"),
            None => String::new(),
        };
        if let Some(ports) = self.unvalidated.borrow().get(&at) {
            notes.extend(ports.iter().map(|port| {
                format!("refuses every request on port {port}{on}, which validates no clients")
            }));
        }
        notes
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
    /// first's, each other one said to be replaced by it; and, where it asks a client
    /// certificate, each of `unvalidated`, ports that validate no clients, said of it.
    fn most_specific(&self, levels: &[Option<usize>], unvalidated: &[u16]) -> Option<RuleAuth> {
        let mut held = levels.iter().flatten().copied();
        let applies = held.next()?;
        let asks_certificate = self.judged[applies]
            .rule_auth()
            .is_some_and(|auth| auth.client_certificate.is_some());
        if asks_certificate && !unvalidated.is_empty() {
            self.unvalidated
                .borrow_mut()
                .entry(applies)
                .or_default()
                .extend(unvalidated);
        }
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
pub(crate) fn key(target: &Target, namespace: &str) -> Key {
    (
        target.group.clone(),
        target.kind.clone(),
        namespace.to_owned(),
        target.name.clone(),
        target.section.clone(),
    )
}

/// What of this data plane's a policy's target can reach, by kind, namespace and name.
pub(crate) struct Reachable<'a> {
    /// The data plane's Gateway, where it is one.
    gateway: Option<&'a Object>,
    /// The ListenerSets attached to it, and the routes.
    attached: BTreeSet<(&'a str, &'a str, &'a str)>,
    /// The Ingresses of the data plane's class.
    claimed: BTreeMap<(&'a str, &'a str), &'a Object>,
}

impl<'a> Reachable<'a> {
    /// Of `gateway`, the ListenerSets attached to it and those of `routes` that are; and
    /// the Ingresses `claimed`.
    pub(crate) fn of(
        gateway: Option<&'a GatewayOutcome>,
        routes: impl IntoIterator<Item = &'a RouteOutcome>,
        claimed: &'a [Object],
    ) -> Self {
        let key = |object: &'a Object| {
            let (namespace, name) = (object.namespace.as_str(), object.name.as_str());
            (object.kind, namespace, name)
        };
        let sets = gateway.into_iter().flat_map(|gateway| &gateway.sets);
        let routes = routes
            .into_iter()
            .filter(|route| route.parents.iter().any(|p| p.attached.is_ok()));
        Self {
            gateway: gateway.map(|gateway| &gateway.gateway),
            attached: sets
                .filter(|set| set.attached)
                .map(|set| key(&set.set))
                .chain(routes.map(|route| key(&route.route)))
                .collect(),
            claimed: claimed
                .iter()
                .map(|ingress| ((ingress.namespace.as_str(), ingress.name.as_str()), ingress))
                .collect(),
        }
    }

    /// The ancestor of this data plane `target`, of a policy of `namespace`, reaches, if it
    /// reaches one: its Gateway, where the target is that Gateway or a listener of it, a
    /// ListenerSet attached to it or one of its, or a route attached to it, or a rule of
    /// one; or an Ingress.
    pub(crate) fn reached(&self, target: &Target, namespace: &str) -> Option<&'a Object> {
        let (kind, name) = (target.kind.as_str(), target.name.as_str());
        match (target.group.as_str(), kind) {
            (GATEWAY_GROUP, "Gateway") => self
                .gateway
                .filter(|gateway| gateway.namespace == namespace && gateway.name == name),
            (GATEWAY_GROUP, "ListenerSet" | "HTTPRoute" | "GRPCRoute") => self
                .gateway
                .filter(|_| self.attached.contains(&(kind, namespace, name))),
            (INGRESS_GROUP, "Ingress") => self.claimed.get(&(namespace, name)).copied(),
            _ => None,
        }
    }
}

/// Why `policy` cannot be implemented on this data plane, if it cannot, as
/// [`full_elsewhere`] says it.
fn unimplementable(policy: &AuthPolicy, ancestors: &[Object]) -> Option<String> {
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
    full_elsewhere(namespace(&policy.metadata), held, ancestors)
}

/// Why a policy of `in_namespace` cannot be implemented on this data plane, if it cannot: its
/// status `held` as many ancestors as it can, each its controller and its kind, namespace and
/// name, none of them one of `ancestors`, those it reaches here, as this controller's, so
/// that it may not add its own (GEP-713).
pub(crate) fn full_elsewhere<'a>(
    in_namespace: &str,
    mut held: impl ExactSizeIterator<Item = (&'a str, (Option<&'a str>, Option<&'a str>, &'a str))>,
    ancestors: &[Object],
) -> Option<String> {
    if ancestors.is_empty() {
        return None;
    }
    let count = held.len();
    let ours = held.any(|(controller, (kind, namespace, name))| {
        controller == GATEWAY_CONTROLLER
            && ancestors.iter().any(|reached| {
                // An IngressClass is of no namespace, so its entry names none.
                let is_in = if reached.namespace.is_empty() {
                    namespace.unwrap_or_default()
                } else {
                    namespace.unwrap_or(in_namespace)
                };
                kind.unwrap_or("Gateway") == reached.kind
                    && is_in == reached.namespace
                    && name == reached.name
            })
    });
    (!ours && count >= MOST_ANCESTORS).then(|| {
        let named: Vec<String> = ancestors.iter().map(ToString::to_string).collect();
        format!(
            "its status holds {MOST_ANCESTORS} ancestors already, none of them {}, so it \
             cannot be implemented there",
            named.join(" or ")
        )
    })
}

/// What `spec`, of the policy `object`, asks, judged alone, its fetched key sets as
/// `fetched` holds them: its issuers named for the config as `<namespace>/<name>/<position>`;
/// its Secret of API keys or users read from `secrets`, where they are looked at, and named
/// as `<namespace>/<name>`.
fn asked(
    object: &Object,
    spec: &AuthPolicySpec,
    fetched: &BTreeMap<String, FetchedKeys>,
    platform: &KeyFetch,
    secrets: Option<&ByName<'_, Secret>>,
    reaching: Option<&Reaching<'_>>,
) -> Asked {
    let key_header = spec.api_key.as_ref().map(|asked| asked.header.as_str());
    let invalid = |why: &str| Asked {
        auth: Some(RuleAuth::invalid(why.to_owned()).keyed_in(key_header)),
        invalid: Some(why.to_owned()),
        ..Asked::default()
    };
    // Its CRD has it say `anonymous` alone, or any of a client certificate, one method and an
    // external service; a policy that says none never opens anything.
    let methods = [
        ("jwt", spec.jwt.is_some()),
        ("apiKey", spec.api_key.is_some()),
        ("basic", spec.basic.is_some()),
    ];
    let said: Vec<&str> = methods
        .iter()
        .filter(|(_, says)| *says)
        .map(|(name, _)| *name)
        .collect();
    let certificate = spec.client_certificate.as_ref();
    if spec.anonymous.is_some() {
        let beside: Vec<&str> = said
            .iter()
            .copied()
            .chain(certificate.map(|_| "clientCertificate"))
            .chain(spec.external.as_ref().map(|_| "external"))
            .collect();
        if beside.is_empty() {
            // Anonymous: nothing asked.
            return Asked::default();
        }
        return invalid(&format!(
            "it says anonymous beside {}, where anonymous stands alone",
            beside.join(" and ")
        ));
    }
    if said.is_empty() && certificate.is_none() && spec.external.is_none() {
        return invalid(
            "it says none of jwt, apiKey, basic, clientCertificate, external and anonymous",
        );
    }
    if said.len() > 1 {
        return invalid(&format!(
            "it says {}, where a policy says one of them",
            said.join(" and ")
        ));
    }
    let asked = if let Some(api_key) = &spec.api_key {
        api_key_asked(object, api_key, secrets)
    } else if let Some(basic) = &spec.basic {
        basic_asked(object, basic, secrets)
    } else if let Some(jwt) = &spec.jwt {
        jwt_asked(object, jwt, fetched, platform)
    } else {
        Asked::default()
    };
    let asked = match certificate {
        Some(certificate) => certificate_asked(asked, certificate),
        None => asked,
    };
    match &spec.external {
        Some(external) => external_asked(object, asked, external, reaching),
        None => asked,
    }
}

/// What a policy, `object`, asking `external` beside what `asked` holds, asks: its service
/// asked last, as its rules' `external` (07 §1), the upstream reached from its
/// `backendRef` as a route's backend is, through `reaching` (none for the webhook, which
/// judges the fields alone), a ReferenceGrant from AuthPolicies letting it reach another
/// namespace's Service; over gRPC, spoken to in HTTP/2. What the data plane would refuse
/// of its fields, or a `backendRef` that does not resolve, makes it one that cannot be
/// served, failing closed.
fn external_asked(
    object: &Object,
    mut asked: Asked,
    external: &AuthPolicyExternal,
    reaching: Option<&Reaching<'_>>,
) -> Asked {
    asked.external = true;
    if asked.invalid.is_some() {
        return asked;
    }
    let fail = |mut asked: Asked, why: String| {
        asked.auth = Some(invalidated(asked.auth.as_ref(), why.clone()));
        asked.invalid = Some(why);
        asked
    };
    let protocol = match external.protocol.as_str() {
        "HTTP" => ExternalProtocol::Http,
        "GRPC" => ExternalProtocol::Grpc,
        other => {
            return fail(
                asked,
                format!("its external protocol is {other}, neither HTTP nor GRPC"),
            );
        }
    };
    let Ok(max_size) = u32::try_from(
        external
            .forward_body
            .as_ref()
            .and_then(|body| body.max_size)
            .unwrap_or_default(),
    ) else {
        return fail(
            asked,
            "its external forwardBody.maxSize is below 0".to_owned(),
        );
    };
    let Ok(timeout_ms) = external.timeout_ms.map(u64::try_from).transpose() else {
        return fail(asked, "its external timeoutMs is below 0".to_owned());
    };
    let http = external.http.clone().unwrap_or_default();
    let grpc = external.grpc.clone().unwrap_or_default();
    // The settings of the protocol it is asked over, as the CRD's rules have them given.
    let mut written = ExternalAuth {
        upstream: String::new(),
        protocol,
        timeout_ms,
        http: (protocol == ExternalProtocol::Http).then(|| ExternalHttp {
            path: http.path,
            allowed_headers: http.allowed_headers.unwrap_or_default(),
            allowed_response_headers: http.allowed_response_headers.unwrap_or_default(),
        }),
        grpc: (protocol == ExternalProtocol::Grpc).then(|| ExternalGrpc {
            allowed_headers: grpc.allowed_headers.unwrap_or_default(),
        }),
        forward_body: (max_size > 0).then_some(ForwardBody { max_size }),
    };
    if let Some(problem) = external_problems(&written).first() {
        return fail(asked, format!("its external service: {problem}"));
    }
    if let Some(reaching) = reaching {
        let backend = &external.backend_ref;
        let reference = Reference {
            group: &backend.group,
            kind: &backend.kind,
            name: &backend.name,
            namespace: backend.namespace.as_deref(),
            port: backend.port,
        };
        let calls = match protocol {
            ExternalProtocol::Http => Calls::Http,
            ExternalProtocol::Grpc => Calls::Grpc,
        };
        match service_backend(
            &reference,
            (EDGERUSH_GROUP, object.kind, &object.namespace),
            calls,
            reaching.plane,
            reaching.cluster,
            reaching.policies,
            reaching.unprotected,
        ) {
            Ok((name, upstream)) => {
                written.upstream.clone_from(&name);
                asked.upstream = Some((name, upstream));
            }
            Err(problem) => {
                let why = format!("its external service cannot be reached: {}", problem.why);
                // A BackendTLSPolicy whose TLS cannot be had resolves, and fails closed: its
                // own status says why.
                if problem.reason != RefReason::FailedClosed {
                    asked.unresolved = Some(problem);
                }
                return fail(asked, why);
            }
        }
    }
    let mut auth = asked.auth.take().unwrap_or(RuleAuth {
        client_certificate: None,
        method: None,
        external: None,
    });
    auth.external = Some(written);
    asked.auth = Some(auth);
    asked
}

/// The group of EdgeRush's own kinds: what a ReferenceGrant names to let an AuthPolicy
/// reach another namespace's Service.
const EDGERUSH_GROUP: &str = "gateway.edgerush.dev";

/// A policy's `ResolvedRefs` where its external service's `backendRef` does not resolve:
/// false, with Gateway API's reason for why, as a route's backend says it.
fn unresolved_service(problem: &RefProblem) -> Condition {
    let reason = match problem.reason {
        RefReason::NotPermitted => "RefNotPermitted",
        RefReason::InvalidKind => "InvalidKind",
        RefReason::NotFound | RefReason::FailedClosed => "BackendNotFound",
        RefReason::UnsupportedProtocol => "UnsupportedProtocol",
        RefReason::Unsupported => "UnsupportedValue",
    };
    Condition::new("ResolvedRefs", false, reason, problem.why.clone())
}

/// What a policy, `object`, asking a token as `jwt` says asks: its issuers named for the
/// config as `<namespace>/<name>/<position>`, their keys fetched as `fetched` holds them,
/// where the platform permits as `platform` says.
fn jwt_asked(
    object: &Object,
    jwt: &AuthPolicyJwt,
    fetched: &BTreeMap<String, FetchedKeys>,
    platform: &KeyFetch,
) -> Asked {
    let invalid = |why: &str| Asked {
        auth: Some(RuleAuth::invalid(why.to_owned())),
        invalid: Some(why.to_owned()),
        ..Asked::default()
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
        auth: Some(RuleAuth::method(RuleMethod::Jwt(JwtAuth {
            issuers: issuers.iter().map(|(name, _)| name.clone()).collect(),
            forward_token: jwt.forward_token.unwrap_or(false),
        }))),
        issuers,
        unusable,
        unavailable,
        not_permitted,
        stale,
        invalid: None,
        jwt: true,
        ..Asked::default()
    }
}

/// What a policy asking `asked` beside a client certificate, `certificate`, asks: the
/// certificate, checked first, of a name it lists; nothing that can pass where what it asks
/// beside cannot be served, or a name it lists cannot be one. Its CRD has each name one; one
/// that came otherwise would have the data plane refuse the whole config.
fn certificate_asked(asked: Asked, certificate: &AuthPolicyClientCertificate) -> Asked {
    if asked.invalid.is_some() {
        return asked;
    }
    let invalid = |why: String| Asked {
        auth: Some(invalidated(asked.auth.as_ref(), why.clone())),
        invalid: Some(why),
        ..Asked::default()
    };
    let names = match &certificate.subject_alt_names {
        None => None,
        Some(listed) => {
            if listed.is_empty() || listed.len() > MOST_CERTIFICATE_NAMES {
                return invalid(format!(
                    "its client certificate lists {} names, where it lists 1 to {MOST_CERTIFICATE_NAMES}, or none for any",
                    listed.len()
                ));
            }
            let mut names = Vec::with_capacity(listed.len());
            for entry in listed {
                let name = match (entry.r#type.as_str(), &entry.hostname, &entry.uri) {
                    ("Hostname", Some(hostname), None) => {
                        CertificateName::Hostname(hostname.clone())
                    }
                    ("URI", None, Some(uri)) => CertificateName::Uri(uri.clone()),
                    ("URIPrefix", None, Some(uri)) => CertificateName::UriPrefix(uri.clone()),
                    (kind, ..) => {
                        return invalid(format!(
                            "a name of its client certificate's of type {kind} says other than a hostname for a Hostname, or a uri for a URI or a URIPrefix"
                        ));
                    }
                };
                if let Some(why) = certificate_name_fault(&name) {
                    let text = entry.hostname.as_deref().or(entry.uri.as_deref());
                    return invalid(format!(
                        "its client certificate's name {} cannot be one: {why}",
                        text.unwrap_or_default()
                    ));
                }
                names.push(name);
            }
            Some(names)
        }
    };
    let any_certificate = names.is_none();
    Asked {
        auth: Some(RuleAuth {
            client_certificate: Some(ClientCertificateAuth { names }),
            method: asked.auth.and_then(|auth| auth.method),
            external: None,
        }),
        any_certificate,
        ..asked
    }
}

/// What a policy, `object`, asking an API key as `api_key` says asks: its Secret read from
/// `secrets`, where they are looked at. Its CRD has the header a field name and never
/// `Authorization`; one that came otherwise would have the data plane refuse the whole
/// config.
fn api_key_asked(
    object: &Object,
    api_key: &AuthPolicyApiKey,
    secrets: Option<&ByName<'_, Secret>>,
) -> Asked {
    let name = &api_key.secret_ref.name;
    let credentials = secrets.map(|secrets| Credentials {
        held: Held::ApiKeys,
        secret: format!("{}/{name}", object.namespace),
        read: read_api_keys(secrets, &object.namespace, name),
    });
    let refused = (!is_key_header(&api_key.header)).then(|| {
        format!(
            "its header {} is not a field name, or is Authorization",
            api_key.header
        )
    });
    credentials_asked(
        RuleAuth::method(RuleMethod::ApiKey(ApiKeyAuth {
            keys: format!("{}/{name}", object.namespace),
            header: api_key.header.to_ascii_lowercase(),
            forward_key: api_key.forward_key.unwrap_or(false),
        })),
        refused,
        credentials,
    )
}

/// What a policy, `object`, asking a user as `basic` says asks: its Secret read from
/// `secrets`, where they are looked at. Its CRD has the realm one a challenge can say; one
/// that came otherwise would have the data plane refuse the whole config.
fn basic_asked(
    object: &Object,
    basic: &AuthPolicyBasic,
    secrets: Option<&ByName<'_, Secret>>,
) -> Asked {
    let name = &basic.secret_ref.name;
    let credentials = secrets.map(|secrets| Credentials {
        held: Held::Users,
        secret: format!("{}/{name}", object.namespace),
        read: read_users(secrets, &object.namespace, name),
    });
    let refused = (!is_realm(&basic.realm)).then(|| {
        "its realm is not 1 to 128 characters of visible ASCII and spaces, neither a double \
         quote nor a backslash"
            .to_owned()
    });
    credentials_asked(
        RuleAuth::method(RuleMethod::Basic(BasicAuth {
            users: format!("{}/{name}", object.namespace),
            realm: basic.realm.clone(),
            forward_credentials: basic.forward_credentials.unwrap_or(false),
        })),
        refused,
        credentials,
    )
}

/// What a policy asking `auth` of a Secret's `credentials` asks: nothing that can pass where
/// it is `refused` or its Secret cannot be used, said in that order.
fn credentials_asked(
    auth: RuleAuth,
    refused: Option<String>,
    credentials: Option<Credentials>,
) -> Asked {
    let unusable = credentials
        .as_ref()
        .and_then(|credentials| credentials.read.as_ref().err().cloned());
    match refused.or(unusable) {
        Some(why) => Asked {
            auth: Some(auth.invalidated(why.clone())),
            invalid: Some(why),
            credentials,
            ..Asked::default()
        },
        None => Asked {
            auth: Some(auth),
            credentials,
            ..Asked::default()
        },
    }
}

/// The data of the Secret `name` of `namespace` of `secrets`, key by key, `stringData`
/// written over `data` as the API server does when it stores one; or why it cannot be used:
/// it is not there, or not labelled as holding `kind`.
fn credentials_data<'a>(
    secrets: &ByName<'a, Secret>,
    namespace: &str,
    name: &str,
    kind: &str,
) -> Result<BTreeMap<&'a str, &'a [u8]>, String> {
    let secret = secrets
        .get(namespace, name)
        .ok_or_else(|| format!("Secret {namespace}/{name} does not exist"))?;
    let label = secret
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(credentials::LABEL));
    match label {
        Some(label) if label == kind => {}
        Some(label) => {
            return Err(format!(
                "Secret {namespace}/{name} is labelled {}: {label}, not {kind}",
                credentials::LABEL
            ));
        }
        None => {
            return Err(format!(
                "Secret {namespace}/{name} is not labelled {}: {kind}",
                credentials::LABEL
            ));
        }
    }
    let mut data: BTreeMap<&str, &[u8]> = secret
        .data
        .iter()
        .flatten()
        .map(|(key, value)| (key.as_str(), value.0.as_slice()))
        .collect();
    data.extend(
        secret
            .string_data
            .iter()
            .flatten()
            .map(|(key, value)| (key.as_str(), value.as_bytes())),
    );
    Ok(data)
}

/// The set of API keys the Secret `name` of `namespace` holds, as the data plane reads it,
/// and how many keys: each data key a caller's name, its value the caller's keys, a line
/// each, split at LF, a CR before it dropped and blank lines skipped; each key 16 to 256
/// characters of visible ASCII, sent as its SHA-256 alone. Or why the Secret cannot be
/// used, naming a caller and never a key.
fn read_api_keys(
    secrets: &ByName<'_, Secret>,
    namespace: &str,
    name: &str,
) -> Result<(String, usize), String> {
    let data = credentials_data(secrets, namespace, name, credentials::API_KEYS)?;
    let said = format!("Secret {namespace}/{name}");
    let mut text = String::new();
    // Each key's SHA-256, and its caller.
    let mut held: BTreeMap<[u8; 32], &str> = BTreeMap::new();
    for (caller, value) in data {
        let mut any = false;
        for (at, line) in value.split(|byte| *byte == b'\n').enumerate() {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                continue;
            }
            if !(SHORTEST_KEY..=LONGEST_KEY).contains(&line.len())
                || !line.iter().all(u8::is_ascii_graphic)
            {
                return Err(format!(
                    "{said}: line {} of the caller `{caller}` is not a key of {SHORTEST_KEY} to \
                     {LONGEST_KEY} characters of visible ASCII",
                    at + 1
                ));
            }
            any = true;
            let digest = boring::sha::sha256(line);
            match held.entry(digest) {
                Entry::Occupied(first) if *first.get() != caller => {
                    return Err(format!(
                        "{said}: one key is both `{}`'s and `{caller}`'s",
                        first.get()
                    ));
                }
                Entry::Occupied(_) => {}
                Entry::Vacant(free) => {
                    free.insert(caller);
                }
            }
            text.push_str(caller);
            text.push(':');
            for byte in digest {
                // Writing to a String does not fail.
                let _ = write!(text, "{byte:02x}");
            }
            text.push('\n');
        }
        if !any {
            return Err(format!("{said}: the caller `{caller}` holds no key"));
        }
    }
    if held.len() > MOST_API_KEYS {
        return Err(format!(
            "{said} holds {} keys, more than the {MOST_API_KEYS} a set may",
            held.len()
        ));
    }
    // Read as the data plane reads it, so that one it would refuse is never sent.
    CompiledApiKeys::parse(&text).map_err(|error| format!("{said}: {error}"))?;
    Ok((text, held.len()))
}

/// The set of users the Secret `name` of `namespace` holds under its data key `auth`, as
/// the data plane reads it, and how many: htpasswd's lines, read by the data plane's own
/// code. Or why the Secret cannot be used, naming a line and a user, never a hash.
fn read_users(
    secrets: &ByName<'_, Secret>,
    namespace: &str,
    name: &str,
) -> Result<(String, usize), String> {
    let data = credentials_data(secrets, namespace, name, credentials::USERS)?;
    let said = format!("Secret {namespace}/{name}");
    let value = data
        .get(credentials::USERS_KEY)
        .ok_or_else(|| format!("{said} has no {}", credentials::USERS_KEY))?;
    let text = std::str::from_utf8(value)
        .map_err(|_| format!("{said}: its {} is not UTF-8", credentials::USERS_KEY))?;
    let users = CompiledUsers::parse(text).map_err(|error| format!("{said}: {error}"))?;
    Ok((text.to_owned(), users.len()))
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
/// (04 §3): it says more than one of `jwt`, `apiKey`, `basic` and `anonymous`, or none; an
/// API key's header is not a field name, or is `Authorization`; a realm cannot be said; or
/// an issuer of it cannot be served, or may not be fetched from where it says, each said. A
/// key set fetched from a `uri` is not fetched here, and not judged; nor is a Secret looked
/// at. None where it can.
#[must_use]
pub fn auth_policy_refused_alone(spec: &AuthPolicySpec, platform: &KeyFetch) -> Option<String> {
    let object = Object {
        kind: "AuthPolicy",
        namespace: String::new(),
        name: String::new(),
    };
    let asked = asked(&object, spec, &BTreeMap::new(), platform, None, None);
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

/// A policy's `ResolvedRefs`, of one that asks an API key or a user: false
/// `InvalidCredentials`, ours, naming its Secret and why it cannot be used, never a key; else
/// true, naming what of its Secret is `set_aside`, and saying where it holds none.
fn resolved_credentials(credentials: &Credentials, mut set_aside: Vec<String>) -> Condition {
    match &credentials.read {
        Err(why) => Condition::new("ResolvedRefs", false, "InvalidCredentials", why.clone()),
        Ok((_, held)) => {
            if *held == 0 {
                set_aside.push(format!(
                    "Secret {} holds no {}: every request is answered 401",
                    credentials.secret,
                    credentials.held.said()
                ));
            }
            Condition::new("ResolvedRefs", true, "ResolvedRefs", set_aside.join("; "))
        }
    }
}

/// Names written as a list: `a` and `b`, or `a`, `b` and `c`.
fn listed(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// Where a set aside thing is: in both, beside one other, else in each.
fn in_each(others: usize) -> &'static str {
    if others == 1 { "both" } else { "each" }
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
