//! What the status of each Gateway API object translated is to say (04 §6): the data
//! plane's Gateway's, each of its listeners', and each HTTPRoute's for each of its parents
//! that is that Gateway. Each condition without its times, which the controller keeps as it
//! writes them, and without `Programmed`, which the data plane's acks say: only whether
//! there is anything to program, and the `Programmed` of what is not.

use crate::gateway::{GatewayOutcome, ListenerOutcome, ListenerProblem};
use crate::http_route::{NotAttached, ParentOutcome, RouteOutcome};
use crate::{Finding, Object, Problem, RefProblem, RefReason};
use edgerush_config::ClientValidationMode;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// A condition, as status says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    /// Its type: `Accepted`, `ResolvedRefs`.
    pub kind: &'static str,
    /// Whether it holds.
    pub status: bool,
    /// Why, in a word of the spec's.
    pub reason: &'static str,
    /// Why, for a reader.
    pub message: String,
}

impl Condition {
    pub(crate) fn new(
        kind: &'static str,
        status: bool,
        reason: &'static str,
        message: String,
    ) -> Self {
        Self {
            kind,
            status,
            reason,
            message,
        }
    }
}

impl fmt::Display for Condition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = if self.status { "True" } else { "False" };
        write!(f, "{}={status}/{}", self.kind, self.reason)?;
        if self.message.is_empty() {
            Ok(())
        } else {
            write!(f, " ({})", self.message)
        }
    }
}

/// What the data plane's Gateway's status is to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayStatus {
    /// The generation it says of.
    pub generation: i64,
    /// Its conditions.
    pub conditions: Vec<Condition>,
    /// Whether any of its listeners is served: what its `Programmed` waits on.
    pub programmable: bool,
    /// Each of its listeners', in the order it lists them.
    pub listeners: Vec<ListenerStatus>,
    /// How many ListenerSets are attached to it and accepted (`attachedListenerSets`).
    pub attached_listener_sets: i32,
    /// What the status of each ListenerSet naming it is to say, in precedence.
    pub listener_sets: Vec<ListenerSetStatus>,
}

/// What a ListenerSet's status is to say: of its own listeners alone, its `Programmed`
/// that of the Gateway's config where any of them is served (GEP-1713).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerSetStatus {
    /// The ListenerSet.
    pub set: Object,
    /// The generation it says of.
    pub generation: i64,
    /// Its conditions.
    pub conditions: Vec<Condition>,
    /// Whether any of its listeners is served, what its `Programmed` waits on; or its
    /// `Programmed` where none is.
    pub programmable: Result<(), Condition>,
    /// Each of its listeners', in the order it lists them.
    pub listeners: Vec<ListenerStatus>,
}

/// What a listener's status is to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerStatus {
    /// Its name.
    pub name: String,
    /// The route kinds it takes, of the Gateway API's group.
    pub supported_kinds: Vec<&'static str>,
    /// The routes accepted on it.
    pub attached_routes: i32,
    /// Its conditions.
    pub conditions: Vec<Condition>,
    /// The data plane's listeners it is served on, whose pods' serving them its
    /// `Programmed` waits on; or its `Programmed` where it is not served.
    pub programmable: Result<Vec<String>, Condition>,
}

impl fmt::Display for GatewayStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Gateway, generation {}: ", self.generation)?;
        conditions(f, &self.conditions)?;
        if !self.programmable {
            f.write_str("; nothing to program")?;
        }
        for listener in &self.listeners {
            listener_line(f, listener)?;
        }
        // Said where ListenerSets name the Gateway, so that a Gateway of none reads as ever.
        if !self.listener_sets.is_empty() {
            write!(
                f,
                "\nattached ListenerSets: {}",
                self.attached_listener_sets
            )?;
        }
        for set in &self.listener_sets {
            write!(f, "\n{}, generation {}: ", set.set, set.generation)?;
            conditions(f, &set.conditions)?;
            if let Err(programmed) = &set.programmable {
                write!(f, "; {programmed}")?;
            }
            for listener in &set.listeners {
                listener_line(f, listener)?;
            }
        }
        Ok(())
    }
}

/// A listener's status, on a line of its own.
fn listener_line(f: &mut fmt::Formatter<'_>, listener: &ListenerStatus) -> fmt::Result {
    let kinds = if listener.supported_kinds.is_empty() {
        "no kind".to_owned()
    } else {
        listener.supported_kinds.join(", ")
    };
    write!(
        f,
        "\nlistener {}: {kinds}, attached {}: ",
        listener.name, listener.attached_routes
    )?;
    conditions(f, &listener.conditions)?;
    if let Err(programmed) = &listener.programmable {
        write!(f, "; {programmed}")?;
    }
    Ok(())
}

/// What a route's status, an HTTPRoute's or a GRPCRoute's, is to say for each of its parents
/// that is the data plane's Gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteStatus {
    /// The route, its kind among it.
    pub route: Object,
    /// The generation it says of.
    pub generation: i64,
    /// For each such parent, in the order its `parentRefs` list them.
    pub parents: Vec<ParentStatus>,
}

/// What a route's status is to say of one of its parents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentStatus {
    /// The parent's kind: `Gateway` or `ListenerSet`.
    pub kind: &'static str,
    /// The parent's namespace, as its `parentRef` writes it: none for the route's own.
    pub namespace: Option<String>,
    /// The parent's name.
    pub name: String,
    /// The listener its `parentRef` names, if it names one.
    pub section_name: Option<String>,
    /// The port its `parentRef` names, if it names one.
    pub port: Option<i32>,
    /// Its conditions.
    pub conditions: Vec<Condition>,
}

impl fmt::Display for RouteStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (n, parent) in self.parents.iter().enumerate() {
            if n > 0 {
                f.write_str("\n")?;
            }
            write!(f, "{}, generation {}, parent ", self.route, self.generation)?;
            if parent.kind != "Gateway" {
                write!(f, "{} ", parent.kind)?;
            }
            f.write_str(&parent.name)?;
            if let Some(section) = &parent.section_name {
                write!(f, " section {section}")?;
            }
            if let Some(port) = parent.port {
                write!(f, " port {port}")?;
            }
            f.write_str(": ")?;
            conditions(f, &parent.conditions)?;
        }
        Ok(())
    }
}

/// What a BackendTLSPolicy's status is to say of the data plane's Gateway, its ancestor
/// where a route of it reaches a target of the policy ([04 §6](../../../docs/04-control-plane.md)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyStatus {
    /// The policy.
    pub policy: Object,
    /// The generation it says of.
    pub generation: i64,
    /// Its conditions: `Accepted`, then `ResolvedRefs`.
    pub conditions: Vec<Condition>,
}

impl fmt::Display for PolicyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}, generation {}: ", self.policy, self.generation)?;
        conditions(f, &self.conditions)
    }
}

/// What a RateLimitPolicy's status is to say of each of its ancestors this data plane
/// serves: its Gateway, where a target of the policy is or is on it, and each Ingress of
/// its class the policy targets ([04 §6](../../../docs/04-control-plane.md)). One
/// `Accepted` for them all, as the policy is judged once for the data plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitPolicyStatus {
    /// The policy.
    pub policy: Object,
    /// The generation it says of.
    pub generation: i64,
    /// Its ancestors: the Gateway, or Ingresses.
    pub ancestors: Vec<Object>,
    /// Its conditions: `Accepted`.
    pub conditions: Vec<Condition>,
}

impl fmt::Display for LimitPolicyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}, generation {}, of ", self.policy, self.generation)?;
        for (n, ancestor) in self.ancestors.iter().enumerate() {
            if n > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{ancestor}")?;
        }
        f.write_str(": ")?;
        conditions(f, &self.conditions)
    }
}

/// What an AuthPolicy's status is to say of each of its ancestors this data plane serves:
/// its Gateway, where a target of the policy is that Gateway or a route of it, or a rule of
/// one, and each Ingress of its class the policy targets
/// ([04 §6](../../../docs/04-control-plane.md)). One set of conditions for them all, as the
/// policy is judged once for the data plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPolicyStatus {
    /// The policy.
    pub policy: Object,
    /// The generation it says of.
    pub generation: i64,
    /// Its ancestors: the Gateway, or Ingresses.
    pub ancestors: Vec<Object>,
    /// Its conditions: `Accepted`; `ResolvedRefs` where it asks a token; `Overridden` where
    /// a more specific policy replaces it.
    pub conditions: Vec<Condition>,
}

impl fmt::Display for AuthPolicyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}, generation {}, of ", self.policy, self.generation)?;
        for (n, ancestor) in self.ancestors.iter().enumerate() {
            if n > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{ancestor}")?;
        }
        f.write_str(": ")?;
        conditions(f, &self.conditions)
    }
}

/// What a RoutePolicy's status is to say of each of its ancestors this data plane serves:
/// its Gateway, where a target of the policy is that Gateway or a listener of it, a
/// ListenerSet of it or one of its listeners, or a route of it or a rule of one, and each
/// Ingress of its class the policy targets ([04 §6](../../../docs/04-control-plane.md)). One
/// set of conditions for them all, as the policy is judged once for the data plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePolicyStatus {
    /// The policy.
    pub policy: Object,
    /// The generation it says of.
    pub generation: i64,
    /// Its ancestors: the Gateway, or Ingresses.
    pub ancestors: Vec<Object>,
    /// Its conditions: `Accepted`, and `Overridden` where a more specific policy's setting
    /// replaces its own.
    pub conditions: Vec<Condition>,
}

impl fmt::Display for RoutePolicyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}, generation {}, of ", self.policy, self.generation)?;
        for (n, ancestor) in self.ancestors.iter().enumerate() {
            if n > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{ancestor}")?;
        }
        f.write_str(": ")?;
        conditions(f, &self.conditions)
    }
}

/// What an AccessPolicy's status is to say of each of its ancestors this data plane serves:
/// its Gateway, where a target of the policy is that Gateway or a listener of it, a
/// ListenerSet of it or one of its listeners, or a route of any kind of it or a rule of one,
/// and each Ingress of its class the policy targets
/// ([04 §6](../../../docs/04-control-plane.md)). One set of conditions for them all, as the
/// policy is judged once for the data plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessPolicyStatus {
    /// The policy.
    pub policy: Object,
    /// The generation it says of.
    pub generation: i64,
    /// Its ancestors: the Gateway, or Ingresses.
    pub ancestors: Vec<Object>,
    /// Its conditions: `Accepted`, naming the Ingresses a Gateway's policy covers, and
    /// `Overridden` where a more specific policy's `allow` is in place of its own.
    pub conditions: Vec<Condition>,
}

impl fmt::Display for AccessPolicyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}, generation {}, of ", self.policy, self.generation)?;
        for (n, ancestor) in self.ancestors.iter().enumerate() {
            if n > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{ancestor}")?;
        }
        f.write_str(": ")?;
        conditions(f, &self.conditions)
    }
}

/// An object of the Gateway API: its kind, namespace and name.
type OfKind<'a> = (&'a str, &'a str, &'a str);

/// The policies of one kind that hold each object of the Gateway API, each by its place
/// among them, oldest first, with the section of the object it names.
#[derive(Debug, Default)]
pub(crate) struct Holding<'a>(BTreeMap<OfKind<'a>, Vec<(usize, Option<&'a str>)>>);

impl<'a> Holding<'a> {
    /// The policy at `at` holds `object`, or its section `section`.
    pub(crate) fn add(&mut self, at: usize, object: OfKind<'a>, section: Option<&'a str>) {
        let holding = self.0.entry(object).or_default();
        holding.push((at, section));
    }
}

/// Says on each object of the Gateway API a policy applies to that it does, as GEP-713 has
/// it, by the condition `affected`: on the data plane's Gateway, its listeners, its
/// ListenerSets and theirs, and on each parent of the data plane's that accepted it of each
/// route of `routes` a policy holds, or a rule of. The policies that are `holding` each,
/// named as `said` names them.
pub(crate) fn mark_affected(
    affected: &'static str,
    holding: &Holding<'_>,
    said: &dyn Fn(usize) -> String,
    gateway: Option<(&Object, &mut GatewayStatus)>,
    routes: &mut [RouteStatus],
) {
    // Those that hold `object`, of the sections `section` says.
    let by = |object: &Object, section: &dyn Fn(Option<&str>) -> bool| {
        let of = (object.kind, object.namespace.as_str(), object.name.as_str());
        let held = holding.0.get(&of).into_iter().flatten();
        let by: BTreeSet<usize> = held
            .filter(|(_, named)| section(*named))
            .map(|(at, _)| *at)
            .collect();
        let names: Vec<String> = by.iter().map(|&at| said(at)).collect();
        (!names.is_empty()).then(|| {
            Condition::new(
                affected,
                true,
                "Accepted",
                format!("affected by {}", names.join(", ")),
            )
        })
    };
    let whole = |object: &Object| by(object, &|section| section.is_none());
    let listener = |object: &Object, name: &str| by(object, &|section| section == Some(name));
    if let Some((object, status)) = gateway {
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
        let Some(affected) = by(&route.route, &|_| true) else {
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

/// What a TrafficPolicy's status is to say of one of its ancestors this data plane serves:
/// its Gateway, where a route of it sends requests to a target of the policy, or its
/// IngressClass, where an Ingress of it does ([04 §6](../../../docs/04-control-plane.md)).
/// Each has conditions of its own, as which clients are kept is not the same of both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficPolicyStatus {
    /// The policy.
    pub policy: Object,
    /// The generation it says of.
    pub generation: i64,
    /// Its ancestor: the Gateway, or the IngressClass, which has no namespace.
    pub ancestor: Object,
    /// Its conditions: `Accepted`.
    pub conditions: Vec<Condition>,
}

impl fmt::Display for TrafficPolicyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            policy,
            generation,
            ancestor,
            conditions: said,
        } = self;
        write!(f, "{policy}, generation {generation}, of {ancestor}: ")?;
        conditions(f, said)
    }
}

/// `conditions`, said one after another.
fn conditions(f: &mut fmt::Formatter<'_>, conditions: &[Condition]) -> fmt::Result {
    for (n, condition) in conditions.iter().enumerate() {
        if n > 0 {
            f.write_str("; ")?;
        }
        write!(f, "{condition}")?;
    }
    Ok(())
}

/// What the Gateway's status is to say, its listeners' with the routes accepted on each:
/// those `routes` say are accepted, attached there as `outcomes` say; and each ListenerSet
/// naming it, of its own listeners alone, as a Gateway's is of its (GEP-1713).
pub(crate) fn gateway(
    gateway: &GatewayOutcome,
    routes: &[RouteStatus],
    outcomes: &[RouteOutcome],
) -> GatewayStatus {
    let own: Vec<&ListenerOutcome> = gateway.own().collect();
    let (accepted, listeners) = of_listeners(&own, routes, outcomes);
    let listener_sets: Vec<ListenerSetStatus> = gateway
        .sets
        .iter()
        .map(|set| {
            if !set.attached {
                let why = format!(
                    "{} takes no ListenerSet of its namespace, as its allowedListeners say",
                    gateway.gateway
                );
                return ListenerSetStatus {
                    set: set.set.clone(),
                    generation: set.generation,
                    conditions: vec![Condition::new("Accepted", false, "NotAllowed", why.clone())],
                    programmable: Err(Condition::new("Programmed", false, "NotAllowed", why)),
                    listeners: Vec::new(),
                };
            }
            let theirs: Vec<&ListenerOutcome> = gateway
                .listeners
                .iter()
                .filter(|listener| listener.set.as_ref() == Some(&set.set))
                .collect();
            let (accepted, listeners) = of_listeners(&theirs, routes, outcomes);
            let programmable = if listeners.iter().any(|l| l.programmable.is_ok()) {
                Ok(())
            } else {
                Err(Condition::new(
                    "Programmed",
                    false,
                    "ListenersNotValid",
                    "no listener is served".to_owned(),
                ))
            };
            ListenerSetStatus {
                set: set.set.clone(),
                generation: set.generation,
                conditions: vec![accepted],
                programmable,
                listeners,
            }
        })
        .collect();
    let attached = listener_sets
        .iter()
        .filter(|set| {
            set.conditions
                .iter()
                .any(|c| c.kind == "Accepted" && c.status)
        })
        .count();
    let resolved = gateway_resolved(gateway, &listeners);
    let mut conditions = vec![accepted, resolved];
    conditions.extend(insecure_fallback(gateway));
    GatewayStatus {
        generation: gateway.generation,
        conditions,
        programmable: listeners.iter().any(|l| l.programmable.is_ok()),
        listeners,
        attached_listener_sets: i32::try_from(attached).unwrap_or(i32::MAX),
        listener_sets,
    }
}

/// The Gateway's `InsecureFrontendValidationMode`, true `ConfigurationChanged` while a port
/// it validates clients on is served in `AllowInsecureFallback`, naming each, as the spec
/// has it; none otherwise, as NGINX Gateway Fabric, Envoy Gateway and Istio write it.
fn insecure_fallback(gateway: &GatewayOutcome) -> Option<Condition> {
    let ports: Vec<String> = gateway
        .validated
        .iter()
        .filter(|(_, validation)| validation.mode == ClientValidationMode::AllowInsecureFallback)
        .map(|(port, _)| port.to_string())
        .collect();
    (!ports.is_empty()).then(|| {
        Condition::new(
            "InsecureFrontendValidationMode",
            true,
            "ConfigurationChanged",
            format!(
                "clients are let through without a certificate the client certificate \
                 validation trusts on {} {}",
                if ports.len() == 1 { "port" } else { "ports" },
                ports.join(", ")
            ),
        )
    })
}

/// The Gateway's own `ResolvedRefs`, as the spec has it: false where its client certificate
/// for backends cannot be used, `RefNotPermitted` where a grant is missing, else
/// `InvalidClientCertificateRef`; else false `ListenersNotResolved` where one of its own
/// `listeners` has refs it cannot resolve; else true.
fn gateway_resolved(gateway: &GatewayOutcome, listeners: &[ListenerStatus]) -> Condition {
    if let Some(Err(problem)) = &gateway.client_certificate {
        let reason = if problem.reason == RefReason::NotPermitted {
            "RefNotPermitted"
        } else {
            "InvalidClientCertificateRef"
        };
        return Condition::new("ResolvedRefs", false, reason, problem.why.clone());
    }
    let unresolved: Vec<&str> = listeners
        .iter()
        .filter(|listener| {
            listener
                .conditions
                .iter()
                .any(|c| c.kind == "ResolvedRefs" && !c.status)
        })
        .map(|listener| listener.name.as_str())
        .collect();
    if unresolved.is_empty() {
        Condition::new("ResolvedRefs", true, "ResolvedRefs", String::new())
    } else {
        Condition::new(
            "ResolvedRefs",
            false,
            "ListenersNotResolved",
            format!(
                "listeners with refs not resolved: {}",
                unresolved.join(", ")
            ),
        )
    }
}

/// The `Accepted` of a Gateway or a ListenerSet, of `listeners`, its own, and what each of
/// them is to say. It is of the listeners served, not those accepted: one accepted but
/// serving nothing, its certificate not usable, leaves its Gateway or ListenerSet nothing it
/// can serve through it, and one with nothing it can serve is not accepted, as conformance
/// (`ListenerSetReferenceGrant`) reads it of a ListenerSet (04 §6).
fn of_listeners(
    listeners: &[&ListenerOutcome],
    routes: &[RouteStatus],
    outcomes: &[RouteOutcome],
) -> (Condition, Vec<ListenerStatus>) {
    let unserved: Vec<&str> = listeners
        .iter()
        .filter(|listener| listener.served.is_err())
        .map(|listener| listener.name.as_str())
        .collect();
    let accepted = if unserved.is_empty() {
        Condition::new("Accepted", true, "Accepted", String::new())
    } else if unserved.len() < listeners.len() {
        Condition::new(
            "Accepted",
            true,
            "ListenersNotValid",
            format!("listeners not served: {}", unserved.join(", ")),
        )
    } else {
        Condition::new(
            "Accepted",
            false,
            "ListenersNotValid",
            "no listener is served".to_owned(),
        )
    };
    let statuses = listeners
        .iter()
        .map(|listener| ListenerStatus {
            name: listener.name.clone(),
            supported_kinds: if listener.accepted() {
                listener.allowed.kinds.clone()
            } else {
                Vec::new()
            },
            attached_routes: attached(listener, routes, outcomes),
            conditions: listener_conditions(listener),
            programmable: match &listener.served {
                Ok(served) => Ok(served.clone()),
                Err(problem) => Err(not_programmed(problem)),
            },
        })
        .collect();
    (accepted, statuses)
}

/// How many routes are accepted on `listener`: each once, however many of its parents
/// attach it there; only those accepted, as the spec has it.
fn attached(listener: &ListenerOutcome, routes: &[RouteStatus], outcomes: &[RouteOutcome]) -> i32 {
    let count = outcomes
        .iter()
        .zip(routes)
        .filter(|(outcome, status)| {
            outcome
                .parents
                .iter()
                .zip(&status.parents)
                .any(|(parent, said)| {
                    accepted(said)
                        && parent.attached.as_ref().is_ok_and(|on| {
                            on.iter()
                                .any(|a| a.listener == listener.name && a.set == listener.set)
                        })
                })
        })
        .count();
    i32::try_from(count).unwrap_or(i32::MAX)
}

/// Whether a parent's status says the route is accepted.
fn accepted(parent: &ParentStatus) -> bool {
    parent
        .conditions
        .iter()
        .any(|c| c.kind == "Accepted" && c.status)
}

/// The reason of a listener's conflict, where `problem` is one: what its `Conflicted` and
/// its `Programmed` say.
fn conflict(problem: &ListenerProblem) -> Option<&'static str> {
    match problem {
        ListenerProblem::HostnameConflict { .. } => Some("HostnameConflict"),
        ListenerProblem::ProtocolConflict { .. }
        | ListenerProblem::NotDistinct { .. }
        | ListenerProblem::Http3 { .. } => Some("ProtocolConflict"),
        ListenerProblem::UnsupportedProtocol(_)
        | ListenerProblem::HealthPort { .. }
        | ListenerProblem::PortPastSlots { .. }
        | ListenerProblem::TooManyListeners { .. }
        | ListenerProblem::NoValidCaCertificate { .. }
        | ListenerProblem::TlsMode(_)
        | ListenerProblem::PassthroughOnly(_)
        | ListenerProblem::ValidationMode { .. }
        | ListenerProblem::NoCertificate => None,
    }
}

/// The `Programmed` of a listener not served for `problem`: false with its conflict's
/// reason where it is in conflict, as conformance has it of a ListenerSet's listener and
/// NGINX Gateway Fabric writes of every listener, else `Invalid`, the spec's reason.
fn not_programmed(problem: &ListenerProblem) -> Condition {
    Condition::new(
        "Programmed",
        false,
        conflict(problem).unwrap_or("Invalid"),
        problem.to_string(),
    )
}

/// A listener's conditions: `Accepted`, `Conflicted` where it is, and `ResolvedRefs`.
fn listener_conditions(listener: &ListenerOutcome) -> Vec<Condition> {
    let mut conditions = Vec::new();
    match &listener.served {
        Err(problem) if !problem.accepted() => {
            let reason = match problem {
                ListenerProblem::UnsupportedProtocol(_) => "UnsupportedProtocol",
                ListenerProblem::HostnameConflict { .. } => "HostnameConflict",
                ListenerProblem::ProtocolConflict { .. }
                | ListenerProblem::NotDistinct { .. }
                | ListenerProblem::Http3 { .. } => "ProtocolConflict",
                ListenerProblem::HealthPort { .. } | ListenerProblem::PortPastSlots { .. } => {
                    "PortUnavailable"
                }
                ListenerProblem::TooManyListeners { .. } => "TooManyListeners",
                ListenerProblem::NoValidCaCertificate { .. } => "NoValidCACertificate",
                ListenerProblem::TlsMode(_)
                | ListenerProblem::PassthroughOnly(_)
                | ListenerProblem::ValidationMode { .. }
                | ListenerProblem::NoCertificate => "UnsupportedValue",
            };
            conditions.push(Condition::new(
                "Accepted",
                false,
                reason,
                problem.to_string(),
            ));
            if let Some(conflict) = conflict(problem) {
                conditions.push(Condition::new(
                    "Conflicted",
                    true,
                    conflict,
                    problem.to_string(),
                ));
            }
        }
        _ => conditions.push(Condition::new("Accepted", true, "Accepted", String::new())),
    }
    let mut unresolved: Vec<String> = listener
        .certificate_problems
        .iter()
        .chain(&listener.ca_problems)
        .map(|problem| problem.why.clone())
        .collect();
    if !listener.allowed.invalid_kinds.is_empty() {
        unresolved.push(format!(
            "takes no route of kind {}",
            listener.allowed.invalid_kinds.join(", ")
        ));
    }
    // A grant missing is said as such, as the spec has it, before a certificate that is
    // not there, a CA certificate of a kind not read or not usable, and a route kind not
    // taken.
    let ca = |reason: RefReason| {
        listener
            .ca_problems
            .iter()
            .any(|problem| problem.reason == reason)
    };
    let reason = if listener
        .certificate_problems
        .iter()
        .any(|problem| problem.reason == RefReason::NotPermitted)
        || ca(RefReason::NotPermitted)
    {
        "RefNotPermitted"
    } else if !listener.certificate_problems.is_empty() {
        "InvalidCertificateRef"
    } else if ca(RefReason::InvalidKind) {
        "InvalidCACertificateKind"
    } else if !listener.ca_problems.is_empty() {
        "InvalidCACertificateRef"
    } else if !listener.allowed.invalid_kinds.is_empty() {
        "InvalidRouteKinds"
    } else {
        "ResolvedRefs"
    };
    conditions.push(Condition::new(
        "ResolvedRefs",
        unresolved.is_empty(),
        reason,
        unresolved.join("; "),
    ));
    conditions
}

/// What `report` says of each object, in the order it says it.
pub(crate) fn by_object(report: &[Finding]) -> BTreeMap<&Object, Vec<&Problem>> {
    let mut said_of: BTreeMap<&Object, Vec<&Problem>> = BTreeMap::new();
    for finding in report {
        let said = said_of.entry(&finding.object).or_default();
        said.push(&finding.problem);
    }
    said_of
}

/// What each route's status is to say for its parents that are the data plane's Gateway,
/// as `report` says of it.
pub(crate) fn routes(outcomes: &[RouteOutcome], report: &[Finding]) -> Vec<RouteStatus> {
    let said_of = by_object(report);
    outcomes
        .iter()
        .map(|outcome| {
            let said = said_of.get(&outcome.route).map_or(&[][..], Vec::as_slice);
            RouteStatus {
                route: outcome.route.clone(),
                generation: outcome.generation,
                parents: outcome
                    .parents
                    .iter()
                    .map(|parent| ParentStatus {
                        kind: parent.kind,
                        namespace: parent.namespace.clone(),
                        name: parent.name.clone(),
                        section_name: parent.section_name.clone(),
                        port: parent.port,
                        conditions: parent_conditions(parent, said),
                    })
                    .collect(),
            }
        })
        .collect()
}

/// A route's conditions for one parent: `Accepted`, `ResolvedRefs` and, where some of its
/// rules are served as written and some not, `PartiallyInvalid`. A TLSRoute, a TCPRoute or a
/// UDPRoute not of the shape the `v1` API gives one is not accepted, as an HTTPRoute none of
/// whose rules is served is not; its backends' shares closed or dropped are its unresolved
/// references; a TCPRoute or a UDPRoute whose listener an older one serves stays accepted, as
/// conformance has it.
fn parent_conditions(parent: &ParentOutcome, said: &[&Problem]) -> Vec<Condition> {
    let not_accepted = said.iter().find_map(|p| match p {
        Problem::NoRuleServed | Problem::RouteRefused(_) => Some((*p, "UnsupportedValue")),
        Problem::LeftOutForSize(_) | Problem::LeftOutForRegexes => Some((*p, "ConfigTooLarge")),
        _ => None,
    });
    let accepted = match parent.attached {
        Err(why) => {
            let reason = match why {
                NotAttached::NoMatchingParent | NotAttached::SetNotAttached => "NoMatchingParent",
                NotAttached::NotAllowedByListeners => "NotAllowedByListeners",
                NotAttached::NoMatchingListenerHostname => "NoMatchingListenerHostname",
            };
            Condition::new("Accepted", false, reason, why.to_string())
        }
        Ok(_) if let Some((refused, reason)) = not_accepted => {
            Condition::new("Accepted", false, reason, refused.to_string())
        }
        Ok(_) => Condition::new("Accepted", true, "Accepted", String::new()),
    };
    let unresolved: Vec<&RefProblem> = said
        .iter()
        .filter_map(|p| match p {
            Problem::BackendInvalid { why, .. }
            | Problem::MirrorLeftOff { why, .. }
            | Problem::FilterUnresolved { why, .. }
            | Problem::ConnectionsClosed(why)
            | Problem::DatagramsDropped(why) => Some(why),
            _ => None,
        })
        // A share a BackendTLSPolicy fails closed is resolved: the policy's status says why.
        .filter(|problem| problem.reason != RefReason::FailedClosed)
        .collect();
    // The reason of the gravest, a grant missing first, as a listener says it; every one
    // in the message.
    let gravest = [
        (RefReason::NotPermitted, "RefNotPermitted"),
        (RefReason::InvalidKind, "InvalidKind"),
        (RefReason::NotFound, "BackendNotFound"),
        (RefReason::UnsupportedProtocol, "UnsupportedProtocol"),
        (RefReason::Unsupported, "UnsupportedValue"),
    ]
    .into_iter()
    .find(|(reason, _)| unresolved.iter().any(|p| p.reason == *reason));
    let resolved = match gravest {
        None => Condition::new("ResolvedRefs", true, "ResolvedRefs", String::new()),
        Some((_, reason)) => Condition::new(
            "ResolvedRefs",
            false,
            reason,
            unresolved
                .iter()
                .map(|p| p.why.as_str())
                .collect::<Vec<_>>()
                .join("; "),
        ),
    };
    let mut dropped: Vec<(usize, String)> = said
        .iter()
        .filter_map(|p| match p {
            Problem::RuleAnswered { rule, .. } | Problem::RuleLeftOut { rule, .. } => {
                Some((*rule, p.to_string()))
            }
            Problem::RuleOverLimits { rule, .. } => Some((*rule, p.to_string())),
            // Of no one rule, so after those that are.
            Problem::AnswersForLeftOut { .. } => Some((usize::MAX, p.to_string())),
            _ => None,
        })
        .collect();
    dropped.sort_by_key(|(rule, _)| *rule);
    let dropped: Vec<String> = dropped.into_iter().map(|(_, said)| said).collect();
    let partly = accepted.status && !dropped.is_empty();
    let mut conditions = vec![accepted, resolved];
    // Set only while true, as the spec has it; `Dropped Rule` the prefix it asks of rules
    // not served as written, here answered 500 or left out (04 §2).
    if partly {
        conditions.push(Condition::new(
            "PartiallyInvalid",
            true,
            "UnsupportedValue",
            format!("Dropped Rule: {}", dropped.join("; ")),
        ));
    }
    conditions
}
