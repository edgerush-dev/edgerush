//! Routes attached to the data plane's Gateway ([04 §2](../../../docs/04-control-plane.md)),
//! of whichever kind: each `parentRef` to it fitted to the listeners it names, those that
//! take the route's kind and namespace, and whose hostnames meet the route's; the hostnames
//! each listener is left with once those of more specific listeners are taken away
//! (listener isolation); the claim of no rules each listener's hostname makes; each
//! HTTPRoute's rules, a rule with what translation cannot take answering 500 for all it
//! matches, one whose matches cannot be built left out; and every host a claim of one API
//! takes from a claim of the other.

use crate::access_policy::AccessPolicies;
use crate::auth::Auth;
use crate::backend_tls::Policies;
use crate::cluster::Indexed;
use crate::filter::{self, Asked, Naming, Unserved};
use crate::gateway::{GatewayOutcome, ListenerOutcome};
use crate::rate_limits::{Place, RateLimits};
use crate::route_policy::RoutePolicies;
use crate::{Calls, Named, Object, Plane, RefProblem, RefReason, backend_upstream, namespace};
use edgerush_config::{
    Backend, BackendFilter, Cors, Filter, Forward, Fraction, Header, HeaderChanges, Hostname,
    Match, Mirror, PathChange, PathMatch, Query, Redirect, Retry, Route, Rule, Scheme, Timeouts,
    Upstream, UpstreamProtocol, UrlRewrite, ValueMatch, ValuePredicate, Wildcard,
};
use edgerush_gateway_api::grpc_route::GRPCRoute;
use edgerush_gateway_api::http_route::{
    HTTPRoute, HTTPRouteRules, HTTPRouteRulesBackendRefsFilters, HTTPRouteRulesFilters,
    HTTPRouteRulesFiltersCors, HTTPRouteRulesFiltersRequestRedirect, HTTPRouteRulesRetry,
    HTTPRouteRulesTimeouts,
};
use edgerush_gateway_api::tcp_route::TCPRoute;
use edgerush_gateway_api::tls_route::TLSRoute;
use edgerush_gateway_api::udp_route::UDPRoute;
use k8s_openapi::api::networking::v1::{IngressBackend, IngressServiceBackend, ServiceBackendPort};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// The API group of the Gateway API's kinds.
const GROUP: &str = "gateway.networking.k8s.io";

/// What became of a route, an HTTPRoute or a GRPCRoute, that names the data plane's
/// Gateway among its parents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteOutcome {
    /// The route.
    pub route: Object,
    /// Its generation: what its status says of.
    pub generation: i64,
    /// Each of its `parentRefs` to the data plane's Gateway or a ListenerSet naming it, in
    /// the order it lists them.
    pub parents: Vec<ParentOutcome>,
}

/// One `parentRef` of a route to the data plane's Gateway, or to a ListenerSet naming it,
/// and what became of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentOutcome {
    /// The parent's kind: `Gateway` or `ListenerSet`.
    pub kind: &'static str,
    /// The parent's namespace, as it writes it: none for the route's own.
    pub namespace: Option<String>,
    /// The parent's name.
    pub name: String,
    /// The listener it names, if it names one.
    pub section_name: Option<String>,
    /// The port it names, if it names one.
    pub port: Option<i32>,
    /// The listeners it is attached to, each with the route's hostnames there; or why none.
    pub attached: Result<Vec<Attachment>, NotAttached>,
}

/// A route attached to one listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    /// The listener.
    pub listener: String,
    /// The ListenerSet stating it; none for the Gateway's own.
    pub set: Option<Object>,
    /// The route's hostnames there: each the route's own and the listener's met, those of
    /// more specific listeners on its port taken away. None left, and the route serves
    /// nothing through this listener, attached all the same.
    pub hostnames: Vec<String>,
}

/// Why a `parentRef` attaches the route to no listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotAttached {
    /// No accepted listener has the `sectionName` and `port` it names (`NoMatchingParent`).
    #[error("no listener the Gateway serves has the name and port it names")]
    NoMatchingParent,
    /// It names a ListenerSet the Gateway does not take, so none of whose listeners is
    /// served (`NoMatchingParent`).
    #[error("the ListenerSet it names is not attached to the Gateway")]
    SetNotAttached,
    /// Every listener it names refuses the route's kind or namespace
    /// (`NotAllowedByListeners`).
    #[error("no listener it names takes its kind from its namespace")]
    NotAllowedByListeners,
    /// The route's hostnames meet those of no listener that takes it
    /// (`NoMatchingListenerHostname`).
    #[error("its hostnames meet no hostname of a listener that takes it")]
    NoMatchingListenerHostname,
}

impl fmt::Display for RouteOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for parent in &self.parents {
            if !first {
                writeln!(f)?;
            }
            first = false;
            write!(f, "{}", self.route)?;
            if parent.kind == "ListenerSet" {
                let namespace = parent.namespace.as_deref().unwrap_or(&self.route.namespace);
                write!(f, ", ListenerSet {namespace}/{}", parent.name)?;
            }
            if let Some(section) = &parent.section_name {
                write!(f, ", section {section}")?;
            }
            if let Some(port) = parent.port {
                write!(f, ", port {port}")?;
            }
            match &parent.attached {
                Ok(attachments) => {
                    let each: Vec<String> = attachments
                        .iter()
                        .map(|a| {
                            let hosts = if a.hostnames.is_empty() {
                                "no hostname left".to_owned()
                            } else {
                                a.hostnames.join(", ")
                            };
                            format!("{} ({hosts})", a.listener)
                        })
                        .collect();
                    write!(f, ": attached to {}", each.join("; "))?;
                }
                Err(why) => write!(f, ": not attached: {why}")?,
            }
        }
        Ok(())
    }
}

/// A route of any kind as attachment reads it: its kind, its metadata, its `parentRefs`
/// and its hostnames, the fields every route kind has alike, generated apart for each.
pub(crate) struct Routed<'a> {
    /// The route's kind, `HTTPRoute` or `GRPCRoute`.
    kind: &'static str,
    metadata: &'a ObjectMeta,
    parents: Vec<ParentRef<'a>>,
    hostnames: &'a [String],
}

/// One `parentRef` of a route, of whichever kind.
pub(crate) struct ParentRef<'a> {
    group: &'a str,
    kind: &'a str,
    name: &'a str,
    namespace: Option<&'a str>,
    section_name: Option<&'a str>,
    port: Option<i32>,
}

/// The parentRefs of a route of a kind the Gateway API generates apart, each of the same
/// fields.
macro_rules! parent_refs {
    ($refs:expr) => {
        $refs
            .iter()
            .flatten()
            .map(|parent| ParentRef {
                group: &parent.group,
                kind: &parent.kind,
                name: &parent.name,
                namespace: parent.namespace.as_deref(),
                section_name: parent.section_name.as_deref(),
                port: parent.port,
            })
            .collect()
    };
}

impl<'a> Routed<'a> {
    /// An HTTPRoute as attachment reads it.
    pub(crate) fn http(route: &'a HTTPRoute) -> Self {
        Self {
            kind: "HTTPRoute",
            metadata: &route.metadata,
            parents: parent_refs!(route.spec.parent_refs),
            hostnames: route.spec.hostnames.as_deref().unwrap_or_default(),
        }
    }

    /// A GRPCRoute as attachment reads it.
    pub(crate) fn grpc(route: &'a GRPCRoute) -> Self {
        Self {
            kind: "GRPCRoute",
            metadata: &route.metadata,
            parents: parent_refs!(route.spec.parent_refs),
            hostnames: route.spec.hostnames.as_deref().unwrap_or_default(),
        }
    }

    /// A TLSRoute as attachment reads it.
    pub(crate) fn tls(route: &'a TLSRoute) -> Self {
        Self {
            kind: "TLSRoute",
            metadata: &route.metadata,
            parents: parent_refs!(route.spec.parent_refs),
            hostnames: &route.spec.hostnames,
        }
    }

    /// A TCPRoute as attachment reads it: it has no hostnames.
    pub(crate) fn tcp(route: &'a TCPRoute) -> Self {
        Self {
            kind: "TCPRoute",
            metadata: &route.metadata,
            parents: parent_refs!(route.spec.parent_refs),
            hostnames: &[],
        }
    }

    /// A UDPRoute as attachment reads it: it has no hostnames.
    pub(crate) fn udp(route: &'a UDPRoute) -> Self {
        Self {
            kind: "UDPRoute",
            metadata: &route.metadata,
            parents: parent_refs!(route.spec.parent_refs),
            hostnames: &[],
        }
    }
}

/// Every route of `routes` that names `gateway` among its parents, oldest first and then by
/// namespace and name, as routes rank, and what became of each such `parentRef`.
pub(crate) fn attached(
    mut routes: Vec<Routed<'_>>,
    gateway: &GatewayOutcome,
    cluster: &Indexed<'_>,
) -> Vec<RouteOutcome> {
    routes.sort_by_key(|route| {
        let metadata = route.metadata;
        (
            metadata.creation_timestamp.clone(),
            metadata.namespace.clone(),
            metadata.name.clone(),
        )
    });
    routes
        .iter()
        .filter_map(|route| {
            let route_namespace = namespace(route.metadata);
            let parents: Vec<ParentOutcome> = route
                .parents
                .iter()
                .filter_map(|parent| Some((parent, parent_of(parent, route_namespace, gateway)?)))
                .map(|(parent, kind)| ParentOutcome {
                    kind: kind.kind(),
                    namespace: parent.namespace.map(str::to_owned),
                    name: parent.name.to_owned(),
                    section_name: parent.section_name.map(str::to_owned),
                    port: parent.port,
                    attached: attach(route, route_namespace, parent, &kind, gateway, cluster),
                })
                .collect();
            (!parents.is_empty()).then(|| RouteOutcome {
                route: Object::of(route.kind, route.metadata),
                generation: route.metadata.generation.unwrap_or_default(),
                parents,
            })
        })
        .collect()
}

/// A route's parent of the data plane's: its Gateway, or a ListenerSet naming it, which
/// it takes or not.
enum Parent<'a> {
    Gateway,
    ListenerSet(&'a crate::gateway::SetOutcome),
}

impl Parent<'_> {
    fn kind(&self) -> &'static str {
        match self {
            Self::Gateway => "Gateway",
            Self::ListenerSet(_) => "ListenerSet",
        }
    }
}

/// Which of the data plane's parents `parent`, of a route in `route_namespace`, is, if any.
fn parent_of<'a>(
    parent: &ParentRef<'_>,
    route_namespace: &str,
    gateway: &'a GatewayOutcome,
) -> Option<Parent<'a>> {
    if parent.group != GROUP {
        return None;
    }
    let namespace = parent.namespace.unwrap_or(route_namespace);
    let is = |object: &Object| object.namespace == namespace && object.name == parent.name;
    match parent.kind {
        "Gateway" if is(&gateway.gateway) => Some(Parent::Gateway),
        "ListenerSet" => gateway
            .sets
            .iter()
            .find(|set| is(&set.set))
            .map(Parent::ListenerSet),
        _ => None,
    }
}

/// The listeners `parent`, which is `kind`, attaches `route` to, or why none.
fn attach(
    route: &Routed<'_>,
    route_namespace: &str,
    parent: &ParentRef<'_>,
    kind: &Parent<'_>,
    gateway: &GatewayOutcome,
    cluster: &Indexed<'_>,
) -> Result<Vec<Attachment>, NotAttached> {
    let accepted = |listener: &&ListenerOutcome| listener.accepted();
    // The direct parent's listeners alone: a route naming the Gateway attaches to its own,
    // not its ListenerSets', and one naming a ListenerSet to that one's (GEP-1713).
    let set = match kind {
        Parent::Gateway => None,
        Parent::ListenerSet(set) if set.attached => Some(&set.set),
        Parent::ListenerSet(_) => return Err(NotAttached::SetNotAttached),
    };
    let named: Vec<&ListenerOutcome> = gateway
        .listeners
        .iter()
        .filter(|listener| listener.set.as_ref() == set)
        .filter(accepted)
        .filter(|l| parent.section_name.is_none_or(|section| section == l.name))
        .filter(|l| parent.port.is_none_or(|port| port == i32::from(l.port)))
        .collect();
    if named.is_empty() {
        return Err(NotAttached::NoMatchingParent);
    }
    let taking: Vec<&ListenerOutcome> = named
        .into_iter()
        .filter(|l| l.allowed.kinds.contains(&route.kind))
        .filter(|l| l.allowed.namespaces.allow(route_namespace, cluster))
        .collect();
    if taking.is_empty() {
        return Err(NotAttached::NotAllowedByListeners);
    }
    let own = route.hostnames;
    let mut attachments = Vec::new();
    for listener in taking {
        let met: Vec<String> = if own.is_empty() {
            vec![listener.hostname.clone().unwrap_or_else(|| "*".to_owned())]
        } else {
            own.iter()
                .filter_map(|hostname| intersection(listener.hostname.as_deref(), hostname))
                .collect()
        };
        if met.is_empty() {
            continue;
        }
        let others: Vec<&ListenerOutcome> = gateway
            .listeners
            .iter()
            .filter(accepted)
            .filter(|other| {
                (&other.set, &other.name) != (&listener.set, &listener.name)
                    && other.port == listener.port
            })
            .collect();
        let left: Vec<String> = met
            .into_iter()
            .filter(|hostname| {
                !others.iter().any(|other| {
                    other.hostname.as_deref().is_some_and(|theirs| {
                        more_specific(theirs, listener.hostname.as_deref())
                            && within(theirs, hostname)
                    })
                })
            })
            .collect();
        let mut hostnames: Vec<String> = Vec::with_capacity(left.len());
        for hostname in left {
            if !hostnames.contains(&hostname) {
                hostnames.push(hostname);
            }
        }
        attachments.push(Attachment {
            listener: listener.name.clone(),
            set: listener.set.clone(),
            hostnames,
        });
    }
    if attachments.is_empty() {
        return Err(NotAttached::NoMatchingListenerHostname);
    }
    Ok(attachments)
}

/// A Gateway API hostname's suffix, if it is a wildcard: `example.com` of `*.example.com`.
fn wildcard(hostname: &str) -> Option<&str> {
    hostname.strip_prefix("*.")
}

/// Whether the exact name, or wildcard suffix, `name` lies under the suffix `suffix`, by at
/// least one more label: `a.example.com` under `example.com`.
fn under(suffix: &str, name: &str) -> bool {
    name.len() > suffix.len() + 1
        && name.ends_with(suffix)
        && name.as_bytes()[name.len() - suffix.len() - 1] == b'.'
}

/// The hosts a listener of hostname `listener` (every host, none) and a route of hostname
/// `route` both cover, as one hostname, as the spec meets them; none where they cover none
/// alike. A Gateway API wildcard covers one label or more.
fn intersection(listener: Option<&str>, route: &str) -> Option<String> {
    let Some(listener) = listener else {
        return Some(route.to_owned());
    };
    match (wildcard(listener), wildcard(route)) {
        (None, None) => (listener == route).then(|| listener.to_owned()),
        (None, Some(theirs)) => under(theirs, listener).then(|| listener.to_owned()),
        (Some(ours), None) => under(ours, route).then(|| route.to_owned()),
        (Some(ours), Some(theirs)) => {
            if theirs == ours || under(ours, theirs) {
                Some(route.to_owned())
            } else if under(theirs, ours) {
                Some(listener.to_owned())
            } else {
                None
            }
        }
    }
}

/// Whether the listener hostname `theirs` is more specific than `ours` (none: every host),
/// as the router ranks hostnames: an exact name before any wildcard, a longer wildcard
/// before a shorter, anything before none.
fn more_specific(theirs: &str, ours: Option<&str>) -> bool {
    let Some(ours) = ours else {
        return true;
    };
    match (wildcard(theirs), wildcard(ours)) {
        (None, Some(_)) => true,
        (Some(t), Some(o)) => t.len() > o.len(),
        _ => false,
    }
}

/// Whether every host the hostname `hostname` covers is the listener hostname `theirs`'s:
/// it is that name, or under that wildcard.
fn within(theirs: &str, hostname: &str) -> bool {
    if theirs == hostname {
        return true;
    }
    match (wildcard(theirs), wildcard(hostname)) {
        (Some(suffix), None) => under(suffix, hostname),
        (Some(suffix), Some(inner)) => under(suffix, inner),
        _ => false,
    }
}

/// The claim of no rules each accepted HTTP or HTTPS listener's hostname makes, so that no
/// less specific claim serves it (listener isolation): `gateway/<namespace>/<name>/<listener>`,
/// on the data plane's listeners that serve it.
pub(crate) fn claims(gateway: &GatewayOutcome) -> Vec<Route> {
    gateway
        .listeners
        .iter()
        .filter_map(|listener| {
            let served = listener.served.as_ref().ok()?;
            let hostname = listener.hostname.as_ref()?;
            // A TLS listener's hosts are the SNI router's: an HTTP route is never for it.
            if listener.passes_through {
                return None;
            }
            // Named after whose listener it is: names are unique within a Gateway or a
            // ListenerSet alone.
            let stater = listener.set.as_ref().unwrap_or(&gateway.gateway);
            let kind = if listener.set.is_some() {
                "listenerset"
            } else {
                "gateway"
            };
            Some(Route {
                name: format!(
                    "{kind}/{}/{}/{}",
                    stater.namespace, stater.name, listener.name
                ),
                listeners: served.clone(),
                hostnames: vec![claim(hostname)],
                rules: Vec::new(),
                rate_limits: Vec::new(),
            })
        })
        .collect()
}

/// A Gateway API hostname as the config claims it: its wildcard one label or more, never
/// falling through (03 §4).
pub(crate) fn claim(hostname: &str) -> Hostname {
    Hostname {
        name: hostname.to_owned(),
        wildcard: wildcard(hostname).map(|_| Wildcard::AnyLabels),
        falls_through: false,
    }
}

/// A host a claim of one API takes from a claim of the other: the second covers it, is less
/// specific and does not fall through, so serves it no longer (04, "one rule ranks them
/// both").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taken {
    /// The route of the claim that takes the host.
    pub by: String,
    /// The hostname it claims.
    pub hostname: String,
    /// The route of the claim it is taken from.
    pub from: String,
    /// That claim's hostname.
    pub from_hostname: String,
}

impl fmt::Display for Taken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} claims {}, taking it from {}'s {}, which does not fall through",
            described(&self.by),
            self.hostname,
            described(&self.from),
            self.from_hostname
        )
    }
}

/// A route's object, from its name: `Ingress shop/web`, `Gateway edge/web listener api`,
/// `ListenerSet shop/team listener api`, `HTTPRoute shop/web`, `GRPCRoute shop/calls`.
fn described(route: &str) -> String {
    let mut parts = route.splitn(4, '/');
    let (api, namespace, name, rest) = (parts.next(), parts.next(), parts.next(), parts.next());
    match (api, namespace, name) {
        (Some("ingress"), Some(namespace), Some(name)) => format!("Ingress {namespace}/{name}"),
        (Some("gateway"), Some(namespace), Some(name)) => format!(
            "Gateway {namespace}/{name} listener {}",
            rest.unwrap_or_default()
        ),
        (Some("listenerset"), Some(namespace), Some(name)) => format!(
            "ListenerSet {namespace}/{name} listener {}",
            rest.unwrap_or_default()
        ),
        (Some("httproute"), Some(namespace), Some(name)) => format!("HTTPRoute {namespace}/{name}"),
        (Some("grpcroute"), Some(namespace), Some(name)) => format!("GRPCRoute {namespace}/{name}"),
        _ => route.to_owned(),
    }
}

/// The API whose objects a config route is made from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Api {
    Ingress,
    Gateway,
}

/// Which API a config route is of, by its name.
fn api(route: &Route) -> Option<Api> {
    if route.name.starts_with("ingress/") {
        Some(Api::Ingress)
    } else if ["gateway/", "listenerset/", "httproute/", "grpcroute/"]
        .iter()
        .any(|prefix| route.name.starts_with(prefix))
    {
        Some(Api::Gateway)
    } else {
        None
    }
}

/// Every host a claim of one API takes from a claim of the other among `routes`, where the
/// router ranks the two together: on a listener they share. Each taking is said once,
/// though an object's config routes on several listeners may each take it.
pub(crate) fn taken(routes: &[Route]) -> Vec<Taken> {
    let apis: Vec<_> = routes.iter().map(api).collect();
    if ![Api::Ingress, Api::Gateway]
        .iter()
        .all(|api| apis.contains(&Some(*api)))
    {
        return Vec::new();
    }
    // The claims a host can be taken from, by listener and what they cover ([`covering`]), each
    // a route's place and its hostname's: looked up by all that covers a host, as comparing
    // every claim with every other grows as their square.
    let mut claims = BTreeMap::<(&str, Option<&str>), Vec<_>>::new();
    for (at, from) in routes.iter().enumerate() {
        for listener in &from.listeners {
            for (nth, theirs) in from.hostnames.iter().enumerate() {
                let suffix = wildcard(&theirs.name);
                if !theirs.falls_through && (suffix.is_some() || theirs.name == "*") {
                    claims
                        .entry((listener, suffix))
                        .or_default()
                        .push((at, nth));
                }
            }
        }
    }
    let mut found = Vec::new();
    let mut said = BTreeSet::new();
    for (by, by_api) in routes.iter().zip(&apis) {
        if by_api.is_none() {
            continue;
        }
        // Each claim it takes a host from: the route, which of `by`'s hostnames takes it,
        // and which of the route's it is taken from, in that order.
        let mut takings = BTreeSet::new();
        for (ours, hostname) in by.hostnames.iter().enumerate() {
            for suffix in covering(&hostname.name) {
                for listener in &by.listeners {
                    let key = (listener.as_str(), suffix);
                    for &(at, nth) in claims.get(&key).into_iter().flatten() {
                        if apis[at].is_some() && apis[at] != *by_api {
                            takings.insert((at, ours, nth));
                        }
                    }
                }
            }
        }
        for (at, ours, nth) in takings {
            let (hostname, from) = (&by.hostnames[ours], &routes[at]);
            let theirs = &from.hostnames[nth];
            if takes(hostname, theirs) {
                let taken = Taken {
                    by: by.name.clone(),
                    hostname: hostname.name.clone(),
                    from: from.name.clone(),
                    from_hostname: theirs.name.clone(),
                };
                if said.insert(taken.to_string()) {
                    found.push(taken);
                }
            }
        }
    }
    found
}

/// What the claims that can take in the hosts `name` claims cover: every host, none here, and
/// the suffix of each wildcard it lies under. Which of them do, [`takes`] says.
fn covering(name: &str) -> impl Iterator<Item = Option<&str>> {
    let name = wildcard(name).unwrap_or(name);
    let suffixes = name
        .match_indices('.')
        .map(|(dot, _)| Some(&name[dot + 1..]));
    std::iter::once(None).chain(suffixes)
}

/// Whether the claim `ours` takes hosts from the claim `theirs`: `theirs` covers every host
/// `ours` does, and is less specific, so that the router gives `ours` those hosts alone.
fn takes(ours: &Hostname, theirs: &Hostname) -> bool {
    if theirs.name == "*" {
        return ours.name != "*";
    }
    let Some(suffix) = wildcard(&theirs.name) else {
        return false;
    };
    match wildcard(&ours.name) {
        // An exact name under a wildcard.
        None if ours.name != "*" => match theirs.wildcard {
            Some(Wildcard::OneLabel) => {
                under(suffix, &ours.name)
                    && !ours.name[..ours.name.len() - suffix.len() - 1].contains('.')
            }
            _ => under(suffix, &ours.name),
        },
        // A longer wildcard under one of one label or more; under one of one label, none is.
        Some(inner) => theirs.wildcard != Some(Wildcard::OneLabel) && under(suffix, inner),
        None => false,
    }
}

/// What a route's rules come to: its config routes, one for each listener it is attached to,
/// and the upstreams they lead to; the rules left out, each with why; the rules that answer
/// for all they match, each with why, those naming a filter that is not there apart; the
/// backends whose share is answered, each with why;
/// and the mirrors left off, each with why.
#[derive(Debug, Default)]
pub(crate) struct Translated {
    pub(crate) routes: Vec<Route>,
    pub(crate) upstreams: BTreeMap<String, Upstream>,
    pub(crate) cors: BTreeMap<String, Cors>,
    pub(crate) left_out: Vec<(usize, String)>,
    pub(crate) answered: Vec<(usize, String)>,
    pub(crate) unresolved: Vec<(usize, RefProblem)>,
    pub(crate) invalid: Vec<(usize, RefProblem)>,
    pub(crate) mirrors_left_off: Vec<(usize, RefProblem)>,
    pub(crate) retries_capped: Vec<(usize, i64)>,
}

impl Translated {
    /// The rule `at` of `matches`, which names the filters `missing` that cannot be followed:
    /// one answering an error for all it matches, and not another rule in its place, until
    /// they can be; none where its matches cannot be built, as `refused` says, which leaves
    /// it out.
    pub(crate) fn without_filters(
        &mut self,
        at: usize,
        matches: Vec<Match>,
        missing: Vec<RefProblem>,
        refused: &impl Fn(&Rule, &Named) -> Option<String>,
    ) -> Option<Rule> {
        let why: Vec<&str> = missing.iter().map(|missing| missing.why.as_str()).collect();
        let standing = answering(matches, &why.join("; "));
        if let Some(why) = refused(&standing, &Named::default()) {
            self.left_out.push((at, why));
            return None;
        }
        self.unresolved
            .extend(missing.into_iter().map(|missing| (at, missing)));
        Some(standing)
    }
}

/// The rules of `route`, attached as `outcome` says, translated for the listeners of
/// `gateway` that serve each attachment; `refused` says why the data plane would refuse a
/// rule compiled alone with its upstreams, if it would, so that such a rule is left out by
/// itself. A rule with what translation cannot take answers 500 for all it matches, never
/// served with part of it ignored nor leaving its requests to another rule; one whose
/// matches cannot be built is left out (04 §2). Each rule that forwards is under the limits
/// `rate_limits` gathers for it where it is served (04 §4).
#[allow(clippy::too_many_arguments)]
pub(crate) fn translated(
    route: &HTTPRoute,
    outcome: &RouteOutcome,
    gateway: &GatewayOutcome,
    plane: &Plane,
    cluster: &Indexed<'_>,
    policies: &Policies<'_>,
    rate_limits: &RateLimits,
    auth: &Auth,
    route_policies: &RoutePolicies,
    access: &AccessPolicies,
    refused: impl Fn(&Rule, &Named) -> Option<String>,
) -> Translated {
    let mut translated = Translated::default();
    let route_namespace = namespace(&route.metadata);
    let route_name = route.metadata.name.as_deref().unwrap_or_default();
    // Each rule kept, with its name, which a RateLimitPolicy's `sectionName` names it by.
    let mut rules: Vec<(Rule, Option<&str>)> = Vec::new();
    for (at, rule) in route.spec.rules.iter().enumerate() {
        let matches = match matches(rule) {
            Ok(matches) => matches,
            Err(why) => {
                translated.left_out.push((at, why));
                continue;
            }
        };
        // The Filters it names first, as what they ask is of its backends and mirrors too.
        let naming = (rule.filters.iter().flatten())
            .filter_map(|filter| filter.extension_ref.as_ref())
            .map(|named| Naming {
                group: &named.group,
                kind: &named.kind,
                name: &named.name,
            });
        let asked = match filter::asked(naming, ("HTTPRoute", route_namespace), cluster) {
            Ok(asked) => Ok(asked),
            Err(Unserved::Invalid(why)) => Err(why),
            Err(Unserved::Unresolved(missing)) => {
                let standing = translated.without_filters(at, matches, missing, &refused);
                rules.extend(standing.map(|standing| (standing, rule.name.as_deref())));
                continue;
            }
        };
        let mut named = Named::default();
        let mut invalid = Vec::new();
        let mut left_off = Vec::new();
        let taken = asked.and_then(|asked| {
            let filtered = filtered(
                (rule.filters.iter().flatten())
                    .map(|filter| written(filter, (route_namespace, route_name, at))),
                &asked,
                ("HTTPRoute", route_namespace),
                plane,
                cluster,
                policies,
                &mut named,
                &mut left_off,
            )?;
            Ok((filtered, settings(rule)?))
        });
        if taken.is_err() {
            named = Named::default();
            left_off.clear();
        }
        let mut compiled = match &taken {
            Err(why) => answering(matches.clone(), why),
            Ok((
                Filtered {
                    filters,
                    redirect: Some(redirect),
                    cors,
                    grpc_web: _,
                },
                _,
            )) => Rule {
                matches: with_preflights(&matches, cors.is_some()),
                filters: filters.clone(),
                forward: None,
                redirect: Some(redirect.clone()),
                paths: None,
                rate_limits: Vec::new(),
                access: None,
                auth: None,
                cors: cors.clone(),
                compression: None,
            },
            Ok((
                Filtered {
                    filters,
                    redirect: None,
                    cors,
                    grpc_web,
                },
                settings,
            )) => Rule {
                matches: with_preflights(&matches, cors.is_some()),
                filters: filters.clone(),
                forward: Some(Forward {
                    backends: backends(
                        rule.backend_refs.iter().flatten().map(|written| {
                            let reference = Reference {
                                group: &written.group,
                                kind: &written.kind,
                                name: &written.name,
                                namespace: written.namespace.as_deref(),
                                port: written.port,
                            };
                            (written.weight, reference)
                        }),
                        *grpc_web,
                        ("HTTPRoute", route_namespace),
                        plane,
                        cluster,
                        policies,
                        (&mut named.upstreams, &mut invalid),
                    ),
                    timeouts: settings.timeouts.clone(),
                    retry: settings.retry.clone(),
                    grpc_web: *grpc_web,
                }),
                redirect: None,
                paths: None,
                rate_limits: Vec::new(),
                access: None,
                auth: None,
                cors: cors.clone(),
                compression: None,
            },
        };
        if taken.is_ok() {
            give_own_filters(
                &mut compiled,
                (rule.backend_refs.iter().flatten())
                    .map(|backend| own_filters(backend.filters.as_deref().unwrap_or_default())),
                &named,
                &mut invalid,
                &refused,
            );
        }
        if let Some(why) = refused(&compiled, &named) {
            // Refused for what the rule does, its matches answer 500 in its place; refused
            // for its matches, nothing could take its requests, and it is left out.
            let standing = answering(matches, &why);
            if refused(&standing, &Named::default()).is_some() {
                translated.left_out.push((at, why));
            } else {
                translated.answered.push((at, why));
                rules.push((standing, rule.name.as_deref()));
            }
            continue;
        }
        match taken {
            Err(why) => translated.answered.push((at, why)),
            Ok((_, settings)) => {
                translated
                    .retries_capped
                    .extend(settings.capped.map(|asked| (at, asked)));
                translated
                    .invalid
                    .extend(invalid.into_iter().map(|why| (at, why)));
                translated
                    .mirrors_left_off
                    .extend(left_off.into_iter().map(|why| (at, why)));
            }
        }
        translated.upstreams.extend(named.upstreams);
        translated.cors.extend(named.cors);
        rules.push((compiled, rule.name.as_deref()));
    }
    if !rules.is_empty() {
        translated.routes = config_routes(
            "httproute",
            outcome,
            gateway,
            &rules,
            rate_limits,
            auth,
            route_policies,
            access,
        );
    }
    translated
}

/// The config routes of the rules `rules` of a route attached as `outcome` says, one for each
/// listener of `gateway` that serves an attachment with hostnames left, those its claims:
/// `<kind>/<namespace>/<name>/<listener>`, the kind in lower case.
/// The config's name for a route's attachment to a listener:
/// `<kind>/<namespace>/<name>/<listener>`, a ListenerSet's listener named with its set, as a
/// listener's name is unique within its Gateway or ListenerSet alone.
pub(crate) fn attachment_name(
    kind: &str,
    outcome: &RouteOutcome,
    attachment: &Attachment,
) -> String {
    let on = match &attachment.set {
        Some(set) => format!("{}/{}/{}", set.namespace, set.name, attachment.listener),
        None => attachment.listener.clone(),
    };
    format!(
        "{kind}/{}/{}/{on}",
        outcome.route.namespace, outcome.route.name
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "a route's rules and each kind of policy they are under"
)]
pub(crate) fn config_routes(
    kind: &str,
    outcome: &RouteOutcome,
    gateway: &GatewayOutcome,
    rules: &[(Rule, Option<&str>)],
    rate_limits: &RateLimits,
    auth: &Auth,
    route_policies: &RoutePolicies,
    access: &AccessPolicies,
) -> Vec<Route> {
    let mut routes: Vec<Route> = Vec::new();
    for parent in &outcome.parents {
        let Ok(attachments) = &parent.attached else {
            continue;
        };
        for attachment in attachments {
            let Some(listener) = gateway.listeners.iter().find(|listener| {
                listener.set == attachment.set && listener.name == attachment.listener
            }) else {
                continue;
            };
            let (Ok(served), false) = (&listener.served, attachment.hostnames.is_empty()) else {
                continue;
            };
            let name = attachment_name(kind, outcome, attachment);
            if routes.iter().any(|known| known.name == name) {
                continue;
            }
            routes.push(Route {
                name,
                listeners: served.clone(),
                hostnames: attachment.hostnames.iter().map(|h| claim(h)).collect(),
                rules: rules
                    .iter()
                    .map(|(rule, rule_name)| {
                        let mut rule = on_port(rule, listener.port);
                        let place = Place {
                            attachment,
                            route: &outcome.route,
                            rule: *rule_name,
                        };
                        // A rule that redirects is under no limits (07 §2), and under auth
                        // as any other, but for a redirect to HTTPS, which the data plane
                        // lets by (03 §5). Its auth first: a limit keyed by what one
                        // establishes is on it only where it asks for that one.
                        // A plain-HTTP request sent to https is not asked (03 §5); any
                        // other on a port that validates no clients cannot show a
                        // certificate.
                        let to_https = gateway.ports.get(&listener.port)
                            == Some(&edgerush_config::Protocol::Http)
                            && rule.redirect.as_ref().is_some_and(|redirect| {
                                redirect.scheme == Some(edgerush_config::Scheme::Https)
                            });
                        let unvalidated: &[u16] =
                            if to_https || gateway.validated.contains_key(&listener.port) {
                                &[]
                            } else {
                                std::slice::from_ref(&listener.port)
                            };
                        rule.access = access.of_rule(&place);
                        rule.auth = auth.of_rule(&place, unvalidated);
                        if rule.forward.is_some() {
                            rate_limits.forwards(&outcome.route);
                            rule.rate_limits = rate_limits.of_rule(&place, rule.auth.as_ref());
                            rule.compression = route_policies.compression_of_rule(&place);
                        } else {
                            rate_limits.redirects(&outcome.route, *rule_name);
                        }
                        rule
                    })
                    .collect(),
                rate_limits: Vec::new(),
            });
        }
    }
    routes
}

/// A rule that answers 500 for every request its matches take, a call `UNAVAILABLE`,
/// saying why.
pub(crate) fn answering(matches: Vec<Match>, why: &str) -> Rule {
    Rule {
        matches,
        filters: Vec::new(),
        forward: Some(Forward {
            backends: vec![Backend {
                upstream: None,
                invalid: Some(why.to_owned()),
                weight: 1,
                filters: Vec::new(),
            }],
            timeouts: None,
            retry: None,
            grpc_web: false,
        }),
        redirect: None,
        paths: None,
        rate_limits: Vec::new(),
        access: None,
        auth: None,
        cors: None,
        compression: None,
    }
}

/// `rule` on a listener of `port`: a redirect that states neither scheme nor port sends the
/// client to the listener's port, as Gateway API has it, stated where it is not the
/// listener's scheme's default ([18 §2](../../../docs/18-redirects-and-rewrites.md)).
fn on_port(rule: &Rule, port: u16) -> Rule {
    let mut rule = rule.clone();
    if let Some(redirect) = &mut rule.redirect {
        // Plain HTTP listeners alone are served so far.
        if redirect.scheme.is_none() && redirect.port.is_none() && port != 80 {
            redirect.port = Some(port);
        }
    }
    rule
}

/// A rule's matches as the config has them, or why they cannot be built: a match of a type
/// translation does not read.
fn matches(rule: &HTTPRouteRules) -> Result<Vec<Match>, String> {
    rule.matches
        .iter()
        .map(|written| {
            let path = match written.path.r#type.as_str() {
                "Exact" => PathMatch::Exact(written.path.value.clone()),
                "PathPrefix" => PathMatch::Prefix(written.path.value.clone()),
                "RegularExpression" => PathMatch::Regex(written.path.value.clone()),
                other => {
                    return Err(format!(
                        "a path match of type `{other}` is not one translation reads"
                    ));
                }
            };
            let headers = written
                .headers
                .iter()
                .flatten()
                .map(|h| predicate(&h.name, &h.r#type, &h.value, "header"))
                .collect::<Result<Vec<_>, _>>()?;
            let query = written
                .query_params
                .iter()
                .flatten()
                .map(|q| predicate(&q.name, &q.r#type, &q.value, "query parameter"))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Match {
                path: Some(path),
                grpc: None,
                method: written.method.clone(),
                headers,
                query,
            })
        })
        .collect()
}

/// A rule's matches, and with them, for a rule with CORS, those of its preflights (04 §2).
/// A browser asks before a `PUT` with an `OPTIONS`, which a match that says `PUT` does not
/// take, so that the rule would never answer the preflights of its own requests. Each match
/// that names a method is given one beside it: the same, but for the method `OPTIONS`, one
/// `Origin`, and `Access-Control-Request-Method` the match's own method. Those are what make
/// a request a preflight to the data plane (03 §5), which answers every one itself: nothing
/// an added match takes reaches a backend that the rule as written does not send it. A
/// match that names no method takes its preflights already, and one of `OPTIONS` is its own.
fn with_preflights(matches: &[Match], cors: bool) -> Vec<Match> {
    let mut all = matches.to_vec();
    if cors {
        all.extend(matches.iter().filter_map(preflight_of));
    }
    all
}

/// The match of the preflights of the requests `written` takes, if it names their method.
fn preflight_of(written: &Match) -> Option<Match> {
    let method = written
        .method
        .as_deref()
        .filter(|method| *method != "OPTIONS")?;
    let mut headers = written.headers.clone();
    // One field, and not empty: a repeated header is judged by its fields joined by a comma
    // (03 §4), which no origin holds.
    headers.push(ValuePredicate {
        name: "origin".to_owned(),
        value: ValueMatch::Regex("[^,]+".to_owned()),
    });
    headers.push(ValuePredicate {
        name: "access-control-request-method".to_owned(),
        value: ValueMatch::Exact(method.to_owned()),
    });
    Some(Match {
        method: Some("OPTIONS".to_owned()),
        headers,
        ..written.clone()
    })
}

/// A rule's filters as the config has them: those done to a request or its answer, in the
/// order written, a redirect, its CORS by name, a filter's of its own or a Filter's, and
/// whether it bridges grpc-web.
#[derive(Debug)]
pub(crate) struct Filtered {
    pub(crate) filters: Vec<Filter>,
    pub(crate) redirect: Option<Redirect>,
    pub(crate) cors: Option<String>,
    pub(crate) grpc_web: bool,
}

/// A filter of a route of either kind as translation reads it, before its mirror's backend
/// is looked up.
pub(crate) enum Written<'a> {
    /// A filter done as written: a change to the request's or the answer's headers, or a URL
    /// rewrite.
    Done(Filter),
    /// A mirror of the share of requests said to the backend referred to.
    Mirror(Reference<'a>, Fraction),
    /// A redirect.
    Redirect(Redirect),
    /// The rule's CORS, by the name the config states it by.
    Cors(String, Cors),
    /// What a Filter named asks, read with every other the rule names ([`filter::asked`]).
    Named,
}

/// A backend's own filters as the config has them, or why one of them cannot be served: a
/// backend may have changes to the request's and the answer's headers, and a URL rewrite, and
/// no other type ([04 §2](../../../docs/04-control-plane.md)).
fn own_filters(filters: &[HTTPRouteRulesBackendRefsFilters]) -> Result<Vec<BackendFilter>, String> {
    filters.iter().map(own_filter).collect()
}

fn own_filter(filter: &HTTPRouteRulesBackendRefsFilters) -> Result<BackendFilter, String> {
    let missing = || no_settings(&filter.r#type);
    match filter.r#type.as_str() {
        "RequestHeaderModifier" => {
            let changes = filter
                .request_header_modifier
                .as_ref()
                .ok_or_else(missing)?;
            Ok(BackendFilter::RequestHeaderModifier(header_changes(
                changes.set.iter().flatten().map(|h| (&h.name, &h.value)),
                changes.add.iter().flatten().map(|h| (&h.name, &h.value)),
                changes.remove.iter().flatten(),
            )))
        }
        "ResponseHeaderModifier" => {
            let changes = filter
                .response_header_modifier
                .as_ref()
                .ok_or_else(missing)?;
            Ok(BackendFilter::ResponseHeaderModifier(header_changes(
                changes.set.iter().flatten().map(|h| (&h.name, &h.value)),
                changes.add.iter().flatten().map(|h| (&h.name, &h.value)),
                changes.remove.iter().flatten(),
            )))
        }
        "URLRewrite" => {
            let written = filter.url_rewrite.as_ref().ok_or_else(missing)?;
            let path = written
                .path
                .as_ref()
                .map(|path| {
                    path_change(
                        &path.r#type,
                        path.replace_full_path.as_deref(),
                        path.replace_prefix_match.as_deref(),
                    )
                })
                .transpose()?;
            Ok(BackendFilter::UrlRewrite(UrlRewrite {
                host: written.hostname.clone(),
                path,
            }))
        }
        "ExtensionRef" => {
            let named = filter.extension_ref.as_ref().ok_or_else(missing)?;
            Err(filter::not_a_backends(&Naming {
                group: &named.group,
                kind: &named.kind,
                name: &named.name,
            }))
        }
        other @ ("RequestMirror" | "RequestRedirect" | "CORS") => Err(not_a_backends(other)),
        other => Err(not_read(other)),
    }
}

/// A filter of the HTTPRoute of this namespace and name, of its rule `at`, as translation
/// reads it, or why translation cannot take it.
fn written<'a>(
    filter: &'a HTTPRouteRulesFilters,
    (namespace, name, at): (&str, &str, usize),
) -> Result<Written<'a>, String> {
    let missing = || no_settings(&filter.r#type);
    match filter.r#type.as_str() {
        "RequestHeaderModifier" => {
            let changes = filter
                .request_header_modifier
                .as_ref()
                .ok_or_else(missing)?;
            Ok(Written::Done(Filter::RequestHeaderModifier(
                header_changes(
                    changes.set.iter().flatten().map(|h| (&h.name, &h.value)),
                    changes.add.iter().flatten().map(|h| (&h.name, &h.value)),
                    changes.remove.iter().flatten(),
                ),
            )))
        }
        "ResponseHeaderModifier" => {
            let changes = filter
                .response_header_modifier
                .as_ref()
                .ok_or_else(missing)?;
            Ok(Written::Done(Filter::ResponseHeaderModifier(
                header_changes(
                    changes.set.iter().flatten().map(|h| (&h.name, &h.value)),
                    changes.add.iter().flatten().map(|h| (&h.name, &h.value)),
                    changes.remove.iter().flatten(),
                ),
            )))
        }
        "RequestRedirect" => {
            let written = filter.request_redirect.as_ref().ok_or_else(missing)?;
            Ok(Written::Redirect(redirected(written)?))
        }
        "URLRewrite" => {
            let written = filter.url_rewrite.as_ref().ok_or_else(missing)?;
            let path = written
                .path
                .as_ref()
                .map(|path| {
                    path_change(
                        &path.r#type,
                        path.replace_full_path.as_deref(),
                        path.replace_prefix_match.as_deref(),
                    )
                })
                .transpose()?;
            Ok(Written::Done(Filter::UrlRewrite(UrlRewrite {
                host: written.hostname.clone(),
                path,
            })))
        }
        "RequestMirror" => {
            let written = filter.request_mirror.as_ref().ok_or_else(missing)?;
            let fraction = mirrored(
                written.percent,
                written
                    .fraction
                    .as_ref()
                    .map(|fraction| (fraction.numerator, fraction.denominator)),
            )?;
            let to = &written.backend_ref;
            let reference = Reference {
                group: &to.group,
                kind: &to.kind,
                name: &to.name,
                namespace: to.namespace.as_deref(),
                port: to.port,
            };
            Ok(Written::Mirror(reference, fraction))
        }
        "CORS" => {
            let written = filter.cors.as_ref().ok_or_else(missing)?;
            let named = format!("httproute/{namespace}/{name}/{at}");
            Ok(Written::Cors(named, cors(written)))
        }
        "ExtensionRef" => {
            filter.extension_ref.as_ref().ok_or_else(missing)?;
            Ok(Written::Named)
        }
        other => Err(not_read(other)),
    }
}

/// A CORS filter as the config has it (03 §5): what it lists as written, credentials not
/// allowed unless it says, and its origins in the config's one spelling. What the data plane
/// would refuse of it (an origin that is none, a time of nothing) it refuses with the rule,
/// which then answers 500 (04 §2).
pub(crate) fn cors(written: &HTTPRouteRulesFiltersCors) -> Cors {
    let listed = |list: &Option<Vec<String>>| list.clone().unwrap_or_default();
    Cors {
        allow_origins: written
            .allow_origins
            .iter()
            .flatten()
            .map(|origin| spelt(origin))
            .collect(),
        allow_methods: listed(&written.allow_methods),
        allow_headers: listed(&written.allow_headers),
        expose_headers: listed(&written.expose_headers),
        allow_credentials: written.allow_credentials == Some(true),
        // The schema's is at least 1; anything less is the data plane's to refuse.
        max_age_s: u32::try_from(written.max_age).unwrap_or(0),
    }
}

/// An origin in the config's one spelling, which is a browser's: in lower case, a scheme and
/// a host meaning the same in any; and without its port where that is its scheme's own,
/// which Gateway API has an origin that states none assume.
fn spelt(origin: &str) -> String {
    let origin = origin.to_ascii_lowercase();
    let own = if origin.starts_with("https://") {
        ":443"
    } else if origin.starts_with("http://") {
        ":80"
    } else {
        return origin;
    };
    match origin.strip_suffix(own) {
        Some(without) => without.to_owned(),
        None => origin,
    }
}

/// Why a filter that has none of its type's settings cannot be taken.
pub(crate) fn no_settings(kind: &str) -> String {
    format!("a {kind} filter of no settings")
}

/// Why a filter of a type the route's kind does not have cannot be taken.
pub(crate) fn not_read(kind: &str) -> String {
    format!("a filter of type `{kind}` is not one translation reads")
}

/// Why a filter of a type a rule may have and a backend may not cannot be taken.
pub(crate) fn not_a_backends(kind: &str) -> String {
    format!("a filter of type `{kind}` is not one a backend may have, only its rule")
}

/// Gives each backend of `rule` its own filters, `written` in the order of its backends. One
/// that has a filter translation cannot take, or that the data plane would refuse, as
/// `refused` says, is invalid: its share alone is answered 500, a call `UNAVAILABLE`, never
/// sent on with the filter skipped, and it is said in `invalid`; the rule's other backends
/// are served ([04 §2](../../../docs/04-control-plane.md)).
pub(crate) fn give_own_filters(
    rule: &mut Rule,
    written: impl Iterator<Item = Result<Vec<BackendFilter>, String>>,
    named: &Named,
    invalid: &mut Vec<RefProblem>,
    refused: &impl Fn(&Rule, &Named) -> Option<String>,
) {
    for (at, own) in written.enumerate() {
        let Some(backend) = rule
            .forward
            .as_mut()
            .and_then(|forward| forward.backends.get_mut(at))
        else {
            return;
        };
        let Some(upstream) = backend.upstream.clone() else {
            // Invalid already, and said.
            continue;
        };
        let why = match own {
            Ok(own) if own.is_empty() => continue,
            Ok(own) => {
                backend.filters = own;
                // The backends after it have none yet, so what is refused is this one's. A
                // rule refused for its own part is refused with it, whatever is said here.
                match refused(rule, named) {
                    Some(why) => why,
                    None => continue,
                }
            }
            Err(why) => why,
        };
        let why = format!("backend {at}, {upstream}: {why}");
        if let Some(forward) = &mut rule.forward
            && let Some(backend) = forward.backends.get_mut(at)
        {
            backend.upstream = None;
            backend.invalid = Some(why.clone());
            backend.filters.clear();
        }
        invalid.push(RefProblem::new(RefReason::Unsupported, why));
    }
}

/// A rule's filters, `written` as translation reads them, as the config has them, its mirrors'
/// backends reached as `route`'s (its kind and namespace) are: the upstreams its mirrors copy
/// to and its CORS put in `named`, and the mirrors whose backend is not there or not permitted left off
/// and said in `left_off`, as the spec has them not configured; or why translation cannot
/// take them, the first filter's that it cannot. A request's header changes beside a redirect
/// are left out, as nothing goes upstream for them to change and nothing a client sees
/// differs; a mirror beside one cannot be, as its upstream would be sent nothing
/// ([18 §2](../../../docs/18-redirects-and-rewrites.md)), and nor can the grpc-web bridge
/// `asked` has. A mirror on a rule that bridges copies the native call, so its backend is
/// left off too where it is not spoken to in HTTP/2.
#[allow(clippy::too_many_arguments)]
pub(crate) fn filtered<'a>(
    written: impl Iterator<Item = Result<Written<'a>, String>>,
    asked: &Asked,
    route: (&str, &str),
    plane: &Plane,
    cluster: &Indexed<'_>,
    policies: &Policies<'_>,
    named: &mut Named,
    left_off: &mut Vec<RefProblem>,
) -> Result<Filtered, String> {
    let mut filters = Vec::new();
    let mut redirect = None;
    let mut cors = None;
    if let Some((name, stated)) = &asked.cors {
        named.cors.insert(name.clone(), stated.clone());
        cors = Some(name.clone());
    }
    for written in written {
        match written? {
            Written::Done(filter) => filters.push(filter),
            Written::Redirect(written) => redirect = Some(written),
            Written::Cors(name, stated) => {
                named.cors.insert(name.clone(), stated);
                cors = Some(name);
            }
            Written::Named => {}
            Written::Mirror(reference, fraction) => {
                let found = backend(&reference, route, plane, cluster, policies)
                    .and_then(|found| spoken_to(found, asked.grpc_web, || reference.said(route.1)));
                match found {
                    Ok((name, upstream)) => {
                        named.upstreams.insert(name.clone(), upstream);
                        filters.push(Filter::RequestMirror(Mirror {
                            upstream: name,
                            fraction,
                        }));
                    }
                    Err(why) => left_off.push(why),
                }
            }
        }
    }
    if redirect.is_some() {
        if filters
            .iter()
            .any(|filter| matches!(filter, Filter::RequestMirror(_)))
        {
            return Err(
                "a mirror beside a redirect, which sends nothing upstream to copy".to_owned(),
            );
        }
        if asked.grpc_web {
            return Err(
                "a grpc-web bridge beside a redirect, which sends nothing upstream to bridge to"
                    .to_owned(),
            );
        }
        filters.retain(|filter| !matches!(filter, Filter::RequestHeaderModifier(_)));
    }
    Ok(Filtered {
        filters,
        redirect,
        cors,
        grpc_web: asked.grpc_web,
    })
}

/// The share of requests a mirror copies: its percent, its fraction (numerator, denominator),
/// or every one.
pub(crate) fn mirrored(
    percent: Option<i32>,
    fraction: Option<(i32, i32)>,
) -> Result<Fraction, String> {
    let share = |numerator: i32, denominator: i32| match (
        u32::try_from(numerator),
        u32::try_from(denominator),
    ) {
        (Ok(numerator), Ok(denominator)) => Ok(Fraction {
            numerator,
            denominator,
        }),
        _ => Err(format!("a mirror of {numerator} in {denominator}")),
    };
    match (percent, fraction) {
        (Some(percent), _) => share(percent, 100),
        (None, Some((numerator, denominator))) => share(numerator, denominator),
        (None, None) => share(1, 1),
    }
}

/// Header changes as the config has them.
pub(crate) fn header_changes<'a>(
    set: impl Iterator<Item = (&'a String, &'a String)>,
    add: impl Iterator<Item = (&'a String, &'a String)>,
    remove: impl Iterator<Item = &'a String>,
) -> HeaderChanges {
    let header = |(name, value): (&String, &String)| Header {
        name: name.clone(),
        value: value.clone(),
    };
    HeaderChanges {
        set: set.map(header).collect(),
        add: add.map(header).collect(),
        remove: remove.cloned().collect(),
    }
}

/// A redirect as the config has it: the status written, 302 by the schema's default, and
/// the query kept ([18 §2](../../../docs/18-redirects-and-rewrites.md)).
fn redirected(written: &HTTPRouteRulesFiltersRequestRedirect) -> Result<Redirect, String> {
    let status = u16::try_from(written.status_code)
        .map_err(|_| format!("a redirect of status {}", written.status_code))?;
    let scheme = match written.scheme.as_deref() {
        None => None,
        Some("http") => Some(Scheme::Http),
        Some("https") => Some(Scheme::Https),
        Some(other) => {
            return Err(format!(
                "a redirect to scheme `{other}` is not one translation reads"
            ));
        }
    };
    let port = written
        .port
        .map(|port| u16::try_from(port).map_err(|_| format!("a redirect to port {port}")))
        .transpose()?;
    let path = written
        .path
        .as_ref()
        .map(|path| {
            path_change(
                &path.r#type,
                path.replace_full_path.as_deref(),
                path.replace_prefix_match.as_deref(),
            )
        })
        .transpose()?;
    Ok(Redirect {
        status,
        scheme,
        host: written.hostname.clone(),
        port,
        path,
        query: Query::Keep,
    })
}

/// A path change as the config has it, of its type and the replacement that type names.
fn path_change(kind: &str, full: Option<&str>, prefix: Option<&str>) -> Result<PathChange, String> {
    match (kind, full, prefix) {
        ("ReplaceFullPath", Some(full), _) => Ok(PathChange::ReplaceFull(full.to_owned())),
        ("ReplacePrefixMatch", _, Some(prefix)) => Ok(PathChange::ReplacePrefix(prefix.to_owned())),
        (other, ..) => Err(format!(
            "a path change of type `{other}` with no replacement of that type"
        )),
    }
}

/// A rule's timeouts and retry as the config has them, and the attempts its retry asked for
/// where they were more than the data plane makes.
#[derive(Debug)]
struct Settings {
    timeouts: Option<Timeouts>,
    retry: Option<Retry>,
    capped: Option<i64>,
}

/// The backoff before a first retry where a retry states none: Envoy's.
const BACKOFF_MS: u64 = 25;

/// How many times its base a backoff may double to: Envoy's, which Envoy Gateway leaves.
const BACKOFF_GROWTH: u64 = 10;

/// A rule's timeouts and retry as the config has them, or why translation cannot take them.
fn settings(rule: &HTTPRouteRules) -> Result<Settings, String> {
    let timeouts = rule.timeouts.as_ref().map(timeouts).transpose()?.flatten();
    let (retry, capped) = match &rule.retry {
        Some(written) => retry(written, timeouts.as_ref())?,
        None => (None, None),
    };
    Ok(Settings {
        timeouts,
        retry,
        capped,
    })
}

/// A rule's timeouts as the config has them: none where it states neither.
fn timeouts(written: &HTTPRouteRulesTimeouts) -> Result<Option<Timeouts>, String> {
    let request_ms = written.request.as_deref().map(milliseconds).transpose()?;
    let backend_request_ms = written
        .backend_request
        .as_deref()
        .map(milliseconds)
        .transpose()?;
    Ok(
        (request_ms.is_some() || backend_request_ms.is_some()).then_some(Timeouts {
            request_ms,
            backend_request_ms,
            tunnel_idle_ms: None,
        }),
    )
}

/// A rule's retry as the config has it, and the attempts it asked for where they were more
/// than the data plane makes, which are taken as its most (04 §2). None for no attempts. A
/// try that runs out of its own clock is sent again, as GEP-1731 has it, where it has one:
/// a `backendRequest` above 0, or the data plane's fixed clocks where the rule states no
/// timeout; with neither, the retry is for tries that could not connect and the statuses
/// it names.
fn retry(
    written: &HTTPRouteRulesRetry,
    timeouts: Option<&Timeouts>,
) -> Result<(Option<Retry>, Option<i64>), String> {
    let Ok(asked) = u32::try_from(written.attempts) else {
        return Err(format!("a retry of {} attempts", written.attempts));
    };
    if asked == 0 {
        return Ok((None, None));
    }
    let most = edgerush_config::MOST_ATTEMPTS;
    let capped = (asked > most).then_some(written.attempts);
    let http_statuses = written
        .codes
        .iter()
        .flatten()
        .map(|code| u16::try_from(*code).map_err(|_| format!("a retry on status {code}")))
        .collect::<Result<Vec<_>, _>>()?;
    // A wait of none at all is the data plane's least.
    let backoff_base_ms = written
        .backoff
        .as_deref()
        .map(milliseconds)
        .transpose()?
        .unwrap_or(BACKOFF_MS)
        .max(1);
    let on_timeout = timeouts.is_none_or(|timeouts| {
        timeouts
            .backend_request_ms
            .is_some_and(|backend_request| backend_request > 0)
    });
    Ok((
        Some(Retry {
            attempts: asked.min(most),
            http_statuses,
            grpc_statuses: Vec::new(),
            on_timeout,
            backoff_base_ms,
            backoff_max_ms: backoff_base_ms.saturating_mul(BACKOFF_GROWTH),
        }),
        capped,
    ))
}

/// A Gateway API duration in milliseconds (GEP-2257): one to four parts, each a number of
/// one to five digits and its unit, `h`, `m`, `s` or `ms`, `1h2m3s4ms`; or why it is not
/// one.
pub(crate) fn milliseconds(written: &str) -> Result<u64, String> {
    let bad = || format!("a duration of `{written}` is not one translation reads");
    let mut total: u64 = 0;
    let mut rest = written;
    let mut parts = 0;
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit()).ok_or_else(bad)?;
        if digits == 0 || digits > 5 {
            return Err(bad());
        }
        let (number, after) = rest.split_at(digits);
        let number: u64 = number.parse().map_err(|_| bad())?;
        let (unit, after) = if let Some(after) = after.strip_prefix("ms") {
            (1, after)
        } else if let Some(after) = after.strip_prefix('h') {
            (3_600_000, after)
        } else if let Some(after) = after.strip_prefix('m') {
            (60_000, after)
        } else if let Some(after) = after.strip_prefix('s') {
            (1_000, after)
        } else {
            return Err(bad());
        };
        // Five digits of hours each, four parts at most: far from u64's end.
        total += number * unit;
        parts += 1;
        rest = after;
    }
    if parts == 0 || parts > 4 {
        return Err(bad());
    }
    Ok(total)
}

/// A rule's backends as the config has them, `written` each with its weight, named by a
/// route of the kind and namespace `route`; their upstreams put in `upstreams` and those
/// whose share is answered said in `invalid`: among them, where the rule is `bridged`, one
/// not spoken to in HTTP/2.
pub(crate) fn backends<'a>(
    written: impl Iterator<Item = (i32, Reference<'a>)>,
    bridged: bool,
    route: (&str, &str),
    plane: &Plane,
    cluster: &Indexed<'_>,
    policies: &Policies<'_>,
    (upstreams, invalid): (&mut BTreeMap<String, Upstream>, &mut Vec<RefProblem>),
) -> Vec<Backend> {
    let mut backends = Vec::new();
    for (weight, reference) in written {
        // The schema holds a weight to 0–1,000,000.
        let weight = u32::try_from(weight).unwrap_or_default();
        let found = backend(&reference, route, plane, cluster, policies)
            .and_then(|found| spoken_to(found, bridged, || reference.said(route.1)));
        match found {
            Ok((name, upstream)) => {
                upstreams.insert(name.clone(), upstream);
                backends.push(Backend {
                    upstream: Some(name),
                    invalid: None,
                    weight,
                    filters: Vec::new(),
                });
            }
            Err(problem) => {
                backends.push(Backend {
                    upstream: None,
                    invalid: Some(problem.why.clone()),
                    weight,
                    filters: Vec::new(),
                });
                invalid.push(problem);
            }
        }
    }
    // A rule of no backend answers 500, a call `UNAVAILABLE`, as the spec has it: one
    // invalid backend says why.
    if backends.is_empty() {
        backends.push(Backend {
            upstream: None,
            invalid: Some("the rule names no backend".to_owned()),
            weight: 1,
            filters: Vec::new(),
        });
    }
    backends
}

/// `found`, the upstream a backend leads to; or why a rule that is `bridged` cannot send it
/// calls: gRPC is carried over HTTP/2 alone, which the Service's port, as `said` says it,
/// says it speaks (04 §4), never assumed of it.
pub(crate) fn spoken_to(
    found: (String, Upstream),
    bridged: bool,
    said: impl FnOnce() -> String,
) -> Result<(String, Upstream), RefProblem> {
    if !bridged || found.1.protocol == UpstreamProtocol::Http2 {
        return Ok(found);
    }
    Err(RefProblem::new(
        RefReason::UnsupportedProtocol,
        format!(
            "{} is spoken to in HTTP/1.1, and grpc-web is bridged to HTTP/2 alone: its port must \
             have appProtocol kubernetes.io/h2c",
            said()
        ),
    ))
}

/// A header's or query parameter's match, or why it is not one translation reads.
pub(crate) fn predicate(
    name: &str,
    kind: &str,
    value: &str,
    what: &str,
) -> Result<ValuePredicate, String> {
    let value = match kind {
        "Exact" => ValueMatch::Exact(value.to_owned()),
        "RegularExpression" => ValueMatch::Regex(value.to_owned()),
        other => {
            return Err(format!(
                "a {what} match of type `{other}` is not one translation reads"
            ));
        }
    };
    Ok(ValuePredicate {
        name: name.to_owned(),
        value,
    })
}

/// A backend a route names: for a request to go to, or a mirror to copy it to.
pub(crate) struct Reference<'a> {
    pub(crate) group: &'a str,
    pub(crate) kind: &'a str,
    pub(crate) name: &'a str,
    pub(crate) namespace: Option<&'a str>,
    pub(crate) port: Option<i32>,
}

impl Reference<'_> {
    /// The Service's port it names, from a route of `namespace`, as a report says it.
    fn said(&self, namespace: &str) -> String {
        let namespace = self.namespace.unwrap_or(namespace);
        let port = self.port.unwrap_or_default();
        format!("Service {namespace}/{} port {port}", self.name)
    }
}

/// The upstream a backend leads to, by name, as an Ingress backend of the same Service and
/// port does, spoken to as the referring route's kind calls (a GRPCRoute in HTTP/2); or why
/// it is invalid: its share answered, or a mirror to it left off. A Service of another
/// namespace is reached only where a ReferenceGrant there allows it.
fn backend(
    written: &Reference<'_>,
    (route_kind, route_namespace): (&str, &str),
    plane: &Plane,
    cluster: &Indexed<'_>,
    policies: &Policies<'_>,
) -> Result<(String, Upstream), RefProblem> {
    let calls = match route_kind {
        "GRPCRoute" => Calls::Grpc,
        "TLSRoute" | "TCPRoute" => Calls::Tunnel,
        "UDPRoute" => Calls::Datagrams,
        _ => Calls::Http,
    };
    service_backend(
        written,
        (GROUP, route_kind, route_namespace),
        calls,
        plane,
        cluster,
        policies,
    )
}

/// The upstream a Service and its port lead to, by name, for an object of the kind and
/// namespace `from` says that names it, spoken to as `calls`; or why it is invalid. One of
/// another namespace is reached only where a ReferenceGrant there allows objects of that
/// group and kind: a route's backend's, or an AuthPolicy's service's (04 §4).
pub(crate) fn service_backend(
    written: &Reference<'_>,
    (from_group, route_kind, route_namespace): (&str, &str, &str),
    calls: Calls,
    plane: &Plane,
    cluster: &Indexed<'_>,
    policies: &Policies<'_>,
) -> Result<(String, Upstream), RefProblem> {
    if !(written.group.is_empty() && written.kind == "Service") {
        return Err(RefProblem {
            reason: RefReason::InvalidKind,
            why: format!(
                "a backend of kind {}/{} is not one translation reads",
                written.group, written.kind
            ),
        });
    }
    let namespace = written.namespace.unwrap_or(route_namespace);
    reachable_from(
        cluster,
        (from_group, route_kind, route_namespace),
        ("Service", namespace, written.name),
    )
    .map_err(|why| RefProblem {
        reason: RefReason::NotPermitted,
        why,
    })?;
    let Some(port) = written.port else {
        return Err(RefProblem {
            reason: RefReason::NotFound,
            why: format!("Service {namespace}/{} is named with no port", written.name),
        });
    };
    let reference = IngressBackend {
        service: Some(IngressServiceBackend {
            name: written.name.to_owned(),
            port: Some(ServiceBackendPort {
                number: Some(port),
                name: None,
            }),
        }),
        resource: None,
    };
    // A port a policy may cover, which its status then says of the Gateway: none covers a
    // TLSRoute's, a TCPRoute's or a UDPRoute's backend (04 §2).
    if !matches!(calls, Calls::Tunnel | Calls::Datagrams)
        && let Some(service) = &reference.service
        && let Ok(Ok(found)) = crate::service_port(cluster, namespace, service, false)
    {
        policies.reach(namespace, written.name, found.name);
    }
    match backend_upstream(
        plane,
        cluster,
        policies,
        namespace,
        &reference,
        (calls, false),
    ) {
        Ok(Ok(found)) => Ok(found),
        Ok(Err(missing)) => Err(missing),
        Err(problem) => Err(RefProblem {
            reason: RefReason::Unsupported,
            why: problem.to_string(),
        }),
    }
}

/// Whether an object of the Gateway API's kind and namespace `from` may reach the core
/// object of the kind, namespace and name `to` says, or why not: one of its own namespace
/// always; another's only where a ReferenceGrant there allows it, and never one of a
/// namespace the control plane does not watch, where no grant can be seen, said as such
/// rather than as no grant there (04 §9).
pub(crate) fn reachable(
    cluster: &Indexed<'_>,
    (from_kind, from): (&str, &str),
    (kind, namespace, name): (&str, &str, &str),
) -> Result<(), String> {
    reachable_from(cluster, (GROUP, from_kind, from), (kind, namespace, name))
}

/// [`reachable`], for an object of `from_group`'s kind `from_kind`.
fn reachable_from(
    cluster: &Indexed<'_>,
    (from_group, from_kind, from): (&str, &str, &str),
    (kind, namespace, name): (&str, &str, &str),
) -> Result<(), String> {
    if namespace == from {
        return Ok(());
    }
    if cluster
        .watched
        .as_ref()
        .is_some_and(|watched| !watched.iter().any(|ours| ours == namespace))
    {
        return Err(format!(
            "{kind} {namespace}/{name} is in {namespace}, which the control plane does not \
             watch, so no ReferenceGrant there can be seen"
        ));
    }
    if granted(
        cluster,
        (from_group, from_kind, from),
        (kind, namespace, name),
    ) {
        Ok(())
    } else {
        Err(format!(
            "{kind} {namespace}/{name} is another namespace's, and no ReferenceGrant there \
             lets {from_kind}s of {from} reach it"
        ))
    }
}

/// Whether a ReferenceGrant in the namespace of `to` lets objects of the Gateway API's kind
/// and namespace `from` reach its core object of the kind and name `to` says: one whose
/// `from` names them and whose `to` names that object, or every object of its kind there.
/// Entries of each list are either-or, as the spec has it.
fn granted(
    cluster: &Indexed<'_>,
    (from_group, from_kind, from): (&str, &str, &str),
    (kind, namespace, name): (&str, &str, &str),
) -> bool {
    cluster.grants(namespace).iter().any(|grant| {
        grant.spec.from.iter().any(|theirs| {
            theirs.group == from_group && theirs.kind == from_kind && theirs.namespace == from
        }) && grant.spec.to.iter().any(|ours| {
            ours.group.is_empty()
                && ours.kind == kind
                && ours.name.as_deref().is_none_or(|theirs| theirs == name)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::{
        Taken, api, claim, intersection, milliseconds, spelt, taken, takes, with_preflights, within,
    };
    use edgerush_config::{
        Hostname, Match, PathMatch, Route, ValueMatch, ValuePredicate, Wildcard,
    };
    use proptest::prelude::*;

    #[test]
    fn durations_are_read_as_gep_2257_has_them() {
        for (written, ms) in [
            ("500ms", 500),
            ("0s", 0),
            ("10s", 10_000),
            ("1m", 60_000),
            ("2h", 7_200_000),
            ("1h2m3s4ms", 3_723_004),
            ("1s500ms", 1_500),
            ("99999h", 359_996_400_000),
        ] {
            assert_eq!(milliseconds(written), Ok(ms), "{written}");
        }
        for written in [
            "",
            "10",
            "s",
            "1x",
            "1.5s",
            "-1s",
            "100000s",
            "1h1h1h1h1h",
            " 1s",
            "1S",
        ] {
            assert!(milliseconds(written).is_err(), "{written}");
        }
    }

    #[test]
    fn hostnames_meet_as_the_spec_has_them() {
        let cases = [
            (None, "a.example.com", Some("a.example.com")),
            (None, "*.example.com", Some("*.example.com")),
            (
                Some("a.example.com"),
                "a.example.com",
                Some("a.example.com"),
            ),
            (Some("a.example.com"), "b.example.com", None),
            (
                Some("a.example.com"),
                "*.example.com",
                Some("a.example.com"),
            ),
            (
                Some("a.b.example.com"),
                "*.example.com",
                Some("a.b.example.com"),
            ),
            (Some("example.com"), "*.example.com", None),
            (
                Some("*.example.com"),
                "a.example.com",
                Some("a.example.com"),
            ),
            (Some("*.example.com"), "example.com", None),
            (
                Some("*.example.com"),
                "*.example.com",
                Some("*.example.com"),
            ),
            (
                Some("*.example.com"),
                "*.a.example.com",
                Some("*.a.example.com"),
            ),
            (
                Some("*.a.example.com"),
                "*.example.com",
                Some("*.a.example.com"),
            ),
            (Some("*.example.com"), "*.example.org", None),
            (Some("*.example.com"), "a.badexample.com", None),
        ];
        for (listener, route, met) in cases {
            assert_eq!(
                intersection(listener, route).as_deref(),
                met,
                "{listener:?} {route}"
            );
        }
    }

    #[test]
    fn a_hostname_is_within_a_listener_hostname_it_falls_under() {
        assert!(within("abc.foo.example.com", "abc.foo.example.com"));
        assert!(within("*.foo.example.com", "x.foo.example.com"));
        assert!(within("*.foo.example.com", "*.a.foo.example.com"));
        assert!(!within("*.foo.example.com", "*.foo.example.com.x"));
        assert!(!within("*.foo.example.com", "foo.example.com"));
        assert!(!within("abc.foo.example.com", "*.foo.example.com"));
    }

    #[test]
    fn a_claim_takes_hosts_from_a_less_specific_one_that_covers_them() {
        let ingress = |name: &str, wildcard| Hostname {
            name: name.to_owned(),
            wildcard,
            falls_through: false,
        };
        let any = ingress("*", None);
        let one = ingress("*.example.com", Some(Wildcard::OneLabel));
        assert!(takes(&claim("api.example.com"), &any));
        assert!(takes(&claim("api.example.com"), &one));
        assert!(!takes(&claim("a.b.example.com"), &one), "one label alone");
        assert!(!takes(&claim("*.a.example.com"), &one));
        assert!(takes(&claim("*.a.example.com"), &claim("*.example.com")));
        assert!(
            !takes(&claim("*.example.com"), &one),
            "equally specific: merged"
        );
        assert!(!takes(
            &claim("api.example.com"),
            &ingress("api.example.com", None)
        ));
        assert!(!takes(&any, &claim("*.example.com")));
        assert!(takes(
            &ingress("shop.example.com", None),
            &claim("*.example.com")
        ));
    }

    /// A route of `name` on `listeners`, claiming `hostname`.
    fn on(name: &str, listeners: &[&str], hostname: &str) -> Route {
        Route {
            name: name.to_owned(),
            listeners: listeners
                .iter()
                .map(|&listener| listener.to_owned())
                .collect(),
            hostnames: vec![claim(hostname)],
            rules: Vec::new(),
            rate_limits: Vec::new(),
        }
    }

    #[test]
    fn a_host_is_taken_only_on_a_listener_shared_and_said_once() {
        let site = "ingress/shop/site/shop.example.com";
        let redirect = "ingress/shop/site/shop.example.com/https-redirect";
        let said = |routes: &[Route]| -> Vec<String> {
            taken(routes).iter().map(ToString::to_string).collect()
        };
        let pages = "HTTPRoute shop/pages's *.example.com";
        let once = [format!(
            "Ingress shop/site claims shop.example.com, taking it from {pages}, which does not fall through"
        )];
        // The redirect, on the plain HTTP port, meets no route there.
        assert_eq!(
            said(&[
                on("httproute/shop/pages/https", &["port-443"], "*.example.com"),
                on(site, &["port-443"], "shop.example.com"),
                on(redirect, &["port-80"], "shop.example.com"),
            ]),
            once
        );
        // The HTTPRoute on both ports: taken on each, said once.
        assert_eq!(
            said(&[
                on("httproute/shop/pages/http", &["port-80"], "*.example.com"),
                on("httproute/shop/pages/https", &["port-443"], "*.example.com"),
                on(site, &["port-443"], "shop.example.com"),
                on(redirect, &["port-80"], "shop.example.com"),
            ]),
            once
        );
        // Routes on no listener in common take nothing from each other.
        assert_eq!(
            said(&[
                on("httproute/shop/pages/https", &["port-443"], "*.example.com"),
                on(redirect, &["port-80"], "shop.example.com"),
            ]),
            Vec::<String>::new()
        );
    }

    /// [`taken`], plainly: every claim compared with every other.
    fn taken_plainly(routes: &[Route]) -> Vec<Taken> {
        let mut found: Vec<Taken> = Vec::new();
        for by in routes {
            for from in routes {
                let shared = by.listeners.iter().any(|on| from.listeners.contains(on));
                let (Some(ours), Some(theirs)) = (api(by), api(from)) else {
                    continue;
                };
                if ours == theirs || !shared {
                    continue;
                }
                for hostname in &by.hostnames {
                    for theirs in from.hostnames.iter().filter(|theirs| !theirs.falls_through) {
                        let taken = Taken {
                            by: by.name.clone(),
                            hostname: hostname.name.clone(),
                            from: from.name.clone(),
                            from_hostname: theirs.name.clone(),
                        };
                        let said = found.iter().any(|f| f.to_string() == taken.to_string());
                        if takes(hostname, theirs) && !said {
                            found.push(taken);
                        }
                    }
                }
            }
        }
        found
    }

    /// A route of either API, or of neither, on some of two listeners, of hostnames close
    /// enough to take from each other.
    fn any_route() -> impl Strategy<Value = Route> {
        let hostname = (
            prop::sample::select(vec![
                "*", "*.b", "*.a.b", "*.a.a.b", "b", "a.b", "a.a.b", "a.a.a.b", "xb", "x.xb",
                "*.xb", ".b", "a.", "*.",
            ]),
            prop::option::of(prop::sample::select(vec![
                Wildcard::OneLabel,
                Wildcard::AnyLabels,
            ])),
            any::<bool>(),
        )
            .prop_map(|(name, wildcard, falls_through)| Hostname {
                name: name.to_owned(),
                wildcard,
                falls_through,
            });
        (
            prop::sample::select(vec!["ingress", "httproute", "gateway", "other"]),
            0..3u8,
            prop::sample::subsequence(vec!["port-80", "port-443"], 0..=2),
            prop::collection::vec(hostname, 0..4),
        )
            .prop_map(|(kind, name, listeners, hostnames)| Route {
                name: format!("{kind}/shop/{name}/x"),
                listeners: listeners.into_iter().map(str::to_owned).collect(),
                hostnames,
                rules: Vec::new(),
                rate_limits: Vec::new(),
            })
    }

    proptest! {
        #[test]
        fn hosts_are_taken_as_comparing_every_claim_with_every_other_has_it(
            routes in prop::collection::vec(any_route(), 0..8),
        ) {
            prop_assert_eq!(taken(&routes), taken_plainly(&routes));
        }
    }

    /// An origin is written into the config as a browser writes one: lower case, and
    /// without the port that is its scheme's own, each scheme's and no other's.
    #[test]
    fn an_origin_is_put_into_the_configs_one_spelling() {
        for (written, expected) in [
            ("https://app.example.com", "https://app.example.com"),
            ("HTTPS://App.Example.com", "https://app.example.com"),
            ("https://app.example.com:443", "https://app.example.com"),
            ("http://localhost:80", "http://localhost"),
            ("https://app.example.com:80", "https://app.example.com:80"),
            ("http://app.example.com:443", "http://app.example.com:443"),
            (
                "https://app.example.com:1443",
                "https://app.example.com:1443",
            ),
            ("https://*.example.com:8443", "https://*.example.com:8443"),
            ("https://*:443", "https://*"),
            ("*", "*"),
        ] {
            assert_eq!(spelt(written), expected, "{written}");
        }
    }

    /// Only a match that names a method other than `OPTIONS` has a preflight's match beside
    /// it, and only on a rule with CORS; what else the match asks, its preflight's asks too.
    #[test]
    fn a_match_that_names_a_method_has_its_preflights_match_beside_it() {
        let matching = |method: Option<&str>| Match {
            path: Some(PathMatch::Prefix("/items".to_owned())),
            grpc: None,
            method: method.map(str::to_owned),
            headers: vec![ValuePredicate {
                name: "x-version".to_owned(),
                value: ValueMatch::Exact("2".to_owned()),
            }],
            query: vec![ValuePredicate {
                name: "draft".to_owned(),
                value: ValueMatch::Exact("1".to_owned()),
            }],
        };
        let written = [
            matching(Some("PUT")),
            matching(None),
            matching(Some("OPTIONS")),
        ];
        assert_eq!(with_preflights(&written, false), written);
        let all = with_preflights(&written, true);
        assert_eq!(all.len(), 4);
        assert_eq!(all[..3], written);
        let preflight = &all[3];
        assert_eq!(preflight.method.as_deref(), Some("OPTIONS"));
        assert_eq!(preflight.path, written[0].path);
        assert_eq!(preflight.query, written[0].query);
        let headers: Vec<(&str, &ValueMatch)> = preflight
            .headers
            .iter()
            .map(|header| (header.name.as_str(), &header.value))
            .collect();
        assert_eq!(
            headers,
            [
                ("x-version", &ValueMatch::Exact("2".to_owned())),
                ("origin", &ValueMatch::Regex("[^,]+".to_owned())),
                (
                    "access-control-request-method",
                    &ValueMatch::Exact("PUT".to_owned())
                ),
            ]
        );
    }
}
