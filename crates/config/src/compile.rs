//! From a config as the model states it to what a data plane runs: everything is checked,
//! names are resolved to positions, and every problem is reported with its place, not only
//! the first.

use crate::access::{CompiledAddressLists, compile_address_lists, rule_access};
use crate::auth::{
    Clash, CompiledAuth, CompiledMethod, ExternalProtocol, MOST_ISSUERS, compile_api_keys,
    compile_issuers, compile_users, rule_auth,
};
#[cfg(test)]
use crate::backends::Destination;
use crate::backends::{UpstreamId, WeightedBackends};
use crate::limits::{CompiledLimit, CompiledModel, compile_limits};
use crate::route::{
    BackendFilter, EncodedSlash, Filter, Forward, Fraction, GrpcMethod, HeaderChanges, Hostname,
    Match, PathChange, PathMatch, Query, Redirect, Route, RulePaths, Scheme, UrlRewrite,
    ValueMatch, ValuePredicate, Wildcard,
};
use crate::{
    AccessLog, Backend, Certificate, ClientValidation, CompiledTracing, Config, ConsistentHash,
    Cors, DnsName, DnsNameError, Endpoints, Forwarding, HealthCheck, Http3, Keepalive,
    KubernetesService, Listener, ListenerProxyProtocol, LoadBalancer, PathParameters, Probe,
    ProtectionQueue, Protocol, ProxyProtocolVersion, RateLimitMode, RequestId, Rule, ServiceName,
    ServiceNameError, SessionPersistence, SharingListener, SlowStart, UpstreamProtocol,
    VerifiedName, WellKnownAuthorities,
};
use edgerush_filters::forwarding::{ForwardingError, HeaderNames, TrustedProxies};
use edgerush_filters::{
    HeaderModifier, HeaderModifierError, PathModifier, PathModifierError, RedirectError,
    RewriteError,
};
use edgerush_router::{
    HeaderPredicate, HeaderPredicateError, HeaderPredicates, HostClaim, HostIndex, HostPattern,
    HostPatternError, PathPattern, PathPatternError, PatternSizes, QueryPredicate,
    QueryPredicateError, QueryPredicates, RegexError, Regexes, RouteMatch, Router, WildcardLabels,
};
use http::{HeaderName, Method};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;
use std::time::Duration;

/// Which rule a request was routed to: positions in the list of routes and in the route's
/// list of rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RuleId {
    /// The route's position in [`Config::routes`].
    pub route: usize,
    /// The rule's position in the route.
    pub rule: usize,
}

/// Which of a rule's matches a request was routed by: the rule, and the match's position
/// among the rule's matches, from 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MatchId {
    /// The rule.
    pub rule: RuleId,
    /// The match's position in the rule.
    pub position: usize,
}

/// Every listener's matches as its router is built from them, each labelled with its place:
/// what `edgerush explain` walks ([22 §4](../../../docs/22-explain-and-test.md)). Made by
/// [`compile_with_matches`]; a data plane never keeps them.
#[derive(Debug, Default)]
pub struct Matches {
    http: BTreeMap<String, Vec<RouteMatch<MatchId>>>,
    claims: BTreeMap<String, Vec<HostClaim<()>>>,
    sni: BTreeMap<String, Vec<RouteMatch<usize>>>,
}

impl Matches {
    /// The matches of the listener called `listener`, in the order its router was given
    /// them; none for a `tcp`, `tls` or `udp` listener, or a name there is no listener by.
    #[must_use]
    pub fn of(&self, listener: &str) -> &[RouteMatch<MatchId>] {
        self.http.get(listener).map_or(&[], Vec::as_slice)
    }

    /// The hostnames of the routes of no rules on the listener called `listener`, which its
    /// router claims and serves nothing on ([`Router::with_claims`]); none for a `tcp`,
    /// `tls` or `udp` listener, or a name there is no listener by.
    #[must_use]
    pub fn claims_of(&self, listener: &str) -> &[HostClaim<()>] {
        self.claims.get(listener).map_or(&[], Vec::as_slice)
    }

    /// The routes of the `tls` listener called `listener`, each a match on its hostnames
    /// alone — every path, no predicates, so that a walk ranks them by hostname and order as
    /// [`SniRouter`] does — and known by its position among [`SniRouter::routes`]; none for
    /// any other listener.
    #[must_use]
    pub fn sni_of(&self, listener: &str) -> &[RouteMatch<usize>] {
        self.sni.get(listener).map_or(&[], Vec::as_slice)
    }
}

/// A config compiled: fully resolved and immutable, what a snapshot is made of.
///
/// Made by [`compile`] alone, and only read after: its parts point into one another by
/// position (an [`UpstreamId`] is a position among the upstreams, a listener's routes are
/// positions among the routes), so none of them can be reordered or replaced from outside.
///
/// ```compile_fail,E0616
/// fn reorder(compiled: &mut edgerush_config::Compiled) {
///     compiled.upstreams.swap(0, 1);
/// }
/// ```
#[derive(Debug)]
pub struct Compiled {
    /// The listeners, in the order of their names, each with the routes that are for it.
    listeners: Vec<CompiledListener>,
    /// The upstreams, in the order of their names; an [`UpstreamId`] is a position here.
    upstreams: Vec<CompiledUpstream>,
    /// By position of the route, then of the rule. Each is shared on its own, so that a
    /// request can hold on to its rule without holding on to the whole config.
    rules: Vec<Vec<Arc<CompiledRule>>>,
    /// By position of the route: its name.
    route_names: Vec<String>,
    /// The data plane's own settings.
    data_plane: CompiledDataPlane,
    /// How its rate limits are enforced.
    rate_limiting: CompiledRateLimiting,
    /// How its requests are traced, if they are.
    tracing: Option<CompiledTracing>,
    /// The engine's limits, each at its position.
    limits: Vec<Arc<CompiledLimit>>,
    /// The issuers of JSON Web Tokens, by id: in the order of their names.
    issuers: Vec<Arc<edgerush_jwt::Issuer>>,
    /// By id: the issuer's name.
    issuer_names: Vec<String>,
    /// The limits keyed by what an authentication establishes that are named and on no
    /// rule whose requests pass it, each with that authentication: they count nothing.
    unplaced: Vec<(String, edgerush_rules::Method)>,
    /// What two of its sets both hold, set aside in each.
    clashes: Vec<Clash>,
    /// The headers its rules take API keys in, each once.
    key_headers: Arc<[HeaderName]>,
}

/// How a data plane enforces its rate limits, checked: its mode, with what the mode needs
/// ([06 §4](../../../docs/06-rate-limiting.md)).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum CompiledRateLimiting {
    /// None enforced: the limits are checked, and no request is marked as under them.
    #[default]
    Off,
    /// Each process on what it sees alone.
    Local {
        /// The bytes the keys may hold on the data plane, held once by its process; none
        /// when left out, for the data plane to work out from its memory
        /// ([`crate::memory`]).
        max_key_bytes: Option<u64>,
    },
    /// The key's owner in the service decides every request.
    Synchronous(CompiledSynchronous),
    /// Each process from its copies, sharing through the service.
    Asynchronous(CompiledRateLimitService),
}

/// The synchronous mode, checked: its owners, and how a request waits for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledSynchronous {
    /// The addresses a data plane first asks for the service's table: its seeds.
    pub addresses: Vec<String>,
    /// What its keys are hashed under, as every data plane hashes them.
    pub key_secret: KeySecret,
    /// How long a request waits for its owners' answers.
    pub timeout: Duration,
    /// What decides a request whose owner does not answer in time.
    pub when_unreachable: crate::WhenUnreachable,
    /// Timeouts in a row on a worker's own connection to a pod after which it asks the pod
    /// on a new one; at least 1.
    pub timeouts_before_reconnect: u32,
    /// How often each pod is checked.
    pub check_interval: Duration,
    /// How long a check waits for its answer before it is missed.
    pub check_timeout: Duration,
    /// Checks missed in a row that mark a pod down; at least 1.
    pub check_misses: u32,
    /// The bytes the keys may hold on the data plane, held once by its process; none when
    /// left out, for the data plane to work out from its memory ([`crate::memory`]).
    pub max_key_bytes: Option<u64>,
    /// Mutual TLS to the pods, if they are reached so.
    pub tls: Option<CompiledServiceTls>,
}

impl CompiledSynchronous {
    /// What `timeouts_before_reconnect` is when left out.
    const TIMEOUTS_BEFORE_RECONNECT: u32 = 2;
}

/// The 128 bits the service's keys are hashed under (`rate_limiting.service.key_secret`), as the
/// hash takes them: never shown, its `Debug` saying only that it is there.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KeySecret(pub [u64; 2]);

impl std::fmt::Debug for KeySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeySecret(..)")
    }
}

impl KeySecret {
    /// The secret `written` holds, if it is 32 hex digits.
    #[must_use]
    pub fn parse(written: &str) -> Option<Self> {
        if written.len() != 32 || !written.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let bits = u128::from_str_radix(written, 16).ok()?;
        let high = u64::try_from(bits >> 64).ok()?;
        let low = u64::try_from(bits & u128::from(u64::MAX)).ok()?;
        Some(Self([high, low]))
    }
}

/// Mutual TLS to the rate-limiting service's pods, the certificate shown found by its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledServiceTls {
    /// The certificates, in PEM, of the authorities trusted to vouch for the pods.
    pub authorities: Vec<String>,
    /// The SPIFFE ID the pods' certificates carry.
    pub pod_id: String,
    /// What the data plane shows the pods.
    pub certificate: NamedCertificate,
}

impl CompiledRateLimiting {
    /// Whether any limit is enforced.
    #[must_use]
    pub fn enforces(&self) -> bool {
        !matches!(self, Self::Off)
    }

    /// The cap of its keys as the config states it: the outer none where the mode keeps no
    /// keys, the inner where the config leaves the cap to the data plane.
    #[must_use]
    pub fn max_key_bytes(&self) -> Option<Option<u64>> {
        match self {
            Self::Off => None,
            Self::Local { max_key_bytes } => Some(*max_key_bytes),
            Self::Synchronous(synchronous) => Some(synchronous.max_key_bytes),
            Self::Asynchronous(service) => Some(service.max_key_bytes),
        }
    }
}

/// The asynchronous mode's service, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledRateLimitService {
    /// The addresses a data plane first asks for the store's table: its seeds.
    pub addresses: Vec<String>,
    /// What its keys are hashed under, as every data plane hashes them.
    pub key_secret: KeySecret,
    /// The time between the process's messages to the service.
    pub cycle: Duration,
    /// The bytes the keys may hold on the data plane, held once by its process; none when
    /// left out, for the data plane to work out from its memory ([`crate::memory`]).
    pub max_key_bytes: Option<u64>,
    /// Whether each cycle visits only the keys that need it.
    pub schedule_keys: bool,
    /// Mutual TLS to the pods, if they are reached so.
    pub tls: Option<CompiledServiceTls>,
}

impl CompiledRateLimitService {
    /// What `cycle_ms` is when left out.
    const CYCLE: Duration = Duration::from_millis(10);
}

/// The data plane's own settings, each at the value it runs with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledDataPlane {
    /// How long an endpoint that could not be connected to waits for its connect probe.
    pub set_aside: Duration,
    /// Whether addresses discovered or resolved are sent to whatever they are
    /// (experimental, 03 §6).
    pub unrestricted_egress: bool,
    /// The Service that selects the data plane's own pods, whose EndpointSlices say its
    /// zone (03 §6).
    pub own_service: Option<ServiceName>,
}

impl CompiledDataPlane {
    /// What `set_aside_ms` is when left out.
    const SET_ASIDE: Duration = Duration::from_secs(5);
}

impl Compiled {
    /// The listeners, in the order of their names, each with the routes that are for it.
    #[must_use]
    pub fn listeners(&self) -> &[CompiledListener] {
        &self.listeners
    }

    /// The upstreams, in the order of their names; an [`UpstreamId`] is a position here.
    #[must_use]
    pub fn upstreams(&self) -> &[CompiledUpstream] {
        &self.upstreams
    }

    /// The data plane's own settings.
    #[must_use]
    pub fn data_plane(&self) -> &CompiledDataPlane {
        &self.data_plane
    }

    /// How its rate limits are enforced.
    #[must_use]
    pub fn rate_limiting(&self) -> &CompiledRateLimiting {
        &self.rate_limiting
    }

    /// How its requests are traced; none if they are not.
    #[must_use]
    pub fn tracing(&self) -> Option<&CompiledTracing> {
        self.tracing.as_ref()
    }

    /// The rate-limiting service, in the asynchronous mode.
    #[must_use]
    pub fn rate_limit_service(&self) -> Option<&CompiledRateLimitService> {
        match &self.rate_limiting {
            CompiledRateLimiting::Asynchronous(service) => Some(service),
            CompiledRateLimiting::Off
            | CompiledRateLimiting::Local { .. }
            | CompiledRateLimiting::Synchronous(_) => None,
        }
    }

    /// The engine's limits, each at its [position](CompiledLimit::position).
    #[must_use]
    pub fn limits(&self) -> &[Arc<CompiledLimit>] {
        &self.limits
    }

    /// The limits keyed by what an authentication establishes that are named, and on no
    /// rule whose requests pass it, each with that authentication: left off every rule, they
    /// count nothing, which a person is told (07 §2).
    #[must_use]
    pub fn unplaced_limits(&self) -> &[(String, edgerush_rules::Method)] {
        &self.unplaced
    }

    /// What two of its sets of API keys or of users both hold, set aside in each, the rest
    /// served: not refused, but said, so that a person sees why those requests are 401
    /// (03 §5).
    #[must_use]
    pub fn clashes(&self) -> &[Clash] {
        &self.clashes
    }

    /// The issuers of JSON Web Tokens, each at its [id](edgerush_jwt::Issuer::id).
    #[must_use]
    pub fn issuers(&self) -> &[Arc<edgerush_jwt::Issuer>] {
        &self.issuers
    }

    /// The name of the issuer of JSON Web Tokens known by `id`.
    #[must_use]
    pub fn issuer_name(&self, id: usize) -> Option<&str> {
        self.issuer_names.get(id).map(String::as_str)
    }

    /// What to do with a request that was routed to `id`.
    #[must_use]
    pub fn rule(&self, id: RuleId) -> Option<&Arc<CompiledRule>> {
        self.rules.get(id.route)?.get(id.rule)
    }

    /// The upstream a rule's backend stands for.
    #[must_use]
    pub fn upstream(&self, id: UpstreamId) -> Option<&CompiledUpstream> {
        self.upstreams.get(id.0)
    }

    /// The name of the route at `route`, a position as a [`RuleId`] gives it.
    #[must_use]
    pub fn route_name(&self, route: usize) -> Option<&str> {
        self.route_names.get(route).map(String::as_str)
    }

    /// Every route's name, each at the route's position.
    #[must_use]
    pub fn route_names(&self) -> &[String] {
        &self.route_names
    }

    /// The headers its rules take API keys in, each once: whose values are never shown,
    /// whatever route a request is of.
    #[must_use]
    pub fn key_headers(&self) -> &Arc<[HeaderName]> {
        &self.key_headers
    }

    /// The rules of the route at `route`, in its order; none for a route there is not.
    #[must_use]
    pub fn rules_of(&self, route: usize) -> &[Arc<CompiledRule>] {
        self.rules.get(route).map_or(&[], Vec::as_slice)
    }
}

/// A listener and the router for the requests that come in there.
#[derive(Debug)]
pub struct CompiledListener {
    /// Its name in the config.
    pub name: String,
    /// The address to listen on.
    pub address: SocketAddr,
    /// What is spoken there.
    pub protocol: Protocol,
    /// What an `https` listener presents; `None` for any other.
    pub tls: Option<CompiledTls>,
    /// Whether it serves HTTP/3 as well, and how it says so; `https` listeners only.
    pub http3: Option<Http3>,
    /// Finds the rule a request belongs to, among the routes that are for this listener.
    pub router: Router<RuleId>,
    /// The routes that are for it, by their positions, as a [`RuleId`] gives them; none for
    /// a `tcp` or `tls` listener, whose routes are its `l4`, or a `udp` one, whose route is
    /// its `udp`.
    pub http_routes: Vec<usize>,
    /// Where a `tcp` or `tls` listener's connections go, and those an `https` listener
    /// passes through ([`CompiledListener::carries`]); `None` for any other HTTP listener.
    pub l4: Option<L4>,
    /// Where a `udp` listener's sessions go (24 in the docs); `None` for any other, and for a
    /// `udp` listener no route serves, which drops every datagram.
    pub udp: Option<L4Route>,
    /// How long a tunnel of this listener's may carry nothing before it is closed: an hour
    /// unless its config says otherwise. Only a `tcp` or `tls` listener, or an `https` one
    /// that passes connections through, has tunnels.
    pub tunnel_idle: Duration,
    /// How long a session of this listener's may carry nothing either way before it is
    /// ended: a minute unless its config says otherwise. Only a `udp` listener has sessions.
    pub session_idle: Duration,
    /// How many answers a session of this listener's expects for each datagram its client
    /// sends, after which it ends; `None` for a session ended by its idle bound alone, and
    /// for every listener but a `udp` one.
    pub session_answers: Option<NonZeroU32>,
    /// What it tells upstreams of a request's client; nothing for a `tcp`, `tls` or `udp`
    /// listener, which carries no requests.
    pub forwarding: CompiledForwarding,
    /// What it does with `X-Request-ID`; [`RequestId::Pass`] for a `tcp`, `tls` or `udp`
    /// listener, which carries no requests.
    pub request_id: RequestId,
    /// Whether `X-Forwarded-Client-Cert` is the gateway's alone: what any request came with
    /// taken off, and the certificate its client showed put on where it verified. False for
    /// a `tcp`, `tls` or `udp` listener, which carries no requests.
    pub forward_client_certificate: bool,
    /// What it makes of the parameters on a request path's segments: ignored, a request
    /// is routed on its path without them. [`edgerush_router::PathParameters::Match`] for
    /// a `tcp`, `tls` or `udp` listener, which carries no requests.
    pub path_parameters: edgerush_router::PathParameters,
    /// The senders whose PROXY protocol headers are believed, on a listener that reads one
    /// at the start of every connection; `None` for a listener that reads none.
    pub proxy_senders: Option<TrustedProxies>,
    /// Where its access log goes; `None` for a listener that logs nothing.
    pub access_log: Option<AccessLog>,
}

impl CompiledListener {
    /// Whether a connection carried, or a datagram, is judged by its client's address on any
    /// of its TCP, TLS and UDP routes: where none is, who the client is decides nothing.
    #[must_use]
    pub fn judges_clients(&self) -> bool {
        let carried: &[L4Route] = match &self.l4 {
            Some(L4::Tcp(route)) => std::slice::from_ref(route),
            Some(L4::Tls(routes)) => routes.routes(),
            None => &[],
        };
        carried
            .iter()
            .chain(&self.udp)
            .any(|route| route.access.is_some())
    }

    /// Whether its connections are told apart by their ClientHello before anything else is
    /// done with them: an `https` listener's that passes some through (17 §2 in the docs).
    /// A `tls` listener's are read for their route alone.
    #[must_use]
    pub fn sorts_by_hello(&self) -> bool {
        self.protocol == Protocol::Https && self.l4.is_some()
    }

    /// Whether a connection whose ClientHello asks for `name`, or for none, is carried
    /// rather than served: every one of a `tcp` or `tls` listener's; of an `https` one's,
    /// those for a listener sharing its port that passes its connections through, found as
    /// [`SharedListeners::of`] finds it. Never allocates.
    #[must_use]
    pub fn carries(&self, name: Option<&str>) -> bool {
        match self.protocol {
            Protocol::Tcp | Protocol::Tls => true,
            Protocol::Https => {
                self.l4.is_some()
                    && self
                        .tls
                        .as_ref()
                        .and_then(|tls| tls.shared_by.as_deref())
                        .is_some_and(|shared| shared.passes_through(name))
            }
            Protocol::Http | Protocol::Udp => false,
        }
    }
}

/// What an HTTP listener tells its upstreams of a request's client, compiled.
#[derive(Debug, Clone, Default)]
pub struct CompiledForwarding {
    /// The proxies whose `X-Forwarded-For` is believed.
    pub trusted_proxies: TrustedProxies,
    /// The headers taken off a request from anyone else.
    pub trusted_only_headers: HeaderNames,
}

/// How a passthrough listener's connections find their backends (17 in the docs).
#[derive(Debug)]
pub enum L4 {
    /// Every connection to the listener's one TCP route.
    Tcp(L4Route),
    /// By the name the ClientHello asks for.
    Tls(SniRouter),
}

impl L4 {
    /// The route of a connection to the listener: a `tcp` listener's one route, whatever is
    /// asked; for a `tls` one, the route [`SniRouter::route_at`] finds for the name the
    /// ClientHello asks for, with its position among the listener's routes. `None` for a
    /// `tls` connection that asks for no name, or for one no route covers. The passthrough
    /// path and `edgerush explain` both choose by this (22 §5 in the docs).
    #[must_use]
    pub fn route(&self, name: Option<&str>) -> Option<(Option<usize>, &L4Route)> {
        match (self, name) {
            (Self::Tcp(route), _) => Some((None, route)),
            (Self::Tls(routes), Some(name)) => {
                routes.route_at(name).map(|(at, route)| (Some(at), route))
            }
            (Self::Tls(_), None) => None,
        }
    }
}

/// A TCP or TLS route, compiled.
#[derive(Debug, Clone)]
pub struct L4Route {
    /// Its name in the config.
    pub name: String,
    /// Where its connections go.
    pub backends: WeightedBackends,
    /// Which clients they may come from, if it says ([03 §7](../../../docs/03-data-plane.md)).
    pub access: Option<crate::CompiledAccess>,
}

/// A `tls` listener's routes, by the hostnames they claim.
#[derive(Debug)]
pub struct SniRouter {
    routes: Vec<L4Route>,
    hosts: HostIndex<Vec<usize>>,
}

impl SniRouter {
    /// The route for a ClientHello that asks for `name`, in lower case: the most specific
    /// hostname that covers it, and among equally specific ones the route that came first.
    #[must_use]
    pub fn route(&self, name: &str) -> Option<&L4Route> {
        self.route_at(name).map(|(_, route)| route)
    }

    /// The same, with its position among [`SniRouter::routes`].
    #[must_use]
    pub fn route_at(&self, name: &str) -> Option<(usize, &L4Route)> {
        let group = self.hosts.lookup(name).next()?;
        let at = *group.first()?;
        Some((at, self.routes.get(at)?))
    }

    /// Every route of the listener's, each once.
    #[must_use]
    pub fn routes(&self) -> &[L4Route] {
        &self.routes
    }
}

/// What a rule does with its requests.
#[derive(Debug)]
pub struct CompiledRule {
    /// Changes to the request's headers before it goes to the upstream, if there are any:
    /// a rule that asks for none carries nothing to skip over.
    pub request_headers: Option<HeaderModifier>,
    /// Changes to the response's headers before it goes to the client, if there are any.
    pub response_headers: Option<HeaderModifier>,
    /// Another host, path or both for the upstream, if the rule asks for them.
    pub rewrite: Option<edgerush_filters::UrlRewrite>,
    /// The changes to a request on its way, in the order its filters are written, and
    /// where in it a mirror copies the request (18 §5).
    pub steps: Box<[Step]>,
    /// What each of its backends has done to its own requests and answers, by the backend's
    /// place among those with a share ([`WeightedBackends::pick_at`]); empty where none of
    /// them has anything done.
    pub by_backend: Box<[Option<BackendChanges>]>,
    /// What becomes of its requests.
    pub outcome: Outcome,
    /// Where copies of its requests go, if anywhere.
    pub mirrors: Vec<CompiledMirror>,
    /// Whether it takes a request whose path holds an encoded slash inside a segment
    /// (`paths: { encoded_slash: keep }`); every other rule refuses one (03 §11).
    pub keeps_encoded_slash: bool,
    /// The limits its requests are under — the data plane's, its route's and its own —
    /// in the order a decision takes them, the smallest bucket first; empty for none.
    pub limits: Box<[Arc<CompiledLimit>]>,
    /// Which clients its requests may come from, if it says
    /// ([03 §5](../../../docs/03-data-plane.md)): none costs a request one branch.
    pub access: Option<crate::CompiledAccess>,
    /// Who its requests must be, if it asks ([03 §5](../../../docs/03-data-plane.md)): none
    /// costs a request one branch.
    pub auth: Option<CompiledAuth>,
    /// Which origins' pages may read its answers, if it says
    /// ([03 §5](../../../docs/03-data-plane.md)): none costs a request one branch.
    pub cors: Option<Arc<edgerush_filters::cors::Cors>>,
    /// Which of its answers are compressed, if any is
    /// ([03 §5](../../../docs/03-data-plane.md)): none costs an answer one branch.
    pub compression: Option<edgerush_filters::compression::Compression>,
    /// The path all its matches state, as they write it, in a config that traces: what its
    /// requests' spans are named by. None where they state more than one, since which of
    /// them took a request is not kept.
    pub path: Option<Box<str>>,
}

/// What one backend has done to the requests it is sent and to its answers, after what its
/// rule does to them: at least one of the three.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendChanges {
    /// Changes to the request's headers, if there are any.
    pub request_headers: Option<HeaderModifier>,
    /// Changes to the answer's headers, if there are any.
    pub response_headers: Option<HeaderModifier>,
    /// Another host, path or both, each in place of what the rule's own rewrite gives.
    pub rewrite: Option<edgerush_filters::UrlRewrite>,
}

impl CompiledRule {
    /// What the backend at `at` among those with a share has done to its own, if anything:
    /// one look at an empty list for a rule whose backends have nothing done.
    #[must_use]
    pub fn of_backend(&self, at: usize) -> Option<&BackendChanges> {
        self.by_backend.get(at)?.as_ref()
    }

    /// Whether what it, or its backend at `at`, changes of a request's headers names `name`.
    #[must_use]
    pub fn changes(&self, at: usize, name: &HeaderName) -> bool {
        let own = self
            .of_backend(at)
            .and_then(|own| own.request_headers.as_ref());
        [self.request_headers.as_ref(), own]
            .into_iter()
            .flatten()
            .any(|changes| changes.names(name))
    }

    /// When a request is sent again, if ever: never, for a rule that does not forward.
    #[must_use]
    pub fn retry(&self) -> Option<&CompiledRetry> {
        match &self.outcome {
            Outcome::Forward { retry, .. } => retry.as_ref(),
            Outcome::Redirect(_) => None,
        }
    }

    /// The timeouts the rule states, if it states any: none leaves its requests to the
    /// data plane's fixed clocks.
    #[must_use]
    pub fn timeouts(&self) -> Option<&CompiledTimeouts> {
        match &self.outcome {
            Outcome::Forward { timeouts, .. } => timeouts.as_ref(),
            Outcome::Redirect(_) => None,
        }
    }
}

/// A rule's timeouts, checked. Each is `None` when it is not stated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompiledTimeouts {
    /// From the request's head arriving to its answer's end.
    pub request: Option<Timeout>,
    /// From a try's start to its answer's head.
    pub backend_request: Option<Timeout>,
    /// How long a WebSocket may carry nothing, once its upgrade is made.
    pub tunnel_idle: Option<std::time::Duration>,
}

/// A timeout a rule states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Timeout {
    /// None at all: Gateway API's `0s`.
    Off,
    /// This long.
    After(std::time::Duration),
}

impl Timeout {
    fn of_ms(ms: u64) -> Self {
        match ms {
            0 => Self::Off,
            ms => Self::After(std::time::Duration::from_millis(ms)),
        }
    }
}

/// One of the changes to a request on its way, in the order the rule's filters are
/// written. The rewrite and the header changes touch different things — the header changes
/// may not name `Host`, the rewrite changes only the target and `Host` — so the order
/// between them changes nothing; what it does change is what a mirror placed between them
/// is sent (18 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The rule's rewrite.
    Rewrite,
    /// The rule's changes to the request's headers.
    RequestHeaders,
    /// The mirror at this position among the rule's is sent the request as it stands here.
    /// Only a mirror with a change after it has a step: any other is sent the request as
    /// it goes upstream.
    Copy(usize),
}

/// What becomes of a rule's requests.
#[derive(Debug)]
pub enum Outcome {
    /// They are sent on to its backends.
    Forward {
        /// Where they go.
        backends: WeightedBackends,
        /// How long they may take, if the rule says.
        timeouts: Option<CompiledTimeouts>,
        /// When a request is sent again, if ever.
        retry: Option<CompiledRetry>,
        /// Whether browsers' grpc-web calls are bridged to native gRPC
        /// ([03 §5](../../../docs/03-data-plane.md)).
        grpc_web: bool,
    },
    /// They are answered with a redirect, and nothing goes upstream.
    Redirect(edgerush_filters::Redirect),
}

/// A rule's mirror, checked: where the copies go, and how many of the requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompiledMirror {
    /// The upstream the copies go to.
    pub upstream: UpstreamId,
    share: Share,
}

impl CompiledMirror {
    /// Whether the request `random` was drawn for is one of the share copied.
    #[must_use]
    pub fn takes(&self, random: u64) -> bool {
        self.share.takes(random)
    }
}

/// A share of requests, checked: so many out of so many, the first no more than the second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Share {
    numerator: u32,
    denominator: u32,
}

impl Share {
    /// The share `fraction` states; none if it is not one, more than all or out of none.
    #[must_use]
    pub fn of(fraction: Fraction) -> Option<Self> {
        let Fraction {
            numerator,
            denominator,
        } = fraction;
        (denominator > 0 && numerator <= denominator).then_some(Self {
            numerator,
            denominator,
        })
    }

    /// Whether the request `random` was drawn for, uniform over `u64`, is one of the share.
    #[must_use]
    pub fn takes(self, random: u64) -> bool {
        random % u64::from(self.denominator) < u64::from(self.numerator)
    }
}

/// A rule's retries, checked and in the form an answer is compared with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledRetry {
    /// Times a request may be sent again, beyond the first.
    pub attempts: u32,
    /// HTTP statuses that send it again.
    pub http_statuses: Vec<u16>,
    /// gRPC statuses that send a call again, one bit for each by its number.
    pub grpc_statuses: u32,
    /// Whether a try that ran out of time before its answer's head is sent again.
    pub on_timeout: bool,
    /// The wait before the first retry.
    pub backoff_base: std::time::Duration,
    /// The most a wait may double to.
    pub backoff_max: std::time::Duration,
}

impl CompiledRetry {
    /// Whether an answer with this HTTP status is one to send the request again for.
    #[must_use]
    pub fn on_status(&self, status: u16) -> bool {
        self.http_statuses.contains(&status)
    }

    /// Whether a call ended with this gRPC status, by number, is one to send again.
    #[must_use]
    pub fn on_grpc(&self, code: usize) -> bool {
        code < 32 && self.grpc_statuses & (1 << code) != 0
    }
}

/// gRPC's names for its codes, by number.
const GRPC_CODES: [&str; 17] = [
    "OK",
    "CANCELLED",
    "UNKNOWN",
    "INVALID_ARGUMENT",
    "DEADLINE_EXCEEDED",
    "NOT_FOUND",
    "ALREADY_EXISTS",
    "PERMISSION_DENIED",
    "RESOURCE_EXHAUSTED",
    "FAILED_PRECONDITION",
    "ABORTED",
    "OUT_OF_RANGE",
    "UNIMPLEMENTED",
    "INTERNAL",
    "UNAVAILABLE",
    "DATA_LOSS",
    "UNAUTHENTICATED",
];

/// The pattern a gRPC status a retry names must match, for the config file's schema: any of
/// gRPC's names but `OK`'s.
#[cfg(feature = "schema")]
pub(crate) fn retry_grpc_status_pattern() -> String {
    format!("^({})$", GRPC_CODES[1..].join("|"))
}

/// The HTTP statuses a retry may name: an answer that succeeded, or one still to come, is
/// nothing to try again for.
pub(crate) const RETRY_STATUSES: std::ops::RangeInclusive<u16> = 400..=599;

/// The most times a request may be sent again: beyond it a retry policy is a load
/// multiplier more than a remedy.
pub const MOST_ATTEMPTS: u32 = 5;

/// The largest a bound in seconds may be: 99,999 hours, the most a Gateway API duration
/// says (GEP-2257). Each is added to a clock where it is used, which a larger one could
/// overflow; this one fits however long the process has run.
pub(crate) const MOST_SECONDS: u64 = 99_999 * 3_600;

/// [`MOST_SECONDS`] in milliseconds, for a bound said in them.
pub(crate) const MOST_MILLISECONDS: u64 = MOST_SECONDS * 1_000;

/// `field` and its `seconds`, if they are more than [`MOST_SECONDS`].
fn too_long(field: &'static str, seconds: u64) -> Option<Problem> {
    (seconds > MOST_SECONDS).then_some(Problem::TooLong { field, seconds })
}

/// The limits a rule's requests are under ([`crate::limits`]): only a rule that forwards
/// has any, a limit named on a rule that does not being a problem. Compiled and checked in
/// every mode, `off` included, which marks no request as under them.
///
/// A limit keyed by what an authentication establishes counts only where requests pass
/// it, and is left off every other rule, wherever it is named (07 §2); one keyed by the
/// header the rule's authentication reads its credential from is a problem.
fn rule_limits(
    engine: &crate::limits::CompiledLimits,
    route: &Route,
    rule: &Rule,
    auth: Option<&CompiledAuth>,
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> Box<[Arc<CompiledLimit>]> {
    let route_place = Place::route(&route.name);
    if rule.forward.is_none() {
        if !rule.rate_limits.is_empty() {
            errors.push(place.problem(Problem::LimitsWithoutForward));
        }
        return Box::default();
    }
    let limits: Box<[Arc<CompiledLimit>]> = engine
        .for_rule(
            &route.rate_limits,
            &rule.rate_limits,
            &route_place,
            place,
            errors,
        )
        .into_vec()
        .into_iter()
        .filter(|limit| {
            limit
                .rule
                .established_by()
                .is_none_or(|needs| auth.is_some_and(|auth| auth.establishes(needs)))
        })
        .collect();
    // Keyed by the credential's header, a limit would count by the credential itself, held
    // on every pod its key reaches, or, the credential taken off before the limits read the
    // request, by nothing (#741's row 25).
    if let Some((header, instead)) = auth.and_then(CompiledAuth::credential) {
        for limit in &limits {
            let keyed_by_it =
                limit.rule.key_reads().iter().any(|(field, name)| {
                    *field == edgerush_rules::Named::Header && *name == header
                });
            if keyed_by_it {
                errors.push(place.problem(Problem::LimitKeyCredential {
                    limit: limit.name.clone(),
                    header: header.to_owned(),
                    instead,
                }));
            }
        }
    }
    if limits.len() > MOST_LIMITS {
        errors.push(place.problem(Problem::LimitsTooMany(limits.len())));
    }
    limits
}

/// The headers `rules` take API keys in, each once, those of a rule whose auth cannot be
/// served among them: its clients send their keys all the same.
fn key_headers(rules: &[Vec<Arc<CompiledRule>>]) -> Arc<[HeaderName]> {
    let mut headers = Vec::new();
    for rule in rules.iter().flatten() {
        if let Some(header) = rule.auth.as_ref().and_then(CompiledAuth::key_header)
            && !headers.contains(header)
        {
            headers.push(header.clone());
        }
    }
    headers.into()
}

/// The names of `field` that `limits`' keys read, each once, in the order they are first
/// read: the claims a token's check is asked for, so that a limit keyed by one finds it at
/// its place; what of an external service's allow is kept.
fn read_by_name(limits: &[Arc<CompiledLimit>], field: edgerush_rules::Named) -> Box<[Box<str>]> {
    let mut read: Vec<Box<str>> = Vec::new();
    for limit in limits {
        for (named, name) in limit.rule.key_reads() {
            if named == field && !read.iter().any(|held| **held == *name) {
                read.push(name.into());
            }
        }
    }
    read.into()
}

/// The limits keyed by what an authentication establishes that the config names, globally,
/// on a route or on a rule, and that are on no rule, each with that authentication, in the
/// order they are first named: left off every rule whose requests do not pass it, such a
/// limit counts nothing.
fn unplaced_limits(
    config: &Config,
    engine: &crate::limits::CompiledLimits,
    placed: &HashSet<String>,
) -> Vec<(String, edgerush_rules::Method)> {
    let global = config
        .limits
        .iter()
        .flat_map(|limits| limits.global.rate_limits.iter());
    let routes = config.routes.iter().flat_map(|route| {
        route
            .rate_limits
            .iter()
            .chain(route.rules.iter().flat_map(|rule| rule.rate_limits.iter()))
    });
    let mut unplaced: Vec<(String, edgerush_rules::Method)> = Vec::new();
    for name in global.chain(routes) {
        if placed.contains(name) || unplaced.iter().any(|(held, _)| held == name) {
            continue;
        }
        if let Some(needs) = engine
            .get(name)
            .and_then(|limit| limit.rule.established_by())
        {
            unplaced.push((name.clone(), needs));
        }
    }
    unplaced
}

/// The mode, as a refusal says it, if `rate_limiting` cannot run `model`. Local mode and the
/// synchronous mode run every model, `when_unreachable: local` as local mode does; the
/// asynchronous mode runs only buckets, as it cannot hold a window against a client bursting
/// on every data plane at each window's start or after a window idle (06 §4). Off runs none,
/// and refuses none.
const fn unsupported_in(
    model: &CompiledModel,
    rate_limiting: &CompiledRateLimiting,
) -> Option<&'static str> {
    match (model, rate_limiting) {
        (
            CompiledModel::FixedWindow { .. } | CompiledModel::RollingWindow { .. },
            CompiledRateLimiting::Asynchronous(_),
        ) => Some(
            "in the asynchronous mode, which runs only `bucket` limits: use a `bucket`, or the synchronous mode for a window",
        ),
        _ => None,
    }
}

/// What a key's cycle holds in the asynchronous mode: its allowance is a 16-bit field of the
/// key's word (06 §6).
const MOST_IN_A_CYCLE: u64 = 65_535;

/// The slack the asynchronous mode's buckets are read with, in nanoseconds: what a bucket
/// refills in it is added to the most a cycle may set (06 §6).
const ASYNCHRONOUS_SLACK: u64 = 100_000;

/// The largest burst a bucket of `count` requests a `window` (in nanoseconds) can have in the
/// asynchronous mode at `cycle`, 0 if none: what the cycle may set, the whole bucket with the
/// slack's refill and two cycles' refill (the cycle after a share keeps what the one before
/// left), each rounded up by one, and one carried, is to fit what a key's cycle holds. The
/// data plane's word takes the same sum; a test of the rate-limiting crate holds the two to
/// one answer.
#[must_use]
pub fn asynchronous_most_burst(count: NonZeroU64, window: NonZeroU64, cycle: Duration) -> u64 {
    let refilled = |span: u64| {
        let refilled = u128::from(count.get()) * u128::from(span) / u128::from(window.get());
        u64::try_from(refilled).unwrap_or(u64::MAX)
    };
    let cycle = u64::try_from(cycle.as_nanos()).unwrap_or(u64::MAX).max(1);
    let taken =
        u128::from(refilled(ASYNCHRONOUS_SLACK)) + 1 + 2 * (u128::from(refilled(cycle)) + 1) + 1;
    u64::try_from(u128::from(MOST_IN_A_CYCLE).saturating_sub(taken)).unwrap_or(0)
}

/// `limit`'s bucket, if it is faster than one request a nanosecond, which the synchronous
/// mode cannot run: its store spaces a bucket's requests by whole nanoseconds, and one faster
/// is refused rather than held to less.
fn bucket_past_a_nanosecond(limit: &CompiledLimit) -> Option<Problem> {
    let CompiledModel::Bucket { rate, .. } = &limit.model else {
        return None;
    };
    (limit.count > limit.window).then(|| Problem::LimitRatePastANanosecond { rate: rate.clone() })
}

/// `limit`'s bucket, if the asynchronous mode cannot run it at the service's `cycle`: if it
/// refills in under two cycles, as the copies the data planes decide from run up to a cycle
/// and a message behind the owner's bucket, and one that refills within about that refuses
/// clients within their rate (06 §4); or if it does not fit what a key's cycle holds, which
/// is refused, never held to less (06 §6). A rate no bucket can do both for is said alone.
fn bucket_for_cycles(limit: &CompiledLimit, cycle: Duration) -> Option<Problem> {
    let CompiledModel::Bucket { rate, burst } = &limit.model else {
        return None;
    };
    let window = u128::from(limit.window.get());
    // Two cycles' worth of the rate, in requests times the window: the burst times the window
    // is to be no less. Held to the most 128 bits hold, it is more than any bucket fits, and
    // the rate is refused as too fast; a cycle that long is refused besides.
    let needed = cycle
        .as_nanos()
        .saturating_mul(2)
        .saturating_mul(u128::from(limit.count.get()));
    let least = needed.div_ceil(window).max(1);
    let most = asynchronous_most_burst(limit.count, limit.window, cycle);
    if u128::from(most) < least {
        Some(Problem::LimitRateTooFastForACycle {
            rate: rate.clone(),
            cycle_ms: cycle.as_millis(),
        })
    } else if u128::from(burst.get()) * window < needed {
        Some(Problem::LimitBurstUnderTwoCycles {
            burst: burst.get(),
            rate: rate.clone(),
            cycle_ms: cycle.as_millis(),
            least,
        })
    } else if burst.get() > most {
        Some(Problem::LimitBurstPastACycle {
            burst: burst.get(),
            rate: rate.clone(),
            cycle_ms: cycle.as_millis(),
            most,
        })
    } else {
        None
    }
}

/// The most listeners a data plane has: what it sizes everything it keeps by listener to
/// when it starts, so that a listener a later config adds takes a slot already there and
/// nothing a request touches is made larger (03 §10 in the docs). A Gateway's 64, as many as
/// its CRD allows, and Ingress's own two (04 §2).
pub const MOST_LISTENERS: usize = 66;

/// The most memory a config's regular expressions may take once compiled, each distinct
/// pattern counted once: 32 MiB, some three thousand ordinary ones. A short pattern can take
/// hundreds of kilobytes, and a data plane holds two configs' while it changes from one to
/// the next.
pub const MOST_REGEX_BYTES: usize = 32 * 1024 * 1024;

impl Problem {
    /// Whether it is a regular expression there was no room for beside the others.
    fn is_no_room(&self) -> bool {
        matches!(
            self,
            Self::Path(PathPatternError::Regex(RegexError::NoRoom))
                | Self::Header {
                    reason: HeaderPredicateError::Regex(RegexError::NoRoom),
                    ..
                }
                | Self::Query {
                    reason: QueryPredicateError::Regex(RegexError::NoRoom),
                    ..
                }
        )
    }
}

/// The most limits a rule's requests can be under: which of them a request is under is
/// told in 64 bits.
pub const MOST_LIMITS: usize = 64;

/// How the data plane enforces its rate limits, checked: each mode with what it needs and
/// nothing it does not; the service, where there is one, with a pod at least and a cycle of
/// at least 1 ms.
fn rate_limiting(config: &Config, errors: &mut Vec<ConfigError>) -> CompiledRateLimiting {
    let Some(limiting) = config.rate_limiting.as_ref() else {
        return CompiledRateLimiting::Off;
    };
    let place = Place::of(Object::DataPlane);
    let mode = limiting.mode;
    let max_key_bytes = limiting.max_key_bytes;
    let uses_service = matches!(
        mode,
        RateLimitMode::Synchronous | RateLimitMode::Asynchronous
    );
    if mode == RateLimitMode::Off && limiting.max_key_bytes.is_some() {
        errors.push(place.problem(Problem::RateLimitingKeyBytesOff));
    }
    if !uses_service && limiting.service.is_some() {
        errors.push(place.problem(Problem::RateLimitingServiceUnused(mode_name(mode))));
    }
    let service = match (&limiting.service, uses_service) {
        (Some(service), true) => Some(service),
        (None, true) => {
            errors.push(place.problem(Problem::RateLimitingServiceMissing(mode_name(mode))));
            None
        }
        (_, false) => None,
    };
    if let Some(service) = service {
        if service.addresses.is_empty() {
            errors.push(place.problem(Problem::RateLimitServiceNoAddresses));
        }
        for address in &service.addresses {
            if !is_host_and_port(address) {
                errors.push(place.problem(Problem::RateLimitServiceAddress(address.clone())));
            }
        }
        match service.cycle_ms {
            Some(0) => errors.push(place.problem(Problem::RateLimitServiceCycleNever)),
            Some(cycle_ms) if cycle_ms > MOST_MILLISECONDS => {
                errors.push(place.problem(Problem::RateLimitServiceCycleTooLong(cycle_ms)));
            }
            _ => {}
        }
        if let Some(tls) = &service.tls {
            if tls.authorities.is_empty() {
                errors.push(place.problem(Problem::NoAuthority));
            }
            if !is_spiffe_id(&tls.pod_id) {
                let problem = Problem::RateLimitServicePodId(tls.pod_id.clone());
                errors.push(place.problem(problem));
            }
            if !config.certificates.contains_key(&tls.certificate) {
                let problem = Problem::UnknownCertificate(tls.certificate.clone());
                errors.push(place.problem(problem));
            }
        }
        // Said wrong, it is not said back: a refusal is logged.
        match &service.key_secret {
            None => errors.push(place.problem(Problem::RateLimitServiceKeySecretMissing)),
            Some(written) if KeySecret::parse(written).is_none() => {
                errors.push(place.problem(Problem::RateLimitServiceKeySecret));
            }
            Some(_) => {}
        }
        if mode == RateLimitMode::Synchronous {
            // The synchronous mode has no cycle of the data plane's and no levers: each
            // would be ignored, as if it did something.
            let asynchronous = [
                ("cycle_ms", service.cycle_ms.is_some()),
                ("schedule_keys", service.schedule_keys.is_some()),
            ];
            for (field, said) in asynchronous {
                if said {
                    errors.push(place.problem(Problem::RateLimitServiceAsynchronousOnly(field)));
                }
            }
        }
    }
    let synchronous = mode == RateLimitMode::Synchronous;
    match (&limiting.synchronous, synchronous) {
        (Some(_), false) => {
            errors.push(place.problem(Problem::RateLimitingSynchronousUnused(mode_name(mode))));
        }
        (None, true) => errors.push(place.problem(Problem::RateLimitingSynchronousMissing)),
        (Some(waiting), true) => {
            let never = [
                ("timeout_ms", waiting.timeout_ms == 0),
                (
                    "timeouts_before_reconnect",
                    waiting.timeouts_before_reconnect == Some(0),
                ),
                (
                    "health_check.interval_ms",
                    waiting.health_check.interval_ms == 0,
                ),
                (
                    "health_check.timeout_ms",
                    waiting.health_check.timeout_ms == 0,
                ),
                ("health_check.misses", waiting.health_check.misses == 0),
            ];
            for (field, zero) in never {
                if zero {
                    errors.push(place.problem(Problem::RateLimitingSynchronousZero(field)));
                }
            }
        }
        (None, false) => {}
    }
    // A certificate not found is refused above, and nothing is compiled.
    let tls = service
        .and_then(|service| service.tls.as_ref())
        .and_then(|tls| {
            Some(CompiledServiceTls {
                authorities: tls.authorities.clone(),
                pod_id: tls.pod_id.clone(),
                certificate: named(config, &tls.certificate)?,
            })
        });
    // Refused above if missing or said wrong, and nothing is compiled.
    let key_secret = service
        .and_then(|service| service.key_secret.as_deref())
        .and_then(KeySecret::parse);
    match mode {
        RateLimitMode::Off => CompiledRateLimiting::Off,
        RateLimitMode::Local => CompiledRateLimiting::Local { max_key_bytes },
        RateLimitMode::Synchronous => match (service, &limiting.synchronous, key_secret) {
            (Some(service), Some(waiting), Some(key_secret)) => {
                CompiledRateLimiting::Synchronous(CompiledSynchronous {
                    addresses: service.addresses.clone(),
                    key_secret,
                    timeout: Duration::from_millis(waiting.timeout_ms),
                    when_unreachable: waiting.when_unreachable,
                    timeouts_before_reconnect: waiting
                        .timeouts_before_reconnect
                        .unwrap_or(CompiledSynchronous::TIMEOUTS_BEFORE_RECONNECT),
                    check_interval: Duration::from_millis(waiting.health_check.interval_ms),
                    check_timeout: Duration::from_millis(waiting.health_check.timeout_ms),
                    check_misses: waiting.health_check.misses,
                    max_key_bytes,
                    tls,
                })
            }
            _ => CompiledRateLimiting::Off,
        },
        RateLimitMode::Asynchronous => match (service, key_secret) {
            (Some(service), Some(key_secret)) => {
                CompiledRateLimiting::Asynchronous(CompiledRateLimitService {
                    addresses: service.addresses.clone(),
                    key_secret,
                    cycle: service
                        .cycle_ms
                        .map_or(CompiledRateLimitService::CYCLE, Duration::from_millis),
                    max_key_bytes,
                    schedule_keys: service.schedule_keys.unwrap_or(true),
                    tls,
                })
            }
            _ => CompiledRateLimiting::Off,
        },
    }
}

/// A mode as it is written.
fn mode_name(mode: RateLimitMode) -> &'static str {
    match mode {
        RateLimitMode::Off => "off",
        RateLimitMode::Local => "local",
        RateLimitMode::Synchronous => "synchronous",
        RateLimitMode::Asynchronous => "asynchronous",
    }
}

fn timeouts(
    forward: &Forward,
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> Option<CompiledTimeouts> {
    let timeouts = forward.timeouts.as_ref()?;
    let compiled = CompiledTimeouts {
        request: timeouts.request_ms.map(Timeout::of_ms),
        backend_request: timeouts.backend_request_ms.map(Timeout::of_ms),
        tunnel_idle: timeouts
            .tunnel_idle_ms
            .map(std::time::Duration::from_millis),
    };
    if compiled == CompiledTimeouts::default() {
        errors.push(place.problem(Problem::TimeoutsEmpty));
        return None;
    }
    // An idle bound that never runs out would keep a peer that has gone, with no FIN or
    // reset to say so, until the data plane drains: "never" is written as a long bound.
    if timeouts.tunnel_idle_ms == Some(0) {
        errors.push(place.problem(Problem::TunnelIdleNever));
        return None;
    }
    // Gateway API's rule: the request's timeout takes in every try's, so none is longer. A
    // request of no limit bounds nothing, and a try of none is bounded by the request's.
    if let (Some(request @ 1..), Some(backend_request)) =
        (timeouts.request_ms, timeouts.backend_request_ms)
        && backend_request > request
    {
        errors.push(place.problem(Problem::BackendRequestOverRequest {
            backend_request,
            request,
        }));
        return None;
    }
    Some(compiled)
}

fn retry(forward: &Forward, place: &Place, errors: &mut Vec<ConfigError>) -> Option<CompiledRetry> {
    let retry = forward.retry.as_ref()?;
    let mut problems = Vec::new();
    if retry.attempts == 0 || retry.attempts > MOST_ATTEMPTS {
        problems.push(Problem::RetryAttempts(retry.attempts));
    }
    // A try's clock is its `backend_request_ms`, or the fixed clocks where the rule states
    // no timeout. A timeout stated takes the fixed clocks' place, so with no try's clock
    // among them only the request's own deadline ends a try, and leaves nothing to try
    // again with.
    let try_has_a_clock = forward.timeouts.as_ref().is_none_or(|timeouts| {
        match (timeouts.request_ms, timeouts.backend_request_ms) {
            // Only a WebSocket's idle bound stated: the fixed clocks still hold.
            (None, None) => true,
            (_, backend_request) => {
                backend_request.is_some_and(|backend_request| backend_request > 0)
            }
        }
    });
    if retry.on_timeout && !try_has_a_clock {
        problems.push(Problem::RetryOnTimeoutNever);
    }
    for status in &retry.http_statuses {
        if !RETRY_STATUSES.contains(status) {
            problems.push(Problem::RetryStatus(*status));
        }
    }
    let mut grpc = 0_u32;
    for name in &retry.grpc_statuses {
        match GRPC_CODES.iter().position(|code| code == name) {
            Some(0) | None => problems.push(Problem::RetryGrpcStatus(name.clone())),
            Some(code) => grpc |= 1 << code,
        }
    }
    if retry.backoff_base_ms == 0 || retry.backoff_base_ms > retry.backoff_max_ms {
        problems.push(Problem::RetryBackoff);
    }
    let compiled = problems.is_empty().then(|| CompiledRetry {
        attempts: retry.attempts,
        http_statuses: retry.http_statuses.clone(),
        grpc_statuses: grpc,
        on_timeout: retry.on_timeout,
        backoff_base: std::time::Duration::from_millis(retry.backoff_base_ms),
        backoff_max: std::time::Duration::from_millis(retry.backoff_max_ms),
    });
    errors.extend(problems.into_iter().map(|problem| place.problem(problem)));
    compiled
}

/// An upstream, with the name it had in the config for logs and metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledUpstream {
    /// Its name in the config.
    pub name: String,
    /// Where to connect, as the config lists them; none for an upstream whose endpoints
    /// are discovered.
    pub endpoints: Vec<SocketAddr>,
    /// The Kubernetes Service whose EndpointSlices its endpoints come from, if they are
    /// discovered rather than listed.
    pub discovery: Option<KubernetesService>,
    /// The name and port its endpoints are what the name resolves to, if they are.
    pub dns: Option<DnsName>,
    /// What to speak there.
    pub protocol: UpstreamProtocol,
    /// TLS to its endpoints, if any.
    pub tls: Option<CompiledUpstreamTls>,
    /// How long after a full handshake to an endpoint its TLS sessions may be resumed
    /// (`tls.resume_for_seconds`): none, no bound of the data plane's own; zero, never.
    /// Kept out of `tls`, which says which destinations are the same, so that changing it
    /// changes none of them and lets none of their connections go.
    pub resume_for: Option<Duration>,
    /// PINGs on its HTTP/2 connections, if any.
    pub keepalive: Option<Keepalive>,
    /// Probes of its endpoints, if any.
    pub health_check: Option<HealthCheck>,
    /// Which endpoint takes each exchange.
    pub load_balancer: LoadBalancer,
    /// A new or recovered endpoint's ramp, if any.
    pub slow_start: Option<SlowStart>,
    /// The PROXY protocol header its tunnels send first, if any.
    pub proxy_protocol: Option<ProxyProtocolVersion>,
    /// The bound on its endpoints' requests in flight, if it has one.
    pub protection: Option<CompiledProtection>,
    /// The cookie that keeps each client on one endpoint, if one does.
    pub session_persistence: Option<SessionPersistence>,
    /// What of a request chooses its endpoint, if anything does.
    pub consistent_hash: Option<HashKey>,
}

/// What of a request chooses its endpoint by a consistent hash ([`ConsistentHash`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashKey {
    /// A header, as the endpoint is sent it.
    Header(HeaderName),
    /// A query parameter, by its decoded name.
    QueryParameter(String),
    /// The client's address.
    Client,
}

impl HashKey {
    /// `stated`, read.
    ///
    /// # Errors
    ///
    /// What is wrong with it, as compiling an upstream that has it finds.
    pub fn of(stated: &ConsistentHash) -> Result<Self, Problem> {
        match stated {
            ConsistentHash::Header(name) => HeaderName::from_bytes(name.as_bytes())
                .map(Self::Header)
                .map_err(|_| Problem::HashHeader(name.clone())),
            ConsistentHash::QueryParameter(name) if name.is_empty() => Err(Problem::HashParameter),
            ConsistentHash::QueryParameter(name) => Ok(Self::QueryParameter(name.clone())),
            ConsistentHash::Client => Ok(Self::Client),
        }
    }
}

/// An upstream's backend protection ([25](../../../docs/25-backend-protection.md)): the
/// bound, its queue, and what its endpoints' counts and its queue are filed under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledProtection {
    /// Requests in flight to one endpoint, every worker's together.
    pub max_in_flight: NonZeroU32,
    /// Where a request waits while every endpoint is full, if anywhere.
    pub queue: Option<ProtectionQueue>,
    /// Whose endpoints they are: whose counts they share, and whose queue.
    pub pods_of: PodsOf,
}

/// Whose pods an upstream's endpoints are, and so which counts they share, and which queue
/// (25 §3, §5).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PodsOf {
    /// A Kubernetes Service's: every upstream of its ports shares a pod's count, a pod
    /// counted by its address alone.
    Service {
        /// The namespace it is in.
        namespace: String,
        /// Its name.
        service: String,
    },
    /// The upstream's own, by its name: each endpoint counted by its address and port.
    Upstream(String),
}

/// A certificate a listener or an upstream names, found among the config's.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NamedCertificate {
    /// The name it is known by.
    pub name: String,
    /// The certificate.
    pub certificate: Certificate,
}

/// A certificate an `https` listener presents, and the names it answers for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentedCertificate {
    /// The certificate.
    pub certificate: NamedCertificate,
    /// The only names it answers for, as the listener states them; none stated, every DNS
    /// name it carries.
    pub names: Option<Vec<String>>,
}

/// What an `https` listener presents, its certificates found by their names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledTls {
    /// Its certificates, in the order it names them. A client is given the one that
    /// answers for the name it asked for (SNI), and is refused when none does.
    pub certificates: Vec<PresentedCertificate>,
    /// Which of them a client that asks for no name is given; none, and such a client is
    /// refused.
    pub without_sni: Option<usize>,
    /// Host names refused in the handshake before any certificate is looked at.
    pub refused: Vec<String>,
    /// Clients must show a certificate these authorities vouch for (mTLS); none, and any
    /// client is served.
    pub client_validation: Option<ClientValidation>,
    /// Whether its listener forwards the certificate a client showed
    /// ([`CompiledListener::forward_client_certificate`]): kept here as well, since the
    /// handshake is where it is read, once for the connection.
    pub forwards_client_certificate: bool,
    /// The listeners sharing its port, where two or more do: `None` checks nothing.
    pub shared_by: Option<Arc<SharedListeners>>,
}

/// The listeners, in Gateway API's sense, sharing an `https` listener's port, found by
/// name: the one a connection's SNI is for, and the one each of its requests' hosts is for
/// (03 §3 in the docs). Of any number: a Gateway's ListenerSets add listeners to one port
/// without end (04 §2 in the docs), and finding a name's costs the same among many.
#[derive(Debug)]
pub struct SharedListeners {
    /// As the config states them, which is what tells one set from another.
    stated: Vec<SharingListener>,
    /// Each hostname's listener, by its position.
    hosts: HostIndex<Option<u32>>,
    /// The catch-all's, if one shares the port.
    catch_all: Option<u32>,
}

impl SharedListeners {
    /// The listeners, if two or more share the port, or one passes its connections
    /// through; `None` otherwise, for which nothing is checked.
    fn new(stated: &[SharingListener]) -> Option<Self> {
        if stated.len() < 2 && !stated.iter().any(|sharing| sharing.passes_through) {
            return None;
        }
        let mut claims = Vec::new();
        let mut catch_all = None;
        for (at, listener) in stated.iter().enumerate() {
            // A config in memory never states as many as 32 bits count.
            let at = u32::try_from(at).ok()?;
            for hostname in &listener.hostnames {
                let pattern = host_pattern(&hostname.name, hostname.wildcard).ok()?;
                if pattern.is_none() {
                    catch_all = Some(at);
                }
                claims.push(HostClaim {
                    pattern,
                    falls_through: false,
                    value: at,
                });
            }
        }
        Some(Self {
            stated: stated.to_vec(),
            hosts: HostIndex::new(claims, |members: Vec<u32>| members.first().copied()),
            catch_all,
        })
    }

    /// The position of the listener `name` is for, of those the config states: the one of
    /// the most specific hostname that covers it, or for `None`, a client that asks for no
    /// name, the catch-all; none if no hostname covers it. Never allocates.
    #[must_use]
    pub fn of(&self, name: Option<&str>) -> Option<u32> {
        match name {
            Some(name) => {
                let name = name.strip_suffix('.').unwrap_or(name);
                self.hosts.lookup(name).next().copied().flatten()
            }
            None => self.catch_all,
        }
    }

    /// Whether one of them passes its connections through.
    #[must_use]
    pub fn passes_some(&self) -> bool {
        self.stated.iter().any(|sharing| sharing.passes_through)
    }

    /// Whether a connection whose client asks for `name` (SNI), or for none, is for a
    /// listener that passes its connections through (17 §2 in the docs). Never allocates.
    #[must_use]
    pub fn passes_through(&self, name: Option<&str>) -> bool {
        self.of(name)
            .and_then(|at| self.stated.get(usize::try_from(at).ok()?))
            .is_some_and(|sharing| sharing.passes_through)
    }
}

/// Whether `listener` is an `https` one that passes some of its connections through: one
/// of the listeners sharing its port does (17 §2 in the docs).
fn passes_some(listener: &Listener) -> bool {
    listener.protocol == Protocol::Https
        && listener
            .tls
            .as_ref()
            .is_some_and(|tls| tls.shared_by.iter().any(|sharing| sharing.passes_through))
}

impl PartialEq for SharedListeners {
    fn eq(&self, other: &Self) -> bool {
        self.stated == other.stated
    }
}

impl Eq for SharedListeners {}

/// TLS to an upstream's endpoints, the certificate it shows found by its name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CompiledUpstreamTls {
    /// The name asked for (SNI), and the one an endpoint's certificate must carry unless
    /// `verified_names` says others.
    pub server_name: String,
    /// The names checked in place of `server_name`, if any.
    pub verified_names: Vec<VerifiedName>,
    /// The certificates, in PEM, of the authorities trusted to vouch for it: the config's
    /// system authorities themselves, shared, where it trusts those.
    pub authorities: Arc<[String]>,
    /// What the data plane shows an endpoint that asks who it is (mTLS), if anything.
    pub client_certificate: Option<NamedCertificate>,
}

/// What a listener's `without_sni` says to refuse a client that asks for no name.
const WITHOUT_SNI_REFUSED: &str = "none";

/// The certificate of `name` among `config`'s, if there is one.
fn named(config: &Config, name: &str) -> Option<NamedCertificate> {
    let certificate = config.certificates.get(name)?;
    Some(NamedCertificate {
        name: name.to_owned(),
        certificate: certificate.clone(),
    })
}

/// Compiles a config. The order of the routes, then of the rules, then of a rule's matches
/// is the last tie-breaker of precedence.
///
/// # Errors
///
/// Returns every problem found, each with its place. Nothing is compiled if there is any:
/// a data plane keeps running what it has, and a harness does not start.
pub fn compile(config: &Config) -> Result<Compiled, Vec<ConfigError>> {
    let regexes = Regexes::within(MOST_REGEX_BYTES);
    compiled(config, false, regexes).map(|(compiled, _)| compiled)
}

/// Checks a config as [`compile`] does, but for what its regular expressions take together,
/// and keeps nothing of it: a pattern `sizes` knows is not compiled again.
///
/// # Errors
///
/// As [`compile`], but never [`Problem::RegexesTooLarge`].
pub fn check(config: &Config, sizes: &mut PatternSizes) -> Result<(), Vec<ConfigError>> {
    compiled(config, false, Regexes::checked(sizes)).map(|_| ())
}

/// Compiles a config as [`compile`] does, and keeps every listener's matches as well.
///
/// # Errors
///
/// As [`compile`].
pub fn compile_with_matches(config: &Config) -> Result<(Compiled, Matches), Vec<ConfigError>> {
    compiled(config, true, Regexes::within(MOST_REGEX_BYTES))
}

/// Compiles a config; with `keep`, gives every listener's matches beside it, and otherwise
/// no matches at all.
fn compiled(
    config: &Config,
    keep: bool,
    mut regexes: Regexes<'_>,
) -> Result<(Compiled, Matches), Vec<ConfigError>> {
    let mut errors = Vec::new();

    // A `BTreeMap` hands out its names in order, so positions are the same on every pod.
    let upstream_ids: BTreeMap<&str, UpstreamId> = config
        .upstreams
        .keys()
        .enumerate()
        .map(|(position, name)| (name.as_str(), UpstreamId(position)))
        .collect();
    // One copy of the system's authorities, shared by every upstream that trusts them.
    let system_authorities: Arc<[String]> = config.system_authorities.as_slice().into();
    let upstreams = config
        .upstreams
        .iter()
        .map(|(name, upstream)| CompiledUpstream {
            name: name.clone(),
            endpoints: match &upstream.endpoints {
                Endpoints::Listed(endpoints) => endpoints.clone(),
                Endpoints::Kubernetes(_) | Endpoints::Dns(_) => Vec::new(),
            },
            // A name that is not a Service's, or not a name, is refused below, and nothing
            // is compiled.
            discovery: match &upstream.endpoints {
                Endpoints::Kubernetes(service) => KubernetesService::parse(service).ok(),
                Endpoints::Listed(_) | Endpoints::Dns(_) => None,
            },
            dns: match &upstream.endpoints {
                Endpoints::Dns(name) => DnsName::parse(name).ok(),
                Endpoints::Listed(_) | Endpoints::Kubernetes(_) => None,
            },
            protocol: upstream.protocol,
            // A certificate not found is refused below, and nothing is compiled.
            tls: upstream.tls.as_ref().map(|tls| CompiledUpstreamTls {
                server_name: tls.server_name.clone(),
                verified_names: tls.verified_names.clone(),
                authorities: match tls.well_known_authorities {
                    Some(WellKnownAuthorities::System) => Arc::clone(&system_authorities),
                    None => tls.authorities.as_slice().into(),
                },
                client_certificate: tls
                    .client_certificate
                    .as_deref()
                    .and_then(|name| named(config, name)),
            }),
            resume_for: upstream
                .tls
                .as_ref()
                .and_then(|tls| tls.resume_for_seconds)
                .map(Duration::from_secs),
            keepalive: upstream.keepalive,
            health_check: upstream.health_check.clone(),
            load_balancer: upstream.load_balancer,
            slow_start: upstream.slow_start,
            proxy_protocol: upstream.proxy_protocol,
            protection: upstream.protection.map(|protection| CompiledProtection {
                max_in_flight: protection.max_in_flight,
                queue: protection.queue,
                pods_of: match &upstream.endpoints {
                    Endpoints::Kubernetes(service) => match KubernetesService::parse(service) {
                        Ok(found) => PodsOf::Service {
                            namespace: found.namespace,
                            service: found.service,
                        },
                        // Refused below, and nothing is compiled.
                        Err(_) => PodsOf::Upstream(name.clone()),
                    },
                    Endpoints::Listed(_) | Endpoints::Dns(_) => PodsOf::Upstream(name.clone()),
                },
            }),
            session_persistence: upstream.session_persistence.clone(),
            // One that cannot be read is refused below, and nothing is compiled.
            consistent_hash: upstream
                .consistent_hash
                .as_ref()
                .and_then(|stated| HashKey::of(stated).ok()),
        })
        .collect();
    let data_plane = CompiledDataPlane {
        set_aside: config
            .data_plane
            .set_aside_ms
            .map_or(CompiledDataPlane::SET_ASIDE, Duration::from_millis),
        unrestricted_egress: config.data_plane.experimental_unrestricted_egress == Some(true),
        own_service: match config
            .data_plane
            .own_service
            .as_deref()
            .map(ServiceName::parse)
        {
            Some(Ok(service)) => Some(service),
            Some(Err(error)) => {
                errors.push(Place::of(Object::DataPlane).problem(Problem::OwnService(error)));
                None
            }
            None => None,
        },
    };
    if config.data_plane.set_aside_ms == Some(0) {
        errors.push(Place::of(Object::DataPlane).problem(Problem::SetAsideNever));
    }
    let rate_limiting = rate_limiting(config, &mut errors);
    let tracing = crate::tracing::tracing(config, &upstream_ids, &mut errors);
    for (name, upstream) in &config.upstreams {
        match &upstream.endpoints {
            Endpoints::Listed(endpoints) => {
                // Once each: a destination is known across a reload by its upstream and
                // address.
                let mut listed = BTreeSet::new();
                for endpoint in endpoints {
                    if !listed.insert(endpoint) {
                        let problem = Problem::EndpointTwice(*endpoint);
                        errors.push(Place::upstream(name).problem(problem));
                    }
                }
            }
            Endpoints::Kubernetes(service) => {
                if let Err(error) = KubernetesService::parse(service) {
                    let problem = Problem::KubernetesService(error);
                    errors.push(Place::upstream(name).problem(problem));
                }
            }
            Endpoints::Dns(dns) => {
                if let Err(error) = DnsName::parse(dns) {
                    errors.push(Place::upstream(name).problem(Problem::DnsName(error)));
                }
            }
        }
        if upstream
            .slow_start
            .is_some_and(|slow_start| slow_start.window_ms == 0)
        {
            errors.push(Place::upstream(name).problem(Problem::SlowStartNever));
        }
        if let Some(persistence) = &upstream.session_persistence {
            for problem in session_persistence_problems(persistence) {
                errors.push(Place::upstream(name).problem(problem));
            }
        }
        if let Some(stated) = &upstream.consistent_hash {
            if let Err(problem) = HashKey::of(stated) {
                errors.push(Place::upstream(name).problem(problem));
            }
            if upstream.slow_start.is_some() {
                errors.push(Place::upstream(name).problem(Problem::HashedSlowStart));
            }
        }
        if let Some(check) = &upstream.health_check {
            let unasked = matches!(check.probe, Probe::Grpc { .. })
                && check.port.is_none()
                && upstream.protocol != UpstreamProtocol::Http2;
            let problem =
                health_check_problem(check).or(unasked.then_some(Problem::GrpcCheckNeedsHttp2));
            if let Some(problem) = problem {
                errors.push(Place::upstream(name).problem(problem));
            }
        }
        if let Some(keepalive) = &upstream.keepalive {
            let problem = if upstream.protocol != UpstreamProtocol::Http2 {
                Some(Problem::KeepaliveNeedsHttp2)
            } else if keepalive.interval_seconds < KEEPALIVE_FLOOR_SECONDS
                && !keepalive.backend_allows_short_intervals
            {
                Some(Problem::KeepaliveTooOften(keepalive.interval_seconds))
            } else if keepalive.interval_seconds == 0 || keepalive.timeout_seconds == 0 {
                Some(Problem::KeepaliveZero)
            } else {
                too_long("keepalive.interval_seconds", keepalive.interval_seconds)
                    .or_else(|| too_long("keepalive.timeout_seconds", keepalive.timeout_seconds))
            };
            if let Some(problem) = problem {
                errors.push(Place::upstream(name).problem(problem));
            }
        }
        if upstream.protocol == UpstreamProtocol::Udp {
            let stated = [
                ("tls", upstream.tls.is_some()),
                ("proxy_protocol", upstream.proxy_protocol.is_some()),
                ("protection", upstream.protection.is_some()),
                (
                    "session_persistence",
                    upstream.session_persistence.is_some(),
                ),
                ("consistent_hash", upstream.consistent_hash.is_some()),
            ];
            for (field, _) in stated.into_iter().filter(|(_, stated)| *stated) {
                errors.push(Place::upstream(name).problem(Problem::NotForUdp(field)));
            }
            let check = upstream.health_check.as_ref();
            if check.is_some_and(|check| check.port.is_none()) {
                errors.push(Place::upstream(name).problem(Problem::UdpCheckNeedsPort));
            }
        }
        if let Some(tls) = &upstream.tls {
            let problem = match tls.well_known_authorities {
                None if tls.authorities.is_empty() => Some(Problem::NoAuthority),
                Some(_) if !tls.authorities.is_empty() => Some(Problem::AuthoritiesTwice),
                Some(WellKnownAuthorities::System) if config.system_authorities.is_empty() => {
                    Some(Problem::NoSystemAuthorities)
                }
                None | Some(WellKnownAuthorities::System) => None,
            };
            if let Some(problem) = problem {
                errors.push(Place::upstream(name).problem(problem));
            }
            if !is_host_name(&tls.server_name) {
                let problem = Problem::ServerName(tls.server_name.clone());
                errors.push(Place::upstream(name).problem(problem));
            }
            for verified in &tls.verified_names {
                let problem = match verified {
                    VerifiedName::Dns(dns) if !is_dns_name(dns) => {
                        Some(Problem::VerifiedName(dns.clone()))
                    }
                    VerifiedName::Uri(uri) if !is_uri(uri) => {
                        Some(Problem::VerifiedUri(uri.clone()))
                    }
                    VerifiedName::Dns(_) | VerifiedName::Uri(_) => None,
                };
                if let Some(problem) = problem {
                    errors.push(Place::upstream(name).problem(problem));
                }
            }
            if let Some(shown) = &tls.client_certificate
                && !config.certificates.contains_key(shown)
            {
                let problem = Problem::UnknownCertificate(shown.clone());
                errors.push(Place::upstream(name).problem(problem));
            }
            if let Some(problem) = tls
                .resume_for_seconds
                .and_then(|seconds| too_long("tls.resume_for_seconds", seconds))
            {
                errors.push(Place::upstream(name).problem(problem));
            }
        }
    }

    if config.listeners.len() > MOST_LISTENERS {
        let problem = Problem::ListenersTooMany(config.listeners.len());
        errors.push(Place::of(Object::DataPlane).problem(problem));
    }
    // Until listeners can share a socket, two on one address cannot both be served. A `udp`
    // listener's sockets are apart from those over TCP, but not from HTTP/3's (24 §2).
    let http3: BTreeMap<SocketAddr, &str> = config
        .listeners
        .iter()
        .filter(|(_, listener)| listener.protocol == Protocol::Https && listener.http3.is_some())
        .map(|(name, listener)| (listener.address, name.as_str()))
        .collect();
    let mut addresses: BTreeMap<SocketAddr, &str> = BTreeMap::new();
    let mut datagrams: BTreeMap<SocketAddr, &str> = BTreeMap::new();
    for (name, listener) in &config.listeners {
        let taken = if listener.protocol == Protocol::Udp {
            datagrams.insert(listener.address, name)
        } else {
            addresses.insert(listener.address, name)
        };
        if let Some(other) = taken {
            let problem = Problem::AddressTaken {
                address: listener.address,
                other: other.to_owned(),
            };
            errors.push(Place::listener(name).problem(problem));
        }
        if listener.protocol == Protocol::Udp
            && let Some(other) = http3.get(&listener.address)
        {
            let problem = Problem::AddressTakenByHttp3 {
                address: listener.address,
                other: (*other).to_owned(),
            };
            errors.push(Place::listener(name).problem(problem));
        }
        // An `https` listener with no certificate refuses every handshake, and serves once
        // one is given it: translated, it waits so for its first Ingress with TLS.
        match (listener.protocol, listener.tls.is_some()) {
            (Protocol::Https, false) => {
                errors.push(Place::listener(name).problem(Problem::NoTls));
            }
            // A passthrough listener presents nothing: the backend terminates TLS.
            (Protocol::Http | Protocol::Tcp | Protocol::Tls | Protocol::Udp, true) => {
                errors.push(Place::listener(name).problem(Problem::TlsUnwanted));
            }
            (Protocol::Https, true)
            | (Protocol::Http | Protocol::Tcp | Protocol::Tls | Protocol::Udp, false) => {}
        }
        if let (Protocol::Https, Some(tls)) = (listener.protocol, &listener.tls) {
            let mut seen = HashSet::new();
            for presented in &tls.certificates {
                let certificate = presented.name();
                let problem = if !seen.insert(certificate) {
                    Problem::CertificateTwice(certificate.to_owned())
                } else if !config.certificates.contains_key(certificate) {
                    Problem::UnknownCertificate(certificate.to_owned())
                } else {
                    continue;
                };
                errors.push(Place::listener(name).problem(problem));
            }
            for presented in &tls.certificates {
                let Some(stated) = presented.stated() else {
                    continue;
                };
                let certificate = presented.name();
                if stated.is_empty() {
                    let problem = Problem::NoNamesStated(certificate.to_owned());
                    errors.push(Place::listener(name).problem(problem));
                }
                // As a certificate's own names are written: a wildcard stands for one whole
                // label, leftmost; or `*`, every name no other certificate answers for.
                for stated in stated {
                    if stated != "*" && !is_host_name(stated.strip_prefix("*.").unwrap_or(stated)) {
                        let problem = Problem::StatedName {
                            certificate: certificate.to_owned(),
                            name: stated.clone(),
                        };
                        errors.push(Place::listener(name).problem(problem));
                    }
                }
            }
            // Names a client asks for, so host names alone: a wildcard is a certificate's.
            for refused in &tls.refused {
                if !is_host_name(refused) {
                    let problem = Problem::RefusedName(refused.clone());
                    errors.push(Place::listener(name).problem(problem));
                }
            }
            if tls.without_sni != WITHOUT_SNI_REFUSED
                && !tls
                    .certificates
                    .iter()
                    .any(|presented| presented.name() == tls.without_sni)
            {
                errors.push(
                    Place::listener(name)
                        .problem(Problem::WithoutSniUnknown(tls.without_sni.clone())),
                );
            }
            // Each name one listener's, so that which one it is for is never a tie.
            let mut stated = HashSet::new();
            for sharing in &tls.shared_by {
                if sharing.hostnames.is_empty() {
                    errors.push(Place::listener(name).problem(Problem::NoSharingHostnames));
                }
                for hostname in &sharing.hostnames {
                    if let Err(problem) = host_pattern(&hostname.name, hostname.wildcard) {
                        errors.push(Place::listener(name).problem(problem));
                    }
                    if !stated.insert(hostname.name.to_ascii_lowercase()) {
                        let problem = Problem::SharingHostnameTwice(hostname.name.clone());
                        errors.push(Place::listener(name).problem(problem));
                    }
                }
            }
        }
        // QUIC is always TLS: there is no HTTP/3 in the clear (RFC 9114 §3.1).
        if listener.http3.is_some() && listener.protocol != Protocol::Https {
            errors.push(Place::listener(name).problem(Problem::Http3NeedsTls));
        }
        match (listener.protocol, listener.tunnel_idle_seconds) {
            (Protocol::Http | Protocol::Https, Some(_)) if !passes_some(listener) => {
                errors.push(Place::listener(name).problem(Problem::TunnelIdleUnwanted));
            }
            (Protocol::Udp, Some(_)) => {
                errors.push(Place::listener(name).problem(Problem::TunnelIdleUnwanted));
            }
            (_, Some(0)) => {
                errors.push(Place::listener(name).problem(Problem::TunnelIdleZero));
            }
            (_, Some(seconds)) => {
                if let Some(problem) = too_long("tunnel_idle_seconds", seconds) {
                    errors.push(Place::listener(name).problem(problem));
                }
            }
            _ => {}
        }
        match (listener.protocol, listener.session_idle_seconds) {
            (Protocol::Udp, Some(0)) => {
                errors.push(Place::listener(name).problem(Problem::SessionIdleZero));
            }
            (Protocol::Udp, Some(seconds)) => {
                if let Some(problem) = too_long("session_idle_seconds", seconds) {
                    errors.push(Place::listener(name).problem(problem));
                }
            }
            (_, Some(_)) => {
                errors.push(Place::listener(name).problem(Problem::SessionIdleUnwanted));
            }
            (_, None) => {}
        }
        match (listener.protocol, listener.session_answers) {
            (Protocol::Udp, Some(0)) => {
                errors.push(Place::listener(name).problem(Problem::SessionAnswersZero));
            }
            (Protocol::Udp, _) | (_, None) => {}
            (_, Some(_)) => {
                errors.push(Place::listener(name).problem(Problem::SessionAnswersUnwanted));
            }
        }
        match (listener.protocol, &listener.forwarding) {
            (Protocol::Http | Protocol::Https, None) => {
                errors.push(Place::listener(name).problem(Problem::NoForwarding));
            }
            (Protocol::Tcp | Protocol::Tls | Protocol::Udp, Some(_)) => {
                errors.push(Place::listener(name).problem(Problem::ForwardingUnwanted));
            }
            (_, Some(forwarding)) => {
                if let Err(error) = forwarding_of(forwarding) {
                    errors.push(Place::listener(name).problem(Problem::Forwarding(error)));
                }
            }
            (Protocol::Tcp | Protocol::Tls | Protocol::Udp, None) => {}
        }
        match (listener.protocol, listener.request_id) {
            (Protocol::Http | Protocol::Https, None) => {
                errors.push(Place::listener(name).problem(Problem::NoRequestId));
            }
            (Protocol::Tcp | Protocol::Tls | Protocol::Udp, Some(_)) => {
                errors.push(Place::listener(name).problem(Problem::RequestIdUnwanted));
            }
            _ => {}
        }
        if listener.forward_client_certificate
            && matches!(
                listener.protocol,
                Protocol::Tcp | Protocol::Tls | Protocol::Udp
            )
        {
            errors.push(Place::listener(name).problem(Problem::ClientCertificateUnwanted));
        }
        if listener.path_parameters != PathParameters::Match
            && matches!(
                listener.protocol,
                Protocol::Tcp | Protocol::Tls | Protocol::Udp
            )
        {
            errors.push(Place::listener(name).problem(Problem::PathParametersUnwanted));
        }
        // A `udp` listener reads no PROXY protocol header (24 §1).
        match (listener.protocol, &listener.proxy_protocol) {
            (Protocol::Udp, None) => {}
            (Protocol::Udp, Some(_)) => {
                errors.push(Place::listener(name).problem(Problem::ProxyProtocolUnwanted));
            }
            (_, None) => errors.push(Place::listener(name).problem(Problem::NoProxyProtocol)),
            (_, Some(ListenerProxyProtocol::Off)) => {}
            (_, Some(ListenerProxyProtocol::Senders(senders))) => {
                if senders.is_empty() {
                    errors.push(Place::listener(name).problem(Problem::NoSenders));
                } else if let Err(error) = senders_of(senders) {
                    errors.push(Place::listener(name).problem(Problem::Senders(error)));
                }
            }
        }
        if let Some(AccessLog::File(path)) = &listener.access_log
            && path.as_os_str().is_empty()
        {
            errors.push(Place::listener(name).problem(Problem::EmptyAccessLogPath));
        }
        let validation = listener
            .tls
            .as_ref()
            .and_then(|tls| tls.client_validation.as_ref());
        if validation.is_some_and(|validation| validation.authorities.is_empty()) {
            errors.push(Place::listener(name).problem(Problem::NoAuthority));
        }
    }

    // The matches of every listener, by the listener's name.
    let mut matches: BTreeMap<&str, Vec<RouteMatch<MatchId>>> = config
        .listeners
        .keys()
        .map(|name| (name.as_str(), Vec::new()))
        .collect();
    let header_keys = config
        .rate_limiting
        .as_ref()
        .and_then(|limiting| limiting.experimental_header_keys)
        .unwrap_or(false);
    let engine = compile_limits(config.limits.as_ref(), header_keys, &mut errors);
    for limit in engine.all() {
        if let Some(mode) = unsupported_in(&limit.model, &rate_limiting) {
            let model = limit.model.name();
            let problem = Problem::LimitModelUnsupported { model, mode };
            errors.push(Place::of(Object::Limit(limit.name.clone())).problem(problem));
        }
    }
    if let CompiledRateLimiting::Asynchronous(service) = &rate_limiting {
        for limit in engine.all() {
            if let Some(problem) = bucket_for_cycles(&limit, service.cycle) {
                errors.push(Place::of(Object::Limit(limit.name.clone())).problem(problem));
            }
        }
    }
    if let CompiledRateLimiting::Synchronous(_) = &rate_limiting {
        for limit in engine.all() {
            if let Some(problem) = bucket_past_a_nanosecond(&limit) {
                errors.push(Place::of(Object::Limit(limit.name.clone())).problem(problem));
            }
        }
    }
    let issuers = compile_issuers(&config.issuers, &mut errors);
    let cors = compile_cors(&config.cors, &mut errors);
    let address_lists = compile_address_lists(&config.address_lists, &mut errors);
    let mut clashes = Vec::new();
    let api_keys = compile_api_keys(&config.api_keys, &mut errors, &mut clashes);
    let users = compile_users(&config.users, &mut errors, &mut clashes);
    let mut rules = Vec::new();
    // The limits on some rule, by name.
    let mut placed: HashSet<String> = HashSet::new();
    let mut names = HashSet::new();
    // The routes of every listener, by the listener's name.
    let mut http_routes: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    // The hostnames of every listener's routes of no rules, by the listener's name.
    let mut claims: BTreeMap<&str, Vec<HostClaim<()>>> = BTreeMap::new();
    for (route_at, route) in config.routes.iter().enumerate() {
        let place = Place::route(&route.name);
        if !names.insert(route.name.as_str()) {
            errors.push(place.problem(Problem::DuplicateName));
        }
        let listeners = listeners_of(route, &matches, &place, &mut errors);
        for listener in &listeners {
            http_routes.entry(listener).or_default().push(route_at);
        }
        for listener in &listeners {
            let protocol = config.listeners.get(*listener).map(|l| l.protocol);
            if let Some(protocol @ (Protocol::Tcp | Protocol::Tls | Protocol::Udp)) = protocol {
                errors.push(place.problem(Problem::WrongListener {
                    kind: "HTTP",
                    listener: (*listener).to_owned(),
                    protocol: protocol_name(protocol),
                }));
            }
        }
        let hosts = host_claims(route, &place, &mut errors);
        // A route of no rules claims its hostnames and serves nothing on them (07 §1).
        if route.rules.is_empty() {
            for listener in &listeners {
                claims
                    .entry(listener)
                    .or_default()
                    .extend(hosts.iter().cloned());
            }
        }

        let mut compiled_rules = Vec::new();
        for (rule_at, rule) in route.rules.iter().enumerate() {
            let place = Place {
                rule: Some(rule_at),
                ..place.clone()
            };
            let id = RuleId {
                route: route_at,
                rule: rule_at,
            };
            if rule.matches.is_empty() {
                errors.push(place.problem(Problem::NoMatches));
            }
            for (match_at, matching) in rule.matches.iter().enumerate() {
                let place = Place {
                    matching: Some(match_at),
                    ..place.clone()
                };
                let id = MatchId {
                    rule: id,
                    position: match_at,
                };
                match route_match(matching, &hosts, id, encoded_slash(rule), &mut regexes) {
                    Ok(route_match) => {
                        for listener in &listeners {
                            if let Some(matches) = matches.get_mut(listener) {
                                matches.push(route_match.clone());
                            }
                        }
                    }
                    Err(mut problems) => {
                        // Of the whole config, so said once, below.
                        problems.retain(|problem| !problem.is_no_room());
                        errors.extend(problems.into_iter().map(|problem| place.problem(problem)));
                    }
                }
            }
            let Filters {
                request_headers,
                response_headers,
                rewrite,
                steps,
                mirrors,
            } = filters(rule, &upstream_ids, &place, &mut errors);
            let mut auth = rule_auth(
                rule.auth.as_ref(),
                &issuers,
                &api_keys,
                &users,
                &upstream_ids,
                &place,
                &mut errors,
            );
            let limits = rule_limits(&engine, route, rule, auth.as_ref(), &place, &mut errors);
            placed.extend(limits.iter().map(|limit| limit.name.clone()));
            if let Some(CompiledAuth {
                method: Some(CompiledMethod::Jwt { claims, .. }),
                ..
            }) = &mut auth
            {
                *claims = read_by_name(&limits, edgerush_rules::Named::Claim);
            }
            if let Some(CompiledAuth {
                external: Some(external),
                ..
            }) = &mut auth
            {
                external.read = read_by_name(&limits, edgerush_rules::Named::External);
            }
            compiled_rules.push(Arc::new(CompiledRule {
                request_headers,
                response_headers,
                rewrite,
                steps,
                by_backend: by_backend(rule, &place, &mut errors),
                outcome: outcome(rule, &upstream_ids, &place, &mut errors),
                mirrors,
                keeps_encoded_slash: encoded_slash(rule) == edgerush_router::EncodedSlash::Keep,
                limits,
                access: rule_access(rule.access.as_ref(), &address_lists, &place, &mut errors),
                auth,
                cors: rule_cors(rule, &cors, &place, &mut errors),
                compression: compression(rule, &place, &mut errors),
                path: config.tracing.as_ref().and_then(|_| only_path(rule)),
            }));
        }
        rules.push(compiled_rules);
    }

    let unplaced = unplaced_limits(config, &engine, &placed);
    let (mut l4, sni) = l4_routes(
        config,
        &upstream_ids,
        &address_lists,
        &mut names,
        &mut errors,
    );
    let mut udp = udp_routes(
        config,
        &upstream_ids,
        &address_lists,
        &mut names,
        &mut errors,
    );
    http_route_upstreams(config, &mut errors);
    tls_route_probes(config, &mut errors);
    if regexes.is_full() {
        errors.push(Place::of(Object::DataPlane).problem(Problem::RegexesTooLarge));
    }

    if errors.is_empty() {
        let mut kept = BTreeMap::new();
        let mut kept_claims = BTreeMap::new();
        let listeners = config
            .listeners
            .iter()
            .map(|(name, listener)| {
                let own = matches.remove(name.as_str()).unwrap_or_default();
                let claimed = claims.remove(name.as_str()).unwrap_or_default();
                if keep {
                    kept.insert(name.clone(), own.clone());
                    kept_claims.insert(name.clone(), claimed.clone());
                }
                CompiledListener {
                    name: name.clone(),
                    address: listener.address,
                    protocol: listener.protocol,
                    // Every certificate named was found above, or there would have been an
                    // error.
                    tls: listener.tls.as_ref().map(|tls| CompiledTls {
                        certificates: tls
                            .certificates
                            .iter()
                            .filter_map(|presented| {
                                Some(PresentedCertificate {
                                    certificate: named(config, presented.name())?,
                                    names: presented.stated().map(<[String]>::to_vec),
                                })
                            })
                            .collect(),
                        // `none` refuses, even beside a certificate that has that name.
                        without_sni: (tls.without_sni != WITHOUT_SNI_REFUSED)
                            .then(|| {
                                tls.certificates
                                    .iter()
                                    .position(|presented| presented.name() == tls.without_sni)
                            })
                            .flatten(),
                        refused: tls.refused.clone(),
                        client_validation: tls.client_validation.clone(),
                        forwards_client_certificate: listener.forward_client_certificate,
                        shared_by: SharedListeners::new(&tls.shared_by).map(Arc::new),
                    }),
                    http3: listener.http3,
                    router: Router::with_claims(own.into_iter().map(by_rule), claimed),
                    http_routes: http_routes.remove(name.as_str()).unwrap_or_default(),
                    l4: l4.remove(name.as_str()),
                    udp: udp.remove(name.as_str()),
                    tunnel_idle: Duration::from_secs(
                        listener.tunnel_idle_seconds.unwrap_or(TUNNEL_IDLE_SECONDS),
                    ),
                    session_idle: Duration::from_secs(
                        listener
                            .session_idle_seconds
                            .unwrap_or(SESSION_IDLE_SECONDS),
                    ),
                    // Refused above for any listener but a `udp` one, and as 0.
                    session_answers: listener.session_answers.and_then(NonZeroU32::new),
                    // Found to compile above, or there would have been an error.
                    forwarding: listener
                        .forwarding
                        .as_ref()
                        .and_then(|forwarding| forwarding_of(forwarding).ok())
                        .unwrap_or_default(),
                    // Said for every HTTP listener, or there would have been an error.
                    request_id: listener.request_id.unwrap_or(RequestId::Pass),
                    // Refused above for a listener that carries no requests.
                    forward_client_certificate: listener.forward_client_certificate,
                    // Refused above for a listener that carries no requests.
                    path_parameters: match listener.path_parameters {
                        PathParameters::Match => edgerush_router::PathParameters::Match,
                        PathParameters::Ignore => edgerush_router::PathParameters::Ignore,
                    },
                    // Found to compile above, or there would have been an error.
                    proxy_senders: match &listener.proxy_protocol {
                        Some(ListenerProxyProtocol::Senders(senders)) => senders_of(senders).ok(),
                        Some(ListenerProxyProtocol::Off) | None => None,
                    },
                    access_log: listener.access_log.clone(),
                }
            })
            .collect();
        let key_headers = key_headers(&rules);
        let compiled = Compiled {
            listeners,
            upstreams,
            rules,
            route_names: config
                .routes
                .iter()
                .map(|route| route.name.clone())
                .collect(),
            data_plane,
            rate_limiting,
            tracing,
            limits: engine.all(),
            issuers: issuers.all(),
            issuer_names: issuers.names(),
            unplaced,
            clashes,
            key_headers,
        };
        let sni = if keep {
            sni.into_iter()
                .map(|(listener, matches)| (listener.to_owned(), matches))
                .collect()
        } else {
            BTreeMap::new()
        };
        Ok((
            compiled,
            Matches {
                http: kept,
                claims: kept_claims,
                sni,
            },
        ))
    } else {
        Err(errors)
    }
}

/// A match as the router is given it, which needs to know the rule alone.
fn by_rule(route_match: RouteMatch<MatchId>) -> RouteMatch<RuleId> {
    let RouteMatch {
        hosts,
        path,
        method,
        headers,
        query,
        value,
    } = route_match;
    RouteMatch {
        hosts,
        path,
        method,
        headers,
        query,
        value: value.rule,
    }
}

/// A listener's forwarding, compiled.
fn forwarding_of(forwarding: &Forwarding) -> Result<CompiledForwarding, ForwardingError> {
    Ok(CompiledForwarding {
        trusted_proxies: TrustedProxies::new(
            forwarding.trusted_proxies.iter().map(String::as_str),
        )?,
        trusted_only_headers: HeaderNames::new(
            forwarding.trusted_only_headers.iter().map(String::as_str),
        )?,
    })
}

/// The path every match of `rule` states, if it is the same one: a gRPC method's, the path its
/// calls have, `*` for a service that is not said.
fn only_path(rule: &Rule) -> Option<Box<str>> {
    let stated = |matching: &Match| -> Option<String> {
        if let Some(path) = &matching.path {
            let (PathMatch::Exact(path) | PathMatch::Prefix(path) | PathMatch::Regex(path)) = path;
            return Some(path.clone());
        }
        let GrpcMethod { service, method } = matching.grpc.as_ref()?;
        let service = service.as_deref().unwrap_or("*");
        Some(match method {
            Some(method) => format!("/{service}/{method}"),
            None => format!("/{service}"),
        })
    };
    let mut paths = rule.matches.iter().map(stated);
    let first = paths.next()??;
    paths
        .all(|path| path.as_ref() == Some(&first))
        .then(|| first.into())
}

/// A listener's PROXY senders, compiled: ranges written as a trusted proxy's are.
fn senders_of(senders: &[String]) -> Result<TrustedProxies, ForwardingError> {
    TrustedProxies::new(senders.iter().map(String::as_str))
}

/// Refuses as an HTTP route's backend, mirror or external authorization service an upstream
/// spoken to over UDP, which takes
/// datagrams (24 §2), and one that sends a PROXY header: its backends expect a header first
/// on every connection, and a connection to an HTTP upstream carries many clients'
/// requests, on which the spec forbids one (20 §2). A service asked over gRPC, and a
/// backend of a rule bridging grpc-web, must also be spoken to in HTTP/2, which gRPC is
/// carried over.
fn http_route_upstreams(config: &Config, errors: &mut Vec<ConfigError>) {
    let refused = |name: &str| {
        let upstream = config.upstreams.get(name)?;
        if upstream.protocol == UpstreamProtocol::Udp {
            Some(Problem::UdpUpstream(name.to_owned()))
        } else if upstream.proxy_protocol.is_some() {
            Some(Problem::ProxyProtocolToHttp(name.to_owned()))
        } else {
            None
        }
    };
    for route in &config.routes {
        for (rule_at, rule) in route.rules.iter().enumerate() {
            let place = Place {
                rule: Some(rule_at),
                ..Place::route(&route.name)
            };
            let bridged = rule
                .forward
                .as_ref()
                .is_some_and(|forward| forward.grpc_web);
            let backends = rule.forward.iter().flat_map(|forward| &forward.backends);
            for (at, backend) in backends.enumerate() {
                let problem = backend.upstream.as_deref().and_then(|name| {
                    refused(name).or_else(|| {
                        let upstream = config.upstreams.get(name)?;
                        (bridged && upstream.protocol != UpstreamProtocol::Http2)
                            .then(|| Problem::GrpcWebNeedsHttp2(name.to_owned()))
                    })
                });
                if let Some(problem) = problem {
                    let place = Place {
                        backend: Some(at),
                        ..place.clone()
                    };
                    errors.push(place.problem(problem));
                }
            }
            for (at, filter) in rule.filters.iter().enumerate() {
                if let Filter::RequestMirror(mirror) = filter
                    && let Some(problem) = refused(&mirror.upstream)
                {
                    let place = Place {
                        filter: Some(at),
                        ..place.clone()
                    };
                    errors.push(place.problem(problem));
                }
            }
            // An external authorization service is asked as a backend is.
            if let Some(external) = rule.auth.as_ref().and_then(|auth| auth.external.as_ref())
                && let Some(problem) = refused(&external.upstream).or_else(|| {
                    let upstream = config.upstreams.get(&external.upstream)?;
                    (external.protocol == ExternalProtocol::Grpc
                        && upstream.protocol != UpstreamProtocol::Http2)
                        .then(|| Problem::AuthExternalGrpcNeedsHttp2(external.upstream.clone()))
                })
            {
                errors.push(place.problem(problem));
            }
        }
    }
}

/// Refuses an HTTP probe of an upstream a TLS route reaches: its backends speak TLS, the
/// client's, which a passthrough upstream cannot have, so a `GET` in the clear can never
/// pass (20 §2), but on a port of its own. One only TCP routes reach may be an HTTP server,
/// and may be probed so.
fn tls_route_probes(config: &Config, errors: &mut Vec<ConfigError>) {
    for route in &config.tls_routes {
        for (at, backend) in route.backends.iter().enumerate() {
            let Some(name) = &backend.upstream else {
                continue;
            };
            let probed = config
                .upstreams
                .get(name)
                .and_then(|upstream| upstream.health_check.as_ref());
            if probed.is_some_and(|check| {
                check.port.is_none() && matches!(check.probe, Probe::Http { .. })
            }) {
                let place = Place {
                    backend: Some(at),
                    ..Place::route(&route.name)
                };
                let problem = Problem::HttpProbeBehindTls(name.clone());
                errors.push(place.problem(problem));
            }
        }
    }
}

/// The upstream a backend names, if it names one and is not also invalid; why not, in
/// `errors`, but for an invalid backend's own case, which is its rule's to judge.
fn upstream_of<'a>(
    backend: &'a Backend,
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> Option<&'a str> {
    match (&backend.upstream, &backend.invalid) {
        (Some(upstream), None) => Some(upstream),
        (Some(_), Some(_)) => {
            errors.push(place.problem(Problem::UpstreamAndInvalid));
            None
        }
        (None, None) => {
            errors.push(place.problem(Problem::NoUpstream));
            None
        }
        (None, Some(_)) => None,
    }
}

/// The most backends a passthrough route has, as TCPRoute and TLSRoute allow.
pub(crate) const MOST_BACKENDS: usize = 16;

/// A tunnel's idle bound unless its listener's config says otherwise: an hour.
const TUNNEL_IDLE_SECONDS: u64 = 3_600;

/// A UDP session's idle bound unless its listener's config says otherwise: a minute.
const SESSION_IDLE_SECONDS: u64 = 60;

/// How a protocol is written in a config.
fn protocol_name(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Http => "http",
        Protocol::Https => "https",
        Protocol::Tcp => "tcp",
        Protocol::Tls => "tls",
        Protocol::Udp => "udp",
    }
}

/// Each `tls` listener's routes as matches on their hostnames alone, by the listener's name.
type SniMatches<'a> = BTreeMap<&'a str, Vec<RouteMatch<usize>>>;

/// The TCP and TLS routes, compiled, by the listener they are for; every problem with
/// them, and with the passthrough listeners they leave without a route, into `errors`.
fn l4_routes<'a>(
    config: &'a Config,
    upstream_ids: &BTreeMap<&str, UpstreamId>,
    address_lists: &CompiledAddressLists<'_>,
    names: &mut HashSet<&'a str>,
    errors: &mut Vec<ConfigError>,
) -> (BTreeMap<&'a str, L4>, SniMatches<'a>) {
    let mut tcp: BTreeMap<&str, Vec<L4Route>> = BTreeMap::new();
    for route in &config.tcp_routes {
        let place = Place::route(&route.name);
        if !names.insert(route.name.as_str()) {
            errors.push(place.problem(Problem::DuplicateName));
        }
        let listeners = l4_listeners(config, &route.listeners, Protocol::Tcp, &place, errors);
        let compiled = L4Route {
            name: route.name.clone(),
            backends: l4_backends(
                config,
                &route.backends,
                Protocol::Tcp,
                upstream_ids,
                &place,
                errors,
            ),
            access: rule_access(route.access.as_ref(), address_lists, &place, errors),
        };
        for listener in listeners {
            tcp.entry(listener).or_default().push(compiled.clone());
        }
    }
    let mut tls: BTreeMap<&str, (Vec<L4Route>, Vec<HostClaim<usize>>)> = BTreeMap::new();
    // Each tls listener's routes as matches on their hostnames alone, for `explain`.
    let mut sni: SniMatches<'_> = BTreeMap::new();
    for route in &config.tls_routes {
        let place = Place::route(&route.name);
        if !names.insert(route.name.as_str()) {
            errors.push(place.problem(Problem::DuplicateName));
        }
        let listeners = l4_listeners(config, &route.listeners, Protocol::Tls, &place, errors);
        if route.hostnames.is_empty() {
            errors.push(place.problem(Problem::NoHostnames));
        }
        let claims: Vec<HostClaim<()>> = route
            .hostnames
            .iter()
            .filter_map(|hostname| {
                host_claim(hostname)
                    .map_err(|problem| errors.push(place.problem(problem)))
                    .ok()
            })
            .collect();
        let compiled = L4Route {
            name: route.name.clone(),
            backends: l4_backends(
                config,
                &route.backends,
                Protocol::Tls,
                upstream_ids,
                &place,
                errors,
            ),
            access: rule_access(route.access.as_ref(), address_lists, &place, errors),
        };
        for listener in listeners {
            let (routes, hosts) = tls.entry(listener).or_default();
            let at = routes.len();
            routes.push(compiled.clone());
            hosts.extend(claims.iter().map(|claim| HostClaim {
                pattern: claim.pattern.clone(),
                falls_through: claim.falls_through,
                value: at,
            }));
            sni.entry(listener).or_default().push(RouteMatch {
                hosts: claims.clone(),
                path: PathPattern::every(),
                method: None,
                headers: HeaderPredicates::default(),
                query: QueryPredicates::default(),
                value: at,
            });
        }
    }

    let mut compiled = BTreeMap::new();
    for (name, listener) in &config.listeners {
        match listener.protocol {
            Protocol::Tcp => {
                let mut routes = tcp.remove(name.as_str()).unwrap_or_default();
                if routes.len() == 1 {
                    if let Some(route) = routes.pop() {
                        compiled.insert(name.as_str(), L4::Tcp(route));
                    }
                } else {
                    errors.push(Place::listener(name).problem(Problem::TcpRoutes(routes.len())));
                }
            }
            // An `https` listener's are those it passes through; none takes a name it
            // passes, and that name's connections are closed, as a `tls` listener's.
            Protocol::Tls | Protocol::Https
                if listener.protocol == Protocol::Tls || passes_some(listener) =>
            {
                let (routes, hosts) = tls.remove(name.as_str()).unwrap_or_default();
                let hosts = HostIndex::new(hosts, |members: Vec<usize>| members);
                compiled.insert(name.as_str(), L4::Tls(SniRouter { routes, hosts }));
            }
            Protocol::Tls | Protocol::Http | Protocol::Https | Protocol::Udp => {}
        }
    }
    (compiled, sni)
}

/// The UDP routes, compiled, by the `udp` listener they are for; every problem with them,
/// and with the upstreams they reach, into `errors`. A `udp` listener has at most one; one
/// with none drops every datagram (24 §4).
fn udp_routes<'a>(
    config: &'a Config,
    upstream_ids: &BTreeMap<&str, UpstreamId>,
    address_lists: &CompiledAddressLists<'_>,
    names: &mut HashSet<&'a str>,
    errors: &mut Vec<ConfigError>,
) -> BTreeMap<&'a str, L4Route> {
    let mut udp: BTreeMap<&str, Vec<L4Route>> = BTreeMap::new();
    for route in &config.udp_routes {
        let place = Place::route(&route.name);
        if !names.insert(route.name.as_str()) {
            errors.push(place.problem(Problem::DuplicateName));
        }
        let listeners = l4_listeners(config, &route.listeners, Protocol::Udp, &place, errors);
        let compiled = L4Route {
            name: route.name.clone(),
            backends: l4_backends(
                config,
                &route.backends,
                Protocol::Udp,
                upstream_ids,
                &place,
                errors,
            ),
            access: rule_access(route.access.as_ref(), address_lists, &place, errors),
        };
        for listener in listeners {
            udp.entry(listener).or_default().push(compiled.clone());
        }
    }
    let mut compiled = BTreeMap::new();
    for (name, mut routes) in udp {
        if routes.len() > 1 {
            errors.push(Place::listener(name).problem(Problem::UdpRoutes(routes.len())));
        } else if let Some(route) = routes.pop() {
            compiled.insert(name, route);
        }
    }
    compiled
}

/// The listeners a passthrough route is for, each once, as far as they exist and are of
/// the route's `kind`.
fn l4_listeners<'a>(
    config: &Config,
    names: &'a [String],
    kind: Protocol,
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> Vec<&'a str> {
    if names.is_empty() {
        errors.push(place.problem(Problem::NoListeners));
    }
    let mut listeners: Vec<&str> = Vec::new();
    for name in names {
        match config.listeners.get(name) {
            None => errors.push(place.problem(Problem::UnknownListener(name.clone()))),
            Some(_) if listeners.contains(&name.as_str()) => {
                errors.push(place.problem(Problem::ListenerTwice(name.clone())));
            }
            // An `https` listener takes the connections it passes through by name.
            Some(listener) if kind == Protocol::Tls && listener.protocol == Protocol::Https => {
                if passes_some(listener) {
                    listeners.push(name);
                } else {
                    errors.push(place.problem(Problem::NothingPassedThrough(name.clone())));
                }
            }
            Some(listener) if listener.protocol != kind => {
                errors.push(place.problem(Problem::WrongListener {
                    kind: match kind {
                        Protocol::Tcp => "TCP",
                        Protocol::Udp => "UDP",
                        Protocol::Tls | Protocol::Http | Protocol::Https => "TLS",
                    },
                    listener: name.clone(),
                    protocol: protocol_name(listener.protocol),
                }));
            }
            Some(_) => listeners.push(name),
        }
    }
    listeners
}

/// The backends of a route of `kind`, `tcp`, `tls` or `udp`: 1 to 16, of upstreams that take
/// plain bytes, or for a UDP route datagrams, as they come; or invalid, refusing their share
/// of connections by closing them, as TLSRoute has it (17 §4), or of sessions by dropping
/// their datagrams (24 §4).
fn l4_backends(
    config: &Config,
    backends: &[Backend],
    kind: Protocol,
    upstream_ids: &BTreeMap<&str, UpstreamId>,
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> WeightedBackends {
    if backends.is_empty() {
        errors.push(place.problem(Problem::NoBackends));
    }
    if backends.len() > MOST_BACKENDS {
        errors.push(place.problem(Problem::TooManyBackends));
    }
    let mut resolved = Vec::with_capacity(backends.len());
    for (at, backend) in backends.iter().enumerate() {
        let place = Place {
            backend: Some(at),
            ..place.clone()
        };
        if !backend.filters.is_empty() {
            errors.push(place.problem(Problem::BackendFilters));
        }
        if let Some(reason) = &backend.invalid {
            // Neither both nor neither: said once, by `upstream_of`.
            if backend.upstream.is_some() {
                let _ = upstream_of(backend, &place, errors);
            } else if reason.is_empty() {
                errors.push(place.problem(Problem::InvalidBackendWithoutReason));
            } else {
                resolved.push((Err(reason.clone()), backend.weight));
            }
            continue;
        }
        let Some(name) = upstream_of(backend, &place, errors) else {
            continue;
        };
        let Some(&id) = upstream_ids.get(name) else {
            errors.push(place.problem(Problem::UnknownUpstream(name.to_owned())));
            continue;
        };
        if let Some(upstream) = config.upstreams.get(name) {
            let udp = upstream.protocol == UpstreamProtocol::Udp;
            let problem = match kind {
                Protocol::Udp if !udp => Some(Problem::NotUdpUpstream(name.to_owned())),
                Protocol::Udp => None,
                _ if udp => Some(Problem::UdpUpstream(name.to_owned())),
                _ if upstream.protocol != UpstreamProtocol::Http1 || upstream.tls.is_some() => {
                    Some(Problem::PassthroughUpstream(name.to_owned()))
                }
                _ if upstream.protection.is_some() => {
                    Some(Problem::ProtectedTunnel(name.to_owned()))
                }
                _ if upstream.session_persistence.is_some() => {
                    Some(Problem::PersistentTunnel(name.to_owned()))
                }
                _ if upstream.consistent_hash.is_some() => {
                    Some(Problem::HashedTunnel(name.to_owned()))
                }
                _ => None,
            };
            if let Some(problem) = problem {
                errors.push(place.problem(problem));
            }
        }
        resolved.push((Ok(id), backend.weight));
    }
    WeightedBackends::with_invalid(resolved)
}

/// What is wrong with `persistence`, as compiling an upstream that has it finds.
#[must_use]
pub fn session_persistence_problems(persistence: &SessionPersistence) -> Vec<Problem> {
    let SessionPersistence {
        cookie,
        path,
        max_age_seconds,
    } = persistence;
    let mut problems = Vec::new();
    // A header's name and a cookie's are the same token.
    if http::HeaderName::from_bytes(cookie.as_bytes()).is_err() {
        problems.push(Problem::CookieName(cookie.clone()));
    }
    if !is_cookie_path(path) {
        problems.push(Problem::CookiePath(path.clone()));
    }
    let age = max_age_seconds.map(NonZeroU64::get);
    problems
        .extend(age.and_then(|seconds| too_long("session_persistence.max_age_seconds", seconds)));
    problems
}

/// Why the data plane would refuse `check`, whatever its upstream, if it would.
#[must_use]
pub fn health_check_problem(check: &HealthCheck) -> Option<Problem> {
    if check.interval_seconds == 0
        || check.timeout_seconds == 0
        || check.healthy_threshold == 0
        || check.unhealthy_threshold == 0
    {
        return Some(Problem::HealthCheckZero);
    }
    let long = too_long("health_check.interval_seconds", check.interval_seconds)
        .or_else(|| too_long("health_check.timeout_seconds", check.timeout_seconds));
    if long.is_some() {
        return long;
    }
    if check.timeout_seconds > check.interval_seconds {
        return Some(Problem::HealthCheckOverlaps);
    }
    match &check.probe {
        // Written into a request line as it is.
        Probe::Http { path }
            if !path.starts_with('/')
                || path.contains('#')
                || !path.bytes().all(|byte| byte.is_ascii_graphic()) =>
        {
            Some(Problem::HealthCheckPath(path.clone()))
        }
        _ => None,
    }
}

/// Whether `path` can be a cookie's `Path`: absolute, and visible ASCII without the `;` that
/// would end the attribute.
fn is_cookie_path(path: &str) -> bool {
    path.starts_with('/')
        && path
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b';')
}

/// What gRPC servers enforce by default between a client's PINGs: five minutes.
const KEEPALIVE_FLOOR_SECONDS: u64 = 300;

/// Whether `name` is a host name as a certificate names one: labels of letters, digits and
/// hyphens, none empty, none starting or ending with a hyphen. No port, no wildcard, and
/// not an address.
#[must_use]
pub fn is_host_name(name: &str) -> bool {
    let label = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(label)
        && name.parse::<std::net::IpAddr>().is_err()
}

/// Whether `name` is a DNS name a certificate can be checked for: a host name, or a
/// wildcard of a whole leftmost label over a host name of at least two labels.
#[must_use]
pub fn is_dns_name(name: &str) -> bool {
    match name.strip_prefix("*.") {
        Some(base) => base.contains('.') && is_host_name(base),
        None => is_host_name(name),
    }
}

/// Whether `uri` is a URI as a certificate carries one: a scheme (a letter, then letters,
/// digits, `+`, `-` or `.`), a colon, and something after it, with no space or control.
#[must_use]
pub fn is_uri(uri: &str) -> bool {
    let Some((scheme, rest)) = uri.split_once(':') else {
        return false;
    };
    let mut letters = scheme.bytes();
    letters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && letters.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        && !rest.is_empty()
        && uri.bytes().all(|b| b.is_ascii_graphic())
}

/// Whether `address` is a host and a port as a URI's authority writes them, which is what
/// a rate-limiting service pod is connected to by: no user, and a port always.
fn is_host_and_port(address: &str) -> bool {
    address
        .parse::<http::uri::Authority>()
        .is_ok_and(|authority| {
            !address.contains('@') && !authority.host().is_empty() && authority.port_u16().is_some()
        })
}

/// Whether `id` is a SPIFFE ID, as a workload is known by (12 item 22): `spiffe://` and a
/// trust domain, then the workload's path.
#[must_use]
pub fn is_spiffe_id(id: &str) -> bool {
    id.strip_prefix("spiffe://")
        .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'))
}

/// The listeners a route is for, each once, as far as they exist.
fn listeners_of<'a>(
    route: &'a Route,
    known: &BTreeMap<&str, Vec<RouteMatch<MatchId>>>,
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> Vec<&'a str> {
    if route.listeners.is_empty() {
        errors.push(place.problem(Problem::NoListeners));
    }
    let mut listeners: Vec<&str> = Vec::new();
    for name in &route.listeners {
        if !known.contains_key(name.as_str()) {
            errors.push(place.problem(Problem::UnknownListener(name.clone())));
        } else if listeners.contains(&name.as_str()) {
            errors.push(place.problem(Problem::ListenerTwice(name.clone())));
        } else {
            listeners.push(name);
        }
    }
    listeners
}

fn host_claims(route: &Route, place: &Place, errors: &mut Vec<ConfigError>) -> Vec<HostClaim<()>> {
    if route.hostnames.is_empty() {
        errors.push(place.problem(Problem::NoHostnames));
    }
    let mut hosts = Vec::new();
    for hostname in &route.hostnames {
        match host_claim(hostname) {
            Ok(claim) => hosts.push(claim),
            Err(problem) => errors.push(place.problem(problem)),
        }
    }
    hosts
}

fn host_claim(hostname: &Hostname) -> Result<HostClaim<()>, Problem> {
    Ok(HostClaim {
        pattern: host_pattern(&hostname.name, hostname.wildcard)?,
        falls_through: hostname.falls_through,
        value: (),
    })
}

/// The hosts a hostname claims, as a route's or a listener's is written: `None` for `*`,
/// every host.
fn host_pattern(name: &str, wildcard: Option<Wildcard>) -> Result<Option<HostPattern>, Problem> {
    if name == "*" {
        return Ok(None);
    }
    let labels = match wildcard {
        Some(Wildcard::OneLabel) => WildcardLabels::One,
        Some(Wildcard::AnyLabels) => WildcardLabels::OneOrMore,
        None if name.starts_with('*') => {
            return Err(Problem::WildcardUnstated {
                name: name.to_owned(),
            });
        }
        // An exact name: the kind has no meaning, so any will do.
        None => WildcardLabels::One,
    };
    let pattern = HostPattern::parse(name, labels).map_err(|reason| Problem::Hostname {
        name: name.to_owned(),
        reason,
    })?;
    Ok(Some(pattern))
}

/// What a rule does with an encoded slash inside a path segment, as the router has it.
fn encoded_slash(rule: &Rule) -> edgerush_router::EncodedSlash {
    match rule.paths {
        Some(RulePaths {
            encoded_slash: EncodedSlash::Keep,
        }) => edgerush_router::EncodedSlash::Keep,
        Some(RulePaths {
            encoded_slash: EncodedSlash::Refuse,
        })
        | None => edgerush_router::EncodedSlash::Refuse,
    }
}

fn route_match(
    matching: &Match,
    hosts: &[HostClaim<()>],
    value: MatchId,
    slash: edgerush_router::EncodedSlash,
    regexes: &mut Regexes<'_>,
) -> Result<RouteMatch<MatchId>, Vec<Problem>> {
    let mut problems = Vec::new();

    let path = match (&matching.path, &matching.grpc) {
        (Some(path), None) => match path {
            PathMatch::Exact(path) => PathPattern::exact_with(path, slash),
            PathMatch::Prefix(path) => PathPattern::prefix_with(path, slash),
            PathMatch::Regex(pattern) => PathPattern::regex_of(pattern, regexes),
        }
        .map_err(|reason| problems.push(Problem::Path(reason)))
        .ok(),
        (None, Some(grpc)) => grpc_path(grpc)
            .map_err(|problem| problems.push(problem))
            .ok(),
        (None, None) => {
            problems.push(Problem::NoPath);
            None
        }
        (Some(_), Some(_)) => {
            problems.push(Problem::PathAndGrpc);
            None
        }
    };

    // Any token is a method to the `http` crate; one in lower case would be a method of its
    // own that no request has.
    let method = matching.method.as_ref().and_then(|method| {
        let parsed = Method::from_bytes(method.as_bytes())
            .ok()
            .filter(|_| !method.bytes().any(|byte| byte.is_ascii_lowercase()));
        if parsed.is_none() {
            problems.push(Problem::Method(method.clone()));
        }
        parsed
    });

    let mut headers = Vec::new();
    for ValuePredicate { name, value } in &matching.headers {
        let predicate = match value {
            ValueMatch::Exact(value) => HeaderPredicate::exact(name, value),
            ValueMatch::Regex(pattern) => HeaderPredicate::regex_of(name, pattern, regexes),
        };
        match predicate {
            Ok(predicate) => headers.push(predicate),
            Err(reason) => problems.push(Problem::Header {
                name: name.clone(),
                reason,
            }),
        }
    }

    let mut query = Vec::new();
    for ValuePredicate { name, value } in &matching.query {
        let predicate = match value {
            ValueMatch::Exact(value) => QueryPredicate::exact(name, value),
            ValueMatch::Regex(pattern) => QueryPredicate::regex_of(name, pattern, regexes),
        };
        match predicate {
            Ok(predicate) => query.push(predicate),
            Err(reason) => problems.push(Problem::Query {
                name: name.clone(),
                reason,
            }),
        }
    }

    match path {
        Some(path) if problems.is_empty() => Ok(RouteMatch {
            hosts: hosts.to_vec(),
            path,
            method,
            headers: HeaderPredicates::new(headers),
            query: QueryPredicates::new(query),
            value,
        }),
        _ => Err(problems),
    }
}

/// The path a gRPC method match stands for. Names are checked as GRPCRoute checks them:
/// a service is dot-separated identifiers, a method one identifier.
fn grpc_path(grpc: &GrpcMethod) -> Result<PathPattern, Problem> {
    fn identifier(name: &str) -> bool {
        let mut bytes = name.bytes();
        bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    }
    let service_ok = |service: &str| {
        let service = service.strip_prefix('.').unwrap_or(service);
        service.split('.').all(identifier)
    };
    let bad = || Problem::GrpcMethod {
        service: grpc.service.clone().unwrap_or_default(),
        method: grpc.method.clone().unwrap_or_default(),
    };
    if grpc
        .service
        .as_deref()
        .is_some_and(|service| !service_ok(service))
        || grpc
            .method
            .as_deref()
            .is_some_and(|method| !identifier(method))
    {
        return Err(bad());
    }
    let path = match (&grpc.service, &grpc.method) {
        (Some(service), Some(method)) => PathPattern::exact(&format!("/{service}/{method}")),
        (Some(service), None) => PathPattern::prefix(&format!("/{service}")),
        (None, Some(method)) => PathPattern::grpc_method(method),
        (None, None) => return Err(bad()),
    };
    path.map_err(Problem::Path)
}

/// The rule's header modifiers, for the request and for the response, and its mirrors.
/// A rule's filters, each kind checked.
struct Filters {
    request_headers: Option<HeaderModifier>,
    response_headers: Option<HeaderModifier>,
    rewrite: Option<edgerush_filters::UrlRewrite>,
    steps: Box<[Step]>,
    mirrors: Vec<CompiledMirror>,
}

fn filters(
    rule: &Rule,
    upstream_ids: &BTreeMap<&str, UpstreamId>,
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> Filters {
    let mut request = None;
    let mut response = None;
    let mut rewrite = None;
    let mut rewrites = 0;
    let mut mirrors = Vec::new();
    let mut steps = Vec::new();
    let redirects = rule.redirect.is_some();
    let cors = rule.cors.is_some();
    for (at, filter) in rule.filters.iter().enumerate() {
        let place = Place {
            filter: Some(at),
            ..place.clone()
        };
        // Beside a redirect nothing goes upstream, for a change to the request to act on
        // or a mirror to copy.
        let upstream_only = match filter {
            Filter::RequestMirror(_) => Some("request_mirror"),
            Filter::RequestHeaderModifier(_) => Some("request_header_modifier"),
            Filter::UrlRewrite(_) => Some("url_rewrite"),
            Filter::ResponseHeaderModifier(_) => None,
        };
        if let Some(kind) = upstream_only.filter(|_| redirects) {
            errors.push(place.problem(Problem::BesideRedirect(kind)));
        }
        let (slot, changes, kind) = match filter {
            Filter::RequestMirror(mirror) => {
                let upstream = upstream_ids.get(mirror.upstream.as_str()).copied();
                if upstream.is_none() {
                    errors.push(place.problem(Problem::UnknownUpstream(mirror.upstream.clone())));
                }
                let Fraction {
                    numerator,
                    denominator,
                } = mirror.fraction;
                let share = Share::of(mirror.fraction);
                if share.is_none() {
                    errors.push(place.problem(Problem::MirrorFraction {
                        numerator,
                        denominator,
                    }));
                }
                // A share of none is valid, as Gateway API has it, and costs nothing.
                if let Some(upstream) = upstream
                    && let Some(share) = share
                    && numerator > 0
                {
                    steps.push(Step::Copy(mirrors.len()));
                    mirrors.push(CompiledMirror { upstream, share });
                }
                continue;
            }
            Filter::UrlRewrite(asked) => {
                rewrites += 1;
                if rewrites > 1 {
                    errors.push(place.problem(Problem::FilterTwice("url_rewrite")));
                }
                match url_rewrite(rule, asked) {
                    Ok(compiled) => {
                        rewrite = compiled;
                        steps.push(Step::Rewrite);
                    }
                    Err(problem) => errors.push(place.problem(problem)),
                }
                continue;
            }
            Filter::RequestHeaderModifier(changes) => {
                (&mut request, changes, "request_header_modifier")
            }
            Filter::ResponseHeaderModifier(changes) => {
                (&mut response, changes, "response_header_modifier")
            }
        };
        if slot.is_some() {
            errors.push(place.problem(Problem::FilterTwice(kind)));
        }
        match header_modifier(changes) {
            // A redirect's `Location` is its own: set, it would be another; added, a second,
            // which a `Location` cannot have (RFC 9110 §10.2.2).
            Ok(modifier) if redirects && modifier.names(&http::header::LOCATION) => {
                errors.push(place.problem(Problem::RedirectLocation));
            }
            // What CORS tells a browser is the rule's `cors` to say, and nobody else's: a
            // header of its kind changed here would make what a page may read depend on
            // which of the two came last.
            Ok(modifier)
                if cors
                    && kind == "response_header_modifier"
                    && modifier.names_any(edgerush_filters::cors::owns) =>
            {
                errors.push(place.problem(Problem::BesideCors));
            }
            Ok(modifier) => {
                *slot = Some(modifier);
                if kind == "request_header_modifier" {
                    steps.push(Step::RequestHeaders);
                }
            }
            Err(reason) => errors.push(place.problem(Problem::HeaderModifier(reason))),
        }
    }
    let kept = |modifier: Option<HeaderModifier>| modifier.filter(|modifier| !modifier.is_empty());
    let request_headers = kept(request);
    // What is not there takes no step, and a copy with no change after it is the request
    // as it goes upstream, which needs no head of its own.
    steps.retain(|step| match step {
        Step::Rewrite => rewrite.is_some(),
        Step::RequestHeaders => request_headers.is_some(),
        Step::Copy(_) => true,
    });
    let last_change = steps
        .iter()
        .rposition(|step| !matches!(step, Step::Copy(_)));
    let mut at = 0;
    steps.retain(|step| {
        let keep = !matches!(step, Step::Copy(_)) || last_change.is_some_and(|last| at < last);
        at += 1;
        keep
    });
    Filters {
        request_headers,
        response_headers: kept(response),
        rewrite,
        steps: steps.into(),
        mirrors,
    }
}

/// What each backend of a rule has done to its own requests and answers, by its place among
/// those with a share, as [`WeightedBackends`] has them; empty where none has anything done.
/// The filters of a backend of weight 0 are checked all the same.
fn by_backend(
    rule: &Rule,
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> Box<[Option<BackendChanges>]> {
    let mut changes = Vec::new();
    for (at, backend) in rule
        .forward
        .iter()
        .flat_map(|forward| &forward.backends)
        .enumerate()
    {
        let place = Place {
            backend: Some(at),
            ..place.clone()
        };
        let own = backend_changes(rule, &backend.filters, &place, errors);
        if backend.weight > 0 {
            changes.push(own);
        }
    }
    if changes.iter().all(Option::is_none) {
        changes.clear();
    }
    changes.into()
}

/// What the `filters` of a backend of `rule`'s at `place` come to, each held to what the
/// rule's own filter of its kind is; none where they come to nothing.
fn backend_changes(
    rule: &Rule,
    filters: &[BackendFilter],
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> Option<BackendChanges> {
    let mut request = None;
    let mut response = None;
    let mut rewrite = None;
    let mut seen = Vec::new();
    for (at, filter) in filters.iter().enumerate() {
        let place = Place {
            filter: Some(at),
            ..place.clone()
        };
        let kind = match filter {
            BackendFilter::RequestHeaderModifier(_) => "request_header_modifier",
            BackendFilter::ResponseHeaderModifier(_) => "response_header_modifier",
            BackendFilter::UrlRewrite(_) => "url_rewrite",
        };
        if seen.contains(&kind) {
            errors.push(place.problem(Problem::BackendFilterTwice(kind)));
        }
        seen.push(kind);
        let made = match filter {
            BackendFilter::RequestHeaderModifier(changes) => header_modifier(changes)
                .map(|modifier| request = Some(modifier))
                .map_err(Problem::HeaderModifier),
            BackendFilter::ResponseHeaderModifier(changes) => match header_modifier(changes) {
                // As the rule's own: what CORS tells a browser is the rule's `cors` to say.
                Ok(modifier)
                    if rule.cors.is_some() && modifier.names_any(edgerush_filters::cors::owns) =>
                {
                    Err(Problem::BesideCors)
                }
                Ok(modifier) => {
                    response = Some(modifier);
                    Ok(())
                }
                Err(reason) => Err(Problem::HeaderModifier(reason)),
            },
            BackendFilter::UrlRewrite(asked) => {
                url_rewrite(rule, asked).map(|compiled| rewrite = compiled)
            }
        };
        if let Err(problem) = made {
            errors.push(place.problem(problem));
        }
    }
    let kept = |modifier: Option<HeaderModifier>| modifier.filter(|modifier| !modifier.is_empty());
    let (request_headers, response_headers) = (kept(request), kept(response));
    if request_headers.is_none() && response_headers.is_none() && rewrite.is_none() {
        return None;
    }
    Some(BackendChanges {
        request_headers,
        response_headers,
        rewrite,
    })
}

/// A rule's rewrite, or a backend's of it. `None` where the rule's prefix is no pattern, which is reported with
/// its match.
fn url_rewrite(
    rule: &Rule,
    asked: &UrlRewrite,
) -> Result<Option<edgerush_filters::UrlRewrite>, Problem> {
    let path = match &asked.path {
        Some(change) => match path_modifier(rule, change)? {
            Some(path) => Some(path),
            None => return Ok(None),
        },
        None => None,
    };
    edgerush_filters::UrlRewrite::new(asked.host.as_deref(), path)
        .map(Some)
        .map_err(Problem::Rewrite)
}

fn header_modifier(changes: &HeaderChanges) -> Result<HeaderModifier, HeaderModifierError> {
    fn pairs(headers: &[crate::Header]) -> impl Iterator<Item = (&str, &str)> {
        headers
            .iter()
            .map(|header| (header.name.as_str(), header.value.as_str()))
    }
    HeaderModifier::new(
        pairs(&changes.set),
        pairs(&changes.add),
        changes.remove.iter().map(String::as_str),
    )
}

/// The CORS that `stated` says, checked, by name: none for one that is refused, its problem
/// pushed to `errors`.
type CompiledCors<'a> = BTreeMap<&'a str, Option<Arc<edgerush_filters::cors::Cors>>>;

fn compile_cors<'a>(
    stated: &'a BTreeMap<String, Cors>,
    errors: &mut Vec<ConfigError>,
) -> CompiledCors<'a> {
    fn list(list: &[String]) -> impl Iterator<Item = &str> {
        list.iter().map(String::as_str)
    }
    let mut compiled = BTreeMap::new();
    for (name, cors) in stated {
        let checked = edgerush_filters::cors::Cors::new(
            list(&cors.allow_origins),
            list(&cors.allow_methods),
            list(&cors.allow_headers),
            list(&cors.expose_headers),
            cors.allow_credentials,
            cors.max_age_s,
        );
        let checked = checked.map_err(|problem| {
            let place = Place::of(Object::Cors(name.clone()));
            errors.push(place.problem(Problem::Cors(problem)));
        });
        compiled.insert(name.as_str(), checked.ok().map(Arc::new));
    }
    compiled
}

/// The CORS a rule names, one for every rule that does; none for a rule that names none, or
/// one that is refused, which is said once, where it is stated.
fn rule_cors(
    rule: &Rule,
    stated: &CompiledCors<'_>,
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> Option<Arc<edgerush_filters::cors::Cors>> {
    let name = rule.cors.as_deref()?;
    let Some(cors) = stated.get(name) else {
        errors.push(place.problem(Problem::UnknownCors(name.to_owned())));
        return None;
    };
    cors.clone()
}

/// A rule's compression, checked; none for a rule that asks for none, or whose own is
/// refused.
fn compression(
    rule: &Rule,
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> Option<edgerush_filters::compression::Compression> {
    let compression = rule.compression.as_ref()?;
    // A redirect's answer has no body.
    if rule.redirect.is_some() {
        errors.push(place.problem(Problem::BesideRedirect("compression")));
    }
    edgerush_filters::compression::Compression::new(
        compression
            .content_types
            .as_ref()
            .map(|types| types.iter().map(String::as_str)),
        compression.min_length,
    )
    .map_err(|problem| errors.push(place.problem(Problem::Compression(problem))))
    .ok()
}

/// What becomes of a rule's requests: it says `forward` or `redirect`, one and not both.
fn outcome(
    rule: &Rule,
    upstream_ids: &BTreeMap<&str, UpstreamId>,
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> Outcome {
    // What a rule in error compiles to, thrown away with the errors.
    let nowhere = || Outcome::Forward {
        backends: WeightedBackends::new(std::iter::empty()),
        timeouts: None,
        retry: None,
        grpc_web: false,
    };
    match (&rule.forward, &rule.redirect) {
        (Some(forward), None) => Outcome::Forward {
            backends: backends(forward, upstream_ids, place, errors),
            timeouts: timeouts(forward, place, errors),
            retry: retry(forward, place, errors),
            grpc_web: forward.grpc_web,
        },
        (None, Some(redirect)) => {
            redirect_of(rule, redirect, place, errors).map_or_else(nowhere, Outcome::Redirect)
        }
        (None, None) => {
            errors.push(place.problem(Problem::NoOutcome));
            nowhere()
        }
        (Some(_), Some(_)) => {
            errors.push(place.problem(Problem::ForwardAndRedirect));
            nowhere()
        }
    }
}

fn redirect_of(
    rule: &Rule,
    redirect: &Redirect,
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> Option<edgerush_filters::Redirect> {
    let path = match &redirect.path {
        Some(change) => match path_modifier(rule, change) {
            Ok(path) => path,
            Err(problem) => {
                errors.push(place.problem(problem));
                None
            }
        },
        None => None,
    };
    let scheme = redirect.scheme.map(|scheme| match scheme {
        Scheme::Http => edgerush_filters::Scheme::Http,
        Scheme::Https => edgerush_filters::Scheme::Https,
    });
    let query = match redirect.query {
        Query::Keep => edgerush_filters::Query::Keep,
        Query::Drop => edgerush_filters::Query::Drop,
    };
    edgerush_filters::Redirect::new(
        redirect.status,
        scheme,
        redirect.host.as_deref(),
        redirect.port,
        path,
        query,
    )
    .map_err(|reason| errors.push(place.problem(Problem::Redirect(reason))))
    .ok()
}

/// A change to the path of the rule's requests. `None` where the rule's prefix is no
/// pattern, which is reported with its match.
fn path_modifier(rule: &Rule, change: &PathChange) -> Result<Option<PathModifier>, Problem> {
    let modifier = match change {
        PathChange::ReplaceFull(path) => PathModifier::full(path),
        PathChange::ReplacePrefix(replacement) => {
            // The prefix replaced is known when the config is compiled: every match of the
            // rule is of the one prefix. Gateway API's validation has such a rule one match;
            // a rule's preflights have matches of their own beside it, of the same path
            // (04 §2).
            let mut prefixes = rule.matches.iter().map(|matching| match &matching.path {
                Some(PathMatch::Prefix(prefix)) => Some(prefix),
                _ => None,
            });
            let Some(Some(prefix)) = prefixes.next() else {
                return Err(Problem::ReplacePrefixMatch);
            };
            if prefixes.any(|other| other != Some(prefix)) {
                return Err(Problem::ReplacePrefixMatch);
            }
            let Ok(prefix) = PathPattern::prefix_with(prefix, encoded_slash(rule)) else {
                return Ok(None);
            };
            PathModifier::prefix(&prefix, replacement)
        }
    };
    modifier.map(Some).map_err(Problem::PathChange)
}

fn backends(
    forward: &Forward,
    upstream_ids: &BTreeMap<&str, UpstreamId>,
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> WeightedBackends {
    if forward.backends.is_empty() {
        errors.push(place.problem(Problem::NoBackends));
    }
    let resolved = forward
        .backends
        .iter()
        .enumerate()
        .filter_map(|(at, backend)| {
            let place = Place {
                backend: Some(at),
                ..place.clone()
            };
            if let Some(reason) = &backend.invalid {
                if !backend.filters.is_empty() {
                    errors.push(place.problem(Problem::BackendFilters));
                }
                // Neither both nor neither: said once, by `upstream_of`.
                if backend.upstream.is_some() {
                    let _ = upstream_of(backend, &place, errors);
                    return None;
                }
                if reason.is_empty() {
                    errors.push(place.problem(Problem::InvalidBackendWithoutReason));
                    return None;
                }
                return Some((Err(reason.clone()), backend.weight));
            }
            let name = upstream_of(backend, &place, errors)?;
            let id = upstream_ids.get(name).copied();
            if id.is_none() {
                errors.push(place.problem(Problem::UnknownUpstream(name.to_owned())));
            }
            Some((Ok(id?), backend.weight))
        });
    WeightedBackends::with_invalid(resolved.collect::<Vec<_>>())
}

/// A problem in a config, and where it is.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{place}: {problem}")]
pub struct ConfigError {
    /// Where the problem is.
    pub place: Place,
    /// What it is.
    pub problem: Problem,
}

/// A named thing in a config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Object {
    /// The listener of this name.
    Listener(String),
    /// The route of this name.
    Route(String),
    /// The upstream of this name.
    Upstream(String),
    /// The data plane's own settings.
    DataPlane,
    /// How the data plane traces its requests.
    Tracing,
    /// The rate-limiting engine's limit of this name.
    Limit(String),
    /// The rate-limiting engine's configuration as a whole.
    Limits,
    /// The issuer of JSON Web Tokens of this name.
    Issuer(String),
    /// The CORS of this name.
    Cors(String),
    /// The list of client addresses of this name.
    AddressList(String),
    /// The set of API keys of this name.
    ApiKeys(String),
    /// The set of users of this name.
    Users(String),
}

/// A place in a config: a listener, or a route, a rule in it, a match or a backend in the
/// rule. Positions count from zero, as the lists in a file do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// The listener or route.
    pub object: Object,
    /// The rule's position in the route, if the problem is in a rule.
    pub rule: Option<usize>,
    /// The match's position in the rule, if the problem is in a match.
    pub matching: Option<usize>,
    /// The filter's position in the rule, or in the backend where the problem is in one, if
    /// the problem is in a filter.
    pub filter: Option<usize>,
    /// The backend's position among the rule's (or passthrough route's), if the problem is
    /// in a backend.
    pub backend: Option<usize>,
}

impl Place {
    pub(crate) fn route(name: &str) -> Self {
        Self::of(Object::Route(name.to_owned()))
    }

    fn listener(name: &str) -> Self {
        Self::of(Object::Listener(name.to_owned()))
    }

    fn upstream(name: &str) -> Self {
        Self::of(Object::Upstream(name.to_owned()))
    }

    pub(crate) fn of(object: Object) -> Self {
        Self {
            object,
            rule: None,
            matching: None,
            filter: None,
            backend: None,
        }
    }

    pub(crate) fn problem(&self, problem: Problem) -> ConfigError {
        ConfigError {
            place: self.clone(),
            problem,
        }
    }
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.object {
            Object::Listener(name) => write!(f, "listener `{name}`")?,
            Object::Route(name) => write!(f, "route `{name}`")?,
            Object::Upstream(name) => write!(f, "upstream `{name}`")?,
            Object::DataPlane => write!(f, "the data plane")?,
            Object::Tracing => write!(f, "tracing")?,
            Object::Limit(name) => write!(f, "limit `{name}`")?,
            Object::Limits => write!(f, "the rate limits")?,
            Object::Issuer(name) => write!(f, "issuer `{name}`")?,
            Object::Cors(name) => write!(f, "cors `{name}`")?,
            Object::AddressList(name) => write!(f, "address list `{name}`")?,
            Object::ApiKeys(name) => write!(f, "API keys `{name}`")?,
            Object::Users(name) => write!(f, "users `{name}`")?,
        }
        if let Some(rule) = self.rule {
            write!(f, ", rules[{rule}]")?;
        }
        if let Some(matching) = self.matching {
            write!(f, ", matches[{matching}]")?;
        }
        // A rule's backends are its `forward`'s; a passthrough route's are its own.
        match (self.rule, self.backend) {
            (Some(_), Some(backend)) => write!(f, ", forward.backends[{backend}]")?,
            (None, Some(backend)) => write!(f, ", backends[{backend}]")?,
            (_, None) => {}
        }
        // The backend's, beside a backend; the rule's otherwise.
        if let Some(filter) = self.filter {
            write!(f, ", filters[{filter}]")?;
        }
        Ok(())
    }
}

/// What is wrong.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Problem {
    /// More listeners than the data plane has slots for.
    #[error("{0} listeners, at most {MOST_LISTENERS}")]
    ListenersTooMany(usize),
    /// Another listener has the same address.
    #[error("address {address} is already taken by listener `{other}`")]
    AddressTaken {
        /// The address both want.
        address: SocketAddr,
        /// The listener that has it.
        other: String,
    },
    /// A `udp` listener on the address of an `https` listener's HTTP/3, whose UDP socket
    /// that is.
    #[error("address {address} is already taken over UDP by listener `{other}`'s HTTP/3")]
    AddressTakenByHttp3 {
        /// The address both want.
        address: SocketAddr,
        /// The `https` listener whose HTTP/3 has it.
        other: String,
    },
    /// An `https` listener without `tls`.
    #[error("protocol `https` needs `tls`")]
    NoTls,
    /// A certificate named that the config's certificates do not have.
    #[error("there is no certificate `{0}`")]
    UnknownCertificate(String),
    /// A certificate a listener names more than once.
    #[error("certificate `{0}` is named twice")]
    CertificateTwice(String),
    /// A certificate a listener states no names for: it would answer for none.
    #[error("certificate `{0}` is stated no names to answer for")]
    NoNamesStated(String),
    /// A name stated for a certificate that is neither a host name, `*.` and one, nor `*`.
    #[error("certificate `{certificate}`: `{name}` is not a host name, `*.` and one, or `*`")]
    StatedName {
        /// The certificate's name.
        certificate: String,
        /// The name stated.
        name: String,
    },
    /// A certificate for clients without SNI that is not one of the listener's.
    #[error("`without_sni` names `{0}`, which is not one of the listener's certificates")]
    WithoutSniUnknown(String),
    /// A name a listener refuses that is not a host name.
    #[error("`refused` names `{0}`, which is not a host name")]
    RefusedName(String),
    /// A listener sharing the port that has no hostname: no name would be for it.
    #[error("a listener sharing the port has no hostnames")]
    NoSharingHostnames,
    /// A hostname two listeners sharing the port both have, or one has twice.
    #[error("hostname `{0}` is stated twice among the listeners sharing the port")]
    SharingHostnameTwice(String),
    /// TLS on a listener that does not speak it.
    #[error("`tls` is for protocol `https`")]
    TlsUnwanted,
    /// HTTP/3 on a listener without TLS.
    #[error("`http3` is for protocol `https`")]
    Http3NeedsTls,
    /// A tunnel's idle bound on a listener that makes no tunnels.
    #[error(
        "`tunnel_idle_seconds` is for protocols `tcp` and `tls`, and for an `https` listener that passes connections through"
    )]
    TunnelIdleUnwanted,
    /// A tunnel that could never carry anything.
    #[error("`tunnel_idle_seconds` must be at least 1")]
    TunnelIdleZero,
    /// A session's idle bound on a listener that has no sessions.
    #[error("`session_idle_seconds` is for protocol `udp`")]
    SessionIdleUnwanted,
    /// A session that would end before it carried anything back.
    #[error("`session_idle_seconds` must be at least 1")]
    SessionIdleZero,
    /// A session's answers on a listener that has no sessions.
    #[error("`session_answers` is for protocol `udp`")]
    SessionAnswersUnwanted,
    /// A session that would end on no answer at all.
    #[error("`session_answers` must be at least 1")]
    SessionAnswersZero,
    /// A bound in seconds too long to be kept.
    #[error("`{field}` is {seconds}: at most 359996400, 99,999 hours")]
    TooLong {
        /// The field, as the config names it.
        field: &'static str,
        /// What it says.
        seconds: u64,
    },
    /// An HTTP listener that does not say what it tells upstreams of a client.
    #[error("protocols `http` and `https` need `forwarding`")]
    NoForwarding,
    /// Forwarding on a listener that forwards no requests.
    #[error("`forwarding` is for protocols `http` and `https`")]
    ForwardingUnwanted,
    /// A trusted proxy's range or a trusted-only header that is not one.
    #[error("`forwarding`: {0}")]
    Forwarding(ForwardingError),
    /// A listener that does not say whether it reads a PROXY protocol header.
    #[error("every listener over TCP needs `proxy_protocol`: `off`, or `{{ senders: [...] }}`")]
    NoProxyProtocol,
    /// PROXY protocol on a `udp` listener, which reads none.
    #[error("`proxy_protocol` is for listeners over TCP; a `udp` listener reads none")]
    ProxyProtocolUnwanted,
    /// PROXY protocol senders of which there are none, which would believe nobody.
    #[error("`proxy_protocol.senders` is empty: at least one range, or `off`")]
    NoSenders,
    /// A PROXY protocol sender's range that is not one.
    #[error("`proxy_protocol.senders`: {0}")]
    Senders(ForwardingError),
    /// An HTTP route's backend or mirror whose upstream is sent a PROXY header, which only a
    /// tunnel sends.
    #[error("upstream `{0}` is sent a PROXY protocol header, which only TCP and TLS routes send")]
    ProxyProtocolToHttp(String),
    /// An HTTP probe of an upstream whose backends speak TLS to the client.
    #[error(
        "upstream `{0}` is reached by a TLS route, whose backends speak TLS: an HTTP probe in the clear can never pass, but on a `port` of its own"
    )]
    HttpProbeBehindTls(String),
    /// A check of an upstream spoken to over UDP that names no port: a probe is over TCP.
    #[error("`health_check` of an upstream spoken to over UDP needs a `port`: a probe is over TCP")]
    UdpCheckNeedsPort,
    /// What an upstream spoken to over UDP cannot have: TLS, a PROXY protocol header (24 §1).
    #[error("`{0}` is not for protocol `udp`, whose datagrams are sent as they come")]
    NotForUdp(&'static str),
    /// A UDP route's backend that is not spoken to over UDP.
    #[error(
        "upstream `{0}` is not spoken to over UDP (`protocol: udp`), which a UDP route's backends are"
    )]
    NotUdpUpstream(String),
    /// An upstream spoken to over UDP as the backend or mirror of a route that is not UDP's.
    #[error("upstream `{0}` is spoken to over UDP, which only a UDP route's backends are")]
    UdpUpstream(String),
    /// An HTTP listener that does not say what it does with `X-Request-ID`.
    #[error("protocols `http` and `https` need `request_id`")]
    NoRequestId,
    /// A request ID on a listener that carries no requests.
    #[error("`request_id` is for protocols `http` and `https`")]
    RequestIdUnwanted,
    /// A client certificate forwarded by a listener that carries no requests.
    #[error("`forward_client_certificate` is for protocols `http` and `https`")]
    ClientCertificateUnwanted,
    /// Path parameters ignored by a listener that carries no requests.
    #[error("`path_parameters` is for protocols `http` and `https`")]
    PathParametersUnwanted,
    /// A listener's access log names a file by an empty path.
    #[error("`access_log` names a file by an empty path")]
    EmptyAccessLogPath,
    /// A route for a listener that does not take its kind.
    #[error("a {kind} route cannot be for listener `{listener}`, which is `{protocol}`")]
    WrongListener {
        /// The route's kind.
        kind: &'static str,
        /// The listener named.
        listener: String,
        /// What the listener speaks.
        protocol: &'static str,
    },
    /// A TLS route for an `https` listener none of whose sharers passes through.
    #[error(
        "a TLS route can be for `https` listener `{0}` only where a listener sharing its port passes its connections through"
    )]
    NothingPassedThrough(String),
    /// A `tcp` listener without exactly one TCP route.
    #[error("a `tcp` listener needs exactly one TCP route; it has {0}")]
    TcpRoutes(usize),
    /// A `udp` listener with more than one UDP route.
    #[error("a `udp` listener has at most one UDP route; it has {0}")]
    UdpRoutes(usize),
    /// More backends than a TCP, TLS or UDP route may have.
    #[error("a TCP, TLS or UDP route has at most 16 backends")]
    TooManyBackends,
    /// A passthrough route to an upstream spoken to in HTTP/2 or over TLS, which it cannot
    /// be: a passthrough route carries bytes as they come.
    #[error(
        "upstream `{0}` is spoken to in HTTP/2 or over TLS, which a TCP or TLS route does not do"
    )]
    PassthroughUpstream(String),
    /// A TCP or TLS route's backend whose upstream is protected, which counts requests: a
    /// tunnel has none (25 §1).
    #[error("upstream `{0}` is protected, which counts requests: a TCP or TLS route has none")]
    ProtectedTunnel(String),
    /// A TCP or TLS route's backend with session persistence, whose cookie such a route does
    /// not see.
    #[error(
        "upstream `{0}` has session persistence, which goes by a cookie: a TCP or TLS route \
         has none"
    )]
    PersistentTunnel(String),
    /// A TCP or TLS route's backend with a consistent hash, whose key such a route does not
    /// read ([03 §6](../../../docs/03-data-plane.md)).
    #[error(
        "upstream `{0}` has a consistent hash, whose key is read from a request: a TCP or TLS \
         route has none"
    )]
    HashedTunnel(String),
    /// TLS to an upstream that trusts nobody.
    #[error("`tls` needs an authority to trust")]
    NoAuthority,
    /// TLS to an upstream that names its authorities both ways.
    #[error("`tls` names `authorities` and `well_known_authorities` both")]
    AuthoritiesTwice,
    /// TLS to an upstream that trusts the system's authorities where the config carries
    /// none.
    #[error("`tls` trusts the system's authorities, and the config carries none")]
    NoSystemAuthorities,
    /// PINGs for an upstream that is not spoken to in HTTP/2.
    #[error("`keepalive` is for an upstream spoken to in HTTP/2")]
    KeepaliveNeedsHttp2,
    /// PINGs more often than gRPC servers take, without saying the backend takes them.
    #[error(
        "a PING every {0} s is more often than the 300 s gRPC servers take; say \
         `backend_allows_short_intervals` if this backend takes it"
    )]
    KeepaliveTooOften(u64),
    /// A keepalive interval or timeout of nothing.
    #[error("`keepalive` needs an interval and a timeout of at least a second")]
    KeepaliveZero,
    /// An endpoint an upstream lists more than once: endpoints carry no weight, and a
    /// repeated address would be a hidden one.
    #[error("endpoint {0} is listed twice")]
    EndpointTwice(SocketAddr),
    /// Endpoints from Kubernetes, named by something that is not a Service's name and port.
    #[error("`endpoints.kubernetes`: {0}")]
    KubernetesService(ServiceNameError),
    /// Endpoints a name resolves to, named by something that is not a name and port.
    #[error("`endpoints.dns`: {0}")]
    DnsName(DnsNameError),
    /// The data plane's own Service, named by something that is not a Service's name.
    #[error("`own_service`: {0}")]
    OwnService(ServiceNameError),
    /// A slow start over no time at all, which is none: left out is how none is said.
    #[error("`slow_start.window_ms` is 0: at least 1, or no `slow_start`")]
    SlowStartNever,
    /// A consistent hash of a header no request can have.
    #[error("`consistent_hash.header` is `{0}`: not a header's name")]
    HashHeader(String),
    /// A consistent hash of a query parameter without a name.
    #[error("`consistent_hash.query_parameter` is empty: the parameter's name")]
    HashParameter,
    /// A consistent hash beside slow start, which gives a new endpoint its part of a random
    /// draw, where a key's endpoint is not drawn.
    #[error("`consistent_hash` is not taken beside `slow_start`, which thins out a random draw")]
    HashedSlowStart,
    /// A persistence cookie named by something that is not a cookie's name.
    #[error("`session_persistence.cookie` is `{0}`: not a cookie's name")]
    CookieName(String),
    /// A persistence cookie's path that is not one.
    #[error("`session_persistence.path` is `{0}`: a path from `/`, visible ASCII without `;`")]
    CookiePath(String),
    /// An endpoint set aside for no time at all, which would probe it without pause.
    #[error("`set_aside_ms` is 0: at least 1, or left out for 5,000")]
    SetAsideNever,
    /// A health check with an interval, timeout or threshold of nothing.
    #[error("`health_check` needs an interval, a timeout and thresholds of at least one")]
    HealthCheckZero,
    /// A probe that could still be running when the next is due.
    #[error("a health check's timeout is longer than its interval")]
    HealthCheckOverlaps,
    /// An HTTP probe of something that is not a path.
    #[error("health check path `{0}` is not one: from `/`, visible ASCII without `#`")]
    HealthCheckPath(String),
    /// A retry count of nothing, or more than a retry is worth.
    #[error("`retry.attempts` is {0}: from 1 to 5")]
    RetryAttempts(u32),
    /// A retry for a try that runs out of time, where no clock of a try's own runs.
    #[error("`retry` says `on_timeout` with no clock of a try's own to run out")]
    RetryOnTimeoutNever,
    /// `timeouts` stated with nothing in it.
    #[error("`timeouts` states no timeout")]
    TimeoutsEmpty,
    /// More limits on a rule than a request can be decided under.
    #[error("`rate_limits`: under {0} limits, at most {MOST_LIMITS}")]
    LimitsTooMany(usize),
    /// A limit named by a rule that does not forward.
    #[error("`rate_limits` is for a rule that forwards")]
    LimitsWithoutForward,
    /// A name that no limit has.
    #[error("`rate_limits`: no limit is named `{0}`")]
    LimitUnknown(String),
    /// A limit with no name, or one the `RateLimit` header cannot carry.
    #[error("`name` is empty or holds more than printable ASCII")]
    LimitName,
    /// A limit with the name of another.
    #[error("another limit has the same name")]
    LimitTwice,
    /// A key other than the client's address, what an authentication establishes, or none.
    #[error(
        "`key`: `{0}` is not a key: `client`; `auth.principal`, a claim, `auth.claims[\"tenant\"]`, `auth.api_key`, `auth.user` or `auth.certificate`; or `none` for one count for every request"
    )]
    LimitKey(String),
    /// A limit keyed by the header its rule's authentication reads the credential from: it
    /// would count by the credential itself, or, the credential taken off, by nothing.
    #[error(
        "rate limit `{limit}` is keyed by the header `{header}`, which this rule's authentication reads its credential from: it would count by the credential, or by nothing once that is taken off; key it by what the authentication establishes, {instead}"
    )]
    LimitKeyCredential {
        /// The limit.
        limit: String,
        /// The header.
        header: String,
        /// What to key it by instead.
        instead: &'static str,
    },
    /// A status a limit does not refuse with.
    #[error("`status`: {0} is not one a limit refuses with: `429` or `503`")]
    LimitStatus(u16),
    /// A status said beside a key: a client's own count is refused with 429 alone.
    #[error(
        "`status` is said beside `key: {0}`: only a limit with `key: none` refuses with another than `429`"
    )]
    LimitStatusKeyed(String),
    /// A header as a key, without the switch that allows it.
    #[error("`key`: `{0}` is a header, which needs `rate_limiting.experimental_header_keys`")]
    LimitHeaderKeyOff(String),
    /// A rate that is not one.
    #[error(
        "`model.bucket.rate`: `{0}` is not a rate: a number of at least 1, `/`, and `s`, `min`, `h` or `d`"
    )]
    LimitRate(String),
    /// A bucket of nothing.
    #[error("`model.bucket.burst` is 0: at least 1")]
    LimitBurstZero,
    /// A window of no requests.
    #[error("`model.{0}.limit` is 0: at least 1")]
    LimitCountZero(&'static str),
    /// A window that is not one.
    #[error(
        "`model.{model}.window`: `{window}` is not a window: a whole number of at least 1 and `ms`, `s`, `m`, `h` or `d`, under 213,503 days"
    )]
    LimitWindow {
        /// The model's name.
        model: &'static str,
        /// The window as it was written.
        window: String,
    },
    /// A rolling window of too few slots or too many.
    #[error("`model.rolling_window.slots` is {0}: from 2 to 1,000, or left out for 1,000")]
    LimitSlots(u64),
    /// A model the mode does not run.
    #[error("`model`: `{model}` is not supported {mode}")]
    LimitModelUnsupported {
        /// The model's name.
        model: &'static str,
        /// The mode, as `in local mode`.
        mode: &'static str,
    },
    /// A bucket that refills in under two of the rate-limiting service's cycles.
    #[error(
        "`model.bucket.burst` is {burst}: at `{rate}` it refills in under two of `rate_limiting.service`'s {cycle_ms} ms cycles: at least {least}"
    )]
    LimitBurstUnderTwoCycles {
        /// The burst.
        burst: u64,
        /// The rate as it was written.
        rate: String,
        /// The service's cycle, in milliseconds.
        cycle_ms: u128,
        /// The smallest burst that holds two cycles of the rate.
        least: u128,
    },
    /// A bucket that, with the slack's refill and two of the rate-limiting service's
    /// cycles' refill, passes what a key's cycle holds in the asynchronous mode.
    #[error(
        "`model.bucket.burst` is {burst}: with two of `rate_limiting.service`'s {cycle_ms} ms cycles of `{rate}` it passes 65,535, the most a key's cycle holds: at most {most}"
    )]
    LimitBurstPastACycle {
        /// The burst.
        burst: u64,
        /// The rate as it was written.
        rate: String,
        /// The service's cycle, in milliseconds.
        cycle_ms: u128,
        /// The largest burst that fits.
        most: u64,
    },
    /// A rate no bucket can hold two of the rate-limiting service's cycles of and still fit
    /// what a key's cycle holds.
    #[error(
        "`model.bucket.rate` is `{rate}`: no bucket holds two of `rate_limiting.service`'s {cycle_ms} ms cycles of it and, with their refill, fits 65,535, the most a key's cycle holds: a lower rate or a shorter cycle"
    )]
    LimitRateTooFastForACycle {
        /// The rate as it was written.
        rate: String,
        /// The service's cycle, in milliseconds.
        cycle_ms: u128,
    },
    /// A bucket faster than one request a nanosecond, in the synchronous mode, whose store
    /// spaces a bucket's requests by whole nanoseconds.
    #[error(
        "`model.bucket.rate` is `{rate}`: faster than one a nanosecond, the most the synchronous mode's store spaces a bucket's requests by: at most 1000000000/s"
    )]
    LimitRatePastANanosecond {
        /// The rate as it was written.
        rate: String,
    },
    /// A limit whose match does not compile.
    #[error("`match`, {field}: {message}")]
    LimitRule {
        /// The field.
        field: &'static str,
        /// What is wrong.
        message: String,
    },
    /// A rate-limiting service with no pods.
    #[error("`rate_limiting.service` names no `addresses`")]
    RateLimitServiceNoAddresses,
    /// A rate-limiting service pod's address that is not one to connect to.
    #[error("`rate_limiting.service`: address `{0}` is no `host:port`")]
    RateLimitServiceAddress(String),
    /// A rate-limiting service whose cycle never comes.
    #[error("`rate_limiting.service`: `cycle_ms` is 0: at least 1")]
    RateLimitServiceCycleNever,
    /// A rate-limiting service's cycle longer than the config's durations may be.
    #[error("`rate_limiting.service`: `cycle_ms` is {0}: at most 359996400000, 99,999 hours")]
    RateLimitServiceCycleTooLong(u64),
    /// The pods' ID, to check them by, that is not a SPIFFE ID.
    #[error("`rate_limiting.service.tls`: `pod_id` `{0}` is no SPIFFE ID (`spiffe://…`)")]
    RateLimitServicePodId(String),
    /// The service with no secret to hash its keys under.
    #[error("`rate_limiting.service.key_secret` is needed: 32 hex digits every data plane shares")]
    RateLimitServiceKeySecretMissing,
    /// A secret not written as 32 hex digits; what it says is not said back.
    #[error("`rate_limiting.service.key_secret` must be 32 hex digits")]
    RateLimitServiceKeySecret,
    /// A mode that needs the service, with none.
    #[error("`rate_limiting`: mode `{0}` needs `service`")]
    RateLimitingServiceMissing(&'static str),
    /// A service for a mode that has none.
    #[error("`rate_limiting.service` is for the modes that share counts, not `{0}`")]
    RateLimitingServiceUnused(&'static str),
    /// A cap on keys where none are kept.
    #[error("`rate_limiting.max_key_bytes` is for a mode that keeps keys, not `off`")]
    RateLimitingKeyBytesOff,
    /// The synchronous mode without how a request waits for its owner.
    #[error("`rate_limiting`: mode `synchronous` needs `synchronous`")]
    RateLimitingSynchronousMissing,
    /// How a request waits for its owner, in a mode that asks no owner.
    #[error("`rate_limiting.synchronous` is for mode `synchronous`, not `{0}`")]
    RateLimitingSynchronousUnused(&'static str),
    /// A wait, a count or a pause of nothing.
    #[error("`rate_limiting.synchronous`: `{0}` is 0: at least 1")]
    RateLimitingSynchronousZero(&'static str),
    /// A field of the service only the asynchronous mode has.
    #[error("`rate_limiting.service.{0}` is for mode `asynchronous`")]
    RateLimitServiceAsynchronousOnly(&'static str),
    /// A WebSocket's idle bound of nothing, which would never close one whose peer has gone.
    #[error("`tunnel_idle_ms` is 0: at least 1")]
    TunnelIdleNever,
    /// A try given longer than the request it is a try of.
    #[error("`backend_request_ms` is {backend_request}: no more than `request_ms`, {request}")]
    BackendRequestOverRequest {
        /// What a try was given; `0` is no limit.
        backend_request: u64,
        /// What the request was given.
        request: u64,
    },
    /// A retry for an HTTP status that is not a failure.
    #[error("`retry` on status {0}: only 4xx and 5xx")]
    RetryStatus(u16),
    /// A retry for a gRPC status that is not one, or is success.
    #[error("`retry` on gRPC status `{0}`: not one of gRPC's failures")]
    RetryGrpcStatus(String),
    /// A backoff of nothing, or one whose most is less than its first.
    #[error("`retry` needs a backoff of at least a millisecond, no more than its most")]
    RetryBackoff,
    /// A mirror's share that is not one: out of nothing, or more than all.
    #[error("a mirror's fraction {numerator}/{denominator} is not a share of the requests")]
    MirrorFraction {
        /// How many.
        numerator: u32,
        /// Out of how many.
        denominator: u32,
    },
    /// A trace collector not spoken to in HTTP/2, which gRPC is carried over.
    #[error("`collector`: a collector is spoken to in HTTP/2, and `{0}` is not")]
    CollectorNeedsHttp2(String),
    /// A data plane that traces by no name.
    #[error("`service_name` is empty: traces say whose they are by it")]
    ServiceNameEmpty,
    /// A share of traces sampled that is more than all, or a share of none.
    #[error("`{of}` {numerator}/{denominator} is not a share of the traces")]
    SamplingShare {
        /// The field that states it.
        of: &'static str,
        /// How many.
        numerator: u32,
        /// Out of how many.
        denominator: u32,
    },
    /// A gRPC probe of an upstream not spoken to in HTTP/2.
    #[error(
        "a gRPC health check is for an upstream spoken to in HTTP/2, or has a `port` of its own"
    )]
    GrpcCheckNeedsHttp2,
    /// TLS to an upstream whose server is not named by a host name.
    #[error("server name `{0}` is not a host name")]
    ServerName(String),
    /// A DNS name an upstream's certificate is checked for that is neither a host name nor
    /// a wildcard of one.
    #[error("verified name `{0}` is neither a host name nor a wildcard of one")]
    VerifiedName(String),
    /// A URI an upstream's certificate is checked for that has no scheme, or a space.
    #[error("verified URI `{0}` is not a URI of a scheme")]
    VerifiedUri(String),
    /// Another route has the same name.
    #[error("another route has the same name")]
    DuplicateName,
    /// The route is for no listener.
    #[error("no listeners")]
    NoListeners,
    /// The route names a listener the config does not have.
    #[error("there is no listener `{0}`")]
    UnknownListener(String),
    /// The route names a listener twice.
    #[error("listener `{0}` is listed twice")]
    ListenerTwice(String),
    /// The route serves no host.
    #[error("no hostnames; every host is the name `*`")]
    NoHostnames,
    /// The rule is for no request.
    #[error("no matches; any path is `{{ prefix: / }}`")]
    NoMatches,
    /// The match says neither a path nor a gRPC method.
    #[error("a match needs `path` or `grpc`; any path is `{{ prefix: / }}`")]
    NoPath,
    /// The match says both.
    #[error("a match has `path` or `grpc`, not both")]
    PathAndGrpc,
    /// A backend that names no upstream and is not invalid.
    #[error("a backend names an `upstream` or is `invalid`")]
    NoUpstream,
    /// A backend that names an upstream and is invalid too.
    #[error("a backend names an `upstream` or is `invalid`, not both")]
    UpstreamAndInvalid,
    /// An invalid backend that does not say why.
    #[error("an `invalid` backend says why it is invalid")]
    InvalidBackendWithoutReason,
    /// Filters on a backend whose requests nothing is done to: an invalid one, which is sent
    /// none, or a passthrough route's, whose bytes or datagrams go as they come.
    #[error("only a backend of an HTTP rule, one that names an `upstream`, may have `filters`")]
    BackendFilters,
    /// The gRPC method match names no service or method, or not in their form.
    #[error("gRPC service `{service}` and method `{method}` are not names a call could have")]
    GrpcMethod {
        /// The service as written, if any.
        service: String,
        /// The method as written, if any.
        method: String,
    },
    /// The rule has two filters of a kind that it may have once.
    #[error("a rule may have one `{0}`")]
    FilterTwice(&'static str),
    /// One of the rule's backends has two filters of a kind.
    #[error("a backend may have one `{0}`")]
    BackendFilterTwice(&'static str),
    /// The header modifier is not valid.
    #[error("{0}")]
    HeaderModifier(HeaderModifierError),
    /// The rule sends its requests nowhere.
    #[error("no backends")]
    NoBackends,
    /// The rule says nothing of what becomes of its requests.
    #[error("a rule needs `forward` or `redirect`")]
    NoOutcome,
    /// The rule says both.
    #[error("a rule has `forward` or `redirect`, not both")]
    ForwardAndRedirect,
    /// The redirect is not valid.
    #[error("{0}")]
    Redirect(RedirectError),
    /// The change to the path is not valid.
    #[error("{0}")]
    PathChange(PathModifierError),
    /// The rewrite is not valid.
    #[error("{0}")]
    Rewrite(RewriteError),
    /// A prefix to replace that the rule's matches do not give.
    #[error("`replace_prefix` needs every match of the rule to be of the one prefix")]
    ReplacePrefixMatch,
    /// What acts on what goes upstream or comes back, beside a redirect.
    #[error("`{0}` has nothing to act on beside a `redirect`: nothing goes upstream")]
    BesideRedirect(&'static str),
    /// A change to the response's `Location` beside a redirect, which makes its own.
    #[error("a `redirect` makes the `location` header; `response_header_modifier` cannot name it")]
    RedirectLocation,
    /// A CORS stated is not valid.
    #[error("{0}")]
    Cors(edgerush_filters::cors::CorsError),
    /// A change to one of the answer's `Access-Control-…` headers beside `cors`, which makes
    /// them all.
    #[error(
        "`cors` makes the `access-control-` headers; `response_header_modifier` cannot name one"
    )]
    BesideCors,
    /// The rule's compression is not valid.
    #[error("{0}")]
    Compression(edgerush_filters::compression::CompressionError),
    /// The backend names an upstream the config does not have.
    #[error("there is no upstream `{0}`")]
    UnknownUpstream(String),
    /// The hostname is not valid.
    #[error("hostname `{name}`: {reason}")]
    Hostname {
        /// The hostname as written.
        name: String,
        /// What is wrong with it.
        reason: HostPatternError,
    },
    /// A wildcard hostname that does not say what its `*` stands for.
    #[error("hostname `{name}` is a wildcard; `wildcard` must say `one_label` or `any_labels`")]
    WildcardUnstated {
        /// The hostname as written.
        name: String,
    },
    /// The path is not valid.
    #[error("path: {0}")]
    Path(PathPatternError),
    /// The config's regular expressions are too large, all together.
    #[error(
        "the regular expressions take more than {} MiB once compiled, all together",
        MOST_REGEX_BYTES >> 20
    )]
    RegexesTooLarge,
    /// The method is not an HTTP method in upper case.
    #[error("method `{0}` is not an HTTP method in upper case")]
    Method(String),
    /// The header condition is not valid.
    #[error("header `{name}`: {reason}")]
    Header {
        /// The header name as written.
        name: String,
        /// What is wrong with the condition.
        reason: HeaderPredicateError,
    },
    /// The query parameter condition is not valid.
    #[error("query parameter `{name}`: {reason}")]
    Query {
        /// The parameter name as written.
        name: String,
        /// What is wrong with the condition.
        reason: QueryPredicateError,
    },
    /// An issuer whose tokens would have to say nothing as their `iss`.
    #[error("`issuer` is empty")]
    IssuerEmpty,
    /// An issuer's key set cannot be used.
    #[error("keys: {0}")]
    KeySet(edgerush_jwt::KeySetError),
    /// A rule's JWT trusts no issuer, so that nothing could pass.
    #[error("`auth.jwt.issuers` names no issuer")]
    AuthNoIssuers,
    /// A rule trusts more issuers than it may.
    #[error("`auth.jwt.issuers` names {0} issuers, at most {MOST_ISSUERS}")]
    AuthIssuersTooMany(usize),
    /// A rule names an issuer twice.
    #[error("`auth.jwt.issuers` names `{0}` twice")]
    AuthIssuerTwice(String),
    /// A rule trusts two issuers of one `iss`: a token of it would only ever be checked
    /// against the first.
    #[error("`auth.jwt.issuers` names two issuers whose tokens say `{0}`")]
    AuthIssTwice(String),
    /// A list of client addresses is not valid.
    #[error("{0}")]
    AddressList(edgerush_filters::address_list::AddressListError),
    /// A rule's access that says nothing of who may pass.
    #[error("`access` says neither `allow` nor `deny`")]
    AccessEmpty,
    /// A rule's access that cannot be served, and says who may pass all the same.
    #[error("`access.invalid` stands alone, never beside `allow` or `deny`")]
    AccessBesideInvalid,
    /// A rule's access names a list twice.
    #[error("`access` names the address list `{0}` twice")]
    AddressListTwice(String),
    /// A rule's access names a list the config does not have.
    #[error("there is no address list `{0}`")]
    UnknownAddressList(String),
    /// A rule names CORS the config does not have.
    #[error("there is no cors `{0}`")]
    UnknownCors(String),
    /// A rule names an issuer the config does not have.
    #[error("there is no issuer `{0}`")]
    UnknownIssuer(String),
    /// A set of API keys that cannot be used.
    #[error("{0}")]
    ApiKeys(crate::ApiKeysError),
    /// A rule names a set of API keys the config does not have.
    #[error("there are no API keys `{0}`")]
    UnknownApiKeys(String),
    /// A rule's API key read from a header that cannot be one.
    #[error("`auth.api_key.header`: `{0}` is not a header's name")]
    AuthKeyHeader(String),
    /// A set of users that cannot be used.
    #[error("{0}")]
    Users(crate::UsersError),
    /// A rule names a set of users the config does not have.
    #[error("there are no users `{0}`")]
    UnknownUsers(String),
    /// A rule's basic authentication says no realm, or one its challenge cannot say.
    #[error(
        "`auth.basic.realm` is not 1 to 128 bytes of visible ASCII and spaces, neither `\"` nor `\\`"
    )]
    AuthRealm,
    /// A rule's external check would wait no time at all for its service.
    #[error("`auth.external.timeout_ms` is 0: at least 1, and 200 left out")]
    AuthExternalTimeout,
    /// A rule's external check would be sent more of a request's body than may be held.
    #[error(
        "`auth.external.forward_body.max_size` is {0}: at most {most} (64 KiB)",
        most = crate::auth::MOST_FORWARDED_BODY
    )]
    AuthExternalBodyTooLarge(u32),
    /// A rule's external check gives its path a prefix that cannot be one.
    #[error(
        "`auth.external.http.path`: `{0}` is not a path's prefix: it starts with `/`, does not end with one, and holds at most 1,024 bytes of what a path may"
    )]
    AuthExternalPath(String),
    /// A rule's external check says how its service is asked over the protocol it is not
    /// asked over.
    #[error(
        "`auth.external.{given}` is for a service asked over {given}: this one is asked over {asked}"
    )]
    AuthExternalOtherProtocol {
        /// The settings given, `http` or `grpc`.
        given: &'static str,
        /// The protocol it is asked over.
        asked: &'static str,
    },
    /// A rule's external check asks over gRPC an upstream not spoken to in HTTP/2.
    #[error(
        "`auth.external.upstream`: a service asked over gRPC is spoken to in HTTP/2, and `{0}` is not"
    )]
    AuthExternalGrpcNeedsHttp2(String),
    /// A rule bridging grpc-web has a backend not spoken to in HTTP/2.
    #[error(
        "`forward.grpc_web`: a bridged rule's backends are spoken to in HTTP/2, and `{0}` is not"
    )]
    GrpcWebNeedsHttp2(String),
    /// A rule's external check names more headers in a list than it may.
    #[error("`auth.external.{list}` names {count} headers, at most {most}", most = crate::auth::MOST_EXTERNAL_HEADERS)]
    AuthExternalHeadersTooMany {
        /// The list.
        list: &'static str,
        /// How many it names.
        count: usize,
    },
    /// A rule's external check names, in a list of headers, what cannot be a header's name.
    #[error("`auth.external.{list}`: `{name}` is not a header's name")]
    AuthExternalHeader {
        /// The list.
        list: &'static str,
        /// The name as written.
        name: String,
    },
    /// A rule's external check names one of the gateway's own headers in a list.
    #[error("`auth.external.{list}`: `{name}` is the gateway's own")]
    AuthExternalHeaderReserved {
        /// The list.
        list: &'static str,
        /// The name as written.
        name: String,
    },
    /// A rule's external check names a header twice in a list.
    #[error("`auth.external.{list}` names `{name}` twice")]
    AuthExternalHeaderTwice {
        /// The list.
        list: &'static str,
        /// The name as written, the second time.
        name: String,
    },
    /// A rule's API key read from `Authorization`, which is a token's.
    #[error(
        "`auth.api_key.header` is `Authorization`, a token's: an API key comes in a header of its own"
    )]
    AuthKeyAuthorization,
    /// A rule's client certificate lists no name: left out, its names take any certificate
    /// the port verified, never an empty list.
    #[error(
        "`auth.client_certificate.names` lists no name: leave it out to take any certificate the port verified"
    )]
    CertificateNamesEmpty,
    /// A rule's client certificate lists more names than it may.
    #[error(
        "`auth.client_certificate.names` lists {0} names, at most {most}",
        most = crate::client_certificate::MOST_CERTIFICATE_NAMES
    )]
    CertificateNamesTooMany(usize),
    /// A rule's client certificate lists a name that cannot be one, and why.
    #[error("`auth.client_certificate.names`: `{name}`: {why}")]
    CertificateName {
        /// The name as written.
        name: String,
        /// Why it cannot be listed.
        why: &'static str,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use edgerush_router::RequestParts;
    use http::HeaderMap;
    use std::path::PathBuf;

    fn config(yaml: &str) -> Config {
        serde_saphyr::from_str(yaml).unwrap()
    }

    fn route(compiled: &Compiled, host: &str, target: &str) -> Option<(usize, usize)> {
        route_with(compiled, "GET", host, target, &[])
    }

    fn route_on(compiled: &Compiled, listener: &str, host: &str) -> Option<(usize, usize)> {
        let listener = compiled
            .listeners
            .iter()
            .find(|l| l.name == listener)
            .unwrap();
        listener
            .router
            .route(&RequestParts {
                host,
                path: "/",
                query: "",
                method: &Method::GET,
                headers: &HeaderMap::new(),
            })
            .map(|id| (id.route, id.rule))
    }

    fn route_with(
        compiled: &Compiled,
        method: &str,
        host: &str,
        target: &str,
        fields: &[(&'static str, &'static str)],
    ) -> Option<(usize, usize)> {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut headers = HeaderMap::new();
        for (name, value) in fields {
            headers.append(*name, value.parse().unwrap());
        }
        let web = compiled.listeners.iter().find(|l| l.name == "web").unwrap();
        web.router
            .route(&RequestParts {
                host,
                path,
                query,
                method: &method.parse().unwrap(),
                headers: &headers,
            })
            .map(|id| (id.route, id.rule))
    }

    const SHOP: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: shop
    listeners: [web]
    hostnames:
      - { name: shop.example.com, falls_through: true }
      - { name: "*.shop.example.com", wildcard: any_labels, falls_through: true }
    rules:
      - matches:
          - path: { exact: /checkout }
            method: POST
          - path: { prefix: /cart }
            headers: [{ name: X-Beta, value: { exact: "on" } }]
            query: [{ name: tenant, value: { regex: "[a-z]+" } }]
        forward:
          backends:
            - { upstream: checkout, weight: 9 }
            - { upstream: checkout-canary, weight: 1 }
      - matches:
          - path: { regex: "/orders/[0-9]+" }
          - path: { prefix: / }
        filters:
          - type: request_header_modifier
            set: [{ name: X-Gateway, value: edgerush }]
            remove: [x-debug]
          - type: response_header_modifier
            add: [{ name: cache-control, value: no-store }]
        forward: { backends: [{ upstream: web, weight: 1 }] }
  - name: everything-else
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: web, weight: 1 }] }
upstreams:
  web: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000"] } }
  checkout: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9001", "[::1]:9001"] } }
  checkout-canary: { load_balancer: p2c, endpoints: { listed: [] } }
"#;

    #[test]
    fn a_config_compiles_into_a_router_that_finds_the_rule() {
        let compiled = compile(&config(SHOP)).unwrap();
        let shop = "shop.example.com";
        assert_eq!(
            route_with(&compiled, "POST", shop, "/checkout", &[]),
            Some((0, 0))
        );
        assert_eq!(route(&compiled, shop, "/checkout"), Some((0, 1)));
        assert_eq!(
            route_with(
                &compiled,
                "GET",
                shop,
                "/cart/1?tenant=acme",
                &[("x-beta", "on")]
            ),
            Some((0, 0))
        );
        assert_eq!(route(&compiled, shop, "/cart/1?tenant=acme"), Some((0, 1)));
        assert_eq!(route(&compiled, shop, "/orders/42"), Some((0, 1)));
        assert_eq!(
            route(&compiled, "eu.west.shop.example.com", "/x"),
            Some((0, 1))
        );
        assert_eq!(route(&compiled, "example.org", "/x"), Some((1, 0)));
    }

    /// A request: method, host, target, header fields.
    type Asked = (
        &'static str,
        &'static str,
        &'static str,
        &'static [(&'static str, &'static str)],
    );

    /// Requests to `web` in [`SHOP`].
    const SHOPPING: [Asked; 8] = [
        ("POST", "shop.example.com", "/checkout", &[]),
        ("GET", "shop.example.com", "/checkout", &[]),
        (
            "GET",
            "shop.example.com",
            "/cart/1?tenant=acme",
            &[("x-beta", "on")],
        ),
        ("GET", "shop.example.com", "/cart/1?tenant=acme", &[]),
        ("GET", "shop.example.com", "/orders/42", &[]),
        ("GET", "eu.west.shop.example.com", "/x", &[]),
        ("GET", "example.org", "/x", &[]),
        ("GET", "shop.example.com", "/cart", &[("x-beta", "off")]),
    ];

    /// The labels of a listener's kept matches, in order: route, rule, match.
    fn labels(matches: &Matches, listener: &str) -> Vec<(usize, usize, usize)> {
        matches
            .of(listener)
            .iter()
            .map(|kept| {
                (
                    kept.value.rule.route,
                    kept.value.rule.rule,
                    kept.value.position,
                )
            })
            .collect()
    }

    #[test]
    fn every_match_is_kept_with_its_route_rule_and_position() {
        let (_, matches) = compile_with_matches(&config(SHOP)).unwrap();
        assert_eq!(
            labels(&matches, "web"),
            [(0, 0, 0), (0, 0, 1), (0, 1, 0), (0, 1, 1), (1, 0, 0)]
        );
        // Each under its route's hostnames.
        let hostnames: Vec<usize> = matches.of("web").iter().map(|m| m.hosts.len()).collect();
        assert_eq!(hostnames, [2, 2, 2, 2, 1]);
        assert!(matches.of("nowhere").is_empty());
    }

    /// A data plane with a route of no rules for `api.example.com`, beside a wildcard that
    /// does not fall through.
    const CLAIMED: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: wild
    listeners: [web]
    hostnames: [{ name: "*.example.com", wildcard: any_labels, falls_through: false }]
    rules:
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: web, weight: 1 }] }
  - name: claimed
    listeners: [web]
    hostnames: [{ name: api.example.com, falls_through: false }]
    rules: []
upstreams:
  web: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000"] } }
"#;

    #[test]
    fn a_route_of_no_rules_claims_its_hostnames_and_serves_nothing_on_them() {
        let (compiled, matches) = compile_with_matches(&config(CLAIMED)).unwrap();
        // The wildcard is kept off the claimed host, which nothing serves: a 404.
        assert_eq!(route(&compiled, "api.example.com", "/"), None);
        assert_eq!(route(&compiled, "www.example.com", "/"), Some((0, 0)));
        assert_eq!(matches.claims_of("web").len(), 1);
        assert!(matches.claims_of("nowhere").is_empty());
        // As the walk says it.
        let headers = HeaderMap::new();
        let request = RequestParts {
            host: "api.example.com",
            path: "/",
            query: "",
            method: &Method::GET,
            headers: &headers,
        };
        let walked =
            edgerush_router::explain(matches.of("web"), matches.claims_of("web"), &request);
        assert!(walked.chosen().is_none());
        assert_eq!(walked.claimed, 1);
    }

    #[test]
    fn a_route_for_two_listeners_has_its_matches_kept_for_each() {
        let two = SHOP
            .replace(
                "routes:\n",
                "  admin: { address: \"[::]:8081\", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }\nroutes:\n",
            )
            .replace(
                "- name: everything-else\n    listeners: [web]",
                "- name: everything-else\n    listeners: [admin, web]",
            );
        let (_, matches) = compile_with_matches(&config(&two)).unwrap();
        assert_eq!(labels(&matches, "admin"), [(1, 0, 0)]);
        assert_eq!(labels(&matches, "web").len(), 5);
    }

    #[test]
    fn the_walk_over_the_kept_matches_finds_the_routers_rule() {
        let (compiled, matches) = compile_with_matches(&config(SHOP)).unwrap();
        let web = compiled.listeners.iter().find(|l| l.name == "web").unwrap();
        for (method, host, target, fields) in SHOPPING {
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let mut headers = HeaderMap::new();
            for (name, value) in fields {
                headers.append(*name, value.parse().unwrap());
            }
            let request = RequestParts {
                host,
                path,
                query,
                method: &method.parse().unwrap(),
                headers: &headers,
            };
            let walked =
                edgerush_router::explain(matches.of("web"), matches.claims_of("web"), &request);
            assert_eq!(
                walked.chosen().map(|chosen| chosen.value.rule),
                web.router.route(&request).copied(),
                "{method} {host}{target}"
            );
        }
    }

    #[test]
    fn compiling_with_matches_compiles_and_refuses_as_compiling_does() {
        let plain = compile(&config(SHOP)).unwrap();
        let (kept, _) = compile_with_matches(&config(SHOP)).unwrap();
        for (method, host, target, fields) in SHOPPING {
            assert_eq!(
                route_with(&kept, method, host, target, fields),
                route_with(&plain, method, host, target, fields),
                "{method} {host}{target}"
            );
        }
        let broken = SHOP.replace(
            "checkout-canary: { load_balancer",
            "renamed: { load_balancer",
        );
        let refused = compile(&config(&broken)).unwrap_err();
        assert!(!refused.is_empty());
        assert_eq!(compile_with_matches(&config(&broken)).unwrap_err(), refused);
    }

    #[test]
    fn a_rule_leads_to_its_upstreams_in_proportion_to_the_weights() {
        let compiled = compile(&config(SHOP)).unwrap();
        let rule = compiled.rule(RuleId { route: 0, rule: 0 }).unwrap();
        let picked: Vec<&str> = (0..10)
            .map(|point| {
                let Outcome::Forward { backends, .. } = &rule.outcome else {
                    panic!("the rule forwards");
                };
                let Some(Destination::Upstream(upstream)) = backends.pick(point) else {
                    panic!("an upstream at {point}");
                };
                compiled.upstream(upstream).unwrap().name.as_str()
            })
            .collect();
        assert_eq!(picked[..9], ["checkout"; 9]);
        assert_eq!(picked[9], "checkout-canary");

        let checkout = compiled
            .upstreams
            .iter()
            .find(|u| u.name == "checkout")
            .unwrap();
        let endpoints: Vec<String> = checkout.endpoints.iter().map(ToString::to_string).collect();
        assert_eq!(endpoints, ["127.0.0.1:9001", "[::1]:9001"]);
        // An upstream may have nowhere to connect: that is a state, not a mistake.
        let canary = compiled
            .upstreams
            .iter()
            .find(|u| u.name == "checkout-canary")
            .unwrap();
        assert!(canary.endpoints.is_empty());

        assert!(compiled.rule(RuleId { route: 0, rule: 2 }).is_none());
        assert!(compiled.rule(RuleId { route: 2, rule: 0 }).is_none());
    }

    #[test]
    fn a_rule_carries_its_header_modifiers_and_nothing_for_none() {
        let compiled = compile(&config(SHOP)).unwrap();
        let plain = compiled.rule(RuleId { route: 0, rule: 0 }).unwrap();
        assert!(plain.request_headers.is_none());
        assert!(plain.response_headers.is_none());

        let filtered = compiled.rule(RuleId { route: 0, rule: 1 }).unwrap();
        let mut request = HeaderMap::new();
        request.insert("x-debug", "1".parse().unwrap());
        request.insert("x-gateway", "spoofed".parse().unwrap());
        filtered
            .request_headers
            .as_ref()
            .unwrap()
            .apply(&mut request);
        assert_eq!(request.get("x-gateway").unwrap(), "edgerush");
        assert!(!request.contains_key("x-debug"));

        let mut response = HeaderMap::new();
        filtered
            .response_headers
            .as_ref()
            .unwrap()
            .apply(&mut response);
        assert_eq!(response.get("cache-control").unwrap(), "no-store");

        // A modifier with nothing in it is not kept.
        let empty = SHOP.replace("add: [{ name: cache-control, value: no-store }]", "add: []");
        let compiled = compile(&config(&empty)).unwrap();
        let filtered = compiled.rule(RuleId { route: 0, rule: 1 }).unwrap();
        assert!(filtered.request_headers.is_some());
        assert!(filtered.response_headers.is_none());
    }

    #[test]
    fn a_modifier_may_not_name_the_gateways_own_headers() {
        let reserved = SHOP.replace("remove: [x-debug]", "remove: [Host]").replace(
            "add: [{ name: cache-control, value: no-store }]",
            "add: [{ name: Transfer-Encoding, value: chunked }]",
        );
        let errors: Vec<String> = compile(&config(&reserved))
            .err()
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            errors,
            [
                "route `shop`, rules[1], filters[0]: header `host` is the gateway's own and \
                 cannot be modified",
                "route `shop`, rules[1], filters[1]: header `transfer-encoding` is the \
                 gateway's own and cannot be modified",
            ]
        );
    }

    #[test]
    fn a_modifier_may_not_name_the_request_id() {
        let changed = SHOP
            .replace("remove: [x-debug]", "remove: [X-Request-ID]")
            .replace(
                "add: [{ name: cache-control, value: no-store }]",
                "add: [{ name: x-request-id, value: mine }]",
            );
        let errors: Vec<String> = compile(&config(&changed))
            .err()
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            errors,
            [
                "route `shop`, rules[1], filters[0]: header `x-request-id` carries the \
                 request's ID, which a rule cannot change",
                "route `shop`, rules[1], filters[1]: header `x-request-id` carries the \
                 request's ID, which a rule cannot change",
            ]
        );
    }

    #[test]
    fn the_order_of_routes_is_the_last_tie_breaker() {
        let twins = r#"
listeners: { web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate } }
routes:
  - name: older
    listeners: [web]
    hostnames: [{ name: a.example.com, falls_through: true }]
    rules: [{ matches: [{ path: { prefix: /api } }], forward: { backends: [{ upstream: u, weight: 1 }] } }]
  - name: younger
    listeners: [web]
    hostnames: [{ name: a.example.com, falls_through: true }]
    rules: [{ matches: [{ path: { prefix: /api } }], forward: { backends: [{ upstream: u, weight: 1 }] } }]
upstreams: { u: { load_balancer: p2c, endpoints: { listed: [] } } }
"#;
        let compiled = compile(&config(twins)).unwrap();
        assert_eq!(route(&compiled, "a.example.com", "/api/x"), Some((0, 0)));
    }

    #[test]
    fn wildcard_kind_and_fall_through_are_what_the_hostname_says() {
        let ingress_style = r#"
listeners: { web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate } }
routes:
  - name: wildcard
    listeners: [web]
    hostnames: [{ name: "*.example.com", wildcard: one_label, falls_through: false }]
    rules: [{ matches: [{ path: { prefix: /shared } }], forward: { backends: [{ upstream: u, weight: 1 }] } }]
  - name: exact
    listeners: [web]
    hostnames: [{ name: a.example.com, wildcard: any_labels, falls_through: false }]
    rules: [{ matches: [{ path: { prefix: /own } }], forward: { backends: [{ upstream: u, weight: 1 }] } }]
upstreams: { u: { load_balancer: p2c, endpoints: { listed: [] } } }
"#;
        let compiled = compile(&config(ingress_style)).unwrap();
        assert_eq!(route(&compiled, "b.example.com", "/shared"), Some((0, 0)));
        assert_eq!(route(&compiled, "x.b.example.com", "/shared"), None);
        assert_eq!(route(&compiled, "a.example.com", "/own"), Some((1, 0)));
        assert_eq!(route(&compiled, "a.example.com", "/shared"), None);

        let gateway_style = ingress_style
            .replace("one_label", "any_labels")
            .replace("falls_through: false", "falls_through: true");
        let compiled = compile(&config(&gateway_style)).unwrap();
        assert_eq!(route(&compiled, "x.b.example.com", "/shared"), Some((0, 0)));
        assert_eq!(route(&compiled, "a.example.com", "/shared"), Some((0, 0)));
    }

    #[test]
    fn every_problem_is_reported_with_its_place() {
        let broken = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
  web-again: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: a
    listeners: []
    hostnames: []
    rules: []
  - name: a
    listeners: [web, wbe, web]
    hostnames:
      - { name: "*.example.com", falls_through: true }
      - { name: "exa mple.com", falls_through: true }
    rules:
      - matches: []
        filters:
          - { type: request_header_modifier, set: [{ name: x-a, value: "1" }] }
          - { type: response_header_modifier, set: [{ name: x-a, value: "1" }], remove: [X-A] }
          - { type: request_header_modifier, add: [{ name: "x y", value: "1" }] }
        forward: { backends: [] }
      - matches:
          - path: { prefix: /ok }
          - path: { exact: no-slash }
            method: get
            headers: [{ name: "x y", value: { exact: "1" } }]
            query: [{ name: "", value: { regex: "(" } }]
        forward:
          backends:
            - { upstream: web, weight: 1 }
            - { upstream: wbe, weight: 1 }
upstreams:
  web: { load_balancer: p2c, endpoints: { listed: [] } }
"#;
        let errors: Vec<String> = compile(&config(broken))
            .err()
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            errors,
            [
                "listener `web-again`: address [::]:8080 is already taken by listener `web`",
                "route `a`: no listeners",
                "route `a`: no hostnames; every host is the name `*`",
                "route `a`: another route has the same name",
                "route `a`: there is no listener `wbe`",
                "route `a`: listener `web` is listed twice",
                "route `a`: hostname `*.example.com` is a wildcard; `wildcard` must say \
                 `one_label` or `any_labels`",
                "route `a`: hostname `exa mple.com`: hostname contains invalid character ' '",
                "route `a`, rules[0]: no matches; any path is `{ prefix: / }`",
                "route `a`, rules[0], filters[1]: header `x-a` is named more than once",
                "route `a`, rules[0], filters[2]: a rule may have one `request_header_modifier`",
                "route `a`, rules[0], filters[2]: `x y` is not a header name",
                "route `a`, rules[0]: no backends",
                "route `a`, rules[1], matches[1]: path: path does not start with `/`",
                "route `a`, rules[1], matches[1]: method `get` is not an HTTP method in upper \
                 case",
                "route `a`, rules[1], matches[1]: header `x y`: invalid header name",
                "route `a`, rules[1], matches[1]: query parameter ``: query parameter name is \
                 empty",
                "route `a`, rules[1], forward.backends[1]: there is no upstream `wbe`",
            ]
        );
    }

    #[test]
    fn a_data_plane_has_at_most_as_many_listeners_as_it_has_slots_for() {
        let listeners = |count: usize| {
            let listeners: String = (0..count)
                .map(|n| {
                    format!(
                        "  l{n}: {{ address: \"[::]:{}\", protocol: http, proxy_protocol: off, \
                         forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, \
                         request_id: generate }}\n",
                        9000 + n
                    )
                })
                .collect();
            config(&format!(
                "listeners:\n{listeners}routes: []\nupstreams: {{}}\n"
            ))
        };
        let errors = |count: usize| -> Vec<String> {
            compile(&listeners(count))
                .err()
                .unwrap_or_default()
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(errors(MOST_LISTENERS), [""; 0]);
        assert_eq!(
            errors(MOST_LISTENERS + 1),
            [format!(
                "the data plane: {} listeners, at most {MOST_LISTENERS}",
                MOST_LISTENERS + 1
            )]
        );
    }

    #[test]
    fn a_rewrite_compiles_onto_its_rule_and_every_problem_is_placed() {
        let compiled = compile(&config(
            r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: a
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /prefix/one } }]
        filters:
          - { type: url_rewrite, host: one.example.org, path: { replace_prefix: /one } }
        forward: { backends: [{ upstream: u, weight: 1 }] }
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
upstreams:
  u: { load_balancer: p2c, endpoints: { listed: [] } }
"#,
        ))
        .unwrap();
        let rewritten = compiled.rule(RuleId { route: 0, rule: 0 }).unwrap();
        let rewrite = rewritten.rewrite.as_ref().unwrap();
        assert_eq!(rewrite.host().unwrap(), "one.example.org");
        let mut path = String::new();
        rewrite.path().unwrap().write("/prefix/one/two", &mut path);
        assert_eq!(path, "/one/two");
        assert!(
            compiled
                .rule(RuleId { route: 0, rule: 1 })
                .unwrap()
                .rewrite
                .is_none()
        );

        let problems = rule_problems(
            r#"      - matches: [{ path: { prefix: /a } }]
        filters:
          - { type: url_rewrite }
          - { type: url_rewrite, host: One.example.org }
        forward: { backends: [{ upstream: u, weight: 1 }] }
      - matches: [{ path: { exact: /a } }]
        filters: [{ type: url_rewrite, path: { replace_prefix: /b } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
      - matches: [{ path: { prefix: /a } }]
        filters: [{ type: url_rewrite, path: { replace_full: "/b/../c" } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
      - matches: [{ path: { prefix: /a } }]
        filters: [{ type: url_rewrite, path: { replace_full: /b } }]
        redirect: { status: 301, query: keep }"#,
        );
        assert_eq!(
            problems,
            [
                "route `a`, rules[0], filters[0]: `url_rewrite` needs a `host`, a `path` or both",
                "route `a`, rules[0], filters[1]: a rule may have one `url_rewrite`",
                "route `a`, rules[0], filters[1]: rewrite host `One.example.org` is not a DNS \
                 name in lower case",
                "route `a`, rules[1], filters[0]: `replace_prefix` needs every match of the rule to be of \
                 the one prefix",
                "route `a`, rules[2], filters[0]: replacement: path contains a `.` or `..` \
                 segment",
                "route `a`, rules[3], filters[0]: `url_rewrite` has nothing to act on beside \
                 a `redirect`: nothing goes upstream",
            ]
        );
    }

    /// Each backend's own filters are found by the place it is picked at, one of weight 0
    /// having none and an invalid one nothing at its own: two backends of one upstream have
    /// each its own.
    #[test]
    fn a_backends_own_filters_are_found_by_where_it_is_picked() {
        let compiled = compile(&config(&rules_yaml(
            r#"      - matches: [{ path: { prefix: /a } }]
        forward:
          backends:
            - { upstream: u, weight: 0, filters: [{ type: url_rewrite, host: idle.example }] }
            - { upstream: u, weight: 1, filters: [{ type: url_rewrite, host: one.example, path: { replace_prefix: /b } }] }
            - { invalid: "no Service", weight: 1 }
            - { upstream: u, weight: 1 }
            - upstream: u
              weight: 1
              filters:
                - { type: request_header_modifier, set: [{ name: x-to, value: four }] }
                - { type: response_header_modifier, set: [{ name: x-from, value: four }] }
      - matches: [{ path: { prefix: /plain } }]
        forward: { backends: [{ upstream: u, weight: 1, filters: [{ type: request_header_modifier }] }, { upstream: u, weight: 1 }] }"#,
        )))
        .unwrap();
        let rule = compiled.rule(RuleId { route: 0, rule: 0 }).unwrap();
        let Outcome::Forward { backends, .. } = &rule.outcome else {
            panic!("the rule forwards");
        };
        let own: Vec<_> = (0..4)
            .map(|point| {
                let (at, destination) = backends.pick_at(point).unwrap();
                assert_eq!(backends.pick(point), Some(destination));
                rule.of_backend(at)
            })
            .collect();
        let rewrite = own[0].unwrap().rewrite.as_ref().unwrap();
        assert_eq!(rewrite.host().unwrap(), "one.example");
        assert!(rewrite.path().is_some());
        assert!(own[0].unwrap().request_headers.is_none());
        assert_eq!((own[1], own[2]), (None, None));
        let last = own[3].unwrap();
        assert!(last.request_headers.is_some() && last.response_headers.is_some());
        assert!(last.rewrite.is_none());

        // Filters that change nothing are none, and a rule of none keeps nothing for them.
        let plain = compiled.rule(RuleId { route: 0, rule: 1 }).unwrap();
        assert!(plain.by_backend.is_empty());
    }

    /// A backend's filters are held to what its rule's are, each said at its place, one of
    /// weight 0's too; and only a backend of an HTTP rule that names an upstream has any.
    #[test]
    fn a_backends_own_filters_are_held_to_what_a_rules_are() {
        let problems = rule_problems_beside(
            r#"      - matches: [{ path: { prefix: /a } }]
        cors: any
        forward:
          backends:
            - { upstream: u, weight: 1 }
            - upstream: u
              weight: 0
              filters:
                - { type: request_header_modifier, set: [{ name: Host, value: a }] }
                - { type: url_rewrite }
                - { type: url_rewrite, host: a.example }
                - { type: response_header_modifier, remove: [access-control-allow-origin] }
            - { invalid: "no Service", weight: 1, filters: [{ type: url_rewrite, host: a.example }] }
      - matches: [{ path: { exact: /a } }]
        forward: { backends: [{ upstream: u, weight: 1, filters: [{ type: url_rewrite, path: { replace_prefix: /b } }] }] }"#,
            "cors: { any: { allow_origins: ['*'], allow_credentials: false, max_age_s: 5 } }\n",
        );
        assert_eq!(
            problems,
            [
                "route `a`, rules[0], forward.backends[1], filters[0]: header `host` is the \
                 gateway's own and cannot be modified",
                "route `a`, rules[0], forward.backends[1], filters[1]: `url_rewrite` needs a \
                 `host`, a `path` or both",
                "route `a`, rules[0], forward.backends[1], filters[2]: a backend may have one \
                 `url_rewrite`",
                "route `a`, rules[0], forward.backends[1], filters[3]: `cors` makes the \
                 `access-control-` headers; `response_header_modifier` cannot name one",
                "route `a`, rules[0], forward.backends[2]: only a backend of an HTTP rule, one \
                 that names an `upstream`, may have `filters`",
                "route `a`, rules[1], forward.backends[0], filters[0]: `replace_prefix` needs \
                 every match of the rule to be of the one prefix",
            ]
        );
        // Not a type a backend may have: no config at all.
        let mirrored = rules_yaml(
            r#"      - matches: [{ path: { prefix: /a } }]
        forward: { backends: [{ upstream: u, weight: 1, filters: [{ type: request_mirror, upstream: u, fraction: { numerator: 1, denominator: 1 } }] }] }"#,
        );
        assert!(serde_saphyr::from_str::<Config>(&mirrored).is_err());
        // A passthrough route's bytes go as they come.
        let tcp = compile(&config(
            r#"
listeners: { db: { address: "[::]:5432", protocol: tcp, proxy_protocol: off } }
routes: []
tcp_routes: [{ name: pg, listeners: [db], backends: [{ upstream: u, weight: 1, filters: [{ type: url_rewrite, host: a.example }] }] }]
upstreams: { u: { load_balancer: p2c, endpoints: { listed: [] } } }
"#,
        ));
        let said: Vec<String> = tcp.unwrap_err().iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "route `pg`, backends[0]: only a backend of an HTTP rule, one that names an \
              `upstream`, may have `filters`"
            ]
        );
    }

    /// A rule's changes to its requests keep the order they are written in, with a copy
    /// where a mirror stands before one of them, and none where nothing changes after it.
    #[test]
    fn a_rules_changes_and_its_mirrors_copies_keep_their_order() {
        let mirror =
            "{ type: request_mirror, upstream: u, fraction: { numerator: 1, denominator: 1 } }";
        let headers = "{ type: request_header_modifier, set: [{ name: x-a, value: \"1\" }] }";
        let nothing = "{ type: request_header_modifier }";
        let rewrite = "{ type: url_rewrite, host: a.example }";
        let never =
            "{ type: request_mirror, upstream: u, fraction: { numerator: 0, denominator: 1 } }";
        let steps_of = |filters: &[&str]| {
            let yaml = format!(
                r#"
listeners:
  web: {{ address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: a
    listeners: [web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules:
      - matches: [{{ path: {{ prefix: / }} }}]
        filters: [{}]
        forward: {{ backends: [{{ upstream: u, weight: 1 }}] }}
upstreams:
  u: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }}
"#,
                filters.join(", ")
            );
            let compiled = compile(&config(&yaml)).unwrap();
            compiled
                .rule(RuleId { route: 0, rule: 0 })
                .unwrap()
                .steps
                .to_vec()
        };
        use Step::{Copy, RequestHeaders, Rewrite};
        assert_eq!(
            steps_of(&[mirror, headers, mirror, rewrite, mirror]),
            [Copy(0), RequestHeaders, Copy(1), Rewrite]
        );
        assert_eq!(
            steps_of(&[rewrite, mirror, headers]),
            [Rewrite, Copy(0), RequestHeaders]
        );
        assert_eq!(
            steps_of(&[headers, rewrite, mirror]),
            [RequestHeaders, Rewrite]
        );
        // A change that changes nothing, or a mirror that copies nothing, takes no step.
        assert_eq!(steps_of(&[mirror, nothing]), []);
        assert_eq!(
            steps_of(&[never, mirror, headers]),
            [Copy(0), RequestHeaders]
        );
        assert_eq!(steps_of(&[]), []);
    }

    /// The problems of a config with these rules, one route of them on `web`.
    fn rule_problems(rules: &str) -> Vec<String> {
        rule_problems_beside(rules, "")
    }

    /// The same, `named` beside them in the config: what the rules name.
    fn rule_problems_beside(rules: &str, named: &str) -> Vec<String> {
        compile(&config(&format!("{}{named}", rules_yaml(rules))))
            .err()
            .map_or_else(Vec::new, |errors| {
                errors.iter().map(ToString::to_string).collect()
            })
    }

    /// A config of one route, `a`, with these rules, and one upstream, `u`.
    fn rules_yaml(rules: &str) -> String {
        format!(
            r#"
listeners:
  web: {{ address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: a
    listeners: [web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules:
{rules}
upstreams:
  u: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }}
"#
        )
    }

    /// A rule may keep an encoded slash inside a segment (`paths: { encoded_slash: keep }`),
    /// and only such a rule may name one in its patterns, the prefix a rewrite replaces
    /// included, matched as spelt; a rule that says nothing refuses it, as one that says
    /// `refuse` (03 §11, review C8).
    /// A route of one rule for each of `patterns`.
    fn regex_routes(patterns: impl Iterator<Item = String>) -> Config {
        let rules: String = patterns
            .map(|pattern| {
                format!(
                    "      - {{ matches: [{{ path: {{ regex: '{pattern}' }} }}], forward: {{ backends: [{{ upstream: u, weight: 1 }}] }} }}\n"
                )
            })
            .collect();
        config(&rules_yaml(&rules))
    }

    #[test]
    fn regexes_are_bounded_together_and_each_counted_once() {
        // Near the most one may take, and a letter more told apart by.
        let large = |n: usize| format!("/x{n}(?:/[a-z]{{1,50}}){{1,44}}");
        let one = PatternSizes::default().bytes(&large(100)).unwrap();
        assert!(one > 200 * 1024, "{one}");
        let most = MOST_REGEX_BYTES / one;
        // The same one, more often than there would be room for.
        let same = regex_routes((0..2 * most).map(|_| large(100)));
        assert!(compile(&same).is_ok());
        let refused = |config: &Config| -> Vec<String> {
            let errors = compile(config).err().unwrap_or_default();
            errors.iter().map(ToString::to_string).collect()
        };
        assert_eq!(
            refused(&regex_routes((100..100 + most - 1).map(large))),
            Vec::<String>::new()
        );
        // Said once, not of each there was no room for.
        let over = refused(&regex_routes((100..100 + most + 20).map(large)));
        assert_eq!(over.len(), 1, "{over:?}");
        assert!(
            over[0].contains("take more than 32 MiB once compiled"),
            "{over:?}"
        );
    }

    #[test]
    fn only_a_rule_that_keeps_encoded_slashes_may_name_one() {
        let compiled = compile(&config(
            r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: gitlab
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /api/v4/projects/group%2fproject } }]
        paths: { encoded_slash: keep }
        filters: [{ type: url_rewrite, path: { replace_prefix: /p } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
      - matches: [{ path: { prefix: /api } }]
        paths: { encoded_slash: refuse }
        forward: { backends: [{ upstream: u, weight: 1 }] }
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
upstreams:
  u: { load_balancer: p2c, endpoints: { listed: [] } }
"#,
        ))
        .unwrap();
        let kept = |rule| {
            compiled
                .rule(RuleId { route: 0, rule })
                .unwrap()
                .keeps_encoded_slash
        };
        assert_eq!((kept(0), kept(1), kept(2)), (true, false, false));
        let project = "/api/v4/projects/group%2Fproject/issues";
        assert_eq!(route(&compiled, "git.example.com", project), Some((0, 0)));
        let rewrite = compiled.rule(RuleId { route: 0, rule: 0 }).unwrap();
        let mut path = String::new();
        let rewrite = rewrite.rewrite.as_ref().unwrap();
        rewrite.path().unwrap().write(project, &mut path);
        assert_eq!(path, "/p/issues");

        let problems = rule_problems(
            r#"      - matches: [{ path: { exact: /a%2Fb } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
      - matches: [{ path: { prefix: /a%2Fb } }]
        paths: { encoded_slash: refuse }
        forward: { backends: [{ upstream: u, weight: 1 }] }
      - matches: [{ path: { prefix: /a%2F..%2Fb } }]
        paths: { encoded_slash: keep }
        forward: { backends: [{ upstream: u, weight: 1 }] }"#,
        );
        assert_eq!(
            problems,
            [
                "route `a`, rules[0], matches[0]: path: path contains an encoded slash",
                "route `a`, rules[1], matches[0]: path: path contains an encoded slash",
                "route `a`, rules[2], matches[0]: path: path contains an encoded slash beside \
                 an empty or dot piece",
            ]
        );
    }

    #[test]
    fn a_rule_forwards_or_redirects_one_and_not_both() {
        let problems = rule_problems(
            "      - matches: [{ path: { prefix: /neither } }]
      - matches: [{ path: { prefix: /both } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
        redirect: { status: 301, query: keep }
      - matches: [{ path: { prefix: /forward } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
      - matches: [{ path: { prefix: /redirect } }]
        redirect: { status: 301, query: keep }",
        );
        assert_eq!(
            problems,
            [
                "route `a`, rules[0]: a rule needs `forward` or `redirect`",
                "route `a`, rules[1]: a rule has `forward` or `redirect`, not both",
            ]
        );
    }

    #[test]
    fn a_redirect_compiles_to_what_it_states() {
        let compiled = compile(&config(
            r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: a
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /old } }]
        filters:
          - { type: response_header_modifier, set: [{ name: cache-control, value: no-store }] }
        redirect:
          status: 308
          scheme: https
          host: www.example.org
          port: 8443
          path: { replace_prefix: /new }
          query: drop
upstreams: {}
"#,
        ))
        .unwrap();
        let rule = compiled.rule(RuleId { route: 0, rule: 0 }).unwrap();
        let Outcome::Redirect(redirect) = &rule.outcome else {
            panic!("the rule redirects");
        };
        assert_eq!(redirect.status(), http::StatusCode::PERMANENT_REDIRECT);
        let location = redirect
            .location(&edgerush_filters::Requested {
                scheme: edgerush_filters::Scheme::Http,
                host: "shop.example.com",
                path: "/old/a",
                parameters: edgerush_router::PathParameters::Match,
                query: Some("b=1"),
            })
            .unwrap();
        assert_eq!(location, "https://www.example.org:8443/new/a");
        assert!(rule.retry().is_none());
        assert!(rule.response_headers.is_some());
    }

    /// A prefix replacement takes a rule of several matches where each is of the one
    /// prefix, as a rule's preflights' matches are beside its own (04 §2): the prefix it
    /// replaces is still known. Matches of two prefixes, or one that is no prefix, give none.
    #[test]
    fn a_prefix_replacement_takes_matches_of_one_prefix() {
        let problems = rule_problems(
            r#"      - matches:
          - { path: { prefix: /a }, method: PUT }
          - { path: { prefix: /a }, method: OPTIONS, headers: [{ name: origin, value: { regex: "[^,]+" } }] }
        filters: [{ type: url_rewrite, path: { replace_prefix: /b } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
      - matches: [{ path: { prefix: /c }, method: PUT }, { path: { prefix: /c }, method: POST }]
        redirect: { status: 301, path: { replace_prefix: /d }, query: keep }
      - matches: [{ path: { prefix: /a } }, { path: { prefix: /a/ } }]
        filters: [{ type: url_rewrite, path: { replace_prefix: /b } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
      - matches: [{ path: { prefix: /a } }, { path: { exact: /a } }]
        filters: [{ type: url_rewrite, path: { replace_prefix: /b } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
      - matches: [{ path: { exact: /a } }, { path: { prefix: /a } }]
        filters: [{ type: url_rewrite, path: { replace_prefix: /b } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }"#,
        );
        assert_eq!(
            problems,
            [
                "route `a`, rules[2], filters[0]: `replace_prefix` needs every match of the \
                 rule to be of the one prefix",
                "route `a`, rules[3], filters[0]: `replace_prefix` needs every match of the \
                 rule to be of the one prefix",
                "route `a`, rules[4], filters[0]: `replace_prefix` needs every match of the \
                 rule to be of the one prefix",
            ]
        );
    }

    #[test]
    fn every_redirect_problem_is_reported_with_its_place() {
        let problems = rule_problems(
            r#"      - matches: [{ path: { prefix: /a } }]
        redirect: { status: 200, host: Example.org, port: 0, query: keep }
      - matches: [{ path: { prefix: /a } }, { path: { prefix: /b } }]
        redirect: { status: 301, path: { replace_prefix: /c }, query: keep }
      - matches: [{ path: { exact: /a } }]
        redirect: { status: 301, path: { replace_prefix: /c }, query: keep }
      - matches: [{ path: { exact: /a } }]
        redirect: { status: 301, path: { replace_full: "/c?d" }, query: keep }
      - matches: [{ path: { prefix: /a } }]
        redirect: { status: 301, path: { replace_prefix: "//evil.example" }, query: keep }
      - matches: [{ path: { prefix: /a } }]
        filters:
          - { type: request_header_modifier, set: [{ name: x-a, value: "1" }] }
          - { type: request_mirror, upstream: u, fraction: { numerator: 1, denominator: 1 } }
          - { type: response_header_modifier, add: [{ name: Location, value: /elsewhere }] }
        redirect: { status: 302, query: keep }"#,
        );
        assert_eq!(
            problems,
            [
                "route `a`, rules[0]: redirect status 200: 301, 302, 303, 307 or 308",
                "route `a`, rules[1]: `replace_prefix` needs every match of the rule to be of \
                 the one prefix",
                "route `a`, rules[2]: `replace_prefix` needs every match of the rule to be of \
                 the one prefix",
                "route `a`, rules[3]: replacement holds a `?` or `#`: a path cannot",
                "route `a`, rules[4]: replacement: path contains an empty segment (`//`)",
                "route `a`, rules[5], filters[0]: `request_header_modifier` has nothing to \
                 act on beside a `redirect`: nothing goes upstream",
                "route `a`, rules[5], filters[1]: `request_mirror` has nothing to act on \
                 beside a `redirect`: nothing goes upstream",
                "route `a`, rules[5], filters[2]: a `redirect` makes the `location` header; \
                 `response_header_modifier` cannot name it",
            ]
        );
        // The host and port of rule 0 are refused too, once its status is not.
        let problems = rule_problems(
            "      - matches: [{ path: { prefix: /a } }]
        redirect: { status: 301, host: Example.org, query: keep }
      - matches: [{ path: { prefix: /a } }]
        redirect: { status: 301, port: 0, query: keep }",
        );
        assert_eq!(
            problems,
            [
                "route `a`, rules[0]: redirect host `Example.org` is not a DNS name in lower \
                 case",
                "route `a`, rules[1]: redirect port 0: from 1 to 65535",
            ]
        );
    }

    /// A rule's `cors` is checked once and kept with the rule, beside a redirect as beside
    /// backends; a rule that says none carries none.
    #[test]
    fn a_rule_s_cors_compiles_to_what_it_states() {
        use edgerush_filters::cors::{AllowedOrigin, Granted};
        let compiled = compile(&config(
            r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: a
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /api } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
        cors: app
      - matches: [{ path: { prefix: /old } }]
        redirect: { status: 308, query: keep }
        cors: any
      - matches: [{ path: { prefix: /plain } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
cors:
  app:
    allow_origins: ["https://app.example", "https://*.corp.example"]
    allow_methods: [GET, PUT]
    allow_headers: [Content-Type, authorization]
    expose_headers: [x-total]
    allow_credentials: true
    max_age_s: 600
  any: { allow_origins: ["*"], allow_credentials: false, max_age_s: 5 }
upstreams:
  u: { load_balancer: p2c, endpoints: { listed: [] } }
"#,
        ))
        .unwrap();
        let rule = |at| compiled.rule(RuleId { route: 0, rule: at }).unwrap();
        let cors = rule(0).cors.as_ref().unwrap();
        assert_eq!(
            cors.origin(b"https://app.example"),
            Some(AllowedOrigin::Same)
        );
        assert_eq!(
            cors.origin(b"https://a.b.corp.example"),
            Some(AllowedOrigin::Same)
        );
        assert_eq!(cors.origin(b"https://evil.example"), None);
        assert!(cors.credentials());
        assert!(cors.varies());
        let value = http::HeaderValue::from_static;
        assert_eq!(cors.methods(), Granted::These(&value("GET, PUT")));
        assert_eq!(
            cors.headers(),
            Granted::These(&value("content-type, authorization"))
        );
        assert_eq!(cors.expose(), Some(&value("x-total")));
        assert_eq!(cors.max_age(), "600");

        let open = rule(1).cors.as_ref().unwrap();
        assert!(matches!(rule(1).outcome, Outcome::Redirect(_)));
        assert_eq!(
            open.origin(b"https://anyone.example"),
            Some(AllowedOrigin::Any)
        );
        assert!(!open.varies());
        assert_eq!(open.methods(), Granted::Nothing);

        assert!(rule(2).cors.is_none());
    }

    #[test]
    fn every_cors_problem_is_reported_with_its_place() {
        let rule = |cors: &str| {
            format!(
                "      - matches: [{{ path: {{ prefix: /a }} }}]\n        forward: {{ backends: \
                 [{{ upstream: u, weight: 1 }}] }}\n        cors: {cors}\n"
            )
        };
        // Named by two rules, one that is refused is said once.
        let named: String = ["case", "case", "beside", "gone", "changed"]
            .map(rule)
            .concat();
        let problems = rule_problems_beside(
            &format!(
                r#"{named}        filters:
          - {{ type: response_header_modifier, set: [{{ name: Access-Control-Allow-Origin, value: "*" }}] }}
      - matches: [{{ path: {{ prefix: /a }} }}]
        filters:
          - {{ type: response_header_modifier, remove: [access-control-allow-private-network] }}
        redirect: {{ status: 302, query: keep }}
        cors: changed"#
            ),
            r#"cors:
  beside: { allow_origins: ["*", "https://app.example"], allow_credentials: false, max_age_s: 5 }
  case: { allow_origins: ["https://App.example"], allow_credentials: false, max_age_s: 5 }
  changed: { allow_credentials: false, max_age_s: 5 }
  header: { allow_headers: ["x a"], allow_credentials: false, max_age_s: 5 }
  method: { allow_methods: [get], allow_credentials: false, max_age_s: 5 }
  time: { allow_credentials: false, max_age_s: 0 }
"#,
        );
        assert_eq!(
            problems,
            [
                "cors `beside`: cors allow_origins: `*` stands alone",
                "cors `case`: cors origin `https://App.example`: `*`, or `http://` or \
                 `https://`, a host in lower case (a DNS name or an IPv4 address, one of those \
                 after `*.`, or `*`) and a port unless it is the scheme's own",
                "cors `header`: cors header `x a` is not a header name",
                "cors `method`: cors method `get` is not a method in upper case",
                "cors `time`: cors max age 0: at least 1 second",
                "route `a`, rules[3]: there is no cors `gone`",
                "route `a`, rules[4], filters[0]: `cors` makes the `access-control-` headers; \
                 `response_header_modifier` cannot name one",
                "route `a`, rules[5], filters[0]: `cors` makes the `access-control-` headers; \
                 `response_header_modifier` cannot name one",
            ]
        );
    }

    /// Only an answer's `Access-Control-…` headers are `cors`'s own, and only beside it:
    /// `Vary` stays free, so does a request's header of the kind, and a rule without `cors`
    /// may change what it likes.
    #[test]
    fn header_changes_beside_cors_are_refused_only_for_what_cors_makes() {
        let problems = rule_problems_beside(
            r#"      - matches: [{ path: { prefix: /a } }]
        filters:
          - { type: response_header_modifier, add: [{ name: vary, value: accept-language }], remove: [x-powered-by] }
          - { type: request_header_modifier, remove: [access-control-request-headers] }
        forward: { backends: [{ upstream: u, weight: 1 }] }
        cors: none
      - matches: [{ path: { prefix: /b } }]
        filters:
          - { type: response_header_modifier, set: [{ name: access-control-allow-origin, value: "*" }] }
        forward: { backends: [{ upstream: u, weight: 1 }] }"#,
            "cors: { none: { allow_credentials: false, max_age_s: 5 } }\n",
        );
        assert_eq!(problems, [] as [&str; 0]);
    }

    /// `cors` always says whether credentials may come and how long a preflight's answer
    /// is kept, and nothing it does not know.
    #[test]
    fn cors_states_its_credentials_and_its_time() {
        let parse = |cors: &str| {
            let yaml =
                format!("listeners: {{}}\nroutes: []\nupstreams: {{}}\ncors: {{ app: {cors} }}\n");
            serde_saphyr::from_str::<Config>(&yaml).map(|_| ())
        };
        assert!(parse("{ allow_credentials: false, max_age_s: 5 }").is_ok());
        assert!(parse("{ max_age_s: 5 }").is_err());
        assert!(parse("{ allow_credentials: false }").is_err());
        assert!(parse("{ allow_credentials: false, max_age_s: 5, allow_origin: [] }").is_err());
        assert!(parse("{ allow_credentials: false, max_age_s: -1 }").is_err());
    }

    /// A rule's `compression` is checked once and kept with the rule: `{}` for every
    /// default, and none for a rule that does not ask.
    #[test]
    fn a_rule_s_compression_compiles_to_what_it_states() {
        use edgerush_filters::compression::Compression;

        let compiled = compile(&config(&rules_yaml(
            r#"      - matches: [{ path: { prefix: /a } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
        compression: {}
      - matches: [{ path: { prefix: /b } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
        compression: { content_types: [text/event-stream, font/ttf], min_length: 0 }
      - matches: [{ path: { prefix: /c } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }"#,
        )))
        .unwrap();
        let rule = |at: usize| &compiled.rules_of(0)[at].compression;
        assert_eq!(
            *rule(0),
            Some(Compression::new(None::<[&str; 0]>, None).unwrap())
        );
        assert_eq!(
            *rule(1),
            Some(Compression::new(Some(["text/event-stream", "font/ttf"]), Some(0)).unwrap())
        );
        assert_eq!(*rule(2), None);
    }

    #[test]
    fn every_compression_problem_is_reported_with_its_place() {
        let problems = rule_problems(
            r#"      - matches: [{ path: { prefix: /a } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
        compression: { content_types: ["text/*"] }
      - matches: [{ path: { prefix: /a } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
        compression: { content_types: [] }
      - matches: [{ path: { prefix: /a } }]
        redirect: { status: 302, query: keep }
        compression: {}"#,
        );
        assert_eq!(
            problems,
            [
                "route `a`, rules[0]: compression content type `text/*`: `type/subtype` in lower \
                 case, with no parameters and no `*`",
                "route `a`, rules[1]: compression content_types: 0 types, 1 to 64",
                "route `a`, rules[2]: `compression` has nothing to act on beside a `redirect`: \
                 nothing goes upstream",
            ]
        );
    }

    /// A rule bridges grpc-web only where its `forward` says so, and then only to backends
    /// spoken to in HTTP/2; a backend that is invalid names no upstream to hold to it.
    #[test]
    fn grpc_web_is_off_unless_said_and_bridges_only_to_http2() {
        let with = |forward: &str| {
            config(&format!(
                r#"
listeners:
  web: {{ address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: a
    listeners: [web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules:
      - matches: [{{ path: {{ prefix: / }} }}]
        forward: {forward}
upstreams:
  h1: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }}
  h2: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, protocol: http2 }}
"#
            ))
        };
        let bridged = |forward: &str| {
            let compiled = compile(&with(forward)).unwrap();
            let Outcome::Forward { grpc_web, .. } = compiled.rules_of(0)[0].outcome else {
                panic!("a forwarding rule");
            };
            grpc_web
        };
        assert!(!bridged("{ backends: [{ upstream: h2, weight: 1 }] }"));
        assert!(!bridged(
            "{ backends: [{ upstream: h2, weight: 1 }], grpc_web: false }"
        ));
        assert!(bridged(
            "{ backends: [{ upstream: h2, weight: 1 }], grpc_web: true }"
        ));
        assert!(bridged(
            "{ backends: [{ upstream: h2, weight: 1 }, { invalid: gone, weight: 1 }], grpc_web: true }"
        ));
        let problems = |forward: &str| {
            compile(&with(forward))
                .err()
                .map_or_else(Vec::new, |errors| {
                    errors.iter().map(ToString::to_string).collect()
                })
        };
        assert_eq!(
            problems(
                "{ backends: [{ upstream: h2, weight: 1 }, { upstream: h1, weight: 1 }], grpc_web: true }"
            ),
            [
                "route `a`, rules[0], forward.backends[1]: `forward.grpc_web`: a bridged rule's \
              backends are \
              spoken to in HTTP/2, and `h1` is not"
            ]
        );
        // Unbridged, an HTTP/1.1 backend is as it always was.
        assert_eq!(
            problems("{ backends: [{ upstream: h1, weight: 1 }] }"),
            [] as [&str; 0]
        );
        // Written only when said, so that a config without it reads as it did.
        let written = |forward: &str| {
            serde_saphyr::to_string(&with(forward).routes[0].rules[0].forward).unwrap()
        };
        assert!(!written("{ backends: [{ upstream: h2, weight: 1 }] }").contains("grpc_web"));
        assert!(
            written("{ backends: [{ upstream: h2, weight: 1 }], grpc_web: true }")
                .contains("grpc_web: true")
        );
    }

    #[test]
    fn there_is_no_shorthand_and_nothing_unknown_is_let_through() {
        let parse = |routes: &str| {
            let yaml = format!("listeners: {{}}\nroutes: {routes}\nupstreams: {{}}\n");
            serde_saphyr::from_str::<Config>(&yaml).map(|_| ())
        };
        assert!(parse("[{ name: a, listeners: [], hostnames: [], rules: [] }]").is_ok());
        // A hostname is always the full statement.
        assert!(
            parse("[{ name: a, listeners: [], hostnames: [a.example.com], rules: [] }]").is_err()
        );
        assert!(
            parse("[{ name: a, listeners: [], hostnames: [{ name: a.example.com }], rules: [] }]")
                .is_err()
        );
        // A backend always states its weight; a match its path or its gRPC method, which
        // compiling holds it to (`a_match_says_its_path_or_its_grpc_method`).
        let rule =
            |rule: &str| format!("[{{ name: a, listeners: [], hostnames: [], rules: [{rule}] }}]");
        assert!(parse(&rule("{ matches: [], forward: { backends: [] } }")).is_ok());
        assert!(
            parse(&rule(
                "{ matches: [], forward: { backends: [{ upstream: u }] } }"
            ))
            .is_err()
        );
        // Saying neither `forward` nor `redirect` is for compiling to refuse
        // (`a_rule_forwards_or_redirects_one_and_not_both`).
        assert!(parse(&rule("{ matches: [] }")).is_ok());
        // A redirect always states its status and what becomes of the query, and nothing
        // it does not know.
        assert!(
            parse(&rule(
                "{ matches: [], redirect: { status: 301, query: keep } }"
            ))
            .is_ok()
        );
        assert!(parse(&rule("{ matches: [], redirect: { status: 301 } }")).is_err());
        assert!(parse(&rule("{ matches: [], redirect: { query: keep } }")).is_err());
        assert!(
            parse(&rule(
                "{ matches: [], redirect: { status: 301, query: keep, scheme: ftp } }"
            ))
            .is_err()
        );
        assert!(
            parse(&rule(
                "{ matches: [], redirect: { status: 301, query: keep, path: /a } }"
            ))
            .is_err()
        );
        assert!(
            parse(&rule(
                "{ matches: [], redirect: { status: 301, query: keep, hostname: a.example } }"
            ))
            .is_err()
        );
        // Backends and a retry are forwarding's, and said inside `forward` only.
        assert!(parse(&rule("{ matches: [], backends: [] }")).is_err());
        assert!(
            parse(&rule(
                "{ matches: [], forward: { backends: [] }, retry: { attempts: 1 } }"
            ))
            .is_err()
        );
        // Misspelt keys are errors, not silence.
        assert!(
            parse(&rule(
                "{ matches: [], forward: { backends: [], retries: {} } }"
            ))
            .is_err()
        );
        assert!(
            parse("[{ name: a, listeners: [], hostnames: [], rules: [], rulez: [] }]").is_err()
        );
        assert!(
            parse(&rule(
                "{ matches: [], forward: { backends: [] }, filter: [] }"
            ))
            .is_err()
        );
        // A filter is of a kind the model knows and has no keys it does not.
        let filter = |filter: &str| {
            rule(&format!(
                "{{ matches: [], filters: [{filter}], forward: {{ backends: [] }} }}"
            ))
        };
        assert!(parse(&filter("{ type: request_header_modifier }")).is_ok());
        assert!(parse(&filter("{ type: request_header_modifier, remove: [x] }")).is_ok());
        assert!(parse(&filter("{ type: request_header_modifier, removes: [x] }")).is_err());
        assert!(parse(&filter("{ type: header_modifier }")).is_err());
        assert!(parse(&filter("{ set: [] }")).is_err());
        assert!(
            parse(&filter(
                "{ type: request_header_modifier, set: [{ name: x }] }"
            ))
            .is_err()
        );
        assert!(
            parse(&rule(
                "{ matches: [{ path: { glob: /a } }], forward: { backends: [] } }"
            ))
            .is_err()
        );
        // An endpoint is an address, not a name.
        let upstream = |endpoint: &str| {
            let yaml = format!(
                "listeners: {{}}\nroutes: []\nupstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [\"{endpoint}\"] }} }} }}\n"
            );
            serde_saphyr::from_str::<Config>(&yaml).map(|_| ())
        };
        assert!(upstream("10.0.0.1:80").is_ok());
        // Spoken to in HTTP/1.1 unless it says otherwise, as a Kubernetes Service port
        // without an application protocol is.
        let spoken = |upstream: &str| {
            let yaml = format!("listeners: {{}}\nroutes: []\nupstreams: {{ u: {upstream} }}\n");
            serde_saphyr::from_str::<Config>(&yaml).map(|config| config.upstreams["u"].protocol)
        };
        assert_eq!(
            spoken("{ load_balancer: p2c, endpoints: { listed: [] } }").unwrap(),
            UpstreamProtocol::Http1
        );
        assert_eq!(
            spoken("{ load_balancer: p2c, endpoints: { listed: [] }, protocol: http1 }").unwrap(),
            UpstreamProtocol::Http1
        );
        assert_eq!(
            spoken("{ load_balancer: p2c, endpoints: { listed: [] }, protocol: http2 }").unwrap(),
            UpstreamProtocol::Http2
        );
        assert!(
            spoken("{ load_balancer: p2c, endpoints: { listed: [] }, protocol: h2c }").is_err()
        );
        assert!(upstream("localhost:80").is_err());
        assert!(upstream("10.0.0.1").is_err());

        // A listener speaks a protocol the model knows, on an address.
        let listener = |listener: &str| {
            let yaml = format!("listeners: {{ l: {listener} }}\nroutes: []\nupstreams: {{}}\n");
            serde_saphyr::from_str::<Config>(&yaml).map(|_| ())
        };
        assert!(listener(r#"{ address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }"#).is_ok());
        assert!(listener(r#"{ address: "[::]:80", protocol: gopher }"#).is_err());
        assert!(listener(r#"{ address: "[::]:80" }"#).is_err());
        assert!(listener(r#"{ address: ":80", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }"#).is_err());
    }

    /// A config with the certificates `named`, each its name's chain and key.
    fn with_certificates(mut config: Config, named: &[&str]) -> Config {
        for name in named {
            let certificate = Certificate {
                chain: format!("chain of {name}"),
                key: format!("key of {name}"),
            };
            config.certificates.insert((*name).to_owned(), certificate);
        }
        config
    }

    /// An `https` listener has `tls` and names its certificates, if any; nothing else has
    /// any. What is in them is for the data plane to read: the model carries them as they
    /// came.
    #[test]
    fn tls_is_for_https_listeners_and_every_one_has_it() {
        let with = |listener: &str| {
            with_certificates(
                config(&format!(
                    "listeners: {{ l: {listener} }}\nroutes: []\nupstreams: {{}}\n"
                )),
                &["one"],
            )
        };
        let one = r#"{ certificates: [one], without_sni: one }"#;

        let compiled = compile(&with(&format!(
            r#"{{ address: "[::]:443", protocol: https, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate, tls: {one} }}"#
        )))
        .unwrap();
        assert_eq!(compiled.listeners[0].protocol, Protocol::Https);
        let tls = compiled.listeners[0].tls.as_ref().unwrap();
        assert_eq!(tls.certificates.len(), 1);
        let presented = &tls.certificates[0];
        assert_eq!(presented.certificate.name, "one");
        assert_eq!(presented.certificate.certificate.chain, "chain of one");
        assert_eq!(presented.certificate.certificate.key, "key of one");
        assert_eq!(presented.names, None);
        assert_eq!(tls.client_validation, None);
        let validated = compile(&with(
            r#"{ address: "[::]:443", protocol: https, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate, tls: { certificates: [one], without_sni: one, client_validation: { authorities: ["CA"] } } }"#,
        ))
        .unwrap();
        let validation = validated.listeners[0].tls.as_ref().unwrap();
        assert_eq!(
            validation.client_validation.as_ref().unwrap().authorities,
            ["CA"]
        );
        assert!(
            compile(&with(
                r#"{ address: "[::]:443", protocol: https, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate, tls: { certificates: [one], without_sni: one, client_validation: { authorities: [] } } }"#,
            ))
            .unwrap_err()[0]
                .to_string()
                .ends_with("`tls` needs an authority to trust")
        );

        let problems = |listener: String| -> Vec<String> {
            compile(&with(&listener))
                .unwrap_err()
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            problems(r#"{ address: "[::]:443", protocol: https, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }"#.to_owned()),
            ["listener `l`: protocol `https` needs `tls`"]
        );
        // No certificate at all: every client is refused in the handshake, the one that
        // asks for no name with them, so `without_sni` can only be `none`.
        let refusing = compile(&with(
            r#"{ address: "[::]:443", protocol: https, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate, tls: { certificates: [], without_sni: none } }"#,
        ))
        .unwrap();
        let tls = refusing.listeners[0].tls.as_ref().unwrap();
        assert!(tls.certificates.is_empty());
        assert_eq!(tls.without_sni, None);
        assert_eq!(
            problems(
                r#"{ address: "[::]:443", protocol: https, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate, tls: { certificates: [], without_sni: one } }"#.to_owned()
            ),
            ["listener `l`: `without_sni` names `one`, which is not one of the listener's certificates"]
        );
        assert_eq!(
            problems(format!(
                r#"{{ address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate, tls: {one} }}"#
            )),
            ["listener `l`: `tls` is for protocol `https`"]
        );
        // A listener names certificates; it does not carry them.
        let yaml = r#"listeners: { l: { address: "[::]:443", protocol: https, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate, tls: { certificates: [{ chain: "C", key: "K" }] } } }
routes: []
upstreams: {}
"#;
        assert!(serde_saphyr::from_str::<Config>(yaml).is_err());
    }

    /// A listener may state the names a certificate answers for, beside certificates that
    /// answer for what they carry: host names, or `*.` and one. A certificate stated no
    /// names, or a name that is neither, is refused where it is stated.
    #[test]
    fn the_names_a_certificate_answers_for_may_be_stated() {
        let with = |tls: &str| {
            with_certificates(
                config(&format!(
                    "listeners: {{ l: {{ address: \"[::]:443\", protocol: https, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate, tls: {tls} }} }}
routes: []
upstreams: {{}}
"
                )),
                &["a", "b"],
            )
        };
        let compiled = compile(&with(
            "{ certificates: [a, { certificate: b, names: [b.example.com, \"*.b.example.com\"] }], without_sni: b }",
        ))
        .unwrap();
        let tls = compiled.listeners[0].tls.as_ref().unwrap();
        let presented: Vec<(&str, Option<&[String]>)> = tls
            .certificates
            .iter()
            .map(|presented| {
                (
                    presented.certificate.name.as_str(),
                    presented.names.as_deref(),
                )
            })
            .collect();
        let stated = ["b.example.com".to_owned(), "*.b.example.com".to_owned()];
        assert_eq!(presented, [("a", None), ("b", Some(&stated[..]))]);
        // `without_sni` names a certificate whose names are stated as any other.
        assert_eq!(tls.without_sni, Some(1));

        let problems = |tls: &str| -> Vec<String> {
            compile(&with(tls))
                .unwrap_err()
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            problems("{ certificates: [{ certificate: a, names: [] }], without_sni: none }"),
            ["listener `l`: certificate `a` is stated no names to answer for"]
        );
        assert_eq!(
            problems(
                "{ certificates: [{ certificate: a, names: [\"**\", \"*.\", \"a.*.example.com\", \"*.*.example.com\", 192.0.2.1, a.example.com] }], without_sni: none }"
            ),
            [
                "listener `l`: certificate `a`: `**` is not a host name, `*.` and one, or `*`",
                "listener `l`: certificate `a`: `*.` is not a host name, `*.` and one, or `*`",
                "listener `l`: certificate `a`: `a.*.example.com` is not a host name, `*.` and one, or `*`",
                "listener `l`: certificate `a`: `*.*.example.com` is not a host name, `*.` and one, or `*`",
                "listener `l`: certificate `a`: `192.0.2.1` is not a host name, `*.` and one, or `*`",
            ]
        );
        // `*` is every name no other certificate answers for (Gateway API's HTTPS listener of
        // no hostname).
        assert!(
            compile(&with(
                "{ certificates: [{ certificate: a, names: [\"*\"] }], without_sni: a }"
            ))
            .is_ok()
        );
        // Named twice, stated or not, is twice.
        assert_eq!(
            problems(
                "{ certificates: [a, { certificate: a, names: [a.example.com] }], without_sni: none }"
            ),
            ["listener `l`: certificate `a` is named twice"]
        );
        // A stated certificate is a name and its names, nothing else.
        let yaml = "listeners: { l: { address: \"[::]:443\", protocol: https, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate, tls: { certificates: [{ certificate: a, names: [a.test], hosts: [a.test] }], without_sni: none } } }
routes: []
upstreams: {}
";
        assert!(serde_saphyr::from_str::<Config>(yaml).is_err());
    }

    /// A listener may refuse host names before any certificate is looked at; none unless
    /// said. A name it refuses is a host name, as a client asks for one: no wildcard, no
    /// address.
    #[test]
    fn a_listener_refuses_the_host_names_it_says() {
        let with = |tls: &str| {
            with_certificates(
                config(&format!(
                    "listeners: {{ l: {{ address: \"[::]:443\", protocol: https, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate, tls: {tls} }} }}\nroutes: []\nupstreams: {{}}\n"
                )),
                &["a"],
            )
        };
        let compiled = compile(&with(
            "{ certificates: [a], without_sni: none, refused: [b.example.com, C.Example.com] }",
        ))
        .unwrap();
        let tls = compiled.listeners[0].tls.as_ref().unwrap();
        assert_eq!(tls.refused, ["b.example.com", "C.Example.com"]);
        let unsaid = compile(&with("{ certificates: [a], without_sni: none }")).unwrap();
        assert!(unsaid.listeners[0].tls.as_ref().unwrap().refused.is_empty());

        let problems: Vec<String> = compile(&with(
            "{ certificates: [a], without_sni: none, refused: [\"*.example.com\", 192.0.2.1, ok.example.com] }",
        ))
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            problems,
            [
                "listener `l`: `refused` names `*.example.com`, which is not a host name",
                "listener `l`: `refused` names `192.0.2.1`, which is not a host name",
            ]
        );
    }

    /// A certificate named by a listener or an upstream is found among the config's
    /// certificates, in the order the listener names them; one that is not there is
    /// refused where it is named, and so is a listener that names one twice. Certificates
    /// not named by anything are no problem: they are a resource of their own.
    #[test]
    fn a_named_certificate_is_found_or_refused_where_it_is_named() {
        let yaml = r#"
listeners:
  l: { address: "[::]:443", protocol: https, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate, tls: { certificates: [b, a], without_sni: b } }
routes: []
upstreams:
  u: { load_balancer: p2c, endpoints: { listed: [] }, tls: { server_name: backend.internal, authorities: ["CA"], client_certificate: c } }
"#;
        let compiled =
            compile(&with_certificates(config(yaml), &["a", "b", "c", "unused"])).unwrap();
        let names: Vec<&str> = compiled.listeners[0]
            .tls
            .as_ref()
            .unwrap()
            .certificates
            .iter()
            .map(|presented| presented.certificate.name.as_str())
            .collect();
        assert_eq!(names, ["b", "a"]);
        let shown = compiled.upstreams[0].tls.as_ref().unwrap();
        let shown = shown.client_certificate.as_ref().unwrap();
        assert_eq!(shown.name, "c");
        assert_eq!(shown.certificate.key, "key of c");

        let problems: Vec<String> = compile(&with_certificates(config(yaml), &["a"]))
            .unwrap_err()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            problems,
            [
                "upstream `u`: there is no certificate `c`",
                "listener `l`: there is no certificate `b`",
            ]
        );
        let twice = yaml.replace("certificates: [b, a]", "certificates: [a, b, a]");
        let problems: Vec<String> = compile(&with_certificates(config(&twice), &["a", "b", "c"]))
            .unwrap_err()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(problems, ["listener `l`: certificate `a` is named twice"]);
    }

    /// Every listener with TLS says which of its certificates a client that asks for no
    /// name is given, or `none` to refuse it: never left to their order (07 §1, 03 §3).
    /// One that is not among the listener's is refused where it is named, even when the
    /// config has it; `none` refuses even beside a certificate of that name.
    #[test]
    fn the_certificate_for_a_client_without_sni_is_named_or_none() {
        let yaml = |without_sni: &str| {
            format!(
                r#"
listeners:
  l: {{ address: "[::]:443", protocol: https, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate, tls: {{ certificates: [b, a, none], without_sni: {without_sni} }} }}
routes: []
upstreams: {{}}
"#
            )
        };
        let certificates = ["a", "b", "c", "none"];
        let without_sni = |said: &str| {
            compile(&with_certificates(config(&yaml(said)), &certificates))
                .map(|compiled| compiled.listeners[0].tls.as_ref().unwrap().without_sni)
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        assert_eq!(without_sni("a"), Ok(Some(1)));
        assert_eq!(without_sni("b"), Ok(Some(0)));
        assert_eq!(without_sni("none"), Ok(None));
        assert_eq!(
            without_sni("c"),
            Err(vec![
                "listener `l`: `without_sni` names `c`, which is not one of the listener's certificates"
                    .to_owned()
            ])
        );
        // Said on every listener with TLS: a config without it is not read.
        let unsaid = yaml("a").replace(", without_sni: a", "");
        assert!(serde_saphyr::from_str::<Config>(&unsaid).is_err());
    }

    /// `l`, an `https` listener whose port the listeners `shared_by` says share.
    fn sharing(shared_by: &str) -> Result<Compiled, Vec<String>> {
        let yaml = format!(
            r#"
listeners:
  l: {{ address: "[::]:443", protocol: https, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate, tls: {{ certificates: [c], without_sni: c, shared_by: [{shared_by}] }} }}
routes: []
upstreams: {{}}
"#
        );
        compile(&with_certificates(config(&yaml), &["c"]))
            .map_err(|errors| errors.iter().map(ToString::to_string).collect())
    }

    /// The listeners sharing `l`'s port, as compiled.
    fn shared_of(compiled: &Compiled) -> Option<&SharedListeners> {
        compiled.listeners[0].tls.as_ref()?.shared_by.as_deref()
    }

    /// Which listener sharing a port a name is for is the one of the most specific
    /// hostname covering it: an exact name, then the longest wildcard, then the catch-all,
    /// which a client asking for no name is for too (03 §3). The cases are those of Gateway
    /// API's conformance test, `HTTPRouteHTTPSListenerDetectMisdirectedRequests`: a request
    /// is misdirected, 421, where its host's listener and its SNI's differ, and is routed,
    /// to 200 or 404, where they are the same.
    #[test]
    fn the_listener_a_name_is_for_is_the_one_of_the_most_specific_hostname_covering_it() {
        let compiled = sharing(
            r#"{ hostnames: [{ name: "*" }] }, { hostnames: [{ name: second-example.org }] }, { hostnames: [{ name: "*.wildcard.org", wildcard: any_labels }] }, { hostnames: [{ name: fourth-example.wildcard.org }] }"#,
        )
        .unwrap();
        let shared = shared_of(&compiled).unwrap();
        let cases = [
            ("example.org", "example.org", false),
            ("example.org", "second-example.org", true),
            ("example.org", "unknown-example.org", false),
            ("second-example.org", "second-example.org", false),
            ("second-example.org", "example.org", true),
            ("second-example.org", "unknown-example.org", true),
            (
                "third-example.wildcard.org",
                "third-example.wildcard.org",
                false,
            ),
            (
                "third-example.wildcard.org",
                "fith-example.wildcard.org",
                false,
            ),
            (
                "third-example.wildcard.org",
                "fourth-example.wildcard.org",
                true,
            ),
            ("third-example.wildcard.org", "second-example.org", true),
            ("third-example.wildcard.org", "unknown-example.org", true),
            (
                "fourth-example.wildcard.org",
                "fourth-example.wildcard.org",
                false,
            ),
            (
                "fourth-example.wildcard.org",
                "fith-example.wildcard.org",
                true,
            ),
            ("unknown-example.org", "example.org", false),
            ("unknown-example.org", "unknown-example.org", false),
        ];
        for (sni, host, misdirected) in cases {
            assert_eq!(
                shared.of(Some(sni)) != shared.of(Some(host)),
                misdirected,
                "SNI {sni}, host {host}"
            );
        }
        assert_eq!(shared.of(Some("example.org")), Some(0));
        assert_eq!(shared.of(Some("second-example.org")), Some(1));
        assert_eq!(shared.of(Some("a.b.wildcard.org")), Some(2));
        assert_eq!(shared.of(Some("fourth-example.wildcard.org")), Some(3));
        // As a name is for a host, whatever its case, with or without its root's dot.
        assert_eq!(shared.of(Some("Second-Example.ORG.")), Some(1));
        assert_eq!(shared.of(None), Some(0), "no name: the catch-all's");

        // Ingress's wildcard stands for one label; no catch-all, and what nothing covers,
        // and a client that asks for no name, are for none.
        let compiled = sharing(
            r#"{ hostnames: [{ name: a.example.com }] }, { hostnames: [{ name: b.example.com }, { name: "*.example.com", wildcard: one_label }] }"#,
        )
        .unwrap();
        let shared = shared_of(&compiled).unwrap();
        assert_eq!(shared.of(Some("a.example.com")), Some(0));
        assert_eq!(shared.of(Some("b.example.com")), Some(1));
        assert_eq!(shared.of(Some("c.example.com")), Some(1));
        assert_eq!(shared.of(Some("c.d.example.com")), None);
        assert_eq!(shared.of(Some("example.com")), None);
        assert_eq!(shared.of(None), None);
    }

    /// A port of one listener, or of none said, has nothing to tell apart: nothing is
    /// checked there, at no cost (03 §3).
    #[test]
    fn a_port_of_one_listener_tells_nothing_apart() {
        let compiled = sharing("").unwrap();
        assert!(shared_of(&compiled).is_none());
        let compiled =
            sharing(r#"{ hostnames: [{ name: a.example.com }, { name: "*" }] }"#).unwrap();
        assert!(shared_of(&compiled).is_none());
    }

    /// Each hostname is one listener's, written as a route's is, so that which listener a
    /// name is for is never a tie; each listener has one at least, and no more listeners
    /// share a port than a Gateway's 64 and Ingress's one (03 §3, 07 §1).
    #[test]
    fn listeners_sharing_a_port_have_hostnames_of_their_own() {
        let refused = |shared_by: &str| sharing(shared_by).unwrap_err();
        assert_eq!(
            refused(
                r#"{ hostnames: [{ name: a.example.com }] }, { hostnames: [{ name: A.example.com }] }"#
            ),
            [
                "listener `l`: hostname `A.example.com` is stated twice among the listeners sharing the port"
            ]
        );
        assert_eq!(
            refused(
                r#"{ hostnames: [{ name: "*" }, { name: "*" }] }, { hostnames: [{ name: a.example.com }] }"#
            ),
            ["listener `l`: hostname `*` is stated twice among the listeners sharing the port"]
        );
        // One wildcard, whatever its `*` stands for.
        assert_eq!(
            refused(
                r#"{ hostnames: [{ name: "*.example.com", wildcard: one_label }] }, { hostnames: [{ name: "*.example.com", wildcard: any_labels }] }"#
            ),
            [
                "listener `l`: hostname `*.example.com` is stated twice among the listeners sharing the port"
            ]
        );
        assert_eq!(
            refused(r#"{ hostnames: [] }, { hostnames: [{ name: a.example.com }] }"#),
            ["listener `l`: a listener sharing the port has no hostnames"]
        );
        assert_eq!(
            refused(
                r#"{ hostnames: [{ name: "*.example.com" }] }, { hostnames: [{ name: a.example.com }] }"#
            ),
            [
                "listener `l`: hostname `*.example.com` is a wildcard; `wildcard` must say `one_label` or `any_labels`"
            ]
        );
        assert_eq!(
            refused(r#"{ hostnames: [{ name: "a..example.com" }] }, { hostnames: [{ name: a.example.com }] }"#).len(),
            1
        );
    }

    /// Any number of listeners share a port, as a Gateway's ListenerSets may add them
    /// without end, each still told from every other.
    #[test]
    fn any_number_of_listeners_share_a_port() {
        let listeners: Vec<String> = (0..1000)
            .map(|at| format!("{{ hostnames: [{{ name: l{at}.example.com }}] }}"))
            .collect();
        let compiled = sharing(&listeners.join(", ")).unwrap();
        let shared = shared_of(&compiled).unwrap();
        for at in [0, 64, 65, 255, 256, 999] {
            assert_eq!(shared.of(Some(&format!("l{at}.example.com"))), Some(at));
        }
    }

    /// Certificates reach a data plane apart from the rest of its config, so no file a
    /// config is read from can carry one: the harness reads them from files of their own.
    #[test]
    fn a_config_file_cannot_carry_certificates() {
        let yaml =
            "listeners: {}\nroutes: []\nupstreams: {}\ncertificates: { a: { chain: C, key: K } }\n";
        assert!(serde_saphyr::from_str::<Config>(yaml).is_err());
        let yaml = r#"listeners: {}
routes: []
upstreams: { u: { load_balancer: p2c, endpoints: { listed: [] }, tls: { server_name: a.b, authorities: ["CA"], client_certificate: { chain: C, key: K } } } }
"#;
        assert!(serde_saphyr::from_str::<Config>(yaml).is_err());
    }

    /// An `https` listener may serve HTTP/3 as well, on the same port over UDP, and says so
    /// to its TCP clients for a day unless it gives a lifetime of its own; it asks clients
    /// for a Retry only when told to. No other listener may.
    #[test]
    fn http3_is_for_https_listeners() {
        let with = |listener: &str| {
            with_certificates(
                config(&format!(
                    "listeners: {{ l: {listener} }}
routes: []
upstreams: {{}}
"
                )),
                &["c"],
            )
        };
        let https = r#"address: "[::]:443", protocol: https, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate, tls: { certificates: [c], without_sni: c }"#;

        let compiled = compile(&with(&format!("{{ {https}, http3: {{}} }}"))).unwrap();
        assert_eq!(
            compiled.listeners[0].http3,
            Some(Http3 {
                alt_svc_max_age: 86_400,
                force_retry: false,
            })
        );
        let compiled = compile(&with(&format!(
            "{{ {https}, http3: {{ alt_svc_max_age: 60 }} }}"
        )))
        .unwrap();
        assert_eq!(compiled.listeners[0].http3.unwrap().alt_svc_max_age, 60);
        let compiled = compile(&with(&format!(
            "{{ {https}, http3: {{ force_retry: true }} }}"
        )))
        .unwrap();
        assert_eq!(
            compiled.listeners[0].http3,
            Some(Http3 {
                alt_svc_max_age: 86_400,
                force_retry: true,
            })
        );
        let compiled = compile(&with(&format!("{{ {https} }}"))).unwrap();
        assert_eq!(compiled.listeners[0].http3, None);

        let problems: Vec<String> = compile(&with(
            r#"{ address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate, http3: {} }"#,
        ))
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(problems, ["listener `l`: `http3` is for protocol `https`"]);
        let yaml = format!(
            "listeners: {{ l: {{ {https}, http3: {{ max_age: 60 }} }} }}
routes: []
upstreams: {{}}
"
        );
        assert!(serde_saphyr::from_str::<Config>(&yaml).is_err());
    }

    fn listener<'a>(compiled: &'a Compiled, name: &str) -> &'a CompiledListener {
        compiled.listeners.iter().find(|l| l.name == name).unwrap()
    }

    /// A `tcp` listener's connections all go to its one route; a `tls` listener's by the
    /// name asked for, the most specific hostname first and the first route among equals;
    /// an HTTP listener has neither.
    #[test]
    fn passthrough_listeners_route_by_listener_and_by_name() {
        let compiled = compile(&config(
            r#"
listeners:
  web: { address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
  db: { address: "[::]:5432", protocol: tcp, proxy_protocol: off, tunnel_idle_seconds: 90 }
  sni: { address: "[::]:8443", protocol: tls, proxy_protocol: off }
routes: []
tcp_routes:
  - { name: db, listeners: [db], backends: [{ upstream: postgres, weight: 1 }] }
tls_routes:
  - name: api
    listeners: [sni]
    hostnames: [{ name: api.example.com, falls_through: true }]
    backends: [{ upstream: api, weight: 1 }]
  - name: rest
    listeners: [sni]
    hostnames: [{ name: "*.example.com", wildcard: any_labels, falls_through: true }]
    backends: [{ upstream: api, weight: 1 }]
  - name: also-api
    listeners: [sni]
    hostnames: [{ name: api.example.com, falls_through: true }]
    backends: [{ upstream: postgres, weight: 1 }]
upstreams:
  api: { load_balancer: p2c, endpoints: { listed: ["10.0.0.2:443"] } }
  postgres: { load_balancer: p2c, endpoints: { listed: ["10.0.0.1:5432"] } }
"#,
        ))
        .unwrap();
        let Some(L4::Tcp(db)) = &listener(&compiled, "db").l4 else {
            panic!("db is a tcp listener");
        };
        assert_eq!(db.name, "db");
        assert_eq!(
            db.backends.pick(0),
            Some(Destination::Upstream(UpstreamId(1)))
        );
        let Some(L4::Tls(sni)) = &listener(&compiled, "sni").l4 else {
            panic!("sni is a tls listener");
        };
        let route = |name: &str| sni.route(name).map(|route| route.name.as_str());
        assert_eq!(route("api.example.com"), Some("api"));
        assert_eq!(route("www.example.com"), Some("rest"));
        assert_eq!(route("a.b.example.com"), Some("rest"));
        assert_eq!(route("example.com"), None);
        assert_eq!(route("elsewhere.test"), None);
        // Each with its place among the listener's routes, which are each there once.
        let at = |name: &str| {
            sni.route_at(name)
                .map(|(at, route)| (at, route.name.as_str()))
        };
        assert_eq!(at("api.example.com"), Some((0, "api")));
        assert_eq!(at("www.example.com"), Some((1, "rest")));
        // A connection's route as the passthrough path chooses it: a tcp listener's one
        // route whatever the ClientHello asks; a tls listener's by the name asked, and none
        // for a ClientHello that asks for no name.
        let l4 = |listener: &str, name: Option<&str>| {
            let l4 = compiled_listener_l4(&compiled, listener);
            l4.route(name).map(|(at, route)| (at, route.name.clone()))
        };
        assert_eq!(l4("db", None), Some((None, "db".to_owned())));
        assert_eq!(
            l4("db", Some("api.example.com")),
            Some((None, "db".to_owned()))
        );
        assert_eq!(
            l4("sni", Some("www.example.com")),
            Some((Some(1), "rest".to_owned()))
        );
        assert_eq!(l4("sni", Some("elsewhere.test")), None);
        assert_eq!(l4("sni", None), None);
        let names: Vec<&str> = sni
            .routes()
            .iter()
            .map(|route| route.name.as_str())
            .collect();
        assert_eq!(names, ["api", "rest", "also-api"]);
        let upstreams: Vec<UpstreamId> = db.backends.upstreams().collect();
        assert_eq!(upstreams, [UpstreamId(1)]);
        assert!(listener(&compiled, "web").l4.is_none());
        // A tunnel's idle bound, as said, or an hour.
        assert_eq!(
            listener(&compiled, "db").tunnel_idle,
            Duration::from_secs(90)
        );
        assert_eq!(
            listener(&compiled, "sni").tunnel_idle,
            Duration::from_secs(3_600)
        );
    }

    #[test]
    fn a_tls_listeners_routes_are_kept_as_matches_the_walk_ranks_as_the_router_does() {
        let (compiled, matches) = compile_with_matches(&config(
            r#"
listeners:
  sni: { address: "[::]:443", protocol: tls, proxy_protocol: off }
  db: { address: "[::]:5432", protocol: tcp, proxy_protocol: off }
routes: []
tcp_routes:
  - { name: db, listeners: [db], backends: [{ upstream: up, weight: 1 }] }
tls_routes:
  - { name: rest, listeners: [sni], hostnames: [{ name: "*.example.com", wildcard: any_labels, falls_through: true }], backends: [{ upstream: up, weight: 1 }] }
  - { name: api, listeners: [sni], hostnames: [{ name: api.example.com, falls_through: true }, { name: api.example.org, falls_through: true }], backends: [{ upstream: up, weight: 1 }] }
  - { name: kept, listeners: [sni], hostnames: [{ name: "*.example.org", wildcard: one_label, falls_through: false }], backends: [{ upstream: up, weight: 1 }] }
  - { name: also-api, listeners: [sni], hostnames: [{ name: api.example.com, falls_through: true }], backends: [{ upstream: up, weight: 1 }] }
upstreams:
  up: { load_balancer: p2c, endpoints: { listed: [] } }
"#,
        ))
        .unwrap();
        let kept = matches.sni_of("sni");
        let positions: Vec<usize> = kept.iter().map(|kept| kept.value).collect();
        assert_eq!(positions, [0, 1, 2, 3]);
        assert_eq!(kept[1].hosts.len(), 2);
        assert!(matches.sni_of("db").is_empty());
        assert!(matches.of("sni").is_empty());

        let Some(L4::Tls(router)) = &listener(&compiled, "sni").l4 else {
            panic!("sni is a tls listener");
        };
        let none = HeaderMap::new();
        for name in [
            "api.example.com",
            "API.Example.com",
            "www.example.com",
            "a.b.example.com",
            "api.example.org",
            "www.example.org",
            "a.b.example.org",
            "example.com",
            "elsewhere.test",
        ] {
            let asked = RequestParts {
                host: name,
                path: "/",
                query: "",
                method: &Method::GET,
                headers: &none,
            };
            let walked = edgerush_router::explain(kept, &[], &asked);
            assert_eq!(
                walked.chosen().map(|chosen| chosen.value),
                router.route_at(name).map(|(at, _)| at),
                "{name}"
            );
        }
    }

    fn compiled_listener_l4<'c>(compiled: &'c Compiled, name: &str) -> &'c L4 {
        listener(compiled, name).l4.as_ref().unwrap()
    }

    /// A listener's HTTP routes are known by their positions, as a rule's ID gives them, and
    /// each position by its route's name and rules; a route for two listeners is each's.
    #[test]
    fn a_listeners_http_routes_are_known_by_position_and_name() {
        let compiled = compile(&config(
            r#"
listeners:
  a: { address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
  b: { address: "[::]:81", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
  idle: { address: "[::]:82", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: first
    listeners: [a]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /one } }]
        forward: { backends: [{ upstream: one, weight: 1 }] }
      - matches: [{ path: { prefix: /two } }]
        forward: { backends: [{ upstream: two, weight: 1 }, { upstream: one, weight: 0 }] }
  - name: shared
    listeners: [b, a]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: two, weight: 1 }] }
upstreams:
  one: { load_balancer: p2c, endpoints: { listed: ["10.0.0.1:80"] } }
  two: { load_balancer: p2c, endpoints: { listed: ["10.0.0.2:80"] } }
"#,
        ))
        .unwrap();
        assert_eq!(listener(&compiled, "a").http_routes, [0, 1]);
        assert_eq!(listener(&compiled, "b").http_routes, [1]);
        assert!(listener(&compiled, "idle").http_routes.is_empty());
        assert_eq!(compiled.route_name(0), Some("first"));
        assert_eq!(compiled.route_name(1), Some("shared"));
        assert_eq!(compiled.route_name(2), None);
        assert_eq!(compiled.rules_of(0).len(), 2);
        assert!(compiled.rules_of(2).is_empty());
        // A backend with no share is no upstream of the rule's.
        let Outcome::Forward { backends, .. } = &compiled.rules_of(0)[1].outcome else {
            panic!("the rule forwards");
        };
        assert_eq!(backends.upstreams().collect::<Vec<_>>(), [UpstreamId(1)]);
    }

    /// An `https` listener among whose sharers one passes its connections through carries
    /// those whose SNI is for that one, by its TLS routes, and serves the rest: the most
    /// specific listener hostname decides, and a client that asks for no name is the
    /// catch-all's (17 §2). A TLS route can be for such a listener alone among the `https`
    /// ones, and a tunnel's idle bound with it; a TCP route never can.
    #[test]
    fn an_https_listener_carries_the_names_a_passing_sharer_is_for() {
        let api = "tls_routes: [{ name: api, listeners: [l], hostnames: [{ name: api.example.com, falls_through: true }], backends: [{ upstream: up, weight: 1 }] }]";
        let https = |shared_by: &str, extra: &str, routes: &str| {
            let yaml = format!(
                r#"
listeners:
  l: {{ address: "[::]:443", protocol: https, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate, tls: {{ certificates: [c], without_sni: c, shared_by: [{shared_by}] }}{extra} }}
routes: []
{routes}
upstreams: {{ up: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}
"#
            );
            compile(&with_certificates(config(&yaml), &["c"])).map_err(|errors| {
                errors
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<String>>()
            })
        };
        let passing = r#"{ hostnames: [{ name: "*.example.com", wildcard: any_labels }] }, { hostnames: [{ name: api.example.com }], passes_through: true }"#;
        let compiled = https(passing, ", tunnel_idle_seconds: 60", api).unwrap();
        let l = &compiled.listeners[0];
        assert!(l.sorts_by_hello());
        assert_eq!(l.tunnel_idle, Duration::from_secs(60));
        for (name, carried) in [
            (Some("api.example.com"), true),
            (Some("API.example.com."), true),
            (Some("www.example.com"), false),
            (Some("elsewhere.test"), false),
            (None, false),
        ] {
            assert_eq!(l.carries(name), carried, "{name:?}");
        }
        let routed =
            l.l4.as_ref()
                .and_then(|l4| l4.route(Some("api.example.com")));
        assert_eq!(routed.map(|(_, route)| route.name.as_str()), Some("api"));
        // The catch-all passed through, and with it a client that asks for no name, beside
        // a more specific name served.
        let catch_all = r#"{ hostnames: [{ name: www.example.com }] }, { hostnames: [{ name: "*" }], passes_through: true }"#;
        let compiled = https(catch_all, "", api).unwrap();
        let l = &compiled.listeners[0];
        for (name, carried) in [
            (Some("www.example.com"), false),
            (Some("api.example.com"), true),
            (Some("elsewhere.test"), true),
            (None, true),
        ] {
            assert_eq!(l.carries(name), carried, "{name:?}");
        }
        // One sharer alone, passing: its names carried, the rest served.
        let alone = "{ hostnames: [{ name: api.example.com }], passes_through: true }";
        let compiled = https(alone, "", api).unwrap();
        let l = &compiled.listeners[0];
        assert!(l.carries(Some("api.example.com")));
        assert!(!l.carries(Some("www.example.com")) && !l.carries(None));
        // Passing, with no TLS route: what it passes through is closed, as a `tls`
        // listener's is with none.
        let compiled = https(passing, "", "").unwrap();
        let l = &compiled.listeners[0];
        assert!(l.carries(Some("api.example.com")));
        assert!(
            l.l4.as_ref()
                .unwrap()
                .route(Some("api.example.com"))
                .is_none()
        );
        // None passing: neither a TLS route nor a tunnel's idle bound is for it, and
        // nothing is carried.
        let served =
            r#"{ hostnames: [{ name: "*" }] }, { hostnames: [{ name: api.example.com }] }"#;
        assert_eq!(
            https(served, ", tunnel_idle_seconds: 60", api)
                .err()
                .unwrap(),
            [
                "listener `l`: `tunnel_idle_seconds` is for protocols `tcp` and `tls`, and for an `https` listener that passes connections through",
                "route `api`: a TLS route can be for `https` listener `l` only where a listener sharing its port passes its connections through",
            ]
        );
        let compiled = https(served, "", "").unwrap();
        assert!(!compiled.listeners[0].sorts_by_hello());
        assert!(!compiled.listeners[0].carries(Some("api.example.com")));
        let tcp =
            "tcp_routes: [{ name: db, listeners: [l], backends: [{ upstream: up, weight: 1 }] }]";
        assert_eq!(
            https(passing, "", tcp).err().unwrap(),
            ["route `db`: a TCP route cannot be for listener `l`, which is `https`"]
        );
    }

    /// Protection counts requests: an HTTP route's upstream takes it, a TCP or TLS route's
    /// refuses it, and a stated bound is at least one, a queue's too. A Kubernetes
    /// upstream's pods, and its queue, are filed under its Service, any other's under its
    /// own name (25 §3, §5).
    #[test]
    fn protection_is_for_http_routes_and_files_pods_by_whose_they_are() {
        let upstreams = "upstreams:
  listed: { load_balancer: p2c, endpoints: { listed: [\"127.0.0.1:81\"] }, protection: { max_in_flight: 20, queue: { size: 100, timeout_ms: 2000 } } }
  found: { load_balancer: p2c, endpoints: { kubernetes: \"search.shop.svc.cluster.local:http\" }, protection: { max_in_flight: 3 } }
  plain: { load_balancer: p2c, endpoints: { listed: [] } }
";
        let http = r#"h: { address: "[::]:3", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }"#;
        let served = format!(
            "listeners: {{ {http} }}
routes:
  - {{ name: web, listeners: [h], hostnames: [{{ name: \"*\", falls_through: true }}], rules: [{{ matches: [{{ path: {{ prefix: / }} }}], forward: {{ backends: [{{ upstream: listed, weight: 1 }}, {{ upstream: found, weight: 1 }}] }} }}] }}
{upstreams}"
        );
        let compiled = compile(&config(&served)).unwrap();
        let protection = |name: &str| {
            compiled
                .upstreams()
                .iter()
                .find(|upstream| upstream.name == name)
                .unwrap()
                .protection
                .clone()
        };
        assert_eq!(
            protection("listed"),
            Some(CompiledProtection {
                max_in_flight: NonZeroU32::new(20).unwrap(),
                queue: Some(ProtectionQueue {
                    size: NonZeroU32::new(100).unwrap(),
                    timeout_ms: std::num::NonZeroU64::new(2000).unwrap(),
                }),
                pods_of: PodsOf::Upstream("listed".to_owned()),
            })
        );
        assert_eq!(
            protection("found"),
            Some(CompiledProtection {
                max_in_flight: NonZeroU32::new(3).unwrap(),
                queue: None,
                pods_of: PodsOf::Service {
                    namespace: "shop".to_owned(),
                    service: "search".to_owned(),
                },
            })
        );
        assert_eq!(protection("plain"), None);

        let refused = |listener: &str, routes: &str| -> Vec<String> {
            let yaml = format!(
                "listeners: {{ {listener} }}
routes: []
{routes}
{upstreams}"
            );
            compile(&config(&yaml))
                .err()
                .unwrap_or_default()
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            refused(
                r#"t: { address: "[::]:1", protocol: tcp, proxy_protocol: off }"#,
                "tcp_routes: [{ name: db, listeners: [t], backends: [{ upstream: listed, weight: 1 }] }]"
            ),
            [
                "route `db`, backends[0]: upstream `listed` is protected, which counts requests: a TCP or TLS route has none"
            ]
        );
        assert_eq!(
            refused(
                r#"s: { address: "[::]:2", protocol: tls, proxy_protocol: off }"#,
                "tls_routes: [{ name: db, listeners: [s], hostnames: [{ name: a.test, falls_through: true }], backends: [{ upstream: listed, weight: 1 }] }]"
            ),
            [
                "route `db`, backends[0]: upstream `listed` is protected, which counts requests: a TCP or TLS route has none"
            ]
        );
        let zero = "listeners: {}
routes: []
upstreams: { up: { load_balancer: p2c, endpoints: { listed: [] }, protection: { max_in_flight: 0 } } }
";
        assert!(serde_saphyr::from_str::<Config>(zero).is_err());
        for queue in [
            "{ size: 0, timeout_ms: 1 }",
            "{ size: 1, timeout_ms: 0 }",
            "{ size: 1 }",
        ] {
            let yaml = format!(
                "listeners: {{}}
routes: []
upstreams: {{ up: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, protection: {{ max_in_flight: 1, queue: {queue} }} }} }}
"
            );
            assert!(serde_saphyr::from_str::<Config>(&yaml).is_err(), "{queue}");
        }
    }

    /// A consistent hash is by one of three keys, for an HTTP route's upstream alone, and
    /// not beside slow start.
    #[test]
    fn a_consistent_hash_is_for_http_routes_and_names_its_key() {
        let compiled = |more: &str| -> Result<Option<HashKey>, Vec<String>> {
            let yaml = format!(
                "listeners: {{}}
routes: []
upstreams: {{ up: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, {more} }} }}
"
            );
            compile(&config(&yaml))
                .map(|compiled| compiled.upstreams()[0].consistent_hash.clone())
                .map_err(|errors| errors.iter().map(ToString::to_string).collect())
        };
        let by = |key: &str| compiled(&format!("consistent_hash: {key}"));
        assert_eq!(
            by("{ header: X-Tenant }"),
            Ok(Some(HashKey::Header(HeaderName::from_static("x-tenant"))))
        );
        assert_eq!(
            by("{ query_parameter: room id }"),
            Ok(Some(HashKey::QueryParameter("room id".to_owned())))
        );
        assert_eq!(by("client"), Ok(Some(HashKey::Client)));
        assert_eq!(by("null"), Ok(None));
        for name in ["", "a b", "x:y"] {
            assert_eq!(
                by(&format!("{{ header: \"{name}\" }}")),
                Err(vec![format!(
                    "upstream `up`: `consistent_hash.header` is `{name}`: not a header's name"
                )])
            );
        }
        assert_eq!(
            by("{ query_parameter: \"\" }"),
            Err(vec![
                "upstream `up`: `consistent_hash.query_parameter` is empty: the parameter's name"
                    .to_owned()
            ])
        );
        assert_eq!(
            compiled("consistent_hash: client, slow_start: { window_ms: 1000 }"),
            Err(vec![
                "upstream `up`: `consistent_hash` is not taken beside `slow_start`, which thins out a random draw"
                    .to_owned()
            ])
        );
        for (listener, routes) in [
            (
                r#"l: { address: "[::]:1", protocol: tcp, proxy_protocol: off }"#,
                "tcp_routes: [{ name: db, listeners: [l], backends: [{ upstream: up, weight: 1 }] }]",
            ),
            (
                r#"l: { address: "[::]:2", protocol: tls, proxy_protocol: off }"#,
                "tls_routes: [{ name: db, listeners: [l], hostnames: [{ name: a.test, falls_through: true }], backends: [{ upstream: up, weight: 1 }] }]",
            ),
        ] {
            let yaml = format!(
                "listeners: {{ {listener} }}
routes: []
{routes}
upstreams: {{ up: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, consistent_hash: client }} }}
"
            );
            let errors: Vec<String> = compile(&config(&yaml))
                .unwrap_err()
                .iter()
                .map(ToString::to_string)
                .collect();
            assert_eq!(
                errors,
                [
                    "route `db`, backends[0]: upstream `up` has a consistent hash, whose key is read from a request: a TCP or TLS route has none"
                ]
            );
        }
    }

    /// Session persistence goes by a cookie: an HTTP route's upstream takes it as stated, a
    /// TCP or TLS route's refuses it, and so is a name, path or age no cookie could have.
    #[test]
    fn session_persistence_is_for_http_routes_and_states_a_cookie() {
        let compiled = |persistence: &str| -> Result<Option<SessionPersistence>, Vec<String>> {
            let yaml = format!(
                "listeners: {{}}
routes: []
upstreams: {{ up: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, session_persistence: {persistence} }} }}
"
            );
            compile(&config(&yaml))
                .map(|compiled| compiled.upstreams()[0].session_persistence.clone())
                .map_err(|errors| errors.iter().map(ToString::to_string).collect())
        };
        assert_eq!(
            compiled("{ cookie: cart, path: /, max_age_seconds: 3600 }"),
            Ok(Some(SessionPersistence {
                cookie: "cart".to_owned(),
                path: "/".to_owned(),
                max_age_seconds: std::num::NonZeroU64::new(3600),
            }))
        );
        assert_eq!(
            compiled("{ cookie: __Host-cart, path: /shop }")
                .unwrap()
                .unwrap()
                .max_age_seconds,
            None
        );
        assert_eq!(compiled("null"), Ok(None));
        for name in ["", "a b", "a=b", "a;b", "a,b", "caf\u{e9}"] {
            assert_eq!(
                compiled(&format!("{{ cookie: \"{name}\", path: / }}")),
                Err(vec![format!(
                    "upstream `up`: `session_persistence.cookie` is `{name}`: not a cookie's name"
                )])
            );
        }
        for path in ["", "shop", "/a;b", "/a b", "/caf\u{e9}"] {
            assert_eq!(
                compiled(&format!("{{ cookie: cart, path: \"{path}\" }}")),
                Err(vec![format!(
                    "upstream `up`: `session_persistence.path` is `{path}`: a path from `/`, visible ASCII without `;`"
                )])
            );
        }
        let long = MOST_SECONDS + 1;
        let refused = compiled(&format!(
            "{{ cookie: cart, path: /, max_age_seconds: {long} }}"
        ))
        .unwrap_err();
        assert!(
            refused[0].contains("`session_persistence.max_age_seconds`"),
            "{refused:?}"
        );
        for missing in [
            "{ path: / }",
            "{ cookie: cart }",
            "{ cookie: cart, path: /, max_age_seconds: 0 }",
        ] {
            let yaml = format!(
                "listeners: {{}}
routes: []
upstreams: {{ up: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, session_persistence: {missing} }} }}
"
            );
            assert!(
                serde_saphyr::from_str::<Config>(&yaml).is_err(),
                "{missing}"
            );
        }

        for (listener, routes) in [
            (
                r#"l: { address: "[::]:1", protocol: tcp, proxy_protocol: off }"#,
                "tcp_routes: [{ name: db, listeners: [l], backends: [{ upstream: up, weight: 1 }] }]",
            ),
            (
                r#"l: { address: "[::]:2", protocol: tls, proxy_protocol: off }"#,
                "tls_routes: [{ name: db, listeners: [l], hostnames: [{ name: a.test, falls_through: true }], backends: [{ upstream: up, weight: 1 }] }]",
            ),
        ] {
            let yaml = format!(
                "listeners: {{ {listener} }}
routes: []
{routes}
upstreams: {{ up: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, session_persistence: {{ cookie: cart, path: / }} }} }}
"
            );
            let errors: Vec<String> = compile(&config(&yaml))
                .unwrap_err()
                .iter()
                .map(ToString::to_string)
                .collect();
            assert_eq!(
                errors,
                [
                    "route `db`, backends[0]: upstream `up` has session persistence, which goes by a cookie: a TCP or TLS route has none"
                ]
            );
        }
    }

    /// A route goes only to listeners of its kind, a `tcp` listener has exactly one, a
    /// passthrough listener presents no certificate, and a passthrough route has 1 to 16
    /// backends that take plain bytes and a name no other route has.
    #[test]
    fn passthrough_routes_are_held_to_their_listeners_and_backends() {
        let refused = |listeners: &str, routes: &str| -> Vec<String> {
            let yaml = format!(
                "listeners: {{ {listeners} }}\n{routes}\nupstreams: {{ up: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }}, h2: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, protocol: http2 }} }}\n"
            );
            compile(&config(&yaml))
                .err()
                .unwrap_or_default()
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        let tcp = r#"t: { address: "[::]:1", protocol: tcp, proxy_protocol: off }"#;
        let tls = r#"s: { address: "[::]:2", protocol: tls, proxy_protocol: off }"#;
        let http = r#"h: { address: "[::]:3", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }"#;
        let tcp_route = |name: &str, listeners: &str, backends: &str| {
            format!("{{ name: {name}, listeners: [{listeners}], backends: [{backends}] }}")
        };
        let tls_route = |name: &str, listeners: &str, hostnames: &str| {
            format!(
                "{{ name: {name}, listeners: [{listeners}], hostnames: [{hostnames}], backends: [{{ upstream: up, weight: 1 }}] }}"
            )
        };
        let up = "{ upstream: up, weight: 1 }";
        let a_test = "{ name: a.test, falls_through: true }";

        assert_eq!(
            refused(tcp, "routes: []"),
            ["listener `t`: a `tcp` listener needs exactly one TCP route; it has 0"]
        );
        assert_eq!(
            refused(
                tcp,
                &format!(
                    "routes: []\ntcp_routes: [{}, {}]",
                    tcp_route("a", "t", up),
                    tcp_route("b", "t", up)
                )
            ),
            ["listener `t`: a `tcp` listener needs exactly one TCP route; it has 2"]
        );
        assert_eq!(
            refused(
                &format!("{tcp}, {tls}"),
                &format!("routes: []\ntcp_routes: [{}]", tcp_route("a", "t, s", up))
            ),
            ["route `a`: a TCP route cannot be for listener `s`, which is `tls`"]
        );
        assert_eq!(
            refused(
                &format!("{tls}, {http}"),
                &format!("routes: []\ntls_routes: [{}]", tls_route("a", "h", a_test))
            ),
            ["route `a`: a TLS route cannot be for listener `h`, which is `http`"]
        );
        assert_eq!(
            refused(
                tcp,
                &format!(
                    "routes:\n  - {{ name: web, listeners: [t], hostnames: [{{ name: \"*\", falls_through: true }}], rules: [{{ matches: [{{ path: {{ prefix: / }} }}], forward: {{ backends: [{up}] }} }}] }}\ntcp_routes: [{}]",
                    tcp_route("a", "t", up)
                )
            ),
            ["route `web`: a HTTP route cannot be for listener `t`, which is `tcp`"]
        );
        assert_eq!(
            refused(
                tls,
                &format!("routes: []\ntls_routes: [{}]", tls_route("a", "s", ""))
            ),
            ["route `a`: no hostnames; every host is the name `*`"]
        );
        assert_eq!(
            refused(
                tcp,
                &format!("routes: []\ntcp_routes: [{}]", tcp_route("a", "t", ""))
            ),
            ["route `a`: no backends"]
        );
        let seventeen = vec![up; 17].join(", ");
        assert_eq!(
            refused(
                tcp,
                &format!(
                    "routes: []\ntcp_routes: [{}]",
                    tcp_route("a", "t", &seventeen)
                )
            ),
            ["route `a`: a TCP, TLS or UDP route has at most 16 backends"]
        );
        assert_eq!(
            refused(
                tcp,
                &format!(
                    "routes: []\ntcp_routes: [{}]",
                    tcp_route("a", "t", "{ upstream: h2, weight: 1 }")
                )
            ),
            [
                "route `a`, backends[0]: upstream `h2` is spoken to in HTTP/2 or over TLS, which a TCP or TLS route does not do"
            ]
        );
        assert_eq!(
            refused(
                r#"t: { address: "[::]:1", protocol: tcp, proxy_protocol: off, tls: { certificates: [c], without_sni: c } }"#,
                &format!("routes: []\ntcp_routes: [{}]", tcp_route("a", "t", up))
            ),
            ["listener `t`: `tls` is for protocol `https`"]
        );
        assert_eq!(
            refused(
                &format!("{tcp}, {tls}"),
                &format!(
                    "routes: []\ntcp_routes: [{}]\ntls_routes: [{}]",
                    tcp_route("a", "t", up),
                    tls_route("a", "s", a_test)
                )
            ),
            ["route `a`: another route has the same name"]
        );
        // An idle bound for tunnels only a passthrough listener has, and never of nothing.
        assert_eq!(
            refused(
                &format!(
                    r#"{http}, w: {{ address: "[::]:4", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate, tunnel_idle_seconds: 60 }}"#
                ),
                "routes: []"
            ),
            [
                "listener `w`: `tunnel_idle_seconds` is for protocols `tcp` and `tls`, and for an `https` listener that passes connections through"
            ]
        );
        assert_eq!(
            refused(
                r#"t: { address: "[::]:1", protocol: tcp, proxy_protocol: off, tunnel_idle_seconds: 0 }"#,
                &format!("routes: []\ntcp_routes: [{}]", tcp_route("a", "t", up))
            ),
            ["listener `t`: `tunnel_idle_seconds` must be at least 1"]
        );
    }

    /// The listeners and upstreams of the UDP tests, beside what each test adds.
    const UDP_UPSTREAMS: &str = "upstreams: { dns: { load_balancer: p2c, endpoints: { listed: [] }, protocol: udp }, plain: { load_balancer: p2c, endpoints: { listed: [] } }, h2: { load_balancer: p2c, endpoints: { listed: [] }, protocol: http2 } }";

    /// What compiling `listeners` and `routes`, over [`UDP_UPSTREAMS`], refuses.
    fn udp_refused(listeners: &str, routes: &str) -> Vec<String> {
        let yaml = format!("listeners: {{ {listeners} }}\n{routes}\n{UDP_UPSTREAMS}\n");
        compile(&config(&yaml))
            .err()
            .unwrap_or_default()
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// A `udp` listener's sessions all go to its one route, and end after a minute idle
    /// unless it says otherwise; one no route serves keeps its port and has no route; no
    /// listener of another kind has a UDP route, and none of a `udp` listener's is carried
    /// as a TCP connection.
    #[test]
    fn a_udp_listener_takes_its_one_route_its_idle_bound_and_its_answers() {
        let compiled = compile(&config(&format!(
            r#"
listeners:
  dns: {{ address: "[::]:53", protocol: udp }}
  syslog: {{ address: "[::]:514", protocol: udp, session_idle_seconds: 300, session_answers: 2 }}
  quiet: {{ address: "[::]:9", protocol: udp }}
  db: {{ address: "[::]:5432", protocol: tcp, proxy_protocol: off }}
routes: []
tcp_routes: [{{ name: db, listeners: [db], backends: [{{ upstream: plain, weight: 1 }}] }}]
udp_routes:
  - {{ name: dns, listeners: [dns, syslog], backends: [{{ upstream: dns, weight: 3 }}, {{ invalid: gone, weight: 1 }}] }}
{UDP_UPSTREAMS}
"#
        )))
        .unwrap();
        let dns = listener(&compiled, "dns");
        assert_eq!(dns.protocol, Protocol::Udp);
        let route = dns.udp.as_ref().unwrap();
        assert_eq!(route.name, "dns");
        assert_eq!(route.backends.upstreams().count(), 1);
        assert_eq!(route.backends.reason(0), Some("gone"));
        assert_eq!(dns.session_idle, Duration::from_secs(60));
        assert_eq!(dns.session_answers, None);
        assert!(dns.l4.is_none());
        assert!(dns.http_routes.is_empty());
        assert!(!dns.carries(None));
        assert!(!dns.sorts_by_hello());
        let syslog = listener(&compiled, "syslog");
        assert_eq!(syslog.udp.as_ref().unwrap().name, "dns");
        assert_eq!(syslog.session_idle, Duration::from_secs(300));
        assert_eq!(syslog.session_answers, NonZeroU32::new(2));
        assert!(listener(&compiled, "quiet").udp.is_none());
        assert!(listener(&compiled, "db").udp.is_none());
    }

    /// A `udp` listener's sockets are apart from those over TCP, so it may have the address
    /// of an `http`, `https`, `tcp` or `tls` listener; never that of another `udp` listener,
    /// nor that of an `https` listener's HTTP/3, whose UDP socket it is.
    #[test]
    fn a_udp_listener_shares_an_address_only_with_listeners_over_tcp() {
        let http = r#"web: { address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }"#;
        let https = |http3: &str| {
            format!(
                r#"secure: {{ address: "[::]:443", protocol: https, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate, tls: {{ certificates: [], without_sni: none }}{http3} }}"#
            )
        };
        let tcp = r#"db: { address: "[::]:53", protocol: tcp, proxy_protocol: off }"#;
        let tls = r#"sni: { address: "[::]:853", protocol: tls, proxy_protocol: off }"#;
        let udp = |name: &str, port: u16| {
            format!(r#"{name}: {{ address: "[::]:{port}", protocol: udp }}"#)
        };
        let tcp_route = "tcp_routes: [{ name: db, listeners: [db], backends: [{ upstream: plain, weight: 1 }] }]";
        let beside = [
            http.to_owned(),
            https(""),
            tcp.to_owned(),
            tls.to_owned(),
            udp("u80", 80),
            udp("u443", 443),
            udp("u53", 53),
            udp("u853", 853),
        ]
        .join(", ");
        assert_eq!(
            udp_refused(&beside, &format!("routes: []\n{tcp_route}")),
            Vec::<String>::new()
        );
        // HTTP/3 on another port leaves the UDP listener its own.
        let elsewhere = [https(", http3: {}"), udp("u8443", 8443)].join(", ");
        assert_eq!(udp_refused(&elsewhere, "routes: []"), Vec::<String>::new());
        assert_eq!(
            udp_refused(&[udp("a", 53), udp("b", 53)].join(", "), "routes: []"),
            ["listener `b`: address [::]:53 is already taken by listener `a`"]
        );
        // Whichever comes first by name.
        for name in ["a", "z"] {
            assert_eq!(
                udp_refused(
                    &[https(", http3: {}"), udp(name, 443)].join(", "),
                    "routes: []"
                ),
                [format!(
                    "listener `{name}`: address [::]:443 is already taken over UDP by listener `secure`'s HTTP/3"
                )]
            );
        }
    }

    /// A `udp` listener takes no TLS, HTTP/3, tunnel bound, forwarding, request ID or PROXY
    /// protocol, which are for listeners over TCP; its session bound is at least a second,
    /// its sessions' answers at least one, and no other listener has either. It may keep an
    /// access log.
    #[test]
    fn a_udp_listener_takes_only_what_applies_to_datagrams() {
        let udp = |extra: &str| format!(r#"u: {{ address: "[::]:53", protocol: udp{extra} }}"#);
        let alone = |extra: &str| udp_refused(&udp(extra), "routes: []");
        assert_eq!(alone(", access_log: stdout"), Vec::<String>::new());
        for (extra, refused) in [
            (
                ", tls: { certificates: [], without_sni: none }",
                "`tls` is for protocol `https`",
            ),
            (", http3: {}", "`http3` is for protocol `https`"),
            (
                ", tunnel_idle_seconds: 60",
                "`tunnel_idle_seconds` is for protocols `tcp` and `tls`, and for an `https` listener that passes connections through",
            ),
            (
                ", forwarding: { trusted_proxies: [], trusted_only_headers: [] }",
                "`forwarding` is for protocols `http` and `https`",
            ),
            (
                ", request_id: generate",
                "`request_id` is for protocols `http` and `https`",
            ),
            (
                ", forward_client_certificate: true",
                "`forward_client_certificate` is for protocols `http` and `https`",
            ),
            (
                ", proxy_protocol: off",
                "`proxy_protocol` is for listeners over TCP; a `udp` listener reads none",
            ),
            (
                ", proxy_protocol: { senders: [10.0.0.0/8] }",
                "`proxy_protocol` is for listeners over TCP; a `udp` listener reads none",
            ),
            (
                ", session_idle_seconds: 0",
                "`session_idle_seconds` must be at least 1",
            ),
            (
                ", session_answers: 0",
                "`session_answers` must be at least 1",
            ),
        ] {
            assert_eq!(
                alone(extra),
                [format!("listener `u`: {refused}")],
                "{extra}"
            );
        }
        assert_eq!(alone(", session_idle_seconds: 1"), Vec::<String>::new());
        assert_eq!(alone(", session_answers: 1"), Vec::<String>::new());
        let http = r#"web: { address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate, session_idle_seconds: 60, session_answers: 1 }"#;
        let tcp = r#"db: { address: "[::]:5432", protocol: tcp, proxy_protocol: off, session_idle_seconds: 60, session_answers: 1 }"#;
        assert_eq!(
            udp_refused(
                &format!("{http}, {tcp}"),
                "routes: []\ntcp_routes: [{ name: db, listeners: [db], backends: [{ upstream: plain, weight: 1 }] }]"
            ),
            [
                "listener `db`: `session_idle_seconds` is for protocol `udp`",
                "listener `db`: `session_answers` is for protocol `udp`",
                "listener `web`: `session_idle_seconds` is for protocol `udp`",
                "listener `web`: `session_answers` is for protocol `udp`",
            ]
        );
        // Still a listener over TCP that leaves it out is refused.
        assert_eq!(
            udp_refused(
                r#"db: { address: "[::]:5432", protocol: tcp }"#,
                "routes: []\ntcp_routes: [{ name: db, listeners: [db], backends: [{ upstream: plain, weight: 1 }] }]"
            ),
            [
                "listener `db`: every listener over TCP needs `proxy_protocol`: `off`, or `{ senders: [...] }`"
            ]
        );
    }

    /// A UDP route goes only to `udp` listeners, at most one to each, and no other kind of
    /// route goes to one; it has 1 to 16 backends, each an upstream spoken to over UDP. Its
    /// name is no other route's.
    #[test]
    fn udp_routes_are_held_to_their_listeners_and_backends() {
        let udp = r#"u: { address: "[::]:53", protocol: udp }"#;
        let tcp = r#"t: { address: "[::]:1", protocol: tcp, proxy_protocol: off }"#;
        let tls = r#"s: { address: "[::]:2", protocol: tls, proxy_protocol: off }"#;
        let http = r#"h: { address: "[::]:3", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }"#;
        let route = |name: &str, listeners: &str, backends: &str| {
            format!("{{ name: {name}, listeners: [{listeners}], backends: [{backends}] }}")
        };
        let dns = "{ upstream: dns, weight: 1 }";
        let plain = "{ upstream: plain, weight: 1 }";
        let udp_routes =
            |routes: &[String]| format!("routes: []\nudp_routes: [{}]", routes.join(", "));
        let refused =
            |listeners: &str, routes: &[String]| udp_refused(listeners, &udp_routes(routes));

        assert_eq!(
            refused(udp, &[route("a", "u", dns), route("b", "u", dns)]),
            ["listener `u`: a `udp` listener has at most one UDP route; it has 2"]
        );
        assert_eq!(
            refused(&format!("{udp}, {tcp}"), &[route("a", "u, t", dns)]),
            [
                "listener `t`: a `tcp` listener needs exactly one TCP route; it has 0",
                "route `a`: a UDP route cannot be for listener `t`, which is `tcp`",
            ]
        );
        assert_eq!(
            refused(&format!("{udp}, {http}"), &[route("a", "h", dns)]),
            ["route `a`: a UDP route cannot be for listener `h`, which is `http`"]
        );
        assert_eq!(
            refused(udp, &[route("a", "", dns)]),
            ["route `a`: no listeners"]
        );
        assert_eq!(
            refused(udp, &[route("a", "v", dns)]),
            ["route `a`: there is no listener `v`"]
        );
        assert_eq!(
            refused(udp, &[route("a", "u, u", dns)]),
            ["route `a`: listener `u` is listed twice"]
        );
        assert_eq!(
            refused(udp, &[route("a", "u", "")]),
            ["route `a`: no backends"]
        );
        assert_eq!(
            refused(udp, &[route("a", "u", &vec![dns; 17].join(", "))]),
            ["route `a`: a TCP, TLS or UDP route has at most 16 backends"]
        );
        assert_eq!(
            refused(udp, &[route("a", "u", "{ upstream: nowhere, weight: 1 }")]),
            ["route `a`, backends[0]: there is no upstream `nowhere`"]
        );
        assert_eq!(
            refused(
                udp,
                &[route(
                    "a",
                    "u",
                    "{ upstream: dns, weight: 1 }, { upstream: plain, weight: 1 }, { upstream: h2, weight: 1 }"
                )]
            ),
            [
                "route `a`, backends[1]: upstream `plain` is not spoken to over UDP (`protocol: udp`), which a UDP route's backends are",
                "route `a`, backends[2]: upstream `h2` is not spoken to over UDP (`protocol: udp`), which a UDP route's backends are",
            ]
        );
        // No other kind of route is for a `udp` listener.
        assert_eq!(
            udp_refused(
                udp,
                &format!("routes: []\ntcp_routes: [{}]", route("a", "u", plain))
            ),
            ["route `a`: a TCP route cannot be for listener `u`, which is `udp`"]
        );
        assert_eq!(
            udp_refused(
                udp,
                "routes: []\ntls_routes: [{ name: a, listeners: [u], hostnames: [{ name: a.test, falls_through: true }], backends: [{ upstream: plain, weight: 1 }] }]"
            ),
            ["route `a`: a TLS route cannot be for listener `u`, which is `udp`"]
        );
        assert_eq!(
            udp_refused(
                udp,
                "routes:\n  - { name: web, listeners: [u], hostnames: [{ name: \"*\", falls_through: true }], rules: [{ matches: [{ path: { prefix: / } }], forward: { backends: [{ upstream: plain, weight: 1 }] } }] }"
            ),
            ["route `web`: a HTTP route cannot be for listener `u`, which is `udp`"]
        );
        // One name among every kind of route.
        assert_eq!(
            udp_refused(
                &format!("{udp}, {tls}"),
                &format!(
                    "routes: []\ntls_routes: [{{ name: a, listeners: [s], hostnames: [{{ name: a.test, falls_through: true }}], backends: [{plain}] }}]\nudp_routes: [{}]",
                    route("a", "u", dns)
                )
            ),
            ["route `a`: another route has the same name"]
        );
    }

    /// An upstream spoken to over UDP takes datagrams as they come: no TLS, probe or PROXY
    /// protocol header, nor HTTP/2's keepalive; and it is a UDP route's backend alone,
    /// never an HTTP route's backend or mirror, nor a TCP or TLS route's.
    #[test]
    fn an_upstream_spoken_to_over_udp_is_a_udp_routes_alone() {
        let refused = |extra: &str| {
            let yaml = format!(
                "listeners: {{}}\nroutes: []\nupstreams: {{ dns: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, protocol: udp{extra} }} }}\n"
            );
            compile(&config(&yaml))
                .err()
                .unwrap_or_default()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            refused(", slow_start: { window_ms: 1000 }"),
            Vec::<String>::new()
        );
        assert_eq!(
            refused(
                ", health_check: { interval_seconds: 5, timeout_seconds: 1, healthy_threshold: 1, unhealthy_threshold: 1, port: 8081, probe: { http: { path: /healthz } } }"
            ),
            Vec::<String>::new()
        );
        for (extra, refused_as) in [
            (
                ", tls: { server_name: dns.test, authorities: [CA] }",
                "`tls` is not for protocol `udp`, whose datagrams are sent as they come",
            ),
            (
                ", health_check: { interval_seconds: 5, timeout_seconds: 1, healthy_threshold: 1, unhealthy_threshold: 1, probe: tcp }",
                "`health_check` of an upstream spoken to over UDP needs a `port`: a probe is over TCP",
            ),
            (
                ", proxy_protocol: v2",
                "`proxy_protocol` is not for protocol `udp`, whose datagrams are sent as they come",
            ),
            (
                ", protection: { max_in_flight: 20 }",
                "`protection` is not for protocol `udp`, whose datagrams are sent as they come",
            ),
            (
                ", session_persistence: { cookie: cart, path: / }",
                "`session_persistence` is not for protocol `udp`, whose datagrams are sent as they come",
            ),
            (
                ", consistent_hash: client",
                "`consistent_hash` is not for protocol `udp`, whose datagrams are sent as they come",
            ),
            (
                ", keepalive: { interval_seconds: 300, timeout_seconds: 20, without_calls: false }",
                "`keepalive` is for an upstream spoken to in HTTP/2",
            ),
        ] {
            assert_eq!(
                refused(extra),
                [format!("upstream `dns`: {refused_as}")],
                "{extra}"
            );
        }

        let http = r#"h: { address: "[::]:3", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }"#;
        let tcp = r#"t: { address: "[::]:1", protocol: tcp, proxy_protocol: off }"#;
        let tls = r#"s: { address: "[::]:2", protocol: tls, proxy_protocol: off }"#;
        let over_udp = "is spoken to over UDP, which only a UDP route's backends are";
        assert_eq!(
            udp_refused(
                http,
                "routes:\n  - { name: web, listeners: [h], hostnames: [{ name: \"*\", falls_through: true }], rules: [{ matches: [{ path: { prefix: / } }], filters: [{ type: request_mirror, upstream: dns, fraction: { numerator: 1, denominator: 1 } }], forward: { backends: [{ upstream: plain, weight: 1 }, { upstream: dns, weight: 1 }] } }] }"
            ),
            [
                format!("route `web`, rules[0], forward.backends[1]: upstream `dns` {over_udp}"),
                format!("route `web`, rules[0], filters[0]: upstream `dns` {over_udp}"),
            ]
        );
        assert_eq!(
            udp_refused(
                tcp,
                "routes: []\ntcp_routes: [{ name: db, listeners: [t], backends: [{ upstream: dns, weight: 1 }] }]"
            ),
            [format!(
                "route `db`, backends[0]: upstream `dns` {over_udp}"
            )]
        );
        assert_eq!(
            udp_refused(
                tls,
                "routes: []\ntls_routes: [{ name: api, listeners: [s], hostnames: [{ name: a.test, falls_through: true }], backends: [{ upstream: dns, weight: 1 }] }]"
            ),
            [format!(
                "route `api`, backends[0]: upstream `dns` {over_udp}"
            )]
        );
    }

    /// An HTTP listener always says whom it trusts to name a client and which headers only
    /// they may send, a passthrough listener never; the ranges and names are read as they
    /// are compiled, and what does not read is refused with its listener.
    #[test]
    fn an_http_listener_says_what_it_tells_upstreams_of_a_client() {
        let refused = |listener: &str| -> Vec<String> {
            let yaml = format!("listeners: {{ l: {listener} }}\nroutes: []\nupstreams: {{}}\n");
            compile(&config(&yaml))
                .err()
                .unwrap_or_default()
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            refused(
                r#"{ address: "[::]:80", protocol: http, proxy_protocol: off, request_id: generate }"#
            ),
            ["listener `l`: protocols `http` and `https` need `forwarding`"]
        );
        assert_eq!(
            refused(
                r#"{ address: "[::]:80", protocol: tcp, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] } }"#
            ),
            [
                "listener `l`: `forwarding` is for protocols `http` and `https`",
                "listener `l`: a `tcp` listener needs exactly one TCP route; it has 0",
            ]
        );
        // Both lists are written out, empty or not.
        assert!(
            serde_saphyr::from_str::<Config>(
                "listeners: { l: { address: \"[::]:80\", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [] } } }\nroutes: []\nupstreams: {}\n"
            )
            .is_err()
        );
        assert_eq!(
            refused(
                r#"{ address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: ["10.1.2.3/8"], trusted_only_headers: [] }, request_id: generate }"#
            ),
            [
                "listener `l`: `forwarding`: `10.1.2.3/8` has bits set past its prefix; the range is `10.0.0.0/8`"
            ]
        );
        assert_eq!(
            refused(
                r#"{ address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: ["Host"] }, request_id: generate }"#
            ),
            [
                "listener `l`: `forwarding`: `Host` takes in `host`, which the gateway needs to read the request"
            ]
        );

        let compiled = compile(&config(
            r#"listeners: { l: { address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: ["10.0.0.0/8"], trusted_only_headers: [Forwarded, "X-Forwarded-*"] }, request_id: generate } }
routes: []
upstreams: {}
"#,
        ))
        .unwrap();
        let forwarding = &listener(&compiled, "l").forwarding;
        assert!(
            forwarding
                .trusted_proxies
                .trusts("10.1.0.5".parse().unwrap())
        );
        assert!(
            !forwarding
                .trusted_proxies
                .trusts("192.0.2.1".parse().unwrap())
        );
        assert_eq!(
            forwarding.trusted_only_headers.written(),
            ["forwarded", "x-forwarded-*"]
        );
    }

    /// Every listener says whether it reads a PROXY protocol header, `off` included, and a
    /// listener that reads one names at least one sender, each a range written as a trusted
    /// proxy's is (20 §2).
    #[test]
    fn every_listener_says_whether_it_reads_a_proxy_header() {
        const HTTP: &str = r#"address: "[::]:80", protocol: http, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate"#;
        let refused = |listener: &str| -> Vec<String> {
            let yaml =
                format!("listeners: {{ l: {{ {listener} }} }}\nroutes: []\nupstreams: {{}}\n");
            compile(&config(&yaml))
                .err()
                .unwrap_or_default()
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            refused(HTTP),
            [
                "listener `l`: every listener over TCP needs `proxy_protocol`: `off`, or `{ senders: [...] }`"
            ]
        );
        assert_eq!(
            refused(&format!("{HTTP}, proxy_protocol: {{ senders: [] }}")),
            ["listener `l`: `proxy_protocol.senders` is empty: at least one range, or `off`"]
        );
        assert_eq!(
            refused(&format!(
                r#"{HTTP}, proxy_protocol: {{ senders: ["10.1.2.3/8"] }}"#
            )),
            [
                "listener `l`: `proxy_protocol.senders`: `10.1.2.3/8` has bits set past its prefix; the range is `10.0.0.0/8`"
            ]
        );
        // One spelling: `off` or the senders, nothing else.
        for other in [
            "on",
            "true",
            "{ senders: [], off: true }",
            "{ trusted: [\"10.0.0.0/8\"] }",
        ] {
            let yaml = format!(
                "listeners: {{ l: {{ {HTTP}, proxy_protocol: {other} }} }}\nroutes: []\nupstreams: {{}}\n"
            );
            assert!(serde_saphyr::from_str::<Config>(&yaml).is_err(), "{other}");
        }

        let compiled = compile(&config(&format!(
            r#"listeners:
  l: {{ {HTTP}, proxy_protocol: {{ senders: ["10.0.0.0/16", "2001:db8::/32"] }} }}
  off: {{ address: "[::]:81", protocol: tcp, proxy_protocol: off }}
routes: []
tcp_routes: [{{ name: db, listeners: [off], backends: [{{ upstream: up, weight: 1 }}] }}]
upstreams: {{ up: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}
"#
        )))
        .unwrap();
        let senders = listener(&compiled, "l").proxy_senders.as_ref().unwrap();
        assert!(senders.trusts("10.0.255.1".parse().unwrap()));
        assert!(senders.trusts("::ffff:10.0.0.1".parse().unwrap()));
        assert!(senders.trusts("2001:db8::7".parse().unwrap()));
        assert!(!senders.trusts("10.1.0.1".parse().unwrap()));
        assert!(listener(&compiled, "off").proxy_senders.is_none());
    }

    /// An upstream may say it is sent a PROXY header, in either version, and is then for TCP
    /// and TLS routes only: an HTTP route's backend or mirror cannot be one (20 §2).
    #[test]
    fn an_upstream_sent_a_proxy_header_is_for_tunnels_only() {
        let compile_with = |routes: &str| {
            let yaml = format!(
                r#"listeners:
  h: {{ address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
  t: {{ address: "[::]:81", protocol: tcp, proxy_protocol: off }}
{routes}
tcp_routes: [{{ name: db, listeners: [t], backends: [{{ upstream: one, weight: 1 }}] }}]
upstreams:
  one: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, proxy_protocol: v1 }}
  two: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, proxy_protocol: v2 }}
  plain: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }}
"#
            );
            compile(&config(&yaml))
        };
        let compiled = compile_with("routes: []").unwrap();
        let version = |name: &str| {
            compiled
                .upstreams
                .iter()
                .find(|upstream| upstream.name == name)
                .unwrap()
                .proxy_protocol
        };
        assert_eq!(version("one"), Some(ProxyProtocolVersion::V1));
        assert_eq!(version("two"), Some(ProxyProtocolVersion::V2));
        assert_eq!(version("plain"), None);

        let problems: Vec<String> = compile_with(
            r#"routes:
  - name: web
    listeners: [h]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: / } }]
        filters: [{ type: request_mirror, upstream: two, fraction: { numerator: 1, denominator: 1 } }]
        forward: { backends: [{ upstream: plain, weight: 1 }, { upstream: one, weight: 1 }] }"#,
        )
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            problems,
            [
                "route `web`, rules[0], forward.backends[1]: upstream `one` is sent a PROXY protocol header, which only TCP and TLS routes send",
                "route `web`, rules[0], filters[0]: upstream `two` is sent a PROXY protocol header, which only TCP and TLS routes send",
            ]
        );
        let yaml = "listeners: {}\nroutes: []\nupstreams: { u: { load_balancer: p2c, endpoints: { listed: [] }, proxy_protocol: v3 } }\n";
        assert!(serde_saphyr::from_str::<Config>(yaml).is_err());
    }

    /// An HTTP probe can never pass against a TLS route's backends, which speak TLS; against
    /// a TCP route's, which may be HTTP servers, it may (20 §2).
    #[test]
    fn an_http_probe_of_a_tls_routes_backends_is_refused() {
        let compile_with = |route: &str| {
            let yaml = format!(
                r#"listeners:
  t: {{ address: "[::]:81", protocol: tcp, proxy_protocol: off }}
  s: {{ address: "[::]:82", protocol: tls, proxy_protocol: off }}
routes: []
tcp_routes: [{{ name: db, listeners: [t], backends: [{{ upstream: http, weight: 1 }}] }}]
tls_routes: [{{ name: api, listeners: [s], hostnames: [{{ name: a.test, falls_through: true }}], backends: [{route}] }}]
upstreams:
  http: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, health_check: {{ interval_seconds: 5, timeout_seconds: 1, healthy_threshold: 1, unhealthy_threshold: 1, probe: {{ http: {{ path: / }} }} }} }}
  apart: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, health_check: {{ interval_seconds: 5, timeout_seconds: 1, healthy_threshold: 1, unhealthy_threshold: 1, port: 8081, probe: {{ http: {{ path: / }} }} }} }}
  quiet: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }}
"#
            );
            compile(&config(&yaml))
        };
        assert!(compile_with("{ upstream: quiet, weight: 1 }").is_ok());
        assert!(compile_with("{ upstream: apart, weight: 1 }").is_ok());
        // A TCP probe is what such an upstream may have.
        let tcp_probed = compile(&config(
            r#"listeners: {}
routes: []
upstreams:
  db: { load_balancer: p2c, endpoints: { listed: [] }, health_check: { interval_seconds: 5, timeout_seconds: 1, healthy_threshold: 1, unhealthy_threshold: 1, probe: tcp } }
"#,
        ))
        .unwrap();
        assert_eq!(
            tcp_probed.upstreams[0]
                .health_check
                .as_ref()
                .map(|check| &check.probe),
            Some(&Probe::Tcp)
        );
        let problems: Vec<String> =
            compile_with("{ upstream: quiet, weight: 1 }, { upstream: http, weight: 1 }")
                .unwrap_err()
                .iter()
                .map(ToString::to_string)
                .collect();
        assert_eq!(
            problems,
            [
                "route `api`, backends[1]: upstream `http` is reached by a TLS route, whose backends speak TLS: an HTTP probe in the clear can never pass, but on a `port` of its own"
            ]
        );
    }

    /// An HTTP listener always says what it does with `X-Request-ID`, a passthrough listener
    /// never; there are two things it can do, spelled out.
    #[test]
    fn an_http_listener_says_what_it_does_with_request_ids() {
        const FORWARDING: &str = "forwarding: { trusted_proxies: [], trusted_only_headers: [] }";
        let refused = |listener: &str| -> Vec<String> {
            let yaml = format!("listeners: {{ l: {listener} }}\nroutes: []\nupstreams: {{}}\n");
            compile(&config(&yaml))
                .err()
                .unwrap_or_default()
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            refused(&format!(
                r#"{{ address: "[::]:80", protocol: http, proxy_protocol: off, {FORWARDING} }}"#
            )),
            ["listener `l`: protocols `http` and `https` need `request_id`"]
        );
        assert_eq!(
            refused(
                r#"{ address: "[::]:80", protocol: tcp, proxy_protocol: off, request_id: pass }"#
            ),
            [
                "listener `l`: `request_id` is for protocols `http` and `https`",
                "listener `l`: a `tcp` listener needs exactly one TCP route; it has 0",
            ]
        );
        for unknown in ["on", "true", "Generate", "keep"] {
            assert!(
                serde_saphyr::from_str::<Config>(&format!(
                    "listeners: {{ l: {{ address: \"[::]:80\", protocol: http, proxy_protocol: off, {FORWARDING}, request_id: {unknown} }} }}\nroutes: []\nupstreams: {{}}\n"
                ))
                .is_err(),
                "{unknown}"
            );
        }

        for (written, meant) in [("generate", RequestId::Generate), ("pass", RequestId::Pass)] {
            let compiled = compile(&config(&format!(
                "listeners: {{ l: {{ address: \"[::]:80\", protocol: http, proxy_protocol: off, {FORWARDING}, request_id: {written} }} }}\nroutes: []\nupstreams: {{}}\n"
            )))
            .unwrap();
            assert_eq!(listener(&compiled, "l").request_id, meant, "{written}");
        }
    }

    /// A listener that carries requests may ignore the parameters on a path's segments;
    /// one that says nothing matches them, as one that says `match` does, and no other
    /// listener may say (03 §11 in the docs).
    #[test]
    fn only_an_http_listener_says_what_it_makes_of_path_parameters() {
        use edgerush_router::PathParameters::{Ignore, Match};
        const HTTP: &str = r#"address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: pass"#;
        let compiled = |more: &str| {
            compile(&config(&format!(
                "listeners: {{ l: {{ {HTTP}{more} }} }}
routes: []
upstreams: {{}}
"
            )))
            .unwrap()
        };
        assert_eq!(listener(&compiled(""), "l").path_parameters, Match);
        assert_eq!(
            listener(&compiled(", path_parameters: match"), "l").path_parameters,
            Match
        );
        assert_eq!(
            listener(&compiled(", path_parameters: ignore"), "l").path_parameters,
            Ignore
        );
        // Said or not, `match` is written as nothing: a config reads back as it was.
        let written = serde_saphyr::to_string(&config(&format!(
            "listeners: {{ l: {{ {HTTP}, path_parameters: match }} }}
routes: []
upstreams: {{}}
"
        )))
        .unwrap();
        assert!(!written.contains("path_parameters"), "{written}");
        let refused = compile(&config(
            "listeners: { l: { address: \"[::]:80\", protocol: tcp, proxy_protocol: off, path_parameters: ignore } }
routes: []
upstreams: {}
",
        ))
        .err()
        .unwrap_or_default()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
        assert_eq!(
            refused,
            [
                "listener `l`: `path_parameters` is for protocols `http` and `https`",
                "listener `l`: a `tcp` listener needs exactly one TCP route; it has 0",
            ]
        );
        // Saying `match` is saying nothing, on any listener.
        assert!(
            compile(&config(
                "listeners: { l: { address: \"[::]:80\", protocol: tcp, proxy_protocol: off, path_parameters: match } }
routes: []
tcp_routes: [{ name: t, listeners: [l], backends: [{ upstream: u, weight: 1 }] }]
upstreams: { u: { load_balancer: p2c, endpoints: { listed: [\"10.0.0.1:1\"] } } }
",
            ))
            .is_ok()
        );
    }

    /// Only a listener that carries requests may forward its clients' certificates, and
    /// one that says nothing forwards none.
    #[test]
    fn only_an_http_listener_forwards_client_certificates() {
        const HTTP: &str = r#"address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: pass"#;
        let compiled = |more: &str| {
            compile(&config(&format!(
                "listeners: {{ l: {{ {HTTP}{more} }} }}\nroutes: []\nupstreams: {{}}\n"
            )))
            .unwrap()
        };
        assert!(!listener(&compiled(""), "l").forward_client_certificate);
        assert!(
            listener(&compiled(", forward_client_certificate: true"), "l")
                .forward_client_certificate
        );
        let refused = compile(&config(
            "listeners: { l: { address: \"[::]:80\", protocol: tcp, proxy_protocol: off, forward_client_certificate: true } }\nroutes: []\nupstreams: {}\n",
        ))
        .err()
        .unwrap_or_default()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
        assert_eq!(
            refused,
            [
                "listener `l`: `forward_client_certificate` is for protocols `http` and `https`",
                "listener `l`: a `tcp` listener needs exactly one TCP route; it has 0",
            ]
        );
    }

    /// A listener of any protocol may say where its access log goes, stdout or a file, and
    /// one that says nothing logs nothing; a file is named by a path that is not empty
    /// (08 §2, 21 §2 in the docs).
    #[test]
    fn a_listener_may_say_where_its_access_log_goes() {
        let compiled = |web: &str, db: &str| {
            compile(&config(&format!(
                r#"
listeners:
  web: {{ address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate{web} }}
  db: {{ address: "[::]:5432", protocol: tcp, proxy_protocol: off{db} }}
routes: []
tcp_routes:
  - {{ name: db, listeners: [db], backends: [{{ upstream: postgres, weight: 1 }}] }}
upstreams:
  postgres: {{ load_balancer: p2c, endpoints: {{ listed: ["10.0.0.1:5432"] }} }}
"#
            )))
        };
        let silent = compiled("", "").unwrap();
        assert_eq!(listener(&silent, "web").access_log, None);
        assert_eq!(listener(&silent, "db").access_log, None);

        let logging = compiled(
            ", access_log: stdout",
            ", access_log: { file: /var/log/edgerush/db.log }",
        )
        .unwrap();
        assert_eq!(
            listener(&logging, "web").access_log,
            Some(AccessLog::Stdout)
        );
        assert_eq!(
            listener(&logging, "db").access_log,
            Some(AccessLog::File(PathBuf::from("/var/log/edgerush/db.log")))
        );

        let problems: Vec<String> = compiled(r#", access_log: { file: "" }"#, "")
            .err()
            .unwrap_or_default()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            problems,
            ["listener `web`: `access_log` names a file by an empty path"]
        );

        for unknown in [
            "on",
            "true",
            "stderr",
            "Stdout",
            "{ file: }",
            "{ path: a.log }",
        ] {
            assert!(
                serde_saphyr::from_str::<Config>(&format!(
                    "listeners: {{ l: {{ address: \"[::]:80\", protocol: tcp, proxy_protocol: off, access_log: {unknown} }} }}\nroutes: []\nupstreams: {{}}\n"
                ))
                .is_err(),
                "{unknown}"
            );
        }
    }

    /// TLS to an upstream names the server it expects and trusts at least one authority to
    /// vouch for it; the server's name is a host name, nothing more.
    #[test]
    fn tls_to_an_upstream_names_its_server_and_whom_to_trust() {
        let with = |tls: &str| {
            config(&format!(
                "listeners: {{}}\nroutes: []\nupstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, tls: {tls} }} }}\n"
            ))
        };
        let compiled = compile(&with(
            r#"{ server_name: backend.internal, authorities: ["CA"] }"#,
        ))
        .unwrap();
        let tls = compiled.upstreams[0].tls.as_ref().unwrap();
        assert_eq!(tls.server_name, "backend.internal");
        assert_eq!(*tls.authorities, ["CA"]);

        let problems = |tls: &str| -> Vec<String> {
            compile(&with(tls))
                .unwrap_err()
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        for none in [
            r#"{ server_name: backend.internal, authorities: [] }"#,
            "{ server_name: backend.internal }",
        ] {
            assert_eq!(
                problems(none),
                ["upstream `u`: `tls` needs an authority to trust"],
                "{none}"
            );
        }
        for name in [
            "\"\"",
            "\"backend.internal:443\"",
            "\"a b\"",
            "\"*.internal\"",
        ] {
            assert_eq!(
                problems(&format!(
                    r#"{{ server_name: {name}, authorities: ["CA"] }}"#
                )),
                [format!(
                    "upstream `u`: server name `{}` is not a host name",
                    name.trim_matches('"')
                )]
            );
        }
        // The server's name is said.
        let yaml = "listeners: {}\nroutes: []\nupstreams: { u: { load_balancer: p2c, endpoints: { listed: [] }, tls: { authorities: [CA] } } }\n";
        assert!(serde_saphyr::from_str::<Config>(yaml).is_err());
    }

    /// How long an upstream's sessions may be resumed is carried as said: unsaid is no
    /// bound of the data plane's own, 0 never resumes. It is the upstream's, not part of
    /// its TLS: a config that changes it alone has the same TLS, so that its endpoints, and
    /// their connections, stay the same destinations.
    #[test]
    fn an_upstreams_resumption_bound_is_carried_as_said() {
        let compiled = |said: &str| {
            let yaml = format!(
                "listeners: {{}}\nroutes: []\nupstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, tls: {{ server_name: backend.internal, authorities: [CA]{said} }} }} }}\n"
            );
            compile(&config(&yaml)).unwrap().upstreams[0].clone()
        };
        let unsaid = compiled("");
        assert_eq!(unsaid.resume_for, None);
        assert_eq!(
            compiled(", resume_for_seconds: 0").resume_for,
            Some(Duration::ZERO)
        );
        let hour = compiled(", resume_for_seconds: 3600");
        assert_eq!(hour.resume_for, Some(Duration::from_secs(3600)));
        assert_eq!(unsaid.tls, hour.tls, "the same TLS");
    }

    /// An upstream's TLS may trust the system's authorities in place of its own, those the
    /// config carries once for all such upstreams; never both, and never where the config
    /// carries none.
    #[test]
    fn an_upstream_may_trust_the_systems_authorities() {
        let with = |system: &str, tls: &str| {
            config(&format!(
                "listeners: {{}}\nroutes: []\nupstreams: {{ a: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, tls: {tls} }}, b: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, tls: {{ server_name: b.internal, well_known_authorities: system }} }}, c: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, tls: {{ server_name: c.internal, authorities: [OWN] }} }} }}\nsystem_authorities: {system}\n"
            ))
        };
        let compiled = compile(&with(
            "[ROOT1, ROOT2]",
            "{ server_name: a.internal, well_known_authorities: system }",
        ))
        .unwrap();
        let authorities = |at: usize| &compiled.upstreams[at].tls.as_ref().unwrap().authorities;
        assert_eq!(**authorities(0), ["ROOT1", "ROOT2"]);
        assert!(Arc::ptr_eq(authorities(0), authorities(1)), "one copy");
        assert_eq!(**authorities(2), ["OWN"]);

        let problems = |system: &str, tls: &str| -> Vec<String> {
            compile(&with(system, tls))
                .unwrap_err()
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            problems(
                "[ROOT]",
                "{ server_name: a.internal, authorities: [OWN], well_known_authorities: system }"
            ),
            ["upstream `a`: `tls` names `authorities` and `well_known_authorities` both"]
        );
        assert_eq!(
            problems(
                "[]",
                "{ server_name: a.internal, well_known_authorities: system }"
            ),
            [
                "upstream `a`: `tls` trusts the system's authorities, and the config carries none",
                "upstream `b`: `tls` trusts the system's authorities, and the config carries none",
            ]
        );
        let unknown = "listeners: {}\nroutes: []\nupstreams: { u: { load_balancer: p2c, endpoints: { listed: [] }, tls: { server_name: u.internal, well_known_authorities: web } } }\nsystem_authorities: [ROOT]\n";
        assert!(serde_saphyr::from_str::<Config>(unknown).is_err());
    }

    /// The names an upstream's certificate is checked for in place of its server name are
    /// DNS names, a wildcard of one whole leftmost label among them, or URIs of a scheme;
    /// each that is neither is said.
    #[test]
    fn an_upstreams_verified_names_are_dns_names_or_uris() {
        let with = |names: &str| {
            config(&format!(
                "listeners: {{}}\nroutes: []\nupstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, tls: {{ server_name: sni.internal, verified_names: {names}, authorities: [\"CA\"] }} }} }}\n"
            ))
        };
        let compiled = compile(&with(
            r#"[{ dns: backend.internal }, { dns: "*.zone.internal" }, { uri: "spiffe://cluster/ns/shop/sa/web" }]"#,
        ))
        .unwrap();
        let tls = compiled.upstreams[0].tls.as_ref().unwrap();
        assert_eq!(
            tls.verified_names,
            [
                VerifiedName::Dns("backend.internal".to_owned()),
                VerifiedName::Dns("*.zone.internal".to_owned()),
                VerifiedName::Uri("spiffe://cluster/ns/shop/sa/web".to_owned()),
            ]
        );
        assert!(
            compile(&with("[]")).unwrap().upstreams[0]
                .tls
                .as_ref()
                .unwrap()
                .verified_names
                .is_empty()
        );
        let problems = |names: &str| -> Vec<String> {
            compile(&with(names))
                .unwrap_err()
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        for dns in [
            "\"\"",
            "\"*.internal\"",
            "\"a.*.internal\"",
            "\"f*.zone.internal\"",
            "\"10.0.0.1\"",
            "\"a b\"",
        ] {
            assert_eq!(
                problems(&format!("[{{ dns: {dns} }}]")),
                [format!(
                    "upstream `u`: verified name `{}` is neither a host name nor a wildcard of one",
                    dns.trim_matches('"')
                )]
            );
        }
        for uri in [
            "\"\"",
            "\"spiffe\"",
            "\"spiffe:\"",
            "\"1x://a\"",
            "\"spiffe://a b\"",
            "\"://a\"",
        ] {
            assert_eq!(
                problems(&format!("[{{ uri: {uri} }}]")),
                [format!(
                    "upstream `u`: verified URI `{}` is not a URI of a scheme",
                    uri.trim_matches('"')
                )]
            );
        }
    }

    /// A match states its path or its gRPC method: one of them, and not both.
    #[test]
    fn a_match_says_its_path_or_its_grpc_method() {
        let with = |matching: &str| {
            let yaml = format!(
                r#"
listeners: {{ web: {{ address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }} }}
routes:
  - name: r
    listeners: [web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules: [{{ matches: [{matching}], forward: {{ backends: [{{ upstream: u, weight: 1 }}] }} }}]
upstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}
"#
            );
            compile(&config(&yaml))
                .map(|_| ())
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        assert!(with("{ path: { prefix: / } }").is_ok());
        assert!(with("{ grpc: { service: pkg.Svc } }").is_ok());
        let problem = |matching: &str| with(matching).unwrap_err()[0].clone();
        assert!(
            problem("{ method: GET }")
                .ends_with("a match needs `path` or `grpc`; any path is `{ prefix: / }`")
        );
        assert!(
            problem("{ path: { prefix: / }, grpc: { service: pkg.Svc } }")
                .ends_with("a match has `path` or `grpc`, not both")
        );
        for bad in [
            "{ grpc: {} }",
            "{ grpc: { service: \"pkg/Svc\" } }",
            "{ grpc: { service: \"pkg..Svc\" } }",
            "{ grpc: { method: \"1Do\" } }",
            "{ grpc: { method: \"Do.It\" } }",
            "{ grpc: { service: \"pkg.Svc\", method: \"Do it\" } }",
        ] {
            assert!(
                problem(bad).contains("are not names a call could have"),
                "{bad}"
            );
        }
    }

    /// A gRPC method match is the path the call would have: both names as that path, a
    /// service alone as its methods, a method alone in any service. Precedence follows
    /// from it as GRPCRoute has it: service before method, exact before either.
    #[test]
    fn a_grpc_method_matches_as_the_path_its_calls_have() {
        let compiled = compile(&config(
            r#"
listeners: { web: { address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate } }
routes:
  - name: r
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ grpc: { method: Do } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
      - matches: [{ grpc: { service: pkg.Svc } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
      - matches: [{ grpc: { service: pkg.Svc, method: Do } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
upstreams: { u: { load_balancer: p2c, endpoints: { listed: [] } } }
"#,
        ))
        .unwrap();
        let rule = |target: &str| route(&compiled, "a.test", target).map(|(_, rule)| rule);
        // Listed least specific first: which wins is precedence's doing, not the order's.
        assert_eq!(rule("/pkg.Svc/Do"), Some(2));
        assert_eq!(rule("/pkg.Svc/Other"), Some(1));
        assert_eq!(rule("/other.Svc/Do"), Some(0));
        assert_eq!(rule("/other.Svc/Other"), None);
        assert_eq!(rule("/pkg.SvcX/Other"), None);
    }

    /// GRPCRoute ranks the characters of a matching service before those of a matching
    /// method, so a service alone outranks a method alone for a call both serve (07 §1),
    /// whichever is listed first (review A02-01).
    #[test]
    fn a_service_only_grpc_match_outranks_a_method_only_one() {
        for (method_rule, service_rule) in [(0, 1), (1, 0)] {
            let mut rules = [String::new(), String::new()];
            rules[method_rule] = "      - matches: [{ grpc: { method: Do } }]\n        forward: { backends: [{ upstream: u, weight: 1 }] }\n".to_owned();
            rules[service_rule] = "      - matches: [{ grpc: { service: pkg.Svc } }]\n        forward: { backends: [{ upstream: u, weight: 1 }] }\n".to_owned();
            let yaml = format!(
                r#"
listeners: {{ web: {{ address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }} }}
routes:
  - name: r
    listeners: [web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules:
{}{}upstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}
"#,
                rules[0], rules[1]
            );
            let compiled = compile(&config(&yaml)).unwrap();
            let rule = |target: &str| route(&compiled, "a.test", target).map(|(_, rule)| rule);
            assert_eq!(
                rule("/pkg.Svc/Do"),
                Some(service_rule),
                "method-only listed {method_rule}, service-only {service_rule}"
            );
            assert_eq!(rule("/other.Svc/Do"), Some(method_rule));
        }
    }

    /// A bound in seconds is added to a clock where it is used (a tunnel's idle deadline, a
    /// health check's next probe, a keepalive's next PING), which one far larger than any
    /// real bound would overflow: up to 99,999 hours, the most a Gateway API duration says,
    /// is taken, and a second more refused, naming the field, so that a config that compiles
    /// runs (review A02-03, C33).
    #[test]
    fn a_bound_in_seconds_is_at_most_99999_hours() {
        let most = MOST_SECONDS;
        assert_eq!(most, 359_996_400);
        let tunnel = |seconds: u64| {
            format!(
                "listeners: {{ db: {{ address: \"[::]:5432\", protocol: tcp, proxy_protocol: off, tunnel_idle_seconds: {seconds} }} }}\nroutes: []\ntcp_routes: [{{ name: pg, listeners: [db], backends: [{{ upstream: u, weight: 1 }}] }}]\nupstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}\n"
            )
        };
        let session = |seconds: u64| {
            format!(
                "listeners: {{ dns: {{ address: \"[::]:53\", protocol: udp, session_idle_seconds: {seconds} }} }}\nroutes: []\nupstreams: {{}}\n"
            )
        };
        let health = |interval: u64, timeout: u64| {
            format!(
                "listeners: {{}}\nroutes: []\nupstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, health_check: {{ interval_seconds: {interval}, timeout_seconds: {timeout}, healthy_threshold: 1, unhealthy_threshold: 1, probe: tcp }} }} }}\n"
            )
        };
        let keepalive = |interval: u64, timeout: u64| {
            format!(
                "listeners: {{}}\nroutes: []\nupstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, protocol: http2, keepalive: {{ interval_seconds: {interval}, timeout_seconds: {timeout}, without_calls: false }} }} }}\n"
            )
        };
        let resume = |seconds: u64| {
            format!(
                "listeners: {{}}\nroutes: []\nupstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }}, tls: {{ server_name: backend.internal, authorities: [CA], resume_for_seconds: {seconds} }} }} }}\n"
            )
        };
        let refused = |yaml: &str| {
            compile(&config(yaml))
                .err()
                .map(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        for yaml in [
            tunnel(most),
            session(most),
            health(most, most),
            keepalive(most, most),
            resume(most),
        ] {
            assert_eq!(refused(&yaml), None, "{yaml}");
        }
        for (yaml, field) in [
            (tunnel(most + 1), "tunnel_idle_seconds"),
            (tunnel(u64::MAX), "tunnel_idle_seconds"),
            (session(most + 1), "session_idle_seconds"),
            (session(u64::MAX), "session_idle_seconds"),
            (health(most + 1, 1), "health_check.interval_seconds"),
            (health(u64::MAX, 1), "health_check.interval_seconds"),
            (health(most, most + 1), "health_check.timeout_seconds"),
            (keepalive(most + 1, 1), "keepalive.interval_seconds"),
            (keepalive(u64::MAX, 1), "keepalive.interval_seconds"),
            (keepalive(300, most + 1), "keepalive.timeout_seconds"),
            (resume(most + 1), "tls.resume_for_seconds"),
            (resume(u64::MAX), "tls.resume_for_seconds"),
        ] {
            let errors = refused(&yaml).unwrap_or_default();
            assert!(
                errors.len() == 1
                    && errors[0].contains(&format!("`{field}` is "))
                    && errors[0].ends_with("at most 359996400, 99,999 hours"),
                "{field}: {errors:?}"
            );
        }
    }

    /// PINGs are for HTTP/2 upstreams, and no more often than gRPC servers take unless the
    /// backend is said to take more.
    #[test]
    fn keepalive_is_for_http2_upstreams_and_no_more_often_than_they_take() {
        let with = |upstream: &str| {
            let yaml = format!("listeners: {{}}\nroutes: []\nupstreams: {{ u: {upstream} }}\n");
            compile(&config(&yaml))
                .map(|compiled| compiled.upstreams[0].keepalive)
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        let ok = with("{ load_balancer: p2c, endpoints: { listed: [] }, protocol: http2, keepalive: { interval_seconds: 300, timeout_seconds: 20, without_calls: false } }")
            .unwrap()
            .unwrap();
        assert_eq!(ok.interval_seconds, 300);
        assert!(with("{ load_balancer: p2c, endpoints: { listed: [] }, protocol: http2, keepalive: { interval_seconds: 10, timeout_seconds: 5, without_calls: true, backend_allows_short_intervals: true } }").is_ok());
        let problem = |upstream: &str| with(upstream).unwrap_err()[0].clone();
        assert!(problem("{ load_balancer: p2c, endpoints: { listed: [] }, keepalive: { interval_seconds: 300, timeout_seconds: 20, without_calls: false } }")
            .ends_with("`keepalive` is for an upstream spoken to in HTTP/2"));
        assert!(problem("{ load_balancer: p2c, endpoints: { listed: [] }, protocol: http2, keepalive: { interval_seconds: 60, timeout_seconds: 20, without_calls: false } }")
            .contains("more often than the 300 s gRPC servers take"));
        assert!(problem("{ load_balancer: p2c, endpoints: { listed: [] }, protocol: http2, keepalive: { interval_seconds: 0, timeout_seconds: 20, without_calls: false, backend_allows_short_intervals: true } }")
            .ends_with("needs an interval and a timeout of at least a second"));
    }

    /// An upstream always says how its endpoints are chosen, and says it one way.
    #[test]
    fn an_upstream_states_its_load_balancer() {
        let parsed = |upstream: &str| {
            let yaml = format!("listeners: {{}}\nroutes: []\nupstreams: {{ u: {upstream} }}\n");
            serde_saphyr::from_str::<Config>(&yaml)
        };
        let balancer = |upstream: &str| {
            compile(&parsed(upstream).unwrap()).unwrap().upstreams[0].load_balancer
        };
        assert_eq!(
            balancer("{ load_balancer: p2c, endpoints: { listed: [] } }"),
            LoadBalancer::P2c
        );
        assert_eq!(
            balancer("{ load_balancer: round_robin, endpoints: { listed: [] } }"),
            LoadBalancer::RoundRobin
        );
        // None is not "whatever the data plane likes": the control plane says which.
        assert!(parsed("{ endpoints: { listed: [] } }").is_err());
        // Random is no longer a choice, and least-request is spelled `p2c`.
        assert!(parsed("{ load_balancer: random, endpoints: { listed: [] } }").is_err());
        assert!(parsed("{ load_balancer: least_request, endpoints: { listed: [] } }").is_err());
    }

    /// An upstream lists each endpoint once: a repeated address would be a second, hidden
    /// way of weighting it, which endpoints do not have (03 §6), and a destination is known
    /// by its upstream and address across a reload. The same address in two upstreams, or
    /// two ports of one host, are different endpoints.
    #[test]
    fn an_upstream_lists_each_endpoint_once() {
        let with = |upstreams: &str| {
            let yaml = format!("listeners: {{}}\nroutes: []\nupstreams: {upstreams}\n");
            compile(&config(&yaml))
                .map(|compiled| compiled.upstreams.len())
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        let refused = with(
            r#"{ u: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000", "127.0.0.1:9001", "127.0.0.1:9000"] } } }"#,
        )
        .unwrap_err();
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            refused[0].ends_with("endpoint 127.0.0.1:9000 is listed twice"),
            "{refused:?}"
        );
        assert_eq!(
            with(
                r#"{ u: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000", "127.0.0.1:9001"] } }, v: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000"] } } }"#
            ),
            Ok(2)
        );
    }

    /// An upstream says where its endpoints come from, and a bare list says nothing of
    /// that: it is refused rather than read as listed.
    #[test]
    fn an_upstream_says_where_its_endpoints_come_from() {
        let parsed = |upstream: &str| {
            let yaml = format!(
                "listeners: {{}}
routes: []
upstreams: {{ u: {upstream} }}
"
            );
            serde_saphyr::from_str::<Config>(&yaml)
        };
        assert!(parsed(r#"{ load_balancer: p2c, endpoints: ["127.0.0.1:9000"] }"#).is_err());
        assert!(
            parsed(r#"{ load_balancer: p2c, endpoints: { listed: [], kubernetes: "web.shop.svc.cluster.local:http" } }"#)
                .is_err()
        );
        assert!(parsed("{ load_balancer: p2c, endpoints: {} }").is_err());
    }

    /// Endpoints from Kubernetes compile to the Service and port they are followed
    /// through, with none listed; a name that is not a Service's is refused, saying why.
    #[test]
    fn the_data_planes_own_service_is_a_services_name_without_a_port() {
        let with = |data_plane: &str| {
            compile(&config(&format!(
                "listeners: {{}}\nroutes: []\nupstreams: {{}}\ndata_plane: {data_plane}\n"
            )))
            .map(|compiled| compiled.data_plane().own_service.clone())
            .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        assert_eq!(with("{}"), Ok(None));
        assert_eq!(
            with("{ own_service: edgerush.edge.svc.cluster.local }"),
            Ok(Some(ServiceName {
                service: "edgerush".to_owned(),
                namespace: "edge".to_owned(),
                cluster_domain: "cluster.local".to_owned(),
            }))
        );
        let refused =
            with(r#"{ own_service: "edgerush.edge.svc.cluster.local:http" }"#).unwrap_err();
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            refused[0].starts_with("the data plane: `own_service`: not a Service's name"),
            "{refused:?}"
        );
    }

    #[test]
    fn endpoints_from_kubernetes_name_a_service_and_its_port() {
        let with = |endpoints: &str| {
            let yaml = format!(
                "listeners: {{}}\nroutes: []\nupstreams: {{ u: {{ load_balancer: p2c, endpoints: {endpoints} }} }}\n"
            );
            compile(&config(&yaml))
                .map(|compiled| {
                    let upstream = &compiled.upstreams[0];
                    (upstream.endpoints.clone(), upstream.discovery.clone())
                })
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        assert_eq!(
            with(r#"{ kubernetes: "web.shop.svc.cluster.local:http" }"#),
            Ok((
                Vec::new(),
                Some(KubernetesService {
                    service: "web".to_owned(),
                    namespace: "shop".to_owned(),
                    cluster_domain: "cluster.local".to_owned(),
                    port: crate::ServicePort::Named("http".to_owned()),
                })
            ))
        );
        assert_eq!(
            with(r#"{ listed: ["127.0.0.1:9000"] }"#),
            Ok((vec!["127.0.0.1:9000".parse().unwrap()], None))
        );
        let refused = with(r#"{ kubernetes: "web.shop:http" }"#).unwrap_err();
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            refused[0].contains("`endpoints.kubernetes`: not a Service's name"),
            "{refused:?}"
        );
        let resolved = |endpoints: &str| {
            let yaml = format!(
                "listeners: {{}}\nroutes: []\nupstreams: {{ u: {{ load_balancer: p2c, endpoints: {endpoints} }} }}\n"
            );
            compile(&config(&yaml))
                .map(|compiled| {
                    let upstream = &compiled.upstreams[0];
                    (
                        upstream.endpoints.clone(),
                        upstream.discovery.clone(),
                        upstream.dns.clone(),
                    )
                })
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        assert_eq!(
            resolved(r#"{ dns: "Web.Shop.svc.cluster.local.:80" }"#),
            Ok((
                Vec::new(),
                None,
                Some(DnsName::parse("web.shop.svc.cluster.local:80").unwrap())
            ))
        );
        let refused = resolved(r#"{ dns: "192.0.2.1:80" }"#).unwrap_err();
        assert_eq!(
            refused,
            [
                "upstream `u`: `endpoints.dns`: `192.0.2.1` is an address, which `listed` holds, not a name"
            ]
        );
    }

    /// A backend names an upstream or is invalid, saying why, one and not both; an invalid
    /// one is an HTTP rule's alone, a connection having no status to be answered with.
    #[test]
    fn a_backend_is_an_upstream_or_invalid() {
        let with = |backends: &str| {
            let yaml = format!(
                "listeners: {{ web: {{ address: \"[::]:8080\", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }} }}
routes:
  - {{ name: r, listeners: [web], hostnames: [{{ name: \"*\", falls_through: true }}], rules: [{{ matches: [{{ path: {{ prefix: / }} }}], forward: {{ backends: {backends} }} }}] }}
upstreams: {{ up: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}
"
            );
            compile(&config(&yaml))
                .map(|_| ())
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        assert_eq!(
            with(
                r#"[{ upstream: up, weight: 1 }, { invalid: "Service shop/gone does not exist", weight: 1 }]"#
            ),
            Ok(())
        );
        let refused = |backends: &str| with(backends).unwrap_err().join("; ");
        assert!(
            refused("[{ weight: 1 }]").ends_with("a backend names an `upstream` or is `invalid`")
        );
        assert!(
            refused(r#"[{ upstream: up, invalid: "gone", weight: 1 }]"#)
                .ends_with("a backend names an `upstream` or is `invalid`, not both")
        );
        assert!(
            refused(r#"[{ invalid: "", weight: 1 }]"#)
                .ends_with("an `invalid` backend says why it is invalid")
        );
        let tunnel =
            "listeners: { db: { address: \"[::]:5432\", protocol: tcp, proxy_protocol: off } }
routes: []
tcp_routes: [{ name: t, listeners: [db], backends: [{ invalid: gone, weight: 1 }] }]
upstreams: {}
";
        // A tunnel's invalid backend refuses its share of connections, by closing them.
        let compiled = compile(&config(tunnel)).unwrap();
        let Some(L4::Tcp(route)) = compiled.listeners[0].l4.as_ref() else {
            panic!("a tcp listener's route");
        };
        assert_eq!(route.backends.pick(0), Some(Destination::Invalid(0)));
        assert_eq!(route.backends.reason(0), Some("gone"));
    }

    /// Slow start states its window, of at least a millisecond; left out, there is none.
    #[test]
    fn slow_start_states_a_window_of_at_least_a_millisecond() {
        let with = |upstream: &str| {
            let yaml = format!("listeners: {{}}\nroutes: []\nupstreams: {{ u: {upstream} }}\n");
            compile(&config(&yaml))
                .map(|compiled| compiled.upstreams[0].slow_start)
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        assert_eq!(
            with("{ load_balancer: p2c, endpoints: { listed: [] } }"),
            Ok(None)
        );
        assert_eq!(
            with(
                "{ load_balancer: p2c, endpoints: { listed: [] }, slow_start: { window_ms: 30000 } }"
            ),
            Ok(Some(SlowStart { window_ms: 30_000 }))
        );
        let refused =
            with("{ load_balancer: p2c, endpoints: { listed: [] }, slow_start: { window_ms: 0 } }")
                .unwrap_err();
        assert!(
            refused[0].ends_with("`slow_start.window_ms` is 0: at least 1, or no `slow_start`")
        );
    }

    /// The data plane's own settings are bounds, each with its value when left out: an
    /// endpoint that cannot be connected to waits 5 s for its probe unless the config says
    /// otherwise, and never no time at all (07 §1).
    #[test]
    fn the_data_plane_sets_how_long_an_endpoint_is_set_aside() {
        let with = |data_plane: &str| {
            let yaml = format!("listeners: {{}}\nroutes: []\nupstreams: {{}}\n{data_plane}");
            compile(&config(&yaml))
                .map(|compiled| compiled.data_plane.set_aside)
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        assert_eq!(with(""), Ok(Duration::from_secs(5)));
        assert_eq!(with("data_plane: {}\n"), Ok(Duration::from_secs(5)));
        assert_eq!(
            with("data_plane: { set_aside_ms: 250 }\n"),
            Ok(Duration::from_millis(250))
        );
        let refused = with("data_plane: { set_aside_ms: 0 }\n").unwrap_err();
        assert_eq!(
            refused,
            ["the data plane: `set_aside_ms` is 0: at least 1, or left out for 5,000"]
        );
        let unknown: Result<Config, _> = serde_saphyr::from_str(
            "listeners: {}\nroutes: []\nupstreams: {}\ndata_plane: { set_aside: 5 }\n",
        );
        assert!(unknown.is_err());
    }

    /// The section left out, or its mode `off`, enforces nothing; `local` keeps keys within
    /// a cap, left to the data plane when left out, and takes no service; the modes that share counts need
    /// one, and `synchronous` how a request waits for its owner too.
    #[test]
    fn the_mode_takes_what_it_needs_and_nothing_else() {
        let with = |section: &str| {
            let yaml = format!("listeners: {{}}\nroutes: []\nupstreams: {{}}\n{section}\n");
            compile(&config(&yaml))
                .map(|compiled| compiled.rate_limiting().clone())
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        assert_eq!(with(""), Ok(CompiledRateLimiting::Off));
        assert_eq!(
            with("rate_limiting: { mode: off }"),
            Ok(CompiledRateLimiting::Off)
        );
        assert_eq!(
            with("rate_limiting: { mode: local }"),
            Ok(CompiledRateLimiting::Local {
                max_key_bytes: None
            })
        );
        assert_eq!(
            with("rate_limiting: { mode: local, max_key_bytes: 1000 }"),
            Ok(CompiledRateLimiting::Local {
                max_key_bytes: Some(1000)
            })
        );
        assert_eq!(
            with("rate_limiting: { mode: off, max_key_bytes: 1000 }").unwrap_err(),
            [
                "the data plane: `rate_limiting.max_key_bytes` is for a mode that keeps keys, not `off`"
            ]
        );
        for mode in ["off", "local"] {
            assert_eq!(
                with(&format!(
                    r#"rate_limiting: {{ mode: {mode}, service: {{ addresses: ["rl-0:7000"] }} }}"#
                ))
                .unwrap_err(),
                [format!(
                    "the data plane: `rate_limiting.service` is for the modes that share counts, not `{mode}`"
                )]
            );
        }
        assert_eq!(
            with("rate_limiting: { mode: asynchronous }").unwrap_err(),
            ["the data plane: `rate_limiting`: mode `asynchronous` needs `service`"]
        );
        assert_eq!(
            with(&format!(
                r#"rate_limiting: {{ mode: synchronous, max_key_bytes: 1000, service: {{ addresses: ["rl-0:7000", "rl-1:7000", "rl-2:7000"], key_secret: {SECRET} }}, {WAITS} }}"#
            )),
            Ok(CompiledRateLimiting::Synchronous(CompiledSynchronous {
                addresses: vec![
                    "rl-0:7000".to_owned(),
                    "rl-1:7000".to_owned(),
                    "rl-2:7000".to_owned(),
                ],
                key_secret: KeySecret([0x0011_2233_4455_6677, 0x8899_aabb_ccdd_eeff]),
                timeout: Duration::from_millis(20),
                when_unreachable: crate::WhenUnreachable::Allow,
                timeouts_before_reconnect: 2,
                check_interval: Duration::from_millis(100),
                check_timeout: Duration::from_secs(1),
                check_misses: 3,
                max_key_bytes: Some(1000),
                tls: None,
            }))
        );
        // Said, it is taken as said; left out, as above, it is 2.
        let said = with(&format!(
            r#"rate_limiting: {{ mode: synchronous, service: {{ addresses: ["rl-0:7000"], key_secret: {SECRET} }}, {} }}"#,
            WAITS.replace("allow, ", "allow, timeouts_before_reconnect: 5, ")
        ));
        assert!(
            matches!(
                said,
                Ok(CompiledRateLimiting::Synchronous(CompiledSynchronous {
                    timeouts_before_reconnect: 5,
                    ..
                }))
            ),
            "{said:?}"
        );
        // The mode is always written: a section saying nothing would leave it implied.
        let unsaid: Result<Config, _> =
            serde_saphyr::from_str("listeners: {}\nroutes: []\nupstreams: {}\nrate_limiting: {}\n");
        assert!(unsaid.is_err());
    }

    /// Either mode takes any number of service addresses: they are the store's seeds, which
    /// say nothing of how many pods it has, and the switch that once let the synchronous mode
    /// have fewer than three is no more.
    #[test]
    fn either_mode_takes_any_number_of_addresses() {
        let with = |section: &str| {
            let yaml = format!(
                "listeners: {{}}
routes: []
upstreams: {{}}
rate_limiting: {{ {section} }}
"
            );
            compile(&config(&yaml))
                .map(|_| ())
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        let pods = |count: usize| {
            let addresses: Vec<String> = (0..count)
                .map(|pod| format!(r#""rl-{pod}:7000""#))
                .collect();
            format!(
                "service: {{ addresses: [{}]{{secret}} }}",
                addresses.join(", ")
            )
        };
        let service =
            |count: usize| pods(count).replace("{secret}", &format!(", key_secret: {SECRET}"));
        for count in 1..=5 {
            assert_eq!(
                with(&format!("mode: synchronous, {}, {WAITS}", service(count))),
                Ok(()),
                "{count}"
            );
            assert_eq!(
                with(&format!("mode: asynchronous, {}", service(count))),
                Ok(()),
                "{count}"
            );
        }
        // The switch is no field the file knows.
        let gone = serde_saphyr::from_str::<Config>(&format!(
            "listeners: {{}}\nroutes: []\nupstreams: {{}}\nrate_limiting: {{ mode: synchronous, {}, {WAITS}, experimental_fewer_pods: true }}\n",
            service(1)
        ))
        .unwrap_err()
        .to_string();
        assert!(
            gone.contains("unknown field `experimental_fewer_pods`"),
            "{gone}"
        );
    }

    /// How a request waits for its owner, as a synchronous data plane is to say it.
    const WAITS: &str = "synchronous: { timeout_ms: 20, when_unreachable: allow, health_check: { interval_ms: 100, timeout_ms: 1000, misses: 3 } }";

    /// A secret the service's keys are hashed under.
    const SECRET: &str = "00112233445566778899aabbccddeeff";

    /// Either mode on the service needs its secret, 32 hex digits and nothing else, and says
    /// so without saying back what was written.
    #[test]
    fn either_mode_on_the_service_needs_its_key_secret() {
        let with = |section: &str| {
            let yaml = format!(
                "listeners: {{}}
routes: []
upstreams: {{}}
rate_limiting: {{ {section} }}
"
            );
            compile(&config(&yaml))
                .map(|compiled| match compiled.rate_limiting() {
                    CompiledRateLimiting::Synchronous(synchronous) => Some(synchronous.key_secret),
                    CompiledRateLimiting::Asynchronous(service) => Some(service.key_secret),
                    _ => None,
                })
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        let synchronous = |secret: &str| {
            format!(r#"mode: synchronous, service: {{ addresses: ["rl:7000"]{secret} }}, {WAITS}"#)
        };
        let asynchronous = |secret: &str| {
            format!(r#"mode: asynchronous, service: {{ addresses: ["rl:7000"]{secret} }}"#)
        };
        let modes: [&dyn Fn(&str) -> String; 2] = [&synchronous, &asynchronous];
        for mode in modes {
            assert_eq!(
                with(&mode(&format!(", key_secret: {SECRET}"))),
                Ok(Some(KeySecret([
                    0x0011_2233_4455_6677,
                    0x8899_aabb_ccdd_eeff
                ])))
            );
            assert_eq!(
                with(&mode(", key_secret: 00112233445566778899AABBCCDDEEFF")),
                Ok(Some(KeySecret([
                    0x0011_2233_4455_6677,
                    0x8899_aabb_ccdd_eeff
                ]))),
                "either case"
            );
            assert_eq!(
                with(&mode("")).unwrap_err(),
                [
                    "the data plane: `rate_limiting.service.key_secret` is needed: 32 hex digits every data plane shares"
                ]
            );
            for written in [
                "0011223344556677889",
                "00112233445566778899aabbccddeef",
                "00112233445566778899aabbccddeeff0",
                "+0112233445566778899aabbccddeeff",
                "g0112233445566778899aabbccddeeff",
                "",
            ] {
                let refused = with(&mode(&format!(r#", key_secret: "{written}""#))).unwrap_err();
                assert_eq!(
                    refused,
                    ["the data plane: `rate_limiting.service.key_secret` must be 32 hex digits"],
                    "{written}"
                );
            }
        }
        let secret = KeySecret::parse(SECRET).unwrap();
        assert_eq!(format!("{secret:?}"), "KeySecret(..)", "never shown");
    }

    /// The service's pods' ID, as a data plane checks them for it.
    const POD_ID: &str = "spiffe://cluster.local/ns/edge/sa/rl";

    /// The service's pods are reached with mutual TLS in either mode that shares counts, as
    /// said: an authority at least, the pods' ID a SPIFFE ID, and the certificate shown
    /// found among the config's; plain when it says nothing.
    #[test]
    fn the_service_is_reached_with_tls_as_said() {
        let with = |mode: &str, tls: &str| {
            let yaml = format!(
                r#"listeners: {{}}
routes: []
upstreams: {{}}
rate_limiting: {{ mode: {mode}, service: {{ addresses: ["rl-0:7000"]{tls}, key_secret: {SECRET} }}{synchronous} }}
"#,
                synchronous = if mode == "synchronous" {
                    format!(", {WAITS}")
                } else {
                    String::new()
                },
            );
            compile(&with_certificates(config(&yaml), &["plane"]))
                .map(|compiled| match compiled.rate_limiting() {
                    CompiledRateLimiting::Synchronous(synchronous) => synchronous.tls.clone(),
                    CompiledRateLimiting::Asynchronous(service) => service.tls.clone(),
                    CompiledRateLimiting::Off | CompiledRateLimiting::Local { .. } => {
                        panic!("a mode without the service")
                    }
                })
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        let said = Some(CompiledServiceTls {
            authorities: vec!["CA".to_owned()],
            pod_id: POD_ID.to_owned(),
            certificate: NamedCertificate {
                name: "plane".to_owned(),
                certificate: Certificate {
                    chain: "chain of plane".to_owned(),
                    key: "key of plane".to_owned(),
                },
            },
        });
        for mode in ["synchronous", "asynchronous"] {
            assert_eq!(with(mode, ""), Ok(None), "{mode}");
            assert_eq!(
                with(
                    mode,
                    &format!(
                        r#", tls: {{ authorities: ["CA"], pod_id: "{POD_ID}", certificate: plane }}"#
                    )
                ),
                Ok(said.clone()),
                "{mode}"
            );
            assert_eq!(
                with(
                    mode,
                    r#", tls: { authorities: [], pod_id: "rl.test", certificate: elsewhere }"#
                ),
                Err(vec![
                    "the data plane: `tls` needs an authority to trust".to_owned(),
                    "the data plane: `rate_limiting.service.tls`: `pod_id` `rl.test` is no SPIFFE ID (`spiffe://…`)".to_owned(),
                    "the data plane: there is no certificate `elsewhere`".to_owned(),
                ]),
                "{mode}"
            );
        }
    }

    /// The synchronous mode needs how a request waits for its owner, every field of it
    /// said and none of them nothing, and no other mode takes it; it takes none of the
    /// service's asynchronous fields.
    #[test]
    fn the_synchronous_mode_says_how_a_request_waits() {
        let with = |section: &str| {
            let yaml = format!(
                "listeners: {{}}\nroutes: []\nupstreams: {{}}\nrate_limiting: {{ {section} }}\n"
            );
            compile(&config(&yaml))
                .map(|_| ())
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        let service = format!(
            r#"service: {{ addresses: ["rl-0:7000", "rl-1:7000", "rl-2:7000"], key_secret: {SECRET} }}"#
        );
        let service = service.as_str();
        assert_eq!(
            with(&format!("mode: synchronous, {service}, {WAITS}")),
            Ok(())
        );
        assert_eq!(
            with(&format!("mode: synchronous, {service}")).unwrap_err(),
            ["the data plane: `rate_limiting`: mode `synchronous` needs `synchronous`"]
        );
        for (mode, more) in [("off", ""), ("local", ""), ("asynchronous", service)] {
            let more = if more.is_empty() {
                String::new()
            } else {
                format!(", {more}")
            };
            assert_eq!(
                with(&format!("mode: {mode}{more}, {WAITS}")).unwrap_err(),
                [format!(
                    "the data plane: `rate_limiting.synchronous` is for mode `synchronous`, not `{mode}`"
                )]
            );
        }
        for (field, said, zero) in [
            ("timeout_ms", "timeout_ms: 20", "timeout_ms: 0"),
            (
                "timeouts_before_reconnect",
                "allow, ",
                "allow, timeouts_before_reconnect: 0, ",
            ),
            (
                "health_check.interval_ms",
                "interval_ms: 100",
                "interval_ms: 0",
            ),
            (
                "health_check.timeout_ms",
                "timeout_ms: 1000",
                "timeout_ms: 0",
            ),
            ("health_check.misses", "misses: 3", "misses: 0"),
        ] {
            let zero = WAITS.replace(said, zero);
            assert_eq!(
                with(&format!("mode: synchronous, {service}, {zero}")).unwrap_err(),
                [format!(
                    "the data plane: `rate_limiting.synchronous`: `{field}` is 0: at least 1"
                )]
            );
        }
        for (field, value) in [("cycle_ms", "10"), ("schedule_keys", "true")] {
            let service = format!(
                r#"service: {{ addresses: ["rl-0:7000", "rl-1:7000", "rl-2:7000"], key_secret: {SECRET}, {field}: {value} }}"#
            );
            assert_eq!(
                with(&format!("mode: synchronous, {service}, {WAITS}")).unwrap_err(),
                [format!(
                    "the data plane: `rate_limiting.service.{field}` is for mode `asynchronous`"
                )],
                "said, even as its default"
            );
        }
        for when in ["deny", "local"] {
            assert_eq!(
                with(&format!(
                    "mode: synchronous, {service}, {}",
                    WAITS.replace("allow", when)
                )),
                Ok(()),
                "{when}"
            );
        }
        // Every field but `timeouts_before_reconnect` (not in `WAITS`) is required, and an
        // owner out of reach is decided by one of three.
        let parses = |waits: &str| {
            let yaml = format!(
                "listeners: {{}}\nroutes: []\nupstreams: {{}}\nrate_limiting: {{ mode: synchronous, {service}, {waits} }}\n"
            );
            serde_saphyr::from_str::<Config>(&yaml).is_ok()
        };
        assert!(parses(WAITS));
        for value in ["deny", "local"] {
            assert!(parses(&WAITS.replace("allow", value)), "{value}");
        }
        for unsaid in [
            "timeout_ms: 20, ",
            "when_unreachable: allow, ",
            ", health_check: { interval_ms: 100, timeout_ms: 1000, misses: 3 }",
            "interval_ms: 100, ",
            "timeout_ms: 1000, ",
            ", misses: 3",
        ] {
            assert!(!parses(&WAITS.replace(unsaid, "")), "{unsaid}");
        }
        assert!(!parses(&WAITS.replace("allow", "wait")));
    }

    /// The asynchronous mode's service: its seeds, a cycle of at least 1 ms, 10 when left
    /// out, and its levers, the fastest when left out.
    #[test]
    fn the_rate_limit_service_is_checked() {
        let with = |service: &str| {
            let yaml = format!(
                "listeners: {{}}\nroutes: []\nupstreams: {{}}\nrate_limiting: {{ mode: asynchronous, service: {service} }}\n",
                service = service.replacen("{ ", &format!("{{ key_secret: {SECRET}, "), 1),
            );
            compile(&config(&yaml))
                .map(|compiled| compiled.rate_limit_service().cloned())
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        let service = with(r#"{ addresses: ["rl-0:7000", "rl-1:7000"] }"#)
            .unwrap()
            .unwrap();
        assert_eq!(service.addresses, ["rl-0:7000", "rl-1:7000"]);
        assert_eq!(service.cycle, Duration::from_millis(10));
        assert_eq!(service.max_key_bytes, None, "left to the data plane");
        assert_eq!(
            with("{ addresses: [] }").unwrap_err(),
            ["the data plane: `rate_limiting.service` names no `addresses`"]
        );
        assert_eq!(
            with(r#"{ addresses: ["a:1"], cycle_ms: 0 }"#).unwrap_err(),
            ["the data plane: `rate_limiting.service`: `cycle_ms` is 0: at least 1"]
        );
        // A pod is a host and a port, as the process connects to it; anything else would
        // leave the data plane unable to start its rate limits.
        for pod in [
            "rl-0",
            "rl-0 :7000",
            "rl-0:http",
            "rl-0:7000/x",
            "u@rl-0:7000",
            ":7000",
        ] {
            assert_eq!(
                with(&format!(r#"{{ addresses: ["a:1", "{pod}"] }}"#)).unwrap_err(),
                [format!(
                    "the data plane: `rate_limiting.service`: address `{pod}` is no `host:port`"
                )],
                "{pod}"
            );
        }
        let addresses = with(r#"{ addresses: ["10.0.0.1:7000", "[::1]:7000"] }"#);
        assert_eq!(addresses.unwrap().unwrap().addresses.len(), 2);
        let levers = with(r#"{ addresses: ["a:1"], schedule_keys: false }"#)
            .unwrap()
            .unwrap();
        assert!(!levers.schedule_keys);
        assert!(
            service.schedule_keys,
            "when left out, the fastest: keys scheduled"
        );
        let capped = compile(&config(
            "listeners: {}\nroutes: []\nupstreams: {}\nrate_limiting: { mode: asynchronous, max_key_bytes: 1000, service: { addresses: [\"a:1\"], key_secret: 00112233445566778899aabbccddeeff } }\n",
        ))
        .unwrap();
        assert_eq!(
            capped.rate_limit_service().unwrap().max_key_bytes,
            Some(1000)
        );
    }

    /// A limit's bucket holds at least two of the service's cycles of its rate, every limit
    /// whether a rule names it or not: one that refills faster is refused, naming the
    /// smallest burst that would do. Local mode, which has no cycle, asks nothing of it.
    #[test]
    fn a_bucket_holds_two_cycles_of_its_rate() {
        let with_section = |section: &str, bucket: &str| {
            let yaml = format!("listeners: {{}}\nroutes: []\nupstreams: {{}}\n{section}\n");
            let mut config = config(&yaml);
            let limits = format!(
                "limits:\n  - {{ name: k, key: client, model: {{ bucket: {{ {bucket} }} }} }}\n"
            );
            config.limits = Some(serde_saphyr::from_str(&limits).unwrap());
            compile(&config)
                .map(|_| ())
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        let with = |service: &str, bucket: &str| {
            with_section(
                &format!(
                    "rate_limiting: {{ mode: asynchronous, service: {{ addresses: [\"rl-0:7000\"], key_secret: {SECRET}{service} }} }}"
                ),
                bucket,
            )
        };
        let refused = |cycle: u64, rate: &str, burst: u64, least: u64| {
            [format!(
                "limit `k`: `model.bucket.burst` is {burst}: at `{rate}` it refills in under two of `rate_limiting.service`'s {cycle} ms cycles: at least {least}"
            )]
        };
        assert_eq!(
            with_section("rate_limiting: { mode: local }", "rate: 51/s, burst: 1"),
            Ok(()),
            "no cycle in local mode"
        );
        // The cycle when left out, 10 ms: a bucket of at least 20 ms of its rate.
        assert_eq!(
            with("", "rate: 50/s, burst: 1"),
            Ok(()),
            "exactly two cycles"
        );
        assert_eq!(
            with("", "rate: 51/s, burst: 1").unwrap_err(),
            refused(10, "51/s", 1, 2)
        );
        assert_eq!(with("", "rate: 1000/s, burst: 20"), Ok(()));
        assert_eq!(
            with("", "rate: 1000/s, burst: 19").unwrap_err(),
            refused(10, "1000/s", 19, 20)
        );
        assert_eq!(with("", "rate: 100/min, burst: 1"), Ok(()));
        // A longer cycle asks for a larger bucket.
        assert_eq!(
            with(", cycle_ms: 20", "rate: 50/s, burst: 1").unwrap_err(),
            refused(20, "50/s", 1, 2)
        );
        assert_eq!(with(", cycle_ms: 20", "rate: 25/s, burst: 1"), Ok(()));
        assert_eq!(
            with(", cycle_ms: 1000", "rate: 1/s, burst: 1").unwrap_err(),
            refused(1000, "1/s", 1, 2)
        );
        assert_eq!(with(", cycle_ms: 1000", "rate: 1/s, burst: 2"), Ok(()));
    }

    /// In the synchronous mode a bucket is at most one request a nanosecond, as its store
    /// spaces a bucket's requests by whole nanoseconds: a faster one is refused, never held to
    /// less. Local mode, which keeps finer units, asks nothing of it.
    #[test]
    fn a_synchronous_bucket_is_at_most_one_a_nanosecond() {
        let with = |mode: &str, rate: &str| {
            let yaml = format!("listeners: {{}}\nroutes: []\nupstreams: {{}}\n{mode}\n");
            let mut config = config(&yaml);
            let limits = format!(
                "limits:\n  - {{ name: k, key: client, model: {{ bucket: {{ rate: {rate}, burst: 1 }} }} }}\n"
            );
            config.limits = Some(serde_saphyr::from_str(&limits).unwrap());
            compile(&config)
                .map(|_| ())
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        let synchronous = format!(
            r#"rate_limiting: {{ mode: synchronous, service: {{ addresses: ["rl-0:7000"], key_secret: {SECRET} }}, {WAITS} }}"#
        );
        assert_eq!(with(&synchronous, "1000000000/s"), Ok(()));
        assert_eq!(
            with(&synchronous, "1000000001/s").unwrap_err(),
            [
                "limit `k`: `model.bucket.rate` is `1000000001/s`: faster than one a nanosecond, the most the synchronous mode's store spaces a bucket's requests by: at most 1000000000/s"
            ]
        );
        assert_eq!(
            with("rate_limiting: { mode: local }", "1000000001/s"),
            Ok(())
        );
    }

    /// The service's cycle is at most 99,999 hours, as the config's other durations: one
    /// longer is refused, saying so, and a limit's bucket is still judged against it, without
    /// a panic, however fast its rate.
    #[test]
    fn a_cycle_is_at_most_99_999_hours() {
        let with = |cycle_ms: u64, rate: &str| {
            let yaml = format!(
                "listeners: {{}}\nroutes: []\nupstreams: {{}}\nrate_limiting: {{ mode: asynchronous, service: {{ addresses: [\"rl-0:7000\"], key_secret: {SECRET}, cycle_ms: {cycle_ms} }} }}\n"
            );
            let mut config = config(&yaml);
            let limits = format!(
                "limits:\n  - {{ name: k, key: client, model: {{ bucket: {{ rate: {rate}, burst: 10000 }} }} }}\n"
            );
            config.limits = Some(serde_saphyr::from_str(&limits).unwrap());
            compile(&config)
                .map(|_| ())
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        let most = MOST_SECONDS * 1_000;
        let too_long = |cycle_ms: u64| {
            format!(
                "`rate_limiting.service`: `cycle_ms` is {cycle_ms}: at most 359996400000, 99,999 hours"
            )
        };
        assert_eq!(with(most, "1/d"), Ok(()), "a slow enough rate at the most");
        for cycle_ms in [most + 1, u64::MAX] {
            // Two such cycles of 10^14 a day pass what 128 bits hold: judged all the same.
            let refused = with(cycle_ms, "100000000000000/d").unwrap_err();
            assert!(
                refused
                    .iter()
                    .any(|said| said.ends_with(&too_long(cycle_ms))),
                "{refused:?}"
            );
            assert!(
                refused.iter().any(|said| said
                    .contains("`model.bucket.rate` is `100000000000000/d`: no bucket holds")),
                "{refused:?}"
            );
        }
    }

    /// In the asynchronous mode a limit's bucket, with the slack's refill and two of the
    /// service's cycles' refill, fits 65,535, what a key's cycle holds: a larger one is
    /// refused, naming the largest that would do, and a rate too fast for any bucket to
    /// hold two cycles of it and still fit is refused alone, saying so. Local mode, which
    /// keeps no cycle, asks nothing of it.
    #[test]
    fn a_bucket_fits_what_a_keys_cycle_holds() {
        let with_section = |section: &str, bucket: &str| {
            let yaml = format!("listeners: {{}}\nroutes: []\nupstreams: {{}}\n{section}\n");
            let mut config = config(&yaml);
            let limits = format!(
                "limits:\n  - {{ name: k, key: client, model: {{ bucket: {{ {bucket} }} }} }}\n"
            );
            config.limits = Some(serde_saphyr::from_str(&limits).unwrap());
            compile(&config)
                .map(|_| ())
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        let with = |service: &str, bucket: &str| {
            with_section(
                &format!(
                    "rate_limiting: {{ mode: asynchronous, service: {{ addresses: [\"rl-0:7000\"], key_secret: {SECRET}{service} }} }}"
                ),
                bucket,
            )
        };
        let refused = |cycle: u64, rate: &str, burst: u64, most: u64| {
            [format!(
                "limit `k`: `model.bucket.burst` is {burst}: with two of `rate_limiting.service`'s {cycle} ms cycles of `{rate}` it passes 65,535, the most a key's cycle holds: at most {most}"
            )]
        };
        let too_fast = |cycle: u64, rate: &str| {
            [format!(
                "limit `k`: `model.bucket.rate` is `{rate}`: no bucket holds two of `rate_limiting.service`'s {cycle} ms cycles of it and, with their refill, fits 65,535, the most a key's cycle holds: a lower rate or a shorter cycle"
            )]
        };
        // 65,535 - 1 carried - the slack's refill (0, and 1 for its rounding) - two cycles'
        // (1 each, and 1 each for their rounding) at the 10 ms cycle when left out.
        assert_eq!(with("", "rate: 100/s, burst: 65529"), Ok(()));
        assert_eq!(
            with("", "rate: 100/s, burst: 65530").unwrap_err(),
            refused(10, "100/s", 65_530, 65_529)
        );
        // #666's: 1,000 a cycle and 10 of slack, each with 1 for its rounding.
        assert_eq!(with("", "rate: 100000/s, burst: 63521"), Ok(()));
        assert_eq!(
            with("", "rate: 100000/s, burst: 100000").unwrap_err(),
            refused(10, "100000/s", 100_000, 63_521)
        );
        assert_eq!(
            with_section(
                "rate_limiting: { mode: local }",
                "rate: 100000/s, burst: 100000"
            ),
            Ok(()),
            "no cycle in local mode"
        );
        // Two cycles of it, 32,000, and 33,371 at most: either fits, and what is between.
        assert_eq!(with("", "rate: 1600000/s, burst: 32000"), Ok(()));
        assert_eq!(with("", "rate: 1600000/s, burst: 33371"), Ok(()));
        assert_eq!(
            with("", "rate: 1600000/s, burst: 33372").unwrap_err(),
            refused(10, "1600000/s", 33_372, 33_371)
        );
        // Two cycles of it, 40,000, past the 25,331 at most: the rate is refused, once,
        // whatever the burst, rather than asking for one at least and at most what cannot be.
        for burst in [1, 30_000, 40_000, 100_000] {
            assert_eq!(
                with("", &format!("rate: 2000000/s, burst: {burst}")).unwrap_err(),
                too_fast(10, "2000000/s"),
                "burst {burst}"
            );
        }
        assert_eq!(
            with(", cycle_ms: 1", "rate: 2000000/s, burst: 40000"),
            Ok(()),
            "a shorter cycle"
        );
        // A longer cycle leaves less room: 100 a cycle at 1 s.
        assert_eq!(
            with(", cycle_ms: 1000", "rate: 100/s, burst: 65331"),
            Ok(())
        );
        assert_eq!(
            with(", cycle_ms: 1000", "rate: 100/s, burst: 65332").unwrap_err(),
            refused(1000, "100/s", 65_332, 65_331)
        );
    }

    const LIMITS: &str = r"
global: { rate_limits: [wide] }
limits:
  - { name: wide, key: client, model: { bucket: { rate: 1000/s, burst: 1000 } } }
  - { name: per-route, key: client, model: { bucket: { rate: 100/s, burst: 100 } } }
  - { name: writes, key: client, match: { methods: [POST], path_prefix: /api/orders }, model: { bucket: { rate: 100/min, burst: 100 } } }
  - { name: small, key: client, model: { bucket: { rate: 5/s, burst: 5 } } }
";

    /// A config whose route `api` names `route` limits, its forwarding rule `rule` ones and
    /// its redirecting rule `redirect` ones, with the engine's `limits` and, if `service`,
    /// a rate-limiting service: the names of each rule's limits, compiled, or the problems.
    fn limited(
        route: &str,
        rule: &str,
        redirect: &str,
        limits: &str,
        service: bool,
    ) -> Result<(Vec<String>, Vec<String>, Compiled), Vec<String>> {
        let service = if service {
            "rate_limiting: { mode: asynchronous, service: { addresses: [\"rl-0:7000\"], key_secret: 00112233445566778899aabbccddeeff } }"
        } else {
            ""
        };
        let yaml = format!(
            r#"
listeners: {{ web: {{ address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }} }}
routes:
  - name: api
    listeners: [web]
    hostnames: [{{ name: a.example.com, falls_through: true }}]
    rate_limits: [{route}]
    rules:
      - {{ matches: [{{ path: {{ prefix: /api }} }}], forward: {{ backends: [{{ upstream: u, weight: 1 }}] }}, rate_limits: [{rule}] }}
      - {{ matches: [{{ path: {{ prefix: /old }} }}], redirect: {{ status: 301, query: keep }}, rate_limits: [{redirect}] }}
upstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}
{service}"#
        );
        let mut config = config(&yaml);
        config.limits = Some(serde_saphyr::from_str(limits).unwrap());
        let names = |rule: &CompiledRule| rule.limits.iter().map(|l| l.name.clone()).collect();
        compile(&config)
            .map(|compiled| {
                (
                    names(&compiled.rules[0][0]),
                    names(&compiled.rules[0][1]),
                    compiled,
                )
            })
            .map_err(|errors| errors.iter().map(ToString::to_string).collect())
    }

    /// Each rule that forwards is under its own limits, its route's and the data plane's,
    /// each once, the smallest bucket first and of equal buckets the most specific first;
    /// a rule that does not forward is under none.
    #[test]
    fn a_rule_gathers_its_limits_its_routes_and_the_data_planes() {
        let (forwarding, redirecting, compiled) =
            limited("per-route, small, wide", "writes", "", LIMITS, true).unwrap();
        assert_eq!(forwarding, ["small", "writes", "per-route", "wide"]);
        assert!(redirecting.is_empty(), "not even the data plane's");
        let writes = &compiled.rules[0][0].limits[1];
        assert_eq!(writes.window.get(), 60_000_000_000);
        assert!(
            matches!(&writes.model, CompiledModel::Bucket { burst, .. } if burst.get() == 100),
            "{:?}",
            writes.model
        );
        let (alone, _, _) = limited("", "", "", LIMITS, true).unwrap();
        assert_eq!(alone, ["wide"]);
        let (none, _, _) = limited("", "", "", "limits: []", false).unwrap();
        assert!(none.is_empty(), "no limits, no service needed");
    }

    /// With rate limiting off — its section left out — the limits are compiled and checked
    /// as in any mode, so that turning it on cannot fail on one left unchecked, and enforce
    /// nothing.
    #[test]
    fn with_rate_limiting_off_the_limits_are_still_checked() {
        let (forwarding, _, compiled) = limited("per-route", "writes", "", LIMITS, false).unwrap();
        assert_eq!(forwarding, ["writes", "per-route", "wide"]);
        assert!(!compiled.rate_limiting().enforces());
        assert_eq!(
            limited("nope", "", "", LIMITS, false).unwrap_err(),
            ["route `api`: `rate_limits`: no limit is named `nope`"]
        );
    }

    #[test]
    fn a_limit_named_must_be_one_on_a_rule_that_forwards() {
        let refused = |route, rule, redirect, limits, service| {
            limited(route, rule, redirect, limits, service).unwrap_err()
        };
        assert_eq!(
            refused("nope", "none-either", "", LIMITS, true),
            [
                "route `api`, rules[0]: `rate_limits`: no limit is named `none-either`",
                "route `api`: `rate_limits`: no limit is named `nope`",
            ]
        );
        assert_eq!(
            refused(
                "",
                "",
                "",
                "global: { rate_limits: [gone] }\nlimits: []",
                true
            ),
            ["the rate limits: `rate_limits`: no limit is named `gone`"]
        );
        assert_eq!(
            refused("", "", "small", LIMITS, true),
            ["route `api`, rules[1]: `rate_limits` is for a rule that forwards"]
        );
        let many: String = (0..=MOST_LIMITS)
            .map(|n| format!("  - {{ name: l{n}, key: client, model: {{ bucket: {{ rate: 1/s, burst: 1 }} }} }}
"))
            .collect();
        let names: Vec<String> = (0..=MOST_LIMITS).map(|n| format!("l{n}")).collect();
        assert_eq!(
            refused(
                "",
                &names.join(", "),
                "",
                &format!(
                    "limits:
{many}"
                ),
                true
            ),
            ["route `api`, rules[0]: `rate_limits`: under 65 limits, at most 64"]
        );
    }

    /// The engine's limits are kept in the file's order, each knowing its position, those no
    /// rule names too: what the data plane finds their series by.
    #[test]
    fn the_limits_are_kept_by_their_position_in_the_file() {
        let limits = "limits:
  - { name: zeta, key: client, model: { bucket: { rate: 1/s, burst: 1 } } }
  - { name: alpha, key: client, model: { bucket: { rate: 1/s, burst: 1 } } }
  - { name: mid, key: client, model: { bucket: { rate: 1/s, burst: 1 } } }
";
        let (_, _, compiled) = limited("", "alpha", "", limits, true).unwrap();
        let kept: Vec<(&str, usize)> = compiled
            .limits()
            .iter()
            .map(|limit| (limit.name.as_str(), limit.position))
            .collect();
        assert_eq!(kept, [("zeta", 0), ("alpha", 1), ("mid", 2)]);
        assert_eq!(compiled.rules[0][0].limits[0].position, 1);
    }

    /// A limit with `key: none` counts every request it applies to as one, and refuses with
    /// 429 unless it says 503; a status is one of the two, and said only beside no key
    /// (#266).
    #[test]
    fn a_limit_with_no_key_says_its_status() {
        let limits = |limit: &str| {
            format!(
                "limits:
  - {limit}
"
            )
        };
        let ceiling = |status: &str| {
            limits(&format!(
                "{{ name: ceiling, key: none, model: {{ bucket: {{ rate: 100/s, burst: 100 }} }}{status} }}"
            ))
        };
        for (status, said) in [("", 429), (", status: 429", 429), (", status: 503", 503)] {
            let (_, _, compiled) = limited("", "ceiling", "", &ceiling(status), false).unwrap();
            let limit = &compiled.rules[0][0].limits[0];
            assert!(limit.keyless, "{status}");
            assert_eq!(limit.status, said, "{status}");
        }
        let (_, _, compiled) = limited(
            "",
            "own",
            "",
            &limits("{ name: own, key: client, model: { bucket: { rate: 1/s, burst: 1 } } }"),
            false,
        )
        .unwrap();
        let limit = &compiled.rules[0][0].limits[0];
        assert!(!limit.keyless);
        assert_eq!(limit.status, 429);
        assert_eq!(
            limited("", "", "", &ceiling(", status: 404"), false).unwrap_err(),
            ["limit `ceiling`: `status`: 404 is not one a limit refuses with: `429` or `503`"]
        );
        assert_eq!(
            limited(
                "",
                "",
                "",
                &limits("{ name: own, key: client, status: 503, model: { bucket: { rate: 1/s, burst: 1 } } }"),
                false
            )
            .unwrap_err(),
            ["limit `own`: `status` is said beside `key: client`: only a limit with `key: none` refuses with another than `429`"]
        );
    }

    /// The limits with no key come first in a rule's, whatever their room, so that their
    /// refusal answers a request before any other's (06 §2); among them, and among the
    /// rest, the smallest room first.
    #[test]
    fn limits_with_no_key_come_first() {
        let limits = "global: { rate_limits: [site] }
limits:
  - { name: site, key: none, model: { bucket: { rate: 1000/s, burst: 1000 } } }
  - { name: backend, key: none, status: 503, model: { bucket: { rate: 100/s, burst: 100 } } }
  - { name: own, key: client, model: { bucket: { rate: 1/s, burst: 1 } } }
";
        let (rule, _, _) = limited("own", "backend", "", limits, false).unwrap();
        assert_eq!(rule, ["backend", "site", "own"]);
    }

    #[test]
    fn a_header_is_a_key_only_behind_its_switch() {
        let with = |switch: &str, key: &str| {
            let yaml = format!(
                "listeners: {{}}
routes: []
upstreams: {{}}
rate_limiting: {{ mode: local{switch} }}
"
            );
            let mut config = config(&yaml);
            let limits = format!(
                "limits:
  - {{ name: k, key: '{key}', model: {{ bucket: {{ rate: 10/s, burst: 10 }} }} }}
"
            );
            config.limits = Some(serde_saphyr::from_str(&limits).unwrap());
            compile(&config)
                .map(|_| ())
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        let on = ", experimental_header_keys: true";
        assert_eq!(with(on, r#"headers["x-api-key"]"#), Ok(()));
        assert_eq!(
            with("", r#"headers["x-api-key"]"#).unwrap_err(),
            [
                r#"limit `k`: `key`: `headers["x-api-key"]` is a header, which needs `rate_limiting.experimental_header_keys`"#
            ]
        );
        assert_eq!(
            with(
                ", experimental_header_keys: false",
                r#"headers["x-api-key"]"#
            )
            .unwrap_err(),
            [
                r#"limit `k`: `key`: `headers["x-api-key"]` is a header, which needs `rate_limiting.experimental_header_keys`"#
            ]
        );
        // A header's name as the language writes it: lower case, quoted.
        for bad in [
            r#"headers["X-Api-Key"]"#,
            "headers[x-api-key]",
            r#"headers[""]"#,
        ] {
            let refused = with(on, bad).unwrap_err();
            assert!(
                refused.len() == 1 && refused[0].contains("not a field's name"),
                "{bad}: {refused:?}"
            );
        }
        // The switch allows a header, nothing else the client says.
        assert_eq!(
            with(on, "path").unwrap_err(),
            [
                r#"limit `k`: `key`: `path` is not a key: `client`; `auth.principal`, a claim, `auth.claims["tenant"]`, `auth.api_key`, `auth.user` or `auth.certificate`; or `none` for one count for every request"#
            ]
        );
    }

    #[test]
    fn a_limit_is_checked() {
        let refused = |limit: &str| {
            let limits = format!("limits:\n  - {limit}\n");
            limited("", "", "", &limits, true).unwrap_err()
        };
        let bucket = "model: { bucket: { rate: 10/s, burst: 10 } }";
        for (name, written) in [("''", ""), ("café", "café"), (r#""tab\t""#, "tab\t")] {
            assert_eq!(
                refused(&format!("{{ name: {name}, key: client, {bucket} }}")),
                [format!(
                    "limit `{written}`: `name` is empty or holds more than printable ASCII"
                )]
            );
        }
        let limits = format!(r#"limits: [{{ name: ' "~\', key: client, {bucket} }}]"#);
        assert!(
            limited("", "", "", &limits, true).is_ok(),
            "any printable ASCII, a quote and a backslash too"
        );
        // An account comes with Tables (stage 8): not a key yet.
        assert_eq!(
            refused(&format!("{{ name: k, key: auth.account, {bucket} }}")),
            [
                r#"limit `k`: `key`: `auth.account` is not a key: `client`; `auth.principal`, a claim, `auth.claims["tenant"]`, `auth.api_key`, `auth.user` or `auth.certificate`; or `none` for one count for every request"#
            ]
        );
        for rate in ["10/m", "0/s", "ten/s"] {
            let limit = format!(
                "{{ name: k, key: client, model: {{ bucket: {{ rate: {rate}, burst: 1 }} }} }}"
            );
            assert_eq!(
                refused(&limit),
                [format!(
                    "limit `k`: `model.bucket.rate`: `{rate}` is not a rate: a number of at least 1, `/`, and `s`, `min`, `h` or `d`"
                )]
            );
        }
        assert_eq!(
            refused("{ name: k, key: client, model: { bucket: { rate: 1/s, burst: 0 } } }"),
            ["limit `k`: `model.bucket.burst` is 0: at least 1"]
        );
        assert_eq!(
            refused(&format!(
                "{{ name: k, key: client, match: {{ methods: [post] }}, {bucket} }}"
            )),
            ["limit `k`: `match`, methods: `post` is not a method"]
        );
        let twice = format!(
            "limits:\n  - {{ name: k, key: client, {bucket} }}\n  - {{ name: k, key: client, {bucket} }}\n"
        );
        assert_eq!(
            limited("", "", "", &twice, true).unwrap_err(),
            ["limit `k`: another limit has the same name"]
        );
    }

    /// A config in `mode` — the rate-limiting section, none for off — under one limit `k` of
    /// `model`: compiled, or the problems.
    fn in_mode(mode: &str, model: &str) -> Result<Compiled, Vec<String>> {
        let yaml = format!("listeners: {{}}\nroutes: []\nupstreams: {{}}\n{mode}\n");
        let mut config = config(&yaml);
        let limits = format!("limits: [{{ name: k, key: client, model: {model} }}]");
        config.limits = Some(serde_saphyr::from_str(&limits).unwrap());
        compile(&config).map_err(|errors| errors.iter().map(ToString::to_string).collect())
    }

    const LOCAL: &str = "rate_limiting: { mode: local }";

    /// A rolling window's slots: 1,000 when left out, from 2 to 1,000 when said; a fixed
    /// window has none.
    #[test]
    fn a_rolling_windows_slots_are_checked() {
        let slots = |said: &str| {
            in_mode(
                LOCAL,
                &format!("{{ rolling_window: {{ limit: 10, window: 1s{said} }} }}"),
            )
            .map(|compiled| match compiled.limits()[0].model {
                CompiledModel::RollingWindow { slots, .. } => slots.get(),
                _ => 0,
            })
        };
        assert_eq!(slots(""), Ok(1_000));
        assert_eq!(slots(", slots: 2"), Ok(2));
        assert_eq!(slots(", slots: 60"), Ok(60));
        assert_eq!(slots(", slots: 1000"), Ok(1_000));
        for wrong in [0, 1, 1_001] {
            assert_eq!(
                slots(&format!(", slots: {wrong}")),
                Err(vec![format!(
                    "limit `k`: `model.rolling_window.slots` is {wrong}: from 2 to 1,000, or left out for 1,000"
                )]),
                "{wrong}"
            );
        }
        let parse = |model: &str| {
            let limits = format!("limits: [{{ name: k, key: client, model: {model} }}]");
            serde_saphyr::from_str::<crate::Limits>(&limits).map(|_| ())
        };
        assert!(parse("{ fixed_window: { limit: 1, window: 1s, slots: 10 } }").is_err());
    }

    /// A window's numbers are checked as a bucket's are: a limit of at least 1, a window of a
    /// whole number and a unit that the clock holds in nanoseconds.
    #[test]
    fn a_window_is_checked() {
        let window = |text: &str| {
            in_mode(
                LOCAL,
                &format!("{{ fixed_window: {{ limit: 10, window: {text} }} }}"),
            )
            .map(|compiled| compiled.limits()[0].window.get())
        };
        for (text, nanos) in [
            ("500ms", 500_000_000),
            ("1s", 1_000_000_000),
            ("1m", 60_000_000_000),
            ("2h", 7_200_000_000_000),
            ("1d", 86_400_000_000_000),
            ("213503d", 213_503 * 86_400_000_000_000),
        ] {
            assert_eq!(window(text), Ok(nanos), "{text}");
        }
        for text in [
            "1min", "0s", "1.5s", "s", "m1", "-1s", "1 s", "1S", "213504d",
        ] {
            assert_eq!(
                window(text),
                Err(vec![format!(
                    "limit `k`: `model.fixed_window.window`: `{text}` is not a window: a whole number of at least 1 and `ms`, `s`, `m`, `h` or `d`, under 213,503 days"
                )]),
                "{text}"
            );
        }
        assert_eq!(
            in_mode(LOCAL, "{ fixed_window: { limit: 0, window: 1s } }").unwrap_err(),
            ["limit `k`: `model.fixed_window.limit` is 0: at least 1"]
        );
        // Each model takes only its own fields.
        let parse = |model: &str| {
            let limits = format!("limits: [{{ name: k, key: client, model: {model} }}]");
            serde_saphyr::from_str::<crate::Limits>(&limits).map(|_| ())
        };
        assert!(parse("{ fixed_window: { limit: 1, window: 1s } }").is_ok());
        assert!(parse("{ fixed_window: { limit: 1, window: 1s, burst: 1 } }").is_err());
        assert!(parse("{ bucket: { rate: 1/s, burst: 1, window: 1s } }").is_err());
        assert!(parse("{ fixed_window: { limit: 1 } }").is_err());
    }

    /// Each mode takes the models it can run, and a limit of another is refused naming it:
    /// local mode, `when_unreachable: local` and the synchronous mode run every model, the
    /// asynchronous mode only buckets, a window refused however long. Off runs none and
    /// refuses none.
    #[test]
    fn each_mode_takes_the_models_it_runs() {
        let service = format!(r#"service: {{ addresses: ["rl-0:7000"], key_secret: {SECRET} }}"#);
        let synchronous = format!(
            r#"rate_limiting: {{ mode: synchronous, service: {{ addresses: ["rl-0:7000"], key_secret: {SECRET} }}, {WAITS} }}"#
        );
        let falling_back =
            synchronous.replace("when_unreachable: allow", "when_unreachable: local");
        let asynchronous = format!("rate_limiting: {{ mode: asynchronous, {service} }}");
        let bucket = "{ bucket: { rate: 10/s, burst: 10 } }";
        let fixed = "{ fixed_window: { limit: 10, window: 1m } }";
        let rolling = "{ rolling_window: { limit: 10, window: 1m } }";
        let refused = |model: &str, mode: &str| {
            Err(vec![format!(
                "limit `k`: `model`: `{model}` is not supported {mode}"
            )])
        };
        let no_async_window = "in the asynchronous mode, which runs only `bucket` limits: use a `bucket`, or the synchronous mode for a window";
        for (mode, model, expected) in [
            ("", bucket, Ok(())),
            ("", fixed, Ok(())),
            ("", rolling, Ok(())),
            (LOCAL, bucket, Ok(())),
            (LOCAL, fixed, Ok(())),
            (LOCAL, rolling, Ok(())),
            (&synchronous, bucket, Ok(())),
            (&synchronous, fixed, Ok(())),
            (&synchronous, rolling, Ok(())),
            (&falling_back, bucket, Ok(())),
            (&falling_back, fixed, Ok(())),
            (&falling_back, rolling, Ok(())),
            (&asynchronous, bucket, Ok(())),
            (
                &asynchronous,
                fixed,
                refused("fixed_window", no_async_window),
            ),
            (
                &asynchronous,
                "{ fixed_window: { limit: 10, window: 1d } }",
                refused("fixed_window", no_async_window),
            ),
            (
                &asynchronous,
                rolling,
                refused("rolling_window", no_async_window),
            ),
            (
                &synchronous,
                "{ fixed_window: { limit: 10, window: 1s } }",
                Ok(()),
            ),
            (LOCAL, "{ fixed_window: { limit: 10, window: 1s } }", Ok(())),
        ] {
            assert_eq!(in_mode(mode, model).map(|_| ()), expected, "{mode} {model}");
        }
    }

    /// A window's room is its count: a window of 3 is decided before a bucket of 5.
    #[test]
    fn a_window_is_ordered_by_its_count() {
        let limits = r"
limits:
  - { name: bucket, key: client, model: { bucket: { rate: 100/s, burst: 5 } } }
  - { name: window, key: client, model: { fixed_window: { limit: 3, window: 1s } } }
";
        let yaml = format!(
            r#"
listeners: {{ web: {{ address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }} }}
routes:
  - name: api
    listeners: [web]
    hostnames: [{{ name: a.example.com, falls_through: true }}]
    rules:
      - {{ matches: [{{ path: {{ prefix: /api }} }}], forward: {{ backends: [{{ upstream: u, weight: 1 }}] }}, rate_limits: [bucket, window] }}
upstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}
{LOCAL}"#
        );
        let mut config = config(&yaml);
        config.limits = Some(serde_saphyr::from_str(limits).unwrap());
        let compiled = compile(&config).unwrap();
        let names: Vec<&str> = compiled.rules[0][0]
            .limits
            .iter()
            .map(|limit| limit.name.as_str())
            .collect();
        assert_eq!(names, ["window", "bucket"]);
    }

    /// A health check says everything it does, and nothing that cannot work.
    #[test]
    fn a_health_check_says_everything_and_nothing_that_cannot_work() {
        let with = |upstream: &str| {
            let yaml = format!("listeners: {{}}\nroutes: []\nupstreams: {{ u: {upstream} }}\n");
            compile(&config(&yaml))
                .map(|compiled| compiled.upstreams[0].health_check.clone())
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        let check = |fields: &str| {
            format!(
                "{{ load_balancer: p2c, endpoints: {{ listed: [] }}, protocol: http1, health_check: {{ interval_seconds: 5, timeout_seconds: 2, healthy_threshold: 2, unhealthy_threshold: 3, {fields} }} }}"
            )
        };
        let http = with(&check("probe: { http: { path: /healthz } }"))
            .unwrap()
            .unwrap();
        assert_eq!(
            http.probe,
            Probe::Http {
                path: "/healthz".to_owned()
            }
        );
        let grpc = check("probe: { grpc: { service: \"\" } }").replace("http1", "http2");
        assert!(with(&grpc).is_ok());

        let problem = |upstream: &str| with(upstream).unwrap_err()[0].clone();
        assert!(
            problem(&check("probe: { grpc: { service: x } }"))
                .ends_with("a gRPC health check is for an upstream spoken to in HTTP/2, or has a `port` of its own")
        );
        // On a port of its own it is not spoken as the upstream's traffic is.
        let apart = with(&check("port: 8081, probe: { grpc: { service: x } }")).unwrap();
        assert_eq!(apart.unwrap().port, std::num::NonZeroU16::new(8081));
        for path in ["healthz", "", "/a b", "/a\\r\\nx: y", "/a#b", "/é"] {
            let written = check(&format!("probe: {{ http: {{ path: \"{path}\" }} }}"));
            assert!(
                problem(&written).ends_with("` is not one: from `/`, visible ASCII without `#`"),
                "{path}"
            );
        }
        assert!(with(&check("probe: { http: { path: '/up?deep=1' } }")).is_ok());
        assert!(
            problem(
                &check("probe: { http: { path: / } }")
                    .replace("timeout_seconds: 2", "timeout_seconds: 9")
            )
            .ends_with("a health check's timeout is longer than its interval")
        );
        assert!(
            problem(
                &check("probe: { http: { path: / } }")
                    .replace("healthy_threshold: 2", "healthy_threshold: 0")
            )
            .ends_with("thresholds of at least one")
        );
        // Nothing is left to a default.
        let missing = "{ load_balancer: p2c, endpoints: { listed: [] }, health_check: { interval_seconds: 5, timeout_seconds: 2, probe: { http: { path: / } } } }";
        let yaml = format!("listeners: {{}}\nroutes: []\nupstreams: {{ u: {missing} }}\n");
        assert!(serde_saphyr::from_str::<Config>(&yaml).is_err());
    }

    /// A rule's retries say when and how often, and nothing that could not work.
    #[test]
    fn a_mirror_goes_to_an_upstream_there_is_for_a_share_there_can_be() {
        let with = |mirror: &str| {
            let yaml = format!(
                r#"
listeners: {{ web: {{ address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }} }}
routes:
  - name: r
    listeners: [web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules: [{{ matches: [{{ path: {{ prefix: / }} }}], forward: {{ backends: [{{ upstream: u, weight: 1 }}] }}, filters: [{mirror}] }}]
upstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }}, shadow: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}
"#
            );
            compile(&config(&yaml))
                .map(|compiled| {
                    compiled
                        .rule(RuleId { route: 0, rule: 0 })
                        .unwrap()
                        .mirrors
                        .clone()
                })
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        let mirror = |upstream: &str, numerator: u32, denominator: u32| {
            format!(
                "{{ type: request_mirror, upstream: {upstream}, fraction: {{ numerator: {numerator}, denominator: {denominator} }} }}"
            )
        };
        let all = with(&mirror("shadow", 1, 1)).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(
            all[0].upstream,
            UpstreamId(0),
            "upstreams are numbered by name"
        );
        assert!((0..100).all(|random| all[0].takes(random)));
        let quarter = with(&mirror("shadow", 1, 4)).unwrap();
        assert_eq!(
            (0..400).filter(|&random| quarter[0].takes(random)).count(),
            100
        );
        // Two mirrors, both kept, in order.
        let two = with(&format!(
            "{}, {}",
            mirror("shadow", 1, 1),
            mirror("u", 1, 2)
        ))
        .unwrap();
        assert_eq!(two.len(), 2);
        assert_eq!(two[1].upstream, UpstreamId(1));
        // None of them: nothing to do.
        assert!(with(&mirror("shadow", 0, 1)).unwrap().is_empty());

        let problems = |mirror: &str| with(mirror).unwrap_err();
        assert!(problems(&mirror("elsewhere", 1, 1))[0].contains("`elsewhere`"));
        assert!(problems(&mirror("shadow", 1, 0))[0].contains("1/0"));
        assert!(problems(&mirror("shadow", 2, 1))[0].contains("2/1"));
        assert!(
            serde_saphyr::from_str::<Filter>("{ type: request_mirror, upstream: shadow }").is_err(),
            "a share is stated"
        );
    }

    #[test]
    fn a_retry_says_when_and_how_often_and_nothing_that_cannot_work() {
        let with = |retry: &str| {
            let yaml = format!(
                r#"
listeners: {{ web: {{ address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }} }}
routes:
  - name: r
    listeners: [web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules: [{{ matches: [{{ path: {{ prefix: / }} }}], forward: {{ backends: [{{ upstream: u, weight: 1 }}], retry: {retry} }} }}]
upstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}
"#
            );
            compile(&config(&yaml))
                .map(|compiled| {
                    compiled
                        .rule(RuleId { route: 0, rule: 0 })
                        .unwrap()
                        .retry()
                        .cloned()
                })
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        let retry = with("{ attempts: 2, http_statuses: [502, 503], grpc_statuses: [UNAVAILABLE], on_timeout: false, backoff_base_ms: 25, backoff_max_ms: 250 }")
            .unwrap()
            .unwrap();
        assert!(retry.on_status(503) && !retry.on_status(500));
        assert!(retry.on_grpc(14) && !retry.on_grpc(13) && !retry.on_grpc(99));
        assert!(!retry.on_timeout);
        assert_eq!(retry.backoff_base, std::time::Duration::from_millis(25));

        // A timeout is a reason of its own: a retry for nothing else is one that can happen.
        let retry =
            with("{ attempts: 1, on_timeout: true, backoff_base_ms: 25, backoff_max_ms: 250 }")
                .unwrap()
                .unwrap();
        assert!(retry.on_timeout && !retry.on_status(502));

        // Stated, whichever way: nothing is implied.
        assert!(
            serde_saphyr::from_str::<crate::Retry>(
                "{ attempts: 1, http_statuses: [503], backoff_base_ms: 25, backoff_max_ms: 250 }"
            )
            .is_err(),
            "`on_timeout` is stated"
        );

        let problems = |retry: &str| with(retry).unwrap_err();
        let base = "on_timeout: false, backoff_base_ms: 25, backoff_max_ms: 250";
        assert!(
            problems(&format!("{{ attempts: 0, http_statuses: [503], {base} }}"))[0]
                .ends_with("`retry.attempts` is 0: from 1 to 5")
        );
        assert!(
            problems(&format!("{{ attempts: 6, http_statuses: [503], {base} }}"))[0]
                .contains("from 1 to 5")
        );
        // Of no status and no `on_timeout`, a retry still sends on a try that could not
        // connect, as Gateway API's retry of no codes asks.
        assert!(with(&format!("{{ attempts: 1, {base} }}")).is_ok());
        assert!(
            problems(&format!("{{ attempts: 1, http_statuses: [200], {base} }}"))[0]
                .ends_with("only 4xx and 5xx")
        );
        assert!(
            problems(&format!("{{ attempts: 1, grpc_statuses: [OK], {base} }}"))[0]
                .contains("`OK`")
        );
        assert!(
            problems(&format!(
                "{{ attempts: 1, grpc_statuses: [unavailable], {base} }}"
            ))[0]
                .contains("`unavailable`")
        );
        assert!(
            problems(
                "{ attempts: 1, http_statuses: [503], on_timeout: false, backoff_base_ms: 300, backoff_max_ms: 250 }"
            )[0]
            .ends_with("no more than its most")
        );
    }

    #[test]
    fn a_rule_states_its_timeouts_or_leaves_them_to_the_fixed_clocks() {
        let with = |forward: &str| {
            let yaml = format!(
                r#"
listeners: {{ web: {{ address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }} }}
routes:
  - name: r
    listeners: [web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules: [{{ matches: [{{ path: {{ prefix: / }} }}], forward: {{ backends: [{{ upstream: u, weight: 1 }}]{forward} }} }}]
upstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}
"#
            );
            compile(&config(&yaml))
                .map(|compiled| {
                    compiled
                        .rule(RuleId { route: 0, rule: 0 })
                        .unwrap()
                        .timeouts()
                        .cloned()
                })
                .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        assert_eq!(with("").unwrap(), None, "unstated: the fixed clocks");
        assert_eq!(
            with(", timeouts: { request_ms: 1500 }").unwrap(),
            Some(CompiledTimeouts {
                request: Some(Timeout::After(std::time::Duration::from_millis(1500))),
                backend_request: None,
                tunnel_idle: None,
            })
        );
        assert_eq!(
            with(", timeouts: { request_ms: 1500, backend_request_ms: 500 }").unwrap(),
            Some(CompiledTimeouts {
                request: Some(Timeout::After(std::time::Duration::from_millis(1500))),
                backend_request: Some(Timeout::After(std::time::Duration::from_millis(500))),
                tunnel_idle: None,
            })
        );
        // A try may take no longer than the request it is a try of: Gateway API's own rule,
        // which a request of no limit at all does not bound.
        assert!(
            with(", timeouts: { request_ms: 500, backend_request_ms: 1500 }").unwrap_err()[0]
                .ends_with("`backend_request_ms` is 1500: no more than `request_ms`, 500")
        );
        assert!(with(", timeouts: { request_ms: 500, backend_request_ms: 500 }").is_ok());
        assert!(with(", timeouts: { request_ms: 0, backend_request_ms: 1500 }").is_ok());
        assert!(with(", timeouts: { request_ms: 1500, backend_request_ms: 0 }").is_ok());
        assert!(with(", timeouts: { backend_request_ms: 1500 }").is_ok());
        // Gateway API's `0s`: that clock is off.
        assert_eq!(
            with(", timeouts: { request_ms: 0 }").unwrap(),
            Some(CompiledTimeouts {
                request: Some(Timeout::Off),
                backend_request: None,
                tunnel_idle: None,
            })
        );
        // One spelling: `timeouts` saying nothing is its absence written another way.
        assert!(with(", timeouts: {}").unwrap_err()[0].ends_with("`timeouts` states no timeout"));
        // A WebSocket's idle bound, alone: the fixed clocks still bound the handshake.
        assert_eq!(
            with(", timeouts: { tunnel_idle_ms: 300000 }").unwrap(),
            Some(CompiledTimeouts {
                request: None,
                backend_request: None,
                tunnel_idle: Some(std::time::Duration::from_secs(300)),
            })
        );
        assert!(with(", timeouts: { tunnel_idle_ms: 1 }").is_ok());
        assert!(
            with(", timeouts: { tunnel_idle_ms: 0 }").unwrap_err()[0]
                .ends_with("`tunnel_idle_ms` is 0: at least 1")
        );
        assert!(
            serde_saphyr::from_str::<crate::Timeouts>("{ request: 10 }").is_err(),
            "an unknown field"
        );
        // A try's clock is `backend_request_ms`, or the fixed clocks where the rule states no
        // timeout at all. With neither — `request` alone, or a `backend_request_ms` of none —
        // nothing ends a try but the request's own deadline, and then nothing is left to try
        // with.
        let retry =
            "retry: { attempts: 1, on_timeout: true, backoff_base_ms: 25, backoff_max_ms: 250 }";
        for timeouts in [
            "request_ms: 1500",
            "request_ms: 0",
            "backend_request_ms: 0",
            "request_ms: 1500, backend_request_ms: 0",
        ] {
            assert!(
                with(&format!(", timeouts: {{ {timeouts} }}, {retry}")).unwrap_err()[0]
                    .ends_with("`on_timeout` with no clock of a try's own to run out"),
                "{timeouts}"
            );
        }
        for timeouts in [
            "backend_request_ms: 500",
            "request_ms: 1500, backend_request_ms: 500",
        ] {
            assert!(
                with(&format!(", timeouts: {{ {timeouts} }}, {retry}")).is_ok(),
                "{timeouts}"
            );
        }
        assert!(
            with(&format!(", {retry}")).is_ok(),
            "the fixed clocks are a try's"
        );
        assert!(
            with(&format!(", timeouts: {{ tunnel_idle_ms: 60000 }}, {retry}")).is_ok(),
            "an idle bound alone leaves the fixed clocks a try's"
        );
    }

    /// A private key is never printed, whatever prints the config.
    #[test]
    fn a_private_key_is_not_shown() {
        let certificate = crate::Certificate {
            chain: "the chain".to_owned(),
            key: "the secret".to_owned(),
        };
        let shown = format!("{certificate:?}");
        assert!(shown.contains("the chain"), "{shown}");
        assert!(!shown.contains("the secret"), "{shown}");
    }

    #[test]
    fn every_listener_has_a_router_of_the_routes_that_are_for_it() {
        let two = r#"
listeners:
  public: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
  internal: { address: "127.0.0.1:9090", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
  idle: { address: "127.0.0.1:9091", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: site
    listeners: [public]
    hostnames: [{ name: "*", falls_through: true }]
    rules: [{ matches: [{ path: { prefix: / } }], forward: { backends: [{ upstream: u, weight: 1 }] } }]
  - name: metrics
    listeners: [internal, public]
    hostnames: [{ name: metrics.internal, falls_through: true }]
    rules: [{ matches: [{ path: { prefix: / } }], forward: { backends: [{ upstream: u, weight: 1 }] } }]
upstreams: { u: { load_balancer: p2c, endpoints: { listed: [] } } }
"#;
        let compiled = compile(&config(two)).unwrap();
        let names: Vec<&str> = compiled.listeners.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, ["idle", "internal", "public"]);
        assert_eq!(compiled.listeners[2].address.to_string(), "[::]:8080");
        assert_eq!(compiled.listeners[2].protocol, Protocol::Http);

        assert_eq!(route_on(&compiled, "public", "example.com"), Some((0, 0)));
        assert_eq!(
            route_on(&compiled, "public", "metrics.internal"),
            Some((1, 0))
        );
        assert_eq!(
            route_on(&compiled, "internal", "metrics.internal"),
            Some((1, 0))
        );
        assert_eq!(route_on(&compiled, "internal", "example.com"), None);
        // A listener no route is for answers nothing, which is valid.
        assert_eq!(route_on(&compiled, "idle", "example.com"), None);
    }
}
