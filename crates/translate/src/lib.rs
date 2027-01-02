//! Translation: the Kubernetes objects a control plane watches, into the config one data
//! plane runs ([04 §2](../../../docs/04-control-plane.md)).
//!
//! A pure crate: no I/O, no clocks. [`translate`] is a function of the objects and of the
//! data plane's own settings, so that its tests need no cluster, and the control plane and
//! its admission webhook translate alike.
//!
//! **It never fails as a whole.** What it cannot translate is left out, object by object,
//! and said in its report. So far it translates Ingresses whose rules route paths, of any
//! path type and on any host, and whose default backend takes the rest, to a Service's
//! port, and that carry no annotations but EdgeRush's own; an Ingress
//! that asks for anything more is left out whole, reported as not supported yet, rather
//! than translated in part. A path whose Service, or port, is not there, or whose port's
//! `appProtocol` the gateway does not speak, is translated with an invalid backend, answered
//! 500, and reported too. An Ingress is served on the Ingress HTTP port, and hosts its `tls`
//! lists on the Ingress HTTPS port as well, with their Secret's certificate, read as the data plane reads one; a host whose Secret
//! is not there, cannot be used or does not cover it is refused over HTTPS, and reported.
//! Over plain HTTP, a host its `tls` lists is redirected there, secured or not, unless the
//! data plane's settings or the Ingress's `gateway.edgerush.dev/https-redirect` annotation
//! say not, and is served over plain HTTP only where they do.
//!
//! Where the data plane is a Gateway, its class is checked to name this controller and
//! each of its listeners accepted, or refused and why ([`gateway`]); the ports those
//! accepted state are the data plane's listeners ([`listeners`]), with Ingress's own two
//! where no listener of the Gateway is on them and an Ingress is served there, and nothing
//! else, whether the Gateway is there or not; each HTTPRoute that names it is attached to the listeners that take it,
//! and each listener's hostname claimed for isolation ([`http_route`]), and its rules
//! translated: matches and backends, a rule with what translation does not take yet
//! answering 500 by itself, one whose matches cannot be built left out.
//! Every host a claim of one API takes from the other's is said.
//!
//! Where the data plane limits, each rule that forwards, of either API, is under the
//! DataPlane's limits and those of the RateLimitPolicies on its way to it, less those a
//! more specific one ignores, each named on the rule (`rate_limits`).

use backend_tls::{Outcome, Policies};
use cluster::Indexed;
use edgerush_certificates::Identity;
use edgerush_config::{
    Backend, Certificate, ClientValidationMode, Config, Cors, DataPlane, Endpoints, Filter,
    Forward, Global, GrpcMethod, Header, HeaderChanges, Hostname, Limit, Limits, Listener,
    ListenerCertificate, LoadBalancer, MOST_LIMITS, Match, PathMatch, PatternSizes, Protocol,
    Query, RateLimitMode, RateLimitService, RateLimitSynchronous, RateLimiting, Redirect, Route,
    Rule, Scheme, SharingHostname, SharingListener, StatedNames, TcpRoute, TlsRoute, UdpRoute,
    Upstream, UpstreamProtocol, UpstreamTls, ValueMatch, WellKnownAuthorities, Wildcard, check,
    is_spiffe_id,
};
use edgerush_gateway_api::backend_tls_policy::BackendTLSPolicy;
use edgerush_gateway_api::gateway::Gateway;
use edgerush_gateway_api::gateway_class::GatewayClass;
use edgerush_gateway_api::grpc_route::GRPCRoute;
use edgerush_gateway_api::http_route::HTTPRoute;
use edgerush_gateway_api::listener_set::ListenerSet;
use edgerush_gateway_api::reference_grant::ReferenceGrant;
use edgerush_gateway_api::tcp_route::TCPRoute;
use edgerush_gateway_api::tls_route::TLSRoute;
use edgerush_gateway_api::udp_route::UDPRoute;
use edgerush_planes::access_policy::AccessPolicy;
use edgerush_planes::auth_policy::AuthPolicy;
use edgerush_planes::rate_limit_policy::RateLimitPolicy;
use edgerush_planes::route_policy::RoutePolicy;
use edgerush_planes::traffic_policy::TrafficPolicy;
use filter::{Asked, Naming, Unserved};
use k8s_openapi::api::core::v1::{ConfigMap, Namespace, Secret, Service};
use k8s_openapi::api::networking::v1::{
    Ingress, IngressBackend, IngressClass, IngressServiceBackend,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time};
use serde::Deserialize;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::btree_map::Entry;
use std::fmt;

mod access_policy;
mod auth;
mod backend_tls;
mod cluster;
mod events;
mod filter;
pub mod gateway;
mod grpc_route;
pub mod http_route;
pub mod key_fetch;
pub mod listeners;
mod rate_limits;
mod route_policy;
pub mod status;
mod tcp_route;
mod tls_route;
mod tracing;
mod traffic_policy;
mod udp_route;

pub use access_policy::{ACCESS_AFFECTED, access_policy_refused_alone};
pub use auth::{AUTH_AFFECTED, Failing, FetchedKeys, auth_policy_refused_alone, fetched_urls};
pub use events::Told;
pub use filter::filter_refused_alone;
pub use gateway::{
    Allowed, GatewayOutcome, ListenerOutcome, ListenerProblem, Namespaces, Requirement, Selector,
    SetOutcome,
};
pub use http_route::{Attachment, NotAttached, ParentOutcome, RouteOutcome, Taken};
pub use rate_limits::{
    AFFECTED, AcceptedPolicy, OnNoRoute, data_plane_limit, policy_refused_alone,
};
pub use route_policy::{ROUTE_AFFECTED, route_policy_refused_alone};
pub use status::{
    AccessPolicyStatus, AuthPolicyStatus, Condition, GatewayStatus, LimitPolicyStatus,
    ListenerSetStatus, ListenerStatus, ParentStatus, PolicyStatus, RoutePolicyStatus, RouteStatus,
    TrafficPolicyStatus,
};
pub use tracing::{PlaneCollector, PlaneTracing};
pub use traffic_policy::traffic_policy_refused_alone;

/// The controller an IngressClass names to be served by EdgeRush (02 §2).
pub const CONTROLLER: &str = "edgerush.dev/ingress-controller";

/// The controller a GatewayClass names to be served by EdgeRush (02 §2).
pub const GATEWAY_CONTROLLER: &str = "edgerush.dev/gateway-controller";

/// The data plane's own settings, which in a cluster are its `DataPlane` resource's
/// ([05 §1](../../../docs/05-operator.md)).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plane {
    /// The SPIFFE ID its data plane's certificate carries, which the config stream knows it
    /// by and serves this config to alone, refusing any other
    /// ([05 §3](../../../docs/05-operator.md)): its DataPlane's in a cluster, stated or left
    /// out in a settings file, and then any data plane the stream's authorities vouch for is
    /// served it. The stream's alone: translation never reads it.
    #[serde(default, deserialize_with = "spiffe_id")]
    pub id: Option<String>,
    /// The IngressClass whose Ingresses it serves, if it serves Ingress: none, and no
    /// Ingress is its, whatever its class ([05 §3](../../../docs/05-operator.md)).
    #[serde(default)]
    pub ingress_class: Option<String>,
    /// The Gateway it is, if it serves the Gateway API, written `<namespace>/<name>`
    /// ([04 §2](../../../docs/04-control-plane.md)). Only then are the Gateway API's kinds
    /// followed (04 §1).
    #[serde(default)]
    pub gateway: Option<GatewayName>,
    /// What Gateway API has no field for, by port: each applied to the data plane's
    /// listener bound to that port; a port not here has the control plane's defaults
    /// ([04 §2](../../../docs/04-control-plane.md)).
    #[serde(default)]
    pub ports: BTreeMap<u16, PortSettings>,
    /// What each port is bound on (04 §2).
    #[serde(default)]
    pub ip_family: IpFamily,
    /// The port an Ingress's hosts are served on over plain HTTP, where no listener of the
    /// Gateway names them: bound only while one is, and shared with the Gateway's listener
    /// there if that is `HTTP` (04 §2).
    #[serde(default = "http_port")]
    pub ingress_http_port: u16,
    /// The port an Ingress's TLS hosts are served on, where no listener of the Gateway names
    /// them: bound only while one is, and shared with the Gateway's listener there if that
    /// is `HTTPS` (04 §2).
    #[serde(default = "https_port")]
    pub ingress_https_port: u16,
    /// The cluster's DNS domain, which a Service's name ends in: `cluster.local` unless the
    /// cluster was set up otherwise.
    pub cluster_domain: String,
    /// Whether an Ingress host stays a candidate on hosts a more specific claim also covers:
    /// false is nginx's way ([04 §5](../../../docs/04-control-plane.md)).
    pub ingress_hosts_fall_through: bool,
    /// Whether a request over plain HTTP to a host an Ingress secures is redirected to
    /// HTTPS, as ingress-nginx's `ssl-redirect` has it; an Ingress may say otherwise for its
    /// own routes ([04 §5](../../../docs/04-control-plane.md)).
    pub ingress_https_redirect: bool,
    /// How long, in seconds, a client may keep that redirect: stated, as a browser may
    /// otherwise keep a permanent one for ever, and go on to a host no longer served over
    /// HTTPS ([04 §5](../../../docs/04-control-plane.md)).
    pub ingress_https_redirect_max_age: u32,
    /// The certificates, in PEM, of the authorities trusted to vouch for a backend reached
    /// over TLS: a Service port whose `appProtocol` is `kubernetes.io/wss`. None, and such
    /// a backend is answered 500.
    #[serde(default)]
    pub backend_authorities: Vec<String>,
    /// The certificates, in PEM, of the authorities the control plane's own system trusts,
    /// which a BackendTLSPolicy's `wellKnownCACertificates: System` asks to be trusted
    /// ([04 §2](../../../docs/04-control-plane.md)): read by the control plane from its
    /// system as it starts, never from the settings. None, and such a policy's backends
    /// fail closed.
    #[serde(skip)]
    pub system_authorities: Vec<String>,
    /// The data plane's own settings, as its config states them
    /// ([07 §1](../../../docs/07-config-and-dsl.md)), written into every config as they are.
    #[serde(default)]
    pub data_plane: DataPlane,
    /// How the data plane enforces its rate limits, and the limits every request it forwards
    /// is under ([05 §1](../../../docs/05-operator.md)), written into every config as they
    /// are. None, and its configs have no rate limiting and no limits.
    #[serde(default)]
    pub rate_limiting: Option<PlaneRateLimiting>,
    /// How the data plane traces its requests ([05 §1](../../../docs/05-operator.md)). None,
    /// and its configs trace none.
    #[serde(default)]
    pub tracing: Option<Box<PlaneTracing>>,
}

/// How a data plane enforces its rate limits, and its global limits: a DataPlane's
/// `rateLimiting` ([05 §1](../../../docs/05-operator.md)), and in the modes that share counts
/// what its ControlPlane's rate-limiting service gives it (05 §2).
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaneRateLimiting {
    /// Which mode.
    pub mode: PlaneRateLimitMode,
    /// Bytes the limits' keys may hold, as the config's `rate_limiting.max_key_bytes`:
    /// stated by the control plane where the mode keeps keys, worked out from the
    /// DataPlane's memory limit and workers where it leaves it out; none where it declares
    /// no memory limit either, for the data plane to work out from its cgroup's.
    #[serde(default)]
    pub max_key_bytes: Option<u64>,
    /// The limits every request the data plane forwards is under, each written as the
    /// limits file writes one ([07 §2](../../../docs/07-config-and-dsl.md)).
    #[serde(default)]
    pub global: Vec<Limit>,
    /// The rate-limiting service, as the config's `rate_limiting.service`: the modes that
    /// share counts' alone.
    #[serde(default)]
    pub service: Option<RateLimitService>,
    /// How a request waits for its owner, as the config's `rate_limiting.synchronous`: the
    /// synchronous mode's alone.
    #[serde(default)]
    pub synchronous: Option<RateLimitSynchronous>,
    /// The certificate the data plane shows the service's pods, its own, which
    /// `service.tls.certificate` names: put among the config's certificates by that name.
    /// The control plane's to fill in from the DataPlane's Secret, never a settings file's.
    #[serde(skip)]
    pub certificate: Option<Certificate>,
}

/// A data plane's mode of rate limiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaneRateLimitMode {
    /// None enforced, nothing counted; the limits validated.
    #[default]
    Off,
    /// Each process on what it sees alone.
    Local,
    /// The key's owner in the rate-limiting service decides every request.
    Synchronous,
    /// Each process decides from its copies of the keys and shares what it admitted through
    /// the rate-limiting service every cycle.
    Asynchronous,
}

impl PlaneRateLimiting {
    /// The config's `rate_limiting` of it.
    fn written(&self) -> RateLimiting {
        RateLimiting {
            mode: match self.mode {
                PlaneRateLimitMode::Off => RateLimitMode::Off,
                PlaneRateLimitMode::Local => RateLimitMode::Local,
                PlaneRateLimitMode::Synchronous => RateLimitMode::Synchronous,
                PlaneRateLimitMode::Asynchronous => RateLimitMode::Asynchronous,
            },
            max_key_bytes: self.max_key_bytes,
            service: self.service.clone(),
            synchronous: self.synchronous.clone(),
            experimental_header_keys: None,
        }
    }

    /// Writes it into `config`: its `rate_limiting`, and among its certificates the one the
    /// data plane shows the service's pods, by the name its TLS gives it.
    fn write_into(&self, config: &mut Config) {
        config.rate_limiting = Some(self.written());
        let named = self
            .service
            .as_ref()
            .and_then(|service| service.tls.as_ref())
            .map(|tls| tls.certificate.clone());
        if let (Some(name), Some(certificate)) = (named, &self.certificate) {
            config.certificates.insert(name, certificate.clone());
        }
    }
}

/// A [`Plane`]'s `id`, refused unless it is a SPIFFE ID.
fn spiffe_id<'de, D: serde::Deserializer<'de>>(read: D) -> Result<Option<String>, D::Error> {
    let id = String::deserialize(read)?;
    if is_spiffe_id(&id) {
        Ok(Some(id))
    } else {
        Err(serde::de::Error::custom(format!(
            "`{id}` is not a SPIFFE ID: spiffe://, a trust domain, then the workload's path"
        )))
    }
}

/// 80, where an Ingress's hosts are served over plain HTTP unless the settings say
/// otherwise.
fn http_port() -> u16 {
    80
}

/// 443, where an Ingress's TLS hosts are served unless the settings say otherwise.
fn https_port() -> u16 {
    443
}

/// What a port's listener is set up with that Gateway API has no field for
/// ([04 §2](../../../docs/04-control-plane.md)): each left out has the control plane's
/// default, written as the data plane's config states it ([07 §1](../../../docs/07-config-and-dsl.md)).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortSettings {
    /// HTTP/3 as well, on the same port over UDP: an `https` port's alone.
    #[serde(default)]
    pub http3: Option<edgerush_config::Http3>,
    /// Whether every connection starts with a PROXY protocol header; `off` by default.
    #[serde(default)]
    pub proxy_protocol: Option<edgerush_config::ListenerProxyProtocol>,
    /// Whom its requests' forwarding headers are believed from; by default no one, the
    /// headers only a trusted proxy may send being `Forwarded`, `X-Real-IP` and
    /// `X-Forwarded-*`.
    #[serde(default)]
    pub forwarding: Option<edgerush_config::Forwarding>,
    /// Whether each request is given an ID of its own; `generate` by default.
    #[serde(default)]
    pub request_id: Option<edgerush_config::RequestId>,
    /// Whether its HTTP listener's `X-Forwarded-Client-Cert` is the gateway's alone, telling
    /// upstreams of the certificate a client showed where it verified; off by default.
    #[serde(default)]
    pub forward_client_certificate: bool,
    /// What its HTTP listener makes of the parameters on a request path's segments; part of
    /// their segments by default, and matched so.
    #[serde(default)]
    pub path_parameters: edgerush_config::PathParameters,
    /// Where a record of each of its requests, or of its UDP listener's sessions, is
    /// written; nowhere by default.
    #[serde(default)]
    pub access_log: Option<edgerush_config::AccessLog>,
    /// How long, in seconds, a tunnel of the `tcp` or `tls` listener on it, or of an `https`
    /// one for the connections it passes through, may carry nothing either way before both
    /// its ends are closed; the data plane's hour by default.
    #[serde(default)]
    pub tunnel_idle_seconds: Option<u64>,
    /// How long, in seconds, a session of the UDP listener on it may carry nothing before it
    /// is ended; the data plane's 60 by default ([24 §3](../../../docs/24-udp-proxying.md)).
    #[serde(default)]
    pub session_idle_seconds: Option<u64>,
    /// How many answers a session of the UDP listener on it expects for each datagram its
    /// client sends; none by default, a session ending when idle alone (24 §3).
    #[serde(default)]
    pub session_answers: Option<u32>,
}

/// What a data plane's ports are bound on ([04 §2](../../../docs/04-control-plane.md)).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpFamily {
    /// `0.0.0.0`: IPv4, which binds wherever there is a network.
    #[default]
    Ipv4,
    /// `[::]`, which takes IPv4 as well wherever the host has it; the Service says which
    /// the cluster reaches.
    Ipv6,
    /// The same socket, the Service reached over both.
    Dual,
}

/// The Gateway a data plane is, by namespace and name: `<namespace>/<name>` as written.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
pub struct GatewayName {
    /// Its namespace.
    pub namespace: String,
    /// Its name.
    pub name: String,
}

impl TryFrom<String> for GatewayName {
    type Error = String;

    fn try_from(written: String) -> Result<Self, String> {
        let invalid = || format!("`{written}` is not <namespace>/<name>");
        let (namespace, name) = written.split_once('/').ok_or_else(invalid)?;
        if !is_label(namespace) || !name.split('.').all(is_label) || name.len() > 253 {
            return Err(invalid());
        }
        Ok(Self {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
        })
    }
}

impl fmt::Display for GatewayName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.namespace, self.name)
    }
}

/// Whether `label` is a DNS label, as a namespace's name is and each of a Gateway's
/// name's parts.
fn is_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// The objects translated.
#[derive(Debug, Clone, Default)]
pub struct Cluster {
    /// Every IngressClass seen.
    pub ingress_classes: Vec<IngressClass>,
    /// Every Ingress seen, whatever its class.
    pub ingresses: Vec<Ingress>,
    /// Every Service seen.
    pub services: Vec<Service>,
    /// Every Secret seen: those Ingresses' `tls` names hold their certificates.
    pub secrets: Vec<Secret>,
    /// Whether the Secrets Ingresses' `tls` names are taken as they will be in the
    /// cluster, securing their hosts as named and not looked at: the admission webhook's,
    /// which judges an Ingress alone (04 §3). The control plane's translation always looks.
    pub secrets_assumed: bool,
    /// Every GatewayClass seen, where the data plane is a Gateway: the Gateway API's kinds
    /// are followed only then (04 §1), and those its install does not serve are none.
    pub gateway_classes: Vec<GatewayClass>,
    /// Every Gateway seen.
    pub gateways: Vec<Gateway>,
    /// Every ListenerSet seen, where the data plane is a Gateway: one attached to it, as
    /// its `allowedListeners` lets, adds listeners of its own (04 §2).
    pub listener_sets: Vec<ListenerSet>,
    /// Every HTTPRoute seen.
    pub http_routes: Vec<HTTPRoute>,
    /// Every GRPCRoute seen.
    pub grpc_routes: Vec<GRPCRoute>,
    /// Every TLSRoute seen.
    pub tls_routes: Vec<TLSRoute>,
    /// Every TCPRoute seen.
    pub tcp_routes: Vec<TCPRoute>,
    /// Every UDPRoute seen.
    pub udp_routes: Vec<UDPRoute>,
    /// Every ReferenceGrant seen.
    pub reference_grants: Vec<ReferenceGrant>,
    /// Every BackendTLSPolicy seen.
    pub backend_tls_policies: Vec<BackendTLSPolicy>,
    /// Every ConfigMap seen, for the CA certificates BackendTLSPolicies name.
    pub config_maps: Vec<ConfigMap>,
    /// Every RateLimitPolicy seen: each adds limits to what it targets, and may remove less
    /// specific ones, on Gateway API's objects and on Ingresses alike (04 §4).
    pub rate_limit_policies: Vec<RateLimitPolicy>,
    /// Every AuthPolicy seen: the most specific of those on a rule's objects says what its
    /// requests must carry, on Gateway API's objects and on Ingresses alike (04 §4).
    pub auth_policies: Vec<AuthPolicy>,
    /// Every RoutePolicy seen: a rule has each setting from the most specific of those on its
    /// objects that states it, on Gateway API's objects and on Ingresses alike (04 §4).
    pub route_policies: Vec<RoutePolicy>,
    /// Every AccessPolicy seen: a rule, and a TCP, TLS or UDP route, is under every one on its
    /// objects, on Gateway API's objects and on Ingresses alike (04 §4).
    pub access_policies: Vec<AccessPolicy>,
    /// Every TrafficPolicy seen: a Service has each setting from the oldest that states it on
    /// it ([04 §4](../../../docs/04-control-plane.md)).
    pub traffic_policies: Vec<TrafficPolicy>,
    /// Every Filter seen: each done to the requests of the rules that name it (04 §4).
    pub filters: Vec<edgerush_planes::filter::Filter>,
    /// What the control plane holds of each key set an AuthPolicy's issuer is fetched from,
    /// by its URL (04 §4): an issuer whose URL is not here was never fetched.
    pub fetched: BTreeMap<String, FetchedKeys>,
    /// What the platform allows of the key sets fetched, as its PlatformDefaults says it
    /// (05 §4): none said, any host over https alone.
    pub key_fetch: key_fetch::KeyFetch,
    /// Every Namespace seen, where the data plane is a Gateway: their labels are what a
    /// listener's selector of namespaces matches.
    pub namespaces: Vec<Namespace>,
    /// The namespaces the control plane watches, where it watches some and not all: no
    /// object of another is seen, so a reference into one is said as such (04 §9). None for
    /// every namespace.
    pub watched: Option<Vec<String>>,
    /// The labels the data plane's GatewayClass carries where a ControlPlane's control
    /// plane translates it: those the operator makes its class with, so that a class of its
    /// name it did not make is not taken, as the operator refuses it
    /// ([05 §3](../../../docs/05-operator.md)). None where classes are written by hand, as
    /// for the development harness.
    pub gateway_class_labels: Option<BTreeMap<String, String>>,
}

/// A data plane's config, and what could not go into it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Translation {
    /// The config.
    pub config: Config,
    /// What was left out, and why, object by object.
    pub report: Vec<Finding>,
    /// How many Ingresses were passed over as another data plane's: of another class, or of
    /// none.
    pub passed_over: usize,
    /// Paths of Ingresses translated whose backend is not there, answered 500 until it is.
    pub unresolved: Vec<Unresolved>,
    /// What of Ingresses translated is not served as their `tls` lists it.
    pub tls: Vec<TlsFinding>,
    /// Paths of Ingresses translated that never take a request: another rule, older, has
    /// the same path on the same host.
    pub shadowed: Vec<Shadowed>,
    /// The Ingresses a route of which is in the config, in the order they rank: those whose
    /// status carries the data plane's addresses (04 §6).
    pub served: Vec<Object>,
    /// Every Ingress of the data plane's class, served or not, in the order they rank:
    /// those whose status is this data plane's to write.
    pub claimed: Vec<Object>,
    /// The data plane's Gateway, where it names one that is there and this controller's:
    /// what its status is to say of it.
    pub gateway: Option<GatewayOutcome>,
    /// Each HTTPRoute that names that Gateway among its parents, and what became of each
    /// such parent.
    pub http_routes: Vec<RouteOutcome>,
    /// Each GRPCRoute that does, and what became of each such parent.
    pub grpc_routes: Vec<RouteOutcome>,
    /// Each TLSRoute that does, and what became of each such parent.
    pub tls_routes: Vec<RouteOutcome>,
    /// Each TCPRoute that does, and what became of each such parent.
    pub tcp_routes: Vec<RouteOutcome>,
    /// Each UDPRoute that does, and what became of each such parent.
    pub udp_routes: Vec<RouteOutcome>,
    /// What that Gateway's status is to say (04 §6).
    pub gateway_status: Option<GatewayStatus>,
    /// What each of those routes' status is to say of those parents, in their order, the
    /// HTTPRoutes' first.
    pub route_statuses: Vec<RouteStatus>,
    /// What each BackendTLSPolicy's status is to say of that Gateway, where a route of it
    /// reaches a target of the policy, oldest first, then by namespace and name.
    pub policy_statuses: Vec<PolicyStatus>,
    /// What each RateLimitPolicy's status is to say of the ancestors its targets reach that
    /// this data plane serves: its Gateway, or Ingresses of its class; oldest first, then by
    /// namespace and name (04 §6).
    pub limit_policy_statuses: Vec<LimitPolicyStatus>,
    /// What each AuthPolicy's status is to say of the ancestors its targets reach that this
    /// data plane serves: its Gateway, or Ingresses of its class; oldest first, then by
    /// namespace and name (04 §6).
    pub auth_policy_statuses: Vec<AuthPolicyStatus>,
    /// What each RoutePolicy's status is to say of the ancestors its targets reach that this
    /// data plane serves: its Gateway, or Ingresses of its class; oldest first, then by
    /// namespace and name (04 §6).
    pub route_policy_statuses: Vec<RoutePolicyStatus>,
    /// What each AccessPolicy's status is to say of the ancestors its targets reach that this
    /// data plane serves: its Gateway, or Ingresses of its class; oldest first, then by
    /// namespace and name (04 §6).
    pub access_policy_statuses: Vec<AccessPolicyStatus>,
    /// What each TrafficPolicy's status is to say of each ancestor requests are sent to its
    /// targets for that this data plane serves, its Gateway and its IngressClass, as this
    /// config serves them, oldest first, then by namespace and name.
    pub traffic_policy_statuses: Vec<TrafficPolicyStatus>,
    /// The hosts a claim of one API takes from a claim of the other, which no longer serves
    /// them: said, so that a move from one API to the other meets no surprise (04).
    pub taken: Vec<Taken>,
    /// The version of each RateLimitPolicy that applies, oldest first, then by namespace and
    /// name: its spec, or where that is refused, its version last accepted; none for one
    /// that applies nothing. What [`translate_from`] is to be given next, once the config is
    /// served (04 §4).
    pub rate_limit_policies: Vec<AcceptedPolicy>,
    /// The DataPlane's global limits keyed by what an authentication establishes that are
    /// on no route, as no rule asks for that authentication: what its `Served` condition says
    /// beside what is served (05 §1).
    pub global_on_no_route: Vec<OnNoRoute>,
    /// Why the data plane traces nothing though its settings ask it to: its collector cannot
    /// be used. What its DataPlane's `Served` condition says too (05 §1).
    pub untraced: Option<String>,
}

impl Problem {
    /// Whether this is a note on what is served as the spec has it, not a fault: said, but
    /// no reason to refuse anything (04 §2). A retry's attempts taken as the data
    /// plane's most are one, and a host an Ingress serves over plain HTTP alone served over
    /// HTTPS by a Gateway listener another; so is a rule past half the most limits, a
    /// RateLimitPolicy's target not there or forwarding nothing, which it applies to once
    /// it is there and forwards, or a limit of it on no route, which counts once a rule it
    /// would be on asks for what its key needs, an AuthPolicy's target not there, and a
    /// RoutePolicy's, or one forwarding nothing (04 §4).
    #[must_use]
    pub fn is_note(&self) -> bool {
        matches!(
            self,
            Self::RetryCapped { .. }
                | Self::HostOverTls { .. }
                | Self::Http3GivenWay { .. }
                | Self::LastAcceptedApplies(_)
                | Self::LimitsMany { .. }
                | Self::LimitTargetNotFound { .. }
                | Self::LimitNotForwarding(_)
                | Self::LimitOnNoRoute(_)
                | Self::AuthTargetNotFound { .. }
                | Self::AuthKeysStale { .. }
                | Self::AuthCredentialsNone { .. }
                | Self::AuthSetAside(_)
                | Self::RouteTargetNotFound { .. }
                | Self::RouteNotForwarding(_)
                | Self::AccessTargetNotFound { .. }
                | Self::TrafficTargetNotFound { .. }
        )
    }
}

/// A path whose backend is not there: its Service does not exist, has no such port, or the
/// port's `appProtocol` is one the gateway cannot speak; or whose Ingress names a Filter that
/// is not there or cannot be taken. The path is translated all the same, with an invalid
/// backend in its place, and is answered 500 until what it asks for is there (04 §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unresolved {
    /// The Ingress whose path it is.
    pub object: Object,
    /// The host, as the Ingress names it (`*` for every host).
    pub host: String,
    /// The path and how it is matched, `/api (Prefix)`; none for the Ingress's default
    /// backend.
    pub path: Option<String>,
    /// What is not there: `Service shop/web has no port 81`, `Filter shop/cors does not exist`.
    pub reason: String,
}

impl fmt::Display for Unresolved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (object, host, reason) = (&self.object, &self.host, &self.reason);
        match &self.path {
            Some(path) => write!(
                f,
                "{object}: path {path} on {host} is answered 500: {reason}"
            ),
            None => write!(
                f,
                "{object}: the default backend on {host} is answered 500: {reason}"
            ),
        }
    }
}

/// Something of an Ingress's `tls` that is not served as it lists it (04 §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFinding {
    /// The Ingress.
    pub object: Object,
    /// What.
    pub problem: TlsProblem,
}

/// What of an Ingress's `tls` is not served as it lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsProblem {
    /// An entry without hosts, ignored: a certificate is put on no host its Ingress did not
    /// name, though the certificate may carry it.
    WithoutHosts,
    /// A host a later entry lists again, with another Secret or none: ignored there.
    ListedAgain {
        /// The host.
        host: String,
    },
    /// A host its own Secret does not secure: it is not there, names no certificate that
    /// can be used, does not cover the host, or there is no `https` listener.
    Unsecured {
        /// The host.
        host: String,
        /// Why: `Secret shop/tls does not exist`.
        reason: String,
        /// How it is served instead.
        served: Served,
    },
    /// A host a Gateway listener names on the listener Ingress's TLS hosts share, served
    /// there with that listener's certificate: the Ingress's own Secret is passed over.
    PassedOver {
        /// The host.
        host: String,
        /// The Ingress's own Secret, by namespace and name.
        secret: String,
        /// The Gateway.
        gateway: Object,
        /// Its listener naming the host.
        listener: String,
    },
    /// A host a Gateway TLS listener names on the listener Ingress's TLS hosts share:
    /// passed through to that listener's routes, never served over TLS by the Ingress.
    PassedThrough {
        /// The host.
        host: String,
        /// The Gateway.
        gateway: Object,
        /// Its listener naming the host.
        listener: String,
    },
    /// A host served over TLS on a port whose clients the data plane's Gateway validates
    /// (`spec.tls.frontend`), sharing that port with its HTTPS listeners: its clients are
    /// asked for a certificate the Gateway's CA certificates vouch for, as theirs are, and
    /// held to it as the Gateway's mode holds them, as the host is a listener of its own
    /// there, as an implicit ListenerSet's would be (04 §2).
    ClientsValidated {
        /// The host.
        host: String,
        /// The Gateway.
        gateway: Object,
        /// The port.
        port: u16,
        /// The mode: whether a client that shows none is refused or let through.
        mode: ClientValidationMode,
    },
    /// A host an older Ingress states another Secret for, which is the one served.
    Taken {
        /// The host.
        host: String,
        /// The Ingress's own Secret, by namespace and name.
        secret: String,
        /// The Ingress that has the host first.
        by: Object,
        /// Its Secret, by namespace and name.
        by_secret: String,
        /// Whether both carry their creation times, so that `by` is the one the cluster
        /// takes first; otherwise the two are only known to clash.
        by_age: bool,
    },
}

/// How a host whose own Secret does not secure it is served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Served {
    /// Over plain HTTP alone.
    OverHttpOnly,
    /// Not at all: refused over HTTPS, and redirected there over plain HTTP, as its Ingress
    /// asked for it secured.
    Redirected,
    /// Not at all: there is no `http` listener on the Ingress HTTP port.
    Nowhere,
    /// Over HTTPS too, with another Ingress's Secret, which secures the same host.
    With {
        /// That Ingress.
        by: Object,
        /// Its Secret, by namespace and name.
        secret: String,
    },
}

impl fmt::Display for TlsFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let object = &self.object;
        match &self.problem {
            TlsProblem::WithoutHosts => {
                write!(f, "{object}: a TLS entry without hosts is ignored")
            }
            TlsProblem::ListedAgain { host } => write!(
                f,
                "{object}: {host} is listed again in a later TLS entry, which is ignored for it"
            ),
            TlsProblem::Unsecured {
                host,
                reason,
                served,
            } => match served {
                Served::OverHttpOnly => {
                    write!(f, "{object}: {host} is served over HTTP only: {reason}")
                }
                Served::Redirected => write!(
                    f,
                    "{object}: {host} is refused over HTTPS and redirected there over plain \
                     HTTP: {reason}"
                ),
                Served::Nowhere => write!(f, "{object}: {host} is not served: {reason}"),
                Served::With { by, secret } => write!(
                    f,
                    "{object}: {host} is served over HTTPS with {by}'s Secret {secret}: {reason}"
                ),
            },
            TlsProblem::PassedOver {
                host,
                secret,
                gateway,
                listener,
            } => write!(
                f,
                "{object}: {host} is served with the certificate of {gateway}'s listener \
                 {listener}, which names it, not Secret {secret}"
            ),
            TlsProblem::PassedThrough {
                host,
                gateway,
                listener,
            } => write!(
                f,
                "{object}: {host} is passed through by {gateway}'s TLS listener {listener}, \
                 which names it, and not served over TLS here"
            ),
            TlsProblem::ClientsValidated {
                host,
                gateway,
                port,
                mode: ClientValidationMode::AllowValidOnly,
            } => write!(
                f,
                "{object}: {host}'s clients must show a certificate {gateway}'s client \
                 certificate validation trusts, as port {port} is shared with its HTTPS \
                 listeners, which validate clients"
            ),
            TlsProblem::ClientsValidated {
                host,
                gateway,
                port,
                mode: ClientValidationMode::AllowInsecureFallback,
            } => write!(
                f,
                "{object}: {host}'s clients are asked for a certificate {gateway}'s client \
                 certificate validation trusts, and let through without one, as port {port} \
                 is shared with its HTTPS listeners, which validate clients in \
                 AllowInsecureFallback"
            ),
            TlsProblem::Taken {
                host,
                secret,
                by,
                by_secret,
                by_age,
            } => {
                if *by_age {
                    write!(
                        f,
                        "{object}: {host} is served with {by}'s Secret {by_secret}, which comes \
                         first, not Secret {secret}"
                    )
                } else {
                    write!(
                        f,
                        "{object}: {host} is also {by}'s, with Secret {by_secret}; which Secret \
                         is served depends on which the cluster made first"
                    )
                }
            }
        }
    }
}

/// A match that never takes a request: an older Ingress or HTTPRoute, or an earlier rule of
/// the same one, has it on the same listener and host, matched the same way, and the router
/// ranks the older first, whichever API each is of (04 §1, 07 §1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Shadowed {
    /// The Ingress or HTTPRoute whose match it is.
    pub object: Object,
    /// The host, as the object names it (`*` for every host).
    pub host: String,
    /// The path and how it is matched, and what else the match asks: `/api (Prefix)`,
    /// `/api (Exact) for POST with header x-beta: on`.
    pub path: String,
    /// The object that has it first: older, or as old and first by namespace and name.
    pub by: Object,
    /// Whether both carry their creation times, so that `by` is the one the cluster takes
    /// first. Manifests written by hand do not, and are ranked by name, which may not be
    /// the cluster's order: then the two are only known to clash.
    pub by_age: bool,
}

impl fmt::Display for Shadowed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (object, host, path) = (&self.object, &self.host, &self.path);
        if self.by == self.object {
            write!(
                f,
                "{object}: path {path} on {host} is already an earlier rule's of its own"
            )
        } else if self.by_age {
            let by = &self.by;
            write!(
                f,
                "{object}: path {path} on {host} is already {by}'s, which comes first"
            )
        } else {
            let by = &self.by;
            write!(
                f,
                "{object}: path {path} on {host} is also {by}'s; which takes it depends on \
                 which the cluster made first"
            )
        }
    }
}

/// Something about one object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Its kind, namespace and name.
    pub object: Object,
    /// What about it.
    pub problem: Problem,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.object, self.problem)
    }
}

/// Why a reference of a Gateway API object cannot be followed, as its `ResolvedRefs`
/// condition says it (04 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefReason {
    /// Another namespace's, that no ReferenceGrant there lets it reach, or one the control
    /// plane does not watch (`RefNotPermitted`).
    NotPermitted,
    /// Not there: no such object, no such port of it, or not usable as what it is named
    /// for (`BackendNotFound`; `InvalidCertificateRef` of a certificate).
    NotFound,
    /// Of a group and kind translation does not read (`InvalidKind`;
    /// `InvalidCertificateRef` of a certificate).
    InvalidKind,
    /// Of a protocol the gateway does not speak (`UnsupportedProtocol`).
    UnsupportedProtocol,
    /// Of something translation does not take, such as an ExternalName Service
    /// (`UnsupportedValue`, a reason of the controller's own).
    Unsupported,
    /// Resolved, and covered by a BackendTLSPolicy whose TLS cannot be had: its connections
    /// fail closed. Said, and never the route's `ResolvedRefs`, as the policy's own status
    /// says why.
    FailedClosed,
}

/// A reference that cannot be followed, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefProblem {
    /// Why, as status says it.
    pub reason: RefReason,
    /// Why, as it is said.
    pub why: String,
}

impl RefProblem {
    fn new(reason: RefReason, why: String) -> Self {
        Self { reason, why }
    }
}

impl fmt::Display for RefProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.why)
    }
}

/// A Kubernetes object, by kind, namespace and name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Object {
    /// Its kind.
    pub kind: &'static str,
    /// Its namespace.
    pub namespace: String,
    /// Its name.
    pub name: String,
}

impl Object {
    fn of(kind: &'static str, metadata: &ObjectMeta) -> Self {
        Self {
            kind,
            namespace: namespace(metadata).to_owned(),
            name: metadata.name.clone().unwrap_or_default(),
        }
    }
}

impl fmt::Display for Object {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // An object of no namespace, such as an IngressClass, is the cluster's.
        if self.namespace.is_empty() {
            write!(f, "{} {}", self.kind, self.name)
        } else {
            write!(f, "{} {}/{}", self.kind, self.namespace, self.name)
        }
    }
}

/// Who holds a limit's name, as a finding says it: a policy, or the DataPlane.
fn held_by(by: &Option<Object>) -> String {
    by.as_ref()
        .map_or_else(|| "the DataPlane".to_owned(), ToString::to_string)
}

/// Why an object was left out.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Problem {
    /// It asks for something translation does not do yet.
    #[error("not supported yet: {0}")]
    NotSupportedYet(&'static str),
    /// It is not what Kubernetes allows, which its API server would have refused, or not what
    /// an annotation of EdgeRush's takes.
    #[error("invalid: {0}")]
    Invalid(&'static str),
    /// It asks for what is never served, for what it could be made to do.
    #[error("never served: {0}")]
    NeverServed(&'static str),
    /// An annotation that takes `"true"` or `"false"` has another value.
    #[error("annotation `{0}` is neither \"true\" nor \"false\"")]
    NotBoolean(&'static str),
    /// Translated, it is what the data plane would refuse: its problems, as compiling it
    /// says them.
    #[error("the data plane would refuse it: {0}")]
    Refused(String),
    /// The Ingress HTTP port is a Gateway listener's of another protocol, so its hosts
    /// cannot be served over plain HTTP.
    #[error("port {port}, where Ingress is served over plain HTTP, is bound for {bound}")]
    HttpPortTaken {
        /// The port.
        port: u16,
        /// What it is bound for, as `bound_for` says it.
        bound: &'static str,
    },
    /// The data plane's IngressClass is not there, so no Ingress is its.
    #[error("not among the objects, so no Ingress of the class is translated")]
    ClassMissing,
    /// The data plane's IngressClass is another controller's, so no Ingress is its.
    #[error(
        "names controller `{0}`, not `edgerush.dev/ingress-controller`, so no Ingress of the \
         class is translated"
    )]
    ClassNotOurs(String),
    /// The data plane's Gateway is not there.
    #[error("not among the objects, so nothing of the Gateway API is translated")]
    GatewayMissing,
    /// A ListenerSet naming the data plane's Gateway as its parent, of a namespace the
    /// Gateway's `allowedListeners` does not take: not attached, its listeners not bound.
    #[error("not attached: {0} takes no ListenerSet of its namespace, as its allowedListeners say")]
    ListenerSetNotAllowed(Object),
    /// The data plane's Gateway's GatewayClass is not there.
    #[error("not among the objects, so its Gateway is not translated")]
    GatewayClassMissing,
    /// The data plane's Gateway's GatewayClass is another controller's.
    #[error(
        "names controller `{0}`, not `edgerush.dev/gateway-controller`, so its Gateway is not \
         translated"
    )]
    GatewayClassNotOurs(String),
    /// The data plane's Gateway's GatewayClass names this controller but is not the one the
    /// operator made for this control plane's ControlPlane.
    #[error(
        "is not the class the operator made for this ControlPlane, so its Gateway is not translated"
    )]
    GatewayClassNotMade,
    /// A listener of the data plane's Gateway is not accepted, or is and serves nothing.
    #[error("listener {name}: {}: {problem}", problem.verdict())]
    Listener {
        /// The listener's name.
        name: String,
        /// Why.
        problem: ListenerProblem,
    },
    /// No listener of the data plane's Gateway is served.
    #[error("none of its listeners is served, so it serves nothing")]
    NoListenerServed,
    /// A `parentRef` of a route to the data plane's Gateway attaches it to no listener.
    #[error("not attached to the data plane's Gateway: {0}")]
    NotAttached(NotAttached),
    /// A rule of a route has what translation cannot take: it answers 500 for every
    /// request it matches, a GRPCRoute's `UNAVAILABLE` for every call, the rest of the route
    /// served (`PartiallyInvalid`).
    #[error("rule {rule} answers {answer} for all it matches: {why}")]
    RuleAnswered {
        /// Its position among the route's rules.
        rule: usize,
        /// What it answers: `500`, or `UNAVAILABLE`.
        answer: &'static str,
        /// Why.
        why: String,
    },
    /// A rule of a route names a filter that is not there, or of a kind EdgeRush does not
    /// have: it answers 500 for every request it matches, a GRPCRoute's `UNAVAILABLE`, until
    /// it is, as a rule whose backend is not there, the route accepted (`ResolvedRefs`
    /// false).
    #[error("rule {rule} answers {answer} for all it matches: {why}")]
    FilterUnresolved {
        /// Its position among the route's rules.
        rule: usize,
        /// What it answers: `500`, or `UNAVAILABLE`.
        answer: &'static str,
        /// Why.
        why: RefProblem,
    },
    /// A rule of a route whose matches cannot be built is left out, its requests left to
    /// the route's other rules, the rest of the route served (`PartiallyInvalid`).
    #[error("rule {rule} left out: {why}")]
    RuleLeftOut {
        /// Its position among the route's rules.
        rule: usize,
        /// Why.
        why: String,
    },
    /// No rule of a route is served as written: it is not accepted, though those of its
    /// rules that answer 500 (or `UNAVAILABLE`) still answer.
    #[error("no rule is served as written, so it is not accepted")]
    NoRuleServed,
    /// A route, or an Ingress, left out so that the config is one a data plane can be sent:
    /// of all that would be in it, the routes of its namespace take the most, and it is
    /// among the youngest of them (04 §2). With what becomes of its requests, where they are
    /// not left to whatever else there is ([`LeftOut`]).
    #[error(
        "left out: the config of every route would be longer than a data plane can be sent, \
         and the routes of its namespace take the most of it, so the youngest of them are \
         left out until it fits{0}"
    )]
    LeftOutForSize(&'static str),
    /// A route left out so that a data plane can hold the config's regular expressions: of
    /// all that would be in it, those of its namespace's routes take the most, and it is
    /// among the youngest of them (04 §2).
    #[error(
        "left out: the regular expressions of every route would take more memory than a \
         data plane gives them, and those of its namespace take the most of it, so the \
         youngest routes with any are left out until they fit"
    )]
    LeftOutForRegexes,
    /// Some of what a route matches is answered 500, a call `UNAVAILABLE`, the rest served:
    /// it could be a request of a route left out for its regular expressions, which this one
    /// would serve with nothing that one asked first ([`Guard`]).
    #[error(
        "answers {answer} for {matches}: {by} is left out for its regular expressions, \
         and requests of it could come here"
    )]
    AnswersForLeftOut {
        /// What it answers: `500`, or `UNAVAILABLE`.
        answer: &'static str,
        /// The first of its matches that does and its host, and how many more there are.
        matches: String,
        /// The first route left out that they answer for.
        by: Object,
    },
    /// A backend of a route's rule is invalid: its share of the rule's requests is answered
    /// 500, of a GRPCRoute's calls `UNAVAILABLE` (`ResolvedRefs` false).
    #[error("rule {rule}: a backend's share is answered {answer}: {why}")]
    BackendInvalid {
        /// Its rule's position among the route's rules.
        rule: usize,
        /// What its share is answered: `500`, or `UNAVAILABLE`.
        answer: &'static str,
        /// Why.
        why: RefProblem,
    },
    /// A TLSRoute, a TCPRoute or a UDPRoute not of the shape the `v1` API gives one, as one
    /// written through an older version may be: not accepted.
    #[error("{0}, so it is not accepted")]
    RouteRefused(String),
    /// A TLSRoute's or a TCPRoute's backend is invalid: its share of connections is closed,
    /// as the spec has it (`ResolvedRefs` false).
    #[error("a backend's share of connections is closed: {0}")]
    ConnectionsClosed(RefProblem),
    /// A UDPRoute's backend is invalid: its share of datagrams is dropped, as the spec has
    /// it (`ResolvedRefs` false).
    #[error("a backend's share of datagrams is dropped: {0}")]
    DatagramsDropped(RefProblem),
    /// A BackendTLSPolicy's target that another, which comes first, covers.
    #[error("covers nothing of {target}: {by} covers it, and comes first")]
    PolicyConflicted {
        /// The target, as it is written.
        target: String,
        /// The policy that covers it.
        by: Object,
    },
    /// A BackendTLSPolicy's target that is not there, or not a Service.
    #[error("covers nothing of {target}: {why}")]
    PolicyTargetNotFound {
        /// The target, as it is written.
        target: String,
        /// Why.
        why: String,
    },
    /// A BackendTLSPolicy whose TLS cannot be had, so that what it covers fails its
    /// connections.
    #[error("the connections it covers fail: {0}")]
    PolicyFailing(String),
    /// A RateLimitPolicy's spec with a limit of a name another limit holds: the
    /// DataPlane's, or another policy's. The spec is refused whole, as one name is one count
    /// across the data plane (04 §4).
    #[error("refused: its limit `{name}` has the name of {}'s, which holds it", held_by(.by))]
    LimitNameHeld {
        /// The name.
        name: String,
        /// The policy holding it; none for the DataPlane's own.
        by: Option<Object>,
    },
    /// A RateLimitPolicy whose status holds as many ancestors as it can, none of them one
    /// this data plane writes, so that it may not add its own: it cannot be implemented
    /// here, and is left out whole, neither its spec nor its version last accepted applying
    /// (GEP-713, 04 §6).
    #[error("left out: {0}")]
    LimitPolicyUnimplementable(String),
    /// A RateLimitPolicy's target, or its `sectionName`, that is not there: the policy is
    /// kept, and applies to it once it is (04 §4).
    #[error("applies nothing to {target}: {why}")]
    LimitTargetNotFound {
        /// The target, as it is written.
        target: String,
        /// Why.
        why: String,
    },
    /// A RateLimitPolicy no object of whose targets is there: a fault, unlike a target not
    /// there beside one that is, or a section not there of one that is, as it is likely a
    /// mistake, and reaching nothing, the policy has no status to say so (04 §4).
    #[error("none of its targets is there, so it applies nothing and has no status")]
    LimitTargetsNoneThere,
    /// A RateLimitPolicy's target that forwards nothing: a rule that redirects, or a route
    /// every rule of which does, under no limits (07 §2). The policy applies to it once it
    /// forwards (04 §4).
    #[error(
        "applies nothing to {0}, which forwards nothing: a rule that redirects is under no limits"
    )]
    LimitNotForwarding(String),
    /// A RateLimitPolicy's limit keyed by what an authentication establishes that is on no
    /// route, as no rule it would be on asks for that authentication: kept, and said on the
    /// policy's `Accepted`, as the authentication may come later (04 §6).
    #[error("its limit {0}")]
    LimitOnNoRoute(OnNoRoute),
    /// A RateLimitPolicy whose spec is refused applies its version last accepted, of this
    /// generation, instead; one with none applies nothing (04 §4). A note: the refusal is
    /// said apart.
    #[error("its version last accepted applies instead (generation {})", .0.map_or_else(|| "unknown".to_owned(), |generation| generation.to_string()))]
    LastAcceptedApplies(Option<i64>),
    /// A RateLimitPolicy's change refused as a rule it reaches would be under more limits
    /// than the data plane takes: of the changes that would put it over, the youngest first
    /// (04 §4).
    #[error(
        "the data plane would refuse it: rule {rule} of route {route} would be under {count} \
         limits, more than the {} a rule takes",
        edgerush_config::MOST_LIMITS
    )]
    LimitsTooMany {
        /// The route, as the config names it.
        route: String,
        /// The rule's position among the route's.
        rule: usize,
        /// How many limits it would be under.
        count: usize,
    },
    /// A rule under more limits than the data plane takes, with no policy's change to refuse
    /// for it, as a route's change brings it under more: it answers 500 for every request it
    /// matches, a GRPCRoute's `UNAVAILABLE` for every call, never served with some of its
    /// limits left off; every other rule is served (04 §4).
    #[error(
        "rule {rule} of route {route} answers {answer} for all it matches: it is under {count} \
         limits, more than the {} a rule takes",
        edgerush_config::MOST_LIMITS
    )]
    RuleOverLimits {
        /// The route, as the config names it.
        route: String,
        /// The rule's position among the route's.
        rule: usize,
        /// How many limits it is under.
        count: usize,
        /// What it answers: `500`, or `UNAVAILABLE`.
        answer: &'static str,
    },
    /// A rule under more than half the most limits a rule takes: a note, so that one coming
    /// to the most is seen before a change takes it over and it is answered 500 (04 §4).
    #[error(
        "rule {rule} of route {route} is under {count} limits; past {} it is answered an error",
        edgerush_config::MOST_LIMITS
    )]
    LimitsMany {
        /// The route, as the config names it.
        route: String,
        /// The rule's position among the route's.
        rule: usize,
        /// How many limits it is under.
        count: usize,
    },
    /// An AuthPolicy's target, or its `sectionName`, that is not there: the policy is kept,
    /// and applies to it once it is (04 §4).
    #[error("applies nothing to {target}: {why}")]
    AuthTargetNotFound {
        /// The target, as it is written.
        target: String,
        /// Why.
        why: String,
    },
    /// An AuthPolicy no object of whose targets is there: likely a mistake, and reaching
    /// nothing, the policy has no status to say so, as a RateLimitPolicy's (04 §4).
    #[error("none of its targets is there, so it applies nothing and has no status")]
    AuthTargetsNoneThere,
    /// An AuthPolicy's target that an older AuthPolicy targets too: the older holds it, and
    /// this one applies to its other targets alone (04 §4).
    #[error("applies nothing to {target}: {by} targets it, and is older")]
    AuthConflicted {
        /// The target, as it is written.
        target: String,
        /// The policy that holds it.
        by: Object,
    },
    /// An AuthPolicy's issuer that cannot be served, beside others that can: its tokens are
    /// answered 503, as those of an issuer whose keys are not known (04 §4).
    #[error("tokens of its issuer {issuer} are answered 503: {why}")]
    AuthIssuerUnusable {
        /// The issuer, its `iss`.
        issuer: String,
        /// Why.
        why: String,
    },
    /// An AuthPolicy's issuer whose keys, fetched once, serve on while a refresh fails: a
    /// note (04 §4).
    #[error("the keys of its issuer {issuer} serve on: {why}")]
    AuthKeysStale {
        /// The issuer, its `iss`.
        issuer: String,
        /// What is said of them.
        why: String,
    },
    /// An AuthPolicy whose Secret of credentials holds none: every request it applies to is
    /// answered 401, as the Secret says. A note (04 §4).
    #[error("its Secret {secret} holds no {what}: every request it applies to is answered 401")]
    AuthCredentialsNone {
        /// The Secret, `<namespace>/<name>`.
        secret: String,
        /// What it would hold: keys or users.
        what: &'static str,
    },
    /// What an AuthPolicy's Secret holds that the Secret of another policy applied on the
    /// data plane holds too, a caller's name, a key or a user: set aside in both, the rest
    /// of each served. A note (04 §4).
    #[error("{0}")]
    AuthSetAside(String),
    /// An AuthPolicy that cannot be served: what it applies to is answered 500, never let
    /// through (04 §4).
    #[error("what it applies to is answered 500: {0}")]
    AuthPolicyFailing(String),
    /// An AuthPolicy whose status holds as many ancestors as it can, none of them one this
    /// data plane writes: it cannot be implemented here (GEP-713), and fails closed, what it
    /// targets answered 500 (04 §6).
    #[error("what it targets is answered 500: {0}")]
    AuthPolicyUnimplementable(String),
    /// A RoutePolicy's target, or its `sectionName`, that is not there: the policy is kept,
    /// and applies to it once it is (04 §4).
    #[error("applies nothing to {target}: {why}")]
    RouteTargetNotFound {
        /// The target, as it is written.
        target: String,
        /// Why.
        why: String,
    },
    /// A RoutePolicy no object of whose targets is there: likely a mistake, and reaching
    /// nothing, the policy has no status to say so, as a RateLimitPolicy's (04 §4).
    #[error("none of its targets is there, so it applies nothing and has no status")]
    RouteTargetsNoneThere,
    /// A setting of a RoutePolicy that an older one states on the same target: the older
    /// holds it there, and this one's applies to its other targets alone (04 §4).
    #[error("its {setting} applies nothing to {target}: {by} states it there, and is older")]
    RouteConflicted {
        /// The target, as it is written.
        target: String,
        /// The setting, as the policy writes it.
        setting: &'static str,
        /// The policy that holds it.
        by: Object,
    },
    /// A RoutePolicy's target that forwards nothing: a rule that redirects, or a route every
    /// rule of which does. The policy applies to it once it forwards (04 §4).
    #[error(
        "applies nothing to {0}, which forwards nothing: a redirect is the gateway's own answer"
    )]
    RouteNotForwarding(String),
    /// A RoutePolicy that cannot be served, or cannot be implemented here as its status holds
    /// as many ancestors as it can (GEP-713): it applies nothing, and what it targets has no
    /// less specific policy's settings in its place (04 §4).
    #[error("what it targets has none of its settings: {0}")]
    RoutePolicyUnserved(String),
    /// An AccessPolicy's target, or its `sectionName`, that is not there: the policy is kept,
    /// and applies to it once it is (04 §4).
    #[error("applies nothing to {target}: {why}")]
    AccessTargetNotFound {
        /// The target, as it is written.
        target: String,
        /// Why.
        why: String,
    },
    /// An AccessPolicy no object of whose targets is there: likely a mistake, and reaching
    /// nothing, the policy has no status to say so, as a RateLimitPolicy's (04 §4).
    #[error("none of its targets is there, so it applies nothing and has no status")]
    AccessTargetsNoneThere,
    /// The `allow` of an AccessPolicy on a target where an older one's holds: the older's
    /// holds there, and this one's on its other targets alone, its `deny` on them all (04
    /// §4).
    #[error("its allow applies nothing to {target}: {by} states it there, and is older")]
    AccessConflicted {
        /// The target, as it is written.
        target: String,
        /// The policy whose `allow` holds.
        by: Object,
    },
    /// An AccessPolicy that cannot be served, or cannot be implemented here as its status
    /// holds as many ancestors as it can (GEP-713): it lets nobody through (04 §4).
    #[error("what it applies to lets no client through: {0}")]
    AccessPolicyFailing(String),
    /// A TrafficPolicy's target that is not there: the policy is kept, and applies to it once
    /// it is (04 §4).
    #[error("applies nothing to {target}: {why}")]
    TrafficTargetNotFound {
        /// The target, as it is written.
        target: String,
        /// Why.
        why: String,
    },
    /// A TrafficPolicy none of whose targets is there: likely a mistake, and reached by
    /// nothing, the policy has no status to say so, as a RateLimitPolicy's (04 §4).
    #[error("none of its targets is there, so it applies nothing and has no status")]
    TrafficTargetsNoneThere,
    /// A setting of a TrafficPolicy that an older one states on the same Service: the older
    /// holds it there, and this one's applies to its other targets alone (04 §4).
    #[error("its {setting} applies nothing to {target}: {by} states it there, and is older")]
    TrafficConflicted {
        /// The target, as it is written.
        target: String,
        /// The setting, as the policy writes it.
        setting: &'static str,
        /// The policy that holds it.
        by: Object,
    },
    /// A TrafficPolicy that cannot be served, or cannot be implemented here as its status
    /// holds as many ancestors as it can (GEP-713): it applies nothing (04 §4).
    #[error("the Services it targets have none of its settings: {0}")]
    TrafficPolicyUnserved(String),
    /// What a TrafficPolicy that applies does not do, for whom and why: clients it does not
    /// keep on their pods, as another Service's cookie is the same on a hostname, or neither
    /// that nor hashing, as an Ingress reaches the Service by its cluster IP (04 §4).
    #[error("{0}")]
    TrafficNotKept(String),
    /// A TLSRoute's hostname on a data-plane listener that an earlier TLSRoute has there
    /// too: the earlier serves it, as the one rule ranks them (04 §2).
    #[error("{hostname} on {listener} is served by {by}, which comes first")]
    HostnameTaken {
        /// The hostname.
        hostname: String,
        /// The data plane's listener.
        listener: String,
        /// The route that serves it.
        by: Object,
    },
    /// A TCPRoute attached to a data-plane listener an earlier TCPRoute is attached to, or a
    /// UDPRoute to one an earlier UDPRoute is: the earlier serves it, as the one rule ranks
    /// them (04 §2), and this one stays accepted, as conformance has it.
    #[error("{listener} is served by {by}, which comes first")]
    ListenerTaken {
        /// The data plane's listener.
        listener: String,
        /// The route that serves it.
        by: Object,
    },
    /// A mirror of an HTTPRoute's rule is left off, its backend not there or not permitted,
    /// and the rule served without it, as the spec has it (`ResolvedRefs` false).
    #[error("rule {rule}: a mirror is left off, the rule served without it: {why}")]
    MirrorLeftOff {
        /// Its rule's position among the route's rules.
        rule: usize,
        /// Why.
        why: RefProblem,
    },
    /// A retry of an HTTPRoute's rule asks for more attempts than the data plane makes: it
    /// makes its most (04 §2).
    #[error(
        "rule {rule}: a retry of {asked} attempts is taken as {}, the most the data plane makes",
        edgerush_config::MOST_ATTEMPTS
    )]
    RetryCapped {
        /// Its rule's position among the route's rules.
        rule: usize,
        /// The attempts asked for.
        asked: i64,
    },
    /// A `certificateRef` of an HTTPS listener of the data plane's Gateway cannot be used
    /// (`ResolvedRefs` false): the listener is served with the others, or not at all where
    /// none is left.
    #[error("listener {name}: a certificate cannot be used: {why}")]
    ListenerCertificate {
        /// The listener's name.
        name: String,
        /// Why.
        why: String,
    },
    /// A CA certificate ref of the data plane's Gateway's validation of clients on a port
    /// (`spec.tls.frontend`) cannot be used: its HTTPS listeners there validate clients with
    /// the others, and none is accepted if there are none (04 §2).
    #[error("a CA certificate it validates clients with on port {port} cannot be used: {why}")]
    ClientAuthority {
        /// The port.
        port: u16,
        /// Why: `ConfigMap shop/ca does not exist`.
        why: String,
    },
    /// The client certificate the data plane's Gateway names for backends cannot be used
    /// (its `ResolvedRefs` false): every backend reached over TLS is reached without one,
    /// as the spec leaves the Gateway accepted (04 §2).
    #[error(
        "its client certificate cannot be used, and backends are reached over TLS without one: {0}"
    )]
    ClientCertificate(String),
    /// A host an Ingress serves over plain HTTP alone is a Gateway HTTPS listener's
    /// hostname: served over HTTPS by that listener's certificate, no longer refused over TLS
    /// (04 §2). A note: a move from Ingress to Gateway API, as it is meant to be made.
    #[error(
        "listener {name}: {host}, which an Ingress serves over plain HTTP alone, is served over HTTPS by it"
    )]
    HostOverTls {
        /// The listener's name.
        name: String,
        /// The host.
        host: String,
    },
    /// The data plane's listener Ingress's TLS hosts are served on, on a port whose UDP
    /// socket a UDP listener of the Gateway has: served without the HTTP/3 its settings ask
    /// for, as the Gateway's listeners never hang on Ingresses (04 §2). A note.
    #[error(
        "listener {name}: has port {port}'s UDP socket, so Ingress's TLS hosts there are served \
         without HTTP/3"
    )]
    Http3GivenWay {
        /// The UDP listener's name.
        name: String,
        /// The port.
        port: u16,
    },
    /// A listener of the data plane's Gateway names route kinds it cannot take
    /// (`InvalidRouteKinds`); it takes the others.
    #[error("listener {name}: takes no route of kind {kinds}")]
    ListenerKinds {
        /// The listener's name.
        name: String,
        /// The kinds, `group/kind`.
        kinds: String,
    },
    /// A listener of the data plane's Gateway says which namespaces it takes routes from in
    /// a way translation cannot read: it takes none.
    #[error("listener {name}: takes routes from no namespace, as {why}")]
    ListenerNamespaces {
        /// The listener's name.
        name: String,
        /// Why.
        why: String,
    },
}

/// Translates `cluster`'s objects into the config of the data plane `plane` describes, as
/// for a data plane that serves none yet: no RateLimitPolicy was accepted before, and those
/// whose limits' names clash go by age (04 §4).
#[must_use]
pub fn translate(plane: &Plane, cluster: &Cluster) -> Translation {
    translate_from(plane, cluster, &[])
}

/// Translates as [`translate`] does, for a data plane served the config in which `accepted`
/// are the versions of RateLimitPolicies that applied, as the last translation served gave
/// them: each still there keeps the names of its limits, and applies that version where its
/// spec is now refused (04 §4).
///
/// A policy whose status holds as many ancestors as it can, none of them one this data plane
/// would write, is left out, as it cannot be implemented here (GEP-713): neither its spec nor
/// its version last accepted applies, and the report says why (04 §6).
///
/// A rule under more limits than the data plane takes refuses the changes of the policies
/// that reach it until it is not, the youngest first, each pass translating again with
/// those refused, a refused change applying its version last accepted. A rule still over
/// with no change left to refuse, as a route's change brings it under more policies,
/// answers 500 for all it matches, and every other is served; one past half the most is
/// noted.
#[must_use]
pub fn translate_from(
    plane: &Plane,
    cluster: &Cluster,
    accepted: &[AcceptedPolicy],
) -> Translation {
    let sizes = &mut PatternSizes::default();
    translate_without(plane, cluster, accepted, &BTreeMap::new(), sizes)
}

/// What is kept in the config of a route, or an Ingress, left out of it for its size
/// (04 §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeftOut {
    /// Nothing: its requests go where they would were it not there.
    Whole,
    /// Its claims, so that no other route takes its requests: these, each as
    /// [`answering_in_place`] has it, answer them an error. An Ingress's are made again as
    /// it is translated, on the listeners that serve its hosts by then.
    Answering(Vec<Route>),
    /// A TLSRoute's claims: these, each as [`closing_in_place`] has it, close its
    /// connections.
    Closing(Vec<TlsRoute>),
    /// Its hostnames, and none of its matches, as its regular expressions are what a data
    /// plane has no room for.
    Guarded {
        /// Its routes with no rules, so that its hostnames' requests go to no wider one's.
        claims: Vec<Route>,
        /// What answers an error for whatever else other routes would take of its requests.
        guards: Vec<Guard>,
    },
}

/// A match of a route still served that could take a request of one left out, which it
/// would serve with none of what that one asked first, `/` for `/admin` under an AuthPolicy:
/// it answers an error in the match's place, and the rest of the route is served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guard {
    /// The route whose match it is, which it is tried just before.
    before: Object,
    route: Route,
}

impl Guard {
    /// Before the match `written` of `rule`, `object`'s, on `hostname` of `listener`.
    #[must_use]
    pub fn before(
        object: &Object,
        listener: &str,
        hostname: &Hostname,
        rule: &Rule,
        written: &Match,
    ) -> Self {
        Self {
            before: object.clone(),
            route: Route {
                // Its object's, as its other routes are, told apart as it is put in.
                name: String::new(),
                listeners: vec![listener.to_owned()],
                hostnames: vec![hostname.clone()],
                rules: vec![Rule {
                    paths: rule.paths.clone(),
                    ..http_route::answering(vec![written.clone()], LEFT_OUT_FOR_REGEXES)
                }],
                rate_limits: Vec::new(),
            },
        }
    }
}

/// The guards of `left_out`, by the route each stands before, and what is said of it. None
/// before a route itself left out, which serves nothing.
fn guards(left_out: &BTreeMap<Object, LeftOut>, report: &mut Vec<Finding>) -> Guards {
    let mut guards = Guards::new();
    // By the route each stands before: what the first is of, whom for, and how many.
    let mut said: BTreeMap<&Object, (String, &Object, usize)> = BTreeMap::new();
    for (gone, left) in left_out {
        let LeftOut::Guarded { guards: these, .. } = left else {
            continue;
        };
        for Guard { before, route } in these {
            if left_out.contains_key(before) {
                continue;
            }
            let routes = guards.entry(before.clone()).or_default();
            let kind = before.kind.to_ascii_lowercase();
            routes.push(Route {
                name: format!(
                    "{kind}/{}/{}/left-out/{}",
                    before.namespace,
                    before.name,
                    routes.len()
                ),
                ..route.clone()
            });
            let (_, _, count) = said.entry(before).or_insert_with(|| {
                let first = matched(route).next();
                let first = first.map(|(_, hostname, path)| format!("{path} on {}", hostname.name));
                (first.unwrap_or_default(), gone, 0)
            });
            *count += 1;
        }
    }
    report.extend(
        said.into_iter()
            .map(|(before, (first, by, count))| Finding {
                object: before.clone(),
                problem: Problem::AnswersForLeftOut {
                    answer: if before.kind == "GRPCRoute" {
                        "UNAVAILABLE"
                    } else {
                        "500"
                    },
                    matches: match count {
                        0 | 1 => first,
                        count => format!("{first} and {} more of its matches", count - 1),
                    },
                    by: by.clone(),
                },
            }),
    );
    guards
}

/// The routes that stand before those of each object.
type Guards = BTreeMap<Object, Vec<Route>>;

impl LeftOut {
    /// The finding that says so on `object`.
    fn said(&self, object: Object) -> Finding {
        let requests = match self {
            Self::Guarded { .. } => {
                return Finding {
                    object,
                    problem: Problem::LeftOutForRegexes,
                };
            }
            Self::Whole => "",
            Self::Answering(_) if object.kind == "GRPCRoute" => {
                "; its calls are answered UNAVAILABLE, as another route of its namespace \
                 could take them"
            }
            Self::Answering(_) => {
                "; its requests are answered 500, as another route of its namespace could \
                 take them"
            }
            Self::Closing(_) => {
                "; its connections are closed, as another route of its namespace could take \
                 them"
            }
        };
        Finding {
            object,
            problem: Problem::LeftOutForSize(requests),
        }
    }
}

/// What a data plane is told of a request to a route left out for the config's size.
const LEFT_OUT_FOR_SIZE: &str = "left out for the config's size";

/// What a data plane is told of a request that could be one of a route left out for its
/// regular expressions.
const LEFT_OUT_FOR_REGEXES: &str = "could be a route's left out for its regular expressions";

/// `route` with nothing kept but what it claims, its listeners, hostnames and matches: every
/// request it would take is answered 500, a call `UNAVAILABLE`, and goes to no other route.
#[must_use]
pub fn answering_in_place(route: &Route) -> Route {
    let rules = route.rules.iter();
    let matches: Vec<Match> = rules.flat_map(|rule| rule.matches.clone()).collect();
    // One that has none claims its hostnames alone.
    let answering =
        (!matches.is_empty()).then(|| http_route::answering(matches, LEFT_OUT_FOR_SIZE));
    Route {
        name: route.name.clone(),
        listeners: route.listeners.clone(),
        hostnames: route.hostnames.clone(),
        rules: answering.into_iter().collect(),
        rate_limits: Vec::new(),
    }
}

/// `route` with nothing kept but what it claims, its listeners and hostnames: every
/// connection it would take is closed, and goes to no other route.
#[must_use]
pub fn closing_in_place(route: &TlsRoute) -> TlsRoute {
    TlsRoute {
        name: route.name.clone(),
        listeners: route.listeners.clone(),
        hostnames: route.hostnames.clone(),
        backends: vec![Backend {
            upstream: None,
            invalid: Some(LEFT_OUT_FOR_SIZE.to_owned()),
            weight: 1,
            filters: Vec::new(),
        }],
        // Every connection is closed, whoever its client.
        access: None,
    }
}

/// Translates as [`translate_from`] does, but for the Ingresses, HTTPRoutes, GRPCRoutes and
/// TLSRoutes of `left_out`: each is said to be left out for the config's size
/// ([`Problem::LeftOutForSize`]), and nothing of it is in the config but what `left_out`
/// says is kept. A pattern that `sizes` knows is not compiled again to be checked.
#[must_use]
pub fn translate_without(
    plane: &Plane,
    cluster: &Cluster,
    accepted: &[AcceptedPolicy],
    left_out: &BTreeMap<Object, LeftOut>,
    sizes: &mut PatternSizes,
) -> Translation {
    let cluster = &Indexed::of(cluster);
    let mut forced = rate_limits::Forced::new();
    // Each pass leaves out or refuses the change of a policy more or is the last: one a
    // policy at most, and one more to translate with them all refused.
    for _ in 0..cluster.rate_limit_policies.len() {
        let (translation, overfull) =
            translated(plane, cluster, accepted, &forced, left_out, sizes);
        let applied = &translation.rate_limit_policies;
        let left_out = rate_limits::leave_out_unimplementable(&translation, cluster, &mut forced);
        let refused = rate_limits::refuse_overfull(&overfull, applied, accepted, &mut forced);
        if !left_out && !refused {
            return translation;
        }
    }
    translated(plane, cluster, accepted, &forced, left_out, sizes).0
}

/// One pass of [`translate_without`], the policies `forced` names refused as it says, and each
/// rule it left under more limits than the data plane takes, answered 500 in its config.
fn translated(
    plane: &Plane,
    cluster: &Indexed<'_>,
    accepted: &[AcceptedPolicy],
    forced: &rate_limits::Forced,
    left_out: &BTreeMap<Object, LeftOut>,
    sizes: &mut PatternSizes,
) -> (Translation, Vec<rate_limits::Overfull>) {
    // What is checked alone is checked for that alone: what the patterns of all take
    // together is for the whole config to be judged by.
    let sizes = RefCell::new(sizes);
    let check = |config: &Config| check(config, &mut sizes.borrow_mut());
    let mut report = Vec::new();
    let gateway = gateway::outcome(plane, cluster, &mut report);
    let (http_routes, grpc_routes, tls_routes, tcp_routes, udp_routes) = gateway
        .as_ref()
        .map(|gateway| {
            let http = cluster.http_routes.iter().map(http_route::Routed::http);
            let grpc = cluster.grpc_routes.iter().map(http_route::Routed::grpc);
            let tls = cluster.tls_routes.iter().map(http_route::Routed::tls);
            let tcp = cluster.tcp_routes.iter().map(http_route::Routed::tcp);
            let udp = cluster.udp_routes.iter().map(http_route::Routed::udp);
            (
                http_route::attached(http.collect(), gateway, cluster),
                http_route::attached(grpc.collect(), gateway, cluster),
                http_route::attached(tls.collect(), gateway, cluster),
                http_route::attached(tcp.collect(), gateway, cluster),
                http_route::attached(udp.collect(), gateway, cluster),
            )
        })
        .unwrap_or_default();
    for outcome in http_routes
        .iter()
        .chain(&grpc_routes)
        .chain(&tls_routes)
        .chain(&tcp_routes)
        .chain(&udp_routes)
    {
        for parent in &outcome.parents {
            if let Err(why) = parent.attached {
                report.push(Finding {
                    object: outcome.route.clone(),
                    problem: Problem::NotAttached(why),
                });
            }
        }
    }
    // Each BackendTLSPolicy chosen where it covers, before any backend is translated; what
    // keeps one from covering, or what it asks from being had, is said.
    let mut policies = Policies::of(plane, cluster);
    for outcome in &policies.outcomes {
        let object = Object::of("BackendTLSPolicy", &outcome.policy.metadata);
        let mut say = |problem| {
            report.push(Finding {
                object: object.clone(),
                problem,
            });
        };
        for (target, came_to, _) in &outcome.targets {
            match came_to {
                backend_tls::Target::Covers => {}
                backend_tls::Target::Conflicted(by) => say(Problem::PolicyConflicted {
                    target: target.clone(),
                    by: by.clone(),
                }),
                backend_tls::Target::NotFound(why) => say(Problem::PolicyTargetNotFound {
                    target: target.clone(),
                    why: why.clone(),
                }),
            }
        }
        if let Err(why) = &outcome.asked {
            say(Problem::PolicyFailing(why.clone()));
        }
    }
    // The DataPlane's limits and each RateLimitPolicy's, every rule's whole list gathered
    // from them as its route is translated (04 §4).
    let rate_limits = rate_limits::RateLimits::of(
        plane,
        cluster,
        accepted,
        forced,
        gateway.as_ref(),
        &mut report,
    );
    // An Ingress is the data plane's when its class is, and its class is when the
    // IngressClass of that name names this controller; one of no class is when that class
    // is the cluster's default.
    let claim = class_claim(plane, cluster, &mut report);
    // Each TrafficPolicy likewise, and which holds each Service, before any backend is
    // translated: its status is said of the Gateway and of the class, those of the two the
    // data plane has (04 §6).
    policies.traffic = {
        let class = claim.and(plane.ingress_class.clone()).map(|name| Object {
            kind: "IngressClass",
            namespace: String::new(),
            name,
        });
        let gateway = gateway.as_ref().map(|gateway| gateway.gateway.clone());
        traffic_policy::TrafficPolicies::of(cluster, gateway.into_iter().chain(class).collect())
    };
    let ours = |ingress: &&Ingress| match (claim, class_of(ingress)) {
        (None, _) => false,
        (Some(_), Some(class)) => plane.ingress_class.as_deref() == Some(class),
        (Some(default), None) => default,
    };
    // Oldest first, then by namespace and name, as Gateway API ranks routes: the order is
    // precedence's last tie-breaker (07 §1).
    let (mut ingresses, others): (Vec<&Ingress>, Vec<&Ingress>) =
        cluster.ingresses.iter().partition(ours);
    ingresses.sort_by(|a, b| {
        let key = |ingress: &Ingress| {
            let metadata = &ingress.metadata;
            (
                metadata.creation_timestamp.clone(),
                namespace(metadata).to_owned(),
                metadata.name.clone(),
            )
        };
        key(a).cmp(&key(b))
    });
    // The data plane's listeners: one for each port its Gateway's accepted listeners state,
    // none where it names no Gateway or one that cannot be served. And Ingress's own, each
    // only where no listener of the Gateway is on its port and kept only if a route is
    // served on it: `http` on the Ingress HTTP port, `https` on the Ingress HTTPS port
    // (04 §2). So each API binds what its own objects ask for, and nothing else.
    let mut ports: BTreeMap<u16, Protocol> = gateway
        .as_ref()
        .map(|gateway| gateway.ports.clone())
        .unwrap_or_default();
    // A Gateway's port of TLS listeners alone that is Ingress's HTTPS port is shared with
    // Ingress's TLS hosts (Q-t6, 04 §2): bound for HTTPS, the TLS listeners' names passed
    // through, and put back to `tls` below where no Ingress is served there.
    let shares_ingress_https = ports.get(&plane.ingress_https_port) == Some(&Protocol::Tls);
    if shares_ingress_https {
        ports.insert(plane.ingress_https_port, Protocol::Https);
    }
    let mut implicit = Vec::new();
    for (port, protocol) in [
        (plane.ingress_http_port, Protocol::Http),
        (plane.ingress_https_port, Protocol::Https),
    ] {
        if let Entry::Vacant(free) = ports.entry(port) {
            free.insert(protocol);
            implicit.push(listeners::name(port));
        }
    }
    let udp_ports = gateway
        .as_ref()
        .map(|gateway| gateway.udp_ports.clone())
        .unwrap_or_default();
    let mut bound = listeners::bound(plane, &ports, &udp_ports);
    let (ingress_http, ingress_https) = ingress_listeners(plane, &bound);
    // Each Ingress is compiled alone, with the listeners it is served on, so that one the
    // data plane would refuse is left out by itself rather than refusing every other's
    // (04 §2). Unless those listeners are refused with no routes at all: then the fault is
    // the data plane's settings, not any Ingress's, and the whole config says so.
    let served_on: BTreeMap<String, Listener> = bound
        .iter()
        .filter(|(_, listener)| matches!(listener.protocol, Protocol::Http | Protocol::Https))
        .map(|(name, listener)| {
            // Whether an `https` port passes a connection through, and so has a tunnel for
            // the bound to be of, is known only once its sharers are: with it here, the
            // data plane would refuse the listener, and nothing would be checked alone.
            let mut listener = listener.clone();
            listener.tunnel_idle_seconds = None;
            (name.clone(), listener)
        })
        .collect();
    let checked_alone = check(&config_of(
        served_on.clone(),
        Vec::new(),
        Named::default(),
        &[],
        &[],
        &[],
        &[],
    ))
    .is_ok();
    // The certificates every `https` listener presents, each for its hosts alone, in the
    // order of the Ingresses that use them, and the Ingress and Secret each host is stated
    // for first: a host two Secrets are stated for is the older Ingress's, as its paths are.
    let mut presented: Vec<(String, Certificate, Vec<String>)> = Vec::new();
    let mut stated: BTreeMap<String, (Object, bool, String)> = BTreeMap::new();
    // Where each certificate, by name, is among those presented.
    let mut presented_at: BTreeMap<String, usize> = BTreeMap::new();
    let mut accepted = Vec::new();
    let of_the_class: Vec<Object> = ingresses
        .iter()
        .map(|ingress| Object::of("Ingress", &ingress.metadata))
        .collect();
    // Each AuthPolicy judged, and which holds each target, before any rule is translated:
    // the most specific applies to each rule as its route is (04 §4).
    let auth = {
        let routed: Vec<&RouteOutcome> = http_routes.iter().chain(&grpc_routes).collect();
        let reaching = auth::Reaching {
            cluster,
            plane,
            policies: &policies,
        };
        auth::Auth::of(
            &reaching,
            gateway.as_ref(),
            &routed,
            &of_the_class,
            &mut report,
        )
    };
    // Each RoutePolicy likewise: a rule has each setting from the most specific that states
    // it.
    let route_policies = {
        let routed: Vec<&RouteOutcome> = http_routes.iter().collect();
        route_policy::RoutePolicies::of(
            cluster,
            gateway.as_ref(),
            &routed,
            &of_the_class,
            &mut report,
        )
    };
    // Each AccessPolicy likewise, over routes of every kind: a rule or a route is under every
    // one over it.
    let access = {
        let routed: Vec<&RouteOutcome> = http_routes
            .iter()
            .chain(&grpc_routes)
            .chain(&tls_routes)
            .chain(&tcp_routes)
            .chain(&udp_routes)
            .collect();
        access_policy::AccessPolicies::of(
            cluster,
            gateway.as_ref(),
            &routed,
            &of_the_class,
            &mut report,
        )
    };
    for ingress in ingresses {
        let object = || Object::of("Ingress", &ingress.metadata);
        // One that keeps its claims is translated as ever, its certificates among it, for
        // its hosts to be served as they were, and gives way below.
        if left_out.get(&object()) == Some(&LeftOut::Whole) {
            report.push(LeftOut::Whole.said(object()));
            continue;
        }
        let dated = ingress.metadata.creation_timestamp.is_some();
        let translated = match ingress_routes(plane, cluster, &policies, &bound, ingress) {
            Ok(translated) => translated,
            Err(problem) => {
                report.push(Finding {
                    object: object(),
                    problem,
                });
                continue;
            }
        };
        if checked_alone {
            // Checked on every listener it could come to be served on: whether another
            // Ingress secures its hosts is not known yet.
            let mut routes = translated.routes.clone();
            for route in &mut routes {
                route.listeners = ingress_http.iter().chain(&ingress_https).cloned().collect();
            }
            let alone = config_of(
                served_on.clone(),
                routes,
                Named {
                    upstreams: translated.upstreams.clone(),
                    cors: translated.cors.clone(),
                },
                &translated.certificates,
                &[],
                &ingress_https,
                &plane.system_authorities,
            );
            if let Err(problems) = check(&alone) {
                let problems: Vec<String> = problems.iter().map(ToString::to_string).collect();
                report.push(Finding {
                    object: object(),
                    problem: Problem::Refused(problems.join("; ")),
                });
                continue;
            }
        }
        let mut taken = Vec::new();
        for (name, certificate, hosts) in &translated.certificates {
            for host in hosts {
                match stated.entry(host.clone()) {
                    Entry::Occupied(first) => {
                        let (by, by_dated, by_secret) = first.get();
                        // Stated for the same certificate, it is among its hosts already.
                        if by_secret != name {
                            taken.push(TlsProblem::Taken {
                                host: host.clone(),
                                secret: name.clone(),
                                by: by.clone(),
                                by_secret: by_secret.clone(),
                                by_age: dated && *by_dated,
                            });
                        }
                    }
                    Entry::Vacant(free) => {
                        free.insert((object(), dated, name.clone()));
                        let at = *presented_at.entry(name.clone()).or_insert_with(|| {
                            presented.push((name.clone(), certificate.clone(), Vec::new()));
                            presented.len() - 1
                        });
                        if let Some((.., hosts)) = presented.get_mut(at) {
                            hosts.push(host.clone());
                        }
                    }
                }
            }
        }
        accepted.push((object(), rank(&ingress.metadata, 2), translated, taken));
    }
    // Every Ingress in, a host some Ingress secures is served over HTTPS whichever Ingress's
    // route it is, so that both kinds of listener rank the same paths for it; a host none
    // secures is refused over HTTPS by name, so that no wildcard's route takes it there.
    // Over plain HTTP, a route on a secured host redirects to HTTPS unless its Ingress says
    // not, as ingress-nginx redirects a path of a host it has a certificate for (04 §5); so
    // does one on a host an Ingress lists under `tls` but cannot secure, refused over HTTPS
    // all the same, as it was asked for secured and is never served unencrypted. A host
    // served on no listener at all is said as such, and nothing else of it.
    let unsecurable: BTreeSet<String> = accepted
        .iter()
        .flat_map(|(_, _, translated, _)| translated.unsecurable.iter().cloned())
        .collect();
    let https = &ingress_https;
    // The Gateway listeners naming each host as written, each by the data plane's listener
    // it is served on, its protocol and its name: an Ingress host joins every one, as well
    // as being served on Ingress's own ports (04 §2).
    let mut joins: BTreeMap<String, Vec<(String, Protocol, String)>> = BTreeMap::new();
    // A TLS listener's hosts are carried, never served: no Ingress host joins one.
    let serving = gateway
        .iter()
        .flat_map(|gateway| &gateway.listeners)
        .filter(|listener| !listener.passes_through);
    for listener in serving {
        let (Some(hostname), Ok(serving)) = (&listener.hostname, &listener.served) else {
            continue;
        };
        for listening in serving {
            if let Some(bound) = bound.get(listening) {
                joins.entry(hostname.clone()).or_default().push((
                    listening.clone(),
                    bound.protocol,
                    listener.name.clone(),
                ));
            }
        }
    }
    // The port a redirect to HTTPS states: the Ingress HTTPS port, where its TLS hosts are
    // served, none where that is 443, the default; pods bind ports as written and so are
    // reached on them (05 §2).
    let https_port = Some(plane.ingress_https_port).filter(|port| *port != 443);
    // Each object's config routes, with its rank: those of every Ingress and HTTPRoute are
    // put in the config in one order, oldest first, whichever API each is of (04 §1).
    let mut ranked: Vec<Ranked> = Vec::new();
    let mut upstreams = BTreeMap::new();
    let mut cors = BTreeMap::new();
    let mut unresolved = Vec::new();
    let mut tls = Vec::new();
    let mut refused: Vec<String> = Vec::new();
    let mut refused_once: BTreeSet<String> = BTreeSet::new();
    let mut served_ingresses = Vec::new();
    for (object, rank, translated, taken) in accepted {
        let mut routes = Vec::new();
        let mut served = BTreeSet::new();
        let mut redirected = BTreeSet::new();
        for mut route in translated.routes {
            let host = route
                .hostnames
                .first()
                .map(|hostname| hostname.name.clone());
            let host = host.unwrap_or_default();
            let secured = stated.contains_key(&host);
            let mut redirect = None;
            if (secured || unsecurable.contains(&host)) && translated.https_redirect {
                let (http, own): (Vec<String>, Vec<String>) = route
                    .listeners
                    .drain(..)
                    .partition(|listener| !https.contains(listener));
                route.listeners = own;
                if !http.is_empty() {
                    redirect = Some(https_redirect(
                        &route,
                        http,
                        https_port,
                        plane.ingress_https_redirect_max_age,
                    ));
                }
            }
            if secured {
                for listener in https {
                    if !route.listeners.contains(listener) {
                        route.listeners.push(listener.clone());
                    }
                }
            } else {
                if redirect.is_some() {
                    redirected.insert(host.clone());
                }
                if !host.starts_with('*') && refused_once.insert(host.clone()) {
                    refused.push(host.clone());
                }
            }
            // Joined to each Gateway listener that names its host: over plain HTTP as Ingress
            // serves it there, by its redirect if it has one, and over HTTPS with that
            // listener's certificate, whether or not the Ingress secures the host.
            for (listening, protocol, _) in joins.get(&host).into_iter().flatten() {
                let on = match (protocol, redirect.as_mut()) {
                    (Protocol::Http, Some(redirect)) => &mut redirect.listeners,
                    _ => &mut route.listeners,
                };
                if !on.contains(listening) {
                    on.push(listening.clone());
                }
            }
            if route.listeners.is_empty() && redirect.is_none() {
                continue;
            }
            served.insert(host);
            // A route whose host cannot be secured has nothing left but its redirect.
            if !route.listeners.is_empty() {
                routes.push(route);
            }
            // In the route's place on the `http` listeners, so that they rank its paths as
            // they would its own; its claims are the route's, said once.
            routes.extend(redirect);
        }
        tls.extend(
            translated
                .notes
                .into_iter()
                .chain(translated.unsecured.into_iter().map(|(host, reason)| {
                    let served = match stated.get(&host) {
                        Some((by, _, secret)) => Served::With {
                            by: by.clone(),
                            secret: secret.clone(),
                        },
                        None if redirected.contains(&host) => Served::Redirected,
                        None if served.contains(&host) => Served::OverHttpOnly,
                        None => Served::Nowhere,
                    };
                    TlsProblem::Unsecured {
                        host,
                        reason,
                        served,
                    }
                }))
                .chain(taken)
                .map(|problem| TlsFinding {
                    object: object.clone(),
                    problem,
                }),
        );
        if let Some(left) = left_out.get(&object) {
            report.push(left.said(object.clone()));
            ranked.push(Ranked {
                rank,
                object,
                routes: routes.iter().map(answering_in_place).collect(),
            });
            continue;
        }
        unresolved.extend(
            translated
                .missing
                .into_iter()
                .filter(|(host, ..)| served.contains(host))
                .map(|(host, path, reason)| Unresolved {
                    object: object.clone(),
                    host,
                    path,
                    reason,
                }),
        );
        upstreams.extend(translated.upstreams);
        cors.extend(translated.cors);
        if !served.is_empty() {
            served_ingresses.push(object.clone());
        }
        // Under the DataPlane's limits and its own policies', never the Gateway's: the
        // Gateway is not an Ingress's parent (04 §4). Its auth is its own policy's, else the
        // Gateway's, which covers it, on every rule: a redirect to HTTPS is let by in the
        // data plane (03 §5).
        // The ports it is asked on that validate no clients: none where it is sent to https.
        let unvalidated: BTreeSet<u16> = routes
            .iter()
            .filter(|route| {
                !route.rules.iter().all(|rule| {
                    rule.redirect
                        .as_ref()
                        .is_some_and(|redirect| redirect.scheme == Some(Scheme::Https))
                })
            })
            .flat_map(|route| &route.listeners)
            .filter_map(|name| served_on.get(name))
            .filter(|listener| {
                listener
                    .tls
                    .as_ref()
                    .is_none_or(|tls| tls.client_validation.is_none())
            })
            .map(|listener| listener.address.port())
            .collect();
        let unvalidated: Vec<u16> = unvalidated.into_iter().collect();
        let asks = auth.of_ingress(&object, &unvalidated);
        let under = rate_limits.of_ingress(&object, asks.as_ref());
        // The settings of its own RoutePolicies alone, as its limits are.
        let compression = route_policies.compression_of_ingress(&object);
        // Its own AccessPolicies, and the Gateway's, which cover it as an AuthPolicy's does:
        // on every rule, a redirect to HTTPS among them, as an address is no secret to ask.
        let lets = (!served.is_empty())
            .then(|| access.of_ingress(&object))
            .flatten();
        for rule in routes.iter_mut().flat_map(|route| &mut route.rules) {
            rule.access.clone_from(&lets);
            if rule.forward.is_some() {
                rule.rate_limits.clone_from(&under);
                rule.compression.clone_from(&compression);
            }
            rule.auth.clone_from(&asks);
        }
        ranked.push(Ranked {
            rank,
            object,
            routes,
        });
    }
    // Each attached route's rules, each compiled alone in a route named for its kind, with
    // the listeners it could be served on, so that one the data plane would refuse is dropped
    // by itself (04 §2).
    if let Some(gateway) = &gateway {
        let refused = |kind: &str, rule: &Rule, named: &Named| {
            if !checked_alone {
                return None;
            }
            let alone = Route {
                name: kind.to_owned(),
                listeners: served_on.keys().cloned().collect(),
                hostnames: vec![http_route::claim("*")],
                rules: vec![rule.clone()],
                rate_limits: Vec::new(),
            };
            check(&config_of(
                served_on.clone(),
                vec![alone],
                named.clone(),
                &[],
                &[],
                &[],
                &plane.system_authorities,
            ))
            .err()
            .map(|problems| {
                let problems: Vec<String> = problems.iter().map(ToString::to_string).collect();
                // On one line, as a report's finding is: a regex's error runs over several.
                let said: Vec<&str> = problems.iter().flat_map(|p| p.split_whitespace()).collect();
                format!("the data plane would refuse it: {}", said.join(" "))
            })
        };
        for outcome in &http_routes {
            // A route attached to no listener has nothing translated, its parents said.
            if !outcome.parents.iter().any(|parent| parent.attached.is_ok()) {
                continue;
            }
            let Some(route) = cluster
                .http_route
                .get(&outcome.route.namespace, &outcome.route.name)
            else {
                continue;
            };
            if let Some(left) = left_out.get(&outcome.route) {
                report.push(left.said(outcome.route.clone()));
                if let LeftOut::Answering(claims) | LeftOut::Guarded { claims, .. } = left {
                    ranked.push(Ranked {
                        rank: rank(&route.metadata, 0),
                        object: outcome.route.clone(),
                        routes: claims.clone(),
                    });
                }
                continue;
            }
            let translated = http_route::translated(
                route,
                outcome,
                gateway,
                plane,
                cluster,
                &policies,
                &rate_limits,
                &auth,
                &route_policies,
                &access,
                |rule, named| refused("httproute", rule, named),
            );
            rules_said(
                &mut report,
                outcome,
                &translated,
                route.spec.rules.len(),
                "500",
            );
            ranked.push(Ranked {
                rank: rank(&route.metadata, 0),
                object: outcome.route.clone(),
                routes: translated.routes,
            });
            upstreams.extend(translated.upstreams);
            cors.extend(translated.cors);
        }
        // Each attached GRPCRoute's rules, as an HTTPRoute's; a call one cannot serve is
        // answered `UNAVAILABLE`, as the spec has it, where a request is answered 500.
        for outcome in &grpc_routes {
            if !outcome.parents.iter().any(|parent| parent.attached.is_ok()) {
                continue;
            }
            let Some(route) = cluster
                .grpc_route
                .get(&outcome.route.namespace, &outcome.route.name)
            else {
                continue;
            };
            if let Some(left) = left_out.get(&outcome.route) {
                report.push(left.said(outcome.route.clone()));
                if let LeftOut::Answering(claims) | LeftOut::Guarded { claims, .. } = left {
                    ranked.push(Ranked {
                        rank: rank(&route.metadata, 1),
                        object: outcome.route.clone(),
                        routes: claims.clone(),
                    });
                }
                continue;
            }
            let translated = grpc_route::translated(
                route,
                outcome,
                gateway,
                plane,
                cluster,
                &policies,
                &rate_limits,
                &auth,
                &route_policies,
                &access,
                |rule, named| refused("grpcroute", rule, named),
            );
            let rules = route.spec.rules.as_ref().map_or(0, Vec::len);
            rules_said(&mut report, outcome, &translated, rules, "UNAVAILABLE");
            ranked.push(Ranked {
                rank: rank(&route.metadata, 1),
                object: outcome.route.clone(),
                routes: translated.routes,
            });
            upstreams.extend(translated.upstreams);
            cors.extend(translated.cors);
        }
    }
    ranked.sort_by(|a, b| a.rank.cmp(&b.rank));
    let overfull = answer_overfull(&mut ranked, &mut report);
    let guards = guards(left_out, &mut report);
    let (mut routes, shadowed) = in_order(ranked, guards);
    // Each attached TLSRoute's passthrough routes, oldest first, then by namespace and
    // name: of two on one listener whose hostnames are the same, the first takes it, as
    // the data plane's SNI router ranks them, and the other is said (04 §2).
    let mut passthrough = Vec::new();
    let mut tunnel_upstreams = BTreeMap::new();
    if let Some(gateway) = &gateway {
        let mut ranked: Vec<(Rank, Object, Vec<TlsRoute>)> = Vec::new();
        for outcome in &tls_routes {
            if !outcome.parents.iter().any(|parent| parent.attached.is_ok()) {
                continue;
            }
            let Some(route) = cluster
                .tls_route
                .get(&outcome.route.namespace, &outcome.route.name)
            else {
                continue;
            };
            if let Some(left) = left_out.get(&outcome.route) {
                report.push(left.said(outcome.route.clone()));
                if let LeftOut::Closing(claims) = left {
                    ranked.push((
                        rank(&route.metadata, 0),
                        outcome.route.clone(),
                        claims.clone(),
                    ));
                }
                continue;
            }
            let translated =
                tls_route::translated(route, outcome, gateway, plane, cluster, &policies, &access);
            if let Some(why) = translated.refused {
                report.push(Finding {
                    object: outcome.route.clone(),
                    problem: Problem::RouteRefused(why),
                });
                continue;
            }
            for why in translated.invalid {
                report.push(Finding {
                    object: outcome.route.clone(),
                    problem: Problem::ConnectionsClosed(why),
                });
            }
            tunnel_upstreams.extend(translated.upstreams);
            ranked.push((
                rank(&route.metadata, 0),
                outcome.route.clone(),
                translated.routes,
            ));
        }
        ranked.sort_by(|a, b| a.0.cmp(&b.0));
        let mut taken: BTreeMap<(String, String), Object> = BTreeMap::new();
        for (_, object, routes) in ranked {
            for route in &routes {
                for listener in &route.listeners {
                    for hostname in &route.hostnames {
                        let place = (listener.clone(), hostname.name.clone());
                        match taken.get(&place) {
                            Some(by) => report.push(Finding {
                                object: object.clone(),
                                problem: Problem::HostnameTaken {
                                    hostname: hostname.name.clone(),
                                    listener: listener.clone(),
                                    by: by.clone(),
                                },
                            }),
                            None => {
                                taken.insert(place, object.clone());
                            }
                        }
                    }
                }
            }
            passthrough.extend(routes);
        }
        passthrough.extend(tls_route::claims(gateway));
    }
    // Each attached TCPRoute's TCP routes, oldest first, then by namespace and name: a
    // data-plane listener's one route is the first's, as conformance has it, each later
    // one said; a listener none serves is claimed, its connections closed (04 §2, Q-c2).
    let mut tcp: Vec<TcpRoute> = Vec::new();
    if let Some(gateway) = &gateway {
        let mut ranked: Vec<(Rank, Object, Vec<TcpRoute>)> = Vec::new();
        for outcome in &tcp_routes {
            if !outcome.parents.iter().any(|parent| parent.attached.is_ok()) {
                continue;
            }
            let Some(route) = cluster
                .tcp_route
                .get(&outcome.route.namespace, &outcome.route.name)
            else {
                continue;
            };
            let translated =
                tcp_route::translated(route, outcome, gateway, plane, cluster, &policies, &access);
            if let Some(why) = translated.refused {
                report.push(Finding {
                    object: outcome.route.clone(),
                    problem: Problem::RouteRefused(why),
                });
                continue;
            }
            for why in translated.invalid {
                report.push(Finding {
                    object: outcome.route.clone(),
                    problem: Problem::ConnectionsClosed(why),
                });
            }
            tunnel_upstreams.extend(translated.upstreams);
            ranked.push((
                rank(&route.metadata, 0),
                outcome.route.clone(),
                translated.routes,
            ));
        }
        ranked.sort_by(|a, b| a.0.cmp(&b.0));
        let mut taken: BTreeMap<String, Object> = BTreeMap::new();
        for (_, object, routes) in ranked {
            for route in routes {
                if let Some((listener, by)) = route
                    .listeners
                    .iter()
                    .find_map(|listener| taken.get(listener).map(|by| (listener, by)))
                {
                    report.push(Finding {
                        object: object.clone(),
                        problem: Problem::ListenerTaken {
                            listener: listener.clone(),
                            by: by.clone(),
                        },
                    });
                    continue;
                }
                for listener in &route.listeners {
                    taken.insert(listener.clone(), object.clone());
                }
                tcp.push(route);
            }
        }
        let served: Vec<String> = taken.into_keys().collect();
        tcp.extend(tcp_route::claims(gateway, &served));
    }
    // Each attached UDPRoute's UDP routes, ranked as TCPRoutes' are: a data-plane listener's
    // one route is the first's, each later one said; a listener none serves is claimed, its
    // datagrams dropped (04 §2).
    let mut udp: Vec<UdpRoute> = Vec::new();
    if let Some(gateway) = &gateway {
        let mut ranked: Vec<(Rank, Object, Vec<UdpRoute>)> = Vec::new();
        for outcome in &udp_routes {
            if !outcome.parents.iter().any(|parent| parent.attached.is_ok()) {
                continue;
            }
            let Some(route) = cluster
                .udp_route
                .get(&outcome.route.namespace, &outcome.route.name)
            else {
                continue;
            };
            let translated =
                udp_route::translated(route, outcome, gateway, plane, cluster, &policies, &access);
            if let Some(why) = translated.refused {
                report.push(Finding {
                    object: outcome.route.clone(),
                    problem: Problem::RouteRefused(why),
                });
                continue;
            }
            for why in translated.invalid {
                report.push(Finding {
                    object: outcome.route.clone(),
                    problem: Problem::DatagramsDropped(why),
                });
            }
            tunnel_upstreams.extend(translated.upstreams);
            ranked.push((
                rank(&route.metadata, 0),
                outcome.route.clone(),
                translated.routes,
            ));
        }
        ranked.sort_by(|a, b| a.0.cmp(&b.0));
        let mut taken: BTreeMap<String, Object> = BTreeMap::new();
        for (_, object, routes) in ranked {
            for route in routes {
                if let Some((listener, by)) = route
                    .listeners
                    .iter()
                    .find_map(|listener| taken.get(listener).map(|by| (listener, by)))
                {
                    report.push(Finding {
                        object: object.clone(),
                        problem: Problem::ListenerTaken {
                            listener: listener.clone(),
                            by: by.clone(),
                        },
                    });
                    continue;
                }
                for listener in &route.listeners {
                    taken.insert(listener.clone(), object.clone());
                }
                udp.push(route);
            }
        }
        let served: Vec<String> = taken.into_keys().collect();
        udp.extend(udp_route::claims(gateway, &served));
    }
    // Each listener hostname of the Gateway is claimed, so that nothing less specific serves
    // it (04 §2, listener isolation).
    if let Some(gateway) = &gateway {
        routes.extend(http_route::claims(gateway));
    }
    // Ingress's own listeners, bound only where a route is served on them.
    for name in &implicit {
        if !routes.iter().any(|route| route.listeners.contains(name)) {
            bound.remove(name);
        }
    }
    let taken = http_route::taken(&routes);
    // An upstream only routes served on no listener led to, or copied to, is left out with
    // them.
    let used: BTreeSet<&str> = routes
        .iter()
        .flat_map(|route| &route.rules)
        .flat_map(|rule| {
            let backends = rule
                .forward
                .iter()
                .flat_map(|forward| &forward.backends)
                .filter_map(|backend| backend.upstream.as_deref());
            let mirrors = rule.filters.iter().filter_map(|filter| match filter {
                Filter::RequestMirror(mirror) => Some(mirror.upstream.as_str()),
                _ => None,
            });
            backends.chain(mirrors)
        })
        .collect();
    upstreams.retain(|name, _| used.contains(name.as_str()));
    // And its CORS alike.
    let used: BTreeSet<&str> = routes
        .iter()
        .flat_map(|route| &route.rules)
        .filter_map(|rule| rule.cors.as_deref())
        .collect();
    cors.retain(|name, _| used.contains(name.as_str()));
    // A passthrough route's upstreams, each led to by one of them.
    upstreams.extend(tunnel_upstreams);
    // A host a Gateway HTTPS listener names on the listener Ingress's TLS hosts share is
    // served there with that listener's certificate: the Ingress's Secret for it is passed
    // over, and said (04 §2).
    for (host, joined) in &joins {
        let Some((_, _, listener)) = joined.iter().find(|(listening, protocol, _)| {
            *protocol == Protocol::Https && ingress_https.contains(listening)
        }) else {
            continue;
        };
        for (secret, _, hosts) in &mut presented {
            let Some(at) = hosts.iter().position(|named| named == host) else {
                continue;
            };
            hosts.remove(at);
            if let (Some((object, ..)), Some(gateway)) = (stated.get(host), &gateway) {
                tls.push(TlsFinding {
                    object: object.clone(),
                    problem: TlsProblem::PassedOver {
                        host: host.clone(),
                        secret: secret.clone(),
                        gateway: gateway.gateway.clone(),
                        listener: listener.clone(),
                    },
                });
            }
        }
    }
    // A host a Gateway TLS listener names on the listener Ingress's TLS hosts share is that
    // listener's, passed through to its routes: the Ingress never serves it over TLS, and
    // that is said, naming both (Q-t1, 04 §2).
    let passing = gateway
        .iter()
        .flat_map(|gateway| &gateway.listeners)
        .filter(|listener| listener.passes_through);
    for listener in passing {
        let (Some(hostname), Ok(serving)) = (&listener.hostname, &listener.served) else {
            continue;
        };
        if !serving.iter().any(|on| ingress_https.contains(on)) {
            continue;
        }
        for (_, _, hosts) in &mut presented {
            let Some(at) = hosts
                .iter()
                .position(|named| named.eq_ignore_ascii_case(hostname))
            else {
                continue;
            };
            let host = hosts.remove(at);
            if let (Some((object, ..)), Some(gateway)) = (stated.get(&host), &gateway) {
                tls.push(TlsFinding {
                    object: object.clone(),
                    problem: TlsProblem::PassedThrough {
                        host,
                        gateway: gateway.gateway.clone(),
                        listener: listener.name.clone(),
                    },
                });
            }
        }
    }
    presented.retain(|(_, _, hosts)| !hosts.is_empty());
    // Beside a Gateway listener of no hostname presenting a certificate, which answers every
    // name no other does, Ingress refuses none of the hosts it serves over plain HTTP alone:
    // that listener serves them, and that is said (04 §2). One an Ingress asked to secure
    // with a Secret it cannot use stays refused, never served with another certificate; one
    // a Gateway listener names is that listener's to say.
    let catch_all = gateway
        .iter()
        .flat_map(|gateway| &gateway.listeners)
        .find(|listener| {
            listener.hostname.is_none()
                && !listener.certificates.is_empty()
                && listener
                    .served
                    .as_ref()
                    .is_ok_and(|serving| serving.iter().any(|on| ingress_https.contains(on)))
        });
    if let (Some(catch_all), Some(gateway)) = (catch_all, &gateway) {
        refused.retain(|host| {
            let named = joins
                .get(host)
                .is_some_and(|joined| joined.iter().any(|(on, ..)| ingress_https.contains(on)));
            if unsecurable.contains(host) || named {
                return true;
            }
            report.push(Finding {
                object: gateway.gateway.clone(),
                problem: Problem::HostOverTls {
                    name: catch_all.name.clone(),
                    host: host.clone(),
                },
            });
            false
        });
    }
    // The external services of the AuthPolicies applied, beside the routes' backends: a
    // Service's port a route reaches too is one upstream, made the same way (04 §4).
    upstreams.extend(auth.upstreams());
    // And the collector its requests' spans go to. One that cannot be used leaves the config
    // tracing nothing, and is said: traffic does not wait on what watches it (05 §1).
    let mut untraced = None;
    let mut tracing = None;
    if let Some(asked) = &plane.tracing {
        match tracing::traced(asked, plane, cluster, &policies) {
            Ok((traced, upstream)) => {
                upstreams.extend([upstream]);
                tracing = Some(traced);
            }
            Err(why) => untraced = Some(why),
        }
    }
    // Every limit is named on the rules it applies to, the DataPlane's own included, so the
    // limits' `global` is empty (07 §2).
    let limits = (!rate_limits.limits.is_empty()).then(|| Limits {
        global: Global::default(),
        limits: rate_limits.limits.clone(),
    });
    let mut config = Config {
        data_plane: plane.data_plane.clone(),
        limits,
        ..config_of(
            bound,
            routes,
            Named { upstreams, cors },
            &presented,
            &refused,
            &ingress_https,
            &plane.system_authorities,
        )
    };
    config.tracing = tracing;
    config.issuers = auth.issuers();
    (config.api_keys, config.users) = auth.sets(&mut report);
    config.tls_routes = passthrough;
    config.tcp_routes = tcp;
    config.udp_routes = udp;
    config.address_lists = access.lists(&listed(&config));
    if let Some(limiting) = &plane.rate_limiting {
        limiting.write_into(&mut config);
    }
    if let Some(gateway) = &gateway {
        gateway_tls(&mut config, gateway, cluster, &mut report);
        if let Some(Ok(name)) = &gateway.client_certificate {
            client_certificate(&mut config, name, cluster);
        }
        // Every client of the data plane's listener on a port the Gateway validates clients
        // on is validated: an Ingress's TLS hosts sharing it among them, each said (04 §2).
        for (port, validation) in &gateway.validated {
            for tls in https_on(&mut config, *port) {
                tls.client_validation = Some(validation.clone());
            }
        }
        if let Some(validation) = gateway.validated.get(&plane.ingress_https_port)
            && !ingress_https.is_empty()
        {
            let passed_over = tls.iter().filter_map(|finding| match &finding.problem {
                TlsProblem::PassedOver { host, .. } => Some(host.as_str()),
                _ => None,
            });
            let on_the_port: BTreeSet<&str> = presented
                .iter()
                .flat_map(|(_, _, hosts)| hosts.iter().map(String::as_str))
                .chain(passed_over)
                .collect();
            let validated: Vec<TlsFinding> = stated
                .iter()
                .filter(|(host, _)| on_the_port.contains(host.as_str()))
                .map(|(host, (object, ..))| TlsFinding {
                    object: object.clone(),
                    problem: TlsProblem::ClientsValidated {
                        host: host.clone(),
                        gateway: gateway.gateway.clone(),
                        port: plane.ingress_https_port,
                        mode: validation.mode,
                    },
                })
                .collect();
            tls.extend(validated);
        }
    }
    shared_by(&mut config, gateway.as_ref(), &presented, &ingress_https);
    tunnels_passed_through(&mut config);
    // Ingress's HTTPS port shared for it with a Gateway's TLS listeners, and no Ingress
    // served there: its listener passes every connection through, as a `tls` one, closing
    // what no TLS route takes rather than refusing it in a handshake.
    if shares_ingress_https {
        let name = listeners::name(plane.ingress_https_port);
        let used = config
            .routes
            .iter()
            .any(|route| route.listeners.contains(&name));
        if !used {
            let alone = listeners::listener(plane, plane.ingress_https_port, Protocol::Tls);
            config.listeners.insert(name, alone);
        }
    }
    // A port whose UDP socket a UDP listener of the Gateway has serves no HTTP/3 over TCP's
    // listener there: that one is Ingress's alone, as a Gateway HTTPS listener serving
    // HTTP/3 keeps a UDP listener from the port (04 §2), and it gives way, said.
    if let Some(gateway) = &gateway {
        for listener in &gateway.listeners {
            let udp = listeners::udp_name(listener.port);
            if !listener.served.as_ref().is_ok_and(|on| on.contains(&udp)) {
                continue;
            }
            let Some(sharing) = config.listeners.get_mut(&listeners::name(listener.port)) else {
                continue;
            };
            if sharing.http3.take().is_some() {
                report.push(Finding {
                    object: gateway.gateway.clone(),
                    problem: Problem::Http3GivenWay {
                        name: listener.name.clone(),
                        port: listener.port,
                    },
                });
            }
        }
    }
    // Each RateLimitPolicy's targets not there, and rules it targets that redirect, once
    // every route is translated (04 §4).
    rate_limits.say_targets(cluster, &mut report);
    // Each limit keyed by what an authentication establishes that is on no route, as no rule
    // it would be on asks for that authentication (04 §6).
    rate_limits.say_on_no_route(&mut report);
    route_policies.say_targets(&rate_limits, &mut report);
    // Every route's status, of whichever kind, HTTPRoutes first, then GRPCRoutes,
    // TLSRoutes, TCPRoutes and UDPRoutes; a listener counts them all.
    let routes: Vec<RouteOutcome> = http_routes
        .iter()
        .chain(&grpc_routes)
        .chain(&tls_routes)
        .chain(&tcp_routes)
        .chain(&udp_routes)
        .cloned()
        .collect();
    let mut route_statuses = status::routes(&routes, &report);
    let mut gateway_status = gateway
        .as_ref()
        .map(|gateway| status::gateway(gateway, &route_statuses, &routes));
    rate_limits.mark_affected(cluster, gateway_status.as_mut(), &mut route_statuses);
    auth.mark_affected(gateway_status.as_mut(), &mut route_statuses);
    route_policies.mark_affected(&rate_limits, gateway_status.as_mut(), &mut route_statuses);
    access.mark_affected(gateway_status.as_mut(), &mut route_statuses);
    let policy_statuses = if gateway.is_some() {
        policies.statuses()
    } else {
        Vec::new()
    };
    let limit_policy_statuses =
        rate_limits.statuses(gateway.as_ref(), &routes, &of_the_class, &report);
    let auth_policy_statuses = auth.statuses();
    let route_policy_statuses = route_policies.statuses(&rate_limits);
    let access_policy_statuses = access.statuses();
    // Of what the config sends, once it is whole.
    let traffic_policy_statuses = policies.traffic.statuses(&config, &mut report);
    let translation = Translation {
        config,
        report,
        passed_over: others.len(),
        unresolved,
        tls,
        shadowed,
        served: served_ingresses,
        claimed: of_the_class,
        gateway,
        http_routes,
        grpc_routes,
        tls_routes,
        tcp_routes,
        udp_routes,
        gateway_status,
        route_statuses,
        policy_statuses,
        limit_policy_statuses,
        auth_policy_statuses,
        route_policy_statuses,
        access_policy_statuses,
        traffic_policy_statuses,
        taken,
        global_on_no_route: rate_limits.global_on_no_route(),
        untraced,
        rate_limit_policies: rate_limits.accepted,
    };
    (translation, overfull)
}

/// The names of the lists of addresses what `config` serves is under.
fn listed(config: &Config) -> BTreeSet<&str> {
    let rules = config.routes.iter().flat_map(|route| &route.rules);
    rules
        .map(|rule| &rule.access)
        .chain(config.tcp_routes.iter().map(|route| &route.access))
        .chain(config.tls_routes.iter().map(|route| &route.access))
        .chain(config.udp_routes.iter().map(|route| &route.access))
        .flatten()
        .flat_map(|access| access.allow.iter().chain(&access.deny))
        .map(String::as_str)
        .collect()
}

/// Has each rule of `ranked` under more limits than the data plane takes answer 500 for all
/// it matches, a GRPCRoute's `UNAVAILABLE`, and says so: the data plane would refuse the
/// whole config over one, and a rule served without some of its limits would let through
/// what they are there to stop. Notes in `report` a rule past half the most, so that one
/// coming to the most is seen before a change takes it over (04 §4). Those answered so.
fn answer_overfull(ranked: &mut [Ranked], report: &mut Vec<Finding>) -> Vec<rate_limits::Overfull> {
    let mut overfull = Vec::new();
    for ranked in ranked {
        let answer = if ranked.object.kind == "GRPCRoute" {
            "UNAVAILABLE"
        } else {
            "500"
        };
        let (mut rules, mut over) = (0, 0);
        for route in &mut ranked.routes {
            for (at, rule) in route.rules.iter_mut().enumerate() {
                rules += 1;
                let count = rule.rate_limits.len();
                if count <= MOST_LIMITS / 2 {
                    continue;
                }
                let problem = if count <= MOST_LIMITS {
                    Problem::LimitsMany {
                        route: route.name.clone(),
                        rule: at,
                        count,
                    }
                } else {
                    over += 1;
                    overfull.push(rate_limits::Overfull {
                        route: route.name.clone(),
                        rule: at,
                        limits: std::mem::take(&mut rule.rate_limits),
                    });
                    let why = format!(
                        "it is under {count} rate limits, more than the {MOST_LIMITS} a rule takes"
                    );
                    let access = rule.access.take();
                    let auth = rule.auth.take();
                    let matches = std::mem::take(&mut rule.matches);
                    // Asked for what it was, as any rule answered 500 is.
                    *rule = Rule {
                        access,
                        auth,
                        ..http_route::answering(matches, &why)
                    };
                    Problem::RuleOverLimits {
                        route: route.name.clone(),
                        rule: at,
                        count,
                        answer,
                    }
                };
                report.push(Finding {
                    object: ranked.object.clone(),
                    problem,
                });
            }
        }
        if over > 0 && over == rules {
            report.push(Finding {
                object: ranked.object.clone(),
                problem: Problem::NoRuleServed,
            });
        }
    }
    overfull
}

/// What became of the rules of a route of `rules` rules, translated as `translated` says,
/// said in `report`; a rule or a backend's share that cannot be served is answered
/// `answer`.
fn rules_said(
    report: &mut Vec<Finding>,
    outcome: &RouteOutcome,
    translated: &http_route::Translated,
    rules: usize,
    answer: &'static str,
) {
    let mut say = |problem| {
        report.push(Finding {
            object: outcome.route.clone(),
            problem,
        });
    };
    for (rule, why) in &translated.answered {
        say(Problem::RuleAnswered {
            rule: *rule,
            answer,
            why: why.clone(),
        });
    }
    for (rule, why) in &translated.unresolved {
        say(Problem::FilterUnresolved {
            rule: *rule,
            answer,
            why: why.clone(),
        });
    }
    for (rule, why) in &translated.left_out {
        say(Problem::RuleLeftOut {
            rule: *rule,
            why: why.clone(),
        });
    }
    for (rule, why) in &translated.invalid {
        say(Problem::BackendInvalid {
            rule: *rule,
            answer,
            why: why.clone(),
        });
    }
    for (rule, asked) in &translated.retries_capped {
        say(Problem::RetryCapped {
            rule: *rule,
            asked: *asked,
        });
    }
    for (rule, why) in &translated.mirrors_left_off {
        say(Problem::MirrorLeftOff {
            rule: *rule,
            why: why.clone(),
        });
    }
    if translated.answered.len() + translated.left_out.len() == rules {
        say(Problem::NoRuleServed);
    }
}

/// Where an object's config routes go among all others: oldest first, then by namespace and
/// name, as Gateway API ranks routes, whichever API each is of (04 §1); an Ingress and a
/// route of the Gateway API alike in all three, the Gateway API's first, as the rule they
/// share is its, and an HTTPRoute before a GRPCRoute. The order is precedence's
/// last tie-breaker (07 §1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    created: Option<Time>,
    namespace: String,
    name: String,
    /// 0 for an HTTPRoute, 1 for a GRPCRoute, 2 for an Ingress: in that order.
    api: u8,
}

/// The rank of the object of `metadata`, of API `api` (0 for HTTPRoute, 1 for GRPCRoute, 2
/// for Ingress).
fn rank(metadata: &ObjectMeta, api: u8) -> Rank {
    Rank {
        created: metadata.creation_timestamp.clone(),
        namespace: namespace(metadata).to_owned(),
        name: metadata.name.clone().unwrap_or_default(),
        api,
    }
}

/// An object's config routes, and its rank.
struct Ranked {
    rank: Rank,
    object: Object,
    routes: Vec<Route>,
}

/// The routes of objects ranked in order, and each match among them that never takes a
/// request: one an earlier route already has on the same listener and host, the same in all
/// the router ranks by. A wildcard hostname of any labels covers one of a single label of
/// the same name, but not the other way about: Ingress's `*.example.com` and Gateway API's
/// claim different hosts. What of `guards` stands before an object's routes goes there, and is
/// not said to have what it stands before.
fn in_order(ranked: Vec<Ranked>, mut guards: Guards) -> (Vec<Route>, Vec<Shadowed>) {
    // Under each key, the first object to have it with each kind of wildcard.
    let mut first: BTreeMap<String, Vec<(Option<Wildcard>, Object, bool)>> = BTreeMap::new();
    let mut shadowed = Vec::new();
    // Each said once, however many listeners it is shadowed on.
    let mut said: BTreeSet<Shadowed> = BTreeSet::new();
    let mut routes = Vec::new();
    for Ranked {
        rank,
        object,
        routes: theirs,
    } in ranked
    {
        let dated = rank.created.is_some();
        for route in &theirs {
            for (key, hostname, path) in matched(route) {
                let earlier = first.entry(key).or_default();
                let wildcard = wildcard_of(hostname);
                match earlier
                    .iter()
                    .find(|(theirs, ..)| covers(*theirs, wildcard))
                {
                    None => earlier.push((wildcard, object.clone(), dated)),
                    Some((_, by, by_dated)) => {
                        let found = Shadowed {
                            object: object.clone(),
                            host: hostname.name.clone(),
                            path,
                            by: by.clone(),
                            by_age: dated && *by_dated,
                        };
                        if said.insert(found.clone()) {
                            shadowed.push(found);
                        }
                    }
                }
            }
        }
        routes.extend(guards.remove(&object).unwrap_or_default());
        routes.extend(theirs);
    }
    (routes, shadowed)
}

/// What the `*` of a hostname stands for, where it is a wildcard.
fn wildcard_of(hostname: &Hostname) -> Option<Wildcard> {
    hostname
        .name
        .starts_with("*.")
        .then_some(hostname.wildcard)
        .flatten()
}

/// Whether a hostname of wildcard `theirs` covers every host one of the same name and
/// wildcard `ours` does.
fn covers(theirs: Option<Wildcard>, ours: Option<Wildcard>) -> bool {
    theirs == ours || (theirs == Some(Wildcard::AnyLabels) && ours == Some(Wildcard::OneLabel))
}

/// Each match of a route on each of its listeners and hostnames: a key that is the same for
/// two matches alike in all the router ranks them by but their hostname's wildcard, the
/// hostname, and the match as the report says it.
fn matched(route: &Route) -> impl Iterator<Item = (String, &Hostname, String)> + '_ {
    route.listeners.iter().flat_map(move |listener| {
        route.hostnames.iter().flat_map(move |hostname| {
            route
                .rules
                .iter()
                .flat_map(|rule| &rule.matches)
                .filter_map(move |matched| {
                    let said = described(matched)?;
                    Some((
                        format!("{listener} {} {said}", hostname.name),
                        hostname,
                        said,
                    ))
                })
        })
    })
}

/// A match as the report says it: its path and how it is matched, `/api (Prefix)`, a gRPC
/// method's as the path it stands for, then its method, headers and query parameters, these
/// in order of name, as the router takes them in any order. None for a match of neither.
fn described(matched: &Match) -> Option<String> {
    let mut said = match (&matched.path, &matched.grpc) {
        (Some(path), _) => path_said(path),
        (None, Some(grpc)) => grpc_said(grpc)?,
        (None, None) => return None,
    };
    if let Some(method) = &matched.method {
        said.push_str(" for ");
        said.push_str(method);
    }
    // Header names are matched without regard to case.
    let mut headers: Vec<String> = matched
        .headers
        .iter()
        .map(|header| {
            format!(
                "header {}",
                value_said(&header.name.to_ascii_lowercase(), &header.value)
            )
        })
        .collect();
    headers.sort();
    let mut query: Vec<String> = matched
        .query
        .iter()
        .map(|parameter| {
            format!(
                "query parameter {}",
                value_said(&parameter.name, &parameter.value)
            )
        })
        .collect();
    query.sort();
    headers.extend(query);
    if !headers.is_empty() {
        said.push_str(" with ");
        said.push_str(&headers.join(", "));
    }
    Some(said)
}

/// A path and how it is matched, as the report says it: `/api (Prefix)`.
fn path_said(path: &PathMatch) -> String {
    match path {
        PathMatch::Prefix(path) => format!("{path} (Prefix)"),
        PathMatch::Exact(path) => format!("{path} (Exact)"),
        PathMatch::Regex(path) => format!("{path} (regex)"),
    }
}

/// A gRPC method match as the report says it: the path it stands for, as the router ranks
/// it beside paths (07 §1), `/pkg.Svc/Do (Exact)`, `/pkg.Svc (Prefix)`, or, a method in any
/// service, `/*/Do (gRPC method)`.
fn grpc_said(grpc: &GrpcMethod) -> Option<String> {
    Some(match (&grpc.service, &grpc.method) {
        (Some(service), Some(method)) => {
            path_said(&PathMatch::Exact(format!("/{service}/{method}")))
        }
        (Some(service), None) => path_said(&PathMatch::Prefix(format!("/{service}"))),
        (None, Some(method)) => format!("/*/{method} (gRPC method)"),
        (None, None) => return None,
    })
}

/// A header's or query parameter's match as the report says it: `x-beta: on`,
/// `tenant matching [a-z]+`.
fn value_said(name: &str, value: &ValueMatch) -> String {
    match value {
        ValueMatch::Exact(value) => format!("{name}: {value}"),
        ValueMatch::Regex(value) => format!("{name} matching {value}"),
    }
}

/// The certificates of the data plane's Gateway's HTTPS listeners, on the data plane's
/// listeners that serve each (04 §2): each stated for its listener's hostname, or, where it
/// has none, for every name no other answers for and for a client that asks for none, the
/// spec's "longest matching SNI"; before an Ingress's on the same listener, the Gateway's
/// listener owning its hostname, and a Secret both name one certificate for both's names.
/// A listener none of whose certificates can be used has its hostname refused, so that no
/// other certificate answers for it; a wildcard cannot be. One that can has its hostname
/// taken off the names refused, where an Ingress serving it over plain HTTP alone put it,
/// and that is said in `report` as a note.
fn gateway_tls(
    config: &mut Config,
    gateway: &GatewayOutcome,
    cluster: &Indexed<'_>,
    report: &mut Vec<Finding>,
) {
    // By the data plane's listener: each certificate and the names stated for it.
    let mut gathered: BTreeMap<String, Vec<(String, Vec<String>)>> = BTreeMap::new();
    let mut without_sni: BTreeMap<String, String> = BTreeMap::new();
    for listener in &gateway.listeners {
        let stated = listener.hostname.clone().unwrap_or_else(|| "*".to_owned());
        let serving = match &listener.served {
            Ok(serving) if !listener.certificates.is_empty() => serving,
            Err(gateway::ListenerProblem::NoCertificate) => {
                if !stated.contains('*') {
                    for tls in https_on(config, listener.port) {
                        if !tls.refused.contains(&stated) {
                            tls.refused.push(stated.clone());
                        }
                    }
                }
                continue;
            }
            _ => continue,
        };
        for name in &listener.certificates {
            let certificate = name.split_once('/').and_then(|(namespace, secret)| {
                if cluster.secrets_assumed {
                    // Named, and not looked at: what it holds is the cluster's.
                    return Some(Certificate {
                        chain: String::new(),
                        key: String::new(),
                    });
                }
                secret_certificate(cluster, namespace, secret)
                    .ok()
                    .map(|(certificate, _)| certificate)
            });
            // Read once already, when the listener's certificates were.
            let Some(certificate) = certificate else {
                continue;
            };
            config.certificates.insert(name.clone(), certificate);
        }
        let mut taken_off = false;
        for listening in serving {
            if let Some(tls) = config
                .listeners
                .get_mut(listening)
                .and_then(|listener| listener.tls.as_mut())
            {
                let before = tls.refused.len();
                tls.refused.retain(|refused| *refused != stated);
                taken_off |= tls.refused.len() != before;
            }
            let entries = gathered.entry(listening.clone()).or_default();
            for name in &listener.certificates {
                match entries.iter_mut().find(|(named, _)| named == name) {
                    Some((_, names)) if !names.contains(&stated) => names.push(stated.clone()),
                    Some(_) => {}
                    None => entries.push((name.clone(), vec![stated.clone()])),
                }
            }
            if listener.hostname.is_none()
                && let Some(first) = listener.certificates.first()
            {
                without_sni
                    .entry(listening.clone())
                    .or_insert_with(|| first.clone());
            }
        }
        if taken_off {
            report.push(Finding {
                object: gateway.gateway.clone(),
                problem: Problem::HostOverTls {
                    name: listener.name.clone(),
                    host: stated.clone(),
                },
            });
        }
    }
    // Each data plane listener's, in the Gateway's order, before the Ingresses'.
    for (listening, entries) in gathered {
        let Some(tls) = config
            .listeners
            .get_mut(&listening)
            .and_then(|listener| listener.tls.as_mut())
        else {
            continue;
        };
        let mut ours = Vec::with_capacity(entries.len() + tls.certificates.len());
        for (name, mut names) in entries {
            // A Secret an Ingress names too is one certificate, for both's names.
            if let Some(at) = tls
                .certificates
                .iter()
                .position(|presented| presented.name() == name)
            {
                let theirs = tls.certificates.remove(at);
                names.extend(theirs.stated().into_iter().flatten().cloned());
            }
            ours.push(ListenerCertificate::Stated(StatedNames {
                certificate: name,
                names,
            }));
        }
        ours.append(&mut tls.certificates);
        tls.certificates = ours;
        if let Some(name) = without_sni.remove(&listening) {
            tls.without_sni = name;
        }
    }
}

/// The data plane's Gateway's client certificate, `name`, shown by every upstream reached
/// over TLS, whichever API's backend it is, Ingress's included, as the data plane is that
/// Gateway to every backend (04 §2); carried with the config only while one is.
fn client_certificate(config: &mut Config, name: &str, cluster: &Indexed<'_>) {
    let mut shown = false;
    for tls in config.upstreams.values_mut().filter_map(|u| u.tls.as_mut()) {
        tls.client_certificate = Some(name.to_owned());
        shown = true;
    }
    if !shown {
        return;
    }
    let certificate = if cluster.secrets_assumed {
        // Named, and not looked at: what it holds is the cluster's.
        Some(Certificate {
            chain: String::new(),
            key: String::new(),
        })
    } else {
        name.split_once('/').and_then(|(namespace, secret)| {
            secret_certificate(cluster, namespace, secret)
                .ok()
                .map(|(certificate, _)| certificate)
        })
    };
    // Read once already, when the Gateway's outcome was.
    if let Some(certificate) = certificate {
        config.certificates.insert(name.to_owned(), certificate);
    }
}

/// The listeners sharing each of the data plane's `https` listeners, where two or more do,
/// so that a request for another's host than its connection's SNI is answered 421 (03 §3,
/// 04 §2): each Gateway HTTPS listener served there, the Gateway's and its ListenerSets',
/// in their order (one with no certificate it can use is served nowhere); then the hosts
/// Ingress serves over TLS there, one listener together, those a Gateway listener
/// names being that listener's.
fn shared_by(
    config: &mut Config,
    gateway: Option<&GatewayOutcome>,
    presented: &[(String, Certificate, Vec<String>)],
    ingress_https: &[String],
) {
    for (name, listener) in &mut config.listeners {
        let Some(tls) = listener.tls.as_mut() else {
            continue;
        };
        let gateway_listeners = gateway
            .iter()
            .flat_map(|gateway| &gateway.listeners)
            .filter(|listener| {
                listener
                    .served
                    .as_ref()
                    .is_ok_and(|serving| serving.contains(name))
            })
            .map(|listener| (listener.hostname.as_deref(), listener.passes_through));
        let ingress_hosts = presented
            .iter()
            .filter(|_| ingress_https.contains(name))
            .flat_map(|(_, _, hosts)| hosts.iter().map(String::as_str));
        let sharing = sharing(gateway_listeners, ingress_hosts);
        // One that passes through is said alone too: its names are carried.
        if sharing.len() >= 2 || sharing.iter().any(|sharer| sharer.passes_through) {
            tls.shared_by = sharing;
        }
    }
}

/// The tunnel idle bound of a port taken from its `https` listener where that passes no
/// connection through (04 §2): every connection's TLS ends there, so it has no tunnel.
fn tunnels_passed_through(config: &mut Config) {
    for listener in config.listeners.values_mut() {
        let passes_some = listener
            .tls
            .as_ref()
            .is_some_and(|tls| tls.shared_by.iter().any(|sharer| sharer.passes_through));
        if listener.protocol == Protocol::Https && !passes_some {
            listener.tunnel_idle_seconds = None;
        }
    }
}

/// The listeners sharing a port: each Gateway listener's by its hostname, `*` for none,
/// its wildcard of any labels, and whether it passes its connections through; then
/// Ingress's hosts, one listener together, its wildcards of one label. A hostname is one
/// listener's, the first's, whatever else names it again, so that the data plane never
/// refuses what is said.
fn sharing<'a>(
    gateway_listeners: impl Iterator<Item = (Option<&'a str>, bool)>,
    ingress_hosts: impl Iterator<Item = &'a str>,
) -> Vec<SharingListener> {
    let mut seen = BTreeSet::new();
    let mut first = |name: &str| seen.insert(name.to_ascii_lowercase());
    let mut sharing: Vec<SharingListener> = gateway_listeners
        .map(|(hostname, passes_through)| (hostname.unwrap_or("*"), passes_through))
        .filter(|(hostname, _)| first(hostname))
        .map(|(hostname, passes_through)| SharingListener {
            hostnames: vec![sharing_hostname(hostname, Wildcard::AnyLabels)],
            passes_through,
        })
        .collect();
    let hostnames: Vec<SharingHostname> = ingress_hosts
        .filter(|host| first(host))
        .map(|host| sharing_hostname(host, Wildcard::OneLabel))
        .collect();
    if !hostnames.is_empty() {
        sharing.push(SharingListener {
            hostnames,
            passes_through: false,
        });
    }
    sharing
}

/// `name` as a hostname of a listener sharing a port, its wildcard, if it is one, standing
/// for what `wildcard` says: any labels for Gateway API's, one for Ingress's.
fn sharing_hostname(name: &str, wildcard: Wildcard) -> SharingHostname {
    SharingHostname {
        name: name.to_owned(),
        wildcard: name.starts_with("*.").then_some(wildcard),
    }
}

/// The TLS of the data plane's `https` listeners bound to `port`.
fn https_on(config: &mut Config, port: u16) -> impl Iterator<Item = &mut edgerush_config::Tls> {
    config
        .listeners
        .values_mut()
        .filter(move |listener| {
            listener.protocol == Protocol::Https && listener.address.port() == port
        })
        .filter_map(|listener| listener.tls.as_mut())
}

/// What rules name of what a config states once, however many of them name it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Named {
    /// Where they send requests, or copies of them.
    pub(crate) upstreams: BTreeMap<String, Upstream>,
    /// Which origins' pages may read their answers.
    pub(crate) cors: BTreeMap<String, Cors>,
}

/// A config of these listeners, routes and what they name, and nothing else but `presented`:
/// certificates the listener `ingress_https` names, if it is `https`, presents for the hosts
/// stated with them, after any it names itself; the host names it refuses; and `system`, the
/// authorities the control plane's system trusts, while an upstream trusts them.
fn config_of(
    mut listeners: BTreeMap<String, Listener>,
    routes: Vec<Route>,
    Named { upstreams, cors }: Named,
    presented: &[(String, Certificate, Vec<String>)],
    refused: &[String],
    ingress_https: &[String],
    system: &[String],
) -> Config {
    // Ingress's certificates and the hosts it refuses go on the listener its TLS hosts are
    // served on alone, the one `presented` and `refused` are for.
    for (name, listener) in &mut listeners {
        let Some(tls) = listener.tls.as_mut() else {
            continue;
        };
        if listener.protocol == Protocol::Https && ingress_https.contains(name) {
            tls.refused.extend(refused.iter().cloned());
            tls.certificates
                .extend(presented.iter().map(|(name, _, hosts)| {
                    ListenerCertificate::Stated(StatedNames {
                        certificate: name.clone(),
                        names: hosts.clone(),
                    })
                }));
        }
    }
    // Carried only while an upstream trusts them: they are a bundle of every root the
    // system has, sent with each config.
    let trusts_system = upstreams.values().any(|upstream| {
        upstream
            .tls
            .as_ref()
            .is_some_and(|tls| tls.well_known_authorities == Some(WellKnownAuthorities::System))
    });
    Config {
        listeners,
        routes,
        tcp_routes: Vec::new(),
        tls_routes: Vec::new(),
        udp_routes: Vec::new(),
        upstreams,
        cors,
        address_lists: BTreeMap::new(),
        data_plane: DataPlane::default(),
        rate_limiting: None,
        tracing: None,
        system_authorities: if trusts_system {
            system.to_vec()
        } else {
            Vec::new()
        },
        certificates: presented
            .iter()
            .map(|(name, certificate, _)| (name.clone(), certificate.clone()))
            .collect(),
        limits: None,
        // AuthPolicies' issuers and sets are written once every rule is translated.
        issuers: BTreeMap::new(),
        api_keys: BTreeMap::new(),
        users: BTreeMap::new(),
    }
}

/// The listeners Ingress is served on, by name: over plain HTTP, the one on the Ingress
/// HTTP port, if it is `http`; over HTTPS, the one on the Ingress HTTPS port, if it is
/// `https`. Each is the Gateway's listener there, or Ingress's own (04 §2).
fn ingress_listeners(
    plane: &Plane,
    bound: &BTreeMap<String, Listener>,
) -> (Vec<String>, Vec<String>) {
    let on_port = |port: u16, protocol: Protocol| -> Vec<String> {
        let name = listeners::name(port);
        bound
            .get(&name)
            .filter(|listener| listener.protocol == protocol)
            .map(|_| vec![name])
            .unwrap_or_default()
    };
    (
        on_port(plane.ingress_http_port, Protocol::Http),
        on_port(plane.ingress_https_port, Protocol::Https),
    )
}

/// What the data plane's listener on `port` is bound for, as a finding says it: `plain HTTP`,
/// `HTTPS`, `TCP` or `TLS`.
fn bound_for(bound: &BTreeMap<String, Listener>, port: u16) -> &'static str {
    match bound
        .get(&listeners::name(port))
        .map(|listener| listener.protocol)
    {
        Some(Protocol::Http) | None => "plain HTTP",
        Some(Protocol::Https) => "HTTPS",
        Some(Protocol::Tcp) => "TCP",
        Some(Protocol::Tls) => "TLS",
        Some(Protocol::Udp) => "UDP",
    }
}

/// An object without a namespace is in `default`, as Kubernetes takes it.
fn namespace(metadata: &ObjectMeta) -> &str {
    metadata.namespace.as_deref().unwrap_or("default")
}

/// Whether the data plane's class is this controller's, and if so whether it is the
/// cluster's default; why not, in the report.
fn class_claim(plane: &Plane, cluster: &Indexed<'_>, report: &mut Vec<Finding>) -> Option<bool> {
    // A data plane that does not serve Ingress has no class to claim, nor to say of.
    let name = plane.ingress_class.as_deref()?;
    let object = Object {
        kind: "IngressClass",
        namespace: String::new(),
        name: name.to_owned(),
    };
    let Some(class) = cluster
        .ingress_classes
        .iter()
        .find(|class| class.metadata.name.as_deref() == Some(name))
    else {
        report.push(Finding {
            object,
            problem: Problem::ClassMissing,
        });
        return None;
    };
    let controller = class
        .spec
        .as_ref()
        .and_then(|spec| spec.controller.as_deref())
        .unwrap_or_default();
    if controller != CONTROLLER {
        report.push(Finding {
            object,
            problem: Problem::ClassNotOurs(controller.to_owned()),
        });
        return None;
    }
    let default = class
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(DEFAULT_CLASS_ANNOTATION))
        .is_some_and(|value| value == "true");
    Some(default)
}

/// The annotation an IngressClass is made the cluster's default with.
const DEFAULT_CLASS_ANNOTATION: &str = "ingressclass.kubernetes.io/is-default-class";

/// The annotation an Ingress turns the redirect from plain HTTP to HTTPS on or off with, for
/// its own routes, whatever the data plane's setting: `"true"` or `"false"`.
pub const HTTPS_REDIRECT_ANNOTATION: &str = "gateway.edgerush.dev/https-redirect";

/// The annotation an Ingress has its backends reached by their Services' own addresses
/// with, `"true"`, rather than by their endpoints: the cluster IP, which kube-proxy or a
/// mesh then chooses a pod behind ([03 §6](../../../docs/03-data-plane.md)).
pub const SERVICE_UPSTREAM_ANNOTATION: &str = "gateway.edgerush.dev/service-upstream";

/// The annotation an Ingress names the [`Filter`](edgerush_planes::filter::Filter)s it asks
/// for with, those of its own namespace, for all its paths: their names, a comma between
/// (04 §5).
pub const FILTERS_ANNOTATION: &str = "gateway.edgerush.dev/filters";

/// The most Filters an Ingress names: as many as Gateway API lets a rule have filters.
const MOST_FILTERS: usize = 16;

/// The annotation that named an Ingress's class before `ingressClassName`, and still does
/// where that is left out.
const CLASS_ANNOTATION: &str = "kubernetes.io/ingress.class";

/// An Ingress's class, as translation reads it: its `ingressClassName`, or, without one, the
/// annotation. `None` for one of no class, which the default class takes.
#[must_use]
pub fn class_of(ingress: &Ingress) -> Option<&str> {
    let named = ingress
        .spec
        .as_ref()
        .and_then(|spec| spec.ingress_class_name.as_deref());
    named.or_else(|| {
        ingress
            .metadata
            .annotations
            .as_ref()?
            .get(CLASS_ANNOTATION)
            .map(String::as_str)
    })
}

/// An Ingress translated.
#[derive(Default)]
struct IngressRoutes {
    /// Its routes, one a host, each on the listeners its own `tls` gives it: none at all for
    /// a host it would have only over plain HTTP where the Ingress HTTP port is not `http`.
    routes: Vec<Route>,
    /// The upstreams they lead to.
    upstreams: BTreeMap<String, Upstream>,
    /// The CORS its Filters ask for, if they do.
    cors: BTreeMap<String, Cors>,
    /// Each path whose backend is not there: its host, the path described (none for the
    /// default backend), and why.
    missing: Vec<(String, Option<String>, String)>,
    /// The certificates its secured hosts are served with: each Secret's, by its config
    /// name, with the hosts it answers for.
    certificates: Vec<(String, Certificate, Vec<String>)>,
    /// What of its `tls` entries is ignored.
    notes: Vec<TlsProblem>,
    /// Each host `tls` lists that its own Secret does not secure, and why.
    unsecured: Vec<(String, String)>,
    /// Of those, the hosts asked for over HTTPS where the data plane serves it, which are
    /// redirected there all the same, never served unencrypted (04 §5).
    unsecurable: Vec<String>,
    /// Whether its routes on a host served over HTTPS redirect there over plain HTTP.
    https_redirect: bool,
}

/// An Ingress's routes, the upstreams they lead to, the certificates of its secured hosts,
/// the paths whose backend is not there and what of its `tls` is not served as listed; or
/// why none.
fn ingress_routes(
    plane: &Plane,
    cluster: &Indexed<'_>,
    policies: &Policies<'_>,
    bound: &BTreeMap<String, Listener>,
    ingress: &Ingress,
) -> Result<IngressRoutes, Problem> {
    // Ours by the old annotation, with no `ingressClassName`: said apart from other
    // annotations, as the class it names is the only reason it was taken for this data
    // plane. One of no class at all is the default class's, and comes on.
    let named = ingress
        .spec
        .as_ref()
        .is_some_and(|spec| spec.ingress_class_name.is_some());
    let annotated = ingress
        .metadata
        .annotations
        .as_ref()
        .is_some_and(|annotations| annotations.contains_key(CLASS_ANNOTATION));
    if !named && annotated {
        return Err(Problem::NotSupportedYet(
            "the `kubernetes.io/ingress.class` annotation",
        ));
    }
    // Annotations change what an Ingress does (a rewrite, a redirect, a limit), so one that
    // has any is not translated until they are read; all but those read already and
    // kubectl's own record of what it applied, which says nothing of routing and is on
    // whatever `kubectl apply` made.
    let annotations = ingress.metadata.annotations.as_ref();
    if annotations
        .iter()
        .flat_map(|annotations| annotations.keys())
        .any(|name| {
            name != "kubectl.kubernetes.io/last-applied-configuration"
                && name != HTTPS_REDIRECT_ANNOTATION
                && name != SERVICE_UPSTREAM_ANNOTATION
                && name != FILTERS_ANNOTATION
        })
    {
        return Err(Problem::NotSupportedYet("annotations"));
    }
    let https_redirect = match annotations
        .and_then(|annotations| annotations.get(HTTPS_REDIRECT_ANNOTATION))
        .map(String::as_str)
    {
        None => plane.ingress_https_redirect,
        Some("true") => true,
        Some("false") => false,
        Some(_) => return Err(Problem::NotBoolean(HTTPS_REDIRECT_ANNOTATION)),
    };
    let service_upstream = match annotations
        .and_then(|annotations| annotations.get(SERVICE_UPSTREAM_ANNOTATION))
        .map(String::as_str)
    {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => return Err(Problem::NotBoolean(SERVICE_UPSTREAM_ANNOTATION)),
    };
    let filters: Vec<&str> = annotations
        .and_then(|annotations| annotations.get(FILTERS_ANNOTATION))
        .map(|named| named.split(',').map(str::trim).collect())
        .unwrap_or_default();
    // Bounded and checked here, as no schema does it for an annotation: what it names is said
    // of every path.
    if filters.len() > MOST_FILTERS {
        return Err(Problem::Invalid(
            "more than 16 names in the `gateway.edgerush.dev/filters` annotation",
        ));
    }
    if !filters.iter().copied().all(filter::is_name) {
        return Err(Problem::Invalid(
            "a name in the `gateway.edgerush.dev/filters` annotation that is empty, or that no \
             Filter can have",
        ));
    }
    let Some(spec) = ingress.spec.as_ref().filter(|spec| {
        spec.default_backend.is_some() || spec.rules.as_ref().is_some_and(|rules| !rules.is_empty())
    }) else {
        return Err(Problem::Invalid("neither rules nor a default backend"));
    };
    // The hosts it secures, each with its Secret's name, or none where its entry names
    // none. An entry without hosts secures nothing: putting its certificate on the hosts
    // it happens to carry would serve names nobody listed (04 §5). A host listed again
    // keeps its first entry.
    let mut tls_hosts: BTreeMap<&str, Option<&str>> = BTreeMap::new();
    let mut notes = Vec::new();
    for entry in spec.tls.iter().flatten() {
        let secret = entry.secret_name.as_deref();
        let hosts = entry.hosts.as_deref().unwrap_or_default();
        if hosts.is_empty() {
            notes.push(TlsProblem::WithoutHosts);
        }
        for host in hosts {
            match tls_hosts.entry(host.as_str()) {
                Entry::Vacant(free) => {
                    free.insert(secret);
                }
                Entry::Occupied(first) if *first.get() != secret => {
                    notes.push(TlsProblem::ListedAgain { host: host.clone() });
                }
                Entry::Occupied(_) => {}
            }
        }
    }
    let (http, https) = ingress_listeners(plane, bound);
    let namespace = namespace(&ingress.metadata);
    let mut by_host: BTreeMap<String, Vec<Rule>> = BTreeMap::new();
    let mut upstreams = BTreeMap::new();
    let mut missing = Vec::new();
    // What the Filters it names ask of every path; or why it cannot be had, each path then
    // answered 500 and its hosts still its own, never served without it (04 §4).
    let asked = filter::asked(
        filters.iter().map(|name| Naming::ours(name)),
        ("Ingress", namespace),
        cluster,
    )
    .map_err(Unserved::in_short);
    // A backend that is not there stays in its path, answered 500 until it is, as Gateway
    // API has a missing `backendRef` (04 §2).
    let mut backend_of = |backend: &IngressBackend, host: &str, path: Option<String>| {
        let found = backend_upstream(
            plane,
            cluster,
            policies,
            namespace,
            backend,
            (Calls::Http, service_upstream),
        )?;
        let found = match &asked {
            Ok(asked) => found.and_then(|found| {
                http_route::spoken_to(found, asked.grpc_web, || service_said(namespace, backend))
            }),
            Err(why) => Err(RefProblem::new(RefReason::NotFound, why.clone())),
        };
        Ok(match found {
            Ok((name, upstream)) => {
                upstreams.insert(name.clone(), upstream);
                Backend {
                    upstream: Some(name),
                    invalid: None,
                    weight: 1,
                    filters: Vec::new(),
                }
            }
            Err(problem) => {
                missing.push((host.to_owned(), path, problem.why.clone()));
                Backend {
                    upstream: None,
                    invalid: Some(problem.why),
                    weight: 1,
                    filters: Vec::new(),
                }
            }
        })
    };
    for rule in spec.rules.iter().flatten() {
        // A rule without a host is for every host: the name `*`.
        let host = rule.host.as_deref().unwrap_or("*");
        if host.parse::<std::net::IpAddr>().is_ok() {
            return Err(Problem::Invalid("a host that is an IP address"));
        }
        let Some(http) = &rule.http else {
            // A host named without paths is its default backend's alone, below.
            if spec.default_backend.is_none() {
                return Err(Problem::NotSupportedYet("a rule without paths"));
            }
            by_host.entry(host.to_owned()).or_default();
            continue;
        };
        for path in &http.paths {
            let matched = match (path.path_type.as_str(), &path.path) {
                ("Prefix", Some(prefix)) => PathMatch::Prefix(prefix.clone()),
                ("Exact", Some(exact)) => PathMatch::Exact(exact.clone()),
                // The implementation's to define, and defined as `Prefix`, by whole segments,
                // as ingress-nginx takes it; left out, it is every path (04 §5).
                ("ImplementationSpecific", prefix) => {
                    PathMatch::Prefix(prefix.clone().unwrap_or_else(|| "/".to_owned()))
                }
                ("Prefix" | "Exact", None) => {
                    return Err(Problem::Invalid("a Prefix or Exact path without a path"));
                }
                _ => return Err(Problem::Invalid("a path type Kubernetes does not have")),
            };
            let backend = backend_of(&path.backend, host, Some(path_said(&matched)))?;
            by_host.entry(host.to_owned()).or_default().push(forward(
                matched,
                backend,
                asked.as_ref().ok(),
            ));
        }
    }
    // The default backend takes what no rule does (04 §5): without rules, every host no
    // other Ingress names, as `*`; beside them, the rest of each host they name, as a `/`
    // that ranks below their own paths. A host whose rules have their own `/` keeps it.
    if let Some(default) = &spec.default_backend {
        if by_host.is_empty() {
            by_host.insert("*".to_owned(), Vec::new());
        }
        let every_path = PathMatch::Prefix("/".to_owned());
        for (host, rules) in &mut by_host {
            let has_every_path = rules
                .iter()
                .flat_map(|rule| &rule.matches)
                .any(|matched| matched.path.as_ref() == Some(&every_path));
            if !has_every_path {
                let backend = backend_of(default, host, None)?;
                rules.push(forward(every_path.clone(), backend, asked.as_ref().ok()));
            }
        }
    }
    if by_host.is_empty() {
        return Ok(IngressRoutes::default());
    }
    // Every host is served on the Ingress HTTP port, and one `tls` lists on the Ingress
    // HTTPS port too, with its Secret's certificate, when that can be used and covers it
    // (04 §5). One that cannot be secured stays on plain HTTP, and is said; one asked for
    // over plain HTTP where the Gateway has that port for HTTPS leaves the Ingress out.
    let mut certificates: Vec<(String, Certificate, Vec<String>)> = Vec::new();
    // Where each Secret's certificate is among them.
    let mut certificate_at: BTreeMap<&str, usize> = BTreeMap::new();
    let mut read: BTreeMap<&str, Result<(Certificate, Option<Identity>), String>> = BTreeMap::new();
    let mut unsecured = Vec::new();
    let mut unsecurable = Vec::new();
    let mut listeners_of: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for host in by_host.keys() {
        let mut listeners = http.clone();
        match tls_hosts.get(host.as_str()) {
            None if http.is_empty() => {
                return Err(Problem::HttpPortTaken {
                    port: plane.ingress_http_port,
                    bound: bound_for(bound, plane.ingress_http_port),
                });
            }
            None => {}
            Some(None) => {
                unsecured.push((host.clone(), "its TLS entry names no Secret".to_owned()));
                if !https.is_empty() {
                    unsecurable.push(host.clone());
                }
            }
            Some(&Some(secret)) => {
                let checked = read.entry(secret).or_insert_with(|| {
                    if cluster.secrets_assumed {
                        // Named, and not looked at: what it holds is the cluster's.
                        let unread = Certificate {
                            chain: String::new(),
                            key: String::new(),
                        };
                        Ok((unread, None))
                    } else {
                        secret_certificate(cluster, namespace, secret)
                            .map(|(certificate, identity)| (certificate, Some(identity)))
                    }
                });
                let reason = match checked {
                    Err(reason) => Some(reason.clone()),
                    Ok((_, Some(identity))) if !identity.covers(host) => {
                        Some(format!("Secret {namespace}/{secret} does not cover {host}"))
                    }
                    Ok(_) if https.is_empty() => Some(format!(
                        "port {}, where Ingress TLS hosts are served, is bound for {}",
                        plane.ingress_https_port,
                        bound_for(bound, plane.ingress_https_port)
                    )),
                    Ok((certificate, _)) => {
                        let at = *certificate_at.entry(secret).or_insert_with(|| {
                            let name = format!("{namespace}/{secret}");
                            certificates.push((name, certificate.clone(), Vec::new()));
                            certificates.len() - 1
                        });
                        if let Some((.., hosts)) = certificates.get_mut(at) {
                            hosts.push(host.clone());
                        }
                        listeners.extend(https.iter().cloned());
                        None
                    }
                };
                if let Some(reason) = reason {
                    unsecured.push((host.clone(), reason));
                    if !https.is_empty() {
                        unsecurable.push(host.clone());
                    }
                }
            }
        }
        listeners_of.insert(host.clone(), listeners);
    }
    let name = ingress.metadata.name.as_deref().unwrap_or_default();
    let routes: Vec<Route> = by_host
        .into_iter()
        .map(|(host, rules)| Route {
            name: format!("ingress/{namespace}/{name}/{host}"),
            listeners: listeners_of.remove(&host).unwrap_or_default(),
            hostnames: vec![Hostname {
                // An Ingress's `*` stands for exactly one label (04 §5).
                wildcard: host.starts_with("*.").then_some(Wildcard::OneLabel),
                name: host,
                falls_through: plane.ingress_hosts_fall_through,
            }],
            rules,
            rate_limits: Vec::new(),
        })
        .collect();
    Ok(IngressRoutes {
        routes,
        upstreams,
        cors: asked
            .ok()
            .and_then(|asked| asked.cors)
            .into_iter()
            .collect(),
        missing,
        certificates,
        notes,
        unsecured,
        unsecurable,
        https_redirect,
    })
}

/// The certificate a Secret holds, in `tls.crt` and `tls.key` whatever its type, read and
/// checked as the data plane will read it; or why it cannot be used.
fn secret_certificate(
    cluster: &Indexed<'_>,
    namespace: &str,
    name: &str,
) -> Result<(Certificate, Identity), String> {
    let Some(secret) = cluster.secret.get(namespace, name) else {
        return Err(format!("Secret {namespace}/{name} does not exist"));
    };
    let field = |key: &str| {
        // `stringData` is written over `data`, as the API server does when it stores one.
        if let Some(text) = secret.string_data.as_ref().and_then(|data| data.get(key)) {
            return Ok(text.clone());
        }
        let bytes = secret
            .data
            .as_ref()
            .and_then(|data| data.get(key))
            .ok_or_else(|| format!("Secret {namespace}/{name} has no {key}"))?;
        String::from_utf8(bytes.0.clone())
            .map_err(|_| format!("Secret {namespace}/{name}: {key} is not PEM"))
    };
    let certificate = Certificate {
        chain: field("tls.crt")?,
        key: field("tls.key")?,
    };
    let identity = Identity::read(&certificate)
        .map_err(|error| format!("Secret {namespace}/{name} cannot be used: {error}"))?;
    Ok((certificate, identity))
}

/// The route that answers on `listeners` what `route` takes, each of its paths, with a
/// redirect to the same URL over HTTPS: on `port`, none for its default; 308, so that a
/// client keeps its method and body, as ingress-nginx answers; the query kept; and to be
/// kept `max_age` seconds, as a browser may otherwise keep a permanent redirect for ever
/// (04 §5).
fn https_redirect(route: &Route, listeners: Vec<String>, port: Option<u16>, max_age: u32) -> Route {
    let kept = Filter::ResponseHeaderModifier(HeaderChanges {
        set: vec![Header {
            name: "cache-control".to_owned(),
            value: format!("max-age={max_age}"),
        }],
        add: Vec::new(),
        remove: Vec::new(),
    });
    let rules = route
        .rules
        .iter()
        .map(|rule| Rule {
            matches: rule.matches.clone(),
            filters: vec![kept.clone()],
            forward: None,
            redirect: Some(Redirect {
                status: 308,
                scheme: Some(Scheme::Https),
                host: None,
                port,
                path: None,
                query: Query::Keep,
            }),
            paths: rule.paths.clone(),
            rate_limits: Vec::new(),
            access: None,
            auth: None,
            cors: None,
            compression: None,
        })
        .collect();
    Route {
        name: format!("{}/https-redirect", route.name),
        listeners,
        hostnames: route.hostnames.clone(),
        rules,
        rate_limits: Vec::new(),
    }
}

/// The Service's port `backend` names, of an Ingress of `namespace`, as a report says it.
fn service_said(namespace: &str, backend: &IngressBackend) -> String {
    let Some(service) = &backend.service else {
        return format!("a backend of {namespace}");
    };
    let port = service.port.as_ref().and_then(|port| {
        let number = || port.number.map(|number| number.to_string());
        port.name.clone().or_else(number)
    });
    format!(
        "Service {namespace}/{} port {}",
        service.name,
        port.unwrap_or_default()
    )
}

/// A rule forwarding what `path` matches to `backend`, with what its Ingress's Filters ask.
/// A path names no method, so it takes the preflights of its own requests.
fn forward(path: PathMatch, backend: Backend, asked: Option<&Asked>) -> Rule {
    Rule {
        matches: vec![Match {
            path: Some(path),
            grpc: None,
            method: None,
            headers: Vec::new(),
            query: Vec::new(),
        }],
        filters: Vec::new(),
        forward: Some(Forward {
            backends: vec![backend],
            timeouts: None,
            retry: None,
            grpc_web: asked.is_some_and(|asked| asked.grpc_web),
        }),
        redirect: None,
        paths: None,
        rate_limits: Vec::new(),
        access: None,
        auth: None,
        cors: asked.and_then(|asked| Some(asked.cors.as_ref()?.0.clone())),
        compression: None,
    }
}

/// What a route calls its backends with: HTTP, in HTTP/1.1 unless the port's `appProtocol`
/// says otherwise (an Ingress, an HTTPRoute); gRPC, in HTTP/2 wherever the port's
/// `appProtocol` agrees (a GRPCRoute; 04 §2); or nothing but the client's bytes (a
/// TLSRoute, a TCPRoute) or datagrams (a UDPRoute).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Calls {
    Http,
    Grpc,
    /// Bytes as they come, a TLSRoute's (17): in the clear over TCP, whatever the port's
    /// `appProtocol`, which says what the client's TLS carries.
    Tunnel,
    /// Datagrams as they come, a UDPRoute's ([24](../../../docs/24-udp-proxying.md)): to the
    /// Service's UDP port of the number named, whatever its `appProtocol` (04 §2).
    Datagrams,
}

/// The upstream a backend leads to, and its name: one a Service's port, whose endpoints are
/// followed through its EndpointSlices, or, `by_address`, reached by the Service's own name,
/// which resolves to its cluster IP; spoken to as `calls` and the port's `appProtocol` say.
/// Or what is not there, when its Service, or that port of it, is not, or it has no cluster
/// IP to be reached by, or its `appProtocol` is not one `calls` can be spoken in; or why the
/// Ingress is left out. An HTTP or gRPC route's upstream has what the Service's
/// TrafficPolicies ask (04 §4).
fn backend_upstream(
    plane: &Plane,
    cluster: &Indexed<'_>,
    policies: &Policies<'_>,
    namespace: &str,
    backend: &IngressBackend,
    (calls, by_address): (Calls, bool),
) -> Result<Result<(String, Upstream), RefProblem>, Problem> {
    let Some(backend) = &backend.service else {
        return Err(Problem::NotSupportedYet("a resource backend"));
    };
    let ServicePort {
        label: port,
        name: port_name,
        number,
        app_protocol,
        headless,
        ..
    } = match service_port(cluster, namespace, backend, calls == Calls::Datagrams)? {
        Ok(port) => port,
        Err(missing) => return Ok(Err(missing)),
    };
    let service = &backend.name;
    let host = format!("{service}.{namespace}.svc.{}", plane.cluster_domain);
    // A TLSRoute's or a TCPRoute's connections are carried as they come: no policy covers
    // them (04 §2). A policy whose TLS cannot be had fails the connections it covers, never
    // leaving them in the clear; its own status says why, not the route's.
    let policy = policies.covering(namespace, service, port_name);
    let covered = match (calls, policy) {
        (Calls::Tunnel | Calls::Datagrams, _) | (_, None) => None,
        (_, Some(Outcome { asked: Ok(tls), .. })) => Some(tls),
        (
            _,
            Some(Outcome {
                asked: Err(why),
                policy,
                ..
            }),
        ) => {
            return Ok(Err(RefProblem::new(
                RefReason::FailedClosed,
                format!(
                    "Service {namespace}/{service} port {port} is covered by {}, whose TLS \
                     cannot be had: {why}",
                    Object::of("BackendTLSPolicy", &policy.metadata)
                ),
            )));
        }
    };
    // HTTP/2 in the clear for a port of no `appProtocol` is named apart from the HTTP/1.1
    // upstream an HTTPRoute or an Ingress reaches the same port by.
    let mut apart = false;
    let mut tunnel_apart = false;
    // A check for HTTP routes alone, of a port others reach too (04 §4).
    let http_checked = policies.traffic.checks_http_alone(namespace, service);
    let (protocol, tls) = match (calls, app_protocol) {
        // A `udp` upstream is named apart wherever: no other route's backend is one (24 §2).
        (Calls::Datagrams, _) => (UpstreamProtocol::Udp, None),
        // Named apart from the HTTP upstream of the same port wherever that one speaks
        // HTTP/2 or TLS, or the port says a protocol HTTP routes cannot reach it by: a
        // policy's TLS among them. And wherever the HTTP one is protected, or keeps clients on
        // their pods, which a tunnel's never does (25 §1, 04 §4), or this one is sent a PROXY
        // header, which an HTTP one never is (20 §2), or the HTTP one's check is not for it.
        (Calls::Tunnel, None | Some("kubernetes.io/ws"))
            if policy.is_some()
                || http_checked
                || policies.traffic.protection(namespace, service).is_some()
                || policies.traffic.persistence(namespace, service).is_some()
                || policies
                    .traffic
                    .consistent_hash(namespace, service)
                    .is_some()
                || policies
                    .traffic
                    .proxy_protocol(namespace, service)
                    .is_some() =>
        {
            tunnel_apart = true;
            (UpstreamProtocol::Http1, None)
        }
        (Calls::Tunnel, None | Some("kubernetes.io/ws")) => (UpstreamProtocol::Http1, None),
        (Calls::Tunnel, Some(_)) => {
            tunnel_apart = true;
            (UpstreamProtocol::Http1, None)
        }
        (Calls::Grpc, None) => {
            apart = true;
            (UpstreamProtocol::Http2, None)
        }
        // `grpc` and `http2` read as Istio reads them.
        (Calls::Grpc, Some("kubernetes.io/h2c" | "grpc" | "http2")) => {
            (UpstreamProtocol::Http2, None)
        }
        (Calls::Grpc, Some(other)) => {
            return Ok(Err(RefProblem::new(
                RefReason::UnsupportedProtocol,
                format!(
                    "Service {namespace}/{service} port {port} has appProtocol {other}; a \
                     GRPCRoute's backend is spoken to in HTTP/2 in the clear, on a port of \
                     none or of kubernetes.io/h2c, grpc or http2"
                ),
            )));
        }
        (Calls::Http, app_protocol) => match app_protocol {
            None | Some("kubernetes.io/ws") => (UpstreamProtocol::Http1, None),
            Some("kubernetes.io/h2c") => (UpstreamProtocol::Http2, None),
            Some("kubernetes.io/wss")
                if plane.backend_authorities.is_empty() && covered.is_none() =>
            {
                return Ok(Err(RefProblem::new(
                    RefReason::UnsupportedProtocol,
                    format!(
                        "Service {namespace}/{service} port {port} is kubernetes.io/wss, and the \
                     data plane trusts no authorities for TLS to backends"
                    ),
                )));
            }
            // The certificate must carry the Service's own name, as a client inside the
            // cluster would ask for it.
            Some("kubernetes.io/wss") => (
                UpstreamProtocol::Http1,
                Some(UpstreamTls {
                    server_name: host.clone(),
                    verified_names: Vec::new(),
                    authorities: plane.backend_authorities.clone(),
                    well_known_authorities: None,
                    client_certificate: None,
                    // BackendTLSPolicy says nothing of resumption: the data plane's own default.
                    resume_for_seconds: None,
                }),
            ),
            // HTTP/1.1 over TLS, IANA's service name, of any case as conformance writes it:
            // the policy says how its TLS is had, and without one nothing does, so it is
            // never spoken to in the clear (04 §5).
            Some(https) if https.eq_ignore_ascii_case("https") && covered.is_some() => {
                (UpstreamProtocol::Http1, None)
            }
            Some(https) if https.eq_ignore_ascii_case("https") => {
                return Ok(Err(RefProblem::new(
                    RefReason::UnsupportedProtocol,
                    format!(
                        "Service {namespace}/{service} port {port} has appProtocol {https}, and \
                         no BackendTLSPolicy covers it to say how its TLS is had"
                    ),
                )));
            }
            // A protocol the gateway cannot speak makes the backend invalid, as Gateway API has
            // it (`UnsupportedProtocol`), rather than spoken to in HTTP/1.1 regardless.
            Some(other) => {
                return Ok(Err(RefProblem::new(
                    RefReason::UnsupportedProtocol,
                    format!(
                        "Service {namespace}/{service} port {port} has appProtocol {other}, which \
                     the gateway does not speak"
                    ),
                )));
            }
        },
    };
    // A policy's TLS in place of none, or of the data plane's `backend_authorities` and the
    // Service's name over a `wss` port: the protocol is still the port's and the route's.
    let tls = covered.cloned().or(tls);
    // A headless Service's name resolves to its pods, which listen on their own ports, not
    // the Service's.
    if by_address && headless {
        return Ok(Err(RefProblem::new(
            RefReason::NotFound,
            format!(
                "Service {namespace}/{service} has no cluster IP for \
                 {SERVICE_UPSTREAM_ANNOTATION} to reach it by"
            ),
        )));
    }
    let (mut name, endpoints) = if by_address {
        (
            format!("{namespace}/{service}/{port}/service"),
            Endpoints::Dns(format!("{host}:{number}")),
        )
    } else {
        (
            format!("{namespace}/{service}/{port}"),
            Endpoints::Kubernetes(format!("{host}:{port}")),
        )
    };
    if apart {
        name.push_str(if tls.is_some() { "/h2" } else { "/h2c" });
    }
    if calls == Calls::Grpc && !apart && http_checked {
        name.push_str("/grpc");
    }
    if tunnel_apart {
        name.push_str("/tcp");
    }
    if calls == Calls::Datagrams {
        name.push_str("/udp");
    }
    let upstream = Upstream {
        endpoints,
        protocol,
        tls,
        keepalive: None,
        // Behind the cluster IP a probe would ask whichever pod kube-proxy chose.
        health_check: if by_address {
            None
        } else {
            policies
                .traffic
                .health_check((namespace, service), calls, protocol)
        },
        load_balancer: LoadBalancer::P2c,
        // Every kind of route draws its pod (03 §6), but behind the cluster IP there is one
        // endpoint, which never ramps.
        slow_start: if by_address {
            None
        } else {
            policies.traffic.slow_start(namespace, service)
        },
        // Behind the cluster IP the gateway chooses no pod to keep a client on, and a tunnel
        // or datagrams bring no cookie.
        session_persistence: match calls {
            Calls::Http | Calls::Grpc if !by_address => {
                policies.traffic.persistence(namespace, service)
            }
            _ => None,
        },
        // As for persistence: a tunnel or datagrams bring no key either.
        consistent_hash: match calls {
            Calls::Http | Calls::Grpc if !by_address => {
                policies.traffic.consistent_hash(namespace, service)
            }
            _ => None,
        },
        proxy_protocol: match calls {
            Calls::Tunnel => policies.traffic.proxy_protocol(namespace, service),
            Calls::Http | Calls::Grpc | Calls::Datagrams => None,
        },
        // Requests are counted, which a tunnel's bytes and datagrams are not (25 §1): their
        // upstreams, named apart, take none, whatever the Service asks.
        protection: match calls {
            Calls::Http | Calls::Grpc => policies.traffic.protection(namespace, service),
            Calls::Tunnel | Calls::Datagrams => None,
        },
    };
    Ok(Ok((name, upstream)))
}

/// A Service's port, as a backend names it.
struct ServicePort<'a> {
    /// As EndpointSlices know it: its name, or, for a Service's only port left unnamed, its
    /// number (03 §6).
    label: String,
    /// Its name, if it has one.
    name: Option<&'a str>,
    /// Its number, which the Service's cluster IP is reached on.
    number: i32,
    /// Its `appProtocol`.
    app_protocol: Option<&'a str>,
    /// Whether the Service has no cluster IP.
    headless: bool,
}

/// The Service port a backend names: its UDP one `over_udp`, its TCP one otherwise (04 §2).
/// Or what is not there, or not over that protocol; or why the Ingress is left out.
fn service_port<'a>(
    cluster: &'a Indexed<'_>,
    namespace: &str,
    backend: &IngressServiceBackend,
    over_udp: bool,
) -> Result<Result<ServicePort<'a>, RefProblem>, Problem> {
    // Kubernetes requires a port, by name or by number, of a Service backend.
    let wanted = match &backend.port {
        Some(wanted) if wanted.name.is_some() || wanted.number.is_some() => wanted,
        _ => return Err(Problem::Invalid("a Service backend without a port")),
    };
    let service_name = &backend.name;
    let Some(service) = cluster.service.get(namespace, service_name) else {
        return Ok(Err(RefProblem::new(
            RefReason::NotFound,
            format!("Service {namespace}/{service_name} does not exist"),
        )));
    };
    let spec = service.spec.as_ref();
    // Its name can be anything, another namespace's Service or the node itself among it,
    // which would let an Ingress reach what its namespace cannot (CVE-2021-25740).
    if spec.and_then(|spec| spec.type_.as_deref()) == Some("ExternalName") {
        return Err(Problem::NeverServed(
            "an ExternalName Service, whose name can lead anywhere",
        ));
    }
    let ports = spec
        .and_then(|spec| spec.ports.as_deref())
        .unwrap_or_default();
    let named =
        |port: &&k8s_openapi::api::core::v1::ServicePort| match (&wanted.name, wanted.number) {
            (Some(name), _) => port.name.as_ref() == Some(name),
            (None, Some(number)) => port.port == number,
            (None, None) => false,
        };
    // Kubernetes takes a port of no protocol as TCP. A Service may have one number over
    // both, DNS's 53 the usual one, in either order.
    let carried = |port: &&k8s_openapi::api::core::v1::ServicePort| match port.protocol.as_deref() {
        None | Some("TCP") => !over_udp,
        Some("UDP") => over_udp,
        Some(_) => false,
    };
    let found = ports.iter().filter(carried).find(named);
    let Some(port) = found else {
        let wanted = match (&wanted.name, wanted.number) {
            (Some(name), _) => format!("named {name}"),
            (None, number) => number.unwrap_or_default().to_string(),
        };
        if ports.iter().any(|port| named(&port)) {
            let why = if over_udp {
                "but not over UDP; a UDPRoute's backend is a Service's UDP port"
            } else {
                "but not over TCP; every backend but a UDPRoute's is a Service's TCP port"
            };
            return Ok(Err(RefProblem::new(
                RefReason::UnsupportedProtocol,
                format!("Service {namespace}/{service_name} has port {wanted} {why}"),
            )));
        }
        return Ok(Err(RefProblem::new(
            RefReason::NotFound,
            format!("Service {namespace}/{service_name} has no port {wanted}"),
        )));
    };
    let name = match port.name.as_deref() {
        Some(name) if !name.is_empty() => name.to_owned(),
        // Kubernetes names every port of a Service with more than one.
        _ if ports.len() == 1 => port.port.to_string(),
        _ => {
            return Err(Problem::NotSupportedYet(
                "an unnamed port of a Service with several",
            ));
        }
    };
    Ok(Ok(ServicePort {
        label: name,
        name: port.name.as_deref().filter(|name| !name.is_empty()),
        number: port.port,
        app_protocol: port.app_protocol.as_deref(),
        headless: spec.and_then(|spec| spec.cluster_ip.as_deref()) == Some("None"),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use edgerush_config::compile;

    /// The listeners sharing a port, each hostname the first's that names it, whatever its
    /// case: a Gateway listener's taken by a later one, or by Ingress, is said once, and an
    /// Ingress host twice is said once, so that the data plane never refuses the config
    /// (04 §2). Gateway API's wildcards stand for any labels, Ingress's for one.
    #[test]
    fn a_hostname_shared_is_the_first_listeners() {
        let said = |sharing: Vec<SharingListener>| -> Vec<Vec<(String, Option<Wildcard>)>> {
            sharing
                .into_iter()
                .map(|listener| {
                    listener
                        .hostnames
                        .into_iter()
                        .map(|hostname| (hostname.name, hostname.wildcard))
                        .collect()
                })
                .collect()
        };
        let named = |name: &str, wildcard| (name.to_owned(), wildcard);
        let gateway = [
            None,
            Some("a.example.com"),
            Some("*.example.com"),
            Some("A.example.com"),
        ];
        let ingress = [
            "b.example.com",
            "a.example.com",
            "*.apps.example.com",
            "B.example.com",
        ];
        assert_eq!(
            said(sharing(
                gateway.into_iter().map(|hostname| (hostname, false)),
                ingress.into_iter()
            )),
            [
                vec![named("*", None)],
                vec![named("a.example.com", None)],
                vec![named("*.example.com", Some(Wildcard::AnyLabels))],
                vec![
                    named("b.example.com", None),
                    named("*.apps.example.com", Some(Wildcard::OneLabel)),
                ],
            ]
        );
        // Nothing of Ingress's but what a Gateway listener names: no listener of its own.
        // So too where that listener passes its connections through, which is said of it.
        for passes_through in [false, true] {
            let sharing = sharing(
                [(Some("a.example.com"), passes_through), (None, false)].into_iter(),
                ["a.example.com"].into_iter(),
            );
            let passing: Vec<bool> = sharing.iter().map(|sharer| sharer.passes_through).collect();
            assert_eq!(passing, [passes_through, false]);
            assert_eq!(
                said(sharing),
                [vec![named("a.example.com", None)], vec![named("*", None)]]
            );
        }
    }

    #[test]
    fn notes_are_what_is_served_as_the_spec_has_it_and_nothing_else() {
        let notes = [
            Problem::RetryCapped {
                rule: 0,
                asked: 100,
            },
            Problem::HostOverTls {
                name: "secure".to_owned(),
                host: "shop.example.com".to_owned(),
            },
        ];
        assert!(notes.iter().all(Problem::is_note));
        let faults = [
            Problem::NoRuleServed,
            Problem::MirrorLeftOff {
                rule: 0,
                why: RefProblem::new(RefReason::NotFound, String::new()),
            },
            Problem::ListenerCertificate {
                name: "secure".to_owned(),
                why: String::new(),
            },
        ];
        assert!(!faults.iter().any(Problem::is_note));
    }

    #[test]
    fn a_gateway_is_named_by_namespace_and_name() {
        let named = GatewayName::try_from("edge/web.v2".to_owned()).unwrap();
        assert_eq!(
            (named.namespace.as_str(), named.name.as_str()),
            ("edge", "web.v2")
        );
        assert_eq!(named.to_string(), "edge/web.v2");
        for written in [
            "web",
            "/web",
            "edge/",
            "Edge/web",
            "edge/web/x",
            "edge/-web",
            "edge/a..b",
        ] {
            assert_eq!(
                GatewayName::try_from(written.to_owned()),
                Err(format!("`{written}` is not <namespace>/<name>")),
            );
        }
        let long = format!("edge/{}", vec!["a".repeat(63); 4].join("."));
        assert!(GatewayName::try_from(long).is_err(), "longer than 253");
    }

    const PLANE: &str = "ingress_class: edge\ncluster_domain: cluster.local\ningress_hosts_fall_through: false\ningress_https_redirect: true\ningress_https_redirect_max_age: 30\n";

    /// A data plane is known on the stream by the SPIFFE ID its settings state, or by none
    /// where they state none; settings that state what is not one are refused as they are
    /// read.
    #[test]
    fn a_plane_states_its_spiffe_id_or_none() {
        let read = |more: &str| serde_saphyr::from_str::<Plane>(&format!("{PLANE}{more}"));
        assert_eq!(read("").unwrap().id, None);
        assert_eq!(
            read("id: spiffe://edge.cluster.local/ns/edge/sa/edgerush-proxy-web")
                .unwrap()
                .id
                .as_deref(),
            Some("spiffe://edge.cluster.local/ns/edge/sa/edgerush-proxy-web")
        );
        for not in [
            "https://edge.cluster.local/ns/edge/sa/web",
            "spiffe://",
            "spiffe:///ns/edge/sa/web",
            "edgerush-proxy-web",
        ] {
            let refused = read(&format!("id: \"{not}\"")).unwrap_err().to_string();
            assert!(
                refused.contains(&format!("`{not}` is not a SPIFFE ID")),
                "{not}: {refused}"
            );
        }
    }

    /// Ingresses `good`, routing `/`, and `bad`, routing a path that climbs, which the data
    /// plane refuses, translated for a data plane of no Gateway with these more settings.
    fn good_and_bad(more: &str) -> Translation {
        let plane: Plane = serde_saphyr::from_str(&format!("{PLANE}{more}")).unwrap();
        let ingress = |name: &str, path: &str| -> Ingress {
            serde_saphyr::from_str(&format!(
                "metadata: {{ name: {name}, namespace: shop }}\nspec:\n  ingressClassName: edge\n  rules:\n    - host: {name}.example.com\n      http:\n        paths:\n          - {{ path: \"{path}\", pathType: Prefix, backend: {{ service: {{ name: web, port: {{ number: 80 }} }} }} }}\n"
            ))
            .unwrap()
        };
        let service: Service = serde_saphyr::from_str(
            "metadata: { name: web, namespace: shop }\nspec: { ports: [{ name: http, port: 80 }] }\n",
        )
        .unwrap();
        translate(
            &plane,
            &Cluster {
                ingress_classes: vec![
                    serde_saphyr::from_str(
                        "metadata: { name: edge }
spec: { controller: edgerush.dev/ingress-controller }
",
                    )
                    .unwrap(),
                ],
                ingresses: vec![ingress("good", "/"), ingress("bad", "/a/../admin")],
                services: vec![service],
                secrets: Vec::new(),
                secrets_assumed: false,
                ..Cluster::default()
            },
        )
    }

    fn reported(translation: &Translation) -> Vec<String> {
        translation.report.iter().map(ToString::to_string).collect()
    }

    /// An Ingress is compiled alone with the listeners it is served on: one the data plane
    /// would refuse is left out by itself, the others served.
    #[test]
    fn an_ingress_is_checked_alone() {
        let translation = good_and_bad("");
        assert_eq!(
            reported(&translation),
            [
                "Ingress shop/bad: the data plane would refuse it: route `ingress/shop/bad/bad.example.com`, rules[0], matches[0]: path: path contains a `.` or `..` segment"
            ]
        );
        let routes: Vec<&str> = translation
            .config
            .routes
            .iter()
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(routes, ["ingress/shop/good/good.example.com"]);
    }

    /// A data plane of no IngressClass, one that does not serve Ingress, serves no Ingress:
    /// neither one naming a class of this controller's, the cluster's default, nor one of
    /// no class; and nothing is said of a class it was never given.
    #[test]
    fn a_data_plane_of_no_class_serves_no_ingress() {
        let plane: Plane = serde_saphyr::from_str(
            "cluster_domain: cluster.local\ningress_hosts_fall_through: false\ningress_https_redirect: true\ningress_https_redirect_max_age: 30\n",
        )
        .unwrap();
        assert_eq!(plane.ingress_class, None);
        let ingress = |name: &str, class: &str| -> Ingress {
            serde_saphyr::from_str(&format!(
                "metadata: {{ name: {name}, namespace: shop }}\nspec:\n  {class}rules:\n    - host: {name}.example.com\n      http:\n        paths:\n          - {{ path: /, pathType: Prefix, backend: {{ service: {{ name: web, port: {{ number: 80 }} }} }} }}\n"
            ))
            .unwrap()
        };
        let translation = translate(
            &plane,
            &Cluster {
                ingress_classes: vec![
                    serde_saphyr::from_str(
                        "metadata:\n  name: edge\n  annotations: { ingressclass.kubernetes.io/is-default-class: \"true\" }\nspec: { controller: edgerush.dev/ingress-controller }\n",
                    )
                    .unwrap(),
                ],
                ingresses: vec![
                    ingress("named", "ingressClassName: edge\n  "),
                    ingress("unnamed", ""),
                ],
                services: vec![
                    serde_saphyr::from_str(
                        "metadata: { name: web, namespace: shop }\nspec: { ports: [{ name: http, port: 80 }] }\n",
                    )
                    .unwrap(),
                ],
                ..Cluster::default()
            },
        );
        assert!(
            translation.config.routes.is_empty(),
            "{:?}",
            translation.config.routes
        );
        assert!(translation.claimed.is_empty() && translation.served.is_empty());
        assert_eq!(reported(&translation), Vec::<String>::new());
    }

    /// Secrets taken as they will be in the cluster secure their hosts as named, unread,
    /// though none is among the objects; looked at, the same Secret is not there.
    #[test]
    fn assumed_secrets_secure_their_hosts_unread() {
        let plane: Plane = serde_saphyr::from_str(PLANE).unwrap();
        let cluster = |secrets_assumed| {
            Cluster {
            ingress_classes: vec![
                serde_saphyr::from_str(
                    "metadata: { name: edge }\nspec: { controller: edgerush.dev/ingress-controller }\n",
                )
                .unwrap(),
            ],
            ingresses: vec![
                serde_saphyr::from_str(
                    "metadata: { name: web, namespace: shop }\nspec:\n  ingressClassName: edge\n  tls: [{ hosts: [shop.example.com], secretName: shop-tls }]\n  rules:\n    - host: shop.example.com\n      http:\n        paths:\n          - { path: /, pathType: Prefix, backend: { service: { name: web, port: { number: 80 } } } }\n",
                )
                .unwrap(),
            ],
            services: vec![
                serde_saphyr::from_str(
                    "metadata: { name: web, namespace: shop }\nspec: { ports: [{ name: http, port: 80 }] }\n",
                )
                .unwrap(),
            ],
            secrets: Vec::new(),
            secrets_assumed,
            ..Cluster::default()
        }
        };

        let assumed = translate(&plane, &cluster(true));
        assert!(assumed.tls.is_empty(), "{:?}", assumed.tls);
        // On the Ingress HTTPS port, which the default listeners leave to its TLS hosts.
        assert_eq!(assumed.config.routes[0].listeners, ["port-443"]);
        assert_eq!(assumed.config.routes[1].listeners, ["port-80"]);
        assert!(assumed.config.routes[1].rules[0].redirect.is_some());
        let unread = Certificate {
            chain: String::new(),
            key: String::new(),
        };
        assert_eq!(
            assumed.config.certificates.get("shop/shop-tls"),
            Some(&unread)
        );
        let https = &assumed.config.listeners["port-443"];
        let stated = https.tls.as_ref().unwrap().certificates[0].stated();
        assert_eq!(stated, Some(&["shop.example.com".to_owned()][..]));
        assert!(compile(&assumed.config).is_ok());

        let checked = translate(&plane, &cluster(false));
        let said: Vec<String> = checked.tls.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "Ingress shop/web: shop.example.com is refused over HTTPS and redirected there over plain HTTP: Secret shop/shop-tls does not exist"
            ]
        );
        // Its redirect alone, on `http`: the host is asked for secured, never served unencrypted;
        // and no `https` listener, as none of its hosts is served there.
        assert_eq!(checked.config.routes.len(), 1);
        assert_eq!(checked.config.routes[0].listeners, ["port-80"]);
        assert!(!checked.config.listeners.contains_key("port-443"));
        assert!(checked.config.routes[0].rules[0].redirect.is_some());
        assert!(checked.config.certificates.is_empty());
    }

    /// A Gateway's every listener, as many as its CRD allows, each on a port of its own, and
    /// an Ingress needing both its own ports, are bound together: the data plane has a slot
    /// for each, and the config compiles.
    #[test]
    fn a_gateway_of_every_listener_and_ingress_fit_the_data_plane() {
        let plane: Plane = serde_saphyr::from_str(&format!(
            "{PLANE}gateway: edge/web
"
        ))
        .unwrap();
        // As many as the Gateway CRD allows (`maxItems: 64`).
        let listeners: String = (0..64)
            .map(|at| {
                format!(
                    "    - {{ name: l{at}, port: {}, protocol: HTTP }}
",
                    2000 + at
                )
            })
            .collect();
        let cluster = Cluster {
            ingress_classes: vec![
                serde_saphyr::from_str(
                    "metadata: { name: edge }
spec: { controller: edgerush.dev/ingress-controller }
",
                )
                .unwrap(),
            ],
            gateway_classes: vec![
                serde_saphyr::from_str(
                    "metadata: { name: edgerush }
spec: { controllerName: edgerush.dev/gateway-controller }
",
                )
                .unwrap(),
            ],
            gateways: vec![
                serde_saphyr::from_str(&format!(
                    "metadata: {{ name: web, namespace: edge }}
spec:
  gatewayClassName: edgerush
  listeners:
{listeners}"
                ))
                .unwrap(),
            ],
            ingresses: vec![
                serde_saphyr::from_str(
                    "metadata: { name: web, namespace: shop }
spec:
  ingressClassName: edge
  tls: [{ hosts: [shop.example.com], secretName: shop-tls }]
  rules:
    - host: shop.example.com
      http:
        paths:
          - { path: /, pathType: Prefix, backend: { service: { name: web, port: { number: 80 } } } }
",
                )
                .unwrap(),
            ],
            services: vec![
                serde_saphyr::from_str(
                    "metadata: { name: web, namespace: shop }
spec: { ports: [{ name: http, port: 80 }] }
",
                )
                .unwrap(),
            ],
            secrets_assumed: true,
            ..Cluster::default()
        };
        let translation = translate(&plane, &cluster);
        assert!(
            reported(&translation).is_empty(),
            "{:?}",
            reported(&translation)
        );
        assert_eq!(
            translation.config.listeners.len(),
            edgerush_config::MOST_LISTENERS
        );
        assert!(translation.config.listeners.contains_key("port-80"));
        assert!(translation.config.listeners.contains_key("port-443"));
        assert!(compile(&translation.config).is_ok());
    }

    /// Where the data plane's own listeners are what it would refuse, compiling an Ingress
    /// alone would refuse every one for a fault none of them has: each is translated, and
    /// the whole config's problems are the listener's and the Ingresses' together.
    #[test]
    fn a_fault_of_the_data_planes_own_is_not_any_ingresses() {
        let translation = good_and_bad(
            "ports:\n  80: { forwarding: { trusted_proxies: [\"10.1.2.3/8\"], trusted_only_headers: [] } }\n",
        );
        assert_eq!(reported(&translation), Vec::<String>::new());
        assert_eq!(translation.config.routes.len(), 2);
        let problems: Vec<String> = compile(&translation.config)
            .unwrap_err()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert!(
            problems
                .iter()
                .any(|problem| problem.starts_with("listener `port-80`")),
            "{problems:?}"
        );
    }

    /// The data plane's own settings go into its config as they are; one its config
    /// refuses is its own fault, not any Ingress's: each is still judged on its own.
    #[test]
    fn the_data_planes_own_settings_go_into_its_config() {
        let translation = good_and_bad("data_plane: { set_aside_ms: 2000 }\n");
        assert_eq!(translation.config.data_plane.set_aside_ms, Some(2000));
        let translation = good_and_bad("data_plane: { set_aside_ms: 0 }\n");
        let reported = reported(&translation);
        assert_eq!(reported.len(), 1, "{reported:?}");
        assert!(
            reported[0].starts_with("Ingress shop/bad: "),
            "{reported:?}"
        );
        assert_eq!(translation.config.routes.len(), 1);
        let problems: Vec<String> = compile(&translation.config)
            .unwrap_err()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(
            problems[0].starts_with("the data plane: `set_aside_ms` is 0"),
            "{problems:?}"
        );
    }

    /// The Gateway's client certificate is shown by each upstream reached over TLS, and
    /// carried with the config only while one is.
    #[test]
    fn a_client_certificate_is_carried_only_while_shown() {
        let config = |upstreams: &str| -> Config {
            serde_saphyr::from_str(&format!(
                "listeners: {{}}\nroutes: []\nupstreams:\n{upstreams}"
            ))
            .unwrap()
        };
        let plain = "  plain: { load_balancer: p2c, endpoints: { listed: [] } }\n";
        let secure = "  secure: { load_balancer: p2c, endpoints: { listed: [] }, tls: { server_name: backend.internal, authorities: [\"CA\"] } }\n";
        let assumed = Cluster {
            secrets_assumed: true,
            ..Cluster::default()
        };

        let mut clear = config(plain);
        client_certificate(&mut clear, "shop/client", &Indexed::of(&assumed));
        assert!(clear.upstreams["plain"].tls.is_none());
        assert!(clear.certificates.is_empty());

        let mut both = config(&format!("{plain}{secure}"));
        client_certificate(&mut both, "shop/client", &Indexed::of(&assumed));
        let shown = both.upstreams["secure"].tls.as_ref().unwrap();
        assert_eq!(shown.client_certificate.as_deref(), Some("shop/client"));
        assert!(both.upstreams["plain"].tls.is_none());
        assert_eq!(
            both.certificates.keys().collect::<Vec<_>>(),
            ["shop/client"]
        );
        assert!(compile(&both).is_ok());
    }
}
