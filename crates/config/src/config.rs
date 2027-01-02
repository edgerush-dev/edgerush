//! The whole of what a data plane is given to run.

use crate::{Route, TcpRoute, TlsRoute, UdpRoute};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::path::PathBuf;

/// A data plane's configuration. Filters are to come.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Where requests come in, by name. They have no order.
    #[cfg_attr(
        feature = "schema",
        schemars(extend("maxProperties" = crate::compile::MOST_LISTENERS))
    )]
    pub listeners: BTreeMap<String, Listener>,
    /// The routes, in order of precedence among otherwise equal matches.
    pub routes: Vec<Route>,
    /// The routes of `tcp` listeners.
    #[serde(default)]
    pub tcp_routes: Vec<TcpRoute>,
    /// The routes of `tls` listeners, in order of precedence among equally specific
    /// hostnames.
    #[serde(default)]
    pub tls_routes: Vec<TlsRoute>,
    /// The routes of `udp` listeners: at most one for each.
    #[serde(default)]
    pub udp_routes: Vec<UdpRoute>,
    /// The upstreams that backends refer to, by name. They have no order.
    pub upstreams: BTreeMap<String, Upstream>,
    /// The data plane's own settings; left out, each has its value.
    #[serde(default)]
    pub data_plane: DataPlane,
    /// How the data plane enforces the rate limits its rules are under
    /// ([06 §4](../../../docs/06-rate-limiting.md)); left out, it enforces none, though it
    /// checks them.
    #[serde(default)]
    pub rate_limiting: Option<RateLimiting>,
    /// How the data plane traces its requests
    /// ([08 §3](../../../docs/08-observability.md)); left out, it traces none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracing: Option<crate::Tracing>,
    /// The certificates, in PEM, of the authorities the control plane's own system trusts:
    /// those an upstream's TLS trusts where it says `well_known_authorities: system`
    /// (BackendTLSPolicy's `wellKnownCACertificates`), carried once for all of them, and
    /// only while one does.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub system_authorities: Vec<String>,
    /// The issuers of JSON Web Tokens that rules trust, by name
    /// ([03 §5](../../../docs/03-data-plane.md)), each with its keys: public material,
    /// carried in the config itself.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub issuers: BTreeMap<String, crate::JwtIssuer>,
    /// Which origins' pages may read the answers of the rules that name each, by name
    /// (CORS; [03 §5](../../../docs/03-data-plane.md)): written once, however many rules do.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub cors: BTreeMap<String, crate::Cors>,
    /// Lists of client addresses that rules allow or deny, by name
    /// ([03 §5](../../../docs/03-data-plane.md)): written once, however many rules name each.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub address_lists: BTreeMap<String, crate::AddressRanges>,
    /// The certificates listeners and upstreams name, by name: a resource of their own
    /// ([07 §1](../../../docs/07-config-and-dsl.md)), which reaches a data plane apart from
    /// the rest of its config and is never read with it, so that no file a config is read
    /// from can carry a key.
    #[serde(skip)]
    pub certificates: BTreeMap<String, Certificate>,
    /// The sets of API keys rules take, by name ([03 §5](../../../docs/03-data-plane.md)),
    /// each written as [`crate::CompiledApiKeys`] reads one, of keys' digests alone: a
    /// resource of its own, as certificates are, never written with the config.
    #[serde(skip)]
    pub api_keys: BTreeMap<String, String>,
    /// The sets of users rules take by basic authentication, by name
    /// ([03 §5](../../../docs/03-data-plane.md)), each written as htpasswd writes one, of
    /// SHA-crypt hashes: a resource of its own, as certificates are, never written with the
    /// config.
    #[serde(skip)]
    pub users: BTreeMap<String, String>,
    /// The rate-limiting engine's configuration, if rate limiting is on: a resource of its
    /// own as certificates are ([07 §2](../../../docs/07-config-and-dsl.md)), whose limits
    /// routes and route rules name.
    #[serde(skip)]
    pub limits: Option<crate::Limits>,
}

/// The whole data plane's own settings ([07 §1](../../../docs/07-config-and-dsl.md)):
/// bounds rather than behaviour, each with its value when left out. The control plane fills
/// them from the `DataPlane` resource; they reload with the rest of the config.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DataPlane {
    /// Milliseconds an endpoint that could not be connected to is set aside before a
    /// connect probe may bring it back ([03 §6](../../../docs/03-data-plane.md)); 5,000
    /// when left out.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub set_aside_ms: Option<u64>,
    /// Whether addresses discovered or resolved are sent to whatever they are, loopback,
    /// link-local, the pod's own and the gateway's other pods among them: experimental, for
    /// development, until a development profile takes it over
    /// ([03 §6](../../../docs/03-data-plane.md)). Off when left out.
    #[serde(default)]
    pub experimental_unrestricted_egress: Option<bool>,
    /// A Service that selects the data plane's own pods,
    /// `<service>.<namespace>.svc.<cluster domain>`: the data plane's zone is that of the
    /// endpoint at one of its own addresses in the Service's EndpointSlices, and an
    /// upstream's endpoints hinted for that zone are preferred
    /// ([03 §6](../../../docs/03-data-plane.md)). Left out, or until the data plane is
    /// found in them, no zone is preferred.
    #[serde(default)]
    pub own_service: Option<String>,
}

/// How the data plane enforces its rate limits: the mode, and what that mode needs.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RateLimiting {
    /// Which mode.
    pub mode: RateLimitMode,
    /// Bytes the rate limits' keys may take in memory on this data plane, which its process
    /// holds once for all its workers, worked out from what each key keeps: past it, keys are
    /// evicted, and start again full ([06 §8](../../../docs/06-rate-limiting.md)). Left out,
    /// the data plane works it out from its memory limit as it starts: a quarter of it, or
    /// what its workers could never use, less half again, whichever is more; 268,435,456
    /// (256 MiB) with no limit ([`crate::memory`]). A control plane states it where its
    /// DataPlane declares a memory limit, and leaves it to the data plane otherwise. Said
    /// or worked out, it is never more than leaves each worker its least storage and one
    /// connection within the memory limit: a cap past that is cut to it, and the start says
    /// so ([03 §9](../../../docs/03-data-plane.md)). Not for `off`, which keeps no keys.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub max_key_bytes: Option<u64>,
    /// The rate-limiting service, which `synchronous` and `asynchronous` need and no other
    /// mode takes.
    #[serde(default)]
    pub service: Option<RateLimitService>,
    /// How a request waits for its owner, which `synchronous` needs and no other mode
    /// takes.
    #[serde(default)]
    pub synchronous: Option<RateLimitSynchronous>,
    /// Experimental: whether a limit may be keyed by a request header,
    /// `key: 'headers["x-api-key"]'` — what the client says rather than what the gateway
    /// established — so that limits keyed by something besides the client can be tried
    /// ([07 §2](../../../docs/07-config-and-dsl.md)). Off when left out.
    #[serde(default)]
    pub experimental_header_keys: Option<bool>,
}

/// How a data plane enforces its rate limits ([06 §4](../../../docs/06-rate-limiting.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RateLimitMode {
    /// None enforced: the limits are checked as in any mode, and requests go on as if under
    /// none. What a data plane does with no `rate_limiting`.
    Off,
    /// Each process on what it sees alone, with no service: a client spread over several
    /// processes gets each one's limit.
    Local,
    /// The key's owner in the rate-limiting service decides every request.
    Synchronous,
    /// Each process decides from its copies of the keys and shares what it admitted through
    /// the rate-limiting service every cycle.
    Asynchronous,
}

/// How a request waits for its key's owner in the synchronous mode, and what decides it
/// when the owner does not answer ([06 §4](../../../docs/06-rate-limiting.md)). Every
/// field but `timeouts_before_reconnect` is required: how a data plane behaves when its
/// owners are out of reach is the operator's to say.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RateLimitSynchronous {
    /// Milliseconds a request waits for its owner's answer before `when_unreachable`
    /// decides it.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub timeout_ms: u64,
    /// What decides a request whose owner does not answer in time, or whose key no pod
    /// marked up is left to ask.
    pub when_unreachable: WhenUnreachable,
    /// Timeouts in a row on a worker's own connection to a pod, with no answer read on it
    /// between, after which that worker asks the pod on a new connection, still reading the
    /// old one a while for answers that come late; 2 when left out. It marks the pod down
    /// for no one.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub timeouts_before_reconnect: Option<u32>,
    /// How the data plane checks each pod, which alone marks a pod down or up.
    pub health_check: RateLimitHealthCheck,
}

/// What decides a request whose owner does not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum WhenUnreachable {
    /// It goes on, as under no limit.
    Allow,
    /// It is refused, 503 with `Retry-After: 1`: the service failed, not the client.
    Deny,
    /// The data plane's own buckets, as in the local mode, until the owner answers again.
    Local,
}

/// How a data plane checks each pod of the store, on a thread of each process's own and a
/// stream of its own, apart from its workers' requests: a check goes through the pod's task
/// that answers asks, counting nothing. Only the checks mark a pod down, and its keys go
/// through another member meanwhile, or, none left, to `when_unreachable`; a worker's
/// timeouts decide only its own requests.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RateLimitHealthCheck {
    /// Milliseconds from the end of one check of a pod to the start of the next; sooner after
    /// a miss, and when a worker's ask of the pod goes wrong (at most once each interval).
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub interval_ms: u64,
    /// Milliseconds a check waits for its answer before it is missed.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub timeout_ms: u64,
    /// Checks missed in a row that mark a pod down. A check refused — its stream broke and
    /// could not be opened again — marks it down at once, and one answered marks it up.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub misses: u32,
}

/// The rate-limiting service: where a data plane first finds its store, the secret keys are
/// hashed under, and in the asynchronous mode how often each process sends the owners what it
/// admitted and its levers, which the synchronous mode does not take.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RateLimitService {
    /// The addresses (`host:port`) a data plane first asks for the store's table, its seeds:
    /// any of the service's pods, or a name that reaches them. The pods themselves are reached
    /// at the addresses the table gives.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub addresses: Vec<String>,
    /// Milliseconds between the process's messages to the service; 10 when left out. Every
    /// limit's bucket holds at least two cycles of its rate, so a longer cycle asks for
    /// larger buckets: at 20 ms, a burst of 40 at `1000/s`. A bucket and two cycles' refill
    /// fit 65,535, what a key's cycle holds: at 10 ms, a burst of at most 63,521 at
    /// `100000/s`.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = 1, max = crate::compile::MOST_MILLISECONDS))
    )]
    pub cycle_ms: Option<u64>,
    /// Whether each cycle the process visits only the keys that need it — those its workers
    /// signal, and those with work outstanding — rather than every key it holds, so that
    /// quiet keys cost nothing between their uses. A key woken after cycles without a visit
    /// gets one share of its bucket refilled from the time gone by. Off, every cycle visits
    /// every key held, and a key is held for twice its refill time after its last request:
    /// under a limit refilling over an hour or a day, each cycle's work grows with every
    /// client seen in that time. On when left out, the faster.
    #[serde(default)]
    pub schedule_keys: Option<bool>,
    /// Mutual TLS to its pods ([06 §4](../../../docs/06-rate-limiting.md)); plain when left
    /// out, as the pods are then served.
    #[serde(default)]
    pub tls: Option<RateLimitServiceTls>,
    /// The secret keys are hashed under, as 32 hex digits: the same on every data plane, so
    /// that each sends a client's key to the pod that owns it, and kept from clients, so that
    /// none can choose a key to share another's count
    /// ([06 §4](../../../docs/06-rate-limiting.md)). Needed; never shown.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^[0-9a-fA-F]{32}$")))]
    pub key_secret: Option<String>,
}

/// Mutual TLS to the rate-limiting service's pods: whom to trust to vouch for them, which
/// workload they must be, and what the data plane shows them
/// ([06 §4](../../../docs/06-rate-limiting.md)).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RateLimitServiceTls {
    /// The certificates, in PEM, of the authorities trusted to vouch for each pod as the
    /// host of its address.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub authorities: Vec<String>,
    /// The SPIFFE ID the pods' certificates carry (`spiffe://…`), which they share: a pod
    /// whose certificate carries another is refused.
    pub pod_id: String,
    /// The name of the certificate the data plane shows the pods, among `certificates`: one
    /// carrying the SPIFFE ID the pods are given as the data plane's, which lets it exchange
    /// or decide and no more.
    pub certificate: String,
}

/// A place where requests come in, at an address of its own. Listeners in Gateway API's
/// sense that share one's port, told apart by hostname, are its TLS's `shared_by`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Listener {
    /// The address to listen on; `[::]:8080` is every address, IPv4 included. No two
    /// listeners have the same one, but for a `udp` listener beside one over TCP: their
    /// sockets are apart.
    pub address: SocketAddr,
    /// What is spoken there.
    pub protocol: Protocol,
    /// What an `https` listener presents, which it must have; no other may.
    #[serde(default)]
    pub tls: Option<Tls>,
    /// HTTP/3 as well, on the same port over UDP: for an `https` listener only.
    #[serde(default)]
    pub http3: Option<Http3>,
    /// How long, in seconds, a `tcp` or `tls` listener's tunnel may carry nothing either
    /// way before both its ends are closed (17 in the docs). An hour unless said otherwise,
    /// as HAProxy's `timeout tunnel` is set in practice: what a tunnel carries (a database's
    /// connection, a long poll) can be quiet for long. For those listeners only, and an
    /// `https` one that passes connections through.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = 1, max = crate::compile::MOST_SECONDS))
    )]
    pub tunnel_idle_seconds: Option<u64>,
    /// How long, in seconds, a `udp` listener's session may carry nothing either way before
    /// it is ended (24 in the docs): 60 unless said otherwise, as Envoy's UDP proxy has it.
    /// UDP has no close, so this is how every session ends that is not refused, drained,
    /// ended on its answers (`session_answers`) or, never answered, ended for a new client
    /// there is no room for. For those listeners only.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = 1, max = crate::compile::MOST_SECONDS))
    )]
    pub session_idle_seconds: Option<u64>,
    /// How many answers a `udp` listener's session expects for each datagram its client
    /// sends (24 in the docs), as NGINX's `proxy_responses`: 1 for DNS. Once the answers read
    /// from its endpoint are that many for each datagram that went to it, the session ends
    /// and lets go of its local port, rather than at its idle bound, which still ends one
    /// whose answers do not all come. Unless said, a session ends when idle alone. For
    /// those listeners only.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub session_answers: Option<u32>,
    /// What an `http` or `https` listener, which must have it, tells its upstreams of a
    /// request's client; no other may.
    #[serde(default)]
    pub forwarding: Option<Forwarding>,
    /// Whether an `http` or `https` listener, which must say, gives each request an ID of
    /// its own; no other may.
    #[serde(default)]
    pub request_id: Option<RequestId>,
    /// Whether an `http` or `https` listener tells its upstreams of the certificate each
    /// request's client showed, in `X-Forwarded-Client-Cert` as Envoy writes it (03 §3 in
    /// the docs): the header is always the gateway's, the certificate's where it verified
    /// against the listener's client validation and none otherwise, in place of any the
    /// request came with, whoever sent it. Off unless said; no other listener may.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forward_client_certificate: bool,
    /// What an `http` or `https` listener makes of the parameters on a request path's
    /// segments, the `;…` of `/cart;x=1` (03 §11 in the docs). `match` unless said: they are
    /// part of their segment. `ignore` is for a listener whose upstreams all set them aside
    /// (Tomcat, Jetty, Spring). No other listener may say.
    #[serde(default, skip_serializing_if = "PathParameters::is_match")]
    pub path_parameters: PathParameters,
    /// Whether every connection starts with a PROXY protocol header, and whose to believe
    /// (20 in the docs). Every listener over TCP states it, `off` included: it decides who a
    /// connection is taken to come from. A `udp` listener reads none, and states none.
    #[serde(default)]
    pub proxy_protocol: Option<ListenerProxyProtocol>,
    /// Where a record of each of its requests, or each of its connections for a `tcp` or
    /// `tls` listener and each of its sessions for a `udp` one, is written (08 §2, 21 in the docs). Left out, nothing is logged.
    #[serde(default)]
    pub access_log: Option<AccessLog>,
}

/// A listener's PROXY protocol ([20 §2](../../../docs/20-proxy-protocol.md)).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ListenerProxyProtocol {
    /// No header is read: a connection's first bytes are its protocol's.
    Off,
    /// Every connection must start with a header, v1 or v2. Its addresses are believed
    /// when the connection comes from these ranges (`10.0.0.0/16`, `192.0.2.1/32` for one;
    /// written as `trusted_proxies` are), the load balancer's; from anywhere else, the
    /// header is read and dropped, and whoever connected is the client.
    Senders(
        #[cfg_attr(feature = "schema", schemars(length(min = 1, max = edgerush_filters::forwarding::MOST_ENTRIES)))]
         Vec<String>,
    ),
}

/// The PROXY protocol version an upstream is sent ([20 §4](../../../docs/20-proxy-protocol.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocolVersion {
    /// The text line.
    V1,
    /// The binary header.
    V2,
}

/// What an HTTP listener makes of the parameters on a path's segments (03 §11 in the docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PathParameters {
    /// Part of their segment, matched as written and forwarded: `/cart;x` is not `/cart`,
    /// and a rule for `/cart` does not take it.
    #[default]
    Match,
    /// Set aside for everything that decides: a request is routed, and its rate limits
    /// matched, on its path without them, each taken off its own segment
    /// (`/admin;x=1/users;y` is `/admin/users`), so a rule for `/admin` takes `/admin;x`
    /// as the upstream will read it. The path goes upstream with them. A rule that
    /// replaces a prefix sends on the parameters of the segments after it.
    Ignore,
}

impl PathParameters {
    /// Whether this is [`PathParameters::Match`], which a listener need not say.
    #[must_use]
    pub fn is_match(&self) -> bool {
        *self == Self::Match
    }
}

/// What an HTTP listener does with `X-Request-ID` (08 §3 in the docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RequestId {
    /// Every request gets an ID the gateway makes, in place of any it came with, whoever
    /// sent it; the answer tells the client the same ID, in place of any the upstream gave.
    Generate,
    /// The header is left as it is, both ways: a proxy in front can give the ID.
    Pass,
}

/// Where a listener's access log goes ([08 §2](../../../docs/08-observability.md)): one JSON
/// line a record.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AccessLog {
    /// The process's standard output, which a container runtime collects; the process's own
    /// messages go to standard error.
    Stdout,
    /// A file, appended to; listeners that name the same path share it. A relative path is
    /// taken from the process's working directory. SIGUSR1 has it opened again, for
    /// rotation.
    File(PathBuf),
}

/// What an HTTP listener tells its upstreams of a request's client (03 §11 in the docs):
/// who it trusts to say who their clients are, and which headers only they may send. Both
/// are always written out, an empty list included, since both decide who a request is
/// taken to come from.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Forwarding {
    /// The proxies whose `X-Forwarded-For` is believed, as ranges of their addresses:
    /// `10.0.4.0/24`, `192.0.2.1/32` for one. Empty, no one's is. Each is written one
    /// way: no bits set past its prefix, and an IPv4 range not as IPv6. List the proxies
    /// alone: whatever connects from a range listed can name any client, and the client it
    /// names is what upstreams are told, what logs record and what per-client rate limits
    /// count, so a range wider than the proxies lets anything inside it take a fresh limit
    /// with each request.
    #[cfg_attr(feature = "schema", schemars(length(max = edgerush_filters::forwarding::MOST_ENTRIES)))]
    pub trusted_proxies: Vec<String>,
    /// Headers taken off a request that did not come from a trusted proxy: names, or the
    /// front of one followed by `*` (`X-Forwarded-*`), matched whatever their case. The
    /// control plane's default is `Forwarded`, `X-Real-IP` and `X-Forwarded-*`. One that
    /// takes in a header the gateway reads itself (`Host`, `Con*`) is refused.
    #[cfg_attr(feature = "schema", schemars(length(max = edgerush_filters::forwarding::MOST_ENTRIES)))]
    pub trusted_only_headers: Vec<String>,
}

/// An `https` listener's HTTP/3 (16 in the docs): the same routes and TLS, over QUIC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Http3 {
    /// How long, in seconds, a client told over TCP that the listener serves HTTP/3 may
    /// remember it (the `ma` of `Alt-Svc`, RFC 7838 §3.1). A day unless said otherwise, as
    /// Envoy advertises it.
    #[serde(default = "Http3::day")]
    pub alt_svc_max_age: u32,
    /// Whether every client is to prove its address with a Retry before its handshake
    /// (RFC 9000 §8.1.2), as NGINX's `quic_retry` and HAProxy's `quic-force-retry` ask.
    /// Otherwise only past a threshold of handshakes under way, since a Retry costs a round
    /// trip. Off unless said.
    #[serde(default)]
    pub force_retry: bool,
}

impl Http3 {
    const fn day() -> u32 {
        86_400
    }
}

/// What a listener speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// HTTP/1.1 and HTTP/2 without TLS.
    Http,
    /// HTTP/1.1 and HTTP/2 over TLS, told apart by ALPN.
    Https,
    /// Bytes, as they come, to the listener's one TCP route (17 in the docs).
    Tcp,
    /// TLS read as far as its ClientHello and no further, to the TLS route whose
    /// hostnames cover the name the client asks for (SNI).
    Tls,
    /// Datagrams, as they come, to the listener's one UDP route, a session for each
    /// client (24 in the docs).
    Udp,
}

/// The TLS a listener terminates.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Tls {
    /// The certificates it can present. A client is given the one that answers for the
    /// name it asked for (SNI): by the names it carries, or by the names stated for it
    /// alone; a client that asked for a name none answers for is refused in the handshake
    /// with an `unrecognized_name` alert. No certificate twice. None at all, and every
    /// client is refused so, as NGINX's `ssl_reject_handshake`: a translated listener
    /// waits so for its first Ingress with TLS.
    pub certificates: Vec<ListenerCertificate>,
    /// The certificate for a client that asks for no name (no SNI): one of
    /// `certificates`, or `none` to refuse such a client in the handshake. Said on every
    /// listener with TLS, so that which one is never left to their order. It holds for the
    /// listener's HTTP/3 socket too.
    pub without_sni: String,
    /// Host names refused in the handshake with an `unrecognized_name` alert before any
    /// certificate is looked at: translated, those an Ingress serves without TLS, so that
    /// another's wildcard never answers for them over HTTPS when that Ingress's own route
    /// is not there to take them.
    #[serde(default)]
    pub refused: Vec<String>,
    /// Clients must show a certificate these authorities vouch for (mTLS); none, and any
    /// client is served.
    #[serde(default)]
    pub client_validation: Option<ClientValidation>,
    /// The listeners, in Gateway API's sense, that share this one's port, each by its
    /// hostnames: a request on a connection made for one of them that is for another's
    /// host is answered 421 Misdirected Request (03 §3 in the docs). Which one a name is
    /// for is the most specific hostname covering it, the client's SNI for the connection
    /// and the request's host for the request; a client that asks for no name is the
    /// catch-all's, `*`'s. None or one, and nothing is checked, unless one passes its
    /// connections through: then a connection whose SNI is for that one is carried, not
    /// handshaken.
    #[serde(default)]
    pub shared_by: Vec<SharingListener>,
}

/// One of the listeners sharing an `https` listener's port.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SharingListener {
    /// Its hostnames, none of them another's: Gateway API's listener has one, or `*`
    /// for none; the hosts an Ingress serves over TLS there are one listener together.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub hostnames: Vec<SharingHostname>,
    /// Whether it passes its connections through (Gateway API's TLS listener in
    /// `Passthrough` mode): one whose SNI is for it is carried by the `tls_routes` that
    /// name this listener, not handshaken (17 §2 in the docs), and none covering it closes
    /// it. Not said, it is served here.
    #[serde(default)]
    pub passes_through: bool,
}

/// A hostname of a listener sharing a port.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SharingHostname {
    /// An exact name, a wildcard (`*.example.com`), or `*`, the catch-all.
    pub name: String,
    /// What the `*` of a wildcard name stands for, as a route's hostname says it.
    /// Required for a wildcard name; without meaning, and ignored, for any other.
    #[serde(default)]
    pub wildcard: Option<crate::Wildcard>,
}

/// A certificate a listener presents, by its name: for every DNS name it carries, or for
/// the names stated for it alone.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum ListenerCertificate {
    /// Its name: it answers for every DNS name in its subject alternative names.
    Carried(String),
    /// Its name, and the only names it answers for, whatever else it carries: a
    /// translated Ingress's certificate answers for the hosts that Ingress lists and no
    /// other, so one team's certificate never answers for another team's host.
    Stated(StatedNames),
}

impl ListenerCertificate {
    /// The certificate's name, among the config's.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Carried(name) => name,
            Self::Stated(stated) => &stated.certificate,
        }
    }

    /// The names stated for it, if any are.
    #[must_use]
    pub fn stated(&self) -> Option<&[String]> {
        match self {
            Self::Carried(_) => None,
            Self::Stated(stated) => Some(&stated.names),
        }
    }
}

/// A certificate and the names it answers for.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct StatedNames {
    /// The certificate's name, among the config's.
    pub certificate: String,
    /// Host names, or `*.` and a host name for every name one label longer, as a
    /// certificate's own wildcard stands for one whole label; or `*`, the least specific,
    /// for every name no other certificate of the listener answers for (Gateway API's
    /// HTTPS listener of no hostname).
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub names: Vec<String>,
}

/// Whom a listener trusts to vouch for its clients (Gateway API's frontend validation), and
/// what becomes of a client they do not vouch for.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ClientValidation {
    /// The certificates, in PEM, of the authorities trusted.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub authorities: Vec<String>,
    /// Whether a client the authorities do not vouch for is refused, as unsaid.
    #[serde(default)]
    pub mode: ClientValidationMode,
}

/// What becomes of a client that shows no certificate the authorities vouch for, by Gateway
/// API's names for the frontend validation's modes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ClientValidationMode {
    /// Refused in the handshake.
    #[default]
    AllowValidOnly,
    /// Asked for a certificate, and let through whether it shows one or not, and whether
    /// the authorities vouch for it or not: authorizing clients is left to the backends.
    AllowInsecureFallback,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Taken apart, so that a field added is printed, or left out, as said here.
        let Self {
            listeners,
            routes,
            tcp_routes,
            tls_routes,
            udp_routes,
            upstreams,
            data_plane,
            rate_limiting,
            tracing,
            system_authorities,
            issuers,
            cors,
            address_lists,
            certificates,
            api_keys,
            users,
            limits,
        } = self;
        // Whatever prints a config — an error, a log — must not print a secret: of a set
        // of API keys or of users, its name alone, as a hash can be attacked offline.
        let names = |sets: &BTreeMap<String, String>| sets.keys().cloned().collect::<Vec<_>>();
        f.debug_struct("Config")
            .field("listeners", listeners)
            .field("routes", routes)
            .field("tcp_routes", tcp_routes)
            .field("tls_routes", tls_routes)
            .field("udp_routes", udp_routes)
            .field("upstreams", upstreams)
            .field("data_plane", data_plane)
            .field("rate_limiting", rate_limiting)
            .field("tracing", tracing)
            .field("system_authorities", system_authorities)
            .field("issuers", issuers)
            .field("cors", cors)
            .field("address_lists", address_lists)
            .field("certificates", certificates)
            .field("api_keys", &names(api_keys))
            .field("users", &names(users))
            .field("limits", limits)
            .finish()
    }
}

/// A certificate and its private key, in PEM, as they came: reading them is the data
/// plane's, which refuses a config whose certificates it cannot use. Not read from a
/// config file ([`Config::certificates`]).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Certificate {
    /// The certificate first, then the intermediates that lead from it towards a root.
    pub chain: String,
    /// Its private key.
    pub key: String,
}

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Whatever prints a config — an error, a log — must not print a secret.
        f.debug_struct("Certificate")
            .field("chain", &self.chain)
            .field("key", &"(not shown)")
            .finish()
    }
}

/// A set of endpoints that serve the same thing.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    /// Where its endpoints come from.
    pub endpoints: Endpoints,
    /// What its endpoints are spoken to in, whatever the client spoke. An upstream of TCP
    /// and TLS routes is sent their bytes as they come: neither `http2` nor `tls`. One of
    /// UDP routes is `udp`, and no other route's.
    #[serde(default)]
    pub protocol: UpstreamProtocol,
    /// TLS to its endpoints; none is plain TCP.
    #[serde(default)]
    pub tls: Option<UpstreamTls>,
    /// HTTP/2 PINGs to find a dead connection before a request does; none is no PINGs. For
    /// an upstream spoken to in HTTP/2 only.
    #[serde(default)]
    pub keepalive: Option<Keepalive>,
    /// Probes of each endpoint, which keep one that fails them out of load balancing;
    /// none is every endpoint taken as healthy.
    #[serde(default)]
    pub health_check: Option<HealthCheck>,
    /// Which endpoint takes each exchange. Always stated: it chooses behaviour.
    pub load_balancer: LoadBalancer,
    /// A new or recovered endpoint's ramp to its full share; none is every endpoint at its
    /// full share from the start.
    #[serde(default)]
    pub slow_start: Option<SlowStart>,
    /// A PROXY protocol header ahead of each tunnel's bytes, telling the backend who the
    /// client is; none is no header. For an upstream of TCP and TLS routes only: an HTTP
    /// route's connections carry many clients' requests, and a UDP route sends none.
    #[serde(default)]
    pub proxy_protocol: Option<ProxyProtocolVersion>,
    /// A bound on each endpoint's requests in flight from this data plane
    /// ([25](../../../docs/25-backend-protection.md)); none is no bound. For an upstream of
    /// HTTP routes only: it counts requests, which TCP, TLS and UDP routes do not have.
    #[serde(default)]
    pub protection: Option<Protection>,
    /// Each client kept on the endpoint its first request went to
    /// ([03 §6](../../../docs/03-data-plane.md)); none is each request balanced afresh. For
    /// an upstream of HTTP routes only: a cookie says which endpoint, which TCP, TLS and UDP
    /// routes do not have.
    #[serde(default)]
    pub session_persistence: Option<SessionPersistence>,
    /// Requests of one key sent to one endpoint, whichever data plane they come by
    /// ([03 §6](../../../docs/03-data-plane.md)); none is `load_balancer` alone, which also
    /// takes a request without the key. Not beside `slow_start`, which thins out a random
    /// draw. For an upstream of HTTP routes only: the key is read from a request, which TCP,
    /// TLS and UDP routes do not have.
    #[serde(default)]
    pub consistent_hash: Option<ConsistentHash>,
}

/// What of a request chooses its endpoint by a consistent hash
/// ([03 §6](../../../docs/03-data-plane.md)): requests in which it is the same go to the same
/// endpoint while that serves with room. A header or a query parameter is read as the
/// endpoint is sent it, after the rule's changes; one absent or empty is no key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ConsistentHash {
    /// The value of the header of this name: of several fields, all of them, as one list.
    Header(
        #[cfg_attr(
            feature = "schema",
            schemars(regex(pattern = "^[!#$%&'*+.^_`|~0-9A-Za-z-]+$"))
        )]
        String,
    ),
    /// The value of the query parameter of this name, both decoded: of several, the first.
    QueryParameter(#[cfg_attr(feature = "schema", schemars(length(min = 1)))] String),
    /// The client's address, as the listener's `forwarding` works it out.
    Client,
}

/// Session persistence ([03 §6](../../../docs/03-data-plane.md)): an answer to a client not
/// yet kept on an endpoint gives it a cookie that names the one that answered, and a request
/// that brings the cookie back goes there while that endpoint serves with room. The cookie
/// is always `HttpOnly` and `SameSite=Lax`, and `Secure` where its client came by HTTPS.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SessionPersistence {
    /// The cookie's name: a token, as RFC 6265 has a cookie's.
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = "^[!#$%&'*+.^_`|~0-9A-Za-z-]+$"))
    )]
    pub cookie: String,
    /// The path the cookie is for, and every path under it: `/` for the whole host. Stated,
    /// since a client asking outside it is not kept.
    #[cfg_attr(feature = "schema", schemars(regex(pattern = "^/[!-:<-~]*$")))]
    pub path: String,
    /// Seconds a client keeps the cookie, counted from when it was given; none is until the
    /// client's session ends, as its browser has it.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(range(max = crate::compile::MOST_SECONDS)))]
    pub max_age_seconds: Option<NonZeroU64>,
}

/// Backend protection ([25](../../../docs/25-backend-protection.md)): what each of an
/// upstream's endpoints may have in flight from this data plane, every worker's requests
/// together. Each data plane counts its own; nothing is shared between data planes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Protection {
    /// Requests in flight to one endpoint past which it takes no more until one ends. The
    /// endpoints of a Kubernetes Service are counted by pod, every upstream of the
    /// Service's ports sharing a pod's count; any other endpoint by its address and port.
    pub max_in_flight: NonZeroU32,
    /// Where a request waits while every endpoint it may go to is full; none refuses it at
    /// once. A Kubernetes Service has one queue, every upstream of its ports waiting in it;
    /// any other upstream a queue of its own.
    #[serde(default)]
    pub queue: Option<ProtectionQueue>,
}

/// A full backend's queue ([25 §5](../../../docs/25-backend-protection.md)): first come,
/// first served, a slot given back calling the request that has waited longest to pick
/// again. Both bounds are stated: how long a request may be held, and how many, is the
/// operator's to say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ProtectionQueue {
    /// Requests that may wait at once, counted against the queue as every upstream that
    /// shares it fills it. A request that finds it full is refused, before any rate limit
    /// is charged.
    pub size: NonZeroU32,
    /// Milliseconds a request may wait before it is refused. Its route's own request
    /// timeout counts the wait as well, and ends it first if it comes first.
    pub timeout_ms: NonZeroU64,
}

/// Where an upstream's endpoints come from, one way and stated
/// ([03 §6](../../../docs/03-data-plane.md)).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Endpoints {
    /// Addresses, not names, each once. None is allowed, and means there is nothing to
    /// send a request to — a state a running system passes through, not a mistake.
    Listed(#[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] Vec<SocketAddr>),
    /// A Kubernetes Service's endpoints, followed through its EndpointSlices:
    /// `<service>.<namespace>.svc.<cluster domain>:<port>`, the port named, or a number for
    /// the Service's only, unnamed port. A data plane follows them from the API server of
    /// the cluster it is in, and refuses it outside one.
    Kubernetes(String),
    /// What a name resolves to, each address on the port given: `<name>:<port>`, looked
    /// up as an absolute name, again as each answer's time to live runs out. A Service's
    /// own name, so that kube-proxy or a mesh chooses the pod, or a headless Service's,
    /// whose answer is its pods. Of a Service's name's addresses, where they are of both
    /// families, only those of the data plane's own are used; of any other name's, all.
    Dns(String),
}

/// How an upstream's endpoint is chosen for an exchange ([03 §6](../../../docs/03-data-plane.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum LoadBalancer {
    /// Two different endpoints drawn at random, and the one with fewer exchanges in flight:
    /// the power of two choices. Steers away from an endpoint that stalls.
    P2c,
    /// Each endpoint in turn.
    RoundRobin,
}

/// Slow start ([03 §6](../../../docs/03-data-plane.md)): an endpoint added to an upstream
/// that keeps an endpoint it had, or passing its checks again after failing them, takes a
/// share rising linearly from a tenth of a full one to all of it over the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SlowStart {
    /// How long the ramp takes, in milliseconds.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub window_ms: u64,
}

/// An active check of an upstream's endpoints. Everything is stated: how often, how long a
/// probe may take, and how many results in a row change an endpoint's state (HAProxy's
/// `rise` and `fall`; Envoy's thresholds).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct HealthCheck {
    /// Seconds between probes of an endpoint.
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = 1, max = crate::compile::MOST_SECONDS))
    )]
    pub interval_seconds: u64,
    /// Seconds a probe may take, connection and handshake included; no more than the
    /// interval.
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = 1, max = crate::compile::MOST_SECONDS))
    )]
    pub timeout_seconds: u64,
    /// Passes in a row that make an unhealthy endpoint healthy.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub healthy_threshold: u32,
    /// Failures in a row that make a healthy endpoint unhealthy.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub unhealthy_threshold: u32,
    /// The port of each endpoint its probes go to, at its own address, in place of the one
    /// its traffic does; none is the traffic's. A probe of a port of its own is in the clear,
    /// whatever `tls` the upstream has, a `GET` in HTTP/1.1, and has no PROXY protocol header
    /// ahead of it. It may be stated for an upstream of any route: what it finds is of the
    /// endpoint, not of how its traffic is spoken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<NonZeroU16>,
    /// What a probe asks.
    pub probe: Probe,
}

/// What a health check asks an endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Probe {
    /// `GET` this path, in the upstream's protocol: a 2xx answer passes. Not for an upstream
    /// of TLS routes, whose endpoints speak TLS to the client, not to the data plane, but on
    /// a `port` of its own.
    Http {
        /// The path asked for, and its query, if any: visible ASCII, no `#`.
        #[cfg_attr(feature = "schema", schemars(regex(pattern = "^/[!-\"$-~]*$")))]
        path: String,
    },
    /// gRPC's `grpc.health.v1.Health/Check` for this service (empty for the server as a
    /// whole): `SERVING` passes, anything else fails. For an upstream spoken to in HTTP/2, or
    /// on a `port` of its own.
    Grpc {
        /// The service asked about.
        service: String,
    },
    /// A connection made, and its handshake finished where the upstream has `tls`: nothing
    /// is asked (20 in the docs). A plain one is closed so that, as a rule, the backend
    /// never sees it.
    Tcp,
}

/// PINGs on an HTTP/2 upstream's idle-looking connections, as gRPC's keepalive has them.
/// A gRPC server takes a PING more often than every five minutes as abuse, and says so
/// with GOAWAY(ENHANCE_YOUR_CALM), so nothing shorter is allowed unless the backend is
/// said to take it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Keepalive {
    /// Seconds between PINGs: at least 300 unless `backend_allows_short_intervals` is said.
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = 1, max = crate::compile::MOST_SECONDS))
    )]
    pub interval_seconds: u64,
    /// Seconds a PING's answer is waited for before the connection is taken for dead.
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = 1, max = crate::compile::MOST_SECONDS))
    )]
    pub timeout_seconds: u64,
    /// Whether to PING a connection with no call on it too; gRPC asks this be chosen on
    /// purpose.
    pub without_calls: bool,
    /// That the backend takes PINGs more often than every five minutes.
    #[serde(default)]
    pub backend_allows_short_intervals: bool,
}

/// TLS to an upstream's endpoints: whom they are expected to be, and whom to trust to say
/// so (Gateway API's BackendTLSPolicy: a hostname, subject alternative names and CA
/// certificates).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UpstreamTls {
    /// The name asked for (SNI), and the one an endpoint's certificate must carry unless
    /// `verified_names` says others: a host name, not an address, and with no wildcard or
    /// port.
    pub server_name: String,
    /// The names an endpoint's certificate is checked for in place of `server_name`, which
    /// is then asked for alone: one of them among its subject alternative names, as
    /// BackendTLSPolicy's `subjectAltNames` has it. None, and `server_name` is checked.
    #[serde(default)]
    pub verified_names: Vec<VerifiedName>,
    /// The certificates, in PEM, of the authorities trusted to vouch for it, unless
    /// `well_known_authorities` names those trusted: one of the two, never both.
    #[serde(default)]
    pub authorities: Vec<String>,
    /// The authorities trusted to vouch for it, by a well-known name, in place of
    /// `authorities`.
    #[serde(default)]
    pub well_known_authorities: Option<WellKnownAuthorities>,
    /// The name of the certificate the data plane shows an endpoint that asks who it is
    /// (mTLS); none, and it shows nothing.
    #[serde(default)]
    pub client_certificate: Option<String>,
    /// How long, in seconds, after a full handshake to an endpoint the data plane may
    /// resume it (03 in the docs): the tickets that handshake brought, and those renewed
    /// from them, are used until then, and the endpoint's certificate is not checked again
    /// while they are. 0 never resumes: every connection is a full handshake. Unless said,
    /// no bound of the data plane's own, only the endpoint's and the TLS library's (7 days
    /// over TLS 1.3, 2 hours over TLS 1.2).
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = 0, max = crate::compile::MOST_SECONDS))
    )]
    pub resume_for_seconds: Option<u64>,
}

/// A name an upstream's endpoint must carry among its certificate's subject alternative
/// names.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum VerifiedName {
    /// A DNS name: a host name, which a certificate's own wildcard of a whole leftmost
    /// label matches, as RFC 6125 has it; or a wildcard name (`*.example.com`), which only
    /// that same wildcard matches. Letters' case does not count.
    Dns(String),
    /// A URI, such as a SPIFFE ID, matched exactly.
    Uri(String),
}

/// Authorities an upstream's TLS may trust by a well-known name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum WellKnownAuthorities {
    /// Those the control plane's own system trusts: the config's `system_authorities`.
    System,
}

/// What an upstream is spoken to in. Unsaid, it is HTTP/1.1, as for a Kubernetes Service
/// port that names no application protocol.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProtocol {
    /// HTTP/1.1, a request at a time on each connection.
    #[default]
    Http1,
    /// HTTP/2, many requests at once on each connection. Without TLS, by prior knowledge
    /// (RFC 9113 §3.3): the upstream is expected to speak it from the first byte.
    Http2,
    /// Datagrams as they come, for UDP routes alone (24 in the docs): a Kubernetes
    /// Service's port is the one of its name over UDP. No TLS, probe or PROXY protocol.
    Udp,
}
