//! The EdgeRush config model: everything a data plane runs, in one provider-neutral form.
//! Ingress, Gateway API and policies all translate into it; it is what the control plane
//! streams, what a data plane compiles, and what the development harness reads from a file.
//!
//! A pure crate. The model derives `serde`'s traits and knows no format: YAML, the wire
//! encoding and whatever comes next belong to whoever reads or writes a file or a stream.
//!
//! **One spelling, nothing implied.** Whatever affects routing is written out, in a single
//! canonical form — no shorthand, and no defaults that choose behaviour. What is missing is
//! an error, not "everything".
//!
//! So far: listeners, with the TLS they terminate and what they tell upstreams of a client, routes with their rules, header filters and weighted backends, and
//! upstreams ([`Config`]), and their compilation ([`compile`]) into a router per listener
//! and what each rule does and leads to ([`Compiled`]); and what the development harness
//! reads from its file ([`HarnessFile`]); and what a pod of the rate-limiting service reads
//! from its file ([`ServiceFile`]); and how a data plane's memory limit is shared out
//! ([`memory`]).

mod access;
mod api_keys;
mod auth;
mod backends;
mod client_certificate;
mod compile;
mod config;
mod dns;
mod harness_file;
mod kubernetes;
mod limits;
pub mod memory;
mod route;
mod service_file;
mod tracing;
mod users;

pub use access::{AccessRefusal, AddressRanges, CompiledAccess, RuleAccess};
pub use api_keys::{ApiKeysError, Caller, CompiledApiKeys, MOST_API_KEYS};
pub use auth::{
    ApiKeyAuth, BasicAuth, Clash, CompiledAuth, CompiledExternal, CompiledMethod, EXTERNAL_TIMEOUT,
    ExternalAuth, ExternalGrpc, ExternalHttp, ExternalProtocol, ForwardBody, IssuerKeys, JwtAuth,
    JwtIssuer, LONGEST_EXTERNAL_PATH, MOST_EXTERNAL_HEADERS, MOST_FORWARDED_BODY, MOST_ISSUERS,
    RuleAuth, RuleMethod, external_problems, is_external_path, is_gateways_own, is_key_header,
    is_realm, set_aside_shared,
};
pub use backends::{Destination, UpstreamId, WeightedBackends};
pub use client_certificate::{
    CertificateName, ClientCertificateAuth, ClientName, CompiledClientCertificate,
    LONGEST_CLIENT_NAME, MOST_CERTIFICATE_NAMES, certificate_name_fault,
};
pub use compile::{
    BackendChanges, Compiled, CompiledDataPlane, CompiledForwarding, CompiledListener,
    CompiledMirror, CompiledProtection, CompiledRateLimitService, CompiledRateLimiting,
    CompiledRetry, CompiledRule, CompiledServiceTls, CompiledSynchronous, CompiledTimeouts,
    CompiledTls, CompiledUpstream, CompiledUpstreamTls, ConfigError, HashKey, KeySecret, L4,
    L4Route, MOST_ATTEMPTS, MOST_LIMITS, MOST_LISTENERS, MOST_REGEX_BYTES, MatchId, Matches,
    NamedCertificate, Object, Outcome, Place, PodsOf, PresentedCertificate, Problem, RuleId, Share,
    SharedListeners, SniRouter, Step, Timeout, asynchronous_most_burst, check, compile,
    compile_with_matches, health_check_problem, is_dns_name, is_host_name, is_spiffe_id, is_uri,
    session_persistence_problems,
};
pub use config::{
    AccessLog, Certificate, ClientValidation, ClientValidationMode, Config, ConsistentHash,
    DataPlane, Endpoints, Forwarding, HealthCheck, Http3, Keepalive, Listener, ListenerCertificate,
    ListenerProxyProtocol, LoadBalancer, PathParameters, Probe, Protection, ProtectionQueue,
    Protocol, ProxyProtocolVersion, RateLimitHealthCheck, RateLimitMode, RateLimitService,
    RateLimitServiceTls, RateLimitSynchronous, RateLimiting, RequestId, SessionPersistence,
    SharingHostname, SharingListener, SlowStart, StatedNames, Tls, Upstream, UpstreamProtocol,
    UpstreamTls, VerifiedName, WellKnownAuthorities, WhenUnreachable,
};
pub use dns::{DnsName, DnsNameError};
pub use edgerush_router::PatternSizes;
/// The authentication that establishes what a limit's key reads (07 §2).
pub use edgerush_rules::Method as AuthMethod;
pub use harness_file::{ApiKeysFile, CertificateFiles, HarnessFile, IssuerFile, UsersFile};
pub use kubernetes::{KubernetesService, ServiceName, ServiceNameError, ServicePort};
pub use limits::{
    Bucket, CompiledLimit, CompiledModel, Global, Limit, LimitMatch, Limits, Model, Rolling, Window,
};
pub use route::{
    Backend, BackendFilter, Compression, Cors, EncodedSlash, Filter, Forward, Fraction, GrpcMethod,
    Header, HeaderChanges, Hostname, Match, Mirror, PathChange, PathMatch, Query, Redirect, Retry,
    Route, Rule, RulePaths, Scheme, TcpRoute, Timeouts, TlsRoute, UdpRoute, UrlRewrite, ValueMatch,
    ValuePredicate, Wildcard,
};
pub use service_file::{
    STORE_MOST_MS, ServiceFile, ServiceKeys, ServicePod, ServicePodTls, ServiceStore,
};
pub use tracing::{CompiledTracing, Parents, Tracing};
pub use users::{
    CompiledUsers, Digest, FEWEST_ROUNDS, HashError, MOST_ROUNDS, MOST_USERS, PasswordHash,
    UsersError,
};
