//! What the data plane counts, and how a scrape reads it.
//!
//! Series belong to the data plane, not to a config snapshot, so a reload never resets a
//! counter. A listener's series are found by the position of its socket. An upstream's are
//! found by a **slot** that its name is given when a config that has it first arrives: a
//! request carries the slot, a plain number, across the wait for its upstream, and
//! counting is a load and an add — no lock, no reference count, no name. Slots are never
//! handed back, and there are [`UPSTREAM_SLOTS`] of them; upstreams beyond that are
//! counted together in one series, as docs/08 wants of anything that a config can make
//! arbitrarily many of. A rate limit's are found the same way, by a slot of its name, of
//! [`LIMIT_SLOTS`].

use crate::api_key::ApiKeyRefusal;
use crate::basic::BasicRefusal;
use crate::client_name::CertificateRefusal;
use crate::downstream::h1::codec::RequestError;
use crate::forwarding::Cut;
use crate::grpc::status::{Code, NAMES};
use crate::hashing::Hashed;
use crate::ratelimit::Usage;
use crate::request::Rejection;
use edgerush_config::AccessRefusal;
use edgerush_filters::compression::Coding;
use edgerush_jwt::Refusal;
use edgerush_telemetry::{Counter, Exposition, Gauge, Histogram, Kind, Sharded};
use http::{HeaderValue, StatusCode};
use std::cell::Cell;
use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

/// How many upstream names get series of their own over the life of a data plane.
pub(crate) const UPSTREAM_SLOTS: usize = 4096;

/// How many rate limits' names get series of their own over the life of a data plane.
pub(crate) const LIMIT_SLOTS: usize = 1024;

/// The slot of the series that upstreams beyond [`UPSTREAM_SLOTS`] share, and the name it
/// is shown under; the same for limits beyond [`LIMIT_SLOTS`].
const OVERFLOW_SLOT: usize = 0;
const OVERFLOW_NAME: &str = "_overflow";

/// Upper bounds of the time to the response head, in nanoseconds: half a millisecond to
/// ten seconds.
const HEAD_TIME_BOUNDS: [u64; 14] = [
    500_000,
    1_000_000,
    2_500_000,
    5_000_000,
    10_000_000,
    25_000_000,
    50_000_000,
    100_000_000,
    250_000_000,
    500_000_000,
    1_000_000_000,
    2_500_000_000,
    5_000_000_000,
    10_000_000_000,
];

const CLASSES: [&str; 5] = ["1xx", "2xx", "3xx", "4xx", "5xx"];

/// Why an access-log record was dropped ([21 §4](../../docs/21-access-logs.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogsDropped {
    /// A worker had no batch free to write it into: the logger was behind.
    Behind,
    /// The logger could not write it.
    Unwritten,
}

impl LogsDropped {
    /// The name this reason is counted under.
    fn name(self) -> &'static str {
        match self {
            Self::Behind => "behind",
            Self::Unwritten => "unwritten",
        }
    }

    /// Every one of them, for a scrape that shows a series whether it has happened or not.
    pub(crate) const ALL: [Self; 2] = [Self::Behind, Self::Unwritten];
}

/// Why a sampled request's span never reached the collector
/// ([08 §3](../../docs/08-observability.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpansDropped {
    /// The worker's batch was full: the collector takes them slower than they are made.
    Behind,
    /// The worker's storage could not pay to hold it.
    NoRoom,
    /// The export it was in failed: the collector out of reach, too slow, or refusing.
    Failed,
    /// The collector took the export and rejected it.
    Rejected,
    /// The running config traces no longer.
    NoCollector,
}

impl SpansDropped {
    /// The name this reason is counted under.
    fn name(self) -> &'static str {
        match self {
            Self::Behind => "behind",
            Self::NoRoom => "no_room",
            Self::Failed => "failed",
            Self::Rejected => "rejected",
            Self::NoCollector => "no_collector",
        }
    }

    /// Every one of them, for a scrape that shows a series whether it has happened or not.
    const ALL: [Self; 5] = [
        Self::Behind,
        Self::NoRoom,
        Self::Failed,
        Self::Rejected,
        Self::NoCollector,
    ];
}

/// Why an exchange by EdgeRush's own path ended without an answer.
///
/// A fixed list, and what a counter is labelled with is a name from it: an upstream
/// cannot invent a new series by failing in a new way, and no error text or address ever
/// reaches a label ([13 §7](../../docs/13-http1-upstream.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stopped {
    /// What the upstream said could not be read.
    Codec,
    /// The connection itself failed.
    Io,
    /// The request's own body could not be read.
    RequestBody,
    /// The upstream went away without answering.
    Closed,
    /// The upstream said something before it was asked anything.
    Unsolicited,
    /// More interim answers, or longer ones, than an exchange will wait through.
    Interim,
    /// No final head within the time an exchange has for one.
    TooSlow,
    /// Whatever was being waited for stopped happening for long enough.
    Idle,
    /// The worker could not pay for storage the exchange needed.
    Exhausted,
}

impl Stopped {
    /// The name this reason is counted under.
    fn name(self) -> &'static str {
        match self {
            Self::Codec => "codec",
            Self::Io => "io",
            Self::RequestBody => "request_body",
            Self::Closed => "closed",
            Self::Unsolicited => "unsolicited",
            Self::Interim => "interim",
            Self::TooSlow => "too_slow",
            Self::Idle => "idle",
            Self::Exhausted => "exhausted",
        }
    }

    /// Every one of them, for a scrape that shows a series whether it has happened or not.
    const ALL: [Self; 9] = [
        Self::Codec,
        Self::Io,
        Self::RequestBody,
        Self::Closed,
        Self::Unsolicited,
        Self::Interim,
        Self::TooSlow,
        Self::Idle,
        Self::Exhausted,
    ];
}

/// What an HTTP/3 listener did with a datagram other than hand it to its connection
/// ([16 §3, §4](../../docs/16-http3.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Quic {
    /// Handed to the worker whose connection it is for.
    Forwarded,
    /// Dropped: that worker's inbox was full.
    InboxFull,
    /// Answered with a Retry, handshakes under way being past the threshold.
    Retry,
    /// Answered with a version negotiation.
    Negotiation,
    /// Answered with INVALID_TOKEN: a Retry token that failed.
    InvalidToken,
    /// An Initial dropped: its worker had no room for another connection, or the listener
    /// held its share of the room (03 §9).
    NoRoom,
}

impl Quic {
    /// The name this is counted under.
    fn name(self) -> &'static str {
        match self {
            Self::Forwarded => "forwarded",
            Self::InboxFull => "inbox_full",
            Self::Retry => "retry",
            Self::Negotiation => "version_negotiation",
            Self::InvalidToken => "invalid_token",
            Self::NoRoom => "no_room",
        }
    }

    /// Every one of them, for a scrape that shows a series whether it has happened or not.
    const ALL: [Self; 6] = [
        Self::Forwarded,
        Self::InboxFull,
        Self::Retry,
        Self::Negotiation,
        Self::InvalidToken,
        Self::NoRoom,
    ];
}

/// How a `udp` listener's session ended ([24 §6](../../docs/24-udp-proxying.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionEnd {
    /// Nothing either way for the listener's idle bound.
    Idle,
    /// Its endpoint's answers came, as many as its listener expects for each datagram.
    Answered,
    /// Its endpoint refused a datagram (ICMP port unreachable).
    Refused,
    /// Its listener was taken away, or the worker drained.
    Drained,
    /// Never answered, and the longest quiet of those as a new client found no room: its
    /// place went to the new one.
    Displaced,
}

impl SessionEnd {
    /// The name this is counted under.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Answered => "answered",
            Self::Refused => "refused",
            Self::Drained => "drained",
            Self::Displaced => "displaced",
        }
    }

    /// Every one of them, for a scrape that shows a series whether it has happened or not.
    const ALL: [Self; 5] = [
        Self::Idle,
        Self::Answered,
        Self::Refused,
        Self::Drained,
        Self::Displaced,
    ];
}

/// Why a `udp` listener dropped a datagram, nothing sent to its client
/// ([24 §4](../../docs/24-udp-proxying.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dropped {
    /// No UDP route serves the listener.
    NoRoute,
    /// Its client's address is in a list its route denies
    /// ([03 §7](../../docs/03-data-plane.md)).
    AccessDenied,
    /// Its client's address is not in the list its route allows.
    AccessNotAllowed,
    /// Its route's access cannot be served, whoever its client.
    AccessInvalid,
    /// An invalid backend's share, an upstream with no endpoint, or a route with no
    /// backend that has a share.
    InvalidBackend,
    /// A new client's, its worker having no room for another connection, or its listener
    /// holding its share (03 §9).
    NoRoom,
    /// A new client's, the worker having no socket for its session: its own shortage.
    Exhausted,
    /// A new client's, its endpoint not to be reached: set aside.
    Unreachable,
    /// Longer than the buffer it was read into: never carried cut.
    Truncated,
    /// Either way, the socket it was to go out of had no room for it.
    SendFull,
    /// A new client's, its listener taken away or its worker draining (24 §5).
    Draining,
}

impl Dropped {
    /// The name this is counted under.
    fn name(self) -> &'static str {
        match self {
            Self::NoRoute => "no_route",
            Self::AccessDenied => AccessRefusal::Denied.reason(),
            Self::AccessNotAllowed => AccessRefusal::NotAllowed.reason(),
            Self::AccessInvalid => AccessRefusal::Invalid.reason(),
            Self::InvalidBackend => "invalid_backend",
            Self::NoRoom => "no_room",
            Self::Exhausted => "exhausted",
            Self::Unreachable => "unreachable",
            Self::Truncated => "truncated",
            Self::SendFull => "send_full",
            Self::Draining => "draining",
        }
    }

    /// Every one of them, for a scrape that shows a series whether it has happened or not.
    const ALL: [Self; 11] = [
        Self::NoRoute,
        Self::AccessDenied,
        Self::AccessNotAllowed,
        Self::AccessInvalid,
        Self::InvalidBackend,
        Self::NoRoom,
        Self::Exhausted,
        Self::Unreachable,
        Self::Truncated,
        Self::SendFull,
        Self::Draining,
    ];
}

impl From<AccessRefusal> for Dropped {
    fn from(refusal: AccessRefusal) -> Self {
        match refusal {
            AccessRefusal::Denied => Self::AccessDenied,
            AccessRefusal::NotAllowed => Self::AccessNotAllowed,
            AccessRefusal::Invalid => Self::AccessInvalid,
        }
    }
}

/// Why a listener stopped accepting, its next connections left in the kernel's backlog
/// ([03 §9](../../docs/03-data-plane.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptPause {
    /// It holds its fair share of the workers' room for connections, which is short.
    Share,
    /// No worker has room for another connection: each is at its cap, by count or by memory.
    WorkerCap,
}

impl AcceptPause {
    const ALL: [Self; 2] = [Self::Share, Self::WorkerCap];

    /// The name this is counted under.
    fn name(self) -> &'static str {
        match self {
            Self::Share => "share",
            Self::WorkerCap => "worker_cap",
        }
    }
}

/// How a `tcp` or `tls` listener's connection ended
/// ([17 §4](../../docs/17-tcp-and-tls-passthrough.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tunnel {
    /// Carried until both ends had finished.
    Closed,
    /// Closed at its idle bound, having carried nothing either way for that long.
    Idle,
    /// Closed at the drain's bound.
    Drained,
    /// One end failed part way.
    Failed,
    /// Not routed: its ClientHello was refused, asked for no name, or for one no route has.
    Refused,
    /// Its client's address is in a list its route denies
    /// ([03 §7](../../docs/03-data-plane.md)).
    AccessDenied,
    /// Its client's address is not in the list its route allows.
    AccessNotAllowed,
    /// Its route's access cannot be served, whoever its client.
    AccessInvalid,
    /// Its ClientHello did not come within the first-request deadline.
    TooSlow,
    /// Its route had no backend with an endpoint.
    NoBackend,
    /// The backend's endpoint could not be reached within the connect bound.
    ConnectFailed,
    /// The worker was short: of storage for its buffers, or of a socket to connect to the
    /// backend with.
    Exhausted,
}

impl Tunnel {
    /// The name this is counted under.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Idle => "idle",
            Self::Drained => "drained",
            Self::Failed => "failed",
            Self::Refused => "refused",
            Self::AccessDenied => AccessRefusal::Denied.reason(),
            Self::AccessNotAllowed => AccessRefusal::NotAllowed.reason(),
            Self::AccessInvalid => AccessRefusal::Invalid.reason(),
            Self::TooSlow => "too_slow",
            Self::NoBackend => "no_backend",
            Self::ConnectFailed => "connect_failed",
            Self::Exhausted => "exhausted",
        }
    }

    /// Every one of them, for a scrape that shows a series whether it has happened or not.
    const ALL: [Self; 12] = [
        Self::Closed,
        Self::Idle,
        Self::Drained,
        Self::Failed,
        Self::Refused,
        Self::AccessDenied,
        Self::AccessNotAllowed,
        Self::AccessInvalid,
        Self::TooSlow,
        Self::NoBackend,
        Self::ConnectFailed,
        Self::Exhausted,
    ];
}

impl From<AccessRefusal> for Tunnel {
    fn from(refusal: AccessRefusal) -> Self {
        match refusal {
            AccessRefusal::Denied => Self::AccessDenied,
            AccessRefusal::NotAllowed => Self::AccessNotAllowed,
            AccessRefusal::Invalid => Self::AccessInvalid,
        }
    }
}

/// What came of the PROXY protocol header a listener with senders reads at the start of
/// every connection ([20 §6](../../docs/20-proxy-protocol.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProxyHeader {
    /// A sender's, whose addresses are used.
    Accepted,
    /// A sender's that leaves the connection's own ends in use: `LOCAL`, `UNKNOWN`, or a
    /// family or transport not taken.
    Local,
    /// A valid header from a peer that is not among the senders, dropped.
    Untrusted,
    /// A header that is not valid.
    Malformed,
    /// First bytes that are no header.
    Missing,
    /// The client closed before a whole header: one that never sends a byte included.
    Closed,
    /// No whole header within the first-request deadline.
    TooSlow,
}

impl ProxyHeader {
    /// The name this is counted under.
    fn name(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Local => "local",
            Self::Untrusted => "untrusted",
            Self::Malformed => "malformed",
            Self::Missing => "missing",
            Self::Closed => "closed",
            Self::TooSlow => "too_slow",
        }
    }

    /// Every one of them, for a scrape that shows a series whether it has happened or not.
    const ALL: [Self; 7] = [
        Self::Accepted,
        Self::Local,
        Self::Untrusted,
        Self::Malformed,
        Self::Missing,
        Self::Closed,
        Self::TooSlow,
    ];
}

/// What became of a connection to an upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Socket {
    /// Opened for this exchange, there being none to take.
    Opened,
    /// Taken from what the worker was keeping.
    Reused,
    /// Dropped rather than used or kept: it had something to say at checkout, or its age
    /// or idleness had run out.
    Discarded,
    /// Taken from what the worker was keeping, and closed by the upstream as its request
    /// went out, before any of an answer came: the request went again on a connection
    /// opened for it ([13 §6](../../docs/13-http1-upstream.md)).
    Stale,
}

impl Socket {
    fn name(self) -> &'static str {
        match self {
            Self::Opened => "opened",
            Self::Reused => "reused",
            Self::Discarded => "discarded",
            Self::Stale => "stale",
        }
    }

    const ALL: [Self; 4] = [Self::Opened, Self::Reused, Self::Discarded, Self::Stale];
}

/// Why the data plane answered a request itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    BadHost,
    BadPath,
    BadConnection,
    BadTarget,
    NoRoute,
    NoBackend,
    /// The backend picked is invalid: a reference the control plane could not follow.
    InvalidBackend,
    NoEndpoints,
    /// The endpoint picked has as many requests in flight as its upstream's protection
    /// allows ([25 §5](../../docs/25-backend-protection.md)).
    BackendFull,
    /// Every endpoint was full, and as many requests waited in the backend's queue as it
    /// holds (25 §5).
    BackendQueueFull,
    /// The request waited in its backend's queue as long as it may (25 §5).
    BackendQueueTimedOut,
    /// No connection to the endpoint could be opened: refused, reset or out of time while
    /// connecting, or a TLS handshake that failed. Nothing of the request was sent
    /// ([03 §6](../../docs/03-data-plane.md)).
    Unreachable,
    /// The upstream failed once connected: an answer that could not be read, or none.
    UpstreamFailed,
    /// A try ran out of time before its answer's head: the upstream's own clocks for a head,
    /// or for what it was sent or would say, not a gRPC call's deadline
    /// ([13 §7](../../docs/13-http1-upstream.md)). The upstream's failing, and counted so.
    UpstreamTimedOut,
    /// This worker already has as many exchanges in hand as it will take.
    TooBusy,
    /// This worker is short of places for exchanges, and the request's upstream already
    /// holds its fair share of them ([03 §9](../../docs/03-data-plane.md)).
    OverShare,
    /// This worker could not pay for the storage an exchange needed
    /// ([14 §8](../../docs/14-downstream-server.md)): its own failing, not the upstream's.
    Exhausted,
    /// A WebSocket for an HTTP/2 or HTTP/3 client, which counts as a connection, found its
    /// worker at its cap or its listener at its share
    /// ([03 §9](../../docs/03-data-plane.md)).
    NoRoom,
    /// The request's head could not take its changes, or they took it past the bound on a
    /// head ([14 §6](../../docs/14-downstream-server.md)).
    Edits,
    /// The request's body could not be read: the client's fault, found once the request
    /// had gone upstream, and not the upstream failing.
    BadBody,
    /// A bridged grpc-web call's body, in the text form, was not base64
    /// ([03 §5](../../docs/03-data-plane.md)): the client's fault, as [`Self::BadBody`].
    GrpcWebMalformed,
    /// The request's body stopped arriving for longer than its idle bound, while it was
    /// being waited on ([14 §8](../../docs/14-downstream-server.md)).
    BodyTimedOut,
    /// As many requests wait for a place on an HTTP/2 upstream's connections as may
    /// ([15 §4](../../docs/15-http2-and-grpc.md)).
    QueueFull,
    /// The request waited as long as it may for a place on one.
    QueueTimedOut,
    /// Connection-bound credentials (NTLM, Negotiate) for an HTTP/2 upstream, where they
    /// would authenticate every client's streams ([15 §5](../../docs/15-http2-and-grpc.md)).
    ConnectionAuth,
    /// The request's deadline passed before its answer began: its rule's `request` timeout
    /// or a gRPC call's own ([03 §6](../../docs/03-data-plane.md),
    /// [15 §6](../../docs/15-http2-and-grpc.md)).
    DeadlineExceeded,
    /// The request's rule redirects it ([18](../../docs/18-redirects-and-rewrites.md)).
    Redirected,
    /// An extended CONNECT for a protocol other than WebSocket
    /// ([19 §4](../../docs/19-websocket.md)).
    UnknownProtocol,
    /// A TRACE or OPTIONS that may be forwarded no further, answered by the gateway as its
    /// final recipient ([03 §11](../../docs/03-data-plane.md)).
    MaxForwards,
    /// A browser's preflight from an origin its rule's CORS allows, answered by the gateway
    /// with what the rule allows it ([03 §5](../../docs/03-data-plane.md)).
    CorsPreflight,
    /// A preflight from an origin its rule's CORS does not allow, answered all the same and
    /// with nothing of CORS: 200, as an allowed one, the reason alone telling them apart.
    CorsPreflightRefused,
    /// For a host of another listener than the one its connection was made for, where
    /// listeners share the port ([03 §3](../../docs/03-data-plane.md)).
    Misdirected,
    /// Over its rule's rate limit.
    RateLimited,
    /// Over a limit with no key that refuses with 503: a count every client shares, full,
    /// the service busy rather than the client over its own (06 §2).
    RateLimitedBusy,
    /// Its rate limits had no place for it to wait in: the gateway's own
    /// trouble, never over a limit, as are the two after it.
    RateLimitFull,
    /// Its time to wait on its rate limits ran out, wherever it was waiting.
    RateLimitTimeout,
    /// No rate-limiting thread to decide it: never started, or gone.
    RateLimitUnavailable,
    /// Its client's address is in a list its rule denies: 403
    /// ([03 §5](../../docs/03-data-plane.md)).
    AccessDenied,
    /// Its client's address is not in the list its rule allows: 403.
    AccessNotAllowed,
    /// The rule's access cannot be served: 500.
    AccessInvalid,
    /// Under a rule with auth, it carried no bearer token
    /// ([03 §5](../../docs/03-data-plane.md)). This and those after it to `AuthNotYetValid`
    /// are a token refused, 401.
    AuthMissing,
    /// More than one `Authorization` field.
    AuthRepeated,
    /// A token that cannot be read.
    AuthMalformed,
    /// A token signed with an algorithm not taken.
    AuthAlgorithm,
    /// A token of no issuer the rule trusts.
    AuthIssuer,
    /// No key of the token's issuer's is the one it names, or one for its algorithm.
    AuthKeyUnknown,
    /// The key the token names is not one for its algorithm.
    AuthKeyAlgorithm,
    /// The token's signature is not its issuer's.
    AuthSignature,
    /// The token states no expiry.
    AuthNoExpiry,
    /// The token has expired.
    AuthExpired,
    /// The token is not valid yet.
    AuthNotYetValid,
    /// A token good in every other way, for no audience its issuer is trusted for: 403.
    AuthAudience,
    /// A token whose issuer's keys are not known yet: 503, the token not called bad.
    AuthUnavailable,
    /// The rule's auth cannot be served: 500.
    AuthInvalid,
    /// Under a rule asking for an API key, it carried none. This and the three after it
    /// are a key refused, 401.
    AuthApiKeyMissing,
    /// More than one field of the key's header.
    AuthApiKeyRepeated,
    /// A key longer than any a set holds, not hashed.
    AuthApiKeyTooLong,
    /// A key no caller of the rule's set holds.
    AuthApiKeyUnknown,
    /// Under a rule asking for basic credentials, it carried none. This and the five after
    /// it are basic credentials refused, 401, the challenge naming the rule's realm, which
    /// the serving path adds.
    AuthBasicMissing,
    /// More than one `Authorization` field.
    AuthBasicRepeated,
    /// Credentials that cannot be read.
    AuthBasicMalformed,
    /// Credentials, or a password, longer than any checked.
    AuthBasicTooLong,
    /// A user the rule's set does not hold.
    AuthBasicUnknownUser,
    /// A password that is not the user's.
    AuthBasicWrongPassword,
    /// Under a rule asking for a client certificate, its connection showed none, or came on
    /// a listener that validates no clients. This and the two after it are a client
    /// certificate refused, 403, with no challenge: none is answered over a connection.
    AuthCertificateMissing,
    /// Its certificate did not verify against its listener's validation.
    AuthCertificateUnverified,
    /// Its certificate verified, of a name the rule does not take, or of none.
    AuthCertificateNotTaken,
    /// Its rule's external authorization service denied it: answered with the service's
    /// own status, headers and body, which take this one's place
    /// ([03 §5](../../docs/03-data-plane.md)).
    AuthExternalDenied,
    /// Its rule's external authorization service did not answer within its timeout. This
    /// and the two after it are the service unable to decide, 503: the gateway's trouble,
    /// never a verdict on the client.
    AuthExternalTimeout,
    /// Its rule's external authorization service could not be asked, or said it could not
    /// decide: no endpoint, none with room, a connection that failed, a 5xx.
    AuthExternalUnavailable,
    /// Its rule's external authorization service answered what cannot be read: a status
    /// that neither allows nor denies, or an answer longer than is read of one.
    AuthExternalInvalid,
    /// Its body is longer than its rule's external check is sent of one: 413, the service
    /// never asked ([03 §5](../../docs/03-data-plane.md)).
    AuthExternalBodyTooLarge,
}

impl Answer {
    const ALL: [Self; 72] = [
        Self::BadHost,
        Self::BadPath,
        Self::BadConnection,
        Self::BadTarget,
        Self::NoRoute,
        Self::NoBackend,
        Self::InvalidBackend,
        Self::NoEndpoints,
        Self::BackendFull,
        Self::BackendQueueFull,
        Self::BackendQueueTimedOut,
        Self::Unreachable,
        Self::UpstreamFailed,
        Self::UpstreamTimedOut,
        Self::TooBusy,
        Self::OverShare,
        Self::Exhausted,
        Self::NoRoom,
        Self::Edits,
        Self::BadBody,
        Self::GrpcWebMalformed,
        Self::BodyTimedOut,
        Self::QueueFull,
        Self::QueueTimedOut,
        Self::ConnectionAuth,
        Self::DeadlineExceeded,
        Self::Redirected,
        Self::UnknownProtocol,
        Self::MaxForwards,
        Self::CorsPreflight,
        Self::CorsPreflightRefused,
        Self::Misdirected,
        Self::RateLimited,
        Self::RateLimitedBusy,
        Self::RateLimitFull,
        Self::RateLimitTimeout,
        Self::RateLimitUnavailable,
        Self::AccessDenied,
        Self::AccessNotAllowed,
        Self::AccessInvalid,
        Self::AuthMissing,
        Self::AuthRepeated,
        Self::AuthMalformed,
        Self::AuthAlgorithm,
        Self::AuthIssuer,
        Self::AuthKeyUnknown,
        Self::AuthKeyAlgorithm,
        Self::AuthSignature,
        Self::AuthNoExpiry,
        Self::AuthExpired,
        Self::AuthNotYetValid,
        Self::AuthAudience,
        Self::AuthUnavailable,
        Self::AuthInvalid,
        Self::AuthApiKeyMissing,
        Self::AuthApiKeyRepeated,
        Self::AuthApiKeyTooLong,
        Self::AuthApiKeyUnknown,
        Self::AuthBasicMissing,
        Self::AuthBasicRepeated,
        Self::AuthBasicMalformed,
        Self::AuthBasicTooLong,
        Self::AuthBasicUnknownUser,
        Self::AuthBasicWrongPassword,
        Self::AuthCertificateMissing,
        Self::AuthCertificateUnverified,
        Self::AuthCertificateNotTaken,
        Self::AuthExternalDenied,
        Self::AuthExternalTimeout,
        Self::AuthExternalUnavailable,
        Self::AuthExternalInvalid,
        Self::AuthExternalBodyTooLarge,
    ];

    /// The status that is answered with.
    pub(crate) fn status(self) -> StatusCode {
        match self {
            Self::BadHost
            | Self::BadPath
            | Self::BadConnection
            | Self::BadTarget
            | Self::BadBody
            | Self::GrpcWebMalformed => StatusCode::BAD_REQUEST,
            Self::NoRoute => StatusCode::NOT_FOUND,
            Self::NoBackend | Self::InvalidBackend | Self::Edits => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            Self::NoEndpoints
            | Self::BackendFull
            | Self::BackendQueueFull
            | Self::BackendQueueTimedOut
            | Self::TooBusy
            | Self::OverShare
            | Self::Exhausted
            | Self::NoRoom
            | Self::QueueFull
            | Self::QueueTimedOut
            | Self::RateLimitFull
            | Self::RateLimitTimeout
            | Self::RateLimitUnavailable
            | Self::AuthExternalTimeout
            | Self::AuthExternalUnavailable
            | Self::AuthExternalInvalid => StatusCode::SERVICE_UNAVAILABLE,
            Self::ConnectionAuth | Self::UnknownProtocol => StatusCode::NOT_IMPLEMENTED,
            Self::DeadlineExceeded | Self::UpstreamTimedOut => StatusCode::GATEWAY_TIMEOUT,
            Self::Unreachable | Self::UpstreamFailed => StatusCode::BAD_GATEWAY,
            Self::BodyTimedOut => StatusCode::REQUEST_TIMEOUT,
            Self::AuthExternalBodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            // A redirect's own status, one of five, takes its place.
            Self::Redirected => StatusCode::FOUND,
            // OPTIONS is answered 200 in its place.
            Self::MaxForwards => StatusCode::METHOD_NOT_ALLOWED,
            Self::CorsPreflight | Self::CorsPreflightRefused => StatusCode::OK,
            Self::Misdirected => StatusCode::MISDIRECTED_REQUEST,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::RateLimitedBusy | Self::AuthUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::AuthMissing
            | Self::AuthRepeated
            | Self::AuthMalformed
            | Self::AuthAlgorithm
            | Self::AuthIssuer
            | Self::AuthKeyUnknown
            | Self::AuthKeyAlgorithm
            | Self::AuthSignature
            | Self::AuthNoExpiry
            | Self::AuthExpired
            | Self::AuthNotYetValid
            | Self::AuthApiKeyMissing
            | Self::AuthApiKeyRepeated
            | Self::AuthApiKeyTooLong
            | Self::AuthApiKeyUnknown
            | Self::AuthBasicMissing
            | Self::AuthBasicRepeated
            | Self::AuthBasicMalformed
            | Self::AuthBasicTooLong
            | Self::AuthBasicUnknownUser
            | Self::AuthBasicWrongPassword => StatusCode::UNAUTHORIZED,
            // A denial's own status, whatever the service said, takes its place.
            Self::AccessDenied
            | Self::AccessNotAllowed
            | Self::AuthAudience
            | Self::AuthCertificateMissing
            | Self::AuthCertificateUnverified
            | Self::AuthCertificateNotTaken
            | Self::AuthExternalDenied => StatusCode::FORBIDDEN,
            Self::AccessInvalid | Self::AuthInvalid => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// The `WWW-Authenticate` it carries, if it is a token or a key refused. A token's is
    /// RFC 6750's (§3): a 401 says `error="invalid_token"` where a token came and was found
    /// bad, and a 403, the one for a token for no audience taken, `insufficient_scope`,
    /// RFC 6750's code for it. A key's is `Key`, Kong's scheme, as a 401 carries a
    /// challenge (RFC 9110 §11.6.1) and no scheme is registered for keys. No realm: the
    /// client knows where it sent the request.
    pub(crate) fn challenge(self) -> Option<HeaderValue> {
        match self {
            Self::AuthApiKeyMissing
            | Self::AuthApiKeyRepeated
            | Self::AuthApiKeyTooLong
            | Self::AuthApiKeyUnknown => Some(HeaderValue::from_static("Key")),
            Self::AuthMissing => Some(HeaderValue::from_static("Bearer")),
            Self::AuthAudience => Some(HeaderValue::from_static(
                "Bearer error=\"insufficient_scope\"",
            )),
            Self::AuthUnavailable | Self::AuthInvalid | Self::AuthExternalDenied => None,
            _ if self.status() == StatusCode::UNAUTHORIZED => {
                Some(HeaderValue::from_static("Bearer error=\"invalid_token\""))
            }
            _ => None,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::BadHost => "bad_host",
            Self::BadPath => "bad_path",
            Self::BadConnection => "bad_connection",
            Self::BadTarget => "bad_target",
            Self::NoRoute => "no_route",
            Self::NoBackend => "no_backend",
            Self::InvalidBackend => "invalid_backend",
            Self::NoEndpoints => "no_endpoints",
            Self::BackendFull => "backend_full",
            Self::BackendQueueFull => "backend_queue_full",
            Self::BackendQueueTimedOut => "backend_queue_timeout",
            Self::Unreachable => "upstream_unreachable",
            Self::UpstreamFailed => "upstream_failed",
            Self::UpstreamTimedOut => "upstream_timed_out",
            Self::TooBusy => "too_busy",
            Self::OverShare => "over_share",
            Self::Exhausted => "exhausted",
            Self::NoRoom => "no_room",
            Self::Edits => "edits",
            Self::BadBody => "bad_body",
            Self::GrpcWebMalformed => "grpc_web_malformed",
            Self::BodyTimedOut => "body_timed_out",
            Self::QueueFull => "upstream_queue_full",
            Self::QueueTimedOut => "upstream_queue_timeout",
            Self::ConnectionAuth => "connection_auth",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::Redirected => "redirected",
            Self::UnknownProtocol => "unknown_protocol",
            Self::MaxForwards => "max_forwards",
            Self::CorsPreflight => "cors_preflight",
            Self::CorsPreflightRefused => "cors_preflight_refused",
            Self::Misdirected => "misdirected",
            Self::RateLimited => "rate_limited",
            Self::RateLimitedBusy => "rate_limited_busy",
            Self::RateLimitFull => "rate_limit_full",
            Self::RateLimitTimeout => "rate_limit_timeout",
            Self::RateLimitUnavailable => "rate_limit_unavailable",
            Self::AccessDenied => AccessRefusal::Denied.reason(),
            Self::AccessNotAllowed => AccessRefusal::NotAllowed.reason(),
            Self::AccessInvalid => AccessRefusal::Invalid.reason(),
            Self::AuthMissing => "auth_missing",
            Self::AuthRepeated => "auth_repeated",
            Self::AuthMalformed => "auth_malformed",
            Self::AuthAlgorithm => "auth_algorithm",
            Self::AuthIssuer => "auth_issuer",
            Self::AuthKeyUnknown => "auth_key_unknown",
            Self::AuthKeyAlgorithm => "auth_key_algorithm",
            Self::AuthSignature => "auth_signature",
            Self::AuthNoExpiry => "auth_no_expiry",
            Self::AuthExpired => "auth_expired",
            Self::AuthNotYetValid => "auth_not_yet_valid",
            Self::AuthAudience => "auth_audience",
            Self::AuthUnavailable => "auth_unavailable",
            Self::AuthInvalid => "auth_invalid",
            Self::AuthApiKeyMissing => "auth_api_key_missing",
            Self::AuthApiKeyRepeated => "auth_api_key_repeated",
            Self::AuthApiKeyTooLong => "auth_api_key_too_long",
            Self::AuthApiKeyUnknown => "auth_api_key_unknown",
            Self::AuthBasicMissing => "auth_basic_missing",
            Self::AuthBasicRepeated => "auth_basic_repeated",
            Self::AuthBasicMalformed => "auth_basic_malformed",
            Self::AuthBasicTooLong => "auth_basic_too_long",
            Self::AuthBasicUnknownUser => "auth_basic_unknown_user",
            Self::AuthBasicWrongPassword => "auth_basic_wrong_password",
            Self::AuthCertificateMissing => "auth_certificate_missing",
            Self::AuthCertificateUnverified => "auth_certificate_unverified",
            Self::AuthCertificateNotTaken => "auth_certificate_not_taken",
            Self::AuthExternalDenied => "auth_external_denied",
            Self::AuthExternalTimeout => "auth_external_timeout",
            Self::AuthExternalUnavailable => "auth_external_unavailable",
            Self::AuthExternalInvalid => "auth_external_invalid",
            Self::AuthExternalBodyTooLarge => "auth_external_body_too_large",
        }
    }

    /// The status a gRPC call is answered with instead, and what it is told
    /// ([15 §6](../../docs/15-http2-and-grpc.md)). Chosen for the cause, not read back
    /// from the HTTP status, as linkerd chooses: what may be tried again is `UNAVAILABLE`,
    /// a deadline is `DEADLINE_EXCEEDED`, a method nobody serves is `UNIMPLEMENTED` — what
    /// a server says of an unknown method — and a request the gateway cannot make sense of
    /// is `INTERNAL`, as gRPC calls a protocol error.
    pub(crate) fn grpc(self) -> (Code, &'static str) {
        match self {
            Self::BadHost => (Code::Internal, "the call names no host the gateway can use"),
            Self::BadPath => (Code::Internal, "the call's path cannot be routed"),
            Self::BadConnection => (Code::Internal, "the call's head is not well formed"),
            Self::BadTarget => (Code::Internal, "the call's target cannot be sent on"),
            Self::Edits => (Code::Internal, "the call's head could not take its changes"),
            Self::BadBody => (Code::Internal, "the call's messages could not be read"),
            Self::GrpcWebMalformed => (Code::Internal, "the call's grpc-web text is not base64"),
            Self::NoRoute => (Code::Unimplemented, "no route serves this method"),
            Self::ConnectionAuth => (
                Code::Unimplemented,
                "connection-bound credentials are not sent over HTTP/2",
            ),
            Self::NoBackend | Self::InvalidBackend | Self::NoEndpoints => {
                (Code::Unavailable, "no upstream can serve the call")
            }
            Self::BackendFull | Self::BackendQueueFull | Self::BackendQueueTimedOut => (
                Code::Unavailable,
                "the backend has as many calls in flight as it takes",
            ),
            Self::Unreachable => (Code::Unavailable, "the upstream could not be reached"),
            Self::UpstreamFailed => (Code::Unavailable, "the upstream failed to answer"),
            Self::TooBusy | Self::NoRoom | Self::QueueFull | Self::QueueTimedOut => (
                Code::Unavailable,
                "the gateway is too busy to take the call",
            ),
            Self::OverShare => (
                Code::Unavailable,
                "the upstream holds its share of the gateway's places",
            ),
            Self::Exhausted => (Code::ResourceExhausted, "the gateway ran out of room"),
            Self::BodyTimedOut => (
                Code::DeadlineExceeded,
                "the call's messages stopped arriving",
            ),
            Self::DeadlineExceeded => (Code::DeadlineExceeded, "the call's deadline passed"),
            Self::UpstreamTimedOut => (
                Code::DeadlineExceeded,
                "the upstream did not answer in time",
            ),
            Self::Redirected => (
                Code::Unimplemented,
                "the route answers with a redirect, which a call cannot follow",
            ),
            Self::UnknownProtocol => (Code::Unimplemented, "no protocol but WebSocket is carried"),
            // Not a gRPC call's method; said for completeness.
            Self::MaxForwards => (Code::Unimplemented, "answered here, as the final recipient"),
            // Not a gRPC call either, and never answered as one; said for completeness.
            Self::CorsPreflight | Self::CorsPreflightRefused => {
                (Code::Unimplemented, "a preflight, answered here")
            }
            // Another connection, made for the call's host, serves it.
            Self::Misdirected => (
                Code::Unavailable,
                "the call came on a connection made for another host",
            ),
            Self::RateLimited => (Code::ResourceExhausted, "the call is over its rate limit"),
            Self::RateLimitedBusy => (
                Code::Unavailable,
                "the call is over a limit every caller shares",
            ),
            Self::RateLimitFull => (
                Code::Unavailable,
                "the rate limits had no room to decide the call",
            ),
            Self::RateLimitTimeout => (
                Code::Unavailable,
                "the rate limits could not decide the call in time",
            ),
            Self::RateLimitUnavailable => (
                Code::Unavailable,
                "the rate limits are not running to decide the call",
            ),
            // Told apart in the gateway's own records alone.
            Self::AccessDenied | Self::AccessNotAllowed => (
                Code::PermissionDenied,
                "the call's client may not reach the route",
            ),
            Self::AccessInvalid => (Code::Unavailable, "the route's access cannot be served"),
            Self::AuthMissing => (Code::Unauthenticated, "the call carries no bearer token"),
            Self::AuthRepeated
            | Self::AuthMalformed
            | Self::AuthAlgorithm
            | Self::AuthIssuer
            | Self::AuthKeyUnknown
            | Self::AuthKeyAlgorithm
            | Self::AuthSignature
            | Self::AuthNoExpiry
            | Self::AuthExpired
            | Self::AuthNotYetValid => (Code::Unauthenticated, "the call's token is not taken"),
            Self::AuthAudience => (
                Code::PermissionDenied,
                "the call's token is for another audience",
            ),
            Self::AuthUnavailable => (
                Code::Unavailable,
                "the keys of the call's token's issuer are not known yet",
            ),
            Self::AuthInvalid => (Code::Unavailable, "the route's auth cannot be served"),
            Self::AuthApiKeyMissing => (Code::Unauthenticated, "the call carries no API key"),
            Self::AuthApiKeyRepeated | Self::AuthApiKeyTooLong | Self::AuthApiKeyUnknown => {
                (Code::Unauthenticated, "the call's API key is not taken")
            }
            Self::AuthBasicMissing => (
                Code::Unauthenticated,
                "the call carries no basic credentials",
            ),
            // Told apart in the gateway's own records alone.
            Self::AuthBasicRepeated
            | Self::AuthBasicMalformed
            | Self::AuthBasicTooLong
            | Self::AuthBasicUnknownUser
            | Self::AuthBasicWrongPassword => (
                Code::Unauthenticated,
                "the call's basic credentials are not taken",
            ),
            Self::AuthCertificateMissing => (
                Code::PermissionDenied,
                "the call's connection showed no client certificate",
            ),
            // Told apart in the gateway's own records alone.
            Self::AuthCertificateUnverified | Self::AuthCertificateNotTaken => (
                Code::PermissionDenied,
                "the call's client certificate is not taken",
            ),
            // A denied call's status is read from the service's, as Envoy reads it; this is
            // said only for completeness.
            Self::AuthExternalDenied => (
                Code::PermissionDenied,
                "the authorization service denied the call",
            ),
            Self::AuthExternalTimeout => (
                Code::Unavailable,
                "the authorization service did not answer in time",
            ),
            Self::AuthExternalUnavailable => (
                Code::Unavailable,
                "the authorization service could not be asked",
            ),
            Self::AuthExternalInvalid => (
                Code::Unavailable,
                "the authorization service's answer could not be read",
            ),
            Self::AuthExternalBodyTooLarge => (
                Code::ResourceExhausted,
                "the call's messages are longer than its authorization service is sent",
            ),
        }
    }
}

impl From<&crate::cors::Preflight> for Answer {
    fn from(preflight: &crate::cors::Preflight) -> Self {
        match preflight {
            crate::cors::Preflight::Allowed(_) => Self::CorsPreflight,
            crate::cors::Preflight::Refused => Self::CorsPreflightRefused,
        }
    }
}

impl From<Rejection> for Answer {
    fn from(rejection: Rejection) -> Self {
        match rejection {
            Rejection::Host(_) => Self::BadHost,
            Rejection::Path(_) => Self::BadPath,
            Rejection::Connection(_) => Self::BadConnection,
            Rejection::Target => Self::BadTarget,
            Rejection::NoRoute => Self::NoRoute,
            Rejection::NoBackend => Self::NoBackend,
            Rejection::InvalidBackend => Self::InvalidBackend,
            Rejection::Edits => Self::Edits,
            Rejection::Protocol => Self::UnknownProtocol,
            Rejection::MaxForwards { .. } => Self::MaxForwards,
            Rejection::Misdirected => Self::Misdirected,
            Rejection::Access(refusal) => match refusal {
                AccessRefusal::Denied => Self::AccessDenied,
                AccessRefusal::NotAllowed => Self::AccessNotAllowed,
                AccessRefusal::Invalid => Self::AccessInvalid,
            },
            Rejection::InvalidAuth => Self::AuthInvalid,
            Rejection::Auth(refusal) => match refusal {
                Refusal::Missing => Self::AuthMissing,
                Refusal::Repeated => Self::AuthRepeated,
                Refusal::Malformed => Self::AuthMalformed,
                Refusal::Algorithm => Self::AuthAlgorithm,
                Refusal::Issuer => Self::AuthIssuer,
                Refusal::Unavailable => Self::AuthUnavailable,
                Refusal::KeyUnknown => Self::AuthKeyUnknown,
                Refusal::KeyAlgorithm => Self::AuthKeyAlgorithm,
                Refusal::Signature => Self::AuthSignature,
                Refusal::NoExpiry => Self::AuthNoExpiry,
                Refusal::Expired => Self::AuthExpired,
                Refusal::NotYetValid => Self::AuthNotYetValid,
                Refusal::Audience => Self::AuthAudience,
            },
            Rejection::ApiKey(refusal) => match refusal {
                ApiKeyRefusal::Missing => Self::AuthApiKeyMissing,
                ApiKeyRefusal::Repeated => Self::AuthApiKeyRepeated,
                ApiKeyRefusal::TooLong => Self::AuthApiKeyTooLong,
                ApiKeyRefusal::Unknown => Self::AuthApiKeyUnknown,
            },
            Rejection::Certificate(refusal) => match refusal {
                CertificateRefusal::Missing => Self::AuthCertificateMissing,
                CertificateRefusal::Unverified => Self::AuthCertificateUnverified,
                CertificateRefusal::NotTaken => Self::AuthCertificateNotTaken,
            },
            Rejection::Basic(refusal) => match refusal {
                BasicRefusal::Missing => Self::AuthBasicMissing,
                BasicRefusal::Repeated => Self::AuthBasicRepeated,
                BasicRefusal::Malformed => Self::AuthBasicMalformed,
                BasicRefusal::TooLong => Self::AuthBasicTooLong,
                BasicRefusal::UnknownUser => Self::AuthBasicUnknownUser,
                BasicRefusal::WrongPassword => Self::AuthBasicWrongPassword,
            },
        }
    }
}

/// What is counted per listener: everything a request counts on its way, in one group.
#[derive(Debug, Default)]
pub(crate) struct ListenerCounters {
    pub(crate) accepted: Counter,
    pub(crate) active: Gauge,
    pub(crate) accept_errors: Counter,
    /// The backlog its sockets are given, each worker adding what it changes by.
    backlog: Gauge,
    paused: [Counter; AcceptPause::ALL.len()],
    responses: [Counter; 5],
    answers: Answers,
    /// Connections the gateway closed with requests under way, by why.
    closed: [Counter; Cut::ALL.len()],
    /// Heads refused before the core had a request, by the reasons of
    /// [`RequestError::NAMES`] that are not among [`Answer`]'s.
    refusals: [Counter; RequestError::NAMES.len()],
    head_time: Histogram<14>,
    grpc: [Counter; NAMES.len()],
    quic: [Counter; Quic::ALL.len()],
    tunnels: [Counter; Tunnel::ALL.len()],
    sessions: [Counter; SessionEnd::ALL.len()],
    dropped: [Counter; Dropped::ALL.len()],
    proxy_headers: [Counter; ProxyHeader::ALL.len()],
    /// Answers a rule had compressed, by what became of them.
    compressions: [Counter; Coded::ALL.len()],
    /// What was read of the bodies compressed, and what was written for them.
    pub(crate) compression_read: Counter,
    pub(crate) compression_written: Counter,
}

/// What became of an answer its rule has compressed, whose client accepts it so (03 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Coded {
    /// Compressed, in this.
    In(Coding),
    /// Sent as it came: compressors held all the storage they may.
    NoRoom,
}

impl Coded {
    const ALL: [Self; Coding::ALL.len() + 1] =
        [Self::In(Coding::Gzip), Self::In(Coding::Zstd), Self::NoRoom];

    /// What the metrics and the access log call it.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::In(coding) => coding.name(),
            Self::NoRoom => "no_room",
        }
    }
}

impl ListenerCounters {
    /// Everything back to zero, for a slot another listener takes.
    fn reset(&self) {
        let arrays = [
            &self.paused[..],
            &self.responses[..],
            &self.answers.0[..],
            &self.closed[..],
            &self.refusals[..],
            &self.grpc[..],
            &self.quic[..],
            &self.tunnels[..],
            &self.sessions[..],
            &self.dropped[..],
            &self.proxy_headers[..],
            &self.compressions[..],
        ];
        for counter in arrays.into_iter().flatten() {
            counter.reset();
        }
        self.accepted.reset();
        self.accept_errors.reset();
        self.compression_read.reset();
        self.compression_written.reset();
        self.active.reset();
        self.head_time.reset();
    }

    /// A response is on its way to the client, `nanoseconds` after its request came in.
    pub(crate) fn responded(&self, status: StatusCode, nanoseconds: u64) {
        if let Some(class) = self.responses.get(class_of(status)) {
            class.inc();
        }
        self.head_time.observe(&HEAD_TIME_BOUNDS, nanoseconds);
    }

    /// An answer its rule has compressed, whose client accepts it so, went so.
    pub(crate) fn compression(&self, went: Coded) {
        let position = Coded::ALL.iter().position(|other| *other == went);
        if let Some(counter) = position.and_then(|position| self.compressions.get(position)) {
            counter.inc();
        }
    }

    /// A gRPC call ended with `code`, gRPC's number for it.
    pub(crate) fn called(&self, code: usize) {
        if let Some(counter) = self.grpc.get(code) {
            counter.inc();
        }
    }

    /// The listener's HTTP/3 side did `event` with a datagram.
    pub(crate) fn quic(&self, event: Quic) {
        if let Some(counter) = self.quic.get(event as usize) {
            counter.inc();
        }
    }

    /// A worker gave the listener's socket `now` for a backlog, where it gave `was`
    /// (none at first).
    pub(crate) fn backlog_given(&self, was: usize, now: usize) {
        let was = i64::try_from(was).unwrap_or(i64::MAX);
        let now = i64::try_from(now).unwrap_or(i64::MAX);
        self.backlog.add(now.saturating_sub(was));
    }

    /// The listener stopped accepting, for `why`.
    pub(crate) fn paused(&self, why: AcceptPause) {
        if let Some(counter) = self.paused.get(why as usize) {
            counter.inc();
        }
    }

    /// A tunnel of the listener's ended so.
    pub(crate) fn tunnel(&self, ended: Tunnel) {
        if let Some(counter) = self.tunnels.get(ended as usize) {
            counter.inc();
        }
    }

    /// A session of the listener's ended so.
    pub(crate) fn session(&self, ended: SessionEnd) {
        if let Some(counter) = self.sessions.get(ended as usize) {
            counter.inc();
        }
    }

    /// The listener dropped a datagram, for `why`.
    pub(crate) fn dropped(&self, why: Dropped) {
        if let Some(counter) = self.dropped.get(why as usize) {
            counter.inc();
        }
    }

    /// A connection's PROXY header came to `outcome`.
    pub(crate) fn proxy_header(&self, outcome: ProxyHeader) {
        if let Some(counter) = self.proxy_headers.get(outcome as usize) {
            counter.inc();
        }
    }

    /// A head was refused, `why` being one of [`RequestError::NAMES`], and answered
    /// `status`: one of the gateway's own answers, counted among the responses by class and
    /// among those answers by why — under the core's reason where one has the same name. Not
    /// timed: there was no request.
    pub(crate) fn refused(&self, status: StatusCode, why: &str) {
        if let Some(class) = self.responses.get(class_of(status)) {
            class.inc();
        }
        if let Some(answer) = Answer::ALL.iter().find(|answer| answer.label() == why) {
            self.answered(*answer);
        } else if let Some(position) = RequestError::NAMES.iter().position(|name| *name == why)
            && let Some(counter) = self.refusals.get(position)
        {
            counter.inc();
        }
    }

    /// The gateway closed one of the listener's connections, cutting off what was under way
    /// on it, for `why`.
    pub(crate) fn closed(&self, why: Cut) {
        let position = Cut::ALL.iter().position(|other| *other == why);
        if let Some(counter) = position.and_then(|position| self.closed.get(position)) {
            counter.inc();
        }
    }

    /// The response is one of the data plane's own.
    pub(crate) fn answered(&self, answer: Answer) {
        let position = Answer::ALL.iter().position(|other| *other == answer);
        if let Some(counter) = position.and_then(|position| self.answers.0.get(position)) {
            counter.inc();
        }
    }
}

/// A listener's answers of its own, one count for each [`Answer`]: more than the 32 an
/// array is `Default` for.
#[derive(Debug)]
struct Answers([Counter; Answer::ALL.len()]);

impl Default for Answers {
    fn default() -> Self {
        Self(std::array::from_fn(|_| Counter::default()))
    }
}

/// What is counted per upstream.
#[derive(Debug, Default)]
pub(crate) struct UpstreamCounters {
    pub(crate) requests: Counter,
    responses: [Counter; 5],
    pub(crate) failures: Counter,
    /// Answers whose head was handed on and whose body then failed. Counted apart from
    /// `failures`, which is answers that never arrived: by the time one of these happens
    /// the status has been counted and the client has been told
    /// ([13 §7](../../docs/13-http1-upstream.md)).
    pub(crate) body_failures: Counter,
    /// Its connections let go of other than closed in order — part way through an
    /// exchange, or after it failed — and so reset
    /// ([03 §9](../../docs/03-data-plane.md)).
    pub(crate) resets: Counter,
    /// Requests sent again: because the upstream showed it never processed them (15 §6),
    /// or because a rule's retry said to (03 §6).
    pub(crate) retries: Counter,
    /// Retries a rule's retry wanted that the budget did not allow.
    pub(crate) retries_over_budget: Counter,
    /// Retries a rule's retry wanted for a body not kept whole.
    pub(crate) retries_unkept: Counter,
    /// Retries a rule's retry wanted that would have waited past the request's deadline, found
    /// no place on the worker, or no endpoint to go to.
    pub(crate) retries_deadline: Counter,
    pub(crate) retries_busy: Counter,
    pub(crate) retries_nowhere: Counter,
    /// Retries not sent because every endpoint they could go to was full (25 §5).
    pub(crate) retries_full: Counter,
    /// Copies a mirror to this upstream did not get, by why: no place for them on the
    /// worker, fallen too far behind, no endpoint to send them to, credentials bound to
    /// the client's connection, or a WebSocket handshake, of which a mirror could never be
    /// sent more than the handshake.
    pub(crate) mirrors_busy: Counter,
    pub(crate) mirrors_behind: Counter,
    pub(crate) mirrors_nowhere: Counter,
    pub(crate) mirrors_credentials: Counter,
    pub(crate) mirrors_upgrade: Counter,
    /// Copies not sent because every endpoint of the mirror's protected upstream they could
    /// go to was full (25 §5).
    pub(crate) mirrors_full: Counter,
    /// Requests a protected upstream refused because every endpoint they could go to was
    /// full: `backend_full` (25 §8).
    pub(crate) full: Counter,
    /// The same, its queue full too: `backend_queue_full`.
    pub(crate) queue_full: Counter,
    /// Requests that waited in its queue as long as they may: `backend_queue_timeout`.
    pub(crate) queue_timeout: Counter,
    /// Requests that joined its queue.
    pub(crate) queued: Counter,
    /// How long requests waited in its queue, in nanoseconds: those that left it with a
    /// slot or out of time, not those whose clients went.
    pub(crate) queue_wait: Histogram<14>,
    /// Picks on a protected upstream that found an endpoint full and went to another.
    pub(crate) passed_over: Counter,
    /// Requests to an upstream with session persistence, by whether each was kept where its
    /// client was pinned (03 §6), as [`Persisted::ALL`] has them.
    persisted: [Counter; Persisted::ALL.len()],
    /// Requests to an upstream with a consistent hash, by where each went (03 §6), as
    /// [`Hashed::ALL`] has them.
    hashed: [Counter; Hashed::ALL.len()],
    /// Endpoints set aside because a try could not connect to them (03 §6), counted by the
    /// health checker as it finds them.
    pub(crate) set_asides: Counter,
    /// The same, for want of a local port to them.
    pub(crate) set_asides_no_port: Counter,
    /// Headers an external authorization service's answer named that the gateway keeps for
    /// itself, or pseudo-headers, and skipped (03 §5).
    pub(crate) external_auth_headers_skipped: Counter,
}

/// Whether a request to an upstream with session persistence was kept on the endpoint its
/// client was pinned to, and if not, why (03 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Persisted {
    /// It was.
    Kept,
    /// Its client was not pinned yet.
    New,
    /// What its cookie named is no endpoint of the upstream any more.
    Gone,
    /// The endpoint does not serve: it fails its checks or was set aside.
    NotServing,
    /// The endpoint has as many requests in flight as its protection allows.
    Full,
}

impl Persisted {
    /// Each of them, in the order they are counted in.
    pub(crate) const ALL: [Self; 5] = [
        Self::Kept,
        Self::New,
        Self::Gone,
        Self::NotServing,
        Self::Full,
    ];

    /// What the scrape calls it.
    fn label(self) -> &'static str {
        match self {
            Self::Kept => "kept",
            Self::New => "new",
            Self::Gone => "gone",
            Self::NotServing => "not_serving",
            Self::Full => "full",
        }
    }
}

impl UpstreamCounters {
    /// A request to it, an upstream with session persistence, went out.
    pub(crate) fn persisted(&self, persisted: Persisted) {
        if let Some(counter) = self.persisted.get(persisted as usize) {
            counter.inc();
        }
    }

    /// A request to it, an upstream with a consistent hash, went out.
    pub(crate) fn hashed(&self, went: Hashed) {
        if let Some(counter) = self.hashed.get(went as usize) {
            counter.inc();
        }
    }

    pub(crate) fn responded(&self, status: StatusCode) {
        if let Some(class) = self.responses.get(class_of(status)) {
            class.inc();
        }
    }

    /// A request left the upstream's queue after `nanoseconds`, for an endpoint or out of
    /// time (25 §8).
    pub(crate) fn waited(&self, nanoseconds: u64) {
        self.queue_wait.observe(&HEAD_TIME_BOUNDS, nanoseconds);
    }
}

/// What is counted per rate limit (06 §2): requests admitted under it, each counted under
/// every limit it was under, and refused by it, each counted under every limit that was
/// out of room; those it had no key for, let through by it uncounted; for a dry run, those
/// it had no room for and let go on, and those it could not decide and let go on
/// uncounted.
#[derive(Debug, Default)]
pub(crate) struct LimitCounters {
    pub(crate) admitted: Counter,
    pub(crate) refused: Counter,
    pub(crate) unkeyed: Counter,
    pub(crate) dry_run_refused: Counter,
    pub(crate) dry_run_uncounted: Counter,
}

/// The position of a status in [`CLASSES`]. `http` has no status below 100 or above 999;
/// what is above 599 counts as 5xx.
fn class_of(status: StatusCode) -> usize {
    usize::from(status.as_u16() / 100).clamp(1, 5) - 1
}

/// All the series of a data plane.
#[derive(Debug)]
pub(crate) struct Metrics {
    shards: NonZeroUsize,
    /// By the slot of the listener's socket; a slot is filled when a listener first takes
    /// it, so that slots no listener has taken cost nothing.
    listeners: Box<[OnceLock<Sharded<ListenerCounters>>]>,
    /// By slot; a slot is filled when it is given out and stays filled.
    upstreams: Box<[OnceLock<Sharded<UpstreamCounters>>]>,
    /// Which slot an upstream's name has. Only reloads and scrapes come here.
    slots: Mutex<HashMap<String, usize>>,
    /// The same for rate limits.
    limits: Box<[OnceLock<Sharded<LimitCounters>>]>,
    limit_slots: Mutex<HashMap<String, usize>>,
    pub(crate) reloads: Counter,
    /// Seconds since the Unix epoch; zero before the first reload.
    pub(crate) last_reload: AtomicU64,
    /// Exchanges of EdgeRush's own that ended without an answer, by reason.
    stopped: Sharded<[Counter; Stopped::ALL.len()]>,
    /// What became of the connections a worker used, by which of the four it was.
    connections: Sharded<[Counter; Socket::ALL.len()]>,
    /// What each worker has in hand, sampled by the worker itself as it sweeps.
    workers: Sharded<WorkerGauges>,
    /// What each worker's rate limiter holds, as the worker last looked.
    limiters: Sharded<LimiterGauges>,
    /// Access-log records dropped, by why: counted by the workers and by the logger.
    pub(crate) logs_dropped: crate::access_log::Dropped,
    /// Spans the collector took.
    spans_sent: Sharded<Counter>,
    /// Spans it never got, by why.
    spans_dropped: Sharded<[Counter; SpansDropped::ALL.len()]>,
    /// Handshakes of connections to upstreams over TLS, counted by the TLS each upstream
    /// has, which holds it.
    handshakes: Arc<Handshakes>,
}

/// Handshakes of connections opened to upstreams over TLS, full or resumed (03 §6):
/// what share of new connections resumed. A probe's are not counted.
#[derive(Debug)]
pub(crate) struct Handshakes(Sharded<[Counter; 2]>);

impl Handshakes {
    pub(crate) fn new(shards: NonZeroUsize) -> Self {
        Self(Sharded::new(shards))
    }

    /// Counts a handshake that finished, `resumed` or full.
    pub(crate) fn count(&self, resumed: bool) {
        self.0.local()[usize::from(resumed)].inc();
    }

    /// How many finished, `resumed` or full.
    pub(crate) fn of(&self, resumed: bool) -> u64 {
        self.0.sum(|shard| shard[usize::from(resumed)].get())
    }
}

/// What one worker holds at the moment it last looked. Sampled rather than kept up to
/// date on the request path: a gauge is for how much there is now, and a sweep already
/// walks everything this asks about.
#[derive(Debug, Default)]
pub(crate) struct WorkerGauges {
    /// Exchanges in hand, from before a connection is looked for until the answer's body
    /// has been let go of.
    exchanges: Gauge,
    /// Connections the worker is keeping for an upstream to be asked again.
    idle: Gauge,
    /// Bytes of application storage the worker holds (14 §8): its ledger's count.
    storage: Gauge,
    /// Of them, what its sockets hold unacknowledged (03 §9).
    unacked: Gauge,
    /// Of them, what is charged for what the kernel holds unread for its sockets (03 §9).
    unread: Gauge,
    /// Of them, its part of what the pod's sockets hold past every worker's charges for its
    /// sockets (03 §9).
    sockets: Gauge,
    /// Times one of its sockets waited for storage to have room for what it hands the
    /// kernel.
    waited: Counter,
}

impl WorkerGauges {
    /// What this worker holds now, `said` being what it last said, `unacked` what its
    /// sockets hold unacknowledged of `storage`, `unread` what is charged of it for what the
    /// kernel holds unread for them, `sockets` its part of what the pod's sockets hold past
    /// every worker's charges for theirs, and `waits` how many times one has waited for room,
    /// all told. A gauge is given the difference, never set: a thread that is not a worker can
    /// take a shard's number before a worker does and leave two workers in one shard
    /// (08 §1).
    #[expect(
        clippy::too_many_arguments,
        reason = "each is one of the things a worker says it holds, which a struct to carry                   them would only name again"
    )]
    pub(crate) fn holding(
        &self,
        said: &Said,
        exchanges: usize,
        idle: usize,
        storage: usize,
        unacked: usize,
        unread: usize,
        sockets: usize,
        waits: u64,
    ) {
        said.exchanges.move_to(&self.exchanges, exchanges);
        said.idle.move_to(&self.idle, idle);
        said.storage.move_to(&self.storage, storage);
        said.unacked.move_to(&self.unacked, unacked);
        said.unread.move_to(&self.unread, unread);
        said.sockets.move_to(&self.sockets, sockets);
        add_since(&self.waited, &said.waits, waits);
    }
}

/// What one worker's rate limiter holds, as the worker last looked (06 §8): its keys'
/// bytes, how many there are, those it has evicted to stay within its share, and the hits
/// it gave up without seeing them applied.
#[derive(Debug, Default)]
pub(crate) struct LimiterGauges {
    key_bytes: Gauge,
    keys: Gauge,
    evicted: Counter,
    forgiven: Counter,
}

impl LimiterGauges {
    /// What this worker's limiter holds now, as [`crate::ratelimit::Limiter::usage`] says,
    /// `said` being what it last said. A limiter made afresh counts its evictions and hits
    /// forgiven from nothing again.
    pub(crate) fn holding(&self, said: &LimiterSaid, usage: Usage) {
        said.bytes.move_to(
            &self.key_bytes,
            usize::try_from(usage.bytes).unwrap_or(usize::MAX),
        );
        said.keys.move_to(&self.keys, usage.keys);
        add_since(&self.evicted, &said.evicted, usage.evicted);
        add_since(&self.forgiven, &said.forgiven, usage.forgiven);
    }
}

/// Adds to `counter` what a count all told, `now`, grew by since `said`, and remembers it:
/// all of it if it went back, counted from nothing again.
fn add_since(counter: &Counter, said: &Cell<u64>, now: u64) {
    let before = said.replace(now);
    counter.add(if now >= before { now - before } else { now });
}

/// What one worker last said its rate limiter holds, kept by the worker.
#[derive(Debug, Default)]
pub(crate) struct LimiterSaid {
    bytes: SaidOne,
    keys: SaidOne,
    evicted: Cell<u64>,
    forgiven: Cell<u64>,
}

/// What one worker last said it holds, kept by the worker.
#[derive(Debug, Default)]
pub(crate) struct Said {
    exchanges: SaidOne,
    idle: SaidOne,
    storage: SaidOne,
    unacked: SaidOne,
    unread: SaidOne,
    sockets: SaidOne,
    waits: Cell<u64>,
}

#[derive(Debug, Default)]
struct SaidOne(Cell<i64>);

impl SaidOne {
    /// Moves `gauge` by the difference between `now` and what was said before, and
    /// remembers `now`.
    fn move_to(&self, gauge: &Gauge, now: usize) {
        let now = i64::try_from(now).unwrap_or(i64::MAX);
        gauge.add(now.wrapping_sub(self.0.replace(now)));
    }
}

impl Metrics {
    pub(crate) fn new(shards: NonZeroUsize, listeners: usize) -> Self {
        Self {
            shards,
            listeners: (0..listeners).map(|_| OnceLock::new()).collect(),
            upstreams: (0..UPSTREAM_SLOTS).map(|_| OnceLock::new()).collect(),
            slots: Mutex::default(),
            limits: (0..LIMIT_SLOTS).map(|_| OnceLock::new()).collect(),
            limit_slots: Mutex::default(),
            reloads: Counter::default(),
            last_reload: AtomicU64::new(0),
            stopped: Sharded::new(shards),
            connections: Sharded::new(shards),
            workers: Sharded::new(shards),
            limiters: Sharded::new(shards),
            logs_dropped: Arc::new(Sharded::new(shards)),
            spans_sent: Sharded::new(shards),
            spans_dropped: Sharded::new(shards),
            handshakes: Arc::new(Handshakes::new(shards)),
        }
    }

    /// What the TLS of an upstream counts its handshakes in.
    pub(crate) fn handshakes(&self) -> Arc<Handshakes> {
        Arc::clone(&self.handshakes)
    }

    /// Counts an exchange of our own that ended without an answer.
    pub(crate) fn stopped(&self, why: Stopped) {
        if let Some(counter) = self.stopped.local().get(why as usize) {
            counter.inc();
        }
    }

    /// Counts what became of a connection.
    pub(crate) fn socket(&self, what: Socket) {
        if let Some(counter) = self.connections.local().get(what as usize) {
            counter.inc();
        }
    }

    /// This worker's gauges, for it to say what it is holding.
    pub(crate) fn worker(&self) -> &WorkerGauges {
        self.workers.local()
    }

    /// This worker's gauges of its rate limiter's keys.
    pub(crate) fn limiter(&self) -> &LimiterGauges {
        self.limiters.local()
    }

    /// This thread's shard of a listener's counters, if a listener has taken its slot.
    pub(crate) fn listener(&self, socket: usize) -> Option<&ListenerCounters> {
        self.listeners.get(socket)?.get().map(Sharded::local)
    }

    /// Fills the slot of a listener's socket, for a listener taking it: at zero, whatever
    /// a listener that had it before counted. Nothing counts in a slot as it is taken.
    pub(crate) fn listen(&self, socket: usize) {
        let Some(series) = self.listeners.get(socket) else {
            return;
        };
        if let Some(before) = series.get() {
            for shard in before.shards() {
                shard.reset();
            }
        }
        series.get_or_init(|| Sharded::new(self.shards));
    }

    /// The connections open on every listener, over TCP and QUIC alike, every worker's.
    pub(crate) fn open_connections(&self) -> usize {
        let open: i64 = self
            .listeners
            .iter()
            .filter_map(OnceLock::get)
            .map(|series| series.sum(|shard| shard.active.get()))
            .sum();
        usize::try_from(open).unwrap_or(0)
    }

    /// This thread's shard of the counters in an upstream's slot.
    pub(crate) fn upstream(&self, slot: usize) -> Option<&UpstreamCounters> {
        self.upstreams.get(slot)?.get().map(Sharded::local)
    }

    /// Counts `spans` the collector took.
    pub(crate) fn spans_sent(&self, spans: u64) {
        self.spans_sent.local().add(spans);
    }

    /// Counts `spans` that never reached the collector, for `why`.
    pub(crate) fn spans_dropped(&self, why: SpansDropped, spans: u64) {
        if let Some(counter) = self.spans_dropped.local().get(why as usize) {
            counter.add(spans);
        }
    }

    /// This thread's shard of the counters in a rate limit's slot.
    pub(crate) fn limit(&self, slot: usize) -> Option<&LimitCounters> {
        self.limits.get(slot)?.get().map(Sharded::local)
    }

    /// The requests the rate limit in `slot` let through without a key, every worker's.
    pub(crate) fn unkeyed(&self, slot: usize) -> Option<u64> {
        Some(
            self.limits
                .get(slot)?
                .get()?
                .sum(|shard| shard.unkeyed.get()),
        )
    }

    /// Whether `slot` is shared by the limits past those whose counts are kept apart.
    pub(crate) fn is_overflow(slot: usize) -> bool {
        slot == OVERFLOW_SLOT
    }

    /// The slot of the rate limit of that name, which it keeps for good. For reloads: it
    /// takes a lock and may allocate.
    pub(crate) fn limit_slot(&self, name: &str) -> usize {
        let mut slots = self
            .limit_slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let slot = match slots.get(name) {
            Some(slot) => *slot,
            None => {
                // Slot zero is the one that is shared, so names start at one.
                let next = slots.len() + 1;
                if next >= self.limits.len() {
                    OVERFLOW_SLOT
                } else {
                    slots.insert(name.to_owned(), next);
                    next
                }
            }
        };
        if let Some(series) = self.limits.get(slot) {
            series.get_or_init(|| Sharded::new(self.shards));
        }
        slot
    }

    /// How many are watching its requests (08 §4), so that a tap left on is seen.
    pub(crate) fn render_taps(taps: usize) -> String {
        let mut scrape = Exposition::new();
        let name = "edgerush_taps";
        let help = "Taps attached: who is being shown requests by `edgerush tap`.";
        scrape.family(name, Kind::Gauge, help);
        scrape.sample(name, &[], taps as u64);
        scrape.finish()
    }

    /// The scrape's refused endpoints: for each upstream of the current config with any, how
    /// many of its addresses discovered or resolved are not sent to, by why (03 §6).
    pub(crate) fn render_refused(refused: &[(&str, &'static str, usize)]) -> String {
        let mut scrape = Exposition::new();
        let name = "edgerush_upstream_refused_endpoints";
        let help = "Addresses discovered or resolved that are not sent to: unspecified, \
                    loopback, link-local, multicast, a cloud's metadata service, the data \
                    plane's own, the API server's or the gateway's own pods' or Services'.";
        scrape.family(name, Kind::Gauge, help);
        for (upstream, reason, count) in refused {
            let labels = [("upstream", *upstream), ("reason", *reason)];
            scrape.sample(name, &labels, *count as u64);
        }
        scrape.finish()
    }

    /// The scrape's backend protection (25 §8): for each protected upstream of the current
    /// config, by its name, the slot it has and the requests in flight to its endpoints,
    /// every worker's, as their shared counts have them — a count a Service's ports share
    /// shows under each of them. Nothing per endpoint: pods come and go, and every rollout
    /// would add series. Upstreams that share a series are shown once, their requests in
    /// flight summed.
    pub(crate) fn render_protected(&self, protected: &[(&str, usize, u64)]) -> String {
        let mut shown: Vec<(&str, usize, u64)> = Vec::new();
        for (upstream, slot, in_flight) in protected {
            let upstream = if *slot == OVERFLOW_SLOT {
                OVERFLOW_NAME
            } else {
                upstream
            };
            match shown
                .iter_mut()
                .find(|(name, at, _)| (*name, *at) == (upstream, *slot))
            {
                Some((_, _, sum)) => *sum += in_flight,
                None => shown.push((upstream, *slot, *in_flight)),
            }
        }
        let mut scrape = Exposition::new();
        if shown.is_empty() {
            return scrape.finish();
        }
        let series = |slot: usize| self.upstreams.get(slot).and_then(OnceLock::get);
        let name = "edgerush_upstream_protection_in_flight";
        let help = "Requests in flight to the upstream's endpoints from this data plane, as \
                    the counts its protection holds them to have them.";
        scrape.family(name, Kind::Gauge, help);
        for (upstream, _, in_flight) in &shown {
            scrape.sample(name, &[("upstream", *upstream)], *in_flight);
        }
        let name = "edgerush_upstream_protection_refused_total";
        let help = "Requests answered 503 by the upstream's protection, by why: every \
                    endpoint they could go to was full, and its queue too or it has none; or \
                    they waited in its queue as long as they may.";
        scrape.family(name, Kind::Counter, help);
        for (upstream, slot, _) in &shown {
            let Some(series) = series(*slot) else {
                continue;
            };
            let reasons = [
                ("backend_full", series.sum(|shard| shard.full.get())),
                (
                    "backend_queue_full",
                    series.sum(|shard| shard.queue_full.get()),
                ),
                (
                    "backend_queue_timeout",
                    series.sum(|shard| shard.queue_timeout.get()),
                ),
            ];
            for (reason, count) in reasons {
                let labels = [("upstream", *upstream), ("reason", reason)];
                scrape.sample(name, &labels, count);
            }
        }
        let name = "edgerush_upstream_protection_queued_total";
        let help = "Requests that found every endpoint of the upstream full and waited in \
                    its queue.";
        scrape.family(name, Kind::Counter, help);
        for (upstream, slot, _) in &shown {
            let Some(series) = series(*slot) else {
                continue;
            };
            let labels = [("upstream", *upstream)];
            scrape.sample(name, &labels, series.sum(|shard| shard.queued.get()));
        }
        let name = "edgerush_upstream_protection_queue_wait_seconds";
        let help = "How long requests waited in the upstream's queue: those that left it \
                    for an endpoint or out of time.";
        scrape.family(name, Kind::Histogram, help);
        for (upstream, slot, _) in &shown {
            let Some(series) = series(*slot) else {
                continue;
            };
            // Added up bucket by bucket over the shards.
            let mut counts = [0_u64; HEAD_TIME_BOUNDS.len() + 1];
            for shard in series.shards() {
                for (total, count) in counts.iter_mut().zip(shard.queue_wait.counts()) {
                    *total = total.wrapping_add(count);
                }
            }
            scrape.histogram(
                name,
                &[("upstream", *upstream)],
                HEAD_TIME_BOUNDS.map(seconds),
                counts,
                seconds(series.sum(|shard| shard.queue_wait.sum())),
            );
        }
        let name = "edgerush_upstream_protection_passed_over_total";
        let help = "Picks that found an endpoint of the upstream full and went to another.";
        scrape.family(name, Kind::Counter, help);
        for (upstream, slot, _) in &shown {
            let Some(series) = series(*slot) else {
                continue;
            };
            let labels = [("upstream", *upstream)];
            scrape.sample(name, &labels, series.sum(|shard| shard.passed_over.get()));
        }
        scrape.finish()
    }

    /// The scrape's session persistence, for `upstreams`, those of the current config that
    /// have it, each with the slot it has and how many of its pods drain: a scrape without
    /// any shows none of it. Upstreams that share a series are shown once, their pods summed.
    pub(crate) fn render_persisting(&self, upstreams: &[(&str, usize, usize)]) -> String {
        let mut scrape = Exposition::new();
        if upstreams.is_empty() {
            return scrape.finish();
        }
        let name = "edgerush_upstream_draining_endpoints";
        let help = "Endpoints whose pods are terminating and still serve, kept for the clients \
                    pinned to them alone.";
        scrape.family(name, Kind::Gauge, help);
        let mut unnamed = None;
        for (upstream, slot, draining) in upstreams {
            if *slot == OVERFLOW_SLOT {
                *unnamed.get_or_insert(0) += *draining as u64;
            } else {
                scrape.sample(name, &[("upstream", *upstream)], *draining as u64);
            }
        }
        if let Some(draining) = unnamed {
            scrape.sample(name, &[("upstream", OVERFLOW_NAME)], draining);
        }
        let name = "edgerush_upstream_session_persistence_total";
        let help = "Requests sent to the upstream, by whether each was kept on the endpoint its \
                    client's cookie names: kept; or sent to another, as a new client, or \
                    because the endpoint is gone, does not serve, or is full.";
        scrape.family(name, Kind::Counter, help);
        let mut shared = false;
        for (upstream, slot, _) in upstreams {
            let upstream = if *slot == OVERFLOW_SLOT {
                if std::mem::replace(&mut shared, true) {
                    continue;
                }
                OVERFLOW_NAME
            } else {
                upstream
            };
            let Some(series) = self.upstreams.get(*slot).and_then(OnceLock::get) else {
                continue;
            };
            for (at, outcome) in Persisted::ALL.into_iter().enumerate() {
                let labels = [("upstream", upstream), ("outcome", outcome.label())];
                let count = series.sum(|shard| shard.persisted.get(at).map_or(0, Counter::get));
                scrape.sample(name, &labels, count);
            }
        }
        scrape.finish()
    }

    /// The scrape's consistent hashes, for `upstreams`, those of the current config that have
    /// one, each with the slot it has: a scrape without any shows none of it. Upstreams that
    /// share a series are shown once.
    pub(crate) fn render_hashing(&self, upstreams: &[(&str, usize)]) -> String {
        let mut scrape = Exposition::new();
        if upstreams.is_empty() {
            return scrape.finish();
        }
        let name = "edgerush_upstream_consistent_hash_total";
        let help = "Requests sent to the upstream, by where each went: to its key's own \
                    endpoint; to the next in line for its key, because its own is full or does \
                    not serve; where the balancer chose, having no key; or where its client is \
                    pinned by session persistence.";
        scrape.family(name, Kind::Counter, help);
        let mut shared = false;
        for (upstream, slot) in upstreams {
            let upstream = if *slot == OVERFLOW_SLOT {
                if std::mem::replace(&mut shared, true) {
                    continue;
                }
                OVERFLOW_NAME
            } else {
                upstream
            };
            let Some(series) = self.upstreams.get(*slot).and_then(OnceLock::get) else {
                continue;
            };
            for (at, outcome) in Hashed::ALL.into_iter().enumerate() {
                let labels = [("upstream", upstream), ("outcome", outcome.label())];
                let count = series.sum(|shard| shard.hashed.get(at).map_or(0, Counter::get));
                scrape.sample(name, &labels, count);
            }
        }
        scrape.finish()
    }

    /// The scrape's rate limits: those of the current config by their names, each with the
    /// slot it has and whether it is a dry run, which alone shows `dry_run_refused` and
    /// `dry_run_uncounted`; and
    /// what the workers' keys hold against `max_key_bytes`, the data plane's.
    pub(crate) fn render_limits(
        &self,
        limits: &[(&str, usize, bool)],
        max_key_bytes: u64,
    ) -> String {
        let mut scrape = Exposition::new();
        let name = "edgerush_rate_limit_key_bytes";
        let help = "Bytes the rate limits' keys take in memory, every worker's, worked out from \
                    what each key keeps.";
        scrape.family(name, Kind::Gauge, help);
        let bytes = self.limiters.sum(|shard| shard.key_bytes.get());
        scrape.sample(name, &[], bytes.max(0).cast_unsigned());
        let name = "edgerush_rate_limit_max_key_bytes";
        let help = "Bytes the rate limits' keys may hold, held once by the process.";
        scrape.family(name, Kind::Gauge, help);
        scrape.sample(name, &[], max_key_bytes);
        let name = "edgerush_rate_limit_keys";
        scrape.family(
            name,
            Kind::Gauge,
            "Keys the rate limits hold, every worker's.",
        );
        let keys = self.limiters.sum(|shard| shard.keys.get());
        scrape.sample(name, &[], keys.max(0).cast_unsigned());
        let name = "edgerush_rate_limit_keys_evicted_total";
        let help = "Keys evicted, least recently used first, to keep within the bytes they \
                    may hold; each starts again full.";
        scrape.family(name, Kind::Counter, help);
        scrape.sample(name, &[], self.limiters.sum(|shard| shard.evicted.get()));
        let name = "edgerush_rate_limit_hits_forgiven_total";
        let help = "Hits given up without the rate-limiting service being seen to apply them: \
                    those of keys evicted to keep within the bytes they may hold, and of \
                    reports unanswered for a refill time. At most what was lost, as a lost \
                    answer may leave one applied unseen.";
        scrape.family(name, Kind::Counter, help);
        scrape.sample(name, &[], self.limiters.sum(|shard| shard.forgiven.get()));
        // Limits that share a series are shown once, under a name of its own.
        let mut shown: Vec<(&str, usize, bool)> = Vec::new();
        for (limit, slot, dry_run) in limits {
            let limit = if *slot == OVERFLOW_SLOT {
                OVERFLOW_NAME
            } else {
                limit
            };
            match shown
                .iter_mut()
                .find(|(name, at, _)| (*name, *at) == (limit, *slot))
            {
                // Shared, it shows what any of its limits does.
                Some((_, _, shared)) => *shared |= *dry_run,
                None => shown.push((limit, *slot, *dry_run)),
            }
        }
        let name = "edgerush_rate_limit_decisions_total";
        let help = "Requests decided under the rate limit, by outcome: admitted, counted under \
                    every limit a request was under; refused, counted under every limit that \
                    was out of room; unkeyed, those it had no key for, a claim the token does \
                    not state, say, let through by it uncounted; dry_run_refused, those a dry \
                    run had no room for and let go on; dry_run_uncounted, those a dry run \
                    could not decide in time and let go on uncounted.";
        scrape.family(name, Kind::Counter, help);
        for (limit, slot, dry_run) in shown {
            let Some(series) = self.limits.get(slot).and_then(OnceLock::get) else {
                continue;
            };
            let labels = [("limit", limit), ("outcome", "admitted")];
            scrape.sample(name, &labels, series.sum(|shard| shard.admitted.get()));
            let labels = [("limit", limit), ("outcome", "refused")];
            scrape.sample(name, &labels, series.sum(|shard| shard.refused.get()));
            let labels = [("limit", limit), ("outcome", "unkeyed")];
            scrape.sample(name, &labels, series.sum(|shard| shard.unkeyed.get()));
            if dry_run {
                let labels = [("limit", limit), ("outcome", "dry_run_refused")];
                scrape.sample(
                    name,
                    &labels,
                    series.sum(|shard| shard.dry_run_refused.get()),
                );
                let labels = [("limit", limit), ("outcome", "dry_run_uncounted")];
                scrape.sample(
                    name,
                    &labels,
                    series.sum(|shard| shard.dry_run_uncounted.get()),
                );
            }
        }
        scrape.finish()
    }

    /// The slot of the upstream of that name, which it keeps for good. For reloads: it
    /// takes a lock and may allocate.
    pub(crate) fn upstream_slot(&self, name: &str) -> usize {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = match slots.get(name) {
            Some(slot) => *slot,
            None => {
                // Slot zero is the one that is shared, so names start at one.
                let next = slots.len() + 1;
                if next >= self.upstreams.len() {
                    OVERFLOW_SLOT
                } else {
                    slots.insert(name.to_owned(), next);
                    next
                }
            }
        };
        if let Some(series) = self.upstreams.get(slot) {
            series.get_or_init(|| Sharded::new(self.shards));
        }
        slot
    }

    /// The scrape: the listeners by their names, by the slot each has, and the upstreams of
    /// the current config by theirs, each with the slot it has; and, for the upstreams of
    /// the current config, how many of their endpoints pass their checks and how many are
    /// set aside.
    pub(crate) fn render(
        &self,
        listeners: &[Option<String>],
        upstreams: &[(&str, usize)],
        endpoints: &[(&str, usize, usize)],
    ) -> String {
        let mut scrape = Exposition::new();
        let listeners = || {
            listeners
                .iter()
                .zip(&self.listeners)
                .filter_map(|(name, series)| Some((name.as_ref()?, series.get()?)))
        };

        let name = "edgerush_listener_connections_accepted_total";
        scrape.family(name, Kind::Counter, "Connections accepted.");
        for (listener, series) in listeners() {
            let labels = [("listener", listener.as_str())];
            scrape.sample(name, &labels, series.sum(|shard| shard.accepted.get()));
        }
        let name = "edgerush_listener_connections_active";
        scrape.family(name, Kind::Gauge, "Connections that are open.");
        for (listener, series) in listeners() {
            let labels = [("listener", listener.as_str())];
            scrape.sample(name, &labels, series.sum(|shard| shard.active.get()));
        }
        let name = "edgerush_listener_accept_errors_total";
        scrape.family(
            name,
            Kind::Counter,
            "Connections that could not be accepted.",
        );
        for (listener, series) in listeners() {
            let labels = [("listener", listener.as_str())];
            scrape.sample(name, &labels, series.sum(|shard| shard.accept_errors.get()));
        }
        let name = "edgerush_listener_backlog";
        let help = "The backlog the listener's sockets are given, every worker's together: \
                    each worker's follows the room its connections have left, 16 at the \
                    least, 1,024 at the most.";
        scrape.family(name, Kind::Gauge, help);
        for (listener, series) in listeners() {
            let labels = [("listener", listener.as_str())];
            scrape.sample(name, &labels, series.sum(|shard| shard.backlog.get()));
        }
        let name = "edgerush_listener_accept_paused_total";
        let help = "Times the listener stopped accepting, its next connections left in the \
                    kernel's backlog: for holding its fair share of the workers' room, or \
                    for every worker being at its cap.";
        scrape.family(name, Kind::Counter, help);
        for (listener, series) in listeners() {
            for why in AcceptPause::ALL {
                let labels = [("listener", listener.as_str()), ("reason", why.name())];
                let count = |shard: &ListenerCounters| {
                    shard.paused.get(why as usize).map_or(0, Counter::get)
                };
                scrape.sample(name, &labels, series.sum(count));
            }
        }
        let name = "edgerush_listener_responses_total";
        let help = "Responses sent, the upstreams' and the gateway's own, by status class.";
        scrape.family(name, Kind::Counter, help);
        for (listener, series) in listeners() {
            for (position, class) in CLASSES.iter().enumerate() {
                let labels = [("listener", listener.as_str()), ("class", class)];
                let count = |shard: &ListenerCounters| {
                    shard.responses.get(position).map_or(0, Counter::get)
                };
                scrape.sample(name, &labels, series.sum(count));
            }
        }
        let name = "edgerush_listener_local_answers_total";
        let help = "Responses that are the gateway's own, by the reason for them.";
        scrape.family(name, Kind::Counter, help);
        for (listener, series) in listeners() {
            for (position, answer) in Answer::ALL.iter().enumerate() {
                let labels = [("listener", listener.as_str()), ("reason", answer.label())];
                let count = |shard: &ListenerCounters| {
                    shard.answers.0.get(position).map_or(0, Counter::get)
                };
                scrape.sample(name, &labels, series.sum(count));
            }
            for (position, why) in RequestError::NAMES.iter().enumerate() {
                // Counted under the core's reason of the same name.
                if Answer::ALL.iter().any(|answer| answer.label() == *why) {
                    continue;
                }
                let labels = [("listener", listener.as_str()), ("reason", *why)];
                let count =
                    |shard: &ListenerCounters| shard.refusals.get(position).map_or(0, Counter::get);
                scrape.sample(name, &labels, series.sum(count));
            }
        }
        let name = "edgerush_listener_connections_closed_total";
        let help = "Connections the gateway closed with what was under way on them, by \
                    why: drained at the drain's bound, for the worker's storage running out \
                    (exhausted), for their clients' resets, or for their clients going on \
                    opening streams past their limit (too_many_refused), for their clients \
                    not acknowledging their settings in time (settings_timeout), or for \
                    their clients going on sending what asks for an answer while taking \
                    none of the answers (too_many_owed); and HTTP/1 connections reset part \
                    way through an answer, for its client taking none of it for the write's \
                    idle bound (write_timed_out), or for its body failing after its head \
                    went (upstream_failed, deadline_exceeded, exhausted). A WebSocket's end \
                    is counted among the tunnels'.";
        scrape.family(name, Kind::Counter, help);
        for (listener, series) in listeners() {
            for (position, why) in Cut::ALL.iter().enumerate() {
                let labels = [("listener", listener.as_str()), ("reason", why.label())];
                let count =
                    |shard: &ListenerCounters| shard.closed.get(position).map_or(0, Counter::get);
                scrape.sample(name, &labels, series.sum(count));
            }
        }
        let name = "edgerush_listener_grpc_calls_total";
        let help = "gRPC calls ended, by the status they ended with: the upstream's, or \
                    the gateway's own.";
        scrape.family(name, Kind::Counter, help);
        for (listener, series) in listeners() {
            for (position, status) in NAMES.iter().enumerate() {
                let labels = [("listener", listener.as_str()), ("status", status)];
                let count =
                    |shard: &ListenerCounters| shard.grpc.get(position).map_or(0, Counter::get);
                scrape.sample(name, &labels, series.sum(count));
            }
        }
        let name = "edgerush_listener_compressions_total";
        let help = "Answers their rule has compressed, to clients that accept it, by what \
                    became of them: compressed, in the coding named, or sent as they came for \
                    want of storage for a compressor (no_room).";
        scrape.family(name, Kind::Counter, help);
        for (listener, series) in listeners() {
            for (position, went) in Coded::ALL.iter().enumerate() {
                let labels = [("listener", listener.as_str()), ("outcome", went.label())];
                let count = |shard: &ListenerCounters| {
                    shard.compressions.get(position).map_or(0, Counter::get)
                };
                scrape.sample(name, &labels, series.sum(count));
            }
        }
        let name = "edgerush_listener_compression_read_bytes_total";
        let help = "Bytes read of the answers compressed, as their upstreams sent them.";
        scrape.family(name, Kind::Counter, help);
        for (listener, series) in listeners() {
            let labels = [("listener", listener.as_str())];
            scrape.sample(
                name,
                &labels,
                series.sum(|shard| shard.compression_read.get()),
            );
        }
        let name = "edgerush_listener_compression_written_bytes_total";
        let help = "Bytes written for the answers compressed, before any framing.";
        scrape.family(name, Kind::Counter, help);
        for (listener, series) in listeners() {
            let labels = [("listener", listener.as_str())];
            scrape.sample(
                name,
                &labels,
                series.sum(|shard| shard.compression_written.get()),
            );
        }
        let name = "edgerush_listener_quic_datagrams_total";
        let help = "HTTP/3 datagrams not simply handed to their connection: forwarded to the \
                    worker that owns it, dropped for a full inbox, answered with a Retry or a \
                    version negotiation, or an Initial dropped for no room among its worker's \
                    connections.";
        scrape.family(name, Kind::Counter, help);
        for (listener, series) in listeners() {
            for event in Quic::ALL {
                let labels = [("listener", listener.as_str()), ("event", event.name())];
                let count = |shard: &ListenerCounters| {
                    shard.quic.get(event as usize).map_or(0, Counter::get)
                };
                scrape.sample(name, &labels, series.sum(count));
            }
        }
        let name = "edgerush_listener_tunnels_total";
        let help = "Connections of tcp and tls listeners, and WebSockets, by how they \
                    ended: carried to their close, closed idle or at the drain's bound, \
                    failed part way, or never carried.";
        scrape.family(name, Kind::Counter, help);
        for (listener, series) in listeners() {
            for ended in Tunnel::ALL {
                let labels = [("listener", listener.as_str()), ("outcome", ended.name())];
                let count = |shard: &ListenerCounters| {
                    shard.tunnels.get(ended as usize).map_or(0, Counter::get)
                };
                scrape.sample(name, &labels, series.sum(count));
            }
        }
        let name = "edgerush_listener_udp_sessions_total";
        let help = "Sessions of udp listeners, by how they ended: idle, answered, refused \
                    by their endpoint, drained, or displaced by a new client for want of \
                    room.";
        scrape.family(name, Kind::Counter, help);
        for (listener, series) in listeners() {
            for ended in SessionEnd::ALL {
                let labels = [("listener", listener.as_str()), ("outcome", ended.name())];
                let count = |shard: &ListenerCounters| {
                    shard.sessions.get(ended as usize).map_or(0, Counter::get)
                };
                scrape.sample(name, &labels, series.sum(count));
            }
        }
        let name = "edgerush_listener_udp_datagrams_dropped_total";
        let help = "Datagrams of udp listeners dropped, nothing sent to the client, by why.";
        scrape.family(name, Kind::Counter, help);
        for (listener, series) in listeners() {
            for why in Dropped::ALL {
                let labels = [("listener", listener.as_str()), ("reason", why.name())];
                let count = |shard: &ListenerCounters| {
                    shard.dropped.get(why as usize).map_or(0, Counter::get)
                };
                scrape.sample(name, &labels, series.sum(count));
            }
        }
        let name = "edgerush_listener_proxy_headers_total";
        let help = "PROXY protocol headers read at the start of connections, by what came of \
                    them: a sender's used, or left the connection's own ends in use; a \
                    stranger's dropped; or none taken, the connection closed.";
        scrape.family(name, Kind::Counter, help);
        for (listener, series) in listeners() {
            for outcome in ProxyHeader::ALL {
                let labels = [("listener", listener.as_str()), ("outcome", outcome.name())];
                let count = |shard: &ListenerCounters| {
                    shard
                        .proxy_headers
                        .get(outcome as usize)
                        .map_or(0, Counter::get)
                };
                scrape.sample(name, &labels, series.sum(count));
            }
        }
        let name = "edgerush_listener_time_to_response_head_seconds";
        let help = "From a request's head coming in to its response's head going out; \
                    bodies stream beyond it.";
        scrape.family(name, Kind::Histogram, help);
        for (listener, series) in listeners() {
            // Added up bucket by bucket over the shards.
            let mut counts = [0_u64; HEAD_TIME_BOUNDS.len() + 1];
            for shard in series.shards() {
                for (total, count) in counts.iter_mut().zip(shard.head_time.counts()) {
                    *total = total.wrapping_add(count);
                }
            }
            scrape.histogram(
                name,
                &[("listener", listener.as_str())],
                HEAD_TIME_BOUNDS.map(seconds),
                counts,
                seconds(series.sum(|shard| shard.head_time.sum())),
            );
        }

        // Upstreams that share a series are shown once, under a name of its own.
        let mut shown: Vec<(&str, usize)> = Vec::new();
        for (upstream, slot) in upstreams {
            let upstream = if *slot == OVERFLOW_SLOT {
                OVERFLOW_NAME
            } else {
                upstream
            };
            if !shown.contains(&(upstream, *slot)) {
                shown.push((upstream, *slot));
            }
        }
        let upstreams = || {
            shown
                .iter()
                .filter_map(|(upstream, slot)| Some((*upstream, self.upstreams.get(*slot)?.get()?)))
        };
        let name = "edgerush_upstream_requests_total";
        scrape.family(name, Kind::Counter, "Requests sent to the upstream.");
        for (upstream, series) in upstreams() {
            let labels = [("upstream", upstream)];
            scrape.sample(name, &labels, series.sum(|shard| shard.requests.get()));
        }
        let name = "edgerush_upstream_responses_total";
        scrape.family(
            name,
            Kind::Counter,
            "Responses of the upstream, by status class.",
        );
        for (upstream, series) in upstreams() {
            for (position, class) in CLASSES.iter().enumerate() {
                let labels = [("upstream", upstream), ("class", class)];
                let count = |shard: &UpstreamCounters| {
                    shard.responses.get(position).map_or(0, Counter::get)
                };
                scrape.sample(name, &labels, series.sum(count));
            }
        }
        let name = "edgerush_upstream_failures_total";
        let help = "Requests the upstream did not answer: not reached, or not in HTTP.";
        scrape.family(name, Kind::Counter, help);
        for (upstream, series) in upstreams() {
            let labels = [("upstream", upstream)];
            scrape.sample(name, &labels, series.sum(|shard| shard.failures.get()));
        }

        let name = "edgerush_upstream_body_failures_total";
        let help = "Answers whose head was handed on and whose body then failed.";
        scrape.family(name, Kind::Counter, help);
        for (upstream, series) in upstreams() {
            let labels = [("upstream", upstream)];
            scrape.sample(name, &labels, series.sum(|shard| shard.body_failures.get()));
        }

        let name = "edgerush_upstream_connections_reset_total";
        let help = "Connections to the upstream let go of other than closed in order, part \
                    way through an exchange or after it failed, and so reset.";
        scrape.family(name, Kind::Counter, help);
        for (upstream, series) in upstreams() {
            let labels = [("upstream", upstream)];
            scrape.sample(name, &labels, series.sum(|shard| shard.resets.get()));
        }

        let name = "edgerush_upstream_retries_total";
        let help = "Requests sent again: never processed by the upstream, their kept connection closed as they went, or a rule's retry.";
        scrape.family(name, Kind::Counter, help);
        for (upstream, series) in upstreams() {
            let labels = [("upstream", upstream)];
            scrape.sample(name, &labels, series.sum(|shard| shard.retries.get()));
        }

        let name = "edgerush_upstream_retries_refused_total";
        let help = "Retries a rule's retry wanted and did not get, by why.";
        scrape.family(name, Kind::Counter, help);
        for (upstream, series) in upstreams() {
            for (reason, count) in [
                (
                    "budget",
                    series.sum(|shard| shard.retries_over_budget.get()),
                ),
                ("body", series.sum(|shard| shard.retries_unkept.get())),
                ("deadline", series.sum(|shard| shard.retries_deadline.get())),
                ("busy", series.sum(|shard| shard.retries_busy.get())),
                ("nowhere", series.sum(|shard| shard.retries_nowhere.get())),
                ("backend_full", series.sum(|shard| shard.retries_full.get())),
            ] {
                scrape.sample(name, &[("upstream", upstream), ("reason", reason)], count);
            }
        }

        let name = "edgerush_upstream_mirrors_given_up_total";
        let help = "Copies of requests a mirror to the upstream did not send or finish, by why.";
        scrape.family(name, Kind::Counter, help);
        for (upstream, series) in upstreams() {
            for (reason, count) in [
                ("busy", series.sum(|shard| shard.mirrors_busy.get())),
                ("behind", series.sum(|shard| shard.mirrors_behind.get())),
                ("nowhere", series.sum(|shard| shard.mirrors_nowhere.get())),
                (
                    "credentials",
                    series.sum(|shard| shard.mirrors_credentials.get()),
                ),
                ("upgrade", series.sum(|shard| shard.mirrors_upgrade.get())),
                ("backend_full", series.sum(|shard| shard.mirrors_full.get())),
            ] {
                scrape.sample(name, &[("upstream", upstream), ("reason", reason)], count);
            }
        }

        let name = "edgerush_upstream_set_asides_total";
        let help = "Endpoints set aside because a try could not connect to them, by why: \
                    the connect failed, or no local port was free to them.";
        scrape.family(name, Kind::Counter, help);
        for (upstream, series) in upstreams() {
            for (reason, count) in [
                ("connect", series.sum(|shard| shard.set_asides.get())),
                (
                    "no_port",
                    series.sum(|shard| shard.set_asides_no_port.get()),
                ),
            ] {
                scrape.sample(name, &[("upstream", upstream), ("reason", reason)], count);
            }
        }

        let name = "edgerush_upstream_external_auth_headers_skipped_total";
        let help = "Headers an external authorization service's gRPC answers named that are \
                    the gateway's own, or pseudo-headers: skipped, never changed.";
        scrape.family(name, Kind::Counter, help);
        for (upstream, series) in upstreams() {
            let count = series.sum(|shard| shard.external_auth_headers_skipped.get());
            scrape.sample(name, &[("upstream", upstream)], count);
        }

        let name = "edgerush_upstream_healthy_endpoints";
        let help = "Endpoints the health checks, if any, say serve.";
        scrape.family(name, Kind::Gauge, help);
        for (upstream, serving, _) in endpoints {
            scrape.sample(name, &[("upstream", upstream)], *serving as u64);
        }

        let name = "edgerush_upstream_set_aside_endpoints";
        let help = "Endpoints set aside until a connect probe gets through.";
        scrape.family(name, Kind::Gauge, help);
        for (upstream, _, aside) in endpoints {
            scrape.sample(name, &[("upstream", upstream)], *aside as u64);
        }

        let name = "edgerush_upstream_exchanges_stopped_total";
        let help = "Exchanges by EdgeRush's own path that ended without an answer.";
        scrape.family(name, Kind::Counter, help);
        for why in Stopped::ALL {
            let labels = [("reason", why.name())];
            let count = |shard: &[Counter; Stopped::ALL.len()]| shard[why as usize].get();
            scrape.sample(name, &labels, self.stopped.sum(count));
        }

        let name = "edgerush_upstream_connections_total";
        let help = "Connections to upstreams, by what became of each.";
        scrape.family(name, Kind::Counter, help);
        for what in Socket::ALL {
            let labels = [("state", what.name())];
            let count = |shard: &[Counter; Socket::ALL.len()]| shard[what as usize].get();
            scrape.sample(name, &labels, self.connections.sum(count));
        }

        let name = "edgerush_upstream_tls_handshakes_total";
        let help = "Handshakes of connections opened to upstreams over TLS, by whether each resumed a session.";
        scrape.family(name, Kind::Counter, help);
        for resumed in [false, true] {
            let labels = [("resumed", if resumed { "true" } else { "false" })];
            scrape.sample(name, &labels, self.handshakes.of(resumed));
        }

        let name = "edgerush_upstream_receive_buffer_bytes";
        let help = "What an HTTP/1 upstream or a tunnel's backend may send each connection \
                    ahead of the gateway reading it, which the kernel takes twice in memory: \
                    1 MiB, or the node's net.core.rmem_max where that is less, and 0 off \
                    Linux, where none is held.";
        scrape.family(name, Kind::Gauge, help);
        let held = crate::sockets::receive_buffer().unwrap_or(0);
        scrape.sample(name, &[], held as u64);

        let name = "edgerush_upstream_exchanges_active";
        let help = "Exchanges a worker has in hand, as its last sweep found them.";
        scrape.family(name, Kind::Gauge, help);
        scrape.sample(
            name,
            &[],
            self.workers
                .sum(|shard| shard.exchanges.get().max(0).cast_unsigned()),
        );
        let name = "edgerush_upstream_connections_idle";
        let help = "Connections a worker is keeping, as its last sweep found them.";
        scrape.family(name, Kind::Gauge, help);
        scrape.sample(
            name,
            &[],
            self.workers
                .sum(|shard| shard.idle.get().max(0).cast_unsigned()),
        );
        let name = "edgerush_worker_storage_bytes";
        let help = "Bytes of application storage the workers held just before their last sweeps.";
        scrape.family(name, Kind::Gauge, help);
        scrape.sample(
            name,
            &[],
            self.workers
                .sum(|shard| shard.storage.get().max(0).cast_unsigned()),
        );
        let name = "edgerush_worker_unacknowledged_bytes";
        let help = "Of the storage the workers held just before their last sweeps, the bytes \
                    their sockets held unacknowledged, charged before they were handed to the \
                    kernel; zero without a memory limit.";
        scrape.family(name, Kind::Gauge, help);
        scrape.sample(
            name,
            &[],
            self.workers
                .sum(|shard| shard.unacked.get().max(0).cast_unsigned()),
        );
        let name = "edgerush_worker_unread_bytes";
        let help = "Of the storage the workers held just before their last sweeps, the bytes \
                    charged for what the kernel held unread for their sockets while they were \
                    not read: a socket's receive buffer, from a stop until it is read empty, \
                    or reserved; zero without a memory limit.";
        scrape.family(name, Kind::Gauge, help);
        scrape.sample(
            name,
            &[],
            self.workers
                .sum(|shard| shard.unread.get().max(0).cast_unsigned()),
        );
        let name = "edgerush_worker_socket_rest_bytes";
        let help = "Of the storage the workers held just before their last sweeps, the bytes \
                    charged for what the pod's sockets held past what the workers charged for \
                    their sockets' unacknowledged and unread bytes: sockets let go of that the \
                    kernel still holds, UDP sockets' queues, receive queues read as they fill. \
                    Read from the pod's cgroup's memory.stat once a second and shared among the \
                    workers; zero without a memory limit.";
        scrape.family(name, Kind::Gauge, help);
        scrape.sample(
            name,
            &[],
            self.workers
                .sum(|shard| shard.sockets.get().max(0).cast_unsigned()),
        );
        let name = "edgerush_worker_unacknowledged_waits_total";
        let help = "Times a worker's socket waited for storage to have room for what it hands \
                    the kernel: past its first 64 KiB unacknowledged once storage is seven \
                    eighths held, or any once storage is full.";
        scrape.family(name, Kind::Counter, help);
        scrape.sample(name, &[], self.workers.sum(|shard| shard.waited.get()));

        let name = "edgerush_access_log_dropped_total";
        let help = "Access-log records dropped, by why.";
        scrape.family(name, Kind::Counter, help);
        for why in LogsDropped::ALL {
            let labels = [("reason", why.name())];
            let count = |shard: &[Counter; LogsDropped::ALL.len()]| shard[why as usize].get();
            scrape.sample(name, &labels, self.logs_dropped.sum(count));
        }
        let name = "edgerush_trace_spans_sent_total";
        let help = "Spans of sampled requests the trace collector took.";
        scrape.family(name, Kind::Counter, help);
        scrape.sample(name, &[], self.spans_sent.sum(Counter::get));
        let name = "edgerush_trace_spans_dropped_total";
        let help = "Spans of sampled requests that never reached the trace collector, by why.";
        scrape.family(name, Kind::Counter, help);
        for why in SpansDropped::ALL {
            let labels = [("reason", why.name())];
            let count = |shard: &[Counter; SpansDropped::ALL.len()]| shard[why as usize].get();
            scrape.sample(name, &labels, self.spans_dropped.sum(count));
        }

        let name = "edgerush_config_reloads_total";
        scrape.family(name, Kind::Counter, "Configs taken over while running.");
        scrape.sample(name, &[], self.reloads.get());
        let name = "edgerush_config_last_reload_timestamp_seconds";
        let help = "When the last config was taken over; zero if none has been.";
        scrape.family(name, Kind::Gauge, help);
        scrape.sample(name, &[], self.last_reload.load(Ordering::Relaxed));
        scrape.finish()
    }
}

/// Nanoseconds as seconds, for writing out. What is lost beyond 2⁵³ does not show.
fn seconds(nanoseconds: u64) -> f64 {
    nanoseconds as f64 / 1e9
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Metrics of two listeners, in the first two of three slots.
    fn metrics() -> Metrics {
        let metrics = Metrics::new(NonZeroUsize::new(4).unwrap(), 3);
        metrics.listen(0);
        metrics.listen(1);
        metrics
    }

    #[test]
    fn a_status_is_counted_in_its_class() {
        for (status, class) in [
            (100, 0),
            (200, 1),
            (204, 1),
            (301, 2),
            (404, 3),
            (599, 4),
            (999, 4),
        ] {
            assert_eq!(
                class_of(StatusCode::from_u16(status).unwrap()),
                class,
                "{status}"
            );
        }
    }

    #[test]
    fn every_rejection_of_the_core_is_an_answer_with_the_same_status() {
        use crate::{ConnectionError, HostError};
        use edgerush_router::NormaliseError;
        for rejection in [
            Rejection::Host(HostError::Missing),
            Rejection::Path(NormaliseError::Backslash),
            Rejection::Connection(ConnectionError::Malformed),
            Rejection::Target,
            Rejection::NoRoute,
            Rejection::NoBackend,
            Rejection::InvalidBackend,
            Rejection::Edits,
        ] {
            assert_eq!(
                Answer::from(rejection).status(),
                rejection.status(),
                "{rejection:?}"
            );
        }
        assert_eq!(Answer::NoEndpoints.status(), 503);
        assert_eq!(Answer::BackendFull.status(), 503, "never 429 (25 §8)");
        assert_eq!(Answer::UpstreamFailed.status(), 502);
    }

    /// A try that ran out of time is a gateway timeout, and a call's deadline exceeded: not
    /// the `UNAVAILABLE` of an upstream that could not be reached, which is what would be
    /// sent again.
    #[test]
    fn a_try_that_ran_out_of_time_is_a_504() {
        assert_eq!(Answer::UpstreamTimedOut.status(), 504);
        assert_eq!(Answer::UpstreamTimedOut.label(), "upstream_timed_out");
        assert_eq!(Answer::UpstreamTimedOut.grpc().0, Code::DeadlineExceeded);
    }

    /// An invalid backend's share is answered 500, and a call `UNAVAILABLE`, as a rule
    /// with no backend is.
    #[test]
    fn an_invalid_backend_is_a_500_and_unavailable() {
        assert_eq!(Answer::InvalidBackend.status(), 500);
        assert_eq!(Answer::InvalidBackend.grpc().0, Code::Unavailable);
        assert_eq!(Answer::InvalidBackend.label(), "invalid_backend");
    }

    #[test]
    fn answers_have_labels_of_their_own() {
        let mut labels: Vec<&str> = Answer::ALL.iter().map(|answer| answer.label()).collect();
        labels.sort_unstable();
        labels.dedup();
        assert_eq!(labels.len(), Answer::ALL.len());
    }

    #[test]
    fn an_upstream_keeps_the_slot_its_name_was_given() {
        let metrics = metrics();
        let cart = metrics.upstream_slot("cart");
        let pages = metrics.upstream_slot("pages");
        assert_ne!(cart, pages);
        assert_ne!(cart, OVERFLOW_SLOT);
        assert_eq!(metrics.upstream_slot("cart"), cart);
        assert!(metrics.upstream(cart).is_some());
        assert!(metrics.upstream(UPSTREAM_SLOTS - 1).is_none());
        assert!(metrics.upstream(UPSTREAM_SLOTS).is_none());
    }

    #[test]
    fn upstreams_beyond_the_slots_share_one_series() {
        let metrics = metrics();
        let slots: Vec<usize> = (0..UPSTREAM_SLOTS + 10)
            .map(|upstream| metrics.upstream_slot(&format!("upstream-{upstream}")))
            .collect();
        let own = slots.iter().filter(|slot| **slot != OVERFLOW_SLOT).count();
        assert_eq!(own, UPSTREAM_SLOTS - 1);
        assert_eq!(slots.last(), Some(&OVERFLOW_SLOT));
        // The names that came first still have their own.
        assert_eq!(metrics.upstream_slot("upstream-0"), slots[0]);

        metrics.upstream(OVERFLOW_SLOT).unwrap().requests.inc();
        let scrape = metrics.render(
            &[],
            &[("late-a", OVERFLOW_SLOT), ("late-b", OVERFLOW_SLOT)],
            &[],
        );
        let line = "edgerush_upstream_requests_total{upstream=\"_overflow\"} 1\n";
        assert_eq!(scrape.matches(line).count(), 1, "{scrape}");
        assert!(!scrape.contains("late-a"), "{scrape}");
    }

    /// A limit's name keeps its slot, so its counts go on through a reload; limits beyond the
    /// slots share one series.
    #[test]
    fn a_limit_keeps_its_slot_and_those_beyond_the_slots_share_one() {
        let metrics = metrics();
        let writes = metrics.limit_slot("writes");
        assert_ne!(writes, OVERFLOW_SLOT);
        assert_eq!(metrics.limit_slot("writes"), writes);
        metrics.limit(writes).unwrap().admitted.inc();
        metrics.limit(writes).unwrap().refused.inc();
        metrics.limit(writes).unwrap().refused.inc();
        let slots: Vec<usize> = (0..LIMIT_SLOTS + 10)
            .map(|limit| metrics.limit_slot(&format!("limit-{limit}")))
            .collect();
        let own = slots.iter().filter(|slot| **slot != OVERFLOW_SLOT).count();
        assert_eq!(own, LIMIT_SLOTS - 2, "writes holds one");
        assert_eq!(slots.last(), Some(&OVERFLOW_SLOT));

        metrics.limit(OVERFLOW_SLOT).unwrap().admitted.inc();
        metrics.limit(writes).unwrap().unkeyed.inc();
        let scrape = metrics.render_limits(
            &[
                ("writes", writes, false),
                ("late-a", OVERFLOW_SLOT, false),
                ("late-b", OVERFLOW_SLOT, false),
            ],
            1 << 20,
        );
        for line in [
            "edgerush_rate_limit_decisions_total{limit=\"writes\",outcome=\"admitted\"} 1\n",
            "edgerush_rate_limit_decisions_total{limit=\"writes\",outcome=\"refused\"} 2\n",
            "edgerush_rate_limit_decisions_total{limit=\"writes\",outcome=\"unkeyed\"} 1\n",
            "edgerush_rate_limit_decisions_total{limit=\"_overflow\",outcome=\"admitted\"} 1\n",
        ] {
            assert_eq!(scrape.matches(line).count(), 1, "{line}{scrape}");
        }
        assert!(!scrape.contains("late-a"), "{scrape}");
    }

    /// A worker's limiter says what its keys hold; the scrape adds the workers up and shows
    /// the data plane's bound beside it. A limiter made afresh counts its evictions anew,
    /// and none are lost or counted twice.
    #[test]
    fn the_rate_limits_keys_are_shown_against_their_bound() {
        let metrics = metrics();
        let said = LimiterSaid::default();
        let usage = |bytes, keys, evicted, forgiven| Usage {
            bytes,
            keys,
            evicted,
            forgiven,
        };
        metrics.limiter().holding(&said, usage(7_000, 20, 3, 10));
        metrics.limiter().holding(&said, usage(5_000, 14, 5, 12));
        // Made afresh: its counts start again.
        metrics.limiter().holding(&said, usage(1_000, 3, 1, 4));
        let scrape = metrics.render_limits(&[], 1 << 20);
        for line in [
            "edgerush_rate_limit_key_bytes 1000\n",
            "edgerush_rate_limit_max_key_bytes 1048576\n",
            "edgerush_rate_limit_keys 3\n",
            "edgerush_rate_limit_keys_evicted_total 6\n",
            "edgerush_rate_limit_hits_forgiven_total 16\n",
        ] {
            assert!(scrape.contains(line), "{line}{scrape}");
        }
    }

    /// Every family's help is one sentence as written, with no run of spaces left in it by a
    /// line of the source that lost its `\` and carried its indentation into the text.
    #[test]
    fn help_has_no_runs_of_spaces() {
        let metrics = metrics();
        let writes = metrics.limit_slot("writes");
        let scrape = metrics.render(&[Some("web".to_owned())], &[("cart", 1)], &[("cart", 1, 0)])
            + &metrics.render_limits(&[("writes", writes, true)], 1 << 20);
        let broken: Vec<&str> = scrape
            .lines()
            .filter(|line| line.starts_with("# HELP") && line.contains("  "))
            .collect();
        assert!(broken.is_empty(), "{broken:#?}");
    }

    /// What the node allows an upstream socket held to the receive buffer, as read back at
    /// the start (03 §9).
    #[test]
    fn a_scrape_shows_the_receive_buffer_the_node_allows() {
        let scrape = metrics().render(&[], &[], &[]);
        let held = crate::sockets::receive_buffer().unwrap_or(0);
        #[cfg(target_os = "linux")]
        assert!(held > 0);
        assert!(
            scrape.contains(&format!(
                "\n# TYPE edgerush_upstream_receive_buffer_bytes gauge\nedgerush_upstream_receive_buffer_bytes {held}\n"
            )),
            "{scrape}"
        );
    }

    #[test]
    fn a_scrape_shows_what_was_counted() {
        let metrics = metrics();
        let listeners = [Some("admin".to_owned()), Some("web".to_owned()), None];
        let cart = metrics.upstream_slot("cart");

        let web = metrics.listener(1).unwrap();
        web.accepted.inc();
        web.active.inc();
        web.responded(StatusCode::OK, 700_000);
        web.responded(StatusCode::NOT_FOUND, 90_000);
        web.answered(Answer::NoRoute);
        web.quic(Quic::Forwarded);
        web.quic(Quic::Forwarded);
        web.quic(Quic::Retry);
        web.session(SessionEnd::Idle);
        web.session(SessionEnd::Answered);
        web.dropped(Dropped::SendFull);
        web.dropped(Dropped::SendFull);
        let upstream = metrics.upstream(cart).unwrap();
        upstream.requests.inc();
        upstream.responded(StatusCode::OK);
        metrics.reloads.inc();

        let scrape = metrics.render(&listeners, &[("cart", cart)], &[]);
        for line in [
            "# TYPE edgerush_listener_responses_total counter\n",
            "edgerush_listener_connections_accepted_total{listener=\"web\"} 1\n",
            "edgerush_listener_connections_accepted_total{listener=\"admin\"} 0\n",
            "edgerush_listener_connections_active{listener=\"web\"} 1\n",
            "edgerush_listener_responses_total{listener=\"web\",class=\"2xx\"} 1\n",
            "edgerush_listener_responses_total{listener=\"web\",class=\"4xx\"} 1\n",
            "edgerush_listener_responses_total{listener=\"web\",class=\"5xx\"} 0\n",
            "edgerush_listener_local_answers_total{listener=\"web\",reason=\"no_route\"} 1\n",
            "edgerush_listener_local_answers_total{listener=\"web\",reason=\"bad_host\"} 0\n",
            "edgerush_listener_quic_datagrams_total{listener=\"web\",event=\"forwarded\"} 2\n",
            "edgerush_listener_quic_datagrams_total{listener=\"web\",event=\"inbox_full\"} 0\n",
            "edgerush_listener_quic_datagrams_total{listener=\"web\",event=\"retry\"} 1\n",
            "edgerush_listener_quic_datagrams_total{listener=\"admin\",event=\"version_negotiation\"} 0\n",
            "edgerush_listener_quic_datagrams_total{listener=\"web\",event=\"no_room\"} 0\n",
            "edgerush_listener_udp_sessions_total{listener=\"web\",outcome=\"idle\"} 1\n",
            "edgerush_listener_udp_sessions_total{listener=\"web\",outcome=\"answered\"} 1\n",
            "edgerush_listener_udp_sessions_total{listener=\"admin\",outcome=\"refused\"} 0\n",
            "edgerush_listener_udp_sessions_total{listener=\"web\",outcome=\"drained\"} 0\n",
            "edgerush_listener_udp_sessions_total{listener=\"web\",outcome=\"displaced\"} 0\n",
            "edgerush_listener_udp_datagrams_dropped_total{listener=\"web\",reason=\"send_full\"} 2\n",
            "edgerush_listener_udp_datagrams_dropped_total{listener=\"web\",reason=\"no_route\"} 0\n",
            "edgerush_listener_udp_datagrams_dropped_total{listener=\"admin\",reason=\"unreachable\"} 0\n",
            "edgerush_listener_udp_datagrams_dropped_total{listener=\"admin\",reason=\"draining\"} 0\n",
            "edgerush_listener_time_to_response_head_seconds_bucket{listener=\"web\",le=\"0.0005\"} 1\n",
            "edgerush_listener_time_to_response_head_seconds_bucket{listener=\"web\",le=\"0.001\"} 2\n",
            "edgerush_listener_time_to_response_head_seconds_bucket{listener=\"web\",le=\"+Inf\"} 2\n",
            "edgerush_listener_time_to_response_head_seconds_sum{listener=\"web\"} 0.00079\n",
            "edgerush_listener_time_to_response_head_seconds_count{listener=\"web\"} 2\n",
            "edgerush_upstream_requests_total{upstream=\"cart\"} 1\n",
            "edgerush_upstream_responses_total{upstream=\"cart\",class=\"2xx\"} 1\n",
            "edgerush_upstream_failures_total{upstream=\"cart\"} 0\n",
            "edgerush_config_reloads_total 1\n",
            "edgerush_config_last_reload_timestamp_seconds 0\n",
        ] {
            assert!(scrape.contains(line), "{line} is not in\n{scrape}");
        }
    }

    #[test]
    fn a_slot_no_listener_has_taken_counts_nothing_and_shows_nothing() {
        let metrics = metrics();
        assert!(metrics.listener(2).is_none());
        assert!(metrics.listener(3).is_none());
        // Named by a config but never taken: nothing to show.
        let named = [Some("admin".to_owned()), None, Some("late".to_owned())];
        let scrape = metrics.render(&named, &[], &[]);
        assert!(scrape.contains("{listener=\"admin\"}"), "{scrape}");
        assert!(!scrape.contains("late"), "{scrape}");

        metrics.listen(2);
        metrics.listener(2).unwrap().accepted.inc();
        let scrape = metrics.render(&named, &[], &[]);
        assert!(
            scrape.contains("edgerush_listener_connections_accepted_total{listener=\"late\"} 1\n"),
            "{scrape}"
        );
        // Taken again, by a listener the slot was freed for, it starts from zero, histogram
        // and all.
        let listener = metrics.listener(2).unwrap();
        listener.responded(StatusCode::OK, 1_000);
        listener.quic(Quic::Negotiation);
        listener.session(SessionEnd::Drained);
        listener.dropped(Dropped::NoRoom);
        metrics.listen(2);
        let scrape = metrics.render(&named, &[], &[]);
        assert!(
            scrape.contains("edgerush_listener_connections_accepted_total{listener=\"late\"} 0\n"),
            "{scrape}"
        );
        let listener = metrics.listener(2).unwrap();
        assert_eq!(listener.head_time.counts().sum::<u64>(), 0);
        assert!(listener.quic.iter().all(|counter| counter.get() == 0));
        assert!(listener.sessions.iter().all(|counter| counter.get() == 0));
        assert!(listener.dropped.iter().all(|counter| counter.get() == 0));
    }

    #[test]
    fn what_is_counted_on_other_threads_shows_too() {
        let metrics = std::sync::Arc::new(metrics());
        let threads: Vec<_> = (0..6)
            .map(|_| {
                let metrics = std::sync::Arc::clone(&metrics);
                std::thread::spawn(move || {
                    metrics
                        .listener(0)
                        .unwrap()
                        .responded(StatusCode::OK, 1_000);
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        let scrape = metrics.render(&[Some("web".to_owned())], &[], &[]);
        let line = "edgerush_listener_responses_total{listener=\"web\",class=\"2xx\"} 6\n";
        assert!(scrape.contains(line), "{scrape}");
    }

    /// What every worker holds adds up on a scrape even when two workers count in one
    /// shard, which a data plane gets when a thread that is not a worker (the health
    /// checker counting a set-aside, the logger an unwritten record) counts before every
    /// worker has. Each worker sweeps twice, saying less the second time, and its sockets'
    /// waits all told, more.
    #[test]
    fn what_workers_hold_adds_up_even_when_two_share_a_shard() {
        use std::collections::HashSet;
        let metrics = Arc::new(Metrics::new(NonZeroUsize::new(2).unwrap(), 1));
        // A worker on a thread of its own: says what it holds, and in which shard.
        let sweeps = |exchanges: usize, storage: usize| {
            let metrics = Arc::clone(&metrics);
            std::thread::spawn(move || {
                let gauges = metrics.worker();
                let said = Said::default();
                let waits = exchanges as u64;
                gauges.holding(
                    &said,
                    exchanges + 2,
                    0,
                    storage * 2,
                    storage,
                    storage,
                    storage,
                    waits,
                );
                gauges.holding(
                    &said,
                    exchanges,
                    0,
                    storage,
                    storage / 4,
                    storage / 2,
                    storage / 8,
                    waits * 3,
                );
                std::ptr::from_ref(gauges) as usize
            })
            .join()
            .unwrap()
        };
        // Workers until two have counted in one shard, which two of any three do here.
        let (mut shards, mut exchanges, mut storage) = (Vec::new(), 0, 0);
        let (mut unacked, mut unread, mut sockets, mut waits) = (0, 0, 0, 0);
        for (held, bytes) in [(3, 1_000), (5, 2_000), (7, 4_000)] {
            shards.push(sweeps(held, bytes));
            exchanges += held;
            storage += bytes;
            unacked += bytes / 4;
            unread += bytes / 2;
            sockets += bytes / 8;
            waits += held * 3;
            if shards.iter().collect::<HashSet<_>>().len() < shards.len() {
                break;
            }
        }
        assert!(shards.iter().collect::<HashSet<_>>().len() < shards.len());
        let scrape = metrics.render(&[Some("web".to_owned())], &[], &[]);
        let sample = |name: &str| {
            scrape
                .lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
                .unwrap_or("absent")
                .to_owned()
        };
        assert_eq!(
            (
                sample("edgerush_upstream_exchanges_active"),
                sample("edgerush_worker_storage_bytes"),
                sample("edgerush_worker_unacknowledged_bytes"),
                sample("edgerush_worker_unread_bytes"),
                sample("edgerush_worker_socket_rest_bytes"),
                sample("edgerush_worker_unacknowledged_waits_total"),
            ),
            (
                exchanges.to_string(),
                storage.to_string(),
                unacked.to_string(),
                unread.to_string(),
                sockets.to_string(),
                waits.to_string()
            ),
            "{} workers, shards {shards:?}",
            shards.len()
        );
    }

    /// A refused head is counted among the gateway's own answers by why; a reason the core's
    /// answers have too is one series, not two, which a scrape would refuse.
    #[test]
    fn a_refused_head_is_one_of_the_gateway_s_own_answers() {
        let metrics = metrics();
        let counters = metrics.listener(0).unwrap();
        counters.refused(StatusCode::BAD_REQUEST, "repeated_length");
        counters.refused(StatusCode::BAD_REQUEST, "bad_connection");
        counters.answered(Answer::BadConnection);
        counters.refused(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE, "head_too_long");
        let scrape = metrics.render(&[Some("web".to_owned()), Some("api".to_owned())], &[], &[]);
        for line in [
            "edgerush_listener_responses_total{listener=\"web\",class=\"4xx\"} 3\n",
            "edgerush_listener_local_answers_total{listener=\"web\",reason=\"repeated_length\"} 1\n",
            "edgerush_listener_local_answers_total{listener=\"web\",reason=\"bad_connection\"} 2\n",
            "edgerush_listener_local_answers_total{listener=\"web\",reason=\"head_too_long\"} 1\n",
            "edgerush_listener_local_answers_total{listener=\"api\",reason=\"head_too_long\"} 0\n",
        ] {
            assert!(scrape.contains(line), "{line}");
        }
        let series: Vec<&str> = scrape
            .lines()
            .filter(|line| line.starts_with("edgerush_listener_local_answers_total{"))
            .filter_map(|line| line.rsplit_once(' ').map(|(series, _)| series))
            .collect();
        let distinct: std::collections::HashSet<_> = series.iter().collect();
        assert_eq!(distinct.len(), series.len(), "a series twice");
    }

    #[test]
    fn a_listener_that_stops_accepting_is_counted_by_why() {
        let metrics = metrics();
        let web = metrics.listener(0).unwrap();
        web.paused(AcceptPause::Share);
        web.paused(AcceptPause::Share);
        web.paused(AcceptPause::WorkerCap);
        let scrape = metrics.render(&[Some("web".to_owned())], &[], &[]);
        for line in [
            "edgerush_listener_accept_paused_total{listener=\"web\",reason=\"share\"} 2
",
            "edgerush_listener_accept_paused_total{listener=\"web\",reason=\"worker_cap\"} 1
",
        ] {
            assert!(scrape.contains(line), "{scrape}");
        }
    }

    #[test]
    fn proxy_headers_are_counted_by_what_came_of_them() {
        let metrics = metrics();
        let web = metrics.listener(0).unwrap();
        web.proxy_header(ProxyHeader::Accepted);
        web.proxy_header(ProxyHeader::Accepted);
        web.proxy_header(ProxyHeader::Missing);
        let scrape = metrics.render(&[Some("web".to_owned())], &[], &[]);
        for (outcome, count) in [
            ("accepted", 2),
            ("local", 0),
            ("untrusted", 0),
            ("malformed", 0),
            ("missing", 1),
            ("closed", 0),
            ("too_slow", 0),
        ] {
            let line = format!(
                "edgerush_listener_proxy_headers_total{{listener=\"web\",outcome=\"{outcome}\"}} {count}\n"
            );
            assert!(scrape.contains(&line), "{scrape}");
        }
    }

    #[test]
    fn an_upstream_that_the_config_no_longer_has_is_not_shown_and_not_forgotten() {
        let metrics = metrics();
        let cart = metrics.upstream_slot("cart");
        metrics.upstream(cart).unwrap().requests.add(5);
        assert!(!metrics.render(&[], &[], &[]).contains("cart"));
        let again = metrics.upstream_slot("cart");
        let scrape = metrics.render(&[], &[("cart", again)], &[]);
        assert!(scrape.contains("edgerush_upstream_requests_total{upstream=\"cart\"} 5\n"));
    }
}
