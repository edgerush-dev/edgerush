//! Routes as the model states them. These types say what was written; whether it makes
//! sense is for [`compile_routes`](crate::compile_routes) to find out.

use serde::{Deserialize, Serialize};

/// A route: the hosts it serves and its rules.
///
/// Routes come as an ordered list, and the order matters: it is the last tie-breaker of
/// precedence. The control plane emits them oldest first, then by name.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// Unique among every kind of route; what errors, status and metrics refer to.
    pub name: String,
    /// The names of the `http` and `https` listeners whose requests this route is for.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub listeners: Vec<String>,
    /// The hosts served; every host is asked for by the name `*`.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub hostnames: Vec<Hostname>,
    /// The rules, in order. None claims the route's hostnames and serves nothing on them,
    /// answering 404 there: what listener isolation writes for a listener's hostname that no
    /// route claims.
    pub rules: Vec<Rule>,
    /// The rate-limiting engine's limits every rule of the route that forwards is under, by
    /// name.
    #[serde(default)]
    pub rate_limits: Vec<String>,
}

/// A route for a `tcp` listener: every connection it takes goes to these backends, as
/// Gateway API's TCPRoute has it (17 in the docs).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TcpRoute {
    /// Unique among every kind of route.
    pub name: String,
    /// The names of the `tcp` listeners it is for.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub listeners: Vec<String>,
    /// Where connections go, in proportion to the weights.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = crate::compile::MOST_BACKENDS)))]
    pub backends: Vec<Backend>,
    /// Which clients its connections may come from, by address (03 §7); left out, any. One
    /// refused is closed, no backend dialled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<crate::RuleAccess>,
}

/// A route for a `udp` listener: every session it takes goes to one of these backends, as
/// Gateway API's UDPRoute has it (24 in the docs).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UdpRoute {
    /// Unique among every kind of route.
    pub name: String,
    /// The names of the `udp` listeners it is for.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub listeners: Vec<String>,
    /// Where sessions go, in proportion to the weights: each session's datagrams all to
    /// one.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = crate::compile::MOST_BACKENDS)))]
    pub backends: Vec<Backend>,
    /// Which clients its datagrams may come from, by address (03 §7); left out, any. One
    /// refused has each datagram dropped. An address is as the datagram says it: unlike a
    /// connection's, one made up is not found out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<crate::RuleAccess>,
}

/// A route for a `tls` listener: the connections whose ClientHello asks for a name its
/// hostnames cover, as Gateway API's TLSRoute has it in passthrough mode.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TlsRoute {
    /// Unique among every kind of route.
    pub name: String,
    /// The names of the listeners it is for: `tls` ones, and `https` ones that pass
    /// connections through, for the names they pass.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub listeners: Vec<String>,
    /// The names served, matched against the SNI as a request's host is against an HTTP
    /// route's.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub hostnames: Vec<Hostname>,
    /// Where connections go, in proportion to the weights.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = crate::compile::MOST_BACKENDS)))]
    pub backends: Vec<Backend>,
    /// Which clients its connections may come from, by address (03 §7); left out, any. One
    /// refused is closed, no backend dialled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<crate::RuleAccess>,
}

/// A claim on hosts.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Hostname {
    /// An exact name, a wildcard (`*.example.com`), or `*` for every host.
    pub name: String,
    /// What the `*` of a wildcard name stands for. Required for a wildcard name; without
    /// meaning, and ignored, for any other.
    #[serde(default)]
    pub wildcard: Option<Wildcard>,
    /// Whether this claim stays a candidate on hosts that a more specific claim also
    /// covers: neither Gateway API's claims nor nginx-style Ingress's do, unless the data
    /// plane lets Ingress fall through.
    pub falls_through: bool,
}

/// What the `*` of a wildcard hostname stands for. Neither covers the bare suffix:
/// `*.example.com` is not `example.com`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Wildcard {
    /// Exactly one label, as in Ingress.
    OneLabel,
    /// One or more labels, as in Gateway API.
    AnyLabels,
}

/// A rule: the requests it is for, what is done to them on the way, and what becomes of
/// them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// The rule is for a request that satisfies any one of these.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub matches: Vec<Match>,
    /// What is done to a request and its response. Each kind of filter at most once.
    #[serde(default)]
    pub filters: Vec<Filter>,
    /// Its requests sent on to its backends. A rule says this or `redirect`: one of the
    /// two, never both.
    #[serde(default)]
    pub forward: Option<Forward>,
    /// Its requests answered with a redirect, said in place of `forward`. Of the filters,
    /// only `response_header_modifier` goes with it.
    #[serde(default)]
    pub redirect: Option<Redirect>,
    /// How the rule takes request paths. Left out, as `{ encoded_slash: refuse }`.
    #[serde(default)]
    pub paths: Option<RulePaths>,
    /// The rate-limiting engine's limits the rule's requests are under, by name, beside its
    /// route's and those over the whole data plane: each request admitted under all of them
    /// or none, and charged to all or none. Only with `forward`.
    #[serde(default)]
    pub rate_limits: Vec<String>,
    /// Which clients its requests may come from, by address (03 §5); left out, any. Asked
    /// before anything else the rule does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<crate::RuleAccess>,
    /// Who its requests must be before they go on, or are redirected (03 §5); left out,
    /// anyone. A plain-HTTP request the rule redirects to `https` is not asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<crate::RuleAuth>,
    /// Which origins' pages may read its answers (CORS; 03 §5), by its name in the config's
    /// `cors`; left out, the rule says nothing of it, and a browser's preflight is a request
    /// like any other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cors: Option<String>,
    /// Having its answers compressed for the clients that accept it; left out, none is.
    /// `{}` is with every default. Only with `forward`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression: Option<Compression>,
}

/// Which of a rule's answers are compressed, in zstd or gzip, for a client whose
/// `Accept-Encoding` takes it. An answer goes as its backend sent it where it is a 204, 206 or 304, or has a
/// `Content-Encoding`, a `Cache-Control: no-transform`, a digest of its bytes
/// (`Content-Digest`, `Repr-Digest`, `Content-MD5`) or no `Content-Type`; and gRPC's and
/// the gateway's own always do. One that is compressed has its `ETag` made weak, so
/// that a client's `If-None-Match` still gets its 304 and its `If-Match` fails: leave this
/// off for an API whose clients save by `If-Match`.
///
/// The length of a compressed answer that holds a secret beside something its request chose
/// can give the secret away to a page that has a browser ask for it (BREACH). So a request
/// with a `Cookie`, an `Authorization` or a client certificate that its browser says comes
/// from another site (`Sec-Fetch-Site: cross-site`) is answered uncompressed. That leaves
/// browsers that do not say, and pages of the same site: leave this off for pages that show
/// such a secret where those are a worry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Compression {
    /// The content types compressed, each `type/subtype` in lower case, with no parameters
    /// and no `*`, and none of gRPC's; an answer's parameters and case do not matter. Left
    /// out: HTML, CSS, plain text, JavaScript, JSON, XML, SVG, and every `+json` and `+xml`.
    /// A list is in place of all of those. `text/event-stream` is compressed only where it
    /// is listed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = edgerush_filters::compression::MOST_TYPES)))]
    pub content_types: Option<Vec<String>>,
    /// The fewest bytes of an answer that is compressed, 1024 where left out. One whose
    /// length its backend does not state is compressed whatever this says, and one of none
    /// never is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_length: Option<u64>,
}

/// Which origins' pages may read the answers of each rule that names it (Gateway API's
/// `CORS` filter). The rule answers a browser's preflight itself — an `OPTIONS` with an
/// `Origin` and an `Access-Control-Request-Method` — before its `auth`, and sends none to its
/// backends. It refuses no other request: one from an origin not allowed goes on as it would
/// without this, and its answer carries no `Access-Control-…` header, so that the browser
/// keeps it from the page. Every `Access-Control-…` header of the rule's answers is made from
/// what is said here: its backends' own are taken off, and a `response_header_modifier`
/// beside it may not name one.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Cors {
    /// The origins allowed: `*` alone for every origin, or each as a browser writes one,
    /// `http://` or `https://`, a host in lower case and a port unless it is the scheme's
    /// own (`https://app.example.com`, `http://localhost:3000`). The host may be `*` for
    /// every host, or start with `*.` for every host under a name, however many labels
    /// deep: `https://*.example.com` allows `https://a.b.example.com` and not
    /// `https://example.com`. An allowed origin is answered with itself, and `Vary:
    /// Origin`; under `*` without `allow_credentials`, with `*`. None allows no origin.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(length(max = edgerush_filters::cors::MOST_ORIGINS)))]
    pub allow_origins: Vec<String>,
    /// The methods a preflight is told are allowed, in upper case, or `*` alone for
    /// whichever it asks about. The browser holds the request to them, not the gateway;
    /// `GET`, `HEAD` and `POST` it always allows.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(length(max = edgerush_filters::cors::MOST_METHODS)))]
    pub allow_methods: Vec<String>,
    /// The request headers a preflight is told are allowed, or `*` alone for whichever it
    /// asks about; case does not matter.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(length(max = edgerush_filters::cors::MOST_HEADERS)))]
    pub allow_headers: Vec<String>,
    /// The headers of an answer a page may read beyond those a browser always shows it;
    /// case does not matter. `*` is every header, and is left out with `allow_credentials`,
    /// where a browser does not take it.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(length(max = edgerush_filters::cors::MOST_HEADERS)))]
    pub expose_headers: Vec<String>,
    /// Whether a request may come with credentials (cookies, a client certificate):
    /// `Access-Control-Allow-Credentials: true` to an allowed origin when it may, and no
    /// such header when it may not.
    pub allow_credentials: bool,
    /// How many seconds a browser may keep a preflight's answer before it asks again;
    /// browsers keep it no longer than their own bound, two hours in Chromium.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub max_age_s: u32,
}

/// How a rule takes request paths.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RulePaths {
    /// An encoded slash (`%2F`) inside a path segment, as APIs that carry a slash inside
    /// one identifier send it (GitLab's `/api/v4/projects/group%2Fproject`). `refuse`
    /// answers 400, as a rule that does not say does. `keep` takes it as part of its
    /// segment: matched as spelt, so the rule's patterns may name it and a prefix of the
    /// part before it does not match, and forwarded as `%2F`. A segment that, split at its
    /// encoded slashes, has an empty piece or a `.` or `..` piece, however spelt, is refused
    /// all the same: an upstream that decodes `%2F` would merge or resolve it. Only a rule
    /// that keeps it takes it: a request with one that is routed to any other rule is
    /// refused, so no rule that does not keep it is reached by one. Under a rule that keeps
    /// it, `%2F` can stand for a deeper path to an upstream that decodes it:
    /// `/projects/secret%2Fadmin` is under `/projects`, not under `/projects/secret`. A rule
    /// that guards a path below one that keeps encoded slashes is not protected by its own
    /// prefix; keep them only on rules with nothing guarded beneath.
    pub encoded_slash: EncodedSlash,
}

/// What a rule does with an encoded slash inside a path segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum EncodedSlash {
    /// Answered 400.
    Refuse,
    /// Taken as part of its segment.
    Keep,
}

/// A redirect (Gateway API's `RequestRedirect`): the client is sent elsewhere, and nothing
/// goes upstream. The `Location` holds what is said here and only what it needs besides:
/// relative when none of scheme, host and port is said, and otherwise absolute, the scheme
/// unsaid taken from the listener and the host from the request.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Redirect {
    /// The answer's status.
    #[cfg_attr(feature = "schema", schemars(extend("enum" = edgerush_filters::REDIRECT_STATUSES)))]
    pub status: u16,
    /// The scheme to send the client to.
    #[serde(default)]
    pub scheme: Option<Scheme>,
    /// The host to send the client to: a DNS name in lower case.
    #[serde(default)]
    pub host: Option<String>,
    /// The port to send the client to; written only if it is not its scheme's default.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub port: Option<u16>,
    /// The path to send the client to, made from the request's.
    #[serde(default)]
    pub path: Option<PathChange>,
    /// Whether the request's query goes with it.
    pub query: Query,
}

/// A scheme a redirect sends a client to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Scheme {
    /// `http`.
    Http,
    /// `https`.
    Https,
}

/// What becomes of a request's query when it is redirected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Query {
    /// It goes with it, byte for byte.
    Keep,
    /// It is left out.
    Drop,
}

/// A change to a request's path. Either replacement is a path in normal form, without `?` or
/// `#`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PathChange {
    /// The whole path becomes this.
    ReplaceFull(
        #[cfg_attr(feature = "schema", schemars(regex(pattern = "^/"), length(max = edgerush_filters::MOST_BYTES)))]
         String,
    ),
    /// The prefix the rule matches is replaced by this, by whole segments; it may be empty.
    /// Every match of the rule is of that one prefix.
    ReplacePrefix(
        #[cfg_attr(feature = "schema", schemars(length(max = edgerush_filters::MOST_BYTES)))]
        String,
    ),
}

/// A rule's requests sent on to its backends.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Forward {
    /// Where requests go, in proportion to the weights.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub backends: Vec<Backend>,
    /// How long its requests may take; none leaves them to the data plane's fixed clocks.
    #[serde(default)]
    pub timeouts: Option<Timeouts>,
    /// Sending a request again when its answer says to; none is never.
    #[serde(default)]
    pub retry: Option<Retry>,
    /// Whether browsers' grpc-web calls are bridged: turned into native gRPC for the
    /// backends, and their answers back into grpc-web (gRPC's PROTOCOL-WEB). Off unless
    /// said, so that a service exposed as gRPC is not also exposed as grpc-web, over
    /// HTTP/1.1, to clients nobody meant it for. Every backend that names an upstream must
    /// speak to it in `http2`. A browser on another origin needs the rule's `cors` too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub grpc_web: bool,
}

/// How long a rule's requests may take (Gateway API's HTTPRoute `timeouts`). A timeout
/// stated takes the place of the data plane's fixed clocks for an answer's head; the idle
/// clocks, which find data that stopped flowing, run whatever is stated. At least one.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Timeouts {
    /// Milliseconds from the request's head arriving to its answer's end, upload, retries
    /// and all; `0` for no limit at all.
    #[serde(default)]
    pub request_ms: Option<u64>,
    /// Milliseconds a try may take, from its start — connecting, and waiting for a place on
    /// an HTTP/2 connection, included — to its answer's head; `0` for no limit at all. No
    /// more than `request_ms`. A try that runs out of it is sent again under a retry's
    /// `on_timeout`. It stops at the head, not the answer's end: the answer streams to the
    /// client as the client takes it, and a slow client is not the backend running late.
    #[serde(default)]
    pub backend_request_ms: Option<u64>,
    /// Milliseconds a WebSocket may carry nothing either way once its upgrade is made,
    /// before it is closed ([19 §5](../../../../docs/19-websocket.md)); an hour when not
    /// stated. Not Gateway API's: it has no such field.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub tunnel_idle_ms: Option<u64>,
}

/// When a request is sent again, and how often (Gateway API's HTTPRoute retry, with
/// gRPC's statuses beside HTTP's). A try that could not connect is sent again whatever is
/// named, as Gateway API asks: nothing of it reached the endpoint; a retry that names no
/// status and not `on_timeout` is for those tries alone, as Gateway API's of no codes is.
/// Otherwise decided on an answer's head alone: once a head has gone to the client, the
/// request is not sent again. Within a budget of the upstream's, and only for a body small
/// enough to be kept.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Retry {
    /// Times a request may be sent again, beyond the first.
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = crate::compile::MOST_ATTEMPTS)))]
    pub attempts: u32,
    /// HTTP statuses that send it again. `502` also stands for an upstream that connected
    /// and answered nothing; a try that ran out of time is `on_timeout`'s, not
    /// `502`'s.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(inner(range(min = *crate::compile::RETRY_STATUSES.start(), max = *crate::compile::RETRY_STATUSES.end()))))]
    pub http_statuses: Vec<u16>,
    /// gRPC statuses, by gRPC's names (`UNAVAILABLE`), that send a call again when the
    /// answer's head carries them.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(inner(regex(pattern = crate::compile::retry_grpc_status_pattern()))))]
    pub grpc_statuses: Vec<String>,
    /// Whether a try that ran out of time before its answer's head is sent again: the
    /// upstream's fixed clocks for a head, or for the request's upload or the answer to
    /// go on, running out. Stated whichever way, so that a config says what it does. `true`
    /// needs a try to have a clock of its own: the fixed clocks, which stay while `timeouts`
    /// states neither `request_ms` nor `backend_request_ms`, or a `backend_request_ms` above
    /// 0.
    pub on_timeout: bool,
    /// Milliseconds before the first retry; each after it waits twice as long, and as much
    /// again at random. No more than `backoff_max_ms`.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub backoff_base_ms: u64,
    /// The most milliseconds a wait may double to, before its random part is added: a wait
    /// can come to nearly twice this.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub backoff_max_ms: u64,
}

/// Something done to a request or its response.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Filter {
    /// Changes the headers of the request before it goes to the upstream. `Host`,
    /// `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Transfer-Encoding`, `Upgrade`,
    /// `Content-Length` and `X-Request-ID` may not be named.
    RequestHeaderModifier(HeaderChanges),
    /// Changes the headers of the response before it goes to the client, as the request's
    /// are changed, and beside a `redirect` too, where `Location` may not be named.
    ResponseHeaderModifier(HeaderChanges),
    /// Sends a copy of the request to another upstream too, and throws its answer away.
    RequestMirror(Mirror),
    /// Sends the upstream another host, another path or both.
    UrlRewrite(UrlRewrite),
}

/// A rewrite (Gateway API's `URLRewrite`): what the upstream is sent in place of what the
/// request was routed on. At least one of the two.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UrlRewrite {
    /// The `Host` the upstream is sent: a DNS name in lower case, with no port.
    #[serde(default)]
    pub host: Option<String>,
    /// The path the upstream is sent, made from the request's.
    #[serde(default)]
    pub path: Option<PathChange>,
}

/// A copy of some share of a rule's requests, sent to another upstream (Gateway API's
/// `RequestMirror`). The copy never holds the request up: one that falls behind is given
/// up on.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Mirror {
    /// Where the copies go.
    pub upstream: String,
    /// The share of requests copied: every one is `{ numerator: 1, denominator: 1 }`, none
    /// a numerator of 0. The numerator is no more than the denominator.
    pub fraction: Fraction,
}

/// A share: `numerator` out of every `denominator`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Fraction {
    /// How many.
    pub numerator: u32,
    /// Out of how many.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub denominator: u32,
}

/// Changes to headers. A header may be named once, in one of the three.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct HeaderChanges {
    /// Headers to give one value, whatever they had. A header is named once in the three
    /// lists.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(length(max = edgerush_filters::MOST_PER_LIST)))]
    pub set: Vec<Header>,
    /// Values to append to whatever the headers had: a field line more, but for `Cookie`,
    /// whose one string the value joins after `"; "`.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(length(max = edgerush_filters::MOST_PER_LIST)))]
    pub add: Vec<Header>,
    /// Headers to take away.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(length(max = edgerush_filters::MOST_PER_LIST)))]
    pub remove: Vec<String>,
}

/// A header with a value.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Header {
    /// The header name; case does not matter.
    pub name: String,
    /// The value, with no white space at either end and no control characters.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub value: String,
}

/// One destination of a rule: an upstream, or a backend that is invalid, one and not both.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Backend {
    /// The name of an upstream in the same config.
    #[serde(default)]
    pub upstream: Option<String>,
    /// Why this backend is invalid, which the control plane writes for a reference it
    /// cannot follow (a Service that does not exist): its share of the requests is answered
    /// 500, as Gateway API has an invalid `backendRef`'s, and gRPC calls `UNAVAILABLE`. The
    /// reason is shown by `explain` and `test`, and acted on by nothing. HTTP rules only.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub invalid: Option<String>,
    /// This backend's share of the rule's requests, relative to the other weights. Zero
    /// is no share; if all are zero the rule has nowhere to send a request.
    pub weight: u32,
    /// What is done to the requests sent to this backend and to its answers, each kind at
    /// most once, after what the rule's own filters do: where both change the same thing,
    /// this backend's holds. An HTTP rule's backend that names an upstream may have them,
    /// and no other.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filters: Vec<BackendFilter>,
}

/// Something done to the requests sent to one backend of a rule, or to its answers, as the
/// rule's own filter of the same name does it to all of them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BackendFilter {
    /// Changes the headers of a request before it goes to this backend. A copy a mirror of
    /// the rule's is sent does not have the changes.
    RequestHeaderModifier(HeaderChanges),
    /// Changes the headers of this backend's answer before it goes to the client.
    ResponseHeaderModifier(HeaderChanges),
    /// Sends this backend another host, another path or both, the path made from the
    /// request's, whatever the rule's own rewrite makes of it.
    UrlRewrite(UrlRewrite),
}

impl std::fmt::Display for Backend {
    /// As `explain` and `test` show it: `web (weight 3)`, or
    /// `invalid: Service shop/gone does not exist (weight 1)`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let weight = self.weight;
        match (&self.upstream, &self.invalid) {
            (Some(upstream), _) => write!(f, "{upstream} (weight {weight})"),
            (None, Some(reason)) => write!(f, "invalid: {reason} (weight {weight})"),
            (None, None) => write!(f, "nothing (weight {weight})"),
        }
    }
}

/// One way for a request to belong to a rule: all of what is stated here must hold.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Match {
    /// The path; `{ prefix: / }` is how to say any path. A match says this or `grpc`:
    /// one of the two, never both.
    #[serde(default)]
    pub path: Option<PathMatch>,
    /// A gRPC method, as a GRPCRoute matches one: said in place of `path`.
    #[serde(default)]
    pub grpc: Option<GrpcMethod>,
    /// The method, in upper case, if it matters.
    #[serde(default)]
    pub method: Option<String>,
    /// Conditions on headers; names are case-insensitive. A repeated header is judged by its
    /// fields joined.
    #[serde(default)]
    pub headers: Vec<ValuePredicate>,
    /// Conditions on decoded query parameters; names are case-sensitive. A repeated
    /// parameter is judged by its first occurrence.
    #[serde(default)]
    pub query: Vec<ValuePredicate>,
}

/// A gRPC method, matched exactly — Gateway API's Core matching for GRPCRoute: its
/// service, its method, or both; at least one. A gRPC call's path is `/service/method`,
/// and this is matched as that path would be: both as the exact path, a service alone as
/// the prefix `/service`, a method alone in any service.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct GrpcMethod {
    /// The fully qualified service, as `package.Service`: identifiers joined by dots, each
    /// of ASCII letters, digits and `_`, not starting with a digit.
    #[serde(default)]
    pub service: Option<String>,
    /// The method: one identifier, as a service's are.
    #[serde(default)]
    pub method: Option<String>,
}

/// How a path is matched.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PathMatch {
    /// This path and no other.
    Exact(#[cfg_attr(feature = "schema", schemars(regex(pattern = "^/")))] String),
    /// This path and everything below it, by whole segments: `/api` takes in `/api` and
    /// `/api/x`, not `/apix`; `/` takes in every path.
    Prefix(#[cfg_attr(feature = "schema", schemars(regex(pattern = "^/")))] String),
    /// The paths this regular expression describes as a whole, normalised: RE2-style
    /// syntax in ASCII, with no look-around or backreferences, at most 256 KiB compiled;
    /// case matters unless it says `(?i)`.
    Regex(String),
}

/// A condition on a named value: a header or a query parameter.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ValuePredicate {
    /// The header or parameter name.
    pub name: String,
    /// What its value must be.
    pub value: ValueMatch,
}

/// How a value is matched.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ValueMatch {
    /// This value and no other.
    Exact(String),
    /// The values this regular expression describes as a whole: RE2-style syntax in
    /// ASCII, with no look-around or backreferences, at most 256 KiB compiled; case matters
    /// unless it says `(?i)`.
    Regex(String),
}
