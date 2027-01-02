//! The request core: from the head of a request to where it goes, whatever protocol it
//! came in by. It sees plain `http` types and a compiled config, never the HTTP engine;
//! HTTP/1.1, HTTP/2 and later HTTP/3 are adapters around it.
//!
//! The host is the one the request target names (HTTP/2's `:authority`, HTTP/1.1's
//! absolute form) and only without one the `Host` field, as RFC 9112 §3.2.2 has it; when
//! the target names it, the `Host` field is made to say the same before anything is
//! matched, so that a request has one host for every predicate and for the upstream. The
//! path is normalised once, and the same normal form is matched and forwarded. Whatever is
//! routed on is what the upstream gets to see — the head is rewritten to say it — unless the
//! rule rewrites it, after routing, to another path or host. A rule that redirects is
//! answered with a `Location` made from what was routed on. What the
//! request said about the connection it came in on is taken off ([`crate::hop_by_hop`])
//! before the rule's own changes to the headers. A cookie string that came in pieces, as
//! HTTP/2 allows, is put together before anything looks at it ([`crate::cookies`]). What
//! the upstream is told of the client — `X-Forwarded-*` and `Via` — is made before routing,
//! so that a rule reads what the upstream will ([`crate::forwarding`]). A rule that says which
//! clients may reach it has the client's address judged once the request is routed, before
//! anything else the rule does ([03 §5](../../docs/03-data-plane.md)). One that asks who the
//! request must be has its token checked after that, before the rule changes anything, and
//! taken off unless the rule forwards it.

use crate::api_key::{self, ApiKeyRefusal};
use crate::basic::{self, BasicRefusal};
use crate::client_name::{self, CertificateRefusal};
use crate::cors::Preflight;
use crate::forwarding::{Client, Requester, forward};
use crate::grpc::web::Bridged;
use crate::head::{Head, Survey};
use crate::hop_by_hop::ConnectionError;
use crate::host::{HostError, bare_host};
use crate::jwt::JwtKeys;
use crate::persistence::Pins;
use edgerush_config::{
    AccessRefusal, BackendChanges, Caller, Compiled, CompiledExternal, CompiledListener,
    CompiledMethod, CompiledRule, Destination, ExternalProtocol, Outcome, Protocol, RuleId, Step,
    UpstreamId,
};
use edgerush_filters::compression::{self, Coding};
use edgerush_filters::{PathModifier, Requested, Scheme, UrlRewrite};
use edgerush_jwt::{Refusal, Verified, bearer, check};
use edgerush_router::{
    EncodedSlash, Fields, NormaliseError, PathParameters, RequestParts, normalise_path,
    normalise_path_with, without_parameters,
};
use edgerush_rules::{Address, Context, Named, Tables, Text};
use http::header::{AUTHORIZATION, COOKIE, HeaderMap, HeaderName};
use http::uri::PathAndQuery;
use http::{HeaderValue, Method, StatusCode, Uri, Version};
use std::borrow::Cow;
use std::cell::Cell;
use std::net::IpAddr;
use std::sync::Arc;

/// What becomes of a request.
#[derive(Debug, Clone)]
pub enum Decision<'a> {
    /// It goes to an upstream.
    Forward(Forward<'a>),
    /// It is answered with a redirect, and nothing goes upstream.
    Redirect(Redirected<'a>),
    /// Its rule asks an external service whether it may go on: once the service allows it,
    /// [`resume`] decides the rest. Boxed: rare, and every decision would otherwise carry
    /// room for it.
    Check(Box<Checking>),
    /// It is a browser's preflight, which its rule's CORS answers, and nothing goes
    /// upstream ([03 §5](../../../docs/03-data-plane.md)).
    Preflight(Preflighted<'a>),
}

/// A preflight its rule's CORS answers.
#[derive(Debug, Clone)]
pub struct Preflighted<'a> {
    /// The rule the request belongs to, whose CORS says the rest of the answer.
    pub rule: &'a Arc<CompiledRule>,
    /// The rule's route and its position in it.
    pub id: RuleId,
    /// What the rule's CORS makes of it: allowed, with what its answer says, or not.
    pub preflight: Preflight,
}

/// A request answered with a redirect.
#[derive(Debug, Clone)]
pub struct Redirected<'a> {
    /// The rule the request belongs to, for its changes to the answer's headers.
    pub rule: &'a Arc<CompiledRule>,
    /// The rule's route and its position in it.
    pub id: RuleId,
    /// The status to answer with.
    pub status: StatusCode,
    /// Where the client is sent.
    pub location: HeaderValue,
    /// What its token established, under a rule that asks for one: for its record.
    pub verified: Option<Box<Verified>>,
    /// Who it passed as, its API key's caller or its user, by their place in its rule's set,
    /// under a rule that asks for one: for its record.
    pub caller: Option<Caller>,
    /// What `Access-Control-Allow-Origin` says on its answer, as [`Forward::origin`].
    pub origin: Option<Box<HeaderValue>>,
}

/// Where a request goes.
#[derive(Debug, Clone)]
pub struct Forward<'a> {
    /// The rule the request belongs to, for what is still to be done to its response. A
    /// request that is still under way when the config changes keeps its rule, and only
    /// its rule, alive.
    pub rule: &'a Arc<CompiledRule>,
    /// The rule's route and its position in it.
    pub id: RuleId,
    /// The upstream chosen among the rule's backends: its position in the snapshot's list.
    pub upstream: UpstreamId,
    /// The backend it was chosen for, by its place among the rule's with a share: what of
    /// the rule's config is this backend's alone ([`CompiledRule::of_backend`]). The request
    /// has had its changes; its answer has still to.
    pub backend: usize,
    /// The rule's mirrors that take a copy of this request, in the rule's order. None of
    /// them is sent one for a WebSocket handshake, which a mirror could only ever be sent
    /// the handshake of, never the messages; each is drawn all the same, so that what it
    /// did not get can be counted ([19 §5](../../../docs/19-websocket.md)).
    pub mirrors: Vec<Mirroring>,
    /// How a WebSocket's opening handshake came, for a request the gateway carries as one
    /// ([19 §2, §3](../../../docs/19-websocket.md)). An HTTP/1.1 one's `Upgrade` has been
    /// taken off with the other hop-by-hop fields all the same; what goes upstream in their
    /// place is for whoever sends it.
    pub websocket: Option<Opening>,
    /// Which of the rule's rate limits the request is under, by their positions in
    /// [`CompiledRule::limits`]: bit `n` for the `n`th. A limit's match is read on what
    /// was routed — the method, the host, the normalised path — before any rewrite
    /// ([07 §2](../../../docs/07-config-and-dsl.md)).
    pub limited: u64,
    /// The client's address as forwarding worked it out for this request: whom a trusted
    /// proxy names, or else the connection's client. A rate limit's key reads it
    /// ([03 §11](../../../docs/03-data-plane.md)).
    pub client: IpAddr,
    /// What its token established, under a rule that asks for one: what its limits' keys
    /// and its record read once the token has gone from its head
    /// ([07 §2](../../../docs/07-config-and-dsl.md)).
    pub verified: Option<Box<Verified>>,
    /// Who it passed as, its API key's caller or its user, by their place in its rule's set,
    /// under a rule that asks for one: what its limits' keys and its record read as
    /// `auth.api_key` or `auth.user`, a name, once the credential has gone from its head.
    pub caller: Option<Caller>,
    /// What `Access-Control-Allow-Origin` says on its answer, under a rule with CORS that
    /// allows the origin its one `Origin` field says: that origin, or `*`
    /// ([03 §5](../../../docs/03-data-plane.md)). Read from the head as it came, before
    /// anything is done to it, its bytes shared with the head's; boxed, so that a request
    /// with none holds a pointer's room for it. None under a rule without CORS, and for an
    /// origin not allowed, whose answer says nothing of CORS.
    pub origin: Option<Box<HeaderValue>>,
    /// The coding its client would have its answer in, under a rule with `compression`: read
    /// of its `Accept-Encoding` as it came, whatever the rule has its backend sent. None
    /// under a rule without, where none is accepted, for an HTTP/1.0 client, which is told of
    /// no body's length but by its connection closing, and for a request another site may have
    /// made with its client's credentials, to learn of its answer by its size
    /// ([03 §5](../../../docs/03-data-plane.md)).
    pub coding: Option<Coding>,
    /// Which endpoints its cookies say its client is pinned to, for an upstream with session
    /// persistence ([03 §6](../../../docs/03-data-plane.md)): none of one without. Read from
    /// the head as it came, so that a rule may keep the cookie from its backend. Boxed, so
    /// that a request without holds a pointer's room for it.
    pub pins: Option<Box<Pins>>,
}

/// The pins the request in `head` brought for `upstream`, if it persists.
fn pins_for<H: Head>(snapshot: &Compiled, upstream: UpstreamId, head: &H) -> Option<Box<Pins>> {
    let persistence = snapshot.upstream(upstream)?.session_persistence.as_ref()?;
    let name = persistence.cookie.as_bytes();
    Some(Box::new(Pins::read(head.fields().values(&COOKIE), name)))
}

/// What a limit's match reads of a request while it is routed (07 §2): no headers, which a
/// limit of plain fields does not read.
struct Routed<'a> {
    method: &'a str,
    host: &'a str,
    path: &'a str,
    client: Requester,
}

impl Context for Routed<'_> {
    fn text(&self, field: Text) -> Option<&str> {
        match field {
            Text::Method => Some(self.method),
            Text::Host => Some(self.host),
            Text::Path => Some(self.path),
            _ => None,
        }
    }

    fn address(&self, field: Address) -> Option<IpAddr> {
        match field {
            Address::Client => Some(self.client.address),
            Address::Peer => self.client.peer,
        }
    }

    fn named(&self, _: Named, _: &str) -> Option<&str> {
        None
    }

    fn principal(&self) -> Option<(&str, &str)> {
        None
    }
}

/// The tables a limit's numbers are looked up in: none until Tables come (stage 8).
pub(crate) struct NoTables;

impl Tables for NoTables {
    fn number(&self, _: usize, _: usize, _: &str) -> Option<i64> {
        None
    }
}

/// Which of `rule`'s limits a request is under, as [`Forward::limited`] has it.
fn limited(rule: &CompiledRule, routed: &Routed<'_>) -> u64 {
    rule.limits
        .iter()
        .enumerate()
        .filter(|(_, limit)| limit.rule.applies(routed, &NoTables))
        .fold(0, |under, (at, _)| {
            under
                | 1_u64
                    .checked_shl(u32::try_from(at).unwrap_or(u32::MAX))
                    .unwrap_or(0)
        })
}

/// A WebSocket's opening handshake, as its client sent it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opening {
    /// HTTP/1.1's upgrade (RFC 6455 §4), with the `Sec-WebSocket-Key` the client sent.
    Upgrade(HeaderValue),
    /// An extended CONNECT for `websocket` over HTTP/2 or HTTP/3 (RFC 8441, RFC 9220),
    /// which has no key.
    Connect,
}

/// A mirror that takes a copy of a request.
#[derive(Debug, Clone)]
pub struct Mirroring {
    /// Its position among the rule's mirrors.
    pub mirror: usize,
    /// The request as it stood at the mirror's place, before a change after it; none for a
    /// mirror with no change after it, which is sent the request as it goes upstream.
    pub own: Option<Copied>,
}

/// A request as it stood at a mirror's place among its rule's filters.
#[derive(Debug, Clone)]
pub struct Copied {
    /// Its target.
    pub target: Uri,
    /// Its fields.
    pub fields: HeaderMap,
}

/// Why a request goes nowhere, and is answered here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Rejection {
    /// The host cannot be told.
    #[error(transparent)]
    Host(#[from] HostError),
    /// The path has no normal form.
    #[error(transparent)]
    Path(#[from] NormaliseError),
    /// The `Connection` header is not one to act on.
    #[error(transparent)]
    Connection(#[from] ConnectionError),
    /// The normalised target is not one the `http` crate takes. Not known to happen.
    #[error("request target cannot be rewritten")]
    Target,
    /// No rule is for this request.
    #[error("no route")]
    NoRoute,
    /// The rule has no backend with a share of its requests.
    #[error("no backend")]
    NoBackend,
    /// The backend picked for it is invalid: the control plane could not follow its
    /// reference (07 §1), and Gateway API answers its share with a 500.
    #[error("invalid backend")]
    InvalidBackend,
    /// The head could not take the changes asked of it: more fields added than its edits
    /// hold. Not reachable from a config the gateway accepts (14 §6).
    #[error("request head cannot take its changes")]
    Edits,
    /// A TRACE or OPTIONS that may be forwarded no further, `Max-Forwards: 0`, which the
    /// gateway answers as its final recipient (RFC 9110 §7.6.2): 200 to OPTIONS, 405 to
    /// TRACE, which it does not reflect.
    #[error("Max-Forwards 0: answered here, as the final recipient")]
    MaxForwards {
        /// Whether it is an OPTIONS, rather than a TRACE.
        options: bool,
    },
    /// An extended CONNECT for a protocol other than WebSocket, which is all the gateway
    /// carries (RFC 9220 §3: a server "SHOULD respond ... with a 501").
    #[error("extended CONNECT for a protocol not carried")]
    Protocol,
    /// For a host of another listener than the one its connection was made for, where
    /// listeners share the port: Gateway API's misdirected request, which the client sends
    /// again on a connection of its own (RFC 9110 §15.5.20).
    #[error("misdirected: the host is another listener's than the connection's")]
    Misdirected,
    /// Its client's address does not let it through its rule, or its rule's access cannot be
    /// served ([03 §5](../../docs/03-data-plane.md)).
    #[error("{0}")]
    Access(AccessRefusal),
    /// Its token does not let it through its rule ([03 §5](../../docs/03-data-plane.md)).
    #[error("auth: {0}")]
    Auth(Refusal),
    /// Its API key does not let it through its rule ([03 §5](../../docs/03-data-plane.md)).
    #[error("auth: {0}")]
    ApiKey(ApiKeyRefusal),
    /// Its client certificate does not let it through its rule
    /// ([03 §5](../../docs/03-data-plane.md)): 403.
    #[error("auth: {0}")]
    Certificate(CertificateRefusal),
    /// Its basic credentials do not let it through its rule, whose realm its answer names
    /// ([03 §5](../../docs/03-data-plane.md)): the serving path finds the rule as it notes
    /// it while deciding, so that a rejection, and every result that may be one, stays as
    /// small as it was, returned in one register.
    #[error("auth: {0}")]
    Basic(BasicRefusal),
    /// Its rule's auth cannot be served: the control plane could not make the policy that
    /// would say it (07 §1), or BoringSSL takes none of any of its issuers' keys, and nothing
    /// passes.
    #[error("auth cannot be served")]
    InvalidAuth,
}

impl Rejection {
    /// What the metrics and the access log call the answer the gateway gives for it
    /// (`no_route`, `bad_host`, …).
    #[must_use]
    pub fn reason(&self) -> &'static str {
        crate::metrics::Answer::from(*self).label()
    }

    /// The status to answer with: 400 for a request that cannot be read in one way only,
    /// 404 for one that no rule is for, and 500 for a rule with nowhere to send it, as
    /// Gateway API asks. A client refused by its address is 403, and access that cannot be
    /// served 500. A token refused is 401, or 403 for a wrong audience alone, and 503
    /// where its issuer's keys are not known; an API key or basic credentials refused is 401;
    /// a client certificate refused is 403; auth that cannot be served is 500.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Host(_) | Self::Path(_) | Self::Connection(_) | Self::Target => {
                StatusCode::BAD_REQUEST
            }
            Self::NoRoute => StatusCode::NOT_FOUND,
            Self::NoBackend | Self::InvalidBackend | Self::Edits | Self::InvalidAuth => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            Self::Access(AccessRefusal::Denied | AccessRefusal::NotAllowed) => {
                StatusCode::FORBIDDEN
            }
            Self::Access(AccessRefusal::Invalid) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Auth(Refusal::Unavailable) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Auth(refusal) if refusal.is_forbidden() => StatusCode::FORBIDDEN,
            Self::Certificate(_) => StatusCode::FORBIDDEN,
            Self::Auth(_) | Self::ApiKey(_) | Self::Basic(_) => StatusCode::UNAUTHORIZED,
            Self::Protocol => StatusCode::NOT_IMPLEMENTED,
            Self::Misdirected => StatusCode::MISDIRECTED_REQUEST,
            Self::MaxForwards { options: true } => StatusCode::OK,
            Self::MaxForwards { options: false } => StatusCode::METHOD_NOT_ALLOWED,
        }
    }
}

/// `Max-Forwards`.
const MAX_FORWARDS: HeaderName = HeaderName::from_static("max-forwards");

/// How many more times a request may be forwarded, as its one `Max-Forwards` field says
/// (RFC 9110 §7.6.2: `1*DIGIT`): one too large for a number is as good as without end.
/// None for a request without one, with more than one, or with one that is not a number,
/// which is forwarded as it came.
fn max_forwards<F: Fields>(fields: &F) -> Option<u64> {
    let name = MAX_FORWARDS;
    let mut values = fields.values(&name);
    let value = values.next()?;
    if values.next().is_some() || value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(
        value
            .iter()
            .try_fold(0_u64, |sum, digit| {
                sum.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
            })
            .unwrap_or(u64::MAX),
    )
}

/// Decides where a request from `client` that came in on `listener` goes, and makes its
/// head what the upstream is to see: the normalised path, a `Host` field that names the host
/// that was routed on, the cookie string in one piece, what the upstream is told of the
/// client, no hop-by-hop headers, and the rule's changes to the headers, and the rule's rewrite of path and host, which is made from the
/// normalised path and never routes again. The rule's changes are made in the order its
/// filters are written, and a mirror of the rule's placed before one of them takes a copy
/// of the request as it stands there. A request its rule redirects is answered with
/// the `Location` made from
/// what was routed on — the listener's scheme, the host, the normalised path, the query —
/// and its head is left as routing left it.
///
/// `random` is drawn from once to choose among weighted backends, and once for each of
/// the rule's mirrors, whether it takes this request; it should be uniform over `u64`, and
/// passing it in keeps the core deterministic. A request in the usual form — origin-form
/// target, a path already normal — is decided without allocating, except as the rule's
/// header changes do, and a copy for a mirror placed before one.
///
/// `id` is the request's ID, if its listener gives one (08 §3): the upstream is told it in
/// place of any the request came with, and a `Connection` that names it is refused.
///
/// A rule that asks who the request must be has its token checked against `keys`, the
/// snapshot's issuers' keys as BoringSSL's, at the time `clock` gives in seconds since the
/// epoch, which is asked only then.
///
/// # Errors
///
/// Returns a [`Rejection`] for a request to answer locally. Its target is then as it came;
/// of its headers, a cookie string that came in pieces may be whole, the `Host` field may
/// have been made to agree with the target, and what the upstream is told of the client
/// may have been made, as all three are before anything is matched.
#[expect(
    clippy::too_many_arguments,
    reason = "each is a different thing deciding needs, as for `decide_with`"
)]
pub fn decide<'a, H: Head>(
    snapshot: &'a Compiled,
    keys: &JwtKeys,
    listener: &CompiledListener,
    head: &mut H,
    client: &Client,
    random: &mut impl FnMut() -> u64,
    clock: &mut impl FnMut() -> u64,
    id: Option<&HeaderValue>,
) -> Result<Decision<'a>, Rejection> {
    decide_with(
        snapshot,
        keys,
        listener,
        head,
        client,
        random,
        clock,
        id,
        |request| listener.router.route(request).copied(),
        Marking::Enforced,
        &Cell::new(None),
    )
}

/// [`decide`], noting in `routed` the rule the request was routed to, if it was routed: what
/// the serving path answers basic credentials refused by, the realm of that rule
/// (RFC 7617), which the rejection does not carry; and in `bridged` what the grpc-web
/// bridge made of it, if its rule bridged it: from then on a gRPC call, answered as one.
///
/// # Errors
///
/// As [`decide`].
#[expect(
    clippy::too_many_arguments,
    reason = "decide's arguments, and where the rule is noted"
)]
pub(crate) fn decide_noting<'a, H: Head>(
    snapshot: &'a Compiled,
    keys: &JwtKeys,
    listener: &CompiledListener,
    head: &mut H,
    client: &Client,
    random: &mut impl FnMut() -> u64,
    clock: &mut impl FnMut() -> u64,
    id: Option<&HeaderValue>,
    routed: &Cell<Option<RuleId>>,
    bridged: &Cell<Option<Bridged>>,
) -> Result<Decision<'a>, Rejection> {
    decide_with(
        snapshot,
        keys,
        listener,
        head,
        client,
        random,
        clock,
        id,
        |request| {
            let rule = listener.router.route(request).copied();
            routed.set(rule);
            rule
        },
        Marking::Enforced,
        bridged,
    )
}

/// Which of a rule's limits a request is marked as under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Marking {
    /// Those its data plane enforces: none with rate limiting off, so that a rule's limits
    /// cost a request nothing then.
    Enforced,
    /// Every one whose match takes it, enforced or not: what `explain` shows.
    All,
}

/// [`decide`], with the rule found by `route` from what routing reads of the request, in
/// place of the listener's router: for `edgerush explain`, which walks every match on the
/// very request that is routed ([22 §5](../../../docs/22-explain-and-test.md)). `route` is
/// called once, unless the request is refused before it is routed.
///
/// # Errors
///
/// As [`decide`].
#[expect(
    clippy::too_many_arguments,
    reason = "decide's arguments, and the routing in place of the listener's"
)]
pub fn decide_routed<'a, H: Head>(
    snapshot: &'a Compiled,
    keys: &JwtKeys,
    listener: &CompiledListener,
    head: &mut H,
    client: &Client,
    random: &mut impl FnMut() -> u64,
    clock: &mut impl FnMut() -> u64,
    id: Option<&HeaderValue>,
    route: impl FnOnce(&RequestParts<'_, H::Fields<'_>>) -> Option<RuleId>,
) -> Result<Decision<'a>, Rejection> {
    decide_with(
        snapshot,
        keys,
        listener,
        head,
        client,
        random,
        clock,
        id,
        route,
        Marking::All,
        &Cell::new(None),
    )
}

/// Whether `rule`'s answer to a request on `listener` is to send it to `https` from plain
/// HTTP, which asks for no token: a token is never asked for in the clear, and the answer
/// tells the client nothing the rule does not state (03 §5).
fn to_https(rule: &CompiledRule, listener: &CompiledListener) -> bool {
    listener.protocol == Protocol::Http
        && matches!(
            &rule.outcome,
            Outcome::Redirect(redirect) if redirect.scheme() == Some(Scheme::Https)
        )
}

/// [`decide`] and [`decide_routed`] both: a request decided whole, unless its rule asks an
/// external service, where deciding stops once the rest of its auth has passed.
///
/// What comes after the auth step has a copy of its own, [`resume`]'s (`choose`,
/// `target_of`, `changed`), kept apart so that this core stays as small as it can for every
/// other request (03 §5). A change to what this does after the auth step is made in both,
/// and given a case in `going_on_after_an_allow_decides_as_asking_nothing_does`, which holds
/// the two to each other only on the requests and rules it makes.
#[expect(
    clippy::too_many_arguments,
    reason = "decide's and decide_routed's arguments, and which limits to mark"
)]
fn decide_with<'a, H: Head>(
    snapshot: &'a Compiled,
    keys: &JwtKeys,
    listener: &CompiledListener,
    head: &mut H,
    client: &Client,
    random: &mut impl FnMut() -> u64,
    clock: &mut impl FnMut() -> u64,
    id: Option<&HeaderValue>,
    route: impl FnOnce(&RequestParts<'_, H::Fields<'_>>) -> Option<RuleId>,
    marking: Marking,
    bridged: &Cell<Option<Bridged>>,
) -> Result<Decision<'a>, Rejection> {
    let found = head.survey();
    // An extended CONNECT is for WebSocket or for nothing the gateway carries: it cannot be
    // served as a plain request, as an HTTP/1 upgrade can, since without its protocol it
    // asks for nothing (19 §4).
    let connect = match head.protocol() {
        Some(protocol) if head.method() == Method::CONNECT => {
            if !protocol.eq_ignore_ascii_case("websocket") {
                return Err(Rejection::Protocol);
            }
            true
        }
        _ => false,
    };
    if found.cookie_fields > 1 {
        // Before routing, so that rules and the upstream read the same cookie string.
        head.join_cookies()?;
    }
    // A request has one host, for everything that looks at it: the router's hostnames, a
    // rule's predicate on the `Host` header, and the upstream. When the target names it,
    // the `Host` field is made to say the same before anything is matched.
    // A bare host is the front of what names it, so its length is all that is kept of
    // it while the `Host` field is made to agree: the target does not change meanwhile.
    let named = match head.uri().authority() {
        Some(authority) => Some(bare_host(authority.as_str())?.len()),
        None => None,
    };
    // Before the target's host takes the `Host` field's place, the field an HTTP/1 request
    // came with is held to what RFC 9112 §3.2 asks of it: one field line, holding a host,
    // and one there at all from HTTP/1.1. Replaced first, a second field or an invalid one
    // would be gone before anything could refuse it. A request in origin-form has its field
    // read for routing below, and HTTP/2 carries its host as `:authority`.
    if named.is_some() && matches!(head.version(), Version::HTTP_10 | Version::HTTP_11) {
        match head.host_field() {
            Ok(field) => {
                bare_host(field)?;
            }
            Err(HostError::Missing) if head.version() == Version::HTTP_10 => {}
            Err(error) => return Err(error.into()),
        }
    }
    head.agree_host()?;
    // RFC 9110 §7.6.2: a TRACE or OPTIONS that may be forwarded no further is answered
    // here, by its final recipient, and one that may goes on with one hop fewer.
    let left = if matches!(*head.method(), Method::TRACE | Method::OPTIONS) {
        max_forwards(&head.fields())
    } else {
        None
    };
    if let Some(left) = left {
        let Some(fewer) = left.checked_sub(1) else {
            return Err(Rejection::MaxForwards {
                options: *head.method() == Method::OPTIONS,
            });
        };
        head.set_field(MAX_FORWARDS, HeaderValue::from(fewer))?;
    }
    // Before routing, so that a rule's predicates read what the upstream will be told, and
    // before the host is borrowed from the head for routing.
    let address = forward(head, listener, client, id)?;
    let host = match (named, head.uri().authority()) {
        (Some(length), Some(authority)) => {
            authority.as_str().get(..length).ok_or(HostError::Invalid)?
        }
        _ => bare_host(head.host_field()?)?,
    };
    // Before routing: the connection's listener does not serve the host, whatever routes
    // it has, and another's might.
    if client.misdirects(host) {
        return Err(Rejection::Misdirected);
    }
    // An encoded slash inside a segment is kept for routing, and refused below by every
    // rule but one that takes it (03 §11); the usual path never takes the second pass.
    let (path, encoded_slash) = match normalise_path(head.uri().path()) {
        Ok(path) => (path, false),
        Err(NormaliseError::EncodedSlash) => (
            normalise_path_with(head.uri().path(), EncodedSlash::Keep)?,
            true,
        ),
        Err(error) => return Err(error.into()),
    };
    // Where the listener ignores path parameters, everything that decides reads the path
    // without them, the router and the rate limits alike, and what goes upstream keeps
    // them (03 §11). A path with none, the usual one, is the same path.
    let matched = match listener.path_parameters {
        PathParameters::Match => Cow::Borrowed(&*path),
        PathParameters::Ignore => without_parameters(&path),
    };
    if found.hop_by_hop {
        head.check_connection(id.is_some())?;
    }
    // Read before the hop-by-hop fields come off, as they must for everything else: an
    // `Upgrade` is one, and the only WebSocket the gateway carries says it (19 §2).
    let websocket = if connect {
        Some(Opening::Connect)
    } else if found.hop_by_hop {
        crate::websocket::handshake(head.version(), head.method(), &head.fields())
            .map(|key| Opening::Upgrade(key.value()))
    } else {
        None
    };
    // What routing reads of the head is let go of before anything in it changes.
    let id = {
        let fields = head.fields();
        let request = RequestParts {
            host,
            path: &matched,
            query: head.uri().query().unwrap_or_default(),
            // An extended CONNECT for WebSocket is routed as the GET it replaces (19 §3).
            method: if connect {
                &crate::websocket::OPENING
            } else {
                head.method()
            },
            headers: &fields,
        };
        route(&request).ok_or(Rejection::NoRoute)?
    };
    // A router only ever yields rules of the snapshot it was compiled into.
    let rule = snapshot.rule(id).ok_or(Rejection::NoBackend)?;
    // Refused by the rule it reached, not by the listener, so that a rule that does not
    // keep it cannot be reached by one: `/admin%2Fusers` is not under `/admin`, and would
    // otherwise land on a catch-all.
    if encoded_slash && !rule.keeps_encoded_slash {
        return Err(NormaliseError::EncodedSlash.into());
    }
    // Which clients may reach the rule at all, before anything it does for one or answers it
    // with, a redirect to `https` and a preflight's answer among them (03 §5). A rule that
    // takes every client costs this one branch.
    if let Some(access) = &rule.access {
        access.check(address).map_err(Rejection::Access)?;
    }
    // A rule with CORS answers a browser's preflight itself (03 §5), before who the request
    // must be, which a preflight never says, and with nothing of it sent on or counted
    // against a limit; and has every other answer to its requests say of CORS what it
    // says. A rule without costs this one branch.
    let origin = match &rule.cors {
        Some(cors) => {
            if *head.method() == Method::OPTIONS
                && let Some(preflight) = crate::cors::preflight(cors, &head.fields())
            {
                return Ok(Decision::Preflight(Preflighted {
                    rule,
                    id,
                    preflight,
                }));
            }
            // What CORS has every answer to it say of its origin, read now, from the head
            // as it came: before its rule or its service's allow changes it, and before
            // what its own `Connection` names comes off.
            crate::cors::origin_of(cors, &*head)
        }
        None => None,
    };
    // The coding its answer may be compressed in, read as the origin is from the head as it
    // came: a rule may take the field off so that its backend does not compress. A rule
    // without compression costs this one branch.
    let coding = match &rule.compression {
        Some(_) => compression::asked(head.version(), &head.fields(), client.showed_any()).ok(),
        None => None,
    };
    // A grpc-web call its rule bridges is a native gRPC call from here on, to all that
    // reads it after routing: answered as one, and its head made a native call's before
    // an authorization service, its limits, its rule's changes, its mirrors and its backend
    // read it (03 §5). A rule that bridges nothing costs this one branch.
    let mut bridging = match rule.outcome {
        Outcome::Forward { grpc_web: true, .. } => crate::grpc::web::read(&*head)?,
        _ => None,
    };
    if let Some(reading) = &bridging {
        bridged.set(Some(reading.bridged));
    }
    // Who the request must be, before anything the rule does to it or answers it with
    // (03 §5), and what that establishes: the client certificate its connection showed
    // first, then a method's credential. A rule that asks nothing costs this one branch.
    let mut verified = None;
    let mut caller = None;
    if let Some(auth) = &rule.auth
        && !to_https(rule, listener)
    {
        if let Some(taken) = &auth.client_certificate {
            client_name::check(client.shown(), taken).map_err(Rejection::Certificate)?;
        }
        match &auth.method {
            None => {}
            Some(CompiledMethod::Invalid { .. }) => return Err(Rejection::InvalidAuth),
            Some(CompiledMethod::Jwt {
                issuers, claims, ..
            }) => {
                // A rule none of whose issuers can be served, BoringSSL taking none of their
                // keys, serves nothing, whatever token comes; one issuer that cannot has its
                // own tokens refused, 503, by the check.
                if issuers.iter().all(|issuer| keys.none_taken(issuer.id())) {
                    return Err(Rejection::InvalidAuth);
                }
                let fields = head.fields();
                let token = bearer(fields.values(&AUTHORIZATION)).map_err(Rejection::Auth)?;
                let passed = check(
                    token,
                    issuers.iter().map(|issuer| &**issuer),
                    keys,
                    clock(),
                    claims,
                )
                .map_err(Rejection::Auth)?;
                verified = Some(Box::new(passed));
            }
            Some(CompiledMethod::ApiKey { keys, header, .. }) => {
                let passed = api_key::check(head.fields().values(header), keys)
                    .map_err(Rejection::ApiKey)?;
                caller = Some(passed);
            }
            Some(CompiledMethod::Basic { users, .. }) => {
                let passed = basic::check(head.fields().values(&AUTHORIZATION), users)
                    .map_err(Rejection::Basic)?;
                caller = Some(passed);
            }
        }
        // An external service is asked last, once the rest has passed, and before anything
        // the rule does: deciding stops here, and goes on in `resume` with what it said.
        if auth.external.is_some() {
            let paused = Paused {
                named,
                found,
                connect,
                websocket,
                requester: Requester {
                    address,
                    peer: client.peer().map(|peer| peer.ip()),
                },
                marking,
                origin,
                coding,
            };
            if let Some(reading) = bridging.take() {
                reading.apply(head)?;
            }
            return Ok(Decision::Check(checking(id, verified, caller, paused)));
        }
    }
    let backends = match &rule.outcome {
        Outcome::Forward { backends, .. } => backends,
        Outcome::Redirect(redirect) => {
            let scheme = match listener.protocol {
                Protocol::Https => Scheme::Https,
                Protocol::Http | Protocol::Tcp | Protocol::Tls | Protocol::Udp => Scheme::Http,
            };
            let location = redirect
                .location(&Requested {
                    scheme,
                    host,
                    path: &path,
                    parameters: listener.path_parameters,
                    query: head.uri().query(),
                })
                .map_err(|_| Rejection::Target)?;
            return Ok(Decision::Redirect(Redirected {
                rule,
                id,
                status: redirect.status(),
                location,
                verified,
                caller,
                origin,
            }));
        }
    };
    let (backend, upstream) = match backends.pick_at(random()) {
        Some((at, Destination::Upstream(upstream))) => (at, upstream),
        Some((_, Destination::Invalid(_))) => return Err(Rejection::InvalidBackend),
        None => return Err(Rejection::NoBackend),
    };
    let pins = pins_for(snapshot, upstream, &*head);
    let limited = if rule.limits.is_empty()
        || (marking == Marking::Enforced && !snapshot.rate_limiting().enforces())
    {
        0
    } else {
        let routed = Routed {
            // An extended CONNECT for WebSocket is the GET it replaces here too (19 §3).
            method: if connect {
                crate::websocket::OPENING.as_str()
            } else {
                head.method().as_str()
            },
            host,
            path: &matched,
            client: Requester {
                address,
                peer: client.peer().map(|peer| peer.ip()),
            },
        };
        limited(rule, &routed)
    };
    // Which of the rule's mirrors take this request, drawn here, where what each is sent
    // is made: only a mirror that takes it has a copy made. A rule without mirrors draws
    // nothing and holds nothing for them.
    let mut mirrors = Vec::new();
    if !rule.mirrors.is_empty() {
        for (at, mirror) in rule.mirrors.iter().enumerate() {
            if mirror.takes(random()) {
                mirrors.push(Mirroring {
                    mirror: at,
                    own: None,
                });
            }
        }
    }

    // Whatever can still fail comes before the target and the rest of the headers change.
    // A query with no path before it (`http://a?q=1`) is read as the path `/`, and is
    // given it: origin-form has no target without a path (RFC 9112 §3.2.1).
    let pathless = head
        .uri()
        .path_and_query()
        .is_some_and(|target| target.as_str().starts_with('?'));
    // A rewrite's path is made from the normalised one, and is normal itself: from the
    // one routed on, or, where parameters are ignored, so as to be its change once the
    // upstream has set aside those it keeps (18 §4).
    let mut rewritten = rule
        .rewrite
        .as_ref()
        .and_then(UrlRewrite::path)
        .map(|change| changed_target(change, listener, &path, head.uri()))
        .transpose()?;
    let own = match rule.of_backend(backend) {
        Some(own) => Some(own_changes(own, listener, &path, head.uri())?),
        None => None,
    };
    // The normalised target is what goes upstream unless a rewrite takes its place; with
    // one, it is made only for a copy that stands before the rewrite.
    let copied_before_rewrite = || {
        rule.steps
            .iter()
            .take_while(|step| **step != Step::Rewrite)
            .any(|step| {
                matches!(step, Step::Copy(at) if mirrors.iter().any(|taken| taken.mirror == *at))
            })
    };
    let target = if rewritten.is_none() || copied_before_rewrite() {
        match path {
            Cow::Owned(path) => Some(with_path(head.uri(), path)?),
            Cow::Borrowed(path) if pathless => Some(with_path(head.uri(), path.to_owned())?),
            Cow::Borrowed(_) => None,
        }
    } else {
        None
    };

    // What every copy has: the normal target, no hop-by-hop headers; a bridged call's, a
    // native call's head.
    if let Some(target) = target {
        head.set_uri(target);
    }
    if let Some(reading) = bridging {
        reading.apply(head)?;
    }
    let trailers = if found.hop_by_hop {
        head.strip_request()?
    } else {
        found.trailers
    };
    head.note_trailers(trailers);
    // A request's trailers go no further than the gateway (03 §11), and nor does the
    // declaration of what they would hold.
    if found.trailer {
        head.remove_where(|name| name.eq_ignore_ascii_case(b"trailer"))?;
    }
    // A token, a key or credentials that passed go no further than the gateway unless the rule
    // forwards it: neither to the backend nor to a mirror. A rule's own header changes,
    // after, may set the field for the backend afresh.
    match rule.auth.as_ref().and_then(|auth| auth.method.as_ref()) {
        Some(CompiledMethod::Jwt {
            forward_token: false,
            ..
        }) => head.remove_where(|name| name.eq_ignore_ascii_case(b"authorization"))?,
        Some(CompiledMethod::ApiKey {
            header,
            forward_key: false,
            ..
        }) => head.remove_where(|name| name.eq_ignore_ascii_case(header.as_str().as_bytes()))?,
        Some(CompiledMethod::Basic {
            forward_credentials: false,
            ..
        }) => head.remove_where(|name| name.eq_ignore_ascii_case(b"authorization"))?,
        _ => {}
    }
    // Then the rule's changes, in its order, and the copies made between them.
    for step in &rule.steps {
        match *step {
            Step::Rewrite => {
                if let Some(target) = rewritten.take() {
                    head.set_uri(target);
                }
                if let Some(host) = rule.rewrite.as_ref().and_then(UrlRewrite::host) {
                    head.set_host(host)?;
                }
            }
            Step::RequestHeaders => {
                if let Some(changes) = &rule.request_headers {
                    head.apply(changes)?;
                }
            }
            Step::Copy(at) if websocket.is_none() => {
                if let Some(taken) = mirrors.iter_mut().find(|taken| taken.mirror == at) {
                    taken.own = Some(Copied {
                        target: head.uri().clone(),
                        fields: head.to_map(),
                    });
                }
            }
            // A handshake's mirrors are sent nothing, so nothing is copied for them.
            Step::Copy(_) => {}
        }
    }
    if let Some(own) = own {
        changed_for_backend(head, own, websocket.is_some(), &mut mirrors)?;
    }
    Ok(Decision::Forward(Forward {
        rule,
        id,
        upstream,
        backend,
        mirrors,
        websocket,
        limited,
        client: address,
        verified,
        caller,
        origin,
        coding,
        pins,
    }))
}

/// A request whose rule asks an external service whether it may go on (03 §5), once the
/// rest of its auth has passed: what deciding it found before it stopped to ask, none of it
/// borrowed from the request's head, which has had nothing done to it that its rule does,
/// nor from the config, which the rule is found in again by `id`. [`resume`] goes on with
/// it, on the same config, once the service has said.
#[derive(Debug, Clone)]
pub struct Checking {
    /// The rule's route and its position in it.
    pub id: RuleId,
    /// What its token established, under a rule that asks for one beside the service.
    pub verified: Option<Box<Verified>>,
    /// Who it passed as, its API key's caller or its user, under a rule that asks one beside
    /// the service.
    pub caller: Option<Caller>,
    /// Where deciding stopped.
    paused: Paused,
}

/// Where deciding stops for a rule asking a service. Out of line and cold: a rule asking one
/// is the rare one, and its boxing stays out of the request core. The stop still costs a
/// request under no such rule something, more than its one branch: with it, the compiler no
/// longer inlines the survey and forwarding into the request core (03 §5 has the count).
#[cold]
#[inline(never)]
fn checking(
    id: RuleId,
    verified: Option<Box<Verified>>,
    caller: Option<Caller>,
    paused: Paused,
) -> Box<Checking> {
    Box::new(Checking {
        id,
        verified,
        caller,
        paused,
    })
}

/// What deciding a request found before it stopped to ask an external service, that the
/// rest of deciding reads: whatever is borrowed from the head is read from it again.
#[derive(Debug, Clone)]
struct Paused {
    /// The length of the host the target names, if it names one; the `Host` field's
    /// otherwise.
    named: Option<usize>,
    /// What the head held as it came.
    found: Survey,
    /// Whether it is an extended CONNECT for WebSocket.
    connect: bool,
    /// How a WebSocket's handshake came, if it is one.
    websocket: Option<Opening>,
    /// The client, as a limit's key reads it.
    requester: Requester,
    /// Which of the rule's limits to mark.
    marking: Marking,
    /// What CORS has its answer say of its origin ([`Forward::origin`]), read before its
    /// service's allow could change the head.
    origin: Option<Box<HeaderValue>>,
    /// The coding its answer may be compressed in ([`Forward::coding`]), read then too.
    coding: Option<Coding>,
}

impl Checking {
    /// How a WebSocket's handshake came, if the request is one: a WebSocket is asked about
    /// once, as its handshake.
    #[must_use]
    pub fn websocket(&self) -> Option<&Opening> {
        self.paused.websocket.as_ref()
    }

    /// What CORS has its answer say of its origin ([`Forward::origin`]), whoever answers
    /// it: its backend, or the gateway for its service's denial.
    #[must_use]
    pub fn origin(&self) -> Option<&HeaderValue> {
        self.paused.origin.as_deref()
    }

    /// The rule the request was routed to, and what it asks of the service, in `snapshot`,
    /// the config it was decided on.
    #[must_use]
    pub fn rule<'a>(
        &self,
        snapshot: &'a Compiled,
    ) -> Option<(&'a Arc<CompiledRule>, &'a CompiledExternal)> {
        let rule = snapshot.rule(self.id)?;
        let external = rule.auth.as_ref()?.external.as_deref()?;
        Some((rule, external))
    }
}

/// A change an external service's allow makes to a request's headers
/// ([03 §5](../../docs/03-data-plane.md)), made before its rule's own, which may change them
/// again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Every value of the name taken off.
    Remove(HeaderName),
    /// A value added, after any the name has.
    Add(HeaderName, HeaderValue),
    /// A value added where the name has one already; nothing where it has none.
    AddToHad(HeaderName, HeaderValue),
}

impl Change {
    /// What an allow that gave `given` changes, as `external`'s check reads one. Over HTTP,
    /// the client's own of every name the rule copies comes off whether or not the service
    /// gave one, so that such a header comes from the service or not at all, then each
    /// value the service gave of those names is added, in its order. Over gRPC, each header
    /// given is set, in place of the request's of its name, but those the gateway keeps for
    /// itself ([`edgerush_config::is_gateways_own`]): as [`Change::granted`] has them.
    #[must_use]
    pub fn of_allow(external: &CompiledExternal, given: &[(HeaderName, HeaderValue)]) -> Vec<Self> {
        match external.protocol {
            ExternalProtocol::Http => {
                let copied = &external.allowed_response_headers;
                let removed = copied.iter().cloned().map(Self::Remove);
                let added = given
                    .iter()
                    .filter(|(name, _)| copied.contains(name))
                    .map(|(name, value)| Self::Add(name.clone(), value.clone()));
                removed.chain(added).collect()
            }
            ExternalProtocol::Grpc => {
                let set: Vec<_> = given
                    .iter()
                    .filter(|(name, _)| !edgerush_config::is_gateways_own(name))
                    .cloned()
                    .collect();
                Self::granted(&set, &[], &[])
            }
        }
    }

    /// What a gRPC service's allow changes, as Envoy makes it: each header `set` in place of
    /// the request's of its name, a later one of a name replacing an earlier; then each
    /// `appended` added where the request has its name; then each name `removed` taken off.
    #[must_use]
    pub fn granted(
        set: &[(HeaderName, HeaderValue)],
        appended: &[(HeaderName, HeaderValue)],
        removed: &[HeaderName],
    ) -> Vec<Self> {
        let set = set.iter().flat_map(|(name, value)| {
            [
                Self::Remove(name.clone()),
                Self::Add(name.clone(), value.clone()),
            ]
        });
        let appended = appended
            .iter()
            .map(|(name, value)| Self::AddToHad(name.clone(), value.clone()));
        let removed = removed.iter().cloned().map(Self::Remove);
        set.chain(appended).chain(removed).collect()
    }
}

/// Goes on deciding a request whose rule's external service allowed it, as [`decide`] would
/// have, from where it stopped to ask (`checking`), on `snapshot`, the config it was decided
/// on: with the allow's `changes` made on the request, in their order, before the rule's
/// own, which may change them again. `random` is drawn from as [`decide`] draws from it.
///
/// It keeps its own copy of what [`decide`] does after the auth step: a change to either is
/// made in both, as `decide_with` says.
///
/// # Errors
///
/// As [`decide`], for what can still refuse a request once its auth has passed.
pub fn resume<'a, H: Head>(
    snapshot: &'a Compiled,
    listener: &CompiledListener,
    head: &mut H,
    random: &mut impl FnMut() -> u64,
    checking: Checking,
    changes: &[Change],
) -> Result<Decision<'a>, Rejection> {
    // A rule found on the config it was routed on, which asks a service, as it did.
    let (rule, _) = checking.rule(snapshot).ok_or(Rejection::InvalidAuth)?;
    let Checking {
        id,
        verified,
        caller,
        paused,
    } = checking;
    // Nothing has changed the head since it was routed: what routing read of it, it reads
    // again.
    let host = routed_host(&*head, paused.named)?;
    let (path, _) = routed_path(head.uri().path())?;
    let matched = match listener.path_parameters {
        PathParameters::Match => Cow::Borrowed(&*path),
        PathParameters::Ignore => without_parameters(&path),
    };
    let (upstream, backend, limited, mut mirrors, rewritten, own) = match choose(
        snapshot,
        listener,
        &*head,
        rule,
        host,
        &path,
        &matched,
        paused.connect,
        paused.requester,
        paused.marking,
        random,
    )? {
        Chosen::Redirect { status, location } => {
            return Ok(Decision::Redirect(Redirected {
                rule,
                id,
                status,
                location,
                verified,
                caller,
                origin: paused.origin,
            }));
        }
        Chosen::Forward {
            upstream,
            backend,
            limited,
            mirrors,
            rewritten,
            own,
        } => (upstream, backend, limited, mirrors, rewritten, own),
    };
    let pins = pins_for(snapshot, upstream, &*head);
    let target = target_of(&*head, path, rewritten.is_some(), rule, &mirrors)?;
    changed(
        head,
        rule,
        paused.found,
        paused.websocket.is_some(),
        target,
        rewritten,
        &mut mirrors,
        changes,
    )?;
    if let Some(own) = own {
        changed_for_backend(head, own, paused.websocket.is_some(), &mut mirrors)?;
    }
    Ok(Decision::Forward(Forward {
        rule,
        id,
        upstream,
        backend,
        mirrors,
        websocket: paused.websocket,
        limited,
        client: paused.requester.address,
        verified,
        caller,
        origin: paused.origin,
        coding: paused.coding,
        pins,
    }))
}

/// The path and query an external service is asked about for a request (03 §5): `prefix`,
/// if its rule gives one, then the request's normalised path — as routed on, any parameters
/// kept — and its query, as it came.
///
/// # Errors
///
/// [`Rejection::Path`] for a path with no normal form, which routing refused already, and
/// [`Rejection::Target`] for a target the `http` crate does not take, not known to happen.
pub(crate) fn check_target<H: Head>(
    head: &H,
    prefix: Option<&str>,
) -> Result<PathAndQuery, Rejection> {
    let (path, _) = routed_path(head.uri().path())?;
    let query = head.uri().query();
    let mut target = String::with_capacity(
        prefix.map_or(0, str::len) + path.len() + query.map_or(0, |query| query.len() + 1),
    );
    if let Some(prefix) = prefix {
        target.push_str(prefix);
    }
    target.push_str(&path);
    if let Some(query) = query {
        target.push('?');
        target.push_str(query);
    }
    PathAndQuery::try_from(target).map_err(|_| Rejection::Target)
}

/// The host a request was routed on: the front `named` bytes of what its target names, if
/// it names one; its `Host` field's host otherwise.
fn routed_host<H: Head>(head: &H, named: Option<usize>) -> Result<&str, Rejection> {
    Ok(match (named, head.uri().authority()) {
        (Some(length), Some(authority)) => {
            authority.as_str().get(..length).ok_or(HostError::Invalid)?
        }
        _ => bare_host(head.host_field()?)?,
    })
}

/// `path` normalised, and whether it holds an encoded slash inside a segment, kept for
/// routing and refused by every rule but one that takes it (03 §11); the usual path never
/// takes the second pass.
fn routed_path(path: &str) -> Result<(Cow<'_, str>, bool), Rejection> {
    match normalise_path(path) {
        Ok(path) => Ok((path, false)),
        Err(NormaliseError::EncodedSlash) => {
            Ok((normalise_path_with(path, EncodedSlash::Keep)?, true))
        }
        Err(error) => Err(error.into()),
    }
}

/// What a request's rule makes of it once its auth has passed, worked out from its head
/// without changing it.
enum Chosen<'a> {
    /// A redirect: its status, and where the client is sent.
    Redirect {
        status: StatusCode,
        location: HeaderValue,
    },
    /// An upstream, and what goes with it.
    Forward {
        upstream: UpstreamId,
        backend: usize,
        limited: u64,
        mirrors: Vec<Mirroring>,
        rewritten: Option<Uri>,
        own: Option<OwnChanges<'a>>,
    },
}

/// Works out what `rule` makes of a request routed on `host` and `path` (`matched` without
/// parameters where the listener ignores them), from its head as it stands: a redirect's
/// `Location`; or the backend picked, the limits it is under, the mirrors that take it and
/// the targets its rewrite and its backend's own give it — all that can still refuse it,
/// before anything of it changes.
#[expect(
    clippy::too_many_arguments,
    reason = "each is a different thing deciding has found, as for `decide_with`"
)]
fn choose<'a, H: Head>(
    snapshot: &Compiled,
    listener: &CompiledListener,
    head: &H,
    rule: &'a CompiledRule,
    host: &str,
    path: &str,
    matched: &str,
    connect: bool,
    requester: Requester,
    marking: Marking,
    random: &mut impl FnMut() -> u64,
) -> Result<Chosen<'a>, Rejection> {
    let backends = match &rule.outcome {
        Outcome::Forward { backends, .. } => backends,
        Outcome::Redirect(redirect) => {
            let scheme = match listener.protocol {
                Protocol::Https => Scheme::Https,
                Protocol::Http | Protocol::Tcp | Protocol::Tls | Protocol::Udp => Scheme::Http,
            };
            let location = redirect
                .location(&Requested {
                    scheme,
                    host,
                    path,
                    parameters: listener.path_parameters,
                    query: head.uri().query(),
                })
                .map_err(|_| Rejection::Target)?;
            return Ok(Chosen::Redirect {
                status: redirect.status(),
                location,
            });
        }
    };
    let (backend, upstream) = match backends.pick_at(random()) {
        Some((at, Destination::Upstream(upstream))) => (at, upstream),
        Some((_, Destination::Invalid(_))) => return Err(Rejection::InvalidBackend),
        None => return Err(Rejection::NoBackend),
    };
    let limited = if rule.limits.is_empty()
        || (marking == Marking::Enforced && !snapshot.rate_limiting().enforces())
    {
        0
    } else {
        let routed = Routed {
            // An extended CONNECT for WebSocket is the GET it replaces here too (19 §3).
            method: if connect {
                crate::websocket::OPENING.as_str()
            } else {
                head.method().as_str()
            },
            host,
            path: matched,
            client: requester,
        };
        limited(rule, &routed)
    };
    // Which of the rule's mirrors take this request, drawn here, where what each is sent
    // is made: only a mirror that takes it has a copy made. A rule without mirrors draws
    // nothing and holds nothing for them.
    let mut mirrors = Vec::new();
    if !rule.mirrors.is_empty() {
        for (at, mirror) in rule.mirrors.iter().enumerate() {
            if mirror.takes(random()) {
                mirrors.push(Mirroring {
                    mirror: at,
                    own: None,
                });
            }
        }
    }
    // A rewrite's path is made from the normalised one, and is normal itself: from the
    // one routed on, or, where parameters are ignored, so as to be its change once the
    // upstream has set aside those it keeps (18 §4).
    let rewritten = rule
        .rewrite
        .as_ref()
        .and_then(UrlRewrite::path)
        .map(|change| changed_target(change, listener, path, head.uri()))
        .transpose()?;
    let own = match rule.of_backend(backend) {
        Some(own) => Some(own_changes(own, listener, path, head.uri())?),
        None => None,
    };
    Ok(Chosen::Forward {
        upstream,
        backend,
        own,
        limited,
        mirrors,
        rewritten,
    })
}

/// The normalised target a request goes upstream with, made from its normalised `path`,
/// where it is not the target it came with: unless a rewrite takes its place
/// (`rewritten`), and then only for a copy of `mirrors` that stands before the rewrite.
fn target_of<H: Head>(
    head: &H,
    path: Cow<'_, str>,
    rewritten: bool,
    rule: &CompiledRule,
    mirrors: &[Mirroring],
) -> Result<Option<Uri>, Rejection> {
    // A query with no path before it (`http://a?q=1`) is read as the path `/`, and is
    // given it: origin-form has no target without a path (RFC 9112 §3.2.1).
    let pathless = head
        .uri()
        .path_and_query()
        .is_some_and(|target| target.as_str().starts_with('?'));
    let copied_before_rewrite = || {
        rule.steps
            .iter()
            .take_while(|step| **step != Step::Rewrite)
            .any(|step| {
                matches!(step, Step::Copy(at) if mirrors.iter().any(|taken| taken.mirror == *at))
            })
    };
    if rewritten && !copied_before_rewrite() {
        return Ok(None);
    }
    Ok(match path {
        Cow::Owned(path) => Some(with_path(head.uri(), path)?),
        Cow::Borrowed(path) if pathless => Some(with_path(head.uri(), path.to_owned())?),
        Cow::Borrowed(_) => None,
    })
}

/// Makes a request's head what its upstream is to see, once nothing can refuse it: the
/// normal `target`, if it changes; no hop-by-hop headers, as `found` says it had; no
/// trailers' declaration; its credential taken off unless its rule forwards it; then what
/// an external service's allow changes, `allowed`; then the rule's changes, in its order,
/// its `rewritten` target among them, and a copy made at each of `mirrors`' places — none
/// for a WebSocket's handshake (`websocket`).
#[expect(
    clippy::too_many_arguments,
    reason = "each is a different thing deciding has found, as for `decide_with`"
)]
fn changed<H: Head>(
    head: &mut H,
    rule: &CompiledRule,
    found: Survey,
    websocket: bool,
    target: Option<Uri>,
    mut rewritten: Option<Uri>,
    mirrors: &mut [Mirroring],
    allowed: &[Change],
) -> Result<(), Rejection> {
    // What every copy has: the normal target, no hop-by-hop headers.
    if let Some(target) = target {
        head.set_uri(target);
    }
    let trailers = if found.hop_by_hop {
        head.strip_request()?
    } else {
        found.trailers
    };
    head.note_trailers(trailers);
    // A request's trailers go no further than the gateway (03 §11), and nor does the
    // declaration of what they would hold.
    if found.trailer {
        head.remove_where(|name| name.eq_ignore_ascii_case(b"trailer"))?;
    }
    // A token, a key or credentials that passed go no further than the gateway unless the rule
    // forwards it: neither to the backend nor to a mirror. A rule's own header changes,
    // after, may set the field for the backend afresh.
    match rule.auth.as_ref().and_then(|auth| auth.method.as_ref()) {
        Some(CompiledMethod::Jwt {
            forward_token: false,
            ..
        }) => head.remove_where(|name| name.eq_ignore_ascii_case(b"authorization"))?,
        Some(CompiledMethod::ApiKey {
            header,
            forward_key: false,
            ..
        }) => head.remove_where(|name| name.eq_ignore_ascii_case(header.as_str().as_bytes()))?,
        Some(CompiledMethod::Basic {
            forward_credentials: false,
            ..
        }) => head.remove_where(|name| name.eq_ignore_ascii_case(b"authorization"))?,
        _ => {}
    }
    // What the service's allow changes (03 §5).
    for change in allowed {
        match change {
            Change::Remove(name) => {
                head.remove_where(|field| field.eq_ignore_ascii_case(name.as_str().as_bytes()))?;
            }
            Change::Add(name, value) => head.append_field(name.clone(), value.clone())?,
            Change::AddToHad(name, value) => {
                if head.fields().values(name).next().is_some() {
                    head.append_field(name.clone(), value.clone())?;
                }
            }
        }
    }
    // Then the rule's changes, in its order, and the copies made between them.
    for step in &rule.steps {
        match *step {
            Step::Rewrite => {
                if let Some(target) = rewritten.take() {
                    head.set_uri(target);
                }
                if let Some(host) = rule.rewrite.as_ref().and_then(UrlRewrite::host) {
                    head.set_host(host)?;
                }
            }
            Step::RequestHeaders => {
                if let Some(changes) = &rule.request_headers {
                    head.apply(changes)?;
                }
            }
            Step::Copy(at) if !websocket => {
                if let Some(taken) = mirrors.iter_mut().find(|taken| taken.mirror == at) {
                    taken.own = Some(Copied {
                        target: head.uri().clone(),
                        fields: head.to_map(),
                    });
                }
            }
            // A handshake's mirrors are sent nothing, so nothing is copied for them.
            Step::Copy(_) => {}
        }
    }
    Ok(())
}

/// The target `uri` becomes when `change` is made to its normalised `path`, the one routed
/// on. It is normal itself: on a listener that ignores path parameters, made so as to be its
/// change once the upstream has set aside those it keeps (18 §4).
#[inline]
fn changed_target(
    change: &PathModifier,
    listener: &CompiledListener,
    path: &str,
    uri: &Uri,
) -> Result<Uri, Rejection> {
    let mut changed = String::with_capacity(path.len());
    match listener.path_parameters {
        PathParameters::Match => change.write(path, &mut changed),
        PathParameters::Ignore => change.write_ignoring_parameters(path, &mut changed),
    }
    with_path(uri, changed)
}

/// What the backend picked has done to its request: its changes, and the target its rewrite
/// gives, if it gives one. The target is boxed, so that a request whose backend has nothing
/// done carries two empty pointers and no room for one.
type OwnChanges<'a> = (&'a BackendChanges, Option<Box<Uri>>);

/// The `own` changes of the backend picked, with the target they come to: made from the path
/// routed on, whatever the rule's own rewrite makes of it, as the prefix a backend replaces
/// is the one its rule matched (18 §4). Out of line, as `changed_for_backend` is.
#[inline(never)]
fn own_changes<'a>(
    own: &'a BackendChanges,
    listener: &CompiledListener,
    path: &str,
    uri: &Uri,
) -> Result<OwnChanges<'a>, Rejection> {
    let target = own
        .rewrite
        .as_ref()
        .and_then(UrlRewrite::path)
        .map(|change| changed_target(change, listener, path, uri).map(Box::new))
        .transpose()?;
    Ok((own, target))
}

/// Makes the `own` changes of the backend picked to a request's head, last, so that where
/// its rule changes the same thing the backend's holds (03 §5): its `target`, the host, the
/// headers. A mirror's copy is of the request as its rule has it, not as one backend does,
/// so each of `mirrors` that would have copied the head as it goes upstream has its copy
/// made first; none for a WebSocket's handshake (`websocket`). Out of line: a backend with
/// changes of its own is the rare one.
#[inline(never)]
fn changed_for_backend<H: Head>(
    head: &mut H,
    (own, target): OwnChanges<'_>,
    websocket: bool,
    mirrors: &mut [Mirroring],
) -> Result<(), Rejection> {
    if own.request_headers.is_none() && own.rewrite.is_none() {
        return Ok(());
    }
    if !websocket {
        for taken in mirrors.iter_mut().filter(|taken| taken.own.is_none()) {
            taken.own = Some(Copied {
                target: head.uri().clone(),
                fields: head.to_map(),
            });
        }
    }
    if let Some(target) = target {
        head.set_uri(*target);
    }
    if let Some(host) = own.rewrite.as_ref().and_then(UrlRewrite::host) {
        head.set_host(host)?;
    }
    if let Some(changes) = &own.request_headers {
        head.apply(changes)?;
    }
    Ok(())
}

/// The same target with another path.
fn with_path(uri: &Uri, path: String) -> Result<Uri, Rejection> {
    let mut target = path;
    if let Some(query) = uri.query() {
        target.push('?');
        target.push_str(query);
    }
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(PathAndQuery::try_from(target).map_err(|_| Rejection::Target)?);
    Uri::from_parts(parts).map_err(|_| Rejection::Target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forwarding::Asked;
    use crate::head::survey;
    use crate::raw::RawHead;
    use edgerush_config::{Config, compile};
    use edgerush_router::Fields;
    use http::header::{HOST, HeaderMap, HeaderValue};
    use http::request::Parts;
    use http::{Method, Request};
    use proptest::prelude::*;

    /// [`super::decide`], with no issuer's keys and a clock that must not be asked: no rule
    /// of the tests that call it asks who a request is, and a rule that asks nothing reads
    /// no time.
    fn decide<'a, H: Head>(
        snapshot: &'a Compiled,
        listener: &CompiledListener,
        head: &mut H,
        client: &Client,
        random: &mut impl FnMut() -> u64,
        id: Option<&HeaderValue>,
    ) -> Result<Decision<'a>, Rejection> {
        super::decide(
            snapshot,
            &JwtKeys::default(),
            listener,
            head,
            client,
            random,
            &mut || panic!("the time asked of a rule without auth"),
            id,
        )
    }

    /// [`super::decide_routed`], as [`decide`] is.
    fn decide_routed<'a, H: Head>(
        snapshot: &'a Compiled,
        listener: &CompiledListener,
        head: &mut H,
        client: &Client,
        random: &mut impl FnMut() -> u64,
        id: Option<&HeaderValue>,
        route: impl FnOnce(&RequestParts<'_, H::Fields<'_>>) -> Option<RuleId>,
    ) -> Result<Decision<'a>, Rejection> {
        super::decide_routed(
            snapshot,
            &JwtKeys::default(),
            listener,
            head,
            client,
            random,
            &mut || panic!("the time asked of a rule without auth"),
            id,
            route,
        )
    }

    /// A client that is no trusted proxy.
    fn peer() -> Client {
        Client::new("203.0.113.7".parse().unwrap())
    }

    const SHOP: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: ["10.0.0.0/8"], trusted_only_headers: [Forwarded, X-Real-IP, "X-Forwarded-*"] }, request_id: generate }
  admin: { address: "[::]:9090", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
  secure: { address: "[::]:8443", protocol: https, proxy_protocol: off, tls: { certificates: [secure], without_sni: secure }, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: shop
    listeners: [web, secure]
    hostnames:
      - { name: shop.example.com, falls_through: true }
    rules:
      - matches:
          - path: { prefix: /cart }
        filters:
          - type: request_header_modifier
            set: [{ name: X-Gateway, value: edgerush }]
            remove: [x-debug]
        forward:
          backends:
            - { upstream: cart, weight: 9 }
            - { upstream: cart-canary, weight: 1 }
      - matches:
          - path: { exact: /closed }
        forward:
          backends:
            - { upstream: cart, weight: 0 }
      - matches:
          - path: { prefix: /search }
            query: [{ name: q, value: { exact: "a b" } }]
        forward:
          backends:
            - { upstream: search, weight: 1 }
      - matches:
          - path: { prefix: /account }
            headers: [{ name: Cookie, value: { exact: "a=1; b=2" } }]
        forward:
          backends:
            - { upstream: search, weight: 1 }
      - matches:
          - path: { prefix: /plain }
            headers: [{ name: X-Forwarded-Proto, value: { exact: http } }]
        forward:
          backends:
            - { upstream: search, weight: 1 }
      - matches:
          - path: { prefix: /told }
        filters:
          - type: request_header_modifier
            set: [{ name: X-Forwarded-For, value: 192.0.2.1 }]
            remove: [via]
        forward:
          backends:
            - { upstream: search, weight: 1 }
      - matches:
          - path: { prefix: /v1 }
        filters:
          - { type: url_rewrite, host: api.internal, path: { replace_prefix: /api } }
        forward:
          backends:
            - { upstream: search, weight: 1 }
  - name: everything-else
    listeners: [web]
    hostnames:
      - { name: "*", falls_through: true }
    rules:
      - matches:
          - path: { prefix: /tenant }
            headers: [{ name: Host, value: { exact: tenant.example.net } }]
        forward:
          backends:
            - { upstream: search, weight: 1 }
      - matches:
          - path: { prefix: / }
        forward:
          backends:
            - { upstream: fallback, weight: 1 }
  - name: admin
    listeners: [admin]
    hostnames:
      - { name: "*", falls_through: true }
    rules:
      - matches:
          - path: { prefix: /status }
        forward:
          backends:
            - { upstream: admin, weight: 1 }
upstreams:
  admin: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9001"] } }
  cart: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9002"] } }
  cart-canary: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9003"] } }
  fallback: { load_balancer: p2c, endpoints: { listed: [] } }
  search: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9004"] } }
"#;

    fn shop() -> Compiled {
        compile(&shop_config(SHOP)).unwrap()
    }

    /// The config `yaml` states, with the certificate its `secure` listener names.
    fn shop_config(yaml: &str) -> Config {
        let mut config: Config = serde_saphyr::from_str(yaml).unwrap();
        let secure = edgerush_config::Certificate {
            chain: "C".to_owned(),
            key: "K".to_owned(),
        };
        config.certificates.insert("secure".to_owned(), secure);
        config
    }

    fn head(target: &str, fields: &[(&str, &str)]) -> Parts {
        let mut request = Request::builder().method(Method::GET).uri(target);
        for (name, value) in fields {
            request = request.header(*name, *value);
        }
        request.body(()).unwrap().into_parts().0
    }

    /// Where a request forwarded goes.
    fn forwarding(decision: Decision<'_>) -> Forward<'_> {
        match decision {
            Decision::Forward(forward) => forward,
            Decision::Redirect(redirected) => panic!("redirected to {:?}", redirected.location),
            Decision::Check(checking) => panic!("stopped to ask a service for {:?}", checking.id),
            Decision::Preflight(preflighted) => {
                panic!("answered as a preflight: {:?}", preflighted.preflight)
            }
        }
    }

    /// A config whose rules have CORS: `/api`, which lists its origin, under a service's
    /// auth and with a mirror; `/old`, of every origin, which redirects; `/gone`, whose
    /// backend is invalid; and `/plain`, under the same auth, which has none.
    const CORSED: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: shop
    listeners: [web]
    hostnames: [{ name: shop.example.com, falls_through: false }]
    rules:
      - matches: [{ path: { prefix: /api } }]
        auth: { external: { upstream: authz, protocol: http, http: { path: /check, allowed_response_headers: [] } } }
        filters:
          - { type: request_mirror, upstream: copies, fraction: { numerator: 1, denominator: 1 } }
        forward: { backends: [{ upstream: api, weight: 1 }] }
        cors: app
      - matches: [{ path: { prefix: /old } }]
        redirect: { status: 308, scheme: https, query: keep }
        cors: any
      - matches: [{ path: { prefix: /gone } }]
        forward: { backends: [{ invalid: Service shop/gone does not exist, weight: 1 }] }
        cors: app-2
      - matches: [{ path: { prefix: /plain } }]
        auth: { external: { upstream: authz, protocol: http, http: { path: /check, allowed_response_headers: [] } } }
        forward: { backends: [{ upstream: api, weight: 1 }] }
      - matches: [{ path: { prefix: /open } }]
        filters:
          - { type: request_header_modifier, remove: [origin] }
        forward: { backends: [{ upstream: api, weight: 1 }] }
        cors: app-3
      - matches: [{ path: { prefix: /any } }]
        forward: { backends: [{ upstream: api, weight: 1 }] }
        cors: any-2
      - matches: [{ path: { prefix: /bare } }]
        forward: { backends: [{ upstream: api, weight: 1 }] }
cors:
  app: { allow_origins: ["https://app.example"], allow_methods: [GET, PUT], allow_headers: [content-type], expose_headers: [x-total], allow_credentials: true, max_age_s: 600 }
  any: { allow_origins: ["*"], allow_methods: ["*"], allow_headers: ["*"], allow_credentials: false, max_age_s: 5 }
  app-2: { allow_origins: ["https://app.example"], allow_credentials: false, max_age_s: 5 }
  app-3: { allow_origins: ["https://app.example", "https://*.corp.example"], allow_credentials: false, max_age_s: 5 }
  any-2: { allow_origins: ["*"], allow_credentials: false, max_age_s: 5 }
upstreams:
  api: { load_balancer: p2c, endpoints: { listed: [] } }
  authz: { load_balancer: p2c, endpoints: { listed: [] } }
  copies: { load_balancer: p2c, endpoints: { listed: [] } }
"#;

    /// What a request [`CORSED`] forwards or redirects has its answer say of its origin.
    fn answered_origin<H: Head>(head: &mut H) -> Option<HeaderValue> {
        let unboxed = |origin: Option<Box<HeaderValue>>| origin.map(|origin| *origin);
        let compiled = compile(&serde_saphyr::from_str::<Config>(CORSED).unwrap()).unwrap();
        let web = &compiled.listeners()[0];
        match decide(&compiled, web, head, &peer(), &mut || 0, None).unwrap() {
            Decision::Forward(forward) => unboxed(forward.origin),
            Decision::Redirect(redirected) => unboxed(redirected.origin),
            other => panic!("neither forwarded nor redirected: {other:?}"),
        }
    }

    /// A request under a rule with CORS carries to its answer what the rule makes of its
    /// one origin: that origin where the rule allows it, `*` under a rule of every origin
    /// and no credentials, nothing otherwise; and a rule without CORS, nothing ever.
    #[test]
    fn a_request_s_origin_is_judged_for_its_answer() {
        let from = |path: &str, origins: &[&str]| {
            let mut fields = vec![("host", "shop.example.com")];
            fields.extend(origins.iter().map(|origin| ("origin", *origin)));
            answered_origin(&mut head(path, &fields))
        };
        assert_eq!(
            from("/open", &["https://app.example"]).unwrap(),
            "https://app.example"
        );
        assert_eq!(
            from("/open", &["https://a.b.corp.example:443"]).unwrap(),
            "https://a.b.corp.example:443"
        );
        assert_eq!(from("/open", &["https://evil.example"]), None);
        assert_eq!(from("/open", &[]), None);
        assert_eq!(
            from("/open", &["https://app.example", "https://app.example"]),
            None
        );
        assert_eq!(from("/any", &["https://anyone.example"]).unwrap(), "*");
        assert_eq!(from("/any", &["null"]).unwrap(), "*");
        assert_eq!(from("/any", &[]), None);
        // A redirect's answer says it as any other does.
        assert_eq!(from("/old/x", &["https://anyone.example"]).unwrap(), "*");
        assert_eq!(from("/bare", &["https://app.example"]), None);
    }

    /// The origin is read from the head as it came: before the rule's own changes take it
    /// off the request it sends on, and before what the request's `Connection` names comes
    /// off; whichever way the head is held.
    #[test]
    fn a_request_s_origin_is_read_before_anything_is_done_to_its_head() {
        let sent = b"GET /open/x HTTP/1.1\r\nHost: shop.example.com\r\n\
                     Origin: https://app.example\r\nConnection: origin\r\n\r\n";
        let (mut map, mut raw) = both_heads(sent).unwrap();
        assert_eq!(answered_origin(&mut map).unwrap(), "https://app.example");
        assert!(!map.headers.contains_key("origin"), "sent on");
        assert_eq!(answered_origin(&mut raw).unwrap(), "https://app.example");
        assert_eq!(
            raw.fields().values(&http::header::ORIGIN).count(),
            0,
            "sent on"
        );
    }

    /// An `OPTIONS` request to `shop.example.com`.
    fn options(target: &str, fields: &[(&str, &str)]) -> Parts {
        let mut head = head(target, fields);
        head.method = Method::OPTIONS;
        head.headers
            .insert(HOST, HeaderValue::from_static("shop.example.com"));
        head
    }

    /// What [`CORSED`] makes of a request: the rule it answers a preflight for and how, or
    /// what else became of it, in a word.
    fn corsed(mut head: Parts) -> Result<(usize, Preflight), String> {
        let compiled = compile(&serde_saphyr::from_str::<Config>(CORSED).unwrap()).unwrap();
        let web = &compiled.listeners()[0];
        match decide(&compiled, web, &mut head, &peer(), &mut || 0, None) {
            Ok(Decision::Preflight(preflighted)) => {
                assert!(Arc::ptr_eq(
                    preflighted.rule,
                    compiled.rule(preflighted.id).unwrap()
                ));
                Ok((preflighted.id.rule, preflighted.preflight))
            }
            Ok(Decision::Check(_)) => Err("asks its service".to_owned()),
            Ok(Decision::Forward(_)) => Err("forwarded".to_owned()),
            Ok(Decision::Redirect(_)) => Err("redirected".to_owned()),
            Err(rejection) => Err(rejection.reason().to_owned()),
        }
    }

    /// Under a rule with compression a request's coding is read from its `Accept-Encoding` as
    /// it came, though the rule takes the field off, and whether or not a service is asked
    /// first; under a rule without, and for an HTTP/1.0 client, there is none.
    #[test]
    fn a_request_s_coding_is_read_as_it_came() {
        const COMPRESSED: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: shop
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /on } }]
        filters:
          - { type: request_header_modifier, remove: [accept-encoding] }
        forward: { backends: [{ upstream: api, weight: 1 }] }
        compression: {}
      - matches: [{ path: { prefix: /asked } }]
        auth: { external: { upstream: api, protocol: http, http: { path: /check, allowed_response_headers: [] } } }
        forward: { backends: [{ upstream: api, weight: 1 }] }
        compression: {}
      - matches: [{ path: { prefix: /off } }]
        forward: { backends: [{ upstream: api, weight: 1 }] }
upstreams:
  api: { load_balancer: p2c, endpoints: { listed: [] } }
"#;
        let compiled = compile(&serde_saphyr::from_str::<Config>(COMPRESSED).unwrap()).unwrap();
        let web = &compiled.listeners()[0];
        let coding = |path: &str, version: Version, accepted: &[&str]| {
            let mut fields = vec![("host", "a.test")];
            fields.extend(accepted.iter().map(|value| ("accept-encoding", *value)));
            let mut head = head(path, &fields);
            head.version = version;
            let decision = decide(&compiled, web, &mut head, &peer(), &mut || 0, None).unwrap();
            match decision {
                Decision::Forward(forward) => forward.coding,
                Decision::Check(checking) => {
                    let decided =
                        resume(&compiled, web, &mut head, &mut || 0, *checking, &[]).unwrap();
                    match decided {
                        Decision::Forward(forward) => forward.coding,
                        other => panic!("not forwarded: {other:?}"),
                    }
                }
                other => panic!("not forwarded: {other:?}"),
            }
        };
        let gzip = Some(Coding::Gzip);
        for path in ["/on", "/asked"] {
            assert_eq!(
                coding(path, Version::HTTP_11, &["br, gzip"]),
                gzip,
                "{path}"
            );
            assert_eq!(coding(path, Version::HTTP_2, &["br", "gzip"]), gzip);
            assert_eq!(coding(path, Version::HTTP_3, &["gzip;q=0"]), None);
            assert_eq!(coding(path, Version::HTTP_11, &[]), None);
            assert_eq!(coding(path, Version::HTTP_10, &["gzip"]), None);
        }
        assert_eq!(coding("/off", Version::HTTP_11, &["gzip"]), None);
    }

    /// A request another site may have made with its client's credentials has none, though its
    /// rule takes them off before its backend is asked.
    #[test]
    fn a_request_another_site_may_have_made_has_no_coding() {
        use crate::forwarding::Showed;
        use std::sync::Arc;
        const COMPRESSED: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: shop
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: / } }]
        filters:
          - { type: request_header_modifier, remove: [cookie, sec-fetch-site] }
        forward: { backends: [{ upstream: api, weight: 1 }] }
        compression: {}
upstreams:
  api: { load_balancer: p2c, endpoints: { listed: [] } }
"#;
        let compiled = compile(&serde_saphyr::from_str::<Config>(COMPRESSED).unwrap()).unwrap();
        let web = &compiled.listeners()[0];
        let coding_shown = |site: &str, cookie: Option<&str>, showed: Option<Showed>| {
            let client = peer();
            if let Some(showed) = showed {
                client.showed(Arc::new(showed));
            }
            let mut fields = vec![
                ("host", "a.test"),
                ("accept-encoding", "gzip"),
                ("sec-fetch-site", site),
            ];
            fields.extend(cookie.map(|cookie| ("cookie", cookie)));
            let mut head = head("/", &fields);
            match decide(&compiled, web, &mut head, &client, &mut || 0, None).unwrap() {
                Decision::Forward(forward) => forward.coding,
                other => panic!("not forwarded: {other:?}"),
            }
        };
        let coding = |site: &str, cookie: Option<&str>| coding_shown(site, cookie, None);
        assert_eq!(coding("cross-site", Some("session=1")), None);
        assert_eq!(coding("cross-site", None), Some(Coding::Gzip));
        assert_eq!(coding("same-origin", Some("session=1")), Some(Coding::Gzip));
        // A certificate is a credential too, whether or not it verified; showing none is not.
        let certified = |site: &str, showed| coding_shown(site, None, Some(showed));
        let verified = || Showed::verified(None, None);
        assert_eq!(certified("cross-site", verified()), None);
        assert_eq!(certified("cross-site", Showed::unverified()), None);
        assert_eq!(
            certified("cross-site", Showed::nothing()),
            Some(Coding::Gzip)
        );
        assert_eq!(certified("same-origin", verified()), Some(Coding::Gzip));
    }

    const ASKS_PUT: (&str, &str) = ("access-control-request-method", "PUT");

    /// A rule with CORS answers its preflights itself, before its auth is asked, whoever
    /// asks: allowed, with what the rule allows; from another origin, with nothing (03 §5).
    #[test]
    fn a_rule_with_cors_answers_its_preflights_before_its_auth() {
        let from = |origin| options("/api/items/7", &[("origin", origin), ASKS_PUT]);
        let (rule, preflight) = corsed(from("https://app.example")).unwrap();
        assert_eq!(rule, 0);
        assert_eq!(
            preflight,
            Preflight::Allowed(crate::cors::Allowance {
                origin: HeaderValue::from_static("https://app.example"),
                methods: Some(HeaderValue::from_static("GET, PUT")),
                headers: Some(HeaderValue::from_static("content-type")),
            })
        );
        assert_eq!(
            corsed(from("https://evil.example")),
            Ok((0, Preflight::Refused))
        );
    }

    /// Only a preflight is answered so: an `OPTIONS` that asks about no method, or says no
    /// origin, is a request like any other and meets its rule's auth, as every other
    /// method does whatever origin it says; and so does a preflight to a rule without CORS.
    #[test]
    fn nothing_but_a_preflight_of_a_rule_with_cors_is_answered_by_it() {
        let origin = ("origin", "https://app.example");
        let asks = Err("asks its service".to_owned());
        assert_eq!(corsed(options("/api", &[origin])), asks);
        assert_eq!(corsed(options("/api", &[ASKS_PUT])), asks);
        assert_eq!(corsed(options("/api", &[])), asks);
        let mut put = options("/api", &[origin, ASKS_PUT]);
        put.method = Method::PUT;
        assert_eq!(corsed(put), asks);
        let mut get = options("/api", &[("origin", "https://evil.example")]);
        get.method = Method::GET;
        assert_eq!(corsed(get), asks);
        assert_eq!(corsed(options("/plain", &[origin, ASKS_PUT])), asks);
    }

    /// A preflight's answer does not hang on what would become of the request it asks
    /// about: a rule that redirects answers it, on plain HTTP too, and so does one whose
    /// backend is invalid.
    #[test]
    fn a_preflight_is_answered_whatever_its_rule_leads_to() {
        let asked = &[
            ("origin", "https://anyone.example"),
            ASKS_PUT,
            ("access-control-request-headers", "authorization"),
        ];
        let (rule, preflight) = corsed(options("/old/page", asked)).unwrap();
        assert_eq!(rule, 1);
        assert_eq!(
            preflight,
            Preflight::Allowed(crate::cors::Allowance {
                origin: HeaderValue::from_static("*"),
                methods: Some(HeaderValue::from_static("PUT")),
                headers: Some(HeaderValue::from_static("authorization")),
            })
        );
        let gone = options("/gone", &[("origin", "https://app.example"), ASKS_PUT]);
        let (rule, preflight) = corsed(gone).unwrap();
        assert_eq!(rule, 2);
        assert!(matches!(preflight, Preflight::Allowed(_)), "{preflight:?}");
        // The request it asks about is answered as the rule answers any.
        let mut put = options("/gone", &[("origin", "https://app.example")]);
        put.method = Method::PUT;
        assert_eq!(corsed(put), Err("invalid_backend".to_owned()));
    }

    /// What refuses a request before its rule does anything refuses a preflight too: one
    /// that may be forwarded no further is answered as its final recipient before it is
    /// routed (03 §11), and one with an encoded slash by the rule that does not keep it.
    #[test]
    fn a_preflight_is_refused_by_what_comes_before_its_rule() {
        let origin = ("origin", "https://app.example");
        let last = options("/api", &[origin, ASKS_PUT, ("max-forwards", "0")]);
        assert_eq!(corsed(last), Err("max_forwards".to_owned()));
        let slash = options("/api/a%2Fb", &[origin, ASKS_PUT]);
        assert_eq!(corsed(slash), Err("bad_path".to_owned()));
    }

    /// A rule for `PUT /items` with CORS, its matches as translation writes them for an
    /// HTTPRoute's (04 §2): its own, and beside it the match of its preflights; and a rule
    /// that takes everything else.
    const PREFLIGHT_MATCHED: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: shop
    listeners: [web]
    hostnames: [{ name: shop.example.com, falls_through: false }]
    rules:
      - matches:
          - { path: { prefix: /items }, method: PUT }
          - { path: { prefix: /items }, method: OPTIONS, headers: [{ name: origin, value: { regex: "[^,]+" } }, { name: access-control-request-method, value: { exact: PUT } }] }
        forward: { backends: [{ upstream: items, weight: 1 }] }
        cors: app
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: other, weight: 1 }] }
cors:
  app: { allow_origins: ["https://app.example"], allow_methods: [PUT], allow_credentials: false, max_age_s: 5 }
upstreams:
  items: { load_balancer: p2c, endpoints: { listed: [] } }
  other: { load_balancer: p2c, endpoints: { listed: [] } }
"#;

    /// The match translation writes beside one that names a method takes that method's
    /// preflights and nothing else: every request it brings to the rule is one the rule
    /// answers itself, so that nothing reaches the rule's backend that its own match does
    /// not send it. An `OPTIONS` that asks about another method, says no origin or two, or
    /// asks about none, is another rule's.
    #[test]
    fn a_preflight_s_match_takes_preflights_of_its_method_and_nothing_else() {
        let compiled =
            compile(&serde_saphyr::from_str::<Config>(PREFLIGHT_MATCHED).unwrap()).unwrap();
        let web = &compiled.listeners()[0];
        let became =
            |mut head: Parts| match decide(&compiled, web, &mut head, &peer(), &mut || 0, None)
                .unwrap()
            {
                Decision::Preflight(preflighted) => {
                    format!("preflight of rule {}", preflighted.id.rule)
                }
                Decision::Forward(forward) => {
                    format!("to {}", compiled.upstream(forward.upstream).unwrap().name)
                }
                other => panic!("{other:?}"),
            };
        let origin = ("origin", "https://app.example");
        let asks = |method| ("access-control-request-method", method);
        assert_eq!(
            became(options("/items/7", &[origin, asks("PUT")])),
            "preflight of rule 0"
        );
        // From an origin the rule does not allow, its preflight all the same, to refuse.
        let evil = ("origin", "https://evil.example");
        assert_eq!(
            became(options("/items/7", &[evil, asks("PUT")])),
            "preflight of rule 0"
        );
        for not_its_preflight in [
            vec![origin, asks("DELETE")],
            vec![origin, asks("put")],
            vec![origin, asks("PUT"), asks("PUT")],
            vec![origin, origin, asks("PUT")],
            vec![asks("PUT")],
            vec![origin],
            vec![("origin", ""), asks("PUT")],
            vec![],
        ] {
            let said = format!("{not_its_preflight:?}");
            assert_eq!(
                became(options("/items/7", &not_its_preflight)),
                "to other",
                "{said}"
            );
        }
        let mut put = options("/items/7", &[origin]);
        put.method = Method::PUT;
        assert_eq!(became(put), "to items");
    }

    /// A config whose rule `/orders` asks a service, `authz`, before it goes to `orders`,
    /// copying `x-account` and `authorization` from the allow; and then sets `x-rule`,
    /// copies the request for its mirror and rewrites its path to `/v2`.
    const ASKING: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: shop
    listeners: [web]
    hostnames: [{ name: shop.example.com, falls_through: false }]
    rules:
      - matches: [{ path: { prefix: /orders } }]
        auth: { external: { upstream: authz, protocol: http, http: { path: /check, allowed_response_headers: [x-account, authorization] } } }
        filters:
          - type: request_header_modifier
            set: [{ name: x-rule, value: "1" }]
          - { type: request_mirror, upstream: copies, fraction: { numerator: 1, denominator: 1 } }
          - { type: url_rewrite, path: { replace_prefix: /v2 } }
        forward: { backends: [{ upstream: orders, weight: 1 }] }
upstreams:
  orders: { load_balancer: p2c, endpoints: { listed: [] } }
  authz: { load_balancer: p2c, endpoints: { listed: [] } }
  copies: { load_balancer: p2c, endpoints: { listed: [] } }
"#;

    /// A rule asking a service stops deciding once the rest of its auth has passed, with
    /// nothing its rule does done to the head; going on, the allow's headers are made in
    /// place of the client's own of the names the rule copies, whether or not the allow
    /// has them, before the rule's own changes, which come after as ever.
    #[test]
    fn a_rule_asking_a_service_stops_to_ask_and_goes_on_with_its_answer() {
        let asking = compile(&serde_saphyr::from_str::<Config>(ASKING).unwrap()).unwrap();
        let web = &asking.listeners()[0];
        let asked = || {
            head(
                "/orders/./7?q=1",
                &[
                    ("host", "shop.example.com"),
                    ("x-account", "forged"),
                    ("authorization", "Bearer outer"),
                    ("connection", "x-hop"),
                    ("x-hop", "1"),
                ],
            )
        };
        let mut head = asked();
        let decided = decide(&asking, web, &mut head, &peer(), &mut || 0, None).unwrap();
        let Decision::Check(checking) = decided else {
            panic!("not stopped to ask: {decided:?}");
        };
        let (rule, external) = checking.rule(&asking).unwrap();
        assert!(Arc::ptr_eq(rule, asking.rule(checking.id).unwrap()));
        assert_eq!(external.path.as_deref(), Some("/check"));
        // Nothing the rule does is done yet, nor what only goes upstream.
        assert_eq!(head.uri, "/orders/./7?q=1");
        assert!(head.headers.get("x-rule").is_none());
        assert_eq!(head.headers["x-account"], "forged");
        assert_eq!(head.headers["x-hop"], "1");
        assert_eq!(
            check_target(&head, external.path.as_deref()).unwrap(),
            "/check/orders/7?q=1"
        );

        let given = [
            (
                HeaderName::from_static("x-account"),
                HeaderValue::from_static("acme"),
            ),
            (
                HeaderName::from_static("x-account"),
                HeaderValue::from_static("acme-two"),
            ),
        ];
        let changes = Change::of_allow(external, &given);
        let resumed = resume(&asking, web, &mut head, &mut || 0, *checking, &changes).unwrap();
        let forward = forwarding(resumed);
        assert_eq!(asking.upstream(forward.upstream).unwrap().name, "orders");
        assert_eq!(head.uri, "/v2/7?q=1");
        let accounts: Vec<_> = head.headers.get_all("x-account").iter().collect();
        assert_eq!(accounts, ["acme", "acme-two"]);
        // Copied by the rule, not given by the service: the client's own is gone.
        assert!(head.headers.get("authorization").is_none());
        assert_eq!(head.headers["x-rule"], "1");
        assert!(head.headers.get("x-hop").is_none());
        // The mirror's copy stands where the rule places it: after the service's headers.
        let copied = forward.mirrors[0].own.as_ref().unwrap();
        assert_eq!(copied.fields["x-account"], "acme");
        assert_eq!(copied.target, "/orders/7?q=1");
    }

    /// An HTTP check's allow takes off every name its rule copies, then adds each value it
    /// gave of those names, in order; a gRPC allow's headers are set, but the gateway's own,
    /// and its own changes made as Envoy makes them: each set, then each appended, then each
    /// removed.
    #[test]
    fn an_allow_is_read_as_changes_as_its_protocol_reads_one() {
        let name = HeaderName::from_static;
        let value = HeaderValue::from_static;
        let external = |protocol| CompiledExternal {
            upstream: UpstreamId(0),
            protocol,
            timeout: std::time::Duration::from_millis(200),
            path: None,
            allowed_headers: Box::default(),
            allowed_response_headers: vec![name("x-account"), name("x-tier")].into(),
            read: Box::default(),
            forward_body: 0,
        };
        let given = [
            (name("x-other"), value("o")),
            (name("x-account"), value("a1")),
            (name("host"), value("evil")),
            (name("x-account"), value("a2")),
        ];
        assert_eq!(
            Change::of_allow(&external(ExternalProtocol::Http), &given),
            [
                Change::Remove(name("x-account")),
                Change::Remove(name("x-tier")),
                Change::Add(name("x-account"), value("a1")),
                Change::Add(name("x-account"), value("a2")),
            ]
        );
        assert_eq!(
            Change::of_allow(&external(ExternalProtocol::Grpc), &given),
            [
                Change::Remove(name("x-other")),
                Change::Add(name("x-other"), value("o")),
                Change::Remove(name("x-account")),
                Change::Add(name("x-account"), value("a1")),
                Change::Remove(name("x-account")),
                Change::Add(name("x-account"), value("a2")),
            ]
        );
        assert_eq!(
            Change::granted(
                &[(name("x-a"), value("1"))],
                &[(name("x-b"), value("2"))],
                &[name("x-c")]
            ),
            [
                Change::Remove(name("x-a")),
                Change::Add(name("x-a"), value("1")),
                Change::AddToHad(name("x-b"), value("2")),
                Change::Remove(name("x-c")),
            ]
        );
    }

    /// What deciding made of a request, as text to compare: the upstream, the limits marked,
    /// the mirrors and what each was sent, the WebSocket opening, the client and its API
    /// key's caller; or the
    /// redirect; or the refusal; and the head as it then stands.
    fn decided_as(
        compiled: &Compiled,
        decided: Result<Decision<'_>, Rejection>,
        head: &Parts,
    ) -> String {
        let outcome = match decided {
            Ok(Decision::Forward(forward)) => format!(
                "forward {} limited {} mirrors {:?} websocket {:?} client {} caller {:?} origin {:?}",
                compiled.upstream(forward.upstream).unwrap().name,
                forward.limited,
                forward
                    .mirrors
                    .iter()
                    .map(|taken| (
                        taken.mirror,
                        taken
                            .own
                            .as_ref()
                            .map(|own| (own.target.to_string(), format!("{:?}", own.fields)))
                    ))
                    .collect::<Vec<_>>(),
                forward.websocket,
                forward.client,
                forward.caller,
                forward.origin,
            ),
            Ok(Decision::Redirect(redirected)) => {
                format!(
                    "redirect {} {:?} origin {:?}",
                    redirected.status, redirected.location, redirected.origin
                )
            }
            Ok(Decision::Check(checking)) => format!("check {:?}", checking.id),
            Ok(Decision::Preflight(preflighted)) => {
                format!("preflight {:?}", preflighted.preflight)
            }
            Err(rejection) => format!("refused {rejection:?}"),
        };
        format!("{outcome}\n{} {:?}", head.uri, head.headers)
    }

    /// The rules of the differential test below: [`ASKING`]'s, copying nothing of an allow,
    /// under a limit, beside a redirect that asks too and a rule that asks beside an API key,
    /// the first two with CORS, on two listeners, `java` ignoring path parameters. [`going_on`] takes the asking off
    /// for the config that asks nothing.
    const GOING_ON: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
  java: { address: "[::]:8081", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate, path_parameters: ignore }
routes:
  - name: shop
    listeners: [web, java]
    hostnames: [{ name: shop.example.com, falls_through: false }]
    rules:
      - matches: [{ path: { prefix: /orders } }]
        auth: { external: { upstream: authz, protocol: http } }
        filters:
          - type: request_header_modifier
            set: [{ name: x-rule, value: "1" }]
          - { type: request_mirror, upstream: copies, fraction: { numerator: 1, denominator: 1 } }
          - { type: url_rewrite, path: { replace_prefix: /v2 } }
        forward: { backends: [{ upstream: orders, weight: 1 }] }
        rate_limits: [orders]
        cors: app
      - matches: [{ path: { prefix: /old } }]
        auth: { external: { upstream: authz, protocol: http } }
        redirect: { status: 301, path: { replace_prefix: /new }, query: keep }
        cors: any
      - matches: [{ path: { prefix: /keyed } }]
        auth: { api_key: { keys: shop, header: x-api-key }, external: { upstream: authz, protocol: http } }
        filters:
          - { type: request_mirror, upstream: copies, fraction: { numerator: 1, denominator: 1 } }
        forward: { backends: [{ upstream: orders, weight: 1 }] }
cors:
  app: { allow_origins: ["https://app.example"], allow_credentials: true, max_age_s: 5 }
  any: { allow_origins: ["*"], allow_credentials: false, max_age_s: 5 }
upstreams:
  orders: { load_balancer: p2c, endpoints: { listed: [] } }
  authz: { load_balancer: p2c, endpoints: { listed: [] } }
  copies: { load_balancer: p2c, endpoints: { listed: [] } }
"#;

    /// [`GOING_ON`], asking a service or, `plainly`, not, with its limit and its keys.
    fn going_on(plainly: bool) -> Compiled {
        let mut yaml = GOING_ON.to_owned();
        if plainly {
            yaml = yaml
                .replace(
                    "        auth: { external: { upstream: authz, protocol: http } }\n",
                    "",
                )
                .replace(", external: { upstream: authz, protocol: http } }", " }");
        }
        let mut config: Config = serde_saphyr::from_str(&yaml).unwrap();
        config.api_keys.insert(
            "shop".to_owned(),
            crate::api_key::line("acme", "acme-key-0123456789"),
        );
        config.limits = Some(
            serde_saphyr::from_str(
                "limits:\n  - { name: orders, key: client, match: { path_prefix: /orders/7 }, model: { bucket: { rate: 1/s, burst: 1 } } }\n",
            )
            .unwrap(),
        );
        compile(&config).unwrap()
    }

    /// Decides `head` on `listener` of `compiled` as the proxy does, or, `explained`, as
    /// `explain` does, marking every limit whether or not it is enforced; and goes on with
    /// an allow that gives nothing where its rule stops to ask.
    fn decided_going_on<'a>(
        compiled: &'a Compiled,
        listener: &str,
        explained: bool,
        head: &mut Parts,
    ) -> Result<Decision<'a>, Rejection> {
        let listener = compiled
            .listeners()
            .iter()
            .find(|l| l.name == listener)
            .unwrap();
        let decided = if explained {
            decide_routed(
                compiled,
                listener,
                head,
                &peer(),
                &mut || 0,
                None,
                |request| listener.router.route(request).copied(),
            )
        } else {
            decide(compiled, listener, head, &peer(), &mut || 0, None)
        };
        match decided {
            Ok(Decision::Check(checking)) => {
                resume(compiled, listener, head, &mut || 0, *checking, &[])
            }
            decided => decided,
        }
    }

    proptest! {
        /// Going on after a service's allow that gives nothing decides as a rule that asks no
        /// service decides: the same upstream, limits, copies for its mirrors and head,
        /// whatever the request. `resume` keeps its own copy of the rest of deciding, so that
        /// `decide_with` stays as small as it can for every other request (03 §5), and this
        /// holds the two copies to each other.
        #[test]
        fn going_on_after_an_allow_decides_as_asking_nothing_does(
            path in prop::sample::select(vec![
                "/orders/7", "/orders/./a/../7", "/orders/%61b", "/orders;v=1/7",
                "/orders/x%2Fy", "/orders", "/old/x", "/old;v=1/x", "/keyed/1", "/other",
            ]),
            query in prop::option::of("[a-z]{1,3}=[a-z0-9%]{0,4}"),
            in_the_target in any::<bool>(),
            hop_by_hop in any::<bool>(),
            websocket in any::<bool>(),
            fields in prop::collection::vec(
                (
                    prop::sample::select(vec!["x-account", "x-rule", "cookie", "authorization", "trailer", "x-api-key", "x-debug", "origin"]),
                    prop_oneof![
                        3 => "[a-z0-9]{1,4}",
                        1 => Just("acme-key-0123456789".to_owned()),
                        2 => Just("https://app.example".to_owned()),
                    ],
                ),
                0..4,
            ),
            method in prop::sample::select(vec![Method::GET, Method::POST, Method::DELETE]),
            listener in prop::sample::select(vec!["web", "java"]),
            explained in any::<bool>(),
        ) {
            let asking = going_on(false);
            let plain = going_on(true);
            let mut target = String::new();
            if in_the_target {
                target.push_str("http://shop.example.com");
            }
            target.push_str(path);
            if let Some(query) = &query {
                target.push('?');
                target.push_str(query);
            }
            let mut fields: Vec<(&str, &str)> = fields.iter().map(|(name, value)| (*name, value.as_str())).collect();
            fields.push(("host", "shop.example.com"));
            if hop_by_hop {
                fields.extend([("connection", "x-hop"), ("x-hop", "1"), ("te", "trailers")]);
            }
            if websocket {
                fields.extend([
                    ("connection", "upgrade"),
                    ("upgrade", "websocket"),
                    ("sec-websocket-version", "13"),
                    ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
                ]);
            }
            let request = || {
                let mut made = head(&target, &fields);
                made.method = method.clone();
                made
            };
            let mut plainly = request();
            let decided = decided_going_on(&plain, listener, explained, &mut plainly);
            let expected = decided_as(&plain, decided, &plainly);
            let mut asked = request();
            let decided = decided_going_on(&asking, listener, explained, &mut asked);
            prop_assert_eq!(decided_as(&asking, decided, &asked), expected);
        }
    }

    /// A rule asking a service stops for every request that reaches it, a redirect's too,
    /// but a plain-HTTP request it sends to `https`; and a request its other auth refuses is
    /// refused before any service would be asked.
    #[test]
    fn a_service_is_asked_last_and_never_for_a_redirect_to_https() {
        let yaml = ASKING.replace(
            "        forward: { backends: [{ upstream: orders, weight: 1 }] }",
            "        forward: { backends: [{ upstream: orders, weight: 1 }] }
      - matches: [{ path: { prefix: /old } }]
        auth: { external: { upstream: authz, protocol: http } }
        redirect: { status: 301, scheme: https, query: keep }",
        );
        let asking = compile(&serde_saphyr::from_str::<Config>(&yaml).unwrap()).unwrap();
        let web = &asking.listeners()[0];
        let mut old = head("/old/x", &[("host", "shop.example.com")]);
        let decided = decide(&asking, web, &mut old, &peer(), &mut || 0, None).unwrap();
        assert!(matches!(decided, Decision::Redirect(_)), "{decided:?}");

        let to_http = ASKING.replace(
            "        forward: { backends: [{ upstream: orders, weight: 1 }] }",
            "        forward: { backends: [{ upstream: orders, weight: 1 }] }
      - matches: [{ path: { prefix: /old } }]
        auth: { external: { upstream: authz, protocol: http } }
        redirect: { status: 301, query: keep }",
        );
        let asking = compile(&serde_saphyr::from_str::<Config>(&to_http).unwrap()).unwrap();
        let web = &asking.listeners()[0];
        let mut old = head("/old/x", &[("host", "shop.example.com")]);
        let decided = decide(&asking, web, &mut old, &peer(), &mut || 0, None).unwrap();
        let Decision::Check(checking) = decided else {
            panic!("not stopped to ask: {decided:?}");
        };
        let resumed = resume(&asking, web, &mut old, &mut || 0, *checking, &[]).unwrap();
        assert!(matches!(resumed, Decision::Redirect(_)), "{resumed:?}");
    }

    /// Decides on the named listener; the name of the upstream, or the rejection.
    fn decide_on<H: Head>(listener: &str, head: &mut H, random: u64) -> Result<String, Rejection> {
        decide_from(&peer(), listener, head, random)
    }

    /// The same, for a request from `client`.
    fn decide_from<H: Head>(
        client: &Client,
        listener: &str,
        head: &mut H,
        random: u64,
    ) -> Result<String, Rejection> {
        let shop = shop();
        let listener = shop
            .listeners()
            .iter()
            .find(|l| l.name == listener)
            .unwrap();
        decide(&shop, listener, head, client, &mut || random, None).map(|decision| {
            let forward = forwarding(decision);
            shop.upstream(forward.upstream).unwrap().name.clone()
        })
    }

    fn upstream_for(target: &str, fields: &[(&str, &str)]) -> Result<String, Rejection> {
        decide_on("web", &mut head(target, fields), 0)
    }

    /// A request on a connection made for one of the listeners sharing its port, for a
    /// host another of them is for, is misdirected before it is routed, whatever routes
    /// there are: 421, which a client sends again on a connection of its own (03 §3). One
    /// for its own listener's host is routed as ever, to a route or to none, whatever its
    /// case or port, in origin-form or with its host in the target; and nothing is told
    /// apart on a connection made where nothing is.
    #[test]
    fn a_request_for_another_listeners_host_is_misdirected() {
        let yaml = SHOP.replace(
            "tls: { certificates: [secure], without_sni: secure }",
            r#"tls: { certificates: [secure], without_sni: secure, shared_by: [{ hostnames: [{ name: shop.example.com }] }, { hostnames: [{ name: "*" }] }] }"#,
        );
        let shop = compile(&shop_config(&yaml)).unwrap();
        let secure = shop
            .listeners()
            .iter()
            .find(|l| l.name == "secure")
            .unwrap();
        let shared = secure.tls.as_ref().unwrap().shared_by.as_ref().unwrap();
        let decided = |asked: Option<Option<&str>>, target: &str, host: &str| {
            let client = peer();
            if let Some(name) = asked {
                client.asked(Asked::new(shared, name));
            }
            let mut head = head(target, &[("host", host)]);
            decide(&shop, secure, &mut head, &client, &mut || 0, None).map(|decision| {
                shop.upstream(forwarding(decision).upstream)
                    .unwrap()
                    .name
                    .clone()
            })
        };
        let shop_host = Some(Some("shop.example.com"));
        let search = Ok("search".to_owned());
        assert_eq!(decided(shop_host, "/v1", "shop.example.com"), search);
        assert_eq!(decided(shop_host, "/v1", "SHOP.example.com:8443"), search);
        assert_eq!(
            decided(shop_host, "/v1", "other.example.com"),
            Err(Rejection::Misdirected)
        );
        assert_eq!(
            decided(
                shop_host,
                "https://other.example.com/v1",
                "other.example.com"
            ),
            Err(Rejection::Misdirected)
        );
        // The catch-all's, by its name or by none: its own hosts are its routes' to serve.
        for asked in [Some(Some("other.example.com")), Some(None)] {
            assert_eq!(
                decided(asked, "/v1", "shop.example.com"),
                Err(Rejection::Misdirected)
            );
            assert_eq!(
                decided(asked, "/v1", "another.example.com"),
                Err(Rejection::NoRoute)
            );
        }
        assert_eq!(
            decided(None, "/v1", "other.example.com"),
            Err(Rejection::NoRoute)
        );
        assert_eq!(
            Rejection::Misdirected.status(),
            StatusCode::MISDIRECTED_REQUEST
        );
        assert_eq!(Rejection::Misdirected.reason(), "misdirected");
    }

    /// A request on a connection made for a listener sharing the port that serves it, for
    /// a host a listener that passes its connections through is for, is misdirected: 421,
    /// which a client sends again on a connection of its own, and that one is carried. Over
    /// HTTP/2 a certificate for both names lets a client reuse the one for the other.
    #[test]
    fn a_request_for_a_host_passed_through_is_misdirected() {
        let yaml = SHOP.replace(
            "tls: { certificates: [secure], without_sni: secure }",
            r#"tls: { certificates: [secure], without_sni: secure, shared_by: [{ hostnames: [{ name: "*" }] }, { hostnames: [{ name: api.example.com }], passes_through: true }] }"#,
        );
        let shop = compile(&shop_config(&yaml)).unwrap();
        let secure = shop
            .listeners()
            .iter()
            .find(|l| l.name == "secure")
            .unwrap();
        let shared = secure.tls.as_ref().unwrap().shared_by.as_ref().unwrap();
        let decided = |host: &str| {
            let client = peer();
            client.asked(Asked::new(shared, Some("shop.example.com")));
            let mut head = head("/v1", &[("host", host)]);
            decide(&shop, secure, &mut head, &client, &mut || 0, None).map(|decision| {
                shop.upstream(forwarding(decision).upstream)
                    .unwrap()
                    .name
                    .clone()
            })
        };
        assert_eq!(decided("shop.example.com"), Ok("search".to_owned()));
        assert_eq!(decided("API.example.com"), Err(Rejection::Misdirected));
    }

    /// What routing was given: host, path, query, method, and the `Host` and
    /// `X-Forwarded-For` fields.
    type Routed = (String, String, String, Method, Vec<String>, Vec<String>);

    /// Decides on `web` with `route` passing on to the router, and says what it was given
    /// each time it was called; the upstream, or the rejection.
    fn decide_routed_on(
        head: &mut Parts,
        route: impl FnOnce(&RequestParts<'_, &HeaderMap>) -> Option<RuleId>,
    ) -> (Result<String, Rejection>, Vec<Routed>) {
        let shop = shop();
        let web = shop.listeners().iter().find(|l| l.name == "web").unwrap();
        let mut given = Vec::new();
        let decided = decide_routed(&shop, web, head, &peer(), &mut || 0, None, |request| {
            given.push((
                request.host.to_owned(),
                request.path.to_owned(),
                request.query.to_owned(),
                request.method.clone(),
                values_of(request.headers, "host"),
                values_of(request.headers, "x-forwarded-for"),
            ));
            route(request)
        });
        let upstream = decided.map(|decision| {
            shop.upstream(forwarding(decision).upstream)
                .unwrap()
                .name
                .clone()
        });
        (upstream, given)
    }

    /// An extended CONNECT for WebSocket replaces RFC 6455's GET (RFC 8441 §5, RFC 9220 §3):
    /// routing, and a rule's method match with it, is given `GET`, as for the same WebSocket
    /// opened over HTTP/1.1, so that one rule takes it whatever the client spoke. The head
    /// keeps its `CONNECT` for the protocol adapters (19 §3).
    #[test]
    fn an_extended_connect_for_websocket_is_routed_as_the_get_it_replaces() {
        let mut connect = head("http://shop.example.com/chat", &[]);
        connect.version = http::Version::HTTP_2;
        connect.method = Method::CONNECT;
        connect
            .extensions
            .insert(::h2::ext::Protocol::from("websocket"));
        let (_, given) = decide_routed_on(&mut connect, |_| None);
        assert_eq!(given.len(), 1);
        assert_eq!(given[0].3, Method::GET);
        assert_eq!(connect.method, Method::CONNECT);

        let mut upgrade = head(
            "/chat",
            &[
                ("host", "shop.example.com"),
                ("connection", "upgrade"),
                ("upgrade", "websocket"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ],
        );
        let (_, by_http1) = decide_routed_on(&mut upgrade, |_| None);
        assert_eq!(by_http1[0].3, given[0].3);
    }

    /// A rule that asks for `GET` takes a WebSocket opened by an extended CONNECT, as it
    /// takes one opened by HTTP/1.1's upgrade, and a rule that asks for `CONNECT` takes
    /// neither (19 §3, 07 §1).
    #[test]
    fn a_rule_for_get_takes_a_websocket_whatever_its_client_spoke() {
        const BY_METHOD: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: chat
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { exact: /chat }, method: CONNECT }]
        forward: { backends: [{ upstream: connect, weight: 1 }] }
      - matches: [{ path: { exact: /chat }, method: GET }]
        forward: { backends: [{ upstream: get, weight: 1 }] }
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: other, weight: 1 }] }
upstreams:
  connect: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9001"] } }
  get: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9002"] } }
  other: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9003"] } }
"#;
        let config: Config = serde_saphyr::from_str(BY_METHOD).unwrap();
        let compiled = compile(&config).unwrap();
        let web = compiled
            .listeners()
            .iter()
            .find(|l| l.name == "web")
            .unwrap();
        let upstream = |head: &mut Parts| {
            let decided = decide(&compiled, web, head, &peer(), &mut || 0, None).unwrap();
            compiled
                .upstream(forwarding(decided).upstream)
                .unwrap()
                .name
                .clone()
        };
        let mut connect = head("http://shop.example.com/chat", &[]);
        connect.version = http::Version::HTTP_2;
        connect.method = Method::CONNECT;
        connect
            .extensions
            .insert(::h2::ext::Protocol::from("websocket"));
        assert_eq!(upstream(&mut connect), "get");
        let mut upgrade = head(
            "/chat",
            &[
                ("host", "shop.example.com"),
                ("connection", "upgrade"),
                ("upgrade", "websocket"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ],
        );
        assert_eq!(upstream(&mut upgrade), "get");
    }

    #[test]
    fn a_rejection_is_named_as_the_metrics_name_its_answer() {
        let named = [
            (Rejection::Host(HostError::Missing), "bad_host"),
            (Rejection::Path(NormaliseError::Backslash), "bad_path"),
            (Rejection::NoRoute, "no_route"),
            (Rejection::NoBackend, "no_backend"),
            (Rejection::InvalidBackend, "invalid_backend"),
            (Rejection::Protocol, "unknown_protocol"),
        ];
        for (rejection, name) in named {
            assert_eq!(rejection.reason(), name, "{rejection:?}");
        }
    }

    #[test]
    fn routing_passed_in_is_given_the_request_as_the_router_is() {
        let shop = shop();
        let web = shop.listeners().iter().find(|l| l.name == "web").unwrap();
        let said = [
            ("host", "elsewhere.example"),
            ("x-forwarded-for", "10.0.0.1"),
            ("x-debug", "1"),
        ];
        let target = "http://Shop.Example.com:8080/cart/./x/../items?id=7";
        let (upstream, given) = decide_routed_on(&mut head(target, &said), |request| {
            web.router.route(request).copied()
        });
        // The host the target names, the Host field made to say the same, the path
        // normalised, and X-Forwarded-For the gateway's own word: an untrusted peer's is
        // not passed on.
        assert_eq!(
            given,
            [(
                "Shop.Example.com".to_owned(),
                "/cart/items".to_owned(),
                "id=7".to_owned(),
                Method::GET,
                vec!["Shop.Example.com:8080".to_owned()],
                vec!["203.0.113.7".to_owned()],
            )]
        );
        assert_eq!(upstream, decide_on("web", &mut head(target, &said), 0));
    }

    #[test]
    fn the_rule_routing_passed_in_finds_is_the_one_decided() {
        let search = RuleId { route: 0, rule: 2 };
        let (upstream, given) =
            decide_routed_on(&mut head("/cart", &[("host", "shop.example.com")]), |_| {
                Some(search)
            });
        assert_eq!((upstream, given.len()), (Ok("search".to_owned()), 1));
        let (upstream, _) =
            decide_routed_on(&mut head("/cart", &[("host", "shop.example.com")]), |_| {
                None
            });
        assert_eq!(upstream, Err(Rejection::NoRoute));
    }

    #[test]
    fn a_request_refused_before_it_is_routed_is_never_given_to_routing() {
        let fields = [("host", "shop.example.com")];
        let (upstream, given) = decide_routed_on(&mut head("/cart/%2e%2e/admin", &fields), |_| {
            panic!("routed")
        });
        assert!(matches!(upstream, Err(Rejection::Path(_))), "{upstream:?}");
        assert!(given.is_empty());
    }

    /// Every value of `name`, as text.
    fn values_of(fields: &impl Fields, name: &str) -> Vec<String> {
        fields
            .values(&http::HeaderName::from_bytes(name.as_bytes()).unwrap())
            .map(|value| String::from_utf8(value.to_vec()).unwrap())
            .collect()
    }

    /// A client the `web` listener trusts to say who its own clients are.
    fn load_balancer() -> Client {
        Client::new("10.1.0.5".parse().unwrap())
    }

    /// What a client says of forwarding, and what it may not.
    const SAID: &[u8] = b"GET /cart HTTP/1.1\r\nHost: shop.example.com\r\nX-Forwarded-For: 10.0.0.1\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Host: admin.example.com\r\nForwarded: for=10.0.0.1\r\nX-Real-IP: 10.0.0.1\r\nX-Forwarded-Port: 443\r\nX-Forwarded-Prefix: /admin\r\nx_forwarded_for: 10.0.0.2\r\nVia: 1.0 cdn\r\nAccept: */*\r\n\r\n";

    /// A peer that is no trusted proxy is the client. What it said of forwarding is not
    /// passed on: `X-Forwarded-For`, `-Proto` and `-Host` say the gateway's own, and the
    /// listener's trusted-only headers go. `Via` has the gateway's entry after the client's.
    /// A name spelled otherwise (`x_forwarded_for`) is another header, left as it is. Both
    /// kinds of head come to the same.
    #[test]
    fn an_untrusted_peer_is_the_client_and_what_it_says_of_forwarding_is_not_passed_on() {
        let (mut map, mut raw) = both_heads(SAID).unwrap();
        assert_eq!(decide_on("web", &mut map, 0).as_deref(), Ok("cart"));
        assert_eq!(decide_on("web", &mut raw, 0).as_deref(), Ok("cart"));
        let edited = raw.fields();
        for (name, expected) in [
            ("x-forwarded-for", vec!["203.0.113.7"]),
            ("x-forwarded-proto", vec!["http"]),
            ("x-forwarded-host", vec!["shop.example.com"]),
            ("via", vec!["1.0 cdn", "1.1 edgerush"]),
            ("forwarded", vec![]),
            ("x-real-ip", vec![]),
            ("x-forwarded-port", vec![]),
            ("x-forwarded-prefix", vec![]),
            ("x_forwarded_for", vec!["10.0.0.2"]),
            ("accept", vec!["*/*"]),
        ] {
            assert_eq!(values_of(&map.headers, name), expected, "{name}, map");
            assert_eq!(values_of(&edited, name), expected, "{name}, raw");
        }

        // With no trusted-only headers, the gateway's own three are still its own.
        let mut request = head(
            "/status",
            &[
                ("host", "status.example.com:9090"),
                ("x-forwarded-for", "10.0.0.1"),
                ("x-forwarded-proto", "https"),
                ("x-forwarded-host", "admin.example.com"),
                ("x-forwarded-port", "443"),
            ],
        );
        assert_eq!(decide_on("admin", &mut request, 0).as_deref(), Ok("admin"));
        assert_eq!(
            values_of(&request.headers, "x-forwarded-for"),
            ["203.0.113.7"]
        );
        assert_eq!(values_of(&request.headers, "x-forwarded-proto"), ["http"]);
        // As the client wrote it, the port with it.
        assert_eq!(
            values_of(&request.headers, "x-forwarded-host"),
            ["status.example.com:9090"]
        );
        assert_eq!(values_of(&request.headers, "x-forwarded-port"), ["443"]);
    }

    /// An ID a listener that generates them gave a request.
    const ID_TEXT: &str = "0199e8a4-7c1b-7d2e-9a57-3f1c2b4d5e6f";
    /// The same, as a header's value.
    const ID: HeaderValue = HeaderValue::from_static(ID_TEXT);

    /// Decides on the named listener of `snapshot`, the request given `id`; the name of the
    /// upstream, or the rejection.
    fn decide_with_id<H: Head>(
        snapshot: &Compiled,
        client: &Client,
        listener: &str,
        head: &mut H,
        id: Option<&HeaderValue>,
    ) -> Result<String, Rejection> {
        let listener = snapshot
            .listeners()
            .iter()
            .find(|l| l.name == listener)
            .unwrap();
        decide(snapshot, listener, head, client, &mut || 0, id).map(|decision| {
            let forward = forwarding(decision);
            snapshot.upstream(forward.upstream).unwrap().name.clone()
        })
    }

    /// A request given an ID carries it, and no other: whatever it came with is gone, from a
    /// trusted proxy too (08 §3). Both kinds of head come to the same.
    #[test]
    fn a_request_given_an_id_carries_it_and_no_other() {
        const SENT: &[u8] = b"GET /cart HTTP/1.1\r\nHost: shop.example.com\r\nX-Request-ID: mine\r\nAccept: */*\r\nx-request-id: also-mine\r\n\r\n";
        let shop = shop();
        for client in [peer(), load_balancer()] {
            let (mut map, mut raw) = both_heads(SENT).unwrap();
            for upstream in [
                decide_with_id(&shop, &client, "web", &mut map, Some(&ID)),
                decide_with_id(&shop, &client, "web", &mut raw, Some(&ID)),
            ] {
                assert_eq!(upstream.as_deref(), Ok("cart"));
            }
            let id = ID_TEXT;
            assert_eq!(values_of(&map.headers, "x-request-id"), [id]);
            assert_eq!(values_of(&raw.fields(), "x-request-id"), [id]);
            assert_eq!(values_of(&raw.fields(), "accept"), ["*/*"]);
        }
    }

    /// A request given no ID — its listener passes the header through — keeps whatever it
    /// came with, as it came.
    #[test]
    fn a_request_given_no_id_keeps_its_own() {
        const SENT: &[u8] = b"GET /cart HTTP/1.1\r\nHost: shop.example.com\r\nX-Request-ID: mine\r\nx-request-id: also-mine\r\n\r\n";
        let shop = shop();
        for client in [peer(), load_balancer()] {
            let (mut map, mut raw) = both_heads(SENT).unwrap();
            assert!(decide_with_id(&shop, &client, "web", &mut map, None).is_ok());
            assert!(decide_with_id(&shop, &client, "web", &mut raw, None).is_ok());
            assert_eq!(
                values_of(&map.headers, "x-request-id"),
                ["mine", "also-mine"]
            );
            assert_eq!(
                values_of(&raw.fields(), "x-request-id"),
                ["mine", "also-mine"]
            );
        }
    }

    /// A listener whose trusted-only headers take in `X-Request-ID` takes a client's off and
    /// still gives the request its own; a listener that passes IDs through then passes on
    /// only a trusted proxy's.
    #[test]
    fn trusted_only_headers_take_a_clients_id_and_never_the_gateways() {
        let snapshot = compile(
            &serde_saphyr::from_str::<Config>(
                r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: ["10.0.0.0/8"], trusted_only_headers: ["X-*"] }, request_id: generate }
routes:
  - name: shop
    listeners: [web]
    hostnames: [{ name: shop.example.com, falls_through: false }]
    rules:
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: cart, weight: 1 }] }
upstreams:
  cart: { load_balancer: p2c, endpoints: { listed: ["10.0.0.1:80"] } }
"#,
            )
            .unwrap(),
        )
        .unwrap();
        let sent = || {
            head(
                "/",
                &[("host", "shop.example.com"), ("x-request-id", "mine")],
            )
        };
        let id = ID_TEXT;
        for (client, given, expected) in [
            (peer(), Some(&ID), vec![id]),
            (load_balancer(), Some(&ID), vec![id]),
            (peer(), None, vec![]),
            (load_balancer(), None, vec!["mine"]),
        ] {
            let mut request = sent();
            assert!(decide_with_id(&snapshot, &client, "web", &mut request, given).is_ok());
            assert_eq!(
                values_of(&request.headers, "x-request-id"),
                expected,
                "{given:?}"
            );
        }
    }

    /// A client's `Connection` may not have the gateway take off the ID it gave the request,
    /// any more than what it says of forwarding; where the gateway gives none, the header
    /// is the client's, and goes as the client asked.
    #[test]
    fn a_connection_that_names_the_id_is_refused_only_where_the_gateway_gives_one() {
        let shop = shop();
        let sent = || {
            head(
                "/cart",
                &[
                    ("host", "shop.example.com"),
                    ("connection", "X-Request-ID"),
                    ("x-request-id", "mine"),
                ],
            )
        };
        let mut request = sent();
        assert_eq!(
            decide_with_id(&shop, &peer(), "web", &mut request, Some(&ID)),
            Err(Rejection::Connection(ConnectionError::Protected))
        );
        let mut request = sent();
        assert_eq!(
            decide_with_id(&shop, &peer(), "web", &mut request, None).as_deref(),
            Ok("cart")
        );
        assert!(values_of(&request.headers, "x-request-id").is_empty());
    }

    /// A trusted proxy's chain names the client: the first address from the right that is
    /// not a trusted proxy's, and only that is passed on. What it said of the scheme and the
    /// host is kept, and so is what only it may send.
    #[test]
    fn a_trusted_proxy_names_the_client_and_what_it_says_is_kept() {
        let (mut map, mut raw) = both_heads(SAID).unwrap();
        let client = load_balancer();
        assert_eq!(
            decide_from(&client, "web", &mut map, 0).as_deref(),
            Ok("cart")
        );
        assert_eq!(
            decide_from(&client, "web", &mut raw, 0).as_deref(),
            Ok("cart")
        );
        let edited = raw.fields();
        for (name, expected) in [
            // 10.0.0.1 is inside the trusted range: every entry trusted, the leftmost.
            ("x-forwarded-for", vec!["10.0.0.1"]),
            ("x-forwarded-proto", vec!["https"]),
            ("x-forwarded-host", vec!["admin.example.com"]),
            ("forwarded", vec!["for=10.0.0.1"]),
            ("x-real-ip", vec!["10.0.0.1"]),
            ("x-forwarded-prefix", vec!["/admin"]),
        ] {
            assert_eq!(values_of(&map.headers, name), expected, "{name}, map");
            assert_eq!(values_of(&edited, name), expected, "{name}, raw");
        }

        // The load balancer example: a forged entry, then the one the balancer added.
        let mut request = head(
            "/cart",
            &[
                ("host", "shop.example.com"),
                ("x-forwarded-for", "1.2.3.4, 198.51.100.9"),
            ],
        );
        assert_eq!(
            decide_from(&client, "web", &mut request, 0).as_deref(),
            Ok("cart")
        );
        assert_eq!(
            values_of(&request.headers, "x-forwarded-for"),
            ["198.51.100.9"]
        );
        // Saying nothing, it is the client; the scheme and host are then the gateway's.
        let mut request = head("/cart", &[("host", "shop.example.com")]);
        assert_eq!(
            decide_from(&client, "web", &mut request, 0).as_deref(),
            Ok("cart")
        );
        assert_eq!(values_of(&request.headers, "x-forwarded-for"), ["10.1.0.5"]);
        assert_eq!(values_of(&request.headers, "x-forwarded-proto"), ["http"]);
        assert_eq!(
            values_of(&request.headers, "x-forwarded-host"),
            ["shop.example.com"]
        );
    }

    /// An IPv4 client of a dual-stack socket is told as IPv4, and trusted as it.
    #[test]
    fn a_client_is_told_in_one_form() {
        let mapped = Client::new("::ffff:10.1.0.5".parse().unwrap());
        let mut request = head(
            "/cart",
            &[
                ("host", "shop.example.com"),
                ("x-forwarded-for", "198.51.100.9"),
            ],
        );
        assert_eq!(
            decide_from(&mapped, "web", &mut request, 0).as_deref(),
            Ok("cart")
        );
        assert_eq!(
            values_of(&request.headers, "x-forwarded-for"),
            ["198.51.100.9"]
        );
        let mapped = Client::new("::ffff:203.0.113.7".parse().unwrap());
        let mut request = head("/cart", &[("host", "shop.example.com")]);
        assert_eq!(
            decide_from(&mapped, "web", &mut request, 0).as_deref(),
            Ok("cart")
        );
        assert_eq!(
            values_of(&request.headers, "x-forwarded-for"),
            ["203.0.113.7"]
        );
    }

    /// A rule's predicates read what the upstream will be told, not what the client said;
    /// and a rule's own changes come after, and may change it.
    #[test]
    fn a_rule_reads_what_the_upstream_is_told_and_may_change_it() {
        let said = [("host", "shop.example.com"), ("x-forwarded-proto", "https")];
        assert_eq!(upstream_for("/plain", &said).as_deref(), Ok("search"));
        // From a trusted proxy that said `https`, the rule is not for it.
        let mut request = head("/plain", &said);
        assert_eq!(
            decide_from(&load_balancer(), "web", &mut request, 0).as_deref(),
            Ok("fallback")
        );

        let mut request = head("/told", &[("host", "shop.example.com")]);
        assert_eq!(decide_on("web", &mut request, 0).as_deref(), Ok("search"));
        assert_eq!(
            values_of(&request.headers, "x-forwarded-for"),
            ["192.0.2.1"]
        );
        assert!(values_of(&request.headers, "via").is_empty());
    }

    /// A request's `Trailer` declaration goes with the trailers it declares, which go no
    /// further than the gateway; that it accepts trailers in its answer stays.
    #[test]
    fn a_requests_declaration_of_trailers_goes_no_further() {
        let sent = b"POST /cart HTTP/1.1\r\nHost: shop.example.com\r\nTrailer: x-sum\r\nTE: trailers\r\nTransfer-Encoding: chunked\r\n\r\n";
        let (mut map, mut raw) = both_heads(sent).unwrap();
        assert_eq!(decide_on("web", &mut map, 0).as_deref(), Ok("cart"));
        assert_eq!(decide_on("web", &mut raw, 0).as_deref(), Ok("cart"));
        let edited = raw.fields();
        assert!(values_of(&map.headers, "trailer").is_empty());
        assert!(values_of(&edited, "trailer").is_empty());
        assert_eq!(values_of(&map.headers, "te"), ["trailers"]);
        assert_eq!(values_of(&edited, "te"), ["trailers"]);
    }

    /// The scheme is the listener's, and `Via` names the version the request came in.
    #[test]
    fn the_scheme_and_version_are_those_the_request_came_by() {
        let mut request = head("/cart", &[("host", "shop.example.com")]);
        assert_eq!(decide_on("secure", &mut request, 0).as_deref(), Ok("cart"));
        assert_eq!(values_of(&request.headers, "x-forwarded-proto"), ["https"]);
        let mut request = Request::builder()
            .uri("https://shop.example.com/cart")
            .version(http::Version::HTTP_2)
            .body(())
            .unwrap()
            .into_parts()
            .0;
        assert_eq!(decide_on("secure", &mut request, 0).as_deref(), Ok("cart"));
        assert_eq!(values_of(&request.headers, "via"), ["2 edgerush"]);
        assert_eq!(
            values_of(&request.headers, "x-forwarded-host"),
            ["shop.example.com"]
        );
        let mut request = head("/cart", &[("host", "shop.example.com")]);
        request.version = http::Version::HTTP_10;
        assert_eq!(decide_on("admin", &mut request, 0), Err(Rejection::NoRoute));
        assert_eq!(values_of(&request.headers, "via"), ["1.0 edgerush"]);
    }

    #[test]
    fn the_host_field_and_the_path_lead_to_a_rule_and_its_upstream() {
        let upstream = upstream_for("/cart/items", &[("host", "shop.example.com")]);
        assert_eq!(upstream.as_deref(), Ok("cart"));
        let upstream = upstream_for("/about", &[("host", "shop.example.com")]);
        assert_eq!(upstream.as_deref(), Ok("fallback"));
    }

    #[test]
    fn port_trailing_dot_and_letter_case_do_not_make_another_host() {
        for host in [
            "shop.example.com:8080",
            "shop.example.com.",
            "SHOP.Example.Com.:80",
        ] {
            let upstream = upstream_for("/cart", &[("host", host)]);
            assert_eq!(upstream.as_deref(), Ok("cart"), "{host}");
        }
    }

    #[test]
    fn the_random_number_chooses_among_weighted_backends() {
        for (random, upstream) in [(0, "cart"), (8, "cart"), (9, "cart-canary"), (10, "cart")] {
            let mut head = head("/cart", &[("host", "shop.example.com")]);
            assert_eq!(decide_on("web", &mut head, random).as_deref(), Ok(upstream));
        }
    }

    #[test]
    fn a_listener_has_only_the_routes_that_are_for_it() {
        let mut on_admin = head("/status", &[("host", "shop.example.com")]);
        assert_eq!(decide_on("admin", &mut on_admin, 0).as_deref(), Ok("admin"));
        let mut on_admin = head("/cart", &[("host", "shop.example.com")]);
        assert_eq!(
            decide_on("admin", &mut on_admin, 0),
            Err(Rejection::NoRoute)
        );
    }

    #[test]
    fn the_forward_carries_the_rule() {
        let shop = shop();
        let web = shop.listeners().iter().find(|l| l.name == "web").unwrap();
        let mut head = head("/cart", &[("host", "shop.example.com")]);
        let forward = forwarding(decide(&shop, web, &mut head, &peer(), &mut || 0, None).unwrap());
        assert!(forward.rule.request_headers.is_some());
        assert_eq!(shop.upstream(forward.upstream).unwrap().name, "cart");
    }

    const MOVED: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: moved
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /old } }]
        redirect: { status: 301, path: { replace_prefix: /new }, query: keep }
      - matches: [{ path: { prefix: /secure } }]
        redirect: { status: 308, scheme: https, query: drop }
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: pages, weight: 1 }] }
upstreams:
  pages: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000"] } }
"#;

    /// What a request to `web` of [`MOVED`] is redirected with: status and `Location`.
    fn redirected<H: Head>(head: &mut H) -> Option<(StatusCode, String)> {
        let config: Config = serde_saphyr::from_str(MOVED).unwrap();
        let moved = compile(&config).unwrap();
        let web = moved.listeners().iter().find(|l| l.name == "web").unwrap();
        match decide(&moved, web, head, &peer(), &mut || 0, None).unwrap() {
            Decision::Redirect(redirected) => Some((
                redirected.status,
                redirected.location.to_str().unwrap().to_owned(),
            )),
            Decision::Forward(_) | Decision::Check(_) | Decision::Preflight(_) => None,
        }
    }

    #[test]
    fn a_redirect_is_made_from_what_was_routed_on_and_the_head_is_left_alone() {
        // The normalised path, and the query as it came.
        let target = "/old/./a%61?x=%2f&y";
        let mut request = head(target, &[("host", "Shop.Example.com:8080")]);
        assert_eq!(
            redirected(&mut request),
            Some((StatusCode::MOVED_PERMANENTLY, "/new/aa?x=%2f&y".to_owned()))
        );
        assert_eq!(request.uri, target);
        assert!(request.headers.contains_key("host"));

        // A stated scheme: the host routed on, in lower case, and its default port.
        let mut request = head("/secure/p?q", &[("host", "Shop.Example.com:8080")]);
        assert_eq!(
            redirected(&mut request),
            Some((
                StatusCode::PERMANENT_REDIRECT,
                "https://shop.example.com/secure/p".to_owned()
            ))
        );
        // Over HTTP/2 the host is `:authority`'s.
        let mut h2 = head("http://h2.example.com/secure", &[]);
        h2.version = http::Version::HTTP_2;
        assert_eq!(
            redirected(&mut h2).map(|(_, location)| location).as_deref(),
            Some("https://h2.example.com/secure")
        );
        // Whatever the rule does not redirect is forwarded as ever.
        let mut request = head("/elsewhere", &[("host", "shop.example.com")]);
        assert_eq!(redirected(&mut request), None);
    }

    /// Two listeners with the same routes, `java` ignoring path parameters and `plain`
    /// not: a guarded exact path, a prefix rewritten, a prefix redirected, a prefix under
    /// a limit narrower than it, and everything else.
    const PARAMETERS: &str = r#"
listeners:
  plain: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
  java: { address: "[::]:8081", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate, path_parameters: ignore }
routes:
  - name: app
    listeners: [plain, java]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { exact: /admin } }]
        forward: { backends: [{ upstream: admin, weight: 1 }] }
      - matches: [{ path: { prefix: /app } }]
        filters: [{ type: url_rewrite, path: { replace_prefix: /v2 } }]
        forward: { backends: [{ upstream: app, weight: 1 }] }
      - matches: [{ path: { prefix: /old } }]
        redirect: { status: 301, path: { replace_prefix: /new }, query: keep }
      - matches: [{ path: { prefix: /api } }]
        forward: { backends: [{ upstream: api, weight: 1 }] }
        rate_limits: [orders]
      - matches: [{ path: { prefix: /projects } }]
        paths: { encoded_slash: keep }
        forward: { backends: [{ upstream: projects, weight: 1 }] }
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: public, weight: 1 }] }
upstreams:
  admin: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9001"] } }
  api: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9002"] } }
  app: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9003"] } }
  projects: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9004"] } }
  public: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9005"] } }
"#;

    /// What a request for `target` on `listener` of [`PARAMETERS`] comes to: the upstream,
    /// the path it is sent and whether it is under the rule's limit; or the `Location` it
    /// is redirected to.
    fn with_parameters(listener: &str, target: &str) -> Result<(String, String, bool), Rejection> {
        let mut config: Config = serde_saphyr::from_str(PARAMETERS).unwrap();
        config.limits = Some(
            serde_saphyr::from_str(
                "limits:\n  - { name: orders, key: client, match: { path_prefix: /api/orders }, model: { bucket: { rate: 1/s, burst: 1 } } }\n",
            )
            .unwrap(),
        );
        let compiled = compile(&config).unwrap();
        let listener = compiled
            .listeners()
            .iter()
            .find(|l| l.name == listener)
            .unwrap();
        let mut head = head(target, &[("host", "shop.example.com")]);
        // As `explain` decides, so that the limit shows whether or not it is enforced.
        let decision = decide_routed(
            &compiled,
            listener,
            &mut head,
            &peer(),
            &mut || 0,
            None,
            |request| listener.router.route(request).copied(),
        )?;
        Ok(match decision {
            Decision::Forward(forward) => (
                compiled.upstream(forward.upstream).unwrap().name.clone(),
                head.uri.path().to_owned(),
                forward.limited != 0,
            ),
            Decision::Redirect(redirected) => (
                "redirect".to_owned(),
                redirected.location.to_str().unwrap().to_owned(),
                false,
            ),
            Decision::Check(_) => ("check".to_owned(), String::new(), false),
            Decision::Preflight(_) => ("preflight".to_owned(), String::new(), false),
        })
    }

    /// Where a listener ignores path parameters, a request is routed on its path without
    /// them, each taken off its own segment, and so reaches the rule its upstream will
    /// take it for: `/admin;x` is the guarded `/admin`, not whatever the catch-all lets
    /// through (03 §11; Envoy's CVE-2026-73511). It goes upstream as it came. A listener
    /// that does not say matches them as part of their segments, as ever.
    #[test]
    fn a_listener_that_ignores_path_parameters_routes_without_them_and_forwards_them() {
        let to = |upstream: &str, path: &str| Ok((upstream.to_owned(), path.to_owned(), false));
        for target in ["/admin;x", "/admin;x=1;y=2", "/;x/admin", "/admin;"] {
            assert_eq!(
                with_parameters("java", target),
                to("admin", target),
                "{target}"
            );
            assert_eq!(
                with_parameters("plain", target),
                to("public", target),
                "{target}"
            );
        }
        // Whatever no other rule is for stays the catch-all's, parameters and all.
        assert_eq!(
            with_parameters("java", "/search;sort=asc"),
            to("public", "/search;sort=asc")
        );
        // An exact path is not the one with a trailing slash, which a segment of
        // parameters alone at the end stands for.
        assert_eq!(
            with_parameters("java", "/admin/;x"),
            to("public", "/admin/;x")
        );
        // An encoded `;` is no parameter.
        assert_eq!(
            with_parameters("java", "/admin%3Bx"),
            to("public", "/admin%3Bx")
        );
        // The rest of normalising is as anywhere, and what it refuses stays refused.
        assert_eq!(
            with_parameters("java", "//admin;x/."),
            to("public", "/admin;x/")
        );
        for target in [
            "/public/..;x/admin",
            "/public/.;x/admin",
            "/public/..%3Bx/admin",
        ] {
            assert_eq!(
                with_parameters("java", target),
                Err(Rejection::Path(NormaliseError::AmbiguousDotSegment)),
                "{target}"
            );
        }
    }

    /// Everything that decides reads the one path: a limit's match is of the path the
    /// rule was found by, so a limit narrower than its rule cannot be stepped around with
    /// a parameter either (Envoy's CVE-2026-73553 was two readers of two paths).
    #[test]
    fn a_limits_match_reads_the_path_without_its_parameters_where_they_are_ignored() {
        let target = "/api;v=2/orders;x/7";
        assert_eq!(
            with_parameters("java", target),
            Ok(("api".to_owned(), target.to_owned(), true))
        );
        assert_eq!(
            with_parameters("java", "/api;v=2/users"),
            Ok(("api".to_owned(), "/api;v=2/users".to_owned(), false))
        );
        // Matched as written, the first segment is not `api`: another rule's request.
        assert_eq!(
            with_parameters("plain", target),
            Ok(("public".to_owned(), target.to_owned(), false))
        );
    }

    /// A prefix replaced, by a rewrite or a redirect, is one of the path without its
    /// parameters: the segments it covers go with theirs, and the rest keeps its own
    /// (18 §4).
    #[test]
    fn a_replaced_prefix_keeps_the_parameters_of_the_rest_where_they_are_ignored() {
        let rewritten = |target| with_parameters("java", target).map(|(_, path, _)| path);
        assert_eq!(
            rewritten("/app;a=1/page;jsessionid=7").as_deref(),
            Ok("/v2/page;jsessionid=7")
        );
        assert_eq!(rewritten("/;x/app/page").as_deref(), Ok("/v2/page"));
        assert_eq!(rewritten("/app;a").as_deref(), Ok("/v2"));
        assert_eq!(rewritten("/app/;x").as_deref(), Ok("/v2/;x"));
        assert_eq!(rewritten("/app/page").as_deref(), Ok("/v2/page"));
        assert_eq!(
            with_parameters("java", "/old;a/p;b?q=1"),
            Ok(("redirect".to_owned(), "/new/p;b?q=1".to_owned(), false))
        );
        // Matched as written, `/app;a=1` is no segment `app`.
        assert_eq!(
            with_parameters("plain", "/app;a=1/page"),
            Ok(("public".to_owned(), "/app;a=1/page".to_owned(), false))
        );
        assert_eq!(
            with_parameters("plain", "/app/page;x"),
            Ok(("app".to_owned(), "/v2/page;x".to_owned(), false))
        );
    }

    /// An encoded slash is still the rule's to keep: a path with one and parameters
    /// reaches the rule its path without them is for, and is refused by any that does not
    /// keep it (03 §11).
    #[test]
    fn an_encoded_slash_is_kept_or_refused_by_the_rule_the_path_without_parameters_reaches() {
        assert_eq!(
            with_parameters("java", "/projects;v=4/group%2Fproject;x"),
            Ok((
                "projects".to_owned(),
                "/projects;v=4/group%2Fproject;x".to_owned(),
                false
            ))
        );
        assert_eq!(
            with_parameters("java", "/admin;x%2Fy"),
            Err(Rejection::Path(NormaliseError::EncodedSlash))
        );
    }

    const REWRITTEN: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: rewritten
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /prefix/one } }]
        filters: [{ type: url_rewrite, path: { replace_prefix: /one } }]
        forward: { backends: [{ upstream: up, weight: 1 }] }
      - matches: [{ path: { prefix: /strip-prefix } }]
        filters: [{ type: url_rewrite, path: { replace_prefix: / } }]
        forward: { backends: [{ upstream: up, weight: 1 }] }
      - matches: [{ path: { prefix: /full/one } }]
        filters: [{ type: url_rewrite, path: { replace_full: /one } }]
        forward: { backends: [{ upstream: up, weight: 1 }] }
      - matches: [{ path: { prefix: /host } }]
        filters: [{ type: url_rewrite, host: one.example.org }]
        forward: { backends: [{ upstream: up, weight: 1 }] }
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: up, weight: 1 }] }
upstreams:
  up: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000"] } }
"#;

    /// Decides on `web` of [`REWRITTEN`], and gives the head as it goes upstream.
    fn rewritten<H: Head>(mut head: H) -> H {
        let config: Config = serde_saphyr::from_str(REWRITTEN).unwrap();
        let rewritten = compile(&config).unwrap();
        let web = rewritten
            .listeners()
            .iter()
            .find(|l| l.name == "web")
            .unwrap();
        forwarding(decide(&rewritten, web, &mut head, &peer(), &mut || 0, None).unwrap());
        head
    }

    /// Gateway API's `httproute-rewrite-path` cases, and what normalising and the query add.
    #[test]
    fn a_rewrite_changes_the_path_the_upstream_is_sent() {
        let cases = [
            ("/prefix/one/two", "/one/two"),
            ("/prefix/one/./tw%6f?x=%2f&y", "/one/two?x=%2f&y"),
            ("/strip-prefix/three", "/three"),
            ("/strip-prefix", "/"),
            ("/strip-prefix?q", "/?q"),
            ("/full/one/two", "/one"),
            ("/full/one/two?keep=1", "/one?keep=1"),
            ("/elsewhere/./a", "/elsewhere/a"),
        ];
        for (target, sent) in cases {
            let went = rewritten(head(target, &[("host", "shop.example.com")]));
            assert_eq!(went.uri, sent, "{target}");
            assert_eq!(went.headers["host"], "shop.example.com", "{target}");
        }
    }

    /// Gateway API's `httproute-rewrite-host`: the upstream is sent the new host, over
    /// HTTP/2 too, whose `:authority` the `Host` field was made to agree with.
    #[test]
    fn a_rewrite_changes_the_host_the_upstream_is_sent() {
        let sent = rewritten(head("/host/a?b", &[("host", "Shop.Example.com:8080")]));
        assert_eq!(sent.headers.get_all("host").iter().count(), 1);
        assert_eq!(sent.headers["host"], "one.example.org");
        assert_eq!(sent.uri, "/host/a?b");

        let mut h2 = head("http://shop.example.com/host/a", &[]);
        h2.version = http::Version::HTTP_2;
        let h2 = rewritten(h2);
        assert_eq!(h2.headers["host"], "one.example.org");
        // The target's authority is the endpoint's by the time it is sent (`at_endpoint`).
        assert_eq!(h2.uri.path(), "/host/a");
    }

    const MIRRORED: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: mirrored
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /a } }]
        filters:
          - { type: request_mirror, upstream: first, fraction: { numerator: 1, denominator: 1 } }
          - { type: request_header_modifier, set: [{ name: x-changed, value: "1" }] }
          - { type: request_mirror, upstream: second, fraction: { numerator: 1, denominator: 2 } }
          - { type: url_rewrite, host: one.example.org, path: { replace_prefix: /api } }
          - { type: request_mirror, upstream: third, fraction: { numerator: 1, denominator: 1 } }
        forward: { backends: [{ upstream: up, weight: 1 }] }
upstreams:
  up: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000"] } }
  first: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9001"] } }
  second: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9002"] } }
  third: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9003"] } }
"#;

    /// What a copy says: its target, its `Host`, and whether it has `x-changed`.
    type Seen = (String, String, bool);

    /// The mirrors that take a request to `web` of [`MIRRORED`], drawn from `draws` after
    /// the backend's draw: each with what its copy says, if it has one.
    fn mirrored<H: Head>(mut head: H, draws: &[u64]) -> Vec<(usize, Option<Seen>)> {
        let config: Config = serde_saphyr::from_str(MIRRORED).unwrap();
        let mirrored = compile(&config).unwrap();
        let web = mirrored
            .listeners()
            .iter()
            .find(|l| l.name == "web")
            .unwrap();
        let mut draws = std::iter::once(0).chain(draws.iter().copied());
        let forward = forwarding(
            decide(
                &mirrored,
                web,
                &mut head,
                &peer(),
                &mut || draws.next().unwrap(),
                None,
            )
            .unwrap(),
        );
        forward
            .mirrors
            .into_iter()
            .map(|mirroring| {
                let own = mirroring.own.map(|copied| {
                    (
                        copied.target.to_string(),
                        copied.fields["host"].to_str().unwrap().to_owned(),
                        copied.fields.contains_key("x-changed"),
                    )
                });
                (mirroring.mirror, own)
            })
            .collect()
    }

    #[test]
    fn a_mirror_is_sent_the_request_as_it_stands_at_its_place() {
        let copy =
            |target: &str, host: &str, changed| Some((target.to_owned(), host.to_owned(), changed));
        let target = "/a/./b?c=d";
        let fields = [
            ("host", "shop.example.com"),
            ("connection", "x-hop"),
            ("x-hop", "1"),
        ];
        // Every mirror takes it: the first before any change, the second after the header
        // change, the third after both, as the upstream.
        assert_eq!(
            mirrored(head(target, &fields), &[0, 0, 0]),
            [
                (0, copy("/a/b?c=d", "shop.example.com", false)),
                (1, copy("/a/b?c=d", "shop.example.com", true)),
                (2, None),
            ]
        );
        // The second's share is one in two, and this draw is not in it: no copy is made.
        assert_eq!(
            mirrored(head(target, &fields), &[0, 1, 0]),
            [(0, copy("/a/b?c=d", "shop.example.com", false)), (2, None)]
        );
        // A raw head's copies are its map's.
        let sent = format!(
            "GET {target} HTTP/1.1\r\nHost: shop.example.com\r\nConnection: x-hop\r\nx-hop: 1\r\n\r\n"
        );
        let (map, raw) = both_heads(sent.as_bytes()).unwrap();
        assert_eq!(mirrored(raw, &[0, 0, 0]), mirrored(map, &[0, 0, 0]));
        // What every copy has lost: what was about the client's connection.
        let config: Config = serde_saphyr::from_str(MIRRORED).unwrap();
        let compiled = compile(&config).unwrap();
        let web = compiled
            .listeners()
            .iter()
            .find(|l| l.name == "web")
            .unwrap();
        let mut request = head(target, &fields);
        let forward =
            forwarding(decide(&compiled, web, &mut request, &peer(), &mut || 0, None).unwrap());
        let first = forward.mirrors[0].own.as_ref().unwrap();
        assert!(!first.fields.contains_key("x-hop"));
        assert!(!first.fields.contains_key("connection"));
        // And what every copy is told of the client, as the upstream is.
        assert_eq!(first.fields["x-forwarded-for"], "203.0.113.7");
        assert_eq!(first.fields["via"], "1.1 edgerush");
        assert_eq!(request.uri, "/api/b?c=d");
        assert_eq!(request.headers["host"], "one.example.org");
    }

    /// Two rules alike but that the second asks an external service first: each changes the
    /// request, and so does its first backend, of the same upstream as its second, which
    /// changes nothing.
    fn own_filters_config(mirrors: &str) -> Compiled {
        let rule = |prefix: &str, auth: &str| {
            format!(
                r#"
      - matches: [{{ path: {{ prefix: {prefix} }} }}]
        {auth}
        filters:
          - {{ type: request_header_modifier, set: [{{ name: x-tier, value: rule }}, {{ name: x-debug, value: "1" }}], add: [{{ name: x-tag, value: rule }}], remove: [x-gone] }}
          - {{ type: url_rewrite, host: rule.example, path: {{ replace_prefix: /rule }} }}
          {mirrors}
        forward:
          backends:
            - upstream: up
              weight: 1
              filters:
                - {{ type: request_header_modifier, set: [{{ name: x-tier, value: own }}, {{ name: x-gone, value: own }}], add: [{{ name: x-tag, value: own }}], remove: [x-debug] }}
                - {{ type: url_rewrite, path: {{ replace_prefix: /own }} }}
            - {{ upstream: up, weight: 1 }}
            - {{ upstream: up, weight: 1, filters: [{{ type: url_rewrite, host: own.example }}] }}"#
            )
        };
        let asking = "auth: { external: { upstream: up, protocol: http, http: { path: /check, allowed_response_headers: [] } } }";
        let yaml = format!(
            r#"
listeners:
  web: {{ address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: own
    listeners: [web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules:{}{}
upstreams:
  up: {{ load_balancer: p2c, endpoints: {{ listed: ["127.0.0.1:9000"] }} }}
  copy: {{ load_balancer: p2c, endpoints: {{ listed: ["127.0.0.1:9001"] }} }}
"#,
            rule("/a", ""),
            rule("/asked", asking)
        );
        compile(&serde_saphyr::from_str::<Config>(&yaml).unwrap()).unwrap()
    }

    /// Decides on `web` of `compiled`, asking the rule's service where it asks one, which
    /// allows it; every draw is `draw`.
    fn allowed<'a, H: Head>(compiled: &'a Compiled, head: &mut H, draw: u64) -> Forward<'a> {
        let web = &compiled.listeners()[0];
        match decide(compiled, web, head, &peer(), &mut || draw, None).unwrap() {
            Decision::Check(checking) => {
                forwarding(resume(compiled, web, head, &mut || draw, *checking, &[]).unwrap())
            }
            decided => forwarding(decided),
        }
    }

    /// What of a head the changes of [`own_filters_config`] are to.
    fn told<H: Head>(head: &H) -> (String, Vec<String>) {
        let fields = head.to_map();
        let named = ["host", "x-tier", "x-tag", "x-debug", "x-gone"];
        let said = named.iter().flat_map(|name| {
            let values = fields.get_all(*name).iter();
            values.map(move |value| format!("{name}: {}", value.to_str().unwrap()))
        });
        (head.uri().to_string(), said.collect())
    }

    /// A backend's own changes are made to the requests sent to it and to no other's, one of
    /// the same upstream among them; after its rule's, so that where both change the same
    /// thing the backend's holds, the host and the path each on its own; and the prefix it
    /// replaces is the one routed on, not what the rule's rewrite made of it. So with a rule
    /// that asks a service first as with one that does not, however the head is held.
    #[test]
    fn a_backends_own_changes_are_made_last_to_its_own_requests() {
        let compiled = own_filters_config("");
        for prefix in ["/a", "/asked"] {
            let sent = format!(
                "GET {prefix}/./b?c=d HTTP/1.1\r\nHost: shop.example.com\r\nx-gone: 1\r\nx-tier: client\r\n\r\n"
            );
            let to = |draw: u64| {
                let (mut map, mut raw) = both_heads(sent.as_bytes()).unwrap();
                let backend = allowed(&compiled, &mut map, draw).backend;
                assert_eq!(allowed(&compiled, &mut raw, draw).backend, backend);
                assert_eq!(told(&raw), told(&map), "{prefix} {draw}");
                (backend, told(&map))
            };
            let said = |target: &str, fields: &[&str]| {
                let fields = fields.iter().map(|field| (*field).to_owned());
                (target.to_owned(), fields.collect::<Vec<_>>())
            };
            let own = said(
                "/own/b?c=d",
                &[
                    "host: rule.example",
                    "x-tier: own",
                    "x-tag: rule",
                    "x-tag: own",
                    "x-gone: own",
                ],
            );
            assert_eq!(to(0), (0, own), "{prefix}");
            let rules = ["x-tier: rule", "x-tag: rule", "x-debug: 1"];
            let host = |host| [&[host][..], &rules].concat();
            let plain = said("/rule/b?c=d", &host("host: rule.example"));
            assert_eq!(to(1), (1, plain), "{prefix}");
            let hosted = said("/rule/b?c=d", &host("host: own.example"));
            assert_eq!(to(2), (2, hosted), "{prefix}");
        }
    }

    /// On a listener that ignores path parameters a backend's rewrite, as its rule's, is made
    /// of the path as it came: the prefix goes with its parameters, those after it stay.
    #[test]
    fn a_backends_own_rewrite_keeps_the_parameters_after_its_prefix() {
        let yaml = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate, path_parameters: ignore }
routes:
  - name: own
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /app } }]
        forward: { backends: [{ upstream: up, weight: 1, filters: [{ type: url_rewrite, path: { replace_prefix: /v2 } }] }] }
      - matches: [{ path: { prefix: /asked } }]
        auth: { external: { upstream: up, protocol: http, http: { path: /check, allowed_response_headers: [] } } }
        forward: { backends: [{ upstream: up, weight: 1, filters: [{ type: url_rewrite, path: { replace_prefix: /v2 } }] }] }
upstreams:
  up: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000"] } }
"#;
        let compiled = compile(&serde_saphyr::from_str::<Config>(yaml).unwrap()).unwrap();
        for prefix in ["/app", "/asked"] {
            let target = format!("{prefix};a=1/page;id=7?q");
            let mut request = head(&target, &[("host", "shop.example.com")]);
            allowed(&compiled, &mut request, 0);
            assert_eq!(request.uri, "/v2/page;id=7?q", "{prefix}");
        }
    }

    /// No copy of a WebSocket's handshake is made, though the backend it goes to has changes
    /// of its own: a mirror is never sent one.
    #[test]
    fn a_handshake_changed_for_its_backend_is_not_copied() {
        let compiled = own_filters_config(
            "- { type: request_mirror, upstream: copy, fraction: { numerator: 1, denominator: 1 } }",
        );
        let mut opening = head(
            "/a/chat",
            &[
                ("host", "shop.example.com"),
                ("connection", "Upgrade"),
                ("upgrade", "websocket"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ],
        );
        let forward = allowed(&compiled, &mut opening, 0);
        assert!(forward.websocket.is_some());
        assert_eq!(opening.uri, "/own/chat");
        assert!(forward.mirrors.iter().all(|mirror| mirror.own.is_none()));
    }

    /// A mirror's copy is of the request as its rule has it, wherever the mirror stands, and
    /// has none of the changes of the backend the request goes to; a request whose backend
    /// has none is copied as it goes upstream, with no head of its own made for it.
    #[test]
    fn a_mirrors_copy_has_none_of_the_backends_own_changes() {
        let compiled = own_filters_config(
            "- { type: request_mirror, upstream: copy, fraction: { numerator: 1, denominator: 1 } }",
        );
        for prefix in ["/a", "/asked"] {
            let target = format!("{prefix}/b");
            let mut request = head(&target, &[("host", "shop.example.com")]);
            let mirrors = allowed(&compiled, &mut request, 0).mirrors;
            assert_eq!(request.uri, "/own/b", "{prefix}");
            let copied = mirrors[0].own.as_ref().unwrap();
            assert_eq!(copied.target, "/rule/b", "{prefix}");
            assert_eq!(copied.fields["x-tier"], "rule", "{prefix}");
            assert_eq!(copied.fields["x-debug"], "1", "{prefix}");
            assert_eq!(copied.fields.get_all("x-tag").iter().count(), 1, "{prefix}");
            let mut request = head(&target, &[("host", "shop.example.com")]);
            let mirrors = allowed(&compiled, &mut request, 1).mirrors;
            assert!(mirrors[0].own.is_none(), "{prefix}");
        }
    }

    #[test]
    fn a_request_that_cannot_be_routed_is_rejected_before_any_redirect() {
        let config: Config = serde_saphyr::from_str(MOVED).unwrap();
        let moved = compile(&config).unwrap();
        let web = moved.listeners().iter().find(|l| l.name == "web").unwrap();
        let mut ambiguous = head("/old/%2e%2e/admin", &[("host", "shop.example.com")]);
        assert!(matches!(
            decide(&moved, web, &mut ambiguous, &peer(), &mut || 0, None),
            Err(Rejection::Path(_))
        ));
        let mut hostless = head("/old/a", &[]);
        assert!(matches!(
            decide(&moved, web, &mut hostless, &peer(), &mut || 0, None),
            Err(Rejection::Host(_))
        ));
    }

    #[test]
    fn the_host_of_the_target_is_used_and_the_host_field_made_to_agree() {
        // An HTTP/2 request: `:authority` and no `Host` field.
        let mut h2 = head("http://shop.example.com/cart", &[]);
        h2.version = http::Version::HTTP_2;
        assert_eq!(decide_on("web", &mut h2, 0).as_deref(), Ok("cart"));
        assert_eq!(
            h2.headers.get_all(HOST).iter().collect::<Vec<_>>(),
            ["shop.example.com"]
        );

        // Absolute form with a `Host` field that says something else: RFC 9112 §3.2.2.
        let mut absolute = head(
            "http://shop.example.com:8080/cart",
            &[("host", "other.example.org")],
        );
        assert_eq!(decide_on("web", &mut absolute, 0).as_deref(), Ok("cart"));
        assert_eq!(
            absolute.headers.get_all(HOST).iter().collect::<Vec<_>>(),
            ["shop.example.com:8080"]
        );
        assert_eq!(absolute.uri, "http://shop.example.com:8080/cart");
    }

    /// An HTTP/2 request whose `Host` names another entity than its `:authority` is
    /// malformed and refused before anything is matched (RFC 9113 §8.3.1, as NGINX and
    /// Pingora refuse it, and as HTTP/3 does in its head, 16 §5). One that names the same
    /// entity once normalised by its scheme — the host without regard to case, the scheme's
    /// default port the same as none — goes on, the field made to say what `:authority`
    /// says (15 §5).
    #[test]
    fn an_http2_host_naming_another_entity_than_the_authority_is_refused() {
        let h2 = |target: &str, hosts: &[&str]| {
            let fields: Vec<(&str, &str)> = hosts.iter().map(|host| ("host", *host)).collect();
            let mut request = head(target, &fields);
            request.version = http::Version::HTTP_2;
            request
        };
        for (target, hosts) in [
            ("http://shop.example.com/cart", &["other.example.org"][..]),
            ("http://shop.example.com/cart", &["shop.example.com:8080"]),
            ("http://shop.example.com/cart", &["shop.example.com:443"]),
            ("https://shop.example.com/cart", &["shop.example.com:80"]),
            ("http://shop.example.com:8080/cart", &["shop.example.com"]),
            // A trailing dot is a spelling scheme-based normalisation does not take away.
            ("http://shop.example.com/cart", &["shop.example.com."]),
            ("http://[::1]/cart", &["[::2]"]),
        ] {
            let mut request = h2(target, hosts);
            assert_eq!(
                decide_on("web", &mut request, 0),
                Err(Rejection::Host(HostError::Differs)),
                "{target} {hosts:?}"
            );
        }
        let mut request = h2("http://shop.example.com/cart", &["invalid/host"]);
        assert_eq!(
            decide_on("web", &mut request, 0),
            Err(Rejection::Host(HostError::Invalid))
        );

        for (target, hosts) in [
            ("http://shop.example.com/cart", &["SHOP.Example.COM"][..]),
            ("http://shop.example.com/cart", &["shop.example.com:80"]),
            ("http://shop.example.com:80/cart", &["shop.example.com"]),
            ("http://shop.example.com/cart", &["shop.example.com:"]),
            ("http://shop.example.com/cart", &["shop.example.com:0080"]),
        ] {
            let mut request = h2(target, hosts);
            assert_eq!(
                decide_on("web", &mut request, 0).as_deref(),
                Ok("cart"),
                "{target} {hosts:?}"
            );
            let authority = request.uri.authority().unwrap().as_str().to_owned();
            assert_eq!(
                request.headers.get_all(HOST).iter().collect::<Vec<_>>(),
                [authority.as_str()],
                "{target} {hosts:?}"
            );
        }
    }

    /// An HTTP/2 request says its host once: more than one `Host` field is refused, whether
    /// they name the same entity as `:authority` or not, as HTTP/1 and HTTP/3 refuse a
    /// repeat (16 §5).
    #[test]
    fn an_http2_request_with_more_than_one_host_is_refused() {
        for hosts in [
            &["shop.example.com", "shop.example.com"][..],
            &["shop.example.com", "Shop.example.com:80"],
            &["shop.example.com", "other.example.org"],
            &["other.example.org", "shop.example.com"],
        ] {
            let fields: Vec<(&str, &str)> = hosts.iter().map(|host| ("host", *host)).collect();
            let mut request = head("http://shop.example.com/cart", &fields);
            request.version = http::Version::HTTP_2;
            assert_eq!(
                decide_on("web", &mut request, 0),
                Err(Rejection::Host(HostError::Repeated)),
                "{hosts:?}"
            );
        }
    }

    /// The target's host wins over the `Host` field only once the field has been found to
    /// be one, and one that could be a host: an HTTP/1 request with more than one `Host`
    /// field line or an invalid one is refused, whatever its target names, and so is an
    /// HTTP/1.1 request with none ([RFC 9112 §3.2]). HTTP/1.0 did not have to send one.
    ///
    /// [RFC 9112 §3.2]: https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2
    #[test]
    fn the_host_fields_of_an_http_1_request_are_checked_before_the_target_wins() {
        let target = "http://shop.example.com/cart";
        assert_eq!(
            upstream_for(
                target,
                &[("host", "shop.example.com"), ("host", "other.example.org")]
            ),
            Err(Rejection::Host(HostError::Repeated))
        );
        assert_eq!(
            upstream_for(target, &[("host", "b"), ("host", "b")]),
            Err(Rejection::Host(HostError::Repeated))
        );
        assert_eq!(
            upstream_for(target, &[("host", "invalid/host")]),
            Err(Rejection::Host(HostError::Invalid))
        );
        assert_eq!(
            upstream_for(target, &[]),
            Err(Rejection::Host(HostError::Missing))
        );

        let mut from_1_0 = head(target, &[]);
        from_1_0.version = http::Version::HTTP_10;
        assert_eq!(decide_on("web", &mut from_1_0, 0).as_deref(), Ok("cart"));
        assert_eq!(
            from_1_0.headers.get_all(HOST).iter().collect::<Vec<_>>(),
            ["shop.example.com"]
        );
    }

    #[test]
    fn a_request_without_a_host_that_can_be_told_is_rejected() {
        assert_eq!(
            upstream_for("/cart", &[]),
            Err(Rejection::Host(HostError::Missing))
        );
        assert_eq!(
            upstream_for(
                "/cart",
                &[("host", "shop.example.com"), ("host", "shop.example.com")]
            ),
            Err(Rejection::Host(HostError::Repeated))
        );
        assert_eq!(
            upstream_for("/cart", &[("host", "user@shop.example.com")]),
            Err(Rejection::Host(HostError::Invalid))
        );
        assert_eq!(
            upstream_for(
                "http://user@shop.example.com/cart",
                &[("host", "shop.example.com")]
            ),
            Err(Rejection::Host(HostError::Invalid))
        );
    }

    /// A path with an encoded slash inside a segment is routed as spelt, and taken only by
    /// a rule that keeps it, which forwards it as `%2F`; routed to any other rule it is
    /// refused, so that a catch-all cannot be used to reach `/admin/users`. One whose pieces
    /// between encoded slashes are dots or empty is refused before routing, wherever it
    /// would have gone (03 §11, review C8).
    #[test]
    fn only_a_rule_that_keeps_an_encoded_slash_takes_it() {
        const GIT: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: git
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /api/v4/projects } }]
        paths: { encoded_slash: keep }
        forward: { backends: [{ upstream: gitlab, weight: 1 }] }
      - matches: [{ path: { prefix: /admin } }]
        forward: { backends: [{ upstream: guarded, weight: 1 }] }
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: open, weight: 1 }] }
upstreams:
  gitlab: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9001"] } }
  guarded: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9002"] } }
  open: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9003"] } }
"#;
        let config: Config = serde_saphyr::from_str(GIT).unwrap();
        let compiled = compile(&config).unwrap();
        let web = compiled
            .listeners()
            .iter()
            .find(|l| l.name == "web")
            .unwrap();
        // The upstream and the target it is sent, or the rejection.
        let decided = |target: &str| {
            let target = format!("http://git.example.com{target}");
            let mut head = head(&target, &[("host", "git.example.com")]);
            let decided = decide(&compiled, web, &mut head, &peer(), &mut || 0, None)
                .map(|decided| forwarding(decided).upstream);
            decided.map(|upstream| {
                (
                    compiled.upstream(upstream).unwrap().name.clone(),
                    head.uri.path_and_query().unwrap().as_str().to_owned(),
                )
            })
        };
        let to = |upstream: &str, target: &str| Ok((upstream.to_owned(), target.to_owned()));

        assert_eq!(
            decided("/api/v4/projects/group%2fproject/issues?state=open"),
            to(
                "gitlab",
                "/api/v4/projects/group%2Fproject/issues?state=open"
            )
        );
        assert_eq!(
            decided("/api/v4/projects/a%2Fb%2Fc"),
            to("gitlab", "/api/v4/projects/a%2Fb%2Fc")
        );
        // One segment, `admin%2Fusers`: not under `/admin`, so routed to the open rule,
        // which does not keep it.
        assert_eq!(
            decided("/admin%2Fusers"),
            Err(Rejection::Path(NormaliseError::EncodedSlash))
        );
        assert_eq!(
            decided("/x/admin%2Fusers"),
            Err(Rejection::Path(NormaliseError::EncodedSlash))
        );
        assert_eq!(decided("/admin/users"), to("guarded", "/admin/users"));
        // Before routing, wherever it would go.
        for target in [
            "/api/v4/projects/a%2F..%2Fb",
            "/api/v4/projects/a%2F%2E%2E",
            "/api/v4/projects/a%2F%2Fb",
            "/api/v4/projects/%2Fb",
        ] {
            assert_eq!(
                decided(target),
                Err(Rejection::Path(NormaliseError::AmbiguousEncodedSlash)),
                "{target}"
            );
        }
        assert_eq!(
            decided("/api/v4/projects/a%2Fb%5Cc"),
            Err(Rejection::Path(NormaliseError::EncodedBackslash))
        );
    }

    #[test]
    fn a_path_without_a_normal_form_is_rejected() {
        let host = [("host", "shop.example.com")];
        // No rule of the shop's keeps an encoded slash.
        assert_eq!(
            upstream_for("/cart%2Fadmin", &host),
            Err(Rejection::Path(NormaliseError::EncodedSlash))
        );
        assert_eq!(
            upstream_for("/cart/..%2Fadmin", &host),
            Err(Rejection::Path(NormaliseError::AmbiguousEncodedSlash))
        );
        assert_eq!(
            upstream_for("/cart%5Cadmin", &host),
            Err(Rejection::Path(NormaliseError::EncodedBackslash))
        );
        assert_eq!(
            upstream_for("/../cart", &host),
            Err(Rejection::Path(NormaliseError::AboveRoot))
        );
        // Asterisk form (`OPTIONS *`) and authority form (`CONNECT`) have no path.
        assert_eq!(
            upstream_for("*", &host),
            Err(Rejection::Path(NormaliseError::NotAbsolute))
        );
        let mut connect = head("shop.example.com:443", &[("host", "shop.example.com:443")]);
        connect.method = Method::CONNECT;
        assert_eq!(
            decide_on("web", &mut connect, 0),
            Err(Rejection::Path(NormaliseError::NotAbsolute))
        );
    }

    #[test]
    fn the_normal_form_of_the_path_is_matched_and_forwarded() {
        let mut head = head(
            "/shop/../cart//items/%61?next=/a/../b&x=%61",
            &[("host", "shop.example.com")],
        );
        assert_eq!(decide_on("web", &mut head, 0).as_deref(), Ok("cart"));
        assert_eq!(head.uri, "/cart/items/a?next=/a/../b&x=%61");

        let mut absolute = self::head(
            "http://shop.example.com/./cart",
            &[("host", "shop.example.com")],
        );
        assert_eq!(decide_on("web", &mut absolute, 0).as_deref(), Ok("cart"));
        assert_eq!(absolute.uri, "http://shop.example.com/cart");
    }

    /// A target with a query and no path is read as the path `/`, and goes on with one:
    /// origin-form has no target without a path, and an upstream sent `?q=1` alone has
    /// been sent a request line it cannot read ([RFC 9112 §3.2.1]).
    ///
    /// [RFC 9112 §3.2.1]: https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.1
    #[test]
    fn a_query_with_no_path_is_given_the_root() {
        let mut head = head(
            "http://shop.example.com?q=1",
            &[("host", "shop.example.com")],
        );
        assert_eq!(decide_on("web", &mut head, 0).as_deref(), Ok("fallback"));
        assert_eq!(
            head.uri.path_and_query().map(PathAndQuery::as_str),
            Some("/?q=1")
        );
    }

    #[test]
    fn a_target_in_normal_form_is_left_as_it_came() {
        let mut head = head("/cart/items?x=%61&y", &[("host", "shop.example.com")]);
        assert_eq!(decide_on("web", &mut head, 0).as_deref(), Ok("cart"));
        assert_eq!(head.uri, "/cart/items?x=%61&y");
    }

    /// A reserved character and its percent-encoding are two spellings and two paths
    /// (03 §4, RFC 3986 §2.2): a rule written in one does not take the other, which goes on
    /// to whatever less specific rule matches it, forwarded as it came; a rule that names
    /// both takes both, and an encoding in lower-case hex is no third spelling.
    #[test]
    fn a_reserved_character_and_its_encoding_are_two_paths() {
        const SPELLINGS: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: api
    listeners: [web]
    hostnames:
      - { name: "*", falls_through: false }
    rules:
      - matches:
          - path: { exact: /odata/$metadata }
          - path: { exact: /v1/jobs:cancel }
        forward:
          backends:
            - { upstream: one-spelling, weight: 1 }
      - matches:
          - path: { exact: /odata/$batch }
          - path: { exact: /odata/%24batch }
          - path: { exact: /v1/jobs:retry }
          - path: { exact: /v1/jobs%3Aretry }
        forward:
          backends:
            - { upstream: both-spellings, weight: 1 }
      - matches:
          - path: { prefix: / }
        forward:
          backends:
            - { upstream: other, weight: 1 }
upstreams:
  one-spelling: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9001"] } }
  both-spellings: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9002"] } }
  other: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9003"] } }
"#;
        let config: Config = serde_saphyr::from_str(SPELLINGS).unwrap();
        let spellings = compile(&config).unwrap();
        let web = &spellings.listeners()[0];
        for (target, upstream, forwarded) in [
            ("/odata/$metadata", "one-spelling", "/odata/$metadata"),
            ("/odata/%24metadata", "other", "/odata/%24metadata"),
            ("/v1/jobs:cancel", "one-spelling", "/v1/jobs:cancel"),
            ("/v1/jobs%3Acancel", "other", "/v1/jobs%3Acancel"),
            ("/v1/jobs%3acancel", "other", "/v1/jobs%3Acancel"),
            ("/odata/$batch", "both-spellings", "/odata/$batch"),
            ("/odata/%24batch", "both-spellings", "/odata/%24batch"),
            ("/v1/jobs:retry", "both-spellings", "/v1/jobs:retry"),
            ("/v1/jobs%3Aretry", "both-spellings", "/v1/jobs%3Aretry"),
            ("/v1/jobs%3aretry", "both-spellings", "/v1/jobs%3Aretry"),
        ] {
            let mut head = head(target, &[("host", "api.example.com")]);
            let decided = decide(&spellings, web, &mut head, &peer(), &mut || 0, None);
            let chosen = decided.map(|decision| {
                let forward = forwarding(decision);
                spellings.upstream(forward.upstream).unwrap().name.clone()
            });
            assert_eq!(chosen.as_deref(), Ok(upstream), "{target}");
            assert_eq!(head.uri, forwarded, "{target}");
        }
    }

    #[test]
    fn the_query_is_routed_on() {
        let host = [("host", "shop.example.com")];
        assert_eq!(
            upstream_for("/search?q=a+b", &host).as_deref(),
            Ok("search")
        );
        assert_eq!(
            upstream_for("/search?q=ab", &host).as_deref(),
            Ok("fallback")
        );
    }

    #[test]
    fn a_cookie_string_that_came_in_pieces_is_routed_on_and_forwarded_whole() {
        // HTTP/2 lets a client split its cookie string into fields (RFC 9113 §8.2.3).
        let mut request = head(
            "/account",
            &[
                ("host", "shop.example.com"),
                ("cookie", "a=1"),
                ("accept", "*/*"),
                ("cookie", "b=2"),
            ],
        );
        assert_eq!(decide_on("web", &mut request, 0).as_deref(), Ok("search"));
        let cookies: Vec<_> = request.headers.get_all("cookie").iter().collect();
        assert_eq!(cookies, ["a=1; b=2"]);
        assert_eq!(request.headers.get("accept").unwrap(), "*/*");

        // Whole already: left as it is, and routed on the same.
        let mut whole = head(
            "/account",
            &[("host", "shop.example.com"), ("cookie", "a=1; b=2")],
        );
        assert_eq!(decide_on("web", &mut whole, 0).as_deref(), Ok("search"));
        assert_eq!(whole.headers.get("cookie").unwrap(), "a=1; b=2");

        // Other cookies do not match, in pieces or whole.
        let mut other = head(
            "/account",
            &[
                ("host", "shop.example.com"),
                ("cookie", "a=1"),
                ("cookie", "c=3"),
            ],
        );
        assert_eq!(decide_on("web", &mut other, 0).as_deref(), Ok("fallback"));
        let cookies: Vec<_> = other.headers.get_all("cookie").iter().collect();
        assert_eq!(cookies, ["a=1; c=3"]);
    }

    /// A cookie a rule adds joins the cookie string with "; ", as the client's own pieces
    /// were joined (03 §11): an HTTP/1.1 upstream is sent one `Cookie` field (RFC 9110 §5.3,
    /// RFC 9113 §8.2.3), whichever way the head is held. A request with no cookie is given
    /// the one added.
    #[test]
    fn a_cookie_a_rule_adds_joins_the_cookie_string() {
        const ADDS: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: pass }
routes:
  - name: r
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: / } }]
        filters:
          - type: request_header_modifier
            add: [{ name: Cookie, value: "flag=on" }, { name: X-Note, value: "n" }]
        forward: { backends: [{ upstream: app, weight: 1 }] }
upstreams:
  app: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9001"] } }
"#;
        let compiled = compile(&shop_config(ADDS)).unwrap();
        let web = compiled
            .listeners()
            .iter()
            .find(|l| l.name == "web")
            .unwrap();
        for (sent, whole) in [
            (
                &b"GET / HTTP/1.1\r\nHost: a.test\r\nCookie: a=1\r\n\r\n"[..],
                "a=1; flag=on",
            ),
            (
                &b"GET / HTTP/1.1\r\nHost: a.test\r\nCookie: a=1\r\nCookie: b=2\r\n\r\n"[..],
                "a=1; b=2; flag=on",
            ),
            (&b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"[..], "flag=on"),
        ] {
            let (mut map, mut raw) = both_heads(sent).unwrap();
            assert!(decide(&compiled, web, &mut map, &peer(), &mut || 0, None).is_ok());
            assert!(decide(&compiled, web, &mut raw, &peer(), &mut || 0, None).is_ok());
            let from_map: Vec<Vec<u8>> = Fields::values(&map.headers, &http::header::COOKIE)
                .map(<[u8]>::to_vec)
                .collect();
            let from_raw: Vec<Vec<u8>> = raw
                .fields()
                .values(&http::header::COOKIE)
                .map(<[u8]>::to_vec)
                .collect();
            let whole = vec![whole.as_bytes().to_vec()];
            assert_eq!(
                (from_map, from_raw),
                (whole.clone(), whole),
                "(map head, raw head)"
            );
        }
    }

    #[test]
    fn three_pieces_and_a_sensitive_one_make_one_sensitive_cookie_string() {
        let mut request = head(
            "/cart",
            &[
                ("host", "shop.example.com"),
                ("cookie", "a=1"),
                ("cookie", "b=2"),
                ("cookie", "c=3"),
            ],
        );
        let mut secret = HeaderValue::from_static("session=s3cr3t");
        secret.set_sensitive(true);
        request.headers.append("cookie", secret);
        assert_eq!(decide_on("web", &mut request, 0).as_deref(), Ok("cart"));
        let cookies: Vec<_> = request.headers.get_all("cookie").iter().collect();
        assert_eq!(cookies, ["a=1; b=2; c=3; session=s3cr3t"]);
        assert!(cookies[0].is_sensitive());
    }

    #[test]
    fn the_rule_changes_the_request_headers() {
        let mut head = head(
            "/cart",
            &[
                ("host", "shop.example.com"),
                ("x-debug", "1"),
                ("x-gateway", "spoofed"),
            ],
        );
        assert_eq!(decide_on("web", &mut head, 0).as_deref(), Ok("cart"));
        assert_eq!(head.headers.get("x-gateway").unwrap(), "edgerush");
        assert!(!head.headers.contains_key("x-debug"));
        assert_eq!(head.headers.get(HOST).unwrap(), "shop.example.com");
    }

    #[test]
    fn a_request_no_rule_is_for_is_rejected() {
        let mut request = head("/other", &[("host", "shop.example.com")]);
        assert_eq!(decide_on("admin", &mut request, 0), Err(Rejection::NoRoute));
        assert_eq!(
            upstream_for("/cart", &[("host", "[::1]:8080")]).as_deref(),
            Ok("fallback")
        );
    }

    #[test]
    fn a_clients_proxy_credentials_stay_behind_and_a_rules_own_go_out() {
        let fields = [
            ("host", "shop.example.com"),
            ("proxy-authorization", "Basic Y2xpZW50"),
            ("authorization", "Bearer for-the-origin"),
        ];
        let mut request = head("/cart", &fields);
        assert_eq!(decide_on("web", &mut request, 0).as_deref(), Ok("cart"));
        assert!(!request.headers.contains_key("proxy-authorization"));
        assert_eq!(
            request.headers.get("authorization").unwrap(),
            "Bearer for-the-origin"
        );

        // An upstream that is itself a proxy wanting credentials is said so in the config:
        // the rule's changes come after the client's have been taken off.
        let chained = SHOP.replace(
            "set: [{ name: X-Gateway, value: edgerush }]",
            "set: [{ name: Proxy-Authorization, value: Basic Z2F0ZXdheQ== }]",
        );
        let chained = compile(&shop_config(&chained)).unwrap();
        let web = chained
            .listeners()
            .iter()
            .find(|l| l.name == "web")
            .unwrap();
        let mut request = head("/cart", &fields);
        decide(&chained, web, &mut request, &peer(), &mut || 0, None).unwrap();
        let credentials: Vec<_> = request
            .headers
            .get_all("proxy-authorization")
            .iter()
            .collect();
        assert_eq!(credentials, ["Basic Z2F0ZXdheQ=="]);
    }

    #[test]
    fn a_request_that_says_te_trailers_and_nothing_more_goes_on_saying_it() {
        // What every gRPC client sends. It is already what would be forwarded, so there is
        // nothing to take off and put back.
        let mut grpc = head(
            "http://shop.example.com/cart",
            &[("te", "trailers"), ("content-type", "application/grpc")],
        );
        grpc.version = http::Version::HTTP_2;
        assert_eq!(decide_on("web", &mut grpc, 0).as_deref(), Ok("cart"));
        let te: Vec<_> = grpc.headers.get_all("te").iter().collect();
        assert_eq!(te, ["trailers"]);
        assert!(!hop_by_hop_to_take_off(&grpc.headers));

        // Said in any other way, it is still brought to that one form.
        for said in [
            &[("te", "Trailers")][..],
            &[("te", "trailers, gzip")],
            &[("te", "trailers"), ("te", "trailers")],
            &[("te", "trailers"), ("connection", "te")],
            &[("te", "trailers"), ("keep-alive", "timeout=5")],
        ] {
            let mut fields = vec![("host", "shop.example.com")];
            fields.extend_from_slice(said);
            let mut request = head("/cart", &fields);
            assert!(hop_by_hop_to_take_off(&request.headers), "{said:?}");
            assert_eq!(decide_on("web", &mut request, 0).as_deref(), Ok("cart"));
            let te: Vec<_> = request.headers.get_all("te").iter().collect();
            assert_eq!(te, ["trailers"], "{said:?}");
            assert!(!request.headers.contains_key("connection"), "{said:?}");
            assert!(!request.headers.contains_key("keep-alive"), "{said:?}");
        }

        // And a `TE` that does not accept trailers goes, a weighted `trailers` among them:
        // the keyword takes no weight.
        for te in ["gzip", "trailers;q=1"] {
            let mut request = head("/cart", &[("host", "shop.example.com"), ("te", te)]);
            assert!(hop_by_hop_to_take_off(&request.headers), "{te}");
            assert_eq!(decide_on("web", &mut request, 0).as_deref(), Ok("cart"));
            assert!(!request.headers.contains_key("te"), "{te}");
        }
    }

    /// Whether the pass over the headers finds hop-by-hop headers that need work.
    fn hop_by_hop_to_take_off(headers: &HeaderMap) -> bool {
        survey(headers).hop_by_hop
    }

    #[test]
    fn what_the_request_says_about_its_connection_stays_behind() {
        let mut request = head(
            "/cart",
            &[
                ("host", "shop.example.com"),
                ("connection", "keep-alive, x-hop"),
                ("keep-alive", "timeout=5"),
                ("x-hop", "1"),
                ("te", "trailers, gzip"),
                ("accept", "*/*"),
            ],
        );
        assert_eq!(decide_on("web", &mut request, 0).as_deref(), Ok("cart"));
        let mut names: Vec<&str> = request.headers.keys().map(|name| name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "accept",
                "host",
                "te",
                "via",
                "x-forwarded-for",
                "x-forwarded-host",
                "x-forwarded-proto",
                "x-gateway"
            ]
        );
        assert_eq!(request.headers.get("te").unwrap(), "trailers");
    }

    #[test]
    fn a_connection_header_that_would_take_the_host_away_is_rejected() {
        let fields = [("host", "shop.example.com"), ("connection", "close, host")];
        assert_eq!(
            upstream_for("/cart", &fields),
            Err(Rejection::Connection(ConnectionError::Protected))
        );
        let fields = [("host", "shop.example.com"), ("connection", "x y")];
        assert_eq!(
            upstream_for("/cart", &fields),
            Err(Rejection::Connection(ConnectionError::Malformed))
        );
    }

    #[test]
    fn a_rule_with_nowhere_to_go_is_rejected() {
        let upstream = upstream_for("/closed", &[("host", "shop.example.com")]);
        assert_eq!(upstream, Err(Rejection::NoBackend));
    }

    #[test]
    fn a_rule_that_looks_at_the_host_header_sees_the_host_that_is_routed_on() {
        // The target names one host and the `Host` field another: the target's counts
        // (RFC 9112 §3.2.2), for every predicate, not only for the hostname.
        let mut spoofed = head(
            "http://shop.example.com/tenant",
            &[("host", "tenant.example.net")],
        );
        assert_eq!(decide_on("web", &mut spoofed, 0).as_deref(), Ok("fallback"));
        assert_eq!(spoofed.headers.get(HOST).unwrap(), "shop.example.com");

        // The other way round, the rule is for the request, whatever its `Host` field says.
        let mut tenant = head(
            "http://tenant.example.net/tenant",
            &[("host", "shop.example.com")],
        );
        assert_eq!(decide_on("web", &mut tenant, 0).as_deref(), Ok("search"));
        assert_eq!(tenant.headers.get(HOST).unwrap(), "tenant.example.net");

        // HTTP/2 has `:authority` and no `Host` field at all.
        let mut h2 = head("http://tenant.example.net/tenant", &[]);
        h2.version = http::Version::HTTP_2;
        assert_eq!(decide_on("web", &mut h2, 0).as_deref(), Ok("search"));

        // Without a host in the target, the `Host` field is the host.
        let mut origin_form = head("/tenant", &[("host", "tenant.example.net")]);
        assert_eq!(
            decide_on("web", &mut origin_form, 0).as_deref(),
            Ok("search")
        );
        let mut origin_form = head("/tenant", &[("host", "shop.example.com")]);
        assert_eq!(
            decide_on("web", &mut origin_form, 0).as_deref(),
            Ok("fallback")
        );
    }

    #[test]
    fn a_rejected_request_keeps_its_target_and_the_headers_nothing_was_matched_on() {
        let mut head = head(
            "http://shop.example.com/./closed",
            &[
                ("host", "other.example.org"),
                ("connection", "x-hop"),
                ("x-hop", "1"),
                ("x-debug", "1"),
            ],
        );
        assert_eq!(decide_on("web", &mut head, 0), Err(Rejection::NoBackend));
        assert_eq!(head.uri, "http://shop.example.com/./closed");
        assert_eq!(head.headers.get("x-hop").unwrap(), "1");
        assert_eq!(head.headers.get("x-debug").unwrap(), "1");
        // The host is settled before anything is matched, so it is settled here too.
        assert_eq!(head.headers.get(HOST).unwrap(), "shop.example.com");
    }

    #[test]
    fn every_rejection_has_its_status() {
        assert_eq!(Rejection::Host(HostError::Missing).status(), 400);
        assert_eq!(Rejection::Path(NormaliseError::Backslash).status(), 400);
        assert_eq!(
            Rejection::Connection(ConnectionError::Malformed).status(),
            400
        );
        assert_eq!(Rejection::Target.status(), 400);
        assert_eq!(Rejection::NoRoute.status(), 404);
        assert_eq!(Rejection::NoBackend.status(), 500);
        assert_eq!(Rejection::InvalidBackend.status(), 500);
    }

    /// An invalid backend's share of a rule's requests is refused, the others going to
    /// the rule's upstreams as ever, in proportion to the weights.
    #[test]
    fn an_invalid_backends_share_is_refused() {
        let config: Config = serde_saphyr::from_str(
            r#"
listeners: { web: { address: "127.0.0.1:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate } }
routes:
  - name: half
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: up, weight: 1 }, { invalid: "Service shop/gone does not exist", weight: 1 }] }
upstreams:
  up: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000"] } }
"#,
        )
        .unwrap();
        let compiled = compile(&config).unwrap();
        let listener = &compiled.listeners()[0];
        let decided = |random: u64| {
            let mut head = head("/cart", &[("host", "shop.example.com")]);
            decide(
                &compiled,
                listener,
                &mut head,
                &peer(),
                &mut || random,
                None,
            )
            .map(|decision| {
                let forward = forwarding(decision);
                compiled.upstream(forward.upstream).unwrap().name.clone()
            })
        };
        assert_eq!(decided(0).as_deref(), Ok("up"));
        assert_eq!(decided(1), Err(Rejection::InvalidBackend));
        assert_eq!(decided(2).as_deref(), Ok("up"));
    }

    /// Targets the `http` crate takes, with paths that often need normalising.
    fn target() -> impl Strategy<Value = Uri> {
        let piece = prop_oneof![
            4 => "[a-zA-Z0-9]{1,3}",
            4 => Just("/".to_owned()),
            2 => Just(".".to_owned()),
            2 => Just("..".to_owned()),
            1 => "%[0-7][0-9a-fA-F]",
            1 => "[!-~]",
        ];
        let path = prop::collection::vec(piece, 0..10).prop_map(|pieces| pieces.concat());
        let origin = prop_oneof![Just(""), Just("http://shop.example.com")];
        let query = prop_oneof![Just(""), Just("?"), Just("?a=/../%2f&b")];
        (origin, path, query).prop_filter_map("not a target", |(origin, path, query)| {
            Uri::try_from(format!("{origin}/{path}{query}")).ok()
        })
    }

    proptest! {
        /// The path that is forwarded is the normal form of the one that came — under `/v1`,
        /// the `shop` route's rule rewrites that to `/api` — and nothing else about the
        /// target changes: rewriting never fails on what normalising yields.
        #[test]
        fn whatever_is_forwarded_has_the_normal_path_and_the_rest_as_it_came(target in target()) {
            let mut head = head("/", &[("host", "shop.example.com")]);
            head.uri = target.clone();
            // No rule of the shop's keeps an encoded slash: a path with one is refused by the
            // pass that keeps it, or else by the rule it is routed to (03 §11).
            let normal = match normalise_path(target.path()) {
                Err(NormaliseError::EncodedSlash) => Err(
                    normalise_path_with(target.path(), EncodedSlash::Keep)
                        .err()
                        .unwrap_or(NormaliseError::EncodedSlash),
                ),
                normal => normal,
            };
            match (decide_on("web", &mut head, 0), normal) {
                (Ok(_), Ok(normal)) => {
                    let forwarded = match normal.strip_prefix("/v1") {
                        Some(rest) if rest.is_empty() || rest.starts_with('/') => {
                            format!("/api{rest}")
                        }
                        _ => normal.into_owned(),
                    };
                    prop_assert_eq!(head.uri.path(), forwarded);
                    prop_assert_eq!(head.uri.query(), target.query());
                    prop_assert_eq!(head.uri.scheme(), target.scheme());
                    prop_assert_eq!(head.uri.authority(), target.authority());
                }
                (Err(Rejection::Path(theirs)), Err(ours)) => prop_assert_eq!(theirs, ours),
                (decided, normal) => prop_assert!(false, "{target}: {decided:?}, {normal:?}"),
            }
        }
    }

    /// A request's head as our own server reads it — the bytes, where each field line lies
    /// in them — and the header map an engine's server would make of the same bytes; `None`
    /// for bytes that neither would take.
    fn both_heads(sent: &[u8]) -> Option<(Parts, RawHead)> {
        let mut room = [httparse::EMPTY_HEADER; 32];
        let mut request = httparse::Request::new(&mut room);
        if !matches!(request.parse(sent), Ok(httparse::Status::Complete(_))) {
            return None;
        }
        let method = Method::from_bytes(request.method?.as_bytes()).ok()?;
        let uri: http::Uri = request.path?.parse().ok()?;
        let mut map = HeaderMap::new();
        for field in request.headers.iter() {
            map.append(
                http::HeaderName::from_bytes(field.name.as_bytes()).ok()?,
                HeaderValue::from_bytes(field.value).ok()?,
            );
        }
        let lines = crate::fields::FieldLines::new(sent, request.headers).ok()?;
        let (mut parts, ()) = Request::new(()).into_parts();
        parts.method = method.clone();
        parts.uri = uri.clone();
        parts.headers = map;
        let raw = RawHead::new(
            method,
            uri,
            http::Version::HTTP_11,
            bytes::Bytes::copy_from_slice(sent),
            lines,
        );
        Some((parts, raw))
    }

    /// Names in any case, among them every one the core does something with, and values
    /// that make them mean something: hosts that route, cookies in pieces, `Connection`
    /// naming other fields, `TE` with and without trailers.
    fn raw_field() -> impl Strategy<Value = (&'static str, &'static str)> {
        (
            prop::sample::select(vec![
                "host",
                "Host",
                "cookie",
                "Cookie",
                "connection",
                "Connection",
                "te",
                "TE",
                "keep-alive",
                "x-hop",
                "X-Hop",
                "x-debug",
                "X-Debug",
                "x-gateway",
                "upgrade",
                "proxy-connection",
                "accept",
                "content-length",
                "Transfer-Encoding",
                "Trailer",
                "authorization",
                "Expect",
                "x-forwarded-for",
                "X-Forwarded-Proto",
                "x-forwarded-host",
                "X-Forwarded-Port",
                "forwarded",
                "X-Real-IP",
                "Via",
                "x_forwarded_for",
            ]),
            prop::sample::select(vec![
                "5",
                "chunked",
                "x-sum, x-hop",
                "NTLM TlRMTVNTUAABAAAA",
                "Bearer abc",
                "100-continue",
                "shop.example.com",
                "tenant.example.net",
                "other.example.org",
                "a=1",
                "b=2",
                "a=1; b=2",
                "keep-alive",
                "x-hop",
                "close",
                "te",
                "trailers",
                "gzip",
                "trailers, gzip",
                "1",
                "x-hop, keep-alive",
                "x-debug",
                "host",
                "x hop",
                "10.1.0.5",
                "1.2.3.4, 198.51.100.9",
                "198.51.100.9, unknown",
                "https",
                "for=1.2.3.4",
                "1.1 cdn",
            ]),
        )
    }

    fn every_name() -> Vec<http::HeaderName> {
        [
            "host",
            "cookie",
            "connection",
            "te",
            "keep-alive",
            "x-hop",
            "x-debug",
            "x-gateway",
            "upgrade",
            "proxy-connection",
            "accept",
            "trailer",
            "authorization",
            "expect",
            "content-length",
            "transfer-encoding",
            "x-forwarded-for",
            "x-forwarded-proto",
            "x-forwarded-host",
            "x-forwarded-port",
            "forwarded",
            "x-real-ip",
            "via",
            "x_forwarded_for",
        ]
        .into_iter()
        .map(http::HeaderName::from_static)
        .collect()
    }

    proptest! {
        /// A raw head is decided on as the header map of the same bytes is: the same rule
        /// or the same refusal, the same target, and every field the same after.
        #[test]
        fn a_raw_head_is_decided_on_as_its_header_map_is(
            target in prop::sample::select(vec![
                "/cart/items", "/account", "/tenant/x", "/search?q=a%20b", "/pages/./a/../b",
                "/status", "/closed", "http://shop.example.com/cart",
                "http://tenant.example.net/tenant/y", "http://Shop.Example.com:80/account",
                "/v1/./users?page=2", "http://shop.example.com/v1",
            ]),
            // Most requests name a host that routes, so that what is done after routing is
            // reached; the rest may name any, or none.
            host in prop::sample::select(vec![
                Some("shop.example.com"), Some("tenant.example.net"), Some("shop.example.com"),
                None,
            ]),
            fields in prop::collection::vec(raw_field(), 0..8),
            listener in prop::sample::select(vec!["web", "web", "admin"]),
            random in 0..10u64,
            from_proxy in any::<bool>(),
        ) {
            let client = if from_proxy { load_balancer() } else { peer() };
            let mut sent = format!("GET {target} HTTP/1.1\r\n").into_bytes();
            if let Some(host) = host {
                sent.extend_from_slice(format!("Host: {host}\r\n").as_bytes());
            }
            for (name, value) in &fields {
                sent.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
            }
            sent.extend_from_slice(b"\r\n");
            let (mut map, mut raw) = both_heads(&sent).unwrap();
            // What is read before anything is decided, for how the body goes and what may
            // not travel on.
            let nominated = crate::hop_by_hop::nominated(&map.headers);
            prop_assert_eq!(&crate::hop_by_hop::nominated(&raw), &nominated);
            prop_assert_eq!(
                crate::hop_by_hop::is_chunked_request(&raw),
                crate::hop_by_hop::is_chunked_request(&map.headers)
            );
            let by_map = decide_from(&client, listener, &mut map, random);
            let by_raw = decide_from(&client, listener, &mut raw, random);
            prop_assert_eq!(&by_raw, &by_map);
            prop_assert_eq!(raw.uri(), map.uri());
            // And what the rest of the way does to a head that is going.
            if by_map.is_ok() {
                use crate::head::Forwarded;
                use crate::upstream::auth::carries_credentials;
                prop_assert_eq!(carries_credentials(&raw), carries_credentials(&map.headers));
                if carries_credentials(&raw) {
                    prop_assert_eq!(raw.close_connection(), map.close_connection());
                }
                // The note of `TE` the writer reads in place of the field is the field.
                use crate::upstream::h1::codec::OutgoingFields;
                let te = Fields::values(&map.headers, &http::header::TE).next().is_some();
                prop_assert_eq!(raw.says_te(), te);
            }
            let edited = raw.fields();
            for name in every_name() {
                let from_raw: Vec<&[u8]> = edited.values(&name).collect();
                let from_map: Vec<&[u8]> = Fields::values(&map.headers, &name).collect();
                prop_assert_eq!(from_raw, from_map, "{}", name);
            }

            // A map with what the core adds kept beside it, as our HTTP/2 and HTTP/3 servers'
            // heads are, is decided on as the map is, field for field.
            {
                use crate::head::Forwarded;
                use crate::map_head::MapHead;
                use crate::upstream::auth::carries_credentials;
                use crate::upstream::h1::codec::OutgoingFields;
                let (parts, _) = both_heads(&sent).unwrap();
                let mut beside = MapHead::new(parts);
                let by_beside = decide_from(&client, listener, &mut beside, random);
                prop_assert_eq!(&by_beside, &by_map);
                prop_assert_eq!(beside.uri(), map.uri());
                if by_map.is_ok() && carries_credentials(beside.outgoing()) {
                    prop_assert_eq!(beside.close_connection(), Ok(()));
                }
                if by_map.is_ok() {
                    let te = Fields::values(&map.headers, &http::header::TE).next().is_some();
                    prop_assert_eq!(beside.says_te(), te);
                }
                let fields = beside.fields();
                for name in every_name() {
                    let from_beside: Vec<&[u8]> = fields.values(&name).collect();
                    let from_map: Vec<&[u8]> = Fields::values(&map.headers, &name).collect();
                    prop_assert_eq!(from_beside, from_map, "{}", name);
                }
                prop_assert_eq!(beside.to_map(), map.headers.clone());
                // What is written of it is what is written of the map, in whatever order.
                let lines = |written: Vec<u8>| {
                    let mut lines: Vec<Vec<u8>> = written
                        .split(|&byte| byte == b'\n')
                        .map(<[u8]>::to_vec)
                        .collect();
                    lines.sort();
                    lines
                };
                let mut from_beside = Vec::new();
                beside.outgoing().write_fields(&mut from_beside);
                let mut from_map = Vec::new();
                map.headers.write_fields(&mut from_map);
                prop_assert_eq!(beside.outgoing().written_len(), from_beside.len());
                prop_assert_eq!(lines(from_beside), lines(from_map));
            }

            // Made into `http`'s parts, for a client that takes those, it is the map.
            {
                use crate::head::Forwarded;
                let decided = {
                    let (_, mut fresh) = both_heads(&sent).unwrap();
                    let _ = decide_from(&client, listener, &mut fresh, random);
                    if by_map.is_ok() && crate::upstream::auth::carries_credentials(&fresh) {
                        let _ = fresh.close_connection();
                    }
                    fresh.into_parts()
                };
                for name in every_name() {
                    let from_parts: Vec<&[u8]> = Fields::values(&decided.headers, &name).collect();
                    let from_map: Vec<&[u8]> = Fields::values(&map.headers, &name).collect();
                    prop_assert_eq!(from_parts, from_map, "{}", name);
                }
                prop_assert_eq!(&decided.uri, &map.uri);
                prop_assert_eq!(&decided.method, &map.method);
            }

            // Written out as it will be, and read again, it is still the same.
            let written = written(&raw);
            let mut room = [httparse::EMPTY_HEADER; 64];
            let mut again = httparse::Request::new(&mut room);
            prop_assert!(matches!(again.parse(&written), Ok(httparse::Status::Complete(_))));
            for name in every_name() {
                let read: Vec<&[u8]> = again
                    .headers
                    .iter()
                    .filter(|field| field.name.eq_ignore_ascii_case(name.as_str()))
                    .map(|field| field.value)
                    .collect();
                let from_map: Vec<&[u8]> = Fields::values(&map.headers, &name).collect();
                prop_assert_eq!(read, from_map, "{}", name);
            }

            // And as the upstream's head, both ways: the same request, framed by what the
            // writer says and nothing the client said, in as many bytes as it said it would
            // take.
            if by_map.is_ok() {
                use crate::upstream::h1::codec::{Sending, head_len, write_head};
                let limits = crate::upstream::h1::H1Limits::default();
                let sending = Sending::Length(3);
                let mut by_map_head = Vec::new();
                let map_len = head_len(map.method(), map.uri(), &map.headers, sending);
                write_head(&mut by_map_head, map.method(), map.uri(), &map.headers, sending, map_len, &limits)
                    .map_err(|error| TestCaseError::fail(error.to_string()))?;
                let mut by_raw_head = Vec::new();
                let raw_len = head_len(raw.method(), raw.uri(), &raw, sending);
                write_head(&mut by_raw_head, raw.method(), raw.uri(), &raw, sending, raw_len, &limits)
                    .map_err(|error| TestCaseError::fail(error.to_string()))?;
                prop_assert_eq!(by_raw_head.len(), raw_len);
                prop_assert_eq!(by_map_head.len(), map_len);
                let read = |head: &[u8]| -> Vec<(String, Vec<u8>)> {
                    let mut room = [httparse::EMPTY_HEADER; 64];
                    let mut request = httparse::Request::new(&mut room);
                    assert!(request.parse(head).unwrap().is_complete());
                    let mut fields: Vec<(String, Vec<u8>)> = request
                        .headers
                        .iter()
                        .map(|field| (field.name.to_ascii_lowercase(), field.value.to_vec()))
                        .collect();
                    // Order matters within a name only.
                    fields.sort_by(|one, other| one.0.cmp(&other.0));
                    fields
                };
                let (from_map, from_raw) = (read(&by_map_head), read(&by_raw_head));
                prop_assert_eq!(&from_raw, &from_map);
                let framing: Vec<_> = from_raw
                    .iter()
                    .filter(|(name, _)| name == "content-length" || name == "transfer-encoding")
                    .collect();
                prop_assert_eq!(framing, [&("content-length".to_owned(), b"3".to_vec())]);
                let line = |head: &[u8]| head.split(|&byte| byte == b'\n').next().map(<[u8]>::to_vec);
                prop_assert_eq!(line(&by_raw_head), line(&by_map_head));
            }
        }
    }

    /// The head of a request line and a raw head's pieces: its kept lines copied, the
    /// fields added written out.
    fn written(raw: &RawHead) -> Vec<u8> {
        let mut out = b"GET / HTTP/1.1\r\n".to_vec();
        for piece in raw.pieces(&[]) {
            match piece {
                crate::fields::Piece::Copy(span) => out.extend_from_slice(&raw.bytes()[span]),
                crate::fields::Piece::Field(name, value) => {
                    out.extend_from_slice(name.as_str().as_bytes());
                    out.extend_from_slice(b": ");
                    out.extend_from_slice(value.as_bytes());
                    out.extend_from_slice(b"\r\n");
                }
            }
        }
        out.extend_from_slice(b"\r\n");
        out
    }

    /// A raw head carrying credentials that bind a connection is sent on saying so: its
    /// upstream connection is closed after it, as a map head's is.
    #[test]
    fn a_raw_head_with_credentials_closes_its_upstream_connection() {
        use crate::head::Forwarded;
        use crate::upstream::auth::carries_credentials;
        use crate::upstream::h1::codec::{Sending, head_len, write_head};
        let sent = b"GET /account HTTP/1.1\r\nHost: shop.example.com\r\nAuthorization: NTLM TlRMTVNTUAABAAAA\r\nAccept: */*\r\n\r\n";
        let (_, mut raw) = both_heads(sent).unwrap();
        assert_eq!(decide_on("web", &mut raw, 0).as_deref(), Ok("fallback"));
        assert!(carries_credentials(&raw));
        assert_eq!(raw.close_connection(), Ok(()));
        let close: Vec<&[u8]> = Fields::values(&raw, &http::header::CONNECTION).collect();
        assert_eq!(close, [b"close".as_slice()]);
        let mut out = Vec::new();
        let len = head_len(raw.method(), raw.uri(), &raw, Sending::None);
        write_head(
            &mut out,
            raw.method(),
            raw.uri(),
            &raw,
            Sending::None,
            len,
            &crate::upstream::h1::H1Limits::default(),
        )
        .unwrap();
        let written = String::from_utf8(out).unwrap();
        assert!(written.contains("\r\nconnection: close\r\n"), "{written}");
        assert!(
            written.contains("\r\nAuthorization: NTLM TlRMTVNTUAABAAAA\r\n"),
            "{written}"
        );
    }

    /// A raw head that goes on saying `TE: trailers` names `TE` in the `Connection` its
    /// upstream gets (RFC 9112 §7.4), alone or after the gateway's own `close`, written
    /// to the length paid for — whether the core left the client's field as it was or put it
    /// back after taking the hop-by-hop fields off.
    #[test]
    fn a_raw_head_that_says_te_names_it_in_its_upstreams_connection() {
        use crate::head::Forwarded;
        use crate::upstream::h1::codec::{Sending, head_len, write_head};
        let cases: [(&[u8], &str); 3] = [
            (
                b"GET /a HTTP/1.1\r\nHost: shop.example.com\r\nTE: trailers\r\n\r\n",
                "\r\nconnection: te\r\n",
            ),
            (
                b"GET /a HTTP/1.1\r\nHost: shop.example.com\r\nConnection: TE\r\nTE: gzip, trailers\r\n\r\n",
                "\r\nconnection: te\r\n",
            ),
            (
                b"GET /a HTTP/1.1\r\nHost: shop.example.com\r\nTE: trailers\r\nAuthorization: NTLM TlRMTVNTUAABAAAA\r\n\r\n",
                "\r\nconnection: close, te\r\n",
            ),
        ];
        for (sent, said) in cases {
            let (_, mut raw) = both_heads(sent).unwrap();
            assert_eq!(decide_on("web", &mut raw, 0).as_deref(), Ok("fallback"));
            if crate::upstream::auth::carries_credentials(&raw) {
                assert_eq!(raw.close_connection(), Ok(()));
            }
            let mut out = Vec::new();
            let len = head_len(raw.method(), raw.uri(), &raw, Sending::None);
            write_head(
                &mut out,
                raw.method(),
                raw.uri(),
                &raw,
                Sending::None,
                len,
                &crate::upstream::h1::H1Limits::default(),
            )
            .unwrap();
            assert_eq!(len, out.len());
            let written = String::from_utf8(out).unwrap();
            assert!(written.contains(said), "{written}");
            assert_eq!(
                written.to_ascii_lowercase().matches("connection").count(),
                1,
                "{written}"
            );
        }
    }

    /// What the core does not change is left as it came: a head whose `Host` already says
    /// what its target names, with nothing else to do but tell the upstream of the client,
    /// is copied whole, and what it is told follows.
    #[test]
    fn a_raw_head_the_core_leaves_alone_is_copied_whole() {
        let sent = b"GET http://shop.example.com/account HTTP/1.1\r\nHost: shop.example.com\r\nCookie: a=1; b=2\r\nAccept: */*\r\n\r\n";
        let (_, mut raw) = both_heads(sent).unwrap();
        assert_eq!(decide_on("web", &mut raw, 0).as_deref(), Ok("search"));
        let pieces: Vec<_> = raw.pieces(&[]).collect();
        let section = b"GET http://shop.example.com/account HTTP/1.1\r\n".len()..sent.len() - 2;
        assert_eq!(pieces.first(), Some(&crate::fields::Piece::Copy(section)));
        let added: Vec<(&str, &[u8])> = pieces[1..]
            .iter()
            .map(|piece| match piece {
                crate::fields::Piece::Field(name, value) => (name.as_str(), value.as_bytes()),
                crate::fields::Piece::Copy(span) => panic!("a second run {span:?}"),
            })
            .collect();
        assert_eq!(
            added,
            [
                ("x-forwarded-for", b"203.0.113.7".as_slice()),
                ("x-forwarded-proto", b"http"),
                ("x-forwarded-host", b"shop.example.com"),
                ("via", b"1.1 edgerush"),
            ]
        );
    }

    /// A moment in 2027, in seconds since the epoch.
    const NOW: u64 = 1_800_000_000;

    /// A config of rules under auth: `/orders` under the issuer `idp`'s tokens, its key set
    /// `jwks`, its token taken off and its mirror placed before a header change; `/keep`
    /// forwarding the token; `/cold` under an issuer whose keys are not known; `/broken`
    /// under auth that cannot be served; `/old` redirecting to https; `/moved` redirecting
    /// elsewhere on the same scheme; `/open` asking nothing.
    fn under_auth(jwks: &str) -> (Compiled, JwtKeys) {
        let yaml = format!(
            r#"
listeners:
  web: {{ address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
  secure: {{ address: "[::]:8443", protocol: https, proxy_protocol: off, tls: {{ certificates: [secure], without_sni: secure }}, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: api
    listeners: [web, secure]
    hostnames: [{{ name: api.example.com, falls_through: false }}]
    rules:
      - matches: [{{ path: {{ prefix: /orders }} }}]
        auth: {{ jwt: {{ issuers: [idp] }} }}
        filters:
          - {{ type: request_mirror, upstream: copies, fraction: {{ numerator: 1, denominator: 1 }} }}
          - {{ type: request_header_modifier, set: [{{ name: x-changed, value: "1" }}] }}
        forward: {{ backends: [{{ upstream: orders, weight: 1 }}] }}
      - matches: [{{ path: {{ prefix: /keep }} }}]
        auth: {{ jwt: {{ issuers: [idp], forward_token: true }} }}
        forward: {{ backends: [{{ upstream: orders, weight: 1 }}] }}
      - matches: [{{ path: {{ prefix: /backend }} }}]
        auth: {{ jwt: {{ issuers: [idp] }} }}
        filters:
          - {{ type: request_header_modifier, set: [{{ name: Authorization, value: "Basic b3JkZXJz" }}] }}
        forward: {{ backends: [{{ upstream: orders, weight: 1 }}] }}
      - matches: [{{ path: {{ prefix: /cold }} }}]
        auth: {{ jwt: {{ issuers: [cold] }} }}
        forward: {{ backends: [{{ upstream: orders, weight: 1 }}] }}
      - matches: [{{ path: {{ prefix: /broken }} }}]
        auth: {{ invalid: "AuthPolicy api/orders: no host allowed" }}
        forward: {{ backends: [{{ upstream: orders, weight: 1 }}] }}
      - matches: [{{ path: {{ prefix: /old }} }}]
        auth: {{ jwt: {{ issuers: [idp] }} }}
        redirect: {{ status: 301, scheme: https, query: keep }}
      - matches: [{{ path: {{ prefix: /moved }} }}]
        auth: {{ jwt: {{ issuers: [idp] }} }}
        redirect: {{ status: 301, path: {{ replace_full: /orders }}, query: keep }}
      - matches: [{{ path: {{ prefix: /open }} }}]
        forward: {{ backends: [{{ upstream: orders, weight: 1 }}] }}
      - matches: [{{ path: {{ prefix: /curveless }} }}]
        auth: {{ jwt: {{ issuers: [idp, curveless] }} }}
        forward: {{ backends: [{{ upstream: orders, weight: 1 }}] }}
      - matches: [{{ path: {{ prefix: /only-curveless }} }}]
        auth: {{ jwt: {{ issuers: [curveless] }} }}
        forward: {{ backends: [{{ upstream: orders, weight: 1 }}] }}
upstreams:
  orders: {{ load_balancer: p2c, endpoints: {{ listed: ["127.0.0.1:9000"] }} }}
  copies: {{ load_balancer: p2c, endpoints: {{ listed: ["127.0.0.1:9001"] }} }}
issuers:
  idp: {{ issuer: "https://idp.example.com/", audiences: [orders], keys: {{ jwks: '{jwks}' }} }}
  cold: {{ issuer: "https://cold.example.com/", keys: unknown }}
  curveless: {{ issuer: "https://curveless.example.com/", keys: {{ jwks: '{{"keys":[{{"kty":"EC","crv":"P-256","x":"{OFF}","y":"{OFF}"}}]}}' }} }}
"#
        );
        let compiled = compile(&shop_config(&yaml)).unwrap();
        let (keys, refused) = JwtKeys::of(compiled.issuers().iter().map(|issuer| &**issuer));
        // A point the key set takes and BoringSSL does not: not on its curve.
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].issuer, "https://curveless.example.com/");
        (compiled, keys)
    }

    /// Claims of `idp`'s for the audience `orders`, expiring an hour after `NOW`.
    fn claims() -> String {
        format!(
            r#"{{"iss":"https://idp.example.com/","aud":"orders","exp":{}}}"#,
            NOW + 3_600
        )
    }

    /// 32 octets of 1, in base64url: a point of them is on no curve.
    const OFF: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

    /// `head` decided on `listener` of `under`, at `NOW`.
    fn decided_under<'a>(
        under: &'a (Compiled, JwtKeys),
        listener: &str,
        head: &mut Parts,
    ) -> Result<Decision<'a>, Rejection> {
        let (compiled, keys) = under;
        let listener = compiled
            .listeners()
            .iter()
            .find(|l| l.name == listener)
            .unwrap();
        super::decide(
            compiled,
            keys,
            listener,
            head,
            &peer(),
            &mut || 0,
            &mut || NOW,
            None,
        )
    }

    /// A token of a trusted issuer's lets its request through, and is taken off it, from
    /// the copy for its mirror too; a rule that forwards it keeps it; a rule's own change
    /// may set the field afresh for its backend.
    #[test]
    fn a_good_token_passes_and_is_taken_off_unless_forwarded() {
        let issuing = crate::jwt::testing::Issuing::new("k1");
        let under = under_auth(&issuing.jwks());
        let bearer = format!("Bearer {}", issuing.token(&claims()));
        let mut head = head(
            "/orders/7",
            &[
                ("host", "api.example.com"),
                ("authorization", &bearer),
                ("x-other", "kept"),
            ],
        );
        let forward = forwarding(decided_under(&under, "web", &mut head).unwrap());
        assert!(head.headers.get(AUTHORIZATION).is_none());
        assert_eq!(head.headers["x-other"], "kept");
        let copied = forward.mirrors[0]
            .own
            .as_ref()
            .expect("a copy before the change");
        assert!(copied.fields.get(AUTHORIZATION).is_none());
        assert!(copied.fields.get("x-changed").is_none());

        let mut kept = head_with("/keep", &bearer);
        assert!(decided_under(&under, "web", &mut kept).is_ok());
        assert_eq!(kept.headers[AUTHORIZATION], bearer.as_str());

        let mut own = head_with("/backend", &bearer);
        assert!(decided_under(&under, "web", &mut own).is_ok());
        assert_eq!(own.headers[AUTHORIZATION], "Basic b3JkZXJz");
    }

    fn head_with(path: &str, authorization: &str) -> Parts {
        head(
            path,
            &[
                ("host", "api.example.com"),
                ("authorization", authorization),
            ],
        )
    }

    /// Each fault of a token is a rejection of its own, answered as the refusal says; the
    /// request is left as it came.
    #[test]
    fn a_token_refused_is_answered_by_its_reason() {
        let issuing = crate::jwt::testing::Issuing::new("k1");
        let under = under_auth(&issuing.jwks());
        let other = crate::jwt::testing::Issuing::new("k1");
        let refused = |authorization: &[&str]| {
            let fields: Vec<(&str, &str)> = [("host", "api.example.com")]
                .into_iter()
                .chain(authorization.iter().map(|value| ("authorization", *value)))
                .collect();
            let mut head = head("/orders/7", &fields);
            decided_under(&under, "web", &mut head).map(|_| ())
        };
        let expired = format!(
            r#"{{"iss":"https://idp.example.com/","aud":"orders","exp":{}}}"#,
            NOW - 60
        );
        let elsewhere = format!(
            r#"{{"iss":"https://idp.example.com/","aud":"mail","exp":{}}}"#,
            NOW + 60
        );
        let cases = [
            (vec![], Refusal::Missing, StatusCode::UNAUTHORIZED),
            (
                vec!["Basic dXNlcjpwYXNz"],
                Refusal::Missing,
                StatusCode::UNAUTHORIZED,
            ),
            (
                vec!["Bearer a.b.c", "Bearer a.b.c"],
                Refusal::Repeated,
                StatusCode::UNAUTHORIZED,
            ),
            (
                vec!["Bearer a.b"],
                Refusal::Malformed,
                StatusCode::UNAUTHORIZED,
            ),
        ];
        for (fields, refusal, status) in cases {
            let rejected = refused(&fields).unwrap_err();
            assert_eq!(rejected, Rejection::Auth(refusal), "{fields:?}");
            assert_eq!(rejected.status(), status);
        }
        let signed = |issuing: &crate::jwt::testing::Issuing, claims: &str| {
            format!("Bearer {}", issuing.token(claims))
        };
        assert_eq!(
            refused(&[&signed(&other, &claims())]),
            Err(Rejection::Auth(Refusal::Signature))
        );
        assert_eq!(
            refused(&[&signed(&issuing, &expired)]),
            Err(Rejection::Auth(Refusal::Expired))
        );
        let wrong_audience = refused(&[&signed(&issuing, &elsewhere)]).unwrap_err();
        assert_eq!(wrong_audience, Rejection::Auth(Refusal::Audience));
        assert_eq!(wrong_audience.status(), StatusCode::FORBIDDEN);
        assert_eq!(wrong_audience.reason(), "auth_audience");
    }

    /// Rules that say which clients may reach them: `/office` and its like of the office's
    /// addresses, each doing something else for whoever comes; `/open`, of all but one
    /// address; and `/broken`, whose access cannot be served.
    const GUARDED: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [10.0.0.0/8], trusted_only_headers: ["X-Forwarded-*"] }, request_id: generate }
routes:
  - name: api
    listeners: [web]
    hostnames: [{ name: api.example.com, falls_through: false }]
    rules:
      - matches: [{ path: { prefix: /office } }]
        access: { allow: office, deny: [bad] }
        forward: { backends: [{ upstream: up, weight: 1 }] }
      - matches: [{ path: { prefix: /secure } }]
        access: { allow: office }
        redirect: { scheme: https, status: 301, query: keep }
      - matches: [{ path: { prefix: /pages } }]
        access: { allow: office }
        cors: any
        forward: { backends: [{ upstream: up, weight: 1 }] }
      - matches: [{ path: { prefix: /signed } }]
        access: { allow: office }
        auth: { invalid: never asked }
        forward: { backends: [{ upstream: up, weight: 1 }] }
      - matches: [{ path: { prefix: /open } }]
        access: { deny: [bad] }
        forward: { backends: [{ upstream: up, weight: 1 }] }
      - matches: [{ path: { prefix: /broken } }]
        access: { invalid: "AccessPolicy api/office: no room in its status" }
        forward: { backends: [{ upstream: up, weight: 1 }] }
address_lists:
  office: [203.0.113.0/24, "2001:db8:1::/48"]
  bad: [203.0.113.66/32]
cors: { any: { allow_origins: ["*"], allow_credentials: false, max_age_s: 5 } }
upstreams: { up: { load_balancer: p2c, endpoints: { listed: [] } } }
"#;

    /// What becomes of a request to `path` from `peer`, with `fields` besides its host.
    fn guarded(
        peer: &str,
        method: Method,
        path: &str,
        fields: &[(&str, &str)],
    ) -> Result<(), Rejection> {
        let compiled = compile(&shop_config(GUARDED)).unwrap();
        let mut request = head(path, &[("host", "api.example.com")]);
        request.method = method;
        for (name, value) in fields {
            let name = HeaderName::from_bytes(name.as_bytes()).unwrap();
            request.headers.append(name, value.parse().unwrap());
        }
        let client = Client::new(peer.parse().unwrap());
        let listener = compiled
            .listeners()
            .iter()
            .find(|l| l.name == "web")
            .unwrap();
        decide(&compiled, listener, &mut request, &client, &mut || 0, None).map(|_| ())
    }

    /// A client is let through by its address or answered 403, IPv4 over a dual-stack socket
    /// as IPv4; a rule whose access cannot be served lets nobody through, 500.
    #[test]
    fn a_client_is_let_through_or_refused_by_its_address() {
        let from = |peer: &str, path: &str| guarded(peer, Method::GET, path, &[]);
        for peer in ["203.0.113.7", "::ffff:203.0.113.7", "2001:db8:1::7"] {
            assert_eq!(from(peer, "/office"), Ok(()), "{peer}");
            assert_eq!(from(peer, "/open"), Ok(()), "{peer}");
        }
        assert_eq!(from("198.51.100.9", "/open"), Ok(()));
        let outside = from("198.51.100.9", "/office").unwrap_err();
        assert_eq!(outside, Rejection::Access(AccessRefusal::NotAllowed));
        assert_eq!(outside.status(), StatusCode::FORBIDDEN);
        assert_eq!(outside.reason(), "access_not_allowed");
        for path in ["/office", "/open"] {
            let denied = from("203.0.113.66", path).unwrap_err();
            assert_eq!(denied, Rejection::Access(AccessRefusal::Denied), "{path}");
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);
            assert_eq!(denied.reason(), "access_denied");
        }
        let broken = from("203.0.113.7", "/broken").unwrap_err();
        assert_eq!(broken, Rejection::Access(AccessRefusal::Invalid));
        assert_eq!(broken.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(broken.reason(), "access_invalid");
    }

    /// The client is the one a trusted proxy names, and never one a client names itself.
    #[test]
    fn a_client_is_judged_by_the_address_the_gateway_works_out() {
        let told = |peer: &str, forwarded_for: &str| {
            let fields = [("x-forwarded-for", forwarded_for)];
            guarded(peer, Method::GET, "/office", &fields)
        };
        let refused = Err(Rejection::Access(AccessRefusal::NotAllowed));
        assert_eq!(told("10.0.0.1", "203.0.113.7"), Ok(()));
        assert_eq!(told("10.0.0.1", "198.51.100.9"), refused);
        // The address before it is what the client itself said.
        assert_eq!(told("10.0.0.1", "203.0.113.7, 198.51.100.9"), refused);
        assert_eq!(told("198.51.100.9", "203.0.113.7"), refused);
    }

    /// A client refused is told nothing else of the rule: neither where it redirects, to
    /// `https` among them, nor what its CORS allows, nor whether its auth would pass.
    #[test]
    fn a_client_is_refused_before_anything_else_its_rule_does() {
        let preflight = [
            ("origin", "https://app.example"),
            ("access-control-request-method", "PUT"),
        ];
        let refused = Err(Rejection::Access(AccessRefusal::NotAllowed));
        for (method, path, fields) in [
            (Method::GET, "/secure", &[][..]),
            (Method::OPTIONS, "/pages", &preflight[..]),
            (Method::GET, "/signed", &[]),
        ] {
            let from = |peer| guarded(peer, method.clone(), path, fields);
            assert_eq!(from("198.51.100.9"), refused, "{path}");
            assert_ne!(from("203.0.113.7"), refused, "{path}");
        }
    }

    /// An issuer whose keys are not known has a request with a token answered 503, and one
    /// with none 401; auth that cannot be served is 500 whatever the token.
    #[test]
    fn unknown_keys_are_503_and_auth_that_cannot_be_served_500() {
        let issuing = crate::jwt::testing::Issuing::new("k1");
        let under = under_auth(&issuing.jwks());
        let cold_claims = format!(
            r#"{{"iss":"https://cold.example.com/","exp":{}}}"#,
            NOW + 60
        );
        let bearer = format!("Bearer {}", issuing.token(&cold_claims));
        let unavailable =
            decided_under(&under, "web", &mut head_with("/cold", &bearer)).unwrap_err();
        assert_eq!(unavailable, Rejection::Auth(Refusal::Unavailable));
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
        let mut tokenless = head("/cold", &[("host", "api.example.com")]);
        assert_eq!(
            decided_under(&under, "web", &mut tokenless).unwrap_err(),
            Rejection::Auth(Refusal::Missing)
        );
        let good = format!("Bearer {}", issuing.token(&claims()));
        let broken = decided_under(&under, "web", &mut head_with("/broken", &good)).unwrap_err();
        assert_eq!(broken, Rejection::InvalidAuth);
        assert_eq!(broken.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(broken.reason(), "auth_invalid");
    }

    /// An issuer of whose keys BoringSSL takes none has its own tokens refused, 503, and
    /// another issuer's tokens on the same rule pass; a rule none of whose issuers can be
    /// served answers 500, whatever the token.
    #[test]
    fn an_issuer_boringssl_takes_no_key_of_refuses_its_own_tokens() {
        let issuing = crate::jwt::testing::Issuing::new("k1");
        let under = under_auth(&issuing.jwks());
        let good = format!("Bearer {}", issuing.token(&claims()));
        assert!(decided_under(&under, "web", &mut head_with("/curveless", &good)).is_ok());
        let curveless = format!(
            r#"{{"iss":"https://curveless.example.com/","exp":{}}}"#,
            NOW + 60
        );
        let theirs = format!("Bearer {}", issuing.token(&curveless));
        let unavailable =
            decided_under(&under, "web", &mut head_with("/curveless", &theirs)).unwrap_err();
        assert_eq!(unavailable, Rejection::Auth(Refusal::Unavailable));
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
        let refused =
            decided_under(&under, "web", &mut head_with("/only-curveless", &good)).unwrap_err();
        assert_eq!(refused, Rejection::InvalidAuth);
        assert_eq!(refused.status(), StatusCode::INTERNAL_SERVER_ERROR);
        // The rest of the config runs.
        assert!(decided_under(&under, "web", &mut head_with("/orders/1", &good)).is_ok());
    }

    /// A plain-HTTP request a rule sends to https asks no token; the same rule on its
    /// https listener does, and so does any other redirect.
    #[test]
    fn a_redirect_to_https_from_plain_http_asks_no_token() {
        let issuing = crate::jwt::testing::Issuing::new("k1");
        let under = under_auth(&issuing.jwks());
        let mut plain = head("/old?x=1", &[("host", "api.example.com")]);
        let Ok(Decision::Redirect(redirected)) = decided_under(&under, "web", &mut plain) else {
            panic!("not redirected");
        };
        assert_eq!(redirected.location, "https://api.example.com/old?x=1");
        let mut secure = head("/old", &[("host", "api.example.com")]);
        assert_eq!(
            decided_under(&under, "secure", &mut secure).unwrap_err(),
            Rejection::Auth(Refusal::Missing)
        );
        let mut moved = head("/moved", &[("host", "api.example.com")]);
        assert_eq!(
            decided_under(&under, "web", &mut moved).unwrap_err(),
            Rejection::Auth(Refusal::Missing)
        );
        let good = format!("Bearer {}", issuing.token(&claims()));
        assert!(matches!(
            decided_under(&under, "web", &mut head_with("/moved", &good)),
            Ok(Decision::Redirect(_))
        ));
    }

    /// A rule that asks nothing reads no time and leaves the `Authorization` field alone.
    #[test]
    fn a_rule_without_auth_reads_no_time_and_keeps_the_field() {
        let issuing = crate::jwt::testing::Issuing::new("k1");
        let (compiled, keys) = under_auth(&issuing.jwks());
        let web = compiled
            .listeners()
            .iter()
            .find(|l| l.name == "web")
            .unwrap();
        let mut open = head_with("/open", "Bearer anything");
        let decided = super::decide(
            &compiled,
            &keys,
            web,
            &mut open,
            &peer(),
            &mut || 0,
            &mut || panic!("the time asked of a rule without auth"),
            None,
        );
        assert!(decided.is_ok());
        assert_eq!(open.headers[AUTHORIZATION], "Bearer anything");
    }

    /// A config of rules taking API keys of the set `shop`, from `X-Api-Key`: `/orders`,
    /// the key taken off and its mirror placed before a header change; `/keep` forwarding
    /// it; `/backend` setting the field afresh for its backend; `/old` redirecting to https.
    fn under_keys() -> (Compiled, JwtKeys) {
        let yaml = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
  secure: { address: "[::]:8443", protocol: https, proxy_protocol: off, tls: { certificates: [secure], without_sni: secure }, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: api
    listeners: [web, secure]
    hostnames: [{ name: api.example.com, falls_through: false }]
    rules:
      - matches: [{ path: { prefix: /orders } }]
        auth: { api_key: { keys: shop, header: X-Api-Key } }
        filters:
          - { type: request_mirror, upstream: copies, fraction: { numerator: 1, denominator: 1 } }
          - { type: request_header_modifier, set: [{ name: x-changed, value: "1" }] }
        forward: { backends: [{ upstream: orders, weight: 1 }] }
      - matches: [{ path: { prefix: /keep } }]
        auth: { api_key: { keys: shop, header: x-api-key, forward_key: true } }
        forward: { backends: [{ upstream: orders, weight: 1 }] }
      - matches: [{ path: { prefix: /backend } }]
        auth: { api_key: { keys: shop, header: x-api-key } }
        filters:
          - { type: request_header_modifier, set: [{ name: X-Api-Key, value: for-the-backend }] }
        forward: { backends: [{ upstream: orders, weight: 1 }] }
      - matches: [{ path: { prefix: /old } }]
        auth: { api_key: { keys: shop, header: x-api-key } }
        redirect: { status: 301, scheme: https, query: keep }
upstreams:
  orders: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000"] } }
  copies: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9001"] } }
"#;
        let mut config = shop_config(yaml);
        let shop = [
            crate::api_key::line("acme", "acme-key-0123456789"),
            crate::api_key::line("acme", "acme-next-0123456789"),
            crate::api_key::line("partner", "partner-key-0123456789"),
        ]
        .concat();
        config.api_keys.insert("shop".to_owned(), shop);
        let compiled = compile(&config).unwrap();
        let (keys, _) = JwtKeys::of(compiled.issuers().iter().map(|issuer| &**issuer));
        (compiled, keys)
    }

    /// The caller of the API key a request was forwarded with, by its rule's set.
    fn caller_of<'a>(forward: &Forward<'a>) -> Option<&'a str> {
        let Some(CompiledMethod::ApiKey { keys, .. }) = forward
            .rule
            .auth
            .as_ref()
            .and_then(|auth| auth.method.as_ref())
        else {
            return None;
        };
        keys.name(forward.caller?)
    }

    /// A key a caller holds lets its request through as that caller, by either of its keys,
    /// and is taken off it, from the copy for its mirror too; a rule that forwards it keeps
    /// it; a rule's own change may set the field afresh for its backend. It reads no time.
    #[test]
    fn a_key_a_caller_holds_passes_and_is_taken_off_unless_forwarded() {
        let under = under_keys();
        let (compiled, keys) = &under;
        let web = compiled
            .listeners()
            .iter()
            .find(|l| l.name == "web")
            .unwrap();
        let keyed = |path: &str, key: &str| {
            head(
                path,
                &[
                    ("host", "api.example.com"),
                    ("x-api-key", key),
                    ("x-other", "kept"),
                ],
            )
        };
        let mut head = keyed("/orders/7", "acme-key-0123456789");
        let forward = forwarding(
            super::decide(
                compiled,
                keys,
                web,
                &mut head,
                &peer(),
                &mut || 0,
                &mut || panic!("the time asked of an API key"),
                None,
            )
            .unwrap(),
        );
        assert_eq!(caller_of(&forward), Some("acme"));
        assert!(forward.verified.is_none());
        assert!(head.headers.get("x-api-key").is_none());
        assert_eq!(head.headers["x-other"], "kept");
        let copied = forward.mirrors[0]
            .own
            .as_ref()
            .expect("a copy before the change");
        assert!(copied.fields.get("x-api-key").is_none());

        let mut next = keyed("/orders/7", "acme-next-0123456789");
        let forward = forwarding(decided_under(&under, "web", &mut next).unwrap());
        assert_eq!(caller_of(&forward), Some("acme"), "a caller's second key");

        let mut kept = keyed("/keep", "partner-key-0123456789");
        let forward = forwarding(decided_under(&under, "web", &mut kept).unwrap());
        assert_eq!(caller_of(&forward), Some("partner"));
        assert_eq!(kept.headers["x-api-key"], "partner-key-0123456789");

        let mut own = keyed("/backend", "partner-key-0123456789");
        assert!(decided_under(&under, "web", &mut own).is_ok());
        assert_eq!(own.headers["x-api-key"], "for-the-backend");
    }

    /// Each fault of a key is a rejection of its own, 401, the request left as it came; a
    /// key in `Authorization` is no key. A redirect to https asks none; one elsewhere does.
    #[test]
    fn a_key_refused_is_answered_by_its_reason() {
        let under = under_keys();
        let refused = |fields: &[(&str, &str)]| {
            let fields: Vec<(&str, &str)> = [("host", "api.example.com")]
                .into_iter()
                .chain(fields.iter().copied())
                .collect();
            let mut head = head("/orders/7", &fields);
            let decided = decided_under(&under, "web", &mut head).map(|_| ());
            for (name, value) in &fields {
                assert_eq!(head.headers[*name], *value, "the request as it came");
            }
            decided
        };
        let long = "k".repeat(crate::api_key::LONGEST_KEY + 1);
        for (fields, refusal) in [
            (vec![], ApiKeyRefusal::Missing),
            (
                vec![("authorization", "Bearer acme-key-0123456789")],
                ApiKeyRefusal::Missing,
            ),
            (vec![("x-api-key", "")], ApiKeyRefusal::Missing),
            (vec![("x-api-key", long.as_str())], ApiKeyRefusal::TooLong),
            (
                vec![("x-api-key", "acme-key-012345678")],
                ApiKeyRefusal::Unknown,
            ),
        ] {
            let rejection = refused(&fields).unwrap_err();
            assert_eq!(rejection, Rejection::ApiKey(refusal), "{fields:?}");
            assert_eq!(rejection.status(), StatusCode::UNAUTHORIZED);
        }
        let mut twice = head(
            "/orders/7",
            &[
                ("host", "api.example.com"),
                ("x-api-key", "acme-key-0123456789"),
                ("x-api-key", "acme-key-0123456789"),
            ],
        );
        assert_eq!(
            decided_under(&under, "web", &mut twice).map(|_| ()),
            Err(Rejection::ApiKey(ApiKeyRefusal::Repeated))
        );
        assert_eq!(
            Rejection::ApiKey(ApiKeyRefusal::Unknown).reason(),
            "auth_api_key_unknown"
        );
        let mut plain = head("/old", &[("host", "api.example.com")]);
        assert!(matches!(
            decided_under(&under, "web", &mut plain),
            Ok(Decision::Redirect(_))
        ));
    }

    /// A config of rules taking the users of the set `admins` by basic authentication:
    /// `/orders`, the credentials taken off; `/keep` forwarding them.
    fn under_users() -> (Compiled, JwtKeys) {
        let yaml = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: api
    listeners: [web]
    hostnames: [{ name: api.example.com, falls_through: false }]
    rules:
      - matches: [{ path: { prefix: /orders } }]
        auth: { basic: { users: admins, realm: shop } }
        forward: { backends: [{ upstream: orders, weight: 1 }] }
      - matches: [{ path: { prefix: /keep } }]
        auth: { basic: { users: admins, realm: shop, forward_credentials: true } }
        forward: { backends: [{ upstream: orders, weight: 1 }] }
upstreams:
  orders: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000"] } }
"#;
        let mut config = shop_config(yaml);
        // `Hello world!` under the salt `saltstring`, by `openssl passwd -5`.
        config.users.insert(
            "admins".to_owned(),
            "ann:$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5\n".to_owned(),
        );
        let compiled = compile(&config).unwrap();
        let (keys, _) = JwtKeys::of(compiled.issuers().iter().map(|issuer| &**issuer));
        (compiled, keys)
    }

    /// A user's password lets their request through as them, and the credentials are
    /// taken off it unless its rule forwards them; a wrong one is refused by its reason,
    /// with the rule it was refused by, whose realm its answer names.
    #[test]
    fn a_users_password_passes_and_is_taken_off_unless_forwarded() {
        let under = under_users();
        let good = crate::basic::field("ann", "Hello world!");
        let mut head = head_with("/orders/7", &good);
        let forward = forwarding(decided_under(&under, "web", &mut head).unwrap());
        let Some(CompiledMethod::Basic { users, .. }) = forward
            .rule
            .auth
            .as_ref()
            .and_then(|auth| auth.method.as_ref())
        else {
            panic!("{:?}", forward.rule.auth);
        };
        assert_eq!(forward.caller.and_then(|at| users.name(at)), Some("ann"));
        assert!(head.headers.get(AUTHORIZATION).is_none());
        let mut kept = head_with("/keep", &good);
        assert!(decided_under(&under, "web", &mut kept).is_ok());
        assert_eq!(kept.headers[AUTHORIZATION], good.as_str());
        let mut wrong = head_with("/orders/7", &crate::basic::field("ann", "Hello"));
        assert_eq!(
            decided_under(&under, "web", &mut wrong).map(|_| ()),
            Err(Rejection::Basic(BasicRefusal::WrongPassword))
        );
        let mut unknown = head_with("/keep", &crate::basic::field("carol", "Hello world!"));
        let refused = decided_under(&under, "web", &mut unknown).map(|_| ());
        assert_eq!(refused, Err(Rejection::Basic(BasicRefusal::UnknownUser)));
        let rejection = refused.unwrap_err();
        assert_eq!(rejection.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(rejection.reason(), "auth_basic_unknown_user");
    }

    /// Rules bridging grpc-web, and one that does not: `/web` forwards, `/asked` asks a
    /// service first and is refused without a token on `/token`.
    const BRIDGING: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: echo
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /web } }]
        forward: { backends: [{ upstream: h2, weight: 1 }], grpc_web: true }
      - matches: [{ path: { prefix: /asked } }]
        auth: { external: { upstream: authz, protocol: http } }
        forward: { backends: [{ upstream: h2, weight: 1 }], grpc_web: true }
      - matches: [{ path: { prefix: /token } }]
        auth: { api_key: { header: x-key, keys: callers } }
        forward: { backends: [{ upstream: h2, weight: 1 }], grpc_web: true }
      - matches: [{ path: { prefix: /plain } }]
        forward: { backends: [{ upstream: h2, weight: 1 }] }
upstreams:
  h2: { load_balancer: p2c, endpoints: { listed: [] }, protocol: http2 }
  authz: { load_balancer: p2c, endpoints: { listed: [] } }
"#;

    /// Decides `head` on [`BRIDGING`], noting what the bridge made of it.
    fn bridging(head: &mut Parts) -> (Result<Decision<'static>, Rejection>, Option<Bridged>) {
        let mut config = serde_saphyr::from_str::<Config>(BRIDGING).unwrap();
        // A set of no keys, which refuses everyone.
        config.api_keys.insert("callers".to_owned(), String::new());
        let compiled: &'static Compiled = Box::leak(Box::new(compile(&config).unwrap()));
        let web = &compiled.listeners()[0];
        let bridged = Cell::new(None);
        let decided = decide_noting(
            compiled,
            &JwtKeys::default(),
            web,
            head,
            &peer(),
            &mut || 0,
            &mut || 0,
            None,
            &Cell::new(None),
            &bridged,
        );
        (decided, bridged.get())
    }

    /// A grpc-web call its rule bridges is a native call's by the time anything after
    /// routing reads it: gRPC's content type with its suffix, asking for trailers and for
    /// messages its client can read, and a text body's length gone; what the bridge made of
    /// it is noted, for the call it is.
    #[test]
    fn a_bridged_grpc_web_call_goes_on_as_a_native_call() {
        let mut asked = head(
            "/web/Echo",
            &[
                ("host", "a.example"),
                ("content-type", "application/grpc-web-text+proto"),
                ("accept", "application/grpc-web-text"),
                ("content-length", "12"),
                ("grpc-timeout", "5S"),
                ("x-grpc-web", "1"),
            ],
        );
        let (decided, bridged) = bridging(&mut asked);
        forwarding(decided.unwrap());
        assert_eq!(
            bridged,
            Some(Bridged {
                text_body: true,
                text_answer: true,
                timeout: Some(std::time::Duration::from_secs(5)),
            })
        );
        assert_eq!(asked.headers["content-type"], "application/grpc+proto");
        assert_eq!(asked.headers["te"], "trailers");
        assert_eq!(asked.headers["grpc-accept-encoding"], "identity");
        assert!(asked.headers.get("content-length").is_none());
        assert_eq!(asked.headers["x-grpc-web"], "1");

        // Binary keeps its length, and what its client said it reads.
        let mut asked = head_of(&[
            ("content-type", "application/grpc-web"),
            ("content-length", "12"),
            ("grpc-accept-encoding", "gzip"),
        ]);
        let (_, bridged) = bridging(&mut asked);
        assert!(bridged.is_some_and(|bridged| !bridged.text_body && !bridged.text_answer));
        assert_eq!(asked.headers["content-type"], "application/grpc");
        assert_eq!(asked.headers["content-length"], "12");
        assert_eq!(asked.headers["grpc-accept-encoding"], "gzip");
    }

    fn head_of(fields: &[(&str, &str)]) -> Parts {
        let mut all = vec![("host", "a.example")];
        all.extend_from_slice(fields);
        head("/web/Echo", &all)
    }

    /// What is not a grpc-web call, or not on a rule that bridges, is left as it came.
    #[test]
    fn nothing_else_is_bridged() {
        for fields in [
            &[("content-type", "application/grpc")][..],
            &[("content-type", "application/json")],
            &[],
            &[
                ("content-type", "application/grpc-web"),
                ("content-type", "application/grpc-web"),
            ],
        ] {
            let mut asked = head_of(fields);
            let (decided, bridged) = bridging(&mut asked);
            forwarding(decided.unwrap());
            assert_eq!(bridged, None, "{fields:?}");
            assert!(asked.headers.get("grpc-accept-encoding").is_none());
        }
        let mut asked = head(
            "/plain/Echo",
            &[
                ("host", "a.example"),
                ("content-type", "application/grpc-web"),
            ],
        );
        let (_, bridged) = bridging(&mut asked);
        assert_eq!(bridged, None);
        assert_eq!(asked.headers["content-type"], "application/grpc-web");
    }

    /// An authorization service is asked about the native call, as the backend gets it;
    /// a refusal by auth is of a call already, to be answered as one.
    #[test]
    fn auth_sees_the_native_call_and_refuses_a_call() {
        let mut asked = head(
            "/asked/Echo",
            &[
                ("host", "a.example"),
                ("content-type", "application/grpc-web"),
            ],
        );
        let (decided, bridged) = bridging(&mut asked);
        assert!(matches!(decided, Ok(Decision::Check(_))), "{decided:?}");
        assert!(bridged.is_some());
        assert_eq!(asked.headers["content-type"], "application/grpc");

        let mut asked = head(
            "/token/Echo",
            &[
                ("host", "a.example"),
                ("content-type", "application/grpc-web"),
            ],
        );
        let (decided, bridged) = bridging(&mut asked);
        assert!(matches!(decided, Err(Rejection::ApiKey(_))), "{decided:?}");
        assert!(bridged.is_some());
    }
}
