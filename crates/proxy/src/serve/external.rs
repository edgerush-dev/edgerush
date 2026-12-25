//! A request's rule's external authorization service, asked whether the request may go on
//! once the rest of its auth has passed ([03 §5](../../docs/03-data-plane.md)): over HTTP,
//! a request of the client's method and path, which a 200 allows; over gRPC, Envoy's
//! protocol, the request described in a `CheckRequest`, which an OK allows, the request
//! changed as the allow says (`edgerush-ext-authz` writes the one and reads the other). It
//! is sent no body unless its rule forwards the request's: then the body is read whole
//! first, up to the rule's most, kept as a retry's copy is, and sent to the service and
//! then to the backend.
//!
//! The service is an upstream of the config, asked as any request to it is: its balancer
//! picks the endpoint, a place on it is taken, and the check is one exchange, held to the
//! rule's timeout and the request's own deadline. What it answers is read to a bound. It
//! fails closed: out of time, unreachable, full, failing, or answering what cannot be read,
//! the request is refused 503, never let through.

use super::logged::Logging;
use super::respond::{certified, established};
use super::spans::{Sent, What};
use super::{Body, Directed, Directing, Snapshot, Timing, Worker, at_endpoint, balance_of};
use crate::downstream::h1::connection::Answered;
use crate::forwarding::Client;
use crate::grpc::answer::is_grpc_answer;
use crate::grpc::call::Call;
use crate::grpc::status::code_of;
use crate::head::Forwarded;
use crate::hop_by_hop::is_hop_by_hop;
use crate::metrics::Answer;
use crate::request::{Change, Checking, Rejection, check_target, resume};
use crate::request_body::{RequestBody, RequestBodyError};
use crate::retry::replay::{Replayed, Tee};
use crate::upstream::balancing::Unpicked;
use crate::upstream::h1::codec::{OutgoingFields, Sending};
use crate::upstream::h1::exchange::expects_continue;
use crate::way_back;
use bytes::{Bytes, BytesMut};
use edgerush_config::{CompiledExternal, CompiledListener, ExternalProtocol, Protocol};
use edgerush_ext_authz::wire::{
    Address, AttributeContext, CheckRequest, HttpRequest, Peer, Request as Described,
    SocketAddress, TCP, UDP,
};
use edgerush_ext_authz::{PATH, Verdict, framed, text, unframed};
use edgerush_filters::trace_context::{self, TRACEPARENT, TRACESTATE, TraceParent};
use edgerush_router::Fields;
use http::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST, TE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri, Version};
use http_body::Body as HttpBody;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use tokio::time::Instant;

/// The most of an answer's body that is read: a denial's, passed on to the client, and an
/// allow's, read only so that its connection can carry another check. A mirror's bound.
pub(super) const MOST_ANSWER_BODY: usize = 64 * 1024;

/// A request whose rule asks an external service, with what it keeps across the wait: the
/// config it was decided on, whole, which the rest of deciding must be on too.
pub(super) struct Asking {
    /// The config in force when the request came.
    pub(super) snapshot: Arc<Snapshot>,
    /// The listener's slot it came in on.
    pub(super) listener: usize,
    /// Where deciding stopped to ask.
    pub(super) checking: Checking,
    /// Its record, if its listener logs or it is sampled.
    pub(super) logging: Option<Rc<Logging>>,
    /// What it goes on with of a trace the gateway does not sample
    /// ([`super::traced::Traced::unsampled`]).
    pub(super) unsampled: Option<TraceParent>,
}

/// What came of asking a request's service.
pub(super) enum Asked<'c> {
    /// It allowed the request, which goes on: directed as its rule says, with what of the
    /// allow its rule's limits read, for a request under any, and its client handed back
    /// for them, so that the request's own future does not hold it across the wait: held
    /// there, an argument takes room in every one of its states (14 §3).
    Allowed {
        directed: Directed,
        kept: Option<Box<[Option<HeaderValue>]>>,
        client: &'c Client,
    },
    /// The request is answered instead: the service's denial, passed on; 503 where it could
    /// not decide; or what still refused the request once it was allowed.
    Answered(Answered<Body>),
}

/// What the service said, read whole.
enum Heard {
    /// Its allow: what it changes on the request.
    Allowed(Vec<Change>),
    /// Its denial, to be passed on: its status, its headers, its body.
    Denied {
        status: StatusCode,
        headers: HeaderMap,
        body: Bytes,
    },
}

impl Worker {
    /// Asks `asking`'s rule's service whether a request that came in on `listener` from
    /// `client` may go on, and directs it as its rule says once the service allows it: what
    /// the service gave made on `head` before the rule's own changes. Answers it instead if
    /// the service denies it — the service's own answer, passed on — or cannot decide in
    /// time: 503, by why. `nominated` is what the request's own `Connection` named, which
    /// the service is not sent; `call`, the gRPC call it is, if it is one. A rule that
    /// forwards the body has it read whole first, `body` sent as `sending` says, and made
    /// what was kept of it, for the backend.
    #[expect(
        clippy::too_many_arguments,
        reason = "each is a different thing the check needs, as for `respond_to`"
    )]
    pub(super) async fn ask<'c, H: Forwarded>(
        &self,
        listener: usize,
        client: &'c Client,
        head: &mut H,
        body: &mut RequestBody,
        sending: Sending,
        asking: Box<Asking>,
        nominated: &[HeaderName],
        call: Option<Call>,
    ) -> Asked<'c> {
        let Asking {
            snapshot,
            listener: came_on,
            checking,
            logging,
            unsampled,
        } = *asking;
        let Some((rule, external)) = checking.rule(&snapshot.config) else {
            return Asked::Answered(
                self.proxy
                    .answer_to(listener, Answer::AuthInvalid, call)
                    .into(),
            );
        };
        // The listener it was routed on, in the config it was decided on, which holds it.
        let Some(routed_on) = snapshot
            .listeners
            .get(came_on)
            .copied()
            .flatten()
            .and_then(|position| snapshot.config.listeners().get(position))
        else {
            note(&snapshot, &checking, client, logging.as_deref());
            return Asked::Answered(self.proxy.answer_to(listener, Answer::NoRoute, call).into());
        };
        let deadline = Timing::of(call, Some(rule)).deadline;
        // The body, if the service is sent it: read before its clock starts, and held to
        // the request's own.
        let mut forwarded = None;
        if external.forward_body > 0 && !(sending == Sending::None || body.is_end_stream()) {
            match self
                .held(body, sending, external.forward_body, deadline)
                .await
            {
                Ok(held) => forwarded = Some(held),
                Err(answer) => {
                    note(&snapshot, &checking, client, logging.as_deref());
                    return Asked::Answered(self.proxy.answer_to(listener, answer, call).into());
                }
            }
            // The client has sent it all, told it may as it was first asked for if it
            // waited to be (14 §5): what goes upstream asks the backend no leave to send a
            // body the gateway holds whole.
            if expects_continue(head.outgoing())
                && let Err(rejection) =
                    head.remove_where(|name| name.eq_ignore_ascii_case(b"expect"))
            {
                note(&snapshot, &checking, client, logging.as_deref());
                return Asked::Answered(
                    self.proxy
                        .answer_to(listener, rejection.into(), call)
                        .into(),
                );
            }
        }
        // Its own clock, and never past the request's: whichever is first refuses it, by
        // its own reason.
        let ends = Instant::now() + external.timeout;
        let (until, own) = match deadline {
            Some(deadline) if deadline < ends => (deadline, false),
            _ => (ends, true),
        };
        // The check's span, if the request is sampled (08 §3).
        let mut span = logging.as_ref().and_then(|logging| {
            let service = snapshot.config.upstreams().get(external.upstream.0);
            let named = service.map_or("", |service| service.name.as_str());
            let method = match external.protocol {
                ExternalProtocol::Http => method_of(head, &checking),
                ExternalProtocol::Grpc => Method::POST,
            };
            logging.sending(What::AuthCheck, &method, named)
        });
        let about = About {
            nominated,
            checking: &checking,
            client,
            routed_on,
            sending,
            traceparent: checked_under(&snapshot, head, span.as_ref(), unsampled),
        };
        let asked = self.check(
            &snapshot, external, head, forwarded, &about, until, &mut span,
        );
        let heard = match tokio::time::timeout_at(until, asked).await {
            Ok(heard) => heard,
            Err(_) if own => Err(Answer::AuthExternalTimeout),
            Err(_) => Err(Answer::DeadlineExceeded),
        };
        if let (Some(span), Err(why)) = (&mut span, &heard) {
            span.failed(why.label());
        }
        drop(span);
        let changes = match heard {
            Ok(Heard::Allowed(changes)) => changes,
            Ok(Heard::Denied {
                status,
                headers,
                body,
            }) => {
                note(&snapshot, &checking, client, logging.as_deref());
                return Asked::Answered(self.denied(listener, status, headers, body, call));
            }
            Err(answer) => {
                note(&snapshot, &checking, client, logging.as_deref());
                return Asked::Answered(self.proxy.answer_to(listener, answer, call).into());
            }
        };
        // What the rule's limits read of what the service gave, kept for them.
        let kept = kept(external, &changes);
        let id = checking.id;
        let decided = resume(
            &snapshot.config,
            routed_on,
            head,
            &mut crate::random::random,
            checking,
            &changes,
        )
        .map_err(Answer::from)
        .and_then(|decided| {
            self.proxy.directed(
                &snapshot,
                came_on,
                client,
                head,
                decided,
                &self.balancing,
                logging.clone(),
                unsampled,
            )
        });
        let refused = match decided {
            Ok(Directing::Upstream(directed)) => {
                let kept = kept.filter(|_| directed.limited != 0);
                return Asked::Allowed {
                    directed,
                    kept,
                    client,
                };
            }
            Ok(Directing::Redirect(redirect)) => {
                return Asked::Answered(self.proxy.redirect(listener, redirect, call).into());
            }
            // Nothing else comes of a request whose auth has passed: a preflight is
            // answered before any is asked.
            Ok(
                Directing::FinalRecipient { .. }
                | Directing::Preflight { .. }
                | Directing::Challenged { .. }
                | Directing::Check(_),
            ) => Answer::AuthInvalid,
            Err(answer) => answer,
        };
        // Refused once its auth passed, by what can still refuse it: where it was routed is
        // all its record is told.
        if let Some(logging) = &logging {
            let route = snapshot.config.route_name(id.route);
            logging.routed(route.unwrap_or_default(), id.rule, None);
        }
        Asked::Answered(self.proxy.answer_to(listener, refused, call).into())
    }

    /// The request's body, read whole for its rule's service before the service is asked,
    /// `most` bytes at most and held to the request's own `deadline`: kept as a retry's copy
    /// is, paid for in the worker's storage (14 §8), and `body` made what was kept of it, for
    /// the backend. What the service is sent of it, and how long that is.
    ///
    /// # Errors
    ///
    /// 413 for a body longer than `most`, refused unread where its length says so; the
    /// service unavailable where the worker cannot pay to keep it; and as anywhere for a
    /// body that stops, or a deadline that passes.
    async fn held(
        &self,
        body: &mut RequestBody,
        sending: Sending,
        most: usize,
        deadline: Option<Instant>,
    ) -> Result<(Replayed, usize), Answer> {
        // Said to be longer: nothing of it is read, and a client waiting for leave to send
        // it is never given it.
        if let Sending::Length(length) = sending
            && u64::try_from(most).is_ok_and(|most| length > most)
        {
            return Err(Answer::AuthExternalBodyTooLarge);
        }
        let read = std::mem::replace(body, RequestBody::None);
        let (mut tee, kept) = Tee::new(read, self.blocks.borrow().storage());
        // Its first asking is what tells a client waiting to send it that it may (14 §5).
        let reading = async {
            let mut size = 0;
            while let Some(frame) =
                std::future::poll_fn(|cx| Pin::new(&mut tee).poll_frame(cx)).await
            {
                let frame = frame.map_err(|error| match error {
                    RequestBodyError::TimedOut => Answer::BodyTimedOut,
                    RequestBodyError::GrpcWeb(_) => Answer::GrpcWebMalformed,
                    _ => Answer::BadBody,
                })?;
                if let Some(data) = frame.data_ref() {
                    size += data.len();
                    if size > most {
                        return Err(Answer::AuthExternalBodyTooLarge);
                    }
                }
            }
            Ok(size)
        };
        let size = match deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, reading)
                .await
                .unwrap_or(Err(Answer::DeadlineExceeded)),
            None => reading.await,
        }?;
        drop(tee);
        // Kept whole, unless the worker could not pay to keep it.
        let unpaid = Answer::AuthExternalUnavailable;
        let sent = kept.replay().ok_or(unpaid)?;
        *body = kept.again().ok_or(unpaid)?;
        Ok((sent, size))
    }

    /// The check itself: an endpoint of the service's upstream, a place on it, one exchange
    /// and its answer read, as [`Heard`] or the reason there is none. `forwarded` is the
    /// request's body, and its length, where the service is sent it; `about`, what the check
    /// says of the request beside its head; `until`, when the check is given up, of which a
    /// gRPC service is told; `span`, the check's, told where it went and what it was answered.
    #[expect(
        clippy::too_many_arguments,
        reason = "each is a different thing the check needs, as for `ask`"
    )]
    async fn check<H: Forwarded>(
        &self,
        snapshot: &Snapshot,
        external: &CompiledExternal,
        head: &H,
        forwarded: Option<(Replayed, usize)>,
        about: &About<'_>,
        until: Instant,
        span: &mut Option<Sent>,
    ) -> Result<Heard, Answer> {
        let unavailable = Answer::AuthExternalUnavailable;
        let upstream = external.upstream.0;
        let balance = balance_of(&self.balancing, snapshot, upstream).ok_or(unavailable)?;
        let destinations = snapshot.destinations.of(upstream);
        let zoned = snapshot.zoned(upstream);
        let (at, counted) =
            match self
                .proxy
                .chosen(&balance, destinations, zoned, false, None, None)
            {
                Ok(chosen) => chosen,
                Err(Unpicked::Full | Unpicked::Nowhere) => return Err(unavailable),
            };
        let authority = snapshot
            .endpoints
            .get(upstream)
            .and_then(|authorities| authorities.get(at))
            .ok_or(unavailable)?;
        let endpoint = snapshot.destinations.at(upstream, at).ok_or(unavailable)?;
        let alone = snapshot.upstream_slots.len() < 2;
        let admitted = self
            .admit(&balance, alone)
            .map_err(|_| unavailable)?
            .counting(counted);
        let counters = self.proxy.metrics.upstream(balance.slot());
        let (mut parts, body, length, timing) = match external.protocol {
            ExternalProtocol::Http => {
                let (body, length) = forwarded.map_or((RequestBody::None, 0), |(body, length)| {
                    (RequestBody::Replayed(body), length)
                });
                let parts = asked(head, external, authority, length, about)
                    .map_err(|_| Answer::AuthExternalInvalid)?;
                (parts, body, length, Timing::FIXED)
            }
            ExternalProtocol::Grpc => {
                let described = described(head, external, forwarded, about)
                    .map_err(|_| Answer::AuthExternalInvalid)?;
                let message = framed(&described).ok_or(Answer::AuthExternalInvalid)?;
                let length = message.len();
                let parts = called(authority, PATH).map_err(|_| Answer::AuthExternalInvalid)?;
                let body = RequestBody::Replayed(Replayed::given([Bytes::from(message)]));
                // The service is told how long it is waited for.
                let timing = Timing {
                    told: Some(until),
                    ..Timing::FIXED
                };
                (parts, body, length, timing)
            }
        };
        // The service is told of the request's trace whatever headers its rule lists.
        if let Some(parent) = &about.traceparent {
            parts.headers.insert(TRACEPARENT, parent.clone());
            parts.headers.remove(TRACESTATE);
            for state in head.fields().values(&TRACESTATE) {
                if let Ok(state) = HeaderValue::from_bytes(state) {
                    parts.headers.append(TRACESTATE, state);
                }
            }
        }
        if let Some(counters) = counters {
            counters.requests.inc();
        }
        if let Some(span) = span {
            span.to(endpoint.address());
        }
        let directed = Directed::to(balance, Arc::clone(endpoint), alone);
        let answered = self
            .attempt(
                &directed,
                endpoint,
                &parts,
                &[],
                Sending::Length(length as u64),
                body,
                admitted,
                None,
                timing,
            )
            .await
            .map_err(|_| unavailable)?;
        let (status, headers, mut body) = match answered {
            Answered::Raw(answer, body) => {
                let parts = answer.into_parts();
                (parts.status, parts.headers, body)
            }
            Answered::Map(response) => {
                let (parts, body) = response.into_parts();
                (parts.status, parts.headers, body)
            }
        };
        if let Some(span) = span {
            span.answered(status);
        }
        if external.protocol == ExternalProtocol::Grpc {
            let verdict = verdict(status, &headers, &mut body).await?;
            return heard(verdict, counters);
        }
        match status.as_u16() {
            200 => {
                // Read only so that its connection can carry another check: one longer, or
                // one that fails, is let go of, and its connection with it.
                let _read = read(&mut body, MOST_ANSWER_BODY).await;
                let mut given = Vec::new();
                for name in &external.allowed_response_headers {
                    for value in headers.get_all(name) {
                        given.push((name.clone(), value.clone()));
                    }
                }
                Ok(Heard::Allowed(Change::of_allow(external, &given)))
            }
            300..=499 => {
                let (body, _) = read(&mut body, MOST_ANSWER_BODY)
                    .await
                    .ok_or(Answer::AuthExternalInvalid)?;
                Ok(Heard::Denied {
                    status,
                    headers,
                    body,
                })
            }
            500..=599 => Err(unavailable),
            // Neither an allow nor a denial: a 1xx, a 2xx other than 200.
            _ => Err(Answer::AuthExternalInvalid),
        }
    }

    /// The answer to a request the service denied: its status, its headers but those about
    /// the message's framing, and its body. A gRPC call is answered as one, trailers-only,
    /// its status read from the service's ([`way_back::call_denied`]). Counted as the data
    /// plane's own.
    fn denied(
        &self,
        listener: usize,
        status: StatusCode,
        headers: HeaderMap,
        body: Bytes,
        call: Option<Call>,
    ) -> Answered<Body> {
        let mut response = self.proxy.answer(listener, Answer::AuthExternalDenied);
        if call.is_some() {
            let code = way_back::call_denied(&mut response, status);
            if let Some(web) = call.and_then(|call| call.web()) {
                way_back::web_answer(&mut response, web);
            }
            if let Some(counters) = self.proxy.metrics.listener(listener) {
                counters.called(code as usize);
            }
            return response.into();
        }
        *response.status_mut() = status;
        let mut passed = headers;
        for framing in [CONTENT_LENGTH, http::header::TRANSFER_ENCODING] {
            passed.remove(framing);
        }
        crate::hop_by_hop::strip_response(&mut passed);
        response.headers_mut().extend(passed);
        if !body.is_empty() {
            response
                .headers_mut()
                .insert(CONTENT_LENGTH, HeaderValue::from(body.len()));
            *response.body_mut() = Body::Given(Box::new(body));
        }
        response.into()
    }
}

/// Notes in a refused request's record, if it has one, where it was routed and what its
/// auth established before the service was asked.
fn note(snapshot: &Snapshot, checking: &Checking, client: &Client, logging: Option<&Logging>) {
    let (Some(logging), Some((rule, _))) = (logging, checking.rule(&snapshot.config)) else {
        return;
    };
    let route = snapshot.config.route_name(checking.id.route);
    logging.routed(route.unwrap_or_default(), checking.id.rule, None);
    logging.authenticated(established(
        rule,
        checking.verified.as_deref(),
        checking.caller,
    ));
    logging.certified(certified(rule, client));
    logging.matched(rule.path.as_deref());
}

/// What a check says of its request beside its head.
pub(super) struct About<'a> {
    /// What the request's own `Connection` named, which the service is not sent.
    pub(super) nominated: &'a [HeaderName],
    /// Where deciding stopped to ask.
    pub(super) checking: &'a Checking,
    /// Its client.
    pub(super) client: &'a Client,
    /// The listener it was routed on.
    pub(super) routed_on: &'a CompiledListener,
    /// How its body comes, as it came.
    pub(super) sending: Sending,
    /// The `traceparent` the check goes with, if any.
    pub(super) traceparent: Option<HeaderValue>,
}

/// The `traceparent` a check goes with, where the data plane traces: a span of its own in a
/// sampled request's trace, and otherwise what the request itself goes on with.
fn checked_under<H: Forwarded>(
    snapshot: &Snapshot,
    head: &H,
    span: Option<&Sent>,
    unsampled: Option<TraceParent>,
) -> Option<HeaderValue> {
    snapshot.config.tracing()?;
    span.map(Sent::parent)
        .or(unsampled)
        // Neither: it goes on as it came.
        .or_else(|| trace_context::read(&head.fields()))
        .map(|parent| parent.value())
}

/// The check sent about a request over HTTP: its method — a WebSocket's extended CONNECT as
/// the GET it replaces — its normalised path after the rule's prefix, with its query; its
/// host, its `Authorization` and the headers the rule names but those its `Connection`
/// named; and the `length` of the body it is sent, nothing where it is sent none.
fn asked<H: Forwarded>(
    head: &H,
    external: &CompiledExternal,
    authority: &http::uri::Authority,
    length: usize,
    about: &About<'_>,
) -> Result<http::request::Parts, Rejection> {
    let target = check_target(head, external.path.as_deref())?;
    let target = Uri::from(target);
    let (mut parts, ()) = Request::new(()).into_parts();
    parts.method = method_of(head, about.checking);
    parts.uri = at_endpoint(&target, authority).ok_or(Rejection::Target)?;
    parts.version = Version::HTTP_11;
    if let Some(host) = host_of(head) {
        parts.headers.insert(HOST, host);
    }
    let fields = head.fields();
    let mut copy = |name: &HeaderName| {
        if about.nominated.contains(name) {
            return;
        }
        for value in fields.values(name) {
            if let Ok(value) = HeaderValue::from_bytes(value) {
                parts.headers.append(name.clone(), value);
            }
        }
    };
    copy(&AUTHORIZATION);
    for name in &external.allowed_headers {
        if *name != AUTHORIZATION {
            copy(name);
        }
    }
    parts
        .headers
        .insert(CONTENT_LENGTH, HeaderValue::from(length));
    Ok(parts)
}

/// The method a check gives a request: a WebSocket's extended CONNECT as the GET it
/// replaces, any other its own.
fn method_of<H: Forwarded>(head: &H, checking: &Checking) -> Method {
    if checking.websocket().is_some() {
        Method::GET
    } else {
        head.method().clone()
    }
}

/// The host a request names: its `Host`, or its target's authority.
fn host_of<H: Forwarded>(head: &H) -> Option<HeaderValue> {
    head.host_value().or_else(|| {
        head.uri()
            .authority()
            .and_then(|authority| HeaderValue::from_str(authority.as_str()).ok())
    })
}

/// The head of a gRPC check, to the endpoint at `authority`: a call of Envoy's
/// `Authorization/Check`, its `:authority` the endpoint's, as a gRPC client names the server
/// it calls.
pub(super) fn called(
    authority: &http::uri::Authority,
    path: &'static str,
) -> Result<http::request::Parts, Rejection> {
    let (mut parts, ()) = Request::new(()).into_parts();
    parts.method = Method::POST;
    parts.uri = at_endpoint(&Uri::from_static(path), authority).ok_or(Rejection::Target)?;
    parts.version = Version::HTTP_2;
    let headers = &mut parts.headers;
    let host = HeaderValue::from_str(authority.as_str()).map_err(|_| Rejection::Target)?;
    headers.insert(HOST, host);
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
    headers.insert(TE, HeaderValue::from_static("trailers"));
    Ok(parts)
}

/// The request described for a gRPC service, as Envoy describes one: its connection's two
/// ends, the client's peer and the listener's address; its ID, method, normalised path and
/// query, host, scheme, version and size; its headers by lower-case name — the
/// pseudo-headers an HTTP/2 request has, then its fields but those of hop and framing and
/// those its `Connection` named, values of a name given more than once joined by `,` —
/// only the names the rule lists, where it lists any; and the body `forwarded`, where it is.
fn described<H: Forwarded>(
    head: &H,
    external: &CompiledExternal,
    forwarded: Option<(Replayed, usize)>,
    about: &About<'_>,
) -> Result<CheckRequest, Rejection> {
    let path = check_target(head, None)?;
    let method = method_of(head, about.checking);
    let host = host_of(head).map_or_else(String::new, |host| text(host.as_bytes()));
    let scheme = match about.routed_on.protocol {
        Protocol::Https => "https",
        _ => "http",
    };
    let version = head.version();
    let listed = &external.allowed_headers;
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut put = |name: &str, value: String| {
        if !listed.is_empty() && !listed.iter().any(|listed| listed.as_str() == name) {
            return;
        }
        headers
            .entry(name.to_owned())
            .and_modify(|joined| {
                joined.push(',');
                joined.push_str(&value);
            })
            .or_insert(value);
    };
    put(":authority", host.clone());
    put(":method", method.as_str().to_owned());
    put(":path", path.as_str().to_owned());
    put(":scheme", scheme.to_owned());
    head.outgoing().each_field(|name, value| {
        let Ok(name) = HeaderName::from_bytes(name) else {
            return;
        };
        let framing = edgerush_filters::RESERVED.contains(&name);
        if !(framing || is_hop_by_hop(&name) || about.nominated.contains(&name)) {
            put(name.as_str(), text(value));
        }
    });
    let id = head
        .fields()
        .values(&edgerush_filters::request_id::HEADER)
        .next()
        .map(text)
        .unwrap_or_default();
    let (raw_body, size) = match forwarded {
        Some((body, length)) => {
            let mut raw_body = Vec::with_capacity(length);
            for data in body.data() {
                raw_body.extend_from_slice(data);
            }
            (raw_body, i64::try_from(length).unwrap_or(i64::MAX))
        }
        None => (
            Vec::new(),
            match about.sending {
                Sending::None => 0,
                Sending::Length(length) => i64::try_from(length).unwrap_or(i64::MAX),
                // Not known until it ends.
                Sending::Chunked => -1,
            },
        ),
    };
    // QUIC's datagrams are UDP's.
    let transport = if version == Version::HTTP_3 { UDP } else { TCP };
    let peer = |address: SocketAddr| Peer {
        address: Some(Address {
            socket_address: Some(SocketAddress {
                protocol: transport,
                address: address.ip().to_canonical().to_string(),
                port_value: u32::from(address.port()),
            }),
        }),
    };
    let source = about
        .client
        .peer()
        .unwrap_or_else(|| SocketAddr::new(about.client.address(), 0));
    Ok(CheckRequest {
        attributes: Some(AttributeContext {
            source: Some(peer(source)),
            destination: Some(peer(about.routed_on.address)),
            request: Some(Described {
                http: Some(HttpRequest {
                    id,
                    method: method.as_str().to_owned(),
                    headers,
                    path: path.as_str().to_owned(),
                    host,
                    scheme: scheme.to_owned(),
                    size,
                    protocol: protocol_of(version).to_owned(),
                    raw_body,
                }),
            }),
        }),
    })
}

/// A version as Envoy's protos name it.
fn protocol_of(version: Version) -> &'static str {
    match version {
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2",
        Version::HTTP_3 => "HTTP/3",
        _ => "",
    }
}

/// A gRPC service's answer, read: its call's status, in its trailers or, where it has no
/// body, its head; then its one message, read as the service's verdict.
///
/// # Errors
///
/// The service unavailable for an answer that is not a 200, or a call that ended with any
/// status but OK; unreadable for one that says no status, is not gRPC's, or whose message
/// cannot be read.
async fn verdict(status: StatusCode, head: &HeaderMap, body: &mut Body) -> Result<Verdict, Answer> {
    let invalid = Answer::AuthExternalInvalid;
    if status != StatusCode::OK {
        return Err(Answer::AuthExternalUnavailable);
    }
    if !is_grpc_answer(status, head) {
        return Err(invalid);
    }
    let (message, trailers) = read(body, MOST_ANSWER_BODY + 5).await.ok_or(invalid)?;
    let said = match &trailers {
        Some(trailers) => trailers.get("grpc-status"),
        // Trailers-only: its head is the end of the call, and holds its status.
        None if message.is_empty() => head.get("grpc-status"),
        None => None,
    };
    let code = said.map(|said| code_of(said.as_bytes())).ok_or(invalid)?;
    if code != 0 {
        return Err(Answer::AuthExternalUnavailable);
    }
    let message = unframed(&message).map_err(|_| invalid)?;
    edgerush_ext_authz::read(message, edgerush_config::is_gateways_own).map_err(|_| invalid)
}

/// What a gRPC service's `verdict` comes to, the headers it named and the gateway skipped
/// counted on its upstream's `counters`.
fn heard(
    verdict: Verdict,
    counters: Option<&crate::metrics::UpstreamCounters>,
) -> Result<Heard, Answer> {
    let skipped = |skipped: usize| {
        if let Some(counters) = counters
            && skipped > 0
        {
            counters
                .external_auth_headers_skipped
                .add(u64::try_from(skipped).unwrap_or(u64::MAX));
        }
    };
    match verdict {
        Verdict::Allowed(allow) => {
            skipped(allow.skipped);
            Ok(Heard::Allowed(Change::granted(
                &allow.set,
                &allow.appended,
                &allow.removed,
            )))
        }
        Verdict::Denied(denial) => {
            skipped(denial.skipped);
            let mut headers = HeaderMap::with_capacity(denial.headers.len());
            for (name, value) in denial.headers {
                headers.append(name, value);
            }
            Ok(Heard::Denied {
                status: denial.status,
                headers,
                body: Bytes::from(denial.body),
            })
        }
        Verdict::Failing => Err(Answer::AuthExternalUnavailable),
    }
}

/// `body` read to its end, if that is no more than `most` bytes and it can be read, and its
/// trailers, if it has any.
pub(super) async fn read(body: &mut Body, most: usize) -> Option<(Bytes, Option<HeaderMap>)> {
    let mut read = BytesMut::new();
    let mut trailers = None;
    loop {
        let frame = std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await;
        let Some(frame) = frame else {
            return Some((read.freeze(), trailers));
        };
        let data = match frame.ok()?.into_data() {
            Ok(data) => data,
            Err(frame) => {
                trailers = frame.into_trailers().ok();
                continue;
            }
        };
        if read.len() + data.len() > most {
            return None;
        }
        read.extend_from_slice(&data);
    }
}

/// The values of what an allow's `changes` give that `external`'s rule's limits read, in
/// their order: each name's first value once the changes are made, where the service gave
/// it, and none where it gave none, or took it off after. None where its limits read none.
fn kept(external: &CompiledExternal, changes: &[Change]) -> Option<Box<[Option<HeaderValue>]>> {
    if external.read.is_empty() {
        return None;
    }
    Some(
        external
            .read
            .iter()
            .map(|name| {
                let mut value = None;
                for change in changes {
                    match change {
                        Change::Remove(removed) if removed.as_str() == &**name => value = None,
                        Change::Add(added, given) if added.as_str() == &**name => {
                            value.get_or_insert_with(|| given.clone());
                        }
                        _ => {}
                    }
                }
                value
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use edgerush_config::UpstreamId;

    /// What a rule's limits read of an allow is each name's first value once its changes are
    /// made, where the service gave it, and nothing where it did not: never the client's own,
    /// whatever it sent.
    #[test]
    fn limits_read_what_the_service_gave_and_nothing_else() {
        let name = HeaderName::from_static;
        let value = HeaderValue::from_static;
        let external = |protocol| CompiledExternal {
            upstream: UpstreamId(0),
            protocol,
            timeout: std::time::Duration::from_millis(200),
            path: None,
            allowed_headers: Box::default(),
            allowed_response_headers: vec![name("x-account")].into(),
            read: vec!["x-account".into(), "x-tier".into(), "x-plan".into()].into(),
            forward_body: 0,
        };
        let http = external(ExternalProtocol::Http);
        let changes = Change::of_allow(
            &http,
            &[
                (name("x-account"), value("acme")),
                (name("x-account"), value("two")),
                (name("x-tier"), value("not copied")),
            ],
        );
        let read: Box<[_]> = [Some(value("acme")), None, None].into();
        assert_eq!(kept(&http, &changes), Some(read));
        // Set twice, the later; set then removed, none; only appended to, none.
        let changes = Change::granted(
            &[
                (name("x-account"), value("acme")),
                (name("x-account"), value("two")),
                (name("x-tier"), value("gold")),
            ],
            &[(name("x-plan"), value("p"))],
            &[name("x-tier")],
        );
        let grpc = external(ExternalProtocol::Grpc);
        let read: Box<[_]> = [Some(value("two")), None, None].into();
        assert_eq!(kept(&grpc, &changes), Some(read));
        let unread = CompiledExternal {
            read: Box::default(),
            ..grpc
        };
        assert_eq!(kept(&unread, &changes), None);
    }
}
