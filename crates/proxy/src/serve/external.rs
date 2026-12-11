//! A request's rule's external authorization service, asked whether the request may go on
//! once the rest of its auth has passed ([03 §5](../../docs/03-data-plane.md)): over HTTP,
//! a request of the client's method and path, with no body, which a 200 allows.
//!
//! The service is an upstream of the config, asked as any request to it is: its balancer
//! picks the endpoint, a place on it is taken, and the check is one exchange, held to the
//! rule's timeout and the request's own deadline. What it answers is read to a bound. It
//! fails closed: out of time, unreachable, full, failing, or answering what cannot be read,
//! the request is refused 503, never let through.

use super::logged::Logging;
use super::respond::{certified, established};
use super::{Body, Directed, Directing, Snapshot, Timing, Worker, at_endpoint, balance_of};
use crate::downstream::h1::connection::Answered;
use crate::forwarding::Client;
use crate::grpc::call::Call;
use crate::head::Forwarded;
use crate::metrics::Answer;
use crate::request::{Checking, check_target, resume};
use crate::request_body::RequestBody;
use crate::upstream::balancing::Unpicked;
use crate::upstream::h1::codec::Sending;
use crate::way_back;
use bytes::{Bytes, BytesMut};
use edgerush_config::CompiledExternal;
use edgerush_router::Fields;
use http::header::{AUTHORIZATION, CONTENT_LENGTH, HOST};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri, Version};
use http_body::Body as HttpBody;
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
    /// Its access-log record, if its listener logs.
    pub(super) logging: Option<Rc<Logging>>,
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
    /// Its allow: the values of the headers the rule copies, each of each name in the order
    /// the service gave them.
    Allowed(Vec<(HeaderName, HeaderValue)>),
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
    /// the service is not sent; `call`, the gRPC call it is, if it is one.
    pub(super) async fn ask<'c, H: Forwarded>(
        &self,
        listener: usize,
        client: &'c Client,
        head: &mut H,
        asking: Box<Asking>,
        nominated: &[HeaderName],
        call: Option<Call>,
    ) -> Asked<'c> {
        let Asking {
            snapshot,
            listener: came_on,
            checking,
            logging,
        } = *asking;
        let Some((rule, external)) = checking.rule(&snapshot.config) else {
            return Asked::Answered(
                self.proxy
                    .answer_to(listener, Answer::AuthInvalid, call)
                    .into(),
            );
        };
        // Its own clock, and never past the request's: whichever is first refuses it, by
        // its own reason.
        let ends = Instant::now() + external.timeout;
        let (until, own) = match Timing::of(call, Some(rule)).deadline {
            Some(deadline) if deadline < ends => (deadline, false),
            _ => (ends, true),
        };
        let asked = self.check(&snapshot, external, head, nominated, &checking);
        let heard = match tokio::time::timeout_at(until, asked).await {
            Ok(heard) => heard,
            Err(_) if own => Err(Answer::AuthExternalTimeout),
            Err(_) => Err(Answer::DeadlineExceeded),
        };
        let given = match heard {
            Ok(Heard::Allowed(given)) => given,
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
        let kept = kept(external, &given);
        let id = checking.id;
        let decided = snapshot
            .listeners
            .get(came_on)
            .copied()
            .flatten()
            .and_then(|position| snapshot.config.listeners().get(position))
            .ok_or(Answer::NoRoute)
            .and_then(|routed_on| {
                resume(
                    &snapshot.config,
                    routed_on,
                    head,
                    &mut crate::random::random,
                    checking,
                    &given,
                )
                .map_err(Answer::from)
            })
            .and_then(|decided| {
                self.proxy.directed(
                    &snapshot,
                    came_on,
                    client,
                    head,
                    decided,
                    &self.balancing,
                    logging.clone(),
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
            // Nothing else comes of a request whose auth has passed.
            Ok(
                Directing::FinalRecipient { .. }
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

    /// The check itself: an endpoint of the service's upstream, a place on it, one exchange
    /// and its answer read, as [`Heard`] or the reason there is none.
    async fn check<H: Forwarded>(
        &self,
        snapshot: &Snapshot,
        external: &CompiledExternal,
        head: &H,
        nominated: &[HeaderName],
        checking: &Checking,
    ) -> Result<Heard, Answer> {
        let unavailable = Answer::AuthExternalUnavailable;
        let upstream = external.upstream.0;
        let balance = balance_of(&self.balancing, snapshot, upstream).ok_or(unavailable)?;
        let destinations = snapshot.destinations.of(upstream);
        let zoned = snapshot.zoned(upstream);
        let (at, counted) = match self.proxy.chosen(&balance, destinations, zoned, false) {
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
        let parts = asked(head, external, authority, nominated, checking)
            .map_err(|_| Answer::AuthExternalInvalid)?;
        if let Some(counters) = self.proxy.metrics.upstream(balance.slot()) {
            counters.requests.inc();
        }
        let directed = Directed::to(balance, Arc::clone(endpoint), alone);
        let answered = self
            .attempt(
                &directed,
                endpoint,
                &parts,
                &[],
                Sending::Length(0),
                RequestBody::None,
                admitted,
                None,
                Timing::FIXED,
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
        match status.as_u16() {
            200 => {
                // Read only so that its connection can carry another check: one longer, or
                // one that fails, is let go of, and its connection with it.
                let _read = read(&mut body).await;
                let mut given = Vec::new();
                for name in &external.allowed_response_headers {
                    for value in headers.get_all(name) {
                        given.push((name.clone(), value.clone()));
                    }
                }
                Ok(Heard::Allowed(given))
            }
            300..=499 => {
                let body = read(&mut body).await.ok_or(Answer::AuthExternalInvalid)?;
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
}

/// The check sent about a request: its method — a WebSocket's extended CONNECT as the GET
/// it replaces — its normalised path after the rule's prefix, with its query; its host,
/// its `Authorization` and the headers the rule names but those its `Connection` named;
/// and no body.
fn asked<H: Forwarded>(
    head: &H,
    external: &CompiledExternal,
    authority: &http::uri::Authority,
    nominated: &[HeaderName],
    checking: &Checking,
) -> Result<http::request::Parts, crate::request::Rejection> {
    let target = check_target(head, external.path.as_deref())?;
    let target = Uri::from(target);
    let (mut parts, ()) = Request::new(()).into_parts();
    parts.method = if checking.websocket().is_some() {
        Method::GET
    } else {
        head.method().clone()
    };
    parts.uri = at_endpoint(&target, authority).ok_or(crate::request::Rejection::Target)?;
    parts.version = Version::HTTP_11;
    let host = head.host_value().or_else(|| {
        head.uri()
            .authority()
            .and_then(|authority| HeaderValue::from_str(authority.as_str()).ok())
    });
    if let Some(host) = host {
        parts.headers.insert(HOST, host);
    }
    let fields = head.fields();
    let mut copy = |name: &HeaderName| {
        if nominated.contains(name) {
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
        .insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
    Ok(parts)
}

/// `body` read to its end, if that is no more than [`MOST_ANSWER_BODY`] and it can be read.
async fn read(body: &mut Body) -> Option<Bytes> {
    let mut read = BytesMut::new();
    loop {
        let frame = std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await;
        let Some(frame) = frame else {
            return Some(read.freeze());
        };
        let Ok(data) = frame.ok()?.into_data() else {
            // Trailers: nothing of them is passed on.
            continue;
        };
        if read.len() + data.len() > MOST_ANSWER_BODY {
            return None;
        }
        read.extend_from_slice(&data);
    }
}

/// The values of what `given` holds that `external`'s rule's limits read, in their order,
/// each the first the service gave of its name: none where its limits read none.
fn kept(
    external: &CompiledExternal,
    given: &[(HeaderName, HeaderValue)],
) -> Option<Box<[Option<HeaderValue>]>> {
    if external.read.is_empty() {
        return None;
    }
    Some(
        external
            .read
            .iter()
            .map(|name| {
                given
                    .iter()
                    .find(|(given, _)| given.as_str() == &**name)
                    .map(|(_, value)| value.clone())
            })
            .collect(),
    )
}
