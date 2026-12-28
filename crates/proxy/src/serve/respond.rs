//! A request, from its head to its answer: directed by the config in force, admitted, and
//! answered by its upstream or by the data plane itself.

use super::external::Asked;
use super::logged::{Logging, logged, requester};
use super::pinned::{self, Pinning};
use super::tapped::Tapped;
use super::traced::{Sampled, Traced};
use super::{
    Body, Called, Connection, Directed, Directing, Handshake, Looking, Mirrored, Others, Pending,
    Proxy, Queued, Redirect, Shared, Snapshot, TUNNEL_IDLE, Timed, Timing, Toward, Worker,
    at_endpoint, balance_of, external,
};
use crate::balance::Tried;
use crate::connections::Kind;
use crate::downstream::h1::connection::{self as h1, Answered};
use crate::forwarding::{Client, Requester, Shown};
use crate::grpc::answer::{Answered as GrpcAnswered, is_grpc_answer};
use crate::grpc::call::Call;
use crate::hashing::Keyed;
use crate::head::Forwarded;
use crate::interim::Interim;
use crate::map_head::MapHead;
use crate::metrics::{Answer, LimitCounters};
use crate::random::{random, unguessable};
use crate::ratelimit::local::LocalLimiter;
use crate::ratelimit::synchronous::SyncLimiter;
use crate::ratelimit::{
    Established, KeyedBy, Limited, Limiter, LookUp, RATELIMIT, Refused, Undecided,
};
use crate::request::{Decision, Opening, Rejection, decide_noting};
use crate::request_body::{Counts, RequestBody};
use crate::routed::Through;
use crate::timers::{Alarm, Timers};
use crate::upstream::balancing::{self, Balancing, InFlight, Unpicked};
use crate::upstream::destination::ReuseIdentity;
use crate::upstream::h1::codec::Sending;
use crate::way_back;
use crate::websocket::{self, Key};
use arc_swap::Guard;
use edgerush_config::{
    Caller, CompiledMethod, CompiledRateLimiting, CompiledRule, RequestId, UpstreamProtocol,
};
use edgerush_filters::request_id;
use edgerush_filters::trace_context::{TRACEPARENT, TraceParent};
use edgerush_jwt::Verified;
use edgerush_router::Fields;
use http::uri::Authority;
use http::{HeaderName, HeaderValue, Method, Request, Response, Version};
use http_body::Body as HttpBody;
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::time::Instant;

/// Some of a rule's rate limits, as a request is under them: bit `n` of `marked` for the
/// rule's `n`th, and the config's limits' slots, by position.
#[derive(Clone, Copy)]
struct Under<'a> {
    rule: &'a CompiledRule,
    marked: u64,
    slots: &'a [usize],
}

/// Which of `rule`'s limits are dry runs, bit `n` for the `n`th.
fn dry_runs(rule: &CompiledRule) -> u64 {
    rule.limits
        .iter()
        .take(64)
        .enumerate()
        .filter(|(_, limit)| limit.dry_run)
        .fold(0, |marked, (at, _)| marked | 1 << at)
}

/// A worker's limiter, in the mode its config enforces limits in.
enum Limiting {
    /// Shared through the rate-limiting service.
    Asynchronous(Rc<Limiter>),
    /// The process's own.
    Local(Rc<LocalLimiter>),
    /// Each request asked of its keys' owners.
    Synchronous(Rc<SyncLimiter>),
}

impl Worker {
    /// Answers a request that came in on `listener`. `interim` is where the server that
    /// read it wants the upstream's interim answers, if it passes them on
    /// ([14 §5](../../docs/14-downstream-server.md)).
    ///
    /// Not itself `async`: a future of its own would hold the request as well as the
    /// future it hands it to, and every stream's task is made by copying it.
    pub(super) fn handle(
        self: Rc<Self>,
        listener: usize,
        client: Rc<Client>,
        request: Request<RequestBody>,
        interim: Option<Interim>,
    ) -> impl Future<Output = Answered<Body>> {
        let (head, body) = request.into_parts();
        // What the core adds is kept beside the map, in room the worker lends (14 §6).
        let head = MapHead::lent(head, &self.blocks);
        self.handle_head(listener, client, head, body, interim, None)
    }

    /// The record of a request that came in on `listener` from `client`, if its listener
    /// logs in `snapshot`, the config that routes it (03 §4), made from its head as it came
    /// (21 §4), if it is `sampled` (08 §3), or if someone watching may take it (08 §4). Any
    /// other looks at one entry and one flag.
    pub(super) fn logging<H: Forwarded>(
        &self,
        snapshot: &Snapshot,
        listener: usize,
        client: &Rc<Client>,
        head: &H,
        sampled: Option<Sampled>,
    ) -> Option<Rc<Logging>> {
        let tapped = if self.proxy.taps.on() {
            snapshot.logged_listener(listener).and_then(|compiled| {
                Tapped::of(self, snapshot, requester(compiled, client, head), head)
            })
        } else {
            None
        };
        if sampled.is_none()
            && tapped.is_none()
            && !matches!(snapshot.logs.get(listener), Some(Some(_)))
        {
            return None;
        }
        let worker = self.me.upgrade()?;
        Logging::start(&worker, snapshot, listener, client, head, sampled, tapped)
    }

    /// The same for a request's head of whatever kind: a map, or the raw head our own
    /// server reads ([14 §6](../../docs/14-downstream-server.md)). Over HTTP/1 the answer is
    /// counted once the server says whose head went, `owed` keeping it till then.
    pub(super) async fn handle_head<H: Forwarded>(
        self: Rc<Self>,
        listener: usize,
        client: Rc<Client>,
        head: H,
        body: RequestBody,
        interim: Option<Interim>,
        owed: Option<Rc<Connection>>,
    ) -> Answered<Body> {
        let came_in = Instant::now();
        // First, so that every answer the core gives, its own included, carries it; with
        // the snapshot it was decided on, which the request is directed by.
        let (snapshot, id) = self.proxy.identify(listener);
        // Its access-log record, if its listener logs: made where the head is in hand
        // already, and handed back here for the answer to end. Made here, the head would be
        // borrowed in this future as well and kept in it, and the future no longer made in
        // its slot (14 §3).
        let logging = Cell::new(None);
        // What its rule's CORS has the gateway's own answers to it say, handed back as its
        // record is, once it has reached a rule with CORS.
        let sharing = Cell::new(None);
        let mut answered = self
            .respond_to(
                snapshot,
                listener,
                &client,
                head,
                body,
                interim,
                id.as_ref(),
                &logging,
                &sharing,
            )
            .await;
        if let Some(shared) = sharing.take() {
            share(&mut answered, &shared);
        }
        self.proxy.say_last(listener, &mut answered, id);
        let took = u64::try_from(came_in.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let logging = logging.take();
        match owed {
            Some(connection) => {
                connection.owe(answered.status(), took, came_in, logging.as_ref());
            }
            None => {
                if let Some(counters) = self.proxy.metrics.listener(listener) {
                    counters.responded(answered.status(), took);
                }
            }
        }
        // Last, so that it counts what goes of the answer and ends with it.
        if let Some(logging) = logging {
            logging.answered(&answered);
            answered = logged(answered, logging);
        }
        answered
    }

    /// How a request from `client` fares against the rate limits of `rule` it is under,
    /// `limited` marking them: undecided, never admitted unlimited, with no thread to
    /// decide them with.
    fn rate_limits(&self, rule: &CompiledRule, limited: u64, client: KeyedBy<'_>) -> Limited {
        match self.limiting() {
            Some(Limiting::Asynchronous(limiter)) => {
                limiter.decide_all(&rule.limits, limited, client)
            }
            Some(Limiting::Local(limiter)) => limiter.decide_all(&rule.limits, limited, client),
            Some(Limiting::Synchronous(limiter)) => {
                limiter.decide_all(&rule.limits, limited, client)
            }
            None => Limited::Undecided(Undecided::Unavailable),
        }
    }

    /// Counts a request under those of `rule`'s limits that `marked` marks, bit `n` for
    /// the `n`th, in the counter `which` picks; `slots` are the limits' slots by position.
    fn count_limits(
        &self,
        rule: &CompiledRule,
        marked: u64,
        slots: &[usize],
        which: fn(&LimitCounters) -> &edgerush_telemetry::Counter,
    ) {
        let mut marked = marked;
        while marked != 0 {
            let at = marked.trailing_zeros() as usize;
            marked &= marked - 1;
            if let Some(limit) = rule.limits.get(at)
                && let Some(&slot) = slots.get(limit.position)
                && let Some(counters) = self.proxy.metrics.limit(slot)
            {
                which(counters).inc();
            }
        }
    }

    /// Decides a request from `client` under the dry runs it is `under`, each on its own,
    /// never holding it up: one with room is charged and counts it admitted; one without
    /// counts it `dry_run_refused` and lets it go on. A key held no fresh copy of is asked
    /// about, in places dry runs have of their own, and counted when the answer comes; one
    /// not decided — no place, no time, no thread to decide it — counts `dry_run_uncounted`.
    fn dry_run(&self, under: Under<'_>, client: KeyedBy<'_>) {
        let limiting = self.limiting();
        let mut marked = under.marked;
        while marked != 0 {
            let at = marked.trailing_zeros() as usize;
            let one = marked.isolate_lowest_one();
            marked &= marked - 1;
            let slot = under
                .rule
                .limits
                .get(at)
                .and_then(|limit| under.slots.get(limit.position).copied());
            // Admitted, refused, or neither.
            let count = move |proxy: &Proxy, admitted: Option<bool>| {
                if let Some(counters) = slot.and_then(|slot| proxy.metrics.limit(slot)) {
                    match admitted {
                        Some(true) => counters.admitted.inc(),
                        Some(false) => counters.dry_run_refused.inc(),
                        None => counters.dry_run_uncounted.inc(),
                    }
                }
            };
            let missing = Cell::new(0);
            let client = KeyedBy {
                missing: Some(&missing),
                ..client
            };
            let limited = match &limiting {
                Some(Limiting::Asynchronous(limiter)) => {
                    limiter.decide_dry_run(&under.rule.limits, one, client)
                }
                // Decided alone, and charged only if there is room: what a dry run is.
                Some(Limiting::Local(limiter)) => {
                    limiter.decide_all(&under.rule.limits, one, client)
                }
                // Asked of its owner alone, as any request is, in a place dry runs have of
                // their own.
                Some(Limiting::Synchronous(limiter)) => {
                    limiter.decide_dry_run(&under.rule.limits, one, client)
                }
                None => Limited::Undecided(Undecided::Unavailable),
            };
            // No key: let through uncounted, as an enforced limit lets it through.
            if missing.get() & one != 0 {
                if let Some(counters) = slot.and_then(|slot| self.proxy.metrics.limit(slot)) {
                    counters.unkeyed.inc();
                }
                continue;
            }
            match limited {
                Limited::Admit => count(&self.proxy, Some(true)),
                Limited::Refuse(_) => count(&self.proxy, Some(false)),
                Limited::Later(decided) => {
                    let proxy = Arc::clone(&self.proxy);
                    let _counted = tokio::task::spawn_local(async move {
                        let decided = decided.decided().await;
                        count(&proxy, decided.ok().map(|decided| decided.admitted));
                    });
                }
                Limited::Undecided(_) => count(&self.proxy, None),
            }
        }
    }

    /// The answer to a request its rate limits did not decide, for `why`: the gateway's own
    /// trouble, 503 with `Retry-After: 1`, counted by why, never a 429.
    fn undecided(&self, listener: usize, why: Undecided, call: Option<Call>) -> Response<Body> {
        let answer = match why {
            Undecided::Full => Answer::RateLimitFull,
            Undecided::Timeout => Answer::RateLimitTimeout,
            Undecided::Unavailable => Answer::RateLimitUnavailable,
        };
        let mut response = self.proxy.answer_to(listener, answer, call);
        response.headers_mut().insert(
            http::header::RETRY_AFTER,
            http::HeaderValue::from_static("1"),
        );
        response
    }

    /// The answer to a request from `client` that the rate limits it is `under` refused,
    /// by the limit that answers it — of those with no key, if one refused, the one that
    /// waits longest; otherwise the one of all that waits longest (06 §2): its status, 429,
    /// or 503 for a limit with no key that says so; `Retry-After` in whole seconds, rounded
    /// up and at least one, for as long as it waits; and on a 429 `RateLimit` naming it, none
    /// left, for as long. A gRPC call is answered `RESOURCE_EXHAUSTED` for a 429, which says
    /// no more; `UNAVAILABLE` for a 503, with `grpc-retry-pushback-ms` for as long as it
    /// waits. Counted under each limit that refused it:
    /// as its decision `said`, where it did (local mode); otherwise as `told`, where the
    /// service pod that decided it said, by position among its keys, or else as the copies
    /// have them.
    fn refused(
        &self,
        listener: usize,
        under: Under<'_>,
        client: KeyedBy<'_>,
        call: Option<Call>,
        said: Option<Refused>,
        told: &[(usize, u64)],
    ) -> Response<Body> {
        let refusal = match (said, self.limiting()) {
            (Some(said), _) => said.of(&under.rule.limits),
            (None, Some(Limiting::Asynchronous(limiter))) => {
                limiter.refusal(&under.rule.limits, under.marked, client, told)
            }
            (None, Some(Limiting::Synchronous(limiter))) => {
                limiter.refusal(&under.rule.limits, under.marked, client, told)
            }
            (None, _) => return self.proxy.answer_to(listener, Answer::RateLimited, call),
        };
        let busy = refusal
            .longest
            .is_some_and(|(limit, _)| limit.status == 503);
        let answer = if busy {
            Answer::RateLimitedBusy
        } else {
            Answer::RateLimited
        };
        let mut response = self.proxy.answer_to(listener, answer, call);
        self.count_limits(under.rule, refusal.by, under.slots, |counters| {
            &counters.refused
        });
        if call.is_none()
            && let Some((limit, wait)) = refusal.longest
        {
            let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
            let seconds = HeaderValue::from(seconds.max(1));
            let mut field = Vec::with_capacity(limit.quoted.len() + 7 + seconds.len());
            field.extend_from_slice(limit.quoted.as_bytes());
            field.extend_from_slice(b";r=0;t=");
            field.extend_from_slice(seconds.as_bytes());
            let headers = response.headers_mut();
            // A name is printable ASCII, so the field always makes a header value. A 503
            // says the service is busy, not that the client is over a quota of its own:
            // `RateLimit` describes a quota, and goes on a 429 alone.
            if !busy && let Ok(field) = HeaderValue::from_bytes(&field) {
                headers.insert(RATELIMIT, field);
            }
            headers.insert(http::header::RETRY_AFTER, seconds);
        }
        // A gRPC call has no `Retry-After`: refused as busy, `UNAVAILABLE`, which clients
        // commonly retry, it says when by gRPC's own pushback (gRFC A6), which a retrying
        // client waits out rather than coming straight back.
        if call.is_some()
            && busy
            && let Some((_, wait)) = refusal.longest
        {
            let millis = wait.as_millis() + u128::from(wait.subsec_nanos() % 1_000_000 > 0);
            response.headers_mut().insert(
                HeaderName::from_static("grpc-retry-pushback-ms"),
                HeaderValue::from(u64::try_from(millis).unwrap_or(u64::MAX)),
            );
        }
        response
    }

    /// The worker's limiter for its config's mode, if the mode enforces limits and they were
    /// started.
    fn limiting(&self) -> Option<Limiting> {
        match self.proxy.current.load().config.rate_limiting() {
            CompiledRateLimiting::Asynchronous(_) => self.limiter().map(Limiting::Asynchronous),
            CompiledRateLimiting::Local { .. } => self.local_limiter().map(Limiting::Local),
            CompiledRateLimiting::Synchronous(_) => self.sync_limiter().map(Limiting::Synchronous),
            CompiledRateLimiting::Off => None,
        }
    }

    /// Lets go of a limiter in the synchronous mode that the running config no longer asks
    /// with — the mode left, or its section changed — and with it its streams to every pod
    /// and its hold on the old process, whose probe thread then ends. Only a request in the
    /// synchronous mode looks at the limiter otherwise, so the worker's sweep does it.
    pub(super) fn let_go_of_old_limits(&self) {
        let old = match &*self.sync_limiter.borrow() {
            Some((_, limiter)) => match self.proxy.sync_limits().1 {
                Some(process) => !limiter.is_on(&process),
                None => true,
            },
            None => false,
        };
        if old {
            drop(self.sync_limiter.borrow_mut().take());
        }
    }

    /// The worker's limiter in the synchronous mode, made when first needed and again when
    /// the process's side of it is replaced; `None` before rate limits are started.
    fn sync_limiter(&self) -> Option<Rc<SyncLimiter>> {
        let generation = self.proxy.current.load().generation;
        let mut held = self.sync_limiter.borrow_mut();
        if let Some((made_for, limiter)) = held.as_ref()
            && *made_for == generation
        {
            return Some(Rc::clone(limiter));
        }
        let (snapshot, process) = self.proxy.sync_limits();
        let Some(process) = process else {
            *held = None;
            return None;
        };
        // A reload that asks as before keeps the worker's streams.
        if let Some((_, limiter)) = held.as_ref()
            && limiter.is_on(&process)
        {
            let limiter = Rc::clone(limiter);
            *held = Some((snapshot.generation, Rc::clone(&limiter)));
            return Some(limiter);
        }
        let limiter = SyncLimiter::new(process, usize::from(self.position));
        *held = Some((snapshot.generation, Rc::clone(&limiter)));
        Some(limiter)
    }

    /// The worker's limiter in local mode, made when first needed and again when the
    /// process's keys are replaced; `None` before rate limits are started.
    fn local_limiter(&self) -> Option<Rc<LocalLimiter>> {
        let generation = self.proxy.current.load().generation;
        let mut held = self.local_limiter.borrow_mut();
        if let Some((made_for, limiter)) = held.as_ref()
            && *made_for == generation
        {
            return Some(Rc::clone(limiter));
        }
        let (snapshot, process) = self.proxy.local_limits();
        let Some(process) = process else {
            *held = None;
            return None;
        };
        if let Some((_, limiter)) = held.as_ref()
            && limiter.is_on(&process)
        {
            let limiter = Rc::clone(limiter);
            *held = Some((snapshot.generation, Rc::clone(&limiter)));
            return Some(limiter);
        }
        let limiter = LocalLimiter::new(process, usize::from(self.position));
        *held = Some((snapshot.generation, Rc::clone(&limiter)));
        Some(limiter)
    }

    /// The worker's limiter, made when first needed and again when the process's thread is
    /// replaced; `None` with no thread to decide with: no service, which a config that
    /// limits always names, or rate limits not started.
    fn limiter(&self) -> Option<Rc<Limiter>> {
        let generation = self.proxy.current.load().generation;
        let mut held = self.limiter.borrow_mut();
        if let Some((made_for, limiter)) = held.as_ref()
            && *made_for == generation
        {
            return Some(Rc::clone(limiter));
        }
        let (snapshot, hub) = self.proxy.hub();
        let (Some(service), Some(hub)) = (snapshot.config.rate_limit_service(), hub) else {
            if let Some((_, old)) = held.take() {
                old.stop();
            }
            return None;
        };
        if let Some((_, limiter)) = held.as_ref()
            && limiter.is_on(&hub)
        {
            let limiter = Rc::clone(limiter);
            *held = Some((snapshot.generation, Rc::clone(&limiter)));
            return Some(limiter);
        }
        if let Some((_, old)) = held.take() {
            old.stop();
        }
        let limiter = Limiter::new(service, hub, usize::from(self.position));
        *held = Some((snapshot.generation, Rc::clone(&limiter)));
        Some(limiter)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "each is a different thing the request needs, as for `through_h1`"
    )]
    async fn respond_to<H: Forwarded>(
        &self,
        snapshot: Guard<Arc<Snapshot>>,
        listener: usize,
        client: &Rc<Client>,
        mut head: H,
        mut body: RequestBody,
        interim: Option<Interim>,
        id: Option<&HeaderValue>,
        handed: &Cell<Option<Rc<Logging>>>,
        sharing: &Cell<Option<Shared>>,
    ) -> Answered<Body> {
        // Its trace, from its head as it came, if the data plane traces (08 §3).
        let traced = snapshot
            .config
            .tracing()
            .and_then(|tracing| Traced::of(tracing, &head.fields()));
        let sampled = traced.and_then(|traced| traced.sampled);
        // Its record, from its head as it came, and its body counted for it (21 §4).
        // Only ever moved from here on, never borrowed, so that this future keeps it no longer
        // than until `direct` takes it (14 §3).
        let logging = match self.logging(&snapshot, listener, client, &head, sampled) {
            Some(logging) => {
                logging.identified(id);
                handed.set(Some(Rc::clone(&logging)));
                body = RequestBody::counted(body, Rc::clone(&logging) as Rc<dyn Counts>);
                Some(logging)
            }
            None => None,
        };
        if let Some(traced) = traced
            && let Err(rejection) = traced.clear(&mut head)
        {
            let call = Call::of(head.version(), head.method(), head.outgoing(), Instant::now);
            return self
                .proxy
                .answer_to(listener, rejection.into(), call)
                .into();
        }
        let unsampled = traced.and_then(|traced| traced.unsampled);
        // A request's trailers go no further than the gateway (03 §11): its body ends
        // where they would come, for the upstream, a retry and a mirror alike.
        body.drop_trailers();
        // How the body is to be sent on, worked out from what arrived and before `direct`
        // takes the hop-by-hop fields off it — and before the body itself is touched,
        // because the path is chosen while there is still nothing to undo.
        let mut sending = sending_for(&head, &body);
        // A gRPC call is answered as one, the gateway's own answers included; read from the
        // head as the client sent it, before any filter touches it (15 §6).
        let mut call = Call::of(head.version(), head.method(), head.outgoing(), Instant::now);
        let deadline = call.and_then(|call| call.deadline());
        if deadline.is_some_and(|deadline| deadline <= Instant::now()) {
            return self
                .proxy
                .answer_to(listener, Answer::DeadlineExceeded, call)
                .into();
        }
        // What this request's own `Connection` named, read before routing takes the
        // hop-by-hop fields off the head. Afterwards there is nothing left to read them
        // from and everything it named looks like an ordinary field, so a trailer of that
        // name would travel on ([13 §4](../../docs/13-http1-upstream.md)).
        let nominated = crate::hop_by_hop::nominated(head.outgoing());
        // What its rule's service's allow gave that its limits read, if it was asked: held
        // only until they have decided, in a block of its own, so that no wait after holds
        // it (14 §3).
        let mut directed;
        {
            let kept;
            // The client, for the limits: handed back by a check, so that its wait holds
            // none (`ask`).
            let from: &Client;
            let directing = {
                // In a block of its own, which waits for nothing, so that no request's
                // future holds it.
                let bridged = Cell::new(None);
                let directing = self.proxy.direct(
                    snapshot,
                    listener,
                    client,
                    &mut head,
                    id,
                    &self.balancing,
                    logging,
                    unsampled,
                    sharing,
                    &bridged,
                );
                // A grpc-web call its rule bridged is a gRPC call from here on, answered as
                // one whatever answers it, its body decoded as it comes for all that reads
                // it after (03 §5).
                if let Some(made) = bridged.get() {
                    call = Some(Call::bridged(made, Instant::now));
                    if made.text_body {
                        body = RequestBody::web_text(body);
                        // Its decoded length is known only at its end.
                        if matches!(sending, Sending::Length(length) if length > 0) {
                            sending = Sending::Chunked;
                        }
                    }
                    if call
                        .and_then(|call| call.deadline())
                        .is_some_and(|deadline| deadline <= Instant::now())
                    {
                        return self
                            .proxy
                            .answer_to(listener, Answer::DeadlineExceeded, call)
                            .into();
                    }
                }
                directing
            };
            (directed, kept, from) = match directing {
                Ok(Directing::Upstream(directed)) => (directed, None, &**client),
                Ok(Directing::Redirect(redirect)) => {
                    return self.proxy.redirect(listener, redirect, call).into();
                }
                Ok(Directing::Preflight { rule, preflight }) => {
                    return self.proxy.preflight(listener, &rule, &preflight).into();
                }
                Ok(Directing::Challenged { answer, challenge }) => {
                    let mut response = self.proxy.answer_to(listener, answer, call);
                    if call.is_none()
                        && let Some(challenge) = challenge
                    {
                        response
                            .headers_mut()
                            .insert(http::header::WWW_AUTHENTICATE, challenge);
                    }
                    return response.into();
                }
                Ok(Directing::FinalRecipient { options }) => {
                    let mut response = self.proxy.answer(listener, Answer::MaxForwards);
                    // A map takes every field it is given: nothing here fails.
                    let _made = way_back::final_recipient_answer(&mut response, options);
                    return response.into();
                }
                // Boxed: a future is as big as its biggest state, and every request would
                // otherwise carry room for the wait on the service.
                Ok(Directing::Check(asking)) => {
                    match Box::pin(self.ask(
                        listener, client, &mut head, &mut body, sending, asking, &nominated, call,
                    ))
                    .await
                    {
                        Asked::Allowed {
                            directed,
                            kept,
                            client,
                        } => (directed, kept, client),
                        Asked::Answered(answered) => return answered,
                    }
                }
                Err(answer) => return self.proxy.answer_to(listener, answer, call).into(),
            };
            // Whatever the gateway answers it with from here on, a limit's refusal or its
            // upstream's failing, says of CORS what its backend's answer would (03 §5).
            if let Some(rule) = &directed.rule
                && rule.cors.is_some()
            {
                sharing.set(Some(Shared {
                    rule: Arc::clone(rule),
                    origin: directed.origin.clone(),
                }));
            }
            // The rate limits it is under, if any: decided at once from the worker's copies, or,
            // for keys it holds no fresh copy of, by a service pod (06 §4).
            // Dry runs are decided apart, once the others admit it (06 §2).
            if directed.limited != 0
                && let Some(rule) = &directed.rule
                && let Some(address) = directed.client
            {
                let requester = Requester {
                    address,
                    peer: from.peer().map(|peer| peer.ip()),
                };
                let slots = directed.limit_slots.as_deref().unwrap_or_default();
                let established = established(rule, directed.verified.as_deref(), directed.caller);
                let certificate = certified(rule, from);
                let given = given(rule, kept.as_deref());
                let dry = directed.limited & dry_runs(rule);
                let enforced = directed.limited & !dry;
                if enforced != 0 {
                    // With the request's fields, for a limit keyed by a header (07 §2).
                    let missing = Cell::new(0);
                    let limited = self.rate_limits(
                        rule,
                        enforced,
                        KeyedBy {
                            client: requester,
                            fields: Some(&LookUp(head.outgoing())),
                            established,
                            certificate,
                            external: given,
                            missing: Some(&missing),
                        },
                    );
                    // Each limit it has no key for let it through uncounted, whatever the others
                    // make of it (06 §2).
                    let unkeyed = missing.get();
                    self.count_limits(rule, unkeyed, slots, |counters| &counters.unkeyed);
                    let (admitted, said, told) = match limited {
                        Limited::Admit => (true, None, None),
                        Limited::Refuse(said) => (false, said, None),
                        Limited::Later(decided) => match decided.decided().await {
                            Ok(decided) => (decided.admitted, None, Some(decided.refused_by)),
                            Err(why) => return self.undecided(listener, why, call).into(),
                        },
                        Limited::Undecided(why) => {
                            return self.undecided(listener, why, call).into();
                        }
                    };
                    let under = Under {
                        rule,
                        marked: enforced,
                        slots,
                    };
                    if !admitted {
                        let told = told.as_deref().unwrap_or_default();
                        let by = KeyedBy {
                            client: requester,
                            fields: Some(&LookUp(head.outgoing())),
                            established,
                            certificate,
                            external: given,
                            missing: None,
                        };
                        return self.refused(listener, under, by, call, said, told).into();
                    }
                    self.count_limits(rule, enforced & !unkeyed, slots, |counters| {
                        &counters.admitted
                    });
                }
                if dry != 0 {
                    let under = Under {
                        rule,
                        marked: dry,
                        slots,
                    };
                    let by = KeyedBy {
                        client: requester,
                        fields: Some(&LookUp(head.outgoing())),
                        established,
                        certificate,
                        external: given,
                        missing: None,
                    };
                    self.dry_run(under, by);
                }
            }
        }
        // Its deadline counts from here, a wait in its backend's queue among what it bounds
        // (25 §5).
        let timing = Timing::of(call, directed.rule.as_deref());
        // Admitted: a request that found its backend full waits in its queue now, charged,
        // and what its copies' looks chose is taken once it has its endpoint; what its own
        // look chose is taken now (25 §5). Only a request under a rate limit, or one that
        // queued, looked.
        // The line is held only for the wait: a local moved out of stays in the future to
        // the end of its scope, and kept across the waits after this one, it would be
        // in every request's future (14 §3).
        let waited = match directed.take_line() {
            Some(queued) => {
                let waiting = self.wait_in_line(&mut directed, &mut head, *queued, timing.deadline);
                if let Err(answer) = Box::pin(waiting).await {
                    return self.proxy.answer_to(listener, answer, call).into();
                }
                true
            }
            None => false,
        };
        if (directed.limited != 0 || waited)
            && let Err(answer) = self.proxy.aim(&mut directed, &mut head)
        {
            return self.proxy.answer_to(listener, answer, call).into();
        }
        // A WebSocket that an HTTP/2 or HTTP/3 client asks for holds a backend of its own
        // beside the client's one connection, which may carry a hundred: it counts as one
        // of the worker's connections for as long as it is open, and is refused, before
        // anything goes upstream, while the worker or the listener has no room for one,
        // as a connection would not be accepted then (03 §9).
        if let Some(handshake) = &directed.websocket
            && handshake.on_a_stream()
            && let Some(connections) = &self.connections
        {
            let Some(held) = connections.take(usize::from(self.position), listener, Kind::Tcp)
            else {
                return self.proxy.answer_to(listener, Answer::NoRoom, call).into();
            };
            handshake.held.set(Some(held));
        }

        // Credentials can bind the upstream socket to this client, even when the
        // response is successful. Decide after rule filters and before the client
        // dispatches. On HTTP/2 there is no connection of one client's to bind them to,
        // and they are not sent at all (15 §5).
        let multiplexed = directed.endpoint.protocol() == UpstreamProtocol::Http2;
        if crate::upstream::auth::carries_credentials(head.outgoing()) {
            if multiplexed {
                return self
                    .proxy
                    .answer_to(listener, Answer::ConnectionAuth, call)
                    .into();
            }
            if let Err(rejection) = head.close_connection() {
                return self
                    .proxy
                    .answer_to(listener, rejection.into(), call)
                    .into();
            }
        }

        // What asks the backend to switch is the gateway's own, its key included: in place
        // of the client's `Upgrade`, `Connection` (a `close` for credentials among it: a
        // refused handshake's connection is kept from the pool instead) and key (19 §2).
        if let Some(handshake) = &mut directed.websocket {
            handshake.server.clone_from(&interim);
            let asked = match &handshake.toward {
                // An extended CONNECT to an HTTP/1.1 backend is RFC 6455's GET (19 §3).
                Toward::Upgrade(ours) => {
                    if head.method() != Method::GET {
                        head.set_method(Method::GET);
                    }
                    head.set_field(http::header::UPGRADE, websocket::WEBSOCKET)
                        .and_then(|()| {
                            head.set_field(http::header::CONNECTION, websocket::UPGRADE_OPTION)
                        })
                        .and_then(|()| {
                            head.set_field(http::header::SEC_WEBSOCKET_KEY, ours.value())
                        })
                }
                // An extended CONNECT has no key (RFC 8441 §5); its method is the
                // exchange's to write.
                Toward::Connect => head.remove_where(|name| {
                    name.eq_ignore_ascii_case(http::header::SEC_WEBSOCKET_KEY.as_str().as_bytes())
                }),
            };
            if let Err(rejection) = asked {
                return self
                    .proxy
                    .answer_to(listener, rejection.into(), call)
                    .into();
            }
        }

        // Before either client looks for a connection or opens one: a place is what
        // entitles a request to a connection, so it is taken before one is sought. The same
        // bound whichever client carries the request, so that the two are compared doing
        // the same work ([14 §2](../../docs/14-downstream-server.md)).
        let admitted = match self.admit(&directed.upstream, directed.alone) {
            Ok(admitted) => admitted,
            Err(refused) => return self.proxy.answer_to(listener, refused, call).into(),
        };
        // Sent from here on: its first try goes now, whatever becomes of it, and nothing
        // above refused it (08 §1, C43).
        if let Some(counters) = self.proxy.metrics.upstream(directed.upstream.slot()) {
            counters.requests.inc();
            if let Some(pinning) = &directed.pinning {
                pinning.count(counters);
            }
            if let Some(keyed) = &directed.keyed {
                counters.hashed(keyed.went());
            }
        }
        let admitted = admitted.counting(directed.counted.take());
        let body = if directed.mirrors.is_empty() {
            body
        } else {
            let mirrors = std::mem::take(&mut directed.mirrors);
            self.mirror(
                mirrors,
                directed.alone,
                &head,
                &nominated,
                sending,
                body,
                directed.logging.as_deref(),
                directed.tells_trace,
            )
        };
        let retry = directed.rule.as_ref().and_then(|rule| rule.retry());
        let outcome = match retry {
            // Only a rule that asks pays for keeping the body and the loop around it.
            // Boxed: a future is as big as its biggest state, and every request would
            // otherwise carry room for the retry loop's.
            Some(retry) => {
                Box::pin(self.with_retries(
                    &directed, &mut head, &nominated, sending, body, admitted, interim, timing,
                    retry,
                ))
                .await
            }
            None => {
                if let Err(answer) = directed.begin_try(&mut head) {
                    return self.proxy.answer_to(listener, answer, call).into();
                }
                let endpoint = Arc::clone(&directed.endpoint);
                let outcome = self
                    .attempt(
                        &directed, &endpoint, &head, &nominated, sending, body, admitted, interim,
                        timing,
                    )
                    .await;
                directed.tried(&outcome);
                outcome
            }
        };
        if outcome.is_ok()
            && let Some(logging) = &directed.logging
        {
            logging.upstream_answered();
        }
        // Compressed once it is known to be the one its client gets, a retry's or not: never
        // a call's, whose messages say for themselves how they are compressed, nor a
        // handshake's (03 §5).
        let outcome = match directed
            .rule
            .as_deref()
            .and_then(|rule| rule.compression.as_ref())
        {
            Some(compression) if call.is_none() && directed.websocket.is_none() => outcome
                .and_then(|answered| {
                    self.compressed(listener, compression, &directed, head.method(), answered)
                }),
            _ => outcome,
        };
        // Its client pinned to the endpoint that answered, on whichever try, with whatever
        // it answered: an answer of the gateway's own pins no one (03 §6).
        let outcome = match &directed.pinning {
            Some(pinning) => outcome.and_then(|mut answered| {
                pinning.say(&mut answered)?;
                Ok(answered)
            }),
            None => outcome,
        };
        match outcome {
            // A gRPC call's answer that is gRPC's own ends with one status, whatever becomes
            // of it; any other answer goes on as it came, for the client to read (15 §6).
            // Only the answer that goes to the client: one a retry set aside is not counted.
            Ok(Answered::Map(response))
                if call.is_some() && is_grpc_answer(response.status(), response.headers()) =>
            {
                let (parts, body) = response.into_parts();
                let called = Called {
                    proxy: Arc::clone(&self.proxy),
                    listener,
                    logging: directed.logging.clone(),
                };
                let answered = GrpcAnswered::counted(body, &parts.headers, timing.deadline, called);
                let mut parts = parts;
                let mut body = Body::Grpc(Box::new(answered));
                // A bridged call's is said as grpc-web, for its client to read (03 §5).
                if let Some(web) = call.and_then(|call| call.web()) {
                    let native = parts
                        .headers
                        .get(http::header::CONTENT_TYPE)
                        .map(HeaderValue::as_bytes)
                        .unwrap_or_default();
                    let said = edgerush_filters::grpc_web::answer_type(native, web.text);
                    // Made of what a field held: it is one.
                    if let Ok(said) = HeaderValue::from_bytes(&said) {
                        parts.headers.insert(http::header::CONTENT_TYPE, said);
                    }
                    parts.headers.remove(http::header::CONTENT_LENGTH);
                    body = Body::Web(Box::new(crate::grpc::web::Answering::new(body, web.text)));
                }
                Answered::Map(Response::from_parts(parts, body))
            }
            // Any other answer is cut off where its deadline passes, as one that failed.
            Ok(answered) => match timing.deadline {
                Some(deadline) => timed(answered, deadline, &self.timers),
                None => answered,
            },
            Err(answer) => self.proxy.answer_to(listener, answer, call).into(),
        }
    }
}

impl Worker {
    /// Waits in its backend's queue, `queued`, for an endpoint with room, for a request that
    /// found every one full or others waiting already (25 §5), and sends `directed` and
    /// `head` to the one it takes once a call finds it. Refused once the queue's wait runs
    /// out, `backend_queue_timeout`; once the request's own `deadline` passes, if that is
    /// first, as anywhere; and if the queue filled since the request looked at it, charged
    /// by then, `backend_queue_full`. A request whose client goes is dropped while it
    /// waits, and leaves the line.
    async fn wait_in_line<H: Forwarded>(
        &self,
        directed: &mut Directed,
        head: &mut H,
        queued: Queued,
        deadline: Option<Instant>,
    ) -> Result<(), Answer> {
        let counters = self.proxy.metrics.upstream(directed.upstream.slot());
        let Some(in_line) = edgerush_protection::Queue::join(&queued.line, queued.terms.size)
        else {
            if let Some(counters) = counters {
                counters.queue_full.inc();
            }
            return Err(Answer::BackendQueueFull);
        };
        if let Some(counters) = counters {
            counters.queued.inc();
        }
        let began = Instant::now();
        // The earlier of the two clocks, and whether it is the queue's own.
        let (until, queues) = match (began.checked_add(queued.terms.timeout), deadline) {
            (Some(over), Some(deadline)) if deadline <= over => (Some(deadline), false),
            (Some(over), _) => (Some(over), true),
            (None, deadline) => (deadline, false),
        };
        let was = Rc::clone(&directed.upstream);
        let retries = directed.others.is_some();
        let pinning = directed.pinning.as_deref();
        let keyed = directed.keyed.as_deref();
        let waiting = in_line.wait(|| self.take_in_line(&queued, &was, retries, pinning, keyed));
        let outcome = match until {
            Some(until) => tokio::time::timeout_at(until, waiting).await.ok(),
            None => Some(waiting.await),
        };
        let waited = || {
            if let Some(counters) = counters {
                counters.waited(u64::try_from(began.elapsed().as_nanos()).unwrap_or(u64::MAX));
            }
        };
        let taken = match outcome {
            Some(Ok(taken)) => taken,
            Some(Err(answer)) => return Err(answer),
            None if queues => {
                waited();
                if let Some(counters) = counters {
                    counters.queue_timeout.inc();
                }
                return Err(Answer::BackendQueueTimedOut);
            }
            None => {
                waited();
                return Err(Answer::DeadlineExceeded);
            }
        };
        waited();
        let target = at_endpoint(head.uri(), &taken.authority).ok_or(Answer::BadTarget)?;
        head.set_uri(target);
        directed.upstream = taken.upstream;
        directed.endpoint = taken.destination;
        directed.counted = Some(taken.counted);
        directed.pinning = taken.pinning;
        directed.keyed = taken.keyed;
        match taken.others {
            Some(others) => directed.others = Some(others),
            None => {
                if let Some(others) = &mut directed.others {
                    others.first = taken.at;
                }
            }
        }
        Ok(())
    }

    /// What a request called in `queued`'s line takes: an endpoint of its upstream, `was`,
    /// picked by this worker's balancer on the snapshot current now: after a reload the
    /// upstream of `was`'s name, and with it, for a request that may be sent again
    /// (`retries`), where else it may go. The one its client is pinned to, `pinning`, first,
    /// if it has room, then its key's, if it is `keyed`. None while every endpoint is full, to
    /// wait again; refused if the upstream has gone, or has no endpoint.
    fn take_in_line(
        &self,
        queued: &Queued,
        was: &balancing::Upstream,
        retries: bool,
        pinning: Option<&Pinning>,
        keyed: Option<&Keyed>,
    ) -> Option<Result<Taken, Answer>> {
        let snapshot = self.proxy.current.load();
        let reloaded = snapshot.generation != queued.generation;
        let position = if reloaded {
            snapshot
                .config
                .upstreams()
                .iter()
                .position(|upstream| upstream.name == was.name())
        } else {
            Some(queued.upstream)
        };
        let Some(position) = position else {
            return Some(Err(Answer::NoBackend));
        };
        let Some(balance) = balance_of(&self.balancing, &snapshot, position) else {
            return Some(Err(Answer::NoEndpoints));
        };
        let destinations = snapshot.destinations.of(position);
        let zoned = snapshot.zoned(position);
        let mut pinning = pinning.and_then(|pinning| pinning.on(&snapshot, position));
        let keyed = keyed
            .zip(snapshot.hashing(position))
            .and_then(|(keyed, hashing)| keyed.on(hashing))
            .map(Box::new);
        let chosen = self.proxy.chosen(
            &balance,
            destinations,
            zoned,
            false,
            pinning.as_deref_mut(),
            keyed.as_deref(),
        );
        let (at, counted) = match chosen {
            Ok((at, Some(counted))) => (at, counted),
            Err(Unpicked::Full) => return None,
            // Nothing is only looked at here.
            Ok((_, None)) | Err(Unpicked::Nowhere) => return Some(Err(Answer::NoEndpoints)),
        };
        let authorities = snapshot.endpoints.get(position);
        let found = authorities
            .and_then(|authorities| authorities.get(at))
            .zip(destinations.get(at));
        let Some((authority, destination)) = found else {
            return Some(Err(Answer::NoEndpoints));
        };
        let others = (reloaded && retries).then(|| {
            Box::new(Others {
                authorities: authorities.cloned().unwrap_or_default(),
                destinations: destinations.to_vec(),
                zoned,
                first: at,
            })
        });
        Some(Ok(Taken {
            authority: authority.clone(),
            destination: Arc::clone(destination),
            upstream: balance,
            at,
            counted,
            pinning,
            keyed,
            others,
        }))
    }
}

/// Notes in a refused request's record, if it has one, the rule it was `routed` to, if it had
/// reached one: which rule refused it is what its reader asks first. It went to no upstream.
fn note_refused(
    snapshot: &Snapshot,
    routed: Option<edgerush_config::RuleId>,
    logging: Option<&Logging>,
) {
    let (Some(logging), Some(id)) = (logging, routed) else {
        return;
    };
    let route = snapshot.config.route_name(id.route);
    logging.routed(route.unwrap_or_default(), id.rule, None);
    if let Some(rule) = snapshot.config.rule(id) {
        logging.matched(rule.path.as_deref());
    }
}

/// What the refusal of a request says of CORS, where it was refused once it had reached a
/// rule, `routed`, with CORS: the rule, and what its CORS makes of the request's origin,
/// read from its `head`, which a refusal leaves as it came in what CORS reads of it.
fn refused_sharing<H: Forwarded>(
    snapshot: &Snapshot,
    routed: Option<edgerush_config::RuleId>,
    head: &H,
) -> Option<Shared> {
    let rule = snapshot.config.rule(routed?)?;
    let cors = rule.cors.as_deref()?;
    Some(Shared {
        rule: Arc::clone(rule),
        origin: crate::cors::origin_of(cors, head),
    })
}

/// Has an answer of the gateway's own say what its request's rule's CORS says (03 §5), so
/// that a page of an origin the rule allows reads the 401, the 429 or the 502 it is, where
/// its browser would otherwise tell it of nothing but a failure. A backend's answer said it
/// as it was edited for the client, and is left as it is; so is a redirect's, which said it
/// as it was made, and comes here only where its rule's service was asked first.
fn share(answered: &mut Answered<Body>, shared: &Shared) {
    let Answered::Map(response) = answered else {
        return;
    };
    let Some(h1::Local(reason)) = response.extensions().get::<h1::Local>().copied() else {
        return;
    };
    if reason == Answer::Redirected {
        return;
    }
    if let Some(cors) = &shared.rule.cors {
        let sharing = way_back::Sharing {
            cors,
            origin: shared.origin.as_deref(),
        };
        // A map takes every field it is given: nothing here fails.
        let _said = way_back::cors_answer(response, &sharing);
    }
}

/// What a request called in its backend's queue took: the endpoint, where it is, its
/// count, and the worker's state for the upstream it was picked of; after a reload, where
/// else it may go as well, for a request that may be sent again.
struct Taken {
    authority: Authority,
    destination: Arc<ReuseIdentity>,
    upstream: Rc<balancing::Upstream>,
    at: usize,
    counted: InFlight,
    pinning: Option<Box<Pinning>>,
    keyed: Option<Box<Keyed>>,
    others: Option<Box<Others>>,
}

impl Proxy {
    /// Says on `answered` what every answer says last (22 §5): that the listener serves
    /// HTTP/3 as well, if it does — every answer carries it, HTTP/3's own too, which keeps
    /// what a client remembers fresh — and the request's ID, `id`, if the listener gives one.
    ///
    /// Whether it serves HTTP/3 is read from the config in force when the answer goes, not
    /// the one the request was directed by: it says what the listener offers now, so a
    /// reload that stops HTTP/3 stops it being advertised at once, on the answers of
    /// requests under way too (03 §4).
    fn say_last(&self, listener: usize, answered: &mut Answered<Body>, id: Option<HeaderValue>) {
        let snapshot = self.current.load();
        let alt_svc = snapshot.alt_svc.get(listener).and_then(Option::as_ref);
        match answered {
            Answered::Raw(answer, _) => way_back::every_answer(answer, alt_svc, id),
            Answered::Map(response) => way_back::every_answer(response, alt_svc, id),
        }
    }

    /// The config in force, and an ID on it for a request that came in on `listener`, if
    /// the listener gives its requests one (08 §3 in the docs). The request is directed by
    /// the same snapshot, so that a reload between the two cannot have it served by both
    /// configs (03 §4); and the ID is worked out once, so that the request and its client
    /// are told the same one.
    ///
    /// Handed back beside the snapshot rather than worked out on a borrow of it by the
    /// caller: a local that is borrowed stays in an async fn's future to the end of its
    /// scope, and that one's layout then keeps the request's future from being made in
    /// its slot, which costs a copy of all of it each request (14 §3).
    fn identify(&self, listener: usize) -> (Guard<Arc<Snapshot>>, Option<HeaderValue>) {
        let snapshot = self.current.load();
        let id = snapshot
            .listener(listener)
            .filter(|listener| listener.request_id == RequestId::Generate)
            .and_then(|_| Some(request_id::value(unix_millis(), unguessable()?)));
        (snapshot, id)
    }

    /// An answer of the data plane's own for a request that may be a gRPC `call`: for one
    /// that is, `200` and the status gRPC gives the cause, with nothing after the head — a
    /// trailers-only answer, which is how gRPC answers a call it fails before any message
    /// (15 §6). Counted by its reason either way.
    pub(super) fn answer_to(
        &self,
        listener: usize,
        answer: Answer,
        call: Option<Call>,
    ) -> Response<Body> {
        let mut response = self.answer(listener, answer);
        if call.is_some() {
            if let Some(counters) = self.metrics.listener(listener) {
                counters.called(answer.grpc().0 as usize);
            }
            way_back::call_answer(&mut response, answer);
            if let Some(web) = call.and_then(|call| call.web()) {
                way_back::web_answer(&mut response, web);
            }
        }
        response
    }

    /// An answer of the data plane's own, counted by its reason; a token refused says so
    /// in `WWW-Authenticate` (RFC 6750 §3).
    pub(super) fn answer(&self, listener: usize, answer: Answer) -> Response<Body> {
        if let Some(counters) = self.metrics.listener(listener) {
            counters.answered(answer);
        }
        let mut response = Response::new(Body::Empty);
        *response.status_mut() = answer.status();
        way_back::challenge(&mut response, answer);
        response.extensions_mut().insert(h1::Local(answer));
        response
    }

    /// A redirect's answer: its status, its `Location` and no body, with its rule's changes to
    /// the answer's headers; counted among the data plane's own. A gRPC call is answered as
    /// one, as it is with the data plane's other answers
    /// ([15 §6](../../docs/15-http2-and-grpc.md)): no gRPC client follows a redirect.
    pub(super) fn redirect(
        &self,
        listener: usize,
        redirect: Redirect,
        call: Option<Call>,
    ) -> Response<Body> {
        if call.is_some() {
            return self.answer_to(listener, Answer::Redirected, call);
        }
        let mut response = self.answer(listener, Answer::Redirected);
        let rule = redirect.rule.as_deref();
        let changes = rule.and_then(|rule| rule.response_headers.as_ref());
        let cors = way_back::Sharing::of(
            rule.and_then(|rule| rule.cors.as_deref()),
            redirect.origin.as_deref(),
        );
        // A map takes every field it is given: nothing here fails.
        let _made = way_back::redirect_answer(
            &mut response,
            redirect.status,
            redirect.location,
            changes,
            cors.as_ref(),
        );
        response
    }

    /// A preflight's answer, made by its `rule`'s CORS: 200, with what the rule allows the
    /// origin asking, or with nothing of CORS for an origin it does not allow (03 §5);
    /// counted among the data plane's own by which of the two it is. Never answered as a
    /// gRPC call: no call is an `OPTIONS`.
    pub(super) fn preflight(
        &self,
        listener: usize,
        rule: &CompiledRule,
        preflight: &crate::cors::Preflight,
    ) -> Response<Body> {
        let mut response = self.answer(listener, Answer::from(preflight));
        if let Some(cors) = &rule.cors {
            // A map takes every field it is given: nothing here fails.
            let _made = way_back::preflight_answer(&mut response, cors, preflight);
        }
        response
    }

    /// Makes the head of a request that came in on a listener's socket the head of the
    /// request to send, target included, or says what to answer instead. All of it is done
    /// on `snapshot`, the one the request's ID was worked out on, which is let go of here,
    /// before anything is waited for; what is kept for the response is the rule, and only if
    /// it has something to do to the response, and the slot of the upstream's counters.
    #[expect(
        clippy::too_many_arguments,
        reason = "each is a different thing directing needs, as for `respond_to`"
    )]
    fn direct<H: Forwarded>(
        &self,
        snapshot: Guard<Arc<Snapshot>>,
        listener: usize,
        client: &Client,
        head: &mut H,
        id: Option<&HeaderValue>,
        balancing: &RefCell<Balancing>,
        logging: Option<Rc<Logging>>,
        unsampled: Option<TraceParent>,
        sharing: &Cell<Option<Shared>>,
        bridged: &Cell<Option<crate::grpc::web::Bridged>>,
    ) -> Result<Directing, Answer> {
        let came_on = listener;
        let listener = snapshot
            .listeners
            .get(listener)
            .copied()
            .flatten()
            .and_then(|position| snapshot.config.listeners().get(position))
            .ok_or(Answer::NoRoute)?;
        // The rule routed to, for the realm of basic credentials it refuses.
        let routed = Cell::new(None);
        let deciding = decide_noting(
            &snapshot.config,
            &snapshot.jwt_keys,
            listener,
            head,
            client,
            &mut random,
            &mut unix_seconds,
            id,
            &routed,
            bridged,
        );
        if deciding.is_err() {
            note_refused(&snapshot, routed.get(), logging.as_deref());
        }
        let decided = match deciding {
            Err(Rejection::MaxForwards { options }) => {
                return Ok(Directing::FinalRecipient { options });
            }
            // Its rule's realm goes with the answer (RFC 7617), which the reason alone does
            // not say.
            Err(rejection @ Rejection::Basic(_)) => {
                sharing.set(refused_sharing(&snapshot, routed.get(), &*head));
                let challenge = routed
                    .get()
                    .and_then(|rule| snapshot.config.rule(rule))
                    .and_then(|rule| challenge_of(rule));
                return Ok(Directing::Challenged {
                    answer: Answer::from(rejection),
                    challenge,
                });
            }
            // Refused once it reached a rule, its refusal says of CORS what the rule says.
            Err(rejection) => {
                sharing.set(refused_sharing(&snapshot, routed.get(), &*head));
                return Err(rejection.into());
            }
            Ok(decided) => decided,
        };
        match decided {
            // Asked once the snapshot is let go of, as anything waited for is: kept whole for
            // the rest of deciding, which must be on the config the request was routed on.
            Decision::Check(checking) => {
                // And so does its service's denial, or its failing to decide.
                if let Some((rule, _)) = checking.rule(&snapshot.config)
                    && rule.cors.is_some()
                {
                    sharing.set(Some(Shared {
                        rule: Arc::clone(rule),
                        origin: checking.origin().cloned().map(Box::new),
                    }));
                }
                Ok(Directing::Check(Box::new(external::Asking {
                    snapshot: Guard::into_inner(snapshot),
                    listener: came_on,
                    checking: *checking,
                    logging,
                    unsampled,
                })))
            }
            decided => self.directed(
                &snapshot, came_on, client, head, decided, balancing, logging, unsampled,
            ),
        }
    }

    /// What `decided` makes of a request that came in on the listener `came_on`, decided on
    /// `snapshot`: its endpoint picked and its head made to go there, the copies its mirrors
    /// take, its WebSocket's way; or its redirect. What it keeps of the snapshot is what
    /// [`Self::direct`] says.
    #[expect(
        clippy::too_many_arguments,
        reason = "each is a different thing directing needs, as for `direct`"
    )]
    pub(super) fn directed<H: Forwarded>(
        &self,
        snapshot: &Snapshot,
        came_on: usize,
        client: &Client,
        head: &mut H,
        decided: Decision<'_>,
        balancing: &RefCell<Balancing>,
        logging: Option<Rc<Logging>>,
        unsampled: Option<TraceParent>,
    ) -> Result<Directing, Answer> {
        let forward = match decided {
            Decision::Forward(forward) => forward,
            Decision::Redirect(redirected) => {
                if let Some(logging) = &logging {
                    let route = snapshot.config.route_name(redirected.id.route);
                    logging.routed(route.unwrap_or_default(), redirected.id.rule, None);
                    logging.authenticated(established(
                        redirected.rule,
                        redirected.verified.as_deref(),
                        redirected.caller,
                    ));
                    logging.certified(certified(redirected.rule, client));
                    logging.matched(redirected.rule.path.as_deref());
                }
                let kept =
                    redirected.rule.response_headers.is_some() || redirected.rule.cors.is_some();
                return Ok(Directing::Redirect(Redirect {
                    rule: kept.then(|| Arc::clone(redirected.rule)),
                    status: redirected.status,
                    location: redirected.location,
                    origin: redirected.origin,
                }));
            }
            Decision::Preflight(preflighted) => {
                if let Some(logging) = &logging {
                    let route = snapshot.config.route_name(preflighted.id.route);
                    logging.routed(route.unwrap_or_default(), preflighted.id.rule, None);
                }
                return Ok(Directing::Preflight {
                    rule: Arc::clone(preflighted.rule),
                    preflight: preflighted.preflight,
                });
            }
            // Asked before it is directed, never after.
            Decision::Check(_) => return Err(Answer::AuthInvalid),
        };
        // An upstream the snapshot does not have is not known to happen.
        let upstream = forward.upstream.0;
        if let Some(logging) = &logging {
            let route = snapshot.config.route_name(forward.id.route);
            let name = snapshot.config.upstreams().get(upstream);
            logging.routed(
                route.unwrap_or_default(),
                forward.id.rule,
                name.map(|upstream| upstream.name.as_str()),
            );
            logging.authenticated(established(
                forward.rule,
                forward.verified.as_deref(),
                forward.caller,
            ));
            logging.certified(certified(forward.rule, client));
            logging.matched(forward.rule.path.as_deref());
        }
        let endpoints = snapshot.endpoints.get(upstream).ok_or(Answer::NoBackend)?;
        let destinations = snapshot.destinations.of(upstream);
        let balance = balance_of(balancing, snapshot, upstream).ok_or(Answer::NoEndpoints)?;
        let zoned = snapshot.zoned(upstream);
        // A request its rate limits may yet refuse looks at a protected upstream's endpoints
        // now and takes its slot once they admit it: it holds none while they decide, and a
        // full backend refuses it before they are charged (25 §5). Any other takes it now.
        let later = forward.limited != 0 && balance.is_protected();
        let queue = balance.queue();
        // With others waiting already it waits behind them, whatever room it might find:
        // first come, first served.
        let behind = queue.is_some_and(|(line, _)| line.waiting() > 0);
        let mut pinning = forward
            .pins
            .and_then(|pins| Pinning::of(snapshot, upstream, came_on, *pins));
        // Read once the rule has made its changes, as the endpoint is sent it.
        let keyed = snapshot.hashing(upstream).map(|hashing| {
            let query = head.uri().query();
            Box::new(Keyed::of(hashing, &head.outgoing(), query, forward.client))
        });
        let chosen = if behind {
            Err(Unpicked::Full)
        } else {
            self.chosen(
                &balance,
                destinations,
                zoned,
                later,
                pinning.as_deref_mut(),
                keyed.as_deref(),
            )
        };
        let (at, counted, queued) = match chosen {
            Ok((at, counted)) => (at, counted, None),
            Err(Unpicked::Nowhere) => return Err(Answer::NoEndpoints),
            Err(Unpicked::Full) => {
                let counters = self.metrics.upstream(balance.slot());
                let Some((line, terms)) = queue else {
                    if let Some(counters) = counters {
                        counters.full.inc();
                    }
                    return Err(Answer::BackendFull);
                };
                // Its room looked at before any limit is charged, its place taken after.
                let room = usize::try_from(terms.size.get()).unwrap_or(usize::MAX);
                if line.waiting() >= room {
                    if let Some(counters) = counters {
                        counters.queue_full.inc();
                    }
                    return Err(Answer::BackendQueueFull);
                }
                let queued = Box::new(Queued {
                    line: Arc::clone(line),
                    terms,
                    generation: snapshot.generation,
                    upstream,
                });
                // Directed meanwhile at its first endpoint, for whatever is worked out from
                // one before it has its own: it goes where its call finds room.
                (0, None, Some(queued))
            }
        };
        let looked = (later && queued.is_none()).then_some(Looking {
            generation: snapshot.generation,
            upstream,
            at,
        });
        let endpoint = endpoints.get(at).ok_or(Answer::NoEndpoints)?;
        let identity = snapshot
            .destinations
            .at(upstream, at)
            .ok_or(Answer::NoEndpoints)?;

        let target = at_endpoint(head.uri(), endpoint).ok_or(Answer::BadTarget)?;
        head.set_uri(target);
        // Its upstream is told of its trace by the gateway, unless the rule's own changes,
        // made by now, say what becomes of the header (08 §3). One that is not sampled is
        // told here, once; one that is, as each try goes.
        let tells_trace = (unsampled.is_some()
            || logging.as_ref().is_some_and(|logging| logging.is_sampled()))
            && !forward.rule.changes(forward.backend, &TRACEPARENT);
        let unsampled = unsampled.filter(|_| tells_trace);
        if let Some(parent) = unsampled {
            head.set_field(TRACEPARENT, parent.value())
                .map_err(Answer::from)?;
        }
        let upgradable = head.version() == Version::HTTP_11;
        head.onward();
        // A handshake goes on as HTTP/1.1's upgrade to a backend spoken to in HTTP/1.1, and
        // as an extended CONNECT to one spoken to in HTTP/2 (19 §2, §4).
        let websocket = forward.websocket.as_ref().and_then(|opening| {
            let client = match opening {
                Opening::Upgrade(key) => Some(Key::read(key.as_bytes())?),
                Opening::Connect => None,
            };
            let toward = match identity.protocol() {
                // No HTTP route reaches an upstream spoken to over UDP: its config is
                // refused.
                UpstreamProtocol::Http1 | UpstreamProtocol::Udp => {
                    Toward::Upgrade(Key::of(unguessable()?))
                }
                UpstreamProtocol::Http2 => Toward::Connect,
            };
            Some(Box::new(Handshake {
                client,
                toward,
                idle: forward
                    .rule
                    .timeouts()
                    .and_then(|timeouts| timeouts.tunnel_idle)
                    .unwrap_or(TUNNEL_IDLE),
                listener: came_on,
                server: None,
                held: Cell::new(None),
                route: snapshot
                    .routed
                    .key(came_on, Through::Http(forward.id.route), upstream),
            }))
        });
        let mut mirrors = Vec::new();
        // The mirrors that take this request were drawn with it, and a copy made for each
        // placed before a change (18 §5).
        for mirroring in forward.mirrors {
            let Some(mirror) = forward.rule.mirrors.get(mirroring.mirror) else {
                continue;
            };
            let (target, fields) = match mirroring.own {
                Some(mut copied) => {
                    // Copied before its request was told.
                    if let Some(parent) = unsampled {
                        copied.fields.insert(TRACEPARENT, parent.value());
                    }
                    (copied.target, Some(copied.fields))
                }
                None => (head.uri().clone(), None),
            };
            let upstream = mirror.upstream.0;
            let Some(&slot) = snapshot.upstream_slots.get(upstream) else {
                continue;
            };
            // A mirror could only ever be sent a WebSocket's handshake, never its messages.
            if forward.websocket.is_some() {
                if let Some(counters) = self.metrics.upstream(slot) {
                    counters.mirrors_upgrade.inc();
                }
                continue;
            }
            let destinations = snapshot.destinations.of(upstream);
            let counters = self.metrics.upstream(slot);
            let nowhere = || {
                if let Some(counters) = counters {
                    counters.mirrors_nowhere.inc();
                }
            };
            let Some(balance) = balance_of(balancing, snapshot, upstream) else {
                nowhere();
                continue;
            };
            // A copy looks and takes as its request does, and takes once its request has its
            // endpoint, holding nothing while it waits in a queue; one that finds its endpoint
            // full is not sent, never queued (25 §5).
            let later = (forward.limited != 0 || queued.is_some()) && balance.is_protected();
            let zoned = snapshot.zoned(upstream);
            // As its own backend is sent it, which may be before a change its request had.
            let keyed = snapshot.hashing(upstream).map(|hashing| {
                let query = target.query();
                Box::new(match &fields {
                    Some(own) => Keyed::of(hashing, own, query, forward.client),
                    None => Keyed::of(hashing, &head.outgoing(), query, forward.client),
                })
            });
            let chosen = self.chosen(&balance, destinations, zoned, later, None, keyed.as_deref());
            let (at, counted) = match chosen {
                Ok(chosen) => chosen,
                Err(Unpicked::Full) => {
                    if let Some(counters) = counters {
                        counters.mirrors_full.inc();
                    }
                    continue;
                }
                Err(Unpicked::Nowhere) => {
                    nowhere();
                    continue;
                }
            };
            let found = snapshot
                .endpoints
                .get(upstream)
                .and_then(|authorities| authorities.get(at))
                .and_then(|authority| at_endpoint(&target, authority))
                .zip(destinations.get(at));
            let Some((target, destination)) = found else {
                nowhere();
                continue;
            };
            mirrors.push(Mirrored {
                named: logging
                    .as_ref()
                    .filter(|logging| logging.is_sampled())
                    .and_then(|_| snapshot.config.upstreams().get(upstream))
                    .map(|upstream| upstream.name.as_str().into()),
                upstream: balance,
                endpoint: Arc::clone(destination),
                counted,
                looked: later.then_some(Looking {
                    generation: snapshot.generation,
                    upstream,
                    at,
                }),
                keyed,
                target,
                fields,
            });
        }
        let kept = forward.rule.response_headers.is_some()
            || forward
                .rule
                .of_backend(forward.backend)
                .is_some_and(|own| own.response_headers.is_some())
            || forward.rule.cors.is_some()
            || forward.rule.compression.is_some()
            || forward.rule.retry().is_some()
            || forward.rule.timeouts().is_some()
            || forward.limited != 0;
        // Only a request that may be sent again keeps where else it could go.
        let others = forward.rule.retry().map(|_| {
            Box::new(Others {
                authorities: endpoints.clone(),
                destinations: destinations.to_vec(),
                zoned,
                first: at,
            })
        });
        Ok(Directing::Upstream(Directed {
            rule: kept.then(|| Arc::clone(forward.rule)),
            origin: forward.origin,
            coding: forward.coding,
            // No rule has more backends than this counts.
            backend: u32::try_from(forward.backend).unwrap_or(u32::MAX),
            limited: forward.limited,
            client: (forward.limited != 0).then_some(forward.client),
            verified: forward.verified.filter(|_| forward.limited != 0),
            caller: forward.caller.filter(|_| forward.limited != 0),
            limit_slots: (forward.limited != 0).then(|| Arc::clone(&snapshot.limit_slots)),
            upstream: balance,
            endpoint: Arc::clone(identity),
            counted,
            pending: queued.map(Pending::Line).or(looked.map(Pending::Look)),
            pinning,
            keyed,
            others,
            mirrors,
            websocket,
            upgradable,
            alone: snapshot.upstream_slots.len() < 2,
            tells_trace,
            logging,
        }))
    }

    /// The endpoint `balance` takes among `destinations`, the first `zoned` of them its
    /// zone's, and its count; or, `later`, the one a look chose, its count taken once the
    /// request's rate limits admit it ([`Self::aim`], 25 §5). The one its client is pinned
    /// to, `pinning`, while it is kept there, and otherwise its key's, if it is `keyed`.
    /// Counted as passing over a full endpoint where it did.
    pub(super) fn chosen(
        &self,
        balance: &balancing::Upstream,
        destinations: &[Arc<ReuseIdentity>],
        zoned: usize,
        later: bool,
        pinning: Option<&mut Pinning>,
        keyed: Option<&Keyed>,
    ) -> Result<(usize, Option<InFlight>), Unpicked> {
        let (at, counted, passed_over) =
            pinned::choose(balance, destinations, zoned, later, pinning, keyed)?;
        if passed_over && let Some(counters) = self.metrics.upstream(balance.slot()) {
            counters.passed_over.inc();
        }
        Ok((at, counted))
    }

    /// Takes the slots a request's looks chose, now that its rate limits have admitted it
    /// (25 §5): its own, and its copies'. A request whose endpoints are all full by now is
    /// refused `backend_full`, charged — the rare refusal a look cannot rule out; a copy is
    /// not sent.
    pub(super) fn aim<H: Forwarded>(
        &self,
        directed: &mut Directed,
        head: &mut H,
    ) -> Result<(), Answer> {
        if let Some(looking) = directed.take_look() {
            let keyed = directed.keyed.as_deref();
            let taken = self.taken(&directed.upstream, looking, &directed.endpoint, keyed);
            let Some((moved, counted)) = taken else {
                if let Some(counters) = self.metrics.upstream(directed.upstream.slot()) {
                    counters.full.inc();
                }
                return Err(Answer::BackendFull);
            };
            if let Some(moved) = moved {
                let target = at_endpoint(head.uri(), &moved.authority).ok_or(Answer::BadTarget)?;
                head.set_uri(target);
                directed.endpoint = moved.destination;
                if let Some(others) = &mut directed.others {
                    others.first = moved.at;
                }
                if let Some(pinning) = &mut directed.pinning {
                    pinning.moved_full(moved.at);
                }
            }
            directed.counted = Some(counted);
        }
        directed.mirrors.retain_mut(|mirror| {
            let Some(looking) = mirror.looked.take() else {
                return true;
            };
            let counters = self.metrics.upstream(mirror.upstream.slot());
            let keyed = mirror.keyed.as_deref();
            let taken = self.taken(&mirror.upstream, looking, &mirror.endpoint, keyed);
            let Some((moved, counted)) = taken else {
                if let Some(counters) = counters {
                    counters.mirrors_full.inc();
                }
                return false;
            };
            if let Some(moved) = moved {
                let Some(target) = at_endpoint(&mirror.target, &moved.authority) else {
                    if let Some(counters) = counters {
                        counters.mirrors_nowhere.inc();
                    }
                    return false;
                };
                mirror.target = target;
                mirror.endpoint = moved.destination;
            }
            mirror.counted = Some(counted);
            true
        });
        Ok(())
    }

    /// The count at the endpoint `looking` chose of `upstream`, whose destination is
    /// `destination`. If it filled since the look, one at another, picked as the look would
    /// have chosen, by its key too if it is `keyed`, with where that is — on the snapshot
    /// looked on, and only while it is still the current one, whose destinations the worker's
    /// state for `upstream` is of. None if every endpoint is full, or the snapshot has gone.
    fn taken(
        &self,
        upstream: &balancing::Upstream,
        looking: Looking,
        destination: &ReuseIdentity,
        keyed: Option<&Keyed>,
    ) -> Option<(Option<Moved>, InFlight)> {
        if let Some(counted) = upstream.take_looked(looking.at, destination) {
            return Some((None, counted));
        }
        let snapshot = self.current.load();
        if snapshot.generation != looking.generation {
            return None;
        }
        let picked = upstream
            .pick_for(
                keyed,
                snapshot.destinations.of(looking.upstream),
                snapshot.zoned(looking.upstream),
                &Tried::default(),
            )
            .ok()?;
        if picked.passed_over
            && let Some(counters) = self.metrics.upstream(upstream.slot())
        {
            counters.passed_over.inc();
        }
        let moved = Moved {
            at: picked.at,
            destination: Arc::clone(snapshot.destinations.at(looking.upstream, picked.at)?),
            authority: snapshot
                .endpoints
                .get(looking.upstream)?
                .get(picked.at)?
                .clone(),
        };
        Some((Some(moved), picked.counted))
    }
}

/// Where a request or a copy whose looked-at endpoint filled before its take went instead.
struct Moved {
    at: usize,
    destination: Arc<ReuseIdentity>,
    authority: Authority,
}

/// `answered`, its body cut off, as a body that failed, if it is still coming at
/// `deadline`. An answer with nothing to come is left as it is: it has nothing to cut.
fn timed(answered: Answered<Body>, deadline: Instant, timers: &Rc<Timers>) -> Answered<Body> {
    let wrap = |body: Body| {
        if body.is_end_stream() {
            return body;
        }
        Body::Timed(Box::new(Timed {
            body,
            deadline,
            alarm: Alarm::new(timers, None),
        }))
    };
    match answered {
        Answered::Raw(answer, body) => Answered::Raw(answer, wrap(body)),
        Answered::Map(response) => Answered::Map(response.map(wrap)),
    }
}

/// How a request's body is to be sent on.
///
/// Read from the request as it arrived rather than from the body's own account of itself:
/// what is certain is what the client framed it as, and the length it stated, which goes
/// on as it is whichever protocol it came in ([13 §4](../../docs/13-http1-upstream.md)).
fn sending_for<H: Forwarded>(head: &H, body: &RequestBody) -> Sending {
    // The engine says outright when there is no body, and that is the one thing a length
    // alone would not settle. A client that said its body is a length of nothing goes on
    // saying so: RFC 9110 §8.6 has a sender state a length for a method whose content
    // means something, and a server may answer 411 without one. One that said nothing,
    // as an HTTP/2 request ended by its headers does, is sent no framing either.
    if body.is_end_stream() {
        return match request_length(head.outgoing()) {
            Some(0) => Sending::Length(0),
            _ => Sending::None,
        };
    }
    if matches!(head.version(), Version::HTTP_2 | Version::HTTP_3) {
        // Framed as frames. A length it stated is held true by its library, which resets
        // the stream whose frames do not add up to it, and is sent on as an HTTP/1.1
        // client's would be: its trailers, which a length could not carry, have been
        // dropped already. Without one, nothing else says where it ends.
        return match request_length(head.outgoing()) {
            Some(length) => Sending::Length(length),
            None => Sending::Chunked,
        };
    }
    if crate::hop_by_hop::is_chunked_request(head.outgoing()) {
        return Sending::Chunked;
    }
    match request_length(head.outgoing()) {
        Some(length) => Sending::Length(length),
        // No length and no coding, over HTTP/1.1, is no body at all.
        None => Sending::None,
    }
}

/// A request's `Content-Length`, where it has exactly one that is a plain number. Hyper
/// has already refused what it will refuse; anything left that does not read as a length
/// is treated as no length, and the body is framed by this end instead.
fn request_length<F: Fields + ?Sized>(headers: &F) -> Option<u64> {
    let mut lengths = headers.values(&http::header::CONTENT_LENGTH);
    let only = lengths.next()?;
    if lengths.next().is_some() {
        return None;
    }
    // What `HeaderValue::to_str` takes, visible ASCII and tabs, before it is read as text.
    if !only
        .iter()
        .all(|&byte| (32..127).contains(&byte) || byte == b'\t')
    {
        return None;
    }
    std::str::from_utf8(only).ok()?.trim().parse().ok()
}

/// Milliseconds since the Unix epoch, for a request's ID: read for each, since the date the
/// worker keeps is of whole seconds.
/// Seconds since the epoch, as a token's times are said: what a rule's auth checks them at.
fn unix_seconds() -> u64 {
    unix_millis() / 1_000
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

/// What a request's authentication established under `rule`, for its limits' keys: its
/// token's, with the claims its check was asked for, or its API key's caller; none for a
/// rule that asks for neither.
pub(super) fn established<'r>(
    rule: &'r CompiledRule,
    verified: Option<&'r Verified>,
    caller: Option<Caller>,
) -> Option<Established<'r>> {
    match rule.auth.as_ref().and_then(|auth| auth.method.as_ref()) {
        Some(CompiledMethod::Jwt { claims, .. }) => Some(Established::Token {
            verified: verified?,
            claims,
        }),
        Some(CompiledMethod::ApiKey { keys, .. }) => keys.name(caller?).map(Established::Key),
        Some(CompiledMethod::Basic { users, .. }) => users.name(caller?).map(Established::User),
        Some(CompiledMethod::Invalid { .. }) | None => None,
    }
}

/// What `rule`'s external service's allow gave a request of its, `kept`, for its limits'
/// keys: `auth.external[…]`. None where the rule asks no service, or its limits read none of
/// it.
fn given<'r>(
    rule: &'r CompiledRule,
    kept: Option<&'r [Option<HeaderValue>]>,
) -> Option<crate::ratelimit::Given<'r>> {
    let external = rule.auth.as_ref()?.external.as_deref()?;
    Some(crate::ratelimit::Given {
        names: &external.read,
        values: kept?,
    })
}

/// The name `client`'s certificate gives it, where `rule` asked a client certificate and a
/// request of its passed: `auth.certificate`, for its limits' keys and its record. None
/// where the rule asks none, or takes any certificate and took one of no name.
pub(super) fn certified<'r>(rule: &CompiledRule, client: &'r Client) -> Option<&'r str> {
    rule.auth.as_ref()?.client_certificate.as_ref()?;
    match client.shown()? {
        Shown::Verified(Some(name)) => Some(name.as_str()),
        Shown::Verified(None) | Shown::Unverified | Shown::Nothing => None,
    }
}

/// The realm `rule` says a request without basic credentials it takes is to give, as its
/// 401's `WWW-Authenticate`.
fn challenge_of(rule: &CompiledRule) -> Option<HeaderValue> {
    match rule.auth.as_ref().and_then(|auth| auth.method.as_ref()) {
        Some(CompiledMethod::Basic { challenge, .. }) => Some(challenge.clone()),
        _ => None,
    }
}
