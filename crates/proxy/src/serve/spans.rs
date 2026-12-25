//! The spans of sampled requests on their way to the collector
//! ([08 §3](../../docs/08-observability.md)): each worker's own batch, and the task that
//! sends it.
//!
//! A span is written into the batch as its request, or what was sent for it, ends. The batch
//! goes to the running config's collector once it holds [`BATCH`] bytes or the worker's
//! sweep comes round, one export at a time, over the worker's own HTTP/2 client: the
//! collector is an upstream as any other. No request waits for any of it. While an export is
//! under way the next batch fills, to [`MOST`] bytes, and what finds no room is dropped and
//! counted, as is a batch whose export fails: it is not sent again.

use super::external::{called, read};
use super::{Directed, Snapshot, Timing, Worker, balance_of};
use crate::downstream::h1::connection::Answered;
use crate::grpc::answer::is_grpc_answer;
use crate::grpc::status::code_of;
use crate::metrics::SpansDropped;
use crate::request_body::RequestBody;
use crate::retry::replay::Replayed;
use crate::storage::Charge;
use crate::upstream::h1::codec::Sending;
use bytes::Bytes;
use edgerush_filters::trace_context::{SpanId, TraceParent};
use edgerush_otlp::{Attributes, Kind, Name, PATH, Parent, Span, rejected};
use http::{Method, StatusCode};
use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

use super::traced::Sampled;

/// How large a batch grows before it is sent without waiting for the sweep.
const BATCH: usize = 64 * 1024;

/// How large it grows while the one before it is being sent: past it, spans are dropped.
/// Well under the 4 MiB a gRPC server takes in one message unless told otherwise.
const MOST: usize = 512 * 1024;

/// How long an export may take, answer and all.
const EXPORT: Duration = Duration::from_secs(5);

/// The most of a collector's answer that is read: how many spans it rejected, and why.
const MOST_ANSWER: usize = 64 * 1024;

/// How long the end of a drain waits for what is left to be sent: less than the access
/// logs' own wait, which it is part of (08 §2).
const LAST: Duration = Duration::from_millis(300);

/// A worker's spans not sent yet.
#[derive(Debug, Default)]
pub(super) struct Spans {
    open: RefCell<Option<Batch>>,
    /// Whether an export is under way.
    sending: Cell<bool>,
    /// Told when the open batch is to go.
    due: Notify,
}

#[derive(Debug)]
struct Batch {
    bytes: Vec<u8>,
    spans: u64,
    /// What its memory is charged to the worker's storage.
    charge: Charge,
}

impl Worker {
    /// Adds the span `write` appends to the worker's batch, or drops it, counted, where the
    /// batch is full or the worker cannot pay to hold more.
    pub(super) fn span(&self, write: impl FnOnce(&mut Vec<u8>)) {
        if let Err(why) = self.spanned(write) {
            self.proxy.metrics.spans_dropped(why, 1);
        }
    }

    fn spanned(&self, write: impl FnOnce(&mut Vec<u8>)) -> Result<(), SpansDropped> {
        let mut open = self
            .spans
            .open
            .try_borrow_mut()
            .map_err(|_| SpansDropped::Behind)?;
        let batch = match &mut *open {
            Some(batch) => batch,
            None => {
                let blocks = self.blocks.try_borrow().map_err(|_| SpansDropped::NoRoom)?;
                // The last eighth stays requests' (03 §9).
                let charge = blocks
                    .storage()
                    .reserve_within_seven_eighths(0)
                    .map_err(|_| SpansDropped::NoRoom)?;
                open.insert(Batch {
                    bytes: Vec::new(),
                    spans: 0,
                    charge,
                })
            }
        };
        let before = batch.bytes.len();
        if before >= MOST {
            return Err(SpansDropped::Behind);
        }
        write(&mut batch.bytes);
        let unpaid = batch.bytes.capacity().saturating_sub(batch.charge.bytes());
        if batch.bytes.len() > MOST || (unpaid > 0 && batch.charge.grow(unpaid).is_err()) {
            let full = batch.bytes.len() > MOST;
            batch.bytes.truncate(before);
            batch.bytes.shrink_to(batch.charge.bytes());
            // One made for this span alone goes with it, or the sweep would send it empty.
            if batch.spans == 0 {
                *open = None;
            }
            return Err(if full {
                SpansDropped::Behind
            } else {
                SpansDropped::NoRoom
            });
        }
        batch.spans += 1;
        if batch.bytes.len() >= BATCH {
            self.spans.due.notify_one();
        }
        Ok(())
    }

    /// Whether it holds a batch not sent yet.
    #[cfg(test)]
    pub(super) fn holds_spans(&self) -> bool {
        self.spans.open.borrow().is_some()
    }

    /// Has what the batch holds sent, if it holds anything: the worker's sweep does, so that
    /// a quiet worker's spans are not held for long.
    pub(super) fn send_spans(&self) {
        if self.spans.open.borrow().is_some() {
            self.spans.due.notify_one();
        }
    }

    /// Sends the worker's batches as each is due, one after another, for as long as the
    /// worker runs.
    pub(super) async fn export_spans(&self) {
        loop {
            self.spans.due.notified().await;
            // Whatever the batch reached while the last was being sent goes next, if it is
            // enough to; the rest waits for the sweep.
            loop {
                let Some(batch) = self.spans.open.take() else {
                    break;
                };
                self.spans.sending.set(true);
                // Boxed: an exchange's future is large, and the task is mostly waiting.
                Box::pin(self.export(batch)).await;
                self.spans.sending.set(false);
                let next = self.spans.open.borrow();
                if next.as_ref().is_none_or(|next| next.bytes.len() < BATCH) {
                    break;
                }
            }
        }
    }

    /// Waits, [`LAST`] at most, until everything the worker holds has been sent, for the end
    /// of a drain.
    pub(super) async fn last_spans(&self) {
        let until = Instant::now() + LAST;
        let left = || self.spans.sending.get() || self.spans.open.borrow().is_some();
        while left() && Instant::now() < until {
            self.send_spans();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn export(&self, batch: Batch) {
        let metrics = &self.proxy.metrics;
        let spans = batch.spans;
        let snapshot = Arc::clone(&self.proxy.current.load());
        if snapshot.config.tracing().is_none() {
            // Its requests began under a config that traced.
            metrics.spans_dropped(SpansDropped::NoCollector, spans);
            return;
        }
        match tokio::time::timeout(EXPORT, self.exported(&snapshot, batch)).await {
            Ok(Some(rejected)) => {
                let rejected = rejected.min(spans);
                metrics.spans_sent(spans - rejected);
                metrics.spans_dropped(SpansDropped::Rejected, rejected);
            }
            Ok(None) | Err(_) => metrics.spans_dropped(SpansDropped::Failed, spans),
        }
    }

    /// Sends `batch` to `snapshot`'s collector, and how many of its spans the collector says
    /// it rejected; none for an export that failed.
    async fn exported(&self, snapshot: &Snapshot, batch: Batch) -> Option<u64> {
        // Held until the exchange is over, as its bytes are.
        let Batch { bytes, charge, .. } = batch;
        let source = snapshot.spans_from.as_ref()?;
        let upstream = snapshot.config.tracing()?.collector.0;
        let balance = balance_of(&self.balancing, snapshot, upstream)?;
        let destinations = snapshot.destinations.of(upstream);
        let zoned = snapshot.zoned(upstream);
        let (at, counted) = self
            .proxy
            .chosen(&balance, destinations, zoned, false, None, None)
            .ok()?;
        let authority = snapshot.endpoints.get(upstream)?.get(at)?;
        let endpoint = snapshot.destinations.at(upstream, at)?;
        let alone = snapshot.upstream_slots.len() < 2;
        let admitted = self.admit(&balance, alone).ok()?.counting(counted);
        let parts = called(authority, PATH).ok()?;
        let head = source.head(bytes.len())?;
        let length = head.len() + bytes.len();
        let body = Replayed::given([Bytes::from(head), Bytes::from(bytes)]);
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
                Sending::Length(length as u64),
                RequestBody::Replayed(body),
                admitted,
                None,
                Timing::FIXED,
            )
            .await
            .ok()?;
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
        if !is_grpc_answer(status, &headers) {
            return None;
        }
        let (message, trailers) = read(&mut body, MOST_ANSWER).await?;
        drop(charge);
        // Trailers-only, its head is the end of the call and holds its status.
        let said = trailers.as_ref().unwrap_or(&headers).get("grpc-status")?;
        (code_of(said.as_bytes()) == 0)
            .then(|| edgerush_ext_authz::unframed(&message).map_or(0, rejected))
    }
}

/// The span of something the gateway sends for a sampled request: a try, a mirror's copy, an
/// auth check. It ends, and is written, when this is dropped, however that comes about.
#[derive(Debug)]
pub(super) struct Sent {
    worker: Rc<Worker>,
    sampled: Sampled,
    id: SpanId,
    began: Instant,
    what: What,
    method: Method,
    /// The upstream's name.
    upstream: String,
    endpoint: Option<SocketAddr>,
    /// How many tries went before it.
    before: u32,
    status: Option<StatusCode>,
    /// Why there was no answer, if the gateway knows.
    failed: Option<&'static str>,
}

/// What a [`Sent`] is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum What {
    /// A try of the request itself.
    Try,
    /// A mirror's copy.
    Mirror,
    /// A check asked of an external authorization service.
    AuthCheck,
}

impl Sent {
    /// One that begins now, for a request `sampled` so, to `upstream`.
    pub(super) fn begin(
        worker: &Rc<Worker>,
        sampled: Sampled,
        what: What,
        method: Method,
        upstream: String,
    ) -> Self {
        Self {
            worker: Rc::clone(worker),
            sampled,
            id: super::traced::new_span(),
            began: Instant::now(),
            what,
            method,
            upstream,
            endpoint: None,
            before: 0,
            status: None,
            failed: None,
        }
    }

    /// The `traceparent` it goes with.
    pub(super) fn parent(&self) -> TraceParent {
        TraceParent {
            trace: self.sampled.trace,
            span: self.id,
            sampled: true,
        }
    }

    /// Notes that it is a try after `before` others.
    pub(super) fn after(mut self, before: u32) -> Self {
        self.before = before;
        self
    }

    /// Notes where it goes.
    pub(super) fn to(&mut self, endpoint: SocketAddr) {
        self.endpoint = Some(endpoint);
    }

    /// Notes the status it was answered.
    pub(super) fn answered(&mut self, status: StatusCode) {
        self.status = Some(status);
    }

    /// Notes why it was not answered.
    pub(super) fn failed(&mut self, why: &'static str) {
        self.failed = Some(why);
    }
}

impl Drop for Sent {
    fn drop(&mut self) {
        // To whoever sent it, a 4xx is a failure too, as OpenTelemetry has a client's span;
        // one given up on, unanswered, is neither.
        let refused = self
            .status
            .filter(|status| status.is_client_error() || status.is_server_error());
        let method = named(self.method.as_str());
        let span = Span {
            trace: self.sampled.trace.bytes(),
            id: self.id.bytes(),
            parent: Some(Parent {
                id: self.sampled.span.bytes(),
                remote: false,
            }),
            name: match self.what {
                What::Try => Name {
                    first: method.0,
                    then: None,
                },
                What::Mirror => Name {
                    first: "mirror",
                    then: Some(method.0),
                },
                What::AuthCheck => Name {
                    first: "auth check",
                    then: None,
                },
            },
            kind: Kind::Client,
            start_ns: self.sampled.at(self.began),
            end_ns: self.sampled.at(Instant::now()),
            failed: self.failed.is_some() || refused.is_some(),
        };
        self.worker.span(|batch| {
            span.write(batch, |out| {
                of_method(out, self.method.as_str());
                if let Some(endpoint) = self.endpoint {
                    out.address("server.address", endpoint.ip());
                    out.number("server.port", u32::from(endpoint.port()));
                }
                if let Some(status) = self.status {
                    out.number("http.response.status_code", u32::from(status.as_u16()));
                }
                if let Some(why) = self.failed {
                    out.text("error.type", why);
                } else if let Some(status) = refused {
                    out.text("error.type", status.as_str());
                }
                if self.before > 0 {
                    out.number("http.request.resend_count", self.before);
                }
                out.text("edgerush.upstream", &self.upstream);
            });
        });
    }
}

/// What a span calls `method`: its name, and as an attribute, for a method that is not one
/// of the known, `_OTHER`, so that a client cannot make names without end.
fn named(method: &str) -> (&str, &str) {
    match method {
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "CONNECT" | "OPTIONS" | "TRACE" | "PATCH"
        | "QUERY" => (method, method),
        _ => ("HTTP", "_OTHER"),
    }
}

/// A span's name for a request of `method`, before its route.
pub(super) fn name_of(method: &str) -> &str {
    named(method).0
}

/// Adds the attributes of a request's `method`.
pub(super) fn of_method(out: &mut Attributes<'_>, method: &str) {
    let (_, known) = named(method);
    out.text("http.request.method", known);
    if known != method {
        out.text("http.request.method_original", method);
    }
}
