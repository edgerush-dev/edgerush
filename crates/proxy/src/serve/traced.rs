//! A request's trace, as its `traceparent` carries it ([08 §3](../../docs/08-observability.md)):
//! whether it is sampled, decided once from its head as it came, and what goes upstream.
//!
//! A request that is not sampled is told what it goes on with once, and keeps nothing. One
//! that is keeps [`Sampled`] in its record ([`super::logged::Logging`]), since every try,
//! every mirror's copy and every auth check it makes goes on under a span of its own.

use super::{Body, Directed};
use crate::downstream::h1::connection::Answered;
use crate::head::Forwarded;
use crate::metrics::Answer;
use crate::random::random;
use crate::request::Rejection;
use edgerush_config::CompiledTracing;
use edgerush_filters::trace_context::{
    self, SpanId, TRACEPARENT, TRACESTATE, TraceId, TraceParent,
};
use edgerush_router::Fields;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::time::Instant;

/// A sampled request's trace, and its place in it.
#[derive(Debug, Clone, Copy)]
pub(super) struct Sampled {
    /// The trace.
    pub(super) trace: TraceId,
    /// The request's own span: the parent of the spans of all that is sent for it.
    pub(super) span: SpanId,
    /// The span of whoever sent the request, if it said one.
    pub(super) parent: Option<SpanId>,
    /// When it came in, by the clock and by the time of day in nanoseconds since the Unix
    /// epoch: every time its spans say is worked out from the two, so that they agree with
    /// each other whatever is done to the time of day meanwhile.
    came_in: Instant,
    came_in_ns: u64,
}

impl Sampled {
    /// The time of day at `instant`, in nanoseconds since the Unix epoch.
    pub(super) fn at(&self, instant: Instant) -> u64 {
        let since = instant.saturating_duration_since(self.came_in).as_nanos();
        self.came_in_ns
            .saturating_add(u64::try_from(since).unwrap_or(u64::MAX))
    }
}

/// What a data plane that traces makes of a request's trace, where it does anything.
#[derive(Debug, Clone, Copy)]
pub(super) struct Traced {
    /// The trace, for one that is sampled.
    pub(super) sampled: Option<Sampled>,
    /// What one that is not sampled goes on with, in place of what it came with.
    pub(super) unsampled: Option<TraceParent>,
    /// Whether the trace is the gateway's to start: the request said nothing of one that
    /// can be read, and what it did say goes no further.
    started: bool,
}

impl Traced {
    /// What `tracing` makes of a request with `fields`. None where it goes on as it came:
    /// its caller does not sample its trace, and nor does the gateway.
    pub(super) fn of<F: Fields>(tracing: &CompiledTracing, fields: &F) -> Option<Self> {
        let came = trace_context::read(fields);
        let sampled = tracing.samples(came.map(|came| came.sampled), random());
        if !sampled && came.is_some_and(|came| !came.sampled) {
            return None;
        }
        let trace = came.map_or_else(new_trace, |came| came.trace);
        let span = new_span();
        Some(Self {
            sampled: sampled.then(|| Sampled {
                trace,
                span,
                parent: came.map(|came| came.span),
                came_in: Instant::now(),
                came_in_ns: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |since| {
                        u64::try_from(since.as_nanos()).unwrap_or(u64::MAX)
                    }),
            }),
            unsampled: (!sampled).then_some(TraceParent {
                trace,
                span,
                sampled: false,
            }),
            started: came.is_none(),
        })
    }

    /// Takes off `head` what it says of a trace, where the gateway starts one: a
    /// `traceparent` that is none, or more than one, and any `tracestate`, which says
    /// nothing without one (W3C Trace Context §4.2). Before the rule's changes, which may
    /// set either.
    ///
    /// # Errors
    ///
    /// [`Rejection::Edits`] if the head cannot take the change.
    pub(super) fn clear<H: Forwarded>(&self, head: &mut H) -> Result<(), Rejection> {
        if self.started && [TRACEPARENT, TRACESTATE].iter().any(|name| has(head, name)) {
            head.remove_where(|name| {
                name.eq_ignore_ascii_case(TRACEPARENT.as_str().as_bytes())
                    || name.eq_ignore_ascii_case(TRACESTATE.as_str().as_bytes())
            })?;
        }
        Ok(())
    }
}

fn has<H: Forwarded>(head: &H, name: &http::HeaderName) -> bool {
    head.fields().values(name).next().is_some()
}

/// Sixteen random bytes: not a secret, as a request's ID is, since no client is told them.
fn new_trace() -> TraceId {
    let [a, b] = [random(), random()].map(u64::to_be_bytes);
    let mut bytes = [0; 16];
    bytes[..8].copy_from_slice(&a);
    bytes[8..].copy_from_slice(&b);
    TraceId::new(bytes)
}

pub(super) fn new_span() -> SpanId {
    SpanId::new(random().to_be_bytes())
}

impl Directed {
    /// Begins a try's span, for a sampled request, and makes `head` go on under it unless
    /// the rule's own changes say what becomes of `traceparent`.
    ///
    /// # Errors
    ///
    /// [`Answer::Edits`] if the head cannot take the change.
    pub(super) fn begin_try<H: Forwarded>(&self, head: &mut H) -> Result<(), Answer> {
        let Some(logging) = &self.logging else {
            return Ok(());
        };
        let Some(parent) = logging.begin_try(head.method()) else {
            return Ok(());
        };
        if self.tells_trace {
            head.set_field(TRACEPARENT, parent.value())
                .map_err(Answer::from)?;
        }
        Ok(())
    }

    /// Notes in the try's span what came of it, if the request is sampled: one that failed
    /// is over; one that was answered goes on for as long as its answer does, unless it is
    /// set aside ([`Self::set_aside`]).
    pub(super) fn tried(&self, outcome: &Result<Answered<Body>, Answer>) {
        if let Some(logging) = &self.logging {
            logging.end_try(
                outcome
                    .as_ref()
                    .map(Answered::status)
                    .map_err(|why| why.label()),
            );
        }
    }

    /// Ends the span of a try whose answer is not the client's: the request goes again.
    pub(super) fn set_aside(&self) {
        if let Some(logging) = &self.logging {
            logging.set_aside();
        }
    }
}
