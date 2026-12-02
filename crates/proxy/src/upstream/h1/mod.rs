//! HTTP/1.1 to an upstream.
//!
//! The protocol engine ([`codec`]) is by itself: it is given bytes and told of events, and
//! says what it made of them. It opens no socket, reads no clock and spawns nothing, which
//! is what lets every one of its answers be checked against a table and every split of its
//! input be tried. The code that does hold a socket ([`exchange`]) keeps that separation,
//! and is where the clock lives: the engine is told what happened, never when.

pub mod blocks;
pub mod codec;
pub mod exchange;
pub mod pool;
// The scripted peer the differential harness is driven from, and the bounded run it
// happens under: for this crate's own tests and for the fuzz targets, which are a crate
// of their own ([13 §8](../../../../docs/13-http1-upstream.md)).
// Both clients, driven from one script and held against the two oracles.
#[cfg(any(test, feature = "fuzzing"))]
pub mod differential;
// Whether a connection may carry another exchange, which the answer's bytes do not
// settle: the other of the harness's two oracles.
#[cfg(any(test, feature = "fuzzing"))]
pub mod lifecycle;
// The specification as code, for the harness to compare both clients against.
#[cfg(any(test, feature = "fuzzing"))]
pub mod reference;
#[cfg(any(test, feature = "fuzzing"))]
pub mod script;

use std::time::Duration;

/// What a worker will not go beyond, whatever a client or an upstream sends. Conservative
/// numbers for development, not settings anybody configures and not the pool's policy,
/// which waits for the benchmark to be run again with TLS
/// ([13 §7](../../../docs/13-http1-upstream.md), [14 §8](../../../docs/14-downstream-server.md)).
///
/// A gain that came of loosening these is not a gain, so a benchmark that changes them
/// says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H1Limits {
    /// The most a head may come to, a request's or a response's, its first line and its
    /// fields together.
    pub head: usize,
    /// The most a request line may come to, its line ending included. Within `head`, and
    /// answered apart from it: a target too long to parse has a status of its own.
    pub request_line: usize,
    /// The most fields a head may carry. The head parser has a maximum of its own
    /// and no more than that is read, whatever this says.
    pub fields: usize,
    /// The most a chunk's size line may come to, its extensions included.
    pub chunk_line: usize,
    /// The most the fields after the last chunk may come to.
    pub trailers: usize,
    /// The most fields there may be among them.
    pub trailer_fields: usize,
    /// How many interim answers one exchange will wait through.
    pub interim_heads: usize,
    /// What those interim answers may come to together.
    pub interim_bytes: usize,
    /// How long an exchange has to reach a final head, counted from when its complete
    /// request head has been written to the upstream socket.
    ///
    /// Absolute on purpose: an upload arriving a byte at a time must not be able to hold
    /// an exchange open for as long as it keeps trickling, and an upstream that keeps
    /// sending interim answers does not buy itself more time by doing so. A very long
    /// upload needs a profile of its own, which this stage does not have.
    pub final_head: Duration,
    /// How long nothing at all may happen before an exchange is given up on.
    ///
    /// About progress, not about time passing: a round of an exchange waits only when
    /// neither direction can move, so a round that does not finish is nothing moving.
    /// Where a peer is waiting on something legitimate — a client that has not asked for
    /// the next frame yet — no round is outstanding and nothing is counted against it.
    pub idle: Duration,
    /// How long a request that said `Expect: 100-continue` holds its body back, waiting
    /// to be asked for it, counted from when its complete head has been written.
    ///
    /// Short, because it is a wait for nothing useful: an upstream that does not answer
    /// the expectation is one that means to read the body anyway, and the client is
    /// waiting on both of them meanwhile.
    pub continue_wait: Duration,
    /// How many idle HTTP/1 connections a worker keeps to any one destination. One
    /// coming back past it is kept, and the destination's oldest let go of.
    ///
    /// As many as the worker has places, so that no load it can carry finds its
    /// connections closed after one answer and opened again for the next. The newest are
    /// taken first, so those a burst left under them go unused and time out
    /// ([13 §7](../../../../docs/13-http1-upstream.md)).
    pub idle_per_destination: usize,
    /// How many it keeps in all, the worker's oldest let go of past it, whichever
    /// destination it is for. Workers do not share, so a pod's total is this times the
    /// number of them.
    pub idle_total: usize,
    /// How long a connection may sit unused before it is dropped rather than trusted.
    pub idle_timeout: Duration,
    /// How long a connection may be reused at all, counted from when it was opened, and
    /// whatever it has been doing meanwhile. An old connection has had more chances to
    /// have quietly stopped working.
    pub max_age: Duration,
    /// How often a worker looks over what it is keeping.
    pub sweep: Duration,
    /// How long opening a connection to an upstream may take before it is given up on.
    /// For an HTTP/2 upstream, also how long a request may wait for a place on one.
    pub connect: Duration,
    /// Streams at once on one HTTP/2 connection to an upstream, however many the upstream
    /// would allow: what spreads a busy destination over several connections (15 §4).
    pub h2_streams: u32,
    /// HTTP/2 connections a worker keeps to any one destination, being opened and closing
    /// ones included.
    pub h2_connections: usize,
    /// HTTP/2 connections a worker keeps to all destinations together, the same way.
    pub h2_connections_total: usize,
    /// Requests that may wait for a place on an HTTP/2 connection to any one destination.
    pub h2_waiting: usize,
    /// How many exchanges a worker will have in hand at once, counted from before a
    /// connection is looked for until the answer's body has been let go of.
    ///
    /// Without it a worker holds as many sockets, buffers and timers as happen to
    /// arrive. The excess is answered rather than queued: a queue would only move the
    /// same unboundedness somewhere quieter
    /// ([13 §7](../../../../docs/13-http1-upstream.md)).
    pub exchanges: usize,
    /// How much storage a worker may hold for requests on both hops at once: blocks read
    /// into, what is staged or queued to be written
    /// ([14 §8](../../../../docs/14-downstream-server.md)). A reservation past it is
    /// refused, never waited for.
    pub storage: usize,
    /// The worker's share of the process's open files, which its client connections and
    /// its sockets to upstreams count against together; none where the process has no limit
    /// (03 §9).
    pub descriptors: Option<usize>,
    /// How many connections a worker accepts before everything else it has ready goes
    /// first (03 §3).
    pub accept_batch: usize,
}

impl Default for H1Limits {
    fn default() -> Self {
        Self {
            head: 64 * 1024,
            request_line: 8 * 1024,
            fields: codec::MOST_FIELDS,
            chunk_line: 4 * 1024,
            trailers: 16 * 1024,
            trailer_fields: 64,
            interim_heads: 16,
            interim_bytes: 128 * 1024,
            final_head: Duration::from_secs(60),
            idle: Duration::from_secs(30),
            continue_wait: Duration::from_secs(1),
            idle_per_destination: 1024,
            idle_total: 1024,
            idle_timeout: Duration::from_secs(30),
            max_age: Duration::from_secs(5 * 60),
            sweep: Duration::from_secs(1),
            connect: Duration::from_secs(5),
            h2_streams: 100,
            h2_connections: 8,
            h2_connections_total: 256,
            h2_waiting: 1024,
            exchanges: 1024,
            storage: crate::storage::LIMIT,
            descriptors: None,
            accept_batch: 1,
        }
    }
}
