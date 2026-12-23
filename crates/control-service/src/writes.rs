//! What the config stream writes to its data planes, held to a bound (#858): at most
//! [`AT_ONCE`] messages being written at once over all a listener's streams, the rest waiting
//! their turn, and each to have left within a time made from its length ([`within`]), or its
//! stream is cut.
//!
//! A message is its offer's own bytes, shared by every stream it is sent on
//! ([`edgerush_control_stream::Sent`]). gRPC's encoder would copy it into a buffer of each
//! stream's own, whole, and keep that buffer's room for the stream's life; so a stream's
//! answer is written here by hand ([`answer`]): the message being written stays where the
//! stream's task can let go of it, and the transport is handed copies of pieces of it,
//! [`PIECE`] at the most, one at a time. A stream then holds two pieces of its own at the
//! most, whatever its caller reads, and a config sent to a fleet is held once.
//!
//! A message has left once the transport, handed its last piece, comes back for more: all
//! of it but that piece has gone to the socket, which is as far as the stream can see. A
//! caller that does not read, or reads a byte now and then, has its stream cut once its
//! turn's time is up: what is left of the message is let go of, the stream reset, the cut
//! counted and told as the listener's other events that repeat are, and its turn passes to
//! the next.

use crate::telling::{self, Tellings};
use bytes::{Buf, Bytes, BytesMut};
use edgerush_telemetry::{Exposition, Kind};
use http::HeaderMap;
use hyper::body::{Body, Frame};
use std::fmt;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tonic::{Code, Status};

#[cfg(test)]
mod tests;

/// How many messages a listener's streams are being written at once (decided, #858): each
/// holds its resource's bytes from being let go of, and a turn, for as long as its caller
/// takes to read it.
pub const AT_ONCE: usize = 16;

/// The most of a message the transport is handed at once, a copy: HTTP/2's own frame.
pub const PIECE: usize = 16 << 10;

/// gRPC's prefix to a message: a flag, not compressed, and its length.
const PREFIX: usize = 5;

/// How long a message of `bytes` has to leave, from when its turn comes (decided, #858):
/// 10 s, and a second for each MiB of it, so that every message clears the same path, a
/// round trip of about 140 ms, and a turn is held no longer than its message warrants.
#[must_use]
pub fn within(bytes: usize) -> Duration {
    let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
    Duration::from_secs(10) + Duration::from_millis(bytes.saturating_mul(1_000) >> 20)
}

/// A stream cut as a message did not leave in its time, as it is told: where its caller is,
/// the message, how much of it was handed over, and how many were cut since the last told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Late {
    /// Where the last cut's connection came from.
    pub peer: Option<SocketAddr>,
    /// How long its message was.
    pub bytes: usize,
    /// How much of it the transport had been handed.
    pub written: usize,
    /// How long it had.
    pub within: Duration,
    /// How many streams were cut since the last told, it among them: one for the first,
    /// told at once.
    pub late: u64,
}

impl fmt::Display for Late {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            peer,
            bytes,
            written,
            within,
            late,
        } = self;
        if *late != 1 {
            write!(f, "the last of {late} in the last minute: ")?;
        }
        match peer {
            Some(peer) => write!(f, "a stream to {peer} cut")?,
            None => write!(f, "a stream cut")?,
        }
        write!(
            f,
            ": a message of {bytes} bytes had not left in {} s, {written} of it handed over",
            within.as_secs()
        )
    }
}

/// Why a message was not written.
#[derive(Debug, Clone)]
pub enum Unwritten {
    /// Its caller is gone.
    Gone,
    /// It did not leave in its time: the stream is cut, with this status.
    Late(Status),
}

/// The last stream cut, as it waits to be told.
type Last = (Option<SocketAddr>, usize, usize, Duration);

/// A listener's turns to write, shared by its streams, and the streams it cut.
pub struct Turns {
    places: Arc<Semaphore>,
    at_once: usize,
    /// How long a message of a length has to leave.
    within: fn(usize) -> Duration,
    waiting: AtomicUsize,
    late: AtomicU64,
    tellings: Arc<Mutex<Tellings<Last, 1>>>,
    told: Arc<dyn Fn(Late) + Send + Sync>,
}

impl fmt::Debug for Turns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Turns")
            .field("at_once", &self.at_once)
            .field("writing", &self.writing())
            .field("waiting", &self.waiting)
            .field("late", &self.late)
            .finish_non_exhaustive()
    }
}

/// One that waits for a turn, counted until it has it or gives up.
struct Waiting<'a>(&'a AtomicUsize);

impl<'a> Waiting<'a> {
    fn new(waiting: &'a AtomicUsize) -> Self {
        waiting.fetch_add(1, Ordering::Relaxed);
        Self(waiting)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A turn to write, held until it is dropped.
#[derive(Debug)]
pub struct Turn {
    /// Its place among those written at once, given back as it is dropped.
    _place: Option<OwnedSemaphorePermit>,
}

impl Turns {
    /// Turns for `at_once` messages at once, each given the time its length warrants
    /// ([`within`]), each stream cut told to `told`.
    #[must_use]
    pub fn new(at_once: usize, told: impl Fn(Late) + Send + Sync + 'static) -> Arc<Self> {
        Self::paced(at_once, within, told)
    }

    /// As [`Self::new`], a message of a length given the time `within` makes of it.
    #[must_use]
    pub fn paced(
        at_once: usize,
        within: fn(usize) -> Duration,
        told: impl Fn(Late) + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            places: Arc::new(Semaphore::new(at_once)),
            at_once,
            within,
            waiting: AtomicUsize::new(0),
            late: AtomicU64::new(0),
            tellings: Arc::default(),
            told: Arc::new(told),
        })
    }

    /// How many messages may be written at once.
    #[must_use]
    pub fn at_once(&self) -> usize {
        self.at_once
    }

    /// How many are being written now.
    #[must_use]
    pub fn writing(&self) -> usize {
        self.at_once.saturating_sub(self.places.available_permits())
    }

    /// How many wait for their turn.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.waiting.load(Ordering::Relaxed)
    }

    /// The streams cut as a message did not leave in its time.
    #[must_use]
    pub fn late(&self) -> u64 {
        self.late.load(Ordering::Relaxed)
    }

    /// A turn, once one is free: in the order asked.
    pub async fn take(&self) -> Turn {
        let _waiting = Waiting::new(&self.waiting);
        // Never closed: a turn that could not be had would be none, and writes on.
        Turn {
            _place: Arc::clone(&self.places).acquire_owned().await.ok(),
        }
    }

    /// Writes `message` on `answering`'s stream, to the caller at `peer`, at its turn: done
    /// once it has left, within the time its length gives it from when its turn came.
    ///
    /// # Errors
    ///
    /// [`Unwritten::Gone`] if its caller went meanwhile; [`Unwritten::Late`] if it did not
    /// leave in time: the stream is cut, counted and told, and what was left of the message
    /// let go of.
    pub async fn write(
        &self,
        answering: &Answering,
        message: Bytes,
        peer: Option<SocketAddr>,
    ) -> Result<(), Unwritten> {
        let _turn = tokio::select! {
            turn = self.take() => turn,
            () = answering.gone() => return Err(Unwritten::Gone),
        };
        let bytes = message.len();
        let within = (self.within)(bytes);
        match tokio::time::timeout(within, answering.write(message)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(Gone)) => Err(Unwritten::Gone),
            Err(_) => {
                let written = answering.written();
                let status = Status::deadline_exceeded(format!(
                    "a message of {bytes} bytes had not left in {} s, {written} of it handed \
                     over",
                    within.as_secs()
                ));
                // Counted before it is cut, so that its caller never finds its stream
                // reset with the count yet to show it.
                self.late.fetch_add(1, Ordering::Relaxed);
                answering.cut(status.clone());
                let told = Arc::clone(&self.told);
                telling::tell(
                    &self.tellings,
                    0,
                    (peer, bytes, written, within),
                    move |(peer, bytes, written, within), late| {
                        told(Late {
                            peer,
                            bytes,
                            written,
                            within,
                            late,
                        });
                    },
                );
                Err(Unwritten::Late(status))
            }
        }
    }
}

/// The metrics of `listeners`' writes, each listener's with its labels, named from `prefix`:
/// `<prefix>_writes`, the messages being written to its callers now; `<prefix>_writes_most`,
/// the most that may be at once; `<prefix>_writes_waiting`, those waiting their turn; and
/// `<prefix>_writes_timed_out_total`, the streams cut as a message did not leave in its time.
#[must_use]
pub fn exposition(prefix: &str, listeners: &[(&[(&str, &str)], &Turns)]) -> String {
    let mut scrape = Exposition::new();
    let name = format!("{prefix}_writes");
    let help = "Messages being written to its callers: each holds a turn until it has left.";
    scrape.family(&name, Kind::Gauge, help);
    for (labels, turns) in listeners {
        scrape.sample(&name, labels, turns.writing());
    }
    let name = format!("{prefix}_writes_most");
    let help = "The most messages that may be being written at once: the rest wait their turn.";
    scrape.family(&name, Kind::Gauge, help);
    for (labels, turns) in listeners {
        scrape.sample(&name, labels, turns.at_once());
    }
    let name = format!("{prefix}_writes_waiting");
    let help = "Messages waiting their turn to be written.";
    scrape.family(&name, Kind::Gauge, help);
    for (labels, turns) in listeners {
        scrape.sample(&name, labels, turns.waiting());
    }
    let name = format!("{prefix}_writes_timed_out_total");
    let help = "Streams cut, DEADLINE_EXCEEDED, as a message written on them did not leave in \
                its time, 10 s and a second for each MiB of it: a caller that does not read, \
                or too slowly.";
    scrape.family(&name, Kind::Counter, help);
    for (labels, turns) in listeners {
        scrape.sample(&name, labels, turns.late());
    }
    scrape.finish()
}

/// A stream's caller is gone: nothing more can be written to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gone;

/// What a stream's task and its answer's body share.
#[derive(Debug, Default)]
struct State {
    /// gRPC's prefix to the message being written, until it is handed over.
    prefix: Option<[u8; PREFIX]>,
    /// What of the message being written is yet to be handed over.
    rest: Bytes,
    /// Whether a message is being written: from when it is given until the transport,
    /// handed its last piece, comes back.
    writing: bool,
    /// How much of it was handed over.
    handed: usize,
    /// What the stream is to end with, once asked to end.
    end: Option<Status>,
    /// What the stream is cut with, once cut.
    cut: Option<Status>,
    /// Whether the body has said its last: its trailers, or the error it was cut with.
    over: bool,
    /// Whether the body is gone, its caller with it.
    gone: bool,
    /// The transport, waiting for more.
    waker: Option<Waker>,
}

#[derive(Debug, Default)]
struct Shared {
    state: Mutex<State>,
    /// Told as a message leaves, and as the body goes.
    moved: Notify,
}

impl Shared {
    /// The state, whatever a holder that panicked left: every change to it is whole.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wakes the transport, if it waits for more.
    fn wake(state: &mut State) {
        if let Some(waker) = state.waker.take() {
            waker.wake();
        }
    }
}

/// A stream's answer, as its task writes it: one message at a time, then its end. Dropped
/// with no end said, the stream ends as one that went well does.
#[derive(Debug)]
pub struct Answering(Arc<Shared>);

/// A stream's answer, as the transport reads it: the body of its response.
#[derive(Debug)]
pub struct Answer(Arc<Shared>);

/// A stream's answer: where its task writes it, and the body the transport reads it from.
#[must_use]
pub fn answer() -> (Answering, Answer) {
    let shared = Arc::new(Shared::default());
    (Answering(Arc::clone(&shared)), Answer(shared))
}

impl Answering {
    /// Gives `message` to be written, and waits until it has left: the transport, handed
    /// its last piece, has come back for more. One at a time: the last is to have left, or
    /// the stream to have been cut.
    ///
    /// # Errors
    ///
    /// [`Gone`] if the stream's caller went before it had.
    pub async fn write(&self, message: Bytes) -> Result<(), Gone> {
        {
            let mut state = self.0.state();
            if state.gone {
                return Err(Gone);
            }
            let length = u32::try_from(message.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes();
            state.prefix = Some([0, length[0], length[1], length[2], length[3]]);
            state.rest = message;
            state.handed = 0;
            state.writing = true;
            Shared::wake(&mut state);
        }
        loop {
            let mut moved = std::pin::pin!(self.0.moved.notified());
            // Heard from here, so that what moves between the look and the wait is not missed.
            moved.as_mut().enable();
            {
                let state = self.0.state();
                if state.gone {
                    return Err(Gone);
                }
                if !state.writing {
                    return Ok(());
                }
            }
            moved.await;
        }
    }

    /// How much of the message being written, or last written, was handed to the transport.
    #[must_use]
    pub fn written(&self) -> usize {
        self.0.state().handed
    }

    /// Ends the stream with `status`, after what was written. A message none of which was
    /// handed over yet is let go of whole. Asked with part of one handed over and part yet
    /// to be, it cuts the stream instead: a message is never left half said with a status
    /// after it.
    pub fn end(&self, status: Status) {
        let mut state = self.0.state();
        if state.prefix.is_some() {
            // The prefix goes with the first piece: nothing of the message was said.
            state.prefix = None;
            state.rest = Bytes::new();
            state.writing = false;
        } else if state.writing && !state.rest.is_empty() {
            drop(state);
            self.cut(status);
            return;
        }
        if state.end.is_none() && state.cut.is_none() {
            state.end = Some(status);
        }
        Shared::wake(&mut state);
    }

    /// Cuts the stream with `status`: what is left of the message being written is let go
    /// of, and the stream reset, as soon as the transport comes back.
    pub fn cut(&self, status: Status) {
        let mut state = self.0.state();
        state.prefix = None;
        state.rest = Bytes::new();
        state.writing = false;
        if state.cut.is_none() {
            state.cut = Some(status);
        }
        Shared::wake(&mut state);
    }

    /// Resolves once the stream's caller is gone.
    pub async fn gone(&self) {
        loop {
            let mut moved = std::pin::pin!(self.0.moved.notified());
            moved.as_mut().enable();
            if self.0.state().gone {
                return;
            }
            moved.await;
        }
    }
}

impl Drop for Answering {
    fn drop(&mut self) {
        self.end(Status::new(Code::Ok, ""));
    }
}

impl Drop for Answer {
    fn drop(&mut self) {
        {
            let mut state = self.0.state();
            state.gone = true;
            state.prefix = None;
            state.rest = Bytes::new();
        }
        self.0.moved.notify_waiters();
    }
}

impl Body for Answer {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Status>>> {
        let mut state = self.0.state();
        if state.over {
            return Poll::Ready(None);
        }
        if let Some(status) = state.cut.take() {
            state.over = true;
            return Poll::Ready(Some(Err(status)));
        }
        if state.writing {
            if state.prefix.is_some() || !state.rest.is_empty() {
                let mut piece = BytesMut::with_capacity(PIECE.min(PREFIX + state.rest.len()));
                if let Some(prefix) = state.prefix.take() {
                    piece.extend_from_slice(&prefix);
                }
                let taken = (PIECE - piece.len()).min(state.rest.len());
                piece.extend_from_slice(&state.rest[..taken]);
                state.rest.advance(taken);
                state.handed += taken;
                if state.rest.is_empty() {
                    // The message's own bytes are let go of with its last piece copied.
                    state.rest = Bytes::new();
                }
                return Poll::Ready(Some(Ok(Frame::data(piece.freeze()))));
            }
            // Back for more, its last piece handed over: the message has left.
            state.writing = false;
            self.0.moved.notify_waiters();
        }
        if let Some(status) = state.end.take() {
            state.over = true;
            let mut trailers = HeaderMap::new();
            if status.add_header(&mut trailers).is_err() {
                trailers = HeaderMap::new();
                let unwritten = Status::internal("the stream's status could not be written");
                let _plain = unwritten.add_header(&mut trailers);
            }
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }
        state.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn is_end_stream(&self) -> bool {
        self.0.state().over
    }
}
