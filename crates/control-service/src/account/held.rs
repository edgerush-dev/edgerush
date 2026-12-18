//! A listener's [`Account`] kept for its streams as they are served: each request's body
//! counted as its bytes pass to tonic ([`Counted`]), with what its server says it keeps of
//! messages come whole ([`Stream::keeps`]) and the answers waiting for its caller to read
//! ([`Stream::queued`]), and the stream the account names ended, wherever it waits.
//!
//! A stream whose messages come whole in one read, as a synchronous data plane's asks do,
//! never holds anything, and never takes the account's lock: it is touched only when a
//! read leaves a message under way, or completes one that was.
//!
//! A stream ended for room has its body fail with `RESOURCE_EXHAUSTED` and why
//! ([`Stream::ended`]), which its server ends the stream with as it does for any read that
//! fails (`reading::ended_with`). It is counted here and told as the listener's other
//! events that repeat are: the first at once, then at most once a minute with how many
//! since. It is no message refused, and `reading::refused` does not count it as one.

use super::framing::Framing;
use super::{Account, Hold};
use crate::telling::{self, Tellings};
use bytes::Bytes;
use edgerush_telemetry::{Exposition, Kind};
use hyper::body::{Body, Frame, SizeHint};
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use tokio::sync::Notify;
use tokio::time::Instant;
use tonic::Status;

#[cfg(test)]
mod tests;

/// What a stream ended for room is told.
const SAID: &str = "the bytes this server's streams hold for their callers are at their most, \
                    and this stream had held its own the longest";

/// Why a stream ended for room failed, as its status's source: what tells it from a message
/// refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("ended for the room of the bytes it held")]
pub struct HeldLongest;

/// A stream ended for room, as it is told: the call it was, where its caller is, and how
/// many were ended since the last told, it among them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    /// Its method's path.
    pub call: &'static str,
    /// The address its connection came from, if known.
    pub peer: Option<SocketAddr>,
    /// How many streams were ended since the last told: one for the first, told at once.
    pub ended: u64,
}

impl fmt::Display for Ended {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { call, peer, ended } = self;
        // The method alone, of the call's path.
        let call = call.rsplit('/').next().unwrap_or(call);
        match peer {
            Some(peer) => write!(f, "a stream from {peer} on {call} ended")?,
            None => write!(f, "a stream on {call} ended")?,
        }
        if *ended > 1 {
            write!(f, ", the last of {ended} in the last minute")?;
        }
        f.write_str(
            ": the bytes held for callers were at their most, and it had held its own the longest",
        )
    }
}

/// One stream's place among those that may be ended: whether it has been, and who to wake.
#[derive(Debug, Default)]
struct Slot {
    ended: AtomicBool,
    /// Whether it holds anything, as it last said: only one that does can be ended.
    holding: AtomicBool,
    /// Whoever reads its body, waiting for more of it.
    waiting: Mutex<Option<Waker>>,
    /// Whoever else waits to hear of its end ([`Stream::until_ended`]).
    told: Notify,
}

impl Slot {
    /// Ends it, and wakes whoever waits on its body.
    fn end(&self) {
        self.ended.store(true, Ordering::Release);
        if let Some(waiting) = locked(&self.waiting).take() {
            waiting.wake();
        }
        self.told.notify_waiters();
    }
}

/// A lock taken, whatever a holder that panicked left: what it guards is counts.
fn locked<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The account, and the streams holding something in it.
#[derive(Debug)]
struct Kept {
    account: Account<Instant>,
    holding: HashMap<Hold, Holding>,
}

/// A stream holding something: its slot, and what is said of it if it is ended.
#[derive(Debug)]
struct Holding {
    slot: Arc<Slot>,
    call: &'static str,
    peer: Option<SocketAddr>,
}

/// The last stream ended, as it waits to be told: its call, and where its caller is.
type Last = (&'static str, Option<SocketAddr>);

/// Where the streams ended are told.
type Told = Arc<dyn Fn(Ended) + Send + Sync>;

/// A listener's account of the bytes its streams hold, shared by them.
pub struct Holds {
    kept: Mutex<Kept>,
    /// The streams ended for room.
    ended: AtomicU64,
    tellings: Arc<Mutex<Tellings<Last, 1>>>,
    told: Told,
}

impl fmt::Debug for Holds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Holds")
            .field("kept", &self.kept)
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}

impl Holds {
    /// An account of at most `limit` bytes, the streams it ends told to `told`.
    #[must_use]
    pub fn new(limit: u64, told: impl Fn(Ended) + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            kept: Mutex::new(Kept {
                account: Account::new(limit),
                holding: HashMap::new(),
            }),
            ended: AtomicU64::new(0),
            tellings: Arc::default(),
            told: Arc::new(told),
        })
    }

    /// The most its streams may hold in all.
    #[must_use]
    pub fn limit(&self) -> u64 {
        locked(&self.kept).account.limit()
    }

    /// What its streams hold now.
    #[must_use]
    pub fn held(&self) -> u64 {
        locked(&self.kept).account.held()
    }

    /// The streams it ended for room.
    #[must_use]
    pub fn ended(&self) -> u64 {
        self.ended.load(Ordering::Relaxed)
    }

    /// A stream's hold, nothing held yet: `call`, its method's path, from `peer`.
    #[must_use]
    pub fn stream(self: &Arc<Self>, call: &'static str, peer: Option<SocketAddr>) -> Stream {
        Stream(Arc::new(Parts {
            holds: Arc::clone(self),
            call,
            peer,
            slot: Arc::default(),
            held: Mutex::new(Held::default()),
        }))
    }

    /// A stream holds `bytes` now, in all, `held` its place if it has one: those the account
    /// names are ended, counted and told.
    fn set(&self, parts: &Parts, held: &mut Held, bytes: u64) {
        let ended = {
            let mut kept = locked(&self.kept);
            let hold = match held.hold {
                Some(hold) => hold,
                // Nothing held, and none to hold: it has no place to take.
                None if bytes == 0 => return,
                None => {
                    let hold = kept.account.open();
                    held.hold = Some(hold);
                    hold
                }
            };
            // Ended already: it holds nothing, whatever still passes before its body fails.
            if kept.account.is_ended(hold) {
                return;
            }
            if bytes > 0 {
                kept.holding.entry(hold).or_insert_with(|| Holding {
                    slot: Arc::clone(&parts.slot),
                    call: parts.call,
                    peer: parts.peer,
                });
            } else {
                kept.holding.remove(&hold);
            }
            let ended = kept.account.set(hold, bytes, Instant::now());
            ended
                .into_iter()
                .filter_map(|hold| kept.holding.remove(&hold))
                .collect::<Vec<_>>()
        };
        // Told and woken with the account let go of: a waker may run what takes it again.
        // Counted before it is woken, so that its caller never learns of its end with the
        // count yet to show it.
        for Holding { slot, call, peer } in ended {
            self.ended.fetch_add(1, Ordering::Relaxed);
            slot.end();
            let told = Arc::clone(&self.told);
            telling::tell(
                &self.tellings,
                0,
                (call, peer),
                move |(call, peer), ended| {
                    told(Ended { call, peer, ended });
                },
            );
        }
    }

    /// A stream is gone: what it held is held no more.
    fn close(&self, hold: Hold) {
        let mut kept = locked(&self.kept);
        kept.holding.remove(&hold);
        kept.account.close(hold);
    }
}

/// What a stream holds, by where: counted together, as one hold.
#[derive(Debug, Default)]
struct Held {
    /// Its place in the account, once it has held something.
    hold: Option<Hold>,
    /// The bytes that have come of a message not yet whole.
    under_way: u64,
    /// The bytes its server keeps of messages come whole: pieces being joined, or a message
    /// waiting to be handed on.
    kept: u64,
    /// The bytes of answers waiting for its caller to read.
    waiting: u64,
    /// Whether its server is done with it: it holds nothing then, whatever is said of it.
    gone: bool,
}

impl Held {
    /// All it holds, wherever.
    const fn all(&self) -> u64 {
        self.under_way
            .saturating_add(self.kept)
            .saturating_add(self.waiting)
    }
}

/// One stream's parts, shared by its body and its server.
#[derive(Debug)]
struct Parts {
    holds: Arc<Holds>,
    call: &'static str,
    peer: Option<SocketAddr>,
    slot: Arc<Slot>,
    held: Mutex<Held>,
}

impl Drop for Parts {
    fn drop(&mut self) {
        if let Some(hold) = locked(&self.held).hold {
            self.holds.close(hold);
        }
    }
}

/// One stream's hold in its listener's account: what its body leaves under way
/// ([`Counted`]), and what its server says it keeps ([`Self::keeps`]). Its clones are the
/// one hold.
#[derive(Debug, Clone)]
pub struct Stream(Arc<Parts>);

impl Stream {
    /// Whether the account ended this stream for room.
    #[must_use]
    pub fn is_ended(&self) -> bool {
        self.0.slot.ended.load(Ordering::Acquire)
    }

    /// What a stream ended for room ends with: `RESOURCE_EXHAUSTED`, and why.
    #[must_use]
    pub fn ended() -> Status {
        let mut status = Status::resource_exhausted(SAID);
        status.set_source(Arc::new(HeldLongest));
        status
    }

    /// Its server keeps `bytes` of messages come whole, until they are handed on: pieces
    /// being joined, a message waiting for its turn. None once they are. Said by whoever
    /// reads the stream's body, between its reads: a read that then waits is woken if the
    /// stream is ended for what it keeps.
    pub fn keeps(&self, bytes: u64) {
        let mut held = locked(&self.0.held);
        held.kept = bytes;
        self.hold(&mut held);
    }

    /// `bytes` more of answers wait for its caller to read, queued for it. Said by whoever
    /// queues them, on whatever thread.
    pub fn queued(&self, bytes: u64) {
        let mut held = locked(&self.0.held);
        held.waiting = held.waiting.saturating_add(bytes);
        self.hold(&mut held);
    }

    /// `bytes` of answers that waited do so no more: handed to the transport, or not to be.
    pub fn written(&self, bytes: u64) {
        let mut held = locked(&self.0.held);
        held.waiting = held.waiting.saturating_sub(bytes);
        self.hold(&mut held);
    }

    /// Its server is done with it: it holds nothing from now, whatever is still said of it,
    /// as an answer queued for a stream that has just ended may be.
    pub fn gone(&self) {
        let mut held = locked(&self.0.held);
        *held = Held {
            hold: held.hold,
            gone: true,
            ..Held::default()
        };
        self.0.slot.holding.store(false, Ordering::Release);
        self.0.holds.set(&self.0, &mut held, 0);
    }

    /// Resolves once the account has ended this stream: for a server that waits on something
    /// other than the stream's body, as one does on room to write an answer.
    pub async fn until_ended(&self) {
        loop {
            let mut told = std::pin::pin!(self.0.slot.told.notified());
            // Heard from here, so that an end between the look and the wait is not missed.
            told.as_mut().enable();
            if self.is_ended() {
                return;
            }
            told.await;
        }
    }

    /// `bytes` have come of a message not yet whole, none between messages.
    fn under_way(&self, bytes: u64) {
        let mut held = locked(&self.0.held);
        held.under_way = bytes;
        self.hold(&mut held);
    }

    /// It holds what `held` says now, nothing once its server is done with it.
    fn hold(&self, held: &mut Held) {
        if held.gone {
            return;
        }
        let all = held.all();
        self.0.slot.holding.store(all > 0, Ordering::Release);
        self.0.holds.set(&self.0, held, all);
    }

    /// Whether it holds anything, as it last said.
    fn is_holding(&self) -> bool {
        self.0.slot.holding.load(Ordering::Acquire)
    }

    /// Whoever reads its body waits for more of it: woken if the stream is ended meanwhile.
    fn wait(&self, waiting: &Waker) {
        let mut kept = locked(&self.0.slot.waiting);
        if !kept.as_ref().is_some_and(|kept| kept.will_wake(waiting)) {
            *kept = Some(waiting.clone());
        }
    }
}

/// A request's body, its bytes counted in its listener's account as they pass: what has
/// come of a message not yet whole is held by its stream until the message is, and the
/// body fails once the account has ended the stream.
#[derive(Debug)]
pub struct Counted<B> {
    body: B,
    framing: Framing,
    stream: Stream,
    /// What the account was last told is under way.
    told: u64,
}

impl<B> Counted<B> {
    /// `body`, counted as `stream`'s.
    pub fn new(body: B, stream: Stream) -> Self {
        Self {
            body,
            framing: Framing::new(),
            stream,
            told: 0,
        }
    }

    /// `bytes` of the body pass: the account is told what is then under way, if that is
    /// news. A message that became whole lets go of what was held of it first, so that a
    /// stream whose next message has begun in the same read is held anew, not since the
    /// last one began.
    fn pass(&mut self, bytes: &[u8]) {
        let passed = self.framing.pass(bytes);
        if passed.whole && self.told > 0 {
            self.stream.under_way(0);
            self.told = 0;
        }
        if passed.under_way != self.told {
            self.stream.under_way(passed.under_way);
            self.told = passed.under_way;
        }
    }
}

impl<B> Body for Counted<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Status>>> {
        let this = &mut *self;
        if this.stream.is_ended() {
            return Poll::Ready(Some(Err(Stream::ended())));
        }
        match Pin::new(&mut this.body).poll_frame(cx) {
            Poll::Pending => {
                // Only a stream that holds something can be ended: of a message under way, or
                // of what its server keeps.
                if this.stream.is_holding() {
                    this.stream.wait(cx.waker());
                    // Ended between the look above and the wait: nobody else wakes it.
                    if this.stream.is_ended() {
                        return Poll::Ready(Some(Err(Stream::ended())));
                    }
                }
                Poll::Pending
            }
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(bytes) = frame.data_ref() {
                    this.pass(bytes);
                    // Its own may be the one the account ended for these bytes.
                    if this.stream.is_ended() {
                        return Poll::Ready(Some(Err(Stream::ended())));
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => {
                Poll::Ready(Some(Err(Status::from_error(error.into()))))
            }
            Poll::Ready(None) => {
                if this.told > 0 {
                    this.stream.under_way(0);
                    this.told = 0;
                }
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// The metrics of `listeners`' accounts, each listener's with its labels, named from
/// `prefix`: `<prefix>_stream_bytes`, what its streams hold for their callers now;
/// `<prefix>_stream_bytes_most`, the most they may; and `<prefix>_streams_ended_total`,
/// the streams ended for room.
#[must_use]
pub fn exposition(prefix: &str, listeners: &[(&[(&str, &str)], &Holds)]) -> String {
    let mut scrape = Exposition::new();
    let name = format!("{prefix}_stream_bytes");
    let help = "Bytes its streams hold for their callers: what has come of messages not yet \
                whole, and what its servers keep of those that are until they are handed on.";
    scrape.family(&name, Kind::Gauge, help);
    for (labels, holds) in listeners {
        scrape.sample(&name, labels, holds.held());
    }
    let name = format!("{prefix}_stream_bytes_most");
    let help = "The most bytes its streams may hold for their callers: past it the stream that \
                has held its own the longest is ended.";
    scrape.family(&name, Kind::Gauge, help);
    for (labels, holds) in listeners {
        scrape.sample(&name, labels, holds.limit());
    }
    let name = format!("{prefix}_streams_ended_total");
    let help = "Streams ended, RESOURCE_EXHAUSTED, as the bytes held for callers were at their \
                most and they had held their own the longest.";
    scrape.family(&name, Kind::Counter, help);
    for (labels, holds) in listeners {
        scrape.sample(&name, labels, holds.ended());
    }
    scrape.finish()
}
