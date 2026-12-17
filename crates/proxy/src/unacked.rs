//! What a worker's sockets hold unacknowledged, charged to its storage before it is handed
//! to them ([03 §9](../../../docs/03-data-plane.md)).
//!
//! The kernel keeps every byte handed to a TCP socket until the peer acknowledges it, up to
//! a send buffer it grows by itself (4 MiB by default), and nothing bounds what all of a
//! worker's sockets hold together: downloads to clients far away, or clients that read fast
//! and then vanish, can take a pod past its memory limit within seconds. So every byte a
//! worker hands a socket it writes to — a client's, HTTP/1, HTTP/2, TLS or a tunnel's, and
//! an upstream's — is charged to its storage first, and given back once the peer has
//! acknowledged it. A socket whose charge cannot be taken waits, as a full one does: what
//! reaches the kernel never exceeds what storage allowed, at any link speed.
//!
//! A socket's first 64 KiB unacknowledged, what a full client socket holds under the mark,
//! may use all of storage; past them, a socket waits once storage is seven eighths held, so
//! that requests keep the last eighth.
//!
//! Linux says what a socket has had acknowledged only when asked
//! ([`crate::sockets::acknowledged`], about 0.5 µs). A socket asks every 256 KiB it is
//! handed, and when storage is short for it; an answer small enough never asks. A kept
//! connection or a pooled socket gone quiet keeps the charge for what it last wrote until it
//! writes again, so while storage is short — for a socket's write, or for anything else it
//! is asked for — every socket holding a charge is asked, at most once every 100 ms, before
//! anything is refused. A socket that waits asks again a smoothed round trip later, at least
//! 1 ms, the timer's grain; bytes it finds acknowledged wake the next that waits, and it
//! wakes the next in turn while room is left.
//!
//! Only under a memory limit read from the pod's cgroup, so only on Linux: elsewhere nothing
//! is charged.

use crate::sockets::{self, Acknowledged, Raw};
use crate::storage::{Charge, Exhausted, Storage};
use crate::unread::{Receives, Receiving};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep};

/// What a socket may hold unacknowledged against all of storage: what a full client socket
/// holds under the mark. Past it, only up to seven eighths.
pub(crate) const FIRST: usize = 64 * 1024;

/// How much a socket is handed between asks of what it has had acknowledged, and the most
/// one write is charged for.
pub(crate) const LOOK: usize = 256 * 1024;

/// How often, at most, every socket holding a charge is asked while storage is short.
pub(crate) const EVERY: Duration = Duration::from_millis(100);

/// The least a socket that waits waits before it asks again: the timer's grain.
pub(crate) const LEAST_WAIT: Duration = Duration::from_millis(1);

/// How many sockets may have held charges before those gone are cleared from the list.
const CLEARED: usize = 64;

/// One worker's account of what its sockets hold unacknowledged.
#[derive(Debug)]
pub(crate) struct Unacked {
    storage: Rc<Storage>,
    on: bool,
    /// Every socket that has held a charge, for the look at all of them.
    holders: RefCell<Vec<Weak<Holder>>>,
    /// How long `holders` may grow before those gone are cleared from it.
    clear_at: Cell<usize>,
    /// The sockets that wait, the longest waiting first.
    waiting: RefCell<VecDeque<Weak<Holder>>>,
    /// When every socket was last asked.
    looked: Cell<Option<Instant>>,
    /// What its sockets hold, charged.
    charged: Cell<usize>,
    /// How many times one of its sockets has waited, all told.
    waits: Cell<u64>,
}

impl Unacked {
    /// An account charging `storage`, and nothing at all unless `on`: a worker under a
    /// memory limit read from the pod's cgroup. Charging, it has every socket asked before
    /// storage refuses anything, as a socket's own write short of room does: what a kept
    /// connection gone quiet holds is otherwise given back only as it writes again.
    pub(crate) fn new(storage: Rc<Storage>, on: bool) -> Rc<Self> {
        Rc::new_cyclic(|me: &Weak<Self>| {
            if on {
                let me = Weak::clone(me);
                storage.when_short(move || {
                    if let Some(account) = me.upgrade() {
                        account.look_at_all(Instant::now());
                    }
                });
            }
            Self {
                storage,
                on,
                holders: RefCell::default(),
                clear_at: Cell::new(CLEARED),
                waiting: RefCell::default(),
                looked: Cell::new(None),
                charged: Cell::new(0),
                waits: Cell::new(0),
            }
        })
    }

    /// An account that charges nothing, for what is no worker's.
    #[cfg(test)]
    pub(crate) fn off() -> Rc<Self> {
        Self::new(Storage::new(crate::storage::LIMIT), false)
    }

    /// How what is handed to `stream`, a socket of the worker's, is charged.
    pub(crate) fn sending(self: &Rc<Self>, stream: &TcpStream) -> Sending {
        if !self.on {
            return Sending::off();
        }
        Sending::through(Holder::new(self, Ask::Socket(raw(stream))))
    }

    /// What its sockets hold unacknowledged, charged.
    pub(crate) fn charged(&self) -> usize {
        self.charged.get()
    }

    /// How many times one of its sockets has waited for room, all told.
    pub(crate) fn waits(&self) -> u64 {
        self.waits.get()
    }

    /// Asks every socket holding a charge what it has had acknowledged, and gives that
    /// back, unless they were asked less than [`EVERY`] ago.
    fn look_at_all(&self, now: Instant) {
        if self
            .looked
            .get()
            .is_some_and(|looked| now.saturating_duration_since(looked) < EVERY)
        {
            return;
        }
        self.looked.set(Some(now));
        // Taken out first: asking gives back, which wakes, which must find the list free.
        let holders: Vec<Rc<Holder>> = self
            .holders
            .borrow()
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        for holder in holders.iter().filter(|holder| holder.charged.get() > 0) {
            holder.look();
        }
    }

    /// Keeps `holder` for the look at all of them, clearing out those gone as the list
    /// doubles.
    fn hold(&self, holder: &Rc<Holder>) {
        let mut holders = self.holders.borrow_mut();
        if holders.len() >= self.clear_at.get() {
            holders.retain(|held| held.strong_count() > 0);
            self.clear_at.set((holders.len() * 2).max(CLEARED));
        }
        holders.push(Rc::downgrade(holder));
    }

    /// Wakes the socket that has waited longest, if one does.
    fn wake_next(&self) {
        loop {
            let Some(next) = self.waiting.borrow_mut().pop_front() else {
                return;
            };
            let Some(holder) = next.upgrade() else {
                continue;
            };
            holder.queued.set(false);
            let waker = holder.waker.borrow_mut().take();
            if let Some(waker) = waker {
                waker.wake();
                return;
            }
        }
    }
}

/// How a socket says what its peer has acknowledged.
#[derive(Debug)]
enum Ask {
    /// The kernel, asked of the socket.
    Socket(Raw),
    /// A test's stand-in for the kernel.
    #[cfg(test)]
    Told(Rc<Told>),
}

impl Ask {
    fn ask(&self) -> Option<Acknowledged> {
        match self {
            Self::Socket(raw) => sockets::acknowledged(*raw),
            #[cfg(test)]
            Self::Told(told) => told.ask(),
        }
    }
}

/// The number the kernel knows `stream` by.
#[cfg(unix)]
fn raw(stream: &TcpStream) -> Raw {
    use std::os::fd::AsRawFd;
    stream.as_raw_fd()
}

/// The number the kernel knows `stream` by.
#[cfg(windows)]
fn raw(stream: &TcpStream) -> Raw {
    use std::os::windows::io::AsRawSocket;
    stream.as_raw_socket()
}

/// What one socket holds unacknowledged, charged, and how it is asked of. Its socket's
/// own, and dropped no later than the socket is closed, so that it is never asked of
/// another that took its number.
#[derive(Debug)]
struct Holder {
    account: Rc<Unacked>,
    ask: Ask,
    /// What it holds of its first 64 KiB, charged against all of storage.
    first: RefCell<Option<Charge>>,
    /// What it holds past them, charged against seven eighths of it.
    rest: RefCell<Option<Charge>>,
    /// The two together.
    charged: Cell<usize>,
    /// What the kernel last said the peer had acknowledged, all told.
    acknowledged: Cell<u64>,
    /// What it has been handed since it last asked.
    since: Cell<usize>,
    /// Its smoothed round trip, as the kernel last said; none until asked.
    round_trip: Cell<Duration>,
    /// Kept in its account's list for the look at all of them.
    held: Cell<bool>,
    /// Waiting for room, since the write that found none.
    waits: Cell<bool>,
    /// What to wake when room may have come; taken by whoever wakes it.
    waker: RefCell<Option<Waker>>,
    /// In its account's line of those that wait.
    queued: Cell<bool>,
    /// When it asks again while it waits.
    again: RefCell<Option<Pin<Box<Sleep>>>>,
}

impl Holder {
    fn new(account: &Rc<Unacked>, ask: Ask) -> Rc<Self> {
        Rc::new(Self {
            account: Rc::clone(account),
            ask,
            first: RefCell::new(None),
            rest: RefCell::new(None),
            charged: Cell::new(0),
            acknowledged: Cell::new(0),
            since: Cell::new(0),
            round_trip: Cell::new(Duration::ZERO),
            held: Cell::new(false),
            waits: Cell::new(false),
            waker: RefCell::new(None),
            queued: Cell::new(false),
            again: RefCell::new(None),
        })
    }

    /// Charges as much of `want` bytes as storage has room for, the first 64 KiB against
    /// all of it and the rest against seven eighths, in that order; what it charged.
    fn take(self: &Rc<Self>, want: usize) -> usize {
        let storage = &self.account.storage;
        let charged = self.charged.get();
        let of_first = want.min(FIRST.saturating_sub(charged));
        let first = of_first.min(storage.room());
        let mut taken = 0;
        if first > 0 && grow(&self.first, first, storage, Storage::reserve) {
            taken = first;
        }
        // Past the first 64 KiB: none unless they are all charged, for storage is at its
        // limit, and so past seven eighths, if any of them was short.
        let rest = (want - of_first).min(storage.room_within_seven_eighths());
        if rest > 0
            && grow(
                &self.rest,
                rest,
                storage,
                Storage::reserve_within_seven_eighths,
            )
        {
            taken += rest;
        }
        if taken > 0 {
            self.charged.set(charged + taken);
            self.account.charged.set(self.account.charged.get() + taken);
            if !self.held.replace(true) {
                self.account.hold(self);
            }
        }
        taken
    }

    /// Gives back `bytes` of what it holds, no more than it holds: those last charged
    /// first, so that what it holds of its first 64 KiB goes last. Wakes the socket that
    /// has waited longest.
    fn give_back(&self, bytes: usize) {
        let charged = self.charged.get();
        let bytes = bytes.min(charged);
        if bytes == 0 {
            return;
        }
        let left = charged - bytes;
        let rest_left = left.saturating_sub(FIRST);
        shrink_to(&self.rest, rest_left);
        shrink_to(&self.first, left - rest_left);
        self.charged.set(left);
        self.account
            .charged
            .set(self.account.charged.get().saturating_sub(bytes));
        self.account.wake_next();
    }

    /// Asks what the peer has acknowledged since it last asked, and gives that back.
    fn look(&self) {
        self.since.set(0);
        let Some(told) = self.ask.ask() else {
            return;
        };
        if told.round_trip > Duration::ZERO {
            self.round_trip.set(told.round_trip);
        }
        let fresh = told
            .bytes
            .saturating_sub(self.acknowledged.replace(told.bytes));
        // No more than it holds: the kernel's count began with the connection, and may say
        // a byte of its handshake.
        self.give_back(usize::try_from(fresh).unwrap_or(usize::MAX));
    }

    /// Waits for room, woken by `waker`; in its account's line unless it already is. Counts
    /// a wait if it was not waiting.
    fn wait(self: &Rc<Self>, waker: &Waker) {
        {
            let mut held = self.waker.borrow_mut();
            if !held.as_ref().is_some_and(|held| held.will_wake(waker)) {
                *held = Some(waker.clone());
            }
        }
        if !self.queued.replace(true) {
            self.account
                .waiting
                .borrow_mut()
                .push_back(Rc::downgrade(self));
        }
        if !self.waits.replace(true) {
            self.account.waits.set(self.account.waits.get() + 1);
        }
    }

    /// Has room again, and wakes the next that waits while room is left.
    fn has_room(&self) {
        if self.waits.replace(false) {
            self.again.borrow_mut().take();
            self.waker.borrow_mut().take();
            if self.account.storage.room() > 0 {
                self.account.wake_next();
            }
        }
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        self.first.get_mut().take();
        self.rest.get_mut().take();
        let charged = self.charged.replace(0);
        self.account
            .charged
            .set(self.account.charged.get().saturating_sub(charged));
        if charged > 0 {
            self.account.wake_next();
        }
    }
}

/// Grows `charge` by `bytes`, or makes it with `reserve`: whether storage took them.
fn grow(
    charge: &RefCell<Option<Charge>>,
    bytes: usize,
    storage: &Rc<Storage>,
    reserve: fn(&Rc<Storage>, usize) -> Result<Charge, Exhausted>,
) -> bool {
    let mut charge = charge.borrow_mut();
    match charge.as_mut() {
        Some(charge) => charge.grow(bytes).is_ok(),
        None => reserve(storage, bytes)
            .map(|made| *charge = Some(made))
            .is_ok(),
    }
}

/// Shrinks `charge` to `bytes`, if it holds more.
fn shrink_to(charge: &RefCell<Option<Charge>>, bytes: usize) {
    if let Some(charge) = charge.borrow_mut().as_mut() {
        charge.shrink(charge.bytes().saturating_sub(bytes));
    }
}

/// How what is handed to one socket is charged: through its account, or not at all. A
/// word, as every connection's future holds one (14 §3).
#[derive(Debug, Default)]
pub(crate) struct Sending {
    holder: Option<Rc<Holder>>,
}

impl Sending {
    /// Nothing charged: a worker with no memory limit read, or a socket that is no
    /// worker's.
    pub(crate) fn off() -> Self {
        Self::default()
    }

    fn through(holder: Rc<Holder>) -> Self {
        Self {
            holder: Some(holder),
        }
    }

    /// Room to hand the socket up to `want` bytes: how many it may hand it now, charged,
    /// never more than [`LOOK`]. Pending while storage has no room for any; then woken by
    /// bytes given back on the worker, or its own round trip on.
    pub(crate) fn poll_room(&mut self, cx: &mut Context<'_>, want: usize) -> Poll<usize> {
        let Some(holder) = &self.holder else {
            return Poll::Ready(want);
        };
        let want = want.min(LOOK);
        if want == 0 {
            return Poll::Ready(0);
        }
        if holder.since.get() >= LOOK {
            holder.look();
        }
        loop {
            let mut taken = holder.take(want);
            if taken == 0 {
                // Short: what this socket has had acknowledged, then every socket's, then
                // memory let go of since storage last looked.
                holder.look();
                holder.account.look_at_all(Instant::now());
                holder.account.storage.sweep();
                taken = holder.take(want);
            }
            if taken > 0 {
                holder.has_room();
                return Poll::Ready(taken);
            }
            holder.wait(cx.waker());
            let after = holder.round_trip.get().max(LEAST_WAIT);
            let mut again = holder.again.borrow_mut();
            let asks = again.get_or_insert_with(|| Box::pin(tokio::time::sleep(after)));
            if asks.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            *again = None;
        }
    }

    /// `written` of the `taken` bytes charged went to the socket; the rest are given back.
    pub(crate) fn wrote(&self, taken: usize, written: usize) {
        let Some(holder) = &self.holder else {
            return;
        };
        holder.since.set(holder.since.get().saturating_add(written));
        if written < taken {
            holder.give_back(taken - written);
        }
    }

    /// Writes `buf` to `stream` as far as storage has room for, charged.
    pub(crate) fn poll_write<W: AsyncWrite + ?Sized>(
        &mut self,
        stream: Pin<&mut W>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.holder.is_none() {
            return stream.poll_write(cx, buf);
        }
        let taken = std::task::ready!(self.poll_room(cx, buf.len()));
        let written = stream.poll_write(cx, &buf[..taken]);
        self.wrote(taken, written_of(&written));
        written
    }

    /// Writes `bufs` to `stream`, in order, as far as storage has room for, charged.
    pub(crate) fn poll_write_vectored<W: AsyncWrite + ?Sized>(
        &mut self,
        stream: Pin<&mut W>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.holder.is_none() {
            return stream.poll_write_vectored(cx, bufs);
        }
        let total = bufs
            .iter()
            .map(|buf| buf.len())
            .fold(0, usize::saturating_add);
        let taken = std::task::ready!(self.poll_room(cx, total));
        let written = if taken >= total {
            stream.poll_write_vectored(cx, bufs)
        } else {
            // Room for part: the slices as far as it goes, the last cut short.
            let mut parts = [io::IoSlice::new(&[]); PARTS];
            let (mut count, mut left) = (0, taken);
            for buf in bufs {
                if left == 0 || count == PARTS {
                    break;
                }
                let part = buf.len().min(left);
                parts[count] = io::IoSlice::new(&buf[..part]);
                (count, left) = (count + 1, left - part);
            }
            stream.poll_write_vectored(cx, &parts[..count])
        };
        self.wrote(taken, written_of(&written));
        written
    }
}

/// The most slices a write cut short for room is handed.
const PARTS: usize = 16;

/// How many bytes a write took: none unless it is done and took some.
fn written_of(written: &Poll<io::Result<usize>>) -> usize {
    match written {
        Poll::Ready(Ok(count)) => *count,
        _ => 0,
    }
}

/// A socket written through its charge and read straight, what the kernel holds unread for
/// it charged while it is not read: a passed-through client's, which nothing else of the
/// worker's wraps.
#[derive(Debug)]
pub(crate) struct Charged<S> {
    stream: S,
    sending: Sending,
    receiving: Receiving,
}

impl<S> Charged<S> {
    /// `stream`, what it is handed charged as `sending` says, and what the kernel holds
    /// unread for it as `receiving` does.
    pub(crate) fn new(stream: S, sending: Sending, receiving: Receiving) -> Self {
        Self {
            stream,
            sending,
            receiving,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Charged<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let (before, room) = (buf.filled().len(), buf.remaining());
        let polled = Pin::new(&mut this.stream).poll_read(cx, buf);
        // What the kernel holds unread for it: nothing once a read finds nothing waiting.
        match polled {
            Poll::Ready(Ok(())) if room > 0 => this.receiving.read(buf.filled().len() - before),
            Poll::Pending => this.receiving.read_empty(),
            Poll::Ready(_) => {}
        }
        polled
    }
}

impl<S: Receives> Receives for Charged<S> {
    fn receiving(&self) -> Option<&Receiving> {
        Some(&self.receiving)
    }

    fn receive_buffer(&self) -> Option<usize> {
        self.stream.receive_buffer()
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Charged<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.sending.poll_write(Pin::new(&mut this.stream), cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.sending
            .poll_write_vectored(Pin::new(&mut this.stream), cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

/// A test's stand-in for what the kernel says of a socket: what its peer has acknowledged,
/// set by the test, and how many times it was asked.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct Told {
    acknowledged: Cell<u64>,
    round_trip: Cell<Duration>,
    asked: Cell<usize>,
}

#[cfg(test)]
impl Told {
    /// The peer has acknowledged `bytes` more.
    pub(crate) fn acknowledge(&self, bytes: u64) {
        self.acknowledged.set(self.acknowledged.get() + bytes);
    }

    /// The round trip the kernel says.
    pub(crate) fn round_trip(&self, round_trip: Duration) {
        self.round_trip.set(round_trip);
    }

    /// How many times it was asked.
    pub(crate) fn asked(&self) -> usize {
        self.asked.get()
    }

    fn ask(&self) -> Option<Acknowledged> {
        self.asked.set(self.asked.get() + 1);
        Some(Acknowledged {
            bytes: self.acknowledged.get(),
            round_trip: self.round_trip.get(),
        })
    }
}

#[cfg(all(test, target_os = "linux"))]
impl Unacked {
    /// How many sockets, still open, have held a charge.
    pub(crate) fn sockets(&self) -> usize {
        self.holders
            .borrow()
            .iter()
            .filter(|holder| holder.strong_count() > 0)
            .count()
    }
}

#[cfg(test)]
impl Unacked {
    /// How what is handed to a socket the test tells for is charged.
    pub(crate) fn told(self: &Rc<Self>, told: &Rc<Told>) -> Sending {
        if !self.on {
            return Sending::off();
        }
        Sending::through(Holder::new(self, Ask::Told(Rc::clone(told))))
    }
}

#[cfg(test)]
mod tests;
