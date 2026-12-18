//! What the kernel holds unread for a worker's sockets, charged to its storage
//! ([03 §9](../../../docs/03-data-plane.md)).
//!
//! The kernel takes what a TCP socket's peer sends into the socket's receive buffer whether
//! or not the proxy reads it: up to 2 MiB on an upstream socket held to
//! [`RECEIVE_BUFFER`](crate::sockets::RECEIVE_BUFFER), up to 32 MiB on a client's, which
//! autotuning grows as it is read. While the proxy reads a socket, the buffer stays small.
//! Once it stops — where the bytes go is full, or it has not asked for them — the buffer
//! fills within milliseconds, and nothing counted it. So whenever the proxy stops reading a
//! socket its buffer is charged to the worker's storage, at that moment, before the kernel
//! fills it, and given back once the socket is read empty: a socket that stays backed up
//! keeps its charge through each stop and start. A client socket's buffer is what it
//! started at ([`crate::sockets::first_receive`]) until more than that has been read from
//! it, and from then is read back at each stop, so that what autotuning grew it to is
//! charged too. An upstream socket's buffer is fixed.
//!
//! Where it is known up front, the buffer is reserved rather than charged at the stop: an
//! HTTP/1 answer counted at over [`COUNTED`] reserves, before its head is sent, what is left
//! of it to come and no more than its socket's buffer, given back as it is read; a request
//! whose body is not all here with its head reserves its socket's buffer with the head.
//!
//! A charge that does not fit ends its own exchange, and nobody else's: what the kernel
//! would fill before the proxy could refuse it is the exchange's that needs the room. A stop
//! may take storage to seven eighths, as what sockets hold unacknowledged does, so that
//! requests keep the last eighth; a request's own — a body not yet asked for, a pipelining
//! client's next request — may take all of it.
//!
//! Only under a memory limit read from the pod's cgroup, so only on Linux: elsewhere nothing
//! is charged.

// What is here is `pub` so that the fuzz targets, which name the upstream exchange whose
// bounds these traits are, can name it. The module is public only when they are being
// built, so in an ordinary build none of this is API.
#![cfg_attr(not(feature = "fuzzing"), allow(unreachable_pub))]

use crate::sockets;
use crate::storage::{Charge, Exhausted, Storage};
use std::cell::{Cell, RefCell};
use std::pin::Pin;
use std::rc::Rc;

/// The most of a counted answer that is not reserved: what a client takes without the proxy
/// stopping, its queue of 64 KiB and the first 64 KiB its socket holds.
pub(crate) const COUNTED: u64 = 128 * 1024;

/// How far a charge may take storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Within {
    /// Seven eighths of it: a transfer that backs up, whose room is downloads'.
    SevenEighths,
    /// All of it: what a request holds before its answer, a body not yet asked for or a
    /// pipelining client's next request.
    All,
}

/// One worker's account of what the kernel holds unread for its sockets.
#[derive(Debug)]
pub(crate) struct Unread {
    storage: Rc<Storage>,
    on: bool,
    /// What a client socket's receive buffer starts at.
    first: usize,
    /// What an upstream socket held to its buffer may hold: twice what it was allowed, as
    /// the kernel counts it.
    held: usize,
    /// What its sockets' buffers are charged.
    charged: Cell<usize>,
}

impl Unread {
    /// The account of a worker that holds its storage in `storage`, charging nothing unless
    /// `on`, and nothing where the kernel's sizes cannot be read.
    pub(crate) fn new(storage: Rc<Storage>, on: bool) -> Rc<Self> {
        let sizes = sockets::first_receive().zip(sockets::receive_buffer());
        let (first, held) = sizes.map_or((0, 0), |(first, given)| (first, given * 2));
        Rc::new(Self {
            storage,
            on: on && sizes.is_some(),
            first,
            held,
            charged: Cell::new(0),
        })
    }

    /// One that charges nothing.
    #[cfg(test)]
    pub(crate) fn off() -> Rc<Self> {
        Self::with(crate::storage::Storage::new(1 << 20), 0, 0, false)
    }

    /// One on, with the kernel's sizes given rather than read: a client socket's buffer
    /// starting at `first`, an upstream socket's at `held`.
    #[cfg(test)]
    pub(crate) fn with(storage: Rc<Storage>, first: usize, held: usize, on: bool) -> Rc<Self> {
        Rc::new(Self {
            storage,
            on,
            first,
            held,
            charged: Cell::new(0),
        })
    }

    /// For a client socket, whose buffer autotuning grows as it is read.
    pub(crate) fn client(self: &Rc<Self>) -> Receiving {
        self.receiving(Buffer::Grown)
    }

    /// For an upstream socket held to its buffer.
    pub(crate) fn upstream(self: &Rc<Self>) -> Receiving {
        self.receiving(Buffer::Held)
    }

    fn receiving(self: &Rc<Self>, buffer: Buffer) -> Receiving {
        if !self.on {
            return Receiving::off();
        }
        Receiving {
            holder: Some(Rc::new(Holder {
                account: Rc::clone(self),
                buffer,
                charge: RefCell::new(None),
                read: Cell::new(0),
                known: Cell::new(self.first),
                known_at: Cell::new(0),
                owed: Cell::new(false),
            })),
        }
    }

    /// What its sockets' buffers are charged, reserved or held.
    pub(crate) fn charged(&self) -> usize {
        self.charged.get()
    }

    fn add(&self, bytes: usize) {
        self.charged.set(self.charged.get().saturating_add(bytes));
    }

    fn take_off(&self, bytes: usize) {
        self.charged.set(self.charged.get().saturating_sub(bytes));
    }
}

/// How a socket's receive buffer is sized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Buffer {
    /// Held to [`RECEIVE_BUFFER`](crate::sockets::RECEIVE_BUFFER): an upstream socket's.
    Held,
    /// Grown by the kernel as it is read, from the first size: a client socket's.
    Grown,
}

/// One socket's part of its worker's [`Unread`]: what is charged for its buffer, from a
/// stop until it is read empty. One word; nothing where the account is off.
#[derive(Debug, Clone, Default)]
pub struct Receiving {
    holder: Option<Rc<Holder>>,
}

#[derive(Debug)]
struct Holder {
    account: Rc<Unread>,
    buffer: Buffer,
    charge: RefCell<Option<Charge>>,
    /// What has been read from the socket, all told.
    read: Cell<u64>,
    /// What its buffer was last known to be, and how much had been read then.
    known: Cell<usize>,
    known_at: Cell<u64>,
    /// A stop that could not read its buffer back, and was charged, was due to: until it is
    /// read back or let go of.
    owed: Cell<bool>,
}

impl Receiving {
    /// One that charges nothing.
    pub(crate) const fn off() -> Self {
        Self { holder: None }
    }

    /// Whether it charges anything.
    pub(crate) const fn is_on(&self) -> bool {
        self.holder.is_some()
    }

    /// `count` bytes were read from the socket; none means it was read to its end.
    pub(crate) fn read(&self, count: usize) {
        let Some(holder) = &self.holder else {
            return;
        };
        if count == 0 {
            holder.let_go();
            return;
        }
        let count = u64::try_from(count).unwrap_or(u64::MAX);
        holder.read.set(holder.read.get().saturating_add(count));
    }

    /// The socket was read empty: the kernel holds nothing unread for it, and its charge
    /// goes until the next stop.
    pub(crate) fn read_empty(&self) {
        if let Some(holder) = &self.holder {
            holder.let_go();
        }
    }

    /// The proxy stops reading the socket: its buffer is charged, as far as `within` lets
    /// storage go, unless it is charged already — then only what autotuning has grown it to
    /// since. `read_back` reads the buffer back, where more than its first size has been
    /// read since it last was; where it cannot, the size last known is charged.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] if storage has no room for it; nothing more is charged.
    pub(crate) fn held_back(
        &self,
        within: Within,
        read_back: impl FnOnce() -> Option<usize>,
    ) -> Result<(), Exhausted> {
        let Some(holder) = &self.holder else {
            return Ok(());
        };
        if holder.due() {
            if let Some(size) = read_back() {
                holder.known.set(size);
            }
            holder.known_at.set(holder.read.get());
        }
        holder.owed.set(false);
        holder.charge_to(within)
    }

    /// The same, by what cannot read the socket's buffer back, which does not hold the
    /// socket: the size last known is charged, and [`Receiving::owes`] says whether it is to
    /// be read back by what does.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] if storage has no room for it; nothing more is charged.
    pub(crate) fn held_back_as_known(&self, within: Within) -> Result<(), Exhausted> {
        let Some(holder) = &self.holder else {
            return Ok(());
        };
        holder.charge_to(within)?;
        // Owed only once charged: a charge refused ends its exchange, with nothing to read
        // back for.
        if holder.due() {
            holder.owed.set(true);
        }
        Ok(())
    }

    /// Whether the socket's buffer is to be read back by what holds the socket: a stop by
    /// what does not hold it was due to read it back, and the socket has not been read
    /// empty since.
    pub(crate) fn owes(&self) -> bool {
        self.holder.as_ref().is_some_and(|holder| holder.owed.get())
    }

    /// Lets go of its charge, as the proxy lets go of the socket: what the kernel holds for
    /// it from then on is an orphan's.
    pub(crate) fn release(&self) {
        if let Some(holder) = &self.holder {
            holder.let_go();
        }
    }

    /// Reserves for an answer of `left` bytes still to come on an upstream socket: all of
    /// them, and never more than its buffer holds, as far as seven eighths of storage.
    /// Nothing where the account is off.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] if storage has no room for it.
    pub(crate) fn reserve_answer(&self, left: u64) -> Result<Option<Reserved>, Exhausted> {
        let Some(holder) = &self.holder else {
            return Ok(None);
        };
        let buffer = holder.account.held;
        let bytes = usize::try_from(left).unwrap_or(usize::MAX).min(buffer);
        let charge = reserve(&holder.account.storage, bytes, Within::SevenEighths)?;
        holder.account.add(bytes);
        Ok(Some(Reserved {
            charge,
            account: Rc::clone(&holder.account),
            buffer,
        }))
    }

    /// What it charges now.
    #[cfg(test)]
    pub(crate) fn charged(&self) -> usize {
        self.holder.as_ref().map_or(0, |holder| {
            holder.charge.borrow().as_ref().map_or(0, Charge::bytes)
        })
    }
}

impl Holder {
    fn first(&self) -> u64 {
        u64::try_from(self.account.first).unwrap_or(u64::MAX)
    }

    /// Whether a stop is to read its buffer back: one grown by the kernel, past its first
    /// size, read from since it was last read back. One that cannot be read back is taken as
    /// it was last known, until more is read.
    fn due(&self) -> bool {
        let read = self.read.get();
        self.buffer == Buffer::Grown && read > self.first() && read != self.known_at.get()
    }

    /// Charges the socket's buffer as it is known now, past what is charged already.
    fn charge_to(&self, within: Within) -> Result<(), Exhausted> {
        let size = match self.buffer {
            Buffer::Held => self.account.held,
            Buffer::Grown => self.known.get(),
        };
        let mut charge = self.charge.borrow_mut();
        let more = size.saturating_sub(charge.as_ref().map_or(0, Charge::bytes));
        if more == 0 {
            return Ok(());
        }
        let made = reserve(&self.account.storage, more, within)?;
        self.account.add(more);
        match charge.as_mut() {
            Some(charge) => charge.absorb(made),
            None => *charge = Some(made),
        }
        Ok(())
    }

    fn let_go(&self) {
        self.owed.set(false);
        if let Some(charge) = self.charge.borrow_mut().take() {
            self.account.take_off(charge.bytes());
        }
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        self.let_go();
    }
}

/// A counted answer's reservation on its upstream socket: what is left of it to come, and
/// no more than the socket's buffer.
#[derive(Debug)]
pub(crate) struct Reserved {
    charge: Charge,
    account: Rc<Unread>,
    buffer: usize,
}

impl Reserved {
    /// `left` bytes of the answer are still to come: what the reservation holds past that,
    /// within the buffer, goes back.
    pub(crate) fn left(&mut self, left: u64) {
        let keep = usize::try_from(left).unwrap_or(usize::MAX).min(self.buffer);
        let less = self.charge.bytes().saturating_sub(keep);
        if less > 0 {
            self.charge.shrink(less);
            self.account.take_off(less);
        }
    }

    /// What it reserves.
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> usize {
        self.charge.bytes()
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        self.account.take_off(self.charge.bytes());
    }
}

fn reserve(storage: &Rc<Storage>, bytes: usize, within: Within) -> Result<Charge, Exhausted> {
    match within {
        Within::SevenEighths => storage.reserve_within_seven_eighths(bytes),
        Within::All => storage.reserve(bytes),
    }
}

/// A socket the proxy may stop reading while its peer goes on sending: what is charged for
/// it, and its buffer as the kernel has it now.
pub trait Receives {
    /// Its part of its worker's [`Unread`], if it has one.
    fn receiving(&self) -> Option<&Receiving> {
        None
    }

    /// Its receive buffer, read back from the kernel; nothing where it cannot be.
    fn receive_buffer(&self) -> Option<usize> {
        None
    }

    /// The proxy stops reading it, as [`Receiving::held_back`] says.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] if storage has no room for its buffer.
    fn held_back(&self, within: Within) -> Result<(), Exhausted> {
        self.receiving().map_or(Ok(()), |receiving| {
            receiving.held_back(within, || self.receive_buffer())
        })
    }
}

/// A borrowed socket, as a tunnel carries its sides: what is charged for it is its own.
impl<T: Receives + ?Sized> Receives for &mut T {
    fn receiving(&self) -> Option<&Receiving> {
        (**self).receiving()
    }

    fn receive_buffer(&self) -> Option<usize> {
        (**self).receive_buffer()
    }
}

/// What the kernel holds unread for TLS is the socket's beneath: records TLS has not yet
/// read, whose bytes are the socket's.
impl<S: Receives> Receives for tokio_boring::SslStream<S> {
    fn receiving(&self) -> Option<&Receiving> {
        self.get_ref().receiving()
    }

    fn receive_buffer(&self) -> Option<usize> {
        self.get_ref().receive_buffer()
    }
}

/// A plain TCP socket: nothing is charged for it of itself, but its buffer can be read back.
impl Receives for tokio::net::TcpStream {
    fn receive_buffer(&self) -> Option<usize> {
        socket2::SockRef::from(self).recv_buffer_size().ok()
    }
}

/// An in-memory pipe, as tests use for a socket: nothing of the kernel's.
impl Receives for tokio::io::DuplexStream {}

/// A body whose source the proxy may stop reading: told so by what takes its frames when it
/// stops taking them because where they go is full, so that the source's socket is charged
/// what the kernel goes on taking into it ([`Receives`]).
pub trait HeldBack: http_body::Body {
    /// What takes its frames takes no more for now, because where they go is full. A body
    /// read from nothing the kernel holds does nothing.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] if storage has no room for its source's buffer: the exchange is to end.
    /// An answer's body then fails, its next poll saying so.
    fn held_back(self: Pin<&mut Self>) -> Result<(), Exhausted> {
        Ok(())
    }

    /// Why an answer's body failed with `error`: what a server answers in its place before
    /// any of its head went ([`Failure::replacement`]), and why it cut the connection after.
    fn failure(_error: &Self::Error) -> Failure {
        Failure::Upstream
    }
}

/// Why an answer's body failed, as the server it was going out on tells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The upstream failed it, or anything else did but the two below.
    Upstream,
    /// The request's deadline passed before the answer's end.
    Deadline,
    /// The worker ran short of storage (14 §8).
    Storage,
}

impl Failure {
    /// The status a server answers in place of an answer whose body failed so before any
    /// of its head went: 503 where the worker ran short of storage (14 §8), 502 otherwise.
    #[must_use]
    pub fn replacement(self) -> http::StatusCode {
        match self {
            Self::Storage => http::StatusCode::SERVICE_UNAVAILABLE,
            Self::Upstream | Self::Deadline => http::StatusCode::BAD_GATEWAY,
        }
    }
}

/// A body given whole is in memory already.
impl<D: bytes::Buf> HeldBack for http_body_util::Full<D> {}

/// So is one with nothing in it.
impl<D: bytes::Buf> HeldBack for http_body_util::Empty<D> {}

/// A test's stream of frames, made in memory.
#[cfg(test)]
impl<S> HeldBack for http_body_util::StreamBody<S> where Self: http_body::Body {}

#[cfg(test)]
mod tests;
