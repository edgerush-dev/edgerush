//! What one worker holds for requests, and how much it may
//! ([14 §8](../../../docs/14-downstream-server.md)).
//!
//! Every allocation a worker makes for requests on either hop — the blocks heads and bodies
//! are read into, what is staged to be written, frames copied out — is paid for here before
//! it is made, and stays paid for as long as it lives. A payment is a [`Charge`], which gives
//! its bytes back when it is dropped, so that storage and what it is charged cannot part: a
//! charge held beside the allocation it pays for goes when the allocation does. Growth
//! reserves the new size before the old charge goes, because for a moment both are live.
//!
//! A reservation that would pass the limit fails at once, once memory freed since the last
//! sweep has been looked for, and what is held for memory gone elsewhere has been asked
//! back ([`Storage::when_short`]: what sockets have had acknowledged, 03 §9). Nothing here
//! waits for memory to come free, and what a refusal means — closing a connection,
//! cancelling an exchange — is the caller's to decide (14 §8).
//!
//! Memory its owner lets go of is not always gone: a frame cut from a block shares the
//! block's memory, and holds all of it for as long as the frame lives. So an owner that lets
//! go of memory something else still holds a piece of hands it here with its charge
//! ([`Charge::outlive`]), and the memory and its charge go only once storage finds nothing
//! else holding it — trying to take it back is the one way this end can learn that the last
//! piece has gone (14 §3). Each time memory is handed over, the [`LOOKED_AT`] that have
//! waited longest are looked at, so that memory goes about as soon as its pieces do: a
//! request whose body is kept leaves a block here, and left for the worker's once-a-second
//! sweep, those are a second's worth of requests' blocks. The sweep looks at all of them,
//! and so does a reservation that would not fit, first — but not again at once after a look
//! that found next to nothing: a worker held at its limit would otherwise pay for a look at
//! every block with every refusal, as often as its clients cared to be refused. It waits
//! [`PAUSE`] for each memory looked at, so that memory freed meanwhile is found that much
//! late: 1.6 ms for a worker's whole 256 MiB in 16 KiB blocks.
//!
//! One per worker, and it never leaves it. Nothing here does I/O, and a clock is read only
//! where a reservation would be refused with more than [`FEW`] memories waiting.

#![cfg_attr(not(feature = "fuzzing"), allow(unreachable_pub))]

use bytes::BytesMut;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use std::time::{Duration, Instant};

/// How many of the memories waiting on pieces of them are looked at each time another
/// joins them, the longest waiting first. More than one, so that those nothing holds go
/// faster than more come: what waits is then no more than about twice what is let go of
/// while its pieces are held.
pub const LOOKED_AT: usize = 2;

/// So few memories waiting that all of them are looked at before any refusal: under half a
/// microsecond's work.
const FEW: usize = 64;

/// A look pays for itself if it frees one in this many of the memories it looks at, and may
/// then be followed by another at once: each is freed but once.
const PAYS: usize = 16;

/// How long to wait after a look that did not pay, for each memory looked at. Looking at one
/// takes 4 to 8 ns, so such looks take no more than about a twelfth of a worker's time.
const PAUSE: Duration = Duration::from_nanos(100);

/// What a worker may hold for requests unless it is told otherwise: the data plane's
/// ceiling, which its memory limit is shared out under ([`edgerush_config::memory`]).
pub const LIMIT: usize = edgerush_config::memory::STORAGE_CEILING;

/// What a worker's own answers and refusals may draw on above the limit, and nothing else:
/// enough for a worker that has run out to say so rather than close (14 §8). Theirs
/// whatever cannot be refused holds past the limit.
pub const PROVISION: usize = 1024 * 1024;

/// What [`Storage::when_short`] asks.
struct Short(Box<dyn Fn()>);

impl std::fmt::Debug for Short {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Short")
    }
}

/// One worker's account of the storage it holds for requests.
#[derive(Debug)]
pub struct Storage {
    limit: usize,
    /// How far past `limit` a charge for the worker's own answers may go; and how much of
    /// them it holds, whatever else holds the account past its limit.
    provision: usize,
    used: Cell<usize>,
    /// What the worker's own answers hold: the charges made under [`Ceiling::Provision`].
    answers: Cell<usize>,
    /// What answers' compressors hold: the charges made under [`Ceiling::Compressors`].
    compressors: Cell<usize>,
    /// Asked before a reservation is refused ([`Storage::when_short`]).
    short: RefCell<Option<Short>>,
    /// Whether `short` is being asked: what it gives back must not ask it again.
    asking: Cell<bool>,
    /// Memory its owner let go of while something else still held a piece of it, and what
    /// it is charged: the longest waiting first, but for any passed over while still held.
    outlived: RefCell<VecDeque<(BytesMut, usize)>>,
    /// Until when a refusal does not look at `outlived`: the last look freed too little.
    paused: Cell<Option<Instant>>,
}

/// A reservation refused: it would have taken the worker past its limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{wanted} bytes more would take the worker past its limit of {limit}, with {used} held")]
pub struct Exhausted {
    /// What was asked for.
    pub wanted: usize,
    /// What was held when it was asked.
    pub used: usize,
    /// What the worker may hold.
    pub limit: usize,
}

impl Storage {
    /// An account that may hold up to `limit` bytes, and [`PROVISION`] more for the worker's
    /// own answers, holding none.
    pub fn new(limit: usize) -> Rc<Self> {
        Self::with_provision(limit, PROVISION)
    }

    /// The same, with `provision` for the worker's own answers.
    pub fn with_provision(limit: usize, provision: usize) -> Rc<Self> {
        Rc::new(Self {
            limit,
            provision,
            used: Cell::new(0),
            answers: Cell::new(0),
            compressors: Cell::new(0),
            short: RefCell::new(None),
            asking: Cell::new(false),
            outlived: RefCell::new(VecDeque::new()),
            paused: Cell::new(None),
        })
    }

    /// Has `short` asked before any reservation is refused, at most once a refusal, and the
    /// reservation tried again: what it gives back of charges held for memory that has gone
    /// elsewhere, which only it can learn of — what the worker's sockets have had
    /// acknowledged, given back otherwise only as they write (03 §9). One at a time: a
    /// second replaces the first.
    pub fn when_short(&self, short: impl Fn() + 'static) {
        *self.short.borrow_mut() = Some(Short(Box::new(short)));
    }

    /// Asks [`Storage::when_short`]'s, unless it is being asked already; whether it was.
    fn ask_short(&self) -> bool {
        if self.asking.replace(true) {
            return false;
        }
        let asked = match self.short.try_borrow() {
            Ok(short) => short.as_ref().map(|short| (short.0)()).is_some(),
            Err(_) => false,
        };
        self.asking.set(false);
        asked
    }

    /// Releases the charges of memory handed over by [`Charge::outlive`] that nothing else
    /// holds any longer, and drops that memory. For the worker's once-a-second sweep, and
    /// for a reservation that would otherwise be refused, by way of
    /// [`Storage::sweep_unless_paused`].
    pub fn sweep(&self) {
        let mut released = 0;
        self.outlived.borrow_mut().retain_mut(|(memory, bytes)| {
            let alone = held_by_nothing_else(memory, *bytes);
            if alone {
                released += *bytes;
            }
            !alone
        });
        self.used.set(self.used.get().saturating_sub(released));
    }

    /// Sweeps before a refusal, unless the last time freed too little to be worth doing again
    /// so soon ([`PAYS`], [`PAUSE`]). With no more than [`FEW`] waiting it always does, and
    /// does not ask `now` what time it is.
    fn sweep_unless_paused(&self, now: impl FnOnce() -> Instant) {
        let waiting = self.outlived.borrow().len();
        if waiting <= FEW {
            if waiting > 0 {
                self.sweep();
            }
            return;
        }
        let now = now();
        if self.paused.get().is_some_and(|until| now < until) {
            return;
        }
        self.sweep();
        let freed = waiting - self.outlived.borrow().len();
        let paid = freed.saturating_mul(PAYS) >= waiting;
        let pause = PAUSE.saturating_mul(u32::try_from(waiting).unwrap_or(u32::MAX));
        self.paused
            .set(if paid { None } else { now.checked_add(pause) });
    }

    /// Keeps `memory`, charged `bytes`, until nothing else holds it; and first frees those of
    /// the [`LOOKED_AT`] longest waiting that nothing holds any more, passing over to the
    /// back of the line those that are still held.
    fn wait_on(&self, memory: BytesMut, bytes: usize) {
        let mut outlived = self.outlived.borrow_mut();
        let mut released = 0;
        for _ in 0..LOOKED_AT.min(outlived.len()) {
            let Some((mut oldest, charged)) = outlived.pop_front() else {
                break;
            };
            if held_by_nothing_else(&mut oldest, charged) {
                released += charged;
            } else {
                outlived.push_back((oldest, charged));
            }
        }
        outlived.push_back((memory, bytes));
        self.used.set(self.used.get().saturating_sub(released));
    }

    /// How many pieces of memory are waiting on something else to let go of them.
    #[cfg(test)]
    pub fn outlived(&self) -> usize {
        self.outlived.borrow().len()
    }

    /// What it holds: the bytes of every charge not yet dropped, and of memory outlived.
    pub fn used(&self) -> usize {
        self.used.get()
    }

    /// What is left under the limit; memory outlived and freed since the last sweep is not
    /// counted back.
    pub fn room(&self) -> usize {
        self.limit.saturating_sub(self.used.get())
    }

    /// What is left under seven eighths of the limit, for what the kernel holds past each
    /// socket's first 64 KiB: the last eighth stays requests' (03 §9). Memory outlived and
    /// freed since the last sweep is not counted back.
    pub fn room_within_seven_eighths(&self) -> usize {
        seven_eighths(self.limit).saturating_sub(self.used.get())
    }

    /// How far it holds past the limit: what was charged past it, and the worker's own
    /// answers drawing on the provision.
    pub fn over(&self) -> usize {
        self.used.get().saturating_sub(self.limit)
    }

    /// Whether a byte more would fit under the limit, memory freed since the last sweep
    /// looked for as before any refusal. Asking charges nothing.
    pub fn has_room(&self) -> bool {
        let room = self.take(1, Ceiling::Limit).is_ok();
        if room {
            self.give(1, Ceiling::Limit);
        }
        room
    }

    /// Reserves `bytes`, if they fit under the limit with everything already held.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] if they do not, or if the count would overflow; nothing is charged.
    pub fn reserve(self: &Rc<Self>, bytes: usize) -> Result<Charge, Exhausted> {
        self.charge(bytes, Ceiling::Limit)
    }

    /// Reserves `bytes` for the worker's own answer or refusal, which may go past the limit
    /// as far as the provision allows. Nothing else may use it: while such a charge takes
    /// the account past its limit, [`Storage::reserve`] refuses everything. What cannot be
    /// refused ([`Storage::reserve_past`]) may hold the account past the limit and the
    /// provision together; the worker's own answers still have the provision's worth, so
    /// that a worker that has run out can say so rather than close (14 §8).
    ///
    /// # Errors
    ///
    /// [`Exhausted`] if they fit neither under the limit and the provision together nor,
    /// with the worker's other answers, within the provision.
    pub fn reserve_answer(self: &Rc<Self>, bytes: usize) -> Result<Charge, Exhausted> {
        self.charge(bytes, Ceiling::Provision)
    }

    /// Reserves `bytes` for what the kernel holds of a socket's past its first 64 KiB,
    /// which may take the account to seven eighths of its limit and no further: the last
    /// eighth stays requests' (03 §9).
    ///
    /// # Errors
    ///
    /// [`Exhausted`] if they do not fit under seven eighths of the limit with everything
    /// already held.
    pub fn reserve_within_seven_eighths(
        self: &Rc<Self>,
        bytes: usize,
    ) -> Result<Charge, Exhausted> {
        self.charge(bytes, Ceiling::SevenEighths)
    }

    /// Reserves `bytes` for an answer's compressor (03 §5). Compressors together hold no more
    /// than half the limit, and one more takes the account no further than seven eighths of
    /// it: an answer can go as it came, and most of what is held is for those that cannot
    /// do with less.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] if they do not fit under seven eighths of the limit with everything
    /// already held, or under half of it with the other compressors.
    pub fn reserve_compressor(self: &Rc<Self>, bytes: usize) -> Result<Charge, Exhausted> {
        // Looked at first: what `take` does to find room makes none among the compressors.
        let used = self.compressors.get();
        let limit = self.limit / 2;
        if used.checked_add(bytes).is_none_or(|total| total > limit) {
            return Err(Exhausted {
                wanted: bytes,
                used,
                limit,
            });
        }
        self.charge(bytes, Ceiling::Compressors)
    }

    /// Charges `bytes` of memory already held, which cannot be refused: counted whether or
    /// not they fit, past the limit if need be, so that the account says what is held while
    /// room is made by letting other memory go (15 §3).
    pub fn reserve_past(self: &Rc<Self>, bytes: usize) -> Charge {
        self.used.set(self.used.get().saturating_add(bytes));
        Charge {
            storage: Rc::clone(self),
            bytes,
            ceiling: Ceiling::Limit,
        }
    }

    fn charge(self: &Rc<Self>, bytes: usize, ceiling: Ceiling) -> Result<Charge, Exhausted> {
        self.take(bytes, ceiling)?;
        Ok(Charge {
            storage: Rc::clone(self),
            bytes,
            ceiling,
        })
    }

    /// Counts `bytes` more as held, if they fit under `ceiling`.
    fn take(&self, bytes: usize, ceiling: Ceiling) -> Result<(), Exhausted> {
        let limit = match ceiling {
            Ceiling::SevenEighths | Ceiling::Compressors => seven_eighths(self.limit),
            Ceiling::Limit => self.limit,
            Ceiling::Provision => self.limit.saturating_add(self.provision),
        };
        // The worker's own answers have the provision's worth whatever else holds the
        // account: what cannot be refused may hold it past the limit and the provision.
        let provided = ceiling == Ceiling::Provision
            && self
                .answers
                .get()
                .checked_add(bytes)
                .is_some_and(|answers| answers <= self.provision);
        let fits = |used: usize| {
            used.checked_add(bytes)
                .filter(|&total| total <= limit || provided)
        };
        let mut used = self.used.get();
        if fits(used).is_none() {
            // Memory outlived may have been freed since the last sweep: a worker streaming
            // fast frees far more than its limit in the time between two. Looked for only
            // here, where the answer would otherwise be a refusal.
            self.sweep_unless_paused(Instant::now);
            used = self.used.get();
        }
        if fits(used).is_none() && self.ask_short() {
            used = self.used.get();
        }
        match fits(used) {
            Some(total) => {
                self.used.set(total);
                self.tallied(ceiling, bytes, 0);
                Ok(())
            }
            None => Err(Exhausted {
                wanted: bytes,
                used,
                limit,
            }),
        }
    }

    /// Counts `bytes` fewer as held. Never short: only a charge gives back, and only what
    /// it took.
    fn give(&self, bytes: usize, ceiling: Ceiling) {
        let used = self.used.get();
        debug_assert!(bytes <= used, "{bytes} released of {used}");
        self.used.set(used.saturating_sub(bytes));
        self.tallied(ceiling, 0, bytes);
    }

    /// Keeps the count of what the worker's own answers hold, and of what compressors do, for
    /// a charge under `ceiling` that grew by `more` or shrank by `less`.
    fn tallied(&self, ceiling: Ceiling, more: usize, less: usize) {
        let tally = match ceiling {
            Ceiling::Provision => &self.answers,
            Ceiling::Compressors => &self.compressors,
            Ceiling::SevenEighths | Ceiling::Limit => return,
        };
        let held = tally.get().saturating_add(more);
        debug_assert!(less <= held, "{less} let go of {held}");
        tally.set(held.saturating_sub(less));
    }

    /// What the worker's own answers hold.
    #[cfg(test)]
    pub fn answers(&self) -> usize {
        self.answers.get()
    }
}

/// Bytes reserved against a worker's [`Storage`], held until this is dropped.
#[derive(Debug)]
#[must_use = "a charge dropped at once pays for nothing"]
pub struct Charge {
    storage: Rc<Storage>,
    bytes: usize,
    /// How far it may grow.
    ceiling: Ceiling,
}

/// Which of an account's ceilings a charge is made under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ceiling {
    /// Seven eighths of the limit, for what the kernel holds past each socket's first
    /// 64 KiB.
    SevenEighths,
    /// The same, for answers' compressors, which hold no more than half the limit together.
    Compressors,
    /// The limit, which everything is held to.
    Limit,
    /// The limit and the provision above it, for the worker's own answers alone.
    Provision,
}

impl Charge {
    /// Reserves `more` besides, for storage that is growing; on a refusal nothing changes.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] if the worker cannot pay for it.
    pub fn grow(&mut self, more: usize) -> Result<(), Exhausted> {
        self.storage.take(more, self.ceiling)?;
        self.bytes += more;
        Ok(())
    }

    /// Counts `more` besides for memory already held, which cannot be refused: past the limit
    /// if need be, as [`Storage::reserve_past`].
    pub fn grow_past(&mut self, more: usize) {
        let storage = &self.storage;
        storage.used.set(storage.used.get().saturating_add(more));
        storage.tallied(self.ceiling, more, 0);
        self.bytes += more;
    }

    /// Gives back `less` of what it reserves, for storage that has shrunk, and no more than
    /// it reserves.
    pub fn shrink(&mut self, less: usize) {
        let less = less.min(self.bytes);
        self.storage.give(less, self.ceiling);
        self.bytes -= less;
    }

    /// What it reserves.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Splits off `bytes` of what it reserves, no more than it reserves, into a charge of
    /// their own: what the account holds does not change, so nothing is let go of and
    /// reserved again as memory changes hands.
    pub fn split(&mut self, bytes: usize) -> Charge {
        let bytes = bytes.min(self.bytes);
        self.bytes -= bytes;
        Charge {
            storage: Rc::clone(&self.storage),
            bytes,
            ceiling: self.ceiling,
        }
    }

    /// Takes over what `other`, a charge on the same account, reserves: again nothing is let
    /// go of or reserved.
    pub fn absorb(&mut self, mut other: Charge) {
        debug_assert!(Rc::ptr_eq(&self.storage, &other.storage));
        let bytes = std::mem::take(&mut other.bytes);
        // Held under this one's ceiling from now on: an answer's no longer, or now one.
        self.storage.tallied(other.ceiling, 0, bytes);
        self.storage.tallied(self.ceiling, bytes, 0);
        self.bytes += bytes;
    }

    /// Lets go of `memory`, which this pays for, keeping its charge if anything else still
    /// holds a piece of it. The charge is then left with the account, with the memory,
    /// until the account finds it held by nothing else — as more memory is let go of, or at
    /// a [`Storage::sweep`] — and this charges nothing from now on.
    ///
    /// `memory` must be the whole of what this pays for, or what is left of it after pieces
    /// were split off: whether anything else holds it is learned by trying to take back as
    /// much of it as this was charged.
    pub fn outlive(&mut self, mut memory: BytesMut) {
        if !held_by_nothing_else(&mut memory, self.bytes) {
            let bytes = std::mem::take(&mut self.bytes);
            // Held by the account from now on, and no answer's.
            self.storage.tallied(self.ceiling, 0, bytes);
            self.storage.wait_on(memory, bytes);
        }
    }
}

/// Seven eighths of `limit`, rounded up: the last eighth is requests'.
const fn seven_eighths(limit: usize) -> usize {
    limit - limit / 8
}

/// Whether `memory` is all its owner's: whether all `size` bytes of it can be taken back.
/// Empties it, as nothing in memory being let go of is anyone's.
fn held_by_nothing_else(memory: &mut BytesMut, size: usize) -> bool {
    memory.clear();
    memory.try_reclaim(size)
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.storage.give(self.bytes, self.ceiling);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use proptest::prelude::*;

    #[test]
    fn a_charge_holds_its_bytes_until_it_is_dropped() {
        let storage = Storage::new(100);
        let first = storage.reserve(30).unwrap();
        let second = storage.reserve(50).unwrap();
        assert_eq!((first.bytes(), second.bytes()), (30, 50));
        assert_eq!(storage.used(), 80);
        drop(first);
        assert_eq!(storage.used(), 50);
        drop(second);
        assert_eq!(storage.used(), 0);
    }

    /// Up to the limit exactly, and not a byte past it; a refusal charges nothing and says
    /// what was asked against what.
    #[test]
    fn a_reservation_past_the_limit_is_refused_and_charges_nothing() {
        let storage = Storage::new(100);
        let _held = storage.reserve(60).unwrap();
        assert_eq!(
            storage.reserve(41).unwrap_err(),
            Exhausted {
                wanted: 41,
                used: 60,
                limit: 100
            }
        );
        assert_eq!(storage.used(), 60);
        let _rest = storage.reserve(40).unwrap();
        assert_eq!(storage.used(), 100);
        assert!(storage.reserve(1).is_err());
    }

    /// A full account has no room for a byte more, and one below its limit has; asking
    /// charges nothing.
    #[test]
    fn a_full_account_has_no_room() {
        let storage = Storage::new(100);
        assert!(storage.has_room());
        let held = storage.reserve(100).unwrap();
        assert!(!storage.has_room());
        assert_eq!(storage.used(), 100);
        drop(held);
        assert!(storage.has_room());
        assert_eq!(storage.used(), 0);
    }

    /// A count that would wrap is refused, not wrapped into a small number that fits.
    #[test]
    fn a_reservation_that_would_overflow_the_count_is_refused() {
        let storage = Storage::new(usize::MAX);
        let _held = storage.reserve(usize::MAX - 1).unwrap();
        assert!(storage.reserve(2).is_err());
        assert_eq!(storage.used(), usize::MAX - 1);
    }

    /// Growing reserves the new size while the old is still held, because both allocations
    /// are live until the copy is made: a worker near its limit cannot grow into it.
    #[test]
    fn growth_is_paid_for_before_the_old_charge_goes() {
        let storage = Storage::new(100);
        let old = storage.reserve(40).unwrap();
        assert!(storage.reserve(64).is_err(), "grew past the limit");
        let new = storage.reserve(60).unwrap();
        drop(old);
        assert_eq!(storage.used(), new.bytes());
    }

    /// Memory that is held already is counted whether or not it fits, past the limit if need
    /// be, and while it is nothing else fits; it is let go of as any charge is.
    #[test]
    fn memory_already_held_is_counted_past_the_limit() {
        let storage = Storage::with_provision(100, 0);
        let mut held = storage.reserve_past(60);
        assert_eq!((storage.used(), storage.over()), (60, 0));
        held.grow_past(90);
        assert_eq!(
            (storage.used(), storage.room(), storage.over(), held.bytes()),
            (150, 0, 50, 150)
        );
        assert!(storage.reserve(1).is_err());
        held.shrink(100);
        assert_eq!((storage.used(), storage.over()), (50, 0));
        drop(held);
        assert_eq!(storage.used(), 0);
    }

    /// The provision above the limit is for the worker's own answers alone: an ordinary
    /// reservation stops at the limit, one for an answer goes on to the provision's end,
    /// and while it is out nothing ordinary fits. Each charge grows only as far as the
    /// ceiling it was made under.
    #[test]
    fn the_provision_is_for_the_workers_own_answers_alone() {
        let storage = Storage::with_provision(100, 50);
        let mut ordinary = storage.reserve(100).unwrap();
        assert!(storage.reserve(1).is_err());
        assert!(
            ordinary.grow(1).is_err(),
            "an ordinary charge grew past the limit"
        );
        let mut answer = storage.reserve_answer(40).unwrap();
        assert_eq!(storage.used(), 140);
        assert!(answer.grow(10).is_ok());
        assert!(answer.grow(1).is_err(), "grew past the provision");
        assert!(storage.reserve_answer(1).is_err());
        drop(ordinary);
        assert!(
            storage.reserve(49).is_ok(),
            "the limit counts the answer's charge"
        );
        assert!(
            storage.reserve(51).is_err(),
            "the limit counts the answer's charge"
        );
        drop(answer);
        assert_eq!(storage.used(), 0);
    }

    /// What cannot be refused may hold the account past the limit and the provision
    /// together, as the pod's socket memory does (03 §9); the worker's own answers still
    /// have the provision's worth, no more, and have it back as they go.
    #[test]
    fn the_provision_is_the_workers_own_answers_whatever_is_held_past_the_limit() {
        let storage = Storage::with_provision(100, 50);
        let past = storage.reserve_past(300);
        assert!(storage.reserve(1).is_err());
        let mut answer = storage.reserve_answer(40).unwrap();
        assert!(answer.grow(10).is_ok());
        assert!(answer.grow(1).is_err(), "grew past the provision");
        assert!(storage.reserve_answer(1).is_err());
        assert_eq!((storage.used(), storage.answers()), (350, 50));
        answer.shrink(20);
        let other = storage.reserve_answer(20).unwrap();
        assert!(storage.reserve_answer(1).is_err());
        drop((answer, other));
        assert_eq!((storage.used(), storage.answers()), (300, 0));
        assert!(
            storage.reserve_answer(50).is_ok(),
            "the provision is not whole again"
        );
        drop(past);
        assert_eq!((storage.used(), storage.answers()), (0, 0));
    }

    /// A reservation that would be refused asks first what may give back what it holds, and
    /// is tried again; one that fits asks nothing, and the asking asks nothing of itself.
    #[test]
    fn a_reservation_short_of_room_asks_first_for_what_may_be_given_back() {
        let storage = Storage::new(100);
        let held = Rc::new(RefCell::new(Some(storage.reserve(100).unwrap())));
        let asked = Rc::new(Cell::new(0));
        {
            let (account, held, asked) =
                (Rc::downgrade(&storage), Rc::clone(&held), Rc::clone(&asked));
            storage.when_short(move || {
                asked.set(asked.get() + 1);
                held.borrow_mut().take();
                // What gives back may itself reserve: that asks nothing more.
                if let Some(account) = account.upgrade() {
                    assert!(account.reserve(1000).is_err());
                }
            });
        }
        let taken = storage.reserve(60).unwrap();
        assert_eq!((asked.get(), storage.used()), (1, 60));
        assert!(storage.reserve(41).is_err(), "nothing more was given back");
        assert_eq!(asked.get(), 2);
        let _fits = storage.reserve(40).unwrap();
        assert_eq!(asked.get(), 2, "asked of a reservation that fitted");
        drop(taken);
    }

    /// An answer's bytes stop counting as an answer's as they go to a charge of another
    /// kind, or are left with the account outliving their charge, and count as one as they
    /// come to an answer's charge.
    #[test]
    fn what_the_answers_hold_follows_their_bytes() {
        let storage = Storage::with_provision(1000, 100);
        let mut answer = storage.reserve_answer(30).unwrap();
        let mut ordinary = storage.reserve(20).unwrap();
        let piece = answer.split(10);
        assert_eq!(storage.answers(), 30, "split off, still an answer's");
        ordinary.absorb(piece);
        assert_eq!(storage.answers(), 20);
        answer.absorb(storage.reserve(5).unwrap());
        assert_eq!(storage.answers(), 25);
        answer.grow_past(5);
        assert_eq!(storage.answers(), 30);
        let mut memory = BytesMut::zeroed(30);
        let held = memory.split_to(1).freeze();
        answer.outlive(memory);
        assert_eq!(storage.answers(), 0);
        drop((answer, ordinary, held));
        storage.sweep();
        assert_eq!((storage.used(), storage.answers()), (0, 0));
    }

    /// What the kernel holds past a socket's first 64 KiB stops at seven eighths of the
    /// limit, everything else held counted toward it, and grows no further; the last eighth
    /// stays for everything else.
    #[test]
    fn the_last_eighth_is_kept_from_the_kernels_charges() {
        let storage = Storage::new(800);
        let request = storage.reserve(300).unwrap();
        assert_eq!(storage.room_within_seven_eighths(), 400);
        let mut kernel = storage.reserve_within_seven_eighths(400).unwrap();
        assert_eq!(storage.room_within_seven_eighths(), 0);
        assert!(kernel.grow(1).is_err(), "grew past seven eighths");
        assert_eq!(
            storage.reserve_within_seven_eighths(1).unwrap_err(),
            Exhausted {
                wanted: 1,
                used: 700,
                limit: 700
            }
        );
        let last = storage.reserve(100).unwrap();
        assert_eq!((storage.used(), storage.room()), (800, 0));
        drop(request);
        assert!(kernel.grow(201).is_err(), "the last eighth's 100 counted");
        assert!(kernel.grow(200).is_ok());
        assert_eq!(storage.room_within_seven_eighths(), 0);
        drop((kernel, last));
        assert_eq!(storage.used(), 0);
    }

    /// Compressors hold up to half the limit together, and take the account no further than
    /// seven eighths of it; what they give back is theirs to take again.
    #[test]
    fn compressors_hold_half_the_limit_at_most_and_none_of_the_last_eighth() {
        let storage = Storage::new(800);
        let first = storage.reserve_compressor(300).unwrap();
        // Half of it is theirs together, however much more is free.
        assert_eq!(
            storage.reserve_compressor(101).unwrap_err(),
            Exhausted {
                wanted: 101,
                used: 300,
                limit: 400
            }
        );
        let second = storage.reserve_compressor(100).unwrap();
        assert!(storage.reserve_compressor(1).is_err());
        assert_eq!(storage.used(), 400);
        // What one gives back another takes.
        drop(second);
        let second = storage.reserve_compressor(50).unwrap();
        drop((first, second));
        assert_eq!(storage.used(), 0);

        // The last eighth is requests', whoever holds the rest.
        let mut held = storage.reserve(650).unwrap();
        assert_eq!(
            storage.reserve_compressor(51).unwrap_err(),
            Exhausted {
                wanted: 51,
                used: 650,
                limit: 700
            }
        );
        let _compressor = storage.reserve_compressor(50).unwrap();
        // Which they still have.
        held.grow(100).unwrap();
        assert_eq!(storage.used(), 800);
    }

    /// A reservation for a compressor that would overflow the count is refused.
    #[test]
    fn a_compressors_reservation_that_would_overflow_is_refused() {
        let storage = Storage::new(usize::MAX);
        let _held = storage.reserve_compressor(1).unwrap();
        assert!(storage.reserve_compressor(usize::MAX).is_err());
        assert_eq!(storage.used(), 1);
    }

    /// Memory let go of while a piece of it is held elsewhere keeps its charge, through any
    /// number of sweeps, until the piece has gone; memory let go of whole releases it at
    /// once.
    #[test]
    fn memory_outlived_by_a_piece_of_it_stays_charged_until_a_sweep_finds_it_free() {
        let storage = Storage::new(1024);
        let mut charge = storage.reserve(64).unwrap();
        let mut memory = BytesMut::zeroed(64);
        let piece = memory.split_to(16).freeze();
        charge.outlive(memory);
        drop(charge);
        assert_eq!((storage.used(), storage.outlived()), (64, 1));
        storage.sweep();
        assert_eq!(storage.used(), 64, "released while a piece was held");
        drop(piece);
        storage.sweep();
        assert_eq!((storage.used(), storage.outlived()), (0, 0));

        let mut whole = storage.reserve(64).unwrap();
        whole.outlive(BytesMut::zeroed(64));
        drop(whole);
        assert_eq!((storage.used(), storage.outlived()), (0, 0));
    }

    /// Memory `size` long let go of with a piece of it still held, and the piece.
    fn outlived(storage: &Rc<Storage>, size: usize) -> Bytes {
        let mut charge = storage.reserve(size).unwrap();
        let mut memory = BytesMut::zeroed(size);
        let piece = memory.split_to(1).freeze();
        charge.outlive(memory);
        piece
    }

    /// Memory outlived goes, with its charge, as more memory is outlived, with no sweep:
    /// the two that have waited longest are looked at each time, freed if nothing holds
    /// them any more and passed over, to be looked at again, if something still does.
    #[test]
    fn memory_outlived_goes_once_its_pieces_have_as_more_is_outlived() {
        let storage = Storage::new(1024);
        let first = outlived(&storage, 64);
        let second = outlived(&storage, 32);
        assert_eq!((storage.used(), storage.outlived()), (96, 2));

        drop(second);
        let third = outlived(&storage, 16);
        assert_eq!(
            (storage.used(), storage.outlived()),
            (64 + 16, 2),
            "the second, free, not freed, or the first, still held, freed"
        );

        drop(first);
        let fourth = outlived(&storage, 8);
        assert_eq!(
            (storage.used(), storage.outlived()),
            (16 + 8, 2),
            "the first, passed over while held, not looked at again"
        );

        drop((third, fourth));
        storage.sweep();
        assert_eq!((storage.used(), storage.outlived()), (0, 0));
    }

    /// `count` memories of 8 bytes each let go of while a piece of each is held, and the
    /// pieces.
    fn waiting(storage: &Rc<Storage>, count: usize) -> Vec<Bytes> {
        (0..count).map(|_| outlived(storage, 8)).collect()
    }

    /// A look before a refusal that frees next to nothing is not followed by another until it
    /// has been paid for by a wait; then what was freed meanwhile is found.
    #[test]
    fn a_look_that_frees_next_to_nothing_is_not_repeated_at_once() {
        let storage = Storage::new(1 << 20);
        let mut pieces = waiting(&storage, 1_000);
        let start = Instant::now();
        // One in a hundred: not worth another look at once.
        pieces.truncate(990);
        storage.sweep_unless_paused(|| start);
        assert_eq!(storage.outlived(), 990);
        pieces.clear();
        storage.sweep_unless_paused(|| start + PAUSE * 999);
        assert_eq!(storage.outlived(), 990, "looked again before its time");
        storage.sweep_unless_paused(|| start + PAUSE * 1_000);
        assert_eq!((storage.outlived(), storage.used()), (0, 0));
    }

    /// A look that frees a good part of what waits may be followed by another at once, so
    /// that a worker letting go of memory fast is refused nothing it has room for.
    #[test]
    fn a_look_that_pays_for_itself_may_be_repeated_at_once() {
        let storage = Storage::new(1 << 20);
        let mut pieces = waiting(&storage, 1_600);
        let start = Instant::now();
        pieces.truncate(1_500);
        storage.sweep_unless_paused(|| start);
        assert_eq!(storage.outlived(), 1_500);
        pieces.truncate(1_400);
        storage.sweep_unless_paused(|| start);
        assert_eq!(storage.outlived(), 1_400);
    }

    /// A few memories are looked at before every refusal, whatever the last look found, and
    /// with no clock read; so is a list that has shrunk to a few within a pause.
    #[test]
    fn a_few_memories_are_always_looked_at() {
        let storage = Storage::new(1 << 20);
        let mut pieces = waiting(&storage, FEW + 1);
        let start = Instant::now();
        storage.sweep_unless_paused(|| start);
        assert!(storage.paused.get().is_some());
        pieces.pop();
        storage.sweep();
        for left in (0..FEW).rev() {
            pieces.truncate(left);
            storage.sweep_unless_paused(|| unreachable!("a clock read for a few"));
            assert_eq!(storage.outlived(), left);
        }
    }

    /// A reservation that does not fit is refused without a look while one is not due, though
    /// memory has been freed; once one is due it is made.
    #[test]
    fn a_reservation_is_refused_without_a_look_until_one_is_due() {
        let storage = Storage::with_provision(800, 0);
        let pieces = waiting(&storage, 100);
        drop(pieces);
        let later = Instant::now() + Duration::from_secs(3600);
        storage.paused.set(Some(later));
        assert!(storage.reserve(1).is_err());
        assert_eq!(storage.outlived(), 100);
        storage.paused.set(Some(Instant::now()));
        assert!(storage.reserve(1).is_ok());
        assert_eq!(storage.outlived(), 0);
    }

    /// Memory freed since the last sweep is not held against a reservation: one that would
    /// not fit looks again before it is refused. Between sweeps a worker streaming fast can
    /// free far more than its limit, and refusing then fails answers for memory nothing
    /// holds.
    #[test]
    fn a_reservation_that_does_not_fit_sweeps_before_it_is_refused() {
        let storage = Storage::new(64);
        let mut charge = storage.reserve(64).unwrap();
        let mut memory = BytesMut::zeroed(64);
        let piece = memory.split_to(16).freeze();
        charge.outlive(memory);
        drop(charge);
        assert!(storage.reserve(1).is_err(), "refused while a piece is held");
        let mut growing = storage.reserve_answer(0).unwrap();
        assert!(
            growing.grow(1).is_ok(),
            "the provision is there all the same"
        );
        drop(growing);

        drop(piece);
        let again = storage
            .reserve(64)
            .expect("nothing holds the memory any more");
        assert_eq!((storage.used(), storage.outlived()), (64, 0));
        drop(again);

        // And growing looks again too.
        let mut charge = storage.reserve(48).unwrap();
        let mut memory = BytesMut::zeroed(48);
        let piece = memory.split_to(16).freeze();
        charge.outlive(memory);
        drop(charge);
        let mut growing = storage.reserve(16).unwrap();
        drop(piece);
        assert!(
            growing.grow(48).is_ok(),
            "grown into memory freed since the sweep"
        );
    }

    /// What a test does to an account.
    #[derive(Debug, Clone)]
    enum Step {
        Reserve(usize),
        /// Drops the live charge at this position, counted around those there are.
        Drop(usize),
        /// Grows the live charge at this position by this much.
        Grow(usize, usize),
        /// Shrinks the live charge at this position by this much.
        Shrink(usize, usize),
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            (0usize..=64).prop_map(Step::Reserve),
            any::<usize>().prop_map(Step::Drop),
            (any::<usize>(), 0usize..=64).prop_map(|(at, more)| Step::Grow(at, more)),
            (any::<usize>(), 0usize..=80).prop_map(|(at, less)| Step::Shrink(at, less)),
        ]
    }

    proptest! {
        /// However long each piece is held, up to `MOST` more memories outlived after its
        /// own, no more than about twice that many wait, with no sweep: memory a worker
        /// lets go of goes about as soon as its pieces do, not at the next sweep, which at a
        /// block a request would be a second's worth of requests' blocks. What is charged is
        /// always what is waiting.
        #[test]
        fn memory_outlived_waits_about_as_long_as_its_pieces_are_held(
            held_for in proptest::collection::vec(0usize..=16, 1..400),
        ) {
            const MOST: usize = 16;
            const SIZE: usize = 64;
            let storage = Storage::new(usize::MAX / 2);
            // Each piece, and the turn it goes at.
            let mut pieces: Vec<(usize, Bytes)> = Vec::new();
            for (now, held_for) in held_for.into_iter().enumerate() {
                pieces.retain(|(goes, _)| *goes > now);
                pieces.push((now + held_for, outlived(&storage, SIZE)));
                prop_assert!(
                    storage.outlived() <= 2 * MOST + 3,
                    "{} waiting at turn {now}",
                    storage.outlived()
                );
                prop_assert_eq!(storage.used(), SIZE * storage.outlived());
            }
            drop(pieces);
            storage.sweep();
            prop_assert_eq!((storage.used(), storage.outlived()), (0, 0));
        }

        /// Against the plainest account there is — a list of what is held — whatever is
        /// reserved and dropped in whatever order: a reservation succeeds exactly when it
        /// fits, what is held is the sum of the charges alive, and it never passes the
        /// limit.
        #[test]
        fn the_account_is_the_sum_of_the_charges_alive(
            limit in 0usize..=256,
            steps in proptest::collection::vec(step(), 0..64),
        ) {
            let storage = Storage::new(limit);
            let mut alive: Vec<Charge> = Vec::new();
            for step in steps {
                match step {
                    Step::Reserve(bytes) => {
                        let held: usize = alive.iter().map(Charge::bytes).sum();
                        let fits = held + bytes <= limit;
                        match storage.reserve(bytes) {
                            Ok(charge) => {
                                prop_assert!(fits, "{bytes} granted with {held} of {limit}");
                                alive.push(charge);
                            }
                            Err(refused) => {
                                prop_assert!(!fits, "{bytes} refused with {held} of {limit}");
                                prop_assert_eq!(refused.used, held);
                            }
                        }
                    }
                    Step::Drop(at) if !alive.is_empty() => {
                        let at = at % alive.len();
                        drop(alive.swap_remove(at));
                    }
                    Step::Grow(at, more) if !alive.is_empty() => {
                        let held: usize = alive.iter().map(Charge::bytes).sum();
                        let at = at % alive.len();
                        let before = alive[at].bytes();
                        let fits = held + more <= limit;
                        prop_assert_eq!(alive[at].grow(more).is_ok(), fits);
                        let after = if fits { before + more } else { before };
                        prop_assert_eq!(alive[at].bytes(), after);
                    }
                    Step::Shrink(at, less) if !alive.is_empty() => {
                        let at = at % alive.len();
                        let before = alive[at].bytes();
                        alive[at].shrink(less);
                        prop_assert_eq!(alive[at].bytes(), before - less.min(before));
                    }
                    Step::Drop(_) | Step::Grow(..) | Step::Shrink(..) => {}
                }
                let held: usize = alive.iter().map(Charge::bytes).sum();
                prop_assert_eq!(storage.used(), held);
                prop_assert!(storage.used() <= limit);
            }
            drop(alive);
            prop_assert_eq!(storage.used(), 0);
        }
    }
}
