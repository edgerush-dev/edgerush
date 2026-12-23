//! A rolling window in local mode (06 §3, #204): at most `limit` requests in any span of its
//! window, each admission counted in a slot of `slots` a window, its time rounded down to the
//! slot's start — room comes back up to a slot early, never late, as the synchronous store
//! counts one.
//!
//! A key's 128-bit word holds the admissions counted in the window in its low half, below
//! the closed bit every key has, and in its high half `through`, the first slot not yet taken
//! off them. Beside it, a ring of one count a slot, slot *x* at *x* mod `slots`, tagged with
//! its lap (*x* / `slots`) so that a slot's count is never read as another's, and a hint: the
//! oldest slot a refusal found holding a count. All of it is the key's own: a rolling key's
//! terms are its own, not its limit's, so that no other key grows by it.
//!
//! A decision takes off the slots that left the window first, one compare-and-swap moving
//! `through` on, and whoever moves it empties their entries; then, with room, counts the
//! request in its slot and charges the total, a compare-and-swap that checks the room again.
//! The slot first, the total second: a worker held up between the two for a whole window
//! has its count taken off a total that never had it, and the key admits one too many — never
//! one too few, which the other order would leave.

use super::sync::{AtomicU32, AtomicU64, AtomicU128, Ordering};
use super::{CLOSED, Look, Rolling};
use crate::word::{local, local_parts};

#[cfg(test)]
mod tests;

/// The most slots a window has: a key holds a count for each.
pub const MOST_SLOTS: u64 = 1_000;
/// Limits below this count in entries of 4 bytes, whose 20-bit counts a slot never fills:
/// a slot counts no more than the limit and what racing workers admit over it.
const NARROW_BELOW: u64 = 1 << 19;

/// Whether a ring under `limit` counts in entries of 4 bytes, rather than 8.
const fn narrow(limit: u64) -> bool {
    limit < NARROW_BELOW
}

/// A rolling window's state beside its key's word.
#[derive(Debug)]
pub(super) struct Ring {
    limit: u64,
    /// A slot's length, in nanoseconds.
    len: u64,
    slots: u64,
    /// 1 + the oldest slot a refusal found holding a count, or 0: no slot older holds one
    /// while it is in the window, an admission counting in its own, the latest, slot.
    hint: AtomicU64,
    cells: Cells,
}

impl Ring {
    pub(super) fn new(rolling: Rolling) -> Self {
        let slots = rolling.slots.get().clamp(1, MOST_SLOTS);
        let limit = rolling.limit.get();
        Self {
            limit,
            len: (rolling.window.get() / slots).max(1),
            slots,
            hint: AtomicU64::new(0),
            cells: if narrow(limit) {
                Cells::Narrow((0..slots).map(|_| AtomicU32::new(0)).collect())
            } else {
                Cells::Wide((0..slots).map(|_| AtomicU64::new(0)).collect())
            },
        }
    }

    /// The bytes a key under `rolling` keeps beside the others': its own terms, its ring and
    /// the ring's counts, three blocks as mimalloc allocates them.
    pub(super) fn bytes(rolling: Rolling) -> u64 {
        let slots = rolling.slots.get().clamp(1, MOST_SLOTS);
        let entry = if narrow(rolling.limit.get()) { 4 } else { 8 };
        // At most `MOST_SLOTS` eight-byte counts: a few kilobytes, which fit any `usize`.
        let counts = (slots * entry) as usize;
        edgerush_memory::mimalloc::arc::<super::Terms>()
            + edgerush_memory::mimalloc::allocation(size_of::<Self>(), align_of::<Self>())
            + edgerush_memory::mimalloc::allocation(counts, entry as usize)
    }

    /// A new key's word at `now`: nothing counted, nothing to take off.
    pub(super) fn word_at(&self, now: u64) -> u128 {
        local(0, self.oldest(self.slot(now)))
    }

    fn slot(&self, now: u64) -> u64 {
        now / self.len
    }

    /// The oldest slot the window holds when `slot` is the latest.
    fn oldest(&self, slot: u64) -> u64 {
        slot.saturating_sub(self.slots - 1)
    }

    /// The slots from `from` to below `to`, as the ring's entries hold them.
    const fn runs(&self, from: u64, to: u64) -> Runs {
        Runs {
            from,
            to,
            slots: self.slots,
        }
    }

    /// The total with the slots from `through` to below `oldest` taken off: none of them
    /// left once the window has moved on by all its slots.
    fn taken_off(&self, total: u64, through: u64, oldest: u64) -> u64 {
        if oldest - through >= self.slots {
            return 0;
        }
        let mut left = total;
        self.cells
            .oldest_counting(self.runs(through, oldest), |_, count| {
                left -= count.min(left);
                left == 0
            });
        left
    }

    /// Empties the entries of the slots from `through` to below `oldest`, which a total has
    /// just been taken off: each only while it holds its slot's lap, so that a count made since,
    /// in a later lap that took the entry over, stays. Slots more than a ring before `oldest`
    /// left their entries, at most a ring's, from `through` on.
    fn empty(&self, through: u64, oldest: u64) {
        let end = oldest.min(through + self.slots);
        self.cells.clear(self.runs(through, end));
    }

    /// Takes off what left the window by `now`'s slot and reads the total, closed or not:
    /// the word as it then stands, and the total in it.
    fn moved_on(&self, state: &AtomicU128, slot: u64) -> Option<(u128, u64)> {
        let oldest = self.oldest(slot);
        loop {
            let seen = state.load(Ordering::Acquire);
            let (low, through) = local_parts(seen);
            if low & CLOSED != 0 {
                return None;
            }
            if through >= oldest {
                return Some((seen, low));
            }
            let total = self.taken_off(low, through, oldest);
            let moved = local(total, oldest);
            if state
                .compare_exchange(seen, moved, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.empty(through, oldest);
                return Some((moved, total));
            }
        }
    }

    /// Nanoseconds from `now` until a request fits, `total` counted in the window by `slot`:
    /// until enough of the oldest slots holding counts have left it.
    fn wait(&self, total: u64, slot: u64, now: u64) -> u64 {
        let oldest = self.oldest(slot);
        let need = (total + 1).saturating_sub(self.limit).max(1);
        let hinted = self.hint.load(Ordering::Relaxed);
        let start = if hinted > oldest && hinted - 1 <= slot {
            hinted - 1
        } else {
            oldest
        };
        let mut counted = 0;
        let mut first = true;
        let enough = self
            .cells
            .oldest_counting(self.runs(start, slot + 1), |x, count| {
                if first {
                    first = false;
                    if hinted != x + 1 {
                        self.hint.store(x + 1, Ordering::Relaxed);
                    }
                }
                counted += count;
                counted >= need
            });
        match enough {
            Some(x) => (x + self.slots) * self.len - now,
            // Counts not yet in their slots, of requests between their two writes: a slot's
            // wait.
            None => self.len - now % self.len,
        }
    }

    /// Whether a request at `now` fits, nothing charged.
    pub(super) fn look(&self, state: &AtomicU128, now: u64) -> Look {
        let slot = self.slot(now);
        let oldest = self.oldest(slot);
        let seen = state.load(Ordering::Acquire);
        let (low, through) = local_parts(seen);
        if low & CLOSED != 0 {
            return Look::Closed;
        }
        let total = if through < oldest {
            self.taken_off(low, through, oldest)
        } else {
            low
        };
        if total >= self.limit {
            return Look::Full {
                wait: self.wait(total, slot, now),
            };
        }
        Look::Fits
    }

    /// One request at `now`, admitted if it fits.
    pub(super) fn take(&self, state: &AtomicU128, now: u64) -> Look {
        self.charged(state, now, true)
    }

    /// One request at `now` charged, whether it fits or not: false if the key was closed.
    pub(super) fn charge(&self, state: &AtomicU128, now: u64) -> bool {
        !matches!(self.charged(state, now, false), Look::Closed)
    }

    fn charged(&self, state: &AtomicU128, now: u64, checked: bool) -> Look {
        let slot = self.slot(now);
        let Some((mut seen, total)) = self.moved_on(state, slot) else {
            return Look::Closed;
        };
        let (_, through) = local_parts(seen);
        if through > slot {
            // Its slot has left the window, a clock a window behind: admitted, uncharged.
            return Look::Fits;
        }
        if checked && total >= self.limit {
            return Look::Full {
                wait: self.wait(total, slot, now),
            };
        }
        if !self.cells.add(slot, self.slots) {
            // Its entry holds a later lap's count: its slot has left the window since.
            return Look::Fits;
        }
        loop {
            let (low, through) = local_parts(seen);
            if low & CLOSED != 0 {
                self.cells.sub(slot, self.slots);
                return Look::Closed;
            }
            if through > slot {
                // Its slot left the window while it waited: admitted, uncharged.
                self.cells.sub(slot, self.slots);
                return Look::Fits;
            }
            if checked && low >= self.limit {
                self.cells.sub(slot, self.slots);
                return Look::Full {
                    wait: self.wait(low, slot, now),
                };
            }
            match state.compare_exchange(
                seen,
                local(low + 1, through),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Look::Fits,
                Err(now_seen) => seen = now_seen,
            }
        }
    }

    /// A word for a key under this ring, made at `now` to replace one under `from` that held
    /// `was` as it was closed (#690): each of `from`'s slots in its window counted again in
    /// this ring's slot holding the old slot's start, as an admission is counted in the slot
    /// holding its time — so room may come back up to one of the wider slots early while a
    /// change settles, never later than it would have; an old slot that began before this
    /// window is left out. The total is what was carried, at most what `from` held: a slot
    /// may count a request whose total never did, between its two writes as `from` closed.
    /// This ring is its new key's own and no worker reaches it yet.
    pub(super) fn carried(&self, from: &Self, was: u128, now: u64) -> u128 {
        let (low, through) = local_parts(was);
        let low = low & !CLOSED;
        let from_slot = from.slot(now);
        let from_oldest = from.oldest(from_slot);
        let held = if through < from_oldest {
            from.taken_off(low, through, from_oldest)
        } else {
            low
        };
        let slot = self.slot(now);
        let oldest = self.oldest(slot);
        let mut carried = 0;
        from.cells.oldest_counting(
            from.runs(from_oldest.max(through), from_slot + 1),
            |x, count| {
                // At most `now`, a slot of `from` within its window: its start is too.
                let at = x * from.len / self.len;
                if (oldest..=slot).contains(&at) {
                    carried += self.cells.put(at, self.slots, count);
                }
                false
            },
        );
        local(carried.min(held), oldest)
    }

    /// Nanoseconds from `now` until it counts none: until the newest slot holding a count
    /// leaves the window.
    pub(super) fn full_in(&self, state: &AtomicU128, now: u64) -> u64 {
        let slot = self.slot(now);
        let oldest = self.oldest(slot);
        let (_, through) = local_parts(state.load(Ordering::Acquire));
        let newest = slot.min(through + self.slots - 1);
        self.cells
            .newest_counting(self.runs(oldest.max(through), newest + 1))
            .map_or(0, |x| (x + self.slots) * self.len - now)
    }

    /// At `now`, the total its word holds once what left the window is taken off, and what
    /// its slots in the window count: the same, but for requests between their two writes.
    #[cfg(test)]
    pub(super) fn standing(&self, state: &AtomicU128, now: u64) -> (u64, u64) {
        let slot = self.slot(now);
        let oldest = self.oldest(slot);
        let (low, through) = local_parts(state.load(Ordering::Acquire));
        let low = low & !CLOSED;
        let total = if through < oldest {
            self.taken_off(low, through, oldest)
        } else {
            low
        };
        let counted = (oldest.max(through)..=slot)
            .map(|x| self.cells.counted(x, self.slots))
            .sum();
        (total, counted)
    }

    /// Closes it if, at `now`, it counts none and nothing used it for `quiet`: true if it did.
    pub(super) fn close_if_forgettable(&self, state: &AtomicU128, now: u64, quiet: u64) -> bool {
        let seen = state.load(Ordering::Acquire);
        let (low, through) = local_parts(seen);
        if low & CLOSED != 0 {
            return true;
        }
        // The latest slot a decision took off to is a ring after `through`; its end is when
        // the key was last surely used.
        let used = (through + self.slots) * self.len;
        if now.saturating_sub(used) < quiet {
            return false;
        }
        let oldest = self.oldest(self.slot(now));
        let counting = if through < oldest {
            self.taken_off(low, through, oldest)
        } else {
            low
        };
        if counting > 0 {
            return false;
        }
        // Lost to a request just made, the key stays: it is in use.
        state
            .compare_exchange(
                seen,
                seen | u128::from(CLOSED),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }
}

/// A ring's entries: slot *x*'s count at *x* mod the slots, tagged with its lap.
#[derive(Debug)]
enum Cells {
    /// 12-bit laps, 20-bit counts.
    Narrow(Box<[AtomicU32]>),
    /// 24-bit laps, 40-bit counts.
    Wide(Box<[AtomicU64]>),
}

/// One entry, as a number of `BITS` bits: its lap above its count. A slot's lap is its number
/// divided by the slots, of which the entry keeps the low `LAP_BITS`.
trait Entry {
    const BITS: u32;
    const LAP_BITS: u32;
    fn get(&self) -> u64;
    fn swap_if(&self, seen: u64, next: u64) -> Result<(), u64>;

    fn count_bits() -> u32 {
        Self::BITS - Self::LAP_BITS
    }

    /// `lap` as the entry tags it.
    fn tag(lap: u64) -> u64 {
        lap & ((1 << Self::LAP_BITS) - 1)
    }

    /// What the slot of `lap` here counted, if the entry holds its lap.
    fn counted(&self, lap: u64) -> u64 {
        let entry = self.get();
        if entry >> Self::count_bits() == Self::tag(lap) {
            entry & ((1 << Self::count_bits()) - 1)
        } else {
            0
        }
    }

    /// One more for the slot of `lap` here, the entry taken over if it holds an earlier lap:
    /// false, and nothing written, if it holds a later one, whose count is in the window and
    /// this slot's is not — a clock a window behind, which taken over, the total would hold a
    /// count no slot does.
    fn add(&self, lap: u64) -> bool {
        let lap = Self::tag(lap);
        let half = 1 << (Self::LAP_BITS - 1);
        let mut seen = self.get();
        loop {
            let held = seen >> Self::count_bits();
            let next = if held == lap {
                seen + 1
            } else if seen != 0 && (held.wrapping_sub(lap) & ((1 << Self::LAP_BITS) - 1)) < half {
                return false;
            } else {
                lap << Self::count_bits() | 1
            };
            match self.swap_if(seen, next) {
                Ok(()) => return true,
                Err(now) => seen = now,
            }
        }
    }

    /// One fewer for the slot of `lap` here, if the entry still holds its lap and a count. Its
    /// last taken, the entry is emptied, its lap with it: the slot may have left the window
    /// already, its entry cleared for the last time, and a lap left over no count would read
    /// as a later one once half the laps an entry tells apart had passed, every request in the
    /// entry's slots then admitted uncharged.
    fn sub(&self, lap: u64) {
        let lap = Self::tag(lap);
        let mut seen = self.get();
        loop {
            let count = seen & ((1 << Self::count_bits()) - 1);
            if seen >> Self::count_bits() != lap || count == 0 {
                return;
            }
            let next = if count == 1 { 0 } else { seen - 1 };
            match self.swap_if(seen, next) {
                Ok(()) => return,
                Err(now) => seen = now,
            }
        }
    }

    /// `count` more for the slot of `lap` here, as far as the entry counts: how many it took.
    fn put(&self, lap: u64, count: u64) -> u64 {
        let most = (1 << Self::count_bits()) - 1;
        let mut seen = self.get();
        loop {
            let held = if seen >> Self::count_bits() == Self::tag(lap) {
                seen & most
            } else {
                0
            };
            let next = held.saturating_add(count).min(most);
            match self.swap_if(seen, Self::tag(lap) << Self::count_bits() | next) {
                Ok(()) => return next - held,
                Err(now) => seen = now,
            }
        }
    }

    /// Emptied, if it holds the count of the slot of `lap` here, and tried again while
    /// requests held up since before the slot left the window count themselves in it or take
    /// themselves back: none of them is in the total, and nothing empties the slot again.
    fn clear(&self, lap: u64) {
        let lap = Self::tag(lap);
        let mut seen = self.get();
        while seen != 0 && seen >> Self::count_bits() == lap {
            match self.swap_if(seen, 0) {
                Ok(()) => return,
                Err(now) => seen = now,
            }
        }
    }
}

impl Entry for AtomicU32 {
    const BITS: u32 = 32;
    const LAP_BITS: u32 = 12;

    fn get(&self) -> u64 {
        u64::from(self.load(Ordering::Acquire))
    }

    fn swap_if(&self, seen: u64, next: u64) -> Result<(), u64> {
        // Both are entries of this width: below 2^32.
        let (seen, next) = (seen as u32, next as u32);
        self.compare_exchange(seen, next, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(u64::from)
    }
}

impl Entry for AtomicU64 {
    const BITS: u32 = 64;
    const LAP_BITS: u32 = 24;

    fn get(&self) -> u64 {
        self.load(Ordering::Acquire)
    }

    fn swap_if(&self, seen: u64, next: u64) -> Result<(), u64> {
        self.compare_exchange(seen, next, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
    }
}

/// The slots from `from` to below `to`, as the runs of side-by-side entries they lie in: a
/// walk over them divides once a run, rather than twice a slot (#401).
#[derive(Debug, Clone, Copy)]
struct Runs {
    from: u64,
    to: u64,
    slots: u64,
}

/// Slots of one lap whose entries lie side by side.
#[derive(Debug, Clone, Copy)]
struct Run {
    /// The run's first slot.
    first: u64,
    lap: u64,
    /// Where its entries start, and how many there are.
    at: usize,
    len: usize,
}

impl Run {
    /// The run's entries among `cells`, the ring's.
    fn of<E>(self, cells: &[E]) -> &[E] {
        // A run lies within one lap's entries, all of them there: none were it not.
        cells.get(self.at..self.at + self.len).unwrap_or_default()
    }
}

impl Iterator for Runs {
    type Item = Run;

    fn next(&mut self) -> Option<Run> {
        if self.from >= self.to {
            return None;
        }
        let at = self.from % self.slots;
        let len = (self.slots - at).min(self.to - self.from);
        let run = Run {
            first: self.from,
            lap: self.from / self.slots,
            // Both are at most the slots, the entries' length.
            at: at as usize,
            len: len as usize,
        };
        self.from += len;
        Some(run)
    }
}

impl DoubleEndedIterator for Runs {
    fn next_back(&mut self) -> Option<Run> {
        if self.from >= self.to {
            return None;
        }
        let last = self.to - 1;
        let at = last % self.slots;
        let len = (at + 1).min(self.to - self.from);
        let first = self.to - len;
        let run = Run {
            first,
            lap: last / self.slots,
            // Both are at most the slots, the entries' length.
            at: (at + 1 - len) as usize,
            len: len as usize,
        };
        self.to = first;
        Some(run)
    }
}

/// Calls `f` with each slot of `runs` holding a count, oldest first, and its count, until it
/// says that is enough: the slot it said so at.
fn oldest_counting<E: Entry>(
    cells: &[E],
    runs: Runs,
    mut f: impl FnMut(u64, u64) -> bool,
) -> Option<u64> {
    for run in runs {
        for (i, entry) in run.of(cells).iter().enumerate() {
            let count = entry.counted(run.lap);
            if count > 0 && f(run.first + i as u64, count) {
                return Some(run.first + i as u64);
            }
        }
    }
    None
}

/// The newest slot of `runs` holding a count.
fn newest_counting<E: Entry>(cells: &[E], runs: Runs) -> Option<u64> {
    for run in runs.rev() {
        for (i, entry) in run.of(cells).iter().enumerate().rev() {
            if entry.counted(run.lap) > 0 {
                return Some(run.first + i as u64);
            }
        }
    }
    None
}

/// Empties the entries of the slots of `runs` that hold their counts.
fn clear<E: Entry>(cells: &[E], runs: Runs) {
    for run in runs {
        for entry in run.of(cells) {
            entry.clear(run.lap);
        }
    }
}

impl Cells {
    /// Where slot `x`'s entry is, and its lap.
    const fn place(x: u64, slots: u64) -> (usize, u64) {
        // The index is below the slots, the entries' length.
        ((x % slots) as usize, x / slots)
    }

    #[cfg(test)]
    fn counted(&self, x: u64, slots: u64) -> u64 {
        let (at, lap) = Self::place(x, slots);
        match self {
            Self::Narrow(cells) => cells[at].counted(lap),
            Self::Wide(cells) => cells[at].counted(lap),
        }
    }

    fn add(&self, x: u64, slots: u64) -> bool {
        let (at, lap) = Self::place(x, slots);
        match self {
            Self::Narrow(cells) => cells[at].add(lap),
            Self::Wide(cells) => cells[at].add(lap),
        }
    }

    /// See [`Entry::put`].
    fn put(&self, x: u64, slots: u64, count: u64) -> u64 {
        let (at, lap) = Self::place(x, slots);
        match self {
            Self::Narrow(cells) => cells[at].put(lap, count),
            Self::Wide(cells) => cells[at].put(lap, count),
        }
    }

    fn sub(&self, x: u64, slots: u64) {
        let (at, lap) = Self::place(x, slots);
        match self {
            Self::Narrow(cells) => cells[at].sub(lap),
            Self::Wide(cells) => cells[at].sub(lap),
        }
    }

    /// See [`oldest_counting`].
    fn oldest_counting(&self, runs: Runs, f: impl FnMut(u64, u64) -> bool) -> Option<u64> {
        match self {
            Self::Narrow(cells) => oldest_counting(cells, runs, f),
            Self::Wide(cells) => oldest_counting(cells, runs, f),
        }
    }

    /// See [`newest_counting`].
    fn newest_counting(&self, runs: Runs) -> Option<u64> {
        match self {
            Self::Narrow(cells) => newest_counting(cells, runs),
            Self::Wide(cells) => newest_counting(cells, runs),
        }
    }

    /// See [`clear`].
    fn clear(&self, runs: Runs) {
        match self {
            Self::Narrow(cells) => clear(cells, runs),
            Self::Wide(cells) => clear(cells, runs),
        }
    }
}
