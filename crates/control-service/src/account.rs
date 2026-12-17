//! The bytes a gRPC listener's streams hold for their callers, counted in one account
//! against a limit (#858): a message not yet whole, pieces of one being joined, answers
//! waiting to be read. No count of connections or streams bounds these: with every call
//! taking 4 MiB, 127 streams each sent a message all but its last byte had a pod of 512 MiB
//! killed for memory, in six seconds.
//!
//! At the limit **the stream that has held longest is ended**, and its bytes with it
//! ([`Account::set`]). An honest caller's message is whole within milliseconds, so the
//! hold that has lasted longest is one being held back; size does not tell the two apart,
//! and refusing the newcomer, or making it wait, would hand whoever fills the account a
//! switch that stops every honest message. Under the limit nothing changes for anyone.
//!
//! The account is pure: it reads no clock, and ends nothing itself. Whoever keeps it says
//! when each change comes, and ends the streams it names.

use std::collections::{BTreeMap, BTreeSet};

pub mod framing;
pub mod held;

#[cfg(test)]
mod tests;

/// One stream's place in an [`Account`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hold(u64);

/// The bytes a listener's streams hold, each stream's with when it began to hold, never
/// more in all than its limit. `T` is its clock's time.
#[derive(Debug)]
pub struct Account<T> {
    limit: u64,
    /// What every stream holds, added up.
    held: u64,
    /// The next stream's place.
    next: u64,
    /// The streams holding something: how much, and since when.
    holding: BTreeMap<Hold, (u64, T)>,
    /// Those streams, the longest held first.
    longest: BTreeSet<(T, Hold)>,
    /// Streams ended for room and not yet closed: they hold nothing, whatever they say.
    ended: BTreeSet<Hold>,
}

impl<T: Copy + Ord> Account<T> {
    /// An account of at most `limit` bytes, nothing held.
    #[must_use]
    pub const fn new(limit: u64) -> Self {
        Self {
            limit,
            held: 0,
            next: 0,
            holding: BTreeMap::new(),
            longest: BTreeSet::new(),
            ended: BTreeSet::new(),
        }
    }

    /// The most its streams may hold in all.
    #[must_use]
    pub const fn limit(&self) -> u64 {
        self.limit
    }

    /// What its streams hold now.
    #[must_use]
    pub const fn held(&self) -> u64 {
        self.held
    }

    /// A new stream's place, holding nothing.
    pub const fn open(&mut self) -> Hold {
        let hold = Hold(self.next);
        self.next += 1;
        hold
    }

    /// Whether `hold`'s stream was ended for room, and is not closed yet.
    #[must_use]
    pub fn is_ended(&self, hold: Hold) -> bool {
        self.ended.contains(&hold)
    }

    /// `hold`'s stream holds `bytes` now, in all, said at `now`: the streams to end for it,
    /// the longest held first, none while the account is within its limit. A stream is held
    /// since it last went from nothing to something, so that one whose message came whole
    /// and was handed on starts anew with its next.
    ///
    /// Each stream returned is ended here: it holds nothing from now, and what it says
    /// after is not counted. `hold`'s own may be among them, if none has held longer.
    pub fn set(&mut self, hold: Hold, bytes: u64, now: T) -> Vec<Hold> {
        if self.ended.contains(&hold) {
            return Vec::new();
        }
        match (self.holding.get_mut(&hold), bytes) {
            (None, 0) => {}
            (None, _) => {
                self.holding.insert(hold, (bytes, now));
                self.longest.insert((now, hold));
                self.held = self.held.saturating_add(bytes);
            }
            (Some(&mut (was, since)), 0) => {
                self.holding.remove(&hold);
                self.longest.remove(&(since, hold));
                self.held = self.held.saturating_sub(was);
            }
            (Some((was, _)), _) => {
                self.held = self.held.saturating_sub(*was).saturating_add(bytes);
                *was = bytes;
            }
        }
        let mut ended = Vec::new();
        while self.held > self.limit {
            let Some((_, longest)) = self.longest.pop_first() else {
                break;
            };
            if let Some((bytes, _)) = self.holding.remove(&longest) {
                self.held = self.held.saturating_sub(bytes);
            }
            self.ended.insert(longest);
            ended.push(longest);
        }
        ended
    }

    /// `hold`'s stream is gone: what it held is held no more, and its place forgotten.
    pub fn close(&mut self, hold: Hold) {
        if let Some((bytes, since)) = self.holding.remove(&hold) {
            self.longest.remove(&(since, hold));
            self.held = self.held.saturating_sub(bytes);
        }
        self.ended.remove(&hold);
    }
}
