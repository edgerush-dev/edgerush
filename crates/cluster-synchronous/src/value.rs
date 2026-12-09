//! What the synchronous mode keeps under each key, and the rules its owner decides requests by:
//! each part of a value only rises, so that two copies merge by keeping the larger of each, in
//! whatever order they meet.
//!
//! A value keeps the length its parts count in — a bucket's interval, a fixed window's
//! length, a rolling window's slot — and a request under a rule of another length converts it,
//! carrying over what it had used (#690), stamped with when by the owner's wall clock. Copies
//! converted at other times do not mix: the one converted later wins whole, so that every
//! copy still comes to one value in any order.

use edgerush_cluster::key::mixed;
use edgerush_cluster::{Held, Key, Time};
use std::collections::{BTreeMap, BTreeSet};

/// A key's value, its shape the rule's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// A count, plain or in a fixed window: the window it counts in, a later one replacing it.
    Count {
        /// The number of the window counted in; 0 for a plain count.
        window: u64,
        /// Requests counted under the key, in that window.
        counted: u64,
        /// Of those, the ones given back, as charged for a request then refused.
        given: u64,
        /// The window's length; none for a plain count.
        basis: Basis,
    },
    /// A rolling window's counts, by slot: each slot counted and given back; and the slot's
    /// length.
    Slots(BTreeMap<u64, (u64, u64)>, Basis),
    /// A bucket, as GCRA keeps one: the time its next request is due at, and the requests
    /// given back, each an emission interval taken off it.
    Bucket {
        /// The theoretical arrival time, the give-backs not taken off.
        due: Time,
        /// Requests given back.
        given: u64,
        /// The emission interval.
        basis: Basis,
    },
}

/// What a value's parts count in: the length of its rule's interval, window or slot, 0 if not
/// yet known — a plain count's, or one a pod that kept none copied, taken as the rule's that
/// meets it — and when it was last converted to another length, by its owner's wall clock,
/// 0 if never (#690).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Basis {
    /// The length, in nanoseconds; 0 if not known.
    pub length: Time,
    /// When it was last converted to another; 0 if never.
    pub converted: Time,
}

impl Default for Value {
    fn default() -> Self {
        Self::counted(0)
    }
}

impl Held for Value {
    fn merge(&mut self, other: &Self) -> bool {
        Self::merge(self, other)
    }

    /// A count's three parts, a slot's number with its two counts each, a bucket's two; and
    /// each its basis's two.
    fn bytes(&self) -> u64 {
        match self {
            Self::Count { .. } => 40,
            Self::Slots(slots, _) => 24 + 24 * slots.len() as u64,
            Self::Bucket { .. } => 32,
        }
    }

    /// A rolling window's slots, in a B-tree of their own, made in rising order; nothing of a
    /// count or a bucket, kept in place.
    fn heap_bytes(&self) -> u64 {
        match self {
            Self::Slots(slots, _) => {
                edgerush_memory::mimalloc::btree_ascending::<u64, (u64, u64)>(slots.len())
            }
            Self::Count { .. } | Self::Bucket { .. } => 0,
        }
    }

    /// Of a rolling window, the slots `parts` names alone; of any other shape, the whole.
    fn only(&self, parts: &BTreeSet<u64>) -> Self {
        match self {
            Self::Slots(slots, basis) => Self::Slots(
                slots
                    .iter()
                    .filter(|(slot, _)| parts.contains(slot))
                    .map(|(slot, counts)| (*slot, *counts))
                    .collect(),
                *basis,
            ),
            Self::Count { .. } | Self::Bucket { .. } => self.clone(),
        }
    }
}

impl Value {
    /// A count of `counted`, nothing given back.
    #[must_use]
    pub const fn counted(counted: u64) -> Self {
        Self::Count {
            window: 0,
            counted,
            given: 0,
            basis: Basis {
                length: 0,
                converted: 0,
            },
        }
    }

    /// What its parts count in.
    #[must_use]
    pub const fn basis(&self) -> Basis {
        match self {
            Self::Count { basis, .. } | Self::Slots(_, basis) | Self::Bucket { basis, .. } => {
                *basis
            }
        }
    }

    const fn basis_mut(&mut self) -> &mut Basis {
        match self {
            Self::Count { basis, .. } | Self::Slots(_, basis) | Self::Bucket { basis, .. } => basis,
        }
    }

    /// Where it ranks among copies of its key, the higher winning whole: the one converted
    /// later; of two converted at once, one charged over one never charged; then by shape.
    /// Copies ranked alike are of one shape, and merge part by part.
    fn rank(&self) -> (Time, bool, u8) {
        let shape = match self {
            Self::Count { .. } => 0,
            Self::Slots(..) => 1,
            Self::Bucket { .. } => 2,
        };
        (self.basis().converted, *self != Self::default(), shape)
    }

    /// What stands of a count: counted less given back; nothing for any other shape.
    #[must_use]
    pub const fn net(&self) -> u64 {
        match self {
            Self::Count { counted, given, .. } => counted.saturating_sub(*given),
            Self::Slots(..) | Self::Bucket { .. } => 0,
        }
    }

    /// A count's window; 0 for any other shape.
    #[must_use]
    pub const fn window(&self) -> u64 {
        match self {
            Self::Count { window, .. } => *window,
            Self::Slots(..) | Self::Bucket { .. } => 0,
        }
    }

    /// Counts one, under no rule.
    pub fn count_one(&mut self) {
        if let Self::Count { counted, .. } = self {
            *counted = counted.saturating_add(1);
        } else {
            *self = Self::counted(1);
        }
    }

    /// Gives one back, under no rule.
    pub const fn give_one(&mut self) {
        if let Self::Count { given, .. } = self {
            *given = given.saturating_add(1);
        }
    }

    /// Takes in `other`, a copy of the same key: ranked alike — converted at the same time,
    /// of one shape, charged alike — for a count, a later window in place of this one, else
    /// the larger of each part; for slots, the larger of each part of each slot; for a bucket,
    /// the larger of each part; and the longer length, one known over none. Otherwise the copy
    /// that ranks higher, whole: the one converted later (#690), or one charged over a value
    /// never charged. Whether it raised anything.
    pub fn merge(&mut self, other: &Self) -> bool {
        let (mine, theirs) = (self.rank(), other.rank());
        if mine != theirs {
            if theirs > mine {
                *self = other.clone();
                return true;
            }
            return false;
        }
        let before = self.clone();
        let length = self.basis().length.max(other.basis().length);
        self.basis_mut().length = length;
        match (&mut *self, other) {
            (
                Self::Count {
                    window,
                    counted,
                    given,
                    basis,
                },
                Self::Count {
                    window: theirs,
                    counted: their_counted,
                    given: their_given,
                    ..
                },
            ) => {
                if *theirs > *window {
                    let basis = *basis;
                    *self = other.clone();
                    *self.basis_mut() = basis;
                } else if *theirs == *window {
                    *counted = (*counted).max(*their_counted);
                    *given = (*given).max(*their_given);
                }
            }
            (Self::Slots(slots, _), Self::Slots(theirs, _)) => {
                for (slot, (counted, given)) in theirs {
                    let held = slots.entry(*slot).or_insert((0, 0));
                    held.0 = held.0.max(*counted);
                    held.1 = held.1.max(*given);
                }
                // Only the most slots any window has back from the newest — no fewer than the
                // owner keeps — or a replica of a key kept busy would hold a slot for every
                // admission ever: in any order, as a slot left out is out of every later window
                // too.
                if let Some(newest) = slots.keys().next_back().copied() {
                    let oldest = newest.saturating_sub(MOST_SLOTS - 1);
                    slots.retain(|slot, _| *slot >= oldest);
                }
            }
            (
                Self::Bucket { due, given, .. },
                Self::Bucket {
                    due: their_due,
                    given: their_given,
                    ..
                },
            ) => {
                *due = (*due).max(*their_due);
                *given = (*given).max(*their_given);
            }
            // Ranked alike, of one shape.
            _ => {}
        }
        *self != before
    }
}

/// The limit a request is held to, decided by its key's owner by its wall clock (docs/23 §1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// At most `per` in each window of length `window`, aligned to the clock, each key on a
    /// phase of its own from a hash of the key: the model built in stage 4a.
    Window {
        /// Requests admitted a window.
        per: u64,
        /// The window.
        window: Time,
    },
    /// At most `per` in any trailing window of length `window`, to a slot of it: each
    /// admission counted in one of `slots` slots a window, its time rounded down, so that it is
    /// never stricter than exact, and admits at most `per` in any span of (`slots` − 1) /
    /// `slots` of the window — 99.9% at 1,000 slots.
    Rolling {
        /// Requests admitted in any window.
        per: u64,
        /// The window.
        window: Time,
        /// The slots a window is counted in: 1 to [`MOST_SLOTS`], any other taken as the
        /// nearest of those.
        slots: u64,
    },
    /// A bucket, by GCRA: `per` every `period` on average, `burst` at once from idle — at
    /// most `per` × T / `period` + `burst` in any span T; a new key starts full.
    Bucket {
        /// Requests a period, on average.
        per: u64,
        /// The period.
        period: Time,
        /// Requests at once from idle: the whole bucket, at least 1.
        burst: u64,
    },
}

/// The most slots a rolling window counts in, and the number a replica's merge keeps back
/// from the newest, knowing no rule: never fewer than its owner keeps.
pub const MOST_SLOTS: u64 = 1_000;

/// A rolling window's slots, kept to 1..=[`MOST_SLOTS`]: none would divide by nothing.
const fn slots_of(slots: u64) -> u64 {
    if slots == 0 {
        1
    } else if slots > MOST_SLOTS {
        MOST_SLOTS
    } else {
        slots
    }
}

/// A rolling window's slot length: at least a nanosecond.
fn slot_length(window: Time, slots: u64) -> Time {
    (window / slots_of(slots)).max(1)
}

/// The number of the window `key` is in at `at`, windows `window` long, counted from 1.
fn window_number(key: Key, window: Time, at: Time) -> u64 {
    let window = window.max(1);
    let phase = mixed(key) % window;
    // Past the clock's range only for a window as long as the clock, wider then.
    let number = at.checked_add(phase).map_or_else(
        || {
            u64::try_from((u128::from(at) + u128::from(phase)) / u128::from(window))
                .unwrap_or(u64::MAX)
        },
        |phased| phased / window,
    );
    number.saturating_add(1)
}

/// What stands of a rolling window's slots: each counted less given back, the sum held to
/// what a number holds.
fn standing(slots: &BTreeMap<u64, (u64, u64)>) -> u64 {
    slots.values().fold(0, |sum, (counted, given)| {
        sum.saturating_add(counted.saturating_sub(*given))
    })
}

impl Rule {
    /// The length a value under it counts in: a bucket's emission interval, a fixed window's
    /// length, a rolling window's slot; never 0.
    #[must_use]
    pub fn length(&self) -> Time {
        match *self {
            Self::Window { window, .. } => window.max(1),
            Self::Rolling { window, slots, .. } => slot_length(window, slots),
            Self::Bucket { per, period, burst } => {
                Self::interval_and_tolerance(per, period, burst).0.max(1)
            }
        }
    }

    /// Makes `value`, kept under `key`, count in this rule's length at `at`: a value of
    /// another shape, the model changed, made afresh; one of no known length takes this
    /// one's; one of another converted, carrying over what it had used (#690), and stamped
    /// later than any conversion before. A bucket's count used — how far its next request is
    /// due ahead of `at`, in intervals — the same under the new interval, rounded up to the
    /// nanosecond, so that a key passed back and forth never gives room back. A fixed window's
    /// count in its window at `at`, whole into the new window at `at`: strict until it ends. A
    /// rolling window's slots each into the new slot holding its start, as admission rounds a
    /// request down to its slot's start; one before the new window left out. What was given
    /// back is taken off what is carried.
    fn keep(&self, key: Key, value: &mut Value, at: Time) {
        let shaped = matches!(
            (self, &*value),
            (Self::Window { .. }, Value::Count { .. })
                | (Self::Rolling { .. }, Value::Slots(..))
                | (Self::Bucket { .. }, Value::Bucket { .. })
        );
        if !shaped {
            *value = match self {
                Self::Window { .. } => Value::default(),
                Self::Rolling { .. } => Value::Slots(BTreeMap::new(), Basis::default()),
                Self::Bucket { .. } => Value::Bucket {
                    due: 0,
                    given: 0,
                    basis: Basis::default(),
                },
            };
        }
        let length = self.length();
        let basis = value.basis();
        if basis.length == length {
            return;
        }
        if basis.length == 0 {
            value.basis_mut().length = length;
            return;
        }
        let old = basis.length;
        let converted = Basis {
            length,
            converted: at.max(basis.converted.saturating_add(1)),
        };
        *value = match (*self, &*value) {
            (
                Self::Window { window, .. },
                Value::Count {
                    window: number,
                    counted,
                    given,
                    ..
                },
            ) => {
                // Its window at `at`, or one later, copied from an owner whose clock runs
                // ahead: what it counts is still standing.
                let standing = if *number >= window_number(key, old, at) {
                    counted.saturating_sub(*given)
                } else {
                    0
                };
                Value::Count {
                    window: window_number(key, window, at),
                    counted: standing,
                    given: 0,
                    basis: converted,
                }
            }
            (Self::Rolling { slots: count, .. }, Value::Slots(slots, _)) => {
                let now = at / length;
                let oldest = now.saturating_sub(slots_of(count) - 1);
                let mut moved = BTreeMap::new();
                for (slot, (counted, given)) in slots {
                    let start = u128::from(*slot) * u128::from(old);
                    let into = u64::try_from(start / u128::from(length)).unwrap_or(u64::MAX);
                    let net = counted.saturating_sub(*given);
                    if (oldest..=now).contains(&into) && net > 0 {
                        let held: &mut (u64, u64) = moved.entry(into).or_default();
                        held.0 = held.0.saturating_add(net);
                    }
                }
                Value::Slots(moved, converted)
            }
            (Self::Bucket { .. }, Value::Bucket { due, given, .. }) => {
                let next = due.saturating_sub(given.saturating_mul(old));
                let ahead = u128::from(next.saturating_sub(at));
                let ahead = (ahead * u128::from(length)).div_ceil(u128::from(old));
                Value::Bucket {
                    due: at.saturating_add(u64::try_from(ahead).unwrap_or(u64::MAX)),
                    given: 0,
                    basis: converted,
                }
            }
            // Shaped as the rule above.
            _ => return,
        };
    }

    /// The number of the window `key` is in at `at` under a fixed window, counted from 1; for
    /// a rolling window the slot; 0 for a bucket.
    #[must_use]
    pub fn window_of(&self, key: Key, at: Time) -> u64 {
        match *self {
            Self::Window { window, .. } => window_number(key, window, at),
            Self::Rolling { window, slots, .. } => at / slot_length(window, slots),
            Self::Bucket { .. } => 0,
        }
    }

    /// A bucket's emission interval and tolerance: the time a request takes to drip back, at
    /// least a nanosecond, as none would admit every request; and how far ahead of now its
    /// next request may be due and still be admitted, held to what the clock says. Config
    /// refuses a bucket faster than one a nanosecond, so the interval's floor only holds a
    /// rule no data plane sends.
    #[must_use]
    pub const fn interval_and_tolerance(per: u64, period: Time, burst: u64) -> (Time, Time) {
        let interval = period / if per == 0 { 1 } else { per };
        let interval = if interval == 0 { 1 } else { interval };
        let burst = if burst == 0 { 1 } else { burst };
        (interval, interval.saturating_mul(burst - 1))
    }

    /// Charges `value`, under `key`, one at `at` if it has room: the receipt — the window or
    /// slot charged, 0 for a bucket — if so; a refusal charges nothing. A value counting in
    /// another length is converted to this rule's first, carrying over what it had used
    /// (#690).
    pub fn admit(&self, key: Key, value: &mut Value, at: Time) -> Option<u64> {
        self.keep(key, value, at);
        match *self {
            Self::Window { per, .. } => {
                let now = self.window_of(key, at);
                let Value::Count {
                    window,
                    counted,
                    given,
                    ..
                } = value
                else {
                    return None;
                };
                // A window held later than `at`'s — copied from an owner whose clock runs
                // ahead — is the one charged: a window never goes back.
                if *window < now {
                    *window = now;
                    *counted = 0;
                    *given = 0;
                }
                if counted.saturating_sub(*given) >= per {
                    return None;
                }
                *counted = counted.saturating_add(1);
                Some(*window)
            }
            Self::Rolling {
                per, slots: count, ..
            } => {
                let slot = self.window_of(key, at);
                let Value::Slots(slots, _) = value else {
                    return None;
                };
                // The slots the window covers: this one and those of the rest of the window
                // before it; any older forgotten.
                let oldest = slot.saturating_sub(slots_of(count) - 1);
                slots.retain(|held, _| *held >= oldest);
                if standing(slots) >= per {
                    return None;
                }
                let charged = &mut slots.entry(slot).or_insert((0, 0)).0;
                *charged = charged.saturating_add(1);
                Some(slot)
            }
            Self::Bucket { per, period, burst } => {
                let (interval, tolerance) = Self::interval_and_tolerance(per, period, burst);
                let Value::Bucket { due, given, .. } = value else {
                    return None;
                };
                let credit = given.saturating_mul(interval);
                let next = due.saturating_sub(credit).max(at);
                if next - at > tolerance {
                    return None;
                }
                *due = next.saturating_add(interval).saturating_add(credit);
                Some(0)
            }
        }
    }

    /// From when `value`, kept under `key`, may be forgotten, by the wall clock, having the
    /// key behave as a new one from then (docs/23 §3): a window's at its end, a rolling
    /// window's once its newest slot has left the window, a bucket's once it is due, full
    /// again.
    #[must_use]
    pub fn forget_at(&self, key: Key, value: &Value) -> Time {
        match (*self, value) {
            (Self::Window { window, .. }, Value::Count { window: number, .. }) => {
                let window = window.max(1);
                number
                    .saturating_mul(window)
                    .saturating_sub(mixed(key) % window)
            }
            (
                Self::Rolling {
                    window,
                    slots: count,
                    ..
                },
                Value::Slots(slots, _),
            ) => {
                let length = slot_length(window, count);
                slots.keys().next_back().map_or(0, |newest| {
                    newest
                        .saturating_add(slots_of(count))
                        .saturating_mul(length)
                })
            }
            (Self::Bucket { .. }, Value::Bucket { due, .. }) => *due,
            _ => 0,
        }
    }

    /// How long after `at` a request under `key` would be admitted, `value` having just
    /// refused one at `at`, nothing changing it meanwhile: until the window ends; until enough
    /// of a rolling window's oldest slots have left it; until the bucket's next request is due,
    /// less its tolerance. 0 when one would be admitted at `at`.
    #[must_use]
    pub fn wait(&self, key: Key, value: &Value, at: Time) -> Time {
        let until = match (*self, value) {
            (Self::Window { per, .. }, Value::Count { counted, given, .. }) => {
                if counted.saturating_sub(*given) < per {
                    0
                } else {
                    self.forget_at(key, value)
                }
            }
            (
                Self::Rolling {
                    per,
                    window,
                    slots: count,
                },
                Value::Slots(slots, _),
            ) => {
                let length = slot_length(window, count);
                let net = |(counted, given): &(u64, u64)| counted.saturating_sub(*given);
                // The oldest slots that must leave the window for one more to fit, the last of
                // them leaving it once its slot number and the window's have passed.
                let excess = standing(slots).saturating_add(1).saturating_sub(per);
                let mut freed: u64 = 0;
                slots
                    .iter()
                    .find_map(|(slot, counts)| {
                        freed = freed.saturating_add(net(counts));
                        (excess > 0 && freed >= excess)
                            .then(|| slot.saturating_add(slots_of(count)).saturating_mul(length))
                    })
                    .unwrap_or(0)
            }
            (Self::Bucket { per, period, burst }, Value::Bucket { due, given, .. }) => {
                let (interval, tolerance) = Self::interval_and_tolerance(per, period, burst);
                due.saturating_sub(given.saturating_mul(interval))
                    .saturating_sub(tolerance)
            }
            _ => 0,
        };
        until.saturating_sub(at)
    }

    /// Gives back a charge made under `receipt`: for a window, nothing once its window has
    /// passed, as the window's count went with it; for a rolling window, nothing once its slot
    /// has been forgotten; for a bucket, an emission interval off the bucket, which may give
    /// back up to one request too many if it has refilled since (docs/23 §3).
    pub fn give_back(&self, value: &mut Value, receipt: u64) {
        match value {
            Value::Count { window, given, .. } if *window == receipt => {
                *given = given.saturating_add(1);
            }
            Value::Slots(slots, _) => {
                if let Some((_, given)) = slots.get_mut(&receipt) {
                    *given = given.saturating_add(1);
                }
            }
            Value::Bucket { given, .. } if matches!(self, Self::Bucket { .. }) => {
                *given = given.saturating_add(1);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod carry_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use edgerush_cluster::ms;
    use proptest::prelude::*;

    fn count(window: u64, counted: u64, given: u64) -> Value {
        Value::Count {
            window,
            counted,
            given,
            basis: Basis::default(),
        }
    }

    /// `counted` in window `window` of windows `length` long, none given back.
    fn in_window(window: u64, counted: u64, length: Time) -> Value {
        Value::Count {
            window,
            counted,
            given: 0,
            basis: Basis {
                length,
                converted: 0,
            },
        }
    }

    fn bucket(due: Time, given: u64) -> Value {
        Value::Bucket {
            due,
            given,
            basis: Basis::default(),
        }
    }

    /// A rolling window's slots are counted as a B-tree of their own, made in rising order; a
    /// count or a bucket holds nothing beside itself.
    #[test]
    fn only_a_rolling_windows_slots_take_room_of_their_own() {
        assert_eq!(count(1, 1, 0).heap_bytes(), 0);
        assert_eq!(bucket(1, 0).heap_bytes(), 0);
        let slots = |n: u64| {
            Value::Slots(
                (0..n).map(|slot| (slot, (1, 0))).collect(),
                Basis::default(),
            )
        };
        assert_eq!(slots(0).heap_bytes(), 0);
        assert_eq!(
            slots(1).heap_bytes(),
            320,
            "a node of eleven, as mimalloc allocates it"
        );
        for n in [11, 12, 60, MOST_SLOTS] {
            assert_eq!(
                slots(n).heap_bytes(),
                edgerush_memory::mimalloc::btree_ascending::<u64, (u64, u64)>(
                    usize::try_from(n).unwrap()
                ),
                "{n} slots"
            );
        }
    }

    /// Refused, a request is admitted once the wait it was told has passed, and not a
    /// nanosecond before, under each rule.
    #[test]
    fn a_refused_request_is_admitted_after_its_wait_and_not_before() {
        let rules = [
            Rule::Window {
                per: 3,
                window: ms(100),
            },
            Rule::Rolling {
                per: 3,
                window: ms(100),
                slots: 1_000,
            },
            Rule::Rolling {
                per: 3,
                window: ms(100),
                slots: 7,
            },
            Rule::Bucket {
                per: 3,
                period: ms(100),
                burst: 2,
            },
        ];
        for rule in rules {
            for key in 0..20 {
                let mut value = Value::default();
                let mut at = ms(1_000) + key as u64 * 7_919;
                while rule.admit(key, &mut value, at).is_some() {
                    at += ms(10);
                }
                let wait = rule.wait(key, &value, at);
                assert!(wait > 0, "{rule:?} key {key}: no wait");
                let mut early = value.clone();
                assert_eq!(
                    rule.admit(key, &mut early, at + wait - 1),
                    None,
                    "{rule:?} key {key}: admitted before its wait {wait}"
                );
                let mut late = value.clone();
                assert!(
                    rule.admit(key, &mut late, at + wait).is_some(),
                    "{rule:?} key {key}: refused after its wait {wait}"
                );
            }
        }
    }

    /// From the time a value may be forgotten, it is decided as a key never seen, so forgetting
    /// it then changes nothing; a nanosecond before, it is not, so it is never forgotten early.
    #[test]
    fn a_key_forgotten_from_its_time_behaves_as_a_new_one() {
        let rules = [
            Rule::Window {
                per: 2,
                window: ms(1_000),
            },
            Rule::Rolling {
                per: 2,
                window: ms(1_000),
                slots: 1_000,
            },
            Rule::Rolling {
                per: 2,
                window: ms(1_000),
                slots: 7,
            },
            Rule::Bucket {
                per: 2,
                period: ms(1_000),
                burst: 2,
            },
        ];
        for rule in rules {
            let mut value = Value::default();
            for at in [ms(5_000), ms(5_100), ms(5_200)] {
                let _ = rule.admit(7, &mut value, at);
            }
            let forget_at = rule.forget_at(7, &value);
            assert!(forget_at > ms(5_200), "{rule:?}");
            // A burst at one instant, decided for the value kept and for a new key.
            let burst = |at: Time| {
                let (mut kept, mut fresh) = (value.clone(), Value::default());
                (0..4).all(|_| {
                    rule.admit(7, &mut kept, at).is_some()
                        == rule.admit(7, &mut fresh, at).is_some()
                })
            };
            assert!(burst(forget_at), "{rule:?}: not as new at its time");
            assert!(!burst(forget_at - 1), "{rule:?}: as new before its time");
        }
    }

    /// A rolling window's copies merged keep only the window's slots back from the newest, as
    /// the owner does: a replica of a key kept busy holds no more.
    #[test]
    fn merged_slots_keep_only_the_window() {
        let slots = |pairs: &[(u64, (u64, u64))]| {
            Value::Slots(pairs.iter().copied().collect(), Basis::default())
        };
        // The window ending at slot 1 500 starts at 501.
        let mut held = slots(&[(1, (1, 0)), (500, (1, 0)), (501, (1, 0))]);
        let _ = held.merge(&slots(&[(1_500, (1, 0))]));
        assert_eq!(held, slots(&[(501, (1, 0)), (1_500, (1, 0))]));
        let _ = held.merge(&slots(&[(1, (2, 0))]));
        assert_eq!(held, slots(&[(501, (1, 0)), (1_500, (1, 0))]));
    }

    /// Copies met in any order, or twice, come to the same value, whatever its shape.
    #[test]
    fn copies_merge_to_the_same_value_in_any_order() {
        let slots = |pairs: &[(u64, (u64, u64))]| {
            Value::Slots(pairs.iter().copied().collect(), Basis::default())
        };
        for (a, b) in [
            (count(0, 5, 1), count(0, 3, 2)),
            (count(4, 5, 1), count(5, 1, 0)),
            (
                slots(&[(1, (2, 0)), (2, (1, 0))]),
                slots(&[(2, (3, 1)), (3, (1, 0))]),
            ),
            (bucket(9, 1), bucket(7, 2)),
        ] {
            let mut ab = a.clone();
            ab.merge(&b);
            let mut ba = b.clone();
            ba.merge(&a);
            assert_eq!(ab, ba);
            assert!(!ab.merge(&a), "nothing raised the second time");
        }
    }

    /// A window admits its limit and no more, a refusal charging nothing; the next window
    /// starts afresh; a give-back makes room in its own window only.
    #[test]
    fn a_window_admits_its_limit_and_starts_afresh() {
        let rule = Rule::Window {
            per: 2,
            window: ms(100),
        };
        let key = 7;
        let mut value = Value::default();
        let start = (0..ms(100))
            .step_by(1_000_000)
            .find(|at| rule.window_of(key, *at) != rule.window_of(key, at + 1_000_000))
            .map_or(0, |at| at + 1_000_000);
        let first = rule.admit(key, &mut value, start).unwrap();
        assert!(rule.admit(key, &mut value, start + ms(1)).is_some());
        assert_eq!(rule.admit(key, &mut value, start + ms(2)), None);
        assert_eq!(value, in_window(first, 2, ms(100)), "a refusal charged");
        rule.give_back(&mut value, first);
        assert!(rule.admit(key, &mut value, start + ms(3)).is_some());
        let next = rule.admit(key, &mut value, start + ms(100));
        assert_eq!(next, Some(first + 1));
        rule.give_back(&mut value, first);
        assert_eq!(value.net(), 1, "given back in a window gone by");
    }

    /// An owner whose clock is behind, holding a copy counted in a later window — from an
    /// owner whose clock runs ahead — charges that window, never going back to its own: going
    /// back would forget what was counted, and count the window again.
    #[test]
    fn a_window_never_goes_back() {
        let rule = Rule::Window {
            per: 3,
            window: ms(100),
        };
        let key = 7;
        let behind = rule.window_of(key, ms(1_000));
        let mut value = count(behind + 1, 2, 0);
        assert_eq!(rule.admit(key, &mut value, ms(1_000)), Some(behind + 1));
        assert_eq!(value, in_window(behind + 1, 3, ms(100)));
        assert_eq!(
            rule.admit(key, &mut value, ms(1_000)),
            None,
            "a window counted again"
        );
    }

    /// A rolling window admits at most its limit in any trailing window, and room comes back
    /// as each admission leaves it — up to a slot early, never late.
    #[test]
    fn a_rolling_window_admits_its_limit_in_any_trailing_window() {
        let rule = Rule::Rolling {
            per: 2,
            window: ms(1_000),
            slots: 1_000,
        };
        let mut value = Value::default();
        assert!(rule.admit(1, &mut value, ms(10)).is_some());
        assert!(rule.admit(1, &mut value, ms(500)).is_some());
        assert_eq!(rule.admit(1, &mut value, ms(900)), None);
        assert_eq!(
            rule.admit(1, &mut value, ms(1_008)),
            None,
            "room back early"
        );
        assert!(
            rule.admit(1, &mut value, ms(1_010)).is_some(),
            "room back late"
        );
        assert_eq!(rule.admit(1, &mut value, ms(1_200)), None);
        let receipt = rule.admit(1, &mut value, ms(1_501)).unwrap();
        rule.give_back(&mut value, receipt);
        assert!(
            rule.admit(1, &mut value, ms(1_502)).is_some(),
            "not given back"
        );
    }

    /// Fewer slots bring room back sooner: up to a slot early, as each admission's time is
    /// rounded down to its slot's start — at 4 slots of a second's window, a quarter second.
    /// Slots past the bounds are taken as the nearest bound, never dividing by none.
    #[test]
    fn fewer_slots_bring_room_back_up_to_a_slot_early() {
        let rolling = |slots| Rule::Rolling {
            per: 1,
            window: ms(1_000),
            slots,
        };
        let back = |slots| {
            let rule = rolling(slots);
            let mut value = Value::default();
            assert!(rule.admit(1, &mut value, ms(10_490)).is_some());
            ms(10_490) + rule.wait(1, &value, ms(10_490))
        };
        assert_eq!(back(4), ms(11_250), "4 slots");
        assert_eq!(back(2), ms(11_000), "2 slots");
        assert_eq!(back(1_000), ms(11_490), "1,000 slots");
        assert_eq!(back(0), back(1), "none taken as one");
        assert_eq!(back(5_000), back(1_000), "past the most taken as the most");
        // And the wait is right: refused a nanosecond before, admitted at it.
        let rule = rolling(4);
        let mut value = Value::default();
        let _ = rule.admit(1, &mut value, ms(10_490));
        assert_eq!(rule.admit(1, &mut value.clone(), ms(11_250) - 1), None);
        assert!(rule.admit(1, &mut value, ms(11_250)).is_some());
    }

    /// A bucket, starting full, admits its burst at once, then one an emission interval; a
    /// refusal charges nothing; a give-back admits one more.
    #[test]
    fn a_bucket_admits_its_burst_then_its_rate() {
        let rule = Rule::Bucket {
            per: 10,
            period: ms(1_000),
            burst: 3,
        };
        let mut value = Value::default();
        let at = ms(5_000);
        for _ in 0..3 {
            assert!(rule.admit(1, &mut value, at).is_some());
        }
        assert_eq!(rule.admit(1, &mut value, at), None);
        let held = value.clone();
        assert_eq!(rule.admit(1, &mut value, at + ms(99)), None);
        assert_eq!(value, held, "a refusal charged");
        assert!(rule.admit(1, &mut value, at + ms(100)).is_some());
        assert_eq!(rule.admit(1, &mut value, at + ms(100)), None);
        rule.give_back(&mut value, 0);
        assert!(
            rule.admit(1, &mut value, at + ms(100)).is_some(),
            "not given back"
        );
    }

    /// A bucket whose burst at its rate is longer than the clock can say — one a day, a burst
    /// of 300,000, 800 years — admits its burst from idle, as a tolerance held to the most
    /// the clock says, never one wrapped round to a few hours.
    #[test]
    fn a_bucket_whose_burst_outlasts_the_clock_admits_it() {
        let rule = Rule::Bucket {
            per: 1,
            period: 24 * ms(3_600_000),
            burst: 300_000,
        };
        let (_, tolerance) = Rule::interval_and_tolerance(1, 24 * ms(3_600_000), 300_000);
        assert_eq!(tolerance, Time::MAX);
        let mut value = Value::default();
        for admitted in 0..1_000 {
            assert!(
                rule.admit(1, &mut value, ms(5_000)).is_some(),
                "refused after {admitted}"
            );
        }
    }

    /// A bucket faster than one request a nanosecond is held to one a nanosecond, its burst
    /// at once: an emission interval of none would admit every request.
    #[test]
    fn a_bucket_faster_than_a_nanosecond_is_held_to_one_a_nanosecond() {
        let rule = Rule::Bucket {
            per: 2_000_000_000,
            period: ms(1_000),
            burst: 3,
        };
        assert_eq!(
            Rule::interval_and_tolerance(2_000_000_000, ms(1_000), 3),
            (1, 2)
        );
        let mut value = Value::default();
        let at = ms(5_000);
        for _ in 0..3 {
            assert!(rule.admit(1, &mut value, at).is_some());
        }
        assert_eq!(rule.admit(1, &mut value, at), None);
        assert!(rule.admit(1, &mut value, at + 1).is_some());
    }

    /// A number at the edges as often as anywhere: where arithmetic overflows.
    fn edgy() -> impl Strategy<Value = u64> {
        prop_oneof![
            Just(0),
            Just(1),
            Just(u64::MAX),
            Just(u64::MAX - 1),
            Just(u64::MAX / 2 + 1),
            0u64..1_000,
            any::<u64>(),
        ]
    }

    fn any_rule() -> impl Strategy<Value = Rule> {
        prop_oneof![
            (edgy(), edgy()).prop_map(|(per, window)| Rule::Window { per, window }),
            (edgy(), edgy(), edgy()).prop_map(|(per, window, slots)| Rule::Rolling {
                per,
                window,
                slots
            }),
            (edgy(), edgy(), edgy()).prop_map(|(per, period, burst)| Rule::Bucket {
                per,
                period,
                burst
            }),
        ]
    }

    fn any_basis() -> impl Strategy<Value = Basis> {
        (edgy(), edgy()).prop_map(|(length, converted)| Basis { length, converted })
    }

    fn any_value() -> impl Strategy<Value = Value> {
        prop_oneof![
            (edgy(), edgy(), edgy(), any_basis()).prop_map(|(window, counted, given, basis)| {
                Value::Count {
                    window,
                    counted,
                    given,
                    basis,
                }
            }),
            (
                proptest::collection::btree_map(edgy(), (edgy(), edgy()), 0..4),
                any_basis()
            )
                .prop_map(|(slots, basis)| Value::Slots(slots, basis)),
            (edgy(), edgy(), any_basis()).prop_map(|(due, given, basis)| Value::Bucket {
                due,
                given,
                basis
            }),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4_096))]

        /// Whatever a rule says and a value holds — from a data plane's request, a peer's
        /// copy, a clock anywhere — the owner decides without a panic, overflow-checked as
        /// these tests are built: a release build, which wraps, would decide from a number
        /// wrapped round instead. A bucket's emission interval is never none.
        #[test]
        fn any_rule_decides_any_value_at_any_time(
            rule in any_rule(),
            value in any_value(),
            key in any::<Key>(),
            at in edgy(),
            receipt in edgy(),
        ) {
            prop_assert!(rule.length() > 0);
            if let Rule::Bucket { per, period, burst } = rule {
                prop_assert!(Rule::interval_and_tolerance(per, period, burst).0 > 0);
            }
            let _ = rule.window_of(key, at);
            let _ = rule.forget_at(key, &value);
            let _ = rule.wait(key, &value, at);
            let mut admitted = value.clone();
            let _ = rule.admit(key, &mut admitted, at);
            let _ = rule.forget_at(key, &admitted);
            let _ = rule.wait(key, &admitted, at);
            rule.give_back(&mut admitted, receipt);
            let mut counted = value.clone();
            counted.count_one();
            counted.give_one();
            let mut merged = value;
            let _ = merged.merge(&admitted);
        }
    }
}
