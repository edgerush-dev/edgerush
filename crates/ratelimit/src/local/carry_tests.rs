//! A key met under other numbers carries what it had used over to its replacement (#690):
//! the rows of the change scenarios, each a key's numbers changed in the registry.

#![cfg(not(loom))]

use super::tests::{contract, local};
use super::*;
use crate::service::FixedState;
use proptest::prelude::*;
use std::num::NonZeroU64;

const MS: u64 = 1_000_000;
const SECOND: u64 = 1_000 * MS;
const HOUR: u64 = 3_600 * SECOND;
const DAY: u64 = 24 * HOUR;
/// Late enough that every window and bucket here has a past.
const T0: u64 = 10 * DAY;

fn n(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}

fn window(limit: u64, window: u64) -> Window {
    Window {
        limit: n(limit),
        window: n(window),
    }
}

fn rolling(limit: u64, window: u64, slots: u64) -> Rolling {
    Rolling {
        limit: n(limit),
        window: n(window),
        slots: n(slots),
    }
}

/// One key, `k`, in a registry of its own, decided through one worker's handles.
struct One {
    local: Local<FixedState>,
    handles: Handles<FixedState>,
}

impl One {
    fn new() -> Self {
        Self {
            local: local(),
            handles: Handles::new(FixedState::default()),
        }
    }

    /// Of `tries` requests at `now` under `limit`, how many are admitted.
    fn admitted(&mut self, limit: impl Into<Limit>, now: u64, tries: u64) -> u64 {
        let limit = limit.into();
        let mut admitted = 0;
        for _ in 0..tries {
            if self.local.decide(&mut self.handles, &[(b"k", limit)], now) == Decision::Admit {
                admitted += 1;
            }
        }
        admitted
    }

    /// How far `k`'s windows of `length` are shifted.
    fn offset(&self, length: u64) -> u64 {
        self.local.hasher.hash_one(b"k") % length
    }
}

/// Row 1: a bucket running flat out, its rate halved: nothing at once, then the new rate.
#[test]
fn a_lowered_rate_hands_out_nothing() {
    let mut key = One::new();
    let (before, after) = (
        contract(1_000_000, HOUR, 5_000),
        contract(500_000, HOUR, 5_000),
    );
    assert_eq!(key.admitted(before, T0, 10_000), 5_000);
    assert_eq!(key.admitted(after, T0, 10_000), 0, "not a fresh bucket");
    assert_eq!(
        key.admitted(after, T0 + 18 * SECOND, 10_000),
        2_500,
        "18 s at 500,000 an hour"
    );
    assert_eq!(key.local.key_count(), 1);
}

/// Row 2: rate and bucket halved: what was used beyond the new bucket drains first, 18 s,
/// and the key is not read as full once its new bucket's refill has passed unused.
#[test]
fn a_count_beyond_a_smaller_bucket_drains_first() {
    let mut key = One::new();
    let (before, after) = (
        contract(1_000_000, HOUR, 5_000),
        contract(500_000, HOUR, 2_500),
    );
    assert_eq!(key.admitted(before, T0, 10_000), 5_000);
    assert_eq!(key.admitted(after, T0, 10_000), 0);
    assert_eq!(key.admitted(after, T0 + 17 * SECOND, 10_000), 0);
    let later = key.admitted(after, T0 + 19 * SECOND, 10_000);
    assert!(
        (137..=139).contains(&later),
        "a second's worth at 500,000 an hour, not a full bucket: {later}"
    );
}

/// Row 3: raised, the room is the new bucket less what was used.
#[test]
fn a_raised_limit_gives_its_room_less_what_was_used() {
    let mut key = One::new();
    let (before, after) = (
        contract(1_000_000, HOUR, 5_000),
        contract(2_000_000, HOUR, 10_000),
    );
    assert_eq!(key.admitted(before, T0, 10_000), 5_000);
    assert_eq!(key.admitted(after, T0, 20_000), 5_000);
}

/// Row 4: half used, rate and bucket halved: the new bucket is full of what was used.
#[test]
fn half_used_and_halved_is_full() {
    let mut key = One::new();
    let (before, after) = (
        contract(1_000_000, HOUR, 5_000),
        contract(500_000, HOUR, 2_500),
    );
    assert_eq!(key.admitted(before, T0, 2_500), 2_500);
    assert_eq!(key.admitted(after, T0, 10_000), 0);
}

/// Row 5: the same bucket written in another unit decides as if unchanged.
#[test]
fn the_same_bucket_in_another_unit_is_unchanged() {
    let mut key = One::new();
    let (hourly, each_second) = (contract(3_600, HOUR, 10), contract(1, SECOND, 10));
    assert_eq!(key.admitted(hourly, T0, 4), 4);
    assert_eq!(key.admitted(each_second, T0, 20), 6);
}

/// Row 13: a key converted when next touched has drained at its old rate until then.
#[test]
fn an_idle_key_drains_at_its_old_rate_until_touched() {
    let mut key = One::new();
    let (before, after) = (contract(1, SECOND, 10), contract(1, 10 * SECOND, 10));
    assert_eq!(key.admitted(before, T0, 10), 10);
    // Five seconds at one a second: five used of ten.
    assert_eq!(key.admitted(after, T0 + 5 * SECOND + MS, 20), 5);
}

/// A converted key owing more than its new bucket's refill is not read as full when that
/// refill has passed: an hour's slow bucket used up, then a fast small one.
#[test]
fn a_converted_key_owing_more_than_its_refill_is_not_idle() {
    let mut key = One::new();
    let (before, after) = (contract(1, HOUR, 10), contract(100, HOUR, 1));
    assert_eq!(key.admitted(before, T0, 10), 10);
    let changed = T0 + HOUR / 2;
    // Nine and a half used, drained at 100 an hour, 36 s each: 342 s.
    assert_eq!(key.admitted(after, changed, 1), 0);
    assert_eq!(key.admitted(after, changed + 300 * SECOND, 1), 0);
    assert_eq!(key.admitted(after, changed + 345 * SECOND, 1), 1);
}

/// Row 6: a fixed window's limit lowered: its count stands against the new limit until
/// the window ends.
#[test]
fn a_lowered_window_counts_what_it_held() {
    let mut key = One::new();
    let (before, after) = (window(10_000, HOUR), window(5_000, HOUR));
    let start = T0 - key.offset(HOUR);
    assert_eq!(key.admitted(before, start + SECOND, 6_000), 6_000);
    assert_eq!(key.admitted(after, start + SECOND, 10_000), 0);
    assert_eq!(key.admitted(after, start + HOUR - 1, 10_000), 0);
    assert_eq!(key.admitted(after, start + HOUR, 10_000), 5_000);
}

/// Row 7: a day's window made an hour's: the day's count, whole, in the current hour.
#[test]
fn a_shortened_window_holds_its_count_until_the_new_one_ends() {
    let mut key = One::new();
    let (daily, hourly) = (window(10_000, DAY), window(1_000, HOUR));
    let now = T0 + 7 * HOUR + 123 * SECOND;
    assert_eq!(key.admitted(daily, now, 8_000), 8_000);
    let end = now + HOUR - (now + key.offset(HOUR)) % HOUR;
    assert_eq!(key.admitted(hourly, now, 2_000), 0);
    assert_eq!(key.admitted(hourly, end - 1, 2_000), 0);
    assert_eq!(key.admitted(hourly, end, 2_000), 1_000);
}

/// Row 8: an hour's window made a day's: the hour's count in today's, earlier hours let off.
#[test]
fn a_lengthened_window_takes_the_count_it_has() {
    let mut key = One::new();
    let (hourly, daily) = (window(1_000, HOUR), window(10_000, DAY));
    let now = T0 + 7 * HOUR + 123 * SECOND;
    assert_eq!(key.admitted(hourly, now, 800), 800);
    assert_eq!(key.admitted(daily, now, 20_000), 9_200);
}

/// Row 9: a rolling day made a rolling hour, a thousand slots each: the last hour's slots
/// carried, each in the new slot holding the old slot's start; one older left out.
#[test]
fn a_shortened_rolling_window_carries_its_last_hour() {
    let mut key = One::new();
    let (daily, hourly) = (rolling(10_000, DAY, 1_000), rolling(1_000, HOUR, 1_000));
    // On the starts of the day's 86.4 s slots, so that each falls on a new slot's start.
    let recent = 2 * DAY + T0;
    assert_eq!(key.admitted(daily, recent - 2 * HOUR, 300), 300);
    assert_eq!(key.admitted(daily, recent, 400), 400);
    let now = recent + HOUR / 2;
    assert_eq!(
        key.admitted(hourly, now, 2_000),
        600,
        "the 400 within the hour carried, the 300 before it not"
    );
    assert_eq!(key.admitted(hourly, recent + HOUR - 1, 2_000), 0);
    assert_eq!(
        key.admitted(hourly, recent + HOUR, 2_000),
        400,
        "no later than the old window would have"
    );
}

/// Row 10: a rolling window's slots changed either way, its window kept: nothing lost, the
/// room back with the old slot's start.
#[test]
fn a_rolling_windows_slots_changed_keep_its_count() {
    for (before, after) in [(1_000, 100), (100, 1_000)] {
        let mut key = One::new();
        let (before, after) = (
            rolling(100, 100 * SECOND, before),
            rolling(100, 100 * SECOND, after),
        );
        let used = T0 + 10 * SECOND + 50 * MS;
        let start = T0 + 10 * SECOND;
        assert_eq!(key.admitted(before, used, 50), 50);
        assert_eq!(key.admitted(after, T0 + 20 * SECOND, 100), 50, "{before:?}");
        assert_eq!(
            key.admitted(after, start + 100 * SECOND - 1, 100),
            0,
            "{before:?}"
        );
        assert_eq!(
            key.admitted(after, start + 100 * SECOND, 100),
            50,
            "{before:?}"
        );
    }
}

/// Row 11: another model starts afresh.
#[test]
fn another_model_starts_afresh() {
    let mut key = One::new();
    assert_eq!(key.admitted(contract(10, SECOND, 5), T0, 10), 5);
    assert_eq!(key.admitted(window(5, SECOND), T0, 10), 5);
}

/// A key closed before it is met under other numbers — forgotten or evicted — has nothing
/// to carry: its successor starts afresh.
#[test]
fn a_closed_key_carries_nothing() {
    let mut key = One::new();
    let (before, after) = (contract(10, SECOND, 5), contract(20, SECOND, 5));
    assert_eq!(key.admitted(before, T0, 10), 5);
    let found = key.local.find_or_make(b"k", before.into(), T0);
    found.close();
    assert_eq!(key.admitted(after, T0, 10), 5);
}

/// Row 14: two workers on old and new numbers pass the key back and forth: what was used is
/// never given back.
#[test]
fn a_key_passed_between_numbers_gives_no_room_back() {
    let local = local();
    let (mut old, mut new) = (
        Handles::new(FixedState::default()),
        Handles::new(FixedState::default()),
    );
    let (a, b) = (
        contract(1_000_000, HOUR, 5_000),
        contract(500_000, HOUR, 5_000),
    );
    let admitted = |handles: &mut Handles<FixedState>, c: Contract, now: u64| {
        (0..10_000)
            .filter(|_| local.decide(handles, &[(b"k", c)], now) == Decision::Admit)
            .count()
    };
    assert_eq!(admitted(&mut old, a, T0), 5_000);
    for pass in 0..100 {
        assert_eq!(admitted(&mut new, b, T0), 0, "pass {pass}");
        assert_eq!(admitted(&mut old, a, T0), 0, "pass {pass}");
    }
    // A second at the old rate, back on it: 277, and nothing given back by the passes.
    let later = admitted(&mut old, a, T0 + SECOND);
    assert!((276..=278).contains(&later), "{later}");
}

proptest! {
    /// The count used under one bucket is what the next counts from: its room is its bucket
    /// less what was used, a request less at most where the units round.
    #[test]
    fn a_bucket_carries_its_count_used(
        (limit_a, window_a, burst_a) in (1..10_000u64, 1..3_600u64, 1..1_000u64),
        (limit_b, window_b, burst_b) in (1..10_000u64, 1..3_600u64, 1..1_000u64),
        used in 0..1_000u64,
    ) {
        let (a, b) = (
            contract(limit_a, window_a * SECOND, burst_a),
            contract(limit_b, window_b * SECOND, burst_b),
        );
        prop_assume!(a != b);
        let used = used.min(burst_a);
        let mut key = One::new();
        prop_assert_eq!(key.admitted(a, T0, used), used);
        let room = key.admitted(b, T0, burst_b + 10);
        let due = burst_b.saturating_sub(used);
        prop_assert!(
            room == due || room + 1 == due,
            "room {} for {} of {} used", room, used, burst_b
        );
    }
}
