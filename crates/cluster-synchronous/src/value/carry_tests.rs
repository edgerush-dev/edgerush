//! A value met under a rule of another length (#690): converted, carrying over what it had
//! used, as the scenario table has it — a bucket's count used, a fixed window's count into the
//! new window, a rolling window's slots each into the new slot holding its start — stamped,
//! the later conversion winning whole among copies.

use super::*;
use edgerush_cluster::ms;
use proptest::prelude::*;

const HOUR: Time = ms(3_600_000);
const DAY: Time = 24 * HOUR;
/// Well past the clock's start, on a whole day.
const T0: Time = 10 * DAY;
const KEY: Key = 7;

/// Requests `rule` admits one after another at `at` from `value`, which is left as it was.
fn room(rule: Rule, value: &Value, at: Time) -> u64 {
    let mut value = value.clone();
    let mut admitted = 0;
    while rule.admit(KEY, &mut value, at).is_some() {
        admitted += 1;
        assert!(admitted <= 100_000, "no bound");
    }
    admitted
}

/// `count` admitted under `rule` at `at`, every one of them.
fn used(rule: Rule, value: &mut Value, count: u64, at: Time) {
    for _ in 0..count {
        assert!(
            rule.admit(KEY, value, at).is_some(),
            "refused within its room"
        );
    }
}

/// `value` as a request under `rule` at `at` leaves it, admitted or not: converted.
fn met(rule: Rule, value: &Value, at: Time) -> Value {
    let mut value = value.clone();
    let _ = rule.admit(KEY, &mut value, at);
    value
}

fn bucket(per: u64, burst: u64) -> Rule {
    Rule::Bucket {
        per,
        period: ms(1_000),
        burst,
    }
}

/// A bucket run empty, its rate halved, hands out nothing at once: its next request comes a
/// new interval later, 20 ms, not the old 10. Converted when a request meets it.
#[test]
fn a_lowered_rate_hands_out_nothing() {
    let mut value = Value::default();
    used(bucket(100, 10), &mut value, 10, T0);
    let lowered = bucket(50, 10);
    let value = met(lowered, &value, T0);
    assert_eq!(room(lowered, &value, T0), 0);
    assert_eq!(room(lowered, &value, T0 + ms(20) - 1), 0);
    assert_eq!(room(lowered, &value, T0 + ms(20)), 1);
}

/// A key not met since its rate changed drains at the old rate until a request converts it:
/// 19 ms after running empty at 100 a second, met then, one back; met at once, none yet.
#[test]
fn an_idle_key_drains_at_its_old_rate_until_met() {
    let mut value = Value::default();
    used(bucket(100, 10), &mut value, 10, T0);
    let lowered = bucket(50, 10);
    assert_eq!(room(lowered, &met(lowered, &value, T0), T0 + ms(19)), 0);
    assert_eq!(room(lowered, &value, T0 + ms(19)), 1);
}

/// A count beyond a smaller bucket is owed: ten used, the bucket cut to four at 50 a second,
/// nothing until the six over it and one more have drained, 140 ms.
#[test]
fn a_count_beyond_a_smaller_bucket_is_owed() {
    let mut value = Value::default();
    used(bucket(100, 10), &mut value, 10, T0);
    let smaller = bucket(50, 4);
    let value = met(smaller, &value, T0);
    assert_eq!(room(smaller, &value, T0 + ms(140) - 1), 0);
    assert_eq!(room(smaller, &value, T0 + ms(140)), 1);
}

/// Five of ten used, the bucket doubled: fifteen left.
#[test]
fn a_raised_bucket_gives_its_room_less_what_was_used() {
    let mut value = Value::default();
    used(bucket(100, 10), &mut value, 5, T0);
    assert_eq!(room(bucket(100, 20), &value, T0), 15);
}

/// The same bucket written in another unit is the same length: 100 a second is 360,000 an
/// hour, nothing converted.
#[test]
fn the_same_bucket_in_another_unit_is_unchanged() {
    let hourly = Rule::Bucket {
        per: 360_000,
        period: HOUR,
        burst: 10,
    };
    let mut value = Value::default();
    used(bucket(100, 10), &mut value, 7, T0);
    let mut taken = value.clone();
    used(hourly, &mut taken, 1, T0);
    assert_eq!(taken.basis().converted, 0, "not converted");
    for at in [T0, T0 + ms(15), T0 + ms(50)] {
        assert_eq!(room(hourly, &value, at), room(bucket(100, 10), &value, at));
    }
}

/// A fixed day's 80 of 100 used, the limit made 10 an hour: refused until the current hour's
/// window ends, then the hour's ten.
#[test]
fn a_shortened_window_holds_its_count_until_the_new_one_ends() {
    let (daily, hourly) = (
        Rule::Window {
            per: 100,
            window: DAY,
        },
        Rule::Window {
            per: 10,
            window: HOUR,
        },
    );
    let mut value = Value::default();
    used(daily, &mut value, 80, T0);
    assert_eq!(room(hourly, &value, T0), 0);
    let mut converted = value.clone();
    let _ = hourly.admit(KEY, &mut converted, T0);
    let end = hourly.forget_at(KEY, &converted);
    assert!(end > T0 && end <= T0 + HOUR);
    assert_eq!(room(hourly, &converted, end - 1), 0);
    assert_eq!(room(hourly, &converted, end), 10);
}

/// A fixed hour's 8 of 10 used, the limit made 100 a day: 92 left today, the hours before
/// let off.
#[test]
fn a_lengthened_window_takes_the_count_it_has() {
    let (hourly, daily) = (
        Rule::Window {
            per: 10,
            window: HOUR,
        },
        Rule::Window {
            per: 100,
            window: DAY,
        },
    );
    let mut value = Value::default();
    used(hourly, &mut value, 5, T0 - 3 * HOUR);
    used(hourly, &mut value, 8, T0);
    assert_eq!(room(daily, &value, T0), 92);
}

/// A rolling day of hour slots made two hours of quarter-hour slots: the count of the hour
/// slot within the new window carried into the quarter holding its start, one three hours
/// back left out; it leaves the window two hours after that start — up to an old slot early,
/// as accepted.
#[test]
fn a_shortened_rolling_window_carries_its_last_slots() {
    let (day, two_hours) = (
        Rule::Rolling {
            per: 10,
            window: DAY,
            slots: 24,
        },
        Rule::Rolling {
            per: 5,
            window: 2 * HOUR,
            slots: 8,
        },
    );
    let mut value = Value::default();
    used(day, &mut value, 2, T0 - 3 * HOUR);
    used(day, &mut value, 3, T0 + ms(600_000));
    let now = T0 + ms(1_800_000);
    assert_eq!(room(two_hours, &value, now), 2);
    let mut converted = value.clone();
    let _ = two_hours.admit(KEY, &mut converted, now);
    assert_eq!(room(two_hours, &converted, T0 + 2 * HOUR - 1), 1);
    assert_eq!(room(two_hours, &converted, T0 + 2 * HOUR), 4);
}

/// A rolling hour's slots made fewer and back: nothing lost either way.
#[test]
fn a_rolling_windows_slots_changed_keep_its_count() {
    let rolling = |slots| Rule::Rolling {
        per: 10,
        window: HOUR,
        slots,
    };
    let mut value = Value::default();
    for minutes in [0, 10, 20, 50] {
        used(rolling(1_000), &mut value, 1, T0 + ms(minutes * 60_000));
    }
    let now = T0 + ms(55 * 60_000);
    assert_eq!(room(rolling(100), &value, now), 6);
    let mut fewer = value.clone();
    let _ = rolling(100).admit(KEY, &mut fewer, now);
    assert_eq!(
        room(rolling(1_000), &fewer, now),
        5,
        "the one admitted counted"
    );
}

/// Another model starts afresh: a window's count is not a bucket's.
#[test]
fn another_model_starts_afresh() {
    let mut value = Value::default();
    used(
        Rule::Window {
            per: 5,
            window: HOUR,
        },
        &mut value,
        5,
        T0,
    );
    assert_eq!(room(bucket(100, 10), &value, T0), 10);
}

/// Each conversion is stamped by the owner's clock, later than the last: two at one instant
/// too. A rule of the same length converts nothing.
#[test]
fn each_conversion_is_stamped_later() {
    let mut value = Value::default();
    used(bucket(100, 10), &mut value, 1, T0);
    assert_eq!(value.basis().converted, 0, "made, not converted");
    used(bucket(50, 10), &mut value, 1, T0 + 5);
    assert_eq!(value.basis().converted, T0 + 5);
    used(bucket(100, 10), &mut value, 1, T0 + 5);
    assert_eq!(value.basis().converted, T0 + 6);
    used(bucket(100, 20), &mut value, 1, T0 + 9);
    assert_eq!(value.basis().converted, T0 + 6, "the same interval");
}

/// A copy converted later wins whole, as a converted value copied to replicas that hold the
/// key under its old length must; one converted earlier changes nothing.
#[test]
fn a_copy_converted_later_wins_whole() {
    let mut owner = Value::default();
    used(bucket(100, 10), &mut owner, 5, T0);
    let replica = owner.clone();
    used(bucket(50, 10), &mut owner, 1, T0 + 1);
    let mut taken = replica.clone();
    assert!(taken.merge(&owner));
    assert_eq!(taken, owner);
    let mut kept = owner.clone();
    assert!(!kept.merge(&replica));
    assert_eq!(kept, owner);
}

/// A copy from a pod that keeps no length, as one not yet upgraded sends, merges part by
/// part with one that knows it, which keeps its length: neither wins whole while a rollout
/// goes on.
#[test]
fn a_copy_of_no_length_merges_part_by_part() {
    let rule = Rule::Window {
        per: 10,
        window: HOUR,
    };
    let mut known = Value::default();
    used(rule, &mut known, 3, T0);
    let Value::Count { window, .. } = known else {
        panic!("a count");
    };
    let unknown = Value::Count {
        window,
        counted: 5,
        given: 0,
        basis: Basis::default(),
    };
    let (mut a, mut b) = (known.clone(), unknown.clone());
    assert!(a.merge(&unknown));
    assert!(b.merge(&known));
    assert_eq!(a, b);
    assert_eq!(a.net(), 5);
    assert_eq!(a.basis().length, HOUR);
}

proptest! {
    /// A key passed back and forth between two buckets, as requests from data planes on old
    /// and new numbers pass it while they roll out, never gives room back: after any number
    /// of changes at one instant it has no more room under the first than if it had never
    /// changed, and no less than a request fewer for each change, its rounding.
    #[test]
    fn a_key_passed_between_buckets_gives_no_room_back(
        a in (1u64..1_000, 1u64..5_000, 1u64..50),
        b in (1u64..1_000, 1u64..5_000, 1u64..50),
        count in 0u64..60,
        changes in 1usize..20,
    ) {
        let rule = |(per, period, burst): (u64, u64, u64)| Rule::Bucket {
            per,
            period: ms(period),
            burst,
        };
        let (a, b) = (rule(a), rule(b));
        let mut value = Value::default();
        for _ in 0..count {
            let _ = a.admit(KEY, &mut value, T0);
        }
        let unchanged = room(a, &value, T0);
        for change in 0..changes {
            let to = if change % 2 == 0 { b } else { a };
            let mut probe = value.clone();
            to.keep(KEY, &mut probe, T0);
            value = probe;
        }
        let room = room(a, &value, T0);
        prop_assert!(room <= unchanged, "{room} > {unchanged}");
        prop_assert!(room + changes as u64 + 1 >= unchanged, "{room} far below {unchanged}");
    }

    /// Copies of a key converted back and forth, merged in any order, end as the last.
    #[test]
    fn copies_across_conversions_end_as_the_last(
        steps in proptest::collection::vec((any::<bool>(), 0u64..3, 0u64..ms(50)), 1..30),
        seed in any::<u64>(),
    ) {
        let (a, b) = (bucket(100, 10), bucket(30, 4));
        let mut value = Value::default();
        let mut at = T0;
        let mut copies = Vec::new();
        for (other, count, gap) in steps {
            at += gap;
            let rule = if other { b } else { a };
            for _ in 0..count {
                let _ = rule.admit(KEY, &mut value, at);
            }
            rule.keep(KEY, &mut value, at);
            copies.push(value.clone());
        }
        let last = copies.last().cloned().unwrap();
        let mut order: Vec<usize> = (0..copies.len()).collect();
        let mut seed = seed;
        for at in (1..order.len()).rev() {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            order.swap(at, usize::try_from(seed >> 33).unwrap() % (at + 1));
        }
        let mut merged = Value::default();
        for at in order {
            merged.merge(&copies[at]);
        }
        prop_assert_eq!(merged, last);
    }
}
