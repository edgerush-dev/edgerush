//! The asynchronous mode's arithmetic on its entries' words ([`crate::word`]): whether a
//! contract fits, and the cycle's advance, pure, no atomics.

use crate::rate::MOST_BURST;
pub(super) use crate::rate::Rate;
use crate::service::Contract;
use crate::word::CYCLE_MASK;
pub(super) use crate::word::{Fields, MOST_LEFT, MOST_UNREPORTED};

/// Whether `contract` fits a pooled entry at `cycle`: the largest allowance a cycle can set,
/// a whole bucket with the slack's refill ([`SLACK`](crate::SLACK)) and two cycles' refill
/// (the cycle after a share keeps what the one before left) and one carried, within
/// `MOST_LEFT`.
#[must_use]
pub fn fits(contract: Contract, cycle: u64) -> bool {
    let refill = contract.refilled(cycle.max(1)).saturating_add(1);
    let slack = contract.refilled(crate::SLACK).saturating_add(1);
    contract
        .burst
        .get()
        .min(MOST_BURST)
        .saturating_add(slack)
        .saturating_add(refill.saturating_mul(2))
        .saturating_add(1)
        <= MOST_LEFT
}

/// `now`'s cycle number, modulo the field's width.
pub(super) fn cycle_of(now: u64, cycle: u64) -> u64 {
    (now / cycle.max(1)) & CYCLE_MASK
}

/// Cycles from `from` to `to`, modulo the field's width.
pub(super) fn cycles_between(from: u64, to: u64) -> u64 {
    to.wrapping_sub(from) & CYCLE_MASK
}

/// Cycles one step of an entry's cycle record stands for: the record is the full cycle
/// number shifted down by this, so that 32 bits cover 2^40 cycles (348 years at 10 ms).
const RECORD_SHIFT: u32 = 8;

/// Cycles past the record from which the word's 16-bit number is not trusted: half its
/// range, room enough for the record's coarseness and for a record that lags its word.
const LONG_GAP: u64 = 1 << 15;

/// The record of `now`'s cycle, at `cycle` nanoseconds a cycle: what an entry keeps beside
/// its word, written after each compare-and-swap that advances it, so that a cycle number
/// that wrapped is told from one that did not.
pub(super) fn record_of(now: u64, cycle: u64) -> u32 {
    let full = (now / cycle.max(1)) >> RECORD_SHIFT;
    // Wraps past 2^40 cycles, which no process lives to see.
    u32::try_from(full & u64::from(u32::MAX)).unwrap_or(u32::MAX)
}

/// Where `now` is from the cycle a word holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Step {
    /// The word's cycle, or one after it: the word was advanced by a request whose clock
    /// read later than this one's, and is not to be moved back.
    Same,
    /// The cycle after the word's.
    Next,
    /// Two cycles or more after it, however long: the 16-bit number may have wrapped.
    Gap,
}

/// Where `now` is from a word's `cycle` field, the entry's `record` (no later than the
/// cycle the word was last advanced to) telling a long gap apart from a wrapped number.
pub(super) fn step(cycle: u64, record: u32, now: u64, length: u64) -> Step {
    let current = now / length.max(1);
    let floor = u64::from(record) << RECORD_SHIFT;
    // How far the word's cycle can be behind `now`: no further than the record.
    let Some(most) = current.checked_sub(floor) else {
        return Step::Same;
    };
    if most >= LONG_GAP {
        return Step::Gap;
    }
    // Within half the field's range, the number is exact; past what the record allows, the
    // word is ahead.
    match cycles_between(cycle, current & CYCLE_MASK) {
        0 => Step::Same,
        ahead if ahead > most => Step::Same,
        1 => Step::Next,
        _ => Step::Gap,
    }
}

/// What a cycle advance needs besides the word: the contract's refill a cycle, in requests
/// and in units, how many other participants the owner said admit the key, and the entry's
/// cycle record.
#[derive(Clone, Copy, Debug)]
pub(super) struct Advance {
    pub(super) cycle: u64,
    pub(super) refill: u64,
    pub(super) refill_units: u64,
    pub(super) others: u64,
    pub(super) record: u32,
}

/// `fields` advanced to the cycle of `now` if that is due, as `DataPlane::on_cycle` sets
/// a key's allowance: the cycle after a share gets its share of the refill and keeps what
/// it left; otherwise its share of what the copy has left and the cycle refills, at least
/// one, and one more if it left one. A clock behind the word's cycle leaves it as it is.
///
/// Waking after a gap of two cycles or more, however long, is one advance of the second
/// kind: the bucket refilled from the time gone by, never past its burst; the share from
/// the sharing it last heard of; at most one carried; the count untouched. Missed
/// cycles add no allowance, and the copy's freshness is not this function's to change.
pub(super) fn advanced(bucket: &Rate, fields: Fields, advance: Advance, now: u64) -> Fields {
    let step = step(fields.cycle, advance.record, now, advance.cycle);
    if step == Step::Same {
        return fields;
    }
    let current = cycle_of(now, advance.cycle);
    let after_share = advance.others > 0 && fields.shared && step == Step::Next;
    // Among the others and this one: an owner's answer of every participant there could be,
    // which none gives, is still a share, never a division by nothing.
    let sharing = advance.others.saturating_add(1);
    // What the cycle left: nothing while no cycle has set an allowance.
    let left = if fields.set { fields.left } else { 0 };
    let allowance = if after_share {
        (advance.refill / sharing).max(1) + left
    } else {
        let sees = bucket.remaining_within(fields.arrival, bucket.units(now), advance.refill_units);
        (sees / sharing).max(1) + left.min(1)
    };
    Fields {
        // Within the most whenever the contract fits (`fits`), which the proxy requires.
        left: allowance.min(MOST_LEFT),
        cycle: current,
        shared: !after_share,
        set: true,
        ..fields
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::num::NonZeroU64;

    fn contract(limit: u64, window: u64, burst: u64) -> Contract {
        let n = |n| NonZeroU64::new(n).unwrap();
        Contract {
            limit: n(limit),
            window: n(window),
            burst: n(burst),
        }
    }

    #[test]
    fn the_cycle_number_wraps_at_its_width() {
        assert_eq!(cycles_between(CYCLE_MASK, 1), 2);
    }

    /// The largest allowance a contract can set fits the word, or the contract is not
    /// pooled: a whole bucket with the slack's refill and two cycles' refill, at a 10 ms
    /// cycle.
    #[test]
    fn a_contract_fits_while_its_largest_allowance_does() {
        let cycle = 10_000_000;
        assert!(fits(contract(100, 1_000_000_000, 100), cycle));
        // 65,535 - 1 carried - the slack's refill (0 + its rounding 1) - 2 x (refill 1 + its
        // rounding 1) = 65,529 burst.
        assert!(fits(contract(100, 1_000_000_000, 65_529), cycle));
        assert!(!fits(contract(100, 1_000_000_000, 65_530), cycle));
        // 6 M a second: 60,000 a cycle, twice, is past it whatever the burst.
        assert!(!fits(contract(6_000_000, 1_000_000_000, 1), cycle));
        assert!(fits(contract(3_000_000, 1_000_000_000, 5_000), cycle));
    }

    /// With others admitting, cycles alternate between sharing out the copy and sharing
    /// out the refill alone; a cycle skipped — the transport and workers away — breaks the
    /// alternation, and the next advance shares out the copy afresh.
    #[test]
    fn a_skipped_cycle_shares_out_the_copy_afresh() {
        let bucket = Rate::new(contract(1_000, 1_000_000_000, 1_000));
        let cycle = 10_000_000;
        let advance = Advance {
            cycle,
            refill: 10,
            refill_units: bucket.units(cycle),
            others: 1,
            record: 0,
        };
        let start = Fields {
            arrival: bucket.units(0),
            left: MOST_LEFT,
            cycle: 0,
            shared: false,
            closed: false,
            unreported: 0,
            set: false,
        };
        let first = advanced(&bucket, start, advance, cycle);
        assert!(first.shared, "the first shares out the copy");
        assert_eq!(first.left, (1_000 + 10) / 2);
        let next = advanced(&bucket, Fields { left: 0, ..first }, advance, 2 * cycle);
        assert!(!next.shared, "the next shares out the refill");
        assert_eq!(next.left, 10 / 2);
        let skipped = advanced(&bucket, Fields { left: 0, ..first }, advance, 4 * cycle);
        assert!(skipped.shared, "after a skipped cycle, the copy again");
        assert_eq!(
            skipped.left,
            bucket.remaining_within(first.arrival, bucket.units(4 * cycle), bucket.units(cycle))
                / 2
        );
    }

    /// An owner saying every participant there could be admits the key — an answer no owner
    /// gives, from a service gone wrong — leaves each cycle its least, one, sharing out the
    /// copy or the refill alike: never a division by nothing.
    #[test]
    fn every_participant_admitting_leaves_a_cycle_its_least() {
        let (bucket, advance) = tenth(u64::MAX);
        let start = charged_at(&bucket, 1, 0);
        let first = advanced(&bucket, start, advance, LENGTH);
        assert!(first.shared, "the first shares out the copy");
        assert_eq!(first.left, 1);
        let next = advanced(&bucket, Fields { left: 0, ..first }, advance, 2 * LENGTH);
        assert!(!next.shared, "the next shares out the refill");
        assert_eq!(next.left, 1);
    }

    const LENGTH: u64 = 10_000_000;

    /// A word at cycle 0 under `bucket`, `charged` taken from a full bucket at `at`, no
    /// allowance yet set.
    fn charged_at(bucket: &Rate, charged: u64, at: u64) -> Fields {
        let now = bucket.units(at);
        Fields {
            arrival: Rate::charge(Rate::full(now), now, charged),
            left: 0,
            cycle: 0,
            shared: false,
            closed: false,
            unreported: 0,
            set: false,
        }
    }

    /// `fields` with `count` more taken at `now` from what the cycle allows and the bucket.
    fn spent(bucket: &Rate, fields: Fields, count: u64, now: u64) -> Fields {
        Fields {
            arrival: Rate::charge(fields.arrival, bucket.units(now), count),
            left: fields.left - count,
            ..fields
        }
    }

    /// 100 a second, a bucket of ten, a 10 ms cycle: one refilled a cycle; `others` others
    /// admitting.
    fn tenth(others: u64) -> (Rate, Advance) {
        let bucket = Rate::new(contract(100, 1_000_000_000, 10));
        let advance = Advance {
            cycle: LENGTH,
            refill: 1,
            refill_units: bucket.units(LENGTH),
            others,
            record: 0,
        };
        (bucket, advance)
    }

    /// What the others admit under a share shows in the copy only a cycle later: the cycle
    /// after a share gets its share of the refill and keeps what it left unspent, and the one
    /// after that shares out the copy afresh (as `DataPlane` does).
    #[test]
    fn the_cycle_after_a_share_gets_the_refill_and_what_was_left() {
        let (bucket, advance) = tenth(1);
        let sees = |fields: Fields, now: u64| {
            bucket.remaining_within(fields.arrival, bucket.units(now), advance.refill_units)
        };
        let start = charged_at(&bucket, 1, 0);
        let first = advanced(&bucket, start, advance, LENGTH);
        assert!(first.shared, "the first shares out the copy");
        assert_eq!(
            first.left,
            sees(start, LENGTH) / 2,
            "what it sees, between two"
        );
        let used = spent(&bucket, first, 2, LENGTH);
        let second = advanced(&bucket, used, advance, 2 * LENGTH);
        assert!(!second.shared);
        assert_eq!(
            second.left,
            1 + used.left,
            "half the one refilled, at least one, and what was left; not the copy shared again"
        );
        let third = advanced(&bucket, second, advance, 3 * LENGTH);
        assert!(third.shared);
        assert_eq!(
            third.left,
            sees(second, 3 * LENGTH) / 2 + 1,
            "shared afresh, one carried"
        );
    }

    /// Alone in admitting the key, a participant has no one else's hits to wait for: every
    /// cycle shares out the copy (as `DataPlane` does).
    #[test]
    fn a_participant_admitting_alone_shares_every_cycle() {
        let (bucket, advance) = tenth(0);
        let first = advanced(&bucket, charged_at(&bucket, 1, 0), advance, LENGTH);
        let used = spent(&bucket, first, 4, LENGTH);
        let next = advanced(&bucket, used, advance, 2 * LENGTH);
        let sees =
            bucket.remaining_within(used.arrival, bucket.units(2 * LENGTH), advance.refill_units);
        assert!(next.shared);
        assert_eq!(
            next.left,
            sees + 1,
            "the copy shared afresh, one carried; not the refill and what was left"
        );
    }

    /// Quiet, a key holds back no more than every other cycle, and what it carries does not
    /// build up: quiet cycles do not leave it a bucket's worth to admit at once (as
    /// `DataPlane`'s cut-off copy does not).
    #[test]
    fn a_quiet_key_does_not_build_up_what_it_carries() {
        let (bucket, advance) = tenth(7);
        let mut fields = charged_at(&bucket, 0, 0);
        let mut most = 0;
        for cycle in 1..20 {
            fields = advanced(&bucket, fields, advance, cycle * LENGTH);
            most = most.max(fields.left);
        }
        // A share of a full bucket and a cycle's refill among eight, one carried, and one
        // held-back cycle's floor.
        assert!(most <= 11 / 8 + 1 + 1, "{most}");
    }

    /// What the copy has left and what the cycle refills are counted together and rounded
    /// once: half a request left and 6.67 refilled, one request every 1.5 ms, is a share of
    /// 7 — not 0 and 6, which would refuse a client at exactly its rate (as `DataPlane`
    /// rounds them).
    #[test]
    fn a_share_rounds_what_is_left_and_the_refill_together() {
        let c = contract(2, 3_000_000, 1);
        let bucket = Rate::new(c);
        let advance = Advance {
            cycle: LENGTH,
            refill: c.refilled(LENGTH),
            refill_units: bucket.units(LENGTH),
            others: 0,
            record: 0,
        };
        // Charged three quarters of an interval before the cycle: half a request back.
        let start = charged_at(&bucket, 1, LENGTH - 750_000);
        let woken = advanced(&bucket, start, advance, LENGTH);
        assert_eq!(woken.left, 7);
    }

    /// `step` for a word last advanced to full cycle `last`, its record current, at `now`'s
    /// full cycle `current`.
    fn step_at(last: u64, current: u64) -> Step {
        step(
            last & CYCLE_MASK,
            record_of(last * LENGTH, LENGTH),
            current * LENGTH + LENGTH / 2,
            LENGTH,
        )
    }

    /// The same cycle, the next, a gap, and a clock behind the word's, told apart near and
    /// far from where the 16-bit number wraps; a gap of a multiple of its range is a gap.
    #[test]
    fn the_step_tells_same_next_gap_and_behind() {
        for last in [0, 5, CYCLE_MASK - 1, CYCLE_MASK, 1 << 20, (1 << 33) + 7] {
            assert_eq!(step_at(last, last), Step::Same, "{last}");
            assert_eq!(step_at(last, last + 1), Step::Next, "{last}");
            assert_eq!(step_at(last, last + 2), Step::Gap, "{last}");
            for wrapped in [1 << 16, (1 << 16) + 1, 3 << 16, (3 << 16) + 1, 1 << 30] {
                assert_eq!(
                    step_at(last, last + wrapped),
                    Step::Gap,
                    "{last} + {wrapped}"
                );
            }
            if last > 0 {
                assert_eq!(step_at(last, last - 1), Step::Same, "behind: {last}");
            }
        }
    }

    proptest! {
        /// What config refuses in the asynchronous mode as too large for a key's cycle is
        /// what does not fit a pooled entry, for every rate and cycle: config says the
        /// largest burst that fits in a sum of its own, and a burst at it, and around it,
        /// fits here exactly when it is no larger.
        #[test]
        fn config_refuses_what_does_not_fit(
            limit in 1u64..10_000_000,
            window in prop_oneof![
                Just(1_000_000_000u64),
                Just(60_000_000_000),
                Just(3_600_000_000_000),
                Just(86_400_000_000_000),
                1u64..u64::MAX,
            ],
            cycle_ms in 1u64..10_000,
            near in -3i64..=3,
            far in 1u64..1 << 42,
            at_most in any::<bool>(),
        ) {
            let n = |n| NonZeroU64::new(n).unwrap();
            let cycle = std::time::Duration::from_millis(cycle_ms);
            let most = edgerush_config::asynchronous_most_burst(n(limit), n(window), cycle);
            let burst = if at_most {
                most.saturating_add_signed(near).max(1)
            } else {
                far
            };
            let nanos = u64::try_from(cycle.as_nanos()).unwrap();
            prop_assert_eq!(
                fits(contract(limit, window, burst), nanos),
                burst <= most,
                "most {}", most
            );
        }

        /// With the record lagging its word by up to a quarter of the field's range, the step
        /// is the true one wherever the gap is short of it, and a gap past half the range
        /// is a gap whatever the 16-bit number says.
        #[test]
        fn the_step_is_true_with_a_lagging_record(
            last in 0u64..1 << 40,
            lag in 0u64..1 << 14,
            delta in -4i64..1 << 20,
        ) {
            let Some(current) = last.checked_add_signed(delta) else {
                return Ok(());
            };
            let record = record_of(last.saturating_sub(lag) * LENGTH, LENGTH);
            let got = step(last & CYCLE_MASK, record, current * LENGTH, LENGTH);
            let truth = match delta {
                ..=0 => Step::Same,
                1 => Step::Next,
                _ => Step::Gap,
            };
            if !((1 << 14) - 256..1 << 15).contains(&delta) {
                prop_assert_eq!(got, truth);
            } else {
                // Between: the number is exact, or the record says a gap; never behind.
                prop_assert_eq!(got, Step::Gap);
            }
        }

        /// Waking after a gap, however long, gives at most the share of the bucket refilled
        /// from the time gone by and one cycle's refill, and one carried; at least one; the
        /// count and the bucket as they were. Going quiet and waking gains nothing a cycle's
        /// share does not allow.
        #[test]
        fn waking_after_a_gap_is_bounded(
            limit in 1u64..10_000,
            burst in 1u64..10_000,
            others in 0u64..8,
            left in 0u64..=MOST_LEFT,
            shared: bool,
            set: bool,
            unreported in 0u64..=MOST_UNREPORTED,
            last in 0u64..1 << 30,
            gap in 2u64..1 << 20,
            charged in 0u64..10_000,
        ) {
            let c = contract(limit, 1_000_000_000, burst);
            let bucket = Rate::new(c);
            let start = last * LENGTH;
            let arrival = (0..charged.min(burst)).fold(bucket.units(start), |at, _| {
                Rate::charge(at, bucket.units(start), 1)
            });
            let fields = Fields {
                arrival, left, cycle: last & CYCLE_MASK, shared, closed: false, unreported,
                set,
            };
            let refill = c.refilled(LENGTH);
            let advance = Advance {
                cycle: LENGTH,
                refill,
                refill_units: bucket.units(LENGTH),
                others,
                record: record_of(start, LENGTH),
            };
            let now = (last + gap) * LENGTH;
            let woken = advanced(&bucket, fields, advance, now);
            let share = (bucket.remaining_within(arrival, bucket.units(now), bucket.units(LENGTH))
                / (others + 1))
                .max(1);
            prop_assert!(woken.left >= 1);
            prop_assert!(woken.left <= (share + 1).min(MOST_LEFT), "{} > {}", woken.left, share + 1);
            prop_assert_eq!(woken.cycle, (last + gap) & CYCLE_MASK);
            prop_assert_eq!(
                (woken.arrival, woken.unreported, woken.closed),
                (fields.arrival, fields.unreported, fields.closed)
            );
        }
    }
}
