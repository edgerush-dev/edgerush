//! A key met under other numbers than its entry's (#690): its entry replaced by one carrying
//! over its copy's count used and the hits it has still to report, its queued reports sent
//! under the new numbers, and answers the owner gave under the old ones left untaken.

use super::testing::{Owner, Pods};
use super::*;
use crate::service::{Contract, FixedState};
use std::num::NonZeroU64;

/// 160 ns a unit, 65,536 an interval: an interval of a whole number of units.
const INTERVAL: u64 = 65_536 * 160;
const CYCLE: u64 = 10_000_000;

/// `limit` a window of `limit` intervals, a bucket of `burst`: one every 10.49 ms.
fn contract(limit: u64, burst: u64) -> Contract {
    let n = |n| NonZeroU64::new(n).unwrap();
    Contract {
        limit: n(limit),
        window: n(limit * INTERVAL),
        burst: n(burst),
    }
}

/// The same at half the rate: one every two intervals.
fn halved(limit: u64, burst: u64) -> Contract {
    Contract {
        window: NonZeroU64::new(2 * limit * INTERVAL).unwrap(),
        ..contract(limit, burst)
    }
}

fn participant() -> Participant<FixedState, Pods> {
    Participant::new(7, CYCLE, Pods::one(), FixedState::default()).unwrap()
}

/// Requests under `c` admitted one after another at `now`, `key` alone, until one is
/// refused.
fn admitted(participant: &mut Participant<FixedState, Pods>, c: Contract, now: u64) -> u64 {
    let mut admitted = 0;
    while participant.decide_all(&[(b"k", c)], now) == Decision::Admit {
        admitted += 1;
        assert!(admitted <= 100, "no bound");
    }
    admitted
}

/// Every exchange the participant has to send, answered by `pod` at `now` and taken.
fn exchange(participant: &mut Participant<FixedState, Pods>, pod: &mut Owner, now: u64) {
    for (_, exchange, batch) in participant.take_exchanges() {
        let answers = pod.on_batch(batch, now);
        participant.on_answers_to(exchange, answers, now);
    }
}

/// A copy run empty, its rate halved, hands out nothing at once: its next request comes two
/// intervals later, not one — up to the slack early ([`crate::SLACK`]). The hits it had not
/// reported reach the owner after it is replaced, under the new numbers: none lost.
#[test]
fn a_lowered_rate_hands_out_nothing() {
    let mut participant = participant();
    let mut pod = Owner::new(0, CYCLE);
    assert_eq!(admitted(&mut participant, contract(100, 10), 0), 10);
    let lowered = halved(100, 10);
    assert_eq!(admitted(&mut participant, lowered, 0), 0);
    assert_eq!(
        admitted(&mut participant, lowered, 2 * INTERVAL - 2 * crate::SLACK),
        0
    );
    assert_eq!(admitted(&mut participant, lowered, 2 * INTERVAL), 1);
    participant.on_cycle(3 * CYCLE);
    exchange(&mut participant, &mut pod, 3 * CYCLE);
    assert_eq!(pod.counted(b"k"), Some(11), "every admission reported once");
}

/// Reports queued before the key was replaced and sent after go under its new numbers: the
/// owner converts the key to them, rather than back to the old.
#[test]
fn reports_queued_before_a_replacement_go_under_the_new_numbers() {
    let mut participant = participant();
    assert_eq!(admitted(&mut participant, contract(100, 10), 0), 10);
    participant.on_cycle(0);
    let raised = contract(100, 20);
    assert_eq!(admitted(&mut participant, raised, 0), 10);
    let sent: Vec<Contract> = participant
        .take_exchanges()
        .into_iter()
        .flat_map(|(_, _, batch)| batch.entries)
        .map(|entry| entry.contract)
        .collect();
    assert!(!sent.is_empty(), "a report sent");
    assert!(sent.iter().all(|c| *c == raised), "{sent:?}");
}

/// An answer to an exchange started before the key was replaced is how far from full the
/// owner held it under the old numbers: taken under the new, half the rate, it would read
/// ten used as five. The copy carries on from what it carried over until an
/// answer under the new numbers comes, which is taken; acknowledgements are taken either
/// way.
#[test]
fn an_answer_under_the_old_numbers_is_not_taken() {
    let fence = Fence::at(5);
    assert!(fence.holds_back(5) && fence.holds_back(1) && !fence.holds_back(6));
    assert!(!Fence::at(0).holds_back(0), "none set");
    assert!(Fence::at(1 << 48).holds_back(3) == Fence::at(0).holds_back(3));

    let mut participant = participant();
    let mut pod = Owner::new(0, CYCLE);
    assert_eq!(admitted(&mut participant, contract(100, 10), 0), 10);
    // Ten reported under the old numbers, answered after the replacement.
    participant.on_cycle(0);
    let old: Vec<(u64, Batch)> = participant
        .take_exchanges()
        .into_iter()
        .map(|(_, exchange, batch)| (exchange, batch))
        .collect();
    assert_eq!(old.len(), 1);
    let lowered = halved(100, 20);
    assert_eq!(
        admitted(&mut participant, lowered, 0),
        10,
        "twenty less ten used"
    );
    for (exchange, batch) in old {
        let answers = pod.on_batch(batch, 0);
        participant.on_answers_to(exchange, answers, 0);
    }
    assert_eq!(admitted(&mut participant, lowered, 0), 0, "still all used");
    // The next exchange's answer, under the new numbers, is taken: the owner holds all
    // twenty, ten of them converted.
    participant.on_cycle(0);
    exchange(&mut participant, &mut pod, 0);
    assert_eq!(pod.counted(b"k"), Some(20));
    assert_eq!(admitted(&mut participant, lowered, 0), 0);
    assert_eq!(admitted(&mut participant, lowered, 2 * INTERVAL), 1);
}
