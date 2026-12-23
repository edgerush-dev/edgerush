//! Every interleaving of local mode's limiter, under loom
//! (`RUSTFLAGS="--cfg loom" cargo test --release -p edgerush-ratelimit --lib loom`): workers
//! racing on a key's last room, requests under two limits, and the sweep closing a key a
//! request is using; each for a bucket and for a fixed window. A key replaced under new
//! numbers while a worker on the old ones charges it. And a rolling window's last
//! room, its slot taken off under an admission between its two writes, and its entries left
//! empty by the requests such a slot held up.

#![cfg(loom)]

use super::*;
use crate::service::FixedState;
use std::num::NonZeroU64;

const MS: u64 = 1_000_000;

/// Every interleaving of `body` with at most three preemptions: enough for the races
/// below, two threads and a handful of steps each, and done in seconds rather than hours.
fn model(body: impl Fn() + Sync + Send + 'static) {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(body);
}

/// `limit` a second, a bucket of `burst`.
fn contract(limit: u64, burst: u64) -> Contract {
    let n = |n| NonZeroU64::new(n).unwrap();
    Contract {
        limit: n(limit),
        window: n(1_000 * MS),
        burst: n(burst),
    }
}

/// `limit` in each second's window.
fn window(limit: u64) -> Window {
    Window {
        limit: NonZeroU64::new(limit).unwrap(),
        window: NonZeroU64::new(1_000 * MS).unwrap(),
    }
}

/// Decides, on a thread of its own with handles of its own, a request under `keys`.
fn request<L: core::marker::Copy + Into<Limit> + Send + 'static>(
    local: &Arc<Local<FixedState>>,
    keys: &'static [&'static [u8]],
    c: L,
    now: u64,
) -> loom::thread::JoinHandle<bool> {
    let local = Arc::clone(local);
    loom::thread::spawn(move || {
        let mut handles = Handles::new(FixedState::default());
        let keys: Vec<(&[u8], L)> = keys.iter().map(|key| (*key, c)).collect();
        local.decide(&mut handles, &keys, now) == Decision::Admit
    })
}

/// Two workers asking at once for a key's one request of room: exactly one gets it.
#[test]
fn loom_the_last_room_goes_to_one_of_two() {
    model(|| {
        let local = Arc::new(Local::new(FixedState::default()));
        let one = request(&local, &[b"k"], contract(1, 1), 0);
        let other = request(&local, &[b"k"], contract(1, 1), 0);
        let admitted = [one.join().unwrap(), other.join().unwrap()];
        assert_eq!(admitted.iter().filter(|a| **a).count(), 1, "{admitted:?}");
    });
}

/// Two workers asking at once for the one request of room of a key gone idle, its bucket
/// full again: exactly one gets it. Neither may take the key for idle from its last use
/// while the other's charge is already in its word.
#[test]
fn loom_an_idle_keys_one_room_goes_to_one_of_two() {
    model(|| {
        let local = Arc::new(Local::new(FixedState::default()));
        let c = contract(1, 1);
        let mut handles = Handles::new(FixedState::default());
        assert_eq!(local.decide(&mut handles, &[(b"k", c)], 0), Decision::Admit);
        let one = request(&local, &[b"k"], c, 2_000 * MS);
        let other = request(&local, &[b"k"], c, 2_000 * MS);
        let admitted = [one.join().unwrap(), other.join().unwrap()];
        assert_eq!(admitted.iter().filter(|a| **a).count(), 1, "{admitted:?}");
    });
}

/// Two requests under the same two limits, each with room for one, decided in opposite
/// orders: one admitted, or both, a request too many — never neither, which would refuse one
/// within its limits, as charging each limit in turn and giving back on a refusal could.
#[test]
fn loom_two_limits_racing_never_refuse_both() {
    model(|| {
        let local = Arc::new(Local::new(FixedState::default()));
        let one = request(&local, &[b"a", b"b"], contract(1, 1), 0);
        let other = request(&local, &[b"b", b"a"], contract(1, 1), 0);
        let admitted = [one.join().unwrap(), other.join().unwrap()];
        assert!(admitted.iter().any(|a| *a), "both refused");
    });
}

/// The sweep forgetting a full, quiet key while a worker that holds a handle to it decides
/// a request: the request is admitted, on the old key before it closed or on its
/// successor, and what the registry counts is what it holds — the old key freed at the next
/// look once the worker's handles have gone.
#[test]
fn loom_a_key_forgotten_under_a_request_admits_it() {
    model(|| {
        let local = Arc::new(Local::new(FixedState::default()));
        let c = contract(1, 1);
        let mut handles = Handles::new(FixedState::default());
        assert_eq!(local.decide(&mut handles, &[(b"k", c)], 0), Decision::Admit);
        let worker = {
            let local = Arc::clone(&local);
            loom::thread::spawn(move || {
                local.decide(&mut handles, &[(b"k", c)], 2_000 * MS) == Decision::Admit
            })
        };
        local.sweep(2_000 * MS, 500 * MS);
        assert!(worker.join().unwrap(), "refused though full");
        assert_eq!(local.evict(2_000 * MS), 0);
        let held = u64::try_from(local.key_count()).unwrap() * key_bytes(b"k", c.into());
        assert_eq!(local.holding(), local.tables() + held);
    });
}

/// A worker on a limit's old numbers charging while another, on its new ones, replaces the
/// key (#690): the charge is in the count carried over or on the replacement, never lost and
/// never twice — of the two asking for the one request of room left, exactly one gets it.
#[test]
fn loom_a_charge_racing_a_replacement_counts_once() {
    model(|| {
        let local = Arc::new(Local::new(FixedState::default()));
        let (old, new) = (contract(1, 2), contract(2, 2));
        let mut handles = Handles::new(FixedState::default());
        assert_eq!(
            local.decide(&mut handles, &[(b"k", old)], 0),
            Decision::Admit
        );
        let one = request(&local, &[b"k"], old, 0);
        let other = request(&local, &[b"k"], new, 0);
        let admitted = [one.join().unwrap(), other.join().unwrap()];
        assert_eq!(admitted.iter().filter(|a| **a).count(), 1, "{admitted:?}");
    });
}

/// A window's last room asked for by two workers at once: exactly one gets it.
#[test]
fn loom_a_windows_last_room_goes_to_one_of_two() {
    model(|| {
        let local = Arc::new(Local::new(FixedState::default()));
        let one = request(&local, &[b"k"], window(1), 0);
        let other = request(&local, &[b"k"], window(1), 0);
        let admitted = [one.join().unwrap(), other.join().unwrap()];
        assert_eq!(admitted.iter().filter(|a| **a).count(), 1, "{admitted:?}");
    });
}

/// The same for a window gone idle, a fresh one's room: neither worker may take the key for
/// idle from its last use while the other's charge is already in its word.
#[test]
fn loom_an_idle_windows_one_room_goes_to_one_of_two() {
    model(|| {
        let local = Arc::new(Local::new(FixedState::default()));
        let mut handles = Handles::new(FixedState::default());
        let w = window(1);
        assert_eq!(local.decide(&mut handles, &[(b"k", w)], 0), Decision::Admit);
        let one = request(&local, &[b"k"], w, 2_000 * MS);
        let other = request(&local, &[b"k"], w, 2_000 * MS);
        let admitted = [one.join().unwrap(), other.join().unwrap()];
        assert_eq!(admitted.iter().filter(|a| **a).count(), 1, "{admitted:?}");
    });
}

/// Two requests under the same two windows, decided in opposite orders: never both refused.
#[test]
fn loom_two_windows_racing_never_refuse_both() {
    model(|| {
        let local = Arc::new(Local::new(FixedState::default()));
        let one = request(&local, &[b"a", b"b"], window(1), 0);
        let other = request(&local, &[b"b", b"a"], window(1), 0);
        let admitted = [one.join().unwrap(), other.join().unwrap()];
        assert!(admitted.iter().any(|a| *a), "both refused");
    });
}

/// The sweep forgetting a window that counts none while a worker decides a request under
/// it: the request is admitted, and what the registry counts is what it holds — the old key
/// freed at the next look once the worker's handles have gone.
#[test]
fn loom_a_window_forgotten_under_a_request_admits_it() {
    model(|| {
        let local = Arc::new(Local::new(FixedState::default()));
        let w = window(1);
        let mut handles = Handles::new(FixedState::default());
        assert_eq!(local.decide(&mut handles, &[(b"k", w)], 0), Decision::Admit);
        let worker = {
            let local = Arc::clone(&local);
            loom::thread::spawn(move || {
                local.decide(&mut handles, &[(b"k", w)], 2_000 * MS) == Decision::Admit
            })
        };
        local.sweep(2_000 * MS, 500 * MS);
        assert!(worker.join().unwrap(), "refused though counting none");
        assert_eq!(local.evict(2_000 * MS), 0);
        let held = u64::try_from(local.key_count()).unwrap() * key_bytes(b"k", w.into());
        assert_eq!(local.holding(), local.tables() + held);
    });
}

/// One a window of two slots of a millisecond each.
fn rolling() -> Rolling {
    Rolling {
        limit: NonZeroU64::new(1).unwrap(),
        window: NonZeroU64::new(2 * MS).unwrap(),
        slots: NonZeroU64::new(2).unwrap(),
    }
}

/// What `local`'s key `k` under `r` counts at `now`: its word's total, and its slots'.
fn standing(local: &Local<FixedState>, r: Rolling, now: u64) -> (u64, u64) {
    let key = local.find_or_make(b"k", r.into(), now);
    let Held::Rolling(ring) = &key.terms.held else {
        panic!("a rolling key");
    };
    ring.standing(&key.state, now)
}

/// Two workers asking at once for a rolling window's one request of room: exactly one gets
/// it, the other's count taken back from its slot, so that the slots count what the total
/// does.
#[test]
fn loom_a_rolling_windows_last_room_goes_to_one_of_two() {
    model(|| {
        let local = Arc::new(Local::new(FixedState::default()));
        let one = request(&local, &[b"k"], rolling(), 0);
        let other = request(&local, &[b"k"], rolling(), 0);
        let admitted = [one.join().unwrap(), other.join().unwrap()];
        assert_eq!(admitted.iter().filter(|a| **a).count(), 1, "{admitted:?}");
        assert_eq!(standing(&local, rolling(), 0), (1, 1));
    });
}

/// A request a window after another, taking its slot off while that one is between its two
/// writes: the later is admitted, the slot it waits on having left — never refused for a
/// count the total holds and the slot does not, which charging the total first would leave.
#[test]
fn loom_a_slot_taken_off_under_an_admission_refuses_neither() {
    model(|| {
        let local = Arc::new(Local::new(FixedState::default()));
        let early = request(&local, &[b"k"], rolling(), 0);
        let late = request(&local, &[b"k"], rolling(), 2 * MS);
        assert!(late.join().unwrap(), "refused, its window empty");
        // Decided after the later one, the earlier one's clock is a window behind the key's
        // count: refused or not, its slots stay what the total says.
        early.join().unwrap();
        assert_eq!(standing(&local, rolling(), 2 * MS), (1, 1));
    });
}

/// Asserts that nothing is left of `r`'s entry 0 at lap 1, slot 2, once its window has gone:
/// 2,049 laps on, where an entry of 12-bit laps still tagged 1 would read as a later lap's, a
/// slot of the same entry admits `r`'s limit and no more.
fn assert_entry_counts_2049_laps_on(local: &Local<FixedState>, r: Rolling) {
    let mut handles = Handles::new(FixedState::default());
    let now = (1 + 2_049) * 2 * MS;
    let mut admits = || local.decide(&mut handles, &[(b"k", r)], now) == Decision::Admit;
    for _ in 0..r.limit.get() {
        assert!(admits(), "refused, its window empty");
    }
    assert!(!admits(), "admitted past its limit, uncharged");
}

/// A request more than a window after another, in another entry, moving the key on while the
/// earlier is yet to count itself: the earlier then counts itself in a slot nothing will
/// take off again, and takes itself back out, leaving its entry as empty as it found it.
#[test]
fn loom_a_count_taken_back_after_its_window_leaves_its_entry_empty() {
    model(|| {
        let local = Arc::new(Local::new(FixedState::default()));
        let early = request(&local, &[b"k"], rolling(), 2 * MS);
        let late = request(&local, &[b"k"], rolling(), 5 * MS);
        assert!(late.join().unwrap(), "refused, its window empty");
        early.join().unwrap();
        assert_entry_counts_2049_laps_on(&local, rolling());
    });
}

/// The same with a request already counted in the slot, the earlier one adding itself as the
/// later one empties it: the slot is emptied whichever comes first.
#[test]
fn loom_a_slot_is_emptied_under_a_request_counting_in_it() {
    model(|| {
        let local = Arc::new(Local::new(FixedState::default()));
        let two = Rolling {
            limit: NonZeroU64::new(2).unwrap(),
            ..rolling()
        };
        let mut handles = Handles::new(FixedState::default());
        assert_eq!(
            local.decide(&mut handles, &[(b"k", two)], 2 * MS),
            Decision::Admit
        );
        let early = request(&local, &[b"k"], two, 2 * MS);
        let late = request(&local, &[b"k"], two, 5 * MS);
        assert!(late.join().unwrap(), "refused, its window empty");
        early.join().unwrap();
        assert_entry_counts_2049_laps_on(&local, two);
    });
}
