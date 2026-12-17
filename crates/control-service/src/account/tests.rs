use super::*;
use proptest::prelude::*;

/// Under its limit an account ends nothing, and counts what each stream says it holds.
#[test]
fn under_its_limit_nothing_is_ended() {
    let mut account = Account::new(100);
    let (a, b) = (account.open(), account.open());
    assert_eq!(account.set(a, 60, 1), []);
    assert_eq!(account.set(b, 40, 2), []);
    assert_eq!(account.held(), 100);
    assert_eq!(account.set(a, 10, 3), []);
    assert_eq!(account.held(), 50);
}

/// Past its limit the stream that has held longest is ended, not the largest and not the
/// newcomer, and what it held is held no more.
#[test]
fn past_its_limit_the_longest_held_is_ended() {
    let mut account = Account::new(100);
    let (old, large, new) = (account.open(), account.open(), account.open());
    assert_eq!(account.set(old, 10, 1), []);
    assert_eq!(account.set(large, 80, 2), []);
    assert_eq!(account.set(new, 20, 3), [old]);
    assert_eq!(account.held(), 100);
    assert!(account.is_ended(old));
    assert!(!account.is_ended(large) && !account.is_ended(new));
}

/// As many are ended as it takes, the longest held first; the one that asked may be among
/// them, if none has held longer.
#[test]
fn as_many_are_ended_as_it_takes_the_longest_held_first() {
    let mut account = Account::new(100);
    let (a, b, c) = (account.open(), account.open(), account.open());
    assert_eq!(account.set(a, 30, 1), []);
    assert_eq!(account.set(b, 30, 2), []);
    assert_eq!(account.set(c, 90, 3), [a, b]);
    assert_eq!(account.held(), 90);
    let alone = account.open();
    assert_eq!(account.set(alone, 200, 4), [c, alone]);
    assert_eq!(account.held(), 0);
}

/// A stream ended holds nothing from then, whatever it says, until it is closed.
#[test]
fn a_stream_ended_holds_nothing_whatever_it_says() {
    let mut account = Account::new(10);
    let (a, b) = (account.open(), account.open());
    assert_eq!(account.set(a, 8, 1), []);
    assert_eq!(account.set(b, 8, 2), [a]);
    assert_eq!(account.set(a, 9, 3), []);
    assert_eq!(account.held(), 8);
    account.close(a);
    assert!(!account.is_ended(a));
}

/// A stream is held since it last went from nothing to something: one whose message came
/// whole starts anew with its next, and is not the longest held for its earlier ones.
#[test]
fn a_stream_that_held_nothing_meanwhile_starts_anew() {
    let mut account = Account::new(100);
    let (busy, stalled, new) = (account.open(), account.open(), account.open());
    assert_eq!(account.set(busy, 40, 1), []);
    assert_eq!(account.set(stalled, 40, 2), []);
    // Its message whole and handed on; its next begins later than the stalled one did.
    assert_eq!(account.set(busy, 0, 3), []);
    assert_eq!(account.set(busy, 40, 4), []);
    assert_eq!(account.set(new, 40, 5), [stalled]);
    // Growing does not make a hold younger.
    let mut account = Account::new(100);
    let (first, second) = (account.open(), account.open());
    assert_eq!(account.set(first, 10, 1), []);
    assert_eq!(account.set(second, 10, 2), []);
    assert_eq!(account.set(first, 50, 3), []);
    assert_eq!(account.set(second, 60, 4), [first]);
}

/// A stream closed holds nothing, and makes room.
#[test]
fn a_stream_closed_holds_nothing() {
    let mut account = Account::new(100);
    let (a, b) = (account.open(), account.open());
    assert_eq!(account.set(a, 70, 1), []);
    account.close(a);
    assert_eq!(account.held(), 0);
    assert_eq!(account.set(b, 100, 2), []);
}

/// What a stream does in the property below.
#[derive(Debug, Clone)]
enum Step {
    Set(usize, u64),
    Close(usize),
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    let step = prop_oneof![
        4 => (0_usize..6, 0_u64..60).prop_map(|(stream, bytes)| Step::Set(stream, bytes)),
        1 => (0_usize..6).prop_map(Step::Close),
    ];
    proptest::collection::vec(step, 0..80)
}

proptest! {
    /// Whatever streams hold and let go of, in whatever order: never more is held than the
    /// limit; what is held is what the streams not ended say; nothing is ended while the
    /// account is within its limit; and each one ended was, as it was picked, the one held
    /// longest of those holding.
    #[test]
    fn never_more_is_held_than_the_limit_and_the_one_ended_is_the_longest_held(
        limit in 0_u64..150,
        steps in steps(),
    ) {
        let mut account = Account::new(limit);
        let holds: Vec<Hold> = (0..6).map(|_| account.open()).collect();
        // What each stream holds and since when, kept naively; `None` once ended.
        let mut model: Vec<Option<(u64, u64)>> = vec![Some((0, 0)); 6];
        for (now, step) in (1_u64..).zip(steps) {
            match step {
                Step::Set(stream, bytes) => {
                    if let Some((held, since)) = &mut model[stream] {
                        if *held == 0 && bytes > 0 {
                            *since = now;
                        }
                        *held = bytes;
                    }
                    let total = |model: &[Option<(u64, u64)>]| -> u64 {
                        model.iter().flatten().map(|&(held, _)| held).sum()
                    };
                    let ended = account.set(holds[stream], bytes, now);
                    prop_assert_eq!(ended.is_empty(), total(&model) <= limit);
                    for one in ended {
                        // Still past the limit as it was picked, and the longest held.
                        prop_assert!(total(&model) > limit);
                        let longest = model
                            .iter()
                            .enumerate()
                            .filter_map(|(at, held)| held.filter(|&(held, _)| held > 0).map(|(_, since)| (since, at)))
                            .min()
                            .map(|(_, at)| holds[at]);
                        prop_assert_eq!(Some(one), longest);
                        let at = holds.iter().position(|&hold| hold == one).unwrap();
                        model[at] = None;
                    }
                }
                Step::Close(stream) => {
                    account.close(holds[stream]);
                    // Closed, its place is as new: a test's stand-in for a stream after it.
                    model[stream] = Some((0, 0));
                }
            }
            let held: u64 = model.iter().flatten().map(|&(held, _)| held).sum();
            prop_assert_eq!(account.held(), held);
            prop_assert!(account.held() <= limit);
            for (at, &hold) in holds.iter().enumerate() {
                prop_assert_eq!(account.is_ended(hold), model[at].is_none());
            }
        }
    }
}
