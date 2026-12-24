//! Tests of the pooled participant: against `DataPlane` as the semantic reference for one
//! participant, the races between workers, and between workers and the transport. Not
//! under loom, whose atomics work only inside its model (`loom_tests`).

#![cfg(not(loom))]

use super::reference::{self, Answer, Answers, DataPlane, View};
use super::testing::{Owner, Pods};
use super::*;
use crate::service::{
    CUT_OFF_CYCLES, ENTRY_BYTES, FixedState, Keyed, MOST_UNACKNOWLEDGED, PIECE_BYTES, PodId,
    longest,
};
use proptest::prelude::*;
use std::collections::{HashSet, VecDeque};
use std::num::NonZeroU64;

const MS: u64 = 1_000_000;
/// An interval of a whole number of units: 160 ns a unit, 65,536 an interval.
const INTERVAL: u64 = 65_536 * 160;
/// The protocol's cycle, a whole number of units too.
const CYCLE: u64 = 10 * MS;

/// `limit` a window of `limit` intervals, a bucket of `burst`: one every 10.49 ms.
fn contract(limit: u64, burst: u64) -> Contract {
    let n = |n| NonZeroU64::new(n).unwrap();
    Contract {
        limit: n(limit),
        window: n(limit * INTERVAL),
        burst: n(burst),
    }
}

/// The reference's one pod, owning every key: `DataPlane` routes by today's view.
fn view() -> View {
    View {
        epoch: 1,
        pods: vec![0],
    }
}

fn participant() -> Participant<FixedState, Pods> {
    Participant::new(7, CYCLE, Pods::one(), FixedState::default()).unwrap()
}

/// What a key kept of `key` takes beside the tables: its entry and its block.
fn kept_bytes(key: &[u8]) -> u64 {
    Participant::<FixedState, Pods>::key_bytes(key)
}

/// What the tables of `participant` and of `workers`, all those made on it, take, a walk over
/// every one: as it counts them, which this holds it to.
#[track_caller]
fn tables(participant: &Participant<FixedState, Pods>, workers: &[Handles<FixedState>]) -> u64 {
    let registry = participant.registry();
    let shards = registry
        .shards
        .iter()
        .map(|shard| shard.read().unwrap().allocation_size());
    let handles = workers.iter().flat_map(|worker| &worker.parts);
    let keys = participant.keys.shards().iter();
    let walked: u64 = shards
        .chain(handles.map(HashTable::allocation_size))
        .chain(keys.map(HashTable::allocation_size))
        .map(table)
        .sum::<u64>()
        + participant.polls_after.bytes();
    assert_eq!(participant.tables(), walked, "counted as they are");
    walked
}

/// What its keys' lists of unacknowledged reports take, a walk over every key.
fn lists(participant: &Participant<FixedState, Pods>) -> u64 {
    let keys = participant.keys.sampled(1);
    keys.map(|tracked| tracked.unacknowledged.bytes()).sum()
}

/// The participant and its pod, a worker's handles to the entries it was given, and the
/// pod's answers not yet delivered: each with its exchange and its place among the answers
/// the pod gave.
struct Pooled {
    participant: Participant<FixedState, Pods>,
    pod: Owner,
    handles: HashMap<Box<[u8]>, Arc<Entry>>,
    pending: Vec<(u64, u64, Answers)>,
    /// The answers the pod has given.
    given: u64,
    /// The place of the latest answer whose buckets the participant took.
    taken: u64,
}

impl Pooled {
    /// Its pod's answers unnumbered, each taken as it comes, as `DataPlane` takes them.
    fn new() -> Self {
        Self {
            participant: participant(),
            pod: Owner::new(0, CYCLE),
            handles: HashMap::new(),
            pending: Vec::new(),
            given: 0,
            taken: 0,
        }
    }

    /// `batch` answered by the pod: the answers and their place among those it gave.
    fn answer(&mut self, batch: Batch, now: u64) -> (u64, Answers) {
        self.given += 1;
        (self.given, self.pod.on_batch(in_order(batch), now))
    }

    /// The pod's `place`th answers, to `exchange`, reach the participant. Numbered, no
    /// answer's buckets are taken over a later one's: a copy never goes back to an older
    /// bucket.
    fn take(&mut self, exchange: u64, place: u64, answers: Answers, now: u64) {
        let late = self.participant.late_answers();
        let numbered = answers.life != 0;
        self.participant.on_answers_to(exchange, answers, now);
        if numbered && self.participant.late_answers() == late {
            assert!(
                place > self.taken,
                "answer {place} taken after answer {}",
                self.taken
            );
            self.taken = place;
        }
    }

    /// Its pod numbering its answers, and its participant visiting only the keys that need
    /// it if `scheduled`, its workers' signals handed to it as they decide.
    fn numbered(scheduled: bool) -> Self {
        let mut pooled = Self::new();
        pooled.pod.set_life(1);
        pooled.participant.set_scheduled(scheduled);
        pooled
    }

    /// What it has to send, lost: the participant gives the exchange up after its timeout.
    fn lose(&mut self) {
        let _lost = self.participant.take_exchanges();
    }

    /// What it has to send, answered by the pod and held back.
    fn send(&mut self, now: u64) {
        for (_, exchange, batch) in self.participant.take_exchanges() {
            let (place, answers) = self.answer(batch, now);
            self.pending.push((exchange, place, answers));
        }
    }

    /// The `at`th answer held back (counting round), delivered, and kept to deliver again
    /// if `twice`.
    fn deliver(&mut self, at: usize, twice: bool, now: u64) {
        if self.pending.is_empty() {
            return;
        }
        let at = at % self.pending.len();
        let (exchange, place, answers) = if twice {
            self.pending[at].clone()
        } else {
            self.pending.remove(at)
        };
        self.take(exchange, place, answers, now);
    }

    /// A worker's decision: from its handles if it holds them all and they decide it;
    /// otherwise asked of the participant, whose entries it then holds.
    fn decide(&mut self, keys: &[(&[u8], Contract)], now: u64) -> Decision {
        let held: Option<Vec<Arc<Entry>>> = keys
            .iter()
            .map(|(key, contract)| {
                self.handles
                    .get(*key)
                    .filter(|entry| entry.contract() == *contract)
                    .cloned()
            })
            .collect();
        if let Some(held) = held {
            let entries: Vec<&Entry> = held.iter().map(|entry| &**entry).collect();
            let outcome = decide(&entries, now);
            let signalled = held
                .iter()
                .enumerate()
                .filter(|(at, _)| outcome.signal & (1 << at) != 0)
                .map(|(_, entry)| Arc::clone(entry));
            self.participant.on_signals(signalled);
            match outcome.local {
                Local::Admit => return Decision::Admit,
                Local::Refuse => return Decision::Refuse,
                Local::Ask => {}
            }
        }
        let decision = self.participant.decide_all(keys, now);
        for entry in self.participant.entries(keys) {
            self.handles.insert(entry.key().into(), entry);
        }
        decision
    }

    fn exchange(&mut self, now: u64) {
        for _ in 0..10 {
            let outgoing = self.participant.take_exchanges();
            if outgoing.is_empty() {
                break;
            }
            for (_, exchange, batch) in outgoing {
                let (place, answers) = self.answer(batch, now);
                self.take(exchange, place, answers, now);
            }
        }
    }
}

/// `batch` as the pod is given it, its reports numbered as the wire takes them: from 1, and
/// seeing only earlier reports applied, whatever was resent, answered late or answered
/// twice before it.
fn in_order(batch: Batch) -> Batch {
    for entry in &batch.entries {
        if let Report::Hits { sequence, seen, .. } = entry.report {
            assert!(seen < sequence, "report {sequence} seeing {seen} applied");
        }
    }
    batch
}

/// The reference: one `DataPlane`, its pod, and the answers not yet delivered.
struct Reference {
    plane: DataPlane,
    pod: Owner,
    pending: Vec<Answers>,
}

impl Reference {
    fn new() -> Self {
        Self {
            plane: DataPlane::new(7, CYCLE, view()),
            pod: Owner::new(0, CYCLE),
            pending: Vec::new(),
        }
    }

    fn send(&mut self, now: u64) {
        for (_, batch) in self.plane.take_outgoing() {
            self.pending.push(self.pod.on_batch(in_order(batch), now));
        }
    }

    fn deliver(&mut self, at: usize, twice: bool, now: u64) {
        if self.pending.is_empty() {
            return;
        }
        let at = at % self.pending.len();
        let answers = if twice {
            self.pending[at].clone()
        } else {
            self.pending.remove(at)
        };
        self.plane.on_answers(answers, now);
    }

    fn exchange(&mut self, now: u64) {
        for _ in 0..10 {
            let outgoing = self.plane.take_outgoing();
            if outgoing.is_empty() {
                break;
            }
            for (_, batch) in outgoing {
                let answers = self.pod.on_batch(in_order(batch), now);
                self.plane.on_answers(answers, now);
            }
        }
    }
}

/// What happens next in a schedule: a request under one key, the cycle, or the messages
/// carried both ways.
#[derive(Clone, Debug)]
enum Event {
    Request(usize),
    /// A request under two limits, both keys charged or neither.
    Pair(usize, usize),
    Cycle,
    Exchange,
    /// What is to be sent, answered by the pod and held back.
    Send,
    /// An answer held back delivered — any of them, so late and out of order — and, if
    /// so, kept to come again.
    Deliver(usize, bool),
    /// What is to be sent, lost on its way: the pod never sees it. Only where the
    /// accounting is checked ([`event_or_loss`]), not in the comparison.
    Lose,
}

fn event() -> impl Strategy<Value = Event> {
    prop_oneof![
        6 => (0usize..3).prop_map(Event::Request),
        2 => (0usize..3, 1usize..3).prop_map(|(a, b)| Event::Pair(a, (a + b) % 3)),
        1 => Just(Event::Cycle),
        2 => Just(Event::Exchange),
        1 => Just(Event::Send),
        2 => (0usize..8, prop::bool::weighted(0.1)).prop_map(|(at, twice)| Event::Deliver(at, twice)),
    ]
}

/// As [`event`], and now and then what is to be sent lost.
fn event_or_loss() -> impl Strategy<Value = Event> {
    prop_oneof![14 => event(), 1 => Just(Event::Lose)]
}

proptest! {
    // 2,048 schedules unless PROPTEST_CASES says more, for a longer run.
    #![proptest_config(ProptestConfig::with_cases(
        std::env::var("PROPTEST_CASES").ok().and_then(|n| n.parse().ok()).unwrap_or(2_048)
    ))]

    /// One participant decides every request — under one limit or two, all or none — as one
    /// `DataPlane` does, the cycle and the answers — late, out of order, twice — included:
    /// the per-key state moved into shared words changes no decision. Requests come a unit
    /// apart or more, cycles on their boundary.
    #[test]
    fn a_participant_decides_as_a_data_plane(
        events in prop::collection::vec((event(), 0u64..4), 1..300),
    ) {
        let keys: [(&[u8], Contract); 3] = [
            (b"a", contract(100, 10)),
            (b"b", contract(10, 3)),
            (b"c", contract(1_000, 50)),
        ];
        let mut comparison = Comparison::new(keys);
        let mut now = 0;
        let mut next_cycle = CYCLE;
        for (at, (event, step)) in events.into_iter().enumerate() {
            now += step * 40_000 * 25;
            while now >= next_cycle {
                comparison.cycle(next_cycle);
                next_cycle += CYCLE;
            }
            comparison.event(at, &event, now)?;
        }
        for (key, _) in keys {
            prop_assert_eq!(comparison.pooled.pod.counted(key), comparison.reference.pod.counted(key));
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(
        std::env::var("PROPTEST_CASES").ok().and_then(|n| n.parse().ok()).unwrap_or(2_048)
    ))]

    /// No admission goes uncounted unless forgiven, and no answer's buckets are taken over
    /// a later answer's ([`Pooled::take`]), whether the participant visits every
    /// key each cycle or only those that need it, one exchange in flight or more:
    /// over a schedule of requests, cycles and answers — late, out
    /// of order, twice — and batches lost, sent again, and then everything delivered and
    /// settled, each key's count at its owner is what was admitted under it. Now
    /// and then the next cycle runs with no room for any key, evicting every key, its hits
    /// not yet applied forgiven, to be made again by its next request: its reports then
    /// number on past those of its earlier life, which the pod, never forgetting the key,
    /// still holds. Then no key is counted past what was admitted, and what went uncounted
    /// is within what was forgiven: a report forgiven may still be applied. All along, what
    /// it counts its lists of unacknowledged reports as taking is what a walk over the keys
    /// finds, and nothing once every report is applied.
    #[test]
    fn no_admission_goes_uncounted_scheduled_or_not(
        events in prop::collection::vec((event_or_loss(), 0u64..4, prop::bool::weighted(0.1)), 1..300),
        one_in_flight: bool,
    ) {
        let keys: [(&[u8], Contract); 3] = [
            (b"a", contract(100, 80)),
            (b"b", contract(10, 70)),
            (b"c", contract(1_000, 100)),
        ];
        for scheduled in [false, true] {
            let mut pooled = Pooled::numbered(scheduled);
            pooled.participant.set_one_in_flight(one_in_flight);
            let mut admitted = [0u64; 3];
            let mut now = 0;
            let mut next_cycle = CYCLE;
            let mut evicting = false;
            for (n, (event, step, evict)) in events.iter().enumerate() {
                // Now and then, as a count gone wrong stays wrong.
                if n % 16 == 15 {
                    prop_assert_eq!(pooled.participant.spare.held, lists(&pooled.participant));
                }
                now += step * 40_000 * 25;
                if *evict {
                    pooled.participant.set_capacity(1);
                    evicting = true;
                }
                while now >= next_cycle {
                    pooled.participant.on_cycle(next_cycle);
                    next_cycle += CYCLE;
                    if evicting {
                        pooled.participant.set_capacity(u64::MAX);
                        evicting = false;
                    }
                }
                let places = match event {
                    Event::Request(key) => vec![*key],
                    Event::Pair(first, second) => vec![*first, *second],
                    Event::Cycle => continue,
                    Event::Exchange => {
                        pooled.exchange(now);
                        continue;
                    }
                    Event::Send => {
                        pooled.send(now);
                        continue;
                    }
                    Event::Deliver(index, twice) => {
                        pooled.deliver(*index, *twice, now);
                        continue;
                    }
                    Event::Lose => {
                        pooled.lose();
                        continue;
                    }
                };
                let request: Vec<(&[u8], Contract)> =
                    places.iter().map(|place| keys[*place]).collect();
                if pooled.decide(&request, now) == Decision::Admit {
                    for place in &places {
                        admitted[*place] += 1;
                    }
                }
            }
            for _ in 0..50 {
                now = next_cycle;
                pooled.participant.on_cycle(now);
                next_cycle += CYCLE;
                while !pooled.pending.is_empty() {
                    pooled.deliver(0, false, now);
                }
                pooled.exchange(now);
            }
            prop_assert_eq!(pooled.participant.spare.held, 0, "every report applied");
            let mut uncounted = 0;
            for (place, (key, _)) in keys.iter().enumerate() {
                let counted = pooled.pod.counted(key).unwrap_or(0);
                prop_assert!(
                    counted <= admitted[place],
                    "scheduled {}, key {}: {} counted of {}",
                    scheduled,
                    place,
                    counted,
                    admitted[place]
                );
                uncounted += admitted[place] - counted;
            }
            let forgiven = pooled.participant.forgiven();
            prop_assert!(
                uncounted <= forgiven,
                "scheduled {}: {} uncounted, {} forgiven",
                scheduled,
                uncounted,
                forgiven
            );
        }
    }
}

/// Pooled against the reference over one schedule.
struct Comparison {
    keys: [(&'static [u8], Contract); 3],
    pooled: Pooled,
    reference: Reference,
}

impl Comparison {
    fn new(keys: [(&'static [u8], Contract); 3]) -> Self {
        Self {
            keys,
            pooled: Pooled::new(),
            reference: Reference::new(),
        }
    }

    fn cycle(&mut self, now: u64) {
        self.pooled.participant.on_cycle(now);
        self.reference.plane.on_cycle(now);
    }

    /// A request under the keys at `places`, decided alike.
    fn request(&mut self, at: usize, places: &[usize], now: u64) -> Result<(), TestCaseError> {
        let request: Vec<(&[u8], Contract)> =
            places.iter().map(|place| self.keys[*place]).collect();
        let got = self.pooled.decide(&request, now);
        let want = self.reference.plane.decide_all(&request, now);
        prop_assert_eq!(
            discriminant(got),
            discriminant(want),
            "event {} at {}: {:?} against {:?}",
            at,
            now,
            got,
            want
        );
        Ok(())
    }

    fn event(&mut self, at: usize, event: &Event, now: u64) -> Result<(), TestCaseError> {
        match event {
            Event::Request(key) => self.request(at, &[*key], now)?,
            Event::Pair(first, second) => self.request(at, &[*first, *second], now)?,
            Event::Cycle => {}
            Event::Exchange => {
                self.pooled.exchange(now);
                self.reference.exchange(now);
            }
            Event::Send => {
                self.pooled.send(now);
                self.reference.send(now);
                prop_assert_eq!(
                    self.pooled.pending.len(),
                    self.reference.pending.len(),
                    "event {}: batches",
                    at
                );
            }
            Event::Deliver(index, twice) => {
                self.pooled.deliver(*index, *twice, now);
                self.reference.deliver(*index, *twice, now);
            }
            Event::Lose => unreachable!("not generated for the comparison"),
        }
        Ok(())
    }
}

/// Which decision: pooled's and the reference's compared.
fn discriminant(decision: impl Into<Kind>) -> Kind {
    decision.into()
}

#[derive(Debug, PartialEq, Eq)]
enum Kind {
    Admit,
    Refuse,
}

impl From<Decision> for Kind {
    fn from(decision: Decision) -> Self {
        match decision {
            Decision::Admit => Self::Admit,
            Decision::Refuse => Self::Refuse,
        }
    }
}

impl From<reference::Decision> for Kind {
    fn from(decision: reference::Decision) -> Self {
        match decision {
            reference::Decision::Admit => Self::Admit,
            reference::Decision::Refuse => Self::Refuse,
        }
    }
}

/// Room for `burst` at once and nothing more: many threads taking at once, started
/// together, get the bucket exactly, the final token to one of them, each counted once.
#[test]
fn threads_racing_for_the_last_tokens_admit_the_bucket_exactly() {
    let entry = Entry::new(b"k"[..].into(), contract(1, 16_000), CYCLE, 0);
    let start = std::sync::Barrier::new(8);
    let admitted: u64 = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    (0..40_000)
                        .filter(|_| decide(&[&entry], 0).local == Local::Admit)
                        .count() as u64
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .sum()
    });
    assert_eq!(admitted, 16_000);
    assert_eq!(entry.snapshot().unreported, 16_000);
}

/// A cycle's allowance is spent once however many threads spend it, and the cycle advances
/// once however many meet it: a share of 50 a cycle, eight threads, three cycles.
#[test]
fn threads_spend_a_cycles_allowance_once_and_advance_it_once() {
    // A bucket deep enough that only the allowance bounds: the share is what the copy has
    // left plus the refill, among `others + 1`, and `others` is set so that it is 50.
    let entry = Entry::new(b"k"[..].into(), contract(1_000, 2_000), CYCLE, 0);
    entry.others.store(39, Ordering::Release);
    for cycle in 1..=3u64 {
        let now = cycle * CYCLE;
        let admitted: u64 = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        (0..100)
                            .filter(|_| decide(&[&entry], now).local == Local::Admit)
                            .count() as u64
                    })
                })
                .collect();
            threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .sum()
        });
        let fields = entry.snapshot();
        assert_eq!(fields.left, 0, "cycle {cycle}: spent");
        assert_eq!(fields.cycle, word::cycle_of(now, CYCLE));
        // What one advance allows, as the word worked it out: the first a full share, the
        // second its share of the refill, alternating while others admit.
        assert!((1..=60).contains(&admitted), "cycle {cycle}: {admitted}");
    }
}

/// The transport draining while workers admit loses no admission and counts none twice:
/// what it sent and what is left add up to what the workers admitted.
#[test]
fn reports_racing_admissions_count_each_once() {
    let mut participant = participant();
    let key: &[u8] = b"k";
    let contract = contract(1_000_000, 1_000_000);
    participant.ensure(key, contract, 0);
    let entry = participant.entries(&[(key, contract)]).remove(0);
    let done = std::sync::atomic::AtomicUsize::new(0);
    let (admitted, sent) = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let entry = Arc::clone(&entry);
                let done = &done;
                scope.spawn(move || {
                    let mut admitted = 0u64;
                    while admitted < 20_000 {
                        match entry.take(1).0 {
                            Taken::Done => admitted += 1,
                            // Time standing still, the bucket runs out: done.
                            Taken::Refused | Taken::Closed => break,
                        }
                    }
                    done.fetch_add(1, Ordering::Relaxed);
                    admitted
                })
            })
            .collect();
        let mut sent = 0u64;
        while done.load(Ordering::Relaxed) < 4 {
            participant.on_cycle(1);
            for (_, batch) in participant.take_outgoing() {
                for batch_entry in batch.entries {
                    if let Report::Hits { count, .. } = batch_entry.report {
                        sent += count;
                    }
                }
            }
        }
        let admitted: u64 = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .sum();
        (admitted, sent)
    });
    let tracked = participant.keys.get(key).unwrap();
    assert_eq!(
        sent + entry.snapshot().unreported + tracked.unsent,
        admitted
    );
}

/// A count at its most, which the transport never lets a key reach, stops there: a request
/// more is admitted, its hit not counted, rather than wrap the count to nothing.
#[test]
fn a_count_at_its_most_stops_rather_than_wraps() {
    let entry = Entry::new(b"k"[..].into(), contract(100, 100), CYCLE, 0);
    let fields = Fields {
        unreported: word::MOST_UNREPORTED,
        ..entry.snapshot()
    };
    entry.word.store(fields.pack(), Ordering::Release);
    assert_eq!(decide(&[&entry], 0).local, Local::Admit);
    assert_eq!(entry.snapshot().unreported, word::MOST_UNREPORTED);
    let other = Entry::new(b"o"[..].into(), contract(100, 100), CYCLE, 0);
    assert_eq!(decide(&[&other, &entry], 0).local, Local::Admit);
    assert_eq!(entry.snapshot().unreported, word::MOST_UNREPORTED);
}

/// A request under several keys reads each key's cycle as it would be advanced: a key
/// whose allowance the last cycle spent has the next cycle's, no visit of the transport
/// between.
#[test]
fn a_read_takes_the_next_cycles_allowance() {
    let entry = Entry::new(b"k"[..].into(), contract(1_000, 1_000), CYCLE, 0);
    entry.others.store(1, Ordering::Release);
    let other = Entry::new(b"o"[..].into(), contract(1_000, 1_000), CYCLE, 0);
    while decide(&[&entry], CYCLE).local == Local::Admit {}
    assert_eq!(entry.snapshot().left, 0, "the cycle's allowance spent");
    assert_eq!(decide(&[&other, &entry], CYCLE).local, Local::Refuse);
    assert_eq!(
        decide(&[&other, &entry], 2 * CYCLE).local,
        Local::Admit,
        "the next cycle's"
    );
}

/// Threads racing two-key requests for one key's last room admit at least all of it and at
/// most one more a thread, read then charged: none refused within the limit, a few let
/// through past it, each counted once.
#[test]
fn threads_racing_under_two_keys_over_admit_only() {
    const THREADS: u64 = 8;
    for _ in 0..20 {
        let tight = Entry::new(b"t"[..].into(), contract(1, 1_000), CYCLE, 0);
        let roomy = Entry::new(b"r"[..].into(), contract(1, 1_000_000), CYCLE, 0);
        let start = std::sync::Barrier::new(THREADS as usize);
        let admitted: u64 = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..THREADS)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        (0..1_000)
                            .filter(|_| decide(&[&roomy, &tight], 0).local == Local::Admit)
                            .count() as u64
                    })
                })
                .collect();
            threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .sum()
        });
        assert!(
            (1_000..1_000 + THREADS).contains(&admitted),
            "{admitted} admitted of 1,000"
        );
        assert_eq!(tight.snapshot().unreported, admitted, "each counted once");
        assert_eq!(roomy.snapshot().unreported, admitted);
    }
}

/// An answer racing admissions rebases the bucket on the owner's view and charges every
/// admission the owner has not seen exactly once: what was admitted since the report,
/// and what was reported and not acknowledged.
#[test]
fn a_rebase_charges_what_the_owner_has_not_seen_once() {
    let mut participant = participant();
    let key: &[u8] = b"k";
    let c = contract(100, 100);
    participant.ensure(key, c, 0);
    let entry = participant.entries(&[(key, c)]).remove(0);
    // Three admitted and reported, three admitted since.
    for _ in 0..3 {
        assert_eq!(entry.take(0).0, Taken::Done);
    }
    participant.on_cycle(0);
    let _batches = participant.take_outgoing();
    for _ in 0..3 {
        assert_eq!(entry.take(0).0, Taken::Done);
    }
    // The owner has seen none of it, and its own bucket is full.
    participant.on_answers(
        Answers {
            from: 0,
            entries: vec![Answer {
                key: key.into(),
                behind: 0,
                applied: 0,
                others: 0,
            }],
            view: None,
            life: 0,
            number: 0,
            made: 0,
        },
        0,
    );
    let bucket = entry.terms.bucket;
    assert_eq!(
        bucket.remaining(entry.snapshot().arrival, bucket.units(0)),
        100 - 6,
        "three reported, three since"
    );
    // Seen applied, the three reported leave the count of what the owner has not seen.
    participant.on_answers(
        Answers {
            from: 0,
            entries: vec![Answer {
                key: key.into(),
                behind: 3 * u128::from(c.window.get()),
                applied: 1,
                others: 0,
            }],
            view: None,
            life: 0,
            number: 0,
            made: 0,
        },
        0,
    );
    assert_eq!(
        bucket.remaining(entry.snapshot().arrival, bucket.units(0)),
        100 - 6,
        "the owner's three, and the three it has not seen"
    );
}

/// Answers from a pod that does not say back when their batch was made — `made` 0 — come
/// from one that charges hits as they arrive: their buckets are taken as of when the
/// answers came, not as of time 0 and refilled since.
#[test]
fn answers_that_do_not_say_when_are_taken_as_they_come() {
    let mut participant = participant();
    let key: &[u8] = b"k";
    let c = contract(100, 10);
    participant.ensure(key, c, 0);
    let entry = participant.entries(&[(key, c)]).remove(0);
    let now = 50 * INTERVAL;
    participant.on_answers(
        Answers {
            from: 0,
            entries: vec![Answer {
                key: key.into(),
                behind: 5 * u128::from(c.window.get()),
                applied: 0,
                others: 0,
            }],
            view: None,
            life: 0,
            number: 0,
            made: 0,
        },
        now,
    );
    let bucket = entry.terms.bucket;
    assert_eq!(
        bucket.remaining(entry.snapshot().arrival, bucket.units(now)),
        5
    );
}

/// Answers at a participant of cycle `cycle`, their batch made `held` before they came: the
/// copy's arrival they leave, and the one taken as of `back` before they came.
fn taken_back(cycle: u64, held: u64, back: u64) -> (u64, u64) {
    let key: &[u8] = b"k";
    let c = contract(100, 10);
    let now = 50 * INTERVAL;
    let mut participant = Participant::new(7, cycle, Pods::one(), FixedState::default()).unwrap();
    participant.ensure(key, c, 0);
    let entry = participant.entries(&[(key, c)]).remove(0);
    participant.on_answers(
        Answers {
            from: 0,
            entries: vec![Answer {
                key: key.into(),
                behind: 5 * u128::from(c.window.get()),
                applied: 0,
                others: 0,
            }],
            view: None,
            life: 0,
            number: 0,
            made: now - held,
        },
        now,
    );
    let bucket = entry.terms.bucket;
    (
        entry.snapshot().arrival,
        bucket.units(now - back) + 5 * 65_536,
    )
}

/// Answers whose batch was made long before they came — a lost packet waiting for TCP to
/// send it again — are taken as of no further back than a cycle or 20 ms, whichever is
/// longer, not as of then: the trip's refill counted no further.
#[test]
fn answers_held_up_are_taken_as_of_no_more_than_a_cycle_or_20_ms_before() {
    let (arrival, twenty_back) = taken_back(CYCLE, 30 * INTERVAL, 20 * MS);
    assert_eq!(arrival, twenty_back, "at a cycle of 10 ms");
    let (arrival, cycle_back) = taken_back(50 * MS, 30 * INTERVAL, 50 * MS);
    assert_eq!(arrival, cycle_back, "at a cycle of 50 ms");
}

/// At a cycle shorter than the round trip, answers are taken as of when their batch was made
/// as far back as 20 ms before they came, not a cycle (#56): a trip of 15 ms over a cycle of
/// 1 ms cancels out whole, and one held up for 30 ms counts 20 ms.
#[test]
fn answers_at_a_short_cycle_are_taken_back_as_far_as_20_ms() {
    let (arrival, whole) = taken_back(MS, 15 * MS, 15 * MS);
    assert_eq!(arrival, whole, "a trip of 15 ms");
    let (arrival, twenty_back) = taken_back(MS, 30 * MS, 20 * MS);
    assert_eq!(arrival, twenty_back, "a trip held up for 30 ms");
}

/// A client at exactly its rate is admitted, however long its hits take to reach the owner
/// and its answer to come back: the owner charges a hit as of when it was admitted, not as
/// of when the batch arrives, and the copy taken from the answer loses no time either.
#[test]
fn a_client_at_exactly_its_rate_is_admitted_after_a_round_trip() {
    use crate::reference::Model as _;
    let mut participant = one_in_flight();
    let mut pod = pod(1);
    let (key, c): (&[u8], Contract) = (b"k", contract(1, 1));
    let interval = c.window.get();
    let mut exact = c.bucket();
    assert!(exact.decide(0));
    assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
    participant.on_cycle(CYCLE);
    let (exchange, batch) = only_exchange(&mut participant);
    let answers = pod.on_batch(batch, CYCLE + MS);
    participant.on_answers_to(exchange, answers, CYCLE + 2 * MS);
    assert!(exact.decide(interval));
    assert_eq!(
        participant.decide_all(&[(key, c)], interval),
        Decision::Admit,
        "one interval after the last, as a plain bucket admits it"
    );
}

/// A participant as the proxy runs it — one exchange in flight to a pod, cold keys decided
/// from their copies, what it has to send sent every turn — and its pod, batches taking
/// `there` to reach the pod and answers `back` to return, a cycle every `CYCLE`: requests at
/// `times`. Whether each was admitted, `None` if never decided.
fn decided_over_round_trips(
    c: Contract,
    times: &[u64],
    there: u64,
    back: u64,
) -> Vec<Option<bool>> {
    decided_over_round_trips_at(CYCLE, c, times, there, back)
}

/// As [`decided_over_round_trips`], the participant's and its pod's cycle `cycle`.
fn decided_over_round_trips_at(
    cycle: u64,
    c: Contract,
    times: &[u64],
    there: u64,
    back: u64,
) -> Vec<Option<bool>> {
    let mut participant = Participant::new(7, cycle, Pods::one(), FixedState::default()).unwrap();
    participant.set_one_in_flight(true);
    let mut pod: Owner = Owner::new(0, cycle);
    pod.set_life(1);
    let key: &[u8] = b"k";
    let mut decided = vec![None; times.len()];
    // In order of arrival, each taking as long: exchange, answers, and when.
    let mut answers: VecDeque<(u64, u64, Answers)> = VecDeque::new();
    let mut next_cycle = cycle;
    let last = times.last().copied().unwrap_or(0);
    let mut at = 0;
    loop {
        let request = times.get(at).copied();
        let answer = answers.front().map(|(when, _, _)| *when);
        // Requests first at the same instant, as the harder order.
        let now = [request, Some(next_cycle), answer]
            .into_iter()
            .flatten()
            .min()
            .unwrap();
        if request == Some(now) {
            decided[at] = Some(participant.decide_all(&[(key, c)], now) == Decision::Admit);
            at += 1;
        } else if answer == Some(now) {
            let (_, exchange, answer) = answers.pop_front().unwrap();
            participant.on_answers_to(exchange, answer, now);
        } else {
            if next_cycle > last + 4 * cycle && at == times.len() && answers.is_empty() {
                return decided;
            }
            participant.on_cycle(now);
            next_cycle += cycle;
        }
        for (_, exchange, batch) in participant.take_exchanges() {
            let answer = pod.on_batch(batch, now + there);
            answers.push_back((now + there + back, exchange, answer));
        }
    }
}

proptest! {
    /// Traffic a plain token bucket admits all of, over many rates and bursts, is admitted
    /// all by a participant however long its messages take: its hits are charged as of when
    /// it admitted them, and its copies taken as of when it sent them.
    #[test]
    fn what_a_plain_bucket_admits_a_participant_admits_over_round_trips(
        limit in 1u64..200, units in 16u64..800, burst in 1u64..12,
        gaps in prop::collection::vec(prop_oneof![2 => Just(1u64), 1 => 0u64..3, 1 => 0u64..40], 1..80),
        jitter in prop::collection::vec(0u64..1_000_000, 80),
        there in 0u64..5_000_000, back in 0u64..5_000_000,
    ) {
        use crate::reference::Model as _;
        // A whole number of nanoseconds a unit, so that a request at the edge is at it in
        // units too.
        let interval = units * 65_536;
        let n = |n| NonZeroU64::new(n).unwrap();
        let c = Contract { limit: n(limit), window: n(limit * interval), burst: n(burst) };
        // Gaps of whole intervals, exactly at the edge, some a little more.
        let mut plain = c.bucket();
        let mut times = Vec::new();
        let mut now = 0;
        for (gap, jitter) in gaps.iter().zip(&jitter) {
            now += gap * interval + if *gap > 2 { *jitter } else { 0 };
            if plain.decide(now) {
                times.push(now);
            }
        }
        let decided = decided_over_round_trips(c, &times, there, back);
        let refused: Vec<(u64, Option<bool>)> = times
            .iter()
            .zip(&decided)
            .filter(|(_, admitted)| **admitted != Some(true))
            .map(|(at, admitted)| (*at, *admitted))
            .collect();
        prop_assert!(refused.is_empty(), "refused {:?} of {:?}", refused, times);
    }

    /// The same at cycles shorter than the round trip, up to 20 ms of it, buckets holding
    /// the two cycles of their rate config insists on (#56): answers are taken back as far as
    /// 20 ms, not a cycle, and the copy loses none of the trip.
    #[test]
    fn what_a_plain_bucket_admits_a_participant_admits_over_round_trips_past_its_cycle(
        cycle in prop::sample::select(vec![MS, 2 * MS, 5 * MS]),
        limit in 1u64..200,
        units in prop::sample::select(vec![
            16u64, 20, 25, 32, 40, 50, 64, 80, 100, 125, 160, 200, 250, 320, 400, 500, 625, 800,
        ]),
        burst in 1u64..12,
        gaps in prop::collection::vec(prop_oneof![2 => Just(1u64), 1 => 0u64..3, 1 => 0u64..40], 1..80),
        jitter in prop::collection::vec(0u64..1_000_000, 80),
        there in 0u64..10_000_000, back in 0u64..10_000_000,
    ) {
        use crate::reference::Model as _;
        // Units that divide a millisecond, so that a cycle is a whole number of them.
        let interval = units * 65_536;
        prop_assume!(burst * interval >= 2 * cycle);
        let n = |n| NonZeroU64::new(n).unwrap();
        let c = Contract { limit: n(limit), window: n(limit * interval), burst: n(burst) };
        let mut plain = c.bucket();
        let mut times = Vec::new();
        let mut now = 0;
        for (gap, jitter) in gaps.iter().zip(&jitter) {
            now += gap * interval + if *gap > 2 { *jitter } else { 0 };
            if plain.decide(now) {
                times.push(now);
            }
        }
        let decided = decided_over_round_trips_at(cycle, c, &times, there, back);
        let refused: Vec<(u64, Option<bool>)> = times
            .iter()
            .zip(&decided)
            .filter(|(_, admitted)| **admitted != Some(true))
            .map(|(at, admitted)| (*at, *admitted))
            .collect();
        prop_assert!(refused.is_empty(), "refused {:?} of {:?}", refused, times);
    }
}

/// A client at exactly its rate, a bucket of one, over a round trip of 9.3 ms against a
/// cycle of 1 ms: every request admitted. With answers taken back no further than a cycle,
/// the copy came out 8.3 ms behind the owner at each answer, and the client, its bucket
/// with no room to take that up, was refused every other request (#56).
#[test]
fn a_client_at_its_rate_is_admitted_over_a_round_trip_longer_than_the_cycle() {
    let c = contract(1, 1);
    let times: Vec<u64> = (1..=100).map(|i| i * INTERVAL).collect();
    let decided = decided_over_round_trips_at(MS, c, &times, 4_442_824, 4_864_117);
    let refused = decided.iter().filter(|d| **d != Some(true)).count();
    assert_eq!(refused, 0, "{decided:?}");
}

/// A request under two keys is charged on both or neither: the second without room
/// leaves the first untouched, its word as it was, whichever comes first.
#[test]
fn a_two_key_request_is_charged_on_both_or_neither() {
    let roomy = Entry::new(b"a"[..].into(), contract(100, 10), CYCLE, 0);
    let empty = Entry::new(b"b"[..].into(), contract(100, 1), CYCLE, 0);
    assert_eq!(decide(&[&empty], 0).local, Local::Admit);
    let before = roomy.snapshot();
    assert_eq!(decide(&[&roomy, &empty], 0).local, Local::Refuse);
    assert_eq!(decide(&[&empty, &roomy], 0).local, Local::Refuse);
    assert_eq!(roomy.snapshot(), before, "untouched");
    let fresh = Entry::new(b"c"[..].into(), contract(100, 1), CYCLE, 0);
    assert_eq!(decide(&[&roomy, &fresh], 0).local, Local::Admit);
    assert_eq!(roomy.snapshot().unreported, 1);
    assert_eq!(fresh.snapshot().unreported, 1);
}

/// An entry closed for eviction refuses nothing and admits nothing more: a worker holding
/// it asks, and the key's new entry is a fresh one. One with admissions not yet reported is
/// not closed.
#[test]
fn an_evicted_entry_sends_its_holders_to_the_new_one() {
    // No service pods: a key has no owner and is decided here, warm from the start.
    let mut participant = Participant::new(7, CYCLE, Pods::none(), FixedState::default()).unwrap();
    let key: &[u8] = b"k";
    let c = contract(100, 10);
    participant.ensure(key, c, 0);
    let old = participant.entries(&[(key, c)]).remove(0);
    assert_eq!(old.take(0).0, Taken::Done);
    assert!(
        !close_if_quiet(participant.keys.get(key).unwrap()),
        "an admission not drained"
    );
    // Drained into the ledger: nothing left in the word to lose.
    let tracked = participant.keys.get_mut(key).unwrap();
    let (count, started) = tracked.entry.drain(0);
    tracked.unsent_more(count, started);
    assert!(close_if_quiet(participant.keys.get(key).unwrap()));
    assert_eq!(decide(&[&old], 0).local, Local::Ask);
    let other = Entry::new(b"o"[..].into(), c, CYCLE, 0);
    assert_eq!(
        decide(&[&other, &old], 0).local,
        Local::Ask,
        "under several keys too"
    );
    assert_eq!(other.snapshot().unreported, 0, "nothing charged");
    // A charge that finds it closed since it was read leaves it as it is.
    let closed = old.snapshot();
    assert!(!old.charge(0));
    assert_eq!(old.snapshot(), closed);
    participant.keys.remove(key);
    participant.ensure(key, c, 0);
    let new = participant.entries(&[(key, c)]).remove(0);
    assert!(!Arc::ptr_eq(&old, &new));
    assert_eq!(decide(&[&new], 0).local, Local::Admit);
}

/// Workers left alone through several cycles — the transport stalled — advance each key's
/// cycle themselves, once, with one cycle's refill: a long pause adds no burst.
#[test]
fn a_stalled_transport_leaves_workers_advancing_cycles_with_one_refill() {
    let entry = Entry::new(b"k"[..].into(), contract(1_000, 20), CYCLE, 0);
    entry.others.store(1, Ordering::Release);
    while decide(&[&entry], 0).local == Local::Admit {}
    // Five cycles later: one advance, sharing out what the bucket refilled (capped at the
    // bucket) and one cycle's refill, among two — not five refills.
    let now = 5 * CYCLE;
    let fields = word::advanced(&entry.terms.bucket, entry.snapshot(), entry.advance(), now);
    let sees = entry.terms.bucket.remaining_within(
        fields.arrival,
        entry.terms.bucket.units(now),
        entry.terms.refill_units,
    );
    // No cycle had set an allowance before: nothing is carried.
    assert_eq!(
        fields.left,
        (sees / 2).max(1),
        "one share of what is left, one cycle's refill"
    );
    let admitted = (0..100)
        .filter(|_| decide(&[&entry], now).local == Local::Admit)
        .count() as u64;
    let remaining = entry
        .terms
        .bucket
        .remaining(fields.arrival, entry.terms.bucket.units(now));
    assert_eq!(admitted, fields.left.min(remaining));
}

/// A worker meeting a key the pod already holds finds its entry in the registry, the
/// transport not asked — so a transport held up holds up no warm request — and an entry
/// evicted or replaced is no longer found.
#[test]
fn a_worker_finds_the_pods_entry_without_asking() {
    let mut participant = Participant::new(7, CYCLE, Pods::none(), FixedState::default()).unwrap();
    let registry = participant.registry();
    let (key, c): (&[u8], Contract) = (b"k", contract(100, 10));
    assert!(registry.find(key, c).is_none(), "nothing made yet");
    assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
    let found = registry.find(key, c).unwrap();
    assert!(Arc::ptr_eq(&found, &participant.entries(&[(key, c)])[0]));
    assert_eq!(
        decide(&[&found], 0).local,
        Local::Admit,
        "decided from it alone"
    );
    assert!(
        registry.find(key, contract(100, 11)).is_none(),
        "another contract"
    );
    // Replaced by a changed contract: the old one is closed and gone from the registry, its
    // successor found in its place, carrying the two hits it has still to report (#690).
    participant.ensure(key, contract(50, 10), 0);
    assert!(found.closed());
    assert!(registry.find(key, c).is_none());
    let successor = registry.find(key, contract(50, 10)).unwrap();
    assert_eq!(successor.snapshot().unreported, 2);
    // Evicted, idle, with nothing to report: no longer found.
    let idle: &[u8] = b"idle";
    participant.ensure(idle, c, 0);
    assert!(registry.find(idle, c).is_some());
    let later = 100 * 1_000 * MS;
    participant.on_cycle(later);
    assert!(registry.find(idle, c).is_none(), "evicted");
}

/// The handles to a key's entry count as their tables are allocated: the registry's shard
/// and a worker's set as each grows, given back as the handles in them go — so that a
/// process's cap bounds its workers' handles too, and counts only those of workers that
/// met the key. They find an entry by its key without a copy of it. The participant's
/// tables hold the first chunk of its polls' times besides, from the start.
#[test]
fn handles_count_as_their_tables_are_allocated() {
    let mut participant = Participant::new(7, CYCLE, Pods::none(), FixedState::default()).unwrap();
    let c = contract(100, 10);
    participant.ensure(b"k", c, 0);
    let registry = participant.registry();
    let shard = table(
        registry.shards[registry.index(b"k")]
            .read()
            .unwrap()
            .allocation_size(),
    );
    assert_eq!(registry.tables(), shard, "one shard's table");
    let own = participant.keys.bytes() + participant.polls_after.bytes();
    assert_eq!(participant.tables(), own + shard);
    assert_eq!(participant.holding(), kept_bytes(b"k") + own + shard);
    let before = participant.holding();
    let entry = participant.entries(&[(b"k", c)]).remove(0);
    let mut handles = Handles::new(Arc::clone(&registry), FixedState::default());
    handles.replace(Handle::new(Arc::clone(&entry)));
    assert_eq!(participant.holding(), before + shard, "a worker met it");
    assert!(Arc::ptr_eq(handles.get(b"k").unwrap().entry(), &entry));
    assert!(handles.get(b"kez").is_none());
    for at in 0..200 {
        let key = format!("k{at}").into_bytes().into_boxed_slice();
        handles.replace(Handle::new(Arc::new(Entry::new(key, c, CYCLE, 0))));
    }
    assert_eq!(handles.len(), 201);
    // Each part's table counted as it is allocated, as it grew.
    let grown: u64 = handles
        .parts
        .iter()
        .map(|part| table(part.allocation_size()))
        .sum();
    assert!(
        handles.parts.iter().all(|part| part.len() < 201),
        "spread over its parts"
    );
    assert_eq!(participant.holding(), before + grown);
    handles.retain(|_| false);
    assert_eq!(participant.holding(), before, "given back as they go");
    handles.replace(Handle::new(entry));
    assert_eq!(participant.holding(), before + shard);
    drop(handles);
    assert_eq!(participant.holding(), before, "and with the worker's set");
    assert_eq!(size_of::<Handle>(), size_of::<usize>(), "a pointer, no key");
}

/// A registry's shard counts what its table allocates however its keys turn over. A key
/// removed may leave a tombstone, which takes from the room a table's capacity says, and
/// once that room is gone the table clears its tombstones in place, no larger: counted
/// from its capacity, each clearing was counted as growth again, without end, and a
/// participant at its cap kept fewer keys the longer they turned over (#613).
#[test]
fn a_registrys_tables_count_what_they_allocate_as_keys_turn_over() {
    let participant = participant();
    let registry = participant.registry();
    let c = contract(100, 10);
    // Keys of one shard, each new, so that one table holds them all and none takes back
    // its own tombstone.
    let shard = registry.index(b"k0");
    let entries: Vec<Arc<Entry>> = (0..)
        .map(|n: u64| format!("k{n}").into_bytes().into_boxed_slice())
        .filter(|key| registry.index(key) == shard)
        .take(1_100)
        .map(|key| Arc::new(Entry::new(key, c, CYCLE, 0)))
        .collect();
    for entry in &entries[..100] {
        registry.insert(Arc::clone(entry));
    }
    let filled = registry.tables();
    // A hundred held throughout, the oldest let go of as each new one comes.
    for (leaving, coming) in entries.iter().zip(&entries[100..]) {
        registry.remove(leaving);
        registry.insert(Arc::clone(coming));
    }
    // Its tombstones may make it double once, at its fullest; no more.
    assert!(
        registry.tables() <= 2 * filled,
        "{} counted, {filled} filled",
        registry.tables()
    );
}

/// With one exchange in flight to a pod, nothing more goes to it until that one is
/// answered: what is admitted meanwhile gathers in the ledger and goes as one report, and
/// the key is not polled while it waits. An exchange never answered is taken as failed once
/// its time has passed.
#[test]
fn one_exchange_in_flight_gathers_what_comes_meanwhile() {
    let mut participant = participant();
    participant.set_one_in_flight(true);
    let mut pod: Owner = Owner::new(0, CYCLE);
    let (key, c): (&[u8], Contract) = (b"k", contract(100, 100));
    // A new key, made and decided here.
    assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
    let entry = participant.entries(&[(key, c)]).remove(0);
    // One admitted, sent with a cycle, and not answered.
    assert_eq!(entry.take(CYCLE).0, Taken::Done);
    participant.on_cycle(CYCLE);
    let first = participant.take_outgoing();
    assert_eq!(first.len(), 1, "the report");
    // Three cycles more, an admission each: nothing goes while the first is out.
    for cycle in 2..5 {
        assert_eq!(entry.take(cycle * CYCLE).0, Taken::Done);
        participant.on_cycle(cycle * CYCLE);
        assert!(participant.take_outgoing().is_empty(), "cycle {cycle}");
    }
    // Answered: the next cycle sends the three as one report.
    for (_, batch) in first {
        participant.on_answers(pod.on_batch(batch, 4 * CYCLE), 4 * CYCLE);
    }
    participant.on_cycle(5 * CYCLE);
    let next = participant.take_outgoing();
    let hits: Vec<u64> = next
        .iter()
        .flat_map(|(_, batch)| &batch.entries)
        .filter_map(|e| match e.report {
            Report::Hits { count, .. } => Some(count),
            _ => None,
        })
        .collect();
    assert_eq!(hits, [3]);
    // Never answered: after the exchange's time, taken as failed, and the next goes.
    assert_eq!(entry.take(6 * CYCLE).0, Taken::Done);
    let later = 5 * CYCLE + RESEND_AFTER_CYCLES * CYCLE;
    participant.on_cycle(later);
    assert!(
        !participant.take_outgoing().is_empty(),
        "after the exchange's time"
    );
}

/// One request every 10 s, a bucket of 10: nothing refills within a test.
fn slow() -> Contract {
    Contract {
        limit: NonZeroU64::new(1).unwrap(),
        window: NonZeroU64::new(10_000 * MS).unwrap(),
        burst: NonZeroU64::new(10).unwrap(),
    }
}

/// A participant with one exchange in flight.
fn one_in_flight() -> Participant<FixedState, Pods> {
    let mut participant = participant();
    participant.set_one_in_flight(true);
    participant
}

/// Another data plane's `count` hits on `key`, its first report.
fn others_hits(key: &[u8], c: Contract, count: u64) -> Batch {
    Batch {
        from: 8,
        entries: vec![BatchEntry {
            key: key.into(),
            contract: c,
            report: Report::Hits {
                sequence: 1,
                count,
                seen: 0,
                age: 0,
            },
        }],
        made: 0,
        cycle: CYCLE,
    }
}

/// Service pod 0 in its life `life`.
fn pod(life: u64) -> Owner {
    let mut pod: Owner = Owner::new(0, CYCLE);
    pod.set_life(life);
    pod
}

/// The one exchange `participant` starts: its number and batch.
fn only_exchange(participant: &mut Participant<FixedState, Pods>) -> (u64, Batch) {
    let mut started = participant.take_exchanges();
    assert_eq!(started.len(), 1, "one exchange");
    let (_, exchange, batch) = started.remove(0);
    (exchange, batch)
}

/// An exchange given up and its pod's answer to it arriving after the next one's: the
/// pod handled the next one later, so its bucket, numbered higher, is the newer, and the
/// late answer's is not taken over it. Here the late one would have the bucket nearly full
/// where another data plane has emptied it since.
#[test]
fn a_late_answer_does_not_put_back_an_older_bucket() {
    let mut participant = one_in_flight();
    let mut pod = pod(1);
    let (key, c): (&[u8], Contract) = (b"k", slow());
    assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
    participant.on_cycle(CYCLE);
    let (first, batch) = only_exchange(&mut participant);
    let older = pod.on_batch(batch, CYCLE);
    // Unanswered for the exchange's time: given up, its report sent again in the next.
    participant.on_cycle(5 * CYCLE);
    let (next, batch) = only_exchange(&mut participant);
    assert!(next > first);
    let _ = pod.on_batch(others_hits(key, c, 9), 5 * CYCLE);
    let newer = pod.on_batch(batch, 5 * CYCLE);
    participant.on_answers_to(next, newer, 6 * CYCLE);
    assert_eq!(
        participant.decide_all(&[(key, c)], 6 * CYCLE),
        Decision::Refuse
    );
    participant.on_answers_to(first, older, 6 * CYCLE);
    assert_eq!(
        participant.decide_all(&[(key, c)], 6 * CYCLE),
        Decision::Refuse,
        "the older bucket put back"
    );
    assert_eq!(participant.late_answers(), 1);
}

/// An exchange out for its whole timeout is counted as timed out against its pod, once
/// however long it stays out and whatever becomes of it after; one answered or failed in
/// time is not.
#[test]
fn an_exchange_given_up_is_counted_timed_out_once() {
    let mut participant = one_in_flight();
    let mut pod = pod(1);
    let (key, c): (&[u8], Contract) = (b"k", slow());
    assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
    participant.on_cycle(CYCLE);
    let (answered, batch) = only_exchange(&mut participant);
    let answer = pod.on_batch(batch, CYCLE);
    participant.on_answers_to(answered, answer, 2 * CYCLE);
    assert_eq!(
        participant.decide_all(&[(key, c)], 2 * CYCLE),
        Decision::Admit
    );
    participant.on_cycle(3 * CYCLE);
    let (failed, _) = only_exchange(&mut participant);
    participant.exchanged(0, failed);
    participant.on_cycle(20 * CYCLE);
    assert_eq!(participant.timed_out(0), 0, "answered and failed in time");
    let (given_up, batch) = only_exchange(&mut participant);
    participant.on_cycle(23 * CYCLE);
    assert_eq!(participant.timed_out(0), 0, "within its timeout");
    participant.on_cycle(24 * CYCLE);
    assert_eq!(participant.timed_out(0), 1);
    let late = pod.on_batch(batch, 24 * CYCLE);
    participant.on_answers_to(given_up, late, 25 * CYCLE);
    participant.exchanged(0, given_up);
    participant.on_cycle(40 * CYCLE);
    assert_eq!(participant.timed_out(0), 1, "counted once");
}

/// A pod's count of exchanges timed out goes once the routing no longer names it, so that
/// pods gone leave nothing behind; another's is kept.
#[test]
fn a_pod_no_longer_named_leaves_no_timeouts_counted() {
    let routing = Pods {
        keyed: [(b"j".to_vec().into_boxed_slice(), 1)].into(),
        pods: vec![0, 1],
        ..Pods::one()
    };
    let mut participant = Participant::new(7, CYCLE, routing, FixedState::default()).unwrap();
    participant.set_one_in_flight(true);
    let c = slow();
    for key in [b"k".as_slice(), b"j"] {
        assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
    }
    participant.on_cycle(CYCLE);
    assert_eq!(participant.take_exchanges().len(), 2, "one to each pod");
    participant.on_cycle(5 * CYCLE);
    assert_eq!((participant.timed_out(0), participant.timed_out(1)), (1, 1));
    let named = Pods {
        epoch: 2,
        ..Pods::one()
    };
    participant.on_routing(named, 5 * CYCLE);
    assert_eq!((participant.timed_out(0), participant.timed_out(1)), (1, 0));
}

/// A late answer, or a late failure, of an exchange given up does not end the one that
/// followed it: that one is still in flight, and nothing more goes to the pod until it is
/// over.
#[test]
fn a_late_answer_leaves_the_next_exchange_in_flight() {
    let mut participant = one_in_flight();
    let mut pod = pod(1);
    let (key, c): (&[u8], Contract) = (b"k", slow());
    assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
    participant.on_cycle(CYCLE);
    let (first, batch) = only_exchange(&mut participant);
    let late = pod.on_batch(batch, CYCLE);
    participant.on_cycle(5 * CYCLE);
    let (next, _) = only_exchange(&mut participant);
    participant.on_answers_to(first, late, 6 * CYCLE);
    participant.exchanged(0, first);
    assert_eq!(
        participant.decide_all(&[(key, c)], 6 * CYCLE),
        Decision::Admit
    );
    participant.on_cycle(7 * CYCLE);
    assert!(
        participant.take_exchanges().is_empty(),
        "the next is still in flight"
    );
    participant.exchanged(0, next);
    participant.on_cycle(8 * CYCLE);
    assert_eq!(only_exchange(&mut participant).0, next + 1);
}

/// A late answer's buckets are not taken, but its acknowledgements are: the reports it
/// says the pod applied are not sent again, though the later answer taken carried none of
/// the key's.
#[test]
fn a_late_answer_still_acknowledges() {
    let mut participant = one_in_flight();
    let mut pod = pod(1);
    let (key, c): (&[u8], Contract) = (b"k", slow());
    assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
    participant.on_cycle(CYCLE);
    let (first, batch) = only_exchange(&mut participant);
    let late = pod.on_batch(batch, CYCLE);
    participant.on_cycle(5 * CYCLE);
    let (next, batch) = only_exchange(&mut participant);
    assert_eq!(batch.entries.len(), 1, "the report sent again");
    participant.on_answers_to(
        next,
        Answers {
            from: 0,
            entries: Vec::new(),
            view: None,
            life: 1,
            number: late.number + 1,
            made: 5 * CYCLE,
        },
        6 * CYCLE,
    );
    participant.on_answers_to(first, late, 6 * CYCLE);
    assert_eq!(participant.late_answers(), 1);
    participant.on_cycle(10 * CYCLE);
    let again: Vec<Batch> = participant
        .take_outgoing()
        .into_iter()
        .map(|(_, batch)| batch)
        .collect();
    assert!(
        again.iter().all(|batch| batch.entries.is_empty()),
        "the acknowledged report sent again: {again:?}"
    );
}

/// An exchange given up with nothing started after it: its answer is still the latest
/// the pod gave, and its buckets are taken.
#[test]
fn the_answer_to_the_latest_exchange_is_taken_though_given_up() {
    let mut participant = one_in_flight();
    let mut pod = pod(1);
    let (key, c): (&[u8], Contract) = (b"k", slow());
    assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
    participant.on_cycle(CYCLE);
    let (first, batch) = only_exchange(&mut participant);
    let _ = pod.on_batch(others_hits(key, c, 9), CYCLE);
    let answer = pod.on_batch(batch, CYCLE);
    participant.on_cycle(5 * CYCLE);
    participant.exchanged(0, first);
    participant.on_answers_to(first, answer, 6 * CYCLE);
    assert_eq!(participant.late_answers(), 0);
    assert_eq!(
        participant.decide_all(&[(key, c)], 6 * CYCLE),
        Decision::Refuse
    );
}

/// An exchange given up whose batch the pod handled after the next one's: its answer,
/// though late, is the newer, and its buckets are taken.
#[test]
fn a_late_answer_the_pod_handled_later_is_taken() {
    let mut participant = one_in_flight();
    let mut pod = pod(1);
    let (key, c): (&[u8], Contract) = (b"k", slow());
    assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
    participant.on_cycle(CYCLE);
    let (first, first_batch) = only_exchange(&mut participant);
    participant.on_cycle(5 * CYCLE);
    let (next, batch) = only_exchange(&mut participant);
    let earlier = pod.on_batch(batch, 5 * CYCLE);
    let _ = pod.on_batch(others_hits(key, c, 9), 5 * CYCLE);
    let later = pod.on_batch(first_batch, 5 * CYCLE);
    participant.on_answers_to(next, earlier, 6 * CYCLE);
    assert_eq!(
        participant.decide_all(&[(key, c)], 6 * CYCLE),
        Decision::Admit
    );
    participant.on_answers_to(first, later, 6 * CYCLE);
    assert_eq!(participant.late_answers(), 0);
    assert_eq!(
        participant.decide_all(&[(key, c)], 6 * CYCLE),
        Decision::Refuse,
        "the newer bucket not taken"
    );
}

/// A restarted pod numbers its answers from the start again: its first, in a new life and
/// to a later exchange, is taken though numbered lower than the last taken.
#[test]
fn a_restarted_pods_answers_are_taken() {
    let mut participant = one_in_flight();
    let mut before = pod(1);
    let (key, c): (&[u8], Contract) = (b"k", slow());
    for _ in 0..3 {
        let _ = before.on_batch(others_hits(b"other", c, 1), 0);
    }
    assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
    participant.on_cycle(CYCLE);
    let (first, batch) = only_exchange(&mut participant);
    let answer = before.on_batch(batch, CYCLE);
    assert!(answer.number > 1);
    participant.on_answers_to(first, answer, CYCLE);
    // Restarted, it has met another data plane emptying the bucket.
    let mut after = pod(2);
    let _ = after.on_batch(others_hits(key, c, 10), 2 * CYCLE);
    assert_eq!(
        participant.decide_all(&[(key, c)], 2 * CYCLE),
        Decision::Admit
    );
    participant.on_cycle(3 * CYCLE);
    let (next, batch) = only_exchange(&mut participant);
    let answer = after.on_batch(batch, 3 * CYCLE);
    assert!(answer.number <= 2);
    participant.on_answers_to(next, answer, 3 * CYCLE);
    assert_eq!(participant.late_answers(), 0);
    assert_eq!(
        participant.decide_all(&[(key, c)], 3 * CYCLE),
        Decision::Refuse,
        "the restarted pod's bucket not taken"
    );
}

/// After a restart, an answer from the life before arriving late is not taken as another
/// restart: it answers an exchange started before the one the new life answered.
#[test]
fn an_earlier_lifes_late_answer_is_not_taken() {
    let mut participant = one_in_flight();
    let mut before = pod(1);
    let (key, c): (&[u8], Contract) = (b"k", slow());
    assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
    participant.on_cycle(CYCLE);
    let (first, batch) = only_exchange(&mut participant);
    let old = before.on_batch(batch, CYCLE);
    // Unanswered for an ask's time: given up, and the next goes to the pod restarted, which
    // has met another data plane emptying the bucket.
    participant.on_cycle(5 * CYCLE);
    let (next, batch) = only_exchange(&mut participant);
    let mut after = pod(2);
    let _ = after.on_batch(others_hits(key, c, 9), 5 * CYCLE);
    let new = after.on_batch(batch, 5 * CYCLE);
    participant.on_answers_to(next, new, 6 * CYCLE);
    assert_eq!(
        participant.decide_all(&[(key, c)], 6 * CYCLE),
        Decision::Refuse
    );
    participant.on_answers_to(first, old, 6 * CYCLE);
    assert_eq!(participant.late_answers(), 1);
    assert_eq!(
        participant.decide_all(&[(key, c)], 6 * CYCLE),
        Decision::Refuse,
        "the earlier life's bucket put back"
    );
}

/// After a restart, an earlier life's answer to an exchange started later than the one the
/// new life answered is not taken either: the two may reach the pod in either order, and
/// every exchange started before the new life was first heard from is fenced off.
#[test]
fn an_earlier_lifes_answer_to_a_later_exchange_is_not_taken() {
    let mut participant = one_in_flight();
    let mut before = pod(1);
    let mut after = pod(2);
    let (key, c): (&[u8], Contract) = (b"k", slow());
    assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
    participant.on_cycle(CYCLE);
    let (first, delayed) = only_exchange(&mut participant);
    participant.on_cycle(5 * CYCLE);
    let (next, batch) = only_exchange(&mut participant);
    // The later exchange reaches the life before; the earlier one, held up, the life after,
    // which has met another data plane emptying the bucket.
    let old = before.on_batch(batch, 5 * CYCLE);
    let _ = after.on_batch(others_hits(key, c, 9), 6 * CYCLE);
    let new = after.on_batch(delayed, 6 * CYCLE);
    participant.on_answers_to(first, new, 6 * CYCLE);
    assert_eq!(
        participant.decide_all(&[(key, c)], 6 * CYCLE),
        Decision::Refuse
    );
    participant.on_answers_to(next, old, 6 * CYCLE);
    assert_eq!(participant.late_answers(), 1);
    assert_eq!(
        participant.decide_all(&[(key, c)], 6 * CYCLE),
        Decision::Refuse,
        "the earlier life's bucket put back"
    );
}

/// An earlier life's answer passed over acknowledges nothing: the reports it applied go
/// again to the life serving, which may not hold them. Its own copy holding them, it would
/// ignore them.
#[test]
fn an_earlier_lifes_late_answer_acknowledges_nothing() {
    let mut participant = one_in_flight();
    let mut before = pod(1);
    let mut after = pod(2);
    let (key, c): (&[u8], Contract) = (b"k", slow());
    for _ in 0..10 {
        assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
    }
    participant.on_cycle(CYCLE);
    let (first, batch) = only_exchange(&mut participant);
    let old = before.on_batch(batch, CYCLE);
    // Given up; the next reaches the life after while it joins, answering nothing.
    participant.on_cycle(5 * CYCLE);
    let (next, batch) = only_exchange(&mut participant);
    after.set_serving(false);
    let joining = after.on_batch(batch, 5 * CYCLE);
    assert!(joining.entries.is_empty());
    participant.on_answers_to(next, joining, 5 * CYCLE);
    participant.on_answers_to(first, old, 6 * CYCLE);
    assert_eq!(participant.late_answers(), 1);
    after.set_serving(true);
    participant.on_cycle(10 * CYCLE);
    let (third, batch) = only_exchange(&mut participant);
    let new = after.on_batch(batch, 10 * CYCLE);
    participant.on_answers_to(third, new, 10 * CYCLE);
    assert_eq!(after.counted(key), Some(10), "the reports not sent again");
    assert_eq!(
        participant.decide_all(&[(key, c)], 10 * CYCLE),
        Decision::Refuse
    );
}

/// Answer and exchange numbers wrap: one counted past the top is still the later.
#[test]
fn later_holds_across_the_wrap() {
    assert!(later(0, u64::MAX));
    assert!(later(u64::MAX, u64::MAX - 1));
    assert!(!later(u64::MAX, 0));
    assert!(!later(5, 5));
}

/// A new key's request is decided at once from a full bucket and nothing is sent for it
/// until the cycle, which reports its admissions as any key's.
#[test]
fn a_cold_key_is_decided_locally_and_reported_with_the_cycle() {
    let mut participant = participant();
    let (key, c): (&[u8], Contract) = (b"k", contract(100, 3));
    for _ in 0..3 {
        assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
    }
    assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Refuse);
    assert!(participant.take_outgoing().is_empty());
    participant.on_cycle(CYCLE);
    let reported: u64 = participant
        .take_outgoing()
        .iter()
        .flat_map(|(_, batch)| &batch.entries)
        .filter_map(|e| match e.report {
            Report::Hits { count, .. } => Some(count),
            _ => None,
        })
        .sum();
    assert_eq!(reported, 3);
}

/// A worker makes a key's entry itself, once however many meet it; the participant adopts
/// it, reports what it admitted, and keeps it as the key's.
#[test]
fn a_worker_makes_a_local_key_and_the_participant_adopts_it() {
    let mut participant = participant();
    let registry = participant.registry();
    let (key, c): (&[u8], Contract) = (b"k", contract(100, 10));
    let (made, fresh) = registry.find_or_make(key, c, CYCLE, 0).unwrap();
    assert!(fresh);
    let (again, fresh) = registry.find_or_make(key, c, CYCLE, 0).unwrap();
    assert!(!fresh && Arc::ptr_eq(&made, &again), "one entry");
    assert!(
        registry
            .find_or_make(key, contract(100, 11), CYCLE, 0)
            .is_none(),
        "another contract"
    );
    assert_eq!(decide(&[&made], 0).local, Local::Admit, "decided at once");
    participant.adopt(Arc::clone(&made));
    participant.adopt(Arc::clone(&made));
    assert_eq!(participant.key_count(), 1);
    assert!(Arc::ptr_eq(&participant.entries(&[(key, c)])[0], &made));
    // The participant meeting the key itself keeps the worker's entry.
    assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
    assert!(Arc::ptr_eq(&participant.entries(&[(key, c)])[0], &made));
    participant.on_cycle(CYCLE);
    let reported: u64 = participant
        .take_outgoing()
        .iter()
        .flat_map(|(_, batch)| &batch.entries)
        .filter_map(|e| match e.report {
            Report::Hits { count, .. } => Some(count),
            _ => None,
        })
        .sum();
    assert_eq!(reported, 2, "the worker's and the participant's");
}

/// The keys polled in `batches`, as often as each is.
fn polled(batches: &[(PodId, Batch)]) -> Vec<Box<[u8]>> {
    batches
        .iter()
        .flat_map(|(_, batch)| &batch.entries)
        .filter(|e| matches!(e.report, Report::Poll))
        .map(|e| e.key.clone())
        .collect()
}

/// A key that reported polls its owner once, [`POLL_AFTER_CYCLES`] cycles after the report,
/// to hear what the other data planes reported meanwhile (#137) — whether the participant
/// visits every key each cycle or only those that need it, these visited for the poll and
/// not between. A report before then puts it off, to as many cycles after that one; a key in
/// use that reported nothing polls nothing. Nothing is kept of a poll once it is sent, and
/// what the polls' times are counted as taking is the same from the start.
#[test]
fn a_key_polls_once_some_cycles_after_its_report() {
    assert_eq!(POLL_AFTER_CYCLES, 3, "the cycles below");
    for scheduled in [false, true] {
        let mut participant = participant();
        participant.set_scheduled(scheduled);
        let mut pod: Owner = Owner::new(0, CYCLE);
        let c = contract(100, 100);
        let (key, quiet): (&[u8], &[u8]) = (b"k", b"q");
        assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
        participant.ensure(quiet, c, 0);
        let quiet = participant.entries(&[(quiet, c)]).remove(0);
        let tables = participant.tables();
        let mut polls = Vec::new();
        let mut visits = Vec::new();
        for n in 1..=14 {
            let now = n * CYCLE;
            // Reported at cycles 1, 5 and 7; the quiet key in use throughout.
            if [5, 7].contains(&n) {
                assert_eq!(
                    participant.decide_all(&[(key, c)], now - 1),
                    Decision::Admit
                );
            }
            quiet.last_request.store(now - 1, Ordering::Relaxed);
            let before = participant.visits();
            participant.on_cycle(now);
            visits.push(participant.visits() - before);
            let batches = participant.take_outgoing();
            polls.extend(polled(&batches).into_iter().map(|polled| (n, polled)));
            for (_, batch) in batches {
                participant.on_answers(pod.on_batch(batch, now), now);
            }
        }
        let expected: Vec<(u64, Box<[u8]>)> = vec![(4, key.into()), (10, key.into())];
        assert_eq!(polls, expected, "scheduled {scheduled}");
        assert!(participant.polls_after.is_empty(), "scheduled {scheduled}");
        assert_eq!(participant.tables(), tables, "scheduled {scheduled}");
        if scheduled {
            // The first report's cycle, with the quiet key's first visit; the cycle after
            // each answer, to take it; the first poll's, and the second's: none between.
            assert_eq!(
                visits,
                [2, 1, 0, 1, 1, 1, 1, 1, 0, 1, 1, 0, 0, 0],
                "{visits:?}"
            );
        }
    }
}

/// A request whose clock read a moment before another's, and whose compare-and-swap comes
/// after, finds the cycle the other advanced the key to: it does not move it back, and gets
/// no allowance from doing so, nor does the next request from moving it on again.
#[test]
fn an_earlier_clock_does_not_move_a_cycle_back() {
    // No pods: the key decided here, nothing asked.
    let mut participant = Participant::new(7, CYCLE, Pods::none(), FixedState::default()).unwrap();
    let (key, c): (&[u8], Contract) = (b"k", contract(100, 10));
    participant.ensure(key, c, 0);
    let entry = participant.entries(&[(key, c)]).remove(0);
    // Nine others: a share of one a cycle.
    entry.others.store(9, Ordering::Release);
    let at = 5 * CYCLE;
    assert_eq!(decide(&[&entry], at).local, Local::Admit);
    assert_eq!(
        decide(&[&entry], at).local,
        Local::Refuse,
        "the share spent"
    );
    assert_eq!(
        decide(&[&entry], at - 1).local,
        Local::Refuse,
        "a clock behind"
    );
    assert_eq!(
        decide(&[&entry], at).local,
        Local::Refuse,
        "and the cycle as it was"
    );
}

/// The cycle number is kept modulo 2^16: a key untouched for exactly that many cycles has
/// the number it had. Its record tells the gap, so it gets a new cycle's share, whether the
/// transport advanced it every cycle or nothing did — the process paused, or the key off
/// the transport's schedule.
#[test]
fn a_key_untouched_for_the_cycle_numbers_range_gets_a_new_share() {
    let wrap = (1u64 << 16) * CYCLE;
    for transport in [true, false] {
        let mut participant =
            Participant::new(7, CYCLE, Pods::none(), FixedState::default()).unwrap();
        let (key, c): (&[u8], Contract) = (b"k", contract(100, 10));
        participant.ensure(key, c, 0);
        let entry = participant.entries(&[(key, c)]).remove(0);
        // Nine others: a share of one a cycle, spent at once.
        entry.others.store(9, Ordering::Release);
        assert_eq!(decide(&[&entry], CYCLE).local, Local::Admit);
        assert_eq!(
            decide(&[&entry], CYCLE).local,
            Local::Refuse,
            "the share spent"
        );
        if transport {
            for cycle in 2..=(1u64 << 16) + 1 {
                participant.on_cycle(cycle * CYCLE);
            }
        }
        let admitted = (0..10)
            .take_while(|_| decide(&[&entry], wrap + CYCLE).local == Local::Admit)
            .count();
        // A share of one; advanced every cycle, one more carried from the cycle before,
        // which left its place unspent.
        assert_eq!(
            admitted,
            if transport { 2 } else { 1 },
            "transport {transport}"
        );
    }
}

/// The participant keeps a key by its hash, holding no copy of its bytes beside its entry's,
/// and finds it by its bytes or its hash alike; a key whose contract changed is found by
/// its new entry, not the closed one.
#[test]
fn the_participant_keeps_a_key_once() {
    let mut participant = participant();
    let key: &[u8] = b"k";
    participant.ensure(key, contract(100, 10), 0);
    for c in [contract(100, 10), contract(100, 11)] {
        participant.ensure(key, c, 0);
        let entry = Arc::clone(&participant.keys.get(key).unwrap().entry);
        assert_eq!(entry.terms.contract, c);
        let hash = participant.hash(key);
        let by_hash = participant.keys.by_hash_mut(hash).unwrap();
        assert!(Arc::ptr_eq(&by_hash.entry, &entry));
    }
    assert_eq!(participant.key_count(), 1);
}

/// What keys under one contract share is made once and pointed to, not copied into each
/// key's entry: an entry is its key, a pointer, its word and its counts.
#[test]
fn keys_under_one_contract_share_their_terms() {
    let registry = Registry::new(FixedState::default());
    let c = contract(100, 10);
    let (a, _) = registry.find_or_make(b"a", c, CYCLE, 0).unwrap();
    let (b, _) = registry.find_or_make(b"b", c, CYCLE, 0).unwrap();
    assert!(Arc::ptr_eq(&a.terms, &b.terms));
    let (other, _) = registry
        .find_or_make(b"c", contract(100, 11), CYCLE, 0)
        .unwrap();
    assert!(!Arc::ptr_eq(&a.terms, &other.terms));
    assert!(size_of::<Entry>() <= 128, "{}", size_of::<Entry>());
}

/// A client choosing its keys cannot crowd one of the registry's shards: keys found to share
/// a shard under one process's hash are spread over the shards under another's, as keys
/// would be by chance. A shard's table grows by rehashing all of it under its lock, so one
/// holding all the process's keys would hold a worker up for as long as they take.
#[test]
fn keys_chosen_to_share_a_shard_spread_under_another_processs_hash() {
    let known = Registry::new(Keyed::new([1, 2]));
    let unknown = Registry::new(Keyed::new([3, 4]));
    let crowded: Vec<Vec<u8>> = (0_u64..)
        .map(|k| format!("api/0\0client-{k}").into_bytes())
        .filter(|key| known.index(key) == 0)
        .take(200)
        .collect();
    let shards: HashSet<usize> = crowded.iter().map(|key| unknown.index(key)).collect();
    // 200 keys over 4,096 shards land on some 195 by chance.
    assert!(shards.len() > 180, "{} shards", shards.len());
}

/// What the participant keeps of a key takes 72 bytes routed by today's pods, 88 by the
/// store's, whose pod ids are twice as long and which keeps the second half of its 128-bit
/// key: the batches it has not seen acknowledged, which between cycles it almost never has,
/// kept apart behind a pointer, when its copy was last heard of in eight bytes, and the
/// exchange before it was last replaced under other numbers in six beside its flags, three in
/// one byte (#690, #137). It is a block of its own, counted as mimalloc allocates it, and the
/// key's slot in its table a pointer to it, the table holding up to three times the room its
/// keys take (#613).
#[test]
fn a_keys_slot_is_small() {
    assert_eq!(size_of::<Tracked<PodId, ()>>(), 72);
    assert_eq!(size_of::<Tracked<u64, u64>>(), 88);
    assert_eq!(Keys::<FixedState, PodId, ()>::KEY_BYTES, 80);
    assert_eq!(Keys::<FixedState, u64, u64>::KEY_BYTES, 96);
    assert_eq!(
        size_of::<Box<Tracked<PodId, ()>>>(),
        size_of::<usize>(),
        "a slot is a pointer"
    );
}

/// A chunk of polls' times takes mimalloc's 64 KiB class, nearly all of it used, as a chunk
/// of eviction times does.
#[test]
fn a_chunk_of_polls_takes_sixty_four_kib() {
    let bytes = POLL_CHUNK * size_of::<PollDue>();
    assert_eq!(
        allocation(bytes, align_of::<PollDue>()),
        64 * 1024,
        "{bytes}"
    );
    assert!(bytes > 64 * 1024 - size_of::<PollDue>() * 2, "{bytes}");
}

/// When a key's copy was last heard of, kept in eight bytes, reads back as it was set:
/// never, time 0 among the times.
#[test]
fn when_a_copy_was_heard_of_reads_back() {
    assert_eq!(Heard::default().get(), None);
    for at in [0, 1, 5 * MS] {
        assert_eq!(Heard::at(at).get(), Some(at));
    }
}

/// A batch numbered `sequence`, its count telling it apart.
fn unseen(sequence: u64) -> Unseen {
    Unseen {
        sequence,
        count: sequence,
        admitted: sequence,
        first: sequence,
        last: sequence,
    }
}

proptest! {
    /// Keys' unacknowledged batches behave as lists of them, sent in order and let go of as
    /// they are seen applied; a key holds no list once there are none, and the lists given
    /// back are kept empty, with room for one batch, for keys to take.
    #[test]
    fn unacknowledged_batches_are_lists_given_back_when_empty(
        steps in proptest::collection::vec((0usize..3, proptest::option::of(0u64..4)), 0..96)
    ) {
        let mut spare = Spare::default();
        let mut lists: [Unacknowledged; 3] = Default::default();
        let mut models: [VecDeque<Unseen>; 3] = Default::default();
        let (mut sent, mut seen) = ([0; 3], [0; 3]);
        for (key, step) in steps {
            let (list, model) = (&mut lists[key], &mut models[key]);
            match step {
                None => {
                    sent[key] += 1;
                    list.push(unseen(sent[key]), &mut spare);
                    model.push_back(unseen(sent[key]));
                }
                Some(more) => {
                    seen[key] = (seen[key] + more).min(sent[key]);
                    list.acknowledge(seen[key], &mut spare);
                    model.retain(|unseen| unseen.sequence > seen[key]);
                }
            }
            let held: Vec<(u64, u64)> = list
                .as_slice()
                .iter()
                .map(|unseen| (unseen.sequence, unseen.count))
                .collect();
            let want: Vec<(u64, u64)> = model
                .iter()
                .map(|unseen| (unseen.sequence, unseen.count))
                .collect();
            prop_assert_eq!(held, want);
            prop_assert_eq!(list.is_empty(), model.is_empty());
            prop_assert_eq!(list.0.is_none(), model.is_empty(), "no list kept for none");
            prop_assert!(
                spare.lists.iter().all(|list| list.is_empty() && list.capacity() == 1),
                "kept empty, room for one"
            );
        }
    }
}

/// Lists given back are kept up to `SPARE_LISTS`, and only those with room for one batch:
/// one grown while a key's batches went unacknowledged goes back to the allocator.
#[test]
fn spare_lists_are_kept_up_to_a_bound_with_room_for_one() {
    let mut spare = Spare::default();
    let mut grown = Unacknowledged::default();
    for sequence in 1..=3 {
        grown.push(unseen(sequence), &mut spare);
    }
    grown.acknowledge(3, &mut spare);
    assert!(grown.is_empty());
    assert_eq!(spare.lists.len(), 0, "room for more than one: not kept");
    for _ in 0..SPARE_LISTS + 5 {
        let mut list = Unacknowledged::default();
        list.push(unseen(1), &mut spare);
        list.acknowledge(1, &mut spare);
    }
    assert_eq!(spare.lists.len(), 1, "the one list taken back each time");
    let mut lists: Vec<Unacknowledged> = (0..SPARE_LISTS + 5)
        .map(|_| Unacknowledged::default())
        .collect();
    for list in &mut lists {
        list.push(unseen(1), &mut spare);
    }
    assert_eq!(spare.lists.len(), 0, "taken before any is made");
    for list in &mut lists {
        list.acknowledge(1, &mut spare);
    }
    assert_eq!(spare.lists.len(), SPARE_LISTS, "no more kept");
}

#[test]
fn the_platform_has_native_128_bit_atomics() {
    assert!(crate::supported(), "the participant would not start here");
}

/// Runs `schedule` on both sides, printing what each decided and every key's room after
/// each event: for explaining a failure of the comparison above.
fn replay(schedule: &[(Event, u64)]) {
    use crate::reference::Model as _;
    let keys: [(&[u8], Contract); 3] = [
        (b"a", contract(100, 10)),
        (b"b", contract(10, 3)),
        (b"c", contract(1_000, 50)),
    ];
    let mut pooled = Pooled::new();
    let mut reference = Reference::new();
    let mut now = 0;
    let mut next_cycle = CYCLE;
    for (at, (event, step)) in schedule.iter().enumerate() {
        now += step * 40_000 * 25;
        while now >= next_cycle {
            pooled.participant.on_cycle(next_cycle);
            reference.plane.on_cycle(next_cycle);
            next_cycle += CYCLE;
        }
        let decided = match event {
            Event::Request(key) => {
                let request = [keys[*key]];
                format!(
                    "{:?} {:?}",
                    pooled.decide(&request, now),
                    reference.plane.decide_all(&request, now)
                )
            }
            Event::Pair(first, second) => {
                let request = [keys[*first], keys[*second]];
                format!(
                    "{:?} {:?}",
                    pooled.decide(&request, now),
                    reference.plane.decide_all(&request, now)
                )
            }
            Event::Exchange => format!("{:?} {:?}", pooled.exchange(now), reference.exchange(now)),
            Event::Send => {
                pooled.send(now);
                reference.send(now);
                String::new()
            }
            Event::Deliver(index, twice) => format!(
                "{:?} {:?}",
                pooled.deliver(*index, *twice, now),
                reference.deliver(*index, *twice, now)
            ),
            Event::Cycle => String::new(),
            Event::Lose => unreachable!("not generated for the comparison"),
        };
        let rooms: Vec<String> = keys
            .iter()
            .map(|(key, contract)| {
                // What the reference's copy would admit: what is left of its bucket and of
                // its share of the cycle.
                let want = reference
                    .plane
                    .keys
                    .get(*key)
                    .filter(|at| at.contract == *contract)
                    .map(|at| {
                        let left = at.bucket.remaining(now);
                        at.allowance.map_or(left, |allowance| {
                            left.min(allowance.saturating_sub(at.spent))
                        })
                    });
                let got = pooled.participant.keys.get(key).map(|tracked| {
                    let entry = &tracked.entry;
                    let fields =
                        word::advanced(&entry.terms.bucket, entry.snapshot(), entry.advance(), now);
                    let left = entry
                        .terms
                        .bucket
                        .remaining(fields.arrival, entry.terms.bucket.units(now));
                    (fields.left, left, tracked.heard.get())
                });
                format!("{want:?}/{got:?}")
            })
            .collect();
        eprintln!("{at:2} {now:>9} {event:?}: {decided}  {}", rooms.join("  "));
        if std::env::var("REPLAY_KEY").is_ok() {
            let key: &[u8] = b"b";
            let want = reference.plane.keys.get(key).map(|at| {
                (
                    at.last_request,
                    at.heard,
                    at.unacknowledged.len(),
                    at.unsent,
                    at.sent,
                )
            });
            let got = pooled.participant.keys.get(key).map(|t| {
                (
                    t.entry.last_request.load(Ordering::Relaxed),
                    t.heard.get(),
                    t.unacknowledged.as_slice().len(),
                    t.entry.snapshot().unreported + t.unsent,
                    t.sent,
                )
            });
            eprintln!("     b: reference {want:?}  pooled {got:?}");
        }
    }
}

#[test]
#[ignore = "a replay for debugging"]
fn replay_a_failure() {
    use Event::{Cycle, Deliver, Exchange, Pair, Request, Send};
    let r = Request;
    let d = |at| Deliver(at, false);
    replay(&[
        (r(1), 3),
        (r(0), 1),
        (r(0), 2),
        (d(0), 2),
        (r(1), 3),
        (r(0), 1),
        (r(0), 2),
        (r(0), 3),
        (r(1), 1),
        (d(0), 1),
        (r(2), 3),
        (Send, 3),
        (d(0), 3),
        (r(1), 1),
        (Exchange, 1),
        (Cycle, 3),
        (Pair(2, 0), 1),
        (Cycle, 1),
        (Pair(0, 2), 1),
        (Pair(0, 2), 1),
        (Pair(2, 0), 3),
        (d(0), 1),
        (d(0), 2),
        (Cycle, 3),
        (d(0), 3),
        (d(0), 2),
        (Send, 3),
        (r(0), 1),
        (r(0), 1),
        (r(2), 1),
        (Pair(2, 0), 2),
        (Exchange, 1),
        (r(1), 1),
    ]);
}

/// A scheduled participant: what each test of scheduling starts from, with `keys` keys made at
/// 0 and their first cycle's visit done.
fn scheduled(keys: u64) -> (Participant<FixedState, Pods>, Vec<Arc<Entry>>) {
    scheduled_under(keys, contract(100, 10))
}

/// As [`scheduled`], the keys under `c`.
fn scheduled_under(keys: u64, c: Contract) -> (Participant<FixedState, Pods>, Vec<Arc<Entry>>) {
    let mut participant = participant();
    participant.set_scheduled(true);
    let names: Vec<Vec<u8>> = (0..keys).map(|n| format!("k{n}").into_bytes()).collect();
    for name in &names {
        participant.ensure(name, c, 0);
    }
    participant.on_cycle(CYCLE);
    let _ = participant.take_outgoing();
    let entries = names
        .iter()
        .map(|name| participant.entries(&[(name, c)]).remove(0))
        .collect();
    (participant, entries)
}

/// The hits each key was reported with in `batches`, by key.
fn hits(batches: &[(PodId, Batch)]) -> HashMap<Box<[u8]>, u64> {
    let mut hits = HashMap::new();
    for (_, batch) in batches {
        for entry in &batch.entries {
            if let Report::Hits { count, .. } = entry.report {
                *hits.entry(entry.key.clone()).or_default() += count;
            }
        }
    }
    hits
}

/// Scheduled, a cycle visits the keys that need it and no other: none while all are quiet;
/// a key a worker signalled, once, and its admission reported. A second admission before
/// the count is drained signals nothing; one after it signals again.
#[test]
fn a_scheduled_participant_visits_only_the_keys_that_need_it() {
    let (mut participant, entries) = scheduled(100);
    let quiet = participant.visits();
    participant.on_cycle(2 * CYCLE);
    assert_eq!(participant.visits(), quiet, "nothing to do");
    let key = &entries[5];
    let outcome = decide(&[key], 2 * CYCLE + 1);
    assert_eq!((outcome.local, outcome.signal), (Local::Admit, 1));
    assert_eq!(
        decide(&[key], 2 * CYCLE + 2).signal,
        0,
        "the count started already"
    );
    participant.on_signals([Arc::clone(key)]);
    participant.on_cycle(3 * CYCLE);
    assert_eq!(participant.visits(), quiet + 1, "the one signalled");
    let sent = hits(&participant.take_outgoing());
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[key.key()], 2);
    assert_eq!(
        decide(&[key], 3 * CYCLE + 1).signal,
        1,
        "drained, it starts again"
    );
}

/// A count no worker could signal, its queue full, is found by the scan it asked for:
/// the next cycle visits every key, and the one after only those that need it.
#[test]
fn a_required_scan_finds_a_count_no_signal_named() {
    let (mut participant, entries) = scheduled(50);
    assert_eq!(decide(&[&entries[7]], 2 * CYCLE).signal, 1);
    participant.on_cycle(2 * CYCLE + 1);
    assert!(
        hits(&participant.take_outgoing()).is_empty(),
        "not signalled"
    );
    participant.registry().require_scan();
    let before = participant.visits();
    participant.on_cycle(3 * CYCLE);
    assert_eq!(participant.visits(), before + 50, "every key");
    assert_eq!(hits(&participant.take_outgoing())[entries[7].key()], 1);
    let before = participant.visits();
    participant.on_cycle(4 * CYCLE);
    assert!(participant.visits() - before <= 1, "the scan taken");
}

/// A key's signal on its way to the transport carries any other worker's for it: a second
/// claim finds it taken, until the transport takes it — before it visits the key, and even
/// with the key queued already or the entry stale — after which the key's next signal is
/// claimed afresh.
#[test]
fn a_signal_on_its_way_carries_the_others_until_the_transport_takes_it() {
    let (mut participant, entries) = scheduled(2);
    let key = &entries[0];
    assert!(key.claim_signal(), "the first");
    assert!(!key.claim_signal(), "a second, carried by the first");
    participant.on_signals([Arc::clone(key)]);
    assert!(key.claim_signal(), "taken, claimed afresh");
    participant.on_signals([Arc::clone(key)]);
    assert!(key.claim_signal(), "taken with the key queued already");
    let stale = Arc::new(Entry::new(b"gone"[..].into(), contract(100, 10), CYCLE, 0));
    assert!(stale.claim_signal());
    participant.on_signals([Arc::clone(&stale)]);
    assert!(stale.claim_signal(), "taken, though no longer kept");
}

/// A scan visits every key but takes no signal still on its way: the key stays claimed
/// until the transport takes that signal, so no other worker sends it again meanwhile.
#[test]
fn a_scan_leaves_a_signal_on_its_way_claimed() {
    let (mut participant, entries) = scheduled(3);
    assert!(entries[1].claim_signal());
    participant.registry().require_scan();
    participant.on_cycle(2 * CYCLE);
    assert!(!entries[1].claim_signal(), "the scan took it");
    participant.on_signals([Arc::clone(&entries[1])]);
    assert!(entries[1].claim_signal());
}

/// With one exchange in flight, a key drained while its owner's exchange is out keeps its
/// ledger and is visited until the exchange is over, then reported, with no new signal.
#[test]
fn a_count_drained_while_its_owner_is_busy_goes_once_the_exchange_is_over() {
    let (mut participant, entries) = scheduled(2);
    participant.set_one_in_flight(true);
    let (a, b) = (&entries[0], &entries[1]);
    assert_eq!(decide(&[a], 2 * CYCLE).signal, 1);
    participant.on_signals([Arc::clone(a)]);
    participant.on_cycle(2 * CYCLE + 1);
    let first = participant.take_exchanges();
    let exchange = first[0].1;
    let first: Vec<(PodId, Batch)> = first.into_iter().map(|(pod, _, b)| (pod, b)).collect();
    assert_eq!(hits(&first)[a.key()], 1, "a's exchange goes");
    assert_eq!(decide(&[b], 2 * CYCLE + 2).signal, 1);
    participant.on_signals([Arc::clone(b)]);
    for cycle in 3..6 {
        participant.on_cycle(cycle * CYCLE);
        assert!(participant.take_outgoing().is_empty(), "the pod is busy");
    }
    participant.exchanged(0, exchange);
    participant.on_cycle(6 * CYCLE);
    assert_eq!(hits(&participant.take_outgoing())[b.key()], 1);
}

/// Scheduled, idle keys are evicted when their time comes, without a cycle visiting them;
/// a key used again in the meantime is kept until it is idle in turn. One eviction time a
/// key at most.
#[test]
fn idle_keys_are_evicted_at_their_time_without_a_scan() {
    let (mut participant, entries) = scheduled(50);
    // A refill time of some 105 ms: idle after twice that.
    let used = 200 * MS;
    assert_eq!(decide(&[&entries[3]], used).local, Local::Admit);
    participant.on_signals([Arc::clone(&entries[3])]);
    participant.on_cycle(used + 1);
    let _ = participant.take_outgoing();
    let before = participant.visits();
    participant.on_cycle(300 * MS);
    assert_eq!(participant.key_count(), 1, "all but the one used");
    assert!(
        participant.visits() - before <= 1,
        "evicted without a visit"
    );
    assert!(participant.evictions.len() <= participant.key_count());
    // Its report acknowledged, the used key is evicted once idle in turn: from 200 ms, some
    // 210 ms on.
    participant.on_answers(
        Answers {
            from: 0,
            entries: vec![Answer {
                key: entries[3].key().into(),
                behind: 0,
                applied: 1,
                others: 0,
            }],
            view: None,
            life: 0,
            number: 0,
            made: 300 * MS,
        },
        300 * MS,
    );
    let mut at = 300 * MS;
    while participant.key_count() > 0 && at < 2_000 * MS {
        at += CYCLE;
        participant.on_cycle(at);
        let _ = participant.take_outgoing();
    }
    assert_eq!(participant.key_count(), 0);
    assert!(
        (410 * MS..=440 * MS).contains(&at),
        "idle in turn at {} ms",
        at / MS
    );
}

/// Ten an hour: a key idle only two hours after its last request.
fn hourly() -> Contract {
    let n = |n| NonZeroU64::new(n).unwrap();
    Contract {
        limit: n(10),
        window: n(3_600_000 * MS),
        burst: n(10),
    }
}

/// Scheduled, a key evicted for capacity frees its entry then, not when its eviction time
/// comes: under an hourly limit that is hours of memory the cap would not see.
#[test]
fn a_key_evicted_for_capacity_is_freed_at_once() {
    let (mut participant, entries) = scheduled_under(2, hourly());
    let held: Vec<_> = entries.iter().map(Arc::downgrade).collect();
    drop(entries);
    participant.set_capacity(1);
    participant.on_cycle(2 * CYCLE);
    assert_eq!(participant.key_count(), 0);
    assert_eq!(
        participant.holding(),
        participant.polls_after.bytes(),
        "the polls' first chunk alone"
    );
    assert!(held.iter().all(|entry| entry.upgrade().is_none()), "freed");
    assert!(participant.evictions.is_empty());
}

/// Past its cap with entries evicted earlier still held by a worker, a participant does not
/// evict again for them each cycle: they count in what it holds until the worker lets go,
/// but the cap is held by the keys kept — not a tenth more each cycle (#602). Keys of 8,000
/// bytes, so that a tenth of the cap, which holds the polls' first chunk, is not more than
/// seven of them.
#[test]
fn entries_evicted_and_still_held_are_not_evicted_for_again() {
    let mut participant = participant();
    let c = contract(100, 10);
    let mut handles = Handles::new(participant.registry(), FixedState::default());
    let name = |n: usize| {
        let mut name = format!("k{n}").into_bytes();
        name.resize(8_000, b'.');
        name
    };
    for n in 0..10 {
        let name = name(n);
        participant.ensure(&name, c, 0);
        let entry = participant.entries(&[(&name, c)]).remove(0);
        handles.replace(Handle::new(entry));
    }
    participant.on_cycle(CYCLE);
    let _ = participant.take_outgoing();
    let each = kept_bytes(&name(0));
    let cap = participant.tables() + 7 * each;
    participant.set_capacity(cap);
    participant.on_cycle(2 * CYCLE);
    let kept = participant.key_count();
    assert!((1..10).contains(&kept), "{kept} kept");
    assert!(participant.holding() > cap, "past the cap with those held");
    // Within the keys' refill time, so that none goes idle meanwhile.
    for cycle in 3..15 {
        participant.on_cycle(cycle * CYCLE);
        let _ = participant.take_outgoing();
        assert_eq!(participant.key_count(), kept, "cycle {cycle}");
    }
    handles.retain(|held| !held.entry().closed());
    participant.on_cycle(15 * CYCLE);
    let workers = [handles];
    let left = tables(&participant, &workers);
    assert_eq!(participant.holding(), left + kept as u64 * each);
}

/// A worker's handles let go of those to closed entries a part at a time: each of its parts
/// in turn, every one within `HANDLE_PARTS` turns.
#[test]
fn handles_to_closed_entries_go_a_part_at_a_time() {
    let participant = participant();
    let c = contract(100, 10);
    let mut handles = Handles::new(participant.registry(), FixedState::default());
    let mut entries = Vec::new();
    for n in 0..1_000 {
        let key = format!("k{n}").into_bytes().into_boxed_slice();
        let entry = Arc::new(Entry::new(key, c, CYCLE, 0));
        handles.replace(Handle::new(Arc::clone(&entry)));
        entries.push(entry);
    }
    for entry in entries.iter().step_by(2) {
        close(entry);
    }
    let mut left = handles.len();
    for turn in 0..HANDLE_PARTS {
        handles.prune_next();
        assert!(handles.len() <= left, "turn {turn}");
        if turn + 1 < HANDLE_PARTS {
            assert!(handles.len() > 500, "turn {turn}: not every part yet");
        }
        left = handles.len();
    }
    assert_eq!(handles.len(), 500, "every closed one gone, the rest kept");
    assert!(
        entries
            .iter()
            .step_by(2)
            .all(|entry| Arc::strong_count(entry) == 1)
    );
    assert!(
        entries
            .iter()
            .skip(1)
            .step_by(2)
            .all(|entry| Arc::strong_count(entry) == 2)
    );
}

/// Past their share of the cap, the workers' tables are given back by letting go of handles
/// to live entries, a part at a time, and no count with them: each is found again in the
/// registry, the same entry. Within the share, a worker keeps its handles.
#[test]
fn handles_past_their_share_of_the_cap_go_and_no_entry_with_them() {
    let mut participant = participant();
    let c = contract(100, 10);
    let registry = participant.registry();
    let mut workers: Vec<_> = (0..4)
        .map(|_| Handles::new(participant.registry(), FixedState::default()))
        .collect();
    let keys: Vec<Vec<u8>> = (0..2_000).map(|n| format!("k{n}").into_bytes()).collect();
    for key in &keys {
        participant.ensure(key, c, 0);
        for worker in &mut workers {
            worker.replace(Handle::new(registry.find(key, c).unwrap()));
        }
    }
    let taken = |workers: &[Handles<FixedState>]| workers.iter().map(|w| w.counted).sum::<u64>();
    let full = taken(&workers);
    participant.set_capacity(full * HANDLES_SHARE);
    workers[0].prune_next();
    assert_eq!(workers[0].len(), keys.len(), "within the share");
    participant.set_capacity((full - 1) * HANDLES_SHARE);
    workers[0].prune_next();
    let left = workers[0].len();
    assert!(
        left < keys.len() && left > keys.len() - keys.len() / 32,
        "one part let go, of about a 64th: {left} left"
    );
    // A cap half what would hold them all: they go until the share is met, no further.
    participant.set_capacity(full * HANDLES_SHARE / 2);
    for _ in 0..HANDLE_PARTS {
        for worker in &mut workers {
            worker.prune_next();
        }
    }
    let after = taken(&workers);
    assert!(after <= full / 2 && after > full / 3, "{after} of {full}");
    tables(&participant, &workers);
    assert_eq!(participant.key_count(), keys.len());
    for key in &keys {
        let entry = registry.find(key, c).expect("kept");
        let held = workers.iter().filter_map(|worker| worker.get(key));
        assert!(
            held.into_iter()
                .all(|held| Arc::ptr_eq(held.entry(), &entry))
        );
    }
}

/// The participant's keys are held in shards, each counted as its table grows: what they
/// take is what their tables allocate, spread over many.
#[test]
fn the_keys_are_held_in_shards_each_counted_as_it_grows() {
    let mut participant = participant();
    let c = contract(100, 10);
    for n in 0..2_000 {
        participant.ensure(format!("k{n}").as_bytes(), c, 0);
    }
    let shards = participant.keys.shards();
    let allocated: u64 = shards
        .iter()
        .map(|shard| table(shard.allocation_size()))
        .sum();
    assert_eq!(participant.keys.bytes(), allocated);
    assert_eq!(participant.keys.len(), 2_000);
    let used = shards.iter().filter(|shard| !shard.is_empty()).count();
    assert!(used > 1_000, "{used} shards hold keys");
    assert!(
        shards.iter().all(|shard| shard.len() < 20),
        "none holds many"
    );
}

/// A key evicted for capacity counts until the last worker holding its entry lets go,
/// scheduled or not, and is freed at the next cycle once none does.
#[test]
fn an_entry_evicted_for_capacity_counts_until_the_workers_let_go() {
    for scheduled in [false, true] {
        let mut participant = participant();
        participant.set_scheduled(scheduled);
        let c = contract(100, 10);
        participant.ensure(b"k", c, 0);
        let entry = participant.entries(&[(b"k", c)]).remove(0);
        let held = Arc::downgrade(&entry);
        let mut handles = Handles::new(participant.registry(), FixedState::default());
        handles.replace(Handle::new(entry));
        participant.on_cycle(CYCLE);
        let _ = participant.take_outgoing();
        participant.set_capacity(1);
        participant.on_cycle(2 * CYCLE);
        assert_eq!(participant.key_count(), 0, "evicted");
        let counted = participant.tables() + entry_bytes(b"k") + participant.gone.bytes();
        assert_eq!(participant.holding(), counted, "held by the worker");
        participant.on_cycle(3 * CYCLE);
        assert!(held.upgrade().is_some());
        assert_eq!(participant.holding(), counted, "still held");
        handles.retain(|held| !held.entry().closed());
        participant.on_cycle(4 * CYCLE);
        assert!(held.upgrade().is_none(), "scheduled: {scheduled}: freed");
        let left = participant.polls_after.bytes();
        assert_eq!(participant.holding(), left, "scheduled: {scheduled}");
    }
}

/// A key evicted once idle counts until the last worker holding its entry lets go, scheduled
/// or not.
#[test]
fn an_idle_entry_evicted_counts_until_the_workers_let_go() {
    for scheduled in [false, true] {
        let mut participant = participant();
        participant.set_scheduled(scheduled);
        let c = contract(100, 10);
        participant.ensure(b"k", c, 0);
        participant.on_cycle(CYCLE);
        let _ = participant.take_outgoing();
        let entry = participant.entries(&[(b"k", c)]).remove(0);
        let held = Arc::downgrade(&entry);
        let mut at = CYCLE;
        while participant.key_count() > 0 && at < 2_000 * MS {
            at += CYCLE;
            participant.on_cycle(at);
            let _ = participant.take_outgoing();
        }
        assert_eq!(participant.key_count(), 0, "scheduled: {scheduled}: idle");
        assert_eq!(
            participant.holding(),
            participant.tables() + entry_bytes(b"k") + participant.gone.bytes(),
            "scheduled: {scheduled}: held"
        );
        drop(entry);
        participant.on_cycle(at + CYCLE);
        assert!(held.upgrade().is_none(), "scheduled: {scheduled}: freed");
        let left = participant.polls_after.bytes();
        assert_eq!(participant.holding(), left, "scheduled: {scheduled}");
    }
}

/// Scheduled, the two lists of keys to visit keep their room from cycle to cycle, however
/// few keys later cycles visit: a list made for each cycle grows from nothing and is freed,
/// which, for a large one, holds up the workers (06 §4).
#[test]
fn the_lists_of_keys_to_visit_keep_their_room() {
    const KEYS: usize = 1_000;
    let mut participant = one_in_flight();
    participant.set_scheduled(true);
    let mut pod = pod(1);
    let c = contract(100, 10);
    for n in 0..KEYS {
        let name = format!("k{n}").into_bytes();
        assert_eq!(participant.decide_all(&[(&name, c)], 0), Decision::Admit);
    }
    let lists = |participant: &Participant<FixedState, Pods>| {
        let (one, other) = (&participant.runnable, &participant.next_runnable);
        let mut blocks = [one.as_ptr() as usize, other.as_ptr() as usize];
        blocks.sort_unstable();
        (blocks, one.capacity().min(other.capacity()), one.len())
    };
    let mut first = None;
    for cycle in 1..8 {
        let now = cycle * CYCLE;
        participant.on_cycle(now);
        for (_, exchange, batch) in participant.take_exchanges() {
            participant.on_answers_to(exchange, pod.on_batch(batch, now), now);
        }
        let (blocks, room, _) = lists(&participant);
        match first {
            None => first = Some(blocks),
            Some(first) => assert_eq!(blocks, first, "cycle {cycle}: the same two lists"),
        }
        assert!(room >= KEYS, "cycle {cycle}: room for {room} keys");
    }
    assert!(
        lists(&participant).2 < KEYS / 10,
        "later cycles visit few keys"
    );
}

/// A key evicted and made again numbers its reports past those its earlier life sent,
/// scheduled or not: its owner, which still holds that life's numbers, counts them rather
/// than taking them for reports it has applied.
#[test]
fn a_key_made_again_is_counted_from_its_first_report() {
    for scheduled in [false, true] {
        let mut participant = one_in_flight();
        participant.set_scheduled(scheduled);
        let mut pod = pod(1);
        let keys: [(&[u8], Contract); 1] = [(b"k", contract(100, 10))];
        let mut exchange = |participant: &mut Participant<FixedState, Pods>, now: u64| {
            participant.on_cycle(now);
            for (_, exchange, batch) in participant.take_exchanges() {
                participant.on_answers_to(exchange, pod.on_batch(batch, now), now);
            }
            pod.counted(b"k")
        };
        assert_eq!(participant.decide_all(&keys, 0), Decision::Admit);
        assert_eq!(exchange(&mut participant, CYCLE), Some(1));
        participant.set_capacity(1);
        participant.on_cycle(2 * CYCLE);
        assert_eq!(participant.key_count(), 0, "evicted");
        participant.set_capacity(u64::MAX);
        assert_eq!(participant.decide_all(&keys, 2 * CYCLE), Decision::Admit);
        assert_eq!(
            exchange(&mut participant, 3 * CYCLE),
            Some(2),
            "scheduled: {scheduled}"
        );
    }
}

/// Past its capacity, a participant evicts the keys used least recently even with hits
/// outstanding — sent and not acknowledged, or still in its ledger behind an exchange that
/// is out — and forgives them. Made again, a key is counted afresh by its owner, which does
/// not wait for the batch that was lost.
#[test]
fn a_key_evicted_with_hits_outstanding_is_forgiven_and_counted_afresh() {
    let mut participant = one_in_flight();
    let mut pod = pod(1);
    let c = contract(100, 10);
    let (a, b): (&[u8], &[u8]) = (b"a", b"b");
    // Two hits on `a` go out, and their batch is lost.
    for _ in 0..2 {
        assert_eq!(participant.decide_all(&[(a, c)], 0), Decision::Admit);
    }
    participant.on_cycle(CYCLE);
    let (exchange, _lost) = only_exchange(&mut participant);
    // Three on `b` wait in its ledger while that exchange is out.
    for _ in 0..3 {
        assert_eq!(participant.decide_all(&[(b, c)], CYCLE), Decision::Admit);
    }
    participant.set_capacity(1);
    participant.on_cycle(2 * CYCLE);
    assert!(
        participant.take_exchanges().is_empty(),
        "the exchange is out"
    );
    assert_eq!(participant.key_count(), 0, "both evicted");
    assert_eq!(participant.forgiven(), 5);
    participant.exchanged(0, exchange);
    participant.set_capacity(u64::MAX);
    assert_eq!(
        participant.decide_all(&[(a, c)], 3 * CYCLE),
        Decision::Admit
    );
    participant.on_cycle(4 * CYCLE);
    let (exchange, batch) = only_exchange(&mut participant);
    participant.on_answers_to(exchange, pod.on_batch(batch, 4 * CYCLE), 4 * CYCLE);
    assert_eq!(pod.counted(a), Some(1), "the lost batch not waited for");
}

/// A participant's cycles from `from` to `to`, each of `keys` asked for in each, with every
/// pod out of reach: each exchange fails as it is sent.
fn out_of_reach(
    participant: &mut Participant<FixedState, Pods>,
    keys: &[Vec<u8>],
    (from, to): (u64, u64),
) {
    for cycle in from..to {
        for key in keys {
            let _ = participant.decide_all(&[(key, contract(100, 100))], cycle * CYCLE);
        }
        participant.on_cycle(cycle * CYCLE);
        for (pod, exchange, _) in participant.take_exchanges() {
            participant.exchanged(pod, exchange);
        }
    }
}

/// With the service out of reach, the reports each busy key keeps count in what the
/// participant holds, and a participant at its cap evicts to stay within it as they grow
/// (uncounted, they took 4.5 times what its keys were counted at, and nothing was evicted).
/// The keys in use kept, and what is held after, are as the cap has room for.
#[test]
fn reports_unacknowledged_through_an_outage_count_toward_the_cap() {
    let keys: Vec<Vec<u8>> = (0..500).map(|n| format!("k{n:03}").into_bytes()).collect();
    let mut participant = one_in_flight();
    out_of_reach(&mut participant, &keys, (1, 2));
    let (tables, idle) = (participant.tables(), 500 * kept_bytes(&keys[0]));
    assert_eq!(participant.holding(), tables + idle + lists(&participant));
    // Room for every key and a list of one report each.
    let cap = (participant.holding() + 2 * idle / 10) * 10 / 9;
    out_of_reach(&mut participant, &keys, (2, 100));
    let most = lists(&participant);
    assert!(most > idle / 2, "{most} in lists, {idle} beside them");
    assert_eq!(participant.holding(), participant.tables() + idle + most);
    assert_eq!(participant.evicted(), 0, "no cap yet");
    participant.set_capacity(cap);
    for cycle in 100..200 {
        out_of_reach(&mut participant, &keys, (cycle, cycle + 1));
        let held = participant.holding();
        assert!(held <= cap, "{held} held of {cap} at cycle {cycle}");
    }
    assert!(participant.evicted() > 0);
    assert!(participant.key_count() > 50, "{}", participant.key_count());
}

/// A key evicted gives its list of reports back too, so no more keys are evicted than what
/// they take with their lists comes to.
#[test]
fn eviction_counts_the_reports_that_go_with_each_key() {
    let keys: Vec<Vec<u8>> = (0..100).map(|n| format!("k{n:03}").into_bytes()).collect();
    let mut participant = one_in_flight();
    out_of_reach(&mut participant, &keys, (1, 40));
    let (each, tables) = (kept_bytes(&keys[0]), participant.tables());
    let list = lists(&participant) / 100;
    assert!(list > each / 2, "{list} a list, {each} beside it");
    // Each key asked for at a time of its own, so that eviction can stop at any of them.
    for (n, key) in (0..).zip(&keys) {
        let entry = &participant.keys.get(key).unwrap().entry;
        entry
            .last_request
            .store(40 * CYCLE + n * MS, Ordering::Relaxed);
    }
    // Nine tenths of the cap hold the tables and 40 keys and a half.
    participant.set_capacity((tables + 40 * (each + list) + (each + list) / 2) * 10 / 9);
    participant.on_cycle(60 * CYCLE);
    assert_eq!(participant.key_count(), 40);
}

/// A key's list of unacknowledged reports goes with the key, and leaves the count then,
/// when another entry of the key takes its place: one a worker made, or one made for an
/// entry that closed.
#[test]
fn a_keys_reports_leave_the_count_as_its_entry_is_replaced() {
    let (key, c): (&[u8], Contract) = (b"k", contract(100, 100));
    for adopted in [false, true] {
        let mut participant = one_in_flight();
        out_of_reach(&mut participant, &[key.to_vec()], (1, 4));
        assert!(participant.spare.held > 0);
        assert_eq!(participant.spare.held, lists(&participant));
        if adopted {
            let terms = participant.registry.terms(c, CYCLE);
            participant.adopt(Arc::new(Entry::with_terms(key.into(), terms, 4 * CYCLE)));
        } else {
            close(&participant.entries(&[(key, c)])[0]);
            participant.ensure(key, c, 4 * CYCLE);
        }
        assert_eq!(participant.key_count(), 1);
        assert_eq!(lists(&participant), 0, "adopted: {adopted}");
        assert_eq!(participant.spare.held, 0, "adopted: {adopted}");
    }
}

/// A report not acknowledged within its key's refill time of first being sent gives up its
/// hits, counted as forgiven, once, as `DataPlane` counts them.
#[test]
fn a_participant_counts_the_hits_of_a_stale_report_as_forgiven() {
    let mut participant = participant();
    let (key, c): (&[u8], Contract) = (b"k", contract(100, 10));
    for _ in 0..3 {
        assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
    }
    participant.on_cycle(CYCLE);
    // A refill time of some 105 ms from the report's first sending.
    for (now, forgiven) in [(60 * MS, 0), (120 * MS, 3), (200 * MS, 3)] {
        let _lost = participant.take_outgoing();
        participant.on_cycle(now);
        assert_eq!(participant.forgiven(), forgiven, "at {} ms", now / MS);
    }
}

/// Cut off from its owner, a participant keeps at most `MOST_UNACKNOWLEDGED` reports out for
/// a key, as `DataPlane` does, and later hits wait in its ledger; once the owner is back,
/// every hit is counted, once.
#[test]
fn a_participant_keeps_a_bounded_number_of_reports_out() {
    let mut participant = participant();
    let mut pod: Owner = Owner::new(0, CYCLE);
    let (key, c): (&[u8], Contract) = (b"k", contract(100, 100));
    for cycle in 1..=50 {
        let now = cycle * CYCLE;
        assert_eq!(participant.decide_all(&[(key, c)], now), Decision::Admit);
        participant.on_cycle(now);
        let _lost = participant.take_outgoing();
    }
    let tracked = participant.keys.get(key).unwrap();
    assert_eq!(tracked.unacknowledged.as_slice().len(), MOST_UNACKNOWLEDGED);
    assert_eq!(tracked.unsent, 50 - MOST_UNACKNOWLEDGED as u64, "waiting");
    for cycle in 51..=60 {
        let now = cycle * CYCLE;
        participant.on_cycle(now);
        for (_, batch) in participant.take_outgoing() {
            participant.on_answers(pod.on_batch(batch, now), now);
        }
    }
    assert_eq!(pod.counted(key), Some(50));
    assert!(participant.keys.get(key).unwrap().unacknowledged.is_empty());
}

/// Scheduled, an entry replaced by a changed contract is kept by its eviction time until
/// that comes: counted against the cap meanwhile, and freed first when the cap is reached,
/// before any key in use is evicted.
#[test]
fn a_replaced_entry_counts_until_it_is_freed_and_is_freed_first() {
    let (mut participant, entries) = scheduled_under(1, hourly());
    let one = participant.holding();
    let old = Arc::downgrade(&entries[0]);
    drop(entries);
    participant.ensure(b"k0", contract(100, 10), 2 * CYCLE);
    assert!(old.upgrade().is_some(), "kept by its eviction time");
    let stale = participant.holding() - one;
    assert!(stale > 0, "and counted");
    // Past the cap by a byte, and within nine tenths of it once the old entry is gone.
    participant.set_capacity(one + stale - 1);
    assert!(one <= (one + stale - 1) / 10 * 9);
    participant.on_cycle(3 * CYCLE);
    assert!(old.upgrade().is_none(), "freed under the cap");
    assert_eq!(participant.key_count(), 1, "the key in use kept");
    assert_eq!(participant.holding(), one);
    assert_eq!(participant.evictions.len(), 1);
}

/// Scheduled, an entry replaced is freed, and stops counting, when its eviction time comes,
/// with no cap reached.
#[test]
fn a_replaced_entry_stops_counting_when_its_time_comes() {
    let (mut participant, entries) = scheduled_under(1, hourly());
    let old = Arc::downgrade(&entries[0]);
    drop(entries);
    participant.ensure(b"k0", contract(100, 10), 2 * CYCLE);
    participant.on_cycle(3 * CYCLE);
    assert!(old.upgrade().is_some(), "not yet due");
    participant.on_cycle(3 * 3_600_000 * MS);
    assert!(old.upgrade().is_none());
    assert_eq!(participant.key_count(), 0, "the new one idle too");
    assert_eq!(
        participant.holding(),
        participant.polls_after.bytes(),
        "the polls' first chunk alone"
    );
    assert!(participant.evictions.is_empty());
}

/// A request refused still brings a key back into use: signalled, so that a scheduled
/// transport polls it again; a refusal under a key in use signals nothing.
#[test]
fn a_refused_request_signals_a_key_it_brings_back_into_use() {
    let (_participant, entries) = scheduled(2);
    let (busy, quiet) = (&entries[0], &entries[1]);
    // The busy key's bucket spent at 300 ms; the quiet key unused since it was made.
    let at = 300 * MS;
    while decide(&[busy], at).local == Local::Admit {}
    let outcome = decide(&[busy, quiet], at);
    assert_eq!(outcome.local, Local::Refuse);
    assert_eq!(outcome.signal, 0b10, "the quiet key, back in use");
    assert_eq!(decide(&[busy, quiet], at + 1).signal, 0);
}

/// Scheduled, a report never acknowledged is sent again, as it is unscheduled: its key is
/// visited every cycle until it is.
#[test]
fn an_unacknowledged_report_is_sent_again_scheduled() {
    let (mut participant, entries) = scheduled(1);
    let key = &entries[0];
    assert_eq!(decide(&[key], 2 * CYCLE).signal, 1);
    participant.on_signals([Arc::clone(key)]);
    participant.on_cycle(2 * CYCLE + 1);
    assert_eq!(hits(&participant.take_outgoing())[key.key()], 1);
    // Its answer lost: sent again within a few cycles, unasked.
    let again = (3..20).find(|cycle| {
        participant.on_cycle(cycle * CYCLE);
        hits(&participant.take_outgoing()).get(key.key()) == Some(&1)
    });
    assert!(again.is_some(), "never sent again");
}

/// Keys too many for one piece, each admitting a request every cycle, one exchange in
/// flight: every exchange carries a piece no bigger than [`PIECE_BYTES`]; a key left out
/// goes ahead of the rest at the next cycle, so that none waits more cycles than it takes
/// to send them all; and every hit reaches the pod once.
fn a_backlog_goes_a_piece_an_exchange_and_none_starves(scheduled: bool) {
    const KEYS: usize = 6_000;
    let c = contract(100, 1_000);
    let mut participant = one_in_flight();
    participant.set_scheduled(scheduled);
    let mut pod = pod(1);
    // 300 bytes a key: some 2,400 to a piece, two and a half pieces for every key.
    let names: Vec<Vec<u8>> = (0..KEYS)
        .map(|n| {
            let mut name = format!("k{n}").into_bytes();
            name.resize(300, b'.');
            name
        })
        .collect();
    for name in &names {
        participant.ensure(name, c, 0);
    }
    let entries: Vec<Arc<Entry>> = names
        .iter()
        .map(|name| participant.entries(&[(name, c)]).remove(0))
        .collect();
    let piece = PIECE_BYTES / (300 + ENTRY_BYTES);
    let rounds = KEYS.div_ceil(piece);
    assert_eq!(rounds, 3);
    let mut admitted = vec![0_u64; KEYS];
    let mut reported_at = vec![0_u64; KEYS];
    let at: HashMap<&[u8], usize> = names
        .iter()
        .enumerate()
        .map(|(n, name)| (name.as_slice(), n))
        .collect();
    let mut exchange = |participant: &mut Participant<FixedState, Pods>,
                        reported_at: &mut [u64],
                        cycle: u64,
                        now: u64| {
        let started = participant.take_exchanges();
        assert!(started.len() <= 1, "one pod, one exchange");
        for (_, number, batch) in started {
            assert!(batch.bytes() <= PIECE_BYTES, "{}", batch.bytes());
            for entry in &batch.entries {
                reported_at[at[&*entry.key]] = cycle;
            }
            let answers = pod.on_batch(in_order(batch), now);
            participant.on_answers_to(number, answers, now);
        }
    };
    for cycle in 1..=12 {
        let now = cycle * CYCLE;
        let mut signalled = Vec::new();
        for (n, entry) in entries.iter().enumerate() {
            let outcome = decide(&[entry], now + 1);
            assert_eq!(outcome.local, Local::Admit, "key {n}, cycle {cycle}");
            admitted[n] += 1;
            if outcome.signal != 0 {
                signalled.push(Arc::clone(entry));
            }
        }
        participant.on_signals(signalled);
        let visits = participant.visits();
        participant.on_cycle(now + 2);
        assert_eq!(
            participant.visits() - visits,
            KEYS as u64,
            "each key once, cycle {cycle}"
        );
        exchange(&mut participant, &mut reported_at, cycle, now + 3);
        if cycle > rounds as u64 {
            for (n, reported) in reported_at.iter().enumerate() {
                assert!(
                    cycle - reported < rounds as u64,
                    "key {n} last reported at cycle {reported}, now {cycle}"
                );
            }
        }
    }
    assert!(participant.keys_left_out() > 0);
    // What is left drains, with nothing more admitted.
    for cycle in 13..=13 + rounds as u64 {
        let now = cycle * CYCLE;
        participant.on_cycle(now + 2);
        exchange(&mut participant, &mut reported_at, cycle, now + 3);
    }
    for (n, name) in names.iter().enumerate() {
        assert_eq!(pod.counted(name), Some(admitted[n]), "key {n}");
    }
}

#[test]
fn a_scheduled_backlog_goes_a_piece_an_exchange_and_none_starves() {
    a_backlog_goes_a_piece_an_exchange_and_none_starves(true);
}

#[test]
fn a_scanned_backlog_goes_a_piece_an_exchange_and_none_starves() {
    a_backlog_goes_a_piece_an_exchange_and_none_starves(false);
}

/// Keys too many for one piece, each admitting once, one exchange in flight: their reports go
/// a piece an exchange, and so do their polls after them (#137), the first polls due while
/// reports still wait — a poll left out of its owner's piece stays due for the next — each
/// key polled once, no sooner than [`POLL_AFTER_CYCLES`] after its report, some later.
#[test]
fn polls_left_out_of_a_piece_stay_due() {
    // Five pieces of reports, the first polls due at the fourth.
    const KEYS: usize = 12_000;
    for scheduled in [false, true] {
        let c = contract(100, 1_000);
        let mut participant = one_in_flight();
        participant.set_scheduled(scheduled);
        let mut pod = pod(1);
        // 300 bytes a key: some 2,400 to a piece.
        let names: Vec<Vec<u8>> = (0..KEYS)
            .map(|n| {
                let mut name = format!("k{n}").into_bytes();
                name.resize(300, b'.');
                name
            })
            .collect();
        for name in &names {
            assert_eq!(participant.decide_all(&[(name, c)], 0), Decision::Admit);
        }
        let mut reported = HashMap::new();
        let mut polls: HashMap<Box<[u8]>, Vec<u64>> = HashMap::new();
        for cycle in 1..=30 {
            let now = cycle * CYCLE;
            participant.on_cycle(now);
            for (_, number, batch) in participant.take_exchanges() {
                assert!(batch.bytes() <= PIECE_BYTES, "{}", batch.bytes());
                for entry in &batch.entries {
                    match entry.report {
                        Report::Poll => polls.entry(entry.key.clone()).or_default().push(cycle),
                        Report::Hits { .. } => {
                            reported.insert(entry.key.clone(), cycle);
                        }
                    }
                }
                let answers = pod.on_batch(in_order(batch), now + 1);
                participant.on_answers_to(number, answers, now + 1);
            }
        }
        assert!(participant.keys_left_out() > 0, "scheduled {scheduled}");
        assert_eq!(reported.len(), KEYS);
        for (key, at) in &reported {
            let polled = &polls[key];
            assert_eq!(polled.len(), 1, "scheduled {scheduled}: {polled:?}");
            assert!(
                polled[0] >= at + POLL_AFTER_CYCLES,
                "scheduled {scheduled}: reported at {at}, polled at {}",
                polled[0]
            );
        }
        assert!(
            reported
                .iter()
                .any(|(key, at)| polls[key][0] > at + POLL_AFTER_CYCLES),
            "scheduled {scheduled}: some poll left out"
        );
    }
}

/// 10,000 a second, a bucket of one cycle's refill: 100.
fn tight() -> Contract {
    Contract {
        limit: NonZeroU64::new(10_000).unwrap(),
        window: NonZeroU64::new(1_000 * MS).unwrap(),
        burst: NonZeroU64::new(100).unwrap(),
    }
}

/// `participant` with `key` under `c` admitted at 0 and reported at the next cycle, and the
/// pod's answer that three other data planes admit it.
fn shared_among_four(key: &[u8], c: Contract) -> Participant<FixedState, Pods> {
    let mut participant = participant();
    let mut pod: Owner = Owner::new(0, CYCLE);
    for from in 8..=10 {
        let _ = pod.on_batch(
            Batch {
                from,
                ..others_hits(key, c, 1)
            },
            0,
        );
    }
    assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
    participant.on_cycle(CYCLE);
    let (exchange, batch) = only_exchange(&mut participant);
    let answers = pod.on_batch(batch, CYCLE);
    participant.on_answers_to(exchange, answers, CYCLE);
    let entry = participant.entries(&[(key, c)]).remove(0);
    assert_eq!(entry.others.load(Ordering::Acquire), 3);
    participant
}

/// What `participant` admits of `key` under `c` over `cycles`, offered three times its rate
/// each, whatever it sends lost.
fn flooded(
    participant: &mut Participant<FixedState, Pods>,
    key: &[u8],
    c: Contract,
    cycles: std::ops::RangeInclusive<u64>,
) -> u64 {
    let mut admitted = 0;
    for cycle in cycles {
        let now = cycle * CYCLE;
        participant.on_cycle(now);
        let _ = participant.take_exchanges();
        admitted += (0..300)
            .filter(|_| participant.decide_all(&[(key, c)], now) == Decision::Admit)
            .count() as u64;
    }
    admitted
}

/// As `DataPlane`'s: a participant cut off from a key's owner, a report of it out and
/// nothing heard of it for `CUT_OFF_CYCLES`, enforces the whole bucket on what it sees, not
/// the share it last heard of; until then it keeps the share.
#[test]
fn a_participant_cut_off_from_the_owner_enforces_the_whole_limit() {
    let (key, c): (&[u8], Contract) = (b"k", tight());
    let mut participant = shared_among_four(key, c);
    // Nothing reaches the pod from now on.
    let sharing = flooded(&mut participant, key, c, 2..=CUT_OFF_CYCLES);
    assert!(sharing < CUT_OFF_CYCLES * 100 / 2, "its share: {sharing}");
    let _ = flooded(
        &mut participant,
        key,
        c,
        CUT_OFF_CYCLES + 1..=2 * CUT_OFF_CYCLES,
    );
    let alone = flooded(
        &mut participant,
        key,
        c,
        2 * CUT_OFF_CYCLES + 1..=2 * CUT_OFF_CYCLES + 100,
    );
    assert!(alone >= 100 * 100 - 100, "the whole limit: {alone}");
}

/// As `DataPlane`'s: a key quiet for longer than `CUT_OFF_CYCLES` keeps the share it last
/// heard of when it is next admitted and reported.
#[test]
fn a_participants_quiet_key_keeps_its_share_when_it_is_next_reported() {
    // A refill time of four seconds: kept through the quiet.
    let c = Contract {
        limit: NonZeroU64::new(100).unwrap(),
        window: NonZeroU64::new(1_000 * MS).unwrap(),
        burst: NonZeroU64::new(400).unwrap(),
    };
    let key: &[u8] = b"k";
    let mut participant = shared_among_four(key, c);
    let woken = 3 * CUT_OFF_CYCLES * CYCLE;
    assert_eq!(participant.decide_all(&[(key, c)], woken), Decision::Admit);
    participant.on_cycle(woken);
    let _ = participant.take_exchanges();
    participant.on_cycle(woken + CYCLE);
    let entry = participant.entries(&[(key, c)]).remove(0);
    assert_eq!(entry.others.load(Ordering::Acquire), 3);
}

/// 100 a second, a bucket of ten: a refill time of 100 ms.
fn tenth() -> Contract {
    Contract {
        limit: NonZeroU64::new(100).unwrap(),
        window: NonZeroU64::new(1_000 * MS).unwrap(),
        burst: NonZeroU64::new(10).unwrap(),
    }
}

/// `participant`'s exchanges, each answered by `pod` at `now`, until it has none to start.
fn settle(participant: &mut Participant<FixedState, Pods>, pod: &mut Owner, now: u64) {
    for _ in 0..10 {
        let started = participant.take_exchanges();
        if started.is_empty() {
            return;
        }
        for (_, exchange, batch) in started {
            let answers = pod.on_batch(batch, now);
            participant.on_answers_to(exchange, answers, now);
        }
    }
}

/// As `DataPlane`'s: a participant whose owner still answers about a key keeps its share,
/// however long one of its reports has waited to be seen applied: it is not cut off.
#[test]
fn a_participant_still_answered_keeps_its_share() {
    let (key, c): (&[u8], Contract) = (b"k", tight());
    let mut participant = shared_among_four(key, c);
    // A report that waits: sent, and its answer lost.
    assert_eq!(
        participant.decide_all(&[(key, c)], 2 * CYCLE),
        Decision::Admit
    );
    participant.on_cycle(2 * CYCLE);
    let _lost = participant.take_exchanges();
    let now = 2 * CUT_OFF_CYCLES * CYCLE;
    let tracked = participant.keys.get_mut(key).unwrap();
    assert_eq!(
        tracked
            .unacknowledged
            .as_slice()
            .first()
            .map(|unseen| unseen.first),
        Some(2 * CYCLE)
    );
    // Heard of a cycle before: its owner answers still.
    tracked.heard = Heard::at(now - CYCLE);
    participant.on_cycle(now);
    let entry = participant.entries(&[(key, c)]).remove(0);
    assert_eq!(entry.others.load(Ordering::Acquire), 3);
}

/// As `DataPlane`'s: a report unseen for its key's refill time is emptied, its hits forgiven,
/// and still sent, so that the owner holds back none of the reports after it: once the owner
/// is reached again, the empty one and those after it are applied.
#[test]
fn a_participants_stale_report_is_emptied_and_holds_nothing_back() {
    let mut participant = participant();
    let mut pod = Owner::new(0, CYCLE);
    let (key, c): (&[u8], Contract) = (b"k", tenth());
    assert_eq!(participant.decide_all(&[(key, c)], 0), Decision::Admit);
    participant.on_cycle(CYCLE);
    settle(&mut participant, &mut pod, CYCLE);
    assert_eq!(pod.counted(key), Some(1), "warmed");
    for _ in 0..4 {
        assert_eq!(participant.decide_all(&[(key, c)], CYCLE), Decision::Admit);
    }
    participant.on_cycle(2 * CYCLE);
    let _lost = participant.take_exchanges();
    let held = |participant: &Participant<FixedState, Pods>| {
        participant.keys.get(key).unwrap().unacknowledged.as_slice()[0].count
    };
    // First sent at 20 ms, every sending lost: still held a refill time on, then emptied.
    participant.on_cycle(2 * CYCLE + 100 * MS);
    let _lost = participant.take_exchanges();
    assert_eq!(held(&participant), 4, "still held");
    participant.on_cycle(2 * CYCLE + 100 * MS + 1);
    let _lost = participant.take_exchanges();
    assert_eq!(held(&participant), 0, "emptied");
    assert_eq!(participant.forgiven(), 4);
    let now = 2 * CYCLE + 120 * MS;
    for _ in 0..2 {
        assert_eq!(participant.decide_all(&[(key, c)], now), Decision::Admit);
    }
    // The empty one is sent again when due, four cycles after its last sending.
    for cycle in 1..=10 {
        participant.on_cycle(now + cycle * CYCLE);
        settle(&mut participant, &mut pod, now + cycle * CYCLE);
    }
    assert_eq!(
        pod.counted(key),
        Some(3),
        "the warming one, the empty one, then the two"
    );
    assert!(participant.keys.get(key).unwrap().unacknowledged.is_empty());
}

/// As `DataPlane`'s: one batch a cycle to each owner, carrying every key it owns.
#[test]
fn one_batch_a_cycle_carries_every_key_its_owner_holds() {
    let keys: Vec<Vec<u8>> = (0..30).map(|k| format!("key-{k}").into_bytes()).collect();
    let routing = Pods {
        keyed: keys
            .iter()
            .enumerate()
            .map(|(at, key)| (key.clone().into_boxed_slice(), (at % 3) as PodId))
            .collect(),
        pods: vec![0, 1, 2],
        ..Pods::one()
    };
    let mut participant = Participant::new(7, CYCLE, routing, FixedState::default()).unwrap();
    for key in &keys {
        assert_eq!(
            participant.decide_all(&[(key, tenth())], 0),
            Decision::Admit
        );
    }
    participant.on_cycle(CYCLE);
    let sent = participant.take_outgoing();
    assert_eq!(sent.len(), 3, "one batch an owner");
    for (pod, batch) in &sent {
        assert_eq!(batch.entries.len(), 10, "pod {pod}");
        for entry in &batch.entries {
            let at: usize = std::str::from_utf8(&entry.key[4..])
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(at % 3, *pod as usize, "to its owner");
        }
    }
}

/// As `DataPlane`'s view: a participant takes a later routing from any reply, and moves its
/// keys with it — here from an answer about another key.
#[test]
fn a_participant_takes_a_later_routing_from_a_reply() {
    let first = Pods {
        pods: vec![0, 1],
        ..Pods::one()
    };
    let mut participant = Participant::new(7, CYCLE, first.clone(), FixedState::default()).unwrap();
    let mut pod = Owner::new(0, CYCLE);
    let (key, other): (&[u8], &[u8]) = (b"k", b"o");
    assert_eq!(
        participant.decide_all(&[(key, tenth())], 0),
        Decision::Admit
    );
    participant.on_cycle(CYCLE);
    settle(&mut participant, &mut pod, CYCLE);
    assert_eq!(participant.keys.get(key).unwrap().owner, Some(0));
    let later = Pods {
        epoch: 2,
        keyed: [(Box::<[u8]>::from(key), 1)].into(),
        ..first
    };
    assert_eq!(
        participant.decide_all(&[(other, tenth())], CYCLE),
        Decision::Admit
    );
    participant.on_cycle(2 * CYCLE);
    // Its report to pod 0, the owner; pod 1, the other pod named, polled beside it.
    let (_, exchange, batch) = participant
        .take_exchanges()
        .into_iter()
        .find(|(to, _, _)| *to == 0)
        .unwrap();
    let answers = pod.on_batch(batch, 2 * CYCLE);
    let mut reply = super::testing::reply(answers, |bytes| participant.hash(bytes));
    reply.routing = Some(later.clone());
    participant.on_reply_to(exchange, reply, 2 * CYCLE);
    assert_eq!(participant.routing(), &later);
    assert_eq!(participant.keys.get(key).unwrap().owner, Some(1), "moved");
}

/// As `DataPlane`'s: any number of limits is decided all or none, and the same key named
/// twice — a caller's mistake — is decided rather than refused.
#[test]
fn any_number_of_limits_is_decided_and_a_key_named_twice_is_no_panic() {
    let keys: Vec<Vec<u8>> = (0..5).map(|k| format!("limit-{k}").into_bytes()).collect();
    let mut participant = participant();
    let decide = |participant: &mut Participant<FixedState, Pods>, list: &[Vec<u8>]| {
        let under: Vec<(&[u8], Contract)> = list.iter().map(|key| (&key[..], tenth())).collect();
        participant.decide_all(&under, 0)
    };
    for count in 2..=5 {
        assert_eq!(
            decide(&mut participant, &keys[..count]),
            Decision::Admit,
            "{count}"
        );
    }
    let alone = |participant: &mut Participant<FixedState, Pods>, key: &[u8], most: usize| {
        (0..most)
            .filter(|_| participant.decide_all(&[(key, tenth())], 0) == Decision::Admit)
            .count()
    };
    // The fifth charged once of ten, the first four times.
    assert_eq!(alone(&mut participant, &keys[4], 20), 9);
    assert_eq!(
        decide(&mut participant, &keys),
        Decision::Refuse,
        "the fifth empty"
    );
    assert_eq!(alone(&mut participant, &keys[0], 20), 6, "none charged");
    let twice = [keys[1].clone(), keys[1].clone()];
    assert_eq!(decide(&mut participant, &twice), Decision::Admit);
}

/// As `DataPlane`'s: a key with room whose share of the cycle is spent waits for the next
/// cycle.
#[test]
fn a_key_refused_for_its_share_waits_for_the_next_cycle() {
    // A bucket of a hundred, which two data planes admitting share half each.
    let big = Contract {
        burst: NonZeroU64::new(100).unwrap(),
        ..tenth()
    };
    let key: &[u8] = b"k";
    let mut participant = participant();
    assert_eq!(participant.decide_all(&[(key, big)], 0), Decision::Admit);
    let entry = participant.entries(&[(key, big)]).remove(0);
    entry.others.store(1, Ordering::Release);
    let now = 3 * CYCLE;
    while participant.decide_all(&[(key, big)], now) == Decision::Admit {}
    let bucket = &entry.terms.bucket;
    assert!(
        bucket.admits(entry.snapshot().arrival, bucket.units(now)),
        "room in the bucket: refused for its share"
    );
    assert_eq!(
        longest(participant.waits(&[(key, big)], now)),
        Some((0, CYCLE))
    );
}

/// As `DataPlane`'s: past its capacity, a participant evicts the keys it used least recently
/// down to nine tenths of it, even one with hits still to be acknowledged, which are
/// forgiven. Keys of 8,000 bytes, each more than a twentieth of the tables, which hold the
/// first chunk of the polls' heap from the start: with smaller, no cap would be passed by all
/// five and have nine tenths of it hold two and not three.
#[test]
fn a_participant_past_its_capacity_evicts_the_least_recently_used() {
    let mut participant = participant();
    let mut pod = Owner::new(0, CYCLE);
    let keys: Vec<Vec<u8>> = (0..5)
        .map(|at| {
            let mut key = format!("k{at}").into_bytes();
            key.resize(8_000, b'.');
            key
        })
        .collect();
    for (at, key) in keys.iter().enumerate() {
        let now = at as u64 * MS;
        assert_eq!(
            participant.decide_all(&[(key, tenth())], now),
            Decision::Admit
        );
        participant.on_cycle(now);
        settle(&mut participant, &mut pod, now);
    }
    let each = kept_bytes(&keys[0]);
    // A cap whose nine tenths hold the tables and two keys and a half.
    let full = tables(&participant, &[]);
    assert_eq!(participant.holding(), full + 5 * each);
    participant.set_capacity((full + 2 * each + each / 2) * 10 / 9);
    participant.on_cycle(5 * MS);
    let kept = |participant: &Participant<FixedState, Pods>| -> Vec<bool> {
        keys.iter()
            .map(|key| participant.keys.get(key).is_some())
            .collect()
    };
    assert_eq!(kept(&participant), [false, false, false, true, true]);
    let left = tables(&participant, &[]);
    assert!(left < full, "those of the keys evicted given back");
    assert_eq!(participant.holding(), left + 2 * each);
    assert_eq!(participant.evicted(), 3);
    assert_eq!(participant.forgiven(), 0, "nothing outstanding");
    // The newest has two hits not yet acknowledged: room for less than one, and it goes,
    // its hits forgiven.
    for _ in 0..2 {
        assert_eq!(
            participant.decide_all(&[(&keys[4], tenth())], 6 * MS),
            Decision::Admit
        );
    }
    participant.set_capacity(each / 2);
    participant.on_cycle(6 * MS);
    assert_eq!(kept(&participant), [false; 5]);
    assert_eq!(participant.evicted(), 5);
    assert_eq!(participant.forgiven(), 2);
    assert_eq!(
        participant.holding(),
        participant.polls_after.bytes(),
        "the polls' first chunk alone"
    );
}

/// `clients` asking five times a second each at random, at twice their limit, their keys
/// `percent` of the cap from two seconds on, and `flood` keys never seen again made a cycle
/// from then: the fewest keys kept, the most held as a share of the cap, and what the clients
/// were admitted as a share of their limits, from the third second on.
fn past_the_cap(clients: u64, percent: u64, flood: u64) -> (usize, f64, f64) {
    let mut participant = one_in_flight();
    participant.set_scheduled(true);
    let mut pod = Owner::new(0, CYCLE);
    pod.set_life(1);
    let mut handles = Handles::new(participant.registry(), FixedState::default());
    let c = Contract {
        limit: NonZeroU64::new(5).unwrap(),
        window: NonZeroU64::new(2_000 * MS).unwrap(),
        burst: NonZeroU64::new(2).unwrap(),
    };
    let mut ask = |participant: &mut Participant<FixedState, Pods>, client: u64, now: u64| {
        let key = format!("client-{client}").into_bytes();
        if let Some(entry) = handles.get(&key).map(|held| Arc::clone(held.entry())) {
            let outcome = decide(&[&entry], now);
            if outcome.signal != 0 {
                participant.on_signals([entry]);
            }
            match outcome.local {
                Local::Admit => return true,
                Local::Refuse => return false,
                Local::Ask => {}
            }
        }
        let decision = participant.decide_all(&[(&key, c)], now);
        for entry in participant.entries(&[(&key, c)]) {
            handles.replace(Handle::new(entry));
        }
        if client.is_multiple_of(8) {
            handles.prune_next();
        }
        decision == Decision::Admit
    };
    let (mut random, mut cap) = (88_172_645_463_325_252_u64, 0);
    let (mut kept, mut peak, mut admitted) = (usize::MAX, 0, 0_u64);
    for tick in 1..=600 {
        let now = tick * CYCLE;
        for n in 0..if tick == 1 { clients } else { clients / 20 } {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let client = if tick == 1 { n } else { random % clients };
            let admits = ask(&mut participant, client, now);
            admitted += u64::from(admits && tick > 300);
        }
        if tick == 200 {
            cap = participant.holding() * 100 / percent;
            participant.set_capacity(cap);
        }
        if tick > 200 {
            for n in 0..flood {
                ask(&mut participant, clients + tick * flood + n, now);
            }
        }
        participant.on_cycle(now);
        for (_, exchange, batch) in participant.take_exchanges() {
            participant.on_answers_to(exchange, pod.on_batch(in_order(batch), now), now);
        }
        if tick > 300 {
            kept = kept.min(participant.key_count());
            peak = peak.max(participant.holding());
        }
    }
    assert!(participant.evicted() > 0, "past the cap");
    // Three seconds at half of five a second.
    let limits = clients * 3 * 5 / 2;
    let (peak, admitted) = (peak as f64 / cap as f64, admitted as f64 / limits as f64);
    println!("kept {kept}, held {peak:.2} of the cap, admitted {admitted:.2} of the limits");
    (kept, peak, admitted)
}

/// With a few more keys in use than its cap holds, a participant evicts a few and goes on
/// limiting: each client evicted that asks again is made again, and room left for every key so
/// made evicted more, until every key went every cycle and nothing was limited.
#[test]
fn a_few_more_keys_in_use_than_the_cap_holds_do_not_evict_the_rest() {
    let (kept, peak, admitted) = past_the_cap(4_000, 110, 0);
    assert!(kept > 2_000, "{kept} of 4,000 clients kept");
    assert!(peak < 1.1, "{peak:.2} of the cap held");
    assert!(admitted < 1.2, "{admitted:.2} of the limits admitted");
}

/// Clients whose keys take half the cap are limited still under a flood of new keys, as many
/// a second as the cap holds, and what is held stays within the half again set aside.
#[test]
fn a_flood_of_new_keys_does_not_evict_the_clients_in_use() {
    let (_, peak, admitted) = past_the_cap(4_000, 50, 80);
    assert!(peak < 1.5, "{peak:.2} of the cap held");
    assert!(admitted < 1.2, "{admitted:.2} of the limits admitted");
}

/// New keys whose clients reach every worker, for ten seconds, and then clients at ten times
/// their limit: no cycle evicts every key, during or after, and the clients are held to their
/// limit. The tables alone once took nine tenths of the cap and never shrank, so that every
/// cycle evicted every key from then on and nothing was limited.
#[test]
fn a_flood_of_keys_met_by_every_worker_leaves_the_rest_limited() {
    let mut participant = one_in_flight();
    participant.set_scheduled(true);
    participant.set_capacity(4 << 20);
    let mut pod = Owner::new(0, CYCLE);
    pod.set_life(1);
    let registry = participant.registry();
    let mut workers: Vec<_> = (0..32)
        .map(|_| Handles::new(participant.registry(), FixedState::default()))
        .collect();
    let c = Contract {
        limit: NonZeroU64::new(60).unwrap(),
        window: NonZeroU64::new(60_000 * MS).unwrap(),
        burst: NonZeroU64::new(60).unwrap(),
    };
    // A worker's request, as the proxy decides it: a key it holds no live handle to found in
    // the registry or made there.
    let ask = |participant: &mut Participant<FixedState, Pods>,
               handles: &mut Handles<FixedState>,
               key: &str,
               now: u64| {
        let key = key.as_bytes();
        let live = handles.get(key).map(|held| Arc::clone(held.entry()));
        let entry = live.filter(|entry| !entry.closed()).unwrap_or_else(|| {
            let (entry, made) = registry.find_or_make(key, c, CYCLE, now).unwrap();
            if made {
                participant.adopt(Arc::clone(&entry));
            }
            handles.replace(Handle::new(Arc::clone(&entry)));
            entry
        });
        let outcome = decide(&[&entry], now);
        if outcome.signal != 0 {
            participant.on_signals([entry]);
        }
        outcome.local == Local::Admit
    };
    // The workers' turns over a cycle, and the cycle: whether it evicted every key.
    let mut turn = |participant: &mut Participant<FixedState, Pods>,
                    workers: &mut Vec<Handles<FixedState>>,
                    tick: u64| {
        if tick % 25 < 16 {
            for worker in workers {
                worker.prune_next();
            }
        }
        let (held, before) = (participant.key_count() as u64, participant.evicted());
        participant.on_cycle(tick * CYCLE);
        for (_, exchange, batch) in participant.take_exchanges() {
            let answers = pod.on_batch(in_order(batch), tick * CYCLE);
            participant.on_answers_to(exchange, answers, tick * CYCLE);
        }
        held > 0 && participant.evicted() - before >= held
    };
    for tick in 1..=1_000 {
        for n in 0..16 {
            let name = format!("new-{tick}-{n}");
            for worker in &mut workers {
                ask(&mut participant, worker, &name, tick * CYCLE);
            }
        }
        assert!(
            !turn(&mut participant, &mut workers, tick),
            "every key evicted at cycle {tick}"
        );
    }
    assert!(participant.evicted() > 0, "past the cap");
    let (clients, seconds) = (2_000, 10);
    let mut admitted = 0;
    for tick in 1_001..=1_000 + seconds * 100 {
        for client in (0..clients).filter(|client| (client + tick) % 10 == 0) {
            let worker = usize::try_from((client + tick) / 10 % 32).unwrap();
            let name = format!("client-{client}");
            let worker = &mut workers[worker];
            admitted += u64::from(ask(&mut participant, worker, &name, tick * CYCLE));
        }
        assert!(
            !turn(&mut participant, &mut workers, tick),
            "every key evicted at cycle {tick}"
        );
    }
    tables(&participant, &workers);
    // The slack lets one more through than the bucket refills to.
    let limit = clients * (60 + seconds + 1);
    assert!(admitted <= limit, "{admitted} admitted of {limit}");
}

/// With many keys, a participant finds where eviction stops from a sample of its shards,
/// each key read counted for the shards not read: it still takes the least recently used,
/// and as many as the cap needs to within a twentieth.
#[test]
fn a_participant_evicting_from_a_sample_takes_the_least_recently_used_and_about_as_many() {
    let mut participant = participant();
    let c = contract(100, 10);
    let keys = cutoff::SAMPLED_FROM as u64;
    let name = |n: u64| format!("key{n:08}").into_bytes();
    // Last asked for 0 to 15 ms in, mixed over the keys.
    let asked = |n: u64| (n.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 60) * MS;
    for n in 0..keys {
        participant.ensure(&name(n), c, asked(n));
    }
    assert!(
        cutoff::stride(participant.key_count()) > 1,
        "read from a sample"
    );
    let each = kept_bytes(&name(0));
    let room = keys / 2;
    participant.set_capacity((participant.tables() + room * each + each / 2) * 10 / 9);
    participant.on_cycle(20 * MS);
    let kept = participant.key_count() as u64;
    assert!(
        kept.abs_diff(room) <= room / 20,
        "kept {kept} keys, room for {room}"
    );
    let participant = &participant;
    let asked_of = |kept: bool| {
        (0..keys)
            .filter(move |n| participant.keys.get(&name(*n)).is_some() == kept)
            .map(asked)
    };
    // Least recently used: every key evicted asked for before any kept.
    let (latest_evicted, earliest_kept) = (asked_of(false).max(), asked_of(true).min());
    assert!(
        latest_evicted <= earliest_kept,
        "evicted keys asked for up to {latest_evicted:?}, kept from {earliest_kept:?}"
    );
}

/// As `DataPlane`'s: exchanges overlapping, a bucket of one that refills faster than a round
/// trip: requests at exactly the rate are admitted, the owner holding what it admits for
/// their hits. A case pinned from a failure.
#[test]
fn a_client_at_exactly_its_rate_is_admitted_with_exchanges_overlapping() {
    let n = |n| NonZeroU64::new(n).unwrap();
    let interval = 11 * MS + 1;
    let c = Contract {
        limit: n(1),
        window: n(interval),
        burst: n(1),
    };
    let times = [
        interval,
        2 * interval,
        3 * interval,
        4 * interval,
        176_494_783,
        309_000_000,
        309_000_000 + interval,
    ];
    let decided = decided_over_round_trips(c, &times, 4_773_750, 266_466);
    assert_eq!(decided, [Some(true); 7]);
}

/// A batch's ages count back from when it was made, the latest anything joined it: entries
/// that joined earlier age with it.
#[test]
fn a_batch_ages_what_joined_it_earlier() {
    let mut queued = Queued::default();
    queued.at(10 * MS).entries.push(BatchEntry {
        key: b"k"[..].into(),
        contract: tenth(),
        report: Unseen {
            sequence: 1,
            count: 1,
            admitted: 4 * MS,
            first: 10 * MS,
            last: 10 * MS,
        }
        .report(0, 10 * MS),
    });
    queued.at(25 * MS);
    queued.at(20 * MS);
    let batch = queued.batch(100, CYCLE);
    assert_eq!(batch.made, 25 * MS);
    assert!(matches!(batch.entries[0].report, Report::Hits { age, .. } if age == 21 * MS));
}

/// What is queued for a pod goes a piece at a time: its entries in the order they were
/// queued, each piece no bigger than [`PIECE_BYTES`], and everything once.
#[test]
fn a_piece_takes_no_more_than_fits() {
    let key = |n: usize| -> Box<[u8]> {
        let mut key = vec![b'k'; 1_000];
        key[..8].copy_from_slice(&(n as u64).to_be_bytes());
        key.into()
    };
    let mut queued = Queued::default();
    let entries: Vec<BatchEntry> = (0..3_000)
        .map(|n| BatchEntry {
            key: key(n),
            contract: tenth(),
            report: Report::Hits {
                sequence: 1,
                count: 1,
                seen: 0,
                age: 0,
            },
        })
        .collect();
    for entry in entries.iter().cloned() {
        queued.at(10 * MS).push_entry(entry);
    }
    let whole: usize = entries.iter().map(BatchEntry::bytes).sum();
    assert!(whole > 3 * PIECE_BYTES, "{whole}: more than three pieces");
    let mut pieces = Vec::new();
    while !queued.is_empty() {
        let piece = queued.take_piece(100, CYCLE);
        assert!(piece.bytes() <= PIECE_BYTES, "{}", piece.bytes());
        assert_eq!((piece.from, piece.made), (100, 10 * MS));
        pieces.push(piece);
    }
    assert_eq!(pieces.len(), 4);
    let sent: Vec<BatchEntry> = pieces.into_iter().flat_map(|piece| piece.entries).collect();
    assert_eq!(sent, entries, "every entry once, in order");
}

/// A piece takes at least one thing, however big: an entry bigger than a piece goes alone,
/// not never.
#[test]
fn a_piece_takes_an_entry_bigger_than_itself_alone() {
    let mut queued = Queued::default();
    for key in [vec![b'a'; 2 * PIECE_BYTES], vec![b'b'; 10]] {
        queued.push_entry(BatchEntry {
            key: key.into(),
            contract: tenth(),
            report: Report::Poll,
        });
    }
    let first = queued.take_piece(100, CYCLE);
    assert_eq!(first.entries.len(), 1);
    assert_eq!(first.entries[0].key.len(), 2 * PIECE_BYTES);
    let second = queued.take_piece(100, CYCLE);
    assert_eq!(&*second.entries[0].key, b"bbbbbbbbbb");
    assert!(queued.is_empty());
}

/// What is kept beside each entry goes with it, piece by piece: split over several pieces, the
/// queue hands each entry's out beside it, in order.
#[test]
fn what_is_kept_beside_an_entry_goes_with_it_piece_by_piece() {
    let mut queued: Queued<u64> = Queued::default();
    let count = 3 * PIECE_BYTES / 100;
    for n in 0..count as u64 {
        let entry = BatchEntry {
            key: format!("{n:090}").into_bytes().into(),
            contract: tenth(),
            report: Report::Poll,
        };
        queued.push_keyed(entry, n);
    }
    let mut pieces = 0;
    let mut next = 0;
    while !queued.is_empty() {
        let (piece, keyed) = queued.take_keyed(100, CYCLE);
        assert_eq!(piece.entries.len(), keyed.len());
        for (entry, kept) in piece.entries.iter().zip(&keyed) {
            assert_eq!(*kept, next);
            assert_eq!(&*entry.key, format!("{next:090}").as_bytes());
            next += 1;
        }
        pieces += 1;
    }
    assert!(pieces > 1, "the queue split into pieces");
    assert_eq!(next, count as u64);
}

/// A refused request waits as long as the longest of its keys, as the proxy reads it from the
/// entries ([`waits`], [`longest`]): its bucket's refill to one, the latest when several
/// refuse, whatever their order; that key named, the first of those that wait as long. The
/// participant keeps time in units of 2^-16 of a contract's interval and pads a wait by two
/// of them so that it is never short (`rate::WAIT_SLACK`): never shorter than the exact one,
/// and at most those two units and under one of rounding longer.
#[test]
fn a_refused_request_waits_for_the_latest_of_its_keys() {
    let fast = tenth();
    let slow = Contract {
        limit: NonZeroU64::new(10).unwrap(),
        ..tenth()
    };
    // No pods: each key decided where it is met.
    let mut participant: Participant<FixedState, Pods> =
        Participant::new(7, CYCLE, Pods::none(), FixedState::default()).unwrap();
    let (a, b): (&[u8], &[u8]) = (b"a", b"b");
    let unit = |c: Contract| (c.window.get() / c.limit).div_ceil(1 << 16);
    let interval = |c: Contract| c.window.get() / c.limit;
    let wait = |participant: &Participant<FixedState, Pods>, keys: &[(&[u8], Contract)]| {
        let entries = participant.entries(keys);
        let refs: Vec<&Entry> = entries.iter().map(|entry| &**entry).collect();
        longest(waits(&refs, 0))
    };
    let within = |got: Option<(usize, u64)>, at: usize, c: Contract, said: &str| {
        let exact = interval(c) - crate::SLACK;
        let (place, waits) = got.unwrap_or_else(|| panic!("{said}: no wait"));
        assert_eq!(place, at, "{said}: the key named");
        assert!(
            (exact..=exact + 3 * unit(c)).contains(&waits),
            "{said}: {waits} against {exact}, a unit {}",
            unit(c)
        );
    };
    let both = [(a, fast), (b, slow)];
    assert_eq!(participant.decide_all(&both, 0), Decision::Admit);
    assert_eq!(wait(&participant, &both), None, "both admit");
    while participant.decide_all(&[(a, fast)], 0) == Decision::Admit {}
    within(wait(&participant, &both), 0, fast, "the one refusing");
    within(
        wait(&participant, &[(a, fast), (a, fast)]),
        0,
        fast,
        "the first",
    );
    while participant.decide_all(&[(b, slow)], 0) == Decision::Admit {}
    within(wait(&participant, &both), 1, slow, "the latest");
    within(
        wait(&participant, &[(b, slow), (a, fast)]),
        0,
        slow,
        "whatever the order",
    );
}
