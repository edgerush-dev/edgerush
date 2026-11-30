//! Instruction counts for local mode's decision on the request path (03 §2: at most 150 ns
//! for an existing key): a worker deciding on a key it holds a handle to, admitted and
//! refused, among a thousand other keys; under two and three limits; and meeting a key it
//! holds no handle to, in a registry of a hundred thousand: found, and made. And the same
//! decision under a fixed window, admitted and refused; and under a rolling window, admitted,
//! and refused just after a burst filled its newest slot: the first refusal, which scans the
//! ring for its wait, and one after, which reads it from the hint, at 1,000 slots and at 60;
//! and admitted when its key comes back half a window on, its decision taking off half the
//! ring, and two windows on, emptying all of it.
//!
//! Every limit is handed over as a `Limit`, as the proxy hands it: the decision built for
//! a `Contract`, a `Window` or a `Rolling` is another function, which the proxy never runs
//! and the compiler inlines otherwise (GitHub #400).
//!
//! Linux only (valgrind): `cargo bench -p edgerush-ratelimit --bench local`, see the
//! repository README.

#![allow(
    missing_docs,
    reason = "the iai-callgrind macros generate public items without docs"
)]

/// What is measured runs on the binary's allocator (`edgerush`'s `main.rs`), as a data
/// plane does, not the system's.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use edgerush_bench_support::warmed;
use edgerush_ratelimit::local::{Decision, Handles, Limit, Local, Rolling, Window};
use edgerush_ratelimit::service::{Contract, Keyed};
use iai_callgrind::{library_benchmark, library_benchmark_group, main};
use std::hint::black_box;
use std::num::NonZeroU64;

const MS: u64 = 1_000_000;
/// A key as the proxy makes it: the rule's name, a zero, and an API key's value.
const KEY: &[u8] = b"api/0\0c3b2a1f0-9e8d-4c7b-a6f5-e4d3c2b1a0f9";
/// The same client's keys under a route's limit and one over the whole data plane.
const ROUTE: &[u8] = b"orders\0c3b2a1f0-9e8d-4c7b-a6f5-e4d3c2b1a0f9";
const GLOBAL: &[u8] = b"global\0c3b2a1f0-9e8d-4c7b-a6f5-e4d3c2b1a0f9";

fn contract(burst: u64) -> Limit {
    let n = |n| NonZeroU64::new(n).unwrap_or(NonZeroU64::MIN);
    Limit::Bucket(Contract {
        limit: n(100),
        window: n(1_000 * MS),
        burst: n(burst),
    })
}

fn hasher() -> Keyed {
    Keyed::new([0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210])
}

/// The registry and a worker's handles, boxed, so that handing them to what is measured
/// copies no more than a pointer.
type Worker = Box<(Local<Keyed>, Handles<Keyed>)>;

/// A worker holding handles to a thousand keys and `KEY`, `ROUTE` and `GLOBAL`, each asked
/// about once.
fn held(burst: u64) -> (Worker, Limit) {
    let mut worker: Worker = Box::new((Local::new(hasher()), Handles::new(hasher())));
    let contract = contract(burst);
    let keys = (0..1_000).map(|k| format!("api/0\0key-{k}").into_bytes());
    for key in keys.chain([KEY, ROUTE, GLOBAL].map(<[u8]>::to_vec)) {
        let (local, handles) = &mut *worker;
        local.decide(handles, &[(&key, contract)], 0);
    }
    (worker, contract)
}

#[library_benchmark]
#[bench::admitted(held(100))]
#[bench::refused_empty(held(1))]
fn decide(setup: (Worker, Limit)) -> (Decision, Worker) {
    let (mut worker, contract) = setup;
    let (local, handles) = &mut *worker;
    let decision = local.decide(handles, black_box(&[(KEY, contract)]), black_box(MS));
    // Handed back, so that its keys are freed outside what is measured.
    (decision, worker)
}

/// A worker holding handles to a thousand windows of `limit` a second and `KEY`'s, each
/// asked about once, at the time the decision measured is made.
fn held_window(limit: u64) -> (Worker, Limit) {
    let n = |n| NonZeroU64::new(n).unwrap_or(NonZeroU64::MIN);
    let window = Limit::FixedWindow(Window {
        limit: n(limit),
        window: n(1_000 * MS),
    });
    let mut worker: Worker = Box::new((Local::new(hasher()), Handles::new(hasher())));
    let keys = (0..1_000).map(|k| format!("api/0\0key-{k}").into_bytes());
    for key in keys.chain([KEY.to_vec()]) {
        let (local, handles) = &mut *worker;
        local.decide(handles, &[(&key, window)], MS);
    }
    (worker, window)
}

#[library_benchmark]
#[bench::admitted(held_window(100))]
#[bench::refused(held_window(1))]
fn decide_window(setup: (Worker, Limit)) -> (Decision, Worker) {
    let (mut worker, window) = setup;
    let (local, handles) = &mut *worker;
    let decision = local.decide(handles, black_box(&[(KEY, window)]), black_box(MS));
    (decision, worker)
}

/// When the rolling windows are decided: some windows on from the clock's origin, so that a
/// window's slots all lie after it.
const LATER: u64 = 10_000 * MS;

/// A worker holding handles to a thousand rolling windows of `limit` a second in `slots`
/// slots and `KEY`'s, each asked about once at `LATER`, the decision measured made then; and,
/// if `hinted`, `KEY` asked once more, refused, so that its hint holds its newest slot.
fn held_rolling(limit: u64, slots: u64, hinted: bool) -> (Worker, Limit) {
    let n = |n| NonZeroU64::new(n).unwrap_or(NonZeroU64::MIN);
    let rolling = Limit::RollingWindow(Rolling {
        limit: n(limit),
        window: n(1_000 * MS),
        slots: n(slots),
    });
    let mut worker: Worker = Box::new((Local::new(hasher()), Handles::new(hasher())));
    let keys = (0..1_000).map(|k| format!("api/0\0key-{k}").into_bytes());
    for key in keys.chain([KEY.to_vec()]) {
        let (local, handles) = &mut *worker;
        local.decide(handles, &[(&key, rolling)], LATER);
    }
    if hinted {
        let (local, handles) = &mut *worker;
        local.decide(handles, &[(KEY, rolling)], LATER);
    }
    (worker, rolling)
}

#[library_benchmark]
#[bench::admitted(held_rolling(100, 1_000, false))]
#[bench::refused_scanning(held_rolling(1, 1_000, false))]
#[bench::refused_hinted(held_rolling(1, 1_000, true))]
#[bench::refused_scanning_60(held_rolling(1, 60, false))]
#[bench::refused_hinted_60(held_rolling(1, 60, true))]
fn decide_rolling(setup: (Worker, Limit)) -> (Decision, Worker) {
    let (mut worker, rolling) = setup;
    let (local, handles) = &mut *worker;
    let decision = local.decide(handles, black_box(&[(KEY, rolling)]), black_box(LATER));
    (decision, worker)
}

/// `held_rolling`'s worker, and when its key comes back: `gap` after `LATER`.
fn back_after(gap: u64) -> (Worker, Limit, u64) {
    let (worker, rolling) = held_rolling(100, 1_000, false);
    (worker, rolling, LATER + gap)
}

#[library_benchmark]
#[bench::half_a_window(back_after(500 * MS))]
#[bench::two_windows(back_after(2_000 * MS))]
fn decide_rolling_back(setup: (Worker, Limit, u64)) -> (Decision, Worker) {
    let (mut worker, rolling, at) = setup;
    let (local, handles) = &mut *worker;
    let decision = local.decide(handles, black_box(&[(KEY, rolling)]), black_box(at));
    (decision, worker)
}

#[library_benchmark]
#[bench::two(held(100), 2)]
#[bench::three(held(100), 3)]
fn decide_all(setup: (Worker, Limit), limits: usize) -> (Decision, Worker) {
    let (mut worker, contract) = setup;
    let (local, handles) = &mut *worker;
    let keys = [(KEY, contract), (ROUTE, contract), (GLOBAL, contract)];
    let decision = local.decide(handles, black_box(&keys[..limits]), black_box(MS));
    (decision, worker)
}

/// A registry of a hundred thousand keys, `KEY` among them unless said, made through another
/// worker's handles, and a worker with none. The other's handles are handed on, boxed, as
/// `Worker` is: dropped here, their tables would be freed just before what is measured, and
/// an allocator may leave work from a free to the next allocation (under glibc, sorting the
/// freed blocks cost more instructions than making the key itself, GitHub #222).
fn registry(with_key: bool) -> (Worker, Limit, Box<Handles<Keyed>>) {
    let mut worker: Worker = Box::new((Local::new(hasher()), Handles::new(hasher())));
    let contract = contract(100);
    let mut other = Box::new(Handles::new(hasher()));
    let (local, _) = &mut *worker;
    let keys = (0..100_000).map(|k| format!("api/0\0key-{k}").into_bytes());
    for key in keys.chain(with_key.then(|| KEY.to_vec())) {
        local.decide(&mut other, &[(&key, contract)], 0);
    }
    (worker, contract, other)
}

#[library_benchmark]
#[bench::found(warmed(registry(true)))]
#[bench::made(warmed(registry(false)))]
fn first_meeting(
    setup: (Worker, Limit, Box<Handles<Keyed>>),
) -> (Decision, Worker, Box<Handles<Keyed>>) {
    let (mut worker, contract, other) = setup;
    let (local, handles) = &mut *worker;
    let decision = local.decide(handles, black_box(&[(KEY, contract)]), black_box(MS));
    // Handed back with the rest, so that the other's handles are freed outside what is
    // measured too.
    (decision, worker, other)
}

library_benchmark_group!(
    name = local;
    benchmarks = decide, decide_window, decide_rolling, decide_rolling_back, decide_all,
        first_meeting
);
main!(library_benchmark_groups = local);
