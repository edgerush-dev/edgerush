//! What a quiet process freed is handed back to the system within seconds (#814). A test
//! binary of its own: the hand-back, once started, runs for the rest of the process.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    reason = "test set-up: the helpers around the tests fail them the way the tests would"
)]

mod quiet;

use quiet::{TAKEN, burst, resident};
use std::thread;
use std::time::{Duration, Instant};

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// With the hand-back started, a burst that a thread freed and went quiet after is held as it
/// is freed, then handed back within seconds: the process is back to what it held before,
/// but for a little mimalloc keeps of its own.
#[test]
fn what_a_quiet_thread_freed_is_handed_back_within_seconds() {
    edgerush_allocator::hand_back_freed_memory(&ALLOCATOR).unwrap();
    let before = resident();
    let quiet = burst();
    let held = resident();
    assert!(
        held >= before + TAKEN * 3 / 4,
        "the burst is held as it is freed: {before} bytes before it, {held} as it is freed"
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut now = held;
    while now > before + TAKEN / 8 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
        now = resident();
    }
    assert!(
        now <= before + TAKEN / 8,
        "handed back: {before} bytes before the burst, {held} as it was freed, {now} 10 s on"
    );
    drop(quiet);
}

/// Started twice, it starts one thread.
#[test]
fn it_starts_once_for_the_process() {
    edgerush_allocator::hand_back_freed_memory(&ALLOCATOR).unwrap();
    edgerush_allocator::hand_back_freed_memory(&ALLOCATOR).unwrap();
    // A thread names itself as it starts, which may come after the call has returned: the
    // first is waited for, and a second, had one been made, given as long again to show.
    let began = Instant::now();
    while threads_named("allocator") == 0 && began.elapsed() < Duration::from_secs(10) {
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(began.elapsed() + Duration::from_millis(100));
    assert_eq!(threads_named("allocator"), 1);
}

/// How many of the process's threads have this name.
fn threads_named(name: &str) -> usize {
    std::fs::read_dir("/proc/self/task")
        .unwrap()
        .filter(|task| {
            let comm = task.as_ref().unwrap().path().join("comm");
            std::fs::read_to_string(comm).is_ok_and(|named| named.trim_end() == name)
        })
        .count()
}
