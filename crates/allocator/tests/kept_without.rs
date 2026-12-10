//! Why the hand-back is there: mimalloc alone keeps what a quiet process freed (#814). A
//! test binary of its own, the hand-back never started in it. Should mimalloc come to hand
//! such memory back by itself, this fails, and the hand-back may no longer be needed.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    reason = "test set-up: the helpers around the tests fail them the way the tests would"
)]

mod quiet;

use quiet::{TAKEN, burst, resident};
use std::thread;
use std::time::Duration;

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// A burst that a thread freed and went quiet after is still held seconds later, past
/// mimalloc's 1 s wait before it may hand a freed range back.
#[test]
fn mimalloc_alone_keeps_what_a_quiet_thread_freed() {
    let before = resident();
    let quiet = burst();
    thread::sleep(Duration::from_secs(3));
    let after = resident();
    assert!(
        after >= before + TAKEN * 3 / 4,
        "kept: {before} bytes before the burst, {after} 3 s after it was freed"
    );
    drop(quiet);
}
