//! What EdgeRush's micro-benchmarks share (10 §3). Benchmark-only: no binary builds it.
//!
//! The benchmarks run on the binaries' allocator, mimalloc, and count one call under
//! Callgrind. A thread serving requests has a page with room in every class it allocates
//! from; a benchmark's thread has only what its setup happened to allocate, so a measured
//! allocation that comes first in its class counts mimalloc fetching a fresh page from its
//! arena, some 2,000 instructions that serving seldom pays. A benchmark whose measured code
//! allocates takes its input through [`warmed`].

#[cfg(test)]
mod tests;

use std::hint::black_box;

/// The largest class warmed: past mimalloc's medium blocks (about 84 KiB) a block takes a
/// page of its own, which serving pays for too.
const LARGEST: usize = 64 << 10;

/// The block sizes of mimalloc's classes up to [`LARGEST`]: 8 bytes, then steps of 16 to 64,
/// then four to each doubling.
fn classes() -> impl Iterator<Item = usize> {
    [8, 16, 32, 48, 64]
        .into_iter()
        .chain((6..LARGEST.ilog2()).flat_map(|shift| {
            let doubling = 1_usize << shift;
            (1..=4).map(move |quarter| doubling + quarter * doubling / 4)
        }))
}

/// `value`, with the allocator warmed after it was made: every class up to 64 KiB left with
/// a page in use that has a block free. Wrap what a benchmark's setup makes last in it, as
/// in `#[bench::found(warmed(registry(true)))]`, so that nothing the setup allocates
/// afterwards fills those pages again; a benchmark with no input takes `warmed(())`.
///
/// Each class gets three blocks, of which the middle one is freed and the other two are
/// kept for the life of the process. Allocating and freeing one block would not do:
/// mimalloc gives a page left empty back to its arena a few slow-path calls later, and a
/// block freed on its own thread goes to a list its fast path does not read. Whichever
/// pages the three came from (the one in use, or a fresh one when it filled), the freed
/// block leaves room in a page that a kept one holds, so that page is never empty and
/// never given back.
pub fn warmed<T>(value: T) -> T {
    for size in classes() {
        let kept = black_box(Vec::<u8>::with_capacity(size));
        let freed = black_box(Vec::<u8>::with_capacity(size));
        let also_kept = black_box(Vec::<u8>::with_capacity(size));
        drop(freed);
        std::mem::forget(kept);
        std::mem::forget(also_kept);
    }
    value
}
