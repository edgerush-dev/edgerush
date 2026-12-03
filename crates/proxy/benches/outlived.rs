//! Instruction counts for letting go of memory a frame cut from it still holds
//! ([14 §3](../../../docs/14-downstream-server.md)): a read block whose frames a request's
//! body kept, as a retry's recording or the HTTP/1 upstream's keeping does, let go of while
//! they are still held. Each one let go of looks at the two that have waited longest, and
//! frees those nothing holds any more.
//!
//! Linux only (valgrind):
//! `cargo bench -p edgerush-proxy --features fuzzing --bench outlived`, see the repository
//! README.

#![allow(
    missing_docs,
    reason = "the iai-callgrind macros generate public items without docs"
)]

/// What is measured runs on the binary's allocator (`edgerush`'s `main.rs`), as a data
/// plane does, not the system's.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use bytes::{Bytes, BytesMut};
use edgerush_bench_support::warmed;
use edgerush_proxy::storage::Storage;
use iai_callgrind::{library_benchmark, library_benchmark_group, main};
use std::collections::VecDeque;
use std::hint::black_box;
use std::rc::Rc;

/// Blocks let go of, one after another.
const TURNS: usize = 100;

/// The memory let go of, smaller than a read block. Its size changes nothing the list does,
/// and a block's would count mostly the zeroing of a block made again: freed at once here,
/// its memory comes back to be set to zeros, where memory never freed is fresh from the
/// system, whose zeroing and page faults this count does not see. What that trade costs a
/// worker under load is for the macro benchmark (bench/run.sh) to say.
const BLOCK: usize = 64;

/// A worker's storage with `held` blocks let go of and waiting, each on a frame cut from
/// it, and the frames, oldest first.
fn waiting(held: usize) -> (Rc<Storage>, VecDeque<Bytes>) {
    let storage = Storage::new(1 << 30);
    let mut frames = VecDeque::with_capacity(held + TURNS);
    for _ in 0..held {
        frames.push_back(let_go(&storage));
    }
    (storage, frames)
}

/// A block let go of with a frame cut from it, and the frame.
fn let_go(storage: &Rc<Storage>) -> Bytes {
    let mut charge = storage.reserve(BLOCK).expect("room under the limit");
    let mut memory = BytesMut::zeroed(BLOCK);
    let frame = memory.split_to(BLOCK / 2).freeze();
    charge.outlive(memory);
    frame
}

// Requests in a steady stream, each keeping its frames until the one `held` before it has
// gone: the oldest frame goes, and another block is let go of.
#[library_benchmark]
#[bench::few_held(warmed(waiting(16)))]
#[bench::many_held(warmed(waiting(256)))]
fn in_turn(
    (storage, mut frames): (Rc<Storage>, VecDeque<Bytes>),
) -> (Rc<Storage>, VecDeque<Bytes>) {
    for _ in 0..TURNS {
        drop(frames.pop_front());
        frames.push_back(let_go(black_box(&storage)));
    }
    (storage, frames)
}

// The same, and then the worker's sweep: all it costs to let those blocks go, wherever the
// freeing is done.
#[library_benchmark]
#[bench::few_held(warmed(waiting(16)))]
#[bench::many_held(warmed(waiting(256)))]
fn in_turn_then_swept(
    (storage, mut frames): (Rc<Storage>, VecDeque<Bytes>),
) -> (Rc<Storage>, VecDeque<Bytes>) {
    for _ in 0..TURNS {
        drop(frames.pop_front());
        frames.push_back(let_go(black_box(&storage)));
    }
    storage.sweep();
    (storage, frames)
}

library_benchmark_group!(
    name = outlived;
    benchmarks = in_turn, in_turn_then_swept
);
main!(library_benchmark_groups = outlived);
