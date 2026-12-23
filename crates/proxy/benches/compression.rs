//! Instruction counts for compressing an answer's body on its way to the client
//! ([03 §5](../../../docs/03-data-plane.md)): the compressor made and charged for, the body
//! compressed, and what comes out taken, as its connection's driver takes it.
//!
//! Linux only (valgrind):
//! `cargo bench -p edgerush-proxy --features fuzzing --bench compression`, see the
//! repository README.

#![allow(
    missing_docs,
    reason = "the iai-callgrind macros generate public items without docs"
)]

/// What is measured runs on the binary's allocator (`edgerush`'s `main.rs`), as a data
/// plane does, not the system's.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use bytes::Bytes;
use edgerush_bench_support::warmed;
use edgerush_filters::compression::Coding;
use edgerush_proxy::compression::driven::{Answer, compressed};
use iai_callgrind::{library_benchmark, library_benchmark_group, main};
use std::fmt::Write as _;
use std::hint::black_box;

/// JSON of `size` bytes, in frames of at most `frame`, the backend pausing after each where
/// it is `slow`, to go in `coding`.
fn json(coding: Coding, size: usize, frame: usize, slow: bool) -> Answer {
    let mut body = String::new();
    let mut at = 0_u64;
    while body.len() < size {
        let id = at * 7919 % 100_003;
        write!(
            body,
            "{{\"id\":{id},\"name\":\"item {at}\",\"open\":true}},\n"
        )
        .expect("written");
        at += 1;
    }
    let body = Bytes::from(body).slice(..size);
    let frames = (0..size)
        .step_by(frame)
        .map(|from| body.slice(from..size.min(from + frame)))
        .collect();
    Answer::new(coding, frames, slow)
}

// The least answer compressed by default; one of 64 KiB in the frames an upstream's reads
// make, and the same from a backend that pauses after each KiB, each pause a flush.
#[library_benchmark]
#[bench::least(warmed(json(Coding::Gzip, 1024, 16 * 1024, false)))]
#[bench::kib_64(warmed(json(Coding::Gzip, 64 * 1024, 16 * 1024, false)))]
#[bench::pausing(warmed(json(Coding::Gzip, 64 * 1024, 1024, true)))]
fn gzip(answer: Answer) -> usize {
    compressed(black_box(answer))
}

#[library_benchmark]
#[bench::least(warmed(json(Coding::Zstd, 1024, 16 * 1024, false)))]
#[bench::kib_64(warmed(json(Coding::Zstd, 64 * 1024, 16 * 1024, false)))]
#[bench::pausing(warmed(json(Coding::Zstd, 64 * 1024, 1024, true)))]
fn zstd(answer: Answer) -> usize {
    compressed(black_box(answer))
}

library_benchmark_group!(name = compression; benchmarks = gzip, zstd);
main!(library_benchmark_groups = compression);
