//! Instruction counts for what a listener that traces asks of every request: the
//! `traceparent` it came with read, and the one it goes on with written.
//!
//! Linux only (valgrind): `cargo bench -p edgerush-filters`, see the repository README.

#![allow(
    missing_docs,
    reason = "the iai-callgrind macros generate public items without docs"
)]

/// What is measured runs on the binary's allocator (`edgerush`'s `main.rs`), as a data
/// plane does, not the system's.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use edgerush_bench_support::warmed;
use edgerush_filters::trace_context::{SpanId, TraceId, TraceParent, parse};
use http::header::HeaderValue;
use iai_callgrind::{library_benchmark, library_benchmark_group, main};
use std::hint::black_box;

const CAME: &[u8] = b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

#[library_benchmark]
fn read() -> Option<TraceParent> {
    parse(black_box(CAME))
}

#[library_benchmark]
#[bench::warm(warmed(()))]
fn written(_warmed: ()) -> HeaderValue {
    TraceParent {
        trace: TraceId::new(black_box([0x4b; 16])),
        span: SpanId::new(black_box([0xf0; 8])),
        sampled: black_box(true),
    }
    .value()
}

library_benchmark_group!(name = trace_context; benchmarks = read, written);
main!(library_benchmark_groups = trace_context);
