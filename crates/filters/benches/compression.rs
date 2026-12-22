//! Instruction counts for what a rule with compression costs a request and its answer before
//! anything is compressed: reading an `Accept-Encoding`, and judging an answer's head.
//!
//! Linux only (valgrind): `cargo bench -p edgerush-filters`, see the repository README.

#![allow(
    clippy::expect_used,
    reason = "benchmark set-up over fixed inputs, not production code"
)]
#![allow(
    missing_docs,
    reason = "the iai-callgrind macros generate public items without docs"
)]

/// What is measured runs on the binary's allocator (`edgerush`'s `main.rs`), as a data
/// plane does, not the system's.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use edgerush_bench_support::warmed;
use edgerush_filters::compression::{Coding, Compression, MOST_TYPES, Unfit};
use http::{HeaderMap, HeaderValue, StatusCode};
use iai_callgrind::{library_benchmark, library_benchmark_group, main};
use std::hint::black_box;

#[library_benchmark]
#[bench::browser(b"gzip, deflate, br, zstd")]
#[bench::weights(b"br;q=1.0, gzip;q=0.8, *;q=0.1")]
#[bench::identity(b"identity")]
fn accepted(value: &[u8]) -> Option<Coding> {
    Coding::accepted([black_box(value)])
}

/// An answer with a server's usual fields.
fn answer(content_type: &'static str) -> HeaderMap {
    [
        ("date", "Tue, 23 Sep 2026 10:15:00 GMT"),
        ("server", "gunicorn"),
        ("content-type", content_type),
        ("content-length", "14320"),
        ("cache-control", "private, max-age=0, must-revalidate"),
        ("etag", "\"33a64df551425fcc55e4d42a148795d9f25f89d4\""),
        ("vary", "Origin"),
    ]
    .into_iter()
    .map(|(name, value)| {
        (
            name.parse().expect("a name"),
            HeaderValue::from_static(value),
        )
    })
    .collect()
}

/// A rule of the built-in content types.
fn built_in() -> Compression {
    Compression::new(None::<[&str; 0]>, None).expect("valid compression")
}

/// A rule of as many content types as one may list, the answer's last.
fn full() -> Compression {
    let types: Vec<String> = (1..MOST_TYPES)
        .map(|n| format!("application/x-{n:03}"))
        .chain(["application/json".to_owned()])
        .collect();
    Compression::new(Some(types.iter().map(String::as_str)), None).expect("valid compression")
}

// The rule and the answer are handed back so that dropping them is not measured.
#[library_benchmark]
#[bench::json(warmed((built_in(), answer("application/json; charset=utf-8"))))]
#[bench::image(warmed((built_in(), answer("image/png"))))]
#[bench::last_of_many(warmed((full(), answer("application/json; charset=utf-8"))))]
fn judged(given: (Compression, HeaderMap)) -> ((Compression, HeaderMap), Result<(), Unfit>) {
    let judged = black_box(&given.0).judge(StatusCode::OK, black_box(&given.1));
    (given, judged)
}

library_benchmark_group!(name = compression; benchmarks = accepted, judged);
main!(library_benchmark_groups = compression);
