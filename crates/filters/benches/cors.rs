//! Instruction counts for judging a request's origin against a rule's CORS, once per request
//! with an `Origin` under such a rule.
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
use edgerush_filters::cors::{AllowedOrigin, Cors, MOST_ORIGINS};
use iai_callgrind::{library_benchmark, library_benchmark_group, main};
use std::hint::black_box;

fn cors(origins: &[&str]) -> Cors {
    Cors::new(
        origins.iter().copied(),
        ["GET", "PUT"],
        ["content-type", "authorization"],
        ["x-total"],
        true,
        600,
    )
    .expect("valid cors")
}

/// A rule of one origin, the usual one: a page's own site.
fn one() -> Cors {
    cors(&["https://app.example.com"])
}

/// A rule of as many origins as one may list, the one asked for last.
fn full() -> Cors {
    let origins: Vec<String> = (1..MOST_ORIGINS)
        .map(|n| format!("https://tenant-{n}.example.com"))
        .chain(["https://*.corp.example.com".to_owned()])
        .collect();
    cors(&origins.iter().map(String::as_str).collect::<Vec<_>>())
}

/// A rule of every origin.
fn any() -> Cors {
    cors(&["*"])
}

// The rule is handed back so that dropping it is not measured.
#[library_benchmark]
#[bench::one_listed(warmed(one()), b"https://app.example.com")]
#[bench::one_listed_own_port(warmed(one()), b"https://app.example.com:443")]
#[bench::one_other(warmed(one()), b"https://evil.example.com")]
#[bench::last_of_many(warmed(full()), b"https://tenant-63.example.com")]
#[bench::under_a_name_after_many(warmed(full()), b"https://a.b.corp.example.com")]
#[bench::none_of_many(warmed(full()), b"https://evil.example.com")]
#[bench::not_an_origin(warmed(full()), b"https://user@tenant-1.example.com/")]
#[bench::every_origin(warmed(any()), b"https://anyone.example.com")]
fn origin(cors: Cors, origin: &[u8]) -> (Cors, Option<AllowedOrigin>) {
    let allowed = black_box(&cors).origin(black_box(origin));
    (cors, allowed)
}

library_benchmark_group!(name = cors_origin; benchmarks = origin);
main!(library_benchmark_groups = cors_origin);
