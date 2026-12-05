//! Instruction counts for normalising a request path, which every request pays for once.
//!
//! Linux only (valgrind): `cargo bench -p edgerush-router`, see the repository README.

#![allow(
    missing_docs,
    reason = "the iai-callgrind macros generate public items without docs"
)]

/// What is measured runs on the binary's allocator (`edgerush`'s `main.rs`), as a data
/// plane does, not the system's.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use edgerush_bench_support::warmed;
use edgerush_router::{
    EncodedSlash, NormaliseError, normalise_path, normalise_path_with, without_parameters,
};
use iai_callgrind::{library_benchmark, library_benchmark_group, main};
use std::borrow::Cow;
use std::hint::black_box;

// The result is handed back so that freeing a rewritten path is not measured.
#[library_benchmark]
#[bench::already_normal_short(warmed("/api/v1/users"))]
#[bench::already_normal_long(warmed(
    "/api/v1/accounts/1234567890/orders/0987654321/items/42/details.json"
))]
#[bench::canonical_encoding_kept(warmed("/files/annual%20report%202026.pdf"))]
#[bench::decode_and_upper_case(warmed("/files/%61nnual%20report%c3%a9.pdf"))]
#[bench::dot_segments_and_slashes(warmed("/api//v1/./users/../accounts/"))]
#[bench::rejected(warmed("/api/v1/%2e%2e/admin"))]
fn normalise(path: &str) -> Result<Cow<'_, str>, NormaliseError> {
    black_box(normalise_path(black_box(path)))
}

// A path with an encoded slash takes two passes, the first stopping at it: what a request
// to a rule that keeps one pays (03 §11).
#[library_benchmark]
#[bench::kept("/api/v4/projects/group%2Fproject/issues")]
#[bench::kept_and_decoded("/api/v4/projects/group%2fproject/%69ssues")]
fn encoded_slash(path: &str) -> Result<Cow<'_, str>, NormaliseError> {
    let path = black_box(path);
    match normalise_path(path) {
        Err(NormaliseError::EncodedSlash) => {
            black_box(normalise_path_with(path, EncodedSlash::Keep))
        }
        refused_or_not => black_box(refused_or_not),
    }
}

// What a listener that ignores path parameters adds to each request, after normalising: a
// search for `;` for a path with none, the usual one, and a copy for a path with some.
#[library_benchmark]
#[bench::none_short(warmed("/api/v1/users"))]
#[bench::none_long(warmed("/api/v1/accounts/1234567890/orders/0987654321/items/42/details.json"))]
#[bench::session("/shop/cart/checkout;jsessionid=0A1B2C3D4E5F60718293A4B5C6D7E8F9")]
#[bench::every_segment("/api;v=1/accounts;id=1234567890/orders;sort=asc/items;page=2")]
fn parameters(path: &str) -> Cow<'_, str> {
    black_box(without_parameters(black_box(path)))
}

library_benchmark_group!(
    name = normalise_group;
    benchmarks = normalise, encoded_slash, parameters
);
main!(library_benchmark_groups = normalise_group);
