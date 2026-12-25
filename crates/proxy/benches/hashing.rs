//! Instruction counts for consistent hashing, once per exchange to an upstream that has it
//! ([03 §6](../../../docs/03-data-plane.md)): reading a request's key, and finding the
//! endpoint it has among a few, among fifty and among a thousand, its own able to take it and
//! not. Each endpoint is scored for every request, so the cost grows with them. An upstream
//! without it runs none of this.
//!
//! Linux only (valgrind):
//! `cargo bench -p edgerush-proxy --features fuzzing --bench hashing`, see the repository
//! README.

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

use edgerush_config::HashKey;
use edgerush_proxy::balance::{Candidates, Share, Tried, Unkept, hashed};
use edgerush_proxy::hashing::{Hashing, Key};
use edgerush_proxy::persistence::Pin;
use http::{HeaderMap, HeaderName, HeaderValue};
use iai_callgrind::{library_benchmark, library_benchmark_group, main};
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};

const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));

/// A hash by the header `x-tenant-id` over `count` pods.
fn hashing(count: usize) -> Hashing {
    Hashing::new(
        HashKey::Header(HeaderName::from_static("x-tenant-id")),
        (0..count)
            .map(|n| Pin::of_pod(&format!("6e0c8a52-7f0b-4a43-9d4e-{n:012}")))
            .collect(),
    )
}

/// A request's fields, its tenant's UUID among them.
fn request() -> (Hashing, HeaderMap) {
    let mut fields = HeaderMap::new();
    for (name, value) in [
        ("host", "shop.example.com"),
        (
            "user-agent",
            "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0",
        ),
        ("accept", "*/*"),
        ("accept-encoding", "gzip, deflate, br, zstd"),
        ("x-tenant-id", "0b8f6c1e-3d8c-4c57-9a55-7f1f0f6a2c11"),
        ("x-forwarded-for", "203.0.113.7"),
    ] {
        fields.insert(name, HeaderValue::from_static(value));
    }
    (hashing(4), fields)
}

/// Endpoints of an unprotected upstream, all serving but the one named, if one is.
pub struct Endpoints {
    count: usize,
    failing: Option<usize>,
}

impl Candidates for Endpoints {
    fn count(&self) -> usize {
        self.count
    }
    fn serves(&self, at: usize) -> bool {
        self.failing != Some(at)
    }
    fn has_room(&self, _: usize) -> bool {
        true
    }
    fn in_flight(&self, _: usize) -> u32 {
        0
    }
    fn share(&self, _: usize) -> Share {
        Share::FULL
    }
}

fn serving(count: usize) -> (Hashing, Endpoints, Key) {
    let endpoints = Endpoints {
        count,
        failing: None,
    };
    (hashing(count), endpoints, Key::of(b"acme"))
}

/// The same, the key's own endpoint failing its checks.
fn own_failing(count: usize) -> (Hashing, Endpoints, Key) {
    let (hashing, mut endpoints, key) = serving(count);
    let (own, _) = hashed(&endpoints, &Tried::default(), hashing.scores(key)).expect("a pick");
    endpoints.failing = Some(own);
    (hashing, endpoints, key)
}

// What was made is handed back so that dropping it is not measured.
#[library_benchmark]
#[bench::header(request())]
fn key((hashing, fields): (Hashing, HeaderMap)) -> (Hashing, HeaderMap, Option<Key>) {
    let key = hashing.key(black_box(&fields), None, CLIENT);
    (hashing, fields, key)
}

type Found = (Hashing, Endpoints, Option<(usize, Option<Unkept>)>);

#[library_benchmark]
#[bench::four(serving(4))]
#[bench::fifty(serving(50))]
#[bench::thousand(serving(1_000))]
#[bench::fifty_own_failing(own_failing(50))]
fn pick((hashing, endpoints, key): (Hashing, Endpoints, Key)) -> Found {
    let found = hashed(
        black_box(&endpoints),
        &Tried::default(),
        hashing.scores(black_box(key)),
    );
    (hashing, endpoints, found)
}

library_benchmark_group!(
    name = hashing_group;
    benchmarks = key, pick
);

main!(library_benchmark_groups = hashing_group);
