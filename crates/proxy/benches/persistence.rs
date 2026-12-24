//! Instruction counts for session persistence, once per exchange to an upstream that has it
//! ([03 §6](../../../docs/03-data-plane.md)): reading a request's cookies and finding the
//! endpoint they name, among a few and among many, and with cookies that name none; whether
//! the client is kept on it; and the cookie a client not yet pinned is given. An upstream
//! without it runs none of this.
//!
//! Linux only (valgrind):
//! `cargo bench -p edgerush-proxy --features fuzzing --bench persistence`, see the repository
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

use edgerush_bench_support::warmed;
use edgerush_config::SessionPersistence;
use edgerush_proxy::balance::{Candidates, Share, Unkept, kept};
use edgerush_proxy::persistence::{Persisting, Pin, Pins};
use http::HeaderValue;
use iai_callgrind::{library_benchmark, library_benchmark_group, main};
use std::hint::black_box;
use std::net::SocketAddr;

/// The cookie's name.
const NAME: &str = "edgerush-1f3a90c2";

fn address(at: u16) -> SocketAddr {
    SocketAddr::from(([10, 0, 0, 1], 1024 + at))
}

/// Persistence over `count` endpoints.
fn persisting(count: u16) -> Persisting {
    let persistence = SessionPersistence {
        cookie: NAME.to_owned(),
        path: "/".to_owned(),
        max_age_seconds: None,
    };
    Persisting::new(
        &persistence,
        (0..count).map(|at| Pin::of_address(address(at))).collect(),
    )
}

/// A browser's cookies, the last the one that names the endpoint at `at` of `count`: past
/// them, one that names none of them.
fn cookies(count: u16, at: u16) -> (Persisting, Vec<u8>) {
    let none = Pins::read(std::iter::empty(), NAME.as_bytes());
    let given = persisting(at + 1)
        .set_cookie(&none, usize::from(at), false)
        .expect("a cookie");
    let pair = given.as_bytes().split(|&byte| byte == b';').next();
    let mut field = b"theme=dark; _ga=GA1.1.1234567890.1700000000; csrf=4f0c1d2e3b; ".to_vec();
    field.extend_from_slice(pair.expect("its name and value"));
    (persisting(count), field)
}

/// Endpoints of an unprotected upstream, those `serves` says serving.
pub struct Endpoints(Vec<bool>);

impl Candidates for Endpoints {
    fn count(&self) -> usize {
        self.0.len()
    }
    fn serves(&self, at: usize) -> bool {
        self.0.get(at).copied().unwrap_or(false)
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

fn one_failing() -> Endpoints {
    let mut serves = vec![true; 16];
    serves[7] = false;
    Endpoints(serves)
}

// What was made is handed back so that dropping it is not measured.
#[library_benchmark]
#[bench::four(cookies(4, 2))]
#[bench::thousand(cookies(1_000, 700))]
#[bench::thousand_gone(cookies(1_000, 1_000))]
fn find((persisting, field): (Persisting, Vec<u8>)) -> (Persisting, Vec<u8>, Option<usize>) {
    let pins = Pins::read(
        std::iter::once(black_box(&field[..])),
        black_box(NAME.as_bytes()),
    );
    let found = persisting.find(&pins);
    (persisting, field, found)
}

#[library_benchmark]
#[bench::sixteen(Endpoints(vec![true; 16]))]
#[bench::sixteen_it_fails(one_failing())]
fn keep(endpoints: Endpoints) -> (Endpoints, Result<(), Unkept>) {
    let is_kept = kept(black_box(&endpoints), black_box(7));
    (endpoints, is_kept)
}

#[library_benchmark]
#[bench::new_client(warmed(persisting(4)))]
fn give(persisting: Persisting) -> (Persisting, Option<HeaderValue>) {
    let none = Pins::read(std::iter::empty(), NAME.as_bytes());
    let cookie = persisting.set_cookie(black_box(&none), black_box(2), true);
    (persisting, cookie)
}

library_benchmark_group!(
    name = persistence;
    benchmarks = find, keep, give
);

main!(library_benchmark_groups = persistence);
