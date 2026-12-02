//! Instruction counts for a worker's idle HTTP/1 connections
//! ([13 §6–7](../../../docs/13-http1-upstream.md)): a connection taken out and put back, which
//! every request reusing one does, with one or many kept for its destination; and putting
//! one back into a pool that is full, for its destination and for the worker, where the
//! oldest kept goes to make room.
//!
//! Linux only (valgrind):
//! `cargo bench -p edgerush-proxy --features fuzzing --bench pool`, see the repository
//! README.

#![allow(
    missing_docs,
    reason = "the iai-callgrind macros generate public items without docs"
)]

/// What is measured runs on the binary's allocator (`edgerush`'s `main.rs`), as a data
/// plane does, not the system's.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use edgerush_config::{Config, compile};
use edgerush_proxy::upstream::destination::{Destinations, Keys, ReuseIdentity};
use edgerush_proxy::upstream::h1::H1Limits;
use edgerush_proxy::upstream::h1::pool::{Close, Pool};
use iai_callgrind::{library_benchmark, library_benchmark_group, main};
use std::hint::black_box;
use std::sync::Arc;
use tokio::time::Instant;

/// A connection, as far as the pool can tell: something to hold and, in the end, close.
pub struct Socket(u32);

impl Close for Socket {
    fn close(self) {
        black_box(self.0);
    }
}

/// A worker's pool with `kept` connections idle for each of `destinations` destinations,
/// put back in turn, so that the first destination's first is the oldest, and then one of
/// the first destination's taken out and put back.
pub struct Kept {
    pool: Pool<Socket>,
    identities: Vec<Arc<ReuseIdentity>>,
    limits: H1Limits,
    // Retiring nothing while measured: the destinations live as long as the pool does.
    _destinations: Destinations,
    _keys: Keys,
}

fn kept(destinations: u16, kept: u32, limits: H1Limits) -> Kept {
    let mut yaml = String::from("listeners: {}\nroutes: []\nupstreams:\n");
    for port in 1..=destinations {
        yaml += &format!(
            "  up{port}: {{ load_balancer: p2c, endpoints: {{ listed: [\"127.0.0.1:{port}\"] }} }}\n"
        );
    }
    let config: Config = serde_saphyr::from_str(&yaml).expect("valid YAML");
    let keys = Keys::default();
    let held = Destinations::reconcile_plain(
        &compile(&config).expect("valid config"),
        &Destinations::default(),
        &keys,
    );
    let identities: Vec<_> = (0..usize::from(destinations))
        .map(|upstream| Arc::clone(held.at(upstream, 0).expect("a destination")))
        .collect();
    let mut pool = Pool::default();
    let now = Instant::now();
    let mut socket = 0;
    for _ in 0..kept {
        for identity in &identities {
            socket += 1;
            let refused = pool.put(identity, Socket(socket), now, &limits);
            assert!(refused.is_none(), "the setup is past the pool's bounds");
        }
    }
    // One taken out and put back, as a worker in use has done many times over, so that
    // what is measured is a pool in its steady state and not the first take's growing of
    // the pool's own bookkeeping, which happens once in a worker's life.
    if let Some(identity) = identities.first()
        && let Some((socket, opened)) = pool.take(identity, &limits)
    {
        let refused = pool.put(identity, socket, opened, &limits);
        assert!(refused.is_none(), "the setup is past the pool's bounds");
    }
    Kept {
        pool,
        identities,
        limits,
        _destinations: held,
        _keys: keys,
    }
}

/// Bounds of the given size for one destination and for the worker.
fn bounds(per_destination: usize, total: usize) -> H1Limits {
    H1Limits {
        idle_per_destination: per_destination,
        idle_total: total,
        ..H1Limits::default()
    }
}

// What a request reusing a connection does to the pool: one taken out, and put back once
// its exchange has finished. One destination with one kept; with 64; and one of 256
// destinations, each with four.
#[library_benchmark]
#[bench::one(kept(1, 1, bounds(1024, 1024)))]
#[bench::many(kept(1, 64, bounds(1024, 1024)))]
#[bench::many_destinations(kept(256, 4, bounds(1024, 1024)))]
fn reused(mut kept: Kept) -> Kept {
    let identity = &kept.identities[0];
    if let Some((socket, opened)) = kept.pool.take(black_box(identity), &kept.limits) {
        let refused = kept.pool.put(identity, socket, opened, &kept.limits);
        black_box(refused.is_none());
    }
    kept
}

// A connection put back where there is no room: its destination holds as many as it may,
// or the worker does, across 256 destinations.
#[library_benchmark]
#[bench::destination_full(kept(1, 64, bounds(64, 1024)))]
#[bench::worker_full(kept(256, 4, bounds(1024, 1024)))]
fn put_when_full(mut kept: Kept) -> Kept {
    let identity = &kept.identities[0];
    let refused = kept
        .pool
        .put(black_box(identity), Socket(0), Instant::now(), &kept.limits);
    if let Some(refused) = refused {
        refused.close();
    }
    kept
}

library_benchmark_group!(
    name = pool;
    benchmarks = reused, put_when_full
);
main!(library_benchmark_groups = pool);
