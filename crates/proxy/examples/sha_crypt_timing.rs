//! What a basic authentication's check costs in time, on the machine it runs on: SHA-crypt
//! made of a password of 12 bytes and one of 256, the most checked, as `$5$` and `$6$` at
//! 1,000 and 5,000 rounds, the fewest and the most taken; each the median of nine rounds
//! of many checks. Release builds only:
//! `cargo run --release -p edgerush-proxy --example sha_crypt_timing`.

use edgerush_config::Digest;
use edgerush_proxy::sha_crypt::{LONGEST_PASSWORD, line};
use std::hint::black_box;
use std::time::Instant;

const ROUNDS: usize = 9;

/// The median time of one line made of `password`, in microseconds.
fn timed(digest: Digest, password: &[u8], rounds: u32) -> f64 {
    let checks = 200;
    let mut times: Vec<f64> = (0..ROUNDS)
        .map(|_| {
            let started = Instant::now();
            for _ in 0..checks {
                black_box(line(digest, black_box(password), "saltstring", rounds));
            }
            started.elapsed().as_secs_f64() * 1e6 / f64::from(checks)
        })
        .collect();
    times.sort_by(f64::total_cmp);
    times[ROUNDS / 2]
}

fn main() {
    let short = b"Hello world!".as_slice();
    let long = vec![b'p'; LONGEST_PASSWORD];
    println!(
        "{:<8} {:>7} {:>12} {:>12}",
        "digest", "rounds", "12 bytes µs", "128 bytes µs"
    );
    for (name, digest) in [("$5$", Digest::Sha256), ("$6$", Digest::Sha512)] {
        for rounds in [1000, 5000] {
            println!(
                "{name:<8} {rounds:>7} {:>12.1} {:>12.1}",
                timed(digest, short, rounds),
                timed(digest, &long, rounds)
            );
        }
    }
}
