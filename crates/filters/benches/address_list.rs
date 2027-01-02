//! Instruction counts for whether a client is in a list of addresses: what a rule's access
//! costs each of its requests, by how long its list is.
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

use edgerush_filters::address_list::{AddressList, MOST_RANGES};
use iai_callgrind::{library_benchmark, library_benchmark_group, main};
use std::hint::black_box;
use std::net::IpAddr;

/// `count` ranges with a gap after each, so that none are made one.
fn v4(count: usize) -> AddressList {
    let ranges: Vec<String> = (0..count)
        .map(|n| format!("10.{}.{}.0/25", n / 256, n % 256))
        .collect();
    AddressList::new(ranges.iter().map(String::as_str)).expect("valid ranges")
}

fn v6(count: usize) -> AddressList {
    let ranges: Vec<String> = (0..count).map(|n| format!("2001:db8:{n:x}::/49")).collect();
    AddressList::new(ranges.iter().map(String::as_str)).expect("valid ranges")
}

fn address(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

#[library_benchmark]
#[bench::office_v4(v4(4), address("10.0.2.9"))]
#[bench::most_v4(v4(MOST_RANGES), address("10.2.77.9"))]
#[bench::most_v4_outside(v4(MOST_RANGES), address("10.2.77.200"))]
#[bench::most_v6(v6(MOST_RANGES), address("2001:db8:24d::9"))]
fn contains(list: AddressList, client: IpAddr) -> (AddressList, bool) {
    let inside = black_box(&list).contains(black_box(client));
    (list, inside)
}

library_benchmark_group!(name = lists; benchmarks = contains);
main!(library_benchmark_groups = lists);
