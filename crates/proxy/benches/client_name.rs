//! Instruction counts for reading the name a client's certificate gives it
//! ([03 §5](../../../docs/03-data-plane.md)): once a connection, at its handshake, on a
//! listener that validates clients. Over the fuzz target's seeds, certificates as
//! OpenSSL writes them: a URI SAN after a DNS SAN, DNS SANs after an IP address, and none.
//!
//! Linux only (valgrind):
//! `cargo bench -p edgerush-proxy --features fuzzing --bench client_name`, see the
//! repository README.

#![allow(
    missing_docs,
    reason = "the iai-callgrind macros generate public items without docs"
)]

/// What is measured runs on the binary's allocator (`edgerush`'s `main.rs`), as a data
/// plane does, not the system's.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use edgerush_proxy::client_name::of;
use iai_callgrind::{library_benchmark, library_benchmark_group, main};
use std::hint::black_box;

const URI_AND_DNS: &[u8] = include_bytes!("../../../fuzz/seeds/client_name/uri_and_dns");
const DNS_ALONE: &[u8] = include_bytes!("../../../fuzz/seeds/client_name/dns_alone");
const NO_SAN: &[u8] = include_bytes!("../../../fuzz/seeds/client_name/no_san");

#[library_benchmark]
#[bench::uri_and_dns(URI_AND_DNS)]
#[bench::dns_alone(DNS_ALONE)]
#[bench::no_san(NO_SAN)]
fn read_name(der: &[u8]) -> bool {
    black_box(of(black_box(der)).is_some())
}

library_benchmark_group!(name = names; benchmarks = read_name);
main!(library_benchmark_groups = names);
