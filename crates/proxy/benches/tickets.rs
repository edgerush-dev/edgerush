//! Instruction counts for what resuming adds to a dial to an endpoint over TLS
//! ([03 §6](../../../docs/03-data-plane.md)): a session put as a handshake brings it, and one
//! taken to offer, out of the endpoint's few, shared by every worker without a lock. What a
//! dial costs otherwise, a handshake, is some hundred times this.
//!
//! Linux only (valgrind):
//! `cargo bench -p edgerush-proxy --features fuzzing --bench tickets`, see the repository
//! README.

#![allow(
    missing_docs,
    reason = "the iai-callgrind macros generate public items without docs"
)]

/// What is measured runs on the binary's allocator (`edgerush`'s `main.rs`), as a data
/// plane does, not the system's.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use boring::pkey::PKey;
use boring::ssl::{
    SslAcceptor, SslConnector, SslContext, SslMethod, SslSession, SslSessionCacheMode,
    SslVerifyMode, SslVersion,
};
use boring::x509::X509;
use edgerush_bench_support::warmed;
use edgerush_proxy::upstream::tickets::{HELD, Ticket, Tickets};
use iai_callgrind::{library_benchmark, library_benchmark_group, main};
use std::hint::black_box;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// A session of `version`, from a real handshake with a server of the benchmark's own.
fn session(version: SslVersion) -> SslSession {
    let certificate = edgerush_certificates::testing::certificate(&["backend.test"]);
    let mut server = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    server
        .set_certificate(&X509::from_pem(certificate.chain.as_bytes()).unwrap())
        .unwrap();
    server
        .set_private_key(&PKey::private_key_from_pem(certificate.key.as_bytes()).unwrap())
        .unwrap();
    server.set_max_proto_version(Some(version)).unwrap();
    let server = server.build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let serving = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut secured = server.accept(stream).unwrap();
        secured.write_all(b"x").unwrap();
    });
    let mut client = SslConnector::builder(SslMethod::tls()).unwrap();
    client.set_verify(SslVerifyMode::NONE);
    client.set_max_proto_version(Some(version)).unwrap();
    client.set_session_cache_mode(SslSessionCacheMode::CLIENT);
    let made = Arc::new(Mutex::new(Vec::new()));
    let into = Arc::clone(&made);
    client.set_new_session_callback(move |_, session| into.lock().unwrap().push(session));
    let client = client.build();
    let mut secured = client
        .connect("backend.test", TcpStream::connect(address).unwrap())
        .unwrap();
    let mut byte = [0];
    secured.read_exact(&mut byte).unwrap();
    serving.join().unwrap();
    made.lock().unwrap().pop().unwrap()
}

fn unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn tickets() -> Tickets {
    Tickets::new(SslContext::builder(SslMethod::tls()).unwrap().build(), None)
}

/// Every slot held with `version`'s session, and one more to put.
fn held(version: SslVersion) -> (Tickets, SslSession) {
    let tickets = tickets();
    let made = session(version);
    for _ in 0..HELD {
        tickets.put(made.clone(), Instant::now());
    }
    (tickets, made)
}

// A dial over TLS 1.3 when the endpoint's slots are full: a ticket taken out to offer, and
// one the handshake brings put back.
#[library_benchmark]
#[bench::full(warmed(held(SslVersion::TLS1_3)))]
fn taken_and_put((tickets, session): (Tickets, SslSession)) -> Option<Arc<Ticket>> {
    let taken = tickets.take(Instant::now(), unix());
    tickets.put(black_box(session), Instant::now());
    black_box(taken)
}

// A dial over TLS 1.2: a session lent, and left where it is.
#[library_benchmark]
#[bench::full(warmed(held(SslVersion::TLS1_2)))]
fn lent((tickets, _): (Tickets, SslSession)) -> Option<Arc<Ticket>> {
    black_box(tickets.take(Instant::now(), unix()))
}

// The first dial to an endpoint: nothing held to offer.
#[library_benchmark]
#[bench::none(warmed(tickets()))]
fn none_held(tickets: Tickets) -> Option<Arc<Ticket>> {
    black_box(tickets.take(Instant::now(), unix()))
}

library_benchmark_group!(
    name = resuming;
    benchmarks = taken_and_put, lent, none_held
);
main!(library_benchmark_groups = resuming);
