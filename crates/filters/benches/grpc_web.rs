//! Instruction counts for the grpc-web bridge's wire forms, paid on every piece of a
//! bridged call's body: a text body read, an answer written in the text form, and the
//! trailers' frame written once per call.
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

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use edgerush_bench_support::warmed;
use edgerush_filters::grpc_web::{TextDecoder, TextEncoder, trailers_frame};
use http::HeaderMap;
use iai_callgrind::{library_benchmark, library_benchmark_group, main};
use std::hint::black_box;

/// A message's frame, as gRPC writes one: flag 0, its length, `length` bytes.
fn frame(length: usize) -> Vec<u8> {
    let mut out = vec![0];
    out.extend_from_slice(&u32::try_from(length).expect("small").to_be_bytes());
    out.extend((0..length).map(|at| u8::try_from(at % 251).expect("under 251")));
    out
}

/// A text body of one message of `length` bytes, in base64 as a browser sends it.
fn text(length: usize) -> Vec<u8> {
    STANDARD.encode(frame(length)).into_bytes()
}

// The body handed back, with what was written, so that neither's dropping is measured.
#[library_benchmark]
#[bench::small(warmed(text(64)), 4096)]
#[bench::message_16k_whole(warmed(text(16 * 1024)), 64 * 1024)]
#[bench::message_16k_in_1k_pieces(warmed(text(16 * 1024)), 1024)]
fn decode(text: Vec<u8>, piece: usize) -> (Vec<u8>, Vec<u8>) {
    let mut decoder = TextDecoder::new();
    let mut out = Vec::new();
    for piece in black_box(&text).chunks(piece) {
        decoder.decode(piece, &mut out).expect("base64");
    }
    decoder.finish().expect("whole");
    (text, out)
}

#[library_benchmark]
#[bench::small(warmed(frame(64)), 4096)]
#[bench::message_16k_whole(warmed(frame(16 * 1024)), 64 * 1024)]
#[bench::message_16k_in_1k_pieces(warmed(frame(16 * 1024)), 1024)]
fn encode(body: Vec<u8>, piece: usize) -> (Vec<u8>, Vec<u8>) {
    let mut encoder = TextEncoder::new();
    let mut out = Vec::new();
    for piece in black_box(&body).chunks(piece) {
        encoder.encode(piece, &mut out);
    }
    encoder.finish(&mut out);
    (body, out)
}

fn ok_trailers() -> HeaderMap {
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
    trailers.insert("grpc-message", http::HeaderValue::from_static("done"));
    trailers
}

#[library_benchmark]
#[bench::status(warmed(ok_trailers()))]
fn trailers(trailers: HeaderMap) -> (HeaderMap, Vec<u8>) {
    let mut out = Vec::new();
    trailers_frame(black_box(&trailers), &mut out).expect("short");
    (trailers, out)
}

library_benchmark_group!(name = grpc_web; benchmarks = decode, encode, trailers);
main!(library_benchmark_groups = grpc_web);
