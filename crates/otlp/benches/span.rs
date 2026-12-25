//! Instruction counts for writing one sampled request's span into a batch with room for it,
//! as a worker's has, beside the same span made as a message and encoded by `prost`.
//!
//! Linux only (valgrind): `cargo bench -p edgerush-otlp --features reference`, see the
//! repository README.

#![allow(
    missing_docs,
    reason = "the iai-callgrind macros generate public items without docs"
)]

/// What is measured runs on the binary's allocator (`edgerush`'s `main.rs`), as a data
/// plane does, not the system's.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use edgerush_otlp::reference::{self, Value, attribute};
use edgerush_otlp::{Kind, Name, Parent, Source, Span};
use iai_callgrind::{library_benchmark, library_benchmark_group, main};
use prost::Message;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};

const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));

const TEXTS: [(&str, &str); 9] = [
    ("http.request.method", "GET"),
    ("url.scheme", "https"),
    ("url.path", "/api/v1/orders/1234"),
    ("server.address", "shop.example.com"),
    ("network.protocol.version", "2"),
    ("http.route", "/api/v1/orders"),
    ("edgerush.route", "shop"),
    ("edgerush.upstream", "orders"),
    (
        "edgerush.request_id",
        "0199af5e-3a1b-7c2d-8e4f-5a6b7c8d9e0f",
    ),
];

fn span() -> Span<'static> {
    Span {
        trace: [0x4b; 16],
        id: [0xf0; 8],
        parent: Some(Parent {
            id: [7; 8],
            remote: true,
        }),
        name: Name {
            first: "GET",
            then: Some("/api/v1/orders"),
        },
        kind: Kind::Server,
        start_ns: 1_766_620_800_000_000_000,
        end_ns: 1_766_620_800_260_000_000,
        failed: false,
    }
}

/// A batch with room, its memory touched.
fn room() -> Vec<u8> {
    let mut batch = vec![1; 64 * 1024];
    batch.clear();
    batch
}

#[library_benchmark]
#[bench::proxied(room())]
fn written(mut batch: Vec<u8>) -> Vec<u8> {
    black_box(span()).write(&mut batch, |out| {
        for (key, value) in black_box(TEXTS) {
            out.text(key, value);
        }
        out.address("client.address", black_box(CLIENT));
        out.number("http.response.status_code", black_box(200));
    });
    batch
}

#[library_benchmark]
#[bench::proxied(room())]
fn by_prost(mut batch: Vec<u8>) -> Vec<u8> {
    let span = black_box(span());
    let mut attributes: Vec<_> = black_box(TEXTS)
        .iter()
        .map(|(key, value)| attribute(key, Value::Text((*value).into())))
        .collect();
    attributes.push(attribute(
        "client.address",
        Value::Text(black_box(CLIENT).to_string()),
    ));
    attributes.push(attribute(
        "http.response.status_code",
        Value::Number(black_box(200)),
    ));
    let scope = reference::ScopeSpans {
        scope: None,
        spans: vec![reference::Span {
            trace_id: span.trace.to_vec(),
            span_id: span.id.to_vec(),
            parent_span_id: vec![7; 8],
            name: "GET /api/v1/orders".into(),
            kind: 2,
            start_time_unix_nano: span.start_ns,
            end_time_unix_nano: span.end_ns,
            attributes,
            status: None,
            flags: 0x301,
        }],
    };
    // A batch has room for it: nothing here fails.
    let _written = scope.encode(&mut batch);
    batch
}

fn source() -> Source {
    Source::new(
        &[
            ("service.name", "shop.web"),
            ("k8s.namespace.name", "shop"),
            ("k8s.pod.name", "edgerush-proxy-web-7d9f8c6b5-x2x4z"),
        ],
        "0.0.0",
    )
}

#[library_benchmark]
#[bench::batch(source())]
fn head(source: Source) -> Option<Vec<u8>> {
    source.head(black_box(60_000))
}

library_benchmark_group!(name = span; benchmarks = written, by_prost, head);
main!(library_benchmark_groups = span);
