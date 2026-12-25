//! OpenTelemetry's trace export over gRPC (OTLP), as a data plane sends a collector the
//! spans of its sampled requests (08 §3 in the docs): each span written as the bytes it is
//! sent as, what a batch of them is wrapped in, and the collector's answer read.
//!
//! A pure crate: no I/O, no clock and no randomness. The call itself, over the data plane's
//! own HTTP/2 upstream, is the proxy's.
//!
//! A span is written by hand onto the end of a batch, not made as a message first: every
//! sampled request makes two or more, and a message is an allocation for each of its
//! strings and lists. Protobuf allows it: a list's elements are one after another on the
//! wire, each saying its own length, so a batch is its spans' bytes as they were written,
//! and [`Source::head`] is all that has to go before them. What is written is held to
//! `prost`'s reading of the same messages by the tests.

mod span;
mod varint;

#[cfg(any(test, feature = "reference"))]
pub mod reference;

#[cfg(test)]
mod tests;

pub use span::{Attributes, Kind, Name, Parent, Span};

use prost::Message;
use varint::{length_of, put_varint};

/// The method an export calls, as its HTTP/2 `:path`.
pub const PATH: &str = "/opentelemetry.proto.collector.trace.v1.TraceService/Export";

/// The tag of a length-delimited field, for a field numbered below 16.
const fn delimited(field: u8) -> u8 {
    field << 3 | 2
}

/// Who a data plane's spans come from: its resource (`service.name` and the like) and the
/// instrumentation scope that made them, the same for every batch and so written once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// `ResourceSpans.resource`, its tag and length included.
    resource: Vec<u8>,
    /// `ScopeSpans.scope`, its tag and length included.
    scope: Vec<u8>,
}

impl Source {
    /// The source that `attributes` describe, by OpenTelemetry's names for a resource's, its
    /// spans made by EdgeRush `version`.
    #[must_use]
    pub fn new(attributes: &[(&str, &str)], version: &str) -> Self {
        let mut described = Vec::new();
        for (key, value) in attributes {
            span::attribute(&mut described, delimited(1), key, value);
        }
        let mut scope = Vec::new();
        put_delimited(&mut scope, 1, b"edgerush");
        put_delimited(&mut scope, 2, version.as_bytes());
        let mut source = Self {
            resource: Vec::new(),
            scope: Vec::new(),
        };
        put_delimited(&mut source.resource, 1, &described);
        put_delimited(&mut source.scope, 1, &scope);
        source
    }

    /// What goes before a batch of `spans` bytes, as [`Span::write`] wrote them, to make the
    /// two together the body of an export's call: gRPC's five bytes, then the messages the
    /// spans are in, up to the first of them.
    ///
    /// `None` for a batch longer than a gRPC message can say it is, 4 GiB.
    #[must_use]
    pub fn head(&self, spans: usize) -> Option<Vec<u8>> {
        // From the inside out: each message's length counts what is in it.
        let in_scope = self.scope.len() + spans;
        let in_resource = self.resource.len() + 1 + length_of(in_scope) + in_scope;
        let message = 1 + length_of(in_resource) + in_resource;

        let mut head = Vec::with_capacity(5 + message - spans);
        // Not compressed.
        head.push(0);
        head.extend_from_slice(&u32::try_from(message).ok()?.to_be_bytes());
        // `ExportTraceServiceRequest.resource_spans`, one.
        head.push(delimited(1));
        put_varint(&mut head, in_resource as u64);
        head.extend_from_slice(&self.resource);
        // `ResourceSpans.scope_spans`, one.
        head.push(delimited(2));
        put_varint(&mut head, in_scope as u64);
        head.extend_from_slice(&self.scope);
        Some(head)
    }
}

/// Appends `field`, numbered below 16, holding `bytes`.
fn put_delimited(out: &mut Vec<u8>, field: u8, bytes: &[u8]) {
    out.push(delimited(field));
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// A collector's answer to an export: `ExportTraceServiceResponse`.
#[derive(Clone, PartialEq, prost::Message)]
struct ExportResponse {
    /// Said where it took only part of what it was sent.
    #[prost(message, optional, tag = "1")]
    partial_success: Option<PartialSuccess>,
}

/// What a collector did not take: `ExportTracePartialSuccess`.
#[derive(Clone, PartialEq, prost::Message)]
struct PartialSuccess {
    /// How many spans.
    #[prost(int64, tag = "1")]
    rejected_spans: i64,
    /// Why, in its words.
    #[prost(string, tag = "2")]
    error_message: String,
}

/// How many spans of an export a collector that took it says it rejected, from the `message`
/// it answered with: none for an answer that says nothing of it, and for one that cannot be
/// read, since the call's own status has said the export was taken.
#[must_use]
pub fn rejected(message: &[u8]) -> u64 {
    ExportResponse::decode(message)
        .ok()
        .and_then(|response| response.partial_success)
        // A count below none is none.
        .map_or(0, |partial| {
            u64::try_from(partial.rejected_spans).unwrap_or(0)
        })
}
