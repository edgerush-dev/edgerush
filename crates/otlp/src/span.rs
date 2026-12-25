//! One span, written as the bytes a batch holds it as.

use crate::delimited;
use crate::varint::{length_of, put_varint};
use edgerush_telemetry::access_log::address;
use std::net::IpAddr;

/// Which side of a call a span is of: `Span.SpanKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The gateway serving its client's request.
    Server,
    /// The gateway sending a request of its own: a try, a mirror's copy, an auth check.
    Client,
}

/// The span another was made under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parent {
    /// Its ID.
    pub id: [u8; 8],
    /// Whether it is another service's, told in the request's `traceparent`, and not the
    /// gateway's own.
    pub remote: bool,
}

/// A span's name, as OpenTelemetry has an HTTP span's: the method, and the route after it
/// where there is one, `GET /orders`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Name<'a> {
    /// What comes first.
    pub first: &'a str,
    /// What follows it after a space, if anything does.
    pub then: Option<&'a str>,
}

/// One span, but for its attributes, which [`Span::write`] has its caller add.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span<'a> {
    /// Its trace's ID.
    pub trace: [u8; 16],
    /// Its own.
    pub id: [u8; 8],
    /// The span it was made under; none for a trace the gateway starts.
    pub parent: Option<Parent>,
    /// Its name.
    pub name: Name<'a>,
    /// Which side of a call it is of.
    pub kind: Kind,
    /// When it began, in nanoseconds since the Unix epoch.
    pub start_ns: u64,
    /// When it ended, the same way.
    pub end_ns: u64,
    /// Whether what it is of failed. One that did not says nothing of it, as OpenTelemetry
    /// asks of whoever is not the application: OK is for it to say.
    pub failed: bool,
}

/// `Span.flags`, by the bits of `SpanFlags`: the lowest eight are the trace's flags, of
/// which a span that is sent is sampled; the next says that the one after it is known,
/// whether the parent is another service's.
const SAMPLED: u32 = 0x001;
const HAS_IS_REMOTE: u32 = 0x100;
const IS_REMOTE: u32 = 0x200;

/// The tag of a 64-bit field and of a 32-bit one, for a field numbered below 16.
const fn fixed64(field: u8) -> u8 {
    field << 3 | 1
}

impl Span<'_> {
    /// Appends the span to `batch`, with whatever `attributes` adds to it.
    pub fn write(&self, batch: &mut Vec<u8>, attributes: impl FnOnce(&mut Attributes<'_>)) {
        // `ScopeSpans.spans`. Its length is known once it is written, and most spans' takes
        // two bytes (128 to 16,383), so two are left for it.
        batch.push(delimited(2));
        let length_at = batch.len();
        batch.extend_from_slice(&[0; 2]);
        let from = batch.len();

        self.fields(batch);
        attributes(&mut Attributes { batch });
        if self.failed {
            // `status`, a message of `code`, a varint numbered 3: `STATUS_CODE_ERROR`.
            batch.extend_from_slice(&[delimited(15), 2, 3 << 3, 2]);
        }
        let flags = SAMPLED
            | HAS_IS_REMOTE
            | match self.parent {
                Some(Parent { remote: true, .. }) => IS_REMOTE,
                _ => 0,
            };
        // `flags`, a 32-bit field numbered 16, whose tag takes two bytes.
        batch.extend_from_slice(&[0x85, 0x01]);
        batch.extend_from_slice(&flags.to_le_bytes());

        let length = batch.len() - from;
        if length_of(length) == 2 {
            batch[length_at..from].copy_from_slice(&two_bytes(length));
        } else {
            let mut said = Vec::new();
            put_varint(&mut said, length as u64);
            batch.splice(length_at..from, said);
        }
    }

    fn fields(&self, batch: &mut Vec<u8>) {
        // The IDs' lengths are fixed, and below 128, a byte each.
        batch.extend_from_slice(&[delimited(1), 16]);
        batch.extend_from_slice(&self.trace);
        batch.extend_from_slice(&[delimited(2), 8]);
        batch.extend_from_slice(&self.id);
        if let Some(parent) = self.parent {
            batch.extend_from_slice(&[delimited(4), 8]);
            batch.extend_from_slice(&parent.id);
        }
        let Name { first, then } = self.name;
        batch.push(delimited(5));
        put_varint(
            batch,
            (first.len() + then.map_or(0, |then| 1 + then.len())) as u64,
        );
        batch.extend_from_slice(first.as_bytes());
        if let Some(then) = then {
            batch.push(b' ');
            batch.extend_from_slice(then.as_bytes());
        }
        let kind = match self.kind {
            Kind::Server => 2,
            Kind::Client => 3,
        };
        batch.extend_from_slice(&[6 << 3, kind, fixed64(7)]);
        batch.extend_from_slice(&self.start_ns.to_le_bytes());
        batch.push(fixed64(8));
        batch.extend_from_slice(&self.end_ns.to_le_bytes());
    }
}

/// `length`, of 128 to 16,383, as the two bytes of its varint.
fn two_bytes(length: usize) -> [u8; 2] {
    let [low, high, ..] = (length << 1).to_le_bytes();
    // Doubled, its upper seven bits are the second byte, and its lower seven the first's
    // upper: moved back down and marked as having the second after it.
    [low >> 1 | 0x80, high]
}

/// Where a span's attributes are added, each by its OpenTelemetry name.
#[derive(Debug)]
pub struct Attributes<'a> {
    batch: &'a mut Vec<u8>,
}

/// The tag of `Span.attributes`.
const ATTRIBUTE: u8 = delimited(9);

impl Attributes<'_> {
    /// Adds `key` with a text's `value`.
    pub fn text(&mut self, key: &str, value: &str) {
        attribute(self.batch, ATTRIBUTE, key, value);
    }

    /// Adds `key` with a number's `value`.
    pub fn number(&mut self, key: &str, value: u32) {
        let digits = length_of(value as usize);
        head(self.batch, ATTRIBUTE, key, 1 + digits);
        // `AnyValue.int_value`, a varint numbered 3.
        self.batch.push(3 << 3);
        put_varint(self.batch, u64::from(value));
    }

    /// Adds `key` with an IP `value`, as text: IPv6 as RFC 5952 writes it.
    pub fn address(&mut self, key: &str, value: IpAddr) {
        // Written at the batch's end, where there is room, then moved to follow its key: its
        // length, which goes before it, is known only now. An address is 45 bytes at most.
        let from = self.batch.len();
        address(self.batch, value);
        let mut text = [0; 45];
        let length = (self.batch.len() - from).min(text.len());
        text[..length].copy_from_slice(&self.batch[from..from + length]);
        self.batch.truncate(from);
        bytes(self.batch, ATTRIBUTE, key, &text[..length]);
    }
}

/// Appends an attribute of a text's `value` to `out`, as the field `tag` says.
pub(crate) fn attribute(out: &mut Vec<u8>, tag: u8, key: &str, value: &str) {
    bytes(out, tag, key, value.as_bytes());
}

/// The same, of a `value` that is text already written as bytes.
fn bytes(out: &mut Vec<u8>, tag: u8, key: &str, value: &[u8]) {
    head(out, tag, key, 1 + length_of(value.len()) + value.len());
    // `AnyValue.string_value`.
    out.push(delimited(1));
    put_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

/// Appends an attribute up to its value, whose `AnyValue` is to be `value` bytes.
fn head(out: &mut Vec<u8>, tag: u8, key: &str, value: usize) {
    let whole = 1 + length_of(key.len()) + key.len() + 1 + length_of(value) + value;
    out.push(tag);
    put_varint(out, whole as u64);
    // `KeyValue.key`.
    out.push(delimited(1));
    put_varint(out, key.len() as u64);
    out.extend_from_slice(key.as_bytes());
    // `KeyValue.value`.
    out.push(delimited(2));
    put_varint(out, value as u64);
}
