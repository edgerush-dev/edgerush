//! A request's place in a trace, as W3C Trace Context carries it from one service to the
//! next (08 §3 in the docs): `traceparent` read as it arrives and written as it goes on.
//!
//! What is followed is the Recommendation (Level 1). A later version's header is read as far
//! as this one's goes and written on as this one's (§3.2.4), and of the flags only "sampled"
//! is read, the rest being written as 0 (§3.2.2.5). The draft of Level 2 gives the second
//! flag a meaning, that the trace ID is random, which nothing here rests on.
//!
//! `tracestate`, which goes with it, is never read: it is the tracing systems' own. It goes
//! on untouched where [`read`] finds a `traceparent`, and is to be dropped where it finds
//! none, saying nothing without one (§4.2).
//!
//! The random bytes are the caller's to give, since this crate draws no numbers.

use edgerush_router::Fields;
use http::header::{HeaderName, HeaderValue};

/// The header that says which trace a request is part of, and by which span it was sent.
pub const TRACEPARENT: HeaderName = HeaderName::from_static("traceparent");

/// The header that carries what tracing systems add of their own.
pub const TRACESTATE: HeaderName = HeaderName::from_static("tracestate");

/// How long a `traceparent` is: the version, the trace's ID, the span's and the flags, in
/// hexadecimal, joined by hyphens.
pub const LENGTH: usize = 55;

/// The flag that says the sender may have recorded its part of the trace.
const SAMPLED: u8 = 0x01;

/// A trace's ID: 16 bytes, never all zero, which stands for none (§3.2.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceId([u8; 16]);

impl TraceId {
    /// The ID `random` makes. All zeros, which is no ID, are given a last byte of 1.
    #[must_use]
    pub fn new(random: [u8; 16]) -> Self {
        Self(never_zero(random))
    }

    /// Its bytes, as OTLP sends them.
    #[must_use]
    pub fn bytes(self) -> [u8; 16] {
        self.0
    }
}

/// A span's ID: 8 bytes, never all zero, which stands for none (§3.2.2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpanId([u8; 8]);

impl SpanId {
    /// The ID `random` makes. All zeros, which is no ID, are given a last byte of 1.
    #[must_use]
    pub fn new(random: [u8; 8]) -> Self {
        Self(never_zero(random))
    }

    /// Its bytes, as OTLP sends them.
    #[must_use]
    pub fn bytes(self) -> [u8; 8] {
        self.0
    }
}

fn never_zero<const N: usize>(mut bytes: [u8; N]) -> [u8; N] {
    if bytes == [0; N]
        && let Some(last) = bytes.last_mut()
    {
        *last = 1;
    }
    bytes
}

/// What a `traceparent` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceParent {
    /// The trace.
    pub trace: TraceId,
    /// The span of whoever sent it: the parent of what its receiver does.
    pub span: SpanId,
    /// Whether the sender may have recorded its part.
    pub sampled: bool,
}

/// What the `traceparent` among `fields` says. `None` if there is none, more than one, or
/// one that is not a `traceparent`: whoever reads it then starts a trace of its own, and
/// sends on neither it nor the `tracestate` beside it.
#[must_use]
pub fn read<F: Fields + ?Sized>(fields: &F) -> Option<TraceParent> {
    let name = TRACEPARENT;
    let mut values = fields.values(&name);
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    parse(value)
}

/// What `value` says as a `traceparent`, if it is one.
#[must_use]
pub fn parse(value: &[u8]) -> Option<TraceParent> {
    let (known, beyond) = value.split_first_chunk::<LENGTH>()?;
    let [version] = digits(known, 0)?;
    // This version's is this long and no longer; a later one's may go on past a hyphen, and
    // 255 is no version.
    let ends = match version {
        0 => beyond.is_empty(),
        0xff => false,
        _ => matches!(beyond, [] | [b'-', ..]),
    };
    if !ends || [known[2], known[35], known[52]] != [b'-'; 3] {
        return None;
    }
    let trace: [u8; 16] = digits(known, 3)?;
    let span: [u8; 8] = digits(known, 36)?;
    let [flags] = digits(known, 53)?;
    if trace == [0; 16] || span == [0; 8] {
        return None;
    }
    Some(TraceParent {
        trace: TraceId(trace),
        span: SpanId(span),
        sampled: flags & SAMPLED != 0,
    })
}

/// The `N` bytes written in `text` as hexadecimal from `at` on, in lower case, the only one
/// the header has (§3.2.2).
fn digits<const N: usize>(text: &[u8; LENGTH], at: usize) -> Option<[u8; N]> {
    let mut bytes = [0; N];
    let pairs = text.get(at..at + 2 * N)?.as_chunks::<2>().0;
    for (byte, &[high, low]) in bytes.iter_mut().zip(pairs) {
        *byte = digit(high)? << 4 | digit(low)?;
    }
    Some(bytes)
}

fn digit(character: u8) -> Option<u8> {
    match character {
        b'0'..=b'9' => Some(character - b'0'),
        b'a'..=b'f' => Some(character - b'a' + 10),
        _ => None,
    }
}

impl TraceParent {
    /// It, as the header's text.
    #[must_use]
    pub fn text(&self) -> [u8; LENGTH] {
        let mut text = *b"00-00000000000000000000000000000000-0000000000000000-00";
        write(&mut text[3..35], &self.trace.0);
        write(&mut text[36..52], &self.span.0);
        write(&mut text[53..], &[u8::from(self.sampled)]);
        text
    }

    /// It, as the header's value, marked sensitive: HPACK then sends it as a literal never
    /// indexed (RFC 7541 §6.2.3), as a request's ID is, since each is new and indexing one
    /// would only push out of the table what other fields are sent by.
    #[must_use]
    pub fn value(&self) -> HeaderValue {
        // Hexadecimal digits and hyphens are all a value may hold, so the one that says
        // nothing is never given: it is there only because the conversion's type allows a
        // failure.
        let mut value = HeaderValue::from_bytes(&self.text()).unwrap_or_else(|_| {
            HeaderValue::from_static("00-00000000000000000000000000000000-0000000000000000-00")
        });
        value.set_sensitive(true);
        value
    }
}

/// Writes `bytes` over `text`, two digits each.
fn write(text: &mut [u8], bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for (pair, byte) in text.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
        *pair = [
            DIGITS[usize::from(byte >> 4)],
            DIGITS[usize::from(byte & 0x0f)],
        ];
    }
}

/// How a `traceparent` is read, as the specification describes it, for the tests and the
/// fuzz target to hold [`parse`] to: in text, split at its hyphens.
#[cfg(any(test, feature = "reference"))]
pub mod reference {
    use super::{SpanId, TraceId, TraceParent};

    /// What [`super::parse`] comes to.
    #[must_use]
    pub fn parse(value: &[u8]) -> Option<TraceParent> {
        let text = std::str::from_utf8(value).ok()?;
        let parts: Vec<&str> = text.split('-').collect();
        let [version, trace, span, flags, more @ ..] = parts.as_slice() else {
            return None;
        };
        let lengths = [version.len(), trace.len(), span.len(), flags.len()];
        let written = [version, trace, span, flags].iter().all(|part| {
            part.chars()
                .all(|digit| digit.is_ascii_hexdigit() && !digit.is_ascii_uppercase())
        });
        if lengths != [2, 32, 16, 2] || !written || **version == *"ff" {
            return None;
        }
        if **version == *"00" && !more.is_empty() {
            return None;
        }
        let trace = u128::from_str_radix(trace, 16).ok()?;
        let span = u64::from_str_radix(span, 16).ok()?;
        if trace == 0 || span == 0 {
            return None;
        }
        Some(TraceParent {
            trace: TraceId(trace.to_be_bytes()),
            span: SpanId(span.to_be_bytes()),
            sampled: u8::from_str_radix(flags, 16).ok()? % 2 == 1,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderMap;
    use proptest::prelude::*;

    /// The specification's own example (§3.2.3).
    const EXAMPLE: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    fn example() -> TraceParent {
        TraceParent {
            trace: TraceId(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736_u128.to_be_bytes()),
            span: SpanId(0x00f0_67aa_0ba9_02b7_u64.to_be_bytes()),
            sampled: true,
        }
    }

    fn fields(values: &[&str]) -> HeaderMap {
        let mut fields = HeaderMap::new();
        for value in values {
            fields.append(TRACEPARENT, HeaderValue::from_str(value).unwrap());
        }
        fields
    }

    #[test]
    fn the_specifications_example_is_read_and_written_as_it_is() {
        assert_eq!(parse(EXAMPLE.as_bytes()), Some(example()));
        assert_eq!(&example().text(), EXAMPLE.as_bytes());
    }

    #[test]
    fn only_the_last_flag_says_sampled() {
        for (flags, sampled) in [("00", false), ("01", true), ("02", false), ("ff", true)] {
            let value = EXAMPLE.replace("-01", &format!("-{flags}"));
            let read = parse(value.as_bytes()).unwrap();
            assert_eq!(read.sampled, sampled, "{value}");
            // Whatever the others said, they go on as 0.
            let written = if sampled { "01" } else { "00" };
            assert!(read.text().ends_with(written.as_bytes()), "{value}");
        }
    }

    #[test]
    fn what_is_not_a_traceparent_is_not_read() {
        for value in [
            "",
            "00",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0",
            // Something after this version's end.
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-more",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-011",
            // No version.
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "0g-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            // IDs that stand for none.
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            // Upper case, and no digit at all.
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00F067AA0BA902B7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e473x-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0x",
            // Hyphens elsewhere.
            "00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736_00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7_01",
        ] {
            assert_eq!(parse(value.as_bytes()), None, "{value}");
            assert_eq!(reference::parse(value.as_bytes()), None, "{value}");
        }
    }

    #[test]
    fn a_later_version_is_read_as_far_as_this_one_goes_and_written_as_this_one() {
        for value in [
            "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "cc-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-",
            "fe-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-What is this",
        ] {
            let read = parse(value.as_bytes());
            assert_eq!(read, Some(example()), "{value}");
            assert_eq!(&read.unwrap().text(), EXAMPLE.as_bytes(), "{value}");
        }
        let run_on = "cc-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01.more";
        assert_eq!(parse(run_on.as_bytes()), None);
    }

    #[test]
    fn a_request_has_one_or_none() {
        assert_eq!(read(&fields(&[])), None);
        assert_eq!(read(&fields(&[EXAMPLE])), Some(example()));
        // Two leave no telling which is meant, though they say the same.
        assert_eq!(read(&fields(&[EXAMPLE, EXAMPLE])), None);
    }

    #[test]
    fn an_id_is_never_all_zeros() {
        assert_eq!(u128::from_be_bytes(TraceId::new([0; 16]).bytes()), 1);
        assert_eq!(u64::from_be_bytes(SpanId::new([0; 8]).bytes()), 1);
        assert_eq!(TraceId::new([7; 16]).bytes(), [7; 16]);
        assert_eq!(SpanId::new([7; 8]).bytes(), [7; 8]);
    }

    #[test]
    fn the_value_is_the_text_and_never_indexed() {
        let value = example().value();
        assert_eq!(value, EXAMPLE);
        assert!(value.is_sensitive());
    }

    /// A `traceparent`, or something near one: each part right most of the time.
    fn near() -> impl Strategy<Value = String> {
        let version =
            prop_oneof![4 => Just("00"), 1 => Just("01"), 1 => Just("ff"), 1 => Just("0")];
        let trace = prop_oneof![6 => "[0-9a-f]{32}", 1 => "[0-9a-fA-F]{31,33}", 1 => "0{32}"];
        let span = prop_oneof![6 => "[0-9a-f]{16}", 1 => "[0-9a-g]{15,17}", 1 => "0{16}"];
        let flags = prop_oneof![6 => "[0-9a-f]{2}", 1 => "[0-9a-f]{1,3}"];
        let more = prop_oneof![6 => Just(""), 1 => Just("-"), 1 => Just("-x-y"), 1 => Just("x")];
        (version, trace, span, flags, more).prop_map(|(version, trace, span, flags, more)| {
            format!("{version}-{trace}-{span}-{flags}{more}")
        })
    }

    proptest! {
        #[test]
        fn it_reads_what_the_reference_reads(value in near()) {
            prop_assert_eq!(parse(value.as_bytes()), reference::parse(value.as_bytes()));
        }

        #[test]
        fn what_is_written_is_read_back(
            trace: [u8; 16],
            span: [u8; 8],
            sampled: bool,
        ) {
            let parent = TraceParent {
                trace: TraceId::new(trace),
                span: SpanId::new(span),
                sampled,
            };
            prop_assert_eq!(parse(&parent.text()), Some(parent));
            prop_assert_eq!(reference::parse(&parent.text()), Some(parent));
        }
    }
}
