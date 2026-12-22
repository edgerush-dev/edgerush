//! The grpc-web bridge's wire forms (gRPC's PROTOCOL-WEB; 03 §5 in the docs): what a
//! browser's grpc-web call is turned into for a native gRPC backend, and what the backend's
//! answer is turned into for the browser.
//!
//! grpc-web is native gRPC with two changes this module handles:
//!
//! - **The text form.** A client that says `application/grpc-web-text` sends its body in
//!   base64 and asks for its answer so. A sender may pad wherever it flushes, so a body is
//!   a run of base64 groups of four characters, any of which may end in padding — not one
//!   base64 text. [`TextDecoder`] reads one so; [`TextEncoder`] writes one, padded at the
//!   end of each message, the shape Envoy's filter writes and grpc-web's clients are tested
//!   against.
//! - **Trailers in the body.** A browser cannot read HTTP trailers, so the answer's trailers
//!   come as one last length-prefixed frame of the body, its flag byte's top bit set,
//!   holding `name:value\r\n` lines ([`trailers_frame`]).
//!
//! Both work as the body streams: the decoder holds at most three characters between one
//! piece of the body and the next, the encoder at most two bytes and the five of a
//! message's prefix it has read, and no message is ever held whole, however long it says
//! it is.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::HeaderMap;

/// A body of the text form that is not one: a character that is not base64, padding
/// anywhere but at the end of a group, or the body ending part way through a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a grpc-web text body that is not base64")]
pub struct Malformed;

/// Trailers too long to be said in one frame, whose length is 32 bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("trailers too long for a grpc-web frame")]
pub struct TrailersTooLong;

/// The flag byte of the frame that carries an answer's trailers.
pub const TRAILERS_FLAG: u8 = 0x80;

/// The length of a frame's prefix: its flag byte and its length, four bytes big-endian.
const PREFIX: usize = 5;

const GRPC: &[u8] = b"application/grpc";
const WEB: &[u8] = b"-web";
const TEXT: &[u8] = b"-text";

/// What a grpc-web content type says: whether the body is in the text form, and the
/// message encoding its `+` suffix names, if it names one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Form<'a> {
    /// The body is base64 (`application/grpc-web-text…`).
    pub text: bool,
    /// What follows the `+`, as written: `proto` of `application/grpc-web+proto`.
    pub suffix: Option<&'a [u8]>,
}

/// The suffix of a gRPC content type whose type ends at `rest`'s start, read as gRPC's own
/// rule reads one: nothing, a `+` suffix, or parameters, after `application/grpc`. `None`
/// where something else follows; `Some(None)` where nothing names an encoding.
fn suffix_of(rest: &[u8]) -> Option<Option<&[u8]>> {
    match rest.first() {
        None | Some(b';' | b' ' | b'\t') => Some(None),
        Some(b'+') => {
            let suffix = rest.get(1..).unwrap_or_default();
            let end = suffix
                .iter()
                .position(|byte| matches!(byte, b';' | b' ' | b'\t'))
                .unwrap_or(suffix.len());
            let suffix = suffix.get(..end).unwrap_or_default();
            Some((!suffix.is_empty()).then_some(suffix))
        }
        Some(_) => None,
    }
}

/// Strips `prefix` from the front of `bytes`, compared without regard to case.
fn strip<'a>(bytes: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let (front, rest) = bytes.split_at_checked(prefix.len())?;
    front.eq_ignore_ascii_case(prefix).then_some(rest)
}

/// What a request's `content-type` says of grpc-web, if it is grpc-web's:
/// `application/grpc-web` or `application/grpc-web-text`, without regard to case, alone,
/// with a `+` suffix naming the message encoding, or with parameters — the shape gRPC's
/// own content type is read in.
#[must_use]
pub fn form(content_type: &[u8]) -> Option<Form<'_>> {
    let rest = strip(strip(content_type, GRPC)?, WEB)?;
    let (text, rest) = match strip(rest, TEXT) {
        Some(rest) => (true, rest),
        None => (false, rest),
    };
    Some(Form {
        text,
        suffix: suffix_of(rest)?,
    })
}

/// Whether a content type is gRPC's or grpc-web's, in either of its forms.
pub(crate) fn is_any_grpc(content_type: &[u8]) -> bool {
    form(content_type).is_some() || strip(content_type, GRPC).and_then(suffix_of).is_some()
}

/// The native content type a grpc-web request of `form` is sent on with:
/// `application/grpc`, with the same suffix; parameters are not carried.
#[must_use]
pub fn native_type(form: Form<'_>) -> Vec<u8> {
    let mut out = GRPC.to_vec();
    if let Some(suffix) = form.suffix {
        out.push(b'+');
        out.extend_from_slice(suffix);
    }
    out
}

/// Whether a request's `Accept` values ask for an answer in the text form: one of their
/// media types, its parameters aside, is grpc-web's text form. Anything else, none
/// included, is answered in binary.
#[must_use]
pub fn wants_text<'a>(accept: impl IntoIterator<Item = &'a [u8]>) -> bool {
    accept.into_iter().any(|value| {
        value.split(|&byte| byte == b',').any(|range| {
            let start = range
                .iter()
                .position(|byte| !byte.is_ascii_whitespace())
                .unwrap_or(range.len());
            form(range.get(start..).unwrap_or_default()).is_some_and(|form| form.text)
        })
    })
}

/// The content type of an answer to a bridged call: the upstream's gRPC content type,
/// `upstream`, made grpc-web's — the text form's where `text` — with its suffix kept.
#[must_use]
pub fn answer_type(upstream: &[u8], text: bool) -> Vec<u8> {
    let suffix = strip(upstream, GRPC).and_then(suffix_of).flatten();
    let mut out = GRPC.to_vec();
    out.extend_from_slice(WEB);
    if text {
        out.extend_from_slice(TEXT);
    }
    if let Some(suffix) = suffix {
        out.push(b'+');
        out.extend_from_slice(suffix);
    }
    out
}

/// Reads a request body of the text form, piece by piece, as it streams.
#[derive(Debug, Clone, Default)]
pub struct TextDecoder {
    /// The start of a group of four begun at the end of the last piece.
    held: [u8; 4],
    /// How much of `held` is filled: always less than 4 between pieces.
    len: usize,
}

impl TextDecoder {
    /// A decoder at the start of a body.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Decodes the next piece of the body onto `out`. What ends part way through a group is
    /// held for the next piece.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where what has come is not the text form; the body is then lost, and
    /// nothing more should be asked of the decoder.
    pub fn decode(&mut self, mut input: &[u8], out: &mut Vec<u8>) -> Result<(), Malformed> {
        if self.len > 0 {
            let take = (self.held.len() - self.len).min(input.len());
            let (begun, rest) = input.split_at(take);
            if let Some(room) = self.held.get_mut(self.len..self.len + take) {
                room.copy_from_slice(begun);
            }
            self.len += take;
            input = rest;
            if self.len < self.held.len() {
                return Ok(());
            }
            self.len = 0;
            decode_groups(&self.held, out)?;
        }
        let (groups, rest) = input.split_at(input.len() / 4 * 4);
        decode_groups(groups, out)?;
        if let Some(room) = self.held.get_mut(..rest.len()) {
            room.copy_from_slice(rest);
        }
        self.len = rest.len();
        Ok(())
    }

    /// The body has ended.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where it ended part way through a group.
    pub fn finish(&self) -> Result<(), Malformed> {
        if self.len == 0 {
            Ok(())
        } else {
            Err(Malformed)
        }
    }
}

/// Decodes whole groups of four onto `out`, each of which may end in padding. A run of
/// groups with no padding inside it is decoded at once, as one base64 text.
fn decode_groups(mut groups: &[u8], out: &mut Vec<u8>) -> Result<(), Malformed> {
    while !groups.is_empty() {
        // A run ends with the first group that holds padding, or with the groups.
        let end = groups
            .iter()
            .position(|&byte| byte == b'=')
            .map_or(groups.len(), |at| (at / 4 + 1) * 4);
        let (run, rest) = groups.split_at(end);
        let start = out.len();
        out.resize(start + run.len() / 4 * 3, 0);
        let room = out.get_mut(start..).unwrap_or_default();
        match STANDARD.decode_slice(run, room) {
            Ok(written) => out.truncate(start + written),
            Err(_) => {
                out.truncate(start);
                return Err(Malformed);
            }
        }
        groups = rest;
    }
    Ok(())
}

/// Where an answer's body is in its run of frames, as far as [`TextEncoder`] needs to know:
/// where each message ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// In a message's prefix, `seen` of its five bytes read, the length's first so far in
    /// `length`.
    Prefix { seen: usize, length: [u8; 4] },
    /// In a message, `left` bytes of it still to come.
    Message { left: u32 },
}

impl Default for Place {
    fn default() -> Self {
        Self::Prefix {
            seen: 0,
            length: [0; 4],
        }
    }
}

impl Place {
    /// Goes through the start of `input` as far as the end of the message it is in, or of
    /// `input`: how many bytes that is, and whether the message ends with them. At least
    /// one byte of an `input` that has any.
    fn through(&mut self, input: &[u8]) -> (usize, bool) {
        let mut taken = 0;
        while taken < input.len() {
            match self {
                Self::Prefix { seen, length } => {
                    // The flag byte is not looked at: the frame is passed on as it came.
                    if let (Some(slot), Some(&byte)) = (
                        seen.checked_sub(1).and_then(|at| length.get_mut(at)),
                        input.get(taken),
                    ) {
                        *slot = byte;
                    }
                    *seen += 1;
                    taken += 1;
                    if *seen == PREFIX {
                        let left = u32::from_be_bytes(*length);
                        *self = Self::Message { left };
                        if left == 0 {
                            *self = Self::default();
                            return (taken, true);
                        }
                    }
                }
                Self::Message { left } => {
                    let available = u32::try_from(input.len() - taken).unwrap_or(u32::MAX);
                    let step = (*left).min(available);
                    *left -= step;
                    // `step` is at most what is left of `input`, itself a `usize`.
                    taken += usize::try_from(step).unwrap_or(input.len() - taken);
                    if *left == 0 {
                        *self = Self::default();
                        return (taken, true);
                    }
                }
            }
        }
        (taken, false)
    }
}

/// Writes an answer's body in the text form, piece by piece, as it streams: base64 of
/// three bytes at a time, each message's end padded, so that a client has every message
/// whole as soon as its last byte has come.
#[derive(Debug, Clone, Default)]
pub struct TextEncoder {
    /// Bytes of a group of three not yet complete.
    carry: [u8; 2],
    /// How many of `carry` are held.
    carried: usize,
    place: Place,
}

impl TextEncoder {
    /// An encoder at the start of an answer's body.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether it holds bytes not yet written, which [`Self::finish`] writes.
    #[must_use]
    pub fn holds(&self) -> bool {
        self.carried > 0
    }

    /// Encodes the next piece of the body onto `out`.
    pub fn encode(&mut self, mut input: &[u8], out: &mut Vec<u8>) {
        while !input.is_empty() {
            let (taken, ended) = self.place.through(input);
            let (message, rest) = input.split_at(taken);
            self.put(message, out);
            if ended {
                self.flush(out);
            }
            input = rest;
        }
    }

    /// The body ends, with or without trailers: anything held is written, padded. A body
    /// that ends part way through a message (its upstream failed) is written as far as it
    /// came.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        self.flush(out);
        self.place = Place::default();
    }

    /// Ends the body with `trailers`, as their frame in the text form.
    ///
    /// # Errors
    ///
    /// [`TrailersTooLong`] where they cannot be said in one frame; nothing is written then
    /// but what was held.
    pub fn trailers(
        &mut self,
        trailers: &HeaderMap,
        out: &mut Vec<u8>,
    ) -> Result<(), TrailersTooLong> {
        self.finish(out);
        let mut frame = Vec::new();
        trailers_frame(trailers, &mut frame)?;
        encode_padded(&frame, out);
        Ok(())
    }

    /// Writes what of `bytes` makes whole groups of three with what is held, and holds the
    /// rest.
    fn put(&mut self, mut bytes: &[u8], out: &mut Vec<u8>) {
        if self.carried > 0 {
            let mut group = [0; 3];
            let (held, room) = group.split_at_mut(self.carried);
            held.copy_from_slice(self.carry.get(..self.carried).unwrap_or_default());
            let take = room.len().min(bytes.len());
            let (begun, rest) = bytes.split_at(take);
            if let Some(slot) = room.get_mut(..take) {
                slot.copy_from_slice(begun);
            }
            bytes = rest;
            if self.carried + take < group.len() {
                if let Some(slot) = self.carry.get_mut(..self.carried + take) {
                    slot.copy_from_slice(group.get(..self.carried + take).unwrap_or_default());
                }
                self.carried += take;
                return;
            }
            self.carried = 0;
            encode_padded(&group, out);
        }
        let (whole, rest) = bytes.split_at(bytes.len() / 3 * 3);
        encode_padded(whole, out);
        if let Some(slot) = self.carry.get_mut(..rest.len()) {
            slot.copy_from_slice(rest);
        }
        self.carried = rest.len();
    }

    /// Writes what is held, padded.
    fn flush(&mut self, out: &mut Vec<u8>) {
        let held = self.carry.get(..self.carried).unwrap_or_default();
        encode_padded(held, out);
        self.carried = 0;
    }
}

/// Appends `bytes` in base64, padded where they do not make whole groups of three.
fn encode_padded(bytes: &[u8], out: &mut Vec<u8>) {
    if bytes.is_empty() {
        return;
    }
    let start = out.len();
    out.resize(start + bytes.len().div_ceil(3) * 4, 0);
    let room = out.get_mut(start..).unwrap_or_default();
    // The room is exactly what padded base64 of `bytes` takes.
    let written = STANDARD.encode_slice(bytes, room).unwrap_or(0);
    out.truncate(start + written);
}

/// Appends the frame that carries an answer's `trailers` in its body: the flag byte
/// [`TRAILERS_FLAG`], the length of what follows, four bytes big-endian, then each field as
/// `name:value\r\n`, its name in lower case, as a [`HeaderMap`] holds it, and its value's
/// bytes as they are.
///
/// # Errors
///
/// [`TrailersTooLong`] where they come to 4 GiB or more; nothing is appended then.
pub fn trailers_frame(trailers: &HeaderMap, out: &mut Vec<u8>) -> Result<(), TrailersTooLong> {
    let length: usize = trailers
        .iter()
        .map(|(name, value)| name.as_str().len() + 1 + value.len() + 2)
        .sum();
    let length = u32::try_from(length).map_err(|_| TrailersTooLong)?;
    out.reserve(PREFIX + length as usize);
    out.push(TRAILERS_FLAG);
    out.extend_from_slice(&length.to_be_bytes());
    for (name, value) in trailers {
        out.extend_from_slice(name.as_str().as_bytes());
        out.push(b':');
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    Ok(())
}

/// Slow, plain readings of the same forms, for the tests and the fuzz targets.
#[cfg(any(test, feature = "reference"))]
pub mod reference {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    /// What [`super::TextDecoder`] makes of a whole body `text`: each group of four decoded
    /// on its own, or `None` where one is not base64 or the body ends part way through one.
    #[must_use]
    pub fn decode(text: &[u8]) -> Option<Vec<u8>> {
        if !text.len().is_multiple_of(4) {
            return None;
        }
        let mut out = Vec::new();
        for group in text.chunks(4) {
            out.extend(STANDARD.decode(group).ok()?);
        }
        Some(out)
    }

    /// What [`super::TextEncoder`] makes of a whole body `body`: the body cut into its
    /// frames, each read by its own prefix, and each in base64 on its own, padded; what is
    /// left at the end, a frame cut short, in base64 too.
    #[must_use]
    pub fn encode(body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut rest = body;
        while !rest.is_empty() {
            let length = match rest.get(1..5) {
                Some(&[a, b, c, d]) => u64::from(u32::from_be_bytes([a, b, c, d])),
                _ => u64::MAX,
            };
            let end = usize::try_from(length.saturating_add(5))
                .unwrap_or(usize::MAX)
                .min(rest.len());
            let (frame, after) = rest.split_at(end);
            out.extend(STANDARD.encode(frame).into_bytes());
            rest = after;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn b64(bytes: &[u8]) -> Vec<u8> {
        STANDARD.encode(bytes).into_bytes()
    }

    /// Decodes `text` cut at `cuts` (positions, in any order, any repeated).
    fn decode_cut(text: &[u8], cuts: &[usize]) -> Result<Vec<u8>, Malformed> {
        let mut decoder = TextDecoder::new();
        let mut out = Vec::new();
        for piece in pieces(text, cuts) {
            decoder.decode(piece, &mut out)?;
        }
        decoder.finish()?;
        Ok(out)
    }

    /// Encodes `body` cut at `cuts`.
    fn encode_cut(body: &[u8], cuts: &[usize]) -> Vec<u8> {
        let mut encoder = TextEncoder::new();
        let mut out = Vec::new();
        for piece in pieces(body, cuts) {
            encoder.encode(piece, &mut out);
        }
        encoder.finish(&mut out);
        out
    }

    /// `bytes` cut at each of `cuts` that falls inside it.
    fn pieces<'a>(bytes: &'a [u8], cuts: &[usize]) -> Vec<&'a [u8]> {
        let mut cuts: Vec<usize> = cuts.iter().map(|cut| cut % (bytes.len() + 1)).collect();
        cuts.sort_unstable();
        let mut out = Vec::new();
        let mut from = 0;
        for cut in cuts.into_iter().chain([bytes.len()]) {
            out.push(&bytes[from..cut]);
            from = cut;
        }
        out
    }

    /// A frame of a message, as gRPC writes one: flag 0, its length, itself.
    fn frame(message: &[u8]) -> Vec<u8> {
        let mut out = vec![0];
        out.extend_from_slice(&u32::try_from(message.len()).unwrap().to_be_bytes());
        out.extend_from_slice(message);
        out
    }

    #[test]
    fn a_text_body_is_base64_padded_wherever_its_sender_flushed() {
        let text = [b64(b"hello"), b64(b"!"), b64(b"grpc")].concat();
        assert_eq!(decode_cut(&text, &[]), Ok(b"hello!grpc".to_vec()));
        for cut in 0..=text.len() {
            assert_eq!(
                decode_cut(&text, &[cut]),
                Ok(b"hello!grpc".to_vec()),
                "cut at {cut}"
            );
        }
        assert_eq!(decode_cut(b"", &[]), Ok(Vec::new()));
    }

    #[test]
    fn a_text_body_that_is_not_base64_is_malformed() {
        for text in [
            &b"aGVsbG8"[..], // ends part way through a group
            b"aGV@bG8=",     // not a base64 character
            b"aG=sbG8=",     // padding inside a group
            b"=GVsbG8=",     // a group of padding first
            b"aGVs====",     // a group of padding alone
            b"aGVsbG8=\r\n", // a line break
            b"aGVsbG8 ",     // a space
            b"aGVsbG9=",     // padding over bits that are not zero
        ] {
            assert_eq!(
                decode_cut(text, &[]),
                Err(Malformed),
                "{:?}",
                String::from_utf8_lossy(text)
            );
        }
    }

    #[test]
    fn the_answer_is_padded_at_the_end_of_each_message() {
        let body = [frame(b"pong"), frame(b""), frame(b"a longer message")].concat();
        let expected = [
            b64(&frame(b"pong")),
            b64(&frame(b"")),
            b64(&frame(b"a longer message")),
        ]
        .concat();
        for cut in 0..=body.len() {
            assert_eq!(encode_cut(&body, &[cut]), expected, "cut at {cut}");
        }
    }

    #[test]
    fn a_message_is_written_whole_as_soon_as_its_last_byte_comes() {
        let mut encoder = TextEncoder::new();
        let mut out = Vec::new();
        encoder.encode(&frame(b"ping"), &mut out);
        assert_eq!(out, b64(&frame(b"ping")));
    }

    #[test]
    fn a_message_that_says_it_is_huge_is_never_held() {
        let mut encoder = TextEncoder::new();
        let mut out = Vec::new();
        encoder.encode(&[0, 0xff, 0xff, 0xff, 0xff], &mut out);
        let mut fed = 5;
        for _ in 0..999 {
            encoder.encode(&[7; 4096], &mut out);
            fed += 4096;
        }
        // All but the bytes of a group not yet complete have been written.
        assert_eq!(fed % 3, 2);
        let mut decoded = Vec::new();
        TextDecoder::new().decode(&out, &mut decoded).unwrap();
        assert_eq!(decoded.len(), fed - 2);
    }

    #[test]
    fn the_trailers_frame() {
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());
        trailers.insert("grpc-message", "ok%20then".parse().unwrap());
        let mut out = Vec::new();
        trailers_frame(&trailers, &mut out).unwrap();
        let lines = b"grpc-status:0\r\ngrpc-message:ok%20then\r\n";
        let mut expected = vec![0x80];
        expected.extend_from_slice(&u32::try_from(lines.len()).unwrap().to_be_bytes());
        expected.extend_from_slice(lines);
        assert_eq!(out, expected);

        // In the text form, after the body, anything held padded first.
        let mut encoder = TextEncoder::new();
        let mut text = Vec::new();
        encoder.encode(&frame(b"x")[..4], &mut text);
        encoder.trailers(&trailers, &mut text).unwrap();
        assert_eq!(text, [b64(&frame(b"x")[..4]), b64(&expected)].concat());
    }

    #[test]
    fn grpc_web_is_read_as_grpcs_own_content_type_is() {
        let read = |content_type: &str| {
            form(content_type.as_bytes()).map(|form| {
                (
                    form.text,
                    form.suffix
                        .map(|suffix| String::from_utf8_lossy(suffix).into_owned()),
                )
            })
        };
        assert_eq!(read("application/grpc-web"), Some((false, None)));
        assert_eq!(read("application/grpc-web-text"), Some((true, None)));
        assert_eq!(
            read("Application/GRPC-Web-Text+Proto"),
            Some((true, Some("Proto".into())))
        );
        assert_eq!(
            read("application/grpc-web+json; charset=utf-8"),
            Some((false, Some("json".into())))
        );
        assert_eq!(
            read("application/grpc-web;charset=utf-8"),
            Some((false, None))
        );
        assert_eq!(read("application/grpc-web+"), Some((false, None)));
        for not in [
            "application/grpc",
            "application/grpc+proto",
            "application/grpc-webby",
            "application/grpc-web-texts",
            "application/grpc-web-text-proto",
            "application/json",
            "",
        ] {
            assert_eq!(read(not), None, "{not}");
        }
    }

    #[test]
    fn the_backend_is_sent_grpcs_type_with_the_suffix() {
        let native = |content_type: &str| {
            String::from_utf8(native_type(form(content_type.as_bytes()).unwrap())).unwrap()
        };
        assert_eq!(native("application/grpc-web"), "application/grpc");
        assert_eq!(
            native("application/grpc-web-text+proto"),
            "application/grpc+proto"
        );
        assert_eq!(
            native("application/grpc-web+json; charset=utf-8"),
            "application/grpc+json"
        );
    }

    #[test]
    fn the_answer_is_text_only_where_accept_asks() {
        let wants = |values: &[&str]| wants_text(values.iter().map(|value| value.as_bytes()));
        assert!(wants(&["application/grpc-web-text"]));
        assert!(wants(&["application/grpc-web-text+proto"]));
        assert!(wants(&["text/html, application/grpc-web-text;q=0.9"]));
        assert!(wants(&["text/html", "application/grpc-web-text"]));
        assert!(!wants(&["application/grpc-web"]));
        assert!(!wants(&["*/*"]));
        assert!(!wants(&[]));
    }

    #[test]
    fn the_answer_says_grpc_web_with_the_upstreams_suffix() {
        let answer = |upstream: &str, text| {
            String::from_utf8(answer_type(upstream.as_bytes(), text)).unwrap()
        };
        assert_eq!(answer("application/grpc", false), "application/grpc-web");
        assert_eq!(
            answer("application/grpc", true),
            "application/grpc-web-text"
        );
        assert_eq!(
            answer("application/grpc+proto", true),
            "application/grpc-web-text+proto"
        );
        assert_eq!(
            answer("application/grpc+json;charset=utf-8", false),
            "application/grpc-web+json"
        );
    }

    #[test]
    fn no_trailers_are_an_empty_frame() {
        let mut out = Vec::new();
        trailers_frame(&HeaderMap::new(), &mut out).unwrap();
        assert_eq!(out, [0x80, 0, 0, 0, 0]);
    }

    proptest! {
        /// However it is cut, a text body decodes as its groups decode one by one.
        #[test]
        fn decoding_is_the_groups_decoded_one_by_one(
            text in prop::collection::vec(
                prop::sample::select(b"AQgw+/=Zaz09\r".to_vec()), 0..64),
            cuts in prop::collection::vec(any::<usize>(), 0..6),
        ) {
            prop_assert_eq!(decode_cut(&text, &cuts).ok(), reference::decode(&text));
        }

        /// Messages a sender wrote in base64, padded wherever it flushed, come back whole.
        #[test]
        fn what_is_flushed_anywhere_decodes_whole(
            flushes in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..20), 0..8),
            cuts in prop::collection::vec(any::<usize>(), 0..6),
        ) {
            let text: Vec<u8> = flushes.iter().flat_map(|bytes| b64(bytes)).collect();
            prop_assert_eq!(decode_cut(&text, &cuts), Ok(flushes.concat()));
        }

        /// However the answer is cut, it is written as its frames, each in base64 alone.
        #[test]
        fn encoding_is_each_frame_alone(
            body in prop::collection::vec(any::<u8>(), 0..80),
            cuts in prop::collection::vec(any::<usize>(), 0..6),
        ) {
            prop_assert_eq!(encode_cut(&body, &cuts), reference::encode(&body));
        }

        /// Well-formed frames, cut anywhere, are written as each in base64 alone, and read
        /// back whole.
        #[test]
        fn frames_go_round(
            messages in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..20), 0..6),
            cuts in prop::collection::vec(any::<usize>(), 0..6),
        ) {
            let body: Vec<u8> = messages.iter().flat_map(|message| frame(message)).collect();
            let text = encode_cut(&body, &cuts);
            let expected: Vec<u8> = messages.iter().flat_map(|message| b64(&frame(message))).collect();
            prop_assert_eq!(&text, &expected);
            prop_assert_eq!(decode_cut(&text, &cuts), Ok(body));
        }

        /// After each piece, all the answer has had but at most two bytes is written, and at
        /// a message's end all of it.
        #[test]
        fn nothing_is_held_but_a_groups_start(
            body in prop::collection::vec(any::<u8>(), 0..80),
            cuts in prop::collection::vec(any::<usize>(), 0..6),
        ) {
            let mut encoder = TextEncoder::new();
            let mut out = Vec::new();
            let mut fed = 0;
            for piece in pieces(&body, &cuts) {
                encoder.encode(piece, &mut out);
                fed += piece.len();
                let written = reference::decode(&out).expect("whole groups").len();
                prop_assert!(fed - written <= 2, "{} fed, {} written", fed, written);
            }
        }
    }
}
