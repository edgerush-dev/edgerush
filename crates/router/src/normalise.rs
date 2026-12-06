//! Path normalisation: the one form of a request path that is both matched and forwarded.
//! It brings together the spellings RFC 3986 makes equivalent, and rejects the paths an
//! upstream could split or resolve otherwise than the gateway (encoded separators, encoded
//! or parameterised dot segments). What is assumed of the upstream is written down in the
//! architecture docs (data plane, protocol correctness): it decodes a path at most once,
//! splits it at `/` only, and may or may not know path parameters, decode before it looks
//! for them, or decode unreserved characters. Those assumptions do not make the two read
//! every path alike. A reserved character and its percent-encoding stay two spellings here,
//! as in RFC 3986 (`$` and `%24`, `:` and `%3A`), and so two paths to the router, while an
//! upstream that decodes once reads them as one; a path parameter (`/cart;x`) is part of its
//! segment here, while some upstreams set it aside. A route names each spelling it means to
//! take, and a listener in front of upstreams that set parameters aside has requests matched
//! on their paths without them ([`without_parameters`]). What lies outside the assumptions (decoding twice, Unicode look-alikes, file-system
//! rules for case and trailing dots) is not something a normal form can settle.
//!
//! A path in normal form starts with `/`; has no empty, `.` or `..` segments (a trailing
//! slash is allowed); and consists of plain path characters and percent-encodings in
//! upper-case hex that stand for anything but an unreserved character, a control character,
//! a slash or a backslash. Every path has at most one normal form, and paths the upstream
//! could split or resolve otherwise have none: they are rejected.
//!
//! Where a rule takes them ([`EncodedSlash::Keep`]), an encoded slash (`%2F`) may stand
//! inside a segment, for APIs that carry one there (GitLab's `group%2Fproject`): it is part
//! of its segment, matched and forwarded as `%2F`. Split at its encoded slashes, such a
//! segment has no empty piece and no `.` or `..` piece however spelt (a piece of parameters
//! alone, `;x`, is empty), which an upstream that decodes it would merge or resolve.

use std::borrow::Cow;

/// Whether an encoded slash (`%2F`) may stand inside a path segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EncodedSlash {
    /// Rejected: a separator to some servers, an ordinary character to others.
    #[default]
    Refuse,
    /// Part of its segment, kept as `%2F`.
    Keep,
}

/// What a path's parameters, the `;…` on a segment, are to matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PathParameters {
    /// Part of their segment, matched as written: `/cart;x` is not `/cart`.
    #[default]
    Match,
    /// Set aside, as servers that know them do: a path is matched without them
    /// ([`without_parameters`]) and forwarded with them.
    Ignore,
}

/// Brings a request path into normal form, or rejects it as ambiguous: an encoded slash
/// among the rest ([`normalise_path_with`] with [`EncodedSlash::Refuse`]).
///
/// # Errors
///
/// Returns a [`NormaliseError`] for paths that are not absolute or are ambiguous; the
/// request should be answered with 400.
pub fn normalise_path(path: &str) -> Result<Cow<'_, str>, NormaliseError> {
    normalise_path_with(path, EncodedSlash::Refuse)
}

/// Brings a request path into normal form, or rejects it as ambiguous; an encoded slash
/// inside a segment is rejected or kept as `slash` says.
///
/// `path` is the path alone, without the query string. Dot segments are resolved, duplicate
/// slashes merged, percent-encoded unreserved characters decoded (`%61` is `a`), other
/// encodings upper-cased, and raw bytes that do not belong in a path encoded. A path that
/// is already in normal form — the usual case — is returned as it is, without allocating.
///
/// # Errors
///
/// Returns a [`NormaliseError`] for paths that are not absolute or are ambiguous; the
/// request should be answered with 400.
pub fn normalise_path_with(
    path: &str,
    slash: EncodedSlash,
) -> Result<Cow<'_, str>, NormaliseError> {
    let segments = path.strip_prefix('/').ok_or(NormaliseError::NotAbsolute)?;
    if is_normal(segments) {
        return Ok(Cow::Borrowed(path));
    }

    let mut normal = String::with_capacity(path.len());
    let mut trailing_slash = false;
    for segment in segments.split('/') {
        let start = normal.len();
        normal.push('/');
        let encoded_dot = write_segment(segment, &mut normal, slash)?;
        let written = normal.get(start + 1..).unwrap_or_default();

        let dots = dot_segment(written.as_bytes());
        // Only `.` and `..` spelt plainly are dot segments to everybody.
        if dots.is_some() && (encoded_dot || !matches!(written, "." | "..")) {
            return Err(NormaliseError::AmbiguousDotSegment);
        }
        // Empty and dot segments leave no trace of their own, except that one at the very
        // end stands for a trailing slash.
        trailing_slash = dots.is_some() || written.is_empty();
        if trailing_slash {
            normal.truncate(start);
        }
        if dots == Some(Dots::Parent) {
            let parent = normal.rfind('/').ok_or(NormaliseError::AboveRoot)?;
            normal.truncate(parent);
        }
    }
    if trailing_slash {
        normal.push('/');
    }
    Ok(Cow::Owned(normal))
}

/// The path a request is matched on where path parameters are ignored: `path` with the
/// parameters taken off each of its segments, everything from a segment's first `;` to
/// its end, as servers that set them aside read it (Tomcat, Jetty, Spring).
/// `/admin;x=1;y=2/users` is `/admin/users`. A segment that was parameters alone leaves no
/// trace, as an empty one leaves none when a path is normalised, but that one at the very
/// end stands for a trailing slash: `/;x/admin` is `/admin` and `/admin/;x` is `/admin/`.
/// An encoded `;` (`%3B`) is no parameter, to those servers either.
///
/// `path` is in normal form, and so is what is returned: a `.` or `..` segment with
/// parameters has no normal form, so none comes to light here. A kept encoded slash is
/// part of its segment and goes with the parameters it stands among (`/a;x%2Fb` is `/a`).
/// A path without a `;`, the usual case, is returned as it is, without allocating.
#[must_use]
pub fn without_parameters(path: &str) -> Cow<'_, str> {
    if !path.contains(';') {
        return Cow::Borrowed(path);
    }
    let mut matched = String::with_capacity(path.len());
    let mut trailing_slash = false;
    for segment in path.strip_prefix('/').unwrap_or(path).split('/') {
        let name = segment.split_once(';').map_or(segment, |(name, _)| name);
        trailing_slash = name.is_empty();
        if !trailing_slash {
            matched.push('/');
            matched.push_str(name);
        }
    }
    if trailing_slash {
        matched.push('/');
    }
    Cow::Owned(matched)
}

/// Whether the path whose part after the first `/` is `segments` needs no work: the check
/// that keeps the usual case free of allocation. It may say no to a path that turns out to
/// be normal (any `%` does), never yes to one that is not.
fn is_normal(segments: &str) -> bool {
    let segments = segments.as_bytes();
    let mut segment_start = 0;
    for (at, &byte) in segments.iter().enumerate() {
        if byte == b'/' {
            let segment = segments.get(segment_start..at).unwrap_or_default();
            if segment.is_empty() || dot_segment(segment).is_some() {
                return false;
            }
            segment_start = at + 1;
        } else if !PLAIN[usize::from(byte)] {
            return false;
        }
    }
    // The last segment may be empty: a trailing slash.
    let last = segments.get(segment_start..).unwrap_or_default();
    dot_segment(last).is_none()
}

/// Appends `segment` with canonical percent-encoding. Says whether an encoded dot was
/// decoded on the way: a dot segment spelt that way is an attempt to hide it.
fn write_segment(
    segment: &str,
    normal: &mut String,
    slash: EncodedSlash,
) -> Result<bool, NormaliseError> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";

    let mut encoded_dot = false;
    // Where the piece being written began, and whether an encoded slash has ended one.
    let mut piece = normal.len();
    let mut slashed = false;
    let mut bytes = segment.bytes();
    while let Some(byte) = bytes.next() {
        let encoded = byte == b'%';
        let byte = if encoded {
            let mut digit = || bytes.next().and_then(hex_value);
            match (digit(), digit()) {
                (Some(high), Some(low)) => (high << 4) | low,
                _ => return Err(NormaliseError::InvalidPercentEncoding),
            }
        } else {
            byte
        };
        match byte {
            b'/' if encoded => {
                if slash == EncodedSlash::Refuse {
                    return Err(NormaliseError::EncodedSlash);
                }
                check_piece(normal.get(piece..).unwrap_or_default())?;
                normal.push_str("%2F");
                piece = normal.len();
                slashed = true;
            }
            b'\\' if encoded => return Err(NormaliseError::EncodedBackslash),
            b'\\' => return Err(NormaliseError::Backslash),
            0..=0x1F | 0x7F => return Err(NormaliseError::ControlCharacter),
            _ if is_unreserved(byte) || (!encoded && is_plain(byte)) => {
                encoded_dot |= encoded && byte == b'.';
                normal.push(char::from(byte));
            }
            _ => {
                // A nibble is below 16, so both positions exist.
                normal.push('%');
                normal.push(char::from(HEX[usize::from(byte >> 4)]));
                normal.push(char::from(HEX[usize::from(byte & 0xF)]));
            }
        }
    }
    if slashed {
        check_piece(normal.get(piece..).unwrap_or_default())?;
    }
    Ok(encoded_dot)
}

/// Holds a piece of a segment between encoded slashes to what an upstream that decodes
/// them would take for a segment of its own: neither empty nor dots, however spelt (the
/// piece is canonical by now, an encoded dot decoded). A piece of parameters alone (`;x`,
/// `%3Bx`) is empty to one that sets them aside, as [`dot_segment`] reads them.
fn check_piece(piece: &str) -> Result<(), NormaliseError> {
    let parameters_alone = piece.starts_with(';') || piece.starts_with("%3B");
    if piece.is_empty() || parameters_alone || dot_segment(piece.as_bytes()).is_some() {
        return Err(NormaliseError::AmbiguousEncodedSlash);
    }
    Ok(())
}

/// The value of one hex digit of a percent-encoding.
pub(crate) fn hex_value(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

/// [`is_plain`] for every byte, because the usual case is nothing but this check. A `u8`
/// always has a position in it.
const PLAIN: [bool; 256] = {
    let mut plain = [false; 256];
    let mut byte = u8::MIN;
    loop {
        plain[byte as usize] = is_plain(byte);
        if byte == u8::MAX {
            break plain;
        }
        byte += 1;
    }
};

/// The characters that never need encoding anywhere in a URI (RFC 3986 "unreserved").
const fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// The characters that may stand in a path segment as they are (RFC 3986 "pchar", less
/// `%`). The reserved ones among them are not the same as their encoded form, so neither
/// is turned into the other.
const fn is_plain(byte: u8) -> bool {
    is_unreserved(byte)
        || matches!(
            byte,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
        )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dots {
    Current,
    Parent,
}

/// Whether the segment is `.` or `..` once path parameters (`;…`) are set aside, the way
/// servers that know path parameters read it — including those that decode the path
/// first, to which an encoded `;` is a `;`. The segment has canonical encoding by now, so
/// that is `%3B` and nothing else.
fn dot_segment(segment: &[u8]) -> Option<Dots> {
    match segment {
        [b'.'] | [b'.', b';', ..] | [b'.', b'%', b'3', b'B', ..] => Some(Dots::Current),
        [b'.', b'.'] | [b'.', b'.', b';', ..] | [b'.', b'.', b'%', b'3', b'B', ..] => {
            Some(Dots::Parent)
        }
        _ => None,
    }
}

/// Why a request path has no normal form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NormaliseError {
    /// The path does not start with `/` (or is empty).
    #[error("path does not start with `/`")]
    NotAbsolute,
    /// A `%` that is not followed by two hex digits.
    #[error("path contains a malformed percent-encoding")]
    InvalidPercentEncoding,
    /// An encoded slash (`%2F`) where none is taken: a separator to some servers, an
    /// ordinary character to others.
    #[error("path contains an encoded slash")]
    EncodedSlash,
    /// An encoded backslash (`%5C`): a separator to some servers, an ordinary character to
    /// others.
    #[error("path contains an encoded backslash")]
    EncodedBackslash,
    /// An encoded slash taken where it stands beside an empty, `.` or `..` piece of its
    /// segment (`a%2F..%2Fb`, `a%2F%2Fb`, `a%2F;x`), which an upstream that decodes it
    /// would resolve or merge.
    #[error("path contains an encoded slash beside an empty or dot piece")]
    AmbiguousEncodedSlash,
    /// A backslash, which some servers read as a slash.
    #[error("path contains a backslash")]
    Backslash,
    /// A control character, raw or encoded.
    #[error("path contains a control character")]
    ControlCharacter,
    /// A `.` or `..` segment spelt with an encoded dot or carrying path parameters, their
    /// `;` encoded or not (`%2e%2e`, `..;x`, `..%3Bx`): a dot segment to some servers, an
    /// ordinary name to others.
    #[error("path contains a disguised `.` or `..` segment")]
    AmbiguousDotSegment,
    /// `..` segments that climb above the root.
    #[error("path climbs above the root")]
    AboveRoot,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reference;
    use crate::strategies::{nasty_path, parameter_path};
    use proptest::prelude::*;

    fn normalised(path: &str) -> String {
        normalise_path(path).unwrap().into_owned()
    }

    #[test]
    fn normal_paths_are_returned_as_they_are_without_allocating() {
        let paths = [
            "/",
            "/shop",
            "/shop/",
            "/shop/cart/42",
            "/.well-known/acme-challenge/x_Y-z~1",
            "/a.b/..c/d../...",
            "/odata/Orders(1)/$value",
            "/matrix;v=1/it's,a+b=c:d@e!&*",
        ];
        for path in paths {
            assert!(
                matches!(normalise_path(path), Ok(Cow::Borrowed(same)) if same == path),
                "{path:?}"
            );
        }
    }

    #[test]
    fn dot_segments_are_resolved() {
        assert_eq!(normalised("/a/./b"), "/a/b");
        assert_eq!(normalised("/a/../b"), "/b");
        assert_eq!(normalised("/a/b/../../c"), "/c");
        assert_eq!(normalised("/./a"), "/a");
        assert_eq!(normalised("/a/b/.."), "/a/");
        assert_eq!(normalised("/a/b/."), "/a/b/");
        assert_eq!(normalised("/a/.."), "/");
        assert_eq!(normalised("/."), "/");
    }

    #[test]
    fn duplicate_slashes_are_merged_and_a_trailing_slash_is_kept() {
        assert_eq!(normalised("//"), "/");
        assert_eq!(normalised("//a"), "/a");
        assert_eq!(normalised("/a//b///c"), "/a/b/c");
        assert_eq!(normalised("/a//"), "/a/");
        assert_eq!(normalised("/a/.//"), "/a/");
    }

    #[test]
    fn encoded_unreserved_characters_are_decoded() {
        assert_eq!(normalised("/%61dmin"), "/admin");
        assert_eq!(normalised("/%41%5A%7a%30%39%2D%5f%7E"), "/AZz09-_~");
        assert_eq!(normalised("/%2Ehidden/v1%2e2"), "/.hidden/v1.2");
    }

    #[test]
    fn other_encodings_are_kept_in_upper_case() {
        assert_eq!(normalised("/a%20b"), "/a%20b");
        assert_eq!(normalised("/caf%c3%a9"), "/caf%C3%A9");
        assert_eq!(normalised("/100%25"), "/100%25");
        // Reserved characters mean something else when encoded, so they stay as they came.
        assert_eq!(normalised("/a%3Bb;c/%40@/%2b+"), "/a%3Bb;c/%40@/%2B+");
        // An encoded `;` is only a disguise right after the dots of a dot segment: names
        // that merely have dots and an encoded `;` in them are names.
        assert_eq!(
            normalised("/...%3bx/..a%3Bb/x..%3B"),
            "/...%3Bx/..a%3Bb/x..%3B"
        );
    }

    #[test]
    fn raw_bytes_that_do_not_belong_in_a_path_are_encoded() {
        assert_eq!(normalised("/a b"), "/a%20b");
        assert_eq!(normalised("/café"), "/caf%C3%A9");
        assert_eq!(
            normalised("/<x>|{y}^`\"[z]"),
            "/%3Cx%3E%7C%7By%7D%5E%60%22%5Bz%5D"
        );
        assert_eq!(normalised("/a?b#c"), "/a%3Fb%23c");
    }

    #[test]
    fn every_spelling_of_a_path_has_the_same_normal_form() {
        for spelling in [
            "/caf%C3%A9/x",
            "/caf%c3%a9/x",
            "/café/x",
            "//caf%C3%A9/./y/../%78",
        ] {
            assert_eq!(normalised(spelling), "/caf%C3%A9/x", "{spelling:?}");
        }
    }

    #[test]
    fn ambiguous_paths_are_rejected_with_the_reason() {
        let cases = [
            ("", NormaliseError::NotAbsolute),
            ("*", NormaliseError::NotAbsolute),
            ("a/b", NormaliseError::NotAbsolute),
            ("%2Fa", NormaliseError::NotAbsolute),
            ("/a%", NormaliseError::InvalidPercentEncoding),
            ("/a%4", NormaliseError::InvalidPercentEncoding),
            ("/a%4g", NormaliseError::InvalidPercentEncoding),
            ("/a%+1", NormaliseError::InvalidPercentEncoding),
            ("/a%%41", NormaliseError::InvalidPercentEncoding),
            ("/a%é", NormaliseError::InvalidPercentEncoding),
            ("/a%2Fb", NormaliseError::EncodedSlash),
            ("/a%2fb", NormaliseError::EncodedSlash),
            ("/a%5Cb", NormaliseError::EncodedBackslash),
            ("/a%5c..%5cb", NormaliseError::EncodedBackslash),
            ("/a\\b", NormaliseError::Backslash),
            ("/a/..\\b", NormaliseError::Backslash),
            ("/a\0", NormaliseError::ControlCharacter),
            ("/a\r\nb", NormaliseError::ControlCharacter),
            ("/a\u{7f}", NormaliseError::ControlCharacter),
            ("/a%00", NormaliseError::ControlCharacter),
            ("/a%0d%0Ab", NormaliseError::ControlCharacter),
            ("/a%7F", NormaliseError::ControlCharacter),
            ("/a/%2e%2e/b", NormaliseError::AmbiguousDotSegment),
            ("/a/.%2E/b", NormaliseError::AmbiguousDotSegment),
            ("/a/%2e/b", NormaliseError::AmbiguousDotSegment),
            ("/a/..;/b", NormaliseError::AmbiguousDotSegment),
            ("/a/..;x=y/b", NormaliseError::AmbiguousDotSegment),
            ("/a/.;x", NormaliseError::AmbiguousDotSegment),
            ("/a/%2e%2e;x/b", NormaliseError::AmbiguousDotSegment),
            // The same with the `;` encoded: a server that decodes before it sets path
            // parameters aside reads `..;x`, and then `..`.
            ("/public/..%3Bx/admin", NormaliseError::AmbiguousDotSegment),
            ("/a/..%3b/b", NormaliseError::AmbiguousDotSegment),
            ("/a/.%3Bx", NormaliseError::AmbiguousDotSegment),
            ("/a/%2e%2e%3Bx/b", NormaliseError::AmbiguousDotSegment),
            ("/..", NormaliseError::AboveRoot),
            ("/../a", NormaliseError::AboveRoot),
            ("/a/../../b", NormaliseError::AboveRoot),
            ("/a/../..", NormaliseError::AboveRoot),
        ];
        for (path, reason) in cases {
            assert_eq!(normalise_path(path), Err(reason), "{path:?}");
        }
    }

    /// Parameters come off each segment, from its first `;` to its end, and the other
    /// segments stay as they are: how Tomcat, Jetty and Spring read a path (Envoy's
    /// CVE-2026-73511 was cutting the whole path at its first `;`).
    #[test]
    fn parameters_are_taken_off_each_segment() {
        let cases = [
            ("/admin;x", "/admin"),
            ("/admin;", "/admin"),
            ("/admin;x=1;y=2/users", "/admin/users"),
            ("/shop;v=2/cart;id=7/items", "/shop/cart/items"),
            ("/admin;x/", "/admin/"),
            ("/a/b;x;y;z", "/a/b"),
            // A segment that was parameters alone leaves no trace, as Tomcat merges it,
            ("/;x/admin", "/admin"),
            ("/a/;x/b", "/a/b"),
            ("/;x/;y/a", "/a"),
            // but that one at the very end stands for a trailing slash.
            ("/admin/;x", "/admin/"),
            ("/;x", "/"),
            ("/;", "/"),
            // An encoded `;` is no parameter.
            ("/cart%3Bx;y", "/cart%3Bx"),
            // A kept encoded slash is part of its segment, and goes with its parameters.
            ("/a%2Fb;x/c", "/a%2Fb/c"),
            ("/a;x%2Fb/c", "/a/c"),
        ];
        for (path, matched) in cases {
            assert_eq!(without_parameters(path), matched, "{path:?}");
        }
    }

    /// The usual case costs a search for `;` and nothing more.
    #[test]
    fn a_path_without_parameters_is_returned_as_it_is_without_allocating() {
        for path in [
            "/",
            "/shop",
            "/shop/",
            "/cart%3Bx/a%2Fb",
            "/it's,a+b=c:d@e!&*",
        ] {
            assert!(
                matches!(without_parameters(path), Cow::Borrowed(same) if same == path),
                "{path:?}"
            );
        }
    }

    fn kept(path: &str) -> String {
        normalise_path_with(path, EncodedSlash::Keep)
            .unwrap()
            .into_owned()
    }

    /// Where an encoded slash is taken, it is part of its segment: kept, in upper-case hex,
    /// and the rest of the path normalised as anywhere else (03 §11).
    #[test]
    fn an_encoded_slash_is_kept_inside_its_segment_where_it_is_taken() {
        assert_eq!(
            kept("/api/v4/projects/group%2Fproject"),
            "/api/v4/projects/group%2Fproject"
        );
        assert_eq!(
            kept("/api/v4/projects/group%2fproject/./x//y/../z"),
            "/api/v4/projects/group%2Fproject/x/z"
        );
        assert_eq!(kept("/a%2F%61/b%2Fc%2Fd"), "/a%2Fa/b%2Fc%2Fd");
        // Names that merely have dots in them are names, and a piece with a name before
        // its parameters is a piece.
        assert_eq!(kept("/a%2F...%2F.b%2Fc."), "/a%2F...%2F.b%2Fc.");
        assert_eq!(kept("/a;x%2Fb;y/c"), "/a;x%2Fb;y/c");
        assert_eq!(kept("/a%2Fb%3Bx"), "/a%2Fb%3Bx");
        // A path in normal form is still returned as it is.
        assert!(matches!(
            normalise_path_with("/shop/cart", EncodedSlash::Keep),
            Ok(Cow::Borrowed("/shop/cart"))
        ));
    }

    /// Split at its encoded slashes, a segment holds no empty piece and no dot piece,
    /// however spelt: an upstream that decodes `%2F` would merge the one and resolve the
    /// other, where the gateway sees one segment (03 §11).
    #[test]
    fn an_encoded_slash_beside_an_empty_or_dot_piece_is_rejected() {
        for path in [
            "/a%2F..%2Fb",
            "/a%2F%2E%2E%2Fb",
            "/a%2F%2e%2E%2Fb",
            "/a%2F.%2Fb",
            "/a%2F%2e",
            "/a%2F..",
            "/..%2Fa",
            "/.%2Fa",
            "/a%2F..;x%2Fb",
            "/a%2F..%3Bx%2Fb",
            "/a%2F.%3bx",
            "/a%2F%2Fb",
            "/%2Fa",
            "/a%2F",
            "/%2F",
            "/a/%2F/b",
            // A piece of parameters alone is empty to an upstream that sets them aside,
            // their `;` encoded or not.
            "/a%2F;",
            "/a%2F;x",
            "/a%2F;x%2Fb",
            "/;%2Fa",
            "/;x%2Fa",
            "/a%2F%3Bx",
            "/a%2F%3bx%2Fb",
        ] {
            assert_eq!(
                normalise_path_with(path, EncodedSlash::Keep),
                Err(NormaliseError::AmbiguousEncodedSlash),
                "{path:?}"
            );
        }
    }

    /// Taking an encoded slash takes nothing else.
    #[test]
    fn what_else_is_rejected_stays_rejected_where_an_encoded_slash_is_taken() {
        let cases = [
            ("/a%5Cb", NormaliseError::EncodedBackslash),
            ("/a%2Fb%5Cc", NormaliseError::EncodedBackslash),
            ("/a%2Fb\\c", NormaliseError::Backslash),
            ("/a%2F%00", NormaliseError::ControlCharacter),
            ("/a%2F%4", NormaliseError::InvalidPercentEncoding),
            ("/a%2Fb/%2e%2e/c", NormaliseError::AmbiguousDotSegment),
            ("/a%2Fb/../..", NormaliseError::AboveRoot),
            ("a%2Fb", NormaliseError::NotAbsolute),
        ];
        for (path, reason) in cases {
            assert_eq!(
                normalise_path_with(path, EncodedSlash::Keep),
                Err(reason),
                "{path:?}"
            );
        }
    }

    #[test]
    fn errors_describe_themselves() {
        assert_eq!(
            NormaliseError::AboveRoot.to_string(),
            "path climbs above the root"
        );
    }

    /// The definition of normal form from the module documentation, checked directly.
    fn is_in_normal_form(path: &str) -> bool {
        is_in_normal_form_with(path, EncodedSlash::Refuse)
    }

    /// The same, with encoded slashes taken where `slash` says.
    fn is_in_normal_form_with(path: &str, slash: EncodedSlash) -> bool {
        let Some(rest) = path.strip_prefix('/') else {
            return false;
        };
        let segments: Vec<&str> = rest.split('/').collect();
        let (last, others) = segments.split_last().unwrap();
        // Up to the first `;`, however it is written.
        let name = |text: &str| {
            let name = text.split(';').next().unwrap();
            name.split("%3B").next().unwrap().to_owned()
        };
        let is_dots = |text: &str| matches!(&*name(text), "." | "..");
        let well_formed = |segment: &str| {
            // Split at encoded slashes, where they are taken: no piece empty or dots, once
            // its parameters are set aside.
            let pieces: Vec<&str> = segment.split("%2F").collect();
            let pieces_well_formed = pieces.len() == 1
                || pieces
                    .iter()
                    .all(|piece| !name(piece).is_empty() && !is_dots(piece));
            let mut rest = segment.as_bytes();
            let mut encodings_are_canonical = true;
            while let Some((&byte, tail)) = rest.split_first() {
                rest = tail;
                if byte == b'%' {
                    let (digits, tail) = rest.split_at_checked(2).unwrap_or((b"", rest));
                    rest = tail;
                    let digits = std::str::from_utf8(digits).unwrap_or("");
                    let canonical = digits.len() == 2
                        && digits
                            .bytes()
                            .all(|digit| digit.is_ascii_digit() || (b'A'..=b'F').contains(&digit));
                    let value = u8::from_str_radix(digits, 16).unwrap_or(0);
                    encodings_are_canonical &= canonical
                        && !is_unreserved(value)
                        && !value.is_ascii_control()
                        && (value != b'/' || slash == EncodedSlash::Keep)
                        && value != b'\\';
                } else {
                    encodings_are_canonical &= is_plain(byte);
                }
            }
            !is_dots(segment) && pieces_well_formed && encodings_are_canonical
        };
        others
            .iter()
            .all(|segment| !segment.is_empty() && well_formed(segment))
            && well_formed(last)
    }

    proptest! {
        #[test]
        fn normalising_agrees_with_the_step_by_step_reference(path in nasty_path()) {
            let normal = normalise_path(&path).ok().map(Cow::into_owned);
            prop_assert_eq!(normal, reference::normalise_path(&path));
        }

        #[test]
        fn output_is_in_normal_form_and_normalising_it_again_changes_nothing(
            path in nasty_path()
        ) {
            if let Ok(normal) = normalise_path(&path) {
                prop_assert!(is_in_normal_form(&normal), "{normal:?}");
                let again = normalise_path(&normal);
                prop_assert_eq!(again.as_deref(), Ok(&*normal));
            }
        }

        #[test]
        fn paths_that_skip_the_work_are_in_normal_form(path in nasty_path()) {
            if let Ok(Cow::Borrowed(same)) = normalise_path(&path) {
                prop_assert!(is_in_normal_form(same), "{same:?}");
            }
        }

        #[test]
        fn arbitrary_text_never_panics(path in any::<String>()) {
            let absolute = format!("/{path}");
            let _ = (normalise_path(&path), normalise_path(&absolute));
            let keep = EncodedSlash::Keep;
            let _ = (normalise_path_with(&path, keep), normalise_path_with(&absolute, keep));
        }

        #[test]
        fn keeping_encoded_slashes_agrees_with_the_step_by_step_reference(path in nasty_path()) {
            let normal = normalise_path_with(&path, EncodedSlash::Keep).ok().map(Cow::into_owned);
            prop_assert_eq!(normal, reference::normalise_path_with(&path, EncodedSlash::Keep));
        }

        #[test]
        fn output_keeping_encoded_slashes_is_in_normal_form_and_stays_so(path in nasty_path()) {
            let keep = EncodedSlash::Keep;
            if let Ok(normal) = normalise_path_with(&path, keep) {
                prop_assert!(is_in_normal_form_with(&normal, keep), "{normal:?}");
                let again = normalise_path_with(&normal, keep);
                prop_assert_eq!(again.as_deref(), Ok(&*normal));
            }
        }

        /// What is matched on with parameters ignored is a path in normal form with no
        /// parameter left in it, is what the character-by-character reference makes, and
        /// is the path itself where it had none.
        #[test]
        fn a_path_without_its_parameters_is_normal_and_agrees_with_the_reference(
            path in prop_oneof![nasty_path(), parameter_path()]
        ) {
            let keep = EncodedSlash::Keep;
            if let Ok(normal) = normalise_path_with(&path, keep) {
                let matched = without_parameters(&normal);
                prop_assert!(is_in_normal_form_with(&matched, keep), "{matched:?}");
                prop_assert!(!matched.contains(';'), "{matched:?}");
                prop_assert_eq!(&*matched, reference::without_parameters(&normal));
                prop_assert_eq!(&*without_parameters(&matched), &*matched);
                prop_assert_eq!(
                    matches!(matched, Cow::Borrowed(_)),
                    !normal.contains(';'),
                    "{:?}", normal
                );
            }
        }

        #[test]
        fn taking_parameters_off_arbitrary_text_never_panics(path in any::<String>()) {
            let _ = without_parameters(&path);
        }

        /// Keeping encoded slashes changes nothing for a path without one: the two agree on
        /// every path but those the one rejects for an encoded slash alone.
        #[test]
        fn keeping_encoded_slashes_changes_only_paths_with_one(path in nasty_path()) {
            match normalise_path(&path) {
                Err(NormaliseError::EncodedSlash) => {}
                refused_or_not => {
                    prop_assert_eq!(normalise_path_with(&path, EncodedSlash::Keep), refused_or_not);
                }
            }
        }
    }
}
