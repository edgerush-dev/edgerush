//! Response compression: which answers a rule has compressed, in which coding, and what
//! their heads then say (RFC 9110 §8.4 and §12.5.3; 03 §5 in the docs).
//!
//! Four questions, each answered from what is passed in, the first two together by [`asked`]:
//!
//! - **In which coding** a client would have its answer: [`Coding::accepted`], from its
//!   request's `Accept-Encoding`.
//! - **Whether its size could be used against its client**: [`could_be_probed`], from the same
//!   request, whose answer then goes uncompressed.
//! - **Whether an answer may be compressed** at all: [`Compression::judge`], from its status
//!   and fields, whatever its client accepts.
//! - **What its head says** once it is: that it differs by `Accept-Encoding` ([`varies`]),
//!   and that its entity tag names it no longer byte for byte ([`coded_tag`]).
//!
//! Nothing is compressed here.

use crate::grpc_web::is_any_grpc;
use edgerush_router::Fields;
use http::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE,
    COOKIE, ETAG, VARY,
};
use http::{HeaderName, HeaderValue, StatusCode, Version};

/// The most content types a rule may list.
pub const MOST_TYPES: usize = 64;

/// The fewest bytes an answer of a stated length is compressed at, where its rule does not
/// say: below it the coding's own bytes and the work outweigh what is saved.
pub const MIN_LENGTH: u64 = 1024;

/// The content types compressed where a rule lists none, beside every `+json` and `+xml`
/// (SVG and XHTML among them). `text/event-stream` is not one: each event would cost a
/// flush.
const TYPES: [&str; 8] = [
    "text/html",
    "text/css",
    "text/plain",
    "text/javascript",
    "application/javascript",
    "application/json",
    "application/xml",
    "text/xml",
];

/// The suffixes of the content types compressed where a rule lists none.
const SUFFIXES: [&[u8]; 2] = [b"+json", b"+xml"];

/// The fields that hold a digest of an answer's bytes as its backend sent them, which
/// compressing it would make wrong (RFC 9530; RFC 1864).
const DIGESTS: [HeaderName; 3] = [
    HeaderName::from_static("content-digest"),
    HeaderName::from_static("repr-digest"),
    HeaderName::from_static("content-md5"),
];

/// A coding the gateway compresses in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coding {
    /// `zstd` (RFC 8878).
    Zstd,
    /// `gzip` (RFC 1952).
    Gzip,
}

impl Coding {
    /// Every one of them, the one preferred first where a client weighs them alike.
    pub const ALL: [Self; 2] = [Self::Zstd, Self::Gzip];

    /// What `Content-Encoding` calls it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Gzip => "gzip",
        }
    }

    /// Its name, as `Content-Encoding`'s value.
    #[must_use]
    pub fn value(self) -> HeaderValue {
        HeaderValue::from_static(self.name())
    }

    /// Whether `name`, from an `Accept-Encoding`, is this coding, in any case: `x-gzip` is
    /// gzip too (RFC 9110 §8.4.1.3).
    fn is_called(self, name: &[u8]) -> bool {
        match self {
            Self::Zstd => name.eq_ignore_ascii_case(b"zstd"),
            Self::Gzip => {
                name.eq_ignore_ascii_case(b"gzip") || name.eq_ignore_ascii_case(b"x-gzip")
            }
        }
    }

    /// The coding a client would have its answer in, from the values of its request's
    /// `Accept-Encoding` fields: the one it weighs highest, and of those it weighs alike the
    /// first of [`Coding::ALL`]. None where it accepts none of them, where it weighs
    /// `identity`, no coding at all, above them all, and where it says nothing.
    ///
    /// `*` stands for every coding not named, `identity` among them, and a weight of 0
    /// refuses. An element that is not a coding with at most a weight is passed over. Of a
    /// coding named twice the lower weight counts, so that a refusal holds wherever it
    /// stands.
    #[must_use]
    pub fn accepted<'a>(values: impl IntoIterator<Item = &'a [u8]>) -> Option<Self> {
        fn lower(kept: &mut Option<u16>, weight: u16) {
            *kept = Some(kept.map_or(weight, |kept| kept.min(weight)));
        }
        let mut named = [None; Self::ALL.len()];
        let mut identity = None;
        let mut any = None;
        for value in values {
            for element in value.split(|byte| *byte == b',') {
                let Some((name, weight)) = element_of(element) else {
                    continue;
                };
                if name == b"*" {
                    lower(&mut any, weight);
                } else if name.eq_ignore_ascii_case(b"identity") {
                    lower(&mut identity, weight);
                } else if let Some((_, kept)) = Self::ALL
                    .iter()
                    .zip(&mut named)
                    .find(|(coding, _)| coding.is_called(name))
                {
                    lower(kept, weight);
                }
            }
        }
        let mut best = None;
        let mut highest = 0;
        for (coding, weight) in Self::ALL.into_iter().zip(named) {
            let weight = weight.or(any).unwrap_or(0);
            if weight > highest {
                highest = weight;
                best = Some(coding);
            }
        }
        // Unsaid, `identity` is acceptable and preferred to nothing.
        best.filter(|_| highest >= identity.or(any).unwrap_or(0))
    }
}

/// Why a request's answer goes uncompressed, whatever the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unasked {
    /// Its client speaks HTTP/1.0, and is told of no body's length but by its connection
    /// closing.
    #[error("its client speaks HTTP/1.0")]
    Http10,
    /// Its `Accept-Encoding` accepts none of the codings, or would rather have none.
    #[error("its Accept-Encoding asks for no coding the gateway has")]
    NotAccepted,
    /// Another site may have made it, with its client's credentials ([`could_be_probed`]).
    #[error("another site may have made it, with its client's credentials")]
    Probed,
}

/// The coding a request may have its answer in, under a rule with compression, from the
/// `version` it came in and its `fields` as its client sent them; `certified` where its
/// client showed a certificate.
///
/// # Errors
///
/// [`Unasked`], if in none.
pub fn asked<F: Fields + ?Sized>(
    version: Version,
    fields: &F,
    certified: bool,
) -> Result<Coding, Unasked> {
    if version <= Version::HTTP_10 {
        return Err(Unasked::Http10);
    }
    let coding = Coding::accepted(fields.values(&ACCEPT_ENCODING)).ok_or(Unasked::NotAccepted)?;
    if could_be_probed(fields, certified) {
        return Err(Unasked::Probed);
    }
    Ok(coding)
}

/// Where a browser says a request of its comes from (Fetch Metadata Request Headers §2.4).
const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");

/// Whether a request with these fields may be another site's doing, made with its client's
/// credentials: its browser says it comes from another site, and it carries a `Cookie` or an
/// `Authorization`, or came on a connection whose client showed a certificate, as `certified`
/// says: a browser gives each of the three unasked.
///
/// Its answer is not to be compressed. Text that repeats compresses smaller, so a page that
/// can have a browser ask for one that holds a secret beside something the request chose, and
/// see how long the answers are, learns the secret guess by guess (BREACH). The page that
/// asks is another site's, and without the client's credentials the answer has no secret of
/// the client's to tell.
#[must_use]
pub fn could_be_probed<F: Fields + ?Sized>(fields: &F, certified: bool) -> bool {
    fields
        .values(&SEC_FETCH_SITE)
        .any(|site| trimmed(site).eq_ignore_ascii_case(b"cross-site"))
        && (certified
            || [COOKIE, AUTHORIZATION]
                .iter()
                .any(|credentials| fields.values(credentials).next().is_some()))
}

/// An element of an `Accept-Encoding`: its coding, and its weight in thousandths, 1000 where
/// it states none. Nothing for one that is not so written.
fn element_of(element: &[u8]) -> Option<(&[u8], u16)> {
    match element.iter().position(|byte| *byte == b';') {
        None => Some((trimmed(element), 1000)),
        Some(at) => {
            let (name, weight) = element.split_at_checked(at)?;
            Some((trimmed(name), weight_of(trimmed(weight.get(1..)?))?))
        }
    }
}

/// A weight, `q=` and a number from 0 to 1 of at most three decimals (RFC 9110 §12.4.2), in
/// thousandths.
fn weight_of(weight: &[u8]) -> Option<u16> {
    let [b'q' | b'Q', b'=', whole @ (b'0' | b'1'), rest @ ..] = weight else {
        return None;
    };
    let decimals = match rest {
        [] => rest,
        [b'.', decimals @ ..] if decimals.len() <= 3 => decimals,
        _ => return None,
    };
    let mut thousandths = 0;
    for place in 0..3 {
        let digit = decimals.get(place).copied().unwrap_or(b'0');
        if !digit.is_ascii_digit() {
            return None;
        }
        thousandths = thousandths * 10 + u16::from(digit - b'0');
    }
    match (whole, thousandths) {
        (b'0', _) => Some(thousandths),
        (_, 0) => Some(1000),
        _ => None,
    }
}

/// `bytes` without the white space at either end that a list and its parameters may have.
fn trimmed(mut bytes: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] | [rest @ .., b' ' | b'\t'] = bytes {
        bytes = rest;
    }
    bytes
}

/// Why an answer is not compressed, whatever its client accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unfit {
    /// Its status: 204 and 304 have no body, 206's is part of one, and a 1xx is no answer
    /// yet.
    Status,
    /// It is of no content type, of several, or of one its rule does not have compressed.
    ContentType,
    /// It states a length under its rule's least.
    Short,
    /// It has a `Content-Encoding` already.
    Encoded,
    /// It says `Cache-Control: no-transform`.
    NoTransform,
    /// It carries a digest of its bytes as they are.
    Digest,
}

/// Which of a rule's answers are compressed, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compression {
    /// The content types the rule lists, if it lists them itself.
    types: Option<Box<[Box<str>]>>,
    min_length: u64,
}

impl Compression {
    /// A rule's compression: the content types it is for, in place of the built-in ones, and
    /// the least length, in place of [`MIN_LENGTH`].
    ///
    /// # Errors
    ///
    /// Returns a [`CompressionError`] for a list of none or of more than [`MOST_TYPES`]; a
    /// type that is not `type/subtype` in lower case, with no parameters and no `*`; one of
    /// gRPC's or grpc-web's, whose messages are compressed one by one or not at all; or one
    /// listed twice.
    pub fn new<'a>(
        types: Option<impl IntoIterator<Item = &'a str>>,
        min_length: Option<u64>,
    ) -> Result<Self, CompressionError> {
        let types = types
            .map(|types| {
                let types: Vec<&str> = types.into_iter().collect();
                if types.is_empty() || types.len() > MOST_TYPES {
                    return Err(CompressionError::Count(types.len()));
                }
                for (at, listed) in types.iter().enumerate() {
                    if !is_type(listed) {
                        return Err(CompressionError::Type((*listed).to_owned()));
                    }
                    if is_any_grpc(listed.as_bytes()) {
                        return Err(CompressionError::Grpc((*listed).to_owned()));
                    }
                    if types.iter().take(at).any(|before| before == listed) {
                        return Err(CompressionError::Twice((*listed).to_owned()));
                    }
                }
                Ok(types.into_iter().map(Box::from).collect())
            })
            .transpose()?;
        Ok(Self {
            types,
            min_length: min_length.unwrap_or(MIN_LENGTH),
        })
    }

    /// Whether an answer of this status with these fields, as they go to the client, may be
    /// compressed. One that may says `Vary: Accept-Encoding` ([`varies`]) even to a client
    /// that accepts no coding, as another's is not the same.
    ///
    /// Whether it is an upgrade's, or the gateway's own, is not told by its head: those are
    /// not to be asked about.
    ///
    /// # Errors
    ///
    /// [`Unfit`], for one that may not.
    pub fn judge<F: Fields + ?Sized>(&self, status: StatusCode, fields: &F) -> Result<(), Unfit> {
        if status.is_informational()
            || matches!(
                status,
                StatusCode::NO_CONTENT | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED
            )
        {
            return Err(Unfit::Status);
        }
        let mut types = fields.values(&CONTENT_TYPE);
        match (types.next(), types.next()) {
            (Some(content_type), None) if self.takes(content_type) => {}
            _ => return Err(Unfit::ContentType),
        }
        // None stated is a body whose length its backend did not know as it began, which is
        // seldom a short one. One of nothing would come out longer, whatever the rule says.
        let length = fields
            .values(&CONTENT_LENGTH)
            .next()
            .and_then(|length| std::str::from_utf8(length).ok()?.parse::<u64>().ok());
        if length.is_some_and(|length| length < self.min_length.max(1)) {
            return Err(Unfit::Short);
        }
        if fields.values(&CONTENT_ENCODING).next().is_some() {
            return Err(Unfit::Encoded);
        }
        if lists(fields, &CACHE_CONTROL, b"no-transform") {
            return Err(Unfit::NoTransform);
        }
        if DIGESTS
            .iter()
            .any(|digest| fields.values(digest).next().is_some())
        {
            return Err(Unfit::Digest);
        }
        Ok(())
    }

    /// Whether answers of this `Content-Type` are compressed: its parameters aside, and in
    /// any case.
    fn takes(&self, content_type: &[u8]) -> bool {
        let end = content_type.iter().position(|byte| *byte == b';');
        let named = trimmed(
            content_type
                .get(..end.unwrap_or(content_type.len()))
                .unwrap_or_default(),
        );
        let is = |listed: &str| named.eq_ignore_ascii_case(listed.as_bytes());
        match &self.types {
            Some(types) => types.iter().any(|listed| is(listed)),
            None => {
                TYPES.into_iter().any(is)
                    || SUFFIXES.into_iter().any(|suffix| ends_in(named, suffix))
                        // gRPC's `application/grpc+json` is messages, not JSON.
                        && !is_any_grpc(named)
            }
        }
    }
}

/// Whether `bytes` end in `suffix`, in any case.
fn ends_in(bytes: &[u8], suffix: &[u8]) -> bool {
    bytes
        .len()
        .checked_sub(suffix.len())
        .and_then(|at| bytes.get(at..))
        .is_some_and(|end| end.eq_ignore_ascii_case(suffix))
}

/// Whether a type a rule lists is `type/subtype` in its one spelling: each a registered
/// name (RFC 6838 §4.2) in lower case, which has no `*`, no parameters and no white space.
fn is_type(listed: &str) -> bool {
    let name = |name: &str| {
        name.len() <= 127
            && name.bytes().all(|byte| {
                matches!(byte, b'a'..=b'z' | b'0'..=b'9') || b"!#$&-^_.+".contains(&byte)
            })
            && name
                .bytes()
                .next()
                .is_some_and(|first| first.is_ascii_alphanumeric())
    };
    listed
        .split_once('/')
        .is_some_and(|(kind, subtype)| name(kind) && name(subtype))
}

/// Whether a member of `name`'s list is `member`, in any case. One inside a quoted string is
/// taken for a member too.
fn lists<F: Fields + ?Sized>(fields: &F, name: &HeaderName, member: &[u8]) -> bool {
    fields
        .values(name)
        .flat_map(|value| value.split(|byte| *byte == b','))
        .any(|listed| trimmed(listed).eq_ignore_ascii_case(member))
}

/// Whether an answer's `Vary` says already that it differs by its request's
/// `Accept-Encoding`: by naming it, or by `*`.
#[must_use]
pub fn varies<F: Fields + ?Sized>(fields: &F) -> bool {
    lists(fields, &VARY, b"accept-encoding") || lists(fields, &VARY, b"*")
}

/// What becomes of an answer's `ETag` once it is compressed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tag {
    /// Nothing: it has none, or a weak one, which names what it says and not its bytes.
    Kept,
    /// It is made weak, this: a strong one names bytes the client is not sent.
    Weak(HeaderValue),
    /// It is taken off: it is no entity tag, or there are several.
    Dropped,
}

/// What becomes of the `ETag` of an answer with these fields once it is compressed (RFC 9110
/// §8.8.3): made weak where it is strong, so that a client's `If-None-Match` still finds it.
#[must_use]
pub fn coded_tag<F: Fields + ?Sized>(fields: &F) -> Tag {
    let mut tags = fields.values(&ETAG);
    let (tag, None) = (tags.next(), tags.next()) else {
        return Tag::Dropped;
    };
    let Some(tag) = tag else {
        return Tag::Kept;
    };
    let weak = tag.strip_prefix(b"W/");
    let [b'"', inner @ .., b'"'] = weak.unwrap_or(tag) else {
        return Tag::Dropped;
    };
    if !inner
        .iter()
        .all(|byte| matches!(byte, b'!' | b'#'..=b'~' | 0x80..))
    {
        return Tag::Dropped;
    }
    if weak.is_some() {
        return Tag::Kept;
    }
    HeaderValue::from_bytes(&[b"W/", tag].concat()).map_or(Tag::Dropped, Tag::Weak)
}

/// Why a rule's compression was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CompressionError {
    /// A list of content types that is empty or longer than its bound.
    #[error("compression content_types: {0} types, 1 to {MOST_TYPES}")]
    Count(usize),
    /// A content type that is not in its one spelling.
    #[error(
        "compression content type `{0}`: `type/subtype` in lower case, with no parameters and \
         no `*`"
    )]
    Type(String),
    /// A content type of gRPC's or grpc-web's.
    #[error("compression content type `{0}`: gRPC is never compressed")]
    Grpc(String),
    /// A content type listed twice.
    #[error("compression content type `{0}` is listed twice")]
    Twice(String),
}

/// How a client's `Accept-Encoding` is read, as its grammar is described, for the tests and
/// the fuzz target to hold [`Coding::accepted`] to: in text, a weight as a number.
#[cfg(any(test, feature = "reference"))]
pub mod reference {
    use super::Coding;

    /// What [`Coding::accepted`] comes to.
    #[must_use]
    pub fn accepted(values: &[&[u8]]) -> Option<Coding> {
        // Bytes past ASCII are in no name or weight that is read, so each may stand as any
        // character that is not either.
        let list = values
            .iter()
            .map(|value| {
                value
                    .iter()
                    .map(|byte| char::from(*byte))
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join(",");
        let elements: Vec<(String, f64)> = list.split(',').filter_map(element).collect();
        let weighed = |names: &[&str]| {
            elements
                .iter()
                .filter(|(name, _)| names.contains(&name.as_str()))
                .map(|(_, weight)| *weight)
                .reduce(f64::min)
        };
        let any = weighed(&["*"]);
        let identity = weighed(&["identity"]).or(any).unwrap_or(0.0);
        Coding::ALL
            .into_iter()
            .map(|coding| {
                let names: &[&str] = match coding {
                    Coding::Zstd => &["zstd"],
                    Coding::Gzip => &["gzip", "x-gzip"],
                };
                (coding, weighed(names).or(any).unwrap_or(0.0))
            })
            .filter(|(_, weight)| *weight > 0.0 && *weight >= identity)
            // The last of those equal, so the first preferred is put last.
            .rev()
            .max_by(|(_, one), (_, other)| one.total_cmp(other))
            .map(|(coding, _)| coding)
    }

    fn element(element: &str) -> Option<(String, f64)> {
        let space = [' ', '\t'];
        let (name, weight) = match element.split_once(';') {
            None => (element, 1.0),
            Some((name, weight)) => {
                let weight = weight.trim_matches(space).to_ascii_lowercase();
                let number = weight.strip_prefix("q=")?;
                let spelt = number == "0"
                    || number == "1"
                    || (number.starts_with("0.") || number.starts_with("1."))
                        && number.len() <= 5
                        && number.chars().skip(2).all(|digit| digit.is_ascii_digit());
                let number: f64 = spelt.then(|| number.parse().ok())??;
                (name, (number <= 1.0).then_some(number)?)
            }
        };
        Some((name.trim_matches(space).to_ascii_lowercase(), weight))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderMap;
    use proptest::prelude::*;

    fn accepted(values: &[&str]) -> Option<Coding> {
        Coding::accepted(values.iter().map(|value| value.as_bytes()))
    }

    /// Another site's request is one its browser says is, and has something to give away only
    /// with its client's credentials.
    #[test]
    fn a_request_could_be_probed_from_another_site_with_credentials() {
        let shown = |fields: &[(&'static str, &'static str)], certified| {
            let fields: HeaderMap = fields
                .iter()
                .map(|(name, value)| {
                    (
                        HeaderName::from_static(name),
                        HeaderValue::from_static(value),
                    )
                })
                .collect();
            could_be_probed(&fields, certified)
        };
        let probed = |fields: &[(&'static str, &'static str)]| shown(fields, false);
        const CROSS: (&str, &str) = ("sec-fetch-site", "cross-site");
        const COOKIE: (&str, &str) = ("cookie", "session=1");
        const AUTHORIZATION: (&str, &str) = ("authorization", "Basic YTpi");
        for fields in [
            &[CROSS, COOKIE][..],
            &[CROSS, AUTHORIZATION],
            &[CROSS, COOKIE, AUTHORIZATION],
            &[("sec-fetch-site", " Cross-Site "), COOKIE],
            // Said twice, the worse is believed.
            &[("sec-fetch-site", "same-origin"), CROSS, COOKIE],
        ] {
            assert!(probed(fields), "{fields:?}");
        }
        for fields in [
            &[][..],
            &[CROSS],
            &[COOKIE, AUTHORIZATION],
            &[("sec-fetch-site", "same-origin"), COOKIE],
            &[("sec-fetch-site", "same-site"), COOKIE],
            &[("sec-fetch-site", "none"), COOKIE],
        ] {
            assert!(!probed(fields), "{fields:?}");
        }
        // A certificate is one too, which no field says.
        assert!(shown(&[CROSS], true));
        assert!(!shown(&[("sec-fetch-site", "same-origin")], true));
        assert!(!shown(&[], true));
    }

    #[test]
    fn a_client_is_answered_in_a_coding_it_accepts() {
        for says in [
            "gzip",
            "GZip",
            "x-gzip",
            "gzip, deflate, br",
            "br;q=1.0, gzip;q=0.8, *;q=0.1",
            "zstd;q=0.9, gzip",
            "zstd;q=0, *",
            "deflate , gzip ; q=0.5",
            "gzip;q=0.001",
            "gzip;Q=1.000",
            "gzip;q=1.",
            "gzip, identity",
            "identity;q=0, gzip;q=0.1",
            ",, gzip,",
            "*;q=0, gzip",
        ] {
            assert_eq!(accepted(&[says]), Some(Coding::Gzip), "{says}");
        }
        assert_eq!(accepted(&["br", "gzip"]), Some(Coding::Gzip));
        // zstd first where the two are weighed alike.
        for says in [
            "zstd",
            "ZStd;q=0.1",
            "gzip, deflate, br, zstd",
            "gzip;q=0.5, zstd;q=0.5",
            "gzip;q=0.5, zstd;q=0.6",
            "gzip;q=0, *",
            "*",
            "*;q=0.5, identity;q=0.5",
        ] {
            assert_eq!(accepted(&[says]), Some(Coding::Zstd), "{says}");
        }
        assert_eq!(accepted(&["gzip", "zstd"]), Some(Coding::Zstd));
    }

    #[test]
    fn a_client_that_refuses_or_does_not_say_is_answered_uncompressed() {
        for says in [
            "",
            "identity",
            "br",
            "deflate, br",
            "zstd;q=0",
            "x-zstd",
            "gzip;q=0",
            "gzip;q=0.000",
            "*;q=0",
            "*, gzip;q=0, zstd;q=0",
            "gzipped",
            // `identity` is what it would rather have.
            "gzip;q=0.5, identity",
            "gzip;q=0.5, zstd;q=0.5, *",
            // Refused once is refused, on either side.
            "gzip, gzip;q=0",
            "gzip;q=0, gzip",
            "gzip, x-gzip;q=0",
        ] {
            assert_eq!(accepted(&[says]), None, "{says}");
        }
        assert_eq!(accepted(&[]), None);
        assert_eq!(accepted(&["gzip", "gzip;q=0"]), None);
    }

    /// An element that is not a coding with at most a weight says nothing, and the others
    /// still do.
    #[test]
    fn a_malformed_element_is_passed_over() {
        for says in [
            "gzip;q=2",
            "gzip;q=1.001",
            "gzip;q=0.1234",
            "gzip;q=.5",
            "gzip;q=-1",
            "gzip;q=",
            "gzip;q",
            "gzip;",
            "gzip;q = 1",
            "gzip;level=9",
            "gzip;q=1;level=9",
            "gzip;q=0.5x",
            "gzip deflate",
            "\"gzip\"",
        ] {
            assert_eq!(accepted(&[says]), None, "{says}");
            let beside = format!("{says}, gzip;q=0.3");
            assert_eq!(accepted(&[&beside]), Some(Coding::Gzip), "{beside}");
        }
    }

    fn head(fields: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut head = HeaderMap::new();
        for (name, value) in fields {
            head.append(*name, HeaderValue::from_static(value));
        }
        head
    }

    fn built_in() -> Compression {
        Compression::new(None::<[&str; 0]>, None).unwrap()
    }

    fn listing(types: &[&str]) -> Compression {
        Compression::new(Some(types.iter().copied()), None).unwrap()
    }

    fn judged(rule: &Compression, fields: &[(&'static str, &'static str)]) -> Result<(), Unfit> {
        rule.judge(StatusCode::OK, &head(fields))
    }

    #[test]
    fn text_is_compressed_where_a_rule_lists_no_types() {
        for fits in [
            "text/html",
            "text/html; charset=utf-8",
            "Text/HTML ;charset=utf-8",
            "text/css",
            "text/plain",
            "text/javascript",
            "application/javascript",
            "application/json",
            "application/problem+json",
            "application/LD+JSON; profile=x",
            "application/xml",
            "text/xml",
            "image/svg+xml",
            "application/xhtml+xml",
        ] {
            assert_eq!(
                judged(&built_in(), &[("content-type", fits)]),
                Ok(()),
                "{fits}"
            );
        }
        for unfit in [
            "image/png",
            "video/mp4",
            "application/octet-stream",
            "application/zip",
            "text/event-stream",
            "text/htmlx",
            "application/json-seq",
            "application/grpc",
            "application/grpc+json",
            "application/grpc-web+json",
            "application/grpc-web-text+xml; charset=utf-8",
            "json",
            "",
        ] {
            assert_eq!(
                judged(&built_in(), &[("content-type", unfit)]),
                Err(Unfit::ContentType),
                "{unfit}"
            );
        }
    }

    #[test]
    fn an_answer_of_no_content_type_or_of_two_is_not_compressed() {
        assert_eq!(judged(&built_in(), &[]), Err(Unfit::ContentType));
        assert_eq!(
            judged(
                &built_in(),
                &[("content-type", "text/html"), ("content-type", "text/css")]
            ),
            Err(Unfit::ContentType)
        );
    }

    #[test]
    fn a_rule_s_own_list_replaces_the_built_in_one() {
        let rule = listing(&["text/event-stream", "font/ttf"]);
        for (content_type, judgement) in [
            ("text/event-stream", Ok(())),
            ("Font/TTF; x=y", Ok(())),
            ("text/html", Err(Unfit::ContentType)),
            ("application/problem+json", Err(Unfit::ContentType)),
        ] {
            assert_eq!(
                judged(&rule, &[("content-type", content_type)]),
                judgement,
                "{content_type}"
            );
        }
    }

    #[test]
    fn a_short_answer_is_not_compressed_and_one_of_no_stated_length_is() {
        let page = ("content-type", "text/html");
        let sent = |rule: &Compression, length| judged(rule, &[page, ("content-length", length)]);
        assert_eq!(sent(&built_in(), "1023"), Err(Unfit::Short));
        assert_eq!(sent(&built_in(), "1024"), Ok(()));
        assert_eq!(judged(&built_in(), &[page]), Ok(()));

        let rule = |least| Compression::new(None::<[&str; 0]>, Some(least)).unwrap();
        assert_eq!(sent(&rule(5000), "4999"), Err(Unfit::Short));
        // Nothing at all is never compressed: it would come out longer.
        assert_eq!(sent(&rule(0), "1"), Ok(()));
        assert_eq!(sent(&rule(0), "0"), Err(Unfit::Short));
        assert_eq!(sent(&rule(5000), "5000"), Ok(()));
    }

    #[test]
    fn an_answer_compression_would_spoil_is_left_alone() {
        for (name, value, unfit) in [
            ("content-encoding", "br", Unfit::Encoded),
            ("content-encoding", "identity", Unfit::Encoded),
            ("cache-control", "no-transform", Unfit::NoTransform),
            (
                "cache-control",
                "public, No-Transform ,max-age=60",
                Unfit::NoTransform,
            ),
            ("content-digest", "sha-256=:AAAA:", Unfit::Digest),
            ("repr-digest", "sha-256=:AAAA:", Unfit::Digest),
            ("content-md5", "AAAA", Unfit::Digest),
        ] {
            assert_eq!(
                judged(&built_in(), &[("content-type", "text/html"), (name, value)]),
                Err(unfit),
                "{name}: {value}"
            );
        }
        // Neither of these is any of those.
        assert_eq!(
            judged(
                &built_in(),
                &[
                    ("content-type", "text/html"),
                    ("cache-control", "private, max-age=0"),
                    ("cache-control", "no-transformation"),
                ]
            ),
            Ok(())
        );
    }

    #[test]
    fn only_a_status_with_a_whole_body_is_compressed() {
        let page = head(&[("content-type", "text/html")]);
        for status in [200, 201, 203, 301, 404, 416, 500, 503] {
            let status = StatusCode::from_u16(status).unwrap();
            assert_eq!(built_in().judge(status, &page), Ok(()), "{status}");
        }
        for status in [101, 103, 204, 206, 304] {
            let status = StatusCode::from_u16(status).unwrap();
            assert_eq!(
                built_in().judge(status, &page),
                Err(Unfit::Status),
                "{status}"
            );
        }
    }

    #[test]
    fn a_vary_is_read_for_what_it_says() {
        assert!(varies(&head(&[("vary", "Origin, accept-Encoding")])));
        assert!(varies(&head(&[
            ("vary", "Origin"),
            ("vary", "Accept-Encoding")
        ])));
        assert!(varies(&head(&[("vary", "*")])));
        assert!(!varies(&head(&[("vary", "Origin")])));
        assert!(!varies(&head(&[("vary", "x-accept-encoding")])));
        assert!(!varies(&head(&[])));
    }

    #[test]
    fn a_strong_tag_is_made_weak_and_what_is_no_tag_is_dropped() {
        let weak = |tag| Tag::Weak(HeaderValue::from_static(tag));
        for (tags, becomes) in [
            (&[][..], Tag::Kept),
            (&["\"33a6\""][..], weak("W/\"33a6\"")),
            (&["\"\""][..], weak("W/\"\"")),
            (&["W/\"33a6\""][..], Tag::Kept),
            (&["33a6"][..], Tag::Dropped),
            (&["\""][..], Tag::Dropped),
            (&["w/\"33a6\""][..], Tag::Dropped),
            (&["\"a\"b\""][..], Tag::Dropped),
            (&["\"a b\""][..], Tag::Dropped),
            (&["\"a\"", "\"b\""][..], Tag::Dropped),
        ] {
            let mut fields = HeaderMap::new();
            for tag in tags {
                fields.append(ETAG, HeaderValue::from_static(tag));
            }
            assert_eq!(coded_tag(&fields), becomes, "{tags:?}");
        }
    }

    #[test]
    fn every_problem_of_a_rule_s_list_is_refused() {
        let refused = |types: &[&str]| {
            Compression::new(Some(types.iter().copied()), None)
                .unwrap_err()
                .to_string()
        };
        for wrong in [
            "",
            "text",
            "text/",
            "/html",
            "Text/html",
            "text/*",
            "*/*",
            "text/html; charset=utf-8",
            " text/html",
            "text/html/x",
            "text/+xml",
        ] {
            assert_eq!(
                refused(&["text/css", wrong]),
                format!(
                    "compression content type `{wrong}`: `type/subtype` in lower case, with no \
                     parameters and no `*`"
                )
            );
        }
        for grpc in [
            "application/grpc",
            "application/grpc+proto",
            "application/grpc-web",
            "application/grpc-web-text+proto",
        ] {
            assert_eq!(
                refused(&[grpc]),
                format!("compression content type `{grpc}`: gRPC is never compressed")
            );
        }
        assert_eq!(
            refused(&["text/css", "text/html", "text/css"]),
            "compression content type `text/css` is listed twice"
        );
        assert_eq!(refused(&[]), "compression content_types: 0 types, 1 to 64");
        let many: Vec<String> = (0..=MOST_TYPES).map(|n| format!("text/x-{n}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(
            refused(&many),
            "compression content_types: 65 types, 1 to 64"
        );
        assert!(
            Compression::new(
                many.get(..MOST_TYPES).map(|types| types.iter().copied()),
                None
            )
            .is_ok()
        );
    }

    /// Any type a rule may list is one its answers are judged by, whatever their case and
    /// parameters.
    fn listable() -> impl Strategy<Value = String> {
        "[a-z][a-z0-9.+-]{0,8}/[a-z0-9][a-z0-9.+-]{0,12}"
            .prop_filter("gRPC's", |listed| !is_any_grpc(listed.as_bytes()))
    }

    proptest! {
        #[test]
        fn an_accept_encoding_is_read_as_its_grammar_is_described(
            values in prop::collection::vec(prop::collection::vec((
                prop::sample::select(vec![
                    "gzip", "GZIP", "x-gzip", "zstd", "br", "identity", "Identity", "*", "", "g zip",
                ]),
                prop::sample::select(vec![
                    "", ";q=0", ";q=1", "; q=0.5", " ;Q=0.500 ", ";q=0.001", ";q=1.0", ";q=1.1",
                    ";q=0.", ";q=0.0000", ";q=x", ";", ";;q=1", ";q=1;q=0", ";v=1",
                ]),
                prop::sample::select(vec!["", " ", "\t"]),
            ), 0..5), 0..3),
        ) {
            let values: Vec<String> = values
                .iter()
                .map(|value| {
                    let elements: Vec<String> = value
                        .iter()
                        .map(|(name, weight, space)| format!("{space}{name}{weight}{space}"))
                        .collect();
                    elements.join(",")
                })
                .collect();
            let values: Vec<&[u8]> = values.iter().map(String::as_bytes).collect();
            prop_assert_eq!(
                Coding::accepted(values.iter().copied()),
                reference::accepted(&values)
            );
        }

        #[test]
        fn any_bytes_are_read_as_the_grammar_is_described(
            values in prop::collection::vec("[gzipx*;q=01., \\-\\t\u{e9}]{0,24}", 0..3),
        ) {
            let values: Vec<&[u8]> = values.iter().map(String::as_bytes).collect();
            prop_assert_eq!(
                Coding::accepted(values.iter().copied()),
                reference::accepted(&values)
            );
        }

        #[test]
        fn a_type_listed_is_compressed_however_an_answer_spells_it(
            listed in listable(),
            other in listable(),
            upper in any::<bool>(),
            parameters in prop::sample::select(vec!["", "; charset=utf-8", " ;x", "\t"]),
        ) {
            prop_assume!(listed != other);
            let rule = listing(&[&listed]);
            let spelt = if upper { listed.to_ascii_uppercase() } else { listed };
            let spelt = format!("{spelt}{parameters}");
            let other = format!("{other}{parameters}");
            prop_assert!(rule.takes(spelt.as_bytes()), "{}", spelt);
            prop_assert!(!rule.takes(other.as_bytes()), "{}", other);
        }
    }
}
