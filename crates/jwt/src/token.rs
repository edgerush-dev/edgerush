//! A token in JWS compact form (RFC 7515 §7.1), read: its header and claims, and the
//! signature over the two.

use crate::Refusal;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde::de::{self, Deserializer, IgnoredAny, SeqAccess, Visitor};
use std::borrow::Cow;
use std::fmt;
use std::marker::PhantomData;
use std::ops::Range;

/// A token, read: what it says, borrowed from the token and from the buffer its parts were
/// decoded into.
#[derive(Debug)]
pub(crate) struct Read<'t, 'b> {
    /// The header's `alg`, not yet known to be one taken.
    pub(crate) alg: Text<'b>,
    /// The header's `kid`, if it has one.
    pub(crate) kid: Option<Text<'b>>,
    /// What it claims.
    pub(crate) claims: Claims<'b>,
    /// What is signed: the header and the claims as the token spells them, and the dot
    /// between them.
    pub(crate) signed: &'t str,
    /// The signature.
    pub(crate) signature: &'b [u8],
}

/// The JOSE header (RFC 7515 §4): what is read of it. A member it holds twice is refused
/// (§4: "MUST either reject ... or use ... the lexically last"), as are any it says must be
/// understood (`crit`, §4.1.11), since none is.
#[derive(Debug, Deserialize)]
struct Header<'b> {
    #[serde(borrow)]
    alg: Text<'b>,
    #[serde(borrow, default)]
    kid: Option<Text<'b>>,
    #[serde(default)]
    crit: Option<IgnoredAny>,
}

/// The claims read of a token (RFC 7519 §4.1); the others are left alone. One stated twice
/// is refused, as in the header.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct Claims<'b> {
    /// `iss`.
    #[serde(borrow, default)]
    pub(crate) iss: Option<Text<'b>>,
    /// `aud`: one audience, or a list.
    #[serde(borrow, default)]
    pub(crate) aud: Audiences<'b>,
    /// `exp`, in seconds since the epoch: a NumericDate, which may have a fraction.
    #[serde(default)]
    pub(crate) exp: Option<f64>,
    /// `nbf`, as `exp`.
    #[serde(default)]
    pub(crate) nbf: Option<f64>,
}

/// A JSON string, borrowed from what it was read from unless it had escapes to undo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Text<'b>(pub(crate) Cow<'b, str>);

impl std::ops::Deref for Text<'_> {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl<'de: 'b, 'b> Deserialize<'de> for Text<'b> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(TextVisitor(PhantomData))
    }
}

struct TextVisitor<'b>(PhantomData<&'b ()>);

impl<'de: 'b, 'b> Visitor<'de> for TextVisitor<'b> {
    type Value = Text<'b>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string")
    }

    fn visit_borrowed_str<E: de::Error>(self, text: &'de str) -> Result<Self::Value, E> {
        Ok(Text(Cow::Borrowed(text)))
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Self::Value, E> {
        Ok(Text(Cow::Owned(text.to_owned())))
    }
}

/// A token's audiences: `aud` as one string or as a list of them (RFC 7519 §4.1.3), none
/// when it has no `aud`.
#[derive(Debug, Default)]
pub(crate) struct Audiences<'b>(pub(crate) Vec<Text<'b>>);

impl<'de: 'b, 'b> Deserialize<'de> for Audiences<'b> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(AudiencesVisitor(PhantomData))
    }
}

struct AudiencesVisitor<'b>(PhantomData<&'b ()>);

impl<'de: 'b, 'b> Visitor<'de> for AudiencesVisitor<'b> {
    type Value = Audiences<'b>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string or a list of strings")
    }

    fn visit_borrowed_str<E: de::Error>(self, text: &'de str) -> Result<Self::Value, E> {
        Ok(Audiences(vec![Text(Cow::Borrowed(text))]))
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Self::Value, E> {
        Ok(Audiences(vec![Text(Cow::Owned(text.to_owned()))]))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Self::Value, A::Error> {
        let mut audiences = Vec::new();
        while let Some(audience) = list.next_element::<Text<'b>>()? {
            audiences.push(audience);
        }
        Ok(Audiences(audiences))
    }
}

/// Reads `token`, decoding its three parts into `buffer`: a header and claims that are
/// JSON objects, and a signature, each in base64url without padding. Whether what it says
/// is acceptable is not looked at here.
///
/// # Errors
///
/// [`Refusal::Malformed`] for anything that is not three such parts with a dot between
/// each, or a header that is not one: no `alg`, or a `crit`.
pub(crate) fn read<'t, 'b>(
    token: &'t str,
    buffer: &'b mut Vec<u8>,
) -> Result<Read<'t, 'b>, Refusal> {
    let mut parts = token.split('.');
    let (Some(header), Some(claims), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Refusal::Malformed);
    };
    let signed = token
        .get(..header.len() + 1 + claims.len())
        .ok_or(Refusal::Malformed)?;
    buffer.clear();
    buffer.reserve(token.len() / 4 * 3 + 3);
    let header = decoded(header, buffer)?;
    let claims = decoded(claims, buffer)?;
    let signature = decoded(signature, buffer)?;
    let buffer: &'b [u8] = buffer;
    let header: Header<'b> = object(&buffer[header])?;
    if header.crit.is_some() {
        return Err(Refusal::Malformed);
    }
    Ok(Read {
        alg: header.alg,
        kid: header.kid,
        claims: object(&buffer[claims])?,
        signed,
        signature: &buffer[signature],
    })
}

/// Decodes `part` onto the end of `buffer`, and says where in it it went.
fn decoded(part: &str, buffer: &mut Vec<u8>) -> Result<Range<usize>, Refusal> {
    let start = buffer.len();
    URL_SAFE_NO_PAD
        .decode_vec(part, buffer)
        .map_err(|_| Refusal::Malformed)?;
    Ok(start..buffer.len())
}

/// `json` read as a `T`, which must be a JSON object: serde would read a struct from an
/// array as well, which neither a header nor claims may be.
fn object<'b, T: Deserialize<'b>>(json: &'b [u8]) -> Result<T, Refusal> {
    let first = json
        .iter()
        .find(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r'));
    if first != Some(&b'{') {
        return Err(Refusal::Malformed);
    }
    serde_json::from_slice(json).map_err(|_| Refusal::Malformed)
}
