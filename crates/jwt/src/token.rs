//! A token in JWS compact form (RFC 7515 §7.1), read: its header and claims, and the
//! signature over the two.

use crate::Refusal;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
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
    /// The claims as decoded, JSON, for those a limit reads ([`wanted`]).
    pub(crate) claims_json: &'b [u8],
    /// Every part as decoded: what a text borrowed from them is a slice of.
    pub(crate) decoded: &'b [u8],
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
    /// `sub`, if it is a text: one of another type is no subject, and not a refusal, as a
    /// claim the check does not need. Stated twice, refused as the others are.
    #[serde(borrow, default)]
    pub(crate) sub: MaybeText<'b>,
}

/// A JSON value read for its text: none if it is anything else, which is passed over
/// whole.
#[derive(Debug, Default)]
pub(crate) struct MaybeText<'b>(pub(crate) Option<Text<'b>>);

impl<'de: 'b, 'b> Deserialize<'de> for MaybeText<'b> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(MaybeTextVisitor(PhantomData))
    }
}

struct MaybeTextVisitor<'b>(PhantomData<&'b ()>);

impl<'de: 'b, 'b> Visitor<'de> for MaybeTextVisitor<'b> {
    type Value = MaybeText<'b>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_borrowed_str<E: de::Error>(self, text: &'de str) -> Result<Self::Value, E> {
        Ok(MaybeText(Some(Text(Cow::Borrowed(text)))))
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Self::Value, E> {
        Ok(MaybeText(Some(Text(Cow::Owned(text.to_owned())))))
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(MaybeText(None))
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Ok(MaybeText(None))
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Ok(MaybeText(None))
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(MaybeText(None))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(MaybeText(None))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Self::Value, A::Error> {
        while list.next_element::<IgnoredAny>()?.is_some() {}
        Ok(MaybeText(None))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(MaybeText(None))
    }
}

/// The claims `names` asks for, each in its place: a claim of the token's top level that
/// is a text, as the token states it; none where the token has no such claim, or one of
/// another type. A claim stated twice is read as its last, as RFC 7519 §4 allows: the
/// token was found good without reading it, and what a limit reads is not to decide whether
/// it passes.
pub(crate) fn wanted<'b>(
    json: &'b [u8],
    names: &[Box<str>],
) -> Result<Box<[Option<Text<'b>>]>, Refusal> {
    let mut found: Box<[Option<Text<'b>>]> = names.iter().map(|_| None).collect();
    let seed = Wanted {
        names,
        found: &mut found,
    };
    let mut reader = serde_json::Deserializer::from_slice(json);
    seed.deserialize(&mut reader)
        .and_then(|()| reader.end())
        .map_err(|_| Refusal::Malformed)?;
    Ok(found)
}

/// Reads the claims [`wanted`] asks for into their places.
struct Wanted<'n, 'f, 'b> {
    names: &'n [Box<str>],
    found: &'f mut [Option<Text<'b>>],
}

impl<'de: 'b, 'b> DeserializeSeed<'de> for Wanted<'_, '_, 'b> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de: 'b, 'b> Visitor<'de> for Wanted<'_, '_, 'b> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(name) = map.next_key::<Text<'b>>()? {
            match self.names.iter().position(|wanted| **wanted == *name) {
                Some(at) => {
                    let value = map.next_value::<MaybeText<'b>>()?.0;
                    if let Some(place) = self.found.get_mut(at) {
                        *place = value;
                    }
                }
                None => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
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
        claims: object(&buffer[claims.clone()])?,
        signed,
        signature: &buffer[signature],
        claims_json: &buffer[claims],
        decoded: buffer,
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
