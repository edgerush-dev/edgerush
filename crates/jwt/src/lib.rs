//! JSON Web Token validation ([03 §5](../../../docs/03-data-plane.md)): a request's bearer
//! token, read from its `Authorization` field ([`bearer`]), checked against the issuers its
//! rule trusts ([`check`]).
//!
//! A pure crate: no I/O, no clock and no cryptography of its own. The time is passed in, and
//! a signature is checked by whoever implements [`Verify`] — the proxy, over BoringSSL — so
//! that what is checked, and in which order, is all here and is tested without keys.
//!
//! What is taken: signatures by key pairs alone ([`Algorithm`]), never `none` and never a
//! shared secret; a token that states its expiry; [`CLOCK_SKEW_SECONDS`] of skew on `exp`
//! and `nbf`; its issuer matched exactly against those trusted, each with its own keys
//! ([`KeySet`]) and audiences; and, where the issuer lists audiences, any one of them.

mod algorithm;
mod keys;
mod token;

pub use algorithm::{Algorithm, Digest, Family};
pub use keys::{
    Key, KeySet, KeySetError, Material, RSA_FEWEST_BITS, RSA_MOST_BITS, SetAside, Unusable,
};
use std::borrow::Cow;
use std::ops::Range;

/// How far a token's `exp` and `nbf` may be from the data plane's clock and still be
/// taken, in seconds, either way: clocks of an issuer and of a data plane are never quite
/// the same. Envoy's default.
pub const CLOCK_SKEW_SECONDS: u64 = 60;

/// Why a request's token does not let it through. Every one is answered 401, but for a
/// wrong audience, 403 ([`Refusal::is_forbidden`]), and keys not yet known, 503.
///
/// [`check`] looks in the order these are listed, from [`Refusal::Malformed`], so that a
/// token is refused for the same reason whatever else is wrong with it; and so the one
/// answered 403 always means a token good in every other way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Refusal {
    /// No bearer token: no `Authorization` field, or one of another scheme.
    #[error("no bearer token")]
    Missing,
    /// More than one `Authorization` field: which to read is not the gateway's to guess.
    #[error("more than one Authorization field")]
    Repeated,
    /// Not a token in JWS compact form that can be read: not three parts of base64url
    /// without padding, a header or claims that are not JSON objects or that state a member
    /// twice, a header with no `alg` or that names extensions to be understood (`crit`), or
    /// a claim the checks read that is not of its type.
    #[error("not a token that can be read")]
    Malformed,
    /// Signed with an algorithm not taken: `none`, a shared secret's, or one not listed.
    #[error("signed with an algorithm not taken")]
    Algorithm,
    /// Of no issuer the rule trusts, or stating none.
    #[error("not of an issuer trusted")]
    Issuer,
    /// Of an issuer whose keys are not known yet, or none of whose keys can be used: the
    /// token is not looked at further, and so is not called bad.
    #[error("the issuer's keys are not known")]
    Unavailable,
    /// Its issuer has no key for its algorithm of its `kid` or of none, or, for a token
    /// without a `kid`, none for its algorithm at all.
    #[error("no key of its issuer's is the one it names")]
    KeyUnknown,
    /// The key its `kid` names is not one for its algorithm.
    #[error("the key it names is not for its algorithm")]
    KeyAlgorithm,
    /// Its signature is not one of its issuer's keys'.
    #[error("its signature is not its issuer's")]
    Signature,
    /// It does not say when it expires.
    #[error("it states no expiry")]
    NoExpiry,
    /// It has expired.
    #[error("it has expired")]
    Expired,
    /// It is not valid yet.
    #[error("it is not valid yet")]
    NotYetValid,
    /// None of its audiences is one its issuer is trusted for.
    #[error("it is for no audience taken")]
    Audience,
}

impl Refusal {
    /// Whether a token good in every other way is refused for its audience: 403, which a
    /// client that fetches a new token on 401 is not sent round again for.
    #[must_use]
    pub fn is_forbidden(self) -> bool {
        self == Self::Audience
    }

    /// Whether the request's token was looked at and found bad: what a 401 says by
    /// `error="invalid_token"` (RFC 6750 §3.1). Not where none came, nor where the issuer's
    /// keys are not known, nor for 403.
    #[must_use]
    pub fn is_invalid_token(self) -> bool {
        !matches!(self, Self::Missing | Self::Unavailable | Self::Audience)
    }
}

/// An issuer a rule trusts: its name, the audiences its tokens may be for, and its keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issuer {
    id: usize,
    issuer: String,
    audiences: Vec<String>,
    keys: Option<KeySet>,
}

impl Issuer {
    /// The issuer whose tokens say `issuer` as their `iss`, known to whoever checks
    /// signatures by `id` ([`Verify`]); any one of `audiences`, if there are any, must be a
    /// token's; and `keys`, none while they are not known.
    #[must_use]
    pub fn new(id: usize, issuer: String, audiences: Vec<String>, keys: Option<KeySet>) -> Self {
        Self {
            id,
            issuer,
            audiences,
            keys,
        }
    }

    /// What [`Verify`] knows it by.
    #[must_use]
    pub fn id(&self) -> usize {
        self.id
    }

    /// The `iss` of its tokens.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The audiences its tokens may be for; none for any.
    #[must_use]
    pub fn audiences(&self) -> &[String] {
        &self.audiences
    }

    /// Its keys, if they are known.
    #[must_use]
    pub fn keys(&self) -> Option<&KeySet> {
        self.keys.as_ref()
    }
}

/// What checks a signature: the cryptography, which this crate leaves to its caller.
pub trait Verify {
    /// Whether `signature` is, under `algorithm`, a signature over `signed` by the key at
    /// `key` among [`KeySet::keys`] of the issuer known as `issuer` ([`Issuer::id`]). Asked
    /// only of a key that fits the algorithm ([`Key::fits`]).
    fn verify(
        &self,
        issuer: usize,
        key: usize,
        algorithm: Algorithm,
        signed: &[u8],
        signature: &[u8],
    ) -> bool;

    /// Whether the issuer known as `issuer` has keys this can check signatures with: one of
    /// whose keys none can be used has its tokens refused as one whose keys are not known.
    fn usable(&self, issuer: usize) -> bool {
        let _ = issuer;
        true
    }
}

/// The bearer token of a request whose `Authorization` field values are `values` (RFC 6750
/// §2.1): the field's one value, `Bearer` in any case, one space or more, and the token. A
/// token here is never anything but the characters a JWS in compact form is written in,
/// base64url and dots.
///
/// # Errors
///
/// [`Refusal::Missing`] with no field, or one of another scheme; [`Refusal::Repeated`] with
/// more than one field; [`Refusal::Malformed`] for a `Bearer` field with no token, or one
/// with any other character.
pub fn bearer<'a>(mut values: impl Iterator<Item = &'a [u8]>) -> Result<&'a str, Refusal> {
    let value = values.next().ok_or(Refusal::Missing)?.trim_ascii();
    if values.next().is_some() {
        return Err(Refusal::Repeated);
    }
    let (scheme, rest) = value.split_at(
        value
            .iter()
            .position(|byte| *byte == b' ')
            .unwrap_or(value.len()),
    );
    if !scheme.eq_ignore_ascii_case(b"Bearer") {
        return Err(Refusal::Missing);
    }
    let token = &rest[rest.iter().take_while(|byte| **byte == b' ').count()..];
    if token.is_empty()
        || !token
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(Refusal::Malformed);
    }
    // Every byte was found to be ASCII.
    std::str::from_utf8(token).map_err(|_| Refusal::Malformed)
}

/// What a token that passed establishes (07 §2): its issuer and subject, which together are
/// its principal, and the claims a limit reads, as the token states them. Kept with the
/// request once the token itself has gone from its head: the token as the check decoded it,
/// and where each of these lies in it, nothing copied but a text it had to unescape.
#[derive(Debug, Clone)]
pub struct Verified {
    decoded: Vec<u8>,
    unescaped: String,
    issuer: Place,
    subject: Option<Place>,
    claims: Box<[Option<Place>]>,
}

/// Where a text of a [`Verified`] token lies.
#[derive(Debug, Clone)]
enum Place {
    /// In the token as decoded: a text written without escapes.
    Decoded(Range<usize>),
    /// Among the texts unescaped.
    Unescaped(Range<usize>),
}

impl Verified {
    /// Its `iss`.
    #[must_use]
    pub fn issuer(&self) -> Option<&str> {
        self.text(&self.issuer)
    }

    /// Its `sub`, if it states one as a text.
    #[must_use]
    pub fn subject(&self) -> Option<&str> {
        self.text(self.subject.as_ref()?)
    }

    /// Its principal, if it has a subject: its issuer and its subject, two parts.
    #[must_use]
    pub fn principal(&self) -> Option<(&str, &str)> {
        Some((self.issuer()?, self.subject()?))
    }

    /// The claim [`check`] was asked for at `at`, if the token states it as a text.
    #[must_use]
    pub fn claim(&self, at: usize) -> Option<&str> {
        self.text(self.claims.get(at)?.as_ref()?)
    }

    fn text(&self, place: &Place) -> Option<&str> {
        match place {
            // Only ever a slice that was a text when it was read.
            Place::Decoded(range) => std::str::from_utf8(self.decoded.get(range.clone())?).ok(),
            Place::Unescaped(range) => self.unescaped.get(range.clone()),
        }
    }
}

/// Where `text`, read from `decoded`, lies: in it, if it is a slice of it, or else among the
/// texts `unescaped`, to which it is added.
fn place(decoded: &[u8], text: &token::Text<'_>, unescaped: &mut String) -> Place {
    if let Cow::Borrowed(part) = &text.0 {
        // A text read without escapes is a slice of the decoded token: where it lies is found
        // from where it starts, and checked against what is there, so that nothing else is
        // ever pointed at.
        let start = part.as_ptr().addr().wrapping_sub(decoded.as_ptr().addr());
        if let Some(end) = start.checked_add(part.len())
            && decoded.get(start..end) == Some(part.as_bytes())
        {
            return Place::Decoded(start..end);
        }
    }
    let start = unescaped.len();
    unescaped.push_str(text);
    Place::Unescaped(start..unescaped.len())
}

/// Checks `token`, in JWS compact form, against `issuers` at `now`, seconds since the epoch,
/// asking `verify` about its signature. It passes when it is signed with an algorithm
/// taken by a key of the issuer its `iss` names, states an expiry that is not past and any
/// `nbf` that is, both give or take [`CLOCK_SKEW_SECONDS`], and is for one of the issuer's
/// audiences if it lists any.
///
/// Of the issuer's keys that fit the token's algorithm, each is tried in turn until one
/// passes, as Envoy does: for a token with a `kid`, those of that `kid` and those of none;
/// for one without, all of them.
///
/// A token that passes is [`Verified`], with the `claims` asked for: a limit's key may read
/// them. Which those are has no say in whether it passes: a claim asked for that the token
/// states twice is read as its last, as RFC 7519 §4 allows, where a claim the check reads
/// stated twice is refused.
///
/// # Errors
///
/// The first [`Refusal`] it comes to, in the order they are listed.
pub fn check<'i, V: Verify + ?Sized>(
    token: &str,
    issuers: impl IntoIterator<Item = &'i Issuer>,
    verify: &V,
    now: u64,
    wanted: &[Box<str>],
) -> Result<Verified, Refusal> {
    let mut buffer = Vec::new();
    let read = token::read(token, &mut buffer)?;
    let algorithm = Algorithm::from_name(&read.alg).ok_or(Refusal::Algorithm)?;
    let claims = &read.claims;
    let iss_read = claims.iss.as_ref().ok_or(Refusal::Issuer)?;
    let iss: &str = iss_read;
    let issuer = issuers
        .into_iter()
        .find(|issuer| issuer.issuer == iss)
        .ok_or(Refusal::Issuer)?;
    let keys = issuer
        .keys
        .as_ref()
        .filter(|_| verify.usable(issuer.id))
        .ok_or(Refusal::Unavailable)?;
    let (mut named, mut fitting) = (false, false);
    let mut passed = false;
    for (at, key) in keys.keys().iter().enumerate() {
        // A token's kid narrows the keys to those of that kid and those of none, as Envoy
        // has it: a key the issuer gave no kid is tried for any token of its kind.
        if let (Some(kid), Some(own)) = (&read.kid, key.kid()) {
            if own != &**kid {
                continue;
            }
            named = true;
        }
        if !key.fits(algorithm) {
            continue;
        }
        fitting = true;
        if verify.verify(
            issuer.id,
            at,
            algorithm,
            read.signed.as_bytes(),
            read.signature,
        ) {
            passed = true;
            break;
        }
    }
    if !passed {
        return Err(match (read.kid.is_some(), named, fitting) {
            (_, _, true) => Refusal::Signature,
            (true, true, false) => Refusal::KeyAlgorithm,
            (true, false, false) | (false, _, false) => Refusal::KeyUnknown,
        });
    }
    // A NumericDate may have a fraction, so it is compared as the double it is read as;
    // seconds since the epoch are exact in one for some 285 million years.
    let now = now as f64;
    let skew = CLOCK_SKEW_SECONDS as f64;
    let exp = claims.exp.ok_or(Refusal::NoExpiry)?;
    // RFC 7519 §4.1.4: "the current date/time MUST be before the expiration date/time".
    if now >= exp + skew {
        return Err(Refusal::Expired);
    }
    // §4.1.5: "MUST be after or equal to the not-before date/time".
    if claims.nbf.is_some_and(|nbf| now + skew < nbf) {
        return Err(Refusal::NotYetValid);
    }
    if !issuer.audiences.is_empty()
        && !claims
            .aud
            .0
            .iter()
            .any(|audience| issuer.audiences.iter().any(|taken| **audience == **taken))
    {
        return Err(Refusal::Audience);
    }
    // Passed: what it establishes, read only now, and claims only if a limit reads one.
    let found = if wanted.is_empty() {
        Box::default()
    } else {
        token::wanted(read.claims_json, wanted)?
    };
    let mut unescaped = String::new();
    let issuer = place(read.decoded, iss_read, &mut unescaped);
    let subject = claims
        .sub
        .0
        .as_ref()
        .map(|sub| place(read.decoded, sub, &mut unescaped));
    let claims = found
        .iter()
        .map(|claim| {
            claim
                .as_ref()
                .map(|claim| place(read.decoded, claim, &mut unescaped))
        })
        .collect();
    // What was read borrows the buffer, which the result takes.
    drop(found);
    drop(read);
    Ok(Verified {
        decoded: buffer,
        unescaped,
        issuer,
        subject,
        claims,
    })
}

#[cfg(test)]
mod tests;
