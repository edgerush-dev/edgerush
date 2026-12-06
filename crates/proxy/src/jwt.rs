//! The signatures of JSON Web Tokens, checked over BoringSSL: the cryptography
//! `edgerush-jwt` leaves to its caller ([`Verify`]).
//!
//! Each issuer's keys are made into BoringSSL's once, when a config is taken in, by
//! `edgerush-certificates` as translation judges them, so that a request's check builds no
//! key. A key BoringSSL will not take — a point not on its curve,
//! the one fault the key set's own reading cannot find — is set aside as the key set's
//! unusable keys are. An issuer of whose keys it takes none cannot be served: its tokens are
//! refused as those of an issuer whose keys are not known, 503, and a rule none of whose
//! issuers can be served answers 500, as the control plane makes such a policy's rules
//! answer; the rest of the config runs (03 §5).

use boring::bn::BigNum;
use boring::ec::EcKey;
use boring::ecdsa::EcdsaSig;
use boring::error::ErrorStack;
use boring::hash::{MessageDigest, hash};
use boring::pkey::{PKey, Public};
use boring::rsa::Padding;
use boring::sign::{RsaPssSaltlen, Verifier};
use edgerush_certificates::jwt::{JwtKey, jwt_key};
use edgerush_jwt::{Algorithm, Digest, Issuer, Verify};

/// Every issuer's keys, as BoringSSL's: by an issuer's [`Issuer::id`], then by a key's
/// position among its [`edgerush_jwt::KeySet::keys`]. A key set aside has no place.
#[derive(Default)]
pub struct JwtKeys {
    issuers: Vec<Vec<Option<JwtKey>>>,
}

impl std::fmt::Debug for JwtKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtKeys")
            .field("issuers", &self.issuers.len())
            .finish_non_exhaustive()
    }
}

/// A key BoringSSL would not take, set aside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRefused {
    /// The issuer's `iss`.
    pub issuer: String,
    /// The key's position among the issuer's usable keys.
    pub key: usize,
    /// The key's `kid`, if it has one.
    pub kid: Option<String>,
    /// What BoringSSL said.
    pub why: String,
}

impl JwtKeys {
    /// The keys of `issuers`, made into BoringSSL's, and those it would not take.
    #[must_use]
    pub fn of<'i>(issuers: impl IntoIterator<Item = &'i Issuer>) -> (Self, Vec<KeyRefused>) {
        let mut made = Self::default();
        let mut refused = Vec::new();
        for issuer in issuers {
            let Some(keys) = issuer.keys() else {
                continue;
            };
            let checkers: Vec<Option<JwtKey>> = keys
                .keys()
                .iter()
                .enumerate()
                .map(|(at, key)| {
                    jwt_key(key.material())
                        .map_err(|why| {
                            refused.push(KeyRefused {
                                issuer: issuer.issuer().to_owned(),
                                key: at,
                                kid: key.kid().map(str::to_owned),
                                why,
                            });
                        })
                        .ok()
                })
                .collect();
            let id = issuer.id();
            if made.issuers.len() <= id {
                made.issuers.resize_with(id + 1, Vec::new);
            }
            made.issuers[id] = checkers;
        }
        (made, refused)
    }

    /// Whether the issuer known as `issuer` ([`Issuer::id`]) has keys, of which BoringSSL
    /// takes none: it cannot be served. Not one whose keys are not known.
    #[must_use]
    pub fn none_taken(&self, issuer: usize) -> bool {
        self.issuers
            .get(issuer)
            .is_some_and(|keys| !keys.is_empty() && keys.iter().all(Option::is_none))
    }
}

fn message_digest(digest: Digest) -> MessageDigest {
    match digest {
        Digest::Sha256 => MessageDigest::sha256(),
        Digest::Sha384 => MessageDigest::sha384(),
        Digest::Sha512 => MessageDigest::sha512(),
    }
}

impl Verify for JwtKeys {
    fn usable(&self, issuer: usize) -> bool {
        !self.none_taken(issuer)
    }

    fn verify(
        &self,
        issuer: usize,
        key: usize,
        algorithm: Algorithm,
        signed: &[u8],
        signature: &[u8],
    ) -> bool {
        let Some(Some(checker)) = self.issuers.get(issuer).and_then(|keys| keys.get(key)) else {
            return false;
        };
        let checked = match (checker, algorithm.digest()) {
            (JwtKey::Rsa(key), Some(digest)) => rsa(
                key,
                message_digest(digest),
                algorithm.is_pss(),
                signed,
                signature,
            ),
            (JwtKey::Ec(key), Some(digest)) => {
                ecdsa(key, message_digest(digest), signed, signature)
            }
            (JwtKey::Ed25519(key), None) => Verifier::new_without_digest(key)
                .and_then(|mut verifier| verifier.verify_oneshot(signature, signed)),
            _ => Ok(false),
        };
        // An error is a signature that does not pass. Making it took BoringSSL's errors off
        // the thread's queue, so nothing is left for whatever asks it next.
        checked.unwrap_or(false)
    }
}

/// An RSA signature (RFC 7518 §3.3, §3.5): PKCS #1 v1.5's padding, or PSS's with MGF1 of the
/// same hash and a salt as long as the hash.
fn rsa(
    key: &PKey<Public>,
    digest: MessageDigest,
    pss: bool,
    signed: &[u8],
    signature: &[u8],
) -> Result<bool, ErrorStack> {
    let mut verifier = Verifier::new(digest, key)?;
    if pss {
        verifier.set_rsa_padding(Padding::PKCS1_PSS)?;
        verifier.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
        verifier.set_rsa_mgf1_md(digest)?;
    }
    verifier.verify_oneshot(signature, signed)
}

/// An ECDSA signature as JWS writes one (RFC 7518 §3.4): `R` and `S`, each the full size of
/// the curve's order, one after the other; not the DER that TLS and X.509 use.
fn ecdsa(
    key: &EcKey<Public>,
    digest: MessageDigest,
    signed: &[u8],
    signature: &[u8],
) -> Result<bool, ErrorStack> {
    let size = digest.size();
    if signature.len() != size * 2 {
        return Ok(false);
    }
    let (r, s) = signature.split_at(size);
    let signature =
        EcdsaSig::from_private_components(BigNum::from_slice(r)?, BigNum::from_slice(s)?)?;
    let passed = signature.verify(&hash(digest, signed)?, key)?;
    if !passed {
        // BoringSSL says why on the thread's queue: nothing is to read it.
        drop(ErrorStack::get());
    }
    Ok(passed)
}

#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;
