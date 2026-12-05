//! The signatures of JSON Web Tokens, checked over BoringSSL: the cryptography
//! `edgerush-jwt` leaves to its caller ([`Verify`]).
//!
//! Each issuer's keys are made into BoringSSL's once, when a config is taken in, so that a
//! request's check builds no key. A key BoringSSL will not take — a point not on its curve,
//! an even RSA modulus, an exponent it refuses — is set aside as the key set's own unusable
//! keys are; an issuer left with none refuses the config, as a key set with no usable key
//! does.

use boring::bn::BigNum;
use boring::ec::{EcGroup, EcKey};
use boring::ecdsa::EcdsaSig;
use boring::error::ErrorStack;
use boring::hash::{MessageDigest, hash};
use boring::nid::Nid;
use boring::pkey::{PKey, Public};
use boring::rsa::{Padding, Rsa};
use boring::sign::{RsaPssSaltlen, Verifier};
use edgerush_jwt::{Algorithm, Digest, Family, Issuer, Material, Verify};

/// What an Ed25519 public key's SubjectPublicKeyInfo (RFC 8410 §4) holds before the key's
/// 32 bytes, which is how BoringSSL takes one in.
const ED25519_INFO: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Every issuer's keys, as BoringSSL's: by an issuer's [`Issuer::id`], then by a key's
/// position among its [`edgerush_jwt::KeySet::keys`]. A key set aside has no place.
#[derive(Default)]
pub struct JwtKeys {
    issuers: Vec<Vec<Option<Checker>>>,
}

impl std::fmt::Debug for JwtKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtKeys")
            .field("issuers", &self.issuers.len())
            .finish_non_exhaustive()
    }
}

/// A key, made into what checks its signatures.
enum Checker {
    Rsa(PKey<Public>),
    Ec(EcKey<Public>),
    Ed25519(PKey<Public>),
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

/// Why an issuer's keys cannot be used at all.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("issuer {issuer}: BoringSSL takes none of its keys")]
pub struct JwtKeysError {
    /// The issuer's `iss`.
    pub issuer: String,
}

impl JwtKeys {
    /// The keys of `issuers`, made into BoringSSL's, and those it would not take.
    ///
    /// # Errors
    ///
    /// Returns an error for an issuer with keys of which BoringSSL takes none.
    pub fn of<'i>(
        issuers: impl IntoIterator<Item = &'i Issuer>,
    ) -> Result<(Self, Vec<KeyRefused>), JwtKeysError> {
        let mut made = Self::default();
        let mut refused = Vec::new();
        for issuer in issuers {
            let Some(keys) = issuer.keys() else {
                continue;
            };
            let checkers: Vec<Option<Checker>> = keys
                .keys()
                .iter()
                .enumerate()
                .map(|(at, key)| {
                    checker(key.material())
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
            if checkers.iter().all(Option::is_none) {
                return Err(JwtKeysError {
                    issuer: issuer.issuer().to_owned(),
                });
            }
            let id = issuer.id();
            if made.issuers.len() <= id {
                made.issuers.resize_with(id + 1, Vec::new);
            }
            made.issuers[id] = checkers;
        }
        Ok((made, refused))
    }
}

/// What checks the signatures of the key `material` states, or what BoringSSL said of it.
fn checker(material: &Material) -> Result<Checker, String> {
    let made = match material {
        Material::Rsa { modulus, exponent } => {
            // BoringSSL's own checks of a public key, which it makes as it checks each
            // signature and fails it for, made once here: an odd modulus, and an exponent
            // that is odd, more than 1 and of 33 bits at most. Its size the key set checked.
            let odd = |number: &[u8]| number.last().is_some_and(|last| last & 1 == 1);
            let exponent_bits = exponent.len() * 8
                - exponent
                    .first()
                    .map_or(0, |first| first.leading_zeros() as usize);
            if !odd(modulus) {
                return Err("its modulus is even".to_owned());
            }
            if !odd(exponent) || !(2..=33).contains(&exponent_bits) {
                return Err("its exponent is even, 1, or longer than 33 bits".to_owned());
            }
            (|| -> Result<Checker, ErrorStack> {
                let rsa = Rsa::from_public_components(
                    BigNum::from_slice(modulus)?,
                    BigNum::from_slice(exponent)?,
                )?;
                Ok(Checker::Rsa(PKey::from_rsa(rsa)?))
            })()
        }
        Material::Ec { curve, x, y } => {
            let curve = match curve {
                Family::P256 => Nid::X9_62_PRIME256V1,
                Family::P384 => Nid::SECP384R1,
                Family::Rsa | Family::Ed25519 => return Err("not a curve".to_owned()),
            };
            (|| -> Result<Checker, ErrorStack> {
                let group = EcGroup::from_curve_name(curve)?;
                // Refused unless the point is on the curve.
                let (x, y) = (BigNum::from_slice(x)?, BigNum::from_slice(y)?);
                let key = EcKey::from_public_key_affine_coordinates(&group, &x, &y)?;
                key.check_key()?;
                Ok(Checker::Ec(key))
            })()
        }
        Material::Ed25519 { public } => {
            let mut info = ED25519_INFO.to_vec();
            info.extend_from_slice(public);
            PKey::public_key_from_der(&info).map(Checker::Ed25519)
        }
    };
    made.map_err(|error: ErrorStack| error.to_string())
}

fn message_digest(digest: Digest) -> MessageDigest {
    match digest {
        Digest::Sha256 => MessageDigest::sha256(),
        Digest::Sha384 => MessageDigest::sha384(),
        Digest::Sha512 => MessageDigest::sha512(),
    }
}

impl Verify for JwtKeys {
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
            (Checker::Rsa(key), Some(digest)) => rsa(
                key,
                message_digest(digest),
                algorithm.is_pss(),
                signed,
                signature,
            ),
            (Checker::Ec(key), Some(digest)) => {
                ecdsa(key, message_digest(digest), signed, signature)
            }
            (Checker::Ed25519(key), None) => Verifier::new_without_digest(key)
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
mod tests;
#[cfg(test)]
mod vectors;
