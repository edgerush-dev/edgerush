//! A key set (RFC 7517 §5): the public keys an issuer signs its tokens with, as it
//! publishes them.

use crate::{Algorithm, Family};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value};
use std::fmt;

/// The fewest bits an RSA key's modulus has, to be used: RFC 7518 §3.3 and §3.5 ask for
/// 2048 or more.
pub const RSA_FEWEST_BITS: usize = 2048;

/// The most bits an RSA key's modulus has, to be used: BoringSSL takes no larger.
pub const RSA_MOST_BITS: usize = 16_384;

/// The members of a key that hold private material, whatever its kind: RSA's (RFC 7518
/// §6.3.2), an elliptic curve's or Ed25519's `d` (§6.2.2, RFC 8037 §2), a shared secret's
/// `k` (§6.4).
const PRIVATE: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// The keys of an issuer's key set that can check a token, each at its position in the set
/// as published, and those set aside with the reason. A set is public keys alone: one that
/// holds private material is refused whole, so that a config never carries a key that can
/// sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySet {
    keys: Vec<Key>,
    set_aside: Vec<SetAside>,
}

/// A key that can check a token's signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    kid: Option<String>,
    alg: Option<Algorithm>,
    material: Material,
}

/// The numbers of a public key, as big-endian octets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Material {
    /// An RSA key: its modulus and public exponent, with no leading zeros.
    Rsa {
        /// `n`.
        modulus: Vec<u8>,
        /// `e`.
        exponent: Vec<u8>,
    },
    /// An elliptic curve's point, each coordinate the full size of the curve's.
    Ec {
        /// [`Family::P256`] or [`Family::P384`].
        curve: Family,
        /// `x`.
        x: Vec<u8>,
        /// `y`.
        y: Vec<u8>,
    },
    /// An Ed25519 key.
    Ed25519 {
        /// `x`.
        public: [u8; 32],
    },
}

impl Material {
    /// The kind of key it is, and so which algorithms can use it.
    #[must_use]
    pub fn family(&self) -> Family {
        match self {
            Self::Rsa { .. } => Family::Rsa,
            Self::Ec { curve, .. } => *curve,
            Self::Ed25519 { .. } => Family::Ed25519,
        }
    }
}

impl Key {
    /// Its `kid`, if it has one.
    #[must_use]
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// The one algorithm it is for, if its `alg` says.
    #[must_use]
    pub fn algorithm(&self) -> Option<Algorithm> {
        self.alg
    }

    /// Its numbers.
    #[must_use]
    pub fn material(&self) -> &Material {
        &self.material
    }

    /// Whether it can check a signature made with `algorithm`: a key of the algorithm's
    /// kind, and of that algorithm if it names one (RFC 7517 §4.4). An RSA key that names
    /// none serves either padding, as RFC 7518 allows.
    #[must_use]
    pub fn fits(&self, algorithm: Algorithm) -> bool {
        self.material.family() == algorithm.family() && self.alg.is_none_or(|alg| alg == algorithm)
    }
}

/// A key of a set that is not used, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetAside {
    /// Its position in the set as published, from 0.
    pub at: usize,
    /// Its `kid`, if it has one that is a string.
    pub kid: Option<String>,
    /// Why it is not used.
    pub why: Unusable,
}

/// Why a key of a set is not used. None of these refuses the set: an issuer may publish
/// keys for other uses and algorithms beside those it signs tokens with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unusable {
    /// It is not a JSON object.
    #[error("it is not a JSON object")]
    NotAnObject,
    /// Its `kty` is missing, or is not `RSA`, `EC` or `OKP`; a shared secret's, `oct`, is
    /// never taken.
    #[error("its kty is not RSA, EC or OKP")]
    Kind,
    /// Its `use` is not `sig`, or its `key_ops` do not hold `verify`.
    #[error("it is not for checking signatures")]
    NotForSigning,
    /// Its `alg` is not one taken, or not one for its kind of key.
    #[error("its alg is not one taken for its kind of key")]
    Algorithm,
    /// Its `crv` is not P-256 or P-384 for `EC`, or Ed25519 for `OKP`.
    #[error("its crv is not one taken")]
    Curve,
    /// A member it needs is missing or not as RFC 7518 states it: not a string, not
    /// base64url, or a coordinate not the full size of its curve's.
    #[error("a member is missing or malformed")]
    Malformed,
    /// An RSA modulus of fewer than 2048 bits, or more than 16,384.
    #[error("its RSA modulus is shorter than 2048 bits or longer than 16384")]
    RsaSize,
    /// An RSA key BoringSSL would refuse: an even modulus, or an exponent that is even, 1,
    /// or longer than 33 bits.
    #[error("its RSA modulus is even, or its exponent even, 1 or longer than 33 bits")]
    RsaNumbers,
}

/// Why a key set cannot be used at all.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeySetError {
    /// It is not JSON.
    #[error("it is not JSON: {0}")]
    Json(String),
    /// It is not an object with a `keys` array.
    #[error("it is not a key set: no keys array")]
    NotASet,
    /// One of its keys holds private material: a key that can sign is never taken in.
    #[error("key {at} holds private material ({member}); a key set is public keys alone")]
    Private {
        /// The key's position in the set, from 0.
        at: usize,
        /// The member that holds it.
        member: &'static str,
    },
    /// None of its keys can be used.
    #[error("none of its keys can check a token")]
    NoUsableKey,
}

impl KeySet {
    /// The set `document` states, a JWK Set in JSON (RFC 7517 §5): every key that can
    /// check a token, and every other key set aside with the reason. Members it does not
    /// read, of the set or of a key, are left alone, as RFC 7517 asks.
    ///
    /// # Errors
    ///
    /// Returns an error for a document that is not a key set, a set any of whose keys
    /// holds private material, or one with no key that can be used.
    pub fn parse(document: &str) -> Result<Self, KeySetError> {
        let value: Value =
            serde_json::from_str(document).map_err(|error| KeySetError::Json(error.to_string()))?;
        let Some(Value::Array(published)) = value.as_object().and_then(|set| set.get("keys"))
        else {
            return Err(KeySetError::NotASet);
        };
        let mut keys = Vec::new();
        let mut set_aside = Vec::new();
        for (at, published) in published.iter().enumerate() {
            let Some(members) = published.as_object() else {
                set_aside.push(SetAside {
                    at,
                    kid: None,
                    why: Unusable::NotAnObject,
                });
                continue;
            };
            if let Some(member) = PRIVATE.into_iter().find(|name| members.contains_key(*name)) {
                return Err(KeySetError::Private { at, member });
            }
            match key(members) {
                Ok(key) => keys.push(key),
                Err(why) => set_aside.push(SetAside {
                    at,
                    kid: members
                        .get("kid")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    why,
                }),
            }
        }
        if keys.is_empty() {
            return Err(KeySetError::NoUsableKey);
        }
        Ok(Self { keys, set_aside })
    }

    /// Its keys that can check a token, in the order published. A key's position here is
    /// what [`crate::Verify`] is asked about.
    #[must_use]
    pub fn keys(&self) -> &[Key] {
        &self.keys
    }

    /// Its keys that are not used, and why.
    #[must_use]
    pub fn set_aside(&self) -> &[SetAside] {
        &self.set_aside
    }

    /// The set written back as a document of its keys that can check a token alone, each
    /// with its numbers, its `kid` and its `alg` where it has them, in their order: what a
    /// control plane writes into a config of a set it fetched, never the bytes it was sent,
    /// which may hold anything beside the keys, and which a config may show again to
    /// whoever reads it.
    #[must_use]
    pub fn document(&self) -> String {
        let keys: Vec<Value> = self.keys.iter().filter_map(Key::published).collect();
        let mut set = Map::new();
        set.insert("keys".to_owned(), Value::Array(keys));
        Value::Object(set).to_string()
    }
}

impl Key {
    /// The key as a key set publishes it: its kind, numbers, `kid` and `alg`. None for an
    /// elliptic curve's point of no curve taken, which [`KeySet::parse`] never makes.
    fn published(&self) -> Option<Value> {
        let number = |octets: &[u8]| Value::String(URL_SAFE_NO_PAD.encode(octets));
        let text = |text: &str| Value::String(text.to_owned());
        let mut members = Map::new();
        match &self.material {
            Material::Rsa { modulus, exponent } => {
                members.insert("kty".to_owned(), text("RSA"));
                members.insert("n".to_owned(), number(modulus));
                members.insert("e".to_owned(), number(exponent));
            }
            Material::Ec { curve, x, y } => {
                let crv = match curve {
                    Family::P256 => "P-256",
                    Family::P384 => "P-384",
                    Family::Rsa | Family::Ed25519 => return None,
                };
                members.insert("kty".to_owned(), text("EC"));
                members.insert("crv".to_owned(), text(crv));
                members.insert("x".to_owned(), number(x));
                members.insert("y".to_owned(), number(y));
            }
            Material::Ed25519 { public } => {
                members.insert("kty".to_owned(), text("OKP"));
                members.insert("crv".to_owned(), text("Ed25519"));
                members.insert("x".to_owned(), number(public));
            }
        }
        if let Some(kid) = &self.kid {
            members.insert("kid".to_owned(), text(kid));
        }
        if let Some(alg) = self.alg {
            members.insert("alg".to_owned(), text(alg.name()));
        }
        Some(Value::Object(members))
    }
}

impl fmt::Display for SetAside {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kid {
            Some(kid) => write!(f, "key {} (kid {kid:?}): {}", self.at, self.why),
            None => write!(f, "key {}: {}", self.at, self.why),
        }
    }
}

/// The key `members` state, if it can check a token.
fn key(members: &Map<String, Value>) -> Result<Key, Unusable> {
    let text = |name: &str| -> Result<Option<&str>, Unusable> {
        match members.get(name) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text)),
            Some(_) => Err(Unusable::Malformed),
        }
    };
    let kty = text("kty")?.ok_or(Unusable::Kind)?;
    if text("use")?.is_some_and(|usage| usage != "sig") {
        return Err(Unusable::NotForSigning);
    }
    match members.get("key_ops") {
        None => {}
        Some(Value::Array(operations)) => {
            if !operations.iter().any(|operation| operation == "verify") {
                return Err(Unusable::NotForSigning);
            }
        }
        Some(_) => return Err(Unusable::Malformed),
    }
    let kid = text("kid")?.map(str::to_owned);
    let alg = text("alg")?
        .map(|name| Algorithm::from_name(name).ok_or(Unusable::Algorithm))
        .transpose()?;
    let number = |name: &str| -> Result<Vec<u8>, Unusable> {
        let text = text(name)?.ok_or(Unusable::Malformed)?;
        URL_SAFE_NO_PAD
            .decode(text)
            .map_err(|_| Unusable::Malformed)
    };
    let material = match kty {
        "RSA" => {
            let modulus = without_leading_zeros(number("n")?);
            let exponent = without_leading_zeros(number("e")?);
            if exponent.is_empty() {
                return Err(Unusable::Malformed);
            }
            if !(RSA_FEWEST_BITS..=RSA_MOST_BITS).contains(&bits(&modulus)) {
                return Err(Unusable::RsaSize);
            }
            // BoringSSL's own checks of an RSA public key, which it makes as it checks each
            // signature: made here, so that a key this takes is one BoringSSL takes, and a
            // control plane that reads key sets with this alone sends none it refuses.
            let odd = |number: &[u8]| number.last().is_some_and(|last| last & 1 == 1);
            if !odd(&modulus) || !odd(&exponent) || !(2..=33).contains(&bits(&exponent)) {
                return Err(Unusable::RsaNumbers);
            }
            Material::Rsa { modulus, exponent }
        }
        "EC" => {
            let (curve, size) = match text("crv")?.ok_or(Unusable::Malformed)? {
                "P-256" => (Family::P256, 32),
                "P-384" => (Family::P384, 48),
                _ => return Err(Unusable::Curve),
            };
            let (x, y) = (number("x")?, number("y")?);
            if x.len() != size || y.len() != size {
                return Err(Unusable::Malformed);
            }
            Material::Ec { curve, x, y }
        }
        "OKP" => {
            if text("crv")?.ok_or(Unusable::Malformed)? != "Ed25519" {
                return Err(Unusable::Curve);
            }
            let public = number("x")?.try_into().map_err(|_| Unusable::Malformed)?;
            Material::Ed25519 { public }
        }
        _ => return Err(Unusable::Kind),
    };
    let key = Key { kid, alg, material };
    if alg.is_some_and(|alg| !key.fits(alg)) {
        return Err(Unusable::Algorithm);
    }
    Ok(key)
}

/// `number` without the zero octets in front of its first that is not.
fn without_leading_zeros(mut number: Vec<u8>) -> Vec<u8> {
    let zeros = number.iter().take_while(|octet| **octet == 0).count();
    number.drain(..zeros);
    number
}

/// How many bits `number`, big-endian with no leading zeros, takes.
fn bits(number: &[u8]) -> usize {
    match number.first() {
        None => 0,
        Some(first) => (number.len() - 1) * 8 + (8 - first.leading_zeros() as usize),
    }
}

#[cfg(test)]
mod tests;
