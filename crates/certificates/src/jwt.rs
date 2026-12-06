//! An issuer's public keys made into BoringSSL's ([03 §5](../../../docs/03-data-plane.md)):
//! what a data plane checks a token's signature with, and what translation judges a key set
//! by before it writes it into a config, by the same code, so that the control plane sends
//! no key the data plane will set aside.
//!
//! A key set's own reading (`edgerush-jwt`) takes only what BoringSSL's checks of a public
//! key take, but for one fault it cannot find: an EC point off its curve.

use boring::bn::BigNum;
use boring::ec::{EcGroup, EcKey};
use boring::error::ErrorStack;
use boring::nid::Nid;
use boring::pkey::{PKey, Public};
use boring::rsa::Rsa;
use edgerush_jwt::{Family, KeySet, Material};

/// What an Ed25519 public key's SubjectPublicKeyInfo (RFC 8410 §4) holds before the key's
/// 32 bytes, which is how BoringSSL takes one in.
const ED25519_INFO: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// A public key, as BoringSSL's.
pub enum JwtKey {
    /// An RSA key, of either padding.
    Rsa(PKey<Public>),
    /// A point on P-256 or P-384.
    Ec(EcKey<Public>),
    /// An Ed25519 key.
    Ed25519(PKey<Public>),
}

/// The key `material` states, as BoringSSL's.
///
/// # Errors
///
/// What BoringSSL said of a key it will not take.
pub fn jwt_key(material: &Material) -> Result<JwtKey, String> {
    let made = match material {
        // The key set took only what BoringSSL's checks of an RSA public key take.
        Material::Rsa { modulus, exponent } => (|| -> Result<JwtKey, ErrorStack> {
            let rsa = Rsa::from_public_components(
                BigNum::from_slice(modulus)?,
                BigNum::from_slice(exponent)?,
            )?;
            Ok(JwtKey::Rsa(PKey::from_rsa(rsa)?))
        })(),
        Material::Ec { curve, x, y } => {
            let curve = match curve {
                Family::P256 => Nid::X9_62_PRIME256V1,
                Family::P384 => Nid::SECP384R1,
                Family::Rsa | Family::Ed25519 => return Err("not a curve".to_owned()),
            };
            (|| -> Result<JwtKey, ErrorStack> {
                let group = EcGroup::from_curve_name(curve)?;
                // Refused unless the point is on the curve.
                let (x, y) = (BigNum::from_slice(x)?, BigNum::from_slice(y)?);
                let key = EcKey::from_public_key_affine_coordinates(&group, &x, &y)?;
                key.check_key()?;
                Ok(JwtKey::Ec(key))
            })()
        }
        Material::Ed25519 { public } => {
            let mut info = ED25519_INFO.to_vec();
            info.extend_from_slice(public);
            PKey::public_key_from_der(&info).map(JwtKey::Ed25519)
        }
    };
    made.map_err(|error: ErrorStack| error.to_string())
}

/// The keys of `set` BoringSSL will not take, each by its position among the set's usable
/// keys, with what BoringSSL said: none of them, and the set cannot be served.
#[must_use]
pub fn refused(set: &KeySet) -> Vec<(usize, String)> {
    set.keys()
        .iter()
        .enumerate()
        .filter_map(|(at, key)| jwt_key(key.material()).err().map(|why| (at, why)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A point off its curve is the one fault the key set takes and BoringSSL does not; an
    /// RSA key and an Ed25519 key the set took are taken.
    #[test]
    fn a_point_off_its_curve_is_refused_and_the_rest_taken() {
        let ones = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
        let set = KeySet::parse(&format!(
            r#"{{"keys":[
                {{"kty":"EC","crv":"P-256","x":"{ones}","y":"{ones}"}},
                {{"kty":"RSA","n":"{}wQ","e":"AQAB"}},
                {{"kty":"OKP","crv":"Ed25519","x":"{ones}"}}
            ]}}"#,
            "wcHB".repeat(85)
        ))
        .unwrap();
        let refused = refused(&set);
        assert_eq!(refused.iter().map(|(at, _)| *at).collect::<Vec<_>>(), [0]);
        assert!(!refused[0].1.is_empty());
    }
}
