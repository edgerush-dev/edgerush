//! Fuzzes reading an issuer's key set and making its keys BoringSSL's: whatever an issuer
//! publishes, or a config file names, reading it never fails, a set taken has a key that can
//! check a token and holds no private material, each key published is taken or set aside
//! once, and what is taken is as RFC 7518 states it and as BoringSSL takes it; making the
//! keys BoringSSL's never fails either, and BoringSSL sets none aside but a point off its
//! curve.
//!
//! Input: the key set, JSON.

#![no_main]

use edgerush_jwt::{Algorithm, Family, Issuer, KeySet, Material, RSA_FEWEST_BITS, RSA_MOST_BITS};
use edgerush_proxy::JwtKeys;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|document: &str| {
    let Ok(set) = KeySet::parse(document) else {
        return;
    };
    assert!(!set.keys().is_empty());
    let value: serde_json::Value = serde_json::from_str(document)
        .unwrap_or_else(|error| panic!("a set read from no JSON: {error}"));
    let published = value
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("a set read from no keys array"));
    assert_eq!(set.keys().len() + set.set_aside().len(), published.len());
    assert!(
        set.set_aside()
            .iter()
            .all(|aside| aside.at < published.len())
    );
    // A set taken holds no private material, of any key.
    for key in published.iter().filter_map(serde_json::Value::as_object) {
        for member in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
            assert!(!key.contains_key(member), "{member} taken in");
        }
    }
    for key in set.keys() {
        match key.material() {
            Material::Rsa { modulus, exponent } => {
                assert_ne!(modulus.first(), Some(&0));
                assert_ne!(exponent.first(), Some(&0));
                assert!(!exponent.is_empty());
                // BoringSSL's own: odd numbers, an exponent of 2 to 33 bits.
                assert_eq!(modulus.last().map(|last| last & 1), Some(1));
                assert_eq!(exponent.last().map(|last| last & 1), Some(1));
                let exponent_bits = exponent.len() * 8 - exponent[0].leading_zeros() as usize;
                assert!((2..=33).contains(&exponent_bits));
                let bits = modulus.len() * 8 - modulus[0].leading_zeros() as usize;
                assert!((RSA_FEWEST_BITS..=RSA_MOST_BITS).contains(&bits));
            }
            Material::Ec { curve, x, y } => {
                let size = match curve {
                    Family::P256 => 32,
                    Family::P384 => 48,
                    Family::Rsa | Family::Ed25519 => panic!("{curve:?} is no curve"),
                };
                assert_eq!((x.len(), y.len()), (size, size));
            }
            Material::Ed25519 { .. } => {}
        }
        // A key fits at least one algorithm, and every one it names.
        assert!(Algorithm::ALL.iter().any(|algorithm| key.fits(*algorithm)));
        if let Some(algorithm) = key.algorithm() {
            assert!(key.fits(algorithm));
        }
    }
    let issuer = Issuer::new(0, "i".to_owned(), Vec::new(), Some(set.clone()));
    // BoringSSL refuses nothing the set took but an EC point off its curve; an issuer it
    // takes none of is one it cannot serve.
    let (keys, refused) = JwtKeys::of([&issuer]);
    assert!(refused.iter().all(|refused| refused.key < set.keys().len()));
    for refused in &refused {
        assert!(
            matches!(set.keys()[refused.key].material(), Material::Ec { .. }),
            "BoringSSL refused {refused:?}"
        );
    }
    assert_eq!(keys.none_taken(0), refused.len() == set.keys().len());
});
