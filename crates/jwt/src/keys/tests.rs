use super::*;
use proptest::prelude::*;

fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn set_of(keys: &[String]) -> Result<KeySet, KeySetError> {
    KeySet::parse(&format!(r#"{{"keys":[{}]}}"#, keys.join(",")))
}

/// A modulus of `bits` bits, its numbers made up.
fn modulus(bits: usize) -> Vec<u8> {
    let mut modulus = vec![0xA5; bits.div_ceil(8)];
    modulus[0] = 0xFF >> ((8 - bits % 8) % 8);
    modulus
}

fn rsa(more: &str) -> String {
    format!(
        r#"{{"kty":"RSA","n":"{}","e":"AQAB"{more}}}"#,
        b64(modulus(2048))
    )
}

fn ec(crv: &str, size: usize, more: &str) -> String {
    format!(
        r#"{{"kty":"EC","crv":"{crv}","x":"{}","y":"{}"{more}}}"#,
        b64(vec![1; size]),
        b64(vec![2; size])
    )
}

fn okp(crv: &str, more: &str) -> String {
    format!(
        r#"{{"kty":"OKP","crv":"{crv}","x":"{}"{more}}}"#,
        b64([3; 32])
    )
}

/// `number` made even.
fn even(mut number: Vec<u8>) -> Vec<u8> {
    if let Some(last) = number.last_mut() {
        *last &= !1;
    }
    number
}

/// The longest exponent BoringSSL takes, of 33 bits, is taken.
#[test]
fn an_exponent_of_33_bits_is_taken() {
    let key = format!(
        r#"{{"kty":"RSA","n":"{}","e":"{}"}}"#,
        b64(modulus(2048)),
        b64([1, 0, 0, 0, 1])
    );
    assert_eq!(set_of(&[key]).unwrap().keys().len(), 1);
}

#[test]
fn a_set_holds_the_keys_that_can_check_a_token() {
    let set = set_of(&[
        rsa(r#","kid":"r","alg":"RS256","use":"sig""#),
        ec("P-256", 32, r#","kid":"e256""#),
        ec("P-384", 48, r#","alg":"ES384","key_ops":["verify"]"#),
        okp("Ed25519", r#","kid":"ed","alg":"EdDSA""#),
    ])
    .unwrap();
    assert!(set.set_aside().is_empty());
    let keys = set.keys();
    assert_eq!(keys.len(), 4);
    assert_eq!(keys[0].kid(), Some("r"));
    assert_eq!(keys[0].algorithm(), Some(Algorithm::Rs256));
    assert_eq!(
        *keys[0].material(),
        Material::Rsa {
            modulus: modulus(2048),
            exponent: vec![1, 0, 1],
        }
    );
    assert_eq!(keys[1].kid(), Some("e256"));
    assert_eq!(
        *keys[1].material(),
        Material::Ec {
            curve: Family::P256,
            x: vec![1; 32],
            y: vec![2; 32],
        }
    );
    assert_eq!(keys[2].kid(), None);
    assert_eq!(keys[2].material().family(), Family::P384);
    assert_eq!(*keys[3].material(), Material::Ed25519 { public: [3; 32] });
}

#[test]
fn a_key_fits_the_algorithms_of_its_kind_or_the_one_it_names() {
    let set = set_of(&[
        rsa(""),
        rsa(r#","alg":"PS256""#),
        ec("P-256", 32, ""),
        okp("Ed25519", ""),
    ])
    .unwrap();
    let [any_rsa, pss, p256, ed] = set.keys() else {
        panic!("four keys");
    };
    for algorithm in Algorithm::ALL {
        assert_eq!(
            any_rsa.fits(algorithm),
            algorithm.family() == Family::Rsa,
            "{algorithm:?}"
        );
        assert_eq!(
            pss.fits(algorithm),
            algorithm == Algorithm::Ps256,
            "{algorithm:?}"
        );
        assert_eq!(
            p256.fits(algorithm),
            algorithm == Algorithm::Es256,
            "{algorithm:?}"
        );
        assert_eq!(
            ed.fits(algorithm),
            algorithm == Algorithm::EdDsa,
            "{algorithm:?}"
        );
    }
}

/// Keys for other uses, kinds and algorithms are set aside, each with its reason, and the
/// set is used for the rest.
#[test]
fn keys_that_cannot_check_a_token_are_set_aside() {
    let aside = [
        (r#""not a key""#.to_owned(), Unusable::NotAnObject),
        (r#"{"kid":"x"}"#.to_owned(), Unusable::Kind),
        (r#"{"kty":"RSA-ish"}"#.to_owned(), Unusable::Kind),
        (r#"{"kty":1}"#.to_owned(), Unusable::Malformed),
        (rsa(r#","use":"enc""#), Unusable::NotForSigning),
        (
            rsa(r#","key_ops":["encrypt","sign"]"#),
            Unusable::NotForSigning,
        ),
        (rsa(r#","key_ops":"verify""#), Unusable::Malformed),
        (rsa(r#","alg":"RSA-OAEP""#), Unusable::Algorithm),
        (rsa(r#","alg":"HS256""#), Unusable::Algorithm),
        (rsa(r#","alg":"ES256""#), Unusable::Algorithm),
        (ec("P-256", 32, r#","alg":"ES384""#), Unusable::Algorithm),
        (okp("Ed25519", r#","alg":"RS256""#), Unusable::Algorithm),
        (ec("P-521", 66, ""), Unusable::Curve),
        (ec("secp256k1", 32, ""), Unusable::Curve),
        (okp("X25519", ""), Unusable::Curve),
        (okp("Ed448", ""), Unusable::Curve),
        (rsa(r#","kid":7"#), Unusable::Malformed),
        // Coordinates are the full size of the curve's (RFC 7518 §6.2.1.2).
        (ec("P-256", 31, ""), Unusable::Malformed),
        (ec("P-384", 32, ""), Unusable::Malformed),
        (
            format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{}"}}"#, b64([3; 31])),
            Unusable::Malformed,
        ),
        (
            r#"{"kty":"EC","x":"AA","y":"AA"}"#.to_owned(),
            Unusable::Malformed,
        ),
        (
            r#"{"kty":"RSA","e":"AQAB"}"#.to_owned(),
            Unusable::Malformed,
        ),
        (
            format!(r#"{{"kty":"RSA","n":"{}","e":"AA"}}"#, b64(modulus(2048))),
            Unusable::Malformed,
        ),
        // base64url without padding, and nothing else.
        (
            format!(
                r#"{{"kty":"RSA","n":"{}","e":"AQAB"}}"#,
                b64(modulus(2048)) + "="
            ),
            Unusable::Malformed,
        ),
        (
            format!(
                r#"{{"kty":"RSA","n":"{}","e":"AQAB"}}"#,
                b64(modulus(2048)).replace('_', "/")
            ),
            Unusable::Malformed,
        ),
        // RFC 7518 §3.3: 2048 bits or more.
        (
            format!(r#"{{"kty":"RSA","n":"{}","e":"AQAB"}}"#, b64(modulus(2047))),
            Unusable::RsaSize,
        ),
        (
            format!(
                r#"{{"kty":"RSA","n":"{}","e":"AQAB"}}"#,
                b64(modulus(16_385))
            ),
            Unusable::RsaSize,
        ),
        // What BoringSSL refuses of an RSA key: an even modulus, an even exponent, 1, and
        // one of 34 bits.
        (
            format!(
                r#"{{"kty":"RSA","n":"{}","e":"AQAB"}}"#,
                b64(even(modulus(2048)))
            ),
            Unusable::RsaNumbers,
        ),
        (
            format!(r#"{{"kty":"RSA","n":"{}","e":"AQAA"}}"#, b64(modulus(2048))),
            Unusable::RsaNumbers,
        ),
        (
            format!(r#"{{"kty":"RSA","n":"{}","e":"AQ"}}"#, b64(modulus(2048))),
            Unusable::RsaNumbers,
        ),
        (
            format!(
                r#"{{"kty":"RSA","n":"{}","e":"{}"}}"#,
                b64(modulus(2048)),
                b64([2, 0, 0, 0, 1])
            ),
            Unusable::RsaNumbers,
        ),
    ];
    for (key, why) in aside {
        let set = set_of(&[key.clone(), rsa(r#","kid":"kept""#)]).unwrap();
        assert_eq!(set.keys().len(), 1, "{key}");
        assert_eq!(set.keys()[0].kid(), Some("kept"));
        assert_eq!(set.set_aside().len(), 1, "{key}");
        assert_eq!(set.set_aside()[0].at, 0);
        assert_eq!(set.set_aside()[0].why, why, "{key}");
    }
    let named = set_of(&[rsa(r#","kid":"old","use":"enc""#), rsa("")]).unwrap();
    assert_eq!(named.set_aside()[0].kid.as_deref(), Some("old"));
    assert_eq!(
        named.set_aside()[0].to_string(),
        r#"key 0 (kid "old"): it is not for checking signatures"#
    );
}

/// Zeros in front of a number are not counted: a modulus of 2048 bits written with one is
/// taken, and its numbers kept without it.
#[test]
fn leading_zeros_are_not_counted() {
    let mut padded = vec![0, 0];
    padded.extend(modulus(2048));
    let set = set_of(&[format!(
        r#"{{"kty":"RSA","n":"{}","e":"AAEAAQ"}}"#,
        b64(&padded)
    )])
    .unwrap();
    assert_eq!(
        *set.keys()[0].material(),
        Material::Rsa {
            modulus: modulus(2048),
            exponent: vec![1, 0, 1],
        }
    );
    let mut short = vec![0];
    short.extend(modulus(2047));
    assert_eq!(
        set_of(&[format!(
            r#"{{"kty":"RSA","n":"{}","e":"AQAB"}}"#,
            b64(&short)
        )]),
        Err(KeySetError::NoUsableKey)
    );
    assert_eq!(bits(&modulus(2048)), 2048);
    assert_eq!(bits(&modulus(2047)), 2047);
    assert_eq!(bits(&[1]), 1);
    assert_eq!(bits(&[]), 0);
}

/// A key that can sign is never taken in, whatever its kind: the set is refused.
#[test]
fn a_set_with_private_material_is_refused() {
    for (at, key, member) in [
        (1, rsa(r#","d":"AQAB""#), "d"),
        (1, rsa(r#","p":"AQAB","q":"AQAB""#), "p"),
        (1, rsa(r#","oth":[]"#), "oth"),
        (1, ec("P-256", 32, r#","d":"AQAB""#), "d"),
        (1, okp("Ed25519", r#","d":"AQAB""#), "d"),
        (1, r#"{"kty":"oct","k":"c2VjcmV0"}"#.to_owned(), "k"),
        (1, r#"{"kty":"unknown","dq":1}"#.to_owned(), "dq"),
    ] {
        assert_eq!(
            set_of(&[rsa(""), key.clone()]),
            Err(KeySetError::Private { at, member }),
            "{key}"
        );
    }
}

#[test]
fn a_set_is_an_object_with_keys_and_one_usable() {
    assert!(matches!(KeySet::parse("{"), Err(KeySetError::Json(_))));
    assert!(matches!(KeySet::parse(""), Err(KeySetError::Json(_))));
    for not_a_set in [
        "[]",
        "{}",
        r#"{"keys":{}}"#,
        r#"{"key":[]}"#,
        "null",
        r#""keys""#,
    ] {
        assert_eq!(
            KeySet::parse(not_a_set),
            Err(KeySetError::NotASet),
            "{not_a_set}"
        );
    }
    assert_eq!(
        KeySet::parse(r#"{"keys":[]}"#),
        Err(KeySetError::NoUsableKey)
    );
    assert_eq!(
        set_of(&[rsa(r#","use":"enc""#), r#"{"kty":"oct"}"#.to_owned()]),
        Err(KeySetError::NoUsableKey)
    );
    // Members of the set or a key that are not read are left alone.
    let set = KeySet::parse(&format!(
        r#"{{"keys":[{}],"issuer":"x"}}"#,
        rsa(r#","x5c":["MIIB"],"x5t":"abc","ext":true"#)
    ))
    .unwrap();
    assert_eq!(set.keys().len(), 1);
}

/// A set written back holds its keys that can check a token alone, each with its `kid` and
/// `alg`, and reads back as the same keys; a key set aside, and every member not read, of
/// the set or of a key, is left out.
#[test]
fn a_set_written_back_holds_its_usable_keys_alone() {
    let set = KeySet::parse(&format!(
        r#"{{"keys":[{},{},{},{},{}],"issuer":"x"}}"#,
        rsa(r#","kid":"r","alg":"PS256","x5c":["MIIB"],"x5t":"abc""#),
        rsa(r#","use":"enc""#),
        ec("P-256", 32, r#","kid":"e\"256""#),
        ec("P-384", 48, r#","key_ops":["verify","sign"]"#),
        okp("Ed25519", r#","alg":"EdDSA""#),
    ))
    .unwrap();
    assert_eq!(set.set_aside().len(), 1);
    let written = set.document();
    let read = KeySet::parse(&written).unwrap();
    assert_eq!(read.keys(), set.keys());
    assert!(read.set_aside().is_empty());
    for member in ["x5c", "x5t", "issuer", "use", "key_ops", "enc"] {
        assert!(!written.contains(member), "{member} in {written}");
    }
}

/// A material of any kind, with any `kid` and an `alg` of its kind or none.
fn published() -> impl Strategy<Value = String> {
    let rsa = (
        proptest::collection::vec(any::<u8>(), 254..=510),
        prop_oneof![
            Just(vec![1, 0, 1]),
            Just(vec![3]),
            Just(vec![1, 0, 0, 0, 1])
        ],
        prop_oneof![
            Just(None),
            Just(Some("RS256")),
            Just(Some("RS512")),
            Just(Some("PS384"))
        ],
    )
        .prop_map(|(mut modulus, exponent, alg)| {
            // Of 2048 bits at least, and odd, as a key BoringSSL takes.
            modulus.insert(0, 0x80 | modulus.first().copied().unwrap_or(0));
            modulus.insert(1, 0);
            if let Some(last) = modulus.last_mut() {
                *last |= 1;
            }
            (
                format!(
                    r#""kty":"RSA","n":"{}","e":"{}""#,
                    b64(&modulus),
                    b64(&exponent)
                ),
                alg,
            )
        });
    let ec = prop_oneof![
        (
            proptest::collection::vec(any::<u8>(), 32),
            proptest::collection::vec(any::<u8>(), 32)
        )
            .prop_map(|(x, y)| ("P-256", "ES256", x, y)),
        (
            proptest::collection::vec(any::<u8>(), 48),
            proptest::collection::vec(any::<u8>(), 48)
        )
            .prop_map(|(x, y)| ("P-384", "ES384", x, y)),
    ]
    .prop_flat_map(|(crv, alg, x, y)| {
        prop_oneof![Just(None), Just(Some(alg))].prop_map(move |alg| {
            (
                format!(
                    r#""kty":"EC","crv":"{crv}","x":"{}","y":"{}""#,
                    b64(&x),
                    b64(&y)
                ),
                alg,
            )
        })
    });
    let okp = (
        any::<[u8; 32]>(),
        prop_oneof![Just(None), Just(Some("EdDSA"))],
    )
        .prop_map(|(x, alg)| {
            (
                format!(r#""kty":"OKP","crv":"Ed25519","x":"{}""#, b64(x)),
                alg,
            )
        });
    (prop_oneof![rsa, ec, okp], proptest::option::of(".{0,12}")).prop_map(
        |((material, alg), kid)| {
            let mut key = format!("{{{material}");
            if let Some(alg) = alg {
                key.push_str(&format!(r#","alg":"{alg}""#));
            }
            if let Some(kid) = kid {
                key.push_str(&format!(r#","kid":{}"#, serde_json::Value::String(kid)));
            }
            key.push('}');
            key
        },
    )
}

proptest! {
    /// Any set, written back, reads as the same keys, in the same order.
    #[test]
    fn any_set_written_back_reads_as_its_keys(keys in proptest::collection::vec(published(), 1..6)) {
        let set = set_of(&keys).unwrap();
        prop_assert_eq!(set.keys().len(), keys.len());
        let read = KeySet::parse(&set.document()).unwrap();
        prop_assert_eq!(read.keys(), set.keys());
    }
}
