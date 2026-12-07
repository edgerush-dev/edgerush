use super::vectors::*;
use super::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use boring::bn::BigNumContext;
use boring::ec::EcGroup;
use boring::nid::Nid;
use boring::pkey::{Id, Private};
use boring::rsa::Rsa;
use boring::sign::Signer;
use edgerush_jwt::{Family, KeySet, Refusal, check};

fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The issuer `iss` with the key set `keys`, known by 0.
fn issuer(iss: &str, keys: &str) -> Issuer {
    Issuer::new(
        0,
        iss.to_owned(),
        Vec::new(),
        Some(KeySet::parse(keys).unwrap()),
    )
}

/// `token` checked at `now` against `issuer`'s keys, made into BoringSSL's.
fn checked(token: &str, issuer: &Issuer, now: u64) -> Result<(), Refusal> {
    let (keys, refused) = JwtKeys::of([issuer]);
    assert_eq!(refused, []);
    check(token, [issuer], &keys, now, &[]).map(|_| ())
}

/// The token with the first character of its signature changed.
fn forged(token: &str) -> String {
    let (signed, signature) = token.rsplit_once('.').unwrap();
    let first = if signature.starts_with('A') { 'B' } else { 'A' };
    format!("{signed}.{first}{}", &signature[1..])
}

/// Tokens other implementations signed pass, and fail once their signature is changed.
/// Those that state no expiry are refused for it, which is looked at after the signature.
#[test]
fn tokens_signed_elsewhere_pass() {
    let example = issuer("https://example.com", PUBLIC_KEY_RSA);
    assert_eq!(
        checked(JWT_TEXT_WITH_CORRECT_KID, &example, 1_501_281_000),
        Ok(())
    );
    assert_eq!(
        checked(&forged(JWT_TEXT_WITH_CORRECT_KID), &example, 1_501_281_000),
        Err(Refusal::Signature)
    );
    let keycloak = issuer(
        "https://keycloak.localhost/auth/realms/applications",
        PUBLIC_KEY_RSAPSS,
    );
    for (token, exp) in [
        (PS256_JWT_TEXT_WITH_CORRECT_KID, 1_593_912_811),
        (PS384_JWT_TEXT_WITH_CORRECT_KID, 1_593_913_901),
        (PS512_JWT_TEXT_WITH_CORRECT_KID, 1_593_913_918),
    ] {
        assert_eq!(checked(token, &keycloak, exp - 100), Ok(()), "{token}");
        assert_eq!(
            checked(&forged(token), &keycloak, exp - 100),
            Err(Refusal::Signature),
            "{token}"
        );
    }
    let google = issuer(
        "628645741881-noabiu23f5a8m8ovd8ucv698lj78vv0l@developer.gserviceaccount.com",
        PUBLIC_KEY_JWK_EC,
    );
    for token in [JWT_ES256_TEXT, JWT_ES384_TEXT] {
        assert_eq!(
            checked(token, &google, 0),
            Err(Refusal::NoExpiry),
            "{token}"
        );
        assert_eq!(
            checked(&forged(token), &google, 0),
            Err(Refusal::Signature),
            "{token}"
        );
    }
    let example = issuer("https://example.com", PUBLIC_KEY_JWK_OKP);
    assert_eq!(checked(JWT_JWKED25519, &example, 0), Err(Refusal::NoExpiry));
    assert_eq!(
        checked(JWT_JWKED25519_WRONG_SIGNATURE, &example, 0),
        Err(Refusal::Signature)
    );
}

/// What signs with a key made on the spot.
type Sign = Box<dyn Fn(&[u8]) -> Vec<u8>>;

/// A key pair made on the spot for `algorithm`: what signs with it, and its public key as a
/// key set publishes it.
fn key_pair(algorithm: Algorithm) -> (Sign, String) {
    match algorithm.family() {
        Family::Rsa => {
            let rsa = Rsa::generate(2048).unwrap();
            let jwk = format!(
                r#"{{"kty":"RSA","n":"{}","e":"{}"}}"#,
                b64(rsa.n().to_vec()),
                b64(rsa.e().to_vec())
            );
            let key = PKey::from_rsa(rsa).unwrap();
            let digest = message_digest(algorithm.digest().unwrap());
            let sign = move |data: &[u8]| {
                let mut signer = Signer::new(digest, &key).unwrap();
                if algorithm.is_pss() {
                    signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
                    signer
                        .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                        .unwrap();
                    signer.set_rsa_mgf1_md(digest).unwrap();
                }
                signer.sign_oneshot_to_vec(data).unwrap()
            };
            (Box::new(sign), jwk)
        }
        Family::P256 | Family::P384 => {
            let (nid, crv, size) = if algorithm == Algorithm::Es256 {
                (Nid::X9_62_PRIME256V1, "P-256", 32)
            } else {
                (Nid::SECP384R1, "P-384", 48)
            };
            let group = EcGroup::from_curve_name(nid).unwrap();
            let key = EcKey::generate(&group).unwrap();
            let (mut x, mut y) = (BigNum::new().unwrap(), BigNum::new().unwrap());
            key.public_key()
                .affine_coordinates(&group, &mut x, &mut y, &mut BigNumContext::new().unwrap())
                .unwrap();
            let jwk = format!(
                r#"{{"kty":"EC","crv":"{crv}","x":"{}","y":"{}"}}"#,
                b64(x.to_vec_padded(size).unwrap()),
                b64(y.to_vec_padded(size).unwrap())
            );
            let digest = message_digest(algorithm.digest().unwrap());
            let sign = move |data: &[u8]| {
                let signature = EcdsaSig::sign(&hash(digest, data).unwrap(), &key).unwrap();
                let mut joined = signature.r().to_vec_padded(size).unwrap();
                joined.extend(signature.s().to_vec_padded(size).unwrap());
                joined
            };
            (Box::new(sign), jwk)
        }
        Family::Ed25519 => {
            let key: PKey<Private> = PKey::generate(Id::ED25519).unwrap();
            let mut public = [0; 32];
            key.raw_public_key(&mut public).unwrap();
            let jwk = format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{}"}}"#, b64(public));
            let sign = move |data: &[u8]| {
                Signer::new_without_digest(&key)
                    .unwrap()
                    .sign_oneshot_to_vec(data)
                    .unwrap()
            };
            (Box::new(sign), jwk)
        }
    }
}

/// Keys of every kind taken: what one signs is checked as its; what another of the same
/// kind signs, or what is signed under another algorithm, is not.
#[test]
fn each_algorithm_checks_its_own_signatures() {
    let signed = b"eyJhbGciOiJub25lIn0.eyJpc3MiOiJ4In0";
    for algorithm in Algorithm::ALL {
        let (sign, jwk) = key_pair(algorithm);
        let (other_sign, other_jwk) = key_pair(algorithm);
        let set = format!(r#"{{"keys":[{jwk},{other_jwk}]}}"#);
        let issuer = Issuer::new(
            3,
            "i".to_owned(),
            Vec::new(),
            Some(KeySet::parse(&set).unwrap()),
        );
        let (keys, refused) = JwtKeys::of([&issuer]);
        assert_eq!(refused, []);
        let signature = sign(signed);
        assert!(
            keys.verify(3, 0, algorithm, signed, &signature),
            "{algorithm:?}"
        );
        assert!(
            !keys.verify(3, 1, algorithm, signed, &signature),
            "{algorithm:?}"
        );
        assert!(
            keys.verify(3, 1, algorithm, signed, &other_sign(signed)),
            "{algorithm:?}"
        );
        assert!(
            !keys.verify(3, 0, algorithm, b"something else", &signature),
            "{algorithm:?}"
        );
        let mut changed = signature.clone();
        changed[0] ^= 1;
        assert!(
            !keys.verify(3, 0, algorithm, signed, &changed),
            "{algorithm:?}"
        );
        assert!(!keys.verify(3, 0, algorithm, signed, &[]), "{algorithm:?}");
        let mut longer = signature.clone();
        longer.push(0);
        assert!(
            !keys.verify(3, 0, algorithm, signed, &longer),
            "{algorithm:?}"
        );
        // The same key under another algorithm of its kind.
        for other in Algorithm::ALL {
            if other != algorithm && other.family() == algorithm.family() {
                assert!(
                    !keys.verify(3, 0, other, signed, &signature),
                    "{algorithm:?} as {other:?}"
                );
            }
        }
        // No issuer or no key there.
        assert!(!keys.verify(2, 0, algorithm, signed, &signature));
        assert!(!keys.verify(3, 2, algorithm, signed, &signature));
    }
}

/// RSASSA-PSS under JWS salts with as many bytes as its hash gives (RFC 7518 §3.5): a
/// signature salted otherwise is not one of its algorithm's.
#[test]
fn a_pss_signature_is_salted_as_long_as_its_hash() {
    let rsa = Rsa::generate(2048).unwrap();
    let jwk = format!(
        r#"{{"kty":"RSA","n":"{}","e":"{}"}}"#,
        b64(rsa.n().to_vec()),
        b64(rsa.e().to_vec())
    );
    let key = PKey::from_rsa(rsa).unwrap();
    let issuer = Issuer::new(
        0,
        "i".to_owned(),
        Vec::new(),
        Some(KeySet::parse(&format!(r#"{{"keys":[{jwk}]}}"#)).unwrap()),
    );
    let (keys, _) = JwtKeys::of([&issuer]);
    let salted = |salt: RsaPssSaltlen| {
        let mut signer = Signer::new(MessageDigest::sha256(), &key).unwrap();
        signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
        signer.set_rsa_pss_saltlen(salt).unwrap();
        signer.set_rsa_mgf1_md(MessageDigest::sha256()).unwrap();
        signer.sign_oneshot_to_vec(b"signed").unwrap()
    };
    let as_jws = salted(RsaPssSaltlen::DIGEST_LENGTH);
    assert!(keys.verify(0, 0, Algorithm::Ps256, b"signed", &as_jws));
    for other in [
        RsaPssSaltlen::custom(0),
        RsaPssSaltlen::custom(20),
        RsaPssSaltlen::MAXIMUM_LENGTH,
    ] {
        assert!(!keys.verify(0, 0, Algorithm::Ps256, b"signed", &salted(other)));
    }
}

/// JWS writes an ECDSA signature as `R` then `S`: the DER of TLS and X.509 is no signature.
#[test]
fn an_ecdsa_signature_is_r_then_s_not_der() {
    let (sign, jwk) = key_pair(Algorithm::Es256);
    let issuer = Issuer::new(
        0,
        "i".to_owned(),
        Vec::new(),
        Some(KeySet::parse(&format!(r#"{{"keys":[{jwk}]}}"#)).unwrap()),
    );
    let (keys, _) = JwtKeys::of([&issuer]);
    let signature = sign(b"signed");
    let der = EcdsaSig::from_private_components(
        BigNum::from_slice(&signature[..32]).unwrap(),
        BigNum::from_slice(&signature[32..]).unwrap(),
    )
    .unwrap()
    .to_der()
    .unwrap();
    assert!(keys.verify(0, 0, Algorithm::Es256, b"signed", &signature));
    assert!(!keys.verify(0, 0, Algorithm::Es256, b"signed", &der));
    // A value of 0 or past the curve's order is no signature either.
    assert!(!keys.verify(0, 0, Algorithm::Es256, b"signed", &[0; 64]));
    assert!(!keys.verify(0, 0, Algorithm::Es256, b"signed", &[0xFF; 64]));
}

/// A signature that does not pass leaves nothing on BoringSSL's queue of errors, which
/// whatever runs next on the thread would read as its own.
#[test]
fn a_failed_check_leaves_no_error_behind() {
    drop(ErrorStack::get());
    for algorithm in Algorithm::ALL {
        let (sign, jwk) = key_pair(algorithm);
        let issuer = Issuer::new(
            0,
            "i".to_owned(),
            Vec::new(),
            Some(KeySet::parse(&format!(r#"{{"keys":[{jwk}]}}"#)).unwrap()),
        );
        let (keys, _) = JwtKeys::of([&issuer]);
        let mut signature = sign(b"signed");
        signature[3] ^= 0x40;
        for bad in [&signature[..], &[0; 64], &[], &[0xFF; 512]] {
            assert!(!keys.verify(0, 0, algorithm, b"signed", bad));
            assert!(ErrorStack::get().errors().is_empty(), "{algorithm:?}");
        }
    }
}

/// A key the key set takes but BoringSSL does not — a point off its curve — is set aside;
/// an issuer left with none is one BoringSSL takes none of, which cannot be served, and the
/// rest are made all the same.
#[test]
fn keys_boringssl_refuses_are_set_aside() {
    let off_curve = format!(
        r#"{{"kty":"EC","kid":"off","crv":"P-256","x":"{}","y":"{}"}}"#,
        b64([1; 32]),
        b64([2; 32])
    );
    let (sign, good) = key_pair(Algorithm::EdDsa);
    let set = |keys: &str| Some(KeySet::parse(&format!(r#"{{"keys":[{keys}]}}"#)).unwrap());
    let mixed = Issuer::new(
        0,
        "i".to_owned(),
        Vec::new(),
        set(&format!("{off_curve},{good}")),
    );
    let none = Issuer::new(1, "j".to_owned(), Vec::new(), set(&off_curve));
    let unknown = Issuer::new(2, "k".to_owned(), Vec::new(), None);
    let (keys, refused) = JwtKeys::of([&mixed, &none, &unknown]);
    assert_eq!(
        refused
            .iter()
            .map(|refused| (refused.issuer.as_str(), refused.key, refused.kid.as_deref()))
            .collect::<Vec<_>>(),
        [("i", 0, Some("off")), ("j", 0, Some("off"))]
    );
    assert!(refused.iter().all(|refused| !refused.why.is_empty()));
    assert!(!keys.verify(0, 0, Algorithm::Es256, b"x", &[1; 64]));
    assert!(keys.verify(0, 1, Algorithm::EdDsa, b"x", &sign(b"x")));
    assert!(!keys.none_taken(0));
    assert!(keys.none_taken(1));
    // Keys not known are not keys refused: those answer 503, not 500.
    assert!(!keys.none_taken(2));
    assert!(!keys.none_taken(3));
}

/// An issuer's keys are found by its id, wherever it comes among the issuers; one whose
/// keys are not known has none.
#[test]
fn keys_are_found_by_their_issuers_id() {
    let (sign, jwk) = key_pair(Algorithm::EdDsa);
    let set = KeySet::parse(&format!(r#"{{"keys":[{jwk}]}}"#)).unwrap();
    let late = Issuer::new(5, "late".to_owned(), Vec::new(), Some(set.clone()));
    let unknown = Issuer::new(1, "unknown".to_owned(), Vec::new(), None);
    let (keys, _) = JwtKeys::of([&late, &unknown]);
    let signature = sign(b"x");
    assert!(keys.verify(5, 0, Algorithm::EdDsa, b"x", &signature));
    assert!(!keys.verify(1, 0, Algorithm::EdDsa, b"x", &signature));
    assert!(!keys.verify(0, 0, Algorithm::EdDsa, b"x", &signature));
}
