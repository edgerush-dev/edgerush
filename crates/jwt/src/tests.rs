use super::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use proptest::prelude::*;
use std::cell::RefCell;

/// A moment in 2027, in seconds since the epoch.
const NOW: u64 = 1_800_000_000;
const ISS: &str = "https://idp.example.com/";

fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A token of `header` and `claims`, as JSON, and the signature `signature`.
fn token(header: &str, claims: &str, signature: &str) -> String {
    format!("{}.{}.{}", b64(header), b64(claims), b64(signature))
}

/// An RSA key of 2048 bits, its numbers made up: nothing here checks them.
fn rsa(kid: &str, alg: Option<&str>) -> String {
    let alg = alg.map_or(String::new(), |alg| format!(r#","alg":"{alg}""#));
    format!(
        r#"{{"kty":"RSA","kid":"{kid}"{alg},"n":"{}","e":"AQAB"}}"#,
        b64([0xC1; 256])
    )
}

fn p256(kid: &str) -> String {
    format!(
        r#"{{"kty":"EC","kid":"{kid}","crv":"P-256","x":"{}","y":"{}"}}"#,
        b64([1; 32]),
        b64([2; 32])
    )
}

fn ed25519(kid: &str) -> String {
    format!(
        r#"{{"kty":"OKP","kid":"{kid}","crv":"Ed25519","x":"{}"}}"#,
        b64([3; 32])
    )
}

fn set(keys: &[String]) -> KeySet {
    KeySet::parse(&format!(r#"{{"keys":[{}]}}"#, keys.join(","))).unwrap()
}

/// An issuer `ISS` with keys `a` (RSA), `b` (P-256) and `c` (Ed25519), for any audience.
fn issuer() -> Issuer {
    Issuer::new(
        7,
        ISS.to_owned(),
        Vec::new(),
        Some(set(&[rsa("a", None), p256("b"), ed25519("c")])),
    )
}

/// Takes a signature that says which key made it, `<issuer>/<key>`, and keeps what it was
/// asked.
#[derive(Default)]
struct Named {
    asked: RefCell<Vec<(usize, usize, Algorithm)>>,
}

impl Verify for Named {
    fn verify(
        &self,
        issuer: usize,
        key: usize,
        algorithm: Algorithm,
        signed: &[u8],
        signature: &[u8],
    ) -> bool {
        assert!(!signed.is_empty());
        self.asked.borrow_mut().push((issuer, key, algorithm));
        signature == format!("{issuer}/{key}").as_bytes()
    }
}

/// Claims of `ISS` that expire an hour from `NOW`, and `more`.
fn claims(more: &str) -> String {
    format!(r#"{{"iss":"{ISS}","exp":{}{more}}}"#, NOW + 3_600)
}

/// Whether `token` passes, as the crate's [`check`](super::check) says, asked for no claim.
fn check<'i, V: Verify + ?Sized>(
    token: &str,
    issuers: impl IntoIterator<Item = &'i Issuer>,
    verify: &V,
    now: u64,
) -> Result<(), Refusal> {
    super::check(token, issuers, verify, now, &[]).map(|_| ())
}

fn checked(token: &str) -> Result<(), Refusal> {
    check(token, [&issuer()], &Named::default(), NOW)
}

#[test]
fn a_token_of_a_trusted_issuer_signed_by_its_key_passes() {
    let verify = Named::default();
    let good = token(r#"{"alg":"RS256","kid":"a"}"#, &claims(""), "7/0");
    assert_eq!(check(&good, [&issuer()], &verify, NOW), Ok(()));
    assert_eq!(*verify.asked.borrow(), [(7, 0, Algorithm::Rs256)]);
    assert_eq!(
        checked(&token(r#"{"alg":"ES256","kid":"b"}"#, &claims(""), "7/1")),
        Ok(())
    );
    assert_eq!(
        checked(&token(r#"{"alg":"EdDSA","kid":"c"}"#, &claims(""), "7/2")),
        Ok(())
    );
    // Members not read are left alone, in the header and in the claims.
    assert_eq!(
        checked(&token(
            r#"{"typ":"JWT","alg":"PS512","kid":"a","x5t":"abc"}"#,
            &claims(r#","sub":"ann","scope":["a","b"],"nested":{"x":[1,2]}"#),
            "7/0"
        )),
        Ok(())
    );
}

/// What signs is the two parts as the token spells them, with their dot.
#[test]
fn what_is_signed_is_the_header_and_claims_as_spelled() {
    struct Signed(String);
    impl Verify for Signed {
        fn verify(&self, _: usize, _: usize, _: Algorithm, signed: &[u8], _: &[u8]) -> bool {
            signed == self.0.as_bytes()
        }
    }
    let good = token(r#"{"alg":"RS256","kid":"a"}"#, &claims(""), "x");
    let signed = good.rsplit_once('.').unwrap().0.to_owned();
    assert_eq!(check(&good, [&issuer()], &Signed(signed), NOW), Ok(()));
}

#[test]
fn a_bearer_token_is_the_one_authorization_field_of_that_scheme() {
    fn read<'a>(values: &[&'a str]) -> Result<&'a str, Refusal> {
        bearer(values.iter().map(|value| value.as_bytes()))
    }
    assert_eq!(read(&["Bearer abc.def.ghi"]), Ok("abc.def.ghi"));
    assert_eq!(read(&["bearer  abc-_.9"]), Ok("abc-_.9"));
    assert_eq!(read(&["BEARER abc "]), Ok("abc"));
    assert_eq!(read(&[]), Err(Refusal::Missing));
    assert_eq!(read(&["Basic dXNlcjpwYXNz"]), Err(Refusal::Missing));
    assert_eq!(read(&["Bearerish abc"]), Err(Refusal::Missing));
    assert_eq!(read(&["Bearer\tabc"]), Err(Refusal::Missing));
    assert_eq!(read(&["Bearer"]), Err(Refusal::Malformed));
    assert_eq!(read(&["Bearer "]), Err(Refusal::Malformed));
    assert_eq!(read(&["Bearer a b"]), Err(Refusal::Malformed));
    assert_eq!(read(&["Bearer a+b/c="]), Err(Refusal::Malformed));
    assert_eq!(read(&["Bearer é"]), Err(Refusal::Malformed));
    // Two fields, whatever is in them, and two tokens in one.
    assert_eq!(read(&["Bearer a", "Bearer a"]), Err(Refusal::Repeated));
    assert_eq!(read(&["Basic x", "Bearer a"]), Err(Refusal::Repeated));
    assert_eq!(read(&["Bearer a, Bearer b"]), Err(Refusal::Malformed));
}

#[test]
fn a_token_that_cannot_be_read_is_malformed() {
    let header = r#"{"alg":"RS256","kid":"a"}"#;
    let good = token(header, &claims(""), "7/0");
    assert_eq!(checked(&good), Ok(()));
    let (front, signature) = good.rsplit_once('.').unwrap();
    let malformed = [
        String::new(),
        "abc".to_owned(),
        front.to_owned(),
        format!("{good}."),
        format!("{good}.x"),
        // Padding, and base64 that is not URL-safe.
        format!("{front}.{signature}="),
        format!("{}=.{}", b64(header), &good[b64(header).len() + 1..]),
        format!("{front}.ab/c"),
        format!("{front}.ab+c"),
        // Not JSON objects.
        token(r#"["RS256"]"#, &claims(""), "7/0"),
        token(header, r#"["https://idp.example.com/",1]"#, "7/0"),
        token(header, "null", "7/0"),
        token("", &claims(""), "7/0"),
        token(header, &format!("{} x", claims("")), "7/0"),
        // A header with no `alg`, one not a string, one said twice, or a `crit`.
        token(r#"{"kid":"a"}"#, &claims(""), "7/0"),
        token(r#"{"alg":256}"#, &claims(""), "7/0"),
        token(r#"{"alg":"RS256","alg":"RS256"}"#, &claims(""), "7/0"),
        token(r#"{"alg":"RS256","kid":1}"#, &claims(""), "7/0"),
        token(
            r#"{"alg":"RS256","crit":["exp"],"exp":1}"#,
            &claims(""),
            "7/0",
        ),
        token(
            r#"{"alg":"RS256","b64":false,"crit":["b64"]}"#,
            &claims(""),
            "7/0",
        ),
        // Claims the checks read, not of their type, or said twice.
        token(header, &format!(r#"{{"iss":1,"exp":{}}}"#, NOW + 1), "7/0"),
        token(header, &claims(r#","exp":"soon""#), "7/0"),
        token(header, &format!(r#"{{"iss":"{ISS}","exp":"1"}}"#), "7/0"),
        token(header, &claims(r#","aud":1"#), "7/0"),
        token(header, &claims(r#","aud":["a",1]"#), "7/0"),
        token(header, &claims(r#","nbf":true"#), "7/0"),
        token(header, &format!(r#"{{"iss":"{ISS}","exp":1e400}}"#), "7/0"),
    ];
    for token in malformed {
        assert_eq!(checked(&token), Err(Refusal::Malformed), "{token}");
    }
}

/// base64url has one spelling of each value: bits left over at its end are zeros.
#[test]
fn trailing_bits_are_refused() {
    let front = token(r#"{"alg":"RS256","kid":"a"}"#, &claims(""), "")
        .trim_end_matches('.')
        .to_owned();
    // "QQ" is one octet, 0x41, with four bits left over; "QR" sets one of them.
    assert_eq!(checked(&format!("{front}.QQ")), Err(Refusal::Signature));
    assert_eq!(checked(&format!("{front}.QR")), Err(Refusal::Malformed));
}

#[test]
fn an_algorithm_not_taken_is_refused_before_the_issuer() {
    for alg in [
        "none", "HS256", "HS384", "HS512", "ES512", "rs256", "RSA-OAEP",
    ] {
        let header = format!(r#"{{"alg":"{alg}","kid":"a"}}"#);
        let unknown_issuer = r#"{"iss":"https://other.example.com/","exp":1}"#;
        assert_eq!(
            checked(&token(&header, unknown_issuer, "")),
            Err(Refusal::Algorithm),
            "{alg}"
        );
    }
}

#[test]
fn a_token_of_no_issuer_trusted_is_refused() {
    let header = r#"{"alg":"RS256","kid":"a"}"#;
    for claims in [
        format!(r#"{{"exp":{}}}"#, NOW + 60),
        format!(
            r#"{{"iss":"https://other.example.com/","exp":{}}}"#,
            NOW + 60
        ),
        // Matched exactly: no slash dropped, no case folded.
        format!(r#"{{"iss":"https://idp.example.com","exp":{}}}"#, NOW + 60),
        format!(r#"{{"iss":"https://IDP.example.com/","exp":{}}}"#, NOW + 60),
    ] {
        assert_eq!(
            checked(&token(header, &claims, "7/0")),
            Err(Refusal::Issuer)
        );
    }
    // Escapes in the claim are undone before it is matched.
    let escaped = format!(
        r#"{{"iss":"https:\/\/idp.example.com\/","exp":{}}}"#,
        NOW + 60
    );
    assert_eq!(checked(&token(header, &escaped, "7/0")), Ok(()));
}

/// Of the issuers a rule trusts, the token's `iss` says which; each has its own keys.
#[test]
fn the_tokens_issuer_is_the_one_its_keys_are_taken_from() {
    let other = Issuer::new(
        3,
        "https://other.example.com/".to_owned(),
        Vec::new(),
        Some(set(&[rsa("a", None)])),
    );
    let ours = issuer();
    let verify = Named::default();
    let theirs = format!(
        r#"{{"iss":"https://other.example.com/","exp":{}}}"#,
        NOW + 60
    );
    let header = r#"{"alg":"RS256","kid":"a"}"#;
    assert_eq!(
        check(
            &token(header, &theirs, "3/0"),
            [&ours, &other],
            &verify,
            NOW
        ),
        Ok(())
    );
    assert_eq!(
        check(
            &token(header, &theirs, "7/0"),
            [&ours, &other],
            &verify,
            NOW
        ),
        Err(Refusal::Signature)
    );
    assert_eq!(
        check(
            &token(header, &claims(""), "7/0"),
            [&ours, &other],
            &verify,
            NOW
        ),
        Ok(())
    );
    assert_eq!(
        check(&token(header, &claims(""), "7/0"), [&other], &verify, NOW),
        Err(Refusal::Issuer)
    );
}

/// An issuer whose keys are not known has its tokens looked at no further than their
/// issuer: nothing is said about the token itself.
#[test]
fn an_issuer_without_keys_is_unavailable() {
    let without = Issuer::new(7, ISS.to_owned(), Vec::new(), None);
    let verify = Named::default();
    let expired = format!(r#"{{"iss":"{ISS}","exp":1}}"#);
    for header in [r#"{"alg":"RS256","kid":"zz"}"#, r#"{"alg":"EdDSA"}"#] {
        assert_eq!(
            check(&token(header, &expired, "bad"), [&without], &verify, NOW),
            Err(Refusal::Unavailable)
        );
    }
    assert!(verify.asked.borrow().is_empty());
    // What is found before the issuer is still found.
    assert_eq!(
        check(
            &token(r#"{"alg":"none"}"#, &expired, ""),
            [&without],
            &verify,
            NOW
        ),
        Err(Refusal::Algorithm)
    );
    let elsewhere = r#"{"iss":"https://other.example.com/","exp":1}"#;
    assert_eq!(
        check(
            &token(r#"{"alg":"RS256"}"#, elsewhere, ""),
            [&without],
            &verify,
            NOW
        ),
        Err(Refusal::Issuer)
    );
    assert_eq!(
        check("a.b", [&without], &verify, NOW),
        Err(Refusal::Malformed)
    );
}

/// An issuer whose keys the verifier cannot use is as one whose keys are not known: its
/// tokens are not looked at further; another issuer's are checked as ever.
#[test]
fn an_issuer_the_verifier_cannot_use_is_unavailable() {
    struct NoneOfSeven(Named);
    impl Verify for NoneOfSeven {
        fn verify(
            &self,
            issuer: usize,
            key: usize,
            algorithm: Algorithm,
            signed: &[u8],
            signature: &[u8],
        ) -> bool {
            self.0.verify(issuer, key, algorithm, signed, signature)
        }
        fn usable(&self, issuer: usize) -> bool {
            issuer != 7
        }
    }
    let verify = NoneOfSeven(Named::default());
    let other = Issuer::new(
        3,
        "https://other.example.com/".to_owned(),
        Vec::new(),
        Some(set(&[rsa("a", None)])),
    );
    let ours = issuer();
    let header = r#"{"alg":"RS256","kid":"a"}"#;
    assert_eq!(
        check(
            &token(header, &claims(""), "7/0"),
            [&ours, &other],
            &verify,
            NOW
        ),
        Err(Refusal::Unavailable)
    );
    assert!(verify.0.asked.borrow().is_empty());
    let theirs = format!(
        r#"{{"iss":"https://other.example.com/","exp":{}}}"#,
        NOW + 60
    );
    assert_eq!(
        check(
            &token(header, &theirs, "3/0"),
            [&ours, &other],
            &verify,
            NOW
        ),
        Ok(())
    );
}

#[test]
fn a_kid_names_the_keys_tried() {
    let verify = Named::default();
    let both_rsa = Issuer::new(
        7,
        ISS.to_owned(),
        Vec::new(),
        Some(set(&[rsa("a", None), rsa("b", None), p256("e")])),
    );
    let named = token(r#"{"alg":"RS256","kid":"b"}"#, &claims(""), "7/1");
    assert_eq!(check(&named, [&both_rsa], &verify, NOW), Ok(()));
    assert_eq!(*verify.asked.borrow(), [(7, 1, Algorithm::Rs256)]);
    // Signed by another key than the one it names.
    let other = token(r#"{"alg":"RS256","kid":"b"}"#, &claims(""), "7/0");
    assert_eq!(
        check(&other, [&both_rsa], &verify, NOW),
        Err(Refusal::Signature)
    );
    // A kid no key has, and one whose key is of another kind.
    let unknown = token(r#"{"alg":"RS256","kid":"z"}"#, &claims(""), "7/0");
    assert_eq!(
        check(&unknown, [&both_rsa], &verify, NOW),
        Err(Refusal::KeyUnknown)
    );
    let mismatched = token(r#"{"alg":"RS256","kid":"e"}"#, &claims(""), "7/2");
    assert_eq!(
        check(&mismatched, [&both_rsa], &verify, NOW),
        Err(Refusal::KeyAlgorithm)
    );
}

/// A key the issuer gave no kid is tried for any token of its kind, as Envoy tries it; a
/// kid narrows only among keys that have one.
#[test]
fn a_key_without_a_kid_is_tried_for_any_token() {
    let verify = Named::default();
    let keys = Issuer::new(
        7,
        ISS.to_owned(),
        Vec::new(),
        Some(set(&[
            rsa("a", None),
            format!(r#"{{"kty":"RSA","n":"{}","e":"AQAB"}}"#, b64([0xC1; 256])),
        ])),
    );
    let by_unnamed = token(r#"{"alg":"RS256","kid":"z"}"#, &claims(""), "7/1");
    assert_eq!(check(&by_unnamed, [&keys], &verify, NOW), Ok(()));
    assert_eq!(*verify.asked.borrow(), [(7, 1, Algorithm::Rs256)]);
    verify.asked.borrow_mut().clear();
    let named_a = token(r#"{"alg":"RS256","kid":"a"}"#, &claims(""), "7/1");
    assert_eq!(check(&named_a, [&keys], &verify, NOW), Ok(()));
    assert_eq!(
        *verify.asked.borrow(),
        [(7, 0, Algorithm::Rs256), (7, 1, Algorithm::Rs256)]
    );
    // Of another kind, it is no key for the token: the kid is still unknown.
    let p384 = Issuer::new(
        7,
        ISS.to_owned(),
        Vec::new(),
        Some(set(&[format!(
            r#"{{"kty":"EC","crv":"P-384","x":"{}","y":"{}"}}"#,
            b64([1; 48]),
            b64([2; 48])
        )])),
    );
    assert_eq!(
        check(&by_unnamed, [&p384], &verify, NOW),
        Err(Refusal::KeyUnknown)
    );
}

/// Without a kid, each key that fits the algorithm is tried in turn, until one passes.
#[test]
fn without_a_kid_every_fitting_key_is_tried() {
    let verify = Named::default();
    let keys = Issuer::new(
        7,
        ISS.to_owned(),
        Vec::new(),
        Some(set(&[
            rsa("a", None),
            p256("e"),
            rsa("b", None),
            rsa("c", None),
        ])),
    );
    let by_b = token(r#"{"alg":"RS256"}"#, &claims(""), "7/2");
    assert_eq!(check(&by_b, [&keys], &verify, NOW), Ok(()));
    assert_eq!(
        *verify.asked.borrow(),
        [(7, 0, Algorithm::Rs256), (7, 2, Algorithm::Rs256)]
    );
    verify.asked.borrow_mut().clear();
    let by_none = token(r#"{"alg":"RS256"}"#, &claims(""), "nobody");
    assert_eq!(
        check(&by_none, [&keys], &verify, NOW),
        Err(Refusal::Signature)
    );
    assert_eq!(verify.asked.borrow().len(), 3);
    // No key of the algorithm's kind.
    let ed = token(r#"{"alg":"EdDSA"}"#, &claims(""), "7/0");
    assert_eq!(check(&ed, [&keys], &verify, NOW), Err(Refusal::KeyUnknown));
}

/// A key that names its algorithm is used for that one alone.
#[test]
fn a_key_of_one_algorithm_is_used_for_that_one() {
    let pss = Issuer::new(
        7,
        ISS.to_owned(),
        Vec::new(),
        Some(set(&[rsa("a", Some("PS256"))])),
    );
    let verify = Named::default();
    let as_pss = token(r#"{"alg":"PS256","kid":"a"}"#, &claims(""), "7/0");
    assert_eq!(check(&as_pss, [&pss], &verify, NOW), Ok(()));
    let as_pkcs1 = token(r#"{"alg":"RS256","kid":"a"}"#, &claims(""), "7/0");
    assert_eq!(
        check(&as_pkcs1, [&pss], &verify, NOW),
        Err(Refusal::KeyAlgorithm)
    );
    let other_hash = token(r#"{"alg":"PS384"}"#, &claims(""), "7/0");
    assert_eq!(
        check(&other_hash, [&pss], &verify, NOW),
        Err(Refusal::KeyUnknown)
    );
}

#[test]
fn a_token_must_state_its_expiry_and_be_within_it() {
    let header = r#"{"alg":"RS256","kid":"a"}"#;
    let at = |claims: String| checked(&token(header, &claims, "7/0"));
    let with = |times: &str| format!(r#"{{"iss":"{ISS}"{times}}}"#);
    assert_eq!(at(with("")), Err(Refusal::NoExpiry));
    assert_eq!(at(with(r#","exp":null"#)), Err(Refusal::NoExpiry));
    // Expired once the clock reaches `exp` and a minute more.
    let skew = CLOCK_SKEW_SECONDS;
    assert_eq!(at(with(&format!(r#","exp":{}"#, NOW - skew + 1))), Ok(()));
    assert_eq!(at(with(&format!(r#","exp":{}.5"#, NOW - skew))), Ok(()));
    assert_eq!(
        at(with(&format!(r#","exp":{}"#, NOW - skew))),
        Err(Refusal::Expired)
    );
    assert_eq!(at(with(r#","exp":-1"#)), Err(Refusal::Expired));
    // Not yet valid until the clock is a minute short of `nbf`.
    let exp = NOW + 3_600;
    assert_eq!(
        at(with(&format!(r#","exp":{exp},"nbf":{}"#, NOW + skew))),
        Ok(())
    );
    assert_eq!(
        at(with(&format!(r#","exp":{exp},"nbf":{}"#, NOW + skew + 1))),
        Err(Refusal::NotYetValid)
    );
    assert_eq!(
        at(with(&format!(r#","exp":{exp},"nbf":{}.5"#, NOW + skew))),
        Err(Refusal::NotYetValid)
    );
}

#[test]
fn a_token_is_for_one_of_its_issuers_audiences_if_it_lists_any() {
    let listed = Issuer::new(
        7,
        ISS.to_owned(),
        vec!["shop".to_owned(), "https://api.example.com".to_owned()],
        Some(set(&[rsa("a", None)])),
    );
    let verify = Named::default();
    let header = r#"{"alg":"RS256","kid":"a"}"#;
    let at = |more: &str| {
        check(
            &token(header, &claims(more), "7/0"),
            [&listed],
            &verify,
            NOW,
        )
    };
    assert_eq!(at(r#","aud":"shop""#), Ok(()));
    assert_eq!(at(r#","aud":["other","https://api.example.com"]"#), Ok(()));
    assert_eq!(at(r#","aud":"Shop""#), Err(Refusal::Audience));
    assert_eq!(at(r#","aud":"api.example.com""#), Err(Refusal::Audience));
    assert_eq!(at(r#","aud":[]"#), Err(Refusal::Audience));
    assert_eq!(at(""), Err(Refusal::Audience));
    // An issuer that lists none takes a token for any audience, or for none.
    assert_eq!(
        checked(&token(header, &claims(r#","aud":"x""#), "7/0")),
        Ok(())
    );
    assert_eq!(checked(&token(header, &claims(""), "7/0")), Ok(()));
}

/// Each refusal is found before every one listed after it: a token with two faults is
/// named by the earlier, so a wrong audience is only ever a token good in every other way.
#[test]
fn refusals_come_in_their_order() {
    let listed = Issuer::new(
        7,
        ISS.to_owned(),
        vec!["shop".to_owned()],
        Some(set(&[rsa("a", None), p256("e")])),
    );
    let verify = Named::default();
    let at = |header: &str, claims: &str, signature: &str| {
        check(&token(header, claims, signature), [&listed], &verify, NOW)
    };
    let rs = r#"{"alg":"RS256","kid":"a"}"#;
    let wrong_aud_expired = format!(r#"{{"iss":"{ISS}","exp":1,"nbf":{},"aud":"x"}}"#, NOW + 999);
    let other_issuer = r#"{"iss":"https://other.example.com/","exp":1,"aud":"x"}"#;
    assert_eq!(
        at(r#"{"alg":"none"}"#, other_issuer, "x"),
        Err(Refusal::Algorithm)
    );
    assert_eq!(at(rs, other_issuer, "x"), Err(Refusal::Issuer));
    assert_eq!(
        at(r#"{"alg":"RS256","kid":"z"}"#, &wrong_aud_expired, "x"),
        Err(Refusal::KeyUnknown)
    );
    assert_eq!(
        at(r#"{"alg":"RS256","kid":"e"}"#, &wrong_aud_expired, "x"),
        Err(Refusal::KeyAlgorithm)
    );
    assert_eq!(at(rs, &wrong_aud_expired, "x"), Err(Refusal::Signature));
    let no_exp = format!(r#"{{"iss":"{ISS}","nbf":{},"aud":"x"}}"#, NOW + 999);
    assert_eq!(at(rs, &no_exp, "7/0"), Err(Refusal::NoExpiry));
    assert_eq!(at(rs, &wrong_aud_expired, "7/0"), Err(Refusal::Expired));
    let early = format!(
        r#"{{"iss":"{ISS}","exp":{},"nbf":{},"aud":"x"}}"#,
        NOW + 9_999,
        NOW + 999
    );
    assert_eq!(at(rs, &early, "7/0"), Err(Refusal::NotYetValid));
    let wrong_aud = format!(r#"{{"iss":"{ISS}","exp":{},"aud":"x"}}"#, NOW + 9_999);
    assert_eq!(at(rs, &wrong_aud, "7/0"), Err(Refusal::Audience));
}

#[test]
fn only_a_wrong_audience_is_forbidden_and_only_a_bad_token_invalid() {
    let all = [
        Refusal::Missing,
        Refusal::Repeated,
        Refusal::Malformed,
        Refusal::Algorithm,
        Refusal::Issuer,
        Refusal::Unavailable,
        Refusal::KeyUnknown,
        Refusal::KeyAlgorithm,
        Refusal::Signature,
        Refusal::NoExpiry,
        Refusal::Expired,
        Refusal::NotYetValid,
        Refusal::Audience,
    ];
    for refusal in all {
        assert_eq!(
            refusal.is_forbidden(),
            refusal == Refusal::Audience,
            "{refusal:?}"
        );
        let looked_at_and_bad = !matches!(
            refusal,
            Refusal::Missing | Refusal::Unavailable | Refusal::Audience
        );
        assert_eq!(refusal.is_invalid_token(), looked_at_and_bad, "{refusal:?}");
    }
}

/// A token's parts, chosen around what each check looks at.
#[derive(Debug, Clone)]
struct Case {
    alg: &'static str,
    kid: Option<&'static str>,
    iss: Option<&'static str>,
    signed_by: Option<usize>,
    exp: Option<i64>,
    nbf: Option<i64>,
    aud: Option<Vec<&'static str>>,
}

fn cases() -> impl Strategy<Value = Case> {
    (
        prop::sample::select(vec![
            "RS256", "PS384", "ES256", "ES384", "EdDSA", "none", "HS256",
        ]),
        prop::option::of(prop::sample::select(vec!["a", "b", "c", "z"])),
        prop::option::of(prop::sample::select(vec![
            ISS,
            "https://other.example.com/",
        ])),
        prop::option::of(0..5_usize),
        prop::option::of(-200_i64..200),
        prop::option::of(-200_i64..200),
        prop::option::of(prop::collection::vec(
            prop::sample::select(vec!["shop", "other"]),
            0..3,
        )),
    )
        .prop_map(|(alg, kid, iss, signed_by, exp, nbf, aud)| Case {
            alg,
            kid,
            iss,
            signed_by,
            exp,
            nbf,
            aud,
        })
}

/// Keys `a` (RSA, any padding), `b` (P-256), `c` (RSA, PS384 alone), `b` again (Ed25519),
/// and one of no kid (P-384).
fn reference_keys() -> Vec<(Option<&'static str>, Family, Option<Algorithm>)> {
    vec![
        (Some("a"), Family::Rsa, None),
        (Some("b"), Family::P256, None),
        (Some("c"), Family::Rsa, Some(Algorithm::Ps384)),
        (Some("b"), Family::Ed25519, None),
        (None, Family::P384, None),
    ]
}

/// What `check` should say of `case`, each rule restated plainly.
fn reference(case: &Case) -> Result<(), Refusal> {
    let Some(algorithm) = Algorithm::from_name(case.alg) else {
        return Err(Refusal::Algorithm);
    };
    if case.iss != Some(ISS) {
        return Err(Refusal::Issuer);
    }
    let keys = reference_keys();
    // A key is a candidate when the token names no kid, the key has none, or both name the
    // same one.
    let candidates = (0..keys.len()).filter(|at| match (case.kid, keys[*at].0) {
        (Some(kid), Some(own)) => kid == own,
        _ => true,
    });
    let fitting: Vec<usize> = candidates
        .filter(|at| {
            keys[*at].1 == algorithm.family() && keys[*at].2.is_none_or(|alg| alg == algorithm)
        })
        .collect();
    let named = case
        .kid
        .is_some_and(|kid| keys.iter().any(|key| key.0 == Some(kid)));
    if fitting.is_empty() {
        return Err(if named {
            Refusal::KeyAlgorithm
        } else {
            Refusal::KeyUnknown
        });
    }
    if !case.signed_by.is_some_and(|by| fitting.contains(&by)) {
        return Err(Refusal::Signature);
    }
    let skew = CLOCK_SKEW_SECONDS as i64;
    match case.exp {
        None => return Err(Refusal::NoExpiry),
        Some(exp) if exp + skew <= 0 => return Err(Refusal::Expired),
        Some(_) => {}
    }
    if case.nbf.is_some_and(|nbf| nbf > skew) {
        return Err(Refusal::NotYetValid);
    }
    if !case.aud.as_ref().is_some_and(|aud| aud.contains(&"shop")) {
        return Err(Refusal::Audience);
    }
    Ok(())
}

fn written(case: &Case) -> String {
    let mut header = format!(r#"{{"alg":"{}""#, case.alg);
    if let Some(kid) = case.kid {
        header.push_str(&format!(r#","kid":"{kid}""#));
    }
    header.push('}');
    let mut claims = Vec::new();
    if let Some(iss) = case.iss {
        claims.push(format!(r#""iss":"{iss}""#));
    }
    let at = |offset: i64| NOW.checked_add_signed(offset).unwrap();
    if let Some(exp) = case.exp {
        claims.push(format!(r#""exp":{}"#, at(exp)));
    }
    if let Some(nbf) = case.nbf {
        claims.push(format!(r#""nbf":{}"#, at(nbf)));
    }
    match case.aud.as_deref() {
        None => {}
        Some([one]) => claims.push(format!(r#""aud":"{one}""#)),
        Some(many) => claims.push(format!(r#""aud":{many:?}"#)),
    }
    let signature = case
        .signed_by
        .map_or("nobody".to_owned(), |by| format!("7/{by}"));
    token(&header, &format!("{{{}}}", claims.join(",")), &signature)
}

proptest! {
    /// `check` says what the rules, restated plainly, say of each token.
    #[test]
    fn check_agrees_with_the_rules_restated(case in cases()) {
        let issuer = Issuer::new(
            7,
            ISS.to_owned(),
            vec!["shop".to_owned()],
            Some(set(&[
                rsa("a", None),
                p256("b"),
                rsa("c", Some("PS384")),
                ed25519("b"),
                format!(
                    r#"{{"kty":"EC","crv":"P-384","x":"{}","y":"{}"}}"#,
                    b64([1; 48]),
                    b64([2; 48])
                ),
            ])),
        );
        let token = written(&case);
        prop_assert_eq!(check(&token, [&issuer], &Named::default(), NOW), reference(&case), "{}", token);
    }

    /// Whatever a request sends, reading it never panics, and a token taken is one the
    /// verifier was asked about.
    #[test]
    fn anything_is_refused_or_verified(text in "[A-Za-z0-9_.=+/ -]{0,200}") {
        let verify = Named::default();
        if check(&text, [&issuer()], &verify, NOW).is_ok() {
            prop_assert!(!verify.asked.borrow().is_empty());
        }
        let _read = bearer(std::iter::once(text.as_bytes()));
    }
}

/// The claims a test asks for, by name.
fn names(names: &[&str]) -> Vec<Box<str>> {
    names.iter().map(|name| (*name).into()).collect()
}

/// A token signed by key `a` with `claims`, checked asking for `wanted`.
fn verified(claims: &str, wanted: &[&str]) -> Result<Verified, Refusal> {
    let good = token(r#"{"alg":"RS256","kid":"a"}"#, claims, "7/0");
    super::check(&good, [&issuer()], &Named::default(), NOW, &names(wanted))
}

/// A token that passes establishes its principal, its issuer and its subject, and the
/// claims asked for that it states as texts, each in the place it was asked for.
#[test]
fn a_token_that_passes_establishes_its_principal_and_the_claims_asked_for() {
    let passed = verified(
        &claims(r#","sub":"248289761001","tenant":"acme","plan":3,"roles":["a"],"https://example.com/org":"o1""#),
        &["plan", "tenant", "absent", "https://example.com/org", "roles", "sub", "iss"],
    )
    .unwrap();
    assert_eq!(passed.issuer(), Some(ISS));
    assert_eq!(passed.subject(), Some("248289761001"));
    assert_eq!(passed.principal(), Some((ISS, "248289761001")));
    let found: Vec<_> = (0..8).map(|at| passed.claim(at)).collect();
    assert_eq!(
        found,
        [
            None,
            Some("acme"),
            None,
            Some("o1"),
            None,
            Some("248289761001"),
            Some(ISS),
            None
        ]
    );
    // Without a subject, there is no principal; nothing asked for, no claim.
    let anonymous = verified(&claims(r#","tenant":"acme""#), &[]).unwrap();
    assert_eq!(anonymous.subject(), None);
    assert_eq!(anonymous.principal(), None);
    assert_eq!(anonymous.claim(0), None);
}

/// A text the token writes with escapes is read as what it says, the issuer among them,
/// which is matched as it says too.
#[test]
fn texts_written_with_escapes_are_read_unescaped() {
    let escaped_iss = ISS.replace('/', r"\/");
    let written = format!(
        r#"{{"iss":"{escaped_iss}","exp":{},"sub":"a\"b\u00e9","tenant":"x\\y","plain":"p"}}"#,
        NOW + 3_600
    );
    let passed = verified(&written, &["tenant", "plain"]).unwrap();
    assert_eq!(passed.principal(), Some((ISS, "a\"b\u{e9}")));
    assert_eq!(passed.claim(0), Some(r"x\y"));
    assert_eq!(passed.claim(1), Some("p"));
}

/// Which claims are asked for has no say in whether a token passes: one of another type,
/// or stated twice, is read as none or as its last, where the claims the check reads, the
/// subject among them, are refused stated twice.
#[test]
fn the_claims_asked_for_never_refuse_a_token() {
    let twice = claims(r#","tenant":"first","tenant":"last","plan":{"a":[1,{"b":null}]}"#);
    assert!(verified(&twice, &[]).is_ok());
    let passed = verified(&twice, &["tenant", "plan"]).unwrap();
    assert_eq!(passed.claim(0), Some("last"));
    assert_eq!(passed.claim(1), None);
    // A subject that is not a text is no subject, and no refusal: the check does not need
    // one.
    let numbered = verified(&claims(r#","sub":42"#), &["sub"]).unwrap();
    assert_eq!(numbered.principal(), None);
    assert_eq!(numbered.claim(0), None);
    assert_eq!(
        verified(&claims(r#","sub":"a","sub":"b""#), &[]).unwrap_err(),
        Refusal::Malformed
    );
}

proptest! {
    /// Whatever texts a token's claims hold, escaped or not, each is read back as it was
    /// written, wherever it lies.
    #[test]
    fn claims_are_read_back_as_written(
        sub in r"\PC{0,40}",
        tenant in r"\PC{0,40}",
        other in "[a-z]{1,8}",
    ) {
        let json = |text: &str| serde_json::to_string(text).unwrap();
        let written = format!(
            r#"{{"iss":"{ISS}","exp":{},"sub":{},"{other}x":{},"tenant":{}}}"#,
            NOW + 3_600,
            json(&sub),
            json(&other),
            json(&tenant),
        );
        let passed = verified(&written, &["tenant", &format!("{other}x")]).unwrap();
        prop_assert_eq!(passed.principal(), Some((ISS, sub.as_str())));
        prop_assert_eq!(passed.claim(0), Some(tenant.as_str()));
        prop_assert_eq!(passed.claim(1), Some(other.as_str()));
    }
}
