//! Fuzzes reading a request's bearer token and checking it: whatever a client sends in its
//! `Authorization` field, the check never fails, says the same twice, and lets nothing
//! through whose signature was not looked at and found good. Checked once with every
//! signature taken, so that what comes after the signature is reached, and once with none
//! taken, when nothing past the signature may be said. A token that passes establishes the
//! same whichever claims it is asked for, and which those are never decides whether it
//! passes.
//!
//! Input: the `Authorization` field's value, which may be a whole `Bearer` token.

#![no_main]

use edgerush_jwt::{Algorithm, Issuer, KeySet, Refusal, Verify, bearer, check};
use libfuzzer_sys::fuzz_target;
use std::cell::Cell;
use std::sync::LazyLock;

/// A moment in 2027, in seconds since the epoch.
const NOW: u64 = 1_800_000_000;

/// Takes every signature, or none, and counts what it is asked.
struct Signatures {
    take: bool,
    asked: Cell<usize>,
}

impl Verify for Signatures {
    fn verify(&self, issuer: usize, key: usize, _: Algorithm, signed: &[u8], _: &[u8]) -> bool {
        assert!(issuer < 2 && key < 3 && !signed.is_empty());
        self.asked.set(self.asked.get() + 1);
        self.take
    }
}

/// The claims a rule's limits might read: a registered one, the check's own, and two of an
/// issuer's.
static WANTED: LazyLock<[Box<str>; 4]> =
    LazyLock::new(|| ["sub".into(), "iss".into(), "tenant".into(), "roles".into()]);

/// What a check said, compared: its refusal, or the principal and the claims `WANTED`
/// asked for of a token that passed.
type Said = Result<(Option<(String, String)>, Vec<Option<String>>), Refusal>;

/// `token` checked by `verify`, asked for `wanted`.
fn said(token: &str, verify: &Signatures, wanted: &[Box<str>]) -> Said {
    check(token, ISSUERS.iter(), verify, NOW, wanted).map(|passed| {
        let principal = passed
            .principal()
            .map(|(issuer, subject)| (issuer.to_owned(), subject.to_owned()));
        let claims = (0..wanted.len())
            .map(|at| passed.claim(at).map(ToOwned::to_owned))
            .collect();
        (principal, claims)
    })
}

/// Two issuers, one for an audience and with keys of three kinds, one whose keys are not
/// known.
static ISSUERS: LazyLock<[Issuer; 2]> = LazyLock::new(|| {
    // 256 octets of 0xC1, a modulus of 2048 bits; 32 of 1, 2 and 3, a curve's coordinates
    // and an Ed25519 key, all in base64url.
    let keys = KeySet::parse(&format!(
        r#"{{"keys":[{{"kty":"RSA","kid":"r","n":"{}wQ","e":"AQAB"}},{{"kty":"EC","kid":"e","crv":"P-256","x":"{}AQE","y":"{}AgI"}},{{"kty":"OKP","crv":"Ed25519","x":"{}AwM"}}]}}"#,
        "wcHB".repeat(85),
        "AQEB".repeat(10),
        "AgIC".repeat(10),
        "AwMD".repeat(10)
    ))
    .unwrap_or_else(|error| panic!("{error}"));
    [
        Issuer::new(
            0,
            "https://idp.example.com/".to_owned(),
            vec!["shop".to_owned()],
            Some(keys),
        ),
        Issuer::new(1, "https://down.example.com/".to_owned(), Vec::new(), None),
    ]
});

fuzz_target!(|value: &[u8]| {
    let token = match bearer(std::iter::once(value)) {
        Ok(token) => token,
        Err(refusal) => {
            assert!(
                matches!(refusal, Refusal::Missing | Refusal::Malformed),
                "{refusal:?}"
            );
            return;
        }
    };
    assert!(value.ends_with(token.as_bytes()));

    let taken = Signatures {
        take: true,
        asked: Cell::new(0),
    };
    let checked = said(token, &taken, &WANTED[..]);
    assert_eq!(checked, said(token, &taken, &WANTED[..]), "{token}");
    if let Ok((principal, claims)) = &checked {
        assert!(taken.asked.get() > 0, "{token}");
        // The subject and issuer asked for are the principal's parts.
        assert_eq!(
            principal.as_ref().map(|(_, subject)| subject),
            claims[0].as_ref(),
            "{token}"
        );
        assert_eq!(
            principal.as_ref().map(|(issuer, _)| issuer),
            claims[1].as_ref().filter(|_| principal.is_some()),
            "{token}"
        );
    }
    // Asked for no claim, it passes or is refused alike, and establishes the same principal.
    let alone = said(token, &taken, &[]);
    assert_eq!(
        alone.as_ref().map(|(principal, _)| principal),
        checked.as_ref().map(|(principal, _)| principal),
        "{token}"
    );

    let refused = Signatures {
        take: false,
        asked: Cell::new(0),
    };
    let without = said(token, &refused, &WANTED[..]);
    assert!(
        matches!(
            without,
            Err(Refusal::Malformed
                | Refusal::Algorithm
                | Refusal::Issuer
                | Refusal::Unavailable
                | Refusal::KeyUnknown
                | Refusal::KeyAlgorithm
                | Refusal::Signature)
        ),
        "{without:?} for {token}"
    );
    // What is found before the signature is the same, whatever the signature.
    if without != Err(Refusal::Signature) {
        assert_eq!(without, checked, "{token}");
    }
    // A token without a kid is tried against each key of its kind, at most.
    assert!(refused.asked.get() <= 3, "{token}");
});
