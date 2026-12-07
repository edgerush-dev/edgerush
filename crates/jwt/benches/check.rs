//! Instruction counts for checking a request's token, once per request under a rule with
//! auth: reading it and its claims, finding its issuer and key, and the checks of time and
//! audience. The signature itself is the caller's, and is passed here unchecked, so what is
//! counted is this crate's share alone; the proxy's benchmarks count the signature's.
//!
//! Linux only (valgrind): `cargo bench -p edgerush-jwt`, see the repository README.

#![allow(
    clippy::expect_used,
    reason = "benchmark set-up over fixed inputs, not production code"
)]
#![allow(
    missing_docs,
    reason = "the iai-callgrind macros generate public items without docs"
)]

/// What is measured runs on the binary's allocator (`edgerush`'s `main.rs`), as a data
/// plane does, not the system's.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use edgerush_bench_support::warmed;
use edgerush_jwt::{Algorithm, Issuer, KeySet, Refusal, Verified, Verify, bearer, check};
use iai_callgrind::{library_benchmark, library_benchmark_group, main};
use std::hint::black_box;

/// A moment in 2027, in seconds since the epoch.
const NOW: u64 = 1_800_000_000;

/// Takes every signature: the signature's cost is not this crate's.
struct Unchecked;

impl Verify for Unchecked {
    fn verify(&self, _: usize, _: usize, _: Algorithm, _: &[u8], _: &[u8]) -> bool {
        true
    }
}

fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A token as an identity provider issues one for an API: a header naming its key, the
/// usual claims and some of its own, and an RSA-2048 signature's 256 bytes.
fn token() -> String {
    let header = r#"{"alg":"RS256","typ":"JWT","kid":"2026-11-rotation"}"#;
    let claims = format!(
        r#"{{"iss":"https://idp.example.com/","sub":"auth0|65f1c3a9d2e4b7a8c9d0e1f2","aud":["https://api.example.com/","https://idp.example.com/userinfo"],"iat":{},"nbf":{},"exp":{},"azp":"Xq7bLm2Pz9KdW4vT","scope":"openid profile email read:orders write:orders","email":"ann@example.com","email_verified":true}}"#,
        NOW - 60,
        NOW - 60,
        NOW + 3_540
    );
    format!("{}.{}.{}", b64(header), b64(claims), b64([0x5A; 256]))
}

/// The token's issuer, its key the second of three, for the API's audience.
fn issuer() -> Issuer {
    let rsa = |kid: &str| {
        format!(
            r#"{{"kty":"RSA","use":"sig","kid":"{kid}","n":"{}","e":"AQAB"}}"#,
            b64([0xC1; 256])
        )
    };
    let keys = KeySet::parse(&format!(
        r#"{{"keys":[{},{},{}]}}"#,
        rsa("2026-10-rotation"),
        rsa("2026-11-rotation"),
        rsa("2026-12-rotation")
    ))
    .expect("a key set");
    Issuer::new(
        0,
        "https://idp.example.com/".to_owned(),
        vec!["https://api.example.com/".to_owned()],
        Some(keys),
    )
}

// The token is read from its field, as a request's is, then checked; what it establishes
// is kept, as a request keeps it, and, for a rule whose limits read a claim, that claim too.
#[library_benchmark]
#[bench::idp_token(warmed((format!("Bearer {}", token()), issuer(), Vec::new())))]
#[bench::idp_token_one_claim(warmed((format!("Bearer {}", token()), issuer(), vec!["email".into()])))]
fn checked((field, issuer, wanted): (String, Issuer, Vec<Box<str>>)) -> Result<Verified, Refusal> {
    let token = bearer(std::iter::once(black_box(field.as_bytes())))?;
    black_box(check(token, [&issuer], &Unchecked, black_box(NOW), &wanted))
}

library_benchmark_group!(name = jwt; benchmarks = checked);

main!(library_benchmark_groups = jwt);
