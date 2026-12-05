//! Instruction counts for checking a token's signature, once per request under a rule with
//! auth ([03 §5](../../../docs/03-data-plane.md)), for each algorithm taken: what a request's
//! check costs beside the rest of its decision, and what a flood of forged tokens costs each
//! (`edgerush-jwt`'s own benchmark counts the rest of the check). The keys are made at
//! setup, an RSA key of 2048 bits, the size most issuers sign with.
//!
//! Linux only (valgrind):
//! `cargo bench -p edgerush-proxy --features fuzzing --bench jwt`, see the repository
//! README.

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
use boring::bn::{BigNum, BigNumContext};
use boring::ec::{EcGroup, EcKey};
use boring::ecdsa::EcdsaSig;
use boring::hash::{MessageDigest, hash};
use boring::nid::Nid;
use boring::pkey::{Id, PKey};
use boring::rsa::{Padding, Rsa};
use boring::sign::{RsaPssSaltlen, Signer};
use edgerush_bench_support::warmed;
use edgerush_jwt::{Algorithm, Issuer, KeySet, Verify};
use edgerush_proxy::JwtKeys;
use iai_callgrind::{library_benchmark, library_benchmark_group, main};
use std::hint::black_box;

/// What a token of about 600 bytes signs: its header and claims as base64url.
const SIGNED: &[u8] = b"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IjIwMjYtMTEtcm90YXRpb24ifQ.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbS8iLCJzdWIiOiJhdXRoMHw2NWYxYzNhOWQyZTRiN2E4YzlkMGUxZjIiLCJhdWQiOlsiaHR0cHM6Ly9hcGkuZXhhbXBsZS5jb20vIiwiaHR0cHM6Ly9pZHAuZXhhbXBsZS5jb20vdXNlcmluZm8iXSwiaWF0IjoxNzk5OTk5OTQwLCJuYmYiOjE3OTk5OTk5NDAsImV4cCI6MTgwMDAwMzU0MCwiYXpwIjoiWHE3YkxtMlB6OUtkVzR2VCIsInNjb3BlIjoib3BlbmlkIHByb2ZpbGUgZW1haWwgcmVhZDpvcmRlcnMgd3JpdGU6b3JkZXJzIiwiZW1haWwiOiJhbm5AZXhhbXBsZS5jb20iLCJlbWFpbF92ZXJpZmllZCI6dHJ1ZX0";

fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn digest(algorithm: Algorithm) -> MessageDigest {
    match algorithm {
        Algorithm::Rs384 | Algorithm::Ps384 | Algorithm::Es384 => MessageDigest::sha384(),
        Algorithm::Rs512 | Algorithm::Ps512 => MessageDigest::sha512(),
        _ => MessageDigest::sha256(),
    }
}

/// A key made for `algorithm`, as its issuer publishes it, and its signature over `SIGNED`.
fn signed_by(algorithm: Algorithm) -> (String, Vec<u8>) {
    let md = digest(algorithm);
    match algorithm {
        Algorithm::Es256 | Algorithm::Es384 => {
            let (nid, crv, size) = if algorithm == Algorithm::Es256 {
                (Nid::X9_62_PRIME256V1, "P-256", 32)
            } else {
                (Nid::SECP384R1, "P-384", 48)
            };
            let group = EcGroup::from_curve_name(nid).expect("a curve");
            let key = EcKey::generate(&group).expect("a key");
            let (mut x, mut y) = (BigNum::new().expect("x"), BigNum::new().expect("y"));
            key.public_key()
                .affine_coordinates(
                    &group,
                    &mut x,
                    &mut y,
                    &mut BigNumContext::new().expect("a context"),
                )
                .expect("its point");
            let signature =
                EcdsaSig::sign(&hash(md, SIGNED).expect("a hash"), &key).expect("signed");
            let mut joined = signature.r().to_vec_padded(size).expect("r");
            joined.extend(signature.s().to_vec_padded(size).expect("s"));
            let jwk = format!(
                r#"{{"kty":"EC","crv":"{crv}","x":"{}","y":"{}"}}"#,
                b64(x.to_vec_padded(size).expect("x")),
                b64(y.to_vec_padded(size).expect("y"))
            );
            (jwk, joined)
        }
        Algorithm::EdDsa => {
            let key = PKey::generate(Id::ED25519).expect("a key");
            let mut public = [0; 32];
            key.raw_public_key(&mut public).expect("its public key");
            let signature = Signer::new_without_digest(&key)
                .expect("a signer")
                .sign_oneshot_to_vec(SIGNED)
                .expect("signed");
            let jwk = format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{}"}}"#, b64(public));
            (jwk, signature)
        }
        _ => {
            let rsa = Rsa::generate(2048).expect("a key");
            let jwk = format!(
                r#"{{"kty":"RSA","n":"{}","e":"{}"}}"#,
                b64(rsa.n().to_vec()),
                b64(rsa.e().to_vec())
            );
            let key = PKey::from_rsa(rsa).expect("a key");
            let mut signer = Signer::new(md, &key).expect("a signer");
            if matches!(
                algorithm,
                Algorithm::Ps256 | Algorithm::Ps384 | Algorithm::Ps512
            ) {
                signer.set_rsa_padding(Padding::PKCS1_PSS).expect("PSS");
                signer
                    .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                    .expect("its salt");
                signer.set_rsa_mgf1_md(md).expect("its MGF1");
            }
            (jwk, signer.sign_oneshot_to_vec(SIGNED).expect("signed"))
        }
    }
}

/// The keys of one issuer, whose one key signed `signature`.
fn setup(algorithm: Algorithm, forged: bool) -> (JwtKeys, Algorithm, Vec<u8>) {
    let (jwk, mut signature) = signed_by(algorithm);
    if forged {
        signature[0] ^= 1;
    }
    let set = KeySet::parse(&format!(r#"{{"keys":[{jwk}]}}"#)).expect("a key set");
    let issuer = Issuer::new(
        0,
        "https://idp.example.com/".to_owned(),
        Vec::new(),
        Some(set),
    );
    let (keys, _) = JwtKeys::of([&issuer]).expect("BoringSSL's keys");
    (keys, algorithm, signature)
}

#[library_benchmark]
#[bench::rs256(warmed(setup(Algorithm::Rs256, false)))]
#[bench::ps256(warmed(setup(Algorithm::Ps256, false)))]
#[bench::rs512(warmed(setup(Algorithm::Rs512, false)))]
#[bench::es256(warmed(setup(Algorithm::Es256, false)))]
#[bench::es384(warmed(setup(Algorithm::Es384, false)))]
#[bench::eddsa(warmed(setup(Algorithm::EdDsa, false)))]
#[bench::rs256_forged(warmed(setup(Algorithm::Rs256, true)))]
#[bench::es256_forged(warmed(setup(Algorithm::Es256, true)))]
fn signature((keys, algorithm, signature): (JwtKeys, Algorithm, Vec<u8>)) -> bool {
    black_box(keys.verify(0, 0, algorithm, black_box(SIGNED), black_box(&signature)))
}

library_benchmark_group!(name = jwt; benchmarks = signature);

main!(library_benchmark_groups = jwt);
