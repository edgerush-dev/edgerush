//! Tokens signed on the spot, for the tests of what checks them: an issuer's key pair, its
//! key set as it would publish it, and tokens it signs.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use boring::pkey::{Id, PKey, Private};
use boring::sign::Signer;

/// An issuer's Ed25519 key pair, the quickest of the algorithms to make and to sign with.
pub(crate) struct Issuing {
    key: PKey<Private>,
    kid: String,
}

impl Issuing {
    /// A key pair made now, published under `kid`.
    pub(crate) fn new(kid: &str) -> Self {
        Self {
            key: PKey::generate(Id::ED25519).unwrap(),
            kid: kid.to_owned(),
        }
    }

    /// Its key set, as the issuer publishes it.
    pub(crate) fn jwks(&self) -> String {
        let mut public = [0; 32];
        self.key.raw_public_key(&mut public).unwrap();
        format!(
            r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"{}","x":"{}"}}]}}"#,
            self.kid,
            URL_SAFE_NO_PAD.encode(public)
        )
    }

    /// A token of `claims`, JSON, signed under its kid.
    pub(crate) fn token(&self, claims: &str) -> String {
        let header = format!(r#"{{"alg":"EdDSA","kid":"{}"}}"#, self.kid);
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims)
        );
        let signature = Signer::new_without_digest(&self.key)
            .unwrap()
            .sign_oneshot_to_vec(signed.as_bytes())
            .unwrap();
        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature))
    }
}
