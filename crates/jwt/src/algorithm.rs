//! The signature algorithms a token may be signed with.

/// A signature algorithm a token may be signed with (RFC 7518 §3, RFC 8037 §3.1): key
/// pairs alone, so that nothing a data plane holds can sign. Never `none`, and never a
/// shared secret (`HS256` and the rest), which would make the key that checks a token the
/// key that makes one, and would let a token signed with a public key as its secret pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    Rs256,
    /// RSASSA-PKCS1-v1_5 with SHA-384.
    Rs384,
    /// RSASSA-PKCS1-v1_5 with SHA-512.
    Rs512,
    /// RSASSA-PSS with SHA-256, MGF1 with SHA-256, and a salt as long as the hash.
    Ps256,
    /// RSASSA-PSS with SHA-384, MGF1 with SHA-384, and a salt as long as the hash.
    Ps384,
    /// RSASSA-PSS with SHA-512, MGF1 with SHA-512, and a salt as long as the hash.
    Ps512,
    /// ECDSA on P-256 with SHA-256.
    Es256,
    /// ECDSA on P-384 with SHA-384.
    Es384,
    /// EdDSA; of its curves, Ed25519 alone.
    EdDsa,
}

/// The hash an algorithm signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Digest {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

/// The kind of key an algorithm takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    /// RSA, of either padding.
    Rsa,
    /// An elliptic curve's, P-256.
    P256,
    /// An elliptic curve's, P-384.
    P384,
    /// Ed25519.
    Ed25519,
}

impl Algorithm {
    /// Every algorithm taken.
    pub const ALL: [Self; 9] = [
        Self::Rs256,
        Self::Rs384,
        Self::Rs512,
        Self::Ps256,
        Self::Ps384,
        Self::Ps512,
        Self::Es256,
        Self::Es384,
        Self::EdDsa,
    ];

    /// The algorithm a header's or a key's `alg` names, if it is one taken. Names are
    /// matched exactly: they are case-sensitive (RFC 7515 §4.1.1).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|algorithm| algorithm.name() == name)
    }

    /// Its name, as `alg` says it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::EdDsa => "EdDSA",
        }
    }

    /// The hash it signs, if it signs one: EdDSA signs the message itself.
    #[must_use]
    pub fn digest(self) -> Option<Digest> {
        match self {
            Self::Rs256 | Self::Ps256 | Self::Es256 => Some(Digest::Sha256),
            Self::Rs384 | Self::Ps384 | Self::Es384 => Some(Digest::Sha384),
            Self::Rs512 | Self::Ps512 => Some(Digest::Sha512),
            Self::EdDsa => None,
        }
    }

    /// Whether it is RSASSA-PSS, rather than PKCS #1 v1.5's padding, for an RSA key.
    #[must_use]
    pub fn is_pss(self) -> bool {
        matches!(self, Self::Ps256 | Self::Ps384 | Self::Ps512)
    }

    /// The kind of key it takes.
    #[must_use]
    pub fn family(self) -> Family {
        match self {
            Self::Rs256 | Self::Rs384 | Self::Rs512 | Self::Ps256 | Self::Ps384 | Self::Ps512 => {
                Family::Rsa
            }
            Self::Es256 => Family::P256,
            Self::Es384 => Family::P384,
            Self::EdDsa => Family::Ed25519,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each name reads back as its algorithm; `none`, shared secrets, P-521 and another
    /// case of a name taken are none of them.
    #[test]
    fn names_are_read_exactly() {
        for algorithm in Algorithm::ALL {
            assert_eq!(Algorithm::from_name(algorithm.name()), Some(algorithm));
        }
        for refused in [
            "none", "None", "HS256", "HS384", "HS512", "ES512", "rs256", "eddsa", "",
        ] {
            assert_eq!(Algorithm::from_name(refused), None, "{refused}");
        }
    }

    /// RSA's six share a family and differ in hash and padding; each curve has its own.
    #[test]
    fn each_algorithm_has_its_family_and_hash() {
        assert_eq!(Algorithm::Ps384.family(), Family::Rsa);
        assert_eq!(Algorithm::Ps384.digest(), Some(Digest::Sha384));
        assert!(Algorithm::Ps384.is_pss());
        assert!(!Algorithm::Rs384.is_pss());
        assert_eq!(Algorithm::Es256.family(), Family::P256);
        assert_eq!(Algorithm::Es384.family(), Family::P384);
        assert_eq!(Algorithm::EdDsa.family(), Family::Ed25519);
        assert_eq!(Algorithm::EdDsa.digest(), None);
    }
}
