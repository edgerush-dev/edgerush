//! A rule's API key, checked ([03 §5](../../../docs/03-data-plane.md)): the one field of
//! the header the rule names, the whole of its value the key, hashed once and looked up
//! among the digests of the rule's set. Nothing waits and nothing is kept but the
//! position of the caller it is of.

use edgerush_config::{Caller, CompiledApiKeys};

/// The longest key the check hashes: a set's keys are at most 256 characters, so a longer
/// one is refused unhashed (default 3 of #741).
pub(crate) const LONGEST_KEY: usize = 256;

/// Why a request's API key does not let it through its rule: each answered 401, and
/// counted by its reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ApiKeyRefusal {
    /// No field of the key's header, or one empty.
    #[error("no API key")]
    Missing,
    /// More than one field of the key's header, as one key cannot be told.
    #[error("more than one API key")]
    Repeated,
    /// A key longer than any a set holds, not hashed.
    #[error("an API key longer than any a set holds")]
    TooLong,
    /// A key no caller of the set holds.
    #[error("an API key no caller holds")]
    Unknown,
}

/// The caller in `keys` whose key `values`, the fields of the rule's key header, bring.
///
/// # Errors
///
/// No field, or an empty one; more than one field; a key longer than [`LONGEST_KEY`],
/// unhashed; a key no caller of `keys` holds.
pub(crate) fn check<'a>(
    mut values: impl Iterator<Item = &'a [u8]>,
    keys: &CompiledApiKeys,
) -> Result<Caller, ApiKeyRefusal> {
    let key = values.next().ok_or(ApiKeyRefusal::Missing)?.trim_ascii();
    if values.next().is_some() {
        return Err(ApiKeyRefusal::Repeated);
    }
    if key.is_empty() {
        return Err(ApiKeyRefusal::Missing);
    }
    if key.len() > LONGEST_KEY {
        return Err(ApiKeyRefusal::TooLong);
    }
    keys.find(&boring::sha::sha256(key))
        .ok_or(ApiKeyRefusal::Unknown)
}

/// A line of a set: `name`'s key `key`, by its digest, as `printf %s "$key" | sha256sum`
/// prints it.
#[cfg(test)]
pub(crate) fn line(name: &str, key: &str) -> String {
    let digest: String = boring::sha::sha256(key.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{name}:{digest}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> CompiledApiKeys {
        let set = [
            line("acme", "acme-key-0123456789"),
            line("acme", "acme-next-0123456789"),
            line("partner", "partner-key-0123456789"),
        ]
        .concat();
        CompiledApiKeys::parse(&set).unwrap()
    }

    fn caller(values: &[&str]) -> Result<String, ApiKeyRefusal> {
        let keys = keys();
        let at = check(values.iter().map(|value| value.as_bytes()), &keys)?;
        Ok(keys.name(at).unwrap().to_owned())
    }

    /// A key a caller holds lets its request through as that caller, by either of its
    /// keys, the field's spaces around it not part of it.
    #[test]
    fn a_key_a_caller_holds_passes_as_that_caller() {
        assert_eq!(caller(&["acme-key-0123456789"]).as_deref(), Ok("acme"));
        assert_eq!(caller(&["acme-next-0123456789"]).as_deref(), Ok("acme"));
        assert_eq!(
            caller(&[" partner-key-0123456789 "]).as_deref(),
            Ok("partner")
        );
    }

    /// No field, an empty one, two, one too long and one no caller holds are each refused
    /// for what they are.
    #[test]
    fn a_key_is_refused_for_what_is_wrong_with_it() {
        assert_eq!(caller(&[]), Err(ApiKeyRefusal::Missing));
        assert_eq!(caller(&["  "]), Err(ApiKeyRefusal::Missing));
        assert_eq!(
            caller(&["acme-key-0123456789", "acme-key-0123456789"]),
            Err(ApiKeyRefusal::Repeated)
        );
        let long = "k".repeat(LONGEST_KEY + 1);
        assert_eq!(caller(&[&long]), Err(ApiKeyRefusal::TooLong));
        assert_eq!(
            caller(&[&long[1..]]),
            Err(ApiKeyRefusal::Unknown),
            "hashed at the most"
        );
        assert_eq!(caller(&["acme-key-012345678"]), Err(ApiKeyRefusal::Unknown));
        assert_eq!(
            caller(&["ACME-KEY-0123456789"]),
            Err(ApiKeyRefusal::Unknown)
        );
    }
}
