use super::*;
use proptest::prelude::*;
use std::collections::BTreeMap;

/// The digest of a key numbered `n`: any 32 bytes do, as the set never sees a key.
fn digest(n: u32) -> String {
    format!("{n:064x}")
}

/// The bytes [`digest`] writes.
fn bytes(n: u32) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[28..].copy_from_slice(&n.to_be_bytes());
    bytes
}

/// The name of the caller whose key is numbered `n`, if one's is.
fn caller(keys: &CompiledApiKeys, n: u32) -> Option<&str> {
    keys.find(&bytes(n)).and_then(|at| keys.name(at))
}

/// A set reads a key a line: a caller under several keys, as while a key is changed; `#`
/// lines, blank lines and CRLF skipped or taken as LF; a last line with no newline; a
/// digest in either case; the same line twice as one key.
#[test]
fn a_set_holds_each_key_under_its_callers_name() {
    let text = format!(
        "# the shop's callers\r\nacme:{}\r\n\r\n   \npartner-k3.v2:{}\nacme:{}\nacme:{}\nsearch_bot:{}",
        digest(1),
        digest(2),
        digest(3),
        digest(1),
        digest(0xab).to_uppercase(),
    );
    let keys = CompiledApiKeys::parse(&text).unwrap();
    assert_eq!(keys.len(), 4);
    assert_eq!(caller(&keys, 1), Some("acme"));
    assert_eq!(caller(&keys, 2), Some("partner-k3.v2"));
    assert_eq!(caller(&keys, 3), Some("acme"), "a second key of one caller");
    assert_eq!(caller(&keys, 0xab), Some("search_bot"));
    assert_eq!(caller(&keys, 4), None);
    assert!(!keys.is_empty());
    let empty = CompiledApiKeys::parse("# nobody yet\n").unwrap();
    assert!(empty.is_empty(), "a set of none refuses everyone");
}

/// A line that is no key, a name that cannot be a caller's, or a key under two names
/// refuses the set whole, saying the line and never the digest.
#[test]
fn a_set_with_a_line_it_cannot_take_is_refused_whole() {
    let good = format!("acme:{}\n", digest(1));
    for (line, why) in [
        (
            "acme".to_owned(),
            "line 2 is not `name:digest`, the digest a key's SHA-256 in hex",
        ),
        (
            format!("acme:{}", &digest(2)[1..]),
            "line 2 is not `name:digest`, the digest a key's SHA-256 in hex",
        ),
        (
            format!("acme:{}0", digest(2)),
            "line 2 is not `name:digest`, the digest a key's SHA-256 in hex",
        ),
        (
            format!("acme:{}g", &digest(2)[1..]),
            "line 2 is not `name:digest`, the digest a key's SHA-256 in hex",
        ),
        (
            format!("acme: {}", &digest(2)[1..]),
            "line 2 is not `name:digest`, the digest a key's SHA-256 in hex",
        ),
        (
            format!(":{}", digest(2)),
            "line 2: the name `` is not of letters, digits, `-`, `_` and `.`, at most 253",
        ),
        (
            format!("ac me:{}", digest(2)),
            "line 2: the name `ac me` is not of letters, digits, `-`, `_` and `.`, at most 253",
        ),
        (
            format!("acme/2:{}", digest(2)),
            "line 2: the name `acme/2` is not of letters, digits, `-`, `_` and `.`, at most 253",
        ),
        (
            format!("partner:{}", digest(1)),
            "line 2: its key is `acme`'s too, on line 1",
        ),
    ] {
        let text = format!("{good}{line}\n");
        let refused = CompiledApiKeys::parse(&text).unwrap_err();
        assert_eq!(refused.to_string(), why, "{line}");
        assert!(
            !refused.to_string().contains(&digest(1)[56..]),
            "a digest said"
        );
    }
    let long = "a".repeat(254);
    assert_eq!(
        CompiledApiKeys::parse(&format!("{long}:{}", digest(1))).unwrap_err(),
        ApiKeysError::Name {
            line: 1,
            name: long
        }
    );
    assert!(CompiledApiKeys::parse(&format!("{}:{}", "a".repeat(253), digest(1))).is_ok());
}

/// A set holds at most 1,024 keys, however many callers they are of.
#[test]
fn a_set_holds_at_most_1024_keys() {
    let set = |count: u32| -> String {
        (0..count)
            .map(|n| format!("caller-{}:{}\n", n % 7, digest(n)))
            .collect()
    };
    let most = u32::try_from(MOST_API_KEYS).unwrap();
    assert_eq!(
        CompiledApiKeys::parse(&set(most)).unwrap().len(),
        MOST_API_KEYS
    );
    assert_eq!(
        CompiledApiKeys::parse(&set(most + 1)).unwrap_err(),
        ApiKeysError::TooMany
    );
}

proptest! {
    /// Any callers' keys, written a line each in any order, with skipped lines between,
    /// read back as written.
    #[test]
    fn a_set_reads_back_what_is_written(
        keys in proptest::collection::btree_map(any::<u32>(), "[-._a-zA-Z0-9]{1,12}", 0..40),
        skipped in proptest::collection::vec(prop_oneof![Just(""), Just("# a note"), Just("  ")], 0..5),
        crlf in any::<bool>(),
    ) {
        let end = if crlf { "\r\n" } else { "\n" };
        let mut text = String::new();
        for (at, (n, name)) in keys.iter().enumerate() {
            if let Some(line) = skipped.get(at) {
                text.push_str(line);
                text.push_str(end);
            }
            text.push_str(&format!("{name}:{}{end}", digest(*n)));
        }
        let read = CompiledApiKeys::parse(&text).unwrap();
        prop_assert_eq!(read.len(), keys.len());
        let callers: BTreeMap<u32, String> = keys
            .keys()
            .map(|n| (*n, caller(&read, *n).unwrap().to_owned()))
            .collect();
        prop_assert_eq!(callers, keys);
    }
}
