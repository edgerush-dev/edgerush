//! Fuzzes reading a set of API keys: whatever a config file names, reading it never fails;
//! a set taken holds at most 1,024 keys, every line that is a key is found under its own
//! caller's name, of a name's characters, and nothing else is found; a set refused says
//! which line, and never a digest.
//!
//! Input: the set, as its file holds it.

#![no_main]

use edgerush_config::{CompiledApiKeys, MOST_API_KEYS};
use libfuzzer_sys::fuzz_target;

/// The 32 bytes `hex` writes, in either case, if it is 64 hex digits.
fn digest_of(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut digest = [0; 32];
    for (at, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(at * 2..at * 2 + 2)?, 16).ok()?;
    }
    Some(digest)
}

fuzz_target!(|text: &str| {
    let keys = match CompiledApiKeys::parse(text) {
        Ok(keys) => keys,
        Err(refused) => {
            let said = refused.to_string();
            for line in text.lines() {
                if let Some((_, hex)) = line.split_once(':')
                    && digest_of(hex.trim_end_matches('\r')).is_some()
                {
                    assert!(!said.contains(hex.trim_end_matches('\r')), "a digest said");
                }
            }
            return;
        }
    };
    assert!(keys.len() <= MOST_API_KEYS);
    let mut written = 0;
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, hex) = line.split_once(':').expect("a set taken is all keys");
        let digest = digest_of(hex).expect("a set taken is all digests");
        let at = keys.find(&digest).expect("each key found");
        assert_eq!(keys.name(at), Some(name), "found under its own caller");
        assert!(
            name.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        );
        written += 1;
    }
    // The same key on two lines of one caller is one key.
    assert!(keys.len() <= written);
});
