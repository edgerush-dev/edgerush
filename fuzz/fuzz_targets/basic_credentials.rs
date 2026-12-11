//! Fuzzes reading basic credentials from `Authorization`: whatever a client sends, the check
//! never fails, and passes only the one field that is `Basic` and the base64 of `ann`'s
//! name and password, the scheme in any case; and that field always passes.
//!
//! Input: one field value per line.

#![no_main]

use base64::Engine;
use edgerush_config::CompiledUsers;
use edgerush_proxy::basic::check;
use libfuzzer_sys::fuzz_target;

/// `ann`, whose password is `Hello world!`, at the fewest rounds, so that many tries go by.
const USERS: &str = "ann:$5$rounds=1000$saltstring$z/y8l95GSjij6uHx2xAJer7YCODLtrhIxItWC13D4g5\n";

fuzz_target!(|input: &[u8]| {
    let users = CompiledUsers::parse(USERS).unwrap_or_else(|error| panic!("{error}"));
    let values: Vec<&[u8]> = input.split(|&byte| byte == b'\n').collect();
    let passed = check(values.iter().copied(), &users);
    // What a client means by the one field: its scheme, then its credentials decoded.
    let meant = match values.as_slice() {
        [value] => {
            let value = value.trim_ascii();
            let space = value
                .iter()
                .position(|byte| *byte == b' ')
                .unwrap_or(value.len());
            let (scheme, rest) = value.split_at(space);
            scheme
                .eq_ignore_ascii_case(b"Basic")
                .then(|| {
                    base64::engine::general_purpose::STANDARD
                        .decode(rest.trim_ascii_start())
                        .ok()
                })
                .flatten()
        }
        _ => None,
    };
    let right = meant.as_deref() == Some(b"ann:Hello world!".as_slice());
    assert_eq!(passed.is_ok(), right, "{input:?}: {passed:?}");
    if let Ok(caller) = passed {
        assert_eq!(users.name(caller), Some("ann"));
    }
});
