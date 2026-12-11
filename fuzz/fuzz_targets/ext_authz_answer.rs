//! Fuzzes the reading of an external authorization service's gRPC answer
//! ([03 §5](../../../docs/03-data-plane.md)): any bytes, as the body of the call's answer,
//! are taken out as one message or refused without failing; and as its message, are read
//! without failing, to what the crate's reference reading of the decoded message says,
//! field by field, as Envoy reads one. No change an allow is read to make names one of the
//! gateway's own headers or a pseudo-header.
//!
//! `cargo fuzz run ext_authz_answer corpus/ext_authz_answer seeds/ext_authz_answer`.

#![no_main]

use edgerush_config::is_gateways_own;
use edgerush_ext_authz::wire::CheckResponse;
use edgerush_ext_authz::{Unreadable, Verdict, decoded, read, reference, unframed};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    // As the body of the call's answer: one whole message, uncompressed, or nothing.
    if let Ok(message) = unframed(bytes) {
        assert_eq!(bytes[0], 0, "a compressed message taken");
        let said = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        assert_eq!(message.len() + 5, bytes.len());
        assert_eq!(message.len(), said as usize);
    }
    // As its message.
    let verdict = read(bytes, is_gateways_own);
    match decoded::<CheckResponse>(bytes) {
        Err(_) => assert_eq!(verdict, Err(Unreadable::Message)),
        Ok(response) => assert_eq!(verdict, reference::read(&response, is_gateways_own)),
    }
    if let Ok(Verdict::Allowed(allow)) = &verdict {
        let names = allow
            .set
            .iter()
            .chain(&allow.appended)
            .map(|(name, _)| name);
        for name in names.chain(&allow.removed) {
            assert!(!is_gateways_own(name), "{name} changed");
            assert!(!name.as_str().starts_with(':'), "{name} changed");
        }
    }
});
