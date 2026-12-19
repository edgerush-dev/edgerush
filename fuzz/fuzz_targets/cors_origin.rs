//! Fuzzes how a request's `Origin` is read against the origins a rule's CORS lists, held to
//! its description: every way the listed origin may be written is written out and compared
//! as text, where the real one reads the request's into scheme, host and port.
//!
//! Input: the origin a rule lists on the first line, the request's `Origin` after it.

#![no_main]

use edgerush_filters::cors::{AllowedOrigin, Cors, reference};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let (listed, origin) = match input.iter().position(|&byte| byte == b'\n') {
        Some(at) => (&input[..at], &input[at + 1..]),
        None => (input, &[][..]),
    };
    let Ok(listed) = std::str::from_utf8(listed) else {
        return;
    };
    // An origin a rule may not list is refused whole, and reads nothing.
    let Ok(cors) = Cors::new([listed], [], [], [], true, 5) else {
        return;
    };
    let allowed = cors.origin(origin);
    if listed == "*" {
        assert_eq!(allowed, Some(AllowedOrigin::Same), "{origin:?} under `*`");
        return;
    }
    assert_eq!(
        allowed.is_some(),
        reference::allows(listed, origin),
        "{origin:?} asked of {listed}"
    );
    // What is allowed is an origin as a browser writes one, and is answered with itself.
    if let Some(answer) = allowed {
        assert_eq!(answer, AllowedOrigin::Same);
        assert!(origin.iter().all(u8::is_ascii_graphic), "{origin:?}");
    }
});
