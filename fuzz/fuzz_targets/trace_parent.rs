//! Fuzzes how a request's `traceparent` is read, held to the specification as it is
//! described: in text, split at its hyphens, where the real one reads bytes at their places.
//! What is read is then written, and must be read back the same.
//!
//! Input: the header's value.

#![no_main]

use edgerush_filters::trace_context::{parse, reference};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let read = parse(input);
    // A later version may go on with anything, which the reference, reading text, takes for
    // no `traceparent` where it is not UTF-8.
    if std::str::from_utf8(input).is_ok() {
        assert_eq!(
            read,
            reference::parse(input),
            "{:?}",
            String::from_utf8_lossy(input)
        );
    }
    if let Some(parent) = read {
        assert_eq!(parse(&parent.text()), Some(parent));
    }
});
