//! Fuzzes how a request's `Accept-Encoding` is read, held to its grammar as it is described:
//! in text, a weight as a number, where the real one reads bytes and thousandths.
//!
//! Input: the values of the request's fields, one a line.

#![no_main]

use edgerush_filters::compression::{Coding, reference};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let values: Vec<&[u8]> = input.split(|&byte| byte == b'\n').collect();
    assert_eq!(
        Coding::accepted(values.iter().copied()),
        reference::accepted(&values),
        "{:?}",
        String::from_utf8_lossy(input)
    );
});
