//! The binary's allocator: mimalloc, not the system's (#618).

use std::process::Command;

/// The binary runs on mimalloc: asked to say so (`MIMALLOC_VERBOSE`), it says so as it
/// starts, even when it stops at once for want of a config file.
#[test]
fn the_binary_runs_on_mimalloc() {
    let output = Command::new(env!("CARGO_BIN_EXE_edgerush-ratelimit-service"))
        .env("MIMALLOC_VERBOSE", "1")
        .output()
        .expect("the binary runs");
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{said}");
    assert!(said.contains("mimalloc: process init"), "{said}");
}
