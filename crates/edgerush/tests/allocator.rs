//! The binary's allocator: mimalloc, not the system's (02 §).

use std::process::Command;

/// The binary runs on mimalloc, whatever its command: asked to say so (`MIMALLOC_VERBOSE`), it
/// says so as it starts.
#[test]
fn the_binary_runs_on_mimalloc() {
    let output = Command::new(env!("CARGO_BIN_EXE_edgerush"))
        .arg("--version")
        .env("MIMALLOC_VERBOSE", "1")
        .output()
        .expect("the binary runs");
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{said}");
    assert!(said.contains("mimalloc: process init"), "{said}");
}
