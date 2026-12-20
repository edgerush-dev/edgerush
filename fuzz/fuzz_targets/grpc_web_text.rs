//! Fuzzes how the grpc-web bridge reads a request body of the text form
//! ([03 §5](../../../docs/03-data-plane.md)): any bytes at all, as the body, cut into
//! pieces wherever the first byte says.
//!
//! Wherever the pieces cut it, the decoder must find what decoding each group of four
//! alone finds, and refuse exactly what that refuses.
//!
//! `cargo fuzz run grpc_web_text corpus/grpc_web_text seeds/grpc_web_text`.

#![no_main]

use edgerush_filters::grpc_web::{TextDecoder, reference};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&cuts, text)) = data.split_first() else {
        return;
    };
    // Cut into pieces of 1 to 16 bytes, their sizes taken from the first byte in turn, so
    // that one input reads the same body several ways.
    let mut decoder = TextDecoder::new();
    let mut decoded = Vec::new();
    let mut from = 0;
    let mut turn = 0_u32;
    let mut read = Ok(());
    while from < text.len() && read.is_ok() {
        let size = 1 + usize::from(cuts.rotate_left(turn) & 0x0f);
        turn += 1;
        let piece = &text[from..(from + size).min(text.len())];
        read = decoder.decode(piece, &mut decoded);
        from += piece.len();
    }
    let read = read.and_then(|()| decoder.finish());
    assert_eq!(read.ok().map(|()| decoded), reference::decode(text));
});
