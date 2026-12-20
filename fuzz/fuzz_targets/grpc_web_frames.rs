//! Fuzzes how the grpc-web bridge writes an answer's body in the text form
//! ([03 §5](../../../docs/03-data-plane.md)): any bytes at all, as the body a backend
//! sent, cut into pieces wherever the first byte says.
//!
//! Wherever the pieces cut it, the encoder must write what writing each frame alone in
//! base64 writes, finding the frames as their prefixes say; hold no more than two bytes
//! after any piece; and what it writes must read back as the body.
//!
//! `cargo fuzz run grpc_web_frames corpus/grpc_web_frames seeds/grpc_web_frames`.

#![no_main]

use edgerush_filters::grpc_web::{TextEncoder, reference};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&cuts, body)) = data.split_first() else {
        return;
    };
    let mut encoder = TextEncoder::new();
    let mut text = Vec::new();
    let mut from = 0;
    let mut turn = 0_u32;
    while from < body.len() {
        let size = 1 + usize::from(cuts.rotate_left(turn) & 0x0f);
        turn += 1;
        let piece = &body[from..(from + size).min(body.len())];
        encoder.encode(piece, &mut text);
        from += piece.len();
        let written = reference::decode(&text)
            .expect("whole groups of four")
            .len();
        assert!(from - written <= 2, "{from} bytes in, {written} written");
    }
    encoder.finish(&mut text);
    assert_eq!(text, reference::encode(body));
    assert_eq!(reference::decode(&text).as_deref(), Some(body));
});
