//! Protobuf's variable-length integers: seven bits a byte, the lowest first, each byte but
//! the last marked as having another after it.

/// Appends `value`.
pub(crate) fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(low(value) | 0x80);
        value >>= 7;
    }
    out.push(low(value));
}

/// The lowest seven bits of `value`.
fn low(value: u64) -> u8 {
    value.to_le_bytes()[0] & 0x7f
}

/// How many bytes `value` takes: one for every seven bits it has, and one for 0.
pub(crate) const fn length_of(value: usize) -> usize {
    let bits = usize::BITS - (value | 1).leading_zeros();
    bits.div_ceil(7) as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn a_length_takes_as_many_bytes_as_are_written_for_it() {
        for value in [0, 1, 127, 128, 16_383, 16_384, 2_097_151, 2_097_152] {
            let mut out = Vec::new();
            put_varint(&mut out, value as u64);
            assert_eq!(out.len(), length_of(value), "{value}");
        }
    }

    proptest! {
        #[test]
        fn it_is_written_as_prost_writes_it(value: u64) {
            let mut out = Vec::new();
            put_varint(&mut out, value);
            let mut theirs = Vec::new();
            prost::encoding::encode_varint(value, &mut theirs);
            prop_assert_eq!(out, theirs);
        }
    }
}
