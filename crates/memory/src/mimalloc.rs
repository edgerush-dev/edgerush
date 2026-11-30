//! As mimalloc 3.3 allocates for Rust, on a 64-bit target: the allocator of both binaries,
//! the data plane's and the rate-limiting service's (02 §), as the `mimalloc` crate builds it
//! and asks it for every block, by its size and its alignment (`mi_malloc_aligned`).
//!
//! mimalloc keeps blocks of a few sizes, its classes: 8 bytes, then steps of 16 to 64, then
//! four to each doubling up to 512 KiB, each at most 12.5% over the one below; past that,
//! 64 KiB slices to 2 MiB, and 256 KiB past (as measured to 6 MiB; past 6 MiB it takes more,
//! up to a sixteenth, which none of the store's blocks comes near). An aligned request takes
//! the class of its size when a block of that class is to hand and already aligned, or when
//! the class is a power of two of 4 KiB or less, which mimalloc places aligned; otherwise,
//! and for every request past 1 KiB, it takes one of the request and its alignment less one,
//! to align within: up to a class more. That second way is what is counted
//! ([`allocation`]), never under what a block takes.

use crate::{ENTRIES_PER_NODE, ascending_nodes, internal, larger, leaf, node_align};

/// The largest of mimalloc's classes; past it, slices.
const LARGEST_CLASS: usize = 512 << 10;

/// Up to this, past [`LARGEST_CLASS`], a block is a whole number of 64 KiB slices.
const SLICES_TO: usize = 2 << 20;

/// The largest power-of-two class mimalloc places aligned, on its own.
const ALIGNED_TO: usize = 4 << 10;

/// The class a block of `size` bytes is taken from, or past them, what it is rounded to.
const fn class(size: usize) -> usize {
    let words = size.div_ceil(8);
    if words <= 8 {
        return if words <= 1 {
            8
        } else {
            words.div_ceil(2) * 16
        };
    }
    if size <= LARGEST_CLASS {
        // Four classes to each doubling, by the three highest bits of the words less one.
        let below = words - 1;
        let top = usize::BITS - 1 - below.leading_zeros();
        let step = 1 << (top - 2);
        return ((below >> (top - 2)) + 1) * step * 8;
    }
    if size <= SLICES_TO {
        size.next_multiple_of(64 << 10)
    } else {
        size.next_multiple_of(256 << 10)
    }
}

/// What mimalloc takes for `bytes` aligned to `align` (a power of two, 16 at most here, as
/// Rust's types' are): the class of the request, or of the request (at least 16) and the
/// alignment less one, whichever mimalloc can be sure of. Nothing for nothing: Rust
/// allocates nothing for a size of 0.
#[must_use]
pub const fn allocation(bytes: usize, align: usize) -> u64 {
    if bytes == 0 {
        return 0;
    }
    let own = class(bytes);
    let block = if align <= bytes && own.is_power_of_two() && own <= ALIGNED_TO {
        own
    } else {
        class(larger(bytes, 16).saturating_add(align - 1))
    };
    // Widening: a `usize` fits in a `u64` on every target EdgeRush builds for.
    block as u64
}

/// What a `Vec<T>` with room for `capacity` takes beside itself: one block.
#[must_use]
pub const fn vec<T>(capacity: usize) -> u64 {
    allocation(capacity.saturating_mul(size_of::<T>()), align_of::<T>())
}

/// What an `Arc<T>` takes beside itself: one block, its two counts and `T`.
#[must_use]
pub const fn arc<T>() -> u64 {
    allocation(
        2 * size_of::<usize>() + size_of::<T>(),
        larger(align_of::<usize>(), align_of::<T>()),
    )
}

/// What a hashbrown table whose `allocation_size()` is `bytes` takes: one block, aligned to
/// the larger of its entries' alignment and its control bytes' group, 16 at most for the
/// tables counted here (a group is 16 bytes on x86-64 and 8 elsewhere: counted as 16, which
/// is never under).
#[must_use]
pub const fn table(bytes: usize) -> u64 {
    allocation(bytes, 16)
}

/// What an entry of a `BTreeMap<K, V>` (or a `BTreeSet<K>`, `V` being `()`) takes: its share
/// of the nodes, keys coming in no order.
#[must_use]
pub const fn btree_entry<K, V>() -> u64 {
    allocation(leaf::<K, V>(), node_align::<K, V>()) / ENTRIES_PER_NODE
}

/// What a whole `BTreeMap<K, V>` of `len` entries takes, its keys coming in rising order, as
/// a rolling window's slots do (exact for a tree so made, its nodes six entries full).
#[must_use]
pub const fn btree_ascending<K, V>(len: usize) -> u64 {
    let (leaves, internals) = ascending_nodes(len);
    let align = node_align::<K, V>();
    leaves.saturating_mul(allocation(leaf::<K, V>(), align))
        + internals.saturating_mul(allocation(internal::<K, V>(), align))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Value112;

    /// What mimalloc 3.3.2, built by the `mimalloc` crate 0.1.52, gave each request past
    /// 1 KiB (its `mi_usable_size`), by alignment: each size from which it gave more, and
    /// what it gave, to 4 MiB; the same on Linux and on Windows. Past 1 KiB a request never
    /// finds a block to hand, so this is what it always takes.
    const MEASURED: [(usize, &[(usize, u64)]); 2] = [
        (
            8,
            &[
                (1_025, 1_280),
                (1_274, 1_536),
                (1_530, 1_792),
                (1_786, 2_048),
                (2_049, 2_560),
                (2_554, 3_072),
                (3_066, 3_584),
                (3_578, 4_096),
                (4_097, 5_120),
                (5_114, 6_144),
                (6_138, 7_168),
                (7_162, 8_192),
                (8_186, 10_240),
                (10_234, 12_288),
                (12_282, 14_336),
                (14_330, 16_384),
                (16_378, 20_480),
                (20_474, 24_576),
                (24_570, 28_672),
                (28_666, 32_768),
                (32_762, 40_960),
                (40_954, 49_152),
                (49_146, 57_344),
                (57_338, 65_536),
                (65_530, 81_920),
                (81_914, 98_304),
                (98_298, 114_688),
                (114_682, 131_072),
                (131_066, 163_840),
                (163_834, 196_608),
                (196_602, 229_376),
                (229_370, 262_144),
                (262_138, 327_680),
                (327_674, 393_216),
                (393_210, 458_752),
                (458_746, 524_288),
                (524_282, 589_824),
                (589_818, 655_360),
                (655_354, 720_896),
                (720_890, 786_432),
                (786_426, 851_968),
                (851_962, 917_504),
                (917_498, 983_040),
                (983_034, 1_048_576),
                (1_048_570, 1_114_112),
                (1_114_106, 1_179_648),
                (1_179_642, 1_245_184),
                (1_245_178, 1_310_720),
                (1_310_714, 1_376_256),
                (1_376_250, 1_441_792),
                (1_441_786, 1_507_328),
                (1_507_322, 1_572_864),
                (1_572_858, 1_638_400),
                (1_638_394, 1_703_936),
                (1_703_930, 1_769_472),
                (1_769_466, 1_835_008),
                (1_835_002, 1_900_544),
                (1_900_538, 1_966_080),
                (1_966_074, 2_031_616),
                (2_031_610, 2_097_152),
                (2_097_146, 2_359_296),
                (2_359_290, 2_621_440),
                (2_621_434, 2_883_584),
                (2_883_578, 3_145_728),
                (3_145_722, 3_407_872),
                (3_407_866, 3_670_016),
                (3_670_010, 3_932_160),
                (3_932_154, 4_194_304),
                (4_194_298, 4_456_448),
            ],
        ),
        (
            16,
            &[
                (1_025, 1_280),
                (1_266, 1_536),
                (1_522, 1_792),
                (1_778, 2_048),
                (2_049, 2_560),
                (2_546, 3_072),
                (3_058, 3_584),
                (3_570, 4_096),
                (4_097, 5_120),
                (5_106, 6_144),
                (6_130, 7_168),
                (7_154, 8_192),
                (8_178, 10_240),
                (10_226, 12_288),
                (12_274, 14_336),
                (14_322, 16_384),
                (16_370, 20_480),
                (20_466, 24_576),
                (24_562, 28_672),
                (28_658, 32_768),
                (32_754, 40_960),
                (40_946, 49_152),
                (49_138, 57_344),
                (57_330, 65_536),
                (65_522, 81_920),
                (81_906, 98_304),
                (98_290, 114_688),
                (114_674, 131_072),
                (131_058, 163_840),
                (163_826, 196_608),
                (196_594, 229_376),
                (229_362, 262_144),
                (262_130, 327_680),
                (327_666, 393_216),
                (393_202, 458_752),
                (458_738, 524_288),
                (524_274, 589_824),
                (589_810, 655_360),
                (655_346, 720_896),
                (720_882, 786_432),
                (786_418, 851_968),
                (851_954, 917_504),
                (917_490, 983_040),
                (983_026, 1_048_576),
                (1_048_562, 1_114_112),
                (1_114_098, 1_179_648),
                (1_179_634, 1_245_184),
                (1_245_170, 1_310_720),
                (1_310_706, 1_376_256),
                (1_376_242, 1_441_792),
                (1_441_778, 1_507_328),
                (1_507_314, 1_572_864),
                (1_572_850, 1_638_400),
                (1_638_386, 1_703_936),
                (1_703_922, 1_769_472),
                (1_769_458, 1_835_008),
                (1_834_994, 1_900_544),
                (1_900_530, 1_966_080),
                (1_966_066, 2_031_616),
                (2_031_602, 2_097_152),
                (2_097_138, 2_359_296),
                (2_359_282, 2_621_440),
                (2_621_426, 2_883_584),
                (2_883_570, 3_145_728),
                (3_145_714, 3_407_872),
                (3_407_858, 3_670_016),
                (3_670_002, 3_932_160),
                (3_932_146, 4_194_304),
                (4_194_290, 4_456_448),
            ],
        ),
    ];

    /// The same, to 1 KiB, where a request may find a block to hand, and take less than
    /// counted: what one probe happened to get, each size from which it got more (on
    /// Windows; another on Linux got the larger class a few bytes sooner or later).
    const MEASURED_SMALL: [(usize, &[(usize, u64)]); 2] = [
        (
            8,
            &[
                (1, 32),
                (8, 8),
                (9, 16),
                (17, 32),
                (33, 48),
                (49, 64),
                (65, 80),
                (81, 96),
                (97, 112),
                (113, 128),
                (129, 160),
                (154, 192),
                (193, 224),
                (225, 256),
                (257, 320),
                (317, 384),
                (385, 448),
                (448, 512),
                (513, 640),
                (639, 768),
                (764, 896),
                (892, 1_024),
            ],
        ),
        (
            16,
            &[
                (1, 32),
                (16, 16),
                (17, 32),
                (33, 48),
                (49, 64),
                (65, 80),
                (81, 96),
                (97, 112),
                (113, 128),
                (129, 160),
                (154, 192),
                (193, 224),
                (211, 256),
                (257, 320),
                (317, 384),
                (377, 448),
                (440, 512),
                (513, 640),
                (627, 768),
                (757, 896),
                (885, 1_024),
            ],
        ),
    ];

    /// Past 1 KiB, what is counted is what mimalloc took, at each size it changes and the
    /// size before.
    #[test]
    fn past_a_kib_a_block_is_counted_as_mimalloc_took_it() {
        for (align, measured) in MEASURED {
            let mut before = 1_024;
            for &(from, took) in measured {
                assert_eq!(
                    allocation(from, align),
                    took,
                    "{from} bytes aligned to {align}"
                );
                if from - 1 > before {
                    assert!(
                        allocation(from - 1, align) < took,
                        "{} bytes aligned to {align}",
                        from - 1
                    );
                }
                before = from;
            }
            assert_eq!(allocation((4 << 20) + 1, align), 4_456_448);
            assert_eq!(allocation(6 << 20, align), 6_553_600);
        }
    }

    /// To 1 KiB, never under what mimalloc took, at any size.
    #[test]
    fn to_a_kib_a_block_is_never_counted_under_what_mimalloc_took() {
        for (align, measured) in MEASURED_SMALL {
            for (index, &(from, took)) in measured.iter().enumerate() {
                let to = measured.get(index + 1).map_or(1_024, |&(next, _)| next - 1);
                for bytes in from..=to {
                    assert!(
                        allocation(bytes, align) >= took,
                        "{bytes} bytes aligned to {align}"
                    );
                }
            }
        }
    }

    /// A request takes its own class where mimalloc places it aligned, and up to a class more
    /// where it may have to align within: so 80 bytes aligned to 8, mimalloc's class of 80,
    /// is counted at 96.
    #[test]
    fn a_request_takes_its_class_or_up_to_one_more() {
        assert_eq!(allocation(0, 8), 0);
        assert_eq!(allocation(1, 8), 32, "16 at least, and 7 to align within");
        assert_eq!(allocation(8, 8), 8);
        assert_eq!(allocation(16, 16), 16);
        assert_eq!(allocation(24, 8), 32, "a power of two, placed aligned");
        assert_eq!(allocation(40, 8), 48);
        assert_eq!(allocation(80, 8), 96, "80 and 7");
        assert_eq!(allocation(256, 16), 256, "a power of two, placed aligned");
        assert_eq!(allocation(8_192, 8), 10_240, "a power of two past 4 KiB");
    }

    #[test]
    fn containers_take_their_blocks() {
        assert_eq!(vec::<u64>(0), 0);
        assert_eq!(vec::<(u64, [u64; 3])>(1), 32, "a power of two");
        assert_eq!(vec::<(u64, [u64; 2])>(1), 32, "24, a class of 32");
        assert_eq!(vec::<(u64, [u64; 4])>(1), 48, "40 and 7");
        assert_eq!(vec::<(u64, [u64; 3])>(2), 64);
        assert_eq!(arc::<[u64; 6]>(), 64);
    }

    /// std's nodes as mimalloc allocates them: a leaf of 11 keys of 16 bytes and values of
    /// 112, 1,424 bytes, takes 1,536; a schedule's leaf of 368, 384; one of `u64` keys and
    /// values of two, 280, takes 320, its internal node of 376, 384.
    #[test]
    fn nodes_take_what_mimalloc_allocates() {
        assert_eq!(allocation(leaf::<u128, Value112>(), 16), 1_536);
        assert_eq!(allocation(leaf::<(u64, u128), ()>(), 16), 384);
        assert_eq!(allocation(leaf::<u64, (u64, u64)>(), 8), 320);
        assert_eq!(allocation(internal::<u64, (u64, u64)>(), 8), 384);
        assert_eq!(btree_entry::<u128, Value112>(), 1_536 / 7);
        assert_eq!(btree_entry::<(u64, u128), ()>(), 384 / 7);
        assert_eq!(btree_ascending::<u64, (u64, u64)>(0), 0);
        assert_eq!(btree_ascending::<u64, (u64, u64)>(11), 320);
        assert_eq!(btree_ascending::<u64, (u64, u64)>(12), 2 * 320 + 384);
        assert_eq!(btree_ascending::<u64, (u64, u64)>(90), 13 * 320 + 3 * 384);
    }

    /// A table is counted at the larger of the alignments a group may have, so never under
    /// what it takes at the smaller.
    #[test]
    fn a_table_is_counted_at_its_group_s_largest_alignment() {
        for bytes in (1..64 << 10).step_by(7) {
            assert_eq!(table(bytes), allocation(bytes, 16), "{bytes}");
            assert!(table(bytes) >= allocation(bytes, 8), "{bytes}");
        }
    }
}
