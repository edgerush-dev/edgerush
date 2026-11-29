//! As glibc allocates, on a 64-bit target: the system's allocator, which the data plane and
//! every other process but the rate-limiting service's pods run on.

use crate::{ENTRIES_PER_NODE, ascending_nodes, internal, leaf};

/// What glibc's `malloc` takes for `bytes`: the request and an 8-byte header, rounded up to
/// 16, at least 32. Nothing for nothing: Rust allocates nothing for a size of 0. A block
/// past glibc's mmap threshold (128 KiB at first) is rounded to pages instead, a difference
/// too small against such a block to count. Its alignment, 16 at most here, is what glibc
/// gives every block anyway.
#[must_use]
pub const fn allocation(bytes: usize) -> u64 {
    if bytes == 0 {
        return 0;
    }
    let chunk = bytes.saturating_add(8 + 15) & !15;
    // Widening: a `usize` fits in a `u64` on every target EdgeRush builds for.
    (if chunk < 32 { 32 } else { chunk }) as u64
}

/// What a `Vec<T>` with room for `capacity` takes beside itself: one block.
#[must_use]
pub const fn vec<T>(capacity: usize) -> u64 {
    allocation(capacity.saturating_mul(size_of::<T>()))
}

/// What an `Arc<T>` takes beside itself: one block, its two counts and `T`.
#[must_use]
pub const fn arc<T>() -> u64 {
    allocation(2 * size_of::<usize>() + size_of::<T>())
}

/// What an entry of a `BTreeMap<K, V>` (or a `BTreeSet<K>`, `V` being `()`) takes: its share
/// of the nodes, keys coming in no order.
#[must_use]
pub const fn btree_entry<K, V>() -> u64 {
    allocation(leaf::<K, V>()) / ENTRIES_PER_NODE
}

/// What a whole `BTreeMap<K, V>` of `len` entries takes, its keys coming in rising order, as
/// a rolling window's slots do (exact for a tree so made, its nodes six entries full).
#[must_use]
pub const fn btree_ascending<K, V>(len: usize) -> u64 {
    let (leaves, internals) = ascending_nodes(len);
    leaves.saturating_mul(allocation(leaf::<K, V>()))
        + internals.saturating_mul(allocation(internal::<K, V>()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Value112;

    #[test]
    fn an_allocation_is_its_request_and_header_rounded_to_16_at_least_32() {
        assert_eq!(allocation(0), 0);
        assert_eq!(allocation(1), 32);
        assert_eq!(allocation(24), 32);
        assert_eq!(allocation(25), 48);
        assert_eq!(allocation(40), 48);
        assert_eq!(allocation(41), 64);
        assert_eq!(allocation(1_424), 1_440);
    }

    #[test]
    fn containers_take_their_blocks() {
        assert_eq!(vec::<u64>(0), 0);
        assert_eq!(vec::<(u64, [u64; 3])>(1), 48);
        assert_eq!(vec::<(u64, [u64; 3])>(2), 80);
        assert_eq!(arc::<[u64; 6]>(), 64 + 16);
    }

    /// std's nodes as glibc allocates them, read from a counting allocator: a leaf of 11 keys
    /// of 16 bytes and values of 112, 1,424 bytes, 1,440 allocated; one of `u64` keys and
    /// values of two, 280 and 288; its internal node 384.
    #[test]
    fn nodes_take_what_glibc_allocates() {
        assert_eq!(allocation(leaf::<u128, Value112>()), 1_440);
        assert_eq!(allocation(leaf::<u64, (u64, u64)>()), 288);
        assert_eq!(allocation(internal::<u64, (u64, u64)>()), 384);
        assert_eq!(btree_entry::<u128, Value112>(), 1_440 / 7);
        assert_eq!(btree_entry::<(u64, u128), ()>(), 384 / 7);
    }

    /// Against what a counting allocator found std's B-tree take, keys inserted rising.
    #[test]
    fn a_tree_made_in_order_takes_what_std_allocates() {
        let measured = [
            (1, 288),
            (11, 288),
            (12, 960),
            (18, 960),
            (19, 1_248),
            (30, 1_536),
            (60, 2_688),
            (78, 3_552),
            (84, 3_840),
            (90, 4_896),
            (100, 5_184),
            (200, 9_984),
            (500, 24_672),
            (1_000, 50_400),
        ];
        assert_eq!(btree_ascending::<u64, (u64, u64)>(0), 0);
        for (len, bytes) in measured {
            assert_eq!(
                btree_ascending::<u64, (u64, u64)>(len),
                bytes,
                "{len} entries"
            );
        }
    }
}
