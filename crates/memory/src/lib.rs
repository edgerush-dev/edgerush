//! What data takes in memory, worked out from its types' sizes rather than asked of the
//! allocator, as each of EdgeRush's two allocators allocates on a 64-bit target: Linux's C
//! library, glibc, for the data plane and every process but one ([`glibc`]), and mimalloc
//! for the rate-limiting service's pods ([`mimalloc`]); and as std's B-trees lay entries out.
//! For counts that follow the memory really taken, kept as the data changes — the
//! rate-limit keys' caps (06 §8) — where asking the allocator would need `unsafe`. Code
//! counts by the allocator of the process it runs in: the data plane's by glibc's, the
//! service store's by mimalloc's.
//!
//! A B-tree's entries share its nodes, and how full those are depends on the order entries
//! came in and went, so an entry's share is an average over the tree's life, not what any
//! one entry takes. A hash table is one block, counted whole as it grows: hashbrown's say
//! what they allocate, their `allocation_size()`, to be counted as the allocator allocates
//! it; not worked out from their capacity, which falls as keys removed leave tombstones
//! while the table stays as large.

pub mod glibc;
pub mod mimalloc;

/// The most entries a std B-tree node holds.
const NODE_ENTRIES: usize = 11;

/// Entries a B-tree node holds on average, with its share of the internal nodes above it,
/// keys coming in no order: 7.3 to 7.4 in a tree filled, 7.0 to 7.1 in one turning over
/// at a steady size, 6.8 with keys also moved, as a schedule's are, and 6.9 just after a
/// tenth was taken out (measured with glibc's sizes, two million entries). The middle, so
/// that a count is at most some 6% over or 3% under.
const ENTRIES_PER_NODE: u64 = 7;

/// The larger of two sizes.
const fn larger(a: usize, b: usize) -> usize {
    if a > b { a } else { b }
}

/// The alignment of a node of a `BTreeMap<K, V>`.
const fn node_align<K, V>() -> usize {
    larger(
        align_of::<usize>(),
        larger(align_of::<K>(), align_of::<V>()),
    )
}

/// The size of a leaf node of a `BTreeMap<K, V>`: its parent's pointer, its place among the
/// parent's children and its length, two `u16`s, and room for 11 keys and 11 values, padded
/// to its alignment (std's `LeafNode`, whose fields Rust lays out with padding only at the
/// end).
const fn leaf<K, V>() -> usize {
    let bytes = size_of::<usize>()
        + 2 * size_of::<u16>()
        + NODE_ENTRIES * size_of::<K>()
        + NODE_ENTRIES * size_of::<V>();
    bytes.next_multiple_of(node_align::<K, V>())
}

/// The size of an internal node: a leaf and its 12 children's pointers (std's
/// `InternalNode`, the leaf first).
const fn internal<K, V>() -> usize {
    (leaf::<K, V>() + (NODE_ENTRIES + 1) * size_of::<usize>())
        .next_multiple_of(node_align::<K, V>())
}

/// The leaves and internal nodes of a `BTreeMap` of `len` entries, its keys coming in
/// rising order, as a rolling window's slots do: a full node splits leaving six in the older
/// half, and the newer fills again, so that every node but the newest of a level holds six.
/// Exact for a tree so made; one whose oldest go as its newest come stays within a node of
/// it.
const fn ascending_nodes(len: usize) -> (u64, u64) {
    if len == 0 {
        return (0, 0);
    }
    let leaves = if len <= NODE_ENTRIES {
        1
    } else {
        1 + (len - 5) / 7
    };
    let (mut below, mut internals) = (leaves, 0);
    while below > 1 {
        let level = if below <= NODE_ENTRIES + 1 {
            1
        } else {
            1 + (below - 6) / 7
        };
        internals += level;
        below = level;
    }
    // Widening: counts of nodes fit in a `u64`.
    (leaves as u64, internals as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A value of the store's keys' size and alignment: 112 bytes, aligned to 16.
    pub(crate) type Value112 = [u128; 7];

    /// std's nodes, read from a counting allocator: a leaf of 11 keys of 16 bytes and values
    /// of 112, 1,424 bytes; one of `u64` keys and values of two, 280, its internal node 376.
    #[test]
    fn nodes_are_sized_as_std_lays_them_out() {
        assert_eq!(leaf::<u128, Value112>(), 1_424);
        assert_eq!(leaf::<u64, (u64, u64)>(), 280);
        assert_eq!(internal::<u64, (u64, u64)>(), 376);
        assert_eq!(leaf::<(u64, u128), ()>(), 368);
    }

    /// A tree of rising keys fills its nodes six to a node, but the newest.
    #[test]
    fn a_tree_made_in_order_has_six_entries_a_node() {
        assert_eq!(ascending_nodes(0), (0, 0));
        assert_eq!(ascending_nodes(1), (1, 0));
        assert_eq!(ascending_nodes(11), (1, 0));
        assert_eq!(ascending_nodes(12), (2, 1));
        assert_eq!(ascending_nodes(18), (2, 1));
        assert_eq!(ascending_nodes(19), (3, 1));
        assert_eq!(ascending_nodes(84), (12, 1));
        assert_eq!(ascending_nodes(90), (13, 3));
    }
}
