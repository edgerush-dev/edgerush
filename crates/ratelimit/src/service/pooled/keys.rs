//! The keys a participant keeps, each by its hash ([`hash`]): found by the key's bytes, as a
//! worker's request and today's pods name it, or by the hash alone, as the cluster store's
//! answers name it. No more is kept a key for the second way: two keys of one hash are one
//! there, as they are on the store.
//!
//! In [`SHARDS`] tables, each a few of the keys, rather than one: a table grows by doubling,
//! the old and the new both held while it moves its keys, so one table of every key steps up
//! by half again its size at once, past a cap the moment before within it (#602). Shards grow
//! one at a time, each by a little.
//!
//! What it keeps of a key is a block of its own, a table's slot a pointer to it: a table more
//! than half full doubles once the tombstones of keys gone have taken the rest of its room,
//! so as keys turn over the tables end up a third full, which with the 72 bytes kept of a key
//! in each slot took more than the keys' entries, and a cap held a third fewer keys (#613).

use super::Tracked;
use crate::tables::shrink;
use edgerush_memory::mimalloc::{allocation, table};
use hashbrown::HashTable;
use hashbrown::hash_table::Entry;
use std::hash::{BuildHasher, Hasher};

/// The hash of the key of `bytes` under `hasher`: the bytes alone written, with no framing,
/// so that every data plane under the same hasher's key agrees on it, as the store needs.
pub(super) fn hash<S: BuildHasher>(hasher: &S, bytes: &[u8]) -> u64 {
    let mut state = hasher.build_hasher();
    state.write(bytes);
    state.finish()
}

/// The tables of [`Keys`]: as many as a registry has shards, so that each holds few keys.
pub(super) const SHARDS: usize = 4_096;

/// The bits of a hash below a shard's: a table places a key by the hash's low bits and tags
/// it with its top seven.
const SHARD_SHIFT: u32 = 32;

/// One of the tables of [`Keys`]: what it keeps of each key, a block of its own.
type Shard<P, K> = HashTable<Box<Tracked<P, K>>>;

/// The keys, by hash.
pub(super) struct Keys<S, P, K> {
    hasher: S,
    shards: Box<[Shard<P, K>]>,
    len: usize,
    /// What the shards' tables take, as mimalloc allocates them: kept as they grow, as keys
    /// come in, and shrink, as keys go.
    bytes: u64,
}

impl<S: BuildHasher, P, K> Keys<S, P, K> {
    /// What the block kept of a key takes, as mimalloc allocates it: counted with the key, not
    /// its table.
    pub(super) const KEY_BYTES: u64 =
        allocation(size_of::<Tracked<P, K>>(), align_of::<Tracked<P, K>>());

    /// None yet, hashed by `hasher`.
    pub(super) fn new(hasher: S) -> Self {
        Self {
            hasher,
            shards: (0..SHARDS).map(|_| HashTable::new()).collect(),
            len: 0,
            bytes: 0,
        }
    }

    /// The hash of the key of `bytes`.
    pub(super) fn hash(&self, bytes: &[u8]) -> u64 {
        hash(&self.hasher, bytes)
    }

    /// The shard of a key of `hash`.
    fn shard(hash: u64) -> usize {
        // Truncated to the bits a shard takes, which fit any `usize`.
        (hash >> SHARD_SHIFT) as usize % SHARDS
    }

    pub(super) fn get(&self, key: &[u8]) -> Option<&Tracked<P, K>> {
        let hash = self.hash(key);
        self.shards[Self::shard(hash)]
            .find(hash, |tracked| *tracked.entry.key == *key)
            .map(|tracked| &**tracked)
    }

    pub(super) fn get_mut(&mut self, key: &[u8]) -> Option<&mut Tracked<P, K>> {
        let hash = self.hash(key);
        self.shards[Self::shard(hash)]
            .find_mut(hash, |tracked| *tracked.entry.key == *key)
            .map(|tracked| &mut **tracked)
    }

    /// The key of `hash`, by the hash alone.
    pub(super) fn by_hash_mut(&mut self, hash: u64) -> Option<&mut Tracked<P, K>> {
        let hasher = &self.hasher;
        self.shards[Self::shard(hash)]
            .find_mut(hash, |tracked| {
                self::hash(hasher, &tracked.entry.key) == hash
            })
            .map(|tracked| &mut **tracked)
    }

    pub(super) fn remove(&mut self, key: &[u8]) -> Option<Tracked<P, K>> {
        let hash = self.hash(key);
        let hasher = &self.hasher;
        let shard = &mut self.shards[Self::shard(hash)];
        let found = shard
            .find_entry(hash, |tracked| *tracked.entry.key == *key)
            .ok()?;
        let (tracked, _) = found.remove();
        self.len -= 1;
        self.bytes -= shrink(shard, |held| self::hash(hasher, &held.entry.key));
        Some(*tracked)
    }

    /// Keeps `tracked`, in place of what it held for the key if anything, counting what its
    /// shard's table grows by.
    pub(super) fn insert(&mut self, tracked: Tracked<P, K>) {
        let hash = self.hash(&tracked.entry.key);
        let hasher = &self.hasher;
        let shard = &mut self.shards[Self::shard(hash)];
        let before = table(shard.allocation_size());
        match shard.entry(
            hash,
            |held| held.entry.key == tracked.entry.key,
            |held| self::hash(hasher, &held.entry.key),
        ) {
            Entry::Occupied(mut held) => **held.get_mut() = tracked,
            Entry::Vacant(vacant) => {
                vacant.insert(Box::new(tracked));
                self.len += 1;
            }
        }
        // Holding one more never shrinks a table: never less than it was.
        self.bytes += table(shard.allocation_size()) - before;
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    /// What its shards' tables take, as mimalloc allocates them.
    pub(super) const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Its shards, for the tests.
    #[cfg(test)]
    pub(super) fn shards(&self) -> &[Shard<P, K>] {
        &self.shards
    }

    // The walks below pass over empty shards without reading their tables: most are empty
    // with few keys, and a walk of an empty table costs more than its count's look.

    /// The keys of one shard in `stride`.
    pub(super) fn sampled(&self, stride: usize) -> impl Iterator<Item = &Tracked<P, K>> {
        self.shards
            .iter()
            .step_by(stride)
            .filter(|shard| !shard.is_empty())
            .flat_map(HashTable::iter)
            .map(|tracked| &**tracked)
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = &mut Tracked<P, K>> {
        self.shards
            .iter_mut()
            .filter(|shard| !shard.is_empty())
            .flat_map(HashTable::iter_mut)
            .map(|tracked| &mut **tracked)
    }

    /// Each key with its hash.
    pub(super) fn hashed_mut(&mut self) -> impl Iterator<Item = (u64, &mut Tracked<P, K>)> {
        let hasher = &self.hasher;
        self.shards
            .iter_mut()
            .filter(|shard| !shard.is_empty())
            .flat_map(HashTable::iter_mut)
            .map(move |tracked| (hash(hasher, &tracked.entry.key), &mut **tracked))
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&mut Tracked<P, K>) -> bool) {
        let hasher = &self.hasher;
        for shard in &mut self.shards {
            // An empty one was shrunk to nothing as its last key went.
            if !shard.is_empty() {
                let before = shard.len();
                shard.retain(|tracked| keep(tracked));
                self.len -= before - shard.len();
                self.bytes -= shrink(shard, |held| hash(hasher, &held.entry.key));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Entry, Fence, Flags, Heard, Tracked, Unacknowledged};
    use super::*;
    use crate::service::{Contract, FixedState, PodId};
    use std::collections::VecDeque;
    use std::num::NonZeroU64;
    use std::sync::Arc;

    type Held = Keys<FixedState, PodId, ()>;

    fn tracked(name: &[u8]) -> Tracked<PodId, ()> {
        let n = |n| NonZeroU64::new(n).unwrap();
        let contract = Contract {
            limit: n(100),
            window: n(1_000_000_000),
            burst: n(10),
        };
        Tracked {
            entry: Arc::new(Entry::new(name.into(), contract, 10_000_000, 0)),
            owner: None,
            routed: (),
            sent: 0,
            seen: 0,
            unacknowledged: Unacknowledged::default(),
            unsent: 0,
            unsent_since: 0,
            heard: Heard::default(),
            replaced: Fence::default(),
            flags: Flags::default(),
        }
    }

    /// A shard kept at a few hundred keys as they turn over, each new, doubles once the
    /// tombstones of keys gone have taken the rest of its room, and ends up a third full:
    /// its table's share of a key stays small beside the key's own block of 80 bytes,
    /// where the 72 bytes kept of a key in each of its slots made it more than 200 (#613).
    #[test]
    fn a_shard_of_keys_turning_over_takes_little_beside_its_keys() {
        let mut keys = Held::new(FixedState::default());
        let shard = Held::shard(keys.hash(b"k0"));
        let names: Vec<Vec<u8>> = (0_u64..)
            .map(|n| format!("k{n}").into_bytes())
            .filter(|name| Held::shard(keys.hash(name)) == shard)
            .take(2_000)
            .collect();
        let mut held = VecDeque::new();
        for name in &names {
            if held.len() == 350 {
                let oldest: &Vec<u8> = held.pop_front().unwrap();
                assert!(keys.remove(oldest).is_some());
            }
            keys.insert(tracked(name));
            held.push_back(name);
        }
        assert_eq!(keys.len(), 350);
        let each = keys.bytes() / 350;
        assert!(each <= 40, "{each} bytes of table a key");
    }
}
