//! A set of keys found by their names, each kept with its name's hash, in tables that grow
//! one at a time (GitHub issue #111).
//!
//! A table grows by doubling, and the decision that makes it grow pays for moving every key
//! in it. A standard `HashSet` hashes each key anew, read from its own allocation, which
//! with half a million keys held a decision 108 ms; moved by the hashes they carry, the
//! keys are not read at all. A set split into parts by bits of the hash also doubles a part
//! at a time: a worker's handles, in 64 parts, move a 64th of their keys in any one
//! decision.
//!
//! As keys go, a table left at most a quarter full shrinks, so that what a flood of keys grew
//! is given back: a process's tables count toward its cap, and those that never shrank came to
//! pass it alone.

use super::Key;
use super::sync::Arc;
use edgerush_memory::mimalloc::table;
use hashbrown::HashTable;
use hashbrown::hash_table::Entry;
use std::hash::BuildHasher;

/// The bits of a hash below a part's: a table places a key by the hash's low bits and tags
/// it with its top seven, and a registry chooses its shard by bits 32 to 43 (`Local`).
const PART_SHIFT: u32 = 40;

/// A table whose keys fill at most one in this many of its slots shrinks.
const SPARSE: usize = 4;

/// The room a table shrinks to, in times the keys it holds: enough that it neither grows
/// again at the next few keys nor shrinks again at the next few gone.
const ROOM_KEPT: usize = 2;

/// A key with its name's hash.
#[derive(Debug)]
struct Held {
    hash: u64,
    key: Arc<Key>,
}

/// Keys found by their names, hashed by `S`, in `PARTS` parts, a power of two.
#[derive(Debug)]
pub(super) struct KeySet<S, const PARTS: usize> {
    parts: [HashTable<Held>; PARTS],
    len: usize,
    /// What its parts' tables take, as mimalloc allocates them: kept as they grow, as keys
    /// come in, and shrink, as keys are let go of.
    bytes: u64,
    hasher: S,
}

impl<S, const PARTS: usize> KeySet<S, PARTS> {
    /// What its parts' tables take, as mimalloc allocates them.
    pub(super) const fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl<S: BuildHasher, const PARTS: usize> KeySet<S, PARTS> {
    const POWER_OF_TWO: () = assert!(PARTS.is_power_of_two(), "parts: a power of two");

    /// None yet.
    pub(super) fn with_hasher(hasher: S) -> Self {
        let () = Self::POWER_OF_TWO;
        Self {
            parts: std::array::from_fn(|_| HashTable::new()),
            len: 0,
            bytes: 0,
            hasher,
        }
    }

    /// The hash `name` is found by.
    pub(super) fn hash(&self, name: &[u8]) -> u64 {
        self.hasher.hash_one(name)
    }

    /// The part of a hash: a power of two parts, so the remainder is the low bits.
    fn part_of(hash: u64) -> usize {
        // Truncated to the bits a part takes, which fit any `usize`.
        (hash >> PART_SHIFT) as usize % PARTS
    }

    fn part(&self, hash: u64) -> &HashTable<Held> {
        &self.parts[Self::part_of(hash)]
    }

    fn part_mut(&mut self, hash: u64) -> &mut HashTable<Held> {
        &mut self.parts[Self::part_of(hash)]
    }

    /// The key of `name`, if held: the tests' way in, the registry and handles hashing once
    /// for [`get_hashed`](Self::get_hashed).
    #[cfg(test)]
    pub(super) fn get(&self, name: &[u8]) -> Option<&Arc<Key>> {
        self.get_hashed(self.hash(name), name)
    }

    /// The key of `name`, whose hash is `hash`, if held.
    pub(super) fn get_hashed(&self, hash: u64, name: &[u8]) -> Option<&Arc<Key>> {
        self.part(hash)
            .find(hash, |held| *held.key.key == *name)
            .map(|held| &held.key)
    }

    /// Holds `key`, whose name's hash is `hash`, in place of any of its name: the bytes its
    /// tables grew by, and the key as held. The part's room for one more made first, as
    /// finding its place would make it, so that what its table takes is counted as it grows.
    pub(super) fn replace_hashed(&mut self, hash: u64, key: Arc<Key>) -> (u64, &Arc<Key>) {
        let Self {
            parts, len, bytes, ..
        } = self;
        let part = &mut parts[Self::part_of(hash)];
        let before = table(part.allocation_size());
        part.reserve(1, |held| held.hash);
        // Making room never shrinks a table: never less than it was.
        let grown = table(part.allocation_size()) - before;
        *bytes += grown;
        let held = match part.entry(hash, |held| held.key.key == key.key, |held| held.hash) {
            Entry::Occupied(found) => {
                let held = found.into_mut();
                held.key = key;
                &held.key
            }
            Entry::Vacant(room) => {
                *len += 1;
                &room.insert(Held { hash, key }).into_mut().key
            }
        };
        (grown, held)
    }

    /// Lets go of the key of `name`, if held. Its table keeps its room: taken on the request
    /// path, for a key made again at once.
    pub(super) fn remove(&mut self, name: &[u8]) {
        let hash = self.hash(name);
        if let Ok(found) = self
            .part_mut(hash)
            .find_entry(hash, |held| *held.key.key == *name)
        {
            found.remove();
            self.len -= 1;
        }
    }

    /// Keeps only the keys `keep` takes: the bytes its tables shrank by.
    pub(super) fn retain(&mut self, mut keep: impl FnMut(&Arc<Key>) -> bool) -> u64 {
        (0..PARTS)
            .map(|part| self.retain_part(part, &mut keep))
            .sum()
    }

    /// Keeps only the keys `keep` takes in part `part` (of `PARTS`, wrapping): the bytes its
    /// table shrank by.
    pub(super) fn retain_part(
        &mut self,
        part: usize,
        mut keep: impl FnMut(&Arc<Key>) -> bool,
    ) -> u64 {
        let part = &mut self.parts[part % PARTS];
        let before = part.len();
        part.retain(|held| keep(&held.key));
        self.len -= before - part.len();
        // Its slots, each a key's place and a byte of its hash: `capacity` leaves out those that
        // keys gone still mark, many just after a full table lets most of its keys go.
        let slots = part.allocation_size() / (size_of::<Held>() + 1);
        if part.len() * SPARSE > slots {
            return 0;
        }
        let before = table(part.allocation_size());
        part.shrink_to(part.len() * ROOM_KEPT, |held| held.hash);
        // Shrinking never grows a table: never more than it was.
        let shrunk = before - table(part.allocation_size());
        self.bytes -= shrunk;
        shrunk
    }

    /// Lets go of every key in part `part` (of `PARTS`, wrapping), and of its table: the
    /// bytes that took.
    pub(super) fn clear_part(&mut self, part: usize) -> u64 {
        let gone = std::mem::replace(&mut self.parts[part % PARTS], HashTable::new());
        let freed = table(gone.allocation_size());
        self.len -= gone.len();
        self.bytes -= freed;
        freed
    }

    /// How many it holds.
    pub(super) fn len(&self) -> usize {
        self.len
    }

    /// Whether it holds none.
    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// How many each part holds.
    #[cfg(test)]
    pub(super) fn part_lens(&self) -> Vec<usize> {
        self.parts.iter().map(HashTable::len).collect()
    }

    /// Every key held.
    pub(super) fn iter(&self) -> impl Iterator<Item = &Arc<Key>> {
        self.parts
            .iter()
            .flat_map(|part| part.iter().map(|held| &held.key))
    }
}
