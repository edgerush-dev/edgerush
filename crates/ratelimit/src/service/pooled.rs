//! One rate-limit participant per process, its workers deciding warm requests from shared
//! per-key state by compare-and-swap (06 §4).
//!
//! The process is one data plane of the protocol (one [`PlaneId`] for its life). A key's
//! admission state — its bucket, the cycle's allowance and carry, what was admitted for the
//! transport to report — is one 128-bit word in an [`Entry`] that every worker holds a
//! handle to. A warm request is decided by the worker with one compare-and-swap on that
//! word, the cycle advanced in the same step if it is due; under several keys, each is read
//! and then, if all have room, each charged, as local mode decides. Nothing on that path
//! waits on another thread.
//!
//! The [`Participant`] is the transport: the process thread's side, single-threaded. It
//! sends what was admitted every cycle, rebases each key's bucket on the owner's answers,
//! and evicts idle keys. It asks no one: a key no process has heard of starts from a full
//! bucket. It is `DataPlane`'s protocol with the per-key state moved into the
//! entries; `DataPlane` itself is kept as the reference it is tested against.
//!
//! A key met under other numbers than its entry's is replaced by one under them that carries
//! over what the old one held (#690): its copy's count used, the hits it has not reported,
//! and everything the participant keeps of it, its reports numbered on.
//!
//! No I/O: the time is passed in; the transport's messages are the caller's to carry.

mod keys;
mod routing;
mod sync;
mod word;

#[cfg(test)]
mod carry_tests;
#[cfg(test)]
mod loom_tests;
#[cfg(test)]
mod reference;
#[cfg(test)]
mod routing_tests;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;

pub use routing::{Replied, Reply, Routing};
pub use word::fits;

use super::{
    Batch, CUT_OFF_CYCLES, Contract, Entry as BatchEntry, MOST_UNACKNOWLEDGED, POLL_AFTER_CYCLES,
    PlaneId, Queued, RESEND_AFTER_CYCLES, Report, Room, Unseen, cut_off_from_owner,
    encoded_entry_bytes,
};
use crate::chunked::{self, MinHeap};
use crate::cutoff::{self, Count, First, Lately, Places};
use crate::local::HANDLE_PARTS;
use crate::tables::{HANDLES_SHARE, shrink};
use edgerush_memory::mimalloc::{allocation, arc, table, vec};
use hashbrown::HashTable;
use hashbrown::hash_table::Entry as Slot;
use keys::Keys;
use std::collections::{BTreeMap, HashMap};
use std::hash::BuildHasher;
use std::sync::{Arc, RwLock};
use sync::{AtomicBool, AtomicU32, AtomicU64, AtomicU128, Ordering};
use word::{Advance, Fields, Rate, Step};

/// A worker's own decision of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Local {
    /// Every key had room: admitted, and taken from each.
    Admit,
    /// A key has no room: refused.
    Refuse,
    /// A key is closed, or the worker has none: for the transport to decide.
    Ask,
}

/// A worker's decision and what it asks of others.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The decision.
    pub local: Local,
    /// The keys, by position (bit `n` for the `n`th), that now want the transport's
    /// attention: their count started, nothing having been admitted since it was last
    /// drained, or a request brought them back into use after a refill time without one.
    /// Each to be handed to it ([`Participant::on_signals`]) where it visits only the keys
    /// that need it ([`Participant::set_scheduled`]), once claimed
    /// ([`Entry::claim_signal`]): a key's signal already on its way carries the rest.
    pub signal: u64,
}

/// The transport's decision of a request a worker asked about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Admitted under every key.
    Admit,
    /// Refused.
    Refuse,
}

/// Shards of a [`Registry`]: so many that each holds few of the process's keys. A shard's
/// table grows by rehashing all of it under the shard's lock, some 70 ns a key it holds,
/// which the worker making the key waits for, and any other wanting the shard: at 4,096,
/// some 16 µs for a million keys, half a millisecond for 30 million.
const SHARDS: usize = 4_096;

/// The bits of a hash below a [`Registry`]'s shard's: a shard's table places a key by the
/// hash's low bits and tags it with its top seven.
const SHARD_SHIFT: u32 = 32;

/// One shard of a [`Registry`]: its entries by key's hash.
type Shard = RwLock<HashTable<Handle>>;

/// A handle to an entry, found in a set by the entry's key: a set of them is a map from
/// keys to entries with no copy of any key.
#[derive(Clone)]
pub struct Handle(Arc<Entry>);

impl Handle {
    /// A handle to `entry`.
    #[must_use]
    pub fn new(entry: Arc<Entry>) -> Self {
        Self(entry)
    }

    /// Its entry.
    #[must_use]
    pub fn entry(&self) -> &Arc<Entry> {
        &self.0
    }
}

impl std::borrow::Borrow<[u8]> for Handle {
    fn borrow(&self) -> &[u8] {
        &self.0.key
    }
}

impl std::hash::Hash for Handle {
    // As the key's own, which `Borrow` requires.
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.key.hash(state);
    }
}

impl PartialEq for Handle {
    fn eq(&self, other: &Self) -> bool {
        self.0.key == other.0.key
    }
}

impl Eq for Handle {}

/// Every live entry of a participant, for a worker meeting a key it holds no handle to:
/// it finds the pod's entry here rather than asking the transport, which may be held up.
/// Read only then — once per key per worker — and written by the transport when it makes
/// or evicts an entry: no lock on the request path. Sharded by the participant's keyed
/// hash, so that a client cannot choose keys that crowd one shard and so make its table,
/// and the stall of its growth, as large as all the process's.
pub struct Registry<S> {
    hasher: S,
    shards: Vec<Shard>,
    /// A worker could not hand the transport a key that wanted it: the next cycle visits
    /// every key ([`Self::require_scan`]).
    scan: AtomicBool,
    /// What keys share, by contract: read when an entry is made.
    terms: RwLock<HashMap<Contract, Arc<Terms>>>,
    /// What its shards' tables take, as mimalloc allocates them: kept as they grow and shrink.
    shard_tables: AtomicU64,
    /// The same for the tables of its workers' handles ([`Handles`]), all together.
    handle_tables: AtomicU64,
    /// The most those may take: past it, workers let go of handles ([`HANDLES_SHARE`]).
    most_handles: AtomicU64,
}

impl<S: BuildHasher + Default> Default for Registry<S> {
    fn default() -> Self {
        Self::new(S::default())
    }
}

impl<S: BuildHasher> Registry<S> {
    fn new(hasher: S) -> Self {
        Self {
            hasher,
            shards: (0..SHARDS).map(|_| RwLock::new(HashTable::new())).collect(),
            scan: AtomicBool::new(false),
            terms: RwLock::new(HashMap::new()),
            shard_tables: AtomicU64::new(0),
            handle_tables: AtomicU64::new(0),
            most_handles: AtomicU64::new(u64::MAX),
        }
    }

    /// What the tables of handles take, as mimalloc allocates them: its shards', and those of
    /// the workers' handles made on it. A table grows by doubling, and shrinks once keys going
    /// leave it at most a quarter full.
    #[must_use]
    pub fn tables(&self) -> u64 {
        self.shard_tables.load(Ordering::Relaxed) + self.handle_tables.load(Ordering::Relaxed)
    }

    /// Holds `handle`, its key's hash `hash`, in `shard`, one of its own under its lock,
    /// counting what its table grows by: as it is allocated, not from its capacity, which
    /// falls as keys removed leave tombstones and rises again as the table clears them in
    /// place, no larger (#613).
    fn replace_in(&self, shard: &mut HashTable<Handle>, hash: u64, handle: Handle) {
        let hasher = &self.hasher;
        let before = table(shard.allocation_size());
        match shard.entry(
            hash,
            |held| held.0.key == handle.0.key,
            |held| hasher.hash_one(&*held.0.key),
        ) {
            Slot::Occupied(mut held) => *held.get_mut() = handle,
            Slot::Vacant(room) => {
                room.insert(handle);
            }
        }
        // Holding one more never shrinks a table: never less than it was.
        let grown = table(shard.allocation_size()) - before;
        if grown > 0 {
            self.shard_tables.fetch_add(grown, Ordering::Relaxed);
        }
    }

    /// The hash of `key`, which chooses its shard by bits its shard's table does not place
    /// by.
    fn hash(&self, key: &[u8]) -> u64 {
        self.hasher.hash_one(key)
    }

    /// The shard of a key of `hash`, by number.
    fn index_of(hash: u64) -> usize {
        // Truncated to the bits a shard takes, which fit any `usize`.
        (hash >> SHARD_SHIFT) as usize % SHARDS
    }

    /// The shard of `key`, by number.
    #[cfg(test)]
    fn index(&self, key: &[u8]) -> usize {
        Self::index_of(self.hash(key))
    }

    fn shard(&self, hash: u64) -> &Shard {
        // `index_of` is always less than the shard count.
        &self.shards[Self::index_of(hash)]
    }

    /// The live entry of `key` under `contract`, if the participant has made one.
    #[must_use]
    pub fn find(&self, key: &[u8], contract: Contract) -> Option<Arc<Entry>> {
        let hash = self.hash(key);
        let shard = self
            .shard(hash)
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        shard
            .find(hash, |held| *held.0.key == *key)
            .map(Handle::entry)
            .filter(|entry| entry.terms.contract == contract && !entry.snapshot().closed)
            .cloned()
    }

    /// The live entry of `key` under `contract`, or, if there is none, one made at `now` —
    /// its bucket full, its cycle `cycle` — and kept: with whether it was made here, for whoever made it to have the
    /// participant adopt it ([`Participant::adopt`]). `None` if a live entry of the key is
    /// under another contract: the participant replaces it. Taken by a worker meeting a key
    /// its process has not, once; under the shard's lock, so that two workers meeting it at
    /// once share one entry.
    #[must_use]
    pub fn find_or_make(
        &self,
        key: &[u8],
        contract: Contract,
        cycle: u64,
        now: u64,
    ) -> Option<(Arc<Entry>, bool)> {
        let hash = self.hash(key);
        let mut shard = self
            .shard(hash)
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(held) = shard
            .find(hash, |held| *held.0.key == *key)
            .map(Handle::entry)
            && !held.snapshot().closed
        {
            return (held.terms.contract == contract).then(|| (Arc::clone(held), false));
        }
        let entry = Arc::new(Entry::with_terms(
            key.into(),
            self.terms(contract, cycle),
            now,
        ));
        self.replace_in(&mut shard, hash, Handle(Arc::clone(&entry)));
        Some((entry, true))
    }

    /// What keys under `contract` share, at `cycle`: made the first time it is asked for.
    fn terms(&self, contract: Contract, cycle: u64) -> Arc<Terms> {
        let terms = self
            .terms
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&contract)
            .cloned();
        terms.unwrap_or_else(|| {
            let mut terms = self
                .terms
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(
                terms
                    .entry(contract)
                    .or_insert_with(|| Arc::new(Terms::new(contract, cycle))),
            )
        })
    }

    /// Asks for every key to be visited at the next cycle: a worker could not hand the
    /// transport a key its signal named ([`Outcome::signal`]), its queue full. Sticky until
    /// the transport takes it, which it does before it visits them, so that a signal lost
    /// during that visit asks for another.
    pub fn require_scan(&self) {
        self.scan.store(true, Ordering::Release);
    }

    fn take_scan(&self) -> bool {
        self.scan.swap(false, Ordering::AcqRel)
    }

    fn insert(&self, entry: Arc<Entry>) {
        let hash = self.hash(&entry.key);
        let mut shard = self
            .shard(hash)
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.replace_in(&mut shard, hash, Handle(entry));
    }

    /// Closes `old` and puts in its place the entry `make` makes of what it held as it
    /// closed, under the shard's lock, so that no worker meeting the key between the two
    /// makes one of its own, full.
    fn replace(&self, old: &Arc<Entry>, make: impl FnOnce(Fields) -> Entry) -> Arc<Entry> {
        let hash = self.hash(&old.key);
        let mut shard = self
            .shard(hash)
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = Arc::new(make(close(old)));
        self.replace_in(&mut shard, hash, Handle(Arc::clone(&entry)));
        entry
    }

    /// Removes `entry`, if it is still the one held for its key.
    fn remove(&self, entry: &Arc<Entry>) {
        let hash = self.hash(&entry.key);
        let mut shard = self
            .shard(hash)
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Ok(held) = shard.find_entry(hash, |held| Arc::ptr_eq(&held.0, entry)) {
            held.remove();
            let shrunk = shrink(&mut shard, |held| self.hasher.hash_one(&*held.0.key));
            if shrunk > 0 {
                // Under the lock its growth was counted under, so never taken off before it.
                self.shard_tables.fetch_sub(shrunk, Ordering::Relaxed);
            }
        }
    }
}

/// The bits of a hash below a part of a worker's [`Handles`]: a table places a handle by the
/// hash's low bits and tags it with its top seven.
const HANDLE_PART_SHIFT: u32 = 40;

/// A worker's handles to its process's entries, found by key: one lookup a key a request.
/// In [`HANDLE_PARTS`] tables, as local mode's handles are: a worker lets go of the handles
/// to closed entries a part at a time ([`Self::prune_next`]), so that those the process let
/// go of are freed a little at a time rather than all at once, and no one table of them
/// all doubles at once (#602). What their tables take is counted in the process's registry
/// ([`Registry::tables`]) as they grow and shrink, and given back when they go.
pub struct Handles<S> {
    parts: Box<[HashTable<Handle>]>,
    hasher: S,
    len: usize,
    /// The part [`prune_next`](Self::prune_next) reads next.
    next_part: usize,
    registry: Arc<Registry<S>>,
    /// What its tables take, as counted in the registry.
    counted: u64,
}

impl<S: BuildHasher> Handles<S> {
    /// None yet, hashed by `hasher`, counted in `registry`.
    #[must_use]
    pub fn new(registry: Arc<Registry<S>>, hasher: S) -> Self {
        Self {
            parts: (0..HANDLE_PARTS).map(|_| HashTable::new()).collect(),
            hasher,
            len: 0,
            next_part: 0,
            registry,
            counted: 0,
        }
    }

    /// The part of a handle whose key's hash is `hash`.
    fn part(hash: u64) -> usize {
        // Truncated to the bits a part takes, which fit any `usize`.
        (hash >> HANDLE_PART_SHIFT) as usize % HANDLE_PARTS
    }

    /// The handle to `key`'s entry, if it holds one.
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<&Handle> {
        let hash = self.hasher.hash_one(key);
        self.parts[Self::part(hash)].find(hash, |held| *held.0.key == *key)
    }

    /// Holds `handle` in place of any to the same key, counting what its part's table grows
    /// by.
    pub fn replace(&mut self, handle: Handle) {
        let hasher = &self.hasher;
        let hash = hasher.hash_one(&*handle.0.key);
        let part = &mut self.parts[Self::part(hash)];
        let before = table(part.allocation_size());
        match part.entry(
            hash,
            |held| held.0.key == handle.0.key,
            |held| hasher.hash_one(&*held.0.key),
        ) {
            Slot::Occupied(mut held) => *held.get_mut() = handle,
            Slot::Vacant(room) => {
                room.insert(handle);
                self.len += 1;
            }
        }
        // Holding one more never shrinks a table: never less than it was.
        let grown = table(part.allocation_size()) - before;
        if grown > 0 {
            self.registry
                .handle_tables
                .fetch_add(grown, Ordering::Relaxed);
            self.counted += grown;
        }
    }

    /// Its tables take `bytes` less than they did.
    fn given_back(&mut self, bytes: u64) {
        if bytes > 0 {
            self.registry
                .handle_tables
                .fetch_sub(bytes, Ordering::Relaxed);
            self.counted -= bytes;
        }
    }

    /// Keeps only the handles `keep` takes.
    pub fn retain(&mut self, mut keep: impl FnMut(&Handle) -> bool) {
        for part in 0..HANDLE_PARTS {
            self.retain_part(part, &mut keep);
        }
    }

    /// Keeps only the handles `keep` takes in part `part`, its table shrunk if few are left.
    fn retain_part(&mut self, part: usize, mut keep: impl FnMut(&Handle) -> bool) {
        let hasher = &self.hasher;
        let part = &mut self.parts[part];
        let before = part.len();
        part.retain(|held| keep(held));
        self.len -= before - part.len();
        let shrunk = shrink(part, |held| hasher.hash_one(&*held.0.key));
        self.given_back(shrunk);
    }

    /// Lets go of every handle in part `part`, and of its table.
    fn clear_part(&mut self, part: usize) {
        let gone = std::mem::replace(&mut self.parts[part], HashTable::new());
        self.len -= gone.len();
        self.given_back(table(gone.allocation_size()));
    }

    /// Lets go of the handles to closed entries in the next of its parts in turn: taken
    /// [`HANDLE_PARTS`] times a second, every handle to an entry its process let go of goes
    /// within a second, a part's worth at a time — the second the process's eviction leaves
    /// room for (06 §8). With the workers' tables together past a quarter of the cap, it lets
    /// go of every handle in the part instead, each found again in the registry as its key is
    /// next asked for.
    pub fn prune_next(&mut self) {
        let part = self.next_part;
        let most = self.registry.most_handles.load(Ordering::Relaxed);
        if self.registry.handle_tables.load(Ordering::Relaxed) > most {
            self.clear_part(part);
        } else {
            self.retain_part(part, |held| !held.0.closed());
        }
        self.next_part = (self.next_part + 1) % HANDLE_PARTS;
    }

    /// How many it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether it holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl<S> Drop for Handles<S> {
    /// Its table goes with it: no longer counted.
    fn drop(&mut self) {
        self.registry
            .handle_tables
            .fetch_sub(self.counted, Ordering::Relaxed);
    }
}

/// One key's shared state, for one incarnation of it: a key evicted and met again is a
/// new entry, made only once the old one is closed.
pub struct Entry {
    key: Box<[u8]>,
    /// What it shares with every key under its contract.
    terms: Arc<Terms>,
    word: AtomicU128,
    /// The cycle the word was last advanced to, coarsely ([`word::record_of`]): written
    /// after the compare-and-swap that advanced it, so never ahead of it, and read before
    /// the word, so that a 16-bit cycle number that wrapped is told from one that did not.
    record: AtomicU32,
    /// Other participants the owner last said admit the key.
    others: AtomicU64,
    last_request: AtomicU64,
    /// When a worker last started the key's count, from none: the earliest of the hits the
    /// transport drains, which they are charged as of. Written before the compare-and-swap
    /// that starts the count, so that the drain taking the count sees it; one taking a count
    /// started after it may see a later one, which errs towards charging late.
    started: AtomicU64,
    /// Compare-and-swap attempts that lost to another and went round again.
    retries: AtomicU64,
    /// A signal of it is on its way to the transport: held in a worker's batch, or queued
    /// ([`Self::claim_signal`]).
    signalled: AtomicBool,
}

/// What every key under one contract shares, made once a contract and pointed to by each
/// key's entry rather than copied into it: the contract, its bucket's constants, its refill
/// time, and the cycle and what the contract refills in one.
#[derive(Debug)]
struct Terms {
    contract: Contract,
    bucket: Rate,
    /// The contract's refill time: how long a copy stays fresh after an answer.
    hold: u64,
    /// The protocol's cycle, and what the contract refills in one, in requests and in units.
    cycle: u64,
    refill: u64,
    refill_units: u64,
}

impl Terms {
    fn new(contract: Contract, cycle: u64) -> Self {
        Self {
            contract,
            bucket: Rate::new(contract),
            hold: contract.refill_time(),
            cycle,
            refill: contract.refilled(cycle),
            refill_units: Rate::new(contract).units(cycle),
        }
    }
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry")
            .field("key", &self.key)
            .field("fields", &Fields::unpack(self.word.load(Ordering::Acquire)))
            .finish_non_exhaustive()
    }
}

/// What a key says of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Taken {
    /// Room: taken, or there to take.
    Done,
    /// No room.
    Refused,
    /// The entry is closed: ask for the key's new one.
    Closed,
}

impl Entry {
    /// An entry with terms of its own, for tests of one key.
    #[cfg(test)]
    fn new(key: Box<[u8]>, contract: Contract, cycle: u64, now: u64) -> Self {
        Self::with_terms(key, Arc::new(Terms::new(contract, cycle)), now)
    }

    fn with_terms(key: Box<[u8]>, terms: Arc<Terms>, now: u64) -> Self {
        let cycle = terms.cycle;
        let fields = Fields {
            arrival: Rate::full(terms.bucket.units(now)),
            // No share bound until a cycle sets one, as a new `DataPlane` key has none.
            left: word::MOST_LEFT,
            cycle: word::cycle_of(now, cycle),
            shared: false,
            closed: false,
            unreported: 0,
            set: false,
        };
        Self {
            key,
            terms,
            word: AtomicU128::new(fields.pack()),
            record: AtomicU32::new(word::record_of(now, cycle)),
            others: AtomicU64::new(0),
            last_request: AtomicU64::new(now),
            started: AtomicU64::new(now),
            retries: AtomicU64::new(0),
            signalled: AtomicBool::new(false),
        }
    }

    /// The entry replacing `old`, under `terms`' other contract, at `now`: what `old` held as
    /// it closed, `fields`, carried over (#690). Its copy's count used — how far ahead of now
    /// its arrival is, in units of a request under either contract — the same ahead under the
    /// new one, and a unit more, since each conversion of `now` may be a unit late: a key
    /// passed back and forth between two contracts never gives room back. A count beyond the
    /// new bucket is owed, paid back at the new rate. The cycle's allowance, the hits not
    /// reported and when the earliest was admitted, the sharing heard of and the last
    /// request are counts and times, and carry as they are.
    fn carried(terms: Arc<Terms>, now: u64, old: &Self, fields: Fields) -> Self {
        let mut made = Self::with_terms(old.key.clone(), terms, now);
        let (from, to) = (&old.terms.bucket, &made.terms.bucket);
        let ahead = Rate::ahead(fields.arrival, from.units(now));
        let arrival = if ahead == 0 {
            Rate::full(to.units(now))
        } else {
            to.units(now).wrapping_add(ahead + 1) & crate::rate::MASK
        };
        made.word = AtomicU128::new(
            Fields {
                arrival,
                closed: false,
                ..fields
            }
            .pack(),
        );
        made.record = AtomicU32::new(old.record.load(Ordering::Acquire));
        made.others = AtomicU64::new(old.others.load(Ordering::Acquire));
        made.last_request = AtomicU64::new(old.last_request.load(Ordering::Relaxed));
        made.started = AtomicU64::new(old.started.load(Ordering::Relaxed));
        made
    }

    /// Claims its signal ([`Outcome::signal`]) for a worker to hand the transport: false if
    /// one is on its way already, which carries this one too — the transport takes the
    /// claim ([`Participant::on_signals`]) before it visits the key, and the swap's acquire
    /// there sees whatever a worker did before it found the claim taken. A worker that
    /// cannot hand its claim over gives it back ([`Self::unclaim_signal`]) before asking for
    /// a scan instead, so that no key stays claimed with nothing on its way.
    pub fn claim_signal(&self) -> bool {
        !self.signalled.swap(true, Ordering::AcqRel)
    }

    /// Gives back a claim on its signal: its signal is no longer on its way.
    pub fn unclaim_signal(&self) {
        self.signalled.swap(false, Ordering::AcqRel);
    }

    /// Its key.
    #[must_use]
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// Its contract.
    #[must_use]
    pub fn contract(&self) -> Contract {
        self.terms.contract
    }

    /// Whether it is closed: evicted or replaced, never to decide again, a worker holding
    /// it to drop it.
    #[must_use]
    pub fn closed(&self) -> bool {
        self.snapshot().closed
    }

    /// Compare-and-swap attempts on it that went round again, all told.
    #[must_use]
    pub fn retries(&self) -> u64 {
        self.retries.load(Ordering::Relaxed)
    }

    fn advance(&self) -> Advance {
        Advance {
            cycle: self.terms.cycle,
            refill: self.terms.refill,
            refill_units: self.terms.refill_units,
            others: self.others.load(Ordering::Acquire),
            record: self.record.load(Ordering::Acquire),
        }
    }

    /// Applies `change` to the word until it holds, the cycle advanced first if it is due:
    /// `change` says the new fields, or none to leave the word as it is.
    fn update(&self, now: u64, mut change: impl FnMut(Fields) -> Option<Fields>) -> Option<Fields> {
        // The record read before the word, so that it is no later than the word's cycle.
        let advance = self.advance();
        let mut current = self.word.load(Ordering::Acquire);
        loop {
            let before = Fields::unpack(current);
            // Whether this advances the cycle: by the step, not by the 16-bit number, which
            // a gap of a multiple of its range leaves as it was.
            let moved = word::step(before.cycle, advance.record, now, advance.cycle) != Step::Same;
            let fields = if moved {
                word::advanced(&self.terms.bucket, before, advance, now)
            } else {
                before
            };
            let changed = change(fields)?;
            match self.word.compare_exchange_weak(
                current,
                changed.pack(),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let record = word::record_of(now, advance.cycle);
                    // Changed once every few hundred cycles: read first, written then.
                    if moved && self.record.load(Ordering::Relaxed) < record {
                        self.record.fetch_max(record, Ordering::AcqRel);
                    }
                    return Some(changed);
                }
                Err(seen) => {
                    if seen != current {
                        self.retries.fetch_add(1, Ordering::Relaxed);
                    }
                    current = seen;
                }
            }
        }
    }

    /// What it says of a request at `now`, from its word as it is, its cycle advanced if
    /// that is due, nothing written: room, none, or closed.
    fn look(&self, now: u64) -> Taken {
        let fields = word::advanced(&self.terms.bucket, self.snapshot(), self.advance(), now);
        if fields.closed {
            Taken::Closed
        } else if self.has_room(fields, now) {
            Taken::Done
        } else {
            Taken::Refused
        }
    }

    fn has_room(&self, fields: Fields, now: u64) -> bool {
        fields.left > 0
            && self
                .terms
                .bucket
                .admits(fields.arrival, self.terms.bucket.units(now))
    }

    /// Takes one request's worth at `now` if it has room, in one compare-and-swap. Taking
    /// does not count as the key's use: a request's arrival does ([`decide`] marks it).
    /// With whether it started the key's count: an admission counted where none was, read
    /// from the compare-and-swap that took it, never from an attempt.
    fn take(&self, now: u64) -> (Taken, bool) {
        let mut why = Taken::Refused;
        let mut was = 0;
        let taken = self.update(now, |fields| {
            was = fields.unreported;
            why = if fields.closed {
                Taken::Closed
            } else if self.has_room(fields, now) {
                return Some(self.charged(fields, now));
            } else {
                Taken::Refused
            };
            None
        });
        match taken {
            Some(taken) => (Taken::Done, was == 0 && taken.unreported > 0),
            None => (why, false),
        }
    }

    /// Charges one request at `now`, room or none, once a read of every key of the request
    /// found room ([`decide`]): a charge that finds the room taken since admits one more
    /// than the key has, never refuses one within it. A closed entry is left as it is, the
    /// hit never reported: it was idle for two refill times before it closed. Whether it
    /// started the key's count, as [`Self::take`].
    fn charge(&self, now: u64) -> bool {
        let mut was = 0;
        let charged = self.update(now, |fields| {
            was = fields.unreported;
            (!fields.closed).then(|| self.charged(fields, now))
        });
        charged.is_some_and(|fields| was == 0 && fields.unreported > 0)
    }

    /// `fields` with one request charged at `now`: the bucket, the cycle's allowance and
    /// the count, the count's start noted if it had none. The allowance and the count each
    /// stop at their ends rather than wrap: a charge past the allowance only a race gives,
    /// and the count is one the transport never lets fill.
    fn charged(&self, fields: Fields, now: u64) -> Fields {
        if fields.unreported == 0 {
            self.started.store(now, Ordering::Relaxed);
        }
        Fields {
            arrival: Rate::charge(fields.arrival, self.terms.bucket.units(now), 1),
            left: fields.left.saturating_sub(1),
            unreported: (fields.unreported + 1).min(word::MOST_UNREPORTED),
            ..fields
        }
    }

    /// Marks a request's arrival at `now`, a request being its use whether it is admitted or
    /// not: whether it brought the key back into use, a refill time and more after the last.
    fn arrive(&self, now: u64) -> bool {
        let last = self.last_request.swap(now, Ordering::Relaxed);
        now.saturating_sub(last) > self.terms.hold
    }

    /// Takes what was admitted and not yet drained, in one compare-and-swap that leaves the
    /// rest — the bucket, the allowance — as they are, its cycle advanced first if due: the
    /// count, for the transport's ledger, and when the earliest of it was admitted.
    fn drain(&self, now: u64) -> (u64, u64) {
        let mut count = 0;
        self.update(now, |fields| {
            count = fields.unreported;
            Some(Fields {
                unreported: 0,
                ..fields
            })
        });
        // After the compare-and-swap, whose acquire sees the time written before the one
        // that started the count.
        let started = self.started.load(Ordering::Relaxed);
        (count, started)
    }

    /// How long from `now` it waits to admit a request, if it would refuse one: its
    /// bucket's refill to one, or, with room but the cycle's allowance spent, the cycle.
    #[must_use]
    pub fn wait(&self, now: u64) -> Option<u64> {
        let fields = word::advanced(
            &self.terms.bucket,
            Fields::unpack(self.word.load(Ordering::Acquire)),
            self.advance(),
            now,
        );
        let units = self.terms.bucket.units(now);
        match self.terms.bucket.wait(fields.arrival, units) {
            Some(wait) => Some(wait),
            None if fields.left == 0 => Some(self.terms.cycle),
            None => None,
        }
    }

    fn snapshot(&self) -> Fields {
        Fields::unpack(self.word.load(Ordering::Acquire))
    }
}

/// A worker deciding a request under `entries` at `now`, all or none, as local mode does:
/// one key taken in one compare-and-swap if it has room; several read, then, if every one
/// has room, each charged. Requests racing for a key's last room under several keys may
/// both be admitted, one more than it has; none is refused within its limits. Refused if a
/// key has no room; for the transport if one is closed.
pub fn decide(entries: &[&Entry], now: u64) -> Outcome {
    let mut outcome = Outcome {
        local: Local::Admit,
        signal: 0,
    };
    if let [entry] = entries {
        let back = entry.arrive(now);
        let (taken, started) = entry.take(now);
        outcome.local = local(taken);
        outcome.signal = u64::from(back || started);
        return outcome;
    }
    // Every key counts as used, whichever refuses first, as `DataPlane` has it: a key not
    // marked would not be polled, and its copy would go cold.
    for (at, entry) in entries.iter().enumerate() {
        if entry.arrive(now) {
            outcome.signal |= bit(at);
        }
    }
    // Every key read first, nothing written; then, every one with room, each charged.
    for entry in entries {
        let taken = entry.look(now);
        if taken != Taken::Done {
            outcome.local = local(taken);
            return outcome;
        }
    }
    for (at, entry) in entries.iter().enumerate() {
        if entry.charge(now) {
            outcome.signal |= bit(at);
        }
    }
    outcome
}

/// The signal bit of the `at`th key: none past the 64th, which a request never has (the
/// proxy's limits are marked by a 64-bit mask).
fn bit(at: usize) -> u64 {
    u32::try_from(at)
        .ok()
        .and_then(|at| 1u64.checked_shl(at))
        .unwrap_or(0)
}

/// What a worker makes of what a key says.
fn local(taken: Taken) -> Local {
    match taken {
        Taken::Done => Local::Admit,
        Taken::Refused => Local::Refuse,
        Taken::Closed => Local::Ask,
    }
}

/// Those of `entries` that would refuse a request at `now`, by position, each with how
/// long it waits.
pub fn waits<'a>(entries: &'a [&'a Entry], now: u64) -> impl Iterator<Item = (usize, u64)> + 'a {
    entries
        .iter()
        .enumerate()
        .filter_map(move |(at, entry)| Some((at, entry.wait(now)?)))
}

/// What the transport keeps of a key besides its entry: the protocol's bookkeeping, which
/// no worker touches.
struct Tracked<P, K> {
    entry: Arc<Entry>,
    owner: Option<P>,
    /// What the routing keeps of the key, made as it was first kept.
    routed: K,
    sent: u64,
    seen: u64,
    /// Batches sent and not yet seen applied.
    unacknowledged: Unacknowledged,
    /// The ledger: admitted and not yet sent, drained from the entry's count, still to go
    /// to the owner.
    unsent: u64,
    /// When the earliest of it was admitted.
    unsent_since: u64,
    heard: Heard,
    /// The latest exchange started before its entry was replaced under other numbers, until
    /// one started after is answered: the owner answered those under the old ones, and their
    /// buckets are not taken (#690).
    replaced: Fence,
    flags: Flags,
}

impl<P, K> Tracked<P, K> {
    /// Its ledger's hits, as a report numbered after the last, sent at `now`: `None` if
    /// there are none, or [`MOST_UNACKNOWLEDGED`] are out already and they wait.
    fn report_unsent(&mut self, now: u64, spare: &mut Spare) -> Option<BatchEntry> {
        let unsent = self.unsent;
        if unsent == 0 || self.unacknowledged.as_slice().len() >= MOST_UNACKNOWLEDGED {
            return None;
        }
        self.unsent = 0;
        self.sent += 1;
        let unseen = Unseen {
            sequence: self.sent,
            count: unsent,
            admitted: self.unsent_since,
            first: now,
            last: now,
        };
        self.unacknowledged.push(unseen, spare);
        Some(BatchEntry {
            key: self.entry.key.clone(),
            contract: self.entry.terms.contract,
            report: unseen.report(self.seen, now),
        })
    }

    /// `count` more in the ledger, the earliest of them admitted at `since`.
    fn unsent_more(&mut self, count: u64, since: u64) {
        if count == 0 {
            return;
        }
        self.unsent_since = if self.unsent == 0 {
            since
        } else {
            self.unsent_since.min(since)
        };
        self.unsent += count;
    }

    fn idle(&self, now: u64) -> bool {
        let fields = self.entry.snapshot();
        let last = self.entry.last_request.load(Ordering::Relaxed);
        fields.unreported == 0
            && self.unsent == 0
            && self.unacknowledged.is_empty()
            && now.saturating_sub(last) > 2 * self.entry.terms.hold
    }
}

/// An exchange's number, the low 48 bits of it, in six bytes that sit beside a key's flags
/// where the eight of a whole number would make its block a size larger: 0 for none.
/// Wrapping takes 2^47 exchanges, centuries at thousands a second.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Fence([u8; 6]);

/// A key's flags, in the one byte beside its fence that keeps its block a size smaller than
/// a byte for each would.
#[derive(Clone, Copy, Debug, Default)]
struct Flags(u8);

impl Flags {
    /// Scheduled, whether it is to be visited at the next cycle.
    const QUEUED: u8 = 1;
    /// Whether it is among the keys left out of their owners' pieces, to be visited first at
    /// the next cycle.
    const LEFT_OUT: u8 = 1 << 1;
    /// Whether the poll that follows its latest report has come due and is yet to be sent
    /// ([`POLL_AFTER_CYCLES`]).
    const POLL_DUE: u8 = 1 << 2;

    fn has(self, flag: u8) -> bool {
        self.0 & flag != 0
    }

    fn set(&mut self, flag: u8, on: bool) {
        if on {
            self.0 |= flag;
        } else {
            self.0 &= !flag;
        }
    }

    /// Whether `flag` was set, cleared.
    fn take(&mut self, flag: u8) -> bool {
        let had = self.has(flag);
        self.set(flag, false);
        had
    }
}

impl Fence {
    const MASK: u64 = (1 << 48) - 1;

    /// At `exchange`: none if it is 0, as before the first, which holds nothing back.
    fn at(exchange: u64) -> Self {
        let bytes = (exchange & Self::MASK).to_le_bytes();
        Self([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]])
    }

    fn get(self) -> u64 {
        let [a, b, c, d, e, f] = self.0;
        u64::from_le_bytes([a, b, c, d, e, f, 0, 0])
    }

    /// Whether an answer to `exchange` is held back: the fence is set, and `exchange` is not
    /// after it.
    fn holds_back(self, exchange: u64) -> bool {
        let fence = self.get();
        let after = (exchange & Self::MASK).wrapping_sub(fence) & Self::MASK;
        fence != 0 && !(1..1 << 47).contains(&after)
    }
}

/// A list of a key's unacknowledged batches, behind a pointer.
#[allow(
    clippy::box_collection,
    reason = "a pointer in every key's slot, rather than a list's three words, for what is rarely there"
)]
type List = Box<Vec<Unseen>>;

/// A piece of what is to go to one pod: its batch, and beside each entry, in step, its key's
/// hash and the routing's key of it.
type Piece<K> = (Batch, Vec<(u64, K)>);

/// A key's batches sent and not yet seen applied, in the order sent. Between cycles there
/// are almost never any, so a key holds no room for them then: a pointer in its slot, the
/// list taken when a batch is sent and given back once every batch is seen applied, rather
/// than a list's room kept for the key's life.
#[derive(Default)]
struct Unacknowledged(Option<List>);

impl Unacknowledged {
    fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    fn as_slice(&self) -> &[Unseen] {
        self.0.as_deref().map_or(&[], Vec::as_slice)
    }

    fn as_mut_slice(&mut self) -> &mut [Unseen] {
        self.0.as_deref_mut().map_or(&mut [], Vec::as_mut_slice)
    }

    /// What its list takes, as mimalloc allocates it.
    fn bytes(&self) -> u64 {
        self.0.as_deref().map_or(0, |list| {
            allocation(size_of::<Vec<Unseen>>(), align_of::<Vec<Unseen>>())
                + vec::<Unseen>(list.capacity())
        })
    }

    /// Adds `unseen`, last, a list taken from `spare` if it has to be made, which counts what
    /// the list grew by.
    fn push(&mut self, unseen: Unseen, spare: &mut Spare) {
        // It takes more only as it is made or outgrows its room, seldom.
        let grows = self
            .0
            .as_deref()
            .is_none_or(|list| list.len() == list.capacity());
        let before = if grows { self.bytes() } else { 0 };
        self.0.get_or_insert_with(|| spare.take()).push(unseen);
        if grows {
            spare.held += self.bytes() - before;
        }
    }

    /// Lets go of the batches seen applied, those numbered up to `seen`; of the list too,
    /// to `spare`, if that was all of them.
    fn acknowledge(&mut self, seen: u64, spare: &mut Spare) {
        if let Some(list) = &mut self.0 {
            list.retain(|unseen| unseen.sequence > seen);
            if list.is_empty() {
                spare.let_go(self);
                if let Some(list) = self.0.take() {
                    spare.give(list);
                }
            }
        }
    }
}

/// Lists of unacknowledged batches given back, for keys to take rather than the allocator
/// making and freeing one for nearly every batch a key sends: at most `SPARE_LISTS`, each
/// with room for one batch, which is almost always all a list holds. Beside them, what the
/// lists keys hold take, counted here as each is made, grows and goes: next to nothing while
/// the service answers, and about as much as the rest of a key while it is out of reach, each
/// busy key then holding as many reports as it may ([`MOST_UNACKNOWLEDGED`]). The lists kept
/// here, some 80 KB at most, are not counted.
#[derive(Default)]
struct Spare {
    lists: Vec<List>,
    /// The bytes of the lists keys hold ([`Unacknowledged::bytes`]).
    held: u64,
}

/// The most lists [`Spare`] keeps.
const SPARE_LISTS: usize = 1_024;

impl Spare {
    fn take(&mut self) -> List {
        self.lists
            .pop()
            .unwrap_or_else(|| Box::new(Vec::with_capacity(1)))
    }

    /// `list` leaves the count, a key's no longer: every report acknowledged, or its key gone.
    fn let_go(&mut self, list: &Unacknowledged) {
        self.held = self.held.saturating_sub(list.bytes());
    }

    /// Keeps `list`, empty, unless it has more room than one batch's or enough are kept.
    fn give(&mut self, list: List) {
        if list.capacity() == 1 && self.lists.len() < SPARE_LISTS {
            self.lists.push(list);
        }
    }
}

/// When a key's copy was last heard of from its owner, if it has been, in eight bytes rather
/// than an option's sixteen, as the service pod keeps a data plane's last admission: one
/// past the time, 0 if never.
#[derive(Clone, Copy, Debug, Default)]
struct Heard(u64);

impl Heard {
    /// Heard of at `at`.
    fn at(at: u64) -> Self {
        Self(at.saturating_add(1))
    }

    /// When, if ever.
    fn get(self) -> Option<u64> {
        self.0.checked_sub(1)
    }
}

/// The answer whose buckets were last taken from a pod.
struct LastTaken {
    /// Its pod's life and number ([`Reply::life`]).
    life: u64,
    number: u64,
    /// The latest exchange started with the pod when the first answer of that life was
    /// taken: any up to it may have reached an earlier life, none after it can.
    fence: u64,
}

/// Whether `a` comes after `b`, both counted up and wrapping: true while they are less than
/// half the range apart, which `u64` counts never come near.
fn later(a: u64, b: u64) -> bool {
    a.wrapping_sub(b).cast_signed() > 0
}

/// The first time `entry`'s key may be idle enough to evict ([`Tracked::idle`]), from its
/// last request.
fn idle_at(entry: &Entry) -> u64 {
    entry
        .last_request
        .load(Ordering::Relaxed)
        .saturating_add(2 * entry.terms.hold)
        .saturating_add(1)
}

/// What an entry of `key` takes in memory, the block holding its counts and the one holding
/// its key as mimalloc allocates them, with its eviction time: what a participant counts a key
/// as taking beside the tables it is in, its own and its registry's and workers' handles',
/// counted as allocated ([`Participant::tables`]), and beside the block of what it keeps of
/// the key while it keeps it; and all that is left of a key no longer kept while that time
/// keeps its entry, scheduled.
#[must_use]
pub fn entry_bytes(key: &[u8]) -> u64 {
    arc::<Entry>() + allocation(key.len(), 1) + size_of::<Due>() as u64
}

/// The process's side of the protocol: one participant, its keys shared with its workers,
/// reaching the service's pods by `R`: today's by the view unless said.
pub struct Participant<S, R: Routing> {
    id: PlaneId,
    registry: Arc<Registry<S>>,
    cycle: u64,
    routing: R,
    /// What its keys are hashed by, as `keys` hashes them: for a visit to hash one while
    /// they are walked.
    hasher: S,
    /// By each key's hash, so that the key's bytes are kept once, in its entry.
    keys: Keys<S, R::Pod, R::Key>,
    /// Batches numbered, over every key: a key made again numbers its own from here, past
    /// every number an earlier life of it used.
    numbered: u64,
    /// What is to go to each pod.
    queued: BTreeMap<R::Pod, Queued<(u64, R::Key)>>,
    /// With one exchange in flight to a pod at a time: the pods that have one, since when.
    one_in_flight: bool,
    sending: BTreeMap<R::Pod, u64>,
    /// The number of the latest exchange started with each pod: with one in flight, the
    /// one whose answer or failure ends it.
    latest: BTreeMap<R::Pod, u64>,
    exchanges: u64,
    /// The answer whose buckets were last taken from each pod: an answer's are taken only
    /// if it is later.
    taken: BTreeMap<R::Pod, LastTaken>,
    /// Since when each pod has left a batch unanswered, sent with entries: cleared by its
    /// next reply of its own, a relayed one not. Past four cycles, its keys go through
    /// another pod as well ([`Routing::through`]).
    unanswered: BTreeMap<R::Pod, u64>,
    /// Answers whose buckets were not taken, a later one from the pod taken already.
    late: u64,
    /// The latest time it was given: an exchange's start.
    last_now: u64,
    polls: u64,
    /// How long an exchange may go unanswered before it is taken as failed.
    exchange_timeout: u64,
    /// By pod the routing names: its exchanges taken as failed for going unanswered that
    /// long, all told.
    timed_out: BTreeMap<R::Pod, u64>,
    capacity: u64,
    /// The bytes of the keys it keeps, each its entry and its block ([`Self::key_bytes`]).
    holding: u64,
    /// The entries no longer kept — replaced, evicted or idle — while anything else may hold
    /// them, their eviction time or a worker's handles: kept until nothing does, so that they
    /// count until they are freed ([`Self::release`]).
    gone: chunked::List<Arc<Entry>>,
    /// Their bytes, as [`entry_bytes`] counts them.
    gone_held: u64,
    /// The bytes of every entry made, all told.
    made: u64,
    /// The bytes of entries made lately, which bound the room eviction leaves.
    lately: Lately,
    /// Scheduled, how many eviction times, in `evictions`, are of entries no longer kept,
    /// which they hold until they come or are dropped ([`Self::drop_stale`]).
    stale: u64,
    evicted: u64,
    /// Hits given up without being seen applied, all told ([`Self::forgiven`]).
    forgiven: u64,
    /// Lists of unacknowledged batches given back, for keys to take, and what those keys
    /// hold take.
    spare: Spare,
    /// Whether each cycle visits only the keys that need it, rather than every key.
    scheduled: bool,
    /// Scheduled, the keys to visit at the next cycle, each once ([`Tracked::queued`]).
    runnable: Vec<Handle>,
    /// Empty, the list `runnable` is swapped with each cycle: two kept, with their room,
    /// rather than one made for every cycle, so that neither is grown from nothing or freed
    /// again, a large block's growth and freeing holding up the workers (06 §4).
    next_runnable: Vec<Handle>,
    /// Scheduled, when each key may next be idle enough to evict: one for each key, a later
    /// one put back in its place when one comes due early; and one for each entry replaced
    /// or evicted, until it comes or is dropped ([`Self::stale`]), holding the entry.
    evictions: MinHeap<Due>,
    /// When the poll after each report sent in the last few cycles is due
    /// ([`POLL_AFTER_CYCLES`]): as many as the reports sent in that time, however many keys
    /// are held. Made with its first chunk, so that what it is counted as taking does not
    /// jump at the first report.
    polls_after: MinHeap<PollDue, POLL_CHUNK>,
    /// Keys visited, all told.
    visits: u64,
    /// The keys the last cycle left out of their owners' pieces, to be visited first at the
    /// next ([`PIECE_BYTES`](super::PIECE_BYTES)).
    left_out: Vec<Handle>,
    /// Empty, the list `left_out` is swapped with each cycle, as `next_runnable` is.
    spare_left_out: Vec<Handle>,
    /// Keys left out of their owners' pieces, all told: a visit each.
    keys_left_out: u64,
}

/// When an entry's key is next to be looked at for eviction.
struct Due {
    at: u64,
    entry: Arc<Entry>,
}

impl PartialEq for Due {
    fn eq(&self, other: &Self) -> bool {
        self.at == other.at
    }
}

impl Eq for Due {}

impl PartialOrd for Due {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Due {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.at.cmp(&other.at)
    }
}

/// When the poll after a key's report is due: the key by its hash, as its answers name it,
/// and the report by its number. It holds no entry, which would keep a key evicted meanwhile
/// from being freed until it came.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct PollDue {
    at: u64,
    hash: u64,
    report: u64,
}

/// Polls' times, 24 bytes each, to a chunk of 65,520 bytes: mimalloc's 64 KiB class, as the
/// eviction times' (`chunked`).
const POLL_CHUNK: usize = 2_730;

/// What visiting a key in a cycle reads and writes besides the key.
struct Visit<'a, S, R: Routing> {
    now: u64,
    resend_after: u64,
    /// How long a key's owner may go unanswered before it is cut off from it
    /// ([`cut_off_from_owner`]).
    cut_off_after: u64,
    /// How long after a key's report its poll is due ([`POLL_AFTER_CYCLES`]).
    poll_after: u64,
    /// When keys' polls are due ([`Participant::polls_after`]).
    polls_after: &'a mut MinHeap<PollDue, POLL_CHUNK>,
    hasher: &'a S,
    routing: &'a R,
    unanswered: &'a BTreeMap<R::Pod, u64>,
    sending: &'a BTreeMap<R::Pod, u64>,
    queued: &'a mut BTreeMap<R::Pod, Queued<(u64, R::Key)>>,
    numbered: &'a mut u64,
    /// Hits given up without being seen applied, all told ([`Participant::forgiven`]).
    forgiven: &'a mut u64,
    spare: &'a mut Spare,
    cut_off: bool,
    /// Whether the key last visited was left out of its owner's piece, wholly or in part.
    left_out: bool,
    /// Keys left out so, all told.
    keys_left_out: u64,
}

impl<S: BuildHasher, R: Routing> Visit<'_, S, R> {
    /// The pod to send `tracked`'s key through as well as to `owner` at `now`: the
    /// routing's, once `owner` has left a batch unanswered for as long as a report waits to
    /// be sent again. Sent both ways, a report is applied once, by its number.
    fn through(&self, tracked: &Tracked<R::Pod, R::Key>, owner: R::Pod) -> Option<R::Pod> {
        let since = self.unanswered.get(&owner)?;
        if self.now.saturating_sub(*since) < self.resend_after {
            return None;
        }
        let hash = keys::hash(self.hasher, &tracked.entry.key);
        self.routing
            .through(hash, tracked.routed, owner)
            .filter(|through| *through != owner)
    }

    /// The cycle's work on one key, as `DataPlane::on_cycle` does it on each: its count
    /// drained into the ledger, its reports sent or sent again, and its poll after a report,
    /// come due, if it is in use with nothing to report. Whether it needs visiting at the
    /// next cycle too: a ledger it could not send, its owner's exchange in flight or its piece
    /// full; reports not yet acknowledged. A key its owner's piece
    /// has no room for is treated as one whose owner is busy: what it has not sent stays in
    /// its ledger, unnumbered, and reports due to go again stay due.
    fn key(&mut self, tracked: &mut Tracked<R::Pod, R::Key>) -> bool {
        let now = self.now;
        // What was admitted drained into the ledger, every key's, with an owner to send it
        // to or not, so that no count fills.
        let (count, started) = tracked.entry.drain(now);
        tracked.unsent_more(count, started);
        let entry = &tracked.entry;
        let key = &entry.key;
        let hold = entry.terms.hold;
        let oldest = tracked.unacknowledged.as_slice().first();
        let oldest = oldest.map(|unseen| unseen.first);
        if cut_off_from_owner(tracked.heard.get(), oldest, self.cut_off_after, now) {
            entry.others.store(0, Ordering::Release);
        }
        let Some(owner) = tracked.owner else {
            // No owner to poll.
            tracked.flags.set(Flags::POLL_DUE, false);
            return false;
        };
        let free = |pod: &R::Pod| !self.sending.contains_key(pod);
        let through = self.through(tracked, owner).filter(free);
        // Its owner has an exchange in flight: what is admitted stays in the ledger, and
        // the exchange's answer refreshes the copy; but for an owner gone unanswered, whose
        // key goes through another pod meanwhile.
        let (to, also) = if free(&owner) {
            (owner, through)
        } else if let Some(through) = through {
            (through, None)
        } else {
            return true;
        };
        // Ages count back from now, as the batch its entries join is made: every batch waiting
        // was made at a time this data plane was given, and time does not go back.
        let mut entries = Vec::new();
        let mut room = self.queued.get(&to).map_or_else(Room::new, Queued::room);
        let bytes = encoded_entry_bytes(key.len());
        let mut left_out = false;
        for unseen in tracked.unacknowledged.as_mut_slice() {
            *self.forgiven += unseen.empty_if_stale(hold, now);
        }
        let mut reported = false;
        let mut fresh = false;
        for unseen in tracked.unacknowledged.as_mut_slice() {
            if now - unseen.last >= self.resend_after {
                if !room.take(bytes) {
                    left_out = true;
                    break;
                }
                unseen.last = now;
                entries.push(BatchEntry {
                    key: key.clone(),
                    contract: entry.terms.contract,
                    report: unseen.report(tracked.seen, now),
                });
                reported = true;
            }
        }
        let pending = tracked.unsent > 0;
        // Not ahead of its own reports left out.
        if pending && (left_out || !room.take(bytes)) {
            left_out = true;
        } else if let Some(report) = tracked.report_unsent(now, self.spare) {
            *self.numbered += 1;
            entries.push(report);
            reported = true;
            fresh = true;
        }
        let entry = &tracked.entry;
        let key = &entry.key;
        let last = entry.last_request.load(Ordering::Relaxed);
        let in_use = now.saturating_sub(last) <= hold || !tracked.unacknowledged.is_empty();
        let poll_due = tracked.flags.has(Flags::POLL_DUE);
        if !reported && in_use && poll_due {
            if room.take(bytes) {
                entries.push(BatchEntry {
                    key: key.clone(),
                    contract: entry.terms.contract,
                    report: Report::Poll,
                });
            } else {
                left_out = true;
            }
        }
        // Its poll sent, or not needed: a report sent again at the same visit is answered as
        // one would be, and a key no longer in use has a full bucket at its owner too. Left
        // out of its owner's piece, it stays due, for the next cycle's first visits.
        if poll_due && !left_out {
            tracked.flags.set(Flags::POLL_DUE, false);
        }
        self.cut_off |= in_use
            && tracked
                .heard
                .get()
                .is_none_or(|heard| now - heard >= self.resend_after);
        if !entries.is_empty() {
            // Hashed once a visit, for every entry it queues.
            let keyed = (keys::hash(self.hasher, key), tracked.routed);
            // A report's answer is made as it reaches the owner, perhaps before the other
            // data planes' reports of the same moments: a poll a few cycles on hears them, put
            // off by any report before then (#137).
            if fresh {
                self.polls_after.push(PollDue {
                    at: now.saturating_add(self.poll_after),
                    hash: keyed.0,
                    report: tracked.sent,
                });
            }
            if let Some(also) = also {
                let queued = self.queued.entry(also).or_default().at(now);
                for entry in &entries {
                    queued.push_keyed(entry.clone(), keyed);
                }
            }
            let queued = self.queued.entry(to).or_default().at(now);
            for entry in entries {
                queued.push_keyed(entry, keyed);
            }
        }
        self.left_out = left_out;
        self.keys_left_out += u64::from(left_out);
        !tracked.unacknowledged.is_empty() || left_out
    }

    /// Visits `tracked`, `handle`'s, and lists it to go first at the next cycle if it was
    /// left out of its owner's piece; or else, `scheduled`, to visit then if it needs it.
    fn listed(
        &mut self,
        handle: Handle,
        tracked: &mut Tracked<R::Pod, R::Key>,
        scheduled: bool,
        left_out: &mut Vec<Handle>,
        next: &mut Vec<Handle>,
    ) {
        let again = self.key(tracked);
        tracked.flags.set(Flags::LEFT_OUT, self.left_out);
        tracked.flags.set(Flags::QUEUED, scheduled && again);
        if self.left_out {
            left_out.push(handle);
        } else if tracked.flags.has(Flags::QUEUED) {
            next.push(handle);
        }
    }
}

/// `handle`'s key, if it is still the one the handle was made for.
fn listed<'a, S: BuildHasher, P, K>(
    keys: &'a mut Keys<S, P, K>,
    handle: &Handle,
) -> Option<&'a mut Tracked<P, K>> {
    keys.get_mut(&handle.0.key)
        .filter(|tracked| Arc::ptr_eq(&tracked.entry, &handle.0))
}

/// Queues `tracked` to be visited at the next cycle, unless it is already.
fn queue<P, K>(tracked: &mut Tracked<P, K>, runnable: &mut Vec<Handle>) {
    if !tracked.flags.has(Flags::QUEUED) {
        tracked.flags.set(Flags::QUEUED, true);
        runnable.push(Handle::new(Arc::clone(&tracked.entry)));
    }
}

impl<S: BuildHasher + Clone, R: Routing> Participant<S, R> {
    /// The participant `id` sending every `cycle` nanoseconds, reaching the service by
    /// `routing`, its maps and keys hashed by `hasher`; `None` without native 128-bit
    /// atomics.
    #[must_use]
    pub fn new(id: PlaneId, cycle: u64, routing: R, hasher: S) -> Option<Self> {
        if !crate::supported() {
            return None;
        }
        Some(Self {
            id,
            registry: Arc::new(Registry::new(hasher.clone())),
            cycle: cycle.max(1),
            routing,
            hasher: hasher.clone(),
            keys: Keys::new(hasher),
            numbered: 0,
            queued: BTreeMap::new(),
            one_in_flight: false,
            sending: BTreeMap::new(),
            latest: BTreeMap::new(),
            exchanges: 0,
            taken: BTreeMap::new(),
            unanswered: BTreeMap::new(),
            late: 0,
            last_now: 0,
            polls: 0,
            exchange_timeout: RESEND_AFTER_CYCLES * cycle.max(1),
            timed_out: BTreeMap::new(),
            capacity: u64::MAX,
            holding: 0,
            gone: chunked::List::new(),
            gone_held: 0,
            made: 0,
            lately: Lately::default(),
            stale: 0,
            evicted: 0,
            forgiven: 0,
            spare: Spare::default(),
            scheduled: false,
            runnable: Vec::new(),
            next_runnable: Vec::new(),
            evictions: MinHeap::new(),
            polls_after: MinHeap::with_chunk(),
            visits: 0,
            left_out: Vec::new(),
            spare_left_out: Vec::new(),
            keys_left_out: 0,
        })
    }

    /// Each cycle visits only the keys that need it — those its workers signalled
    /// ([`Self::on_signals`]), those with work outstanding, and those whose eviction is due
    /// — rather than every key, so that quiet keys cost nothing between their uses. A key
    /// not visited has its cycle advanced when it is next taken from, by the rule for a gap:
    /// one share of the bucket refilled from the time gone by. Off unless set: the
    /// comparison with `DataPlane`, which visits every
    /// key every cycle, is exact only then. Set before it holds any key.
    pub fn set_scheduled(&mut self, on: bool) {
        self.scheduled = on;
    }

    /// Keys its workers' decisions signalled ([`Outcome::signal`]): visited at the next
    /// cycle, each claim taken first ([`Entry::claim_signal`]) — the key queued already, or
    /// no longer kept, alike — so that a signal after it is sent anew. A scan leaves claims
    /// as they are: their signals are still on their way.
    pub fn on_signals(&mut self, entries: impl IntoIterator<Item = Arc<Entry>>) {
        for entry in entries {
            entry.unclaim_signal();
            if let Some(tracked) = self.keys.get_mut(&entry.key)
                && Arc::ptr_eq(&tracked.entry, &entry)
                && !tracked.flags.has(Flags::QUEUED)
            {
                tracked.flags.set(Flags::QUEUED, true);
                self.runnable.push(Handle::new(entry));
            }
        }
    }

    /// Keys visited, all told.
    #[must_use]
    pub fn visits(&self) -> u64 {
        self.visits
    }

    /// Keys left out of their owners' pieces, all told: a visit each that found no room
    /// for what the key had to send ([`PIECE_BYTES`](super::PIECE_BYTES)), which waited
    /// for the next.
    #[must_use]
    pub fn keys_left_out(&self) -> u64 {
        self.keys_left_out
    }

    fn run(&mut self, key: &[u8]) {
        if let Some(tracked) = self.keys.get_mut(key) {
            queue(tracked, &mut self.runnable);
        }
    }

    /// The hash of the key of `bytes`: what the keys are kept by, and what the cluster
    /// store's batches and answers name the key by. Under a keyed hasher, alike on every
    /// data plane sharing its key.
    #[must_use]
    pub fn hash(&self, bytes: &[u8]) -> u64 {
        self.keys.hash(bytes)
    }

    /// The routing it holds.
    #[must_use]
    pub fn routing(&self) -> &R {
        &self.routing
    }

    /// The pods that have left a batch unanswered, by `now`, for as long as a report waits
    /// to be sent again — four cycles — their keys going through another pod as well
    /// where the routing names one.
    pub fn unanswered(&self, now: u64) -> impl Iterator<Item = R::Pod> + '_ {
        let after = RESEND_AFTER_CYCLES * self.cycle;
        self.unanswered
            .iter()
            .filter(move |(_, since)| now.saturating_sub(**since) >= after)
            .map(|(pod, _)| *pod)
    }

    /// Its id.
    #[must_use]
    pub fn id(&self) -> PlaneId {
        self.id
    }

    /// Its registry of live entries, for its workers.
    #[must_use]
    pub fn registry(&self) -> Arc<Registry<S>> {
        Arc::clone(&self.registry)
    }

    /// How long an exchange may go unanswered before it is taken as failed, and the next
    /// batch goes ([`Self::set_one_in_flight`]): four cycles unless said otherwise. Over TCP
    /// a lost segment is sent again only after some 200 ms.
    pub fn set_exchange_timeout(&mut self, timeout: u64) {
        self.exchange_timeout = timeout.max(1);
    }

    /// One exchange in flight to a service pod at a time: while a pod has one, nothing new
    /// goes to it — what is admitted gathers in each key's ledger, and its keys are neither
    /// polled nor sent again (the exchange in flight refreshes them) — and the next batch
    /// goes once it is answered, or has failed ([`Self::exchanged`]), or has been out for
    /// the exchange timeout ([`Self::set_exchange_timeout`]). Off unless set: `DataPlane` sends every
    /// cycle, and the comparison with it is of the accounting.
    pub fn set_one_in_flight(&mut self, on: bool) {
        self.one_in_flight = on;
    }

    /// Exchange `exchange` with `pod` failed. Over if it is the one in flight; one given up
    /// already leaves the one that followed it in flight.
    pub fn exchanged(&mut self, pod: R::Pod, exchange: u64) {
        if self.latest.get(&pod) == Some(&exchange) {
            self.sending.remove(&pod);
        }
    }

    /// Answers that came after a later one from their pod, their buckets not taken, all
    /// told.
    #[must_use]
    pub fn late_answers(&self) -> u64 {
        self.late
    }

    /// `pod`'s exchanges taken as failed for going unanswered for the exchange timeout
    /// ([`Self::set_exchange_timeout`]), all told: each once, whether its answer comes
    /// later or it fails. Counted from none again once the routing no longer names it.
    #[must_use]
    pub fn timed_out(&self, pod: R::Pod) -> u64 {
        self.timed_out.get(&pod).copied().unwrap_or(0)
    }

    /// As `DataPlane::set_capacity`: the bytes its keys may hold, entries included.
    pub fn set_capacity(&mut self, bytes: u64) {
        self.capacity = bytes;
        self.registry
            .most_handles
            .store(bytes / HANDLES_SHARE, Ordering::Relaxed);
    }

    /// The bytes its keys take in memory: each key's entry ([`entry_bytes`]) and its list of
    /// batches not yet seen applied, with those of entries no longer kept until nothing holds
    /// them and the list of them, and the tables holding them ([`tables`](Self::tables)).
    #[must_use]
    pub fn holding(&self) -> u64 {
        self.holding + self.spare.held + self.gone_held + self.gone.bytes() + self.tables()
    }

    /// What the tables holding its keys take, as mimalloc allocates them: its own, of what it
    /// keeps of each key, its registry's and workers' handles' ([`Registry::tables`]), and the
    /// times the polls after its reports are due, one for each report sent in the last few
    /// cycles, in chunks of 64 KiB, the first made with the participant.
    #[must_use]
    pub fn tables(&self) -> u64 {
        self.keys.bytes() + self.registry.tables() + self.polls_after.bytes()
    }

    /// Keys evicted to stay within its capacity, all told.
    #[must_use]
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// Hits given up without being seen applied, all told, as `DataPlane::forgiven`: those of
    /// keys evicted for capacity, and those of reports not acknowledged within their key's
    /// refill time. At most what was lost, since an unacknowledged report may have been
    /// applied with its answer lost.
    #[must_use]
    pub fn forgiven(&self) -> u64 {
        self.forgiven
    }

    /// How many keys it holds.
    #[must_use]
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// The entries of `keys` it holds, for a worker to decide from itself from now on.
    #[must_use]
    pub fn entries(&self, keys: &[(&[u8], Contract)]) -> Vec<Arc<Entry>> {
        keys.iter()
            .filter_map(|(key, contract)| {
                let tracked = self.keys.get(key)?;
                (tracked.entry.terms.contract == *contract).then(|| Arc::clone(&tracked.entry))
            })
            .collect()
    }

    /// Makes sure `key` has a live entry under `contract`: a new key starts afresh, and so
    /// does one whose entry closed; one whose contract changed has its entry replaced by one
    /// that carries over what it held ([`Self::replace`]).
    fn ensure(&mut self, key: &[u8], contract: Contract, now: u64) {
        match self.keys.get(key) {
            Some(tracked) if !tracked.entry.snapshot().closed => {
                if tracked.entry.terms.contract != contract {
                    self.replace(key, contract, now);
                }
                return;
            }
            _ => {}
        }
        if let Some(old) = self.keys.remove(key) {
            close(&old.entry);
            self.spare.let_go(&old.unacknowledged);
            self.registry.remove(&old.entry);
            self.let_go(old.entry);
        }
        // A worker may have made the key's entry already: that one.
        let made = self
            .registry
            .find_or_make(key, contract, self.cycle, now)
            .map(|(entry, _)| entry);
        let entry = made.unwrap_or_else(|| {
            Arc::new(Entry::with_terms(
                key.into(),
                self.registry.terms(contract, self.cycle),
                now,
            ))
        });
        self.track(entry);
    }

    /// Replaces the live entry of `key`, kept under another contract, by one under `contract`
    /// carrying over what it held ([`Entry::carried`]), closed and replaced in one step with
    /// the workers racing it: a request a worker admits on the old entry before it closes is
    /// carried over, and one after it asks. What the participant keeps of the key stays —
    /// its ledger, reports out and their numbers, its owner — as do its reports queued and
    /// not yet sent, under the new contract: hits are a count, and the owner converts the key
    /// to it. Answers to exchanges started before are not taken for its bucket.
    fn replace(&mut self, key: &[u8], contract: Contract, now: u64) {
        let terms = self.registry.terms(contract, self.cycle);
        let exchanges = self.exchanges;
        let Some(tracked) = self.keys.get_mut(key) else {
            return;
        };
        let old = Arc::clone(&tracked.entry);
        let entry = self
            .registry
            .replace(&old, |fields| Entry::carried(terms, now, &old, fields));
        tracked.entry = Arc::clone(&entry);
        tracked.replaced = Fence::at(exchanges);
        let hash = self.keys.hash(key);
        for queued in self.queued.values_mut() {
            for (entry, (at, _)) in queued.entries.iter_mut().zip(&queued.keyed) {
                if *at == hash && *entry.key == *key {
                    entry.contract = contract;
                }
            }
        }
        // As let go of, but for what it took: its successor takes as much, and is held.
        if self.scheduled {
            self.stale += 1;
        }
        self.gone_held += entry_bytes(&old.key);
        self.gone.push(old);
        self.made += entry_bytes(key);
        if self.scheduled {
            self.evictions.push(Due {
                at: idle_at(&entry),
                entry,
            });
        }
    }

    /// A worker made `entry` in the registry ([`Registry::find_or_make`]): kept and reported
    /// from now on, as one this participant made — unless it is closed, or already kept.
    pub fn adopt(&mut self, entry: Arc<Entry>) {
        if entry.snapshot().closed
            || self
                .keys
                .get(&entry.key)
                .is_some_and(|tracked| Arc::ptr_eq(&tracked.entry, &entry))
        {
            return;
        }
        if let Some(old) = self.keys.remove(&entry.key) {
            close(&old.entry);
            self.spare.let_go(&old.unacknowledged);
            self.let_go(old.entry);
        }
        self.track(entry);
    }

    /// What a key it keeps takes beside its tables: its entry ([`entry_bytes`]), and the block
    /// of what it keeps of the key, which its table's slot points to (#613).
    fn key_bytes(key: &[u8]) -> u64 {
        entry_bytes(key) + Keys::<S, R::Pod, R::Key>::KEY_BYTES
    }

    /// Takes `entry`, no longer kept and its eviction time, if any, still scheduled, off what it
    /// holds and onto what it has let go of, counted there until nothing else holds it.
    fn let_go(&mut self, entry: Arc<Entry>) {
        if self.scheduled {
            self.stale += 1;
        }
        self.let_go_unscheduled(entry);
    }

    /// The same for an entry no eviction time holds.
    fn let_go_unscheduled(&mut self, entry: Arc<Entry>) {
        self.holding = self.holding.saturating_sub(Self::key_bytes(&entry.key));
        self.gone_held += entry_bytes(&entry.key);
        self.gone.push(entry);
    }

    /// Frees the entries let go of that only its list holds: none is kept or in the registry,
    /// so nothing takes a handle to one again, and one so held stays so. A pass over those
    /// let go of, taken every cycle while there are any.
    fn release(&mut self) {
        if self.gone.is_empty() {
            return;
        }
        let mut freed = 0;
        self.gone.retain(|entry| {
            let held = Arc::strong_count(entry) > 1;
            if !held {
                freed += entry_bytes(&entry.key);
            }
            held
        });
        self.gone_held -= freed;
    }

    /// Drops the eviction times of entries no longer kept, which hold them: a pass over every
    /// key's, made only past the cap, as eviction's own is.
    fn drop_stale(&mut self) {
        let keys = &self.keys;
        let mut dropped = 0;
        self.evictions.retain(|due| {
            let kept = keys
                .get(&due.entry.key)
                .is_some_and(|tracked| Arc::ptr_eq(&tracked.entry, &due.entry));
            if !kept {
                dropped += 1;
            }
            kept
        });
        debug_assert_eq!(dropped, self.stale, "one eviction time an entry");
        self.stale = 0;
    }

    /// Keeps `entry`, a live entry of a key not kept, from now on.
    fn track(&mut self, entry: Arc<Entry>) {
        let hash = self.keys.hash(&entry.key);
        let routed = self.routing.key(&entry.key, hash);
        let owner = self.routing.owner(&entry.key, hash, routed);
        let tracked = Tracked {
            entry,
            owner,
            routed,
            sent: self.numbered,
            seen: self.numbered,
            unacknowledged: Unacknowledged::default(),
            unsent: 0,
            unsent_since: 0,
            heard: Heard::default(),
            replaced: Fence::default(),
            flags: Flags::default(),
        };
        self.registry.insert(Arc::clone(&tracked.entry));
        self.holding += Self::key_bytes(&tracked.entry.key);
        self.made += entry_bytes(&tracked.entry.key);
        if self.scheduled {
            let at = idle_at(&tracked.entry);
            self.evictions.push(Due {
                at,
                entry: Arc::clone(&tracked.entry),
            });
        }
        let key = tracked.entry.key.clone();
        self.keys.insert(tracked);
        self.run(&key);
    }

    /// Decides at `now` a request a worker asked about, under `keys`: as
    /// `DataPlane::decide_all` does, from the shared entries, a key not met before made
    /// with a full bucket.
    pub fn decide_all(&mut self, keys: &[(&[u8], Contract)], now: u64) -> Decision {
        self.last_now = now;
        for &(key, contract) in keys {
            self.ensure(key, contract, now);
            let Some(tracked) = self.keys.get(key) else {
                return Decision::Refuse;
            };
            tracked.entry.last_request.store(now, Ordering::Relaxed);
        }
        let entries: Vec<Arc<Entry>> = self.entries(keys);
        let entries: Vec<&Entry> = entries.iter().map(|entry| &**entry).collect();
        let outcome = decide(&entries, now);
        for (at, (key, _)) in keys.iter().enumerate() {
            if outcome.signal & bit(at) != 0 {
                self.run(key);
            }
        }
        match outcome.local {
            Local::Admit => Decision::Admit,
            // Closed is impossible: every entry was made live above, on this thread.
            Local::Refuse | Local::Ask => Decision::Refuse,
        }
    }

    /// The cycle's work at `now`, as `DataPlane::on_cycle`: each key's cycle advanced if no
    /// worker has, what was admitted sent, and idle keys closed and evicted.
    pub fn on_cycle(&mut self, now: u64) {
        self.last_now = now;
        let resend_after = RESEND_AFTER_CYCLES * self.cycle;
        // An exchange out for its whole timeout is taken as failed.
        let exchange_timeout = self.exchange_timeout;
        let timed_out = &mut self.timed_out;
        self.sending.retain(|pod, since| {
            let waiting = now.saturating_sub(*since) < exchange_timeout;
            if !waiting {
                *timed_out.entry(*pod).or_default() += 1;
            }
            waiting
        });
        self.polls_due(now);
        let mut visit = Visit {
            now,
            resend_after,
            cut_off_after: CUT_OFF_CYCLES * self.cycle,
            poll_after: POLL_AFTER_CYCLES * self.cycle,
            polls_after: &mut self.polls_after,
            hasher: &self.hasher,
            routing: &self.routing,
            unanswered: &self.unanswered,
            sending: &self.sending,
            queued: &mut self.queued,
            numbered: &mut self.numbered,
            forgiven: &mut self.forgiven,
            spare: &mut self.spare,
            cut_off: false,
            left_out: false,
            keys_left_out: 0,
        };
        let mut visits = 0;
        let mut next = std::mem::take(&mut self.next_runnable);
        // The keys the last cycle left out of their owners' pieces go first: visited in the
        // order they otherwise are, the same keys would be left out every cycle.
        let mut previous = std::mem::take(&mut self.left_out);
        let mut left_out = std::mem::take(&mut self.spare_left_out);
        let scheduled = self.scheduled;
        // Taken before the visit, so that a signal lost during it asks for another.
        if !self.scheduled || self.registry.take_scan() {
            for handle in previous.drain(..) {
                if let Some(tracked) = listed(&mut self.keys, &handle) {
                    visits += 1;
                    visit.listed(handle, tracked, scheduled, &mut left_out, &mut next);
                    // Marked visited for the walk below, left out again or not; those
                    // that were are marked so again after it.
                    tracked.flags.set(Flags::LEFT_OUT, true);
                }
            }
            for tracked in self.keys.iter_mut() {
                if tracked.flags.take(Flags::LEFT_OUT) {
                    continue;
                }
                visits += 1;
                let handle = Handle::new(Arc::clone(&tracked.entry));
                visit.listed(handle, tracked, scheduled, &mut left_out, &mut next);
            }
            for handle in &left_out {
                if let Some(tracked) = listed(&mut self.keys, handle) {
                    tracked.flags.set(Flags::LEFT_OUT, true);
                }
            }
        } else {
            for handle in previous.drain(..).chain(self.runnable.drain(..)) {
                if let Some(tracked) = listed(&mut self.keys, &handle) {
                    visits += 1;
                    visit.listed(handle, tracked, scheduled, &mut left_out, &mut next);
                }
            }
        }
        self.spare_left_out = previous;
        self.left_out = left_out;
        let cut_off = visit.cut_off;
        self.keys_left_out += visit.keys_left_out;
        self.visits += visits;
        self.next_runnable = std::mem::replace(&mut self.runnable, next);
        self.next_runnable.clear();
        if cut_off && let Some(pod) = self.routing.polled(self.polls) {
            self.polls += 1;
            if !self.sending.contains_key(&pod) {
                self.queued.entry(pod).or_default().at(now);
            }
        }
        if self.scheduled {
            self.evict_due(now);
        } else {
            let (mut taken, mut moved) = (0, 0);
            let (registry, gone) = (&self.registry, &mut self.gone);
            self.keys.retain(|tracked| {
                let evict = tracked.idle(now) && close_if_quiet(tracked);
                if evict {
                    registry.remove(&tracked.entry);
                    taken += Self::key_bytes(&tracked.entry.key);
                    moved += entry_bytes(&tracked.entry.key);
                    gone.push(Arc::clone(&tracked.entry));
                }
                !evict
            });
            self.holding = self.holding.saturating_sub(taken);
            self.gone_held += moved;
        }
        self.release();
        // Entries no longer kept that their eviction times hold go first once what is held
        // passes the cap, before any key that is.
        if self.stale > 0 && self.holding() > self.capacity {
            self.drop_stale();
            self.release();
        }
        // The cap is held by the keys kept, their reports and their tables, with room for what
        // workers go on holding of entries let go of, within the bounds that keep eviction
        // from feeding on itself. All of those still held count in `holding()`.
        let made = (now, self.made);
        let room = self.lately.room(made, self.gone_held, self.capacity);
        let kept = self.holding + self.spare.held + self.tables() + room;
        if kept <= self.capacity {
            return;
        }
        let target = self.capacity - self.capacity / 10;
        self.evict_for_cap(kept - target, now);
        // Freed now, not when the keys would have gone idle: what was evicted is gone, but
        // for what workers still hold, which counts until they let go.
        if self.stale > 0 {
            self.drop_stale();
        }
        self.release();
    }

    /// Evicts the keys asked for longest ago at `now` until `needed` bytes are let go of —
    /// every key, whatever it has outstanding: what it has not had applied is forgiven, so
    /// that memory stays within the cap however long the service is out of reach. In three
    /// passes, with nothing beside the keys but a table of 8 KB ([`Count`]): one finding the
    /// span of how long ago they were last asked for, one counting each key's bytes over that
    /// span, the last evicting in place those asked for before the time the bytes needed end
    /// at.
    fn evict_for_cap(&mut self, needed: u64, now: u64) {
        let age = |tracked: &Tracked<R::Pod, R::Key>| {
            now.saturating_sub(tracked.entry.last_request.load(Ordering::Relaxed))
        };
        let bytes = |tracked: &Tracked<R::Pod, R::Key>| {
            Self::key_bytes(&tracked.entry.key) + tracked.unacknowledged.bytes()
        };
        let stride = cutoff::stride(self.keys.len());
        let mut span = Places::default();
        for tracked in self.keys.sampled(stride) {
            span.add(age(tracked));
        }
        let mut count = Count::new(First::Greatest, span, stride);
        for tracked in self.keys.sampled(stride) {
            count.add(age(tracked), bytes(tracked));
        }
        let mut stop = count.stop(needed);
        let (registry, gone, forgiven) = (&self.registry, &mut self.gone, &mut self.forgiven);
        let spare = &mut self.spare;
        let (mut taken, mut moved, mut evicted) = (0, 0, 0);
        self.keys.retain(|tracked| {
            if !stop.takes(age(tracked), bytes(tracked)) {
                return true;
            }
            let unreported = close(&tracked.entry).unreported;
            let unseen: u64 = tracked
                .unacknowledged
                .as_slice()
                .iter()
                .map(|u| u.count)
                .sum();
            *forgiven += unreported + tracked.unsent + unseen;
            registry.remove(&tracked.entry);
            gone.push(Arc::clone(&tracked.entry));
            spare.let_go(&tracked.unacknowledged);
            taken += Self::key_bytes(&tracked.entry.key);
            moved += entry_bytes(&tracked.entry.key);
            evicted += 1;
            false
        });
        self.holding = self.holding.saturating_sub(taken);
        self.gone_held += moved;
        self.evicted += evicted;
        if self.scheduled {
            self.stale += evicted;
        }
    }

    /// The polls come due at `now`: each marked on its key, to be sent at this cycle's visit,
    /// and the key queued for it if scheduled; dropped if the key has reported since, its own
    /// poll to come later, or is no longer kept. Looked up by hash and report, as answers are,
    /// not entry: a key replaced under other numbers keeps its poll (#690). A key made again
    /// since may share the number before its first report: polled once more, which costs a
    /// poll and nothing else.
    fn polls_due(&mut self, now: u64) {
        while self.polls_after.peek().is_some_and(|due| due.at <= now) {
            let Some(due) = self.polls_after.pop() else {
                break;
            };
            let Some(tracked) = self.keys.by_hash_mut(due.hash) else {
                continue;
            };
            if tracked.sent != due.report {
                continue;
            }
            tracked.flags.set(Flags::POLL_DUE, true);
            if self.scheduled {
                queue(tracked, &mut self.runnable);
            }
        }
    }

    /// Scheduled, the keys whose eviction has come due at `now`: evicted if idle, as an
    /// unscheduled cycle evicts every idle key; otherwise looked at again when they next
    /// may be. A due whose key is gone, or has another entry, is dropped, and its entry with
    /// it.
    fn evict_due(&mut self, now: u64) {
        while self.evictions.peek().is_some_and(|due| due.at <= now) {
            let Some(due) = self.evictions.pop() else {
                break;
            };
            let kept = self
                .keys
                .get(&due.entry.key)
                .filter(|tracked| Arc::ptr_eq(&tracked.entry, &due.entry));
            let Some(tracked) = kept else {
                self.stale = self.stale.saturating_sub(1);
                continue;
            };
            if tracked.idle(now) && close_if_quiet(tracked) {
                self.registry.remove(&due.entry);
                self.keys.remove(&due.entry.key);
                // Its eviction time comes now, and holds it no longer.
                self.let_go_unscheduled(due.entry);
            } else {
                let at = idle_at(&due.entry).max(now + self.cycle);
                self.evictions.push(Due {
                    at,
                    entry: due.entry,
                });
            }
        }
    }

    /// A pod's reply to the latest exchange started with the pod it came through — `from`
    /// itself, or the pod it was relayed through — reaches it at `now`.
    pub fn on_reply(&mut self, reply: Reply<R>, now: u64) {
        let through = reply.via.unwrap_or(reply.from);
        let exchange = self.latest.get(&through).copied().unwrap_or(0);
        self.on_reply_to(exchange, reply, now);
    }

    /// A pod's reply to exchange `exchange` ([`Self::take_exchanges`]) reaches it at `now`,
    /// as `DataPlane::on_answers` takes answers: each copy rebased on the owner's bucket and
    /// charged with what the owner has not seen, in one compare-and-swap with the admissions
    /// it races. Their buckets rebase the copies only if the pod handled their batch after
    /// that of the answers last taken from it, so the copies never go back to an older
    /// bucket: in one life of the pod, if their number is higher; from another life, if
    /// their exchange started after every exchange started by the time the life last taken
    /// was first heard from, since lives of a pod never serve at once. Answers from
    /// the same life not taken still acknowledge reports, which stays true; another life's
    /// do not, so that the reports go to the life serving, which ignores those its copy
    /// holds already. A reply of the pod's own ends the exchange and its wait
    /// ([`Self::unanswered`]); one relayed ends neither, the pod it came through having
    /// answered for itself.
    pub fn on_reply_to(&mut self, exchange: u64, reply: Reply<R>, now: u64) {
        if reply.via.is_none() {
            if self.latest.get(&reply.from) == Some(&exchange) {
                self.sending.remove(&reply.from);
            }
            self.unanswered.remove(&reply.from);
        }
        let last = self.taken.get(&reply.from);
        let same_life = last.is_some_and(|last| last.life == reply.life);
        let current = match last {
            // Unnumbered: taken as it comes.
            _ if reply.life == 0 => true,
            None => true,
            Some(last) if same_life => later(reply.number, last.number),
            Some(last) => later(exchange, last.fence),
        };
        let acknowledges = current || same_life;
        if current {
            if reply.life != 0 {
                let fence = match last {
                    Some(last) if same_life => last.fence,
                    _ => self.latest.get(&reply.from).copied().unwrap_or(exchange),
                };
                self.taken.insert(
                    reply.from,
                    LastTaken {
                        life: reply.life,
                        number: reply.number,
                        fence,
                    },
                );
            }
        } else {
            self.late += 1;
        }
        self.take_reply(exchange, reply, current, acknowledges, now);
    }

    /// `reply` to exchange `exchange` taken, its buckets too if `current` — but those of keys
    /// replaced under other numbers since the exchange started — its acknowledgements if
    /// `acknowledges`.
    fn take_reply(
        &mut self,
        exchange: u64,
        reply: Reply<R>,
        current: bool,
        acknowledges: bool,
        now: u64,
    ) {
        let Reply {
            from,
            entries,
            routing,
            made,
            ..
        } = reply;
        self.last_now = now;
        let made = super::taken_as_of(made, self.cycle, now);
        for answer in entries {
            let Some(tracked) = self.keys.by_hash_mut(answer.key) else {
                continue;
            };
            // Only the owner it sends to: an answer from an owner that has gone is stale.
            if tracked.owner != Some(from) {
                continue;
            }
            if acknowledges {
                let seen = answer.applied.min(tracked.sent);
                tracked.seen = tracked.seen.max(seen);
                tracked.unacknowledged.acknowledge(seen, &mut self.spare);
            }
            if !current {
                continue;
            }
            tracked.entry.others.store(answer.others, Ordering::Release);
            // Answered under the numbers the key had before it was replaced: how far from
            // full under those, not these. The copy carries on from what it carried over.
            if tracked.replaced.holds_back(exchange) {
                continue;
            }
            tracked.replaced = Fence::default();
            let unseen: u64 = tracked
                .unacknowledged
                .as_slice()
                .iter()
                .map(|unseen| unseen.count)
                .sum();
            // The hits the owner has yet to apply.
            let unapplied = unseen + tracked.unsent;
            let entry = &tracked.entry;
            let units = entry.terms.bucket.units(made);
            entry.update(now, |fields| {
                let extra = unapplied + fields.unreported;
                Some(Fields {
                    arrival: entry.terms.bucket.rebased(units, answer.behind, extra),
                    ..fields
                })
            });
            tracked.heard = Heard::at(now);
            queue(tracked, &mut self.runnable);
        }
        if let Some(routing) = routing {
            self.on_routing(routing, now);
        }
    }

    /// The service's pods change at `now`, as `DataPlane::on_view`, if `routing` is later
    /// than the one it holds: each key whose owner moved has what it has not seen applied
    /// queued to its new owner at once. A pod the routing names no longer is waited on no
    /// more.
    pub fn on_routing(&mut self, routing: R, now: u64) {
        if !routing.later(&self.routing) {
            return;
        }
        self.routing = routing;
        let routing = &self.routing;
        self.unanswered.retain(|pod, _| routing.names(*pod));
        self.timed_out.retain(|pod, _| routing.names(*pod));
        for (hash, tracked) in self.keys.hashed_mut() {
            let key = &tracked.entry.key;
            let owner = routing.owner(key, hash, tracked.routed);
            if owner == tracked.owner {
                continue;
            }
            tracked.owner = owner;
            if self.scheduled && !tracked.flags.has(Flags::QUEUED) {
                tracked.flags.set(Flags::QUEUED, true);
                self.runnable.push(Handle::new(Arc::clone(&tracked.entry)));
            }
            let Some(owner) = owner else {
                continue;
            };
            let queued = self.queued.entry(owner).or_default().at(now);
            for unseen in tracked.unacknowledged.as_mut_slice() {
                unseen.last = now;
                let report = unseen.report(tracked.seen, queued.made);
                queued.push_keyed(
                    BatchEntry {
                        key: key.clone(),
                        contract: tracked.entry.terms.contract,
                        report,
                    },
                    (hash, tracked.routed),
                );
            }
        }
    }

    /// Those of `keys` that would refuse at `now`, by position, with how long each waits.
    pub fn waits<'a>(
        &'a self,
        keys: &'a [(&[u8], Contract)],
        now: u64,
    ) -> impl Iterator<Item = (usize, u64)> + 'a {
        keys.iter()
            .enumerate()
            .filter_map(move |(at, (key, contract))| {
                let tracked = self
                    .keys
                    .get(key)
                    .filter(|t| t.entry.terms.contract == *contract)?;
                Some((at, tracked.entry.wait(now)?))
            })
    }

    /// Messages to send, as `DataPlane::take_outgoing`.
    pub fn take_outgoing(&mut self) -> Vec<(R::Pod, R::Batch)> {
        self.take_exchanges()
            .into_iter()
            .map(|(pod, _, batch)| (pod, batch))
            .collect()
    }

    /// Messages to send, each starting an exchange with its pod, numbered: its answers are
    /// taken under that number ([`Self::on_reply_to`]), and its failure said under it
    /// ([`Self::exchanged`]). A pod sent entries is waited on from now, unless it was already
    /// ([`Self::unanswered`]).
    pub fn take_exchanges(&mut self) -> Vec<(R::Pod, u64, R::Batch)> {
        let batches = if self.one_in_flight {
            self.take_outgoing_to_idle()
        } else {
            self.take_outgoing_to_all()
        };
        let routing = &self.routing;
        batches
            .into_iter()
            .map(|(pod, (batch, keyed))| {
                self.exchanges = self.exchanges.wrapping_add(1);
                self.latest.insert(pod, self.exchanges);
                if !batch.entries.is_empty() {
                    self.unanswered.entry(pod).or_insert(self.last_now);
                }
                let batch = routing.batch(pod, batch, &keyed);
                (pod, self.exchanges, batch)
            })
            .collect()
    }

    /// A piece of what is to go to each pod; the rest kept for the next.
    fn take_outgoing_to_all(&mut self) -> Vec<(R::Pod, Piece<R::Key>)> {
        let (id, cycle) = (self.id, self.cycle);
        let batches = self
            .queued
            .iter_mut()
            .map(|(pod, queued)| (*pod, queued.take_keyed(id, cycle)))
            .collect();
        self.queued.retain(|_, queued| !queued.is_empty());
        batches
    }

    /// With one exchange in flight, a piece of what is to go to each pod with none, each now
    /// with one; the rest kept until theirs is over. Called with `now` given by the last cycle's time
    /// that `on_cycle` saw, as the start of each exchange.
    fn take_outgoing_to_idle(&mut self) -> Vec<(R::Pod, Piece<R::Key>)> {
        let pods: Vec<R::Pod> = self
            .queued
            .keys()
            .filter(|pod| !self.sending.contains_key(pod))
            .copied()
            .collect();
        let mut batches = Vec::new();
        for pod in pods {
            let Some(mut queued) = self.queued.remove(&pod) else {
                continue;
            };
            self.sending.insert(pod, self.last_now);
            batches.push((pod, queued.take_keyed(self.id, self.cycle)));
            if !queued.is_empty() {
                self.queued.insert(pod, queued);
            }
        }
        batches
    }
}

/// Closes `tracked`'s entry if nothing was admitted since the last report, in one
/// compare-and-swap: a take after it fails and asks, and none before it is
/// lost. Whether it closed.
fn close_if_quiet<P, K>(tracked: &Tracked<P, K>) -> bool {
    let entry = &tracked.entry;
    let mut current = entry.word.load(Ordering::Acquire);
    loop {
        let fields = Fields::unpack(current);
        if fields.closed {
            return true;
        }
        if fields.unreported != 0 {
            return false;
        }
        let closed = Fields {
            closed: true,
            ..fields
        };
        match entry.word.compare_exchange_weak(
            current,
            closed.pack(),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(seen) => current = seen,
        }
    }
}

/// Closes an entry, whatever it holds: replaced, its contract changed, what it held carried
/// over to its successor ([`Entry::carried`]); or evicted for capacity, the key starting
/// afresh, what it had not reported dropped with it, as `DataPlane` drops such a key. What
/// the entry held as it closed.
fn close(entry: &Entry) -> Fields {
    let mut current = entry.word.load(Ordering::Acquire);
    loop {
        let fields = Fields::unpack(current);
        let closed = Fields {
            closed: true,
            ..fields
        };
        match entry.word.compare_exchange_weak(
            current,
            closed.pack(),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return fields,
            Err(seen) => current = seen,
        }
    }
}
