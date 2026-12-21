//! The rate-limiting service's cluster layer, as each pod's part of it: a pure state machine
//! fed messages and the time, giving back the messages to send (`membership-design.md`,
//! candidate B). It knows nothing of rate limiting: each mode keeps a value of its own under
//! each key ([`Held`]) and decides what it holds, in a layer of its own over the store.
//!
//! - **Members.** Every pod, in every life, is a member with an identity of its own: a pod
//!   restarted is a new member, voted in again, so nothing need outlive it.
//! - **The voting set.** The members whose votes count, kept odd by the leader, changed so that
//!   every change needs a majority of the old set and of the new one.
//! - **The leader.** Elected by the voting set — a term per election, one vote per member per
//!   term, a pre-vote first that a voter refuses while it still hears a live leader — and
//!   standing down once it hears no majority.
//! - **The table.** Published by the leader, numbered by term and version, counting once a
//!   majority of the voting set has accepted it: the members, each with its address, the
//!   voting set, and a fixed number of shards, each with an owner, replicas and a shard term
//!   raised whenever its owner changes.
//! - **Serving.** An owner answers for its shards while the table it holds names it and it
//!   has heard a majority of the voting set within `stop_serving`: a lease. No leader is
//!   needed to serve; only changing the table waits for one.
//! - **Replication.** Each owner sends its replicas what changed, every cycle; a copy carries
//!   its shard term, and a pod refuses one older than it knows. A copy too large for one part
//!   goes a part at a time, each answered, never more than `window_bytes` of them unanswered
//!   to one replica, so that what either end holds of it stays within a constant however
//!   large the shard; and whole copies and repairs go at `pace_bytes` a second, a replica
//!   sent its share by each owner, so that a catch-up takes a bounded share of either end.
//! - **Keys.** A key's owner updates it ([`Node::update`]) while it serves the key's shard;
//!   every pod forgets a key once its time comes, by its own wall clock, and past
//!   `max_key_bytes` evicts those it may forget soonest. A shard it no longer holds leaves
//!   its count in the turn that drops it, its keys handed out for its pod to free
//!   ([`Node::take_dropped`]). A whole copy that replaces what a pod holds of a shard is
//!   built apart, its parts handed out for its pod to build ([`Node::take_builds`], a
//!   [`Builder`]) and put in place whole once built ([`Node::built`]).
//! - **Forming.** Pods never form a cluster on their own: the control plane names the pods to
//!   form each generation of it, the first and any after a majority of the voting set is gone
//!   ([`authority`]). A generation is the upper half of every term, so a cluster formed again
//!   outnumbers the old one in every term and table.
//!
//! Nothing here touches a socket, a thread or a clock: the time is passed in, in nanoseconds
//! of the pod's own clock, and what to send is given back, so that a simulation can drive many
//! pods deterministically.

#![forbid(unsafe_code)]

pub mod authority;
pub mod build;
pub mod config;
pub mod kept;
pub mod key;
mod keys;
pub mod message;
pub mod node;
pub mod table;

pub use authority::{Authority, Naming};
pub use build::{Builder, Built, Work};
pub use config::{Config, ConfigError, SHARDS_MOST};
pub use kept::{Held, Kept};
pub use key::{KIND_BIT, Kind};
pub use keys::DroppedShard;
pub use message::{ComingCopy, Lacked, Message, Stamp};
pub use node::{Changed, Node, Outbox, Role};
pub use table::{Move, Shard, Table};

/// A member: one pod in one life.
pub type NodeId = u64;

/// A key, as the store holds it: a mode's hash of what its data planes limit by, two runs of
/// the keyed hash with the mode's bit ([`key`]), which the store reads only to place it in a
/// shard and to count it as its mode's. 128 bits, so that two keys meet by chance about once
/// in 10^19 years at 30 million keys turned over hourly, where 64 would about once a year.
pub type Key = u128;

/// The bytes a key takes sent, by the store's count: what a copy's parts count each key as,
/// beside its value, and each key dropped from a copy as.
pub const KEY_BYTES: u64 = size_of::<Key>() as u64;

/// The kinds of value a store counts apart, beside its totals: each value's [`Held::kind`],
/// below this — one for a store of one mode's values, two for one holding both modes'.
pub const KINDS: usize = 2;

/// One of the table's shards, by number.
pub type ShardId = u16;

/// A time on a pod's own clock, in nanoseconds.
pub type Time = u64;

/// The generation of the cluster a term is in: its upper half.
#[must_use]
pub const fn generation_of(term: u64) -> u64 {
    term >> 32
}

/// The first term of `generation`.
#[must_use]
pub const fn first_term(generation: u64) -> u64 {
    (generation << 32) | 1
}

/// Milliseconds as [`Time`].
#[must_use]
pub const fn ms(millis: u64) -> Time {
    millis * 1_000_000
}
