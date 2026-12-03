//! Whole copies built apart from the thread that runs a pod's store (#701). A whole copy that
//! replaces what a pod holds of a shard costs that thread every key it carries: its place in
//! the shard's map, in its schedule and in its count. So a pod hands out each such copy's
//! parts as [`Work`], for a [`Builder`] to build into a shard of their own wherever its pod
//! runs one, and is given back each part [`Built`], the last with the shard, which it puts in
//! place of what it held in one step. Its thread pays per part and per copy, nothing per key.

use crate::keys::{ShardKeys, by_lower_half};
use crate::{Held, Kept, Key, ShardId};
use std::collections::BTreeMap;

/// What a pod hands out to be built ([`Node::take_builds`](crate::Node::take_builds)), in
/// order, for one [`Builder`] to run in that order.
#[derive(Clone, Debug)]
pub struct Work<V>(Step<V>);

#[derive(Clone, Debug)]
enum Step<V> {
    /// Part `part` of build `build`, a whole copy of `shard`: its keys; `last` if none follows.
    Part {
        build: u64,
        shard: ShardId,
        part: u32,
        entries: Vec<(Key, Kept<V>)>,
        last: bool,
    },
    /// Build `build` given up: what it holds let go of.
    Drop(u64),
}

impl<V> Work<V> {
    /// Part `part` of build `build`, of `shard`, carrying `entries`, the last if `last`.
    pub(crate) const fn part(
        build: u64,
        shard: ShardId,
        part: u32,
        entries: Vec<(Key, Kept<V>)>,
        last: bool,
    ) -> Self {
        Self(Step::Part {
            build,
            shard,
            part,
            entries,
            last,
        })
    }

    /// Build `build` given up.
    pub(crate) const fn give_up(build: u64) -> Self {
        Self(Step::Drop(build))
    }
}

/// A part built, to be given back to the pod that handed it out
/// ([`Node::built`](crate::Node::built)): the last with the shard.
#[derive(Clone, Debug)]
pub struct Built<V> {
    pub(crate) build: u64,
    pub(crate) shard: ShardId,
    pub(crate) part: u32,
    /// What the build's keys take, as far as it has come.
    pub(crate) bytes: u64,
    /// Keys new to the build from this part.
    pub(crate) made: u64,
    /// With the last part, the shard built.
    pub(crate) whole: Option<ShardKeys<V>>,
}

/// Builds whole copies apart, each by its number: run by the pod that hands them out, on a
/// thread of its own or wherever its pod chooses. A build given up, or one whose pod is gone,
/// is let go of here, its keys freed where it runs.
#[derive(Clone, Debug)]
pub struct Builder<V> {
    builds: BTreeMap<u64, ShardKeys<V>>,
}

impl<V> Default for Builder<V> {
    fn default() -> Self {
        Self {
            builds: BTreeMap::new(),
        }
    }
}

impl<V: Held> Builder<V> {
    /// Runs `work`: a part built, to be given back; nothing for a build given up.
    pub fn run(&mut self, work: Work<V>) -> Option<Built<V>> {
        match work.0 {
            Step::Part {
                build,
                shard,
                part,
                mut entries,
                last,
            } => {
                let keys = self.builds.entry(build).or_default();
                let before = keys.len();
                // In the order a pod takes a copy's keys in, so that the shard built takes what
                // one taken in place does (#658).
                by_lower_half(&mut entries);
                for (key, kept) in entries {
                    keys.insert(key, kept);
                }
                let made = keys.len().saturating_sub(before) as u64;
                let bytes = keys.bytes();
                let whole = if last {
                    self.builds.remove(&build)
                } else {
                    None
                };
                Some(Built {
                    build,
                    shard,
                    part,
                    bytes,
                    made,
                    whole,
                })
            }
            Step::Drop(build) => {
                self.builds.remove(&build);
                None
            }
        }
    }

    /// How many builds it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.builds.len()
    }

    /// Whether it holds no build.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.builds.is_empty()
    }
}
