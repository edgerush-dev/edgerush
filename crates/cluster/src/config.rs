//! What every pod of one cluster is started with.

use crate::{Time, ms};

/// How a pod watches the others, and the cluster's shape. Every pod of a cluster is to have
/// the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// The time between a pod's heartbeats to every other.
    pub heartbeat: Time,
    /// How long a pod goes without hearing a majority of the voting set before it stops
    /// serving: at least two heartbeats less than `silence`, so that a pod cut off stops before
    /// the others take its shards.
    pub stop_serving: Time,
    /// How long a pod goes unheard before the leader takes it out, or a voter takes its leader
    /// for gone; and how long one heard but not hearing the leader says it holds no lease
    /// before the leader takes it out.
    pub silence: Time,
    /// The most a pod waits, beyond `silence`, before it starts an election: each waits a part
    /// of it of its own, so that two rarely start together.
    pub election_jitter: Time,
    /// The time between an owner's copies of what changed to its replicas.
    pub cycle: Time,
    /// The number of shards keys are split into; fixed for the cluster's life.
    pub shards: u16,
    /// Replicas each shard keeps beside its owner, as far as there are members for them.
    pub replicas: usize,
    /// How long the leader waits, after a member goes without draining, before it puts that
    /// member's replica slots on the pods left: one joining meanwhile, in its place, takes
    /// them, rather than the pods left taking its copies in and then handing them on to it,
    /// evicting counts to make room at their caps (#760). Long enough for Kubernetes to
    /// replace a pod on a node lost: some 90 s. A new leader starts the wait afresh.
    pub refill_wait: Time,
    /// How long the control plane waits for pods it named to form, while one holding the
    /// latest table any of them had runs, before it names them again without requiring that
    /// table: one cut off from the rest would hold the service down until the cut healed.
    pub form_wait: Time,
    /// The most a pod's keys may take in memory, owned and copies, with their places in its
    /// schedule, by the store's count of what each keeps, as `keys.max_bytes` caps a service pod's: past it, from its next cycle, it evicts keys,
    /// those it may forget soonest first, a bounded number a cycle, back to just under the cap,
    /// the replicas of its own told; none, no cap.
    pub max_key_bytes: Option<u64>,
    /// The most one part of a copy or a handoff carries, by the store's count of its keys'
    /// bytes, at least one key a part: a shard's whole copy goes in as many parts as it takes,
    /// so that what a message carries, and what its receiver holds of one, stays within this
    /// however many keys a shard holds.
    pub part_bytes: u64,
    /// The most bytes of whole copies and repairs, of one part or many, by the same count, an
    /// owner has unanswered to one replica, across its shards: each part goes once its answers
    /// leave room for a part this size, one always when none is unanswered, so that what
    /// either end holds of copies in progress, and what one pass makes of them, stays within
    /// this however many keys or shards there are. Each cycle's copy of what changed goes at
    /// once, outside it: bounded by the rate keys change at, and kept from waiting behind a
    /// large copy so that replicas stay current; but none to a replica still taking its whole
    /// copy of the shard, which could not follow it, until that copy is in.
    pub window_bytes: u64,
    /// The most bytes of whole copies and repairs, by the same count, a pod sends a second,
    /// and takes in a second from all its owners together: an owner sends each replica its
    /// share, this over the owners that replica says it is taking copies from, or over those
    /// its table names, until it says. So that a catch-up takes at most a set share of either
    /// end's store, however long it then lasts, and asks and copies of what changed keep the
    /// rest (#616). Copies of what changed and handoffs go outside it, as outside the window.
    pub pace_bytes: u64,
    /// How far a peer's wall clock may be off from a pod's before the pod warns of it: nothing
    /// corrects for skew, and copies carry wall-clock times taken to agree.
    pub skew_warning: Time,
}

/// The most shards keys may be split into: a table names every one of them, and goes to a pod
/// in one message, which the longest a pod takes must hold with room to spare, whatever the
/// members and moves it names besides.
pub const SHARDS_MOST: u16 = 4096;

/// Why a config cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// A heartbeat of nothing, or none at all.
    Heartbeat,
    /// `stop_serving` not more than a heartbeat, or not two heartbeats less than `silence`.
    StopServing,
    /// No shards, or more than [`SHARDS_MOST`].
    Shards,
    /// A cycle of nothing.
    Cycle,
    /// Parts of nothing.
    PartBytes,
    /// A pace of nothing.
    PaceBytes,
}

impl Config {
    /// The defaults: heartbeats every 100 ms, a pod stopping after 400 ms without a majority
    /// and taken out after 600 ms, elections spread over 200 ms, copies every 10 ms, 256 shards
    /// with two replicas each, a gone member's slots refilled after 2 minutes, forming
    /// waiting 5 s on a pod holding the latest table, no cap
    /// on keys, copies in parts of 1 MiB, 2 MiB of them unanswered at most, at 24 MiB a second
    /// (a catch-up half as long as at 12, its replaced pod's asks waiting up to ~70 ms as it
    /// ends at a 3 GiB cap, against ~36 ms at 12, #727), and a warning of a peer's wall clock
    /// 250 ms off.
    #[must_use]
    pub const fn defaults() -> Self {
        Self {
            heartbeat: ms(100),
            stop_serving: ms(400),
            silence: ms(600),
            election_jitter: ms(200),
            cycle: ms(10),
            shards: 256,
            replicas: 2,
            refill_wait: ms(120_000),
            form_wait: ms(5_000),
            max_key_bytes: None,
            part_bytes: 1 << 20,
            window_bytes: 2 << 20,
            pace_bytes: 24 << 20,
            skew_warning: ms(250),
        }
    }

    /// Whether it can be used.
    ///
    /// # Errors
    ///
    /// The first [`ConfigError`] it has.
    pub fn check(&self) -> Result<(), ConfigError> {
        if self.heartbeat == 0 {
            return Err(ConfigError::Heartbeat);
        }
        let spare = self.heartbeat.saturating_mul(2);
        if self.stop_serving <= self.heartbeat
            || self.stop_serving.saturating_add(spare) > self.silence
        {
            return Err(ConfigError::StopServing);
        }
        if self.shards == 0 || self.shards > SHARDS_MOST {
            return Err(ConfigError::Shards);
        }
        if self.cycle == 0 {
            return Err(ConfigError::Cycle);
        }
        if self.part_bytes == 0 {
            return Err(ConfigError::PartBytes);
        }
        if self.pace_bytes == 0 {
            return Err(ConfigError::PaceBytes);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_are_usable_and_a_buffer_short_of_two_heartbeats_is_not() {
        assert_eq!(Config::defaults().check(), Ok(()));
        let mut config = Config::defaults();
        config.stop_serving = ms(500);
        assert_eq!(config.check(), Err(ConfigError::StopServing));
        config.stop_serving = ms(100);
        assert_eq!(config.check(), Err(ConfigError::StopServing));
        config.stop_serving = ms(400);
        config.shards = 0;
        assert_eq!(config.check(), Err(ConfigError::Shards));
        config.shards = SHARDS_MOST + 1;
        assert_eq!(config.check(), Err(ConfigError::Shards));
        config.shards = SHARDS_MOST;
        assert_eq!(config.check(), Ok(()));
        config.part_bytes = 0;
        assert_eq!(config.check(), Err(ConfigError::PartBytes));
        config.part_bytes = 1;
        config.pace_bytes = 0;
        assert_eq!(config.check(), Err(ConfigError::PaceBytes));
    }
}
