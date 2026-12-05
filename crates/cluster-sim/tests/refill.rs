//! A crashed pod's replica slots wait for a pod to take them (#760): a pod joining in its
//! place within `refill_wait` takes them, rather than the pods left taking its copies in and
//! then handing them on to it; nothing joining, the pods left take them once the wait is
//! over; and a new leader, which knows no wait, starts it afresh.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test set-up: the helpers around the tests fail them the way the tests would"
)]

use edgerush_cluster::{Config, NodeId, ShardId, Table, ms};
use edgerush_cluster_sim::scenario::{self, Shape};
use edgerush_cluster_sim::world::World;
use std::collections::BTreeSet;

const SEEDS: std::ops::RangeInclusive<u64> = 1..=3;

/// Five pods, 24 shards of 100 keys each, two replicas: 72 copies, 14 or 15 a pod, so that
/// the four left after a crash could hold the gone one's.
fn shape() -> Shape {
    Shape {
        pods: 5,
        shards: 24,
        preload: 100,
        ..Shape::defaults()
    }
}

/// Every (member, shard) `table` puts a copy on, owned or replicated.
fn holdings(table: &Table) -> BTreeSet<(NodeId, ShardId)> {
    table
        .shards
        .iter()
        .enumerate()
        .flat_map(|(index, shard)| {
            let id = ShardId::try_from(index).unwrap();
            shard
                .owner
                .iter()
                .chain(&shard.replicas)
                .map(move |member| (*member, id))
        })
        .collect()
}

/// The shards `table` has short of their replicas.
fn short(table: &Table) -> BTreeSet<ShardId> {
    table
        .shards
        .iter()
        .enumerate()
        .filter(|(_, shard)| shard.replicas.len() < shape().replicas)
        .map(|(index, _)| ShardId::try_from(index).unwrap())
        .collect()
}

/// A pod that is not the leader, crashed.
fn crash_follower(world: &mut World, pods: &[NodeId]) -> NodeId {
    let leader = world.leader().unwrap();
    let gone = pods.iter().copied().find(|pod| *pod != leader).unwrap();
    world.crash(gone);
    gone
}

/// A pod crashing and another joining in its place 5 s on, within the wait: the new pod takes
/// the crashed one's slots, each of the pods left taking at most one copy it did not hold —
/// levelling it with the rest — where they would otherwise take in all the gone pod's copies
/// and then hand them on; the new pod is ready with every replica whole.
#[test]
fn a_pod_joining_within_the_wait_takes_the_crashed_ones_slots() {
    for seed in SEEDS {
        let (mut world, pods) = scenario::cluster(seed, shape());
        let at_crash = world.table().unwrap().clone();
        let before = holdings(&at_crash);
        let gone = crash_follower(&mut world, &pods);
        world.run_for(ms(5_000));
        assert!(!short(world.table().unwrap()).is_empty(), "seed {seed}");
        let new = world.add_pod();
        let ready = world.run_while_not(ms(60_000), |world| scenario::ready(world, new));
        assert!(ready.is_some(), "seed {seed}: {new} never ready");
        let table = world.table().unwrap().clone();
        assert!(short(&table).is_empty(), "seed {seed}: {table:?}");
        for survivor in pods.iter().filter(|pod| **pod != gone) {
            let taken: BTreeSet<ShardId> = world
                .history()
                .filter(|table| table.stamp() > at_crash.stamp())
                .flat_map(holdings)
                .filter(|(member, shard)| {
                    member == survivor && !before.contains(&(*member, *shard))
                })
                .map(|(_, shard)| shard)
                .collect();
            assert!(taken.len() <= 1, "seed {seed}: {survivor} took {taken:?}");
        }
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
    }
}

/// A pod crashing and none joining: its shards stay a copy short through the wait, then the
/// pods left take the slots.
#[test]
fn nothing_joining_the_pods_left_take_the_slots_once_the_wait_is_over() {
    let wait = Config::defaults().refill_wait;
    for seed in SEEDS {
        let (mut world, pods) = scenario::cluster(seed, shape());
        let _ = crash_follower(&mut world, &pods);
        world.run_for(wait - ms(10_000));
        assert!(!short(world.table().unwrap()).is_empty(), "seed {seed}");
        let filled = world.run_while_not(ms(20_000), |world| {
            world.table().is_some_and(|table| short(table).is_empty())
        });
        assert!(filled.is_some(), "seed {seed}: never refilled");
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
    }
}

/// A pod crashing, then the leader 60 s on: the new leader knows no wait, so the first crash's
/// shards stay short past the end of the old leader's wait, until its own runs out.
#[test]
fn a_new_leader_starts_the_wait_afresh() {
    let wait = Config::defaults().refill_wait;
    for seed in SEEDS {
        let (mut world, pods) = scenario::cluster(seed, shape());
        let _ = crash_follower(&mut world, &pods);
        world.run_for(ms(60_000));
        let first = short(world.table().unwrap());
        assert!(!first.is_empty(), "seed {seed}");
        let leader = world.leader().unwrap();
        world.crash(leader);
        world.run_for(wait - ms(60_000) + ms(30_000));
        let still = short(world.table().unwrap());
        assert!(
            first.iter().any(|shard| still.contains(shard)),
            "seed {seed}: refilled by the old leader's wait"
        );
        let filled = world.run_while_not(ms(60_000), |world| {
            world.table().is_some_and(|table| short(table).is_empty())
        });
        assert!(filled.is_some(), "seed {seed}: never refilled");
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
    }
}
