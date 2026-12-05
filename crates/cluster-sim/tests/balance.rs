//! Balancing copies (#700): a pod joining is moved its share of copies, owned and replicated,
//! not only of shards owned, so that scaling out lowers what every pod holds; and a new pod
//! first becomes ready only once nothing moves and every replica holds its whole copy, so that
//! a rollout's next step never takes a pod while a shard is a replica short.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test set-up: the helpers around the tests fail them the way the tests would"
)]

use edgerush_cluster::{NodeId, ShardId, Table, ms};
use edgerush_cluster_sim::scenario::{self, Shape};
use edgerush_cluster_sim::world::World;
use std::collections::BTreeMap;

const SEEDS: std::ops::RangeInclusive<u64> = 1..=5;

/// 24 shards of 100 keys each, two replicas: 72 copies, 24 a pod among three, 18 among four.
fn shape() -> Shape {
    Shape {
        shards: 24,
        preload: 100,
        ..Shape::defaults()
    }
}

/// How many shard copies each member holds, owned and replicated together.
fn copies(table: &Table) -> BTreeMap<NodeId, usize> {
    let mut held: BTreeMap<NodeId, usize> =
        table.members.keys().map(|member| (*member, 0)).collect();
    for shard in &table.shards {
        for member in shard.owner.iter().chain(&shard.replicas) {
            *held.entry(*member).or_default() += 1;
        }
    }
    held
}

/// No two members differing by more than one in shards owned or in copies held.
fn even(table: &Table) -> bool {
    let within_one = |counts: Vec<usize>| {
        counts.iter().max().unwrap_or(&0) <= &(counts.iter().min().unwrap_or(&0) + 1)
    };
    within_one(copies(table).into_values().collect())
        && within_one(
            table
                .members
                .keys()
                .map(|member| table.owned_by(*member).count())
                .collect(),
        )
}

/// Every replica of every shard in `table` holding the keys its owner holds of it.
fn whole(world: &World, table: &Table) -> bool {
    table.shards.iter().enumerate().all(|(index, entry)| {
        let shard = ShardId::try_from(index).unwrap();
        let Some(owner) = entry.owner.and_then(|owner| world.node(owner)) else {
            return false;
        };
        let held = owner.keys_of(shard);
        entry.replicas.iter().all(|replica| {
            world
                .node(*replica)
                .is_some_and(|node| node.keys_of(shard) == held)
        })
    })
}

/// Runs until `pod` first becomes ready, and checks the cluster as its table has it then:
/// nothing moving, copies and ownership even, every shard with its replicas, each whole.
fn ready_balanced(world: &mut World, seed: u64, pod: NodeId) -> Table {
    let ready = world.run_while_not(ms(60_000), |world| scenario::ready(world, pod));
    assert!(ready.is_some(), "seed {seed}: {pod} never ready");
    let table = world
        .node(pod)
        .and_then(|node| node.committed())
        .unwrap()
        .clone();
    assert!(table.moves.is_empty(), "seed {seed}: {:?}", table.moves);
    assert!(
        even(&table),
        "seed {seed}: uneven, {:?}: {table:?}",
        copies(&table)
    );
    assert!(
        table
            .shards
            .iter()
            .all(|shard| shard.replicas.len() == shape().replicas),
        "seed {seed}: a shard short: {table:?}"
    );
    assert!(whole(world, &table), "seed {seed}: a replica not whole");
    table
}

/// A pod joining three even ones is ready holding its share of copies, every pod then holding
/// 18 of the 72, where before #700 the three kept nearly all they held; nothing refused or
/// lost.
#[test]
fn a_pod_joining_is_ready_holding_its_share_of_copies() {
    for seed in SEEDS {
        let (mut world, _) = scenario::cluster(seed, shape());
        let new = world.add_pod();
        let table = ready_balanced(&mut world, seed, new);
        assert!(
            copies(&table).values().all(|held| *held == 18),
            "seed {seed}: {:?}",
            copies(&table)
        );
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
        assert_eq!(world.stats.refused, 0, "seed {seed}: refused");
        assert_eq!(world.lost(), 0, "seed {seed}");
    }
}

/// A pod joining as its copies are built slowly apart, each part 20 ms after the last (#701):
/// it takes its share the same, and is ready only once every replica holds its whole copy in
/// place, nothing refused or lost meanwhile.
#[test]
fn a_pod_joining_whose_copies_are_built_slowly_is_ready_only_once_they_are_in() {
    for seed in SEEDS {
        let (mut world, _) = scenario::cluster(seed, shape());
        world.build_time = ms(20);
        let new = world.add_pod();
        let built = world.run_while_not(ms(60_000), World::building);
        assert!(built.is_some(), "seed {seed}: nothing built apart");
        let table = ready_balanced(&mut world, seed, new);
        assert!(
            copies(&table).values().all(|held| *held == 18),
            "seed {seed}: {:?}",
            copies(&table)
        );
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
        assert_eq!(world.stats.refused, 0, "seed {seed}: refused");
        assert_eq!(world.lost(), 0, "seed {seed}");
    }
}

/// A pod crashing, another joining in its place once the crashed one is out of the table, as
/// a replacement comes after it: the crashed pod's replica slots, waiting for it (#760), are
/// refilled whole on it, which no move shows, and it becomes ready only once they are, the
/// copies even.
#[test]
fn a_pod_replacing_one_crashed_is_ready_only_once_every_replica_is_whole() {
    for seed in SEEDS {
        let four = Shape { pods: 4, ..shape() };
        let (mut world, pods) = scenario::cluster(seed, four);
        let leader = world.leader().unwrap();
        let gone = pods.into_iter().find(|pod| *pod != leader).unwrap();
        world.crash(gone);
        let out = world.run_while_not(ms(5_000), |world| {
            world.table().is_some_and(|table| !table.has_member(gone))
        });
        assert!(out.is_some(), "seed {seed}: {gone} never taken out");
        let new = world.add_pod();
        let _ = ready_balanced(&mut world, seed, new);
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
    }
}

/// A rollout, one pod at a time: each new pod is ready only once nothing moves and every
/// replica is whole, the drained pod's slots refilled and the copies even, before the next old
/// pod is drained; it ends even, refusing and losing nothing.
#[test]
fn a_rollout_takes_each_step_with_every_replica_whole() {
    for seed in SEEDS {
        let (mut world, pods) = scenario::cluster(seed, shape());
        for old in pods {
            let new = world.add_pod();
            let _ = ready_balanced(&mut world, seed, new);
            world.drain(old);
            let gone = world.run_while_not(ms(35_000), |world| !world.is_alive(old));
            assert!(gone.is_some(), "seed {seed}: {old} never gone");
        }
        assert!(
            world.run_while_not(ms(60_000), World::settled).is_some(),
            "seed {seed}"
        );
        let table = world.table().unwrap().clone();
        assert!(even(&table), "seed {seed}: {:?}", copies(&table));
        assert!(
            world
                .run_while_not(ms(10_000), |world| whole(world, &table))
                .is_some(),
            "seed {seed}: a replica never whole"
        );
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
        assert_eq!(world.stats.refused, 0, "seed {seed}: refused");
        assert_eq!(world.lost(), 0, "seed {seed}");
    }
}
