//! Relocating a replica (#699): the shard's owner fills the member taking the replica's place
//! while it serves, and the table puts that member in the replica's place once it has caught
//! up, so that no shard is left a replica short by it; through the faults at each moment of it
//! — as it is asked for, while the member fills, once it has caught up and its word is on its
//! way — the shard ends with its replicas whole and nothing lost beyond what the fault itself
//! loses.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test set-up: the helpers around the tests fail them the way the tests would"
)]

use edgerush_cluster::{NodeId, ShardId, ms};
use edgerush_cluster_sim::scenario::{self, Shape};
use edgerush_cluster_sim::world::World;

const SEEDS: std::ops::RangeInclusive<u64> = 1..=5;

/// Three pods, a fourth joined and settled, holding only the shards it owns; a shard it holds
/// no copy of, the leader its replica staying, and the other replica, to relocate to the
/// fourth. Whole copies go at 64 KiB a second in parts of 4 KiB, so that a shard of 400 keys
/// takes long enough to fill for each moment of a relocation to be caught.
fn joined(seed: u64) -> (World, NodeId, ShardId, NodeId) {
    let shape = Shape {
        shards: 16,
        preload: 400,
        pace_bytes: 64 << 10,
        part_bytes: 4 << 10,
        // A crashed pod's slots refilled after 2 s, not 2 minutes: the faults here are to
        // the relocation, the wait has tests of its own (refill.rs).
        refill_wait: ms(2_000),
        ..Shape::defaults()
    };
    let (mut world, _) = scenario::cluster(seed, shape);
    let new = world.add_pod();
    let ready = world.run_while_not(ms(30_000), |world| scenario::ready(world, new));
    assert!(ready.is_some(), "seed {seed}: {new} never ready");
    assert!(
        world.run_while_not(ms(30_000), World::settled).is_some(),
        "seed {seed}"
    );
    let leader = world.leader().expect("a leader");
    let table = world.table().expect("a table");
    let (shard, entry) = table
        .shards
        .iter()
        .enumerate()
        .find(|(_, entry)| {
            entry.owner != Some(new)
                && !entry.replicas.contains(&new)
                && entry.replicas.contains(&leader)
        })
        .expect("a shard the new pod holds no copy of and the leader replicates");
    let replaced = entry
        .replicas
        .iter()
        .copied()
        .find(|replica| *replica != leader)
        .expect("two replicas");
    (world, new, ShardId::try_from(shard).unwrap(), replaced)
}

/// Asks for the relocation and runs until the leader's table asks for it.
fn relocating(world: &mut World, seed: u64, shard: ShardId, to: NodeId, replacing: NodeId) {
    world.relocate(shard, to, replacing);
    let asked = world.run_while_not(ms(1_000), |world| {
        world
            .table()
            .and_then(|table| table.planned(shard))
            .is_some_and(|planned| planned.to == to && planned.replacing == Some(replacing))
    });
    assert!(
        asked.is_some(),
        "seed {seed}: the relocation never asked for"
    );
}

/// Settled, and every replica of `shard` holding what its owner holds of it.
fn whole(world: &World, shard: ShardId) -> bool {
    if !world.settled() {
        return false;
    }
    let Some(table) = world.table() else {
        return false;
    };
    let entry = &table.shards[usize::from(shard)];
    let Some(owner) = entry.owner.and_then(|owner| world.node(owner)) else {
        return false;
    };
    let held = owner.keys_of(shard);
    entry.replicas.len() == Shape::defaults().replicas
        && entry.replicas.iter().all(|replica| {
            world
                .node(*replica)
                .is_some_and(|node| node.keys_of(shard) == held)
        })
}

/// A replica relocated to a pod holding no copy: the pod takes its place, holding what the
/// owner holds; the replica replaced lets go of the shard; nothing refused or lost.
#[test]
fn a_replica_is_relocated_to_a_pod_holding_no_copy() {
    for seed in SEEDS {
        let (mut world, new, shard, replaced) = joined(seed);
        let owner = world.table().and_then(|table| table.owner(shard)).unwrap();
        relocating(&mut world, seed, shard, new, replaced);
        let done = world.run_while_not(ms(20_000), |world| {
            world.table().is_some_and(|table| {
                table.planned(shard).is_none()
                    && table.shards[usize::from(shard)].replicas.contains(&new)
            })
        });
        assert!(done.is_some(), "seed {seed}: never relocated");
        let table = world.table().unwrap();
        let entry = &table.shards[usize::from(shard)];
        assert_eq!(entry.owner, Some(owner), "seed {seed}: owner changed");
        assert!(!entry.replicas.contains(&replaced), "seed {seed}");
        assert!(
            world
                .run_while_not(ms(20_000), |world| whole(world, shard))
                .is_some(),
            "seed {seed}: replicas never whole"
        );
        assert!(
            world.node(replaced).unwrap().keys_of(shard).is_empty(),
            "seed {seed}: the replica replaced still holds the shard"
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

/// What befalls a relocation mid-way.
#[derive(Clone, Copy, Debug)]
enum Fault {
    TakerCrashes,
    ReplacedCrashes,
    OwnerCrashes,
    LeaderCrashes,
    TakerFrozen,
}

/// When a fault strikes a relocation.
#[derive(Clone, Copy, Debug)]
enum Moment {
    /// As the table asks for it.
    Asked,
    /// The member taking the replica's place building its copy of the shard apart, not yet in
    /// place (#701).
    Filling,
    /// It holding all the shard's keys, the table asking for the relocation still: its word
    /// that it has caught up on its way, or about to be.
    CaughtUp,
}

/// Whether the relocation of `shard` to `to` is still asked for and at `moment`.
fn at(world: &World, shard: ShardId, to: NodeId, owner: NodeId, moment: Moment) -> bool {
    let asked = world
        .table()
        .and_then(|table| table.planned(shard))
        .is_some_and(|planned| planned.to == to);
    let held = world.node(to).map_or(0, |node| node.keys_of(shard).len());
    let building = world.node(to).is_some_and(|node| node.is_building(shard));
    let all = world
        .node(owner)
        .map_or(0, |node| node.keys_of(shard).len());
    asked
        && match moment {
            Moment::Asked => true,
            Moment::Filling => building,
            Moment::CaughtUp => all > 0 && held >= all,
        }
}

/// Each fault at each moment of a relocation: the shard ends with its replicas whole, the
/// cluster settled, and the shard relocating loses no count unless its own owner crashes, which
/// loses a cycle unreplicated, as with no relocation going.
#[test]
fn a_relocation_cut_short_by_a_fault_leaves_the_shards_replicas_whole() {
    for (fault, moment) in [
        Fault::TakerCrashes,
        Fault::ReplacedCrashes,
        Fault::OwnerCrashes,
        Fault::LeaderCrashes,
        Fault::TakerFrozen,
    ]
    .into_iter()
    .flat_map(|fault| {
        [Moment::Asked, Moment::Filling, Moment::CaughtUp].map(|moment| (fault, moment))
    }) {
        for seed in SEEDS {
            let (mut world, new, shard, replaced) = joined(seed);
            let owner = world.table().and_then(|table| table.owner(shard)).unwrap();
            relocating(&mut world, seed, shard, new, replaced);
            let reached =
                world.run_while_not(ms(20_000), |world| at(world, shard, new, owner, moment));
            assert!(
                reached.is_some(),
                "{fault:?} {moment:?} seed {seed}: the moment never reached"
            );
            let leader = world.leader().unwrap();
            match fault {
                Fault::TakerCrashes => world.crash(new),
                Fault::ReplacedCrashes => world.crash(replaced),
                Fault::OwnerCrashes => world.crash(owner),
                // The replica staying.
                Fault::LeaderCrashes => world.crash(leader),
                Fault::TakerFrozen => world.freeze(new, ms(1_000)),
            }
            let whole = world.run_while_not(ms(30_000), |world| whole(world, shard));
            assert!(
                whole.is_some(),
                "{fault:?} {moment:?} seed {seed}: replicas never whole, {:?}",
                world.table().map(|table| &table.shards[usize::from(shard)])
            );
            assert!(
                world.stats.violations.is_empty(),
                "{fault:?} {moment:?} {:?}",
                world.stats.violations
            );
            // A pod crashing or taken out loses a cycle of the shards it owned, as it would
            // with no relocation going; the shard relocating loses nothing by it.
            if !matches!(fault, Fault::OwnerCrashes) {
                let lost: u64 = world
                    .lost_by_shard()
                    .into_iter()
                    .filter(|(lost, _, _, _)| *lost == shard)
                    .map(|(_, _, told, held)| told - held)
                    .sum();
                assert_eq!(
                    lost, 0,
                    "{fault:?} {moment:?} seed {seed}: shard {shard} lost counts"
                );
            }
        }
    }
}
