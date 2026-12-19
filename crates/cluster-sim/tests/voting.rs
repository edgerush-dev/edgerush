//! Changing the voting set: one member a table, each step once the last has spread, so that a
//! pod still on an older table always hears of the newer one through a pod that backs its
//! lease, and two owners serve no longer than after any other change (#888,
//! `membership-design.md`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test set-up: the helpers around the tests fail them the way the tests would"
)]

use edgerush_cluster::{NodeId, Time, generation_of, ms};
use edgerush_cluster_sim::scenario::{self, Shape};
use edgerush_cluster_sim::world::{Link, World};
use std::collections::BTreeSet;

const SEEDS: std::ops::RangeInclusive<u64> = 1..=5;

/// How long the cut lasts: two owners for as long as it would be a split without end.
const CUT: Time = ms(10_000);

fn shape(pods: usize) -> Shape {
    Shape {
        pods,
        shards: 16,
        ..Shape::defaults()
    }
}

fn clean(world: &World) {
    assert!(
        world.stats.violations.is_empty(),
        "{:?}",
        world.stats.violations
    );
}

fn cut_apart(world: &mut World, these: &[NodeId], those: &[NodeId]) {
    for a in these {
        for b in those {
            world.cut(*a, *b);
        }
    }
}

/// A link on which the leader's publish takes long enough to be held back from its commit.
fn slow() -> Link {
    Link {
        delay: ms(50),
        ..Link::lan()
    }
}

/// The longest two owners may serve one shard after any table change: until the table has
/// spread, `stop_serving` at worst, and a heartbeat.
fn spread(world: &World) -> Time {
    world.config().stop_serving + world.config().heartbeat
}

/// Whether `leader` has published a table changing the voting set that it has not committed.
fn voting_change_in_flight(world: &World, leader: NodeId) -> bool {
    let node = world.node(leader).unwrap();
    match (node.accepted_table(), node.committed()) {
        (Some(accepted), Some(committed)) => {
            accepted.stamp() > committed.stamp() && accepted.voting != committed.voting
        }
        _ => false,
    }
}

/// Runs `world`, a millisecond at a time, until `leader` has a voting change in flight: its
/// voting set then, or nothing within `limit`.
fn until_voting_change_in_flight(
    world: &mut World,
    leader: NodeId,
    limit: Time,
) -> Option<Vec<NodeId>> {
    let start = world.now();
    while world.now() - start < limit {
        if voting_change_in_flight(world, leader) {
            return Some(
                world
                    .node(leader)
                    .unwrap()
                    .accepted_table()
                    .unwrap()
                    .voting
                    .clone(),
            );
        }
        world.run_for(ms(1));
    }
    None
}

/// Every table committed changed the voting set of the one before it in the same generation
/// by one member at most.
fn one_member_a_table(world: &World, seed: u64) {
    let tables: Vec<_> = world.history().collect();
    for pair in tables.windows(2) {
        let (before, after) = (pair[0], pair[1]);
        if generation_of(before.term) != generation_of(after.term) {
            continue;
        }
        let a: BTreeSet<NodeId> = before.voting.iter().copied().collect();
        let b: BTreeSet<NodeId> = after.voting.iter().copied().collect();
        assert!(
            a.symmetric_difference(&b).count() <= 1,
            "seed {seed}: {:?} to {:?}",
            before.voting,
            after.voting
        );
    }
}

/// Holds `bridge` back from the leader's side while `leader` commits the voting change it has
/// in flight: what reaches `bridge` from `side` from now on is lost, its answer still reaches
/// the leader, and once the leader has committed, `bridge` and `side` are cut apart.
fn commit_without(world: &mut World, leader: NodeId, side: &[NodeId], bridge: NodeId, seed: u64) {
    for pod in side {
        world.cut_one_way(*pod, bridge);
    }
    let published = world.node(leader).unwrap().accepted();
    let committed = world.run_while_not(ms(2_000), |world| {
        world.node(leader).unwrap().committed_stamp() >= published
    });
    assert!(
        committed.is_some(),
        "seed {seed}: the change never committed"
    );
    cut_apart(world, side, &[bridge]);
}

/// Five voters, two of them cut off from the leader and one more pod, the bridge between the
/// two sides hearing all: the leader takes the two out of the voting set, the bridge accepts
/// and is cut off before the commit reaches it. Its side, a majority of the five, and the
/// leader's, a majority of the set after, never both serve a shard for longer than any other
/// change allows, however long the cut lasts.
#[test]
fn a_voting_change_committed_on_one_side_of_a_cut_leaves_no_two_owners() {
    for seed in SEEDS {
        let (mut world, pods) = scenario::cluster(seed, shape(5));
        let leader = world.leader().unwrap();
        let others: Vec<NodeId> = pods.iter().copied().filter(|pod| *pod != leader).collect();
        let (near, bridge, far) = (others[0], others[1], [others[2], others[3]]);
        let side = [leader, near];
        world.set_link(leader, bridge, slow());
        cut_apart(&mut world, &side, &far);
        assert!(
            until_voting_change_in_flight(&mut world, leader, ms(5_000)).is_some(),
            "seed {seed}: no voting change"
        );
        commit_without(&mut world, leader, &side, bridge, seed);
        world.run_for(CUT);
        assert!(
            world.stats.overlap_longest <= spread(&world),
            "seed {seed}: two owners for {} ms: {:?}",
            world.stats.overlap_longest / 1_000_000,
            world.stats.overlaps
        );
        world.heal();
        assert!(
            world.run_while_not(ms(5_000), World::settled).is_some(),
            "seed {seed}: never settled after the cut"
        );
        clean(&world);
        one_member_a_table(&world, seed);
    }
}

/// Three voters, one draining: the leader takes it out of the voting set, the commit reaches
/// nobody else, and the leader is cut off from both. The two, a majority of the three, and the
/// leader, under a set needing the other voter too, never both serve a shard for longer than
/// any other change allows.
#[test]
fn a_drains_voting_change_committed_by_the_leader_alone_leaves_no_two_owners() {
    for seed in SEEDS {
        let (mut world, pods) = scenario::cluster(seed, shape(3));
        let leader = world.leader().unwrap();
        let others: Vec<NodeId> = pods.iter().copied().filter(|pod| *pod != leader).collect();
        for other in &others {
            world.set_link(leader, *other, slow());
        }
        world.drain(others[1]);
        assert!(
            until_voting_change_in_flight(&mut world, leader, ms(5_000)).is_some(),
            "seed {seed}: no voting change"
        );
        for other in &others {
            world.cut_one_way(leader, *other);
        }
        let published = world.node(leader).unwrap().accepted();
        assert!(
            world
                .run_while_not(ms(2_000), |world| {
                    world.node(leader).unwrap().committed_stamp() >= published
                })
                .is_some(),
            "seed {seed}: the change never committed"
        );
        cut_apart(&mut world, &[leader], &others);
        world.run_for(CUT);
        assert!(
            world.stats.overlap_longest <= spread(&world),
            "seed {seed}: two owners for {} ms: {:?}",
            world.stats.overlap_longest / 1_000_000,
            world.stats.overlaps
        );
        world.heal();
        world.run_for(ms(5_000));
        clean(&world);
        one_member_a_table(&world, seed);
    }
}

/// Five voters down to three, the cut landing on the second step: the bridge holds the first
/// step's table and accepts the second, and is cut off before the second's commit reaches it.
/// The pods on its side are at most one step behind, so the bridge, holding the step between,
/// keeps any of them from serving beside the leader's side.
#[test]
fn a_second_voting_step_committed_on_one_side_of_a_cut_leaves_no_two_owners() {
    for seed in SEEDS {
        let (mut world, pods) = scenario::cluster(seed, shape(5));
        let leader = world.leader().unwrap();
        let others: Vec<NodeId> = pods.iter().copied().filter(|pod| *pod != leader).collect();
        let (near, bridge, far) = (others[0], others[1], [others[2], others[3]]);
        let side = [leader, near];
        world.set_link(leader, bridge, slow());
        cut_apart(&mut world, &side, &far);
        let first = until_voting_change_in_flight(&mut world, leader, ms(5_000))
            .unwrap_or_else(|| panic!("seed {seed}: no voting change"));
        // The first step committed, and the bridge holding it.
        assert!(
            world
                .run_while_not(ms(2_000), |world| {
                    world
                        .node(bridge)
                        .unwrap()
                        .committed()
                        .is_some_and(|table| table.voting == first)
                })
                .is_some(),
            "seed {seed}: the bridge never held the first step"
        );
        assert!(
            until_voting_change_in_flight(&mut world, leader, ms(5_000)).is_some(),
            "seed {seed}: no second voting step"
        );
        commit_without(&mut world, leader, &side, bridge, seed);
        world.run_for(CUT);
        assert!(
            world.stats.overlap_longest <= spread(&world),
            "seed {seed}: two owners for {} ms: {:?}",
            world.stats.overlap_longest / 1_000_000,
            world.stats.overlaps
        );
        world.heal();
        assert!(
            world.run_while_not(ms(5_000), World::settled).is_some(),
            "seed {seed}: never settled after the cut"
        );
        clean(&world);
        one_member_a_table(&world, seed);
    }
}

/// Three voters, one draining: the set comes down through two voters, the leader and the
/// other, and the other crashes then. No table can be committed under the two, so the control
/// plane forms the cluster again around those left, and every shard is served again.
#[test]
fn a_crash_while_two_vote_is_recovered_by_forming_again() {
    for seed in SEEDS {
        let (mut world, pods) = scenario::cluster(seed, shape(3));
        let leader = world.leader().unwrap();
        let others: Vec<NodeId> = pods.iter().copied().filter(|pod| *pod != leader).collect();
        let (other, drains) = (others[0], others[1]);
        world.drain(drains);
        let start = world.now();
        while world
            .node(leader)
            .unwrap()
            .committed()
            .is_none_or(|table| table.voting.len() != 2)
        {
            assert!(
                world.now() - start < ms(5_000),
                "seed {seed}: the set never came down through two"
            );
            world.run_for(ms(1));
        }
        world.crash(other);
        // Settled is a table the pods hold; served, a round trip on, their leases formed.
        assert!(
            world
                .run_while_not(ms(10_000), |world| {
                    world.settled() && world.unserved_now().is_empty()
                })
                .is_some(),
            "seed {seed}: never formed again"
        );
        assert_eq!(world.generation(), 2, "seed {seed}");
        clean(&world);
        assert!(
            world.stats.overlap_longest <= spread(&world),
            "seed {seed}: two owners for {} ms",
            world.stats.overlap_longest / 1_000_000
        );
    }
}
