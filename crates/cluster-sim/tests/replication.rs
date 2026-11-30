//! Replication: an owner's copies reach its replicas, and are repaired when they do not, so that
//! a replica promoted on failover holds what its owner did (`membership-design.md`, §6).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test set-up: the helpers around the tests fail them the way the tests would"
)]

use edgerush_cluster::{Key, ShardId, ms};
use edgerush_cluster_sim::scenario::{self, Shape};
use edgerush_cluster_sim::world::{Link, World};
use std::collections::BTreeSet;

const SEEDS: std::ops::RangeInclusive<u64> = 1..=5;

/// Sixteen shards: the same rules, measured faster.
fn shape() -> Shape {
    Shape {
        shards: 16,
        ..Shape::defaults()
    }
}

/// Copies lost on a lossy network are repaired once it heals, though the keys they were for
/// have gone quiet: every replica comes to hold its owner's counts, and an owner crashing then
/// loses nothing.
#[test]
fn copies_lost_are_repaired_once_the_network_heals() {
    for seed in SEEDS {
        let (mut world, _) = scenario::cluster(seed, shape());
        world.set_default_link(Link {
            loss_per_million: 100_000,
            ..Link::lan()
        });
        world.run_for(ms(2_000));
        world.stop_clients();
        world.set_default_link(Link::lan());
        assert!(
            world.run_while_not(ms(5_000), World::settled).is_some(),
            "seed {seed}"
        );
        world.run_for(ms(1_000));
        assert_eq!(
            world.stale_copies(),
            0,
            "seed {seed}: copies never repaired"
        );
        let owner = world
            .alive()
            .find(|pod| Some(*pod) != world.leader())
            .unwrap();
        world.crash(owner);
        assert!(
            world.run_while_not(ms(5_000), World::settled).is_some(),
            "seed {seed}"
        );
        assert_eq!(
            world.lost(),
            0,
            "seed {seed}: lost on failover after the repair"
        );
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
    }
}

/// Seeds for copies in parts on a lossy network: a repair lost a part where the copy of changes
/// before it, under its number, was taken whole, which one seed in forty met, and five none.
const PARTED_SEEDS: std::ops::RangeInclusive<u64> = 1..=100;

/// Copies in many parts, on a lossy network that loses some of them, end as copies whole
/// would: repaired once it heals, every replica holding its owner's counts, an owner crashing
/// then losing nothing; with nothing lost, no part is sent twice; and no part carries more
/// than its bound.
#[test]
fn copies_in_parts_are_repaired_and_lose_nothing_on_failover() {
    // Parts of about two keys: every whole copy of a shard's hundred keys in fifty.
    let parted = Shape {
        preload: 100,
        part_bytes: 100,
        ..shape()
    };
    for seed in PARTED_SEEDS {
        let (mut world, _) = scenario::cluster(seed, parted);
        let before = world.stats.copies_again;
        world.run_for(ms(1_000));
        assert_eq!(
            world.stats.copies_again - before,
            0,
            "seed {seed}: sent twice"
        );
        world.set_default_link(Link {
            loss_per_million: 100_000,
            ..Link::lan()
        });
        world.run_for(ms(2_000));
        world.stop_clients();
        world.set_default_link(Link::lan());
        assert!(
            world.run_while_not(ms(5_000), World::settled).is_some(),
            "seed {seed}"
        );
        world.run_for(ms(1_000));
        assert_eq!(
            world.stale_copies(),
            0,
            "seed {seed}: copies never repaired"
        );
        let owner = world
            .alive()
            .find(|pod| Some(*pod) != world.leader())
            .unwrap();
        world.crash(owner);
        assert!(
            world.run_while_not(ms(5_000), World::settled).is_some(),
            "seed {seed}"
        );
        assert_eq!(
            world.lost(),
            0,
            "seed {seed}: lost on failover after the repair"
        );
        assert!(world.stats.parts_more > 0, "seed {seed}: no copy in parts");
        assert_eq!(
            world.stats.parts_over, 0,
            "seed {seed}: parts past the bound"
        );
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
    }
}

/// A pod joining a cluster whose every shard takes many parts to copy, over a slow link, is
/// copied each shard it is to keep only as fast as its parts are answered: with nothing
/// changing meanwhile, none sent twice, never more than two parts' worth unanswered from one
/// owner to one pod, every replica holding its owner's counts, and nothing lost when an owner
/// then crashes.
#[test]
fn a_pod_joining_over_a_slow_link_is_copied_each_shard_once() {
    // Parts of about two keys, a shard's 200 keys in 100, two of them unanswered at most; at
    // 1 Mbit/s a copy takes a second or more, where a whole copy was sent again every 50 ms
    // until answered.
    let parted = Shape {
        preload: 200,
        part_bytes: 100,
        window_bytes: 200,
        ..shape()
    };
    for seed in SEEDS {
        let (mut world, _) = scenario::cluster(seed, parted);
        world.set_default_link(Link {
            bandwidth: 125_000,
            ..Link::lan()
        });
        // Nothing changing meanwhile, every copy is a whole one, sent once.
        world.stop_clients();
        let before = world.stats.copies_again;
        let new = world.add_pod();
        let ready = world.run_while_not(ms(60_000), |world| scenario::ready(world, new));
        assert!(ready.is_some(), "seed {seed}: {new} never ready");
        assert!(
            world.run_while_not(ms(30_000), World::settled).is_some(),
            "seed {seed}"
        );
        world.run_for(ms(1_000));
        assert_eq!(
            world.stats.copies_again - before,
            0,
            "seed {seed}: sent twice"
        );
        assert!(
            (1..=200).contains(&world.stats.most_unanswered),
            "seed {seed}: {} bytes unanswered",
            world.stats.most_unanswered
        );
        assert_eq!(world.stale_copies(), 0, "seed {seed}: copies never in");
        let owner = world
            .alive()
            .find(|pod| Some(*pod) != world.leader())
            .unwrap();
        world.crash(owner);
        assert!(
            world.run_while_not(ms(10_000), World::settled).is_some(),
            "seed {seed}"
        );
        assert_eq!(world.lost(), 0, "seed {seed}: lost on failover");
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
    }
}

/// A pod replaced in a cluster whose every shard is copied whole in one part, over links that
/// drop what passes their queues as a pod's do (#610): the owners left copy each shard to its
/// new replicas within the window, so that none is dropped or sent twice, and no tick or
/// message makes more than the window's worth of copies for one replica; a leader is elected
/// within the usual time, the new pod let in, and every pod comes to hold every key.
///
/// The world gives work no time, so it cannot see a pod's thread frozen past an election, as
/// #610's was by building every copy at once: what one step makes is what stands for it.
#[test]
fn a_pod_replaced_is_copied_whole_shards_no_faster_than_their_answers() {
    // 256 shards of 200 keys, each shard about 10 KB, within one part of 16 KiB: an owner left
    // with half the shards has well over a megabyte to copy to a replica, where the queue of
    // copies to it holds 128 KiB, four windows, as a pod's 8 MiB is four of its 2 MiB. Every
    // copy at once, most were dropped, and made again every 50 ms faster than any got through.
    let replaced = Shape {
        preload: 200,
        clients: 0,
        part_bytes: 16 << 10,
        window_bytes: 32 << 10,
        ..Shape::defaults()
    };
    let keys = 200 * usize::from(replaced.shards);
    for seed in SEEDS {
        let (mut world, _) = scenario::cluster(seed, replaced);
        world.set_default_link(Link {
            waiting: Some((128 << 10, 32 << 10)),
            ..Link::lan()
        });
        let before = (world.stats.full, world.stats.copies_again);
        world.stats.most_copied_at_once = 0;
        let leader = world.leader().unwrap();
        world.crash(leader);
        let elected = world.run_while_not(ms(1_500), |world| world.leader().is_some());
        assert!(elected.is_some(), "seed {seed}: no leader");
        world.run_for(ms(1_000));
        let new = world.add_pod();
        let whole = |world: &World| {
            world.settled()
                && world
                    .alive()
                    .all(|pod| world.node(pod).is_some_and(|node| node.key_count() == keys))
        };
        assert!(
            world.run_while_not(ms(10_000), whole).is_some(),
            "seed {seed}: {new} never in, every key held by every pod"
        );
        assert_eq!(
            world.stats.full - before.0,
            0,
            "seed {seed}: dropped, its queue full"
        );
        assert_eq!(
            world.stats.copies_again - before.1,
            0,
            "seed {seed}: sent twice"
        );
        assert_eq!(
            world.stats.parts_more, 0,
            "seed {seed}: a copy in many parts"
        );
        assert!(
            world.stats.most_copied_at_once <= replaced.window_bytes + replaced.part_bytes,
            "seed {seed}: {} bytes of copies made at once",
            world.stats.most_copied_at_once
        );
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
    }
}

/// Whole copies go at the pace, whoever sends them (#616): a pod replaced, every shard copied
/// whole to it by the two left, takes them in no faster than the pace, give or take the first
/// part each owner sends at once and a cycle's lateness made up, and near it, not at a crawl;
/// so the catch-up takes the time the pace gives it. 256 shards of 200 keys, ~2.5 MB, at
/// 512 KiB a second: some five seconds.
#[test]
fn a_pod_replaced_takes_in_its_copies_no_faster_than_the_pace() {
    let replaced = Shape {
        preload: 200,
        clients: 0,
        part_bytes: 16 << 10,
        window_bytes: 32 << 10,
        pace_bytes: 512 << 10,
        ..Shape::defaults()
    };
    let keys = 200 * usize::from(replaced.shards);
    for seed in SEEDS {
        let (mut world, _) = scenario::cluster(seed, replaced);
        let leader = world.leader().unwrap();
        world.crash(leader);
        let elected = world.run_while_not(ms(1_500), |world| world.leader().is_some());
        assert!(elected.is_some(), "seed {seed}: no leader");
        world.run_for(ms(1_000));
        world.stats.most_taken_a_second = 0;
        let new = world.add_pod();
        let started = world.now();
        let whole = |world: &World| {
            world.settled()
                && world
                    .alive()
                    .all(|pod| world.node(pod).is_some_and(|node| node.key_count() == keys))
        };
        assert!(
            world.run_while_not(ms(60_000), whole).is_some(),
            "seed {seed}: {new} never in, every key held by every pod"
        );
        let took = world.now() - started;
        let most = world.stats.most_taken_a_second;
        let bound = replaced.pace_bytes + 2 * replaced.part_bytes + replaced.pace_bytes / 50;
        assert!(
            most <= bound,
            "seed {seed}: {most} bytes taken in a second, past {bound}"
        );
        assert!(
            most >= replaced.pace_bytes * 3 / 4,
            "seed {seed}: {most} bytes taken in a second at most: a crawl"
        );
        assert!(
            took >= ms(4_000),
            "seed {seed}: in after {} ms",
            took / ms(1)
        );
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
    }
}

/// A pod replaced is the only one copied whole (#616): at the failover and at each move back
/// to it, the pods holding its shards go on from where they hold them, under clients' load, so
/// whole copies go to the new pod alone, about one a shard, where every replica of every shard
/// changing owner was copied whole; and once all is quiet every pod holds what each key's owner
/// holds, neither less nor more, and the same keys.
#[test]
fn a_pod_replaced_is_the_only_one_copied_whole() {
    let replaced = Shape {
        preload: 50,
        ..Shape::defaults()
    };
    let shards = u64::from(replaced.shards);
    for seed in SEEDS {
        let (mut world, pods) = scenario::cluster(seed, replaced);
        world.run_for(ms(1_000));
        let leader = world.leader().unwrap();
        let gone = pods.iter().copied().find(|pod| *pod != leader).unwrap();
        let before = world.stats.whole_copies;
        world.crash(gone);
        world.run_for(ms(3_000));
        let failover = world.stats.whole_copies - before;
        let new = world.add_pod();
        assert!(
            world.run_while_not(ms(60_000), World::settled).is_some(),
            "seed {seed}: {new} never settled in"
        );
        world.stop_clients();
        world.run_for(ms(2_000));
        let whole = world.stats.whole_copies - before;
        assert_eq!(failover, 0, "seed {seed}: copied whole at the failover");
        assert!(
            (shards..=shards + shards / 16).contains(&whole),
            "seed {seed}: {whole} whole copies for {shards} shards"
        );
        assert_eq!(
            world.copies_apart(),
            0,
            "seed {seed}: copies apart from their owner's"
        );
        let counts: BTreeSet<usize> = world
            .alive()
            .filter_map(|pod| world.node(pod).map(|node| node.key_count()))
            .collect();
        assert_eq!(
            counts.len(),
            1,
            "seed {seed}: pods holding other keys: {counts:?}"
        );
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
    }
}

/// Past `max_key_bytes`, every pod evicts down within it, owned keys and copies alike, and an
/// owner's evictions reach its replicas: no replica keeps a key its owner evicted, so one
/// promoted when the owner crashes brings none of them back at their old counts.
#[test]
fn evictions_keep_every_pod_within_its_cap_and_never_come_back() {
    // Preloaded keys, each held by all three pods: 64 KB a pod, against a cap of half that.
    // No clients: keys charged meanwhile would pass the cap between sweeps, once a second, by
    // what they add in one.
    let preloaded = |key: Key| key > 1 << 40;
    for seed in SEEDS {
        let cap = 32_000;
        let (mut world, _) = scenario::cluster(
            seed,
            Shape {
                preload: 100,
                clients: 0,
                max_key_bytes: Some(cap),
                ..shape()
            },
        );
        world.run_for(ms(3_000));
        let table = world.table().unwrap().clone();
        let mut evicted = 0;
        for pod in world.alive().collect::<Vec<_>>() {
            let node = world.node(pod).unwrap();
            assert!(
                node.key_bytes() <= cap,
                "seed {seed}: pod {pod} over its cap"
            );
            evicted += node.evicted();
        }
        assert!(evicted > 0, "seed {seed}");
        for (index, shard) in table.shards.iter().enumerate() {
            let id = ShardId::try_from(index).unwrap();
            let owner = world.node(shard.owner.unwrap()).unwrap().keys_of(id);
            for replica in &shard.replicas {
                let held = world.node(*replica).unwrap().keys_of(id);
                let kept: Vec<_> = held
                    .difference(&owner)
                    .filter(|key| preloaded(**key))
                    .collect();
                assert!(
                    kept.is_empty(),
                    "seed {seed}: shard {id} replica {replica} kept {kept:?}"
                );
            }
        }
        // Its owner crashed, a shard's keys on the replica promoted are among those the owner
        // held.
        let victim = table.shards[0].owner.unwrap();
        let before: Vec<_> = (0..table.shards.len())
            .filter_map(|index| {
                let id = ShardId::try_from(index).ok()?;
                (table.owner(id) == Some(victim))
                    .then(|| (id, world.node(victim).unwrap().keys_of(id)))
            })
            .collect();
        world.crash(victim);
        world.run_for(ms(2_000));
        let after = world.table().unwrap().clone();
        for (id, held) in before {
            let now = world.node(after.owner(id).unwrap()).unwrap().keys_of(id);
            let back: Vec<_> = now
                .difference(&held)
                .filter(|key| preloaded(**key))
                .collect();
            assert!(
                back.is_empty(),
                "seed {seed}: shard {id} brought back {back:?}"
            );
        }
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
    }
}

/// A pod every other hears but that hears none of them holds no lease and serves nothing, and
/// its heartbeats say so: the leader fails its shards over while the cuts last, as it would a
/// pod gone.
#[test]
fn a_pod_heard_but_not_hearing_has_its_shards_failed_over() {
    for seed in SEEDS {
        let (mut world, pods) = scenario::cluster(seed, Shape { pods: 5, ..shape() });
        let leader = world.leader().unwrap();
        let table = world.table().unwrap().clone();
        let deaf = world
            .alive()
            .find(|pod| *pod != leader && table.owned_by(*pod).next().is_some())
            .unwrap();
        for other in pods.iter().copied().filter(|other| *other != deaf) {
            world.cut_one_way(other, deaf);
        }
        world.run_for(ms(2_000));
        let unserved = world.unserved_now();
        assert!(unserved.is_empty(), "seed {seed}: unserved {unserved:?}");
        assert_eq!(
            world.table().unwrap().owned_by(deaf).count(),
            0,
            "seed {seed}"
        );
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
    }
}

/// A pod heard but not hearing is failed over only once its heartbeats have said so for
/// `silence` (600 ms), not at the first: still a member 700 ms after the cuts, its lease gone
/// within 400 ms of them; failed over a little later, and served.
#[test]
fn a_pod_heard_but_not_hearing_is_failed_over_once_it_has_said_so_for_silence() {
    for seed in SEEDS {
        let (mut world, pods) = scenario::cluster(seed, Shape { pods: 5, ..shape() });
        let leader = world.leader().unwrap();
        let table = world.table().unwrap().clone();
        let deaf = world
            .alive()
            .find(|pod| *pod != leader && table.owned_by(*pod).next().is_some())
            .unwrap();
        for other in pods.iter().copied().filter(|other| *other != deaf) {
            world.cut_one_way(other, deaf);
        }
        world.run_for(ms(700));
        assert!(
            world.table().unwrap().has_member(deaf),
            "seed {seed}: taken out before it had said so for silence"
        );
        world.run_for(ms(1_300));
        assert!(
            !world.table().unwrap().has_member(deaf),
            "seed {seed}: never taken out"
        );
        let unserved = world.unserved_now();
        assert!(unserved.is_empty(), "seed {seed}: unserved {unserved:?}");
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
    }
}

/// A new pod that hears the leader only a second late and the others not at all, asking in
/// and heard, but holding no lease and never answering the leader's heartbeats within
/// `silence`, is never let in, as it would vote: the `silence` the leader waits on a pod that
/// says it holds no lease runs from its first heartbeat, and it asks in only once it hears
/// the leader, by then too late for one that has not answered.
#[test]
fn a_new_pod_heard_but_not_hearing_in_time_is_never_let_in() {
    for seed in SEEDS {
        let (mut world, pods) = scenario::cluster(seed, shape());
        let leader = world.leader().unwrap();
        let new = world.add_pod();
        for other in pods.iter().copied().filter(|other| *other != leader) {
            world.cut_one_way(other, new);
        }
        world.set_link(
            leader,
            new,
            Link {
                delay: ms(1_000),
                ..Link::lan()
            },
        );
        world.run_for(ms(3_000));
        assert!(
            world.history().all(|table| !table.has_member(new)),
            "seed {seed}: {new} let in"
        );
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
    }
}

/// A pod paused for longer than its lease but less than `silence`, a heartbeat and the
/// network's delay together, stays a member, though its first heartbeats on thawing, sent
/// before it has worked through what queued for it, say it hears nobody and holds no lease:
/// the leader waits `silence` on that, and by then it hears the others again. Taken out, it
/// would be copied every key it held again at each pause (#611).
#[test]
fn a_pod_paused_under_silence_stays_a_member_while_it_catches_up() {
    for seed in SEEDS {
        let (mut world, _) = scenario::cluster(seed, shape());
        let leader = world.leader().unwrap();
        let before = world.table().unwrap().stamp();
        let paused = world.alive().find(|pod| *pod != leader).unwrap();
        // Pauses at different points between its heartbeats.
        for round in 0..6 {
            world.run_for(ms(1_500 + 17 * round));
            world.freeze_catching_up(paused, ms(450), ms(100));
        }
        world.run_for(ms(2_000));
        let without: Vec<_> = world
            .history()
            .filter(|table| table.stamp() > before && !table.has_member(paused))
            .map(|table| table.stamp())
            .collect();
        assert!(
            without.is_empty(),
            "seed {seed}: {paused} taken out in {without:?}"
        );
        assert!(world.settled(), "seed {seed}: not settled");
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
    }
}

/// The leader paused for longer than the others' leases but less than `silence` less two
/// heartbeats and a round trip keeps the lead: the heartbeats the others sent it meanwhile, no
/// longer hearing it, echo none of its own, and on thawing it still counts them hearing it by
/// the echoes they gave before, within `silence`, until they answer its first heartbeats.
/// Otherwise it would step down at a pause, for an election (#611). Its last echo before the
/// pause rides the others' next heartbeat after the one it echoes, a round trip and up to a
/// heartbeat late, hence the two heartbeats. The others answer 10 ms late, as pods do from
/// behind the requests queued in their one task: answered at once, it has their answers
/// before its next tick, and never reads the heartbeats echoing none on their own.
#[test]
fn a_leader_paused_under_silence_keeps_the_lead() {
    for seed in SEEDS {
        let (mut world, _) = scenario::cluster(seed, shape());
        world.set_default_link(Link {
            delay: ms(10),
            ..Link::lan()
        });
        world.run_for(ms(1_000));
        let leader = world.leader().unwrap();
        let before = world.table().unwrap().stamp();
        // Pauses at different points between its heartbeats.
        for round in 0..6 {
            world.run_for(ms(1_500 + 17 * round));
            world.freeze(leader, ms(350));
        }
        world.run_for(ms(2_000));
        assert_eq!(world.leader(), Some(leader), "seed {seed}: lead lost");
        let later: Vec<_> = world
            .history()
            .filter(|table| table.stamp() > before && table.term != before.0)
            .map(|table| table.stamp())
            .collect();
        assert!(
            later.is_empty(),
            "seed {seed}: tables of other terms {later:?}"
        );
        assert!(world.settled(), "seed {seed}: not settled");
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
    }
}

/// A pod that cannot hear the leader alone still holds a lease through the others, and its
/// heartbeats say so: the leader leaves it its shards, which it goes on serving, rather than
/// give them a second owner while it learns of the move from the others.
#[test]
fn a_pod_not_hearing_the_leader_alone_keeps_its_shards() {
    for seed in SEEDS {
        let (mut world, _) = scenario::cluster(seed, Shape { pods: 5, ..shape() });
        let leader = world.leader().unwrap();
        let table = world.table().unwrap().clone();
        let deaf = world
            .alive()
            .find(|pod| *pod != leader && table.owned_by(*pod).next().is_some())
            .unwrap();
        let its_own: Vec<_> = table.owned_by(deaf).collect();
        world.cut_one_way(leader, deaf);
        world.run_for(ms(2_000));
        let now: Vec<_> = world.table().unwrap().owned_by(deaf).collect();
        assert_eq!(now, its_own, "seed {seed}");
        let unserved = world.unserved_now();
        assert!(unserved.is_empty(), "seed {seed}: unserved {unserved:?}");
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
    }
}

/// A pod the leader hears but that cannot hear the leader, nor another pod, holds no lease;
/// an owner crashing then, the leader promotes, of the owner's replicas, the first that has
/// answered its heartbeats, so that the owner's shards are served again.
#[test]
fn a_crashed_owners_shards_go_to_a_replica_that_answers() {
    for seed in SEEDS {
        let (mut world, _) = scenario::cluster(seed, Shape { pods: 5, ..shape() });
        let leader = world.leader().unwrap();
        // An owner, not the leader, of a shard whose first replica is not the leader either:
        // that replica is the one cut off, first in line for the shard.
        let table = world.table().unwrap().clone();
        let (owner, deaf) = table
            .shards
            .iter()
            .find_map(|shard| {
                let owner = shard.owner?;
                let first = *shard.replicas.first()?;
                (owner != leader && first != leader).then_some((owner, first))
            })
            .unwrap();
        let other = world
            .alive()
            .find(|pod| ![leader, owner, deaf].contains(pod))
            .unwrap();
        world.cut_one_way(leader, deaf);
        world.cut_one_way(other, deaf);
        world.run_for(ms(1_000));
        world.crash(owner);
        world.run_for(ms(2_000));
        let unserved = world.unserved_now();
        assert!(unserved.is_empty(), "seed {seed}: unserved {unserved:?}");
        assert!(
            world.stats.violations.is_empty(),
            "{:?}",
            world.stats.violations
        );
    }
}

/// A replica crashing costs its owners no whole copies while the leader has yet to take it
/// out: unanswered, it is sent again only what changed since it last answered, not all the
/// shards hold.
#[test]
fn a_crashed_replica_is_sent_what_changed_not_whole_shards() {
    for seed in SEEDS {
        let (mut world, _) = scenario::cluster(
            seed,
            Shape {
                preload: 1_000,
                ..shape()
            },
        );
        let replicate = |world: &World| {
            world
                .stats
                .bytes_by_kind
                .get("replicate")
                .copied()
                .unwrap_or(0)
        };
        let leader = world.leader().unwrap();
        let victim = world.alive().find(|pod| *pod != leader).unwrap();
        // What 400 ms of copies costs with nobody down, then with a replica crashed, not yet
        // taken out: the leader times its silence from the last of its own heartbeats the
        // replica echoed, up to a heartbeat before the crash, so 500 ms first.
        let start = replicate(&world);
        world.run_for(ms(400));
        let steady = replicate(&world) - start;
        let before = replicate(&world);
        world.crash(victim);
        world.run_for(ms(400));
        let crashed = replicate(&world) - before;
        let whole = 1_000 * 16;
        assert!(
            crashed < steady + whole,
            "seed {seed}: {crashed} bytes of copies, {steady} with nobody down, a whole shard {whole}"
        );
    }
}

/// With nobody down and nothing lost, every copy is sent once: a replica answering each is
/// never taken for one behind, and sent again what it holds.
#[test]
fn with_nothing_lost_no_copy_is_sent_twice() {
    for seed in SEEDS {
        let (mut world, _) = scenario::cluster(seed, shape());
        let before = world.stats.copies_again;
        world.run_for(ms(2_000));
        assert_eq!(world.stats.copies_again - before, 0, "seed {seed}");
    }
}

/// Most of the voting set lost, the cluster formed again from the pods left, an owner and
/// its replica among them, the owner keeping its shards under the same shard terms: copies
/// it numbers afresh, some lost, must still be repaired, though the replica held higher
/// numbers from before.
#[test]
fn copies_after_forming_again_are_repaired() {
    for seed in SEEDS {
        let (mut world, pods) = scenario::cluster(seed, Shape { pods: 5, ..shape() });
        // Long enough that the replicas hold copies numbered in the hundreds.
        world.run_for(ms(5_000));
        for pod in pods.iter().take(3) {
            world.crash(*pod);
        }
        let _ = world.add_pod();
        let formed = world.run_while_not(ms(10_000), |world| {
            world.generation() == 2 && world.settled()
        });
        assert!(formed.is_some(), "seed {seed}");
        // Copies numbered afresh, below those numbers, some lost; then the keys go quiet.
        world.set_default_link(Link {
            loss_per_million: 100_000,
            ..Link::lan()
        });
        world.run_for(ms(1_000));
        world.stop_clients();
        world.run_for(ms(200));
        world.set_default_link(Link::lan());
        assert!(
            world.run_while_not(ms(5_000), World::settled).is_some(),
            "seed {seed}"
        );
        world.run_for(ms(1_000));
        assert_eq!(
            world.stale_copies(),
            0,
            "seed {seed}: copies never repaired"
        );
    }
}
