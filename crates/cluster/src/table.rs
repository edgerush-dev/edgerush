//! The table the leader publishes, and the pure rules it is changed by: who votes, who owns
//! which shard, and who keeps its replicas.

use crate::{Key, NodeId, ShardId};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// One shard: its owner, its replicas, and its term, raised whenever its owner changes, so that
/// a copy from an owner it has moved on from is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shard {
    /// The member that answers for its keys; none if no member could take it.
    pub owner: Option<NodeId>,
    /// The members that keep a copy, to take over from.
    pub replicas: Vec<NodeId>,
    /// Raised at every change of owner.
    pub term: u64,
}

/// A move the leader asks for: `to` takes `shard`, filled by its owner until caught up. An
/// owner move hands it the shard; a relocation (`replacing` a replica) puts it in that
/// replica's place, the owner serving throughout (#699).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Move {
    /// The shard.
    pub shard: ShardId,
    /// The member taking it.
    pub to: NodeId,
    /// The replica it takes the place of; none for an owner move.
    pub replacing: Option<NodeId>,
    /// The number of the table it was planned from: a move dropped and asked for again is
    /// another move.
    pub from: (u64, u64),
}

/// The cluster's state as the leader publishes it, numbered by the leader's term and a version
/// that rises with every table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    /// The term of the leader that published it.
    pub term: u64,
    /// Rises with every table, across terms.
    pub version: u64,
    /// The members, in order, each with its address: where it is reached, `host:port`.
    pub members: BTreeMap<NodeId, String>,
    /// The members whose votes count, in order; one gone may be kept, counted absent.
    pub voting: Vec<NodeId>,
    /// Members on their way out: they own nothing new and are not kept in the voting set.
    pub draining: Vec<NodeId>,
    /// The shards, by number.
    pub shards: Vec<Shard>,
    /// Shards to be handed by their owner to another member, a replica caught up: draining
    /// members' shards, and those moved to even the load out; and replicas to be relocated.
    /// At most one a shard.
    pub moves: Vec<Move>,
}

/// A table as what changed from the one before it: its number, its few lists whole, and the
/// shards that changed alone — what a leader publishes to a pod holding the one before, as
/// Elasticsearch publishes diffs, nearly all of a table being its shards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Changes {
    /// The table's term.
    pub term: u64,
    /// Its version.
    pub version: u64,
    /// Its members, with their addresses.
    pub members: BTreeMap<NodeId, String>,
    /// Its voting set.
    pub voting: Vec<NodeId>,
    /// Its members draining.
    pub draining: Vec<NodeId>,
    /// Its moves.
    pub moves: Vec<Move>,
    /// The shards changed, by number.
    pub shards: Vec<(ShardId, Shard)>,
}

impl Table {
    /// What changed from `base` to this table.
    #[must_use]
    pub fn changes_from(&self, base: &Self) -> Changes {
        let shards = self
            .shards
            .iter()
            .enumerate()
            .filter(|(index, shard)| base.shards.get(*index) != Some(*shard))
            .filter_map(|(index, shard)| Some((ShardId::try_from(index).ok()?, shard.clone())))
            .collect();
        Changes {
            term: self.term,
            version: self.version,
            members: self.members.clone(),
            voting: self.voting.clone(),
            draining: self.draining.clone(),
            moves: self.moves.clone(),
            shards,
        }
    }

    /// The table `changes` make of this one; none if they name a shard it lacks.
    #[must_use]
    pub fn with_changes(&self, changes: Changes) -> Option<Self> {
        let mut shards = self.shards.clone();
        for (index, shard) in changes.shards {
            *shards.get_mut(usize::from(index))? = shard;
        }
        Some(Self {
            term: changes.term,
            version: changes.version,
            members: changes.members,
            voting: changes.voting,
            draining: changes.draining,
            shards,
            moves: changes.moves,
        })
    }

    /// Its number: a later table has a larger one.
    #[must_use]
    pub const fn stamp(&self) -> (u64, u64) {
        (self.term, self.version)
    }

    /// The owner of `shard`, if it has one.
    #[must_use]
    pub fn owner(&self, shard: ShardId) -> Option<NodeId> {
        self.shards
            .get(usize::from(shard))
            .and_then(|shard| shard.owner)
    }

    /// Whether `member` is one.
    #[must_use]
    pub fn has_member(&self, member: NodeId) -> bool {
        self.members.contains_key(&member)
    }

    /// Whether `member` votes.
    #[must_use]
    pub fn votes(&self, member: NodeId) -> bool {
        self.voting.binary_search(&member).is_ok()
    }

    /// Whether `member` is draining.
    #[must_use]
    pub fn is_draining(&self, member: NodeId) -> bool {
        self.draining.binary_search(&member).is_ok()
    }

    /// The shards `member` owns.
    pub fn owned_by(&self, member: NodeId) -> impl Iterator<Item = ShardId> + '_ {
        self.shards
            .iter()
            .enumerate()
            .filter(move |(_, shard)| shard.owner == Some(member))
            .filter_map(|(index, _)| ShardId::try_from(index).ok())
    }

    /// The same table but for its number: whether publishing `other` would change anything.
    #[must_use]
    pub fn same_content(&self, other: &Self) -> bool {
        self.members == other.members
            && self.voting == other.voting
            && self.draining == other.draining
            && self.shards == other.shards
            && self.moves == other.moves
    }

    /// Where `shard` is being moved to, if it is.
    #[must_use]
    pub fn move_of(&self, shard: ShardId) -> Option<NodeId> {
        self.asked(shard).map(|(to, _)| to)
    }

    /// Where `shard` is being moved to, if it is, and the number of the table that move was
    /// planned from.
    #[must_use]
    pub fn asked(&self, shard: ShardId) -> Option<(NodeId, (u64, u64))> {
        self.planned(shard)
            .map(|planned| (planned.to, planned.from))
    }

    /// The move of `shard`, if one is asked for.
    #[must_use]
    pub fn planned(&self, shard: ShardId) -> Option<&Move> {
        self.moves.iter().find(|planned| planned.shard == shard)
    }
}

/// The shard of `key`, among `shards`.
#[must_use]
pub fn shard_of(key: Key, shards: u16) -> ShardId {
    let shards = u64::from(shards.max(1));
    // Below `shards`, a u16, so the conversion holds.
    ShardId::try_from(crate::key::mixed(key) % shards).unwrap_or(0)
}

/// SplitMix64's finaliser: spreads a number's bits, a key's over the shards ([`crate::key::mixed`]).
#[must_use]
pub const fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Whether the members `have` says yes to are more than half of `voting`. An empty set has no
/// majority.
pub fn is_quorum(voting: &[NodeId], have: impl Fn(NodeId) -> bool) -> bool {
    let yes = voting.iter().filter(|member| have(**member)).count();
    yes * 2 > voting.len()
}

/// The largest odd number not above `n`, or nothing for nothing.
#[must_use]
pub const fn round_down_to_odd(n: usize) -> usize {
    if n == 0 { 0 } else { n - (1 - n % 2) }
}

/// The voting set the leader works towards, a member a table ([`voting_step`]), as
/// Elasticsearch's reconfigurator chooses it: the live members that are not draining, rounded
/// down to an odd number, but at least three once the set has held three — a member gone is
/// then kept, counted absent, rather than leave fewer, though one draining is not, and the set
/// is then odd all the same. Live members already voting come first, then the others by
/// identity. A set the live members are no majority of is not worked towards: the present one
/// is kept.
#[must_use]
pub fn voting_set(table: &Table, live: &BTreeSet<NodeId>) -> Vec<NodeId> {
    let eligible: Vec<NodeId> = table
        .members
        .keys()
        .copied()
        .filter(|member| live.contains(member) && !table.is_draining(*member))
        .collect();
    let floor = if table.voting.len() >= 3 { 3 } else { 1 };
    let target = round_down_to_odd(eligible.len()).max(floor);
    let mut chosen: Vec<NodeId> = eligible
        .iter()
        .copied()
        .filter(|member| table.votes(*member))
        .collect();
    for member in &eligible {
        if chosen.len() >= target {
            break;
        }
        if !chosen.contains(member) {
            chosen.push(*member);
        }
    }
    chosen.truncate(target);
    // Short of the target: voters gone stay, counted absent, as long as they are not draining.
    for member in &table.voting {
        if chosen.len() >= target {
            break;
        }
        if !chosen.contains(member) && !table.is_draining(*member) {
            chosen.push(*member);
        }
    }
    // Still short, with voters draining given way: odd all the same, the live ones kept.
    chosen.truncate(round_down_to_odd(chosen.len()));
    chosen.sort_unstable();
    if chosen.is_empty() || !is_quorum(&chosen, |member| live.contains(&member)) {
        return table.voting.clone();
    }
    chosen
}

/// The voting set `table`, the next table, takes, from `from`, the committed table's: one member
/// nearer the set worked towards ([`voting_set`]), a member added first, else one taken out —
/// one not live first, then one draining, then the highest identity — or `from` itself where
/// that would leave a set the live members are no majority of. Owners serve on leases from a
/// majority of their own table's set, so consecutive sets must share a member in any two
/// majorities, which one member a table gives: a pod still on the table before hears of the
/// table after through that member. Changed by more at once, a majority of the old set and one
/// of the new could share none, and a commit reaching one side of a cut would leave both sides
/// serving the same shards for as long as it lasted (#888).
#[must_use]
pub fn voting_step(from: &[NodeId], table: &Table, live: &BTreeSet<NodeId>) -> Vec<NodeId> {
    let target = voting_set(table, live);
    let mut next = from.to_vec();
    if let Some(added) = target.iter().find(|member| !from.contains(member)) {
        next.push(*added);
    } else if let Some(out) = from
        .iter()
        .copied()
        .filter(|member| !target.contains(member))
        .min_by_key(|member| {
            (
                live.contains(member),
                !table.is_draining(*member),
                Reverse(*member),
            )
        })
    {
        next.retain(|member| *member != out);
    }
    next.sort_unstable();
    if !is_quorum(&next, |member| live.contains(&member)) {
        return from.to_vec();
    }
    next
}

/// The first table of a cluster formed by `members`, with their addresses: the lowest of them
/// voting, as many as is
/// odd, and the shards dealt out among them, each with `replicas` copies on the members after
/// its owner, and the table's term: the generation in its upper half, so that a cluster formed
/// without the latest table, its holder cut off, outranks every owner of an earlier one.
#[must_use]
pub fn first(members: &BTreeMap<NodeId, String>, shards: u16, replicas: usize, term: u64) -> Table {
    let ids: Vec<NodeId> = members.keys().copied().collect();
    let voting: Vec<NodeId> = ids
        .iter()
        .copied()
        .take(round_down_to_odd(ids.len()))
        .collect();
    let shards = (0..usize::from(shards))
        .map(|index| {
            let owner = ids.get(index % ids.len().max(1)).copied();
            let replicas = (1..=replicas.min(ids.len().saturating_sub(1)))
                .filter_map(|step| ids.get((index + step) % ids.len()).copied())
                .collect();
            Shard {
                owner,
                replicas,
                term,
            }
        })
        .collect();
    Table {
        term,
        version: 1,
        members: members.clone(),
        voting,
        draining: Vec::new(),
        shards,
        moves: Vec::new(),
    }
}

/// What the leader changes in `table` given the members it hears (`live`), those that have
/// answered its heartbeats within a lease (`answering`) and those asking to join (`joining`, each with
/// the address it gave): new members taken in, members gone taken out, each shard whose owner is gone given to a live
/// replica with its term raised, replicas gone replaced so that each shard keeps `replicas`
/// live copies where it can, and the voting set worked towards. `None` when nothing changes.
/// The term and version are left to the publisher. `lacking` holds the shards each member
/// last said, under `table`, that it holds no whole copy of; a member it does not name said
/// nothing under `table`.
///
/// `waiting` holds the shards short of `replicas` whose wait for a pod to take their slots
/// has not run out; a shard that loses a copy here to a member gone that was not draining
/// waits too, while one that loses it to a member draining does not, as that pod is not
/// coming back (#760). A waiting shard's slots go only to a member holding fewer copies than
/// the most any holds: a pod joining in its crashed one's place, which the pods left, level,
/// would otherwise take in and then hand on to it.
#[must_use]
pub fn repair(
    table: &Table,
    live: &BTreeSet<NodeId>,
    answering: &BTreeSet<NodeId>,
    joining: &BTreeMap<NodeId, String>,
    replicas: usize,
    lacking: &BTreeMap<NodeId, BTreeSet<ShardId>>,
    waiting: &BTreeSet<ShardId>,
) -> Option<Table> {
    let mut next = table.clone();
    next.members.retain(|member, _| live.contains(member));
    for (member, address) in joining {
        if live.contains(member) {
            // A member's address is fixed for its life: one it gives again changes nothing.
            next.members
                .entry(*member)
                .or_insert_with(|| address.clone());
        }
    }
    let members = next.members.clone();
    next.draining.retain(|member| members.contains_key(member));
    let gone = |member: &NodeId| !members.contains_key(member);
    // Gone without draining: perhaps a crash, its replacement on its way.
    let lost = |member: &NodeId| gone(member) && !table.is_draining(*member);
    let mut waits = waiting.clone();
    for (index, shard) in next.shards.iter_mut().enumerate() {
        let losing = shard.owner.iter().chain(&shard.replicas).any(lost);
        if let (true, Ok(id)) = (losing, ShardId::try_from(index)) {
            let _ = waits.insert(id);
        }
        shard.replicas.retain(|replica| !gone(replica));
        if shard.owner.is_some_and(|owner| gone(&owner)) {
            // A live replica not draining that has answered the leader — one the leader hears
            // but that does not hear it may hold no lease, and never serve — else the first not
            // draining, else any live replica. Of the first kind, one known to hold the shard
            // whole first, then one not known either way, then one said to lack it, the first
            // of each: one still taking its whole copy serves only when no other can (#701).
            let not_draining = |replica: &NodeId| !next.draining.contains(replica);
            let id = ShardId::try_from(index).ok();
            let known = |replica: &NodeId| match (id, lacking.get(replica)) {
                (Some(id), Some(shards)) if shards.contains(&id) => 2,
                (Some(_), Some(_)) => 0,
                _ => 1,
            };
            let promoted = shard
                .replicas
                .iter()
                .copied()
                .filter(|replica| not_draining(replica) && answering.contains(replica))
                .min_by_key(known)
                .or_else(|| shard.replicas.iter().copied().find(not_draining))
                .or_else(|| shard.replicas.first().copied());
            if let Some(promoted) = promoted {
                shard.owner = Some(promoted);
                shard.replicas.retain(|replica| *replica != promoted);
                shard.term += 1;
            }
        }
    }
    // A shard every copy of which is gone, a majority left: a live member takes it empty, its
    // counts lost, an overshoot, rather than nobody serving it for good — one that has
    // answered the leader and is not draining first, fewest owned first.
    for index in 0..next.shards.len() {
        if !next.shards[index].owner.is_some_and(|owner| gone(&owner)) {
            continue;
        }
        let taker = members.keys().copied().min_by_key(|member| {
            (
                next.draining.contains(member),
                !answering.contains(member),
                next.owned_by(*member).count(),
                *member,
            )
        });
        if let (Some(taker), Some(shard)) = (taker, next.shards.get_mut(index)) {
            shard.owner = Some(taker);
            shard.term += 1;
        }
    }
    fill_replicas(&mut next, replicas, &waits);
    next.voting = voting_step(&table.voting, &next, live);
    (!next.same_content(table)).then_some(next)
}

/// Gives every shard `replicas` copies where there are members for them, each new one on the
/// member holding fewest so far, never its owner, and none on a member draining; a shard
/// `waiting` only on a member holding fewer than the most any holds.
fn fill_replicas(table: &mut Table, replicas: usize, waiting: &BTreeSet<ShardId>) {
    let mut load: BTreeMap<NodeId, usize> = table
        .members
        .keys()
        .filter(|member| !table.draining.contains(member))
        .map(|member| (*member, 0))
        .collect();
    for shard in &table.shards {
        for member in shard.owner.iter().chain(&shard.replicas) {
            if let Some(count) = load.get_mut(member) {
                *count += 1;
            }
        }
    }
    for (index, shard) in table.shards.iter_mut().enumerate() {
        let waits = ShardId::try_from(index).is_ok_and(|id| waiting.contains(&id));
        while shard.replicas.len() < replicas {
            let most = load.values().copied().max().unwrap_or(0);
            let pick = load
                .iter()
                .filter(|(member, count)| {
                    shard.owner != Some(**member)
                        && !shard.replicas.contains(member)
                        && (!waits || **count < most)
                })
                .min_by_key(|(member, count)| (**count, **member))
                .map(|(member, _)| *member);
            let Some(pick) = pick else { break };
            shard.replicas.push(pick);
            if let Some(count) = load.get_mut(&pick) {
                *count += 1;
            }
        }
    }
}

/// The moves the leader asks for, at most `most` at once: each shard of a draining owner to a
/// live replica not draining (or else the live member owning fewest), then shards from the
/// live members owning most to those owning fewest, until no two differ by more than one, then
/// replicas relocated from the members holding most copies to those holding fewest, likewise.
/// Moves already asked for stay while their shard's owner and target still stand; the rest go.
/// A shard is moved only to a member that has answered the leader's heartbeats within a lease
/// (`answering`): one the leader hears but that does not hear it may hold no lease, and never
/// serve what it takes. `None` when nothing changes.
#[must_use]
pub fn plan_moves(
    table: &Table,
    live: &BTreeSet<NodeId>,
    answering: &BTreeSet<NodeId>,
    most: usize,
) -> Option<Table> {
    let mut next = table.clone();
    let takers: Vec<NodeId> = table
        .members
        .keys()
        .copied()
        .filter(|member| {
            live.contains(member) && answering.contains(member) && !table.is_draining(*member)
        })
        .collect();
    next.moves.retain(|planned| {
        let Some(entry) = table.shards.get(usize::from(planned.shard)) else {
            return false;
        };
        let owner_stands = entry
            .owner
            .is_some_and(|owner| owner != planned.to && live.contains(&owner));
        let relocation_stands = planned.replacing.is_none_or(|replacing| {
            // A draining owner's shard goes first, by a move of its own.
            entry.owner.is_some_and(|owner| !table.is_draining(owner))
                && entry.replicas.contains(&replacing)
                && !entry.replicas.contains(&planned.to)
        });
        takers.contains(&planned.to) && owner_stands && relocation_stands
    });
    let mut owned: BTreeMap<NodeId, usize> = takers.iter().map(|member| (*member, 0)).collect();
    for shard in &table.shards {
        if let Some(count) = shard.owner.and_then(|owner| owned.get_mut(&owner)) {
            *count += 1;
        }
    }
    // An owner move already asked for counts as done; a relocation moves no ownership.
    for planned in next
        .moves
        .iter()
        .filter(|planned| planned.replacing.is_none())
    {
        if let Some(count) = table
            .owner(planned.shard)
            .and_then(|owner| owned.get_mut(&owner))
        {
            *count = count.saturating_sub(1);
        }
        if let Some(count) = owned.get_mut(&planned.to) {
            *count += 1;
        }
    }
    let fewest = |owned: &BTreeMap<NodeId, usize>| {
        owned
            .iter()
            .min_by_key(|(member, count)| (**count, **member))
            .map(|(member, _)| *member)
    };
    // Draining owners first.
    for (index, shard) in table.shards.iter().enumerate() {
        if next.moves.len() >= most {
            break;
        }
        let Ok(id) = ShardId::try_from(index) else {
            continue;
        };
        let Some(owner) = shard.owner else { continue };
        if !table.is_draining(owner) || next.move_of(id).is_some() || !live.contains(&owner) {
            continue;
        }
        let to = shard
            .replicas
            .iter()
            .copied()
            .find(|replica| takers.contains(replica))
            .or_else(|| fewest(&owned));
        if let Some(to) = to {
            next.moves.push(Move {
                shard: id,
                to,
                replacing: None,
                from: table.stamp(),
            });
            if let Some(count) = owned.get_mut(&to) {
                *count += 1;
            }
        }
    }
    // Then evening out.
    while next.moves.len() < most {
        let Some(light) = fewest(&owned) else { break };
        let heavy = owned
            .iter()
            .max_by_key(|(member, count)| (**count, std::cmp::Reverse(**member)))
            .map(|(member, count)| (*member, *count));
        let Some((heavy, most_owned)) = heavy else {
            break;
        };
        let least = owned.get(&light).copied().unwrap_or(0);
        if most_owned <= least + 1 {
            break;
        }
        // One of the heavy member's shards not moving yet, one the light member keeps a copy
        // of if there is one.
        let candidates: Vec<ShardId> = table
            .owned_by(heavy)
            .filter(|shard| next.move_of(*shard).is_none())
            .collect();
        let pick = candidates
            .iter()
            .copied()
            .find(|shard| {
                table
                    .shards
                    .get(usize::from(*shard))
                    .is_some_and(|shard| shard.replicas.contains(&light))
            })
            .or_else(|| candidates.first().copied());
        let Some(pick) = pick else { break };
        next.moves.push(Move {
            shard: pick,
            to: light,
            replacing: None,
            from: table.stamp(),
        });
        if let Some(count) = owned.get_mut(&heavy) {
            *count -= 1;
        }
        if let Some(count) = owned.get_mut(&light) {
            *count += 1;
        }
    }
    relocate_copies(table, &mut next, &takers, live, most);
    next.moves.sort_unstable();
    (next.moves != table.moves).then_some(next)
}

/// Last, copies: replicas relocated from the members holding most copies, owned and
/// replicated together, to those holding fewest, each to one lacking the shard, until no two
/// differ by more than one (#700). Only between members that answer and are not
/// draining: a draining member's replica slots are refilled once it has left, not relocated.
/// Every move asked for counts as done: a relocation takes a copy from the replica it replaces
/// and gives it to its taker, as does an owner move to a member holding no copy, its old owner
/// leaving the shard; one to a replica swaps the two, which hold a copy each still.
fn relocate_copies(
    table: &Table,
    next: &mut Table,
    takers: &[NodeId],
    live: &BTreeSet<NodeId>,
    most: usize,
) {
    let mut held: BTreeMap<NodeId, usize> = takers.iter().map(|member| (*member, 0)).collect();
    for shard in &table.shards {
        for member in shard.owner.iter().chain(&shard.replicas) {
            if let Some(count) = held.get_mut(member) {
                *count += 1;
            }
        }
    }
    for planned in &next.moves {
        let Some(entry) = table.shards.get(usize::from(planned.shard)) else {
            continue;
        };
        let from = match planned.replacing {
            Some(replacing) => Some(replacing),
            None if entry.replicas.contains(&planned.to) => continue,
            None => entry.owner,
        };
        if let Some(count) = from.and_then(|from| held.get_mut(&from)) {
            *count = count.saturating_sub(1);
        }
        if let Some(count) = held.get_mut(&planned.to) {
            *count += 1;
        }
    }
    while next.moves.len() < most {
        // Most first, then fewest first; ties by the lowest id, as ownership is evened.
        let mut order: Vec<(usize, NodeId)> = held
            .iter()
            .map(|(member, count)| (*count, *member))
            .collect();
        order.sort_unstable_by_key(|(count, member)| (std::cmp::Reverse(*count), *member));
        let mut lights = order.clone();
        lights.sort_unstable();
        // The heaviest member with a shard to give the lightest it can give one to, two or
        // more copies apart: the heaviest and lightest of all may have none between them —
        // every shard the one replicates the other holds already — while others do.
        let pick = order.iter().find_map(|(most_held, heavy)| {
            lights
                .iter()
                .take_while(|(fewest, _)| fewest + 1 < *most_held)
                .find_map(|(_, light)| {
                    giveable(table, next, live, *heavy, *light).map(|shard| (shard, *heavy, *light))
                })
        });
        // None between any two members two or more apart: by way of a member one fewer than
        // the heavy one, which gives a shard on to the light one in the next round.
        let pick = pick.or_else(|| {
            order.iter().find_map(|(most_held, heavy)| {
                order
                    .iter()
                    .filter(|(count, middle)| count + 1 == *most_held && middle != heavy)
                    .find_map(|(_, middle)| {
                        let onward = lights
                            .iter()
                            .take_while(|(fewest, _)| fewest + 1 < *most_held)
                            .any(|(_, light)| {
                                giveable(table, next, live, *middle, *light).is_some()
                            });
                        if !onward {
                            return None;
                        }
                        giveable(table, next, live, *heavy, *middle)
                            .map(|shard| (shard, *heavy, *middle))
                    })
            })
        });
        let Some((shard, heavy, light)) = pick else {
            break;
        };
        next.moves.push(Move {
            shard,
            to: light,
            replacing: Some(heavy),
            from: table.stamp(),
        });
        if let Some(count) = held.get_mut(&heavy) {
            *count -= 1;
        }
        if let Some(count) = held.get_mut(&light) {
            *count += 1;
        }
    }
}

/// A shard `heavy` replicates and `light` lacks, not moving yet, its owner live and not
/// draining: a relocation from the one to the other that stands, as `plan_moves` keeps it.
fn giveable(
    table: &Table,
    next: &Table,
    live: &BTreeSet<NodeId>,
    heavy: NodeId,
    light: NodeId,
) -> Option<ShardId> {
    table.shards.iter().enumerate().find_map(|(index, entry)| {
        let shard = ShardId::try_from(index).ok()?;
        let stands = next.planned(shard).is_none()
            && entry.owner.is_some_and(|owner| {
                owner != light && live.contains(&owner) && !table.is_draining(owner)
            })
            && entry.replicas.contains(&heavy)
            && !entry.replicas.contains(&light);
        stands.then_some(shard)
    })
}

/// `table` with `shard` handed to `to`: its owner, its term raised, its move done. If `to` was
/// one of its replicas, the old owner takes its place, first among them, unless it is
/// draining; else the old owner leaves it, so that the shard keeps the replicas it had, no
/// more (#698).
#[must_use]
pub fn moved(table: &Table, shard: ShardId, to: NodeId) -> Option<Table> {
    let mut next = table.clone();
    let entry = next.shards.get_mut(usize::from(shard))?;
    let old = entry.owner?;
    if old == to {
        return None;
    }
    entry.owner = Some(to);
    entry.term += 1;
    let was_replica = entry.replicas.contains(&to);
    entry.replicas.retain(|replica| *replica != to);
    // A taker holding no copy means the shard is not short of `replicas` without the old
    // owner: the leader's repair, run before a move completes, fills a short shard on any
    // member not draining that holds no copy, and the taker was one.
    if was_replica && !table.is_draining(old) {
        entry.replicas.insert(0, old);
    }
    next.moves.retain(|planned| planned.shard != shard);
    Some(next)
}

/// `table` asking for `shard`'s replica `replacing` to be relocated to `to`, planned from it:
/// `None` unless that stands — no move of the shard asked for, `replacing` among its replicas,
/// `to` a member not draining holding no copy, and the owner not draining, whose shard goes
/// first by a move of its own.
#[must_use]
pub fn relocate(table: &Table, shard: ShardId, to: NodeId, replacing: NodeId) -> Option<Table> {
    let entry = table.shards.get(usize::from(shard))?;
    let stands = table.planned(shard).is_none()
        && table.has_member(to)
        && !table.is_draining(to)
        && entry
            .owner
            .is_some_and(|owner| owner != to && !table.is_draining(owner))
        && entry.replicas.contains(&replacing)
        && !entry.replicas.contains(&to);
    if !stands {
        return None;
    }
    let mut next = table.clone();
    next.moves.push(Move {
        shard,
        to,
        replacing: Some(replacing),
        from: table.stamp(),
    });
    next.moves.sort_unstable();
    Some(next)
}

/// `table` with `to` in `replacing`'s place among `shard`'s replicas, its relocation done, the
/// owner and term unchanged: `None` unless `replacing` is still one and `to` holds no copy.
fn relocated(table: &Table, shard: ShardId, to: NodeId, replacing: NodeId) -> Option<Table> {
    let mut next = table.clone();
    let entry = next.shards.get_mut(usize::from(shard))?;
    if entry.owner == Some(to) || entry.replicas.contains(&to) {
        return None;
    }
    let slot = entry
        .replicas
        .iter_mut()
        .find(|replica| **replica == replacing)?;
    *slot = to;
    next.moves.retain(|planned| planned.shard != shard);
    Some(next)
}

/// `table` with `shard` handed to `to`, or `to` put in the place of the replica it relocates,
/// as its owner reports `to` caught up on the move planned from table `from`: `None` unless the
/// table asks for that move still, not one dropped since, or asked for again after, for which
/// `to` may hold nothing.
#[must_use]
pub fn handed_on(table: &Table, shard: ShardId, to: NodeId, from: (u64, u64)) -> Option<Table> {
    let planned = table.planned(shard)?;
    if (planned.to, planned.from) != (to, from) {
        return None;
    }
    match planned.replacing {
        None => moved(table, shard, to),
        Some(replacing) => relocated(table, shard, to, replacing),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(members: &[NodeId]) -> BTreeSet<NodeId> {
        members.iter().copied().collect()
    }

    /// `members`, each with an address of its own.
    fn named(members: &[NodeId]) -> BTreeMap<NodeId, String> {
        members
            .iter()
            .map(|member| (*member, format!("pod-{member}:7000")))
            .collect()
    }

    fn owner_move(shard: ShardId, to: NodeId, from: (u64, u64)) -> Move {
        Move {
            shard,
            to,
            replacing: None,
            from,
        }
    }

    fn ids(table: &Table) -> Vec<NodeId> {
        table.members.keys().copied().collect()
    }

    /// A table's changes from the one before carry only the shards changed, and make it again
    /// from that one; a shard the base lacks makes nothing.
    #[test]
    fn a_tables_changes_make_it_again_from_the_one_before() {
        let base = first(&named(&[1, 2, 3]), 6, 2, 1);
        let mut next = base.clone();
        next.version = base.version + 1;
        next.draining = vec![3];
        next.shards[2].owner = Some(1);
        next.shards[2].term += 1;
        let changes = next.changes_from(&base);
        assert_eq!(changes.shards, vec![(2, next.shards[2].clone())]);
        assert_eq!(base.with_changes(changes.clone()), Some(next));
        let short = first(&named(&[1, 2, 3]), 2, 2, 1);
        assert_eq!(short.with_changes(changes), None);
    }

    /// Each member's address is in the table: given by a member joining, it comes in with it,
    /// and goes with it; given again by a member already in, it changes nothing, as a member's
    /// address is fixed for its life. What changed carries them whole, as it does the members.
    #[test]
    fn a_members_address_comes_in_with_it_and_goes_with_it() {
        let table = first(&named(&[1, 2, 3]), 3, 2, 1);
        assert_eq!(table.members, named(&[1, 2, 3]));
        let mut joining = named(&[4]);
        joining.insert(2, "elsewhere:7000".to_owned());
        let all = set(&[1, 2, 3, 4]);
        let joined = repair(
            &table,
            &all,
            &all,
            &joining,
            2,
            &BTreeMap::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(joined.members, named(&[1, 2, 3, 4]));
        let live = set(&[2, 3, 4]);
        let gone = repair(
            &joined,
            &live,
            &live,
            &BTreeMap::new(),
            2,
            &BTreeMap::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(gone.members, named(&[2, 3, 4]));
        assert_eq!(joined.with_changes(gone.changes_from(&joined)), Some(gone));
    }

    #[test]
    fn a_first_table_deals_the_shards_out_evenly_with_their_replicas() {
        let table = first(&named(&[1, 2, 3]), 6, 2, 1);
        assert_eq!(table.voting, [1, 2, 3]);
        let owners: Vec<Option<NodeId>> = table.shards.iter().map(|shard| shard.owner).collect();
        assert_eq!(
            owners,
            [Some(1), Some(2), Some(3), Some(1), Some(2), Some(3)]
        );
        assert_eq!(table.shards[0].replicas, [2, 3]);
        assert_eq!(table.shards[2].replicas, [1, 2]);
        let four = first(&named(&[1, 2, 3, 4]), 4, 2, 1);
        assert_eq!(four.voting, [1, 2, 3], "four rounded down to three");
    }

    #[test]
    fn the_voting_set_is_odd_and_keeps_three_with_one_gone() {
        let table = first(&named(&[1, 2, 3]), 3, 2, 1);
        // One gone: kept, counted absent, as three is the floor.
        assert_eq!(voting_set(&table, &set(&[1, 2])), [1, 2, 3]);
        // A fourth joins and the gone one is replaced.
        let mut four = table.clone();
        four.members = named(&[1, 2, 3, 4]);
        assert_eq!(voting_set(&four, &set(&[1, 2, 4])), [1, 2, 4]);
        // Five, all live: all five vote.
        let mut five = table.clone();
        five.members = named(&[1, 2, 3, 4, 5]);
        assert_eq!(voting_set(&five, &set(&[1, 2, 3, 4, 5])), [1, 2, 3, 4, 5]);
        // Four live of five: rounded down to three, the live voters first.
        five.voting = vec![1, 2, 3, 4, 5];
        assert_eq!(voting_set(&five, &set(&[1, 2, 3, 4])), [1, 2, 3]);
        // A draining voter gives way.
        let mut draining = four.clone();
        draining.draining = vec![1];
        assert_eq!(voting_set(&draining, &set(&[1, 2, 3, 4])), [2, 3, 4]);
        // A draining voter with only two others to take its place: one of them, not two, as
        // a set of two is no stronger than one and needs both.
        let mut two_left = table.clone();
        two_left.draining = vec![1];
        assert_eq!(voting_set(&two_left, &set(&[1, 2, 3])), [2]);
    }

    /// Each table moves the voting set one member towards the set worked towards, so that any
    /// majority of one shares a member with any majority of the next (#888).
    #[test]
    fn the_voting_set_moves_one_member_a_table() {
        // Five voting, two gone: four, then three, the higher gone one out first.
        let mut five = first(&named(&[1, 2, 3, 4, 5]), 5, 2, 1);
        five.members = named(&[1, 2, 3]);
        assert_eq!(
            voting_steps(&five, &set(&[1, 2, 3])),
            [vec![1, 2, 3, 4], vec![1, 2, 3]]
        );
        // A gone voter replaced by a pod joining: the new one in first, then the gone one out.
        let mut replaced = first(&named(&[1, 2, 3]), 3, 2, 1);
        replaced.members = named(&[1, 2, 4]);
        assert_eq!(
            voting_steps(&replaced, &set(&[1, 2, 4])),
            [vec![1, 2, 3, 4], vec![1, 2, 4]]
        );
        // One of three draining: it goes first, then the set comes down to one.
        let mut draining = first(&named(&[1, 2, 3]), 3, 2, 1);
        draining.draining = vec![3];
        assert_eq!(
            voting_steps(&draining, &set(&[1, 2, 3])),
            [vec![1, 2], vec![1]]
        );
        // One grown to three: one more a table.
        let mut grown = first(&named(&[1]), 3, 2, 1);
        grown.members = named(&[1, 2, 3]);
        assert_eq!(
            voting_steps(&grown, &set(&[1, 2, 3])),
            [vec![1, 2], vec![1, 2, 3]]
        );
    }

    /// Of a gone voter and a draining one, the gone one goes first: the draining one out first
    /// would leave a set the live members are no majority of, under which no table commits.
    #[test]
    fn a_gone_voter_leaves_the_set_before_a_draining_one() {
        let mut table = first(&named(&[1, 2, 3]), 3, 2, 1);
        table.members = named(&[1, 2]);
        table.draining = vec![1];
        assert_eq!(voting_steps(&table, &set(&[1, 2])), [vec![1, 2], vec![2]]);
    }

    /// A step to a set the live members are no majority of is not taken: no table could be
    /// committed under it. One voter, gone, and one live member that is not: adding the live
    /// one first would make a set of two only one of which is live.
    #[test]
    fn a_step_the_live_members_are_no_majority_of_is_not_taken() {
        let mut table = first(&named(&[1]), 3, 2, 1);
        table.members = named(&[3]);
        assert_eq!(voting_step(&table.voting, &table, &set(&[3])), [1]);
    }

    /// The sets [`voting_step`] takes from `table`, one a table, until it takes no other.
    fn voting_steps(table: &Table, live: &BTreeSet<NodeId>) -> Vec<Vec<NodeId>> {
        let mut table = table.clone();
        let mut taken = Vec::new();
        for _ in 0..16 {
            let next = voting_step(&table.voting, &table, live);
            if next == table.voting {
                return taken;
            }
            table.voting.clone_from(&next);
            taken.push(next);
        }
        panic!("the voting set never came to rest: {taken:?}");
    }

    /// Whatever the members, voters, live and draining, each voting step changes one member
    /// at most, so that any majority of the set before shares a member with any majority of
    /// the set after, and the steps come to rest (#888).
    mod voting_steps {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn every_voting_step_changes_one_member(
                members in proptest::collection::btree_set(1..=7_u64, 1..=7),
                voting in proptest::collection::btree_set(1..=9_u64, 1..=7),
                live in proptest::collection::btree_set(1..=7_u64, 0..=7),
                draining in proptest::collection::btree_set(1..=7_u64, 0..=3),
            ) {
                let ids: Vec<NodeId> = members.iter().copied().collect();
                let mut table = first(&named(&ids), 3, 2, 1);
                table.voting = voting.into_iter().collect();
                table.draining = draining.intersection(&members).copied().collect();
                let mut rested = false;
                for _ in 0..24 {
                    let next = voting_step(&table.voting, &table, &live);
                    let before: BTreeSet<NodeId> = table.voting.iter().copied().collect();
                    let after: BTreeSet<NodeId> = next.iter().copied().collect();
                    prop_assert!(
                        before.symmetric_difference(&after).count() <= 1,
                        "{before:?} to {after:?}"
                    );
                    let majority = |set: &BTreeSet<NodeId>| set.len() / 2 + 1;
                    prop_assert!(
                        majority(&before) + majority(&after) > before.union(&after).count(),
                        "{before:?} to {after:?}"
                    );
                    if next == table.voting {
                        rested = true;
                        break;
                    }
                    table.voting = next;
                }
                prop_assert!(rested, "never came to rest: {:?}", table.voting);
            }
        }
    }

    #[test]
    fn a_set_the_live_members_are_no_majority_of_is_not_taken() {
        let table = first(&named(&[1, 2, 3]), 3, 2, 1);
        // Only one live: three would be kept with two absent, which it is no majority of.
        assert_eq!(voting_set(&table, &set(&[1])), [1, 2, 3]);
    }

    #[test]
    fn a_member_gone_has_its_shards_taken_by_a_replica_with_their_term_raised() {
        let table = first(&named(&[1, 2, 3]), 3, 2, 1);
        let next = repair(
            &table,
            &set(&[2, 3]),
            &set(&[2, 3]),
            &BTreeMap::new(),
            2,
            &BTreeMap::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(ids(&next), [2, 3]);
        assert_eq!(next.shards[0].owner, Some(2));
        assert_eq!(next.shards[0].term, 2);
        assert_eq!(next.shards[1].term, 1, "not its owner: unchanged");
        for shard in &next.shards {
            assert!(!shard.replicas.contains(&1));
            assert!(shard.owner.is_some());
        }
        assert_eq!(
            next.voting,
            [1, 2, 3],
            "the floor keeps the gone one, absent"
        );
        assert_eq!(
            repair(
                &next,
                &set(&[2, 3]),
                &set(&[2, 3]),
                &BTreeMap::new(),
                2,
                &BTreeMap::new(),
                &BTreeSet::new(),
            ),
            None
        );
    }

    /// A gone owner's shard goes to a replica its leader knows holds the shard whole, under the
    /// leader's table, before one not known to, and to one not known before one that said it
    /// lacks it: a replica still taking its whole copy serves only when no other can (#701).
    #[test]
    fn a_gone_owners_shard_goes_first_to_a_replica_holding_it_whole() {
        let table = first(&named(&[1, 2, 3, 4]), 4, 2, 1);
        assert_eq!(table.shards[0].owner, Some(1));
        assert_eq!(table.shards[0].replicas, [2, 3]);
        let live = set(&[2, 3, 4]);
        let said = |lacking: &[(NodeId, &[ShardId])]| -> BTreeMap<NodeId, BTreeSet<ShardId>> {
            lacking
                .iter()
                .map(|(member, shards)| (*member, shards.iter().copied().collect()))
                .collect()
        };
        let promoted = |answering: &BTreeSet<NodeId>,
                        lacking: &BTreeMap<NodeId, BTreeSet<ShardId>>| {
            let next = repair(
                &table,
                &live,
                answering,
                &BTreeMap::new(),
                2,
                lacking,
                &BTreeSet::new(),
            )
            .unwrap();
            next.shards[0].owner
        };
        // Nothing said: the first, as ever.
        assert_eq!(promoted(&live, &BTreeMap::new()), Some(2));
        // The first lacks it, the second holds it whole.
        assert_eq!(promoted(&live, &said(&[(2, &[0]), (3, &[])])), Some(3));
        // The first lacks it, the second said nothing under this table: not known to lack it.
        assert_eq!(promoted(&live, &said(&[(2, &[0])])), Some(3));
        // The second holds it whole, the first said nothing: the one known to hold it.
        assert_eq!(promoted(&live, &said(&[(3, &[])])), Some(3));
        // Another shard lacking says nothing of this one.
        assert_eq!(promoted(&live, &said(&[(2, &[1]), (3, &[])])), Some(2));
        // Both lack it: the first, as ever, rather than nobody.
        assert_eq!(promoted(&live, &said(&[(2, &[0]), (3, &[0])])), Some(2));
        // One holding it whole that does not answer the leader comes after one that does.
        assert_eq!(
            promoted(&set(&[2, 4]), &said(&[(2, &[0]), (3, &[])])),
            Some(2)
        );
    }

    /// A shard every copy of which is gone, a majority left: a live member takes it empty,
    /// fewest owned first, rather than its gone owner keeping it for good — under no replicas,
    /// or with its owner and its one replica gone together.
    #[test]
    fn a_shard_with_every_copy_gone_is_taken_by_a_live_member() {
        let table = first(&named(&[1, 2, 3]), 3, 0, 1);
        let next = repair(
            &table,
            &set(&[1, 3]),
            &set(&[1, 3]),
            &BTreeMap::new(),
            0,
            &BTreeMap::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(ids(&next), [1, 3]);
        for shard in &next.shards {
            assert!(shard.owner.is_some_and(|owner| owner != 2), "{next:?}");
        }
        let taken = next.shards.iter().find(|shard| shard.term == 2).unwrap();
        assert!(taken.replicas.is_empty());
        let wide = first(&named(&[1, 2, 3, 4, 5]), 10, 1, 1);
        let both = |shard: &Shard| shard.owner == Some(1) && shard.replicas == [2];
        assert!(wide.shards.iter().any(both), "{wide:?}");
        let live = set(&[3, 4, 5]);
        let next = repair(
            &wide,
            &live,
            &live,
            &BTreeMap::new(),
            1,
            &BTreeMap::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        for shard in &next.shards {
            assert!(
                shard.owner.is_some_and(|owner| live.contains(&owner)),
                "{next:?}"
            );
        }
        // Their slots refilled once the wait is over.
        let filled = repair(
            &next,
            &live,
            &live,
            &BTreeMap::new(),
            1,
            &BTreeMap::new(),
            &BTreeSet::new(),
        )
        .unwrap_or(next);
        for shard in &filled.shards {
            assert_eq!(shard.replicas.len(), 1, "{shard:?}");
        }
    }

    /// A member gone that was not draining — crashed, its replacement perhaps on its way —
    /// leaves its shards' slots empty while they wait: the pods left, level, take none, and a
    /// pod joining takes them all until it is level, rather than the pods left taking them in
    /// and handing them on to it. Once the wait is over the pods left take them, as they do at
    /// once for a member gone that was draining, which is not coming back (#760).
    #[test]
    fn a_crashed_members_slots_wait_for_a_pod_to_take_them() {
        let table = first(&named(&[1, 2, 3, 4, 5]), 10, 2, 1);
        assert_eq!(
            copies(&table).values().copied().collect::<Vec<_>>(),
            [6, 6, 6, 6, 6]
        );
        let short = |table: &Table| -> BTreeSet<ShardId> {
            (0..10)
                .filter(|shard| table.shards[usize::from(*shard)].replicas.len() < 2)
                .collect()
        };
        let live = set(&[1, 2, 3, 4]);
        let crashed = repair(
            &table,
            &live,
            &live,
            &BTreeMap::new(),
            2,
            &BTreeMap::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert!(crashed.owned_by(5).next().is_none(), "its shards promoted");
        assert_eq!(short(&crashed).len(), 6, "{crashed:?}");
        assert_eq!(
            copies(&crashed).values().copied().collect::<Vec<_>>(),
            [6, 6, 6, 6],
            "the pods left take nothing"
        );
        // Still waiting, a pod joins: it takes every slot.
        let mut with_new = live.clone();
        with_new.insert(6);
        let joined = repair(
            &crashed,
            &with_new,
            &with_new,
            &named(&[6]),
            2,
            &BTreeMap::new(),
            &short(&crashed),
        )
        .unwrap();
        assert!(short(&joined).is_empty(), "{joined:?}");
        assert_eq!(
            copies(&joined).values().copied().collect::<Vec<_>>(),
            [6, 6, 6, 6, 6]
        );
        // Still waiting, nothing joins: nothing changes but the voting set's second step, from
        // the four it took first to three, one member a table (#888).
        assert_eq!(crashed.voting, [1, 2, 3, 4]);
        let waited = repair(
            &crashed,
            &live,
            &live,
            &BTreeMap::new(),
            2,
            &BTreeMap::new(),
            &short(&crashed),
        )
        .unwrap();
        assert_eq!(waited.voting, [1, 2, 3]);
        assert_eq!(waited.shards, crashed.shards);
        assert_eq!(waited.members, crashed.members);
        // The wait over: the pods left take them.
        let over = repair(
            &crashed,
            &live,
            &live,
            &BTreeMap::new(),
            2,
            &BTreeMap::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert!(short(&over).is_empty(), "{over:?}");
        // Gone while draining: taken at once.
        let mut draining = table.clone();
        draining.draining = vec![5];
        let drained = repair(
            &draining,
            &live,
            &live,
            &BTreeMap::new(),
            2,
            &BTreeMap::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert!(short(&drained).is_empty(), "{drained:?}");
    }

    /// While a shard waits, a pod a copy behind the most takes one of its slots, as it would
    /// be moved one to even the copies out anyway; and three pods, one crashed, have no pod to
    /// put a slot on until one joins in its place, which then takes them all, waiting or not.
    #[test]
    fn a_waiting_slot_goes_only_to_a_pod_behind_the_most() {
        let table = first(&named(&[1, 2, 3, 4, 5]), 11, 2, 1);
        let held = copies(&table);
        assert_eq!(held.values().copied().collect::<Vec<_>>(), [7, 7, 7, 6, 6]);
        let live = set(&[1, 2, 3, 4]);
        let crashed = repair(
            &table,
            &live,
            &live,
            &BTreeMap::new(),
            2,
            &BTreeMap::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(
            copies(&crashed).values().copied().collect::<Vec<_>>(),
            [7, 7, 7, 7],
            "4 took one, level with the rest"
        );
        let three = first(&named(&[1, 2, 3]), 6, 2, 1);
        let two = set(&[1, 2]);
        let crashed = repair(
            &three,
            &two,
            &two,
            &BTreeMap::new(),
            2,
            &BTreeMap::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        let waiting: BTreeSet<ShardId> = (0..6).collect();
        let back = set(&[1, 2, 4]);
        for waiting in [waiting, BTreeSet::new()] {
            let joined = repair(
                &crashed,
                &back,
                &back,
                &named(&[4]),
                2,
                &BTreeMap::new(),
                &waiting,
            )
            .unwrap();
            for shard in &joined.shards {
                assert_eq!(shard.replicas.len(), 2, "{joined:?}");
            }
        }
    }

    #[test]
    fn a_member_joining_takes_replicas_and_a_vote_in_place_of_one_gone() {
        let table = first(&named(&[1, 2, 3]), 3, 2, 1);
        let gone = repair(
            &table,
            &set(&[2, 3]),
            &set(&[2, 3]),
            &BTreeMap::new(),
            2,
            &BTreeMap::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        let joined = repair(
            &gone,
            &set(&[2, 3, 4]),
            &set(&[2, 3, 4]),
            &named(&[4]),
            2,
            &BTreeMap::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(ids(&joined), [2, 3, 4]);
        for shard in &joined.shards {
            assert_eq!(shard.replicas.len(), 2, "{shard:?}");
        }
        // The vote is taken in two tables, one member a table (#888): the new member in, then
        // the gone one out.
        assert_eq!(joined.voting, [1, 2, 3, 4]);
        let voted = repair(
            &joined,
            &set(&[2, 3, 4]),
            &set(&[2, 3, 4]),
            &BTreeMap::new(),
            2,
            &BTreeMap::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(voted.voting, [2, 3, 4]);
        assert_eq!(voted.shards, joined.shards);
    }

    #[test]
    fn a_draining_owner_has_its_shards_moved_to_replicas_a_few_at_a_time() {
        let mut table = first(&named(&[1, 2, 3, 4]), 8, 2, 1);
        table.draining = vec![1];
        let next = plan_moves(&table, &set(&[1, 2, 3, 4]), &set(&[1, 2, 3, 4]), 1).unwrap();
        assert_eq!(
            next.moves,
            [owner_move(0, 2, table.stamp())],
            "one at a time, to its first replica"
        );
        let all = plan_moves(&table, &set(&[1, 2, 3, 4]), &set(&[1, 2, 3, 4]), 16).unwrap();
        assert!(all.moves.iter().any(|planned| planned.shard == 4));
        for Move { shard, to, .. } in &all.moves {
            assert_ne!(*to, 1);
            if table.owner(*shard) == Some(1) {
                assert!(table.shards[usize::from(*shard)].replicas.contains(to));
            }
        }
        let done = moved(&all, 0, 2).unwrap();
        assert_eq!(done.owner(0), Some(2));
        assert_eq!(done.shards[0].term, 2);
        assert!(
            !done.shards[0].replicas.contains(&1),
            "draining: not kept as a copy"
        );
        assert_eq!(done.move_of(0), None);
    }

    /// A shard moved to a member holding no copy of it is left by its old owner, so that it
    /// keeps the replicas it had, no more (#698); moved to one of its replicas, the two swap,
    /// the old owner taking the taker's slot, first among the replicas, as before.
    #[test]
    fn a_moved_shard_keeps_as_many_replicas_as_it_had() {
        let mut table = first(&named(&[1, 2, 3]), 3, 2, 1);
        table.members = named(&[1, 2, 3, 4]);
        assert_eq!(table.owner(0), Some(1));
        assert_eq!(table.shards[0].replicas, [2, 3]);
        let to_new = moved(&table, 0, 4).unwrap();
        assert_eq!(to_new.owner(0), Some(4));
        assert_eq!(to_new.shards[0].term, 2);
        assert_eq!(to_new.shards[0].replicas, [2, 3], "the old owner leaves");
        let to_replica = moved(&table, 0, 3).unwrap();
        assert_eq!(to_replica.owner(0), Some(3));
        assert_eq!(
            to_replica.shards[0].replicas,
            [1, 2],
            "the old owner takes its slot"
        );
    }

    /// A relocation is asked for only where it stands: `to` a member not draining holding no
    /// copy, `replacing` a replica, the owner not draining, no move of the shard already. Done,
    /// `to` takes `replacing`'s place among the replicas, the owner and term as they were; a
    /// report on another move, or on one that no longer stands, completes nothing (#699).
    #[test]
    fn a_relocation_puts_its_taker_in_the_replicas_place() {
        let mut table = first(&named(&[1, 2, 3]), 3, 2, 1);
        table.members = named(&[1, 2, 3, 4, 5]);
        assert_eq!(table.owner(0), Some(1));
        assert_eq!(table.shards[0].replicas, [2, 3]);
        assert_eq!(relocate(&table, 0, 4, 1), None, "the owner is no replica");
        assert_eq!(relocate(&table, 0, 2, 3), None, "2 holds a copy");
        assert_eq!(relocate(&table, 0, 1, 3), None, "1 owns it");
        assert_eq!(relocate(&table, 0, 6, 3), None, "6 is no member");
        let mut draining = table.clone();
        draining.draining = vec![4];
        assert_eq!(relocate(&draining, 0, 4, 3), None, "4 is draining");
        draining.draining = vec![1];
        assert_eq!(relocate(&draining, 0, 4, 3), None, "its owner is draining");
        let asked = relocate(&table, 0, 4, 3).unwrap();
        assert_eq!(
            asked.moves,
            [Move {
                shard: 0,
                to: 4,
                replacing: Some(3),
                from: table.stamp(),
            }]
        );
        assert_eq!(asked.move_of(0), Some(4));
        assert_eq!(relocate(&asked, 0, 5, 2), None, "one move a shard");
        assert_eq!(handed_on(&asked, 0, 4, (9, 9)), None, "another move");
        let done = handed_on(&asked, 0, 4, table.stamp()).unwrap();
        assert_eq!(done.owner(0), Some(1));
        assert_eq!(done.shards[0].replicas, [2, 4], "in 3's place");
        assert_eq!(done.shards[0].term, 1, "no change of owner");
        assert!(done.moves.is_empty());
        let mut gone = asked.clone();
        gone.shards[0].replicas = vec![2, 5];
        assert_eq!(
            handed_on(&gone, 0, 4, table.stamp()),
            None,
            "3 no longer a replica"
        );
        let mut filled = asked.clone();
        filled.shards[0].replicas = vec![2, 3, 4];
        assert_eq!(
            handed_on(&filled, 0, 4, table.stamp()),
            None,
            "4 a replica already, filled in meanwhile"
        );
    }

    /// The leader keeps a relocation while it stands, counting no ownership by it, and drops it
    /// once it does not: `to` no longer answering or a replica already, `replacing` no longer
    /// one, or the owner draining, whose shard then goes first by a move of its own (#699).
    #[test]
    fn a_relocation_is_kept_while_it_stands_and_moves_no_ownership() {
        let all = set(&[1, 2, 3, 4]);
        let table = first(&named(&[1, 2, 3, 4]), 8, 2, 1);
        assert_eq!(table.owner(0), Some(1));
        assert_eq!(table.shards[0].replicas, [2, 3]);
        let asked = relocate(&table, 0, 4, 3).unwrap();
        // It leaves 4 holding two copies more than 3, which the leader evens out by other
        // relocations (#700); no owner move.
        let kept = plan_moves(&asked, &all, &all, 16).unwrap();
        assert!(
            kept.moves.contains(&asked.moves[0]),
            "kept: {:?}",
            kept.moves
        );
        assert!(
            kept.moves.iter().all(|planned| planned.replacing.is_some()),
            "ownership even still: {:?}",
            kept.moves
        );
        let unanswering = plan_moves(&asked, &all, &set(&[1, 2, 3]), 16).unwrap();
        assert!(unanswering.moves.is_empty(), "{:?}", unanswering.moves);
        let mut filled = asked.clone();
        filled.shards[0].replicas = vec![2, 3, 4];
        assert!(
            plan_moves(&filled, &all, &all, 16)
                .unwrap()
                .moves
                .is_empty()
        );
        let mut lost = asked.clone();
        lost.shards[0].replicas = vec![2];
        assert!(plan_moves(&lost, &all, &all, 16).unwrap().moves.is_empty());
        let mut draining = asked.clone();
        draining.draining = vec![1];
        let drained = plan_moves(&draining, &all, &all, 16).unwrap();
        let planned = drained.planned(0).unwrap();
        assert_eq!(planned.replacing, None, "the drain's own move");
        assert_eq!(planned.to, 2, "to its first replica");
    }

    #[test]
    fn a_member_joining_is_given_shards_until_no_two_differ_by_more_than_one() {
        let mut table = first(&named(&[1, 2, 3]), 9, 2, 1);
        table.members = named(&[1, 2, 3, 4]);
        let mut live = set(&[1, 2, 3, 4]);
        let mut now = table;
        for _ in 0..20 {
            let Some(next) = plan_moves(&now, &live, &live, 2) else {
                break;
            };
            now = next;
            let moves = now.moves.clone();
            for Move {
                shard, to, from, ..
            } in moves
            {
                now = handed_on(&now, shard, to, from).unwrap();
            }
        }
        assert!(now.moves.is_empty(), "settled: {:?}", now.moves);
        let counts: Vec<usize> = [1, 2, 3, 4]
            .iter()
            .map(|member| now.owned_by(*member).count())
            .collect();
        assert!(
            counts.iter().all(|count| (2..=3).contains(count)),
            "{counts:?}"
        );
        for shard in &now.shards {
            assert_eq!(shard.replicas.len(), 2, "no more than it had: {shard:?}");
        }
        live.remove(&4);
        assert_eq!(
            plan_moves(&now, &live, &live, 2),
            None,
            "nothing moves to a member gone"
        );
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

    /// The most and fewest of `counts`.
    fn spread(counts: impl Iterator<Item = usize> + Clone) -> (usize, usize) {
        (counts.clone().max().unwrap_or(0), counts.min().unwrap_or(0))
    }

    /// One step of the leader's, with every member live and answering: repair, then plan, then
    /// every other move asked for done (by the round's parity) or the one alone, so that moves
    /// are planned while others are on their way. Each move done is checked: it stood still, and leaves its
    /// shard with no fewer replicas than it had (B2) and no more than `replicas` (B5). `None`
    /// once nothing changes.
    fn step(
        table: &Table,
        live: &BTreeSet<NodeId>,
        replicas: usize,
        round: usize,
    ) -> Option<Table> {
        let joining = named(&live.iter().copied().collect::<Vec<_>>());
        let repaired = repair(
            table,
            live,
            live,
            &joining,
            replicas,
            &BTreeMap::new(),
            &BTreeSet::new(),
        );
        let mut next = repaired.clone().unwrap_or_else(|| table.clone());
        let planned = plan_moves(&next, live, live, 16);
        next = planned.clone().unwrap_or(next);
        let mut done = false;
        let moves = next.moves.clone();
        for (index, planned) in moves.iter().copied().enumerate() {
            if moves.len() > 1 && (index + round) % 2 == 1 {
                continue;
            }
            let before = next.shards[usize::from(planned.shard)].replicas.len();
            next = handed_on(&next, planned.shard, planned.to, planned.from)
                .unwrap_or_else(|| panic!("{planned:?} stands"));
            let after = next.shards[usize::from(planned.shard)].replicas.len();
            assert!(after >= before, "{planned:?} left its shard short");
            assert!(after <= replicas, "{planned:?} left its shard a surplus");
            done = true;
        }
        (repaired.is_some() || planned.is_some() || done).then_some(next)
    }

    /// `table` stepped until nothing changes.
    fn settle(mut table: Table, live: &BTreeSet<NodeId>, replicas: usize) -> Table {
        for round in 0..1_000 {
            match step(&table, live, replicas, round) {
                Some(next) => table = next,
                None => return table,
            }
        }
        panic!("never settled: {table:?}");
    }

    /// Once settled: no move outstanding, no two members differing by more than one in shards
    /// owned or in copies held (B1), every shard with `replicas` replicas where there are
    /// members for them and no member holding two copies of one.
    fn assert_even(table: &Table, replicas: usize) {
        assert!(table.moves.is_empty(), "{:?}", table.moves);
        let members = table.members.len();
        let (most, fewest) = spread(
            table
                .members
                .keys()
                .map(|member| table.owned_by(*member).count()),
        );
        assert!(most <= fewest + 1, "owned {most} and {fewest}: {table:?}");
        let held = copies(table);
        let (most, fewest) = spread(held.values().copied());
        assert!(most <= fewest + 1, "copies {held:?}: {table:?}");
        for shard in &table.shards {
            assert_eq!(
                shard.replicas.len(),
                replicas.min(members.saturating_sub(1)),
                "{shard:?}"
            );
            let holders: BTreeSet<NodeId> =
                shard.owner.iter().chain(&shard.replicas).copied().collect();
            assert_eq!(holders.len(), shard.replicas.len() + 1, "{shard:?}");
        }
    }

    /// A member joining an even cluster is moved its share of copies, owned and replicated,
    /// and every other member only gives: no copy goes anywhere but to it (#700).
    #[test]
    fn a_member_joining_an_even_cluster_takes_its_share_of_copies_and_only_it() {
        let table = first(&named(&[1, 2, 3]), 12, 2, 1);
        assert_eq!(
            copies(&table).values().copied().collect::<Vec<_>>(),
            [12, 12, 12]
        );
        let before: Vec<BTreeSet<NodeId>> = table
            .shards
            .iter()
            .map(|shard| shard.owner.iter().chain(&shard.replicas).copied().collect())
            .collect();
        // The first plan asks for exactly its share, 9 copies: its shards owned, each to it
        // holding no copy, and relocations, counted together, none to be given back later.
        let all = set(&[1, 2, 3, 4]);
        let joined = repair(
            &table,
            &all,
            &all,
            &named(&[1, 2, 3, 4]),
            2,
            &BTreeMap::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        let planned = plan_moves(&joined, &all, &all, 16).unwrap();
        assert!(
            planned.moves.iter().all(|planned| planned.to == 4),
            "{:?}",
            planned.moves
        );
        assert_eq!(planned.moves.len(), 9, "{:?}", planned.moves);
        let settled = settle(table, &all, 2);
        assert_even(&settled, 2);
        assert_eq!(
            copies(&settled).values().copied().collect::<Vec<_>>(),
            [9, 9, 9, 9]
        );
        for (shard, before) in settled.shards.iter().zip(&before) {
            for holder in shard.owner.iter().chain(&shard.replicas) {
                assert!(*holder == 4 || before.contains(holder), "{shard:?}");
            }
        }
    }

    /// A relocation is planned only from a member holding at least two copies more than its
    /// taker, of a shard its owner is not draining, and is counted as done: two members two
    /// apart are evened by one relocation, not two (#700).
    #[test]
    fn copies_are_evened_by_relocations_counted_as_done() {
        let all = set(&[1, 2, 3, 4]);
        let mut table = first(&named(&[1, 2, 3, 4]), 8, 2, 1);
        assert_eq!(
            copies(&table).values().copied().collect::<Vec<_>>(),
            [6, 6, 6, 6]
        );
        assert_eq!(
            plan_moves(&table, &all, &all, 16),
            None,
            "even: nothing to do"
        );
        // Shard 0 (owner 1, replicas 2 and 3) relocated by hand from 3 to 4, and done: 4
        // holds 7 copies, 3 holds 5.
        let asked = relocate(&table, 0, 4, 3).unwrap();
        table = handed_on(&asked, 0, 4, table.stamp()).unwrap();
        assert_eq!(
            copies(&table).values().copied().collect::<Vec<_>>(),
            [6, 6, 5, 7]
        );
        let next = plan_moves(&table, &all, &all, 16).unwrap();
        assert_eq!(next.moves.len(), 1, "{:?}", next.moves);
        let planned = next.moves[0];
        assert_eq!((planned.to, planned.replacing), (3, Some(4)));
        assert!(
            table.shards[usize::from(planned.shard)]
                .replicas
                .contains(&4)
        );
        assert!(
            !table.shards[usize::from(planned.shard)]
                .replicas
                .contains(&3)
        );
        assert_eq!(plan_moves(&next, &all, &all, 16), None, "counted as done");
        // Its owner draining, the shard goes by the drain's own move: no relocation of it.
        let mut draining = table.clone();
        draining.draining = vec![table.owner(planned.shard).unwrap()];
        let drained = plan_moves(&draining, &all, &all, 16).unwrap();
        assert!(
            drained
                .moves
                .iter()
                .all(|planned| !(planned.replacing.is_some()
                    && draining.is_draining(draining.owner(planned.shard).unwrap()))),
            "{:?}",
            drained.moves
        );
        // Only to a member answering.
        let quiet = plan_moves(&table, &all, &set(&[1, 2, 4]), 16);
        assert!(
            quiet.is_none_or(|quiet| quiet.moves.iter().all(|planned| planned.to != 3)),
            "3 does not answer"
        );
    }

    /// The heaviest and lightest members two copies apart with no shard between them — every
    /// shard the heavy one replicates the light one owns or holds — while another member as
    /// heavy has one: it gives it, one copy, rather than two by way of a third.
    #[test]
    fn copies_go_between_any_two_members_two_apart() {
        let all = set(&[1, 2, 4, 5, 6, 7, 8]);
        let mut table = first(&named(&[1, 2, 4, 5, 6, 7, 8]), 9, 3, 1);
        let shard = |owner, replicas: [NodeId; 3]| Shard {
            owner: Some(owner),
            replicas: replicas.to_vec(),
            term: 1,
        };
        table.shards = vec![
            shard(6, [2, 4, 7]),
            shard(8, [6, 5, 7]),
            shard(6, [5, 1, 7]),
            shard(7, [8, 5, 6]),
            shard(5, [1, 2, 7]),
            shard(1, [2, 4, 7]),
            shard(2, [4, 6, 8]),
            shard(4, [8, 1, 6]),
            shard(4, [5, 1, 2]),
        ];
        assert_eq!(
            copies(&table).values().copied().collect::<Vec<_>>(),
            [5, 5, 5, 5, 6, 6, 4]
        );
        let next = plan_moves(&table, &all, &all, 16).unwrap();
        assert_eq!(
            next.moves,
            [Move {
                shard: 0,
                to: 8,
                replacing: Some(7),
                from: table.stamp(),
            }]
        );
    }

    /// Two members two copies apart with no shard between them — the light one owns every
    /// shard the heavy one replicates — are evened by way of a third, one copy fewer than the
    /// heavy one: it takes a shard from the heavy one and gives another on to the light one.
    #[test]
    fn copies_stuck_between_two_members_are_evened_by_way_of_a_third() {
        let all = set(&[2, 3, 4, 5]);
        let mut table = first(&named(&[2, 3, 4, 5]), 6, 1, 1);
        let shard = |owner, replica| Shard {
            owner: Some(owner),
            replicas: vec![replica],
            term: 1,
        };
        table.shards = vec![
            shard(5, 4),
            shard(4, 5),
            shard(2, 3),
            shard(3, 4),
            shard(3, 5),
            shard(2, 3),
        ];
        assert_eq!(
            copies(&table).values().copied().collect::<Vec<_>>(),
            [2, 4, 3, 3]
        );
        let next = plan_moves(&table, &all, &all, 16).unwrap();
        assert_eq!(
            next.moves,
            [
                Move {
                    shard: 0,
                    to: 2,
                    replacing: Some(4),
                    from: table.stamp(),
                },
                Move {
                    shard: 2,
                    to: 4,
                    replacing: Some(3),
                    from: table.stamp(),
                },
            ]
        );
        let settled = settle(next, &all, 1);
        assert_even(&settled, 1);
    }

    /// Whatever members join and crash, and however moves interleave with planning, once
    /// membership is still the cluster settles even in shards owned and copies held, every
    /// shard with its replicas, and no move ever leaves a shard short or with a surplus (#700).
    mod settles {
        use super::*;
        use proptest::prelude::*;

        #[derive(Clone, Debug)]
        enum Event {
            Join,
            /// The member at this index among those live, wrapped.
            Crash(usize),
        }

        fn event() -> impl Strategy<Value = (Event, usize)> {
            (
                prop_oneof![
                    2 => Just(Event::Join),
                    1 => (0..16_usize).prop_map(Event::Crash),
                ],
                0..4_usize,
            )
        }

        proptest! {
            #[test]
            fn the_cluster_settles_even(
                members in 1..=6_u64,
                shards in 1..=48_u16,
                replicas in 0..=3_usize,
                events in proptest::collection::vec(event(), 0..6),
            ) {
                let mut live: BTreeSet<NodeId> = (1..=members).collect();
                let ids: Vec<NodeId> = live.iter().copied().collect();
                let mut table = first(&named(&ids), shards, replicas, 1);
                let mut next_id = members + 1;
                let mut round = 0;
                for (event, steps) in events {
                    match event {
                        Event::Join => {
                            live.insert(next_id);
                            next_id += 1;
                        }
                        Event::Crash(index) if live.len() > 1 => {
                            let gone = *live.iter().nth(index % live.len()).unwrap();
                            live.remove(&gone);
                        }
                        Event::Crash(_) => {}
                    }
                    for _ in 0..steps {
                        round += 1;
                        if let Some(next) = step(&table, &live, replicas, round) {
                            table = next;
                        }
                    }
                }
                let settled = settle(table, &live, replicas);
                assert_even(&settled, replicas);
            }
        }
    }

    /// A shard is moved only to a member that has answered the leader's latest heartbeats: one
    /// heard but not hearing may hold no lease, and, named the owner, never serve what it took.
    #[test]
    fn a_shard_is_moved_only_to_a_member_that_answers() {
        let all = set(&[1, 2, 3, 4]);
        let mut table = first(&named(&[1, 2, 3, 4]), 8, 2, 1);
        table.draining = vec![1];
        let next = plan_moves(&table, &all, &set(&[1, 3, 4]), 16).unwrap();
        assert_eq!(
            next.move_of(0),
            Some(3),
            "its first replica does not answer"
        );
        assert!(
            next.moves.iter().all(|planned| planned.to != 2),
            "{:?}",
            next.moves
        );
    }

    /// A move dropped, its taker no longer answering, then asked for again once it answers, is
    /// another move: a report that it caught up on the first, reaching a leader late, does not
    /// complete it.
    #[test]
    fn a_move_asked_for_again_is_not_completed_by_a_report_on_the_one_before() {
        let all = set(&[1, 2, 3, 4]);
        let mut table = first(&named(&[1, 2, 3, 4]), 8, 2, 1);
        table.draining = vec![1];
        // Each table as published: numbered one on.
        let publish = |mut next: Table| {
            next.version += 1;
            next
        };
        let asked = publish(plan_moves(&table, &all, &all, 1).unwrap());
        let Move {
            shard,
            to,
            from: before,
            ..
        } = asked.moves[0];
        let dropped = publish(plan_moves(&asked, &all, &set(&[1]), 1).unwrap());
        assert_eq!(dropped.move_of(shard), None);
        let again = publish(plan_moves(&dropped, &all, &all, 1).unwrap());
        let (_, now) = again.asked(shard).unwrap();
        assert_eq!(again.move_of(shard), Some(to));
        assert_eq!(
            handed_on(&again, shard, to, before),
            None,
            "the move before"
        );
        let done = handed_on(&again, shard, to, now).unwrap();
        assert_eq!(done.owner(shard), Some(to));
    }

    #[test]
    fn keys_spread_over_the_shards() {
        let mut counts = [0_u32; 16];
        for key in 0..16_000 {
            counts[usize::from(shard_of(key, 16))] += 1;
        }
        for count in counts {
            assert!((900..1_100).contains(&count), "{counts:?}");
        }
    }
}
