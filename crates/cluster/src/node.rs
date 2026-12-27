//! One pod's part of the cluster: a state machine fed messages and its clock.

use crate::build::{Built, Work};
use crate::keys::{DroppedShard, Keys, by_lower_half, seconds_passed};
use crate::message::{ComingCopy, Lacked, Message, Stamp};
use crate::table::{self, Table, is_quorum, shard_of};
use crate::{
    Config, Held, KEY_BYTES, KINDS, Kept, Key, NodeId, ShardId, Time, first_term, generation_of,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::Arc;

/// What a pod gives back to be sent: each message with whom it is for.
pub type Outbox<V> = Vec<(NodeId, Message<V>)>;

/// Where a pod stands in its term.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Role {
    /// It follows, or waits for, a leader.
    Follower,
    /// It asks the voters whether they would vote for it, changing nothing.
    PreCandidate {
        /// The term it would stand in.
        term: u64,
        /// Those that would.
        granted: BTreeSet<NodeId>,
        /// Since when.
        since: Time,
    },
    /// It stands for election in its term.
    Candidate {
        /// Those that voted for it.
        joins: BTreeSet<NodeId>,
        /// Since when.
        since: Time,
        /// Forming the term's generation of the cluster, the pods the control plane named
        /// with it, with their addresses: its votes are counted against them, whatever naming
        /// comes after.
        named: Option<BTreeMap<NodeId, String>>,
    },
    /// It leads its term.
    Leader {
        /// The table it has published and is waiting to see accepted.
        pending: Option<Pending>,
    },
}

/// A table published, waiting for a majority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    table: Arc<Table>,
    acks: BTreeSet<NodeId>,
    since: Time,
}

/// What an update of a key changed, for its owner's next copy to its replicas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Changed {
    /// Nothing: nothing to copy.
    Nothing,
    /// The value: copied whole.
    Whole,
    /// One part of it, numbered as the value numbers its parts — a rolling window's slot: the
    /// next copy carries the parts changed since the last alone.
    Part(u64),
}

/// What a pod last heard from another.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Heard {
    at: Time,
    term: u64,
    leader: Option<NodeId>,
    committed: Stamp,
    fresh: bool,
    /// When it sent it, on its own clock: echoed back in this pod's heartbeats.
    sent: Time,
    /// Its wall clock when it sent it: 0 for none.
    wall: Time,
    /// When this pod sent the latest heartbeat it had heard from this pod, on this pod's
    /// clock, as the latest heartbeat to echo one said: what a lease is timed from. Kept
    /// through later heartbeats echoing none, sent once their sender no longer heard this pod.
    echo: Option<Time>,
    /// Whether it held a lease when it sent it.
    leased: bool,
    /// The shards its table makes it a replica of that it holds no whole copy of.
    lacking: Vec<ShardId>,
}

/// A copy coming in parts, as far as its parts have come in turn.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Taking {
    /// The copy: its shard term, the replica's assignment, the copy it follows and its number.
    copy: CopyName,
    /// The number of the part that comes next in turn.
    next: u32,
    /// Of a whole copy, the keys its parts have named: those the last part keeps.
    named: BTreeSet<Key>,
    /// Whether its last part is in: kept so that, sent again, it is answered again.
    done: bool,
    /// How many of its parts are answered: those taken in, for a copy taken in place; those
    /// built, for one built apart, which a part sent again is answered as far as.
    answered: u32,
    /// Of a whole copy built apart, its build, until put in place (#701).
    build: Option<u64>,
}

/// A whole copy being built apart: its shard, the pod sending it, the table it goes under,
/// and what its keys built so far take (#701).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Building {
    shard: ShardId,
    from: NodeId,
    under: Stamp,
    bytes: u64,
}

/// Room a taker has reserved, toward `max_key_bytes`, for a whole copy an owner said is coming:
/// under the shard term and assignment it said, the bytes it said the shard takes (#727).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reservation {
    term: u64,
    assignment: u64,
    bytes: u64,
}

/// A move's word of one other replica: it, the copy it said it holds every one up to, and the
/// keys changed since that it has not said it holds (#616).
type Behind = (NodeId, u64, Vec<Key>);

/// A replica a new owner may go on from: one holding the shard from `from` under shard term
/// `term`, as far as a copy from `least` to `most`, is told it holds the new owner's copy
/// `as_version`, and sent `keys` and what changed since as a repair (#616): the keys the new
/// owner decided from its copy as a replica, and at a move those the old owner named. A move's
/// replicas wait for the old owner's word of them, `least` the most there is until it comes.
#[derive(Clone, Debug, PartialEq, Eq)]
struct GoOn {
    from: NodeId,
    term: u64,
    least: u64,
    most: u64,
    keys: BTreeSet<Key>,
    as_version: u64,
}

/// What names a copy: its shard term, the replica's assignment, the copy it follows and its
/// number. A repair takes the number of the copy of changes before it, so the copy it follows
/// tells the two apart: a part of one is never answered, nor its answer counted, as the other's.
type CopyName = (u64, u64, Option<u64>, u64);

/// As owner: a whole copy or a repair to one replica, of one part or many, sent a few
/// unanswered parts ahead, each cut as it goes from what the shard holds then.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Sending {
    /// The copy: its shard term, the replica's assignment, the copy it follows, its number,
    /// and the table it goes under.
    term: u64,
    assignment: u64,
    after: Option<u64>,
    version: u64,
    under: Stamp,
    /// The keys it carries, in order: all the shard holds, or, for a repair, those named.
    keys: Option<BTreeSet<Key>>,
    /// The last key of the parts sent so far, if any is.
    reached: Option<Key>,
    /// The number of the next part.
    next: u32,
    /// Whether its last part has gone.
    ended: bool,
    /// Its parts unanswered, in order.
    sent: Vec<Sent>,
    /// Whether its replica has said it has room reserved for it: a whole copy's parts go only
    /// once it has; a repair's need none (#727).
    agreed: bool,
    /// Whether it has been said coming, to be said again only at a heartbeat.
    said: bool,
    /// When a part of it went with none unanswered, a part of it was last answered, or it was
    /// last sent again: what its parts' wait for an answer is timed from.
    at: Time,
}

/// A part of a [`Sending`] gone and not yet answered: the keys it covered, after the last of
/// the part before it and to its own last, so that, sent again, it covers the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Sent {
    part: u32,
    after: Option<Key>,
    /// Its last key; none for a part that covers no key.
    to: Option<Key>,
    /// Whether more parts follow it, as it said when first sent.
    more: bool,
    /// What it carried when last sent, by the store's count.
    bytes: u64,
}

impl Sending {
    /// Of `changed`, those the repair after it must send, as a whole copy going: those at or
    /// behind its last key cut, none before its first part, every one once its last part has
    /// gone, as no part is cut after it. The parts still to come carry the rest as the shard
    /// then holds them, a key evicted by its absence, as a whole copy replaces what its replica
    /// held (#727). `None` for a repair, whose parts carry only the keys it names.
    fn not_carried(&self, changed: &BTreeSet<Key>) -> Option<BTreeSet<Key>> {
        if self.after.is_some() || self.ended {
            return None;
        }
        Some(
            self.reached
                .map(|reached| changed.range(..=reached).copied().collect())
                .unwrap_or_default(),
        )
    }

    /// A copy under shard term and assignment `copy`, following copy `after`, numbered
    /// `version`, under table `under`, of `keys`, or of all the shard holds; none of it sent.
    const fn new(
        copy: (u64, u64),
        after: Option<u64>,
        version: u64,
        under: Stamp,
        keys: Option<BTreeSet<Key>>,
    ) -> Self {
        Self {
            term: copy.0,
            assignment: copy.1,
            after,
            version,
            under,
            keys,
            reached: None,
            next: 0,
            ended: false,
            sent: Vec::new(),
            agreed: after.is_some(),
            said: false,
            at: 0,
        }
    }

    /// Its part numbered `part` of `shard`, saying whether `more` follow, carrying `entries`
    /// and `dropped`.
    fn part<V>(
        &self,
        shard: ShardId,
        (part, more): (u32, bool),
        entries: Vec<(Key, Kept<V>)>,
        dropped: Vec<Key>,
    ) -> Message<V> {
        Message::Replicate {
            shard,
            term: self.term,
            assignment: self.assignment,
            after: self.after,
            version: self.version,
            under: self.under,
            entries,
            dropped,
            part,
            more,
        }
    }
}

/// One pod in one life.
#[derive(Clone, Debug)]
pub struct Node<V> {
    id: NodeId,
    /// Where it is reached: given as it asks to join, for the table to carry.
    address: String,
    config: Config,
    /// Every pod it knows how to reach.
    peers: BTreeSet<NodeId>,
    term: u64,
    role: Role,
    /// The leader it follows in its term, itself if it leads.
    leader: Option<NodeId>,
    heard: BTreeMap<NodeId, Heard>,
    /// For each peer whose heartbeats have said, each since, that it holds no lease, when the
    /// first of them came: a leader fails over a pod it hears that does not hear it only once
    /// that is `silence` old.
    leaseless: BTreeMap<NodeId, Time>,
    /// As leader, its term and the first of its tables committed with the voting set it has
    /// now: a table changing the set goes out only once a majority of the set has said it
    /// applied that one or a later (#888).
    voting_since: Option<(u64, Stamp)>,
    /// How far each peer's wall clock is off from its own, ahead if positive, as its latest
    /// heartbeat with a round trip short enough to tell says.
    skews: BTreeMap<NodeId, i64>,
    /// Tables, shared rather than copied where they are read: one never changes once made.
    accepted: Option<Arc<Table>>,
    committed: Option<Arc<Table>>,
    /// When it last sent its heartbeats, and its copies, and last swept its keys.
    beat_at: Option<Time>,
    cycle_at: Option<Time>,
    swept_at: Option<Time>,
    /// Keys it has forgotten, their time come, and keys it has evicted for the cap; and the same
    /// of each kind.
    forgotten: u64,
    evicted: u64,
    forgotten_by_kind: [u64; KINDS],
    evicted_by_kind: [u64; KINDS],
    /// Elections it stood in that came to nothing, for its pod to tell of.
    lapsed: u64,
    /// When it is to stand for election, if no leader is heard by then.
    elect_at: Option<Time>,
    /// The highest term it has seen anyone in.
    seen_term: u64,
    /// Each key's value, by shard: its own shards and its copies.
    data: Keys<V>,
    /// Shards it has let go of since its pod last took them, out of its maps and its count:
    /// held until taken, to be freed where its pod chooses (#618).
    dropped: Vec<DroppedShard<V>>,
    /// Keys new to it, made by an update or a copy, since its last cycle: as many more as it
    /// may evict at its next, past its cap, so that eviction keeps up with them.
    made: u64,
    /// Whether it is evicting: past its cap after its last cycle's evictions.
    evicting: bool,
    /// Keys it changed as owner since its last copies.
    dirty: BTreeMap<ShardId, BTreeSet<Key>>,
    /// Of keys it changed as owner since its last copies only in parts, as their mode numbers
    /// them, those parts: all those copies carry of them — a rolling window's slots changed,
    /// not the up to a thousand it holds.
    parts_changed: BTreeMap<(ShardId, Key), BTreeSet<u64>>,
    /// As owner: each shard's number for its copies, raised with every copy of what changed,
    /// from 1, a whole copy, when it took the shard.
    versions: BTreeMap<ShardId, u64>,
    /// As owner: how far each replica holds each shard without a gap, as it last said, and
    /// since when it has said no more.
    acked: BTreeMap<(ShardId, NodeId), u64>,
    behind: BTreeMap<(ShardId, NodeId), Time>,
    /// As owner: for each replica, each copy it has not yet said it holds, by the copy's
    /// number: when it went, and its keys, what a repair sends again. Behind a whole copy going
    /// to it, what changed after the copy's number is one record, under the latest number.
    unacked: BTreeMap<(ShardId, NodeId), Unacked>,
    /// As owner: for each replica, how long its last answer that said more took, from the
    /// copy it answered.
    round_trips: BTreeMap<(ShardId, NodeId), Time>,
    /// As owner: each replica's assignment to each shard, by a number of this pod's that never
    /// repeats, so that its answers from another — before it was taken off the shard and put
    /// back, or before the copies were numbered afresh — count for nothing.
    assignments: BTreeMap<(ShardId, NodeId), u64>,
    next_assignment: u64,
    /// As replica: how far it holds each shard without a gap: the owner it had it from (a pod
    /// in one life, never another's), the shard term, the owner's assignment and the number.
    have: BTreeMap<ShardId, (NodeId, u64, u64, u64)>,
    /// As replica: the latest of its owners' tables it was sent each shard's copies under.
    copied_under: BTreeMap<ShardId, Stamp>,
    /// As replica: each copy of a shard coming in parts, by the shard and the pod sending it.
    taking: BTreeMap<(ShardId, NodeId), Taking>,
    /// Whole copies being built apart, by build, and what they take in all; the work of
    /// building them handed out, held until taken; the next build's number (#701).
    building: BTreeMap<u64, Building>,
    building_bytes: u64,
    builds: Vec<Work<V>>,
    /// As a replica or a move's taker: the room it has reserved for each whole copy coming,
    /// by the shard and the owner sending it, until the copy is in or its table no longer
    /// names it for the shard under that owner and term (#727).
    reserved: BTreeMap<(ShardId, NodeId), Reservation>,
    next_build: u64,
    /// What its tests build its builds with, at once.
    #[cfg(test)]
    builder: crate::Builder<V>,
    /// As owner: each copy going to a replica part by part, by the replica and the shard.
    sending: BTreeMap<(NodeId, ShardId), Sending>,
    /// As owner: when the pace lets the next part of a whole copy or a repair go, to any
    /// replica and to each: every part sent pushes both on by the time its bytes take, in all
    /// at `pace_bytes` and to its replica at that replica's share of it (#616).
    paced_until: Time,
    paced_to: BTreeMap<NodeId, Time>,
    /// As owner: how many owners each replica last said it is taking copies from, the share
    /// of the pace it sends it.
    senders_said: BTreeMap<NodeId, u32>,
    /// As replica: when it last took a part of a whole copy or a copy in parts from each
    /// owner, so that it says how many are sending it copies.
    copies_from: BTreeMap<NodeId, Time>,
    /// For each pod, the owners its committed table names of the shards it holds or takes
    /// copies of, under the table numbered so: what a share is made of until a replica says.
    owners_copying: (Stamp, Arc<BTreeMap<NodeId, u64>>),
    /// The bytes of whole copies and copies in parts it has sent, parts sent again among them,
    /// and taken in, by the store's count.
    paced_sent: u64,
    paced_taken: u64,
    /// As an owner that took a shard from another it held it from: each replica it may go on
    /// from where that replica holds the shard, rather than copy it whole, once it says so
    /// (#616).
    going_on: BTreeMap<(ShardId, NodeId), GoOn>,
    /// When it took up each such shard, or a move's word of its replicas came: a replica that
    /// says nothing that long after is copied whole.
    took_at: BTreeMap<ShardId, Time>,
    /// For each such shard, the owner it held it from, that owner's shard term, and the copy it
    /// held every one up to: where it took it up.
    taken_from: BTreeMap<ShardId, (NodeId, u64, u64)>,
    /// As a taker: a move's word of the other replicas, from its last changes, come before the
    /// table naming it the owner; kept as long as those last changes are.
    handed_behind: BTreeMap<ShardId, (NodeId, Vec<Behind>)>,
    /// As replica: the shards it took keys of from a copy that did not follow what it holds,
    /// with that copy's number where it came from the owner it holds the shard from, none
    /// where it came from another: what it holds goes past what it says it holds, until it
    /// holds as far, or a whole copy.
    beyond: BTreeMap<ShardId, Option<u64>>,
    /// As replica: the keys of each shard it changed itself, deciding from its copy with the
    /// owner unheard ([`update_copy`](Self::update_copy)), until a whole copy from the owner
    /// replaces them: changes copied to nobody, which a replica it goes on from, should it take
    /// the shard, lacks, and is sent as a repair.
    decided: BTreeMap<ShardId, BTreeSet<Key>>,
    /// As replica: for each owner it decided keys of from its copy, when it last heard that
    /// owner, as of then, and when it first so decided since: it decides them for at most a
    /// failover's length from that first ([`update_copy`](Self::update_copy)).
    deciding: BTreeMap<NodeId, (Option<Time>, Time)>,
    /// As taker: each owner's last changes of a shard coming in parts, by the shard and that
    /// owner: their shard term and the number of the part that comes next in turn.
    handing_in: BTreeMap<(ShardId, NodeId), (u64, u32)>,
    /// Shards whose taker has caught up and that it has told the leader so, to whom, on the
    /// move planned from which table, last told when: served here still, until the table names
    /// the taker the owner.
    announced: BTreeMap<ShardId, (NodeId, Stamp, Time)>,
    /// As taker named the owner: shards it waits for the old owner's last changes of before it
    /// serves them, since when; and shards whose last changes came first, by shard term.
    awaiting: BTreeMap<ShardId, Time>,
    handed_in: BTreeMap<ShardId, u64>,
    /// The latest table each pod has said it accepted: one it holds, accepted or committed,
    /// so that the next goes to it as what changed. Its heartbeats, every 100 ms, lag tables
    /// published every few milliseconds while shards move.
    accepted_by: BTreeMap<NodeId, Stamp>,
    /// As leader: new members asking in, each when last asked and with the address it gave,
    /// and members asking to drain, each when last asked.
    joining: BTreeMap<NodeId, (Time, String)>,
    draining_asked: BTreeMap<NodeId, Time>,
    /// As leader, in the term it leads: each shard its committed table has short of
    /// replicas, since when it first saw it so, its slots waiting `refill_wait` for a pod to
    /// take them (#760). A new leader knows none: it waits afresh.
    short_since: (u64, BTreeMap<ShardId, Time>),
    /// Takers reported caught up, each on the move planned from which table: waiting to be
    /// published, kept by every voter, as the leader may change before it acts.
    handed: BTreeMap<ShardId, (NodeId, Stamp)>,
    /// As leader: relocations asked of it, each a shard, the member to take it and the
    /// replica it replaces, put in its next table where they stand.
    relocations: Vec<(ShardId, NodeId, NodeId)>,
    /// Whether it has been told to stop, its shards to be handed on first.
    draining: bool,
    /// Whether it has become ready since its table last named it: see [`ready`](Self::ready).
    became_ready: bool,
    /// Its wall clock less its own, by which it decides requests under a rule: kept close to
    /// every other pod's, as NTP keeps it, where its own clock need agree with nobody's.
    wall_offset: i64,
    /// The pod it last had a table or a commit from, and when.
    tabled: Option<(NodeId, Time)>,
    /// The generation the control plane named it to form, with the others named and their
    /// addresses, and the latest table any of them had; and when the control plane last
    /// repeated it.
    grant: Option<(u64, BTreeMap<NodeId, String>, Stamp)>,
    granted_at: Time,
}

impl<V: Held> Node<V> {
    /// Pod `id`, reached at `address`, new, knowing how to reach `peers`.
    #[must_use]
    pub fn new(
        id: NodeId,
        address: String,
        config: Config,
        peers: impl IntoIterator<Item = NodeId>,
    ) -> Self {
        Self {
            id,
            address,
            config,
            peers: peers.into_iter().filter(|peer| *peer != id).collect(),
            term: 0,
            role: Role::Follower,
            leader: None,
            heard: BTreeMap::new(),
            leaseless: BTreeMap::new(),
            voting_since: None,
            skews: BTreeMap::new(),
            accepted: None,
            committed: None,
            beat_at: None,
            cycle_at: None,
            swept_at: None,
            forgotten: 0,
            evicted: 0,
            forgotten_by_kind: [0; KINDS],
            evicted_by_kind: [0; KINDS],
            lapsed: 0,
            elect_at: None,
            seen_term: 0,
            data: Keys::default(),
            dropped: Vec::new(),
            made: 0,
            evicting: false,
            dirty: BTreeMap::new(),
            parts_changed: BTreeMap::new(),
            versions: BTreeMap::new(),
            acked: BTreeMap::new(),
            behind: BTreeMap::new(),
            unacked: BTreeMap::new(),
            round_trips: BTreeMap::new(),
            assignments: BTreeMap::new(),
            next_assignment: 0,
            have: BTreeMap::new(),
            copied_under: BTreeMap::new(),
            taking: BTreeMap::new(),
            building: BTreeMap::new(),
            building_bytes: 0,
            builds: Vec::new(),
            reserved: BTreeMap::new(),
            next_build: 0,
            #[cfg(test)]
            builder: crate::Builder::default(),
            sending: BTreeMap::new(),
            paced_until: 0,
            paced_to: BTreeMap::new(),
            senders_said: BTreeMap::new(),
            copies_from: BTreeMap::new(),
            owners_copying: ((0, 0), Arc::new(BTreeMap::new())),
            paced_sent: 0,
            paced_taken: 0,
            going_on: BTreeMap::new(),
            took_at: BTreeMap::new(),
            taken_from: BTreeMap::new(),
            handed_behind: BTreeMap::new(),
            beyond: BTreeMap::new(),
            decided: BTreeMap::new(),
            deciding: BTreeMap::new(),
            handing_in: BTreeMap::new(),
            announced: BTreeMap::new(),
            awaiting: BTreeMap::new(),
            handed_in: BTreeMap::new(),
            accepted_by: BTreeMap::new(),
            joining: BTreeMap::new(),
            draining_asked: BTreeMap::new(),
            short_since: (0, BTreeMap::new()),
            handed: BTreeMap::new(),
            relocations: Vec::new(),
            draining: false,
            became_ready: false,
            tabled: None,
            wall_offset: 0,
            grant: None,
            granted_at: 0,
        }
    }

    /// Keys it has forgotten, by its own wall clock, their time come.
    #[must_use]
    pub const fn forgotten(&self) -> u64 {
        self.forgotten
    }

    /// Keys it has evicted, owned or copies, past `max_key_bytes`.
    #[must_use]
    pub const fn evicted(&self) -> u64 {
        self.evicted
    }

    /// Keys it has forgotten of each kind ([`Held::kind`]).
    #[must_use]
    pub const fn forgotten_by_kind(&self) -> [u64; KINDS] {
        self.forgotten_by_kind
    }

    /// Keys it has evicted of each kind.
    #[must_use]
    pub const fn evicted_by_kind(&self) -> [u64; KINDS] {
        self.evicted_by_kind
    }

    /// About the bytes its keys take, owned and copies, with what it keeps to know when each
    /// may be forgotten, and those of whole copies built apart as far as built: what
    /// `max_key_bytes` caps. A sum over its shards and builds, not its keys.
    #[must_use]
    pub fn key_bytes(&self) -> u64 {
        self.data.bytes().saturating_add(self.building_bytes)
    }

    /// The room it has reserved for whole copies coming and not yet built: for each, the bytes
    /// its owner said the shard takes, less what it holds of the shard in place, which the copy
    /// frees once put in its place, and less what has been built of it, both of which
    /// [`key_bytes`](Self::key_bytes) counts. Counted with those toward `max_key_bytes`, so
    /// that a pod taking copies in makes room for them before they come, a few keys each
    /// cycle, not as each lands; a copy replacing one it holds reserves only what it adds, and
    /// past that counts as it is built (#727: reserved whole on top of the copy held, a pod
    /// copied whole a shard it held after a failover evicted the shard's worth at once). A sum
    /// over its reservations, not its keys.
    #[must_use]
    pub fn reserved_bytes(&self) -> u64 {
        self.reserved
            .iter()
            .map(|(&(shard, from), reservation)| {
                let built: u64 = self
                    .building
                    .values()
                    .filter(|building| (building.shard, building.from) == (shard, from))
                    .map(|building| building.bytes)
                    .sum();
                reservation
                    .bytes
                    .saturating_sub(self.data.bytes_of_shard(shard))
                    .saturating_sub(built)
            })
            .sum()
    }

    /// The bytes of whole copies and copies in parts it has sent, as owner, parts sent again
    /// among them, by the store's count: what the pace holds to `pace_bytes` a second.
    #[must_use]
    pub const fn paced_bytes_sent(&self) -> u64 {
        self.paced_sent
    }

    /// The bytes of whole copies and copies in parts it has taken in, as replica, by the
    /// store's count: what its owners' shares of the pace hold to `pace_bytes` a second.
    #[must_use]
    pub const fn paced_bytes_taken(&self) -> u64 {
        self.paced_taken
    }

    /// The keys it holds of each kind, and about the bytes they take, as
    /// [`key_bytes`](Self::key_bytes) counts them: kept as the keys change, never a walk.
    #[must_use]
    pub fn keys_by_kind(&self) -> [(usize, u64); KINDS] {
        self.data.by_kind().map(|tally| (tally.count, tally.bytes))
    }

    /// The keys it holds of `shard`, owned or a copy.
    #[must_use]
    pub fn keys_of(&self, shard: ShardId) -> BTreeSet<Key> {
        self.data
            .shard(shard)
            .map(|keys| keys.keys().copied().collect())
            .unwrap_or_default()
    }

    /// Its identity.
    #[must_use]
    pub const fn id(&self) -> NodeId {
        self.id
    }

    /// Its term.
    #[must_use]
    pub const fn term(&self) -> u64 {
        self.term
    }

    /// Where it stands.
    #[must_use]
    pub const fn role(&self) -> &Role {
        &self.role
    }

    /// Whether it leads.
    #[must_use]
    pub const fn is_leader(&self) -> bool {
        matches!(self.role, Role::Leader { .. })
    }

    /// The table it has applied.
    #[must_use]
    pub fn committed(&self) -> Option<&Table> {
        self.committed.as_deref()
    }

    /// The number of the latest table it has accepted, `(0, 0)` for none.
    #[must_use]
    pub fn accepted(&self) -> Stamp {
        self.accepted_stamp()
    }

    /// The latest table it has accepted, committed or not.
    #[must_use]
    pub fn accepted_table(&self) -> Option<&Table> {
        self.accepted.as_deref()
    }

    /// The pods it knows how to reach.
    #[must_use]
    pub const fn peers(&self) -> &BTreeSet<NodeId> {
        &self.peers
    }

    /// A pod it may now reach.
    pub fn add_peer(&mut self, peer: NodeId) {
        if peer != self.id {
            self.peers.insert(peer);
        }
    }

    /// Sets `key`'s value as if it had always held it, owned or a copy, never forgotten: for a
    /// simulation to start a cluster holding many keys, not for serving.
    pub fn load(&mut self, key: Key, value: V) {
        let shard = shard_of(key, self.config.shards);
        self.data.insert(shard, key, Kept::new(value));
    }

    /// Sets its wall clock to its own clock and `offset`, as the clock it decides requests
    /// under a rule by.
    pub const fn set_wall_offset(&mut self, offset: i64) {
        self.wall_offset = offset;
    }

    /// Its wall clock at `now` on its own: what keys are forgotten by, and what a mode decides
    /// by.
    #[must_use]
    pub const fn wall(&self, now: Time) -> Time {
        now.saturating_add_signed(self.wall_offset)
    }

    /// Its configuration.
    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.config
    }

    /// Updates `key` as its owner, if it serves the key's shard at `now`: `change` is given the
    /// key — a new one empty — and the wall clock, and says what it changed, for the next copy
    /// to the shard's replicas. `None`, and nothing called, if it does not serve the shard.
    pub fn update<R>(
        &mut self,
        key: Key,
        now: Time,
        change: impl FnOnce(&mut Kept<V>, Time) -> (R, Changed),
    ) -> Option<R> {
        let shard = shard_of(key, self.config.shards);
        if !self.serves(shard, now) {
            return None;
        }
        let wall = self.wall(now);
        let held = self.data.len();
        let (result, changed) = self.data.change(shard, key, |kept| change(kept, wall));
        self.made += (self.data.len() - held) as u64;
        match changed {
            Changed::Nothing => {}
            Changed::Whole => {
                self.dirty.entry(shard).or_default().insert(key);
                self.parts_changed.remove(&(shard, key));
            }
            Changed::Part(part) => {
                // A key already changed whole since its last copy is copied whole.
                let whole = !self.parts_changed.contains_key(&(shard, key))
                    && self
                        .dirty
                        .get(&shard)
                        .is_some_and(|keys| keys.contains(&key));
                if !whole {
                    self.parts_changed
                        .entry((shard, key))
                        .or_default()
                        .insert(part);
                    self.dirty.entry(shard).or_default().insert(key);
                }
            }
        }
        Some(result)
    }

    /// Updates its copy of `key` as [`update`](Self::update) updates an owner's, if its table
    /// names it a replica of the key's shard, it holds its lease, and it has not heard the
    /// shard's owner within `stop_serving` — by when an owner dead, or cut off from the
    /// majority, has stopped serving — for at most `silence` and `election_jitter` from the
    /// first it so decided since it last heard that owner: for a mode that decides a key from a
    /// copy while its owner is failed over. What `change` changes is copied to nobody, and lost
    /// if another replica takes the shard; should this one, it sends it to the replicas it goes
    /// on from. `None`, and nothing called, otherwise.
    pub fn update_copy<R>(
        &mut self,
        key: Key,
        now: Time,
        change: impl FnOnce(&mut Kept<V>, Time) -> (R, Changed),
    ) -> Option<R> {
        let shard = shard_of(key, self.config.shards);
        let table = self.committed.as_ref()?;
        let entry = table.shards.get(usize::from(shard))?;
        let owner = entry.owner?;
        if !entry.replicas.contains(&self.id)
            || !self.leased(table, now)
            || self.heard_within(owner, now, self.config.stop_serving)
        {
            return None;
        }
        // For at most a failover's length from the first it decided since it last heard the
        // owner: as long as a pod waits for a leader gone before it stands, by when a
        // failover has named another owner. One still named is mostly an owner the leader hears
        // and this replica does not, serving its keys meanwhile: decided here too, they would
        // be admitted twice for as long as that lasted.
        let last = self.heard.get(&owner).map(|heard| heard.at);
        let since = match self.deciding.get(&owner) {
            Some((heard, since)) if *heard == last => *since,
            _ => now,
        };
        let failover = self
            .config
            .silence
            .saturating_add(self.config.election_jitter);
        if now.saturating_sub(since) > failover {
            return None;
        }
        self.deciding.insert(owner, (last, since));
        let wall = self.wall(now);
        let held = self.data.len();
        let (result, _) = self.data.change(shard, key, |kept| change(kept, wall));
        self.made += (self.data.len() - held) as u64;
        self.decided.entry(shard).or_default().insert(key);
        Some(result)
    }

    /// The value it holds for `key`, owned or a copy.
    #[must_use]
    pub fn value(&self, key: Key) -> Option<V> {
        let shard = shard_of(key, self.config.shards);
        self.data
            .shard(shard)?
            .get(&key)
            .map(|kept| kept.value.clone())
    }

    /// How many keys it holds, owned and copies.
    #[must_use]
    pub fn key_count(&self) -> usize {
        self.data.len()
    }

    /// The shards it has let go of since this was last asked, their keys already out of its
    /// maps and its count ([`key_bytes`](Self::key_bytes)), and freed where they are dropped:
    /// so that its pod frees them off the thread that runs it, as a pod taken out and given
    /// its shards back would otherwise stop for seconds in the turn that drops them (#618).
    /// They are held, uncounted, until taken.
    #[must_use]
    pub fn take_dropped(&mut self) -> Vec<DroppedShard<V>> {
        std::mem::take(&mut self.dropped)
    }

    /// Whether it is building a whole copy of `shard` apart, not yet in place (#701).
    #[must_use]
    pub fn is_building(&self, shard: ShardId) -> bool {
        self.building
            .values()
            .any(|building| building.shard == shard)
    }

    /// The work of building whole copies apart handed out since this was last asked, in
    /// order: for one [`Builder`](crate::Builder) to run in that order, wherever its pod runs
    /// it, and what it builds given back to [`built`](Self::built), so that taking a whole copy
    /// costs the thread running this pod nothing per key (#701). Held until taken.
    #[must_use]
    pub fn take_builds(&mut self) -> Vec<Work<V>> {
        std::mem::take(&mut self.builds)
    }

    /// A part of a whole copy built apart, at `now`: answered; the last, its shard put in
    /// place of what it held of it in one step, the old keys handed out to be freed
    /// ([`take_dropped`](Self::take_dropped)), and the copy said held. A part of a build given
    /// up is let go of, a shard handed out to be freed.
    pub fn built(&mut self, built: Built<V>, now: Time) -> Outbox<V> {
        let mut out = Outbox::<V>::new();
        let Built {
            build,
            shard,
            part,
            bytes,
            made,
            whole,
        } = built;
        let Some(building) = self.building.get_mut(&build) else {
            self.dropped
                .extend(whole.map(|keys| DroppedShard::new(shard, keys)));
            return out;
        };
        self.building_bytes = self
            .building_bytes
            .saturating_sub(building.bytes)
            .saturating_add(bytes);
        building.bytes = bytes;
        self.made = self.made.saturating_add(made);
        let Building { from, under, .. } = *building;
        let senders = self.senders(now);
        // A build stands only with its copy: one ended is given up as it ends.
        let Some(taken) = self
            .taking
            .get_mut(&(shard, from))
            .filter(|taken| taken.build == Some(build))
        else {
            return out;
        };
        taken.answered = part.saturating_add(1);
        let (term, assignment, after, version) = taken.copy;
        // A copy of one part is answered by its being held alone.
        let alone = part == 0 && whole.is_some();
        if !alone {
            out.push((
                from,
                Message::Took {
                    shard,
                    term,
                    assignment,
                    after,
                    version,
                    part,
                    senders,
                },
            ));
        }
        if let Some(keys) = whole {
            // A copy of many parts is kept, so that its parts sent again are answered again;
            // one of one part is not, as one taken in place is not.
            if alone {
                self.taking.remove(&(shard, from));
            } else {
                taken.build = None;
            }
            self.building.remove(&build);
            self.building_bytes = self.building_bytes.saturating_sub(bytes);
            self.dropped.extend(self.data.put_shard(shard, keys));
            self.beyond.remove(&shard);
            self.decided.remove(&shard);
            let held = self.hold_whole(shard, from, (term, assignment, version), under, true);
            out.push((
                from,
                Message::Replicated {
                    shard,
                    term,
                    assignment,
                    version: held,
                    senders,
                },
            ));
        }
        out
    }

    /// How many keys it holds of the shards its committed table names it the owner of: none
    /// with no table. A count by shard, never a walk of the keys.
    #[must_use]
    pub fn owned_key_count(&self) -> usize {
        self.committed.as_ref().map_or(0, |table| {
            table
                .owned_by(self.id)
                .map(|shard| self.data.len_of(shard))
                .sum()
        })
    }

    /// Whether it serves `shard` at `now`: its table names it the owner, it is not waiting for
    /// the shard's last changes from the owner it was handed on from, and it and a majority of
    /// the voting set hear each other within `stop_serving`.
    #[must_use]
    pub fn serves(&self, shard: ShardId, now: Time) -> bool {
        let Some(table) = &self.committed else {
            return false;
        };
        table.owner(shard) == Some(self.id)
            && !self.awaiting.contains_key(&shard)
            && self.leased(table, now)
    }

    /// Whether it and a majority of `table`'s voting set hear each other, within
    /// `stop_serving`.
    fn leased(&self, table: &Table, now: Time) -> bool {
        is_quorum(&table.voting, |member| {
            member == self.id || self.mutual(member, now, self.config.stop_serving)
        })
    }

    /// Whether `member` and this pod have heard each other within `within`: the latest of its
    /// heartbeats to echo one echoes one this pod sent within `within`, on this pod's own clock. Both ways,
    /// so that a pod whose own heartbeats are lost counts nobody, though it hears them all; and
    /// timed from the sending, so that old heartbeats reaching it late, saying they hear it,
    /// renew nothing.
    fn mutual(&self, member: NodeId, now: Time, within: Time) -> bool {
        self.heard.get(&member).is_some_and(|heard| {
            heard
                .echo
                .is_some_and(|sent| now.saturating_sub(sent) <= within)
        })
    }

    /// Whether it is ready, as its readiness probe says. It first becomes ready once its table
    /// names it a member holding its share of shards, no moves outstanding, every replica
    /// holding its whole copy, and it hears every member: a rollout, taking its next step on a
    /// new pod's first ready, so waits out a crash's failover and the copies that balance the
    /// cluster or refill a replica slot. From then on it is ready while its table names it and it holds its
    /// lease. Were every pod to need every member heard and no moves outstanding throughout,
    /// one member going quiet, or shards moving, would make every pod unready at once, and
    /// the service's DNS name answer with nobody.
    #[must_use]
    pub fn ready(&self, now: Time) -> bool {
        self.became_ready
            && self
                .committed
                .as_ref()
                .is_some_and(|table| table.has_member(self.id) && self.leased(table, now))
    }

    /// Whether it may first become ready: see [`ready`](Self::ready).
    fn may_become_ready(&self, now: Time) -> bool {
        let Some(table) = &self.committed else {
            return false;
        };
        let share = usize::from(self.config.shards) / table.members.len().max(1);
        table.has_member(self.id)
            && table.moves.is_empty()
            && table.owned_by(self.id).count() >= share
            && self.hears_every_member(now)
            && self.every_replica_whole(table)
    }

    /// Whether every replica holds a whole copy of every shard its table makes it a replica of:
    /// it lacks none, and every other member's latest heartbeat says it lacks none under the
    /// same table. A replica slot refilled after a pod has left is no move: without this, a
    /// rollout's next step could take another pod while shards were a replica short (#700).
    fn every_replica_whole(&self, table: &Table) -> bool {
        self.lacks().next().is_none()
            && table.members.keys().all(|member| {
                *member == self.id
                    || self.heard.get(member).is_some_and(|heard| {
                        heard.committed == table.stamp() && heard.lacking.is_empty()
                    })
            })
    }

    /// Whether it has heard every other member of its table within two heartbeats: none gone
    /// that its table still names, so no failover to come.
    fn hears_every_member(&self, now: Time) -> bool {
        let recent = self.config.heartbeat * 2;
        self.committed.as_ref().is_some_and(|table| {
            table
                .members
                .keys()
                .all(|member| *member == self.id || self.heard_within(*member, now, recent))
        })
    }

    fn heard_within(&self, member: NodeId, now: Time, within: Time) -> bool {
        self.heard
            .get(&member)
            .is_some_and(|heard| now.saturating_sub(heard.at) <= within)
    }

    /// Forgets the peers neither its tables name nor it has heard from within `FORGET_AFTER`
    /// silences: every pod restarted is a new one, and without this each would be sent
    /// heartbeats for good. One forgotten that is not gone says so with its next heartbeat.
    fn forget_gone(&mut self, now: Time) {
        // With no table yet, it cannot tell the pods it is to form or join with from any other.
        if self.committed.is_none() {
            return;
        }
        let named = |peer: NodeId| {
            [&self.committed, &self.accepted]
                .into_iter()
                .flatten()
                .any(|table| table.has_member(peer) || table.votes(peer))
        };
        let forget = self.config.silence.saturating_mul(FORGET_AFTER);
        let gone: Vec<NodeId> = self
            .peers
            .iter()
            .copied()
            .filter(|peer| !named(*peer) && !self.heard_within(*peer, now, forget))
            .collect();
        for peer in gone {
            self.peers.remove(&peer);
            self.heard.remove(&peer);
            self.leaseless.remove(&peer);
            self.skews.remove(&peer);
            self.accepted_by.remove(&peer);
            self.deciding.remove(&peer);
        }
    }

    /// How many elections it has stood in, pre-vote or vote, that came to nothing: no majority
    /// answered within two heartbeats. More than now and then, the round trip between pods is
    /// longer than that, and no election can pass.
    #[must_use]
    pub const fn elections_lapsed(&self) -> u64 {
        self.lapsed
    }

    /// The peers whose wall clocks are off from its own by more than `skew_warning`, each by
    /// how far, ahead if positive, as their heartbeats last told.
    #[must_use]
    pub fn skewed(&self) -> BTreeMap<NodeId, i64> {
        let most = self.config.skew_warning;
        self.skews
            .iter()
            .filter(|(_, skew)| skew.unsigned_abs() > most)
            .map(|(peer, skew)| (*peer, *skew))
            .collect()
    }

    /// How far the wall clock of `heard`'s sender is off from its own, ahead if positive: the
    /// sender's when it sent it against its own in the middle of the round trip its echo
    /// measures, the sending somewhere within it. None without an echo or a wall clock, or over
    /// a round trip longer than two heartbeats, whose middle tells too little.
    fn skew_of(&self, heard: &Heard) -> Option<i64> {
        let echo = heard.echo?;
        if heard.wall == 0 {
            return None;
        }
        let trip = heard.at.checked_sub(echo)?;
        if trip > self.config.heartbeat.saturating_mul(2) {
            return None;
        }
        let middle = self.wall(echo.saturating_add(trip / 2));
        i64::try_from(i128::from(heard.wall) - i128::from(middle)).ok()
    }

    /// Told to stop: it hands its shards on and leaves the voting set first. Done once
    /// [`drained`](Self::drained).
    pub fn drain(&mut self) {
        self.draining = true;
    }

    /// As leader, asked to relocate `shard`'s replica `replacing` to `to`: put in its next
    /// table if it stands there ([`table::relocate`]), dropped if not. Kept for its next lead
    /// only; asked of a pod that is not leading, it comes to nothing.
    pub fn relocate(&mut self, shard: ShardId, to: NodeId, replacing: NodeId) {
        if self.is_leader() {
            self.relocations.push((shard, to, replacing));
        }
    }

    /// Whether it may now stop without anyone noticing: told to drain, and its table has it
    /// owning nothing, voting nowhere and leading nobody — or it never was a member. Or with
    /// no one to notice: its table has every member draining, itself among them, so nobody
    /// is left to take what it holds, and waiting would only end in its grace period's kill.
    #[must_use]
    pub fn drained(&self) -> bool {
        if !self.draining {
            return false;
        }
        let Some(table) = &self.committed else {
            return true;
        };
        if !table.has_member(self.id) {
            return true;
        }
        if !table.is_draining(self.id) {
            return false;
        }
        let none_to_take = table
            .members
            .keys()
            .all(|member| table.is_draining(*member));
        none_to_take
            || (table.owned_by(self.id).next().is_none()
                && !table.votes(self.id)
                && !self.is_leader())
    }

    /// Its stamp for the table it has accepted, `(0, 0)` for none.
    fn accepted_stamp(&self) -> Stamp {
        self.accepted.as_deref().map_or((0, 0), Table::stamp)
    }

    /// The number of the table it has applied, `(0, 0)` for none.
    #[must_use]
    pub fn committed_stamp(&self) -> Stamp {
        self.committed.as_deref().map_or((0, 0), Table::stamp)
    }

    /// The voting sets an election or a commit needs a majority of: the committed one and, if
    /// it differs, the accepted one.
    fn voting_sets(&self) -> Vec<Vec<NodeId>> {
        let mut sets = Vec::new();
        if let Some(table) = &self.committed {
            sets.push(table.voting.clone());
        }
        if let Some(table) = &self.accepted
            && sets.last() != Some(&table.voting)
        {
            sets.push(table.voting.clone());
        }
        sets
    }

    /// Every member that votes in any of [`voting_sets`](Self::voting_sets).
    fn voters(&self) -> BTreeSet<NodeId> {
        self.voting_sets().into_iter().flatten().collect()
    }

    /// Whether `who` are a majority of every voting set.
    fn majority(&self, who: &BTreeSet<NodeId>) -> bool {
        let sets = self.voting_sets();
        !sets.is_empty()
            && sets
                .iter()
                .all(|set| is_quorum(set, |member| who.contains(&member)))
    }

    /// Whether it hears a live leader: one it follows, heard within `silence` — a table from
    /// it as good as a heartbeat — or itself.
    fn hears_leader(&self, now: Time) -> bool {
        let silence = self.config.silence;
        match self.leader {
            Some(leader) if leader == self.id => self.is_leader(),
            Some(leader) => {
                self.heard_within(leader, now, silence)
                    || self.tabled.is_some_and(|(from, at)| {
                        from == leader && now.saturating_sub(at) <= silence
                    })
            }
            None => false,
        }
    }

    /// Its timer at `now`.
    pub fn tick(&mut self, now: Time) -> Outbox<V> {
        let mut out = Outbox::<V>::new();
        // Left out of its table, it must become ready again as a new member does.
        let member = self
            .committed
            .as_ref()
            .is_some_and(|table| table.has_member(self.id));
        self.became_ready = member && (self.became_ready || self.may_become_ready(now));
        if self
            .beat_at
            .is_none_or(|at| now.saturating_sub(at) >= self.config.heartbeat)
        {
            self.beat_at = Some(now);
            self.forget_gone(now);
            let beat = self.heartbeat(now);
            out.extend(self.peers.iter().map(|peer| (*peer, beat.clone())));
            self.ask_in(&mut out);
            self.say_lacking(&mut out);
            self.say_coming(true, &mut out);
        }
        if self
            .cycle_at
            .is_none_or(|at| now.saturating_sub(at) >= self.config.cycle)
        {
            self.cycle_at = Some(now);
            self.replicate(now, &mut out);
            self.say_coming(false, &mut out);
            self.hand_on(now, &mut out);
            self.forget(now);
            self.evict();
        }
        if self
            .swept_at
            .is_none_or(|at| now.saturating_sub(at) >= SWEEP)
        {
            self.swept_at = Some(now);
            self.sweep();
        }
        match self.role {
            Role::Leader { ref pending } => {
                let since = pending.as_ref().map(|pending| pending.since);
                self.lead(now, since, &mut out);
            }
            Role::PreCandidate { since, .. } | Role::Candidate { since, .. } => {
                // An election that came to nothing, its asks or answers lost: try again after two
                // heartbeats, not a whole silence, which leaves the table unchangeable.
                if now.saturating_sub(since) > self.config.heartbeat * 2 {
                    self.lapsed += 1;
                    self.role = Role::Follower;
                    self.elect_at = None;
                }
            }
            Role::Follower => self.watch_leader(now, &mut out),
        }
        out
    }

    /// Its heartbeat at `now`: whom it follows, its table, when it sent it, and whom it hears,
    /// each with when that pod sent the latest heartbeat it heard from it.
    fn heartbeat(&self, now: Time) -> Message<V> {
        let within = self.config.stop_serving;
        Message::Heartbeat {
            term: self.term,
            leader: self.leader,
            committed: self.committed_stamp(),
            fresh: self.committed.is_none(),
            sent: now,
            wall: self.wall(now),
            hears: self
                .heard
                .iter()
                .filter(|(_, heard)| now.saturating_sub(heard.at) <= within)
                .map(|(peer, heard)| (*peer, heard.sent))
                .collect(),
            leased: self
                .committed
                .as_ref()
                .is_some_and(|table| self.leased(table, now)),
            lacking: self.lacks().map(|(shard, _, _)| shard).collect(),
        }
    }

    /// A new member, or one its table has lost, asks to be taken in; one draining asks to be
    /// let go. To every pod with a table, as it does not know which leads.
    fn ask_in(&self, out: &mut Outbox<V>) {
        let member = self
            .committed
            .as_ref()
            .is_some_and(|table| table.has_member(self.id));
        let with_table: Vec<NodeId> = self
            .heard
            .iter()
            .filter(|(_, heard)| !heard.fresh)
            .map(|(peer, _)| *peer)
            .collect();
        if !member && !with_table.is_empty() {
            let ask = Message::JoinCluster {
                address: self.address.clone(),
            };
            out.extend(with_table.iter().map(|peer| (*peer, ask.clone())));
        }
        let let_go = self
            .committed
            .as_ref()
            .is_some_and(|table| table.has_member(self.id) && !table.is_draining(self.id));
        if self.draining && let_go {
            out.extend(with_table.iter().map(|peer| (*peer, Message::Drain)));
        }
    }

    /// As a follower with no live leader: named to form a generation of the cluster, it stands
    /// in it; otherwise, after `silence` and a part of `election_jitter` of its own, it asks for
    /// pre-votes — unless it has heard of a generation later than its table's, whose table it
    /// then waits for. A new pod not named waits to be let in.
    fn watch_leader(&mut self, now: Time, out: &mut Outbox<V>) {
        if self.hears_leader(now) {
            self.elect_at = None;
            return;
        }
        if self.named_ahead() {
            self.stand_to_form(now, out);
            return;
        }
        if !self.may_stand() {
            return;
        }
        let jitter = self.jitter(self.seen_term.max(self.term));
        // Noticing the leader gone took `silence` already: its own part of the jitter more.
        let at = *self.elect_at.get_or_insert(now + jitter);
        if now < at {
            return;
        }
        let term = self.seen_term.max(self.term) + 1;
        let mut granted = BTreeSet::new();
        if self.voters().contains(&self.id) {
            granted.insert(self.id);
        }
        self.role = Role::PreCandidate {
            term,
            granted,
            since: now,
        };
        let ask = Message::PreVote {
            term,
            accepted: self.accepted_stamp(),
        };
        out.extend(
            self.voters()
                .into_iter()
                .filter(|voter| *voter != self.id)
                .map(|voter| (voter, ask.clone())),
        );
        self.after_pre_vote(now, out);
    }

    /// A pod's own part of `election_jitter`, different for each pod and each term.
    fn jitter(&self, term: u64) -> Time {
        let spread = self.config.election_jitter.max(1);
        table::mix(self.id ^ term.rotate_left(32)) % spread
    }

    /// Whether the control plane has named it to form a generation it has committed no table
    /// of yet: one it has only accepted may be all that is left of the generation's first.
    fn named_ahead(&self) -> bool {
        self.grant
            .as_ref()
            .is_some_and(|(generation, _, _)| *generation > generation_of(self.committed_stamp().0))
    }

    /// Whether it may stand for election, its leader gone: with a table applied, of no
    /// generation older than one it has heard of, a member of it or a voter, and not draining.
    /// The control plane is told, as it judges whether an election can still pass (#890).
    fn may_stand(&self) -> bool {
        // A voter stands too, member or not: one the table took out while it was cut off may
        // be, with others like it, all that is left of a majority of the voting set.
        !self.outdated()
            && self.committed.as_ref().is_some_and(|table| {
                (table.has_member(self.id) || self.voters().contains(&self.id))
                    && !table.is_draining(self.id)
            })
    }

    /// Whether it has heard of a generation later than its latest table's: its voting set is
    /// then of a cluster formed again without it, and an ordinary election would carry that
    /// set into the later generation's terms.
    fn outdated(&self) -> bool {
        generation_of(self.seen_term) > generation_of(self.accepted_stamp().0)
    }

    /// Named to form a generation of the cluster: after its own part of `election_jitter`, it
    /// stands in the generation's first term, or the next one it has not seen, asking the
    /// others named for their votes. A naming forms its own generation only: once a later one
    /// has been heard of, it is spent; and only while the control plane repeats it, as it does
    /// every heartbeat until the generation has formed: unrepeated for `silence`, it lapses, so
    /// that a pod cut off from the control plane, having heard of no later generation, forms
    /// nothing in an old one beside it. Behind the latest table any of those named had, it does
    /// not stand: formed from its table, the cluster would drop the counts of the pods holding
    /// the later one. One of those stands, or, every one of them gone, the control plane names
    /// again.
    fn stand_to_form(&mut self, now: Time, out: &mut Outbox<V>) {
        let Some((generation, named, latest)) = self.grant.clone() else {
            return;
        };
        if generation_of(self.seen_term) > generation
            || now.saturating_sub(self.granted_at) > self.config.silence
        {
            self.grant = None;
            return;
        }
        if self.accepted_stamp() < latest {
            return;
        }
        let term = self
            .seen_term
            .max(self.term)
            .saturating_add(1)
            .max(first_term(generation));
        let at = *self.elect_at.get_or_insert(now + self.jitter(term));
        if now < at {
            return;
        }
        self.term = term;
        self.seen_term = term;
        self.leader = None;
        self.role = Role::Candidate {
            joins: std::iter::once(self.id).collect(),
            since: now,
            named: Some(named.clone()),
        };
        let ask = Message::StartJoin {
            term,
            accepted: self.accepted_stamp(),
        };
        out.extend(
            named
                .keys()
                .filter(|peer| **peer != self.id)
                .map(|peer| (*peer, ask.clone())),
        );
        self.after_join(now, out);
    }

    /// As leader: steps down without a majority, or with a table unaccepted for `silence`;
    /// otherwise publishes the next change, if there is one.
    fn lead(&mut self, now: Time, pending: Option<Time>, out: &mut Outbox<V>) {
        let silence = self.config.silence;
        // It leads only while a majority hears it, as it hears them; and it judges members the
        // same way, so that one it hears that does not hear it, holding no lease for
        // `silence`, has its shards failed over, as a pod gone would.
        let mutual: BTreeSet<NodeId> = self
            .peers
            .iter()
            .copied()
            .filter(|peer| self.mutual(*peer, now, silence))
            .chain(std::iter::once(self.id))
            .collect();
        if !self.majority(&mutual) {
            self.step_down();
            return;
        }
        // Of those it hears that do not hear it, it keeps those whose heartbeats say they hold
        // a lease, serving through the others; and those whose heartbeats have said they hold
        // none for less than `silence`. One thawed from a pause longer than its lease says so
        // until it has worked through what queued for it meanwhile, the others' heartbeats
        // among it, and taken out for that, it would be copied all it held again (#611); one
        // cut off one way goes on saying so, and serves nothing.
        let leaseless_lately = |peer: NodeId| {
            self.leaseless
                .get(&peer)
                .is_some_and(|since| now.saturating_sub(*since) < silence)
        };
        let heard: BTreeSet<NodeId> = self
            .peers
            .iter()
            .copied()
            .filter(|peer| {
                mutual.contains(peer)
                    || (self.heard_within(*peer, now, silence)
                        && (self.heard.get(peer).is_some_and(|heard| heard.leased)
                            || leaseless_lately(*peer)))
            })
            .chain(std::iter::once(self.id))
            .collect();
        // A voter in a later term — one that stood to form the generation while it could not
        // hear the winner — never takes this leader's tables: it stands down, for an election
        // above that term.
        let ahead = self.voters().iter().any(|voter| {
            self.heard
                .get(voter)
                .is_some_and(|heard| heard.term > self.term)
        });
        if ahead {
            self.step_down();
            return;
        }
        if let Some(since) = pending {
            if now.saturating_sub(since) > silence {
                self.step_down();
            }
            return;
        }
        let Some(table) = self.committed.clone() else {
            return;
        };
        // A leader told to drain asks itself, as the others ask it.
        if self.draining {
            self.draining_asked.insert(self.id, now);
        }
        self.joining
            .retain(|_, (at, _)| now.saturating_sub(*at) <= silence);
        self.draining_asked
            .retain(|_, at| now.saturating_sub(*at) <= silence);
        let mut joining: BTreeMap<NodeId, String> = self
            .joining
            .iter()
            .map(|(member, (_, address))| (*member, address.clone()))
            .collect();
        // A leader its table leaves out — one it accepted, never committed, then won with —
        // takes itself in: it asks nobody to, as it is the one asked.
        if !self.draining {
            joining.insert(self.id, self.address.clone());
        }
        // Those that have answered its heartbeats within a lease, it with them: the ones that
        // can hold one. An echo rides its sender's next heartbeat, a round trip and up to a
        // heartbeat after the one it echoes; a shorter window drops a taker's moves now and
        // then over a slow network, and asks for them again, and it never takes its shards.
        let answering: BTreeSet<NodeId> = self
            .peers
            .iter()
            .copied()
            .filter(|peer| self.mutual(*peer, now, self.config.stop_serving))
            .chain(std::iter::once(self.id))
            .collect();
        // What each member last said, under this table, it holds no whole copy of, it its own:
        // a gone owner's shard goes to a replica holding it whole first (#701).
        let lacking: BTreeMap<NodeId, BTreeSet<ShardId>> = self
            .heard
            .iter()
            .filter(|(_, heard)| heard.committed == table.stamp())
            .map(|(member, heard)| (*member, heard.lacking.iter().copied().collect()))
            .chain(std::iter::once((
                self.id,
                self.lacks().map(|(shard, _, _)| shard).collect(),
            )))
            .collect();
        let waiting = self.waiting(&table, now);
        // The next table, made only once something changes it: most ticks nothing does.
        let mut next = table::repair(
            &table,
            &heard,
            &answering,
            &joining,
            self.config.replicas,
            &lacking,
            &waiting,
        );
        for member in self.draining_asked.keys() {
            let current = next.as_ref().unwrap_or(&table);
            if current.has_member(*member) && !current.is_draining(*member) {
                let changed = next.get_or_insert_with(|| Table::clone(&table));
                changed.draining.push(*member);
                changed.draining.sort_unstable();
                // The set worked towards judged from the committed set, as the repair judges
                // it, whatever step the repair took; the step is one member from that set.
                changed.voting.clone_from(&table.voting);
                changed.voting = table::voting_step(&table.voting, changed, &heard);
            }
        }
        for (shard, (to, from)) in std::mem::take(&mut self.handed) {
            if let Some(done) = table::handed_on(next.as_ref().unwrap_or(&table), shard, to, from) {
                next = Some(done);
            }
        }
        for (shard, to, replacing) in std::mem::take(&mut self.relocations) {
            let current = next.as_ref().unwrap_or(&table);
            if let Some(asked) = table::relocate(current, shard, to, replacing) {
                next = Some(asked);
            }
        }
        if let Some(moves) = table::plan_moves(
            next.as_ref().unwrap_or(&table),
            &heard,
            &answering,
            MOVES_AT_ONCE,
        ) {
            next = Some(moves);
        }
        // A voting step waits for the last to have spread; the rest of the table goes out
        // meanwhile (#888).
        if let Some(next) = next.as_mut()
            && next.voting != table.voting
            && !self.voting_spread(&table)
        {
            next.voting.clone_from(&table.voting);
        }
        // A leader leaving hands the lead on once the table it publishes no longer has it vote.
        let Some(mut next) = next.filter(|next| !next.same_content(&table)) else {
            // Not with moves outstanding: they would wait out an election for their last step.
            if table.is_draining(self.id) && !table.votes(self.id) && table.moves.is_empty() {
                self.abdicate(now, out);
            }
            return;
        };
        next.term = self.term;
        next.version = table.version + 1;
        self.publish(next, now, out);
    }

    /// Whether a majority of `table`'s voting set, the committed one, has said in its latest
    /// heartbeat that it applied the first of this leader's tables with that set, or a later
    /// one: only then may a table change the set. Every majority of the set before shares a
    /// member with that majority, so a pod still on a table before the last change hears of a
    /// table after it through a pod that backs its lease, and is never two changes behind
    /// (#888).
    fn voting_spread(&self, table: &Table) -> bool {
        let Some((term, since)) = self.voting_since else {
            return false;
        };
        term == self.term
            && is_quorum(&table.voting, |member| {
                member == self.id
                    || self
                        .heard
                        .get(&member)
                        .is_some_and(|heard| heard.committed >= since)
            })
    }

    /// As leader, its work now rather than at its next tick.
    fn lead_now(&mut self, now: Time, out: &mut Outbox<V>) {
        if let Role::Leader { ref pending } = self.role {
            let since = pending.as_ref().map(|pending| pending.since);
            self.lead(now, since, out);
        }
    }

    /// A table published by `from`: accepted, and answered, if it is ahead of what this pod
    /// has accepted, from a leader in a later term or in its own.
    fn on_publish(&mut self, from: NodeId, table: Table, now: Time, out: &mut Outbox<V>) {
        self.tabled = Some((from, now));
        let ahead = table.term > self.term || (table.term == self.term && !self.is_leader());
        if ahead && table.stamp() > self.accepted_stamp() {
            if table.term > self.term {
                self.term = table.term;
            }
            self.seen_term = self.seen_term.max(table.term);
            if self.is_leader()
                || matches!(
                    self.role,
                    Role::Candidate { .. } | Role::PreCandidate { .. }
                )
            {
                self.role = Role::Follower;
            }
            self.leader = Some(from);
            let stamp = table.stamp();
            self.accepted = Some(Arc::new(table));
            out.push((from, Message::PublishAck { stamp }));
        }
    }

    /// Publishes `table` to every member and every pod it knows, accepting it itself: to each
    /// that has said it accepted the table committed before, or whose latest heartbeat says
    /// it holds it, what changed from it; to the rest the whole table.
    fn publish(&mut self, table: Table, now: Time, out: &mut Outbox<V>) {
        let table = Arc::new(table);
        self.accepted = Some(Arc::clone(&table));
        let mut acks = BTreeSet::new();
        acks.insert(self.id);
        let whole = Message::Publish {
            table: Table::clone(&table),
        };
        let changes = self.committed.as_ref().map(|base| {
            let message = Message::PublishChanges {
                base: base.stamp(),
                changes: table.changes_from(base),
            };
            (base.stamp(), message)
        });
        let to: BTreeSet<NodeId> = table
            .members
            .keys()
            .copied()
            .chain(self.peers.iter().copied())
            .filter(|peer| *peer != self.id)
            .collect();
        for peer in to {
            let holds = |base: Stamp| {
                self.accepted_by.get(&peer) == Some(&base)
                    || self
                        .heard
                        .get(&peer)
                        .is_some_and(|heard| heard.committed == base)
            };
            let message = match &changes {
                Some((base, message)) if holds(*base) => message.clone(),
                _ => whole.clone(),
            };
            out.push((peer, message));
        }
        self.role = Role::Leader {
            pending: Some(Pending {
                table,
                acks,
                since: now,
            }),
        };
        self.try_commit(now, out);
    }

    /// Commits the pending table once its acks are a majority of the committed voting set and
    /// of its own.
    fn try_commit(&mut self, now: Time, out: &mut Outbox<V>) {
        let Role::Leader {
            pending: Some(pending),
        } = &self.role
        else {
            return;
        };
        let old = self.committed.as_ref().map_or_else(
            || pending.table.voting.clone(),
            |table| table.voting.clone(),
        );
        let acked = |member: NodeId| pending.acks.contains(&member);
        if !is_quorum(&old, acked) || !is_quorum(&pending.table.voting, acked) {
            return;
        }
        let table = Arc::clone(&pending.table);
        self.role = Role::Leader { pending: None };
        let stamp = table.stamp();
        let to: BTreeSet<NodeId> = table
            .members
            .keys()
            .copied()
            .chain(self.peers.iter().copied())
            .filter(|peer| *peer != self.id)
            .collect();
        out.extend(to.into_iter().map(|peer| (peer, Message::Commit { stamp })));
        self.apply(table, now, out);
    }

    /// Hands the lead on: forgets it leads, so that the others' pre-votes are granted.
    fn abdicate(&mut self, now: Time, out: &mut Outbox<V>) {
        self.step_down();
        // Its heartbeats now say it follows nobody, which tells the voters at once.
        let Message::Heartbeat {
            term,
            committed,
            fresh,
            sent,
            wall,
            hears,
            leased,
            lacking,
            ..
        } = self.heartbeat(now)
        else {
            return;
        };
        let beat = Message::Heartbeat {
            term,
            leader: None,
            committed,
            fresh,
            sent,
            wall,
            hears,
            leased,
            lacking,
        };
        out.extend(self.peers.iter().map(|peer| (*peer, beat.clone())));
    }

    /// The shards `table` has short of replicas whose wait for a pod to take their slots has
    /// not run out, as this leader has seen them in its term (#760).
    fn waiting(&mut self, table: &Table, now: Time) -> BTreeSet<ShardId> {
        let (term, since) = &mut self.short_since;
        if *term != self.term {
            *term = self.term;
            since.clear();
        }
        let short: BTreeSet<ShardId> = table
            .shards
            .iter()
            .enumerate()
            .filter(|(_, shard)| shard.replicas.len() < self.config.replicas)
            .filter_map(|(index, _)| ShardId::try_from(index).ok())
            .collect();
        since.retain(|shard, _| short.contains(shard));
        for shard in &short {
            let _ = since.entry(*shard).or_insert(now);
        }
        since
            .iter()
            .filter(|(_, at)| now.saturating_sub(**at) < self.config.refill_wait)
            .map(|(shard, _)| *shard)
            .collect()
    }

    fn step_down(&mut self) {
        self.role = Role::Follower;
        if self.leader == Some(self.id) {
            self.leader = None;
        }
        self.elect_at = None;
    }

    /// Applies a committed `table`: its own shards as it now has them, copies sent to new
    /// replicas of its shards, and what it holds for shards no longer its own dropped.
    fn apply(&mut self, table: Arc<Table>, now: Time, out: &mut Outbox<V>) {
        let before = self.committed.take();
        // As leader, the first of its tables with this voting set: a voting step waits for a
        // majority of the set to have applied it (#888).
        let same_set = before
            .as_ref()
            .is_some_and(|before| before.voting == table.voting);
        let set_known = self.voting_since.is_some_and(|(term, _)| term == self.term);
        if self.is_leader() && !(same_set && set_known) {
            self.voting_since = Some((self.term, table.stamp()));
        }
        self.swap(before.as_deref(), &table, now, out);
        // Reports on moves the table no longer asks for: done, or dropped.
        self.handed
            .retain(|shard, (to, from)| table.asked(*shard) == Some((*to, *from)));
        for (index, shard) in table.shards.iter().enumerate() {
            let Ok(id) = ShardId::try_from(index) else {
                continue;
            };
            let mine = shard.owner == Some(self.id);
            if !self.keeps(&table, id) {
                // What it held of the shard dropped, so is how far it held it: an owner that
                // never saw it taken off, sending the next copy, is told it holds nothing. Its
                // keys are handed out, to be freed by its pod, not in this turn.
                self.dropped.extend(self.data.drop_shard(id));
                self.dirty.remove(&id);
                self.have.remove(&id);
                self.copied_under.remove(&id);
                self.decided.remove(&id);
            }
            if !mine {
                self.announced.remove(&id);
                self.going_on.retain(|(shard, _), _| *shard != id);
                self.took_at.remove(&id);
                self.taken_from.remove(&id);
                continue;
            }
            // A replica new to this shard is sent all it holds: one it was not copying to
            // before, as a replica or as a taker filled to take a replica's place — a relocation
            // done, the taker caught up, which a whole copy would set back as long as it took
            // (#699). Taking the shard, every replica is new, its copies numbered afresh; but
            // taking it from an owner it held it from, it numbers them on from where it held it,
            // and may go on from where each replica holds it, once that one says, or a move's
            // old owner says of it (#616).
            let had: Option<Vec<NodeId>> = before
                .as_deref()
                .filter(|before| before.owner(id) == Some(self.id))
                .map(|before| copies_to(before, id));
            let mut waits = false;
            if had.is_none() {
                // What it decided from its copy as a replica, copied to nobody: sent after to
                // each replica it goes on from; a replica copied whole is sent it anyway.
                let decided = self.decided.remove(&id).unwrap_or_default();
                self.versions.insert(id, 1);
                self.acked.retain(|(shard, _), _| *shard != id);
                self.behind.retain(|(shard, _), _| *shard != id);
                self.unacked.retain(|(shard, _), _| *shard != id);
                self.round_trips.retain(|(shard, _), _| *shard != id);
                self.sending.retain(|(_, shard), _| *shard != id);
                self.going_on.retain(|(shard, _), _| *shard != id);
                let owner_before = before
                    .as_ref()
                    .and_then(|before| before.shards.get(index))
                    .and_then(|before| before.owner.map(|owner| (owner, before.term)));
                let moved = self.awaiting.contains_key(&id)
                    || self.handed_in.get(&id) == Some(&shard.term)
                    || self.handed_behind.contains_key(&id);
                // At a failover a replica holding just the copy it held goes on, so it must
                // hold no keys past that copy, which the replica would lack; at a move the old
                // owner names every key changed since each replica answered, so keys it took
                // past its copy are sent on with them.
                let base = owner_before.and_then(|(owner, term)| {
                    let held = if moved {
                        self.have
                            .get(&id)
                            .map(|(from, held, _, version)| (*from, *held, *version))
                            .filter(|(_, _, version)| *version > 0)
                    } else {
                        self.holding(id, self.id, shard.term)
                    };
                    held.filter(|(from, held, _)| (*from, *held) == (owner, term))
                });
                if let Some((from, term, version)) = base {
                    waits = true;
                    self.versions.insert(id, version);
                    self.taken_from.insert(id, (from, term, version));
                    self.took_at.insert(id, now);
                    let (least, most) = if moved {
                        (u64::MAX, u64::MAX)
                    } else {
                        (version, version)
                    };
                    // Only a replica that held the shard before, as owner or replica, may hold
                    // anything to go on from: one new to it is copied whole at once.
                    let held_before: Vec<NodeId> = before
                        .as_ref()
                        .and_then(|before| before.shards.get(index))
                        .map(|before| {
                            before
                                .owner
                                .into_iter()
                                .chain(before.replicas.iter().copied())
                                .collect()
                        })
                        .unwrap_or_default();
                    for replica in &shard.replicas {
                        let assignment = self.assign(id, *replica);
                        if !held_before.contains(replica) {
                            let copy = Sending::new(
                                (shard.term, assignment),
                                None,
                                version,
                                table.stamp(),
                                None,
                            );
                            self.start(*replica, id, copy, now, out);
                            continue;
                        }
                        let go_on = GoOn {
                            from,
                            term,
                            least,
                            most,
                            keys: decided.clone(),
                            as_version: version,
                        };
                        self.going_on.insert((id, *replica), go_on);
                    }
                    if let Some((sender, behind)) = self.handed_behind.remove(&id) {
                        self.go_on_after_handoff(id, sender, behind, now);
                    }
                }
            }
            if !waits {
                let version = self.versions.get(&id).copied().unwrap_or(1);
                let had = had.unwrap_or_default();
                for replica in shard
                    .replicas
                    .iter()
                    .filter(|replica| !had.contains(replica))
                {
                    let assignment = self.assign(id, *replica);
                    let copy =
                        Sending::new((shard.term, assignment), None, version, table.stamp(), None);
                    self.start(*replica, id, copy, now, out);
                }
            }
        }
        let still = |(shard, replica): &(ShardId, NodeId)| {
            table.owner(*shard) == Some(self.id) && copies_to(&table, *shard).contains(replica)
        };
        self.acked.retain(|copy, _| still(copy));
        self.behind.retain(|copy, _| still(copy));
        self.unacked.retain(|copy, _| still(copy));
        self.round_trips.retain(|copy, _| still(copy));
        self.assignments.retain(|copy, _| still(copy));
        self.sending
            .retain(|(replica, shard), _| still(&(*shard, *replica)));
        for member in table.members.keys() {
            self.add_peer(*member);
        }
        if self
            .accepted
            .as_ref()
            .is_none_or(|accepted| accepted.stamp() < table.stamp())
        {
            self.accepted = Some(Arc::clone(&table));
        }
        // Left out, it must become ready again as a new member does, though a table taking it
        // back come before its next tick.
        if !table.has_member(self.id) {
            self.became_ready = false;
        }
        self.committed = Some(table);
        self.end_builds_gone();
        self.end_reservations_gone();
        // A move it is asked for starts now, not at its next cycle.
        self.hand_on(now, out);
    }

    /// Whether it keeps what it holds of `shard` by `table`: the table names it the shard's
    /// owner, a replica or its taker, or a copy sent under a later table than this one names
    /// it a copy there, kept as it said it holds it, as the owner may hand the shard to it on
    /// that word.
    fn keeps(&self, table: &Table, shard: ShardId) -> bool {
        let named =
            table.shards.get(usize::from(shard)).is_some_and(|entry| {
                entry.owner == Some(self.id) || entry.replicas.contains(&self.id)
            }) || table.move_of(shard) == Some(self.id);
        let ahead = self
            .copied_under
            .get(&shard)
            .is_some_and(|under| *under > table.stamp());
        named || ahead
    }

    /// Whether a copy of `shard` sent under table `under` is taken: one sent under a later
    /// table than its own, which may name it a copy, or one its own table keeps the shard by.
    /// Any other its owner sent before the table that took this pod off the shard, which it
    /// has since applied: taken, its keys would stay until the next table it applies (#722).
    fn takes_copy(&self, shard: ShardId, under: Stamp) -> bool {
        self.committed
            .as_deref()
            .is_none_or(|table| under > table.stamp() || self.keeps(table, shard))
    }

    /// As an owner: what changed in each of its shards since its last copies, to their
    /// replicas.
    fn replicate(&mut self, now: Time, out: &mut Outbox<V>) {
        let Some(table) = self.committed.clone() else {
            return;
        };
        for (shard, keys) in std::mem::take(&mut self.dirty) {
            let Some(entry) = table.shards.get(usize::from(shard)) else {
                continue;
            };
            if entry.owner != Some(self.id) {
                continue;
            }
            let version = self.versions.entry(shard).or_insert(1);
            let after = *version;
            *version += 1;
            let version = *version;
            let (mut entries, dropped) = self.split(shard, keys.iter().copied());
            // A rolling window's slots changed alone: slots merge each by the larger, so a part
            // is as safe as the whole, which a repair still sends.
            for (key, kept) in &mut entries {
                if let Some(changed) = self.parts_changed.remove(&(shard, *key)) {
                    kept.value = kept.value.only(&changed);
                }
            }
            self.parts_changed
                .retain(|(changed, _), _| *changed != shard);
            let held = self.data.len_of(shard);
            let bytes = part_bytes(&entries, &dropped);
            let alone = entries.len() + dropped.len() <= 1 || bytes <= self.config.part_bytes;
            for replica in &copies_to(&table, shard) {
                let mut assignment = self.assignment(shard, *replica);
                let whole_from = self
                    .sending
                    .get(&(*replica, shard))
                    .filter(|sending| sending.after.is_none())
                    .map(|sending| sending.version);
                // Kept for the repair after a whole copy going: only what its parts to come
                // will not carry (#727: kept from when the copy was queued, a pod replaced at a
                // 3 GiB cap was sent ~170k keys a second its copies had carried).
                let not_carried = self
                    .sending
                    .get(&(*replica, shard))
                    .and_then(|sending| sending.not_carried(&keys));
                let kept = not_carried.as_ref().unwrap_or(&keys);
                let unacked = self.unacked.entry((shard, *replica)).or_default();
                // Unanswered so long that the keys to send it again outnumber those the shard
                // holds, gone ones among them: a new assignment in their place, the repair
                // sending it the whole shard, so that what it keeps stays within the shard's
                // size.
                let over;
                // Behind a whole copy going, nothing of what changes goes to its replica to be
                // answered on its own (below): what changes after the copy's number is kept as
                // one record, under the latest number, for the repair after the copy, its size
                // known at once, rather than a record a cycle that the bound below would merge
                // and count again every cycle (#610: ~170 shards' worth a cycle, for a new
                // member taking them whole, kept its owner's thread busy for seconds).
                let behind_whole =
                    whole_from.is_some_and(|from| unacked.last().is_some_and(|last| last > from));
                // The record keeps when its oldest change was made, as two records kept as one
                // keep the older's time.
                if behind_whole {
                    unacked.extend_last(version, kept);
                    over = unacked.last_keys() > held;
                } else {
                    unacked.add(version, now, kept);
                    if unacked.len() > UNACKED_MOST {
                        unacked.join_oldest();
                        over = unacked.keys() > held;
                    } else {
                        over = false;
                    }
                }
                if over {
                    assignment = self.assign(shard, *replica);
                }
                let under = self.committed_stamp();
                // A replica still taking its whole copy of the shard could not follow what
                // changed until it holds that copy, only add the keys, which the repair after
                // the copy sends again: what changed waits in `unacked` for that repair, rather
                // than fill the replica's queue behind the copies it waits for (#610). Behind a
                // repair going it goes at once, as to a replica that holds the shard, so that
                // a replica repaired while the shard keeps changing catches up.
                let taking_whole = self
                    .sending
                    .get(&(*replica, shard))
                    .is_some_and(|sending| sending.after.is_none());
                // Nor to a replica it may go on from, which could not follow it until told to.
                let going_on = self.going_on.contains_key(&(shard, *replica));
                if alone {
                    if taking_whole || going_on {
                        continue;
                    }
                    let copy = Message::Replicate {
                        shard,
                        term: entry.term,
                        assignment,
                        after: Some(after),
                        version,
                        under,
                        entries: entries.clone(),
                        dropped: dropped.clone(),
                        part: 0,
                        more: false,
                    };
                    out.push((*replica, copy));
                } else if !self.sending.contains_key(&(*replica, shard)) && !going_on {
                    // Changes of many parts go as a whole copy of many does, a few parts at a
                    // time, so that it has one copy of many parts going to a replica of a shard
                    // at most. With one going, they wait in `unacked` for the repair after it,
                    // as changes the replica could not take before it would.
                    let copy = Sending::new(
                        (entry.term, assignment),
                        Some(after),
                        version,
                        under,
                        Some(keys.clone()),
                    );
                    self.start(*replica, shard, copy, now, out);
                }
            }
        }
        // A replica that has said no more for `REPAIR_AFTER` cycles while behind — a copy lost, or its
        // answer — is sent again what changed since it last said, as one copy following that,
        // and again every `REPAIR_AFTER` cycles until it says it has caught up; all the shard holds if
        // it has said nothing yet.
        for (index, entry) in table.shards.iter().enumerate() {
            let Ok(shard) = ShardId::try_from(index) else {
                continue;
            };
            if entry.owner != Some(self.id) {
                continue;
            }
            let version = self.versions.get(&shard).copied().unwrap_or(1);
            for replica in &copies_to(&table, shard) {
                let copy = (shard, *replica);
                // A replica it may go on from waits for its word a while (#616).
                if self.going_on.contains_key(&copy) {
                    let since = self.took_at.get(&shard).copied().unwrap_or(0);
                    let wait = self.config.heartbeat.saturating_mul(WORD_WAIT);
                    if now.saturating_sub(since) < wait {
                        continue;
                    }
                    self.going_on.remove(&copy);
                }
                if self.acked.get(&copy).copied().unwrap_or(0) >= version {
                    self.behind.remove(&copy);
                    continue;
                }
                // A copy going to it is its repair, sent again part by part.
                if self.sending.contains_key(&(*replica, shard)) {
                    continue;
                }
                let since = *self.behind.entry(copy).or_insert(now);
                if now.saturating_sub(since) < self.config.cycle.saturating_mul(REPAIR_AFTER) {
                    continue;
                }
                self.behind.insert(copy, now);
                let assignment = self.assignment(shard, *replica);
                let acked = self.acked.get(&copy).copied().unwrap_or(0);
                let (after, keys) = if acked == 0 {
                    (None, None)
                } else {
                    let keys: BTreeSet<Key> = self
                        .unacked
                        .get(&copy)
                        .into_iter()
                        .flat_map(Unacked::all)
                        .copied()
                        .collect();
                    (Some(acked), Some(keys))
                };
                let under = self.committed_stamp();
                let copy = Sending::new((entry.term, assignment), after, version, under, keys);
                self.start(*replica, shard, copy, now, out);
            }
        }
        self.pace(now, out);
    }

    /// As replica: to the owner of each shard its table makes it a replica of and of which it
    /// holds nothing from that owner, that it lacks it — unasked, so that an owner that never
    /// saw it taken off and put back, no copy to send, learns it.
    fn say_lacking(&self, out: &mut Outbox<V>) {
        let mut by_owner: BTreeMap<NodeId, Vec<Lacked>> = BTreeMap::new();
        for (shard, owner, term) in self.lacks() {
            by_owner.entry(owner).or_default().push((
                shard,
                term,
                self.holding(shard, owner, term),
            ));
        }
        out.extend(
            by_owner
                .into_iter()
                .map(|(owner, lacked)| (owner, Message::Lacking { lacked })),
        );
    }

    /// Each shard its table makes it a replica of and of which it holds no whole copy from
    /// that owner, with the owner and the shard term.
    fn lacks(&self) -> impl Iterator<Item = (ShardId, NodeId, u64)> + '_ {
        let shards = self
            .committed
            .as_deref()
            .map_or(&[][..], |table| &table.shards[..]);
        shards.iter().enumerate().filter_map(|(index, entry)| {
            let shard = ShardId::try_from(index).ok()?;
            let owner = entry.owner.filter(|owner| *owner != self.id)?;
            let holds = self
                .have
                .get(&shard)
                .is_some_and(|(from, term, _, _)| (*from, *term) == (owner, entry.term));
            (entry.replicas.contains(&self.id) && !holds).then_some((shard, owner, entry.term))
        })
    }

    /// What it holds of `shard` from an owner other than `owner` under `term`, that a new
    /// owner may go on from: that owner, its shard term and the copy it holds every one up to;
    /// none for nothing, or for keys it took past that copy (#616).
    fn holding(&self, shard: ShardId, owner: NodeId, term: u64) -> Option<(NodeId, u64, u64)> {
        let (from, held, _, version) = *self.have.get(&shard)?;
        if (from, held) == (owner, term) || version == 0 {
            return None;
        }
        match self.beyond.get(&shard) {
            Some(None) => None,
            Some(Some(past)) if *past > version => None,
            _ => Some((from, held, version)),
        }
    }

    /// As owner: `replica`'s word that it lacks `shard` under shard term `term`, holding
    /// `held` of it from another owner. From a replica its table names, under its term: told
    /// to go on from `held` where it may (`word_of`), and repaired from nothing, whatever it
    /// said before it held.
    fn lacked(
        &mut self,
        replica: NodeId,
        (shard, term): (ShardId, u64),
        held: Option<(NodeId, u64, u64)>,
        now: Time,
        out: &mut Outbox<V>,
    ) {
        let named = self.committed.as_ref().is_some_and(|table| {
            table.shards.get(usize::from(shard)).is_some_and(|entry| {
                entry.owner == Some(self.id)
                    && entry.term == term
                    && entry.replicas.contains(&replica)
            })
        });
        if !named {
            return;
        }
        self.word_of(replica, (shard, term), held, now, out);
        let copy = (shard, replica);
        if self.acked.get(&copy).is_some_and(|acked| *acked > 0) {
            // Whatever it said before, it holds nothing now: its repair is all the shard
            // holds.
            self.acked.insert(copy, 0);
            self.unacked.remove(&copy);
        }
    }

    /// As owner: what `replica` says it holds of `shard`, taken from another, `held`: told to
    /// go on from there where it may, else copied whole at once; a move's replicas wait for the
    /// old owner's word of them (#616).
    fn word_of(
        &mut self,
        replica: NodeId,
        (shard, term): (ShardId, u64),
        held: Option<(NodeId, u64, u64)>,
        now: Time,
        out: &mut Outbox<V>,
    ) {
        let Some(go_on) = self.going_on.get(&(shard, replica)) else {
            return;
        };
        let fits = held.filter(|(from, had, version)| {
            (*from, *had) == (go_on.from, go_on.term)
                && (go_on.least..=go_on.most).contains(version)
        });
        let (waits, version) = (go_on.least == u64::MAX, go_on.as_version);
        if let Some(holding) = fits {
            let assignment = self.assignment(shard, replica);
            let told = Message::Continue {
                shard,
                term,
                assignment,
                version,
                holding,
            };
            out.push((replica, told));
        } else if !waits {
            self.going_on.remove(&(shard, replica));
            let assignment = self.assignment(shard, replica);
            let version = self.versions.get(&shard).copied().unwrap_or(1);
            let copy = Sending::new(
                (term, assignment),
                None,
                version,
                self.committed_stamp(),
                None,
            );
            self.start(replica, shard, copy, now, out);
        }
    }

    /// A move's last changes in from `sender`: each other replica they name, it may go on from
    /// where that replica said it holds the shard, the keys changed since sent it as a repair;
    /// any other is copied whole, once it says what it holds or after a while (#616).
    fn go_on_after_handoff(
        &mut self,
        shard: ShardId,
        sender: NodeId,
        behind: Vec<Behind>,
        now: Time,
    ) {
        let Some((from, term, version)) = self.taken_from.get(&shard).copied() else {
            return;
        };
        if from != sender {
            return;
        }
        // The keys it decided from its copy, set for each replica as it took the shard, go with
        // those the old owner names.
        let decided: BTreeMap<NodeId, BTreeSet<Key>> = self
            .going_on
            .iter()
            .filter(|((held, _), _)| *held == shard)
            .map(|((_, replica), go_on)| (*replica, go_on.keys.clone()))
            .collect();
        self.going_on.retain(|(held, _), _| *held != shard);
        for (replica, said, keys) in behind {
            if replica == self.id || !self.assignments.contains_key(&(shard, replica)) {
                continue;
            }
            let mut keys: BTreeSet<Key> = keys.into_iter().collect();
            keys.extend(decided.get(&replica).into_iter().flatten().copied());
            let go_on = GoOn {
                from,
                term,
                least: said,
                most: u64::MAX,
                keys,
                as_version: version,
            };
            self.going_on.insert((shard, replica), go_on);
        }
        self.took_at.insert(shard, now);
    }

    /// A new assignment of `replica` to `shard`: nothing it said before counts.
    fn assign(&mut self, shard: ShardId, replica: NodeId) -> u64 {
        self.next_assignment += 1;
        let copy = (shard, replica);
        self.assignments.insert(copy, self.next_assignment);
        self.acked.remove(&copy);
        self.behind.remove(&copy);
        self.unacked.remove(&copy);
        self.round_trips.remove(&copy);
        self.sending.remove(&(replica, shard));
        self.next_assignment
    }

    /// Sends `copy` of `shard` to `replica`, in place of any going to it, part by part as
    /// [`pace`](Self::pace) makes room: a copy of one part as any other, so that whole copies
    /// and repairs, however small each is, stay within the window together (#610: sent at
    /// once, those of one part overran the queue to their replica, and were made again and
    /// again).
    fn start(
        &mut self,
        replica: NodeId,
        shard: ShardId,
        copy: Sending,
        now: Time,
        out: &mut Outbox<V>,
    ) {
        self.sending
            .insert((replica, shard), Sending { at: now, ..copy });
        self.pace(now, out);
    }

    /// Sends the parts of copies going that their answers make room for — at most
    /// `window_bytes` unanswered to any one replica, across its shards, in shard order — and
    /// that the pace lets go: a part once the parts before it have had the time their bytes
    /// take at `pace_bytes`, and to its replica at its share (#616). And again, from the first,
    /// those unanswered for [`PART_AGAIN`] cycles, each over the keys it was, the pace pushed
    /// on by them as by any part, though they go at once.
    fn pace(&mut self, now: Time, out: &mut Outbox<V>) {
        let again = self.config.cycle.saturating_mul(PART_AGAIN);
        let most = self.config.part_bytes;
        let window = self.config.window_bytes;
        let (rate, slack) = (self.config.pace_bytes, self.config.cycle);
        let mut unanswered = self.unanswered();
        let shares = self.shares();
        // A replica's pace that has run out is as none.
        self.paced_to
            .retain(|_, until| *until > now.saturating_sub(slack));
        for ((replica, shard), sending) in &mut self.sending {
            // A whole copy its replica has not said it has room for waits; the rest go on.
            if !sending.agreed {
                continue;
            }
            let share = shares.get(replica).copied().unwrap_or(1);
            let held = self.data.shard(*shard);
            let keys = sending.keys.as_ref();
            if !sending.sent.is_empty() && now.saturating_sub(sending.at) >= again {
                sending.at = now;
                for index in 0..sending.sent.len() {
                    let Some(sent) = sending.sent.get(index).copied() else {
                        break;
                    };
                    // A part that covered no key covers none again.
                    let (entries, dropped, _) = match sent.to {
                        Some(to) => cut_range(held, keys, sent.after, Some(to), None),
                        None => (Vec::new(), Vec::new(), None),
                    };
                    // Its keys as they are by now, so counted again.
                    let bytes = part_bytes(&entries, &dropped);
                    let part = (sent.part, sent.more);
                    out.push((*replica, sending.part(*shard, part, entries, dropped)));
                    if let Some(sent) = sending.sent.get_mut(index) {
                        sent.bytes = bytes;
                    }
                    self.paced_sent = self.paced_sent.saturating_add(bytes);
                    paced(&mut self.paced_until, now, bytes, (rate, 1), slack);
                    let to = self.paced_to.entry(*replica).or_insert(0);
                    paced(to, now, bytes, (rate, share), slack);
                }
            }
            let going = unanswered.entry(*replica).or_default();
            while !sending.ended
                && (*going == 0 || going.saturating_add(most) <= window)
                && self.paced_until <= now
                && self.paced_to.get(replica).is_none_or(|until| *until <= now)
            {
                let (entries, dropped, to) =
                    cut_range(held, keys, sending.reached, None, Some(most));
                let bytes = part_bytes(&entries, &dropped);
                let more = to.is_some_and(|to| key_after(held, keys, to));
                let part = sending.next;
                out.push((
                    *replica,
                    sending.part(*shard, (part, more), entries, dropped),
                ));
                // A part going with none unanswered starts the wait for its answer: a copy that
                // waited its turn behind others, its first part going long after it was made,
                // is not sent again at once (#616).
                if sending.sent.is_empty() {
                    sending.at = now;
                }
                sending.sent.push(Sent {
                    part,
                    after: sending.reached,
                    to,
                    more,
                    bytes,
                });
                sending.reached = to.or(sending.reached);
                sending.next = part.saturating_add(1);
                sending.ended = !more;
                *going = going.saturating_add(bytes);
                self.paced_sent = self.paced_sent.saturating_add(bytes);
                paced(&mut self.paced_until, now, bytes, (rate, 1), slack);
                let to = self.paced_to.entry(*replica).or_insert(0);
                paced(to, now, bytes, (rate, share), slack);
            }
        }
    }

    /// What it shares its pace to each replica it is copying to by: the owners that replica
    /// last said it is taking copies from, or, until it says, the owners its table names of
    /// the shards it holds or takes copies of; at least 1.
    fn shares(&mut self) -> BTreeMap<NodeId, u64> {
        let owners = self.owners_copying();
        let mut shares = BTreeMap::new();
        for (replica, _) in self.sending.keys() {
            if shares.contains_key(replica) {
                continue;
            }
            let said = self.senders_said.get(replica).copied().unwrap_or(0);
            let share = if said > 0 {
                u64::from(said)
            } else {
                owners.get(replica).copied().unwrap_or(1)
            };
            shares.insert(*replica, share.max(1));
        }
        shares
    }

    /// For each pod, the owners its committed table names of the shards it holds or takes
    /// copies of: worked out once a table.
    fn owners_copying(&mut self) -> Arc<BTreeMap<NodeId, u64>> {
        let stamp = self.committed_stamp();
        if self.owners_copying.0 != stamp {
            let mut pairs = BTreeSet::new();
            if let Some(table) = &self.committed {
                for (index, entry) in table.shards.iter().enumerate() {
                    let (Some(owner), Ok(shard)) = (entry.owner, ShardId::try_from(index)) else {
                        continue;
                    };
                    for replica in copies_to(table, shard) {
                        pairs.insert((replica, owner));
                    }
                }
            }
            let mut owners: BTreeMap<NodeId, u64> = BTreeMap::new();
            for (replica, _) in pairs {
                *owners.entry(replica).or_default() += 1;
            }
            self.owners_copying = (stamp, Arc::new(owners));
        }
        Arc::clone(&self.owners_copying.1)
    }

    /// How many owners it is taking whole copies or copies in parts from, as its answers say:
    /// those it took a part of one from within the slowest gap between one owner's parts at
    /// its share, `part_bytes` × the owners its table names / `pace_bytes`, so that an owner
    /// sending slowly is never left out; 0 for none.
    fn senders(&mut self, now: Time) -> u32 {
        if self.copies_from.is_empty() {
            return 0;
        }
        let owners = self
            .owners_copying()
            .get(&self.id)
            .copied()
            .unwrap_or(1)
            .max(1);
        let gap =
            u128::from(self.config.part_bytes) * u128::from(owners) * u128::from(SECOND_NANOS)
                / u128::from(self.config.pace_bytes.max(1));
        let gap = Time::try_from(gap).unwrap_or(Time::MAX);
        self.copies_from
            .retain(|_, at| now.saturating_sub(*at) <= gap);
        u32::try_from(self.copies_from.len()).unwrap_or(u32::MAX)
    }

    /// The bytes of copies going it has unanswered to each replica, by the store's count.
    fn unanswered(&self) -> BTreeMap<NodeId, u64> {
        let mut unanswered: BTreeMap<NodeId, u64> = BTreeMap::new();
        for ((replica, _), sending) in &self.sending {
            let bytes = sending.sent.iter().map(|sent| sent.bytes).sum::<u64>();
            let going = unanswered.entry(*replica).or_default();
            *going = going.saturating_add(bytes);
        }
        unanswered
    }

    /// The most bytes of whole copies and repairs it has unanswered to any one replica, by
    /// the store's count: never past `window_bytes`, but for a part of one key past it.
    #[must_use]
    pub fn most_unanswered_bytes(&self) -> u64 {
        self.unanswered().into_values().max().unwrap_or(0)
    }

    /// A part of a copy out of turn: one it has taken already, its answer lost, is answered
    /// again with how far it has the parts, so that the owner goes on. One ahead of a part lost
    /// is left for the owner to send again from that one.
    fn answer_again(
        shard: ShardId,
        (term, assignment, after, version): CopyName,
        part: u32,
        next: Option<u32>,
        senders: u32,
    ) -> Option<Message<V>> {
        next.filter(|next| part < *next).map(|next| Message::Took {
            shard,
            term,
            assignment,
            after,
            version,
            part: next.saturating_sub(1),
            senders,
        })
    }

    /// Keeps what `replica` says of how many owners send it copies: its share of the pace
    /// from then; 0, from a pod saying none or not saying, leaves it to the table.
    fn said_senders(&mut self, replica: NodeId, senders: u32) {
        if senders > 0 {
            self.senders_said.insert(replica, senders);
        } else {
            self.senders_said.remove(&replica);
        }
    }

    /// The assignment of `replica` to `shard`, a new one if it has none.
    fn assignment(&mut self, shard: ShardId, replica: NodeId) -> u64 {
        match self.assignments.get(&(shard, replica)) {
            Some(assignment) => *assignment,
            None => self.assign(shard, replica),
        }
    }

    /// Forgets the keys whose time has come by its wall clock, by the second, owned or copies,
    /// sending nothing: every pod holding one forgets it by its own, and from then the key is
    /// decided as a new one, as it would be had it been kept. Soonest first, at most
    /// [`PER_CYCLE`] a cycle, the rest at the cycles after: a key kept past its time changes
    /// nothing it decides, and a cycle stays short however many fall due together.
    fn forget(&mut self, now: Time) {
        let by = seconds_passed(self.wall(now));
        for _ in 0..PER_CYCLE {
            let Some((shard, key, kept)) = self.data.pop_soonest(by) else {
                break;
            };
            self.forgotten += 1;
            self.forgotten_by_kind[kept.kind()] += 1;
            if let Some(dirty) = self.dirty.get_mut(&shard) {
                dirty.remove(&key);
            }
        }
    }

    /// Lets go of what it keeps of copies that will not finish, and of parts changed of keys it
    /// no longer holds.
    fn sweep(&mut self) {
        let data = &self.data;
        self.parts_changed.retain(|(shard, key), _| {
            data.shard(*shard)
                .is_some_and(|keys| keys.contains_key(key))
        });
        // Copies coming in parts that will not finish: their shard's term gone by, or, for a
        // replica's, sent by a pod its table no longer names the owner.
        let table = self.committed.as_deref();
        let known = |shard: ShardId| {
            table
                .and_then(|table| table.shards.get(usize::from(shard)))
                .map_or(0, |entry| entry.term)
        };
        let ended: Vec<(ShardId, NodeId)> = self
            .taking
            .iter()
            .filter(|((shard, from), taking)| {
                taking.copy.0 < known(*shard)
                    || table.is_none_or(|table| table.owner(*shard) != Some(*from))
            })
            .map(|(taking, _)| *taking)
            .collect();
        self.handing_in
            .retain(|(shard, _), (term, _)| *term >= known(*shard));
        for taking in ended {
            self.end_taking(taking);
        }
    }

    /// Past `max_key_bytes`, evicts keys, owned or copies, those it may forget soonest first,
    /// by the second — as EdgeRush's pods evict the keys whose buckets are full soonest — back
    /// to just under the cap, as Redis does, so that its memory stays within it and it keeps as
    /// many keys as the cap holds: at its cap a pod evicts each cycle about the keys made (#616).
    /// Of the keys due in one second,
    /// a shard's go before the next shard's. At most [`PER_CYCLE`] a cycle, and as many more
    /// as keys were made since the last: the rest at the cycles after, so that a cycle stays
    /// short however far over the cap it is, and eviction keeps up with keys made at any rate.
    /// One of its own is a change, so that its replicas drop it with the next copy and hold
    /// what it holds; a copy goes with no message, its owner's to keep, lost only should that
    /// owner then fail over, an overshoot. A pod evicting is under specified, its counts not
    /// guaranteed either way (`membership-design.md`).
    fn evict(&mut self) {
        let made = std::mem::take(&mut self.made);
        let Some(cap) = self.config.max_key_bytes else {
            return;
        };
        // Keys being built count, and the room reserved for copies coming, but only keys in
        // place are evicted (#701, #727).
        let building = self.building_bytes.saturating_add(self.reserved_bytes());
        self.evicting = self.data.bytes().saturating_add(building) > cap;
        if !self.evicting {
            return;
        }
        let table = self.committed.as_deref();
        let most = (PER_CYCLE as u64).saturating_add(made);
        let mut evicted = 0;
        while evicted < most && self.data.bytes().saturating_add(building) > cap {
            let Some((shard, key, kept)) = self.data.pop_soonest(Time::MAX) else {
                break;
            };
            if table.is_some_and(|table| table.owner(shard) == Some(self.id)) {
                self.dirty.entry(shard).or_default().insert(key);
            }
            evicted += 1;
            self.evicted_by_kind[kept.kind()] += 1;
        }
        self.evicted += evicted;
        self.evicting = self.data.bytes().saturating_add(building) > cap;
    }

    /// Of `keys` of `shard`, those it holds, with their values, and those it no longer holds,
    /// evicted: what a copy of the changes carries.
    fn split(
        &self,
        shard: ShardId,
        keys: impl Iterator<Item = Key>,
    ) -> (Vec<(Key, Kept<V>)>, Vec<Key>) {
        let held = self.data.shard(shard);
        let mut entries = Vec::new();
        let mut dropped = Vec::new();
        for key in keys {
            match held.and_then(|data| data.get(&key)) {
                Some(kept) => entries.push((key, kept.clone())),
                None => dropped.push(key),
            }
        }
        (entries, dropped)
    }

    /// As an owner asked to move a shard: stops answering for it and sends all it holds to the
    /// member taking it, again every [`HANDOFF_AGAIN`] cycles until the table moves it, or drops the
    /// move and the shard is answered for again.
    fn hand_on(&mut self, now: Time, out: &mut Outbox<V>) {
        let Some(table) = self.committed.clone() else {
            return;
        };
        let wait = self.config.cycle.saturating_mul(HANDOFF_WAIT);
        let again = self.config.cycle.saturating_mul(HANDOFF_AGAIN);
        // Waited long enough for an old owner's last changes — it gone since — the shard is
        // served without them.
        self.awaiting
            .retain(|_, since| now.saturating_sub(*since) < wait);
        self.announced
            .retain(|shard, (to, from, _)| table.asked(*shard) == Some((*to, *from)));
        // Not a shard it waits for the last changes of: handed on before they came, they
        // would reach it under a shard term gone by, and be lost.
        let moves: Vec<(ShardId, NodeId, Stamp)> = table
            .moves
            .iter()
            .filter(|planned| {
                table.owner(planned.shard) == Some(self.id)
                    && !self.awaiting.contains_key(&planned.shard)
            })
            .map(|planned| (planned.shard, planned.to, planned.from))
            .collect();
        for (shard, to, from) in moves {
            let copy = (shard, to);
            let term = table
                .shards
                .get(usize::from(shard))
                .map_or(0, |entry| entry.term);
            // Catching up, the shard served throughout: the taker copied as a replica is, from
            // all the shard holds, until it holds all but a few cycles' changes.
            if !self.assignments.contains_key(&copy) {
                let assignment = self.assign(shard, to);
                let version = self.versions.get(&shard).copied().unwrap_or(1);
                let copy = Sending::new((term, assignment), None, version, table.stamp(), None);
                self.start(to, shard, copy, now, out);
                continue;
            }
            let acked = self.acked.get(&copy).copied().unwrap_or(0);
            let whole = acked > 0;
            let unacked = self.unacked.get(&copy);
            // How many cycles' copies it has yet to answer, by their numbers, one a cycle that
            // changed the shard: behind a whole copy, those cycles' changes are one record.
            let behind = unacked
                .and_then(Unacked::last)
                .map_or(0, |number| number.saturating_sub(acked));
            // The copies on their way not held against it: its oldest copy unanswered no
            // older than its last round trip and `CAUGHT_UP` cycles, so that a taker far away
            // under a write every cycle is caught up as one close by is.
            let within_its_trip = match (
                unacked.and_then(Unacked::oldest),
                self.round_trips.get(&copy),
            ) {
                (Some(oldest), Some(trip)) => {
                    now.saturating_sub(oldest)
                        <= trip.saturating_add(self.config.cycle.saturating_mul(CAUGHT_UP as Time))
                }
                (None, _) => true,
                (Some(_), None) => false,
            };
            let told = self
                .announced
                .get(&shard)
                .is_some_and(|(_, _, at)| now.saturating_sub(*at) < again);
            if !whole || (behind > CAUGHT_UP as u64 && !within_its_trip) || told {
                continue;
            }
            // Caught up: the taker told, to tell the leader itself — a taker gone tells nobody,
            // and the shard stays here, where it is served still — again every HANDOFF_AGAIN cycles
            // until the table moves the shard.
            self.announced.insert(shard, (to, from, now));
            out.push((to, Message::CaughtUp { shard, from }));
        }
    }

    /// A table applied that moves shards by plan: as their old owner, it sends each taker the
    /// changes it has not said it holds and those not yet copied, having stopped serving them
    /// as the table names another; as a taker named the owner, it waits for those before it
    /// serves, unless they came first.
    fn swap(&mut self, before: Option<&Table>, table: &Table, now: Time, out: &mut Outbox<V>) {
        let Some(before) = before else {
            return;
        };
        // What the handoffs to each taker carry between them, by the store's count.
        let mut handing: BTreeMap<NodeId, u64> = BTreeMap::new();
        for (index, entry) in table.shards.iter().enumerate() {
            let Ok(shard) = ShardId::try_from(index) else {
                continue;
            };
            let Some(to) = before.move_of(shard) else {
                continue;
            };
            let moved = before.owner(shard) != entry.owner && entry.owner == Some(to);
            if !moved {
                continue;
            }
            if before.owner(shard) == Some(self.id) {
                let keys: BTreeSet<Key> = self
                    .unacked
                    .get(&(shard, to))
                    .into_iter()
                    .flat_map(Unacked::all)
                    .chain(self.dirty.get(&shard).into_iter().flatten())
                    .copied()
                    .collect();
                let (entries, dropped) = self.split(shard, keys.into_iter());
                // Each other replica as far as it said it holds the shard, with what changed
                // since, so that the taker may go on from there; this pod, a replica from now,
                // holds all it had, its copies last numbered so (#616). One whose keys would take
                // the handoffs to the taker past a part between them is left out, and the taker
                // copies it whole: they go at once, each in one message, on the stream heartbeats
                // and tables go on, and one too long, or past what waits there, would be dropped
                // with the last changes in it.
                let handing = handing.entry(to).or_insert(0);
                *handing = handing.saturating_add(part_bytes(&entries, &dropped));
                let numbered = self.versions.get(&shard).copied().unwrap_or(1);
                let dirty: Vec<Key> = self
                    .dirty
                    .get(&shard)
                    .into_iter()
                    .flatten()
                    .copied()
                    .collect();
                let behind: Vec<Behind> = entry
                    .replicas
                    .iter()
                    .copied()
                    .filter(|replica| *replica != to)
                    .filter_map(|replica| {
                        if replica == self.id {
                            return Some((replica, numbered, Vec::new()));
                        }
                        let acked = self.acked.get(&(shard, replica)).copied().unwrap_or(0);
                        if acked == 0 {
                            return None;
                        }
                        let unacked = self.unacked.get(&(shard, replica));
                        // At most: a key changed again since is counted twice.
                        let most = unacked.map_or(0, Unacked::keys) + dirty.len();
                        let with = handing.saturating_add(KEY_BYTES * most as u64);
                        if most > 0 && with > self.config.part_bytes {
                            return None;
                        }
                        let mut keys: BTreeSet<Key> = unacked
                            .into_iter()
                            .flat_map(Unacked::all)
                            .copied()
                            .collect();
                        keys.extend(dirty.iter().copied());
                        *handing = handing.saturating_add(KEY_BYTES * keys.len() as u64);
                        Some((replica, acked, keys.into_iter().collect()))
                    })
                    .collect();
                if let Some(old) = before.shards.get(usize::from(shard)) {
                    self.have.insert(shard, (self.id, old.term, 0, numbered));
                    self.beyond.remove(&shard);
                }
                let last = Message::Handoff {
                    shard,
                    term: entry.term,
                    entries,
                    dropped,
                    part: 0,
                    more: false,
                    behind,
                };
                send_in_parts(out, to, last, self.config.part_bytes);
            } else if to == self.id && self.handed_in.get(&shard) != Some(&entry.term) {
                self.awaiting.insert(shard, now);
            }
        }
        let me = self.id;
        self.awaiting
            .retain(|shard, _| table.owner(*shard) == Some(me));
        // Last changes under a term newer than this table's for their shard came first, from a
        // table not yet applied: a taker behind may apply tables between that name it neither
        // mover nor owner (#281). Once the tables catch up with their term, the shard handed
        // to another, they go.
        self.handed_in.retain(|shard, term| {
            table.move_of(*shard) == Some(me)
                || table.owner(*shard) == Some(me)
                || table
                    .shards
                    .get(usize::from(*shard))
                    .is_some_and(|entry| *term > entry.term)
        });
        // A move's word of the other replicas goes with its last changes: the move dropped, a
        // failover to this pod later is none, and goes on from no replica by that word.
        self.handed_behind
            .retain(|shard, _| self.handed_in.contains_key(shard));
    }

    /// A message from `from`, at `now`.
    pub fn receive(&mut self, from: NodeId, message: Message<V>, now: Time) -> Outbox<V> {
        let mut out = Outbox::<V>::new();
        match message {
            Message::Heartbeat {
                term,
                leader,
                committed,
                fresh,
                sent,
                wall,
                hears,
                leased,
                lacking,
            } => {
                let echo = hears
                    .iter()
                    .find(|(peer, _)| *peer == self.id)
                    .map(|(_, sent)| *sent);
                self.on_heartbeat(
                    from,
                    Heard {
                        at: now,
                        term,
                        leader,
                        committed,
                        fresh,
                        sent,
                        wall,
                        echo,
                        leased,
                        lacking,
                    },
                    &mut out,
                );
            }
            Message::TableRequest => {
                if let Some(table) = &self.committed {
                    out.push((
                        from,
                        Message::TableReply {
                            table: Table::clone(table),
                        },
                    ));
                }
            }
            Message::TableReply { table } => {
                if table.stamp() > self.committed_stamp() {
                    // Committed in a later term than its own, the table says that term was won,
                    // whichever pod tells it: it takes the term, following nobody until the
                    // winner beats. A leader in an older term leading on would publish tables
                    // numbered below the one it applies.
                    if table.term > self.term {
                        self.term = table.term;
                        self.step_down();
                        self.leader = None;
                    }
                    self.apply(Arc::new(table), now, &mut out);
                }
            }
            Message::PreVote { term, accepted } => {
                let granted = term > self.term
                    && !self.hears_leader(now)
                    && accepted >= self.accepted_stamp()
                    && self.committed.is_some();
                out.push((from, Message::PreVoteReply { term, granted }));
            }
            Message::PreVoteReply { term, granted } => {
                if let Role::PreCandidate {
                    term: standing,
                    granted: votes,
                    ..
                } = &mut self.role
                    && *standing == term
                    && granted
                {
                    votes.insert(from);
                    self.after_pre_vote(now, &mut out);
                }
            }
            Message::StartJoin { term, accepted } => {
                self.seen_term = self.seen_term.max(term);
                if term > self.term {
                    self.term = term;
                    self.step_down();
                    self.leader = None;
                    // Never for a candidate behind the table it has accepted: a majority of
                    // voters holds the committed one, so whoever wins a majority holds it too.
                    if accepted < self.accepted_stamp() {
                        return out;
                    }
                    out.push((from, Message::Join { term }));
                    // Its vote is as good as a leader heard now: the winner's word is a round
                    // trip away, and standing before it comes would unseat the winner. It waits
                    // a silence for it, then its own part of the jitter, as for a leader gone.
                    self.elect_at = Some(now + self.config.silence + self.jitter(term + 1));
                }
            }
            Message::Join { term } => self.on_join(from, term, now, &mut out),
            Message::Publish { table } => self.on_publish(from, table, now, &mut out),
            // The changes from a table it holds, accepted or committed, as the leader knew; one
            // it holds no longer is taken for nothing: it learns the table as a pod behind
            // does.
            Message::PublishChanges { base, changes } => {
                let table = self
                    .committed
                    .iter()
                    .chain(&self.accepted)
                    .find(|held| held.stamp() == base)
                    .and_then(|held| held.with_changes(changes));
                if let Some(table) = table {
                    self.on_publish(from, table, now, &mut out);
                }
            }
            Message::PublishAck { stamp } => {
                let held = self.accepted_by.entry(from).or_default();
                *held = (*held).max(stamp);
                if let Role::Leader {
                    pending: Some(pending),
                } = &mut self.role
                    && pending.table.stamp() == stamp
                {
                    pending.acks.insert(from);
                    self.try_commit(now, &mut out);
                }
            }
            Message::Commit { stamp } => {
                self.tabled = Some((from, now));
                if let Some(accepted) = &self.accepted
                    && accepted.stamp() == stamp
                    && stamp > self.committed_stamp()
                {
                    let table = Arc::clone(accepted);
                    self.apply(table, now, &mut out);
                }
            }
            Message::Form {
                generation,
                voters,
                latest,
            } => {
                let held = self.grant.as_ref().map(|(named, _, _)| *named);
                if held == Some(generation) {
                    self.granted_at = now;
                } else if held.is_none_or(|named| generation > named)
                    && generation > generation_of(self.committed_stamp().0)
                {
                    self.grant = Some((generation, voters, latest));
                    self.granted_at = now;
                }
            }
            Message::Probe { life, round } => {
                let voting = self
                    .committed
                    .as_ref()
                    .map(|table| table.voting.clone())
                    .unwrap_or_default();
                let accepted_voting = self
                    .accepted
                    .as_ref()
                    .map_or_else(|| voting.clone(), |table| table.voting.clone());
                out.push((
                    from,
                    Message::Report {
                        life,
                        round,
                        committed: self.committed_stamp(),
                        voting,
                        accepted: self.accepted_stamp(),
                        accepted_voting,
                        leads: self.is_leader(),
                        may_stand: self.may_stand(),
                    },
                ));
            }
            Message::Report { .. } => {}
            Message::JoinCluster { address } => {
                if self.is_leader() {
                    self.joining.insert(from, (now, address));
                }
            }
            Message::Drain => {
                if self.is_leader() {
                    self.draining_asked.insert(from, now);
                }
            }
            Message::Replicate {
                shard,
                term,
                assignment,
                after,
                version,
                under,
                entries,
                dropped,
                part,
                more,
            } => {
                // Each part is taken as it comes, as a copy is; the copy is held, and said
                // held, only once its last part is in with every part before it, in turn. Each
                // part short of the last is answered, so that the owner sends the next; a part
                // out of turn, one before it lost, is left for the owner to send again from that
                // one. A copy of one part leaves alone the copy of many it may come between.
                let taking = (shard, from);
                let copy = (term, assignment, after, version);
                // One under an earlier assignment than it holds the shard under, late, is of no
                // use: that owner has since sent it the shard afresh, and what it says of the
                // earlier counts for nothing there.
                let overtaken = self
                    .have
                    .get(&shard)
                    .is_some_and(|(owner, _, given, _)| *owner == from && *given > assignment);
                if overtaken {
                    return out;
                }
                let alone = part == 0 && !more;
                // A whole copy or a copy in parts is paced at its owner: it says how many send
                // it them. A repair of one part cannot be told from a copy of what changed.
                if after.is_none() || !alone {
                    self.copies_from.insert(from, now);
                    self.paced_taken = self
                        .paced_taken
                        .saturating_add(part_bytes(&entries, &dropped));
                }
                let senders = self.senders(now);
                // A first part starts the copy, unless it is the first of the copy it is taking,
                // sent again: the parts after it it has answered for, and its owner sends on
                // from them. A copy still being built is taking still (#701).
                let going = self.taking.get(&taking).is_some_and(|taken| {
                    taken.copy == copy && (!taken.done || taken.build.is_some())
                });
                // A copy of one part sent again while it is built is answered once built.
                if alone && going {
                    return out;
                }
                if part == 0 && more && !going {
                    let first = Taking {
                        copy,
                        next: 0,
                        named: BTreeSet::new(),
                        done: false,
                        answered: 0,
                        build: None,
                    };
                    self.start_taking(taking, first);
                }
                let held = self
                    .taking
                    .get(&taking)
                    .filter(|taken| taken.copy == copy)
                    .map(|taken| (taken.next, taken.answered));
                if !alone && held.map(|(next, _)| next) != Some(part) {
                    let answered = held.map(|(_, answered)| answered);
                    out.extend(
                        Self::answer_again(shard, copy, part, answered, senders)
                            .map(|took| (from, took)),
                    );
                    return out;
                }
                // It holds the shard without a gap as far as this copy if it is whole, or
                // follows the last it so held from the same owner in the same assignment; it
                // says how far in that assignment, either way. A deletion is taken only from a
                // copy that follows, never out of order: the repair sends it again.
                let have = self.have.get(&shard).copied();
                let follows =
                    after.is_none_or(|after| have == Some((from, term, assignment, after)));
                // A whole copy from the owner its table names replaces what it holds of the
                // shard, keys its owner has since evicted among them, unless it holds a later
                // copy from it already, which overtook it; one from another, arriving late,
                // only adds, as it may be older than what it holds. Each part replaces the keys
                // it names, and the last drops those no part named.
                let newer = have.is_none_or(|(owner, had, given, held)| {
                    (owner, had, given) != (from, term, assignment) || held < version
                });
                let replace = after.is_none()
                    && newer
                    && self
                        .committed
                        .as_ref()
                        .is_some_and(|table| table.owner(shard) == Some(from));
                // One that replaces is built apart, its parts handed out as they come in turn,
                // each answered once built, the shard put in place whole once the last is: the
                // thread running this pod pays nothing per key (#701), if it stands. One
                // started in place goes on in place.
                let build = if part == 0 && replace && self.build_stands(shard, from, term, under) {
                    Some(self.new_build(shard, from, under))
                } else if alone {
                    None
                } else {
                    self.taking.get(&taking).and_then(|taken| taken.build)
                };
                if let Some(build) = build {
                    if !replace || !self.build_stands(shard, from, term, under) {
                        self.end_taking(taking);
                        return out;
                    }
                    if alone {
                        let whole = Taking {
                            copy,
                            next: 1,
                            named: BTreeSet::new(),
                            done: true,
                            answered: 0,
                            build: Some(build),
                        };
                        self.start_taking(taking, whole);
                    } else if let Some(taken) = self.taking.get_mut(&taking) {
                        taken.next = part.saturating_add(1);
                        taken.done = !more;
                        taken.build = Some(build);
                    }
                    self.builds
                        .push(Work::part(build, shard, part, entries, !more));
                    return out;
                }
                let named = |entries: &[(Key, Kept<V>)]| -> BTreeSet<Key> {
                    if after.is_none() {
                        entries.iter().map(|(key, _)| *key).collect()
                    } else {
                        BTreeSet::new()
                    }
                };
                let whole = if alone {
                    Some(Taking {
                        copy,
                        next: 1,
                        named: named(&entries),
                        done: true,
                        answered: 1,
                        build: None,
                    })
                } else {
                    if let Some(taken) = self.taking.get_mut(&taking) {
                        taken.next = part.saturating_add(1);
                        taken.answered = taken.next;
                        taken.named.extend(named(&entries));
                    }
                    // The last kept, its keys' names taken, so that, sent again, it is answered
                    // again.
                    self.taking.get_mut(&taking).filter(|_| !more).map(|taken| {
                        taken.done = true;
                        Taking {
                            copy,
                            next: taken.next,
                            named: std::mem::take(&mut taken.named),
                            done: true,
                            answered: taken.answered,
                            build: None,
                        }
                    })
                };
                let dropped = if follows { dropped } else { Vec::new() };
                if !self.takes_copy(shard, under)
                    || !self.on_copy(shard, term, entries, &dropped, replace)
                {
                    self.end_taking(taking);
                    return out;
                }
                // Keys taken from a copy that does not follow what it holds go past it: it says
                // it holds nothing a new owner may go on from until it holds that copy, or a
                // whole one (#616).
                if replace {
                    self.beyond.remove(&shard);
                } else if !follows {
                    let past = have
                        .filter(|(owner, had, _, _)| (*owner, *had) == (from, term))
                        .map(|_| version);
                    let mark = self.beyond.entry(shard).or_insert(Some(0));
                    *mark = mark.zip(past).map(|(was, now)| was.max(now));
                }
                if !alone {
                    out.push((
                        from,
                        Message::Took {
                            shard,
                            term,
                            assignment,
                            after,
                            version,
                            part,
                            senders,
                        },
                    ));
                }
                if let Some(whole) = whole {
                    if replace {
                        self.keep_only(shard, &whole.named);
                    }
                    let held =
                        self.hold_whole(shard, from, (term, assignment, version), under, follows);
                    out.push((
                        from,
                        Message::Replicated {
                            shard,
                            term,
                            assignment,
                            version: held,
                            senders,
                        },
                    ));
                }
            }
            Message::Replicated {
                shard,
                term,
                assignment,
                version,
                senders,
            } => {
                self.said_senders(from, senders);
                let owner = self.committed.as_ref().and_then(|table| {
                    table
                        .shards
                        .get(usize::from(shard))
                        .filter(|entry| entry.owner == Some(self.id) && entry.term == term)
                });
                let current = self.assignments.get(&(shard, from)) == Some(&assignment);
                if owner.is_some() && current {
                    let copy = (shard, from);
                    let acked = self.acked.entry(copy).or_insert(0);
                    let mut lost = false;
                    if version > *acked {
                        // It has said more: no longer behind since before, nor owed those copies;
                        // how long the copy it answered took, there and back.
                        *acked = version;
                        self.behind.remove(&copy);
                        if let Some(unacked) = self.unacked.get_mut(&copy) {
                            if let Some(answered) = unacked.went_at(version) {
                                self.round_trips.insert(copy, now.saturating_sub(answered));
                            }
                            unacked.held(version);
                        }
                    } else if version < *acked {
                        // It says it holds less than it said: it has lost what it held — a
                        // whole copy from an owner it had the shard from before, arriving late,
                        // taken over this one — and is sent the shard again.
                        *acked = 0;
                        self.unacked.remove(&copy);
                        lost = true;
                    }
                    let acked = *acked;
                    // A copy going to it ends here: in, once it says it holds that copy's number,
                    // as a copy of one part is answered by this alone; or of no use, once what
                    // it says it holds is past what the copy follows, or lost, so that the copy
                    // cannot follow it — the repairs take it from there.
                    let ends = self.sending.get(&(from, shard)).is_some_and(|sending| {
                        (sending.term, sending.assignment) == (term, assignment)
                            && (version >= sending.version
                                || sending.after.is_some_and(|after| lost || acked > after))
                    });
                    if ends {
                        self.sending.remove(&(from, shard));
                        self.pace(now, &mut out);
                    }
                    // A replica told to go on, saying it holds what it was told: sent what
                    // changed since as a repair (#616).
                    let told = self
                        .going_on
                        .get(&(shard, from))
                        .is_some_and(|go_on| go_on.as_version == version);
                    if told && let Some(go_on) = self.going_on.remove(&(shard, from)) {
                        let mut keys = go_on.keys;
                        keys.extend(
                            self.unacked
                                .get(&(shard, from))
                                .into_iter()
                                .flat_map(Unacked::all)
                                .copied(),
                        );
                        let latest = self.versions.get(&shard).copied().unwrap_or(1);
                        if !keys.is_empty() || latest > version {
                            let under = self.committed_stamp();
                            let copy = Sending::new(
                                (term, assignment),
                                Some(version),
                                latest,
                                under,
                                Some(keys),
                            );
                            self.start(from, shard, copy, now, &mut out);
                        }
                    }
                }
            }
            Message::Continue {
                shard,
                term,
                assignment,
                version,
                holding,
            } => {
                // Told by the shard's owner to go on from what it holds: it holds it as that
                // owner's copy, and says so, that what changed since is sent it (#616).
                let named = self
                    .committed
                    .as_ref()
                    .and_then(|table| table.shards.get(usize::from(shard)))
                    .is_some_and(|entry| {
                        entry.owner == Some(from)
                            && entry.term == term
                            && entry.replicas.contains(&self.id)
                    });
                if named && self.holding(shard, from, term) == Some(holding) {
                    self.have.insert(shard, (from, term, assignment, version));
                    self.end_reservation(shard, from);
                    self.beyond.remove(&shard);
                    let senders = self.senders(now);
                    let held = Message::Replicated {
                        shard,
                        term,
                        assignment,
                        version,
                        senders,
                    };
                    out.push((from, held));
                }
            }
            Message::Coming { coming } => {
                // Room reserved for each copy its table names it to take from this owner under
                // that term, and said so; one it holds already is said agreed alone, its room
                // not reserved again. A word for any other is not answered (#727).
                let mut reserved = Vec::new();
                for (shard, term, assignment, bytes) in coming {
                    let named = self
                        .committed
                        .as_deref()
                        .is_some_and(|table| named_for(table, self.id, shard, from, term));
                    if !named {
                        continue;
                    }
                    let holds = self.have.get(&shard).is_some_and(|(owner, had, given, _)| {
                        (*owner, *had, *given) == (from, term, assignment)
                    });
                    if !holds {
                        let room = Reservation {
                            term,
                            assignment,
                            bytes,
                        };
                        self.reserved.insert((shard, from), room);
                    }
                    reserved.push((shard, term, assignment));
                }
                if !reserved.is_empty() {
                    out.push((from, Message::Reserved { reserved }));
                }
            }
            Message::Reserved { reserved } => {
                // Its parts go once the replica has room for it; an answer for a copy no
                // longer going, or another assignment's, changes nothing.
                let mut agreed = false;
                for (shard, term, assignment) in reserved {
                    if let Some(sending) = self.sending.get_mut(&(from, shard))
                        && !sending.agreed
                        && (sending.term, sending.assignment) == (term, assignment)
                    {
                        sending.agreed = true;
                        agreed = true;
                    }
                }
                if agreed {
                    self.pace(now, &mut out);
                }
            }
            Message::Took {
                shard,
                term,
                assignment,
                after,
                version,
                part,
                senders,
            } => {
                self.said_senders(from, senders);
                if let Some(sending) = self.sending.get_mut(&(from, shard))
                    && (
                        sending.term,
                        sending.assignment,
                        sending.after,
                        sending.version,
                    ) == (term, assignment, after, version)
                {
                    let before = sending.sent.len();
                    sending.sent.retain(|sent| sent.part > part);
                    let answered = sending.sent.len() < before;
                    if answered {
                        sending.at = now;
                    }
                    // Its last part answered, the copy is in.
                    if sending.ended && sending.sent.is_empty() {
                        self.sending.remove(&(from, shard));
                    }
                    if answered {
                        self.pace(now, &mut out);
                    }
                }
            }
            Message::Lacking { lacked } => {
                for (shard, term, held) in lacked {
                    self.lacked(from, (shard, term), held, now, &mut out);
                }
            }
            Message::Handoff {
                shard,
                term,
                entries,
                dropped,
                part,
                more,
                behind,
            } => {
                // The old owner's last changes: served from now, or as soon as the table names
                // this pod the owner, if they come first; once their last part is in, with
                // every part before it, in turn. Should a part be lost, it serves without them
                // once it has waited for them, as when they are lost whole.
                let handing = (shard, from);
                let in_turn = part == 0 || self.handing_in.get(&handing) == Some(&(term, part));
                let taken = self.on_copy(shard, term, entries, &dropped, false);
                if taken && in_turn && more {
                    self.handing_in
                        .insert(handing, (term, part.saturating_add(1)));
                } else {
                    self.handing_in.remove(&handing);
                }
                if taken && in_turn && !more {
                    self.awaiting.remove(&shard);
                    self.handed_in.insert(shard, term);
                    // The old owner's word of the other replicas: gone on from where each holds
                    // the shard, once this pod owns it (#616).
                    let owns = self
                        .committed
                        .as_ref()
                        .is_some_and(|table| table.owner(shard) == Some(self.id));
                    if owns {
                        self.go_on_after_handoff(shard, from, behind, now);
                    } else {
                        self.handed_behind.insert(shard, (from, behind));
                    }
                }
                // A copy sent before them still being built would take them back, put in place.
                self.end_builds_gone();
            }
            // Kept by every voter, not the leader alone: the leader may change before it acts.
            // Told it has caught up: the leader told, and every voter, as a leader may just have
            // changed; kept whether or not it leads, as a voter does every report.
            Message::CaughtUp { shard, from } => {
                let tell: BTreeSet<NodeId> = self
                    .leader
                    .into_iter()
                    .chain(self.voters())
                    .filter(|member| *member != self.id)
                    .collect();
                let done = Message::HandedOff {
                    shard,
                    to: self.id,
                    from,
                };
                out.extend(tell.into_iter().map(|member| (member, done.clone())));
                self.handed.insert(shard, (self.id, from));
                self.lead_now(now, &mut out);
            }
            Message::HandedOff { shard, to, from } => {
                self.handed.insert(shard, (to, from));
                self.lead_now(now, &mut out);
            }
        }
        out
    }

    fn on_heartbeat(&mut self, from: NodeId, heard: Heard, out: &mut Outbox<V>) {
        // Only pods send heartbeats: whoever does is a peer, clients never.
        self.add_peer(from);
        // One sent before the one it holds — delayed, or on a stream since replaced — would
        // take it back in time.
        if self
            .heard
            .get(&from)
            .is_some_and(|held| held.sent > heard.sent)
        {
            return;
        }
        if let Some(skew) = self.skew_of(&heard) {
            self.skews.insert(from, skew);
        }
        let Heard {
            at: now,
            term,
            leader,
            committed,
            echo,
            leased,
            ..
        } = heard;
        let known = self.heard_within(from, now, self.config.stop_serving);
        // Its sender no longer hearing this pod, it echoes none: the echo it gave last still
        // says when the two last heard each other, which a leader judges within `silence`. Lost,
        // a leader thawing from a pause longer than the others' leases would read the heartbeats
        // they sent meanwhile as none of them hearing it, and step down before they answer its
        // first since (#611). A lease, within `stop_serving`, is not renewed by it: echoing
        // none, its sender has heard nothing from this pod for `stop_serving` already.
        let held_echo = self.heard.get(&from).and_then(|held| held.echo);
        self.heard.insert(
            from,
            Heard {
                echo: echo.or(held_echo),
                ..heard
            },
        );
        if leased {
            self.leaseless.remove(&from);
        } else {
            self.leaseless.entry(from).or_insert(now);
        }
        // It does not hear this pod yet, or this pod had not been hearing it: answered at once,
        // so that each knows within a round trip, not a heartbeat, that the other hears it.
        if echo.is_none() || !known {
            out.push((from, self.heartbeat(now)));
        }
        self.seen_term = self.seen_term.max(term);
        // A leader's own heartbeat in a later term: it won; follow it.
        if leader == Some(from) && term >= self.term {
            if term > self.term || !self.is_leader() {
                if term > self.term {
                    self.term = term;
                }
                if !matches!(self.role, Role::Follower) {
                    self.role = Role::Follower;
                }
                self.leader = Some(from);
                self.elect_at = None;
            }
        } else if self.leader == Some(from) && leader != Some(from) {
            // The leader it followed says it leads no more.
            self.leader = None;
        }
        if committed > self.committed_stamp() {
            out.push((from, Message::TableRequest));
        }
    }

    /// As a pre-candidate: with pre-votes from a majority, it stands in a new term.
    fn after_pre_vote(&mut self, now: Time, out: &mut Outbox<V>) {
        let Role::PreCandidate { granted, .. } = &self.role else {
            return;
        };
        if !self.majority(granted) {
            return;
        }
        if self.outdated() {
            self.role = Role::Follower;
            return;
        }
        let term = self.seen_term.max(self.term) + 1;
        self.term = term;
        self.seen_term = term;
        self.leader = None;
        let mut joins = BTreeSet::new();
        if self.voters().contains(&self.id) {
            joins.insert(self.id);
        }
        self.role = Role::Candidate {
            joins,
            since: now,
            named: None,
        };
        let ask = Message::StartJoin {
            term,
            accepted: self.accepted_stamp(),
        };
        out.extend(
            self.voters()
                .into_iter()
                .filter(|voter| *voter != self.id)
                .map(|voter| (voter, ask.clone())),
        );
        self.after_join(now, out);
    }

    fn on_join(&mut self, from: NodeId, term: u64, now: Time, out: &mut Outbox<V>) {
        if term != self.term {
            return;
        }
        let Role::Candidate { joins, .. } = &mut self.role else {
            return;
        };
        joins.insert(from);
        self.after_join(now, out);
    }

    /// As a candidate: with votes from a majority it leads, and publishes its table again in
    /// its own term — or, forming a generation of the cluster with a majority of those named,
    /// the generation's first table: the one it had from the generation before, if it had one,
    /// else a new one, either way with all those named voting.
    fn after_join(&mut self, now: Time, out: &mut Outbox<V>) {
        let Role::Candidate { joins, named, .. } = &self.role else {
            return;
        };
        let forming = named.is_some();
        let table = if let Some(named) = named {
            let voters: Vec<NodeId> = named.keys().copied().collect();
            if !is_quorum(&voters, |member| joins.contains(&member)) {
                return;
            }
            // Those that voted, with the addresses the control plane named them with: every
            // vote is from one named, as only they are asked.
            let formers: BTreeMap<NodeId, String> = named
                .iter()
                .filter(|(member, _)| joins.contains(member))
                .map(|(member, address)| (*member, address.clone()))
                .collect();
            // All of those named vote, so that every table of the generation needs a majority
            // of them; the leader works the set down to odd as usual.
            let mut table = match &self.accepted {
                Some(accepted) => {
                    let mut table = Table::clone(accepted);
                    table.version += 1;
                    for (member, address) in formers {
                        table.members.entry(member).or_insert(address);
                    }
                    table
                }
                None => table::first(
                    &formers,
                    self.config.shards,
                    self.config.replicas,
                    self.term,
                ),
            };
            table.term = self.term;
            table.voting = voters;
            table
        } else {
            if !self.majority(joins) {
                return;
            }
            let Some(accepted) = &self.accepted else {
                return;
            };
            let mut table = Table::clone(accepted);
            table.term = self.term;
            table.version += 1;
            table
        };
        if forming {
            // Its own first table, as the base of the next: no committed table to start from.
            self.committed = None;
        }
        self.leader = Some(self.id);
        self.role = Role::Leader { pending: None };
        self.publish(table, now, out);
    }

    /// The latest shard term it knows `shard` under: its table's, or that of an old owner's last
    /// changes, which may come before the table that names this pod the owner, on another
    /// stream than the copies sent before them.
    fn known_term(&self, shard: ShardId) -> u64 {
        let named = self
            .committed
            .as_ref()
            .and_then(|table| table.shards.get(usize::from(shard)))
            .map_or(0, |entry| entry.term);
        let handed = self.handed_in.get(&shard).copied().unwrap_or(0);
        let handing = self
            .handing_in
            .range((shard, NodeId::MIN)..=(shard, NodeId::MAX))
            .map(|(_, (term, _))| *term)
            .max()
            .unwrap_or(0);
        named.max(handed).max(handing)
    }

    /// A copy of `shard` at shard term `term`: refused if this pod knows the shard under a
    /// later term, else, if `replace`, each key's value replaced by its value in `entries`, or
    /// merged with what it holds; the keys `dropped` dropped. Whether it was taken.
    /// Owning the shard — a taker given the old owner's last changes after its replicas were
    /// sent all it held — a key raised or dropped is a change of its own, copied on to its
    /// replicas.
    fn on_copy(
        &mut self,
        shard: ShardId,
        term: u64,
        mut entries: Vec<(Key, Kept<V>)>,
        dropped: &[Key],
        replace: bool,
    ) -> bool {
        let entry = self
            .committed
            .as_ref()
            .and_then(|table| table.shards.get(usize::from(shard)));
        if term < self.known_term(shard) {
            return false;
        }
        let mine = entry.is_some_and(|entry| entry.owner == Some(self.id));
        let held = self.data.len();
        // Taken in the key order the part was cut in, its keys would take more of their
        // shard's nodes than they are counted at (#658).
        by_lower_half(&mut entries);
        for (key, value) in entries {
            if replace && !mine {
                self.data.insert(shard, key, value);
                continue;
            }
            let raised = self.data.change(shard, key, |kept| kept.merge(&value));
            if raised && mine {
                self.dirty.entry(shard).or_default().insert(key);
                // Raised by a copy, not a slot it charged: copied on whole.
                self.parts_changed.remove(&(shard, key));
            }
        }
        self.made += self.data.len().saturating_sub(held) as u64;
        for key in dropped {
            if self.data.remove(shard, *key).is_some() && mine {
                self.dirty.entry(shard).or_default().insert(*key);
            }
        }
        true
    }

    /// Of `shard`, which it does not own, only the keys `named`: what is left of a whole copy
    /// taken from its owner, all its parts in, the keys the owner has since evicted gone.
    fn keep_only(&mut self, shard: ShardId, named: &BTreeSet<Key>) {
        let mine = self
            .committed
            .as_ref()
            .is_some_and(|table| table.owner(shard) == Some(self.id));
        if !mine {
            self.data.retain(shard, |key, _| named.contains(key));
        }
    }

    /// A whole copy of `shard` from `from` taken, or the last part of a copy, its shard term,
    /// assignment and number `copy`, sent under table `under`: how far it holds the shard
    /// without a gap, if it `follows` what it held and goes further; what it says it holds of
    /// it from that owner in that assignment.
    fn hold_whole(
        &mut self,
        shard: ShardId,
        from: NodeId,
        (term, assignment, version): (u64, u64, u64),
        under: Stamp,
        follows: bool,
    ) -> u64 {
        let latest = self.copied_under.entry(shard).or_default();
        *latest = (*latest).max(under);
        let further = self
            .have
            .get(&shard)
            .is_none_or(|(owner, had, given, held)| {
                (*owner, *had, *given) != (from, term, assignment) || *held < version
            });
        if follows && further {
            self.have.insert(shard, (from, term, assignment, version));
        }
        self.end_reservation(shard, from);
        self.have
            .get(&shard)
            .filter(|(owner, had, given, _)| (*owner, *had, *given) == (from, term, assignment))
            .map_or(0, |(_, _, _, held)| *held)
    }

    /// A build for a whole copy of `shard` from `from`, sent under table `under` (#701).
    fn new_build(&mut self, shard: ShardId, from: NodeId, under: Stamp) -> u64 {
        let build = self.next_build;
        self.next_build = self.next_build.saturating_add(1);
        let building = Building {
            shard,
            from,
            under,
            bytes: 0,
        };
        self.building.insert(build, building);
        build
    }

    /// Takes the copy `taken` of a shard from a pod, in place of any it was taking of it from
    /// that pod, whose build is given up.
    fn start_taking(&mut self, taking: (ShardId, NodeId), taken: Taking) {
        if let Some(ended) = self.taking.insert(taking, taken) {
            self.give_up(ended.build);
        }
    }

    /// Ends the copy of a shard it was taking from a pod, its build given up.
    fn end_taking(&mut self, taking: (ShardId, NodeId)) {
        if let Some(ended) = self.taking.remove(&taking) {
            self.give_up(ended.build);
        }
    }

    /// Gives up `build`, if it is one: out of its count, and handed out to be let go of where
    /// it is built (#701).
    fn give_up(&mut self, build: Option<u64>) {
        if let Some(build) = build
            && let Some(building) = self.building.remove(&build)
        {
            self.building_bytes = self.building_bytes.saturating_sub(building.bytes);
            self.builds.push(Work::give_up(build));
        }
    }

    /// Whether a whole copy of `shard` from `from` in shard term `term`, sent under table
    /// `under`, stands to be built apart: its table names `from` the owner, the shard term it
    /// knows is not past the copy's, and this pod is a replica of the shard or its taker, or the copy
    /// came under a later table, which may name it so (#701).
    fn build_stands(&self, shard: ShardId, from: NodeId, term: u64, under: Stamp) -> bool {
        self.committed.as_deref().is_some_and(|table| {
            table
                .shards
                .get(usize::from(shard))
                .is_some_and(|entry| entry.owner == Some(from) && term >= self.known_term(shard))
                && (under > table.stamp() || copies_to(table, shard).contains(&self.id))
        })
    }

    /// Ends each copy being built apart that no longer stands, its build given up at once:
    /// its sender no longer the shard's owner by its table, the shard term past the copy's, or
    /// this pod no longer a replica of it nor its taker, unless the copy came under a later
    /// table. A pod made the owner of a shard it is building serves what it holds in place
    /// (#701).
    fn end_builds_gone(&mut self) {
        let gone: Vec<(ShardId, NodeId)> = self
            .taking
            .iter()
            .filter_map(|(&(shard, from), taken)| {
                let building = self.building.get(&taken.build?)?;
                let stands = self.build_stands(shard, from, taken.copy.0, building.under);
                (!stands).then_some((shard, from))
            })
            .collect();
        for taking in gone {
            self.end_taking(taking);
        }
    }

    /// Lets go of the room reserved for a copy of `shard` from `from` once it holds that copy:
    /// what it says it holds from that owner is under the reservation's term and assignment.
    fn end_reservation(&mut self, shard: ShardId, from: NodeId) {
        let holds = |reservation: &Reservation| {
            self.have
                .get(&shard)
                .is_some_and(|(owner, term, assignment, _)| {
                    (*owner, *term, *assignment) == (from, reservation.term, reservation.assignment)
                })
        };
        if self.reserved.get(&(shard, from)).is_some_and(holds) {
            self.reserved.remove(&(shard, from));
        }
    }

    /// Lets go of the room reserved for each copy its table no longer names it for: the
    /// sender no longer the shard's owner, the shard term moved on, or this pod no longer a
    /// replica of it nor its taker (#727).
    fn end_reservations_gone(&mut self) {
        let table = self.committed.as_deref();
        let id = self.id;
        self.reserved.retain(|&(shard, from), reservation| {
            table.is_some_and(|table| named_for(table, id, shard, from, reservation.term))
        });
    }

    /// As owner: to each pod it copies shards to, in one word, each whole copy going to it
    /// that it has not yet said it has room for, with what the shard takes, so that it reserves
    /// the room before any part goes (#727). At a heartbeat, `again`, every such copy; between,
    /// those queued since, so that a copy waits a round trip, not a heartbeat.
    fn say_coming(&mut self, again: bool, out: &mut Outbox<V>) {
        let mut by_taker: BTreeMap<NodeId, Vec<ComingCopy>> = BTreeMap::new();
        for (&(taker, shard), sending) in &mut self.sending {
            if sending.agreed || (sending.said && !again) {
                continue;
            }
            sending.said = true;
            let bytes = self.data.bytes_of_shard(shard);
            let coming = (shard, sending.term, sending.assignment, bytes);
            by_taker.entry(taker).or_default().push(coming);
        }
        out.extend(
            by_taker
                .into_iter()
                .map(|(taker, coming)| (taker, Message::Coming { coming })),
        );
    }
}

/// Whether `table` names pod `id` to take copies of `shard` from `from` under shard term
/// `term`: `from` its owner under that term, and `id` a replica of it or its taker.
fn named_for(table: &Table, id: NodeId, shard: ShardId, from: NodeId, term: u64) -> bool {
    table
        .shards
        .get(usize::from(shard))
        .is_some_and(|entry| entry.owner == Some(from) && entry.term == term)
        && copies_to(table, shard).contains(&id)
}

/// Pushes `message`, a [`Message::Replicate`] or [`Message::Handoff`] with all its keys, to
/// `to` in parts of at most `most` bytes each by the store's count, at least one key a part;
/// any other message as it is.
fn send_in_parts<V: Held>(out: &mut Outbox<V>, to: NodeId, message: Message<V>, most: u64) {
    match message {
        Message::Replicate {
            shard,
            term,
            assignment,
            after,
            version,
            under,
            entries,
            dropped,
            ..
        } => {
            let parts = cut(entries, dropped, most);
            let count = parts.len();
            for (index, (entries, dropped)) in parts.into_iter().enumerate() {
                out.push((
                    to,
                    Message::Replicate {
                        shard,
                        term,
                        assignment,
                        after,
                        version,
                        under,
                        entries,
                        dropped,
                        part: part_number(index),
                        more: index + 1 < count,
                    },
                ));
            }
        }
        Message::Handoff {
            shard,
            term,
            entries,
            dropped,
            mut behind,
            ..
        } => {
            let parts = cut(entries, dropped, most);
            let count = parts.len();
            for (index, (entries, dropped)) in parts.into_iter().enumerate() {
                let behind = if index + 1 < count {
                    Vec::new()
                } else {
                    std::mem::take(&mut behind)
                };
                out.push((
                    to,
                    Message::Handoff {
                        behind,
                        shard,
                        term,
                        entries,
                        dropped,
                        part: part_number(index),
                        more: index + 1 < count,
                    },
                ));
            }
        }
        other => out.push((to, other)),
    }
}

/// A part cut from a copy: its keys with their values, those it drops, and the last key it
/// covers, if any.
type Cut<V> = (Vec<(Key, Kept<V>)>, Vec<Key>, Option<Key>);

/// The keys of a part of a copy, after `after` and to `to` if given, of `keys` or of all
/// `held`, each with its value, or dropped if no longer held — up to `most` bytes by the
/// store's count, at least one key, if given — and the last key it covers.
fn cut_range<V: Held>(
    held: Option<&BTreeMap<Key, Kept<V>>>,
    keys: Option<&BTreeSet<Key>>,
    after: Option<Key>,
    to: Option<Key>,
    most: Option<u64>,
) -> Cut<V> {
    let range = (
        after.map_or(Bound::Unbounded, Bound::Excluded),
        to.map_or(Bound::Unbounded, Bound::Included),
    );
    let named: Box<dyn Iterator<Item = Key> + '_> = match (keys, held) {
        (Some(keys), _) => Box::new(keys.range(range).copied()),
        (None, Some(held)) => Box::new(held.range(range).map(|(key, _)| *key)),
        (None, None) => Box::new(std::iter::empty()),
    };
    let mut entries = Vec::new();
    let mut dropped = Vec::new();
    let mut bytes: u64 = 0;
    let mut last = None;
    for key in named {
        let kept = held.and_then(|held| held.get(&key));
        let size = kept.map_or(KEY_BYTES, Kept::bytes);
        if most.is_some_and(|most| last.is_some() && bytes.saturating_add(size) > most) {
            break;
        }
        bytes = bytes.saturating_add(size);
        last = Some(key);
        match kept {
            Some(kept) => entries.push((key, kept.clone())),
            None => dropped.push(key),
        }
    }
    (entries, dropped, last)
}

/// A nanosecond's worth of a second, for rates.
const SECOND_NANOS: u64 = 1_000_000_000;

/// Pushes `until` on by the time `bytes` take at `rate` bytes a second shared `share` ways:
/// from where it was, so that a part sent late, as the pace is looked at once a cycle or as
/// answers come, does not slow the rest, but from no further back than `slack` before `now`,
/// so that a pace idle a while does not let a burst go.
fn paced(until: &mut Time, now: Time, bytes: u64, (rate, share): (u64, u64), slack: Time) {
    let took =
        u128::from(bytes) * u128::from(share) * u128::from(SECOND_NANOS) / u128::from(rate.max(1));
    let took = Time::try_from(took).unwrap_or(Time::MAX);
    *until = (*until).max(now.saturating_sub(slack)).saturating_add(took);
}

/// What a part carrying `entries` and `dropped` takes by the store's count, a key dropped
/// counting as the bytes of its number.
fn part_bytes<V: Held>(entries: &[(Key, Kept<V>)], dropped: &[Key]) -> u64 {
    entries
        .iter()
        .map(|(_, kept)| kept.bytes())
        .sum::<u64>()
        .saturating_add(KEY_BYTES * dropped.len() as u64)
}

/// Whether a copy of `keys`, or of all `held`, has a key past `key`.
fn key_after<V>(
    held: Option<&BTreeMap<Key, Kept<V>>>,
    keys: Option<&BTreeSet<Key>>,
    key: Key,
) -> bool {
    let past = (Bound::Excluded(key), Bound::Unbounded);
    match (keys, held) {
        (Some(keys), _) => keys.range(past).next().is_some(),
        (None, Some(held)) => held.range(past).next().is_some(),
        (None, None) => false,
    }
}

/// A part's number from its place: past `u32::MAX` parts, which a shard's keys never come
/// near, the number stays there, and the receiver, seeing a part out of turn, answers nothing
/// rather than hold a copy it may lack part of.
fn part_number(index: usize) -> u32 {
    u32::try_from(index).unwrap_or(u32::MAX)
}

/// A copy's parts, each its keys with their values and the keys it drops.
type Parts<V> = Vec<(Vec<(Key, Kept<V>)>, Vec<Key>)>;

/// The parts of a copy: its `entries` in order, then the keys `dropped`, each part at most
/// `most` bytes by the store's count — a key dropped counting as the bytes of its number —
/// or one key if that one alone passes it; one part, empty, for none, as an empty copy still
/// says how far the replica holds the shard.
fn cut<V: Held>(entries: Vec<(Key, Kept<V>)>, dropped: Vec<Key>, most: u64) -> Parts<V> {
    let mut parts = vec![(Vec::new(), Vec::new())];
    let mut bytes: u64 = 0;
    let mut room = |size: u64, parts: &mut Parts<V>| {
        if bytes > 0 && bytes.saturating_add(size) > most {
            parts.push((Vec::new(), Vec::new()));
            bytes = 0;
        }
        bytes = bytes.saturating_add(size);
    };
    for (key, kept) in entries {
        room(kept.bytes(), &mut parts);
        if let Some((entries, _)) = parts.last_mut() {
            entries.push((key, kept));
        }
    }
    for key in dropped {
        room(KEY_BYTES, &mut parts);
        if let Some((_, dropped)) = parts.last_mut() {
            dropped.push(key);
        }
    }
    parts
}

/// Moves the leader asks for at once: sixteen took a rollout of three pods over 1 024
/// shards 1.95 s where four took 2.5 s, refusing nothing either way, and published half as
/// much, each table carrying four times the moves.
const MOVES_AT_ONCE: usize = 16;

/// Whom an owner copies `shard` to: its replicas, and a member taking it, catching up.
fn copies_to(table: &Table, shard: ShardId) -> Vec<NodeId> {
    let mut to: Vec<NodeId> = table
        .shards
        .get(usize::from(shard))
        .map(|entry| entry.replicas.clone())
        .unwrap_or_default();
    if let Some(taker) = table.move_of(shard)
        && !to.contains(&taker)
    {
        to.push(taker);
    }
    to
}

/// How many silences a peer no table names goes unheard before it is forgotten.
const FORGET_AFTER: Time = 2;

/// A copy a replica has not yet said it holds: when it went, and its keys.
#[derive(Clone, Debug)]
struct Unanswered {
    at: Time,
    keys: BTreeSet<Key>,
}

/// The copies one replica of a shard has not yet said it holds, by number, and how many keys
/// they have between them, each counted once: what a repair sends again. Past the bound, every
/// copy joins the oldest, so that it holds nearly all those keys and the newer copies a cycle's
/// changes each; a tally of the newer copies' keys keeps the count as copies come and go, so
/// that a cycle costs what it changed and an answer what it lets go, never every key the
/// replica has yet to say it holds (#630: counted again every cycle, and the oldest copied,
/// they kept a pod's thread busy for as long as a replica stayed behind, and so kept it
/// behind).
#[derive(Clone, Debug, Default)]
struct Unacked {
    copies: BTreeMap<u64, Unanswered>,
    /// For each key of a copy other than the oldest, how many of those copies have it.
    newer: BTreeMap<Key, u32>,
    /// The keys of every copy, each once: the oldest's, and those only newer copies have.
    keys: usize,
}

impl Unacked {
    /// Copies kept.
    fn len(&self) -> usize {
        self.copies.len()
    }

    /// Keys of every copy, each once.
    fn keys(&self) -> usize {
        self.keys
    }

    /// Every copy's keys, a key once a copy that has it.
    fn all(&self) -> impl Iterator<Item = &Key> {
        self.copies.values().flat_map(|copy| &copy.keys)
    }

    /// The latest copy's number.
    fn last(&self) -> Option<u64> {
        self.copies.last_key_value().map(|(number, _)| *number)
    }

    /// Keys of the latest copy.
    fn last_keys(&self) -> usize {
        self.copies
            .last_key_value()
            .map_or(0, |(_, copy)| copy.keys.len())
    }

    /// When the oldest copy went.
    fn oldest(&self) -> Option<Time> {
        self.copies.first_key_value().map(|(_, copy)| copy.at)
    }

    /// When copy `number` went, kept apart still.
    fn went_at(&self, number: u64) -> Option<Time> {
        self.copies.get(&number).map(|copy| copy.at)
    }

    /// A key of a newer copy more: counted if no other copy has it.
    fn count_newer(&mut self, key: Key) {
        let newer = self.newer.entry(key).or_insert(0);
        *newer += 1;
        let oldest = self.copies.first_key_value().map(|(_, copy)| &copy.keys);
        if *newer == 1 && !oldest.is_some_and(|oldest| oldest.contains(&key)) {
            self.keys += 1;
        }
    }

    /// A key of a newer copy less, the copy joining the oldest or becoming it.
    fn uncount_newer(&mut self, key: &Key) {
        if let Some(newer) = self.newer.get_mut(key) {
            *newer -= 1;
            if *newer == 0 {
                self.newer.remove(key);
            }
        }
    }

    /// Copy `number`, past every one kept, gone at `at` with `keys`.
    fn add(&mut self, number: u64, at: Time, keys: &BTreeSet<Key>) {
        if self.copies.is_empty() {
            self.keys = keys.len();
        } else {
            for key in keys {
                self.count_newer(*key);
            }
        }
        self.copies.insert(
            number,
            Unanswered {
                at,
                keys: keys.clone(),
            },
        );
    }

    /// The latest copy numbered `number` instead, past it, with `keys` besides, keeping when
    /// it went: behind a whole copy going, what changes is one record under the latest number.
    fn extend_last(&mut self, number: u64, keys: &BTreeSet<Key>) {
        let Some((_, mut last)) = self.copies.pop_last() else {
            return;
        };
        if self.copies.is_empty() {
            last.keys.extend(keys.iter().copied());
            self.keys = last.keys.len();
        } else {
            for key in keys {
                if last.keys.insert(*key) {
                    self.count_newer(*key);
                }
            }
        }
        self.copies.insert(number, last);
    }

    /// The two oldest kept as one, under the later number, from when the older went: an answer
    /// covering that number covers both. The fewer keys join the more where they are.
    fn join_oldest(&mut self) {
        if self.copies.len() < 2 {
            return;
        }
        let (Some((_, older)), Some((number, newer))) =
            (self.copies.pop_first(), self.copies.pop_first())
        else {
            return;
        };
        for key in &newer.keys {
            self.uncount_newer(key);
        }
        let (mut more, fewer) = if older.keys.len() >= newer.keys.len() {
            (older.keys, newer.keys)
        } else {
            (newer.keys, older.keys)
        };
        more.extend(fewer);
        self.copies.insert(
            number,
            Unanswered {
                at: older.at,
                keys: more,
            },
        );
    }

    /// Every copy numbered up to `version` held, and let go, oldest first: its keys no newer
    /// copy has leave the count, and the next copy becomes the oldest.
    fn held(&mut self, version: u64) {
        while let Some(entry) = self.copies.first_entry() {
            if *entry.key() > version {
                return;
            }
            let oldest = entry.remove();
            let gone = oldest
                .keys
                .iter()
                .filter(|key| !self.newer.contains_key(*key))
                .count();
            self.keys -= gone;
            if let Some((_, next)) = self.copies.first_key_value() {
                for key in &next.keys {
                    if let Some(newer) = self.newer.get_mut(key) {
                        *newer -= 1;
                        if *newer == 0 {
                            self.newer.remove(key);
                        }
                    }
                }
            }
        }
    }
}

/// How many copy cycles an owner whose taker has caught up waits for the table to move the
/// shard before it tells the leader again: 50 ms at the defaults.
const HANDOFF_AGAIN: Time = 5;

/// How many copy cycles a taker named the owner waits for the old owner's last changes before
/// it serves the shard without them, the old owner gone since, they are not coming: 50 ms at
/// the defaults.
const HANDOFF_WAIT: Time = 5;

/// The most cycles' copies a taker may have yet to answer for its owner to hand it the shard,
/// beyond those on their way within its round trip: what it lacks then goes with the handoff.
const CAUGHT_UP: usize = 4;

/// How many copy cycles an owner waits for a replica to say it has caught up before it sends it
/// all the shard holds: 50 ms at the defaults.
const REPAIR_AFTER: Time = 5;

/// How many heartbeats an owner that took a shard waits for a replica's word of what it holds,
/// said every heartbeat, before it copies the shard to it whole (#616).
const WORD_WAIT: Time = 3;

/// How many copy cycles an owner waits for a part's answer before it sends the parts of the copy
/// unanswered again: 250 ms at the defaults. A part of 1 MiB takes 84 ms to send at 100 Mbit/s,
/// two 168 ms, so that it sends nothing for nothing above about 67 Mbit/s, and a part lost costs
/// a quarter of a second.
const PART_AGAIN: Time = 25;

/// The most unanswered copies an owner keeps a record of for one replica: past it, the two
/// oldest are kept as one, so that a repair sends a few keys more, and the record stays
/// within the shard's keys however long a replica goes unanswering. Behind a whole copy going,
/// a replica's changes are one record already, so it never comes to this.
const UNACKED_MOST: usize = 64;

/// How often a pod lets go of what it keeps of copies that will not finish.
const SWEEP: Time = 1_000_000_000;

/// The most keys a pod forgets in a cycle, and evicts besides those made since its last:
/// bounding what a cycle does whatever it holds, about a millisecond's work at ten million
/// keys, where forgetting one took about 0.9 µs on the Linux benchmark laptop.
const PER_CYCLE: usize = 1_024;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kept::Counts;

    /// An owner move of `shard` to `to`, planned from table `from`.
    fn handing(shard: ShardId, to: NodeId, from: Stamp) -> table::Move {
        table::Move {
            shard,
            to,
            replacing: None,
            from,
        }
    }
    use crate::keys::bytes_of;

    type Node = super::Node<Counts>;
    type Outbox = super::Outbox<Counts>;

    /// A key's count, as the store's tests keep it.
    trait CountOf {
        fn count(&self, key: Key) -> Option<u64>;
    }

    impl CountOf for Node {
        fn count(&self, key: Key) -> Option<u64> {
            self.value(key).map(|value| value.total())
        }
    }

    impl Node {
        /// As [`receive`](super::Node::receive), each build it hands out built at once, as by a
        /// pod whose builder never lags: what a copy built apart leaves it holding is what one
        /// taken in place would (#701).
        fn receive_built(&mut self, from: NodeId, message: Message<Counts>, now: Time) -> Outbox {
            let mut out = self.receive(from, message, now);
            out.extend(self.build_all(now));
            out
        }

        /// Builds what it has handed out, at `now`: what it gives back.
        fn build_all(&mut self, now: Time) -> Outbox {
            let mut out = Outbox::new();
            for work in self.take_builds() {
                if let Some(built) = self.builder.run(work) {
                    out.extend(self.built(built, now));
                }
            }
            out
        }
    }
    use crate::ms;

    /// What a key of one part takes by the store's count: its share of the maps and its
    /// value's one part on the heap.
    fn one_key() -> u64 {
        bytes_of(&Kept::new(Counts::of(1)))
    }

    /// Where pod `id` is reached, in these tests.
    fn address(id: NodeId) -> String {
        format!("pod-{id}:7000")
    }

    /// `members`, each with its address.
    fn named(members: &[NodeId]) -> BTreeMap<NodeId, String> {
        members
            .iter()
            .map(|member| (*member, address(*member)))
            .collect()
    }

    /// Four shards, and copies unpaced, so that a test's copies go as fast as their answers
    /// let them however little time passes; the pace's own tests set one.
    fn config() -> Config {
        let mut config = Config::defaults();
        config.shards = 4;
        config.pace_bytes = u64::MAX;
        config
    }

    /// Pod 2 holding the first table of pods 1, 2 and 3.
    fn member() -> Node {
        member_under(config())
    }

    fn member_under(config: Config) -> Node {
        let mut node = Node::new(2, address(2), config, [1, 3]);
        let members = named(&[1, 2, 3]);
        let table = table::first(&members, 4, 2, 1);
        let _ = node.receive_built(1, Message::TableReply { table }, ms(1));
        node
    }

    fn key_in(shard: ShardId) -> Key {
        (0..).find(|key| shard_of(*key, 4) == shard).unwrap_or(0)
    }

    /// What `owner`, having sent `sent`, sends by `now` once each pod it copies a shard whole
    /// to says it has room for it: the word of the whole copies coming that it would say at
    /// its next cycle said now, and each answered as a pod with room answers it (#727). `sent`
    /// but for those words, and the parts each answer lets go. For tests of what follows the
    /// agreement; the word and the agreement have tests of their own.
    fn agreed(owner: &mut Node, mut sent: Outbox, now: Time) -> Outbox {
        owner.say_coming(false, &mut sent);
        let mut out = Outbox::new();
        for (to, message) in sent {
            if let Message::Coming { coming } = message {
                let reserved = coming
                    .into_iter()
                    .map(|(shard, term, assignment, _)| (shard, term, assignment))
                    .collect();
                out.extend(owner.receive_built(to, Message::Reserved { reserved }, now));
            } else {
                out.push((to, message));
            }
        }
        out
    }

    /// What `owner` sends at its tick at `now`, each whole copy it says is coming agreed to
    /// as [`agreed`] agrees to it.
    fn tick_agreed(owner: &mut Node, now: Time) -> Outbox {
        let out = owner.tick(now);
        agreed(owner, out, now)
    }

    /// A replica says what it lacks in one word a heartbeat to each owner, naming every shard
    /// it lacks from that owner, not one word a shard (#727: a pod taking ~170 shards whole
    /// sent ~1,700 a second).
    #[test]
    fn a_replica_says_what_it_lacks_in_one_word_to_each_owner() {
        let mut config = config();
        config.shards = 16;
        let mut node = Node::new(2, address(2), config, [1, 3]);
        let table = table::first(&named(&[1, 2, 3]), 16, 2, 1);
        let mut expected: BTreeMap<NodeId, Vec<ShardId>> = BTreeMap::new();
        for (index, entry) in table.shards.iter().enumerate() {
            if let (Some(owner), Ok(shard)) = (entry.owner, ShardId::try_from(index))
                && entry.replicas.contains(&2)
            {
                expected.entry(owner).or_default().push(shard);
            }
        }
        assert!(
            expected.values().all(|shards| shards.len() > 1),
            "{expected:?}"
        );
        let _ = node.receive_built(1, Message::TableReply { table }, ms(1));
        for at in [ms(2), ms(2) + config.heartbeat] {
            let mut said: BTreeMap<NodeId, Vec<Vec<ShardId>>> = BTreeMap::new();
            for (to, message) in node.tick(at) {
                if let Message::Lacking { lacked } = message {
                    let shards = lacked.iter().map(|(shard, _, _)| *shard).collect();
                    said.entry(to).or_default().push(shards);
                }
            }
            let once: BTreeMap<NodeId, Vec<Vec<ShardId>>> = expected
                .iter()
                .map(|(owner, shards)| (*owner, vec![shards.clone()]))
                .collect();
            assert_eq!(said, once, "at {at}");
        }
    }

    /// The first table carries the addresses the control plane named the pods with, and a pod
    /// asking to join gives its own, which the leader's next table carries to every member.
    #[test]
    fn the_table_carries_the_addresses_pods_were_named_with_or_gave() {
        let mut nodes: BTreeMap<NodeId, Node> = [1, 2, 3]
            .into_iter()
            .map(|id| (id, Node::new(id, address(id), config(), [1, 2, 3])))
            .collect();
        let form = Message::Form {
            generation: 1,
            voters: named(&[1, 2, 3]),
            latest: (0, 0),
        };
        // Every message is delivered a millisecond after it is sent; the control plane, 99,
        // repeats its naming every heartbeat.
        let mut sent: Vec<(NodeId, NodeId, Message<Counts>)> = Vec::new();
        for at in 1..3_000 {
            let now = ms(at);
            if at % 100 == 1 {
                sent.extend([1, 2, 3].map(|pod| (99, pod, form.clone())));
            }
            if at == 1_000 {
                assert!(
                    nodes
                        .values()
                        .all(|node| node.committed().map(|table| &table.members)
                            == Some(&named(&[1, 2, 3]))),
                    "formed with the addresses named"
                );
                nodes.insert(4, Node::new(4, address(4), config(), [1, 2, 3]));
            }
            for (from, to, message) in std::mem::take(&mut sent) {
                if let Some(node) = nodes.get_mut(&to) {
                    let out = node.receive_built(from, message, now);
                    sent.extend(out.into_iter().map(|(next, message)| (to, next, message)));
                }
            }
            for (id, node) in &mut nodes {
                let out = node.tick(now);
                sent.extend(out.into_iter().map(|(to, message)| (*id, to, message)));
            }
        }
        for node in nodes.values() {
            assert_eq!(
                node.committed().map(|table| &table.members),
                Some(&named(&[1, 2, 3, 4]))
            );
        }
    }

    /// Told to stop, a pod whose table has every member draining, itself among them, has no
    /// one to hand its shards to: it is drained, owning some still. One member not draining
    /// can take them, and it waits for that; so it does while its own draining is uncommitted.
    #[test]
    fn a_pod_no_member_is_left_to_take_from_is_drained() {
        for (members, draining, drained) in [
            (vec![2], vec![2], true),
            (vec![1, 2, 3], vec![1, 2, 3], true),
            (vec![2], vec![], false),
            (vec![1, 2, 3], vec![2, 3], false),
            (vec![1, 2, 3], vec![1, 3], false),
        ] {
            let mut node = Node::new(2, address(2), config(), [1, 3]);
            let mut table = table::first(&named(&members), 4, 2, 1);
            table.draining.clone_from(&draining);
            let _ = node.receive_built(1, Message::TableReply { table }, ms(1));
            node.drain();
            assert!(
                node.committed()
                    .is_some_and(|table| table.owned_by(2).next().is_some()),
                "{members:?} {draining:?}: owns nothing"
            );
            assert_eq!(node.drained(), drained, "{members:?} {draining:?}");
        }
    }

    /// A copy under a shard term older than the one the pod knows is refused: it is from an
    /// owner the shard has moved on from.
    #[test]
    fn a_copy_from_an_owner_moved_on_from_is_refused() {
        let mut node = member();
        let key = key_in(0);
        let copy = |term| Message::Replicate {
            shard: 0,
            term,
            assignment: 1,
            after: None,
            version: 1,
            under: (0, 0),
            entries: vec![(key, Kept::new(Counts::of(5)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        let _ = node.receive_built(1, copy(0), ms(2));
        assert_eq!(node.count(key), None, "term 0, below the shard's 1");
        let _ = node.receive_built(1, copy(1), ms(3));
        assert_eq!(node.count(key), Some(5));
    }

    /// An owner's eviction of a key of its own reaches its replicas: its next copy of the
    /// shard to each carries the key as a deletion, so that no replica keeps it.
    #[test]
    fn an_owners_eviction_goes_to_its_replicas_as_a_deletion() {
        // Three keys against a cap of two and a half, as in the test below: one evicted
        // brings them to two, under the cap.
        let mut capped = config();
        capped.max_key_bytes = Some(one_key() * 5 / 2);
        let mut node = Node::new(1, address(1), capped, [2, 3]);
        let members = named(&[1, 2, 3]);
        let table = table::first(&members, 4, 2, 1);
        let sent = node.receive_built(2, Message::TableReply { table }, ms(1));
        let sent = agreed(&mut node, sent, ms(1));
        // Each replica holding its whole copy, so that what changes goes to it.
        for (replica, copy) in sent {
            if let Message::Replicate {
                shard,
                term,
                assignment,
                version,
                ..
            } = copy
            {
                let held = Message::Replicated {
                    shard,
                    term,
                    assignment,
                    version,
                    senders: 0,
                };
                let _ = node.receive_built(replica, held, ms(1));
            }
        }
        let keys: Vec<Key> = (0..).filter(|key| shard_of(*key, 4) == 0).take(3).collect();
        for key in &keys {
            node.load(*key, Counts::of(1));
        }
        let out: Outbox = (2..=40).flat_map(|at| node.tick(ms(at))).collect();
        assert_eq!(node.evicted(), 1);
        let gone: Vec<Key> = keys
            .iter()
            .copied()
            .filter(|key| !node.keys_of(0).contains(key))
            .collect();
        for replica in [2, 3] {
            let told = out.iter().any(|(to, message)| {
                *to == replica
                    && matches!(message, Message::Replicate { shard: 0, dropped, .. } if *dropped == gone)
            });
            assert!(told, "replica {replica} not told of {gone:?}");
        }
    }

    /// A value that notes each copy merged into it: the order a pod takes a copy's keys in.
    #[derive(Clone, Debug, Default, PartialEq)]
    struct Noted(Key);

    thread_local! {
        static MERGED: std::cell::RefCell<Vec<Key>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    impl Held for Noted {
        fn merge(&mut self, other: &Self) -> bool {
            MERGED.with_borrow_mut(|merged| merged.push(other.0));
            *self = other.clone();
            true
        }

        fn bytes(&self) -> u64 {
            KEY_BYTES
        }

        fn heap_bytes(&self) -> u64 {
            0
        }
    }

    /// A pod takes a copy's part by its keys' lower halves, not in the key order it was cut
    /// in: taken in key order, the keys would fill their shard's B-tree as rising keys do, its
    /// nodes six of eleven full, a sixth over what a key's share is counted at (#658).
    #[test]
    fn a_pod_takes_a_copys_keys_by_their_lower_halves() {
        let mut node = super::Node::<Noted>::new(2, address(2), config(), [1, 3]);
        let keys: Vec<Key> = (1..=4_u128).map(|n| (n << 64) | (5 - n)).collect();
        let entries = keys
            .iter()
            .map(|key| (*key, Kept::new(Noted(*key))))
            .collect();
        MERGED.with_borrow_mut(Vec::clear);
        assert!(node.on_copy(0, 0, entries, &[], false));
        let merged = MERGED.with_borrow_mut(std::mem::take);
        assert_eq!(merged, keys.into_iter().rev().collect::<Vec<_>>());
    }

    /// Past its cap, at its sweep, a pod evicts the keys it may forget soonest first, copies
    /// among them, back to just under the cap.
    #[test]
    fn past_its_cap_a_pod_evicts_the_keys_it_may_forget_soonest() {
        let mut capped = config();
        capped.max_key_bytes = Some(one_key() * 5 / 2);
        let mut node = Node::new(2, address(2), capped, [1, 3]);
        let members = named(&[1, 2, 3]);
        let table = table::first(&members, 4, 2, 1);
        let _ = node.receive_built(1, Message::TableReply { table }, ms(1));
        let keys: Vec<Key> = (0..).filter(|key| shard_of(*key, 4) == 0).take(3).collect();
        let kept = |forget_at| Kept {
            value: Counts::of(1),
            forget_at,
        };
        let copy = Message::Replicate {
            shard: 0,
            term: 1,
            assignment: 1,
            after: None,
            version: 1,
            under: (0, 0),
            entries: vec![
                (keys[0], kept(ms(30_000))),
                (keys[1], kept(ms(10_000))),
                (keys[2], kept(ms(20_000))),
            ],
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        let _ = node.receive_built(1, copy, ms(2));
        // Three keys, their own bytes and their places in the schedule, against a cap of two
        // and a half: one evicted brings them to two, under the cap.
        let _ = node.tick(ms(3));
        assert_eq!(node.keys_of(0), [keys[0], keys[2]].into_iter().collect());
        assert_eq!(node.evicted(), 1);
    }

    /// A whole copy from the owner the table names replaces what a replica holds of the
    /// shard, a key the owner has since evicted among it; one from another pod, which may be
    /// older, only adds.
    #[test]
    fn a_whole_copy_from_the_owner_replaces_what_a_replica_holds() {
        let mut node = member();
        let key = key_in(0);
        let other = (key + 1..).find(|key| shard_of(*key, 4) == 0).unwrap_or(0);
        let whole = |assignment| Message::Replicate {
            shard: 0,
            term: 1,
            assignment,
            after: None,
            version: 1,
            under: (0, 0),
            entries: vec![(key, Kept::new(Counts::of(5)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        node.load(other, Counts::of(7));
        let _ = node.receive_built(3, whole(1), ms(2));
        assert_eq!((node.count(key), node.count(other)), (Some(5), Some(7)));
        let _ = node.receive_built(1, whole(2), ms(3));
        assert_eq!((node.count(key), node.count(other)), (Some(5), None));
        assert_agrees(&node);
    }

    /// Past its cap, the key it may forget soonest goes first whatever shard it is in, not the
    /// soonest of the first shard.
    #[test]
    fn past_its_cap_the_soonest_goes_first_across_shards() {
        let mut capped = config();
        // Three keys against a cap of two and a half: one evicted brings them to two, under
        // the cap.
        capped.max_key_bytes = Some(one_key() * 5 / 2);
        let mut node = member_under(capped);
        let first: Vec<Key> = (0..).filter(|key| shard_of(*key, 4) == 0).take(2).collect();
        let soonest = key_in(1);
        let kept = |forget_at| Kept {
            value: Counts::of(1),
            forget_at,
        };
        let copy = |shard, entries| Message::Replicate {
            shard,
            term: 1,
            assignment: 1,
            after: None,
            version: 1,
            under: (0, 0),
            entries,
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        let firsts = vec![(first[0], kept(ms(20_000))), (first[1], kept(ms(30_000)))];
        let _ = node.receive_built(1, copy(0, firsts), ms(2));
        let _ = node.receive_built(1, copy(1, vec![(soonest, kept(ms(10_000)))]), ms(2));
        assert_eq!(node.key_count(), 3, "every key held before the sweep");
        let _ = node.tick(ms(3));
        assert_eq!(node.count(soonest), None, "the soonest, in shard 1, kept");
        assert_eq!(node.key_count(), 2);
        assert_eq!(node.evicted(), 1);
    }

    /// Past its cap, a key never to be forgotten goes after every key that may be: last of
    /// all, at the end of the schedule.
    #[test]
    fn past_its_cap_a_key_never_forgotten_goes_last() {
        let mut capped = config();
        // Three keys against a cap of one and a half: two evicted bring them to one, under
        // the cap.
        capped.max_key_bytes = Some(one_key() * 3 / 2);
        let mut node = member_under(capped);
        let keys: Vec<Key> = (0..).filter(|key| shard_of(*key, 4) == 0).take(3).collect();
        let kept = |forget_at| Kept {
            value: Counts::of(1),
            forget_at,
        };
        let copy = Message::Replicate {
            shard: 0,
            term: 1,
            assignment: 1,
            after: None,
            version: 1,
            under: (0, 0),
            entries: vec![
                (keys[0], kept(Time::MAX)),
                (keys[1], kept(ms(20_000))),
                (keys[2], kept(ms(10_000))),
            ],
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        let _ = node.receive_built(1, copy, ms(2));
        let _ = node.tick(ms(3));
        assert_eq!(node.keys_of(0), [keys[0]].into_iter().collect());
        assert_eq!(node.evicted(), 2);
        assert_agrees(&node);
    }

    /// A key whose time to be forgotten comes forward, by a whole copy from its owner, is
    /// forgotten by its new time: its place in the schedule moves with it.
    #[test]
    fn a_key_whose_time_comes_forward_is_forgotten_by_its_new_time() {
        let mut node = member();
        let key = key_in(0);
        node.load(key, Counts::of(7));
        let whole = Message::Replicate {
            shard: 0,
            term: 1,
            assignment: 2,
            after: None,
            version: 1,
            under: (0, 0),
            entries: vec![(
                key,
                Kept {
                    value: Counts::of(5),
                    forget_at: ms(1_000),
                },
            )],
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        let _ = node.receive_built(1, whole, ms(3));
        assert_eq!(node.count(key), Some(5), "replaced by the owner's");
        let _ = node.tick(ms(2_000));
        assert_eq!(node.count(key), None, "kept past its new time");
        assert_eq!(node.forgotten(), 1);
        assert_eq!(node.key_bytes(), 0);
    }

    /// Holds `count` keys of the shards below `shards`, each of one count's bytes, [`one_key`]
    /// with its place in the schedule, from `forget_at(key)`, as if it had always held them.
    fn holding(node: &mut Node, shards: ShardId, count: usize, forget_at: impl Fn(Key) -> Time) {
        for key in (0..).filter(|key| shard_of(*key, 4) < shards).take(count) {
            let kept = Kept {
                value: Counts::of(1),
                forget_at: forget_at(key),
            };
            let _ = node.data.insert(shard_of(key, 4), key, kept);
        }
    }

    /// Keys falling due together are forgotten at most [`PER_CYCLE`] a cycle, the rest at the
    /// cycles after: however many come due at once, a cycle stays short.
    #[test]
    fn keys_due_together_are_forgotten_a_bounded_number_a_cycle() {
        let mut node = member();
        let due = 2 * PER_CYCLE + 10;
        holding(&mut node, 2, due, |_| ms(1_000));
        let forgotten: Vec<u64> = [2_000, 2_010, 2_020, 2_030]
            .into_iter()
            .map(|at| {
                let _ = node.tick(ms(at));
                node.forgotten()
            })
            .collect();
        let most = PER_CYCLE as u64;
        assert_eq!(forgotten, [most, 2 * most, due as u64, due as u64]);
        assert_eq!(node.key_count(), 0);
        assert_agrees(&node);
    }

    /// Far past its cap, a pod evicts at most [`PER_CYCLE`] a cycle, and carries on at the
    /// cycles after back to just under the cap, no further (#616).
    #[test]
    fn far_past_its_cap_a_pod_evicts_a_bounded_number_a_cycle_back_to_just_under_it() {
        let mut capped = config();
        // 13,000 keys against a cap of 11,875: 1,125 over, the first cycle's 1,024 leaving 101
        // for the next, then none.
        capped.max_key_bytes = Some(11_875 * one_key());
        let mut node = member_under(capped);
        holding(&mut node, 4, 13_000, |key| {
            ms(60_000 + key as u64 % 1_000 * 1_000)
        });
        let evicted: Vec<u64> = [2, 12, 22]
            .into_iter()
            .map(|at| {
                let _ = node.tick(ms(at));
                node.evicted()
            })
            .collect();
        assert_eq!(evicted, [1_024, 1_125, 1_125]);
        assert!(
            node.key_bytes() <= 11_875 * one_key(),
            "{}",
            node.key_bytes()
        );
        assert!(
            node.key_bytes() > 11_874 * one_key(),
            "further than just under the cap: {}",
            node.key_bytes()
        );
        assert_agrees(&node);
    }

    /// What a pod holds, forgets and evicts is counted by the kind of each key's value, beside
    /// the totals: two kinds held, evicted past the cap and forgotten, each kind's counts
    /// summing to the totals, and its keys and bytes what a walk of them gives.
    #[test]
    fn what_a_pod_holds_forgets_and_evicts_is_counted_by_kind() {
        let mut capped = config();
        capped.max_key_bytes = Some(760_000);
        let mut node = member_under(capped);
        // Odd keys of the second kind, as a value counting in part 3 is.
        for key in (0..).filter(|key| shard_of(*key, 4) < 4).take(12_000) {
            let mut value = Counts::of(1);
            if key % 2 == 1 {
                value.add(3);
            }
            let kept = Kept {
                value,
                forget_at: ms(60_000 + key as u64 % 1_000 * 1_000),
            };
            let _ = node.data.insert(shard_of(key, 4), key, kept);
        }
        let sums = |node: &Node| {
            let kinds = node.keys_by_kind();
            (
                kinds.iter().map(|(count, _)| count).sum::<usize>(),
                kinds.iter().map(|(_, bytes)| bytes).sum::<u64>(),
            )
        };
        assert_eq!(node.keys_by_kind()[1].0, 6_000);
        assert_eq!(sums(&node), (node.key_count(), node.key_bytes()));
        for at in [2, 12, 22] {
            let _ = node.tick(ms(at));
        }
        let evicted = node.evicted_by_kind();
        assert!(evicted.iter().all(|kind| *kind > 0), "{evicted:?}");
        assert_eq!(evicted.iter().sum::<u64>(), node.evicted());
        assert_eq!(sums(&node), (node.key_count(), node.key_bytes()));
        // Eviction took those due soonest: some of each kind are due by 600 s.
        for at in [600_000, 600_010] {
            let _ = node.tick(ms(at));
        }
        let forgotten = node.forgotten_by_kind();
        assert!(forgotten.iter().all(|kind| *kind > 0), "{forgotten:?}");
        assert_eq!(forgotten.iter().sum::<u64>(), node.forgotten());
        assert_eq!(sums(&node), (node.key_count(), node.key_bytes()));
        assert_agrees(&node);
    }

    /// Past its cap, every key made since its last cycle, by a copy here, is evicted for at its
    /// next besides [`PER_CYCLE`], so that eviction keeps up with keys made at any rate.
    #[test]
    fn past_its_cap_keys_made_add_as_many_to_what_a_cycle_evicts() {
        let mut capped = config();
        // 20,000 keys against a cap of 10,000: 10,000 to evict, back to just under it, more
        // than two cycles' worth.
        capped.max_key_bytes = Some(10_000 * one_key());
        let mut node = member_under(capped);
        let mut ahead = Vec::new();
        for key in (0..).filter(|key| shard_of(*key, 4) != 0).take(20_000) {
            ahead.push(key);
        }
        for key in &ahead {
            let kept = Kept {
                value: Counts::of(1),
                forget_at: ms(60_000),
            };
            let _ = node.data.insert(shard_of(*key, 4), *key, kept);
        }
        let _ = node.tick(ms(2));
        assert_eq!(node.evicted(), PER_CYCLE as u64);
        let made: Vec<(Key, Kept<Counts>)> = (0..)
            .filter(|key| shard_of(*key, 4) == 0)
            .take(1_000)
            .map(|key| (key, Kept::new(Counts::of(1))))
            .collect();
        let copy = Message::Replicate {
            shard: 0,
            term: 1,
            assignment: 1,
            after: None,
            version: 1,
            under: (0, 0),
            entries: made,
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        let _ = node.receive_built(3, copy, ms(5));
        assert_eq!(
            node.key_count(),
            20_000 - PER_CYCLE + 1_000,
            "the copy's keys made"
        );
        let _ = node.tick(ms(12));
        assert_eq!(node.evicted(), 2 * PER_CYCLE as u64 + 1_000);
        assert_agrees(&node);
    }

    /// Past its cap, keys an owner makes by updating them count as made too, as a data
    /// plane's batch makes them, and are evicted for at its next cycle besides [`PER_CYCLE`].
    #[test]
    fn past_its_cap_keys_an_owner_makes_add_as_many_to_what_a_cycle_evicts() {
        let mut capped = config();
        // As above: 20,000 keys against a cap of 10,000, more than two cycles' worth.
        capped.max_key_bytes = Some(10_000 * one_key());
        let (mut owner, shard, _, _) = owner_copying_to_2_under(capped);
        holding(&mut owner, 4, 20_000, |_| ms(60_000));
        let leased = |owner: &mut Node, now| {
            for peer in [2, 3] {
                let heard = Message::Heartbeat {
                    term: owner.term(),
                    leader: Some(2),
                    committed: owner.committed_stamp(),
                    fresh: false,
                    sent: now,
                    wall: 0,
                    hears: vec![(1, now), (2, now), (3, now)],
                    leased: true,
                    lacking: Vec::new(),
                };
                let _ = owner.receive_built(peer, heard, now);
            }
        };
        leased(&mut owner, ms(2));
        let _ = owner.tick(ms(2));
        assert_eq!(owner.evicted(), PER_CYCLE as u64);
        leased(&mut owner, ms(5));
        let made = (1 << 40..)
            .filter(|key| shard_of(*key, 4) == shard)
            .take(1_000)
            .filter(|key| {
                owner
                    .update(*key, ms(5), |kept, _| {
                        kept.value.add(0);
                        kept.forget_at = Time::MAX;
                        ((), Changed::Whole)
                    })
                    .is_some()
            })
            .count();
        assert_eq!(made, 1_000, "every key made by its owner");
        let _ = owner.tick(ms(12));
        assert_eq!(owner.evicted(), 2 * PER_CYCLE as u64 + 1_000);
        assert_agrees(&owner);
    }

    /// Keys are forgotten by the pod's wall clock, wherever that puts them against its own:
    /// at once when it jumps on past their time, not yet when it lags behind.
    #[test]
    fn keys_are_forgotten_by_the_wall_clock_however_it_moves() {
        let key = key_in(0);
        let kept = Kept {
            value: Counts::of(1),
            forget_at: ms(10_000),
        };
        let mut ahead = member();
        let _ = ahead.data.insert(0, key, kept.clone());
        ahead.set_wall_offset(i64::try_from(ms(20_000)).unwrap());
        let _ = ahead.tick(ms(2_000));
        assert_eq!(
            ahead.count(key),
            None,
            "kept past its time by the wall clock"
        );
        let mut behind = member();
        let _ = behind.data.insert(0, key, kept);
        behind.set_wall_offset(-i64::try_from(ms(20_000)).unwrap());
        let _ = behind.tick(ms(25_000));
        assert_eq!(
            behind.count(key),
            Some(1),
            "forgotten before its time by the wall clock"
        );
        let _ = behind.tick(ms(31_000));
        assert_eq!(behind.count(key), None);
    }

    /// A shard the table takes a replica off goes whole, and what its keys took with it, in
    /// the turn that drops it; its keys are handed out of the turn, once, to be freed where
    /// its pod chooses, rather than in it (#618).
    #[test]
    fn a_shard_dropped_takes_its_bytes_with_it_and_is_handed_out() {
        let mut node = member();
        let table = node.committed().cloned().unwrap();
        let Some(shard) = (0..4).find(|shard| {
            table.owner(*shard) == Some(1)
                && table.shards[usize::from(*shard)].replicas.contains(&2)
        }) else {
            panic!("no shard of 1 copied to 2");
        };
        let copy = Message::Replicate {
            shard,
            term: table.shards[usize::from(shard)].term,
            assignment: 1,
            after: None,
            version: 1,
            under: (0, 0),
            entries: vec![(key_in(shard), Kept::new(Counts::of(5)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        let _ = node.receive_built(1, copy, ms(2));
        assert_eq!(
            node.key_bytes(),
            one_key(),
            "one key, and its place in the schedule"
        );
        let mut off = table;
        off.version = 2;
        off.shards[usize::from(shard)]
            .replicas
            .retain(|replica| *replica != 2);
        assert!(node.take_dropped().is_empty(), "nothing dropped yet");
        let _ = node.receive_built(1, Message::TableReply { table: off }, ms(3));
        assert_eq!(node.keys_of(shard), BTreeSet::new());
        assert_eq!(node.key_bytes(), 0);
        let dropped = node.take_dropped();
        assert_eq!(
            dropped.iter().map(DroppedShard::shard).collect::<Vec<_>>(),
            [shard]
        );
        assert_eq!(
            dropped[0].keys().collect::<Vec<_>>(),
            [key_in(shard)],
            "its keys"
        );
        assert!(node.take_dropped().is_empty(), "handed out once");
    }

    /// A whole copy overtaken on its way by a later copy only adds: replacing would drop what
    /// the later one brought.
    #[test]
    fn a_whole_copy_overtaken_by_a_later_one_only_adds() {
        let mut node = member();
        let key = key_in(0);
        let later = (key + 1..).find(|key| shard_of(*key, 4) == 0).unwrap_or(0);
        let whole = Message::Replicate {
            shard: 0,
            term: 1,
            assignment: 1,
            after: None,
            version: 1,
            under: (0, 0),
            entries: vec![(key, Kept::new(Counts::of(5)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        let next = Message::Replicate {
            shard: 0,
            term: 1,
            assignment: 1,
            after: Some(1),
            version: 2,
            under: (0, 0),
            entries: vec![(later, Kept::new(Counts::of(1)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        let _ = node.receive_built(1, whole.clone(), ms(2));
        let _ = node.receive_built(1, next, ms(3));
        let _ = node.receive_built(1, whole, ms(4));
        assert_eq!(
            node.count(later),
            Some(1),
            "replaced by the copy it overtook"
        );
    }

    /// A copy of shard 0 from pod 1, in one part, holding `entries` and dropping `dropped`.
    fn copy_of_0(
        (term, assignment, after, version): (u64, u64, Option<u64>, u64),
        entries: &[(Key, u64)],
        dropped: &[Key],
    ) -> Message<Counts> {
        Message::Replicate {
            shard: 0,
            term,
            assignment,
            after,
            version,
            under: (0, 0),
            entries: entries
                .iter()
                .map(|(key, count)| (*key, Kept::new(Counts::of(*count))))
                .collect(),
            dropped: dropped.to_vec(),
            part: 0,
            more: false,
        }
    }

    /// Pod 2, holding a copy of shard 0's first two keys from its owner, pod 1, at 5 and 7,
    /// then given pod 1's last changes of it, the first key at 9 and a third at 3, before the
    /// table that names it the owner: in parts of one key, but for the last `lacking` of them.
    /// With it, the shard term it held the copy under and the keys.
    fn handed_before_its_table(lacking: usize) -> (Node, u64, Vec<Key>) {
        let keys = keys_in_0(3);
        let mut node = member();
        let term = node.committed().map_or(0, |table| table.shards[0].term);
        let whole = copy_of_0((term, 1, None, 1), &[(keys[0], 5), (keys[1], 7)], &[]);
        let _ = node.receive_built(1, whole, ms(2));
        let last = Message::Handoff {
            shard: 0,
            term: term + 1,
            entries: vec![
                (keys[0], Kept::new(Counts::of(9))),
                (keys[2], Kept::new(Counts::of(3))),
            ],
            dropped: Vec::new(),
            part: 0,
            more: false,
            behind: Vec::new(),
        };
        let mut parts = Vec::new();
        send_in_parts(&mut parts, 2, last, 1);
        assert_eq!(parts.len(), 2);
        for (_, part) in parts.into_iter().take(2 - lacking) {
            let _ = node.receive_built(1, part, ms(3));
        }
        assert_eq!(node.handed_in.contains_key(&0), lacking == 0);
        (node, term, keys)
    }

    /// A copy the old owner sent before its last changes, arriving after them, as it may on a
    /// stream of its own, changes nothing, though the table that names this pod the owner is
    /// yet to come: neither what it drops, made again since, nor, whole, what it does not name.
    #[test]
    fn a_copy_sent_before_a_moves_last_changes_changes_nothing_after_them() {
        for lacking in [0, 1] {
            let (node, term, keys) = handed_before_its_table(lacking);
            let held = |node: &Node| keys.iter().map(|key| node.count(*key)).collect::<Vec<_>>();
            let before = held(&node);
            assert_eq!(before[0], Some(9));
            for late in [
                copy_of_0((term, 1, Some(1), 2), &[], &keys[..1]),
                copy_of_0((term, 1, None, 2), &[(keys[1], 7)], &[]),
                copy_of_0((term, 2, None, 1), &[(keys[1], 7)], &[]),
            ] {
                let mut node = node.clone();
                let out = node.receive_built(1, late.clone(), ms(4));
                assert_eq!(held(&node), before, "{late:?}");
                assert_eq!(said_held(&out), Vec::<u64>::new(), "{late:?}");
                assert!(node.taking.is_empty(), "{late:?}");
            }
        }
    }

    /// A whole copy being built as the old owner's last changes come is given up: put in place
    /// after them, it would take them back.
    #[test]
    fn a_whole_copy_being_built_is_given_up_at_a_moves_last_changes() {
        let keys = keys_in_0(2);
        let mut node = member();
        let term = node.committed().map_or(0, |table| table.shards[0].term);
        let whole = copy_of_0((term, 1, None, 1), &[(keys[0], 5)], &[]);
        let _ = node.receive(1, whole, ms(2));
        assert_eq!(node.building.len(), 1);
        let last = Message::Handoff {
            shard: 0,
            term: term + 1,
            entries: vec![(keys[1], Kept::new(Counts::of(3)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
            behind: Vec::new(),
        };
        let _ = node.receive(1, last, ms(3));
        let _ = node.build_all(ms(4));
        assert_eq!(node.count(keys[1]), Some(3));
        assert!(node.building.is_empty() && node.taking.is_empty());
        assert_eq!(node.building_bytes, 0);
    }

    /// A copy under an assignment before the one it holds the shard under, from the same
    /// owner, arriving late, changes nothing, and is not answered: its owner sends that
    /// assignment nothing more.
    #[test]
    fn a_copy_under_an_earlier_assignment_changes_nothing() {
        let keys = keys_in_0(3);
        let mut node = member();
        let held = copy_of_0((1, 2, None, 6), &[(keys[0], 5), (keys[1], 7)], &[]);
        let _ = node.receive_built(1, held, ms(2));
        let have = node.have.clone();
        for late in [
            copy_of_0((1, 1, None, 9), &[(keys[0], 4), (keys[2], 1)], &[]),
            copy_of_0((1, 1, Some(6), 7), &[(keys[2], 1)], &keys[..1]),
        ] {
            let out = node.receive_built(1, late, ms(3));
            assert!(out.is_empty(), "{out:?}");
            assert_eq!(node.count(keys[0]), Some(5));
            assert_eq!(node.count(keys[1]), Some(7));
            assert_eq!(node.count(keys[2]), None);
            assert_eq!(node.have, have);
            assert!(node.beyond.is_empty());
        }
    }

    /// A key dropped by its owner is dropped by a replica from a copy that follows the last it
    /// holds, never from one out of order: a deletion overtaking a later charge of the key
    /// would lose it. The repair sends it again.
    #[test]
    fn a_replica_drops_a_key_only_from_a_copy_in_order() {
        let mut node = member();
        let key = key_in(0);
        let other = (key + 1..).find(|key| shard_of(*key, 4) == 0).unwrap_or(0);
        let copy = |after, version, dropped| Message::Replicate {
            shard: 0,
            term: 1,
            assignment: 1,
            after,
            version,
            under: (0, 0),
            entries: if after.is_none() {
                vec![
                    (key, Kept::new(Counts::of(5))),
                    (other, Kept::new(Counts::of(7))),
                ]
            } else {
                Vec::new()
            },
            dropped,
            part: 0,
            more: false,
        };
        let _ = node.receive_built(1, copy(None, 1, Vec::new()), ms(2));
        let _ = node.receive_built(1, copy(Some(3), 4, vec![other]), ms(3));
        assert_eq!(node.count(other), Some(7), "dropped out of order");
        let _ = node.receive_built(1, copy(Some(1), 2, vec![key]), ms(4));
        assert_eq!(node.count(key), None);
    }

    /// The first `count` keys of shard 0.
    fn keys_in_0(count: usize) -> Vec<Key> {
        (0..)
            .filter(|key| shard_of(*key, 4) == 0)
            .take(count)
            .collect()
    }

    /// The parts 1 sends 2 of a whole copy of shard 0 holding `entries`, cut at `most` bytes.
    fn whole_in_parts(entries: Vec<(Key, Kept<Counts>)>, most: u64) -> Outbox {
        let whole = Message::Replicate {
            shard: 0,
            term: 1,
            assignment: 1,
            after: None,
            version: 1,
            under: (0, 0),
            entries,
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        let mut out = Vec::new();
        send_in_parts(&mut out, 2, whole, most);
        out
    }

    /// Of what a pod sent, the numbers of the copies it said it holds.
    fn said_held(out: &Outbox) -> Vec<u64> {
        out.iter()
            .filter_map(|(_, message)| match message {
                Message::Replicated { version, .. } => Some(*version),
                _ => None,
            })
            .collect()
    }

    /// A copy is cut into parts each within the bound, or of one key where that key alone
    /// passes it, its keys and then its deletions in order, none lost; numbered from 0, only
    /// the last saying no more follow; an empty copy is one part, empty.
    #[test]
    fn a_copy_is_cut_into_parts_within_the_bound() {
        let entries: Vec<(Key, Kept<Counts>)> = keys_in_0(10)
            .into_iter()
            .map(|key| (key, Kept::new(Counts::of(key as u64))))
            .collect();
        let size = entries[0].1.bytes();
        let dropped = vec![7, 8, 9];
        for most in [1, size, size * 3, size * 3 + 1, u64::MAX] {
            let parts = cut(entries.clone(), dropped.clone(), most);
            for (keys, gone) in &parts {
                let bytes = keys.iter().map(|(_, kept)| kept.bytes()).sum::<u64>()
                    + KEY_BYTES * gone.len() as u64;
                assert!(
                    bytes <= most || keys.len() + gone.len() == 1,
                    "{bytes} at {most}"
                );
                assert!(!keys.is_empty() || !gone.is_empty(), "an empty part");
            }
            let again: Vec<_> = parts.iter().flat_map(|(keys, _)| keys.clone()).collect();
            assert_eq!(again, entries, "at {most}");
            let gone: Vec<Key> = parts.iter().flat_map(|(_, gone)| gone.clone()).collect();
            assert_eq!(gone, dropped, "at {most}");
        }
        assert_eq!(
            cut::<Counts>(Vec::new(), Vec::new(), 1),
            vec![(Vec::new(), Vec::new())]
        );
        let numbered: Vec<(u32, bool)> = whole_in_parts(entries, size * 3)
            .iter()
            .map(|(_, message)| match message {
                Message::Replicate { part, more, .. } => (*part, *more),
                _ => (u32::MAX, false),
            })
            .collect();
        assert_eq!(numbered, [(0, true), (1, true), (2, true), (3, false)]);
    }

    /// A whole copy in parts leaves a replica holding what the same copy taken whole would:
    /// each key at the owner's value, one it held higher among them, and a key the owner has
    /// since evicted dropped. Midway it holds what it held, the copy built apart and put in
    /// place at its last part (#701), so that no key is lost. It says it holds the copy once,
    /// at its last part.
    #[test]
    fn a_whole_copy_in_parts_ends_as_the_copy_whole_does() {
        let keys = keys_in_0(4);
        let entries: Vec<(Key, Kept<Counts>)> = keys[..3]
            .iter()
            .map(|key| (*key, Kept::new(Counts::of(5))))
            .collect();
        let holding = |node: &mut Node| {
            node.load(keys[0], Counts::of(9));
            node.load(keys[3], Counts::of(7));
        };
        let mut whole = member();
        holding(&mut whole);
        for (_, part) in whole_in_parts(entries.clone(), u64::MAX) {
            let _ = whole.receive_built(1, part, ms(2));
        }
        let mut parted = member();
        holding(&mut parted);
        let parts = whole_in_parts(entries, 1);
        assert_eq!(parts.len(), 3);
        let mut said = Vec::new();
        for (index, (_, part)) in parts.into_iter().enumerate() {
            said.extend(said_held(&parted.receive_built(1, part, ms(2))));
            if index == 0 {
                assert_eq!(parted.count(keys[0]), Some(9), "put in place midway");
                assert_eq!(parted.count(keys[3]), Some(7), "lost midway");
            }
        }
        for key in &keys {
            assert_eq!(parted.count(*key), whole.count(*key), "key {key}");
        }
        assert_eq!(parted.count(keys[3]), None, "kept, evicted by the owner");
        assert_eq!(said, [1]);
    }

    /// Whole copies that replace what a replica holds, built apart and put in place whole
    /// (#701).
    mod built_apart {
        use super::*;
        use crate::{Builder, Built, Shard, Work};
        use proptest::prelude::*;
        use std::collections::VecDeque;

        /// The parts it answered, by number.
        fn took(out: &Outbox) -> Vec<u32> {
            out.iter()
                .filter_map(|(_, message)| match message {
                    Message::Took { part, .. } => Some(*part),
                    _ => None,
                })
                .collect()
        }

        /// What goes between owner 1 and replica 2, and the replica's builds, each step taken
        /// in the turn a test chooses: so that builds come back at any point between parts,
        /// their answers and parts sent again.
        struct Between {
            owner: Node,
            replica: Node,
            builder: Builder<Counts>,
            to_replica: VecDeque<Message<Counts>>,
            to_owner: VecDeque<Message<Counts>>,
            work: VecDeque<Work<Counts>>,
            now: Time,
        }

        impl Between {
            fn new(owner: Node, replica: Node, sent: Outbox) -> Self {
                let mut between = Self {
                    owner,
                    replica,
                    builder: Builder::default(),
                    to_replica: VecDeque::new(),
                    to_owner: VecDeque::new(),
                    work: VecDeque::new(),
                    now: ms(2),
                };
                between.owner_sent(sent);
                between
            }

            fn owner_sent(&mut self, out: Outbox) {
                self.to_replica
                    .extend(out.into_iter().filter_map(|(to, message)| {
                        (to == 2 && matches!(message, Message::Replicate { .. })).then_some(message)
                    }));
            }

            fn replica_sent(&mut self, out: Outbox) {
                self.to_owner
                    .extend(out.into_iter().filter_map(|(to, message)| {
                        (to == 1
                            && matches!(message, Message::Took { .. } | Message::Replicated { .. }))
                        .then_some(message)
                    }));
                self.work.extend(self.replica.take_builds());
            }

            /// Takes a step: 0 a part to the replica, 1 a build run and given back, 2 an
            /// answer to the owner, else time passing for the owner to send its unanswered
            /// parts again. Whether there was one to take.
            fn step(&mut self, kind: u8) -> bool {
                match kind {
                    0 => self.to_replica.pop_front().is_some_and(|part| {
                        let out = self.replica.receive(1, part, self.now);
                        self.replica_sent(out);
                        true
                    }),
                    1 => self.work.pop_front().is_some_and(|work| {
                        if let Some(built) = self.builder.run(work) {
                            let out = self.replica.built(built, self.now);
                            self.replica_sent(out);
                        }
                        true
                    }),
                    2 => self.to_owner.pop_front().is_some_and(|answer| {
                        let out = self.owner.receive(2, answer, self.now);
                        self.owner_sent(out);
                        true
                    }),
                    _ => {
                        self.now += ms(260);
                        let out = self.owner.tick(self.now);
                        self.owner_sent(out);
                        true
                    }
                }
            }

            /// Takes every step left, builds first.
            fn settle(&mut self) {
                while self.step(1) || self.step(0) || self.step(2) {}
            }
        }

        fn kinds() -> impl Strategy<Value = Vec<u8>> {
            proptest::collection::vec(
                prop_oneof![3 => Just(0_u8), 3 => Just(1_u8), 3 => Just(2_u8), 1 => Just(3_u8)],
                0..300,
            )
        }

        proptest! {
            /// G1: whole copies built apart, their builds coming back at any point between
            /// their parts, the parts' answers and parts sent again, leave a replica holding
            /// what the owner holds, as copies taken in place do: keys it held at other values
            /// replaced, keys the owner does not hold dropped; its count agreeing with its
            /// keys; nothing left building, its builder holding nothing; every copy in.
            #[test]
            fn copies_built_apart_at_any_pace_end_as_the_owner_holds_them(
                per in 1_usize..30,
                kinds in kinds(),
            ) {
                let (owner, mut replica, sent) = owner_copying_over(4, per);
                let shards: Vec<ShardId> = owned_by_1(&owner);
                for shard in &shards {
                    let mut keys = (0..).filter(|key| shard_of(*key, 4) == *shard);
                    let (first, stray) = (keys.next().unwrap_or(0), keys.nth(per).unwrap_or(0));
                    replica.load(first, Counts::of(9));
                    replica.load(stray, Counts::of(7));
                }
                let mut between = Between::new(owner, replica, sent);
                for kind in kinds {
                    between.step(kind);
                }
                between.settle();
                let Between { owner, replica, builder, .. } = &between;
                for shard in shards {
                    prop_assert_eq!(counts_of(replica, shard), counts_of(owner, shard));
                }
                prop_assert!(replica.building.is_empty(), "{:?}", replica.building);
                prop_assert_eq!(replica.key_bytes(), replica.data.bytes());
                prop_assert!(builder.is_empty());
                prop_assert!(!owner.sending.keys().any(|(to, _)| *to == 2), "a copy not in");
            }
        }

        /// The first part to 2 of a copy of `shard`, of those sent.
        fn first_to_2(sent: &Outbox, shard: ShardId) -> Message<Counts> {
            sent.iter()
                .find_map(|(to, message)| match message {
                    Message::Replicate {
                        shard: copied,
                        part: 0,
                        ..
                    } if *to == 2 && *copied == shard => Some(message.clone()),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("no first part of shard {shard}: {sent:?}"))
        }

        /// The one part `work` builds, given back.
        fn build_one(builder: &mut Builder<Counts>, work: Vec<Work<Counts>>) -> Built<Counts> {
            assert_eq!(work.len(), 1, "handed out {work:?}");
            work.into_iter()
                .find_map(|work| builder.run(work))
                .unwrap_or_else(|| panic!("nothing built"))
        }

        /// G2, G4: a part of a whole copy that replaces is handed out to be built, not taken
        /// in place, and answered once built; sent again before, it is not answered, and
        /// after, it is answered again. What the replica holds is as it was until the copy
        /// is in.
        #[test]
        fn a_part_is_built_apart_and_answered_once_built() {
            let (owner, mut replica, sent) = owner_of_many_parts(10);
            let shard = owned_by_1(&owner)[0];
            let first = first_to_2(&sent, shard);
            let key = owner.keys_of(shard).into_iter().next().unwrap_or(0);
            replica.load(key, Counts::of(9));
            let out = replica.receive(1, first.clone(), ms(2));
            assert_eq!(took(&out), Vec::<u32>::new(), "answered before built");
            assert_eq!(replica.count(key), Some(9), "taken in place");
            let work = replica.take_builds();
            let again = replica.receive(1, first.clone(), ms(3));
            assert_eq!(
                took(&again),
                Vec::<u32>::new(),
                "answered again before built"
            );
            assert!(replica.take_builds().is_empty(), "handed out twice");
            let mut builder = Builder::default();
            let out = replica.built(build_one(&mut builder, work), ms(4));
            assert_eq!(took(&out), [0]);
            assert_eq!(
                replica.count(key),
                Some(9),
                "put in place before its last part"
            );
            let again = replica.receive(1, first, ms(5));
            assert_eq!(took(&again), [0], "not answered again once built");
        }

        /// A whole copy of one part that replaces is said held once built, not before, and
        /// once only though sent again meanwhile.
        #[test]
        fn a_copy_of_one_part_is_said_held_once_built() {
            let mut replica = member();
            let table = replica
                .committed()
                .cloned()
                .unwrap_or_else(|| panic!("no table"));
            let shard = table.owned_by(1).next().unwrap_or(0);
            let key = (0..).find(|key| shard_of(*key, 4) == shard).unwrap_or(0);
            let entries = vec![(key, Kept::new(Counts::of(5)))];
            let copy = copy_in_parts(
                shard,
                table.shards[usize::from(shard)].term,
                (0, 0),
                entries,
                u64::MAX,
            );
            assert_eq!(copy.len(), 1);
            let whole = copy[0].1.clone();
            assert_eq!(
                said_held(&replica.receive(1, whole.clone(), ms(2))),
                Vec::<u64>::new()
            );
            assert_eq!(
                said_held(&replica.receive(1, whole, ms(3))),
                Vec::<u64>::new()
            );
            assert_eq!(replica.count(key), None);
            let mut builder = Builder::default();
            let work = replica.take_builds();
            let out = replica.built(build_one(&mut builder, work), ms(4));
            assert_eq!(said_held(&out), [1]);
            assert_eq!(
                took(&out),
                Vec::<u32>::new(),
                "a copy of one part answered by a part"
            );
            assert_eq!(replica.count(key), Some(5));
        }

        /// A copy whose parts are all in but not yet built is not started again by its first
        /// part sent again, as builds slower than the owner's wait for an answer would then
        /// never end: the part is answered as far as built, and the copy goes on to be held.
        #[test]
        fn a_copy_being_built_is_not_started_again_by_its_first_part_sent_again() {
            let (mut replica, shard, held, built, mut builder, second) = building();
            let _ = replica.receive(1, second, ms(3));
            let work = replica.take_builds();
            assert_eq!(work.len(), 1);
            let table = replica
                .committed()
                .cloned()
                .unwrap_or_else(|| panic!("no table"));
            let term = table.shards[usize::from(shard)].term;
            let entries = vec![(held, Kept::new(Counts::of(5)))];
            let mut parts = copy_in_parts(shard, term, table.stamp(), entries, u64::MAX);
            let Some((_, mut first_again)) = parts.pop() else {
                panic!("no part");
            };
            if let Message::Replicate { more, .. } = &mut first_again {
                *more = true;
            }
            let again = replica.receive(1, first_again, ms(4));
            assert_eq!(took(&again), Vec::<u32>::new(), "answered before built");
            assert!(replica.take_builds().is_empty(), "started again");
            let mut out = replica.built(built, ms(5));
            out.extend(replica.built(build_one(&mut builder, work), ms(5)));
            assert_eq!((took(&out), said_held(&out)), (vec![0, 1], vec![1]));
        }

        /// The parts of a whole copy of `shard` in shard term `term`, sent under `under`, of
        /// `entries`, each within `most` bytes.
        fn copy_in_parts(
            shard: ShardId,
            term: u64,
            under: Stamp,
            entries: Vec<(Key, Kept<Counts>)>,
            most: u64,
        ) -> Outbox {
            let whole = Message::Replicate {
                shard,
                term,
                assignment: 1,
                after: None,
                version: 1,
                under,
                entries,
                dropped: Vec::new(),
                part: 0,
                more: false,
            };
            let mut out = Vec::new();
            send_in_parts(&mut out, 2, whole, most);
            out
        }

        /// G3: keys being built count toward the cap as built, and eviction takes only keys
        /// in place: past the cap, a pod evicts its own keys, never a build's, and stays over
        /// it by at most what it builds.
        #[test]
        fn keys_being_built_count_toward_the_cap_and_are_never_evicted() {
            let (owner, mut replica, sent) = owner_of_many_parts(10);
            let shard = owned_by_1(&owner)[0];
            let other = (0..8).find(|other| *other != shard).unwrap_or(0);
            for key in (0..).filter(|key| shard_of(*key, 8) == other).take(5) {
                replica.load(key, Counts::of(1));
            }
            let live = replica.data.bytes();
            let _ = replica.receive(1, first_to_2(&sent, shard), ms(2));
            let mut builder = Builder::default();
            let work = replica.take_builds();
            let _ = replica.built(build_one(&mut builder, work), ms(2));
            let built = replica.key_bytes() - live;
            assert!(built > 0, "not counted");
            replica.config.max_key_bytes = Some(live + built - 1);
            let _ = replica.tick(ms(3));
            assert!(replica.evicted() > 0, "nothing evicted");
            assert_eq!(
                replica.key_bytes() - replica.data.bytes(),
                built,
                "a build's keys evicted"
            );
            assert!(replica.key_bytes() < live + built);
            replica.config.max_key_bytes = Some(built / 2);
            let _ = replica.tick(ms(1_000));
            assert_eq!(
                replica.data.len_of(other),
                0,
                "its own keys kept over the cap"
            );
            assert_eq!(
                replica.key_bytes(),
                built,
                "over the cap by more than it builds"
            );
        }

        /// Replica 2 of a shard 1 owns, taking a copy of it in two parts, the first built but
        /// not yet given back: it, the shard, a key it held of it at 9, what was built and the
        /// copy's second part.
        fn building() -> (
            Node,
            ShardId,
            Key,
            Built<Counts>,
            Builder<Counts>,
            Message<Counts>,
        ) {
            let mut replica = member();
            let table = replica
                .committed()
                .cloned()
                .unwrap_or_else(|| panic!("no table"));
            let shard = table
                .owned_by(1)
                .find(|shard| table.shards[usize::from(*shard)].replicas.contains(&2))
                .unwrap_or_else(|| panic!("no shard of 1's copied to 2"));
            let mut keys = (0..).filter(|key| shard_of(*key, 4) == shard);
            let held = keys.next().unwrap_or(0);
            replica.load(held, Counts::of(9));
            let entries = vec![
                (held, Kept::new(Counts::of(5))),
                (keys.next().unwrap_or(0), Kept::new(Counts::of(5))),
            ];
            let one = Kept::new(Counts::of(5)).bytes();
            let term = table.shards[usize::from(shard)].term;
            let mut parts = copy_in_parts(shard, term, table.stamp(), entries, one).into_iter();
            let (Some((_, first)), Some((_, second))) = (parts.next(), parts.next()) else {
                panic!("not two parts");
            };
            let _ = replica.receive(1, first, ms(2));
            let mut builder = Builder::default();
            let built = build_one(&mut builder, replica.take_builds());
            (replica, shard, held, built, builder, second)
        }

        /// What `replica` holds as a table changed by `change` from its own, a version on.
        fn told_table(replica: &mut Node, change: impl FnOnce(&mut Shard)) -> Outbox {
            let mut table = replica
                .committed()
                .cloned()
                .unwrap_or_else(|| panic!("no table"));
            let shard = building_shard(&table);
            change(&mut table.shards[usize::from(shard)]);
            table.version += 1;
            replica.receive(1, Message::TableReply { table }, ms(3))
        }

        fn building_shard(table: &Table) -> ShardId {
            table
                .owned_by(1)
                .find(|shard| table.shards[usize::from(*shard)].replicas.contains(&2))
                .unwrap_or(0)
        }

        /// G6: a copy being built that no longer stands — its sender no longer the owner, the
        /// shard term moved on, the replica off the shard — has its build given up at once,
        /// handed out to be let go of where it is built, out of the pod's count; what was
        /// built of it, given back after, is answered for nothing and changes nothing it holds.
        #[test]
        fn a_build_whose_copy_no_longer_stands_is_given_up() {
            type Change = Box<dyn FnOnce(&mut Shard)>;
            let changes: [(&str, Change); 3] = [
                (
                    "another owner",
                    Box::new(|entry: &mut Shard| {
                        entry.owner = Some(3);
                        entry.replicas = vec![2];
                        entry.term += 1;
                    }),
                ),
                (
                    "a later term",
                    Box::new(|entry: &mut Shard| entry.term += 1),
                ),
                (
                    "off the shard",
                    Box::new(|entry: &mut Shard| entry.replicas = vec![3]),
                ),
            ];
            for (case, change) in changes {
                let (mut replica, _, held, built, mut builder, _) = building();
                let _ = told_table(&mut replica, change);
                let work = replica.take_builds();
                assert_eq!(work.len(), 1, "{case}: {work:?}");
                assert!(
                    work.into_iter().all(|work| builder.run(work).is_none()),
                    "{case}"
                );
                assert!(builder.is_empty(), "{case}: not let go of");
                assert!(replica.building.is_empty(), "{case}: still building");
                assert_eq!(
                    replica.key_bytes(),
                    replica.data.bytes(),
                    "{case}: still counted"
                );
                let before = replica.count(held);
                let out = replica.built(built, ms(4));
                assert_eq!(took(&out), Vec::<u32>::new(), "{case}: answered");
                assert_eq!(replica.count(held), before, "{case}");
            }
        }

        /// Q1b: a replica made the owner of a shard it is still building drops the build and
        /// serves what it holds in place: what it held before the copy came.
        #[test]
        fn a_pod_made_owner_of_a_shard_it_builds_drops_the_build() {
            let (mut replica, _, held, built, mut builder, _) = building();
            let _ = told_table(&mut replica, |entry| {
                entry.owner = Some(2);
                entry.replicas = vec![3];
                entry.term += 1;
            });
            let work = replica.take_builds();
            assert!(work.into_iter().all(|work| builder.run(work).is_none()));
            assert!(builder.is_empty() && replica.building.is_empty());
            let _ = replica.built(built, ms(4));
            assert_eq!(replica.count(held), Some(9));
        }

        /// A newer whole copy from the owner, started while one is built, gives up the older
        /// one's build and is built in its place.
        #[test]
        fn a_newer_copy_gives_up_the_build_of_the_one_it_follows() {
            let (mut replica, shard, held, _, _, _) = building();
            let table = replica
                .committed()
                .cloned()
                .unwrap_or_else(|| panic!("no table"));
            let entry = &table.shards[usize::from(shard)];
            let entries = vec![
                (held, Kept::new(Counts::of(6))),
                (held + 1, Kept::new(Counts::of(6))),
            ];
            let mut newer = copy_in_parts(shard, entry.term, table.stamp(), entries, 1);
            if let Some((_, Message::Replicate { assignment, .. })) = newer.first_mut() {
                *assignment = 2;
            }
            let _ = replica.receive(1, newer.remove(0).1, ms(3));
            let work = replica.take_builds();
            let mut builder = Builder::default();
            let built: Vec<Built<Counts>> = work
                .into_iter()
                .filter_map(|work| builder.run(work))
                .collect();
            assert_eq!(built.len(), 1, "the newer's part built, the older given up");
            assert_eq!(replica.building.len(), 1);
            assert!(replica.building.contains_key(&built[0].build));
        }

        /// A copy sent under a later table than the replica's, naming it there, is built and
        /// goes on through tables before that one that do not name it; one from that table on
        /// that does not gives it up.
        #[test]
        fn a_copy_under_a_later_table_is_built_until_a_table_from_then_leaves_it_out() {
            let mut replica = member();
            let table = replica
                .committed()
                .cloned()
                .unwrap_or_else(|| panic!("no table"));
            let shard = building_shard(&table);
            let entry = &table.shards[usize::from(shard)];
            let later = (table.stamp().0, table.stamp().1 + 5);
            let key = (0..).find(|key| shard_of(*key, 4) == shard).unwrap_or(0);
            let entries = vec![
                (key, Kept::new(Counts::of(5))),
                (key + 4, Kept::new(Counts::of(5))),
            ];
            let first = copy_in_parts(shard, entry.term, later, entries, 1)
                .remove(0)
                .1;
            let _ = told_table(&mut replica, |entry| entry.replicas = vec![3]);
            let _ = replica.receive(1, first, ms(3));
            assert_eq!(replica.take_builds().len(), 1, "not built");
            let _ = told_table(&mut replica, |_| {});
            assert!(
                replica.take_builds().is_empty(),
                "given up before the table it came under"
            );
            assert_eq!(replica.building.len(), 1);
            let mut past = replica
                .committed()
                .cloned()
                .unwrap_or_else(|| panic!("no table"));
            past.version = later.1;
            let _ = replica.receive(1, Message::TableReply { table: past }, ms(4));
            assert_eq!(replica.take_builds().len(), 1, "not given up");
            assert!(replica.building.is_empty());
        }

        /// A copy whose last part was built, given up before the shard came back, has the
        /// shard handed out to be freed, nothing put in place, nothing said held.
        #[test]
        fn a_shard_built_for_a_copy_given_up_is_handed_out_to_be_freed() {
            let (mut replica, shard, held, built, mut builder, second) = building();
            let _ = replica.built(built, ms(3));
            let _ = replica.receive(1, second, ms(3));
            let work = replica.take_builds();
            let whole = build_one(&mut builder, work);
            let _ = told_table(&mut replica, |entry| entry.term += 1);
            assert!(
                replica
                    .take_builds()
                    .into_iter()
                    .all(|work| builder.run(work).is_none())
            );
            let _ = replica.take_dropped();
            let out = replica.built(whole, ms(4));
            assert_eq!(said_held(&out), Vec::<u64>::new());
            let dropped = replica.take_dropped();
            assert_eq!(
                dropped
                    .iter()
                    .map(|dropped| (dropped.shard(), dropped.key_count()))
                    .collect::<Vec<_>>(),
                [(shard, 2)]
            );
            assert_eq!(replica.count(held), Some(9));
        }
    }

    /// A copy with a part lost on the way is not said held, nor are the keys the owner
    /// evicted dropped: its last part comes out of turn. Sent again whole, it is.
    #[test]
    fn a_copy_missing_a_part_is_left_unanswered() {
        let keys = keys_in_0(4);
        let entries: Vec<(Key, Kept<Counts>)> = keys[..3]
            .iter()
            .map(|key| (*key, Kept::new(Counts::of(5))))
            .collect();
        let mut node = member();
        node.load(keys[3], Counts::of(7));
        let mut said = Vec::new();
        for (index, (_, part)) in whole_in_parts(entries.clone(), 1).into_iter().enumerate() {
            if index != 1 {
                said.extend(said_held(&node.receive_built(1, part, ms(2))));
            }
        }
        assert_eq!(said, Vec::<u64>::new());
        assert_eq!(
            node.count(keys[3]),
            Some(7),
            "dropped by a copy it lacks a part of"
        );
        for (_, part) in whole_in_parts(entries, 1) {
            said.extend(said_held(&node.receive_built(1, part, ms(3))));
        }
        assert_eq!(said, [1]);
        assert_eq!(node.count(keys[3]), None);
    }

    /// A copy coming in parts from a pod its table does not name the owner is forgotten at
    /// the sweep, what it brought kept: one that might never finish holds no keys' names for
    /// long. The parts after the sweep come out of turn, and the copy is not said held.
    #[test]
    fn a_copy_in_parts_from_another_than_the_owner_is_forgotten_at_the_sweep() {
        let keys = keys_in_0(3);
        let entries: Vec<(Key, Kept<Counts>)> = keys
            .iter()
            .map(|key| (*key, Kept::new(Counts::of(5))))
            .collect();
        let finish = |sweep: bool| {
            let mut node = member();
            let mut said = Vec::new();
            for (index, (_, part)) in whole_in_parts(entries.clone(), 1).into_iter().enumerate() {
                said.extend(said_held(&node.receive_built(3, part, ms(2))));
                if index == 0 && sweep {
                    let _ = node.tick(ms(2));
                }
            }
            (said, node.count(keys[0]))
        };
        assert_eq!(finish(false), (vec![1], Some(5)));
        assert_eq!(finish(true), (Vec::new(), Some(5)));
    }

    /// A copy of what changed, in parts, is said held as far as its number at its last part
    /// only, its deletions taken as they come in turn.
    #[test]
    fn changes_in_parts_are_said_held_at_their_last_part() {
        let keys = keys_in_0(3);
        let mut node = member();
        for (_, part) in whole_in_parts(vec![(keys[2], Kept::new(Counts::of(1)))], u64::MAX) {
            let _ = node.receive_built(1, part, ms(2));
        }
        let changes = Message::Replicate {
            shard: 0,
            term: 1,
            assignment: 1,
            after: Some(1),
            version: 2,
            under: (0, 0),
            entries: keys[..2]
                .iter()
                .map(|key| (*key, Kept::new(Counts::of(3))))
                .collect(),
            dropped: vec![keys[2]],
            part: 0,
            more: false,
        };
        let mut parts = Vec::new();
        send_in_parts(&mut parts, 2, changes, 1);
        assert_eq!(parts.len(), 3);
        let said: Vec<Vec<u64>> = parts
            .into_iter()
            .map(|(_, part)| said_held(&node.receive_built(1, part, ms(3))))
            .collect();
        assert_eq!(said, [vec![], vec![], vec![2]]);
        assert_eq!(node.count(keys[2]), None);
    }

    /// An old owner's last changes in parts are in once their last part is, with every part
    /// before it, each part's keys taken as it comes; with a part lost, they are not in, and
    /// the taker waits for them as for changes lost whole.
    #[test]
    fn last_changes_in_parts_are_in_only_with_every_part() {
        let keys = keys_in_0(3);
        let term = member().committed().map_or(0, |table| table.shards[0].term);
        let last = Message::Handoff {
            shard: 0,
            term,
            entries: keys
                .iter()
                .map(|key| (*key, Kept::new(Counts::of(4))))
                .collect(),
            dropped: Vec::new(),
            part: 0,
            more: false,
            behind: Vec::new(),
        };
        let mut parts = Vec::new();
        send_in_parts(&mut parts, 2, last, 1);
        assert_eq!(parts.len(), 3);
        let mut taker = member();
        for (index, (_, part)) in parts.iter().cloned().enumerate() {
            let _ = taker.receive_built(1, part, ms(2));
            assert_eq!(taker.handed_in.contains_key(&0), index == 2, "part {index}");
        }
        let mut lacking = member();
        for (index, (_, part)) in parts.into_iter().enumerate() {
            if index != 1 {
                let _ = lacking.receive_built(1, part, ms(2));
            }
        }
        assert!(!lacking.handed_in.contains_key(&0), "in without a part");
        assert_eq!(
            lacking.count(keys[2]),
            Some(4),
            "a part not taken as it came"
        );
    }

    /// Keys dropped are cut by the bytes each takes, as every other count of them has it.
    #[test]
    fn keys_dropped_are_cut_at_their_own_size() {
        let last = Message::<Counts>::Handoff {
            shard: 0,
            term: 1,
            entries: Vec::new(),
            dropped: (0..10).collect(),
            part: 0,
            more: false,
            behind: Vec::new(),
        };
        let mut parts = Vec::new();
        send_in_parts(&mut parts, 2, last, 4 * KEY_BYTES);
        let cut: Vec<usize> = parts
            .iter()
            .map(|(_, part)| match part {
                Message::Handoff { dropped, .. } => dropped.len(),
                _ => 0,
            })
            .collect();
        assert_eq!(cut, [4, 4, 2]);
    }

    /// A part sent again carries its keys as they are by then, and is paced, and held against
    /// the window, by what it carries then, not by what it carried first.
    #[test]
    fn a_part_sent_again_counts_what_it_carries_then() {
        let (mut owner, _, sent) = owner_of_many_parts(9);
        let carried = |out: &Outbox| -> u64 {
            out.iter()
                .map(|(_, message)| match message {
                    Message::Replicate {
                        entries, dropped, ..
                    } => part_bytes(entries, dropped),
                    _ => 0,
                })
                .sum()
        };
        assert_eq!(owner.paced_sent, carried(&sent));
        let grown = Counts([(0, 1), (1, 1)].into_iter().collect());
        for (_, message) in &sent {
            if let Message::Replicate { entries, .. } = message {
                for (key, _) in entries {
                    owner.load(*key, grown.clone());
                }
            }
        }
        let before = owner.paced_sent;
        let again = owner.tick(ms(2) + owner.config.cycle * PART_AGAIN);
        assert!(carried(&again) > before, "not sent again, grown");
        assert_eq!(owner.paced_sent - before, carried(&again));
        assert_eq!(owner.unanswered().values().sum::<u64>(), carried(&again));
    }

    /// The handoffs one table has an owner send one taker name, of the other replicas' keys,
    /// what fits a part beside the last changes, together: a replica whose keys do not fit is
    /// left out, for the taker to copy whole, and one lacking nothing never is. All of them
    /// wait in one queue to the taker, with heartbeats, and each goes in one message, which a
    /// longer one would be dropped from whole.
    #[test]
    fn handoffs_name_no_more_of_other_replicas_keys_than_a_part_holds() {
        let mut config = config();
        config.shards = 16;
        config.part_bytes = 10 * KEY_BYTES;
        let first = table::first(&named(&[1, 2, 3]), 16, 2, 1);
        let mut node = Node::new(2, address(2), config, [1, 3]);
        let _ = node.receive_built(
            1,
            Message::TableReply {
                table: first.clone(),
            },
            ms(1),
        );
        let shards: Vec<ShardId> = first.owned_by(2).take(3).collect();
        assert_eq!(shards.len(), 3);
        let mut moving = first;
        moving.version = 2;
        moving.moves = shards
            .iter()
            .map(|shard| handing(*shard, 3, moving.stamp()))
            .collect();
        let _ = node.receive_built(
            1,
            Message::TableReply {
                table: moving.clone(),
            },
            ms(2),
        );
        // Of the third shard pod 1 lacks 4 keys, which fit beside the first's 6; of the
        // second 6, which do not.
        for (shard, lacks) in shards.iter().zip([6_u32, 6, 4]) {
            let keys = (0..).filter(|key| shard_of(*key, 16) == *shard);
            let keys: BTreeSet<Key> = keys.take(lacks as usize).collect();
            let copy = (*shard, 1);
            node.acked.insert(copy, 1);
            node.unacked.remove(&copy);
            node.unacked.entry(copy).or_default().add(2, ms(2), &keys);
        }
        let mut moved = moving;
        for shard in &shards {
            moved = table::moved(&moved, *shard, 3).unwrap();
        }
        moved.version = 3;
        let out = node.receive_built(1, Message::TableReply { table: moved }, ms(3));
        let named: Vec<(ShardId, Vec<(NodeId, usize)>)> = out
            .iter()
            .filter_map(|(to, message)| match message {
                Message::Handoff { shard, behind, .. } if *to == 3 => {
                    let mut named: Vec<_> = behind
                        .iter()
                        .map(|(replica, _, keys)| (*replica, keys.len()))
                        .collect();
                    named.sort_unstable();
                    Some((*shard, named))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            named,
            [
                (shards[0], vec![(1, 6), (2, 0)]),
                (shards[1], vec![(2, 0)]),
                (shards[2], vec![(1, 4), (2, 0)]),
            ]
        );
    }

    /// Pods 1 and 2 holding the first table of 1, 2 and 3 over 8 shards, copies cut at three
    /// keys a part, two parts' worth unanswered at most, 1 holding `per` keys of count 1 in each shard it owns before it takes the
    /// table, so that its first copies to its replicas carry them; with what 1 sent 2 then,
    /// 2 having said it has room for each whole copy.
    fn owner_of_many_parts(per: usize) -> (Node, Node, Outbox) {
        owner_copying_over(8, per)
    }

    /// As [`owner_of_many_parts`], over `shards` shards.
    fn owner_copying_over(shards: u16, per: usize) -> (Node, Node, Outbox) {
        let mut config = config();
        config.shards = shards;
        config.part_bytes = 3 * Kept::new(Counts::of(1)).bytes();
        config.window_bytes = 2 * config.part_bytes;
        let first = table::first(&named(&[1, 2, 3]), shards, 2, 1);
        let mut owner = Node::new(1, address(1), config, [2, 3]);
        let owned: Vec<ShardId> = first.owned_by(1).collect();
        for shard in owned {
            for key in (0..)
                .filter(|key| shard_of(*key, shards) == shard)
                .take(per)
            {
                owner.load(key, Counts::of(1));
            }
        }
        let mut replica = Node::new(2, address(2), config, [1, 3]);
        let reply = Message::TableReply {
            table: first.clone(),
        };
        let _ = replica.receive_built(1, reply, ms(1));
        let sent = owner.receive_built(2, Message::TableReply { table: first }, ms(1));
        let sent = agreed(&mut owner, sent, ms(1));
        (owner, replica, sent)
    }

    /// The keys it owns are those of the shards its committed table names it the owner of;
    /// the rest it holds are copies, and with no table it owns none.
    #[test]
    fn it_owns_the_keys_of_the_shards_its_table_names_it_the_owner_of() {
        let mut config = config();
        config.shards = 8;
        let first = table::first(&named(&[1, 2, 3]), 8, 2, 1);
        let mut node = Node::new(1, address(1), config, [2, 3]);
        // Two keys in each shard.
        for shard in 0..8 {
            for key in (0..).filter(|key| shard_of(*key, 8) == shard).take(2) {
                node.load(key, Counts::of(1));
            }
        }
        assert_eq!(
            (node.key_count(), node.owned_key_count()),
            (16, 0),
            "no table"
        );
        let _ = node.receive_built(2, Message::TableReply { table: first }, ms(1));
        let owned = owned_by_1(&node).len();
        assert!(
            0 < owned && owned < 8,
            "it owns some shards, not all: {owned}"
        );
        assert_eq!((node.key_count(), node.owned_key_count()), (16, 2 * owned));
    }

    /// The shards 1 owns.
    fn owned_by_1(owner: &Node) -> Vec<ShardId> {
        owner
            .committed()
            .map(|table| table.owned_by(1).collect())
            .unwrap_or_default()
    }

    /// The parts of copies of many parts 1 has unanswered to 2.
    fn unanswered_to_2(owner: &Node) -> usize {
        owner
            .sending
            .iter()
            .filter(|((replica, _), _)| *replica == 2)
            .map(|(_, sending)| sending.sent.len())
            .sum()
    }

    /// Passes the copies 1 sent 2 to 2 and 2's answers back to 1, and so on until no more go
    /// between them, at `now`, a copy passed only if `keep` says so: the most parts 1 had
    /// unanswered to 2 meanwhile, and the copies 2 said it holds.
    fn exchange(
        owner: &mut Node,
        replica: &mut Node,
        sent: Outbox,
        now: Time,
        mut keep: impl FnMut(&Message<Counts>) -> bool,
    ) -> (usize, Vec<u64>) {
        let copies = |sent: Outbox| {
            sent.into_iter()
                .filter(|(to, message)| *to == 2 && matches!(message, Message::Replicate { .. }))
                .map(|(_, message)| message)
        };
        let mut most = unanswered_to_2(owner);
        let mut said = Vec::new();
        let mut going: std::collections::VecDeque<Message<Counts>> = copies(sent).collect();
        while let Some(copy) = going.pop_front() {
            if !keep(&copy) {
                continue;
            }
            let answers = replica.receive_built(1, copy, now);
            said.extend(said_held(&answers));
            for (to, answer) in answers {
                if to == 1 && matches!(answer, Message::Took { .. } | Message::Replicated { .. }) {
                    going.extend(copies(owner.receive_built(2, answer, now)));
                    most = most.max(unanswered_to_2(owner));
                }
            }
        }
        assert_agrees(owner);
        assert_agrees(replica);
        (most, said)
    }

    /// Every shard's schedule and bytes are what a walk of its keys gives.
    fn assert_agrees(node: &Node) {
        assert!(node.data.agrees(), "pod {}: {:?}", node.id(), node.data);
    }

    /// What `node` holds of `shard`, each key with its count.
    fn counts_of(node: &Node, shard: ShardId) -> BTreeMap<Key, u64> {
        assert_agrees(node);
        node.keys_of(shard)
            .into_iter()
            .map(|key| (key, node.count(key).unwrap_or(0)))
            .collect()
    }

    /// Whole copies of many parts go no faster than their parts are answered: never more than
    /// two unanswered to one replica across all the shards copied to it, the next sent as one
    /// is answered, until every shard is copied whole and said held.
    #[test]
    fn copies_of_many_parts_go_no_faster_than_their_answers() {
        let (mut owner, mut replica, sent) = owner_of_many_parts(10);
        let shards = owned_by_1(&owner);
        assert!(shards.len() >= 2, "too few shards of 1's: {shards:?}");
        let ahead = sent
            .iter()
            .filter(|(to, message)| *to == 2 && matches!(message, Message::Replicate { .. }))
            .count();
        assert_eq!(ahead, 2, "sent ahead of its answers: {sent:?}");
        let (most, said) = exchange(&mut owner, &mut replica, sent, ms(2), |_| true);
        assert_eq!(most, 2);
        assert_eq!(said.len(), shards.len(), "said held: {said:?}");
        for shard in shards {
            assert_eq!(counts_of(&replica, shard), counts_of(&owner, shard));
        }
        assert_eq!(unanswered_to_2(&owner), 0);
        assert!(owner.sending.keys().all(|(replica, _)| *replica != 2));
    }

    /// Whole copies each of one part go within the window as copies of many parts do (#610):
    /// an owner of many shards to copy to one replica sends two parts' worth ahead of their
    /// answers, not every shard at once, the next as one is said held, until every shard is
    /// copied and none is left going.
    #[test]
    fn whole_copies_of_one_part_go_no_faster_than_their_answers() {
        let (mut owner, mut replica, sent) = owner_copying_over(32, 2);
        let shards = owned_by_1(&owner);
        assert!(shards.len() >= 4, "too few shards of 1's: {shards:?}");
        let ahead = sent
            .iter()
            .filter(|(to, message)| *to == 2 && matches!(message, Message::Replicate { .. }))
            .count();
        assert_eq!(ahead, 2, "sent ahead of its answers: {sent:?}");
        let (most, said) = exchange(&mut owner, &mut replica, sent, ms(2), |_| true);
        assert_eq!(most, 2);
        assert_eq!(said.len(), shards.len(), "said held: {said:?}");
        for shard in shards {
            assert_eq!(counts_of(&replica, shard), counts_of(&owner, shard));
        }
        assert_eq!(unanswered_to_2(&owner), 0);
        assert!(owner.sending.keys().all(|(replica, _)| *replica != 2));
    }

    /// Keys changed behind a whole copy's parts, added and evicted ahead of them while it goes,
    /// leave its replica, once the copy and the changes after it are in, holding what the owner
    /// holds, the key evicted gone though the replica held it before.
    #[test]
    fn keys_changed_mid_copy_end_as_the_owner_holds_them() {
        let (mut owner, mut replica, sent) = owner_of_many_parts(10);
        let shard = owned_by_1(&owner)[0];
        let keys: Vec<Key> = owner.keys_of(shard).into_iter().collect();
        let added = (keys[9] + 1..)
            .find(|key| shard_of(*key, 8) == shard)
            .unwrap_or(0);
        replica.load(keys[9], Counts::of(7));
        let first = sent
            .iter()
            .find(|(to, message)| {
                *to == 2 && matches!(message, Message::Replicate { shard: copied, part: 0, .. } if *copied == shard)
            })
            .cloned();
        let Some((_, first)) = first else {
            panic!("no first part of shard {shard}: {sent:?}");
        };
        let answers = replica.receive_built(1, first, ms(2));
        owner.data.insert(shard, keys[0], Kept::new(Counts::of(9)));
        owner.data.insert(shard, added, Kept::new(Counts::of(4)));
        owner.data.remove(shard, keys[9]);
        owner
            .dirty
            .entry(shard)
            .or_default()
            .extend([keys[0], added, keys[9]]);
        let rest: Outbox = sent
            .into_iter()
            .filter(|(_, message)| {
                !matches!(message, Message::Replicate { shard: copied, part: 0, .. } if *copied == shard)
            })
            .chain(answers.into_iter().flat_map(|(_, answer)| owner.receive_built(2, answer, ms(2))))
            .collect();
        let _ = exchange(&mut owner, &mut replica, rest, ms(2), |_| true);
        assert_eq!(replica.count(keys[9]), None, "kept, evicted by the owner");
        let changes = owner.tick(ms(20));
        let _ = exchange(&mut owner, &mut replica, changes, ms(20), |_| true);
        assert_eq!(counts_of(&replica, shard), counts_of(&owner, shard));
        assert_eq!(replica.count(keys[0]), Some(9));
        assert_eq!(replica.count(added), Some(4));
    }

    /// The bytes of a part of a whole copy or of a copy in parts, by the store's count: none
    /// for any other message.
    fn paced_part(message: &Message<Counts>) -> Option<u64> {
        match message {
            Message::Replicate {
                after,
                part,
                more,
                entries,
                dropped,
                ..
            } if after.is_none() || *part > 0 || *more => Some(part_bytes(entries, dropped)),
            _ => None,
        }
    }

    /// Pod 1 owning its share of `shards` shards of 12 keys each among `members`, its whole
    /// copies three keys a part, at most two unanswered, paced at `parts` parts a second; each
    /// other member holding the table: what 1 sent once it had it, and a part's bytes.
    fn paced_owner(members: &[NodeId], shards: u16, parts: u64) -> (Node, Vec<Node>, Outbox, u64) {
        paced_owner_of(members, shards, 12, parts)
    }

    /// As [`paced_owner`], each shard holding `per` keys.
    fn paced_owner_of(
        members: &[NodeId],
        shards: u16,
        per: usize,
        parts: u64,
    ) -> (Node, Vec<Node>, Outbox, u64) {
        let mut config = config();
        config.shards = shards;
        config.part_bytes = 3 * Kept::new(Counts::of(1)).bytes();
        config.window_bytes = 2 * config.part_bytes;
        config.pace_bytes = parts.saturating_mul(config.part_bytes);
        let first = table::first(&named(members), shards, 2, 1);
        let peers = |id: NodeId| -> Vec<NodeId> {
            members
                .iter()
                .copied()
                .filter(|member| *member != id)
                .collect()
        };
        let mut owner = Node::new(1, address(1), config, peers(1));
        let owned: Vec<ShardId> = first.owned_by(1).collect();
        for shard in owned {
            for key in (0..)
                .filter(|key| shard_of(*key, shards) == shard)
                .take(per)
            {
                owner.load(key, Counts::of(1));
            }
        }
        let mut replicas = Vec::new();
        for id in peers(1) {
            let mut replica = Node::new(id, address(id), config, peers(id));
            let reply = Message::TableReply {
                table: first.clone(),
            };
            let _ = replica.receive_built(1, reply, ms(1));
            replicas.push(replica);
        }
        let sent = owner.receive_built(2, Message::TableReply { table: first }, ms(1));
        (owner, replicas, sent, config.part_bytes)
    }

    /// Runs `owner` for `millis` milliseconds from 2 ms, ticking each, what it sends each of
    /// `replicas` passed at once and their answers back, each saying the number of owners
    /// `say` gives for its replica in place of its own count, if any: the bytes of whole
    /// copies it sent each replica.
    fn run_paced(
        owner: &mut Node,
        replicas: &mut [Node],
        sent: Outbox,
        millis: u64,
        say: impl Fn(NodeId) -> Option<u32>,
    ) -> BTreeMap<NodeId, u64> {
        let mut bytes: BTreeMap<NodeId, u64> = BTreeMap::new();
        let mut going: std::collections::VecDeque<(NodeId, Message<Counts>)> = sent.into();
        for at in 0..millis {
            let now = ms(2 + at);
            going.extend(owner.tick(now));
            while let Some((to, message)) = going.pop_front() {
                let Some(replica) = replicas.iter_mut().find(|replica| replica.id() == to) else {
                    continue;
                };
                if let Some(part) = paced_part(&message) {
                    *bytes.entry(to).or_default() += part;
                }
                for (back, mut answer) in replica.receive_built(1, message, now) {
                    if back != 1 {
                        continue;
                    }
                    if let (
                        Some(said),
                        Message::Took { senders, .. } | Message::Replicated { senders, .. },
                    ) = (say(to), &mut answer)
                    {
                        *senders = said;
                    }
                    going.extend(owner.receive_built(to, answer, now));
                }
            }
        }
        bytes
    }

    /// Whole copies go at the pace, however fast their answers come: at 40 parts a second, 20
    /// parts' worth in half a second, give or take a part either way, where unpaced every part
    /// goes at once; and what it sent is what it counts sent (#616).
    #[test]
    fn whole_copies_go_at_the_pace() {
        let (mut owner, mut replicas, sent, part) = paced_owner(&[1, 2], 16, 40);
        let bytes = run_paced(&mut owner, &mut replicas, sent, 500, |_| None);
        let to_2 = bytes.get(&2).copied().unwrap_or(0);
        assert!(
            (19 * part..=21 * part).contains(&to_2),
            "{} parts' worth in 500 ms",
            to_2 / part
        );
        assert_eq!(owner.paced_bytes_sent(), to_2);
        assert_eq!(replicas[0].paced_bytes_taken(), to_2);
        let (mut owner, mut replicas, sent, part) = paced_owner(&[1, 2], 16, u64::MAX / 64);
        let all = 12 * u64::try_from(owned_by_1(&owner).len()).unwrap() / 3 * part;
        assert!(all > 30 * part, "too few to copy: {}", all / part);
        let bytes = run_paced(&mut owner, &mut replicas, sent, 2, |_| None);
        assert_eq!(bytes.get(&2).copied(), Some(all), "unpaced, all at once");
    }

    /// An owner sends a replica its share of the pace: the pace over the owners the replica
    /// says send it copies, four here, so 10 parts a second of 40, where it says itself one.
    #[test]
    fn a_replica_is_sent_the_pace_over_the_owners_it_says_send_it() {
        let (mut owner, mut replicas, sent, part) = paced_owner(&[1, 2], 16, 40);
        let bytes = run_paced(&mut owner, &mut replicas, sent, 500, |_| Some(4));
        let to_2 = bytes.get(&2).copied().unwrap_or(0);
        // The first part goes before any answer, at the share the table gives: all of it.
        assert!(
            (5 * part..=7 * part).contains(&to_2),
            "{} parts' worth in 500 ms",
            to_2 / part
        );
    }

    /// Until a replica says how many owners send it copies, or while it says none, its share
    /// is the pace over the owners its table names of its shards (#616); and an owner sends no
    /// more than the pace in all, however its replicas share it: 2, its shards' owners 1 and
    /// 3, gets half the pace; 3, saying it is sent by 1 alone, the rest.
    #[test]
    fn until_a_replica_says_its_share_is_over_its_shards_owners_and_the_pace_holds_in_all() {
        let (mut owner, mut replicas, sent, part) = paced_owner(&[1, 2, 3], 24, 40);
        let bytes = run_paced(&mut owner, &mut replicas, sent, 500, |to| {
            (to == 2).then_some(0)
        });
        let (to_2, to_3) = (
            bytes.get(&2).copied().unwrap_or(0),
            bytes.get(&3).copied().unwrap_or(0),
        );
        assert!(
            (9 * part..=11 * part).contains(&to_2),
            "{} parts' worth to 2 in 500 ms",
            to_2 / part
        );
        assert!(
            (19 * part..=21 * part).contains(&(to_2 + to_3)),
            "{} parts' worth in all in 500 ms",
            (to_2 + to_3) / part
        );
    }

    /// Parts sent again count against the pace as any part, though they go at once: two parts
    /// unanswered for 250 ms, lost on the way while all else gets through, go again, counted
    /// sent, the pace pushed on by them.
    #[test]
    fn parts_sent_again_count_against_the_pace() {
        let (mut owner, mut replicas, sent, part) = paced_owner(&[1, 2], 16, 40);
        let mut sent_at = Vec::new();
        let mut going: std::collections::VecDeque<(NodeId, Message<Counts>)> = sent.into();
        for at in 1..450 {
            let now = ms(at);
            if at > 1 {
                going.extend(owner.tick(now));
            }
            while let Some((to, message)) = going.pop_front() {
                if let Some(bytes) = paced_part(&message) {
                    sent_at.push((at, bytes));
                    continue;
                }
                if to == 2 {
                    for (back, answer) in replicas[0].receive_built(1, message, now) {
                        if back == 1 {
                            going.extend(owner.receive_built(2, answer, now));
                        }
                    }
                }
            }
        }
        let all = sent_at.iter().map(|(_, bytes)| bytes).sum::<u64>();
        assert_eq!(
            all,
            4 * part,
            "two parts, then the same two again: {sent_at:?}"
        );
        let again_at = sent_at[2].0;
        assert_eq!(sent_at[3].0, again_at, "both again at once: {sent_at:?}");
        assert_eq!(owner.paced_bytes_sent(), 4 * part);
        // Two parts' time, 25 ms each, from no further back than a cycle before they went.
        assert!(
            owner.paced_until >= ms(again_at) - ms(10) + ms(50),
            "pushed on by the parts sent again: {sent_at:?}"
        );
    }

    /// A copy that waited its turn at the pace is not sent again as soon as its first part goes:
    /// a part unanswered is sent again 250 ms after it went, not after its copy was made (#616:
    /// at the pace a replaced pod's copies waited seconds for their turn, each then sent twice,
    /// its pod taking in twice what it held).
    #[test]
    fn a_copy_waiting_its_turn_is_sent_again_only_once_its_part_has_waited() {
        // Copies of one part each, 20 parts a second: the second goes about 50 ms on, after its
        // copy was made with the first's, and none is answered.
        let (mut owner, mut replicas, sent, _) = paced_owner_of(&[1, 2], 16, 3, 20);
        let mut first: BTreeMap<ShardId, Time> = BTreeMap::new();
        let mut again: Vec<(ShardId, Time)> = Vec::new();
        let mut going: std::collections::VecDeque<(NodeId, Message<Counts>)> = sent.into();
        for at in 1..700 {
            let now = ms(at);
            if at > 1 {
                going.extend(owner.tick(now));
            }
            while let Some((to, message)) = going.pop_front() {
                if let Message::Replicate {
                    shard, after: None, ..
                } = &message
                {
                    if first.contains_key(shard) {
                        again.push((*shard, now));
                    } else {
                        first.insert(*shard, now);
                    }
                    continue;
                }
                if to == 2 {
                    for (back, answer) in replicas[0].receive_built(1, message, now) {
                        if back == 1 {
                            going.extend(owner.receive_built(2, answer, now));
                        }
                    }
                }
            }
        }
        assert!(first.len() >= 2, "too few copies went: {first:?}");
        assert!(!again.is_empty(), "none sent again");
        for (shard, at) in &again {
            let went = first[shard];
            assert!(
                at.saturating_sub(went) >= ms(250),
                "shard {shard} sent again {} ms after it went: {first:?} {again:?}",
                at.saturating_sub(went) / ms(1)
            );
        }
    }

    /// A replica says, in its answers, how many owners send it whole copies or copies in parts:
    /// those it took a part of one from within the slowest gap between one owner's parts at
    /// its share, `part_bytes` × its shards' owners (2 here) / the pace (100 parts a second):
    /// 20 ms. A copy of what changed counts no sender; what it took in of the rest is counted
    /// taken (#616).
    #[test]
    fn a_replica_says_how_many_owners_send_it_copies() {
        let mut config = config();
        config.part_bytes = Kept::new(Counts::of(1)).bytes();
        config.pace_bytes = 100 * config.part_bytes;
        let table = table::first(&named(&[1, 2, 3]), 4, 2, 1);
        let shard_of_owner = |owner| {
            (0..4)
                .find(|shard| table.owner(*shard) == Some(owner))
                .unwrap()
        };
        let (of_1, of_3) = (shard_of_owner(1), shard_of_owner(3));
        let mut replica = Node::new(2, address(2), config, [1, 3]);
        let _ = replica.receive_built(
            1,
            Message::TableReply {
                table: table.clone(),
            },
            ms(1),
        );
        let key_of = |shard| (0..).find(|key| shard_of(*key, 4) == shard).unwrap();
        let part = |shard, after: Option<u64>, number: u32, more: bool| Message::Replicate {
            shard,
            term: table.shards[usize::from(shard)].term,
            assignment: 1,
            after,
            version: 1,
            under: (0, 0),
            entries: vec![(key_of(shard), Kept::new(Counts::of(u64::from(number) + 1)))],
            dropped: Vec::new(),
            part: number,
            more,
        };
        let said = |out: &Outbox| -> Vec<u32> {
            out.iter()
                .filter_map(|(_, message)| match message {
                    Message::Took { senders, .. } | Message::Replicated { senders, .. } => {
                        Some(*senders)
                    }
                    _ => None,
                })
                .collect()
        };
        assert_eq!(
            said(&replica.receive_built(1, part(of_1, None, 0, true), ms(10))),
            [1]
        );
        assert_eq!(
            said(&replica.receive_built(3, part(of_3, None, 0, true), ms(11))),
            [2]
        );
        assert_eq!(
            said(&replica.receive_built(1, part(of_1, None, 1, true), ms(31))),
            [2],
            "within 20 ms"
        );
        assert_eq!(
            said(&replica.receive_built(1, part(of_1, None, 2, true), ms(32))),
            [1],
            "3 left out"
        );
        let changes = part(of_3, Some(1), 0, false);
        assert_eq!(
            said(&replica.receive_built(3, changes, ms(33))),
            [1],
            "a copy of changes"
        );
        assert_eq!(replica.paced_bytes_taken(), 4 * config.part_bytes);
    }

    /// Pod 2 holding shard `shard`'s whole copy from its owner, pod 1, numbered `version`, the
    /// shard's one key `key` at a count of 1.
    fn holding_from_1(version: u64) -> (Node, ShardId, Key) {
        let mut node = member();
        let table = node.committed().cloned().unwrap();
        let shard = (0..4).find(|shard| table.owner(*shard) == Some(1)).unwrap();
        let key = key_in(shard);
        let whole = Message::Replicate {
            shard,
            term: table.shards[usize::from(shard)].term,
            assignment: 1,
            after: None,
            version,
            under: node.committed_stamp(),
            entries: vec![(key, Kept::new(Counts::of(1)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        let _ = node.receive_built(1, whole, ms(2));
        (node, shard, key)
    }

    /// `table` with `shard` owned by `owner`, copied to `replicas`, under its next shard term,
    /// numbered on.
    fn failed_over(table: &Table, shard: ShardId, owner: NodeId, replicas: &[NodeId]) -> Table {
        let mut failed = table.clone();
        let entry = &mut failed.shards[usize::from(shard)];
        entry.owner = Some(owner);
        entry.replicas = replicas.to_vec();
        entry.term += 1;
        failed.version += 1;
        failed
    }

    /// What `out` tells `to` of `shard`: whole copies' and repairs' first parts, by what they
    /// follow, and the words to go on.
    fn told(out: &Outbox, to: NodeId, shard: ShardId) -> (Vec<Option<u64>>, Vec<u64>) {
        let mut copies = Vec::new();
        let mut go_on = Vec::new();
        for (sent_to, message) in out {
            match message {
                Message::Replicate {
                    shard: copied,
                    after,
                    part: 0,
                    ..
                } if *sent_to == to && *copied == shard => copies.push(*after),
                Message::Continue {
                    shard: told,
                    version,
                    ..
                } if *sent_to == to && *told == shard => go_on.push(*version),
                _ => {}
            }
        }
        (copies, go_on)
    }

    /// A replica says what it holds of a shard from the owner before the table's, that the new
    /// owner may go on from: told to go on, it holds the shard as that owner's copy and says so,
    /// and says it lacks nothing more; past what it held, by a copy that did not follow it, it
    /// says it holds nothing to go on from (#616).
    #[test]
    fn a_replica_says_what_it_holds_and_goes_on_when_told() {
        let (mut node, shard, _) = holding_from_1(3);
        let table = node.committed().cloned().unwrap();
        let failed = failed_over(&table, shard, 3, &[2]);
        let term = failed.shards[usize::from(shard)].term;
        let _ = node.receive_built(3, Message::TableReply { table: failed }, ms(3));
        let said = |out: &Outbox| -> Vec<Option<(NodeId, u64, u64)>> {
            out.iter()
                .flat_map(|(to, message)| match message {
                    Message::Lacking { lacked } if *to == 3 => lacked
                        .iter()
                        .filter(|(lacked, _, _)| *lacked == shard)
                        .map(|(_, _, held)| *held)
                        .collect(),
                    _ => Vec::new(),
                })
                .collect()
        };
        let out = node.tick(ms(200));
        assert_eq!(said(&out), [Some((1, 1, 3))], "{out:?}");
        let go_on = Message::Continue {
            shard,
            term,
            assignment: 7,
            version: 3,
            holding: (1, 1, 3),
        };
        let out = node.receive_built(3, go_on, ms(201));
        assert!(
            out.iter().any(|(to, message)| *to == 3
                && matches!(
                    message,
                    Message::Replicated {
                        version: 3,
                        assignment: 7,
                        ..
                    }
                )),
            "{out:?}"
        );
        assert_eq!(node.have.get(&shard), Some(&(3, term, 7, 3)));
        assert_eq!(said(&node.tick(ms(400))), Vec::new(), "lacking still");
        // A copy past what it holds, not following it: nothing to go on from.
        let (mut node, shard, key) = holding_from_1(3);
        let late = Message::Replicate {
            shard,
            term: 1,
            assignment: 1,
            after: Some(9),
            version: 10,
            under: node.committed_stamp(),
            entries: vec![(key, Kept::new(Counts::of(4)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        let _ = node.receive_built(1, late, ms(3));
        let failed = failed_over(&node.committed().cloned().unwrap(), shard, 3, &[2]);
        let _ = node.receive_built(3, Message::TableReply { table: failed }, ms(4));
        assert_eq!(said(&node.tick(ms(200))), [None], "past what it held");
    }

    /// A copy of a shard its owner sent before the table that took the replica off it,
    /// arriving after the replica applied that table, is refused, whether a copy of changes or
    /// a whole one: taken, its keys stayed until the next table the replica applied (#722). One
    /// sent under a later table, which may name the replica again, is still taken.
    #[test]
    fn a_copy_sent_before_the_replica_was_taken_off_is_refused() {
        for (case, after, later, kept) in [
            ("changes", Some(3), 0, false),
            ("whole", None, 0, false),
            ("changes under a later table", Some(3), 5, true),
        ] {
            let (mut node, shard, key) = holding_from_1(3);
            let table = node.committed().cloned().unwrap();
            let term = table.shards[usize::from(shard)].term;
            let mut off = table.clone();
            off.shards[usize::from(shard)].replicas = vec![3];
            off.version += 1;
            let _ = node.receive_built(1, Message::TableReply { table: off }, ms(3));
            assert!(node.keys_of(shard).is_empty(), "{case}: not dropped");
            let (generation, version) = table.stamp();
            let late = Message::Replicate {
                shard,
                term,
                assignment: 1,
                after,
                version: 4,
                under: (generation, version + later),
                entries: vec![(key, Kept::new(Counts::of(4)))],
                dropped: Vec::new(),
                part: 0,
                more: false,
            };
            let _ = node.receive_built(1, late, ms(4));
            assert_eq!(node.keys_of(shard).contains(&key), kept, "{case}");
        }
    }

    /// An owner that took a shard at a failover, from the owner it held it from, copies it
    /// whole at once only to a replica new to it: one saying it holds the same copy is told to go on from it,
    /// numbered as the new owner held it; one saying another, or nothing, is copied whole at
    /// once; one saying nothing for three heartbeats is copied whole then (#616).
    #[test]
    fn a_new_owner_goes_on_from_a_replica_holding_what_it_held() {
        for (held, goes_on) in [
            (Some((1, 1, 3)), true),
            (Some((1, 1, 2)), false),
            (Some((9, 1, 3)), false),
            (None, false),
        ] {
            let (mut node, shard, _) = holding_from_1(3);
            let table = node.committed().cloned().unwrap();
            let failed = failed_over(&table, shard, 2, &[3]);
            let term = failed.shards[usize::from(shard)].term;
            let out = node.receive_built(1, Message::TableReply { table: failed }, ms(3));
            let out = agreed(&mut node, out, ms(3));
            assert_eq!(told(&out, 3, shard), (Vec::new(), Vec::new()), "at once");
            let word = Message::Lacking {
                lacked: vec![(shard, term, held)],
            };
            let out = node.receive_built(3, word, ms(4));
            let out = agreed(&mut node, out, ms(4));
            let expected = if goes_on {
                (Vec::new(), vec![3])
            } else {
                (vec![None], Vec::new())
            };
            assert_eq!(told(&out, 3, shard), expected, "said {held:?}");
        }
        // A replica new to the shard holds nothing to go on from: copied whole at once.
        let (mut node, shard, _) = holding_from_1(3);
        let table = node.committed().cloned().unwrap();
        let failed = failed_over(&table, shard, 2, &[3, 4]);
        let out = node.receive_built(1, Message::TableReply { table: failed }, ms(3));
        let out = agreed(&mut node, out, ms(3));
        assert_eq!(told(&out, 4, shard), (vec![None], Vec::new()), "new to it");
        assert_eq!(
            told(&out, 3, shard),
            (Vec::new(), Vec::new()),
            "held it before"
        );
        let (mut node, shard, _) = holding_from_1(3);
        let table = node.committed().cloned().unwrap();
        let failed = failed_over(&table, shard, 2, &[3]);
        let _ = node.receive_built(1, Message::TableReply { table: failed }, ms(3));
        let early: Outbox = (4..250)
            .flat_map(|at| tick_agreed(&mut node, ms(at)))
            .collect();
        assert_eq!(
            told(&early, 3, shard).0,
            Vec::new(),
            "copied whole while it might say"
        );
        let late: Outbox = (250..500)
            .flat_map(|at| tick_agreed(&mut node, ms(at)))
            .collect();
        assert_eq!(told(&late, 3, shard).0, [None], "never copied whole");
    }

    /// A move's taker, once the owner, waits for the old owner's word of its replicas: then a
    /// replica saying it holds the old owner's copy from what that owner said it held on is
    /// told to go on, and repaired over the keys it had not said it held; one saying less is
    /// copied whole (#616).
    #[test]
    fn a_moves_taker_goes_on_from_what_the_old_owner_said_of_each_replica() {
        let (mut node, shard, key) = holding_from_1(3);
        let table = node.committed().cloned().unwrap();
        let mut moving = table.clone();
        moving.version = 2;
        moving.moves = vec![handing(shard, 2, moving.stamp())];
        let _ = node.receive_built(
            1,
            Message::TableReply {
                table: moving.clone(),
            },
            ms(3),
        );
        let Some(mut moved) = table::moved(&moving, shard, 2) else {
            panic!("not moved");
        };
        moved.version = 3;
        let term = moved.shards[usize::from(shard)].term;
        let replicas = moved.shards[usize::from(shard)].replicas.clone();
        assert!(
            replicas.contains(&1) && replicas.contains(&3),
            "{replicas:?}"
        );
        let out = node.receive_built(1, Message::TableReply { table: moved }, ms(4));
        let out = agreed(&mut node, out, ms(4));
        assert_eq!(told(&out, 3, shard), (Vec::new(), Vec::new()), "at once");
        let word = |held| Message::Lacking {
            lacked: vec![(shard, term, held)],
        };
        let out = node.receive_built(3, word(Some((1, 1, 3))), ms(5));
        let out = agreed(&mut node, out, ms(5));
        assert_eq!(
            told(&out, 3, shard),
            (Vec::new(), Vec::new()),
            "before the word"
        );
        let other = key_in_also(shard, key);
        let last = Message::Handoff {
            shard,
            term,
            entries: vec![(other, Kept::new(Counts::of(5)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
            behind: vec![(3, 2, vec![other]), (1, 4, Vec::new())],
        };
        let _ = node.receive_built(1, last, ms(6));
        let out = node.receive_built(3, word(Some((1, 1, 3))), ms(7));
        assert_eq!(told(&out, 3, shard), (Vec::new(), vec![3]));
        let assignment = node.assignments.get(&(shard, 3)).copied().unwrap();
        let held = Message::Replicated {
            shard,
            term,
            assignment,
            version: 3,
            senders: 0,
        };
        let out = node.receive_built(3, held, ms(8));
        let repaired = out.iter().any(|(to, message)| {
            *to == 3
                && matches!(message, Message::Replicate { after: Some(3), entries, .. }
                    if entries.iter().any(|(named, _)| *named == other))
        });
        assert!(repaired, "not repaired over what it lacked: {out:?}");
        let out = node.receive_built(1, word(Some((1, 1, 4))), ms(9));
        assert_eq!(told(&out, 1, shard), (Vec::new(), vec![3]), "the old owner");
        let out = node.receive_built(1, word(Some((1, 1, 2))), ms(10));
        let out = agreed(&mut node, out, ms(10));
        assert_eq!(
            told(&out, 1, shard),
            (vec![None], Vec::new()),
            "saying less: whole"
        );
    }

    /// Keys taken past its copy, from a copy of what changed that did not follow it, keep a
    /// new owner at a failover from going on from any replica, which would lack them: it copies
    /// whole at once. At a move they do not: the old owner names every key changed since each
    /// replica answered, so the taker still goes on from where each holds the shard (#616: under
    /// steady writes a pod caught up by repairs took such copies, and copied every shard moved
    /// back to it whole).
    #[test]
    fn keys_past_its_copy_keep_a_new_owner_from_going_on_at_a_failover_alone() {
        let past = |node: &mut Node, shard: ShardId, key: Key| {
            let late = Message::Replicate {
                shard,
                term: 1,
                assignment: 1,
                after: Some(9),
                version: 10,
                under: node.committed_stamp(),
                entries: vec![(key, Kept::new(Counts::of(4)))],
                dropped: Vec::new(),
                part: 0,
                more: false,
            };
            let _ = node.receive_built(1, late, ms(2));
        };
        let (mut node, shard, key) = holding_from_1(3);
        past(&mut node, shard, key);
        let table = node.committed().cloned().unwrap();
        let failed = failed_over(&table, shard, 2, &[3]);
        let out = node.receive_built(1, Message::TableReply { table: failed }, ms(3));
        let out = agreed(&mut node, out, ms(3));
        assert_eq!(told(&out, 3, shard), (vec![None], Vec::new()), "a failover");
        let (mut node, shard, key) = holding_from_1(3);
        past(&mut node, shard, key);
        let table = node.committed().cloned().unwrap();
        let mut moving = table.clone();
        moving.version = 2;
        moving.moves = vec![handing(shard, 2, moving.stamp())];
        let _ = node.receive_built(
            1,
            Message::TableReply {
                table: moving.clone(),
            },
            ms(3),
        );
        let Some(mut moved) = table::moved(&moving, shard, 2) else {
            panic!("not moved");
        };
        moved.version = 3;
        let term = moved.shards[usize::from(shard)].term;
        let out = node.receive_built(1, Message::TableReply { table: moved }, ms(4));
        let out = agreed(&mut node, out, ms(4));
        assert_eq!(
            told(&out, 3, shard),
            (Vec::new(), Vec::new()),
            "a move: at once"
        );
        let last = Message::Handoff {
            shard,
            term,
            entries: Vec::new(),
            dropped: Vec::new(),
            part: 0,
            more: false,
            behind: vec![(3, 3, vec![key])],
        };
        let _ = node.receive_built(1, last, ms(5));
        let word = Message::Lacking {
            lacked: vec![(shard, term, Some((1, 1, 3)))],
        };
        let out = node.receive_built(3, word, ms(6));
        assert_eq!(
            told(&out, 3, shard),
            (Vec::new(), vec![3]),
            "a move: goes on"
        );
    }

    /// `node`, pod 2, leased by heartbeats from pods 1 and 3 at 5 ms and from pod 3 alone at
    /// 300 ms: pod 1 unheard past `stop_serving` from 405 ms, its lease held until past 600 ms.
    fn owner_1_unheard(node: &mut Node) {
        for (from, at) in [(1, ms(5)), (3, ms(5)), (3, ms(300))] {
            let beat = Message::Heartbeat {
                term: 1,
                leader: Some(1),
                committed: node.committed_stamp(),
                fresh: false,
                sent: at,
                wall: 0,
                hears: vec![(1, at), (2, at), (3, at)],
                leased: true,
                lacking: Vec::new(),
            };
            let _ = node.receive_built(from, beat, at);
        }
    }

    /// A request decided from a copy: one more counted.
    fn decide(kept: &mut Kept<Counts>, _: Time) -> ((), Changed) {
        kept.value.add(0);
        ((), Changed::Whole)
    }

    /// Whether `out` repairs pod 3's copy numbered `after` over `key`.
    fn repairs(out: &Outbox, after: u64, key: Key) -> bool {
        out.iter().any(|(to, message)| {
            *to == 3
                && matches!(message, Message::Replicate { after: Some(from), entries, .. }
                    if *from == after && entries.iter().any(|(named, _)| *named == key))
        })
    }

    /// Keys a replica decided from its copy, its owner unheard, are copied to nobody
    /// (`update_copy`): taking the shard at the failover, it goes on from a replica holding the
    /// copy it held, and sends it those keys after, as a repair, which that replica lacks.
    #[test]
    fn a_new_owner_repairs_the_keys_it_decided_from_its_copy() {
        let (mut node, shard, key) = holding_from_1(3);
        owner_1_unheard(&mut node);
        let decided = key_in_also(shard, key);
        assert_eq!(node.update_copy(decided, ms(420), decide), Some(()));
        let table = node.committed().cloned().unwrap();
        let failed = failed_over(&table, shard, 2, &[3]);
        let term = failed.shards[usize::from(shard)].term;
        let out = node.receive_built(3, Message::TableReply { table: failed }, ms(421));
        let out = agreed(&mut node, out, ms(421));
        assert_eq!(told(&out, 3, shard), (Vec::new(), Vec::new()), "at once");
        let word = Message::Lacking {
            lacked: vec![(shard, term, Some((1, 1, 3)))],
        };
        let out = node.receive_built(3, word, ms(422));
        assert_eq!(told(&out, 3, shard), (Vec::new(), vec![3]), "not gone on");
        let assignment = node.assignments.get(&(shard, 3)).copied().unwrap();
        let held = Message::Replicated {
            shard,
            term,
            assignment,
            version: 3,
            senders: 0,
        };
        let out = node.receive_built(3, held, ms(423));
        assert!(repairs(&out, 3, decided), "the key it decided: {out:?}");
    }

    /// As at a failover, a move's taker that decided keys from its copy, its owner unheard,
    /// sends them with the keys the old owner named to each replica it goes on from.
    #[test]
    fn a_moves_taker_repairs_the_keys_it_decided_from_its_copy() {
        let (mut node, shard, key) = holding_from_1(3);
        owner_1_unheard(&mut node);
        let decided = key_in_also(shard, key);
        assert_eq!(node.update_copy(decided, ms(420), decide), Some(()));
        let table = node.committed().cloned().unwrap();
        let mut moving = table.clone();
        moving.version = 2;
        moving.moves = vec![handing(shard, 2, moving.stamp())];
        let _ = node.receive_built(
            3,
            Message::TableReply {
                table: moving.clone(),
            },
            ms(421),
        );
        let Some(mut moved) = table::moved(&moving, shard, 2) else {
            panic!("not moved");
        };
        moved.version = 3;
        let term = moved.shards[usize::from(shard)].term;
        let out = node.receive_built(3, Message::TableReply { table: moved }, ms(422));
        let _ = agreed(&mut node, out, ms(422));
        let last = Message::Handoff {
            shard,
            term,
            entries: Vec::new(),
            dropped: Vec::new(),
            part: 0,
            more: false,
            behind: vec![(3, 3, Vec::new())],
        };
        let _ = node.receive_built(1, last, ms(423));
        let word = Message::Lacking {
            lacked: vec![(shard, term, Some((1, 1, 3)))],
        };
        let out = node.receive_built(3, word, ms(424));
        assert_eq!(told(&out, 3, shard), (Vec::new(), vec![3]), "not gone on");
        let assignment = node.assignments.get(&(shard, 3)).copied().unwrap();
        let held = Message::Replicated {
            shard,
            term,
            assignment,
            version: 3,
            senders: 0,
        };
        let out = node.receive_built(3, held, ms(425));
        assert!(repairs(&out, 3, decided), "the key it decided: {out:?}");
    }

    /// A whole copy from the owner replaces what a replica decided from its copy, as the owner
    /// holds it: taking the shard at a failover after, it repairs nothing it decided before.
    #[test]
    fn keys_decided_from_a_copy_go_with_a_whole_copy_taken_after() {
        let (mut node, shard, key) = holding_from_1(3);
        owner_1_unheard(&mut node);
        let decided = key_in_also(shard, key);
        assert_eq!(node.update_copy(decided, ms(420), decide), Some(()));
        let table = node.committed().cloned().unwrap();
        let whole = Message::Replicate {
            shard,
            term: table.shards[usize::from(shard)].term,
            assignment: 2,
            after: None,
            version: 4,
            under: node.committed_stamp(),
            entries: vec![(key, Kept::new(Counts::of(1)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        let _ = node.receive_built(1, whole, ms(430));
        assert!(
            !node.keys_of(shard).contains(&decided),
            "kept past the whole copy"
        );
        let failed = failed_over(&table, shard, 2, &[3]);
        let term = failed.shards[usize::from(shard)].term;
        let out = node.receive_built(3, Message::TableReply { table: failed }, ms(431));
        let _ = agreed(&mut node, out, ms(431));
        let word = Message::Lacking {
            lacked: vec![(shard, term, Some((1, 1, 4)))],
        };
        let out = node.receive_built(3, word, ms(432));
        assert_eq!(told(&out, 3, shard), (Vec::new(), vec![4]), "not gone on");
        let assignment = node.assignments.get(&(shard, 3)).copied().unwrap();
        let held = Message::Replicated {
            shard,
            term,
            assignment,
            version: 4,
            senders: 0,
        };
        let out = node.receive_built(3, held, ms(433));
        assert!(
            !out.iter()
                .any(|(to, message)| *to == 3 && matches!(message, Message::Replicate { .. })),
            "repaired over a key the whole copy replaced: {out:?}"
        );
    }

    /// A shard dropped takes what the replica decided from its copy with it: nothing is kept
    /// for a shard it no longer holds.
    #[test]
    fn keys_decided_from_a_copy_go_with_their_shard() {
        let (mut node, shard, key) = holding_from_1(3);
        owner_1_unheard(&mut node);
        let decided = key_in_also(shard, key);
        assert_eq!(node.update_copy(decided, ms(420), decide), Some(()));
        assert!(node.decided.contains_key(&shard), "not kept");
        let mut off = node.committed().cloned().unwrap();
        off.shards[usize::from(shard)].replicas = vec![3];
        off.version += 1;
        let _ = node.receive_built(3, Message::TableReply { table: off }, ms(421));
        assert!(node.keys_of(shard).is_empty(), "not dropped");
        assert!(
            !node.decided.contains_key(&shard),
            "kept for a shard dropped"
        );
    }

    /// A key of `shard` other than `key`.
    fn key_in_also(shard: ShardId, key: Key) -> Key {
        (0..)
            .find(|other| shard_of(*other, 4) == shard && *other != key)
            .unwrap()
    }

    /// A part lost on the way holds up its copy, which is not sent whole again: 250 ms on, the
    /// parts unanswered go again, each over the keys it covered — a key of the part lost grown
    /// meanwhile past what a part cut afresh would take with it — and the copies go on to their
    /// end, no key between two parts.
    #[test]
    fn a_copy_with_a_part_lost_goes_on_from_that_part() {
        let (mut owner, mut replica, sent) = owner_of_many_parts(10);
        let shards = owned_by_1(&owner);
        let mut lost = None;
        let (_, said) = exchange(&mut owner, &mut replica, sent, ms(2), |copy| match copy {
            Message::Replicate {
                shard,
                part: 1,
                entries,
                ..
            } if lost.is_none() => {
                lost = Some((
                    *shard,
                    entries.iter().map(|(key, _)| *key).collect::<Vec<_>>(),
                ));
                false
            }
            _ => true,
        });
        let Some((shard, keys)) = lost else {
            panic!("no part lost");
        };
        assert!(said.len() < shards.len(), "every copy in, a part lost");
        let grown = keys[keys.len() - 1];
        owner.data.change(shard, grown, |kept| {
            kept.value.add(1);
            kept.value.add(2);
        });
        owner.dirty.entry(shard).or_default().insert(grown);
        // Ticked every 5 ms, its copies every 10: parts past the first going to 2 are parts
        // sent again, the grown key's change copy of one part besides.
        let mut again = Vec::new();
        for step in 1..=60 {
            let now = ms(2 + step * 5);
            let out = owner.tick(now);
            let to_2: Vec<(u32, bool)> = out
                .iter()
                .filter_map(|(to, message)| match message {
                    Message::Replicate { part, after, .. } if *to == 2 => {
                        Some((*part, after.is_none()))
                    }
                    _ => None,
                })
                .collect();
            assert!(
                !to_2.contains(&(0, true)),
                "sent whole again at {now}: {to_2:?}"
            );
            if to_2.iter().any(|(part, _)| *part > 0) {
                again.push(now);
            }
            let (most, _) = exchange(&mut owner, &mut replica, out, now, |_| true);
            assert!(most <= 2, "{most} unanswered");
        }
        assert!(
            again
                .first()
                .is_some_and(|at| (ms(252)..=ms(262)).contains(at)),
            "sent again at {again:?}"
        );
        for shard in shards {
            assert_eq!(counts_of(&replica, shard), counts_of(&owner, shard));
        }
        assert_eq!(unanswered_to_2(&owner), 0);
    }

    /// A part of a copy taken twice, sent again as its answer was lost, is answered again and
    /// changes nothing, the copy's last among them.
    #[test]
    fn a_part_taken_twice_is_answered_again() {
        let keys = keys_in_0(3);
        let entries: Vec<(Key, Kept<Counts>)> = keys
            .iter()
            .map(|key| (*key, Kept::new(Counts::of(5))))
            .collect();
        let parts = whole_in_parts(entries, 1);
        let mut node = member();
        let took = |out: &Outbox| -> Vec<u32> {
            out.iter()
                .filter_map(|(_, message)| match message {
                    Message::Took { part, .. } => Some(*part),
                    _ => None,
                })
                .collect()
        };
        assert_eq!(took(&node.receive_built(1, parts[0].1.clone(), ms(2))), [0]);
        assert_eq!(took(&node.receive_built(1, parts[1].1.clone(), ms(2))), [1]);
        assert_eq!(took(&node.receive_built(1, parts[1].1.clone(), ms(2))), [1]);
        assert_eq!(node.taking.get(&(0, 1)).map(|taken| taken.next), Some(2));
        let last = node.receive_built(1, parts[2].1.clone(), ms(2));
        assert_eq!((took(&last), said_held(&last)), (vec![2], vec![1]));
        let again = node.receive_built(1, parts[2].1.clone(), ms(3));
        assert_eq!((took(&again), said_held(&again)), (vec![2], vec![]));
        for key in keys {
            assert_eq!(node.count(key), Some(5));
        }
    }

    /// A copy's first part sent again after the parts after it were taken and answered keeps
    /// them: answered again, it starts nothing anew, and the copy goes on from where its owner,
    /// told of them, sends it — so that a part sent again and then lost holds nothing up.
    #[test]
    fn a_first_part_sent_again_keeps_the_parts_taken() {
        let keys = keys_in_0(4);
        let entries: Vec<(Key, Kept<Counts>)> = keys
            .iter()
            .map(|key| (*key, Kept::new(Counts::of(5))))
            .collect();
        let parts = whole_in_parts(entries, 1);
        let mut node = member();
        let took = |out: &Outbox| -> Vec<u32> {
            out.iter()
                .filter_map(|(_, message)| match message {
                    Message::Took { part, .. } => Some(*part),
                    _ => None,
                })
                .collect()
        };
        let _ = node.receive_built(1, parts[0].1.clone(), ms(2));
        let _ = node.receive_built(1, parts[1].1.clone(), ms(2));
        assert_eq!(took(&node.receive_built(1, parts[0].1.clone(), ms(3))), [1]);
        assert_eq!(took(&node.receive_built(1, parts[2].1.clone(), ms(4))), [2]);
        let last = node.receive_built(1, parts[3].1.clone(), ms(4));
        assert_eq!((took(&last), said_held(&last)), (vec![3], vec![1]));
    }

    /// Two copies of many parts under one number are two copies when they follow different
    /// copies, as a repair takes the number of the copy of changes before it: a part of the
    /// second, its first part lost, is not answered as taken from the first, which was taken
    /// whole, and the second, sent again from its first part, ends with the replica holding
    /// all it carries.
    #[test]
    fn a_copy_under_the_number_of_one_taken_is_taken_afresh() {
        let keys = keys_in_0(5);
        let copy = |after, entries: Vec<(Key, Kept<Counts>)>| {
            let mut parts = Vec::new();
            let whole = Message::Replicate {
                shard: 0,
                term: 1,
                assignment: 1,
                after,
                version: 2,
                under: (0, 0),
                entries,
                dropped: Vec::new(),
                part: 0,
                more: false,
            };
            send_in_parts(&mut parts, 2, whole, 1);
            parts
        };
        let counted = |keys: &[Key], count| -> Vec<(Key, Kept<Counts>)> {
            keys.iter()
                .map(|key| (*key, Kept::new(Counts::of(count))))
                .collect()
        };
        let took = |out: &Outbox| -> Vec<u32> {
            out.iter()
                .filter_map(|(_, message)| match message {
                    Message::Took { part, .. } => Some(*part),
                    _ => None,
                })
                .collect()
        };
        let mut node = member();
        // The changes, following a copy it never held: taken whole, not held.
        let changes = copy(Some(1), counted(&keys[..2], 5));
        assert_eq!(changes.len(), 2);
        for (_, part) in changes {
            let _ = node.receive_built(1, part, ms(2));
        }
        // The repair, all the shard holds, under the same number: its first part lost.
        let repair = copy(None, counted(&keys[2..], 7));
        assert_eq!(repair.len(), 3);
        let out = node.receive_built(1, repair[1].1.clone(), ms(3));
        assert_eq!(
            took(&out),
            Vec::<u32>::new(),
            "answered as the changes' part"
        );
        let mut said = Vec::new();
        for (index, (_, part)) in repair.into_iter().enumerate() {
            let out = node.receive_built(1, part, ms(4));
            assert_eq!(took(&out), [part_number(index)]);
            said.extend(said_held(&out));
        }
        assert_eq!(said, [2]);
        for key in &keys[2..] {
            assert_eq!(node.count(*key), Some(7));
        }
    }

    /// An answer to the parts of a copy that follows another than the copy going, under its
    /// number — a late answer to the copy of changes a repair took the number of — answers
    /// none of the copy going.
    #[test]
    fn an_answer_to_a_copy_under_the_same_number_answers_none_of_another() {
        let (mut owner, _, _) = owner_of_many_parts(10);
        let Some((shard, (term, assignment, after, version), part)) = owner
            .sending
            .iter()
            .find(|((replica, _), sending)| *replica == 2 && !sending.sent.is_empty())
            .and_then(|((_, shard), sending)| {
                let last = sending.sent.last()?.part;
                let copy = (
                    sending.term,
                    sending.assignment,
                    sending.after,
                    sending.version,
                );
                Some((*shard, copy, last))
            })
        else {
            panic!("no copy in parts going to 2");
        };
        assert_eq!(after, None, "a whole copy");
        let took = |after| Message::Took {
            shard,
            term,
            assignment,
            after,
            version,
            part,
            senders: 0,
        };
        let unanswered = |owner: &Node| -> Vec<u32> {
            owner
                .sending
                .get(&(2, shard))
                .map(|sending| sending.sent.iter().map(|sent| sent.part).collect())
                .unwrap_or_default()
        };
        let going = unanswered(&owner);
        let _ = owner.receive_built(2, took(Some(version - 1)), ms(2));
        assert_eq!(unanswered(&owner), going, "another copy's answer counted");
        let _ = owner.receive_built(2, took(None), ms(2));
        assert!(
            unanswered(&owner).iter().all(|sent| *sent > part),
            "its own answer not counted: {:?}",
            unanswered(&owner)
        );
    }

    /// A copy of one part coming between the parts of a copy of many leaves it to go on.
    #[test]
    fn a_copy_of_one_part_leaves_a_copy_in_parts_going() {
        let keys = keys_in_0(3);
        let entries: Vec<(Key, Kept<Counts>)> = keys
            .iter()
            .map(|key| (*key, Kept::new(Counts::of(5))))
            .collect();
        let parts = whole_in_parts(entries, 1);
        let mut node = member();
        let _ = node.receive_built(1, parts[0].1.clone(), ms(2));
        let changes = Message::Replicate {
            shard: 0,
            term: 1,
            assignment: 1,
            after: Some(1),
            version: 2,
            under: (0, 0),
            entries: vec![(keys[0], Kept::new(Counts::of(6)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        let _ = node.receive_built(1, changes, ms(2));
        let _ = node.receive_built(1, parts[1].1.clone(), ms(2));
        assert_eq!(
            said_held(&node.receive_built(1, parts[2].1.clone(), ms(2))),
            [1]
        );
    }

    /// A pod no table names, heard once and then not for two silences — gone, or restarted as
    /// a new one — is sent no more heartbeats; members unheard as long still are.
    #[test]
    fn a_pod_forgets_peers_no_table_names_once_long_unheard() {
        let mut node = member();
        let beat = Message::Heartbeat {
            term: 1,
            leader: None,
            committed: (0, 0),
            fresh: true,
            sent: ms(2),
            wall: 0,
            hears: Vec::new(),
            leased: true,
            lacking: Vec::new(),
        };
        let _ = node.receive_built(9, beat, ms(2));
        let sent_to = |out: &Outbox, to: NodeId| {
            out.iter()
                .any(|(peer, message)| *peer == to && matches!(message, Message::Heartbeat { .. }))
        };
        let early: Outbox = (1..=10).flat_map(|at| node.tick(ms(at * 100))).collect();
        assert!(sent_to(&early, 9), "a pod heard of late is a peer");
        let _ = (11..=13).flat_map(|at| node.tick(ms(at * 100))).count();
        let late: Outbox = (14..=20).flat_map(|at| node.tick(ms(at * 100))).collect();
        assert!(!sent_to(&late, 9), "still sent heartbeats");
        assert!(sent_to(&late, 1) && sent_to(&late, 3));
    }

    /// A heartbeat sent before the one it holds, arriving after it, changes nothing: what it
    /// echoes back is still the later one.
    #[test]
    fn a_heartbeat_arriving_after_a_later_one_is_ignored() {
        let mut node = member();
        let beat = |sent| Message::Heartbeat {
            term: 1,
            leader: None,
            committed: (0, 0),
            fresh: false,
            sent,
            wall: 0,
            hears: Vec::new(),
            leased: true,
            lacking: Vec::new(),
        };
        let _ = node.receive_built(1, beat(ms(50)), ms(10));
        let _ = node.receive_built(1, beat(ms(20)), ms(11));
        let out = node.tick(ms(12));
        let echoed = out.iter().find_map(|(to, message)| match message {
            Message::Heartbeat { hears, .. } if *to == 3 => hears
                .iter()
                .find(|(peer, _)| *peer == 1)
                .map(|(_, sent)| *sent),
            _ => None,
        });
        assert_eq!(echoed, Some(ms(50)));
    }

    /// A peer's wall clock is told from its heartbeat against the middle of the round trip its
    /// echo measures: one off by more than `skew_warning` is skewed, one within it is not, and
    /// a heartbeat over a round trip too long, or with no wall clock, tells nothing.
    #[test]
    fn a_peer_whose_wall_clock_is_off_by_more_than_the_warning_is_skewed() {
        let mut node = member();
        node.set_wall_offset(i64::try_from(ms(10_000)).unwrap());
        let beat = |sent, wall, echo| Message::Heartbeat {
            term: 1,
            leader: None,
            committed: (0, 0),
            fresh: false,
            sent,
            wall,
            hears: vec![(2, echo)],
            leased: true,
            lacking: Vec::new(),
        };
        let skew = |time: Time| i64::try_from(time).unwrap();
        // Its own heartbeat sent at 950 ms echoed at 1 s: its wall clock 10.975 s in between.
        let _ = node.receive_built(1, beat(ms(10), ms(11_275), ms(950)), ms(1_000));
        let _ = node.receive_built(3, beat(ms(10), ms(10_775), ms(950)), ms(1_000));
        assert_eq!(node.skewed(), BTreeMap::from([(1, skew(ms(300)))]));
        // A round trip of three heartbeats, and no wall clock, leave what it had.
        let _ = node.receive_built(1, beat(ms(20), ms(10_850), ms(700)), ms(1_000));
        let _ = node.receive_built(1, beat(ms(30), 0, ms(990)), ms(1_000));
        assert_eq!(node.skewed(), BTreeMap::from([(1, skew(ms(300)))]));
        // Back in step.
        let _ = node.receive_built(1, beat(ms(40), ms(11_095), ms(1_090)), ms(1_100));
        assert!(node.skewed().is_empty());
    }

    /// A table from the leader it follows is as good as a heartbeat: just given one, it grants
    /// no pre-vote against that leader, though no heartbeat of the leader's has reached it.
    #[test]
    fn a_pod_given_a_table_by_its_leader_grants_no_pre_vote() {
        let mut node = member();
        let mut table = node.committed().unwrap().clone();
        table.version += 1;
        let _ = node.receive_built(1, Message::Publish { table }, ms(1_000));
        let out = node.receive_built(
            3,
            Message::PreVote {
                term: 5,
                accepted: (5, 0),
            },
            ms(1_001),
        );
        assert!(
            matches!(
                out.as_slice(),
                [(3, Message::PreVoteReply { granted: false, .. })]
            ),
            "{out:?}"
        );
    }

    /// A table published as what changed from one the pod holds — committed, or accepted and
    /// not yet committed — is accepted and answered as the whole would be; changes from one it
    /// does not hold are taken for nothing.
    #[test]
    fn a_pod_takes_a_table_as_changes_from_one_it_holds() {
        let mut node = member();
        let committed = node.committed().unwrap().clone();
        let mut accepted = committed.clone();
        accepted.version += 1;
        accepted.shards[1].term += 1;
        let changes = |from: &Table, to: &Table| Message::PublishChanges {
            base: from.stamp(),
            changes: to.changes_from(from),
        };
        let acked = |out: &Outbox| {
            out.iter().find_map(|(_, message)| match message {
                Message::PublishAck { stamp } => Some(*stamp),
                _ => None,
            })
        };
        let out = node.receive_built(1, changes(&committed, &accepted), ms(10));
        assert_eq!(acked(&out), Some(accepted.stamp()));
        let mut next = accepted.clone();
        next.version += 1;
        next.shards[2].term += 1;
        let out = node.receive_built(1, changes(&accepted, &next), ms(11));
        assert_eq!(acked(&out), Some(next.stamp()), "from the table accepted");
        let mut elsewhere = committed.clone();
        elsewhere.version += 7;
        let mut after = elsewhere.clone();
        after.version += 1;
        let out = node.receive_built(1, changes(&elsewhere, &after), ms(12));
        assert_eq!(acked(&out), None, "from a table it never held");
        let _ = node.receive_built(
            1,
            Message::Commit {
                stamp: next.stamp(),
            },
            ms(13),
        );
        assert_eq!(node.committed(), Some(&next));
    }

    /// A naming overtaken: a pod named to form a generation that then hears of a later one never
    /// stands under the naming, within the time it would otherwise hold.
    #[test]
    fn a_naming_overtaken_by_a_later_generation_is_spent() {
        let mut node = Node::new(4, address(4), config(), [3, 5]);
        let form = Message::Form {
            generation: 1,
            voters: named(&[3, 4, 5]),
            latest: (0, 0),
        };
        let _ = node.receive_built(99, form, ms(1));
        let beat = Message::Heartbeat {
            term: first_term(2),
            leader: None,
            committed: (0, 0),
            fresh: false,
            sent: ms(1),
            wall: 0,
            hears: Vec::new(),
            leased: true,
            lacking: Vec::new(),
        };
        let _ = node.receive_built(3, beat, ms(1));
        let stood = (2..500).any(|at| {
            node.tick(ms(at))
                .iter()
                .any(|(_, message)| matches!(message, Message::StartJoin { .. }))
        });
        assert!(!stood, "stood under a naming overtaken");
    }

    /// A pod that has heard of a later generation than its table's stands in no ordinary
    /// election: its voting set would carry into the later generation's terms.
    #[test]
    fn an_outdated_pod_stands_in_no_ordinary_election() {
        let mut node = member();
        let beat = Message::Heartbeat {
            term: first_term(2),
            leader: None,
            committed: (0, 0),
            fresh: false,
            sent: ms(2),
            wall: 0,
            hears: Vec::new(),
            leased: true,
            lacking: Vec::new(),
        };
        let _ = node.receive_built(3, beat, ms(2));
        let asked = (3..3_000).any(|at| {
            node.tick(ms(at))
                .iter()
                .any(|(_, message)| matches!(message, Message::PreVote { .. }))
        });
        assert!(!asked, "an outdated pod asked for pre-votes");
    }

    /// A naming the control plane stops repeating lapses: named once and left alone for longer
    /// than a silence, a pod never stands; named again, it does.
    #[test]
    fn a_naming_not_repeated_lapses() {
        let mut node = Node::new(4, address(4), config(), [3, 5]);
        let form = Message::Form {
            generation: 1,
            voters: named(&[3, 4, 5]),
            latest: (0, 0),
        };
        let stands = |node: &mut Node, from: u64| {
            (from..from + 1_000).any(|at| {
                node.tick(ms(at))
                    .iter()
                    .any(|(_, message)| matches!(message, Message::StartJoin { .. }))
            })
        };
        let _ = node.receive_built(99, form.clone(), ms(1));
        assert!(!stands(&mut node, 700), "stood on a naming not repeated");
        let _ = node.receive_built(99, form, ms(1_800));
        assert!(stands(&mut node, 1_801));
    }

    /// A copy sent under an owner's table later than any this pod has applied — the owner a
    /// table ahead, naming it a replica — is kept through a table applied after that is behind
    /// still, though that table names it no copy: it said it holds the copy, and the owner may
    /// hand the shard to it on that word.
    #[test]
    fn a_copy_from_a_table_ahead_is_kept_through_one_behind() {
        let mut node = Node::new(2, address(2), config(), [1, 3, 4]);
        let members = named(&[1, 2, 3, 4]);
        let behind = table::first(&members, 4, 2, 1);
        let shard = 2;
        assert!(!behind.shards[usize::from(shard)].replicas.contains(&2));
        let _ = node.receive_built(
            1,
            Message::TableReply {
                table: behind.clone(),
            },
            ms(1),
        );
        let key = key_in(shard);
        let copy = Message::Replicate {
            shard,
            term: 2,
            assignment: 1,
            after: None,
            version: 1,
            under: (1, 9),
            entries: vec![(key, Kept::new(Counts::of(7)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        let said = node.receive_built(1, copy, ms(2));
        assert!(
            said.iter()
                .any(|(_, message)| matches!(message, Message::Replicated { .. })),
            "{said:?}"
        );
        let mut later = behind;
        later.version = 2;
        let _ = node.receive_built(3, Message::TableReply { table: later }, ms(3));
        assert_eq!(node.count(key), Some(7), "dropped what it said it holds");
    }

    /// One vote a term: a second candidate in the same term gets none.
    #[test]
    fn a_pod_votes_once_in_a_term() {
        let mut node = member();
        let accepted = node.accepted();
        let ask = Message::StartJoin { term: 5, accepted };
        let first = node.receive_built(1, ask.clone(), ms(2));
        assert!(
            matches!(first.as_slice(), [(1, Message::Join { term: 5, .. })]),
            "{first:?}"
        );
        let second = node.receive_built(3, ask, ms(3));
        assert!(second.is_empty(), "{second:?}");
        let later = node.receive_built(3, Message::StartJoin { term: 6, accepted }, ms(4));
        assert!(
            matches!(later.as_slice(), [(3, Message::Join { term: 6, .. })]),
            "{later:?}"
        );
    }

    /// A candidate behind the table a pod has accepted gets no vote, though the pod takes its
    /// term; one level with it does.
    #[test]
    fn a_pod_votes_for_no_candidate_behind_its_table() {
        let mut node = member();
        let accepted = node.accepted();
        let behind = (accepted.0, accepted.1 - 1);
        let ask = |term, accepted| Message::StartJoin { term, accepted };
        let refused = node.receive_built(1, ask(5, behind), ms(2));
        assert!(refused.is_empty(), "{refused:?}");
        assert_eq!(node.term(), 5);
        let level = node.receive_built(3, ask(6, accepted), ms(3));
        assert!(
            matches!(level.as_slice(), [(3, Message::Join { term: 6, .. })]),
            "{level:?}"
        );
    }

    /// Named to form a generation with pods one of which had a later table than any it has
    /// accepted, a pod never stands: formed from its table, the cluster would drop that pod's
    /// counts. Named with none later, it does.
    #[test]
    fn a_pod_named_behind_the_latest_table_does_not_stand_to_form() {
        let stands = |latest| {
            let mut node = Node::new(4, address(4), config(), [3, 5]);
            let form = Message::Form {
                generation: 2,
                voters: named(&[3, 4, 5]),
                latest,
            };
            let _ = node.receive_built(99, form, ms(1));
            (2..1_000).any(|at| {
                node.tick(ms(at))
                    .iter()
                    .any(|(_, message)| matches!(message, Message::StartJoin { .. }))
            })
        };
        assert!(
            !stands((first_term(1), 40)),
            "stood behind the latest table"
        );
        assert!(stands((0, 0)));
    }

    /// An owner asked to hand a shard on serves it while the taker catches up, and once it has,
    /// tells the leader and serves it still; the table naming the taker the owner, it stops,
    /// and sends the taker the changes it has not said it holds.
    #[test]
    fn an_owner_serves_a_shard_until_the_table_names_its_taker() {
        let mut node = member();
        let shard = (0..4).find(|shard| {
            node.committed()
                .is_some_and(|table| table.owner(*shard) == Some(2))
        });
        let shard = shard.unwrap_or(0);
        for peer in [1, 3] {
            let beat = Message::Heartbeat {
                term: 1,
                leader: Some(1),
                committed: (1, 1),
                fresh: false,
                sent: ms(5),
                wall: 0,
                hears: vec![(1, ms(5)), (2, ms(5)), (3, ms(5))],
                leased: true,
                lacking: Vec::new(),
            };
            let _ = node.receive_built(peer, beat, ms(5));
        }
        let mut moving = node.committed().cloned().unwrap();
        moving.version = 2;
        moving.moves = vec![handing(shard, 3, moving.stamp())];
        let _ = node.receive_built(
            1,
            Message::TableReply {
                table: moving.clone(),
            },
            ms(7),
        );
        assert!(
            node.serves(shard, ms(8)),
            "served while the taker catches up"
        );
        let assignment = node.assignments.get(&(shard, 3)).copied().unwrap_or(0);
        let version = node.versions.get(&shard).copied().unwrap_or(1);
        let caught_up = Message::Replicated {
            shard,
            term: 1,
            assignment,
            version,
            senders: 0,
        };
        let _ = node.receive_built(3, caught_up, ms(9));
        let out = node.tick(ms(30));
        assert!(
            out.iter()
                .any(|(to, message)| *to == 3 && matches!(message, Message::CaughtUp { .. })),
            "the taker never told: {out:?}"
        );
        assert!(
            node.serves(shard, ms(31)),
            "served until the table moves it"
        );
        let Some(moved) = table::moved(&moving, shard, 3) else {
            panic!("not moved");
        };
        let mut moved = moved;
        moved.version = 3;
        let out = node.receive_built(1, Message::TableReply { table: moved }, ms(32));
        assert!(
            !node.serves(shard, ms(33)),
            "served though its taker is the owner"
        );
        assert!(
            out.iter()
                .any(|(to, message)| *to == 3 && matches!(message, Message::Handoff { .. })),
            "the taker never sent the last changes: {out:?}"
        );
    }

    /// An owner fills a relocation's taker as it fills a move's, and tells it once caught up;
    /// the table putting the taker in the replaced replica's place, it copies to the taker on
    /// under the assignment it filled it under — not whole again, which would copy every
    /// relocated shard twice and set the taker back as long as that took — and no longer to the
    /// replica replaced (#699).
    #[test]
    fn an_owner_goes_on_copying_to_a_relocations_taker_once_it_is_a_replica() {
        let mut node = member();
        for peer in [1, 3] {
            let beat = Message::Heartbeat {
                term: 1,
                leader: Some(1),
                committed: (1, 1),
                fresh: false,
                sent: ms(5),
                wall: 0,
                hears: vec![(1, ms(5)), (2, ms(5)), (3, ms(5))],
                leased: true,
                lacking: Vec::new(),
            };
            let _ = node.receive_built(peer, beat, ms(5));
        }
        let mut asking = node.committed().cloned().unwrap();
        let shard = (0..4)
            .find(|shard| asking.owner(*shard) == Some(2))
            .unwrap();
        let replaced = asking.shards[usize::from(shard)].replicas[0];
        asking.members = named(&[1, 2, 3, 4]);
        asking.version = 3;
        let asking = table::relocate(&asking, shard, 4, replaced).unwrap();
        let _ = node.receive_built(
            1,
            Message::TableReply {
                table: asking.clone(),
            },
            ms(7),
        );
        let assignment = node.assignments.get(&(shard, 4)).copied().unwrap();
        let version = node.versions.get(&shard).copied().unwrap_or(1);
        let caught_up = Message::Replicated {
            shard,
            term: 1,
            assignment,
            version,
            senders: 0,
        };
        let _ = node.receive_built(4, caught_up, ms(9));
        let out = node.tick(ms(30));
        assert!(
            out.iter()
                .any(|(to, message)| *to == 4 && matches!(message, Message::CaughtUp { .. })),
            "the taker never told: {out:?}"
        );
        let Some(mut done) = table::handed_on(&asking, shard, 4, asking.stamp()) else {
            panic!("not relocated");
        };
        done.version = 4;
        let out = node.receive_built(1, Message::TableReply { table: done }, ms(32));
        assert!(node.serves(shard, ms(33)), "its owner still");
        assert_eq!(
            node.assignments.get(&(shard, 4)),
            Some(&assignment),
            "a new assignment for the taker"
        );
        assert!(
            !node.sending.contains_key(&(4, shard)),
            "the taker copied whole again: {out:?}"
        );
        assert!(!node.assignments.contains_key(&(shard, replaced)));
    }

    /// The replica a relocation replaces lets go of the shard once the table puts the taker in
    /// its place, as a replica taken off any shard does (#699).
    #[test]
    fn a_replica_relocated_away_lets_go_of_the_shard() {
        let mut node = member();
        let mut asking = node.committed().cloned().unwrap();
        let shard = (0..4)
            .find(|shard| asking.shards[usize::from(*shard)].replicas.contains(&2))
            .unwrap();
        let key = key_in(shard);
        node.load(key, Counts::of(3));
        assert_eq!(node.keys_of(shard).len(), 1);
        asking.members = named(&[1, 2, 3, 4]);
        asking.version = 3;
        let asking = table::relocate(&asking, shard, 4, 2).unwrap();
        let _ = node.receive_built(
            1,
            Message::TableReply {
                table: asking.clone(),
            },
            ms(7),
        );
        assert_eq!(node.keys_of(shard).len(), 1, "a replica until it is done");
        let Some(mut done) = table::handed_on(&asking, shard, 4, asking.stamp()) else {
            panic!("not relocated");
        };
        done.version = 4;
        let _ = node.receive_built(1, Message::TableReply { table: done }, ms(9));
        assert!(node.keys_of(shard).is_empty());
        assert_eq!(node.take_dropped().len(), 1, "handed out to be freed");
    }

    /// A replica updates its copy of a key only once it has not heard the shard's owner for
    /// `stop_serving`, holding its own lease, and marks nothing to copy; not a key of a shard
    /// it owns, nor once cut off.
    #[test]
    fn a_replica_updates_its_copy_only_with_the_owner_unheard_and_its_lease_held() {
        let mut node = member();
        let table = node.committed().cloned().unwrap();
        let theirs = (0..4).find(|shard| table.owner(*shard) == Some(1));
        let mine = (0..4).find(|shard| table.owner(*shard) == Some(2));
        let (Some(theirs), Some(mine)) = (theirs, mine) else {
            panic!("pods 1 and 2 do not both own a shard");
        };
        assert!(table.shards[usize::from(theirs)].replicas.contains(&2));
        let (key, own) = (key_in(theirs), key_in(mine));
        let beat = |node: &mut Node, from: NodeId, now: Time| {
            let beat = Message::Heartbeat {
                term: 1,
                leader: Some(1),
                committed: (1, 1),
                fresh: false,
                sent: now,
                wall: 0,
                hears: vec![(1, now), (2, now), (3, now)],
                leased: true,
                lacking: Vec::new(),
            };
            let _ = node.receive_built(from, beat, now);
        };
        let add = |kept: &mut Kept<Counts>, _| {
            kept.value.add(0);
            ((), Changed::Whole)
        };
        assert_eq!(node.update_copy(key, ms(2), add), None, "with no lease");
        beat(&mut node, 1, ms(5));
        beat(&mut node, 3, ms(5));
        assert_eq!(node.update_copy(key, ms(6), add), None, "its owner heard");
        // The owner unheard since, the third pod still heard: past `stop_serving` 415 ms on.
        beat(&mut node, 3, ms(300));
        assert_eq!(node.update_copy(key, ms(405), add), None, "400 ms unheard");
        assert_eq!(node.update_copy(key, ms(420), add), Some(()));
        assert_eq!(node.count(key), Some(1));
        assert!(
            !node.dirty.values().any(|keys| keys.contains(&key)),
            "a copy's change marked to copy"
        );
        assert_eq!(node.update_copy(own, ms(420), add), None, "a key it owns");
        // Cut off: no lease.
        assert_eq!(node.update_copy(key, ms(900), add), None, "cut off");
        assert_eq!(node.count(key), Some(1));
    }

    /// A replica decides from its copy for at most `silence` and `election_jitter` from the
    /// first it decides, its owner unheard, by when a failover has named another owner: one
    /// still named is heard by the others, and serves its keys. Heard again, then unheard past
    /// `stop_serving`, the owner's keys are decided afresh, for as long again.
    #[test]
    fn a_replica_decides_from_its_copy_for_at_most_a_failovers_length() {
        let mut node = member();
        let table = node.committed().cloned().unwrap();
        let shard = (0..4).find(|shard| table.owner(*shard) == Some(1)).unwrap();
        assert!(table.shards[usize::from(shard)].replicas.contains(&2));
        let key = key_in(shard);
        // Pod 3 heard every 300 ms, holding this pod's lease throughout.
        let beat = |node: &mut Node, from: NodeId, at: Time| {
            let beat = Message::Heartbeat {
                term: 1,
                leader: Some(1),
                committed: node.committed_stamp(),
                fresh: false,
                sent: at,
                wall: 0,
                hears: vec![(1, at), (2, at), (3, at)],
                leased: true,
                lacking: Vec::new(),
            };
            let _ = node.receive_built(from, beat, at);
        };
        beat(&mut node, 1, ms(5));
        beat(&mut node, 3, ms(5));
        beat(&mut node, 3, ms(300));
        assert_eq!(
            node.update_copy(key, ms(420), decide),
            Some(()),
            "the first"
        );
        beat(&mut node, 3, ms(600));
        beat(&mut node, 3, ms(900));
        beat(&mut node, 3, ms(1_200));
        assert_eq!(
            node.update_copy(key, ms(1_220), decide),
            Some(()),
            "800 ms on"
        );
        assert_eq!(
            node.update_copy(key, ms(1_221), decide),
            None,
            "past `silence` and `election_jitter` from the first"
        );
        assert_eq!(node.count(key), Some(2));
        beat(&mut node, 1, ms(1_300));
        beat(&mut node, 3, ms(1_300));
        assert_eq!(node.update_copy(key, ms(1_310), decide), None, "heard");
        beat(&mut node, 3, ms(1_600));
        assert_eq!(node.update_copy(key, ms(1_705), decide), Some(()), "afresh");
        beat(&mut node, 3, ms(1_900));
        beat(&mut node, 3, ms(2_200));
        beat(&mut node, 3, ms(2_500));
        assert_eq!(node.update_copy(key, ms(2_505), decide), Some(()));
        assert_eq!(node.update_copy(key, ms(2_506), decide), None);
        assert_eq!(node.count(key), Some(4));
    }

    /// When a replica first decided an owner's keys from its copy goes with that owner, once
    /// no table names it and it has gone unheard for two silences.
    #[test]
    fn when_a_replica_first_decided_an_owners_keys_goes_with_that_owner() {
        let mut node = member();
        owner_1_unheard(&mut node);
        let table = node.committed().cloned().unwrap();
        let shard = (0..4).find(|shard| table.owner(*shard) == Some(1)).unwrap();
        assert_eq!(node.update_copy(key_in(shard), ms(420), decide), Some(()));
        assert!(node.deciding.contains_key(&1), "not kept");
        // Pod 1 taken out, its shards failed over.
        let mut out = table.clone();
        out.members.remove(&1);
        out.voting.retain(|member| *member != 1);
        for entry in &mut out.shards {
            if entry.owner == Some(1) {
                entry.owner = Some(3);
                entry.term += 1;
            }
            entry
                .replicas
                .retain(|replica| *replica != 1 && Some(*replica) != entry.owner);
        }
        out.version += 1;
        let _ = node.receive_built(3, Message::TableReply { table: out }, ms(421));
        let _ = (5..=25).flat_map(|at| node.tick(ms(at * 100))).count();
        assert!(
            !node.deciding.contains_key(&1),
            "kept for an owner forgotten"
        );
    }

    /// A taker the table names the owner of a shard moved to it by plan serves it only once it
    /// has the old owner's last changes, at once if they came first — or, the old owner gone,
    /// after [`HANDOFF_WAIT`] cycles.
    #[test]
    fn a_taker_serves_only_once_it_has_the_last_changes() {
        let mut node = member();
        let table = node.committed().cloned().unwrap();
        let Some(shard) = (0..4).find(|shard| table.owner(*shard) == Some(1)) else {
            panic!("pod 1 owns nothing");
        };
        let lease = |node: &mut Node, now: Time| {
            for peer in [1, 3] {
                let beat = Message::Heartbeat {
                    term: 1,
                    leader: Some(1),
                    committed: node.committed_stamp(),
                    fresh: false,
                    sent: now,
                    wall: 0,
                    hears: vec![(1, now), (2, now), (3, now)],
                    leased: true,
                    lacking: Vec::new(),
                };
                let _ = node.receive_built(peer, beat, now);
            }
        };
        let mut moving = table;
        moving.version = 2;
        moving.moves = vec![handing(shard, 2, moving.stamp())];
        let _ = node.receive_built(
            1,
            Message::TableReply {
                table: moving.clone(),
            },
            ms(2),
        );
        let Some(mut moved) = table::moved(&moving, shard, 2) else {
            panic!("not moved");
        };
        moved.version = 3;
        let term = moved.shards[usize::from(shard)].term;
        let _ = node.receive_built(1, Message::TableReply { table: moved }, ms(3));
        lease(&mut node, ms(4));
        assert!(
            !node.serves(shard, ms(4)),
            "served without the last changes"
        );
        let last = Message::Handoff {
            shard,
            term,
            entries: vec![(key_in(shard), Kept::new(Counts::of(3)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
            behind: Vec::new(),
        };
        let _ = node.receive_built(1, last, ms(5));
        assert!(
            node.serves(shard, ms(5)),
            "not served with the last changes"
        );
        // Another, the last changes reaching it before the table naming it the owner: served
        // as soon as the table does.
        let mut early = member();
        let _ = early.receive_built(
            1,
            Message::TableReply {
                table: moving.clone(),
            },
            ms(2),
        );
        let Some(mut moved) = table::moved(early.committed().unwrap(), shard, 2) else {
            panic!("not moved");
        };
        moved.version = 3;
        let last = Message::Handoff {
            shard,
            term: moved.shards[usize::from(shard)].term,
            entries: vec![(key_in(shard), Kept::new(Counts::of(3)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
            behind: Vec::new(),
        };
        let _ = early.receive_built(1, last, ms(3));
        let _ = early.receive_built(1, Message::TableReply { table: moved }, ms(4));
        lease(&mut early, ms(5));
        assert!(early.serves(shard, ms(5)), "waited for what it had");
        // Another, further behind (#281): the last changes reaching it before it has the table
        // asking for the move, and a table between that does not name it yet applied first.
        // Served as soon as the table naming it the owner is, with them.
        let mut behind = member();
        let Some(mut between) = behind.committed().cloned() else {
            panic!("no table");
        };
        between.version = 2;
        let mut asking = between.clone();
        asking.version = 3;
        asking.moves = vec![handing(shard, 2, asking.stamp())];
        let Some(mut handed) = table::moved(&asking, shard, 2) else {
            panic!("not moved");
        };
        handed.version = 4;
        let last = Message::Handoff {
            shard,
            term: handed.shards[usize::from(shard)].term,
            entries: vec![(key_in(shard), Kept::new(Counts::of(3)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
            behind: Vec::new(),
        };
        let _ = behind.receive_built(1, last, ms(2));
        for (at, table) in [(3, between), (4, asking), (5, handed)] {
            let _ = behind.receive_built(1, Message::TableReply { table }, ms(at));
        }
        lease(&mut behind, ms(6));
        assert!(behind.serves(shard, ms(6)), "dropped what it had, behind");
        assert_eq!(behind.count(key_in(shard)), Some(3));
        // Another, its last changes never coming: served after the wait.
        let mut waiting = member();
        let _ = waiting.receive_built(1, Message::TableReply { table: moving }, ms(2));
        let Some(mut moved) = table::moved(waiting.committed().unwrap(), shard, 2) else {
            panic!("not moved");
        };
        moved.version = 3;
        let _ = waiting.receive_built(1, Message::TableReply { table: moved }, ms(3));
        lease(&mut waiting, ms(60));
        let _ = waiting.tick(ms(60));
        assert!(waiting.serves(shard, ms(60)), "never served without them");
    }

    /// Last changes that came first, under a term the tables then give the shard with another
    /// owner, are not kept: the move they were for was dropped, the shard handed elsewhere.
    #[test]
    fn last_changes_that_came_first_go_once_the_shard_is_handed_to_another() {
        let mut node = member();
        let Some(table) = node.committed().cloned() else {
            panic!("no table");
        };
        let Some(shard) = (0..4).find(|shard| table.owner(*shard) == Some(1)) else {
            panic!("pod 1 owns nothing");
        };
        let mut asking = table;
        asking.version = 2;
        asking.moves = vec![handing(shard, 3, asking.stamp())];
        let Some(mut elsewhere) = table::moved(&asking, shard, 3) else {
            panic!("not moved");
        };
        elsewhere.version = 3;
        let last = Message::Handoff {
            shard,
            term: elsewhere.shards[usize::from(shard)].term,
            entries: vec![(key_in(shard), Kept::new(Counts::of(3)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
            behind: Vec::new(),
        };
        let _ = node.receive_built(1, last, ms(2));
        let _ = node.receive_built(1, Message::TableReply { table: asking }, ms(3));
        assert!(
            node.handed_in.contains_key(&shard),
            "dropped before its table"
        );
        let _ = node.receive_built(1, Message::TableReply { table: elsewhere }, ms(4));
        assert!(
            !node.handed_in.contains_key(&shard),
            "kept, the shard handed to another"
        );
    }

    /// A move's word of its other replicas, come with its last changes before the table naming
    /// the taker the owner, goes with them once the tables hand the shard to another: the move
    /// dropped, a later failover to the pod is no move. It goes on from a replica only at the
    /// copy it holds itself, as at any failover, and copies whole one a copy behind, not going
    /// on from where the old owner said that replica held the shard before the move.
    #[test]
    fn a_moves_word_of_its_replicas_goes_once_the_shard_is_handed_to_another() {
        for (said, expected) in [(4, (vec![None], Vec::new())), (5, (Vec::new(), vec![5]))] {
            let (mut node, shard, key) = holding_from_1(3);
            let table = node.committed().cloned().unwrap();
            let mut moving = table.clone();
            moving.version = 2;
            moving.moves = vec![handing(shard, 2, moving.stamp())];
            let _ = node.receive_built(
                1,
                Message::TableReply {
                    table: moving.clone(),
                },
                ms(3),
            );
            let Some(mut moved) = table::moved(&moving, shard, 2) else {
                panic!("not moved");
            };
            moved.version = 3;
            let other = key_in_also(shard, key);
            let last = Message::Handoff {
                shard,
                term: moved.shards[usize::from(shard)].term,
                entries: vec![(other, Kept::new(Counts::of(5)))],
                dropped: Vec::new(),
                part: 0,
                more: false,
                behind: vec![(3, 2, vec![other])],
            };
            let _ = node.receive_built(1, last, ms(4));
            // Cut off before it applied the table naming it the owner, the shard failed back
            // over to pod 1, this pod catches up straight to that table, a replica still, and
            // is copied to under it.
            let back = failed_over(&moved, shard, 1, &[2, 3]);
            let term = back.shards[usize::from(shard)].term;
            let _ = node.receive_built(
                1,
                Message::TableReply {
                    table: back.clone(),
                },
                ms(5),
            );
            let whole = Message::Replicate {
                shard,
                term,
                assignment: 1,
                after: None,
                version: 5,
                under: node.committed_stamp(),
                entries: vec![
                    (key, Kept::new(Counts::of(1))),
                    (other, Kept::new(Counts::of(5))),
                ],
                dropped: Vec::new(),
                part: 0,
                more: false,
            };
            let _ = node.receive_built(1, whole, ms(6));
            // Pod 1 gone: the shard fails over to this pod.
            let over = failed_over(&back, shard, 2, &[3]);
            let over_term = over.shards[usize::from(shard)].term;
            let out = node.receive_built(3, Message::TableReply { table: over }, ms(7));
            let out = agreed(&mut node, out, ms(7));
            assert_eq!(told(&out, 3, shard), (Vec::new(), Vec::new()), "at once");
            let word = Message::Lacking {
                lacked: vec![(shard, over_term, Some((1, term, said)))],
            };
            let out = node.receive_built(3, word, ms(8));
            let out = agreed(&mut node, out, ms(8));
            assert_eq!(told(&out, 3, shard), expected, "said copy {said}");
        }
    }

    /// A move's word of its other replicas, come with its last changes before the table naming
    /// the taker the owner, is kept through the tables before it that name the pod the taker:
    /// once named the owner, it goes on from where the old owner said a replica held the shard
    /// (#616).
    #[test]
    fn a_moves_word_of_its_replicas_come_first_is_kept_until_the_table_naming_the_owner() {
        let (mut node, shard, key) = holding_from_1(3);
        let table = node.committed().cloned().unwrap();
        let mut moving = table.clone();
        moving.version = 2;
        moving.moves = vec![handing(shard, 2, moving.stamp())];
        let _ = node.receive_built(
            1,
            Message::TableReply {
                table: moving.clone(),
            },
            ms(3),
        );
        let Some(mut moved) = table::moved(&moving, shard, 2) else {
            panic!("not moved");
        };
        moved.version = 4;
        let term = moved.shards[usize::from(shard)].term;
        let other = key_in_also(shard, key);
        let last = Message::Handoff {
            shard,
            term,
            entries: vec![(other, Kept::new(Counts::of(5)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
            behind: vec![(3, 2, vec![other])],
        };
        let _ = node.receive_built(1, last, ms(4));
        let mut between = moving;
        between.version = 3;
        let _ = node.receive_built(1, Message::TableReply { table: between }, ms(5));
        let _ = node.tick(ms(6));
        let out = node.receive_built(1, Message::TableReply { table: moved }, ms(7));
        let out = agreed(&mut node, out, ms(7));
        assert_eq!(told(&out, 3, shard), (Vec::new(), Vec::new()), "at once");
        let word = Message::Lacking {
            lacked: vec![(shard, term, Some((1, 1, 3)))],
        };
        let out = node.receive_built(3, word, ms(8));
        assert_eq!(told(&out, 3, shard), (Vec::new(), vec![3]), "the word lost");
    }

    /// A taker a round trip away, every copy answered 120 ms after it went — twelve cycles,
    /// past `CAUGHT_UP` copies — under a write every cycle: it is told it caught up, as one
    /// close by is, the copies on their way not held against it. Its answers stopping, it is
    /// told no more once its oldest copy unanswered is older than its round trip and
    /// `CAUGHT_UP` cycles.
    #[test]
    fn a_taker_a_round_trip_away_under_steady_writes_is_told_it_caught_up() {
        let trip = ms(120);
        let lease = |node: &mut Node, now: Time| {
            for peer in [1, 3] {
                let beat = Message::Heartbeat {
                    term: 1,
                    leader: Some(1),
                    committed: node.committed_stamp(),
                    fresh: false,
                    sent: now,
                    wall: 0,
                    hears: vec![(1, now), (2, now), (3, now)],
                    leased: true,
                    lacking: Vec::new(),
                };
                let _ = node.receive_built(peer, beat, now);
            }
        };
        let mut owner = member();
        let table = owner.committed().cloned().unwrap();
        let Some(shard) = (0..4).find(|shard| table.owner(*shard) == Some(2)) else {
            panic!("pod 2 owns nothing");
        };
        let key = key_in(shard);
        lease(&mut owner, ms(2));
        let mut moving = table;
        moving.version = 2;
        moving.moves = vec![handing(shard, 3, moving.stamp())];
        let _ = owner.receive_built(1, Message::TableReply { table: moving }, ms(3));
        let stop = ms(800);
        let mut answers: Vec<(Time, Message<Counts>)> = Vec::new();
        let mut told = Vec::new();
        for step in 1..150_u64 {
            let now = ms(3) + step * owner.config.cycle;
            lease(&mut owner, now);
            let due: Vec<Message<Counts>> = answers
                .iter()
                .filter(|(at, _)| *at <= now)
                .map(|(_, answer)| answer.clone())
                .collect();
            answers.retain(|(at, _)| *at > now);
            for answer in due {
                let _ = owner.receive_built(3, answer, now);
            }
            let _ = owner.update(key, now, |kept, _| {
                kept.value.add(1);
                kept.forget_at = Time::MAX;
                ((), Changed::Whole)
            });
            for (to, message) in tick_agreed(&mut owner, now) {
                match message {
                    Message::Replicate {
                        term,
                        assignment,
                        version,
                        more: false,
                        ..
                    } if to == 3 && now < stop => {
                        let answer = Message::Replicated {
                            shard,
                            term,
                            assignment,
                            version,
                            senders: 0,
                        };
                        answers.push((now + trip, answer));
                    }
                    Message::CaughtUp { .. } if to == 3 => told.push(now),
                    _ => {}
                }
            }
        }
        assert!(
            told.first().is_some_and(|first| *first < stop),
            "never told while answering: {told:?}"
        );
        let quiet = stop + trip + owner.config.cycle * (CAUGHT_UP as u64 + HANDOFF_AGAIN + 1);
        assert!(
            told.iter().all(|at| *at < quiet),
            "told after its answers stopped: {told:?}"
        );
    }

    /// A taker that answers its whole copy only after a dozen cycles of writes is not caught
    /// up on that answer: what changed meanwhile, kept as one record behind the copy, counts
    /// as the cycles it spans, not as one copy. Once the repair after the copy is answered, it
    /// is.
    #[test]
    fn a_taker_answering_its_whole_copy_late_is_caught_up_once_repaired() {
        let lease = |node: &mut Node, now: Time| {
            for peer in [1, 3] {
                let beat = Message::Heartbeat {
                    term: 1,
                    leader: Some(1),
                    committed: node.committed_stamp(),
                    fresh: false,
                    sent: now,
                    wall: 0,
                    hears: vec![(1, now), (2, now), (3, now)],
                    leased: true,
                    lacking: Vec::new(),
                };
                let _ = node.receive_built(peer, beat, now);
            }
        };
        let answer = |message: &Message<Counts>, shard| match message {
            Message::Replicate {
                term,
                assignment,
                version,
                more: false,
                ..
            } => Some(Message::Replicated {
                shard,
                term: *term,
                assignment: *assignment,
                version: *version,
                senders: 0,
            }),
            _ => None,
        };
        // One replica a shard, so that a shard of pod 2's has a peer that does not copy it.
        let mut owner = Node::new(2, address(2), config(), [1, 3]);
        let first = table::first(&named(&[1, 2, 3]), 4, 1, 1);
        let _ = owner.receive_built(1, Message::TableReply { table: first }, ms(1));
        let table = owner.committed().cloned().unwrap();
        // A taker that does not copy the shard yet, so that it takes it whole.
        let Some((shard, taker)) = (0..4)
            .filter(|shard| table.owner(*shard) == Some(2))
            .find_map(|shard| {
                let copies = copies_to(&table, shard);
                [1, 3]
                    .into_iter()
                    .find(|pod| !copies.contains(pod))
                    .map(|pod| (shard, pod))
            })
        else {
            panic!("pod 2 owns no shard a peer does not copy");
        };
        let told = |out: &Outbox| {
            out.iter()
                .any(|(to, message)| *to == taker && matches!(message, Message::CaughtUp { .. }))
        };
        let key = key_in(shard);
        lease(&mut owner, ms(2));
        let mut moving = table;
        moving.version = 2;
        moving.moves = vec![handing(shard, taker, moving.stamp())];
        let whole_in = |out: &Outbox| {
            out.iter().find_map(|(to, message)| {
                let whole = matches!(message, Message::Replicate { after: None, .. });
                (*to == taker && whole)
                    .then(|| answer(message, shard))
                    .flatten()
            })
        };
        let sent = owner.receive_built(1, Message::TableReply { table: moving }, ms(3));
        let mut whole = whole_in(&agreed(&mut owner, sent, ms(3)));
        let cycle = owner.config.cycle;
        let at = |step: u64| ms(3) + step * cycle;
        for step in 1..=12 {
            lease(&mut owner, at(step));
            let _ = owner.update(key, at(step), |kept, _| {
                kept.value.add(1);
                kept.forget_at = Time::MAX;
                ((), Changed::Whole)
            });
            let out = owner.tick(at(step));
            assert!(!told(&out), "told before its whole copy was answered");
            whole = whole.or_else(|| whole_in(&out));
        }
        let Some(whole) = whole else {
            panic!("no whole copy to the taker");
        };
        let _ = owner.receive_built(taker, whole, at(13));
        // The repair goes once it has been behind `REPAIR_AFTER` cycles.
        let repaired = 13 + REPAIR_AFTER + 2;
        let mut repair = None;
        for step in 13..=repaired {
            lease(&mut owner, at(step));
            let out = owner.tick(at(step));
            assert!(
                !told(&out),
                "told it caught up, a dozen cycles' changes unanswered"
            );
            repair = repair.or_else(|| {
                out.iter().find_map(|(to, message)| {
                    let repair = matches!(message, Message::Replicate { after: Some(_), .. });
                    (*to == taker && repair)
                        .then(|| answer(message, shard))
                        .flatten()
                })
            });
        }
        let Some(repair) = repair else {
            panic!("no repair after the whole copy");
        };
        let _ = owner.receive_built(taker, repair, at(repaired + 1));
        let caught_up = (repaired + 1..=repaired + 5).any(|step| {
            lease(&mut owner, at(step));
            told(&owner.tick(at(step)))
        });
        assert!(caught_up, "never told once the repair was answered");
    }

    /// The handoff's waits are five copy cycles, as long as the cycle is configured: at a
    /// cycle of 20 ms, an owner whose taker has caught up tells it so again every 100 ms, and
    /// a taker named the owner, the old owner's last changes never coming, serves after 100
    /// ms — not the defaults' 50 ms.
    #[test]
    fn a_handoffs_waits_are_five_cycles() {
        let mut config = config();
        config.cycle = ms(20);
        let lease = |node: &mut Node, now: Time| {
            for peer in [1, 3] {
                let beat = Message::Heartbeat {
                    term: 1,
                    leader: Some(1),
                    committed: node.committed_stamp(),
                    fresh: false,
                    sent: now,
                    wall: 0,
                    hears: vec![(1, now), (2, now), (3, now)],
                    leased: true,
                    lacking: Vec::new(),
                };
                let _ = node.receive_built(peer, beat, now);
            }
        };
        // An owner, its taker caught up, the table never moving the shard.
        let mut owner = member_under(config);
        let table = owner.committed().cloned().unwrap();
        let Some(shard) = (0..4).find(|shard| table.owner(*shard) == Some(2)) else {
            panic!("pod 2 owns nothing");
        };
        lease(&mut owner, ms(5));
        let mut moving = table.clone();
        moving.version = 2;
        moving.moves = vec![handing(shard, 3, moving.stamp())];
        let _ = owner.receive_built(1, Message::TableReply { table: moving }, ms(7));
        let caught_up = Message::Replicated {
            shard,
            term: 1,
            assignment: owner.assignments.get(&(shard, 3)).copied().unwrap_or(0),
            version: owner.versions.get(&shard).copied().unwrap_or(1),
            senders: 0,
        };
        let _ = owner.receive_built(3, caught_up, ms(9));
        let told: Vec<Time> = (10..600)
            .map(ms)
            .filter(|now| {
                lease(&mut owner, *now);
                owner
                    .tick(*now)
                    .iter()
                    .any(|(to, message)| *to == 3 && matches!(message, Message::CaughtUp { .. }))
            })
            .collect();
        assert!(told.len() >= 3, "told at {told:?}");
        for pair in told.windows(2) {
            let apart = pair[1] - pair[0];
            assert!(
                (ms(100)..=ms(120)).contains(&apart),
                "told {apart} ns apart: {told:?}"
            );
        }
        // A taker named the owner, the last changes never coming.
        let mut taker = member_under(config);
        let Some(shard) = (0..4).find(|shard| table.owner(*shard) == Some(1)) else {
            panic!("pod 1 owns nothing");
        };
        let mut moving = table;
        moving.version = 2;
        moving.moves = vec![handing(shard, 2, moving.stamp())];
        let _ = taker.receive_built(1, Message::TableReply { table: moving }, ms(2));
        let Some(mut moved) = table::moved(taker.committed().unwrap(), shard, 2) else {
            panic!("not moved");
        };
        moved.version = 3;
        let _ = taker.receive_built(1, Message::TableReply { table: moved }, ms(3));
        let served = (4..300).map(ms).find(|now| {
            lease(&mut taker, *now);
            let _ = taker.tick(*now);
            taker.serves(shard, *now)
        });
        assert!(
            served.is_some_and(|at| (ms(103)..=ms(125)).contains(&at)),
            "served at {served:?}"
        );
    }

    /// A taker named the owner, waiting for the old owner's last changes, does not hand the
    /// shard on, though the table already asks it to: arriving under a shard term since moved
    /// on, the last changes would be refused, and their counts lost. Once they are in, it does.
    #[test]
    fn a_shard_waited_for_is_not_handed_on() {
        let mut node = member();
        let table = node.committed().cloned().unwrap();
        let Some(shard) = (0..4).find(|shard| table.owner(*shard) == Some(1)) else {
            panic!("pod 1 owns nothing");
        };
        let lease = |node: &mut Node, now: Time| {
            for peer in [1, 3] {
                let beat = Message::Heartbeat {
                    term: 1,
                    leader: Some(1),
                    committed: node.committed_stamp(),
                    fresh: false,
                    sent: now,
                    wall: 0,
                    hears: vec![(1, now), (2, now), (3, now)],
                    leased: true,
                    lacking: Vec::new(),
                };
                let _ = node.receive_built(peer, beat, now);
            }
        };
        let mut moving = table;
        moving.version = 2;
        moving.moves = vec![handing(shard, 2, moving.stamp())];
        let _ = node.receive_built(
            1,
            Message::TableReply {
                table: moving.clone(),
            },
            ms(2),
        );
        let Some(mut moved) = table::moved(&moving, shard, 2) else {
            panic!("not moved");
        };
        moved.version = 3;
        let term = moved.shards[usize::from(shard)].term;
        let mut onward = moved.clone();
        let _ = node.receive_built(1, Message::TableReply { table: moved }, ms(3));
        onward.version = 4;
        onward.moves = vec![handing(shard, 3, onward.stamp())];
        let _ = node.receive_built(1, Message::TableReply { table: onward }, ms(4));
        lease(&mut node, ms(5));
        // Pod 3, a replica already, holds all the shard does: caught up at once.
        let assignment = node.assignments.get(&(shard, 3)).copied().unwrap_or(0);
        let version = node.versions.get(&shard).copied().unwrap_or(1);
        let said = Message::Replicated {
            shard,
            term,
            assignment,
            version,
            senders: 0,
        };
        let _ = node.receive_built(3, said, ms(5));
        let hands_on = |out: &Outbox| {
            out.iter().any(|(to, message)| {
                *to == 3
                    && matches!(message, Message::CaughtUp { shard: moving, .. } if *moving == shard)
            })
        };
        let early: Outbox = (6..20).flat_map(|at| node.tick(ms(at))).collect();
        assert!(!hands_on(&early), "handed on while waiting: {early:?}");
        let last = Message::Handoff {
            shard,
            term,
            entries: vec![(key_in(shard), Kept::new(Counts::of(3)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
            behind: Vec::new(),
        };
        let _ = node.receive_built(1, last, ms(20));
        lease(&mut node, ms(21));
        let later: Outbox = (21..40).flat_map(|at| node.tick(ms(at))).collect();
        assert!(hands_on(&later), "never handed on: {later:?}");
    }

    /// Pod 1 holding the first table of 1, 2 and 3, a shard of its own copied to 2, and the
    /// whole copy it sent 2 once 2 said it had room for it: its shard, the copy's assignment
    /// and number.
    fn owner_copying_to_2() -> (Node, ShardId, u64, u64) {
        owner_copying_to_2_under(config())
    }

    fn owner_copying_to_2_under(config: Config) -> (Node, ShardId, u64, u64) {
        let mut owner = Node::new(1, address(1), config, [2, 3]);
        let members = named(&[1, 2, 3]);
        let first = table::first(&members, 4, 2, 1);
        let Some(shard) = (0..4).find(|shard| {
            first.owner(*shard) == Some(1)
                && first.shards[usize::from(*shard)].replicas.contains(&2)
        }) else {
            panic!("no shard of 1 copied to 2");
        };
        let sent = owner.receive_built(2, Message::TableReply { table: first }, ms(1));
        let sent = agreed(&mut owner, sent, ms(1));
        let Some((assignment, version)) = sent.iter().find_map(|(to, message)| match message {
            Message::Replicate {
                shard: copied,
                assignment,
                version,
                ..
            } if *to == 2 && *copied == shard => Some((*assignment, *version)),
            _ => None,
        }) else {
            panic!("no copy to 2");
        };
        (owner, shard, assignment, version)
    }

    /// A copy its replica never answers is sent again every twenty-five copy cycles, as long as
    /// the cycle is configured — 500 ms apart at a cycle of 20 ms, not the defaults' 250 ms —
    /// and is the same copy each time, never made again while it goes (#610: made again every
    /// five, copies the queue had dropped were made again faster than any got through).
    #[test]
    fn a_copy_unanswered_goes_again_every_twenty_five_cycles() {
        let mut config = config();
        config.cycle = ms(20);
        let (mut owner, shard, _, version) = owner_copying_to_2_under(config);
        let mut again: Vec<(Time, u64)> = vec![(ms(1), version)];
        for step in 1..450 {
            let now = ms(1 + step * 5);
            for (to, message) in tick_agreed(&mut owner, now) {
                if let Message::Replicate {
                    shard: copied,
                    after: None,
                    version,
                    ..
                } = message
                    && to == 2
                    && copied == shard
                {
                    again.push((now, version));
                }
            }
        }
        assert!(again.len() >= 4, "sent at {again:?}");
        for pair in again.windows(2) {
            let apart = pair[1].0 - pair[0].0;
            assert!(
                (ms(500)..=ms(520)).contains(&apart),
                "sent {apart} ns apart: {again:?}"
            );
            assert_eq!(pair[1].1, version, "made again: {again:?}");
        }
    }

    /// A replica that says it holds less than it said — a whole copy from an owner it had the
    /// shard from before, arriving late, taken over the current one — is sent the shard again,
    /// so that it catches up rather than being repaired, unanswered, for good.
    #[test]
    fn a_replica_saying_it_holds_less_is_sent_the_shard_again() {
        let (mut owner, shard, assignment, version) = owner_copying_to_2();
        let said = |version| Message::Replicated {
            shard,
            term: 1,
            assignment,
            version,
            senders: 0,
        };
        let _ = owner.receive_built(2, said(version), ms(2));
        let _ = owner.receive_built(2, said(0), ms(3));
        let again = (1..40).any(|at| {
            tick_agreed(&mut owner, ms(3 + at * 5)).iter().any(|(to, message)| {
                *to == 2
                    && matches!(
                        message,
                        Message::Replicate { shard: copied, after: None, .. } if *copied == shard
                    )
            })
        });
        assert!(again, "never sent the shard again");
    }

    /// A repair going that what its replica then says no longer follows from — it says it
    /// holds nothing of this owner's — is let go, and the replica sent the shard whole at the
    /// next repair, not the repair that cannot follow again.
    #[test]
    fn a_repair_the_replica_moves_off_is_let_go() {
        let (mut owner, shard, assignment, version) = owner_copying_to_2();
        let said = |version| Message::Replicated {
            shard,
            term: 1,
            assignment,
            version,
            senders: 0,
        };
        let _ = owner.receive_built(2, said(version), ms(2));
        let key = (0..).find(|key| shard_of(*key, 4) == shard).unwrap_or(0);
        owner.data.insert(shard, key, Kept::new(Counts::of(1)));
        owner.dirty.entry(shard).or_default().insert(key);
        let sent_to_2 = |out: &Outbox, whole: bool| {
            out.iter().any(|(to, message)| {
                *to == 2
                    && matches!(
                        message,
                        Message::Replicate { shard: copied, after, .. }
                            if *copied == shard && after.is_none() == whole
                    )
            })
        };
        // The changes and their repair go, and are lost.
        let following = (1..30)
            .filter(|at| sent_to_2(&owner.tick(ms(2 + at * 5)), false))
            .count();
        assert!(following >= 2, "changes and a repair: {following}");
        let _ = owner.receive_built(2, said(0), ms(153));
        let whole = (1..40).any(|at| sent_to_2(&tick_agreed(&mut owner, ms(153 + at * 5)), true));
        assert!(whole, "never sent the shard whole");
    }

    /// The copies of what changed in `shard` that `out` sends 2.
    fn changes_to_2(out: &Outbox, shard: ShardId) -> Vec<&Message<Counts>> {
        out.iter()
            .filter(|(to, message)| {
                *to == 2
                    && matches!(
                        message,
                        Message::Replicate { shard: copied, after: Some(_), .. } if *copied == shard
                    )
            })
            .map(|(_, message)| message)
            .collect()
    }

    /// A replica still taking its whole copy of a shard is sent none of what changes in it
    /// meanwhile, which it could not follow (#610: they filled its queue behind the copies it
    /// waited for); once it says it holds the copy, what changed goes to it, following it.
    #[test]
    fn changes_wait_for_the_whole_copy_going() {
        let (mut owner, shard, assignment, version) = owner_copying_to_2();
        let key = (0..).find(|key| shard_of(*key, 4) == shard).unwrap_or(0);
        // Short of 250 ms, when the copy unanswered goes again.
        for at in 1..20 {
            owner.data.insert(shard, key, Kept::new(Counts::of(at)));
            owner.dirty.entry(shard).or_default().insert(key);
            let out = owner.tick(ms(1 + at * 5));
            let sent = changes_to_2(&out, shard);
            assert!(
                sent.is_empty(),
                "sent changes with the copy going: {sent:?}"
            );
        }
        let held = Message::Replicated {
            shard,
            term: 1,
            assignment,
            version,
            senders: 0,
        };
        let _ = owner.receive_built(2, held, ms(100));
        let following = (1..30).any(|at| {
            changes_to_2(&owner.tick(ms(100 + at * 5)), shard)
                .iter()
                .any(|message| {
                    matches!(
                        message,
                        Message::Replicate { after, entries, .. }
                            if *after == Some(version) && entries.iter().any(|(copied, _)| *copied == key)
                    )
                })
        });
        assert!(following, "what changed never followed the copy");
    }

    /// What changes behind a whole copy going is kept for its replica as one record, however
    /// long the copy takes, not one a cycle that the bound on records would merge and count
    /// again every cycle (#610: ~170 shards' worth a cycle kept a new owner's thread busy for
    /// seconds); once the copy is in, the repair after it sends every key changed meanwhile.
    #[test]
    fn changes_behind_a_whole_copy_are_kept_as_one_record() {
        let (mut owner, shard, assignment, version) = owner_copying_to_2();
        let keys: Vec<Key> = (0..)
            .filter(|key| shard_of(*key, 4) == shard)
            .take(100)
            .collect();
        // A key changed each cycle, past `UNACKED_MOST` cycles.
        for (at, key) in (1..).zip(&keys) {
            owner.data.insert(shard, *key, Kept::new(Counts::of(1)));
            owner.dirty.entry(shard).or_default().insert(*key);
            let _ = owner.tick(ms(1 + at * 10));
        }
        let records = owner.unacked.get(&(shard, 2)).map_or(0, Unacked::len);
        assert_eq!(records, 1, "records kept behind the copy");
        let held = Message::Replicated {
            shard,
            term: 1,
            assignment,
            version,
            senders: 0,
        };
        let _ = owner.receive_built(2, held, ms(1_005));
        let mut repaired = BTreeSet::new();
        for at in 1..30 {
            for (to, message) in owner.tick(ms(1_005 + at * 5)) {
                if let Message::Replicate {
                    shard: copied,
                    after: Some(after),
                    entries,
                    ..
                } = message
                    && to == 2
                    && copied == shard
                    && after == version
                {
                    repaired.extend(entries.into_iter().map(|(key, _)| key));
                }
            }
        }
        assert_eq!(repaired, keys.iter().copied().collect::<BTreeSet<_>>());
    }

    /// Pod 1 owning its share of the first table of 1, 2 and 3, 12 keys a shard, and pod 2
    /// holding the table under `config`; with what 1 sent once it had the table and had run its
    /// first heartbeat and cycle.
    fn owner_saying_coming(config: Config) -> (Node, Node, Outbox) {
        let first = table::first(&named(&[1, 2, 3]), 4, 2, 1);
        let mut owner = Node::new(1, address(1), self::config(), [2, 3]);
        for shard in first.owned_by(1).collect::<Vec<_>>() {
            for key in (0..).filter(|key| shard_of(*key, 4) == shard).take(12) {
                owner.load(key, Counts::of(1));
            }
        }
        let mut taker = Node::new(2, address(2), config, [1, 3]);
        let reply = Message::TableReply {
            table: first.clone(),
        };
        let _ = taker.receive_built(1, reply, ms(1));
        let mut sent = owner.receive_built(2, Message::TableReply { table: first }, ms(1));
        sent.extend(owner.tick(ms(2)));
        (owner, taker, sent)
    }

    /// The whole copies `out` says are coming to pod `to`.
    fn coming_to(out: &Outbox, to: NodeId) -> Vec<ComingCopy> {
        out.iter()
            .filter(|(sent_to, _)| *sent_to == to)
            .flat_map(|(_, message)| match message {
                Message::Coming { coming } => coming.clone(),
                _ => Vec::new(),
            })
            .collect()
    }

    /// The shards of the whole copies' parts `out` sends pod `to`.
    fn whole_parts_to(out: &Outbox, to: NodeId) -> BTreeSet<ShardId> {
        out.iter()
            .filter_map(|(sent_to, message)| match message {
                Message::Replicate {
                    shard, after: None, ..
                } if *sent_to == to => Some(*shard),
                _ => None,
            })
            .collect()
    }

    /// The shards pod 1 owns by `owner`'s table that it copies to pod 2.
    fn copied_from_1_to_2(owner: &Node) -> BTreeSet<ShardId> {
        let table = owner
            .committed()
            .cloned()
            .unwrap_or_else(|| panic!("no table"));
        table
            .owned_by(1)
            .filter(|shard| copies_to(&table, *shard).contains(&2))
            .collect()
    }

    /// Passes `out`, what pod 1 sent, between pods 1 and 2 at `now`, and what each answers,
    /// until neither sends the other anything more.
    fn pass_between_1_and_2(owner: &mut Node, taker: &mut Node, out: Outbox, now: Time) {
        let mut going: Vec<(NodeId, NodeId, Message<Counts>)> = out
            .into_iter()
            .map(|(to, message)| (1, to, message))
            .collect();
        for _ in 0..100 {
            let mut next = Vec::new();
            for (from, to, message) in going {
                let node = match (from, to) {
                    (1, 2) => &mut *taker,
                    (2, 1) => &mut *owner,
                    _ => continue,
                };
                let answers = node.receive_built(from, message, now);
                next.extend(
                    answers
                        .into_iter()
                        .map(|(next_to, sent)| (to, next_to, sent)),
                );
            }
            if next.is_empty() {
                return;
            }
            going = next;
        }
        panic!("1 and 2 never fell quiet");
    }

    /// An owner says each whole copy it queues to its taker, with what the shard takes, and
    /// sends no part of it until the taker says it has room reserved for it; then its parts
    /// go. Said again at every heartbeat while unanswered, a word lost is followed by the
    /// next (#727).
    #[test]
    fn no_part_of_a_whole_copy_goes_before_its_taker_has_room_for_it() {
        let (mut owner, mut taker, sent) = owner_saying_coming(config());
        let copied = copied_from_1_to_2(&owner);
        assert!(!copied.is_empty(), "1 copies nothing to 2");
        let coming = coming_to(&sent, 2);
        let said: BTreeSet<ShardId> = coming.iter().map(|copy| copy.0).collect();
        assert_eq!(said, copied, "said coming");
        for (shard, _, _, bytes) in &coming {
            assert_eq!(*bytes, owner.data.bytes_of_shard(*shard));
            assert!(*bytes > 0, "shard {shard} said empty");
        }
        assert!(
            whole_parts_to(&sent, 2).is_empty(),
            "sent before agreed: {sent:?}"
        );
        let waiting: Outbox = (3..=110).flat_map(|at| owner.tick(ms(at))).collect();
        assert!(
            whole_parts_to(&waiting, 2).is_empty(),
            "sent unagreed: {waiting:?}"
        );
        let again: BTreeSet<ShardId> = coming_to(&waiting, 2).iter().map(|copy| copy.0).collect();
        assert_eq!(again, copied, "said again at the next heartbeat");
        let answer = taker.receive_built(1, Message::Coming { coming }, ms(111));
        let Some(reserved) = answer.into_iter().find_map(|(to, message)| {
            (to == 1 && matches!(message, Message::Reserved { .. })).then_some(message)
        }) else {
            panic!("2 never agreed");
        };
        let parts = owner.receive_built(2, reserved, ms(112));
        assert_eq!(whole_parts_to(&parts, 2), copied, "agreed, not sent");
    }

    /// A taker reserves the room each copy coming takes, counted beside its keys, and lets it
    /// go as the copy is in, the copy's keys counted in its place. A word come late, for a
    /// copy it holds, is agreed to with nothing reserved (#727).
    #[test]
    fn a_taker_reserves_room_for_each_copy_coming_until_it_is_in() {
        let (mut owner, mut taker, sent) = owner_saying_coming(config());
        let coming = coming_to(&sent, 2);
        let said: u64 = coming.iter().map(|copy| copy.3).sum();
        let before = taker.key_bytes();
        let word = Message::Coming {
            coming: coming.clone(),
        };
        let answer = taker.receive_built(1, word.clone(), ms(3));
        assert_eq!(taker.reserved_bytes(), said);
        assert_eq!(taker.key_bytes(), before, "counted as keys before any came");
        let to_owner: Outbox = answer.into_iter().filter(|(to, _)| *to == 1).collect();
        let mut out = Outbox::new();
        for (_, message) in to_owner {
            out.extend(owner.receive_built(2, message, ms(4)));
        }
        pass_between_1_and_2(&mut owner, &mut taker, out, ms(4));
        for shard in copied_from_1_to_2(&owner) {
            assert_eq!(taker.keys_of(shard), owner.keys_of(shard), "shard {shard}");
        }
        assert_eq!(taker.reserved_bytes(), 0, "kept once in");
        assert_eq!(taker.key_bytes(), before + said);
        let late = taker.receive_built(1, word, ms(5));
        let agreed: Vec<_> = late
            .iter()
            .filter_map(|(to, message)| match message {
                Message::Reserved { reserved } if *to == 1 => Some(reserved.len()),
                _ => None,
            })
            .collect();
        assert_eq!(agreed, vec![coming.len()], "late word not agreed to");
        assert_eq!(taker.reserved_bytes(), 0, "reserved again for copies held");
    }

    /// The room reserved counts toward the cap: a taker whose keys and the room for its copies
    /// coming pass its cap evicts before any part comes, as any pod past its cap does; one
    /// whose keys and copies fit evicts nothing (#727).
    #[test]
    fn room_reserved_for_copies_coming_counts_toward_the_cap() {
        for (case, over) in [("over", true), ("at", false)] {
            let (_, mut taker, sent) = owner_saying_coming(config());
            let table = taker
                .committed()
                .cloned()
                .unwrap_or_else(|| panic!("no table"));
            for shard in table.owned_by(2).collect::<Vec<_>>() {
                for key in (0..).filter(|key| shard_of(*key, 4) == shard).take(50) {
                    taker.load(key, Counts::of(1));
                }
            }
            let coming = coming_to(&sent, 2);
            let said: u64 = coming.iter().map(|copy| copy.3).sum();
            let room = taker.key_bytes() + said;
            taker.config.max_key_bytes = Some(if over { room - 1 } else { room });
            let _ = taker.receive_built(1, Message::Coming { coming }, ms(3));
            let _ = taker.tick(ms(4));
            assert_eq!(
                taker.evicted() > 0,
                over,
                "{case}: evicted {}",
                taker.evicted()
            );
        }
    }

    /// The room reserved for a copy goes once the taker's table no longer names it for the
    /// shard under that owner and term: the owner failed over, or the taker taken off the
    /// shard (#727).
    #[test]
    fn room_reserved_goes_once_the_table_no_longer_names_the_taker() {
        for case in ["failed over", "taken off"] {
            let (_, mut taker, sent) = owner_saying_coming(config());
            let coming = coming_to(&sent, 2);
            let _ = taker.receive_built(
                1,
                Message::Coming {
                    coming: coming.clone(),
                },
                ms(3),
            );
            let (shard, ..) = coming[0];
            let table = taker
                .committed()
                .cloned()
                .unwrap_or_else(|| panic!("no table"));
            let next = if case == "failed over" {
                failed_over(&table, shard, 3, &[2])
            } else {
                let mut off = table.clone();
                off.shards[usize::from(shard)].replicas = vec![3];
                off.version += 1;
                off
            };
            let _ = taker.receive_built(1, Message::TableReply { table: next }, ms(4));
            let left: u64 = coming[1..].iter().map(|copy| copy.3).sum();
            assert_eq!(taker.reserved_bytes(), left, "{case}");
        }
    }

    /// A move's taker not a replica of the shard reserves room for its copy as a replica does:
    /// the copy goes to it as a replica's goes (#727).
    #[test]
    fn a_moves_taker_reserves_room_for_its_copy() {
        let (_, mut taker, sent) = owner_saying_coming(config());
        let coming = coming_to(&sent, 2);
        let (shard, term, assignment, bytes) = coming[0];
        let table = taker
            .committed()
            .cloned()
            .unwrap_or_else(|| panic!("no table"));
        let mut moving = table.clone();
        moving.shards[usize::from(shard)].replicas = vec![3];
        moving.moves.push(handing(shard, 2, table.stamp()));
        moving.version += 1;
        let _ = taker.receive_built(1, Message::TableReply { table: moving }, ms(3));
        let word = Message::Coming {
            coming: vec![(shard, term, assignment, bytes)],
        };
        let answer = taker.receive_built(1, word, ms(4));
        assert!(
            answer
                .iter()
                .any(|(to, message)| *to == 1 && matches!(message, Message::Reserved { .. })),
            "not agreed: {answer:?}"
        );
        assert_eq!(taker.reserved_bytes(), bytes);
    }

    /// A word for a copy the taker's table does not name it to take, under another shard term,
    /// is not answered and reserves nothing; an agreement for a copy not going, or under
    /// another assignment, sends nothing (#727).
    #[test]
    fn words_and_agreements_for_copies_not_named_change_nothing() {
        let (mut owner, mut taker, sent) = owner_saying_coming(config());
        let coming = coming_to(&sent, 2);
        let stale: Vec<ComingCopy> = coming
            .iter()
            .map(|(shard, term, assignment, bytes)| (*shard, term + 1, *assignment, *bytes))
            .collect();
        let answer = taker.receive_built(1, Message::Coming { coming: stale }, ms(3));
        assert!(
            !answer
                .iter()
                .any(|(_, message)| matches!(message, Message::Reserved { .. })),
            "answered: {answer:?}"
        );
        assert_eq!(taker.reserved_bytes(), 0);
        let mut wrong: Vec<(ShardId, u64, u64)> = coming
            .iter()
            .map(|(shard, term, assignment, _)| (*shard, *term, assignment + 100))
            .collect();
        let not_sent = (0..4).find(|shard| !copied_from_1_to_2(&owner).contains(shard));
        wrong.extend(not_sent.map(|shard| (shard, 1, 1)));
        let parts = owner.receive_built(2, Message::Reserved { reserved: wrong }, ms(3));
        let later: Outbox = (4..=20).flat_map(|at| owner.tick(ms(at))).collect();
        assert!(whole_parts_to(&parts, 2).is_empty(), "sent: {parts:?}");
        assert!(whole_parts_to(&later, 2).is_empty(), "sent: {later:?}");
    }

    /// A copy said again under a new assignment takes the place of the one before: one
    /// reservation a copy, at what was said last (#727).
    #[test]
    fn a_copy_said_under_a_new_assignment_takes_the_room_of_the_one_before() {
        let (_, mut taker, sent) = owner_saying_coming(config());
        let (shard, term, assignment, bytes) = coming_to(&sent, 2)[0];
        for (given, said) in [(assignment, bytes), (assignment + 1, 2 * bytes)] {
            let word = Message::Coming {
                coming: vec![(shard, term, given, said)],
            };
            let _ = taker.receive_built(1, word, ms(3));
        }
        assert_eq!(taker.reserved_bytes(), 2 * bytes);
    }

    /// A copy said for a shard the taker holds a copy of reserves only what it adds over what
    /// the taker holds of the shard, since putting it in place frees the copy held; at its
    /// cap, a copy no larger than that evicts nothing (#727: reserved whole on top of the copy
    /// held, a pod copied whole a shard it held after a failover, at a 3 GiB cap, evicted
    /// ~350k keys in 2 s, its asks waiting ~600 ms).
    #[test]
    fn a_copy_replacing_one_held_reserves_only_what_it_adds() {
        let (mut owner, mut taker, sent) = owner_saying_coming(config());
        let answer = taker.receive_built(
            1,
            Message::Coming {
                coming: coming_to(&sent, 2),
            },
            ms(3),
        );
        let mut out = Outbox::new();
        for (_, message) in answer.into_iter().filter(|(to, _)| *to == 1) {
            out.extend(owner.receive_built(2, message, ms(4)));
        }
        pass_between_1_and_2(&mut owner, &mut taker, out, ms(4));
        assert_eq!(taker.reserved_bytes(), 0, "copies not in");
        let Some(shard) = copied_from_1_to_2(&owner).into_iter().next() else {
            panic!("1 copies nothing to 2");
        };
        let (_, term, assignment, _) = taker.have[&shard];
        let held = taker.data.bytes_of_shard(shard);
        assert!(held > 0, "2 holds nothing of shard {shard}");
        for (said, room) in [(held + 1_000, 1_000), (held / 2, 0), (held, 0)] {
            let word = Message::Coming {
                coming: vec![(shard, term, assignment + 1, said)],
            };
            let _ = taker.receive_built(1, word, ms(5));
            assert_eq!(taker.reserved_bytes(), room, "said {said}, holding {held}");
        }
        taker.config.max_key_bytes = Some(taker.key_bytes());
        let _ = taker.tick(ms(6));
        assert_eq!(taker.evicted(), 0, "evicted for room the copy frees");
    }

    /// The keys 1 keeps for 2's repair after its copy of `shard`.
    fn kept_for_2(owner: &Node, shard: ShardId) -> BTreeSet<Key> {
        owner
            .unacked
            .get(&(shard, 2))
            .into_iter()
            .flat_map(Unacked::all)
            .copied()
            .collect()
    }

    /// Changes `key` of `shard` at `owner` to `count`, as an ask would.
    fn change(owner: &mut Node, shard: ShardId, key: Key, count: u64) {
        owner.data.insert(shard, key, Kept::new(Counts::of(count)));
        owner.dirty.entry(shard).or_default().insert(key);
    }

    /// Behind a whole copy going, the repair after it keeps only the keys changed at or
    /// behind its last part cut: those ahead, and all of a shard whose copy has had no part
    /// cut yet, go with the parts still to come (#727: kept from when the copy was queued, a
    /// pod replaced at a 3 GiB cap was sent ~170k keys a second its copies already carried).
    #[test]
    fn behind_a_whole_copy_only_keys_it_has_passed_are_kept_for_its_repair() {
        let (mut owner, _, sent, _) = paced_owner_of(&[1, 2], 4, 12, 1);
        let _ = agreed(&mut owner, sent, ms(1));
        let going = |owner: &Node, shard: ShardId| {
            owner
                .sending
                .get(&(2, shard))
                .filter(|sending| sending.after.is_none())
                .map(|sending| (sending.next, sending.reached, sending.ended))
        };
        let owned = owned_by_1(&owner);
        let Some((cut, reached)) = owned.iter().find_map(|shard| match going(&owner, *shard) {
            Some((next, Some(reached), false)) if next > 0 => Some((*shard, reached)),
            _ => None,
        }) else {
            panic!("no copy cut part way");
        };
        let Some(untouched) = owned
            .iter()
            .copied()
            .find(|shard| matches!(going(&owner, *shard), Some((0, None, false))))
        else {
            panic!("no copy not yet cut");
        };
        let keys: Vec<Key> = (0..)
            .filter(|key| shard_of(*key, 4) == cut)
            .take(12)
            .collect();
        let (behind, ahead) = (keys[0], keys[11]);
        assert!(behind <= reached && ahead > reached);
        change(&mut owner, cut, behind, 7);
        change(&mut owner, cut, ahead, 7);
        let _ = owner.data.remove(cut, keys[10]);
        owner.dirty.entry(cut).or_default().insert(keys[10]);
        let other = (0..)
            .find(|key| shard_of(*key, 4) == untouched)
            .unwrap_or(0);
        change(&mut owner, untouched, other, 7);
        let _ = owner.tick(ms(2));
        assert_eq!(going(&owner, cut).map(|(_, at, _)| at), Some(Some(reached)));
        assert_eq!(kept_for_2(&owner, cut), BTreeSet::from([behind]));
        assert_eq!(kept_for_2(&owner, untouched), BTreeSet::new());
    }

    /// Once a whole copy's last part has gone, no part is cut after it: every key changed
    /// then is kept for the repair, one made past the copy's last key among them, which would
    /// otherwise never reach the replica.
    #[test]
    fn behind_a_whole_copy_all_of_it_gone_every_key_changed_is_kept_for_its_repair() {
        let (mut owner, _, sent, _) = paced_owner_of(&[1, 2], 4, 6, 40);
        let _ = agreed(&mut owner, sent, ms(1));
        // Its two parts gone at the pace, neither answered; pod 2 heard all the while, as a
        // replica answering no copy still beats: else the owner, the one voter, elects itself
        // and takes out the pod it does not hear.
        for at in 2..100 {
            let now = ms(at);
            let _ = owner.tick(now);
            if at % 10 == 0 {
                let beat = Message::Heartbeat {
                    term: 1,
                    leader: None,
                    committed: (1, 1),
                    fresh: false,
                    sent: now,
                    wall: 0,
                    hears: vec![(1, now)],
                    leased: true,
                    lacking: Vec::new(),
                };
                let _ = owner.receive_built(2, beat, now);
            }
        }
        let Some(shard) = owned_by_1(&owner).into_iter().find(|shard| {
            owner
                .sending
                .get(&(2, *shard))
                .is_some_and(|sending| sending.after.is_none() && sending.ended)
        }) else {
            panic!("no whole copy all gone");
        };
        let keys: Vec<Key> = (0..)
            .filter(|key| shard_of(*key, 4) == shard)
            .take(7)
            .collect();
        change(&mut owner, shard, keys[2], 7);
        change(&mut owner, shard, keys[6], 7);
        let _ = owner.tick(ms(120));
        assert_eq!(
            kept_for_2(&owner, shard),
            BTreeSet::from([keys[2], keys[6]])
        );
    }

    /// Whatever changes in a shard while its whole copy goes in paced parts — before its first
    /// part, behind the parts gone, ahead of them, a key evicted ahead — its replica ends
    /// holding what its owner holds, the repair after the copy sending none of the keys ahead.
    #[test]
    fn a_replica_ends_holding_what_its_owner_does_whatever_changes_during_its_whole_copy() {
        let (mut owner, mut replicas, sent, _) = paced_owner_of(&[1, 2], 4, 12, 40);
        let owned = owned_by_1(&owner);
        let in_shard = |shard: ShardId| -> Vec<Key> {
            (0..)
                .filter(|key| shard_of(*key, 4) == shard)
                .take(12)
                .collect()
        };
        let mut in_repairs: BTreeSet<Key> = BTreeSet::new();
        let mut changed_ahead: BTreeSet<Key> = BTreeSet::new();
        let mut done: BTreeSet<ShardId> = BTreeSet::new();
        let mut going: std::collections::VecDeque<(NodeId, Message<Counts>)> = sent.into();
        for at in 0..2_000 {
            let now = ms(2 + at);
            for shard in &owned {
                let Some((next, reached, ended)) = owner
                    .sending
                    .get(&(2, *shard))
                    .filter(|sending| sending.after.is_none())
                    .map(|sending| (sending.next, sending.reached, sending.ended))
                else {
                    continue;
                };
                let keys = in_shard(*shard);
                if next == 0 && !done.contains(shard) {
                    // Before its first part.
                    change(&mut owner, *shard, keys[3], 10 + at);
                }
                if let (Some(reached), false) = (reached, ended)
                    && done.insert(*shard)
                {
                    let behind = keys.iter().copied().find(|key| *key <= reached);
                    let ahead: Vec<Key> =
                        keys.iter().copied().filter(|key| *key > reached).collect();
                    if let (Some(behind), [.., evicted, last]) = (behind, ahead.as_slice()) {
                        change(&mut owner, *shard, behind, 20 + at);
                        change(&mut owner, *shard, *last, 20 + at);
                        let _ = owner.data.remove(*shard, *evicted);
                        owner.dirty.entry(*shard).or_default().insert(*evicted);
                        changed_ahead.extend([*last, *evicted]);
                    }
                }
            }
            going.extend(owner.tick(now));
            while let Some((to, message)) = going.pop_front() {
                if let Message::Replicate {
                    after: Some(_),
                    entries,
                    dropped,
                    ..
                } = &message
                {
                    in_repairs.extend(entries.iter().map(|(key, _)| *key));
                    in_repairs.extend(dropped.iter().copied());
                }
                let Some(replica) = replicas.iter_mut().find(|replica| replica.id() == to) else {
                    continue;
                };
                for (back, answer) in replica.receive_built(1, message, now) {
                    if back == 1 {
                        going.extend(owner.receive_built(to, answer, now));
                    }
                }
            }
        }
        assert!(!changed_ahead.is_empty(), "no copy seen part way");
        for shard in &owned {
            assert_eq!(
                replicas[0].data.shard(*shard),
                owner.data.shard(*shard),
                "shard {shard}"
            );
        }
        let repaired_ahead: Vec<&Key> = changed_ahead.intersection(&in_repairs).collect();
        assert!(
            repaired_ahead.is_empty(),
            "repaired ahead: {repaired_ahead:?}"
        );
    }

    /// A repair going holds back nothing of what changes behind it: that goes at once, as to
    /// any replica that holds the shard, so that a replica repaired while the shard keeps
    /// changing catches up rather than being repaired for good.
    #[test]
    fn changes_go_behind_a_repair_going() {
        let (mut owner, shard, assignment, version) = owner_copying_to_2();
        let held = Message::Replicated {
            shard,
            term: 1,
            assignment,
            version,
            senders: 0,
        };
        let _ = owner.receive_built(2, held, ms(2));
        let key = (0..).find(|key| shard_of(*key, 4) == shard).unwrap_or(0);
        owner.data.insert(shard, key, Kept::new(Counts::of(1)));
        owner.dirty.entry(shard).or_default().insert(key);
        // The change and then its repair go, and are lost.
        let repairing = (1..30).find(|at| {
            let _ = owner.tick(ms(2 + at * 5));
            owner
                .sending
                .get(&(2, shard))
                .is_some_and(|sending| sending.after.is_some())
        });
        let Some(at) = repairing else {
            panic!("never repaired");
        };
        owner.data.insert(shard, key, Kept::new(Counts::of(2)));
        owner.dirty.entry(shard).or_default().insert(key);
        // Its next cycle, the repair still going.
        let behind = (at + 1..at + 4).any(|at| {
            let out = owner.tick(ms(2 + at * 5));
            !changes_to_2(&out, shard).is_empty()
        });
        assert!(
            owner
                .sending
                .get(&(2, shard))
                .is_some_and(|sending| sending.after.is_some()),
            "the repair no longer going"
        );
        assert!(behind, "held back behind a repair");
    }

    /// A cycle costs its owner what changed in it, however far behind a replica is (#630: past
    /// `UNACKED_MOST` copies, every cycle counted again every key the replica had yet to say
    /// it holds, for each shard changed: ~65% of a pod's thread after a replace, which so
    /// answered its peers later still and never caught up). Timed, as nothing else shows the
    /// cost: a cycle's median with tens of thousands of keys unanswered against its median
    /// with a few thousand, each the same few keys' changes, both on one machine and load.
    #[test]
    fn a_cycle_costs_what_changed_however_far_behind_a_replica_is() {
        let (mut owner, shard, assignment, version) = owner_copying_to_2();
        let held = Message::Replicated {
            shard,
            term: 1,
            assignment,
            version,
            senders: 0,
        };
        let _ = owner.receive_built(2, held, ms(2));
        // A shard of more keys than ever go unanswered, so that it is never sent whole again.
        let keys: Vec<Key> = (0..)
            .filter(|key| shard_of(*key, 4) == shard)
            .take(50_000)
            .collect();
        for key in &keys {
            owner.data.insert(shard, *key, Kept::new(Counts::of(1)));
        }
        let mut changing = keys.iter().cycle();
        let mut took = Vec::new();
        for cycle in 1..=2_000 {
            for key in changing.by_ref().take(20) {
                owner.data.insert(shard, *key, Kept::new(Counts::of(2)));
                owner.dirty.entry(shard).or_default().insert(*key);
            }
            let began = std::time::Instant::now();
            let _ = owner.tick(ms(2 + cycle * 10));
            took.push(began.elapsed());
        }
        let median = |cycles: &[std::time::Duration]| {
            let mut cycles = cycles.to_vec();
            cycles.sort_unstable();
            cycles[cycles.len() / 2]
        };
        let early = median(&took[100..200]);
        let late = median(&took[1_900..]);
        let unanswered = owner.unacked.get(&(shard, 2)).map_or(0, Unacked::keys);
        assert!(unanswered > 30_000, "{unanswered} keys unanswered");
        assert!(
            late < early * 4,
            "{late:?} a cycle far behind, {early:?} a few behind"
        );
    }

    /// What a replica leaves unanswered, its keys counted by a tally as copies come and go, is
    /// what counting every copy's keys afresh would find (#630): the same keys, as many, the
    /// latest copy's number and keys, and when each copy went, whatever copies went, were kept
    /// as one or were answered.
    mod unanswered {
        use super::super::{Key, Time, Unacked};
        use proptest::prelude::*;
        use std::collections::BTreeSet;

        #[derive(Clone, Debug)]
        enum Step {
            /// A copy of these keys.
            Add(BTreeSet<Key>),
            /// These keys changed behind a whole copy going.
            Behind(BTreeSet<Key>),
            /// Past the bound: the two oldest as one.
            Join,
            /// Every copy up to this number held.
            Held(u64),
        }

        fn step() -> impl Strategy<Value = Step> {
            let keys = proptest::collection::btree_set(0..40_u128, 0..8);
            prop_oneof![
                3 => keys.clone().prop_map(Step::Add),
                1 => keys.prop_map(Step::Behind),
                1 => Just(Step::Join),
                1 => (0..60_u64).prop_map(Step::Held),
            ]
        }

        /// Every copy's keys, counted afresh, as the owner counted them before #630.
        #[derive(Default)]
        struct Whole(Vec<(u64, Time, BTreeSet<Key>)>);

        impl Whole {
            fn all(&self) -> BTreeSet<Key> {
                self.0
                    .iter()
                    .flat_map(|(_, _, keys)| keys)
                    .copied()
                    .collect()
            }
        }

        proptest! {
            #[test]
            fn tallied_it_counts_what_counting_afresh_would(
                steps in proptest::collection::vec(step(), 0..80),
            ) {
                let (mut kept, mut whole) = (Unacked::default(), Whole::default());
                let mut number = 0;
                for step in steps {
                    match step {
                        Step::Add(keys) => {
                            number += 1;
                            kept.add(number, number * 10, &keys);
                            whole.0.push((number, number * 10, keys));
                        }
                        Step::Behind(keys) => {
                            let Some(last) = whole.0.last_mut() else {
                                continue;
                            };
                            number += 1;
                            kept.extend_last(number, &keys);
                            last.0 = number;
                            last.2.extend(keys);
                        }
                        Step::Join => {
                            kept.join_oldest();
                            if whole.0.len() >= 2 {
                                let (_, at, mut older) = whole.0.remove(0);
                                let (later, _, newer) = whole.0.remove(0);
                                older.extend(newer);
                                whole.0.insert(0, (later, at, older));
                            }
                        }
                        Step::Held(version) => {
                            kept.held(version);
                            whole.0.retain(|(number, _, _)| *number > version);
                        }
                    }
                    let all = whole.all();
                    prop_assert_eq!(kept.keys(), all.len());
                    prop_assert_eq!(kept.all().copied().collect::<BTreeSet<_>>(), all);
                    prop_assert_eq!(kept.len(), whole.0.len());
                    prop_assert_eq!(kept.last(), whole.0.last().map(|(number, _, _)| *number));
                    prop_assert_eq!(
                        kept.last_keys(),
                        whole.0.last().map_or(0, |(_, _, keys)| keys.len())
                    );
                    prop_assert_eq!(kept.oldest(), whole.0.first().map(|(_, at, _)| *at));
                    for (number, at, _) in &whole.0 {
                        prop_assert_eq!(kept.went_at(*number), Some(*at));
                    }
                }
            }
        }
    }

    /// A replica that never answers costs its owner a bounded record of what to send it
    /// again, however many copies go unanswered.
    #[test]
    fn copies_a_replica_never_answers_are_kept_within_a_bound() {
        let (mut owner, shard, _, _) = owner_copying_to_2();
        let key = (0..).find(|key| shard_of(*key, 4) == shard).unwrap_or(0);
        for beat in 0..400 {
            let now = ms(2 + beat * 5);
            for peer in [2, 3] {
                let heard = Message::Heartbeat {
                    term: owner.term(),
                    leader: Some(2),
                    committed: owner.committed_stamp(),
                    fresh: false,
                    sent: now,
                    wall: 0,
                    hears: vec![(1, now), (2, now), (3, now)],
                    leased: true,
                    lacking: Vec::new(),
                };
                let _ = owner.receive_built(peer, heard, now);
            }
            let _ = owner.update(key, now, |kept, _| {
                kept.value.add(0);
                kept.forget_at = Time::MAX;
                ((), Changed::Whole)
            });
            let _ = owner.tick(now);
        }
        let kept = owner.unacked.get(&(shard, 2)).map_or(0, Unacked::len);
        assert!(
            owner.count(key).is_some_and(|count| count > 300),
            "{:?}",
            owner.count(key)
        );
        assert!(kept <= UNACKED_MOST, "{kept} copies kept");
    }

    /// A ready pod left out of its table and taken back before its next tick, a move to it
    /// outstanding: not ready, as it must become ready again as a new member does.
    #[test]
    fn a_pod_left_out_and_taken_back_between_ticks_is_not_ready() {
        let mut three = config();
        three.shards = 3;
        // No replicas: a replica slot it is sent no copy for would keep it unready alone.
        let first = table::first(&named(&[1, 2, 3]), 3, 0, 1);
        let mut node = Node::new(1, address(1), three, [2, 3, 4]);
        let _ = node.receive_built(
            3,
            Message::TableReply {
                table: first.clone(),
            },
            0,
        );
        let hear = |node: &mut Node, table: &Table, now: Time| {
            for peer in [2, 3] {
                let beat = Message::Heartbeat {
                    term: 1,
                    leader: Some(3),
                    committed: table.stamp(),
                    fresh: false,
                    sent: now,
                    wall: 0,
                    hears: vec![(1, now)],
                    leased: true,
                    lacking: Vec::new(),
                };
                let _ = node.receive_built(peer, beat, now);
            }
        };
        hear(&mut node, &first, 0);
        let _ = node.tick(0);
        assert!(node.ready(0));
        let live = [2, 3, 4].into_iter().collect();
        let joining = named(&[4]);
        let Some(mut without) = table::repair(
            &first,
            &live,
            &live,
            &joining,
            0,
            &BTreeMap::new(),
            &BTreeSet::new(),
        ) else {
            panic!("pod 1 not left out");
        };
        without.version = 2;
        let _ = node.receive_built(
            3,
            Message::TableReply {
                table: without.clone(),
            },
            ms(1),
        );
        let mut back = without.clone();
        back.members = named(&[1, 2, 3, 4]);
        back.version = 3;
        back.moves.push(handing(0, 1, without.stamp()));
        let _ = node.receive_built(
            3,
            Message::TableReply {
                table: back.clone(),
            },
            ms(2),
        );
        hear(&mut node, &back, ms(2));
        let _ = node.tick(ms(5));
        assert!(!node.ready(ms(5)), "ready again, a move to it outstanding");
    }

    /// A new pod first becomes ready only once every replica holds its whole copy: not while a
    /// member's latest heartbeat says it lacks one, or speaks of another table, nor while it
    /// lacks one itself (#700).
    #[test]
    fn a_new_pod_is_not_ready_while_a_replica_lacks_its_copy() {
        let mut three = config();
        three.shards = 3;
        let hear = |node: &mut Node, committed: Stamp, lacking: &[ShardId], now: Time| {
            for peer in [2, 3] {
                let beat = Message::Heartbeat {
                    term: 1,
                    leader: Some(3),
                    committed,
                    fresh: false,
                    sent: now,
                    wall: 0,
                    hears: vec![(1, now)],
                    leased: true,
                    lacking: if peer == 3 {
                        lacking.to_vec()
                    } else {
                        Vec::new()
                    },
                };
                let _ = node.receive_built(peer, beat, now);
            }
        };
        let bare = table::first(&named(&[1, 2, 3]), 3, 0, 1);
        let mut node = Node::new(1, address(1), three, [2, 3]);
        let reply = |table: &Table| Message::TableReply {
            table: table.clone(),
        };
        let _ = node.receive_built(3, reply(&bare), 0);
        hear(&mut node, bare.stamp(), &[0], 0);
        let _ = node.tick(0);
        assert!(!node.ready(0), "3 lacks a copy");
        hear(&mut node, (1, 9), &[], ms(1));
        let _ = node.tick(ms(1));
        assert!(!node.ready(ms(1)), "3 speaks of another table");
        hear(&mut node, bare.stamp(), &[], ms(2));
        let _ = node.tick(ms(2));
        assert!(node.ready(ms(2)), "every replica whole");
        let replicated = table::first(&named(&[1, 2, 3]), 3, 2, 1);
        let mut lacking = Node::new(1, address(1), three, [2, 3]);
        let _ = lacking.receive_built(3, reply(&replicated), 0);
        hear(&mut lacking, replicated.stamp(), &[], 0);
        let _ = lacking.tick(0);
        assert!(!lacking.ready(0), "it lacks the copies it replicates");
        let said = lacking.tick(ms(500));
        let lists: Vec<Vec<ShardId>> = said
            .iter()
            .filter_map(|(_, message)| match message {
                Message::Heartbeat { lacking, .. } => Some(lacking.clone()),
                _ => None,
            })
            .collect();
        assert!(!lists.is_empty(), "no heartbeat");
        assert!(
            lists.iter().all(|list| *list == [1, 2]),
            "it says it lacks the two it replicates: {lists:?}"
        );
    }

    /// A leader gives a gone owner's shard to a replica that holds it whole before one that
    /// lacks it, itself among them: pod 4 is never heard, its shard 3 replicated on pods 1
    /// (the leader, which holds no copy) and 2, and goes to 2, though 1 comes first, whether 2
    /// says it lacks nothing or said it lacked shard 3 under another table, which says
    /// nothing of this one (#701).
    #[test]
    fn a_leader_gives_a_gone_owners_shard_to_a_replica_holding_it_whole() {
        let whole = |committed: Stamp| (committed, Vec::new());
        let under_another = |_: Stamp| ((0, 1), vec![3]);
        for two_says in [
            &whole as &dyn Fn(Stamp) -> (Stamp, Vec<ShardId>),
            &under_another,
        ] {
            let table = led_without_pod_4(two_says);
            assert!(!table.has_member(4), "{table:?}");
            assert_eq!(table.shards[3].owner, Some(2), "{table:?}");
            assert_eq!(table.shards[3].term, 2);
        }
    }

    /// The table pod 1 leads to of four, pod 4 never heard; pods 2 and 3 grant and accept
    /// whatever it asks, and hear it, pod 2 saying what `two_says` makes of pod 1's table.
    fn led_without_pod_4(two_says: &dyn Fn(Stamp) -> (Stamp, Vec<ShardId>)) -> Table {
        let mut node = Node::new(1, address(1), config(), [2, 3, 4]);
        let first = table::first(&named(&[1, 2, 3, 4]), 4, 2, 1);
        assert_eq!(first.shards[3].owner, Some(4));
        assert_eq!(first.shards[3].replicas, [1, 2]);
        let _ = node.receive_built(2, Message::TableReply { table: first }, ms(1));
        let mut now = ms(1);
        while now < ms(3_000) {
            now += ms(10);
            let mut queue = node.tick(now);
            for peer in [2, 3] {
                let (committed, lacking) = if peer == 2 {
                    two_says(node.committed_stamp())
                } else {
                    (node.committed_stamp(), Vec::new())
                };
                let beat = Message::Heartbeat {
                    term: node.term(),
                    leader: node.is_leader().then_some(1),
                    committed,
                    fresh: false,
                    sent: now,
                    wall: 0,
                    hears: vec![(1, now), (2, now), (3, now)],
                    leased: true,
                    lacking,
                };
                queue.extend(node.receive_built(peer, beat, now));
            }
            while let Some((to, message)) = queue.pop() {
                let answer = match message {
                    Message::PreVote { term, .. } => Message::PreVoteReply {
                        term,
                        granted: true,
                    },
                    Message::StartJoin { term, .. } => Message::Join { term },
                    Message::Publish { table } => Message::PublishAck {
                        stamp: table.stamp(),
                    },
                    Message::PublishChanges { changes, .. } => Message::PublishAck {
                        stamp: (changes.term, changes.version),
                    },
                    _ => continue,
                };
                queue.extend(node.receive_built(to, answer, now));
            }
        }
        assert!(node.is_leader());
        node.committed().unwrap().clone()
    }

    /// What `node` answers the control plane's question at `now`: the tables it has applied and
    /// accepted, each with its voting set, and whether it leads and may stand.
    fn answers(node: &mut Node, now: Time) -> (Stamp, Vec<NodeId>, Stamp, Vec<NodeId>, bool, bool) {
        let control = 1_000;
        let out = node.receive_built(control, Message::Probe { life: 1, round: 7 }, now);
        let reports: Vec<_> = out
            .into_iter()
            .filter_map(|(to, message)| match message {
                Message::Report {
                    life: 1,
                    round: 7,
                    committed,
                    voting,
                    accepted,
                    accepted_voting,
                    leads,
                    may_stand,
                } if to == control => Some((
                    committed,
                    voting,
                    accepted,
                    accepted_voting,
                    leads,
                    may_stand,
                )),
                _ => None,
            })
            .collect();
        assert_eq!(reports.len(), 1, "{reports:?}");
        reports.into_iter().next().unwrap()
    }

    /// A follower tells the control plane the table it has accepted beside the one it has
    /// applied, each with its voting set: an election needs a majority of both (#890).
    #[test]
    fn a_follower_reports_the_table_it_has_accepted_beside_the_one_applied() {
        let mut node = Node::new(2, address(2), config(), [1, 3]);
        let first = table::first(&named(&[1, 2, 3]), 3, 2, 1);
        let _ = node.receive_built(
            1,
            Message::TableReply {
                table: first.clone(),
            },
            ms(1),
        );
        assert_eq!(
            answers(&mut node, ms(2)),
            (
                first.stamp(),
                vec![1, 2, 3],
                first.stamp(),
                vec![1, 2, 3],
                false,
                true
            )
        );
        let mut step = first.clone();
        step.version += 1;
        step.voting = vec![1, 2];
        let _ = node.receive_built(
            1,
            Message::Publish {
                table: step.clone(),
            },
            ms(3),
        );
        assert_eq!(node.accepted(), step.stamp());
        assert_eq!(
            answers(&mut node, ms(4)),
            (
                first.stamp(),
                vec![1, 2, 3],
                step.stamp(),
                vec![1, 2],
                false,
                true
            )
        );
    }

    /// A pod draining tells the control plane it may not stand, as it never does; one not
    /// draining, a voter of the same table, that it may.
    #[test]
    fn a_draining_pod_reports_it_may_not_stand() {
        let mut table = table::first(&named(&[1, 2, 3]), 3, 2, 1);
        table.draining = vec![3];
        for (id, may_stand) in [(3, false), (2, true)] {
            let peers = [1, 2, 3].into_iter().filter(|peer| *peer != id);
            let mut node = Node::new(id, address(id), config(), peers);
            let _ = node.receive_built(
                1,
                Message::TableReply {
                    table: table.clone(),
                },
                ms(1),
            );
            let (.., leads, says) = answers(&mut node, ms(2));
            assert!(!leads);
            assert_eq!(says, may_stand, "pod {id}");
        }
    }

    /// A leader tells the control plane it leads.
    #[test]
    fn a_leader_reports_it_leads() {
        let (mut node, mut committed) = five_without_4_and_5();
        drive_with_2_and_3(&mut node, ms(1), ms(1_500), Time::MAX, &mut committed);
        assert!(node.is_leader());
        let (.., leads, may_stand) = answers(&mut node, ms(1_510));
        assert!(leads);
        assert!(may_stand);
    }

    /// Pod 1 leading five, pods 4 and 5 never heard: the voting set comes down one member a
    /// table, and a step goes out only once a majority of the set has said it applied a table
    /// with it, other changes going out meanwhile. Pods 2 and 3 say they hold the table before
    /// the leader's until 2 s, then the leader's own (#888).
    #[test]
    fn a_leader_steps_the_voting_set_once_a_majority_has_applied_a_table_with_it() {
        let behind_until = ms(2_000);
        let committed = led_down_from_five(behind_until, ms(3_000));
        for pair in committed.windows(2) {
            let (before, after) = (&pair[0].1, &pair[1].1);
            let before_set: BTreeSet<NodeId> = before.voting.iter().copied().collect();
            let after_set: BTreeSet<NodeId> = after.voting.iter().copied().collect();
            assert!(
                before_set.symmetric_difference(&after_set).count() <= 1,
                "{:?} to {:?}",
                before.voting,
                after.voting
            );
        }
        // The gone pods' shards went to others while the set waited, in a table that kept it.
        let failed_over = committed
            .iter()
            .map(|(_, table)| table)
            .find(|table| !table.has_member(4) && !table.has_member(5))
            .unwrap();
        assert_eq!(failed_over.voting, [1, 2, 3, 4, 5]);
        // One step while pods 2 and 3 were a table behind, the second only once they were not.
        let at = |voting: &[NodeId]| {
            committed
                .iter()
                .find(|(_, table)| table.voting == voting)
                .map(|(at, _)| *at)
        };
        assert!(at(&[1, 2, 3, 4]).unwrap() < behind_until);
        assert!(
            at(&[1, 2, 3]).unwrap() > behind_until,
            "{:?}",
            at(&[1, 2, 3])
        );
    }

    /// The tables pod 1 commits leading five, pods 4 and 5 never heard, until `until`, each
    /// with when; pods 2 and 3 grant and accept whatever it asks, hear it, and say they hold
    /// the table before its own until `behind_until`, then its own.
    fn led_down_from_five(behind_until: Time, until: Time) -> Vec<(Time, Table)> {
        let (mut node, mut committed) = five_without_4_and_5();
        drive_with_2_and_3(&mut node, ms(1), until, behind_until, &mut committed);
        assert!(node.is_leader());
        committed
    }

    /// Pod 1 of five, given the first table, and the tables it has committed, with when.
    fn five_without_4_and_5() -> (Node, Vec<(Time, Table)>) {
        let mut node = Node::new(1, address(1), config(), [2, 3, 4, 5]);
        let first = table::first(&named(&[1, 2, 3, 4, 5]), 5, 2, 1);
        let _ = node.receive_built(2, Message::TableReply { table: first }, ms(1));
        let committed = vec![(ms(1), node.committed().unwrap().clone())];
        (node, committed)
    }

    /// Runs `node` from `from` to `until`, pods 4 and 5 never heard: pods 2 and 3 grant and
    /// accept whatever it asks, hear it, and say they hold the table before its own until
    /// `behind_until`, then its own. Each table it commits goes on `committed`, with when.
    fn drive_with_2_and_3(
        node: &mut Node,
        from: Time,
        until: Time,
        behind_until: Time,
        committed: &mut Vec<(Time, Table)>,
    ) {
        let mut now = from;
        while now < until {
            now += ms(10);
            let mut queue = node.tick(now);
            let said = if now < behind_until && committed.len() > 1 {
                committed[committed.len() - 2].1.stamp()
            } else {
                node.committed_stamp()
            };
            for peer in [2, 3] {
                let beat = Message::Heartbeat {
                    term: node.term(),
                    leader: node.is_leader().then_some(1),
                    committed: said,
                    fresh: false,
                    sent: now,
                    wall: 0,
                    hears: vec![(1, now), (2, now), (3, now)],
                    leased: true,
                    lacking: Vec::new(),
                };
                queue.extend(node.receive_built(peer, beat, now));
            }
            while let Some((to, message)) = queue.pop() {
                let answer = match message {
                    Message::PreVote { term, .. } => Message::PreVoteReply {
                        term,
                        granted: true,
                    },
                    Message::StartJoin { term, .. } => Message::Join { term },
                    Message::Publish { table } => Message::PublishAck {
                        stamp: table.stamp(),
                    },
                    Message::PublishChanges { changes, .. } => Message::PublishAck {
                        stamp: (changes.term, changes.version),
                    },
                    _ => continue,
                };
                if to == 2 || to == 3 {
                    queue.extend(node.receive_built(to, answer, now));
                }
            }
            if let Some(table) = node.committed()
                && committed
                    .last()
                    .is_none_or(|(_, last)| last.stamp() != table.stamp())
            {
                committed.push((now, table.clone()));
            }
        }
    }

    /// Pod 1, its set stepped to four while pods 2 and 3 stay a table behind, loses the lead
    /// to pod 2, which commits a table of its own, and wins it back in a later term. Where its
    /// set holds from is the first of its tables in the new term: the stamp it kept from its
    /// first lead is older than pod 2's table, which pods 2 and 3 say they hold, and would let
    /// a step through that none of them has seen spread; once they hold its table, the step
    /// goes out (#888).
    #[test]
    fn a_leader_again_takes_its_set_as_holding_from_its_first_table_in_the_new_term() {
        let (mut node, mut committed) = five_without_4_and_5();
        drive_with_2_and_3(&mut node, ms(1), ms(1_500), Time::MAX, &mut committed);
        assert!(node.is_leader());
        assert_eq!(node.committed().unwrap().voting, [1, 2, 3, 4]);
        // Pod 2 leads a later term and commits a table of its own, the same set.
        let now = ms(1_510);
        let term = node.term() + 1;
        let beat = Message::Heartbeat {
            term,
            leader: Some(2),
            committed: node.committed_stamp(),
            fresh: false,
            sent: now,
            wall: 0,
            hears: vec![(1, now), (2, now), (3, now)],
            leased: true,
            lacking: Vec::new(),
        };
        let _ = node.receive_built(2, beat, now);
        assert!(!node.is_leader());
        let mut theirs = node.committed().unwrap().clone();
        theirs.term = term;
        theirs.version += 1;
        let _ = node.receive_built(2, Message::TableReply { table: theirs }, now);
        committed.push((now, node.committed().unwrap().clone()));
        // Pod 2 says it leads no more; pod 1 stands and wins, pods 2 and 3 a table behind.
        drive_with_2_and_3(&mut node, now, ms(4_000), Time::MAX, &mut committed);
        assert!(node.is_leader());
        assert!(node.term() > term);
        assert_eq!(
            node.committed().unwrap().voting,
            [1, 2, 3, 4],
            "a step went out before the leader's first table of its term spread"
        );
        // Pods 2 and 3 caught up: the step goes out.
        drive_with_2_and_3(&mut node, ms(4_000), ms(4_500), 0, &mut committed);
        assert_eq!(node.committed().unwrap().voting, [1, 2, 3]);
    }

    /// A replica that hears its owner but whose answers never come, under churning keys the
    /// cap evicts: the keys its owner keeps to send it again stay within what the shard holds
    /// and what a second adds, rather than growing with every key changed since, and the
    /// owner sends it the whole shard again under a new assignment.
    #[test]
    fn keys_kept_for_a_replica_never_answering_stay_within_the_shards_size() {
        let mut capped = config();
        capped.max_key_bytes = Some(200);
        let (mut owner, shard, assignment, _) = owner_copying_to_2_under(capped);
        let mut keys = (0..).filter(|key| shard_of(*key, 4) == shard);
        let mut most = 0;
        let mut whole_again = false;
        for beat in 0..1_000 {
            let now = ms(2 + beat * 5);
            for peer in [2, 3] {
                let heard = Message::Heartbeat {
                    term: owner.term(),
                    leader: Some(2),
                    committed: owner.committed_stamp(),
                    fresh: false,
                    sent: now,
                    wall: 0,
                    hears: vec![(1, now), (2, now), (3, now)],
                    leased: true,
                    lacking: Vec::new(),
                };
                let _ = owner.receive_built(peer, heard, now);
            }
            let _ = owner.update(keys.next().unwrap_or(0), now, |kept, _| {
                kept.value.add(0);
                kept.forget_at = Time::MAX;
                ((), Changed::Whole)
            });
            whole_again |= tick_agreed(&mut owner, now).iter().any(|(to, message)| {
                matches!(message, Message::Replicate { shard: copied, assignment: given, after: None, .. }
                    if *to == 2 && *copied == shard && *given != assignment)
            });
            let kept: BTreeSet<Key> = owner
                .unacked
                .get(&(shard, 2))
                .into_iter()
                .flat_map(Unacked::all)
                .copied()
                .collect();
            most = most.max(kept.len());
        }
        assert!(owner.evicted() > 500, "{} evicted", owner.evicted());
        assert!(most <= 250, "{most} keys kept to send again");
        assert!(
            whole_again,
            "never sent the whole shard under a new assignment"
        );
    }

    /// A key changed whole and in a part before the same copy, in either order, is copied
    /// whole: a part is all a copy carries only of a key changed in nothing but parts.
    #[test]
    fn a_key_changed_whole_and_in_a_part_is_copied_whole() {
        type Change = fn(&mut Kept<Counts>, Time) -> ((), Changed);
        let whole: Change = |kept, _| {
            kept.value.add(1);
            ((), Changed::Whole)
        };
        let part: Change = |kept, _| {
            kept.value.add(0);
            ((), Changed::Part(0))
        };
        for (whole_first, changes) in [(true, [whole, part]), (false, [part, whole])] {
            let (mut owner, shard, assignment, version) = owner_copying_to_2();
            // Holding its whole copy, so that what changes goes to it.
            let held = Message::Replicated {
                shard,
                term: 1,
                assignment,
                version,
                senders: 0,
            };
            let _ = owner.receive_built(2, held, ms(2));
            let key = (0..).find(|key| shard_of(*key, 4) == shard).unwrap_or(0);
            let mut served = false;
            let mut copied = None;
            for beat in 0..100 {
                let now = ms(2 + beat * 5);
                for peer in [2, 3] {
                    let heard = Message::Heartbeat {
                        term: owner.term(),
                        leader: Some(2),
                        committed: owner.committed_stamp(),
                        fresh: false,
                        sent: now,
                        wall: 0,
                        hears: vec![(1, now), (2, now), (3, now)],
                        leased: true,
                        lacking: Vec::new(),
                    };
                    let _ = owner.receive_built(peer, heard, now);
                }
                if !served {
                    served = changes
                        .iter()
                        .all(|change| owner.update(key, now, change).is_some());
                }
                copied = owner
                    .tick(now)
                    .into_iter()
                    .find_map(|(to, message)| match message {
                        Message::Replicate {
                            shard: sent,
                            after: Some(_),
                            entries,
                            ..
                        } if to == 2 && sent == shard => entries
                            .into_iter()
                            .find(|(held, _)| *held == key)
                            .map(|(_, kept)| kept.value),
                        _ => None,
                    });
                if copied.is_some() {
                    break;
                }
            }
            assert!(served, "never served");
            assert_eq!(
                copied,
                Some(Counts([(0, 1), (1, 1)].into_iter().collect())),
                "whole first: {whole_first}"
            );
        }
    }

    /// A replica taken off a shard and put back under the same shard term, the whole copy it
    /// is then sent lost: its answers from before, reaching the owner late, count for nothing,
    /// neither for the copy nor for the one going, and the owner sends it the shard again.
    #[test]
    fn a_replica_put_back_is_sent_the_shard_again_whatever_it_said_before() {
        let mut owner = Node::new(1, address(1), config(), [2, 3]);
        let members = named(&[1, 2, 3]);
        let first = table::first(&members, 4, 2, 1);
        let Some(shard) = (0..4).find(|shard| {
            first.owner(*shard) == Some(1)
                && first.shards[usize::from(*shard)].replicas.contains(&2)
        }) else {
            panic!("no shard of 1 copied to 2");
        };
        let sent = owner.receive_built(
            2,
            Message::TableReply {
                table: first.clone(),
            },
            ms(1),
        );
        let sent = agreed(&mut owner, sent, ms(1));
        let Some((assignment, version)) = sent.iter().find_map(|(to, message)| match message {
            Message::Replicate {
                shard: copied,
                assignment,
                version,
                ..
            } if *to == 2 && *copied == shard => Some((*assignment, *version)),
            _ => None,
        }) else {
            panic!("no copy to 2");
        };
        let term = first.shards[usize::from(shard)].term;
        // 2 taken off the shard, then put back; the whole copy then sent it is lost.
        let mut off = first.clone();
        off.version = 2;
        off.shards[usize::from(shard)]
            .replicas
            .retain(|replica| *replica != 2);
        let _ = owner.receive_built(2, Message::TableReply { table: off.clone() }, ms(2));
        let mut back = off;
        back.version = 3;
        back.shards[usize::from(shard)].replicas.push(2);
        let sent = owner.receive_built(2, Message::TableReply { table: back }, ms(3));
        let _ = agreed(&mut owner, sent, ms(3));
        // Its answer to the first copy, sent before it was taken off, arrives now.
        let _ = owner.receive_built(
            2,
            Message::Replicated {
                shard,
                term,
                assignment,
                version,
                senders: 0,
            },
            ms(4),
        );
        // The copy lost is going still, and goes again after `PART_AGAIN`, 250 ms.
        let again = (1..80).any(|at| {
            tick_agreed(&mut owner, ms(4 + at * 5)).iter().any(|(to, message)| {
                *to == 2
                    && matches!(
                        message,
                        Message::Replicate { shard: copied, after: None, .. } if *copied == shard
                    )
            })
        });
        assert!(again, "never sent the shard again");
    }

    /// A replica taken off a shard and put back while its owner, catching up, never saw it
    /// taken off: the owner keeps its assignment and sends the next copy, and the replica, its
    /// data of the shard dropped, does not say it holds the shard.
    #[test]
    fn a_replica_that_dropped_a_shard_never_says_it_holds_it() {
        let mut node = member();
        let table = node.committed().cloned().unwrap();
        let Some(shard) = (0..4).find(|shard| {
            table.owner(*shard) == Some(1)
                && table.shards[usize::from(*shard)].replicas.contains(&2)
        }) else {
            panic!("no shard of 1 copied to 2");
        };
        let term = table.shards[usize::from(shard)].term;
        let key = key_in(shard);
        let copy = |after, version| Message::Replicate {
            shard,
            term,
            assignment: 1,
            after,
            version,
            under: (0, 0),
            entries: vec![(key, Kept::new(Counts::of(5)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        let _ = node.receive_built(1, copy(None, 1), ms(2));
        let mut off = table.clone();
        off.version = 2;
        off.shards[usize::from(shard)]
            .replicas
            .retain(|replica| *replica != 2);
        let _ = node.receive_built(1, Message::TableReply { table: off.clone() }, ms(3));
        let mut back = off;
        back.version = 3;
        back.shards[usize::from(shard)].replicas.push(2);
        let _ = node.receive_built(1, Message::TableReply { table: back }, ms(4));
        let answer = node.receive_built(1, copy(Some(1), 2), ms(5));
        let said = answer.iter().find_map(|(_, message)| match message {
            Message::Replicated { version, .. } => Some(*version),
            _ => None,
        });
        assert_eq!(said, Some(0), "said it holds a shard it dropped");
    }

    /// A replica that holds nothing of a shard its table makes it a replica of says so to the
    /// owner, unasked: taken off and put back, its owner never seeing it taken off, it would
    /// otherwise wait for a copy that never comes, the key it lacks quiet.
    #[test]
    fn a_replica_lacking_a_shard_says_so_unasked() {
        let mut node = member();
        let table = node.committed().cloned().unwrap();
        let Some(shard) = (0..4).find(|shard| {
            table.owner(*shard) == Some(1)
                && table.shards[usize::from(*shard)].replicas.contains(&2)
        }) else {
            panic!("no shard of 1 copied to 2");
        };
        let term = table.shards[usize::from(shard)].term;
        let whole = Message::Replicate {
            shard,
            term,
            assignment: 1,
            after: None,
            version: 1,
            under: (0, 0),
            entries: vec![(key_in(shard), Kept::new(Counts::of(5)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        let _ = node.receive_built(1, whole, ms(2));
        let lacking = |out: &Outbox| {
            out.iter().any(|(to, message)| {
                *to == 1
                    && matches!(message, Message::Lacking { lacked } if lacked.iter().any(|(lacked, _, _)| *lacked == shard))
            })
        };
        assert!(
            !(1..40).any(|at| lacking(&node.tick(ms(2 + at * 5)))),
            "said so holding it"
        );
        let mut off = table.clone();
        off.version = 2;
        off.shards[usize::from(shard)]
            .replicas
            .retain(|replica| *replica != 2);
        let _ = node.receive_built(1, Message::TableReply { table: off.clone() }, ms(300));
        let mut back = off;
        back.version = 3;
        back.shards[usize::from(shard)].replicas.push(2);
        let _ = node.receive_built(1, Message::TableReply { table: back }, ms(301));
        assert!(
            (1..40).any(|at| lacking(&node.tick(ms(301 + at * 5)))),
            "never said so"
        );
    }

    /// An owner told by a replica that it lacks the shard sends it the shard again, whatever
    /// the replica said before.
    #[test]
    fn an_owner_told_a_replica_lacks_the_shard_sends_it_again() {
        let (mut owner, shard, assignment, version) = owner_copying_to_2();
        let said = Message::Replicated {
            shard,
            term: 1,
            assignment,
            version,
            senders: 0,
        };
        let _ = owner.receive_built(2, said, ms(2));
        let _ = owner.receive_built(
            2,
            Message::Lacking {
                lacked: vec![(shard, 1, None)],
            },
            ms(3),
        );
        let again = (1..40).any(|at| {
            tick_agreed(&mut owner, ms(3 + at * 5)).iter().any(|(to, message)| {
                *to == 2
                    && matches!(
                        message,
                        Message::Replicate { shard: copied, after: None, .. } if *copied == shard
                    )
            })
        });
        assert!(again, "never sent the shard again");
    }

    /// Assignment numbers are an owner's own: a copy from another owner — one that formed the
    /// cluster again, under the same shard term, and numbered this pod's assignment as the
    /// last did — following the number this pod last held from the first, its whole copy lost,
    /// does not make it say it holds the shard.
    #[test]
    fn a_replica_never_lines_up_copies_from_two_owners() {
        let mut node = member();
        let term = 1;
        let key = key_in(0);
        let copy = |after, version, count| Message::Replicate {
            shard: 0,
            term,
            assignment: 1,
            after,
            version,
            under: (0, 0),
            entries: vec![(key, Kept::new(Counts::of(count)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        let _ = node.receive_built(1, copy(None, 1, 5), ms(2));
        let answer = node.receive_built(4, copy(Some(1), 2, 7), ms(3));
        let said = answer.iter().find_map(|(_, message)| match message {
            Message::Replicated { version, .. } => Some(*version),
            _ => None,
        });
        assert_eq!(said, Some(0), "lined up a copy from another owner");
    }

    /// An owner numbering its copies afresh — the cluster formed again, the replica a replica
    /// throughout — under a new assignment, its whole copy lost: a copy of the new assignment
    /// following the number the replica last held under the old one does not make it say it
    /// holds the shard.
    #[test]
    fn a_replica_never_lines_up_copies_across_assignments() {
        let mut node = member();
        let table = node.committed().cloned().unwrap();
        let Some(shard) = (0..4).find(|shard| {
            table.owner(*shard) == Some(1)
                && table.shards[usize::from(*shard)].replicas.contains(&2)
        }) else {
            panic!("no shard of 1 copied to 2");
        };
        let term = table.shards[usize::from(shard)].term;
        let key = key_in(shard);
        let copy = |assignment, after, version, count| Message::Replicate {
            shard,
            term,
            assignment,
            after,
            version,
            under: (0, 0),
            entries: vec![(key, Kept::new(Counts::of(count)))],
            dropped: Vec::new(),
            part: 0,
            more: false,
        };
        let _ = node.receive_built(1, copy(1, None, 1, 5), ms(2));
        let _ = node.receive_built(1, copy(1, Some(1), 2, 6), ms(3));
        // The new assignment's whole copy is lost; its next copy follows number 2.
        let answer = node.receive_built(1, copy(2, Some(2), 3, 7), ms(4));
        let said = answer.iter().find_map(|(_, message)| match message {
            Message::Replicated { version, .. } => Some(*version),
            _ => None,
        });
        assert_eq!(said, Some(0), "lined up copies of two assignments");
    }

    /// A newer naming reaching a candidate standing under an older one changes nothing about
    /// that candidacy: its votes are counted against the naming it stood under, so two of the
    /// first naming's five voters, named alone in the next, never make it lead.
    #[test]
    fn a_candidacy_counts_votes_against_the_naming_it_stood_under() {
        let mut node = Node::new(1, address(1), config(), [2, 3, 4, 5]);
        let form = |generation, voters: &[NodeId]| Message::Form {
            generation,
            voters: named(voters),
            latest: (0, 0),
        };
        let _ = node.receive_built(99, form(1, &[1, 2, 3, 4, 5]), ms(1));
        let stood = (1..200).any(|at| {
            node.tick(ms(at * 5))
                .iter()
                .any(|(_, message)| matches!(message, Message::StartJoin { .. }))
        });
        assert!(stood);
        let term = node.term();
        let _ = node.receive_built(99, form(2, &[1, 2]), ms(1_001));
        let _ = node.receive_built(2, Message::Join { term }, ms(1_002));
        assert!(
            !node.is_leader(),
            "led on two votes of the five it stood under"
        );
    }

    /// A pod given a generation's first table before its own naming reaches it — its first
    /// naming lost — its leader then gone before the table committed: the naming, arriving
    /// late, is still taken, and it stands to form the generation with the table it holds.
    #[test]
    fn a_naming_reaching_a_pod_after_the_first_table_is_still_taken() {
        let mut node = Node::new(3, address(3), config(), [1, 2]);
        let term = first_term(1);
        let _ = node.receive_built(
            1,
            Message::StartJoin {
                term,
                accepted: (0, 0),
            },
            ms(1),
        );
        let members = named(&[1, 2, 3]);
        let mut first = table::first(&members, 4, 2, term);
        first.voting = vec![1, 2, 3];
        let _ = node.receive_built(1, Message::Publish { table: first }, ms(2));
        assert_eq!(generation_of(node.accepted().0), 1);
        let _ = node.receive_built(
            99,
            Message::Form {
                generation: 1,
                voters: named(&[1, 2, 3]),
                latest: (0, 0),
            },
            ms(3),
        );
        // Named again every heartbeat, as the control plane does until the generation forms.
        let stood = (4..200).any(|at| {
            if at % 20 == 0 {
                let _ = node.receive_built(
                    99,
                    Message::Form {
                        generation: 1,
                        voters: named(&[1, 2, 3]),
                        latest: (0, 0),
                    },
                    ms(at * 5),
                );
            }
            node.tick(ms(at * 5))
                .iter()
                .any(|(_, message)| matches!(message, Message::StartJoin { .. }))
        });
        assert!(stood, "it never stood with the table it holds");
    }

    /// A pod named to form that votes for another gives the winner a `silence` to be heard,
    /// as it would a leader it had heard last then, before it stands itself: over a round trip
    /// longer than its part of `election_jitter`, standing sooner unseats the leader it has
    /// just elected, every term. With no leader heard by then, it stands.
    #[test]
    fn a_pod_that_votes_while_forming_waits_a_silence_before_it_stands() {
        let config = config();
        let mut node = Node::new(3, address(3), config, [1, 2]);
        let form = Message::Form {
            generation: 1,
            voters: named(&[1, 2, 3]),
            latest: (0, 0),
        };
        let _ = node.receive_built(99, form.clone(), ms(1));
        let voted = node.receive_built(
            1,
            Message::StartJoin {
                term: first_term(1),
                accepted: (0, 0),
            },
            ms(2),
        );
        assert!(
            voted
                .iter()
                .any(|(to, message)| *to == 1 && matches!(message, Message::Join { .. }))
        );
        // Named again every heartbeat, as the control plane does until the generation forms.
        let mut stood_at = None;
        for at in 1..=400 {
            let now = ms(2 + at * 5);
            if at % 20 == 0 {
                let _ = node.receive_built(99, form.clone(), now);
            }
            let out = node.tick(now);
            if out
                .iter()
                .any(|(_, message)| matches!(message, Message::StartJoin { .. }))
            {
                stood_at = Some(now);
                break;
            }
        }
        let stood_at = stood_at.expect("it never stood, no leader heard");
        assert!(
            stood_at >= ms(2) + config.silence,
            "stood {} ms after its vote",
            (stood_at - ms(2)) / 1_000_000
        );
        assert!(stood_at <= ms(2) + config.silence + config.election_jitter + ms(5));
    }

    /// An election no majority answers within two heartbeats is counted as come to nothing,
    /// once; one won is not.
    #[test]
    fn an_election_unanswered_for_two_heartbeats_is_counted_as_lapsed() {
        let config = config();
        let form = Message::Form {
            generation: 1,
            voters: named(&[1, 2, 3]),
            latest: (0, 0),
        };
        let stand = |node: &mut Node| {
            let _ = node.receive_built(99, form.clone(), ms(1));
            (1..100)
                .map(|at| ms(at * 5))
                .find(|now| {
                    node.tick(*now)
                        .iter()
                        .any(|(_, message)| matches!(message, Message::StartJoin { .. }))
                })
                .expect("it never stood")
        };
        let mut unanswered = Node::new(1, address(1), config, [2, 3]);
        let stood = stand(&mut unanswered);
        let _ = unanswered.tick(stood + config.heartbeat * 2);
        assert_eq!(unanswered.elections_lapsed(), 0, "lapsed at two heartbeats");
        let _ = unanswered.tick(stood + config.heartbeat * 2 + ms(5));
        assert_eq!(unanswered.elections_lapsed(), 1);
        let _ = unanswered.tick(stood + config.heartbeat * 2 + ms(10));
        assert_eq!(unanswered.elections_lapsed(), 1, "one lapse counted twice");

        let mut won = Node::new(1, address(1), config, [2, 3]);
        let stood = stand(&mut won);
        let term = won.term();
        let _ = won.receive_built(2, Message::Join { term }, stood + ms(1));
        assert!(won.is_leader());
        let _ = won.tick(stood + config.heartbeat * 3);
        assert_eq!(won.elections_lapsed(), 0);
    }

    /// A voter in a later term — one that stood to form the generation while cut off, then
    /// took the winner's table before standing again — never takes the leader's tables: the
    /// leader stands down, and leads again above that term.
    #[test]
    fn a_leader_hearing_a_voter_in_a_later_term_stands_down() {
        let mut node = Node::new(1, address(1), config(), [2, 3]);
        let members = named(&[1, 2, 3]);
        let first = table::first(&members, 4, 2, 1);
        let _ = node.receive_built(2, Message::TableReply { table: first }, ms(1));
        let ahead = 50;
        let mut led_below = false;
        let mut now = ms(1);
        // Pods 2 and 3 grant and accept whatever it asks, and hear it; from the second second
        // pod 3 is in term 50, following nobody.
        while now < ms(3_000) {
            now += ms(10);
            let mut queue = node.tick(now);
            led_below |= node.is_leader() && node.term() < ahead;
            for peer in [2, 3] {
                let later = peer == 3 && now > ms(1_000) && node.term() < ahead;
                let beat = Message::Heartbeat {
                    term: if later { ahead } else { node.term() },
                    leader: (node.is_leader() && !later).then_some(1),
                    committed: node.committed_stamp(),
                    fresh: false,
                    sent: now,
                    wall: 0,
                    hears: vec![(1, now), (2, now), (3, now)],
                    leased: true,
                    lacking: Vec::new(),
                };
                queue.extend(node.receive_built(peer, beat, now));
            }
            while let Some((to, message)) = queue.pop() {
                let answer = match message {
                    Message::PreVote { term, .. } => Message::PreVoteReply {
                        term,
                        granted: true,
                    },
                    Message::StartJoin { term, .. } => Message::Join { term },
                    Message::Publish { table } => Message::PublishAck {
                        stamp: table.stamp(),
                    },
                    Message::PublishChanges { changes, .. } => Message::PublishAck {
                        stamp: (changes.term, changes.version),
                    },
                    _ => continue,
                };
                queue.extend(node.receive_built(to, answer, now));
            }
        }
        assert!(led_below, "it led before pod 3 went ahead");
        assert!(
            node.is_leader() && node.term() > ahead,
            "term {}",
            node.term()
        );
    }

    /// A leader given a table committed in a later term — the voters elected another while
    /// their heartbeats to it were lost, and a pod that does not vote tells it first — takes
    /// that term and stands down. Leading on in its own, it would publish tables numbered
    /// below the one it has applied, which no pod in the later term takes.
    #[test]
    fn a_leader_given_a_table_of_a_later_term_stands_down() {
        let mut node = Node::new(1, address(1), config(), [2, 3, 4]);
        let first = table::first(&named(&[1, 2, 3, 4]), 4, 2, 1);
        assert_eq!(first.voting, [1, 2, 3]);
        let _ = node.receive_built(2, Message::TableReply { table: first }, ms(1));
        // Pods 2, 3 and 4 grant and accept whatever it asks, and hear it, until it leads with
        // a table of its own committed.
        let mut now = ms(1);
        while now < ms(3_000) && !(node.is_leader() && node.committed_stamp().0 == node.term()) {
            now += ms(10);
            let mut queue = node.tick(now);
            for peer in [2, 3, 4] {
                let beat = Message::Heartbeat {
                    term: node.term(),
                    leader: node.is_leader().then_some(1),
                    committed: node.committed_stamp(),
                    fresh: false,
                    sent: now,
                    wall: 0,
                    hears: vec![(1, now), (2, now), (3, now), (4, now)],
                    leased: true,
                    lacking: Vec::new(),
                };
                queue.extend(node.receive_built(peer, beat, now));
            }
            while let Some((to, message)) = queue.pop() {
                let answer = match message {
                    Message::PreVote { term, .. } => Message::PreVoteReply {
                        term,
                        granted: true,
                    },
                    Message::StartJoin { term, .. } => Message::Join { term },
                    Message::Publish { table } => Message::PublishAck {
                        stamp: table.stamp(),
                    },
                    Message::PublishChanges { changes, .. } => Message::PublishAck {
                        stamp: (changes.term, changes.version),
                    },
                    _ => continue,
                };
                queue.extend(node.receive_built(to, answer, now));
            }
        }
        let led = node.term();
        assert!(
            node.is_leader() && node.committed_stamp().0 == led,
            "it never led"
        );
        // The voters' last heartbeats still hold its lease; pod 4 gives it a table committed in
        // the next term, one taking in pod 5, which it does not hear.
        let mut later = node.committed().cloned().expect("it leads with a table");
        later.term = led + 1;
        later.version += 2;
        later.members.insert(5, address(5));
        let applied = later.stamp();
        let mut sent = node.receive_built(4, Message::TableReply { table: later }, now + ms(1));
        for at in 1..=10 {
            sent.extend(node.tick(now + ms(at * 5)));
        }
        assert_eq!(node.committed_stamp(), applied);
        assert!(!node.is_leader(), "it led on in term {led}");
        assert!(node.term() >= applied.0, "term {}", node.term());
        let below: Vec<Stamp> = sent
            .iter()
            .filter_map(|(_, message)| match message {
                Message::Publish { table } => Some(table.stamp()),
                Message::PublishChanges { changes, .. } => Some((changes.term, changes.version)),
                _ => None,
            })
            .filter(|stamp| *stamp < applied)
            .collect();
        assert!(below.is_empty(), "published {below:?} below {applied:?}");
        assert!(
            node.accepted_table()
                .is_some_and(|table| table.stamp() >= applied),
            "accepted {:?}",
            node.accepted_table().map(Table::stamp)
        );
    }

    /// A follower given a table committed in a later term takes the term and follows nobody
    /// until the winner's heartbeat: the leader of its old term leads nothing in the new one,
    /// and heard on, would have it refuse pre-votes while that pod leads on unaware.
    #[test]
    fn a_follower_given_a_table_of_a_later_term_follows_nobody_until_the_winner_is_heard() {
        let mut node = member();
        let beat = |term: u64, leader: NodeId, now: Time| Message::Heartbeat {
            term,
            leader: Some(leader),
            committed: (term, 1),
            fresh: false,
            sent: now,
            wall: 0,
            hears: vec![(1, now), (2, now), (3, now)],
            leased: true,
            lacking: Vec::new(),
        };
        let _ = node.receive_built(1, beat(1, 1, ms(2)), ms(2));
        assert_eq!((node.term(), node.leader), (1, Some(1)));
        let mut later = node.committed().cloned().expect("it holds a table");
        later.term = 2;
        later.version = 3;
        let _ = node.receive_built(3, Message::TableReply { table: later }, ms(3));
        assert_eq!((node.term(), node.leader), (2, None));
        assert!(!node.hears_leader(ms(4)));
        let _ = node.receive_built(3, beat(2, 3, ms(5)), ms(5));
        assert_eq!((node.term(), node.leader), (2, Some(3)));
    }

    /// A pod can accept a table that leaves it out, one that was never committed, and then win
    /// the next election with it: as leader it takes itself back in, as nobody else will.
    #[test]
    fn a_leader_left_out_of_its_table_takes_itself_back_in() {
        let mut node = Node::new(1, address(1), config(), [2, 3]);
        let members = named(&[1, 2, 3]);
        let first = table::first(&members, 4, 2, 1);
        let _ = node.receive_built(
            2,
            Message::TableReply {
                table: first.clone(),
            },
            ms(1),
        );
        let mut without = first;
        without.version = 2;
        without.members = named(&[2, 3]);
        for shard in &mut without.shards {
            shard.replicas.retain(|replica| *replica != 1);
            if shard.owner == Some(1) {
                shard.owner = shard.replicas.pop();
            }
        }
        let _ = node.receive_built(2, Message::Publish { table: without }, ms(2));
        // Pods 2 and 3 grant and accept whatever it asks, and hear it.
        let mut now = ms(2);
        while now < ms(3_000) {
            now += ms(10);
            let mut queue = node.tick(now);
            for peer in [2, 3] {
                let beat = Message::Heartbeat {
                    term: node.term(),
                    leader: node.is_leader().then_some(1),
                    committed: node.committed_stamp(),
                    fresh: false,
                    sent: now,
                    wall: 0,
                    hears: vec![(1, now), (2, now), (3, now)],
                    leased: true,
                    lacking: Vec::new(),
                };
                queue.extend(node.receive_built(peer, beat, now));
            }
            while let Some((to, message)) = queue.pop() {
                let answer = match message {
                    Message::PreVote { term, .. } => Message::PreVoteReply {
                        term,
                        granted: true,
                    },
                    Message::StartJoin { term, .. } => Message::Join { term },
                    Message::Publish { table } => Message::PublishAck {
                        stamp: table.stamp(),
                    },
                    Message::PublishChanges { changes, .. } => Message::PublishAck {
                        stamp: (changes.term, changes.version),
                    },
                    _ => continue,
                };
                queue.extend(node.receive_built(to, answer, now));
            }
        }
        assert!(node.is_leader());
        assert!(
            node.committed().is_some_and(|table| table.has_member(1)),
            "{:?}",
            node.committed()
        );
    }

    /// A voter the table has taken out of its members, cut off for a while, stands when the
    /// leader goes: else the leader's crash, with a majority of the voting set alive but none
    /// of them members, leaves nobody to lead.
    #[test]
    fn a_voter_that_is_not_a_member_stands_when_the_leader_goes() {
        let mut node = Node::new(3, address(3), config(), [1, 2]);
        let members = named(&[1, 2, 3]);
        let mut table = table::first(&members, 4, 2, 1);
        table.members = named(&[2]);
        for shard in &mut table.shards {
            shard.owner = Some(2);
            shard.replicas.clear();
        }
        let _ = node.receive_built(2, Message::TableReply { table }, ms(1));
        let mut asked = false;
        let mut now = ms(1);
        while now < ms(3_000) && !asked {
            now += ms(10);
            asked = node
                .tick(now)
                .iter()
                .any(|(_, message)| matches!(message, Message::PreVote { .. }));
        }
        assert!(asked, "never stood");
    }

    /// A pod that still hears its leader refuses a pre-vote, so a pod that alone has lost the
    /// leader cannot unseat it; once the leader has gone unheard for `silence`, it grants it.
    #[test]
    fn a_pre_vote_is_refused_while_the_leader_is_heard() {
        let mut node = member();
        let beat = Message::Heartbeat {
            term: 1,
            leader: Some(1),
            committed: (1, 1),
            fresh: false,
            sent: ms(10),
            wall: 0,
            hears: vec![(1, ms(10)), (2, ms(10)), (3, ms(10))],
            leased: true,
            lacking: Vec::new(),
        };
        let _ = node.receive_built(1, beat, ms(10));
        let ask = Message::PreVote {
            term: 2,
            accepted: (1, 1),
        };
        let refused = node.receive_built(3, ask.clone(), ms(20));
        assert!(
            refused.contains(&(
                3,
                Message::PreVoteReply {
                    term: 2,
                    granted: false
                }
            )),
            "{refused:?}"
        );
        let granted = node.receive_built(3, ask, ms(10) + config().silence + ms(1));
        assert!(
            granted.contains(&(
                3,
                Message::PreVoteReply {
                    term: 2,
                    granted: true
                }
            )),
            "{granted:?}"
        );
    }
}
