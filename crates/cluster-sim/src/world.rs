//! The simulated world: pods, links, clients and the queue of events between them.

use crate::Rng;
use crate::client::Outcome;
use crate::oracle::Oracle;
use edgerush_cluster::Message as StoreMessage;
use edgerush_cluster::table::Table;
use edgerush_cluster::{
    Authority, Builder, Built, Config, Held, KEY_BYTES, Key, Node, NodeId, ShardId, Time,
    generation_of, ms,
};
use edgerush_cluster_modes::{Message, Value};
use edgerush_cluster_synchronous::Rule;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};

mod asynchronous;
mod both;
mod synchronous;

pub use asynchronous::{Beside, CYCLE, Fleet, Plane};
pub use both::Caller;

/// How long a drained pod's process goes on before it ends: longer than any request's deadline,
/// so that what it has in flight is answered.
const LINGER: Time = 50_000_000;

/// Clients' identities start here, apart from every pod's.
pub const CLIENT_BASE: NodeId = 1_000_000;

/// What sets the clients' checks' randomness apart from the world's, from one seed.
const CHECKS_APART: u64 = 0x6368_6563_6b73;

/// What sets a client's checks' lane to a pod apart from its requests': a stream of its own.
const CHECK_LANE: NodeId = 1 << 61;

/// A stream between pods, as a pod's link sends each message (`wire::wire` in the service),
/// each a connection of its own: copies on one; heartbeats, votes, tables and handoffs on
/// another, waiting behind nothing else; and the rest — copies' answers, takings and lacks, and
/// the modes' messages — on a third.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Lane {
    Copies,
    Coordination,
    Rest,
}

impl Lane {
    /// The lane `message` goes on.
    fn of(message: &Message) -> Self {
        match both::as_store(message) {
            Some(StoreMessage::Replicate { .. }) => Self::Copies,
            Some(
                StoreMessage::Replicated { .. }
                | StoreMessage::Took { .. }
                | StoreMessage::Lacking { .. }
                | StoreMessage::Continue { .. }
                | StoreMessage::Coming { .. }
                | StoreMessage::Reserved { .. },
            )
            | None => Self::Rest,
            Some(_) => Self::Coordination,
        }
    }

    /// What sets the order along it apart from the other lanes' between the same two, beside
    /// [`CHECK_LANE`].
    const fn apart(self) -> NodeId {
        match self {
            Self::Rest => 0,
            Self::Copies => 1 << 62,
            Self::Coordination => 3 << 61,
        }
    }
}

/// The control plane's identity, apart from every pod's and client's.
pub const CONTROL: NodeId = CLIENT_BASE - 1;

/// One direction of a link between two endpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    /// The time every message takes at least.
    pub delay: Time,
    /// Up to this much more, at random.
    pub jitter: Time,
    /// Messages lost, per million.
    pub loss_per_million: u32,
    /// Whether nothing gets through.
    pub cut: bool,
    /// Bytes a second it carries; messages queue behind one another.
    pub bandwidth: u64,
    /// As TCP carries a message: one lost is sent again after this long, each retransmission
    /// lost waiting twice as long as the one before, and given up after fifteen, as Linux
    /// does; nothing behind it on its lane arrives first. `None`: a message lost is gone.
    pub retransmit: Option<Time>,
    /// The most bytes that may wait to be sent on its lanes, the bulk copies' and each other
    /// lane's, as a pod's link holds them (`COPIES_WAITING` and `REST_WAITING` in the
    /// service): a message that would take its lane past that, with something waiting
    /// already, is dropped and counted in [`Stats::full`]. One lane for everything waits as
    /// the rest's. `None`: whatever is sent waits its turn.
    pub waiting: Option<(u64, u64)>,
}

/// How many times TCP sends a segment again before giving the connection up (Linux's
/// `tcp_retries2`).
const TCP_RETRANSMISSIONS: u32 = 15;

/// The longest TCP waits between retransmissions (Linux's `TCP_RTO_MAX`).
const TCP_LONGEST_WAIT: Time = 120_000_000_000;

/// How much later than sent once a message on `link` arrives, retransmissions and all, or
/// `None` if it is lost.
fn late_by(link: &Link, rng: &mut Rng) -> Option<Time> {
    if !rng.chance(link.loss_per_million) {
        return Some(0);
    }
    let mut wait = link.retransmit?;
    let mut late: Time = 0;
    for _ in 0..TCP_RETRANSMISSIONS {
        late = late.saturating_add(wait);
        if !rng.chance(link.loss_per_million) {
            return Some(late);
        }
        wait = wait.saturating_mul(2).min(TCP_LONGEST_WAIT);
    }
    None
}

impl Link {
    /// A link within one data centre: 0.3 ms, up to 0.2 ms more, nothing lost, 1 Gbit/s.
    #[must_use]
    pub const fn lan() -> Self {
        Self {
            delay: 300_000,
            jitter: 200_000,
            loss_per_million: 0,
            cut: false,
            bandwidth: 125_000_000,
            retransmit: None,
            waiting: None,
        }
    }
}

/// One pod as the world runs it.
#[derive(Clone, Debug)]
struct Pod {
    node: edgerush_cluster_modes::Pod,
    alive: bool,
    /// When it started, on the world's clock.
    started: Time,
    /// How fast its clock runs against the world's, in parts per million, plus or minus.
    rate_ppm: i64,
    /// Its clock's reading when it started.
    offset: Time,
    /// When it was told to drain, if it was.
    draining_since: Option<Time>,
    /// When it was first drained, if it has been: it ends `LINGER` after.
    drained_since: Option<Time>,
    /// How far its wall clock is from the world's, plus or minus: the clock it decides
    /// requests under a rule by.
    skew: i64,
    /// Until when it is frozen, if it is: no ticks, and what reaches it waits, in order.
    frozen_until: Option<Time>,
    /// Until when what reaches it waits, in order, though it ticks: frozen, then working
    /// through what queued meanwhile.
    catching_up_until: Option<Time>,
    /// What builds the whole copies it hands out to be built apart, as a pod on sockets does
    /// on a thread of its own (#701), and when that is next free.
    builder: Builder<Value>,
    built_until: Time,
}

impl Pod {
    /// Until when it is frozen, if it is at `now`.
    fn frozen(&self, now: Time) -> Option<Time> {
        self.frozen_until.filter(|until| *until > now)
    }

    /// Until when what reaches it waits, if it does at `now`: frozen, or catching up.
    fn waits(&self, now: Time) -> Option<Time> {
        self.catching_up_until
            .filter(|until| *until > now)
            .or_else(|| self.frozen(now))
    }
}

impl Pod {
    /// Its own clock at the world's `now`.
    fn local(&self, now: Time) -> Time {
        let run = i128::from(now.saturating_sub(self.started));
        let scaled = run * (1_000_000 + i128::from(self.rate_ppm)) / 1_000_000;
        self.offset + u64::try_from(scaled.max(0)).unwrap_or(0)
    }
}

/// What can happen next.
#[derive(Clone, Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "most events are messages delivered: boxing them would allocate for each"
)]
enum Event {
    Deliver {
        from: NodeId,
        to: NodeId,
        message: Message,
    },
    Tick(NodeId),
    ControlTick,
    ClientSend(NodeId),
    ClientCheck(NodeId),
    /// A client's request could not reach `pod`: its stream down, the pod gone.
    Unreachable {
        client: NodeId,
        id: u64,
        pod: NodeId,
    },
    /// Client `client`'s check `id` of `pod` reaching the pod, or, `answered`, its answer
    /// reaching the client.
    Check {
        client: NodeId,
        pod: NodeId,
        id: u64,
        answered: bool,
    },
    /// Client `client`'s check `id` of `pod` refused: its link cut, or the pod gone.
    CheckRefused {
        client: NodeId,
        pod: NodeId,
        id: u64,
    },
    /// A part of a whole copy `pod` handed out to be built, built.
    Built {
        pod: NodeId,
        built: Built<Value>,
    },
    Sample,
}

/// What a run has measured.
#[derive(Clone, Debug, Default)]
pub struct Stats {
    /// Copies an owner sent a replica again: the same shard, shard term and number.
    pub copies_again: u64,
    /// Parts of copies and handoffs sent with more to follow: copies in more than one part.
    pub parts_more: u64,
    /// Parts of copies and handoffs that carried past `part_bytes`, more than one key among
    /// them: never, however many keys a shard holds.
    pub parts_over: u64,
    /// The most bytes of whole copies and repairs any owner had unanswered to one replica, by the
    /// store's count: never past `window_bytes`, however many keys or shards there are.
    pub most_unanswered: u64,
    /// The most bytes of copies, by the store's count, one pod sent one replica from one tick
    /// or one message: what its one thread builds at a time, where the world gives work no
    /// time. A pod's tick that built a megabyte for each of many replicas froze its thread for
    /// longer than an election waits (#610).
    pub most_copied_at_once: u64,
    /// The most bytes of whole copies and copies in parts any pod took in within one second,
    /// by the store's count: never much past `pace_bytes`, whoever sends them (#616).
    pub most_taken_a_second: u64,
    /// Whole copies sent, each counted once, at its first part: to a pod new to a shard, or to
    /// one holding it that its owner could not go on from (#616).
    pub whole_copies: u64,
    /// Requests counted more than once: a second answer "counted" sent a client for one.
    pub counted_twice: u64,
    /// Requests a client sent that could not reach their pod.
    pub unreachable: u64,
    /// Requests sent by clients.
    pub sent: u64,
    /// Requests counted.
    pub counted: u64,
    /// Requests left to `when_unreachable` at their deadline: refused under `deny`, admitted
    /// under `allow`.
    pub refused: u64,
    /// Requests refused for a key's limit.
    pub limited: u64,
    /// The time each counted request took.
    pub latencies: Vec<Time>,
    /// When each refusal happened, on the world's clock.
    pub refused_at: Vec<Time>,
    /// The time, summed over shards, two or more pods served one shard at once.
    pub overlap_total: Time,
    /// The longest any one shard was served by two or more pods at once.
    pub overlap_longest: Time,
    /// The time, summed over shards, no live pod served a shard.
    pub unserved_total: Time,
    /// The longest any one shard went unserved.
    pub unserved_longest: Time,
    /// What must never happen, as it happened.
    pub violations: Vec<String>,
    /// Terms a leader was elected in.
    pub terms: u64,
    /// The first moments two or more pods served one shard: when, which, and who.
    pub overlaps: Vec<(Time, ShardId, Vec<NodeId>)>,
    /// Bytes sent, every message counted by its size.
    pub bytes: u64,
    /// Messages pods sent to pods gone: in a real network each a connection tried and failed.
    pub to_gone: u64,
    /// Messages dropped as their lane already held what its link's `waiting` lets wait.
    pub full: u64,
    /// Shards a committed table handed, by plan, to a pod already gone: unserved until it is
    /// failed over again.
    pub moved_to_gone: u64,
    /// Bytes sent by kind of message.
    pub bytes_by_kind: BTreeMap<&'static str, u64>,
    /// Sends of give-backs, each give-back sent once or more.
    pub give_back_sends: u64,
}

impl Stats {
    /// The latency below which `share` of counted requests fell.
    #[must_use]
    pub fn latency(&self, share: f64) -> Time {
        let mut sorted = self.latencies.clone();
        sorted.sort_unstable();
        if sorted.is_empty() {
            return 0;
        }
        let last = sorted.len() - 1;
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss,
            reason = "an index into the sorted latencies"
        )]
        let index = ((last as f64) * share).round() as usize;
        sorted[index.min(last)]
    }
}

/// The world: pods of both modes, each over one store, and either mode's clients.
pub struct World {
    now: Time,
    rng: Rng,
    /// What the clients' checks draw on, apart from everything else, so that a seed's run
    /// goes as it did before clients checked, but where the checks change it.
    check_rng: Rng,
    queue: BinaryHeap<Reverse<(Time, u64)>>,
    events: BTreeMap<u64, Event>,
    seq: u64,
    pods: BTreeMap<NodeId, Pod>,
    clients: BTreeMap<NodeId, Caller>,
    default_link: Link,
    links: BTreeMap<(NodeId, NodeId), Link>,
    last_arrival: BTreeMap<(NodeId, NodeId), Time>,
    /// Hits applied to each key, as its store keeps it, each once by whichever pod applied
    /// them, over every life of the key and every owner: what each pod's count of it rose by
    /// as it took a data plane's report.
    applied: BTreeMap<Key, u64>,
    /// When each link's lane is next free to start sending, a pod's streams each a lane of its
    /// own, as each is a connection of its own: so that heartbeats never queue behind a
    /// replica's snapshot, nor behind the answers to copies or forwarded batches.
    link_free: BTreeMap<(NodeId, NodeId, Lane), Time>,
    /// Whether a pod's streams are lanes apart; one lane for everything if not.
    pub lanes: bool,
    config: Config,
    next_pod: NodeId,
    next_client: NodeId,
    /// The time between a pod's ticks.
    pub tick: Time,
    /// The time between samples of who serves each shard.
    pub sample: Time,
    /// The time a pod takes to build each part of a whole copy built apart, one after
    /// another (#701).
    pub build_time: Time,
    forwarding: bool,
    forwarder_decides: bool,
    /// What it measured.
    pub stats: Stats,
    /// Admissions per key, as clients were told.
    truth: BTreeMap<Key, u64>,
    /// Every key a client has asked under.
    asked: BTreeSet<Key>,
    leaders: BTreeMap<u64, NodeId>,
    tables: BTreeMap<(u64, u64), Table>,
    /// Each pod's table as last checked.
    held: BTreeMap<NodeId, (u64, u64)>,
    /// The rule clients' requests are held to, and whether `when_unreachable` admits.
    limit: Option<(Rule, bool)>,
    /// How the synchronous mode's clients check the pods.
    checks: crate::client::Checks,
    /// Under a rule, what clients were told, judged by the rule's reference.
    oracle: Option<Oracle>,
    /// The same, each decision judged at the true time it was made: what a skewed clock
    /// costs as a client sees it.
    true_time: Option<Oracle>,
    /// When each request a client made was decided by its key's owner, by that owner's wall
    /// clock — judged in the windows it decided in, so that a skewed clock shows where two
    /// owners disagree, not in every window it shifts — and by the world's.
    decided: BTreeMap<(NodeId, u64), (Time, Time)>,
    /// Each part `allow` admitted at its deadline before its owner decided it, by client and
    /// number: its key and when it was told, as it was told then, without a count. Its owner
    /// charging it after moves it to when the owner did.
    left_undecided: BTreeMap<(NodeId, u64), (Key, Time)>,
    overlap_since: BTreeMap<ShardId, Time>,
    unserved_since: BTreeMap<ShardId, Time>,
    sampling: bool,
    /// Whether clients have stopped sending.
    clients_stopped: bool,
    /// Every copy sent: owner, replica, shard, shard term and number.
    copies: BTreeSet<(NodeId, NodeId, ShardId, u64, u64, u32)>,
    /// Every request a client has been answered "counted" for: the client and its number.
    answered_counted: BTreeSet<(NodeId, u64)>,
    /// Every give-back a client has sent, which it may send more than once.
    give_backs: BTreeSet<(NodeId, u64)>,
    /// Each key clients sent another way than to the owner their table names, with that
    /// table's number: the pods it went to.
    long_way: BTreeMap<(Key, (u64, u64)), BTreeSet<NodeId>>,
    /// Pods stopped, when, and whether they drained first.
    pub stopped: Vec<(NodeId, Time, bool)>,
    /// How long a pod told to drain is given before it is killed.
    pub grace: Time,
    /// The control plane's part in forming the cluster.
    authority: Authority,
    /// Whether the control plane is down: it neither hears nor tells anyone.
    control_down: bool,
    /// How long the API goes on showing a pod running after it stopped.
    pub api_lag: Time,
    /// Pods the control plane judges gone while they run: Terminating on a node not ready.
    judged_gone: BTreeSet<NodeId>,
    /// For each pod, what it had taken in of whole copies and copies in parts after each of
    /// its steps of the last second, and when.
    taken: BTreeMap<NodeId, VecDeque<(Time, u64)>>,
}

impl World {
    /// An empty world from `seed`, its pods to be started with `config`.
    #[must_use]
    pub fn new(seed: u64, config: Config) -> Self {
        let mut world = Self {
            now: 0,
            rng: Rng::new(seed),
            check_rng: Rng::new(seed ^ CHECKS_APART),
            queue: BinaryHeap::new(),
            events: BTreeMap::new(),
            seq: 0,
            pods: BTreeMap::new(),
            clients: BTreeMap::new(),
            default_link: Link::lan(),
            links: BTreeMap::new(),
            last_arrival: BTreeMap::new(),
            applied: BTreeMap::new(),
            link_free: BTreeMap::new(),
            lanes: true,
            config,
            next_pod: 1,
            next_client: CLIENT_BASE,
            tick: ms(5),
            sample: ms(1),
            build_time: 0,
            forwarding: false,
            forwarder_decides: false,
            stats: Stats::default(),
            truth: BTreeMap::new(),
            asked: BTreeSet::new(),
            leaders: BTreeMap::new(),
            tables: BTreeMap::new(),
            held: BTreeMap::new(),
            limit: None,
            checks: crate::client::Checks::default(),
            oracle: None,
            true_time: None,
            decided: BTreeMap::new(),
            left_undecided: BTreeMap::new(),
            overlap_since: BTreeMap::new(),
            unserved_since: BTreeMap::new(),
            sampling: false,
            clients_stopped: false,
            copies: BTreeSet::new(),
            answered_counted: BTreeSet::new(),
            give_backs: BTreeSet::new(),
            long_way: BTreeMap::new(),
            stopped: Vec::new(),
            grace: ms(30_000),
            authority: Authority::new(&config),
            control_down: false,
            api_lag: ms(1_000),
            judged_gone: BTreeSet::new(),
            taken: BTreeMap::new(),
        };
        world.schedule(0, Event::ControlTick);
        world
    }

    /// Takes the control plane down, or brings it back up.
    pub fn set_control_down(&mut self, down: bool) {
        self.control_down = down;
    }

    /// Restarts the control plane: it forgets all but the generation last formed.
    pub fn restart_control(&mut self) {
        self.authority.restart();
    }

    /// The generation the control plane last formed.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.authority.generation()
    }

    /// Has the control plane judge `id` gone though it runs, as a pod Terminating on a node not
    /// ready beyond the timeout.
    pub fn judge_gone(&mut self, id: NodeId) {
        self.judged_gone.insert(id);
    }

    /// The pods the API shows running, with their addresses: alive and not judged gone, or
    /// stopped within `api_lag`.
    fn api_running(&self) -> BTreeMap<NodeId, String> {
        let stopped: BTreeMap<NodeId, Time> =
            self.stopped.iter().map(|(id, at, _)| (*id, *at)).collect();
        self.pods
            .iter()
            .filter(|(id, pod)| {
                if self.judged_gone.contains(id) {
                    return false;
                }
                pod.alive
                    || stopped
                        .get(id)
                        .is_some_and(|at| self.now.saturating_sub(*at) < self.api_lag)
            })
            .map(|(id, _)| (*id, address(*id)))
            .collect()
    }

    /// The world's clock.
    #[must_use]
    pub const fn now(&self) -> Time {
        self.now
    }

    /// The pods' config.
    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.config
    }

    fn schedule(&mut self, at: Time, event: Event) {
        self.seq += 1;
        self.events.insert(self.seq, event);
        self.queue.push(Reverse((at, self.seq)));
    }

    /// `n` new pods, started together, for the control plane to name to form the cluster.
    pub fn start_cluster(&mut self, n: usize) -> Vec<NodeId> {
        let ids: Vec<NodeId> = (0..n)
            .map(|_| {
                let id = self.next_pod;
                self.next_pod += 1;
                id
            })
            .collect();
        for id in &ids {
            self.spawn(*id, self.config, ids.iter().copied());
        }
        ids
    }

    /// One new pod, knowing every pod alive.
    pub fn add_pod(&mut self) -> NodeId {
        let id = self.next_pod;
        self.next_pod += 1;
        let peers: Vec<NodeId> = self.alive().collect();
        self.spawn(id, self.config, peers);
        id
    }

    fn spawn(&mut self, id: NodeId, config: Config, peers: impl IntoIterator<Item = NodeId>) {
        let peers = peers.into_iter().collect();
        let node = both::pod(id, config, peers, self.forwarding, self.forwarder_decides);
        // A clock started anywhere in its first second.
        let offset = self.rng.below(ms(1_000));
        self.pods.insert(
            id,
            Pod {
                node,
                alive: true,
                started: self.now,
                rate_ppm: 0,
                offset,
                draining_since: None,
                drained_since: None,
                frozen_until: None,
                catching_up_until: None,
                skew: 0,
                builder: Builder::default(),
                built_until: 0,
            },
        );
        let first = self.now + self.rng.below(self.tick);
        self.schedule(first, Event::Tick(id));
    }

    /// Clients added from now have every request held to `rule` by its key's owner, and
    /// `when_unreachable` admits, if `allow`, or refuses.
    pub fn set_limit(&mut self, rule: Rule, allow: bool) {
        self.limit = Some((rule, allow));
        self.oracle = Some(Oracle::new(rule));
        self.true_time = Some(Oracle::new(rule));
    }

    /// Sets `id`'s wall clock `skew` off the world's, ahead or behind.
    pub fn set_wall_skew(&mut self, id: NodeId, skew: i64) {
        if let Some(pod) = self.pods.get_mut(&id) {
            pod.skew = skew;
        }
    }

    /// Admissions the rule's reference would have refused, as clients were told.
    #[must_use]
    pub fn overshoot(&self) -> u64 {
        self.oracle.as_ref().map_or(0, Oracle::overshoot)
    }

    /// The most a key was admitted beyond the rule at once by its owners, what `allow`
    /// admitted without a count aside: two owners each admitting a whole window make one
    /// limit's worth.
    #[must_use]
    pub fn overshoot_peak(&self) -> u64 {
        self.oracle.as_ref().map_or(0, Oracle::overshoot_peak)
    }

    /// Requests refused under the rule while every key they were under had room: refusals
    /// within the rate.
    #[must_use]
    pub fn shaved(&self) -> u64 {
        self.oracle.as_ref().map_or(0, Oracle::shaved)
    }

    /// Requests `when_unreachable` refused, under `deny`, while their keys had room.
    #[must_use]
    pub fn refused_with_room(&self) -> u64 {
        self.oracle.as_ref().map_or(0, Oracle::refused_with_room)
    }

    /// What clients were told, each decision judged at the true time it was made rather
    /// than by its owner's wall clock: with clocks skewed, what the skew costs as clients
    /// see it, beside what [`World::shaved`] and the rest say owners disagreed.
    #[must_use]
    pub const fn in_true_time(&self) -> Option<&Oracle> {
        self.true_time.as_ref()
    }

    /// Every client stops sending: the keys go quiet, what is in flight still answered.
    pub fn stop_clients(&mut self) {
        self.clients_stopped = true;
    }

    /// Starts measuring who serves each shard, every `sample`.
    pub fn start_sampling(&mut self) {
        if !self.sampling {
            self.sampling = true;
            self.schedule(self.now + self.sample, Event::Sample);
        }
    }

    /// The pods alive.
    pub fn alive(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.pods
            .iter()
            .filter(|(_, pod)| pod.alive)
            .map(|(id, _)| *id)
    }

    /// The pod `id`'s node.
    #[must_use]
    pub fn node(&self, id: NodeId) -> Option<&Node<Value>> {
        self.pods.get(&id).map(|pod| pod.node.store())
    }

    /// Whether `id` is alive.
    #[must_use]
    pub fn is_alive(&self, id: NodeId) -> bool {
        self.pods.get(&id).is_some_and(|pod| pod.alive)
    }

    /// The live leader of the highest term, if any.
    #[must_use]
    pub fn leader(&self) -> Option<NodeId> {
        self.pods
            .iter()
            .filter(|(_, pod)| pod.alive && pod.node.store().is_leader())
            .max_by_key(|(_, pod)| pod.node.store().term())
            .map(|(id, _)| *id)
    }

    /// The latest committed table any live pod holds.
    #[must_use]
    pub fn table(&self) -> Option<&Table> {
        self.pods
            .values()
            .filter(|pod| pod.alive)
            .filter_map(|pod| pod.node.store().committed())
            .max_by_key(|table| table.stamp())
    }

    /// Every table committed so far, in order.
    pub fn history(&self) -> impl Iterator<Item = &Table> + '_ {
        self.tables.values()
    }

    /// Kills `id` without warning.
    pub fn crash(&mut self, id: NodeId) {
        if let Some(pod) = self.pods.get_mut(&id)
            && pod.alive
        {
            pod.alive = false;
            self.stopped.push((id, self.now, false));
        }
    }

    /// Freezes `id` for `for_`, as a process stopped by CPU throttling or a stalled node is:
    /// its clock runs on, but it does nothing, and what is sent to it waits, then reaches it
    /// all at once, in order.
    pub fn freeze(&mut self, id: NodeId, for_: Time) {
        self.freeze_catching_up(id, for_, 0);
    }

    /// Freezes `id` for `for_`, as [`freeze`](Self::freeze) does, and then, thawed, has it
    /// tick at once but take what queued meanwhile only `catch_up` later, as a process's one
    /// task works through what waited for it: its first heartbeats go out before it has heard
    /// any of those sent it while it was frozen.
    pub fn freeze_catching_up(&mut self, id: NodeId, for_: Time, catch_up: Time) {
        let until = self.now + for_;
        if let Some(pod) = self.pods.get_mut(&id) {
            pod.frozen_until = Some(until);
            pod.catching_up_until = Some(until + catch_up);
        }
    }

    /// Tells `id` to stop: it drains, and is stopped once drained, or killed after `grace`.
    pub fn drain(&mut self, id: NodeId) {
        if let Some(pod) = self.pods.get_mut(&id)
            && pod.alive
        {
            pod.node.store_mut().drain();
            pod.draining_since = Some(self.now);
        }
    }

    /// Asks the leader to relocate `shard`'s replica `replacing` to `to`, as its planner will:
    /// put in its next table if it stands. Whether a leader took it shows in the tables.
    pub fn relocate(&mut self, shard: ShardId, to: NodeId, replacing: NodeId) {
        if let Some(leader) = self.leader()
            && let Some(pod) = self.pods.get_mut(&leader)
        {
            pod.node.store_mut().relocate(shard, to, replacing);
        }
    }

    /// Sets `id`'s clock running `ppm` parts per million fast, or slow if negative.
    pub fn set_clock_rate(&mut self, id: NodeId, ppm: i64) {
        let now = self.now;
        if let Some(pod) = self.pods.get_mut(&id) {
            let reading = pod.local(now);
            pod.offset = reading;
            pod.started = now;
            pod.rate_ppm = ppm;
        }
    }

    /// The link from `from` to `to`.
    fn link(&self, from: NodeId, to: NodeId) -> Link {
        self.links
            .get(&(from, to))
            .copied()
            .unwrap_or(self.default_link)
    }

    /// Every link not set apart becomes `link`.
    pub fn set_default_link(&mut self, link: Link) {
        self.default_link = link;
    }

    /// The link from `from` to `to` becomes `link`.
    pub fn set_link(&mut self, from: NodeId, to: NodeId, link: Link) {
        self.links.insert((from, to), link);
    }

    /// Nothing from `from` reaches `to`.
    pub fn cut_one_way(&mut self, from: NodeId, to: NodeId) {
        let mut link = self.link(from, to);
        link.cut = true;
        self.set_link(from, to, link);
    }

    /// Nothing between `a` and `b`, either way.
    pub fn cut(&mut self, a: NodeId, b: NodeId) {
        self.cut_one_way(a, b);
        self.cut_one_way(b, a);
    }

    /// `pod` cut off from every other pod, both ways; clients still reach it.
    pub fn isolate(&mut self, pod: NodeId) {
        let others: Vec<NodeId> = self
            .pods
            .keys()
            .copied()
            .filter(|other| *other != pod)
            .collect();
        for other in others {
            self.cut(pod, other);
        }
    }

    /// Every client's identity.
    pub fn client_ids(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.clients.keys().copied()
    }

    /// Every client cut off from `pod`, both ways; the pods still hear each other.
    pub fn cut_clients_from(&mut self, pod: NodeId) {
        let clients: Vec<NodeId> = self.clients.keys().copied().collect();
        for client in clients {
            self.cut(client, pod);
        }
    }

    /// Every pod cut off from every other; clients still reach them all.
    pub fn cut_pods_apart(&mut self) {
        let pods: Vec<NodeId> = self.pods.keys().copied().collect();
        for a in &pods {
            for b in &pods {
                if a != b {
                    self.cut_one_way(*a, *b);
                }
            }
        }
    }

    /// Every link back as the default.
    pub fn heal(&mut self) {
        self.links.clear();
    }

    /// Runs for `duration`.
    pub fn run_for(&mut self, duration: Time) {
        let until = self.now + duration;
        self.run_until(until);
    }

    /// Runs until the world's clock reads `until`.
    pub fn run_until(&mut self, until: Time) {
        while let Some(Reverse((at, seq))) = self.queue.peek().copied() {
            if at > until {
                break;
            }
            self.queue.pop();
            self.now = at;
            if let Some(event) = self.events.remove(&seq) {
                self.handle(event);
            }
        }
        self.now = until;
    }

    /// Runs until `done` holds, checked every 10 ms, for at most `limit`; how long it took.
    pub fn run_while_not(
        &mut self,
        limit: Time,
        mut done: impl FnMut(&Self) -> bool,
    ) -> Option<Time> {
        let start = self.now;
        while self.now - start < limit {
            if done(self) {
                return Some(self.now - start);
            }
            self.run_for(ms(10));
        }
        done(self).then(|| self.now - start)
    }

    /// Whether the cluster is settled: one live leader, every live pod a member on its table,
    /// no moves outstanding, and every shard owned by a live member.
    #[must_use]
    pub fn settled(&self) -> bool {
        let Some(leader) = self.leader() else {
            return false;
        };
        let Some(table) = self.node(leader).and_then(Node::committed) else {
            return false;
        };
        let members_on_it = table.members.keys().all(|member| {
            self.node(*member)
                .and_then(Node::committed)
                .is_some_and(|theirs| theirs.stamp() == table.stamp())
                && self.is_alive(*member)
        });
        members_on_it
            && self.alive().all(|pod| table.has_member(pod))
            && table.moves.is_empty()
            && table
                .shards
                .iter()
                .all(|shard| shard.owner.is_some_and(|owner| self.is_alive(owner)))
    }

    /// Whether a live pod is building a whole copy apart (#701).
    #[must_use]
    pub fn building(&self) -> bool {
        self.alive().any(|id| {
            self.node(id)
                .is_some_and(|node| (0..self.config.shards).any(|shard| node.is_building(shard)))
        })
    }

    /// Give-backs sent, by clients and by pods gathering, each counted once however often it
    /// was sent.
    #[must_use]
    pub fn give_backs(&self) -> u64 {
        self.give_backs.len() as u64
    }

    /// Each key clients sent another way than to the owner their table names, with that
    /// table's number, and the pods it went to: a data plane sends a key one way.
    #[must_use]
    pub const fn long_way(&self) -> &BTreeMap<(Key, (u64, u64)), BTreeSet<NodeId>> {
        &self.long_way
    }

    fn handle(&mut self, event: Event) {
        match event {
            Event::Deliver { from, to, message } => self.deliver(from, to, message),
            Event::Tick(id) => self.on_tick(id),
            Event::ControlTick => self.on_control_tick(),
            Event::ClientSend(id) => self.client_send(id),
            Event::ClientCheck(id) => self.client_check(id),
            Event::Unreachable { client, id, pod } => self.client_unreachable(client, id, pod),
            Event::Check {
                client,
                pod,
                id,
                answered,
            } => self.check_arrived(client, pod, id, answered),
            Event::CheckRefused { client, pod, id } => self.check_refused(client, pod, id),
            Event::Built { pod, built } => self.on_built(pod, built),
            Event::Sample => self.on_sample(),
        }
    }

    fn send(&mut self, from: NodeId, to: NodeId, message: Message) {
        if let Some(StoreMessage::Replicate {
            shard,
            term,
            version,
            part,
            ..
        }) = both::as_store(&message)
            && !self
                .copies
                .insert((from, to, *shard, *term, *version, *part))
        {
            self.stats.copies_again += 1;
        }
        if let Some(
            StoreMessage::Replicate {
                entries,
                dropped,
                more,
                ..
            }
            | StoreMessage::Handoff {
                entries,
                dropped,
                more,
                ..
            },
        ) = both::as_store(&message)
        {
            let named = both::as_store(&message).map_or(0, named_behind);
            let bytes = entries.iter().map(|(_, kept)| kept.bytes()).sum::<u64>()
                + KEY_BYTES * (dropped.len() + named) as u64;
            if bytes > self.config.part_bytes && entries.len() + dropped.len() + named > 1 {
                self.stats.parts_over += 1;
            }
            if *more {
                self.stats.parts_more += 1;
            }
        }
        self.on_send(from, to, &message);
        let link = self.link(from, to);
        if link.cut {
            // A client knows its stream to a pod is down, as a data plane does from a connect
            // that fails or a stream that breaks.
            self.found_unreachable(from, to, &message);
            return;
        }
        let bytes = both::size(&message);
        let lane = if self.lanes {
            Lane::of(&message)
        } else {
            Lane::Rest
        };
        let free = self.link_free.get(&(from, to, lane)).copied().unwrap_or(0);
        if let Some((copies, rest)) = link.waiting {
            // What its lane has yet to send, as a pod's link counts what waits on a stream.
            let waiting =
                free.saturating_sub(self.now).saturating_mul(link.bandwidth) / 1_000_000_000;
            let most = if lane == Lane::Copies { copies } else { rest };
            if waiting != 0 && waiting.saturating_add(bytes) > most {
                self.stats.full += 1;
                return;
            }
        }
        let Some(late) = late_by(&link, &mut self.rng) else {
            return;
        };
        // Sent once the link has sent what it already had, taking its size's time.
        let sending = bytes.saturating_mul(1_000_000_000) / link.bandwidth.max(1);
        let sent = self.now.max(free) + sending;
        self.link_free.insert((from, to, lane), sent);
        self.stats.bytes += bytes;
        *self
            .stats
            .bytes_by_kind
            .entry(both::kind(&message))
            .or_insert(0) += bytes;
        let delay = link.delay + self.rng.below(link.jitter.max(1));
        // In order along one lane, as along one stream.
        let along = (from, to.wrapping_add(lane.apart()));
        let last = self.last_arrival.get(&along).copied().unwrap_or(0);
        let at = (sent + delay + late).max(last);
        self.last_arrival.insert(along, at);
        self.schedule(at, Event::Deliver { from, to, message });
    }

    fn on_control_tick(&mut self) {
        if !self.control_down {
            let running = self.api_running();
            let out = self.authority.tick::<Value>(self.now, &running);
            for (to, message) in out {
                self.send(CONTROL, to, message.into());
            }
        }
        let next = self.now + self.tick;
        self.schedule(next, Event::ControlTick);
    }

    fn deliver(&mut self, from: NodeId, to: NodeId, message: Message) {
        if to == CONTROL {
            if !self.control_down
                && let Some(message) = both::into_store(message)
            {
                self.authority.receive(from, message);
            }
            return;
        }
        if to >= CLIENT_BASE {
            self.deliver_to_caller(from, to, message);
            return;
        }
        let now = self.now;
        if !self.pods.get(&to).is_some_and(|pod| pod.alive) {
            if from < CONTROL {
                self.stats.to_gone += 1;
            }
            // A pod gone resets its streams.
            self.found_unreachable(from, to, &message);
            return;
        }
        let Some(pod) = self.pods.get_mut(&to) else {
            return;
        };
        if let Some(until) = pod.waits(now) {
            self.schedule(until, Event::Deliver { from, to, message });
            return;
        }
        let local = pod.local(now);
        pod.node
            .store_mut()
            .set_wall_offset(wall_offset(now, local, pod.skew));
        let reported = both::reported(&message);
        let before: Vec<u64> = reported
            .iter()
            .map(|key| both::counted(&pod.node, *key))
            .collect();
        let out = pod.node.receive(from, message, local);
        for (key, before) in reported.iter().zip(before) {
            // Lower after, the key was made afresh, or taken from a copy converted later
            // (#690): what it holds now was applied in this step.
            let after = both::counted(&pod.node, *key);
            let rose = if after >= before {
                after - before
            } else {
                after
            };
            *self.applied.entry(*key).or_insert(0) += rose;
        }
        self.after(to, out);
    }

    /// A part of a whole copy `id` handed out, built: given back to it, unless it is gone,
    /// its builds with it; once thawed, if it is frozen, its builds stopped with it.
    fn on_built(&mut self, id: NodeId, built: Built<Value>) {
        let now = self.now;
        let Some(pod) = self.pods.get_mut(&id).filter(|pod| pod.alive) else {
            return;
        };
        if let Some(until) = pod.waits(now) {
            self.schedule(until, Event::Built { pod: id, built });
            return;
        }
        let local = pod.local(now);
        pod.node
            .store_mut()
            .set_wall_offset(wall_offset(now, local, pod.skew));
        let out = pod.node.built(built, local);
        self.after(id, out);
    }

    /// Hits applied to `key`, as its store keeps it, each once by whichever pod applied them,
    /// over every life of the key and every owner.
    #[must_use]
    pub fn applied(&self, key: Key) -> u64 {
        self.applied.get(&key).copied().unwrap_or(0)
    }

    fn on_tick(&mut self, id: NodeId) {
        let now = self.now;
        let grace = self.grace;
        let Some(pod) = self.pods.get_mut(&id) else {
            return;
        };
        if !pod.alive {
            return;
        }
        if let Some(until) = pod.frozen(now) {
            self.schedule(until, Event::Tick(id));
            return;
        }
        let local = pod.local(now);
        pod.node
            .store_mut()
            .set_wall_offset(wall_offset(now, local, pod.skew));
        let out = pod.node.tick(local);
        // A drained pod's process ends once what it has in flight is answered — requests it
        // forwarded, their answers coming back through it — as a graceful shutdown does.
        let drained = pod.node.store().drained()
            && now.saturating_sub(*pod.drained_since.get_or_insert(now)) >= LINGER;
        let overdue = pod
            .draining_since
            .is_some_and(|since| now.saturating_sub(since) > grace);
        self.after(id, out);
        if drained || overdue {
            if let Some(pod) = self.pods.get_mut(&id) {
                pod.alive = false;
            }
            self.stopped.push((id, now, drained));
            return;
        }
        let next = now + self.tick;
        self.schedule(next, Event::Tick(id));
    }

    /// Sends what pod `id` gave back, then checks what must never happen. The shards it let
    /// go of are freed here, in its turn, where a pod on sockets frees them on a thread of
    /// its own (#618).
    fn after(&mut self, id: NodeId, out: Vec<(NodeId, Message)>) {
        let mut built = Vec::new();
        if let Some(pod) = self.pods.get_mut(&id) {
            drop(pod.node.store_mut().take_dropped());
            // What it hands out to be built is built in turn, each part `build_time` after the
            // last: given up, let go of at once.
            for work in pod.node.store_mut().take_builds() {
                if let Some(part) = pod.builder.run(work) {
                    pod.built_until = pod.built_until.max(self.now) + self.build_time;
                    built.push((pod.built_until, part));
                }
            }
        }
        for (at, part) in built {
            self.schedule(
                at,
                Event::Built {
                    pod: id,
                    built: part,
                },
            );
        }
        let mut copied: BTreeMap<NodeId, u64> = BTreeMap::new();
        for (to, message) in &out {
            if let Some(StoreMessage::Replicate {
                after: None,
                part: 0,
                ..
            }) = both::as_store(message)
            {
                self.stats.whole_copies += 1;
            }
            if let Some(StoreMessage::Replicate {
                entries, dropped, ..
            }) = both::as_store(message)
            {
                *copied.entry(*to).or_default() +=
                    entries.iter().map(|(_, kept)| kept.bytes()).sum::<u64>()
                        + KEY_BYTES * dropped.len() as u64;
            }
        }
        let most = copied.into_values().max().unwrap_or(0);
        self.stats.most_copied_at_once = self.stats.most_copied_at_once.max(most);
        for (to, message) in out {
            self.send(id, to, message);
        }
        if let Some(pod) = self.pods.get(&id) {
            let unanswered = pod.node.store().most_unanswered_bytes();
            self.stats.most_unanswered = self.stats.most_unanswered.max(unanswered);
            let taken = pod.node.store().paced_bytes_taken();
            let seen = self.taken.entry(id).or_default();
            seen.push_back((self.now, taken));
            while seen
                .front()
                .is_some_and(|(at, _)| self.now.saturating_sub(*at) > ms(1_000))
            {
                seen.pop_front();
            }
            let within = seen
                .front()
                .map_or(0, |(_, then)| taken.saturating_sub(*then));
            self.stats.most_taken_a_second = self.stats.most_taken_a_second.max(within);
        }
        self.check(id);
    }

    fn check(&mut self, id: NodeId) {
        let Some(pod) = self.pods.get(&id) else {
            return;
        };
        if pod.node.store().is_leader() {
            let term = pod.node.store().term();
            match self.leaders.get(&term) {
                Some(other) if *other != id => {
                    self.stats
                        .violations
                        .push(format!("term {term}: leaders {other} and {id}"));
                }
                Some(_) => {}
                None => {
                    self.leaders.insert(term, id);
                    self.stats.terms += 1;
                }
            }
        }
        if let Some(table) = pod.node.store().committed()
            && !self.tables.contains_key(&table.stamp())
        {
            let stamp = table.stamp();
            let accepted = |member: NodeId| {
                self.pods
                    .get(&member)
                    .is_some_and(|pod| pod.node.store().accepted() >= stamp)
            };
            // The table before, in the same generation: a generation's first needs only those
            // the control plane named, its own voting set.
            let before = self
                .tables
                .range(..stamp)
                .next_back()
                .filter(|(before, _)| generation_of(before.0) == generation_of(stamp.0))
                .map(|(_, before)| before.voting.clone());
            let own = edgerush_cluster::table::is_quorum(&table.voting, accepted);
            let old =
                before.is_none_or(|voting| edgerush_cluster::table::is_quorum(&voting, accepted));
            if !own || !old {
                self.stats.violations.push(format!(
                    "{stamp:?} committed without a majority of {}",
                    if own {
                        "the voting set before"
                    } else {
                        "its voting set"
                    }
                ));
            }
        }
        let Some(pod) = self.pods.get(&id) else {
            return;
        };
        if let Some(table) = pod.node.store().committed() {
            match self.tables.get(&table.stamp()) {
                Some(seen) if seen != table => {
                    let stamp = table.stamp();
                    self.stats
                        .violations
                        .push(format!("two tables committed as {stamp:?}"));
                }
                Some(_) => {}
                None => {
                    let stamp = table.stamp();
                    if let Some(base) = self.base_of(stamp) {
                        let base = &self.tables[&base];
                        let gone = |pod: NodeId| !self.pods.get(&pod).is_some_and(|pod| pod.alive);
                        self.stats.moved_to_gone += (0..table.shards.len())
                            .filter_map(|index| ShardId::try_from(index).ok())
                            .filter(|shard| {
                                let to = table.owner(*shard);
                                to != base.owner(*shard)
                                    && to.is_some_and(gone)
                                    && to == base.move_of(*shard)
                            })
                            .count() as u64;
                        if let Some(broken) = moved_on_badly(base, table) {
                            self.stats
                                .violations
                                .push(format!("{stamp:?} after {:?}: {broken}", base.stamp()));
                        }
                    }
                    self.tables.insert(stamp, table.clone());
                }
            }
            self.held.insert(id, table.stamp());
        }
    }

    /// The table one committed as `stamp` follows: the one before in its generation; or, the
    /// first of its generation, the latest held by a pod alive — the cluster formed again from
    /// what it left — and none if every pod holding one is gone.
    fn base_of(&self, stamp: (u64, u64)) -> Option<(u64, u64)> {
        let before = self
            .tables
            .range(..stamp)
            .next_back()
            .map(|(before, _)| *before)?;
        if generation_of(before.0) == generation_of(stamp.0) {
            return Some(before);
        }
        self.held
            .iter()
            .filter(|(pod, held)| self.pods.get(pod).is_some_and(|pod| pod.alive) && **held < stamp)
            .map(|(_, held)| *held)
            .max()
    }

    fn live_pods(&self) -> Vec<NodeId> {
        self.alive().collect()
    }

    /// How a request client `client` made ended, each key with its part's number: the truth
    /// as clients were told it, and under a rule, to the oracle, each part at the time its
    /// owner decided it — by its wall clock, and to the true-time oracle by the world's — or
    /// for one left to `when_unreachable`, the time then. Under `allow`, which admits a request
    /// left to it, a part its owner charged is told at the time the owner charged it, as any
    /// admission is: its charge held the key's allowance from then, its other part not yet
    /// answered. One its owner has not decided yet is told now without a count, and moved to
    /// when its owner charges it, if it does (06 §4: the charge of an answer too late counts).
    fn record(&mut self, client: NodeId, outcome: Outcome, parts: &[(Key, u64)]) {
        let now = self.now;
        let allow = self.limit.is_some_and(|(_, allow)| allow);
        let (own, world): (Timed, Timed) = parts
            .iter()
            .map(|(key, id)| {
                let (own, world) = match outcome {
                    Outcome::Refused if !allow => (now, now),
                    _ => self
                        .decided
                        .get(&(client, *id))
                        .copied()
                        .unwrap_or((now, now)),
                };
                ((*key, own), (*key, world))
            })
            .unzip();
        match outcome {
            Outcome::Counted(took) => {
                self.stats.counted += 1;
                self.stats.latencies.push(took);
                if self.oracle.is_none() {
                    for (key, _) in parts {
                        *self.truth.entry(*key).or_insert(0) += 1;
                    }
                }
            }
            Outcome::Refused => {
                self.stats.refused += 1;
                self.stats.refused_at.push(now);
                if allow {
                    for (key, id) in parts {
                        if !self.decided.contains_key(&(client, *id)) {
                            self.left_undecided.insert((client, *id), (*key, now));
                        }
                    }
                }
            }
            Outcome::Limited => self.stats.limited += 1,
        }
        for (oracle, timed) in [(&mut self.oracle, own), (&mut self.true_time, world)] {
            if let Some(oracle) = oracle {
                tell(oracle, outcome, allow, timed);
            }
        }
    }

    fn on_sample(&mut self) {
        let now = self.now;
        let step = self.sample;
        for shard in 0..self.config.shards {
            let servers: Vec<NodeId> = self
                .pods
                .iter()
                .filter(|(_, pod)| {
                    pod.alive
                        && pod.frozen(now).is_none()
                        && pod.node.store().serves(shard, pod.local(now))
                })
                .map(|(id, _)| *id)
                .collect();
            let serving = servers.len();
            if serving > 1 {
                if !self.overlap_since.contains_key(&shard) && self.stats.overlaps.len() < 64 {
                    self.stats.overlaps.push((now, shard, servers.clone()));
                }
                let since = *self.overlap_since.entry(shard).or_insert(now);
                self.stats.overlap_total += step;
                self.stats.overlap_longest = self.stats.overlap_longest.max(now - since + step);
            } else {
                self.overlap_since.remove(&shard);
            }
            if serving == 0 {
                let since = *self.unserved_since.entry(shard).or_insert(now);
                self.stats.unserved_total += step;
                self.stats.unserved_longest = self.stats.unserved_longest.max(now - since + step);
            } else {
                self.unserved_since.remove(&shard);
            }
        }
        self.schedule(now + step, Event::Sample);
    }

    /// The shards no live pod serves now, each with the owner the latest table names.
    #[must_use]
    pub fn unserved_now(&self) -> Vec<(ShardId, Option<NodeId>)> {
        let now = self.now;
        let table = self.table();
        (0..self.config.shards)
            .filter(|shard| {
                !self
                    .pods
                    .values()
                    .any(|pod| pod.alive && pod.node.store().serves(*shard, pod.local(now)))
            })
            .map(|shard| (shard, table.and_then(|table| table.owner(shard))))
            .collect()
    }

    /// Whether `id` is alive and ready, as its readiness probe would say, by its own clock.
    #[must_use]
    pub fn ready(&self, id: NodeId) -> bool {
        self.pods
            .get(&id)
            .is_some_and(|pod| pod.alive && pod.node.store().ready(pod.local(self.now)))
    }

    /// The control plane's namings without the latest table, having waited it out.
    #[must_use]
    pub const fn named_without_the_latest(&self) -> u64 {
        self.authority.named_without_the_latest()
    }

    /// The pods it has started, alive or not.
    #[must_use]
    pub fn pods(&self) -> BTreeSet<NodeId> {
        self.pods.keys().copied().collect()
    }
}

/// The name of a store's message's kind.
const fn store_kind<V>(message: &StoreMessage<V>) -> &'static str {
    match message {
        StoreMessage::Heartbeat { .. } => "heartbeat",
        StoreMessage::TableRequest => "table request",
        StoreMessage::TableReply { .. } => "table reply",
        StoreMessage::PreVote { .. } | StoreMessage::PreVoteReply { .. } => "pre-vote",
        StoreMessage::StartJoin { .. } | StoreMessage::Join { .. } => "election",
        StoreMessage::Publish { .. } | StoreMessage::PublishChanges { .. } => "publish",
        StoreMessage::PublishAck { .. } | StoreMessage::Commit { .. } => "commit",
        StoreMessage::JoinCluster { .. } | StoreMessage::Drain => "join or drain",
        StoreMessage::Probe { .. } | StoreMessage::Report { .. } | StoreMessage::Form { .. } => {
            "control plane"
        }
        StoreMessage::Replicate { .. }
        | StoreMessage::Replicated { .. }
        | StoreMessage::Took { .. }
        | StoreMessage::Lacking { .. }
        | StoreMessage::Continue { .. }
        | StoreMessage::Coming { .. }
        | StoreMessage::Reserved { .. } => "replicate",
        StoreMessage::Handoff { .. }
        | StoreMessage::CaughtUp { .. }
        | StoreMessage::HandedOff { .. } => "handoff",
    }
}

/// Where pod `id` is reached, as its table names it: a pod is a member in one life only.
fn address(id: NodeId) -> String {
    format!("pod-{id}:7000")
}

/// About how many bytes a store's message takes on the wire. Members' addresses, a few tens
/// of bytes each, and a heartbeat's wall clock, eight, are left out: under a hundredth of a table at 256 shards, and sizes set when
/// messages arrive, so that counting them would move every run measured before them. A copy's
/// part number and whether more follow are within the 32 each message is given; each part of
/// a copy in parts is a message of its own, with its own.
fn store_size<V: Held>(message: &StoreMessage<V>) -> u64 {
    // Each key with its value, as the store sizes it, and each key dropped.
    let entries = |entries: &[(Key, edgerush_cluster::Kept<V>)], dropped: &[Key]| {
        entries.iter().map(|(_, kept)| kept.bytes()).sum::<u64>() + KEY_BYTES * dropped.len() as u64
    };
    32 + match message {
        StoreMessage::Heartbeat { hears, .. } => 8 + 16 * hears.len() as u64,
        StoreMessage::TableReply { table } | StoreMessage::Publish { table } => {
            8 * (table.members.len() + table.voting.len()) as u64
                + table
                    .shards
                    .iter()
                    .map(|shard| 16 + 8 * shard.replicas.len() as u64)
                    .sum::<u64>()
        }
        // The table it changes, the lists whole and each shard changed with its number.
        StoreMessage::PublishChanges { changes, .. } => {
            16 + 8 * (changes.members.len() + changes.voting.len()) as u64
                + changes
                    .shards
                    .iter()
                    .map(|(_, shard)| 18 + 8 * shard.replicas.len() as u64)
                    .sum::<u64>()
        }
        StoreMessage::Replicate {
            entries: list,
            dropped,
            ..
        }
        | StoreMessage::Handoff {
            entries: list,
            dropped,
            ..
        } => entries(list, dropped) + KEY_BYTES * named_behind(message) as u64,
        _ => 0,
    }
}

/// The other replicas' keys a handoff names; none for any other message.
fn named_behind<V>(message: &StoreMessage<V>) -> usize {
    match message {
        StoreMessage::Handoff { behind, .. } => behind.iter().map(|(_, _, keys)| keys.len()).sum(),
        _ => 0,
    }
}

/// How `next` breaks the rules for a table following `base`, if it does: a shard's term never
/// falls, and its owner never changes without it rising — else two owners could each count a
/// key under one term, or a table formed again from nothing could drop what the pods held.
fn moved_on_badly(base: &Table, next: &Table) -> Option<String> {
    base.shards
        .iter()
        .zip(&next.shards)
        .enumerate()
        .find_map(|(index, (was, now))| {
            if now.term < was.term {
                Some(format!("shard {index}'s term fell"))
            } else if now.owner != was.owner && now.term == was.term {
                Some(format!("shard {index}'s owner changed in its term"))
            } else {
                None
            }
        })
}

/// A request's keys, each with the time its part was decided.
type Timed = Vec<(Key, Time)>;

/// Tells `oracle` how a request ended, each key with the time it was decided.
fn tell(oracle: &mut Oracle, outcome: Outcome, allow: bool, timed: Timed) {
    match outcome {
        Outcome::Counted(_) => {
            for (key, at) in timed {
                oracle.admitted(key, at, false);
            }
        }
        // Under `allow`, admitted, though counted nowhere.
        Outcome::Refused if allow => {
            for (key, at) in timed {
                oracle.admitted(key, at, true);
            }
        }
        Outcome::Refused => oracle.refused(timed),
        Outcome::Limited => oracle.limited(timed),
    }
}

/// The offset that puts a pod's wall clock `skew` off the world's at `now`, its own reading
/// `local`.
fn wall_offset(now: Time, local: Time, skew: i64) -> i64 {
    let gap = i128::from(now) - i128::from(local) + i128::from(skew);
    i64::try_from(gap).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lossy(per_million: u32, retransmit: Option<Time>) -> Link {
        Link {
            loss_per_million: per_million,
            retransmit,
            ..Link::lan()
        }
    }

    /// Without retransmission, about the share lost is lost, and the rest arrives on time.
    #[test]
    fn about_the_share_lost_is_lost() {
        let mut rng = Rng::new(4);
        let lates: Vec<Option<Time>> = (0..10_000)
            .map(|_| late_by(&lossy(200_000, None), &mut rng))
            .collect();
        let lost = lates.iter().filter(|late| late.is_none()).count();
        assert!((1_800..=2_200).contains(&lost), "{lost}");
        assert!(lates.iter().flatten().all(|late| *late == 0));
        assert!((0..1_000).all(|_| late_by(&Link::lan(), &mut rng) == Some(0)));
    }

    /// As TCP carries it, a message lost arrives a retransmission timeout late, each
    /// retransmission lost waiting twice as long again.
    #[test]
    fn a_message_lost_over_tcp_arrives_a_timeout_late_doubling() {
        let mut rng = Rng::new(4);
        let mut most = 0;
        for _ in 0..1_000 {
            let late = late_by(&lossy(500_000, Some(ms(200))), &mut rng).unwrap();
            // 200 ms, then 400 ms more, then 800 ms more… for each one lost.
            assert_eq!(late % ms(200), 0, "{late}");
            let sent = late / ms(200) + 1;
            assert!(sent.is_power_of_two(), "{late}");
            most = most.max(sent);
        }
        assert!(most >= 8, "three lost in a row, in a thousand: {most}");
    }

    /// TCP gives a connection up after fifteen retransmissions: what never got through is
    /// lost.
    #[test]
    fn a_message_tcp_cannot_get_through_is_lost() {
        assert_eq!(
            late_by(&lossy(1_000_000, Some(ms(200))), &mut Rng::new(4)),
            None
        );
    }
}
