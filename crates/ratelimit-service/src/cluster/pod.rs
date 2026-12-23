//! A pod of the cluster store on sockets (cluster-store-transplant-plan.md, "T4d"): a pod of
//! both modes ([`Pod`]), the store's [`Node`] within it, owned by one task, ticked every [`TICK`] and on every message, on real
//! time, with what it sends going to its peers through a link each ([`link`]), and what they
//! send it coming in on the streams they dial to it, served by a [`StoreServer`].
//!
//! That task runs among the pod's streams ([`StorePod::start`]), or on a thread of its own
//! with the streams on others ([`StorePod::start_apart`], #616). Either way it holds what it
//! makes for each client and peer while commands wait, and hands it over together, so that a
//! run of commands' answers reach their writer at once and go out in one write; and what its
//! store lets go of goes to a thread of its own to be freed ([`FREEING`], #618).
//!
//! The store names pods by member id; the pod keeps where each is reached, from four places:
//! the members of its table, the voters of a `Form`, the hellos it is greeted with, and its
//! seeds — names or addresses only, each address a seed's name has asked who answers there
//! until it is a member, a Service's name standing for every pod it lists. A pod whose cluster
//! has another shard count is refused, asking or asked, and so is never taken in. A peer the
//! store forgets has its link dropped.
//!
//! A pod told to drain hands its shards on and leaves the voting set, as its store does; once
//! drained it stops, but first sends what it has queued — the last changes of the shards it
//! handed on among them — for at most [`STREAMS_IDLE`] (T4d2). Its drain has a deadline,
//! which that wait ends by too: past it, not drained, it stops as a pod gone (#883).
//!
//! A peer whose wall clock its store finds off from the pod's past `skew_warning` is told of
//! in the log, as it goes past and every [`SKEW_TOLD_AGAIN`] while it stays, and counted in
//! [`StorePod::skewed`] (T4d3): nothing corrects for skew.
//!
//! Whether it is ready its task says at each tick ([`StorePod::readiness`]), for the pod's
//! readiness probe to be answered from without asking the task: not ready from the moment
//! the task ends, however it ends. That a task stuck within a turn keeps the answer it last
//! gave is for the pod's watchdog to see ([`StorePod::watch`], [`watchdog`], #885), to which
//! the task records each turn it begins.
//!
//! Clients ask it through a [`StoreClient`], in-process, as data planes will through a stream
//! for them (T5c): a request reaching a pod not its key's owner is forwarded one hop to the
//! owner, when forwarding is on, and answered back through it; a request under several keys
//! is gathered by the pod it reaches, each part asked of its owner (T5a). Data planes ask on a
//! stream of their own, `Decide`, each a client, told the pod's table as it opens and on each
//! commit ([`decide_stream`], T5c); the pods' methods are the pods' alone, and this one the data
//! planes'.
//!
//! The asynchronous mode's data planes send their batches on a stream of their own likewise,
//! `Exchange`, each a client ([`exchange_stream`], A2): answered on it, the owner's answers
//! relayed by a pod that forwarded their entries among them, and told the pod's table as it
//! opens and on each commit.

use super::link::{
    self, CONTROL, Counts, DECIDE, Dial, Dropped, GREET, HELLO, Link, Received, SERVICE, Tasks,
};
use super::mode::{BothCounted, EXCHANGE, Served, Stream, asks_as, counted, plane};
use super::refusals::{Reader, Refusals, Refused};
use super::watchdog::{self, Taking, Took, Turn, Turns};
use super::wire::both::Both;
use super::wire::{
    self, Asking, Empty, Hello, Invalid, Joining, Piece, Telling, ToCopy, ToPeer, Value,
    asynchronous, both,
};
use crate::grpc::{Boxed, Client, MAX_MESSAGE, Prost, limited};
use crate::secure::{self, Called, Caller, refused};
use edgerush_cluster::{
    Builder, Built, Config, DroppedShard, Message, Node, NodeId, Stamp, Table, Time, Work,
};
use edgerush_cluster_modes::{Message as PodMessage, Pod, Value as PodValue};
use edgerush_control_service::account::held::{Counted, Ended, Holds, Stream as Holding};
use edgerush_control_service::streams::{self, Held, Second};
use http::uri::PathAndQuery;
use prost::Message as _;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, watch};
use tonic::server::NamedService;
use tonic::{Request, Response, Status, Streaming};

/// How often the pod's store is ticked, as the simulation ticks it.
pub const TICK: Duration = Duration::from_millis(5);

/// The thread the shards a pod's store lets go of are freed on, whatever its layout (#618): a
/// pod taken out and given its shards back drops every key it holds in one turn, and freeing
/// them in that turn, 3 GiB of them, held its store for seconds. Its store hands them out of
/// the turn instead, already out of its count; the memory still being freed is not counted.
pub const FREEING: &str = "freeing";

/// The shards a store let go of in one turn, as they are sent to be freed.
type LetGo = Vec<DroppedShard<PodValue>>;

/// A thread of its own, named [`FREEING`], that frees what it is sent, in turn, and ends once
/// nothing can send it more: what to send it on.
fn freeing<T: Send + 'static>() -> std::io::Result<std::sync::mpsc::Sender<T>> {
    let (sender, received) = std::sync::mpsc::channel::<T>();
    std::thread::Builder::new()
        .name(FREEING.to_owned())
        .spawn(move || {
            for sent in received {
                drop(sent);
            }
        })?;
    Ok(sender)
}

/// The thread whole copies are built on, apart from the store's (#701): taking a whole copy
/// that replaces what a pod holds of a shard costs about 19 ms of a thread a MiB, which on
/// the store's thread capped a catch-up into a pod under load at about 33 MiB a second and held
/// its asks for seconds. Its store hands each part out to be built here, and each comes back
/// built as a command, taken in the store's turn as a message is.
pub const BUILDING: &str = "building";

/// A thread of its own, named [`BUILDING`], that builds what it is sent, in turn, and gives each
/// part built back to the pod through `commands`: what to send it on. It ends once the pod is
/// gone, what it was building let go of there.
fn building(
    commands: mpsc::WeakSender<Command>,
) -> std::io::Result<std::sync::mpsc::Sender<Work<PodValue>>> {
    let (sender, received) = std::sync::mpsc::channel::<Work<PodValue>>();
    std::thread::Builder::new()
        .name(BUILDING.to_owned())
        .spawn(move || {
            let mut builder = Builder::default();
            for work in received {
                let Some(built) = builder.run(work) else {
                    continue;
                };
                let given = commands
                    .upgrade()
                    .is_some_and(|commands| commands.blocking_send(Command::Built(built)).is_ok());
                if !given {
                    return;
                }
            }
        })?;
    Ok(sender)
}

/// How often a pod that is no member asks its seeds who answers there.
const ASK_SEEDS: Duration = Duration::from_secs(1);

/// How often a pod forgets the clients gone since: often enough that streams opened and closed
/// in a loop leave few behind, each with a copy of the table.
const FORGET_CLIENTS: Duration = Duration::from_secs(1);

/// A seed's addresses, as its name resolves, a lookup at a time.
type Resolving = std::pin::Pin<
    Box<dyn std::future::Future<Output = std::io::Result<Vec<std::net::SocketAddr>>> + Send>,
>;

/// How a seed is resolved to its addresses: [`looked_up`], but in a test.
type Resolve = fn(String) -> Resolving;

/// Every address `seed` (`host:port`) has, as the system resolves it.
fn looked_up(seed: String) -> Resolving {
    Box::pin(async move { Ok(tokio::net::lookup_host(seed).await?.collect()) })
}

/// How long a drained pod waits for its streams to send what they hold before it stops
/// anyway (decided): what is left then, to a peer slow or cut off, is failed over as a crash's
/// is. Never past its drain's deadline, which its grace period sets (#883).
pub const STREAMS_IDLE: Duration = Duration::from_secs(5);

/// How often a peer whose wall clock stays off past `skew_warning` is told of again in the
/// log (decided): once a minute, so that a skew lasting is seen in recent lines.
pub const SKEW_TOLD_AGAIN: Duration = Duration::from_secs(60);

/// How often elections that keep coming to nothing are told of again in the log (decided):
/// the first at once, then at most once a minute with how many since, as a slow network can
/// lapse several a second.
pub const LAPSES_TOLD_AGAIN: Duration = Duration::from_secs(60);

/// The control plane, as a pod's store names it: no pod's member id.
pub const CONTROL_PLANE: NodeId = NodeId::MAX;

/// Where clients' ids start, as a pod numbers those asking it: apart from every pod's member
/// id, as the simulation keeps its clients apart, and below the control plane's.
pub const CLIENTS: NodeId = 1 << 63;

/// How many answers wait for a client before more are dropped, as messages lost, counted
/// ([`Dropped::unread`]): a client reading them slowly holds up no pod. Tables do not wait among them: a client is told only
/// the newest (#252).
const ANSWERS_WAITING: usize = 1_024;

/// How many messages received wait for the pod's task, across its streams: past it, each
/// stream waits to read on, and its sender's queue fills.
const RECEIVED_WAITING: usize = 64;

/// How many messages wait to be written to a data plane's stream: room for the answers of
/// several turns of the pod's task, so that they go out together, a write for many. One at a
/// time, every answer cost a write of its own, and the pod reached a third of the old pod's
/// rate at three keys a request (#253).
const TELLING_WAITING: usize = 64;

/// How many commands the pod's task takes, while more wait, before it hands over what it made
/// meanwhile (decided): one queue's worth, [`RECEIVED_WAITING`]. It hands over sooner once
/// none wait, and after every tick. Held, a run of commands' answers reach their writer
/// together and go out in one write, on whichever thread the writer runs (#616); handed over
/// one by one, a writer woken at the first takes them a few at a time (#253).
const HAND_OVER_AFTER: usize = RECEIVED_WAITING;

/// Something run on a pod's mode, its store within, in its task.
type Run = Box<dyn FnOnce(&mut Pod, Time) + Send>;

/// How busy a pod's task is, as its scrape shows it: its own time published as it ticks, and
/// the time its streams waited for room in its queue as they wait.
#[derive(Debug, Default)]
pub(crate) struct Load {
    /// Nanoseconds spent taking commands and ticks, since it started.
    busy: AtomicU64,
    /// Nanoseconds its streams spent waiting for room in its queue, since it started.
    streams_waiting: AtomicU64,
}

impl Load {
    fn publish(&self, busy: Duration) {
        self.busy.fetch_add(nanos(busy), Ordering::Relaxed);
    }

    fn waited(&self, waited: Duration) {
        self.streams_waiting
            .fetch_add(nanos(waited), Ordering::Relaxed);
    }

    /// The time spent taking commands and ticks, since it started.
    pub(crate) fn busy(&self) -> Duration {
        Duration::from_nanos(self.busy.load(Ordering::Relaxed))
    }

    /// The time its streams spent waiting for room in its queue, since it started.
    pub(crate) fn streams_waiting(&self) -> Duration {
        Duration::from_nanos(self.streams_waiting.load(Ordering::Relaxed))
    }
}

/// `duration` in nanoseconds, as long as a `u64` holds them.
fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

/// Sends `command` to the pod's task from one of its streams, waiting while its queue is full,
/// the time waited counted in `load`: nothing while there is room, so that bursts the task
/// keeps up with count little, and a task falling behind shows. False once the pod has
/// stopped.
async fn send_from_stream(commands: &mpsc::Sender<Command>, command: Command, load: &Load) -> bool {
    match commands.try_send(command) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Closed(_)) => false,
        Err(mpsc::error::TrySendError::Full(command)) => {
            let waiting = Instant::now();
            let sent = commands.send(command).await.is_ok();
            load.waited(waiting.elapsed());
            sent
        }
    }
}

/// What the pod's task took: a tick, or a command.
#[allow(
    clippy::large_enum_variant,
    reason = "made and taken once a turn, never kept: a box would cost an allocation a command"
)]
enum Taken {
    Tick,
    Command(Command),
}

/// What `taken` takes, as the pod's watchdog names a turn it is stuck in (#885).
fn took(taken: &Taken) -> Took {
    let Taken::Command(command) = taken else {
        return Took::Tick;
    };
    match command {
        Command::Receive(from, message) => Took::Received {
            kind: watchdog::Kind::of(message),
            from: *from,
        },
        Command::Greeted(hello) => Took::Greeted(hello.from),
        Command::Control(message, _) => Took::Control(watchdog::Kind::of_store(message)),
        Command::With(_) => Took::Run,
        Command::Client(..) => Took::Client,
        Command::Ask(client, message) => Took::Asked {
            kind: watchdog::Kind::of(message),
            client: *client,
        },
        Command::Check(_) => Took::Check,
        Command::Drain { .. } => Took::Drain,
        Command::Built(_) => Took::Built,
        Command::Stop => Took::Stop,
    }
}

/// What a turn of the pod's task leaves it to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Turned {
    /// Take the next.
    On,
    /// Stop, as a pod gone.
    Stopped,
    /// Stop, drained, once its streams have sent what they hold.
    Drained,
    /// Stop, as a pod gone, its drain past its deadline (#883).
    Cut,
}

enum Command {
    Receive(NodeId, PodMessage),
    Greeted(Hello),
    Control(
        Message<PodValue>,
        oneshot::Sender<Option<Message<PodValue>>>,
    ),
    With(Run),
    /// A client to be answered: its id, and where what it is told goes.
    Client(Option<Holding>, oneshot::Sender<(NodeId, Told)>),
    /// A client's request.
    Ask(NodeId, PodMessage),
    /// A client's check: answered as the task takes it, behind what was sent before it.
    Check(oneshot::Sender<()>),
    /// Drain by `by`, if by anything, and say how once stopped: drained, or cut short at
    /// `by`; a sender dropped unsent, by a task gone with a panic or stopped, says it is gone.
    Drain {
        by: Option<Instant>,
        stopped: oneshot::Sender<Drain>,
    },
    /// A part of a whole copy its store handed out, built on its [`BUILDING`] thread.
    Built(Built<PodValue>),
    Stop,
}

/// How a pod told to drain stopped ([`StorePod::drain`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drain {
    /// Drained: its shards handed on, and what its streams held sent, or let go of past
    /// [`STREAMS_IDLE`] or its deadline.
    Drained,
    /// Not drained by its deadline: stopped as a pod gone, `shards` its table still had it
    /// own not handed on (#883).
    Cut {
        /// The shards its table had it own.
        shards: usize,
    },
    /// Its store's task ended first, gone with a panic or stopped (#878).
    Gone,
}

/// What a store pod's scrape shows of it (`crate::scrape`), with what its mode counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Observed {
    /// Whether it is ready, as its store has it.
    pub ready: bool,
    /// Whether it leads.
    pub leader: bool,
    /// The number of the table it has committed, `(0, 0)` for none.
    pub table: Stamp,
    /// Keys it holds, owned and copies.
    pub keys: u64,
    /// Of those, the keys of the shards its committed table names it the owner of.
    pub owned_keys: u64,
    /// About the bytes they take.
    pub key_bytes: u64,
    /// The room reserved for whole copies coming and not yet built, counted with the key
    /// bytes against their cap (#727).
    pub reserved_bytes: u64,
    /// What those bytes are capped at, if anything.
    pub max_key_bytes: Option<u64>,
    /// Keys forgotten, their time come.
    pub forgotten: u64,
    /// Keys evicted past the cap.
    pub evicted: u64,
    /// Bytes of whole copies and copies in parts its store sent, parts sent again among them,
    /// by the store's count: what the pace holds a catch-up to (#616).
    pub paced_sent: u64,
    /// Bytes of whole copies and copies in parts its store took in, by the same count.
    pub paced_taken: u64,
    /// Peers whose wall clocks are off past `skew_warning` now.
    pub skewed: usize,
    /// What its sending has dropped.
    pub dropped: Dropped,
    /// The messages its streams refused.
    pub refused: Refused,
    /// What its pod counts of itself, each mode's own.
    pub mode: BothCounted,
    /// The time its task has spent taking commands and ticks, since it started.
    pub store_busy: Duration,
    /// The time its streams have spent waiting for room in its task's queue, since it started.
    pub streams_waiting: Duration,
}

/// A handle on a pod of the store, running both modes. Cheap to clone.
pub struct StorePod {
    commands: mpsc::Sender<Command>,
    id: NodeId,
    hello: Arc<Hello>,
    counts: Arc<Counts>,
    refusals: Arc<Refusals>,
    skewed: Arc<AtomicUsize>,
    /// The pods in the table it has committed, none before one, as its task last said.
    pods: Arc<AtomicUsize>,
    load: Arc<Load>,
    ready: watch::Receiver<bool>,
    /// The data planes' streams refused as their connection held its one already (#858).
    streams: Arc<streams::Refused>,
    /// The bytes its streams hold for their callers, counted against their most (#858).
    holds: Arc<Holds>,
    /// The turns its task takes, for its watchdog (#885).
    turns: Arc<Turns>,
}

impl Clone for StorePod {
    fn clone(&self) -> Self {
        Self {
            commands: self.commands.clone(),
            id: self.id,
            hello: Arc::clone(&self.hello),
            counts: Arc::clone(&self.counts),
            refusals: Arc::clone(&self.refusals),
            skewed: Arc::clone(&self.skewed),
            pods: Arc::clone(&self.pods),
            load: Arc::clone(&self.load),
            ready: self.ready.clone(),
            streams: Arc::clone(&self.streams),
            holds: Arc::clone(&self.holds),
            turns: Arc::clone(&self.turns),
        }
    }
}

/// Whether a pod is ready, as its task says it: what [`StorePod::readiness`] follows. Not
/// ready once dropped, as it is when the task ends, whether stopped, drained or gone with a
/// panic.
struct Readiness(watch::Sender<bool>);

impl Readiness {
    /// Says the pod is `ready`, waking those who follow only when that is news.
    fn say(&self, ready: bool) {
        self.0
            .send_if_modified(|was| std::mem::replace(was, ready) != ready);
    }
}

impl Drop for Readiness {
    fn drop(&mut self) {
        self.say(false);
    }
}

impl StorePod {
    /// Pod `id`, reached at `address`, started with `config`, dialling
    /// its peers as `dial` says and asking `seeds` who answers there until it is a member.
    ///
    /// # Errors
    ///
    /// When its [`FREEING`] thread cannot be made.
    pub fn spawn(
        id: NodeId,
        address: String,
        config: Config,
        dial: Dial,
        seeds: Vec<String>,
    ) -> std::io::Result<Self> {
        Self::start(
            Pod::new(id, address.clone(), config, []),
            address,
            dial,
            seeds,
        )
    }

    /// Whether it forwards a synchronous request for a key not its own to the owner its table
    /// names, one hop at most, rather than answer that the key is elsewhere: off as it starts.
    pub async fn set_forwarding(&self, forwarding: bool) {
        let command = Command::With(Box::new(move |pod: &mut Pod, _| {
            pod.set_forwarding(forwarding);
        }));
        let _stopped = self.commands.send(command).await;
    }

    /// Whether, forwarding, it decides a data plane's synchronous request itself from its copy
    /// when it is a replica of the key's shard holding its lease and has not heard the owner
    /// for `stop_serving`: off as it starts.
    pub async fn set_forwarder_decides(&self, decides: bool) {
        let command = Command::With(Box::new(move |pod: &mut Pod, _| {
            pod.set_forwarder_decides(decides);
        }));
        let _stopped = self.commands.send(command).await;
    }

    /// Runs `node`, new, reached at `address`, dialling its peers as `dial` says and
    /// asking `seeds` who answers there until it is a member: its store's task on the runtime
    /// it is started on, beside its streams, as a pod of one CPU runs.
    ///
    /// # Errors
    ///
    /// When its [`FREEING`] thread cannot be made.
    pub fn start(
        node: Pod,
        address: String,
        dial: Dial,
        seeds: Vec<String>,
    ) -> std::io::Result<Self> {
        let (pod, running, received) = Self::new(node, address, dial, seeds, Handle::current())?;
        tokio::spawn(running.run(received));
        Ok(pod)
    }

    /// Runs `node` as [`start`](Self::start) does, but its store's task on a thread of its
    /// own, so that the thread does the store's work alone (#616): its streams, its links and
    /// whatever else it starts run on the runtime it is started on. The store's runtime keeps
    /// time and has no sockets, so that one opened there by mistake fails rather than shares
    /// its thread.
    ///
    /// # Errors
    ///
    /// Outside a Tokio runtime, or when its threads or its runtime cannot be made.
    pub fn start_apart(
        node: Pod,
        address: String,
        dial: Dial,
        seeds: Vec<String>,
    ) -> std::io::Result<Self> {
        let wire = Handle::try_current().map_err(std::io::Error::other)?;
        let store = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        let (pod, running, received) = Self::new(node, address, dial, seeds, wire)?;
        std::thread::Builder::new()
            .name("store".to_owned())
            .spawn(move || store.block_on(running.run(received)))?;
        Ok(pod)
    }

    /// A handle on `node`, and its task, to be run, starting what else it runs on `wire`, and
    /// its [`FREEING`] thread.
    fn new(
        node: Pod,
        address: String,
        dial: Dial,
        seeds: Vec<String>,
        wire: Handle,
    ) -> std::io::Result<(Self, Running, mpsc::Receiver<Command>)> {
        let id = node.store().id();
        let hello = Arc::new(Hello {
            from: id,
            address,
            shards: u32::from(node.store().config().shards),
        });
        let (commands, received) = mpsc::channel(RECEIVED_WAITING);
        let counts = Arc::new(Counts::default());
        let skewed = Arc::new(AtomicUsize::new(0));
        let pods = Arc::new(AtomicUsize::new(0));
        let load = Arc::new(Load::default());
        let turns = Arc::new(Turns::default());
        let (readiness, ready) = watch::channel(false);
        let pod = Self {
            commands: commands.clone(),
            id,
            hello: Arc::clone(&hello),
            counts: Arc::clone(&counts),
            refusals: Arc::default(),
            skewed: Arc::clone(&skewed),
            pods: Arc::clone(&pods),
            load: Arc::clone(&load),
            ready,
            streams: streams::Refused::new(),
            holds: Holds::new(crate::connections::held_bytes(None), say_ended),
            turns: Arc::clone(&turns),
        };
        let running = Running {
            node,
            started: Instant::now(),
            hello,
            dial,
            seeds,
            resolve: looked_up,
            asked_at: None,
            forgot_at: None,
            addresses: BTreeMap::new(),
            links: BTreeMap::new(),
            counts,
            commands: commands.downgrade(),
            drains: Vec::new(),
            drain_by: None,
            skews: SkewWarnings::default(),
            lapses: LapseWarnings::default(),
            skewed,
            pods,
            readiness: Readiness(readiness),
            clients: BTreeMap::new(),
            next_client: CLIENTS,
            told: (0, 0),
            held: BTreeMap::new(),
            taken: 0,
            load,
            busy: Duration::ZERO,
            wire,
            freeing: freeing()?,
            building: building(commands.downgrade())?,
            turns,
        };
        Ok((pod, running, received))
    }

    /// Its member id.
    #[must_use]
    pub const fn id(&self) -> NodeId {
        self.id
    }

    /// What its sending has dropped, by why.
    #[must_use]
    pub fn dropped(&self) -> Dropped {
        self.counts.dropped()
    }

    /// The messages its streams refused, by why: a data plane's or another pod's, longer than
    /// a call takes or not decoding (#867).
    #[must_use]
    pub fn refused(&self) -> Refused {
        self.refusals.refused()
    }

    /// The data planes' streams it refused as their connection held its one already: a data
    /// plane's connection is opened for the one stream it carries (#858).
    #[must_use]
    pub fn streams(&self) -> &streams::Refused {
        &self.streams
    }

    /// The bytes its streams hold for their callers, a message not yet whole or pieces being
    /// joined, counted against the most they may: past it the stream that has held its own
    /// the longest is ended (#858).
    #[must_use]
    pub fn holds(&self) -> &Arc<Holds> {
        &self.holds
    }

    /// It, its streams' bytes held to `limit` in all, where a pod is otherwise sized as one
    /// with no memory limit (`connections::held_bytes`): for a handle no stream is served
    /// from yet.
    #[must_use]
    pub fn held_to(mut self, limit: u64) -> Self {
        self.holds = Holds::new(limit, say_ended);
        self
    }

    /// How many peers' wall clocks its store finds off from its own past `skew_warning` now:
    /// zero while all agree.
    #[must_use]
    pub fn skewed(&self) -> usize {
        self.skewed.load(Ordering::Relaxed)
    }

    /// The pods in the table it has committed, as its task said at its last tick: none
    /// before it has one, while its store is being formed. What its listener sizes the
    /// store's own connections by, which no file of the pod's says (#858).
    #[must_use]
    pub fn pods(&self) -> usize {
        self.pods.load(Ordering::Relaxed)
    }

    /// What its scrape shows of it, read at once between messages: `None` once it has stopped.
    pub async fn observed(&self) -> Option<Observed> {
        let (skewed, dropped, refused) = (self.skewed(), self.dropped(), self.refused());
        let (store_busy, streams_waiting) = (self.load.busy(), self.load.streams_waiting());
        self.with_pod(move |pod, now| {
            let node = pod.store();
            Observed {
                ready: node.ready(now),
                leader: node.is_leader(),
                table: node.committed_stamp(),
                keys: u64::try_from(node.key_count()).unwrap_or(u64::MAX),
                owned_keys: u64::try_from(node.owned_key_count()).unwrap_or(u64::MAX),
                key_bytes: node.key_bytes(),
                reserved_bytes: node.reserved_bytes(),
                max_key_bytes: node.config().max_key_bytes,
                forgotten: node.forgotten(),
                evicted: node.evicted(),
                paced_sent: node.paced_bytes_sent(),
                paced_taken: node.paced_bytes_taken(),
                skewed,
                dropped,
                refused,
                mode: counted(pod),
                store_busy,
                streams_waiting,
            }
        })
        .await
    }

    /// Runs `with` on its store, at its time, between messages: to read it or update keys,
    /// the copies going on its next tick. `None` once it has stopped.
    pub async fn with<R: Send + 'static>(
        &self,
        with: impl FnOnce(&mut Node<PodValue>, Time) -> R + Send + 'static,
    ) -> Option<R> {
        self.with_pod(move |pod, now| with(pod.store_mut(), now))
            .await
    }

    /// Runs `with` on the modes' pod, its store within, as [`with`](Self::with) on its store:
    /// to read what the modes keep beside the store. `None` once it has stopped.
    pub async fn with_pod<R: Send + 'static>(
        &self,
        with: impl FnOnce(&mut Pod, Time) -> R + Send + 'static,
    ) -> Option<R> {
        let (answer, answered) = oneshot::channel();
        let command = Command::With(Box::new(move |pod, now| {
            let _gone = answer.send(with(pod, now));
        }));
        self.commands.send(command).await.ok()?;
        answered.await.ok()
    }

    /// A client asking it in-process, answered through the handle: `None` once it has
    /// stopped.
    pub async fn client(&self) -> Option<StoreClient> {
        self.client_of(None).await
    }

    /// [`Self::client`], its answers waiting to be read held in the pod's account as
    /// `held`'s, a stream's hold (#858).
    async fn client_held(&self, held: Holding) -> Option<StoreClient> {
        self.client_of(Some(held)).await
    }

    /// A client, its answers waiting held as `held`'s if given.
    async fn client_of(&self, held: Option<Holding>) -> Option<StoreClient> {
        let (given, giving) = oneshot::channel();
        self.commands
            .send(Command::Client(held, given))
            .await
            .ok()?;
        let (id, told) = giving.await.ok()?;
        Some(StoreClient {
            id,
            commands: self.commands.clone(),
            told,
            load: Arc::clone(&self.load),
        })
    }

    /// Whether it is ready, as its store has it ([`Node::ready`]): never once it has stopped.
    pub async fn ready(&self) -> bool {
        self.with(|node, now| node.ready(now))
            .await
            .unwrap_or(false)
    }

    /// Whether it is ready, as its task last said: at each [`TICK`], and not ready once the
    /// task has ended. For its readiness probe (`edgerush_control_service::health`), which
    /// is so answered without a place in the task's queue.
    #[must_use]
    pub fn readiness(&self) -> watch::Receiver<bool> {
        self.ready.clone()
    }

    /// Watches its store's task from a thread of its own, named [`watchdog::WATCHDOG`]
    /// (#885): once the task, taking turns, has begun none for `after`, checked every tenth of
    /// it, ten checks in a row, calls `stuck` there with the turn the task is stuck in, none
    /// before its first, and ends. Its task's readiness, said at its ticks, would say nothing
    /// of it. Never once the task has left its loop to stop, drained or not, as what it does
    /// then takes no turns. Ends too once the pod is gone, its task and every handle on it.
    ///
    /// # Errors
    ///
    /// When its thread cannot be made.
    pub fn watch(
        &self,
        after: Duration,
        stuck: impl FnOnce(Option<Turn>) + Send + 'static,
    ) -> std::io::Result<()> {
        watchdog::watch(Arc::downgrade(&self.turns), after, stuck)
    }

    /// Drains it by `by`, if by anything: its store hands its shards on and leaves the
    /// voting set, and once drained the pod stops, its streams first sending what they hold,
    /// for at most [`STREAMS_IDLE`] and never past `by`. Not drained by `by`, it stops as a
    /// pod gone, its links dropped (#883). Returns once it has stopped, saying how: drained,
    /// cut short, or gone, its store's task ended first with a panic or stopped (#878).
    #[must_use]
    pub async fn drain(&self, by: Option<Instant>) -> Drain {
        let (stopped, stopping) = oneshot::channel();
        if self
            .commands
            .send(Command::Drain { by, stopped })
            .await
            .is_err()
        {
            return Drain::Gone;
        }
        stopping.await.unwrap_or(Drain::Gone)
    }

    /// Stops it, as a pod gone: its store ticks and answers no more, and its links are
    /// dropped.
    pub async fn stop(&self) {
        let _stopped = self.commands.send(Command::Stop).await;
    }

    /// Resolves once its store's task has ended, for whatever reason: drained, stopped, or
    /// gone with a panic.
    pub async fn ended(&self) {
        self.commands.closed().await;
    }

    /// Whether `hello` is from a pod of its cluster's shard count, which another pod's is not
    /// (6a); if so, its sender's address is kept.
    async fn greet(&self, hello: &Hello) -> Result<(), Status> {
        may_be_peer(&self.hello, hello)?;
        let _stopped = self.commands.send(Command::Greeted(hello.clone())).await;
        Ok(())
    }

    /// Hands it a message from `from`, waiting while too many wait.
    async fn receive(&self, from: NodeId, message: PodMessage) -> bool {
        send_from_stream(&self.commands, Command::Receive(from, message), &self.load).await
    }

    /// Hands it the control plane's message: its answer, if it has one.
    async fn control(&self, message: Message<PodValue>) -> Option<Message<PodValue>> {
        let (answer, answered) = oneshot::channel();
        self.commands
            .send(Command::Control(message, answer))
            .await
            .ok()?;
        answered.await.ok().flatten()
    }
}

/// A client asking a pod in-process, as data planes do through the pod's stream for them
/// (T5c): what it asks names it, and its answers come back here.
pub struct StoreClient {
    id: NodeId,
    commands: mpsc::Sender<Command>,
    told: Told,
    /// Where the time it waits for room in the pod's queue is counted.
    load: Arc<Load>,
}

/// Where a pod's task sends what it tells one client: its answers, in order, and beside them
/// the newest table it was sent, which takes the place of one not yet told (#252). A pod commits
/// tables in bursts while shards move — fifteen in ten milliseconds as one drains — and a client
/// needs only the last: told every one, in line with its answers, it found them late.
struct ToClient {
    answers: mpsc::Sender<PodMessage>,
    table: watch::Sender<Option<Table>>,
    /// Its stream's hold in the pod's account, if its answers waiting are held there: each
    /// is counted as it is queued here, until its stream's writer takes it (#858).
    held: Option<Holding>,
}

/// A client's side of [`ToClient`].
struct Told {
    answers: mpsc::Receiver<PodMessage>,
    table: watch::Receiver<Option<Table>>,
}

impl StoreClient {
    /// Its id, as what it asks names it.
    #[must_use]
    pub const fn id(&self) -> NodeId {
        self.id
    }

    /// Asks the pod `message`: one a client asks, naming this client (a request or a request
    /// to gather, of the synchronous mode; a batch, of the asynchronous); anything else is
    /// dropped. False once the pod has stopped.
    pub async fn ask(&self, message: PodMessage) -> bool {
        send_from_stream(&self.commands, Command::Ask(self.id, message), &self.load).await
    }

    /// Checks the pod: true once its task has taken the check, in turn behind what was sent it
    /// before, so that it says the task is taking what it is asked. False once the pod has
    /// stopped.
    pub async fn check(&self) -> bool {
        let (answered, answering) = oneshot::channel();
        if !send_from_stream(&self.commands, Command::Check(answered), &self.load).await {
            return false;
        }
        answering.await.is_ok()
    }

    /// What it is told next: an answer, or the newest table it was sent, if it has not been
    /// told that one. An answer waiting goes first, so that tables delay none; a table waits
    /// only while answers do, a client behind meanwhile told a newer one by any pod it asks
    /// for a key that has moved ([`Answer::Elsewhere`]). `None` once the pod has stopped.
    ///
    /// Cancel-safe, as a stream serving the client needs it to be: a table is taken only in
    /// the poll that returns it.
    ///
    /// [`Answer::Elsewhere`]: edgerush_cluster_synchronous::Answer::Elsewhere
    pub async fn answer(&mut self) -> Option<PodMessage> {
        loop {
            tokio::select! {
                biased;
                answer = self.told.answers.recv() => return answer,
                changed = self.told.table.changed() => {
                    changed.ok()?;
                    if let Some(table) = self.told.table.borrow_and_update().clone() {
                        return Some(Message::TableReply { table }.into());
                    }
                }
            }
        }
    }
}

/// The pod's task: its mode and store, and how it reaches its peers and clients.
struct Running {
    node: Pod,
    started: Instant,
    hello: Arc<Hello>,
    dial: Dial,
    seeds: Vec<String>,
    resolve: Resolve,
    asked_at: Option<Instant>,
    /// When it last forgot the clients gone, every [`FORGET_CLIENTS`].
    forgot_at: Option<Instant>,
    /// Where each peer is reached, as last learnt.
    addresses: BTreeMap<NodeId, String>,
    links: BTreeMap<NodeId, Link>,
    counts: Arc<Counts>,
    /// For seeds' answers, which come back as hellos.
    commands: mpsc::WeakSender<Command>,
    /// Those waiting for it to stop, drained or cut short.
    drains: Vec<oneshot::Sender<Drain>>,
    /// The earliest deadline it was given to drain by, if any (#883).
    drain_by: Option<Instant>,
    skews: SkewWarnings,
    lapses: LapseWarnings,
    /// The peers skewed now, as [`StorePod::skewed`] says.
    skewed: Arc<AtomicUsize>,
    /// The pods in the table it has committed, said at each tick, as [`StorePod::pods`]
    /// says.
    pods: Arc<AtomicUsize>,
    /// Whether it is ready, said at each tick, as [`StorePod::readiness`] follows.
    readiness: Readiness,
    /// The clients asking it, each with where what it tells them goes.
    clients: BTreeMap<NodeId, ToClient>,
    next_client: NodeId,
    /// The table last told its clients, by its number.
    told: Stamp,
    /// What it made for each client and peer, not yet handed over, in order.
    held: BTreeMap<NodeId, Vec<PodMessage>>,
    /// Commands taken since it last handed over.
    taken: usize,
    /// How busy it is, as its scrape shows.
    load: Arc<Load>,
    /// Time busy, not yet published to `load`.
    busy: Duration,
    /// The runtime its streams run on, where each task it starts goes: on a thread of its
    /// own, it leaves that thread to its store.
    wire: Handle,
    /// Where what its store lets go of is sent, to be freed on its [`FREEING`] thread.
    freeing: std::sync::mpsc::Sender<LetGo>,
    /// Where the whole copies its store hands out to be built apart are sent, to be built on
    /// its [`BUILDING`] thread (#701).
    building: std::sync::mpsc::Sender<Work<PodValue>>,
    /// The turns it takes, for its watchdog (#885).
    turns: Arc<Turns>,
}

/// When each peer whose wall clock is off past `skew_warning` was last told of in the log.
#[derive(Debug, Default)]
struct SkewWarnings {
    told: BTreeMap<NodeId, Instant>,
}

impl SkewWarnings {
    /// Of `skewed`, those to tell of at `now`: each as it goes past, and again every
    /// [`SKEW_TOLD_AGAIN`] while it stays; one back within is forgotten, so that it is told
    /// of at once should it go past again.
    fn due(&mut self, skewed: &BTreeMap<NodeId, i64>, now: Instant) -> Vec<(NodeId, i64)> {
        self.told.retain(|peer, _| skewed.contains_key(peer));
        let mut due = Vec::new();
        for (peer, skew) in skewed {
            let told = self.told.get(peer);
            if told.is_none_or(|at| now.duration_since(*at) >= SKEW_TOLD_AGAIN) {
                self.told.insert(*peer, now);
                due.push((*peer, *skew));
            }
        }
        due
    }
}

/// How many of its store's elections that came to nothing have been told of in the log, and
/// when last.
#[derive(Debug, Default)]
struct LapseWarnings {
    told: u64,
    at: Option<Instant>,
}

impl LapseWarnings {
    /// Of `lapsed` in all, how many to tell of at `now`: those since the last told, at once if
    /// none was told within [`LAPSES_TOLD_AGAIN`], else once that has passed.
    fn due(&mut self, lapsed: u64, now: Instant) -> Option<u64> {
        let recent = self
            .at
            .is_some_and(|at| now.duration_since(at) < LAPSES_TOLD_AGAIN);
        if lapsed <= self.told || recent {
            return None;
        }
        let since = lapsed - self.told;
        self.told = lapsed;
        self.at = Some(now);
        Some(since)
    }
}

impl Running {
    /// Its time at `at`, as its store reads it, with its wall clock set from the system's.
    fn now(&mut self, at: Instant) -> Time {
        let since = at.saturating_duration_since(self.started);
        let now = u64::try_from(since.as_nanos()).unwrap_or(Time::MAX);
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| {
                u64::try_from(since.as_nanos()).unwrap_or(u64::MAX)
            });
        let offset = i128::from(wall) - i128::from(now);
        self.node
            .store_mut()
            .set_wall_offset(i64::try_from(offset).unwrap_or(i64::MAX));
        now
    }

    async fn run(mut self, mut received: mpsc::Receiver<Command>) {
        match self.take_turns(&mut received).await {
            Turned::Drained => {
                // Its store stopped, nothing more reaches it; what it sent still goes.
                drop(received);
                self.stop_drained().await;
            }
            Turned::Cut => self.stop_cut(),
            Turned::On | Turned::Stopped => {}
        }
    }

    /// Takes turns, ticks and commands, until one leaves it to stop, or nothing can send it
    /// more: what it is left to do. Its watchdog sees it taking them meanwhile, and only
    /// meanwhile (#885).
    async fn take_turns(&mut self, received: &mut mpsc::Receiver<Command>) -> Turned {
        let _taking = Taking::new(&self.turns);
        let mut ticks = tokio::time::interval(TICK);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let taken = tokio::select! {
                _ = ticks.tick() => Taken::Tick,
                command = received.recv() => match command {
                    Some(command) => Taken::Command(command),
                    None => return Turned::Stopped,
                },
            };
            match self.turn(taken, received.len()) {
                Turned::On => {}
                left => return left,
            }
        }
    }

    /// Takes `taken`, `waiting` more commands behind it, and hands over what it has made once
    /// none wait, after a tick, or after [`HAND_OVER_AFTER`] commands: what to do next.
    fn turn(&mut self, taken: Taken, waiting: usize) -> Turned {
        self.turns.turned(took(&taken));
        let began = Instant::now();
        let ticked = matches!(taken, Taken::Tick);
        match taken {
            Taken::Tick => {
                let now = self.now(began);
                let out = self.node.tick(now);
                self.hold(out);
                self.follow();
                self.ask_seeds();
                self.warn_skews();
                self.warn_lapses();
                self.count_pods();
                self.forget_clients();
                self.readiness.say(self.node.store().ready(now));
            }
            Taken::Command(command) => {
                self.taken += 1;
                if self.take(command, began) == Turned::Stopped {
                    return Turned::Stopped;
                }
            }
        }
        self.build();
        self.free_dropped();
        if ticked || waiting == 0 || self.taken >= HAND_OVER_AFTER {
            self.hand_over();
        }
        self.tell_tables();
        let drained = self.node.store().drained();
        if drained {
            self.hand_over();
            // Not ready from here, rather than once what it sent has gone.
            self.readiness.say(false);
        }
        self.busy += began.elapsed();
        if ticked {
            self.load.publish(self.busy);
            self.busy = Duration::ZERO;
        }
        if drained {
            Turned::Drained
        } else if self.drain_by.is_some_and(|by| Instant::now() >= by) {
            Turned::Cut
        } else {
            Turned::On
        }
    }

    /// Sends the parts of whole copies its store handed out in this turn to its [`BUILDING`]
    /// thread, in order, so that its store's thread spends nothing per key taking them in.
    fn build(&mut self) {
        for work in self.node.store_mut().take_builds() {
            // Lost only should that thread be gone, as it is not while the pod runs.
            let _gone = self.building.send(work);
        }
    }

    /// Sends the shards its store let go of in this turn to its [`FREEING`] thread, so that
    /// its store's thread spends nothing freeing them.
    fn free_dropped(&mut self) {
        let dropped = self.node.store_mut().take_dropped();
        if !dropped.is_empty() {
            // Freed here only should that thread be gone, as it is not while the pod runs.
            let _gone = self.freeing.send(dropped);
        }
    }

    /// Takes `command`, taken at `at`: stopped by [`Command::Stop`], else on.
    fn take(&mut self, command: Command, at: Instant) -> Turned {
        match command {
            Command::Stop => return Turned::Stopped,
            Command::Receive(from, message) => {
                let now = self.now(at);
                let out = self.node.receive(from, message, now);
                self.hold(out);
            }
            Command::Greeted(hello) => self.greeted(hello),
            Command::Control(message, answer) => {
                if let Message::Form { voters, .. } = &message {
                    for (voter, address) in voters {
                        self.learn(*voter, address, false);
                    }
                }
                let now = self.now(at);
                let mut out = self
                    .node
                    .receive(CONTROL_PLANE, PodMessage::Store(message), now);
                let to_control = out.iter().position(|(to, _)| *to == CONTROL_PLANE);
                let answered = to_control.and_then(|at| match out.remove(at).1 {
                    PodMessage::Store(message) => Some(message),
                    _ => None,
                });
                let _gone = answer.send(answered);
                self.hold(out);
            }
            Command::With(with) => {
                let now = self.now(at);
                with(&mut self.node, now);
            }
            Command::Client(held, given) => self.client(held, given),
            Command::Ask(client, message) => {
                if asks_as(&message, client) {
                    let now = self.now(at);
                    let out = self.node.receive(client, message, now);
                    self.hold(out);
                }
            }
            Command::Check(answered) => {
                // Behind what was asked before it, on its way.
                self.hand_over();
                let _gone = answered.send(());
            }
            Command::Drain { by, stopped } => {
                self.node.store_mut().drain();
                self.drains.push(stopped);
                self.drain_by = match (self.drain_by, by) {
                    (Some(held), Some(by)) => Some(held.min(by)),
                    (held, by) => held.or(by),
                };
            }
            Command::Built(built) => {
                let now = self.now(at);
                let out = self.node.built(built, now);
                self.hold(out);
            }
        }
        Turned::On
    }

    /// Stops it, drained, once its links have sent what they hold, or after
    /// [`STREAMS_IDLE`] or at its drain's deadline, whichever comes first, whatever is left,
    /// and then tells those waiting that it drained.
    async fn stop_drained(mut self) {
        let mut closing: Vec<Tasks> = std::mem::take(&mut self.links)
            .into_values()
            .map(Link::close)
            .collect();
        let idle = async {
            for tasks in &mut closing {
                tasks.ended().await;
            }
        };
        let left = self.drain_by.map_or(STREAMS_IDLE, |by| {
            by.saturating_duration_since(Instant::now())
                .min(STREAMS_IDLE)
        });
        let _late = tokio::time::timeout(left, idle).await;
        drop(closing);
        let drains = std::mem::take(&mut self.drains);
        drop(self);
        for drained in drains {
            let _gone = drained.send(Drain::Drained);
        }
    }

    /// Stops it as a pod gone, its drain past its deadline: its links dropped with what they
    /// hold, and those waiting told how many shards its table still has it own (#883).
    fn stop_cut(mut self) {
        let store = self.node.store();
        let shards = store
            .committed()
            .map_or(0, |table| table.owned_by(store.id()).count());
        let drains = std::mem::take(&mut self.drains);
        drop(self);
        for drained in drains {
            let _gone = drained.send(Drain::Cut { shards });
        }
    }

    /// Holds `out`, each message for its client or peer, until it hands over.
    fn hold(&mut self, out: Vec<(NodeId, PodMessage)>) {
        for (to, message) in out {
            self.held.entry(to).or_default().push(message);
        }
    }

    /// Hands over what it holds, each client's and each peer's together, in order: its
    /// writer then finds them all waiting.
    fn hand_over(&mut self) {
        self.taken = 0;
        if self.held.values().all(Vec::is_empty) {
            return;
        }
        let mut held = std::mem::take(&mut self.held);
        for (to, messages) in &mut held {
            for message in messages.drain(..) {
                self.send(*to, message);
            }
        }
        // Kept, emptied, for those still there, so that holding again costs no allocation.
        held.retain(|to, _| self.clients.contains_key(to) || self.links.contains_key(to));
        self.held = held;
    }

    /// Sends `message` to its client `to`, or to its peer's link, made if it has none:
    /// dropped if no address is known for the peer.
    fn send(&mut self, to: NodeId, message: PodMessage) {
        if (CLIENTS..CONTROL_PLANE).contains(&to) {
            self.answer(to, message);
            return;
        }
        if !self.links.contains_key(&to) {
            // Its streams' tasks, and tonic's for their connections, beside its streams.
            let _wire = self.wire.enter();
            let made = self
                .addresses
                .get(&to)
                .and_then(|address| Link::new(address, &self.hello, &self.dial, &self.counts).ok());
            match made {
                Some(link) => {
                    self.links.insert(to, link);
                }
                None => {
                    self.counts
                        .lost
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return;
                }
            }
        }
        if let (Some(link), Some(outgoing)) = (
            self.links.get(&to),
            both::mode_wire(self.hello.from, message),
        ) {
            link.send(&outgoing);
        }
    }

    /// Hands `message` to client `client`, if it is still there, and forgets the client once
    /// it is gone: a table in place of an older one it has not been told, and never after a
    /// newer; anything else after its answers so far, dropped past [`ANSWERS_WAITING`], as a
    /// message lost, and counted. An asynchronous data plane matches answers to its batches by
    /// their order, so with one missing its stream is of no more use: it is let go of, and
    /// ends once it has read those waiting. A synchronous one matches each by its number.
    fn answer(&mut self, client: NodeId, message: PodMessage) {
        let Some(to) = self.clients.get(&client) else {
            return;
        };
        let message = match message {
            PodMessage::Store(Message::TableReply { table }) => Ok(table),
            message => Err(message),
        };
        let gone = match message {
            Ok(table) => {
                to.table.send_if_modified(|held| {
                    let newer = held
                        .as_ref()
                        .is_none_or(|held| table.stamp() > held.stamp());
                    if newer {
                        *held = Some(table);
                    }
                    newer
                });
                to.table.is_closed()
            }
            Err(message) => {
                let asynchronous = matches!(message, PodMessage::Asynchronous(_));
                // Held before it is queued: its stream's writer may take it at once.
                let weight = to.held.as_ref().map(|held| {
                    let weight = weighs(&message);
                    held.queued(weight);
                    (held, weight)
                });
                let sent = to.answers.try_send(message);
                if let (Err(_), Some((held, weight))) = (&sent, weight) {
                    held.written(weight);
                }
                match sent {
                    Ok(()) => false,
                    Err(mpsc::error::TrySendError::Closed(_)) => true,
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        self.counts
                            .unread
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        asynchronous
                    }
                }
            }
        };
        if gone {
            self.clients.remove(&client);
        }
    }

    /// Forgets the clients gone, every [`FORGET_CLIENTS`]: one the pod has nothing more to
    /// tell is not found gone as it is told ([`Self::answer`]), as a stream that only checks
    /// the pod, or one that ended idle, while no table changes.
    fn forget_clients(&mut self) {
        let now = Instant::now();
        let lately = |at: Instant| now.duration_since(at) < FORGET_CLIENTS;
        if self.forgot_at.is_some_and(lately) {
            return;
        }
        self.forgot_at = Some(now);
        self.clients.retain(|_, to| !to.answers.is_closed());
    }

    /// A new client: its id, the next from [`CLIENTS`], and where what it is told goes, the
    /// table to tell it first if there is one yet. Its answers waiting are held as `held`'s
    /// in the pod's account, if given.
    fn client(&mut self, held: Option<Holding>, given: oneshot::Sender<(NodeId, Told)>) {
        let id = self.next_client;
        self.next_client = self.next_client.saturating_add(1);
        let (answers, answered) = mpsc::channel(ANSWERS_WAITING);
        let (table, tables) = watch::channel(None);
        let told = Told {
            answers: answered,
            table: tables,
        };
        if given.send((id, told)).is_ok() {
            if let Some(committed) = self.node.store().committed() {
                table.send_replace(Some(committed.clone()));
            }
            self.clients.insert(
                id,
                ToClient {
                    answers,
                    table,
                    held,
                },
            );
        }
    }

    /// Tells every client the table it has committed, as it commits one ([`Self::tell`]).
    fn tell_tables(&mut self) {
        let Some(table) = self.node.store().committed() else {
            return;
        };
        if table.stamp() == self.told {
            return;
        }
        self.told = table.stamp();
        let table = table.clone();
        self.tell(&table);
    }

    /// Tells every client `table`: in place of an older one the client has not yet been told,
    /// and after the answers made before it, handed over first.
    fn tell(&mut self, table: &Table) {
        self.hand_over();
        let clients: Vec<NodeId> = self.clients.keys().copied().collect();
        for client in clients {
            let told = Message::TableReply {
                table: table.clone(),
            };
            self.answer(client, told.into());
        }
    }

    /// Keeps where `peer` is reached: `heard`, from the peer itself, it takes the address
    /// from any other id there, a pod restarted at the same address being a new member;
    /// otherwise, from a table or a naming, only an address no other id holds.
    fn learn(&mut self, peer: NodeId, address: &str, heard: bool) {
        if peer == self.hello.from || peer >= CLIENTS {
            return;
        }
        let others: Vec<NodeId> = self
            .addresses
            .iter()
            .filter(|(other, held)| **other != peer && *held == address)
            .map(|(other, _)| *other)
            .collect();
        if !heard && !others.is_empty() {
            return;
        }
        for other in others {
            self.addresses.remove(&other);
            self.links.remove(&other);
        }
        if self
            .addresses
            .get(&peer)
            .is_some_and(|held| held != address)
        {
            self.links.remove(&peer);
        }
        self.addresses.insert(peer, address.to_owned());
        self.node.store_mut().add_peer(peer);
    }

    fn greeted(&mut self, hello: Hello) {
        self.learn(hello.from, &hello.address, true);
    }

    /// Keeps the addresses its table names, and lets go of the peers its store has
    /// forgotten.
    fn follow(&mut self) {
        let members: Vec<(NodeId, String)> =
            self.node
                .store()
                .committed()
                .map_or_else(Vec::new, |table| {
                    table
                        .members
                        .iter()
                        .filter(|(member, address)| self.addresses.get(member) != Some(*address))
                        .map(|(member, address)| (*member, address.clone()))
                        .collect()
                });
        for (member, address) in members {
            self.learn(member, &address, false);
        }
        let peers = self.node.store().peers();
        self.links.retain(|peer, _| peers.contains(peer));
        self.addresses.retain(|peer, _| peers.contains(peer));
    }

    /// Says how many pods the table it has committed names, none before one.
    fn count_pods(&self) {
        let pods = self
            .node
            .store()
            .committed()
            .map_or(0, |table| table.members.len());
        self.pods.store(pods, Ordering::Relaxed);
    }

    /// Tells of the peers whose wall clocks its store finds off past `skew_warning`: in the
    /// log, as [`SkewWarnings`] has it, and in how many there are.
    fn warn_skews(&mut self) {
        let skewed = self.node.store().skewed();
        self.skewed.store(skewed.len(), Ordering::Relaxed);
        for (peer, skew) in self.skews.due(&skewed, Instant::now()) {
            let way = if skew > 0 { "ahead of" } else { "behind" };
            eprintln!(
                "edgerush-ratelimit-service: pod {peer}'s wall clock is {} ms {way} this pod's",
                skew.unsigned_abs() / 1_000_000
            );
        }
    }

    /// Tells in the log of its store's elections that came to nothing, as [`LapseWarnings`]
    /// has it: many, and the round trip between pods is too long for any to pass.
    fn warn_lapses(&mut self) {
        let store = self.node.store();
        let Some(since) = self.lapses.due(store.elections_lapsed(), Instant::now()) else {
            return;
        };
        let within = store.config().heartbeat.saturating_mul(2) / 1_000_000;
        let elections = if since == 1 {
            "an election this pod stood in".to_owned()
        } else {
            format!("{since} elections this pod stood in")
        };
        eprintln!(
            "edgerush-ratelimit-service: {elections} came to nothing: no majority of the \
             voting set answered within two heartbeats ({within} ms), which the round trip \
             between pods must stay within"
        );
    }

    /// Asks who answers at each address each seed's name has, every [`ASK_SEEDS`] while it is
    /// no member: the answers come back as hellos. Each address, not the name: a Service's
    /// name stands for every pod it lists, this one among them, and glibc puts a pod's own
    /// address first on its subnet (by longest matching prefix), so that a connection to the
    /// name reached the pod itself each time, its answer refused, and the pod was never taken
    /// in (#689). Its own address is asked with the rest, and its answer refused, as before.
    fn ask_seeds(&mut self) {
        let member = self
            .node
            .store()
            .committed()
            .is_some_and(|table| table.has_member(self.hello.from));
        let due = self
            .asked_at
            .is_none_or(|asked| asked.elapsed() >= ASK_SEEDS);
        if member || !due || self.seeds.is_empty() {
            return;
        }
        self.asked_at = Some(Instant::now());
        // Each lookup and ask, and tonic's tasks for its connection, beside its streams.
        let _wire = self.wire.enter();
        for seed in &self.seeds {
            let (dial, hello, commands) = (
                self.dial.clone(),
                Arc::clone(&self.hello),
                self.commands.clone(),
            );
            let resolving = (self.resolve)(seed.clone());
            tokio::spawn(async move {
                // A name that does not resolve is asked again at the next round, as one that
                // does not answer is.
                let (Ok(addresses), Some(commands)) = (resolving.await, commands.upgrade()) else {
                    return;
                };
                for address in addresses {
                    let address = address.to_string();
                    let client = match &dial {
                        Dial::Plain => Client::new(&address),
                        Dial::Secured(tls) => Client::secured(&address, tls.clone()),
                    };
                    let Ok(client) = client else {
                        continue;
                    };
                    let (hello, commands) = (Hello::clone(&hello), commands.clone());
                    tokio::spawn(async move {
                        let answer: Result<Hello, _> = client.call(hello.clone(), GREET).await;
                        if let Ok(answer) = answer
                            && may_be_peer(&hello, &answer).is_ok()
                        {
                            let _stopped = commands.send(Command::Greeted(answer)).await;
                        }
                    });
                }
            });
        }
    }
}

/// Whether the pod that says `other` may be a peer of the one that says `own`, asking or
/// asked: of the same shard count, as a pod of another cluster is not (6a), and neither that
/// pod nor a client or the control plane.
fn may_be_peer(own: &Hello, other: &Hello) -> Result<(), Status> {
    if other.shards != own.shards {
        return Err(Status::failed_precondition(format!(
            "a cluster of {} shards, not {}",
            own.shards, other.shards
        )));
    }
    if other.from >= CLIENTS || other.from == own.from {
        return Err(Status::invalid_argument("a member id not a peer's"));
    }
    Ok(())
}

/// Asks the pod at `address` the control plane's `message` (`Probe` or `Form`), as the
/// controller does: the member id of the pod that answered, which every answer carries, and
/// its answer, if it has one.
///
/// # Errors
///
/// When the call fails or its answer cannot be used, and for a message that is not the
/// control plane's.
pub async fn ask<V: Value>(
    client: &Client,
    message: Message<V>,
) -> Result<(NodeId, Option<Message<V>>), crate::grpc::Error>
where
    V::Wire: Send + 'static,
{
    let Some(asked) = wire::wire(CONTROL_PLANE, message).to_peer() else {
        return Err(Status::invalid_argument("not the control plane's").into());
    };
    let answer: ToPeer<V::Wire> = client.call(asked, CONTROL).await?;
    let from = answer.from;
    if answer.message.is_none() {
        return Ok((from, None));
    }
    // An answer the store cannot use, as the service's others are refused (`crate::wire`).
    let (_, message) = wire::from_peer::<V>(answer)
        .map_err(|invalid| Status::invalid_argument(invalid.to_string()))?;
    Ok((from, Some(message)))
}

/// A data plane's stream to a pod: what it asks goes up, in order, and what the pod tells it —
/// its table, and each answer — comes down.
#[derive(Debug)]
pub struct PlaneStream<A, T> {
    /// What it asks.
    pub up: mpsc::Sender<A>,
    /// The pod's table and its answers, as they come.
    pub down: Streaming<T>,
}

/// A data plane's stream to a pod of the synchronous mode: requests and requests to gather up.
pub type DecideStream = PlaneStream<Asking, Telling>;

/// A data plane's stream to a pod of the asynchronous mode: batches up, answers down, the
/// owner's relayed by a pod it forwarded entries to among them.
pub type ExchangeStream = PlaneStream<asynchronous::Batch, asynchronous::Answering>;

/// Opens a data plane's stream to the synchronous pod at `address` (`host:port`), dialled as
/// `dial` says, pinged as the service's other clients are, and held open for as long as both
/// sides keep it.
///
/// # Errors
///
/// When `address` cannot be dialled, or the stream cannot be opened.
pub async fn decide_stream(address: &str, dial: &Dial) -> Result<DecideStream, crate::grpc::Error> {
    plane_stream(address, dial, DECIDE).await
}

/// Opens a data plane's stream to the asynchronous pod at `address`, as [`decide_stream`] does
/// to a synchronous one.
///
/// # Errors
///
/// When `address` cannot be dialled, or the stream cannot be opened.
pub async fn exchange_stream(
    address: &str,
    dial: &Dial,
) -> Result<ExchangeStream, crate::grpc::Error> {
    plane_stream(address, dial, EXCHANGE).await
}

async fn plane_stream<A, T>(
    address: &str,
    dial: &Dial,
    method: &'static str,
) -> Result<PlaneStream<A, T>, crate::grpc::Error>
where
    A: prost::Message + Send + 'static,
    T: prost::Message + Default + Send + 'static,
{
    let channel = link::channel(address, dial, None)?;
    let mut grpc = tonic::client::Grpc::new(channel)
        .max_decoding_message_size(MAX_MESSAGE)
        .max_encoding_message_size(MAX_MESSAGE);
    grpc.ready()
        .await
        .map_err(|error| Status::unavailable(error.to_string()))?;
    let (up, asked) = mpsc::channel(ANSWERS_WAITING);
    let response = grpc
        .streaming(
            Request::new(Received(asked)),
            PathAndQuery::from_static(method),
            Prost::<A, T>::default(),
        )
        .await?;
    Ok(PlaneStream {
        up,
        down: response.into_inner(),
    })
}

/// The store's service as a gRPC server, in front of its pod.
pub struct StoreServer {
    pod: StorePod,
}

impl Clone for StoreServer {
    fn clone(&self) -> Self {
        Self {
            pod: self.pod.clone(),
        }
    }
}

impl StoreServer {
    /// Serves `pod`.
    #[must_use]
    pub const fn new(pod: StorePod) -> Self {
        Self { pod }
    }
}

impl NamedService for StoreServer {
    const NAME: &'static str = SERVICE;
}

/// Which stream a peer opened.
#[derive(Clone, Copy)]
enum Kind {
    Peer,
    Copy,
}

struct StreamCall {
    pod: StorePod,
    kind: Kind,
    /// Its method's path.
    path: &'static str,
    /// Its hold in the pod's account, which its body counts in too.
    holding: Holding,
}

impl tonic::server::StreamingService<Piece> for StreamCall {
    type Response = Empty;
    type ResponseStream = Received<Result<Empty, Status>>;
    type Future = Boxed<Result<Response<Self::ResponseStream>, Status>>;

    fn call(&mut self, request: Request<Streaming<Piece>>) -> Self::Future {
        let pod = self.pod.clone();
        let kind = self.kind;
        let holding = self.holding.clone();
        let reader = pod
            .refusals
            .reader(self.path, secure::peer(request.extensions()));
        Box::pin(async move {
            let hello = request
                .metadata()
                .get_bin(HELLO)
                .and_then(|said| said.to_bytes().ok())
                .and_then(|said| Hello::decode(said).ok())
                .ok_or_else(|| Status::invalid_argument("a stream with no hello"))?;
            pod.greet(&hello).await?;
            let (ended, ending) = mpsc::channel(1);
            let pieces = request.into_inner();
            tokio::spawn(take_all(
                pod, kind, hello.from, pieces, reader, holding, ended,
            ));
            Ok(Response::new(Received(ending)))
        })
    }
}

/// Takes the messages on one stream from `from`, each put together from its pieces and handed
/// to the pod, until the stream ends, or carries a message longer than a receiver takes or
/// from another sender, or a piece that cannot be read, which ends it with why, counted and
/// told as `reader` has it. The pieces joined, and a message whole until the pod has taken
/// it, are held in the pod's account as `holding`, with what its body leaves under way: one
/// hold, since the message's first piece (#858).
async fn take_all(
    pod: StorePod,
    kind: Kind,
    from: NodeId,
    mut pieces: Streaming<Piece>,
    reader: Reader,
    holding: Holding,
    ended: mpsc::Sender<Result<Empty, Status>>,
) {
    let mut joining = Joining::new(MAX_MESSAGE);
    loop {
        let piece = match pieces.message().await {
            Ok(Some(piece)) => piece,
            Ok(None) => return,
            Err(error) => {
                let _gone = ended.send(Err(reader.ended_with(error))).await;
                return;
            }
        };
        let encoded = match joining.take(&piece) {
            Ok(Some(encoded)) => encoded,
            Ok(None) => {
                holding.keeps(bytes(joining.held()));
                continue;
            }
            Err(too_long) => {
                let _gone = ended
                    .send(Err(Status::resource_exhausted(too_long.to_string())))
                    .await;
                return;
            }
        };
        // Whole, and held until the pod has taken it: decoded, it is no smaller, and the
        // bytes it is decoded from are let go of once it is.
        holding.keeps(bytes(encoded.len()));
        let decoded: Result<(NodeId, PodMessage), Invalid> = match kind {
            Kind::Peer => ToPeer::<Both>::decode(encoded.as_slice())
                .map_err(|_| Invalid::Missing)
                .and_then(both::mode_from_peer),
            Kind::Copy => ToCopy::<Both>::decode(encoded.as_slice())
                .map_err(|_| Invalid::Missing)
                .and_then(both::mode_from_copy),
        };
        drop(encoded);
        // A message the mode or its store cannot use is dropped whole, as a message lost.
        let Ok((sender, message)) = decoded else {
            holding.keeps(0);
            continue;
        };
        if sender != from {
            let _gone = ended
                .send(Err(Status::invalid_argument(
                    "a message from another sender",
                )))
                .await;
            return;
        }
        let taken = pod.receive(from, message).await;
        holding.keeps(0);
        if !taken {
            return;
        }
    }
}

/// `length`, as an account counts it.
fn bytes(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

/// Says in the log the streams ended as the bytes held for callers were at their most.
fn say_ended(ended: Ended) {
    eprintln!("edgerush-ratelimit-service: {ended}");
}

/// The path of the pod's own method that `path` is, to name a stream by where it is told;
/// any other is none of its calls.
fn method(path: &str) -> &'static str {
    [
        DECIDE,
        EXCHANGE,
        link::COORDINATE,
        link::PEER,
        link::COPY,
        GREET,
        CONTROL,
    ]
    .into_iter()
    .find(|&known| known == path)
    .unwrap_or("another call")
}

/// `request`, its body counted in `pod`'s account as it passes to tonic, and its stream's
/// hold there: what a caller sends of a message and does not finish is held, and bounded,
/// where tonic alone would keep it out of sight (#858).
fn counting(
    pod: &StorePod,
    request: http::Request<tonic::body::Body>,
) -> (http::Request<tonic::body::Body>, Holding) {
    let call = method(request.uri().path());
    let holding = pod.holds.stream(call, secure::peer(request.extensions()));
    let body = holding.clone();
    let request = request.map(|read| tonic::body::Body::new(Counted::new(read, body)));
    (request, holding)
}

/// Serves a data plane's call on stream `S`, by `pod`: the stream's server for [`plane`].
/// `held` is its connection's one stream, kept until this one has ended; `holding`, its hold
/// in the pod's account, which its body counts in.
pub(crate) fn serve_plane<S: Stream>(
    pod: StorePod,
    request: http::Request<tonic::body::Body>,
    held: Option<Held>,
    holding: Holding,
) -> Served {
    Box::pin(async move {
        let mut grpc = limited(Prost::<S::Telling, S::Asking>::default());
        let call = PlaneCall::<S> {
            pod,
            held,
            holding,
            stream: PhantomData,
        };
        grpc.streaming(call, request).await
    })
}

/// A data plane's stream `S`: one client of the pod's, with its connection's one stream and
/// its hold in the pod's account.
struct PlaneCall<S> {
    pod: StorePod,
    held: Option<Held>,
    holding: Holding,
    stream: PhantomData<fn() -> S>,
}

impl<S: Stream> tonic::server::StreamingService<S::Asking> for PlaneCall<S> {
    type Response = S::Telling;
    type ResponseStream = Written<S::Telling>;
    type Future = Boxed<Result<Response<Self::ResponseStream>, Status>>;

    fn call(&mut self, request: Request<Streaming<S::Asking>>) -> Self::Future {
        let pod = self.pod.clone();
        let reader = pod
            .refusals
            .reader(S::PATH, secure::peer(request.extensions()));
        let held = self.held.take();
        let holding = self.holding.clone();
        Box::pin(async move {
            let client = if S::ANSWERS_HELD {
                pod.client_held(holding.clone()).await
            } else {
                pod.client().await
            };
            let client = client.ok_or_else(|| Status::unavailable("the pod has stopped"))?;
            Ok(Response::new(data_plane_stream::<S, _>(
                client,
                request.into_inner(),
                reader,
                holding,
                held,
            )))
        })
    }
}

/// What is to be written to a data plane's stream, each with what it weighs in the pod's
/// account while it waits, nothing where its stream's answers are not held there.
type ToWrite<T> = (u64, Result<T, Status>);

/// What is written to a data plane's stream, as the stream tonic writes from: each answer is
/// held in the pod's account until it is taken from here (#858).
pub(crate) struct Written<T> {
    told: mpsc::Receiver<ToWrite<T>>,
    holding: Holding,
}

impl<T> futures_core::Stream for Written<T> {
    type Item = Result<T, Status>;

    fn poll_next(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        this.told.poll_recv(cx).map(|told| {
            told.map(|(weight, told)| {
                if weight > 0 {
                    this.holding.written(weight);
                }
                told
            })
        })
    }
}

/// A data plane's stream `S` served as `client`, `asked` what it asks, read as `reader` has
/// it: what is to be written to it, at most [`TELLING_WAITING`] waiting. `holding` is its
/// hold in the pod's account, which holds nothing once it has ended; `held`, its connection's
/// one stream, is given back then.
fn data_plane_stream<S, A>(
    client: StoreClient,
    asked: A,
    reader: Reader,
    holding: Holding,
    held: Option<Held>,
) -> Written<S::Telling>
where
    S: Stream,
    A: futures_core::Stream<Item = Result<S::Asking, Status>> + Unpin + Send + 'static,
{
    let (telling, told) = mpsc::channel(TELLING_WAITING);
    let serving = holding.clone();
    tokio::spawn(async move {
        serve_data_plane::<S, A>(client, asked, reader, &serving, telling).await;
        // Its client's queue goes with it, and what waited there.
        serving.gone();
        drop(held);
    });
    Written { told, holding }
}

/// About the bytes `message` takes while it waits to be read: an asynchronous mode's
/// answers by their entries, anything else its own size.
fn weighs(message: &PodMessage) -> u64 {
    use edgerush_cluster_asynchronous::{Answer, Message as AsyncMessage, Unserved};
    let entries = match message {
        PodMessage::Asynchronous(
            AsyncMessage::Answers(answers) | AsyncMessage::Relayed { answers, .. },
        ) => {
            answers.entries.len() * std::mem::size_of::<Answer>()
                + answers.unserved.len() * std::mem::size_of::<Unserved>()
        }
        _ => 0,
    };
    bytes(entries + std::mem::size_of::<PodMessage>())
}

/// Hands `told` to a stream's writer, waiting for room: false if the writer is gone, or if
/// the stream was ended for room while it waited, its caller reading nothing (`holding`).
async fn hand<T>(telling: &mpsc::Sender<ToWrite<T>>, holding: &Holding, told: ToWrite<T>) -> bool {
    let told = match telling.try_send(told) {
        Ok(()) => return true,
        Err(mpsc::error::TrySendError::Closed(_)) => return false,
        Err(mpsc::error::TrySendError::Full(told)) => told,
    };
    tokio::select! {
        sent = telling.send(told) => sent.is_ok(),
        () = holding.until_ended() => false,
    }
}

/// Says in the log the data planes' streams refused as their connection held its one.
fn say_second(second: Second) {
    eprintln!("edgerush-ratelimit-service: a data plane refused {second}");
}

/// Serves one data plane's stream `S` as `client`: what it asks handed to the pod, and what
/// the pod tells the client sent down, until either side ends it, the pod with why if what
/// the data plane asks next cannot be read, counted and told as `reader` has it: a stream
/// ended with nothing said reads as ended well (#867). Its requests are read only
/// as the pod takes them, and its answers wait in the client's queue while the data plane
/// reads slowly. A check waits for the pod's task to take it, its answer then sent down: the
/// stream that checks is one of its own, with no answers to hold up meanwhile. Where its
/// answers waiting are held in the pod's account ([`Stream::ANSWERS_HELD`]), each is until
/// the writer has taken it, as `holding`'s, and a stream ended there for room while it
/// waits for the writer is served no further (#858).
async fn serve_data_plane<S, A>(
    mut client: StoreClient,
    mut asked: A,
    reader: Reader,
    holding: &Holding,
    telling: mpsc::Sender<ToWrite<S::Telling>>,
) where
    S: Stream,
    A: futures_core::Stream<Item = Result<S::Asking, Status>> + Unpin,
{
    loop {
        tokio::select! {
            asking = std::future::poll_fn(|cx| std::pin::Pin::new(&mut asked).poll_next(cx)) => {
                let asking = match asking {
                    Some(Ok(asking)) => asking,
                    Some(Err(error)) => {
                        let _gone = hand(&telling, holding, (0, Err(reader.ended_with(error)))).await;
                        return;
                    }
                    None => return,
                };
                if let Some(id) = S::check(&asking) {
                    if !client.check().await {
                        return;
                    }
                    if let Some(checked) = S::checked(id)
                        && !hand(&telling, holding, (0, Ok(checked))).await
                    {
                        return;
                    }
                    continue;
                }
                // One the mode cannot use is dropped, as a message lost.
                if let Ok(message) = S::asked_from(asking, client.id())
                    && !client.ask(message).await
                {
                    return;
                }
            }
            told = client.answer() => {
                let Some(told) = told else {
                    return;
                };
                // Held as it was queued, until the writer has taken it, or it is not to be.
                let weight = if S::ANSWERS_HELD { weighs(&told) } else { 0 };
                match S::telling(told) {
                    Some(told) => {
                        if !hand(&telling, holding, (weight, Ok(told))).await {
                            return;
                        }
                    }
                    None => holding.written(weight),
                }
            }
        }
    }
}

struct GreetCall(StorePod);

impl tonic::server::UnaryService<Hello> for GreetCall {
    type Response = Hello;
    type Future = Boxed<Result<Response<Hello>, Status>>;

    fn call(&mut self, request: Request<Hello>) -> Self::Future {
        let pod = self.0.clone();
        Box::pin(async move {
            pod.greet(request.get_ref()).await?;
            Ok(Response::new(Hello::clone(&pod.hello)))
        })
    }
}

struct ControlCall(StorePod);

impl tonic::server::UnaryService<ToPeer<Both>> for ControlCall {
    type Response = ToPeer<Both>;
    type Future = Boxed<Result<Response<ToPeer<Both>>, Status>>;

    fn call(&mut self, request: Request<ToPeer<Both>>) -> Self::Future {
        let pod = self.0.clone();
        Box::pin(async move {
            let (_, message) = wire::from_peer::<PodValue>(request.into_inner())
                .map_err(|invalid| Status::invalid_argument(invalid.to_string()))?;
            if !matches!(message, Message::Probe { .. } | Message::Form { .. }) {
                return Err(Status::invalid_argument("not the control plane's"));
            }
            let message = match pod.control(message).await {
                Some(answer) => wire::wire(pod.id, answer)
                    .to_peer()
                    .and_then(|answer| answer.message),
                None => None,
            };
            Ok(Response::new(ToPeer {
                from: pod.id,
                message,
            }))
        })
    }
}

impl tower_service::Service<http::Request<tonic::body::Body>> for StoreServer {
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = Boxed<Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        let pod = self.pod.clone();
        Box::pin(async move {
            // The data planes' streams are theirs, asking what a pod has applied and naming
            // those to form the controller's; every other method the pods'.
            let plane = plane(request.uri().path());
            let caller = if plane.is_some() {
                Caller::DataPlane
            } else if request.uri().path() == CONTROL {
                Caller::Controller
            } else {
                Caller::Pod
            };
            if let Some(status) = refused(&request, caller) {
                return Ok(status.into_http());
            }
            let (request, holding) = counting(&pod, request);
            if let Some(serve) = plane {
                // A data plane's connection holds one stream: a second is refused.
                let one = request
                    .extensions()
                    .get::<Called>()
                    .map(|called| &called.stream);
                return Ok(match pod.streams.take(one, None, say_second) {
                    Ok(held) => serve(pod, request, held, holding).await,
                    Err(status) => status.into_http(),
                });
            }
            Ok(match request.uri().path() {
                path @ (super::link::COORDINATE | super::link::PEER) => {
                    let path = if path == super::link::PEER {
                        super::link::PEER
                    } else {
                        super::link::COORDINATE
                    };
                    let mut grpc = limited(Prost::<Empty, Piece>::default());
                    let call = StreamCall {
                        pod,
                        kind: Kind::Peer,
                        path,
                        holding,
                    };
                    grpc.streaming(call, request).await
                }
                super::link::COPY => {
                    let mut grpc = limited(Prost::<Empty, Piece>::default());
                    let call = StreamCall {
                        pod,
                        kind: Kind::Copy,
                        path: super::link::COPY,
                        holding,
                    };
                    grpc.streaming(call, request).await
                }
                GREET => {
                    let mut grpc = limited(Prost::<Hello, Hello>::default());
                    grpc.unary(GreetCall(pod), request).await
                }
                CONTROL => {
                    let mut grpc = limited(Prost::<ToPeer<Both>, ToPeer<Both>>::default());
                    grpc.unary(ControlCall(pod), request).await
                }
                _ => Status::unimplemented("no such method").into_http(),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::mode::{Decide, Exchange};
    use super::*;
    use edgerush_cluster::ms;
    use edgerush_cluster_synchronous::Message as ModeMessage;

    /// A data plane's connection holds one stream (#858): a second on it, of either mode, is
    /// refused with a status and counted, and a pod's own stream on the connection is held
    /// to no such one; once the first has ended the next is served.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_data_planes_second_stream_on_a_connection_is_refused() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let pod = StorePod::spawn(
            1,
            address.clone(),
            edgerush_cluster::Config::defaults(),
            Dial::Plain,
            Vec::new(),
        )
        .unwrap();
        tokio::spawn(crate::secure::serve_plain(
            listener,
            crate::secure::Listening::plain(None, || 0),
            crate::secure::Stalls::new(edgerush_control_service::stalls::WITHIN, |_| {}),
            StoreServer::new(pod.clone()),
            |_| {},
            std::future::pending(),
        ));
        let channel = link::channel(&address, &Dial::Plain, None).unwrap();
        // Each stream on the one connection: a data plane's on `method`.
        let open = async |method: &'static str| {
            let mut grpc = tonic::client::Grpc::new(channel.clone());
            grpc.ready().await.unwrap();
            let (up, asked) = mpsc::channel::<Asking>(1);
            let opened = grpc.streaming(
                Request::new(Received(asked)),
                PathAndQuery::from_static(method),
                Prost::<Asking, Telling>::default(),
            );
            let opened = tokio::time::timeout(Duration::from_secs(5), opened)
                .await
                .expect("no answer");
            opened.map(|response| (up, response.into_inner()))
        };
        let first = open(DECIDE).await.expect("the first is served");
        for method in [DECIDE, EXCHANGE] {
            let second = open(method).await.expect_err("the second is refused");
            assert_eq!(second.code(), tonic::Code::ResourceExhausted, "{method}");
        }
        assert_eq!(pod.streams().count(), 2);
        // A pod's stream on the connection is held to no such one: this one gets as far as
        // being refused for carrying no hello.
        let mut grpc = tonic::client::Grpc::new(channel.clone());
        grpc.ready().await.unwrap();
        let (_up, pieces) = mpsc::channel::<Piece>(1);
        let opened = grpc.streaming(
            Request::new(Received(pieces)),
            PathAndQuery::from_static(link::PEER),
            Prost::<Piece, Empty>::default(),
        );
        let opened = tokio::time::timeout(Duration::from_secs(5), opened)
            .await
            .expect("no answer");
        let peers = opened.map(|_served| ()).expect_err("no hello");
        assert_eq!(peers.code(), tonic::Code::InvalidArgument);
        assert_eq!(pod.streams().count(), 2);
        // Ended, the first gives the connection's one stream back: the next is served,
        // once the pod has seen the first end.
        drop(first);
        let next = async {
            loop {
                if let Ok(next) = open(EXCHANGE).await {
                    break next;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let _next = tokio::time::timeout(Duration::from_secs(5), next)
            .await
            .expect("the connection's stream was not given back");
    }

    fn hello(from: NodeId, shards: u32) -> Hello {
        Hello {
            from,
            address: format!("pod-{from}:7000"),
            shards,
        }
    }

    /// A pod's task as it starts, before it runs.
    fn running() -> Running {
        let config = Config::defaults();
        let (commands, _) = mpsc::channel(1);
        let (freeing, _) = std::sync::mpsc::channel();
        Running {
            node: Pod::new(1, "pod-1:7000".to_owned(), config, []),
            started: Instant::now(),
            hello: Arc::new(hello(1, u32::from(config.shards))),
            dial: Dial::Plain,
            seeds: Vec::new(),
            resolve: looked_up,
            asked_at: None,
            forgot_at: None,
            addresses: BTreeMap::new(),
            links: BTreeMap::new(),
            counts: Arc::default(),
            commands: commands.downgrade(),
            drains: Vec::new(),
            drain_by: None,
            skews: SkewWarnings::default(),
            lapses: LapseWarnings::default(),
            skewed: Arc::default(),
            pods: Arc::default(),
            readiness: Readiness(watch::channel(false).0),
            clients: BTreeMap::new(),
            next_client: CLIENTS,
            told: (0, 0),
            held: BTreeMap::new(),
            taken: 0,
            load: Arc::default(),
            busy: Duration::ZERO,
            wire: Handle::current(),
            freeing,
            building: building(commands.downgrade()).unwrap(),
            turns: Arc::default(),
        }
    }

    /// A table numbered `version`, in term 1.
    fn table(version: u64) -> Table {
        Table {
            term: 1,
            version,
            members: BTreeMap::new(),
            voting: Vec::new(),
            draining: Vec::new(),
            shards: Vec::new(),
            moves: Vec::new(),
        }
    }

    fn told_table(version: u64) -> PodMessage {
        PodMessage::Store(Message::TableReply {
            table: table(version),
        })
    }

    fn reply(id: u64) -> PodMessage {
        PodMessage::Synchronous(ModeMessage::Reply {
            client: CLIENTS,
            id,
            answer: edgerush_cluster_synchronous::Answer::Counted(id),
        })
    }

    /// A client that has not read is told the newest of the tables sent it, once, never an
    /// older one after it, and every answer waiting before it: a burst of commits costs its
    /// answers no wait behind tables it would only replace (#252).
    #[tokio::test]
    async fn a_client_is_told_its_answers_first_and_the_newest_table_only() {
        let mut running = running();
        let (given, giving) = oneshot::channel();
        running.client(None, given);
        let (id, told) = giving.await.unwrap();
        let (commands, _) = mpsc::channel(1);
        let mut client = StoreClient {
            id,
            commands,
            told,
            load: Arc::default(),
        };
        let next = Duration::from_millis(50);
        for version in [2, 3, 1] {
            running.answer(id, told_table(version));
        }
        running.answer(id, reply(1));
        assert_eq!(client.answer().await, Some(reply(1)));
        assert_eq!(client.answer().await, Some(told_table(3)));
        let more = tokio::time::timeout(next, client.answer()).await;
        assert!(more.is_err(), "told {more:?} after the newest table");
        // A table and an answer both waiting: the answer, every time.
        for round in 0..20 {
            running.answer(id, told_table(10 + round));
            running.answer(id, reply(round));
            assert_eq!(client.answer().await, Some(reply(round)), "round {round}");
            assert_eq!(client.answer().await, Some(told_table(10 + round)));
        }
    }

    /// A data plane that asks nothing more: its stream of asks never ends.
    struct Quiet;

    impl futures_core::Stream for Quiet {
        type Item = Result<Asking, Status>;

        fn poll_next(
            self: std::pin::Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Self::Item>> {
            Poll::Pending
        }
    }

    /// A data plane that asks what it holds, in turn, then nothing more.
    struct Asks(std::collections::VecDeque<Asking>);

    impl futures_core::Stream for Asks {
        type Item = Result<Asking, Status>;

        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Self::Item>> {
            self.0
                .pop_front()
                .map_or(Poll::Pending, |asking| Poll::Ready(Some(Ok(asking))))
        }
    }

    /// A check on a data plane's stream reaches the pod's task behind what was asked before
    /// it, and is answered only once the task has taken it: a task held up holds the check's
    /// answer up too, which is what makes it a check of the task and not of the connection.
    #[tokio::test]
    async fn a_check_is_answered_once_the_pods_task_takes_it_behind_what_came_before() {
        let mut running = running();
        let (given, giving) = oneshot::channel();
        running.client(None, given);
        let (id, told) = giving.await.unwrap();
        let (commands, mut received) = mpsc::channel(8);
        let client = StoreClient {
            id,
            commands,
            told,
            load: Arc::default(),
        };
        let request = wire::asking(ModeMessage::Request {
            client: 0,
            id: 1,
            key: 7,
            stamp: (0, 0),
            hops: 0,
            via: None,
            give_back: false,
            rule: Some(edgerush_cluster_synchronous::Rule::Window { per: 1, window: 1 }),
            receipt: 0,
        })
        .unwrap();
        let check = Asking {
            asked: Some(wire::Asked::Check(wire::Check { id: 9 })),
        };
        let mut written = data_plane_stream::<Decide, _>(
            client,
            Asks([request, check].into()),
            reader(),
            unheld(),
            None,
        );
        let wait = Duration::from_secs(1);
        let first = tokio::time::timeout(wait, received.recv()).await.unwrap();
        assert!(matches!(first, Some(Command::Ask(asker, _)) if asker == id));
        let Ok(Some(Command::Check(answered))) = tokio::time::timeout(wait, received.recv()).await
        else {
            panic!("no check after the request");
        };
        let early = tokio::time::timeout(Duration::from_millis(50), next(&mut written)).await;
        assert!(
            early.is_err(),
            "told {early:?} before the task took the check"
        );
        answered.send(()).unwrap();
        let told = tokio::time::timeout(wait, next(&mut written))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(told, wire::checked(9));
    }

    /// The pod's task answers a check in its turn; once the pod has stopped, a check says so.
    #[tokio::test]
    async fn the_pods_task_answers_a_check_and_a_stopped_pod_does_not() {
        let (commands, received) = mpsc::channel(8);
        let (given, giving) = oneshot::channel();
        commands.send(Command::Client(None, given)).await.unwrap();
        let task = tokio::spawn(running().run(received));
        let (id, told) = giving.await.unwrap();
        let client = StoreClient {
            id,
            commands: commands.clone(),
            told,
            load: Arc::default(),
        };
        let wait = Duration::from_secs(1);
        let checked = tokio::time::timeout(wait, client.check()).await;
        assert_eq!(checked, Ok(true), "the task did not answer the check");
        commands.send(Command::Stop).await.unwrap();
        task.await.unwrap();
        let after = tokio::time::timeout(wait, client.check()).await;
        assert_eq!(after, Ok(false), "a stopped pod answered the check");
    }

    /// Every answer waiting for a data plane is handed to its stream's writer at once, before
    /// the writer takes any: the answers of one turn of the pod's go out in one write, not one
    /// write each (#253).
    #[tokio::test]
    async fn a_data_planes_answers_waiting_are_handed_to_its_writer_together() {
        let mut running = running();
        let (given, giving) = oneshot::channel();
        running.client(None, given);
        let (id, told) = giving.await.unwrap();
        let (commands, _commands) = mpsc::channel(1);
        let client = StoreClient {
            id,
            commands,
            told,
            load: Arc::default(),
        };
        let waiting = u64::try_from(TELLING_WAITING).unwrap();
        for answer in 0..waiting {
            running.answer(id, reply(answer));
        }
        let written = data_plane_stream::<Decide, _>(client, Quiet, reader(), unheld(), None);
        let handed = tokio::time::timeout(Duration::from_secs(1), async {
            while written.told.len() < TELLING_WAITING {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(
            handed.is_ok(),
            "{} of {TELLING_WAITING} answers handed to the writer",
            written.told.len()
        );
    }

    /// The asynchronous mode's answers about `keys` keys, as the pod queues them for a data
    /// plane: each key one it does not serve.
    fn answers(keys: usize) -> PodMessage {
        use edgerush_cluster_asynchronous::{Answers, Message, Unserved, Why};
        let unserved = Unserved {
            key: 7,
            why: Why::Elsewhere,
        };
        PodMessage::Asynchronous(Message::Answers(Answers {
            life: 1,
            number: 0,
            made: 0,
            entries: Vec::new(),
            unserved: vec![unserved; keys],
            table: None,
        }))
    }

    /// An asynchronous data plane whose batches end as `ended` says: at once, or never.
    struct Batches {
        ended: bool,
    }

    impl futures_core::Stream for Batches {
        type Item = Result<asynchronous::Batch, Status>;

        fn poll_next(
            self: std::pin::Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Self::Item>> {
            if self.ended {
                Poll::Ready(None)
            } else {
                Poll::Pending
            }
        }
    }

    /// A client of `running`'s on an `Exchange` stream of `holds`: its id, the client, and
    /// its stream's hold.
    async fn exchanging(
        running: &mut Running,
        holds: &Arc<Holds>,
    ) -> (NodeId, StoreClient, Holding) {
        let holding = holds.stream(EXCHANGE, None);
        let (given, giving) = oneshot::channel();
        running.client(Some(holding.clone()), given);
        let (id, told) = giving.await.unwrap();
        let (commands, _commands) = mpsc::channel(1);
        let client = StoreClient {
            id,
            commands,
            told,
            load: Arc::default(),
        };
        (id, client, holding)
    }

    /// An `Exchange` stream's answers waiting for its data plane to read are held in the
    /// pod's account from when the pod queues them until its stream's writer takes each, by
    /// what they weigh; one more than its queue takes is dropped, and not held (#858).
    #[tokio::test]
    async fn an_exchange_streams_answers_are_held_until_its_writer_takes_them() {
        let mut running = running();
        let holds = Holds::new(u64::MAX, |_| {});
        let (id, client, holding) = exchanging(&mut running, &holds).await;
        let weight = weighs(&answers(100));
        assert!(weight > weighs(&answers(1)), "weighed by its entries");
        for _ in 0..3 {
            running.answer(id, answers(100));
        }
        assert_eq!(holds.held(), 3 * weight);
        let batches = Batches { ended: false };
        let mut written =
            data_plane_stream::<Exchange, _>(client, batches, reader(), holding, None);
        for left in [2, 1, 0] {
            let told = tokio::time::timeout(Duration::from_secs(1), next(&mut written)).await;
            assert!(matches!(told, Ok(Some(Ok(_)))), "{told:?}");
            assert_eq!(holds.held(), left * weight);
        }
        // Past what its queue takes with nobody writing, the next are dropped, and not held:
        // those with the writer, and its queue full.
        let most = u64::try_from(TELLING_WAITING + ANSWERS_WAITING).unwrap();
        for _ in 0..most + 10 {
            running.answer(id, answers(100));
            tokio::task::yield_now().await;
        }
        assert!(holds.held() <= (most + 1) * weight, "{}", holds.held());
        assert!(holds.held() >= most * weight, "{}", holds.held());
    }

    /// An answer past what waits for a data plane is counted dropped. An `Exchange` stream,
    /// whose data plane matches answers by their order, is told those waiting and then ends; a
    /// `Decide` stream goes on, one answer short.
    #[tokio::test]
    async fn an_answer_dropped_is_counted_and_ends_an_exchange_stream_alone() {
        let mut running = running();
        let holds = Holds::new(u64::MAX, |_| {});
        let (exchange, mut exchanging, _holding) = exchanging(&mut running, &holds).await;
        let (decide, mut deciding) = asking_client(&mut running).await;
        for _ in 0..ANSWERS_WAITING {
            running.answer(exchange, answers(1));
            running.answer(decide, reply(1));
        }
        assert_eq!(running.counts.dropped().unread, 0);
        assert!(running.clients.contains_key(&exchange));
        running.answer(exchange, answers(1));
        running.answer(decide, reply(1));
        assert_eq!(running.counts.dropped().unread, 2);
        assert!(!running.clients.contains_key(&exchange), "let go of");
        for _ in 0..ANSWERS_WAITING {
            assert_eq!(exchanging.answer().await, Some(answers(1)));
        }
        assert_eq!(exchanging.answer().await, None, "and ends");
        assert_eq!(answered(&mut deciding).len(), ANSWERS_WAITING);
        running.answer(decide, reply(2));
        assert_eq!(answered(&mut deciding), [2], "still told");
    }

    /// Of the data planes' streams, only the asynchronous mode's has its answers held: a
    /// synchronous one's are small, and bounded by how many may wait (#858).
    #[test]
    fn only_an_exchange_streams_answers_are_held() {
        assert_eq!(
            [Decide::ANSWERS_HELD, Exchange::ANSWERS_HELD],
            [false, true]
        );
    }

    /// An `Exchange` stream whose data plane reads nothing, its answers waiting with its
    /// writer and in its queue, is ended once it is the longest held and the account past
    /// its most: where it waits for room to write, served no further, its queue let go of
    /// and nothing held for it from then, whatever the pod still answers it (#858).
    #[tokio::test]
    async fn an_exchange_stream_whose_caller_reads_nothing_is_ended_for_room() {
        let mut running = running();
        let weight = weighs(&answers(100));
        let holds = Holds::new(100 * weight, |_| {});
        let (id, client, holding) = exchanging(&mut running, &holds).await;
        let batches = Batches { ended: false };
        let _unread =
            data_plane_stream::<Exchange, _>(client, batches, reader(), holding.clone(), None);
        for _ in 0..80 {
            running.answer(id, answers(100));
            tokio::task::yield_now().await;
        }
        assert_eq!(holds.held(), 80 * weight);
        // Another stream's bytes take the account past its most: the one behind is ended.
        let other = holds.stream(EXCHANGE, None);
        other.queued(30 * weight);
        assert!(holding.is_ended());
        assert_eq!(holds.ended(), 1);
        assert_eq!(holds.held(), 30 * weight);
        until("its queue let go of", || {
            running
                .clients
                .get(&id)
                .is_some_and(|to| to.answers.is_closed())
        })
        .await;
        running.answer(id, answers(100));
        assert!(!running.clients.contains_key(&id), "still a client");
        assert_eq!(holds.held(), 30 * weight);
    }

    /// An `Exchange` stream that ends with answers still waiting holds nothing from then:
    /// they go with it.
    #[tokio::test]
    async fn an_exchange_stream_that_ends_holds_nothing_of_the_answers_it_leaves() {
        let mut running = running();
        let holds = Holds::new(u64::MAX, |_| {});
        let (id, client, holding) = exchanging(&mut running, &holds).await;
        for _ in 0..3 {
            running.answer(id, answers(100));
        }
        assert!(holds.held() > 0);
        let batches = Batches { ended: true };
        let _written = data_plane_stream::<Exchange, _>(client, batches, reader(), holding, None);
        until("nothing held", || holds.held() == 0).await;
        // One answered it as it ended is not held for good.
        running.answer(id, answers(100));
        assert_eq!(holds.held(), 0);
    }

    /// A client whose stream has ended is forgotten within [`FORGET_CLIENTS`], though the pod
    /// has nothing to tell it and commits no table: kept until then, each held a copy of the
    /// table, for as long as the cluster stayed as it was. One still there is kept, and told.
    #[tokio::test]
    async fn a_client_whose_stream_ended_with_nothing_to_tell_it_is_forgotten() {
        let mut running = running();
        let holds = Holds::new(u64::MAX, |_| {});
        let (there, mut client, _holding) = exchanging(&mut running, &holds).await;
        let _on = running.turn(Taken::Tick, 0);
        let mut ended = Vec::new();
        for _ in 0..3 {
            let (id, client, holding) = exchanging(&mut running, &holds).await;
            let batches = Batches { ended: true };
            let written =
                data_plane_stream::<Exchange, _>(client, batches, reader(), holding, None);
            drop(written);
            ended.push(id);
        }
        until("their streams ended", || {
            let closed = |id| running.clients[id].answers.is_closed();
            ended.iter().all(closed)
        })
        .await;
        let _on = running.turn(Taken::Tick, 0);
        assert_eq!(running.clients.len(), 4, "looked at a moment ago");
        running.forgot_at = Instant::now().checked_sub(FORGET_CLIENTS);
        let _on = running.turn(Taken::Tick, 0);
        assert_eq!(running.clients.keys().collect::<Vec<_>>(), [&there]);
        running.answer(there, answers(1));
        assert_eq!(client.answer().await, Some(answers(1)));
    }

    /// What `written` gives its writer next, as tonic takes it.
    async fn next<T>(written: &mut Written<T>) -> Option<Result<T, Status>> {
        std::future::poll_fn(|cx| {
            futures_core::Stream::poll_next(std::pin::Pin::new(&mut *written), cx)
        })
        .await
    }

    /// A stream's hold in an account of no limit of its own, as a test that holds nothing
    /// to any has it.
    fn unheld() -> Holding {
        Holds::new(u64::MAX, |_| {}).stream(DECIDE, None)
    }

    /// A stream's reading, its refusals counted with no pod's.
    fn reader() -> Reader {
        Arc::<Refusals>::default().reader(DECIDE, None)
    }

    /// A data plane whose next ask cannot be read, for the error held, then nothing more.
    struct Unread(Option<Status>);

    impl futures_core::Stream for Unread {
        type Item = Result<Asking, Status>;

        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Self::Item>> {
            self.0
                .take()
                .map_or(Poll::Pending, |error| Poll::Ready(Some(Err(error))))
        }
    }

    /// A data plane's stream whose next ask cannot be read is ended with why, where it ended
    /// with nothing said, which its caller read as ended well (#867): one too long as gRPC's
    /// implementations say it, any other error as it is, each counted by its why.
    #[tokio::test]
    async fn a_data_planes_stream_whose_ask_cannot_be_read_is_ended_with_why() {
        let too_long = "Error, decoded message length too large";
        let unread = [
            (
                Status::out_of_range(too_long),
                tonic::Code::ResourceExhausted,
            ),
            (Status::internal("does not decode"), tonic::Code::Internal),
        ];
        let refusals = Arc::<Refusals>::default();
        for (error, code) in unread {
            let mut running = running();
            let (id, told) = asking_client(&mut running).await;
            let (commands, _commands) = mpsc::channel(1);
            let client = StoreClient {
                id,
                commands,
                told,
                load: Arc::default(),
            };
            let said = error.message().to_owned();
            let reader = refusals.reader(DECIDE, None);
            let mut written =
                data_plane_stream::<Decide, _>(client, Unread(Some(error)), reader, unheld(), None);
            let ended = tokio::time::timeout(Duration::from_secs(1), next(&mut written))
                .await
                .expect("nothing said")
                .expect("ended with nothing said")
                .expect_err("told an answer");
            assert_eq!(ended.code(), code);
            assert_eq!(ended.message(), said);
            assert!(next(&mut written).await.is_none(), "not ended");
        }
        let counted = Refused {
            too_long: 1,
            undecodable: 1,
        };
        assert_eq!(refusals.refused(), counted);
    }

    /// Bytes in a message's first two fields. As what a data plane asks, whose first field is
    /// a message, a first field of one byte that is no field's start does not decode; as a
    /// piece, whose second field is no bytes, any second field does not.
    #[derive(Clone, PartialEq, prost::Message)]
    struct Unfit {
        #[prost(bytes = "vec", tag = "1")]
        first: Vec<u8>,
        #[prost(bytes = "vec", tag = "2")]
        second: Vec<u8>,
    }

    /// A pod of one, serving plain on a socket: its address, and the pod.
    async fn served() -> (String, StorePod) {
        served_held_to(crate::connections::held_bytes(None)).await
    }

    /// [`served`], its streams' bytes held to `limit` in all.
    async fn served_held_to(limit: u64) -> (String, StorePod) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let pod = StorePod::spawn(
            1,
            address.clone(),
            Config::defaults(),
            Dial::Plain,
            Vec::new(),
        )
        .unwrap()
        .held_to(limit);
        let server = StoreServer::new(pod.clone());
        tokio::spawn(async move {
            let incoming = tonic::transport::server::TcpIncoming::from(listener);
            tonic::transport::Server::builder()
                .serve_with_incoming(server, incoming)
                .await
                .unwrap();
        });
        (address, pod)
    }

    /// The status the pod at `address` ends a stream on `path` with, sent `message` as a
    /// caller of another build might send it, with `hello` if a pod's.
    async fn ended_with(
        address: &str,
        path: &'static str,
        hello: Option<Hello>,
        message: Unfit,
    ) -> Status {
        let channel = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut grpc = tonic::client::Grpc::new(channel);
        grpc.ready().await.unwrap();
        let (up, sending) = mpsc::channel(1);
        up.send(message).await.unwrap();
        let mut request = Request::new(Received(sending));
        if let Some(hello) = hello {
            let hello = tonic::metadata::MetadataValue::from_bytes(&hello.encode_to_vec());
            request.metadata_mut().insert_bin(HELLO, hello);
        }
        let ended = async {
            // Whatever the pod tells before it ends the stream is read past.
            let codec = Prost::<Unfit, ()>::default();
            let path = PathAndQuery::from_static(path);
            let mut down = match grpc.streaming(request, path, codec).await {
                Ok(response) => response.into_inner(),
                Err(status) => return status,
            };
            loop {
                match down.message().await {
                    Ok(Some(())) => {}
                    Ok(None) => panic!("ended as if all were well"),
                    Err(status) => return status,
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), ended)
            .await
            .expect("not ended")
    }

    /// A stream on `path` to the pod at `address`, on a connection of its own, sent the
    /// first `sent` bytes of a message of `declared` and then nothing: what feeds its body,
    /// kept to hold the stream open, and what the pod ends it with.
    async fn short_of_its_end(
        address: &str,
        path: &'static str,
        declared: u32,
        sent: usize,
    ) -> (
        mpsc::Sender<Result<hyper::body::Frame<bytes::Bytes>, Status>>,
        tokio::task::JoinHandle<Status>,
    ) {
        use http_body_util::BodyExt;
        let mut channel = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        // As it is on the wire: a flag, its length, and what there is of it.
        let mut message = vec![0];
        message.extend_from_slice(&declared.to_be_bytes());
        message.resize(sent, 7);
        let (feed, fed) = mpsc::channel(4);
        feed.send(Ok(hyper::body::Frame::data(message.into())))
            .await
            .unwrap();
        let body = http_body_util::StreamBody::new(Received(fed));
        let request = http::Request::post(format!("http://{address}{path}"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(tonic::body::Body::new(body))
            .unwrap();
        std::future::poll_fn(|cx| tower_service::Service::poll_ready(&mut channel, cx))
            .await
            .unwrap();
        let answered = tower_service::Service::call(&mut channel, request);
        let ended = tokio::spawn(async move {
            let response = match answered.await {
                Ok(response) => response,
                Err(error) => return Status::from_error(Box::new(error)),
            };
            if let Some(status) = Status::from_header_map(response.headers()) {
                return status;
            }
            match response.into_body().collect().await {
                Ok(read) => read
                    .trailers()
                    .and_then(Status::from_header_map)
                    .unwrap_or_else(|| Status::unknown("ended with no status")),
                Err(status) => status,
            }
        });
        (feed, ended)
    }

    /// Waits until `met`, at most five seconds: `what` it waited for, if it never was.
    async fn until(what: &str, met: impl Fn() -> bool) {
        let waited = tokio::time::timeout(Duration::from_secs(5), async {
            while !met() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        assert!(waited.await.is_ok(), "never: {what}");
    }

    /// On real sockets, what has come of a message a caller sends and does not finish is
    /// held in the pod's account, and once the account is past its most the stream that
    /// has held its own the longest is ended with `RESOURCE_EXHAUSTED` and why, counted
    /// apart from the messages refused; the stream whose bytes came last is kept (#858).
    /// Tonic keeps those bytes out of sight: 127 such streams had a pod of 512 MiB killed.
    #[tokio::test]
    async fn a_stream_holding_a_message_back_is_ended_once_it_is_the_longest_held() {
        let (address, pod) = served_held_to(1_000).await;
        let (_first_fed, first) = short_of_its_end(&address, EXCHANGE, 900, 600).await;
        until("the first held", || pod.holds().held() == 600).await;
        let (_second_fed, mut second) = short_of_its_end(&address, DECIDE, 900, 600).await;
        let ended = tokio::time::timeout(Duration::from_secs(5), first)
            .await
            .expect("not ended")
            .unwrap();
        assert_eq!(ended.code(), tonic::Code::ResourceExhausted, "{ended}");
        assert!(
            ended.message().contains("held its own the longest"),
            "{ended}"
        );
        assert_eq!(pod.holds().ended(), 1);
        assert_eq!(pod.holds().held(), 600, "the newcomer's");
        assert_eq!(pod.refused(), Refused::default(), "a message refused");
        // None held is ended but for room: the newcomer stays.
        let kept = tokio::time::timeout(Duration::from_millis(300), &mut second).await;
        assert!(kept.is_err(), "the newcomer was ended: {kept:?}");
    }

    /// So are the pieces of a message being joined: held for their sender with the piece
    /// under way, one hold since the message's first piece, and their stream ended once it
    /// is the longest held and the account past its most (#858).
    #[tokio::test]
    async fn pieces_being_joined_are_held_and_their_stream_ended_for_room() {
        let (address, pod) = served_held_to(1_000).await;
        let channel = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut grpc = tonic::client::Grpc::new(channel);
        grpc.ready().await.unwrap();
        let (up, sending) = mpsc::channel(4);
        for _ in 0..2 {
            let piece = Piece {
                part: vec![7; 400].into(),
                more: true,
            };
            up.send(piece).await.unwrap();
        }
        let mut request = Request::new(Received(sending));
        let said = hello(2, u32::from(Config::defaults().shards)).encode_to_vec();
        let said = tonic::metadata::MetadataValue::from_bytes(&said);
        request.metadata_mut().insert_bin(HELLO, said);
        let joining = tokio::spawn(async move {
            let codec = Prost::<Piece, Empty>::default();
            let path = PathAndQuery::from_static(link::PEER);
            let mut down = match grpc.streaming(request, path, codec).await {
                Ok(response) => response.into_inner(),
                Err(status) => return status,
            };
            loop {
                match down.message().await {
                    Ok(Some(Empty {})) => {}
                    Ok(None) => return Status::ok("ended as if all were well"),
                    Err(status) => return status,
                }
            }
        });
        until("two pieces joined", || pod.holds().held() == 800).await;
        let (_fed, _other) = short_of_its_end(&address, EXCHANGE, 900, 300).await;
        let ended = tokio::time::timeout(Duration::from_secs(5), joining)
            .await
            .expect("not ended")
            .unwrap();
        assert_eq!(ended.code(), tonic::Code::ResourceExhausted, "{ended}");
        assert!(
            ended.message().contains("held its own the longest"),
            "{ended}"
        );
        assert_eq!(pod.holds().ended(), 1);
        until("its pieces let go of", || pod.holds().held() == 300).await;
        drop(up);
    }

    /// One byte that starts no field: a message it is read as does not decode.
    const NO_FIELD: [u8; 1] = [0xff];

    /// On real sockets, a data plane's stream sent a message that does not decode is ended
    /// with `INTERNAL`, as gRPC says a request that does not parse, and one sent a message
    /// longer than a call takes with `RESOURCE_EXHAUSTED`: each read `grpc-status: 0`, as if
    /// all were well (#867). Either mode's stream, and each counted by its why, a stream
    /// that only ended with its caller's connection not at all.
    #[tokio::test]
    async fn a_data_planes_stream_sent_what_the_pod_cannot_take_is_ended_with_why() {
        let (address, pod) = served().await;
        let mut counted = Refused::default();
        for path in [DECIDE, EXCHANGE] {
            let undecodable = Unfit {
                first: NO_FIELD.to_vec(),
                second: Vec::new(),
            };
            let ended = ended_with(&address, path, None, undecodable).await;
            assert_eq!(ended.code(), tonic::Code::Internal, "{path}: {ended}");
            counted.undecodable += 1;
            assert_eq!(pod.refused(), counted, "{path}");
            let too_long = Unfit {
                first: vec![0; MAX_MESSAGE + 1],
                second: Vec::new(),
            };
            let ended = ended_with(&address, path, None, too_long).await;
            assert_eq!(
                ended.code(),
                tonic::Code::ResourceExhausted,
                "{path}: {ended}"
            );
            assert!(ended.message().contains("too large"), "{path}: {ended}");
            counted.too_long += 1;
            assert_eq!(pod.refused(), counted, "{path}");
        }
    }

    /// What the pod says of a message it refused names the address its caller's connection
    /// came from, and the call (#867).
    #[tokio::test]
    async fn a_message_refused_is_told_with_its_callers_address_and_call() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let node = Pod::new(1, address.to_string(), Config::defaults(), []);
        let (mut pod, running, received) = StorePod::new(
            node,
            address.to_string(),
            Dial::Plain,
            Vec::new(),
            Handle::current(),
        )
        .unwrap();
        let (telling, mut told) = mpsc::unbounded_channel();
        pod.refusals = Arc::new(Refusals::told(move |line| {
            let _gone = telling.send(line);
        }));
        tokio::spawn(running.run(received));
        tokio::spawn(async move {
            let incoming = tonic::transport::server::TcpIncoming::from(listener);
            tonic::transport::Server::builder()
                .serve_with_incoming(StoreServer::new(pod), incoming)
                .await
                .unwrap();
        });
        let undecodable = Unfit {
            first: NO_FIELD.to_vec(),
            second: Vec::new(),
        };
        let ended = ended_with(&address.to_string(), DECIDE, None, undecodable).await;
        let line = tokio::time::timeout(Duration::from_secs(5), told.recv())
            .await
            .expect("nothing told")
            .unwrap();
        // From a port of the test's host, whichever its connection was given.
        let from = line
            .strip_prefix("a message from 127.0.0.1:")
            .and_then(|rest| rest.split_once(' '));
        let Some((port, rest)) = from else {
            panic!("{line}");
        };
        assert!(port.parse::<u16>().is_ok(), "{line}");
        assert_eq!(rest, format!("on Decide refused: {}", ended.message()));
    }

    /// So are a pod's streams to another, sent a piece that does not decode or one longer
    /// than a call takes, and counted as they are (#867).
    #[tokio::test]
    async fn a_pods_stream_sent_a_piece_the_pod_cannot_take_is_ended_with_why() {
        let (address, pod) = served().await;
        let peer = || Some(hello(2, u32::from(Config::defaults().shards)));
        let mut counted = Refused::default();
        for path in [link::COORDINATE, link::PEER, link::COPY] {
            let undecodable = Unfit {
                first: Vec::new(),
                second: NO_FIELD.to_vec(),
            };
            let ended = ended_with(&address, path, peer(), undecodable).await;
            assert_eq!(ended.code(), tonic::Code::Internal, "{path}: {ended}");
            counted.undecodable += 1;
            assert_eq!(pod.refused(), counted, "{path}");
            let too_long = Unfit {
                first: vec![0; MAX_MESSAGE + 1],
                second: Vec::new(),
            };
            let ended = ended_with(&address, path, peer(), too_long).await;
            assert_eq!(
                ended.code(),
                tonic::Code::ResourceExhausted,
                "{path}: {ended}"
            );
            assert!(ended.message().contains("too large"), "{path}: {ended}");
            counted.too_long += 1;
            assert_eq!(pod.refused(), counted, "{path}");
        }
    }

    /// A client of `running`'s, and where it is told what it asked.
    async fn asking_client(running: &mut Running) -> (NodeId, Told) {
        let (given, giving) = oneshot::channel();
        running.client(None, given);
        giving.await.unwrap()
    }

    /// Client `client`'s request `id`, as a data plane asks it.
    fn request(client: NodeId, id: u64) -> Command {
        Command::Ask(
            client,
            PodMessage::Synchronous(ModeMessage::Request {
                client,
                id,
                key: 7,
                stamp: (0, 0),
                hops: 0,
                via: None,
                give_back: false,
                rule: None,
                receipt: 0,
            }),
        )
    }

    /// The ids of the answers `told` holds now, in order.
    fn answered(told: &mut Told) -> Vec<u64> {
        let mut ids = Vec::new();
        while let Ok(answer) = told.answers.try_recv() {
            if let PodMessage::Synchronous(ModeMessage::Reply { id, .. }) = answer {
                ids.push(id);
            }
        }
        ids
    }

    /// What the pod's task makes while commands wait behind the one it takes is held, and
    /// handed over, in order, once none wait: the answers of a run of commands go to a
    /// writer together, whichever thread it runs on.
    #[tokio::test]
    async fn answers_are_held_while_commands_wait_and_handed_over_once_none_do() {
        let mut running = running();
        let (id, mut told) = asking_client(&mut running).await;
        for asked in 1..=3 {
            assert_eq!(
                running.turn(Taken::Command(request(id, asked)), 1),
                Turned::On
            );
            assert_eq!(answered(&mut told), Vec::<u64>::new(), "after {asked}");
        }
        assert_eq!(running.turn(Taken::Command(request(id, 4)), 0), Turned::On);
        assert_eq!(answered(&mut told), vec![1, 2, 3, 4]);
    }

    /// However many commands wait, what the task made is handed over after every
    /// [`HAND_OVER_AFTER`] of them, so that a task kept busy still answers.
    #[tokio::test]
    async fn a_task_kept_busy_hands_over_after_so_many_commands() {
        let mut running = running();
        let (id, mut told) = asking_client(&mut running).await;
        let after = u64::try_from(HAND_OVER_AFTER).unwrap();
        for asked in 1..after {
            running.turn(Taken::Command(request(id, asked)), 100);
        }
        assert_eq!(answered(&mut told), Vec::<u64>::new());
        running.turn(Taken::Command(request(id, after)), 100);
        assert_eq!(answered(&mut told), (1..=after).collect::<Vec<_>>());
        running.turn(Taken::Command(request(id, after + 1)), 100);
        assert_eq!(
            answered(&mut told),
            Vec::<u64>::new(),
            "the count starts again"
        );
    }

    /// A tick hands over what waits, its own and what came before it.
    #[tokio::test]
    async fn a_tick_hands_over_what_is_held() {
        let mut running = running();
        let (id, mut told) = asking_client(&mut running).await;
        running.turn(Taken::Command(request(id, 1)), 5);
        running.turn(Taken::Command(request(id, 2)), 5);
        assert_eq!(answered(&mut told), Vec::<u64>::new());
        running.turn(Taken::Tick, 5);
        assert_eq!(answered(&mut told), vec![1, 2]);
    }

    /// A check is answered only once what was asked before it is handed over, so that a
    /// client checked has its earlier answers on their way.
    #[tokio::test]
    async fn a_check_hands_over_what_is_held_before_it_is_answered() {
        let mut running = running();
        let (id, mut told) = asking_client(&mut running).await;
        running.turn(Taken::Command(request(id, 1)), 5);
        let (checked, mut checking) = oneshot::channel();
        running.turn(Taken::Command(Command::Check(checked)), 5);
        assert_eq!(answered(&mut told), vec![1]);
        assert_eq!(checking.try_recv(), Ok(()));
    }

    /// A table committed while commands wait is told a client only once the answers made
    /// before it are handed over, so that the client finds them before the table.
    #[tokio::test]
    async fn a_table_is_told_after_the_answers_made_before_it() {
        let mut running = running();
        let (id, mut told) = asking_client(&mut running).await;
        running.turn(Taken::Command(request(id, 1)), 5);
        running.tell(&table(4));
        assert!(told.table.has_changed().unwrap(), "no table told");
        assert_eq!(answered(&mut told), vec![1]);
    }

    /// What its store lets go of in a turn, out of its count already, is sent to be freed off
    /// the store's thread, once (#618).
    #[tokio::test]
    async fn the_shards_its_store_lets_go_of_are_sent_to_be_freed() {
        let mut running = running();
        let (freeing, freed) = std::sync::mpsc::channel();
        running.freeing = freeing;
        let shards = running.node.store().config().shards;
        let key = 7;
        let shard = edgerush_cluster::table::shard_of(key, shards);
        running.node.store_mut().load(key, PodValue::default());
        let members = (1..=3).map(|id| (id, format!("pod-{id}:7000"))).collect();
        let mut table = edgerush_cluster::table::first(&members, shards, 2, 1);
        table.shards[usize::from(shard)] = edgerush_cluster::Shard {
            owner: Some(2),
            replicas: vec![3],
            term: 1,
        };
        let told = PodMessage::Store(Message::TableReply { table });
        running.turn(Taken::Command(Command::Receive(2, told)), 0);
        assert_eq!(running.node.store().key_bytes(), 0, "out of the count");
        let sent = freed.try_recv().map(|dropped| {
            dropped
                .iter()
                .map(|dropped| (dropped.shard(), dropped.key_count()))
                .collect::<Vec<_>>()
        });
        assert_eq!(sent, Ok(vec![(shard, 1)]));
        running.turn(Taken::Tick, 0);
        assert!(freed.try_recv().is_err(), "sent once");
    }

    /// A whole copy from the owner of a shard it is a replica of is built on its building
    /// thread, not in the store's turn: not held until the part built comes back as a command,
    /// then put in place and said held, in that command's turn (#701).
    #[tokio::test]
    async fn a_whole_copy_is_built_on_its_building_thread_and_held_once_back() {
        let mut running = running();
        let (commands, mut received) = mpsc::channel(16);
        running.commands = commands.downgrade();
        running.building = building(commands.downgrade()).unwrap();
        let shards = running.node.store().config().shards;
        let key = 7;
        let shard = edgerush_cluster::table::shard_of(key, shards);
        let members = (1..=3).map(|id| (id, format!("pod-{id}:7000"))).collect();
        let mut table = edgerush_cluster::table::first(&members, shards, 2, 1);
        table.shards[usize::from(shard)] = edgerush_cluster::Shard {
            owner: Some(2),
            replicas: vec![1, 3],
            term: 1,
        };
        let under = table.stamp();
        let told = PodMessage::Store(Message::TableReply { table });
        running.turn(Taken::Command(Command::Receive(2, told)), 5);
        let copy = PodMessage::Store(Message::Replicate {
            shard,
            term: 1,
            assignment: 1,
            after: None,
            version: 1,
            under,
            entries: vec![(key, edgerush_cluster::Kept::new(PodValue::default()))],
            dropped: Vec::new(),
            part: 0,
            more: false,
        });
        let said_held = |running: &Running| {
            running.held.get(&2).is_some_and(|held| {
                held.iter()
                    .any(|message| matches!(message, PodMessage::Store(Message::Replicated { .. })))
            })
        };
        running.turn(Taken::Command(Command::Receive(2, copy)), 5);
        assert!(!said_held(&running), "said held before built");
        assert_eq!(running.node.store().key_count(), 0, "taken in place");
        let built = tokio::time::timeout(Duration::from_secs(5), received.recv())
            .await
            .expect("nothing built")
            .expect("its commands gone");
        assert!(matches!(built, Command::Built(_)), "not a part built");
        running.turn(Taken::Command(built), 5);
        assert!(said_held(&running), "not said held once built");
        assert_eq!(running.node.store().key_count(), 1, "not put in place");
        drop(commands);
    }

    /// What is sent to its freeing thread is dropped there.
    #[test]
    fn what_is_sent_to_be_freed_is_dropped_on_the_freeing_thread() {
        struct Tells(std::sync::mpsc::Sender<Option<String>>);
        impl Drop for Tells {
            fn drop(&mut self) {
                let _gone = self
                    .0
                    .send(std::thread::current().name().map(str::to_owned));
            }
        }
        let (told, telling) = std::sync::mpsc::channel();
        let freeing = freeing().unwrap();
        freeing.send(Tells(told)).unwrap();
        assert_eq!(
            telling.recv_timeout(Duration::from_secs(5)),
            Ok(Some(FREEING.to_owned()))
        );
    }

    /// A stop drops what is held, as a pod gone would.
    #[tokio::test]
    async fn a_stop_ends_the_task() {
        let mut running = running();
        assert_eq!(
            running.turn(Taken::Command(Command::Stop), 0),
            Turned::Stopped
        );
    }

    /// Started apart, its store's task runs on a thread of its own, where what is asked of its
    /// store is done; stopped, it takes nothing more.
    #[tokio::test]
    async fn a_pod_started_apart_runs_its_store_on_a_thread_of_its_own() {
        let node = Pod::new(1, "pod-1:7000".to_owned(), Config::defaults(), []);
        let pod =
            StorePod::start_apart(node, "pod-1:7000".to_owned(), Dial::Plain, Vec::new()).unwrap();
        let on = pod
            .with(|_, _| std::thread::current().name().map(str::to_owned))
            .await;
        assert_eq!(on, Some(Some("store".to_owned())));
        pod.stop().await;
        let after = tokio::time::timeout(Duration::from_secs(5), pod.with(|_, _| ())).await;
        assert_eq!(after, Ok(None));
    }

    /// Outside a runtime there is nowhere for its streams to run, and it says so rather than
    /// start.
    #[test]
    fn a_pod_started_apart_needs_a_runtime_for_its_streams() {
        let node = Pod::new(1, "pod-1:7000".to_owned(), Config::defaults(), []);
        let started = StorePod::start_apart(node, "pod-1:7000".to_owned(), Dial::Plain, Vec::new());
        assert!(started.is_err());
    }

    /// A pod's watchdog leaves it be while its task takes turns, its ticks among them, and once
    /// the task has taken none for the time it was given, held within one as a task stuck is,
    /// calls the pod stuck, on the watchdog's own thread, naming the turn, and no sooner (#885).
    #[tokio::test]
    async fn a_pod_whose_task_stops_taking_turns_is_called_stuck_by_its_watchdog() {
        let after = Duration::from_secs(1);
        let node = Pod::new(1, "pod-1:7000".to_owned(), Config::defaults(), []);
        let pod =
            StorePod::start_apart(node, "pod-1:7000".to_owned(), Dial::Plain, Vec::new()).unwrap();
        let (said, mut stuck) = oneshot::channel();
        pod.watch(after, move |turn: Option<Turn>| {
            let on = std::thread::current().name().map(str::to_owned);
            let _gone = said.send((Instant::now(), on, turn.map(|turn| turn.to_string())));
        })
        .unwrap();
        let turning = tokio::time::timeout(3 * after, &mut stuck).await;
        assert!(turning.is_err(), "called stuck taking turns: {turning:?}");
        let held = Instant::now();
        let holding = pod.clone();
        tokio::spawn(async move {
            holding
                .with(|_, _| std::thread::sleep(Duration::from_secs(8)))
                .await
        });
        let (at, on, turn) = tokio::time::timeout(Duration::from_secs(6), stuck)
            .await
            .expect("never called stuck")
            .unwrap();
        let waited = at.duration_since(held);
        assert!(waited >= after, "called stuck after {waited:?}");
        assert_eq!(on.as_deref(), Some(watchdog::WATCHDOG));
        assert_eq!(turn.as_deref(), Some("running something on its store"));
    }

    /// A pod's watchdog never calls stuck a pod whose task has left its loop to stop: drained,
    /// as its streams then send what they hold, which takes no turns, or stopped (#885).
    #[tokio::test]
    async fn a_pod_drained_or_stopped_is_never_called_stuck() {
        let after = Duration::from_millis(300);
        // A peer that never answers, its connections left in its listener's backlog: the
        // drained pod's link to it waits to send until the drain's deadline.
        let peer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = Pod::new(1, "pod-1:7000".to_owned(), Config::defaults(), []);
        let (drained, mut running, received) = StorePod::new(
            node,
            "pod-1:7000".to_owned(),
            Dial::Plain,
            Vec::new(),
            Handle::current(),
        )
        .unwrap();
        running.learn(2, &peer.local_addr().unwrap().to_string(), false);
        let beat = Message::Heartbeat {
            term: 0,
            leader: None,
            committed: (0, 0),
            fresh: true,
            sent: 0,
            wall: 0,
            hears: Vec::new(),
            leased: false,
            lacking: Vec::new(),
        };
        running.send(2, PodMessage::Store(beat));
        assert!(running.links.contains_key(&2));
        tokio::spawn(running.run(received));
        let node = Pod::new(1, "pod-1:7000".to_owned(), Config::defaults(), []);
        let stopped =
            StorePod::start_apart(node, "pod-1:7000".to_owned(), Dial::Plain, Vec::new()).unwrap();
        let (said, mut stuck) = mpsc::unbounded_channel();
        for pod in [&drained, &stopped] {
            let said = said.clone();
            pod.watch(after, move |_| {
                let _gone = said.send(());
            })
            .unwrap();
        }
        // Never a member, it is drained as soon as told to drain, and then waits on its link.
        let by = Duration::from_secs(2);
        let told = Instant::now();
        assert_eq!(drained.drain(Some(told + by)).await, Drain::Drained);
        let waited = told.elapsed();
        assert!(waited >= by / 2, "its link was not waited on: {waited:?}");
        stopped.stop().await;
        stopped.ended().await;
        let called = tokio::time::timeout(5 * after, stuck.recv()).await;
        assert!(called.is_err(), "called stuck: {called:?}");
    }

    /// Started apart, it still asks its seeds who answers there: the ask, and the connection
    /// it is made on, run beside its streams, as its store's thread has no sockets. Its
    /// connection speaks HTTP/2: one dialled from the store's thread is begun, then dropped
    /// with nothing sent.
    #[tokio::test]
    async fn a_pod_started_apart_asks_its_seeds() {
        use tokio::io::AsyncReadExt;
        let within = Duration::from_secs(5);
        let seed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = seed.local_addr().unwrap().to_string();
        let node = Pod::new(1, "pod-1:7000".to_owned(), Config::defaults(), []);
        let _pod = StorePod::start_apart(node, "pod-1:7000".to_owned(), Dial::Plain, vec![address])
            .unwrap();
        let (mut asked, _) = tokio::time::timeout(within, seed.accept())
            .await
            .unwrap()
            .unwrap();
        let mut preface = [0; 24];
        let read = tokio::time::timeout(within, asked.read_exact(&mut preface)).await;
        assert!(matches!(read, Ok(Ok(_))), "{read:?}");
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    }

    /// A seed's name stands for every pod a Service lists, this one among them, its own
    /// address first as glibc sorts them on its subnet: a connection to the name reached the
    /// pod itself each time, and it was never taken in (#689). Each address the name has is
    /// asked, those after its own too.
    #[tokio::test]
    async fn a_seed_is_asked_at_every_address_its_name_has() {
        use tokio::io::AsyncReadExt;
        let within = Duration::from_secs(5);
        let own = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (own_address, other_address) = (own.local_addr().unwrap(), other.local_addr().unwrap());
        let node = Pod::new(1, own_address.to_string(), Config::defaults(), []);
        let (_pod, mut running, received) = StorePod::new(
            node,
            own_address.to_string(),
            Dial::Plain,
            vec![format!("{own_address},{other_address}")],
            Handle::current(),
        )
        .unwrap();
        // The test's seed is its name's addresses, in order, as the system resolves one.
        running.resolve = |seed| {
            Box::pin(async move {
                Ok(seed
                    .split(',')
                    .map(|address| address.parse().unwrap())
                    .collect())
            })
        };
        tokio::spawn(running.run(received));
        // Its own address answering, as the pod itself listens there, as an HTTP/2 server.
        tokio::spawn(async move {
            let mut taken = Vec::new();
            while let Ok((connection, _)) = own.accept().await {
                taken.push(connection);
            }
        });
        let (mut asked, _) = tokio::time::timeout(within, other.accept())
            .await
            .expect("the address after its own never asked")
            .unwrap();
        let mut preface = [0; 24];
        let read = tokio::time::timeout(within, asked.read_exact(&mut preface)).await;
        assert!(matches!(read, Ok(Ok(_))), "{read:?}");
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    }

    /// The time the task spends taking commands and ticks is published as it ticks.
    #[tokio::test]
    async fn the_tasks_busy_time_is_published_as_it_ticks() {
        let mut running = running();
        let load = Arc::clone(&running.load);
        let (id, _told) = asking_client(&mut running).await;
        running.turn(Taken::Command(request(id, 1)), 7);
        running.turn(Taken::Command(request(id, 2)), 3);
        assert_eq!(load.busy(), Duration::ZERO, "published before a tick");
        running.turn(Taken::Tick, 2);
        let busy = load.busy();
        assert!(busy > Duration::ZERO);
        running.turn(Taken::Tick, 0);
        assert!(load.busy() > busy, "it only adds");
    }

    /// A stream that finds room in the task's queue counts nothing; one that finds it full
    /// counts the time it waits for room, however briefly the queue was full before.
    #[tokio::test]
    async fn the_time_a_stream_waits_for_room_is_counted() {
        let load = Load::default();
        let (commands, mut received) = mpsc::channel(1);
        assert!(send_from_stream(&commands, Command::Stop, &load).await);
        assert_eq!(load.streams_waiting(), Duration::ZERO, "it found room");
        let held = Duration::from_millis(50);
        let taken = async {
            tokio::time::sleep(held).await;
            received.recv().await
        };
        let (sent, taken) = tokio::join!(send_from_stream(&commands, Command::Stop, &load), taken);
        assert!(sent);
        assert!(taken.is_some());
        assert!(
            load.streams_waiting() >= held,
            "{:?}",
            load.streams_waiting()
        );
        drop(received);
        assert!(
            !send_from_stream(&commands, Command::Stop, &load).await,
            "the pod stopped"
        );
    }

    /// What its task says of its readiness reaches those who follow it, woken only by a
    /// change; and the task gone, however it went, it is not ready.
    #[tokio::test]
    async fn its_readiness_is_as_its_task_last_said_and_none_once_the_task_is_gone() {
        let (said, mut followed) = watch::channel(false);
        let readiness = Readiness(said);
        readiness.say(false);
        assert!(!followed.has_changed().unwrap());
        readiness.say(true);
        assert!(followed.has_changed().unwrap());
        assert!(*followed.borrow_and_update());
        readiness.say(true);
        assert!(!followed.has_changed().unwrap());
        drop(readiness);
        assert!(!*followed.borrow());
    }

    /// A pod drained is not ready from the turn its store is, before what it sent has gone
    /// and its task with it.
    #[tokio::test]
    async fn a_pod_is_not_ready_from_the_turn_it_is_drained() {
        let mut running = running();
        let (said, followed) = watch::channel(false);
        running.readiness = Readiness(said);
        running.readiness.say(true);
        // Never a member, it is drained as soon as told to drain.
        let (stopped, _stopping) = oneshot::channel();
        let drain = Taken::Command(Command::Drain { by: None, stopped });
        assert_eq!(running.turn(drain, 0), Turned::Drained);
        assert!(!*followed.borrow());
    }

    /// A pod told to drain that cannot, its table having it own shards among others, goes on
    /// until the earliest deadline it was given, and then stops as a pod gone, telling all
    /// who wait how many shards it still owned (#883).
    #[tokio::test]
    async fn a_drain_past_its_deadline_is_cut_short_with_the_shards_it_still_owns() {
        let mut running = running();
        let shards = running.node.store().config().shards;
        let members = (1..=3).map(|id| (id, format!("pod-{id}:7000"))).collect();
        let table = edgerush_cluster::table::first(&members, shards, 2, 1);
        let owned = table.owned_by(1).count();
        assert!(owned > 0);
        let told = PodMessage::Store(Message::TableReply { table });
        running.turn(Taken::Command(Command::Receive(2, told)), 0);
        let drain = |by| {
            let (stopped, stopping) = oneshot::channel();
            (Taken::Command(Command::Drain { by, stopped }), stopping)
        };
        let (later, later_said) = drain(Some(Instant::now() + Duration::from_secs(3_600)));
        assert_eq!(running.turn(later, 0), Turned::On);
        assert_eq!(running.turn(Taken::Tick, 0), Turned::On);
        // Another, its deadline already past, is the earlier, and is kept.
        let (sooner, sooner_said) = drain(Some(Instant::now()));
        assert_eq!(running.turn(sooner, 0), Turned::Cut);
        // One with none keeps the deadline it has.
        let (unbounded, unbounded_said) = drain(None);
        assert_eq!(running.turn(unbounded, 0), Turned::Cut);
        running.stop_cut();
        for said in [later_said, sooner_said, unbounded_said] {
            assert_eq!(said.await, Ok(Drain::Cut { shards: owned }));
        }
    }

    /// The pods its committed table names are said at each tick, none before a table: what
    /// its listener sizes the store's own connections by (#858).
    #[tokio::test]
    async fn the_pods_in_its_committed_table_are_said_at_each_tick() {
        let mut running = running();
        running.turn(Taken::Tick, 0);
        assert_eq!(running.pods.load(Ordering::Relaxed), 0);
        let shards = running.node.store().config().shards;
        let members = (1..=3).map(|id| (id, format!("pod-{id}:7000"))).collect();
        let table = edgerush_cluster::table::first(&members, shards, 2, 1);
        let told = PodMessage::Store(Message::TableReply { table });
        running.turn(Taken::Command(Command::Receive(2, told)), 0);
        running.turn(Taken::Tick, 0);
        assert_eq!(running.pods.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn the_peers_its_store_finds_skewed_are_counted_and_none_once_back() {
        let mut running = running();
        // Its own heartbeat sent at 950 ms echoed at 1 s, and at 1.1 s.
        let beat = |sent, wall| Message::Heartbeat {
            term: 0,
            leader: None,
            committed: (0, 0),
            fresh: true,
            sent,
            wall,
            hears: vec![(1, ms(950))],
            leased: false,
            lacking: Vec::new(),
        };
        let _ = running
            .node
            .store_mut()
            .receive(2, beat(ms(10), ms(1_275)), ms(1_000));
        running.warn_skews();
        assert_eq!(running.skewed.load(Ordering::Relaxed), 1);
        let _ = running
            .node
            .store_mut()
            .receive(2, beat(ms(20), ms(1_025)), ms(1_100));
        running.warn_skews();
        assert_eq!(running.skewed.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_peer_skewed_is_told_of_as_it_goes_past_and_every_minute_while_it_stays() {
        let mut warnings = SkewWarnings::default();
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let skewed = BTreeMap::from([(2, 300_000_000), (3, -400_000_000)]);
        assert_eq!(
            warnings.due(&skewed, at(0)),
            vec![(2, 300_000_000), (3, -400_000_000)]
        );
        assert!(warnings.due(&skewed, at(59)).is_empty());
        // Pod 3 back within: forgotten, and told of at once going past again.
        let only = BTreeMap::from([(2, 300_000_000)]);
        assert!(warnings.due(&only, at(59)).is_empty());
        assert_eq!(warnings.due(&skewed, at(59)), vec![(3, -400_000_000)]);
        assert_eq!(warnings.due(&skewed, at(60)), vec![(2, 300_000_000)]);
    }

    #[test]
    fn lapsed_elections_are_told_of_at_once_then_at_most_every_minute_with_how_many() {
        let mut warnings = LapseWarnings::default();
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        assert_eq!(warnings.due(0, at(0)), None);
        assert_eq!(warnings.due(1, at(1)), Some(1));
        assert_eq!(warnings.due(5, at(30)), None);
        assert_eq!(warnings.due(9, at(60)), None);
        assert_eq!(warnings.due(9, at(61)), Some(8));
        // None since: nothing told, and the next told at once, however long after.
        assert_eq!(warnings.due(9, at(200)), None);
        assert_eq!(warnings.due(10, at(300)), Some(1));
    }

    #[tokio::test]
    async fn a_pod_heard_at_another_ids_address_takes_it_and_a_table_does_not() {
        let mut running = running();
        running.learn(2, "pod-2:7000", false);
        // A table still naming a pod gone takes nothing from one heard there since.
        running.learn(3, "pod-2:7000", true);
        running.learn(2, "pod-2:7000", false);
        assert_eq!(
            running.addresses.get(&3).map(String::as_str),
            Some("pod-2:7000")
        );
        assert!(!running.addresses.contains_key(&2));
        // Nor does a naming take another's.
        running.learn(4, "pod-2:7000", false);
        assert!(!running.addresses.contains_key(&4));
        assert!(running.node.store().peers().contains(&3));
    }

    #[test]
    fn a_client_asks_only_requests_naming_it_and_not_forwarded() {
        let request = |client, via| {
            PodMessage::Synchronous(ModeMessage::Request {
                client,
                id: 1,
                key: 7,
                stamp: (0, 0),
                hops: 0,
                via,
                give_back: false,
                rule: None,
                receipt: 0,
            })
        };
        let client = CLIENTS + 4;
        assert!(asks_as(&request(client, None), client));
        assert!(!asks_as(&request(client + 1, None), client));
        assert!(!asks_as(&request(client, Some(2)), client));
        let gather = |asker| {
            PodMessage::Synchronous(ModeMessage::Gather {
                client: asker,
                id: 1,
                keys: vec![7, 8],
            })
        };
        assert!(asks_as(&gather(client), client));
        assert!(!asks_as(&gather(2), client));
        assert!(!asks_as(&reply(1), client));
    }

    #[test]
    fn a_pod_of_the_same_shard_count_may_be_a_peer_and_no_other() {
        let own = hello(1, 16);
        assert!(may_be_peer(&own, &hello(2, 16)).is_ok());
        let other = may_be_peer(&own, &hello(2, 32)).unwrap_err();
        assert_eq!(other.code(), tonic::Code::FailedPrecondition);
        assert!(may_be_peer(&own, &hello(1, 16)).is_err());
        assert!(may_be_peer(&own, &hello(CONTROL_PLANE, 16)).is_err());
        assert!(may_be_peer(&own, &hello(CLIENTS, 16)).is_err());
    }
}
