//! Whose connection a new connection is, when every worker has connections of its own.
//!
//! The kernel deals connections out by a hash of their addresses, which is even over
//! thousands and not over four: a handful of long-lived HTTP/2 connections often end up on
//! one worker while the others have nothing to do. So the worker that accepts a connection
//! looks at what every worker holds and gives the connection to the one that holds fewest,
//! as HAProxy does. That is one look and at most one hand-over for a connection, and
//! nothing for a request.
//!
//! What is counted is connections — open, or on their way to the worker — as everybody who
//! balances at accept counts them. A connection that turns out busier than the others
//! stays where it is.
//!
//! The same count bounds what a worker holds ([14 §8](../../../docs/14-downstream-server.md)),
//! and so, where the pod has a memory limit, does a second count: the memory its
//! connections are charged, each kind at what it was measured to cost ([`Kind::cost`]).
//! A TCP connection is placed only on a worker where it fits under both. A worker without
//! room of its own accepts all the same while another has some, and gives it what comes:
//! the kernel deals connections out without looking at who has room, so a full worker's
//! part of them would otherwise wait on it while the others stood idle. Once none has
//! room, none accepts: what comes waits in the kernel's backlog, as past HAProxy's
//! `maxconn`, which is one count for all its threads, until a connection ends — lingering
//! to its close included, since a connection counts until it is let go of.
//!
//! And connections are counted by listener, so that one listener cannot take every
//! connection there is room for: once seven eighths of all the workers' connections, or of
//! their memory, are held, a listener that holds its fair share of it stops accepting while
//! the others carry on ([03 §9](../../../docs/03-data-plane.md), [`crate::share`]).
//! Balancing keeps the workers level, so a share of all of them is a share of each.
//!
//! A WebSocket carried for an HTTP/2 or HTTP/3 client counts as one of its worker's
//! connections too, for as long as it is open, at a TCP connection's cost: its backend is a
//! connection of its own beside the client's one, and a client connection may carry a
//! hundred of them. It is refused while its worker has no room, or its listener holds its
//! share ([`Loads::take`]).
//!
//! So do an HTTP/3 connection and a UDP session, each at its own cost. An HTTP/3
//! connection's worker owns it from its first packet, and a UDP session's worker its
//! client, so neither is ever placed elsewhere; without room an Initial, or a new client's
//! datagram, is dropped, and the client sends it again.
//!
//! A UDP session holds a local port of its own too, and the pod has only so many: so where
//! the range they come from can be read, the sessions of every worker together are bounded
//! under it ([`Loads::bound_udp`]), and shared between the `udp` listeners as connections
//! are between all of them ([24 §7](../../../docs/24-udp-proxying.md)). Refused here, a new
//! client costs next to nothing; refused by the kernel, a search of the whole range.
//!
//! What waits in the kernel's backlog is paid for from the same memory: a connection there
//! holds its receive buffer, 32 KiB at first in a data plane's pod, as a connection costs.
//! So each of a worker's TCP listening sockets is given a backlog that follows the room its
//! connections have left ([`Loads::backlog`]): its even part of the free room in whole
//! sixteenths, less a sixteenth as a margin, the one the kernel holds past a backlog
//! among it, given again with `listen()` as the room
//! crosses a sixteenth. Never under [`BACKLOG_LEAST`], whose room is kept from the
//! connections: Linux bounds the handshakes under way on a socket by its backlog too, and
//! answers those past it with SYN cookies, which cost a client sending no TCP timestamps
//! (Windows, by default) window scaling and SACK for its connection's life
//! ([03 §9](../../../docs/03-data-plane.md)).

use crate::pod_sockets::PodSockets;
use crate::share::over_share;
use edgerush_config::memory::{CONNECTION_COST, QUIC_CONNECTION_COST, UDP_SESSION_COST};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::sync::Notify;

/// The deepest backlog a TCP listener's socket is given, and the one it keeps where no
/// memory limit can be read: the data plane's own choice. The kernel lowers it to its
/// limit (`net.core.somaxconn`).
pub const BACKLOG: usize = 1024;

/// The shallowest backlog a worker's TCP listening socket is given, its room kept from the
/// worker's connections, so that a worker near its cap answers ordinary arrivals' SYNs
/// with no cookies (O20): 1–3 handshakes under way at once on a port at ~30 new
/// connections a second from 50–100 ms away, and 2.7% cookied at ten (#801's run26).
pub const BACKLOG_LEAST: usize = 16;

/// What a connection is, for what it is charged of its worker's memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A TCP connection, or what holds as much as one: a WebSocket carried for an HTTP/2 or
    /// HTTP/3 client.
    Tcp,
    /// An HTTP/3 connection.
    Quic,
    /// A UDP session.
    Udp,
}

impl Kind {
    const ALL: [Self; 3] = [Self::Tcp, Self::Quic, Self::Udp];

    /// What a connection of this kind is charged of its worker's memory, in bytes
    /// ([`edgerush_config::memory`]).
    #[must_use]
    pub fn cost(self) -> usize {
        let cost = match self {
            Self::Tcp => CONNECTION_COST,
            Self::Quic => QUIC_CONNECTION_COST,
            Self::Udp => UDP_SESSION_COST,
        };
        usize::try_from(cost).unwrap_or(usize::MAX)
    }

    /// What the dearest kind costs: what a worker's memory always keeps room for.
    fn dearest() -> usize {
        Self::ALL.map(Self::cost).into_iter().max().unwrap_or(0)
    }
}

/// [`Loads::backlog`] for a worker whose connections may be charged `memory` bytes, `charged`
/// of them now, with `listeners` TCP listeners, of which `reserved` bytes are kept for their
/// backlogs at the floor.
fn backlog(memory: usize, charged: usize, listeners: usize, reserved: usize) -> usize {
    let place = Kind::Tcp.cost().max(1);
    let listeners = listeners.max(1);
    // What the reserve holds a socket, the one the kernel holds past its backlog aside:
    // the floor, but in a room too small for it, and never under one.
    let least = (reserved / listeners / place)
        .saturating_sub(1)
        .clamp(1, BACKLOG_LEAST);
    let sixteenth = memory / 16;
    let free = memory.saturating_sub(charged);
    // The whole sixteenths free, less one as the margin for what is taken before the
    // backlog is given again; each socket's even part of it holds its backlog and the one
    // the kernel holds past it.
    let spare = free
        .checked_div(sixteenth)
        .unwrap_or(0)
        .saturating_sub(1)
        .saturating_mul(sixteenth);
    (spare / listeners / place)
        .saturating_sub(1)
        .clamp(least, BACKLOG)
}

/// The worker that a connection accepted by `own` goes to: the one with the fewest. `own`
/// keeps it if none has fewer; among others that tie, the next one after `own` gets it, so
/// that they are given to in turn and not the first of them every time. A worker without
/// room for it is given as `usize::MAX`, `own` among them: it goes to one with room, and
/// stays with `own` where none has any.
///
/// `own` must be a position in `loads`; one that is not keeps the connection.
fn least_loaded(loads: &[usize], own: usize) -> usize {
    let Some(least) = loads.iter().copied().min() else {
        return own;
    };
    if loads.get(own).is_none_or(|load| *load == least) {
        return own;
    }
    let after_own = (own + 1..loads.len()).chain(0..own);
    after_own
        .into_iter()
        .find(|worker| loads.get(*worker) == Some(&least))
        .unwrap_or(own)
}

/// How many connections every worker holds, and how many it may; what memory they are
/// charged, and how much they may be; and both by listener. Written to when a connection
/// comes or goes, never for a request, so the workers' numbers can share a line of cache.
/// Without a memory limit nothing is charged: the memory counts are not kept.
#[derive(Debug)]
pub struct Loads {
    held: Vec<AtomicUsize>,
    /// How many connections a worker may hold before it stops accepting.
    cap: usize,
    /// For every worker, the memory its connections are charged; none without a limit.
    charged: Vec<AtomicUsize>,
    /// How much memory a worker's connections may be charged, in bytes; none without a
    /// limit.
    memory: Option<usize>,
    /// What wakes all accepting, every worker's on every listener, when a worker that had
    /// no room has some: any worker may accept for it, and the one woken may have nothing
    /// to accept while another has a backlog.
    room: Notify,
    /// Connections held by every worker together.
    total: AtomicUsize,
    /// Memory charged to every worker together.
    total_charged: AtomicUsize,
    /// Connections held, by listener's slot, whichever worker holds them.
    by_listener: Vec<AtomicUsize>,
    /// Memory charged, by listener's slot; none without a limit.
    charged_by_listener: Vec<AtomicUsize>,
    /// How many listeners there are, among the slots: one alone may take all the room.
    listening: AtomicUsize,
    /// How many listeners hold at least one connection.
    holding: AtomicUsize,
    /// For every worker and listener, at `worker * listeners + listener`, what wakes the
    /// worker's accepting on the listener when the listener has room again.
    listener_room: Vec<Notify>,
    /// By listener's slot, whether it is a TCP listener: one whose sockets have a backlog.
    tcp: Vec<AtomicBool>,
    /// How many TCP listeners there are; every worker has a socket for each.
    tcp_listening: AtomicUsize,
    /// For every worker, the backlog it last gave its TCP listeners' sockets.
    backlogs: Vec<AtomicUsize>,
    /// For every worker, what tells it its backlog may have changed since.
    backlog_changed: Vec<Notify>,
    /// The pod's socket memory, where it is counted: under a memory limit, from the
    /// cgroup's `memory.stat` (03 §9).
    sockets: OnceLock<PodSockets>,
    /// The UDP sessions, for the local ports they hold.
    udp: UdpSessions,
}

/// The UDP sessions every worker holds, counted for the local ports they take (24 §7).
#[derive(Debug)]
struct UdpSessions {
    /// How many there may be; no bound until one is given ([`Loads::bound_udp`]).
    most: OnceLock<usize>,
    held: AtomicUsize,
    /// By listener's slot, how many it holds.
    by_listener: Vec<AtomicUsize>,
    /// How many listeners hold any.
    holding: AtomicUsize,
    /// By listener's slot, whether it is a `udp` listener, and how many are.
    listeners: Vec<AtomicBool>,
    listening: AtomicUsize,
}

impl UdpSessions {
    fn new(listeners: usize) -> Self {
        Self {
            most: OnceLock::new(),
            held: AtomicUsize::new(0),
            by_listener: (0..listeners).map(|_| AtomicUsize::new(0)).collect(),
            holding: AtomicUsize::new(0),
            listeners: (0..listeners).map(|_| AtomicBool::new(false)).collect(),
            listening: AtomicUsize::new(0),
        }
    }

    /// Whether `listener` may hold another: none past the bound, nor past its fair share
    /// once seven eighths of it are held.
    fn has_room(&self, listener: usize) -> bool {
        let Some(most) = self.most.get().copied() else {
            return true;
        };
        let held = self.held.load(Ordering::Relaxed);
        let holds = self
            .by_listener
            .get(listener)
            .map_or(0, |holds| holds.load(Ordering::Relaxed));
        let holding = self.holding.load(Ordering::Relaxed);
        let alone = self.listening.load(Ordering::Relaxed) < 2;
        held < most && !over_share(most, held, holds, holding, alone)
    }

    fn taken(&self, listener: usize) {
        self.held.fetch_add(1, Ordering::Relaxed);
        if let Some(own) = self.by_listener.get(listener)
            && own.fetch_add(1, Ordering::Relaxed) == 0
        {
            self.holding.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn given_back(&self, listener: usize) {
        self.held.fetch_sub(1, Ordering::Relaxed);
        if let Some(own) = self.by_listener.get(listener)
            && own.fetch_sub(1, Ordering::Relaxed) == 1
        {
            self.holding.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl Loads {
    /// The counts of `workers` workers that may each hold `cap` connections, charged at
    /// most `memory` bytes (none: no limit), on `listeners` slots of listeners, each taken
    /// until [`Loads::listening`] says otherwise, none held.
    #[must_use]
    pub fn new(workers: usize, cap: usize, memory: Option<usize>, listeners: usize) -> Arc<Self> {
        let counted = |count: usize| (0..count).map(|_| AtomicUsize::new(0)).collect();
        let charged = |count: usize| {
            if memory.is_some() {
                counted(count)
            } else {
                Vec::new()
            }
        };
        Arc::new(Self {
            held: counted(workers),
            cap,
            charged: charged(workers),
            memory,
            room: Notify::new(),
            total: AtomicUsize::new(0),
            total_charged: AtomicUsize::new(0),
            by_listener: counted(listeners),
            charged_by_listener: charged(listeners),
            listening: AtomicUsize::new(listeners),
            holding: AtomicUsize::new(0),
            listener_room: (0..workers * listeners).map(|_| Notify::new()).collect(),
            tcp: (0..listeners).map(|_| AtomicBool::new(false)).collect(),
            tcp_listening: AtomicUsize::new(0),
            backlogs: counted(workers),
            backlog_changed: (0..workers).map(|_| Notify::new()).collect(),
            sockets: OnceLock::new(),
            udp: UdpSessions::new(listeners),
        })
    }

    /// Has the workers hold at most `sessions` UDP sessions together, for the local ports
    /// there are (24 §7). Only once: says whether it is the bound from now on.
    pub fn bound_udp(&self, sessions: usize) -> bool {
        self.udp.most.set(sessions).is_ok()
    }

    /// The listener whose slot is `slot` is a `udp` listener from now on, and has a share
    /// of the UDP sessions.
    pub fn udp_listener_added(&self, slot: usize) {
        if let Some(udp) = self.udp.listeners.get(slot)
            && !udp.swap(true, Ordering::Relaxed)
        {
            self.udp.listening.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Has the workers count the pod's socket memory as the cgroup's `memory.stat`, `stat`,
    /// says it, past what they charge for their sockets (03 §9). Only under a memory limit,
    /// and only once: says whether it is counted from now on.
    pub fn count_sockets(&self, stat: PathBuf) -> bool {
        self.memory.is_some()
            && self
                .sockets
                .set(PodSockets::new(stat, self.held.len()))
                .is_ok()
    }

    /// The pod's socket memory, where it is counted.
    pub fn sockets(&self) -> Option<&PodSockets> {
        self.sockets.get()
    }

    /// How many of the slots are listeners' from now on.
    pub fn listening(&self, listeners: usize) {
        self.listening.store(listeners, Ordering::Relaxed);
    }

    /// Another slot is a listener's from now on.
    pub fn listener_added(&self) {
        self.listening.fetch_add(1, Ordering::Relaxed);
    }

    /// The listener whose slot is `slot` is a TCP listener from now on: every worker's
    /// connections keep room for its socket's backlog at the floor ([`BACKLOG_LEAST`]), and
    /// every worker's backlog is worked out again.
    pub fn tcp_listener_added(&self, slot: usize) {
        if let Some(tcp) = self.tcp.get(slot)
            && !tcp.swap(true, Ordering::Relaxed)
        {
            self.tcp_listening.fetch_add(1, Ordering::Relaxed);
            self.listeners_changed();
        }
    }

    /// The listener whose slot is `slot` takes no more connections from now on: it has no
    /// share to keep, and no backlog to keep room for.
    pub fn listener_removed(&self, slot: usize) {
        let _was = self
            .listening
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1));
        if let Some(udp) = self.udp.listeners.get(slot)
            && udp.swap(false, Ordering::Relaxed)
        {
            self.udp.listening.fetch_sub(1, Ordering::Relaxed);
        }
        if let Some(tcp) = self.tcp.get(slot)
            && tcp.swap(false, Ordering::Relaxed)
        {
            let _was = self
                .tcp_listening
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1));
            self.listeners_changed();
        } else {
            // One left alone may take all the room: whoever waits for its share looks again.
            for listener_room in &self.listener_room {
                listener_room.notify_one();
            }
        }
    }

    /// The TCP listeners changed: so did every worker's backlog, and the room its
    /// connections have beside the backlogs, so whoever waits for either looks again.
    fn listeners_changed(&self) {
        for changed in &self.backlog_changed {
            changed.notify_one();
        }
        self.room.notify_waiters();
        for listener_room in &self.listener_room {
            listener_room.notify_one();
        }
    }

    /// Whether any worker holds a connection of the listener `listener`, over TCP or QUIC.
    #[must_use]
    pub fn holds_on(&self, listener: usize) -> bool {
        self.by_listener
            .get(listener)
            .is_some_and(|held| held.load(Ordering::Relaxed) > 0)
    }

    /// The connections all the workers together may hold.
    fn limit(&self) -> usize {
        self.cap.saturating_mul(self.held.len())
    }

    /// Whether the process runs under a memory limit read from its cgroup, which what its
    /// sockets hold unacknowledged is charged under (03 §9).
    pub fn has_memory_limit(&self) -> bool {
        self.memory.is_some()
    }

    /// The memory all the workers' connections together may be charged, if it is limited.
    fn memory_limit(&self) -> Option<usize> {
        self.connections_memory()
            .map(|memory| memory.saturating_mul(self.held.len()))
    }

    /// The memory a worker's connections may be charged, if it is limited: its memory less
    /// what its TCP listeners' backlogs keep ([`Loads::reserved`]).
    fn connections_memory(&self) -> Option<usize> {
        self.memory
            .map(|memory| memory.saturating_sub(self.reserved(memory)))
    }

    /// What of a worker's `memory` its TCP listeners' backlogs keep at their floor:
    /// [`BACKLOG_LEAST`] and the one the kernel holds past it, at a TCP connection's cost,
    /// for each listener; but never so much that the worker has no room for one connection
    /// of the dearest kind, which it always has.
    fn reserved(&self, memory: usize) -> usize {
        let listeners = self.tcp_listening.load(Ordering::Relaxed);
        (BACKLOG_LEAST + 1)
            .saturating_mul(Kind::Tcp.cost())
            .saturating_mul(listeners)
            .min(memory.saturating_sub(Kind::dearest()))
    }

    /// The backlog for each of `worker`'s TCP listening sockets: its even part of what the
    /// worker's connections' room has free, in whole sixteenths of the room, less a
    /// sixteenth as a margin, a TCP connection's cost a place, the one the kernel holds past
    /// the backlog among them; at most [`BACKLOG`], and at least [`BACKLOG_LEAST`], whose
    /// room is kept from the connections, but in a room too small for it. [`BACKLOG`]
    /// where no memory limit can be read, and for a worker that is not there.
    #[must_use]
    pub fn backlog(&self, worker: usize) -> usize {
        let (Some(memory), Some(charged)) = (self.memory, self.charged.get(worker)) else {
            return BACKLOG;
        };
        let listeners = self.tcp_listening.load(Ordering::Relaxed);
        backlog(
            memory,
            charged.load(Ordering::Relaxed),
            listeners,
            self.reserved(memory),
        )
    }

    /// `worker` has given its TCP listening sockets `backlog`.
    pub fn backlog_given(&self, worker: usize, backlog: usize) {
        if let Some(given) = self.backlogs.get(worker) {
            given.store(backlog, Ordering::Relaxed);
        }
    }

    /// Waits until `worker`'s backlog may differ from the one it last gave
    /// ([`Loads::backlog_given`]), or it is asked to give it again
    /// ([`Loads::give_backlog`]). Never, for a worker that is not there.
    pub async fn backlog_changed(&self, worker: usize) {
        match self.backlog_changed.get(worker) {
            Some(changed) => changed.notified().await,
            None => std::future::pending().await,
        }
    }

    /// Asks `worker` to give its sockets their backlog: one it has just taken among them.
    pub fn give_backlog(&self, worker: usize) {
        if let Some(changed) = self.backlog_changed.get(worker) {
            changed.notify_one();
        }
    }

    /// Tells `worker` its backlog has changed, if it has since it was last given.
    fn follow(&self, worker: usize) {
        if let Some(given) = self.backlogs.get(worker)
            && self.backlog(worker) != given.load(Ordering::Relaxed)
        {
            self.give_backlog(worker);
        }
    }

    /// Whether `listener` may take another connection: always, but where seven eighths of
    /// every worker's connections, or of their memory, are held and the listener holds its
    /// fair share of it. One that is not there has none.
    ///
    /// Workers that look at the same moment may each take one: a share is passed by at
    /// most that many.
    #[must_use]
    pub fn listener_has_room(&self, listener: usize) -> bool {
        let Some(own) = self.by_listener.get(listener) else {
            return true;
        };
        let holding = self.holding.load(Ordering::Relaxed);
        let alone = self.listening.load(Ordering::Relaxed) < 2;
        let over = |limit, held: &AtomicUsize, holds: &AtomicUsize| {
            over_share(
                limit,
                held.load(Ordering::Relaxed),
                holds.load(Ordering::Relaxed),
                holding,
                alone,
            )
        };
        if over(self.limit(), &self.total, own) {
            return false;
        }
        match (self.memory_limit(), self.charged_by_listener.get(listener)) {
            (Some(limit), Some(charged)) => !over(limit, &self.total_charged, charged),
            _ => true,
        }
    }

    /// Whether `worker` has room for another TCP connection. One that is not there has room.
    #[must_use]
    pub fn has_room(&self, worker: usize) -> bool {
        self.fits(worker, Kind::Tcp)
    }

    /// Whether any worker has room for another TCP connection.
    ///
    /// While workers accept only as this holds, and give what they accept to one with room
    /// ([`Loads::place`]), each stays within its cap — except that those that look at the
    /// same moment may each place one on the same worker, and every worker's accepting on
    /// every listener, woken together, may each accept one: a cap is passed by at most that
    /// many.
    #[must_use]
    pub fn any_has_room(&self) -> bool {
        (0..self.held.len()).any(|worker| self.has_room(worker))
    }

    /// Whether `worker` has room for a connection of `kind`: among its connections, and in
    /// its memory. One that is not there has.
    fn fits(&self, worker: usize, kind: Kind) -> bool {
        self.held
            .get(worker)
            .is_none_or(|held| held.load(Ordering::Relaxed) < self.cap)
            && self.has_memory_for(worker, kind)
    }

    /// Whether `worker`'s memory has room for a connection of `kind`, beside what its
    /// listeners' backlogs keep: always without a limit. One that is not there has.
    fn has_memory_for(&self, worker: usize, kind: Kind) -> bool {
        match (self.connections_memory(), self.charged.get(worker)) {
            (Some(memory), Some(charged)) => {
                charged.load(Ordering::Relaxed).saturating_add(kind.cost()) <= memory
            }
            _ => true,
        }
    }

    /// Waits, for `worker`'s accepting, until any worker has room for a TCP connection, and
    /// `listener` has room for another connection.
    pub async fn room(&self, worker: usize, listener: usize) {
        self.room_where(worker, listener, || self.any_has_room())
            .await;
    }

    /// Waits until `worker` itself has room for a TCP connection, and `listener` has room
    /// for another: for one that keeps every connection it accepts.
    pub async fn own_room(&self, worker: usize, listener: usize) {
        self.room_where(worker, listener, || self.has_room(worker))
            .await;
    }

    /// Waits, for `worker`'s accepting, until `has_room` says there is room for a TCP
    /// connection, and `listener` has room for another.
    async fn room_where(&self, worker: usize, listener: usize, has_room: impl Fn() -> bool) {
        let at = worker * self.by_listener.len() + listener;
        let Some(listener_room) = self.listener_room.get(at) else {
            return;
        };
        loop {
            // Asked for before looking, so that a connection that ends between the look and
            // the wait still wakes it.
            let woken = self.room.notified();
            let listener_woken = listener_room.notified();
            if !has_room() {
                woken.await;
            } else if !self.listener_has_room(listener) {
                listener_woken.await;
            } else {
                return;
            }
        }
    }

    /// Finds the worker for a TCP connection that `own` has accepted on `listener`, and
    /// counts it as that worker's from now on — while it is still on its way, too, so that
    /// the next connection does not follow it to the same place: of the workers with room
    /// for it, the one holding fewest connections. `own` keeps it where none has room any
    /// more, others having taken it since `own` looked.
    ///
    /// Two workers that look at the same moment may pick the same third. They are then one
    /// connection off, which the accepts after them put right.
    #[must_use]
    pub fn place(self: &Arc<Self>, own: usize, listener: usize) -> Held {
        let loads: Vec<usize> = self
            .held
            .iter()
            .enumerate()
            .map(|(worker, held)| {
                if self.has_room(worker) {
                    held.load(Ordering::Relaxed)
                } else {
                    usize::MAX
                }
            })
            .collect();
        self.hold(least_loaded(&loads, own), listener)
    }

    /// Counts a connection of `kind` on `listener` as `worker`'s, if the worker has room for
    /// it and the listener is not at its share: for what is not accepted from a TCP
    /// listener — a WebSocket carried for an HTTP/2 or HTTP/3 client, an HTTP/3 connection,
    /// a UDP session, which needs room among those too. None when there is no room, as there
    /// would be no accepting.
    #[must_use]
    pub fn take(self: &Arc<Self>, worker: usize, listener: usize, kind: Kind) -> Option<Held> {
        (self.fits(worker, kind)
            && self.listener_has_room(listener)
            && (kind != Kind::Udp || self.udp.has_room(listener)))
        .then(|| self.hold_kind(worker, listener, kind))
    }

    /// Counts a TCP connection on `listener` as `worker`'s, without looking at the others.
    #[must_use]
    pub fn hold(self: &Arc<Self>, worker: usize, listener: usize) -> Held {
        self.hold_kind(worker, listener, Kind::Tcp)
    }

    /// Counts a connection of `kind` on `listener` as `worker`'s.
    fn hold_kind(self: &Arc<Self>, worker: usize, listener: usize, kind: Kind) -> Held {
        let cost = self.charged_for(kind);
        if kind == Kind::Udp {
            self.udp.taken(listener);
        }
        if let Some(held) = self.held.get(worker) {
            held.fetch_add(1, Ordering::Relaxed);
        }
        self.total.fetch_add(1, Ordering::Relaxed);
        if let Some(own) = self.by_listener.get(listener)
            && own.fetch_add(1, Ordering::Relaxed) == 0
        {
            self.holding.fetch_add(1, Ordering::Relaxed);
        }
        if cost > 0 {
            if let Some(charged) = self.charged.get(worker) {
                charged.fetch_add(cost, Ordering::Relaxed);
            }
            self.total_charged.fetch_add(cost, Ordering::Relaxed);
            if let Some(charged) = self.charged_by_listener.get(listener) {
                charged.fetch_add(cost, Ordering::Relaxed);
            }
            self.follow(worker);
        }
        Held {
            loads: Arc::clone(self),
            worker,
            listener,
            kind,
        }
    }

    /// What a connection of `kind` is charged of its worker's memory: nothing without a
    /// limit.
    fn charged_for(&self, kind: Kind) -> usize {
        if self.memory.is_some() {
            kind.cost()
        } else {
            0
        }
    }

    /// How many connections every worker holds at this moment.
    #[must_use]
    pub fn now(&self) -> Vec<usize> {
        self.held
            .iter()
            .map(|held| held.load(Ordering::Relaxed))
            .collect()
    }

    /// What memory every worker's connections are charged at this moment, in bytes: none
    /// without a limit.
    #[must_use]
    pub fn charged(&self) -> Vec<usize> {
        self.charged
            .iter()
            .map(|charged| charged.load(Ordering::Relaxed))
            .collect()
    }
}

/// A connection that counts as a worker's, until this is dropped: it goes where the
/// connection goes, and is let go of wherever the connection ends — or is lost.
#[derive(Debug)]
pub struct Held {
    loads: Arc<Loads>,
    worker: usize,
    listener: usize,
    /// What it is, for what it is charged and counted as.
    kind: Kind,
}

impl Held {
    /// The worker it counts as.
    #[must_use]
    pub fn worker(&self) -> usize {
        self.worker
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let loads = &self.loads;
        let cost = loads.charged_for(self.kind);
        if self.kind == Kind::Udp {
            loads.udp.given_back(self.listener);
        }
        if let Some(own) = loads.by_listener.get(self.listener)
            && own.fetch_sub(1, Ordering::Relaxed) == 1
        {
            loads.holding.fetch_sub(1, Ordering::Relaxed);
        }
        let total = loads.total.fetch_sub(1, Ordering::Relaxed);
        let mut charged_before = None;
        let mut total_charged = 0;
        if cost > 0 {
            if let Some(charged) = loads.charged_by_listener.get(self.listener) {
                charged.fetch_sub(cost, Ordering::Relaxed);
            }
            total_charged = loads.total_charged.fetch_sub(cost, Ordering::Relaxed);
            charged_before = loads
                .charged
                .get(self.worker)
                .map(|charged| charged.fetch_sub(cost, Ordering::Relaxed));
            loads.follow(self.worker);
        }
        // Only past seven eighths of either can a listener be waiting for its share, so
        // only then is there anyone to wake; and any connection that ends may be what gives
        // it room.
        let short = |held: usize, limit: usize| held >= limit - limit / 8;
        if short(total, loads.limit())
            || loads
                .memory_limit()
                .is_some_and(|limit| short(total_charged, limit))
        {
            for listener_room in &loads.listener_room {
                listener_room.notify_one();
            }
        }
        let Some(held) = loads.held.get(self.worker) else {
            return;
        };
        let before = held.fetch_sub(1, Ordering::Relaxed);
        // Accepting waits only while no worker has room for another TCP connection, this
        // one among them, so only then is there anyone to wake.
        let had_no_room = before >= loads.cap
            || loads
                .connections_memory()
                .zip(charged_before)
                .is_some_and(|(memory, before)| before.saturating_add(Kind::Tcp.cost()) > memory);
        if had_no_room {
            loads.room.notify_waiters();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn the_worker_that_accepts_keeps_what_nobody_has_more_room_for() {
        assert_eq!(least_loaded(&[0, 0, 0, 0], 2), 2);
        assert_eq!(least_loaded(&[3, 3, 3], 0), 0);
        assert_eq!(least_loaded(&[5, 2, 7, 2], 3), 3);
        assert_eq!(least_loaded(&[9], 0), 0);
    }

    #[test]
    fn a_worker_that_has_more_than_another_gives_the_connection_away() {
        assert_eq!(least_loaded(&[4, 1, 3, 2], 0), 1);
        assert_eq!(least_loaded(&[0, 1, 1, 1], 3), 0);
    }

    #[test]
    fn workers_that_tie_are_given_to_in_turn() {
        // The accepting worker is the busy one; the rest hold nothing.
        assert_eq!(least_loaded(&[1, 0, 0, 0], 0), 1);
        assert_eq!(least_loaded(&[0, 1, 0, 0], 1), 2);
        assert_eq!(least_loaded(&[0, 0, 0, 1], 3), 0);
        assert_eq!(least_loaded(&[0, 0, 1, 0], 2), 3);
    }

    #[test]
    fn a_worker_that_is_not_there_keeps_what_it_accepts() {
        assert_eq!(least_loaded(&[], 0), 0);
        assert_eq!(least_loaded(&[1, 0], 7), 7);
    }

    /// UDP sessions are bounded over every worker together, whatever room there is for
    /// connections, and nothing else is.
    #[test]
    fn udp_sessions_are_bounded_over_every_worker() {
        let loads = Loads::new(2, usize::MAX, None, 1);
        loads.udp_listener_added(0);
        assert!(loads.bound_udp(3));
        assert!(!loads.bound_udp(4), "bounded once");
        let mut held: Vec<Held> = (0..3)
            .map(|at| loads.take(at % 2, 0, Kind::Udp).unwrap())
            .collect();
        assert!(loads.take(0, 0, Kind::Udp).is_none());
        assert!(loads.take(1, 0, Kind::Udp).is_none());
        assert!(loads.take(0, 0, Kind::Tcp).is_some());
        assert!(loads.take(0, 0, Kind::Quic).is_some());
        held.pop();
        assert!(loads.take(0, 0, Kind::Udp).is_some());
    }

    /// Once seven eighths of the UDP sessions are held, a `udp` listener holding its fair
    /// share has no room while another has, until it is the only one left.
    #[test]
    fn udp_sessions_are_shared_between_udp_listeners() {
        let loads = Loads::new(1, usize::MAX, None, 3);
        loads.udp_listener_added(0);
        loads.udp_listener_added(1);
        loads.udp_listener_added(1);
        loads.tcp_listener_added(2);
        assert!(loads.bound_udp(16));
        let _flooded: Vec<Held> = (0..14)
            .map(|_| loads.take(0, 0, Kind::Udp).unwrap())
            .collect();
        assert!(loads.take(0, 0, Kind::Udp).is_none(), "past its share");
        assert!(loads.take(0, 1, Kind::Udp).is_some());
        loads.listener_removed(1);
        assert!(loads.take(0, 0, Kind::Udp).is_some(), "the only one left");
    }

    #[test]
    fn four_connections_that_one_worker_accepts_go_to_four_workers() {
        let loads = Loads::new(4, usize::MAX, None, 1);
        let held: Vec<Held> = (0..4).map(|_| loads.place(2, 0)).collect();
        assert_eq!(loads.now(), [1, 1, 1, 1]);
        let mut workers: Vec<usize> = held.iter().map(Held::worker).collect();
        assert_eq!(workers.first(), Some(&2), "the first one stays");
        workers.sort_unstable();
        assert_eq!(workers, [0, 1, 2, 3]);
    }

    #[test]
    fn a_connection_counts_until_it_is_let_go_of() {
        let loads = Loads::new(2, usize::MAX, None, 1);
        let first = loads.hold(1, 0);
        let second = loads.hold(1, 0);
        assert_eq!(loads.now(), [0, 2]);
        drop(first);
        assert_eq!(loads.now(), [0, 1]);
        // On its way to another thread or served to its end: it is the same thing.
        std::thread::spawn(move || drop(second)).join().unwrap();
        assert_eq!(loads.now(), [0, 0]);
    }

    proptest! {
        #[test]
        fn the_one_that_is_chosen_has_the_least_and_own_wins_a_tie(
            loads in prop::collection::vec(0_usize..6, 1..9),
            own in 0_usize..8,
        ) {
            let own = own % loads.len();
            let chosen = least_loaded(&loads, own);
            let least = *loads.iter().min().unwrap();
            prop_assert_eq!(loads[chosen], least);
            if loads[own] == least {
                prop_assert_eq!(chosen, own);
            }
        }

        /// However the kernel deals connections out among the workers, as long as none
        /// ends: no worker ever holds two more than another.
        #[test]
        fn connections_that_stay_are_spread_to_within_one(
            workers in 1_usize..9,
            accepted_by in prop::collection::vec(0_usize..8, 0..200),
        ) {
            let loads = Loads::new(workers, usize::MAX, None, 1);
            let mut held = Vec::new();
            for own in accepted_by {
                held.push(loads.place(own % workers, 0));
                let now = loads.now();
                let (least, most) = (now.iter().min().unwrap(), now.iter().max().unwrap());
                prop_assert!(most - least <= 1, "{now:?}");
            }
        }

        /// With connections that end as well: a new one never goes to a worker that holds
        /// more than another does, and the count is the connections that are there.
        #[test]
        fn with_connections_that_end_the_new_one_still_goes_to_the_least(
            workers in 1_usize..9,
            events in prop::collection::vec((any::<bool>(), 0_usize..64), 0..200),
        ) {
            let loads = Loads::new(workers, usize::MAX, None, 1);
            let mut held: Vec<Held> = Vec::new();
            for (ends, which) in events {
                if ends && !held.is_empty() {
                    held.swap_remove(which % held.len());
                } else {
                    let before = loads.now();
                    let placed = loads.place(which % workers, 0);
                    prop_assert_eq!(before[placed.worker()], *before.iter().min().unwrap());
                    held.push(placed);
                }
                prop_assert_eq!(loads.now().iter().sum::<usize>(), held.len());
            }
        }

        /// Whatever connections come and go on whatever listeners and workers, what each
        /// listener holds is what is there, and whether it has room is the shared rule
        /// over those counts; a listener holding none always has room while any is left.
        #[test]
        fn a_listeners_room_is_the_fair_share_of_what_is_held(
            workers in 1_usize..5,
            cap in 1_usize..12,
            listeners in 1_usize..5,
            events in prop::collection::vec((any::<bool>(), 0_usize..64, 0_usize..8), 0..300),
        ) {
            let loads = Loads::new(workers, cap, None, listeners);
            let limit = workers * cap;
            let mut held: Vec<(usize, Held)> = Vec::new();
            for (ends, which, listener) in events {
                let listener = listener % listeners;
                if ends && !held.is_empty() {
                    held.swap_remove(which % held.len());
                } else if loads.has_room(which % workers) && loads.listener_has_room(listener) {
                    held.push((listener, loads.place(which % workers, listener)));
                }
                let counts: Vec<usize> = (0..listeners)
                    .map(|l| held.iter().filter(|(of, _)| *of == l).count())
                    .collect();
                let holding = counts.iter().filter(|count| **count > 0).count();
                for (l, count) in counts.iter().enumerate() {
                    let expected =
                        !over_share(limit, held.len(), *count, holding, listeners < 2);
                    prop_assert_eq!(loads.listener_has_room(l), expected, "listener {}", l);
                    if *count == 0 && held.len() < limit {
                        prop_assert!(loads.listener_has_room(l), "listener {} holds none", l);
                    }
                }
            }
        }

        /// Workers that accept only while any of them has room never have a connection
        /// placed on one past its cap, whichever accepts, a full one included; and nothing
        /// waits before every one of them is full.
        #[test]
        fn workers_that_accept_only_while_one_has_room_stay_within_the_cap(
            workers in 1_usize..9,
            cap in 1_usize..6,
            events in prop::collection::vec((any::<bool>(), 0_usize..64), 0..300),
        ) {
            let loads = Loads::new(workers, cap, None, 1);
            let mut held: Vec<Held> = Vec::new();
            for (ends, which) in events {
                if ends && !held.is_empty() {
                    held.swap_remove(which % held.len());
                } else if loads.any_has_room() {
                    held.push(loads.place(which % workers, 0));
                } else {
                    prop_assert_eq!(held.len(), workers * cap);
                }
                prop_assert!(loads.now().iter().all(|load| *load <= cap), "{:?}", loads.now());
            }
        }

        /// Whatever mix of kinds comes and goes, on whatever workers and listeners, with a
        /// memory limit: TCP accepted only with room and placed, the others taken; no worker
        /// ever holds more connections than its cap nor is charged more than its memory;
        /// what is charged is what is held, at each kind's cost; a TCP connection goes to the
        /// worker holding fewest of those with room for it, whichever accepted; and a
        /// listener's room is the fair share of both counts.
        #[test]
        fn a_mix_of_kinds_keeps_within_both_counts_and_shares_them(
            workers in 1_usize..5,
            cap in 1_usize..12,
            tcp_room in 1_usize..12,
            listeners in 1_usize..4,
            events in prop::collection::vec(
                (any::<bool>(), 0_usize..64, 0_usize..8, 0_usize..3),
                0..300,
            ),
        ) {
            let memory = tcp_room * TCP;
            let loads = Loads::new(workers, cap, Some(memory), listeners);
            let kinds = [Kind::Tcp, Kind::Quic, Kind::Udp];
            let mut held: Vec<(usize, Kind, Held)> = Vec::new();
            for (ends, which, listener, kind) in events {
                let (listener, kind, worker) = (listener % listeners, kinds[kind], which % workers);
                if ends && !held.is_empty() {
                    held.swap_remove(which % held.len());
                } else if kind == Kind::Tcp {
                    if loads.any_has_room() && loads.listener_has_room(listener) {
                        let before = loads.now();
                        let charged = loads.charged();
                        let placed = loads.place(worker, listener);
                        let qualifies = |at: usize| before[at] < cap && charged[at] + TCP <= memory;
                        let fewest = (0..workers).filter(|at| qualifies(*at)).map(|at| before[at]).min();
                        prop_assert!(qualifies(placed.worker()));
                        prop_assert_eq!(Some(before[placed.worker()]), fewest);
                        held.push((listener, kind, placed));
                    }
                } else if let Some(taken) = loads.take(worker, listener, kind) {
                    held.push((listener, kind, taken));
                }
                let now = loads.now();
                let charged = loads.charged();
                prop_assert!(now.iter().all(|count| *count <= cap), "{:?}", now);
                prop_assert!(charged.iter().all(|bytes| *bytes <= memory), "{:?}", charged);
                for at in 0..workers {
                    let mine = held.iter().filter(|(_, _, h)| h.worker() == at);
                    prop_assert_eq!(mine.clone().count(), now[at]);
                    prop_assert_eq!(mine.map(|(_, kind, _)| kind.cost()).sum::<usize>(), charged[at]);
                }
                let counts: Vec<(usize, usize)> = (0..listeners)
                    .map(|l| {
                        let of = held.iter().filter(|(on, _, _)| *on == l);
                        (of.clone().count(), of.map(|(_, kind, _)| kind.cost()).sum())
                    })
                    .collect();
                let holding = counts.iter().filter(|(count, _)| *count > 0).count();
                let total_charged: usize = counts.iter().map(|(_, bytes)| bytes).sum();
                for (l, (count, bytes)) in counts.iter().enumerate() {
                    let alone = listeners < 2;
                    let expected = !over_share(workers * cap, held.len(), *count, holding, alone)
                        && !over_share(workers * memory, total_charged, *bytes, holding, alone);
                    prop_assert_eq!(loads.listener_has_room(l), expected, "listener {}", l);
                }
            }
        }
    }

    /// Once seven eighths of every worker's room is held, a listener holding its share has
    /// no room and one holding less has; with a single listener there is no share to hold.
    #[test]
    fn once_short_a_listener_at_its_share_has_no_room_and_the_others_have() {
        let loads = Loads::new(2, 8, None, 2);
        // 16 in all, short from 14: one listener holds 14, over its half.
        let held: Vec<Held> = (0..14).map(|at| loads.hold(at % 2, 0)).collect();
        assert!(!loads.listener_has_room(0));
        assert!(loads.listener_has_room(1));
        drop(held);
        assert!(loads.listener_has_room(0));

        let alone = Loads::new(2, 8, None, 1);
        let _held: Vec<Held> = (0..15).map(|at| alone.hold(at % 2, 0)).collect();
        assert!(alone.listener_has_room(0));

        // One listener among slots no other has taken is alone all the same.
        let slots = Loads::new(2, 8, None, 4);
        slots.listening(1);
        let _held: Vec<Held> = (0..15).map(|at| slots.hold(at % 2, 0)).collect();
        assert!(slots.listener_has_room(0));
        slots.listening(2);
        assert!(!slots.listener_has_room(0));
    }

    /// A connection taken rather than accepted is counted only while the worker has room
    /// and the listener is not at its share, and counts like any other once taken.
    #[test]
    fn a_connection_is_taken_only_where_there_is_room() {
        let loads = Loads::new(1, 2, None, 2);
        let accepted = loads.hold(0, 0);
        let taken = loads.take(0, 1, Kind::Tcp).expect("room for a second");
        assert_eq!(loads.now(), [2]);
        assert!(
            loads.take(0, 1, Kind::Tcp).is_none(),
            "taken past the worker's cap"
        );
        drop(accepted);
        assert!(
            loads.take(0, 0, Kind::Tcp).is_some(),
            "room again once one ended"
        );
        drop(taken);

        // 16 in all, short from 14: the first listener holds 14, over its half.
        let shared = Loads::new(2, 8, None, 2);
        let _held: Vec<Held> = (0..14).map(|at| shared.hold(at % 2, 0)).collect();
        assert!(
            shared.take(0, 0, Kind::Tcp).is_none(),
            "taken past the listener's share"
        );
        assert!(
            shared.take(0, 1, Kind::Tcp).is_some(),
            "the other listener refused"
        );
    }

    const TCP: usize = CONNECTION_COST as usize;
    const QUIC: usize = QUIC_CONNECTION_COST as usize;
    const UDP: usize = UDP_SESSION_COST as usize;

    /// Each kind costs what `edgerush_config::memory` says it was measured at.
    #[test]
    fn each_kind_costs_what_it_was_measured_at() {
        assert_eq!(Kind::Tcp.cost(), TCP);
        assert_eq!(Kind::Quic.cost(), QUIC);
        assert_eq!(Kind::Udp.cost(), UDP);
    }

    /// Every kind counts as one connection, and is charged its own cost of its worker's
    /// memory, on its listener too, until it ends.
    #[test]
    fn a_connection_counts_as_one_and_is_charged_its_kinds_cost() {
        let loads = Loads::new(2, 8, Some(4 * QUIC), 2);
        let tcp = loads.hold(0, 0);
        let quic = loads.take(0, 1, Kind::Quic).expect("room for HTTP/3");
        let udp = loads.take(1, 1, Kind::Udp).expect("room for a UDP session");
        assert_eq!(loads.now(), [2, 1]);
        assert_eq!(loads.charged(), [TCP + QUIC, UDP]);
        assert_eq!(
            loads.total_charged.load(Ordering::Relaxed),
            TCP + QUIC + UDP
        );
        assert_eq!(loads.charged_by_listener[0].load(Ordering::Relaxed), TCP);
        assert_eq!(
            loads.charged_by_listener[1].load(Ordering::Relaxed),
            QUIC + UDP
        );
        drop((tcp, quic, udp));
        assert_eq!(loads.now(), [0, 0]);
        assert_eq!(loads.charged(), [0, 0]);
        assert_eq!(loads.total_charged.load(Ordering::Relaxed), 0);
        assert!(
            loads
                .charged_by_listener
                .iter()
                .all(|charged| charged.load(Ordering::Relaxed) == 0)
        );
        assert_eq!(loads.holding.load(Ordering::Relaxed), 0);
    }

    /// The pod's socket memory is counted only under a memory limit, and the first `stat`
    /// given is the one read.
    #[test]
    fn the_pods_socket_memory_is_counted_only_under_a_memory_limit() {
        let stat = PathBuf::from("memory.stat");
        let unlimited = Loads::new(2, 8, None, 1);
        assert!(!unlimited.count_sockets(stat.clone()));
        assert!(unlimited.sockets().is_none());
        let limited = Loads::new(2, 8, Some(1 << 20), 1);
        assert!(limited.count_sockets(stat.clone()));
        assert!(!limited.count_sockets(stat));
        assert!(limited.sockets().is_some());
    }

    /// Without a memory limit nothing is charged, and only the connections count.
    #[test]
    fn without_a_memory_limit_only_connections_count() {
        let loads = Loads::new(1, 2, None, 1);
        let _quic = loads.take(0, 0, Kind::Quic).expect("room for one");
        let _udp = loads.take(0, 0, Kind::Udp).expect("room for two");
        assert!(loads.charged().is_empty());
        assert!(loads.charged_by_listener.is_empty());
        assert_eq!(loads.total_charged.load(Ordering::Relaxed), 0);
        assert!(loads.take(0, 0, Kind::Quic).is_none(), "taken past the cap");
        assert!(!loads.has_room(0));
    }

    /// A connection is taken only where its cost fits what is left of the worker's memory,
    /// whatever room is left among its connections.
    #[test]
    fn a_connection_is_taken_only_where_its_cost_fits_the_memory_left() {
        let loads = Loads::new(1, 100, Some(QUIC + TCP), 1);
        let quic = loads.take(0, 0, Kind::Quic).expect("room for HTTP/3");
        assert!(
            loads.take(0, 0, Kind::Quic).is_none(),
            "HTTP/3 past the memory"
        );
        assert!(loads.has_room(0), "no room for TCP with its cost left");
        let tcp = loads.hold(0, 0);
        assert!(!loads.has_room(0), "room for TCP with no memory left");
        assert!(loads.take(0, 0, Kind::Udp).is_none(), "UDP past the memory");
        drop(quic);
        assert!(
            loads.take(0, 0, Kind::Quic).is_some(),
            "no room once HTTP/3 ended"
        );
        drop(tcp);
    }

    /// The connections' cap holds however much memory is left.
    #[test]
    fn the_connections_cap_holds_with_memory_to_spare() {
        let loads = Loads::new(1, 2, Some(100 * QUIC), 1);
        let _first = loads.take(0, 0, Kind::Quic).expect("room for one");
        let _second = loads.take(0, 0, Kind::Udp).expect("room for two");
        assert!(loads.take(0, 0, Kind::Quic).is_none(), "taken past the cap");
        assert!(!loads.has_room(0));
    }

    /// A TCP connection is placed only on a worker with memory for it: here the worker
    /// holding fewest connections has its memory full of HTTP/3, and the one that accepted
    /// keeps it.
    #[test]
    fn a_connection_is_placed_only_where_memory_has_room_for_it() {
        // 4 TCP: 128 KiB, room for one more in 160; 3 HTTP/3: 144 KiB, none.
        let memory = Some(5 * TCP);
        let loads = Loads::new(2, 100, memory, 1);
        let _tcp: Vec<Held> = (0..4).map(|_| loads.hold(0, 0)).collect();
        let _quic: Vec<Held> = (0..3)
            .map(|_| loads.take(1, 0, Kind::Quic).unwrap())
            .collect();
        assert!(loads.has_room(0));
        assert!(!loads.has_room(1));
        assert_eq!(loads.place(0, 0).worker(), 0);
        // With a third worker holding more than either, still the one that accepted.
        let three = Loads::new(3, 100, memory, 1);
        let _tcp: Vec<Held> = (0..4).map(|_| three.hold(0, 0)).collect();
        let quic: Vec<Held> = (0..3)
            .map(|_| three.take(1, 0, Kind::Quic).unwrap())
            .collect();
        let _more: Vec<Held> = (0..5).map(|_| three.hold(2, 0)).collect();
        assert_eq!(three.place(0, 0).worker(), 0);
        // Once the HTTP/3 connections end, the worker holding fewest gets it.
        drop(quic);
        assert_eq!(three.place(0, 0).worker(), 1);
    }

    /// Once seven eighths of the workers' memory is charged, a listener holding its share of
    /// it has no room, though its connections are few; the other listener has.
    #[test]
    fn once_memory_is_short_a_listener_at_its_share_of_it_has_no_room() {
        let loads = Loads::new(1, 1_000, Some(16 * QUIC), 2);
        // 14 of 16 HTTP/3 connections' memory: short; 14 connections of 1,000 are not.
        let _held: Vec<Held> = (0..14)
            .map(|_| loads.take(0, 0, Kind::Quic).unwrap())
            .collect();
        assert!(!loads.listener_has_room(0));
        assert!(loads.listener_has_room(1));
        assert!(
            loads.take(0, 0, Kind::Udp).is_none(),
            "taken past its share"
        );
        assert!(
            loads.take(0, 1, Kind::Udp).is_some(),
            "the other listener refused"
        );
    }

    /// A worker without memory for another TCP connection, though it has room among its
    /// connections, waits, and is woken when what filled its memory ends.
    #[test]
    fn a_worker_without_memory_for_a_connection_waits_for_room() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(waits_without_memory_for_a_connection());
    }

    async fn waits_without_memory_for_a_connection() {
        // HTTP/3 and TCP: 80 KiB of 96 KiB, 16 KiB left, less than TCP's 32.
        let loads = Loads::new(1, 100, Some(3 * TCP), 1);
        let quic = loads.take(0, 0, Kind::Quic).unwrap();
        let _tcp = loads.hold(0, 0);
        assert!(!loads.has_room(0));
        let waiting = tokio::spawn({
            let loads = Arc::clone(&loads);
            async move { loads.room(0, 0).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!waiting.is_finished(), "woken with 16 KiB left");
        drop(quic);
        tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
            .await
            .expect("not woken when the HTTP/3 connection ended")
            .unwrap();
    }

    /// A listener waiting at its share is woken when a connection ends and gives it room,
    /// and goes on waiting while it still holds its share.
    #[test]
    fn a_listener_at_its_share_waits_until_it_has_room() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(waits_until_it_has_room());
    }

    async fn waits_until_it_has_room() {
        let loads = Loads::new(1, 8, None, 2);
        // Short from 7; the first listener holds 7, its share 4.
        let mut first: Vec<Held> = (0..7).map(|_| loads.hold(0, 0)).collect();
        let waiting = tokio::spawn({
            let loads = Arc::clone(&loads);
            async move { loads.room(0, 0).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // The second listener takes the last place and lets it go: still short, and the
        // first still holds its share.
        drop(loads.hold(0, 1));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!waiting.is_finished(), "woken while it holds its share");
        first.pop();
        tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
            .await
            .expect("not woken when it had room again")
            .unwrap();
    }

    /// A listener waiting for its share is woken when it is left alone, whatever the one
    /// taken away was: a lone listener may take all the room.
    #[test]
    fn a_listener_left_alone_no_longer_waits_for_its_share() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        for tcp in [true, false] {
            runtime.block_on(left_alone_no_longer_waits(tcp));
        }
    }

    async fn left_alone_no_longer_waits(tcp: bool) {
        let loads = Loads::new(1, 8, None, 2);
        if tcp {
            loads.tcp_listener_added(1);
        }
        // Short from 7, and the first listener holds more than its share, 4.
        let _first: Vec<Held> = (0..7).map(|_| loads.hold(0, 0)).collect();
        let waiting = tokio::spawn({
            let loads = Arc::clone(&loads);
            async move { loads.room(0, 0).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!waiting.is_finished(), "past its share");
        loads.listener_removed(1);
        tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
            .await
            .unwrap_or_else(|_| panic!("not woken when left alone (over TCP: {tcp})"))
            .unwrap();
    }

    /// A worker at its cap accepts while another has room, and places what it accepts
    /// there: on the one holding fewest of those with room, by count and by memory.
    #[test]
    fn a_worker_at_its_cap_accepts_for_one_with_room() {
        let loads = Loads::new(3, 2, None, 1);
        let _full = [loads.hold(0, 0), loads.hold(0, 0)];
        let _half = loads.hold(1, 0);
        assert!(!loads.has_room(0) && loads.any_has_room());
        let placed: Vec<Held> = (0..3).map(|_| loads.place(0, 0)).collect();
        let workers: Vec<usize> = placed.iter().map(Held::worker).collect();
        assert_eq!(workers, [2, 1, 2]);
        assert!(!loads.any_has_room());
        // Looked for room before the last was taken: its own then.
        assert_eq!(loads.place(1, 0).worker(), 1);

        // One HTTP/3 connection, and no memory for a TCP one beside it: the other, though
        // it holds more.
        let memory = Loads::new(2, 100, Some(2 * TCP), 1);
        let _quic = memory.take(0, 0, Kind::Quic).unwrap();
        let _udp: Vec<Held> = (0..3)
            .map(|_| memory.take(1, 0, Kind::Udp).unwrap())
            .collect();
        assert!(!memory.has_room(0) && memory.has_room(1));
        assert_eq!(memory.place(0, 0).worker(), 1);
    }

    /// Accepting waits once no worker has room, and every worker's is woken when any
    /// worker's connection ends; one that keeps what it accepts waits for its own.
    #[test]
    fn accepting_waits_until_any_worker_has_room() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(waits_until_any_worker_has_room());
    }

    async fn waits_until_any_worker_has_room() {
        let loads = Loads::new(2, 1, None, 1);
        let first = loads.hold(0, 0);
        let other = loads.hold(1, 0);
        assert!(!loads.any_has_room());

        let waiting: Vec<_> = (0..2)
            .map(|worker| {
                let loads = Arc::clone(&loads);
                tokio::spawn(async move { loads.room(worker, 0).await })
            })
            .collect();
        let own = tokio::spawn({
            let loads = Arc::clone(&loads);
            async move { loads.own_room(0, 0).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(waiting.iter().all(|wait| !wait.is_finished()));
        drop(other);
        for (worker, wait) in waiting.into_iter().enumerate() {
            tokio::time::timeout(std::time::Duration::from_secs(5), wait)
                .await
                .unwrap_or_else(|_| panic!("worker {worker} not woken when another had room"))
                .unwrap();
        }
        assert!(!own.is_finished(), "woken by another worker's connection");
        drop(first);
        tokio::time::timeout(std::time::Duration::from_secs(5), own)
            .await
            .expect("not woken when a connection of its own ended")
            .unwrap();
    }

    /// A worker at its cap that gets room again wakes every one of its listeners, not one
    /// of them: one that is woken may have nothing to accept, and the others would then
    /// stay parked while the worker has room.
    #[test]
    fn a_worker_back_under_its_cap_wakes_every_listener_waiting_on_it() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(wakes_every_listener_waiting_on_it());
    }

    async fn wakes_every_listener_waiting_on_it() {
        let loads = Loads::new(1, 2, None, 2);
        let first = loads.hold(0, 0);
        let _second = loads.hold(0, 1);
        assert!(!loads.has_room(0));

        let waiting: Vec<_> = (0..2)
            .map(|listener| {
                let loads = Arc::clone(&loads);
                tokio::spawn(async move { loads.room(0, listener).await })
            })
            .collect();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(waiting.iter().all(|wait| !wait.is_finished()));
        drop(first);
        assert!(loads.has_room(0));
        assert!(loads.listener_has_room(0) && loads.listener_has_room(1));
        for (listener, wait) in waiting.into_iter().enumerate() {
            tokio::time::timeout(std::time::Duration::from_secs(5), wait)
                .await
                .unwrap_or_else(|_| {
                    panic!("listener {listener} not woken though the worker has room")
                })
                .unwrap();
        }
    }

    /// 40 MiB of a worker's memory for its connections, as in a 512 MiB pod on 4 workers:
    /// 1,280 TCP connections' worth, a sixteenth 80 of them.
    const ROOM: usize = 1_280 * TCP;

    /// One worker with `ROOM` and `listeners` TCP listeners.
    fn tcp_listening(listeners: usize) -> Arc<Loads> {
        let loads = Loads::new(1, usize::MAX, Some(ROOM), listeners);
        for slot in 0..listeners {
            loads.tcp_listener_added(slot);
        }
        loads
    }

    /// Each of two listeners' backlogs is its half of the whole sixteenths the worker's room
    /// has free, less a sixteenth, a TCP connection a place, less the one the kernel holds
    /// past it: 599 idle, 279 half full, 39 at seven eighths, and from there to the cap the
    /// floor, 16. One listener alone would have 1,199 idle, and has the most, 1,024;
    /// without a memory limit it is 1,024 always.
    #[test]
    fn a_listeners_backlog_follows_the_room_its_worker_has_left() {
        let loads = tcp_listening(2);
        assert_eq!(loads.backlog(0), 599);
        let mut held: Vec<Held> = (0..640).map(|_| loads.hold(0, 0)).collect();
        assert_eq!(loads.backlog(0), 279);
        // A sixteenth less one: still seven sixteenths free in whole.
        held.extend((0..79).map(|_| loads.hold(0, 0)));
        assert_eq!(loads.backlog(0), 239);
        held.extend((0..401).map(|_| loads.hold(0, 0)));
        assert_eq!(loads.backlog(0), 39);
        held.extend((0..80).map(|_| loads.hold(0, 0)));
        assert_eq!(loads.backlog(0), BACKLOG_LEAST);
        while loads.has_room(0) {
            held.push(loads.hold(0, 0));
        }
        assert_eq!(loads.backlog(0), BACKLOG_LEAST);
        drop(held);
        assert_eq!(loads.backlog(0), 599);

        assert_eq!(tcp_listening(1).backlog(0), BACKLOG);
        let unlimited = Loads::new(1, usize::MAX, None, 1);
        unlimited.tcp_listener_added(0);
        assert_eq!(unlimited.backlog(0), BACKLOG);
    }

    /// A worker's connections leave room for each TCP listener's backlog at its floor, and
    /// the one the kernel holds past it: two listeners keep 34 of 1,280 places, and a
    /// listener that goes gives its 17 back. A UDP listener's sockets have no backlog.
    #[test]
    fn the_floors_room_is_kept_from_the_connections() {
        let loads = tcp_listening(2);
        let mut held = Vec::new();
        while loads.has_room(0) {
            held.push(loads.hold(0, 0));
        }
        assert_eq!(held.len(), 1_280 - 34);
        loads.listener_removed(1);
        while loads.has_room(0) {
            held.push(loads.hold(0, 0));
        }
        assert_eq!(held.len(), 1_280 - 17);

        let udp = Loads::new(1, usize::MAX, Some(ROOM), 2);
        udp.tcp_listener_added(0);
        let _held: Vec<Held> = (0..1_280 - 17).map(|_| udp.hold(0, 0)).collect();
        assert!(
            !udp.has_room(0),
            "room kept for a listener without a backlog"
        );
    }

    /// A worker always has room for one connection of the dearest kind: where the floor's
    /// room would leave it none, the reserve gives way, and the backlog is what it holds,
    /// one at the least.
    #[test]
    fn a_room_too_small_for_the_floor_still_takes_a_connection() {
        let smallest = Loads::new(1, usize::MAX, Some(Kind::dearest()), 2);
        smallest.tcp_listener_added(0);
        smallest.tcp_listener_added(1);
        assert!(smallest.take(0, 0, Kind::Quic).is_some(), "no room for one");
        assert_eq!(smallest.backlog(0), 1);

        // Ten TCP connections' worth: the reserve takes all but the dearest kind's, 8.5
        // places, 4 a listener, so each backlog is 3.
        let small = Loads::new(1, usize::MAX, Some(10 * TCP), 2);
        small.tcp_listener_added(0);
        small.tcp_listener_added(1);
        let first = small.hold(0, 0);
        assert!(!small.has_room(0));
        assert_eq!(small.backlog(0), 3);
        assert!(TCP + 2 * (small.backlog(0) + 1) * TCP <= 10 * TCP);
        drop(first);
    }

    proptest! {
        /// However connections of every kind come and go on a worker that takes them only
        /// with room, what they are charged and what its TCP listeners' backlogs can hold,
        /// one past each backlog as the kernel holds, together stay within its memory —
        /// for backlogs given at that moment, as they are once the room crosses a sixteenth.
        /// Any number of listeners, in a room with places for two a listener beside the
        /// dearest connection: one smaller gives each backlog less than its least, one.
        #[test]
        fn connections_and_backlogs_stay_within_the_room(
            more in 0_usize..4_096,
            odd in 0_usize..TCP,
            listeners in 1_usize..120,
            events in prop::collection::vec((any::<bool>(), 0_usize..64, 0_usize..3), 0..600),
        ) {
            let memory = (2 * listeners + 2 + more) * TCP + odd;
            let loads = Loads::new(1, usize::MAX, Some(memory), listeners);
            for slot in 0..listeners {
                loads.tcp_listener_added(slot);
            }
            let mut held: Vec<Held> = Vec::new();
            for (ends, which, kind) in events {
                let kind = Kind::ALL[kind];
                if ends && !held.is_empty() {
                    held.swap_remove(which % held.len());
                } else if kind == Kind::Tcp {
                    if loads.has_room(0) {
                        held.push(loads.hold(0, which % listeners));
                    }
                } else if let Some(taken) = loads.take(0, which % listeners, kind) {
                    held.push(taken);
                }
                let backlog = loads.backlog(0);
                let queued = listeners * (backlog + 1) * TCP;
                let charged = loads.charged()[0];
                prop_assert!(
                    charged + queued <= memory,
                    "{} charged and {} a backlog on {} listeners past {}",
                    charged, backlog, listeners, memory
                );
                prop_assert!((1..=BACKLOG).contains(&backlog));
            }
        }
    }

    /// A worker is told when the room its connections have left crosses a sixteenth, so
    /// that it gives its sockets their backlog again, and not while it stays within one.
    #[test]
    fn a_worker_is_told_when_its_backlog_changes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(told_when_its_backlog_changes());
    }

    async fn told_when_its_backlog_changes() {
        let soon = std::time::Duration::from_millis(50);
        let told = |loads: Arc<Loads>| async move {
            tokio::time::timeout(soon, loads.backlog_changed(0))
                .await
                .is_ok()
        };
        let loads = tcp_listening(2);
        // Told as the listeners came.
        assert!(told(Arc::clone(&loads)).await);
        loads.backlog_given(0, loads.backlog(0));
        assert!(!told(Arc::clone(&loads)).await, "told with nothing changed");

        // All free, then a connection's worth less: fifteen whole sixteenths.
        let mut held = vec![loads.hold(0, 0)];
        assert!(
            told(Arc::clone(&loads)).await,
            "not told of the first sixteenth"
        );
        assert_eq!(loads.backlog(0), 559);
        loads.backlog_given(0, 559);
        // Up to 80 held is fifteen whole sixteenths free.
        held.extend((0..79).map(|_| loads.hold(0, 0)));
        assert!(!told(Arc::clone(&loads)).await, "told within a sixteenth");
        held.push(loads.hold(0, 0));
        assert!(
            told(Arc::clone(&loads)).await,
            "not told as the room crossed one"
        );
        loads.backlog_given(0, loads.backlog(0));
        held.pop();
        assert!(
            told(Arc::clone(&loads)).await,
            "not told as it crossed back"
        );
        loads.backlog_given(0, loads.backlog(0));

        // A listener that goes changes every worker's backlog, and so does one that comes.
        loads.listener_removed(1);
        assert!(told(Arc::clone(&loads)).await, "not told a listener went");
        assert_eq!(loads.backlog(0), BACKLOG);
        loads.tcp_listener_added(1);
        assert!(told(Arc::clone(&loads)).await, "not told a listener came");
        drop(held);
    }

    /// Without a memory limit nothing is charged, so nothing changes a worker's backlog
    /// but its listeners: it keeps the most.
    #[test]
    fn without_a_memory_limit_a_backlog_stays_the_most() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let loads = Loads::new(1, usize::MAX, None, 1);
            loads.backlog_given(0, BACKLOG);
            let _held: Vec<Held> = (0..100).map(|_| loads.hold(0, 0)).collect();
            assert_eq!(loads.backlog(0), BACKLOG);
            let told = tokio::time::timeout(
                std::time::Duration::from_millis(50),
                loads.backlog_changed(0),
            );
            assert!(told.await.is_err(), "told with no limit to follow");
        });
    }
}
