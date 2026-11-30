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
//! A connection is taken only where it fits under both. A worker without room does not
//! accept: what comes meanwhile waits in the kernel's backlog, as with HAProxy, and costs
//! the worker nothing until one of its connections ends — lingering to its close included,
//! since a connection counts until it is let go of. A TCP connection is placed only on a
//! worker with memory to spare for it; the one that accepted it always has.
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

use crate::share::over_share;
use edgerush_config::memory::{CONNECTION_COST, QUIC_CONNECTION_COST, UDP_SESSION_COST};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Notify;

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
}

/// The worker that a connection accepted by `own` goes to: the one with the fewest. `own`
/// keeps it if none has fewer; among others that tie, the next one after `own` gets it, so
/// that they are given to in turn and not the first of them every time. A worker that may
/// not take it is given as `usize::MAX`, which is never fewer than what `own` holds.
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
    /// For every worker and listener, at `worker * listeners + listener`, what wakes the
    /// worker's accepting on the listener when the worker has room again: one for each
    /// listener, since each accepts on its own, and the one woken may have nothing to
    /// accept while another has a backlog.
    room: Vec<Notify>,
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
            room: (0..workers * listeners).map(|_| Notify::new()).collect(),
            total: AtomicUsize::new(0),
            total_charged: AtomicUsize::new(0),
            by_listener: counted(listeners),
            charged_by_listener: charged(listeners),
            listening: AtomicUsize::new(listeners),
            holding: AtomicUsize::new(0),
            listener_room: (0..workers * listeners).map(|_| Notify::new()).collect(),
        })
    }

    /// How many of the slots are listeners' from now on.
    pub fn listening(&self, listeners: usize) {
        self.listening.store(listeners, Ordering::Relaxed);
    }

    /// Another slot is a listener's from now on.
    pub fn listener_added(&self) {
        self.listening.fetch_add(1, Ordering::Relaxed);
    }

    /// A slot's listener takes no more connections from now on: it has no share to keep.
    pub fn listener_removed(&self) {
        let _was = self
            .listening
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1));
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

    /// The memory all the workers' connections together may be charged, if it is limited.
    fn memory_limit(&self) -> Option<usize> {
        self.memory
            .map(|memory| memory.saturating_mul(self.held.len()))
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
    ///
    /// A worker that accepts only while this holds stays within its cap, and so does every
    /// worker it gives connections to, which hold no more than it does and have memory for
    /// it — except that workers that look at the same moment may each place one on the same
    /// worker, and a worker's listeners that are woken together may each accept one: a cap
    /// is passed by at most that many.
    #[must_use]
    pub fn has_room(&self, worker: usize) -> bool {
        self.fits(worker, Kind::Tcp)
    }

    /// Whether `worker` has room for a connection of `kind`: among its connections, and in
    /// its memory. One that is not there has.
    fn fits(&self, worker: usize, kind: Kind) -> bool {
        self.held
            .get(worker)
            .is_none_or(|held| held.load(Ordering::Relaxed) < self.cap)
            && self.has_memory_for(worker, kind)
    }

    /// Whether `worker`'s memory has room for a connection of `kind`: always without a
    /// limit. One that is not there has.
    fn has_memory_for(&self, worker: usize, kind: Kind) -> bool {
        match (self.memory, self.charged.get(worker)) {
            (Some(memory), Some(charged)) => {
                charged.load(Ordering::Relaxed).saturating_add(kind.cost()) <= memory
            }
            _ => true,
        }
    }

    /// Waits until `worker` has room for a TCP connection, and `listener` has room for
    /// another connection.
    pub async fn room(&self, worker: usize, listener: usize) {
        let at = worker * self.by_listener.len() + listener;
        let (Some(room), Some(listener_room)) = (self.room.get(at), self.listener_room.get(at))
        else {
            return;
        };
        loop {
            // Asked for before looking, so that a connection that ends between the look and
            // the wait still wakes it.
            let woken = room.notified();
            let listener_woken = listener_room.notified();
            if !self.has_room(worker) {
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
    /// the next connection does not follow it to the same place: of the workers with
    /// memory for it, and `own` always, the one holding fewest connections.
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
                if worker == own || self.has_memory_for(worker, Kind::Tcp) {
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
    /// a UDP session. None when there is no room, as there would be no accepting.
    #[must_use]
    pub fn take(self: &Arc<Self>, worker: usize, listener: usize, kind: Kind) -> Option<Held> {
        (self.fits(worker, kind) && self.listener_has_room(listener))
            .then(|| self.hold_kind(worker, listener, kind))
    }

    /// Counts a TCP connection on `listener` as `worker`'s, without looking at the others.
    #[must_use]
    pub fn hold(self: &Arc<Self>, worker: usize, listener: usize) -> Held {
        self.hold_kind(worker, listener, Kind::Tcp)
    }

    /// Counts a connection of `kind` on `listener` as `worker`'s.
    fn hold_kind(self: &Arc<Self>, worker: usize, listener: usize, kind: Kind) -> Held {
        let cost = if self.memory.is_some() {
            kind.cost()
        } else {
            0
        };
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
        }
        Held {
            loads: Arc::clone(self),
            worker,
            listener,
            cost,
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
    /// What it is charged of its worker's memory: nothing without a limit.
    cost: usize,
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
        let cost = self.cost;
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
        // Only a worker that had no room for another TCP connection can be waiting, so only
        // then is there anyone to wake: every one of its listeners, as each may be waiting.
        let had_no_room = before >= loads.cap
            || loads
                .memory
                .zip(charged_before)
                .is_some_and(|(memory, before)| before.saturating_add(Kind::Tcp.cost()) > memory);
        let listeners = loads.by_listener.len();
        if had_no_room
            && let Some(rooms) = loads
                .room
                .get(self.worker * listeners..(self.worker + 1) * listeners)
        {
            for room in rooms {
                room.notify_one();
            }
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

        /// A worker that accepts only while it has room never has a connection placed on it
        /// past its cap, nor on any other: whatever balancing chooses holds no more than
        /// the one that accepted, which was under it.
        #[test]
        fn a_worker_that_accepts_only_with_room_keeps_every_worker_within_the_cap(
            workers in 1_usize..9,
            cap in 1_usize..6,
            events in prop::collection::vec((any::<bool>(), 0_usize..64), 0..300),
        ) {
            let loads = Loads::new(workers, cap, None, 1);
            let mut held: Vec<Held> = Vec::new();
            for (ends, which) in events {
                if ends && !held.is_empty() {
                    held.swap_remove(which % held.len());
                } else if loads.has_room(which % workers) {
                    held.push(loads.place(which % workers, 0));
                }
                prop_assert!(loads.now().iter().all(|load| *load <= cap), "{:?}", loads.now());
            }
        }

        /// Whatever mix of kinds comes and goes, on whatever workers and listeners, with a
        /// memory limit: TCP accepted only with room and placed, the others taken; no worker
        /// ever holds more connections than its cap nor is charged more than its memory;
        /// what is charged is what is held, at each kind's cost; a TCP connection goes to the
        /// worker holding fewest of those with memory for it, the one that accepted
        /// included; and a listener's room is the fair share of both counts.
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
                    if loads.has_room(worker) && loads.listener_has_room(listener) {
                        let before = loads.now();
                        let charged = loads.charged();
                        let placed = loads.place(worker, listener);
                        let qualifies = |at: usize| at == worker || charged[at] + TCP <= memory;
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

    /// A worker at its cap has no room, and is woken when one of its connections ends; a
    /// connection of another worker's that ends does not wake it.
    #[test]
    fn a_worker_at_its_cap_waits_for_one_of_its_connections_to_end() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(waits_for_one_of_its_connections_to_end());
    }

    async fn waits_for_one_of_its_connections_to_end() {
        let loads = Loads::new(2, 2, None, 1);
        let first = loads.hold(0, 0);
        let _second = loads.hold(0, 0);
        let other = loads.hold(1, 0);
        assert!(!loads.has_room(0));
        assert!(loads.has_room(1));

        let waiting = tokio::spawn({
            let loads = Arc::clone(&loads);
            async move { loads.room(0, 0).await }
        });
        drop(other);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            !waiting.is_finished(),
            "woken by another worker's connection"
        );
        drop(first);
        tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
            .await
            .expect("not woken when a connection of its own ended")
            .unwrap();
        assert!(loads.has_room(0));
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
}
