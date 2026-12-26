//! A worker: made on its own thread, swept and timed, drained, accepting, and the places
//! it lends its exchanges.

use super::{Admitted, Deadlines, Proxy, Validation, Worker, h2_settings, unix_now};
use crate::connections::Loads;
use crate::descriptors::Descriptors;
use crate::downstream::h1::connection as h1;
use crate::downstream::h1::date::HttpDate;
use crate::downstream::h1::deadlines::Bounds;
use crate::drain::Drain;
use crate::metrics::{Answer, LimiterSaid, Said, Socket};
use crate::places::{Places, Refused};
use crate::ratelimit::Usage;
use crate::received::Received;
use crate::slots::WorkerSlots;
use crate::storage::Storage;
use crate::timers::Timers;
use crate::tls::Tls;
use crate::unacked::Unacked;
use crate::unread::Unread;
use crate::upstream::balancing;
use crate::upstream::dial::Resets;
use crate::upstream::h1::H1Limits;
use crate::upstream::h1::blocks::{Blocks, SMALL, Sizes};
use crate::upstream::h1::pool::Pool;
use crate::upstream::h2::client::Client as H2Client;
use std::cell::{Cell, RefCell};
use std::future::{Future, poll_fn};
use std::io;
use std::pin::pin;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::Poll;
use tokio::net::{TcpListener, TcpStream};

impl Worker {
    /// A worker of `proxy`, with upstream connections of its own. Made on the thread that
    /// serves with it, inside that thread's `LocalSet`, and never moved off it.
    #[must_use]
    pub fn new(proxy: Arc<Proxy>) -> Rc<Self> {
        Self::with_limits(proxy, H1Limits::default())
    }

    /// The same, on bounds of the caller's choosing. The stage has no configuration for
    /// these; what it has is one value per worker
    /// ([13 §7](../../docs/13-http1-upstream.md)), which a benchmark may override and
    /// then say that it did.
    #[must_use]
    pub fn with_limits(proxy: Arc<Proxy>, limits: H1Limits) -> Rc<Self> {
        Self::with_deadlines(proxy, limits, Deadlines::default())
    }

    /// The same, as the `position`th of the data plane's workers: what the QUIC
    /// connection IDs it issues say, so that another worker can hand it a datagram of its
    /// connections'. `connections` counts every worker's connections, its own at
    /// `position`, and is what a WebSocket it carries for an HTTP/2 or HTTP/3 client is
    /// counted in.
    #[must_use]
    pub fn at(
        proxy: Arc<Proxy>,
        limits: H1Limits,
        position: u16,
        connections: Arc<Loads>,
    ) -> Rc<Self> {
        Self::made(
            proxy,
            limits,
            Deadlines::default(),
            position,
            Some(connections),
        )
    }

    /// The same, holding client connections to `deadlines`.
    pub(super) fn with_deadlines(
        proxy: Arc<Proxy>,
        limits: H1Limits,
        deadlines: Deadlines,
    ) -> Rc<Self> {
        Self::made(proxy, limits, deadlines, 0, None)
    }

    pub(super) fn made(
        proxy: Arc<Proxy>,
        limits: H1Limits,
        deadlines: Deadlines,
        position: u16,
        connections: Option<Arc<Loads>>,
    ) -> Rc<Self> {
        let body_limits = Rc::new(limits);
        let h1 = h1::Settings {
            limits: Rc::clone(&body_limits),
            bounds: Bounds {
                first_request: deadlines.first_request,
                // 14 §8's ten seconds for a head once it has begun, never longer than the
                // wait for it to begin.
                next_head: Bounds::default().next_head.min(deadlines.next_request),
                keep_alive: deadlines.next_request,
                idle: deadlines.idle,
                drain: deadlines.drain,
                ..Bounds::default()
            },
            budget: h1::Budget::default(),
        };
        let blocks = Rc::new(RefCell::new(Blocks::new(
            Sizes::within(&limits, SMALL),
            Storage::new(limits.storage),
        )));
        let received = Received::new(Rc::clone(blocks.borrow().storage()));
        // Charged only under a memory limit read from the pod's cgroup, which only Linux
        // has (03 §9).
        let charged = cfg!(target_os = "linux")
            && connections
                .as_ref()
                .is_some_and(|loads| loads.has_memory_limit());
        let unacked = Unacked::new(Rc::clone(blocks.borrow().storage()), charged);
        let unread = Unread::new(Rc::clone(blocks.borrow().storage()), charged);
        let sockets = RefCell::new(blocks.borrow().storage().reserve_past(0));
        let (validations, validated) = {
            let snapshot = proxy.current.load();
            let validations: Vec<Validation> = (0..snapshot.slots.names.len())
                .map(|listener| Validation {
                    tls: snapshot.tls.get(listener).cloned().flatten(),
                    drain: Rc::new(Drain::default()),
                })
                .collect();
            (RefCell::new(validations), Cell::new(snapshot.generation))
        };
        let undrained = || -> RefCell<Vec<Rc<Drain>>> {
            RefCell::new(
                (0..validations.borrow().len())
                    .map(|_| Rc::new(Drain::default()))
                    .collect(),
            )
        };
        let (listening, quic_listening) = (undrained(), undrained());
        let batches = proxy.logs.worker();
        let pool = Rc::new(RefCell::new(Pool::default()));
        // Room among the files is made by closing an idle socket of the worker's.
        let files = Descriptors::new(limits.descriptors);
        let idle = Rc::downgrade(&pool);
        files.evicting(move || {
            idle.upgrade()
                .is_some_and(|pool| pool.try_borrow_mut().is_ok_and(|mut pool| pool.close_one()))
        });
        let resets = {
            let proxy = Arc::clone(&proxy);
            Resets::new(move |slot| {
                if let Some(counters) = proxy.metrics.upstream(slot) {
                    counters.resets.inc();
                }
            })
        };
        Rc::new_cyclic(|me| Self {
            proxy,
            pool,
            blocks,
            timers: Timers::new(),
            places: Places::new(limits.exchanges),
            limits,
            deadlines,
            date: Cell::new(HttpDate::from_unix(unix_now())),
            drain: Rc::new(Drain::default()),
            h2: H2Client::new(
                h2_settings(&limits),
                Rc::clone(&received),
                Rc::clone(&files),
                Rc::clone(&unacked),
                resets.clone(),
            ),
            balancing: RefCell::default(),
            limiter: RefCell::new(None),
            local_limiter: RefCell::new(None),
            sync_limiter: RefCell::new(None),
            accepted: Cell::new(0),
            body_limits,
            me: Weak::clone(me),
            position,
            slots: WorkerSlots::default(),
            h1,
            connections,
            received,
            h3_listeners: Rc::default(),
            validations,
            listening,
            quic_listening,
            validated,
            routes: RefCell::default(),
            reloaded: RefCell::default(),
            batches,
            spans: super::spans::Spans::default(),
            keeping: super::tapped::Keeping::default(),
            said: Said::default(),
            limiter_said: LimiterSaid::default(),
            watcher: Rc::default(),
            files,
            unacked,
            resets,
            unread,
            sockets,
            udp_buffer: std::cell::OnceCell::new(),
        })
    }

    /// Starts this worker's drain now: it stops accepting, HTTP/1 connections close once
    /// idle and say so on the answer in hand, and HTTP/2 connections are told to go
    /// (03 §10). A worker's sweep does this by itself once [`Proxy::drain`] has been called.
    pub fn drain(&self) {
        self.drain.start();
        // Every listener's, connection's and tunnel's drain too; one made later is started as
        // it is.
        let drains: Vec<Rc<Drain>> = self
            .validations
            .borrow()
            .iter()
            .map(|validation| Rc::clone(&validation.drain))
            .chain(self.listening.borrow().iter().map(Rc::clone))
            .chain(self.quic_listening.borrow().iter().map(Rc::clone))
            .chain(self.routes.borrow().values().map(Rc::clone))
            .collect();
        for drain in drains {
            drain.start();
        }
    }

    /// What a tunnel routed by `key` drains with besides its client's connection: the drain
    /// of its listener, route and upstream, which a reload that takes any of them away
    /// starts (03 §10). None, for a tunnel whose route has no key, is the worker's own.
    pub(super) fn route_drain(&self, key: Option<u64>) -> Rc<Drain> {
        let Some(key) = key else {
            return Rc::clone(&self.drain);
        };
        if let Some(drain) = self.routes.borrow().get(&key) {
            return Rc::clone(drain);
        }
        let drain = Rc::new(Drain::default());
        // A key the config in force no longer has — taken away while a WebSocket's
        // handshake was under way — is drained at once, as is one of a worker that drains.
        if self.drain.is_on() || !self.proxy.current.load().routed.holds(key) {
            drain.start();
            return drain;
        }
        self.routes.borrow_mut().insert(key, Rc::clone(&drain));
        drain
    }

    /// What a connection accepted on `listener` with `tls` drains with: the drain of the
    /// client validation it is accepted under (03 §3). The connection read the snapshot on
    /// this thread, no earlier than the worker last did, so a validation that does not hold
    /// for it is one a reload replaced, and the connections accepted under it drain now.
    pub(super) fn drain_for(&self, listener: usize, tls: Option<&Arc<Tls>>) -> Rc<Drain> {
        let (drain, replaced) = {
            let mut validations = self.validations.borrow_mut();
            let Some(validation) = validations.get_mut(listener) else {
                return Rc::clone(&self.drain);
            };
            let replaced = (!validation.holds_for(tls)).then(|| self.replace(validation, tls));
            (Rc::clone(&validation.drain), replaced)
        };
        // Started once nothing is borrowed: a waker may run what it wakes.
        if let Some(replaced) = replaced {
            replaced.start();
        }
        drain
    }

    /// Brings the validations and the routes up to the snapshot in force, once a reload has
    /// come: the connections of a listener whose client validation it replaced drain (03 §3),
    /// and those of one whose certificates alone changed do not; the tunnels of a listener,
    /// route and upstream it took away drain (03 §10); and the `udp` listeners are told
    /// (24 §5). For the sweep.
    pub(super) fn revalidate(&self) {
        let snapshot = self.proxy.current.load();
        if snapshot.generation == self.validated.get() {
            return;
        }
        self.validated.set(snapshot.generation);
        let mut replaced: Vec<Rc<Drain>> = {
            let mut validations = self.validations.borrow_mut();
            validations
                .iter_mut()
                .enumerate()
                .filter_map(|(listener, validation)| {
                    let tls = snapshot.tls.get(listener).and_then(Option::as_ref);
                    if validation.holds_for(tls) {
                        // The same front: what it served before is let go of.
                        validation.tls = tls.cloned();
                        return None;
                    }
                    Some(self.replace(validation, tls))
                })
                .collect()
        };
        // A route's drain no tunnel holds is let go of too; the next tunnel makes another.
        self.routes.borrow_mut().retain(|key, drain| {
            if !snapshot.routed.holds(*key) {
                replaced.push(Rc::clone(drain));
                return false;
            }
            Rc::strong_count(drain) > 1
        });
        replaced.push(self.reloaded.replace(Rc::default()));
        for drain in replaced {
            drain.start();
        }
    }

    /// Puts a validation for `tls` in the place of `validation`, and gives back the drain of
    /// the one replaced, for the caller to start once nothing is borrowed.
    fn replace(&self, validation: &mut Validation, tls: Option<&Arc<Tls>>) -> Rc<Drain> {
        let drain = Rc::new(Drain::default());
        // A worker that drains drains whatever it accepts from then on.
        if self.drain.is_on() {
            drain.start();
        }
        let replaced = Validation {
            tls: tls.cloned(),
            drain,
        };
        std::mem::replace(validation, replaced).drain
    }

    /// What is started the next time this worker's sweep finds a snapshot newer than the
    /// last it brought itself up to.
    pub(super) fn next_reload(&self) -> Rc<Drain> {
        Rc::clone(&self.reloaded.borrow())
    }

    /// Until this worker drains.
    pub async fn draining(&self) {
        self.drain.started().await;
    }

    /// Whether this worker drains.
    #[must_use]
    pub fn drains(&self) -> bool {
        self.drain.is_on()
    }

    /// Stops serving the listener whose slot is `slot`, taken away: its accepting ends,
    /// its HTTP/3 listener takes no new connection and ends once its last has, and its
    /// connections drain as at shutdown (03 §10).
    pub fn stop(&self, slot: usize) {
        let listening = self.listening.borrow().get(slot).map(Rc::clone);
        let quic = self.quic_listening.borrow().get(slot).map(Rc::clone);
        let replaced = {
            let mut validations = self.validations.borrow_mut();
            validations
                .get_mut(slot)
                .map(|validation| self.replace(validation, None))
        };
        // Started once nothing is borrowed: a waker may run what it wakes.
        for drain in listening.into_iter().chain(quic).chain(replaced) {
            drain.start();
        }
    }

    /// Stops serving HTTP/3 on the listener whose slot is `slot`, turned off: its HTTP/3
    /// listener takes no new connection, its QUIC connections drain as at shutdown, and it
    /// ends once its last has; its TCP connections are left alone (03 §10).
    pub fn stop_http3(&self, slot: usize) {
        let quic = self.quic_listening.borrow().get(slot).map(Rc::clone);
        if let Some(quic) = quic {
            quic.start();
        }
    }

    /// Readies `slot` for a listener that takes it, after one [`Worker::stop`] stopped: what
    /// it accepts on and serves HTTP/3 on from now on is stopped by drains of its own.
    pub fn open(&self, slot: usize) {
        Self::reopen(&self.listening, &self.drain, slot);
        self.open_http3(slot);
    }

    /// Readies `slot`'s HTTP/3 for a UDP socket opened after one [`Worker::stop_http3`]
    /// stopped.
    pub fn open_http3(&self, slot: usize) {
        Self::reopen(&self.quic_listening, &self.drain, slot);
    }

    /// Puts an undrained drain in `slot` of `drains`, or one already started if the worker
    /// drains, `worker`'s.
    fn reopen(drains: &RefCell<Vec<Rc<Drain>>>, worker: &Drain, slot: usize) {
        let drain = Rc::new(Drain::default());
        if worker.is_on() {
            drain.start();
        }
        if let Some(kept) = drains.borrow_mut().get_mut(slot) {
            *kept = drain;
        }
    }

    /// What stops the listener whose slot is `slot` accepting here: the worker's drain for
    /// a slot there is none of.
    pub(super) fn listening(&self, slot: usize) -> Rc<Drain> {
        self.listening
            .borrow()
            .get(slot)
            .map_or_else(|| Rc::clone(&self.drain), Rc::clone)
    }

    /// What stops the HTTP/3 listener of the listener whose slot is `slot` here, as
    /// [`Worker::listening`] says for its accepting.
    pub(super) fn quic_listening(&self, slot: usize) -> Rc<Drain> {
        self.quic_listening
            .borrow()
            .get(slot)
            .map_or_else(|| Rc::clone(&self.drain), Rc::clone)
    }

    /// The next connection on `socket`, the listener whose slot is `slot`'s, or `None` once
    /// this worker drains or the listener is taken away: either takes nothing new (03 §10).
    pub async fn accept(&self, slot: usize, socket: &TcpListener) -> Option<io::Result<TcpStream>> {
        // After a batch, everything else the worker has ready goes first: accepting all a
        // backlog holds would put a flood of new connections ahead of the requests of the
        // ones it has (03 §3).
        if self.accepted.get() >= self.limits.accept_batch {
            self.accepted.set(0);
            tokio::task::yield_now().await;
        }
        self.accepted.set(self.accepted.get() + 1);
        let accepted = self.while_listening(slot, poll_fn(|cx| socket.poll_accept(cx)));
        Some(accepted.await?.map(|(stream, _)| stream))
    }

    /// What `waited` gives, for the accepting of the listener whose slot is `slot`, or
    /// `None` once this worker drains or the listener is taken away. For room as for a
    /// connection: the listening socket goes with its accepting, and is to close at once
    /// then, however long the wait would have been (03 §10).
    pub async fn while_listening<T>(
        &self,
        slot: usize,
        waited: impl Future<Output = T>,
    ) -> Option<T> {
        let listening = self.listening(slot);
        let mut draining = pin!(listening.notified());
        let mut waited = pin!(waited);
        poll_fn(|cx| {
            if listening.poll_on(draining.as_mut(), cx).is_ready() {
                return Poll::Ready(None);
            }
            waited.as_mut().poll(cx).map(Some)
        })
        .await
    }

    /// Looks over the connections this worker is keeping, for as long as it runs.
    ///
    /// One sweep for the worker rather than a timer for every connection, and it is what
    /// clears out a destination that a reload took away and that nothing will ask for
    /// again ([13 §3](../../docs/13-http1-upstream.md)). It waits on the worker's timers
    /// too, beside the sweep. Spawned into the worker's `LocalSet` beside its listeners; a
    /// worker without it keeps what it should drop, and none of its deadlines ever comes.
    pub async fn maintain(self: Rc<Self>) {
        let mut timing = pin!(Rc::clone(&self.timers).run());
        let exporting = Rc::clone(&self);
        let mut exporting = pin!(exporting.export_spans());
        let mut sweeping = pin!(self.sweep());
        poll_fn(|context| {
            if let Poll::Ready(never) = timing.as_mut().poll(context) {
                match never {}
            }
            // Never over: it sends the worker's spans for as long as the worker runs.
            let _exporting = exporting.as_mut().poll(context);
            sweeping.as_mut().poll(context)
        })
        .await;
    }

    /// The sweep itself, for as long as the worker runs.
    async fn sweep(self: Rc<Self>) {
        let every = self.limits.sweep;
        loop {
            // Or at once, when the data plane is about to end and wants the access-log
            // records the worker holds.
            let finishing = {
                let mut slept = pin!(tokio::time::sleep(every));
                let mut asked = pin!(self.batches.asked_to_finish());
                poll_fn(|context| {
                    if asked.as_mut().poll(context).is_ready() {
                        return Poll::Ready(true);
                    }
                    slept.as_mut().poll(context).map(|()| false)
                })
                .await
            };
            self.look_over();
            if finishing {
                // The records are on their way by now, and the spans get what they can of
                // the same wait.
                self.last_spans().await;
                self.batches.finished();
            }
        }
    }

    /// One pass of the sweep: the date, a drain or reload to take up, the pools, blocks and
    /// slots to look over, the gauges to set, the access-log records to hand over and the
    /// spans to send.
    pub(super) fn look_over(&self) {
        self.date.set(HttpDate::from_unix(unix_now()));
        if self.proxy.draining.load(Ordering::Acquire) && !self.drain.is_on() {
            self.drain();
        }
        self.revalidate();
        // What it held before the sweep let go of anything: memory waiting on its last
        // piece to go is held until a sweep finds it free, and said after one it would
        // never show (14 §3).
        let sockets = self.charge_pod_sockets();
        let storage = self.blocks.borrow().storage().used();
        let unacked = self.unacked.charged();
        let unread = self.unread.charged();
        // Borrowed for the sweep and let go of before anything is waited on again.
        let swept = self.pool.borrow_mut().sweep(&self.limits);
        // And what a burst left parked of the blocks, down to what a quiet worker keeps.
        self.blocks.borrow_mut().sweep();
        self.slots.sweep();
        self.h2.sweep();
        let metrics = &self.proxy.metrics;
        for _discarded in 0..swept {
            metrics.socket(Socket::Discarded);
        }
        // What this worker holds at the moment it last looked. A sweep already walks
        // everything these ask about, so nothing is counted on the request path for
        // them ([13 §7](../../docs/13-http1-upstream.md)).
        metrics.worker().holding(
            &self.said,
            self.places.held(),
            self.idle_connections(),
            storage,
            unacked,
            unread,
            sockets,
            self.unacked.waits(),
        );
        self.let_go_of_old_limits();
        if let Some((_, limiter)) = &*self.sync_limiter.borrow() {
            limiter.forget_given_up();
        }
        // And its rate limiter's keys, none when it has none (06 §8).
        let usage = match (&*self.limiter.borrow(), &*self.local_limiter.borrow()) {
            (Some((_, limiter)), _) => limiter.usage(),
            (None, Some((_, local))) => local.usage(),
            // The synchronous mode's own buckets, said by the first worker alone.
            (None, None) => match &*self.sync_limiter.borrow() {
                Some((_, limiter)) if self.position == 0 => limiter.usage(),
                _ => Usage::default(),
            },
        };
        metrics.limiter().holding(&self.limiter_said, usage);
        // What its listeners logged since the last sweep goes to be written, so that a
        // quiet worker holds no record for longer than a sweep (21 §4).
        self.batches.hand_over(&self.proxy.logs);
        // And its sampled requests' spans, for the same reason (08 §3).
        self.send_spans();
    }

    /// Charges this worker's part of what the pod's sockets hold past what every worker
    /// charges for its sockets, which the first worker reads (03 §9): past the limit if need
    /// be, for the kernel holds it already, and given back as it falls. Says what it
    /// charges: nothing where the pod's socket memory is not counted.
    fn charge_pod_sockets(&self) -> usize {
        let Some(sockets) = self.connections.as_ref().and_then(|loads| loads.sockets()) else {
            return 0;
        };
        let position = usize::from(self.position);
        let own = self.unacked.charged().saturating_add(self.unread.charged());
        sockets.charges(position, own);
        if position == 0 {
            sockets.read();
        }
        let part = sockets.part(position);
        let mut charged = self.sockets.borrow_mut();
        let held = charged.bytes();
        if part > held {
            charged.grow_past(part - held);
        } else {
            charged.shrink(held - part);
        }
        part
    }

    /// How many connections this worker is keeping. For tests and, later, a gauge.
    #[must_use]
    pub fn idle_connections(&self) -> usize {
        self.pool.borrow().idle()
    }

    /// How many HTTP/2 connections to upstreams this worker has, open or being opened.
    /// For tests and, later, a gauge.
    #[must_use]
    pub fn h2_connections(&self) -> usize {
        self.h2.connections()
    }

    /// Takes a place among the exchanges this worker has in hand for one with `upstream`,
    /// if one is going to it: none once every place is held, and none for an upstream that
    /// holds its fair share once the worker is short of them
    /// ([03 §9](../../docs/03-data-plane.md)). `alone` says the config it was directed by
    /// has no other upstream.
    ///
    /// Nothing waits here. A request arriving at a worker that is already full is
    /// answered, because holding it would cost the very memory the bound is for.
    pub(super) fn admit(
        &self,
        upstream: &balancing::Upstream,
        alone: bool,
    ) -> Result<Admitted, Answer> {
        match self.places.take(upstream.places(), alone) {
            Ok(place) => Ok(Admitted {
                _place: place,
                counted: None,
            }),
            Err(Refused::Full) => Err(Answer::TooBusy),
            Err(Refused::OverShare) => Err(Answer::OverShare),
        }
    }

    /// What this worker serves: the data plane the whole process shares.
    #[must_use]
    pub fn proxy(&self) -> &Arc<Proxy> {
        &self.proxy
    }
}
