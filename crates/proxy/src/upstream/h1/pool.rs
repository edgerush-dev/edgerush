//! The connections a worker keeps to the upstreams it has spoken to.
//!
//! One pool per worker, and it never leaves that worker: a connection is a thing with a
//! state, and a state shared between threads is a state two requests can be half way
//! through at once. Nothing here parses HTTP or chooses a backend; it holds sockets and
//! says whether one may be handed out ([13 §1](../../../docs/13-http1-upstream.md)).
//!
//! **A connection is taken out, not borrowed.** What [`Pool::take`] hands over is gone
//! from the pool, so there is no arrangement under which two exchanges could be given the
//! same socket. Putting one back is something a caller does on purpose and only when it
//! has earned it; a socket that is simply dropped is a connection closed, which is what
//! should become of one whose state nobody knows. One let go of in good order — too old,
//! idle too long, its destination gone, or one too many — is closed as [`Close`] says.

use super::H1Limits;
use crate::upstream::destination::ReuseIdentity;
use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::rc::{Rc, Weak};
use std::sync::Arc;
use tokio::time::Instant;

/// How a connection let go of in good order is closed: by the pool, or after an exchange
/// that finished with nothing owing ([13 §6](../../../docs/13-http1-upstream.md)). Over
/// TLS with a closure alert first — RFC 9112 §9.8: "Clients MUST send a closure alert
/// before closing the connection" — tried once and never waited for, as HAProxy and Envoy
/// close. A connection dropped part way through something is reset (03 §9).
pub trait Close {
    /// Closes it.
    fn close(self);

    /// Says whether it sits idle, kept: dropped while it does — the pool let go of with its
    /// worker — it is closed in order, there being nothing owing on it; dropped once taken
    /// out for an exchange, and before the exchange closes it or puts it back, it is reset.
    fn idle(&self, _idle: bool) {}
}

/// A connection nobody is using, and what is known about it.
#[derive(Debug)]
struct Idle<S> {
    socket: S,
    /// The destination it was opened to. Held here so that a sweep can see for itself
    /// that the destination is gone, rather than being told.
    identity: Arc<ReuseIdentity>,
    /// When it was opened, which bounds how long it may go on being reused however busy
    /// it is: an old connection has had more chances to have quietly stopped working.
    opened: Instant,
    /// When it was last put back.
    since: Instant,
}

/// Where a kept connection sits in the two orders it is in, each running from the one put
/// back before it to the one put back after: the worker's, across destinations, and its
/// destination's alone.
#[derive(Debug)]
struct Slot<S> {
    /// The connection; none while the slot is vacant.
    idle: Option<Idle<S>>,
    older: Option<usize>,
    newer: Option<usize>,
    /// The same, among its destination's.
    below: Option<usize>,
    above: Option<usize>,
}

/// The two ends of one order, and how many are in it.
#[derive(Debug, Default, Clone, Copy)]
struct Ends {
    oldest: Option<usize>,
    newest: Option<usize>,
    len: usize,
}

/// The idle connections of one worker.
///
/// Each destination's are filed under its key and nothing else — not an address, not a
/// position in a config ([`ReuseIdentity`]) — and taken newest first. A connection coming
/// back to a pool without room for it is kept, and the oldest is let go of instead: the
/// destination's own, where that destination holds as many as it may, else the worker's,
/// whichever destination it is for. Kept in the two orders together, so that taking one
/// out, putting one back and letting the oldest go each cost the same however many are
/// kept, and the connections a burst left behind, unused under the ones taken and put
/// back, are the ones that time out.
#[derive(Debug)]
pub struct Pool<S> {
    /// Every connection kept, and the vacant slots of ones gone, which the next one put
    /// back takes, so that a busy destination's take and put allocate nothing.
    slots: Vec<Slot<S>>,
    vacant: Vec<usize>,
    /// Each destination's order. One left empty stays until the sweep, for the
    /// connection that comes back: a busy destination's is empty between nearly every
    /// take and put.
    destinations: HashMap<u64, Ends, BuildHasherDefault<Keyed>>,
    /// The worker's order.
    all: Ends,
}

impl<S> Default for Pool<S> {
    fn default() -> Self {
        Self {
            slots: Vec::new(),
            vacant: Vec::new(),
            destinations: HashMap::default(),
            all: Ends::default(),
        }
    }
}

impl<S: Close> Pool<S> {
    /// A connection for `identity` that is fit to be used again, and when it was opened.
    ///
    /// The time it was opened travels with it, because a connection that started its age
    /// again on every reuse would have no age at all: one in steady use would go on being
    /// trusted for ever, which is the one case the bound is there for.
    ///
    /// Anything found to be too old or too long idle is dropped rather than handed out,
    /// and so is everything held for a destination that is gone: a config can change
    /// while a connection sits here.
    pub fn take(&mut self, identity: &ReuseIdentity, limits: &H1Limits) -> Option<(S, Instant)> {
        if identity.is_retired() {
            self.forget(identity.key());
            return None;
        }
        let now = Instant::now();
        // Newest first: the one put back last is the one most recently known to work.
        while let Some(at) = self.destinations.get(&identity.key())?.newest {
            let connection = self.remove(at)?;
            if is_fit(&connection, now, limits) {
                connection.socket.idle(false);
                return Some((connection.socket, connection.opened));
            }
            connection.socket.close();
        }
        None
    }

    /// Puts a connection back, if it is still worth keeping, letting the oldest go where
    /// there is no room for it.
    ///
    /// Gives it back when it is not worth keeping, or bounds of none leave no room to
    /// make: a connection the pool will not hold is one the caller must close, and saying
    /// so is how it comes to be closed rather than leaked.
    pub fn put(
        &mut self,
        identity: &Arc<ReuseIdentity>,
        socket: S,
        opened: Instant,
        limits: &H1Limits,
    ) -> Option<S> {
        let now = Instant::now();
        if identity.is_retired() || now.saturating_duration_since(opened) >= limits.max_age {
            return Some(socket);
        }
        if limits.idle_per_destination == 0 || limits.idle_total == 0 {
            return Some(socket);
        }
        let key = identity.key();
        while let Some(ends) = self.destinations.get(&key).copied()
            && ends.len >= limits.idle_per_destination
        {
            if !self.let_go(ends.oldest) {
                return Some(socket);
            }
        }
        while self.all.len >= limits.idle_total {
            if !self.let_go(self.all.oldest) {
                return Some(socket);
            }
        }
        socket.idle(true);
        self.push(
            key,
            Idle {
                socket,
                identity: Arc::clone(identity),
                opened,
                since: now,
            },
        );
        None
    }

    /// Drops what is no longer worth keeping: connections idle too long, connections too
    /// old, and everything held for a destination that a config no longer has.
    ///
    /// One sweep for the whole worker rather than a timer per connection, and it is what
    /// clears out a destination that stopped receiving traffic the moment it went. It also
    /// gives back the room a burst left: slots mostly vacant are made again for what is
    /// still kept.
    pub fn sweep(&mut self, limits: &H1Limits) -> usize {
        let now = Instant::now();
        let before = self.all.len;
        let mut next = self.all.oldest;
        while let Some(at) = next {
            let Some(slot) = self.slots.get(at) else {
                break;
            };
            next = slot.newer;
            let stale = slot.idle.as_ref().is_none_or(|connection| {
                connection.identity.is_retired() || !is_fit(connection, now, limits)
            });
            if stale && let Some(connection) = self.remove(at) {
                connection.socket.close();
            }
        }
        self.destinations.retain(|_, ends| ends.len > 0);
        self.compact();
        before - self.all.len
    }

    /// Closes the longest kept idle connection of the worker's, to give its open file to
    /// a socket the worker has none for (03 §9); says whether there was one.
    pub fn close_one(&mut self) -> bool {
        self.let_go(self.all.oldest)
    }

    /// How many connections are idle here.
    pub fn idle(&self) -> usize {
        self.all.len
    }

    /// Throws away everything held for a destination, and its order with it, so that the
    /// churn of many reloads cannot leave a map full of nothing.
    fn forget(&mut self, key: u64) {
        while let Some(at) = self.destinations.get(&key).and_then(|ends| ends.newest) {
            if !self.let_go(Some(at)) {
                break;
            }
        }
        self.destinations.remove(&key);
    }

    /// Closes the connection at `at`; says whether there was one.
    fn let_go(&mut self, at: Option<usize>) -> bool {
        match at.and_then(|at| self.remove(at)) {
            Some(connection) => {
                connection.socket.close();
                true
            }
            None => false,
        }
    }
}

impl<S> Pool<S> {
    /// Keeps `idle` as the newest of the worker's and of its destination's.
    fn push(&mut self, key: u64, idle: Idle<S>) {
        let ends = self.destinations.entry(key).or_default();
        let (below, older) = (ends.newest, self.all.newest);
        let slot = Slot {
            idle: Some(idle),
            older,
            newer: None,
            below,
            above: None,
        };
        let at = match self.vacant.pop() {
            Some(at) if at < self.slots.len() => {
                self.slots[at] = slot;
                at
            }
            _ => {
                self.slots.push(slot);
                self.slots.len() - 1
            }
        };
        if let Some(below) = below.and_then(|below| self.slots.get_mut(below)) {
            below.above = Some(at);
        }
        if let Some(older) = older.and_then(|older| self.slots.get_mut(older)) {
            older.newer = Some(at);
        }
        ends.newest = Some(at);
        ends.oldest.get_or_insert(at);
        ends.len += 1;
        self.all.newest = Some(at);
        self.all.oldest.get_or_insert(at);
        self.all.len += 1;
    }

    /// Takes the connection at `at` out of both orders, leaving its slot vacant.
    fn remove(&mut self, at: usize) -> Option<Idle<S>> {
        let slot = self.slots.get_mut(at)?;
        let idle = slot.idle.take()?;
        let (older, newer, below, above) = (
            slot.older.take(),
            slot.newer.take(),
            slot.below.take(),
            slot.above.take(),
        );
        match older.and_then(|older| self.slots.get_mut(older)) {
            Some(older) => older.newer = newer,
            None => self.all.oldest = newer,
        }
        match newer.and_then(|newer| self.slots.get_mut(newer)) {
            Some(newer) => newer.older = older,
            None => self.all.newest = older,
        }
        self.all.len = self.all.len.saturating_sub(1);
        if let Some(ends) = self.destinations.get_mut(&idle.identity.key()) {
            match below.and_then(|below| self.slots.get_mut(below)) {
                Some(below) => below.above = above,
                None => ends.oldest = above,
            }
            match above.and_then(|above| self.slots.get_mut(above)) {
                Some(above) => above.below = below,
                None => ends.newest = below,
            }
            ends.len = ends.len.saturating_sub(1);
        }
        self.vacant.push(at);
        Some(idle)
    }

    /// Makes the slots again for what is kept, once more than half of them are vacant,
    /// so that the room a burst needed is not held for ever after it.
    fn compact(&mut self) {
        if self.vacant.len() * 2 <= self.slots.len() {
            return;
        }
        let mut slots = std::mem::replace(&mut self.slots, Vec::with_capacity(self.all.len));
        let mut next = self.all.oldest;
        self.vacant = Vec::new();
        self.all = Ends::default();
        self.destinations
            .values_mut()
            .for_each(|ends| *ends = Ends::default());
        // Oldest first, so both orders come out as they were.
        while let Some(slot) = next.and_then(|at| slots.get_mut(at)) {
            next = slot.newer;
            if let Some(idle) = slot.idle.take() {
                self.push(idle.identity.key(), idle);
            }
        }
    }
}

/// Hashes a destination's key, which is a number this process handed out and not anything a
/// client or a config chose, so no key can be picked to collide with others and a keyed
/// hash would buy nothing for what it costs on every take and put. One multiplication by
/// the golden ratio spreads keys that are neighbours over the high bits as well as the low
/// ones, which the map sorts by too.
#[derive(Debug, Default)]
struct Keyed(u64);

impl Hasher for Keyed {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write_u64(&mut self, key: u64) {
        self.0 = (self.0 ^ key).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }

    // Only keys are hashed here, which come as a `u64`; anything else still hashes.
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_u64(u64::from(byte));
        }
    }
}

/// A connection taken out of a pool, or newly opened, for the length of one exchange.
///
/// While this holds it the pool does not, so no arrangement gives two exchanges the same
/// socket. Dropping it closes the connection: a lease let go of rather than finished is
/// one whose connection is in a state nobody knows, and the only way back is
/// [`Lease::keep`], which wants the proof that an exchange finished.
///
/// The handle on the pool is a weak one, so a lease outliving the worker it came from
/// does not keep that worker's pool alive; it simply has nowhere to put its connection
/// back, and closes it.
#[derive(Debug)]
pub struct Lease<S> {
    #[cfg_attr(
        not(any(test, feature = "fuzzing")),
        expect(
            dead_code,
            reason = "a lease holds a socket only in the pool's own tests; one in use holds none"
        )
    )]
    socket: Option<S>,
    identity: Arc<ReuseIdentity>,
    opened: Instant,
    pool: Weak<RefCell<Pool<S>>>,
}

impl<S> Lease<S> {
    /// A lease on a connection that is in use elsewhere — inside an exchange, or inside
    /// the body of the answer it is reading. It holds no connection itself; what it holds
    /// is where the one being used came from and where it may go back to.
    pub fn in_use(
        identity: Arc<ReuseIdentity>,
        opened: Instant,
        pool: &Rc<RefCell<Pool<S>>>,
    ) -> Self {
        Self {
            socket: None,
            identity,
            opened,
            pool: Rc::downgrade(pool),
        }
    }

    /// A lease on `socket`, which was opened to `identity` at `opened`.
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn new(
        socket: S,
        identity: Arc<ReuseIdentity>,
        opened: Instant,
        pool: &Rc<RefCell<Pool<S>>>,
    ) -> Self {
        Self {
            socket: Some(socket),
            identity,
            opened,
            pool: Rc::downgrade(pool),
        }
    }

    /// The connection, taken out for the length of an exchange. The lease stays behind
    /// to say where it came from and where it may go back to; whatever becomes of it in
    /// the meantime, only [`Lease::keep`] puts one back.
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn take_socket(&mut self) -> Option<S> {
        self.socket.take()
    }
}

impl<S: Close> Lease<S> {
    /// Puts a connection back, given the proof that an exchange finished with nothing
    /// owing. The pool may still refuse it — for being one too many, or too old — and
    /// then it is closed here, which is what refusing it means.
    pub fn keep(self, socket: S, limits: &H1Limits) {
        let Some(pool) = self.pool.upgrade() else {
            // The worker has gone. There is nowhere to put this, and holding it would
            // only keep a socket open that nobody will ever come for.
            socket.close();
            return;
        };
        let refused = pool
            .borrow_mut()
            .put(&self.identity, socket, self.opened, limits);
        if let Some(refused) = refused {
            refused.close();
        }
    }
}

/// Whether a connection is still worth handing out: not too long idle, and not so old
/// that it has had more chances to have quietly stopped working than is worth the risk.
fn is_fit<S>(connection: &Idle<S>, now: Instant, limits: &H1Limits) -> bool {
    now.saturating_duration_since(connection.since) < limits.idle_timeout
        && now.saturating_duration_since(connection.opened) < limits.max_age
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream::destination::{Destinations, Keys};
    use edgerush_config::{Config, compile};
    use std::time::Duration;

    thread_local! {
        /// The tests' connections closed in good order on this thread, each test's on its
        /// own.
        static CLOSED: RefCell<Vec<i32>> = const { RefCell::new(Vec::new()) };
        /// What the tests' connections on this thread were told of sitting idle, in order.
        static IDLE: RefCell<Vec<(i32, bool)>> = const { RefCell::new(Vec::new()) };
    }

    /// The tests' connections are numbers, and closing one, or telling it it sits idle or
    /// not, notes it.
    impl Close for i32 {
        fn close(self) {
            CLOSED.with_borrow_mut(|closed| closed.push(self));
        }

        fn idle(&self, idle: bool) {
            IDLE.with_borrow_mut(|told| told.push((*self, idle)));
        }
    }

    /// The connections closed in good order since this was last asked.
    fn closed() -> Vec<i32> {
        CLOSED.take()
    }

    /// Destinations for the named upstreams, each with the addresses given.
    fn destinations(upstreams: &[(&str, &[&str])], keys: &Keys) -> Destinations {
        let mut yaml = String::from("listeners: {}\nroutes: []\nupstreams:\n");
        for (name, addresses) in upstreams {
            let listed: Vec<String> = addresses.iter().map(|a| format!("\"{a}\"")).collect();
            yaml += &format!(
                "  {name}: {{ load_balancer: p2c, endpoints: {{ listed: [{}] }} }}\n",
                listed.join(", ")
            );
        }
        let config: Config = serde_saphyr::from_str(&yaml).unwrap();
        Destinations::reconcile(
            &compile(&config).unwrap(),
            &Destinations::default(),
            keys,
            &[],
        )
    }

    /// One destination, for the tests that only need one.
    fn one(keys: &Keys) -> (Destinations, Arc<ReuseIdentity>) {
        let destinations = destinations(&[("web", &["127.0.0.1:1"])], keys);
        let identity = Arc::clone(destinations.at(0, 0).unwrap());
        (destinations, identity)
    }

    /// Keys handed out one after another land apart in both the bits the map files by and
    /// the ones it tells entries apart with, so neighbours neither share buckets nor look
    /// alike to its probe.
    #[test]
    fn neighbouring_keys_hash_apart() {
        let hashes: Vec<u64> = (0..128u64)
            .map(|key| {
                let mut hasher = Keyed::default();
                hasher.write_u64(key);
                hasher.finish()
            })
            .collect();
        let low: std::collections::HashSet<u64> = hashes.iter().map(|hash| hash & 127).collect();
        let high: std::collections::HashSet<u64> = hashes.iter().map(|hash| hash >> 57).collect();
        assert_eq!(low.len(), 128);
        assert!(high.len() >= 100, "{}", high.len());
    }

    /// A destination's order outlives a moment of being empty, and the slot its
    /// connection left is the one the next takes, so a busy destination's take and put
    /// make nothing new. The sweep is what takes an empty order away.
    #[tokio::test(start_paused = true)]
    async fn an_emptied_destination_is_kept_until_the_sweep() {
        let keys = Keys::default();
        let (_held, identity) = one(&keys);
        let limits = H1Limits::default();
        let mut pool = Pool::default();

        pool.put(&identity, 7, Instant::now(), &limits);
        assert_eq!(pool.take(&identity, &limits).map(|(s, _)| s), Some(7));
        let ends = pool
            .destinations
            .get(&identity.key())
            .expect("the order went");
        assert_eq!(ends.len, 0);
        assert!(pool.put(&identity, 8, Instant::now(), &limits).is_none());
        assert_eq!(pool.slots.len(), 1, "the vacant slot was not taken again");
        assert_eq!(pool.take(&identity, &limits).map(|(s, _)| s), Some(8));

        assert_eq!(pool.sweep(&limits), 0);
        assert!(
            pool.destinations.is_empty(),
            "the sweep left an empty order"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_put_back_is_the_one_taken_out() {
        let keys = Keys::default();
        let (_held, identity) = one(&keys);
        let limits = H1Limits::default();
        let mut pool = Pool::default();

        assert!(pool.put(&identity, 7, Instant::now(), &limits).is_none());
        assert_eq!(pool.idle(), 1);
        assert_eq!(pool.take(&identity, &limits).map(|(s, _)| s), Some(7));
        assert_eq!(pool.idle(), 0, "it was left in as well as handed out");
    }

    /// A connection kept is told it sits idle, so that dropped there, with its worker, it
    /// is closed in order; taken out for an exchange, it is told it no longer does, so that
    /// dropped part way through the exchange it is reset (03 §9). One the pool refuses is
    /// told nothing: the caller closes it.
    #[tokio::test(start_paused = true)]
    async fn a_connection_kept_is_told_it_sits_idle_until_it_is_taken_out() {
        let keys = Keys::default();
        let (_held, identity) = one(&keys);
        let limits = H1Limits::default();
        let mut pool = Pool::default();

        assert!(pool.put(&identity, 7, Instant::now(), &limits).is_none());
        assert_eq!(IDLE.take(), [(7, true)]);
        assert_eq!(pool.take(&identity, &limits).map(|(s, _)| s), Some(7));
        assert_eq!(IDLE.take(), [(7, false)]);
        let opened = Instant::now();
        tokio::time::advance(limits.max_age).await;
        assert_eq!(pool.put(&identity, 8, opened, &limits), Some(8));
        assert_eq!(IDLE.take(), []);
    }

    /// Taken out and not borrowed: what is handed out is gone from the pool, so there is
    /// no arrangement under which a second exchange could be given the same socket.
    #[tokio::test(start_paused = true)]
    async fn a_connection_handed_out_is_not_handed_out_again() {
        let keys = Keys::default();
        let (_held, identity) = one(&keys);
        let limits = H1Limits::default();
        let mut pool = Pool::default();

        pool.put(&identity, 1, Instant::now(), &limits);
        assert_eq!(pool.take(&identity, &limits).map(|(s, _)| s), Some(1));
        assert!(pool.take(&identity, &limits).is_none());
    }

    /// The destination is the key, and nothing else is. Two upstreams at one address do
    /// not share what either of them opened.
    #[tokio::test(start_paused = true)]
    async fn connections_are_not_shared_between_destinations() {
        let keys = Keys::default();
        let held = destinations(
            &[("one", &["127.0.0.1:1"]), ("two", &["127.0.0.1:1"])],
            &keys,
        );
        let (first, second) = (
            Arc::clone(held.at(0, 0).unwrap()),
            Arc::clone(held.at(1, 0).unwrap()),
        );
        let limits = H1Limits::default();
        let mut pool = Pool::default();

        pool.put(&first, 1, Instant::now(), &limits);
        assert_eq!(first.address(), second.address());
        assert!(pool.take(&second, &limits).is_none(), "one's went to two");
        assert_eq!(pool.take(&first, &limits).map(|(s, _)| s), Some(1));
    }

    /// A destination holding as many as it may lets its oldest go for the one coming
    /// back, which is the one most recently known to work.
    #[tokio::test(start_paused = true)]
    async fn no_more_are_kept_for_one_destination_than_are_allowed() {
        let keys = Keys::default();
        let (_held, identity) = one(&keys);
        let limits = H1Limits {
            idle_per_destination: 2,
            ..H1Limits::default()
        };
        let mut pool = Pool::default();

        assert!(pool.put(&identity, 1, Instant::now(), &limits).is_none());
        assert!(pool.put(&identity, 2, Instant::now(), &limits).is_none());
        assert!(pool.put(&identity, 3, Instant::now(), &limits).is_none());
        assert_eq!(closed(), [1], "the oldest was not the one let go");
        assert_eq!(pool.idle(), 2);
        assert_eq!(pool.take(&identity, &limits).map(|(s, _)| s), Some(3));
        assert_eq!(pool.take(&identity, &limits).map(|(s, _)| s), Some(2));
    }

    /// A worker holding as many as it may lets its oldest go, whichever destination that
    /// is for: connections a burst left to one destination do not keep another's out.
    #[tokio::test(start_paused = true)]
    async fn no_more_are_kept_by_one_worker_than_are_allowed() {
        let keys = Keys::default();
        let held = destinations(&[("a", &["127.0.0.1:1"]), ("b", &["127.0.0.1:2"])], &keys);
        let limits = H1Limits {
            idle_total: 2,
            ..H1Limits::default()
        };
        let mut pool = Pool::default();
        let (first, second) = (
            Arc::clone(held.at(0, 0).unwrap()),
            Arc::clone(held.at(1, 0).unwrap()),
        );

        pool.put(&first, 1, Instant::now(), &limits);
        pool.put(&second, 2, Instant::now(), &limits);
        assert!(pool.put(&second, 3, Instant::now(), &limits).is_none());
        assert_eq!(closed(), [1], "the oldest was not the one let go");
        assert_eq!(pool.idle(), 2);
        assert!(pool.take(&first, &limits).is_none());
    }

    /// The worker's oldest is the oldest across destinations, taken and put back ones in
    /// between, and not the oldest of whichever destination comes first.
    #[tokio::test(start_paused = true)]
    async fn the_oldest_goes_whichever_destination_it_is_for() {
        let keys = Keys::default();
        let held = destinations(
            &[
                ("a", &["127.0.0.1:1"]),
                ("b", &["127.0.0.1:2"]),
                ("c", &["127.0.0.1:3"]),
            ],
            &keys,
        );
        let at = |upstream| Arc::clone(held.at(upstream, 0).unwrap());
        let (a, b, c) = (at(0), at(1), at(2));
        let limits = H1Limits {
            idle_total: 3,
            ..H1Limits::default()
        };
        let mut pool = Pool::default();

        pool.put(&a, 1, Instant::now(), &limits);
        pool.put(&b, 2, Instant::now(), &limits);
        pool.put(&a, 3, Instant::now(), &limits);
        // Taken and put back: now the newest, where it was older than a's 3.
        let (two, opened) = pool.take(&b, &limits).unwrap();
        pool.put(&b, two, opened, &limits);

        pool.put(&c, 4, Instant::now(), &limits);
        pool.put(&c, 5, Instant::now(), &limits);
        assert_eq!(closed(), [1, 3]);
        assert_eq!(pool.take(&b, &limits).map(|(s, _)| s), Some(2));
        assert_eq!(pool.take(&c, &limits).map(|(s, _)| s), Some(5));
        assert_eq!(pool.take(&c, &limits).map(|(s, _)| s), Some(4));
        assert_eq!(pool.idle(), 0);
    }

    /// Bounds of none keep none, with nothing to let go of to make room: the one coming
    /// back is handed back, for the caller to close.
    #[tokio::test(start_paused = true)]
    async fn bounds_of_none_keep_none() {
        let keys = Keys::default();
        let (_held, identity) = one(&keys);
        let mut pool = Pool::default();

        for limits in [
            H1Limits {
                idle_per_destination: 0,
                ..H1Limits::default()
            },
            H1Limits {
                idle_total: 0,
                ..H1Limits::default()
            },
        ] {
            assert_eq!(pool.put(&identity, 1, Instant::now(), &limits), Some(1));
            assert_eq!(pool.idle(), 0);
        }
    }

    /// Room among the open files is made by closing the worker's longest kept idle
    /// connection, whichever destination it is for (03 §9).
    #[tokio::test(start_paused = true)]
    async fn room_among_the_files_is_made_by_the_oldest() {
        let keys = Keys::default();
        let held = destinations(&[("a", &["127.0.0.1:1"]), ("b", &["127.0.0.1:2"])], &keys);
        let (a, b) = (
            Arc::clone(held.at(0, 0).unwrap()),
            Arc::clone(held.at(1, 0).unwrap()),
        );
        let limits = H1Limits::default();
        let mut pool = Pool::default();

        pool.put(&a, 1, Instant::now(), &limits);
        pool.put(&b, 2, Instant::now(), &limits);
        pool.put(&a, 3, Instant::now(), &limits);
        assert!(pool.close_one());
        assert!(pool.close_one());
        assert_eq!(closed(), [1, 2]);
        assert_eq!(pool.take(&a, &limits).map(|(s, _)| s), Some(3));
        assert!(!pool.close_one(), "closed one where there was none");
    }

    /// The sweep takes connections out of the middle of both orders and leaves the rest
    /// in them as they were, and gives back the slots a burst left vacant.
    #[tokio::test(start_paused = true)]
    async fn the_sweep_leaves_both_orders_whole() {
        let keys = Keys::default();
        let held = destinations(&[("a", &["127.0.0.1:1"]), ("b", &["127.0.0.1:2"])], &keys);
        let (a, b) = (
            Arc::clone(held.at(0, 0).unwrap()),
            Arc::clone(held.at(1, 0).unwrap()),
        );
        let limits = H1Limits::default();
        let mut pool = Pool::default();

        // A burst's worth for a, idle from the start.
        for socket in 10..20 {
            pool.put(&a, socket, Instant::now(), &limits);
        }
        tokio::time::sleep(limits.idle_timeout / 2).await;
        pool.put(&a, 1, Instant::now(), &limits);
        pool.put(&b, 2, Instant::now(), &limits);
        pool.put(&a, 3, Instant::now(), &limits);
        tokio::time::sleep(limits.idle_timeout / 2).await;

        assert_eq!(pool.sweep(&limits), 10);
        assert_eq!(closed(), (10..20).collect::<Vec<_>>());
        assert!(pool.slots.len() < 13, "the burst's slots were kept");
        // The worker's order is 1, 2, 3; a's is 1, 3.
        assert!(pool.close_one());
        assert_eq!(closed(), [1]);
        assert_eq!(pool.take(&a, &limits).map(|(s, _)| s), Some(3));
        assert!(pool.take(&a, &limits).is_none());
        assert_eq!(pool.take(&b, &limits).map(|(s, _)| s), Some(2));
    }

    #[tokio::test(start_paused = true)]
    async fn one_that_has_been_idle_too_long_is_not_handed_out() {
        let keys = Keys::default();
        let (_held, identity) = one(&keys);
        let limits = H1Limits::default();
        let mut pool = Pool::default();

        pool.put(&identity, 1, Instant::now(), &limits);
        tokio::time::sleep(limits.idle_timeout * 2).await;
        assert!(pool.take(&identity, &limits).is_none());
        assert_eq!(
            pool.idle(),
            0,
            "it was dropped rather than left to be found again"
        );
        assert_eq!(closed(), [1], "not closed in good order");
    }

    /// Age bounds a connection however busy it is: one in constant use is still a
    /// connection that has had a long time to have quietly stopped working.
    #[tokio::test(start_paused = true)]
    async fn one_that_is_too_old_is_not_handed_out_however_lately_it_was_used() {
        let keys = Keys::default();
        let (_held, identity) = one(&keys);
        let limits = H1Limits::default();
        let mut pool = Pool::default();
        let opened = Instant::now();

        tokio::time::sleep(limits.max_age * 2).await;
        // Put back this very moment, and still too old to be kept.
        assert_eq!(pool.put(&identity, 1, opened, &limits), Some(1));
        assert_eq!(pool.idle(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_is_kept_for_a_destination_that_is_gone() {
        let keys = Keys::default();
        let (held, identity) = one(&keys);
        let limits = H1Limits::default();
        let mut pool = Pool::default();

        pool.put(&identity, 1, Instant::now(), &limits);
        // A config without it.
        let _after = Destinations::reconcile(
            &compile(
                &serde_saphyr::from_str::<Config>("listeners: {}\nroutes: []\nupstreams: {}")
                    .unwrap(),
            )
            .unwrap(),
            &held,
            &keys,
            &[],
        );
        assert!(identity.is_retired());

        assert!(pool.take(&identity, &limits).is_none());
        assert_eq!(pool.idle(), 0, "a retired destination kept its connections");
        assert_eq!(closed(), [1], "not closed in good order");
        assert_eq!(pool.put(&identity, 2, Instant::now(), &limits), Some(2));
    }

    /// A destination that stops receiving traffic has nobody to notice it went, so the
    /// sweep is what clears it out. The destination is really retired here, by a config
    /// that no longer has it, rather than the test saying so.
    #[tokio::test(start_paused = true)]
    async fn the_sweep_clears_out_what_nobody_will_come_back_for() {
        let keys = Keys::default();
        let held = destinations(&[("a", &["127.0.0.1:1"]), ("b", &["127.0.0.1:2"])], &keys);
        let limits = H1Limits::default();
        let mut pool = Pool::default();
        let (staying, going) = (
            Arc::clone(held.at(0, 0).unwrap()),
            Arc::clone(held.at(1, 0).unwrap()),
        );
        pool.put(&staying, 1, Instant::now(), &limits);
        pool.put(&going, 2, Instant::now(), &limits);

        // A config with only `a` in it, which retires `b`.
        let _after = Destinations::reconcile(
            &compile(
                &serde_saphyr::from_str::<Config>(
                    "listeners: {}\nroutes: []\nupstreams:\n  a: { load_balancer: p2c, endpoints: { listed: [\"127.0.0.1:1\"] } }\n",
                )
                .unwrap(),
            )
            .unwrap(),
            &held,
            &keys,
            &[],
        );
        assert!(going.is_retired());
        assert!(!staying.is_retired());

        assert_eq!(pool.sweep(&limits), 1);
        assert_eq!(pool.idle(), 1);
        assert_eq!(closed(), [2], "not closed in good order");
        assert_eq!(pool.take(&staying, &limits).map(|(s, _)| s), Some(1));
    }

    #[tokio::test(start_paused = true)]
    async fn the_sweep_clears_out_what_has_gone_stale() {
        let keys = Keys::default();
        let (_held, identity) = one(&keys);
        let limits = H1Limits::default();
        let mut pool = Pool::default();

        pool.put(&identity, 1, Instant::now(), &limits);
        tokio::time::sleep(limits.idle_timeout * 2).await;
        assert_eq!(pool.sweep(&limits), 1);
        assert_eq!(pool.idle(), 0);
        assert_eq!(closed(), [1], "not closed in good order");
    }

    /// Reload after reload leaves no trace: a bucket with nothing in it is a bucket that
    /// goes, so churn cannot grow the map without bound.
    #[tokio::test(start_paused = true)]
    async fn churn_does_not_leave_the_map_full_of_nothing() {
        let keys = Keys::default();
        let limits = H1Limits::default();
        let mut pool = Pool::default();
        let mut previous = Destinations::default();

        for round in 0..64u16 {
            let address = format!("127.0.0.1:{}", round + 1);
            let mut yaml = String::from("listeners: {}\nroutes: []\nupstreams:\n");
            yaml += &format!(
                "  web: {{ load_balancer: p2c, endpoints: {{ listed: [\"{address}\"] }} }}\n"
            );
            let config: Config = serde_saphyr::from_str(&yaml).unwrap();
            previous = Destinations::reconcile(&compile(&config).unwrap(), &previous, &keys, &[]);

            let identity = Arc::clone(previous.at(0, 0).unwrap());
            pool.put(&identity, i32::from(round), Instant::now(), &limits);
            pool.sweep(&limits);
        }
        assert_eq!(pool.idle(), 1);
        assert_eq!(
            pool.destinations.len(),
            1,
            "an order was left behind for every reload"
        );
    }

    /// A connection keeps the time it was opened through every reuse, so one in steady
    /// use is still bounded by its age. Were the clock to start again each time it went
    /// back, a busy connection would go on being trusted for ever.
    #[tokio::test(start_paused = true)]
    async fn reuse_does_not_make_a_connection_young_again() {
        let keys = Keys::default();
        let (_held, identity) = one(&keys);
        // Gaps short enough that it is never idle too long, and an age it can reach.
        let limits = H1Limits {
            idle_timeout: Duration::from_secs(30),
            max_age: Duration::from_secs(100),
            ..H1Limits::default()
        };
        let mut pool = Pool::default();
        let opened = Instant::now();

        // Used over and over, never idle for long, always put straight back.
        for round in 0..4 {
            assert!(pool.put(&identity, 1, opened, &limits).is_none(), "{round}");
            tokio::time::sleep(Duration::from_secs(20)).await;
            let (socket, was_opened) = pool.take(&identity, &limits).expect("still fit");
            assert_eq!(socket, 1);
            assert_eq!(was_opened, opened, "it forgot when it was opened");
        }

        // Eighty seconds of use so far, and none of it spent idle for long. A little
        // more and it is past its age, however lately it was used.
        tokio::time::sleep(Duration::from_secs(25)).await;
        assert_eq!(pool.put(&identity, 1, opened, &limits), Some(1));
        assert_eq!(pool.idle(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_lease_that_is_kept_puts_its_connection_back() {
        let keys = Keys::default();
        let (_held, identity) = one(&keys);
        let limits = H1Limits::default();
        let pool = Rc::new(RefCell::new(Pool::default()));

        let lease = Lease::new(9, Arc::clone(&identity), Instant::now(), &pool);
        let socket = lease_socket(&lease);
        lease.keep(socket, &limits);

        assert_eq!(pool.borrow().idle(), 1);
        assert_eq!(
            pool.borrow_mut().take(&identity, &limits).map(|(s, _)| s),
            Some(9)
        );
    }

    /// A lease let go of rather than finished takes its connection with it. There is no
    /// way to put one back by accident, and none to leave one half used in the pool.
    #[tokio::test(start_paused = true)]
    async fn a_lease_that_is_dropped_keeps_nothing() {
        let keys = Keys::default();
        let (_held, identity) = one(&keys);
        let limits = H1Limits::default();
        let pool = Rc::new(RefCell::new(Pool::default()));

        drop(Lease::new(9, Arc::clone(&identity), Instant::now(), &pool));

        assert_eq!(pool.borrow().idle(), 0);
        assert!(pool.borrow_mut().take(&identity, &limits).is_none());
        assert!(
            closed().is_empty(),
            "one let go of part way was closed in good order"
        );
    }

    /// A lease that outlives its worker has nowhere to put anything, and does not keep
    /// the worker's pool alive by holding on to it.
    #[tokio::test(start_paused = true)]
    async fn a_lease_whose_worker_has_gone_closes_what_it_holds() {
        let keys = Keys::default();
        let (_held, identity) = one(&keys);
        let limits = H1Limits::default();
        let pool = Rc::new(RefCell::new(Pool::<i32>::default()));
        let watching = Rc::downgrade(&pool);

        let lease = Lease::new(9, Arc::clone(&identity), Instant::now(), &pool);
        drop(pool);
        assert!(
            watching.upgrade().is_none(),
            "the lease kept the pool alive"
        );

        // Nothing to put it back into, and nothing that panics for the want of one.
        lease.keep(9, &limits);
        assert_eq!(closed(), [9], "not closed in good order");
    }

    /// What the pool will not hold, the lease does not hold either: refusing a connection
    /// is how it comes to be closed rather than kept somewhere nobody looks.
    #[tokio::test(start_paused = true)]
    async fn a_connection_the_pool_refuses_is_not_kept_anywhere() {
        let keys = Keys::default();
        let (_held, identity) = one(&keys);
        let limits = H1Limits::default();
        let pool = Rc::new(RefCell::new(Pool::default()));

        let lease = Lease::new(1, Arc::clone(&identity), Instant::now(), &pool);
        tokio::time::sleep(limits.max_age * 2).await;
        lease.keep(1, &limits);

        assert_eq!(pool.borrow().idle(), 0, "one too old was kept");
        assert_eq!(closed(), [1], "not closed in good order");
    }

    /// Taking the socket out is not putting it back: a lease unwrapped for an exchange
    /// that then went wrong leaves the pool with nothing.
    #[tokio::test(start_paused = true)]
    async fn taking_a_socket_out_of_a_lease_is_not_returning_it() {
        let keys = Keys::default();
        let (_held, identity) = one(&keys);
        let pool = Rc::new(RefCell::new(Pool::default()));

        let mut lease = Lease::new(9, Arc::clone(&identity), Instant::now(), &pool);
        assert_eq!(lease.take_socket(), Some(9));
        assert_eq!(pool.borrow().idle(), 0);
    }

    /// What can be done to a pool, among three destinations.
    #[derive(Debug, Clone)]
    enum Step {
        Put(usize),
        Take(usize),
        CloseOne,
    }

    fn step() -> impl proptest::strategy::Strategy<Value = Step> {
        use proptest::prelude::*;
        prop_oneof![
            (0..3usize).prop_map(Step::Put),
            (0..3usize).prop_map(Step::Take),
            Just(Step::CloseOne),
        ]
    }

    proptest::proptest! {
        /// The pool keeps what a plain list in the order things were put back would
        /// keep: taken newest first for a destination, the oldest let go to make room
        /// for a destination and then for the worker, and the worker's oldest closed to
        /// make room among the files. Nothing grows old here: the bounds of time have
        /// tests of their own.
        #[test]
        fn the_pool_keeps_what_a_list_in_put_order_would(
            per_destination in 0..4usize,
            total in 0..6usize,
            steps in proptest::collection::vec(step(), 0..64),
        ) {
            let keys = Keys::default();
            let held = destinations(
                &[("a", &["127.0.0.1:1"]), ("b", &["127.0.0.1:2"]), ("c", &["127.0.0.1:3"])],
                &keys,
            );
            let identities: Vec<_> =
                (0..3).map(|upstream| Arc::clone(held.at(upstream, 0).unwrap())).collect();
            let limits = H1Limits {
                idle_per_destination: per_destination,
                idle_total: total,
                idle_timeout: Duration::from_secs(3600),
                max_age: Duration::from_secs(3600),
                ..H1Limits::default()
            };
            let mut pool = Pool::default();
            // The reference: (destination, socket), oldest first.
            let mut list: Vec<(usize, i32)> = Vec::new();
            let mut next = 0;
            closed();

            for step in steps {
                match step {
                    Step::Put(to) => {
                        next += 1;
                        let refused = pool.put(&identities[to], next, Instant::now(), &limits);
                        let mut gone = Vec::new();
                        let expected = if per_destination == 0 || total == 0 {
                            Some(next)
                        } else {
                            if list.iter().filter(|(d, _)| *d == to).count() >= per_destination {
                                let first = list.iter().position(|(d, _)| *d == to).unwrap();
                                gone.push(list.remove(first).1);
                            }
                            if list.len() >= total {
                                gone.push(list.remove(0).1);
                            }
                            list.push((to, next));
                            None
                        };
                        proptest::prop_assert_eq!(refused, expected);
                        proptest::prop_assert_eq!(closed(), gone);
                    }
                    Step::Take(from) => {
                        let taken = pool.take(&identities[from], &limits).map(|(s, _)| s);
                        let expected = list
                            .iter()
                            .rposition(|(d, _)| *d == from)
                            .map(|last| list.remove(last).1);
                        proptest::prop_assert_eq!(taken, expected);
                    }
                    Step::CloseOne => {
                        let closed_one = pool.close_one();
                        let expected = (!list.is_empty()).then(|| list.remove(0).1);
                        proptest::prop_assert_eq!(closed_one, expected.is_some());
                        proptest::prop_assert_eq!(closed(), expected.into_iter().collect::<Vec<_>>());
                    }
                }
                proptest::prop_assert_eq!(pool.idle(), list.len());
            }
            // A sweep with nothing stale keeps every one, in the same orders.
            proptest::prop_assert_eq!(pool.sweep(&limits), 0);
            while let Some((_, socket)) = list.first().copied() {
                proptest::prop_assert!(pool.close_one());
                proptest::prop_assert_eq!(closed(), vec![socket]);
                list.remove(0);
            }
            proptest::prop_assert_eq!(pool.idle(), 0);
        }
    }

    /// The socket a lease is holding, for a test that means to hand it straight back.
    fn lease_socket(lease: &Lease<i32>) -> i32 {
        lease.socket.expect("a lease that still holds one")
    }
}
