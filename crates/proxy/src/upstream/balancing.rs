//! A worker's state for each upstream of the config it serves: its side of load balancing
//! ([03 §6](../../../docs/03-data-plane.md)) — what it has in flight to each endpoint and
//! whose turn it is, for [`crate::balance`] to choose with — and the places its exchanges
//! hold ([`crate::places`], 03 §9) and its retry budget (03 §6).
//!
//! **A worker's own.** It counts only its own exchanges, and no request writes where another
//! core writes: a stalled pod shows in every worker's count, since every worker's exchanges
//! to it stop coming back. A protected upstream's endpoints have a count every worker shares
//! besides ([`Protected`], 25 §3), which its exchanges take a slot in at the pick: that write
//! is paid by protected upstreams alone.
//!
//! **An upstream is its name.** A reload carries the places and the budget over to the
//! upstream of the same name, and lets go of those of an upstream no config has once nothing
//! holds them. Its metrics slot is only where it is counted: upstreams past the last slot
//! share a series and nothing else.
//!
//! **A reload costs a worker what it changed.** A worker brings its state up to a new
//! config at its first request after the reload, on its own thread, with every connection of
//! it waiting; made again whole, that was 4 ms for 10,000 upstreams. So the thread that
//! reloads works out once what became of each upstream ([`Carry`]), and a worker one config
//! behind keeps the state of every upstream that is the same as it is and makes again only
//! the rest, as Envoy hands its workers the clusters that changed. A worker further behind,
//! which saw no request in between, makes its state again from what it had, by name.

use crate::balance::{self, Candidates, RoundRobin, Share, Tried, Unkept};
use crate::hashing::Keyed;
use crate::random::random;
use crate::retry::budget::Budget;
use crate::upstream::destination::{Destinations, ReuseIdentity};
pub use crate::upstream::protected::{Protected, Terms};
use edgerush_config::{Compiled, CompiledUpstream, LoadBalancer};
use edgerush_protection::{PodCount, Queue, Slot};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::num::NonZeroU32;
use std::rc::Rc;
use std::sync::Arc;
use tokio::time::Instant;

/// How many looks a pick on a protected upstream makes before it refuses its request as
/// full: one, and one more each time another worker takes the last slot of the endpoint it
/// chose between its look and its take. That endpoint reads full at the next look, which
/// passes over it; a third race lost in a row is a backend as good as full.
const LOOKS: usize = 3;

/// One exchange in flight to an endpoint, counted from its pick until it is let go of:
/// with the place its exchange holds, which goes with the answer's body to its end, or with
/// a tunnel until it closes. On a protected upstream it holds the exchange's slot in the
/// endpoint's count every worker shares as well (25 §6).
#[derive(Debug)]
pub(crate) struct InFlight {
    count: Rc<Cell<u32>>,
    pod: Option<Slot>,
}

impl InFlight {
    fn new(count: &Rc<Cell<u32>>, pod: Option<Slot>) -> Self {
        count.set(count.get().saturating_add(1));
        Self {
            count: Rc::clone(count),
            pod,
        }
    }

    /// Gives back its slot in the endpoint's shared count, for an exchange that will not
    /// reach its endpoint while what it began goes on without it: a connect kept for the
    /// pool after its client went away (25 §6). The worker's own count stays.
    pub(crate) fn unprotect(&mut self) {
        self.pod = None;
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.count.set(self.count.get().saturating_sub(1));
    }
}

/// What a pick took.
#[derive(Debug)]
pub(crate) struct Picked {
    /// The endpoint, by position.
    pub(crate) at: usize,
    /// Its count while in flight.
    pub(crate) counted: InFlight,
    /// Whether the pick drew an endpoint at its bound, or came to one in turn, and passed it
    /// over for another (25 §8): not one only looked at in working out which may be taken.
    pub(crate) passed_over: bool,
}

/// What a look chose without taking it: the endpoint a pick would take, for a request
/// that takes it only once its rate limits admit it (25 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Looked {
    /// The endpoint, by position.
    pub(crate) at: usize,
    /// Whether the look passed over an endpoint that was full, as for [`Picked`].
    pub(crate) passed_over: bool,
}

#[cfg(test)]
impl Picked {
    fn pair(self) -> (usize, InFlight) {
        (self.at, self.counted)
    }
}

/// Why no endpoint was picked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unpicked {
    /// There is none to go to.
    Nowhere,
    /// Every one the balancer may take has as many requests in flight as its protection
    /// allows (25 §4, §5).
    Full,
}

/// What became of an upstream at a reload, worked out once for every worker
/// ([`Carry::between`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carry {
    /// The same upstream as the one at this position in the config before: the same name,
    /// endpoints, balancer, slow start and protection. A worker keeps its state for it as it
    /// is: the same endpoints' protection has the same counts.
    Same(usize),
    /// The upstream of the same name as the one at this position in the config before,
    /// changed: its state is made again, keeping what of it still holds.
    Changed(usize),
    /// An upstream the config before did not have.
    New,
}

impl Carry {
    /// What became of each upstream of `config`, whose destinations are `destinations`, by
    /// position, against the config `before` it, whose destinations were `was`.
    #[must_use]
    pub fn between(
        before: &Compiled,
        was: &Destinations,
        config: &Compiled,
        destinations: &Destinations,
    ) -> Vec<Self> {
        let named: HashMap<&str, usize> = before
            .upstreams()
            .iter()
            .enumerate()
            .map(|(at, upstream)| (upstream.name.as_str(), at))
            .collect();
        config
            .upstreams()
            .iter()
            .enumerate()
            .map(|(position, upstream)| {
                let Some((&from, old)) = named
                    .get(upstream.name.as_str())
                    .and_then(|from| Some((from, before.upstreams().get(*from)?)))
                else {
                    return Self::New;
                };
                let window = |slow_start: Option<edgerush_config::SlowStart>| {
                    slow_start.map(|slow_start| slow_start.window_ms)
                };
                let same = old.load_balancer == upstream.load_balancer
                    && window(old.slow_start) == window(upstream.slow_start)
                    && old.protection == upstream.protection
                    && was.taking(from) == destinations.taking(position)
                    && keys(was.of(from)).eq(keys(destinations.of(position)));
                if same {
                    Self::Same(from)
                } else {
                    Self::Changed(from)
                }
            })
            .collect()
    }
}

/// What each destination is filed under, in order.
fn keys(destinations: &[Arc<ReuseIdentity>]) -> impl Iterator<Item = u64> + '_ {
    destinations.iter().map(|destination| destination.key())
}

/// A worker's balancing state for every upstream of one config.
#[derive(Debug, Default)]
pub struct Balancing {
    /// The config it was made for; none until the first request.
    generation: Option<u64>,
    /// By position of the upstream.
    upstreams: Vec<Rc<Upstream>>,
}

/// A worker's state for one upstream: its balancer, a count for each endpoint, whose turn it
/// is, the places it holds and its retry budget.
#[derive(Debug)]
pub(crate) struct Upstream {
    /// Its name: how a new config finds its places and its budget.
    name: Box<str>,
    /// Where it is counted in the data plane's metrics.
    slot: usize,
    /// How many of the worker's places its exchanges hold, each place holding the count.
    places: Rc<Cell<usize>>,
    /// Its retry budget on this worker, made when it is first wanted.
    budget: Rc<RefCell<Option<Budget>>>,
    balancer: LoadBalancer,
    /// Its slow start's window in milliseconds, if it has one.
    window: Option<u64>,
    /// What each endpoint's destination is filed under, by position: how a new config finds
    /// the counts and the turn it keeps.
    keys: Box<[u64]>,
    /// How many of its endpoints, first, it picks from: the rest are pods that drain, which
    /// only a client pinned to one is sent to (03 §6). No pick reaches past them, whatever
    /// destinations it is given.
    taking: usize,
    /// By position of the endpoint. Each count is an exchange's to hold, so that one begun
    /// on an earlier config still counts where it went, and still comes off, whatever
    /// configs come in the meantime.
    counts: Box<[Rc<Cell<u32>>]>,
    round_robin: Cell<RoundRobin>,
    /// Its protection, if it has one: its bound and its endpoints' shared counts, of the
    /// config this state was made for.
    protected: Option<Arc<Protected>>,
}

impl Balancing {
    /// Made again for the config numbered `generation`, if it is not the one this was made
    /// for, whose upstreams are counted in `slots` and protected as `protected` says, by
    /// position, and became what `carried` says of the config before it: counts are kept for every destination that is the same
    /// one, the turn for every upstream that picks from the same endpoints, in the same order,
    /// and the places and the budget for every upstream of the same name. An upstream with a
    /// new list starts its turns at a place drawn at random. Once per worker per config.
    ///
    /// A worker one config behind keeps its state for every upstream `carried` says is the
    /// same, and makes again only the rest. One further behind, or given nothing carried,
    /// finds what it had by the upstreams' names.
    pub fn refresh(
        &mut self,
        generation: u64,
        config: &Compiled,
        destinations: &Destinations,
        slots: &[usize],
        protected: &[Option<Arc<Protected>>],
        carried: &[Carry],
    ) {
        if self.generation == Some(generation) {
            return;
        }
        let before = std::mem::take(&mut self.upstreams);
        let one_behind = self.generation.and_then(|was| was.checked_add(1)) == Some(generation)
            && carried.len() == config.upstreams().len();
        let named: HashMap<&str, &Upstream> = if one_behind {
            HashMap::new()
        } else {
            before
                .iter()
                .map(|upstream| (&*upstream.name, &**upstream))
                .collect()
        };
        self.upstreams = config
            .upstreams()
            .iter()
            .enumerate()
            .map(|(position, upstream)| {
                let was = if one_behind {
                    match carried.get(position) {
                        Some(Carry::Same(from)) => {
                            if let Some(kept) = before.get(*from) {
                                return Rc::clone(kept);
                            }
                            None
                        }
                        Some(Carry::Changed(from)) => before.get(*from).map(|was| &**was),
                        Some(Carry::New) | None => None,
                    }
                } else {
                    named.get(upstream.name.as_str()).copied()
                };
                let slot = slots.get(position).copied().unwrap_or_default();
                Rc::new(Upstream::made(
                    upstream,
                    (destinations.of(position), destinations.taking(position)),
                    slot,
                    protected.get(position).cloned().flatten(),
                    was,
                ))
            })
            .collect();
        self.generation = Some(generation);
    }

    /// The state of the upstream at `position` of the config last refreshed for.
    pub(crate) fn upstream(&self, position: usize) -> Option<&Rc<Upstream>> {
        self.upstreams.get(position)
    }
}

impl Upstream {
    /// The state for `upstream`, whose destinations are `destinations`, the first `taking` of
    /// them picked from, whose metrics are in `slot` and whose protection is `protected`, made
    /// from what the state `was` for the upstream of its name had: the counts of the
    /// destinations that stayed, the turn if those picked from all did, in the same order, and
    /// the places and the budget.
    fn made(
        upstream: &CompiledUpstream,
        (destinations, taking): (&[Arc<ReuseIdentity>], usize),
        slot: usize,
        protected: Option<Arc<Protected>>,
        was: Option<&Self>,
    ) -> Self {
        let keys: Box<[u64]> = keys(destinations).collect();
        // A destination's key is its upstream's as well as its own, so what the upstream of
        // the same name had is all there is to keep.
        let kept: HashMap<u64, &Rc<Cell<u32>>> = was
            .map(|was| was.keys.iter().copied().zip(was.counts.iter()).collect())
            .unwrap_or_default();
        let counts = keys
            .iter()
            .map(|key| {
                kept.get(key)
                    .map_or_else(Rc::default, |count| Rc::clone(count))
            })
            .collect();
        let same = |was: &&Self| was.keys.get(..was.taking) == keys.get(..taking);
        let round_robin = was.filter(same).map_or_else(
            // Any `usize` will do: it is taken modulo the endpoints.
            || RoundRobin::starting_at(random() as usize),
            |was| was.round_robin.get(),
        );
        Self {
            name: upstream.name.as_str().into(),
            slot,
            places: was.map_or_else(Rc::default, |was| Rc::clone(&was.places)),
            budget: was.map_or_else(Rc::default, |was| Rc::clone(&was.budget)),
            balancer: upstream.load_balancer,
            window: upstream.slow_start.map(|slow_start| slow_start.window_ms),
            keys,
            taking,
            counts,
            round_robin: Cell::new(round_robin),
            protected,
        }
    }

    /// Where it is counted in the data plane's metrics.
    pub(crate) fn slot(&self) -> usize {
        self.slot
    }

    /// How many of the worker's places its exchanges hold.
    pub(crate) fn places(&self) -> &Rc<Cell<usize>> {
        &self.places
    }

    /// Its retry budget on this worker, for `act` to use: made with the time it is first
    /// wanted.
    pub(crate) fn budget<T>(&self, act: impl FnOnce(&mut Budget) -> T) -> T {
        let mut budget = self.budget.borrow_mut();
        act(budget.get_or_insert_with(|| Budget::new(Instant::now())))
    }
}

/// The endpoints of one upstream as its balancer sees them from one worker, protected as
/// `P` says.
struct Seen<'a, P> {
    destinations: &'a [Arc<ReuseIdentity>],
    /// How many of them, first, are picked from.
    taking: usize,
    counts: &'a [Rc<Cell<u32>>],
    window: Option<u64>,
    protected: P,
    /// Whether the balancer passed over an endpoint it drew, or came to in turn, for being
    /// full.
    passed: Cell<bool>,
}

/// Whether an upstream is protected, as a type, so that a pick is made for each apart: for
/// an unprotected upstream every endpoint's room is a constant the compiler folds away,
/// where a value looked at would be a branch at every endpoint the balancer considers
/// (25 §8).
trait Protection<'a>: Copy {
    /// Its protection, if it has one.
    fn protected(self) -> Option<&'a Protected>;
}

/// An upstream without protection: every endpoint has room.
#[derive(Debug, Clone, Copy)]
struct Unprotected;

impl<'a> Protection<'a> for Unprotected {
    fn protected(self) -> Option<&'a Protected> {
        None
    }
}

impl<'a> Protection<'a> for &'a Protected {
    fn protected(self) -> Option<&'a Protected> {
        Some(self)
    }
}

/// An endpoint's bound under `protected`, its upstream's, which picks from `endpoints`, at
/// `share` of its slow start: ramped as its share of the draw is, so that a cold pod every
/// other pod's fullness sends everything to is not given its whole bound at once (25 §4). An
/// upstream of one endpoint never ramps (03 §6).
fn bound(protected: &Protected, endpoints: usize, share: Share) -> NonZeroU32 {
    if endpoints == 1 {
        return protected.cap;
    }
    share.bound(protected.cap)
}

impl<'a, P: Protection<'a>> Candidates for Seen<'a, P> {
    fn count(&self) -> usize {
        self.destinations.len().min(self.taking)
    }

    fn serves(&self, at: usize) -> bool {
        self.destinations
            .get(at)
            .is_some_and(|destination| destination.serves())
    }

    /// A read of the count every worker shares, never a write: a full endpoint costs the
    /// requests that pass it over nothing where the requests it serves write (25 §3).
    fn has_room(&self, at: usize) -> bool {
        let Some(protected) = self.protected.protected() else {
            return true;
        };
        protected.counts.get(at).is_some_and(|pod| {
            pod.in_flight() < bound(protected, self.count(), self.share(at)).get()
        })
    }

    fn passed_over(&self, _at: usize) {
        self.passed.set(true);
    }

    fn in_flight(&self, at: usize) -> u32 {
        self.counts.get(at).map_or(0, |count| count.get())
    }

    fn share(&self, at: usize) -> Share {
        self.destinations
            .get(at)
            .map_or(Share::FULL, |destination| destination.share(self.window))
    }

    fn set_aside(&self, at: usize) -> bool {
        self.destinations
            .get(at)
            .is_some_and(|destination| destination.aside().is_some())
    }
}

impl Upstream {
    /// The endpoint an exchange goes to, among those of `destinations` — this upstream's, of
    /// the config this state was made for, the first `zoned` of them its zone's — that are
    /// picked from, and so never a pod that drains, keeping away from those in `tried`, and the
    /// count it holds while in flight: on a protected upstream, with a slot in the endpoint's
    /// shared count, the balancer passing over endpoints that are full and the pick refused
    /// only if every one it may take is (25 §4).
    pub(crate) fn pick(
        &self,
        destinations: &[Arc<ReuseIdentity>],
        zoned: usize,
        tried: &Tried,
    ) -> Result<Picked, Unpicked> {
        self.pick_for(None, destinations, zoned, tried)
    }

    /// [`Self::pick`], for `keyed`, a request to an upstream with a consistent hash: the
    /// endpoint its key has, if it has one, whatever its zone.
    pub(crate) fn pick_for(
        &self,
        keyed: Option<&Keyed>,
        destinations: &[Arc<ReuseIdentity>],
        zoned: usize,
        tried: &Tried,
    ) -> Result<Picked, Unpicked> {
        match self.protected.as_deref() {
            None => self.pick_as(Unprotected, keyed, destinations, zoned, tried),
            Some(protected) => self.pick_as(protected, keyed, destinations, zoned, tried),
        }
    }

    /// [`Self::pick`], made apart for each [`Protection`].
    fn pick_as<'a, P: Protection<'a>>(
        &'a self,
        protection: P,
        keyed: Option<&Keyed>,
        destinations: &'a [Arc<ReuseIdentity>],
        zoned: usize,
        tried: &Tried,
    ) -> Result<Picked, Unpicked> {
        let seen = self.seen(protection, destinations);
        if seen.count() == 0 {
            return Err(Unpicked::Nowhere);
        }
        let (at, counted) = looked(
            || self.chosen(&seen, keyed, zoned, tried),
            |at| self.take(protection.protected(), at, seen.share(at)),
        )?;
        Ok(Picked {
            at,
            counted,
            passed_over: seen.passed.get(),
        })
    }

    /// The endpoint [`Self::pick`] would take, chosen as it chooses, without taking it: a
    /// read of the counts every worker shares, for a request on a protected upstream whose
    /// rate limits are yet to be charged (25 §5). Refused as full as the pick would be.
    #[cfg(test)]
    pub(crate) fn look(
        &self,
        destinations: &[Arc<ReuseIdentity>],
        zoned: usize,
        tried: &Tried,
    ) -> Result<Looked, Unpicked> {
        self.look_for(None, destinations, zoned, tried)
    }

    /// The endpoint [`Self::pick_for`] would take, chosen as it chooses, without taking it: a
    /// read of the counts every worker shares, for a request on a protected upstream whose
    /// rate limits are yet to be charged (25 §5). Refused as full as the pick would be.
    pub(crate) fn look_for(
        &self,
        keyed: Option<&Keyed>,
        destinations: &[Arc<ReuseIdentity>],
        zoned: usize,
        tried: &Tried,
    ) -> Result<Looked, Unpicked> {
        // Only a protected upstream is looked at before it is charged, but an unprotected
        // one's look is as its pick would be.
        match self.protected.as_deref() {
            None => self.look_as(Unprotected, keyed, destinations, zoned, tried),
            Some(protected) => self.look_as(protected, keyed, destinations, zoned, tried),
        }
    }

    /// [`Self::look_for`], made apart for each [`Protection`].
    fn look_as<'a, P: Protection<'a>>(
        &'a self,
        protection: P,
        keyed: Option<&Keyed>,
        destinations: &'a [Arc<ReuseIdentity>],
        zoned: usize,
        tried: &Tried,
    ) -> Result<Looked, Unpicked> {
        let seen = self.seen(protection, destinations);
        if seen.count() == 0 {
            return Err(Unpicked::Nowhere);
        }
        let at = self
            .chosen(&seen, keyed, zoned, tried)
            .ok_or(Unpicked::Full)?;
        Ok(Looked {
            at,
            passed_over: seen.passed.get(),
        })
    }

    /// The count of an exchange to the endpoint at `at`, whose destination is
    /// `destination`, that a look of this state chose: none if it is full now.
    pub(crate) fn take_looked(&self, at: usize, destination: &ReuseIdentity) -> Option<InFlight> {
        self.take(
            self.protected.as_deref(),
            at,
            destination.share(self.window),
        )
    }

    /// The count of an exchange to the endpoint at `at` among `destinations`, a pod that drains
    /// or not, which its client is pinned to, if the client is kept there (03 §6); none, where
    /// it is only to be looked at, for a request whose rate limits are yet to be charged
    /// (`later`, 25 §5).
    pub(crate) fn keep(
        &self,
        destinations: &[Arc<ReuseIdentity>],
        at: usize,
        later: bool,
    ) -> Result<Option<InFlight>, Unkept> {
        let protected = self.protected.as_deref();
        match protected {
            None => balance::kept(&self.seen(Unprotected, destinations), at)?,
            Some(protected) => balance::kept(&self.seen(protected, destinations), at)?,
        }
        if later {
            return Ok(None);
        }
        let share = destinations
            .get(at)
            .map_or(Share::FULL, |destination| destination.share(self.window));
        // Taken by another worker since the look: full, as it reads now.
        self.take(protected, at, share)
            .map(Some)
            .ok_or(Unkept::Full)
    }

    /// Whether its endpoints have a count every worker shares (25 §3).
    pub(crate) fn is_protected(&self) -> bool {
        self.protected.is_some()
    }

    /// Its backend's line and what a request may wait in it for, if its protection has a
    /// queue (25 §5).
    pub(crate) fn queue(&self) -> Option<(&Arc<Queue>, Terms)> {
        let protected = self.protected.as_deref()?;
        Some((&protected.line, protected.queue?))
    }

    /// Its name.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    fn seen<'a, P>(&'a self, protected: P, destinations: &'a [Arc<ReuseIdentity>]) -> Seen<'a, P> {
        Seen {
            destinations,
            taking: self.taking,
            counts: &self.counts,
            window: self.window,
            protected,
            passed: Cell::new(false),
        }
    }

    /// The endpoint a request goes to: its key's, if it is `keyed` and has one, or the
    /// balancer's choice (03 §6).
    fn chosen<'a, P: Protection<'a>>(
        &self,
        seen: &Seen<'a, P>,
        keyed: Option<&Keyed>,
        zoned: usize,
        tried: &Tried,
    ) -> Option<usize> {
        let balanced = || self.balanced(seen, zoned, tried);
        match keyed {
            None => balanced(),
            Some(keyed) => keyed.pick(seen, tried, balanced),
        }
    }

    /// The endpoint the balancer chooses: the zone's alone while the pick keeps to them
    /// (03 §6).
    fn balanced<'a, P: Protection<'a>>(
        &self,
        seen: &Seen<'a, P>,
        zoned: usize,
        tried: &Tried,
    ) -> Option<usize> {
        match balance::zone(seen, zoned, tried) {
            Some(zone) => self.choose(&zone, tried),
            None => self.choose(seen, tried),
        }
    }

    /// The count of an exchange to the endpoint at `at`, at `share` of its slow start: under
    /// `protected`, its upstream's protection, with a slot in its shared count, none if it is
    /// full.
    fn take(&self, protected: Option<&Protected>, at: usize, share: Share) -> Option<InFlight> {
        let count = self.counts.get(at)?;
        let pod = match protected {
            None => None,
            // Its counts are by position of the endpoint, as the destinations are.
            Some(protected) => Some(PodCount::take(
                protected.counts.get(at)?,
                bound(protected, self.taking, share),
            )?),
        };
        Some(InFlight::new(count, pod))
    }

    /// The endpoint the upstream's balancer takes among `candidates`: none only if there are
    /// none, or every one it may take is full.
    fn choose(&self, candidates: &impl Candidates, tried: &Tried) -> Option<usize> {
        match self.balancer {
            LoadBalancer::P2c => balance::p2c(candidates, tried, &mut random),
            LoadBalancer::RoundRobin => {
                let mut round_robin = self.round_robin.get();
                let at = round_robin.pick(candidates, tried, &mut random);
                self.round_robin.set(round_robin);
                at
            }
        }
    }
}

/// The endpoint a look, `choose`, gives that `take` takes, and what taking it gave: looked
/// again while `take` finds the endpoint chosen gone full since the look, [`LOOKS`] times
/// at most. Full when a look finds every endpoint it may take full, or the last is lost too.
fn looked<T>(
    mut choose: impl FnMut() -> Option<usize>,
    mut take: impl FnMut(usize) -> Option<T>,
) -> Result<(usize, T), Unpicked> {
    for _ in 0..LOOKS {
        let at = choose().ok_or(Unpicked::Full)?;
        if let Some(taken) = take(at) {
            return Ok((at, taken));
        }
    }
    Err(Unpicked::Full)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream::destination::{Keys, Listed};
    use edgerush_config::{Config, compile};
    use proptest::prelude::*;

    fn compiled(upstreams: &[(&str, &str, &[&str])]) -> Compiled {
        // None is an empty mapping: a key with nothing after it is null, not a mapping.
        let mut yaml = String::from("listeners: {}\nroutes: []\nupstreams:");
        yaml += if upstreams.is_empty() { " {}\n" } else { "\n" };
        for (name, balancer, addresses) in upstreams {
            let listed: Vec<String> = addresses.iter().map(|a| format!("\"{a}\"")).collect();
            yaml += &format!(
                "  {name}: {{ load_balancer: {balancer}, endpoints: {{ listed: [{}] }} }}\n",
                listed.join(", ")
            );
        }
        let config: Config = serde_saphyr::from_str(&yaml).unwrap();
        compile(&config).unwrap()
    }

    /// A worker's state for `config`, reconciled against `previous`.
    fn state(
        config: &Compiled,
        previous: &Destinations,
        keys: &Keys,
        balancing: &mut Balancing,
        generation: u64,
    ) -> Destinations {
        let destinations = Destinations::reconcile(config, previous, keys, &[None, None]);
        balancing.refresh(generation, config, &destinations, &[], &[], &[]);
        destinations
    }

    #[test]
    fn an_exchange_counts_from_its_pick_until_it_is_let_go_of() {
        let config = compiled(&[("u", "p2c", &["10.0.0.1:80", "10.0.0.2:80"])]);
        let keys = Keys::default();
        let mut balancing = Balancing::default();
        let destinations = state(&config, &Destinations::default(), &keys, &mut balancing, 0);
        let upstream = Rc::clone(balancing.upstream(0).unwrap());
        let (first, held) = upstream
            .pick(destinations.of(0), 0, &Tried::default())
            .unwrap()
            .pair();
        assert_eq!(upstream.counts[first].get(), 1);
        // The other has none in flight, so it is the pick while the first is held.
        let (second, _also) = upstream
            .pick(destinations.of(0), 0, &Tried::default())
            .unwrap()
            .pair();
        assert_ne!(first, second);
        drop(held);
        assert_eq!(upstream.counts[first].get(), 0);
    }

    /// A protected endpoint's count is every worker's: one worker's exchange fills it for
    /// another, whose pick is refused as full without counting anything as in flight, and
    /// the slot given back opens it to both (25 §3). A slot given back by `unprotect`
    /// leaves the worker's own count as it was.
    #[test]
    fn a_protected_endpoint_is_full_for_every_worker_at_once() {
        let config = compiled(&[("u", "p2c", &["10.0.0.1:80"])]);
        let keys = Keys::default();
        let destinations =
            Destinations::reconcile(&config, &Destinations::default(), &keys, &[None]);
        let pod = PodCount::new();
        let protected = vec![Some(Arc::new(Protected {
            cap: NonZeroU32::MIN,
            counts: vec![Arc::clone(&pod)].into(),
            line: edgerush_protection::Queue::new(),
            queue: None,
        }))];
        let (mut one, mut two) = (Balancing::default(), Balancing::default());
        one.refresh(0, &config, &destinations, &[], &protected, &[]);
        two.refresh(0, &config, &destinations, &[], &protected, &[]);
        let (one, two) = (one.upstream(0).unwrap(), two.upstream(0).unwrap());

        let (_, mut held) = one
            .pick(destinations.of(0), 0, &Tried::default())
            .unwrap()
            .pair();
        assert_eq!(pod.in_flight(), 1);
        assert_eq!(
            two.pick(destinations.of(0), 0, &Tried::default())
                .unwrap_err(),
            Unpicked::Full
        );
        assert_eq!(two.counts[0].get(), 0, "a refused pick is not in flight");

        held.unprotect();
        assert_eq!(pod.in_flight(), 0);
        assert_eq!(one.counts[0].get(), 1, "the worker's own count stays");
        let (_, also) = two
            .pick(destinations.of(0), 0, &Tried::default())
            .unwrap()
            .pair();
        assert_eq!(pod.in_flight(), 1);
        drop((held, also));
        assert_eq!((pod.in_flight(), one.counts[0].get()), (0, 0));
    }

    /// Two endpoints' protection, at `cap` each, for every worker's state of `config`'s one
    /// upstream, and the two counts.
    fn two_protected(cap: u32) -> (Vec<Option<Arc<Protected>>>, [Arc<PodCount>; 2]) {
        let pods = [PodCount::new(), PodCount::new()];
        let protected = vec![Some(Arc::new(Protected {
            cap: NonZeroU32::new(cap).unwrap(),
            counts: pods.iter().map(Arc::clone).collect(),
            line: edgerush_protection::Queue::new(),
            queue: None,
        }))];
        (protected, pods)
    }

    /// A pick passes over the endpoint another worker filled, whichever the balancer, and is
    /// refused only once every endpoint is full (25 §4). A full endpoint is not set aside: it
    /// serves throughout, and takes again once it has room.
    #[test]
    fn a_full_endpoint_is_passed_over_and_only_every_one_full_refuses() {
        for balancer in ["p2c", "round_robin"] {
            let config = compiled(&[("u", balancer, &["10.0.0.1:80", "10.0.0.2:80"])]);
            let keys = Keys::default();
            let destinations =
                Destinations::reconcile(&config, &Destinations::default(), &keys, &[None]);
            let (protected, pods) = two_protected(1);
            let (mut one, mut two) = (Balancing::default(), Balancing::default());
            one.refresh(0, &config, &destinations, &[], &protected, &[]);
            two.refresh(0, &config, &destinations, &[], &protected, &[]);
            let (one, two) = (one.upstream(0).unwrap(), two.upstream(0).unwrap());
            let all = destinations.of(0);
            for _ in 0..20 {
                let (first, held) = one.pick(all, 0, &Tried::default()).unwrap().pair();
                let (second, also) = two.pick(all, 0, &Tried::default()).unwrap().pair();
                assert_ne!(first, second, "{balancer}: a full endpoint taken");
                assert_eq!(
                    two.pick(all, 0, &Tried::default()).unwrap_err(),
                    Unpicked::Full,
                    "{balancer}"
                );
                assert_eq!((pods[0].in_flight(), pods[1].in_flight()), (1, 1));
                assert!(
                    all.iter().all(|destination| destination.serves()),
                    "{balancer}: a full endpoint set aside"
                );
                drop((held, also));
            }
        }
    }

    /// A key's endpoint is taken whatever its zone, where a request without one keeps to the
    /// zone's; and while another worker's exchange fills it, the next in line is.
    #[test]
    fn a_key_goes_to_its_own_endpoint_whatever_its_zone() {
        use crate::hashing::{Hashed, Hashing};
        use crate::persistence::Pin;
        let addresses = ["10.0.0.1:80", "10.0.0.2:80"];
        let config = compiled(&[("u", "p2c", &addresses)]);
        let keys = Keys::default();
        let destinations =
            Destinations::reconcile(&config, &Destinations::default(), &keys, &[None]);
        let (protected, pods) = two_protected(1);
        let mut balancing = Balancing::default();
        balancing.refresh(0, &config, &destinations, &[], &protected, &[]);
        let upstream = balancing.upstream(0).unwrap();
        let pins = addresses.map(|address| Pin::of_address(address.parse().unwrap()));
        let source = edgerush_config::HashKey::Header(http::header::USER_AGENT);
        let hashing = Arc::new(Hashing::new(source, pins.to_vec()));
        let keyed = |agent: Option<String>| {
            let mut fields = http::HeaderMap::new();
            if let Some(agent) = agent {
                fields.insert(http::header::USER_AGENT, agent.parse().unwrap());
            }
            Keyed::of(&hashing, &fields, None, [10, 0, 0, 9].into())
        };
        let pick = |keyed: &Keyed| {
            upstream
                .pick_for(Some(keyed), destinations.of(0), 1, &Tried::default())
                .unwrap()
                .pair()
        };
        let mut far = 0;
        for n in 0..40 {
            let (at, held) = pick(&keyed(Some(n.to_string())));
            far += at;
            drop(held);
            assert_eq!(pick(&keyed(None)).0, 0, "the zone's");
        }
        assert!(
            (5..35).contains(&far),
            "{far} of 40 keys are the other zone's"
        );

        let request = (0..)
            .map(|n: u32| keyed(Some(n.to_string())))
            .find(|keyed| pick(keyed).0 == 1)
            .unwrap();
        assert_eq!(request.went(), Hashed::Own);
        let full = PodCount::take(&pods[1], NonZeroU32::MIN).unwrap();
        assert_eq!(pick(&request).0, 0);
        assert_eq!(request.went(), Hashed::Full);
        drop(full);
        let looked = upstream
            .look_for(Some(&request), destinations.of(0), 1, &Tried::default())
            .unwrap();
        assert_eq!((looked.at, request.went()), (1, Hashed::Own));
    }

    /// A look chooses as a pick does and takes nothing: it passes over a full endpoint, is
    /// refused as full only when every one is, and leaves every count as it was. What it
    /// chose is taken afterwards, unless it has filled since (25 §5).
    #[test]
    fn a_look_chooses_as_a_pick_does_and_takes_nothing() {
        for balancer in ["p2c", "round_robin"] {
            let config = compiled(&[("u", balancer, &["10.0.0.1:80", "10.0.0.2:80"])]);
            let keys = Keys::default();
            let destinations =
                Destinations::reconcile(&config, &Destinations::default(), &keys, &[None]);
            let (protected, pods) = two_protected(1);
            let mut balancing = Balancing::default();
            balancing.refresh(0, &config, &destinations, &[], &protected, &[]);
            let upstream = balancing.upstream(0).unwrap();
            let all = destinations.of(0);
            let cap = NonZeroU32::MIN;

            let full = PodCount::take(&pods[0], cap).unwrap();
            for _ in 0..20 {
                let looked = upstream.look(all, 0, &Tried::default()).unwrap();
                assert_eq!(looked.at, 1, "{balancer}");
                assert_eq!(
                    (pods[0].in_flight(), pods[1].in_flight()),
                    (1, 0),
                    "{balancer}: a look took a slot"
                );
                assert_eq!(
                    upstream.counts[1].get(),
                    0,
                    "{balancer}: counted as in flight"
                );
            }
            let taken = upstream.take_looked(1, &all[1]).unwrap();
            assert_eq!((pods[1].in_flight(), upstream.counts[1].get()), (1, 1));
            assert_eq!(
                upstream.look(all, 0, &Tried::default()).unwrap_err(),
                Unpicked::Full,
                "{balancer}"
            );
            assert!(
                upstream.take_looked(1, &all[1]).is_none(),
                "{balancer}: filled since"
            );
            drop((full, taken));
            let looked = upstream.look(all, 0, &Tried::default()).unwrap();
            assert!(!looked.passed_over, "{balancer}: nothing full to pass over");
        }
    }

    /// A full pod in a zone kept to is looked at by every pick, in working out whether the
    /// zone is kept to, and passed over only by those that draw it (25 §8): of the zone's
    /// three, P2C draws it two picks in three, so some of a hundred never do.
    #[test]
    fn a_full_pod_only_looked_at_is_not_passed_over() {
        let addresses = ["10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80", "10.0.0.4:80"];
        let config = compiled(&[("u", "p2c", &addresses)]);
        let keys = Keys::default();
        let destinations =
            Destinations::reconcile(&config, &Destinations::default(), &keys, &[None]);
        let pods: Vec<Arc<PodCount>> = (0..4).map(|_| PodCount::new()).collect();
        let protected = vec![Some(Arc::new(Protected {
            cap: NonZeroU32::MIN,
            counts: pods.iter().map(Arc::clone).collect(),
            line: edgerush_protection::Queue::new(),
            queue: None,
        }))];
        let mut balancing = Balancing::default();
        balancing.refresh(0, &config, &destinations, &[], &protected, &[]);
        let upstream = balancing.upstream(0).unwrap();
        let _full = PodCount::take(&pods[1], NonZeroU32::MIN).unwrap();
        let (mut passed, mut not) = (0, 0);
        for _ in 0..100 {
            let picked = upstream
                .pick(destinations.of(0), 3, &Tried::default())
                .unwrap();
            assert!(
                picked.at < 3 && picked.at != 1,
                "kept to the zone's with room"
            );
            if picked.passed_over {
                passed += 1;
            } else {
                not += 1;
            }
        }
        assert!(passed > 0 && not > 0, "passed over {passed}, not {not}");
    }

    /// A pick says whether it passed over a full endpoint: one that found every endpoint
    /// with room did not, whichever it took (25 §8).
    #[test]
    fn a_pick_says_whether_it_passed_over_a_full_endpoint() {
        let config = compiled(&[("u", "p2c", &["10.0.0.1:80", "10.0.0.2:80"])]);
        let keys = Keys::default();
        let destinations =
            Destinations::reconcile(&config, &Destinations::default(), &keys, &[None]);
        let (protected, pods) = two_protected(1);
        let mut balancing = Balancing::default();
        balancing.refresh(0, &config, &destinations, &[], &protected, &[]);
        let upstream = balancing.upstream(0).unwrap();
        let all = destinations.of(0);
        for _ in 0..20 {
            let picked = upstream.pick(all, 0, &Tried::default()).unwrap();
            assert!(!picked.passed_over);
            drop(picked);
        }
        let full = PodCount::take(&pods[1], NonZeroU32::MIN).unwrap();
        for _ in 0..20 {
            let picked = upstream.pick(all, 0, &Tried::default()).unwrap();
            assert_eq!((picked.at, picked.passed_over), (0, true));
        }
        drop(full);
    }

    /// A ramping endpoint's bound follows its slow start: beside one that is full it takes a
    /// tenth of the bound at the ramp's start, and is then full too (25 §4).
    #[test]
    fn a_ramping_endpoints_bound_follows_its_share() {
        let config = stated(&[(
            "u",
            "p2c",
            Some(3_600_000),
            vec!["10.0.0.1:80", "10.0.0.2:80"],
        )]);
        let keys = Keys::default();
        let destinations =
            Destinations::reconcile(&config, &Destinations::default(), &keys, &[None]);
        let (protected, pods) = two_protected(100);
        let mut balancing = Balancing::default();
        balancing.refresh(0, &config, &destinations, &[], &protected, &[]);
        let upstream = balancing.upstream(0).unwrap();
        let cap = NonZeroU32::new(100).unwrap();
        let _full: Vec<Slot> = (0..100)
            .map(|_| PodCount::take(&pods[0], cap).unwrap())
            .collect();
        destinations.of(0)[1].start_ramp();
        let _held: Vec<InFlight> = (0..10)
            .map(|_| {
                let (at, held) = upstream
                    .pick(destinations.of(0), 0, &Tried::default())
                    .unwrap()
                    .pair();
                assert_eq!(at, 1);
                held
            })
            .collect();
        assert_eq!(
            upstream
                .pick(destinations.of(0), 0, &Tried::default())
                .unwrap_err(),
            Unpicked::Full
        );
        assert_eq!(pods[1].in_flight(), 10);
    }

    /// The destinations of `config`'s one upstream, those it lists, requests balanced over
    /// the first `taking` alone.
    fn draining(config: &Compiled, taking: usize, was: &Destinations, keys: &Keys) -> Destinations {
        let endpoints = [config.upstreams()[0].endpoints.clone()];
        let listed = Listed {
            endpoints: &endpoints,
            taking: &[taking],
            ..Listed::default()
        };
        Destinations::prepare(config, listed, was, keys, &[None], &[]).0
    }

    /// No pick goes to a pod that drains, whichever the balancer, whatever it is told of the
    /// zone, with every other tried, failing or full; a client pinned to it does (03 §6).
    #[test]
    fn only_a_pinned_client_goes_to_a_pod_that_drains() {
        for balancer in ["p2c", "round_robin"] {
            let addresses = ["10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"];
            let config = compiled(&[("u", balancer, &addresses)]);
            let destinations = draining(&config, 2, &Destinations::default(), &Keys::default());
            let pods: Vec<Arc<PodCount>> = (0..3).map(|_| PodCount::new()).collect();
            let protected = vec![Some(Arc::new(Protected {
                cap: NonZeroU32::MIN,
                counts: pods.iter().map(Arc::clone).collect(),
                line: edgerush_protection::Queue::new(),
                queue: None,
            }))];
            let mut balancing = Balancing::default();
            balancing.refresh(0, &config, &destinations, &[], &protected, &[]);
            let upstream = balancing.upstream(0).unwrap();
            let all = destinations.of(0);
            let mut tried = Tried::default();
            let only_the_others = |tried: &Tried| {
                for zoned in 0..=3 {
                    for _ in 0..20 {
                        assert!(
                            upstream.pick(all, zoned, tried).unwrap().at < 2,
                            "{balancer}"
                        );
                        assert!(
                            upstream.look(all, zoned, tried).unwrap().at < 2,
                            "{balancer}"
                        );
                    }
                }
            };
            only_the_others(&tried);
            tried.add(0);
            tried.add(1);
            only_the_others(&tried);
            all[0].set_healthy(false);
            all[1].set_healthy(false);
            only_the_others(&Tried::default());

            let _full = [0, 1].map(|at| PodCount::take(&pods[at], NonZeroU32::MIN).unwrap());
            assert_eq!(
                upstream.pick(all, 0, &Tried::default()).unwrap_err(),
                Unpicked::Full
            );
            let held = upstream.keep(all, 2, false).unwrap();
            assert!(held.is_some());
            assert_eq!(upstream.counts[2].get(), 1);
            assert_eq!(upstream.keep(all, 2, false).unwrap_err(), Unkept::Full);
        }
    }

    /// A pod that drains beside it leaves a lone endpoint a lone one, whose bound never
    /// ramps: judged by both at the look and by one at the take, or the other way about, it
    /// would be refused with room (25 §4).
    #[test]
    fn a_lone_endpoint_beside_a_pod_that_drains_never_ramps() {
        let config = stated(&[(
            "u",
            "p2c",
            Some(3_600_000),
            vec!["10.0.0.1:80", "10.0.0.2:80"],
        )]);
        let destinations = draining(&config, 1, &Destinations::default(), &Keys::default());
        let (protected, pods) = two_protected(20);
        let mut balancing = Balancing::default();
        balancing.refresh(0, &config, &destinations, &[], &protected, &[]);
        let upstream = balancing.upstream(0).unwrap();
        destinations.of(0)[0].start_ramp();
        let _held: Vec<InFlight> = (0..20)
            .map(|_| {
                let picked = upstream.pick(destinations.of(0), 0, &Tried::default());
                picked.unwrap().counted
            })
            .collect();
        assert_eq!(pods[0].in_flight(), 20);
    }

    /// A pod that begins to drain changes its upstream, though the endpoints are the same in
    /// the same order: a worker told it was the same would go on picking it. Once it has
    /// gone, the turn among those that take requests goes on where it was.
    #[test]
    fn a_pod_that_begins_to_drain_changes_its_upstream_for_every_worker() {
        let two = compiled(&[("u", "round_robin", &["10.0.0.1:80", "10.0.0.2:80"])]);
        let three = compiled(&[(
            "u",
            "round_robin",
            &["10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"],
        )]);
        let keys = Keys::default();
        let all = draining(&three, 3, &Destinations::default(), &keys);
        let drains = draining(&three, 2, &all, &keys);
        let gone = draining(&two, 2, &drains, &keys);
        assert_eq!(
            Carry::between(&three, &all, &three, &drains),
            [Carry::Changed(0)]
        );
        assert_eq!(
            Carry::between(&three, &drains, &three, &drains),
            [Carry::Same(0)]
        );
        let mut balancing = Balancing::default();
        balancing.refresh(0, &three, &all, &[], &[], &[]);
        let carried = Carry::between(&three, &all, &three, &drains);
        balancing.refresh(1, &three, &drains, &[], &[], &carried);
        let pick = |balancing: &Balancing, destinations: &Destinations| {
            let upstream = Rc::clone(balancing.upstream(0).unwrap());
            let picked = upstream.pick(destinations.of(0), 0, &Tried::default());
            picked.unwrap().at
        };
        let last = pick(&balancing, &drains);
        assert!(last < 2);
        let carried = Carry::between(&three, &drains, &two, &gone);
        balancing.refresh(2, &two, &gone, &[], &[], &carried);
        assert_eq!(pick(&balancing, &gone), 1 - last, "the turn goes on");
    }

    /// An upstream of one endpoint never ramps (03 §6), its bound neither: there is nowhere
    /// else for what a ramp would hold back to go.
    #[test]
    fn a_lone_endpoints_bound_never_ramps() {
        let config = stated(&[("u", "p2c", Some(3_600_000), vec!["10.0.0.1:80"])]);
        let keys = Keys::default();
        let destinations =
            Destinations::reconcile(&config, &Destinations::default(), &keys, &[None]);
        let pod = PodCount::new();
        let protected = vec![Some(Arc::new(Protected {
            cap: NonZeroU32::new(3).unwrap(),
            counts: vec![Arc::clone(&pod)].into(),
            line: edgerush_protection::Queue::new(),
            queue: None,
        }))];
        let mut balancing = Balancing::default();
        balancing.refresh(0, &config, &destinations, &[], &protected, &[]);
        let upstream = balancing.upstream(0).unwrap();
        destinations.of(0)[0].start_ramp();
        let _held: Vec<InFlight> = (0..3)
            .map(|_| {
                upstream
                    .pick(destinations.of(0), 0, &Tried::default())
                    .unwrap()
                    .counted
            })
            .collect();
        assert_eq!(pod.in_flight(), 3);
    }

    /// Another worker takes the last slot of the endpoint a look chose before the take: the
    /// pick looks again, and the next look's endpoint is taken. Refused as full only once
    /// [`LOOKS`] are lost, or a look finds every endpoint full.
    #[test]
    fn a_pick_looks_again_when_its_endpoint_fills_before_the_take() {
        let mut looks = [0, 1].into_iter();
        assert_eq!(
            looked(|| looks.next(), |at| (at == 1).then_some("taken")),
            Ok((1, "taken"))
        );
        let mut made = 0;
        let lost = looked(
            || {
                made += 1;
                Some(0)
            },
            |_| None::<()>,
        );
        assert_eq!((lost, made), (Err(Unpicked::Full), LOOKS));
        assert_eq!(looked(|| None, Some), Err(Unpicked::Full));
    }

    /// An unprotected upstream's pick writes nothing every worker shares: it never refuses
    /// an endpoint as full, however many exchanges it has (25 §8).
    #[test]
    fn an_unprotected_pick_is_never_full() {
        let config = compiled(&[("u", "p2c", &["10.0.0.1:80"])]);
        let keys = Keys::default();
        let mut balancing = Balancing::default();
        let destinations = state(&config, &Destinations::default(), &keys, &mut balancing, 0);
        let upstream = balancing.upstream(0).unwrap();
        let held: Vec<InFlight> = (0..1_000)
            .map(|_| {
                upstream
                    .pick(destinations.of(0), 0, &Tried::default())
                    .unwrap()
                    .counted
            })
            .collect();
        assert!(held.iter().all(|counted| counted.pod.is_none()));
        assert_eq!(upstream.counts[0].get(), 1_000);
    }

    #[test]
    fn a_count_outlives_a_reload_that_keeps_its_destination() {
        let before = compiled(&[("u", "p2c", &["10.0.0.1:80"])]);
        let after = compiled(&[("u", "p2c", &["10.0.0.1:80", "10.0.0.2:80"])]);
        let keys = Keys::default();
        let mut balancing = Balancing::default();
        let first = state(&before, &Destinations::default(), &keys, &mut balancing, 0);
        let upstream = Rc::clone(balancing.upstream(0).unwrap());
        let (_, held) = upstream
            .pick(first.of(0), 0, &Tried::default())
            .unwrap()
            .pair();

        let second = state(&after, &first, &keys, &mut balancing, 1);
        let reloaded = balancing.upstream(0).unwrap();
        // The same destination, the same count: what was in flight before still is.
        assert_eq!(reloaded.counts[0].get(), 1);
        let (at, _) = reloaded
            .pick(second.of(0), 0, &Tried::default())
            .unwrap()
            .pair();
        assert_eq!(at, 1, "the endpoint with nothing in flight");
        drop(held);
        assert_eq!(reloaded.counts[0].get(), 0);
    }

    /// An upstream is its name: a reload carries its places and its retry budget over to
    /// the upstream of the same name, wherever it now sits and whatever its endpoints are.
    /// One of a new name starts with none, and no two upstreams ever share them, whatever
    /// their metrics slots — here every one of them is slot 0.
    #[test]
    fn a_reload_carries_places_and_budget_by_the_upstreams_name() {
        let before = compiled(&[
            ("a", "p2c", &["10.0.0.1:80"]),
            ("b", "p2c", &["10.0.0.2:80"]),
        ]);
        let keys = Keys::default();
        let mut balancing = Balancing::default();
        let first = state(&before, &Destinations::default(), &keys, &mut balancing, 0);
        let a = Rc::clone(balancing.upstream(0).unwrap());
        let b = Rc::clone(balancing.upstream(1).unwrap());
        assert!(
            !Rc::ptr_eq(a.places(), b.places()),
            "two upstreams share places"
        );
        assert!(
            !Rc::ptr_eq(&a.budget, &b.budget),
            "two upstreams share a budget"
        );
        a.places().set(3);

        // "0new" sorts first, so "a" moves along one; "b" goes.
        let after = compiled(&[
            ("0new", "p2c", &["10.0.0.3:80"]),
            ("a", "p2c", &["10.0.0.4:80"]),
        ]);
        let _second = state(&after, &first, &keys, &mut balancing, 1);
        let moved = balancing.upstream(1).unwrap();
        assert!(Rc::ptr_eq(moved.places(), a.places()));
        assert!(Rc::ptr_eq(&moved.budget, &a.budget));
        assert_eq!(moved.places().get(), 3);
        let new = balancing.upstream(0).unwrap();
        assert_eq!(new.places().get(), 0);
        assert!(!Rc::ptr_eq(new.places(), a.places()));
        assert!(!Rc::ptr_eq(new.places(), b.places()));
        assert!(!Rc::ptr_eq(&new.budget, &b.budget));
    }

    #[test]
    fn the_turn_is_kept_while_the_endpoints_are_and_drawn_again_when_they_change() {
        let three = compiled(&[(
            "u",
            "round_robin",
            &["10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"],
        )]);
        let keys = Keys::default();
        let mut balancing = Balancing::default();
        let destinations = state(&three, &Destinations::default(), &keys, &mut balancing, 0);
        let upstream = Rc::clone(balancing.upstream(0).unwrap());
        let (at, _) = upstream
            .pick(destinations.of(0), 0, &Tried::default())
            .unwrap()
            .pair();

        // The same list under a new config: the turn goes on from where it was.
        let same = state(&three, &destinations, &keys, &mut balancing, 1);
        let (next, _) = balancing
            .upstream(0)
            .unwrap()
            .pick(same.of(0), 0, &Tried::default())
            .unwrap()
            .pair();
        assert_eq!(next, (at + 1) % 3);

        // A new list: a turn of its own, from wherever it was drawn to start.
        let four = compiled(&[(
            "u",
            "round_robin",
            &["10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80", "10.0.0.4:80"],
        )]);
        let grown = state(&four, &same, &keys, &mut balancing, 2);
        let upstream = balancing.upstream(0).unwrap();
        let round: Vec<usize> = (0..4)
            .map(|_| {
                upstream
                    .pick(grown.of(0), 0, &Tried::default())
                    .unwrap()
                    .pair()
                    .0
            })
            .collect();
        let mut sorted = round.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, [0, 1, 2, 3], "{round:?}");
    }

    #[test]
    fn round_robin_workers_do_not_start_in_lock_step() {
        // Each worker draws where to start: of sixteen workers over eight endpoints, not all
        // start at the same one (all would, once in 8¹⁵).
        let config = compiled(&[(
            "u",
            "round_robin",
            &[
                "10.0.0.1:80",
                "10.0.0.2:80",
                "10.0.0.3:80",
                "10.0.0.4:80",
                "10.0.0.5:80",
                "10.0.0.6:80",
                "10.0.0.7:80",
                "10.0.0.8:80",
            ],
        )]);
        let keys = Keys::default();
        let destinations =
            Destinations::reconcile(&config, &Destinations::default(), &keys, &[None]);
        let firsts: std::collections::BTreeSet<usize> = (0..16)
            .map(|_| {
                let mut balancing = Balancing::default();
                balancing.refresh(0, &config, &destinations, &[], &[], &[]);
                let upstream = balancing.upstream(0).unwrap();
                upstream
                    .pick(destinations.of(0), 0, &Tried::default())
                    .unwrap()
                    .pair()
                    .0
            })
            .collect();
        assert!(firsts.len() > 1, "{firsts:?}");
    }

    /// An upstream as it says it is: its name, its balancer, its slow start's window, if it
    /// has one, and the addresses of its endpoints.
    type Stated = (&'static str, &'static str, Option<u64>, Vec<&'static str>);

    fn stated(upstreams: &[Stated]) -> Compiled {
        // None is an empty mapping: a key with nothing after it is null, not a mapping.
        let mut yaml = String::from("listeners: {}\nroutes: []\nupstreams:");
        yaml += if upstreams.is_empty() { " {}\n" } else { "\n" };
        for (name, balancer, window, addresses) in upstreams {
            let listed: Vec<String> = addresses.iter().map(|a| format!("\"{a}\"")).collect();
            let slow = window.map_or(String::new(), |ms| {
                format!(", slow_start: {{ window_ms: {ms} }}")
            });
            yaml += &format!(
                "  {name}: {{ load_balancer: {balancer}, endpoints: {{ listed: [{}] }}{slow} }}\n",
                listed.join(", ")
            );
        }
        let config: Config = serde_saphyr::from_str(&yaml).unwrap();
        compile(&config).unwrap()
    }

    /// Of a config and the one after it, what became of each upstream of the second.
    fn carried(before: &[Stated], after: &[Stated]) -> Vec<Carry> {
        let keys = Keys::default();
        let (first, second) = (stated(before), stated(after));
        let was = Destinations::reconcile(&first, &Destinations::default(), &keys, &[]);
        let now = Destinations::reconcile(&second, &was, &keys, &[]);
        Carry::between(&first, &was, &second, &now)
    }

    /// An upstream is the same when its name, endpoints, balancer and slow start all are,
    /// wherever it now sits; changed when its name is and anything else is not; new when
    /// the config before had no upstream of its name.
    #[test]
    fn a_reload_says_what_became_of_each_upstream() {
        let one = |balancer, window, addresses: &[&'static str]| -> Vec<Stated> {
            vec![("u", balancer, window, addresses.to_vec())]
        };
        let before = one("p2c", None, &["10.0.0.1:80", "10.0.0.2:80"]);
        assert_eq!(carried(&before, &before), [Carry::Same(0)]);
        for after in [
            one("p2c", None, &["10.0.0.1:80"]),
            one("p2c", None, &["10.0.0.2:80", "10.0.0.1:80"]),
            one("round_robin", None, &["10.0.0.1:80", "10.0.0.2:80"]),
            one("p2c", Some(1000), &["10.0.0.1:80", "10.0.0.2:80"]),
        ] {
            assert_eq!(carried(&before, &after), [Carry::Changed(0)], "{after:?}");
        }
        // "0new" sorts first, so "u" moves along one.
        let mut after = before.clone();
        after.insert(0, ("0new", "p2c", None, vec!["10.0.0.3:80"]));
        assert_eq!(carried(&before, &after), [Carry::New, Carry::Same(0)]);
    }

    fn an_upstream() -> impl Strategy<Value = Stated> {
        (
            proptest::sample::select(vec!["a", "b", "c", "d"]),
            proptest::sample::select(vec!["p2c", "round_robin"]),
            proptest::option::of(proptest::sample::select(vec![1000_u64, 2000])),
            proptest::sample::subsequence(
                vec!["10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80", "10.0.0.4:80"],
                0..=4,
            ),
        )
    }

    fn a_config() -> impl Strategy<Value = Vec<Stated>> {
        proptest::collection::vec(an_upstream(), 0..5).prop_map(|mut upstreams| {
            upstreams.sort_by_key(|upstream| upstream.0);
            upstreams.dedup_by_key(|upstream| upstream.0);
            upstreams
        })
    }

    /// Where `rc` came from among `old`: the position of the upstream state that held it,
    /// and the endpoint for a count; none for one made afresh.
    fn origin<T>(
        old: &[Rc<Upstream>],
        rc: &Rc<T>,
        of: impl Fn(&Upstream) -> Vec<Rc<T>>,
    ) -> Option<(usize, usize)> {
        old.iter().enumerate().find_map(|(at, upstream)| {
            of(upstream)
                .iter()
                .position(|held| Rc::ptr_eq(held, rc))
                .map(|endpoint| (at, endpoint))
        })
    }

    proptest! {
        /// Whatever two configs follow one another, a worker one config behind that keeps
        /// what the reload says is the same, and makes again only the rest, ends where one
        /// that finds everything it had by name ends: every count, place count and budget
        /// carried from the same state, and the same turn wherever the endpoints all stayed.
        #[test]
        fn following_the_reload_ends_where_finding_by_name_ends(
            before in a_config(),
            after in a_config(),
        ) {
            let keys = Keys::default();
            let (first, second) = (stated(&before), stated(&after));
            let was = Destinations::reconcile(&first, &Destinations::default(), &keys, &[]);
            let now = Destinations::reconcile(&second, &was, &keys, &[]);
            let mut initial = Balancing::default();
            initial.refresh(0, &first, &was, &[], &[], &[]);
            let old = initial.upstreams.clone();
            let carried = Carry::between(&first, &was, &second, &now);
            let mut fast = Balancing { generation: Some(0), upstreams: old.clone() };
            let mut by_name = Balancing { generation: Some(0), upstreams: old.clone() };
            fast.refresh(1, &second, &now, &[], &[], &carried);
            by_name.refresh(1, &second, &now, &[], &[], &[]);
            prop_assert_eq!(fast.upstreams.len(), by_name.upstreams.len());
            for (fast, by_name) in fast.upstreams.iter().zip(&by_name.upstreams) {
                prop_assert_eq!(&fast.name, &by_name.name);
                prop_assert_eq!(fast.balancer, by_name.balancer);
                prop_assert_eq!(fast.window, by_name.window);
                prop_assert_eq!(&fast.keys, &by_name.keys);
                let places = |u: &Upstream| vec![Rc::clone(&u.places)];
                let budget = |u: &Upstream| vec![Rc::clone(&u.budget)];
                let counts = |u: &Upstream| u.counts.to_vec();
                prop_assert_eq!(origin(&old, &fast.places, places), origin(&old, &by_name.places, places));
                prop_assert_eq!(origin(&old, &fast.budget, budget), origin(&old, &by_name.budget, budget));
                for (a, b) in fast.counts.iter().zip(by_name.counts.iter()) {
                    prop_assert_eq!(origin(&old, a, counts), origin(&old, b, counts));
                }
                if old.iter().any(|was| was.name == fast.name && was.keys == fast.keys) {
                    prop_assert_eq!(
                        format!("{:?}", fast.round_robin.get()),
                        format!("{:?}", by_name.round_robin.get())
                    );
                }
            }
        }
    }

    #[test]
    fn each_upstream_is_balanced_as_it_says() {
        let config = compiled(&[
            ("a", "p2c", &["10.0.0.1:80", "10.0.0.2:80"]),
            ("b", "round_robin", &["10.0.0.3:80", "10.0.0.4:80"]),
        ]);
        let keys = Keys::default();
        let mut balancing = Balancing::default();
        let destinations = state(&config, &Destinations::default(), &keys, &mut balancing, 0);
        assert_eq!(balancing.upstream(0).unwrap().balancer, LoadBalancer::P2c);
        // Round-robin takes its turns whatever is in flight: holding every pick, it still
        // alternates.
        let b = Rc::clone(balancing.upstream(1).unwrap());
        let held: Vec<(usize, InFlight)> = (0..4)
            .map(|_| {
                b.pick(destinations.of(1), 0, &Tried::default())
                    .unwrap()
                    .pair()
            })
            .collect();
        let order: Vec<usize> = held.iter().map(|(at, _)| *at).collect();
        assert_ne!(order[0], order[1]);
        assert_eq!(order[0], order[2]);
        // P2C with one of two held always takes the other.
        let a = Rc::clone(balancing.upstream(0).unwrap());
        let (first, _keep) = a
            .pick(destinations.of(0), 0, &Tried::default())
            .unwrap()
            .pair();
        for _ in 0..20 {
            assert_ne!(
                a.pick(destinations.of(0), 0, &Tried::default())
                    .unwrap()
                    .pair()
                    .0,
                first
            );
        }
    }
}
