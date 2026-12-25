//! A client kept on the endpoint its cookie names, on an upstream with session persistence
//! ([03 §6](../../../docs/03-data-plane.md)): where its request goes, and what its answer
//! says so that its next one goes there too.

use super::{Body, Snapshot};
use crate::balance::{Tried, Unkept};
use crate::downstream::h1::connection::Answered;
use crate::hashing::Keyed;
use crate::metrics::{Answer, Persisted, UpstreamCounters};
use crate::persistence::{Persisting, Pins};
use crate::upstream::balancing::{self, InFlight, Unpicked};
use crate::upstream::destination::ReuseIdentity;
use crate::way_back;
use edgerush_config::Protocol;
use std::cell::Cell;
use std::sync::Arc;

/// A request to an upstream with session persistence: what its client's cookies said, and
/// where it is going.
pub(super) struct Pinning {
    /// The upstream's, of the snapshot the request's endpoint is of.
    persisting: Arc<Persisting>,
    pins: Pins,
    /// Whether its client came by HTTPS, and is given a `Secure` cookie.
    secure: bool,
    /// The endpoint of its last try, by position: the one its answer is from.
    at: Cell<usize>,
    /// Why it is not where its client was pinned, if it is not.
    moved: Persisted,
}

impl Pinning {
    /// For a request that brought `pins`, on the listener in `came_on`, to the upstream at
    /// `upstream` of `snapshot`, if that upstream persists.
    pub(super) fn of(
        snapshot: &Snapshot,
        upstream: usize,
        came_on: usize,
        pins: Pins,
    ) -> Option<Box<Self>> {
        let secure = snapshot
            .listener(came_on)
            .is_some_and(|listener| listener.protocol == Protocol::Https);
        Some(Box::new(Self {
            persisting: Arc::clone(snapshot.persisting(upstream)?),
            pins,
            secure,
            at: Cell::new(0),
            moved: Persisted::New,
        }))
    }

    /// This request, on the upstream at `upstream` of `snapshot`, a newer one: none if that
    /// no longer persists.
    pub(super) fn on(&self, snapshot: &Snapshot, upstream: usize) -> Option<Box<Self>> {
        Some(Box::new(Self {
            persisting: Arc::clone(snapshot.persisting(upstream)?),
            pins: self.pins,
            secure: self.secure,
            at: Cell::new(0),
            moved: Persisted::New,
        }))
    }

    /// It is tried at the endpoint at `at`.
    pub(super) fn tried_at(&self, at: usize) {
        self.at.set(at);
    }

    /// It went to the endpoint at `at` for want of room at the one a look chose for it: moved
    /// for that only if that was where its client was pinned.
    pub(super) fn moved_full(&mut self, at: usize) {
        if self.persisting.names(&self.pins, self.at.replace(at)) {
            self.moved = Persisted::Full;
        }
    }

    /// Counts in `counters` whether it was kept where its client was pinned.
    pub(super) fn count(&self, counters: &UpstreamCounters) {
        let kept = self.persisting.names(&self.pins, self.at.get());
        counters.persisted(if kept { Persisted::Kept } else { self.moved });
    }

    /// Has `answered`, its upstream's answer to it, pin its client to the endpoint that
    /// answered, unless it is pinned there.
    ///
    /// # Errors
    ///
    /// [`Answer::Edits`], if the answer's head cannot take the cookie.
    pub(super) fn say(&self, answered: &mut Answered<Body>) -> Result<(), Answer> {
        let at = self.at.get();
        let Some(cookie) = self.persisting.set_cookie(&self.pins, at, self.secure) else {
            return Ok(());
        };
        match answered {
            Answered::Raw(answer, _) => way_back::pinned_answer(answer, cookie),
            Answered::Map(response) => way_back::pinned_answer(response, cookie),
        }
        .map_err(|_| Answer::Edits)
    }
}

/// What was chosen for a request: the endpoint, by position, its count unless it was only
/// looked at, and whether a full endpoint was passed over for it.
pub(super) type Chosen = (usize, Option<InFlight>, bool);

/// The endpoint `balance` takes among `destinations`, the first `zoned` of them its zone's:
/// the one a request's client is pinned to, `pinning`, while it is kept there, otherwise its
/// key's, if it is `keyed`, as GEP-1619 has the two together, and otherwise the balancer's
/// pick. Only looked at, where `later`, and not taken.
pub(super) fn choose(
    balance: &balancing::Upstream,
    destinations: &[Arc<ReuseIdentity>],
    zoned: usize,
    later: bool,
    pinning: Option<&mut Pinning>,
    keyed: Option<&Keyed>,
) -> Result<Chosen, Unpicked> {
    let Some(pinning) = pinning else {
        return balanced(balance, destinations, zoned, later, keyed);
    };
    pinning.moved = match pinning.persisting.find(&pinning.pins) {
        None if pinning.pins.is_empty() => Persisted::New,
        None => Persisted::Gone,
        Some(at) => match balance.keep(destinations, at, later) {
            Ok(counted) => {
                pinning.at.set(at);
                return Ok((at, counted, false));
            }
            Err(Unkept::Full) => Persisted::Full,
            Err(Unkept::NotServing) => Persisted::NotServing,
        },
    };
    let (at, counted, passed_over) = balanced(balance, destinations, zoned, later, keyed)?;
    pinning.at.set(at);
    Ok((at, counted, passed_over || pinning.moved == Persisted::Full))
}

/// Its key's endpoint or the balancer's pick, for a request nothing pins.
fn balanced(
    balance: &balancing::Upstream,
    destinations: &[Arc<ReuseIdentity>],
    zoned: usize,
    later: bool,
    keyed: Option<&Keyed>,
) -> Result<Chosen, Unpicked> {
    Ok(if later {
        let looked = balance.look_for(keyed, destinations, zoned, &Tried::default())?;
        (looked.at, None, looked.passed_over)
    } else {
        let picked = balance.pick_for(keyed, destinations, zoned, &Tried::default())?;
        (picked.at, Some(picked.counted), picked.passed_over)
    })
}
