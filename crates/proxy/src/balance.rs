//! Which endpoint of an upstream takes an exchange ([03 §6](../../docs/03-data-plane.md)):
//! `p2c`, two different endpoints drawn at random and the one with fewer exchanges in flight,
//! or `round_robin`, each endpoint in turn.
//!
//! Pure: what the endpoints are like — whether they serve, whether they have room, what is in
//! flight to them, how far into slow start they are — is asked of [`Candidates`], and every
//! random number of a caller's generator. Both balancers share four rules:
//!
//! - **Health**: an endpoint failing its checks is not taken, unless fewer than half serve,
//!   when health is ignored and any may be (Envoy's panic threshold at its default): probes
//!   that fail most of an upstream are likelier wrong, or about to put the rest under a load
//!   that fails them too, than a reason to answer every request 503.
//! - **Room**: an endpoint its protection says is full is never taken
//!   ([25 §4](../../docs/25-backend-protection.md)), and is drawn again (`p2c`) or passed
//!   over (`round_robin`) as one failing its checks is; when none that health allows has
//!   room there is no pick. A full endpoint is not a failing one: it does not count against
//!   the half that health needs, so a backend whose healthy pods are all full is refused
//!   rather than sent to those its checks fail.
//! - **Tried**: a retry takes no endpoint already tried, unless every one health and room
//!   allow has been, when any of them may be taken again (NGINX's tried set).
//! - **Slow start acts on the draw**: an endpoint in slow start, drawn or reached in turn, is
//!   kept with the probability of its [`Share`] and otherwise drawn again or passed over, so
//!   that its part follows the ramp whatever the load. After [`REFUSALS`] refusals the one in
//!   hand is kept: when most of what may be taken is ramping, refusing for ever would only
//!   spin. `p2c`'s second candidate is kept or not the once, and one refused leaves the
//!   first to go alone: drawn from all but the first, it would otherwise be the one other
//!   endpoint of an upstream of two every time. An upstream of one endpoint never ramps.
//!
//! What the common case costs — every endpoint serving, with room, none ramping, a first try
//! — is one look at each endpoint drawn: no endpoint is counted, and no list is made, unless
//! one drawn may not be taken. Full endpoints cost reads, never writes, and only while one is
//! drawn.
//!
//! **Zones**: where an upstream's endpoints hinted for the data plane's zone come first,
//! [`zone`] says whether a pick keeps to them, which it does while at least half of them
//! serve with room — a full one counted as failing, so that a zone whose pods fill spills to
//! the others before its backend is refused (25 §4) — and one that serves with room is not
//! yet tried; the balancer then draws from them alone,
//! under the same rules, which neither ignore health nor take one tried again among them.
//! Otherwise it draws from the whole upstream. That look is one at each of the zone's
//! endpoints, for an upstream that has a zone; one that has none pays nothing.

// What is here is `pub` so that the benchmarks, which are a crate of their own, can name it.
// The module is public only when they are being built, so in an ordinary build none of this
// is API.
#![cfg_attr(not(feature = "fuzzing"), allow(unreachable_pub))]

use std::num::NonZeroU32;

#[cfg(test)]
mod dead_pod;
#[cfg(test)]
mod simulation;

/// How often an endpoint in slow start may be refused, for one pick, before the one in hand
/// is kept. Where one old endpoint is left beside nine new ones at a tenth, it takes about
/// 45% of the requests rather than the 53% its share is; more refusals come nearer, and cost
/// a random number each.
pub const REFUSALS: u32 = 8;

/// What part of a full endpoint's share one takes, in 65,536ths: [`Share::FULL`] for one not
/// in slow start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Share(u32);

impl Share {
    /// All of it: an endpoint not in slow start.
    pub const FULL: Self = Self(1 << 16);

    /// `parts` 65,536ths of a full share, at most all of it.
    pub fn of(parts: u32) -> Self {
        Self(parts.min(Self::FULL.0))
    }

    /// Where slow start has an endpoint `elapsed` milliseconds into a ramp of `window`: a
    /// tenth of a full share at its start, rising linearly to all of it at its end (Envoy's
    /// curve at its defaults). The tenth at the start is so that a pod just ready is used at
    /// once, if lightly, rather than hardly at all for the first part of the window.
    pub fn ramped(elapsed: u64, window: u64) -> Self {
        if elapsed >= window {
            return Self::FULL;
        }
        let full = u128::from(Self::FULL.0);
        let floor = full.div_ceil(10);
        // Below `window`, so below `full` and within a `u32`.
        let parts = floor + (full - floor) * u128::from(elapsed) / u128::from(window);
        Self::of(u32::try_from(parts).unwrap_or(Self::FULL.0))
    }

    /// A bound on requests in flight, `cap`, as an endpoint of this share has it: the same
    /// part of it, rounded down, never below one (25 §4). A cold pod that every other pod's
    /// fullness sends everything to takes no more than its ramp allows; at one it still
    /// takes a request.
    pub fn bound(self, cap: NonZeroU32) -> NonZeroU32 {
        let part = (u64::from(cap.get()) * u64::from(self.0)) >> 16;
        // At most `cap`, the share being at most a whole one.
        NonZeroU32::new(u32::try_from(part).unwrap_or(cap.get())).unwrap_or(NonZeroU32::MIN)
    }

    /// Whether an endpoint of this share, drawn, is kept, given a number uniform over `u64`.
    /// Its top sixteen bits are uniform over 0..65,536, so a share of `p` is kept with the
    /// probability `p / 65,536`, and a full one always.
    fn keeps(self, random: u64) -> bool {
        (random >> 48) < u64::from(self.0)
    }
}

/// The endpoints of one upstream, as a balancer sees them, by position.
pub trait Candidates {
    /// How many there are to pick from. Past them may be some that only a client pinned to
    /// one is sent to, which no balancer looks at and only [`kept`] is asked of: pods that
    /// drain.
    fn count(&self) -> usize;
    /// Whether the endpoint at `at` passes its checks, or has none.
    fn serves(&self, at: usize) -> bool;
    /// Whether it has room for another exchange: always, unless its upstream is protected
    /// and it has as many in flight as its bound allows (25 §3). Asked of every endpoint a
    /// pick considers, so for an unprotected upstream it is best a constant `true` the
    /// compiler can fold away, not a value looked at (25 §8).
    fn has_room(&self, at: usize) -> bool;
    /// Told that the endpoint at `at`, drawn or come to in turn, had no room and was passed
    /// over: not for one only looked at in working out a rule (25 §8). Nothing by default.
    fn passed_over(&self, _at: usize) {}
    /// How many exchanges this worker has in flight to it.
    fn in_flight(&self, at: usize) -> u32;
    /// How far into slow start it is: [`Share::FULL`] for one that is not.
    fn share(&self, at: usize) -> Share;
    /// Whether it is out for want of a connection to it, and not only for what its checks
    /// say ([`kept`]). Never by default.
    fn set_aside(&self, _at: usize) -> bool {
        false
    }
}

/// The endpoints a request has already been sent to, by position, for its retries to keep
/// away from.
#[derive(Debug, Clone, Default)]
pub struct Tried {
    at: [usize; Self::MOST],
    len: usize,
}

impl Tried {
    /// A request's first try and its most retries (five: a rule's `attempts`, 07 §1).
    const MOST: usize = 6;

    /// Adds `at` to what has been tried. Past [`Self::MOST`], which no request reaches, the
    /// oldest are what is kept.
    pub fn add(&mut self, at: usize) {
        if let Some(slot) = self.at.get_mut(self.len) {
            *slot = at;
            self.len += 1;
        }
    }

    fn contains(&self, at: usize) -> bool {
        self.at
            .get(..self.len)
            .is_some_and(|tried| tried.contains(&at))
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// The first endpoints of an upstream, its zone's, as a balancer sees them alone.
#[derive(Debug, Clone, Copy)]
pub struct Zone<'a, C> {
    all: &'a C,
    zoned: usize,
}

impl<C: Candidates> Candidates for Zone<'_, C> {
    fn count(&self) -> usize {
        self.zoned
    }

    fn serves(&self, at: usize) -> bool {
        self.all.serves(at)
    }

    fn has_room(&self, at: usize) -> bool {
        self.all.has_room(at)
    }

    fn passed_over(&self, at: usize) {
        self.all.passed_over(at);
    }

    fn in_flight(&self, at: usize) -> u32 {
        self.all.in_flight(at)
    }

    fn share(&self, at: usize) -> Share {
        self.all.share(at)
    }
}

/// The zone's endpoints, the first `zoned` of `candidates`, if a pick keeps to them
/// ([03 §6](../../docs/03-data-plane.md)): while at least half of them serve with room, so
/// that its survivors do not take its whole load and its full pods spill to the other zones
/// before anything is refused (25 §4), and one that serves with room is not yet tried.
/// Otherwise none, and the whole upstream is drawn from under its rules; none too when the
/// zone is all of them, or none.
pub fn zone<'a, C: Candidates>(
    candidates: &'a C,
    zoned: usize,
    tried: &Tried,
) -> Option<Zone<'a, C>> {
    if zoned == 0 || zoned >= candidates.count() {
        return None;
    }
    let mut serving = 0;
    let mut untried = false;
    for at in 0..zoned {
        if candidates.serves(at) && candidates.has_room(at) {
            serving += 1;
            untried |= !tried.contains(at);
        }
    }
    (serving * 2 >= zoned && untried).then_some(Zone {
        all: candidates,
        zoned,
    })
}

/// Which endpoints may be taken for one pick, worked out only once one drawn may not be.
#[derive(Debug, Clone, Copy)]
struct Rule {
    /// Fewer than half serve: any may be taken, whatever its checks say.
    health_ignored: bool,
    /// Every endpoint health and room allow has been tried: any of them may be taken again.
    tried_ignored: bool,
    /// How many may be taken: none when every one health allows is full.
    count: usize,
}

impl Rule {
    fn of(candidates: &impl Candidates, tried: &Tried) -> Self {
        let endpoints = candidates.count();
        // Whether each serves, and is full, in one look at each. The full are what is
        // counted, not those with room: where room is a constant, as an unprotected
        // upstream's is, their counts are a constant nought and fold away, leaving the count
        // of those that serve as it was before protection.
        let (mut serving, mut serving_full, mut full) = (0, 0, 0);
        for at in 0..endpoints {
            let serves = candidates.serves(at);
            let is_full = !candidates.has_room(at);
            serving += usize::from(serves);
            serving_full += usize::from(serves && is_full);
            full += usize::from(is_full);
        }
        // Fullness is not failure: it leaves the half that health needs as it is.
        let health_ignored = too_few(serving, endpoints);
        let allowed = if health_ignored {
            endpoints - full
        } else {
            serving - serving_full
        };
        let untried = if tried.is_empty() {
            allowed
        } else {
            (0..endpoints)
                .filter(|&at| {
                    (health_ignored || candidates.serves(at))
                        && candidates.has_room(at)
                        && !tried.contains(at)
                })
                .count()
        };
        let tried_ignored = untried == 0;
        Self {
            health_ignored,
            tried_ignored,
            count: if tried_ignored { allowed } else { untried },
        }
    }

    fn allows(&self, candidates: &impl Candidates, tried: &Tried, at: usize) -> bool {
        (self.health_ignored || candidates.serves(at))
            && candidates.has_room(at)
            && (self.tried_ignored || !tried.contains(at))
    }
}

/// Whether so few of the `endpoints`, `serving`, serve that health is ignored: fewer than
/// half.
fn too_few(serving: usize, endpoints: usize) -> bool {
    serving * 2 < endpoints
}

/// Why a client is not kept on the endpoint it is pinned to, or a key's request is not sent
/// to the key's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unkept {
    /// It does not serve.
    NotServing,
    /// It has no room.
    Full,
}

/// Whether a client pinned to the endpoint at `at` is kept on it
/// ([03 §6](../../docs/03-data-plane.md)): while a balancer could take it, by health and by
/// room, but whatever its zone and its slow start, which share out the clients not yet
/// pinned. One failing its checks is kept while health is ignored, so that checks that are
/// wrong do not move every client; one set aside, which nothing connects to, never is, since
/// its clients would otherwise be failed for as long as most of the upstream is down. Nor is
/// a pod that drains, past those picked from, once it fails its checks: it is on its way out
/// whatever becomes of the others, and is not counted among them.
///
/// # Errors
///
/// Why it is not, and then the client is anyone's: a balancer picks for it.
pub fn kept(candidates: &impl Candidates, at: usize) -> Result<(), Unkept> {
    if !candidates.serves(at) {
        let endpoints = candidates.count();
        let serving = (0..endpoints).filter(|&at| candidates.serves(at)).count();
        if at >= endpoints || candidates.set_aside(at) || !too_few(serving, endpoints) {
            return Err(Unkept::NotServing);
        }
    }
    if candidates.has_room(at) {
        Ok(())
    } else {
        Err(Unkept::Full)
    }
}

/// A key's endpoint, `scores` saying how each scores for it, by position
/// ([`crate::hashing`]): of those a balancer could take, by health, room and what was tried,
/// the highest, whatever its zone; and, where that is not the highest of all, its own, why
/// not. `None` only if there are no endpoints, or none that health allows has room.
///
/// While health is ignored one set aside, which nothing connects to, is still passed over
/// for one that is not, as [`kept`] has it: its keys would otherwise all be failed for as
/// long as most of the upstream is down, where a draw fails each request only at times.
///
/// Every endpoint is scored, and one looked at, where that one may be taken; each is looked
/// at only where it may not. An endpoint whose score ties another's is another address of
/// the same pod, and the first is taken.
pub fn hashed(
    candidates: &impl Candidates,
    tried: &Tried,
    scores: impl Iterator<Item = u64> + Clone,
) -> Option<(usize, Option<Unkept>)> {
    let endpoints = candidates.count();
    let scored = || scores.clone().take(endpoints).enumerate();
    let highest = |may: &dyn Fn(usize) -> bool| {
        scored()
            .filter(|&(at, _)| may(at))
            .reduce(|best, next| if next.1 > best.1 { next } else { best })
    };
    let (own, _) = scored().reduce(|best, next| if next.1 > best.1 { next } else { best })?;
    let (serves, has_room) = (candidates.serves(own), candidates.has_room(own));
    if serves && has_room && !tried.contains(own) {
        return Some((own, None));
    }
    let rule = Rule::of(candidates, tried);
    let allows = |at| rule.allows(candidates, tried, at);
    let (at, score) =
        highest(&|at| allows(at) && !candidates.set_aside(at)).or_else(|| highest(&allows))?;
    for (above, _) in scored().filter(|&(_, scored)| scored > score) {
        if !candidates.has_room(above) {
            candidates.passed_over(above);
        }
    }
    let why = if at == own {
        None
    } else if !serves {
        Some(Unkept::NotServing)
    } else if !has_room {
        Some(Unkept::Full)
    } else {
        // A retry's: a try went there.
        None
    };
    Some((at, why))
}

/// What a pick found of an endpoint it looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Look {
    /// It may be taken.
    Taken,
    /// It may not be, for being full.
    Full,
    /// It may not be, for anything else: failing its checks, or tried.
    Refused,
}

/// One pick's view of the endpoints: its rule, once it is needed.
struct Pick<'a, C, R> {
    candidates: &'a C,
    tried: &'a Tried,
    rule: Option<Rule>,
    random: &'a mut R,
}

impl<C: Candidates, R: FnMut() -> u64> Pick<'_, C, R> {
    fn random(&mut self) -> u64 {
        (self.random)()
    }

    /// Whether the endpoint at `at` may be taken. A serving endpoint with room not yet tried
    /// always may, whatever the rule, so the rule is worked out only for one that is not.
    fn allows(&mut self, at: usize) -> bool {
        self.looks_at(at) == Look::Taken
    }

    /// [`Self::allows`], and if it may not be taken, whether that is for being full: where
    /// room is a constant, as an unprotected upstream's is, [`Look::Full`] is never given,
    /// and what a caller does with it folds away. Always inlined for that: a caller that
    /// cannot see it cannot tell, and keeps the branch, and the rule worked out under it,
    /// in its loop. The rule itself stays apart, in [`Self::by_the_rule`].
    #[inline(always)]
    fn looks_at(&mut self, at: usize) -> Look {
        if self.candidates.serves(at) && !self.tried.contains(at) && self.candidates.has_room(at) {
            return Look::Taken;
        }
        if !self.candidates.has_room(at) {
            self.candidates.passed_over(at);
            return Look::Full;
        }
        self.by_the_rule(at)
    }

    /// Whether the endpoint at `at`, which has room, may be taken by the rule.
    fn by_the_rule(&mut self, at: usize) -> Look {
        let rule = self.rule();
        if rule.allows(self.candidates, self.tried, at) {
            Look::Taken
        } else {
            Look::Refused
        }
    }

    fn rule(&mut self) -> Rule {
        *self
            .rule
            .get_or_insert_with(|| Rule::of(self.candidates, self.tried))
    }

    /// One endpoint that may be taken, other than `besides`, each as likely as any other;
    /// `None` if there is none.
    ///
    /// A first draw over every endpoint is kept if it may be taken; otherwise a second is
    /// made over those that may. Each that may is then as likely as any other: `1/n` from the
    /// first draw, plus `(1 - m/n)/m` from the second, which is `1/m`.
    fn draw(&mut self, besides: Option<usize>) -> Option<usize> {
        let endpoints = self.candidates.count();
        let slots = endpoints - usize::from(besides.is_some());
        let at = skip(index(self.random(), slots)?, besides);
        if self.allows(at) {
            return Some(at);
        }
        let rule = self.rule();
        let left = rule.count.saturating_sub(usize::from(besides.is_some()));
        let nth = index(self.random(), left)?;
        (0..endpoints)
            .filter(|&at| Some(at) != besides && rule.allows(self.candidates, self.tried, at))
            .nth(nth)
    }

    /// [`Self::draw`], drawn again while slow start refuses what it drew, [`REFUSALS`] times
    /// at most.
    fn draw_ramped(&mut self, besides: Option<usize>) -> Option<usize> {
        let mut at = self.draw(besides)?;
        // One endpoint never ramps: there is nothing to send its share to instead.
        if self.candidates.count() == 1 {
            return Some(at);
        }
        for _ in 0..REFUSALS {
            let share = self.candidates.share(at);
            if share == Share::FULL || share.keeps(self.random()) {
                break;
            }
            at = self.draw(besides)?;
        }
        Some(at)
    }

    /// [`Self::draw`], kept only if slow start keeps it the once: `None` if refused. For
    /// `p2c`'s second candidate, whose draw leaves the first out: drawn again while refused,
    /// an upstream of two would draw the other every time, and the cap would keep it, so a
    /// ramping endpoint would be in every comparison and win all it is the less busy in.
    fn draw_kept(&mut self, besides: Option<usize>) -> Option<usize> {
        let at = self.draw(besides)?;
        let share = self.candidates.share(at);
        (share == Share::FULL || share.keeps(self.random())).then_some(at)
    }
}

/// `random` brought into `0..slots`; `None` if there are no slots.
fn index(random: u64, slots: usize) -> Option<usize> {
    let slots = u64::try_from(slots).ok()?;
    usize::try_from(random.checked_rem(slots)?).ok()
}

/// The `at`th slot of a range that leaves `besides` out, as a position in the whole range.
fn skip(at: usize, besides: Option<usize>) -> usize {
    match besides {
        Some(besides) if at >= besides => at + 1,
        _ => at,
    }
}

/// `p2c`: two different endpoints that may be taken, drawn at random, and of them the one
/// with fewer exchanges in flight; the first drawn on a tie. The one that may be taken if
/// there is only one, and the first if slow start refuses the second; `None` only if there
/// are no endpoints, or none that health allows has room.
///
/// Two *different* endpoints: two draws that may land on the same one would give the busier
/// of two pods a quarter of the requests (Envoy says so of its own).
pub fn p2c(
    candidates: &impl Candidates,
    tried: &Tried,
    random: &mut impl FnMut() -> u64,
) -> Option<usize> {
    let mut pick = Pick {
        candidates,
        tried,
        rule: None,
        random,
    };
    let first = pick.draw_ramped(None)?;
    if candidates.count() == 1 {
        return Some(first);
    }
    // A second refused by slow start leaves the first to go alone.
    let Some(second) = pick.draw_kept(Some(first)) else {
        return Some(first);
    };
    if candidates.in_flight(second) < candidates.in_flight(first) {
        Some(second)
    } else {
        Some(first)
    }
}

/// `round_robin`, for one upstream in one worker: each endpoint that may be taken in turn.
#[derive(Debug, Clone, Copy, Default)]
pub struct RoundRobin {
    /// Where the next turn starts looking: one past the endpoint last taken. An endpoint
    /// passed over gives its turn to none: the next one taken is the next that may be, and
    /// the turn after that starts after it, so every endpoint that may be taken is taken once
    /// in each round.
    next: usize,
}

impl RoundRobin {
    /// Starting at the endpoint at `start`, taken modulo however many there are. A worker
    /// draws it at random, and again for each new list of endpoints: started at the first,
    /// every worker, and every gateway pod, would send its first request to the same pod and
    /// go on in lock step.
    pub fn starting_at(start: usize) -> Self {
        Self { next: start }
    }

    /// The endpoint whose turn it is; `None` only if there are no endpoints, or none that
    /// health allows has room. Random numbers are drawn only for an endpoint in slow start.
    pub fn pick(
        &mut self,
        candidates: &impl Candidates,
        tried: &Tried,
        random: &mut impl FnMut() -> u64,
    ) -> Option<usize> {
        let endpoints = candidates.count();
        let mut at = self.next.checked_rem(endpoints)?;
        let mut pick = Pick {
            candidates,
            tried,
            rule: None,
            random,
        };
        let mut refusals = 0;
        // Unless every one is full, some endpoint may be taken, so each round of them finds
        // one, and each refusal costs at most a round: this many steps find one.
        for _ in 0..endpoints * (REFUSALS as usize + 1) {
            let look = pick.looks_at(at);
            if look != Look::Taken {
                // Only every one full leaves none to take, so only a full one is a reason to
                // ask; and if every one health allows is full, a round reaches one, since
                // health allows some (it is ignored unless half serve).
                if look == Look::Full && pick.rule().count == 0 {
                    return None;
                }
            } else {
                let share = candidates.share(at);
                if endpoints == 1
                    || refusals == REFUSALS
                    || share == Share::FULL
                    || share.keeps(pick.random())
                {
                    self.next = at + 1;
                    return Some(at);
                }
                refusals += 1;
            }
            at = (at + 1) % endpoints;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::BTreeSet;

    /// Endpoints as a test states them.
    #[derive(Debug, Clone)]
    struct Endpoints {
        serves: Vec<bool>,
        room: Vec<bool>,
        in_flight: Vec<u32>,
        share: Vec<Share>,
    }

    impl Endpoints {
        fn serving(count: usize) -> Self {
            Self {
                serves: vec![true; count],
                room: vec![true; count],
                in_flight: vec![0; count],
                share: vec![Share::FULL; count],
            }
        }

        fn with_health(serves: &[bool]) -> Self {
            Self {
                serves: serves.to_vec(),
                ..Self::serving(serves.len())
            }
        }

        /// Every one serving, those whose `room` is false full.
        fn with_room(room: &[bool]) -> Self {
            Self {
                room: room.to_vec(),
                ..Self::serving(room.len())
            }
        }
    }

    impl Candidates for Endpoints {
        fn count(&self) -> usize {
            self.serves.len()
        }
        fn serves(&self, at: usize) -> bool {
            self.serves[at]
        }
        fn has_room(&self, at: usize) -> bool {
            self.room[at]
        }
        fn in_flight(&self, at: usize) -> u32 {
            self.in_flight[at]
        }
        fn share(&self, at: usize) -> Share {
            self.share[at]
        }
    }

    /// `Endpoints`, those at `aside` out for want of a connection, as well as whatever they
    /// say of serving.
    #[derive(Debug)]
    struct Aside {
        endpoints: Endpoints,
        aside: Vec<bool>,
    }

    impl Candidates for Aside {
        fn count(&self) -> usize {
            self.endpoints.count()
        }
        fn serves(&self, at: usize) -> bool {
            self.endpoints.serves(at) && !self.aside[at]
        }
        fn has_room(&self, at: usize) -> bool {
            self.endpoints.has_room(at)
        }
        fn in_flight(&self, at: usize) -> u32 {
            self.endpoints.in_flight(at)
        }
        fn share(&self, at: usize) -> Share {
            self.endpoints.share(at)
        }
        fn set_aside(&self, at: usize) -> bool {
            self.aside[at]
        }
    }

    #[test]
    fn a_pinned_client_is_kept_while_its_endpoint_serves_with_room() {
        let mut four = Endpoints::serving(4);
        four.in_flight = vec![0, 90, 0, 0];
        four.share[1] = Share::of(0);
        assert_eq!(kept(&four, 1), Ok(()), "however busy, however new");
        four.room[1] = false;
        assert_eq!(kept(&four, 1), Err(Unkept::Full));
        four.serves[1] = false;
        assert_eq!(kept(&four, 1), Err(Unkept::NotServing));
        assert_eq!(kept(&four, 2), Ok(()));
    }

    #[test]
    fn a_pinned_client_is_kept_through_checks_that_fail_most_but_never_on_one_set_aside() {
        let failing = |serves: &[bool], aside: &[bool]| Aside {
            endpoints: Endpoints::with_health(serves),
            aside: aside.to_vec(),
        };
        // Half still serve: its checks are believed.
        let half = failing(&[true, false], &[false, false]);
        assert_eq!(kept(&half, 1), Err(Unkept::NotServing));
        // Fewer than half do: they are not.
        let most = failing(&[true, false, false], &[false, false, false]);
        assert_eq!(kept(&most, 1), Ok(()));
        // But nothing connects to this one.
        let aside = failing(&[true, false, true], &[false, false, true]);
        assert_eq!(kept(&aside, 1), Ok(()));
        assert_eq!(kept(&aside, 2), Err(Unkept::NotServing));
    }

    /// `Endpoints`, of which only the first are picked from: the rest drain.
    struct Draining {
        endpoints: Endpoints,
        taking: usize,
    }

    impl Candidates for Draining {
        fn count(&self) -> usize {
            self.taking
        }
        fn serves(&self, at: usize) -> bool {
            self.endpoints.serves(at)
        }
        fn has_room(&self, at: usize) -> bool {
            self.endpoints.has_room(at)
        }
        fn in_flight(&self, at: usize) -> u32 {
            self.endpoints.in_flight(at)
        }
        fn share(&self, at: usize) -> Share {
            self.endpoints.share(at)
        }
    }

    #[test]
    fn a_pinned_client_is_kept_on_a_draining_pod_only_while_that_serves_with_room() {
        let draining = |serves: &[bool], taking: usize| Draining {
            endpoints: Endpoints::with_health(serves),
            taking,
        };
        assert_eq!(kept(&draining(&[true, true], 1), 1), Ok(()));
        // The others are what they are without it: one serving of two is half.
        assert_eq!(
            kept(&draining(&[true, false, true], 2), 1),
            Err(Unkept::NotServing)
        );
        // Checks that fail most are not believed of the others, but are of it.
        let most = draining(&[true, false, false, false], 3);
        assert_eq!(kept(&most, 1), Ok(()));
        assert_eq!(kept(&most, 3), Err(Unkept::NotServing));
        // With no other left at all.
        assert_eq!(kept(&draining(&[true], 0), 0), Ok(()));
        assert_eq!(kept(&draining(&[false], 0), 0), Err(Unkept::NotServing));
        let mut full = draining(&[true, true], 1);
        full.endpoints.room[1] = false;
        assert_eq!(kept(&full, 1), Err(Unkept::Full));
    }

    /// `Endpoints`, and which of them the balancer said it passed over.
    struct Noting {
        endpoints: Endpoints,
        passed: std::cell::RefCell<Vec<usize>>,
    }

    impl Candidates for Noting {
        fn count(&self) -> usize {
            self.endpoints.count()
        }
        fn serves(&self, at: usize) -> bool {
            self.endpoints.serves(at)
        }
        fn has_room(&self, at: usize) -> bool {
            self.endpoints.has_room(at)
        }
        fn passed_over(&self, at: usize) {
            self.passed.borrow_mut().push(at);
        }
        fn in_flight(&self, at: usize) -> u32 {
            self.endpoints.in_flight(at)
        }
        fn share(&self, at: usize) -> Share {
            self.endpoints.share(at)
        }
    }

    /// A full endpoint is passed over only when it is drawn, or come to in turn: one that the
    /// zone's rule, or the rule a second draw works out, only looks at is not (25 §8), so a
    /// full pod beside a zone kept to is not counted at every pick.
    #[test]
    fn only_a_full_endpoint_drawn_is_passed_over() {
        // The first failing its checks, the second full.
        let noting = || Noting {
            endpoints: Endpoints {
                serves: vec![false, true, true, true],
                ..Endpoints::with_room(&[true, false, true, true])
            },
            passed: std::cell::RefCell::new(Vec::new()),
        };
        let zoned = Noting {
            endpoints: Endpoints::with_room(&[true, false, true, true]),
            passed: std::cell::RefCell::new(Vec::new()),
        };
        assert!(zone(&zoned, 3, &Tried::default()).is_some());
        assert!(zoned.passed.borrow().is_empty(), "the zone's rule looked");

        // Drawn: the failing one first, so the rule is worked out, which looks at the full
        // one; then the first two with room.
        let looked = noting();
        assert_eq!(p2c(&looked, &Tried::default(), &mut || 0), Some(2));
        assert!(looked.passed.borrow().is_empty(), "the rule looked");

        // Drawn as the first, and again as the second, each time passed over for one with
        // room: the last and the third.
        let drawn = noting();
        assert_eq!(p2c(&drawn, &Tried::default(), &mut || 1), Some(3));
        assert_eq!(*drawn.passed.borrow(), [1, 1]);

        let mut round_robin = RoundRobin::starting_at(1);
        let turned = noting();
        let mut random = generator(7);
        assert_eq!(
            round_robin.pick(&turned, &Tried::default(), &mut random),
            Some(2)
        );
        assert_eq!(*turned.passed.borrow(), [1]);
    }

    /// SplitMix64, as the data plane's own generator: seeded, so every run draws the same.
    fn generator(seed: u64) -> impl FnMut() -> u64 {
        let mut state = seed;
        move || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mixed = (state ^ (state >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            mixed ^ (mixed >> 31)
        }
    }

    fn tried(positions: &[usize]) -> Tried {
        let mut tried = Tried::default();
        for &at in positions {
            tried.add(at);
        }
        tried
    }

    /// The naive reference: which endpoints may be taken, by the rules as 03 §6 and 25 §4
    /// state them, worked out in full every time.
    fn may_take(endpoints: &Endpoints, tried: &[usize]) -> BTreeSet<usize> {
        let all: BTreeSet<usize> = (0..endpoints.count()).collect();
        let serving: BTreeSet<usize> = all
            .iter()
            .copied()
            .filter(|&at| endpoints.serves[at])
            .collect();
        let healthy = if serving.len() * 2 < all.len() {
            all
        } else {
            serving
        };
        let allowed: BTreeSet<usize> = healthy
            .into_iter()
            .filter(|&at| endpoints.room[at])
            .collect();
        let untried: BTreeSet<usize> = allowed
            .iter()
            .copied()
            .filter(|at| !tried.contains(at))
            .collect();
        if untried.is_empty() { allowed } else { untried }
    }

    /// How often each endpoint is picked in `picks` picks.
    fn tally(
        endpoints: usize,
        picks: usize,
        mut pick: impl FnMut() -> Option<usize>,
    ) -> Vec<usize> {
        let mut counts = vec![0; endpoints];
        for _ in 0..picks {
            counts[pick().unwrap()] += 1;
        }
        counts
    }

    #[test]
    fn no_endpoints_is_no_pick() {
        let none = Endpoints::serving(0);
        let mut random = generator(1);
        assert_eq!(p2c(&none, &Tried::default(), &mut random), None);
        assert_eq!(
            RoundRobin::starting_at(3).pick(&none, &Tried::default(), &mut random),
            None
        );
    }

    #[test]
    fn one_endpoint_is_always_the_pick_even_while_it_ramps() {
        let mut one = Endpoints::serving(1);
        one.share[0] = Share::of(0);
        let mut random = generator(2);
        let mut round_robin = RoundRobin::starting_at(7);
        for _ in 0..100 {
            assert_eq!(p2c(&one, &Tried::default(), &mut random), Some(0));
            assert_eq!(
                round_robin.pick(&one, &Tried::default(), &mut random),
                Some(0)
            );
        }
    }

    #[test]
    fn p2c_takes_the_one_with_fewer_in_flight_of_the_two_it_draws() {
        // Two endpoints: both are always drawn, so the less busy always wins.
        let mut two = Endpoints::serving(2);
        two.in_flight = vec![5, 3];
        let mut random = generator(3);
        for _ in 0..100 {
            assert_eq!(p2c(&two, &Tried::default(), &mut random), Some(1));
        }
    }

    #[test]
    fn p2c_spreads_evenly_over_endpoints_equally_busy() {
        let four = Endpoints::serving(4);
        let mut random = generator(4);
        let counts = tally(4, 40_000, || p2c(&four, &Tried::default(), &mut random));
        for count in counts {
            assert!((9_500..=10_500).contains(&count), "{count}");
        }
    }

    #[test]
    fn p2c_sends_a_stalled_endpoint_nothing_while_another_may_be_taken() {
        let mut three = Endpoints::serving(3);
        three.in_flight = vec![0, 40, 0];
        let mut random = generator(5);
        let counts = tally(3, 3_000, || p2c(&three, &Tried::default(), &mut random));
        assert_eq!(counts[1], 0);
    }

    #[test]
    fn p2c_favours_the_least_busy_about_twice_over() {
        // With distinct pairs out of four, the least busy is in half the pairs and wins them
        // all; the busiest wins none.
        let mut four = Endpoints::serving(4);
        four.in_flight = vec![1, 2, 3, 4];
        let mut random = generator(6);
        let counts = tally(4, 60_000, || p2c(&four, &Tried::default(), &mut random));
        assert!((29_000..=31_000).contains(&counts[0]), "{counts:?}");
        assert_eq!(counts[3], 0, "{counts:?}");
    }

    #[test]
    fn p2c_spreads_evenly_over_those_that_serve_when_some_do_not() {
        // A first draw that lands on one failing its checks is drawn again among those that
        // serve, so that none of them comes up more often for sitting after it.
        let six = Endpoints::with_health(&[true, false, true, true, false, true]);
        let mut random = generator(15);
        let counts = tally(6, 40_000, || p2c(&six, &Tried::default(), &mut random));
        for at in [0, 2, 3, 5] {
            assert!((9_500..=10_500).contains(&counts[at]), "{counts:?}");
        }
    }

    #[test]
    fn round_robin_takes_each_endpoint_once_a_round_from_its_start() {
        let four = Endpoints::serving(4);
        let mut random = generator(7);
        let mut round_robin = RoundRobin::starting_at(6);
        let picked: Vec<usize> = (0..8)
            .map(|_| {
                round_robin
                    .pick(&four, &Tried::default(), &mut random)
                    .unwrap()
            })
            .collect();
        assert_eq!(picked, [2, 3, 0, 1, 2, 3, 0, 1]);
    }

    #[test]
    fn round_robin_passes_over_an_endpoint_failing_its_checks_without_doubling_the_next() {
        let four = Endpoints::with_health(&[true, true, false, true]);
        let mut random = generator(8);
        let mut round_robin = RoundRobin::starting_at(0);
        let picked: Vec<usize> = (0..6)
            .map(|_| {
                round_robin
                    .pick(&four, &Tried::default(), &mut random)
                    .unwrap()
            })
            .collect();
        assert_eq!(picked, [0, 1, 3, 0, 1, 3]);
    }

    #[test]
    fn round_robin_draws_no_random_number_while_nothing_ramps() {
        let four = Endpoints::with_health(&[true, false, true, true]);
        let mut drawn = 0;
        let mut random = || {
            drawn += 1;
            0
        };
        let mut round_robin = RoundRobin::starting_at(0);
        for _ in 0..12 {
            round_robin.pick(&four, &Tried::default(), &mut random);
        }
        assert_eq!(drawn, 0);
    }

    #[test]
    fn health_is_ignored_below_half_serving() {
        // One of three serves: any may be taken.
        let mostly_failing = Endpoints::with_health(&[false, true, false]);
        let mut random = generator(9);
        let counts = tally(3, 3_000, || {
            p2c(&mostly_failing, &Tried::default(), &mut random)
        });
        assert!(counts.iter().all(|&count| count > 0), "{counts:?}");
        let mut round_robin = RoundRobin::starting_at(0);
        let picked: Vec<usize> = (0..3)
            .map(|_| {
                round_robin
                    .pick(&mostly_failing, &Tried::default(), &mut random)
                    .unwrap()
            })
            .collect();
        assert_eq!(picked, [0, 1, 2]);
    }

    #[test]
    fn half_serving_is_enough_to_keep_to_those_that_serve() {
        let half = Endpoints::with_health(&[false, true, false, true]);
        let mut random = generator(10);
        let counts = tally(4, 4_000, || p2c(&half, &Tried::default(), &mut random));
        assert_eq!((counts[0], counts[2]), (0, 0), "{counts:?}");
    }

    #[test]
    fn a_retry_keeps_away_from_every_endpoint_tried() {
        let four = Endpoints::serving(4);
        let already = tried(&[0, 2]);
        let mut random = generator(11);
        let counts = tally(4, 4_000, || p2c(&four, &already, &mut random));
        assert_eq!((counts[0], counts[2]), (0, 0), "{counts:?}");
        let mut round_robin = RoundRobin::starting_at(0);
        for _ in 0..8 {
            let at = round_robin.pick(&four, &already, &mut random).unwrap();
            assert!(at == 1 || at == 3);
        }
    }

    #[test]
    fn once_every_endpoint_that_serves_is_tried_any_of_them_may_be_again() {
        let three = Endpoints::with_health(&[true, true, false]);
        let already = tried(&[0, 1]);
        let mut random = generator(12);
        let counts = tally(3, 3_000, || p2c(&three, &already, &mut random));
        assert!(counts[0] > 0 && counts[1] > 0, "{counts:?}");
        assert_eq!(counts[2], 0, "{counts:?}");
    }

    #[test]
    fn a_full_endpoint_is_never_taken_while_another_has_room() {
        let four = Endpoints::with_room(&[true, false, false, true]);
        let mut random = generator(18);
        let counts = tally(4, 20_000, || p2c(&four, &Tried::default(), &mut random));
        assert_eq!((counts[1], counts[2]), (0, 0), "{counts:?}");
        assert!((9_500..=10_500).contains(&counts[0]), "{counts:?}");
        let mut round_robin = RoundRobin::starting_at(0);
        let picked: Vec<usize> = (0..6)
            .map(|_| {
                round_robin
                    .pick(&four, &Tried::default(), &mut random)
                    .unwrap()
            })
            .collect();
        assert_eq!(picked, [0, 3, 0, 3, 0, 3]);
    }

    #[test]
    fn p2c_still_compares_two_among_those_with_room() {
        // The least busy is full: of the three with room, the busiest is never taken, as
        // it would never be among three that all had room.
        let mut four = Endpoints::with_room(&[false, true, true, true]);
        four.in_flight = vec![0, 1, 2, 3];
        let mut random = generator(19);
        let counts = tally(4, 30_000, || p2c(&four, &Tried::default(), &mut random));
        assert_eq!((counts[0], counts[3]), (0, 0), "{counts:?}");
        assert!((19_000..=21_000).contains(&counts[1]), "{counts:?}");
    }

    #[test]
    fn every_endpoint_full_is_no_pick() {
        let full = Endpoints::with_room(&[false; 4]);
        let mut random = generator(23);
        assert_eq!(p2c(&full, &Tried::default(), &mut random), None);
        let one = Endpoints::with_room(&[false]);
        assert_eq!(p2c(&one, &Tried::default(), &mut random), None);
        // Round-robin gives up at the first look that finds every one full, drawing nothing.
        let mut drawn = 0;
        let mut counting = || {
            drawn += 1;
            0
        };
        let noting = Noting {
            endpoints: full,
            passed: std::cell::RefCell::new(Vec::new()),
        };
        assert_eq!(
            RoundRobin::starting_at(1).pick(&noting, &Tried::default(), &mut counting),
            None
        );
        assert_eq!(drawn, 0);
        assert_eq!(*noting.passed.borrow(), [1], "one look, not a round");
    }

    #[test]
    fn a_full_endpoint_is_not_a_failing_one() {
        // Two of four fail their checks, and the two that pass are full: health still holds,
        // since half serve, and nothing is sent to those it fails.
        let mut four = Endpoints::with_health(&[true, true, false, false]);
        four.room = vec![false, false, true, true];
        let mut random = generator(20);
        assert_eq!(p2c(&four, &Tried::default(), &mut random), None);
        assert_eq!(
            RoundRobin::starting_at(0).pick(&four, &Tried::default(), &mut random),
            None
        );
        // Fewer than half serve: health is ignored, and those with room are taken.
        let mut three = Endpoints::with_health(&[true, false, false]);
        three.room = vec![false, true, true];
        let counts = tally(3, 3_000, || p2c(&three, &Tried::default(), &mut random));
        assert_eq!(counts[0], 0, "{counts:?}");
        assert!(counts[1] > 0 && counts[2] > 0, "{counts:?}");
    }

    #[test]
    fn a_retry_goes_back_to_one_tried_only_when_every_untried_one_is_full() {
        let mut random = generator(21);
        let mut round_robin = RoundRobin::starting_at(0);
        // One untried with room: always that one.
        let three = Endpoints::with_room(&[true, true, false]);
        for _ in 0..20 {
            assert_eq!(p2c(&three, &tried(&[0]), &mut random), Some(1));
            assert_eq!(round_robin.pick(&three, &tried(&[0]), &mut random), Some(1));
        }
        // Every untried one full: the tried one with room again.
        let three = Endpoints::with_room(&[true, false, false]);
        for _ in 0..20 {
            assert_eq!(p2c(&three, &tried(&[0]), &mut random), Some(0));
            assert_eq!(round_robin.pick(&three, &tried(&[0]), &mut random), Some(0));
        }
    }

    #[test]
    fn a_full_pod_counts_as_failing_for_the_zone() {
        // The first four of eight are the zone's.
        let zone_of = |room: [bool; 4]| {
            let mut all = [true; 8];
            all[..4].copy_from_slice(&room);
            Endpoints::with_room(&all)
        };
        assert!(zone(&zone_of([true, false, true, false]), 4, &Tried::default()).is_some());
        assert!(zone(&zone_of([false, false, true, false]), 4, &Tried::default()).is_none());
        // Half with room, both tried: the whole upstream, for a retry elsewhere.
        assert!(zone(&zone_of([true, false, true, false]), 4, &tried(&[0, 2])).is_none());
        // Spilled, a pick goes to the zone's one with room or to the other zones.
        let spilled = zone_of([false, false, true, false]);
        let mut random = generator(22);
        let counts = tally(8, 7_000, || p2c(&spilled, &Tried::default(), &mut random));
        assert_eq!(counts[0] + counts[1] + counts[3], 0, "{counts:?}");
        assert!(counts[2] > 0, "{counts:?}");
    }

    #[test]
    fn a_ramping_endpoint_is_drawn_in_proportion_to_its_share() {
        // Four endpoints, one at a quarter: its part is a quarter of a full one's, 1/13 of
        // the picks, whether nothing is in flight or everything is.
        let mut four = Endpoints::serving(4);
        four.share[3] = Share::of(1 << 14);
        let mut random = generator(13);
        let counts = tally(4, 130_000, || p2c(&four, &Tried::default(), &mut random));
        assert!((9_000..=11_000).contains(&counts[3]), "{counts:?}");
        let mut round_robin = RoundRobin::starting_at(0);
        let counts = tally(4, 130_000, || {
            round_robin.pick(&four, &Tried::default(), &mut random)
        });
        assert!((9_000..=11_000).contains(&counts[3]), "{counts:?}");
    }

    #[test]
    fn one_old_endpoint_beside_nine_ramping_takes_what_refusals_allow() {
        // Its share is 1/1.9, 53%; eight refusals at most leave it 45% (see `REFUSALS`).
        let mut ten = Endpoints::serving(10);
        ten.share = vec![Share::of(6_554); 10];
        ten.share[0] = Share::FULL;
        let mut random = generator(16);
        let counts = tally(10, 100_000, || p2c(&ten, &Tried::default(), &mut random));
        assert!((43_500..=45_500).contains(&counts[0]), "{counts:?}");
    }

    #[test]
    fn a_ramping_endpoint_less_busy_than_its_one_other_still_follows_its_ramp() {
        // Two endpoints, one old and busy, one at a tenth and idle: the second draw can land
        // only on the other, so were it drawn again until kept, the idle one would be in
        // every comparison and win them all. It is the second candidate with the probability
        // of its share, and the first about 9.2% of the time (drawn again while refused,
        // eight times at most): 9.2% + 90.8% × 10%, about 18.2% of the picks.
        let mut two = Endpoints::serving(2);
        two.in_flight = vec![100, 0];
        two.share[1] = Share::of(6_554);
        let mut random = generator(17);
        let counts = tally(2, 100_000, || p2c(&two, &Tried::default(), &mut random));
        assert!((17_500..=19_000).contains(&counts[1]), "{counts:?}");
    }

    #[test]
    fn when_everything_may_be_refused_a_pick_is_still_made() {
        let mut three = Endpoints::serving(3);
        three.share = vec![Share::of(0); 3];
        let mut random = generator(14);
        let mut round_robin = RoundRobin::starting_at(0);
        for _ in 0..100 {
            assert!(p2c(&three, &Tried::default(), &mut random).is_some());
            assert!(
                round_robin
                    .pick(&three, &Tried::default(), &mut random)
                    .is_some()
            );
        }
    }

    #[test]
    fn a_share_is_kept_in_proportion() {
        assert!(Share::FULL.keeps(u64::MAX));
        assert!(!Share::of(0).keeps(0));
        assert!(Share::of(1).keeps(0));
        assert!(!Share::of(1).keeps(1 << 48));
        assert_eq!(Share::of(u32::MAX), Share::FULL);
    }

    #[test]
    fn a_bound_follows_its_share_and_never_falls_below_one() {
        let cap = |n| NonZeroU32::new(n).unwrap();
        assert_eq!(Share::FULL.bound(cap(20)), cap(20));
        assert_eq!(Share::FULL.bound(cap(u32::MAX)), cap(u32::MAX));
        assert_eq!(Share::of(1 << 15).bound(cap(20)), cap(10));
        assert_eq!(Share::ramped(0, 30_000).bound(cap(100)), cap(10));
        assert_eq!(
            Share::ramped(0, 30_000).bound(cap(5)),
            cap(1),
            "rounded down"
        );
        assert_eq!(Share::of(0).bound(cap(1)), cap(1), "never below one");
        assert_eq!(Share::of(0).bound(cap(20)), cap(1), "never below one");
    }

    #[test]
    fn a_ramp_rises_linearly_from_a_tenth_to_all() {
        assert_eq!(Share::ramped(0, 30_000), Share::of(6_554));
        assert_eq!(Share::ramped(15_000, 30_000), Share::of(6_554 + 58_982 / 2));
        assert_eq!(Share::ramped(29_999, 30_000), Share::of(65_534));
        assert_eq!(Share::ramped(30_000, 30_000), Share::FULL);
        assert_eq!(Share::ramped(u64::MAX, 30_000), Share::FULL);
        assert_eq!(Share::ramped(u64::MAX - 1, u64::MAX), Share::of(65_535));
        assert_eq!(Share::ramped(0, 1), Share::of(6_554));
    }

    #[test]
    fn one_endpoint_draws_nothing_for_its_ramp() {
        let mut one = Endpoints::serving(1);
        one.share[0] = Share::of(0);
        let mut drawn = 0;
        let mut random = || {
            drawn += 1;
            0
        };
        assert_eq!(p2c(&one, &Tried::default(), &mut random), Some(0));
        assert_eq!(drawn, 1, "the one draw of which endpoint");
    }

    #[test]
    fn tried_holds_a_first_try_and_five_retries() {
        let mut all = Tried::default();
        for at in 0..8 {
            all.add(at);
        }
        assert!((0..6).all(|at| all.contains(at)));
        assert!(!all.contains(6));
    }

    fn endpoints() -> impl Strategy<Value = (Endpoints, Vec<usize>)> {
        (1_usize..10).prop_flat_map(|count| {
            (
                prop::collection::vec(any::<bool>(), count),
                // Mostly with room, so that most cases have a pick to make.
                prop::collection::vec(prop::bool::weighted(0.8), count),
                prop::collection::vec(0_u32..5, count),
                prop::collection::vec(
                    prop_oneof![Just(Share::FULL), (0_u32..=65_536).prop_map(Share::of)],
                    count,
                ),
                prop::collection::vec(0..count, 0..6),
            )
                .prop_map(|(serves, room, in_flight, share, tried)| {
                    (
                        Endpoints {
                            serves,
                            room,
                            in_flight,
                            share,
                        },
                        tried,
                    )
                })
        })
    }

    #[test]
    fn a_pick_keeps_to_the_zone_while_half_of_it_serves() {
        // The first four of ten are the zone's.
        let zone_of = |serves: [bool; 4]| {
            let mut all = [true; 10];
            all[..4].copy_from_slice(&serves);
            Endpoints::with_health(&all)
        };
        let all_serving = zone_of([true; 4]);
        let half = zone_of([true, false, true, false]);
        let fewer = zone_of([false, false, true, false]);
        assert!(zone(&all_serving, 4, &Tried::default()).is_some());
        assert!(zone(&half, 4, &Tried::default()).is_some());
        assert!(zone(&fewer, 4, &Tried::default()).is_none());
        // Every one that serves tried: the whole upstream, for a retry elsewhere.
        assert!(zone(&half, 4, &tried(&[0, 1])).is_some());
        assert!(zone(&half, 4, &tried(&[0, 2])).is_none());
        // A zone of none or of all: no zone.
        assert!(zone(&all_serving, 0, &Tried::default()).is_none());
        assert!(zone(&all_serving, 10, &Tried::default()).is_none());

        // Kept to, the zone's alone are taken, and never one failing among them.
        let mut random = generator(1);
        let picks = tally(10, 1_000, || {
            p2c(
                &zone(&half, 4, &Tried::default()).unwrap(),
                &Tried::default(),
                &mut random,
            )
        });
        assert_eq!(picks[1] + picks[3], 0, "{picks:?}");
        assert_eq!(picks[0] + picks[2], 1_000, "{picks:?}");
        let mut round_robin = RoundRobin::starting_at(7);
        let picks = tally(10, 100, || {
            round_robin.pick(
                &zone(&half, 4, &Tried::default()).unwrap(),
                &Tried::default(),
                &mut random,
            )
        });
        assert_eq!(picks[..4], [50, 0, 50, 0], "{picks:?}");
    }

    /// A key's endpoint is the highest of those that may be taken, and why it is not its own
    /// is said: its own not serving before its being full, and nothing of one already tried.
    #[test]
    fn a_key_goes_to_the_highest_that_may_be_taken() {
        let scores = || [10_u64, 40, 30, 20].into_iter();
        let pick = |endpoints: &Endpoints, at: &[usize]| hashed(endpoints, &tried(at), scores());
        let mut four = Endpoints::serving(4);
        four.in_flight[1] = 90;
        assert_eq!(pick(&four, &[]), Some((1, None)), "however busy");
        assert_eq!(pick(&four, &[1]), Some((2, None)));
        assert_eq!(pick(&four, &[1, 2]), Some((3, None)));
        assert_eq!(pick(&four, &[0, 1, 2, 3]), Some((1, None)), "all tried");
        four.room[1] = false;
        assert_eq!(pick(&four, &[]), Some((2, Some(Unkept::Full))));
        four.serves[2] = false;
        assert_eq!(pick(&four, &[]), Some((3, Some(Unkept::Full))));
        four.serves[1] = false;
        assert_eq!(pick(&four, &[]), Some((3, Some(Unkept::NotServing))));
        assert_eq!(pick(&Endpoints::with_room(&[false; 4]), &[]), None);
        assert_eq!(hashed(&Endpoints::serving(0), &tried(&[]), scores()), None);
        // Two addresses of one pod.
        let both = hashed(&Endpoints::serving(3), &tried(&[]), [5, 9, 9].into_iter());
        assert_eq!(both, Some((1, None)));
    }

    /// While most are out, a key's own is taken whatever its checks say, but one set aside
    /// only if every one that may be taken is.
    #[test]
    fn a_key_is_not_sent_to_one_set_aside_while_health_is_ignored() {
        let failing = |serves: &[bool], aside: &[bool]| Aside {
            endpoints: Endpoints::with_health(serves),
            aside: aside.to_vec(),
        };
        let pick = |endpoints: &Aside| hashed(endpoints, &tried(&[]), [30_u64, 20, 10].into_iter());
        let most_fail = failing(&[false, false, true], &[false; 3]);
        assert_eq!(pick(&most_fail), Some((0, None)));
        let first_aside = failing(&[false, false, true], &[true, false, false]);
        assert_eq!(pick(&first_aside), Some((1, Some(Unkept::NotServing))));
        let all_aside = failing(&[true; 3], &[true; 3]);
        assert_eq!(pick(&all_aside), Some((0, None)));
    }

    proptest! {
        /// A key's pick is the highest score among those the reference may take.
        #[test]
        fn a_key_goes_where_the_reference_would_send_it(
            (endpoints, already) in endpoints(),
            scores in proptest::collection::vec(any::<u64>(), 10),
        ) {
            let expected = may_take(&endpoints, &already)
                .into_iter()
                .max_by_key(|&at| scores[at]);
            let picked = hashed(&endpoints, &tried(&already), scores.iter().copied());
            prop_assert_eq!(picked.map(|(at, _)| at), expected);
        }

        /// A pick that keeps to the zone takes one of its endpoints that serve with room,
        /// untried; one that does not keeps to nothing, as its zone is fewer than half
        /// serving with room, or tried.
        #[test]
        fn a_zone_kept_to_gives_only_its_own_that_serve_untried(
            (endpoints, already) in endpoints(),
            zoned in 0_usize..10,
            seed in any::<u64>(),
        ) {
            let tried = tried(&already);
            let count = endpoints.count();
            let serving: Vec<usize> = (0..zoned.min(count))
                .filter(|&at| endpoints.serves[at] && endpoints.room[at])
                .collect();
            let untried = serving.iter().any(|at| !already.contains(at));
            let kept = zoned > 0 && zoned < count && serving.len() * 2 >= zoned && untried;
            let found = zone(&endpoints, zoned, &tried);
            prop_assert_eq!(found.is_some(), kept);
            if let Some(found) = found {
                let mut random = generator(seed);
                let mut round_robin = RoundRobin::starting_at(seed as usize);
                for _ in 0..20 {
                    for at in [
                        p2c(&found, &tried, &mut random).unwrap(),
                        round_robin.pick(&found, &tried, &mut random).unwrap(),
                    ] {
                        prop_assert!(
                            at < zoned && endpoints.serves[at] && endpoints.room[at] && !already.contains(&at),
                            "{at}"
                        );
                    }
                }
            }
        }

        /// A pinned client is kept exactly where a first try could go.
        #[test]
        fn a_pinned_client_is_kept_where_the_reference_would_send_a_first_try(
            (endpoints, _) in endpoints(),
        ) {
            let allowed = may_take(&endpoints, &[]);
            for at in 0..endpoints.count() {
                prop_assert_eq!(kept(&endpoints, at).is_ok(), allowed.contains(&at));
            }
        }

        #[test]
        fn a_ramp_never_falls_and_never_passes_all(
            window in 1_u64..,
            elapsed in any::<u64>(),
            later in any::<u64>(),
        ) {
            let now = Share::ramped(elapsed, window);
            let then = Share::ramped(elapsed.saturating_add(later), window);
            prop_assert!(now.0 <= then.0);
            prop_assert!(then.0 <= Share::FULL.0);
            prop_assert!(now.0 >= 6_554);
        }

        #[test]
        fn p2c_takes_only_what_the_reference_allows_and_never_the_strictly_busiest(
            (endpoints, already) in endpoints(),
            seed in any::<u64>(),
        ) {
            let allowed = may_take(&endpoints, &already);
            let mut random = generator(seed);
            let Some(busiest) = allowed.iter().copied().max_by_key(|&at| endpoints.in_flight[at]) else {
                // Every one health allows is full: no pick, ever.
                for _ in 0..50 {
                    prop_assert_eq!(p2c(&endpoints, &tried(&already), &mut random), None);
                }
                return Ok(());
            };
            let strictly = allowed.iter().filter(|&&at| endpoints.in_flight[at] == endpoints.in_flight[busiest]).count() == 1;
            // A second candidate slow start refuses leaves the first to go alone, the busiest
            // too: only where nothing else it could be compared with ramps is it never taken.
            let others_full = allowed.iter().all(|&at| at == busiest || endpoints.share[at] == Share::FULL);
            for _ in 0..50 {
                let at = p2c(&endpoints, &tried(&already), &mut random).unwrap();
                prop_assert!(allowed.contains(&at), "{at} not in {allowed:?}");
                if allowed.len() > 1 && strictly && others_full {
                    prop_assert_ne!(at, busiest);
                }
            }
        }

        #[test]
        fn p2c_can_reach_every_endpoint_the_reference_allows(
            (mut endpoints, already) in endpoints(),
            seed in any::<u64>(),
        ) {
            // Equally busy and none ramping, so that every allowed endpoint can win.
            endpoints.in_flight.fill(0);
            endpoints.share.fill(Share::FULL);
            let allowed = may_take(&endpoints, &already);
            let mut random = generator(seed);
            let seen: BTreeSet<usize> = (0..2_000)
                .filter_map(|_| p2c(&endpoints, &tried(&already), &mut random))
                .collect();
            prop_assert_eq!(seen, allowed);
        }

        #[test]
        fn round_robin_takes_each_allowed_endpoint_once_a_round(
            (mut endpoints, already) in endpoints(),
            start in any::<usize>(),
            seed in any::<u64>(),
        ) {
            // Nothing ramping: then a round is exact.
            endpoints.share.fill(Share::FULL);
            let allowed = may_take(&endpoints, &already);
            let mut random = generator(seed);
            let mut round_robin = RoundRobin::starting_at(start);
            if allowed.is_empty() {
                prop_assert_eq!(round_robin.pick(&endpoints, &tried(&already), &mut random), None);
            }
            for _ in 0..3 {
                let round: Vec<usize> = (0..allowed.len())
                    .map(|_| round_robin.pick(&endpoints, &tried(&already), &mut random).unwrap())
                    .collect();
                let once: BTreeSet<usize> = round.iter().copied().collect();
                prop_assert_eq!(round.len(), once.len(), "{:?}", round);
                prop_assert_eq!(&once, &allowed);
            }
        }

        #[test]
        fn round_robin_takes_only_what_the_reference_allows(
            (endpoints, already) in endpoints(),
            start in any::<usize>(),
            seed in any::<u64>(),
        ) {
            let allowed = may_take(&endpoints, &already);
            let mut random = generator(seed);
            let mut round_robin = RoundRobin::starting_at(start);
            for _ in 0..50 {
                let at = round_robin.pick(&endpoints, &tried(&already), &mut random);
                prop_assert_eq!(at.is_none(), allowed.is_empty(), "{:?}", at);
                if let Some(at) = at {
                    prop_assert!(allowed.contains(&at), "{at} not in {allowed:?}");
                }
            }
        }
    }
}
