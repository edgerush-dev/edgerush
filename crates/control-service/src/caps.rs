//! The connections one of the control plane's gRPC listeners holds, counted and held to a
//! most ([04 §2](../../../docs/04-control-plane.md), #858). A data plane that leaked a
//! connection each time it dialled again, each answering its pings, would otherwise be held
//! without bound, and nothing showed how many a listener held.
//!
//! The control plane knows how many callers each listener should have, so its most is made
//! from that count ([`fleet`]), and follows it as it changes ([`Cap::set_most`]): the data
//! planes its DataPlanes may run, for the config stream; its own replicas, for theirs.
//! Where it serves from a settings file, which states no such count, the most is fixed
//! ([`FIXED`]).
//!
//! One past the most is refused once its handshake is done, and none held is ended for it,
//! nor for a most that has fallen under what is held: its place comes back as one held is
//! dropped ([`Place`]).

use edgerush_telemetry::{Exposition, Kind};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The most a listener holds where the control plane serves from a settings file, which
/// states no fleet (decided, #858): as its other listeners hold, and room for any fleet
/// such a file is run for.
pub const FIXED: usize = 256;

/// How many times its callers a listener holds: twice, as every one of them dialling again
/// at once holds two for a while, the old let go of only once its pings go unanswered.
const TIMES: usize = 2;

/// Those over, so that a fleet of one or two is not held to two or four.
const OVER: usize = 16;

/// The most connections a listener holds for `callers` of them (decided, #858): twice as
/// many, and sixteen over.
#[must_use]
pub const fn fleet(callers: usize) -> usize {
    callers.saturating_mul(TIMES).saturating_add(OVER)
}

/// The connections a listener holds, and the most it may.
#[derive(Debug)]
pub struct Cap {
    most: AtomicUsize,
    held: AtomicUsize,
}

impl Default for Cap {
    /// Held to [`FIXED`].
    fn default() -> Self {
        Self {
            most: AtomicUsize::new(FIXED),
            held: AtomicUsize::new(0),
        }
    }
}

impl Cap {
    /// A listener's, none held, at most `most`.
    #[must_use]
    pub fn new(most: usize) -> Arc<Self> {
        Arc::new(Self {
            most: AtomicUsize::new(most),
            held: AtomicUsize::new(0),
        })
    }

    /// The most it holds, now.
    #[must_use]
    pub fn most(&self) -> usize {
        self.most.load(Ordering::Relaxed)
    }

    /// It holds at most `most` from now: those held past a most that has fallen are kept.
    pub fn set_most(&self, most: usize) {
        self.most.store(most, Ordering::Relaxed);
    }

    /// The connections held now.
    #[must_use]
    pub fn held(&self) -> usize {
        self.held.load(Ordering::Relaxed)
    }

    /// One more, held until what is returned is dropped; refused with the most held already.
    ///
    /// # Errors
    ///
    /// [`Full`], with how many are held.
    pub fn take(self: &Arc<Self>) -> Result<Place, Full> {
        let most = self.most();
        self.held
            .try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                (held < most).then_some(held + 1)
            })
            .map(|_| Place(Arc::clone(self)))
            .map_err(|held| Full { held })
    }
}

/// One connection held, counted until it is dropped.
#[derive(Debug)]
pub struct Place(Arc<Cap>);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.held.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A connection refused as the most were held. Shown as what is said of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Full {
    /// How many are held.
    pub held: usize,
}

impl fmt::Display for Full {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the most connections are held, {}", self.held)
    }
}

/// The metrics of `listeners`' caps, each listener's with its labels, named from `prefix`:
/// `<prefix>_connections`, those it holds, and `<prefix>_connections_most`, the most it
/// may, shown as it follows what the control plane serves and is in no setting.
#[must_use]
pub fn exposition(prefix: &str, listeners: &[(&[(&str, &str)], &Cap)]) -> String {
    let mut scrape = Exposition::new();
    let name = format!("{prefix}_connections");
    let help = "Connections the listener holds, their handshakes done.";
    scrape.family(&name, Kind::Gauge, help);
    for (labels, cap) in listeners {
        scrape.sample(&name, labels, cap.held());
    }
    let name = format!("{prefix}_connections_most");
    let help = "The most connections the listener holds, one past it refused \
                (handshakes_refused_total, why full): twice the callers it should have and \
                sixteen over, or 256 where it serves from a settings file.";
    scrape.family(&name, Kind::Gauge, help);
    for (labels, cap) in listeners {
        scrape.sample(&name, labels, cap.most());
    }
    scrape.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A listener holds twice its callers and sixteen over.
    #[test]
    fn the_most_is_twice_the_callers_and_sixteen_over() {
        for (callers, most) in [(0, 16), (2, 20), (3, 22), (60, 136), (200, 416)] {
            assert_eq!(fleet(callers), most, "{callers}");
        }
        assert_eq!(fleet(usize::MAX), usize::MAX);
    }

    /// One past the most is refused, with how many are held, and none held is ended for it;
    /// a place comes back as one held is dropped.
    #[test]
    fn one_past_the_most_is_refused_until_one_held_is_dropped() {
        let cap = Cap::new(2);
        let first = cap.take().expect("the first");
        let _second = cap.take().expect("the second");
        let full = cap.take().expect_err("a third");
        assert_eq!(full, Full { held: 2 });
        assert_eq!(full.to_string(), "the most connections are held, 2");
        assert_eq!(cap.held(), 2);
        drop(first);
        assert_eq!(cap.held(), 1);
        assert!(cap.take().is_ok());
    }

    /// The most follows what it is set to: raised, more are taken; fallen under what is
    /// held, those held are kept and no more taken until enough have gone.
    #[test]
    fn the_most_moves_and_those_held_past_it_are_kept() {
        let cap = Cap::new(1);
        let first = cap.take().expect("the first");
        assert!(cap.take().is_err());
        cap.set_most(3);
        let second = cap.take().expect("the second, once raised");
        let _third = cap.take().expect("the third");
        cap.set_most(1);
        assert_eq!((cap.held(), cap.most()), (3, 1));
        assert!(cap.take().is_err());
        drop((first, second));
        assert!(cap.take().is_err(), "one is still held");
        assert_eq!(cap.held(), 1);
    }

    /// A listener's with nothing said of its most holds the fixed number.
    #[test]
    fn a_cap_of_its_own_holds_the_fixed_number() {
        assert_eq!(Cap::default().most(), FIXED);
    }

    /// The metrics say what each listener holds and the most it may, labelled as given.
    #[test]
    fn each_listeners_cap_is_shown() {
        let (stream, peers) = (Cap::new(136), Cap::new(22));
        let _held = stream.take().unwrap();
        let shown = exposition(
            "edgerush_test",
            &[
                (&[("listener", "stream")], &*stream),
                (&[("listener", "peers")], &*peers),
            ],
        );
        for line in [
            "# TYPE edgerush_test_connections gauge\n",
            "\nedgerush_test_connections{listener=\"stream\"} 1\n",
            "\nedgerush_test_connections{listener=\"peers\"} 0\n",
            "# TYPE edgerush_test_connections_most gauge\n",
            "\nedgerush_test_connections_most{listener=\"stream\"} 136\n",
            "\nedgerush_test_connections_most{listener=\"peers\"} 22\n",
        ] {
            assert!(shown.contains(line), "{line}: {shown}");
        }
    }
}
