//! Telling what repeats, as EdgeRush's processes tell their events that do: the first of a
//! kind at once, then at most once every [`TOLD_AGAIN`], the last with how many since. A
//! flood makes thousands of one kind a second, so that a line each would be a write each on
//! the thread that serves, and would push out of the node's logs whatever came before them.
//! The handshakes' refusals are told so (#832), the connections the webhook gives up
//! (#846), and the messages a rate-limiting service pod's streams refuse (#867).

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::time::Instant;

/// How long after one of a kind is told the next of it waits to be (decided, #832): the
/// first at once, then at most once a minute with how many since and the last, as the
/// process tells its other events that repeat. A caller misconfigured is still named within
/// the minute, and a flood writes a line a minute.
pub const TOLD_AGAIN: Duration = Duration::from_secs(60);

/// What comes of one, as [`Tellings`] has it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Telling<T> {
    /// Told now: the last of its kind, and how many there were since the last told, it
    /// among them.
    Now(T, u64),
    /// Held, to be told with the others of its kind once they are due: at the time given,
    /// for the first held since its kind was told.
    Held(Option<Instant>),
}

/// Of each of `N` kinds, when it was last told, and those since: the last of them, a `T`.
#[derive(Debug)]
pub struct Tellings<T, const N: usize> {
    kinds: [Untold<T>; N],
}

impl<T, const N: usize> Default for Tellings<T, N> {
    fn default() -> Self {
        Self {
            kinds: std::array::from_fn(|_| Untold {
                told: None,
                since: 0,
                last: None,
            }),
        }
    }
}

/// A kind's since it was last told.
#[derive(Debug)]
struct Untold<T> {
    /// When the last of its kind was told.
    told: Option<Instant>,
    /// How many there were since.
    since: u64,
    /// The last of them.
    last: Option<T>,
}

impl<T> Untold<T> {
    /// Those since it was last told, told at `now`: the last, and how many.
    fn tell(&mut self, now: Instant) -> Option<(T, u64)> {
        let last = self.last.take()?;
        let since = std::mem::take(&mut self.since);
        self.told = Some(now);
        Some((last, since))
    }

    /// Whether one of its kind at `now` waits for [`TOLD_AGAIN`] to pass.
    fn recent(&self, now: Instant) -> bool {
        self.told
            .is_some_and(|told| now.duration_since(told) < TOLD_AGAIN)
    }
}

impl<T, const N: usize> Tellings<T, N> {
    /// What comes of `last`, of the kind `kind` (below `N`), at `now`: told now if none of
    /// its kind was within [`TOLD_AGAIN`], with any held since; else held.
    pub(crate) fn happened(&mut self, kind: usize, last: T, now: Instant) -> Telling<T> {
        let untold = &mut self.kinds[kind];
        untold.since += 1;
        untold.last = Some(last);
        if !untold.recent(now) {
            return untold
                .tell(now)
                .map_or(Telling::Held(None), |(last, since)| {
                    Telling::Now(last, since)
                });
        }
        // The first held since its kind was told: the others are told with it when due.
        let due = untold
            .told
            .filter(|_| untold.since == 1)
            .map(|told| told + TOLD_AGAIN);
        Telling::Held(due)
    }

    /// Those of `kind` held since it was last told, if any, once [`TOLD_AGAIN`] has passed
    /// at `now`: the last, and how many.
    pub(crate) fn due(&mut self, kind: usize, now: Instant) -> Option<(T, u64)> {
        let untold = &mut self.kinds[kind];
        if untold.recent(now) {
            return None;
        }
        untold.tell(now)
    }
}

/// Tells `last`, of the kind `kind`, to `told` as `tellings` have it: now, or with the
/// others of its kind once they are due, by a timer of its own on the runtime, so that
/// those held are told with no later one to tell them: on a Tokio runtime.
pub fn tell<T, const N: usize>(
    tellings: &Arc<Mutex<Tellings<T, N>>>,
    kind: usize,
    last: T,
    told: impl FnOnce(T, u64) + Send + 'static,
) where
    T: Send + 'static,
{
    let telling = locked(tellings).happened(kind, last, Instant::now());
    match telling {
        Telling::Now(last, since) => told(last, since),
        Telling::Held(Some(due)) => {
            let tellings = Arc::clone(tellings);
            tokio::spawn(async move {
                tokio::time::sleep_until(due).await;
                let due = locked(&tellings).due(kind, Instant::now());
                if let Some((last, since)) = due {
                    told(last, since);
                }
            });
        }
        Telling::Held(None) => {}
    }
}

/// `tellings`, as they are, should a thread have panicked holding them: what is lost then
/// is a count in a line of the log.
fn locked<T, const N: usize>(tellings: &Mutex<Tellings<T, N>>) -> MutexGuard<'_, Tellings<T, N>> {
    tellings.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests;
