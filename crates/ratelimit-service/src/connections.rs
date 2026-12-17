//! The connections a pod's listener holds, counted by kind and each kind held to a most
//! ([06 §4](../../../docs/06-rate-limiting.md), #858). Anyone a pod serves could otherwise
//! open connections until it was killed for memory, and nothing showed how many it held.
//!
//! - **Data planes' connections**: as many as an eighth of the pod's memory limit holds at
//!   [`TAKEN_TO_HOLD`] each ([`data_planes`]), 128 on a pod of 512 MiB.
//! - **The store's own**, the other pods' links and the controller's: six for each pod in
//!   the table the pod has committed and sixteen over, at least 32 ([`store`]). Counted
//!   apart, so that data planes at their most keep none of these out.
//! - **Served plain**, where nothing tells a caller's kind: one most for all, the two added.
//!
//! One past its kind's most is refused, and none held is ended for it: its place comes back
//! as one held is dropped ([`Held`]).

use crate::secure::Caller;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// What a connection is taken to hold at its worst (decided, #858): 355 KiB measured for a
/// caller that asks and never reads its answers, the listener's windows and buffers as
/// `edgerush_control_service::unread` states them, TLS's 13 KiB and the 105 KiB more a
/// connection at work holds over an idle one, rounded up. An honest one at work holds a
/// third of it.
pub const TAKEN_TO_HOLD: u64 = 512 * 1024;

/// The share of a pod's memory limit its data planes' connections may come to at their
/// worst: an eighth, out of the half its keys' cap leaves.
const SHARE: u64 = 8;

/// The limit a pod with none is sized as, as its keys' cap of 256 MiB already has it.
const WITHOUT_LIMIT: u64 = 512 << 20;

/// The store's own connections for each pod in its table: a pod's link is three, and twice
/// that are held for a while when a link is dialled again before its old ones are let go
/// of.
const A_POD: usize = 6;

/// Those over: the controllers' calls, old and new during a rollout.
const OVER: usize = 16;

/// The least the store's own may be, whatever its table: before one, the controller's calls
/// and the pods' hellos as a store is formed.
const LEAST: usize = 32;

/// The most data planes' connections a pod of memory limit `memory` holds, in bytes: with
/// none, a pod of 512 MiB's. There is no least: a pod of 64 MiB holds 16, and refuses the
/// rest.
#[must_use]
pub fn data_planes(memory: Option<u64>) -> usize {
    let most = memory.unwrap_or(WITHOUT_LIMIT) / SHARE / TAKEN_TO_HOLD;
    usize::try_from(most).unwrap_or(usize::MAX)
}

/// The most connections of the store's own a pod holds, `pods` in the table it has
/// committed: 34 in a store of three, 32 before a table.
#[must_use]
pub fn store(pods: usize) -> usize {
    pods.saturating_mul(A_POD).saturating_add(OVER).max(LEAST)
}

/// The share of a pod's memory limit the bytes its streams hold for their callers may come
/// to (decided, #858): a sixteenth, out of the half its keys' cap leaves.
const HELD_SHARE: u64 = 16;

/// The least those bytes may be held to, whatever the limit: a pod replaced in a store of
/// three may honestly hold 10 MiB of them, each peer's copy joined and a piece under way.
const LEAST_HELD: u64 = 16 << 20;

/// The most bytes the streams of a pod of memory limit `memory` may hold for their callers
/// (`edgerush_control_service::account`): a sixteenth of it, a pod of 512 MiB's with no
/// limit, and never under 16 MiB.
#[must_use]
pub fn held_bytes(memory: Option<u64>) -> u64 {
    (memory.unwrap_or(WITHOUT_LIMIT) / HELD_SHARE).max(LEAST_HELD)
}

/// What kind a connection is, as its most is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A data plane's.
    DataPlane,
    /// The store's own: another pod's, or the controller's.
    Store,
    /// Anyone's, served plain: nothing tells its kind.
    Any,
}

impl Kind {
    /// Its name in the metrics' `kind` label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::DataPlane => "data_plane",
            Self::Store => "store",
            Self::Any => "any",
        }
    }

    /// Where its count is kept.
    fn index(self) -> usize {
        self as usize
    }
}

impl From<Caller> for Kind {
    /// The kind of `caller`'s connection, served with TLS.
    fn from(caller: Caller) -> Self {
        match caller {
            Caller::DataPlane => Self::DataPlane,
            Caller::Pod | Caller::Controller => Self::Store,
        }
    }
}

/// The connections a pod's listener holds, by kind, and the most of each.
pub struct Connections {
    /// Whether it serves with TLS, and so tells data planes from the store's own.
    secured: bool,
    /// The most data planes' connections.
    data_planes: usize,
    /// The most of the store's own, asked each time: it follows the pod's table.
    store: Box<dyn Fn() -> usize + Send + Sync>,
    /// Those held, by [`Kind::index`].
    held: [AtomicUsize; 3],
}

impl fmt::Debug for Connections {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connections")
            .field("secured", &self.secured)
            .field("data_planes", &self.data_planes)
            .field("held", &self.held)
            .finish_non_exhaustive()
    }
}

impl Connections {
    /// A pod's served with TLS, its memory limit `memory` in bytes if it has one, `pods`
    /// saying how many pods the table it has committed names.
    #[must_use]
    pub fn secured(
        memory: Option<u64>,
        pods: impl Fn() -> usize + Send + Sync + 'static,
    ) -> Arc<Self> {
        Self::with(true, data_planes(memory), move || store(pods()))
    }

    /// A pod's served plain: as [`Self::secured`], one most for every caller.
    #[must_use]
    pub fn plain(
        memory: Option<u64>,
        pods: impl Fn() -> usize + Send + Sync + 'static,
    ) -> Arc<Self> {
        Self::with(false, data_planes(memory), move || store(pods()))
    }

    /// Those of a listener `secured` or not, at most `data_planes` data planes' and what
    /// `store` says of the store's own.
    pub(crate) fn with(
        secured: bool,
        data_planes: usize,
        store: impl Fn() -> usize + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            secured,
            data_planes,
            store: Box::new(store),
            held: Default::default(),
        })
    }

    /// Whether its listener serves with TLS.
    #[must_use]
    pub fn is_secured(&self) -> bool {
        self.secured
    }

    /// The kinds it counts: data planes' and the store's own with TLS, one for all plain.
    #[must_use]
    pub fn kinds(&self) -> &'static [Kind] {
        if self.secured {
            &[Kind::DataPlane, Kind::Store]
        } else {
            &[Kind::Any]
        }
    }

    /// The connections of `kind` held now.
    #[must_use]
    pub fn held(&self, kind: Kind) -> usize {
        self.held[kind.index()].load(Ordering::Relaxed)
    }

    /// The most of `kind` it holds, now.
    #[must_use]
    pub fn most(&self, kind: Kind) -> usize {
        match kind {
            Kind::DataPlane => self.data_planes,
            Kind::Store => (self.store)(),
            Kind::Any => self.data_planes.saturating_add((self.store)()),
        }
    }

    /// One more of `kind`, held until what is returned is dropped; refused with the most
    /// held already.
    ///
    /// # Errors
    ///
    /// [`Full`], with how many are held.
    pub fn take(self: &Arc<Self>, kind: Kind) -> Result<Held, Full> {
        let most = self.most(kind);
        self.held[kind.index()]
            .try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                (held < most).then_some(held + 1)
            })
            .map(|_| Held {
                connections: Arc::clone(self),
                kind,
            })
            .map_err(|held| Full { kind, held })
    }
}

/// One connection held, counted in its kind until it is dropped.
#[derive(Debug)]
pub struct Held {
    connections: Arc<Connections>,
    kind: Kind,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.connections.held[self.kind.index()].fetch_sub(1, Ordering::AcqRel);
    }
}

/// A connection refused as its kind's most were held. Shown as what is said of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Full {
    /// Its kind.
    pub kind: Kind,
    /// How many of its kind are held.
    pub held: usize,
}

impl fmt::Display for Full {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { kind, held } = self;
        let whose = match kind {
            Kind::DataPlane => "the most data planes' connections are held",
            Kind::Store => "the most connections of the store's own are held",
            Kind::Any => "the most connections are held",
        };
        write!(f, "{whose}, {held}")
    }
}

#[cfg(test)]
mod tests;
