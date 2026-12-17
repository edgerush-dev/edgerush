//! A gRPC server's stop, bounded (#857).
//!
//! tonic's server, told to stop, tells each connection to go and then waits until every one
//! has ended, however long that takes. A caller that answers nothing is so waited for until
//! its ping goes unanswered, 40 s, and one that answers its pings while it holds a stream it
//! says nothing on, for good: past the 30 s Kubernetes gives a pod to stop, so that the stop
//! ends in its kill.
//!
//! [`within`] gives that wait a bound, counted from the moment the server is told
//! ([`telling`]): by then a live caller needs no more than a round trip to end its
//! connection, and what is still open at the bound ends with the process. [`Open`] counts a
//! server's connections, so that it can say how many it did not wait for, [`Left`].

use std::fmt;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::oneshot;

#[cfg(test)]
mod tests;

/// The connections a server holds: each counted from when it is handed to the server until
/// the server drops it.
#[derive(Debug, Clone, Default)]
pub struct Open(Arc<AtomicUsize>);

impl Open {
    /// None yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// One more, for as long as what is returned lives: kept in the connection the server
    /// is handed, and so dropped with it.
    #[must_use]
    pub fn one(&self) -> Counted {
        self.0.fetch_add(1, Ordering::Relaxed);
        Counted(Arc::clone(&self.0))
    }

    /// How many are held now.
    #[must_use]
    pub fn count(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }

    /// Those still held by a server that gave up waiting for them `after` it told them to
    /// end, if any are.
    #[must_use]
    pub fn left(&self, after: Duration) -> Option<Left> {
        match self.count() {
            0 => None,
            connections => Some(Left { connections, after }),
        }
    }
}

/// The connections a server that stopped did not wait for: their callers had vanished, or
/// held them open. Shown as what the server says of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Left {
    /// How many were still open: never none.
    pub connections: usize,
    /// How long they had been given to end.
    pub after: Duration,
}

impl fmt::Display for Left {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { connections, after } = self;
        let s = if *connections == 1 { "" } else { "s" };
        write!(
            f,
            "stopped with {connections} connection{s} still open {after:?} after being told to end, and did not wait for more"
        )
    }
}

/// One connection counted in an [`Open`], until it is dropped.
#[derive(Debug)]
pub struct Counted(Arc<AtomicUsize>);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Resolves once the stop it was made with ([`telling`]) has been told.
#[derive(Debug)]
pub struct Told(oneshot::Receiver<()>);

/// `stop`, as the server is to be given it, and what says to [`within`] that it has
/// resolved: the moment the server tells its connections to go.
pub fn telling(stop: impl Future<Output = ()>) -> (impl Future<Output = ()>, Told) {
    let (tell, told) = oneshot::channel();
    let stop = async move {
        stop.await;
        let _gone = tell.send(());
    };
    (stop, Told(told))
}

/// Waits for `served`, a server's serving, but no longer than `wait` after `told`: what it
/// ended with, or `None` if it was given up, which leaves its connections open, to end
/// with the process. Before it is told, `served` is waited for however long it takes.
pub async fn within<T>(served: impl Future<Output = T>, told: Told, wait: Duration) -> Option<T> {
    let mut served = pin!(served);
    let given_up = async {
        if told.0.await.is_err() {
            // Its stop dropped untold: the serving ended, or will, by itself.
            std::future::pending::<()>().await;
        }
        tokio::time::sleep(wait).await;
    };
    tokio::select! {
        // One that ends as the wait does has ended: it is not said to have been given up.
        biased;
        ended = &mut served => Some(ended),
        () = given_up => None,
    }
}
