//! The connections a listener has taken, in the order it took them, so that with the most
//! open the oldest can be given up for the next: the readiness probe's (#844) and the
//! admission webhook's (#846). A place cannot be kept so, as it could were the next made to
//! wait.

use std::collections::VecDeque;
use tokio::task::{AbortHandle, JoinSet};

/// The connections taken, oldest first, by which the oldest still open is found. One that
/// has ended stays until it is come to, from the front or once there are twice the most:
/// never more are kept than that.
pub(crate) struct Taken {
    most: usize,
    order: VecDeque<AbortHandle>,
}

impl Taken {
    /// Of a listener that has `most` open at once, never fewer than one.
    pub(crate) fn new(most: usize) -> Self {
        Self {
            most: most.max(1),
            order: VecDeque::new(),
        }
    }

    /// `connection` taken, the newest.
    pub(crate) fn push(&mut self, connection: AbortHandle) {
        // Those that ended behind an older one still open are let go of here: of those
        // open there are no more than the most.
        if self.order.len() >= self.most.saturating_mul(2) {
            self.order.retain(|connection| !connection.is_finished());
        }
        self.order.push_back(connection);
    }

    /// Room in `serving`, whose connections are those pushed here, for one more: those that
    /// have ended let go of, and with the most open, the oldest still open given up, gone
    /// before it returns, so that never more than the most are open at once. How many were
    /// given up.
    pub(crate) async fn room(&mut self, serving: &mut JoinSet<()>) -> u64 {
        // Those that have ended hold no place.
        while serving.try_join_next().is_some() {}
        let mut given_up = 0;
        while serving.len() >= self.most {
            if let Some(oldest) = self.oldest_open() {
                oldest.abort();
                given_up += 1;
            }
            // The one given up, or another that ended meanwhile: either way a place.
            let _ended = serving.join_next().await;
        }
        given_up
    }

    /// The oldest still open, taken out with those before it that have ended.
    fn oldest_open(&mut self) -> Option<AbortHandle> {
        while let Some(connection) = self.order.pop_front() {
            if !connection.is_finished() {
                return Some(connection);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests;
