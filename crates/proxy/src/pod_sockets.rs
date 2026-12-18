//! What the pod's sockets hold that no other charge covers, charged to its workers' storage
//! ([03 §9](../../docs/03-data-plane.md)).
//!
//! The kernel counts every socket's memory to the pod's cgroup, as `sock` in its
//! `memory.stat`: what the workers' sockets hold unacknowledged and unread, which they charge
//! as it arises, and what nothing charges — sockets the proxy has let go of that the kernel
//! still holds until their peers have taken what was sent (orphans), UDP sockets' queues
//! (HTTP/3), receive queues read as they fill. So once a second, at its sweep, the first
//! worker reads `sock`, and what it says past every worker's own charges for their sockets is
//! shared among the workers, each charging its part to its storage at its own sweep: past the
//! limit if need be, for the kernel holds it already. A worker past its limit then refuses
//! new work until it falls; nobody is cut, as this knows no connection.
//!
//! Only under a memory limit read from the pod's cgroup v2, whose `memory.stat` it is:
//! elsewhere nothing is read or charged.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// The pod's socket memory past what its workers charge for their sockets, as last read, and
/// what each worker charges.
#[derive(Debug)]
pub struct PodSockets {
    /// The pod's cgroup's `memory.stat`.
    stat: PathBuf,
    /// For every worker, what it last said it charges for its sockets' unacknowledged and
    /// unread bytes.
    charged: Box<[AtomicUsize]>,
    /// What the pod's sockets held past those when last read.
    rest: AtomicUsize,
}

impl PodSockets {
    /// Read from `stat`, for `workers` workers.
    #[must_use]
    pub fn new(stat: PathBuf, workers: usize) -> Self {
        Self {
            stat,
            charged: (0..workers.max(1)).map(|_| AtomicUsize::new(0)).collect(),
            rest: AtomicUsize::new(0),
        }
    }

    /// The worker at `position` charges `bytes` for its sockets' unacknowledged and unread
    /// bytes.
    pub fn charges(&self, position: usize, bytes: usize) {
        if let Some(charged) = self.charged.get(position) {
            charged.store(bytes, Ordering::Relaxed);
        }
    }

    /// Reads the pod's socket memory, and keeps what it holds past what the workers said
    /// they charge. A read that fails leaves what was last read.
    pub fn read(&self) {
        if let Some(sock) = read(&self.stat) {
            let charged = self
                .charged
                .iter()
                .map(|charged| charged.load(Ordering::Relaxed))
                .fold(0, usize::saturating_add);
            self.rest
                .store(sock.saturating_sub(charged), Ordering::Relaxed);
        }
    }

    /// The part of what was last read past the workers' charges that the worker at
    /// `position` is to charge: an even share, the first workers taking a byte more each
    /// where it does not divide, so that the parts add up to it.
    #[must_use]
    pub fn part(&self, position: usize) -> usize {
        share(
            self.rest.load(Ordering::Relaxed),
            self.charged.len(),
            position,
        )
    }

    /// What was last read past the workers' charges.
    #[must_use]
    pub fn rest(&self) -> usize {
        self.rest.load(Ordering::Relaxed)
    }
}

/// The pod's socket memory as `stat`, a cgroup's `memory.stat`, says it; nothing where it
/// cannot be read or says none.
#[must_use]
pub fn read(stat: &Path) -> Option<usize> {
    std::fs::read_to_string(stat)
        .ok()
        .as_deref()
        .and_then(sock_in)
}

/// The bytes of the `sock` line in what a `memory.stat` says.
fn sock_in(stat: &str) -> Option<usize> {
    stat.lines()
        .find_map(|line| line.strip_prefix("sock "))?
        .trim()
        .parse()
        .ok()
}

/// The worker at `position`'s part of `rest` among `workers`.
fn share(rest: usize, workers: usize, position: usize) -> usize {
    let workers = workers.max(1);
    rest / workers + usize::from(position < rest % workers)
}

#[cfg(test)]
mod tests;
