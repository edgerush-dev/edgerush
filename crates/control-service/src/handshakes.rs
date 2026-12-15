//! Taking a listener's connections through their TLS handshakes, where each caller must show
//! a certificate: the rate-limiting service pod's listener
//! ([06 §4](../../../docs/06-rate-limiting.md)), and the control plane's stream and its
//! replicas' ([04 §2](../../../docs/04-control-plane.md)). Anyone who can reach them can
//! connect, so what a caller short of its handshake can make the process hold, and how long
//! the streams it already serves wait meanwhile, are bounded whatever their number or rate
//! (#832):
//!
//! - **At most [`MOST`] connections in their handshake** a listener, each counted from its
//!   accept until it is handed on or refused. Past it nothing is accepted: the next wait in
//!   the kernel's backlog, in order, which is not the process's memory until they are
//!   accepted. A connection in its handshake holds ~300 KiB at the most (a client
//!   certificate list near BoringSSL's limit, sent all but its end), so a listener's hold
//!   ~19 MiB at the most.
//! - **One new connection a turn**: having taken one, the loop lets every other task that is
//!   ready have its turn first, as the data plane's workers do (03 §3), so that a flood
//!   delays the streams already served by one turn's handshake work at the most, never stops
//!   them.
//! - **Each handshake given its callers' own time**, the timeout they dial with: past it,
//!   none of them still waits on it.
//! - **A backlog of what one thread clears in about half its callers' second**, from the
//!   process's CPUs ([`backlog`]).
//!
//! Measured (#832, on a laptop's core held to 1.8 GHz): with these, no flood tried stopped a
//! pod serving or took it past 26 MiB, where without them ~170 connections a second, each
//! sending a near-largest certificate list, had it killed for memory; and a thread dialled
//! past what it can do serves at its whole rate, ~775 handshakes a second, where it served a
//! twentieth of that, its handshakes sharing it until all missed their callers' second.

use crate::accept;
use crate::cpus::Quota;
use boring::ssl::SslAcceptor;
use edgerush_telemetry::{Exposition, Kind};
use socket2::{Domain, Protocol, Socket, Type};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio_boring::SslStream;

/// The most connections a listener holds in their handshake (decided, #832). Enough to keep
/// its thread busy, the handshakes under way covering each other's round trips, and few
/// enough that those under way finish well within their callers' second on a quarter of a
/// CPU: 8 to 512 served alike on one CPU, where on a quarter 512 under way missed their
/// callers' second all together, and 64 held.
pub const MOST: usize = 64;

/// The backlog a listener is given for each CPU's time its process has: what one thread
/// clears in about half its callers' second, ~775 whole handshakes a second on the laptop's
/// core the numbers were measured on (#832). The kernel's queue is first in, first out:
/// deeper, its last are served after their callers have given up, and dialled without
/// pause a thread served under half what it can; shallower, a burst loses its dials past
/// it, each made again. A node's core faster than that clears it sooner, so that there it
/// can only err shallow.
const PER_CPU: u64 = 512;

/// The deepest backlog: the handshakes are one thread's, whatever CPUs the process has.
const DEEPEST: u64 = 512;

/// The shallowest, whatever the quota.
const SHALLOWEST: u64 = 64;

/// The backlog for a process granted `quota` of CPU time (decided, #832): 512 for each CPU,
/// at most 512 and at least 64; 512 with no quota, as the thread then has a CPU of its own.
#[must_use]
pub fn backlog(quota: Option<Quota>) -> i32 {
    let depth = quota.map_or(DEEPEST, |Quota { time, period }| {
        time.saturating_mul(PER_CPU) / period.max(1)
    });
    // Within an i32 once held to the deepest.
    i32::try_from(depth.clamp(SHALLOWEST, DEEPEST)).unwrap_or(i32::MAX)
}

/// Listens on `address` with a backlog of `backlog`, as std binds otherwise (the address
/// reused on Unix, so that a restart need not wait for the last process's connections to
/// leave TIME_WAIT), ready to be handed to the runtime.
///
/// # Errors
///
/// When the socket cannot be made, bound or listened on.
pub fn listen(address: SocketAddr, backlog: i32) -> io::Result<std::net::TcpListener> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    // On Windows the option means something else, two processes on one port, and std leaves
    // it alone there too.
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    socket.listen(backlog)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// What a listener's handshakes come to, for its metrics: how many are under way, and how
/// often it stopped accepting with the most under way, its next connections left in the
/// kernel's backlog.
#[derive(Debug)]
pub struct Handshakes {
    /// A place for each connection in its handshake: taken before it is accepted, so that
    /// with none free nothing more is.
    places: Arc<Semaphore>,
    under_way: AtomicUsize,
    paused: AtomicU64,
}

impl Handshakes {
    /// A listener's, [`MOST`] at once.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Self::of(MOST)
    }

    /// A listener's, `most` at once.
    fn of(most: usize) -> Arc<Self> {
        Arc::new(Self {
            places: Arc::new(Semaphore::new(most)),
            under_way: AtomicUsize::new(0),
            paused: AtomicU64::new(0),
        })
    }

    /// The connections in their handshake now, or secured and waiting to be handed on.
    #[must_use]
    pub fn under_way(&self) -> usize {
        self.under_way.load(Ordering::Relaxed)
    }

    /// The times it stopped accepting with the most under way.
    #[must_use]
    pub fn paused(&self) -> u64 {
        self.paused.load(Ordering::Relaxed)
    }

    /// The next free place, waited for if none is, the wait counted.
    async fn place(self: &Arc<Self>) -> OwnedSemaphorePermit {
        if let Ok(place) = Arc::clone(&self.places).try_acquire_owned() {
            return place;
        }
        self.paused.fetch_add(1, Ordering::Relaxed);
        // The semaphore is never closed, so a place always comes; the next connection waits
        // in the backlog until one does.
        loop {
            if let Ok(place) = Arc::clone(&self.places).acquire_owned().await {
                return place;
            }
        }
    }
}

/// The metrics of `listeners`' handshakes, each listener's with its labels, named from
/// `prefix`: `<prefix>_handshakes`, those under way, and `<prefix>_accept_paused_total`, the
/// times it stopped accepting with the most under way, its next connections left in the
/// kernel's backlog.
#[must_use]
pub fn exposition(prefix: &str, listeners: &[(&[(&str, &str)], &Handshakes)]) -> String {
    let mut scrape = Exposition::new();
    let name = format!("{prefix}_handshakes");
    let help = format!(
        "Connections taken and not yet secured and handed on, at most {MOST}: past it the next \
         wait in the kernel's backlog."
    );
    scrape.family(&name, Kind::Gauge, &help);
    for (labels, handshakes) in listeners {
        scrape.sample(&name, labels, handshakes.under_way());
    }
    let name = format!("{prefix}_accept_paused_total");
    let help = "The times it stopped accepting with the most connections in their handshake, its \
                next connections left in the kernel's backlog until one ends.";
    scrape.family(&name, Kind::Counter, help);
    for (labels, handshakes) in listeners {
        scrape.sample(&name, labels, handshakes.paused());
    }
    scrape.finish()
}

/// A connection's place, counted under way until it is dropped with the connection's
/// handshake and hand-off.
struct Place {
    handshakes: Arc<Handshakes>,
    _held: OwnedSemaphorePermit,
}

impl Place {
    fn new(handshakes: Arc<Handshakes>, held: OwnedSemaphorePermit) -> Self {
        handshakes.under_way.fetch_add(1, Ordering::Relaxed);
        Self {
            handshakes,
            _held: held,
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.handshakes.under_way.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What a listener's connections are secured with.
pub trait Acceptor: Send + Sync + 'static {
    /// The acceptor that takes a connection through its handshake.
    fn acceptor(&self) -> &SslAcceptor;
}

impl Acceptor for SslAcceptor {
    fn acceptor(&self) -> &SslAcceptor {
        self
    }
}

/// Takes each connection on `listener` through its handshake with the latest of `tls`,
/// within `within`, its callers' own dial timeout, and hands each secured to `secured`, with
/// the TLS it was secured with and where it came from: its future hands the connection on,
/// or says why it is refused. One connection is taken a turn, and at most as many are under
/// way as `handshakes` has places, from accept until handed on or refused; past that the
/// next wait in the kernel's backlog. The handshakes run apart, so that one slow caller holds
/// up no other. Each connection refused, in its handshake or by `secured`, goes to
/// `refused`, with why.
pub async fn accept<T, F, H>(
    listener: TcpListener,
    tls: watch::Receiver<Arc<T>>,
    within: Duration,
    handshakes: Arc<Handshakes>,
    refused: Arc<dyn Fn(SocketAddr, String) + Send + Sync>,
    secured: F,
) where
    T: Acceptor,
    F: Fn(&T, SslStream<TcpStream>, SocketAddr) -> H + Send + Sync + 'static,
    H: Future<Output = Result<(), String>> + Send + 'static,
{
    let secured = Arc::new(secured);
    loop {
        let place = handshakes.place().await;
        let (socket, peer) = accept::next(|| listener.accept()).await;
        let place = Place::new(Arc::clone(&handshakes), place);
        let _nodelay = socket.set_nodelay(true);
        let tls = tls.borrow().clone();
        let secured = Arc::clone(&secured);
        let refused = Arc::clone(&refused);
        tokio::spawn(async move {
            let handshake =
                tokio::time::timeout(within, tokio_boring::accept(tls.acceptor(), socket));
            let handed = match handshake.await {
                Ok(Ok(stream)) => secured(&tls, stream, peer).await,
                Ok(Err(error)) => Err(error.to_string()),
                Err(_) => Err("the handshake took too long".to_owned()),
            };
            drop(place);
            if let Err(why) = handed {
                refused(peer, why);
            }
        });
        // Every other task that is ready has its turn before the next connection is taken
        // (03 §3).
        tokio::task::yield_now().await;
    }
}

#[cfg(test)]
mod tests;
