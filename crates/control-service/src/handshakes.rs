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
//!   none of them still waits on it. A handshake runs from accept until HTTP/2's preface has
//!   come (#852): hyper's server waits for the preface with no deadline of its own, and
//!   pings a connection only once it has come, so that one that never sent it would be held
//!   for the process's life, and keep its stop waiting as long. Every caller sends it as
//!   soon as its TLS is done.
//! - **A backlog of what one thread clears in about half its callers' second**, from the
//!   process's CPUs ([`backlog`]).
//!
//! Measured (#832, on a laptop's core held to 1.8 GHz): with these, no flood tried stopped a
//! pod serving or took it past 26 MiB, where without them ~170 connections a second, each
//! sending a near-largest certificate list, had it killed for memory; and a thread dialled
//! past what it can do serves at its whole rate, ~775 handshakes a second, where it served a
//! twentieth of that, its handshakes sharing it until all missed their callers' second.
//!
//! Each connection refused is counted by why ([`Why`]), and told as the process's other
//! events that repeat are: the first of a why at once, then at most once a minute with how
//! many since and the last caller ([`TOLD_AGAIN`]). A flood makes one a refusal, ~1,800 a
//! second of callers that leave after their hello on the laptop's core, so that a line each
//! would be a write a connection on the one thread, and would push out of the node's logs
//! whatever came before them.

use crate::accept;
use crate::cpus::Quota;
use crate::preface::{self, Prefaced};
use boring::ssl::{ErrorCode, SslAcceptor, SslRef};
use boring::x509::X509VerifyError;
use edgerush_telemetry::{Exposition, Kind};
use socket2::{Domain, Protocol, Socket, Type};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::Instant;
use tokio_boring::{HandshakeError, SslStream};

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

/// How long after refusals of a why are told the next of it wait to be (decided, #832): the
/// first at once, then at most once a minute with how many since and the last caller, as the
/// process tells its other events that repeat. A caller misconfigured is still named within
/// the minute, and a flood writes a line a minute.
pub const TOLD_AGAIN: Duration = Duration::from_secs(60);

/// Why a connection was refused, as refusals are counted and told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// Its TLS handshake was not done within its callers' own time.
    TimedOut,
    /// Its caller closed or reset it before its handshake was done.
    Closed,
    /// It showed no certificate, or one its authorities do not vouch for.
    Certificate,
    /// Its certificate, vouched for, carries an ID the listener does not take.
    Id,
    /// Any other failure of its handshake: not TLS 1.3, no protocol in common, or not TLS.
    Tls,
    /// Its TLS was done, and taken, but HTTP/2's preface had not come within its callers'
    /// own time (#852): a caller the authorities vouch for, sending nothing.
    Preface,
}

impl Why {
    /// Every why, in the order the metrics show them.
    const ALL: [Self; 6] = [
        Self::TimedOut,
        Self::Closed,
        Self::Certificate,
        Self::Id,
        Self::Tls,
        Self::Preface,
    ];

    /// Its name in the metrics' `why` label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::TimedOut => "timed_out",
            Self::Closed => "closed",
            Self::Certificate => "certificate",
            Self::Id => "id",
            Self::Tls => "tls",
            Self::Preface => "preface",
        }
    }

    /// Where it is kept among [`Self::ALL`].
    fn index(self) -> usize {
        self as usize
    }

    /// Why waiting for a connection's preface failed with `error`, once its TLS was done: its
    /// caller left, or what it sent could not be read as TLS.
    fn lost(error: &io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe => Self::Closed,
            _ => Self::Tls,
        }
    }

    /// Why a handshake failed as `error` says. A caller that left is taken first, as one
    /// that leaves before showing its certificate has not had it checked either.
    fn failed(error: &HandshakeError<TcpStream>) -> Self {
        let Some(ssl) = error.ssl() else {
            return Self::Tls;
        };
        let left = match error.code() {
            Some(ErrorCode::ZERO_RETURN) => true,
            // An end of file is no error of the socket's.
            Some(ErrorCode::SYSCALL) => error.as_io_error().is_none_or(|error| {
                matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::BrokenPipe
                )
            }),
            _ => false,
        };
        if left {
            return Self::Closed;
        }
        match ssl.verify_result() {
            // The ID check refuses a chain vouched for with this (`tls::carrying`).
            Err(X509VerifyError::APPLICATION_VERIFICATION) => Self::Id,
            // Not checked: no certificate came, or the handshake failed before it did.
            Ok(()) | Err(X509VerifyError::INVALID_CALL) => {
                if reasons(error).any(|reason| reason == "PEER_DID_NOT_RETURN_A_CERTIFICATE") {
                    Self::Certificate
                } else {
                    Self::Tls
                }
            }
            Err(_) => Self::Certificate,
        }
    }
}

/// The reasons BoringSSL gives for `error`, by name.
fn reasons(error: &HandshakeError<TcpStream>) -> impl Iterator<Item = &str> {
    // Its source is the handshake's SSL error, which holds BoringSSL's error stack.
    let source = std::error::Error::source(error)
        .and_then(|source| source.downcast_ref::<boring::ssl::Error>())
        .and_then(boring::ssl::Error::ssl_error);
    source
        .into_iter()
        .flat_map(|stack| stack.errors())
        .filter_map(boring::error::Error::reason)
}

/// A connection refused, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// Why, as refusals are counted.
    pub why: Why,
    /// What is said of it.
    pub said: String,
}

impl Refusal {
    /// A refusal for `why`, `said` of it.
    #[must_use]
    pub fn new(why: Why, said: impl Into<String>) -> Self {
        Self {
            why,
            said: said.into(),
        }
    }
}

/// Refusals told: the last of a why's since the last of it was told, where it came from, and
/// how many.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    /// The last refused.
    pub refusal: Refusal,
    /// Where it came from.
    pub peer: SocketAddr,
    /// How many of its why were refused since the last told, it among them: one for the
    /// first, told at once.
    pub refused: u64,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            refusal: Refusal { why, said },
            refused,
            ..
        } = self;
        if *refused == 1 {
            f.write_str(said)
        } else {
            let why = why.label();
            write!(
                f,
                "the last of {refused} ({why}) in the last minute: {said}"
            )
        }
    }
}

/// What comes of a refusal, as [`Telling`] has it.
#[derive(Debug, PartialEq, Eq)]
enum Telling {
    /// Told now.
    Now(Refused),
    /// Held, to be told with the others of its why once they are due: at the time given, for
    /// the first held since its why was told.
    Held(Option<Instant>),
}

/// Of each why, when it was last told, and those refused since.
#[derive(Debug, Default)]
struct Tellings {
    whys: [Untold; Why::ALL.len()],
}

/// A why's refusals since it was last told.
#[derive(Debug, Default)]
struct Untold {
    /// When the last of its why was told.
    told: Option<Instant>,
    /// How many were refused since.
    since: u64,
    /// The last of them, and where it came from.
    last: Option<(Refusal, SocketAddr)>,
}

impl Untold {
    /// Its refusals since it was last told, told at `now`.
    fn tell(&mut self, now: Instant) -> Option<Refused> {
        let (refusal, peer) = self.last.take()?;
        let refused = std::mem::take(&mut self.since);
        self.told = Some(now);
        Some(Refused {
            refusal,
            peer,
            refused,
        })
    }

    /// Whether a refusal of its why at `now` waits for [`TOLD_AGAIN`] to pass.
    fn recent(&self, now: Instant) -> bool {
        self.told
            .is_some_and(|told| now.duration_since(told) < TOLD_AGAIN)
    }
}

impl Tellings {
    /// What comes of `refusal`, from `peer` at `now`: told now if none of its why was within
    /// [`TOLD_AGAIN`], with any held since; else held.
    fn refused(&mut self, refusal: Refusal, peer: SocketAddr, now: Instant) -> Telling {
        let untold = &mut self.whys[refusal.why.index()];
        untold.since += 1;
        untold.last = Some((refusal, peer));
        if !untold.recent(now) {
            return untold.tell(now).map_or(Telling::Held(None), Telling::Now);
        }
        // The first held since its why was told: the others are told with it when due.
        let due = untold
            .told
            .filter(|_| untold.since == 1)
            .map(|told| told + TOLD_AGAIN);
        Telling::Held(due)
    }

    /// The refusals of `why` held since it was last told, if any, once [`TOLD_AGAIN`] has
    /// passed at `now`.
    fn due(&mut self, why: Why, now: Instant) -> Option<Refused> {
        let untold = &mut self.whys[why.index()];
        if untold.recent(now) {
            return None;
        }
        untold.tell(now)
    }
}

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

/// What a listener's handshakes come to, for its metrics: how many are under way, how often
/// it stopped accepting with the most under way, its next connections left in the kernel's
/// backlog, and how many it refused, by why.
#[derive(Debug)]
pub struct Handshakes {
    /// A place for each connection in its handshake: taken before it is accepted, so that
    /// with none free nothing more is.
    places: Arc<Semaphore>,
    under_way: AtomicUsize,
    paused: AtomicU64,
    /// Those refused, by why, in [`Why::ALL`]'s order.
    refused: [AtomicU64; Why::ALL.len()],
    /// When each why's refusals were last told, and those since.
    tellings: Mutex<Tellings>,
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
            refused: Default::default(),
            tellings: Mutex::default(),
        })
    }

    /// The connections it refused for `why`.
    #[must_use]
    pub fn refused(&self, why: Why) -> u64 {
        self.refused[why.index()].load(Ordering::Relaxed)
    }

    /// Counts `refusal`, from `peer`, and tells it to `told` as [`Tellings`] has it: now, or
    /// with the others of its why once they are due.
    fn refuse(self: &Arc<Self>, refusal: Refusal, peer: SocketAddr, told: &Arc<Told>) {
        let why = refusal.why;
        self.refused[why.index()].fetch_add(1, Ordering::Relaxed);
        let telling = self.tellings().refused(refusal, peer, Instant::now());
        match telling {
            Telling::Now(refused) => told(refused),
            Telling::Held(Some(due)) => {
                let handshakes = Arc::clone(self);
                let told = Arc::clone(told);
                tokio::spawn(async move {
                    tokio::time::sleep_until(due).await;
                    let due = handshakes.tellings().due(why, Instant::now());
                    if let Some(refused) = due {
                        told(refused);
                    }
                });
            }
            Telling::Held(None) => {}
        }
    }

    /// Its tellings, as they are, should a thread have panicked holding them: what is lost
    /// then is a count in a line of the log.
    fn tellings(&self) -> MutexGuard<'_, Tellings> {
        self.tellings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The connections in their handshake now, their preface not yet come, or secured and
    /// waiting to be handed on.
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
/// `prefix`: `<prefix>_handshakes`, those under way; `<prefix>_accept_paused_total`, the
/// times it stopped accepting with the most under way, its next connections left in the
/// kernel's backlog; and `<prefix>_handshakes_refused_total`, the connections it refused, by
/// why (`why`, [`Why::label`]).
#[must_use]
pub fn exposition(prefix: &str, listeners: &[(&[(&str, &str)], &Handshakes)]) -> String {
    let mut scrape = Exposition::new();
    let name = format!("{prefix}_handshakes");
    let help = format!(
        "Connections taken and not yet secured, their HTTP/2 preface come, and handed on, at \
         most {MOST}: past it the next wait in the kernel's backlog."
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
    let name = format!("{prefix}_handshakes_refused_total");
    let help = "Connections refused in their handshake, or once secured, by why: timed_out, TLS \
                not done within their callers' own time; closed, by their caller; certificate, \
                none or one not vouched for; id, one carrying an ID not taken; tls, any other \
                failure of TLS; preface, TLS done but no HTTP/2 preface within that time.";
    scrape.family(&name, Kind::Counter, help);
    for (labels, handshakes) in listeners {
        for why in Why::ALL {
            let mut labelled = labels.to_vec();
            labelled.push(("why", why.label()));
            scrape.sample(&name, &labelled, handshakes.refused(why));
        }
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

/// Where refusals are told, as [`accept()`] tells them.
pub type Told = dyn Fn(Refused) + Send + Sync;

/// Takes each connection on `listener` through its handshake with the latest of `tls`, and
/// hands each on with `hand`, with what `check` made of its caller and where it came from.
/// A handshake runs from accept, within `within`, its callers' own dial timeout: TLS; then
/// `check`, of the TLS it was secured with and its caller's session, which takes the caller
/// or says why it is refused; then HTTP/2's preface, waited for so (#852), and given to
/// whoever reads the connection handed on. A caller refused by `check` is refused at once,
/// with no wait for its preface. One connection is taken a turn, and at most as many are
/// under way as `handshakes` has places, from accept until handed on or refused; past that
/// the next wait in the kernel's backlog. The handshakes run apart, so that one slow caller
/// holds up no other. Each connection refused is counted in `handshakes` by why, and told
/// to `refused`: the first of a why at once, then at most once every [`TOLD_AGAIN`], the
/// last with how many since.
pub async fn accept<T, C, K, H, F>(
    listener: TcpListener,
    tls: watch::Receiver<Arc<T>>,
    within: Duration,
    handshakes: Arc<Handshakes>,
    refused: Arc<Told>,
    check: C,
    hand: H,
) where
    T: Acceptor,
    C: Fn(&T, &SslRef) -> Result<K, Refusal> + Send + Sync + 'static,
    K: Send + 'static,
    H: Fn(Prefaced<SslStream<TcpStream>>, K, SocketAddr) -> F + Send + Sync + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let check = Arc::new(check);
    let hand = Arc::new(hand);
    loop {
        let place = handshakes.place().await;
        let (socket, peer) = accept::next(|| listener.accept()).await;
        let due = Instant::now() + within;
        let place = Place::new(Arc::clone(&handshakes), place);
        let _nodelay = socket.set_nodelay(true);
        let tls = tls.borrow().clone();
        let check = Arc::clone(&check);
        let hand = Arc::clone(&hand);
        let refused = Arc::clone(&refused);
        let handshakes = Arc::clone(&handshakes);
        tokio::spawn(async move {
            let handed = async {
                let handshake = tokio_boring::accept(tls.acceptor(), socket);
                let stream = match tokio::time::timeout_at(due, handshake).await {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(error)) => {
                        return Err(Refusal::new(Why::failed(&error), error.to_string()));
                    }
                    Err(_) => {
                        return Err(Refusal::new(Why::TimedOut, "the handshake took too long"));
                    }
                };
                let caller = check(&tls, stream.ssl())?;
                let stream = match tokio::time::timeout_at(due, preface::read(stream)).await {
                    Ok(Ok(prefaced)) => prefaced,
                    Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {
                        return Err(Refusal::new(
                            Why::Closed,
                            "closed before its HTTP/2 preface",
                        ));
                    }
                    Ok(Err(error)) => {
                        return Err(Refusal::new(Why::lost(&error), error.to_string()));
                    }
                    Err(_) => {
                        return Err(Refusal::new(
                            Why::Preface,
                            "its HTTP/2 preface did not come in time",
                        ));
                    }
                };
                hand(stream, caller, peer).await;
                Ok(())
            };
            let handed = handed.await;
            drop(place);
            if let Err(refusal) = handed {
                handshakes.refuse(refusal, peer, &refused);
            }
        });
        // Every other task that is ready has its turn before the next connection is taken
        // (03 §3).
        tokio::task::yield_now().await;
    }
}

#[cfg(test)]
mod tests;
