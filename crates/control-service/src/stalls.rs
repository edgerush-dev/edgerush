//! A connection whose socket takes nothing written to it, let go of (#868). hyper's HTTP/2
//! server lets a connection go whose ping went unanswered by sending a GOAWAY and waiting,
//! with no bound, for it to be written: a caller that reads nothing fills the socket, the
//! GOAWAY is never written, and the connection, with all it holds, is kept for as long as
//! its caller keeps it. TCP never ends it either, as the caller's kernel still acknowledges,
//! with a window of zero. So the gRPC servers' connections are watched where they are
//! written ([`Watched`]): a write the socket has taken nothing of for [`WITHIN`] fails, and
//! the server ends the connection on it, as the data plane ends a client's write that makes
//! no progress (14 §8) and nginx's `send_timeout` does.
//!
//! Any byte taken starts the time again, so a caller that reads as bytes come is never let
//! go of, whatever its pace: an honest one's HTTP/2 reads its socket as bytes come, within
//! the windows it gave, whatever its own code makes of them. A socket that takes nothing for
//! [`WITHIN`] belongs to a caller that reads nothing, or reads too little to make room (a
//! sender is woken once about a third of what it queued has gone), or whose process or path
//! has stopped that long.
//!
//! Each let go of is counted, and told as the handshakes' refusals are
//! ([`crate::handshakes`]): the first at once, then at most once a minute with how many
//! since and the last.

use crate::telling::{self, Tellings};
use edgerush_telemetry::{Exposition, Kind};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

/// How long a write may wait with nothing of it taken before its connection is let go of
/// (decided, #868): the time a caller has to answer a ping (#831), as gRPC's servers in Go
/// give their connections' unacknowledged bytes by default. It rides out the network's
/// short outages, about 5 s of one, its retransmissions' waits included, in the middle of
/// a config being sent.
pub const WITHIN: Duration = Duration::from_secs(10);

/// Where connections let go of are told, as [`Stalls`] tells them.
pub type Told = dyn Fn(Stalled) + Send + Sync;

/// A listener's connections let go of for writes that took nothing, for its metrics; how
/// long a write may wait so; and where each is told.
pub struct Stalls {
    /// How long a write may wait with nothing of it taken.
    within: Duration,
    /// How many were let go of.
    stalled: AtomicU64,
    /// When the last was told, and those since: the last of them.
    tellings: Arc<Mutex<Tellings<Who, 1>>>,
    told: Arc<Told>,
}

impl fmt::Debug for Stalls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stalls")
            .field("within", &self.within)
            .field("stalled", &self.stalled)
            .finish_non_exhaustive()
    }
}

impl Stalls {
    /// A listener's, its writes given `within`, each connection let go of told to `told`.
    #[must_use]
    pub fn new(within: Duration, told: impl Fn(Stalled) + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            within,
            stalled: AtomicU64::new(0),
            tellings: Arc::default(),
            told: Arc::new(told),
        })
    }

    /// The connections let go of.
    #[must_use]
    pub fn stalled(&self) -> u64 {
        self.stalled.load(Ordering::Relaxed)
    }

    /// Counts one let go of, `who`, and tells it as [`Tellings`] has it: now, or with the
    /// others once they are due.
    fn let_go(&self, who: Who) {
        self.stalled.fetch_add(1, Ordering::Relaxed);
        let (told, within) = (Arc::clone(&self.told), self.within);
        telling::tell(&self.tellings, 0, who, move |who, stalled| {
            told(Stalled {
                peer: who.peer,
                caller: who.caller,
                stalled,
                within,
            });
        });
    }
}

/// The metrics of `listeners`' connections let go of, each listener's with its labels, named
/// from `prefix`: `<prefix>_connections_stalled_total`.
#[must_use]
pub fn exposition(prefix: &str, listeners: &[(&[(&str, &str)], &Stalls)]) -> String {
    let mut scrape = Exposition::new();
    let name = format!("{prefix}_connections_stalled_total");
    let help = "Connections let go of because their socket took nothing written to it for the \
                time a caller has to answer a ping: a caller that reads nothing, or whose \
                process or path stopped that long.";
    scrape.family(&name, Kind::Counter, help);
    for (labels, stalls) in listeners {
        scrape.sample(&name, labels, stalls.stalled());
    }
    scrape.finish()
}

/// Who a connection let go of was: where it came from, and who called, if its listener
/// knows.
#[derive(Clone, Debug)]
struct Who {
    peer: SocketAddr,
    caller: Option<Arc<str>>,
}

/// Connections let go of, told: the last since the last told, and how many.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stalled {
    /// Where the last came from.
    pub peer: SocketAddr,
    /// Who called on it, if its listener knows: the ID its certificate carries, or what
    /// it was taken as.
    pub caller: Option<Arc<str>>,
    /// How many were let go of since the last told, it among them: one for the first, told
    /// at once.
    pub stalled: u64,
    /// How long their writes waited.
    pub within: Duration,
}

impl fmt::Display for Stalled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            peer,
            caller,
            stalled,
            within,
        } = self;
        if *stalled != 1 {
            write!(f, "the last of {stalled} in the last minute: ")?;
        }
        write!(f, "let go of {peer}")?;
        if let Some(caller) = caller {
            write!(f, " ({caller})")?;
        }
        write!(f, ": its socket took nothing written to it for ")?;
        if within.subsec_millis() == 0 {
            write!(f, "{} s", within.as_secs())
        } else {
            write!(f, "{} ms", within.as_millis())
        }
    }
}

/// A connection's stream, its writes watched: one that waits with nothing of it taken for
/// its listener's time fails, timed out, and the connection is counted and told once.
pub struct Watched<S> {
    stream: S,
    stalls: Arc<Stalls>,
    who: Who,
    /// The timer of a write waiting with nothing taken, made at the first such wait and set
    /// again at each after.
    timer: Option<Pin<Box<Sleep>>>,
    /// Whether a write waits now, the timer set for it.
    waiting: bool,
    /// Whether it has been let go of.
    let_go: bool,
}

impl<S: fmt::Debug> fmt::Debug for Watched<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Watched")
            .field("stream", &self.stream)
            .field("who", &self.who)
            .field("waiting", &self.waiting)
            .field("let_go", &self.let_go)
            .finish_non_exhaustive()
    }
}

impl<S> Watched<S> {
    /// `stream`, from `peer`, `caller` on it if its listener knows who, watched as `stalls`
    /// has it.
    pub fn new(stream: S, stalls: Arc<Stalls>, peer: SocketAddr, caller: Option<Arc<str>>) -> Self {
        Self {
            stream,
            stalls,
            who: Who { peer, caller },
            timer: None,
            waiting: false,
            let_go: false,
        }
    }

    /// The stream.
    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    /// What comes of a write that was `polled`: as it was if it is done, any byte taken
    /// ending its wait; waiting, the timer set as it begins; its time up, timed out, the
    /// connection let go of.
    fn watched<T>(
        &mut self,
        cx: &mut Context<'_>,
        polled: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if polled.is_ready() {
            self.waiting = false;
            return polled;
        }
        let within = self.stalls.within;
        let timer = self
            .timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(within)));
        if !self.waiting {
            timer.as_mut().reset(Instant::now() + within);
            self.waiting = true;
        }
        if timer.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
        if !self.let_go {
            self.let_go = true;
            self.stalls.let_go(self.who.clone());
        }
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "its socket took nothing written to it in time",
        )))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.stream).poll_write(cx, buf);
        this.watched(cx, polled)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.stream).poll_write_vectored(cx, bufs);
        this.watched(cx, polled)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.stream).poll_flush(cx);
        this.watched(cx, polled)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.stream).poll_shutdown(cx);
        this.watched(cx, polled)
    }
}

#[cfg(test)]
pub(crate) mod tests;
