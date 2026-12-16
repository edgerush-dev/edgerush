//! A replica's readiness, for its readiness probe: the control plane's
//! ([04 §2](../../../docs/04-control-plane.md)), the data plane's
//! ([03 §10](../../../docs/03-data-plane.md)) and a rate-limiting service pod's
//! ([06 §4](../../../docs/06-rate-limiting.md)). Plain HTTP/1.1 on a listener of its own,
//! `GET` or `HEAD` [`PATH`] answered 200 while the replica is ready and 503 while not. This
//! knows nothing of what makes it ready.
//!
//! It is apart from the metrics, whose few connections at once anyone in the cluster could
//! fill, and with them every replica's probe. Anyone who can reach it can connect here too,
//! so what its connections can make the process hold is bounded whatever their number, their
//! rate or what they send, and no caller can keep the probe out by holding a place (#844):
//!
//! - **Each connection one request, done within a deadline**, the probe's own timeout: its
//!   head, and its answer too.
//! - **A head of [`HEAD`] bytes at the most**: a longer one is answered 431 and closed.
//! - **At most [`MOST`] connections at once, the oldest given up for the next**: with that
//!   many open, the next one taken closes the oldest unanswered, whatever it has sent. So a
//!   place cannot be kept, as it could were the next made to wait: [`MOST`] idle connections
//!   a second would then hold every place, and with them a healthy replica out of its
//!   Service. Under a flood a caller has the time [`MOST`] newer connections take to come
//!   to send its request, 6 ms at the fastest the thread was seen to take them.
//! - **One new connection a turn**: having taken one, the loop lets every other task that is
//!   ready have its turn first. A connection whose request came with it is so answered
//!   before a later one can close it, and where the thread is shared, the control plane's
//!   and the pod's, a flood delays what it already serves by one connection's work at the
//!   most, never stops it.
//! - **A receive buffer of [`RECEIVE_BUFFER`] bytes and a backlog of [`BACKLOG`]**
//!   ([`listen`]): a connection that sends what nobody reads, taken or still waiting to be,
//!   holds ~7 KiB of the kernel's memory, where it held 123 KiB.
//!
//! Together ~8 MiB at the very worst, the same whatever the config. Measured (#844, a data
//! plane on four workers in a 512 MiB pod, on a laptop): no flood tried took it past 13 MiB,
//! 7 MiB over what it holds quiet, where without them 35,000 idle connections a second, or
//! 1,000 a second each sending a head of 400 KB never ended, had it killed for memory. The
//! probe was answered every time while the thread took connections as fast as they came,
//! to past 20,000 a second, and about half the time beyond that: a caller that connects
//! faster than the thread accepts fills the kernel's queue, where the probe's connection is
//! one among them, and nothing here can tell it apart.

use crate::accept;
use bytes::Bytes;
use edgerush_telemetry::{Exposition, Kind};
use http::header::{ALLOW, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use std::collections::VecDeque;
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinSet};

/// Where a readiness probe asks whether the replica is ready.
pub const PATH: &str = "/ready";

/// How long a connection may take, its request's head and its answer: a readiness probe's
/// own timeout, Kubernetes' default, which gives up on an answer later than that anyway.
pub const DEADLINE: Duration = Duration::from_secs(1);

/// The most connections open at once (decided, #844): with that many, the next one taken
/// closes the oldest. A probe is one. Under a flood it is how long a caller has to send
/// its request, the time that many newer connections take to come: at 20,000 a second a
/// probe that sent 5 ms after connecting was answered every time with 256 and one time in
/// ten with 64; 1,024 buys one that takes 20 ms, for four times the memory.
pub const MOST: usize = 256;

/// The longest head a request may have, in bytes (decided, #844): the least hyper takes. A
/// probe's is ~120.
pub const HEAD: usize = 8192;

/// The receive buffer asked for on the listener, in bytes, and so each connection's
/// (decided, #844): room for any head a probe sends, in one window.
pub const RECEIVE_BUFFER: usize = 4096;

/// The listener's backlog (decided, #844). A probe is one connection at a time; under a
/// flood faster than the thread the queue is full whatever its depth, which is then only
/// how long the probe waits in it.
pub const BACKLOG: i32 = 128;

/// Listens for readiness probes on `address`: a backlog of [`BACKLOG`], and each
/// connection's receive buffer [`RECEIVE_BUFFER`] ([`listen`](crate::listening::listen)).
///
/// # Errors
///
/// When the socket cannot be made, bound or listened on.
pub fn listen(address: SocketAddr) -> io::Result<std::net::TcpListener> {
    crate::listening::listen(address, BACKLOG, Some(RECEIVE_BUFFER))
}

/// What a readiness listener's connections come to, for its metrics: how many are open, and
/// how many it closed unanswered to make room for newer ones.
#[derive(Debug)]
pub struct Connections {
    /// The most open at once.
    most: usize,
    open: AtomicUsize,
    given_up: AtomicU64,
}

impl Connections {
    /// A listener's, [`MOST`] at once.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Self::of(MOST)
    }

    /// A listener's, `most` at once, never fewer than one.
    fn of(most: usize) -> Arc<Self> {
        Arc::new(Self {
            most: most.max(1),
            open: AtomicUsize::new(0),
            given_up: AtomicU64::new(0),
        })
    }

    /// The connections open now.
    #[must_use]
    pub fn open(&self) -> usize {
        self.open.load(Ordering::Relaxed)
    }

    /// The connections closed unanswered, the oldest each time, for a newer one to be taken
    /// with the most open.
    #[must_use]
    pub fn given_up(&self) -> u64 {
        self.given_up.load(Ordering::Relaxed)
    }
}

/// The metrics of a readiness listener's `connections`, named from `prefix`:
/// `<prefix>_readiness_connections`, those open, and
/// `<prefix>_readiness_connections_given_up_total`, those closed unanswered to make room.
#[must_use]
pub fn exposition(prefix: &str, connections: &Connections) -> String {
    let mut scrape = Exposition::new();
    let name = format!("{prefix}_readiness_connections");
    let help = format!(
        "Connections open on the readiness probe's listener, at most {}: with that many, the \
         next one taken closes the oldest.",
        connections.most
    );
    scrape.family(&name, Kind::Gauge, &help);
    scrape.sample(&name, &[], connections.open());
    let name = format!("{prefix}_readiness_connections_given_up_total");
    let help = "Connections on the readiness probe's listener closed unanswered, the oldest \
                each time, to take a newer one with the most open.";
    scrape.family(&name, Kind::Counter, help);
    scrape.sample(&name, &[], connections.given_up());
    scrape.finish()
}

/// A connection counted open until it is dropped with the connection's task.
struct Open(Arc<Connections>);

impl Open {
    fn new(connections: &Arc<Connections>) -> Self {
        connections.open.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(connections))
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Serves the replica's readiness on `listener` until `stop`: each probe answered as `ready`
/// is now, each connection one request, done within `deadline` ([`DEADLINE`] outside
/// tests), its head [`HEAD`] bytes at the most. One connection is taken a turn, and at most
/// as many are open as `connections` allows: with that many, the next one taken closes the
/// oldest, counted there. Connections still open end as it stops.
pub async fn serve(
    listener: TcpListener,
    ready: watch::Receiver<bool>,
    deadline: Duration,
    connections: Arc<Connections>,
    stop: impl Future<Output = ()>,
) {
    let most = connections.most;
    let mut serving = JoinSet::new();
    let mut taken = Taken::new(most);
    let mut stop = pin!(stop);
    loop {
        let socket = tokio::select! {
            () = &mut stop => break,
            Some(_) = serving.join_next(), if !serving.is_empty() => continue,
            (socket, _) = accept::next(|| listener.accept()) => socket,
        };
        // Those that have ended hold no place.
        while serving.try_join_next().is_some() {}
        // With the most open, the oldest is given up for this one, and gone before this one
        // is served: never more than the most at once.
        while serving.len() >= most {
            if let Some(oldest) = taken.oldest_open() {
                oldest.abort();
                connections.given_up.fetch_add(1, Ordering::Relaxed);
            }
            // The one given up, or another that ended meanwhile: either way a place.
            let _ended = serving.join_next().await;
        }
        let _nodelay = socket.set_nodelay(true);
        let ready = ready.clone();
        let open = Open::new(&connections);
        let connection = serving.spawn(async move {
            let _open = open;
            let service = service_fn(move |request| {
                let answer = answer(&request, &ready);
                async move { Ok::<_, Infallible>(answer) }
            });
            let mut http1 = hyper::server::conn::http1::Builder::new();
            http1
                .timer(TokioTimer::new())
                .header_read_timeout(deadline)
                .max_buf_size(HEAD)
                .keep_alive(false);
            // An error, or the deadline, is the connection's end, whoever ended it.
            let _ended = tokio::time::timeout(
                deadline,
                http1.serve_connection(TokioIo::new(socket), service),
            )
            .await;
        });
        taken.push(connection);
        // Every other task that is ready has its turn before the next connection is taken:
        // this one above all, answered if its request came with it.
        tokio::task::yield_now().await;
    }
}

/// The connections taken, oldest first, by which the oldest still open is found. One that
/// has ended stays until it is come to, from the front or once there are twice the most:
/// never more are kept than that.
struct Taken {
    most: usize,
    order: VecDeque<AbortHandle>,
}

impl Taken {
    /// Of a listener that has `most` open at once.
    fn new(most: usize) -> Self {
        Self {
            most,
            order: VecDeque::new(),
        }
    }

    /// `connection` taken, the newest.
    fn push(&mut self, connection: AbortHandle) {
        // Those that ended behind an older one still open are let go of here: of those
        // open there are no more than the most.
        if self.order.len() >= self.most.saturating_mul(2) {
            self.order.retain(|connection| !connection.is_finished());
        }
        self.order.push_back(connection);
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

/// The answer to one request: at [`PATH`], to `GET` or `HEAD`, 200 or 503 as the replica
/// is ready or not.
fn answer(request: &Request<Incoming>, ready: &watch::Receiver<bool>) -> Response<Full<Bytes>> {
    if request.uri().path() != PATH {
        return empty(StatusCode::NOT_FOUND);
    }
    if request.method() != Method::GET && request.method() != Method::HEAD {
        let mut response = empty(StatusCode::METHOD_NOT_ALLOWED);
        response
            .headers_mut()
            .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
        return response;
    }
    if *ready.borrow() {
        Response::new(Full::new(Bytes::from_static(b"ready\n")))
    } else {
        empty(StatusCode::SERVICE_UNAVAILABLE)
    }
}

fn empty(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    response
}

#[cfg(test)]
mod tests;
