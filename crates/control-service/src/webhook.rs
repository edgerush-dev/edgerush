//! The admission webhook's listener ([04 §3](../../../docs/04-control-plane.md)): HTTPS,
//! its client asked for no certificate, as the API server presents none unless it is set up
//! to, over HTTP/1.1 alone. Each review, a `POST` to [`PATH`], is handed to the caller to
//! answer: this knows nothing of what a review says.
//!
//! HTTP/1.1 is all the API server speaks to a webhook behind a Service: it offers nothing
//! else by ALPN. HTTP/2 would let one connection hold a body for each of its requests at
//! once, hundreds of them, and keep a silent connection for ever (#846).
//!
//! Anyone in the cluster can reach it, so what its connections can make the controller hold
//! is bounded whatever their number, their rate or what they send, and no caller can keep
//! the API server out by holding a place (#846):
//!
//! - **Each connection's handshake within the API server's own wait**, then a head of
//!   [`HEAD`] bytes at the most, then [`Bounds`].
//! - **At most [`MOST`] connections at once, the oldest given up for the next**: with that
//!   many open, the next one taken closes the oldest, whatever it is doing, its handshake
//!   included. So a place cannot be kept, as it could were the next made to wait, and a
//!   review on a connection given up fails at once, the API server admitting its object
//!   unchecked, rather than after its whole wait. Each given up is counted, and told as the
//!   handshakes' refusals are: the first at once, then at most once a minute with how many
//!   since ([`GivenUp`]).
//! - **At most [`BODIES`] bytes of bodies read at once, the oldest's connection given up for
//!   the next**: each body being read counts the length it declares, or [`Bounds`]' most if
//!   it declares none; with the next not fitting beside them, the connection of the one that
//!   started first is closed, and the next oldest's, until it fits. So bodies hold that much
//!   at the most however many connections send them, and no review of any size an object
//!   reaches is given up unless a flood fills it. Each given up is counted and told as
//!   above.
//! - **One new connection a turn**: having taken one, the loop lets every other task that is
//!   ready have its turn first, so that a flood delays the reviews under way by one
//!   connection's work at the most, never stops them.
//! - **A receive buffer of [`RECEIVE_BUFFER`] bytes and a backlog of [`BACKLOG`]**
//!   ([`listen`]): a connection that sends what nobody reads, taken or still waiting to be,
//!   holds ~31 KiB of the kernel's memory, where one whose bodies were read fast could grow
//!   its buffer to the node's most, 6 MiB by the kernel's default, and then hold it.
//!
//! Whatever else goes wrong with one connection is that connection's alone, and said to no
//! one.

use crate::accept;
use crate::taken::Taken;
use crate::telling::{self, Tellings};
use boring::ssl::SslAcceptor;
use bytes::Bytes;
use edgerush_telemetry::{Exposition, Kind};
use http::header::{CONTENT_TYPE, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Body as _, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use std::collections::VecDeque;
use std::convert::Infallible;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;

/// Where reviews are sent: the path the webhook's registration names.
pub const PATH: &str = "/validate";

/// How long a client has to finish its handshake: as long as the API server waits for an
/// answer, the registration's `timeoutSeconds` (04 §3), so that none is cut it still waits
/// on. Not the other listeners' bounds (#832): anyone finishes a handshake here, so what
/// is bounded is how many connections it holds ([`MOST`]).
const HANDSHAKE: Duration = Duration::from_secs(10);

/// The longest head a request may have, in bytes (#846): the least hyper takes. A longer
/// one is answered 431 and its connection closed. The API server's is a few hundred bytes,
/// a few KiB with a token its admission config gives it; hyper's own default, 408 KiB,
/// was held by every connection that sent one.
pub const HEAD: usize = 8192;

/// The most connections open at once, from accept to close (decided, #846): with that many,
/// the next one taken closes the oldest. The API server opens one for each review in flight
/// and keeps up to 25 idle, which the webhook closes after 10 s: room for ten API servers'
/// idle connections and their bursts. ~70 KiB each at the worst (TLS, a head, a receive
/// buffer full), 17.5 MiB. Under a flood what fails a review is the thread, not this: those
/// not answered waited out the API server's wait in the kernel's queue, as many with 64 or
/// 1,024 as with 256.
pub const MOST: usize = 256;

/// The most bytes the bodies being read may declare between them (decided, #846): with the
/// next not fitting, the connection of the one that started first is closed, until it does.
/// 16 MiB, beside the connections' 17.5 MiB ([`MOST`]): four bodies of 4 MiB, the most one
/// holds, so a flood of them has four read at once; or 256 reviews of 64 KiB, as large as an
/// Ingress's with thirty hosts, one on each connection open. Counting bodies rather than
/// bytes gave up reviews past the ~8 KiB read at a time ([`HEAD`]) with no flood on.
pub const BODIES: usize = 16 << 20;

/// The receive buffer asked for on the listener, in bytes, and so each connection's
/// (decided, #846): a review of a few KiB in one window, one of 3 MiB read in ~0.3 s at a
/// round trip of 1 ms and ~1.4 s at 5 ms, well within the API server's wait, and ~31 KiB
/// held by a connection nobody reads, where the node's own size grows, while its bodies are
/// read fast, to 6 MiB by the kernel's default.
pub const RECEIVE_BUFFER: usize = 16_384;

/// The listener's backlog (decided, #846), std's own: room for a burst of the API servers'
/// connections. Under a flood faster than the thread it is full whatever its depth, which
/// is then only how long a review waits in it, ~100 ms.
pub const BACKLOG: i32 = 128;

/// Listens for reviews on `address`: a backlog of [`BACKLOG`], and each connection's receive
/// buffer [`RECEIVE_BUFFER`] ([`listen`](crate::listening::listen)).
///
/// # Errors
///
/// When the socket cannot be made, bound or listened on.
pub fn listen(address: SocketAddr) -> io::Result<std::net::TcpListener> {
    crate::listening::listen(address, BACKLOG, Some(RECEIVE_BUFFER), None)
}

/// What a request may make the webhook hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The most its body may hold.
    pub most: usize,
    /// How long its head, and then its body, may take to come.
    pub deadline: Duration,
}

impl Default for Bounds {
    /// 4 MiB, far more than a review of an Ingress holds, and the API server takes a
    /// refusal to read more as an outage, which admits the object; and 10 s, the API
    /// server's own default wait for a webhook.
    fn default() -> Self {
        Self {
            most: 4 << 20,
            deadline: Duration::from_secs(10),
        }
    }
}

/// What a review is answered with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// 200 with the review's answer, in JSON, or why there is none.
    pub status: StatusCode,
    /// The review's answer, or what is wrong, in plain text.
    pub body: Vec<u8>,
}

type Answers = Arc<dyn Fn(&[u8]) -> Answer + Send + Sync>;

/// Why a connection was given up, as those given up are counted and told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The oldest open, for a newer one with [`MOST`] open.
    Connections,
    /// The one whose body started first of those being read, for a newer body that did not
    /// fit beside them in [`BODIES`] bytes.
    Bodies,
}

impl Why {
    /// Every why, in the order the metrics show them.
    const ALL: [Self; 2] = [Self::Connections, Self::Bodies];

    /// Its name in the metrics' `why` label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Connections => "connections",
            Self::Bodies => "bodies",
        }
    }

    /// Where it is kept among [`Self::ALL`].
    fn index(self) -> usize {
        self as usize
    }
}

/// Connections given up, told: the last of a why's since the last of it was told, and how
/// many.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GivenUp {
    /// Why.
    pub why: Why,
    /// Where the connection came from that the last was given up for: the newer one, or the
    /// one with the newer body.
    pub newer: SocketAddr,
    /// How many of its why were given up since the last told, it among them: one for the
    /// first, told at once.
    pub given_up: u64,
    /// The most at once of its why: connections open, or bytes of bodies being read.
    pub most: usize,
}

impl fmt::Display for GivenUp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            why,
            newer,
            given_up,
            most,
        } = self;
        if *given_up != 1 {
            let why = why.label();
            write!(f, "the last of {given_up} ({why}) in the last minute: ")?;
        }
        match why {
            Why::Connections => write!(
                f,
                "the webhook gave up its oldest connection for a newer one from {newer}, with \
                 {most} open: a review under way on it is admitted unchecked"
            ),
            Why::Bodies => write!(
                f,
                "the webhook gave up the connection of the oldest body it was reading for a \
                 newer body from {newer}, with {} of bodies being read: the review it carried \
                 is admitted unchecked",
                Size(*most)
            ),
        }
    }
}

/// A count of bytes, as a person reads it: in MiB or KiB where it is a whole number of them.
struct Size(usize);

impl fmt::Display for Size {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(bytes) = *self;
        if bytes != 0 && bytes % (1 << 20) == 0 {
            write!(f, "{} MiB", bytes >> 20)
        } else if bytes != 0 && bytes % (1 << 10) == 0 {
            write!(f, "{} KiB", bytes >> 10)
        } else {
            write!(f, "{bytes} bytes")
        }
    }
}

/// Where connections given up are told, as [`serve`] tells them.
pub type Told = dyn Fn(GivenUp) + Send + Sync;

/// What the webhook's connections come to, for its metrics: how many are open, and how
/// many it gave up, by why; and the bodies being read on them.
#[derive(Debug)]
pub struct Connections {
    /// The most open at once.
    most: usize,
    open: AtomicUsize,
    /// The most bytes the bodies being read may declare between them.
    bodies: usize,
    /// The bodies being read, the first to start first.
    reading: Mutex<Reading>,
    /// Those given up, by why, in [`Why::ALL`]'s order.
    given_up: [AtomicU64; 2],
    /// When each why's were last told, and those since: where the last's newer one came
    /// from.
    tellings: Arc<Mutex<Tellings<SocketAddr, 2>>>,
}

/// The bodies being read, the first to start first: each its number, the length it counts,
/// and its connection's end; and those lengths together.
#[derive(Debug, Default)]
struct Reading {
    next: u64,
    order: VecDeque<(u64, usize, Arc<Notify>)>,
    held: usize,
}

impl Connections {
    /// The webhook's, [`MOST`] at once, [`BODIES`] bytes of bodies read at once.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Self::of(MOST, BODIES)
    }

    /// The webhook's, `most` at once, `bodies` bytes of bodies read at once, never fewer than
    /// one of each.
    fn of(most: usize, bodies: usize) -> Arc<Self> {
        Arc::new(Self {
            most: most.max(1),
            open: AtomicUsize::new(0),
            bodies: bodies.max(1),
            reading: Mutex::default(),
            given_up: Default::default(),
            tellings: Arc::default(),
        })
    }

    /// The connections open now.
    #[must_use]
    pub fn open(&self) -> usize {
        self.open.load(Ordering::Relaxed)
    }

    /// The connections given up for `why`.
    #[must_use]
    pub fn given_up(&self, why: Why) -> u64 {
        self.given_up[why.index()].load(Ordering::Relaxed)
    }

    /// Counts one given up for `why`, for a newer one from `newer`, and tells it to `told`
    /// as [`Tellings`] has it: now, or with the others of its why once they are due.
    fn give_up(&self, why: Why, newer: SocketAddr, told: &Arc<Told>) {
        self.given_up[why.index()].fetch_add(1, Ordering::Relaxed);
        let most = match why {
            Why::Connections => self.most,
            Why::Bodies => self.bodies,
        };
        let told = Arc::clone(told);
        telling::tell(
            &self.tellings,
            why.index(),
            newer,
            move |newer, given_up| {
                told(GivenUp {
                    why,
                    newer,
                    given_up,
                    most,
                });
            },
        );
    }

    /// A body that counts `length` starts to be read, on the connection from `peer` that
    /// `end` ends: not fitting beside those being read, the connection of the one that started
    /// first is ended for it, and the next oldest's, until it fits, each counted and told to
    /// `told`. It is counted being read until what is returned is dropped.
    fn start(
        self: &Arc<Self>,
        length: usize,
        end: &Arc<Notify>,
        peer: SocketAddr,
        told: &Arc<Told>,
    ) -> Body {
        let mut reading = self.reading();
        let mut given_up = 0;
        // One that fills it alone is read alone.
        while reading.held.saturating_add(length) > self.bodies {
            let Some((_, oldest, its_end)) = reading.order.pop_front() else {
                break;
            };
            reading.held -= oldest;
            its_end.notify_one();
            given_up += 1;
        }
        let number = reading.next;
        reading.next += 1;
        reading.held += length;
        reading.order.push_back((number, length, Arc::clone(end)));
        drop(reading);
        for _ in 0..given_up {
            self.give_up(Why::Bodies, peer, told);
        }
        Body {
            connections: Arc::clone(self),
            number,
        }
    }

    /// The bodies being read, as they are, should a thread have panicked holding them.
    fn reading(&self) -> MutexGuard<'_, Reading> {
        self.reading.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A body counted being read until it is dropped.
struct Body {
    connections: Arc<Connections>,
    number: u64,
}

impl Drop for Body {
    fn drop(&mut self) {
        let mut reading = self.connections.reading();
        // Gone already if a newer body gave its connection up.
        if let Some(at) = reading
            .order
            .iter()
            .position(|(one, _, _)| *one == self.number)
            && let Some((_, length, _)) = reading.order.remove(at)
        {
            reading.held -= length;
        }
    }
}

/// The metrics of the webhook's `connections`, named from `prefix`:
/// `<prefix>_webhook_connections`, those open, and
/// `<prefix>_webhook_connections_given_up_total`, those it closed to make room, by why
/// (`why`, [`Why::label`]).
#[must_use]
pub fn exposition(prefix: &str, connections: &Connections) -> String {
    let mut scrape = Exposition::new();
    let name = format!("{prefix}_webhook_connections");
    let help = format!(
        "Connections open on the admission webhook's listener, at most {}: with that many, \
         the next one taken closes the oldest.",
        connections.most
    );
    scrape.family(&name, Kind::Gauge, &help);
    scrape.sample(&name, &[], connections.open());
    let name = format!("{prefix}_webhook_connections_given_up_total");
    let help = format!(
        "Connections on the admission webhook's listener it closed to make room, by why: \
         connections, the oldest, to take a newer one with the most open; bodies, the one \
         whose body started first, to read a newer body that did not fit beside those being \
         read, {} as their lengths declare. A review under way on one is admitted unchecked.",
        Size(connections.bodies)
    );
    scrape.family(&name, Kind::Counter, &help);
    for why in Why::ALL {
        scrape.sample(&name, &[("why", why.label())], connections.given_up(why));
    }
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

/// Serves the webhook on `listener` until `stop`: the body of each review goes to `answer`,
/// each request held to `bounds`. Each connection takes the latest of `tls`, so that a
/// certificate replaced serves the next. One connection is taken a turn, and at most as
/// many are open as `connections` allows: with that many, the next one taken closes the
/// oldest. At most as many bodies are read at once as it allows too: with that many being
/// read, the next to start closes the connection of the one that started first. Each closed
/// so is counted there and told to `told`: the first of a why at once, then at most once a
/// minute, the last with how many since. Connections still open end as it stops.
pub async fn serve(
    listener: TcpListener,
    tls: watch::Receiver<Arc<SslAcceptor>>,
    bounds: Bounds,
    connections: Arc<Connections>,
    told: impl Fn(GivenUp) + Send + Sync + 'static,
    answer: impl Fn(&[u8]) -> Answer + Send + Sync + 'static,
    stop: impl Future<Output = ()>,
) {
    let answer: Answers = Arc::new(answer);
    let told: Arc<Told> = Arc::new(told);
    let mut serving = JoinSet::new();
    let mut taken = Taken::new(connections.most);
    let mut stop = pin!(stop);
    loop {
        let (socket, peer) = tokio::select! {
            () = &mut stop => break,
            Some(_) = serving.join_next(), if !serving.is_empty() => continue,
            accepted = accept::next(|| listener.accept()) => accepted,
        };
        // With the most open, the oldest is given up for this one, and gone before this one
        // is served: never more than the most at once.
        for _ in 0..taken.room(&mut serving).await {
            connections.give_up(Why::Connections, peer, &told);
        }
        let _nodelay = socket.set_nodelay(true);
        let acceptor = tls.borrow().clone();
        let answer = Arc::clone(&answer);
        let open = Open::new(&connections);
        let end = Arc::new(Notify::new());
        let counted = Counted {
            connections: Arc::clone(&connections),
            end: Arc::clone(&end),
            peer,
            told: Arc::clone(&told),
        };
        let connection = serving.spawn(async move {
            let _open = open;
            let handshake =
                tokio::time::timeout(HANDSHAKE, tokio_boring::accept(&acceptor, socket));
            let Ok(Ok(stream)) = handshake.await else {
                return;
            };
            let service = service_fn(move |request| {
                respond(Arc::clone(&answer), bounds, counted.clone(), request)
            });
            let served = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(bounds.deadline)
                .max_buf_size(HEAD)
                .serve_connection(TokioIo::new(stream), service);
            // An error is the connection's end, whoever ended it; and a newer body ends it,
            // its own the first to start of those being read.
            tokio::select! {
                _ended = served => {}
                () = end.notified() => {}
            }
        });
        taken.push(connection);
        // Every other task that is ready has its turn before the next connection is taken.
        tokio::task::yield_now().await;
    }
}

/// Where a connection's bodies are counted being read, and how one is given up for a newer.
#[derive(Clone)]
struct Counted {
    connections: Arc<Connections>,
    /// The connection's end.
    end: Arc<Notify>,
    /// Where the connection came from.
    peer: SocketAddr,
    told: Arc<Told>,
}

/// The answer to one request.
async fn respond(
    answer: Answers,
    bounds: Bounds,
    counted: Counted,
    request: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if request.uri().path() != PATH {
        return Ok(plain(StatusCode::NOT_FOUND, "not the webhook's path"));
    }
    if request.method() != Method::POST {
        return Ok(plain(StatusCode::METHOD_NOT_ALLOWED, "a review is POSTed"));
    }
    // Counted from its start until it is read, or given up: the length it declares, or the
    // most it may hold if it declares none.
    let length = request
        .body()
        .size_hint()
        .exact()
        .map_or(bounds.most, |declared| {
            usize::try_from(declared).map_or(bounds.most, |declared| declared.min(bounds.most))
        });
    let reading = counted
        .connections
        .start(length, &counted.end, counted.peer, &counted.told);
    let body = Limited::new(request.into_body(), bounds.most).collect();
    let body = match tokio::time::timeout(bounds.deadline, body).await {
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(error)) if error.is::<LengthLimitError>() => {
            return Ok(plain(
                StatusCode::PAYLOAD_TOO_LARGE,
                "more than a review holds",
            ));
        }
        Ok(Err(_)) => return Ok(plain(StatusCode::BAD_REQUEST, "the body was cut short")),
        Err(_) => return Ok(plain(StatusCode::REQUEST_TIMEOUT, "the body took too long")),
    };
    drop(reading);
    let answered = answer(&body);
    let kind = if answered.status == StatusCode::OK {
        "application/json"
    } else {
        "text/plain; charset=utf-8"
    };
    Ok(response(answered.status, kind, answered.body))
}

fn plain(status: StatusCode, said: &'static str) -> Response<Full<Bytes>> {
    response(
        status,
        "text/plain; charset=utf-8",
        said.as_bytes().to_vec(),
    )
}

fn response(status: StatusCode, kind: &'static str, body: Vec<u8>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(kind));
    response
}

#[cfg(test)]
mod tests;
