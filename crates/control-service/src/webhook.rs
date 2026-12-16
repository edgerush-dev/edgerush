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
//! - **One new connection a turn**: having taken one, the loop lets every other task that is
//!   ready have its turn first, so that a flood delays the reviews under way by one
//!   connection's work at the most, never stops them.
//! - **A receive buffer of [`RECEIVE_BUFFER`] bytes and a backlog of [`BACKLOG`]**
//!   ([`listen`]): a connection that sends what nobody reads, taken or still waiting to be,
//!   holds ~31 KiB of the kernel's memory, where one whose bodies were read fast could grow
//!   its buffer to the node's most, 6 MiB by the kernel's default, and then hold it.
//!
//! How many bodies are read at once is not bounded yet (#846). Whatever goes wrong with one
//! connection is that connection's alone, and said to no one.

use crate::accept;
use crate::taken::Taken;
use crate::telling::{self, Tellings};
use boring::ssl::SslAcceptor;
use bytes::Bytes;
use edgerush_telemetry::{Exposition, Kind};
use http::header::{CONTENT_TYPE, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use std::convert::Infallible;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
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
    crate::listening::listen(address, BACKLOG, Some(RECEIVE_BUFFER))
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
}

impl Why {
    /// Every why, in the order the metrics show them.
    const ALL: [Self; 1] = [Self::Connections];

    /// Its name in the metrics' `why` label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Connections => "connections",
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
    /// Where the connection came from that the last was given up for.
    pub newer: SocketAddr,
    /// How many of its why were given up since the last told, it among them: one for the
    /// first, told at once.
    pub given_up: u64,
    /// The most connections open at once.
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
        write!(
            f,
            "the webhook gave up its oldest connection for a newer one from {newer}, with \
             {most} open: a review under way on it is admitted unchecked"
        )
    }
}

/// Where connections given up are told, as [`serve`] tells them.
pub type Told = dyn Fn(GivenUp) + Send + Sync;

/// What the webhook's connections come to, for its metrics: how many are open, and how
/// many it gave up, by why.
#[derive(Debug)]
pub struct Connections {
    /// The most open at once.
    most: usize,
    open: AtomicUsize,
    /// Those given up, by why, in [`Why::ALL`]'s order.
    given_up: [AtomicU64; 1],
    /// When each why's were last told, and those since: where the last's newer one came
    /// from.
    tellings: Arc<Mutex<Tellings<SocketAddr, 1>>>,
}

impl Connections {
    /// The webhook's, [`MOST`] at once.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Self::of(MOST)
    }

    /// The webhook's, `most` at once, never fewer than one.
    fn of(most: usize) -> Arc<Self> {
        Arc::new(Self {
            most: most.max(1),
            open: AtomicUsize::new(0),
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
        let (told, most) = (Arc::clone(told), self.most);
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
    let help = "Connections on the admission webhook's listener it closed to make room, by \
                why: connections, the oldest, to take a newer one with the most open. A \
                review under way on one is admitted unchecked.";
    scrape.family(&name, Kind::Counter, help);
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
/// oldest, counted there and told to `told`: the first of a why at once, then at most once
/// a minute, the last with how many since. Connections still open end as it stops.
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
        let connection = serving.spawn(async move {
            let _open = open;
            let handshake =
                tokio::time::timeout(HANDSHAKE, tokio_boring::accept(&acceptor, socket));
            let Ok(Ok(stream)) = handshake.await else {
                return;
            };
            let service = service_fn(move |request| respond(Arc::clone(&answer), bounds, request));
            // An error is the connection's end, whoever ended it.
            let _ended = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(bounds.deadline)
                .max_buf_size(HEAD)
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
        taken.push(connection);
        // Every other task that is ready has its turn before the next connection is taken.
        tokio::task::yield_now().await;
    }
}

/// The answer to one request.
async fn respond(
    answer: Answers,
    bounds: Bounds,
    request: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if request.uri().path() != PATH {
        return Ok(plain(StatusCode::NOT_FOUND, "not the webhook's path"));
    }
    if request.method() != Method::POST {
        return Ok(plain(StatusCode::METHOD_NOT_ALLOWED, "a review is POSTed"));
    }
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
