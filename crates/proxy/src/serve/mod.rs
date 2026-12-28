//! Serving: connections come in, requests go through the request core, and what it
//! forwards goes to an endpoint of the chosen upstream and comes back. This is where
//! EdgeRush's own servers, of HTTP/1, HTTP/2 and HTTP/3, meet the core.
//!
//! Bodies stream in both directions and are never held here. Upstream connections are
//! HTTP/1.1, by EdgeRush's own client and pool.
//!
//! The config is published whole and at once ([`Proxy::reload`]): a request reads the
//! current snapshot without waiting for anybody, works with that one snapshot until it has
//! been directed, and from then on holds on to its rule at most. Sockets and upstream
//! connections belong to the data plane, not to a snapshot, and outlive every reload.
//!
//! A connection is served on the worker that took it, and stays there: everything it
//! spawns goes into that worker's `LocalSet`, so nothing a request touches need be
//! `Send`. That is what lets a worker own things a thread cannot share —
//! the pool of upstream connections to come, above all.

mod compressed;
mod connection;
mod datagrams;
mod exchange;
mod external;
mod kubernetes;
mod logged;
mod passthrough;
mod pinned;
mod plane;
pub use plane::{Changes, Opened, Slotted, Unkeyed};
pub use tapped::{TapRefused, Watching};
mod respond;
mod spans;
mod tapped;
mod traced;
mod tries;
mod watched;
mod worker;

use crate::access_log::{Batches, CannotOpen, Logs, Sink};
use crate::balance::Tried;
use crate::compression::{Broken, Compressed};
use crate::connections::{Held, Loads};
use crate::downstream::h1::connection::{self as h1, Answered};
use crate::downstream::h1::date::HttpDate;
use crate::downstream::h1::deadlines::Bounds;
use crate::downstream::h2;
use crate::downstream::h3::listener as h3_listener;
pub use crate::downstream::h3::listener::Forwarding;
use crate::drain::Drain;
use crate::forwarding::{Asked, Client, Cut};
use crate::gathered::Gathered;
use crate::grpc::answer::{Answered as GrpcAnswered, Count};
use crate::grpc::call::Call;
use crate::hashing::{Hashing, Keyed};
use crate::interim::Interim;
use crate::linger::Lent;
use crate::metrics::{Answer, Metrics, Stopped};
use crate::persistence::Persisting;
use crate::places::{Place, Places};
use crate::raw::RawHead;
use crate::received::Received;
use crate::request_body::{RequestBody, RequestBodyError};
use crate::routed::Routed;
use crate::slots::{Slots, WorkerSlots};
use crate::storage::Exhausted;
use crate::timers::{Alarm, Timers};
use crate::tls::{self, Tls, TlsError};
use crate::unread::{Failure, HeldBack};
use crate::upstream::balancing::{self, Balancing, InFlight, Picked, Unpicked};
use crate::upstream::destination::{Destinations, Keys, ReuseIdentity};
use crate::upstream::dial::Unconnected;
use crate::upstream::h1::H1Limits;
use crate::upstream::h1::blocks::Blocks;
use crate::upstream::h1::exchange::{ExchangeError, H1Body};
use crate::upstream::h1::pool::Pool;
use crate::upstream::h2::client::{Client as H2Client, Settings as H2Settings};
use crate::upstream::h2::exchange as h2_exchange;
use crate::upstream::h2::pool::Limits as H2Limits;
use crate::upstream::secure::{Secure, Socket as UpstreamSocket};
use crate::way_back::{Sharing, Way, WebSocket};
use crate::websocket::Key;
use arc_swap::ArcSwap;
use boring::ssl::{NameType, SslConnector};
use bytes::Bytes;
use compressed::Counted;
use edgerush_config::{Compiled, CompiledListener, CompiledRetry, CompiledRule, Timeout};
use edgerush_filters::HeaderModifier;
use edgerush_filters::compression::Coding;
use http::uri::{Authority, Scheme};
use http::{HeaderMap, Request, StatusCode, Uri};
use http_body::{Body as HttpBody, Frame, SizeHint};
use logged::{Logged, Logging};
use pinned::Pinning;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant;

/// How long accepting pauses after an error that is not about one connection, instead of
/// failing again at once, over and over.
pub(crate) const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// How long a connection has from being accepted to finishing its first request head,
/// whatever it spends the time on: saying nothing, the engine working out which HTTP it
/// speaks, or the head itself ([14 §8](../../docs/14-downstream-server.md)).
pub(crate) const FIRST_REQUEST: Duration = Duration::from_secs(10);

/// How long a connection has, once an answer is done, to finish its next request head:
/// the engine's head timeout, which also runs while nothing is said. The engine has one
/// clock for both, so this cannot yet be two deadlines as 14 §8 proposes.
pub(crate) const NEXT_REQUEST: Duration = Duration::from_secs(30);

/// How long a request body, or the room to write an answer, may be waited on with nothing
/// coming ([14 §8](../../docs/14-downstream-server.md)).
pub(crate) const IDLE: Duration = Duration::from_secs(30);

/// How long a draining worker's connections have to finish: inside Kubernetes' default
/// termination grace of 30 seconds, with room to exit (03 §10).
pub(crate) const DRAIN: Duration = Duration::from_secs(25);

/// The deadlines a worker holds its client connections to: [`FIRST_REQUEST`],
/// [`NEXT_REQUEST`], [`IDLE`] and [`DRAIN`], short in tests so that they can run on real
/// sockets and real time.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Deadlines {
    first_request: Duration,
    next_request: Duration,
    idle: Duration,
    drain: Duration,
}

impl Default for Deadlines {
    fn default() -> Self {
        Self {
            first_request: FIRST_REQUEST,
            next_request: NEXT_REQUEST,
            idle: IDLE,
            drain: DRAIN,
        }
    }
}

/// What is answered: the upstream's body as it arrives, or nothing at all.
///
/// Named, and not a box or a trait object, because every request would pay for that and
/// because the engine can see through this to what is really left to send — a body whose
/// length is known keeps it, and an answer of ours is end-of-stream from the start.
///
/// An upstream's answer carries its exchange's place with it, whichever client read it:
/// the exchange is over when the body is.
enum Body {
    /// The upstream's answer, as EdgeRush's own path reads it. In a box because it is
    /// much larger than an empty answer, and every answer would otherwise carry room for
    /// it.
    Ours(Box<H1Body<UpstreamSocket, RequestBody>>, Admitted, Watch),
    /// An HTTP/2 upstream's answer, read by EdgeRush's own HTTP/2 client (15 step 6).
    H2(Box<h2_exchange::Answer>, Admitted, Watch),
    /// A gRPC call's answer, ended by one status whatever becomes of it (15 §6).
    Grpc(Box<GrpcAnswered<Body, Called>>),
    /// A bridged grpc-web call's, made grpc-web's for its client (03 §5).
    Web(Box<crate::grpc::web::Answering<Body>>),
    /// An answer held to its request's deadline (03 §6).
    Timed(Box<Timed>),
    /// An answer compressed for its client, under a rule that asks for it (03 §5).
    Compressed(Box<Compressed<Body, Counted>>),
    /// An answer whose request is logged, counted as it goes
    /// ([21 §4](../../docs/21-access-logs.md)).
    Logged(Box<Logged>),
    /// An answer of the data plane's own. It has no body, and never will have one.
    Empty,
    /// An answer of the data plane's own with a body given whole: an external authorization
    /// service's denial, passed on ([03 §5](../../docs/03-data-plane.md)). Boxed: rare, and
    /// every answer would otherwise carry room for it.
    Given(Box<Bytes>),
}

/// An answer held to its request's deadline: cut off, as a body that failed, if the
/// deadline passes before its end. The client has its head, so this is all that is left to
/// tell it with: HTTP/1 closes the connection, HTTP/2 and HTTP/3 reset the stream.
struct Timed {
    body: Body,
    deadline: Instant,
    alarm: Alarm,
}

/// Where a gRPC call's status is counted: its listener's.
struct Called {
    proxy: Arc<Proxy>,
    listener: usize,
    /// The call's access-log record, if its listener logs, which says how it ended.
    logging: Option<Rc<Logging>>,
}

impl Count for Called {
    fn ended(&self, code: usize) {
        if let Some(logging) = &self.logging {
            logging.called(code);
        }
        if let Some(counters) = self.proxy.metrics.listener(self.listener) {
            counters.called(code);
        }
    }
}

/// Waits for `opening` to connect, and gives up after `limit`: a destination that never
/// answers a connect must not hold a request, or the place it was admitted to, for as long
/// as the operating system cares to retry ([13 §7](../../docs/13-http1-upstream.md)).
/// Given the connect rather than an address, so that one which never completes can be
/// put to it.
async fn connect_within<S>(
    limit: Duration,
    opening: impl Future<Output = Result<S, Unconnected>>,
) -> Result<S, ExchangeError> {
    connect_by(Instant::now() + limit, opening).await
}

/// The same, giving up at `deadline`: one set before the connect began, which nothing
/// after it, such as the scheduling of a task, can move.
async fn connect_by<S>(
    deadline: Instant,
    opening: impl Future<Output = Result<S, Unconnected>>,
) -> Result<S, ExchangeError> {
    match tokio::time::timeout_at(deadline, opening).await {
        Ok(socket) => socket.map_err(ExchangeError::Unconnected),
        Err(_) => Err(ExchangeError::Unconnected(Unconnected::Endpoint(
            io::ErrorKind::TimedOut.into(),
        ))),
    }
}

/// Which of the named reasons an exchange stopped for; none for a head refused before an
/// exchange began.
///
/// A fixed list on purpose: an upstream that fails in a new way must not be able to make
/// a new series, and no error text reaches a label
/// ([13 §7](../../docs/13-http1-upstream.md)).
fn why_stopped(error: &ExchangeError) -> Option<Stopped> {
    Some(match error {
        ExchangeError::TooLong { .. } | ExchangeError::Unconnected(Unconnected::Refused) => {
            return None;
        }
        ExchangeError::Codec(_) => Stopped::Codec,
        ExchangeError::Unconnected(Unconnected::Short(_)) => Stopped::Exhausted,
        ExchangeError::Unconnected(_) | ExchangeError::Io(_) => Stopped::Io,
        ExchangeError::RequestBody(_) => Stopped::RequestBody,
        ExchangeError::Closed | ExchangeError::Unanswered { cause: None, .. } => Stopped::Closed,
        ExchangeError::Unanswered { cause: Some(_), .. } => Stopped::Io,
        ExchangeError::Unsolicited => Stopped::Unsolicited,
        ExchangeError::TooManyInterim { .. } | ExchangeError::InterimTooLong { .. } => {
            Stopped::Interim
        }
        ExchangeError::TooSlow { .. } => Stopped::TooSlow,
        ExchangeError::Idle { .. } => Stopped::Idle,
        ExchangeError::Exhausted(_) => Stopped::Exhausted,
    })
}

/// Where a body says that it failed.
///
/// Carried by the body because that is where a failure after the head happens: by then
/// the status has been counted and the client has been told, so nothing else is left to
/// notice ([13 §7](../../docs/13-http1-upstream.md)).
#[derive(Debug, Clone)]
struct Watch {
    proxy: Arc<Proxy>,
    upstream: usize,
}

impl Watch {
    /// `error`, counted among the upstream's failed bodies where it is the upstream's.
    fn failed(&self, error: BodyError) -> BodyError {
        if error.is_the_upstreams()
            && let Some(counters) = self.proxy.metrics.upstream(self.upstream)
        {
            counters.body_failures.inc();
        }
        error
    }
}

/// Why an answer's body stopped. One kind for whichever way it was being read, so that
/// what carries it does not change when a second way arrives.
#[derive(Debug, thiserror::Error)]
enum BodyError {
    #[error("the upstream's answer could not be read: {0}")]
    Ours(#[from] ExchangeError),
    #[error("the HTTP/2 upstream's answer could not be read")]
    H2(#[source] RequestBodyError),
    /// The HTTP/2 upstream's connection was closed because the worker could not pay for
    /// what h2 held of its answers.
    #[error("the worker could not pay for the HTTP/2 upstream connection's answers")]
    Shed,
    #[error("the request's deadline passed before its answer's end")]
    DeadlinePassed,
    /// The gateway's own compressor failed: not known to happen.
    #[error(transparent)]
    Compressor(#[from] Broken),
}

impl BodyError {
    /// Whether the upstream is to answer for it: not where the worker's own storage ran
    /// out, which cut the answer whatever the upstream did (14 §8), nor the gateway's own
    /// compressor.
    fn is_the_upstreams(&self) -> bool {
        !matches!(
            self,
            Self::Ours(ExchangeError::Exhausted(_)) | Self::Shed | Self::Compressor(_)
        )
    }

    /// Why the answer failed, as the server it was going out on tells it: what it answers in
    /// its place, and why it cuts the connection after its head.
    fn failure(&self) -> Failure {
        match self.answer() {
            Answer::DeadlineExceeded => Failure::Deadline,
            Answer::Exhausted => Failure::Storage,
            _ => Failure::Upstream,
        }
    }

    /// Why the answer it cut is counted and logged as cut: its deadline, the upstream, the
    /// worker's own storage, or the gateway's own failing.
    fn answer(&self) -> Answer {
        match self {
            Self::DeadlinePassed => Answer::DeadlineExceeded,
            // An edit that could not be made, the gateway's own failing.
            Self::Compressor(_) => Answer::Edits,
            error if error.is_the_upstreams() => Answer::UpstreamFailed,
            Self::Ours(_) | Self::H2(_) | Self::Shed => Answer::Exhausted,
        }
    }
}

/// Held back as the answer within it is: an HTTP/1 upstream's, whose socket is read only
/// as the client takes the answer (03 §9). An HTTP/2 upstream's connection is read as its
/// streams' windows allow, h2 holding what it reads in buffers storage counts; the data
/// plane's own answers are in memory.
impl HeldBack for Body {
    fn held_back(self: Pin<&mut Self>) -> Result<(), Exhausted> {
        match self.get_mut() {
            Self::Ours(ours, ..) => Pin::new(&mut **ours).held_back(),
            Self::Timed(timed) => Pin::new(&mut timed.body).held_back(),
            Self::Compressed(compressed) => Pin::new(&mut **compressed).held_back(),
            Self::Logged(logged) => Pin::new(&mut logged.body).held_back(),
            // A gRPC call's answer is wrapped only where it is a map: an HTTP/2 upstream's,
            // or the gateway's own.
            Self::H2(..) | Self::Grpc(_) | Self::Web(_) | Self::Empty | Self::Given(_) => Ok(()),
        }
    }

    fn failure(error: &BodyError) -> Failure {
        error.failure()
    }
}

impl HttpBody for Body {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        match self.get_mut() {
            Self::Ours(ours, _place, watch) => {
                let frame = Pin::new(&mut *ours).poll_frame(context);
                // The moment the answer is known to be over, which for a body of known
                // length is its last frame and not some later poll: a client told how
                // long a body is has no reason to ask again, and a connection waiting on
                // a poll that never comes is a connection nobody gets to use.
                if ours.is_end_stream() {
                    ours.settle();
                }
                frame.map(|frame| {
                    frame.map(|frame| frame.map_err(|error| watch.failed(BodyError::Ours(error))))
                })
            }
            Self::H2(answer, _place, watch) => {
                let frame = Pin::new(&mut **answer).poll_frame(context);
                frame.map(|frame| {
                    frame.map(|frame| {
                        frame.map_err(|error| {
                            watch.failed(if answer.is_shed() {
                                BodyError::Shed
                            } else {
                                BodyError::H2(error)
                            })
                        })
                    })
                })
            }
            Self::Grpc(answered) => Pin::new(&mut **answered).poll_frame(context),
            Self::Web(answering) => Pin::new(&mut **answering).poll_frame(context),
            Self::Timed(timed) => {
                // Looked at first, whatever the body has ready: an answer that keeps coming
                // must not keep its deadline from being seen.
                if timed.alarm.poll_until(context, timed.deadline).is_ready() {
                    // Let go of now, and the upstream's connection or stream with it.
                    timed.body = Self::Empty;
                    return Poll::Ready(Some(Err(BodyError::DeadlinePassed)));
                }
                Pin::new(&mut timed.body).poll_frame(context)
            }
            Self::Compressed(compressed) => Pin::new(&mut **compressed).poll_frame(context),
            Self::Logged(logged) => logged.poll_frame(context),
            Self::Empty => Poll::Ready(None),
            Self::Given(given) => {
                if given.is_empty() {
                    return Poll::Ready(None);
                }
                Poll::Ready(Some(Ok(Frame::data(std::mem::take(&mut **given)))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Ours(ours, ..) => ours.is_end_stream(),
            Self::H2(answer, ..) => answer.is_end_stream(),
            Self::Grpc(answered) => answered.is_end_stream(),
            Self::Web(answering) => answering.is_end_stream(),
            Self::Timed(timed) => timed.body.is_end_stream(),
            Self::Compressed(compressed) => compressed.is_end_stream(),
            Self::Logged(logged) => logged.body.is_end_stream(),
            Self::Empty => true,
            Self::Given(given) => given.is_empty(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Ours(ours, ..) => ours.size_hint(),
            Self::H2(answer, ..) => answer.size_hint(),
            Self::Grpc(answered) => answered.size_hint(),
            Self::Web(answering) => answering.size_hint(),
            Self::Timed(timed) => timed.body.size_hint(),
            Self::Compressed(compressed) => compressed.size_hint(),
            Self::Logged(logged) => logged.body.size_hint(),
            Self::Empty => SizeHint::with_exact(0),
            Self::Given(given) => SizeHint::with_exact(given.len() as u64),
        }
    }
}

/// A data plane: one for the whole process, whatever its workers. It holds what must be
/// one — the config every worker serves, and the counters they all add to — and takes a
/// new config while they run.
///
/// What a worker keeps to itself is in [`Worker`].
#[derive(Debug)]
pub struct Proxy {
    current: ArcSwap<Snapshot>,
    /// Outside the snapshot, so that a reload resets no counter.
    metrics: Metrics,
    /// How many workers it runs on: what shares out what the data plane as a whole may
    /// hold.
    workers: NonZeroUsize,
    /// The process's rate-limiting thread for the running config, and what it calls if it
    /// fails ([`Proxy::start_rate_limits`]). Locked when a config is taken in and when a
    /// worker makes its limiter, so that a worker never pairs a config with another's thread.
    rate_limits: std::sync::Mutex<RateLimits>,
    /// Outside it for a different reason: a key must not come round again when a config
    /// does, so what hands them out lives as long as the process.
    keys: Keys,
    /// What the rate limits' keys may hold, whatever a config asks.
    key_cap: KeyCap,
    /// Set once, to drain: every worker's sweep brings it to the worker (03 §10).
    draining: AtomicBool,
    /// The keys every worker issues and reads QUIC connection IDs and Retry tokens with.
    quic: h3_listener::Secrets,
    /// What the listeners' access logs are written to, and the thread that writes them
    /// ([21 §4](../../docs/21-access-logs.md)).
    logs: Logs,
    /// Who is watching its requests ([08 §4](../../docs/08-observability.md)).
    taps: tapped::Taps,
    /// The endpoints discovered of the Kubernetes Services upstreams name
    /// ([`Proxy::rediscover`]): every snapshot takes its discovered upstreams' from here.
    discovered: std::sync::Mutex<plane::Discovered>,
    /// The addresses of the names upstreams resolve ([`Proxy::reresolve`]): every snapshot
    /// takes its upstreams' that resolve a name from here.
    named: std::sync::Mutex<plane::Named>,
    /// Held while a snapshot is made and taken in, by a reload or by endpoints discovered
    /// or resolved, so that two never start from one snapshot and the later undo the other.
    making: std::sync::Mutex<()>,
    /// The namespaces the running config's discovered upstreams are in, which
    /// [`Proxy::follow_kubernetes`] follows.
    namespaces: tokio::sync::watch::Sender<std::collections::BTreeSet<String>>,
    /// The names the running config's upstreams resolve, which [`Proxy::names`] hands
    /// whoever resolves them.
    names: tokio::sync::watch::Sender<std::collections::BTreeSet<String>>,
    /// The addresses discovered or resolved that are not sent to, beside the ranges none
    /// is, and who is told of each as it comes to be refused ([`Proxy::deny`]).
    denied: std::sync::Mutex<plane::Egress>,
    /// What its process counts outside it, written at the end of every scrape
    /// ([`Proxy::show_beside`]).
    beside: std::sync::OnceLock<plane::Beside>,
}

/// What a data plane's rate-limiting keys may hold: the cap where its config leaves it to
/// the data plane, and the most any config may have it hold, the cap it started with, beside
/// which its memory was shared out ([`edgerush_config::memory`]). A config asking for more
/// runs at the most until a restart: a cap lower than it started with is taken at once
/// (06 §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyCap {
    /// The cap where the config leaves it to the data plane.
    pub default: u64,
    /// The most it may be.
    pub most: u64,
}

impl KeyCap {
    /// 256 MiB where the config leaves it out, and no most: for a data plane whose memory
    /// nothing shares out.
    pub const UNPLANNED: Self = Self {
        default: edgerush_config::memory::UNLIMITED_KEY_BYTES,
        most: u64::MAX,
    };

    /// The cap a config stating `stated` runs at: at least a byte.
    #[must_use]
    pub fn of(self, stated: Option<u64>) -> u64 {
        stated.unwrap_or(self.default).min(self.most).max(1)
    }

    /// What a config stating `stated` asks for beyond the most, if it does.
    #[must_use]
    pub fn held_back(self, stated: Option<u64>) -> Option<u64> {
        let wanted = stated.unwrap_or(self.default);
        (wanted > self.most).then_some(wanted)
    }
}

/// The data plane's rate limits: whether they were started, and the thread the running
/// config's limits are decided with.
#[derive(Debug, Default)]
struct RateLimits {
    /// What every thread calls if it fails: given when they are started, and none before.
    failed: Option<crate::ratelimit::Failed>,
    /// The thread, for a running config with a rate-limiting service, once started.
    hub: Option<Arc<crate::ratelimit::Hub>>,
    /// The keys, for a running config in local mode, once started.
    local: Option<Arc<crate::ratelimit::local::Process>>,
    /// The synchronous mode's side of the process, for a running config in it, once
    /// started.
    synchronous: Option<Arc<crate::ratelimit::synchronous::Process>>,
}

/// One worker's share of the data plane: the connections it holds to the upstreams, which
/// are its own and no other worker's, and a handle on what they all share.
///
/// It is made on the worker's own thread, in its `LocalSet`, and never leaves it: it is
/// counted with an [`Rc`] and holds what cannot be sent anywhere. This is the place the
/// pool of upstream connections will go.
#[derive(Debug)]
pub struct Worker {
    proxy: Arc<Proxy>,
    /// The connections this worker keeps to its upstreams. One for the life of the worker:
    /// a reload does not throw warm connections away. Those to an endpoint that is no
    /// longer used grow idle and are closed.
    pool: Rc<RefCell<Pool<UpstreamSocket>>>,
    /// What its exchanges read into, lent and taken back rather than made each time
    /// ([13 §7](../../docs/13-http1-upstream.md)).
    blocks: Rc<RefCell<Blocks>>,
    /// Every deadline the worker keeps ([03 §2](../../docs/03-data-plane.md)).
    timers: Rc<Timers>,
    /// The places for exchanges this worker has, and which upstreams hold them
    /// ([03 §9](../../docs/03-data-plane.md)). Its own, like everything else here: no worker
    /// waits on another to find out whether it may take a request.
    places: Rc<Places>,
    limits: H1Limits,
    deadlines: Deadlines,
    /// The time an answer is dated with, which the worker's sweep keeps current so that
    /// no answer reads a clock for it (14 §4).
    date: Cell<HttpDate>,
    /// This worker's drain, which its sweep starts once the data plane's has.
    drain: Rc<Drain>,
    /// Its HTTP/2 connections to upstreams, many requests at once on each (15 §4).
    h2: Rc<H2Client>,
    /// What it has in flight to each endpoint, and whose turn it is (03 §6).
    balancing: RefCell<Balancing>,
    /// Its rules' rate limits, made when a rule first limits, with the
    /// generation of the config it was last checked against.
    limiter: RefCell<Option<(u64, Rc<crate::ratelimit::Limiter>)>>,
    /// Its limiter in local mode, as `limiter` is in the asynchronous one.
    local_limiter: RefCell<Option<(u64, Rc<crate::ratelimit::local::LocalLimiter>)>>,
    /// Its limiter in the synchronous mode, with its streams to the service's pods.
    sync_limiter: RefCell<Option<(u64, Rc<crate::ratelimit::synchronous::SyncLimiter>)>>,
    /// Connections accepted since everything else last had a turn.
    accepted: Cell<usize>,
    /// Its limits again, for the bodies of answers to share rather than copy.
    body_limits: Rc<H1Limits>,
    /// Itself, for the tasks that send a mirror's copies to hold on to.
    me: Weak<Worker>,
    /// Its number among the data plane's workers, which the QUIC connection IDs it issues
    /// carry (16 §3).
    position: u16,
    /// Where its HTTP/1 connections run their requests' futures, lent for as long as a
    /// request runs, so that no connection holds room for one while it waits (14 §3).
    slots: WorkerSlots,
    /// What its HTTP/1 connections are held to, which each borrows rather than copies.
    h1: h1::Settings,
    /// Every worker's connections, counted, where the process counts them: a WebSocket it
    /// carries for an HTTP/2 or HTTP/3 client counts among them as long as it is open
    /// ([03 §9](../../docs/03-data-plane.md)). None for a worker that is not one of a
    /// process's, which counts nothing.
    connections: Option<Arc<Loads>>,
    /// Its HTTP/2 connections, server's and client's, each charged what h2 holds of what
    /// its peer sent; the one charged most is closed when the storage runs out (15 §3).
    received: Rc<Received>,
    /// What its HTTP/3 listeners share: the connections still in their handshake, past a
    /// threshold of which a client proves its address first, and the connection closed to
    /// make room until it has gone (16 §6).
    h3_listeners: Rc<h3_listener::Common>,
    /// By slot ([`Proxy::listeners`]): the client validation its connections here are
    /// accepted under, and the drain they hear.
    validations: RefCell<Vec<Validation>>,
    /// By slot ([`Proxy::listeners`]): what stops its accepting here: this worker's drain,
    /// or its listener taken away ([`Worker::stop`]).
    listening: RefCell<Vec<Rc<Drain>>>,
    /// By slot: what stops its HTTP/3 listener here, which then takes no new connection and
    /// drains those it has: the same, or its HTTP/3 turned off ([`Worker::stop_http3`]).
    quic_listening: RefCell<Vec<Rc<Drain>>>,
    /// Which snapshot `validations` and `routes` were last brought up to.
    validated: Cell<u64>,
    /// By key ([`Routed`]): the drain of the tunnels routed by a listener, route and
    /// upstream, which a reload that takes any of the three away starts (03 §10).
    routes: RefCell<HashMap<u64, Rc<Drain>>>,
    /// Started at the next snapshot `validated` is brought up to, and put in the place of by
    /// a new one: how a `udp` listener hears of a reload, whose sessions it walks then
    /// (24 §5).
    reloaded: RefCell<Rc<Drain>>,
    /// What its requests' access-log records are written into, until handed to the logger
    /// ([21 §4](../../docs/21-access-logs.md)).
    batches: Batches,
    /// What its sampled requests' spans are written into, until sent to the collector
    /// ([08 §3](../../docs/08-observability.md)).
    spans: spans::Spans,
    /// What it keeps of its requests for those watching them (08 §4).
    keeping: tapped::Keeping,
    /// What its sweep last said it holds.
    said: crate::metrics::Said,
    /// What its sweep last said its rate limiter's keys hold.
    limiter_said: crate::metrics::LimiterSaid,
    /// The connects tries let go of, carried on to their bound (03 §6).
    watcher: Rc<watched::Watcher>,
    /// Its open files, client connections and upstream sockets, held to its share (03 §9).
    files: Rc<crate::descriptors::Descriptors>,
    /// What its sockets hold unacknowledged, charged to its storage (03 §9).
    unacked: Rc<crate::unacked::Unacked>,
    /// What counts its upstream connections reset as they are let go of (03 §9).
    resets: crate::upstream::dial::Resets,
    /// What the kernel holds unread for its sockets while it does not read them, charged to
    /// its storage (03 §9).
    unread: Rc<crate::unread::Unread>,
    /// Its part of what the pod's sockets hold past what every worker charges for its
    /// sockets, charged to its storage where the pod's socket memory is counted (03 §9).
    sockets: RefCell<crate::storage::Charge>,
    /// What its `udp` listeners read datagrams into, made by the first it serves (24 §4).
    udp_buffer: std::cell::OnceCell<Rc<RefCell<Box<[u8]>>>>,
}

/// The client validation a listener's connections were accepted under on a worker, and the
/// listeners sharing its port they were told apart among, and the drain they hear: the
/// worker's drain starts it, and so does a reload that replaces either, which drains the
/// connections accepted under the one before (03 §3, §10). A certificate rotation keeps it.
#[derive(Debug)]
struct Validation {
    /// The listener's TLS when they were accepted, for its front, which a reload keeps
    /// exactly while the listener validates clients alike; none for a listener without TLS.
    tls: Option<Arc<Tls>>,
    drain: Rc<Drain>,
}

impl Validation {
    /// Whether a connection accepted with `tls` is accepted under this validation.
    fn holds_for(&self, tls: Option<&Arc<Tls>>) -> bool {
        match (&self.tls, tls) {
            (None, None) => true,
            (Some(kept), Some(tls)) => kept.same_front(tls) && kept.shares_alike(tls),
            _ => false,
        }
    }
}

/// Serves `socket`, a connection of `ours` that speaks HTTP/1, with our own server (14).
/// `asking` is set when the first request is handed over.
async fn serve_h1<S>(ours: Rc<Connection>, client: Rc<Client>, asking: Rc<Cell<bool>>, socket: S)
where
    S: AsyncRead + AsyncWrite + Unpin + crate::unread::Receives,
{
    let connection = Rc::clone(&ours);
    let worker = &connection.worker;
    let listener = ours.listener;
    // For the record of a head the server refuses, which no request's future makes.
    let logged_client = Rc::clone(&client);
    let cut_by = Rc::clone(&client);
    // The connection is kept by this for as long as it is served; each request's future
    // owns only a handle on the worker. It is that future itself, not one wrapped around
    // it, so that it is not moved into another on every request.
    let respond = move |head: RawHead, body, interim| {
        asking.set(true);
        Rc::clone(&ours.worker).handle_head(
            listener,
            Rc::clone(&client),
            head,
            body,
            Some(interim),
            Some(Rc::clone(&ours)),
        )
    };
    let slots = slots_for(&worker.slots, &respond);
    let ended = h1::serve(
        socket,
        &worker.h1,
        Rc::clone(&worker.blocks),
        Rc::clone(&worker.timers),
        || worker.date.get(),
        &connection.drain,
        respond,
        |went| connection.went(went),
        |why| cut_by.cut(why),
        &slots,
    )
    .await;
    if ended.resets() {
        connection.resets.set(true);
    }
    // Counted here, however the end was reached; a WebSocket's end is counted as its
    // tunnel's.
    if let Some(why) = ended.reset_for()
        && let Some(counters) = worker.proxy.metrics.listener(listener)
    {
        counters.closed(why);
    }
    // A head refused before the core had a request has a record of what is known of it
    // (21 §4); the server closes the connection after it.
    if let h1::Ended::Refused(error) = ended {
        refused(
            worker,
            listener,
            &logged_client,
            None,
            error.status(),
            error.name(),
        );
    }
}

/// A head refused before the core had a request, answered `status` for `why`, one of
/// [`RequestError::NAMES`](crate::downstream::h1::codec::RequestError::NAMES): counted among the listener's responses and the gateway's own
/// answers (08 §1), and recorded with what is known of it (21 §4).
fn refused(
    worker: &Worker,
    listener: usize,
    client: &Client,
    protocol: Option<edgerush_telemetry::access_log::Protocol>,
    status: StatusCode,
    why: &'static str,
) {
    if let Some(counters) = worker.proxy.metrics.listener(listener) {
        counters.refused(status, why);
    }
    logged::refused(worker, listener, client, protocol, status, why);
}

/// The worker's slots for the futures `respond` makes: named by the closure, as the futures'
/// own type cannot be.
fn slots_for<R, F>(slots: &WorkerSlots, _respond: &R) -> Rc<Slots<F>>
where
    R: FnMut(RawHead, RequestBody, Interim) -> F,
    F: Future + 'static,
{
    slots.of()
}

/// Serves `socket`, a connection of `ours` secured with `tls`, as whichever of HTTP/1 and
/// HTTP/2 the handshake agrees on (ALPN).
async fn serve_tls(
    ours: Rc<Connection>,
    client: Rc<Client>,
    asking: Rc<Cell<bool>>,
    deadlines: Deadlines,
    tls: &Tls,
    socket: Lent,
) {
    // A handshake that fails has nobody to tell but the client, whom BoringSSL has sent its
    // alert.
    let Ok(secured) = tokio_boring::accept(tls.acceptor(), socket).await else {
        return;
    };
    if let Some(shared) = tls.shared_by() {
        let name = secured.ssl().servername(NameType::HOST_NAME);
        client.asked(Asked::new(shared, name));
    }
    if let Some(showed) = tls.showed(secured.ssl()) {
        client.showed(Arc::new(showed));
    }
    if secured.ssl().selected_alpn_protocol() == Some(tls::H2) {
        serve_h2(ours, client, asking, deadlines, secured).await;
    } else {
        // An answer's pieces sealed as one record, not one each.
        serve_h1(ours, client, asking, Gathered::new(secured)).await;
    }
}

/// Serves `socket`, a connection of `ours` that speaks HTTP/2, over h2 (15 step 2).
/// `asking` is set when the first request is handed over.
async fn serve_h2<S>(
    ours: Rc<Connection>,
    client: Rc<Client>,
    asking: Rc<Cell<bool>>,
    deadlines: Deadlines,
    socket: S,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let worker = Rc::clone(&ours.worker);
    let listener = ours.listener;
    let drain = Rc::clone(&ours.drain);
    let storage = Rc::clone(worker.blocks.borrow().storage());
    let dating = Rc::clone(&worker);
    let date = Rc::new(move || dating.date.get());
    let cutting = Rc::clone(&client);
    let refusing = Rc::clone(&client);
    let resetting = Rc::clone(&ours);
    let respond = Rc::new(move |request: Request<RequestBody>, interim| {
        asking.set(true);
        Rc::clone(&ours.worker).handle(listener, Rc::clone(&client), request, Some(interim))
    });
    let settings = h2::connection::Settings {
        keep_alive: deadlines.next_request,
        closing: Bounds::default().next_head.min(deadlines.next_request),
        idle: deadlines.idle,
        drain_within: deadlines.drain,
        // As long as its first request's head has.
        ack_within: deadlines.first_request,
        ..h2::connection::Settings::default()
    };
    h2::connection::serve(
        socket,
        settings,
        storage,
        &worker.received,
        date,
        drain,
        respond,
        |why| {
            cutting.cut(why);
            if let Some(counters) = worker.proxy.metrics.listener(listener) {
                counters.closed(why);
            }
            // Shed for storage, still under way at the drain's bound, or owing its client
            // more than any healthy one leaves owed: reset as it closes, its answers
            // unfinished (03 §9).
            if matches!(why, Cut::Exhausted | Cut::Drained | Cut::TooManyOwed) {
                resetting.resets.set(true);
            }
        },
        // A stream the worker could not pay for a task for, answered by the driver: counted
        // and recorded as the core's own `503 exhausted` is (08 §1, 21 §3).
        |status, call| {
            if call && let Some(counters) = worker.proxy.metrics.listener(listener) {
                counters.called(Answer::Exhausted.grpc().0 as usize);
            }
            refused(
                &worker,
                listener,
                &refusing,
                Some(edgerush_telemetry::access_log::Protocol::Http2),
                status,
                Answer::Exhausted.label(),
            );
        },
    )
    .await;
}

/// One exchange's place among those a worker has in hand, given back when it is dropped.
///
/// Taken before a connection is looked for and held until the answer's body is let go of,
/// so that what is counted is work in hand rather than requests begun. Dropping is the
/// only way to give it back, which is what makes every way out of an exchange — answered,
/// failed, or a client that stopped reading — release it without being told to
/// ([13 §7](../../docs/13-http1-upstream.md)).
#[derive(Debug)]
struct Admitted {
    /// The place itself, which goes back to the worker, and to its upstream's count, when
    /// this is dropped.
    _place: Place,
    /// The exchange's count at its endpoint, which goes where the place goes: with the
    /// answer's body to its end (03 §6).
    counted: Option<InFlight>,
}

impl Admitted {
    /// The place, holding the exchange's count at the endpoint it was sent to as well.
    fn counting(mut self, counted: Option<InFlight>) -> Self {
        self.counted = counted;
        self
    }

    /// The count, for a tunnel to hold once the place is let go of.
    fn count(&mut self) -> Option<InFlight> {
        self.counted.take()
    }

    /// Gives back the exchange's slot in its endpoint's shared count, keeping the rest,
    /// for an exchange that will send nothing to the endpoint (25 §6).
    fn unprotect(&mut self) {
        if let Some(counted) = &mut self.counted {
            counted.unprotect();
        }
    }
}

/// By slot ([`Proxy::listeners`]): the listeners whose sockets the data plane holds. A
/// socket is served as the listener its slot names, whatever configs come later; a slot
/// is taken as a listener's sockets are opened ([`Proxy::reload_with`]), held while they
/// are closed and its connections drain, and freed once they have ([`Proxy::free`]). The
/// sockets of a slot are never moved.
#[derive(Debug, Clone)]
struct ListenerSlots {
    /// The name of the listener whose sockets it holds, if one's are.
    names: Arc<[Option<String>]>,
    /// The port its HTTP/3 is served on, where it has a UDP socket: whatever the config
    /// says now, it is where the socket is (03 §4).
    quic: Arc<[Option<u16>]>,
    /// Its listener was taken away: no longer served, its connections draining.
    draining: Arc<[bool]>,
    /// For a slot that drains, its listener as the last config that had it said: what the
    /// records of its connections' requests say of it.
    left: Arc<[Option<Left>]>,
}

/// A listener taken away, as the last config that had it said: that config, and where it
/// has the listener.
type Left = (Arc<Compiled>, usize);

/// A compiled config and what the data plane works out from it, once, when it arrives.
#[derive(Debug)]
struct Snapshot {
    /// Shared with the snapshots made of it for endpoints discovered.
    config: Arc<Compiled>,
    /// Which config this is, counting from the first: what tells a worker its balancing
    /// state is for an earlier one.
    generation: u64,
    /// By slot: whose sockets it holds.
    slots: ListenerSlots,
    /// By slot: where this config has the listener of that name, if it has one. No request
    /// looks a listener up by its name.
    listeners: Vec<Option<usize>>,
    /// By position of the upstream, then of the endpoint, those requests are balanced over
    /// before the pods that drain: where to connect, in the form a request target takes, made
    /// once so that no request formats an address.
    endpoints: Vec<Vec<Authority>>,
    /// By position of the upstream: how many of its endpoints, first, are the data plane's
    /// zone's, to be preferred (03 §6); as many as requests are balanced over when none is.
    zoned: Vec<usize>,
    /// By position of the upstream: the addresses discovered or resolved for it that are
    /// not sent to, and why (03 §6).
    refused: Vec<Vec<(std::net::SocketAddr, crate::egress::Refusal)>>,
    /// By position of the upstream: the slot of its counters.
    upstream_slots: Vec<usize>,
    /// By position of the upstream: its protection, if it has one, its endpoints' counts
    /// every worker shares (25 §3).
    protected: Vec<Option<Arc<balancing::Protected>>>,
    /// By position of the upstream: its session persistence, if it has any (03 §6).
    persisting: Vec<Option<Arc<Persisting>>>,
    /// By position of the upstream: its consistent hash, if it has one (03 §6).
    hashing: Vec<Option<Arc<Hashing>>>,
    /// Every pod's count and backend's queue still held, for the next snapshot to find
    /// again (25 §3, §7).
    pods: crate::upstream::protected::Backends,
    /// By position of the rate limit: the slot of its counters.
    limit_slots: Arc<[usize]>,
    /// By position of the upstream: what became of it at this reload, worked out once for
    /// every worker to follow (03 §6).
    carried: Vec<balancing::Carry>,
    /// By position of the upstream, then of the endpoint: what a kept connection to it is
    /// filed under. Worked out against the config this one replaces, because that is the
    /// only moment both are in hand ([13 §3](../../docs/13-http1-upstream.md)).
    destinations: Destinations,
    /// By position of the upstream: what its connections are secured with, if anything.
    /// Kept from the config before for as long as the TLS is the same.
    secure: Vec<Option<Arc<Secure>>>,
    /// By slot ([`Proxy::listeners`]): what a connection to it is accepted with, if
    /// it is to speak TLS. Kept from the config before for as long as the certificates
    /// are the same, and with it the keys of the session tickets it has issued.
    tls: Vec<Option<Arc<Tls>>>,
    /// By slot ([`Proxy::listeners`]): the `Alt-Svc` its answers carry, if it serves
    /// HTTP/3 (16 §5), made once so that no answer formats it.
    alt_svc: Vec<Option<HeaderModifier>>,
    /// What its tunnels are routed by, keyed so that a worker sees at a reload which went
    /// (03 §10). Worked out against the config this one replaces, as `destinations` are.
    routed: Routed,
    /// By slot ([`Proxy::listeners`]): where its access log is written, if it has one
    /// (21 §4).
    logs: Vec<Option<Sink>>,
    /// What the rate-limiting service's pods are reached with, if with TLS (06 §4): made as
    /// the config is taken in, so that one whose certificate cannot be used is refused.
    service_tls: Option<SslConnector>,
    /// Every issuer's keys, made BoringSSL's as the config is taken in, so that no request's
    /// check builds a key (03 §5). Kept for the same config.
    jwt_keys: Arc<crate::jwt::JwtKeys>,
    /// Whom the collector is told the spans come from, for a config that traces (08 §3).
    spans_from: Option<edgerush_otlp::Source>,
}

impl Snapshot {
    /// How many of the endpoints of the upstream at `upstream`, first, are the zone's, to be
    /// preferred (03 §6): as many as it has when none is.
    fn zoned(&self, upstream: usize) -> usize {
        self.zoned.get(upstream).copied().unwrap_or(0)
    }

    /// The session persistence of the upstream at `upstream`, if it has any.
    fn persisting(&self, upstream: usize) -> Option<&Arc<Persisting>> {
        self.persisting.get(upstream)?.as_ref()
    }

    /// The consistent hash of the upstream at `upstream`, if it has one.
    fn hashing(&self, upstream: usize) -> Option<&Arc<Hashing>> {
        self.hashing.get(upstream)?.as_ref()
    }
}

impl Snapshot {
    /// The compiled listener whose socket is at `position`, if the config still has it.
    fn listener(&self, position: usize) -> Option<&CompiledListener> {
        let at = self.listeners.get(position).copied().flatten()?;
        self.config.listeners().get(at)
    }

    /// The listener at `position` as its records are to say it: the config's, or for one
    /// taken away and draining, the last config's that had it.
    fn logged_listener(&self, position: usize) -> Option<&CompiledListener> {
        self.listener(position).or_else(|| {
            let (config, at) = self.slots.left.get(position)?.as_ref()?;
            config.listeners().get(*at)
        })
    }
}

/// What becomes of a request, decided on one snapshot.
enum Directing {
    /// It goes upstream.
    Upstream(Directed),
    /// It is answered with a redirect.
    Redirect(Redirect),
    /// A browser's preflight, answered for its rule's CORS (03 §5).
    Preflight {
        rule: Arc<CompiledRule>,
        preflight: crate::cors::Preflight,
    },
    /// A TRACE or OPTIONS that may be forwarded no further, answered here (03 §11): an
    /// OPTIONS if `options`.
    FinalRecipient { options: bool },
    /// Its basic credentials are refused: answered for `answer`, with its rule's realm as
    /// the challenge, which the reason alone does not say (RFC 7617).
    Challenged {
        answer: Answer,
        challenge: Option<http::HeaderValue>,
    },
    /// Its rule asks an external service whether it may go on, once the rest of its auth
    /// passed (03 §5). Boxed: rare, and every request's future would otherwise hold it.
    Check(Box<external::Asking>),
}

/// What the gateway's own answers to a request say of CORS, once the request has reached a
/// rule with CORS (03 §5): the rule, and what its CORS makes of the request's origin.
struct Shared {
    rule: Arc<CompiledRule>,
    /// [`crate::request::Forward::origin`].
    origin: Option<Box<http::HeaderValue>>,
}

/// What a redirected request keeps of the snapshot it was decided on.
struct Redirect {
    /// The rule, only if it changes the answer's headers or has CORS.
    rule: Option<Arc<CompiledRule>>,
    status: StatusCode,
    location: http::HeaderValue,
    /// What its rule's CORS has the answer say of its origin
    /// ([`crate::request::Forward::origin`]).
    origin: Option<Box<http::HeaderValue>>,
}

/// What a request keeps of the snapshot it was directed on.
struct Directed {
    rule: Option<Arc<CompiledRule>>,
    /// What its rule's CORS has its answer say of its origin
    /// ([`crate::request::Forward::origin`]): under a rule without CORS, none, and nothing
    /// more held than its room.
    origin: Option<Box<http::HeaderValue>>,
    /// The coding its answer may be compressed in ([`crate::request::Forward::coding`]).
    coding: Option<Coding>,
    /// Which of its rule's backends it was sent to ([`crate::request::Forward::backend`]).
    backend: u32,
    /// Which of its rule's rate limits it is under ([`crate::request::Forward::limited`]).
    limited: u64,
    /// The slots of the config's rate limits, by position, for a request under any.
    limit_slots: Option<Arc<[usize]>>,
    /// For a request under any rate limit, its client's address as forwarding worked it
    /// out ([`crate::request::Forward::client`]): what its limits' keys read.
    client: Option<IpAddr>,
    /// For a request under any rate limit, what its token established, under a rule that
    /// asks for one ([`crate::request::Forward::verified`]): what its limits' keys read too.
    /// Boxed, as it is made: a request without it holds nothing more than a pointer.
    verified: Option<Box<edgerush_jwt::Verified>>,
    /// For a request under any rate limit, who it passed as, by their place in its rule's
    /// set, under a rule that asks for an API key or basic credentials
    /// ([`crate::request::Forward::caller`]): what its limits' keys read too.
    caller: Option<edgerush_config::Caller>,
    /// The worker's state for its upstream: where it is counted, the places it holds, its
    /// retry budget and its balancer.
    upstream: Rc<balancing::Upstream>,
    /// The endpoint this request was directed to, taken from the same snapshot as the
    /// route so that no reload can come between the two.
    endpoint: Arc<ReuseIdentity>,
    /// Its count at that endpoint, until the place its exchange is given takes it; none,
    /// too, until a request that looked takes it.
    counted: Option<InFlight>,
    /// For a request to a protected upstream, what it has still to settle once its rate
    /// limits admit it (25 §5).
    pending: Option<Pending>,
    /// For a request to an upstream with session persistence, where its client is pinned
    /// (03 §6). Boxed: only such a request has it.
    pinning: Option<Box<Pinning>>,
    /// For a request to an upstream with a consistent hash, its key (03 §6). Boxed: only
    /// such a request has it.
    keyed: Option<Box<Keyed>>,
    /// Every endpoint of the upstream, for a request its rule may send again. Boxed: only
    /// such a request has it.
    others: Option<Box<Others>>,
    /// Where the copies of it go, for a request its rule mirrors.
    mirrors: Vec<Mirrored>,
    /// For a WebSocket handshake carried to an HTTP/1.1 backend (19 §2). Boxed: rare, and
    /// every request's future holds this across its waits.
    websocket: Option<Box<Handshake>>,
    /// Whether its client spoke HTTP/1.1, which alone has `Upgrade`: a 426 that offers
    /// WebSocket says so to it, and to no other (19 §2).
    upgradable: bool,
    /// Whether the snapshot has no upstream but this one, which may then take every place
    /// a worker has ([03 §9](../../docs/03-data-plane.md)). Beside the other flag, where
    /// it costs a request's future nothing.
    alone: bool,
    /// Whether the gateway tells its upstream of its trace, one try at a time where it is
    /// sampled (08 §3).
    tells_trace: bool,
    /// Its record, for each try to note itself in; none for a request whose listener does
    /// not log and that is not sampled, nor for a mirror's copy (21 §4).
    logging: Option<Rc<Logging>>,
}

impl Directed {
    /// A request of the gateway's own to `endpoint` of `upstream`, a place on which it has:
    /// under no rule, no limit and no record, never sent again. `alone` as for any request.
    fn to(upstream: Rc<balancing::Upstream>, endpoint: Arc<ReuseIdentity>, alone: bool) -> Self {
        Self {
            rule: None,
            origin: None,
            coding: None,
            backend: 0,
            limited: 0,
            limit_slots: None,
            client: None,
            verified: None,
            caller: None,
            upstream,
            alone,
            tells_trace: false,
            endpoint,
            counted: None,
            pending: None,
            pinning: None,
            keyed: None,
            others: None,
            mirrors: Vec::new(),
            websocket: None,
            upgradable: false,
            logging: None,
        }
    }

    /// Its backend's queue, for a request that is to wait in one.
    fn take_line(&mut self) -> Option<Box<Queued>> {
        match self.pending.take() {
            Some(Pending::Line(queued)) => Some(queued),
            other => {
                self.pending = other;
                None
            }
        }
    }

    /// The endpoint a look chose, for a request that looked.
    fn take_look(&mut self) -> Option<Looking> {
        match self.pending.take() {
            Some(Pending::Look(looking)) => Some(looking),
            other => {
                self.pending = other;
                None
            }
        }
    }

    /// What its upstream's answer is edited by (22 §5): its rule's changes and its backend's
    /// own, and what its client asked; `connected` if a WebSocket handshake went to the
    /// backend as an extended CONNECT.
    fn way(&self, connected: bool) -> Way<'_> {
        let rule = self.rule.as_deref();
        Way {
            changes: rule.and_then(|rule| rule.response_headers.as_ref()),
            own: rule.and_then(|rule| {
                let own = rule.of_backend(usize::try_from(self.backend).ok()?)?;
                own.response_headers.as_ref()
            }),
            upgradable: self.upgradable,
            websocket: self.websocket.as_deref().map(|handshake| WebSocket {
                client: handshake.client.as_ref(),
                connected,
            }),
            cors: Sharing::of(
                rule.and_then(|rule| rule.cors.as_deref()),
                self.origin.as_deref(),
            ),
        }
    }
}

/// A WebSocket handshake as the gateway carries it (19 §2 to §4).
struct Handshake {
    /// The key an HTTP/1.1 client sent, whose Accept its 101 carries; none for an extended
    /// CONNECT, which has none and is answered 200.
    client: Option<Key>,
    /// How it goes to the backend.
    toward: Toward,
    /// How long the tunnel may carry nothing: the rule's, or an hour.
    idle: Duration,
    /// The listener it came in on, whose tunnels it is counted among.
    listener: usize,
    /// The channel of the server that read it, where a switched backend is left for it to
    /// carry. Held here and not taken as a try's informational channel is, which only the
    /// first try has: any try may be the one that switches.
    server: Option<Interim>,
    /// For an extended CONNECT, its count among the worker's connections, taken before
    /// anything goes upstream and handed to the tunnel by the try that switches; let go of
    /// with the handshake if none does (03 §9).
    held: Cell<Option<Held>>,
    /// The key of the listener, route and upstream it was routed by, whose drain its tunnel
    /// hears (03 §10).
    route: Option<u64>,
}

impl Handshake {
    /// Whether it came as an extended CONNECT, on a stream of an HTTP/2 or HTTP/3 client's
    /// connection, which may carry many: the ones with no key of the client's.
    fn on_a_stream(&self) -> bool {
        self.client.is_none()
    }
}

/// How a WebSocket handshake goes to its backend.
enum Toward {
    /// To one spoken to in HTTP/1.1: a GET that asks to upgrade, with a key of the gateway's
    /// own, whose Accept its 101 must carry — one the client never saw, so that a 101 the
    /// backend hands back for it cannot pass.
    Upgrade(Key),
    /// To one spoken to in HTTP/2: an extended CONNECT, if its connection announces them.
    Connect,
}

/// A WebSocket's idle bound where its rule states none (19 §5).
const TUNNEL_IDLE: Duration = Duration::from_secs(3600);

/// Where else a request its rule may send again can go: every endpoint of its upstream, of
/// the snapshot it was directed on, and the worker's balancing of them (03 §6).
struct Others {
    /// By position of the endpoint: where to connect, in the form a target takes.
    authorities: Vec<Authority>,
    /// By position of the endpoint.
    destinations: Vec<Arc<ReuseIdentity>>,
    /// How many of them, first, are the zone's (03 §6).
    zoned: usize,
    /// Where the first try went.
    first: usize,
}

/// The endpoint a look chose before a request's rate limits were charged, of the upstream
/// at `upstream` of the snapshot numbered `generation`: taken once they admit it, or, if it
/// has filled by then, another picked on that snapshot while it is still the current one
/// (25 §5).
#[derive(Debug, Clone, Copy)]
struct Looking {
    generation: u64,
    upstream: usize,
    at: usize,
}

/// The queue a request waits in for an endpoint of the upstream at `upstream` of the
/// snapshot numbered `generation`, under what its upstream's protection said then (25 §5,
/// §7). Called, it picks on whichever snapshot is current by then: the same upstream's,
/// found again by its name after a reload.
struct Queued {
    line: Arc<edgerush_protection::Queue>,
    terms: balancing::Terms,
    generation: u64,
    upstream: usize,
}

/// What a request to a protected upstream settles once its rate limits admit it (25 §5).
/// One field for the two, as no request has both: a request's future holds its
/// [`Directed`] across every wait, so what it holds is what every request's future holds
/// (14 §3).
enum Pending {
    /// For a request its rate limits may yet refuse, the endpoint a look chose, taken once
    /// they admit it.
    Look(Looking),
    /// For a request that found every endpoint full, or others waiting for one, its
    /// backend's queue, which it waits in. Boxed: only such a request has it.
    Line(Box<Queued>),
}

/// Where one copy of a request goes: drawn with the request, from the same snapshot.
struct Mirrored {
    /// Its upstream's name, for the span of a sampled request's copy.
    named: Option<Box<str>>,
    /// The worker's state for the mirror's upstream.
    upstream: Rc<balancing::Upstream>,
    endpoint: Arc<ReuseIdentity>,
    /// Its count at that endpoint, until the place its exchange is given takes it: a copy
    /// is load on the mirror's backend like any exchange (03 §6). None, too, until a copy
    /// that looked takes it.
    counted: Option<InFlight>,
    /// As for its request's: the endpoint a look chose, until it is taken.
    looked: Option<Looking>,
    /// The copy's key, for an upstream with a consistent hash.
    keyed: Option<Box<Keyed>>,
    target: Uri,
    /// The fields as they stood at the mirror's place, before a change after it; none for
    /// a copy of the request as it goes upstream.
    fields: Option<HeaderMap>,
}

impl Directed {
    /// The endpoint for another try, which keeps away from those in `tried`, as the
    /// upstream's balancer picks it: the target at it, its destination, and what the pick
    /// took. Full when every endpoint it may go to is: a try that finds them so is not
    /// sent, and the client is given the answer it has (25 §5).
    fn draw(
        &self,
        target: &Uri,
        tried: &Tried,
    ) -> Result<(Uri, Arc<ReuseIdentity>, Picked), Unpicked> {
        let others = self.others.as_deref().ok_or(Unpicked::Nowhere)?;
        let picked = self.upstream.pick_for(
            self.keyed.as_deref(),
            &others.destinations,
            others.zoned,
            tried,
        )?;
        let authority = others.authorities.get(picked.at);
        let destination = others.destinations.get(picked.at);
        let (Some(target), Some(destination)) = (
            authority.and_then(|authority| at_endpoint(target, authority)),
            destination,
        ) else {
            return Err(Unpicked::Nowhere);
        };
        Ok((target, Arc::clone(destination), picked))
    }
}

/// What a request is held to in time ([03 §6](../../docs/03-data-plane.md)), worked out
/// once its rule is known.
#[derive(Debug, Clone, Copy)]
struct Timing {
    /// When it is out of time: the earlier of its rule's `request` timeout, counted from
    /// when it is routed, a moment after its head came, and a gRPC call's own deadline.
    deadline: Option<Instant>,
    /// The deadline an upstream is told of as `grpc-timeout`. Only a call that said one
    /// has one told on, as the time left of the earlier of the two: a rule's timeout is
    /// not the client's to have sent.
    told: Option<Instant>,
    /// Whether the rule's own timeouts bound the wait for an answer's head, in place of
    /// the fixed clocks for it.
    head_by_rule: bool,
    /// How long each try may take to its answer's head: the rule's `backend_request`.
    per_try: Option<Duration>,
    /// Whether `deadline` is a try's rather than the request's: set for a try whose own
    /// clock runs out first.
    try_first: bool,
}

impl Timing {
    /// Held to the fixed clocks alone, as a mirror's copy is: nothing waits on it, and
    /// nobody's deadline is its.
    const FIXED: Self = Self {
        deadline: None,
        told: None,
        head_by_rule: false,
        per_try: None,
        try_first: false,
    };

    /// A request's, from its gRPC call if it is one and its rule if it has one. No clock
    /// is read for a rule that states no timeout.
    fn of(call: Option<Call>, rule: Option<&CompiledRule>) -> Self {
        let called = call.and_then(|call| call.deadline());
        let timeouts = rule.and_then(CompiledRule::timeouts);
        let request = timeouts.and_then(|timeouts| timeouts.request);
        let backend_request = timeouts.and_then(|timeouts| timeouts.backend_request);
        let ruled = match request {
            Some(Timeout::After(after)) => Some(Instant::now() + after),
            Some(Timeout::Off) | None => None,
        };
        let deadline = match (called, ruled) {
            (Some(called), Some(ruled)) => Some(called.min(ruled)),
            (called, ruled) => called.or(ruled),
        };
        Self {
            deadline,
            told: called.and(deadline),
            head_by_rule: request.is_some() || backend_request.is_some(),
            per_try: match backend_request {
                Some(Timeout::After(after)) => Some(after),
                Some(Timeout::Off) | None => None,
            },
            try_first: false,
        }
    }

    /// A try's, starting now: held to the earlier of the request's deadline and its own
    /// clock, which runs from its start — connecting and waiting for a place included — to
    /// its answer's head. An upstream is told the earlier too: it is all it will be waited
    /// for.
    fn for_try(self) -> Self {
        let Some(per_try) = self.per_try else {
            return self;
        };
        let ends = Instant::now() + per_try;
        if self.deadline.is_some_and(|deadline| deadline <= ends) {
            return self;
        }
        Self {
            deadline: Some(ends),
            told: self.told.map(|told| told.min(ends)),
            try_first: true,
            ..self
        }
    }

    /// What a try is answered with when its deadline passes before its answer's head: the
    /// upstream out of time if the try's own clock ran out, the request's deadline passed
    /// if that did.
    fn lapsed(self) -> Answer {
        if self.try_first {
            Answer::UpstreamTimedOut
        } else {
            Answer::DeadlineExceeded
        }
    }
}

/// Whether an outcome is one the rule's retry sends a request again for: an answer whose
/// status it names, a gRPC call whose trailers-only head carries a status it names, an
/// upstream that could not be reached or answered nothing, as a `502`, or a try that ran
/// out of time before its head, if the rule says `on_timeout` (and not as a `502`: a rule
/// that sends a request again for an upstream it cannot reach may not want to for one that
/// is slow).
fn wants_again(retry: &CompiledRetry, outcome: &Result<Answered<Body>, Answer>) -> bool {
    match outcome {
        Ok(Answered::Raw(answer, _)) => retry.on_status(answer.status().as_u16()),
        Ok(Answered::Map(response)) => {
            retry.on_status(response.status().as_u16())
                || crate::grpc::answer::trailers_only(response.headers(), response.body())
                    .is_some_and(|code| retry.on_grpc(code))
        }
        // Nothing of the request reached the endpoint: any retry at all sends it on
        // (GEP-1731).
        Err(Answer::Unreachable) => true,
        Err(Answer::UpstreamFailed) => retry.on_status(502),
        Err(Answer::UpstreamTimedOut) => retry.on_timeout,
        Err(_) => false,
    }
}

/// A connection's two ends as anyone is told of them: whoever connected and where, or what a
/// sender's PROXY header says of the client it came for, both from the one place, never one
/// end of each ([20 §3](../../docs/20-proxy-protocol.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ends {
    /// The client.
    client: SocketAddr,
    /// Where the client connected.
    local: SocketAddr,
}

/// A connection that came in on a listener's socket: what its requests share, and what
/// counts it as open until the last of them is done, wherever that happens.
struct Connection {
    worker: Rc<Worker>,
    listener: usize,
    /// What it drains with, and a WebSocket it carries too: the worker's drain, and a reload
    /// that replaces the client validation it was accepted under (03 §3).
    drain: Rc<Drain>,
    /// Over HTTP/1, what the answer in hand is to be counted as.
    owed: Owed,
    /// It was given up on part way through an answer, or a WebSocket it carried ended by
    /// failure, storage or the drain: reset as it closes rather than closed in order or
    /// lingered on (03 §9, 13 §7).
    resets: Cell<bool>,
    /// Its file, counted against the worker's share (03 §9).
    _file: crate::descriptors::Descriptor,
}

/// What an HTTP/1 answer is counted as, kept from when the core hands it over until our
/// server says whose head went: its body can still fail before any of its head has gone,
/// and the client get a 502 in its place (14 §4), which is what the scrape and the record
/// are to say. A counter cannot be taken back.
#[derive(Default)]
struct Owed {
    answer: Cell<Option<OwedAnswer>>,
    record: Cell<Weak<Logging>>,
}

#[derive(Clone, Copy)]
struct OwedAnswer {
    status: StatusCode,
    /// From its request's head coming in to the core handing it over.
    took: u64,
    came_in: Instant,
}

impl Connection {
    fn open(worker: Rc<Worker>, listener: usize, drain: Rc<Drain>) -> Self {
        if let Some(counters) = worker.proxy.metrics.listener(listener) {
            counters.accepted.inc();
            counters.active.inc();
        }
        let _file = worker.files.count();
        Self {
            worker,
            listener,
            drain,
            owed: Owed::default(),
            resets: Cell::new(false),
            _file,
        }
    }

    /// Keeps what the answer the core has handed over is to be counted as, and its record,
    /// until the server says whose head went.
    fn owe(&self, status: StatusCode, took: u64, came_in: Instant, record: Option<&Rc<Logging>>) {
        self.owed.answer.set(Some(OwedAnswer {
            status,
            took,
            came_in,
        }));
        self.owed
            .record
            .set(record.map_or_else(Weak::new, Rc::downgrade));
    }

    /// Counts the answer the server says went: the core's, or the server's 502 or 503 in its
    /// place for the body's `error`, the gateway's own answer, timed to now, when its head
    /// goes.
    fn went(&self, went: h1::Went<'_, BodyError>) {
        let Some(owed) = self.owed.answer.take() else {
            return;
        };
        let record = self.owed.record.take();
        let counters = self.worker.proxy.metrics.listener(self.listener);
        match went {
            h1::Went::Core => {
                if let Some(counters) = counters {
                    counters.responded(owed.status, owed.took);
                }
            }
            h1::Went::Replaced(error, status) => {
                if let Some(counters) = counters {
                    let took = u64::try_from(owed.came_in.elapsed().as_nanos()).unwrap_or(u64::MAX);
                    counters.responded(status, took);
                    counters.answered(error.answer());
                }
                if let Some(record) = record.upgrade() {
                    record.replaced(status);
                }
            }
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        if let Some(counters) = self.worker.proxy.metrics.listener(self.listener) {
            counters.active.dec();
        }
    }
}

/// Why a data plane cannot run a config.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProxyError {
    /// An endpoint address that cannot be written into a request target.
    #[error("endpoint {0} cannot be part of a request target")]
    Endpoint(SocketAddr),
    /// An upstream's TLS that cannot be set up: an authority that is not a certificate.
    #[error("upstream `{upstream}`: {error}")]
    UpstreamTls {
        /// The upstream's name.
        upstream: String,
        /// What is wrong.
        error: TlsError,
    },
    /// A listener's certificates that cannot be served.
    #[error("listener `{listener}`: {error}")]
    Tls {
        /// The listener's name.
        listener: String,
        /// What is wrong with them.
        error: TlsError,
    },
    /// BoringSSL could not give the keys the data plane makes at start.
    #[error("no random keys to be had: {0}")]
    Random(String),
    /// A rate-limiting service on a machine without native 128-bit atomics.
    #[error(
        "`rate_limiting`: this machine has no native 128-bit compare-and-swap, which rate \
         limits need"
    )]
    RateLimitsUnsupported,
    /// The rate-limiting service's TLS that cannot be set up: a certificate or an authority
    /// that cannot be used.
    #[error("`rate_limiting.service.tls`: {0}")]
    RateLimitServiceTls(String),
    /// A rate-limiting thread that could not be started: its pods' addresses, a thread or
    /// its runtime could not be had.
    #[error("`rate_limiting`: its thread cannot be started: {0}")]
    RateLimitThread(String),
    /// A listener's access log that cannot be opened to be written to.
    #[error("listener `{listener}`: its access log cannot be opened: {error}")]
    AccessLog {
        /// The listener's name.
        listener: String,
        /// Why not.
        error: String,
    },
    /// A listener said to have had its sockets opened that already has them.
    #[error("listener `{0}` has its sockets already")]
    ListenerOpen(String),
    /// A listener whose sockets were opened with every slot taken ([`MOST_LISTENERS`]).
    ///
    /// [`MOST_LISTENERS`]: edgerush_config::MOST_LISTENERS
    #[error("listener `{0}`: every listener's slot is taken")]
    NoSlot(String),
    /// A listener said to be taken away that has no sockets being served.
    #[error("listener `{0}` has no sockets to close")]
    ListenerNotOpen(String),
    /// A slot said to be freed that is not draining.
    #[error("listener slot {0} is not draining")]
    NotDraining(usize),
}

impl From<CannotOpen> for ProxyError {
    fn from(cannot: CannotOpen) -> Self {
        Self::AccessLog {
            listener: cannot.listener,
            error: cannot.error.to_string(),
        }
    }
}

fn authority(endpoint: &SocketAddr) -> Result<Authority, ProxyError> {
    Authority::try_from(endpoint.to_string()).map_err(|_| ProxyError::Endpoint(*endpoint))
}

/// The worker's balancing state for the upstream at `upstream` of `snapshot`, made for it
/// first if it was made for an earlier config.
fn balance_of(
    balancing: &RefCell<Balancing>,
    snapshot: &Snapshot,
    upstream: usize,
) -> Option<Rc<balancing::Upstream>> {
    let mut balancing = balancing.borrow_mut();
    balancing.refresh(
        snapshot.generation,
        &snapshot.config,
        &snapshot.destinations,
        &snapshot.upstream_slots,
        &snapshot.protected,
        &snapshot.carried,
    );
    balancing.upstream(upstream).cloned()
}

/// The same path and query, at the endpoint: the form in which the client is told where to
/// connect. What it sends is the origin form, and the `Host` field is left as it is.
fn at_endpoint(target: &Uri, endpoint: &Authority) -> Option<Uri> {
    let mut parts = target.clone().into_parts();
    parts.scheme = Some(Scheme::HTTP);
    parts.authority = Some(endpoint.clone());
    Uri::from_parts(parts).ok()
}

/// What a worker's HTTP/2 client is held to, from the worker's bounds (15 §3, §4).
fn h2_settings(limits: &H1Limits) -> H2Settings {
    const STREAM_WINDOW: u32 = 1 << 20;
    // RFC 9113 §6.9.1 allows no window above this, and h2 panics past it.
    const MOST_WINDOW: u32 = (1 << 31) - 1;
    H2Settings {
        pool: H2Limits {
            streams: limits.h2_streams,
            connections: limits.h2_connections,
            connections_total: limits.h2_connections_total,
            waiting: limits.h2_waiting,
            // One connection opened at a time for a destination; demand queued meanwhile
            // is served by it, or has the next opened (15 §4).
            dialing: 1,
            // Well short of the 2^30 streams a connection's identifiers allow.
            requests: 1 << 29,
            age: limits.max_age,
            idle: limits.idle_timeout,
        },
        connect: limits.connect,
        stream_window: STREAM_WINDOW,
        // Room for every stream the connection may carry to hold its whole window, so
        // that clients slow to read their answers stall only their own streams, never
        // the others sharing the connection (15 §3, §8).
        connection_window: limits
            .h2_streams
            .saturating_mul(STREAM_WINDOW)
            .min(MOST_WINDOW),
        header_list: 64 * 1024,
        send_buffer: 400 * 1024,
        closing: Duration::from_secs(10),
    }
}

/// Seconds since the Unix epoch, for dating answers.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Whether a failure to accept is the failure of the one connection that was next in line,
/// so that the one after it can be accepted at once.
pub(crate) fn is_about_one_connection(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    )
}

#[cfg(test)]
mod tests;
