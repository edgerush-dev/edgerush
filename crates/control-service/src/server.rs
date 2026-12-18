//! The control plane's side: the server data planes dial.

use crate::account::held::{self as account, Holds};
use crate::caps::{Cap, Place};
use crate::client::DIAL;
use crate::handshakes::{self, Handshakes, Refusal, Refused, Told, Why};
use crate::preface::Prefaced;
use crate::reading;
use crate::stalls::{Stalls, Watched};
use crate::stopping::{self, Counted, Left, Open};
use crate::streams::{self, One, Second};
use crate::unread;
use crate::{Prost, Received, SERVICE, SUBSCRIBE};
use boring::ssl::{SslAcceptor, SslRef};
use edgerush_certificates::spiffe_id;
use edgerush_control_stream::{
    Held, MAX_FROM_DATA_PLANE, MAX_MESSAGE, Offer, OpenError, Report, Session, wire,
};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, watch};
use tokio_boring::SslStream;
use tonic::server::NamedService;
use tonic::transport::server::Connected;
use tonic::{Request, Response, Status, Streaming};

/// How often a quiet connection is pinged, and how long an answer may take before the data
/// plane is taken as gone.
const KEEPALIVE: Duration = Duration::from_secs(30);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// How many messages wait to be sent down one stream: an offer's resources are sent one
/// after another, each waiting for room.
pub(crate) const WAITING: usize = 16;

/// How many things heard of data planes wait for the stream's caller to take them (#858): a
/// stream that finds as many waiting reads no further until one is taken, so that a data
/// plane reporting without pause is held to its caller's pace, and nothing it says is lost.
/// Each is as long as a data plane's message may be, at the most.
pub const HEARD: usize = 64;

/// The most bytes one of the control plane's gRPC listeners' streams hold of messages not
/// yet whole (#858): 16 MiB, four of the longest a data plane's may be. What an honest
/// caller says is kilobytes, whole within a read or two, so that at the most the stream that
/// has held its own the longest is one held back ([`crate::account`]).
pub const STREAM_BYTES: u64 = 16 << 20;

/// What the control plane hears of a data plane, for its caller to log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heard {
    /// Connections refused in the handshake: no certificate the authorities vouch for, or
    /// not TLS 1.3, or not in time, HTTP/2's preface included; told as
    /// [`handshakes::accept`] tells them, the address given with it the last's.
    Refused(Refused),
    /// Streams refused as their connection held its one already, told as
    /// [`streams::Refused`] tells them.
    Second(Second),
    /// A stream opened.
    Opened {
        /// What the data plane holds.
        held: Held,
        /// Its config version.
        version: u32,
        /// The config version it is written, older than its own if this control plane is.
        written: u32,
    },
    /// What the data plane runs, and what it refused.
    Reported(Report),
    /// The stream ended, and why, if not by the data plane closing it.
    Closed(Option<String>),
}

/// Which data planes the stream serves, and what each is offered: each known by the SPIFFE
/// ID its certificate carries, which alone chooses its config, nothing it says doing so
/// ([05 §3](../../../docs/05-operator.md)).
#[derive(Debug, Clone)]
pub enum Served {
    /// Every data plane the stream's authorities vouch for, each offered this, if anything
    /// yet: a settings file's data plane, which states no ID.
    Anyone(Option<Arc<Offer>>),
    /// The data planes whose certificates carry these IDs alone, each offered its own, if
    /// anything yet; none, and every data plane is refused, as no DataPlane is served yet.
    Ids(BTreeMap<String, Option<Arc<Offer>>>),
    /// Not known yet, as the control plane has yet to read its DataPlanes: every data plane
    /// is refused as it is not ready, none judged, and dials again.
    Unknown,
}

impl Default for Served {
    /// Nobody: no DataPlane is served yet.
    fn default() -> Self {
        Self::Ids(BTreeMap::new())
    }
}

/// Why a data plane is not served, as it is told.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unserved {
    /// Its certificate carries no SPIFFE ID, or more than one, which no DataPlane's does.
    #[error("the data plane's certificate carries no SPIFFE ID, or more than one")]
    NoId,
    /// Its certificate's ID is no DataPlane's that is served.
    #[error("{0} is no DataPlane this control plane serves")]
    NotServed(String),
    /// Whom the stream serves is not known yet ([`Served::Unknown`]).
    #[error("this control plane is not ready: it has yet to read its DataPlanes")]
    NotReady,
}

impl Unserved {
    /// The status a data plane is refused with: unavailable while the control plane is not
    /// ready, as it may be served once it is; denied where it is not served.
    fn status(&self) -> Status {
        match self {
            Self::NotReady => Status::unavailable(self.to_string()),
            Self::NoId | Self::NotServed(_) => Status::permission_denied(self.to_string()),
        }
    }
}

impl Served {
    /// The data planes of `ids`, each offered nothing yet: any where one of them is none,
    /// as a settings file's data plane may state none, and nobody where there are none.
    #[must_use]
    pub fn of<'a>(ids: impl IntoIterator<Item = Option<&'a str>>) -> Self {
        let mut served = BTreeMap::new();
        for id in ids {
            let Some(id) = id else {
                return Self::Anyone(None);
            };
            served.insert(id.to_owned(), None);
        }
        Self::Ids(served)
    }

    /// Made to serve the data planes `next` serves: what it offers each it serves already
    /// kept, each it no longer serves let go of, and each new one offered nothing yet, so
    /// that nothing offered to one data plane is offered to another. Whether whom it
    /// serves changed.
    pub fn serve(&mut self, next: Self) -> bool {
        match (&mut *self, next) {
            (Self::Anyone(_), Self::Anyone(_)) | (Self::Unknown, Self::Unknown) => false,
            (Self::Ids(served), Self::Ids(next)) => {
                let before = served.len();
                served.retain(|id, _| next.contains_key(id));
                let mut changed = served.len() != before;
                for id in next.into_keys() {
                    if let std::collections::btree_map::Entry::Vacant(new) = served.entry(id) {
                        new.insert(None);
                        changed = true;
                    }
                }
                changed
            }
            (served, next) => {
                *served = next;
                true
            }
        }
    }

    /// `offer` offered to the data plane whose certificate carries `id`, or to any where
    /// none, in place of what was: that data plane is served from now on, as each is
    /// translated for only while it is.
    pub fn offered(&mut self, id: Option<&str>, offer: Arc<Offer>) {
        match (&mut *self, id) {
            (Self::Anyone(offered), None) => *offered = Some(offer),
            (Self::Ids(served), Some(id)) => {
                served.insert(id.to_owned(), Some(offer));
            }
            (served, None) => *served = Self::Anyone(Some(offer)),
            (served, Some(id)) => {
                *served = Self::Ids(BTreeMap::from([(id.to_owned(), Some(offer))]))
            }
        }
    }

    /// What the data plane whose certificate carries `id` is offered, if anything yet; or
    /// why it is not served.
    ///
    /// # Errors
    ///
    /// [`Unserved`] for a data plane not served, or not known to be yet.
    pub fn offer_to(&self, id: Option<&str>) -> Result<Option<&Arc<Offer>>, Unserved> {
        match (self, id) {
            (Self::Unknown, _) => Err(Unserved::NotReady),
            (Self::Anyone(offer), _) => Ok(offer.as_ref()),
            (Self::Ids(_), None) => Err(Unserved::NoId),
            (Self::Ids(served), Some(id)) => served
                .get(id)
                .map(Option::as_ref)
                .ok_or_else(|| Unserved::NotServed(id.to_owned())),
        }
    }
}

/// What one of the control plane's gRPC listeners counts, for its metrics: its handshakes
/// (#832), the streams it refused as their connection held its one already, the
/// connections it holds, against the most it may, and the bytes its streams hold of
/// messages not yet whole, against the most they may (#858).
#[derive(Debug, Clone)]
pub struct ListenerCounts {
    /// Its handshakes.
    pub handshakes: Arc<Handshakes>,
    /// The streams it refused.
    pub streams: Arc<streams::Refused>,
    /// The connections it holds, and the most it may: one past it is refused, `full`.
    pub connections: Arc<Cap>,
    /// The bytes its streams hold of messages not yet whole, and the most they may: past
    /// it the stream that has held its own the longest is ended.
    pub bytes: Arc<Holds>,
}

impl ListenerCounts {
    /// A listener's, nothing counted yet, each stream it ends for the room of the bytes it
    /// held told to `ended`.
    #[must_use]
    pub fn telling(ended: impl Fn(account::Ended) + Send + Sync + 'static) -> Self {
        Self {
            handshakes: Handshakes::new(),
            streams: streams::Refused::new(),
            connections: Arc::default(),
            bytes: Holds::new(STREAM_BYTES, ended),
        }
    }
}

impl Default for ListenerCounts {
    /// A listener's, nothing counted yet, and nothing told.
    fn default() -> Self {
        Self::telling(|_| {})
    }
}

/// Where what is heard of a listener's callers waits for whoever takes it, with where each
/// came from.
pub(crate) type Hearing<T> = mpsc::Sender<(SocketAddr, T)>;

/// Hands on `said` of the caller at `peer` from where nothing can wait: on a task of its
/// own, which waits for room among those heard. Only what is told at most once at first and
/// then once a minute is handed on so, a handshake refused or a second stream, so that the
/// tasks waiting are a few at the most.
pub(crate) fn hand_on<T: Send + 'static>(
    runtime: &Handle,
    heard: &Hearing<T>,
    peer: SocketAddr,
    said: T,
) {
    let heard = heard.clone();
    runtime.spawn(async move {
        let _nobody = heard.send((peer, said)).await;
    });
}

/// Why the server stopped other than as asked.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// gRPC's server failed.
    #[error("serving the config stream: {0}")]
    Transport(#[from] tonic::transport::Error),
}

/// Serves the config stream on `listener` until `stop`: each data plane that dials it is
/// sent the latest of `gateway`, the addresses of the gateway's own pods, and each later
/// one, then what the latest of `served` offers it, and each later one, and what it says
/// goes to `heard`, with its address: a queue its caller makes [`HEARD`] long and takes
/// from, a stream that finds it full waiting to read on (#858). Until those addresses are known it is sent nothing,
/// however long that takes, so that one reconnecting keeps those it holds (03 §6). A data plane `served` does not serve is refused, with
/// why, as it dials or once `served` no longer serves it. Each connection takes the latest
/// of `tls`, so that certificates replaced serve the next, and its handshake as
/// [`handshakes`] has it, counted in `counts`; one whose socket takes nothing written
/// to it for as long as `stalls` gives it is let go of, counted and told there
/// ([`crate::stalls`]). A connection holds one stream, as each data plane dials one for
/// its own: a second is refused, and counted in `counts` too ([`streams`]). A data plane's
/// message may be [`MAX_FROM_DATA_PLANE`] long, and what has come of those not yet whole is
/// held in `counts`' account, the stream that has held its own the longest ended once it
/// is past its most ([`crate::account`]). Streams end as
/// it stops, and its connections are given a data plane's own time to dial, 5 s, to end
/// after them ([`stopping`]): those it did not wait for, if a caller held any open.
///
/// # Errors
///
/// A [`ServeError`] if gRPC's server fails.
#[expect(
    clippy::too_many_arguments,
    reason = "each a part of serving the stream, as its caller holds them"
)]
pub async fn serve(
    listener: TcpListener,
    tls: watch::Receiver<Arc<SslAcceptor>>,
    counts: ListenerCounts,
    stalls: Arc<Stalls>,
    served: watch::Receiver<Served>,
    gateway: watch::Receiver<Option<Arc<[IpAddr]>>>,
    heard: mpsc::Sender<(SocketAddr, Heard)>,
    stop: impl Future<Output = ()> + Send,
) -> Result<Option<Left>, ServeError> {
    let runtime = Handle::current();
    // Nothing is sent on it: each stream ends once it is dropped.
    let (ending, stopped) = watch::channel(());
    let (secured, incoming) = mpsc::channel(WAITING);
    let refused: Arc<Told> = {
        let (runtime, heard) = (runtime.clone(), heard.clone());
        Arc::new(move |refused: Refused| {
            hand_on(&runtime, &heard, refused.peer, Heard::Refused(refused));
        })
    };
    let ListenerCounts {
        handshakes,
        streams,
        connections,
        bytes,
    } = counts;
    let open = Open::new();
    let accepting = tokio::spawn(accept(
        listener,
        tls,
        handshakes,
        connections,
        stalls,
        secured,
        refused,
        open.clone(),
    ));
    let service = Control {
        served,
        gateway,
        stopped,
        heard,
        runtime,
        streams,
        bytes,
    };
    let (stop, told) = stopping::telling(async move {
        stop.await;
        // A stream lasts as long as its data plane keeps it: each is ended, so that
        // the server's own shutdown, which waits for them, can end.
        drop(ending);
    });
    let served = unread::windowed(streams::bounded(tonic::transport::Server::builder()))
        .http2_keepalive_interval(Some(KEEPALIVE))
        .http2_keepalive_timeout(Some(KEEPALIVE_TIMEOUT))
        .serve_with_incoming_shutdown(service, Received(incoming), stop);
    let served = stopping::within(served, told, DIAL).await;
    accepting.abort();
    match served {
        Some(served) => {
            served?;
            Ok(None)
        }
        // A caller that answers nothing, or holds a stream it says nothing on, is not
        // waited for: its connection ends with the process.
        None => Ok(open.left(DIAL)),
    }
}

/// Takes each connection through its handshake as [`handshakes::accept`] does, its HTTP/2
/// preface included, given its callers' own time to dial, [`DIAL`], each secured sent to
/// `secured` with where it came from and the ID its certificate carries, its writes
/// watched as `stalls` has it, and counted in `open` from then until the server drops it; a
/// handshake that fails is told to `refused`, as [`handshakes::accept`] tells it. Each is
/// held in `connections` from when its TLS is done until the server drops it, and one past
/// the most that holds is refused there, `full`, with no wait for its preface (#858).
#[expect(
    clippy::too_many_arguments,
    reason = "each a part of taking a listener's connections, as its server holds them"
)]
pub(crate) async fn accept(
    listener: TcpListener,
    tls: watch::Receiver<Arc<SslAcceptor>>,
    handshakes: Arc<Handshakes>,
    connections: Arc<Cap>,
    stalls: Arc<Stalls>,
    secured: mpsc::Sender<Result<Secured, io::Error>>,
    refused: Arc<Told>,
    open: Open,
) {
    // Any caller is taken: what each may ask is said by the ID, read once, as its
    // certificate is the handshake's for the connection's life.
    let check = move |_: &SslAcceptor, ssl: &SslRef| {
        let place = connections
            .take()
            .map_err(|full| Refusal::new(Why::Full, full.to_string()))?;
        Ok((ssl.peer_certificate().as_deref().and_then(spiffe_id), place))
    };
    let hand = move |stream, (id, place): (Option<String>, Place), address| {
        let secured = secured.clone();
        let caller = id.as_deref().map(Arc::from);
        let one = Secured {
            stream: Watched::new(stream, Arc::clone(&stalls), address, caller),
            peer: Peer {
                address,
                id,
                stream: One::default(),
            },
            _counted: open.one(),
            _place: place,
        };
        async move {
            let _stopped = secured.send(Ok(one)).await;
        }
    };
    handshakes::accept(listener, tls, DIAL, handshakes, refused, check, hand).await;
}

/// A peer's connection, its handshake done and its preface come, its writes watched.
pub(crate) struct Secured {
    stream: Watched<Prefaced<SslStream<TcpStream>>>,
    peer: Peer,
    /// Its place among the server's open connections, given up as the server drops it.
    _counted: Counted,
    /// Its place among the connections its listener holds, against the most it may.
    _place: Place,
}

/// Where a peer dialled from, the ID its certificate carries, if one, and its connection's
/// one stream, as each of its requests carries them.
#[derive(Debug, Clone)]
pub(crate) struct Peer {
    pub(crate) address: SocketAddr,
    id: Option<String>,
    pub(crate) stream: One,
}

impl Connected for Secured {
    type ConnectInfo = Peer;

    fn connect_info(&self) -> Peer {
        self.peer.clone()
    }
}

impl AsyncRead for Secured {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Secured {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// The service, as gRPC serves it.
#[derive(Clone)]
struct Control {
    served: watch::Receiver<Served>,
    gateway: watch::Receiver<Option<Arc<[IpAddr]>>>,
    stopped: watch::Receiver<()>,
    heard: Hearing<Heard>,
    /// Where what cannot wait to be heard is handed on from.
    runtime: Handle,
    streams: Arc<streams::Refused>,
    bytes: Arc<Holds>,
}

impl NamedService for Control {
    const NAME: &'static str = SERVICE;
}

type Boxed<T> = Pin<Box<dyn Future<Output = T> + Send>>;

impl tower_service::Service<http::Request<tonic::body::Body>> for Control {
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = Boxed<Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        let control = self.clone();
        Box::pin(async move {
            Ok(match request.uri().path() {
                SUBSCRIBE => {
                    let mut grpc = tonic::server::Grpc::new(Prost::<
                        wire::ToDataPlane,
                        wire::FromDataPlane,
                    >::default())
                    .max_decoding_message_size(MAX_FROM_DATA_PLANE)
                    .max_encoding_message_size(MAX_MESSAGE);
                    let request = counted(&control.bytes, SUBSCRIBE, request);
                    grpc.streaming(Subscribe(control), request).await
                }
                _ => Status::unimplemented("no such method").into_http(),
            })
        })
    }
}

/// `request`, its body counted in `bytes` as it passes to tonic: what its caller sends of
/// a message and does not finish is held there, and bounded, where tonic alone would keep
/// it out of sight (#858). `call` is its method's path.
pub(crate) fn counted(
    bytes: &Arc<Holds>,
    call: &'static str,
    request: http::Request<tonic::body::Body>,
) -> http::Request<tonic::body::Body> {
    let peer = request.extensions().get::<Peer>().map(|peer| peer.address);
    let stream = bytes.stream(call, peer);
    request.map(|read| tonic::body::Body::new(account::Counted::new(read, stream)))
}

struct Subscribe(Control);

impl tonic::server::StreamingService<wire::FromDataPlane> for Subscribe {
    type Response = wire::ToDataPlane;
    type ResponseStream = Received<Result<wire::ToDataPlane, Status>>;
    type Future = Boxed<Result<Response<Self::ResponseStream>, Status>>;

    fn call(&mut self, request: Request<Streaming<wire::FromDataPlane>>) -> Self::Future {
        let control = self.0.clone();
        Box::pin(async move {
            let peer = request
                .extensions()
                .get::<Peer>()
                .cloned()
                .ok_or_else(|| Status::internal("a connection without its address"))?;
            let address = peer.address;
            let second = {
                let (runtime, heard) = (control.runtime.clone(), control.heard.clone());
                move |second| hand_on(&runtime, &heard, address, Heard::Second(second))
            };
            let held = control
                .streams
                .take(Some(&peer.stream), Some(address), second)?;
            let (sent, sending) = mpsc::channel(WAITING);
            tokio::spawn(async move {
                let heard = control.heard.clone();
                let closed = subscribed(control, peer, request.into_inner(), sent).await;
                // The connection's one stream is given back before this one is said closed.
                drop(held);
                let _nobody = heard.send((address, Heard::Closed(closed))).await;
            });
            Ok(Response::new(Received(sending)))
        })
    }
}

/// Serves one data plane's stream, from `peer`, until either end ends it: why, if not by
/// the data plane closing it.
async fn subscribed(
    control: Control,
    peer: Peer,
    mut said: Streaming<wire::FromDataPlane>,
    sent: mpsc::Sender<Result<wire::ToDataPlane, Status>>,
) -> Option<String> {
    let Control {
        mut served,
        mut gateway,
        mut stopped,
        heard,
        ..
    } = control;
    let Peer {
        address: peer, id, ..
    } = peer;
    // Nothing is heard of a data plane not served, nor sent to it.
    let unserved = served.borrow().offer_to(id.as_deref()).err();
    if let Some(unserved) = unserved {
        return Some(refuse(&sent, unserved.status()).await);
    }
    let first = match said.message().await {
        Ok(Some(first)) => first,
        Ok(None) => return None,
        Err(error) => return Some(refuse(&sent, reading::ended_with(error)).await),
    };
    let mut session = match Session::open(first) {
        Ok(session) => session,
        Err(error @ (OpenError::DataPlaneTooOld { .. } | OpenError::ControlPlaneTooOld { .. })) => {
            return Some(refuse(&sent, Status::failed_precondition(error.to_string())).await);
        }
        Err(error) => {
            return Some(refuse(&sent, Status::invalid_argument(error.to_string())).await);
        }
    };
    let opened = Heard::Opened {
        held: session.held().clone(),
        version: session.reads(),
        written: session.version().get(),
    };
    // Heard in the order said, each waiting for room among those heard: the stream reads
    // no further meanwhile.
    let _nobody = heard.send((peer, opened)).await;
    // Whether the gateway's addresses can still change: once whoever says them is gone,
    // the last are all there are, and the stream goes on.
    let mut saying = true;
    loop {
        // Whether it is served still, and what is offered to it.
        let offer = served
            .borrow_and_update()
            .offer_to(id.as_deref())
            .map(Option::<&Arc<Offer>>::cloned);
        let offer = match offer {
            Ok(offer) => offer,
            Err(unserved) => {
                return Some(refuse(&sent, unserved.status()).await);
            }
        };
        // The gateway's addresses first, so that none is sent to by a config it runs; and
        // nothing until they are known.
        let addresses = gateway.borrow_and_update().clone();
        if let Some(addresses) = addresses {
            if let Some(message) = session.gateway(&addresses)
                && sent.send(Ok(message)).await.is_err()
            {
                return Some("the data plane is gone".to_owned());
            }
            // The latest offer, as far as the data plane does not hold it already.
            if let Some(offer) = offer {
                for message in session.send(&offer) {
                    if sent.send(Ok(message)).await.is_err() {
                        return Some("the data plane is gone".to_owned());
                    }
                }
            }
        }
        tokio::select! {
            changed = served.changed() => {
                if changed.is_err() {
                    return Some("the control plane stopped offering".to_owned());
                }
            }
            changed = gateway.changed(), if saying => {
                saying = changed.is_ok();
            }
            // Only ever an error, once the server stops: nothing is sent on it.
            _ = stopped.changed() => {
                let stopping = "the control plane is stopping";
                let _gone = sent.send(Err(Status::unavailable(stopping))).await;
                return Some(stopping.to_owned());
            }
            message = said.message() => match message {
                Ok(Some(message)) => match session.heard(message) {
                    Ok(Some(report)) => {
                        let _nobody = heard.send((peer, Heard::Reported(report))).await;
                    }
                    Ok(None) => {}
                    Err(malformed) => {
                        let why = Status::invalid_argument(malformed.to_string());
                        return Some(refuse(&sent, why).await);
                    }
                },
                Ok(None) => return None,
                Err(error) => return Some(refuse(&sent, reading::ended_with(error)).await),
            },
        }
    }
}

/// Ends a stream the control plane does not serve: says why to the data plane, and returns
/// it.
async fn refuse(sent: &mpsc::Sender<Result<wire::ToDataPlane, Status>>, why: Status) -> String {
    let said = why.message().to_owned();
    let _gone = sent.send(Err(why)).await;
    said
}
