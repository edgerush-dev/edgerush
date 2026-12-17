//! Mutual TLS on the service (06 §4): who may call a pod, told apart by the SPIFFE ID in
//! the caller's certificate, the authorities trusted establishing only that it is one of
//! the cluster's workloads (12 item 22). A caller with the pod's own ID, which the
//! service's pods share, is a pod, and may only send heartbeats and copies; one with a data
//! plane's ID of the pod's trust domain, any of its ControlPlane's DataPlanes, may only
//! exchange, or in the synchronous mode decide; one with its controller's may only ask what
//! the pod has applied and name those to form; any other is refused. Each end dials the
//! other with the control stream's TLS (`edgerush_control_service`): 1.3 alone, the pod
//! dialled checked for the pods' ID, and against the name dialled where it is dialled by
//! name: a pod dialled at its own address, its IP, is checked for the ID alone, as the pods
//! share one certificate, made before any pod has an address.
//!
//! TLS is the operator's choice: a pod served plain takes any call from anyone, as before.
//!
//! Served either way, a connection that cannot be taken, out of files most likely, is
//! tried again only after a pause (`edgerush_control_service::accept`), not straight away:
//! tonic's own listener retries at once, and would spin a core until a file frees. Served
//! with TLS, each connection is taken through its handshake as the control plane's stream
//! takes its own (`edgerush_control_service::handshakes`): at most 64 at once, one new a
//! turn, each given a caller's own time to call (`grpc`'s `CALL_TIMEOUT`, 1 s), as none
//! waits on it past that (#832). Its handshake runs until HTTP/2's preface has come, its ID
//! checked first; one whose preface has not come by then is refused for it (#852). Served
//! plain, a connection whose preface has not come within that second of its accept is let
//! go of, and neither counted nor said. Each caller sends it as soon as it has connected;
//! waited for by hyper's server, it would have no deadline.
//!
//! Served either way, a connection is pinged, once its preface has come, when 30 s have
//! passed with no request, nor any of one's body, read from it, and let go of if its caller has not answered within 10 s, as
//! the control plane's stream has it: a caller that vanished without closing, its node lost
//! or the network cut, is not held for the pod's life (#831). The callers ping the pod every
//! second, to notice it gone; their pings do not hold off the pod's, as hyper's server
//! counts only what it reads of requests.
//!
//! Served either way, a connection whose socket has taken nothing written to it for 10 s is
//! let go of too, counted and said (`edgerush_control_service::stalls`): hyper lets go of
//! one whose ping went unanswered by writing a GOAWAY, which a caller that reads nothing
//! never lets be written, so that it was held for as long as its caller kept it (#868).
//!
//! Served either way, the connections held are counted and held to a most
//! ([`connections`], #858). With TLS a caller is counted once its
//! handshake has said what it is, the data planes' apart from the store's own, and one past
//! its kind's most is refused there, `full`, with no wait for its preface. Plain, where
//! nothing tells a caller's kind, each is counted as it is accepted, one most for all, and
//! one past it closed at once. None held is ended for one refused.

use crate::connections::{self, Connections, Kind};
use crate::grpc::CALL_TIMEOUT;
use boring::ssl::{SslAcceptor, SslConnector, SslRef};
use edgerush_certificates::{Identity, spiffe_id};
use edgerush_config::Certificate;
use edgerush_control_service::handshakes::{self, Acceptor, Refusal, Why};
/// What a pod's listener's handshakes come to, as [`serve`] counts them.
pub use edgerush_control_service::handshakes::{Handshakes, Refused};
use edgerush_control_service::preface::{self, Prefaced};
use edgerush_control_service::stalls::Watched;
/// What a pod's listener's connections let go of for their writes come to, as [`serve`] and
/// [`serve_plain`] count them.
pub use edgerush_control_service::stalls::{Stalled, Stalls};
use edgerush_control_service::stopping::{self, Counted, Left, Open};
use edgerush_control_service::streams::{self, One};
use edgerush_control_service::unread;
use edgerush_control_service::{
    Credentials, FilesError, Reread, TlsError, accept, acceptor, connector_to,
};
use http::Uri;
use hyper_util::rt::TokioIo;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tokio_boring::SslStream;
use tonic::Status;
use tonic::server::NamedService;
use tonic::transport::server::{Connected, TcpConnectInfo};

/// Who called, as a connection served with TLS tells each of its requests ([`Called`]). A
/// connection served plain tells none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller {
    /// A data plane of the pod's ControlPlane: its certificate carries a data plane's ID of
    /// the pod's trust domain.
    DataPlane,
    /// A service pod: its certificate carries the pods' ID.
    Pod,
    /// The pod's ControlPlane's controller, which forms the store: its certificate carries
    /// the controller's ID of the pod's trust domain.
    Controller,
}

impl Caller {
    /// What it is called where a connection of its is said.
    const fn named(self) -> &'static str {
        match self {
            Self::DataPlane => "a data plane",
            Self::Pod => "a pod",
            Self::Controller => "the controller",
        }
    }
}

/// What a data plane's ServiceAccount, and so its SPIFFE ID's last part, starts with: the
/// operator names it `edgerush-proxy-<dataplane>` (05 §2).
pub const DATA_PLANE_ACCOUNT: &str = "edgerush-proxy-";

/// What a controller's ServiceAccount starts with: `edgerush-controller-<controlplane>`.
pub const CONTROLLER_ACCOUNT: &str = "edgerush-controller-";

/// The path of SPIFFE ID `id` past trust domain `domain`, if it is of that domain.
fn within<'a>(id: &'a str, domain: &str) -> Option<&'a str> {
    id.strip_prefix("spiffe://")?
        .strip_prefix(domain)?
        .strip_prefix('/')
}

/// Whose SPIFFE ID `id` is, of trust domain `domain`, by the ServiceAccount it names
/// (`spiffe://<domain>/ns/<namespace>/sa/<account>`, 12 item 22): a data plane's or the
/// controller's, in whatever namespace; none for any other.
#[must_use]
pub fn role(id: &str, domain: &str) -> Option<Caller> {
    let mut parts = within(id, domain)?.split('/');
    let (Some("ns"), Some(namespace), Some("sa"), Some(account), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return None;
    };
    let named = |prefix: &str| {
        account
            .strip_prefix(prefix)
            .is_some_and(|name| !name.is_empty())
    };
    if namespace.is_empty() {
        None
    } else if named(DATA_PLANE_ACCOUNT) {
        Some(Caller::DataPlane)
    } else if named(CONTROLLER_ACCOUNT) {
        Some(Caller::Controller)
    } else {
        None
    }
}

/// What a connection tells each of its requests: who called and where from, and the one
/// stream it may hold for a data plane (#858).
#[derive(Debug, Clone, Default)]
pub struct Called {
    /// Who, where it is served with TLS: none on a connection served plain.
    pub caller: Option<Caller>,
    /// The address its connection came from, if the socket says.
    pub peer: Option<SocketAddr>,
    /// The connection's one stream, for a data plane's.
    pub stream: One,
}

impl From<Caller> for Called {
    /// A connection of `caller`'s, served with TLS, from no address known.
    fn from(caller: Caller) -> Self {
        Self {
            caller: Some(caller),
            ..Self::default()
        }
    }
}

/// Where the caller of a request is, as its connection told the request's `extensions`,
/// served with TLS or plain; or as tonic's own listener told them, where a pod is served
/// on one.
pub(crate) fn peer(extensions: &http::Extensions) -> Option<SocketAddr> {
    match extensions.get::<Called>() {
        Some(called) => called.peer,
        None => extensions
            .get::<TcpConnectInfo>()
            .and_then(TcpConnectInfo::remote_addr),
    }
}

/// Refuses `request` unless its caller is `allowed`, or it says no caller, as a request on
/// a connection served plain does.
pub(crate) fn refused<B>(request: &http::Request<B>, allowed: Caller) -> Option<Status> {
    let caller = request
        .extensions()
        .get::<Called>()
        .and_then(|called| called.caller);
    match caller {
        Some(caller) if caller != allowed => Some(Status::permission_denied(match allowed {
            Caller::DataPlane => "only a data plane may call this",
            Caller::Pod => "only a service pod may call this",
            Caller::Controller => "only the controller may call this",
        })),
        _ => None,
    }
}

/// What a pod presents, whom it trusts, and the trust domain its callers are of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodCredentials {
    /// Its certificate, and the key: shown to data planes and to the other pods alike. The
    /// SPIFFE ID it carries is the pods', which they share.
    pub certificate: Certificate,
    /// The certificates, in PEM, of the authorities trusted to vouch for every caller and
    /// every pod dialled.
    pub authorities: String,
    /// The trust domain of its ControlPlane, whose data planes and controller call it, and
    /// of which its own ID is.
    pub trust_domain: String,
}

/// A pod's TLS, made from its credentials: how it is dialled, how it tells its callers
/// apart, and how it dials the other pods.
pub struct PodTls {
    acceptor: SslAcceptor,
    /// The pods' ID, its own.
    pods: String,
    trust_domain: String,
    connector: SslConnector,
}

impl PodTls {
    /// The TLS of `credentials`.
    ///
    /// # Errors
    ///
    /// A [`TlsError`] for credentials that cannot be used, among them a certificate without
    /// one SPIFFE ID, a trust domain that is none, and an ID of the pods' that is not of it
    /// or is a data plane's or the controller's.
    pub fn new(credentials: &PodCredentials) -> Result<Self, TlsError> {
        let leaf = Identity::read(&credentials.certificate)?.leaf;
        let pods = spiffe_id(&leaf).ok_or_else(|| {
            TlsError::Identity("the pod's certificate carries no one SPIFFE ID".to_owned())
        })?;
        let domain = &credentials.trust_domain;
        if domain.is_empty() || domain.contains('/') {
            return Err(TlsError::Identity(format!(
                "the trust domain `{domain}` is not one"
            )));
        }
        if within(&pods, domain).is_none() {
            return Err(TlsError::Identity(format!(
                "the pods' ID `{pods}` is not of the trust domain `{domain}`"
            )));
        }
        // Then a data plane, or the controller, would be served as a pod.
        if role(&pods, domain).is_some() {
            return Err(TlsError::Identity(format!(
                "the pods' ID `{pods}` is a data plane's or the controller's"
            )));
        }
        let own = Credentials {
            certificate: credentials.certificate.clone(),
            authorities: credentials.authorities.clone(),
        };
        Ok(Self {
            acceptor: acceptor(&own)?,
            connector: connector_to(&own, &pods)?,
            pods,
            trust_domain: domain.clone(),
        })
    }

    /// How it dials the other pods.
    #[must_use]
    pub fn connector(&self) -> &SslConnector {
        &self.connector
    }

    /// Who is on the other end of `ssl`, its handshake done: a pod, a data plane or the
    /// controller, by the SPIFFE ID its certificate carries; else why it is refused.
    fn caller(&self, ssl: &SslRef) -> Result<Caller, String> {
        // The acceptor has refused a caller without a certificate.
        let id = ssl.peer_certificate().as_deref().and_then(spiffe_id);
        match id {
            Some(id) if id == self.pods => Ok(Caller::Pod),
            Some(id) => role(&id, &self.trust_domain).ok_or_else(|| {
                format!(
                    "{id} is neither a pod, a data plane nor the controller of `{}`",
                    self.trust_domain
                )
            }),
            None => Err("the caller's certificate carries no one SPIFFE ID".to_owned()),
        }
    }
}

/// A data plane's TLS to the pods, or the controller's: `certificate` shown, carrying its
/// ID, and each pod checked against `authorities`, each in PEM, and for the pods' ID, `pods`.
///
/// # Errors
///
/// A [`TlsError`] for credentials that cannot be used.
pub fn data_plane(
    certificate: &Certificate,
    authorities: &[String],
    pods: &str,
) -> Result<SslConnector, TlsError> {
    let credentials = Credentials {
        certificate: certificate.clone(),
        authorities: authorities.join("\n"),
    };
    connector_to(&credentials, pods)
}

/// The controller's TLS to the pods, as it forms the store: as a data plane's, `certificate`
/// carrying the controller's ID.
///
/// # Errors
///
/// A [`TlsError`] for credentials that cannot be used.
pub fn controller(
    certificate: &Certificate,
    authorities: &[String],
    pods: &str,
) -> Result<SslConnector, TlsError> {
    data_plane(certificate, authorities, pods)
}

/// Where a pod's credentials are, each a PEM file, and the trust domain its callers are of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodFiles {
    /// The certificate it presents, then the intermediates.
    pub certificate: PathBuf,
    /// Its private key.
    pub key: PathBuf,
    /// The authorities it trusts.
    pub authorities: PathBuf,
    /// The trust domain of its ControlPlane.
    pub trust_domain: String,
}

impl PodFiles {
    /// What they hold now.
    ///
    /// # Errors
    ///
    /// A [`FilesError`] for a file that cannot be read. Whether what they hold can be used
    /// is for [`PodTls::new`] to say.
    pub async fn read(&self) -> Result<PodCredentials, FilesError> {
        Ok(PodCredentials {
            certificate: Certificate {
                chain: read(&self.certificate).await?,
                key: read(&self.key).await?,
            },
            authorities: read(&self.authorities).await?,
            trust_domain: self.trust_domain.clone(),
        })
    }
}

impl Reread for PodFiles {
    type Held = PodCredentials;

    fn held(&self) -> impl Future<Output = Result<PodCredentials, FilesError>> + Send {
        self.read()
    }
}

async fn read(path: &Path) -> Result<String, FilesError> {
    tokio::fs::read_to_string(path)
        .await
        .map_err(|error| FilesError {
            path: path.display().to_string(),
            error: error.to_string(),
        })
}

/// What a pod's listener counts: its handshakes and those it refused, and the connections it
/// holds, each kind against its most.
#[derive(Debug, Clone)]
pub struct Listening {
    /// Its handshakes, served with TLS, and the connections it refused, by why.
    pub handshakes: Arc<Handshakes>,
    /// The connections it holds, by kind.
    pub connections: Arc<Connections>,
}

impl Listening {
    /// A listener's served with TLS ([`serve`]): none counted yet, its connections' mosts
    /// from the pod's memory limit `memory`, in bytes, and from how many pods `pods` says
    /// the table it has committed names ([`Connections::secured`]).
    #[must_use]
    pub fn secured(memory: Option<u64>, pods: impl Fn() -> usize + Send + Sync + 'static) -> Self {
        Self {
            handshakes: Handshakes::new(),
            connections: Connections::secured(memory, pods),
        }
    }

    /// A listener's served plain ([`serve_plain`]): as [`Self::secured`], one most for
    /// every caller ([`Connections::plain`]).
    #[must_use]
    pub fn plain(memory: Option<u64>, pods: impl Fn() -> usize + Send + Sync + 'static) -> Self {
        Self {
            handshakes: Handshakes::new(),
            connections: Connections::plain(memory, pods),
        }
    }
}

/// How many connections taken, with TLS their handshakes done, wait for the server to take
/// them.
const WAITING: usize = 16;

/// How the pod pings its connections: as the control plane's stream pings its own
/// (`edgerush_control_service`'s server), a caller vanished let go of within 40 s.
const PINGS: Pings = Pings {
    quiet: Duration::from_secs(30),
    answer: Duration::from_secs(10),
};

/// When a connection is pinged, and how long its caller has to answer.
#[derive(Debug, Clone, Copy)]
struct Pings {
    /// How long it goes with no request, nor any of one's body, read from it before it is
    /// pinged.
    quiet: Duration,
    /// How long the ping's answer may take before the connection is let go of.
    answer: Duration,
}

impl Pings {
    /// gRPC's server, pinging its connections so, each held to the streams a connection may
    /// open ([`streams`]) and granted the windows a caller may fill ([`unread`]).
    fn server(self) -> tonic::transport::Server {
        unread::windowed(streams::bounded(tonic::transport::Server::builder()))
            .http2_keepalive_interval(Some(self.quiet))
            .http2_keepalive_timeout(Some(self.answer))
    }
}

/// Serves `service` on `listener` with TLS until `stop`, each connection with the latest of
/// `tls`, so that certificates replaced serve the next, its handshake, HTTP/2's preface
/// included, taken as [`handshakes`] has it, counted in `counts`, and each of its
/// requests told who called. Each is counted among those held, by its caller's kind, from
/// when its handshake says who called until the server drops it. Connections refused, in
/// their handshake, for an ID it does not serve or as the most of their kind are held, are
/// told to `refused` as [`handshakes::accept`] tells them. Each is pinged once 30 s have passed with no request
/// read from it, and let go of if not answered within 10 s; and let go of if its socket
/// takes nothing written to it for as long as `stalls` gives it, counted and told there.
/// Told to stop, it gives its connections a caller's own time to call to end
/// ([`stopping`]): those it did not wait for, if a caller held any open.
///
/// # Errors
///
/// When gRPC's server fails.
pub async fn serve<S>(
    listener: TcpListener,
    tls: watch::Receiver<Arc<PodTls>>,
    counts: Listening,
    stalls: Arc<Stalls>,
    service: S,
    refused: impl Fn(Refused) + Send + Sync + 'static,
    stop: impl Future<Output = ()>,
) -> Result<Option<Left>, tonic::transport::Error>
where
    S: tower_service::Service<
            http::Request<tonic::body::Body>,
            Response = http::Response<tonic::body::Body>,
            Error = std::convert::Infallible,
        > + NamedService
        + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send + 'static,
{
    serve_pinged(listener, tls, counts, stalls, service, refused, stop, PINGS).await
}

/// [`serve`], its connections pinged as `pings` has it.
#[expect(
    clippy::too_many_arguments,
    reason = "serve's, and the pings a test sets apart"
)]
async fn serve_pinged<S>(
    listener: TcpListener,
    tls: watch::Receiver<Arc<PodTls>>,
    counts: Listening,
    stalls: Arc<Stalls>,
    service: S,
    refused: impl Fn(Refused) + Send + Sync + 'static,
    stop: impl Future<Output = ()>,
    pings: Pings,
) -> Result<Option<Left>, tonic::transport::Error>
where
    S: tower_service::Service<
            http::Request<tonic::body::Body>,
            Response = http::Response<tonic::body::Body>,
            Error = std::convert::Infallible,
        > + NamedService
        + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send + 'static,
{
    let (secured, incoming) = mpsc::channel(WAITING);
    let Listening {
        handshakes,
        connections,
    } = counts;
    // A caller it does not serve, or one past the most of its kind, is refused at once, with
    // no wait for its preface.
    let check = move |tls: &PodTls, ssl: &SslRef| {
        let caller = tls.caller(ssl).map_err(|why| Refusal::new(Why::Id, why))?;
        let held = connections
            .take(Kind::from(caller))
            .map_err(|full| Refusal::new(Why::Full, full.to_string()))?;
        Ok((caller, held))
    };
    let open = Open::new();
    let counting = open.clone();
    let hand = move |stream, (caller, held): (Caller, connections::Held), peer| {
        let secured = secured.clone();
        let one = Secured {
            stream: Watched::new(
                stream,
                Arc::clone(&stalls),
                peer,
                Some(Arc::from(caller.named())),
            ),
            called: Called {
                caller: Some(caller),
                peer: Some(peer),
                stream: One::default(),
            },
            _counted: counting.one(),
            _held: held,
        };
        async move {
            let _stopped = secured.send(Ok(one)).await;
        }
    };
    let accepting = tokio::spawn(handshakes::accept(
        listener,
        tls,
        CALL_TIMEOUT,
        handshakes,
        Arc::new(refused),
        check,
        hand,
    ));
    let (stop, told) = stopping::telling(stop);
    let served = pings
        .server()
        .serve_with_incoming_shutdown(service, Incoming(incoming), stop);
    let served = stopping::within(served, told, CALL_TIMEOUT).await;
    accepting.abort();
    not_waited_for(served, &open)
}

/// What a server's serving came to: as it `served`, or, given up waiting for its
/// connections to end, those of `open` it did not wait for. A caller that answers
/// nothing, or holds a stream it says nothing on, is so left to end with the process.
fn not_waited_for(
    served: Option<Result<(), tonic::transport::Error>>,
    open: &Open,
) -> Result<Option<Left>, tonic::transport::Error> {
    match served {
        Some(served) => served.map(|()| None),
        None => Ok(open.left(CALL_TIMEOUT)),
    }
}

impl Acceptor for PodTls {
    fn acceptor(&self) -> &SslAcceptor {
        &self.acceptor
    }
}

/// Serves `service` on `listener` plain until `stop`: any call from anyone, its requests
/// told no caller. Each connection is counted among those held from its accept, one most
/// for all in `counts`; one past it is closed at once, counted there as refused `full` and
/// told to `refused`. A connection whose HTTP/2 preface has not come within a caller's own
/// time to call of its accept is let go of, and not said; each is pinged as [`serve`] pings
/// its own, let go of as its own are when its socket takes nothing, counted and told in
/// `stalls`, and at a stop waited for as [`serve`] waits for its own.
///
/// # Errors
///
/// When gRPC's server fails.
pub async fn serve_plain<S>(
    listener: TcpListener,
    counts: Listening,
    stalls: Arc<Stalls>,
    service: S,
    refused: impl Fn(Refused) + Send + Sync + 'static,
    stop: impl Future<Output = ()>,
) -> Result<Option<Left>, tonic::transport::Error>
where
    S: tower_service::Service<
            http::Request<tonic::body::Body>,
            Response = http::Response<tonic::body::Body>,
            Error = std::convert::Infallible,
        > + NamedService
        + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send + 'static,
{
    serve_plain_pinged(listener, counts, stalls, service, refused, stop, PINGS).await
}

/// [`serve_plain`], its connections pinged as `pings` has it.
async fn serve_plain_pinged<S>(
    listener: TcpListener,
    counts: Listening,
    stalls: Arc<Stalls>,
    service: S,
    refused: impl Fn(Refused) + Send + Sync + 'static,
    stop: impl Future<Output = ()>,
    pings: Pings,
) -> Result<Option<Left>, tonic::transport::Error>
where
    S: tower_service::Service<
            http::Request<tonic::body::Body>,
            Response = http::Response<tonic::body::Body>,
            Error = std::convert::Infallible,
        > + NamedService
        + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send + 'static,
{
    let (taken, incoming) = mpsc::channel(WAITING);
    let open = Open::new();
    let counting = open.clone();
    let refused: Arc<handshakes::Told> = Arc::new(refused);
    let accepting = tokio::spawn(async move {
        loop {
            let (socket, peer) = accept::next(|| listener.accept()).await;
            // Nothing tells its kind: held or refused as it comes, and closed if refused.
            let held = match counts.connections.take(Kind::Any) {
                Ok(held) => held,
                Err(full) => {
                    let refusal = Refusal::new(Why::Full, full.to_string());
                    counts.handshakes.refuse(refusal, peer, &refused);
                    continue;
                }
            };
            let due = Instant::now() + CALL_TIMEOUT;
            let _nodelay = socket.set_nodelay(true);
            let taken = taken.clone();
            let counting = counting.clone();
            let stalls = Arc::clone(&stalls);
            // Each waits apart, so that one silent caller holds up no other.
            tokio::spawn(async move {
                if let Ok(Ok(stream)) = tokio::time::timeout_at(due, preface::read(socket)).await {
                    let one = Plain {
                        stream: Watched::new(stream, stalls, peer, None),
                        called: Called {
                            caller: None,
                            peer: Some(peer),
                            stream: One::default(),
                        },
                        _counted: counting.one(),
                        _held: held,
                    };
                    let _stopped = taken.send(Ok(one)).await;
                }
            });
        }
    });
    let (stop, told) = stopping::telling(stop);
    let served = pings
        .server()
        .serve_with_incoming_shutdown(service, Incoming(incoming), stop);
    let served = stopping::within(served, told, CALL_TIMEOUT).await;
    accepting.abort();
    not_waited_for(served, &open)
}

/// The connections taken, as the stream tonic serves from.
struct Incoming<T>(mpsc::Receiver<Result<T, io::Error>>);

impl<T> futures_core::Stream for Incoming<T> {
    type Item = Result<T, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

/// A caller's connection, its handshake done and its preface come, its writes watched.
struct Secured {
    stream: Watched<Prefaced<SslStream<TcpStream>>>,
    /// Who called and where from, and the connection's one stream for a data plane.
    called: Called,
    /// Its place among the server's open connections, given up as the server drops it.
    _counted: Counted,
    /// Its place among the connections of its kind the listener holds.
    _held: connections::Held,
}

/// A connection served plain, its preface come, its writes watched: told no caller, where
/// it came from, and its one stream for a data plane.
struct Plain {
    stream: Watched<Prefaced<TcpStream>>,
    called: Called,
    /// Its place among the server's open connections, given up as the server drops it.
    _counted: Counted,
    /// Its place among the connections the listener holds.
    _held: connections::Held,
}

impl Connected for Plain {
    type ConnectInfo = Called;

    fn connect_info(&self) -> Called {
        self.called.clone()
    }
}

impl AsyncRead for Plain {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Plain {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Connected for Secured {
    type ConnectInfo = Called;

    fn connect_info(&self) -> Called {
        self.called.clone()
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

/// Dials a pod: TCP, then TLS with the latest of its connector, the pod's certificate
/// checked for the pods' ID and, where it is dialled by name, against the name: one dialled
/// at an IP, its own address, is checked for the ID alone, as every pod shares one
/// certificate, made before any has an address (12 item 22).
#[derive(Clone)]
pub(crate) struct Dialler {
    address: Arc<str>,
    name: Arc<str>,
    tls: watch::Receiver<SslConnector>,
    within: Duration,
    from: Option<IpAddr>,
}

impl Dialler {
    /// Dials `address` (`host:port`), its host being `name`, within `within`.
    pub(crate) fn new(
        address: &str,
        name: &str,
        tls: watch::Receiver<SslConnector>,
        within: Duration,
    ) -> Self {
        Self {
            address: Arc::from(address),
            name: Arc::from(name),
            tls,
            within,
            from: None,
        }
    }

    /// Dialling from `from`, the system's choice if `None`.
    pub(crate) const fn from(mut self, from: Option<IpAddr>) -> Self {
        self.from = from;
        self
    }
}

/// A connection to `address` (`host:port`), from `from` if given.
async fn connect(address: &str, from: Option<IpAddr>) -> io::Result<TcpStream> {
    let Some(from) = from else {
        return TcpStream::connect(address).await;
    };
    let to = tokio::net::lookup_host(address)
        .await?
        .find(|to| to.is_ipv4() == from.is_ipv4())
        .ok_or_else(|| io::Error::other("no address of the dialling one's family"))?;
    let socket = if from.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.bind(SocketAddr::new(from, 0))?;
    socket.connect(to).await
}

type Dialled =
    Pin<Box<dyn Future<Output = Result<TokioIo<SslStream<TcpStream>>, io::Error>> + Send>>;

impl tower_service::Service<Uri> for Dialler {
    type Response = TokioIo<SslStream<TcpStream>>;
    type Error = io::Error;
    type Future = Dialled;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: Uri) -> Dialled {
        let address = self.address.clone();
        let name = self.name.clone();
        let tls = self.tls.borrow().clone();
        let within = self.within;
        let from = self.from;
        Box::pin(async move {
            let failed = |why: String| io::Error::other(why);
            let dial = async {
                let socket = connect(&address, from).await?;
                socket.set_nodelay(true)?;
                let mut configured = tls.configure().map_err(|error| failed(error.to_string()))?;
                if name.parse::<IpAddr>().is_ok() {
                    configured.set_verify_hostname(false);
                }
                let secured = tokio_boring::connect(configured, &name, socket)
                    .await
                    .map_err(|error| failed(error.to_string()))?;
                Ok(TokioIo::new(secured))
            };
            tokio::time::timeout(within, dial)
                .await
                .map_err(|_| failed("dialling took too long".to_owned()))?
        })
    }
}

/// The host of `uri`, as a certificate names it: an IPv6 address without its brackets.
pub(crate) fn host(uri: &Uri) -> Option<&str> {
    uri.host()
        .map(|host| host.trim_start_matches('[').trim_end_matches(']'))
}

#[cfg(test)]
mod tests;
