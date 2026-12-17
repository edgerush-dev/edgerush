//! A pod's connections pinged, served with TLS and plain, on real sockets: a caller that
//! answers is kept, and one that stops answering without closing is let go of (#831). And
//! one that never sends HTTP/2's preface, which hyper's server would wait for with no
//! deadline and would never ping, is let go of within a caller's own time, and keeps no stop
//! waiting (#852). And a stop gives every connection a caller's own time to end, then waits
//! for none: not for a caller that answers nothing, nor for one that holds a stream open
//! (#857). And each request is told where its caller's connection came from, served with
//! TLS or plain, for what the pod says of a message it refuses (#867). And a caller that
//! reads nothing, its socket full of what the pod wrote it, is let go of once a write has
//! waited its time, counted and told, where the GOAWAY its ping's let-go writes would have
//! waited for good; one that reads all it is sent is kept (#868).

use super::*;
use edgerush_certificates::testing::Authority;
use edgerush_control_service::preface::PREFACE;
use std::convert::Infallible;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

/// The pods' trust domain, their ID, and a data plane's.
const TRUST: &str = "edge.cluster.test";
const PODS: &str = "spiffe://edge.cluster.test/ns/edge/sa/edgerush-ratelimit-edge";
const PLANE: &str = "spiffe://edge.cluster.test/ns/edge/sa/edgerush-proxy-api";

/// Pings sooner than the pod's, so that a test takes seconds rather than a minute: after
/// 200 ms quiet, a second to answer.
const SOON: Pings = Pings {
    quiet: Duration::from_millis(200),
    answer: Duration::from_secs(1),
};

/// How long each caller is watched: past [`SOON`]'s ping and the time to answer it twice
/// over, so that a caller kept for it has had its pings answered, and one that answers
/// none has been let go of.
const WATCHED: Duration = Duration::from_secs(3);

/// A listener's stalls as a pod's are, its connections let go of after a write has waited
/// 10 s, none told: none of the tests that take it waits as long.
fn unwatched() -> Arc<Stalls> {
    Stalls::new(edgerush_control_service::stalls::WITHIN, |_| {})
}

/// A service no caller here calls: each sends no request.
#[derive(Clone)]
struct Uncalled;

impl NamedService for Uncalled {
    const NAME: &'static str = "edgerush.test.v1.Uncalled";
}

impl tower_service::Service<http::Request<tonic::body::Body>> for Uncalled {
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _request: http::Request<tonic::body::Body>) -> Self::Future {
        std::future::ready(Ok(http::Response::new(tonic::body::Body::empty())))
    }
}

/// HTTP/2's frame types and flag the callers read and send (RFC 9113 §6).
const SETTINGS: u8 = 0x4;
const PING: u8 = 0x6;
const ACK: u8 = 0x1;

/// What a caller saw of its connection while it was watched.
#[derive(Debug)]
struct Seen {
    /// The pod's pings, answered or not.
    pings: usize,
    /// Whether the pod let the connection go.
    ended: bool,
}

/// A caller on `stream`, watched for [`WATCHED`] or until the pod lets it go: it opens
/// HTTP/2 and sends no request; if it `answers`, it answers the pod's settings and pings as
/// any client's HTTP/2 does, and else it answers nothing and keeps the connection open, as
/// one whose process has hung does, or, to the pod, one vanished.
async fn caller(mut stream: impl AsyncRead + AsyncWrite + Unpin, answers: bool) -> Seen {
    let mut pings = 0;
    let ended = tokio::time::timeout(WATCHED, async {
        stream
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        stream.write_all(&header(0, SETTINGS, 0)).await.unwrap();
        stream.flush().await.unwrap();
        // Until the pod ends the connection, which is when a read fails.
        loop {
            let mut head = [0_u8; 9];
            if stream.read_exact(&mut head).await.is_err() {
                return;
            }
            let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
            let (kind, flags) = (head[3], head[4]);
            let mut payload = vec![0_u8; usize::try_from(length).unwrap()];
            if stream.read_exact(&mut payload).await.is_err() {
                return;
            }
            let answer = match (kind, flags & ACK) {
                (SETTINGS, 0) => header(0, SETTINGS, ACK).to_vec(),
                (PING, 0) => {
                    pings += 1;
                    [&header(8, PING, ACK)[..], &payload].concat()
                }
                _ => continue,
            };
            if answers {
                stream.write_all(&answer).await.unwrap();
                stream.flush().await.unwrap();
            }
        }
    })
    .await
    .is_ok();
    Seen { pings, ended }
}

/// What a pod says of a connection as it opens.
#[derive(Debug)]
struct Told {
    /// The streams it may have open at once: none if the pod states none.
    streams: Option<u32>,
    /// The window each of its streams is granted: none if the pod states none.
    window: Option<u32>,
    /// The window the connection is granted: HTTP/2's first size (RFC 9113 §6.9.2), and
    /// what the pod added to it.
    connection: u32,
}

/// What a plain pod says of a connection, heard as a caller that has just sent its preface
/// and its own settings: its first settings, and what it adds to the connection's window
/// before it answers a ping sent once it has answered those settings, which is after all it
/// had to say unasked.
async fn told() -> Told {
    const WINDOW_UPDATE: u8 = 0x8;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(serve_plain(
        listener,
        Listening::plain(None, || 0),
        unwatched(),
        Uncalled,
        |_refused| {},
        std::future::pending(),
    ));
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(PREFACE).await.unwrap();
    stream.write_all(&header(0, SETTINGS, 0)).await.unwrap();
    stream.flush().await.unwrap();
    let mut told = Told {
        streams: None,
        window: None,
        connection: 65_535,
    };
    let heard = async {
        loop {
            let mut head = [0_u8; 9];
            stream.read_exact(&mut head).await.unwrap();
            let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
            let mut payload = vec![0_u8; usize::try_from(length).unwrap()];
            stream.read_exact(&mut payload).await.unwrap();
            let of_the_connection = head[5..] == [0; 4];
            match (head[3], head[4] & ACK) {
                // Each setting is its number, then its value: 3 is the streams open at
                // once, 4 a stream's window (RFC 9113 §6.5.2).
                (SETTINGS, 0) => {
                    let (settings, _) = payload.as_chunks::<6>();
                    for &[high, low, a, b, c, d] in settings {
                        let value = Some(u32::from_be_bytes([a, b, c, d]));
                        match [high, low] {
                            [0, 3] => told.streams = value,
                            [0, 4] => told.window = value,
                            _ => {}
                        }
                    }
                }
                (SETTINGS, _) => {
                    stream.write_all(&header(8, PING, 0)).await.unwrap();
                    stream.write_all(&[0; 8]).await.unwrap();
                    stream.flush().await.unwrap();
                }
                (WINDOW_UPDATE, _) if of_the_connection => {
                    let added = <[u8; 4]>::try_from(payload.as_slice()).unwrap();
                    told.connection += u32::from_be_bytes(added) & 0x7fff_ffff;
                }
                (PING, ACK) => break,
                _ => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), heard)
        .await
        .expect("no answer to a ping");
    told
}

/// A pod tells each connection, in its settings, the streams it may have open at once
/// (#858): tonic's server left to itself states none, and takes any number.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_is_told_the_streams_it_may_have_open() {
    assert_eq!(told().await.streams, Some(streams::MOST));
}

/// A pod grants each connection, and each of its streams, the window stated (#858):
/// hyper's server left to itself grants 1 MiB of each, which a caller that is not read may
/// fill.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_is_granted_the_windows_stated() {
    let told = told().await;
    assert_eq!(told.window, Some(unread::WINDOW), "{told:?}");
    assert_eq!(told.connection, unread::WINDOW, "{told:?}");
}

/// A frame's header on stream 0, of a payload `length` long.
fn header(length: u32, kind: u8, flags: u8) -> [u8; 9] {
    let [_, a, b, c] = length.to_be_bytes();
    [a, b, c, kind, flags, 0, 0, 0, 0]
}

/// Two callers of a pod, each on a connection `dial` makes, watched side by side: one that
/// stops answering is let go of, the other, answering, kept.
async fn one_let_go_of_one_kept<T, D>(dial: impl Fn() -> D)
where
    T: AsyncRead + AsyncWrite + Unpin,
    D: Future<Output = T>,
{
    let (silent, answering) = (dial().await, dial().await);
    let (silent, answering) = tokio::join!(caller(silent, false), caller(answering, true));
    assert!(silent.ended, "{silent:?}");
    assert!(silent.pings >= 1, "let go of without a ping: {silent:?}");
    assert!(!answering.ended, "{answering:?}");
    assert!(answering.pings >= 2, "not pinged again: {answering:?}");
}

/// Served with TLS, a pod lets go of a data plane that stops answering its pings without
/// closing, and keeps one that answers them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn served_with_tls_a_caller_that_stops_answering_is_let_go_of() {
    let authority = Authority::new("workloads");
    let tls = PodTls::new(&PodCredentials {
        certificate: authority.issue(&["127.0.0.1", PODS]),
        authorities: authority.pem(),
        trust_domain: TRUST.to_owned(),
    })
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(serve_pinged(
        listener,
        watch::channel(Arc::new(tls)).1,
        Listening::secured(None, || 0),
        unwatched(),
        Uncalled,
        |_refused| {},
        std::future::pending(),
        SOON,
    ));
    let plane = data_plane(
        &authority.issue(&["data-plane", PLANE]),
        &[authority.pem()],
        PODS,
    )
    .unwrap();
    one_let_go_of_one_kept(|| async {
        let mut configured = plane.configure().unwrap();
        // The pod is dialled at its IP, checked for the pods' ID alone, as a pod dials one.
        configured.set_verify_hostname(false);
        let socket = TcpStream::connect(address).await.unwrap();
        tokio_boring::connect(configured, "127.0.0.1", socket)
            .await
            .unwrap()
    })
    .await;
}

/// Served plain, a pod lets go of a caller that stops answering its pings without closing,
/// and keeps one that answers them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn served_plain_a_caller_that_stops_answering_is_let_go_of() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(serve_plain_pinged(
        listener,
        Listening::plain(None, || 0),
        unwatched(),
        Uncalled,
        |_refused| {},
        std::future::pending(),
        SOON,
    ));
    one_let_go_of_one_kept(|| async { TcpStream::connect(address).await.unwrap() }).await;
}

/// A pod's TLS, a data plane's connector to it, and a listener for it.
async fn secured_pod() -> (PodTls, SslConnector, TcpListener) {
    let authority = Authority::new("workloads");
    let tls = PodTls::new(&PodCredentials {
        certificate: authority.issue(&["127.0.0.1", PODS]),
        authorities: authority.pem(),
        trust_domain: TRUST.to_owned(),
    })
    .unwrap();
    let plane = data_plane(
        &authority.issue(&["data-plane", PLANE]),
        &[authority.pem()],
        PODS,
    )
    .unwrap();
    (tls, plane, TcpListener::bind("127.0.0.1:0").await.unwrap())
}

/// A data plane's connection to the pod at `address`, its handshake done, nothing sent.
async fn secure(address: SocketAddr, plane: &SslConnector) -> SslStream<TcpStream> {
    let mut configured = plane.configure().unwrap();
    configured.set_verify_hostname(false);
    let socket = TcpStream::connect(address).await.unwrap();
    tokio_boring::connect(configured, "127.0.0.1", socket)
        .await
        .unwrap()
}

/// How long `stream` stayed open, from `started`, sending nothing more, until the pod let it
/// go; at most [`WATCHED`].
async fn held(mut stream: impl AsyncRead + Unpin, started: std::time::Instant) -> Duration {
    let mut rest = Vec::new();
    let ended = tokio::time::timeout(WATCHED, stream.read_to_end(&mut rest)).await;
    assert!(ended.is_ok(), "not let go of");
    started.elapsed()
}

/// Served with TLS, a caller that sends no preface, or only part of it, is let go of once a
/// caller's own time has passed from its accept, and refused for its preface.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn served_with_tls_a_caller_short_of_its_preface_is_let_go_of_within_a_second() {
    let (tls, plane, listener) = secured_pod().await;
    let address = listener.local_addr().unwrap();
    let handshakes = Handshakes::new();
    let (telling, mut told) = mpsc::unbounded_channel();
    tokio::spawn(serve_pinged(
        listener,
        watch::channel(Arc::new(tls)).1,
        Listening {
            handshakes: Arc::clone(&handshakes),
            connections: Connections::secured(None, || 0),
        },
        unwatched(),
        Uncalled,
        move |refused: Refused| {
            let _ = telling.send(refused.refusal.why);
        },
        std::future::pending(),
        SOON,
    ));
    for sent in [0, 10] {
        let started = std::time::Instant::now();
        let mut stream = secure(address, &plane).await;
        stream.write_all(&PREFACE[..sent]).await.unwrap();
        stream.flush().await.unwrap();
        let held = held(stream, started).await;
        assert!(held >= CALL_TIMEOUT, "{sent}: let go of after {held:?}");
    }
    // The first told at once; the second held with its minute, counted.
    let first = tokio::time::timeout(WATCHED, told.recv()).await;
    assert_eq!(first, Ok(Some(Why::Preface)));
    let counted = tokio::time::timeout(WATCHED, async {
        while handshakes.refused(Why::Preface) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    assert!(
        counted.await.is_ok(),
        "{}",
        handshakes.refused(Why::Preface)
    );
}

/// `stream`, HTTP/2 opened on it as a caller opens it: its preface and its settings sent.
async fn opened<T: AsyncWrite + Unpin>(mut stream: T) -> T {
    stream.write_all(PREFACE).await.unwrap();
    stream.write_all(&header(0, SETTINGS, 0)).await.unwrap();
    stream.flush().await.unwrap();
    stream
}

/// Waits until `met`, at most [`WATCHED`]: `what` it waited for, if it never was.
async fn until(what: &str, met: impl Fn() -> bool) {
    let waited = tokio::time::timeout(WATCHED, async {
        while !met() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    assert!(waited.await.is_ok(), "never: {what}");
}

/// Served with TLS, a pod holds the most data planes' connections and refuses the next
/// once its handshake has said what it is, `full`, with no wait for its preface, counted
/// and told; the one held is not ended for it, a pod's own connection is taken all the
/// same, and the place of one that ends is the next data plane's (#858).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn served_with_tls_one_past_its_kinds_most_is_refused_and_the_stores_own_taken() {
    let (tls, plane, listener) = secured_pod().await;
    let pod = tls.connector().clone();
    let address = listener.local_addr().unwrap();
    let counts = Listening {
        handshakes: Handshakes::new(),
        connections: Connections::with(true, 1, || 1),
    };
    let (handshakes, connections) = (
        Arc::clone(&counts.handshakes),
        Arc::clone(&counts.connections),
    );
    let (telling, mut told) = mpsc::unbounded_channel();
    tokio::spawn(serve(
        listener,
        watch::channel(Arc::new(tls)).1,
        counts,
        unwatched(),
        Uncalled,
        move |refused: Refused| {
            let _ = telling.send((refused.refusal.why, refused.to_string()));
        },
        std::future::pending(),
    ));
    let first = opened(secure(address, &plane).await).await;
    until("the first held", || connections.held(Kind::DataPlane) == 1).await;
    // One past the most: closed at once, having sent no preface.
    let started = std::time::Instant::now();
    let refused = held(secure(address, &plane).await, started).await;
    assert!(
        refused < CALL_TIMEOUT,
        "waited for its preface: {refused:?}"
    );
    let said = tokio::time::timeout(WATCHED, told.recv()).await;
    let full = "the most data planes' connections are held, 1".to_owned();
    assert_eq!(said, Ok(Some((Why::Full, full))));
    assert_eq!(handshakes.refused(Why::Full), 1);
    assert_eq!(connections.held(Kind::DataPlane), 1, "one held was ended");
    // Data planes at their most keep none of the store's own out.
    let _own = opened(secure(address, &pod).await).await;
    until("a pod's held", || connections.held(Kind::Store) == 1).await;
    drop(first);
    until("the first's place back", || {
        connections.held(Kind::DataPlane) == 0
    })
    .await;
    let _next = opened(secure(address, &plane).await).await;
    until("the next held", || connections.held(Kind::DataPlane) == 1).await;
    assert_eq!(handshakes.refused(Why::Full), 1);
}

/// Served plain, a pod holds its most connections, whoever they are from, and closes the
/// next at once, counted and told; none held is ended for it, and the place of one that
/// ends is the next caller's (#858).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn served_plain_one_past_its_most_is_closed_at_once() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let counts = Listening {
        handshakes: Handshakes::new(),
        connections: Connections::with(false, 1, || 1),
    };
    let (handshakes, connections) = (
        Arc::clone(&counts.handshakes),
        Arc::clone(&counts.connections),
    );
    let (telling, mut told) = mpsc::unbounded_channel();
    tokio::spawn(serve_plain(
        listener,
        counts,
        unwatched(),
        Uncalled,
        move |refused: Refused| {
            let _ = telling.send((refused.refusal.why, refused.to_string()));
        },
        std::future::pending(),
    ));
    let dial = || async { TcpStream::connect(address).await.unwrap() };
    let first = opened(dial().await).await;
    let _second = opened(dial().await).await;
    until("two held", || connections.held(Kind::Any) == 2).await;
    let started = std::time::Instant::now();
    let refused = held(dial().await, started).await;
    assert!(refused < CALL_TIMEOUT, "not closed at once: {refused:?}");
    let said = tokio::time::timeout(WATCHED, told.recv()).await;
    let full = "the most connections are held, 2".to_owned();
    assert_eq!(said, Ok(Some((Why::Full, full))));
    assert_eq!(handshakes.refused(Why::Full), 1);
    assert_eq!(connections.held(Kind::Any), 2, "one held was ended");
    drop(first);
    until("the first's place back", || {
        connections.held(Kind::Any) == 1
    })
    .await;
    let _next = opened(dial().await).await;
    until("the next held", || connections.held(Kind::Any) == 2).await;
    assert_eq!(handshakes.refused(Why::Full), 1);
}

/// Served plain, a caller that sends no preface, or only part of it, is let go of once a
/// caller's own time has passed from its accept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn served_plain_a_caller_short_of_its_preface_is_let_go_of_within_a_second() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(serve_plain_pinged(
        listener,
        Listening::plain(None, || 0),
        unwatched(),
        Uncalled,
        |_refused| {},
        std::future::pending(),
        SOON,
    ));
    for sent in [0, 10] {
        let started = std::time::Instant::now();
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(&PREFACE[..sent]).await.unwrap();
        let held = held(stream, started).await;
        assert!(held >= CALL_TIMEOUT, "{sent}: let go of after {held:?}");
    }
}

/// Told to stop, a pod's server ends with no wait on a caller that has sent no preface,
/// which hyper's would have waited on for good; served with TLS and plain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_waits_on_no_caller_short_of_its_preface() {
    let (tls, plane, listener) = secured_pod().await;
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let serving = tokio::spawn(serve_pinged(
        listener,
        watch::channel(Arc::new(tls)).1,
        Listening::secured(None, || 0),
        unwatched(),
        Uncalled,
        |_refused| {},
        async {
            let _ = stopped.await;
        },
        SOON,
    ));
    let _silent = secure(address, &plane).await;
    let _ = stop.send(());
    let ended = tokio::time::timeout(WATCHED, serving).await;
    assert!(ended.is_ok(), "served on with TLS");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let serving = tokio::spawn(serve_plain_pinged(
        listener,
        Listening::plain(None, || 0),
        unwatched(),
        Uncalled,
        |_refused| {},
        async {
            let _ = stopped.await;
        },
        SOON,
    ));
    let _silent = TcpStream::connect(address).await.unwrap();
    // Taken before the stop.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = stop.send(());
    let ended = tokio::time::timeout(WATCHED, serving).await;
    assert!(ended.is_ok(), "served on plain");
}

/// HTTP/2's HEADERS frame type and its flag for a header block that ends with it.
const HEADERS: u8 = 0x1;
const END_HEADERS: u8 = 0x4;

/// A service that answers nothing: each request is held for good, as a pod holds a peer's
/// stream that it reads until its next message.
#[derive(Clone)]
struct Unanswering;

impl NamedService for Unanswering {
    const NAME: &'static str = "edgerush.test.v1.Unanswering";
}

impl tower_service::Service<http::Request<tonic::body::Body>> for Unanswering {
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        Box::pin(async move {
            let _held = request;
            std::future::pending().await
        })
    }
}

/// Opens HTTP/2 on `stream`: its preface and an empty SETTINGS frame.
async fn open(stream: &mut (impl AsyncWrite + Unpin)) {
    stream.write_all(PREFACE).await.unwrap();
    stream.write_all(&header(0, SETTINGS, 0)).await.unwrap();
    stream.flush().await.unwrap();
}

/// A pod's server told to stop by what is returned with it.
type Serving = (
    oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<Option<Left>, tonic::transport::Error>>,
);

/// A pod serving `service` plain at the address given with it, pinging as a pod does: too
/// late for a ping unanswered to be what ends a connection here.
async fn plain_pod<S>(service: S) -> (SocketAddr, Serving)
where
    S: tower_service::Service<
            http::Request<tonic::body::Body>,
            Response = http::Response<tonic::body::Body>,
            Error = Infallible,
        > + NamedService
        + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let serving = tokio::spawn(serve_plain_pinged(
        listener,
        Listening::plain(None, || 0),
        unwatched(),
        service,
        |_refused| {},
        async {
            let _ = stopped.await;
        },
        PINGS,
    ));
    (address, (stop, serving))
}

/// Tells `serving` to stop: the connections it did not wait for, and how long its stop
/// took, [`WATCHED`] at most.
async fn stopped((stop, serving): Serving) -> (Option<Left>, Duration) {
    let started = std::time::Instant::now();
    let _ = stop.send(());
    let left = tokio::time::timeout(WATCHED, serving)
        .await
        .expect("served on")
        .unwrap()
        .unwrap();
    (left, started.elapsed())
}

/// How long a connection taken has to reach the server before a stop.
const TAKEN: Duration = Duration::from_millis(200);

/// What a stop says it did not wait for with one connection held open.
const ONE_LEFT: Option<Left> = Some(Left {
    connections: 1,
    after: CALL_TIMEOUT,
});

/// Told to stop, a pod gives a caller that has opened HTTP/2 and answers nothing, as one
/// whose node is lost, a caller's own time to end its connection, and then waits for it no
/// longer, where it waited until its ping went unanswered, 40 s; served with TLS and plain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_gives_up_on_a_caller_that_answers_nothing() {
    let (tls, plane, listener) = secured_pod().await;
    let address = listener.local_addr().unwrap();
    let (stop, stopping) = oneshot::channel::<()>();
    let serving = tokio::spawn(serve_pinged(
        listener,
        watch::channel(Arc::new(tls)).1,
        Listening::secured(None, || 0),
        unwatched(),
        Uncalled,
        |_refused| {},
        async {
            let _ = stopping.await;
        },
        PINGS,
    ));
    let mut silent = secure(address, &plane).await;
    open(&mut silent).await;
    tokio::time::sleep(TAKEN).await;
    let (left, took) = stopped((stop, serving)).await;
    assert_eq!(left, ONE_LEFT, "with TLS");
    assert!(took >= CALL_TIMEOUT, "with TLS, given up after {took:?}");

    let (address, serving) = plain_pod(Uncalled).await;
    let mut silent = TcpStream::connect(address).await.unwrap();
    open(&mut silent).await;
    tokio::time::sleep(TAKEN).await;
    let (left, took) = stopped(serving).await;
    assert_eq!(left, ONE_LEFT, "plain");
    assert!(took >= CALL_TIMEOUT, "plain, given up after {took:?}");
}

/// Told to stop, a pod gives up alike on a caller that answers its settings and its pings
/// while it holds a stream it says nothing on, which no ping would ever have let go of: the
/// stop would have waited on it for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_gives_up_on_a_caller_that_holds_a_stream_open() {
    let (address, serving) = plain_pod(Unanswering).await;
    let mut holding = TcpStream::connect(address).await.unwrap();
    open(&mut holding).await;
    // A request on stream 1, its header block (RFC 7541) a POST over http to a path of
    // the service's, and no end to its body.
    let path = b"/edgerush.test.v1.Unanswering/Held";
    let block = [
        &[0x83, 0x86, 0x04, u8::try_from(path.len()).unwrap()][..],
        path,
    ]
    .concat();
    let mut head = header(u32::try_from(block.len()).unwrap(), HEADERS, END_HEADERS);
    head[8] = 1;
    holding.write_all(&head).await.unwrap();
    holding.write_all(&block).await.unwrap();
    holding.flush().await.unwrap();
    // It answers the pod's settings and pings from here on, the stop's own among them.
    let answering = tokio::spawn(async move {
        loop {
            let mut head = [0_u8; 9];
            if holding.read_exact(&mut head).await.is_err() {
                return;
            }
            let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
            let mut payload = vec![0_u8; usize::try_from(length).unwrap()];
            if holding.read_exact(&mut payload).await.is_err() {
                return;
            }
            let answer = match (head[3], head[4] & ACK) {
                (SETTINGS, 0) => header(0, SETTINGS, ACK).to_vec(),
                (PING, 0) => [&header(8, PING, ACK)[..], &payload].concat(),
                _ => continue,
            };
            holding.write_all(&answer).await.unwrap();
            holding.flush().await.unwrap();
        }
    });
    tokio::time::sleep(TAKEN).await;
    let (left, took) = stopped(serving).await;
    assert_eq!(left, ONE_LEFT);
    assert!(took >= CALL_TIMEOUT, "given up after {took:?}");
    answering.abort();
}

/// Told to stop, a pod still waits for a caller that answers: its connection ends as the
/// caller answers the stop's ping, and the pod has given up on none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_waits_for_a_caller_that_answers() {
    let (address, serving) = plain_pod(Uncalled).await;
    let stream = TcpStream::connect(address).await.unwrap();
    let live = tokio::spawn(caller(stream, true));
    tokio::time::sleep(TAKEN).await;
    let (left, took) = stopped(serving).await;
    assert_eq!(left, None, "given up on after {took:?}");
    let seen = live.await.unwrap();
    assert!(seen.ended, "{seen:?}");
}

/// A service that tells where each request's caller is, as its connection told it, and
/// answers nothing.
#[derive(Clone)]
struct Seeing(mpsc::UnboundedSender<Option<SocketAddr>>);

impl NamedService for Seeing {
    const NAME: &'static str = "edgerush.test.v1.Seeing";
}

impl tower_service::Service<http::Request<tonic::body::Body>> for Seeing {
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        let _gone = self.0.send(peer(request.extensions()));
        std::future::ready(Ok(http::Response::new(tonic::body::Body::empty())))
    }
}

/// Opens HTTP/2 on `stream` and sends a request on its stream 1: a POST over http to a
/// path of [`Seeing`]'s (RFC 7541), its body not ended.
async fn ask(stream: &mut (impl AsyncWrite + Unpin)) {
    open(stream).await;
    let path = b"/edgerush.test.v1.Seeing/Seen";
    let block = [
        &[0x83, 0x86, 0x04, u8::try_from(path.len()).unwrap()][..],
        path,
    ]
    .concat();
    let mut head = header(u32::try_from(block.len()).unwrap(), HEADERS, END_HEADERS);
    head[8] = 1;
    stream.write_all(&head).await.unwrap();
    stream.write_all(&block).await.unwrap();
    stream.flush().await.unwrap();
}

/// Served with TLS or plain, a request is told the address its caller's connection came
/// from: what the pod says of a message it refuses names it (#867).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_is_told_where_its_callers_connection_came_from() {
    let (seeing, mut seen) = mpsc::unbounded_channel();
    let (tls, plane, listener) = secured_pod().await;
    let address = listener.local_addr().unwrap();
    tokio::spawn(serve_pinged(
        listener,
        watch::channel(Arc::new(tls)).1,
        Listening::secured(None, || 0),
        unwatched(),
        Seeing(seeing.clone()),
        |_: Refused| {},
        std::future::pending(),
        PINGS,
    ));
    let mut secured = secure(address, &plane).await;
    let from = secured.get_ref().local_addr().unwrap();
    ask(&mut secured).await;
    let told = tokio::time::timeout(WATCHED, seen.recv()).await;
    assert_eq!(told, Ok(Some(Some(from))), "served with TLS");

    let (address, _serving) = plain_pod(Seeing(seeing)).await;
    let mut plain = TcpStream::connect(address).await.unwrap();
    let from = plain.local_addr().unwrap();
    ask(&mut plain).await;
    let told = tokio::time::timeout(WATCHED, seen.recv()).await;
    assert_eq!(told, Ok(Some(Some(from))), "served plain");
}

/// How long a write waits here before its connection is let go of: short, so that a test
/// takes seconds.
const STALLED: Duration = Duration::from_millis(500);

/// How long a caller that reads is watched beside one that does not: several times
/// [`STALLED`].
const READING: Duration = Duration::from_secs(3);

/// PINGs sent at a time, each answered with one of the pod's own.
const PINGS_AT_ONCE: usize = 1_000;

/// [`PINGS_AT_ONCE`] PING frames.
fn pings() -> Vec<u8> {
    let ping = [&header(8, PING, 0)[..], &[0; 8]].concat();
    ping.repeat(PINGS_AT_ONCE)
}

/// A caller that opens HTTP/2 on `stream` and sends PINGs, reading none of their answers,
/// until the pod reads no more of them: its socket full of answers, it stops reading too.
/// The stream, left unread.
async fn flooded<T: AsyncRead + AsyncWrite + Unpin>(mut stream: T) -> T {
    open(&mut stream).await;
    let pings = pings();
    tokio::time::timeout(Duration::from_secs(60), async {
        while tokio::time::timeout(Duration::from_secs(1), stream.write_all(&pings))
            .await
            .is_ok_and(|written| written.is_ok())
        {}
    })
    .await
    .expect("the pod read on");
    stream
}

/// A caller that opens HTTP/2 on `stream` and sends PINGs for [`READING`], reading all their
/// answers as they come: whether the pod kept it all the while.
async fn flooding_and_reading<T>(stream: T) -> bool
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reading, mut writing) = tokio::io::split(stream);
    open(&mut writing).await;
    let read = tokio::spawn(async move {
        let mut buf = vec![0; 64 * 1024];
        while reading.read(&mut buf).await.is_ok_and(|read| read != 0) {}
    });
    let pings = pings();
    let started = std::time::Instant::now();
    while started.elapsed() < READING {
        let written = tokio::time::timeout(Duration::from_secs(5), writing.write_all(&pings)).await;
        if !written.is_ok_and(|written| written.is_ok()) {
            return false;
        }
    }
    !read.is_finished()
}

/// A listener's stalls with [`STALLED`] for a write, and what they tell.
fn told_stalls() -> (Arc<Stalls>, mpsc::UnboundedReceiver<Stalled>) {
    let (said, told) = mpsc::unbounded_channel();
    let stalls = Stalls::new(STALLED, move |stalled| {
        let _ = said.send(stalled);
    });
    (stalls, told)
}

/// The connection from `peer`, as `caller`, let go of once, as `stalls` count and tell.
async fn let_go_of_once(
    stalls: &Stalls,
    told: &mut mpsc::UnboundedReceiver<Stalled>,
    peer: SocketAddr,
    caller: Option<&str>,
) {
    let stalled = tokio::time::timeout(Duration::from_secs(10), told.recv())
        .await
        .expect("not let go of")
        .unwrap();
    assert_eq!(
        stalled,
        Stalled {
            peer,
            caller: caller.map(Arc::from),
            stalled: 1,
            within: STALLED,
        }
    );
    assert_eq!(stalls.stalled(), 1);
    assert!(told.try_recv().is_err(), "told of more");
}

/// Served with TLS, a data plane that reads nothing, its socket full of the pod's answers, is
/// let go of once a write has waited its time, counted and told as a data plane; one that
/// reads all it is sent is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn served_with_tls_a_caller_that_reads_nothing_is_let_go_of() {
    let (tls, plane, listener) = secured_pod().await;
    let address = listener.local_addr().unwrap();
    let (stalls, mut told) = told_stalls();
    tokio::spawn(serve(
        listener,
        watch::channel(Arc::new(tls)).1,
        Listening::secured(None, || 0),
        Arc::clone(&stalls),
        Uncalled,
        |_refused| {},
        std::future::pending(),
    ));
    let (unread, read) = (secure(address, &plane).await, secure(address, &plane).await);
    let peer = unread.get_ref().local_addr().unwrap();
    let (unread, kept) = tokio::join!(flooded(unread), flooding_and_reading(read));
    assert!(kept, "the caller that reads was let go of");
    let_go_of_once(&stalls, &mut told, peer, Some("a data plane")).await;
    held(unread, std::time::Instant::now()).await;
}

/// Served plain, a caller that reads nothing, its socket full of the pod's answers, is let go
/// of once a write has waited its time, counted and told with no caller; one that reads all
/// it is sent is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn served_plain_a_caller_that_reads_nothing_is_let_go_of() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stalls, mut told) = told_stalls();
    tokio::spawn(serve_plain(
        listener,
        Listening::plain(None, || 0),
        Arc::clone(&stalls),
        Uncalled,
        |_refused| {},
        std::future::pending(),
    ));
    let dial = || async { TcpStream::connect(address).await.unwrap() };
    let (unread, read) = (dial().await, dial().await);
    let peer = unread.local_addr().unwrap();
    let (unread, kept) = tokio::join!(flooded(unread), flooding_and_reading(read));
    assert!(kept, "the caller that reads was let go of");
    let_go_of_once(&stalls, &mut told, peer, None).await;
    held(unread, std::time::Instant::now()).await;
}
