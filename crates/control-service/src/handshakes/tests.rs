use super::*;
use crate::preface::PREFACE;
use crate::{Credentials, SslConnector, acceptor, acceptor_of, connector};
use boring::ssl::{SslMethod, SslVerifyMode, SslVersion};
use edgerush_certificates::testing::Authority;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Long enough for anything a test waits on to happen on a loaded machine.
const WAIT: Duration = Duration::from_secs(10);

/// The name the listener's certificate carries, as a caller checks it.
const NAME: &str = "control.test";

fn credentials(authority: &Authority, names: &[&str]) -> Credentials {
    Credentials {
        certificate: authority.issue(names),
        authorities: authority.pem(),
    }
}

/// How a listener of `authority`'s secures its connections.
fn served(authority: &Authority) -> SslAcceptor {
    acceptor(&credentials(authority, &[NAME])).unwrap()
}

/// A listener taking handshakes on a port of its own, and what came of them.
struct Listening {
    address: SocketAddr,
    handshakes: Arc<Handshakes>,
    /// The refusals told.
    refused: mpsc::UnboundedReceiver<Refused>,
    /// Each connection secured, its preface come, held so that it stays open.
    secured: mpsc::UnboundedReceiver<Prefaced<SslStream<TcpStream>>>,
    _tls: watch::Sender<Arc<SslAcceptor>>,
    accepting: JoinHandle<()>,
}

impl Listening {
    /// `most` at once, each given `within`, each secured connection handed on once its
    /// preface has come, or refused, as soon as it is secured, with why where `refuse` gives
    /// one.
    async fn start(
        authority: &Authority,
        most: usize,
        within: Duration,
        refuse: Option<&'static str>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Self::on(listener, served(authority), most, within, refuse)
    }

    fn on(
        listener: TcpListener,
        acceptor: SslAcceptor,
        most: usize,
        within: Duration,
        refuse: Option<&'static str>,
    ) -> Self {
        let address = listener.local_addr().unwrap();
        let (tls, accepting_with) = watch::channel(Arc::new(acceptor));
        let handshakes = Handshakes::of(most);
        let (refusing, refused) = mpsc::unbounded_channel();
        let (securing, secured) = mpsc::unbounded_channel();
        let accepting = tokio::spawn(accept(
            listener,
            accepting_with,
            within,
            Arc::clone(&handshakes),
            Arc::new(move |refused| {
                let _ = refusing.send(refused);
            }),
            move |_: &SslAcceptor, _: &SslRef| match refuse {
                Some(why) => Err(Refusal::new(Why::Id, why)),
                None => Ok(()),
            },
            move |stream, (), _peer| {
                let _ = securing.send(stream);
                async {}
            },
        ));
        Self {
            address,
            handshakes,
            refused,
            secured,
            _tls: tls,
            accepting,
        }
    }

    /// The next refusal told, within a few seconds.
    async fn refusal(&mut self) -> Refused {
        tokio::time::timeout(WAIT, self.refused.recv())
            .await
            .expect("nothing refused")
            .unwrap()
    }

    /// Waits until `refused` connections have been refused for `why`, within a few seconds.
    async fn counted(&self, why: Why, refused: u64) {
        let counted = tokio::time::timeout(WAIT, async {
            while self.handshakes.refused(why) < refused {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        assert!(
            counted.await.is_ok(),
            "{} refused for {why:?}, not {refused}",
            self.handshakes.refused(why)
        );
        assert_eq!(self.handshakes.refused(why), refused, "{why:?}");
    }

    /// Waits until `under_way` connections are under way, within a few seconds.
    async fn under_way(&self, under_way: usize) {
        let waited = tokio::time::timeout(WAIT, async {
            while self.handshakes.under_way() != under_way {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        assert!(
            waited.await.is_ok(),
            "{} under way, not {under_way}",
            self.handshakes.under_way()
        );
    }
}

impl Drop for Listening {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

/// How a caller of `authority`'s dials.
fn caller(authority: &Authority) -> SslConnector {
    connector(&credentials(authority, &["data-plane"])).unwrap()
}

/// A caller dialling `address` with `tls`, finishing its handshake and sending HTTP/2's
/// preface, as every caller does.
async fn dial(address: SocketAddr, tls: SslConnector) -> SslStream<TcpStream> {
    let mut secured = secure(address, tls).await;
    secured.write_all(PREFACE).await.unwrap();
    secured.flush().await.unwrap();
    secured
}

/// A caller dialling `address` with `tls` and finishing its handshake, nothing more.
async fn secure(address: SocketAddr, tls: SslConnector) -> SslStream<TcpStream> {
    let socket = TcpStream::connect(address).await.unwrap();
    let configured = tls.configure().unwrap();
    tokio_boring::connect(configured, NAME, socket)
        .await
        .unwrap()
}

/// A caller dialling `address` with `tls`, whatever comes of its handshake: its connection,
/// should its side of the handshake be done, to be held open.
async fn try_dial(address: SocketAddr, tls: SslConnector) -> Option<SslStream<TcpStream>> {
    let socket = TcpStream::connect(address).await.unwrap();
    let configured = tls.configure().unwrap();
    tokio_boring::connect(configured, NAME, socket).await.ok()
}

/// A caller that trusts any listener, shows no certificate and speaks TLS up to `most`.
fn anonymous(most: SslVersion) -> SslConnector {
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    builder.set_verify(SslVerifyMode::NONE);
    builder.set_max_proto_version(Some(most)).unwrap();
    builder.build()
}

#[test]
fn the_backlog_is_512_a_cpu_at_most_512_and_at_least_64() {
    let cpus = |time| {
        Some(Quota {
            time,
            period: 100_000,
        })
    };
    assert_eq!(backlog(None), 512);
    assert_eq!(backlog(cpus(400_000)), 512);
    assert_eq!(backlog(cpus(100_000)), 512);
    assert_eq!(backlog(cpus(50_000)), 256);
    assert_eq!(backlog(cpus(25_000)), 128);
    assert_eq!(backlog(cpus(12_500)), 64);
    assert_eq!(backlog(cpus(5_000)), 64);
    assert_eq!(backlog(cpus(0)), 64);
    // Another period, the same share of a CPU.
    let time = Quota {
        time: 12_500,
        period: 50_000,
    };
    assert_eq!(backlog(Some(time)), 128);
}

#[tokio::test]
async fn a_listener_is_bound_as_asked_and_takes_connections() {
    let listener = listen("127.0.0.1:0".parse().unwrap(), 64).unwrap();
    let listener = TcpListener::from_std(listener).unwrap();
    let address = listener.local_addr().unwrap();
    let authority = Authority::new("stream");
    let mut listening = Listening::on(listener, served(&authority), MOST, WAIT, None);
    let _secured = dial(address, caller(&authority)).await;
    assert!(listening.secured.recv().await.is_some());
}

/// A caller that never finishes its handshake is refused once its time is up, and its place
/// freed.
#[tokio::test]
async fn a_handshake_not_finished_in_time_is_refused_then() {
    let authority = Authority::new("stream");
    let within = Duration::from_millis(200);
    let mut listening = Listening::start(&authority, MOST, within, None).await;
    let started = std::time::Instant::now();
    let _silent = TcpStream::connect(listening.address).await.unwrap();
    let told = listening.refusal().await;
    assert_eq!(
        told.refusal,
        Refusal::new(Why::TimedOut, "the handshake took too long")
    );
    assert_eq!(told.refused, 1);
    assert_eq!(listening.handshakes.refused(Why::TimedOut), 1);
    assert!(started.elapsed() >= within, "{:?}", started.elapsed());
    listening.under_way(0).await;
}

/// One caller silent in its handshake keeps none of the others waiting.
#[tokio::test]
async fn a_slow_handshake_holds_up_no_other() {
    let authority = Authority::new("stream");
    let mut listening = Listening::start(&authority, MOST, WAIT * 6, None).await;
    let _silent = TcpStream::connect(listening.address).await.unwrap();
    listening.under_way(1).await;
    let dialled = tokio::time::timeout(WAIT, dial(listening.address, caller(&authority))).await;
    assert!(dialled.is_ok(), "a caller waited on a silent one");
    assert!(listening.secured.recv().await.is_some());
}

/// With the most under way, the next connection is not taken: it waits in the backlog,
/// counted as a pause, and is taken once one of them ends.
#[tokio::test]
async fn past_the_most_under_way_the_next_waits_until_one_ends() {
    let authority = Authority::new("stream");
    let mut listening = Listening::start(&authority, 2, WAIT * 6, None).await;
    let first = TcpStream::connect(listening.address).await.unwrap();
    let _second = TcpStream::connect(listening.address).await.unwrap();
    listening.under_way(2).await;
    let mut dialled = tokio::spawn(dial(listening.address, caller(&authority)));
    let waited = tokio::time::timeout(Duration::from_millis(300), &mut dialled).await;
    assert!(waited.is_err(), "a third was taken with two under way");
    assert_eq!(listening.handshakes.under_way(), 2);
    assert!(listening.handshakes.paused() >= 1);
    // One ends: its place goes to the one waiting.
    drop(first);
    let _secured = tokio::time::timeout(WAIT, dialled)
        .await
        .expect("the one waiting was not taken once a place freed")
        .unwrap();
    assert_eq!(listening.refusal().await.refusal.why, Why::Closed);
    assert!(listening.secured.recv().await.is_some());
}

/// Connections waiting to be taken are taken one a turn: every other task ready has its
/// turn between two, so that a flood of new connections delays the streams already served
/// by no more than one's first step.
#[tokio::test]
async fn one_connection_is_taken_a_turn() {
    let authority = Authority::new("stream");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    // All waiting in the backlog before the first is taken.
    let waiting: Vec<std::net::TcpStream> = (0..20)
        .map(|_| std::net::TcpStream::connect(address).unwrap())
        .collect();
    let listening = Listening::on(listener, served(&authority), MOST, WAIT * 6, None);
    let mut seen = vec![listening.handshakes.under_way()];
    while seen.last() != Some(&waiting.len()) && seen.len() < 10_000 {
        tokio::task::yield_now().await;
        seen.push(listening.handshakes.under_way());
    }
    assert_eq!(seen.last(), Some(&waiting.len()), "not all taken: {seen:?}");
    let most = seen.windows(2).map(|turn| turn[1] - turn[0]).max();
    assert_eq!(most, Some(1), "taken between two turns: {seen:?}");
}

/// A connection secured but not handed on, its caller one the listener does not serve, is
/// refused with why, and its place freed.
#[tokio::test]
async fn a_connection_refused_once_secured_is_said_and_frees_its_place() {
    let authority = Authority::new("stream");
    let mut listening = Listening::start(&authority, MOST, WAIT, Some("not served")).await;
    let _refused = dial(listening.address, caller(&authority)).await;
    assert_eq!(
        listening.refusal().await.refusal,
        Refusal::new(Why::Id, "not served")
    );
    listening.under_way(0).await;
}

/// A caller secured that sends no HTTP/2 preface, or only part of it, keeps its place until
/// its time from accept is up, and is then refused for its preface and let go of (#852).
#[tokio::test]
async fn a_caller_secured_but_short_of_its_preface_is_refused_once_its_time_is_up() {
    let authority = Authority::new("stream");
    let within = Duration::from_millis(500);
    let mut listening = Listening::start(&authority, MOST, within, None).await;
    for sent in [0, 10] {
        let started = std::time::Instant::now();
        let mut secured = secure(listening.address, caller(&authority)).await;
        secured.write_all(&PREFACE[..sent]).await.unwrap();
        secured.flush().await.unwrap();
        // Secured, and still in its place.
        listening.under_way(1).await;
        listening
            .counted(Why::Preface, if sent == 0 { 1 } else { 2 })
            .await;
        assert!(
            started.elapsed() >= within,
            "{sent}: {:?}",
            started.elapsed()
        );
        listening.under_way(0).await;
        // Let go of: what it reads ends.
        let mut rest = Vec::new();
        let ended = tokio::time::timeout(WAIT, secured.read_to_end(&mut rest)).await;
        assert!(ended.is_ok(), "{sent}: not let go of");
        assert!(listening.secured.try_recv().is_err(), "{sent}: handed on");
    }
    // The first told at once, the second held with its minute.
    assert_eq!(
        listening.refusal().await.refusal,
        Refusal::new(Why::Preface, "its HTTP/2 preface did not come in time")
    );
    assert_eq!(listening.handshakes.refused(Why::TimedOut), 0);
}

/// A handshake's time runs from accept: a caller slow to its TLS has only what is left of
/// it for its preface.
#[tokio::test]
async fn the_preface_has_only_what_is_left_of_its_time_from_accept() {
    let authority = Authority::new("stream");
    let within = Duration::from_millis(1_000);
    let mut listening = Listening::start(&authority, MOST, within, None).await;
    let socket = TcpStream::connect(listening.address).await.unwrap();
    tokio::time::sleep(within * 6 / 10).await;
    let configured = caller(&authority).configure().unwrap();
    let mut secured = tokio_boring::connect(configured, NAME, socket)
        .await
        .unwrap();
    // Within its time from its TLS's end, past it from its accept.
    tokio::time::sleep(within * 6 / 10).await;
    let _late = secured.write_all(PREFACE).await;
    assert_eq!(listening.refusal().await.refusal.why, Why::Preface);
    assert!(listening.secured.try_recv().is_err(), "handed on");
}

/// A connection handed on gives the preface first, then what its caller sent after it.
#[tokio::test]
async fn a_connection_handed_on_gives_its_preface_then_what_followed() {
    let authority = Authority::new("stream");
    let mut listening = Listening::start(&authority, MOST, WAIT, None).await;
    let mut secured = secure(listening.address, caller(&authority)).await;
    secured
        .write_all(&[&PREFACE[..], b"after"].concat())
        .await
        .unwrap();
    secured.flush().await.unwrap();
    let mut handed = tokio::time::timeout(WAIT, listening.secured.recv())
        .await
        .unwrap()
        .unwrap();
    let mut read = [0; PREFACE.len() + 5];
    tokio::time::timeout(WAIT, handed.read_exact(&mut read))
        .await
        .expect("not given all that was sent")
        .unwrap();
    assert_eq!(read[..], [&PREFACE[..], b"after"].concat());
}

/// What is not the preface is handed on as soon as it shows it, for the server to refuse as
/// it would have: no wait, and no refusal counted.
#[tokio::test]
async fn what_is_not_the_preface_is_handed_on_at_once() {
    let authority = Authority::new("stream");
    let mut listening = Listening::start(&authority, MOST, WAIT * 6, None).await;
    let mut secured = secure(listening.address, caller(&authority)).await;
    secured.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
    secured.flush().await.unwrap();
    let mut handed = tokio::time::timeout(WAIT, listening.secured.recv())
        .await
        .expect("waited on what was not the preface")
        .unwrap();
    let mut read = [0; 16];
    tokio::time::timeout(WAIT, handed.read_exact(&mut read))
        .await
        .expect("not given all that was sent")
        .unwrap();
    assert_eq!(&read, b"GET / HTTP/1.1\r\n");
    for why in Why::ALL {
        assert_eq!(listening.handshakes.refused(why), 0, "{why:?}");
    }
}

/// A caller that closes once secured, before its preface, is refused as closed.
#[tokio::test]
async fn a_caller_that_closes_before_its_preface_is_refused_as_closed() {
    let authority = Authority::new("stream");
    let mut listening = Listening::start(&authority, MOST, WAIT * 6, None).await;
    let secured = secure(listening.address, caller(&authority)).await;
    listening.under_way(1).await;
    drop(secured);
    assert_eq!(
        listening.refusal().await.refusal,
        Refusal::new(Why::Closed, "closed before its HTTP/2 preface")
    );
    listening.under_way(0).await;
}

/// A caller the listener does not take is refused as soon as it is secured, not once its
/// time for a preface it may never send is up.
#[tokio::test]
async fn a_caller_not_taken_is_refused_with_no_wait_for_its_preface() {
    let authority = Authority::new("stream");
    let within = WAIT * 6;
    let mut listening = Listening::start(&authority, MOST, within, Some("not served")).await;
    let _silent = secure(listening.address, caller(&authority)).await;
    let told = tokio::time::timeout(WAIT, listening.refusal())
        .await
        .expect("refused only once its time was up");
    assert_eq!(told.refusal, Refusal::new(Why::Id, "not served"));
    listening.under_way(0).await;
}

/// The metrics say each listener's handshakes under way and its pauses, labelled as given.
#[test]
fn each_listeners_handshakes_are_shown() {
    let stream = Handshakes::of(MOST);
    let peers = Handshakes::of(MOST);
    stream.paused.store(3, Ordering::Relaxed);
    peers.under_way.store(2, Ordering::Relaxed);
    stream.refused[Why::TimedOut.index()].store(4, Ordering::Relaxed);
    peers.refused[Why::Id.index()].store(5, Ordering::Relaxed);
    peers.refused[Why::Preface.index()].store(6, Ordering::Relaxed);
    let of_stream: &[(&str, &str)] = &[("listener", "stream")];
    let of_peers: &[(&str, &str)] = &[("listener", "peers")];
    let shown = exposition(
        "edgerush_test",
        &[(of_stream, &*stream), (of_peers, &*peers)],
    );
    assert!(
        shown.contains("# TYPE edgerush_test_handshakes gauge\n"),
        "{shown}"
    );
    assert!(
        shown.contains("edgerush_test_handshakes{listener=\"stream\"} 0\n"),
        "{shown}"
    );
    assert!(
        shown.contains("edgerush_test_handshakes{listener=\"peers\"} 2\n"),
        "{shown}"
    );
    assert!(
        shown.contains("# TYPE edgerush_test_accept_paused_total counter\n"),
        "{shown}"
    );
    assert!(
        shown.contains("edgerush_test_accept_paused_total{listener=\"stream\"} 3\n"),
        "{shown}"
    );
    assert!(
        shown.contains("edgerush_test_accept_paused_total{listener=\"peers\"} 0\n"),
        "{shown}"
    );
    assert!(
        shown.contains("# TYPE edgerush_test_handshakes_refused_total counter\n"),
        "{shown}"
    );
    for (listener, why, refused) in [
        ("stream", "timed_out", 4),
        ("stream", "id", 0),
        ("peers", "id", 5),
        ("peers", "closed", 0),
        ("peers", "preface", 6),
        ("stream", "preface", 0),
    ] {
        let sample = format!(
            "edgerush_test_handshakes_refused_total{{listener=\"{listener}\",why=\"{why}\"}} \
             {refused}\n"
        );
        assert!(shown.contains(&sample), "{sample}: {shown}");
    }
    let reasons = shown
        .matches("edgerush_test_handshakes_refused_total{")
        .count();
    assert_eq!(reasons, 2 * Why::ALL.len(), "{shown}");
}

/// Each connection refused is counted by why: its caller gone, not TLS 1.3, no certificate
/// or one not vouched for, an ID not taken. The first of each why is told at once, and the
/// next of it held.
#[tokio::test]
async fn each_refusal_is_counted_by_why() {
    let authority = Authority::new("stream");
    let mut listening = Listening::start(&authority, MOST, WAIT, None).await;
    let address = listening.address;
    // Gone before its hello.
    drop(TcpStream::connect(address).await.unwrap());
    listening.counted(Why::Closed, 1).await;
    // Gone as TLS has a caller go, saying so first: an alert, close_notify, its connection
    // held open.
    let mut said = TcpStream::connect(address).await.unwrap();
    said.write_all(&[21, 3, 3, 0, 2, 1, 0]).await.unwrap();
    listening.counted(Why::Closed, 2).await;
    // Not TLS.
    let mut plain = TcpStream::connect(address).await.unwrap();
    plain.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    listening.counted(Why::Tls, 1).await;
    // Not TLS 1.3.
    let _old = try_dial(address, anonymous(SslVersion::TLS1_2)).await;
    listening.counted(Why::Tls, 2).await;
    // Another authority's certificate.
    let other = Authority::new("other");
    let another_authoritys = Credentials {
        certificate: other.issue(&["data-plane"]),
        authorities: authority.pem(),
    };
    let _another = try_dial(address, connector(&another_authoritys).unwrap()).await;
    listening.counted(Why::Certificate, 1).await;
    // None.
    let _none = try_dial(address, anonymous(SslVersion::TLS1_3)).await;
    listening.counted(Why::Certificate, 2).await;
    for why in [Why::Closed, Why::Tls, Why::Certificate] {
        let told = listening.refusal().await;
        assert_eq!((told.refusal.why, told.refused), (why, 1));
    }
    assert!(
        listening.refused.try_recv().is_err(),
        "a second of a why told"
    );
    for (why, refused) in [(Why::TimedOut, 0), (Why::Id, 0)] {
        assert_eq!(listening.handshakes.refused(why), refused, "{why:?}");
    }
    drop((said, plain));
}

/// A listener that takes one ID alone refuses another's in the handshake, for its ID.
#[tokio::test]
async fn a_certificate_of_another_id_is_refused_for_its_id() {
    const OWN: &str = "spiffe://edge.test/ns/edge/sa/edgerush-controller-edge";
    const PLANE: &str = "spiffe://edge.test/ns/edge/sa/edgerush-proxy-web";
    let authority = Authority::new("stream");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let own = acceptor_of(&credentials(&authority, &[NAME]), OWN).unwrap();
    let mut listening = Listening::on(listener, own, MOST, WAIT, None);
    let plane = connector(&credentials(&authority, &["data-plane", PLANE])).unwrap();
    let _plane = try_dial(listening.address, plane).await;
    listening.counted(Why::Id, 1).await;
    assert_eq!(listening.refusal().await.refusal.why, Why::Id);
    let _own = dial(
        listening.address,
        connector(&credentials(&authority, &[OWN])).unwrap(),
    )
    .await;
    assert!(listening.secured.recv().await.is_some());
    assert_eq!(listening.handshakes.refused(Why::Certificate), 0);
}

/// The first refusal of a why is told at once; those after it within the minute are held,
/// and told together once the minute is up, the last with how many; each why apart.
#[test]
fn refusals_of_a_why_are_told_at_once_then_at_most_once_a_minute() {
    let start = Instant::now();
    let at = |seconds| start + Duration::from_secs(seconds);
    let peer = |port| SocketAddr::from(([10, 0, 0, 1], port));
    let closed = |said: &str| Refusal::new(Why::Closed, said);
    let refused = |said: &str, port, refused| Refused {
        refusal: closed(said),
        peer: peer(port),
        refused,
    };
    let mut tellings = Tellings::default();
    assert_eq!(
        tellings.refused(closed("first"), peer(1), at(0)),
        Telling::Now(refused("first", 1, 1))
    );
    // The next within the minute held, the first of them saying when they are due.
    assert_eq!(
        tellings.refused(closed("second"), peer(2), at(1)),
        Telling::Held(Some(at(60)))
    );
    assert_eq!(
        tellings.refused(closed("third"), peer(3), at(2)),
        Telling::Held(None)
    );
    // Another why apart.
    let timed_out = Refusal::new(Why::TimedOut, "too long");
    assert!(matches!(
        tellings.refused(timed_out, peer(4), at(3)),
        Telling::Now(Refused { refused: 1, .. })
    ));
    assert_eq!(tellings.due(Why::Closed, at(59)), None);
    assert_eq!(
        tellings.due(Why::Closed, at(60)),
        Some(refused("third", 3, 2))
    );
    assert_eq!(tellings.due(Why::Closed, at(60)), None);
    assert_eq!(tellings.due(Why::TimedOut, at(60)), None);
    // Held again, a minute from when the held were told.
    assert_eq!(
        tellings.refused(closed("fourth"), peer(5), at(61)),
        Telling::Held(Some(at(120)))
    );
    // One past the minute is told at once, with any held not yet told.
    assert_eq!(
        tellings.refused(closed("fifth"), peer(6), at(200)),
        Telling::Now(refused("fifth", 6, 2))
    );
    assert_eq!(tellings.due(Why::Closed, at(200)), None);
    assert_eq!(
        tellings.refused(closed("sixth"), peer(7), at(300)),
        Telling::Now(refused("sixth", 7, 1))
    );
}

/// Refusals held are told once their minute is up by the listener itself, with no later
/// refusal to tell them.
#[tokio::test(start_paused = true)]
async fn refusals_held_are_told_once_their_minute_is_up() {
    let handshakes = Handshakes::of(MOST);
    let (telling, mut told) = mpsc::unbounded_channel();
    let told_to: Arc<Told> = Arc::new(move |refused| {
        let _ = telling.send(refused);
    });
    let peer = SocketAddr::from(([10, 0, 0, 1], 1));
    let started = Instant::now();
    for said in ["first", "second", "third"] {
        handshakes.refuse(Refusal::new(Why::Closed, said), peer, &told_to);
    }
    assert_eq!(told.recv().await.unwrap().refusal.said, "first");
    // Time stands still but for timers: waited past the minute, with none told, it fails.
    let held = tokio::time::timeout(TOLD_AGAIN * 2, told.recv())
        .await
        .expect("the held not told")
        .unwrap();
    assert_eq!(started.elapsed(), TOLD_AGAIN);
    assert_eq!((held.refusal.said.as_str(), held.refused), ("third", 2));
    assert_eq!(handshakes.refused(Why::Closed), 3);
}

/// A refusal told alone is said as it was; those held, the last with how many and why.
#[test]
fn a_refusal_alone_is_said_as_it_was_and_those_held_with_how_many() {
    let refusal = Refusal::new(Why::TimedOut, "the handshake took too long");
    let peer = SocketAddr::from(([10, 0, 0, 1], 1));
    let alone = Refused {
        refusal: refusal.clone(),
        peer,
        refused: 1,
    };
    assert_eq!(alone.to_string(), "the handshake took too long");
    let held = Refused {
        refusal,
        peer,
        refused: 1_234,
    };
    assert_eq!(
        held.to_string(),
        "the last of 1234 (timed_out) in the last minute: the handshake took too long"
    );
}
