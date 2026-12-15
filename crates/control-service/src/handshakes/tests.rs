use super::*;
use crate::{Credentials, SslConnector, acceptor, connector};
use edgerush_certificates::testing::Authority;
use std::time::Instant;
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

/// A listener taking handshakes on a port of its own, and what came of them.
struct Listening {
    address: SocketAddr,
    handshakes: Arc<Handshakes>,
    /// Why each connection was refused.
    refused: mpsc::UnboundedReceiver<String>,
    /// Each connection secured, held so that it stays open.
    secured: mpsc::UnboundedReceiver<SslStream<TcpStream>>,
    _tls: watch::Sender<Arc<SslAcceptor>>,
    accepting: JoinHandle<()>,
}

impl Listening {
    /// `most` at once, each given `within`, each secured connection handed on, or refused
    /// with why where `refuse` gives one.
    async fn start(
        authority: &Authority,
        most: usize,
        within: Duration,
        refuse: Option<&'static str>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Self::on(listener, authority, most, within, refuse)
    }

    fn on(
        listener: TcpListener,
        authority: &Authority,
        most: usize,
        within: Duration,
        refuse: Option<&'static str>,
    ) -> Self {
        let address = listener.local_addr().unwrap();
        let (tls, accepting_with) = watch::channel(Arc::new(
            acceptor(&credentials(authority, &[NAME])).unwrap(),
        ));
        let handshakes = Handshakes::of(most);
        let (refusing, refused) = mpsc::unbounded_channel();
        let (securing, secured) = mpsc::unbounded_channel();
        let accepting = tokio::spawn(accept(
            listener,
            accepting_with,
            within,
            Arc::clone(&handshakes),
            Arc::new(move |_peer, why| {
                let _ = refusing.send(why);
            }),
            move |_: &SslAcceptor, stream, _peer| {
                let securing = securing.clone();
                async move {
                    match refuse {
                        Some(why) => Err(why.to_owned()),
                        None => {
                            let _ = securing.send(stream);
                            Ok(())
                        }
                    }
                }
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

    /// Why the next connection refused was, within a few seconds.
    async fn refusal(&mut self) -> String {
        tokio::time::timeout(WAIT, self.refused.recv())
            .await
            .expect("nothing refused")
            .unwrap()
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

/// A caller dialling `address` with `tls` and finishing its handshake.
async fn dial(address: SocketAddr, tls: SslConnector) -> SslStream<TcpStream> {
    let socket = TcpStream::connect(address).await.unwrap();
    let configured = tls.configure().unwrap();
    tokio_boring::connect(configured, NAME, socket)
        .await
        .unwrap()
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
    let mut listening = Listening::on(listener, &authority, MOST, WAIT, None);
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
    let started = Instant::now();
    let _silent = TcpStream::connect(listening.address).await.unwrap();
    assert_eq!(listening.refusal().await, "the handshake took too long");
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
    assert!(!listening.refusal().await.is_empty());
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
    let listening = Listening::on(listener, &authority, MOST, WAIT * 6, None);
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
    assert_eq!(listening.refusal().await, "not served");
    listening.under_way(0).await;
}

/// The metrics say each listener's handshakes under way and its pauses, labelled as given.
#[test]
fn each_listeners_handshakes_are_shown() {
    let stream = Handshakes::of(MOST);
    let peers = Handshakes::of(MOST);
    stream.paused.store(3, Ordering::Relaxed);
    peers.under_way.store(2, Ordering::Relaxed);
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
}
