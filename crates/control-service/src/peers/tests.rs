use super::*;
use crate::stalls::{self, Stalls};
use crate::{Credentials, acceptor_of, connector_to};
use edgerush_certificates::testing::Authority;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// The name the replicas' certificates carry, as the controller's Service names it.
const NAME: &str = "controller.test";
/// The control plane's own identity.
const OWN: &str = "spiffe://edge.test/ns/edge/sa/edgerush-controller-edge";
/// A data plane's, which its authority vouches for too.
const PLANE: &str = "spiffe://edge.test/ns/edge/sa/edgerush-proxy-web";

fn credentials(authority: &Authority, id: &str) -> Credentials {
    Credentials {
        certificate: authority.issue(&[NAME, id]),
        authorities: authority.pem(),
    }
}

/// A replica serving its snapshots on a port of its own, and what it hears.
struct Replica {
    address: String,
    heard: mpsc::UnboundedReceiver<Followed>,
    /// The config versions each snapshot was written at.
    written: mpsc::UnboundedReceiver<u32>,
    snapshots: watch::Sender<Option<Arc<Vec<u8>>>>,
    /// The streams it refused as their connection held its one.
    streams: Arc<streams::Refused>,
    /// What its listener counts, the connections it holds and their most among it.
    counts: ListenerCounts,
    stop: Option<oneshot::Sender<()>>,
    served: JoinHandle<Result<Option<Left>, ServeError>>,
}

impl Replica {
    /// One presenting `credentials`, taking the control plane's own identity alone, holding
    /// `snapshot`, if any.
    fn start(credentials: &Credentials, snapshot: Option<&[u8]>) -> Self {
        Self::watched(credentials, snapshot, Stalls::new(stalls::WITHIN, |_| {}))
    }

    /// One as [`Self::start`] makes, its connections' writes watched as `stalls` has it.
    fn watched(credentials: &Credentials, snapshot: Option<&[u8]>, stalls: Arc<Stalls>) -> Self {
        Self::counted(credentials, snapshot, stalls, ListenerCounts::default())
    }

    /// One as [`Self::start`] makes, its listener counting in `counts`.
    fn counting(
        credentials: &Credentials,
        snapshot: Option<&[u8]>,
        counts: ListenerCounts,
    ) -> Self {
        let stalls = Stalls::new(stalls::WITHIN, |_| {});
        Self::counted(credentials, snapshot, stalls, counts)
    }

    fn counted(
        credentials: &Credentials,
        snapshot: Option<&[u8]>,
        stalls: Arc<Stalls>,
        counts: ListenerCounts,
    ) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener = TcpListener::from_std(listener).unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let (_tls, accepting) = watch::channel(Arc::new(acceptor_of(credentials, OWN).unwrap()));
        let (snapshots, taken) = watch::channel(snapshot.map(|bytes| Arc::new(bytes.to_vec())));
        let (said, heard) = mpsc::unbounded_channel();
        let (wrote, written) = mpsc::unbounded_channel();
        let (stop, stopped) = oneshot::channel::<()>();
        let streams = Arc::clone(&counts.streams);
        let served = tokio::spawn(serve_peers(
            listener,
            accepting,
            counts.clone(),
            stalls,
            taken,
            move |snapshot: &Vec<u8>, version: ConfigVersion| {
                let _ = wrote.send(version.get());
                Ok(snapshot.clone())
            },
            move |_peer: SocketAddr, heard: Followed| {
                let _ = said.send(heard);
            },
            async move {
                let _ = stopped.await;
            },
        ));
        Self {
            address,
            heard,
            written,
            snapshots,
            streams,
            counts,
            stop: Some(stop),
            served,
        }
    }

    /// The next thing heard, within a few seconds.
    async fn next(&mut self) -> Followed {
        tokio::time::timeout(Duration::from_secs(5), self.heard.recv())
            .await
            .expect("nothing heard")
            .expect("the server is gone")
    }

    /// Takes `snapshot`, in place of what it held.
    fn take(&self, snapshot: &[u8]) {
        self.snapshots
            .send_replace(Some(Arc::new(snapshot.to_vec())));
    }

    /// Tells it to stop, and waits for it to have, every connection ended, none given up
    /// on.
    async fn stop(self) {
        assert_eq!(self.stopped(Duration::from_secs(5)).await, None);
    }

    /// Tells it to stop, and waits for it to have, `within` at most: the connections it
    /// did not wait for, if any.
    async fn stopped(mut self, within: Duration) -> Option<Left> {
        let _ = self.stop.take().unwrap().send(());
        tokio::time::timeout(within, self.served)
            .await
            .expect("the server did not stop")
            .unwrap()
            .unwrap()
    }
}

/// What a follower of this build asks with.
fn this_build() -> Follow {
    Follow {
        config_version: CONFIG_VERSION,
        oldest_config_version: OLDEST_CONFIG_VERSION,
    }
}

/// A replica following the one at `address`, asking with `follow`, each snapshot it takes
/// sent on.
fn follower(
    address: &str,
    credentials: &Credentials,
    follow: Follow,
) -> (mpsc::UnboundedReceiver<Vec<u8>>, JoinHandle<Unfollowed>) {
    let tls = connector_to(credentials, OWN).unwrap();
    let (took, taken) = mpsc::unbounded_channel();
    let address = address.to_owned();
    let following = tokio::spawn(async move {
        follow_with(&address, NAME, &tls, follow, |snapshot| {
            let _ = took.send(snapshot);
        })
        .await
    });
    (taken, following)
}

async fn taken(taken: &mut mpsc::UnboundedReceiver<Vec<u8>>) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(5), taken.recv())
        .await
        .expect("nothing taken")
        .unwrap()
}

async fn ended(following: JoinHandle<Unfollowed>) -> Unfollowed {
    tokio::time::timeout(Duration::from_secs(5), following)
        .await
        .expect("the stream did not end")
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_follower_takes_the_latest_snapshot_and_each_later_one() {
    let authority = Authority::new("edge");
    let own = credentials(&authority, OWN);
    let mut replica = Replica::start(&own, Some(b"first"));
    let (mut took, following) = follower(&replica.address, &own, this_build());
    assert_eq!(taken(&mut took).await, b"first");
    assert_eq!(
        replica.next().await,
        Followed::Asked {
            version: CONFIG_VERSION,
            written: CONFIG_VERSION,
        }
    );
    replica.take(b"second");
    assert_eq!(taken(&mut took).await, b"second");
    following.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_sent_before_a_snapshot_is_taken() {
    let authority = Authority::new("edge");
    let own = credentials(&authority, OWN);
    let mut replica = Replica::start(&own, None);
    let (mut took, following) = follower(&replica.address, &own, this_build());
    assert!(matches!(replica.next().await, Followed::Asked { .. }));
    let early = tokio::time::timeout(Duration::from_millis(300), took.recv()).await;
    assert!(early.is_err(), "{early:?} taken before any snapshot");
    replica.take(b"first");
    assert_eq!(taken(&mut took).await, b"first");
    following.abort();
}

/// A snapshot crosses whole whatever its size: in one part, or in as many as it takes,
/// each within the message limit.
#[tokio::test(flavor = "multi_thread")]
async fn a_snapshot_of_any_size_crosses_whole() {
    let authority = Authority::new("edge");
    let own = credentials(&authority, OWN);
    let replica = Replica::start(&own, None);
    let (mut took, following) = follower(&replica.address, &own, this_build());
    for size in [0, 1, PART, PART + 1, 3 * PART + 5] {
        let snapshot: Vec<u8> = (0..size).map(|at| (at % 251) as u8).collect();
        replica.take(&snapshot);
        let crossed = taken(&mut took).await;
        assert!(
            crossed == snapshot,
            "{size} bytes crossed as {}",
            crossed.len()
        );
    }
    following.abort();
}

#[test]
fn a_snapshot_is_cut_into_parts_its_last_marked() {
    assert_eq!(
        parts(Vec::new()),
        [Part {
            bytes: Vec::new(),
            last: true,
        }]
    );
    for (size, count) in [(1, 1), (PART, 1), (PART + 1, 2), (3 * PART + 5, 4)] {
        let snapshot: Vec<u8> = (0..size).map(|at| (at % 251) as u8).collect();
        let parts = parts(snapshot.clone());
        assert_eq!(parts.len(), count, "{size} bytes");
        assert!(parts.iter().all(|part| part.bytes.len() <= PART));
        let lasts: Vec<bool> = parts.iter().map(|part| part.last).collect();
        let mut marked = vec![false; count];
        marked[count - 1] = true;
        assert_eq!(lasts, marked, "{size} bytes");
        let whole: Vec<u8> = parts.into_iter().flat_map(|part| part.bytes).collect();
        assert!(whole == snapshot, "{size} bytes");
    }
}

/// As a config for a data plane: written at the older of the follower's version and the
/// replica's.
#[tokio::test(flavor = "multi_thread")]
async fn a_follower_is_written_at_the_older_version() {
    let authority = Authority::new("edge");
    let own = credentials(&authority, OWN);
    let mut replica = Replica::start(&own, Some(b"first"));
    let newer = Follow {
        config_version: CONFIG_VERSION + 1,
        oldest_config_version: OLDEST_CONFIG_VERSION,
    };
    let (mut took, following) = follower(&replica.address, &own, newer);
    assert_eq!(taken(&mut took).await, b"first");
    assert_eq!(
        replica.next().await,
        Followed::Asked {
            version: CONFIG_VERSION + 1,
            written: CONFIG_VERSION,
        }
    );
    assert_eq!(replica.written.recv().await, Some(CONFIG_VERSION));
    following.abort();
}

/// A follower older than the replica still writes for, or one that reads none it writes,
/// is refused, and told why; nothing is written for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_follower_outside_the_window_is_refused() {
    let authority = Authority::new("edge");
    let own = credentials(&authority, OWN);
    let mut replica = Replica::start(&own, Some(b"first"));
    let older = Follow {
        config_version: OLDEST_CONFIG_VERSION - 1,
        oldest_config_version: OLDEST_CONFIG_VERSION - 1,
    };
    let newer = Follow {
        config_version: CONFIG_VERSION + 2,
        oldest_config_version: CONFIG_VERSION + 1,
    };
    for (follow, why) in [
        (
            older,
            format!(
                "config version {} is no longer written: this replica writes \
                 {OLDEST_CONFIG_VERSION} to {CONFIG_VERSION}",
                OLDEST_CONFIG_VERSION - 1
            ),
        ),
        (
            newer,
            format!(
                "the follower reads config version {} and after, and this replica writes \
                 {CONFIG_VERSION} at most",
                CONFIG_VERSION + 1
            ),
        ),
    ] {
        let (_took, following) = follower(&replica.address, &own, follow);
        assert_eq!(ended(following).await, Unfollowed::Refused(why.clone()));
        assert_eq!(replica.next().await, Followed::Unserved(why));
    }
    assert!(replica.written.try_recv().is_err());
}

/// A connection holds one stream (#858): a second on it is refused with a status, counted
/// and told, the first served on; once the first has ended the connection's next is served.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_stream_on_a_connection_is_refused() {
    let authority = Authority::new("edge");
    let own = credentials(&authority, OWN);
    let mut replica = Replica::start(&own, Some(b"first"));
    let tls = connector_to(&own, OWN).unwrap();
    let channel = Endpoint::from_shared(format!("http://{}", replica.address))
        .unwrap()
        .connect_with_connector(Dialler::new(&replica.address, NAME, &tls))
        .await
        .unwrap();
    // Each stream on the one connection, asking as a follower of this build does.
    let open = async || {
        let mut grpc = tonic::client::Grpc::new(channel.clone());
        grpc.ready().await.unwrap();
        let opened = grpc.server_streaming(
            Request::new(this_build()),
            PathAndQuery::from_static(FOLLOW),
            Prost::<Follow, Part>::default(),
        );
        let opened = tokio::time::timeout(Duration::from_secs(5), opened)
            .await
            .expect("no answer");
        opened.map(tonic::Response::into_inner)
    };
    let mut first = open().await.expect("the first is served");
    assert!(matches!(replica.next().await, Followed::Asked { .. }));
    let second = open().await.expect_err("the second is refused");
    assert_eq!(second.code(), tonic::Code::ResourceExhausted);
    assert_eq!(replica.streams.count(), 1);
    assert!(
        matches!(replica.next().await, Followed::Second(second) if second.refused == 1),
        "told at once"
    );
    // The first is served on: it is sent the snapshot.
    let sent = tokio::time::timeout(Duration::from_secs(5), first.message())
        .await
        .expect("nothing sent");
    assert!(sent.unwrap().is_some());
    // Ended, it gives the connection's one stream back.
    drop(first);
    assert!(matches!(replica.next().await, Followed::Closed(_)));
    let _third = open().await.expect("the next is served");
    assert!(matches!(replica.next().await, Followed::Asked { .. }));
    assert_eq!(replica.streams.count(), 1);
    replica.stop().await;
}

/// The authority vouches for a data plane too: its certificate is refused all the same,
/// in the handshake, as no data plane reads a replica's snapshots.
#[tokio::test(flavor = "multi_thread")]
async fn a_data_plane_is_refused() {
    let authority = Authority::new("edge");
    let own = credentials(&authority, OWN);
    let mut replica = Replica::start(&own, Some(b"first"));
    let plane = credentials(&authority, PLANE);
    let (_took, following) = follower(&replica.address, &plane, this_build());
    let unfollowed = ended(following).await;
    assert!(
        matches!(unfollowed, Unfollowed::Unreachable(_)),
        "{unfollowed:?}"
    );
    assert!(matches!(replica.next().await, Followed::Refused(_)));
    assert!(replica.written.try_recv().is_err());
}

/// Nor does a replica follow what answers with another identity than the control plane's.
#[tokio::test(flavor = "multi_thread")]
async fn a_replica_of_another_identity_is_not_followed() {
    let authority = Authority::new("edge");
    let own = credentials(&authority, OWN);
    let plane = credentials(&authority, PLANE);
    let replica = Replica::start(&plane, Some(b"first"));
    let (mut took, following) = follower(&replica.address, &own, this_build());
    assert!(matches!(ended(following).await, Unfollowed::Unreachable(_)));
    assert!(took.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn stopping_ends_each_follower() {
    let authority = Authority::new("edge");
    let own = credentials(&authority, OWN);
    let mut replica = Replica::start(&own, Some(b"first"));
    let (mut took, following) = follower(&replica.address, &own, this_build());
    assert_eq!(taken(&mut took).await, b"first");
    assert!(matches!(replica.next().await, Followed::Asked { .. }));
    let _ = replica.stop.take().unwrap().send(());
    let stopping = "the replica is stopping".to_owned();
    assert_eq!(ended(following).await, Unfollowed::Ended(stopping.clone()));
    assert_eq!(replica.next().await, Followed::Closed(stopping));
    tokio::time::timeout(Duration::from_secs(5), replica.served)
        .await
        .expect("the server did not stop")
        .unwrap()
        .unwrap();
}

/// A follower gone is let go of while no snapshot changes, not only when one is next sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_follower_gone_is_let_go() {
    let authority = Authority::new("edge");
    let own = credentials(&authority, OWN);
    let mut replica = Replica::start(&own, Some(b"first"));
    let (mut took, following) = follower(&replica.address, &own, this_build());
    assert_eq!(taken(&mut took).await, b"first");
    assert!(matches!(replica.next().await, Followed::Asked { .. }));
    following.abort();
    assert_eq!(
        replica.next().await,
        Followed::Closed("the follower is gone".to_owned())
    );
    replica.stop().await;
}

/// A replica tells each connection, in its settings, the streams it may have open at once
/// (#858): tonic's server left to itself states none, and takes any number.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_is_told_the_streams_it_may_have_open() {
    let authority = Authority::new("replicas");
    let own = credentials(&authority, OWN);
    let replica = Replica::start(&own, None);
    let tls = connector_to(&own, OWN).unwrap();
    let socket = tokio::net::TcpStream::connect(&replica.address)
        .await
        .unwrap();
    let secured = tokio_boring::connect(tls.configure().unwrap(), NAME, socket)
        .await
        .unwrap();
    assert_eq!(streams::told(secured).await.streams, Some(streams::MOST));
}

/// A replica holds the most connections it may and refuses the next once its TLS is done,
/// `full`, counted; none held is ended for it, and the place of one that ends is the
/// next's (#858).
#[tokio::test(flavor = "multi_thread")]
async fn one_past_the_most_connections_is_refused_full() {
    use crate::handshakes::Why;
    use tokio::io::AsyncReadExt;
    let authority = Authority::new("replicas");
    let own = credentials(&authority, OWN);
    let replica = Replica::start(&own, None);
    replica.counts.connections.set_most(1);
    let tls = connector_to(&own, OWN).unwrap();
    let dial = || async {
        let socket = tokio::net::TcpStream::connect(&replica.address)
            .await
            .unwrap();
        tokio_boring::connect(tls.configure().unwrap(), NAME, socket)
            .await
            .unwrap()
    };
    let held = async |most: usize| {
        let waited = tokio::time::timeout(Duration::from_secs(5), async {
            while replica.counts.connections.held() != most {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        assert!(waited.await.is_ok(), "never held {most}");
    };
    let first = dial().await;
    held(1).await;
    let mut second = dial().await;
    let closed = tokio::time::timeout(Duration::from_secs(2), second.read(&mut [0; 1])).await;
    assert!(
        matches!(closed, Ok(Ok(0) | Err(_))),
        "not closed at once: {closed:?}"
    );
    assert_eq!(replica.counts.handshakes.refused(Why::Full), 1);
    assert_eq!(replica.counts.connections.held(), 1, "one held was ended");
    drop(first);
    held(0).await;
    let _next = dial().await;
    held(1).await;
    assert_eq!(replica.counts.handshakes.refused(Why::Full), 1);
}

/// On real sockets, what has come of a message a follower sends and does not finish is held
/// in the replicas' listener's account, as the stream's is, and once the account is past its
/// most the stream that has held its own the longest is ended with `RESOURCE_EXHAUSTED` and
/// why, counted and told; the stream whose bytes came last is kept (#858). A follower's
/// message is two numbers, and tonic takes 4 MiB of one, out of sight.
#[tokio::test(flavor = "multi_thread")]
async fn a_follower_holding_its_message_back_is_ended_once_it_is_the_longest_held() {
    use crate::tests::{held_to, short_of_its_end, until};
    let authority = Authority::new("replicas");
    let own = credentials(&authority, OWN);
    let (counts, mut told) = held_to(1_000);
    let replica = Replica::counting(&own, None, counts);
    let tls = connector_to(&own, OWN).unwrap();
    let hold = || short_of_its_end(&replica.address, NAME, &tls, FOLLOW, 900, 600);
    let (_first_fed, first) = hold().await;
    until("the first held", || replica.counts.bytes.held() == 600).await;
    let (second_fed, mut second) = hold().await;
    let ended = tokio::time::timeout(Duration::from_secs(5), first)
        .await
        .expect("not ended")
        .unwrap();
    assert_eq!(ended.code(), tonic::Code::ResourceExhausted, "{ended}");
    assert!(
        ended.message().contains("held its own the longest"),
        "{ended}"
    );
    assert_eq!(replica.counts.bytes.ended(), 1);
    assert_eq!(replica.counts.bytes.held(), 600, "the newcomer's");
    let said = tokio::time::timeout(Duration::from_secs(5), told.recv())
        .await
        .expect("not told")
        .unwrap();
    assert_eq!((said.call, said.ended), (FOLLOW, 1));
    assert!(said.peer.is_some(), "{said:?}");
    // None held is ended but for room: the newcomer stays, until its caller is gone.
    let kept = tokio::time::timeout(Duration::from_millis(300), &mut second).await;
    assert!(kept.is_err(), "the newcomer was ended: {kept:?}");
    drop(second_fed);
    until("the newcomer's let go of", || {
        replica.counts.bytes.held() == 0
    })
    .await;
    assert_eq!(replica.counts.bytes.ended(), 1);
    replica.stop().await;
}

/// A replica grants each connection, and each of its streams, the window stated (#858):
/// hyper's server left to itself grants 1 MiB of each.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_is_granted_the_windows_stated() {
    let authority = Authority::new("replicas");
    let own = credentials(&authority, OWN);
    let replica = Replica::start(&own, None);
    let tls = connector_to(&own, OWN).unwrap();
    let socket = tokio::net::TcpStream::connect(&replica.address)
        .await
        .unwrap();
    let secured = tokio_boring::connect(tls.configure().unwrap(), NAME, socket)
        .await
        .unwrap();
    let told = streams::told(secured).await;
    assert_eq!(told.window, Some(unread::WINDOW));
    assert_eq!(told.connection, unread::WINDOW);
}

/// A follower that opens HTTP/2 and then answers nothing, as one whose node is lost, would
/// keep the listener's stop waiting until its ping went unanswered, 40 s: it is given a
/// follower's time to dial from the stop, and then not waited for (#857).
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_gives_up_on_a_follower_that_answers_nothing() {
    use tokio::io::AsyncWriteExt;
    let authority = Authority::new("replicas");
    let own = credentials(&authority, OWN);
    let replica = Replica::start(&own, Some(b"held"));
    let tls = connector_to(&own, OWN).unwrap();
    let socket = tokio::net::TcpStream::connect(&replica.address)
        .await
        .unwrap();
    let mut silent = tokio_boring::connect(tls.configure().unwrap(), NAME, socket)
        .await
        .unwrap();
    // HTTP/2's preface and an empty SETTINGS frame, and nothing after them, ever.
    silent.write_all(crate::preface::PREFACE).await.unwrap();
    silent
        .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    silent.flush().await.unwrap();
    // Handed to the server before the stop.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = std::time::Instant::now();
    let left = replica.stopped(DIAL + Duration::from_secs(3)).await;
    assert_eq!(
        left,
        Some(Left {
            connections: 1,
            after: DIAL
        })
    );
    let waited = started.elapsed();
    assert!(waited >= DIAL, "given up after {waited:?}");
}

/// A replica that reads nothing, its socket full of what the listener wrote it, is let go of
/// once a write has waited its time, where the GOAWAY of its pings' let-go would have waited
/// for good, counted and told with the control plane's own ID; one that reads all it is sent
/// is kept (#868).
#[tokio::test(flavor = "multi_thread")]
async fn a_follower_that_reads_nothing_is_let_go_of() {
    let authority = Authority::new("replicas");
    let own = credentials(&authority, OWN);
    let (stalls, mut told) = stalls::tests::told();
    let replica = Replica::watched(&own, Some(b"held"), Arc::clone(&stalls));
    let tls = connector_to(&own, OWN).unwrap();
    let dial = || async {
        let socket = tokio::net::TcpStream::connect(&replica.address)
            .await
            .unwrap();
        tokio_boring::connect(tls.configure().unwrap(), NAME, socket)
            .await
            .unwrap()
    };
    let (unread, read) = (dial().await, dial().await);
    let peer = unread.get_ref().local_addr().unwrap();
    let (unread, kept) = tokio::join!(
        stalls::tests::flooded(unread),
        stalls::tests::flooding_and_reading(read)
    );
    assert!(kept, "the replica that reads was let go of");
    stalls::tests::let_go_of_once(&stalls, &mut told, peer, Some(OWN), unread).await;
}
