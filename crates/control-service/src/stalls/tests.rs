//! A connection's writes watched, on real sockets: one whose caller reads nothing is let go
//! of once a write has waited its time, counted and told once; one whose caller pauses
//! and then reads is kept, however long its pauses add up to, each starting the time again.
//! And the callers the servers' own tests dial them with: one that fills its socket and
//! reads nothing, and one that reads all it is sent.

use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// A write's time here, and in the servers' tests: short, so that a test takes a second or
/// two.
pub(crate) const SOON: Duration = Duration::from_millis(500);

/// What is written at a time.
static CHUNK: [u8; 64 * 1024] = [7; 64 * 1024];

/// A connection: the server's end, watched with `within`, its caller known as `tested`; the
/// caller's end; the listener's stalls; and what they tell.
async fn connection(
    within: Duration,
) -> (
    Watched<TcpStream>,
    TcpStream,
    Arc<Stalls>,
    mpsc::UnboundedReceiver<Stalled>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let caller = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (taken, peer) = listener.accept().await.unwrap();
    let (said, told) = mpsc::unbounded_channel();
    let stalls = Stalls::new(within, move |stalled| {
        let _ = said.send(stalled);
    });
    let watched = Watched::new(taken, Arc::clone(&stalls), peer, Some(Arc::from("tested")));
    (watched, caller, stalls, told)
}

/// A caller that reads nothing: the server writes until a write fails, which it does as
/// a write has waited its time, timed out; the connection is counted and told once,
/// whatever is written after.
#[tokio::test]
async fn a_caller_that_reads_nothing_is_let_go_of_once_a_write_has_waited_its_time() {
    let (mut watched, caller, stalls, mut told) = connection(SOON).await;
    let peer = caller.local_addr().unwrap();
    let started = std::time::Instant::now();
    let failed = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Err(error) = watched.write_all(&CHUNK).await {
                return error;
            }
        }
    })
    .await
    .expect("never let go of");
    assert_eq!(failed.kind(), io::ErrorKind::TimedOut, "{failed}");
    assert!(
        started.elapsed() >= SOON,
        "let go of after {:?}",
        started.elapsed()
    );
    assert_eq!(stalls.stalled(), 1);
    let stalled = tokio::time::timeout(Duration::from_secs(1), told.recv())
        .await
        .expect("not told")
        .unwrap();
    assert_eq!(
        stalled,
        Stalled {
            peer,
            caller: Some(Arc::from("tested")),
            stalled: 1,
            within: SOON,
        }
    );
    // Its time is up for good: written to again, it fails again, and is not counted again.
    let again = watched.write_all(&CHUNK).await.unwrap_err();
    assert_eq!(again.kind(), io::ErrorKind::TimedOut);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(stalls.stalled(), 1);
    assert!(told.try_recv().is_err(), "told twice");
    drop(caller);
}

/// A caller that pauses for under a write's time and then reads as fast as bytes come, over
/// and over: the server's writes wait through each pause, and none is let go of, the time
/// starting again at each byte taken, though the waits add up to many times it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_that_pauses_and_then_reads_is_kept() {
    let (mut watched, mut caller, stalls, mut told) = connection(SOON).await;
    let reading = tokio::spawn(async move {
        let mut buf = vec![0; 256 * 1024];
        loop {
            tokio::time::sleep(SOON / 2).await;
            // As fast as bytes come, for a while: what waited to be sent is all taken.
            let read = tokio::time::timeout(SOON / 5, async {
                loop {
                    if caller.read(&mut buf).await.unwrap() == 0 {
                        return true;
                    }
                }
            })
            .await;
            if read == Ok(true) {
                return;
            }
        }
    });
    let started = std::time::Instant::now();
    let mut longest = Duration::ZERO;
    while started.elapsed() < SOON * 6 {
        let writing = std::time::Instant::now();
        watched.write_all(&CHUNK).await.unwrap();
        longest = longest.max(writing.elapsed());
    }
    // The writes did wait on the caller's pauses, each for less than its time.
    assert!(longest >= SOON / 4, "no write waited: {longest:?}");
    assert_eq!(stalls.stalled(), 0);
    assert!(told.try_recv().is_err(), "told of one kept");
    drop(watched);
    tokio::time::timeout(Duration::from_secs(5), reading)
        .await
        .expect("the caller never saw the end")
        .unwrap();
}

/// What is said of one let go of, and of several since the last told.
#[test]
fn a_connection_let_go_of_is_said_with_who_called_and_how_long_it_waited() {
    let peer: SocketAddr = "10.0.0.7:40000".parse().unwrap();
    let one = Stalled {
        peer,
        caller: Some(Arc::from(
            "spiffe://cluster.local/ns/edge/sa/edgerush-proxy-api",
        )),
        stalled: 1,
        within: WITHIN,
    };
    assert_eq!(
        one.to_string(),
        "let go of 10.0.0.7:40000 (spiffe://cluster.local/ns/edge/sa/edgerush-proxy-api): its \
         socket took nothing written to it for 10 s"
    );
    let many = Stalled {
        caller: None,
        stalled: 3,
        within: SOON,
        ..one
    };
    assert_eq!(
        many.to_string(),
        "the last of 3 in the last minute: let go of 10.0.0.7:40000: its socket took nothing \
         written to it for 500 ms"
    );
}

/// Each listener's count, under its labels.
#[test]
fn connections_let_go_of_are_shown_by_listener() {
    let stream = Stalls::new(WITHIN, |_| {});
    let peers = Stalls::new(WITHIN, |_| {});
    stream.stalled.fetch_add(2, Ordering::Relaxed);
    let shown = exposition(
        "edgerush_control_plane",
        &[
            (&[("listener", "stream")], &stream),
            (&[("listener", "peers")], &peers),
        ],
    );
    assert!(
        shown.contains("# TYPE edgerush_control_plane_connections_stalled_total counter\n"),
        "{shown}"
    );
    assert!(
        shown.contains(
            "\nedgerush_control_plane_connections_stalled_total{listener=\"stream\"} 2\n"
        ),
        "{shown}"
    );
    assert!(
        shown
            .contains("\nedgerush_control_plane_connections_stalled_total{listener=\"peers\"} 0\n"),
        "{shown}"
    );
}

/// How long a caller that reads is watched beside one that does not: several times
/// [`SOON`].
const READING: Duration = Duration::from_secs(3);

/// HTTP/2's PING frames sent at a time (RFC 9113 §6.7), each answered by the server with one
/// of its own: as many as fit 17 KB.
fn pings() -> Vec<u8> {
    let ping = [0, 0, 8, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    ping.repeat(1_000)
}

/// Opens HTTP/2 on `stream`: its preface and an empty SETTINGS frame.
async fn open(stream: &mut (impl AsyncWrite + Unpin)) {
    stream.write_all(crate::preface::PREFACE).await.unwrap();
    stream
        .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    stream.flush().await.unwrap();
}

/// A caller that opens HTTP/2 on `stream` and sends PINGs, reading none of their answers,
/// until the server reads no more of them: its socket full of answers, it stops reading
/// too. The stream, left unread.
pub(crate) async fn flooded<T: AsyncRead + AsyncWrite + Unpin>(mut stream: T) -> T {
    open(&mut stream).await;
    let pings = pings();
    tokio::time::timeout(Duration::from_secs(60), async {
        while tokio::time::timeout(Duration::from_secs(1), stream.write_all(&pings))
            .await
            .is_ok_and(|written| written.is_ok())
        {}
    })
    .await
    .expect("the server read on");
    stream
}

/// A caller that opens HTTP/2 on `stream` and sends PINGs for [`READING`], reading all their
/// answers as they come: whether the server kept it all the while.
pub(crate) async fn flooding_and_reading<T>(stream: T) -> bool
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

/// A listener's stalls with [`SOON`] for a write, and what they tell.
pub(crate) fn told() -> (Arc<Stalls>, mpsc::UnboundedReceiver<Stalled>) {
    let (said, told) = mpsc::unbounded_channel();
    let stalls = Stalls::new(SOON, move |stalled| {
        let _ = said.send(stalled);
    });
    (stalls, told)
}

/// The connection from `peer`, with `caller` on it, let go of once, as `stalls` count and
/// tell; and `unread`, its caller's end, ended, all the server wrote it read.
pub(crate) async fn let_go_of_once(
    stalls: &Stalls,
    told: &mut mpsc::UnboundedReceiver<Stalled>,
    peer: SocketAddr,
    caller: Option<&str>,
    mut unread: impl AsyncRead + Unpin,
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
            within: SOON,
        }
    );
    assert_eq!(stalls.stalled(), 1);
    assert!(told.try_recv().is_err(), "told of more");
    let mut rest = Vec::new();
    // Read to its end, or to its reset, which a socket closed with bytes unread sends.
    let ended = tokio::time::timeout(Duration::from_secs(5), unread.read_to_end(&mut rest)).await;
    assert!(ended.is_ok(), "the connection was not ended");
}
