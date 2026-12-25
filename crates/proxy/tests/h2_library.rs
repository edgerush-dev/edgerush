//! What the locked `h2` (0.4.19) actually does, pinned before EdgeRush builds on it.
//!
//! These are probes, not tests of EdgeRush: each one drives the library against the
//! scripted peer in `h2_peer` and asserts what went over the wire, so that the limits in
//! 15 §3 rest on behaviour seen rather than on an API's name
//! ([15 §3](../../../docs/15-http2-and-grpc.md)). A version of `h2` that behaves otherwise
//! fails here first. The client half is the upstream hop, the server half the downstream
//! one; where a probe finds a missing bound, it says which application guard stands in.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test set-up: the helpers around the tests fail them the way the tests would"
)]

// Kept beside the code whose own tests also drive it.
#[path = "../src/h2_peer.rs"]
mod h2_peer;

use bytes::Bytes;
use h2::client::{self, ResponseFuture, SendRequest};
use h2::server;
use h2::{Reason, RecvStream};
use h2_peer::{Frame, Peer, code, flag, kind, setting};
use http::{Request, Response, StatusCode, Version};
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::DuplexStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

/// Long enough for a frame the library meant to send to have been sent. Used only to show
/// that something is *not* sent, which has no other way to be observed.
const QUIET: Duration = Duration::from_millis(200);

/// A test that waits for what never comes should fail, not hang.
async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), future)
        .await
        .expect("timed out")
}

/// Two ends of an in-memory connection, with room for everything a probe sends.
fn wire() -> (DuplexStream, DuplexStream) {
    tokio::io::duplex(1 << 20)
}

fn get() -> Request<()> {
    Request::builder()
        .uri("http://example.com/")
        .version(Version::HTTP_2)
        .body(())
        .unwrap()
}

// ===== The client: EdgeRush's upstream hop =====

/// A client connection's driver that, after every poll, publishes the peer's current
/// stream limit. This is how a pool learns of a changed limit: `current_max_send_streams`
/// is a count, not something to wait on, but the driver is polled whenever a frame
/// arrives, so a check after each poll sees every change without a timer or a spin.
struct Observed {
    connection: Pin<Box<client::Connection<DuplexStream, Bytes>>>,
    handle: SendRequest<Bytes>,
    limit: watch::Sender<usize>,
}

impl Future for Observed {
    type Output = Result<(), h2::Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let result = self.connection.as_mut().poll(cx);
        let now = self.handle.current_max_send_streams();
        self.limit.send_if_modified(|seen| {
            let changed = *seen != now;
            *seen = now;
            changed
        });
        result
    }
}

struct Client {
    send: SendRequest<Bytes>,
    /// The peer's stream limit as the driver last saw it.
    limit: watch::Receiver<usize>,
    driver: JoinHandle<Result<(), h2::Error>>,
}

/// An h2 client on one end of a wire, driven by an [`Observed`] driver, and the scripted
/// server on the other, which has answered with `settings` and read the client's own.
async fn client_with(
    builder: &client::Builder,
    settings: &[(u16, u32)],
) -> (Client, Peer<DuplexStream>, Frame) {
    let (near, far) = wire();
    let (send, connection) = within(builder.handshake::<_, Bytes>(near)).await.unwrap();
    let (limit_tx, limit) = watch::channel(send.current_max_send_streams());
    let driver = tokio::spawn(Observed {
        connection: Box::pin(connection),
        handle: send.clone(),
        limit: limit_tx,
    });
    let (mut peer, first) = Peer::accept_as_server(far, settings).await;
    // Acknowledge the client's settings, as a server does, so that its local settings apply.
    peer.send(&h2_peer::settings_ack()).await;
    (
        Client {
            send,
            limit,
            driver,
        },
        peer,
        first,
    )
}

async fn client(settings: &[(u16, u32)]) -> (Client, Peer<DuplexStream>) {
    let (client, peer, _) = client_with(&client::Builder::new(), settings).await;
    (client, peer)
}

impl Client {
    /// Waits until the driver has seen the peer's limit become `n`.
    async fn limit_is(&mut self, n: usize) {
        within(self.limit.wait_for(|seen| *seen == n))
            .await
            .expect("the driver ended");
    }
}

/// Opens a stream on `handle` that sends no body.
fn open(handle: &mut SendRequest<Bytes>) -> ResponseFuture {
    let (response, _) = handle.send_request(get(), true).unwrap();
    response
}

/// Whether `handle` says it is ready, asked once without waiting.
fn ready_now(handle: &mut SendRequest<Bytes>) -> Poll<Result<(), h2::Error>> {
    let waker = std::task::Waker::noop();
    handle.poll_ready(&mut Context::from_waker(waker))
}

fn headers_on(frames: &[Frame]) -> Vec<u32> {
    frames
        .iter()
        .filter(|f| f.kind == kind::HEADERS)
        .map(|f| f.stream)
        .collect()
}

/// What the scripted server reads until the client has gone quiet.
async fn quiet_frames(peer: &mut Peer<DuplexStream>) -> Vec<Frame> {
    peer.drain_for(QUIET).await
}

/// Waits for the client to open `stream`. A server may answer only a stream it has seen:
/// h2 holds a new stream until its driver sends it, and an answer that overtakes it is a
/// protocol error.
async fn opened(peer: &mut Peer<DuplexStream>, stream: u32) {
    peer.until(|f| f.kind == kind::HEADERS && f.stream == stream)
        .await;
}

/// Answers `stream` with a bodiless 200.
async fn answer(peer: &mut Peer<DuplexStream>, stream: u32) {
    peer.send(&h2_peer::headers(stream, h2_peer::response(200), true))
        .await;
}

/// 15 §3: "Disable push explicitly". A default client leaves push enabled, and advertises
/// none of the limits it enforces; what a client is built with is exactly what it sends.
#[tokio::test]
async fn a_client_sends_the_settings_it_is_built_with_and_no_others() {
    let (_default, _, first) = client_with(&client::Builder::new(), &[]).await;
    assert_eq!(first.settings(), vec![], "a default client says nothing");

    let mut builder = client::Builder::new();
    builder
        .enable_push(false)
        .header_table_size(4096)
        .max_concurrent_streams(0)
        .initial_window_size(262_144)
        .max_frame_size(16_384)
        .max_header_list_size(65_536)
        .initial_connection_window_size(1 << 20);
    let (_client, mut peer, first) = client_with(&builder, &[]).await;
    assert_eq!(
        first.settings(),
        vec![
            (setting::HEADER_TABLE_SIZE, 4096),
            (setting::ENABLE_PUSH, 0),
            (setting::MAX_CONCURRENT_STREAMS, 0),
            (setting::INITIAL_WINDOW_SIZE, 262_144),
            (setting::MAX_FRAME_SIZE, 16_384),
            (setting::MAX_HEADER_LIST_SIZE, 65_536),
        ]
    );
    // The connection window is not a setting: it is raised from 65,535 by a WINDOW_UPDATE.
    let (update, _) = peer.until(|f| f.kind == kind::WINDOW_UPDATE).await;
    assert_eq!((update.stream, update.increment()), (0, (1 << 20) - 65_535));
}

/// 15 §3: "`initial_max_send_streams` is replaced by the peer's SETTINGS". Until they come,
/// a default client assumes no limit at all and opens every stream it is given.
#[tokio::test]
async fn before_the_peer_settings_a_client_opens_as_many_streams_as_its_initial_guess() {
    for (initial, opened) in [(usize::MAX, vec![1, 3, 5]), (1, vec![1])] {
        let (near, far) = wire();
        let mut builder = client::Builder::new();
        builder.initial_max_send_streams(initial);
        let (send, connection) = builder.handshake::<_, Bytes>(near).await.unwrap();
        let driver = tokio::spawn(connection);
        assert_eq!(send.current_max_send_streams(), initial);

        // A server that has not answered with its SETTINGS yet.
        let mut peer = Peer::new(far);
        let mut preface = [0u8; h2_peer::PREFACE.len()];
        within(tokio::io::AsyncReadExt::read_exact(
            peer.io_mut(),
            &mut preface,
        ))
        .await
        .unwrap();
        let _responses: Vec<_> = (0..3).map(|_| open(&mut send.clone())).collect();
        let frames = quiet_frames(&mut peer).await;
        assert_eq!(headers_on(&frames), opened, "initial guess {initial}");

        // The peer's SETTINGS replace the guess, whatever it was, and release what it held.
        peer.send(&h2_peer::settings(&[(setting::MAX_CONCURRENT_STREAMS, 10)]))
            .await;
        peer.barrier().await;
        assert_eq!(send.current_max_send_streams(), 10);
        if initial == 1 {
            let (_, before) = peer
                .until(|f| f.kind == kind::HEADERS && f.stream == 5)
                .await;
            assert_eq!(headers_on(&before), vec![3], "held streams opened");
        }
        driver.abort();
    }
}

/// 15 §3: "Prove how the driver wakes pool waiters on SETTINGS". The peer raises, zeroes
/// and lowers its limit while no stream exists; the driver sees each value as it arrives.
#[tokio::test]
async fn the_driver_sees_every_change_of_the_peer_limit_with_no_stream_open() {
    let (mut client, mut peer) = client(&[(setting::MAX_CONCURRENT_STREAMS, 2)]).await;
    client.limit_is(2).await;
    for n in [0, 5, 1] {
        peer.send(&h2_peer::settings(&[(setting::MAX_CONCURRENT_STREAMS, n)]))
            .await;
        client.limit_is(n as usize).await;
    }
    // The peer never set anything else in motion: no stream was opened or finished.
    let frames = peer.settled().await;
    assert!(headers_on(&frames).is_empty());
}

/// 15 §3: "Readiness alone is not our admission counter." At a limit of one, every clone
/// of a handle may still queue a stream of its own: h2 holds them all, unsent, and a fresh
/// clone says it is ready throughout.
#[tokio::test]
async fn readiness_is_not_admission_cloned_handles_queue_past_the_peer_limit() {
    let (mut client, mut peer) = client(&[(setting::MAX_CONCURRENT_STREAMS, 1)]).await;
    client.limit_is(1).await;

    let first = open(&mut client.send);
    let mut queued = Vec::new();
    let mut clones = Vec::new();
    for _ in 0..3 {
        let mut clone = client.send.clone();
        assert!(ready_now(&mut clone).is_ready(), "a fresh clone is ready");
        queued.push(open(&mut clone));
        clones.push(clone);
    }
    let frames = quiet_frames(&mut peer).await;
    assert_eq!(
        headers_on(&frames),
        vec![1],
        "one stream on the wire, three held"
    );
    for clone in &mut clones {
        assert!(
            ready_now(clone).is_pending(),
            "a clone holding a queued stream"
        );
    }
    assert!(ready_now(&mut client.send.clone()).is_ready());

    // Each answer lets exactly one held stream out, in the order they were queued.
    for (answered, next) in [(1, 3), (3, 5), (5, 7)] {
        answer(&mut peer, answered).await;
        let (headers, _) = peer.until(|f| f.kind == kind::HEADERS).await;
        assert_eq!(headers.stream, next);
    }
    assert_eq!(within(first).await.unwrap().status(), StatusCode::OK);
    drop(queued);
}

/// A limit of zero holds a new stream until it is raised; the handle holding it is woken
/// then, by the driver, with no other stream having finished.
#[tokio::test]
async fn a_zero_limit_holds_a_stream_and_wakes_its_handle_when_raised() {
    let (mut client, mut peer) = client(&[(setting::MAX_CONCURRENT_STREAMS, 0)]).await;
    client.limit_is(0).await;
    let mut handle = client.send.clone();
    let _held = open(&mut handle);
    assert!(headers_on(&quiet_frames(&mut peer).await).is_empty());
    let waiting = tokio::spawn(handle.ready());

    peer.send(&h2_peer::settings(&[(setting::MAX_CONCURRENT_STREAMS, 1)]))
        .await;
    let (headers, _) = peer.until(|f| f.kind == kind::HEADERS).await;
    assert_eq!(headers.stream, 1);
    within(waiting).await.unwrap().unwrap();
}

/// 15 §4, point 5: "A peer limit reduction may leave existing streams above the new limit:
/// let them finish and admit no more until there is room."
#[tokio::test]
async fn a_lowered_limit_lets_open_streams_finish_and_holds_new_ones_until_room() {
    let (mut client, mut peer) = client(&[(setting::MAX_CONCURRENT_STREAMS, 3)]).await;
    client.limit_is(3).await;
    let open_streams: Vec<_> = (0..3).map(|_| open(&mut client.send.clone())).collect();
    let (_, _) = peer
        .until(|f| f.kind == kind::HEADERS && f.stream == 5)
        .await;

    peer.send(&h2_peer::settings(&[(setting::MAX_CONCURRENT_STREAMS, 1)]))
        .await;
    client.limit_is(1).await;
    let _new = open(&mut client.send.clone());

    for answered in [1, 3] {
        answer(&mut peer, answered).await;
        assert!(headers_on(&peer.settled().await).is_empty(), "no room yet");
    }
    answer(&mut peer, 5).await;
    let (headers, _) = peer.until(|f| f.kind == kind::HEADERS).await;
    assert_eq!(headers.stream, 7);
    for response in open_streams {
        assert_eq!(within(response).await.unwrap().status(), StatusCode::OK);
    }
}

/// 15 §3 and §6: GOAWAY with accepted and unprocessed streams. Streams at or below its last
/// identifier carry on to their answers; those above it fail at once with a GOAWAY error
/// from the remote, which is how an unprocessed stream is recognised: the public error has
/// no last-stream field. New streams fail, and a fresh clone's readiness reports the error
/// immediately rather than waiting.
#[tokio::test]
async fn goaway_fails_only_the_streams_above_its_last_identifier() {
    let (mut client, mut peer) = client(&[(setting::MAX_CONCURRENT_STREAMS, 10)]).await;
    client.limit_is(10).await;
    let mut streams: Vec<_> = (0..3).map(|_| open(&mut client.send.clone())).collect();
    let (_, _) = peer
        .until(|f| f.kind == kind::HEADERS && f.stream == 5)
        .await;

    peer.send(&h2_peer::goaway(3, code::NO_ERROR)).await;
    peer.barrier().await;
    let unprocessed = within(streams.pop().unwrap()).await.unwrap_err();
    assert!(unprocessed.is_go_away() && unprocessed.is_remote());
    assert_eq!(unprocessed.reason(), Some(Reason::NO_ERROR));

    match ready_now(&mut client.send.clone()) {
        Poll::Ready(Err(e)) => assert!(e.is_go_away() && e.is_remote()),
        other => panic!("a fresh clone after GOAWAY: {other:?}"),
    }
    let refused = client.send.send_request(get(), true).unwrap_err();
    assert!(refused.is_go_away());

    answer(&mut peer, 1).await;
    answer(&mut peer, 3).await;
    for response in streams {
        assert_eq!(within(response).await.unwrap().status(), StatusCode::OK);
    }
}

/// The other half of the classification: a stream the GOAWAY counted as processed, whose
/// connection then ends, fails with an I/O error, not a GOAWAY one; and a stream refused
/// with RST_STREAM(REFUSED_STREAM) is a remote reset with that reason. Only these two say
/// "not processed" (RFC 9113 §8.7).
#[tokio::test]
async fn a_processed_stream_on_a_dying_connection_fails_differently_from_an_unprocessed_one() {
    let (mut client, mut peer) = client(&[(setting::MAX_CONCURRENT_STREAMS, 10)]).await;
    client.limit_is(10).await;
    let refused = open(&mut client.send.clone());
    let processed = open(&mut client.send.clone());
    let unprocessed = open(&mut client.send.clone());
    let (_, _) = peer
        .until(|f| f.kind == kind::HEADERS && f.stream == 5)
        .await;

    peer.send(&h2_peer::rst_stream(1, code::REFUSED_STREAM))
        .await;
    let refused = within(refused).await.unwrap_err();
    assert!(refused.is_reset() && refused.is_remote());
    assert_eq!(refused.reason(), Some(Reason::REFUSED_STREAM));

    peer.send(&h2_peer::goaway(3, code::INTERNAL_ERROR)).await;
    let unprocessed = within(unprocessed).await.unwrap_err();
    assert!(unprocessed.is_go_away() && unprocessed.is_remote());
    assert_eq!(unprocessed.reason(), Some(Reason::INTERNAL_ERROR));

    drop(peer);
    let processed = within(processed).await.unwrap_err();
    assert!(processed.is_io(), "{processed:?}");
    assert!(!processed.is_go_away());
}

/// A pool learns of a lost connection from its driver ending, with no stream open to
/// report it, and from a fresh clone's readiness, which fails at once. An idle connection
/// the peer simply closes ends its driver with `Ok`: the end is the signal, not an error.
#[tokio::test]
async fn a_connection_lost_idle_ends_its_driver_and_fails_readiness() {
    let (client, peer) = client(&[]).await;
    drop(peer);
    let ended = within(client.driver).await.unwrap();
    assert!(
        ended.is_ok(),
        "an idle connection closed by its peer: {ended:?}"
    );
    let mut fresh = client.send.clone();
    match ready_now(&mut fresh) {
        Poll::Ready(Err(e)) => assert!(e.is_io(), "{e:?}"),
        other => panic!("readiness on a closed connection: {other:?}"),
    }
}

/// The last handle's drop closes an idle connection with GOAWAY(NO_ERROR); while a stream
/// is still open, the connection waits for it.
#[tokio::test]
async fn dropping_the_last_handle_closes_the_connection_once_its_streams_are_done() {
    let (near, far) = wire();
    let (mut send, connection) = client::Builder::new()
        .handshake::<_, Bytes>(near)
        .await
        .unwrap();
    let driver = tokio::spawn(connection);
    let (mut peer, _) = Peer::accept_as_server(far, &[]).await;
    let response = open(&mut send);
    let (_, _) = peer.until(|f| f.kind == kind::HEADERS).await;
    drop(send);
    let frames = quiet_frames(&mut peer).await;
    assert!(
        frames.iter().all(|f| f.kind != kind::GOAWAY),
        "closed under an open stream: {frames:?}"
    );

    answer(&mut peer, 1).await;
    assert_eq!(within(response).await.unwrap().status(), StatusCode::OK);
    let (goaway, _) = peer.until(|f| f.kind == kind::GOAWAY).await;
    assert_eq!(goaway.goaway(), (0, code::NO_ERROR));
    within(driver).await.unwrap().unwrap();
}

/// Reset/drop order: a stream is reset (CANCEL) only when every handle to it is gone —
/// the response future and the send half both. Once finished both ways, dropping sends
/// nothing.
#[tokio::test]
async fn a_stream_is_cancelled_when_its_last_handle_goes_and_not_before() {
    let (mut client, mut peer) = client(&[]).await;
    let (response, body) = client.send.send_request(get(), false).unwrap();
    let (_, _) = peer.until(|f| f.kind == kind::HEADERS).await;

    drop(response);
    let frames = quiet_frames(&mut peer).await;
    assert!(
        frames.iter().all(|f| f.kind != kind::RST_STREAM),
        "{frames:?}"
    );
    drop(body);
    let (reset, _) = peer.until(|f| f.kind == kind::RST_STREAM).await;
    assert_eq!((reset.stream, reset.reset()), (1, code::CANCEL));

    // A response body dropped part way through cancels the stream too.
    let (response, _) = client.send.send_request(get(), true).unwrap();
    opened(&mut peer, 3).await;
    peer.send(&h2_peer::headers(3, h2_peer::response(200), false))
        .await;
    peer.send(&h2_peer::data(3, b"part", false)).await;
    let body = within(response).await.unwrap().into_body();
    drop(body);
    let (reset, _) = peer.until(|f| f.kind == kind::RST_STREAM).await;
    assert_eq!((reset.stream, reset.reset()), (3, code::CANCEL));

    // A finished stream's handles go quietly.
    let (response, _) = client.send.send_request(get(), true).unwrap();
    opened(&mut peer, 5).await;
    answer(&mut peer, 5).await;
    drop(within(response).await.unwrap());
    let frames = quiet_frames(&mut peer).await;
    assert!(
        frames.iter().all(|f| f.kind != kind::RST_STREAM),
        "{frames:?}"
    );
}

/// 15 §3: "`ResponseFuture::poll_informational` provides upstream 1xx". Interim heads come
/// out in order before the final one; a caller that never asks for them gets the final
/// head alone.
#[tokio::test]
async fn informational_heads_come_before_the_final_one_and_can_be_skipped() {
    let (mut client, mut peer) = client(&[]).await;
    let mut asked = open(&mut client.send);
    let skipped = open(&mut client.send.clone());
    opened(&mut peer, 3).await;
    for stream in [1, 3] {
        peer.send(&h2_peer::headers(
            stream,
            h2_peer::block(&[(":status", "103"), ("link", "</a.css>; rel=preload")]),
            false,
        ))
        .await;
        peer.send(&h2_peer::headers(stream, h2_peer::response(100), false))
            .await;
        answer(&mut peer, stream).await;
    }
    peer.barrier().await;

    let mut interim = Vec::new();
    while let Some(head) = within(poll_fn(|cx| asked.poll_informational(cx))).await {
        interim.push(head.unwrap().status().as_u16());
    }
    assert_eq!(interim, vec![103, 100]);
    assert_eq!(within(asked).await.unwrap().status(), StatusCode::OK);
    assert_eq!(within(skipped).await.unwrap().status(), StatusCode::OK);
}

/// A missing bound: h2 queues every interim head a server sends, with no count. Each is
/// bounded by the header list size; their number is bounded only by the application
/// reading them as they come and refusing past its own limit (14 §8: 16 heads, 128 KiB).
#[tokio::test]
async fn informational_heads_are_queued_without_a_count_limit() {
    let (mut client, mut peer) = client(&[]).await;
    let mut response = open(&mut client.send);
    opened(&mut peer, 1).await;
    for _ in 0..1000 {
        peer.send(&h2_peer::headers(1, h2_peer::response(103), false))
            .await;
    }
    peer.barrier().await;
    let mut queued = 0;
    while let Poll::Ready(Some(head)) =
        response.poll_informational(&mut Context::from_waker(std::task::Waker::noop()))
    {
        head.unwrap();
        queued += 1;
    }
    assert_eq!(queued, 1000);
}

/// 15 §5: "ask for capacity before staging more DATA". `send_data` takes any amount
/// whatever the window, and holds what it cannot send; only capacity bounds staging.
#[tokio::test]
async fn send_data_buffers_beyond_the_window_so_capacity_must_be_asked_for() {
    let (mut client, mut peer) = client(&[]).await;
    let (_response, mut body) = client.send.send_request(get(), false).unwrap();
    assert_eq!(body.capacity(), 0, "nothing reserved, nothing granted");
    body.send_data(Bytes::from(vec![0u8; 1 << 20]), false)
        .unwrap();
    let frames = quiet_frames(&mut peer).await;
    let sent: usize = frames
        .iter()
        .filter(|f| f.kind == kind::DATA)
        .map(|f| f.payload.len())
        .sum();
    assert_eq!(sent, 65_535, "the peer's default window; the rest is held");
}

/// Capacity granted to one stream is at most the smaller of the peer's window and the send
/// buffer: `max_send_buffer_size` is the bound on what a caller that asks first can stage.
#[tokio::test]
async fn granted_capacity_is_bounded_by_the_send_buffer_and_the_window() {
    let mut builder = client::Builder::new();
    builder.max_send_buffer_size(16_384);
    let (mut client, mut peer, _) =
        client_with(&builder, &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)]).await;
    peer.send(&h2_peer::window_update(0, 1 << 20)).await;
    peer.barrier().await;

    let (_response, mut body) = client.send.send_request(get(), false).unwrap();
    body.reserve_capacity(1 << 20);
    let granted = within(poll_fn(|cx| body.poll_capacity(cx)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(granted, 16_384);
    body.send_data(Bytes::from(vec![0u8; granted]), false)
        .unwrap();
    // Once written out, the buffer frees and more is granted.
    let more = within(poll_fn(|cx| body.poll_capacity(cx)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(more, 16_384);
}

/// 15 §3: "`FlowControl::release_capacity` releases both stream and connection receive
/// credit." Nothing is returned when DATA is merely read; releasing it returns credit to
/// the stream and the connection together, once what is unclaimed reaches half of what
/// the peer may still send.
#[tokio::test]
async fn releasing_capacity_returns_stream_and_connection_credit_together() {
    // Default windows, 65,535 on both, so that the two thresholds are the same.
    let (mut client, mut peer) = client(&[]).await;
    let response = open(&mut client.send);
    opened(&mut peer, 1).await;
    peer.send(&h2_peer::headers(1, h2_peer::response(200), false))
        .await;
    peer.send(&h2_peer::data(1, &[0u8; 16_384], false)).await;
    peer.send(&h2_peer::data(1, &[0u8; 16_384], false)).await;
    let mut body: RecvStream = within(response).await.unwrap().into_body();
    let first = within(body.data()).await.unwrap().unwrap();
    let second = within(body.data()).await.unwrap().unwrap();
    assert!(peer.settled().await.is_empty(), "read but not released");

    // 8,192 unclaimed against 32,767 still open to the peer: under half, nothing sent.
    body.flow_control().release_capacity(8_192).unwrap();
    assert!(peer.settled().await.is_empty(), "under half a window");
    body.flow_control()
        .release_capacity(first.len() + second.len() - 8_192)
        .unwrap();
    let mut updates: Vec<_> = peer
        .settled()
        .await
        .into_iter()
        .filter(|f| f.kind == kind::WINDOW_UPDATE)
        .map(|f| (f.stream, f.increment()))
        .collect();
    updates.sort_unstable();
    assert_eq!(updates, vec![(0, 32_768), (1, 32_768)]);
}

/// The receive window is enforced: a peer that sends past it loses the stream, and past
/// the connection window, the connection. This is what makes the window a memory bound.
#[tokio::test]
async fn data_past_the_advertised_window_is_refused() {
    let mut builder = client::Builder::new();
    builder.initial_window_size(16_384);
    let (mut client, mut peer, _) = client_with(&builder, &[]).await;
    let response = open(&mut client.send);
    opened(&mut peer, 1).await;
    peer.send(&h2_peer::headers(1, h2_peer::response(200), false))
        .await;
    peer.send(&h2_peer::data(1, &[0u8; 16_384], false)).await;
    peer.send(&h2_peer::data(1, &[0u8; 1], false)).await;
    let (reset, _) = peer.until(|f| f.kind == kind::RST_STREAM).await;
    assert_eq!((reset.stream, reset.reset()), (1, code::FLOW_CONTROL_ERROR));
    drop(response);

    // The connection window, 65,535 here, spans streams.
    let streams: Vec<_> = (0..5).map(|_| open(&mut client.send.clone())).collect();
    opened(&mut peer, 11).await;
    for stream in [3, 5, 7, 9, 11] {
        peer.send(&h2_peer::headers(stream, h2_peer::response(200), false))
            .await;
        peer.send(&h2_peer::data(stream, &[0u8; 16_384], false))
            .await;
    }
    let (goaway, _) = peer.until(|f| f.kind == kind::GOAWAY).await;
    assert_eq!(goaway.goaway().1, code::FLOW_CONTROL_ERROR);
    drop(streams);
}

/// Stream identifiers run out after 2^30 streams on one client connection, at which point
/// `send_request` fails with a user error. That is not probed here: reaching it takes a
/// thousand million streams, and the only shortcut, `initial_stream_id`, is behind h2's
/// `unstable` feature, which EdgeRush does not turn on. The pool's guard is its own
/// maximum requests per connection, which retires a connection long before (15 §4).
#[test]
fn stream_identifier_exhaustion_is_left_to_the_request_count_retirement() {}

// ===== The server: EdgeRush's downstream hop =====

/// What a probe's server does with each request it accepts.
#[derive(Clone, Copy)]
enum Serve {
    /// Answers 200 at once, with no body.
    Answer,
    /// Hands the request and its responder to the test and does nothing else.
    Hold,
}

type Accepted = (Request<RecvStream>, server::SendResponse<Bytes>);

struct Server {
    accepted: mpsc::UnboundedReceiver<Accepted>,
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<Result<(), h2::Error>>,
}

impl Server {
    /// Starts a graceful shutdown of the connection.
    fn shut_down(&mut self) {
        self.shutdown.take().unwrap().send(()).unwrap();
    }

    async fn next(&mut self) -> Accepted {
        within(self.accepted.recv())
            .await
            .expect("the server ended")
    }
}

/// Runs a server connection in a task of its own, accepting as `how` says.
fn serve(mut connection: server::Connection<DuplexStream, Bytes>, how: Serve) -> Server {
    let (tx, accepted) = mpsc::unbounded_channel();
    let (shutdown, mut stop) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let mut stopping = false;
        loop {
            tokio::select! {
                result = &mut stop, if !stopping => {
                    stopping = true;
                    if result.is_ok() {
                        connection.graceful_shutdown();
                    }
                }
                next = connection.accept() => match next {
                    None => return Ok(()),
                    Some(Err(e)) => return Err(e),
                    Some(Ok((request, mut respond))) => match how {
                        Serve::Answer => {
                            // A stream the peer has already reset refuses its answer.
                            let _ = respond.send_response(Response::new(()), true);
                            drop(request);
                        }
                        Serve::Hold => {
                            let _ = tx.send((request, respond));
                        }
                    },
                },
            }
        }
    });
    Server {
        accepted,
        shutdown: Some(shutdown),
        task,
    }
}

/// Runs a server connection that is driven but never accepts: what arrives waits in h2's
/// queue of pending accepts.
fn drive_only(mut connection: server::Connection<DuplexStream, Bytes>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let _ = poll_fn(|cx| connection.poll_closed(cx)).await;
    })
}

/// An h2 server on one end of a wire and the scripted client on the other, which has sent
/// its preface and read the server's SETTINGS, and acknowledged them if `ack`.
async fn server_with(
    builder: &server::Builder,
    ack: bool,
) -> (
    server::Connection<DuplexStream, Bytes>,
    Peer<DuplexStream>,
    Frame,
) {
    let (near, far) = wire();
    let mut peer = Peer::open_as_client(far, &[]).await;
    let connection = within(builder.handshake::<_, Bytes>(near)).await.unwrap();
    let first = peer.next().await;
    assert_eq!(first.kind, kind::SETTINGS, "a server's first frame");
    if ack {
        peer.send(&h2_peer::settings_ack()).await;
    }
    (connection, peer, first)
}

/// Opens stream `id` from the scripted client with a GET.
async fn request(peer: &mut Peer<DuplexStream>, id: u32, end_stream: bool) {
    peer.send(&h2_peer::headers(
        id,
        h2_peer::request("GET", "/"),
        end_stream,
    ))
    .await;
}

fn goaway_in(frames: &[Frame]) -> Option<(u32, u32)> {
    frames
        .iter()
        .find(|f| f.kind == kind::GOAWAY)
        .map(Frame::goaway)
}

fn resets_in(frames: &[Frame]) -> Vec<(u32, u32)> {
    frames
        .iter()
        .filter(|f| f.kind == kind::RST_STREAM)
        .map(|f| (f.stream, f.reset()))
        .collect()
}

/// Provokes the server `attempts` times, one attempt at a time, and says at which attempt
/// (counted from one) it first closed the connection, and with what code.
async fn goaway_after(
    peer: &mut Peer<DuplexStream>,
    attempts: u32,
    mut provoke: impl AsyncFnMut(&mut Peer<DuplexStream>, u32),
) -> Option<(u32, u32)> {
    for attempt in 1..=attempts {
        provoke(peer, attempt).await;
        if let Some((_, code)) = goaway_in(&peer.settled().await) {
            return Some((attempt, code));
        }
    }
    None
}

/// The server's settings, as the client's were: what it is built with is what it sends,
/// and the connection window is raised by a WINDOW_UPDATE.
#[tokio::test]
async fn a_server_sends_the_settings_it_is_built_with_and_no_others() {
    let (_, _, first) = server_with(&server::Builder::new(), true).await;
    assert_eq!(first.settings(), vec![], "a default server says nothing");

    let mut builder = server::Builder::new();
    builder
        .header_table_size(4096)
        .max_concurrent_streams(100)
        .initial_window_size(65_535)
        .max_frame_size(16_384)
        .max_header_list_size(65_536)
        .initial_connection_window_size(1 << 20);
    let (connection, mut peer, first) = server_with(&builder, true).await;
    let _server = serve(connection, Serve::Answer);
    assert_eq!(
        first.settings(),
        vec![
            (setting::HEADER_TABLE_SIZE, 4096),
            (setting::MAX_CONCURRENT_STREAMS, 100),
            (setting::INITIAL_WINDOW_SIZE, 65_535),
            (setting::MAX_FRAME_SIZE, 16_384),
            (setting::MAX_HEADER_LIST_SIZE, 65_536),
        ]
    );
    let (update, _) = peer.until(|f| f.kind == kind::WINDOW_UPDATE).await;
    assert_eq!((update.stream, update.increment()), (0, (1 << 20) - 65_535));
}

/// The stream limit holds from the first frame, before the client has acknowledged the
/// SETTINGS that announce it: a stream past it is refused, never handed to the server.
#[tokio::test]
async fn a_server_refuses_streams_past_its_limit_even_before_it_is_acknowledged() {
    let mut builder = server::Builder::new();
    builder.max_concurrent_streams(2);
    let (connection, mut peer, _) = server_with(&builder, false).await;
    let mut server = serve(connection, Serve::Hold);
    for id in [1, 3, 5] {
        request(&mut peer, id, false).await;
    }
    let frames = peer.settled().await;
    assert_eq!(resets_in(&frames), vec![(5, code::REFUSED_STREAM)]);
    let first = server.next().await;
    let second = server.next().await;
    assert!(server.accepted.try_recv().is_err(), "only two handed over");
    drop((first, second));
}

/// 15 §3: pending accepts and reset retention. Streams the client opens and resets before
/// the server accepts them wait in h2's queue outside the live-stream count; past
/// `max_pending_accept_reset_streams` the connection is closed with ENHANCE_YOUR_CALM.
#[tokio::test]
async fn resets_waiting_to_be_accepted_are_bounded() {
    let mut builder = server::Builder::new();
    builder.max_pending_accept_reset_streams(5);
    let (connection, mut peer, _) = server_with(&builder, true).await;
    let _driver = drive_only(connection);
    let closed = goaway_after(&mut peer, 20, async |peer, attempt| {
        let id = attempt * 2 - 1;
        request(peer, id, false).await;
        peer.send(&h2_peer::rst_stream(id, code::CANCEL)).await;
    })
    .await;
    assert_eq!(closed, Some((6, code::ENHANCE_YOUR_CALM)));
}

/// A missing bound: the same rapid reset against a server that accepts as streams come
/// never fills that queue. Every stream is handed over, already reset, and the connection
/// stays open; whatever work a request starts is the application's to refuse
/// (CVE-2023-44487). The guard has to be ours: admission before an upstream is opened, and
/// a count of streams reset before their answer.
#[tokio::test]
async fn a_rapid_reset_against_a_server_that_accepts_is_not_bounded_by_h2() {
    let mut builder = server::Builder::new();
    builder.max_pending_accept_reset_streams(5);
    let (connection, mut peer, _) = server_with(&builder, true).await;
    let mut server = serve(connection, Serve::Hold);
    let mut handed_over = 0;
    for id in (1..=199).step_by(2) {
        request(&mut peer, id, false).await;
        peer.send(&h2_peer::rst_stream(id, code::CANCEL)).await;
        let frames = peer.settled().await;
        assert_eq!(goaway_in(&frames), None, "closed at stream {id}");
        while let Ok(accepted) = server.accepted.try_recv() {
            handed_over += 1;
            drop(accepted);
        }
    }
    assert_eq!(
        handed_over, 100,
        "every reset stream was handed to the application"
    );
}

/// Local error resets: each malformed request is refused with a stream reset, and past
/// `max_local_error_reset_streams` the connection is closed with ENHANCE_YOUR_CALM.
#[tokio::test]
async fn resets_a_client_provokes_are_bounded() {
    let mut builder = server::Builder::new();
    builder.max_local_error_reset_streams(Some(3));
    let (connection, mut peer, _) = server_with(&builder, true).await;
    let _server = serve(connection, Serve::Answer);
    let closed = goaway_after(&mut peer, 20, async |peer, attempt| {
        // No `:path`: a malformed request, a stream error (RFC 9113 §8.3.1).
        let block = h2_peer::block(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":authority", "example.com"),
        ]);
        peer.send(&h2_peer::headers(attempt * 2 - 1, block, true))
            .await;
    })
    .await;
    assert_eq!(closed, Some((4, code::ENHANCE_YOUR_CALM)));
}

/// 15 §3: "A check after decoding does not bound the allocation before that check." h2
/// stops keeping fields past `max_header_list_size` and answers 431 itself, without the
/// application seeing the request, and the connection carries on. It goes on decoding,
/// though, and only past four times the limit does it close the connection.
#[tokio::test]
async fn a_header_list_past_its_limit_is_answered_431_and_far_past_it_closes() {
    let mut builder = server::Builder::new();
    builder.max_header_list_size(4096);
    let (connection, mut peer, _) = server_with(&builder, true).await;
    let mut server = serve(connection, Serve::Hold);

    let large = "a".repeat(5000);
    let mut fields = vec![
        (":method", "GET"),
        (":scheme", "http"),
        (":authority", "example.com"),
        (":path", "/"),
    ];
    fields.push(("x-large", &large));
    peer.send(&h2_peer::headers(1, h2_peer::block(&fields), true))
        .await;
    let (refused, _) = peer.until(|f| f.kind == kind::HEADERS).await;
    assert_eq!(refused.stream, 1);
    // The answer is h2's own 431 (`recv.rs`, `is_over_size`); its status is Huffman-coded,
    // which this peer does not decode.
    assert!(refused.has(flag::END_STREAM));
    request(&mut peer, 3, true).await;
    let (next, _) = server.next().await;
    assert_eq!(next.uri().path(), "/", "the next request is handed over");

    // 400 small fields: under 16 KiB on the wire, twice as much by the list's measure
    // (RFC 9113 §6.5.2 counts 32 bytes a field).
    let names: Vec<String> = (0..400).map(|n| format!("x-{n:04}")).collect();
    let mut many = fields[..4].to_vec();
    many.extend(names.iter().map(|n| (n.as_str(), "vvvvvvvvvvvvvvvvvvvv")));
    let block = h2_peer::block(&many);
    assert!(block.len() < 16_384, "fits one frame: {}", block.len());
    peer.send(&h2_peer::headers(5, block, true)).await;
    let (goaway, _) = peer.until(|f| f.kind == kind::GOAWAY).await;
    assert_eq!(goaway.goaway().1, code::ENHANCE_YOUR_CALM);
}

/// A header list is measured whole, however its block is cut into frames: h2 as published
/// measured again from the fields it had kept as each CONTINUATION came, forgetting those past
/// the limit, so that a list closed for its size in one frame was answered 431 in several.
#[tokio::test]
async fn a_header_list_is_measured_the_same_in_one_frame_or_several() {
    // By RFC 9113's measure, 58 bytes a field, against a limit of 4,096: 100 fields are past
    // it and 400 past four times it.
    for (fields, closes) in [(100, false), (400, true)] {
        let names: Vec<String> = (0..fields).map(|n| format!("x-{n:04}")).collect();
        let many: Vec<(&str, &str)> = names
            .iter()
            .map(|name| (name.as_str(), "vvvvvvvvvvvvvvvvvvvv"))
            .collect();
        let block = request_then(&h2_peer::block(&many));
        for frames in [1, 4] {
            let mut builder = server::Builder::new();
            builder.max_header_list_size(4096);
            let (connection, mut peer, _) = server_with(&builder, true).await;
            let _server = serve(connection, Serve::Hold);
            let pieces: Vec<&[u8]> = block.chunks(block.len().div_ceil(frames)).collect();
            for (at, piece) in pieces.iter().enumerate() {
                let (kind, first) = match at {
                    0 => (kind::HEADERS, flag::END_STREAM),
                    _ => (kind::CONTINUATION, 0),
                };
                let last = if at + 1 == pieces.len() {
                    flag::END_HEADERS
                } else {
                    0
                };
                peer.send_if_open(&Frame::new(kind, first | last, 1, piece.to_vec()))
                    .await;
            }
            let sent = peer.settled().await;
            assert_eq!(
                goaway_in(&sent).map(|(_, code)| code),
                closes.then_some(code::ENHANCE_YOUR_CALM),
                "{fields} fields in {frames} frames"
            );
        }
    }
}

/// CONTINUATION without end: the count of frames in one header block is bounded — here
/// five, the floor, since the list limit is under one frame — and one more closes the
/// connection. The frames go back to back: nothing, not even a PING, may come between the
/// pieces of a header block.
#[tokio::test]
async fn continuation_frames_are_bounded() {
    for (continued, closes) in [(5, false), (6, true)] {
        let mut builder = server::Builder::new();
        builder.max_header_list_size(4096);
        let (connection, mut peer, _) = server_with(&builder, true).await;
        let _server = serve(connection, Serve::Answer);
        // The request's block in pieces: one in the HEADERS frame, the others in each
        // CONTINUATION that does not end the block, the rest in the one that does.
        let block = h2_peer::request("GET", "/");
        let (first, rest) = block.split_at(4);
        peer.send(&Frame::new(
            kind::HEADERS,
            flag::END_STREAM,
            1,
            first.to_vec(),
        ))
        .await;
        for byte in &rest[..continued] {
            peer.send_if_open(&Frame::new(kind::CONTINUATION, 0, 1, vec![*byte]))
                .await;
        }
        let last = rest[continued..].to_vec();
        peer.send_if_open(&Frame::new(kind::CONTINUATION, flag::END_HEADERS, 1, last))
            .await;
        let frames = peer.settled().await;
        if closes {
            assert_eq!(
                goaway_in(&frames).map(|(_, code)| code),
                Some(code::ENHANCE_YOUR_CALM)
            );
        } else {
            assert_eq!(goaway_in(&frames), None);
            assert_eq!(headers_on(&frames), vec![1], "answered");
        }
    }
}

/// Empty DATA frames that do not end a stream are limited to 100 for the whole connection;
/// an empty frame that ends a stream is not counted, so a client that ends every request
/// that way is not cut off after a hundred of them.
#[tokio::test]
async fn empty_data_frames_are_limited_unless_they_end_a_stream() {
    let (connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    let _server = serve(connection, Serve::Answer);
    for id in (1..=299).step_by(2) {
        request(&mut peer, id, false).await;
        peer.send(&h2_peer::data(id, b"", true)).await;
    }
    assert_eq!(
        goaway_in(&peer.settled().await),
        None,
        "150 empty final frames"
    );

    let (connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    let _server = serve(connection, Serve::Hold);
    request(&mut peer, 1, false).await;
    let closed = goaway_after(&mut peer, 150, async |peer, _| {
        peer.send(&h2_peer::data(1, b"", false)).await;
    })
    .await;
    assert_eq!(closed, Some((101, code::ENHANCE_YOUR_CALM)));
}

/// 15 §3: "A DATA budget is not a general CPU-per-poll budget." It bounds what small DATA
/// frames cost to hold: each frame under 256 bytes spends 256 less its length until the
/// application takes it, and past the budget the connection closes.
#[tokio::test]
async fn small_data_frames_spend_a_budget() {
    let mut builder = server::Builder::new();
    builder.data_frame_budget(2550);
    let (connection, mut peer, _) = server_with(&builder, true).await;
    let _server = serve(connection, Serve::Hold);
    request(&mut peer, 1, false).await;
    let closed = goaway_after(&mut peer, 50, async |peer, _| {
        peer.send(&h2_peer::data(1, b"x", false)).await;
    })
    .await;
    // 255 each: ten fit in 2,550 exactly, the eleventh does not.
    assert_eq!(closed, Some((11, code::ENHANCE_YOUR_CALM)));
}

/// Before the client acknowledges the server's SETTINGS, its streams have the protocol's
/// default window of 65,535, whatever smaller one the server announced: a stream window
/// below 65,535 bounds nothing until the acknowledgement.
#[tokio::test]
async fn a_smaller_stream_window_applies_only_once_acknowledged() {
    let mut builder = server::Builder::new();
    builder
        .initial_window_size(16_384)
        .initial_connection_window_size(1 << 20);
    let (connection, mut peer, _) = server_with(&builder, false).await;
    let _server = serve(connection, Serve::Hold);
    request(&mut peer, 1, false).await;
    for _ in 0..3 {
        peer.send(&h2_peer::data(1, &[0u8; 16_384], false)).await;
    }
    peer.send(&h2_peer::data(1, &[0u8; 16_383], false)).await;
    let frames = peer.settled().await;
    assert!(resets_in(&frames).is_empty(), "65,535 accepted: {frames:?}");

    peer.send(&h2_peer::settings_ack()).await;
    request(&mut peer, 3, false).await;
    peer.send(&h2_peer::data(3, &[0u8; 16_384], false)).await;
    assert!(resets_in(&peer.settled().await).is_empty());
    peer.send(&h2_peer::data(3, &[0u8; 1], false)).await;
    assert_eq!(
        resets_in(&peer.settled().await),
        vec![(3, code::FLOW_CONTROL_ERROR)]
    );
}

/// As published h2 has it, control frames are answered one at a time: h2 holds one pending
/// PING acknowledgement and one pending SETTINGS acknowledgement, and stops reading until
/// it has written them. A client that floods and never reads is held back by its own
/// socket, not queued for. So every connection whose owner does not set `read_on_owed`.
#[tokio::test]
async fn ping_and_settings_floods_are_held_back_by_the_socket_not_queued() {
    for flood in [h2_peer::ping(*b"floodfld"), h2_peer::settings(&[])] {
        let (near, far) = tokio::io::duplex(4096);
        let client = Peer::open_as_client(far, &[]).await;
        let connection = within(server::Builder::new().handshake::<_, Bytes>(near))
            .await
            .unwrap();
        let _server = serve(connection, Serve::Answer);
        let (mut reading, mut writing) = tokio::io::split(client.into_inner());
        let frame = flood.encode();
        let flooding = tokio::spawn(async move {
            for _ in 0..10_000 {
                tokio::io::AsyncWriteExt::write_all(&mut writing, &frame).await?;
            }
            Ok::<_, std::io::Error>(())
        });
        tokio::time::sleep(QUIET).await;
        assert!(!flooding.is_finished(), "the server read all it was sent");

        // Once the client reads, every one is answered.
        let mut answered = 0;
        while answered < 10_000 {
            let frame = h2_peer::read_frame(&mut reading).await.expect("an answer");
            if frame.kind == flood.kind && frame.has(flag::ACK) {
                answered += 1;
            }
        }
        within(flooding).await.unwrap().unwrap();
    }
}

/// A client that floods with PINGs or SETTINGS and never reads is read on where the owner
/// has the connection read on (`read_on_owed`, vendored, 03 §9): each acknowledgement the
/// socket does not take is owed, queued for the owner to count and judge (`owed`), rather
/// than holding the connection back, which would leave what the client sends next waiting
/// in the socket, counted by nobody. Once it reads, every one is answered.
#[tokio::test]
async fn ping_and_settings_floods_are_read_on_and_owed() {
    for flood in [h2_peer::ping(*b"floodfld"), h2_peer::settings(&[])] {
        let (near, far) = tokio::io::duplex(4096);
        let client = Peer::open_as_client(far, &[]).await;
        let connection = within(
            server::Builder::new()
                .read_on_owed(true)
                .handshake::<_, Bytes>(near),
        )
        .await
        .unwrap();
        let _server = serve(connection, Serve::Answer);
        let (mut reading, mut writing) = tokio::io::split(client.into_inner());
        let frame = flood.encode();
        let flooding = tokio::spawn(async move {
            for _ in 0..10_000 {
                tokio::io::AsyncWriteExt::write_all(&mut writing, &frame).await?;
            }
            Ok::<_, std::io::Error>(())
        });
        // All of it read, though the client has read nothing.
        within(async {
            while !flooding.is_finished() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;

        // Once the client reads, every one is answered.
        let mut answered = 0;
        while answered < 10_000 {
            let frame = h2_peer::read_frame(&mut reading).await.expect("an answer");
            if frame.kind == flood.kind && frame.has(flag::ACK) {
                answered += 1;
            }
        }
        within(flooding).await.unwrap().unwrap();
    }
}

/// What a connection owes a client that reads nothing is counted in what it holds while it
/// waits (vendored, 03 §9), and given back once it is written: a connection that owes
/// nothing again holds what it held before it was flooded.
#[tokio::test]
async fn what_a_connection_owes_is_held_while_it_waits_and_given_back_once_written() {
    let (near, far) = tokio::io::duplex(4096);
    let mut peer = Peer::open_as_client(far, &[]).await;
    let mut connection = within(
        server::Builder::new()
            .read_on_owed(true)
            .handshake::<_, Bytes>(near),
    )
    .await
    .unwrap();
    assert_eq!(peer.next().await.kind, kind::SETTINGS);
    peer.send(&h2_peer::settings_ack()).await;
    processed(&mut connection, &mut peer).await;
    let idle = connection.held();
    // A flood it cannot answer, the client reading nothing, the connection driven meanwhile.
    let flooding = async {
        for n in 0..2_000_u64 {
            peer.send(&h2_peer::ping(n.to_be_bytes())).await;
        }
    };
    let driving = poll_fn(|cx| {
        let _ = connection.poll_closed(cx);
        Poll::<()>::Pending
    });
    tokio::select! {
        () = flooding => {}
        () = driving => unreachable!("the driving never ends"),
    }
    let (owed, held) = (connection.owed(), connection.held());
    assert!(owed > 500, "{owed} owed");
    assert!(
        held >= idle + owed * 8,
        "{held} held, {idle} idle, {owed} owed"
    );
    // Read again: every ack written, and what they held given back.
    processed(&mut connection, &mut peer).await;
    assert_eq!(connection.owed(), 0);
    assert_eq!(connection.held(), idle);
}

/// Streams refused hold a client that reads nothing back by its own socket, as published
/// h2 has it, the refusals written one at a time; where the owner has the connection read
/// on (`read_on_owed`), every one is read and its refusal owed. The run that reads on goes
/// first, so that the other is judged by how long reading it all takes on this machine.
#[tokio::test]
async fn refused_streams_hold_back_a_client_that_reads_nothing_unless_read_on() {
    let mut took = Duration::ZERO;
    for read_on in [true, false] {
        let (near, far) = tokio::io::duplex(4096);
        let client = Peer::open_as_client(far, &[]).await;
        let mut builder = server::Builder::new();
        builder.max_concurrent_streams(0);
        // Off by default: the off run leaves it as it comes.
        if read_on {
            builder.read_on_owed(true);
        }
        let connection = within(builder.handshake::<_, Bytes>(near)).await.unwrap();
        let _server = serve(connection, Serve::Answer);
        let (_reading, mut writing) = tokio::io::split(client.into_inner());
        let flooding = tokio::spawn(async move {
            for n in 0..10_000_u32 {
                let frame = h2_peer::headers(2 * n + 1, h2_peer::request("GET", "/"), true);
                tokio::io::AsyncWriteExt::write_all(&mut writing, &frame.encode()).await?;
            }
            Ok::<_, std::io::Error>(())
        });
        let began = std::time::Instant::now();
        if read_on {
            within(flooding).await.unwrap().unwrap();
            took = began.elapsed();
        } else {
            // Four times as long as reading it all took: one that read on would be done.
            tokio::time::sleep(QUIET.max(took * 4)).await;
            assert!(!flooding.is_finished(), "the server read all it was sent");
        }
    }
}

/// A client whose peer floods it with PINGs and reads nothing is held back by its socket,
/// as published h2 has it — so every client in the workspace but the proxy's upstream one —
/// and reads them all where its owner has it read on (`read_on_owed`). The run that reads on
/// goes first, so that the other is judged by how long reading it all takes on this machine.
#[tokio::test]
async fn a_client_flooded_by_a_peer_that_reads_nothing_is_held_back_unless_read_on() {
    let mut took = Duration::ZERO;
    for read_on in [true, false] {
        let (near, far) = tokio::io::duplex(4096);
        // Off by default: the off run leaves it as it comes.
        let mut builder = client::Builder::new();
        if read_on {
            builder.read_on_owed(true);
        }
        let (_send, connection) = within(builder.handshake::<_, Bytes>(near)).await.unwrap();
        let _driver = tokio::spawn(connection);
        let (peer, _) = Peer::accept_as_server(far, &[]).await;
        let (_reading, mut writing) = tokio::io::split(peer.into_inner());
        let frame = h2_peer::ping(*b"floodfld").encode();
        let flooding = tokio::spawn(async move {
            for _ in 0..10_000 {
                tokio::io::AsyncWriteExt::write_all(&mut writing, &frame).await?;
            }
            Ok::<_, std::io::Error>(())
        });
        let began = std::time::Instant::now();
        if read_on {
            within(flooding).await.unwrap().unwrap();
            took = began.elapsed();
        } else {
            // Four times as long as reading it all took: one that read on would be done.
            tokio::time::sleep(QUIET.max(took * 4)).await;
            assert!(!flooding.is_finished(), "the client read all it was sent");
        }
    }
}

/// A graceful GOAWAY the socket does not take stops the connection reading, as published h2
/// has it; where the owner has it read on (`read_on_owed`), what the client sends next is
/// read all the same, a stream's reset among it.
#[tokio::test]
async fn a_graceful_goaway_the_socket_does_not_take_stops_reading_unless_read_on() {
    for read_on in [false, true] {
        let (near, far) = tokio::io::duplex(4096);
        let mut peer = Peer::open_as_client(far, &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)]).await;
        peer.send(&h2_peer::window_update(0, 1 << 20)).await;
        // Off by default: the off run leaves it as it comes.
        let mut builder = server::Builder::new();
        if read_on {
            builder.read_on_owed(true);
        }
        let connection = within(builder.handshake::<_, Bytes>(near)).await.unwrap();
        let mut server = serve(connection, Serve::Hold);
        peer.send(&h2_peer::headers(1, h2_peer::request("GET", "/"), true))
            .await;
        let (_request, mut respond) = within(server.accepted.recv()).await.unwrap();
        let mut body = respond.send_response(Response::new(()), false).unwrap();
        // An answer that fills the wire and h2's write buffer, the client reading nothing;
        // then the connection is told to go, its GOAWAY waiting behind the answer.
        body.send_data(Bytes::from(vec![0; 1 << 20]), false)
            .unwrap();
        tokio::time::sleep(QUIET).await;
        server.shut_down();
        tokio::time::sleep(QUIET).await;
        peer.send(&h2_peer::rst_stream(1, code::CANCEL)).await;
        let heard = tokio::time::timeout(QUIET, poll_fn(|cx| body.poll_reset(cx))).await;
        assert_eq!(heard.is_ok(), read_on, "{heard:?}");
    }
}

/// 15 §3: "`SendResponse::send_informational` provides downstream 1xx." Interim heads go
/// out in order before the final head, carrying their fields; a status that is not 1xx is
/// refused.
#[tokio::test]
async fn a_server_sends_informational_heads_before_the_final_one() {
    let (near, far) = wire();
    let (refused_tx, refused) = oneshot::channel();
    tokio::spawn(async move {
        let mut connection = server::Builder::new()
            .handshake::<_, Bytes>(near)
            .await
            .unwrap();
        let (_request, mut respond) = connection.accept().await.unwrap().unwrap();
        let not_interim = respond.send_informational(Response::new(()));
        let hint = Response::builder()
            .status(StatusCode::EARLY_HINTS)
            .header("link", "</a.css>; rel=preload")
            .body(())
            .unwrap();
        respond.send_informational(hint).unwrap();
        respond
            .send_informational(Response::builder().status(100).body(()).unwrap())
            .unwrap();
        respond.send_response(Response::new(()), true).unwrap();
        let _ = refused_tx.send(not_interim.is_err());
        let _ = poll_fn(|cx| connection.poll_closed(cx)).await;
    });

    let (mut send, connection) = client::handshake(far).await.unwrap();
    tokio::spawn(connection);
    let mut response = open(&mut send);
    let mut interim = Vec::new();
    while let Some(head) = within(poll_fn(|cx| response.poll_informational(cx))).await {
        let head = head.unwrap();
        interim.push((head.status().as_u16(), head.headers().get("link").cloned()));
    }
    assert_eq!(
        interim,
        vec![
            (103, Some("</a.css>; rel=preload".parse().unwrap())),
            (100, None)
        ]
    );
    assert_eq!(within(response).await.unwrap().status(), StatusCode::OK);
    assert!(within(refused).await.unwrap(), "a 200 as an interim head");
}

/// A library defect, and so a rule for our writer: after the final head has ended the
/// stream, `send_informational` still succeeds, and puts a HEADERS frame on the closed
/// stream — a frame a client must treat as a stream error (RFC 9113 §5.1). The response
/// writer must never send an interim head once the final one is out.
#[tokio::test]
async fn an_interim_head_after_the_final_one_is_sent_on_a_closed_stream() {
    let (connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    let mut server = serve(connection, Serve::Hold);
    request(&mut peer, 1, true).await;
    let (_, mut respond) = server.next().await;
    respond.send_response(Response::new(()), true).unwrap();
    let late = Response::builder().status(103).body(()).unwrap();
    assert!(
        respond.send_informational(late).is_ok(),
        "h2 refuses it now"
    );
    let heads: Vec<_> = peer
        .settled()
        .await
        .into_iter()
        .filter(|f| f.kind == kind::HEADERS)
        .map(|f| (f.stream, f.has(flag::END_STREAM)))
        .collect();
    assert_eq!(
        heads,
        vec![(1, true), (1, false)],
        "a head after the stream's end"
    );
}

/// Graceful shutdown: a GOAWAY naming the largest identifier and a PING, then, once the
/// PING is answered, a GOAWAY naming the last stream it took. Streams up to that one run to
/// their end; a stream opened after it is never handed over; then the connection closes.
#[tokio::test]
async fn graceful_shutdown_announces_takes_what_was_in_flight_and_closes() {
    let (connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    let mut server = serve(connection, Serve::Hold);
    request(&mut peer, 1, true).await;
    let (_, mut first) = server.next().await;
    server.shut_down();
    let (announced, _) = peer.until(|f| f.kind == kind::GOAWAY).await;
    assert_eq!(announced.goaway(), (0x7fff_ffff, code::NO_ERROR));
    let (ping, _) = peer
        .until(|f| f.kind == kind::PING && !f.has(flag::ACK))
        .await;

    // In flight before the client saw the announcement.
    request(&mut peer, 3, true).await;
    peer.send(&Frame::new(kind::PING, flag::ACK, 0, ping.payload.clone()))
        .await;
    let (last, _) = peer.until(|f| f.kind == kind::GOAWAY).await;
    assert_eq!(last.goaway(), (3, code::NO_ERROR));
    request(&mut peer, 5, true).await;
    let (_, mut third) = server.next().await;

    first.send_response(Response::new(()), true).unwrap();
    third.send_response(Response::new(()), true).unwrap();
    let rest = peer.rest().await;
    assert_eq!(headers_on(&rest), vec![1, 3], "{rest:?}");
    assert!(
        server.accepted.try_recv().is_err(),
        "stream 5 was handed over"
    );
    within(server.task).await.unwrap().unwrap();
}

/// Locally reset streams are remembered, up to `max_concurrent_reset_streams` and for
/// `reset_stream_duration`, so that frames still in flight for them are dropped quietly.
/// The count keeps the *first* resets, not the newest: past it a reset stream is forgotten
/// at once, and a late frame for it draws RST_STREAM(STREAM_CLOSED) — a stream error, not
/// the connection error h2's documentation describes. Either way the state held is bounded
/// by the count.
#[tokio::test]
async fn locally_reset_streams_are_remembered_up_to_a_count() {
    let mut builder = server::Builder::new();
    builder
        .max_concurrent_reset_streams(2)
        .reset_stream_duration(Duration::from_secs(60));
    let (connection, mut peer, _) = server_with(&builder, true).await;
    let mut server = serve(connection, Serve::Hold);
    let mut held = Vec::new();
    for id in [1, 3, 5] {
        request(&mut peer, id, false).await;
        held.push(server.next().await);
    }
    for (_, respond) in &mut held {
        respond.send_reset(Reason::CANCEL);
    }
    assert_eq!(
        resets_in(&peer.settled().await),
        vec![(1, code::CANCEL), (3, code::CANCEL), (5, code::CANCEL)]
    );

    let mut late = Vec::new();
    for id in [5, 3, 1] {
        peer.send(&h2_peer::data(id, b"late", false)).await;
        let frames = peer.settled().await;
        assert_eq!(goaway_in(&frames), None);
        late.extend(resets_in(&frames));
    }
    assert_eq!(
        late,
        vec![(5, code::STREAM_CLOSED)],
        "only the third was forgotten"
    );
}

/// A connection says how much DATA it has received and not given back as credit, over all
/// its streams: what it holds of uploads nobody has read, to the byte, and less once one
/// is read and released. Added by the vendored copy (15 §3).
#[tokio::test]
async fn a_server_connection_says_what_it_holds_of_what_was_sent() {
    let (near, far) = wire();
    let (client, server) = tokio::join!(
        client::handshake(far),
        server::Builder::new().handshake::<_, Bytes>(near)
    );
    let (send, connection) = client.unwrap();
    tokio::spawn(connection);
    let mut server = server.unwrap();
    let mut send = within(send.ready()).await.unwrap();
    let mut kept = Vec::new();
    for size in [10_000, 20_000] {
        let request = Request::post("http://example.com/up").body(()).unwrap();
        let (answer, mut body) = send.send_request(request, false).unwrap();
        body.send_data(Bytes::from(vec![1; size]), false).unwrap();
        kept.push((answer, body));
        send = within(send.ready()).await.unwrap();
    }
    // Driven, and nothing read: what was sent is held.
    let mut uploads = Vec::new();
    for _ in 0..100 {
        tokio::select! {
            accepted = server.accept() => {
                let (request, respond) = accepted.unwrap().unwrap();
                uploads.push((request.into_body(), respond));
            }
            () = tokio::time::sleep(Duration::from_millis(10)) => {}
        }
        if uploads.len() == 2 && server.received_unreleased() == 30_000 {
            break;
        }
    }
    assert_eq!(server.received_unreleased(), 30_000);

    // One read and released: only the other is held.
    let (first, _) = uploads.first_mut().unwrap();
    let mut read = 0;
    while read < 10_000 {
        let data = within(first.data()).await.unwrap().unwrap();
        read += data.len();
        first.flow_control().release_capacity(data.len()).unwrap();
    }
    assert_eq!(server.received_unreleased(), 20_000);
}

/// EdgeRush's vendored h2 (`vendor/h2/VENDORED.md`, 14 §3): a server connection with nothing
/// in its buffers gives them back — what it reads frames into, writes them from and decodes
/// Huffman-coded strings in — and makes them again for the next request. That request is
/// served as though they had never gone: its header block refers to what the first put in
/// the HPACK table, and its body and its answer are larger than a read buffer.
#[tokio::test]
async fn a_server_connection_gives_back_its_buffers_and_serves_on() {
    const BODY: usize = 40_000;
    let (near, far) = wire();
    // Asked to give its buffers back, the server says what they held and hold.
    let (asked, mut asking) = mpsc::unbounded_channel::<()>();
    let (told, mut capacities) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut connection = server::Builder::new()
            .handshake::<_, Bytes>(near)
            .await
            .unwrap();
        loop {
            tokio::select! {
                // Accepting first: whatever the client sent is read before a release.
                biased;
                next = connection.accept() => {
                    let Some(Ok((request, mut respond))) = next else { return };
                    tokio::spawn(async move {
                        let long = request.headers()["x-long"].len();
                        let mut body = request.into_body();
                        let mut read = 0;
                        while let Some(data) = body.data().await {
                            let data = data.unwrap();
                            read += data.len();
                            let _ = body.flow_control().release_capacity(data.len());
                        }
                        let mut sending = respond.send_response(Response::new(()), false).unwrap();
                        let answer = format!("{long} {read} ").into_bytes();
                        let mut all = answer.clone();
                        all.resize(BODY, b'a');
                        sending.send_data(Bytes::from(all), true).unwrap();
                    });
                }
                command = asking.recv() => {
                    let Some(()) = command else { return };
                    let before = connection.buffer_capacity();
                    connection.release_buffers();
                    told.send((before, connection.buffer_capacity())).unwrap();
                }
            }
        }
    });

    let (mut send, connection) = client::handshake(far).await.unwrap();
    tokio::spawn(connection);
    // Joined, not repeated with a space after each: a value may not end with one
    // (RFC 9113 §8.2.1).
    let long = ["Huffman-coded where it is shorter"; 60].join(" ");
    for round in 0..2 {
        let request = Request::builder()
            .uri("http://example.com/up")
            .method("POST")
            .version(Version::HTTP_2)
            .header("x-long", long.as_str())
            .body(())
            .unwrap();
        let (response, mut body) = send.send_request(request, false).unwrap();
        body.send_data(Bytes::from(vec![b'u'; BODY]), true).unwrap();
        let mut answer = within(response).await.unwrap().into_body();
        let mut received = Vec::new();
        while let Some(data) = within(answer.data()).await {
            let data = data.unwrap();
            let _ = answer.flow_control().release_capacity(data.len());
            received.extend_from_slice(&data);
        }
        assert_eq!(received.len(), BODY, "round {round}");
        assert!(
            received.starts_with(format!("{} {BODY} ", long.len()).as_bytes()),
            "round {round}: {:?}",
            String::from_utf8_lossy(&received[..32])
        );

        asked.send(()).unwrap();
        let (before, after) = within(capacities.recv()).await.unwrap();
        // They were there, made again in the second round: the write buffer at its 16 KiB
        // and what is left of the others, which frames and strings are cut from.
        assert!(before > 16 * 1024, "round {round}: {before} before");
        assert_eq!(after, 0, "round {round}: {after} after, {before} before");
    }
}

/// And what is waiting in them is never given back with them: a server that asks to give
/// its buffers back every time it is polled, over a pipe so narrow that every read and write
/// is part of a frame, still carries a 40 KB upload, a 40 KB answer and header blocks split
/// across frames, both ways, byte for byte. An answer's body goes around the write buffer,
/// but its head goes through it.
#[tokio::test]
async fn a_server_connection_keeps_what_waits_in_its_buffers() {
    const BODY: usize = 40_000;
    let (near, far) = tokio::io::duplex(1024);
    tokio::spawn(async move {
        let mut connection = server::Builder::new()
            .handshake::<_, Bytes>(near)
            .await
            .unwrap();
        while let Some(Ok((request, mut respond))) = poll_fn(|cx| {
            connection.release_buffers();
            connection.poll_accept(cx)
        })
        .await
        {
            tokio::spawn(async move {
                let long = request.headers()["x-long"].clone();
                let mut body = request.into_body();
                let mut read = Vec::new();
                while let Some(data) = body.data().await {
                    let data = data.unwrap();
                    let _ = body.flow_control().release_capacity(data.len());
                    read.extend_from_slice(&data);
                }
                let mut head = Response::new(());
                head.headers_mut().insert("x-long", long);
                let mut sending = respond.send_response(head, false).unwrap();
                sending.send_data(Bytes::from(read), true).unwrap();
            });
        }
    });

    let (mut send, connection) = client::handshake(far).await.unwrap();
    tokio::spawn(connection);
    // Past a frame, so that the header block goes as HEADERS and CONTINUATION.
    let long: String = (0..20_000)
        .map(|at| char::from(b'a' + (at % 26) as u8))
        .collect();
    let upload: Vec<u8> = (0..BODY).map(|at| (at % 251) as u8).collect();
    let request = Request::builder()
        .uri("http://example.com/up")
        .method("POST")
        .version(Version::HTTP_2)
        .header("x-long", long.as_str())
        .body(())
        .unwrap();
    let (response, mut body) = send.send_request(request, false).unwrap();
    body.send_data(Bytes::from(upload.clone()), true).unwrap();
    let (head, mut answer) = within(response).await.unwrap().into_parts();
    assert!(
        head.headers["x-long"] == long.as_str(),
        "the answer's long header"
    );
    let mut received = Vec::new();
    while let Some(data) = within(answer.data()).await {
        let data = data.unwrap();
        let _ = answer.flow_control().release_capacity(data.len());
        received.extend_from_slice(&data);
    }
    assert!(received == upload, "{} bytes came back", received.len());
}

// ===== Malformed messages: refused by EdgeRush's copy =====

/// A GET's header block with one more field, `x-env: value`.
fn get_with(value: &str) -> Vec<u8> {
    h2_peer::block(&[
        (":method", "GET"),
        (":scheme", "http"),
        (":authority", "example.com"),
        (":path", "/"),
        ("x-env", value),
    ])
}

/// What `stream` was reset with, once the peer has seen it reset.
async fn reset_of(peer: &mut Peer<DuplexStream>, stream: u32) -> u32 {
    let (reset, _) = within(peer.until(|f| f.kind == kind::RST_STREAM && f.stream == stream)).await;
    reset.reset()
}

/// RFC 9113 §8.2.1: a field value that starts or ends with whitespace makes a message
/// malformed. h2 as published takes it, `HeaderValue` allowing SP and HTAB anywhere; this
/// copy resets the stream with PROTOCOL_ERROR before the application sees the request
/// (vendor/h2/VENDORED.md). An empty value, and whitespace inside one, are well formed.
#[tokio::test]
async fn a_request_field_value_with_whitespace_at_either_end_is_reset() {
    let (connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    let mut server = serve(connection, Serve::Hold);
    for (stream, value) in [(1, " a"), (3, "a "), (5, "\ta"), (7, "a\t"), (9, " ")] {
        peer.send(&h2_peer::headers(stream, get_with(value), true))
            .await;
        assert_eq!(
            reset_of(&mut peer, stream).await,
            code::PROTOCOL_ERROR,
            "{value:?}"
        );
    }
    for (stream, value) in [(11, ""), (13, "a \tb")] {
        peer.send(&h2_peer::headers(stream, get_with(value), true))
            .await;
        let (request, _) = server.next().await;
        assert_eq!(request.headers()["x-env"], value);
    }
    assert!(
        server.accepted.try_recv().is_err(),
        "only the well-formed requests were handed over"
    );
}

/// Those resets are h2's own, so they count towards `max_local_error_reset_streams` as
/// any other malformed request does (15 §3's bound on resets a client provokes).
#[tokio::test]
async fn resets_for_whitespace_at_either_end_are_bounded() {
    let mut builder = server::Builder::new();
    builder.max_local_error_reset_streams(Some(3));
    let (connection, mut peer, _) = server_with(&builder, true).await;
    let _server = serve(connection, Serve::Answer);
    let closed = goaway_after(&mut peer, 20, async |peer, attempt| {
        peer.send(&h2_peer::headers(attempt * 2 - 1, get_with(" a"), true))
            .await;
    })
    .await;
    assert_eq!(closed, Some((4, code::ENHANCE_YOUR_CALM)));
}

/// A request's trailers are held to the same rule: the stream is reset, and the reading
/// application told so.
#[tokio::test]
async fn request_trailers_with_whitespace_at_either_end_are_reset() {
    let (connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    let mut server = serve(connection, Serve::Hold);
    request(&mut peer, 1, false).await;
    let (request, _respond) = server.next().await;
    peer.send(&h2_peer::headers(
        1,
        h2_peer::block(&[("x-sum", "1 ")]),
        true,
    ))
    .await;
    assert_eq!(reset_of(&mut peer, 1).await, code::PROTOCOL_ERROR);
    let read = within(request.into_body().trailers()).await;
    assert_eq!(
        read.map_err(|error| error.reason()).err(),
        Some(Some(Reason::PROTOCOL_ERROR)),
        "the application reads a reset"
    );
}

/// The client half refuses such an answer (RFC 9113 §8.1.1: "Clients MUST NOT accept a
/// malformed response"), in its head and in its trailers.
#[tokio::test]
async fn an_answer_with_whitespace_at_either_end_of_a_field_value_is_reset() {
    let (mut client, mut peer) = client(&[]).await;
    let head = open(&mut client.send);
    opened(&mut peer, 1).await;
    peer.send(&h2_peer::headers(
        1,
        h2_peer::block(&[(":status", "200"), ("x-env", "\ta")]),
        true,
    ))
    .await;
    let refused = within(head).await.map(|answer| answer.status());
    assert_eq!(
        refused.map_err(|error| error.reason()).err(),
        Some(Some(Reason::PROTOCOL_ERROR))
    );
    assert_eq!(reset_of(&mut peer, 1).await, code::PROTOCOL_ERROR);

    let trailed = open(&mut client.send);
    opened(&mut peer, 3).await;
    peer.send(&h2_peer::headers(3, h2_peer::response(200), false))
        .await;
    peer.send(&h2_peer::headers(
        3,
        h2_peer::block(&[("grpc-message", "a ")]),
        true,
    ))
    .await;
    let mut body = within(trailed).await.unwrap().into_body();
    let read = within(body.trailers()).await;
    assert_eq!(
        read.map_err(|error| error.reason()).err(),
        Some(Some(Reason::PROTOCOL_ERROR))
    );
    assert_eq!(reset_of(&mut peer, 3).await, code::PROTOCOL_ERROR);
}

/// RFC 9113 §8.3.1: `:path` is the target's path and query; a fragment is no part of a
/// valid one. h2 as published builds the URI with `http`, which cuts a fragment off without
/// a word, so `/a#b` would be handed over as `/a`; this copy resets the stream with
/// PROTOCOL_ERROR, as any malformed request, and the application never sees it.
#[tokio::test]
async fn a_path_with_a_fragment_is_reset() {
    let (connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    let mut server = serve(connection, Serve::Hold);
    for (stream, path) in [(1, "/a#b"), (3, "/a?q=1#b"), (5, "/#")] {
        peer.send(&h2_peer::headers(
            stream,
            h2_peer::request("GET", path),
            true,
        ))
        .await;
        assert_eq!(
            reset_of(&mut peer, stream).await,
            code::PROTOCOL_ERROR,
            "{path:?}"
        );
    }
    peer.send(&h2_peer::headers(
        7,
        h2_peer::request("GET", "/a?q=1"),
        true,
    ))
    .await;
    let (request, _) = server.next().await;
    assert_eq!(request.uri().path_and_query().unwrap().as_str(), "/a?q=1");
    assert!(
        server.accepted.try_recv().is_err(),
        "only the well-formed request was handed over"
    );
}

/// RFC 9113 §8.3.2: every answer carries `:status`, and one without is malformed. h2 as
/// published took it for a 200; this copy resets the stream with PROTOCOL_ERROR, a final
/// head after a 103 included (h2's own fix, `3c5f61c`, not yet released). An answer is
/// taken on the next stream as before.
#[tokio::test]
async fn an_answer_without_a_status_is_reset() {
    let (mut client, mut peer) = client(&[]).await;
    let bare = open(&mut client.send);
    opened(&mut peer, 1).await;
    peer.send(&h2_peer::headers(
        1,
        h2_peer::block(&[("content-type", "text/plain")]),
        true,
    ))
    .await;
    let refused = within(bare).await.map(|answer| answer.status());
    assert_eq!(
        refused.map_err(|error| error.reason()).err(),
        Some(Some(Reason::PROTOCOL_ERROR))
    );
    // That head ended a stream the request had ended too: closed both ways, it is not
    // reset as well. The one after the 103 is still open, and is.

    let after_early_hints = open(&mut client.send);
    opened(&mut peer, 3).await;
    peer.send(&h2_peer::headers(3, h2_peer::response(103), false))
        .await;
    peer.send(&h2_peer::headers(
        3,
        h2_peer::block(&[("server", "test")]),
        false,
    ))
    .await;
    let refused = within(after_early_hints)
        .await
        .map(|answer| answer.status());
    assert_eq!(
        refused.map_err(|error| error.reason()).err(),
        Some(Some(Reason::PROTOCOL_ERROR))
    );
    assert_eq!(reset_of(&mut peer, 3).await, code::PROTOCOL_ERROR);

    let taken = open(&mut client.send);
    opened(&mut peer, 5).await;
    peer.send(&h2_peer::headers(5, h2_peer::response(204), true))
        .await;
    assert_eq!(
        within(taken).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
}

/// RFC 9113 §8.3: the pseudo-fields of a request do not appear in an answer, which is
/// malformed if they do. h2 as published set them aside; this copy resets the stream.
#[tokio::test]
async fn an_answer_with_a_requests_pseudo_field_is_reset() {
    let (mut client, mut peer) = client(&[]).await;
    let head = open(&mut client.send);
    opened(&mut peer, 1).await;
    peer.send(&h2_peer::headers(
        1,
        h2_peer::block(&[(":status", "200"), (":path", "/elsewhere")]),
        false,
    ))
    .await;
    let refused = within(head).await.map(|answer| answer.status());
    assert_eq!(
        refused.map_err(|error| error.reason()).err(),
        Some(Some(Reason::PROTOCOL_ERROR))
    );
    assert_eq!(reset_of(&mut peer, 1).await, code::PROTOCOL_ERROR);
}

/// RFC 9113 §8.1: pseudo-fields in trailers make a message malformed. h2 as published
/// dropped them and passed the rest on; this copy refuses the answer.
#[tokio::test]
async fn an_answers_trailers_with_a_pseudo_field_are_refused() {
    let (mut client, mut peer) = client(&[]).await;
    let answered = open(&mut client.send);
    opened(&mut peer, 1).await;
    peer.send(&h2_peer::headers(1, h2_peer::response(200), false))
        .await;
    peer.send(&h2_peer::headers(
        1,
        h2_peer::block(&[(":status", "500"), ("grpc-status", "0")]),
        true,
    ))
    .await;
    let mut body = within(answered).await.unwrap().into_body();
    let read = within(body.trailers()).await;
    assert_eq!(
        read.map_err(|error| error.reason()).err(),
        Some(Some(Reason::PROTOCOL_ERROR))
    );
    // The trailers ended a stream the request had ended: closed both ways, it is not
    // reset as well.
}

/// The same for a request's trailers on the server, where the answer is still to come: the
/// stream is reset.
#[tokio::test]
async fn a_requests_trailers_with_a_pseudo_field_are_reset() {
    let (connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    let mut server = serve(connection, Serve::Hold);
    request(&mut peer, 1, false).await;
    let (request, _respond) = server.next().await;
    peer.send(&h2_peer::headers(
        1,
        h2_peer::block(&[(":path", "/other"), ("x-sum", "1")]),
        true,
    ))
    .await;
    assert_eq!(reset_of(&mut peer, 1).await, code::PROTOCOL_ERROR);
    let read = within(request.into_body().trailers()).await;
    assert_eq!(
        read.map_err(|error| error.reason()).err(),
        Some(Some(Reason::PROTOCOL_ERROR))
    );
}

/// Trailers past the header list limit are refused whole: h2 as published kept the fields it
/// had room for and handed those over as if they were all, so that a `grpc-status` after them
/// was lost with nothing to say so. An answer's fail its body.
#[tokio::test]
async fn an_answers_trailers_past_the_header_list_limit_are_refused() {
    let mut builder = client::Builder::new();
    builder.max_header_list_size(4096);
    let (mut client, mut peer, _) = client_with(&builder, &[]).await;
    let answered = open(&mut client.send);
    opened(&mut peer, 1).await;
    peer.send(&h2_peer::headers(1, h2_peer::response(200), false))
        .await;
    let large = "a".repeat(5000);
    peer.send(&h2_peer::headers(
        1,
        h2_peer::block(&[("x-first", "1"), ("x-large", &large), ("grpc-status", "13")]),
        true,
    ))
    .await;
    let mut body = within(answered).await.unwrap().into_body();
    let read = within(body.trailers()).await;
    assert_eq!(
        read.map_err(|error| error.reason()).err(),
        Some(Some(Reason::PROTOCOL_ERROR))
    );
}

/// The same for a request's: its stream is reset, and the connection goes on.
#[tokio::test]
async fn a_requests_trailers_past_the_header_list_limit_are_reset() {
    let mut builder = server::Builder::new();
    builder.max_header_list_size(4096);
    let (connection, mut peer, _) = server_with(&builder, true).await;
    let mut server = serve(connection, Serve::Hold);
    request(&mut peer, 1, false).await;
    let (first, _respond) = server.next().await;
    let large = "a".repeat(5000);
    peer.send(&h2_peer::headers(
        1,
        h2_peer::block(&[("x-first", "1"), ("x-large", &large)]),
        true,
    ))
    .await;
    assert_eq!(reset_of(&mut peer, 1).await, code::PROTOCOL_ERROR);
    let read = within(first.into_body().trailers()).await;
    assert_eq!(
        read.map_err(|error| error.reason()).err(),
        Some(Some(Reason::PROTOCOL_ERROR))
    );
    request(&mut peer, 3, true).await;
    let (next, _) = server.next().await;
    assert_eq!(next.uri().path(), "/", "the next request is handed over");
}

/// RFC 9113 §6.8: a GOAWAY applies to the connection, and one with a stream identifier
/// other than 0 is a connection error PROTOCOL_ERROR. h2 as published took it for a
/// graceful GOAWAY and answered GOAWAY(NO_ERROR); this copy refuses it (h2's own fix,
/// `d4a37fc`, not yet released).
#[tokio::test]
async fn a_goaway_on_a_stream_is_a_connection_error_to_a_server() {
    let (connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    let _server = serve(connection, Serve::Answer);
    let mut payload = 0_u32.to_be_bytes().to_vec();
    payload.extend_from_slice(&code::NO_ERROR.to_be_bytes());
    peer.send(&Frame::new(kind::GOAWAY, 0, 1, payload)).await;
    let frames = peer.drain_for(QUIET).await;
    assert_eq!(
        goaway_in(&frames).map(|(_, code)| code),
        Some(code::PROTOCOL_ERROR),
        "{frames:?}"
    );
}

/// The same frames are read by h2's client: an upstream's GOAWAY on a stream ends the
/// connection with PROTOCOL_ERROR, and the stream open on it fails with that, where a
/// graceful GOAWAY that counted it processed would have left it to be answered.
#[tokio::test]
async fn a_goaway_on_a_stream_is_a_connection_error_to_a_client() {
    let (mut client, mut peer) = client(&[]).await;
    let open = open(&mut client.send);
    opened(&mut peer, 1).await;
    let mut payload = 1_u32.to_be_bytes().to_vec();
    payload.extend_from_slice(&code::NO_ERROR.to_be_bytes());
    peer.send(&Frame::new(kind::GOAWAY, 0, 1, payload)).await;
    let frames = quiet_frames(&mut peer).await;
    assert_eq!(
        goaway_in(&frames).map(|(_, code)| code),
        Some(code::PROTOCOL_ERROR),
        "{frames:?}"
    );
    let failed = within(open).await.map(|answer| answer.status());
    assert_eq!(
        failed.map_err(|error| error.reason()).err(),
        Some(Some(Reason::PROTOCOL_ERROR))
    );
}

/// A field as a literal "never indexed" with a literal name, without Huffman coding (RFC
/// 7541 §6.2.3), to follow a block of `h2_peer::block`'s.
fn never_indexed(name: &str, value: &str) -> Vec<u8> {
    let mut out = vec![0x10];
    for part in [name, value] {
        out.push(u8::try_from(part.len()).unwrap());
        out.extend_from_slice(part.as_bytes());
    }
    out
}

/// RFC 7541 §6.2.3: an intermediary re-encodes a field it was sent "never indexed" the same
/// way. h2 as published dropped the mark when it decoded one; this copy marks its value
/// sensitive, which h2's encoder never indexes, so a request handed over keeps it for the
/// hop after. A field sent otherwise is not marked.
#[tokio::test]
async fn a_requests_field_sent_never_indexed_is_handed_over_sensitive() {
    let (connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    let mut server = serve(connection, Serve::Hold);
    let mut block = h2_peer::request("GET", "/");
    block.extend(h2_peer::block(&[("x-plain", "a")]));
    block.extend(never_indexed("x-api-key", "secret"));
    peer.send(&h2_peer::headers(1, block, true)).await;
    let (request, _) = server.next().await;
    assert!(request.headers()["x-api-key"].is_sensitive());
    assert!(!request.headers()["x-plain"].is_sensitive());
}

/// The same for an answer's fields, which h2's client decodes.
#[tokio::test]
async fn an_answers_field_sent_never_indexed_is_handed_over_sensitive() {
    let (mut client, mut peer) = client(&[]).await;
    let answered = open(&mut client.send);
    opened(&mut peer, 1).await;
    let mut block = h2_peer::response(200);
    block.extend(h2_peer::block(&[("x-plain", "a")]));
    block.extend(never_indexed("x-token", "secret"));
    peer.send(&h2_peer::headers(1, block, true)).await;
    let answer = within(answered).await.unwrap();
    assert!(answer.headers()["x-token"].is_sensitive());
    assert!(!answer.headers()["x-plain"].is_sensitive());
}

// ===== What a server holds of what its peer sent, and what it may allocate =====
//
// EdgeRush's vendored h2 says what a server connection holds of what its peer sent
// (`held`), takes each allocation for it from a grant its owner sets before polling
// (`set_grant`), and says what a head it hands over held (`server::head_held`): 15 §3, and
// `vendor/h2/VENDORED.md`.

/// Polls `connection` until everything the peer has sent so far is read and acted on: the
/// peer's PING comes back once it is. The frames the server sent meanwhile are returned.
async fn processed(
    connection: &mut server::Connection<DuplexStream, Bytes>,
    peer: &mut Peer<DuplexStream>,
) -> Vec<Frame> {
    let driving = poll_fn(|cx| {
        let _ = connection.poll_closed(cx);
        Poll::<()>::Pending
    });
    tokio::select! {
        frames = peer.barrier() => frames,
        () = driving => unreachable!("the driving never ends"),
    }
}

/// Polls `connection` a few times: enough to read what the peer has written, which waits
/// whole in the wire's buffer. For a peer half way through a header block, which may send
/// nothing else until the block is done (RFC 9113 §6.10), so [`processed`]'s PING may not.
async fn polled(connection: &mut server::Connection<DuplexStream, Bytes>) {
    for _ in 0..5 {
        poll_fn(|cx| {
            let _ = connection.poll_closed(cx);
            Poll::Ready(())
        })
        .await;
        tokio::task::yield_now().await;
    }
}

/// The GOAWAY `connection` sends, driving it until it does.
async fn goaway_driven(
    connection: &mut server::Connection<DuplexStream, Bytes>,
    peer: &mut Peer<DuplexStream>,
) -> (u32, u32) {
    let driving = poll_fn(|cx| {
        let _ = connection.poll_closed(cx);
        Poll::<()>::Pending
    });
    tokio::select! {
        (frame, _) = peer.until(|frame| frame.kind == kind::GOAWAY) => frame.goaway(),
        () = driving => unreachable!("the driving never ends"),
    }
}

/// A request's pseudo-fields, then `rest` as it is.
fn request_then(rest: &[u8]) -> Vec<u8> {
    let mut block = h2_peer::request("GET", "/");
    block.extend_from_slice(rest);
    block
}

/// A field with a literal name, added to the decoder's dynamic table (RFC 7541 §6.2.1).
fn indexed_literal(name: &str, value: &str) -> Vec<u8> {
    let mut out = vec![0x40, u8::try_from(name.len()).unwrap()];
    out.extend_from_slice(name.as_bytes());
    out.push(u8::try_from(value.len()).unwrap());
    out.extend_from_slice(value.as_bytes());
    out
}

/// A head h2 has decoded and not yet handed over is counted in what the connection holds;
/// as it is accepted it leaves the count and says what it held, for its new owner to be
/// charged as the connection stops counting it.
#[tokio::test]
async fn a_head_waiting_to_be_accepted_is_held_and_handed_over_with_its_count() {
    let (mut connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    processed(&mut connection, &mut peer).await;
    let idle = connection.held();
    let many: Vec<(String, String)> = (0..20)
        .map(|n| (format!("x-field-{n}"), "v".repeat(100)))
        .collect();
    let fields: Vec<(&str, &str)> = many.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
    peer.send(&h2_peer::headers(
        1,
        request_then(&h2_peer::block(&fields)),
        true,
    ))
    .await;
    processed(&mut connection, &mut peer).await;
    let waiting = connection.held();
    assert!(
        waiting > idle + 20 * 100,
        "{idle} idle, {waiting} with a head waiting"
    );
    let (request, _respond) = within(poll_fn(|cx| connection.poll_accept(cx)))
        .await
        .unwrap()
        .unwrap();
    let handed = h2::server::head_held(&request);
    assert!(handed >= 20 * 100, "the head said it held {handed}");
    assert_eq!(connection.held(), waiting - handed);
}

/// A method that is not a standard one, and an extended CONNECT's `:protocol`, are kept as
/// they came for as long as the request is, up to the header list's limit: both are counted
/// in what a head holds, as it waits and as it is handed over.
#[tokio::test]
async fn a_heads_method_and_protocol_are_held_and_handed_over_with_it() {
    /// What a head of `fields` holds as it waits to be accepted, and as it is handed over.
    async fn held(fields: &[(&str, &str)]) -> (usize, usize) {
        let mut builder = server::Builder::new();
        builder.enable_connect_protocol();
        let (mut connection, mut peer, _) = server_with(&builder, true).await;
        processed(&mut connection, &mut peer).await;
        let idle = connection.held();
        peer.send(&h2_peer::headers(1, h2_peer::block(fields), false))
            .await;
        processed(&mut connection, &mut peer).await;
        let waiting = connection.held();
        let (request, _respond) = within(poll_fn(|cx| connection.poll_accept(cx)))
            .await
            .unwrap()
            .unwrap();
        let handed = h2::server::head_held(&request);
        assert_eq!(connection.held(), waiting - handed);
        (waiting - idle, handed)
    }
    let (short, long) = ("M".repeat(100), "M".repeat(5100));
    let head = |method, protocol| {
        let mut fields = vec![
            (":method", method),
            (":scheme", "http"),
            (":authority", "example.com"),
            (":path", "/"),
        ];
        fields.extend(protocol);
        fields
    };
    for (what, small, large) in [
        ("method", head(&short, None), head(&long, None)),
        (
            "protocol",
            head("CONNECT", Some((":protocol", short.as_str()))),
            head("CONNECT", Some((":protocol", long.as_str()))),
        ),
    ] {
        let (small, large) = (held(&small).await, held(&large).await);
        assert_eq!(
            (large.0 - small.0, large.1 - small.1),
            (5000, 5000),
            "a {what} 5,000 bytes longer"
        );
    }
}

/// A stream whose head there is no grant to decode is refused with REFUSED_STREAM and
/// takes nothing: the head is decoded all the same, so that what it added to the HPACK
/// table is there for the next head that refers to it, and none of it is kept. The
/// connection goes on.
#[tokio::test]
async fn a_head_with_no_grant_to_decode_is_refused_and_its_table_entries_kept() {
    let (mut connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    processed(&mut connection, &mut peer).await;
    let idle = connection.held();
    connection.set_grant(0);
    peer.send(&h2_peer::headers(
        1,
        request_then(&indexed_literal("x-kept", "v1")),
        true,
    ))
    .await;
    let mut frames = processed(&mut connection, &mut peer).await;
    frames.extend(processed(&mut connection, &mut peer).await);
    assert_eq!(resets_in(&frames), [(1, code::REFUSED_STREAM)]);
    assert_eq!(goaway_in(&frames), None);
    // Nothing kept but the entry the head added to the table — its own bytes and 32 more
    // by RFC 7541's measure — and the table's room for its first entries; a stream's place
    // alone would be far more.
    let entry = 32 + "x-kept".len() + "v1".len();
    assert!(
        (idle + entry..=idle + entry + 512).contains(&connection.held()),
        "{idle} idle, {} after a refused stream",
        connection.held()
    );
    connection.set_grant(usize::MAX);
    // The first entry of the dynamic table, index 62 (RFC 7541 §2.3.3).
    peer.send(&h2_peer::headers(3, request_then(&[0x80 | 62]), true))
        .await;
    processed(&mut connection, &mut peer).await;
    let (request, _respond) = within(poll_fn(|cx| connection.poll_accept(cx)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(request.headers()["x-kept"], "v1");
}

/// A header block left unfinished between polls is held — what is left of it undecoded, in
/// a buffer of its own, and the fields decoded so far — until its last frame comes; then
/// the head it makes is held instead.
#[tokio::test]
async fn an_unfinished_header_block_is_held_across_polls() {
    let (mut connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    processed(&mut connection, &mut peer).await;
    let idle = connection.held();
    let value = "a".repeat(4000);
    let block = request_then(&h2_peer::block(&[("x-big", &value)]));
    let (first, rest) = block.split_at(3000);
    peer.send(&Frame::new(
        kind::HEADERS,
        flag::END_STREAM,
        1,
        first.to_vec(),
    ))
    .await;
    polled(&mut connection).await;
    let unfinished = connection.held();
    assert!(
        unfinished >= idle + 2500,
        "{idle} idle, {unfinished} with a block unfinished"
    );
    // And still after another poll with nothing new.
    polled(&mut connection).await;
    assert_eq!(connection.held(), unfinished);
    peer.send(&Frame::new(
        kind::CONTINUATION,
        flag::END_HEADERS,
        1,
        rest.to_vec(),
    ))
    .await;
    polled(&mut connection).await;
    let (request, _respond) = within(poll_fn(|cx| connection.poll_accept(cx)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(request.headers()["x-big"].len(), 4000);
}

/// An unfinished header block whose remainder the grant does not cover closes the
/// connection with ENHANCE_YOUR_CALM: it cannot be refused part way, and its HPACK state
/// cannot be kept without it.
#[tokio::test]
async fn an_unfinished_header_block_past_the_grant_closes_the_connection() {
    let (mut connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    processed(&mut connection, &mut peer).await;
    let value = "a".repeat(12_000);
    let block = request_then(&h2_peer::block(&[("x-big", &value)]));
    let (first, rest) = block.split_at(3000);
    let (second, _) = rest.split_at(6000);
    peer.send(&Frame::new(
        kind::HEADERS,
        flag::END_STREAM,
        1,
        first.to_vec(),
    ))
    .await;
    polled(&mut connection).await;
    connection.set_grant(1000);
    peer.send(&Frame::new(kind::CONTINUATION, 0, 1, second.to_vec()))
        .await;
    let (_, code) = goaway_driven(&mut connection, &mut peer).await;
    assert_eq!(code, code::ENHANCE_YOUR_CALM);
}

/// Trailers the grant does not cover reset their stream with ENHANCE_YOUR_CALM rather than
/// be kept; the connection goes on.
#[tokio::test]
async fn trailers_past_the_grant_reset_their_stream() {
    let (mut connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    request(&mut peer, 1, false).await;
    processed(&mut connection, &mut peer).await;
    let (_request, _respond) = within(poll_fn(|cx| connection.poll_accept(cx)))
        .await
        .unwrap()
        .unwrap();
    connection.set_grant(0);
    peer.send(&h2_peer::headers(
        1,
        h2_peer::block(&[("x-trailer", "t")]),
        true,
    ))
    .await;
    // A PING's acknowledgement may go ahead of a reset queued before it: two barriers.
    let mut frames = processed(&mut connection, &mut peer).await;
    frames.extend(processed(&mut connection, &mut peer).await);
    assert_eq!(resets_in(&frames), [(1, code::ENHANCE_YOUR_CALM)]);
    assert_eq!(goaway_in(&frames), None);
}

/// A stream's place is charged by the room the slab adds, once: streams taken one at a
/// time reuse the place the first made, and the count stays; more at once than the slab
/// has room for grow it, and the count with it.
#[tokio::test]
async fn a_streams_place_is_charged_by_the_room_it_adds() {
    let (mut connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    let mut held = Vec::new();
    for id in [1, 3, 5, 7] {
        request(&mut peer, id, true).await;
        processed(&mut connection, &mut peer).await;
        let (request, mut respond) = within(poll_fn(|cx| connection.poll_accept(cx)))
            .await
            .unwrap()
            .unwrap();
        respond.send_response(Response::new(()), true).unwrap();
        drop((request, respond));
        processed(&mut connection, &mut peer).await;
        held.push(connection.held());
    }
    assert!(held.windows(2).all(|pair| pair[0] == pair[1]), "{held:?}");
    let one_at_a_time = held[0];
    for id in (9..=25).step_by(2) {
        request(&mut peer, id, false).await;
    }
    processed(&mut connection, &mut peer).await;
    assert!(
        connection.held() > one_at_a_time,
        "{one_at_a_time} then {} with nine at once",
        connection.held()
    );
}

/// A stream is taken up only if the grant covers all it will hold — its head and the room
/// its place adds to the stream slab, the id map and the event queue — not just its head:
/// a grant a byte short of what one stream comes to hold refuses it, and one that covers it
/// lets it in, holding no more than the grant. What a stream is charged as it opens may
/// round its place's room up a little: the id map grows as its hash table does, and is
/// counted as a vector would. Header lists are kept small, so that what decoding may
/// allocate is less than what a stream holds and the stream is what is judged.
#[tokio::test]
async fn a_stream_is_taken_up_only_if_the_grant_covers_the_room_its_place_adds() {
    let mut builder = server::Builder::new();
    builder.max_header_list_size(192);
    // What one stream comes to hold, with no limit to judge it by.
    let (mut free, mut free_peer, _) = server_with(&builder, true).await;
    processed(&mut free, &mut free_peer).await;
    let idle = free.held();
    request(&mut free_peer, 1, true).await;
    processed(&mut free, &mut free_peer).await;
    let one = free.held() - idle;

    let (mut connection, mut peer, _) = server_with(&builder, true).await;
    processed(&mut connection, &mut peer).await;
    let idle = connection.held();
    connection.set_grant(one - 1);
    request(&mut peer, 1, true).await;
    let frames = processed(&mut connection, &mut peer).await;
    assert_eq!(
        resets_in(&frames),
        [(1, code::REFUSED_STREAM)],
        "one stream holds {one}"
    );
    assert_eq!(connection.held(), idle);
    connection.set_grant(one + 64);
    request(&mut peer, 3, true).await;
    let frames = processed(&mut connection, &mut peer).await;
    assert_eq!(resets_in(&frames), [], "one stream holds {one}");
    assert_eq!(connection.held(), idle + one);
}

/// The first frame of a header block left unfinished, with no grant for what is left of it,
/// closes the connection with ENHANCE_YOUR_CALM, as the block's growth past the grant does:
/// what is left undecoded must be kept for the HPACK state, and cannot be paid for.
#[tokio::test]
async fn an_unfinished_header_blocks_first_frame_past_the_grant_closes_the_connection() {
    let (mut connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    processed(&mut connection, &mut peer).await;
    let value = "a".repeat(4000);
    let block = request_then(&h2_peer::block(&[("x-big", &value)]));
    connection.set_grant(0);
    peer.send(&Frame::new(
        kind::HEADERS,
        flag::END_STREAM,
        1,
        block[..3000].to_vec(),
    ))
    .await;
    let frames = processed(&mut connection, &mut peer).await;
    assert_eq!(
        goaway_in(&frames).map(|(_, code)| code),
        Some(code::ENHANCE_YOUR_CALM)
    );
}

/// A header block's last frame with no grant to decode it is decoded for the HPACK state
/// with nothing kept, as a first frame is, and its stream refused: a grant that would pay
/// for the head, and not for the most decoding the frame might allocate, is not enough.
#[tokio::test]
async fn a_header_blocks_last_frame_with_no_grant_to_decode_refuses_its_stream() {
    let (mut connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    processed(&mut connection, &mut peer).await;
    let value = "a".repeat(4000);
    let block = request_then(&h2_peer::block(&[("x-big", &value)]));
    let (first, rest) = block.split_at(3000);
    peer.send(&Frame::new(
        kind::HEADERS,
        flag::END_STREAM,
        1,
        first.to_vec(),
    ))
    .await;
    polled(&mut connection).await;
    // Enough for the head and its place many times over; the most decoding may allocate
    // under h2's default header-list limit, 16 MiB, is far more.
    connection.set_grant(64 * 1024);
    peer.send(&Frame::new(
        kind::CONTINUATION,
        flag::END_HEADERS,
        1,
        rest.to_vec(),
    ))
    .await;
    let frames = processed(&mut connection, &mut peer).await;
    assert_eq!(resets_in(&frames), [(1, code::REFUSED_STREAM)]);
    assert_eq!(goaway_in(&frames), None);
}

/// What an unfinished block was charged goes back to the grant as the block is finished,
/// for the head it makes to be paid from: a grant a byte short of what the stream comes to
/// hold, with the block's own charge given back to it, takes the stream in.
#[tokio::test]
async fn a_finished_blocks_charge_goes_back_to_pay_for_its_stream() {
    let mut builder = server::Builder::new();
    builder.max_header_list_size(192);
    let (mut free, mut free_peer, _) = server_with(&builder, true).await;
    processed(&mut free, &mut free_peer).await;
    let idle = free.held();
    request(&mut free_peer, 1, true).await;
    processed(&mut free, &mut free_peer).await;
    let one = free.held() - idle;

    let (mut connection, mut peer, _) = server_with(&builder, true).await;
    processed(&mut connection, &mut peer).await;
    let idle = connection.held();
    // Cut in the middle of `:authority`'s value, which waits undecoded for the rest.
    let block = h2_peer::request("GET", "/");
    let (first, rest) = block.split_at(40);
    peer.send(&Frame::new(
        kind::HEADERS,
        flag::END_STREAM,
        1,
        first.to_vec(),
    ))
    .await;
    polled(&mut connection).await;
    let unfinished = connection.held() - idle;
    connection.set_grant(one - 1);
    peer.send(&Frame::new(
        kind::CONTINUATION,
        flag::END_HEADERS,
        1,
        rest.to_vec(),
    ))
    .await;
    let frames = processed(&mut connection, &mut peer).await;
    assert_eq!(
        resets_in(&frames),
        [],
        "one stream holds {one}, the unfinished block {unfinished}"
    );
    assert_eq!(connection.held(), idle + one);
}

/// The queue frames wait in to be sent is counted with the rest: its room, which never
/// shrinks, is more after nine answers queued at once than after nine sent one at a time.
#[tokio::test]
async fn the_room_answers_waited_in_to_be_sent_is_held() {
    let mut held = Vec::new();
    for at_once in [false, true] {
        let (mut connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
        for id in (1..=17).step_by(2) {
            request(&mut peer, id, true).await;
        }
        processed(&mut connection, &mut peer).await;
        let mut responders = Vec::new();
        for _ in 0..9 {
            let (_request, respond) = within(poll_fn(|cx| connection.poll_accept(cx)))
                .await
                .unwrap()
                .unwrap();
            responders.push(respond);
        }
        for mut respond in responders {
            respond.send_response(Response::new(()), true).unwrap();
            if !at_once {
                processed(&mut connection, &mut peer).await;
            }
        }
        processed(&mut connection, &mut peer).await;
        held.push(connection.held());
    }
    assert!(
        held[1] > held[0],
        "one at a time {}, at once {}",
        held[0],
        held[1]
    );
}

/// Decoding is let go ahead only with headroom for the most a header list may take, which
/// a list of many small fields makes several times its bytes — every field a place in the
/// map — not for its bytes alone: a grant that would pay for such a head whole, below
/// that most, refuses it.
#[tokio::test]
async fn decoding_needs_headroom_for_every_fields_place_not_just_the_lists_bytes() {
    let mut builder = server::Builder::new();
    builder.max_header_list_size(16 * 1024);
    let names: Vec<String> = (0..400).map(|n| format!("f{n:03}")).collect();
    let fields: Vec<(&str, &str)> = names.iter().map(|name| (name.as_str(), "v")).collect();
    let block = request_then(&h2_peer::block(&fields));
    let (mut free, mut free_peer, _) = server_with(&builder, true).await;
    processed(&mut free, &mut free_peer).await;
    let idle = free.held();
    free_peer
        .send(&h2_peer::headers(1, block.clone(), true))
        .await;
    processed(&mut free, &mut free_peer).await;
    let one = free.held() - idle;
    assert!(
        one > 2 * 16 * 1024,
        "a head of 400 small fields holds {one}"
    );

    let (mut connection, mut peer, _) = server_with(&builder, true).await;
    processed(&mut connection, &mut peer).await;
    connection.set_grant(one + 64);
    peer.send(&h2_peer::headers(1, block, true)).await;
    let frames = processed(&mut connection, &mut peer).await;
    assert_eq!(
        resets_in(&frames),
        [(1, code::REFUSED_STREAM)],
        "one stream holds {one}"
    );
}

/// What h2 refused for want of grant is said once, the largest refused since last asked:
/// what its owner would have had to reserve. A head with no grant to decode it wants the
/// most decoding might allocate; a stream whose place the grant cannot cover, what the
/// stream would hold.
#[tokio::test]
async fn what_was_refused_for_want_of_grant_is_said_once() {
    let mut builder = server::Builder::new();
    builder.max_header_list_size(192);
    let (mut connection, mut peer, _) = server_with(&builder, true).await;
    processed(&mut connection, &mut peer).await;
    assert_eq!(connection.wanted(), 0);
    connection.set_grant(0);
    request(&mut peer, 1, true).await;
    let frames = processed(&mut connection, &mut peer).await;
    assert_eq!(resets_in(&frames), [(1, code::REFUSED_STREAM)]);
    let decoding = connection.wanted();
    assert!(decoding > 192, "{decoding} wanted to decode a head");
    assert_eq!(connection.wanted(), 0, "said twice");
    // Grant enough to decode, and not for the stream: with lists this small a stream's
    // place is more than decoding its head might take.
    connection.set_grant(decoding);
    request(&mut peer, 3, true).await;
    let frames = processed(&mut connection, &mut peer).await;
    assert_eq!(resets_in(&frames), [(3, code::REFUSED_STREAM)]);
    let stream = connection.wanted();
    assert!(
        stream > decoding,
        "{stream} wanted for a stream, {decoding} to decode"
    );
}

/// A stream refused for its stream limit wants nothing of the grant: the limit is the
/// connection's own, and room in the worker would not have let it in.
#[tokio::test]
async fn a_stream_past_its_limit_wants_nothing_of_the_grant() {
    let mut builder = server::Builder::new();
    builder.max_concurrent_streams(1);
    let (mut connection, mut peer, _) = server_with(&builder, true).await;
    processed(&mut connection, &mut peer).await;
    connection.set_grant(1 << 30);
    request(&mut peer, 1, false).await;
    request(&mut peer, 3, false).await;
    let frames = processed(&mut connection, &mut peer).await;
    assert_eq!(resets_in(&frames), [(3, code::REFUSED_STREAM)]);
    assert_eq!(connection.wanted(), 0);
}

/// Streams refused for the stream limit are counted in a row, for the owner to judge a
/// client that goes on past the limit it was given, until one is opened; one refused for want
/// of grant, the owner's shortage, neither counts nor ends the run.
#[tokio::test]
async fn streams_refused_for_their_limit_are_counted_in_a_row_until_one_opens() {
    let mut builder = server::Builder::new();
    builder.max_concurrent_streams(1);
    let (mut connection, mut peer, _) = server_with(&builder, true).await;
    processed(&mut connection, &mut peer).await;
    assert_eq!(connection.refused().in_a_row, 0);
    request(&mut peer, 1, false).await;
    for id in [3, 5, 7] {
        request(&mut peer, id, false).await;
    }
    processed(&mut connection, &mut peer).await;
    assert_eq!(connection.refused().in_a_row, 3);
    // Its one stream gone, the next fits the limit and not the grant.
    peer.send(&h2_peer::rst_stream(1, code::CANCEL)).await;
    connection.set_grant(0);
    request(&mut peer, 9, false).await;
    let frames = processed(&mut connection, &mut peer).await;
    assert_eq!(resets_in(&frames), [(9, code::REFUSED_STREAM)]);
    assert_eq!(connection.refused().in_a_row, 3);
    connection.set_grant(1 << 30);
    request(&mut peer, 11, false).await;
    let frames = processed(&mut connection, &mut peer).await;
    assert_eq!(resets_in(&frames), []);
    assert_eq!(connection.refused().in_a_row, 0);
}

/// Streams refused for the stream limit before the client acknowledged the settings that
/// set it, which it may not have heard of yet, are counted apart, in the connection's life;
/// once it has, refusals are counted in a row from none.
#[tokio::test]
async fn streams_refused_before_the_limit_is_acknowledged_are_counted_apart() {
    let mut builder = server::Builder::new();
    builder.max_concurrent_streams(1);
    let (mut connection, mut peer, _) = server_with(&builder, false).await;
    processed(&mut connection, &mut peer).await;
    assert!(!connection.settings_acked());
    for id in [1, 3, 5, 7] {
        request(&mut peer, id, false).await;
    }
    let frames = processed(&mut connection, &mut peer).await;
    assert_eq!(resets_in(&frames).len(), 3);
    let before = server::Refused {
        before_ack: 3,
        in_a_row: 0,
    };
    assert_eq!(connection.refused(), before);
    peer.send(&h2_peer::settings_ack()).await;
    processed(&mut connection, &mut peer).await;
    assert!(connection.settings_acked());
    assert_eq!(connection.refused(), before);
    for id in [9, 11] {
        request(&mut peer, id, false).await;
    }
    processed(&mut connection, &mut peer).await;
    let after = server::Refused {
        before_ack: 3,
        in_a_row: 2,
    };
    assert_eq!(connection.refused(), after);
}

/// A refusal is not counted among the resets a client provokes: past
/// `max_local_error_reset_streams` refusals, for the stream limit and for want of grant,
/// the connection goes on, and the next stream that fits is opened. Published h2 0.4.20
/// counts them and closes the connection with ENHANCE_YOUR_CALM.
#[tokio::test]
async fn refused_streams_are_not_counted_among_the_resets_a_client_provokes() {
    let mut builder = server::Builder::new();
    builder.max_concurrent_streams(1);
    builder.max_local_error_reset_streams(Some(2));
    let (mut connection, mut peer, _) = server_with(&builder, true).await;
    processed(&mut connection, &mut peer).await;
    connection.set_grant(1 << 30);
    request(&mut peer, 1, false).await;
    for id in [3, 5, 7] {
        request(&mut peer, id, false).await;
    }
    let frames = processed(&mut connection, &mut peer).await;
    assert_eq!(resets_in(&frames).len(), 3, "refused for the limit");
    assert_eq!(goaway_in(&frames), None);
    peer.send(&h2_peer::rst_stream(1, code::CANCEL)).await;
    connection.set_grant(0);
    request(&mut peer, 9, false).await;
    let frames = processed(&mut connection, &mut peer).await;
    assert_eq!(
        resets_in(&frames),
        [(9, code::REFUSED_STREAM)],
        "refused for the grant"
    );
    assert_eq!(goaway_in(&frames), None);
    connection.set_grant(1 << 30);
    request(&mut peer, 11, false).await;
    let frames = processed(&mut connection, &mut peer).await;
    assert_eq!(resets_in(&frames), []);
    assert_eq!(goaway_in(&frames), None);
}

// ===== How much a connection decodes before its owner next looks =====
//
// EdgeRush's vendored h2 reads no frame past an allowance its owner sets (`set_work`), so
// that a connection with frames waiting gives its turn back rather than decode them all:
// 15 §3, and `vendor/h2/VENDORED.md`.

/// A waker that counts how often it is woken.
struct Counted(std::sync::atomic::AtomicUsize);

impl std::task::Wake for Counted {
    fn wake(self: std::sync::Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Polls `connection` once with a waker of its own, and says whether the poll woke it:
/// what the peer has written waits whole in the wire, so a poll that reads to the end of it
/// waits on the wire, and wakes nobody.
fn woke_itself(connection: &mut server::Connection<DuplexStream, Bytes>) -> bool {
    let counted = std::sync::Arc::new(Counted(std::sync::atomic::AtomicUsize::new(0)));
    let waker = std::task::Waker::from(std::sync::Arc::clone(&counted));
    let _ = connection.poll_closed(&mut Context::from_waker(&waker));
    counted.0.load(std::sync::atomic::Ordering::SeqCst) > 0
}

fn acks_in(frames: &[Frame]) -> usize {
    frames
        .iter()
        .filter(|f| f.kind == kind::PING && f.has(flag::ACK))
        .count()
}

/// A server reads no frame past what its owner allows, however many wait, and wakes its
/// task to be polled again, as nothing else would; given more, it goes on from there.
#[tokio::test]
async fn a_server_reads_no_frame_past_its_work_and_wakes_itself_to_go_on() {
    let (mut connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    processed(&mut connection, &mut peer).await;
    connection.set_work(3);
    for n in 0..10u8 {
        peer.send(&h2_peer::ping([n; 8])).await;
    }
    assert!(woke_itself(&mut connection), "spent, and left to wait");
    assert_eq!(connection.work_left(), 0);
    assert_eq!(acks_in(&peer.drain_for(QUIET).await), 3);
    // Spent, it reads nothing more however often it is polled.
    assert!(woke_itself(&mut connection));
    assert_eq!(acks_in(&peer.drain_for(QUIET).await), 0);
    connection.set_work(7);
    assert!(woke_itself(&mut connection));
    assert_eq!(acks_in(&peer.drain_for(QUIET).await), 7);
    connection.set_work(1 << 20);
    assert!(!woke_itself(&mut connection), "woken with nothing to read");
    assert_eq!(connection.work_left(), 1 << 20);
}

/// A frame of a header block counts one more for each whole KiB it carries, which HPACK
/// decodes; a DATA frame counts one, however much it carries.
#[tokio::test]
async fn a_header_blocks_frame_counts_one_more_for_each_kib_it_carries() {
    let (mut connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    processed(&mut connection, &mut peer).await;
    connection.set_work(100);
    let mut block = h2_peer::request("GET", "/");
    block.extend_from_slice(&h2_peer::block(&[("x-big", &"a".repeat(5000))]));
    let carried = block.len();
    peer.send(&h2_peer::headers(1, block, false)).await;
    woke_itself(&mut connection);
    assert_eq!(connection.work_left(), 100 - 1 - carried / 1024);
    peer.send(&h2_peer::data(1, &[0; 16_000], true)).await;
    woke_itself(&mut connection);
    assert_eq!(connection.work_left(), 100 - 2 - carried / 1024);
}

/// A stream refused for its stream limit spends the allowance as any frame does: refusing
/// is decoding too.
#[tokio::test]
async fn streams_refused_for_their_limit_spend_the_work_as_others_do() {
    let mut builder = server::Builder::new();
    builder.max_concurrent_streams(1);
    let (mut connection, mut peer, _) = server_with(&builder, true).await;
    processed(&mut connection, &mut peer).await;
    connection.set_work(4);
    for id in [1, 3, 5, 7, 9, 11] {
        request(&mut peer, id, false).await;
    }
    assert!(woke_itself(&mut connection));
    let refused = |ids: &[u32]| {
        ids.iter()
            .map(|id| (*id, code::REFUSED_STREAM))
            .collect::<Vec<_>>()
    };
    assert_eq!(resets_in(&peer.drain_for(QUIET).await), refused(&[3, 5, 7]));
    connection.set_work(1 << 20);
    let frames = processed(&mut connection, &mut peer).await;
    assert_eq!(resets_in(&frames), refused(&[9, 11]));
}

/// A header block whose first frame spends the allowance waits for its next frame until
/// more is allowed, and is then finished and its stream handed over.
#[tokio::test]
async fn a_header_block_spent_part_way_is_finished_with_the_next_allowance() {
    let (mut connection, mut peer, _) = server_with(&server::Builder::new(), true).await;
    processed(&mut connection, &mut peer).await;
    let mut block = h2_peer::request("GET", "/");
    block.extend_from_slice(&h2_peer::block(&[("x-split", "abcdef")]));
    let rest = block.split_off(block.len() / 2);
    peer.send(&Frame::new(kind::HEADERS, flag::END_STREAM, 1, block))
        .await;
    peer.send(&Frame::new(kind::CONTINUATION, flag::END_HEADERS, 1, rest))
        .await;
    connection.set_work(1);
    let accepted = |connection: &mut server::Connection<DuplexStream, Bytes>| {
        let counted = std::sync::Arc::new(Counted(std::sync::atomic::AtomicUsize::new(0)));
        let waker = std::task::Waker::from(counted);
        match connection.poll_accept(&mut Context::from_waker(&waker)) {
            Poll::Ready(Some(Ok((request, _)))) => Some(request),
            _ => None,
        }
    };
    assert!(accepted(&mut connection).is_none(), "taken on half a block");
    assert_eq!(connection.work_left(), 0);
    connection.set_work(1);
    let request = accepted(&mut connection).expect("the block finished");
    assert_eq!(request.headers()["x-split"], "abcdef");
}

/// Polls a client `connection` once with a waker of its own, and says whether the poll woke
/// it, as [`woke_itself`] does for a server.
fn client_woke_itself(connection: &mut client::Connection<DuplexStream, Bytes>) -> bool {
    let counted = std::sync::Arc::new(Counted(std::sync::atomic::AtomicUsize::new(0)));
    let waker = std::task::Waker::from(std::sync::Arc::clone(&counted));
    let _ = Pin::new(connection).poll(&mut Context::from_waker(&waker));
    counted.0.load(std::sync::atomic::Ordering::SeqCst) > 0
}

/// A client reads no frame past what its owner allows, as a server does, and wakes its task
/// to be polled again; given more, it goes on from there. The upstream hop looks at what its
/// upstream has sent between turns so (03 §9).
#[tokio::test]
async fn a_client_reads_no_frame_past_its_work_and_wakes_itself_to_go_on() {
    let (near, far) = wire();
    let (_send, mut connection) = within(client::Builder::new().handshake::<_, Bytes>(near))
        .await
        .unwrap();
    let mut peer = {
        let driving = poll_fn(|cx| {
            let _ = Pin::new(&mut connection).poll(cx);
            Poll::<()>::Pending
        });
        tokio::select! {
            (peer, _) = Peer::accept_as_server(far, &[]) => peer,
            () = driving => unreachable!("the driving never ends"),
        }
    };
    peer.send(&h2_peer::settings_ack()).await;
    {
        let driving = poll_fn(|cx| {
            let _ = Pin::new(&mut connection).poll(cx);
            Poll::<()>::Pending
        });
        tokio::select! {
            _ = peer.barrier() => {}
            () = driving => unreachable!("the driving never ends"),
        }
    }
    connection.set_work(3);
    for n in 0..10u8 {
        peer.send(&h2_peer::ping([n; 8])).await;
    }
    assert!(
        client_woke_itself(&mut connection),
        "spent, and left to wait"
    );
    assert_eq!(connection.work_left(), 0);
    assert_eq!(acks_in(&peer.drain_for(QUIET).await), 3);
    // Spent, it reads nothing more however often it is polled.
    assert!(client_woke_itself(&mut connection));
    assert_eq!(acks_in(&peer.drain_for(QUIET).await), 0);
    connection.set_work(1 << 20);
    assert!(
        !client_woke_itself(&mut connection),
        "woken with nothing to read"
    );
    assert_eq!(acks_in(&peer.drain_for(QUIET).await), 7);
    assert_eq!(connection.work_left(), (1 << 20) - 7);
}
