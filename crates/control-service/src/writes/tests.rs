use super::*;
use http_body_util::BodyExt;
use std::sync::mpsc;

/// A message of `length` bytes, each told from its neighbours.
fn message(length: usize) -> Bytes {
    (0..length)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect::<Vec<u8>>()
        .into()
}

/// The next of `answer`, as the transport takes it: a piece, or the stream's last word.
async fn next(answer: &mut Answer) -> Option<Result<Frame<Bytes>, Status>> {
    tokio::time::timeout(Duration::from_secs(5), answer.frame())
        .await
        .expect("nothing to take")
}

/// The next of `answer`, which is to be a piece.
async fn piece(answer: &mut Answer) -> Bytes {
    let frame = next(answer).await.expect("ended").expect("cut");
    frame.into_data().expect("not a piece")
}

/// Whether `answer` has nothing for the transport now.
fn waits(answer: &mut Answer) -> bool {
    let mut context = Context::from_waker(Waker::noop());
    Pin::new(answer).poll_frame(&mut context).is_pending()
}

/// Turns that tell nobody.
fn turns(at_once: usize) -> Arc<Turns> {
    Turns::new(at_once, |_| {})
}

/// A message has 10 s to leave, and a second for each MiB of it.
#[test]
fn a_message_has_ten_seconds_and_one_for_each_mebibyte() {
    assert_eq!(within(0), Duration::from_secs(10));
    assert_eq!(within(6 << 10), Duration::from_millis(10_005));
    assert_eq!(within(1 << 20), Duration::from_secs(11));
    assert_eq!(within(4 << 20), Duration::from_secs(14));
    assert_eq!(within(64 << 20), Duration::from_secs(74));
    assert_eq!(AT_ONCE, 16);
}

/// A message is handed to the transport as gRPC frames it, its prefix and then itself, in
/// pieces of 16 KiB at the most, and has left only once the transport, handed its last
/// piece, comes back for more.
#[tokio::test]
async fn a_message_is_handed_over_in_pieces_and_has_left_once_the_transport_is_back() {
    let (answering, mut answer) = answer();
    let sent = message(40_000);
    assert!(waits(&mut answer), "something to take before any is given");
    let writing = {
        let sent = sent.clone();
        tokio::spawn(async move {
            let written = answering.write(sent).await;
            (answering, written)
        })
    };
    let mut taken = Vec::new();
    for _ in 0..3 {
        let piece = piece(&mut answer).await;
        assert!(piece.len() <= PIECE, "{}", piece.len());
        taken.extend_from_slice(&piece);
        assert!(!writing.is_finished(), "left before the transport was back");
    }
    let (prefix, rest) = taken.split_at(PREFIX);
    assert_eq!(prefix, [0, 0, 0, 0x9c, 0x40], "not compressed, 40,000 long");
    assert_eq!(rest, &sent[..]);
    // Back for more: nothing yet, and the message has left.
    assert!(waits(&mut answer));
    let (answering, written) = writing.await.unwrap();
    assert_eq!(written, Ok(()));
    assert_eq!(answering.written(), 40_000);
    // The next goes the same way, and the stream ends as its task says.
    let writing = tokio::spawn(async move {
        let written = answering.write(Bytes::from_static(b"next")).await;
        answering.end(Status::unavailable("stopping"));
        written
    });
    assert_eq!(&piece(&mut answer).await[..], b"\0\0\0\0\x04next");
    let trailers = next(&mut answer).await.unwrap().unwrap();
    assert_eq!(writing.await.unwrap(), Ok(()));
    let trailers = trailers.into_trailers().expect("not trailers");
    assert_eq!(trailers["grpc-status"], "14");
    assert_eq!(trailers["grpc-message"], "stopping");
    assert!(answer.is_end_stream());
    assert!(next(&mut answer).await.is_none());
}

/// What the transport is handed is a copy, so that nothing it keeps keeps the message: the
/// message's own bytes are let go of as its last piece is copied, and at once when the
/// stream is cut, whatever the transport still holds.
#[tokio::test]
async fn nothing_the_transport_holds_keeps_a_message() {
    let (answering, mut answer) = answer();
    let sent = message(20_000);
    let writing = {
        let sent = sent.clone();
        tokio::spawn(async move {
            let _left = answering.write(sent).await;
            answering
        })
    };
    let first = piece(&mut answer).await;
    assert!(!sent.is_unique(), "let go of with more to hand over");
    let last = piece(&mut answer).await;
    assert!(sent.is_unique(), "kept, its last piece copied");
    drop((first, last));
    assert!(waits(&mut answer));
    let answering = writing.await.unwrap();
    // Cut part-way: let go of at once, the transport not yet back.
    let sent = message(40_000);
    let writing = {
        let sent = sent.clone();
        tokio::spawn(async move {
            tokio::select! {
                _left = answering.write(sent) => unreachable!("left"),
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
            answering.cut(Status::deadline_exceeded("not read"));
            answering
        })
    };
    let held = piece(&mut answer).await;
    let _answering = writing.await.unwrap();
    assert!(sent.is_unique(), "kept by a stream cut");
    assert_eq!(held.len(), PIECE);
    // The transport, back, finds the stream cut: it resets it.
    let cut = next(&mut answer).await.unwrap().unwrap_err();
    assert_eq!(cut.code(), Code::DeadlineExceeded);
    assert!(next(&mut answer).await.is_none());
}

/// A stream asked to end while none of its message has been handed over ends with its status,
/// the message let go of whole: nothing of it was said, so there is nothing to cut.
#[tokio::test]
async fn a_stream_ended_before_any_of_its_message_is_handed_over_says_why() {
    let (answering, mut answer) = answer();
    let sent = message(40_000);
    {
        // Given, and waited on once, the transport not back meanwhile.
        let mut writing = std::pin::pin!(answering.write(sent.clone()));
        let mut context = Context::from_waker(Waker::noop());
        assert!(writing.as_mut().poll(&mut context).is_pending());
    }
    assert!(!sent.is_unique(), "not given");
    answering.end(Status::unavailable("stopping"));
    assert!(sent.is_unique(), "kept by a stream ended");
    assert_eq!(answering.written(), 0);
    let last = next(&mut answer).await.unwrap().expect("cut");
    let trailers = last.into_trailers().expect("a piece of the message");
    assert_eq!(trailers["grpc-status"], "14");
    assert_eq!(trailers["grpc-message"], "stopping");
    assert!(next(&mut answer).await.is_none());
}

/// A stream whose task is done with it ends as one that went well; one asked to end with
/// part of a message handed over is cut, never left half said with a status after it; and a
/// writer is told its caller is gone.
#[tokio::test]
async fn a_stream_ends_as_its_task_leaves_it() {
    let (answering, mut answer) = answer();
    drop(answering);
    let trailers = next(&mut answer).await.unwrap().unwrap();
    assert_eq!(trailers.into_trailers().unwrap()["grpc-status"], "0");
    assert!(next(&mut answer).await.is_none());

    let (answering, mut answer) = super::answer();
    let writing = tokio::spawn(async move {
        tokio::select! {
            _left = answering.write(message(40_000)) => unreachable!("left"),
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
        answering.end(Status::unavailable("stopping"));
    });
    let _first = piece(&mut answer).await;
    writing.await.unwrap();
    let cut = next(&mut answer).await.unwrap().unwrap_err();
    assert_eq!(cut.code(), Code::Unavailable);

    // Asked to end with all of a message handed over, the transport not yet back: ended
    // after it, not cut.
    let (answering, mut answer) = super::answer();
    let writing = tokio::spawn(async move {
        tokio::select! {
            _left = answering.write(message(10)) => unreachable!("left"),
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
        answering.end(Status::unavailable("stopping"));
    });
    assert_eq!(piece(&mut answer).await.len(), PREFIX + 10);
    writing.await.unwrap();
    let trailers = next(&mut answer).await.unwrap().unwrap();
    assert_eq!(trailers.into_trailers().unwrap()["grpc-status"], "14");

    let (answering, answer) = super::answer();
    let writing = tokio::spawn(async move { answering.write(message(10)).await });
    tokio::task::yield_now().await;
    drop(answer);
    assert_eq!(writing.await.unwrap(), Err(Gone));
    let (answering, answer) = super::answer();
    drop(answer);
    assert_eq!(answering.write(message(10)).await, Err(Gone));
    answering.gone().await;
}

/// As many messages are being written at once as the listener has turns, over all its
/// streams, and the next waits until one has left, in the order asked.
#[tokio::test]
async fn as_many_are_written_at_once_as_there_are_turns_and_the_rest_wait() {
    let turns = turns(2);
    let mut streams = Vec::new();
    for _ in 0..3 {
        let (answering, answer) = answer();
        let turns = Arc::clone(&turns);
        let writing = tokio::spawn(async move {
            let written = turns.write(&answering, message(100), None).await;
            (answering, written.is_ok())
        });
        streams.push((answer, writing));
    }
    let settled = async |writing: usize, waiting: usize| {
        let reached = tokio::time::timeout(Duration::from_secs(5), async {
            while (turns.writing(), turns.waiting()) != (writing, waiting) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        assert!(
            reached.await.is_ok(),
            "{} writing and {} waiting, not {writing} and {waiting}",
            turns.writing(),
            turns.waiting()
        );
    };
    settled(2, 1).await;
    // The third has no turn: nothing of its message is given to its transport.
    assert!(waits(&mut streams[2].0));
    // The first leaves, and its turn is the third's.
    let (mut first, writing) = streams.remove(0);
    assert_eq!(piece(&mut first).await.len(), PREFIX + 100);
    assert!(waits(&mut first));
    assert!(writing.await.unwrap().1);
    settled(2, 0).await;
    let (mut third, _writing) = streams.remove(1);
    assert_eq!(piece(&mut third).await.len(), PREFIX + 100);
    assert_eq!(turns.at_once(), 2);
    assert_eq!(turns.late(), 0);
}

/// A message that has not left in its time has its stream cut: counted and told with its
/// length and how much of it was handed over, what is left of it let go of, and its turn
/// the next's. One whose caller goes while it waits for a turn gives up its place.
#[tokio::test(start_paused = true)]
async fn a_message_not_read_in_its_time_has_its_stream_cut_and_its_turn_passes() {
    let (tell, told) = mpsc::channel();
    let turns = Turns::new(1, move |late| {
        let _ = tell.send(late);
    });
    let peer: SocketAddr = "192.0.2.7:4000".parse().unwrap();
    let (slow, mut unread) = answer();
    let sent = message(1 << 20);
    let began = tokio::time::Instant::now();
    let writing = {
        let (turns, sent) = (Arc::clone(&turns), sent.clone());
        tokio::spawn(async move { turns.write(&slow, sent, Some(peer)).await })
    };
    // Its caller reads one piece and no more.
    let _held = piece(&mut unread).await;
    // Another waits for the turn meanwhile, and a third gives up as its caller goes.
    let (next_up, mut read) = answer();
    let waiting = {
        let turns = Arc::clone(&turns);
        tokio::spawn(async move { turns.write(&next_up, message(100), None).await.is_ok() })
    };
    let (leaving, left) = answer();
    let giving_up = {
        let turns = Arc::clone(&turns);
        tokio::spawn(async move { turns.write(&leaving, message(100), None).await })
    };
    while turns.waiting() != 2 {
        tokio::task::yield_now().await;
    }
    drop(left);
    assert!(matches!(giving_up.await.unwrap(), Err(Unwritten::Gone)));
    assert_eq!(turns.waiting(), 1);
    let Err(Unwritten::Late(cut)) = writing.await.unwrap() else {
        panic!("not cut");
    };
    assert_eq!(began.elapsed(), within(1 << 20), "cut at its time");
    assert_eq!(cut.code(), Code::DeadlineExceeded);
    assert_eq!(turns.late(), 1);
    let handed = PIECE - PREFIX;
    assert_eq!(
        told.try_recv().unwrap(),
        Late {
            peer: Some(peer),
            bytes: 1 << 20,
            written: handed,
            within: Duration::from_secs(11),
            late: 1,
        }
    );
    assert!(sent.is_unique(), "kept by a stream cut");
    let reset = next(&mut unread).await.unwrap().unwrap_err();
    assert_eq!(reset.code(), Code::DeadlineExceeded);
    // The turn is the next's.
    assert_eq!(piece(&mut read).await.len(), PREFIX + 100);
    assert!(waits(&mut read));
    assert!(waiting.await.unwrap());
    assert_eq!((turns.writing(), turns.waiting()), (0, 0));
}

/// A stream cut is said with where its caller is, what its message was and how far it got,
/// and the last of several with how many.
#[test]
fn a_stream_cut_is_said_with_how_far_its_message_got() {
    let late = Late {
        peer: Some("192.0.2.7:4000".parse().unwrap()),
        bytes: 4 << 20,
        written: 65_536,
        within: Duration::from_secs(14),
        late: 1,
    };
    assert_eq!(
        late.to_string(),
        "a stream to 192.0.2.7:4000 cut: a message of 4194304 bytes had not left in 14 s, 65536 \
         of it handed over"
    );
    let several = Late {
        peer: None,
        late: 3,
        ..late
    };
    assert_eq!(
        several.to_string(),
        "the last of 3 in the last minute: a stream cut: a message of 4194304 bytes had not \
         left in 14 s, 65536 of it handed over"
    );
}

/// The metrics show each listener's writes under way, the most at once, those waiting and
/// the streams cut.
#[test]
fn the_metrics_show_the_writes_and_the_streams_cut() {
    let turns = turns(16);
    let read = exposition(
        "edgerush_control_plane",
        &[(&[("listener", "stream")], &turns)],
    );
    for shown in [
        "\n# TYPE edgerush_control_plane_writes gauge\n",
        "\nedgerush_control_plane_writes{listener=\"stream\"} 0\n",
        "\nedgerush_control_plane_writes_most{listener=\"stream\"} 16\n",
        "\nedgerush_control_plane_writes_waiting{listener=\"stream\"} 0\n",
        "\n# TYPE edgerush_control_plane_writes_timed_out_total counter\n",
        "\nedgerush_control_plane_writes_timed_out_total{listener=\"stream\"} 0\n",
    ] {
        assert!(read.contains(shown), "{shown}: {read}");
    }
}
