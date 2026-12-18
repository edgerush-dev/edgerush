use super::*;
use crate::reading;
use http_body_util::BodyExt;
use tokio::sync::mpsc;

/// A body that gives what it is fed, as it is fed, and ends when its feeder is dropped.
struct Fed(mpsc::UnboundedReceiver<Bytes>);

impl Body for Fed {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        self.0
            .poll_recv(cx)
            .map(|fed| fed.map(|bytes| Ok(Frame::data(bytes))))
    }
}

/// A stream of `holds`, its body and what feeds it.
fn stream(
    holds: &Arc<Holds>,
    call: &'static str,
) -> (mpsc::UnboundedSender<Bytes>, Counted<Fed>, Stream) {
    let (feed, fed) = mpsc::unbounded_channel();
    let stream = holds.stream(call, Some("10.0.0.7:4000".parse().unwrap()));
    (feed, Counted::new(Fed(fed), stream.clone()), stream)
}

/// A message of `length` bytes as it is on the wire.
fn framed(length: usize) -> Vec<u8> {
    let mut message = vec![0];
    message.extend_from_slice(&u32::try_from(length).unwrap().to_be_bytes());
    message.resize(5 + length, 7);
    message
}

/// Holds of `limit` bytes, and what they tell.
fn holds(limit: u64) -> (Arc<Holds>, mpsc::UnboundedReceiver<Ended>) {
    let (telling, told) = mpsc::unbounded_channel();
    let holds = Holds::new(limit, move |ended| {
        let _gone = telling.send(ended);
    });
    (holds, told)
}

/// A stream whose messages come whole holds nothing, and takes no place in the account:
/// what a synchronous data plane's asks cost it is the framing alone.
#[tokio::test]
async fn a_message_come_whole_holds_nothing_and_takes_no_place() {
    let (holds, _told) = holds(1_000);
    let (feed, mut body, stream) = stream(&holds, "/a/Decide");
    for _ in 0..3 {
        feed.send(framed(100).into()).unwrap();
        assert!(body.frame().await.unwrap().is_ok());
        assert_eq!(holds.held(), 0);
    }
    assert_eq!(locked(&stream.0.held).hold, None);
}

/// What has come of a message not yet whole is held until it is, its prefix among it.
#[tokio::test]
async fn what_has_come_of_a_message_is_held_until_it_is_whole() {
    let (holds, _told) = holds(10_000);
    let (feed, mut body, _stream) = stream(&holds, "/a/Exchange");
    let message = framed(1_000);
    feed.send(Bytes::copy_from_slice(&message[..3])).unwrap();
    assert!(body.frame().await.unwrap().is_ok());
    assert_eq!(holds.held(), 3);
    feed.send(Bytes::copy_from_slice(&message[3..1_004]))
        .unwrap();
    assert!(body.frame().await.unwrap().is_ok());
    assert_eq!(holds.held(), 1_004);
    feed.send(Bytes::copy_from_slice(&message[1_004..]))
        .unwrap();
    assert!(body.frame().await.unwrap().is_ok());
    assert_eq!(holds.held(), 0);
}

/// Past the limit the stream that has held longest is ended where it waits for the rest of
/// its message: its body fails with `RESOURCE_EXHAUSTED` and why, which its server ends the
/// stream with as it is, and which is no message refused; it is counted and told with its
/// call and where its caller is. The stream whose bytes came last goes on.
#[tokio::test]
async fn past_the_limit_the_stream_held_longest_fails_where_it_waits_and_is_told() {
    let (holds, mut told) = holds(1_000);
    let (old_feed, mut old, _old_stream) = stream(&holds, "/edgerush.Store/Peer");
    let (new_feed, mut new, _new_stream) = stream(&holds, "/edgerush.Store/Copy");
    old_feed
        .send(Bytes::copy_from_slice(&framed(900)[..600]))
        .unwrap();
    assert!(old.frame().await.unwrap().is_ok());
    // Waiting for the rest of its message, which never comes.
    let waiting = tokio::spawn(async move { old.frame().await });
    tokio::task::yield_now().await;
    new_feed
        .send(Bytes::copy_from_slice(&framed(900)[..600]))
        .unwrap();
    assert!(new.frame().await.unwrap().is_ok(), "the newcomer was ended");
    let status = tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
        .await
        .expect("not woken")
        .unwrap()
        .expect("ended as if its caller had")
        .expect_err("more of its body");
    assert_eq!(status.code(), tonic::Code::ResourceExhausted);
    assert!(
        status.message().contains("held its own the longest"),
        "{status}"
    );
    assert_eq!(
        reading::refused(&status),
        None,
        "counted as a message refused"
    );
    assert_eq!(
        reading::ended_with(status).code(),
        tonic::Code::ResourceExhausted
    );
    assert_eq!(holds.held(), 600);
    assert_eq!(holds.ended(), 1);
    let said = told.recv().await.unwrap();
    assert_eq!(
        said,
        Ended {
            call: "/edgerush.Store/Peer",
            peer: Some("10.0.0.7:4000".parse().unwrap()),
            ended: 1
        }
    );
    assert_eq!(
        said.to_string(),
        "a stream from 10.0.0.7:4000 on Peer ended: the bytes held for callers were at their \
         most, and it had held its own the longest"
    );
    // The newcomer's message goes on to its end.
    new_feed
        .send(Bytes::copy_from_slice(&framed(900)[600..]))
        .unwrap();
    assert!(new.frame().await.unwrap().is_ok());
    assert_eq!(holds.held(), 0);
    drop(old_feed);
}

/// A stream whose own bytes take the account past its limit, none having held longer, is
/// the one ended, with those bytes: its body fails at once.
#[tokio::test]
async fn a_stream_alone_past_the_limit_is_ended_with_the_bytes_that_took_it_there() {
    let (holds, _told) = holds(100);
    let (feed, mut body, stream) = stream(&holds, "/a/Exchange");
    feed.send(Bytes::copy_from_slice(&framed(900)[..200]))
        .unwrap();
    let status = body.frame().await.unwrap().expect_err("past the limit");
    assert_eq!(status.code(), tonic::Code::ResourceExhausted);
    assert!(stream.is_ended());
    assert_eq!(holds.held(), 0);
    // And goes on failing, holding nothing, whatever still comes.
    feed.send(Bytes::copy_from_slice(&framed(900)[200..300]))
        .unwrap();
    assert!(body.frame().await.unwrap().is_err());
    assert_eq!(holds.held(), 0);
}

/// What a stream's server keeps of messages come whole is held with what is under way, as
/// one hold, since the first of them: pieces joined keep their message's start.
#[tokio::test]
async fn what_a_server_keeps_is_held_with_what_is_under_way_as_one_hold() {
    let (holds, _told) = holds(1_000);
    let (pieces_feed, mut pieces, joining) = stream(&holds, "/a/Peer");
    let (other_feed, mut other, _other) = stream(&holds, "/a/Copy");
    // A piece come whole and kept; the next under way: one hold, since the first.
    pieces_feed.send(framed(300).into()).unwrap();
    assert!(pieces.frame().await.unwrap().is_ok());
    joining.keeps(300);
    assert_eq!(holds.held(), 300);
    other_feed
        .send(Bytes::copy_from_slice(&framed(900)[..400]))
        .unwrap();
    assert!(other.frame().await.unwrap().is_ok());
    pieces_feed
        .send(Bytes::copy_from_slice(&framed(300)[..100]))
        .unwrap();
    assert!(pieces.frame().await.unwrap().is_ok());
    assert_eq!(holds.held(), 800);
    // Its piece whole between: what it keeps holds its place, and it is still the longest
    // held when the other's bytes take the account past its limit.
    pieces_feed
        .send(Bytes::copy_from_slice(&framed(300)[100..]))
        .unwrap();
    assert!(pieces.frame().await.unwrap().is_ok());
    joining.keeps(600);
    other_feed
        .send(Bytes::copy_from_slice(&framed(900)[400..850]))
        .unwrap();
    assert!(
        other.frame().await.unwrap().is_ok(),
        "the later hold was ended"
    );
    assert!(joining.is_ended());
    assert_eq!(holds.held(), 850);
    // Handed on, a server keeps nothing: said by one not ended.
    let (_feed, _body, handing) = stream(&holds, "/a/Peer");
    handing.keeps(100);
    assert_eq!(holds.held(), 950);
    handing.keeps(0);
    assert_eq!(holds.held(), 850);
}

/// A stream whose reader waits for its next message while its server keeps pieces of the
/// last is woken as it is ended for them: nothing of a message is under way there to wake
/// it for.
#[tokio::test]
async fn a_stream_ended_for_what_its_server_keeps_is_woken_where_it_waits() {
    let (holds, _told) = holds(1_000);
    let (_pieces_feed, mut pieces, joining) = stream(&holds, "/a/Peer");
    let (other_feed, mut other, _other) = stream(&holds, "/a/Copy");
    joining.keeps(700);
    let waiting = tokio::spawn(async move { pieces.frame().await });
    tokio::task::yield_now().await;
    other_feed
        .send(Bytes::copy_from_slice(&framed(900)[..400]))
        .unwrap();
    assert!(other.frame().await.unwrap().is_ok());
    let ended = tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
        .await
        .expect("not woken")
        .unwrap();
    assert!(matches!(ended, Some(Err(_))), "{ended:?}");
    assert_eq!(holds.held(), 400);
}

/// A stream ended is counted before whoever waits on it is woken: its caller never learns
/// of its end with the count yet to show it.
#[tokio::test]
async fn a_stream_ended_is_counted_before_it_is_woken() {
    use std::sync::atomic::AtomicBool;
    /// What the count showed as the stream's reader was woken.
    struct Woken {
        holds: Arc<Holds>,
        counted: AtomicU64,
        woken: AtomicBool,
    }
    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.counted.store(self.holds.ended(), Ordering::SeqCst);
            self.woken.store(true, Ordering::SeqCst);
        }
    }
    let (holds, _told) = holds(1_000);
    let (_feed, mut waits, keeping) = stream(&holds, "/a/Peer");
    let (other_feed, mut other, _other) = stream(&holds, "/a/Copy");
    keeping.keeps(700);
    let woken = Arc::new(Woken {
        holds: Arc::clone(&holds),
        counted: AtomicU64::new(0),
        woken: AtomicBool::new(false),
    });
    let waker = Waker::from(Arc::clone(&woken));
    let mut context = Context::from_waker(&waker);
    assert!(Pin::new(&mut waits).poll_frame(&mut context).is_pending());
    other_feed
        .send(Bytes::copy_from_slice(&framed(900)[..400]))
        .unwrap();
    assert!(other.frame().await.unwrap().is_ok());
    assert!(woken.woken.load(Ordering::SeqCst), "not woken");
    assert_eq!(
        woken.counted.load(Ordering::SeqCst),
        1,
        "woken before counted"
    );
}

/// A message that becomes whole in the read its stream's next begins in lets go first: the
/// stream is held since that next began, and an older hold is the one ended.
#[tokio::test]
async fn a_stream_whose_next_message_begins_as_one_ends_is_held_anew() {
    let (holds, _told) = holds(1_000);
    let (busy_feed, mut busy, busy_stream) = stream(&holds, "/a/Exchange");
    let (stalled_feed, mut stalled, stalled_stream) = stream(&holds, "/a/Exchange");
    busy_feed
        .send(Bytes::copy_from_slice(&framed(395)[..300]))
        .unwrap();
    assert!(busy.frame().await.unwrap().is_ok());
    stalled_feed
        .send(Bytes::copy_from_slice(&framed(900)[..400]))
        .unwrap();
    assert!(stalled.frame().await.unwrap().is_ok());
    // The end of its first message and the start of its second, in one read.
    let mut both = framed(395)[300..].to_vec();
    both.extend_from_slice(&framed(895)[..500]);
    busy_feed.send(both.into()).unwrap();
    assert!(busy.frame().await.unwrap().is_ok());
    assert_eq!(holds.held(), 900);
    busy_feed
        .send(Bytes::copy_from_slice(&framed(895)[500..700]))
        .unwrap();
    assert!(
        busy.frame().await.unwrap().is_ok(),
        "held since its first message"
    );
    assert!(stalled_stream.is_ended());
    assert!(!busy_stream.is_ended());
}

/// Answers waiting for a stream's caller to read are held with the rest, as one hold: said
/// as each is queued and as it is written, by whoever does either.
#[tokio::test]
async fn answers_waiting_to_be_read_are_held_until_written() {
    let (holds, _told) = holds(1_000);
    let (_feed, _body, stream) = stream(&holds, "/a/Exchange");
    stream.queued(300);
    stream.queued(200);
    assert_eq!(holds.held(), 500);
    stream.written(300);
    assert_eq!(holds.held(), 200);
    // More said written than was queued takes it to nothing, not below.
    stream.written(500);
    assert_eq!(holds.held(), 0);
}

/// A stream whose answers have waited longest is ended once the account is past its most,
/// and whoever waits on its end, as its server does on room to write, hears of it.
#[tokio::test]
async fn a_stream_ended_for_its_answers_waiting_is_heard_where_its_server_waits() {
    let (holds, _told) = holds(1_000);
    let (_feed, _body, behind) = stream(&holds, "/a/Exchange");
    let (_other_feed, _other_body, other) = stream(&holds, "/a/Exchange");
    behind.queued(600);
    let waiting = behind.clone();
    let heard = tokio::spawn(async move { waiting.until_ended().await });
    tokio::task::yield_now().await;
    assert!(!heard.is_finished());
    other.queued(600);
    tokio::time::timeout(std::time::Duration::from_secs(5), heard)
        .await
        .expect("not heard")
        .unwrap();
    assert!(behind.is_ended() && !other.is_ended());
    assert_eq!(holds.held(), 600);
    // One that asks once it has ended hears at once.
    tokio::time::timeout(std::time::Duration::from_secs(5), behind.until_ended())
        .await
        .expect("not heard after the end");
}

/// A stream its server is done with holds nothing from then, whatever is still said of it:
/// an answer queued for it as it ended is not held for good.
#[tokio::test]
async fn a_stream_its_server_is_done_with_holds_nothing_whatever_is_said_after() {
    let (holds, _told) = holds(1_000);
    let (_feed, _body, stream) = stream(&holds, "/a/Exchange");
    stream.queued(300);
    stream.keeps(100);
    assert_eq!(holds.held(), 400);
    stream.gone();
    assert_eq!(holds.held(), 0);
    stream.queued(200);
    stream.keeps(50);
    stream.written(10);
    assert_eq!(holds.held(), 0);
}

/// A stream gone holds nothing: its body dropped, and its server's handle.
#[tokio::test]
async fn a_stream_gone_holds_nothing() {
    let (holds, _told) = holds(1_000);
    let (feed, mut body, stream) = stream(&holds, "/a/Exchange");
    feed.send(Bytes::copy_from_slice(&framed(900)[..400]))
        .unwrap();
    assert!(body.frame().await.unwrap().is_ok());
    assert_eq!(holds.held(), 400);
    drop(body);
    assert_eq!(holds.held(), 400, "its server still has it");
    drop(stream);
    assert_eq!(holds.held(), 0);
}

/// A body that ends short of a message's end holds nothing of it from then.
#[tokio::test]
async fn a_body_ended_short_of_its_message_holds_nothing() {
    let (holds, _told) = holds(1_000);
    let (feed, mut body, _stream) = stream(&holds, "/a/Exchange");
    feed.send(Bytes::copy_from_slice(&framed(900)[..400]))
        .unwrap();
    assert!(body.frame().await.unwrap().is_ok());
    drop(feed);
    assert!(body.frame().await.is_none());
    assert_eq!(holds.held(), 0);
}

/// The metrics say what each listener's streams hold, the most they may, and those ended.
#[tokio::test]
async fn each_listeners_account_is_shown() {
    let (holds, _told) = holds(100);
    let (feed, mut body, _stream) = stream(&holds, "/a/Exchange");
    feed.send(Bytes::copy_from_slice(&framed(90)[..40]))
        .unwrap();
    assert!(body.frame().await.unwrap().is_ok());
    let shown = exposition("edgerush_test", &[(&[("listener", "stream")], &holds)]);
    for line in [
        "# TYPE edgerush_test_stream_bytes gauge\n",
        "\nedgerush_test_stream_bytes{listener=\"stream\"} 40\n",
        "# TYPE edgerush_test_stream_bytes_most gauge\n",
        "\nedgerush_test_stream_bytes_most{listener=\"stream\"} 100\n",
        "# TYPE edgerush_test_streams_ended_total counter\n",
        "\nedgerush_test_streams_ended_total{listener=\"stream\"} 0\n",
    ] {
        assert!(shown.contains(line), "{line}: {shown}");
    }
}

/// Those ended within a minute of one told are told together, with how many.
#[test]
fn later_ones_are_said_with_how_many() {
    let said = Ended {
        call: "/a/Exchange",
        peer: None,
        ended: 7,
    };
    assert_eq!(
        said.to_string(),
        "a stream on Exchange ended, the last of 7 in the last minute: the bytes held for \
         callers were at their most, and it had held its own the longest"
    );
}
