//! A body compressed as it goes, against a backend that sends as a script says.

use super::testing::Reader;
use super::*;
use proptest::prelude::*;
use std::cell::Cell;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Wake, Waker};

/// What a backend of the tests does when it is next asked.
#[derive(Debug, Clone)]
enum Step {
    Data(Bytes),
    /// It has nothing ready, this once.
    Wait,
    Trailers,
    Fail,
}

#[derive(Debug, PartialEq, Eq)]
enum Failed {
    Backend,
    Compressor,
    Storage,
}

impl From<Broken> for Failed {
    fn from(_: Broken) -> Self {
        Self::Compressor
    }
}

/// A backend's body, by a script.
#[derive(Debug)]
struct Scripted {
    steps: VecDeque<Step>,
    /// Whether it had nothing ready when it was last asked.
    waiting: Rc<Cell<bool>>,
    /// Whether its last frame says it is the last.
    says_its_end: bool,
    /// Fails when it is next held back, and what it says from then on.
    short: bool,
}

impl Body for Scripted {
    type Data = Bytes;
    type Error = Failed;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Failed>>> {
        let this = self.get_mut();
        this.waiting.set(false);
        match this.steps.pop_front() {
            None => Poll::Ready(None),
            Some(Step::Data(data)) => Poll::Ready(Some(Ok(Frame::data(data)))),
            Some(Step::Wait) => {
                this.waiting.set(true);
                Poll::Pending
            }
            Some(Step::Trailers) => Poll::Ready(Some(Ok(Frame::trailers(trailers())))),
            Some(Step::Fail) => {
                this.steps.push_front(Step::Fail);
                Poll::Ready(Some(Err(if this.short {
                    Failed::Storage
                } else {
                    Failed::Backend
                })))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.says_its_end && self.steps.is_empty()
    }
}

impl HeldBack for Scripted {
    fn held_back(self: Pin<&mut Self>) -> Result<(), Exhausted> {
        let this = self.get_mut();
        if !this.short {
            return Ok(());
        }
        this.steps.push_front(Step::Fail);
        Err(Exhausted {
            wanted: 1,
            used: 1,
            limit: 1,
        })
    }
}

fn trailers() -> HeaderMap {
    let mut trailers = HeaderMap::new();
    trailers.insert("x-sum", http::HeaderValue::from_static("7"));
    trailers
}

/// What is read and written, added up.
#[derive(Debug, Default, Clone)]
struct Sums(Rc<Cell<(usize, usize)>>);

impl Tally for Sums {
    fn read(&self, bytes: usize) {
        let (read, written) = self.0.get();
        self.0.set((read + bytes, written));
    }

    fn written(&self, bytes: usize) {
        let (read, written) = self.0.get();
        self.0.set((read, written + bytes));
    }
}

/// A waker that counts how often it is used.
#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// How a body came out.
struct Came {
    reader: Reader,
    pieces: Vec<usize>,
    trailers: Option<HeaderMap>,
    failed: Option<Failed>,
    /// How often it gave other work its turn.
    turns: usize,
}

fn storage() -> Rc<Storage> {
    Storage::new(16 * 1024 * 1024)
}

fn coding() -> impl Strategy<Value = Coding> {
    prop::sample::select(&Coding::ALL[..])
}

fn compressed(
    coding: Coding,
    steps: impl IntoIterator<Item = Step>,
    says_its_end: bool,
    storage: &Rc<Storage>,
    sums: &Sums,
) -> Compressed<Scripted, Sums> {
    let inner = Scripted {
        steps: steps.into_iter().collect(),
        waiting: Rc::default(),
        says_its_end,
        short: false,
    };
    let compressor = Compressor::new(coding, storage).unwrap();
    Compressed::new(inner, compressor, sums.clone())
}

/// Takes `body`, in `coding`, to its end as a server does, checking on the way that whenever it has
/// nothing ready because its backend has not, its client can read all the backend has sent;
/// and that otherwise it woke itself.
fn taken(coding: Coding, body: &mut Compressed<Scripted, Sums>, sent: &[Bytes]) -> Came {
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut cx = Context::from_waker(&waker);
    let waiting = Rc::clone(&body.inner.waiting);
    let mut came = Came {
        reader: Reader::new(coding),
        pieces: Vec::new(),
        trailers: None,
        failed: None,
        turns: 0,
    };
    loop {
        if body.is_end_stream() {
            return came;
        }
        let woken = wakes.0.load(Ordering::Relaxed);
        match Pin::new(&mut *body).poll_frame(&mut cx) {
            Poll::Pending if waiting.get() => {
                assert_eq!(wakes.0.load(Ordering::Relaxed), woken, "woke for nothing");
                let (read, _) = body.tally.0.get();
                assert_eq!(came.reader.body.len(), read, "held back from the client");
            }
            Poll::Pending => {
                assert_eq!(
                    wakes.0.load(Ordering::Relaxed),
                    woken + 1,
                    "never polled again"
                );
                came.turns += 1;
            }
            Poll::Ready(None) => return came,
            Poll::Ready(Some(Err(failed))) => came.failed = Some(failed),
            Poll::Ready(Some(Ok(frame))) => {
                assert!(came.trailers.is_none(), "a frame after the trailers");
                match frame.into_data() {
                    Ok(piece) => {
                        assert!(!piece.is_empty() && piece.len() <= PIECE);
                        came.pieces.push(piece.len());
                        came.reader.read(&piece);
                        let whole = sent.concat();
                        assert!(whole.starts_with(&came.reader.body));
                    }
                    Err(frame) => came.trailers = frame.into_trailers().ok(),
                }
            }
        }
    }
}

/// Text that compresses as JSON does: `size` bytes, no two lines alike.
fn text(size: usize) -> Bytes {
    let mut text = String::new();
    let mut seed = 7_u32;
    while text.len() < size {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        text.push_str(&format!(
            "{{\"id\":{seed},\"name\":\"item {}\"}}\n",
            seed >> 20
        ));
    }
    text.truncate(size);
    Bytes::from(text)
}

/// Bytes no compressor makes smaller.
fn noise(size: usize) -> Bytes {
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let bytes: Vec<u8> = std::iter::repeat_with(|| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state.to_le_bytes()[3]
    })
    .take(size)
    .collect();
    Bytes::from(bytes)
}

fn frame() -> impl Strategy<Value = Bytes> {
    prop_oneof![
        (0..200_usize).prop_map(text),
        (0..100_000_usize).prop_map(text),
        (0..60_000_usize).prop_map(noise),
        Just(Bytes::new()),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// However a body comes, its client reads what the backend sent: each part once the
    /// backend stops for breath ([`taken`] looks), all of it at the end, then its trailers,
    /// and nothing is held once it is over.
    #[test]
    fn a_body_comes_out_as_it_went_in(
        coding in coding(),
        frames in prop::collection::vec((frame(), any::<bool>()), 0..8),
        trailing in any::<bool>(),
        says_its_end in any::<bool>(),
    ) {
        let storage = storage();
        let sums = Sums::default();
        let mut steps = Vec::new();
        for (data, waits) in &frames {
            steps.push(Step::Data(data.clone()));
            if *waits {
                steps.push(Step::Wait);
            }
        }
        if trailing {
            steps.push(Step::Trailers);
        }
        let sent: Vec<Bytes> = frames.into_iter().map(|(data, _)| data).collect();
        let mut body = compressed(coding, steps, says_its_end, &storage, &sums);
        prop_assert_eq!(storage.used(), charged(coding));
        let came = taken(coding, &mut body, &sent);
        prop_assert!(came.reader.ended, "no end written");
        prop_assert_eq!(&came.reader.body, &sent.concat());
        prop_assert_eq!(came.trailers, trailing.then(trailers));
        prop_assert_eq!(came.failed, None);
        prop_assert_eq!(sums.0.get(), (sent.concat().len(), came.pieces.iter().sum()));
        prop_assert_eq!(body.size_hint().exact(), Some(0));
        prop_assert_eq!(storage.used(), 0, "charged past its end");
    }

    /// A body its backend cuts short is cut short: its client is told of the failure, and
    /// never of an end.
    #[test]
    fn a_body_cut_short_is_never_ended(
        coding in coding(),
        frames in prop::collection::vec((frame(), any::<bool>()), 0..5),
    ) {
        let storage = storage();
        let mut steps = Vec::new();
        for (data, waits) in &frames {
            steps.push(Step::Data(data.clone()));
            if *waits {
                steps.push(Step::Wait);
            }
        }
        steps.push(Step::Fail);
        let sent: Vec<Bytes> = frames.into_iter().map(|(data, _)| data).collect();
        let mut body = compressed(coding, steps, true, &storage, &Sums::default());
        let came = taken(coding, &mut body, &sent);
        prop_assert_eq!(came.failed, Some(Failed::Backend));
        prop_assert!(!came.reader.ended, "ended as if whole");
        prop_assert_eq!(storage.used(), 0, "charged past its end");
    }
}

/// A body that keeps coming goes in full pieces, as small as if it had been compressed at
/// once: nothing is flushed for want of a frame that is ready.
#[test]
fn a_body_that_keeps_coming_is_not_flushed() {
    for coding in Coding::ALL {
        let whole = text(1024 * 1024);
        let frames: Vec<Bytes> = whole.chunks(1000).map(Bytes::copy_from_slice).collect();
        let steps = frames.iter().cloned().map(Step::Data);
        let mut body = compressed(coding, steps, true, &storage(), &Sums::default());
        let came = taken(coding, &mut body, &frames);
        assert_eq!(came.reader.body, whole);
        let (last, before) = came.pieces.split_last().unwrap();
        assert!(before.len() > 4 && before.iter().all(|piece| *piece == PIECE));

        let mut at_once = Stream::new(coding).unwrap();
        let mut out = vec![0; whole.len()];
        let did = at_once.compress(&whole, &mut out, Bring::ToEnd).unwrap();
        assert!(did.there);
        let once = did.written;
        let sent = before.len() * PIECE + last;
        assert!(sent <= once + once / 100, "{sent} for {once}");
    }
}

/// No more than a turn's worth is compressed before other work has its turn, in however
/// large a frame it came.
#[test]
fn a_large_frame_is_compressed_a_turn_at_a_time() {
    for coding in Coding::ALL {
        for whole in [text(20 * TURN), noise(20 * TURN)] {
            let mut body = compressed(
                coding,
                [Step::Data(whole.clone())],
                true,
                &storage(),
                &Sums::default(),
            );
            let came = taken(coding, &mut body, std::slice::from_ref(&whole));
            assert_eq!(came.reader.body, whole);
            assert_eq!(came.turns, 19);
        }
    }
}

/// A small body whose end is known as it comes is one piece that ends the answer: no frame
/// goes after it to say so.
#[test]
fn a_small_body_is_one_piece_that_ends_the_answer() {
    for coding in Coding::ALL {
        let small = text(3000);
        let mut body = compressed(
            coding,
            [Step::Data(small.clone())],
            true,
            &storage(),
            &Sums::default(),
        );
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Some(Ok(frame))) = Pin::new(&mut body).poll_frame(&mut cx) else {
            panic!("not ready");
        };
        assert!(body.is_end_stream());
        let mut reader = Reader::new(coding);
        reader.read(&frame.into_data().unwrap());
        assert!(reader.ended);
        assert_eq!(reader.body, small);
    }
}

/// One that ended with nothing in it is still a whole one.
#[test]
fn a_body_of_nothing_is_a_whole_one() {
    for coding in Coding::ALL {
        let mut body = compressed(coding, [Step::Wait], true, &storage(), &Sums::default());
        let came = taken(coding, &mut body, &[]);
        assert!(came.reader.ended);
        assert!(came.reader.body.is_empty());
    }
}

/// Where compressors have no room for another there is none, and nothing is charged.
#[test]
fn a_compressor_there_is_no_room_for_is_refused() {
    for coding in Coding::ALL {
        let each = charged(coding);
        let storage = Storage::new(4 * each);
        let held: Vec<Compressor> = (0..2)
            .map(|_| Compressor::new(coding, &storage).unwrap())
            .collect();
        assert!(Compressor::new(coding, &storage).is_none());
        assert_eq!(storage.used(), 2 * each);
        drop(held);
        assert_eq!(storage.used(), 0);
    }
}

/// A body whose backend fails for want of storage as it is held back says so when it is next
/// asked, whatever of it was still to be compressed.
#[test]
fn a_body_that_cannot_be_held_back_says_so_next() {
    for coding in Coding::ALL {
        let storage = storage();
        let sums = Sums::default();
        let steps = [
            // More than zstd gathers before any of it comes out.
            Step::Data(noise(10 * TURN)),
            Step::Data(noise(3 * TURN)),
            Step::Wait,
        ];
        let mut body = compressed(coding, steps, true, &storage, &sums);
        let mut cx = Context::from_waker(Waker::noop());
        while !matches!(Pin::new(&mut body).poll_frame(&mut cx), Poll::Ready(_)) {}
        assert!(Pin::new(&mut body).held_back().is_ok());
        assert!(!body.waiting.is_empty());
        body.inner.short = true;
        assert!(Pin::new(&mut body).held_back().is_err());
        let Poll::Ready(Some(Err(failed))) = Pin::new(&mut body).poll_frame(&mut cx) else {
            panic!("something else first");
        };
        assert_eq!(failed, Failed::Storage);
        assert_eq!(storage.used(), 0);
    }
}

/// A zstd compressor allocates no more than it is charged, whatever it is given.
#[test]
fn a_zstd_compressor_holds_no_more_than_it_is_charged() {
    for whole in [text(100), text(2 << 20), noise(2 << 20)] {
        let mut stream = Stream::new(Coding::Zstd).unwrap();
        let mut out = vec![0; 3 << 20];
        let did = stream.compress(&whole, &mut out, Bring::Out).unwrap();
        assert!(did.there);
        let Stream::Zstd(stream) = &stream else {
            panic!("another coding");
        };
        let held = stream.sizeof();
        assert!(held <= ZSTD_STATE && held > ZSTD_STATE / 2, "{held}");
    }
}

/// zstd compresses a block at a time, and hands on each as it is compressed: no more than
/// that is the longest its worker waits for it.
#[test]
fn zstd_compresses_no_more_than_a_block_at_once() {
    let block = usize::try_from(ZSTD_BLOCK).unwrap();
    let whole = noise(8 * block);
    let mut stream = Stream::new(Coding::Zstd).unwrap();
    let mut out = vec![0; 2 * whole.len()];
    let mut written = 0;
    for turn in whole.chunks(TURN) {
        let did = stream.compress(turn, &mut out, Bring::Along).unwrap();
        assert!(did.there);
        assert!(did.written <= block + 64, "{} at once", did.written);
        written += did.written;
    }
    assert!(written >= whole.len() - block, "{written} by the end");
}
