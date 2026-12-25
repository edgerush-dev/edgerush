//! A request's body kept as it goes, so that it can be sent again
//! ([03 §6](../../../docs/03-data-plane.md)).
//!
//! As linkerd's `ReplayBody` does: each frame is kept as it is sent on, the kept one the
//! same bytes as the sent one — a count on a shared buffer, not a copy — up to
//! [`MOST`] in all; small frames are copied together into runs as they are kept
//! ([`crate::runs`]), since a list of frames holds an entry for each however small it is,
//! and a client chooses how small. A body that grows past [`MOST`] is let go of, and the
//! request is not sent again; so is one that has not ended by the time its answer asks for a
//! retry, since what it has not sent yet cannot be sent twice. Trailers are kept with the
//! data. Once nothing can send it again — no handle to what was kept is left, as when its
//! answer's head has come — a body is kept no more, and what was kept goes.
//!
//! A body none of which went is whole as it is: a try that lets go of it untouched — one
//! that could not connect never reads it — gives it back, for the next try to send.
//!
//! A body read whole before any of it is sent — one its rule's external authorization
//! service is sent first (03 §5) — is kept the same way, and sent on from what was kept,
//! by the one recording: a retry sends it again from there, and it is paid for once.

use crate::request_body::{RequestBody, RequestBodyError};
use crate::runs;
use crate::storage::{Charge, Exhausted, Storage};
use bytes::Bytes;
use http::HeaderMap;
use http_body::{Body, Frame, SizeHint};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};

/// The most of a body kept to send again: linkerd's and Pingora's bound.
pub(crate) const MOST: usize = 64 * 1024;

#[derive(Debug, Clone)]
enum Kept {
    Data(Bytes),
    Trailers(HeaderMap),
}

#[derive(Debug)]
struct Recording {
    kept: Vec<Kept>,
    /// A small frame after everything in `kept`, kept as it is while no other small frame
    /// follows it: a body of one small frame is kept without a copy. With what it is
    /// charged.
    lone: Option<(Bytes, usize)>,
    /// Small frames being copied together, after everything in `kept`: kept itself once
    /// anything else comes, or the body ends.
    run: Vec<u8>,
    /// The worker's account, which pays for the runs, since a copy is paid for by nothing it
    /// was copied from (14 §8), and for the frames kept as they are whose source stops
    /// paying for them once it has handed on the next: an HTTP/2 or HTTP/3 client's.
    storage: Rc<Storage>,
    /// What those are charged, until the recording goes or keeps nothing.
    charge: Option<Charge>,
    size: usize,
    /// It grew past [`MOST`], or past what the worker could pay for, or nothing can send it
    /// again: nothing is kept, and it is not to be sent again.
    capped: bool,
    ended: bool,
    /// The body itself, given back by a try that let go of it with none of it gone.
    untouched: Option<RequestBody>,
}

impl Recording {
    /// Keeps a frame's data: a larger one as it is, and a small one as it is too when it is
    /// the first small one in a row; one that follows it is copied onto a run, the first
    /// with it. One kept as it is is charged `unpaid`, what its source no longer pays for
    /// ([`RequestBody::unpaid`]); a copy, its room.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] if the worker cannot pay for the frame or the run.
    fn keep(&mut self, data: &Bytes, unpaid: usize) -> Result<(), Exhausted> {
        if data.len() >= runs::COPIED_BELOW {
            self.close_run();
            self.pay(unpaid)?;
            self.kept.push(Kept::Data(data.clone()));
            return Ok(());
        }
        if self.run.is_empty() {
            match self.lone.take() {
                None => {
                    self.pay(unpaid)?;
                    self.lone = Some((data.clone(), unpaid));
                    return Ok(());
                }
                Some((first, paid)) => {
                    self.copy(&first)?;
                    // Copied, it goes, and what it held with it.
                    if let Some(charge) = &mut self.charge {
                        charge.shrink(paid);
                    }
                }
            }
        }
        self.copy(data)
    }

    /// Pays `bytes` more for what is kept.
    fn pay(&mut self, bytes: usize) -> Result<(), Exhausted> {
        if bytes == 0 {
            return Ok(());
        }
        match &mut self.charge {
            Some(charge) => charge.grow(bytes),
            None => {
                self.charge = Some(self.storage.reserve(bytes)?);
                Ok(())
            }
        }
    }

    /// Copies `data` onto the run, paying for its room first, and keeps each run that fills.
    fn copy(&mut self, data: &[u8]) -> Result<(), Exhausted> {
        let mut rest = data;
        loop {
            let Self {
                run,
                storage,
                charge,
                ..
            } = self;
            rest = runs::fill(run, rest, |more| match charge {
                Some(charge) => charge.grow(more),
                None => storage.reserve(more).map(|paid| *charge = Some(paid)),
            })?;
            if rest.is_empty() {
                return Ok(());
            }
            self.close_run();
        }
    }

    /// Keeps nothing from now on, and lets go of what was kept and its charge.
    fn cap(&mut self) {
        self.capped = true;
        self.kept = Vec::new();
        self.lone = None;
        self.run = Vec::new();
        self.charge = None;
    }

    /// Keeps the small frames after everything in `kept`, as they stand: the lone one, or
    /// the run.
    fn close_run(&mut self) {
        if let Some((lone, _)) = self.lone.take() {
            self.kept.push(Kept::Data(lone));
        }
        if !self.run.is_empty() {
            let run = std::mem::take(&mut self.run);
            self.kept.push(Kept::Data(Bytes::from(run)));
        }
    }

    /// The body has ended: all of it is kept.
    fn end(&mut self) {
        self.close_run();
        self.ended = true;
    }
}

/// A body on its way, kept as it goes.
#[derive(Debug)]
pub(crate) struct Tee {
    inner: RequestBody,
    recording: Rc<RefCell<Recording>>,
    /// Some of it went: a frame, or an error in its place.
    touched: bool,
}

/// What a [`Tee`] kept, to send again from.
#[derive(Debug, Clone)]
pub(crate) struct Recorded(Rc<RefCell<Recording>>);

impl Tee {
    /// `inner`, kept as it goes, the small frames it copies paid for in `storage`, and where
    /// to find what was kept. A body that has ended before it starts — none at all — is kept
    /// whole already.
    pub(crate) fn new(inner: RequestBody, storage: &Rc<Storage>) -> (Self, Recorded) {
        let recording = Rc::new(RefCell::new(Recording {
            kept: Vec::new(),
            lone: None,
            run: Vec::new(),
            storage: Rc::clone(storage),
            charge: None,
            size: 0,
            capped: false,
            ended: inner.is_end_stream(),
            untouched: None,
        }));
        (
            Self {
                inner,
                recording: Rc::clone(&recording),
                touched: false,
            },
            Recorded(recording),
        )
    }
}

impl Tee {
    /// What takes its frames takes no more for now: its body is held back, as
    /// [`HeldBack`](crate::unread::HeldBack) says.
    pub(crate) fn held_back(&mut self) -> Result<(), Exhausted> {
        crate::unread::HeldBack::held_back(Pin::new(&mut self.inner))
    }

    /// What keeping `data`, a frame it handed on, holds that nothing pays for: what its
    /// body says ([`RequestBody::unpaid`]).
    pub(crate) fn unpaid(&self, data: &Bytes) -> usize {
        self.inner.unpaid(data)
    }

    /// What it keeps, for one more to send again from: a body kept once serves all who may
    /// send it again — a rule's retry, and an HTTP/2 upstream's resend of a refused stream.
    pub(crate) fn recorded(&self) -> Recorded {
        Recorded(Rc::clone(&self.recording))
    }
}

impl Drop for Tee {
    /// A body none of which went is given back whole, for the next try to send.
    fn drop(&mut self) {
        if self.touched {
            return;
        }
        // Not `borrow_mut`, which panics: nothing holds a borrow of the recording while a
        // body is dropped, so this is not refused, and were it ever, the body would only go
        // unsent rather than take the worker with it.
        if let Ok(mut recording) = self.recording.try_borrow_mut()
            && !recording.ended
        {
            recording.untouched = Some(std::mem::replace(&mut self.inner, RequestBody::None));
        }
    }
}

impl Recorded {
    /// The body again, if all of it was kept.
    pub(crate) fn replay(&self) -> Option<Replayed> {
        let recording = self.0.borrow();
        (recording.ended && !recording.capped).then(|| Replayed {
            frames: recording.kept.iter().cloned().collect(),
        })
    }

    /// The body again, if all of it was kept, to be sent on as though for the first time:
    /// still kept by this recording, which keeps nothing more of it and goes on paying for
    /// what it kept, for as long as anything may send it again.
    pub(crate) fn again(&self) -> Option<RequestBody> {
        let replayed = self.replay()?;
        Some(RequestBody::Recorded(Box::new(Tee {
            inner: RequestBody::Replayed(replayed),
            recording: Rc::clone(&self.0),
            touched: false,
        })))
    }

    /// The body itself, if a try let go of it with none of it gone: once, and kept as it
    /// goes this time.
    pub(crate) fn given_back(&self) -> Option<RequestBody> {
        let inner = self.0.borrow_mut().untouched.take()?;
        Some(RequestBody::Recorded(Box::new(Tee {
            inner,
            recording: Rc::clone(&self.0),
            touched: false,
        })))
    }
}

impl Body for Tee {
    type Data = Bytes;
    type Error = RequestBodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, RequestBodyError>>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        this.touched |= matches!(polled, Poll::Ready(Some(_)));
        let mut recording = this.recording.borrow_mut();
        // Nothing can send it again once no handle to the recording is left — as when its
        // answer's head has come — so it keeps nothing more, and lets go of what it kept.
        if !recording.capped && Rc::strong_count(&this.recording) == 1 {
            recording.cap();
        }
        match &polled {
            // A body kept whole already is what it hands on: nothing more to keep.
            Poll::Ready(Some(Ok(frame))) if !recording.capped && !recording.ended => {
                if let Some(data) = frame.data_ref() {
                    recording.size += data.len();
                    if recording.size > MOST
                        || recording.keep(data, this.inner.unpaid(data)).is_err()
                    {
                        recording.cap();
                    }
                } else if let Some(trailers) = frame.trailers_ref() {
                    recording.close_run();
                    recording.kept.push(Kept::Trailers(trailers.clone()));
                }
            }
            Poll::Ready(None) => recording.end(),
            _ => {}
        }
        // A body may say it has ended with its last frame, and whatever sends it may stop
        // there without asking for the end, as the HTTP/2 writer does: it is whole with that
        // frame.
        if matches!(polled, Poll::Ready(Some(Ok(_)))) && this.inner.is_end_stream() {
            recording.end();
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// A kept body, sent again.
#[derive(Debug)]
pub(crate) struct Replayed {
    frames: VecDeque<Kept>,
}

impl Replayed {
    /// A body of these bytes alone, one after another, made by the gateway: an external
    /// check's gRPC message ([03 §5](../../../docs/03-data-plane.md)), a batch of spans.
    pub(crate) fn given(data: impl IntoIterator<Item = Bytes>) -> Self {
        Self {
            frames: data.into_iter().map(Kept::Data).collect(),
        }
    }

    /// The bytes it holds, in their order, its trailers left out.
    pub(crate) fn data(&self) -> impl Iterator<Item = &Bytes> {
        self.frames.iter().filter_map(|kept| match kept {
            Kept::Data(data) => Some(data),
            Kept::Trailers(_) => None,
        })
    }

    /// A body of these frames, as though kept: for tests and the benchmarks.
    #[cfg(any(test, feature = "fuzzing"))]
    pub(crate) fn of(frames: Vec<Frame<Bytes>>) -> Self {
        Self {
            frames: frames
                .into_iter()
                .map(|frame| match frame.into_data() {
                    Ok(data) => Kept::Data(data),
                    Err(frame) => Kept::Trailers(frame.into_trailers().unwrap_or_default()),
                })
                .collect(),
        }
    }
}

impl Body for Replayed {
    type Data = Bytes;
    type Error = RequestBodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, RequestBodyError>>> {
        Poll::Ready(self.get_mut().frames.pop_front().map(|kept| {
            Ok(match kept {
                Kept::Data(data) => Frame::data(data),
                Kept::Trailers(trailers) => Frame::trailers(trailers),
            })
        }))
    }

    fn is_end_stream(&self) -> bool {
        self.frames.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        if self.frames.is_empty() {
            return SizeHint::with_exact(0);
        }
        // Trailers may follow: the length is the head's to say, as for the body kept.
        SizeHint::default()
    }
}

/// `body` as a rule's retry sends it, and what is kept of it to send again: the recording
/// that already keeps it, where its rule's external check read it whole
/// ([`Recorded::again`]), so that it is kept and paid for once; and otherwise a recording
/// made here, the small frames it copies paid for in `storage`.
pub(crate) fn keeping(body: RequestBody, storage: &Rc<Storage>) -> (RequestBody, Recorded) {
    if let RequestBody::Recorded(tee) = body {
        let kept = tee.recorded();
        return (RequestBody::Recorded(tee), kept);
    }
    let (tee, kept) = Tee::new(body, storage);
    (RequestBody::Recorded(Box::new(tee)), kept)
}

/// `body` as it is to be sent, and what is kept of it to send again: nothing where there is
/// nothing to keep, a request with no body being sent again from its head alone; the
/// recording that already keeps it, where a rule's retry does, so that a body is copied and
/// paid for once ([03 §6](../../../docs/03-data-plane.md)); and otherwise a recording
/// made here.
pub(crate) fn kept(
    body: RequestBody,
    end_stream: bool,
    storage: &Rc<Storage>,
) -> (RequestBody, Option<Recorded>) {
    if end_stream {
        return (body, None);
    }
    if let RequestBody::Recorded(tee) = &body {
        let kept = tee.recorded();
        return (body, Some(kept));
    }
    let (tee, kept) = Tee::new(body, storage);
    (RequestBody::Recorded(Box::new(tee)), Some(kept))
}

/// The whole of a body to send again, from what `kept` kept of it, if there is one: all of
/// it, where it went and was kept; or the body itself, where none of it went. `body` is
/// what is still here of it: a body no stream took is let go of as one a stream took and
/// left untouched is, and given back the same way.
pub(crate) fn whole_again(kept: &Recorded, body: Option<RequestBody>) -> Option<RequestBody> {
    drop(body);
    kept.replay()
        .map(RequestBody::Replayed)
        .or_else(|| kept.given_back())
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    fn data(bytes: &'static [u8]) -> Frame<Bytes> {
        Frame::data(Bytes::from_static(bytes))
    }

    /// A worker's account with room for anything a test keeps.
    fn ample() -> Rc<Storage> {
        Storage::new(crate::storage::LIMIT)
    }

    fn trailers() -> HeaderMap {
        let mut trailers = HeaderMap::new();
        trailers.insert("x-sum", "7".parse().unwrap());
        trailers
    }

    /// What a body gives, as data and trailers.
    async fn read(
        body: impl Body<Data = Bytes, Error = RequestBodyError> + Unpin,
    ) -> (Vec<u8>, Option<HeaderMap>) {
        let mut body = body;
        let (mut all, mut last) = (Vec::new(), None);
        while let Some(frame) = body.frame().await {
            match frame.unwrap().into_data() {
                Ok(chunk) => all.extend_from_slice(&chunk),
                Err(frame) => last = frame.into_trailers().ok(),
            }
        }
        (all, last)
    }

    #[tokio::test]
    async fn a_body_kept_whole_is_sent_again_the_same_trailers_and_all() {
        let inner = Replayed::of(vec![data(b"ab"), data(b"cd"), Frame::trailers(trailers())]);
        let (tee, recorded) = Tee::new(RequestBody::Replayed(inner), &ample());
        assert!(
            recorded.replay().is_none(),
            "sent again before it had all gone"
        );
        assert_eq!(read(tee).await, (b"abcd".to_vec(), Some(trailers())));
        let again = recorded.replay().expect("kept whole");
        assert_eq!(read(again).await, (b"abcd".to_vec(), Some(trailers())));
        // As often as asked.
        assert!(recorded.replay().is_some());
    }

    #[tokio::test]
    async fn a_body_past_the_bound_is_not_kept_and_goes_on_as_it_came() {
        let big = Bytes::from(vec![b'x'; MOST]);
        let inner = Replayed::of(vec![data(b"a"), Frame::data(big)]);
        let (tee, recorded) = Tee::new(RequestBody::Replayed(inner), &ample());
        let (sent, _) = read(tee).await;
        assert_eq!(sent.len(), MOST + 1, "the body itself was cut short");
        assert!(recorded.replay().is_none());
        // Exactly at the bound is kept.
        let inner = Replayed::of(vec![Frame::data(Bytes::from(vec![b'x'; MOST]))]);
        let (tee, recorded) = Tee::new(RequestBody::Replayed(inner), &ample());
        let _sent = read(tee).await;
        assert!(recorded.replay().is_some());
    }

    /// A body read whole before any of it is sent is sent on from what was kept, by the same
    /// recording: which keeps nothing more of it, pays for what it kept while a retry may
    /// still send it again, and sends it again for that retry; a body not yet whole is not
    /// sent on so.
    #[tokio::test]
    async fn a_body_read_whole_first_is_sent_on_and_again_from_one_keeping() {
        let storage = Storage::new(crate::storage::LIMIT);
        let inner = Replayed::of(vec![data(b"ab"), data(b"cd")]);
        let (mut tee, recorded) = Tee::new(RequestBody::Replayed(inner), &storage);
        let _first = tee.frame().await;
        assert!(recorded.again().is_none(), "not read whole yet");
        let _rest = read(tee).await;
        let paid = storage.used();
        assert!(
            paid > 0,
            "the run its two small frames were copied onto is paid for"
        );
        let kept = |recorded: &Recorded| {
            let recording = recorded.0.borrow();
            (recording.kept.len(), recording.size)
        };
        let before = kept(&recorded);

        let on = recorded.again().expect("read whole");
        assert_eq!(read(on).await, (b"abcd".to_vec(), None));
        assert_eq!(kept(&recorded), before, "nothing more kept");
        assert_eq!(
            storage.used(),
            paid,
            "still paid for, while it may be sent again"
        );
        let again = recorded.replay().expect("still whole");
        assert_eq!(read(again).await, (b"abcd".to_vec(), None));
        drop(recorded);
        assert_eq!(storage.used(), 0);
    }

    /// A retry keeps a body read whole first by the recording that read it, paying nothing
    /// more for it, and a body read for nothing else by a recording of its own.
    #[tokio::test]
    async fn a_retry_keeps_a_body_read_whole_first_by_the_recording_that_read_it() {
        let storage = Storage::new(crate::storage::LIMIT);
        let inner = Replayed::of(vec![data(b"ab"), data(b"cd")]);
        let (tee, recorded) = Tee::new(RequestBody::Replayed(inner), &storage);
        let _read = read(tee).await;
        let paid = storage.used();
        let on = recorded.again().expect("read whole");
        let (body, kept) = keeping(on, &storage);
        assert!(Rc::ptr_eq(&kept.0, &recorded.0), "kept twice");
        drop(recorded);
        assert_eq!(read(body).await, (b"abcd".to_vec(), None));
        assert_eq!(storage.used(), paid, "paid for twice, or no longer");
        assert_eq!(
            read(kept.replay().expect("kept whole")).await,
            (b"abcd".to_vec(), None)
        );

        let inner = Replayed::of(vec![data(b"ab"), data(b"cd")]);
        let (body, kept) = keeping(RequestBody::Replayed(inner), &storage);
        assert!(kept.replay().is_none(), "kept whole before it went");
        assert_eq!(read(body).await, (b"abcd".to_vec(), None));
        assert!(kept.replay().is_some());
    }

    /// A body read whole first and sent on with nothing left to send it again is kept no
    /// more once it starts to go, and what was kept goes; it is still sent whole.
    #[tokio::test]
    async fn a_body_read_whole_first_and_never_sent_again_lets_go_of_what_was_kept() {
        let storage = Storage::new(crate::storage::LIMIT);
        let inner = Replayed::of(vec![data(b"ab"), data(b"cd")]);
        let (tee, recorded) = Tee::new(RequestBody::Replayed(inner), &storage);
        let _read = read(tee).await;
        assert!(storage.used() > 0);
        let on = recorded.again().expect("read whole");
        drop(recorded);
        assert_eq!(read(on).await, (b"abcd".to_vec(), None));
        assert_eq!(storage.used(), 0);
    }

    /// Small frames are kept copied together and large ones as they are, the same buffer as
    /// the one sent; sent again, the body is the same bytes in the same order, trailers and
    /// all.
    #[tokio::test]
    async fn a_body_of_small_and_large_frames_is_sent_again_the_same() {
        let large = Bytes::from(vec![b'L'; 5_000]);
        let inner = Replayed::of(vec![
            data(b"ab"),
            data(b"c"),
            Frame::data(large.clone()),
            data(b"de"),
            Frame::trailers(trailers()),
        ]);
        let (tee, recorded) = Tee::new(RequestBody::Replayed(inner), &ample());
        let mut whole = b"abc".to_vec();
        whole.extend_from_slice(&large);
        whole.extend_from_slice(b"de");
        assert_eq!(read(tee).await, (whole.clone(), Some(trailers())));
        let shared = recorded
            .0
            .borrow()
            .kept
            .iter()
            .any(|kept| matches!(kept, Kept::Data(data) if data.as_ptr() == large.as_ptr()));
        assert!(shared, "the large frame was copied");
        let again = recorded.replay().expect("kept whole");
        assert_eq!(read(again).await, (whole, Some(trailers())));
    }

    /// A body of one small frame is kept as it is, the same buffer as the one sent: only a
    /// small frame that follows another is copied.
    #[tokio::test]
    async fn a_lone_small_frame_is_kept_as_it_is() {
        let small = Bytes::from_static(b"small");
        let inner = Replayed::of(vec![Frame::data(small.clone())]);
        let (tee, recorded) = Tee::new(RequestBody::Replayed(inner), &ample());
        let _sent = read(tee).await;
        let recording = recorded.0.borrow();
        assert!(
            matches!(recording.kept.as_slice(), [Kept::Data(data)] if data.as_ptr() == small.as_ptr()),
            "{:?}",
            recording.kept
        );
    }

    /// A frame kept as it is is paid for at what its source pays for no longer, for as long
    /// as it is kept (14 §8); so is a lone small one, until a small one after it has it
    /// copied onto a run, which is paid for instead.
    #[test]
    fn frames_kept_as_they_are_are_paid_for_what_their_source_pays_no_longer() {
        let storage = Storage::with_provision(1 << 20, 0);
        let inner = RequestBody::Replayed(Replayed::of(vec![data(b"x")]));
        let (tee, recorded) = Tee::new(inner, &storage);
        let piece = 16 * 1024;
        let mut recording = recorded.0.borrow_mut();
        recording
            .keep(&Bytes::from(vec![b'L'; 5_000]), piece)
            .unwrap();
        assert_eq!(storage.used(), piece);
        recording.keep(&Bytes::from_static(b"a"), piece).unwrap();
        assert_eq!(storage.used(), 2 * piece, "the lone small frame");
        recording.keep(&Bytes::from_static(b"b"), piece).unwrap();
        assert_eq!(storage.used(), piece + 2, "copied, a run of two bytes");
        recording.keep(&Bytes::from(vec![b'L'; 5_000]), 0).unwrap();
        assert_eq!(storage.used(), piece + 2, "one its source pays for");
        drop(recording);
        drop((tee, recorded));
        assert_eq!(storage.used(), 0);
    }

    /// A frame the worker cannot pay to keep is refused, and charges nothing.
    #[test]
    fn a_frame_the_worker_cannot_pay_to_keep_is_refused() {
        let storage = Storage::with_provision(1_000, 0);
        let inner = RequestBody::Replayed(Replayed::of(vec![data(b"x")]));
        let (_tee, recorded) = Tee::new(inner, &storage);
        let mut recording = recorded.0.borrow_mut();
        let large = Bytes::from(vec![b'L'; 5_000]);
        assert!(recording.keep(&large, 16 * 1024).is_err());
        assert!(
            recording
                .keep(&Bytes::from_static(b"a"), 16 * 1024)
                .is_err()
        );
        assert_eq!(storage.used(), 0);
    }

    /// The runs a recording copies are paid for in the worker's storage for as long as it
    /// keeps them, and a recording the worker cannot pay for is not kept: the body goes on
    /// whole and is not sent again.
    #[tokio::test]
    async fn a_recordings_runs_are_paid_for_or_it_is_not_kept() {
        let bytes = || (0..1024).map(|_| data(b"x")).collect();
        let storage = Storage::with_provision(1 << 20, 0);
        let (tee, recorded) = Tee::new(RequestBody::Replayed(Replayed::of(bytes())), &storage);
        assert_eq!(read(tee).await.0.len(), 1024);
        assert_eq!(storage.used(), 1024, "a run of 1,024 bytes");
        assert!(recorded.replay().is_some());
        drop(recorded);
        assert_eq!(storage.used(), 0);

        let storage = Storage::with_provision(512, 0);
        let (tee, recorded) = Tee::new(RequestBody::Replayed(Replayed::of(bytes())), &storage);
        assert_eq!(
            read(tee).await.0.len(),
            1024,
            "the body itself was cut short"
        );
        assert!(
            recorded.replay().is_none(),
            "kept what the worker could not pay for"
        );
        assert_eq!(storage.used(), 0);
    }

    /// A recording nothing can send again any more — its handle gone, as once its answer's
    /// head has come — keeps nothing more, and lets go of what it kept and its charge, while
    /// the body goes on whole.
    #[tokio::test]
    async fn a_recording_nothing_can_send_again_lets_go_of_what_it_kept() {
        let storage = Storage::with_provision(1 << 20, 0);
        let frames = (0..1024).map(|_| data(b"x")).collect();
        let (mut tee, recorded) = Tee::new(RequestBody::Replayed(Replayed::of(frames)), &storage);
        for _ in 0..512 {
            let _sent = tee.frame().await;
        }
        assert!(storage.used() > 0, "the run was not charged");
        drop(recorded);
        let _sent = tee.frame().await;
        assert_eq!(storage.used(), 0, "kept on for nothing");
        assert_eq!(read(tee).await.0.len(), 511, "the body did not go on whole");
    }

    /// What a recording holds is bounded however the body is cut: a body within `MOST` in
    /// one-byte frames, as an HTTP/1 body of one-byte chunks arrives, is kept in no more than
    /// about `MOST`, its list of frames included, or not kept at all.
    #[tokio::test]
    async fn a_body_in_small_frames_is_kept_within_the_bound_or_not_at_all() {
        let frames = (0..MOST).map(|_| data(b"x")).collect();
        let (tee, recorded) = Tee::new(RequestBody::Replayed(Replayed::of(frames)), &ample());
        let (sent, _) = read(tee).await;
        assert_eq!(sent.len(), MOST);
        let recording = recorded.0.borrow();
        let held = recording.size + recording.kept.capacity() * std::mem::size_of::<Kept>();
        assert!(
            recording.capped || held <= 2 * MOST,
            "{} frames kept, holding {held} bytes for a body of {MOST}",
            recording.kept.len()
        );
    }

    /// A body may say it has ended with its last frame, and whatever sends it may stop
    /// there without asking for the end, as the HTTP/2 writer does: it is kept whole all
    /// the same, and can be sent again.
    #[tokio::test]
    async fn a_body_that_says_it_has_ended_is_kept_whole() {
        let bodies = [
            (vec![data(b"ab"), data(b"cd")], (b"abcd".to_vec(), None)),
            (
                vec![data(b"ab"), Frame::trailers(trailers())],
                (b"ab".to_vec(), Some(trailers())),
            ),
        ];
        for (frames, whole) in bodies {
            let (mut tee, recorded) =
                Tee::new(RequestBody::Replayed(Replayed::of(frames)), &ample());
            while !tee.is_end_stream() {
                let _sent = tee.frame().await;
            }
            drop(tee);
            let again = recorded.replay().expect("kept whole");
            assert_eq!(read(again).await, whole);
        }
    }

    /// A try that lets go of a body none of which went — one that could not connect never
    /// reads it — gives it back whole, and it is kept as it goes the second time.
    #[tokio::test]
    async fn a_body_none_of_which_went_is_given_back_whole() {
        let inner = Replayed::of(vec![data(b"ab"), data(b"cd"), Frame::trailers(trailers())]);
        let (tee, recorded) = Tee::new(RequestBody::Replayed(inner), &ample());
        drop(tee);
        assert!(recorded.replay().is_none(), "kept what never went");
        let again = recorded.given_back().expect("given back");
        assert!(recorded.given_back().is_none(), "given back twice");
        assert_eq!(read(again).await, (b"abcd".to_vec(), Some(trailers())));
        let third = recorded.replay().expect("kept the second time");
        assert_eq!(read(third).await, (b"abcd".to_vec(), Some(trailers())));
    }

    /// One some of which went is not: what went cannot be had again from the body.
    #[tokio::test]
    async fn a_body_some_of_which_went_is_not_given_back() {
        let inner = Replayed::of(vec![data(b"ab"), data(b"cd")]);
        let (mut tee, recorded) = Tee::new(RequestBody::Replayed(inner), &ample());
        let _sent = tee.frame().await;
        drop(tee);
        assert!(recorded.given_back().is_none());
        assert!(recorded.replay().is_none());
    }

    #[tokio::test]
    async fn no_body_at_all_is_kept_from_the_start() {
        let (_tee, recorded) = Tee::new(RequestBody::Replayed(Replayed::of(vec![])), &ample());
        let again = recorded.replay().expect("nothing to wait for");
        assert!(again.is_end_stream());
    }

    /// A body a rule's retry already keeps as it goes is kept once: the same recording
    /// serves a stream sent again, and nothing of it is copied, or paid for, a second time.
    #[tokio::test]
    async fn a_body_kept_for_a_retry_is_kept_once() {
        let storage = Storage::with_provision(1 << 20, 0);
        let frames = (0..1024)
            .map(|_| Frame::data(Bytes::from_static(b"x")))
            .collect();
        let (tee, _for_the_retry) = Tee::new(RequestBody::Replayed(Replayed::of(frames)), &storage);
        let (mut body, again) = kept(RequestBody::Recorded(Box::new(tee)), false, &storage);
        while let Some(frame) = body.frame().await {
            frame.unwrap();
        }
        assert_eq!(
            storage.used(),
            1024,
            "a run of 1,024 bytes kept more than once"
        );
        assert!(again.and_then(|kept| kept.replay()).is_some());
    }

    /// A body nothing keeps yet is kept as it goes from here; one with nothing in it is
    /// not kept at all, its head being all there is to send again.
    #[tokio::test]
    async fn a_body_nothing_keeps_is_kept_from_here() {
        let storage = Storage::with_provision(1 << 20, 0);
        let frames = vec![Frame::data(Bytes::from_static(b"hi"))];
        let (mut body, again) = kept(RequestBody::Replayed(Replayed::of(frames)), false, &storage);
        assert!(matches!(body, RequestBody::Recorded(_)));
        while let Some(frame) = body.frame().await {
            frame.unwrap();
        }
        assert!(again.and_then(|kept| kept.replay()).is_some());
        let (_body, again) = kept(RequestBody::None, true, &storage);
        assert!(again.is_none());
    }

    /// What is sent again of a body: all of it, from what was kept, once it went whole; the
    /// body itself where none of it went, whether a stream took it or none did; nothing
    /// where only part of it went.
    #[tokio::test]
    async fn a_body_is_sent_again_whole_or_not_at_all() {
        let storage = Storage::with_provision(1 << 20, 0);
        let two = || {
            RequestBody::Replayed(Replayed::of(vec![
                Frame::data(Bytes::from_static(b"a")),
                Frame::data(Bytes::from_static(b"b")),
            ]))
        };
        async fn all_of(body: Option<RequestBody>) -> Vec<u8> {
            body.unwrap().collect().await.unwrap().to_bytes().to_vec()
        }

        let (body, again) = kept(two(), false, &storage);
        let recorded = again.unwrap();
        assert_eq!(all_of(whole_again(&recorded, Some(body))).await, b"ab");

        let (body, again) = kept(two(), false, &storage);
        let recorded = again.unwrap();
        drop(body);
        assert_eq!(all_of(whole_again(&recorded, None)).await, b"ab");

        let (body, again) = kept(two(), false, &storage);
        let recorded = again.unwrap();
        let _went = body.collect().await.unwrap();
        assert_eq!(all_of(whole_again(&recorded, None)).await, b"ab");

        let (mut body, again) = kept(two(), false, &storage);
        let recorded = again.unwrap();
        let _one = body.frame().await.unwrap().unwrap();
        drop(body);
        assert!(whole_again(&recorded, None).is_none());
    }
}
