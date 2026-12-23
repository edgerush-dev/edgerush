//! An answer compressed from frames given, for the benchmarks.

use super::{Broken, Compressed, Compressor};
use crate::storage::Storage;
use bytes::Bytes;
use edgerush_filters::compression::Coding;
use http_body::{Body, Frame};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

/// Room for any compressor.
const LIMIT: usize = 16 << 20;

/// An answer's body as its backend sends it, and the worker's account its compressor is
/// charged to.
#[derive(Debug)]
pub struct Answer {
    coding: Coding,
    frames: Vec<Bytes>,
    slow: bool,
    storage: Rc<Storage>,
}

impl Answer {
    /// A body of `frames` to go in `coding`, all ready at once, or where it is `slow` with a
    /// pause after each.
    #[must_use]
    pub fn new(coding: Coding, frames: Vec<Bytes>, slow: bool) -> Self {
        Self {
            coding,
            frames,
            slow,
            storage: Storage::new(LIMIT),
        }
    }
}

struct Sent {
    frames: std::vec::IntoIter<Bytes>,
    slow: bool,
    paused: bool,
}

impl Body for Sent {
    type Data = Bytes;
    type Error = Broken;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Broken>>> {
        let this = self.get_mut();
        if std::mem::take(&mut this.paused) {
            return Poll::Pending;
        }
        this.paused = this.slow;
        Poll::Ready(this.frames.next().map(|data| Ok(Frame::data(data))))
    }

    fn is_end_stream(&self) -> bool {
        self.frames.as_slice().is_empty()
    }
}

/// Compresses `answer` to its end; the bytes that came out.
#[must_use]
pub fn compressed(answer: Answer) -> usize {
    let Some(compressor) = Compressor::new(answer.coding, &answer.storage) else {
        return 0;
    };
    let sent = Sent {
        frames: answer.frames.into_iter(),
        slow: answer.slow,
        paused: false,
    };
    let mut body = Compressed::new(sent, compressor, ());
    let mut cx = Context::from_waker(Waker::noop());
    let mut out = 0;
    // One that waits has more at once: it paused, or had its turn.
    while !body.is_end_stream() {
        match Pin::new(&mut body).poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => out += frame.data_ref().map_or(0, Bytes::len),
            Poll::Ready(_) => break,
            Poll::Pending => {}
        }
    }
    out
}
