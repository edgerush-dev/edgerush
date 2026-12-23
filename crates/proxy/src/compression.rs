//! An answer's body compressed on its way to the client
//! ([03 §5](../../../docs/03-data-plane.md)): what `edgerush_filters::compression` decided,
//! done.
//!
//! The body streams. What the backend has sent is compressed as it comes and goes out in
//! pieces as large as there is reason to wait for: a full buffer, or whatever there is once
//! the backend has nothing more ready, flushed so that the client can read all that has
//! come. So a large body goes in large pieces, and nothing the client could have waits here
//! on a backend that pauses; there is no timer, and nothing to set. Its trailers follow it.
//! One the backend cuts short is cut short: the end that would make it look whole is never
//! written.
//!
//! A compressor's memory is a fixed amount, charged to the worker's storage before it is
//! made, and given back as its body ends ([`Storage::reserve_compressor`]). Compressing is
//! work done on the worker's own thread, so no more than [`TURN`] of a body is compressed
//! before the rest of the worker has its turn.

use crate::storage::{Charge, Exhausted, Storage};
use crate::unread::{Failure, HeldBack};
use bytes::{Buf, Bytes};
use edgerush_filters::compression::Coding;
use flate2::{Compress, FlushCompress, Status};
use http::HeaderMap;
use http_body::{Body, Frame, SizeHint};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use zstd_safe::zstd_sys::ZSTD_EndDirective;
use zstd_safe::{CCtx, CParameter, InBuffer, OutBuffer};

/// The most of a body taken in before other work on the worker has its turn: 0.1 to 0.3 ms of
/// compressing in gzip. zstd takes it in at no cost, and compresses a [`ZSTD_BLOCK`] at once.
const TURN: usize = 16 * 1024;

/// The most a compressor hands on at once.
const PIECE: usize = 16 * 1024;

/// gzip's level (docs 03 §5): level 6 saves a tenth more, for half as much time again.
const GZIP_LEVEL: u32 = 4;

/// gzip's window, 32 KiB, as a power of two: the most the format has.
const GZIP_WINDOW: u8 = 15;

/// What a gzip compressor allocates, rounded up: 371 KiB, measured, whatever its level.
const GZIP_STATE: usize = 384 * 1024;

/// zstd's level (docs 03 §5): level 3 saves a few hundredths more, for a third as much time
/// again and up to three times it, and some three quarters more memory.
const ZSTD_LEVEL: i32 = 1;

/// zstd's window, 128 KiB, as a power of two: as far back as an answer's client must keep
/// what it has read. The most any may be is 8 MiB (RFC 9659).
const ZSTD_WINDOW: u32 = 17;

/// The most zstd gathers before it compresses it, all at once: under 0.2 ms. As much as it
/// would by default, 128 KiB, would hold the worker for up to 0.6 ms, and take 550 KiB more
/// memory, to save at most a fiftieth.
const ZSTD_BLOCK: u32 = 32 * 1024;

/// What a zstd compressor allocates, rounded up: 401 KiB, measured.
const ZSTD_STATE: usize = 416 * 1024;

/// What a compressor in `coding` is charged: its own state, the piece it is filling, and the
/// one it handed on last, which whoever writes it holds until there is room for it.
const fn charged(coding: Coding) -> usize {
    match coding {
        Coding::Gzip => GZIP_STATE + 2 * PIECE,
        Coding::Zstd => ZSTD_STATE + 2 * PIECE,
    }
}

/// A compressor refused to go on: its own state broken, not known to happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the answer's compressor failed")]
pub(crate) struct Broken;

/// How far a compressor is to bring what it has been given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bring {
    /// Wherever it is best for the size of what comes out.
    Along,
    /// Out, all of it, so that it can be read as it stands.
    Out,
    /// To the end: nothing follows it.
    ToEnd,
}

/// A coding's own compressor.
enum Stream {
    Gzip(Compress),
    Zstd(CCtx<'static>),
}

/// What a [`Stream`] did when asked.
struct Did {
    /// How much it took of what it was given.
    read: usize,
    /// How much it wrote of what it was given to write to.
    written: usize,
    /// Whether it has brought it as far as it was to.
    there: bool,
}

impl Stream {
    /// None where there is no memory to be had for it.
    fn new(coding: Coding) -> Option<Self> {
        Some(match coding {
            Coding::Gzip => {
                let level = flate2::Compression::new(GZIP_LEVEL);
                Self::Gzip(Compress::new_gzip(level, GZIP_WINDOW))
            }
            Coding::Zstd => {
                let mut stream = CCtx::try_create()?;
                for says in [
                    CParameter::CompressionLevel(ZSTD_LEVEL),
                    CParameter::WindowLog(ZSTD_WINDOW),
                    CParameter::MaxBlockSize(ZSTD_BLOCK),
                ] {
                    stream.set_parameter(says).ok()?;
                }
                Self::Zstd(stream)
            }
        })
    }

    /// Compresses what it can of `input` into `room`, and brings it as far as `bring` says.
    fn compress(&mut self, input: &[u8], room: &mut [u8], bring: Bring) -> Result<Did, Broken> {
        match self {
            Self::Gzip(stream) => {
                let flush = match bring {
                    Bring::Along => FlushCompress::None,
                    Bring::Out => FlushCompress::Sync,
                    Bring::ToEnd => FlushCompress::Finish,
                };
                let (read, written) = (stream.total_in(), stream.total_out());
                let status = stream.compress(input, room, flush).map_err(|_| Broken)?;
                let moved = |now: u64, was: u64| usize::try_from(now - was).map_err(|_| Broken);
                let read = moved(stream.total_in(), read)?;
                let written = moved(stream.total_out(), written)?;
                let there = match bring {
                    Bring::Along => read == input.len(),
                    // zlib's own rule: a flush that left room has no more to say.
                    Bring::Out => written < room.len(),
                    Bring::ToEnd => status == Status::StreamEnd,
                };
                Ok(Did {
                    read,
                    written,
                    there,
                })
            }
            Self::Zstd(stream) => {
                let directive = match bring {
                    Bring::Along => ZSTD_EndDirective::ZSTD_e_continue,
                    Bring::Out => ZSTD_EndDirective::ZSTD_e_flush,
                    Bring::ToEnd => ZSTD_EndDirective::ZSTD_e_end,
                };
                let mut from = InBuffer::around(input);
                let mut to = OutBuffer::around(room);
                let left = stream
                    .compress_stream2(&mut to, &mut from, directive)
                    .map_err(|_| Broken)?;
                let read = from.pos();
                let there = match bring {
                    Bring::Along => read == input.len(),
                    // It says how much it has still to write.
                    Bring::Out | Bring::ToEnd => left == 0,
                };
                Ok(Did {
                    read,
                    written: to.pos(),
                    there,
                })
            }
        }
    }
}

/// One answer's compressor, and what pays for it.
pub(crate) struct Compressor {
    stream: Stream,
    /// What has come out and not gone on: [`PIECE`] long, `filled` of it.
    piece: Box<[u8]>,
    filled: usize,
    _charge: Charge,
}

impl Compressor {
    /// A compressor in `coding`, charged to `storage`; none where compressors have no room
    /// for another, or the machine no memory.
    pub(crate) fn new(coding: Coding, storage: &Rc<Storage>) -> Option<Self> {
        let charge = storage.reserve_compressor(charged(coding)).ok()?;
        let stream = Stream::new(coding)?;
        Some(Self {
            stream,
            piece: vec![0; PIECE].into_boxed_slice(),
            filled: 0,
            _charge: charge,
        })
    }

    /// Compresses what it can of `input` into what is left of its piece, and says how much of
    /// it that was, and whether it has brought it as far as it was to: until it has, with its
    /// piece full, it is to be asked the same again once the piece has gone.
    fn compress(&mut self, input: &[u8], bring: Bring) -> Result<(usize, bool), Broken> {
        let room = self.piece.get_mut(self.filled..).ok_or(Broken)?;
        let Did {
            read,
            written,
            there,
        } = self.stream.compress(input, room, bring)?;
        self.filled += written;
        // With room left it either took something, or came to where it was to.
        if !there && read == 0 && !self.is_full() {
            return Err(Broken);
        }
        Ok((read, there))
    }

    fn is_full(&self) -> bool {
        self.filled == self.piece.len()
    }

    /// What has come out, if anything has: a copy of its own size, so that what waits to be
    /// written is what is charged for it, and the piece is free to be filled again.
    fn take(&mut self) -> Option<Bytes> {
        let filled = std::mem::take(&mut self.filled);
        self.piece
            .get(..filled)
            .filter(|out| !out.is_empty())
            .map(Bytes::copy_from_slice)
    }
}

/// Where what an answer's compressor reads and writes is counted.
pub(crate) trait Tally {
    /// `bytes` more of the body its backend sent.
    fn read(&self, bytes: usize);

    /// `bytes` more of what its client is sent for it.
    fn written(&self, bytes: usize);
}

/// Counted nowhere.
#[cfg(any(test, feature = "fuzzing"))]
impl Tally for () {
    fn read(&self, _bytes: usize) {}
    fn written(&self, _bytes: usize) {}
}

/// A body, compressed as it goes.
pub(crate) struct Compressed<B, T> {
    inner: B,
    tally: T,
    /// None once the body has ended, and its memory with it.
    compressor: Option<Compressor>,
    /// What came last and is not all compressed.
    waiting: Bytes,
    /// How much has been compressed since other work last had its turn.
    taken: usize,
    /// Whether anything the client has not been given the means to read is held: it is
    /// flushed once the backend has nothing more ready.
    held: bool,
    /// The backend has sent all there is.
    ended: bool,
    /// What follows the body, once it has been read.
    trailers: Option<HeaderMap>,
}

impl<B, T> Compressed<B, T> {
    /// `inner`, by way of `compressor`, counted in `tally`.
    pub(crate) fn new(inner: B, compressor: Compressor, tally: T) -> Self {
        Self {
            inner,
            tally,
            compressor: Some(compressor),
            waiting: Bytes::new(),
            taken: 0,
            held: false,
            ended: false,
            trailers: None,
        }
    }
}

impl<B: std::fmt::Debug, T> std::fmt::Debug for Compressed<B, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Compressed")
            .field("inner", &self.inner)
            .field("waiting", &self.waiting.len())
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}

impl<B, T> Compressed<B, T>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: From<Broken>,
    T: Tally,
{
    /// The next piece of the body as its client gets it; none once it has all gone.
    fn poll_piece(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, B::Error>>> {
        loop {
            let Some(compressor) = &mut self.compressor else {
                return Poll::Ready(None);
            };
            if compressor.is_full()
                && let Some(piece) = compressor.take()
            {
                return Poll::Ready(Some(Ok(piece)));
            }
            if !self.waiting.is_empty() {
                if self.taken >= TURN {
                    self.taken = 0;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let most = self.waiting.len().min(TURN - self.taken);
                let input = self.waiting.get(..most).unwrap_or_default();
                let (read, _) = compressor.compress(input, Bring::Along)?;
                self.waiting.advance(read);
                self.taken += read;
                self.held = true;
                continue;
            }
            if self.ended {
                let (_, there) = compressor.compress(&[], Bring::ToEnd)?;
                let piece = compressor.take();
                if there {
                    self.compressor = None;
                }
                return Poll::Ready(piece.map(Ok));
            }
            match Pin::new(&mut self.inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) => {
                        self.tally.read(data.len());
                        self.waiting = data;
                    }
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            self.trailers = Some(trailers);
                            self.ended = true;
                        }
                    }
                },
                Poll::Ready(None) => self.ended = true,
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Some(Err(error))),
                Poll::Pending => {
                    self.taken = 0;
                    if self.held {
                        let (_, there) = compressor.compress(&[], Bring::Out)?;
                        self.held = !there;
                    }
                    return match compressor.take() {
                        Some(piece) => Poll::Ready(Some(Ok(piece))),
                        None => Poll::Pending,
                    };
                }
            }
        }
    }
}

impl<B, T> Body for Compressed<B, T>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: From<Broken>,
    T: Tally + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let this = self.get_mut();
        match this.poll_piece(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(piece))) => {
                this.tally.written(piece.len());
                Poll::Ready(Some(Ok(Frame::data(piece))))
            }
            Poll::Ready(Some(Err(error))) => {
                // Cut where it stands: neither what is held nor an end goes after it.
                this.compressor = None;
                this.waiting = Bytes::new();
                this.trailers = None;
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(None) => Poll::Ready(
                this.trailers
                    .take()
                    .map(|trailers| Ok(Frame::trailers(trailers))),
            ),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.compressor.is_none() && self.trailers.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        if self.is_end_stream() {
            SizeHint::with_exact(0)
        } else {
            // How far it compresses is known only at its end.
            SizeHint::default()
        }
    }
}

/// Held back as the body within it is, whose failure is then the next thing it says: what
/// came before that and is not compressed yet goes nowhere.
impl<B, T> HeldBack for Compressed<B, T>
where
    B: Body<Data = Bytes> + Unpin + HeldBack,
    B::Error: From<Broken>,
    T: Tally + Unpin,
{
    fn held_back(self: Pin<&mut Self>) -> Result<(), Exhausted> {
        let this = self.get_mut();
        let held = Pin::new(&mut this.inner).held_back();
        if held.is_err()
            && !this.ended
            && let Some(compressor) = &mut this.compressor
        {
            this.waiting = Bytes::new();
            compressor.filled = 0;
        }
        held
    }

    fn failure(error: &B::Error) -> Failure {
        B::failure(error)
    }
}

#[cfg(feature = "fuzzing")]
pub mod driven;
#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;
