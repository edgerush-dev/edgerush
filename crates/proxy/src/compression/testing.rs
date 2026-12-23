//! What a client of the tests makes of a compressed answer.

use super::{GZIP_WINDOW, ZSTD_WINDOW};
use edgerush_filters::compression::Coding;
use flate2::{Decompress, FlushDecompress, Status};
use zstd_safe::{DCtx, DParameter, InBuffer, OutBuffer};

enum Stream {
    Gzip(Decompress),
    Zstd(DCtx<'static>),
}

/// A client reading a coding as it comes.
pub(crate) struct Reader {
    stream: Stream,
    /// What it has read.
    pub(crate) body: Vec<u8>,
    /// Whether it has read the body's end, its checksum right where the coding has one.
    pub(crate) ended: bool,
}

impl Reader {
    /// A client that has read nothing yet, and keeps no more of what it reads than the
    /// gateway's window in `coding` has it keep.
    pub(crate) fn new(coding: Coding) -> Self {
        let stream = match coding {
            Coding::Gzip => Stream::Gzip(Decompress::new_gzip(GZIP_WINDOW)),
            Coding::Zstd => {
                let mut stream = DCtx::create();
                stream
                    .set_parameter(DParameter::WindowLogMax(ZSTD_WINDOW))
                    .unwrap();
                Stream::Zstd(stream)
            }
        };
        Self {
            stream,
            body: Vec::new(),
            ended: false,
        }
    }

    /// Reads all that `piece` lets it.
    pub(crate) fn read(&mut self, piece: &[u8]) {
        let mut at = 0;
        let mut out = vec![0; 64 * 1024];
        loop {
            let (read, written, ended) = match &mut self.stream {
                Stream::Gzip(stream) => {
                    let (read, written) = (stream.total_in(), stream.total_out());
                    let status = stream
                        .decompress(&piece[at..], &mut out, FlushDecompress::None)
                        .unwrap();
                    (
                        usize::try_from(stream.total_in() - read).unwrap(),
                        usize::try_from(stream.total_out() - written).unwrap(),
                        status == Status::StreamEnd,
                    )
                }
                Stream::Zstd(stream) => {
                    let mut from = InBuffer::around(&piece[at..]);
                    let mut to = OutBuffer::around(&mut out[..]);
                    let left = stream.decompress_stream(&mut to, &mut from).unwrap();
                    (from.pos(), to.pos(), left == 0)
                }
            };
            at += read;
            self.body.extend_from_slice(&out[..written]);
            if ended {
                assert_eq!(at, piece.len(), "more after the end");
                self.ended = true;
                return;
            }
            if at == piece.len() && written == 0 {
                return;
            }
        }
    }
}
