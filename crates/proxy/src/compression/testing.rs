//! What a client of the tests makes of a compressed answer.

use super::GZIP_WINDOW;
use flate2::{Decompress, FlushDecompress, Status};

/// A client reading gzip as it comes.
pub(crate) struct Gunzip {
    stream: Decompress,
    /// What it has read.
    pub(crate) body: Vec<u8>,
    /// Whether it has read the body's end, its checksum right.
    pub(crate) ended: bool,
}

impl Gunzip {
    /// A client that has read nothing yet.
    pub(crate) fn new() -> Self {
        Self {
            stream: Decompress::new_gzip(GZIP_WINDOW),
            body: Vec::new(),
            ended: false,
        }
    }

    /// Reads all that `piece` lets it.
    pub(crate) fn read(&mut self, piece: &[u8]) {
        let mut at = 0;
        loop {
            self.body.reserve(64 * 1024);
            let (read, had) = (self.stream.total_in(), self.body.len());
            let status = self
                .stream
                .decompress_vec(&piece[at..], &mut self.body, FlushDecompress::None)
                .unwrap();
            at += usize::try_from(self.stream.total_in() - read).unwrap();
            if status == Status::StreamEnd {
                assert_eq!(at, piece.len(), "more after the end");
                self.ended = true;
                return;
            }
            if at == piece.len() && self.body.len() == had {
                return;
            }
        }
    }
}
