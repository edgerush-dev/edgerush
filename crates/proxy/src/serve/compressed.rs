//! An upstream's answer compressed for its client, under a rule that asks for it
//! ([03 §5](../../../docs/03-data-plane.md)): judged by its head as it is to go, and its
//! body then put behind a compressor, if the worker has room for one.

use super::logged::Logging;
use super::{Body, Directed, Proxy, Worker};
use crate::compression::{Compressed, Compressor, Tally};
use crate::downstream::h1::connection::Answered;
use crate::metrics::{Answer, Coded};
use crate::way_back::{self, AnswerHead};
use edgerush_filters::compression::Compression;
use http::Method;
use http_body::Body as _;
use std::rc::Rc;
use std::sync::Arc;

/// Where what is read and written of a compressed answer is counted: its listener's, and
/// what is read in its request's record, if its listener logs.
pub(super) struct Counted {
    proxy: Arc<Proxy>,
    listener: usize,
    logging: Option<Rc<Logging>>,
}

impl Tally for Counted {
    fn read(&self, bytes: usize) {
        if let Some(counters) = self.proxy.metrics.listener(self.listener) {
            counters.compression_read.add(as_count(bytes));
        }
        if let Some(logging) = &self.logging {
            logging.uncompressed(bytes);
        }
    }

    fn written(&self, bytes: usize) {
        if let Some(counters) = self.proxy.metrics.listener(self.listener) {
            counters.compression_written.add(as_count(bytes));
        }
    }
}

fn as_count(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

impl Worker {
    /// `answered`, an upstream's answer to `directed`'s request of `method`, edited and as it
    /// is to go to its client, compressed if its rule's `compression` has it so and its
    /// client accepts it. Not for a gRPC call's, nor for a WebSocket handshake's.
    ///
    /// Where the worker has no room for another compressor it goes as it came, and is
    /// counted (03 §5).
    ///
    /// # Errors
    ///
    /// [`Answer::Edits`], if its head cannot take the changes.
    pub(super) fn compressed(
        &self,
        listener: usize,
        compression: &Compression,
        directed: &Directed,
        method: &Method,
        answered: Answered<Body>,
    ) -> Result<Answered<Body>, Answer> {
        let wrap = |body: Body, compressor: Option<Compressor>| match compressor {
            Some(compressor) => {
                let counted = Counted {
                    proxy: Arc::clone(&self.proxy),
                    listener,
                    logging: directed.logging.clone(),
                };
                Body::Compressed(Box::new(Compressed::new(body, compressor, counted)))
            }
            None => body,
        };
        Ok(match answered {
            Answered::Raw(mut answer, body) => {
                let compressor = self.compressor_for(
                    listener,
                    compression,
                    directed,
                    method,
                    &mut answer,
                    body.is_end_stream(),
                )?;
                Answered::Raw(answer, wrap(body, compressor))
            }
            Answered::Map(mut response) => {
                let ended = response.body().is_end_stream();
                let compressor = self.compressor_for(
                    listener,
                    compression,
                    directed,
                    method,
                    &mut response,
                    ended,
                )?;
                Answered::Map(response.map(|body| wrap(body, compressor)))
            }
        })
    }

    /// Has `answer`'s head say what compression has it say, and gives the compressor its body
    /// is to go through, if it is to; `ended` if it has none.
    fn compressor_for<A: AnswerHead + ?Sized>(
        &self,
        listener: usize,
        compression: &Compression,
        directed: &Directed,
        method: &Method,
        answer: &mut A,
        ended: bool,
    ) -> Result<Option<Compressor>, Answer> {
        let went = |coded: Coded| {
            if let Some(counters) = self.proxy.metrics.listener(listener) {
                counters.compression(coded);
            }
            if let Some(logging) = &directed.logging {
                logging.compression(coded);
            }
        };
        way_back::compressed_answer(answer, compression, directed.coding, |coding| {
            // HEAD's answer is GET's head, of a body that never comes (RFC 9110 §9.3.2).
            if *method == Method::HEAD {
                return Some(None);
            }
            if ended {
                return None;
            }
            let storage = Rc::clone(self.blocks.borrow().storage());
            let compressor = Compressor::new(coding, &storage).ok();
            went(
                compressor
                    .as_ref()
                    .map_or(Coded::NoRoom, |_| Coded::In(coding)),
            );
            compressor.map(Some)
        })
        .map(Option::flatten)
        .map_err(|_| Answer::Edits)
    }
}
