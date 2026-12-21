//! The grpc-web bridge's side of a request ([03 §5](../../../docs/03-data-plane.md)): a
//! browser's grpc-web call, routed to a rule that bridges, made a native gRPC call as it is
//! routed, before anything after routing reads it.

use super::status::{Code, message};
use super::timeout;
use crate::head::Head;
use crate::request::Rejection;
use bytes::Bytes;
use edgerush_filters::grpc_web::{TextEncoder, form, native_type, trailers_frame, wants_text};
use edgerush_router::Fields;
use http::HeaderMap;
use http::header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE, TE};
use http::{HeaderName, HeaderValue, Method};
use http_body::{Body, Frame, SizeHint};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

/// What the bridge made of a grpc-web call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Bridged {
    /// Its body is in the text form, decoded on its way.
    pub(crate) text_body: bool,
    /// Its answer is to be in the text form: its `Accept` asks for it.
    pub(crate) text_answer: bool,
    /// What its `grpc-timeout` says, where it says one that can be read, once.
    pub(crate) timeout: Option<Duration>,
}

/// A grpc-web call read, and the changes that make its head a native call's, to be made
/// once nothing else reads the head as it came.
#[derive(Debug)]
pub(crate) struct Reading {
    /// What the bridge makes of it.
    pub(crate) bridged: Bridged,
    native: HeaderValue,
    says_encoding: bool,
}

/// Reads `head`, a request its rule bridges, as a grpc-web call, if it is one: one content
/// type of grpc-web's, and not a CONNECT, as a native call is read.
///
/// # Errors
///
/// [`Rejection::Edits`] where gRPC's content type cannot be made from it: never, as it is
/// made of what a field held.
pub(crate) fn read<H: Head + ?Sized>(head: &H) -> Result<Option<Reading>, Rejection> {
    if *head.method() == Method::CONNECT {
        return Ok(None);
    }
    let fields = head.fields();
    let mut types = fields.values(&CONTENT_TYPE);
    let (Some(content_type), None) = (types.next(), types.next()) else {
        return Ok(None);
    };
    let Some(form) = form(content_type) else {
        return Ok(None);
    };
    let native = HeaderValue::from_bytes(&native_type(form)).map_err(|_| Rejection::Edits)?;
    let name = HeaderName::from_static("grpc-timeout");
    let mut timeouts = fields.values(&name);
    let timeout = match (timeouts.next(), timeouts.next()) {
        (Some(value), None) => timeout::parse(value),
        _ => None,
    };
    Ok(Some(Reading {
        bridged: Bridged {
            text_body: form.text,
            text_answer: wants_text(fields.values(&ACCEPT)),
            timeout,
        },
        native,
        says_encoding: fields.values(&ENCODING).next().is_some(),
    }))
}

/// `grpc-accept-encoding`: the message encodings a call's client can read.
const ENCODING: HeaderName = HeaderName::from_static("grpc-accept-encoding");

impl Reading {
    /// Makes `head` the native call's: its content type gRPC's, the suffix kept; asking
    /// for trailers, as gRPC's own requests do, so that the backend's library knows it may
    /// send them; accepting only messages its client can read, unless it said otherwise;
    /// and a body in the text form, whose length changes as it is decoded, saying none.
    ///
    /// # Errors
    ///
    /// As a change to the head fails: never, for a head of the gateway's own.
    pub(crate) fn apply<H: Head + ?Sized>(self, head: &mut H) -> Result<(), Rejection> {
        head.set_field(CONTENT_TYPE, self.native)?;
        head.set_field(TE, HeaderValue::from_static("trailers"))?;
        if !self.says_encoding {
            head.set_field(ENCODING, HeaderValue::from_static("identity"))?;
        }
        if self.bridged.text_body {
            head.remove_where(|name| {
                name.eq_ignore_ascii_case(CONTENT_LENGTH.as_str().as_bytes())
            })?;
        }
        Ok(())
    }
}

/// A bridged call's answer, made grpc-web's for its client: its messages as they come, in
/// base64 where the client asked for the text form, and its trailers as the body's last
/// frame, which is where a browser can read them. An answer whose head carried its status
/// and ended there is ended the same: nothing is added to it.
pub(crate) struct Answering<B> {
    inner: B,
    /// The text form's encoder, where the client asked for it.
    text: Option<TextEncoder>,
    ended: bool,
}

impl<B> Answering<B> {
    /// `inner`, a native call's answer — ended by exactly one status, as
    /// [`super::answer::Answered`] ends one — for a client reading the text form if `text`.
    pub(crate) fn new(inner: B, text: bool) -> Self {
        Self {
            inner,
            text: text.then(TextEncoder::new),
            ended: false,
        }
    }

    /// The trailers' frame, in the form the client reads; one saying `INTERNAL` in place of
    /// trailers too long for a frame of their own.
    fn trailers(&mut self, trailers: &HeaderMap) -> Bytes {
        let mut out = Vec::new();
        let written = match &mut self.text {
            Some(encoder) => encoder.trailers(trailers, &mut out),
            None => trailers_frame(trailers, &mut out),
        };
        if written.is_err() {
            let mut status = HeaderMap::new();
            status.insert("grpc-status", Code::Internal.value());
            status.insert(
                "grpc-message",
                message("the call's trailers are too long for grpc-web"),
            );
            // Two short fields: nothing here is too long.
            let _written = match &mut self.text {
                Some(encoder) => encoder.trailers(&status, &mut out),
                None => trailers_frame(&status, &mut out),
            };
        }
        Bytes::from(out)
    }
}

impl<B> Body for Answering<B>
where
    B: Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let this = self.get_mut();
        if this.ended {
            return Poll::Ready(None);
        }
        loop {
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    let frame = match frame.into_data() {
                        Ok(data) => data,
                        Err(frame) => {
                            let Ok(trailers) = frame.into_trailers() else {
                                continue;
                            };
                            this.ended = true;
                            return Poll::Ready(Some(Ok(Frame::data(this.trailers(&trailers)))));
                        }
                    };
                    let Some(encoder) = &mut this.text else {
                        return Poll::Ready(Some(Ok(Frame::data(frame))));
                    };
                    let mut out = Vec::new();
                    encoder.encode(&frame, &mut out);
                    // Fewer than three bytes may write nothing yet.
                    if !out.is_empty() {
                        return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out)))));
                    }
                }
                Poll::Ready(None) => {
                    this.ended = true;
                    let mut out = Vec::new();
                    if let Some(encoder) = &mut this.text {
                        encoder.finish(&mut out);
                    }
                    return Poll::Ready(
                        (!out.is_empty()).then(|| Ok(Frame::data(Bytes::from(out)))),
                    );
                }
                polled => return polled,
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.ended
            || (self.inner.is_end_stream() && !self.text.as_ref().is_some_and(TextEncoder::holds))
    }

    fn size_hint(&self) -> SizeHint {
        if self.is_end_stream() {
            SizeHint::with_exact(0)
        } else {
            // Its trailers are added: no length is promised.
            SizeHint::default()
        }
    }
}
