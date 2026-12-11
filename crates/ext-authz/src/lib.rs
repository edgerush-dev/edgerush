//! Envoy's external authorization protocol over gRPC (`envoy.service.auth.v3`), as a data
//! plane asks a service whether a request may go on
//! ([03 §5](../../../docs/03-data-plane.md)): the check written as one gRPC message, and the
//! service's answer read into what the data plane does with it.
//!
//! A pure crate: no I/O. The call itself, over the data plane's own HTTP/2 upstream, is the
//! proxy's, which never names protobuf: what is written and read goes through here.
//!
//! The answer is read as Envoy reads it (`ext_authz_grpc_impl.cc`), but for one thing. An
//! OK status allows; an answer that gives no status at all cannot be read, where Envoy
//! takes protobuf's default, OK, for it: a service that says nothing has not allowed, and
//! fails closed. Otherwise an `error_response` is the service failing, and anything else denies, with the
//! `denied_response`'s status, 403 where it gives none. A denial's status is read as an
//! HTTP check's answer is: a 3xx or 4xx passed on, a 5xx the service failing, any other
//! unreadable. An allow's header changes are each set, in place of the request's of its
//! name, or, with `append`, added to a header of its name the request has and nothing
//! where it has none; then the names it lists are removed. A change naming a header the
//! gateway keeps for itself, or a pseudo-header, is skipped and counted, never made; one
//! naming no header at all, or with a value no header can have, makes the answer
//! unreadable. A denial's headers are its own, in order, pseudo-headers skipped.

use http::{HeaderName, HeaderValue, StatusCode};
use prost::Message;
use wire::{CheckResponse, DeniedHttpResponse, HeaderValueOption, HttpResponse, OkHttpResponse};

#[cfg(any(test, feature = "reference"))]
pub mod reference;
pub mod wire;

#[cfg(test)]
mod tests;

/// The method a check calls, as its HTTP/2 `:path`.
pub const PATH: &str = "/envoy.service.auth.v3.Authorization/Check";

/// What a service's answer says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The request may go on, changed so.
    Allowed(Allow),
    /// The request is answered this way instead.
    Denied(Denial),
    /// The service could not decide: its own failure, said as such or as a denial's 5xx.
    Failing,
}

/// An allow's changes to the request's headers, each kind in the order the service gave
/// them, made in this order: each set, then each appended, then each removed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Allow {
    /// Each set in place of the request's values of its name; a later one of a name
    /// replaces an earlier.
    pub set: Vec<(HeaderName, HeaderValue)>,
    /// Each added to the request's values of its name, where it has one, and nothing where
    /// it has none.
    pub appended: Vec<(HeaderName, HeaderValue)>,
    /// Each taken off the request, every value of it.
    pub removed: Vec<HeaderName>,
    /// How many changes named a header the gateway keeps for itself, or a pseudo-header,
    /// and were skipped.
    pub skipped: usize,
}

/// A denial: what its request's client is answered with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    /// Its status: a 3xx or a 4xx.
    pub status: StatusCode,
    /// Its headers, in order, a name given more than once given each time.
    pub headers: Vec<(HeaderName, HeaderValue)>,
    /// Its body.
    pub body: String,
    /// How many of its headers were pseudo-headers, and skipped.
    pub skipped: usize,
}

/// Why an answer could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// Its body was not one whole gRPC message, uncompressed.
    #[error("the answer was not one whole, uncompressed gRPC message")]
    Framing,
    /// Its message was not a `CheckResponse`.
    #[error("the answer's message was not a CheckResponse")]
    Message,
    /// Its message gave no status, which would read as OK: no verdict at all.
    #[error("the answer gave no status")]
    NoStatus,
    /// A header it named was no header's name, or its value no header's value.
    #[error("the answer named a header that cannot be one")]
    Header,
    /// A denial's status was neither a 3xx, a 4xx nor a 5xx.
    #[error("the answer's denial had a status no denial has")]
    Status,
}

/// `message` written as one gRPC message: a byte saying it is not compressed, its length in
/// four, then the message. None for one too long for gRPC's framing to say, over 4 GiB.
pub fn framed<M: Message>(message: &M) -> Option<Vec<u8>> {
    let length = message.encoded_len();
    let said = u32::try_from(length).ok()?;
    let mut framed = Vec::with_capacity(5 + length);
    framed.push(0);
    framed.extend_from_slice(&said.to_be_bytes());
    message.encode(&mut framed).ok()?;
    Some(framed)
}

/// The one gRPC message `body` holds: uncompressed, and the whole of it, its length what
/// its framing says.
///
/// # Errors
///
/// [`Unreadable::Framing`] for a body that holds anything else: nothing, part of a message,
/// a compressed one, or more than one.
pub fn unframed(body: &[u8]) -> Result<&[u8], Unreadable> {
    let Some((&[compressed, a, b, c, d], message)) = body.split_first_chunk::<5>() else {
        return Err(Unreadable::Framing);
    };
    let said = u32::from_be_bytes([a, b, c, d]);
    if compressed != 0 || usize::try_from(said).ok() != Some(message.len()) {
        return Err(Unreadable::Framing);
    }
    Ok(message)
}

/// `message` decoded as a `M`.
///
/// # Errors
///
/// [`Unreadable::Message`] for bytes that are not one.
pub fn decoded<M: Message + Default>(message: &[u8]) -> Result<M, Unreadable> {
    M::decode(message).map_err(|_| Unreadable::Message)
}

/// `bytes` as protobuf's text, which must be UTF-8: `!` in place of each byte that is not
/// part of a character, as Envoy's protos say a header's value is sent.
#[must_use]
pub fn text(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        text.push_str(chunk.valid());
        text.extend(chunk.invalid().iter().map(|_| '!'));
    }
    text
}

/// The service's answer, `message`, read: what it says of the request. `kept` says which
/// names the gateway keeps for itself, which no allow may change.
///
/// # Errors
///
/// Why the answer cannot be read ([`Unreadable`]): the service failing to say anything a
/// request may go on by.
pub fn read(message: &[u8], kept: impl Fn(&HeaderName) -> bool) -> Result<Verdict, Unreadable> {
    let response: CheckResponse = decoded(message)?;
    // A verdict must be said: protobuf would read one left out as OK.
    let ok = response.status.as_ref().ok_or(Unreadable::NoStatus)?.code == 0;
    match (ok, response.http_response) {
        (true, Some(HttpResponse::OkResponse(changes))) => allow(&changes, &kept),
        (true, _) => Ok(Verdict::Allowed(Allow::default())),
        (false, Some(HttpResponse::ErrorResponse(_))) => Ok(Verdict::Failing),
        (false, Some(HttpResponse::DeniedResponse(denied))) => denial(denied),
        (false, _) => Ok(Verdict::Denied(Denial {
            status: StatusCode::FORBIDDEN,
            headers: Vec::new(),
            body: String::new(),
            skipped: 0,
        })),
    }
}

/// An allow's changes, read.
fn allow(
    changes: &OkHttpResponse,
    kept: &impl Fn(&HeaderName) -> bool,
) -> Result<Verdict, Unreadable> {
    let mut allow = Allow::default();
    for option in &changes.headers {
        let Some(header) = header(option, kept)? else {
            allow.skipped += 1;
            continue;
        };
        if option.append.as_ref().is_some_and(|append| append.value) {
            allow.appended.push(header);
        } else {
            allow.set.push(header);
        }
    }
    for name in &changes.headers_to_remove {
        match name_of(name, kept)? {
            Some(name) => allow.removed.push(name),
            None => allow.skipped += 1,
        }
    }
    Ok(Verdict::Allowed(allow))
}

/// A denial's answer, read: its status 403 where it gives none, the service failing where
/// it gives a 5xx.
fn denial(denied: DeniedHttpResponse) -> Result<Verdict, Unreadable> {
    let status = match denied.status.map_or(0, |status| status.code) {
        0 => StatusCode::FORBIDDEN,
        500..=599 => return Ok(Verdict::Failing),
        code @ 300..=499 => u16::try_from(code)
            .ok()
            .and_then(|code| StatusCode::from_u16(code).ok())
            .ok_or(Unreadable::Status)?,
        _ => return Err(Unreadable::Status),
    };
    let mut headers = Vec::with_capacity(denied.headers.len());
    let mut skipped = 0;
    for option in &denied.headers {
        match header(option, &|_: &HeaderName| false)? {
            Some(header) => headers.push(header),
            None => skipped += 1,
        }
    }
    Ok(Verdict::Denied(Denial {
        status,
        headers,
        body: denied.body,
        skipped,
    }))
}

/// The header `option` names, or none where it is one to skip.
fn header(
    option: &HeaderValueOption,
    kept: &impl Fn(&HeaderName) -> bool,
) -> Result<Option<(HeaderName, HeaderValue)>, Unreadable> {
    let (key, value) = option.header.as_ref().map_or(("", ""), |header| {
        (header.key.as_str(), header.value.as_str())
    });
    let Some(name) = name_of(key, kept)? else {
        return Ok(None);
    };
    let value = HeaderValue::from_str(value).map_err(|_| Unreadable::Header)?;
    Ok(Some((name, value)))
}

/// The header `name` names, or none for a pseudo-header or one the gateway keeps.
fn name_of(
    name: &str,
    kept: &impl Fn(&HeaderName) -> bool,
) -> Result<Option<HeaderName>, Unreadable> {
    if name.starts_with(':') {
        return Ok(None);
    }
    let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| Unreadable::Header)?;
    Ok((!kept(&name)).then_some(name))
}
