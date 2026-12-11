//! The service's answer read the slow, obvious way, field by field, as the crate's doc says:
//! what [`read`](crate::read) is held to by the property tests and the `ext_authz_answer`
//! fuzz target. Built only for tests and behind the `reference` feature.

use crate::wire::{CheckResponse, DeniedHttpResponse, HttpResponse};
use crate::{Allow, Denial, Unreadable, Verdict};
use http::{HeaderName, HeaderValue, StatusCode};

/// `response` read plainly: no status at all cannot be read; OK allows with what its
/// `ok_response` says; otherwise an `error_response` is the service failing, and anything else denies,
/// with the `denied_response`'s status, 403 for none, a 5xx the service failing and any
/// other but a 3xx or 4xx unreadable. `kept` says which names the gateway keeps.
///
/// # Errors
///
/// As [`read`](crate::read), but for [`Unreadable::Message`]: `response` is decoded already.
pub fn read(
    response: &CheckResponse,
    kept: impl Fn(&HeaderName) -> bool,
) -> Result<Verdict, Unreadable> {
    let Some(status) = &response.status else {
        return Err(Unreadable::NoStatus);
    };
    if status.code == 0 {
        let mut allow = Allow::default();
        if let Some(HttpResponse::OkResponse(ok)) = &response.http_response {
            for option in &ok.headers {
                let header = option.header.clone().unwrap_or_default();
                let name = match named(&header.key)? {
                    Some(name) if !kept(&name) => name,
                    _ => {
                        allow.skipped += 1;
                        continue;
                    }
                };
                let value = HeaderValue::from_str(&header.value).map_err(|_| Unreadable::Header)?;
                if option.append.as_ref().is_some_and(|append| append.value) {
                    allow.appended.push((name, value));
                } else {
                    allow.set.push((name, value));
                }
            }
            for key in &ok.headers_to_remove {
                match named(key)? {
                    Some(name) if !kept(&name) => allow.removed.push(name),
                    _ => allow.skipped += 1,
                }
            }
        }
        return Ok(Verdict::Allowed(allow));
    }
    let denied = match &response.http_response {
        Some(HttpResponse::ErrorResponse(_)) => return Ok(Verdict::Failing),
        Some(HttpResponse::DeniedResponse(denied)) => denied.clone(),
        _ => DeniedHttpResponse::default(),
    };
    let status = match denied.status.as_ref().map_or(0, |status| status.code) {
        0 => StatusCode::FORBIDDEN,
        500..=599 => return Ok(Verdict::Failing),
        code @ 300..=499 => u16::try_from(code)
            .ok()
            .and_then(|code| StatusCode::from_u16(code).ok())
            .ok_or(Unreadable::Status)?,
        _ => return Err(Unreadable::Status),
    };
    let mut headers = Vec::new();
    let mut skipped = 0;
    for option in &denied.headers {
        let header = option.header.clone().unwrap_or_default();
        let Some(name) = named(&header.key)? else {
            skipped += 1;
            continue;
        };
        let value = HeaderValue::from_str(&header.value).map_err(|_| Unreadable::Header)?;
        headers.push((name, value));
    }
    Ok(Verdict::Denied(Denial {
        status,
        headers,
        body: denied.body,
        skipped,
    }))
}

/// The name `key` gives, none for a pseudo-header's.
fn named(key: &str) -> Result<Option<HeaderName>, Unreadable> {
    if key.starts_with(':') {
        return Ok(None);
    }
    HeaderName::from_bytes(key.as_bytes())
        .map(Some)
        .map_err(|_| Unreadable::Header)
}
