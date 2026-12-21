//! What the gateway knows of a request that is a gRPC call ([15 §6](../../../docs/15-http2-and-grpc.md)).

use super::status::is_grpc;
use super::timeout;
use super::web::Bridged;
use edgerush_router::Fields;
use http::header::CONTENT_TYPE;
use http::{Method, Version};
use tokio::time::Instant;

/// A gRPC call, and when it must be over by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Call {
    deadline: Option<Instant>,
    /// For a grpc-web call the bridge made native, the form its client reads answers in.
    web: Option<Web>,
}

/// The form a bridged grpc-web call's client reads answers in
/// ([03 §5](../../../docs/03-data-plane.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Web {
    /// The text form, base64, where its `Accept` asks for it; binary otherwise.
    pub(crate) text: bool,
}

impl Call {
    /// The call a request makes, if it is one: HTTP/2 or HTTP/3 with a gRPC content type
    /// (16 §5), and never a CONNECT, to which the 2xx a call is refused with would say a
    /// tunnel opened (RFC 9110 §9.3.6); read from
    /// the head as the client sent it, before any filter could change it. Its deadline is
    /// what its `grpc-timeout` says, counted from `now`, which is asked only then; a
    /// value that is not a timeout, or one said twice, is no deadline — as Envoy reads it
    /// — and goes on as it came.
    pub(crate) fn of<F: Fields + ?Sized>(
        version: Version,
        method: &Method,
        fields: &F,
        now: impl FnOnce() -> Instant,
    ) -> Option<Self> {
        if !matches!(version, Version::HTTP_2 | Version::HTTP_3) || method == Method::CONNECT {
            return None;
        }
        let mut types = fields.values(&CONTENT_TYPE);
        let content_type = types.next()?;
        if types.next().is_some() || !is_grpc(content_type) {
            return None;
        }
        let name = http::HeaderName::from_static("grpc-timeout");
        let mut timeouts = fields.values(&name);
        let deadline = match (timeouts.next(), timeouts.next()) {
            (Some(value), None) => timeout::parse(value).map(|left| now() + left),
            _ => None,
        };
        Some(Self {
            deadline,
            web: None,
        })
    }

    /// The call a grpc-web request becomes once its rule bridges it: its deadline what its
    /// `grpc-timeout` said, counted from `now`, as a native call's.
    pub(crate) fn bridged(bridged: Bridged, now: impl FnOnce() -> Instant) -> Self {
        Self {
            deadline: bridged.timeout.map(|left| now() + left),
            web: Some(Web {
                text: bridged.text_answer,
            }),
        }
    }

    /// For a bridged grpc-web call, the form its answers are to be in.
    pub(crate) fn web(&self) -> Option<Web> {
        self.web
    }

    /// When the call must be over by, if it said.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderMap;
    use std::time::Duration;

    fn head(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        map
    }

    #[test]
    fn a_call_is_http2_with_a_grpc_content_type() {
        let now = Instant::now();
        let grpc = head(&[("content-type", "application/grpc")]);
        assert!(Call::of(Version::HTTP_2, &Method::POST, &grpc, || now).is_some());
        assert!(Call::of(Version::HTTP_11, &Method::POST, &grpc, || now).is_none());
        let web = head(&[("content-type", "application/grpc-web")]);
        assert!(Call::of(Version::HTTP_2, &Method::POST, &web, || now).is_none());
        assert!(Call::of(Version::HTTP_2, &Method::POST, &head(&[]), || now).is_none());
        let twice = head(&[
            ("content-type", "application/grpc"),
            ("content-type", "application/grpc"),
        ]);
        assert!(Call::of(Version::HTTP_2, &Method::POST, &twice, || now).is_none());
        assert!(Call::of(Version::HTTP_2, &Method::CONNECT, &grpc, || now).is_none());
        assert!(Call::of(Version::HTTP_3, &Method::CONNECT, &grpc, || now).is_none());
        assert!(Call::of(Version::HTTP_2, &Method::GET, &grpc, || now).is_some());
    }

    #[test]
    fn its_deadline_is_its_timeout_from_now_when_it_says_one_it_can_be_read() {
        let now = Instant::now();
        let with = |timeouts: &[&str]| {
            let mut pairs = vec![("content-type", "application/grpc")];
            pairs.extend(timeouts.iter().map(|timeout| ("grpc-timeout", *timeout)));
            Call::of(Version::HTTP_2, &Method::POST, &head(&pairs), || now)
                .unwrap()
                .deadline()
        };
        assert_eq!(with(&["250m"]), Some(now + Duration::from_millis(250)));
        assert_eq!(with(&["0n"]), Some(now));
        assert_eq!(with(&[]), None);
        assert_eq!(with(&["soon"]), None);
        assert_eq!(with(&["1S", "2S"]), None);
    }
}
