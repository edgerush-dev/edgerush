//! CORS on a request's way ([03 §5](../../../docs/03-data-plane.md)): which requests are a
//! browser's preflights, and what a rule's CORS has their answers say.
//!
//! A rule's [`Cors`] says which origins it allows and holds its lists ready; this reads a
//! request's fields against it. Nothing here refuses a request: a preflight is answered,
//! allowed or not, and everything else goes on.

use crate::head::Head;
use edgerush_filters::cors::{AllowedOrigin, Cors, Granted};
use edgerush_router::Fields;
use http::HeaderValue;
use http::header::{
    ACCESS_CONTROL_REQUEST_HEADERS, ACCESS_CONTROL_REQUEST_METHOD, HeaderName, ORIGIN,
};

/// What `Access-Control-Allow-Origin` says for every origin.
const ANY: HeaderValue = HeaderValue::from_static("*");

/// A preflight, judged by its rule's CORS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Preflight {
    /// From an origin the rule allows: answered with what the rule allows it.
    Allowed(Allowance),
    /// From an origin the rule does not allow: answered all the same, and with nothing of
    /// CORS, so that the browser sends no request after it.
    Refused,
}

/// What an allowed preflight's answer says beyond what its rule's CORS holds ready.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowance {
    /// `Access-Control-Allow-Origin`: the request's own origin, or `*`.
    pub origin: HeaderValue,
    /// `Access-Control-Allow-Methods`, if the rule says any: its list, or under `*` the
    /// method the preflight asks about.
    pub methods: Option<HeaderValue>,
    /// `Access-Control-Allow-Headers`, if the rule says any: its list, or under `*` the
    /// headers the preflight asks about, where it asks about any.
    pub headers: Option<HeaderValue>,
}

impl Preflight {
    /// What the metrics and the access log call its answer.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        crate::metrics::Answer::from(self).label()
    }
}

/// The one value of a field that came once, and nothing for one that came more than once
/// or not at all.
fn only<'a>(mut values: impl Iterator<Item = &'a [u8]>) -> Option<&'a [u8]> {
    let first = values.next()?;
    values.next().is_none().then_some(first)
}

/// What `Access-Control-Allow-Origin` says to a request with these `fields` under `cors`:
/// nothing unless it has one `Origin` field and the rule allows that origin. The request's
/// own origin is copied: for a preflight's answer and an explanation, not for every
/// request, whose own is shared with its head.
pub fn allow_origin<F: Fields + ?Sized>(cors: &Cors, fields: &F) -> Option<HeaderValue> {
    let origin = only(fields.values(&ORIGIN))?;
    match cors.origin(origin)? {
        AllowedOrigin::Any => Some(ANY),
        // A field's value is one already.
        AllowedOrigin::Same => HeaderValue::from_bytes(origin).ok(),
    }
}

/// What `Access-Control-Allow-Origin` says on the answers to the request `head` is, under
/// `cors`, as [`allow_origin`] has it; the request's own origin shared with the head where
/// the head can share it, its bytes not copied. Boxed, as a token's claims are: every
/// request's decision has room for it, and a request under no rule with CORS, or of no
/// origin a rule allows, carries a pointer's worth of nothing, where the value itself took
/// 16 instructions more of each (the request core's benchmark). The box is the one
/// allocation CORS costs a request.
pub(crate) fn origin_of<H: Head>(cors: &Cors, head: &H) -> Option<Box<HeaderValue>> {
    let fields = head.fields();
    match cors.origin(only(fields.values(&ORIGIN))?)? {
        AllowedOrigin::Any => Some(Box::new(ANY)),
        AllowedOrigin::Same => head.value_of(&ORIGIN).map(Box::new),
    }
}

/// The preflight an `OPTIONS` request with these `fields` is, under a rule with `cors`, and
/// nothing for one that is none: a preflight has one `Origin` field and says in
/// `Access-Control-Request-Method` which method it asks about (the Fetch standard's
/// CORS-preflight request). An `OPTIONS` without them is a request like any other.
pub fn preflight<F: Fields + ?Sized>(cors: &Cors, fields: &F) -> Option<Preflight> {
    only(fields.values(&ORIGIN))?;
    let method = fields
        .values(&ACCESS_CONTROL_REQUEST_METHOD)
        .next()
        .filter(|method| !method.is_empty())?;
    let Some(origin) = allow_origin(cors, fields) else {
        return Some(Preflight::Refused);
    };
    let methods = match cors.methods() {
        Granted::Nothing => None,
        Granted::These(methods) => Some(methods.clone()),
        Granted::Asked => HeaderValue::from_bytes(method).ok(),
    };
    let headers = match cors.headers() {
        Granted::Nothing => None,
        Granted::These(headers) => Some(headers.clone()),
        Granted::Asked => asked(fields, &ACCESS_CONTROL_REQUEST_HEADERS),
    };
    Some(Preflight::Allowed(Allowance {
        origin,
        methods,
        headers,
    }))
}

/// What a preflight asks about in `name`, as one value: its field's, or, of several fields,
/// their values as the one list they are (RFC 9110 §5.3). Nothing for none.
fn asked<F: Fields + ?Sized>(fields: &F, name: &HeaderName) -> Option<HeaderValue> {
    let mut values = fields.values(name);
    let first = values.next()?;
    let Some(second) = values.next() else {
        return HeaderValue::from_bytes(first).ok();
    };
    let mut list = first.to_vec();
    for more in std::iter::once(second).chain(values) {
        list.extend_from_slice(b", ");
        list.extend_from_slice(more);
    }
    HeaderValue::from_bytes(&list).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderMap;

    fn fields(written: &[(&str, &str)]) -> HeaderMap {
        let mut fields = HeaderMap::new();
        for (name, value) in written {
            fields.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        fields
    }

    fn listing() -> Cors {
        Cors::new(
            ["https://app.example"],
            ["GET", "PUT"],
            ["content-type", "authorization"],
            ["x-total"],
            true,
            600,
        )
        .unwrap()
    }

    fn open(credentials: bool) -> Cors {
        Cors::new(["*"], ["*"], ["*"], [], credentials, 5).unwrap()
    }

    fn allowance(preflight: Option<Preflight>) -> Allowance {
        match preflight {
            Some(Preflight::Allowed(allowance)) => allowance,
            other => panic!("not an allowed preflight: {other:?}"),
        }
    }

    #[test]
    fn a_preflight_has_one_origin_and_a_method_it_asks_about() {
        let cors = listing();
        let origin = ("origin", "https://app.example");
        let method = ("access-control-request-method", "PUT");
        assert!(preflight(&cors, &fields(&[origin, method])).is_some());
        // Without either, an `OPTIONS` like any other.
        assert_eq!(preflight(&cors, &fields(&[origin])), None);
        assert_eq!(preflight(&cors, &fields(&[method])), None);
        assert_eq!(preflight(&cors, &fields(&[])), None);
        assert_eq!(
            preflight(
                &cors,
                &fields(&[origin, ("access-control-request-method", "")])
            ),
            None
        );
        // Two origins are no origin a browser sent.
        assert_eq!(preflight(&cors, &fields(&[origin, origin, method])), None);
        // What it asks about in headers is not what makes it one.
        assert_eq!(
            preflight(
                &cors,
                &fields(&[origin, ("access-control-request-headers", "x-a")])
            ),
            None
        );
    }

    #[test]
    fn an_allowed_preflight_is_told_the_rule_s_lists_whatever_it_asks_about() {
        let cors = listing();
        // `DELETE` and `x-other` are on neither list: the browser's to refuse, not ours.
        let asked = fields(&[
            ("origin", "https://app.example"),
            ("access-control-request-method", "DELETE"),
            ("access-control-request-headers", "x-other"),
        ]);
        let allowed = allowance(preflight(&cors, &asked));
        assert_eq!(allowed.origin, "https://app.example");
        assert_eq!(allowed.methods.unwrap(), "GET, PUT");
        assert_eq!(allowed.headers.unwrap(), "content-type, authorization");
    }

    #[test]
    fn a_preflight_from_an_origin_not_allowed_is_one_all_the_same() {
        let cors = listing();
        let asked = fields(&[
            ("origin", "https://evil.example"),
            ("access-control-request-method", "GET"),
        ]);
        assert_eq!(preflight(&cors, &asked), Some(Preflight::Refused));
        assert_eq!(allow_origin(&cors, &asked), None);
    }

    #[test]
    fn a_wildcard_is_answered_with_what_the_preflight_asks_about() {
        let asked = fields(&[
            ("origin", "https://anyone.example"),
            ("access-control-request-method", "PATCH"),
            ("access-control-request-headers", "authorization, x-a"),
        ]);
        let allowed = allowance(preflight(&open(false), &asked));
        // Every origin and no credentials: one answer for all.
        assert_eq!(allowed.origin, "*");
        assert_eq!(allowed.methods.unwrap(), "PATCH");
        assert_eq!(allowed.headers.unwrap(), "authorization, x-a");
        // With credentials, the request's own.
        let allowed = allowance(preflight(&open(true), &asked));
        assert_eq!(allowed.origin, "https://anyone.example");

        // A preflight that asks about no header is told of none; several fields are one
        // list.
        let bare = fields(&[
            ("origin", "https://anyone.example"),
            ("access-control-request-method", "PATCH"),
        ]);
        assert_eq!(allowance(preflight(&open(false), &bare)).headers, None);
        let split = fields(&[
            ("origin", "https://anyone.example"),
            ("access-control-request-method", "PATCH"),
            ("access-control-request-headers", "authorization"),
            ("access-control-request-headers", "x-a,x-b"),
            ("access-control-request-headers", "x-c"),
        ]);
        assert_eq!(
            allowance(preflight(&open(false), &split)).headers.unwrap(),
            "authorization, x-a,x-b, x-c"
        );
    }

    #[test]
    fn a_rule_that_lists_nothing_tells_a_preflight_of_no_method_or_header() {
        let cors = Cors::new(["https://app.example"], [], [], [], false, 5).unwrap();
        let asked = fields(&[
            ("origin", "https://app.example"),
            ("access-control-request-method", "PUT"),
            ("access-control-request-headers", "x-a"),
        ]);
        let allowed = allowance(preflight(&cors, &asked));
        assert_eq!(allowed.methods, None);
        assert_eq!(allowed.headers, None);
    }

    #[test]
    fn an_answer_s_origin_is_the_request_s_one_origin_where_allowed() {
        let cors = listing();
        let allowed = |written: &[(&str, &str)]| allow_origin(&cors, &fields(written));
        assert_eq!(
            allowed(&[("origin", "https://app.example")]).unwrap(),
            "https://app.example"
        );
        // Answered as it came, its scheme's own port and all: a browser compares bytes.
        assert_eq!(
            allowed(&[("origin", "https://app.example:443")]).unwrap(),
            "https://app.example:443"
        );
        assert_eq!(allowed(&[]), None);
        assert_eq!(allowed(&[("origin", "https://evil.example")]), None);
        assert_eq!(
            allowed(&[
                ("origin", "https://app.example"),
                ("origin", "https://app.example")
            ]),
            None
        );
        // Under `*` too, two fields are no origin.
        assert_eq!(
            allow_origin(
                &open(false),
                &fields(&[("origin", "https://a.example"), ("origin", "null")])
            ),
            None
        );
        assert_eq!(
            allow_origin(&open(false), &fields(&[("origin", "null")])).unwrap(),
            "*"
        );
    }
}
