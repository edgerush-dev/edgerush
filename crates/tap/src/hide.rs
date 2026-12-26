//! What of a request's headers and query a tap shows.
//!
//! Every name, and a value only where it is known to be safe or was asked for by name. A
//! secret in a header nobody here has heard of is then hidden, where a list of known
//! secrets would have shown it: tap's output is pasted into tickets and chats.

use edgerush_telemetry::access_log::json_string;

/// The headers whose values are shown unasked, in lower case and in order: what the
/// standards define for negotiation, caching, framing and ranges, who the parties and what
/// the gateway itself says of a request. None carries a credential in the use its
/// definition gives it. `Sec-WebSocket-Protocol` and `Baggage` are not here, as clients do
/// put tokens in them; nor is `WWW-Authenticate`, which may name accounts.
const SAFE: [&str; 72] = [
    "accept",
    "accept-charset",
    "accept-encoding",
    "accept-language",
    "accept-ranges",
    "access-control-allow-credentials",
    "access-control-allow-headers",
    "access-control-allow-methods",
    "access-control-allow-origin",
    "access-control-expose-headers",
    "access-control-max-age",
    "access-control-request-headers",
    "access-control-request-method",
    "age",
    "allow",
    "alt-svc",
    "cache-control",
    "cache-status",
    "connection",
    "content-encoding",
    "content-language",
    "content-length",
    "content-range",
    "content-type",
    "date",
    "etag",
    "expect",
    "expires",
    "grpc-accept-encoding",
    "grpc-encoding",
    "grpc-status",
    "grpc-timeout",
    "host",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "keep-alive",
    "last-modified",
    "max-forwards",
    "origin",
    "pragma",
    "priority",
    "range",
    "retry-after",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-user",
    "sec-websocket-version",
    "server",
    "strict-transport-security",
    "te",
    "traceparent",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "upgrade-insecure-requests",
    "user-agent",
    "vary",
    "via",
    "x-content-type-options",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-port",
    "x-forwarded-proto",
    "x-frame-options",
    "x-grpc-web",
    "x-real-ip",
    "x-request-id",
    "x-requested-with",
];

/// The headers whose values are a URL, shown but for what is hidden of one.
const URLS: [&str; 3] = ["content-location", "location", "referer"];

/// Whether the header `name` carries credentials by its own definition, and is never shown.
#[must_use]
pub fn is_credential(name: &str) -> bool {
    [
        "authorization",
        "cookie",
        "proxy-authorization",
        "set-cookie",
    ]
    .iter()
    .any(|credential| name.eq_ignore_ascii_case(credential))
}

/// Whether the query parameter `name` carries a credential by its definition (RFC 6750
/// §2.3), however it is written: a server reads `access%5Ftoken` as it does the other.
pub(crate) fn is_credential_parameter(name: &str) -> bool {
    let mut bytes = name.bytes();
    let read = std::iter::from_fn(|| match bytes.next()? {
        b'%' => {
            let mut ahead = bytes.clone();
            let hex = |byte: Option<u8>| char::from(byte?).to_digit(16);
            match (hex(ahead.next()), hex(ahead.next())) {
                (Some(high), Some(low)) => {
                    bytes = ahead;
                    u8::try_from(high * 16 + low).ok()
                }
                _ => Some(b'%'),
            }
        }
        byte => Some(byte),
    });
    read.map(|byte| byte.to_ascii_lowercase())
        .eq(b"access_token".iter().copied())
}

/// What a tap hides: every value but those of headers known to be safe and of what it asked
/// for by name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hiding {
    headers: Vec<String>,
    query: Vec<String>,
}

impl Hiding {
    /// A tap that shows the values of `headers` and of the query parameters `query` too, as
    /// [`crate::Ask::checked`] let them be asked for.
    pub(crate) fn new(headers: &[String], query: &[String]) -> Self {
        Self {
            headers: headers.iter().map(|name| name.to_lowercase()).collect(),
            query: query.to_vec(),
        }
    }

    /// Appends a head's headers, which `each` hands over one by one in their order, as a JSON
    /// array: each its `name`, in lower case, and either its `value` or how many `bytes` it
    /// had. `is_key` says whether a header, by its name in lower case, is one the running
    /// config takes API keys in, whose value is hidden whatever else is said of it.
    pub fn headers(
        &self,
        out: &mut Vec<u8>,
        is_key: impl Fn(&str) -> bool,
        each: impl FnOnce(&mut dyn FnMut(&[u8], &[u8])),
    ) {
        out.push(b'[');
        let mut first = true;
        each(&mut |name, value| {
            if !std::mem::take(&mut first) {
                out.push(b',');
            }
            self.header(out, &is_key, name, value);
        });
        out.push(b']');
    }

    fn header(&self, out: &mut Vec<u8>, is_key: &impl Fn(&str) -> bool, name: &[u8], value: &[u8]) {
        let name = String::from_utf8_lossy(name).to_ascii_lowercase();
        out.extend_from_slice(b"{\"name\":");
        json_string(out, &name);
        if is_credential(&name) || is_key(&name) {
            hidden_bytes(out, value.len());
        } else if self.headers.contains(&name) || SAFE.binary_search(&name.as_str()).is_ok() {
            out.extend_from_slice(b",\"value\":");
            json_string(out, &String::from_utf8_lossy(value));
        } else if URLS.contains(&name.as_str()) {
            out.extend_from_slice(b",\"value\":");
            json_string(out, &self.url(&String::from_utf8_lossy(value)));
        } else {
            hidden_bytes(out, value.len());
        }
        out.push(b'}');
    }

    /// A request's target, its path with any query, with what its query says hidden.
    #[must_use]
    pub fn target(&self, target: &str) -> String {
        let mut out = String::with_capacity(target.len());
        match target.split_once('?') {
            Some((path, query)) => {
                out.push_str(path);
                self.query(&mut out, query);
            }
            None => out.push_str(target),
        }
        out
    }

    /// A URL, whole or a reference (RFC 3986 §4.1), with what its query says hidden, and
    /// with its user information and its fragment, where OAuth's implicit grant hands a
    /// token over (RFC 6749 §4.2.2).
    fn url(&self, url: &str) -> String {
        let mut out = String::with_capacity(url.len());
        let (rest, fragment) = match url.split_once('#') {
            Some((rest, fragment)) => (rest, Some(fragment)),
            None => (url, None),
        };
        let (place, query) = match rest.split_once('?') {
            Some((place, query)) => (place, Some(query)),
            None => (rest, None),
        };
        // An authority follows `//`, first or after a scheme, and ends with the next slash.
        // A backslash is taken for a slash, as browsers take it.
        let slash = |byte: &u8| matches!(byte, b'/' | b'\\');
        let bytes = place.as_bytes();
        let authority = bytes
            .windows(2)
            .position(|two| two.iter().all(slash))
            .map_or(0, |at| at + 2);
        let end = bytes
            .iter()
            .skip(authority)
            .position(slash)
            .map_or(place.len(), |at| authority + at);
        // Every cut is beside an ASCII byte, so each piece is there.
        let piece = |from: usize, to: usize| place.get(from..to).unwrap_or_default();
        match piece(authority, end).rsplit_once('@') {
            Some((user, host)) => {
                out.push_str(piece(0, authority));
                hidden(&mut out, user.len());
                out.push('@');
                out.push_str(host);
                out.push_str(piece(end, place.len()));
            }
            None => out.push_str(place),
        }
        if let Some(query) = query {
            self.query(&mut out, query);
        }
        if let Some(fragment) = fragment {
            out.push('#');
            if !fragment.is_empty() {
                hidden(&mut out, fragment.len());
            }
        }
        out
    }

    /// Appends `?` and `query`, its parameters' names with their values hidden. A parameter
    /// with no `=` is all value: a token is sent so.
    fn query(&self, out: &mut String, query: &str) {
        out.push('?');
        let mut rest = query;
        loop {
            let end = rest.find(['&', ';']).unwrap_or(rest.len());
            let (parameter, after) = rest.split_at(end);
            match parameter.split_once('=') {
                Some((name, value)) => {
                    out.push_str(name);
                    out.push('=');
                    if self.query.iter().any(|shown| shown == name) {
                        out.push_str(value);
                    } else if !value.is_empty() {
                        hidden(out, value.len());
                    }
                }
                None if parameter.is_empty() => {}
                None => hidden(out, parameter.len()),
            }
            let mut after = after.chars();
            let Some(separator) = after.next() else {
                return;
            };
            out.push(separator);
            rest = after.as_str();
        }
    }
}

fn hidden_bytes(out: &mut Vec<u8>, bytes: usize) {
    out.extend_from_slice(b",\"bytes\":");
    out.extend_from_slice(bytes.to_string().as_bytes());
}

/// Appends what is said in place of a value of `bytes`. A URL holds no `<`, so it is not
/// taken for one.
pub(crate) fn hidden(out: &mut String, bytes: usize) {
    out.push_str("<hidden, ");
    out.push_str(&bytes.to_string());
    out.push_str(if bytes == 1 { " byte>" } else { " bytes>" });
}

/// [`Hiding::headers`] of a list of them, as the tests have them.
#[cfg(test)]
pub(crate) fn listed<'a>(
    hiding: &Hiding,
    out: &mut Vec<u8>,
    fields: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    is_key: impl Fn(&str) -> bool,
) {
    hiding.headers(out, is_key, |visit| {
        for (name, value) in fields {
            visit(name.as_bytes(), value);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn shown(hiding: &Hiding, name: &str, value: &str) -> serde_json::Value {
        let mut out = Vec::new();
        listed(hiding, &mut out, [(name, value.as_bytes())], |name| {
            name == "x-shop-key"
        });
        serde_json::from_slice::<serde_json::Value>(&out).unwrap()[0].clone()
    }

    fn asking(headers: &[&str], query: &[&str]) -> Hiding {
        let own = |names: &[&str]| {
            names
                .iter()
                .map(|&name| name.to_owned())
                .collect::<Vec<_>>()
        };
        Hiding::new(&own(headers), &own(query))
    }

    #[test]
    fn the_safe_headers_are_in_order_and_no_credential_is_among_them() {
        assert!(SAFE.is_sorted_by(|one, next| one < next));
        for name in SAFE.iter().chain(&URLS) {
            assert_eq!(*name, name.to_lowercase());
            assert!(!is_credential(name), "{name}");
        }
        assert!(URLS.iter().all(|name| !SAFE.contains(name)));
    }

    #[test]
    fn a_safe_headers_value_is_shown_and_any_other_is_its_length() {
        let none = Hiding::default();
        let accept = shown(&none, "Accept", "application/json");
        assert_eq!(accept["name"], "accept");
        assert_eq!(accept["value"], "application/json");
        for (name, value) in [
            ("Authorization", "Bearer eyJ"),
            ("X-Vault-Token", "hvs.secret"),
            ("x-tenant", "acme"),
        ] {
            let field = shown(&none, name, value);
            assert_eq!(field["bytes"], value.len(), "{name}");
            assert!(field.get("value").is_none(), "{name}");
        }
        assert_eq!(shown(&none, "x-empty", "")["bytes"], 0);
    }

    #[test]
    fn a_header_asked_for_is_shown_however_its_name_is_written() {
        let asked = asking(&["X-Tenant"], &[]);
        assert_eq!(shown(&asked, "x-tenant", "acme")["value"], "acme");
        assert_eq!(shown(&asked, "X-TENANT", "acme")["value"], "acme");
        assert!(shown(&asked, "x-tenants", "acme").get("value").is_none());
    }

    /// A key's header is the config's to name, and may become one while a tap goes on: it
    /// is hidden then whatever was asked, or is known of its name.
    #[test]
    fn an_api_keys_header_is_hidden_even_if_asked_for_or_safe() {
        let asked = asking(&["x-shop-key"], &[]);
        assert!(shown(&asked, "X-Shop-Key", "k_93").get("value").is_none());
        let mut out = Vec::new();
        listed(
            &Hiding::default(),
            &mut out,
            [("user-agent", &b"k_93"[..])],
            |_| true,
        );
        assert_eq!(out, br#"[{"name":"user-agent","bytes":4}]"#);
    }

    /// An ask refuses them; were one let through, what writes the headers still would not.
    #[test]
    fn a_credential_is_hidden_even_if_asked_for() {
        for name in [
            "Authorization",
            "Proxy-Authorization",
            "Cookie",
            "Set-Cookie",
        ] {
            let field = shown(&asking(&[name], &[]), name, "secret");
            assert!(field.get("value").is_none(), "{name}");
        }
    }

    #[test]
    fn headers_keep_their_order_and_their_repeats() {
        let mut out = Vec::new();
        listed(
            &Hiding::default(),
            &mut out,
            [
                ("via", &b"1.1 a"[..]),
                ("x-a", &b"12"[..]),
                ("via", &b"1.1 b"[..]),
            ],
            |_| false,
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            r#"[{"name":"via","value":"1.1 a"},{"name":"x-a","bytes":2},{"name":"via","value":"1.1 b"}]"#
        );
        let mut out = Vec::new();
        listed(&Hiding::default(), &mut out, [], |_| false);
        assert_eq!(out, b"[]");
    }

    #[test]
    fn a_value_that_is_not_utf_8_is_shown_as_far_as_it_is() {
        let mut out = Vec::new();
        listed(
            &Hiding::default(),
            &mut out,
            [("server", &b"a\xffb"[..])],
            |_| false,
        );
        let read: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(read[0]["value"], "a\u{fffd}b");
    }

    #[test]
    fn a_query_shows_its_names_and_hides_its_values() {
        let none = Hiding::default();
        for (target, meant) in [
            ("/files/7", "/files/7"),
            ("/files?", "/files?"),
            (
                "/files/7?page=2&sig=9f8a",
                "/files/7?page=<hidden, 1 byte>&sig=<hidden, 4 bytes>",
            ),
            ("/a?eyJhbGci", "/a?<hidden, 8 bytes>"),
            ("/a?b=&&c", "/a?b=&&<hidden, 1 byte>"),
            ("/a?b=c=d", "/a?b=<hidden, 3 bytes>"),
            (
                "/a?b=1;sig=22",
                "/a?b=<hidden, 1 byte>;sig=<hidden, 2 bytes>",
            ),
            ("/a?b=c?d=e", "/a?b=<hidden, 5 bytes>"),
        ] {
            assert_eq!(none.target(target), meant, "{target}");
        }
        assert_eq!(
            asking(&[], &["page"]).target("/files?page=2;sig=9f&pages=3&Page=4"),
            "/files?page=2;sig=<hidden, 2 bytes>&pages=<hidden, 1 byte>&Page=<hidden, 1 byte>"
        );
    }

    #[test]
    fn a_url_hides_its_query_its_user_and_its_fragment() {
        let none = Hiding::default();
        for (url, meant) in [
            (
                "https://a.example/b?c=d",
                "https://a.example/b?c=<hidden, 1 byte>",
            ),
            ("/b?c=d", "/b?c=<hidden, 1 byte>"),
            (
                "https://ann:secret@a.example/b@c",
                "https://<hidden, 10 bytes>@a.example/b@c",
            ),
            ("//ann@a.example", "//<hidden, 3 bytes>@a.example"),
            (
                "https:\\\\ann@a.example\\b",
                "https:\\\\<hidden, 3 bytes>@a.example\\b",
            ),
            (
                "https://a.example/cb#access_token=ey&x=1",
                "https://a.example/cb#<hidden, 19 bytes>",
            ),
            ("https://a.example/#", "https://a.example/#"),
            ("/a#b?c=d", "/a#<hidden, 5 bytes>"),
        ] {
            assert_eq!(none.url(url), meant, "{url}");
        }
        let location = shown(&none, "Location", "https://a.example/b?code=9");
        assert_eq!(
            location["value"],
            "https://a.example/b?code=<hidden, 1 byte>"
        );
    }

    proptest! {
        /// Whatever is around it, a secret that is hidden is nowhere in what is written.
        #[test]
        fn no_hidden_header_is_written(
            name in "x-[a-z]{1,8}",
            before in "[ -~]{0,8}",
            after in "[ -~]{0,8}",
        ) {
            let value = format!("{before}S3CR3T{after}");
            let mut out = Vec::new();
            listed(&Hiding::default(),
                &mut out,
                [("authorization", value.as_bytes()), (&*format!("{name}-q"), value.as_bytes())],
                |_| false,
            );
            prop_assert!(!String::from_utf8(out).unwrap().contains("S3CR3T"));
        }

        #[test]
        fn no_hidden_parameter_is_written(
            path in "/[a-z/]{0,8}",
            before in "([a-z]{0,3}=[a-z0-9=?/%]{0,4}[&;]){0,3}",
            name in "([a-z%0-9]{0,6}=)?",
            around in "[a-z0-9=?/%]{0,4}",
            after in "([&;][a-z]{0,3}=?[a-z0-9]{0,4}){0,3}",
        ) {
            let query = format!("{before}{name}{around}S3CR3T{after}");
            let hiding = asking(&[], &["shown"]);
            // `around` may hold the first `=`, which makes what is before it the name; the
            // secret is still in the value, or is itself all of a value.
            let target = hiding.target(&format!("{path}?{query}"));
            prop_assert!(!target.contains("S3CR3T"), "{target}");
            let url = hiding.url(&format!("https://S3CR3T@a.example{path}?{query}#{query}"));
            prop_assert!(!url.contains("S3CR3T"), "{url}");
        }

        /// What is hidden is all that changes: a target with no query is as it came.
        #[test]
        fn a_target_with_no_query_is_as_it_came(path in "/[^?]{0,20}") {
            prop_assert_eq!(Hiding::default().target(&path), path);
        }

        #[test]
        fn any_url_is_hidden_without_a_panic(url in any::<String>()) {
            let hiding = Hiding::default();
            let _ = hiding.url(&url);
            let _ = hiding.target(&url);
        }
    }
}
