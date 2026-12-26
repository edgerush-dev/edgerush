//! What someone watching asks for, and which requests that takes.

use crate::hide::{Hiding, is_credential, is_credential_parameter};
use edgerush_filters::forwarding::AddressRange;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// The most headers, and the most query parameters, whose values one tap may ask for: each
/// is looked for among those of every request shown.
pub const MOST_NAMES: usize = 32;

/// What a tap asks for, as `edgerush tap` writes it to the admin socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    /// The route whose requests are shown, by its name in the config or the parts it begins
    /// with. None: every route's, and those of requests that matched none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    /// What the path begins with, by whole segments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The status the client got.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Status>,
    /// The client's address, or a range it is in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// Headers whose values are shown.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub show_headers: Vec<String>,
    /// Query parameters whose values are shown.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub show_query: Vec<String>,
    /// The most requests shown a second.
    pub max_per_second: u32,
    /// How long the tap goes on, in seconds.
    pub for_seconds: u64,
}

/// Requests shown a second, unless a tap says otherwise.
const PER_SECOND: u32 = 100;
/// How long a tap goes on, unless it says otherwise: ten minutes, so that one its watcher
/// has forgotten, or can no longer be told is gone, ends by itself.
const FOR_SECONDS: u64 = 600;

impl Default for Ask {
    fn default() -> Self {
        Self {
            route: None,
            path: None,
            status: None,
            client: None,
            show_headers: Vec::new(),
            show_query: Vec::new(),
            max_per_second: PER_SECOND,
            for_seconds: FOR_SECONDS,
        }
    }
}

/// Why a tap cannot be asked for.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AskError {
    /// A route's name of no parts.
    #[error("a route's name cannot be empty")]
    Route,
    /// A path that begins with no slash, or has a query.
    #[error("a path begins with / and has no query: {0:?}")]
    Path(String),
    /// Neither a status nor a class of them.
    #[error("a status is three digits, as in 401, or a class of them, as in 5xx: {0:?}")]
    Status(String),
    /// Neither an address nor a range.
    #[error("a client is an address, or a range of them as in 10.0.0.0/8: {0:?}")]
    Client(String),
    /// Not a header's name.
    #[error("not a header's name: {0:?}")]
    Header(String),
    /// Not a query parameter's name.
    #[error("not a query parameter's name: {0:?}")]
    Parameter(String),
    /// A header or a parameter that carries credentials.
    #[error("{0} carries credentials, which are never shown")]
    Credential(String),
    /// More names than one tap may ask for.
    #[error("{0} names asked for, more than the {MOST_NAMES} a tap may")]
    TooMany(usize),
    /// No request a second.
    #[error("a tap shows at least one request a second")]
    PerSecond,
    /// No time at all, or not a time.
    #[error("a time is a number of seconds, minutes or hours, as in 30s, 10m or 2h")]
    Time,
}

impl Ask {
    /// The ask checked: which requests it takes, and what it hides of them.
    ///
    /// # Errors
    ///
    /// The first thing in it that cannot be asked for.
    pub fn checked(&self) -> Result<(Filters, Hiding), AskError> {
        let route = match self.route.as_deref().map(|name| name.trim_end_matches('/')) {
            Some("") => return Err(AskError::Route),
            route => route.map(str::to_owned),
        };
        let path = match self.path.as_deref() {
            Some(path) if !path.starts_with('/') || path.contains(['?', '#']) => {
                return Err(AskError::Path(path.to_owned()));
            }
            path => path.map(|path| path.trim_end_matches('/').to_owned()),
        };
        let client = match self.client.as_deref() {
            Some(text) => Some(client(text).ok_or_else(|| AskError::Client(text.to_owned()))?),
            None => None,
        };
        for names in [&self.show_headers, &self.show_query] {
            if names.len() > MOST_NAMES {
                return Err(AskError::TooMany(names.len()));
            }
        }
        for name in &self.show_headers {
            if name.is_empty() || !name.bytes().all(is_token) {
                return Err(AskError::Header(name.clone()));
            }
            if is_credential(name) {
                return Err(AskError::Credential(name.clone()));
            }
        }
        for name in &self.show_query {
            if name.is_empty() || name.contains(['&', ';', '=', '#', '?']) {
                return Err(AskError::Parameter(name.clone()));
            }
            if is_credential_parameter(name) {
                return Err(AskError::Credential(name.clone()));
            }
        }
        if self.max_per_second == 0 {
            return Err(AskError::PerSecond);
        }
        if self.for_seconds == 0 {
            return Err(AskError::Time);
        }
        Ok((
            Filters {
                route,
                path,
                status: self.status,
                client,
            },
            Hiding::new(&self.show_headers, &self.show_query),
        ))
    }
}

/// Whether `byte` may be in a header's name (RFC 9110 §5.6.2).
fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// The range `text` says: one written as such, or an address alone.
fn client(text: &str) -> Option<AddressRange> {
    if text.contains('/') {
        return AddressRange::new(text).ok();
    }
    let address: IpAddr = text.parse().ok()?;
    let address = address.to_canonical();
    let bits = if address.is_ipv4() { 32 } else { 128 };
    AddressRange::new(&format!("{address}/{bits}")).ok()
}

/// The seconds `text` says: `30s`, `10m`, `2h`, or `45` for seconds.
///
/// # Errors
///
/// [`AskError::Time`] for anything else, no time at all included.
pub fn seconds(text: &str) -> Result<u64, AskError> {
    let (number, each) = match text.as_bytes().last() {
        Some(b's') => (text.get(..text.len() - 1), 1),
        Some(b'm') => (text.get(..text.len() - 1), 60),
        Some(b'h') => (text.get(..text.len() - 1), 3600),
        _ => (Some(text), 1),
    };
    number
        // Digits only: `u64`'s parser would take a `+` too.
        .filter(|number| number.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|number| number.parse::<u64>().ok())
        .and_then(|number| number.checked_mul(each))
        .filter(|seconds| *seconds > 0)
        .ok_or(AskError::Time)
}

/// A status, or a class of them: `401`, `5xx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Status {
    /// One status.
    One(u16),
    /// Every status of a hundred: `5` for `5xx`.
    Class(u16),
}

impl Status {
    /// Whether `status` is one of these.
    #[must_use]
    pub fn takes(self, status: u16) -> bool {
        match self {
            Self::One(one) => status == one,
            Self::Class(class) => status / 100 == class,
        }
    }
}

impl FromStr for Status {
    type Err = AskError;

    fn from_str(text: &str) -> Result<Self, AskError> {
        let not = || AskError::Status(text.to_owned());
        let [first @ b'1'..=b'9', rest @ ..] = text.as_bytes() else {
            return Err(not());
        };
        match rest {
            [b'x' | b'X', b'x' | b'X'] => Ok(Self::Class(u16::from(first - b'0'))),
            [b'0'..=b'9', b'0'..=b'9'] => text.parse().map(Self::One).map_err(|_| not()),
            _ => Err(not()),
        }
    }
}

impl TryFrom<String> for Status {
    type Error = AskError;

    fn try_from(text: String) -> Result<Self, AskError> {
        text.parse()
    }
}

impl From<Status> for String {
    fn from(status: Status) -> Self {
        status.to_string()
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::One(status) => write!(f, "{status}"),
            Self::Class(class) => write!(f, "{class}xx"),
        }
    }
}

/// Which requests a tap takes. Each filter is looked at as soon as what it asks is known,
/// so that no more is kept of a request than of one that may yet be shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filters {
    route: Option<String>,
    /// Without its last slash, as `/files/` and `/files` begin the same paths.
    path: Option<String>,
    status: Option<Status>,
    client: Option<AddressRange>,
}

impl Filters {
    /// Whether a request from `client` for `target`, its path with any query, may be taken,
    /// as its head arrives.
    #[must_use]
    pub fn head(&self, client: IpAddr, target: Option<&str>) -> bool {
        let path = target.map(|target| target.split('?').next().unwrap_or_default());
        self.client.is_none_or(|range| range.contains(client))
            && self
                .path
                .as_deref()
                .is_none_or(|prefix| path.is_some_and(|path| begins(path, prefix)))
    }

    /// Whether a request of `route` may be taken, once it is routed; `None` for one that
    /// matched none.
    #[must_use]
    pub fn route(&self, route: Option<&str>) -> bool {
        self.route
            .as_deref()
            .is_none_or(|asked| route.is_some_and(|route| begins(route, asked)))
    }

    /// Whether a request answered `status` is taken; `None` for one whose client got none.
    #[must_use]
    pub fn status(&self, status: Option<u16>) -> bool {
        self.status
            .is_none_or(|asked| status.is_some_and(|status| asked.takes(status)))
    }
}

/// Whether `name` is `first`, or goes on from it with another part: `/files` begins
/// `/files/7` and not `/files-old`.
fn begins(name: &str, first: &str) -> bool {
    name.strip_prefix(first)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filters(ask: &Ask) -> Filters {
        ask.checked().unwrap().0
    }

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_tap_that_asks_for_nothing_takes_every_request() {
        let filters = filters(&Ask::default());
        assert!(filters.head(address("192.0.2.1"), Some("/a?b=c")));
        assert!(filters.head(address("192.0.2.1"), None));
        assert!(filters.route(None));
        assert!(filters.route(Some("httproute/shop/orders/https")));
        assert!(filters.status(None));
        assert!(filters.status(Some(200)));
    }

    #[test]
    fn a_route_is_taken_by_whole_parts_of_its_name() {
        for asked in ["httproute/shop/orders", "httproute/shop/orders/"] {
            let filters = filters(&Ask {
                route: Some(asked.to_owned()),
                ..Ask::default()
            });
            assert!(filters.route(Some("httproute/shop/orders")));
            assert!(filters.route(Some("httproute/shop/orders/https")));
            assert!(!filters.route(Some("httproute/shop/orders-old/https")));
            assert!(!filters.route(Some("httproute/shop")));
            assert!(!filters.route(None));
        }
    }

    #[test]
    fn a_path_is_taken_by_whole_segments_whatever_its_query() {
        let at = address("192.0.2.1");
        for asked in ["/files", "/files/"] {
            let filters = filters(&Ask {
                path: Some(asked.to_owned()),
                ..Ask::default()
            });
            for taken in ["/files", "/files/", "/files/7", "/files?a=/b", "/files/7?x"] {
                assert!(filters.head(at, Some(taken)), "{taken}");
            }
            for left in ["/files-old", "/", "/a?/files", "/a/files"] {
                assert!(!filters.head(at, Some(left)), "{left}");
            }
            assert!(!filters.head(at, None));
        }
        let root = filters(&Ask {
            path: Some("/".to_owned()),
            ..Ask::default()
        });
        assert!(root.head(at, Some("/anything")));
    }

    #[test]
    fn a_client_is_taken_by_its_address_or_a_range() {
        for (asked, taken, left) in [
            ("192.0.2.1", "192.0.2.1", "192.0.2.2"),
            ("192.0.2.0/24", "192.0.2.200", "192.0.3.1"),
            ("2001:db8::1", "2001:db8::1", "2001:db8::2"),
            ("::ffff:192.0.2.1", "192.0.2.1", "192.0.2.2"),
        ] {
            let filters = filters(&Ask {
                client: Some(asked.to_owned()),
                ..Ask::default()
            });
            assert!(filters.head(address(taken), Some("/")), "{asked} {taken}");
            assert!(!filters.head(address(left), Some("/")), "{asked} {left}");
        }
    }

    #[test]
    fn a_status_is_one_or_a_class() {
        let one: Status = "401".parse().unwrap();
        assert!(one.takes(401) && !one.takes(403));
        for text in ["5xx", "5XX"] {
            let class: Status = text.parse().unwrap();
            assert!(class.takes(500) && class.takes(599) && !class.takes(499));
            assert_eq!(class.to_string(), "5xx");
        }
        for not in [
            "", "5", "5x", "xxx", "0xx", "099", "4011", "4x1", "+40", "５xx",
        ] {
            assert_eq!(
                not.parse::<Status>(),
                Err(AskError::Status(not.to_owned())),
                "{not}"
            );
        }
        let filters = filters(&Ask {
            status: Some(one),
            ..Ask::default()
        });
        assert!(!filters.status(None), "a client that got no status");
    }

    #[test]
    fn a_time_is_seconds_minutes_or_hours() {
        for (text, meant) in [("45", 45), ("30s", 30), ("10m", 600), ("2h", 7200)] {
            assert_eq!(seconds(text), Ok(meant), "{text}");
        }
        for not in [
            "",
            "s",
            "0",
            "0m",
            "-1",
            "+1",
            "1d",
            "1.5h",
            "99999999999999999h",
            "é",
        ] {
            assert_eq!(seconds(not), Err(AskError::Time), "{not}");
        }
    }

    #[test]
    fn what_cannot_be_asked_for_is_refused_by_what_is_wrong_with_it() {
        let own = |name: &str| vec![name.to_owned()];
        for (ask, why) in [
            (
                Ask {
                    route: Some("/".to_owned()),
                    ..Ask::default()
                },
                AskError::Route,
            ),
            (
                Ask {
                    path: Some("files".to_owned()),
                    ..Ask::default()
                },
                AskError::Path("files".to_owned()),
            ),
            (
                Ask {
                    path: Some("/files?a=b".to_owned()),
                    ..Ask::default()
                },
                AskError::Path("/files?a=b".to_owned()),
            ),
            (
                Ask {
                    client: Some("10.0.0.1/8".to_owned()),
                    ..Ask::default()
                },
                AskError::Client("10.0.0.1/8".to_owned()),
            ),
            (
                Ask {
                    show_headers: own("x tenant"),
                    ..Ask::default()
                },
                AskError::Header("x tenant".to_owned()),
            ),
            (
                Ask {
                    show_query: own("a=b"),
                    ..Ask::default()
                },
                AskError::Parameter("a=b".to_owned()),
            ),
            (
                Ask {
                    show_query: vec!["a".to_owned(); MOST_NAMES + 1],
                    ..Ask::default()
                },
                AskError::TooMany(MOST_NAMES + 1),
            ),
            (
                Ask {
                    max_per_second: 0,
                    ..Ask::default()
                },
                AskError::PerSecond,
            ),
            (
                Ask {
                    for_seconds: 0,
                    ..Ask::default()
                },
                AskError::Time,
            ),
        ] {
            assert_eq!(ask.checked().unwrap_err(), why);
        }
    }

    #[test]
    fn credentials_cannot_be_asked_for_however_they_are_written() {
        for name in [
            "Authorization",
            "proxy-authorization",
            "COOKIE",
            "Set-Cookie",
        ] {
            let ask = Ask {
                show_headers: vec![name.to_owned()],
                ..Ask::default()
            };
            assert_eq!(
                ask.checked().unwrap_err(),
                AskError::Credential(name.to_owned())
            );
        }
        for name in [
            "access_token",
            "Access_Token",
            "access%5Ftoken",
            "%61ccess_token",
        ] {
            let ask = Ask {
                show_query: vec![name.to_owned()],
                ..Ask::default()
            };
            assert_eq!(
                ask.checked().unwrap_err(),
                AskError::Credential(name.to_owned())
            );
        }
    }

    #[test]
    fn an_ask_is_read_back_as_it_was_written() {
        let ask = Ask {
            route: Some("httproute/shop/orders".to_owned()),
            path: Some("/a".to_owned()),
            status: Some(Status::Class(5)),
            client: Some("10.0.0.0/8".to_owned()),
            show_headers: vec!["X-Tenant".to_owned()],
            show_query: vec!["page".to_owned()],
            max_per_second: 7,
            for_seconds: 60,
        };
        let line = serde_json::to_string(&ask).unwrap();
        assert!(!line.contains('\n') && line.contains(r#""status":"5xx""#));
        assert_eq!(serde_json::from_str::<Ask>(&line).unwrap(), ask);
        assert!(
            serde_json::from_str::<Ask>(r#"{"max_per_second":1,"for_seconds":1,"more":1}"#)
                .is_err()
        );
    }
}
