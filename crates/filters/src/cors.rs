//! CORS: which origins' pages may read a rule's answers, and what a browser is told of it
//! (Gateway API's `HTTPCORSFilter`; 03 §5 in the docs).
//!
//! A [`Cors`] is a rule's, checked and made once: its origins ready to be compared, and the
//! value of every header it answers with ready to be sent. It decides nothing about a
//! request but whether its origin is one it allows: CORS refuses no request, it tells a
//! browser whether a page may read the answer. What makes a request a preflight, and which
//! answer gets which header, is the request core's to say with what this hands it.
//!
//! **An origin is compared, never interpreted.** A browser writes its page's origin as
//! `scheme://host[:port]`, in lower case, the port left out where it is the scheme's own
//! (the HTML standard's serialisation of an origin). A rule's origins are held to that one
//! spelling when they are checked, so a request's is read into the same three parts and
//! compared part by part: a port equal to its scheme's own is the one thing read as absent,
//! and anything else that is not that spelling — upper case, a path, a userinfo — is an
//! origin no rule lists.

use crate::redirect::Scheme;
use http::{HeaderName, HeaderValue, Method};

/// The most origins a rule may list: Gateway API's bound.
pub const MOST_ORIGINS: usize = 64;

/// The most methods a rule may list: Gateway API's bound.
pub const MOST_METHODS: usize = 9;

/// The most headers a rule may list, to allow and to expose alike: Gateway API's bound.
pub const MOST_HEADERS: usize = 64;

/// What every header CORS answers with starts with, in lower case as a [`HeaderName`] is.
const PREFIX: &str = "access-control-";

/// Whether a response header is one CORS speaks with (`Access-Control-…`): on a rule with
/// CORS these are the rule's to send and nobody else's, neither its backend's nor its own
/// header changes'.
#[must_use]
pub fn owns(name: &HeaderName) -> bool {
    owns_name(name.as_str().as_bytes())
}

/// [`owns`], for a field's name as it came over the wire, in whatever case.
#[must_use]
pub fn owns_name(name: &[u8]) -> bool {
    name.get(..PREFIX.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(PREFIX.as_bytes()))
}

/// A rule's CORS, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cors {
    origins: Origins,
    credentials: bool,
    methods: List,
    headers: List,
    expose: Option<HeaderValue>,
    max_age: HeaderValue,
}

/// The origins a rule allows.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Origins {
    /// Every origin: `*`.
    Any,
    /// These: every one in its parts, and those that are one origin each as they are
    /// written too, which is how a browser writes them.
    Listed {
        spelt: Box<[Box<[u8]>]>,
        parts: Box<[Listed]>,
    },
}

/// One origin a rule lists, or the origins one wildcard stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Listed {
    scheme: Scheme,
    host: Host,
    /// The port, where it is not the scheme's own.
    port: Option<u16>,
}

/// The hosts an origin a rule lists is for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Host {
    /// This one.
    Exact(Box<str>),
    /// Every host under this name, which starts with its dot: `.example.com` for
    /// `*.example.com`, any number of labels to its left.
    Under(Box<str>),
    /// Every host: `*`.
    Any,
}

/// The methods or the headers a rule allows.
#[derive(Debug, Clone, PartialEq, Eq)]
enum List {
    /// None stated: no header says any.
    Nothing,
    /// These, joined once.
    These(HeaderValue),
    /// All: `*`.
    Asked,
}

/// What `Access-Control-Allow-Origin` says to a request whose origin is allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedOrigin {
    /// `*`: the rule allows every origin and no credentials, so its answer is the same
    /// whoever asks, and a cache may give it to anyone (the Fetch standard's advice).
    Any,
    /// The request's own origin, byte for byte. Such an answer depends on who asked:
    /// [`Cors::varies`].
    Same,
}

/// What a preflight's answer says of the methods, or of the headers, its rule allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Granted<'a> {
    /// Nothing: the rule lists none, and the header is left out.
    Nothing,
    /// The rule's list, as it states it. Whether what the preflight asks for is on it is
    /// the browser's to judge, as Gateway API has it.
    These(&'a HeaderValue),
    /// What the preflight itself asks for, where it asks, in place of `*`: a browser does
    /// not take `*` to cover `Authorization`, nor to mean anything on a request with
    /// credentials.
    Asked,
}

impl Cors {
    /// A rule's CORS: the origins it allows, the methods and headers a preflight is told
    /// of, the headers of its answers a page may read, whether credentials may come with a
    /// request, and for how many seconds a browser may keep a preflight's answer.
    ///
    /// # Errors
    ///
    /// Returns a [`CorsError`] for a list longer than its bound; an origin that is neither
    /// `*` nor `http(s)://host[:port]` in its one spelling (lower case, the host a DNS name
    /// or an IPv4 address, or one of those after `*.`, or `*`; the port left out where it
    /// is the scheme's own); a method or a header that is not a token, a method in lower
    /// case; a `*` beside others among the origins, the methods or the headers to allow;
    /// or a time of 0.
    pub fn new<'a>(
        origins: impl IntoIterator<Item = &'a str>,
        methods: impl IntoIterator<Item = &'a str>,
        headers: impl IntoIterator<Item = &'a str>,
        expose: impl IntoIterator<Item = &'a str>,
        credentials: bool,
        max_age: u32,
    ) -> Result<Self, CorsError> {
        let origins: Vec<&str> = origins.into_iter().collect();
        let origins = if origins.contains(&"*") {
            alone("allow_origins", origins.len())?;
            Origins::Any
        } else {
            bounded("allow_origins", origins.len(), MOST_ORIGINS)?;
            let parts: Box<[Listed]> = origins
                .iter()
                .map(|origin| listed(origin).ok_or_else(|| CorsError::Origin((*origin).into())))
                .collect::<Result<_, _>>()?;
            let spelt = origins
                .iter()
                .zip(&parts)
                .filter(|(_, listed)| matches!(listed.host, Host::Exact(_)))
                .map(|(origin, _)| origin.as_bytes().into())
                .collect();
            Origins::Listed { spelt, parts }
        };

        let methods: Vec<&str> = methods.into_iter().collect();
        let methods = if methods.contains(&"*") {
            alone("allow_methods", methods.len())?;
            List::Asked
        } else {
            bounded("allow_methods", methods.len(), MOST_METHODS)?;
            for method in &methods {
                // Any token is a method to the `http` crate; one in lower case would be a
                // method of its own that no request has.
                if Method::from_bytes(method.as_bytes()).is_err()
                    || method.bytes().any(|byte| byte.is_ascii_lowercase())
                {
                    return Err(CorsError::Method((*method).to_owned()));
                }
            }
            joined(methods.into_iter())?
        };

        let headers: Vec<&str> = headers.into_iter().collect();
        let headers = if headers.contains(&"*") {
            alone("allow_headers", headers.len())?;
            List::Asked
        } else {
            bounded("allow_headers", headers.len(), MOST_HEADERS)?;
            joined(names(&headers)?.iter().map(HeaderName::as_str))?
        };

        // A `*` here may stand beside names, as Gateway API lets it; with credentials a
        // browser takes it for a header called `*`, and the gateway "cannot use" it, so it
        // is left out.
        let expose: Vec<&str> = expose.into_iter().collect();
        bounded("expose_headers", expose.len(), MOST_HEADERS)?;
        let all = expose.contains(&"*");
        let named: Vec<&str> = expose.into_iter().filter(|name| *name != "*").collect();
        let named = names(&named)?;
        let expose = (all && !credentials)
            .then_some("*")
            .into_iter()
            .chain(named.iter().map(HeaderName::as_str));
        let expose = match joined(expose)? {
            List::These(value) => Some(value),
            List::Nothing | List::Asked => None,
        };

        if max_age == 0 {
            return Err(CorsError::MaxAge);
        }
        Ok(Self {
            origins,
            credentials,
            methods,
            headers,
            expose,
            max_age: HeaderValue::from(max_age),
        })
    }

    /// Whether a request's origin, its one `Origin` field's value, is one the rule allows,
    /// and what `Access-Control-Allow-Origin` then says. At most two comparisons for each
    /// origin the rule lists, the first of its bytes as written; nothing is allocated.
    #[must_use]
    pub fn origin(&self, origin: &[u8]) -> Option<AllowedOrigin> {
        match &self.origins {
            Origins::Any if self.credentials => Some(AllowedOrigin::Same),
            Origins::Any => Some(AllowedOrigin::Any),
            Origins::Listed { spelt, parts } => {
                // A browser writes an origin as a rule does, so most that a rule lists are
                // found as they are written, without being read: a comparison of bytes
                // each, where reading one costs some 400 instructions.
                if spelt.iter().any(|spelt| **spelt == *origin) {
                    return Some(AllowedOrigin::Same);
                }
                let asked = read(origin)?;
                parts
                    .iter()
                    .any(|listed| listed.takes(&asked))
                    .then_some(AllowedOrigin::Same)
            }
        }
    }

    /// Whether the rule's answers depend on the origin asking, and so say `Vary: Origin`,
    /// every one of them, allowed or not: all but those of a rule that allows every origin
    /// and no credentials, which answers `*` to all.
    #[must_use]
    pub fn varies(&self) -> bool {
        !(matches!(self.origins, Origins::Any) && !self.credentials)
    }

    /// Whether a request may come with credentials: `Access-Control-Allow-Credentials:
    /// true` on an allowed origin's answers, and no such header otherwise.
    #[must_use]
    pub fn credentials(&self) -> bool {
        self.credentials
    }

    /// What a preflight is told of the methods allowed (`Access-Control-Allow-Methods`).
    #[must_use]
    pub fn methods(&self) -> Granted<'_> {
        self.methods.granted()
    }

    /// What a preflight is told of the headers allowed (`Access-Control-Allow-Headers`).
    #[must_use]
    pub fn headers(&self) -> Granted<'_> {
        self.headers.granted()
    }

    /// The headers of an answer a page may read beyond those it always may
    /// (`Access-Control-Expose-Headers`), if the rule names any.
    #[must_use]
    pub fn expose(&self) -> Option<&HeaderValue> {
        self.expose.as_ref()
    }

    /// For how many seconds a browser may keep a preflight's answer
    /// (`Access-Control-Max-Age`).
    #[must_use]
    pub fn max_age(&self) -> &HeaderValue {
        &self.max_age
    }
}

impl List {
    fn granted(&self) -> Granted<'_> {
        match self {
            Self::Nothing => Granted::Nothing,
            Self::These(value) => Granted::These(value),
            Self::Asked => Granted::Asked,
        }
    }
}

impl Listed {
    fn takes(&self, asked: &Asked<'_>) -> bool {
        self.scheme == asked.scheme
            && self.port == asked.port
            && match &self.host {
                Host::Exact(host) => host.as_bytes() == asked.host,
                // The name starts with its dot, so neither `evilexample.com` nor
                // `example.com` itself is under `.example.com`; and a host that ends with
                // it has something before the dot, having no empty label.
                Host::Under(name) => asked.host.ends_with(name.as_bytes()),
                Host::Any => true,
            }
    }
}

/// A request's origin, read.
struct Asked<'a> {
    scheme: Scheme,
    /// A host in the spelling a rule's is held to.
    host: &'a [u8],
    /// The port, where it is not the scheme's own.
    port: Option<u16>,
}

/// A request's origin in its three parts, or nothing for one that is not spelt as a browser
/// spells one.
fn read(origin: &[u8]) -> Option<Asked<'_>> {
    let (scheme, rest) = if let Some(rest) = origin.strip_prefix(b"https://") {
        (Scheme::Https, rest)
    } else {
        (Scheme::Http, origin.strip_prefix(b"http://")?)
    };
    let (host, port) = match rest.iter().position(|byte| *byte == b':') {
        Some(colon) => {
            let (host, port) = rest.split_at_checked(colon)?;
            (host, Some(port_of(port.get(1..)?)?))
        }
        None => (rest, None),
    };
    is_host(host).then_some(Asked {
        scheme,
        host,
        port: port.filter(|port| *port != scheme.default_port()),
    })
}

/// A port as an origin spells one: decimal digits, no zero in front, from 1 to 65535.
fn port_of(digits: &[u8]) -> Option<u16> {
    if digits.first() == Some(&b'0') || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// A host as an origin spells one: labels of lower-case letters, digits and inner hyphens,
/// 63 bytes at most, 253 in all. An IPv4 address is such a host; an IPv6 one is not, and no
/// rule can list one (Gateway API's pattern has none).
fn is_host(host: &[u8]) -> bool {
    let label = |label: &[u8]| {
        (1..=63).contains(&label.len())
            && label
                .iter()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
            && label.first() != Some(&b'-')
            && label.last() != Some(&b'-')
    };
    host.len() <= 253 && host.split(|byte| *byte == b'.').all(label)
}

/// An origin a rule lists, or nothing for one not in its one spelling.
fn listed(origin: &str) -> Option<Listed> {
    let (scheme, rest) = if let Some(rest) = origin.strip_prefix("https://") {
        (Scheme::Https, rest)
    } else {
        (Scheme::Http, origin.strip_prefix("http://")?)
    };
    let (host, port) = match rest.split_once(':') {
        Some((host, port)) => (host, Some(port_of(port.as_bytes())?)),
        None => (rest, None),
    };
    // One spelling: the scheme's own port is the port of an origin that states none.
    if port == Some(scheme.default_port()) {
        return None;
    }
    let host = if host == "*" {
        Host::Any
    } else if let Some(name) = host.strip_prefix("*.") {
        // Kept with its dot, which is what a host under it ends with.
        is_host(name.as_bytes()).then(|| Host::Under(host.get(1..).unwrap_or_default().into()))?
    } else {
        is_host(host.as_bytes()).then(|| Host::Exact(host.into()))?
    };
    Some(Listed { scheme, host, port })
}

/// Refuses a `*` that is not alone in its list.
fn alone(list: &'static str, entries: usize) -> Result<(), CorsError> {
    if entries == 1 {
        Ok(())
    } else {
        Err(CorsError::WildcardBeside(list))
    }
}

/// Refuses a list longer than its bound.
fn bounded(list: &'static str, entries: usize, most: usize) -> Result<(), CorsError> {
    if entries <= most {
        Ok(())
    } else {
        Err(CorsError::TooMany { list, most })
    }
}

/// Header names, each checked, in the lower case a field name is sent in.
fn names(written: &[&str]) -> Result<Vec<HeaderName>, CorsError> {
    written
        .iter()
        .map(|name| {
            HeaderName::from_bytes(name.as_bytes()).map_err(|_| CorsError::Header((*name).into()))
        })
        .collect()
}

/// A list's value: its entries joined by `, `, or nothing for none.
fn joined<'a>(entries: impl Iterator<Item = &'a str>) -> Result<List, CorsError> {
    let value = entries.collect::<Vec<_>>().join(", ");
    if value.is_empty() {
        return Ok(List::Nothing);
    }
    // Tokens, commas and spaces: all of them characters a field value may hold.
    HeaderValue::try_from(value.as_str())
        .map(List::These)
        .map_err(|_| CorsError::Header(value))
}

/// Why a rule's CORS was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CorsError {
    /// A list longer than its bound.
    #[error("cors {list}: at most {most}")]
    TooMany {
        /// Which list.
        list: &'static str,
        /// Its bound.
        most: usize,
    },
    /// A `*` with other entries beside it, which it already takes in.
    #[error("cors {0}: `*` stands alone")]
    WildcardBeside(&'static str),
    /// An origin that is not in its one spelling.
    #[error(
        "cors origin `{0}`: `*`, or `http://` or `https://`, a host in lower case (a DNS name \
         or an IPv4 address, one of those after `*.`, or `*`) and a port unless it is the \
         scheme's own"
    )]
    Origin(String),
    /// A method that is not a token in upper case.
    #[error("cors method `{0}` is not a method in upper case")]
    Method(String),
    /// A header that is not a field name.
    #[error("cors header `{0}` is not a header name")]
    Header(String),
    /// A preflight's answer kept for no time, which is what leaving CORS out says.
    #[error("cors max age 0: at least 1 second")]
    MaxAge,
}

/// Whether an origin is one a rule lists, as its spelling is described, for the fuzz target
/// to hold [`Cors::origin`] to: every way the listed origin may be written is written out
/// and compared as text, where the real one reads the request's into parts.
#[cfg(any(test, feature = "reference"))]
pub mod reference {
    /// What [`super::Cors::origin`] comes to for a rule listing `listed` alone, a valid
    /// origin other than `*`: whether `origin` is allowed.
    #[must_use]
    pub fn allows(listed: &str, origin: &[u8]) -> bool {
        let Ok(origin) = std::str::from_utf8(origin) else {
            return false;
        };
        let Some((scheme, rest)) = listed.split_once("://") else {
            return false;
        };
        let own = if scheme == "https" { ":443" } else { ":80" };
        let (host, port) = match rest.split_once(':') {
            Some((host, port)) => (host, format!(":{port}")),
            None => (rest, String::new()),
        };
        // The request's origin without its scheme and port: the port the rule states, or
        // none, which the scheme's own written out also is.
        let Some(after) = origin.strip_prefix(&format!("{scheme}://")) else {
            return false;
        };
        let asked = if port.is_empty() {
            after.strip_suffix(own).unwrap_or(after)
        } else {
            let Some(asked) = after.strip_suffix(&port) else {
                return false;
            };
            asked
        };
        let label = |label: &str| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        };
        let spelt = asked.len() <= 253 && asked.split('.').all(label);
        match host.strip_prefix('*') {
            None => asked == host,
            Some("") => spelt,
            Some(under) => spelt && asked.len() > under.len() && asked.ends_with(under),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn cors(origins: &[&str]) -> Cors {
        Cors::new(origins.iter().copied(), [], [], [], false, 5).unwrap()
    }

    fn allowed(cors: &Cors, origin: &str) -> bool {
        cors.origin(origin.as_bytes()).is_some()
    }

    fn refused(origins: &[&str]) -> CorsError {
        Cors::new(origins.iter().copied(), [], [], [], false, 5).unwrap_err()
    }

    #[test]
    fn an_origin_listed_is_allowed_and_no_other() {
        let cors = cors(&["https://app.example", "http://localhost:3000"]);
        assert_eq!(
            cors.origin(b"https://app.example"),
            Some(AllowedOrigin::Same)
        );
        assert!(allowed(&cors, "http://localhost:3000"));
        for other in [
            "https://evil.example",
            "http://app.example",
            "https://app.example:8443",
            "http://localhost",
            "http://localhost:3001",
            "https://app.example.evil.example",
            "https://sub.app.example",
            "null",
            "",
        ] {
            assert!(!allowed(&cors, other), "{other}");
        }
    }

    /// The spec's "port `80` is assumed for `http` … and port `443` … for `https`".
    #[test]
    fn a_scheme_s_own_port_written_out_is_the_origin_without_it() {
        let cors = cors(&["https://app.example", "http://app.example"]);
        assert!(allowed(&cors, "https://app.example:443"));
        assert!(allowed(&cors, "http://app.example:80"));
        // Each scheme's own, not the other's.
        let secure = self::cors(&["https://app.example"]);
        assert!(!allowed(&secure, "https://app.example:80"));
        assert!(!allowed(&secure, "http://app.example:443"));
    }

    #[test]
    fn an_origin_not_spelt_as_a_browser_spells_one_is_not_allowed() {
        let cors = cors(&["https://app.example", "https://*.corp.example"]);
        for odd in [
            "HTTPS://app.example",
            "https://APP.example",
            "https://app.example/",
            "https://app.example/path",
            "https://app.example:",
            "https://app.example:0443",
            "https://app.example:443:443",
            "https://app.example:65536",
            "https://app.example:4a3",
            "https://user@a.corp.example",
            "https://a.corp.example#x",
            "https://a..corp.example",
            "https://.corp.example",
            "https://-a.corp.example",
            "https://a b.corp.example",
            " https://app.example",
            "https://app.example ",
            "https://",
            "https:/app.example",
            "ftp://app.example",
        ] {
            assert!(!allowed(&cors, odd), "{odd}");
        }
    }

    /// Gateway API's wildcard: any number of labels to the left, and the conformance test's
    /// `https://xpto.www.bar.com` under `https://*.bar.com`.
    #[test]
    fn a_wildcard_takes_every_host_under_its_name_and_only_those() {
        let cors = cors(&["https://*.bar.com", "http://*.dev.example:8080"]);
        for under in [
            "https://www.bar.com",
            "https://xpto.www.bar.com",
            "https://a.bar.com:443",
            "http://x.dev.example:8080",
        ] {
            assert!(allowed(&cors, under), "{under}");
        }
        for other in [
            "https://bar.com",
            "https://evilbar.com",
            "https://www.bar.com.evil.example",
            "http://www.bar.com",
            "https://www.bar.com:8443",
            "http://x.dev.example",
            "http://x.dev.example:8081",
            // As the rule writes it, a wildcard is no origin a request has.
            "https://*.bar.com",
            "http://*.dev.example:8080",
        ] {
            assert!(!allowed(&cors, other), "{other}");
        }
    }

    #[test]
    fn a_host_of_a_wildcard_alone_takes_every_host_of_its_scheme_and_port() {
        let cors = cors(&["https://*", "http://*:8080"]);
        assert!(allowed(&cors, "https://anything.example"));
        assert!(allowed(&cors, "https://192.0.2.7"));
        assert!(allowed(&cors, "http://localhost:8080"));
        assert!(!allowed(&cors, "http://anything.example"));
        assert!(!allowed(&cors, "https://anything.example:8443"));
        assert!(!allowed(&cors, "https://[2001:db8::1]"));
        assert!(!allowed(&cors, "https://*"));
        assert!(!allowed(&cors, "null"));
    }

    #[test]
    fn every_origin_is_told_a_wildcard_unless_credentials_are_allowed() {
        let open = Cors::new(["*"], [], [], [], false, 5).unwrap();
        for origin in ["https://a.example", "null", "anything at all"] {
            assert_eq!(open.origin(origin.as_bytes()), Some(AllowedOrigin::Any));
        }
        assert!(!open.varies());
        // With credentials a browser takes no `*`: the request's own, which varies.
        let credentialed = Cors::new(["*"], [], [], [], true, 5).unwrap();
        assert_eq!(
            credentialed.origin(b"https://a.example"),
            Some(AllowedOrigin::Same)
        );
        assert!(credentialed.varies());
        assert!(credentialed.credentials());
        // And a rule that lists its origins varies whether it allows this one or not.
        assert!(cors(&["https://a.example"]).varies());
        assert!(cors(&[]).varies());
    }

    #[test]
    fn a_rule_that_lists_no_origin_allows_none() {
        let cors = cors(&[]);
        assert!(!allowed(&cors, "https://a.example"));
        assert!(!allowed(&cors, "null"));
    }

    #[test]
    fn an_origin_is_held_to_its_one_spelling() {
        for bad in [
            "app.example",
            "https://",
            "https://App.example",
            "HTTPS://app.example",
            "https://app.example/",
            "https://app.example:443",
            "http://app.example:80",
            "https://app.example:0",
            "https://app.example:08443",
            "https://app.example:65536",
            "https://app.example.",
            "https://*.",
            "https://*.*.example",
            "https://a.*.example",
            "https://*example.com",
            "https://ex*ample.com",
            "https://[::1]",
            "ftp://app.example",
            "null",
            "",
        ] {
            assert_eq!(refused(&[bad]), CorsError::Origin(bad.into()), "{bad}");
        }
        // The other scheme's port is a port like any other.
        assert!(allowed(
            &cors(&["https://app.example:80"]),
            "https://app.example:80"
        ));
    }

    #[test]
    fn a_wildcard_stands_alone_in_its_list() {
        assert_eq!(
            refused(&["*", "https://a.example"]),
            CorsError::WildcardBeside("allow_origins")
        );
        assert_eq!(
            Cors::new([], ["*", "GET"], [], [], false, 5).unwrap_err(),
            CorsError::WildcardBeside("allow_methods")
        );
        assert_eq!(
            Cors::new([], [], ["x-a", "*"], [], false, 5).unwrap_err(),
            CorsError::WildcardBeside("allow_headers")
        );
    }

    fn over(list: &[String]) -> Vec<&str> {
        list.iter().map(String::as_str).collect()
    }

    #[test]
    fn each_list_has_its_bound() {
        let origins: Vec<String> = (0..=MOST_ORIGINS)
            .map(|n| format!("https://a{n}.example"))
            .collect();
        assert!(Cors::new(over(&origins[..MOST_ORIGINS]), [], [], [], false, 5).is_ok());
        assert_eq!(
            Cors::new(over(&origins), [], [], [], false, 5).unwrap_err(),
            CorsError::TooMany {
                list: "allow_origins",
                most: MOST_ORIGINS
            }
        );
        let methods: Vec<String> = (0..=MOST_METHODS).map(|n| format!("M{n}")).collect();
        assert!(Cors::new([], over(&methods[..MOST_METHODS]), [], [], false, 5).is_ok());
        assert_eq!(
            Cors::new([], over(&methods), [], [], false, 5).unwrap_err(),
            CorsError::TooMany {
                list: "allow_methods",
                most: MOST_METHODS
            }
        );
        let headers: Vec<String> = (0..=MOST_HEADERS).map(|n| format!("x-{n}")).collect();
        assert!(Cors::new([], [], over(&headers[..MOST_HEADERS]), [], false, 5).is_ok());
        assert_eq!(
            Cors::new([], [], over(&headers), [], false, 5).unwrap_err(),
            CorsError::TooMany {
                list: "allow_headers",
                most: MOST_HEADERS
            }
        );
        assert!(Cors::new([], [], [], over(&headers[..MOST_HEADERS]), false, 5).is_ok());
        assert_eq!(
            Cors::new([], [], [], over(&headers), false, 5).unwrap_err(),
            CorsError::TooMany {
                list: "expose_headers",
                most: MOST_HEADERS
            }
        );
    }

    /// The conformance test's first case: `GET, OPTIONS`, `x-header-1, x-header-2`,
    /// `x-header-3, x-header-4` and `3600`.
    #[test]
    fn the_lists_are_answered_as_they_are_stated() {
        let cors = Cors::new(
            ["https://www.foo.com"],
            ["GET", "OPTIONS"],
            ["x-header-1", "X-Header-2"],
            ["x-header-3", "x-header-4"],
            true,
            3600,
        )
        .unwrap();
        assert_eq!(
            cors.methods(),
            Granted::These(&HeaderValue::from_static("GET, OPTIONS"))
        );
        // Names are sent in lower case, whatever case they are written in.
        assert_eq!(
            cors.headers(),
            Granted::These(&HeaderValue::from_static("x-header-1, x-header-2"))
        );
        assert_eq!(
            cors.expose(),
            Some(&HeaderValue::from_static("x-header-3, x-header-4"))
        );
        assert_eq!(cors.max_age(), "3600");
    }

    #[test]
    fn a_list_not_stated_says_nothing_and_a_wildcard_what_is_asked() {
        let bare = cors(&[]);
        assert_eq!(bare.methods(), Granted::Nothing);
        assert_eq!(bare.headers(), Granted::Nothing);
        assert_eq!(bare.expose(), None);
        assert!(!bare.credentials());
        let all = Cors::new([], ["*"], ["*"], [], true, 5).unwrap();
        assert_eq!(all.methods(), Granted::Asked);
        assert_eq!(all.headers(), Granted::Asked);
    }

    /// Gateway API: with credentials "the gateway cannot use the `*`" to expose headers.
    #[test]
    fn exposing_every_header_is_said_only_without_credentials() {
        let expose = |list: &[&str], credentials| {
            Cors::new([], [], [], list.iter().copied(), credentials, 5)
                .unwrap()
                .expose()
                .cloned()
        };
        assert_eq!(expose(&["*"], false), Some(HeaderValue::from_static("*")));
        assert_eq!(
            expose(&["*", "x-total"], false),
            Some(HeaderValue::from_static("*, x-total"))
        );
        assert_eq!(expose(&["*"], true), None);
        assert_eq!(
            expose(&["x-total", "*"], true),
            Some(HeaderValue::from_static("x-total"))
        );
    }

    #[test]
    fn methods_and_headers_are_tokens() {
        for bad in ["get", "Get", "GE T", "", "GET,PUT"] {
            assert_eq!(
                Cors::new([], [bad], [], [], false, 5).unwrap_err(),
                CorsError::Method(bad.into()),
                "{bad}"
            );
        }
        // A method beyond the nine is one all the same.
        assert!(Cors::new([], ["PROPFIND"], [], [], false, 5).is_ok());
        for bad in ["x a", "", "x-a,x-b", "x:a"] {
            assert_eq!(
                Cors::new([], [], [bad], [], false, 5).unwrap_err(),
                CorsError::Header(bad.into()),
                "{bad}"
            );
            assert_eq!(
                Cors::new([], [], [], [bad], false, 5).unwrap_err(),
                CorsError::Header(bad.into()),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_preflight_s_answer_is_kept_for_a_second_at_least() {
        assert_eq!(
            Cors::new([], [], [], [], false, 0).unwrap_err(),
            CorsError::MaxAge
        );
        assert_eq!(Cors::new([], [], [], [], false, 1).unwrap().max_age(), "1");
    }

    #[test]
    fn the_headers_cors_speaks_with_are_its_own() {
        use http::header;
        for name in [
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            header::ACCESS_CONTROL_ALLOW_METHODS,
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderName::from_static("access-control-allow-private-network"),
        ] {
            assert!(owns(&name), "{name}");
        }
        // As a field's name comes over the wire, in any case, and no shorter.
        assert!(owns_name(b"Access-Control-Allow-Origin"));
        assert!(owns_name(b"ACCESS-CONTROL-MAX-AGE"));
        assert!(owns_name(b"access-control-"));
        assert!(!owns_name(b"access-control"));
        assert!(!owns_name(b"x-access-control-allow-origin"));
        assert!(!owns_name(b""));
        for name in [
            header::VARY,
            header::ORIGIN,
            header::CONTENT_TYPE,
            header::ACCEPT,
            HeaderName::from_static("access-token"),
            HeaderName::from_static("x-access-control-allow-origin"),
        ] {
            assert!(!owns(&name), "{name}");
        }
    }

    fn label() -> impl Strategy<Value = String> {
        "[a-z0-9]([a-z0-9-]{0,8}[a-z0-9])?"
    }

    fn host() -> impl Strategy<Value = String> {
        prop::collection::vec(label(), 1..4).prop_map(|labels| labels.join("."))
    }

    fn scheme() -> impl Strategy<Value = &'static str> {
        prop_oneof![Just("http"), Just("https")]
    }

    /// An origin a rule may list, other than `*`: exact, under a name, or any host.
    fn listed_origin() -> impl Strategy<Value = String> {
        let host = prop_oneof![
            host(),
            host().prop_map(|name| format!("*.{name}")),
            Just("*".to_owned()),
        ];
        (scheme(), host, prop::option::of(1_u16..=u16::MAX)).prop_filter_map(
            "a scheme's own port is not written",
            |(scheme, host, port)| {
                let own = if scheme == "https" { 443 } else { 80 };
                match port {
                    Some(port) if port == own => None,
                    Some(port) => Some(format!("{scheme}://{host}:{port}")),
                    None => Some(format!("{scheme}://{host}")),
                }
            },
        )
    }

    /// A request's origin near one a rule lists: the same, a host under it, or one of them
    /// with something changed.
    fn near(listed: &str) -> impl Strategy<Value = String> + use<> {
        let listed = listed.to_owned();
        (
            host(),
            0_usize..8,
            prop::option::of(prop_oneof![Just(80_u16), Just(443), 1..=u16::MAX]),
            "[ -~]{0,3}",
        )
            .prop_map(move |(labels, change, port, noise)| {
                let filled = listed.replacen('*', &labels, 1);
                match change {
                    0 | 1 => filled,
                    2 => format!("{filled}{noise}"),
                    3 => filled.replacen("://", &format!("://{labels}"), 1),
                    4 => filled.replacen("https", "http", 1),
                    5 => match port {
                        Some(port) => format!("{filled}:{port}"),
                        None => filled,
                    },
                    6 => filled.to_ascii_uppercase(),
                    _ => listed.replacen("*.", "", 1),
                }
            })
    }

    proptest! {
        /// The matcher and its description agree on every origin near a listed one, the
        /// cases it must allow and those it must not alike.
        #[test]
        fn an_origin_is_allowed_exactly_where_its_spelling_says(
            (listed, origin) in listed_origin().prop_flat_map(|listed| {
                let origin = near(&listed);
                (Just(listed), origin)
            })
        ) {
            let cors = cors(&[listed.as_str()]);
            prop_assert_eq!(
                allowed(&cors, &origin),
                reference::allows(&listed, origin.as_bytes()),
                "{} asked of {}", origin, listed
            );
        }

        /// Whatever a client sends as its origin is read without a panic, and nothing but
        /// printable ASCII in an origin's shape is ever allowed.
        #[test]
        fn any_bytes_are_read(listed in listed_origin(), origin in prop::collection::vec(any::<u8>(), 0..64)) {
            let cors = cors(&[listed.as_str()]);
            let allowed = cors.origin(&origin).is_some();
            prop_assert_eq!(allowed, reference::allows(&listed, &origin));
            if allowed {
                prop_assert!(origin.iter().all(|byte| byte.is_ascii_graphic()));
            }
        }

        /// A listed origin allows itself, and with its scheme's own port written out.
        #[test]
        fn a_listed_origin_allows_itself(scheme in scheme(), host in host()) {
            let origin = format!("{scheme}://{host}");
            let cors = cors(&[origin.as_str()]);
            let own = if scheme == "https" { 443 } else { 80 };
            prop_assert!(allowed(&cors, &origin));
            prop_assert!(allowed(&cors, &format!("{origin}:{own}")), "{}", origin);
        }
    }
}
