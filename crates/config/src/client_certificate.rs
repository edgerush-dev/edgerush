//! A rule's client certificate ([03 §5](../../../docs/03-data-plane.md)): the names a
//! client may have for its requests to go on, and the matching of a client's name against
//! them.
//!
//! Which authorities vouch for a client is its port's alone, checked at the handshake; a
//! rule names only whom it takes among the clients its port verified. A client is one name,
//! its certificate's first URI SAN, else its first DNS SAN, read once a connection; a
//! certificate of neither has no name, and passes only a rule that lists none.

use serde::{Deserialize, Serialize};

/// The most names a rule may list.
pub const MOST_CERTIFICATE_NAMES: usize = 64;

/// The longest name a client may have, SPIFFE's longest ID: a longer one is no name.
pub const LONGEST_CLIENT_NAME: usize = 2048;

/// The longest host name.
const LONGEST_HOST_NAME: usize = 253;

/// A name a rule takes a client of.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CertificateName {
    /// A DNS name, as Gateway API writes a hostname: lower case, exact, or with a leftmost
    /// `*.` that takes one label or more before the rest, never the rest itself. Compared
    /// with a client's name with case ignored. At most 253 bytes.
    Hostname(String),
    /// A URI, with a scheme and an authority (`scheme://authority...`), compared byte for
    /// byte. At most 2,048 bytes.
    Uri(String),
    /// The start of URIs: a scheme, `://`, an authority and whole path segments, ending in
    /// `/`, none of its segments empty, `.` or `..`, and no `%`, `?` or `#` in it. It takes a
    /// URI that starts with it and goes on with one or more segments, none empty, `.` or
    /// `..`, and no `%`, `?` or `#`: a URI with those never matches a prefix, but may match
    /// a `uri` byte for byte. At most 2,048 bytes.
    UriPrefix(String),
}

/// A rule's client certificate: whom its requests' connections must have shown a
/// certificate of, verified by their port's validation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ClientCertificateAuth {
    /// The names it takes: a client whose name is one of them passes. A client's name is
    /// its certificate's first URI SAN, else its first DNS SAN, if that is 1 to 2,048 bytes
    /// of visible ASCII; a certificate whose first such SAN is not has no name. Left out,
    /// any certificate its port verified passes, one of no name too. 1 to 64 when given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(length(min = 1, max = crate::client_certificate::MOST_CERTIFICATE_NAMES))
    )]
    pub names: Option<Vec<CertificateName>>,
}

/// The name a client's certificate gives it: its first URI SAN, else its first DNS SAN.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ClientName {
    /// A URI SAN.
    Uri(Box<str>),
    /// A DNS SAN.
    Dns(Box<str>),
}

impl ClientName {
    /// The name as the certificate states it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Uri(name) | Self::Dns(name) => name,
        }
    }

    /// Whether `name` can be a client's name: 1 to 2,048 bytes of visible ASCII.
    #[must_use]
    pub fn is_readable(name: &[u8]) -> bool {
        (1..=LONGEST_CLIENT_NAME).contains(&name.len()) && name.iter().all(u8::is_ascii_graphic)
    }
}

/// The names a rule takes, checked: none, for any certificate its port verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledClientCertificate {
    names: Option<Box<[Taken]>>,
}

/// A name taken, as it is matched.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Taken {
    /// A DNS name, exactly, case ignored.
    Host(Box<str>),
    /// DNS names of one label or more before this, which starts with its `.`, case ignored.
    Below(Box<str>),
    /// A URI, byte for byte.
    Uri(Box<str>),
    /// URIs that start with this and go on with whole segments.
    UriPrefix(Box<str>),
}

impl CompiledClientCertificate {
    /// Whether a client of `name`, its certificate verified, passes: always where no names
    /// are listed, and otherwise where its name is one of them.
    #[must_use]
    pub fn takes(&self, name: Option<&ClientName>) -> bool {
        let Some(names) = &self.names else {
            return true;
        };
        let Some(name) = name else {
            return false;
        };
        names.iter().any(|taken| taken.takes(name))
    }

    /// Whether it takes any certificate its port verified, listing no names.
    #[must_use]
    pub fn takes_any(&self) -> bool {
        self.names.is_none()
    }

    /// How many names it lists.
    #[must_use]
    pub fn len(&self) -> usize {
        self.names.as_ref().map_or(0, |names| names.len())
    }

    /// Whether it lists none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Taken {
    fn takes(&self, name: &ClientName) -> bool {
        match (self, name) {
            (Self::Host(host), ClientName::Dns(name)) => host.eq_ignore_ascii_case(name),
            (Self::Below(rest), ClientName::Dns(name)) => is_below(name, rest),
            (Self::Uri(uri), ClientName::Uri(name)) => **uri == **name,
            (Self::UriPrefix(prefix), ClientName::Uri(name)) => {
                name.strip_prefix(&**prefix).is_some_and(is_whole_segments)
            }
            _ => false,
        }
    }
}

/// Whether `name` is one label or more before `rest`, which starts with its `.`, case
/// ignored: never `rest` itself, and no empty label.
fn is_below(name: &str, rest: &str) -> bool {
    let Some(before) = name.len().checked_sub(rest.len()) else {
        return false;
    };
    before > 0
        && name.is_char_boundary(before)
        && name[before..].eq_ignore_ascii_case(rest)
        && name[..before].split('.').all(|label| !label.is_empty())
}

/// Whether `rest` is one or more path segments, none empty, `.` or `..`, holding no `%`,
/// `?` or `#`: what may follow a URI prefix.
fn is_whole_segments(rest: &str) -> bool {
    !rest.bytes().any(|b| matches!(b, b'%' | b'?' | b'#'))
        && rest
            .split('/')
            .all(|segment| !matches!(segment, "" | "." | ".."))
}

/// Why `name` cannot be listed, if it cannot.
#[must_use]
pub fn certificate_name_fault(name: &CertificateName) -> Option<&'static str> {
    match name {
        CertificateName::Hostname(host) => hostname_fault(host),
        CertificateName::Uri(uri) => uri_fault(uri),
        CertificateName::UriPrefix(prefix) => uri_fault(prefix).or_else(|| prefix_fault(prefix)),
    }
}

fn hostname_fault(host: &str) -> Option<&'static str> {
    let base = host.strip_prefix("*.").unwrap_or(host);
    if host.len() > LONGEST_HOST_NAME {
        return Some("a hostname of more than 253 bytes");
    }
    if !crate::compile::is_host_name(base) || base.bytes().any(|b| b.is_ascii_uppercase()) {
        return Some(
            "not a hostname as Gateway API writes one: lower-case labels of letters, digits \
             and hyphens, a leftmost `*.` at most",
        );
    }
    None
}

fn uri_fault(uri: &str) -> Option<&'static str> {
    if uri.len() > LONGEST_CLIENT_NAME {
        return Some("a URI of more than 2,048 bytes, longer than any client's name");
    }
    let authority = uri
        .split_once("://")
        .map(|(_, after)| after.split('/').next().unwrap_or_default());
    if !crate::compile::is_uri(uri) || authority.is_none_or(str::is_empty) {
        return Some("not a URI with a scheme and an authority");
    }
    None
}

fn prefix_fault(prefix: &str) -> Option<&'static str> {
    if !prefix.ends_with('/') {
        return Some("a URI prefix that does not end in `/`");
    }
    if prefix.bytes().any(|b| matches!(b, b'%' | b'?' | b'#')) {
        return Some("a URI prefix holding `%`, `?` or `#`");
    }
    // The authority, and what follows it up to the last `/`.
    let after = prefix
        .split_once("://")
        .map_or("", |(_, after)| after)
        .trim_end_matches('/');
    let path = after.split_once('/').map_or("", |(_, path)| path);
    if !path.is_empty() && !is_whole_segments(path) {
        return Some("a URI prefix with an empty, `.` or `..` segment");
    }
    // `trim_end_matches` takes every last `/`: two of them are an empty segment.
    if prefix.ends_with("//") && !prefix.ends_with("://") {
        return Some("a URI prefix with an empty, `.` or `..` segment");
    }
    None
}

/// The names `names` lists, checked, every fault pushed to `faults` with the name.
pub(crate) fn compile_names(
    names: Option<&[CertificateName]>,
    faults: &mut Vec<NameFault>,
) -> CompiledClientCertificate {
    let Some(names) = names else {
        return CompiledClientCertificate { names: None };
    };
    if names.is_empty() {
        faults.push(NameFault::Empty);
    }
    if names.len() > MOST_CERTIFICATE_NAMES {
        faults.push(NameFault::TooMany(names.len()));
    }
    let mut taken = Vec::with_capacity(names.len());
    for name in names {
        if let Some(why) = certificate_name_fault(name) {
            faults.push(NameFault::Name {
                name: name_text(name).to_owned(),
                why,
            });
            continue;
        }
        taken.push(match name {
            CertificateName::Hostname(host) => match host.strip_prefix('*') {
                Some(rest) => Taken::Below(rest.into()),
                None => Taken::Host(host.as_str().into()),
            },
            CertificateName::Uri(uri) => Taken::Uri(uri.as_str().into()),
            CertificateName::UriPrefix(prefix) => Taken::UriPrefix(prefix.as_str().into()),
        });
    }
    CompiledClientCertificate {
        names: Some(taken.into()),
    }
}

fn name_text(name: &CertificateName) -> &str {
    match name {
        CertificateName::Hostname(text)
        | CertificateName::Uri(text)
        | CertificateName::UriPrefix(text) => text,
    }
}

/// What is wrong with a rule's names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NameFault {
    /// A list of none: names left out take any certificate, never an empty list.
    Empty,
    /// More than [`MOST_CERTIFICATE_NAMES`].
    TooMany(usize),
    /// A name that cannot be listed, and why.
    Name { name: String, why: &'static str },
}

#[cfg(test)]
mod tests;
