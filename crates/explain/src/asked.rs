//! A request as `edgerush explain` and `edgerush test` state it
//! ([22 §2](../../../docs/22-explain-and-test.md)): every field that changes what the core
//! does, none filled in by default, and the head it comes as — what its client would send:
//! over HTTP/1.x an origin-form target and a `Host` field, over HTTP/2 and 3 the URL's
//! scheme, host and path as `:scheme`, `:authority` and `:path`.

use edgerush_config::{ClientName, ClientValidationMode, CompiledListener, Protocol};
use edgerush_proxy::Showed;
use edgerush_proxy::head::set_protocol;
use http::header::{HOST, HeaderName, HeaderValue};
use http::request::Parts;
use http::uri::{Authority, PathAndQuery, Scheme};
use http::{Method, Request, StatusCode, Uri, Version};
use std::fmt;
use std::net::IpAddr;

/// A request to a listener of `http` or `https`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The address it came from.
    pub client: IpAddr,
    /// The HTTP version it came by.
    pub protocol: Version,
    /// Its method, as sent.
    pub method: Method,
    /// Its scheme, the listener's.
    pub scheme: Scheme,
    /// Its host, with the port if one is given.
    pub authority: Authority,
    /// Its path and query, as written.
    pub target: PathAndQuery,
    /// Its field lines, in order.
    pub headers: Vec<(HeaderName, HeaderValue)>,
    /// An extended CONNECT's `:protocol`.
    pub connect_protocol: Option<String>,
    /// The name its connection's ClientHello asked for, `Some(None)` for none: said for an
    /// `https` listener whose port listeners share, where it decides whether the request
    /// is misdirected (03 §3), and for no other.
    pub sni: Option<Option<String>>,
    /// When it is asked, in seconds since the epoch: what a rule with auth checks a token's
    /// times against (03 §5). Said only where a rule with auth is reached, which cannot be
    /// explained without it.
    pub at: Option<u64>,
    /// What its connection's client showed at the handshake (03 §5): said only where it
    /// reaches a rule asking a client certificate, which cannot be explained without it,
    /// and only to a listener that validates clients.
    pub client_certificate: Option<Shown>,
    /// What its rule's external authorization service answers it (03 §5): said where it
    /// reaches a rule that asks one, which cannot be explained without it, since nothing
    /// here asks a service.
    pub external: Option<Said>,
}

/// What an external authorization service answers a request, as a test or a flag says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// It allows, giving these headers: over HTTP, those its rule copies go on to the
    /// backend; over gRPC, each is set on the request, but the gateway's own.
    Allow(Vec<(HeaderName, HeaderValue)>),
    /// It denies, with this status, a 3xx or a 4xx, which its client is answered with.
    Deny(StatusCode),
}

impl fmt::Display for Said {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allow(given) if given.is_empty() => f.write_str("allows"),
            Self::Allow(given) => {
                f.write_str("allows, giving ")?;
                for (at, (name, value)) in given.iter().enumerate() {
                    if at > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{name}: {}", String::from_utf8_lossy(value.as_bytes()))?;
                }
                Ok(())
            }
            Self::Deny(status) => write!(f, "denies {}", status.as_u16()),
        }
    }
}

/// What an external authorization service's answer is said as, `allow` or `deny:STATUS`, a
/// 3xx or 4xx status, as a flag gives it.
pub fn external(text: &str) -> Result<Said, Invalid> {
    if text == "allow" {
        return Ok(Said::Allow(Vec::new()));
    }
    text.strip_prefix("deny:")
        .and_then(|status| status.parse::<u16>().ok())
        .and_then(denial)
        .map(Said::Deny)
        .ok_or_else(|| Invalid::External(text.to_owned()))
}

/// `status` as a service's denial: a 3xx or a 4xx.
#[must_use]
pub fn denial(status: u16) -> Option<StatusCode> {
    (300..500)
        .contains(&status)
        .then(|| StatusCode::from_u16(status).ok())
        .flatten()
}

/// What a request's client showed at its handshake, as a test says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shown {
    /// No certificate.
    None,
    /// A certificate its listener's validation does not vouch for.
    Unverified,
    /// A certificate that verified, giving its client no name.
    Nameless,
    /// A certificate that verified, giving its client this URI.
    Uri(String),
    /// A certificate that verified, giving its client this DNS name.
    Dns(String),
}

impl Shown {
    /// The record a connection's handshake would have made of it.
    #[must_use]
    pub fn showed(&self) -> Showed {
        match self {
            Self::None => Showed::nothing(),
            Self::Unverified => Showed::unverified(),
            Self::Nameless => Showed::verified(None, None),
            Self::Uri(name) => Showed::verified(Some(ClientName::Uri(name.as_str().into())), None),
            Self::Dns(name) => Showed::verified(Some(ClientName::Dns(name.as_str().into())), None),
        }
    }
}

impl fmt::Display for Shown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("no client certificate"),
            Self::Unverified => f.write_str("a client certificate that does not verify"),
            Self::Nameless => f.write_str("a client certificate of no name"),
            Self::Uri(name) => write!(f, "client certificate {name}"),
            Self::Dns(name) => write!(f, "client certificate {name}"),
        }
    }
}

/// What a client certificate is said as, `none`, `unverified`, `nameless`, `uri:NAME` or
/// `dns:NAME`, as a flag gives it.
pub fn client_certificate(text: &str) -> Result<Shown, Invalid> {
    match text {
        "none" => Ok(Shown::None),
        "unverified" => Ok(Shown::Unverified),
        "nameless" => Ok(Shown::Nameless),
        _ => match text.split_once(':') {
            Some(("uri", name)) => Ok(Shown::Uri(name.to_owned())),
            Some(("dns", name)) => Ok(Shown::Dns(name.to_owned())),
            _ => Err(Invalid::ClientCertificate(text.to_owned())),
        },
    }
}

/// Why a request cannot be made of what was said.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Invalid {
    /// The client is not an IP address.
    #[error("'{0}' is not an IP address")]
    Client(String),
    /// The protocol is not an HTTP version the gateway serves.
    #[error("'{0}' is not a protocol: \"1.0\", \"1.1\", \"2\" or \"3\"")]
    Protocol(String),
    /// The method is not a token.
    #[error("'{0}' is not a method")]
    Method(String),
    /// The URL is not absolute.
    #[error("'{0}' is not a URL with a scheme, a host and a path")]
    Url(String),
    /// A header line has no colon.
    #[error("'{0}' is not a header line, a name and a value: 'Name: value'")]
    HeaderLine(String),
    /// A header name is not a token.
    #[error("'{0}' is not a header name")]
    HeaderName(String),
    /// A header value has what no field value may.
    #[error("'{value}' is not a value for header {name}")]
    HeaderValue {
        /// The header's name.
        name: String,
        /// The value given.
        value: String,
    },
    /// `Host` among the headers: the URL gives it.
    #[error("Host is the URL's to give: write it in the URL")]
    Host,
    /// The URL's scheme is not the listener's.
    #[error("the scheme of listener {listener} is {wanted}, not {given}")]
    Scheme {
        /// The listener.
        listener: String,
        /// Its scheme.
        wanted: &'static str,
        /// The URL's.
        given: String,
    },
    /// HTTP/3 to a listener that does not serve it.
    #[error("listener {0} does not serve HTTP/3")]
    NoHttp3(String),
    /// A connect protocol on anything but a CONNECT over HTTP/2 or HTTP/3.
    #[error("a connect protocol is for a CONNECT over HTTP/2 or HTTP/3 alone")]
    ConnectProtocol,
    /// No SNI said for a listener whose port listeners share, which it decides for.
    #[error(
        "listeners share the port of listener {0}: say the name its ClientHello asks for, or none"
    )]
    SniUnsaid(String),
    /// An SNI said for a listener whose port no listeners share, which it decides nothing for.
    #[error(
        "no listeners share the port of listener {0}: the name a ClientHello asks for decides nothing there"
    )]
    SniUnwanted(String),
    /// A client certificate said in no form it takes.
    #[error("'{0}' is not a client certificate: none, unverified, nameless, uri:NAME or dns:NAME")]
    ClientCertificate(String),
    /// An external service's answer said in no form it takes.
    #[error(
        "'{0}' is not what an authorization service answers: allow, or deny:STATUS, a 3xx or 4xx"
    )]
    External(String),
    /// A client certificate said for a listener that validates no clients, which asks for
    /// none and reads none.
    #[error(
        "listener {0} validates no clients: it asks for no certificate, and a rule asking one refuses every request there"
    )]
    ClientCertificateUnwanted(String),
    /// No certificate, or one that does not verify, said for a listener that lets only
    /// clients it vouches for through its handshake.
    #[error(
        "listener {0} validates clients in allow_valid_only: a client of no certificate, or of one that does not verify, is refused at the handshake"
    )]
    ClientCertificateRefused(String),
    /// A client's name that no certificate can give it.
    #[error("'{0}' is no client's name: 1 to 2,048 bytes of visible ASCII")]
    ClientCertificateName(String),
}

/// The HTTP version `text` names.
pub fn protocol(text: &str) -> Result<Version, Invalid> {
    match text {
        "1.0" => Ok(Version::HTTP_10),
        "1.1" => Ok(Version::HTTP_11),
        "2" => Ok(Version::HTTP_2),
        "3" => Ok(Version::HTTP_3),
        _ => Err(Invalid::Protocol(text.to_owned())),
    }
}

/// The method `text` names, as sent: case matters, as it does on the wire.
pub fn method(text: &str) -> Result<Method, Invalid> {
    Method::from_bytes(text.as_bytes()).map_err(|_| Invalid::Method(text.to_owned()))
}

/// The scheme, host and target of an absolute URL, as written: the path is not normalised,
/// so that what the core does to it is what is explained. A URL without a path has `/`.
pub fn url(text: &str) -> Result<(Scheme, Authority, PathAndQuery), Invalid> {
    let invalid = || Invalid::Url(text.to_owned());
    let parts = text.parse::<Uri>().map_err(|_| invalid())?.into_parts();
    let scheme = parts.scheme.ok_or_else(invalid)?;
    let authority = parts.authority.ok_or_else(invalid)?;
    let target = match parts.path_and_query {
        Some(target) if target.as_str().starts_with('/') => target,
        // A query with no path before it: the path, which reads as `/`, is empty.
        Some(target) if target.as_str().starts_with('?') => {
            PathAndQuery::try_from(format!("/{}", target.as_str())).map_err(|_| invalid())?
        }
        Some(_) => return Err(invalid()),
        None => PathAndQuery::from_static("/"),
    };
    Ok((scheme, authority, target))
}

/// A header line as a flag gives it, `Name: value`: the value without the white space
/// around it, as a server reads a field line.
pub fn header_line(line: &str) -> Result<(HeaderName, HeaderValue), Invalid> {
    let (name, value) = line
        .split_once(':')
        .ok_or_else(|| Invalid::HeaderLine(line.to_owned()))?;
    header(name, value.trim_matches([' ', '\t']))
}

/// A header, by its name and value. `Host` is refused: the URL gives it.
pub fn header(name: &str, value: &str) -> Result<(HeaderName, HeaderValue), Invalid> {
    let parsed = header_name(name)?;
    if parsed == HOST {
        return Err(Invalid::Host);
    }
    Ok((parsed, header_value(name, value)?))
}

/// A field line of an answer, by its name and value: any an answer may have.
pub fn answer_header(name: &str, value: &str) -> Result<(HeaderName, HeaderValue), Invalid> {
    Ok((header_name(name)?, header_value(name, value)?))
}

fn header_name(name: &str) -> Result<HeaderName, Invalid> {
    HeaderName::from_bytes(name.as_bytes()).map_err(|_| Invalid::HeaderName(name.to_owned()))
}

fn header_value(name: &str, value: &str) -> Result<HeaderValue, Invalid> {
    HeaderValue::from_str(value).map_err(|_| Invalid::HeaderValue {
        name: name.to_owned(),
        value: value.to_owned(),
    })
}

impl Asked {
    /// The head this request comes as to `listener`, an `http` or `https` one.
    ///
    /// # Errors
    ///
    /// If its scheme is not the listener's, it asks for HTTP/3 where none is served, a
    /// connect protocol where it means nothing, or an SNI where it decides nothing or none
    /// where it decides.
    pub fn head(&self, listener: &CompiledListener) -> Result<Parts, Invalid> {
        let wanted = match listener.protocol {
            Protocol::Https => Scheme::HTTPS,
            Protocol::Http | Protocol::Tcp | Protocol::Tls | Protocol::Udp => Scheme::HTTP,
        };
        if self.scheme != wanted {
            return Err(Invalid::Scheme {
                listener: listener.name.clone(),
                wanted: if wanted == Scheme::HTTPS {
                    "https"
                } else {
                    "http"
                },
                given: self.scheme.to_string(),
            });
        }
        if self.protocol == Version::HTTP_3 && listener.http3.is_none() {
            return Err(Invalid::NoHttp3(listener.name.clone()));
        }
        let multiplexed = matches!(self.protocol, Version::HTTP_2 | Version::HTTP_3);
        if self.connect_protocol.is_some() && !(multiplexed && self.method == Method::CONNECT) {
            return Err(Invalid::ConnectProtocol);
        }
        let shared = listener
            .tls
            .as_ref()
            .is_some_and(|tls| tls.shared_by.is_some());
        match (shared, &self.sni) {
            (true, None) => return Err(Invalid::SniUnsaid(listener.name.clone())),
            (false, Some(_)) => return Err(Invalid::SniUnwanted(listener.name.clone())),
            _ => {}
        }
        if let Some(shown) = &self.client_certificate {
            let validation = listener
                .tls
                .as_ref()
                .and_then(|tls| tls.client_validation.as_ref());
            let Some(validation) = validation else {
                return Err(Invalid::ClientCertificateUnwanted(listener.name.clone()));
            };
            match shown {
                Shown::None | Shown::Unverified
                    if validation.mode == ClientValidationMode::AllowValidOnly =>
                {
                    return Err(Invalid::ClientCertificateRefused(listener.name.clone()));
                }
                Shown::Uri(name) | Shown::Dns(name)
                    if !ClientName::is_readable(name.as_bytes()) =>
                {
                    return Err(Invalid::ClientCertificateName(name.clone()));
                }
                _ => {}
            }
        }

        let mut request = Request::builder()
            .method(self.method.clone())
            .version(self.protocol);
        request = if multiplexed {
            let uri = Uri::builder()
                .scheme(self.scheme.clone())
                .authority(self.authority.clone())
                .path_and_query(self.target.clone())
                .build();
            match uri {
                Ok(uri) => request.uri(uri),
                Err(_) => return Err(Invalid::Url(self.authority.to_string())),
            }
        } else {
            request
                .uri(self.target.clone())
                .header(HOST, self.authority.as_str())
        };
        for (name, value) in &self.headers {
            request = request.header(name, value);
        }
        let (mut parts, ()) = request
            .body(())
            .map_err(|_| Invalid::Url(self.authority.to_string()))?
            .into_parts();
        if let Some(protocol) = &self.connect_protocol {
            set_protocol(&mut parts, protocol);
        }
        Ok(parts)
    }

    /// The URL as stated.
    pub fn url(&self) -> String {
        format!("{}://{}{}", self.scheme, self.authority, self.target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use edgerush_config::{Certificate, Compiled, Config, compile};
    use edgerush_proxy::head::Head;

    const LISTENERS: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: pass }
  shared: { address: "[::]:7443", protocol: https, proxy_protocol: off, tls: { certificates: [site], without_sni: site, shared_by: [{ hostnames: [{ name: a.example.com }] }, { hostnames: [{ name: "*" }] }] }, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: pass }
  secure: { address: "[::]:8443", protocol: https, proxy_protocol: off, tls: { certificates: [site], without_sni: site }, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: pass }
  quic: { address: "[::]:9443", protocol: https, proxy_protocol: off, tls: { certificates: [site], without_sni: site }, http3: {}, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: pass }
routes: []
upstreams: {}
"#;

    fn compiled() -> Compiled {
        let mut config: Config = serde_saphyr::from_str(LISTENERS).unwrap();
        let site = Certificate {
            chain: String::new(),
            key: String::new(),
        };
        config.certificates.insert("site".to_owned(), site);
        compile(&config).unwrap()
    }

    fn asked(protocol: &str, url: &str) -> Asked {
        let (scheme, authority, target) = super::url(url).unwrap();
        Asked {
            client: "203.0.113.7".parse().unwrap(),
            protocol: super::protocol(protocol).unwrap(),
            method: Method::GET,
            scheme,
            authority,
            target,
            headers: vec![header_line("X-Debug: 1").unwrap()],
            connect_protocol: None,
            sni: None,
            at: None,
            client_certificate: None,
            external: None,
        }
    }

    fn head(listener: &str, asked: &Asked) -> Result<Parts, Invalid> {
        let compiled = compiled();
        let listener = compiled
            .listeners()
            .iter()
            .find(|l| l.name == listener)
            .unwrap();
        asked.head(listener)
    }

    #[test]
    fn each_field_is_read_as_written() {
        assert_eq!(protocol("1.0"), Ok(Version::HTTP_10));
        assert_eq!(protocol("3"), Ok(Version::HTTP_3));
        assert_eq!(
            protocol("HTTP/1.1"),
            Err(Invalid::Protocol("HTTP/1.1".to_owned()))
        );
        assert_eq!(method("PURGE").unwrap().as_str(), "PURGE");
        assert_eq!(method("get").unwrap().as_str(), "get");
        assert!(method("GE T").is_err());

        let (scheme, authority, target) = url("http://Shop.Example.com:8080/a/../b?q=1").unwrap();
        assert_eq!(
            (scheme.as_str(), authority.as_str(), target.as_str()),
            ("http", "Shop.Example.com:8080", "/a/../b?q=1")
        );
        // A URL without a path has `/`, and one with a query and no path has it before it.
        assert_eq!(url("http://a.example").unwrap().2.as_str(), "/");
        assert_eq!(url("http://a.example?q=1").unwrap().2.as_str(), "/?q=1");
        for invalid in [
            "/just/a/path",
            "shop.example.com/x",
            "http:///x",
            "http://a b/",
        ] {
            assert_eq!(
                url(invalid),
                Err(Invalid::Url(invalid.to_owned())),
                "{invalid}"
            );
        }
    }

    #[test]
    fn a_header_line_is_a_name_and_a_value_and_host_is_the_urls() {
        let (name, value) = header_line("X-Env:  canary \t").unwrap();
        assert_eq!((name.as_str(), value.as_bytes()), ("x-env", &b"canary"[..]));
        assert_eq!(header_line("X-Empty:").unwrap().1.as_bytes(), b"");
        assert_eq!(
            header_line("X-Env canary"),
            Err(Invalid::HeaderLine("X-Env canary".to_owned()))
        );
        assert_eq!(
            header_line("X Env: canary"),
            Err(Invalid::HeaderName("X Env".to_owned()))
        );
        assert_eq!(header_line("Host: other.example"), Err(Invalid::Host));
        assert_eq!(header("hOsT", "other.example"), Err(Invalid::Host));
        assert!(matches!(
            header("X-Env", "a\nb"),
            Err(Invalid::HeaderValue { .. })
        ));
    }

    #[test]
    fn over_http1_the_target_is_origin_form_and_the_host_a_field() {
        for version in ["1.0", "1.1"] {
            let head = head("web", &asked(version, "http://Shop.Example.com:8080/a?q=1")).unwrap();
            assert_eq!(head.uri.to_string(), "/a?q=1");
            let fields: Vec<(&str, &[u8])> = head
                .headers
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_bytes()))
                .collect();
            assert_eq!(
                fields,
                [
                    ("host", &b"Shop.Example.com:8080"[..]),
                    ("x-debug", &b"1"[..])
                ]
            );
            assert_eq!(head.version, protocol(version).unwrap());
        }
    }

    #[test]
    fn over_http2_and_3_the_host_is_the_authority() {
        for (listener, version, url) in [
            ("web", "2", "http://shop.example.com/a?q=1"),
            ("secure", "2", "https://shop.example.com/a?q=1"),
            ("quic", "3", "https://shop.example.com/a?q=1"),
        ] {
            let head = head(listener, &asked(version, url)).unwrap();
            assert_eq!(head.uri.to_string(), url);
            assert!(!head.headers.contains_key(HOST));
            assert_eq!(head.headers.len(), 1);
            assert_eq!(head.version, protocol(version).unwrap());
        }
    }

    #[test]
    fn a_request_the_listener_could_not_take_as_it_is_is_refused() {
        assert_eq!(
            head("web", &asked("1.1", "https://shop.example.com/")).err(),
            Some(Invalid::Scheme {
                listener: "web".to_owned(),
                wanted: "http",
                given: "https".to_owned()
            })
        );
        assert!(matches!(
            head("secure", &asked("1.1", "http://shop.example.com/")),
            Err(Invalid::Scheme {
                wanted: "https",
                ..
            })
        ));
        assert_eq!(
            head("secure", &asked("3", "https://shop.example.com/")).err(),
            Some(Invalid::NoHttp3("secure".to_owned()))
        );
    }

    /// The name a connection's ClientHello asked for is said exactly where it decides
    /// something, an `https` listener whose port listeners share (03 §3): required there, a
    /// name or none, and refused anywhere else.
    #[test]
    fn an_sni_is_said_where_listeners_share_the_port_and_nowhere_else() {
        let with = |url: &str, sni: Option<Option<&str>>| Asked {
            sni: sni.map(|sni| sni.map(str::to_owned)),
            ..asked("1.1", url)
        };
        let shared = "https://a.example.com/";
        assert!(head("shared", &with(shared, Some(Some("a.example.com")))).is_ok());
        assert!(head("shared", &with(shared, Some(None))).is_ok());
        assert_eq!(
            head("shared", &with(shared, None)).err(),
            Some(Invalid::SniUnsaid("shared".to_owned()))
        );
        assert_eq!(
            head("secure", &with(shared, Some(None))).err(),
            Some(Invalid::SniUnwanted("secure".to_owned()))
        );
        assert_eq!(
            head(
                "web",
                &with("http://a.example.com/", Some(Some("a.example.com")))
            )
            .err(),
            Some(Invalid::SniUnwanted("web".to_owned()))
        );
    }

    #[test]
    fn a_connect_protocol_is_for_an_extended_connect_alone() {
        let mut connect = asked("2", "http://shop.example.com/chat");
        connect.method = Method::CONNECT;
        connect.connect_protocol = Some("websocket".to_owned());
        let parts = head("web", &connect).unwrap();
        assert_eq!(Head::protocol(&parts), Some("websocket"));

        let mut over_http1 = connect.clone();
        over_http1.protocol = Version::HTTP_11;
        assert_eq!(
            head("web", &over_http1).err(),
            Some(Invalid::ConnectProtocol)
        );
        let mut not_connect = connect;
        not_connect.method = Method::GET;
        assert_eq!(
            head("web", &not_connect).err(),
            Some(Invalid::ConnectProtocol)
        );
    }
}
