//! An issuer's key set fetched from the URL a policy names
//! ([04 §4](../../../docs/04-control-plane.md)): a URL in, its keys out, or why not. The
//! control plane's leader fetches, and writes what it read into the config; a data plane
//! never fetches. Free of Kubernetes, so that a gateway run from a file alone could fetch
//! the same way, off the request path.
//!
//! **Where it connects is held to the gateway's egress rules** (`edgerush-egress`, 03 §6),
//! as an upstream's addresses are: the URL's host is resolved as any process resolves one,
//! every address it gives is checked, one never connected to is passed over and said, and
//! the connection is made to an address checked, never to the name again, so that no
//! second answer of the name's can steer it elsewhere. No redirect is followed, and no
//! proxy from the environment is used, so that the address checked is always the one
//! reached.
//!
//! **What it reads is bounded**: 5 s from resolving the name to the answer's last byte, an
//! answer of 1 MiB at most, of status 200 alone, read as the data plane reads a key set
//! (`edgerush-jwt`) and written back from that: what reaches a config is the keys, never
//! the bytes sent, which may hold anything beside them. A failure says what kind it is,
//! never what was sent.
//!
//! https, trusting the authorities it is given (the system's, in the control plane), TLS
//! 1.2 at least, the certificate checked against the URL's host; or plain http, where the
//! caller says it may (the platform and the issuer having both allowed it, 05 §4), held to
//! the same rules but for TLS. One GET over HTTP/1.1, the connection closed after.

use boring::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use boring::x509::X509;
use boring::x509::store::X509StoreBuilder;
use bytes::Bytes;
use edgerush_egress::Refusal;
use edgerush_jwt::KeySet;
use http::{Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Empty, Limited};
use hyper_util::rt::TokioIo;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

/// The most bytes an answer may hold.
pub const MOST_BYTES: usize = 1 << 20;

/// How long a fetch may take, from resolving its name to its answer's last byte.
pub const TIME: Duration = Duration::from_secs(5);

/// What fetches key sets: whom it trusts, and how long it waits.
pub struct Fetcher {
    connector: SslConnector,
    time: Duration,
    /// Whether it trusts no authority, so that no fetch can succeed: each says so.
    trusts_none: bool,
}

/// A key set fetched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetched {
    /// Its keys, as the data plane reads them.
    pub keys: KeySet,
    /// The addresses the URL's host gave that were never connected to, and why: said, as
    /// the data plane says an upstream's.
    pub passed_over: Vec<(IpAddr, Refusal)>,
}

/// Why a fetcher cannot be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SetupError {
    /// The authorities given hold no certificate that can be read.
    #[error("the authorities trusted cannot be read: {0}")]
    Authorities(String),
    /// TLS cannot be set up.
    #[error("TLS cannot be set up: {0}")]
    Tls(String),
}

/// Why a key set was not fetched: its kind, and what is known of it, never what was sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The URL is not one fetched: not https, nor http where that is allowed, or naming
    /// a user or a fragment.
    Uri(String),
    /// Its host's name did not resolve.
    Dns(String),
    /// Every address its host gave is one never connected to.
    RefusedAddress(Vec<(IpAddr, Refusal)>),
    /// No connection could be made, or it failed before the answer was whole.
    Connect(String),
    /// TLS could not be agreed, or the certificate is not one trusted for the host.
    Tls(String),
    /// The answer's status was not 200: a redirect is not followed.
    Status(u16),
    /// The answer holds more than [`MOST_BYTES`].
    TooLarge,
    /// The answer is not a key set with a key that can check a token.
    NotAKeySet(String),
    /// It took longer than its time.
    Timeout,
}

impl Failure {
    /// Its kind, as a metric's label names it.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Uri(_) => "uri",
            Self::Dns(_) => "dns",
            Self::RefusedAddress(_) => "refused_address",
            Self::Connect(_) => "connect",
            Self::Tls(_) => "tls",
            Self::Status(_) => "status",
            Self::TooLarge => "too_large",
            Self::NotAKeySet(_) => "not_a_key_set",
            Self::Timeout => "timeout",
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Uri(why) => write!(f, "the URL is not fetched: {why}"),
            Self::Dns(why) => write!(f, "its host did not resolve: {why}"),
            Self::RefusedAddress(refused) => {
                f.write_str("its host gave no address that may be connected to:")?;
                for (n, (address, why)) in refused.iter().enumerate() {
                    let sep = if n == 0 { " " } else { ", " };
                    write!(f, "{sep}{address} ({why})")?;
                }
                Ok(())
            }
            Self::Connect(why) => write!(f, "no answer could be had: {why}"),
            Self::Tls(why) => write!(f, "TLS failed: {why}"),
            Self::Status(status) => write!(f, "it answered {status}, not 200"),
            Self::TooLarge => write!(f, "its answer holds more than {MOST_BYTES} bytes"),
            Self::NotAKeySet(why) => {
                write!(f, "its answer is not a key set that can be used: {why}")
            }
            Self::Timeout => write!(f, "no whole answer within {} s", TIME.as_secs()),
        }
    }
}

impl std::error::Error for Failure {}

impl Fetcher {
    /// A fetcher trusting the authorities of `authorities`, in PEM, alone. Of none, as a
    /// system with no bundle has, every fetch fails, saying so, where a URL is fetched at
    /// all.
    ///
    /// # Errors
    ///
    /// [`SetupError`] where the authorities cannot be read, or TLS cannot be set up.
    pub fn new(authorities: &str) -> Result<Self, SetupError> {
        let setup = |error: boring::error::ErrorStack| SetupError::Tls(error.to_string());
        let read = X509::stack_from_pem(authorities.as_bytes())
            .map_err(|error| SetupError::Authorities(error.to_string()))?;
        let trusts_none = read.is_empty();
        let mut trusted = X509StoreBuilder::new().map_err(setup)?;
        for authority in read {
            trusted.add_cert(authority).map_err(setup)?;
        }
        let mut builder = SslConnector::builder(SslMethod::tls()).map_err(setup)?;
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .map_err(setup)?;
        builder.set_verify(SslVerifyMode::PEER);
        builder
            .set_verify_cert_store(trusted.build())
            .map_err(setup)?;
        builder.set_alpn_protos(b"\x08http/1.1").map_err(setup)?;
        Ok(Self {
            connector: builder.build(),
            time: TIME,
            trusts_none,
        })
    }

    /// The same fetcher, waiting `time` rather than [`TIME`]: for tests.
    #[must_use]
    pub fn waiting(self, time: Duration) -> Self {
        Self { time, ..self }
    }

    /// The key set at `uri`, its host's addresses held to `refusal`, which says why one is
    /// never connected to, if it is not; over plain http only where `plain_http` says it
    /// may be.
    ///
    /// # Errors
    ///
    /// [`Failure`], of whatever kind kept it from a key set that can be used.
    pub async fn fetch(
        &self,
        uri: &str,
        refusal: &(dyn Fn(IpAddr) -> Option<Refusal> + Sync),
        plain_http: bool,
    ) -> Result<Fetched, Failure> {
        let target = Target::of(uri, plain_http)?;
        if !target.plain && self.trusts_none {
            return Err(Failure::Tls(
                "no authority is trusted to sign its certificate".to_owned(),
            ));
        }
        tokio::time::timeout(self.time, self.fetched(&target, refusal))
            .await
            .unwrap_or(Err(Failure::Timeout))
    }

    async fn fetched(
        &self,
        target: &Target,
        refusal: &(dyn Fn(IpAddr) -> Option<Refusal> + Sync),
    ) -> Result<Fetched, Failure> {
        let addresses: Vec<SocketAddr> = match target.host.parse::<IpAddr>() {
            Ok(address) => vec![SocketAddr::new(address, target.port)],
            Err(_) => tokio::net::lookup_host((target.host.as_str(), target.port))
                .await
                .map_err(|error| Failure::Dns(error.to_string()))?
                .collect(),
        };
        let mut allowed = Vec::new();
        let mut passed_over: Vec<(IpAddr, Refusal)> = Vec::new();
        for address in addresses {
            match refusal(address.ip()) {
                Some(why) => {
                    if !passed_over.iter().any(|(seen, _)| *seen == address.ip()) {
                        passed_over.push((address.ip(), why));
                    }
                }
                None => {
                    if !allowed.contains(&address) {
                        allowed.push(address);
                    }
                }
            }
        }
        if allowed.is_empty() {
            return Err(if passed_over.is_empty() {
                Failure::Dns("no address".to_owned())
            } else {
                Failure::RefusedAddress(passed_over)
            });
        }
        // An address checked, never the name again.
        let mut failed = String::new();
        let mut socket = None;
        for address in &allowed {
            match TcpStream::connect(address).await {
                Ok(connected) => {
                    socket = Some(connected);
                    break;
                }
                Err(error) => failed = format!("{address}: {error}"),
            }
        }
        let socket = socket.ok_or(Failure::Connect(failed))?;
        let keys = if target.plain {
            asked(TokioIo::new(socket), target).await?
        } else {
            let configured = self
                .connector
                .configure()
                .map_err(|error| Failure::Tls(error.to_string()))?;
            // The certificate is checked against the host as the URL names it, an address
            // as an address.
            let secured = tokio_boring::connect(configured, &target.host, socket)
                .await
                .map_err(|error| Failure::Tls(format!("{error:?}")))?;
            asked(TokioIo::new(secured), target).await?
        };
        Ok(Fetched { keys, passed_over })
    }
}

/// The key set `target` answers, asked over `io`, a connection made to it.
async fn asked<IO>(io: IO, target: &Target) -> Result<KeySet, Failure>
where
    IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut send, connection) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|error| Failure::Connect(error.to_string()))?;
    // Driven while the answer is read, and stopped with the fetch, however it ends.
    let _driven = Driven(tokio::spawn(async move {
        let _ended = connection.await;
    }));
    let request = Request::get(target.path.as_str())
        .header(header::HOST, target.authority.as_str())
        .header(header::ACCEPT, "application/json")
        .header(header::USER_AGENT, "edgerush")
        .header(header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .map_err(|error| Failure::Uri(error.to_string()))?;
    let answer = send
        .send_request(request)
        .await
        .map_err(|error| Failure::Connect(error.to_string()))?;
    if answer.status() != StatusCode::OK {
        return Err(Failure::Status(answer.status().as_u16()));
    }
    let stated = answer
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|length| length.to_str().ok())
        .and_then(|length| length.parse::<u64>().ok());
    if stated.is_some_and(|length| length > MOST_BYTES as u64) {
        return Err(Failure::TooLarge);
    }
    let body = Limited::new(answer.into_body(), MOST_BYTES)
        .collect()
        .await
        .map_err(|error| {
            if error.is::<http_body_util::LengthLimitError>() {
                Failure::TooLarge
            } else {
                Failure::Connect(error.to_string())
            }
        })?
        .to_bytes();
    let text = std::str::from_utf8(&body)
        .map_err(|_| Failure::NotAKeySet("it is not UTF-8".to_owned()))?;
    KeySet::parse(text).map_err(|error| Failure::NotAKeySet(error.to_string()))
}

/// A task stopped when this is dropped.
struct Driven(JoinHandle<()>);

impl Drop for Driven {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Where a URL leads: its host, as resolved and as its certificate names it; its port; its
/// authority, as the `Host` field says it; the path and query asked for; and whether it is
/// plain http.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    host: String,
    port: u16,
    authority: String,
    path: String,
    plain: bool,
}

impl Target {
    /// Where `uri` leads, if it is one fetched: absolute, https or, where `plain_http`
    /// says it may be, http, naming no user and no fragment.
    fn of(uri: &str, plain_http: bool) -> Result<Self, Failure> {
        if uri.contains('#') {
            return Err(Failure::Uri("it has a fragment".to_owned()));
        }
        let parsed: Uri = uri
            .parse()
            .map_err(|_| Failure::Uri("it is not a URL".to_owned()))?;
        let plain = match parsed.scheme_str() {
            Some("https") => false,
            Some("http") if plain_http => true,
            Some("http") => return Err(Failure::Uri("plain http is not allowed".to_owned())),
            _ => return Err(Failure::Uri("it is not https".to_owned())),
        };
        let Some(authority) = parsed.authority() else {
            return Err(Failure::Uri("it names no host".to_owned()));
        };
        if authority.as_str().contains('@') {
            return Err(Failure::Uri("it names a user".to_owned()));
        }
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        if host.is_empty() {
            return Err(Failure::Uri("it names no host".to_owned()));
        }
        Ok(Self {
            host,
            port: authority.port_u16().unwrap_or(if plain { 80 } else { 443 }),
            authority: authority.as_str().to_owned(),
            path: parsed
                .path_and_query()
                .map_or_else(|| "/".to_owned(), |path| path.as_str().to_owned()),
            plain,
        })
    }
}

#[cfg(test)]
mod tests;
