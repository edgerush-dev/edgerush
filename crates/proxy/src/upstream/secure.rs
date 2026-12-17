//! TLS to an upstream's endpoints ([03 §3](../../../../docs/03-data-plane.md)): whom they
//! must be, whom to trust to say so, and what to speak once connected.
//!
//! Made once for each upstream when a config arrives and kept by a later config with the
//! same TLS, as a listener's is. Only the authorities the config names are trusted — the
//! system's among them where an upstream trusts those, which the config carries, never the
//! machine's — and the endpoint's certificate must carry the configured server name,
//! or, where the config names others to verify, one of those among its subject alternative
//! names, the server name then asked for alone.
//! An HTTP/2 upstream must agree on `h2` in the handshake: one that does not is a failed
//! connection, never one spoken to in HTTP/1.1 instead (15 §5).
//!
//! A connection resumes a session its endpoint handed out before, where one is held
//! ([`Tickets`], 03 §6), and keeps those it hands out; its certificate is not checked again
//! on resuming. A probe neither resumes nor keeps: it checks the whole way each time. A
//! handshake that ends in an error lets the endpoint's sessions go, so that the next is a
//! full handshake and an endpoint that fails one fails each. One cut off by the connect
//! deadline does not, as HAProxy has it: a backend too slow to answer in time keeps the
//! cheaper resumed handshakes, and a certificate not trusted is an error, not a delay.

use crate::gathered::Gathered;
use crate::metrics::Handshakes;
use crate::tls::TlsError;
use crate::unread::{Receives, Receiving};
use crate::upstream::dial::Counted;
use crate::upstream::h1::pool::Close;
use crate::upstream::tickets::Tickets;
use boring::error::ErrorStack;
use boring::ex_data::Index;
use boring::ssl::{Ssl, SslConnector, SslMethod, SslSessionCacheMode, SslVerifyMode, SslVersion};
use boring::x509::X509Ref;
use boring::x509::store::{X509Store, X509StoreBuilder};
use edgerush_config::{CompiledUpstreamTls, UpstreamProtocol, VerifiedName};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_boring::SslStream;

/// The key exchanges offered, as a listener offers them.
const GROUPS: &str = "X25519MLKEM768:X25519:P-256:P-384";

/// What connections to an upstream's endpoints are secured with.
pub(crate) struct Secure {
    connector: SslConnector,
    /// What it was made from, which a later snapshot's is compared with.
    source: CompiledUpstreamTls,
    protocol: UpstreamProtocol,
    /// `source`'s verified names, shared with each handshake's check of them.
    verified_names: Arc<[VerifiedName]>,
    /// Where a connection carries what its new sessions are kept in.
    storing: Index<Ssl, Storing>,
    /// Where a connection's handshake, a probe's aside, is counted.
    handshakes: Arc<Handshakes>,
}

/// What a connection that keeps the sessions its endpoint hands out carries, for the
/// callback that is handed them.
struct Storing {
    /// The endpoint's.
    tickets: Arc<Tickets>,
    /// When the full handshake behind the session it offered finished, if it offered one:
    /// what a session renewed by resuming it descends from.
    offered: Option<Instant>,
}

/// The one index every connection carries [`Storing`] under. Made once for the process:
/// each index made is the library's for good.
static STORING: OnceLock<Index<Ssl, Storing>> = OnceLock::new();

fn storing() -> Result<Index<Ssl, Storing>, ErrorStack> {
    if let Some(index) = STORING.get() {
        return Ok(*index);
    }
    let made = Ssl::new_ex_index::<Storing>()?;
    // Two made at once: the one kept is the one every `Secure` uses.
    Ok(*STORING.get_or_init(|| made))
}

/// Seconds since the Unix epoch, the clock a session's lifetime is kept in.
fn unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Whether `certificate` carries one of `names` among its subject alternative names.
fn carries(certificate: &X509Ref, names: &[VerifiedName]) -> bool {
    let Some(alternatives) = certificate.subject_alt_names() else {
        return false;
    };
    names.iter().any(|name| {
        alternatives.iter().any(|alternative| match name {
            VerifiedName::Dns(reference) => alternative
                .dnsname()
                .is_some_and(|presented| dns_matches(presented, reference)),
            VerifiedName::Uri(reference) => alternative.uri() == Some(reference.as_str()),
        })
    })
}

/// Whether a certificate's DNS name `presented` is `reference`, letters' case aside: a
/// wildcard of a whole leftmost label over two or more labels matches one label in its
/// place (RFC 6125 §6.4.3); so a `reference` that is itself a wildcard, its `*` a label
/// as any, matches only the same wildcard.
fn dns_matches(presented: &str, reference: &str) -> bool {
    match presented.strip_prefix("*.") {
        Some(base) => {
            base.contains('.')
                && reference.split_once('.').is_some_and(|(label, rest)| {
                    !label.is_empty() && rest.eq_ignore_ascii_case(base)
                })
        }
        None => presented.eq_ignore_ascii_case(reference),
    }
}

impl std::fmt::Debug for Secure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secure")
            .field("server_name", &self.source.server_name)
            .field("protocol", &self.protocol)
            .finish_non_exhaustive()
    }
}

/// The authorities upstreams trust, each set read once for all the upstreams a config
/// gives that same set, as it gives every upstream that trusts the system's authorities,
/// which run to a hundred and more, one shared copy of them.
#[derive(Default)]
pub(crate) struct Stores {
    read: Vec<(Arc<[String]>, X509Store)>,
}

impl Stores {
    /// The store of `authorities`, read unless they are the very ones read before.
    fn of(&mut self, authorities: &Arc<[String]>) -> Result<X509Store, TlsError> {
        let setup = |error: boring::error::ErrorStack| TlsError::Setup(error.to_string());
        if let Some((_, store)) = self
            .read
            .iter()
            .find(|(read, _)| Arc::ptr_eq(read, authorities))
        {
            return Ok(store.clone());
        }
        let mut trusted = X509StoreBuilder::new().map_err(setup)?;
        for authority in crate::tls::authorities(authorities)? {
            trusted.add_cert(authority).map_err(setup)?;
        }
        let store = trusted.build();
        self.read.push((Arc::clone(authorities), store.clone()));
        Ok(store)
    }
}

impl Secure {
    /// What `source` secures connections spoken to in `protocol` with, its authorities
    /// taken from `stores`.
    ///
    /// # Errors
    ///
    /// A [`TlsError`] for an authority that cannot be read as a certificate, or a client
    /// certificate that cannot be used.
    pub(crate) fn new(
        source: &CompiledUpstreamTls,
        protocol: UpstreamProtocol,
        stores: &mut Stores,
        handshakes: Arc<Handshakes>,
    ) -> Result<Self, TlsError> {
        let setup = |error: boring::error::ErrorStack| TlsError::Setup(error.to_string());
        let mut builder = SslConnector::builder(SslMethod::tls()).map_err(setup)?;
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .map_err(setup)?;
        builder.set_curves_list(GROUPS).map_err(setup)?;
        builder.set_verify(SslVerifyMode::PEER);
        // Only these: the machine's own store, which the builder loaded, is not consulted.
        builder
            .set_verify_cert_store(stores.of(&source.authorities)?)
            .map_err(setup)?;
        if let Some(certificate) = &source.client_certificate {
            let identity = crate::tls::identity(certificate)?;
            builder.set_certificate(&identity.leaf).map_err(setup)?;
            for intermediate in identity.intermediates {
                builder.add_extra_chain_cert(intermediate).map_err(setup)?;
            }
            builder.set_private_key(&identity.key).map_err(setup)?;
        }
        let offered: &[u8] = match protocol {
            // An upstream spoken to over UDP has no TLS: its config is refused.
            UpstreamProtocol::Http1 | UpstreamProtocol::Udp => b"\x08http/1.1",
            UpstreamProtocol::Http2 => b"\x02h2",
        };
        builder.set_alpn_protos(offered).map_err(setup)?;
        // Whether an upstream resumes at all is its endpoints' `Tickets`' to say, which a
        // reload may change without changing this.
        let storing = storing().map_err(setup)?;
        // The library keeps no sessions of a client's itself: it hands each to this.
        builder.set_session_cache_mode(SslSessionCacheMode::CLIENT);
        builder.set_new_session_callback(move |ssl, session| {
            // A probe's carries nothing, and its sessions are not kept.
            let Some(storing) = ssl.ex_data(storing) else {
                return;
            };
            let checked = match storing.offered {
                Some(checked) if ssl.session_reused() => checked,
                _ => Instant::now(),
            };
            storing.tickets.put(session, checked);
        });
        Ok(Self {
            connector: builder.build(),
            source: source.clone(),
            protocol,
            verified_names: source.verified_names.clone().into(),
            storing,
            handshakes,
        })
    }

    /// Where an endpoint's connections keep the sessions it hands out, for one endpoint,
    /// each offered for no longer than `resume_for` after its full handshake, if that is
    /// said; zero, never.
    pub(crate) fn tickets(&self, resume_for: Option<Duration>) -> Arc<Tickets> {
        Arc::new(Tickets::new(
            self.connector.context().to_owned(),
            resume_for,
        ))
    }

    /// What it was made from.
    pub(crate) fn source(&self) -> &CompiledUpstreamTls {
        &self.source
    }

    /// Whether this was made from `source` for `protocol`, and can serve a config that
    /// has them.
    pub(crate) fn is_for(&self, source: &CompiledUpstreamTls, protocol: UpstreamProtocol) -> bool {
        self.source == *source && self.protocol == protocol
    }

    /// Secures `socket` to an endpoint whose sessions are `tickets`, if it has any: the
    /// handshake, resuming a session they hold, or else the endpoint's certificate checked
    /// against the trusted authorities and the server name; and for HTTP/2 the protocol
    /// agreed on. The sessions the endpoint hands out are kept in `tickets`.
    ///
    /// # Errors
    ///
    /// An I/O error for a handshake that fails, a certificate that is not trusted or not
    /// the server's, or an HTTP/2 upstream that did not agree on `h2`; `tickets` are let
    /// go then. A handshake cut off, by dropping this, leaves them.
    pub(crate) async fn connect<S>(
        &self,
        socket: S,
        tickets: Option<&Arc<Tickets>>,
    ) -> io::Result<SslStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug,
    {
        self.handshake(socket, tickets, true).await
    }

    /// Secures `socket` as [`Secure::connect`] does, for a probe: never resuming, so that
    /// the certificate is checked each time, and keeping nothing. A handshake that ends in
    /// an error lets `tickets` go, as any does.
    ///
    /// # Errors
    ///
    /// As [`Secure::connect`].
    pub(crate) async fn probe<S>(
        &self,
        socket: S,
        tickets: Option<&Arc<Tickets>>,
    ) -> io::Result<SslStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug,
    {
        self.handshake(socket, tickets, false).await
    }

    async fn handshake<S>(
        &self,
        socket: S,
        tickets: Option<&Arc<Tickets>>,
        resuming: bool,
    ) -> io::Result<SslStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug,
    {
        let refused = |why: String| io::Error::new(io::ErrorKind::ConnectionRefused, why);
        let mut configured = self
            .connector
            .configure()
            .map_err(|error| refused(error.to_string()))?;
        // Names checked in place of the server name, which is then asked for alone: the
        // endpoint's own certificate, once its chain is trusted, must carry one of them.
        if !self.verified_names.is_empty() {
            configured.set_verify_hostname(false);
            let names = Arc::clone(&self.verified_names);
            configured.set_verify_callback(SslVerifyMode::PEER, move |trusted, context| {
                trusted
                    && (context.error_depth() != 0
                        || context
                            .current_cert()
                            .is_some_and(|leaf| carries(leaf, &names)))
            });
        }
        if resuming
            && let Some(tickets) = tickets
            && tickets.are_of(self.connector.context())
        {
            let mut offered = tickets.take(Instant::now(), unix());
            if let Some(ticket) = &offered {
                // SAFETY: `set_session` asks that the session be of this connection's
                // context. It is: `are_of` above found the tickets made for this very
                // context (`Secure::tickets`), and only this context's callback puts
                // sessions into them, each from a connection of its own.
                #[allow(unsafe_code)]
                let set = unsafe { configured.set_session(ticket.session()) };
                // Only out of memory; the handshake is then a full one.
                if set.is_err() {
                    offered = None;
                }
            }
            configured.set_ex_data(
                self.storing,
                Storing {
                    tickets: Arc::clone(tickets),
                    offered: offered.map(|ticket| ticket.checked()),
                },
            );
        }
        let secured = tokio_boring::connect(configured, &self.source.server_name, socket)
            .await
            .map_err(|error| refused(format!("{error:?}")))
            .and_then(|secured| {
                if self.protocol == UpstreamProtocol::Http2
                    && secured.ssl().selected_alpn_protocol() != Some(&b"h2"[..])
                {
                    return Err(refused("the upstream did not agree on h2".to_owned()));
                }
                Ok(secured)
            });
        let secured = match secured {
            Ok(secured) => secured,
            Err(error) => {
                if let Some(tickets) = tickets {
                    tickets.clear();
                }
                return Err(error);
            }
        };
        if resuming {
            self.handshakes.count(secured.ssl().session_reused());
        }
        Ok(secured)
    }
}

/// A connection to an upstream, as the HTTP/1 client and its pool hold it: plain, or
/// secured.
#[derive(Debug)]
pub(crate) enum Socket {
    /// Plain TCP.
    Plain(Counted),
    /// TLS over TCP, a request's pieces gathered into records ([`Gathered`]).
    Secured(Gathered<SslStream<Counted>>),
}

impl Socket {
    /// The connection it is over.
    pub(crate) fn counted(&self) -> &Counted {
        match self {
            Self::Plain(socket) => socket,
            Self::Secured(socket) => socket.get_ref().get_ref(),
        }
    }
}

/// What the kernel holds unread is the TCP connection's beneath.
impl Receives for Socket {
    fn receiving(&self) -> Option<&Receiving> {
        self.counted().receiving()
    }
}

impl Close for Socket {
    /// Over TLS, the closure alert, if the socket takes it at once; over TCP the close says
    /// it. Nothing waits: a waker that wakes nobody, as the question is only whether it can
    /// go now. Closed in order, not reset (03 §9).
    fn close(self) {
        self.counted().closes_in_order(true);
        if let Self::Secured(mut socket) = self {
            let mut context = Context::from_waker(Waker::noop());
            let _told = Pin::new(&mut socket).poll_shutdown(&mut context);
        }
    }

    fn idle(&self, idle: bool) {
        self.counted().closes_in_order(idle);
    }
}

impl AsyncRead for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(socket) => Pin::new(socket).poll_read(cx, buf),
            Self::Secured(socket) => Pin::new(socket).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(socket) => Pin::new(socket).poll_write(cx, buf),
            Self::Secured(socket) => Pin::new(socket).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(socket) => Pin::new(socket).poll_write_vectored(cx, bufs),
            Self::Secured(socket) => Pin::new(socket).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(socket) => socket.is_write_vectored(),
            Self::Secured(socket) => socket.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(socket) => Pin::new(socket).poll_flush(cx),
            Self::Secured(socket) => Pin::new(socket).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(socket) => Pin::new(socket).poll_shutdown(cx),
            Self::Secured(socket) => Pin::new(socket).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod resuming {
    //! Sessions resumed, kept and let go, against a backend over real sockets (03 §6).

    use super::{Secure, Stores};
    use crate::metrics::Handshakes;
    use crate::upstream::tickets::Tickets;
    use boring::pkey::PKey;
    use boring::ssl::{SslAcceptor, SslMethod, SslVersion};
    use boring::x509::X509;
    use edgerush_config::{Certificate, CompiledUpstreamTls, UpstreamProtocol};
    use std::io;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// A server over TLS `version` at most, showing `certificate`, with ticket keys of its
    /// own: another's tickets it declines.
    fn server(certificate: &Certificate, version: SslVersion) -> SslAcceptor {
        let mut server = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        server
            .set_certificate(&X509::from_pem(certificate.chain.as_bytes()).unwrap())
            .unwrap();
        server
            .set_private_key(&PKey::private_key_from_pem(certificate.key.as_bytes()).unwrap())
            .unwrap();
        server.set_max_proto_version(Some(version)).unwrap();
        server.build()
    }

    /// A backend that answers each connection with a byte and closes it, as one that
    /// closes after every answer does.
    struct Backend {
        address: SocketAddr,
        /// Whether each handshake that finished resumed, in turn.
        resumed: Arc<Mutex<Vec<bool>>>,
        /// Which of its servers takes the next connection.
        serving: Arc<AtomicUsize>,
    }

    impl Backend {
        async fn new(servers: Vec<SslAcceptor>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let resumed = Arc::new(Mutex::new(Vec::new()));
            let serving = Arc::new(AtomicUsize::new(0));
            let (into, which) = (Arc::clone(&resumed), Arc::clone(&serving));
            let servers = Arc::new(servers);
            let _accepting = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let server = Arc::clone(&servers);
                    let at = which.load(Ordering::Relaxed);
                    let into = Arc::clone(&into);
                    let _serving = tokio::spawn(async move {
                        let Ok(mut secured) = tokio_boring::accept(&server[at], stream).await
                        else {
                            return;
                        };
                        into.lock().unwrap().push(secured.ssl().session_reused());
                        let _ = secured.write_all(b"x").await;
                        let _ = secured.shutdown().await;
                    });
                }
            });
            Self {
                address,
                resumed,
                serving,
            }
        }

        fn resumed(&self) -> Vec<bool> {
            std::mem::take(&mut *self.resumed.lock().unwrap())
        }
    }

    /// TLS to `certificate`'s server, trusting it.
    fn secure(certificate: &Certificate) -> Secure {
        speaking(certificate, UpstreamProtocol::Http1)
    }

    /// The same, for an upstream spoken to in `protocol`.
    fn speaking(certificate: &Certificate, protocol: UpstreamProtocol) -> Secure {
        let source = CompiledUpstreamTls {
            server_name: "backend.test".to_owned(),
            verified_names: Vec::new(),
            authorities: vec![certificate.chain.clone()].into(),
            client_certificate: None,
        };
        Secure::new(
            &source,
            protocol,
            &mut Stores::default(),
            Arc::new(Handshakes::new(std::num::NonZeroUsize::MIN)),
        )
        .unwrap()
    }

    /// One connection, secured and read from, which is what takes in a TLS 1.3 server's
    /// tickets, sent after its handshake.
    async fn dial(
        secure: &Secure,
        tickets: Option<&Arc<Tickets>>,
        at: SocketAddr,
    ) -> io::Result<()> {
        let socket = TcpStream::connect(at).await?;
        let mut secured = secure.connect(socket, tickets).await?;
        let mut byte = [0];
        secured.read_exact(&mut byte).await?;
        Ok(())
    }

    fn certificate() -> Certificate {
        crate::tls::testing::certificate(&["backend.test"])
    }

    /// Dials one after another to an endpoint that closes each connection: the first is a
    /// full handshake, every one after it resumed, in either version; no more than four
    /// sessions are held at once.
    #[tokio::test]
    async fn a_dial_after_the_first_resumes() {
        for version in [SslVersion::TLS1_3, SslVersion::TLS1_2] {
            let shown = certificate();
            let backend = Backend::new(vec![server(&shown, version)]).await;
            let secure = secure(&shown);
            let tickets = secure.tickets(None);
            for _ in 0..6 {
                dial(&secure, Some(&tickets), backend.address)
                    .await
                    .unwrap();
                assert!(tickets.held() <= 4);
            }
            assert_eq!(
                backend.resumed(),
                [false, true, true, true, true, true],
                "{version:?}"
            );
            // Counted as the endpoint saw them.
            assert_eq!(secure.handshakes.of(false), 1, "{version:?}");
            assert_eq!(secure.handshakes.of(true), 5, "{version:?}");
        }
    }

    /// A TLS 1.3 ticket is offered once: with one connection's tickets held and the
    /// endpoint closing each, two dials at once taken from them never offer one twice, so
    /// the endpoint resumes each it is offered.
    #[tokio::test]
    async fn a_tls_1_3_ticket_is_offered_once() {
        let shown = certificate();
        let backend = Backend::new(vec![server(&shown, SslVersion::TLS1_3)]).await;
        let secure = secure(&shown);
        let tickets = secure.tickets(None);
        dial(&secure, Some(&tickets), backend.address)
            .await
            .unwrap();
        let held = tickets.held();
        assert!(held >= 2, "{held} held from one handshake");
        let _ = backend.resumed();
        // As many dials as are held, each its own: never one ticket for two.
        let mut taken = Vec::new();
        for _ in 0..held {
            taken.push(
                tickets
                    .take(std::time::Instant::now(), super::unix())
                    .unwrap(),
            );
        }
        let mut ids: Vec<Vec<u8>> = taken
            .iter()
            .map(|ticket| ticket.session().to_der().unwrap())
            .collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), held);
        assert_eq!(tickets.held(), 0, "each taken out");
    }

    /// A handshake that fails after TCP connected, here to a backend now showing a
    /// certificate not trusted (and declining the tickets, its keys its own), lets the
    /// endpoint's sessions go: the next dial is a full handshake.
    #[tokio::test]
    async fn a_failed_handshake_lets_the_sessions_go() {
        let shown = certificate();
        let untrusted = certificate();
        let backend = Backend::new(vec![
            server(&shown, SslVersion::TLS1_3),
            server(&untrusted, SslVersion::TLS1_3),
        ])
        .await;
        let secure = secure(&shown);
        let tickets = secure.tickets(None);
        dial(&secure, Some(&tickets), backend.address)
            .await
            .unwrap();
        assert!(tickets.held() > 0);
        backend.serving.store(1, Ordering::Relaxed);
        assert!(
            dial(&secure, Some(&tickets), backend.address)
                .await
                .is_err()
        );
        assert_eq!(tickets.held(), 0, "let go");
        backend.serving.store(0, Ordering::Relaxed);
        let _ = backend.resumed();
        dial(&secure, Some(&tickets), backend.address)
            .await
            .unwrap();
        assert_eq!(backend.resumed(), [false], "a full handshake");
    }

    /// A handshake cut off, as a dial's deadline cuts one off, leaves the sessions: a
    /// backend too slow to answer in time keeps its cheaper resumed handshakes.
    #[tokio::test]
    async fn a_handshake_cut_off_leaves_the_sessions() {
        let shown = certificate();
        let backend = Backend::new(vec![server(&shown, SslVersion::TLS1_3)]).await;
        let secure = secure(&shown);
        let tickets = secure.tickets(None);
        dial(&secure, Some(&tickets), backend.address)
            .await
            .unwrap();
        let held = tickets.held();
        assert!(held >= 2, "{held} held");
        // Takes the connection and never answers.
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = TcpStream::connect(silent.local_addr().unwrap())
            .await
            .unwrap();
        let cut = tokio::time::timeout(
            Duration::from_millis(100),
            secure.connect(socket, Some(&tickets)),
        )
        .await;
        assert!(cut.is_err(), "cut off");
        // The one it offered is spent, being TLS 1.3's; the rest are kept.
        assert_eq!(tickets.held(), held - 1, "kept");
        let _ = backend.resumed();
        dial(&secure, Some(&tickets), backend.address)
            .await
            .unwrap();
        assert_eq!(backend.resumed(), [true], "resumed after");
    }

    /// An HTTP/2 upstream that stops agreeing on `h2` fails its handshake, which lets the
    /// sessions go as any failure does.
    #[tokio::test]
    async fn an_upstream_not_agreeing_on_h2_lets_the_sessions_go() {
        use boring::ssl::{AlpnError, select_next_proto};
        let shown = certificate();
        let mut agreeing = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        agreeing
            .set_certificate(&X509::from_pem(shown.chain.as_bytes()).unwrap())
            .unwrap();
        agreeing
            .set_private_key(&PKey::private_key_from_pem(shown.key.as_bytes()).unwrap())
            .unwrap();
        agreeing.set_alpn_select_callback(|_, offered| {
            select_next_proto(b"\x02h2", offered).ok_or(AlpnError::NOACK)
        });
        let backend =
            Backend::new(vec![agreeing.build(), server(&shown, SslVersion::TLS1_3)]).await;
        let secure = speaking(&shown, UpstreamProtocol::Http2);
        let tickets = secure.tickets(None);
        dial(&secure, Some(&tickets), backend.address)
            .await
            .unwrap();
        assert!(tickets.held() > 0);
        backend.serving.store(1, Ordering::Relaxed);
        assert!(
            dial(&secure, Some(&tickets), backend.address)
                .await
                .is_err()
        );
        assert_eq!(tickets.held(), 0, "let go");
    }

    /// A ticket the endpoint declines, as one restarted with new ticket keys does, is no
    /// failure: a full handshake, and the sessions it hands out are held.
    #[tokio::test]
    async fn a_declined_ticket_is_a_full_handshake() {
        let shown = certificate();
        let backend = Backend::new(vec![
            server(&shown, SslVersion::TLS1_3),
            server(&shown, SslVersion::TLS1_3),
        ])
        .await;
        let secure = secure(&shown);
        let tickets = secure.tickets(None);
        dial(&secure, Some(&tickets), backend.address)
            .await
            .unwrap();
        backend.serving.store(1, Ordering::Relaxed);
        dial(&secure, Some(&tickets), backend.address)
            .await
            .unwrap();
        dial(&secure, Some(&tickets), backend.address)
            .await
            .unwrap();
        assert_eq!(backend.resumed(), [false, false, true]);
    }

    /// A probe neither resumes nor keeps: with sessions held it makes a full handshake and
    /// leaves them as they are; a probe that fails its handshake lets them go.
    #[tokio::test]
    async fn a_probe_checks_the_whole_way() {
        let shown = certificate();
        let untrusted = certificate();
        let backend = Backend::new(vec![
            server(&shown, SslVersion::TLS1_3),
            server(&untrusted, SslVersion::TLS1_3),
        ])
        .await;
        let secure = secure(&shown);
        let tickets = secure.tickets(None);
        dial(&secure, Some(&tickets), backend.address)
            .await
            .unwrap();
        let held = tickets.held();
        let _ = backend.resumed();
        let probe = |at| {
            let secure = &secure;
            let tickets = &tickets;
            async move {
                let socket = TcpStream::connect(at).await?;
                let mut secured = secure.probe(socket, Some(tickets)).await?;
                let mut byte = [0];
                secured.read_exact(&mut byte).await
            }
        };
        let counted = (secure.handshakes.of(false), secure.handshakes.of(true));
        probe(backend.address).await.unwrap();
        assert_eq!(backend.resumed(), [false], "a full handshake");
        assert_eq!(
            (secure.handshakes.of(false), secure.handshakes.of(true)),
            counted,
            "a probe's not counted"
        );
        assert_eq!(tickets.held(), held, "nothing taken, nothing kept");
        backend.serving.store(1, Ordering::Relaxed);
        assert!(probe(backend.address).await.is_err());
        assert_eq!(tickets.held(), 0, "let go");
    }

    /// An upstream that never resumes (`resume_for_seconds: 0`) keeps nothing and offers
    /// nothing: every dial a full handshake.
    #[tokio::test]
    async fn an_upstream_that_never_resumes_holds_nothing() {
        let shown = certificate();
        let backend = Backend::new(vec![server(&shown, SslVersion::TLS1_3)]).await;
        let secure = secure(&shown);
        let tickets = secure.tickets(Some(Duration::ZERO));
        for _ in 0..3 {
            dial(&secure, Some(&tickets), backend.address)
                .await
                .unwrap();
            assert_eq!(tickets.held(), 0);
        }
        assert_eq!(backend.resumed(), [false, false, false]);
    }

    /// Sessions renewed by resuming carry the time of the full handshake they descend
    /// from: an upstream's bound is counted from it, not from the renewal.
    #[tokio::test]
    async fn renewed_sessions_count_from_the_full_handshake() {
        let shown = certificate();
        let backend = Backend::new(vec![server(&shown, SslVersion::TLS1_3)]).await;
        let secure = secure(&shown);
        let tickets = secure.tickets(Some(Duration::from_secs(2)));
        dial(&secure, Some(&tickets), backend.address)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1200)).await;
        dial(&secure, Some(&tickets), backend.address)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1200)).await;
        dial(&secure, Some(&tickets), backend.address)
            .await
            .unwrap();
        assert_eq!(
            backend.resumed(),
            [false, true, false],
            "the renewed counted from the first"
        );
    }

    /// Sessions are offered only on connections of the context that made them.
    #[tokio::test]
    async fn another_contexts_sessions_are_not_offered() {
        let shown = certificate();
        let backend = Backend::new(vec![server(&shown, SslVersion::TLS1_3)]).await;
        let first = secure(&shown);
        let other = secure(&shown);
        let tickets = first.tickets(None);
        dial(&first, Some(&tickets), backend.address).await.unwrap();
        let held = tickets.held();
        let _ = backend.resumed();
        dial(&other, Some(&tickets), backend.address).await.unwrap();
        assert_eq!(backend.resumed(), [false], "not offered");
        assert!(tickets.held() >= held, "none taken");
    }
}

#[cfg(test)]
mod tests {
    use super::{Stores, VerifiedName, carries, dns_matches};
    use boring::x509::X509;
    use std::sync::Arc;

    /// A socket told it sits idle closes in order as it is dropped, as one the pool keeps
    /// does when its worker ends; told it no longer does, taken out for an exchange, it is
    /// reset (03 §9).
    #[tokio::test]
    async fn a_socket_sitting_idle_closes_in_order_and_one_taken_out_is_reset() {
        use super::{Close, Counted, Socket};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let socket = || async move {
            Socket::Plain(Counted::uncounted(
                tokio::net::TcpStream::connect(at).await.unwrap(),
            ))
        };
        let idle = socket().await;
        idle.idle(true);
        drop(idle);
        let taken = socket().await;
        taken.idle(true);
        taken.idle(false);
        drop(taken);
        assert_eq!(crate::upstream::dial::ended(), [true, false]);
    }

    /// Upstreams given the very same authorities, as every one trusting the system's is,
    /// share one read of them; what cannot be read is refused, and nothing kept of it.
    #[test]
    fn the_same_authorities_are_read_once() {
        let pem = |name: &str| crate::tls::testing::certificate(&[name]).chain;
        let system: Arc<[String]> = vec![pem("a.test"), pem("b.test")].into();
        let mut stores = Stores::default();
        stores.of(&system).unwrap();
        stores.of(&Arc::clone(&system)).unwrap();
        assert_eq!(stores.read.len(), 1);
        let unreadable: Arc<[String]> = vec!["not a certificate".to_owned()].into();
        assert!(stores.of(&unreadable).is_err());
        assert_eq!(
            stores.read.len(),
            1,
            "something kept of what could not be read"
        );
    }

    /// A certificate's DNS name is the reference, case aside, or a wildcard of one whole
    /// leftmost label over at least two labels standing for exactly one; a reference that
    /// is a wildcard is matched by that wildcard alone.
    #[test]
    fn a_dns_name_matches_as_rfc_6125_has_it() {
        for (presented, reference) in [
            ("backend.test", "backend.test"),
            ("Backend.TEST", "backend.test"),
            ("*.zone.test", "a.zone.test"),
            ("*.Zone.test", "A.zone.TEST"),
            ("*.zone.test", "*.zone.test"),
        ] {
            assert!(
                dns_matches(presented, reference),
                "{presented} for {reference}"
            );
        }
        for (presented, reference) in [
            ("backend.test", "other.test"),
            ("backend.test", "a.backend.test"),
            ("*.zone.test", "zone.test"),
            ("*.zone.test", "a.b.zone.test"),
            ("*.zone.test", ".zone.test"),
            // Over a single label, a wildcard stands for nothing.
            ("*.test", "a.test"),
            // A partial wildcard is not one.
            ("a*.zone.test", "ab.zone.test"),
            ("a.zone.test", "*.zone.test"),
            ("*.other.test", "*.zone.test"),
        ] {
            assert!(
                !dns_matches(presented, reference),
                "{presented} for {reference}"
            );
        }
    }

    /// A certificate carries a name among its subject alternative names: a DNS name as
    /// `dns_matches` has it, a URI exactly; its subject's common name never counts.
    #[test]
    fn a_certificate_carries_its_alternative_names_alone() {
        let leaf = |names: &[&str]| {
            X509::from_pem(crate::tls::testing::certificate(names).chain.as_bytes()).unwrap()
        };
        let dns = |name: &str| VerifiedName::Dns(name.to_owned());
        let uri = |name: &str| VerifiedName::Uri(name.to_owned());
        let shown = leaf(&["web.test", "*.zone.test", "spiffe://cluster/ns/shop/sa/web"]);
        assert!(carries(&shown, &[dns("web.test")]));
        assert!(carries(&shown, &[dns("a.zone.test")]));
        assert!(carries(&shown, &[uri("spiffe://cluster/ns/shop/sa/web")]));
        assert!(carries(
            &shown,
            &[dns("other.test"), uri("spiffe://cluster/ns/shop/sa/web")]
        ));
        assert!(!carries(&shown, &[dns("other.test")]));
        assert!(!carries(
            &shown,
            &[uri("spiffe://cluster/ns/shop/sa/other")]
        ));
        assert!(!carries(&shown, &[uri("SPIFFE://cluster/ns/shop/sa/web")]));
        // A DNS name is not a URI, nor a URI a DNS name.
        assert!(!carries(&shown, &[uri("web.test")]));
        assert!(!carries(&shown, &[dns("spiffe://cluster/ns/shop/sa/web")]));
        assert!(!carries(&shown, &[]));
        // A certificate of no alternative names, its subject `none`, carries nothing.
        assert!(!carries(&leaf(&[]), &[dns("none")]));
    }
}
