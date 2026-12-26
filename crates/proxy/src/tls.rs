//! TLS on the client hop ([03 §3](../../docs/03-data-plane.md)): BoringSSL, through
//! `boring` for the setup and `tokio-boring` for the connection.
//!
//! Every connection to a listener starts in one context of the listener's that holds no
//! certificate — its front — and is moved to the context of the certificate for the name
//! it asks for (SNI), against the names the certificates themselves carry. Session
//! tickets are sealed with the front's keys, which BoringSSL rotates every two days, and
//! the front is kept by every config that validates clients as it does: new certificates
//! are new contexts behind the same front, so rotating them does not cost the clients
//! their resumption. The keys never leave the pod.
//!
//! Sessions are resumed by ticket only. BoringSSL's session cache is one table for all
//! the workers behind a lock, which every full handshake would write to.
//!
//! QUIC has contexts of its own, from the same certificates and choosing between them the
//! same way ([16 §1](../../docs/16-http3.md)): TLS 1.3 and HTTP/3 only. quiche takes a
//! context to build its own from, so every worker has one, behind a front that sets
//! nothing but what they share; its tickets are sealed with a key of the front's, so a
//! client resumes whichever worker it reaches. That key is not rotated, where BoringSSL
//! rotates the TCP front's every two days.

use crate::client_certificate;
use crate::forwarding::Showed;
use crate::offered::{Curve, Hello, Key, Offered};
use arc_swap::ArcSwap;
use boring::error::ErrorStack;
use boring::ex_data::Index;
use boring::nid::Nid;
use boring::pkey::Id;
use boring::ssl::{
    AlpnError, ExtensionType, NameType, SniError, Ssl, SslAcceptor, SslAlert, SslContext,
    SslContextBuilder, SslMethod, SslRef, SslSessionCacheMode, SslVerifyMode, SslVersion,
    select_next_proto,
};
use boring::x509::store::X509StoreBuilder;
use boring::x509::{X509, X509Ref};
use edgerush_certificates::{CertificateError, Identity};
use edgerush_config::{
    ClientValidation, ClientValidationMode, CompiledTls, NamedCertificate, PresentedCertificate,
    SharedListeners,
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// What is offered to a client that asks for protocols (ALPN), in the order preferred:
/// HTTP/2, then HTTP/1.1, in the wire form (RFC 7301 §3.1). One that asks for neither, or
/// for nothing, is spoken to in HTTP/1.1 (RFC 9113 §3.2).
const PROTOCOLS: &[u8] = b"\x02h2\x08http/1.1";

/// The protocol a client that is to speak HTTP/2 was given.
pub(crate) const H2: &[u8] = b"h2";

/// What is offered over QUIC: HTTP/3, and nothing else (RFC 9114 §3.1); in the interop
/// build and the tests, HTTP/0.9 as quic-interop-runner speaks it after that (`h3::hq`).
/// quiche is told the same (`h3::Settings`), but this is what decides: a certificate's
/// context brings its own selection.
#[cfg(not(any(test, feature = "interop")))]
const QUIC_PROTOCOLS: &[u8] = b"\x02h3";
#[cfg(any(test, feature = "interop"))]
const QUIC_PROTOCOLS: &[u8] = b"\x02h3\x0ahq-interop";

/// How long the key QUIC's tickets are sealed with is: BoringSSL's name, HMAC and AES
/// keys together.
const TICKET_KEY: usize = 48;

/// Which of a listener's transports a context is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    /// TLS over TCP: TLS 1.2 and 1.3, HTTP/2 and HTTP/1.1.
    Tcp,
    /// QUIC: TLS 1.3, HTTP/3.
    Quic,
}

/// The key exchanges, in the order preferred: the post-quantum hybrid first, then what
/// BoringSSL offers by default. BoringSSL's defaults leave the hybrid out.
const GROUPS: &str = "X25519MLKEM768:X25519:P-256:P-384";

/// A listener's TLS: what a connection is accepted with.
pub(crate) struct Tls {
    front: Arc<Front>,
    /// Its certificates, which the front serves once they are installed.
    certificates: Arc<Certificates>,
    /// The same, in QUIC's contexts.
    quic_certificates: Arc<Certificates>,
    /// What it was made from, which a later snapshot's is compared with.
    source: CompiledTls,
}

/// Where every connection to a listener starts, and whose keys seal its session tickets.
struct Front {
    acceptor: SslAcceptor,
    /// The clients it was made to validate, which a later config must too to keep it.
    validation: Option<ClientValidation>,
    /// The authorities those clients are validated against, read, and the mode.
    authorities: Option<Validating>,
    /// Whether upstreams are told of the certificate a client showed: kept with the
    /// validation, so that a config that changes it drains the connections, which were told
    /// of it, or not, once at their handshake.
    forwards: bool,
    /// The certificates it moves connections to.
    serving: Arc<ArcSwap<Certificates>>,
    /// The certificates a QUIC connection is moved to.
    quic_serving: Arc<ArcSwap<Certificates>>,
    /// What every worker's QUIC context seals its tickets with.
    quic_ticket_key: [u8; TICKET_KEY],
}

/// A listener's certificates, each in a context of its own, and which answers for which
/// name.
struct Certificates {
    names: Names,
    contexts: Vec<SslContext>,
    /// The kind of key each context's certificate holds, in the same order.
    keys: Vec<Key>,
    /// The one for a client that asks for no name; none, and such a client is refused.
    without_sni: Option<usize>,
    /// The listeners sharing the port, where one passes its connections through: a name
    /// that is for one of those is refused as none answers for it. Over TCP it never comes
    /// to a handshake, carried before; over QUIC, which carries nothing through, it would.
    passed: Option<Arc<SharedListeners>>,
}

impl std::fmt::Debug for Tls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tls")
            .field("certificates", &self.certificates.contexts.len())
            .finish_non_exhaustive()
    }
}

/// A certificate that cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TlsError {
    /// The chain is not certificates in PEM.
    #[error("certificate `{name}`: the chain is not PEM certificates: {reason}")]
    Chain {
        /// The certificate's name.
        name: String,
        /// What BoringSSL said.
        reason: String,
    },
    /// The chain has no certificate in it.
    #[error("certificate `{name}`: the chain is empty")]
    Empty {
        /// The certificate's name.
        name: String,
    },
    /// The key is not a private key in PEM.
    #[error("certificate `{name}`: the key is not a PEM private key: {reason}")]
    Key {
        /// The certificate's name.
        name: String,
        /// What BoringSSL said.
        reason: String,
    },
    /// The key is not the one the certificate was issued for.
    #[error("certificate `{name}`: the key is not the certificate's")]
    Mismatch {
        /// The certificate's name.
        name: String,
    },
    /// TLS cannot present the certificate, for its key's kind or its key usage.
    #[error("certificate `{name}`: {reason}")]
    Unpresentable {
        /// The certificate's name.
        name: String,
        /// Why, as [`CertificateError::Unpresentable`] says it.
        reason: String,
    },
    /// An authority trusted to vouch for clients, or for an upstream's endpoints, is not a
    /// certificate in PEM.
    #[error("authority {index}: not a PEM certificate: {reason}")]
    Authority {
        /// Its position among the authorities.
        index: usize,
        /// What was wrong with it.
        reason: String,
    },
    /// BoringSSL would not set up what every certificate is served with. Not known to
    /// happen: the settings are fixed.
    #[error("TLS cannot be set up: {0}")]
    Setup(String),
}

impl Tls {
    /// What `source`'s certificates are served with, behind a front of its own.
    ///
    /// # Errors
    ///
    /// A [`TlsError`] for the first certificate or authority that cannot be used.
    pub(crate) fn new(source: &CompiledTls) -> Result<Self, TlsError> {
        let authorities = authorities_of(source)?;
        let certificates = Arc::new(Certificates::new(
            source,
            authorities.as_ref(),
            Transport::Tcp,
        )?);
        let quic_certificates = Arc::new(Certificates::new(
            source,
            authorities.as_ref(),
            Transport::Quic,
        )?);
        let serving = Arc::new(ArcSwap::new(Arc::clone(&certificates)));
        let quic_serving = Arc::new(ArcSwap::new(Arc::clone(&quic_certificates)));
        let front = Front::acceptor(authorities.as_ref(), &serving)?;
        let mut quic_ticket_key = [0; TICKET_KEY];
        boring::rand::rand_bytes(&mut quic_ticket_key)
            .map_err(|error| TlsError::Setup(error.to_string()))?;
        Ok(Self {
            front: Arc::new(Front {
                acceptor: front,
                validation: source.client_validation.clone(),
                authorities,
                forwards: source.forwards_client_certificate,
                serving,
                quic_serving,
                quic_ticket_key,
            }),
            certificates,
            quic_certificates,
            source: source.clone(),
        })
    }

    /// What `source` is served with where `previous` was: behind `previous`'s front, and
    /// so with its ticket keys, if both validate clients alike and forward their
    /// certificates alike; otherwise as new. The certificates are served once
    /// [`Tls::install`] is called.
    ///
    /// # Errors
    ///
    /// A [`TlsError`] for the first certificate or authority that cannot be used.
    pub(crate) fn after(previous: &Self, source: &CompiledTls) -> Result<Self, TlsError> {
        if previous.front.validation != source.client_validation
            || previous.front.forwards != source.forwards_client_certificate
        {
            return Self::new(source);
        }
        let authorities = authorities_of(source)?;
        Ok(Self {
            front: Arc::clone(&previous.front),
            certificates: Arc::new(Certificates::new(
                source,
                authorities.as_ref(),
                Transport::Tcp,
            )?),
            quic_certificates: Arc::new(Certificates::new(
                source,
                authorities.as_ref(),
                Transport::Quic,
            )?),
            source: source.clone(),
        })
    }

    /// Serves these certificates from now on, in place of whatever the front served.
    pub(crate) fn install(&self) {
        self.front.serving.store(Arc::clone(&self.certificates));
        self.front
            .quic_serving
            .store(Arc::clone(&self.quic_certificates));
    }

    /// A worker's QUIC front, for quiche to build its context from: no certificate of its
    /// own, the clients validated as over TCP, and every connection moved to the QUIC
    /// context of the certificate for the name it asks for. Its tickets are sealed with
    /// [`Tls::quic_ticket_key`], which quiche is to be given too.
    pub(crate) fn quic_context(&self) -> Result<SslContextBuilder, TlsError> {
        let mut builder = protocol_quic()?;
        if let Some(authorities) = &self.front.authorities {
            validate_clients(&mut builder, authorities)?;
        }
        choose_by_name(&mut builder, &self.front.quic_serving)?;
        Ok(builder)
    }

    /// What every worker's QUIC context seals its session tickets with.
    pub(crate) fn quic_ticket_key(&self) -> &[u8] {
        &self.front.quic_ticket_key
    }

    /// What connections are accepted with.
    pub(crate) fn acceptor(&self) -> &SslAcceptor {
        &self.front.acceptor
    }

    /// What the client of `ssl`, its handshake done, showed, where this validates clients
    /// (03 §5): whether it showed a certificate, whether that verified, and the name it
    /// gives; and what upstreams are told of it, where this forwards client certificates
    /// and it verified. A verify callback that lets any through (`AllowInsecureFallback`)
    /// leaves the verification's result to say so. None where this validates no clients:
    /// nothing is read, and a rule asking for a certificate refuses every request.
    pub(crate) fn showed(&self, ssl: &SslRef) -> Option<Showed> {
        self.front.validation.as_ref()?;
        let Some(certificate) = ssl.peer_certificate() else {
            return Some(Showed::nothing());
        };
        Some(self.verified(&certificate, ssl.verify_result().is_ok()))
    }

    /// Whether upstreams are told of the certificates its clients show.
    #[cfg(test)]
    pub(crate) fn forwards_client_certificate(&self) -> bool {
        self.front.forwards
    }

    /// Whether this validates clients, and so reads what they show.
    pub(crate) fn validates_clients(&self) -> bool {
        self.front.validation.is_some()
    }

    /// The same over QUIC, for `quic`, its handshake done.
    pub(crate) fn quic_showed(&self, quic: &quiche::Connection) -> Option<Showed> {
        self.front.validation.as_ref()?;
        let Some(der) = quic.peer_cert() else {
            return Some(Showed::nothing());
        };
        // A certificate BoringSSL read in the handshake reads again.
        let Ok(certificate) = X509::from_der(der) else {
            return Some(Showed::unverified());
        };
        Some(self.verified(&certificate, quic.peer_cert_verified()))
    }

    /// What a client that showed `certificate` showed, `verified` or not.
    fn verified(&self, certificate: &X509Ref, verified: bool) -> Showed {
        if !verified {
            return Showed::unverified();
        }
        let name = certificate
            .to_der()
            .ok()
            .and_then(|der| crate::client_name::of(&der));
        let header = if self.front.forwards {
            client_certificate::value(certificate)
        } else {
            None
        };
        Showed::verified(name, header)
    }

    /// Whether this was made from `source`, and can serve a snapshot that has it.
    pub(crate) fn is_for(&self, source: &CompiledTls) -> bool {
        self.source == *source
    }

    /// Whether this and `other` are behind the same front: they seal session tickets with
    /// the same keys, and validate clients alike, since a config keeps a front only while
    /// it validates clients as the front was made to.
    pub(crate) fn same_front(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.front, &other.front)
    }

    /// The listeners sharing its port, where two or more do.
    pub(crate) fn shared_by(&self) -> Option<&Arc<SharedListeners>> {
        self.source.shared_by.as_ref()
    }

    /// Whether this and `other` tell the same listeners apart, or none.
    pub(crate) fn shares_alike(&self, other: &Self) -> bool {
        self.source.shared_by == other.source.shared_by
    }
}

impl Front {
    /// Its context: one with no certificate, which moves every connection to the certificate it
    /// asked for among those `serving` holds at the time.
    fn acceptor(
        authorities: Option<&Validating>,
        serving: &Arc<ArcSwap<Certificates>>,
    ) -> Result<SslAcceptor, TlsError> {
        let setup = |error: ErrorStack| TlsError::Setup(error.to_string());
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).map_err(setup)?;
        tcp_settings(&mut builder)?;
        // What a connection is held to is set when it starts, here: the certificate's
        // context it is moved to does not change it.
        if let Some(authorities) = authorities {
            validate_clients(&mut builder, authorities)?;
        }
        choose_by_name(&mut builder, serving)?;
        Ok(builder.build())
    }
}

/// Where a connection keeps what its ClientHello offers, between the two callbacks.
fn offered_index() -> Result<Index<Ssl, Offered>, TlsError> {
    static INDEX: std::sync::OnceLock<Option<Index<Ssl, Offered>>> = std::sync::OnceLock::new();
    // BoringSSL's indices are the process's, never given back: one, for every context.
    INDEX
        .get_or_init(|| Ssl::new_ex_index().ok())
        .ok_or_else(|| TlsError::Setup("no index for what a ClientHello offers".to_owned()))
}

/// Moves every connection a front starts to the context of the certificate for the name it
/// asked for, among those `serving` holds at the time, or of the listener's certificate
/// for a client that asked for none. Among the certificates for a name, the first whose key
/// the client can verify a signature by, as its ClientHello offers, read before anything
/// else of it as Envoy and HAProxy read it ([`Offered`]); none it can, the first. A name no
/// certificate carries, or no name where the listener has no certificate for that, is
/// refused with a fatal unrecognized_name alert (RFC 9325 §3.7), as NGINX's
/// `ssl_reject_handshake` does: never one of the others. Refused there, by the name's own
/// callback, and not in the early one, whose refusals BoringSSL answers with
/// handshake_failure.
fn choose_by_name(
    builder: &mut SslContextBuilder,
    serving: &Arc<ArcSwap<Certificates>>,
) -> Result<(), TlsError> {
    let index = offered_index()?;
    builder.set_select_certificate_callback(move |mut hello| {
        let offered = Offered::of(&Hello {
            schemes: hello.get_extension(ExtensionType::SIGNATURE_ALGORITHMS),
            groups: hello.get_extension(ExtensionType::SUPPORTED_GROUPS),
            versions: hello.get_extension(ExtensionType::SUPPORTED_VERSIONS),
            suites: hello.ciphers(),
        });
        hello.ssl_mut().set_ex_data(index, offered);
        Ok(())
    });
    let serving = Arc::clone(serving);
    // Called for every handshake, a name asked for or not, after the early callback.
    builder.set_servername_callback(move |ssl, alert| {
        let certificates = serving.load();
        let offered = ssl.ex_data(index).copied().unwrap_or_default();
        let usable = |at: usize| {
            certificates
                .keys
                .get(at)
                .is_some_and(|key| offered.can_use(*key))
        };
        let asked = ssl.servername(NameType::HOST_NAME);
        let passed = certificates
            .passed
            .as_ref()
            .is_some_and(|shared| shared.passes_through(asked));
        let chosen = match asked {
            _ if passed => None,
            Some(asked) => certificates.names.choose(asked, usable),
            None => certificates.without_sni,
        };
        let Some(context) = chosen.and_then(|at| certificates.contexts.get(at)) else {
            *alert = SslAlert::UNRECOGNIZED_NAME;
            return Err(SniError::ALERT_FATAL);
        };
        // Only fails for a context with no certificate, which none of these is.
        let _moved = ssl.set_ssl_context(context);
        Ok(())
    });
    Ok(())
}

/// The kind of key `leaf` holds.
fn key_of(leaf: &X509) -> Key {
    let Ok(key) = leaf.public_key() else {
        return Key::Other;
    };
    match key.id() {
        Id::RSA => Key::Rsa,
        Id::EC => match key.ec_key().ok().and_then(|key| key.group().curve_name()) {
            Some(Nid::X9_62_PRIME256V1) => Key::Ecdsa(Curve::P256),
            Some(Nid::SECP384R1) => Key::Ecdsa(Curve::P384),
            Some(Nid::SECP521R1) => Key::Ecdsa(Curve::P521),
            _ => Key::Other,
        },
        _ => Key::Other,
    }
}

impl Certificates {
    fn new(
        source: &CompiledTls,
        authorities: Option<&Validating>,
        transport: Transport,
    ) -> Result<Self, TlsError> {
        let setup = |error: ErrorStack| TlsError::Setup(error.to_string());
        let mut names = Names {
            refused: source
                .refused
                .iter()
                .map(|name| name.to_ascii_lowercase())
                .collect(),
            ..Names::default()
        };
        let mut contexts = Vec::with_capacity(source.certificates.len());
        let mut keys = Vec::with_capacity(source.certificates.len());
        for (index, presented) in source.certificates.iter().enumerate() {
            let certificate = &presented.certificate;
            let context = match transport {
                Transport::Tcp => {
                    let mut builder =
                        SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).map_err(setup)?;
                    tcp_settings(&mut builder)?;
                    let leaf = present(&mut builder, certificate)?;
                    // As the front: whatever this context's own settings, it is the front's
                    // that hold, and these are kept the same so that nothing rests on which.
                    if let Some(authorities) = authorities {
                        validate_clients(&mut builder, authorities)?;
                    }
                    names.add(presented, &leaf, index);
                    keys.push(key_of(&leaf));
                    builder.build().into_context()
                }
                Transport::Quic => {
                    let mut builder = protocol_quic()?;
                    let leaf = present(&mut builder, certificate)?;
                    if let Some(authorities) = authorities {
                        validate_clients(&mut builder, authorities)?;
                    }
                    names.add(presented, &leaf, index);
                    keys.push(key_of(&leaf));
                    builder.build()
                }
            };
            contexts.push(context);
        }
        Ok(Self {
            names,
            contexts,
            keys,
            without_sni: source.without_sni,
            passed: source
                .shared_by
                .as_ref()
                .filter(|shared| shared.passes_some())
                .map(Arc::clone),
        })
    }
}

/// The authorities a listener's clients are validated against, read, and what becomes of
/// a client they do not vouch for.
pub(crate) struct Validating {
    authorities: Vec<X509>,
    mode: ClientValidationMode,
}

/// The authorities `source` trusts to vouch for clients, read, if it validates them.
fn authorities_of(source: &CompiledTls) -> Result<Option<Validating>, TlsError> {
    source
        .client_validation
        .as_ref()
        .map(|validation| {
            Ok(Validating {
                authorities: authorities(&validation.authorities)?,
                mode: validation.mode,
            })
        })
        .transpose()
}

/// The certificates of the authorities trusted to vouch for clients or for an upstream's
/// endpoints, read.
pub(crate) fn authorities(pems: &[String]) -> Result<Vec<X509>, TlsError> {
    edgerush_certificates::authorities(pems).map_err(|error| TlsError::Authority {
        index: error.index,
        reason: error.reason,
    })
}

/// Has a context ask every client for a certificate the authorities of `validating` vouch
/// for, naming them to the client, as nginx and HAProxy do, so one with several
/// certificates can tell which to show; and refuse one that shows none, unless the mode
/// lets it through, whatever it shows, as nginx's `optional_no_ca` and Envoy's
/// `ACCEPT_UNTRUSTED` do.
fn validate_clients(
    builder: &mut SslContextBuilder,
    validating: &Validating,
) -> Result<(), TlsError> {
    let setup = |error: ErrorStack| TlsError::Setup(error.to_string());
    let mut trusted = X509StoreBuilder::new().map_err(setup)?;
    for authority in &validating.authorities {
        trusted.add_cert(authority.clone()).map_err(setup)?;
        builder.add_client_ca(authority).map_err(setup)?;
    }
    // Only these: the machine's own store is not consulted.
    builder
        .set_verify_cert_store(trusted.build())
        .map_err(setup)?;
    match validating.mode {
        ClientValidationMode::AllowValidOnly => {
            builder.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        }
        // Asked, and let through whatever the chain's verification says of it.
        ClientValidationMode::AllowInsecureFallback => {
            builder.set_verify_callback(SslVerifyMode::PEER, |_, _| true);
        }
    }
    Ok(())
}

/// What every TCP context of a listener's is set up with, beside Mozilla's intermediate
/// profile (TLS 1.2 and 1.3, and for 1.2 only forward-secret AEAD suites): the key
/// exchanges; tickets and no cache; the protocols.
fn tcp_settings(builder: &mut SslContextBuilder) -> Result<(), TlsError> {
    let setup = |error: ErrorStack| TlsError::Setup(error.to_string());
    builder.set_curves_list(GROUPS).map_err(setup)?;
    builder.set_session_cache_mode(SslSessionCacheMode::OFF);
    // Called only for a client that offers ALPN: one that offers none of ours is refused
    // with no_application_protocol (RFC 7301 §3.2, RFC 9325 §3.8), and one that offers no
    // ALPN at all is served HTTP/1.1 (03 §3).
    builder.set_alpn_select_callback(|_ssl, offered| {
        select_next_proto(PROTOCOLS, offered).ok_or(AlpnError::ALERT_FATAL)
    });
    Ok(())
}

/// What every QUIC context of a listener's is set up with: TLS 1.3 alone, as QUIC requires
/// (RFC 9001 §4.2); the key exchanges; tickets and no cache; HTTP/3.
fn protocol_quic() -> Result<SslContextBuilder, TlsError> {
    let setup = |error: ErrorStack| TlsError::Setup(error.to_string());
    let mut builder = SslContextBuilder::new(SslMethod::tls()).map_err(setup)?;
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(setup)?;
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .map_err(setup)?;
    builder.set_curves_list(GROUPS).map_err(setup)?;
    builder.set_session_cache_mode(SslSessionCacheMode::OFF);
    builder.set_alpn_select_callback(|_ssl, offered| {
        select_next_proto(QUIC_PROTOCOLS, offered).ok_or(AlpnError::NOACK)
    });
    Ok(builder)
}

/// Has `builder` present `certificate`, and returns the certificate itself, whose names
/// are for the caller to file.
fn present(
    builder: &mut SslContextBuilder,
    certificate: &NamedCertificate,
) -> Result<X509, TlsError> {
    let setup = |error: ErrorStack| TlsError::Setup(error.to_string());
    let identity = identity(certificate)?;
    builder.set_certificate(&identity.leaf).map_err(setup)?;
    for intermediate in identity.intermediates {
        builder.add_extra_chain_cert(intermediate).map_err(setup)?;
    }
    builder.set_private_key(&identity.key).map_err(setup)?;
    Ok(identity.leaf)
}

/// Reads `named` as translation read it before it came ([`edgerush_certificates`]), errors
/// saying which certificate.
///
/// # Errors
///
/// A [`TlsError`] for a chain or key that cannot be read, a key not the certificate's, or a
/// certificate TLS cannot present.
pub(crate) fn identity(named: &NamedCertificate) -> Result<Identity, TlsError> {
    Identity::read(&named.certificate).map_err(|error| {
        let name = named.name.clone();
        let reason = error.to_string();
        match error {
            CertificateError::Chain(reason) => TlsError::Chain { name, reason },
            CertificateError::Empty => TlsError::Empty { name },
            CertificateError::Key(reason) => TlsError::Key { name, reason },
            CertificateError::Mismatch => TlsError::Mismatch { name },
            CertificateError::Unpresentable(_) => TlsError::Unpresentable { name, reason },
        }
    })
}

/// Which certificates answer for which name: by the names the listener states for them,
/// or, where it states none, the DNS names in their subject alternative names; exact names
/// before wildcards, wildcards before one stated for every name (`*`), and among
/// certificates that answer for the name at the first of these it meets, those in their
/// order. A name the listener refuses, or that no certificate answers for, is answered by
/// none.
#[derive(Debug, Default)]
struct Names {
    /// The names refused before any certificate is looked at, in lower case.
    refused: HashSet<String>,
    /// By the name, in lower case.
    exact: HashMap<String, Vec<usize>>,
    /// By what follows the `*.`, in lower case: a wildcard stands for one label, whole
    /// (RFC 6125 §6.4.3).
    wildcard: HashMap<String, Vec<usize>>,
    /// Those stated for every name.
    any: Vec<usize>,
}

impl Names {
    fn add(&mut self, presented: &PresentedCertificate, leaf: &X509, index: usize) {
        // Stated, they are the only ones: whatever else it carries is another's to answer.
        if let Some(stated) = &presented.names {
            for name in stated {
                self.add_name(name, index);
            }
            return;
        }
        let Some(alternatives) = leaf.subject_alt_names() else {
            return;
        };
        // A `*` a certificate carries is no DNS name a client could ask for (RFC 6125 §6.4.3):
        // only a listener makes a certificate answer for every name.
        for name in alternatives
            .iter()
            .filter_map(|name| name.dnsname())
            .filter(|name| *name != "*")
        {
            self.add_name(name, index);
        }
    }

    fn add_name(&mut self, name: &str, index: usize) {
        let answering = if name == "*" {
            &mut self.any
        } else {
            let name = name.to_ascii_lowercase();
            match name.strip_prefix("*.") {
                Some(parent) => self.wildcard.entry(parent.to_owned()).or_default(),
                None => self.exact.entry(name).or_default(),
            }
        };
        answering.push(index);
    }

    /// The certificate for a client that asked for `name`, if one answers for it and the
    /// listener does not refuse it: of those that answer for it at its most specific, the
    /// first `usable` says the client can use, or the first.
    fn choose(&self, name: &str, usable: impl Fn(usize) -> bool) -> Option<usize> {
        // Once for a handshake, which does far more than this.
        let name = name.to_ascii_lowercase();
        if self.refused.contains(&name) {
            return None;
        }
        let answering = self
            .exact
            .get(&name)
            .or_else(|| {
                name.split_once('.')
                    .filter(|(label, _)| !label.is_empty())
                    .and_then(|(_, parent)| self.wildcard.get(parent))
            })
            .map(Vec::as_slice)
            .unwrap_or(&self.any);
        answering
            .iter()
            .copied()
            .find(|&at| usable(at))
            .or_else(|| answering.first().copied())
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! Certificates made on the spot, for tests that need a server to present one.

    pub(crate) use edgerush_certificates::testing::certificate;
    use edgerush_config::{Certificate, NamedCertificate, PresentedCertificate};

    /// `certificate`, known by `name` as a listener or an upstream names it.
    pub(crate) fn named(name: &str, certificate: Certificate) -> NamedCertificate {
        NamedCertificate {
            name: name.to_owned(),
            certificate,
        }
    }

    /// `certificate`, known by `name`, as a listener presents it: for the names it carries.
    pub(crate) fn presented(name: &str, certificate: Certificate) -> PresentedCertificate {
        PresentedCertificate {
            certificate: named(name, certificate),
            names: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{certificate, named, presented};
    use super::*;
    use edgerush_config::Certificate;
    use proptest::prelude::*;

    fn names(certificates: &[&[&str]]) -> Names {
        let mut names = Names::default();
        for (index, carried) in certificates.iter().enumerate() {
            for name in *carried {
                names.add_name(name, index);
            }
        }
        names
    }

    #[test]
    fn a_name_is_answered_by_the_certificate_that_carries_it() {
        let names = names(&[&["default.test"], &["a.test", "*.b.test"], &["c.test"]]);
        assert_eq!(names.choose("a.test", |_| true), Some(1));
        assert_eq!(names.choose("c.test", |_| true), Some(2));
        assert_eq!(names.choose("default.test", |_| true), Some(0));
        // Names are not told apart by case.
        assert_eq!(names.choose("A.Test", |_| true), Some(1));
        // A wildcard stands for one whole label: not none, not two.
        assert_eq!(names.choose("x.b.test", |_| true), Some(1));
        assert_eq!(names.choose("b.test", |_| true), None);
        assert_eq!(names.choose("y.x.b.test", |_| true), None);
        assert_eq!(names.choose(".b.test", |_| true), None);
        // Nobody's name: none, not the first (RFC 9325 §3.7).
        assert_eq!(names.choose("elsewhere.test", |_| true), None);
        assert_eq!(names.choose("", |_| true), None);
    }

    #[test]
    fn an_exact_name_comes_before_a_wildcard_and_the_first_before_the_rest() {
        let names = names(&[&["*.x.test"], &["a.x.test"], &["a.x.test", "*.x.test"]]);
        assert_eq!(names.choose("a.x.test", |_| true), Some(1));
        assert_eq!(names.choose("b.x.test", |_| true), Some(0));
    }

    #[test]
    fn a_refused_name_is_answered_by_none_whatever_carries_it() {
        let mut names = names(&[&["*.x.test"], &["b.x.test"]]);
        names.refused = ["a.x.test".to_owned(), "b.x.test".to_owned()].into();
        // Refused before the wildcard, and before an exact name alike, in any letter case.
        assert_eq!(names.choose("a.x.test", |_| true), None);
        assert_eq!(names.choose("B.X.test", |_| true), None);
        assert_eq!(names.choose("c.x.test", |_| true), Some(0));
    }

    #[test]
    fn a_name_none_other_answers_for_is_answered_by_the_one_stated_for_every_name() {
        let mut names = names(&[&["a.test"], &["*"], &["*.b.test"], &["*"]]);
        assert_eq!(names.choose("a.test", |_| true), Some(0));
        assert_eq!(names.choose("x.b.test", |_| true), Some(2));
        // The first stated for every name, for any other, however deep or odd.
        assert_eq!(names.choose("elsewhere.test", |_| true), Some(1));
        assert_eq!(names.choose("y.x.b.test", |_| true), Some(1));
        assert_eq!(names.choose("b.test", |_| true), Some(1));
        // Refused before it as before any.
        names.refused = ["refused.test".to_owned()].into();
        assert_eq!(names.choose("refused.test", |_| true), None);
    }

    #[test]
    fn a_star_a_certificate_carries_makes_it_answer_for_no_other_name() {
        let carrying = presented("carrying", certificate(&["*", "a.test"]));
        let leaf = X509::from_pem(carrying.certificate.certificate.chain.as_bytes()).unwrap();
        let mut names = Names::default();
        names.add(&carrying, &leaf, 0);
        assert_eq!(names.choose("a.test", |_| true), Some(0));
        assert_eq!(names.choose("elsewhere.test", |_| true), None);
    }

    #[test]
    fn of_a_names_certificates_the_first_the_client_can_use_is_chosen() {
        let names = names(&[
            &["a.test"],
            &["a.test"],
            &["*.b.test"],
            &["*.b.test"],
            &["*.test"],
        ]);
        assert_eq!(names.choose("a.test", |at| at == 1), Some(1));
        assert_eq!(names.choose("a.test", |at| at != 1), Some(0));
        assert_eq!(names.choose("x.b.test", |at| at == 3), Some(3));
        // None it can use: the first, the handshake left to fail as it would.
        assert_eq!(names.choose("a.test", |_| false), Some(0));
        // The most specific first: a certificate it can use for a less specific name is
        // not one for this name.
        assert_eq!(names.choose("x.b.test", |at| at == 4), Some(2));
    }

    proptest! {
        /// Against a naive reading of the rules: every certificate's names in order, an
        /// exact match anywhere first, then the first wildcard that covers the name, then
        /// the first stated for every name; among those at the first of these that any
        /// answers at, the first the client can use, or else the first.
        #[test]
        fn choosing_agrees_with_a_naive_reading(
            certificates in prop::collection::vec(
                prop::collection::vec("\\*|(\\*\\.)?[ab]{1,2}(\\.[ab]{1,2}){0,2}", 0..4),
                1..5,
            ),
            asked in "[ab.]{0,8}",
            usable in prop::collection::vec(prop::bool::ANY, 5),
        ) {
            let carried: Vec<Vec<&str>> = certificates
                .iter()
                .map(|names| names.iter().map(String::as_str).collect())
                .collect();
            let borrowed: Vec<&[&str]> = carried.iter().map(Vec::as_slice).collect();
            let chosen = names(&borrowed).choose(&asked, |at| usable[at]);

            let answering = |answers: &dyn Fn(&[&str]) -> bool| -> Vec<usize> {
                (0..carried.len()).filter(|&at| answers(&carried[at])).collect()
            };
            let exact = answering(&|names| names.contains(&asked.as_str()));
            let wildcard = answering(&|names| {
                names.iter().any(|name| {
                    name.strip_prefix("*.").is_some_and(|parent| {
                        asked
                            .split_once('.')
                            .is_some_and(|(label, rest)| !label.is_empty() && rest == parent)
                    })
                })
            });
            let star = answering(&|names| names.contains(&"*"));
            let level = [exact, wildcard, star]
                .into_iter()
                .find(|level| !level.is_empty())
                .unwrap_or_default();
            let expected = level
                .iter()
                .copied()
                .find(|&at| usable[at])
                .or_else(|| level.first().copied());
            prop_assert_eq!(chosen, expected);
        }
    }

    #[test]
    fn a_listener_with_usable_certificates_is_set_up() {
        let source = CompiledTls {
            certificates: vec![
                presented("a", certificate(&["a.test"])),
                presented("b", certificate(&["b.test"])),
            ],
            without_sni: Some(0),
            refused: Vec::new(),
            client_validation: None,
            forwards_client_certificate: false,
            shared_by: None,
        };
        let tls = Tls::new(&source).unwrap();
        assert!(tls.is_for(&source));
        let other = CompiledTls {
            certificates: vec![presented("a", certificate(&["a.test"]))],
            without_sni: Some(0),
            refused: Vec::new(),
            client_validation: None,
            forwards_client_certificate: false,
            shared_by: None,
        };
        assert!(!tls.is_for(&other));
    }

    #[test]
    fn a_certificate_that_cannot_be_used_is_refused_and_said_which() {
        let good = certificate(&["a.test"]);
        // The good one first, then the one to refuse, which errors name.
        let tls = |certificates: Vec<Certificate>| {
            Tls::new(&CompiledTls {
                certificates: certificates
                    .into_iter()
                    .zip(["good", "bad"])
                    .map(|(certificate, name)| presented(name, certificate))
                    .collect(),
                without_sni: Some(0),
                refused: Vec::new(),
                client_validation: None,
                forwards_client_certificate: false,
                shared_by: None,
            })
            .map(|_| ())
        };
        // Text with no PEM in it is no certificates; a PEM block that is not one is an error.
        let nothing = Certificate {
            chain: "not a certificate".to_owned(),
            ..good.clone()
        };
        assert_eq!(
            tls(vec![good.clone(), nothing]),
            Err(TlsError::Empty {
                name: "bad".to_owned()
            })
        );
        let broken = Certificate {
            chain: "-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n"
                .to_owned(),
            ..good.clone()
        };
        assert!(matches!(
            tls(vec![good.clone(), broken]),
            Err(TlsError::Chain { name, .. }) if name == "bad"
        ));
        let key = Certificate {
            key: "not a key".to_owned(),
            ..good.clone()
        };
        assert!(matches!(
            tls(vec![key]),
            Err(TlsError::Key { name, .. }) if name == "good"
        ));
        let mismatched = Certificate {
            key: certificate(&["b.test"]).key,
            ..good.clone()
        };
        assert_eq!(
            tls(vec![good.clone(), mismatched]),
            Err(TlsError::Mismatch {
                name: "bad".to_owned()
            })
        );
        // An authority's own, for signing certificates and not handshakes.
        let authority =
            edgerush_certificates::testing::Authority::new("root").issue_authority("intermediate");
        assert!(matches!(
            tls(vec![good, authority]),
            Err(TlsError::Unpresentable { name, .. }) if name == "bad"
        ));
        let validated = |authorities: Vec<String>| {
            Tls::new(&CompiledTls {
                certificates: vec![presented("a", certificate(&["a.test"]))],
                without_sni: Some(0),
                refused: Vec::new(),
                client_validation: Some(edgerush_config::ClientValidation {
                    authorities,
                    mode: edgerush_config::ClientValidationMode::AllowValidOnly,
                }),
                forwards_client_certificate: false,
                shared_by: None,
            })
            .map(|_| ())
        };
        assert_eq!(validated(vec![certificate(&["ca"]).chain]), Ok(()));
        assert!(matches!(
            validated(vec![certificate(&["ca"]).chain, "no PEM".to_owned()]),
            Err(TlsError::Authority { index: 1, .. })
        ));
    }

    mod quic {
        //! The same listener's TLS over QUIC (16 §1): its certificates by name, its client
        //! validation, and tickets that resume on any worker.

        use super::*;
        use crate::forwarding::Shown;
        use crate::h3_peer::{Pipe, client_config, client_config_over, client_for, id};
        use crate::h3_peer::{client_addr, server_addr, server_config};
        use boring::ssl::{SslContextBuilder, SslMethod};

        /// A worker's QUIC configuration for `tls`, as the driver makes one.
        fn worker_config(tls: &Tls) -> quiche::Config {
            let mut config = server_config(tls.quic_context().unwrap());
            config.set_ticket_key(tls.quic_ticket_key()).unwrap();
            config
        }

        /// A handshake between `client` and a server of `server`'s, as far as it goes.
        fn handshake(client: quiche::Connection, server: &mut quiche::Config) -> Pipe {
            let accepted =
                quiche::accept(&id(0xa5, 17), None, server_addr(), client_addr(), server).unwrap();
            let mut pipe = Pipe::of(client, accepted);
            pipe.advance();
            pipe
        }

        fn der(certificate: &Certificate) -> Vec<u8> {
            X509::from_pem(certificate.chain.as_bytes())
                .unwrap()
                .to_der()
                .unwrap()
        }

        /// The certificate for the name asked for, the one named for a client that asks
        /// for none, and HTTP/3 the protocol agreed: the certificate's own context speaks
        /// QUIC's, not TCP's, whose protocols would refuse `h3` once the handshake had
        /// moved to it. A name no certificate carries is refused with unrecognized_name, as
        /// over TCP: QUIC's CRYPTO_ERROR for alert 112 (RFC 9001 §4.8), and so is no name
        /// where the listener names no certificate for it.
        #[test]
        fn a_client_is_shown_the_certificate_for_its_name_and_speaks_http3() {
            let (a, b) = (certificate(&["a.test"]), certificate(&["b.test"]));
            let listener = |without_sni| {
                Tls::new(&CompiledTls {
                    certificates: vec![presented("a", a.clone()), presented("b", b.clone())],
                    without_sni,
                    refused: Vec::new(),
                    client_validation: None,
                    forwards_client_certificate: false,
                    shared_by: None,
                })
                .unwrap()
            };
            let tls = listener(Some(1));
            let client = |name: Option<&str>| {
                quiche::connect(
                    name,
                    &id(0xc1, 16),
                    client_addr(),
                    server_addr(),
                    &mut client_config(),
                )
                .unwrap()
            };
            for (name, shown) in [(Some("a.test"), &a), (Some("b.test"), &b), (None, &b)] {
                let pipe = handshake(client(name), &mut worker_config(&tls));
                assert!(pipe.server.is_established(), "{name:?}");
                assert_eq!(pipe.client.application_proto(), b"h3", "{name:?}");
                assert_eq!(pipe.client.peer_cert(), Some(&der(shown)[..]), "{name:?}");
            }
            const UNRECOGNIZED_NAME: u64 = 0x100 + 112;
            for (tls, name) in [(&tls, Some("c.test")), (&listener(None), None)] {
                let pipe = handshake(client(name), &mut worker_config(tls));
                assert!(!pipe.server.is_established(), "{name:?}");
                assert_eq!(
                    pipe.client.peer_error().map(|error| error.error_code),
                    Some(UNRECOGNIZED_NAME),
                    "{name:?}"
                );
            }
        }

        /// A name a listener sharing the port passes through is refused over QUIC with
        /// unrecognized_name, whatever certificate carries it: QUIC carries nothing
        /// through, and the name is not served here (17 §2). The others are served.
        #[test]
        fn a_name_passed_through_is_refused_over_quic() {
            let yaml = r#"
listeners:
  web: { address: "[::]:443", protocol: https, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate, tls: { certificates: [], without_sni: none, shared_by: [{ hostnames: [{ name: "*" }] }, { hostnames: [{ name: passed.test }], passes_through: true }] } }
routes: []
upstreams: {}
"#;
            let config: edgerush_config::Config = serde_saphyr::from_str(yaml).unwrap();
            let compiled = edgerush_config::compile(&config).unwrap();
            let shared_by = compiled.listeners()[0]
                .tls
                .as_ref()
                .and_then(|tls| tls.shared_by.clone());
            assert!(shared_by.is_some());
            let both = certificate(&["served.test", "passed.test"]);
            let tls = Tls::new(&CompiledTls {
                certificates: vec![presented("both", both.clone())],
                without_sni: None,
                refused: Vec::new(),
                client_validation: None,
                forwards_client_certificate: false,
                shared_by,
            })
            .unwrap();
            let client = |name: &str| {
                quiche::connect(
                    Some(name),
                    &id(0xc1, 16),
                    client_addr(),
                    server_addr(),
                    &mut client_config(),
                )
                .unwrap()
            };
            let pipe = handshake(client("served.test"), &mut worker_config(&tls));
            assert!(pipe.server.is_established());
            assert_eq!(pipe.client.peer_cert(), Some(&der(&both)[..]));
            const UNRECOGNIZED_NAME: u64 = 0x100 + 112;
            let pipe = handshake(client("Passed.test"), &mut worker_config(&tls));
            assert!(!pipe.server.is_established());
            assert_eq!(
                pipe.client.peer_error().map(|error| error.error_code),
                Some(UNRECOGNIZED_NAME)
            );
        }

        /// Over QUIC as over TCP, of two certificates for one name a client is given the
        /// first whose key it can verify a signature by: QUIC's TLS is 1.3's, so its
        /// signature schemes decide.
        #[test]
        fn of_two_certificates_for_a_name_a_quic_client_is_given_one_it_can_verify() {
            let rsa = edgerush_certificates::testing::rsa_certificate(&["both.test"]);
            let ecdsa = certificate(&["both.test"]);
            let tls = Tls::new(&CompiledTls {
                certificates: vec![
                    presented("rsa", rsa.clone()),
                    presented("ecdsa", ecdsa.clone()),
                ],
                without_sni: None,
                refused: Vec::new(),
                client_validation: None,
                forwards_client_certificate: false,
                shared_by: None,
            })
            .unwrap();
            let offering = |schemes: &str| {
                let mut builder = SslContextBuilder::new(SslMethod::tls()).unwrap();
                builder.set_sigalgs_list(schemes).unwrap();
                client_config_over(builder)
            };
            for (schemes, shown) in [
                ("ECDSA+SHA256", &ecdsa),
                ("RSA-PSS+SHA256", &rsa),
                ("ECDSA+SHA256:RSA-PSS+SHA256", &rsa),
            ] {
                let client = client_for("both.test", &mut offering(schemes));
                let pipe = handshake(client, &mut worker_config(&tls));
                assert!(pipe.server.is_established(), "{schemes}");
                assert_eq!(pipe.client.peer_cert(), Some(&der(shown)[..]), "{schemes}");
            }
        }

        /// Over QUIC as over TCP, a certificate whose names the listener states answers
        /// for those alone, whatever else it carries.
        #[test]
        fn a_certificate_answers_over_quic_for_the_names_stated_for_it_alone() {
            let (wide, b) = (certificate(&["a.test", "b.test"]), certificate(&["b.test"]));
            let tls = Tls::new(&CompiledTls {
                certificates: vec![
                    PresentedCertificate {
                        certificate: named("wide", wide.clone()),
                        names: Some(vec!["a.test".to_owned()]),
                    },
                    presented("b", b.clone()),
                ],
                without_sni: None,
                refused: Vec::new(),
                client_validation: None,
                forwards_client_certificate: false,
                shared_by: None,
            })
            .unwrap();
            for (name, shown) in [("a.test", &wide), ("b.test", &b)] {
                let client = quiche::connect(
                    Some(name),
                    &id(0xc1, 16),
                    client_addr(),
                    server_addr(),
                    &mut client_config(),
                )
                .unwrap();
                let pipe = handshake(client, &mut worker_config(&tls));
                assert!(pipe.server.is_established(), "{name}");
                assert_eq!(pipe.client.peer_cert(), Some(&der(shown)[..]), "{name}");
            }
        }

        /// Over QUIC as over TCP, a listener with no certificate refuses every client,
        /// one that asks for a name and one that asks for none.
        #[test]
        fn a_listener_with_no_certificate_refuses_every_client_over_quic() {
            let tls = Tls::new(&CompiledTls {
                certificates: Vec::new(),
                without_sni: None,
                refused: Vec::new(),
                client_validation: None,
                forwards_client_certificate: false,
                shared_by: None,
            })
            .unwrap();
            const UNRECOGNIZED_NAME: u64 = 0x100 + 112;
            for name in [Some("a.test"), None] {
                let client = quiche::connect(
                    name,
                    &id(0xc1, 16),
                    client_addr(),
                    server_addr(),
                    &mut client_config(),
                )
                .unwrap();
                let pipe = handshake(client, &mut worker_config(&tls));
                assert!(!pipe.server.is_established(), "{name:?}");
                assert_eq!(
                    pipe.client.peer_error().map(|error| error.error_code),
                    Some(UNRECOGNIZED_NAME),
                    "{name:?}"
                );
            }
        }

        /// A listener that validates clients serves over QUIC only one that shows a
        /// certificate its authorities vouch for, as over TCP.
        #[test]
        fn a_listener_that_validates_clients_serves_only_those_it_trusts() {
            let (trusted, stranger) = (certificate(&["client"]), certificate(&["client"]));
            let tls = Tls::new(&CompiledTls {
                certificates: vec![
                    presented("a", certificate(&["a.test"])),
                    presented("b", certificate(&["b.test"])),
                ],
                without_sni: Some(0),
                refused: Vec::new(),
                client_validation: Some(edgerush_config::ClientValidation {
                    authorities: vec![trusted.chain.clone()],
                    mode: edgerush_config::ClientValidationMode::AllowValidOnly,
                }),
                forwards_client_certificate: false,
                shared_by: None,
            })
            .unwrap();
            let showing = |shown: Option<&Certificate>| {
                let mut builder = SslContextBuilder::new(SslMethod::tls()).unwrap();
                if let Some(shown) = shown {
                    let identity = identity(&named("client", shown.clone())).unwrap();
                    builder.set_certificate(&identity.leaf).unwrap();
                    builder.set_private_key(&identity.key).unwrap();
                }
                client_config_over(builder)
            };
            for name in ["a.test", "b.test"] {
                let pipe = handshake(
                    client_for(name, &mut showing(Some(&trusted))),
                    &mut worker_config(&tls),
                );
                assert!(pipe.server.is_established(), "{name}: trusted refused");
                assert_eq!(pipe.server.peer_cert(), Some(&der(&trusted)[..]));
                for shown in [None, Some(&stranger)] {
                    let pipe = handshake(
                        client_for(name, &mut showing(shown)),
                        &mut worker_config(&tls),
                    );
                    assert!(!pipe.server.is_established(), "{name}: served {shown:?}");
                }
            }
        }

        /// A listener that validates clients in the insecure fallback lets every client
        /// through over QUIC, as over TCP, having asked each for a certificate: it holds
        /// whatever one the client showed, vouched for or not, and knows which, so that
        /// upstreams are told of the one vouched for alone.
        #[test]
        fn a_listener_validating_clients_in_the_insecure_fallback_lets_them_all_through() {
            let (trusted, stranger) = (certificate(&["client"]), certificate(&["client"]));
            let tls = Tls::new(&CompiledTls {
                certificates: vec![presented("a", certificate(&["a.test"]))],
                without_sni: Some(0),
                refused: Vec::new(),
                client_validation: Some(edgerush_config::ClientValidation {
                    authorities: vec![trusted.chain.clone()],
                    mode: edgerush_config::ClientValidationMode::AllowInsecureFallback,
                }),
                forwards_client_certificate: true,
                shared_by: None,
            })
            .unwrap();
            for shown in [Some(&trusted), None, Some(&stranger)] {
                let mut builder = SslContextBuilder::new(SslMethod::tls()).unwrap();
                if let Some(shown) = shown {
                    let identity = identity(&named("client", shown.clone())).unwrap();
                    builder.set_certificate(&identity.leaf).unwrap();
                    builder.set_private_key(&identity.key).unwrap();
                }
                let pipe = handshake(
                    client_for("a.test", &mut client_config_over(builder)),
                    &mut worker_config(&tls),
                );
                assert!(pipe.server.is_established(), "refused {shown:?}");
                assert_eq!(
                    pipe.server.peer_cert().map(<[u8]>::to_vec),
                    shown.map(der),
                    "{shown:?}"
                );
                let vouched = shown == Some(&trusted);
                assert_eq!(pipe.server.peer_cert_verified(), vouched, "{shown:?}");
                let showed = tls.quic_showed(&pipe.server).expect("validating clients");
                assert_eq!(showed.header().is_some(), vouched, "{shown:?}");
                let expected = match shown {
                    None => Shown::Nothing,
                    Some(_) if !vouched => Shown::Unverified,
                    // `client` is the DNS name it gives.
                    Some(_) => {
                        Shown::Verified(Some(edgerush_config::ClientName::Dns("client".into())))
                    }
                };
                assert_eq!(showed.shown(), &expected, "{shown:?}");
            }
        }

        /// A session begun on one worker's context resumes on another's — each worker has
        /// its own — and after the certificates are rotated behind the same front.
        #[test]
        fn a_session_resumes_on_any_worker_and_across_a_rotation() {
            let source = CompiledTls {
                certificates: vec![presented("a", certificate(&["a.test"]))],
                without_sni: Some(0),
                refused: Vec::new(),
                client_validation: None,
                forwards_client_certificate: false,
                shared_by: None,
            };
            let tls = Tls::new(&source).unwrap();
            let mut client = client_config();
            let first = handshake(client_for("a.test", &mut client), &mut worker_config(&tls));
            let session = first.client.session().expect("a ticket").to_vec();
            assert!(!first.client.is_resumed());

            let rotated = Tls::after(
                &tls,
                &CompiledTls {
                    certificates: vec![presented("a", certificate(&["a.test"]))],
                    without_sni: Some(0),
                    refused: Vec::new(),
                    client_validation: None,
                    forwards_client_certificate: false,
                    shared_by: None,
                },
            )
            .unwrap();
            rotated.install();
            for (tls, which) in [(&tls, "another worker"), (&rotated, "after a rotation")] {
                let mut again = client_for("a.test", &mut client);
                again.set_session(&session).unwrap();
                let pipe = handshake(again, &mut worker_config(tls));
                assert!(pipe.client.is_resumed(), "{which}");
            }
        }
    }
}
