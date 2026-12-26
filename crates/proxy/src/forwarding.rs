//! What the upstream is told of a request's client (03 §11 in the docs), done to a head of
//! either kind before it is routed, so that a rule's predicates read what the upstream will.
//!
//! From a peer that is not a trusted proxy, the headers only a trusted proxy may send are
//! taken off, and `X-Forwarded-For`, `-Proto` and `-Host` say the gateway's own: the peer,
//! the listener's scheme, the host the client asked for. From a trusted proxy,
//! `X-Forwarded-For` is the client its chain names, and `-Proto` and `-Host` are kept as it
//! sent them, or set if it sent none. `X-Forwarded-For` is always one address, never a
//! chain, so that a backend that reads its first entry reads the client. `Via` gets the
//! gateway's entry after whatever came before it (RFC 9110 §7.6.3).
//!
//! A request given an ID (08 §3) has it in `X-Request-ID`, in place of whatever it came
//! with, from a trusted proxy too. On a listener that forwards client certificates (03 §3),
//! `X-Forwarded-Client-Cert` is likewise the gateway's alone: the certificate its client
//! showed, where it verified, and otherwise none.
//!
//! A rule's own changes to the headers come after, and may change any of these but the ID.

use crate::client_certificate;
use crate::head::Head;
use crate::request::Rejection;
use edgerush_config::{ClientName, CompiledListener, Protocol, SharedListeners};
use edgerush_filters::forwarding::{address_value, client_address, proto_value, via_value};
use edgerush_filters::request_id;
use edgerush_router::Fields;
use http::header::{HeaderName, HeaderValue, VIA};
use std::cell::{Cell, OnceCell};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// `X-Forwarded-For`.
pub(crate) const FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
/// `X-Forwarded-Proto`.
pub(crate) const FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
/// `X-Forwarded-Host`.
pub(crate) const FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");

/// The peer a request came from, as its connection knows it: its address in its one form,
/// and that address as `X-Forwarded-For` gives it, written once for all the connection's
/// requests rather than once for each; and, where it is known, the address and port that
/// connected, which differ from it behind a load balancer that sends PROXY headers
/// ([20 §3](../../docs/20-proxy-protocol.md)), for the access log.
#[derive(Debug, Clone)]
pub struct Client {
    /// Why the gateway closed the connection with requests under way, once it has.
    cut: Cell<Option<Cut>>,
    address: IpAddr,
    value: HeaderValue,
    peer: Option<SocketAddr>,
    /// The listener its handshake's name is for, where listeners share the port; set once
    /// the handshake is done, and never where none do.
    asked: OnceCell<Asked>,
    /// What its client showed at the handshake, on a listener that validates clients: set
    /// once the handshake is done, and never on one that does not.
    showed: OnceCell<Arc<Showed>>,
}

/// What a connection's client showed at its handshake, on a listener that validates
/// clients (03 §3, §5): a certificate or none, whether it verified, the name it gives its
/// client, and what upstreams are told of it. One record a connection, shared by the
/// clients made for its paths over QUIC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Showed {
    shown: Shown,
    /// What `X-Forwarded-Client-Cert` says of the certificate, on a listener that forwards
    /// it, where it verified.
    header: Option<HeaderValue>,
}

/// Whether a client showed a certificate, whether it verified, and the name it gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shown {
    /// No certificate.
    Nothing,
    /// A certificate the listener's validation did not vouch for, let through by
    /// `allow_insecure_fallback`.
    Unverified,
    /// A certificate that verified, and its client's name, if it gives one.
    Verified(Option<ClientName>),
}

impl Showed {
    /// No certificate.
    #[must_use]
    pub fn nothing() -> Self {
        Self {
            shown: Shown::Nothing,
            header: None,
        }
    }

    /// A certificate that did not verify.
    #[must_use]
    pub fn unverified() -> Self {
        Self {
            shown: Shown::Unverified,
            header: None,
        }
    }

    /// A certificate that verified, giving its client `name`; `header` what upstreams are
    /// told of it, where they are.
    #[must_use]
    pub fn verified(name: Option<ClientName>, header: Option<HeaderValue>) -> Self {
        Self {
            shown: Shown::Verified(name),
            header,
        }
    }

    /// What was shown.
    #[must_use]
    pub fn shown(&self) -> &Shown {
        &self.shown
    }

    /// What `X-Forwarded-Client-Cert` says of it, where its listener forwards it and it
    /// verified.
    #[must_use]
    pub fn header(&self) -> Option<&HeaderValue> {
        self.header.as_ref()
    }
}

/// Which of the listeners sharing a port a connection was made for: the one the name its
/// client asked for in the handshake is for (03 §3 in the docs).
#[derive(Debug, Clone)]
pub struct Asked {
    /// As they were at the handshake: a reload that changes them drains the connection.
    shared: Arc<SharedListeners>,
    listener: Option<u32>,
}

impl Asked {
    /// A connection among `shared` whose client asked for `name` (SNI), or for none.
    #[must_use]
    pub fn new(shared: &Arc<SharedListeners>, name: Option<&str>) -> Self {
        Self {
            shared: Arc::clone(shared),
            listener: shared.of(name),
        }
    }

    /// Whether `host` is another listener's. Out of line, so that a request where nothing
    /// is told apart pays for the one branch that finds so, not for a lookup inlined.
    #[inline(never)]
    fn misdirects(&self, host: &str) -> bool {
        self.shared.of(Some(host)) != self.listener
    }
}

impl Client {
    /// The peer at `address`.
    #[must_use]
    pub fn new(address: IpAddr) -> Self {
        let address = address.to_canonical();
        Self {
            cut: Cell::new(None),
            address,
            value: address_value(address),
            peer: None,
            asked: OnceCell::new(),
            showed: OnceCell::new(),
        }
    }

    /// Its connection was made for `asked`'s listener: each of its requests for another's
    /// host is misdirected. Once; a second time is not taken.
    pub fn asked(&self, asked: Asked) {
        // Only the handshake sets it, once for the connection.
        let _ = self.asked.set(asked);
    }

    /// What its client showed at the handshake, on a listener that validates clients.
    /// Once; a second time is not taken.
    pub fn showed(&self, showed: Arc<Showed>) {
        // Only the handshake sets it, once for the connection.
        let _ = self.showed.set(showed);
    }

    /// What its client showed at the handshake, for the clients made for its other paths.
    #[must_use]
    pub fn showed_record(&self) -> Option<&Arc<Showed>> {
        self.showed.get()
    }

    /// What its client showed, on a listener that validates clients; none on one that does
    /// not, where nothing is asked or read.
    #[must_use]
    pub fn shown(&self) -> Option<&Shown> {
        self.showed.get().map(|showed| &showed.shown)
    }

    /// Whether its client showed a certificate at the handshake, one that verified or not:
    /// never on a listener that asks for none.
    #[must_use]
    pub fn showed_any(&self) -> bool {
        self.shown().is_some_and(|shown| *shown != Shown::Nothing)
    }

    /// What `X-Forwarded-Client-Cert` says of its client's certificate, if it is told.
    #[must_use]
    pub fn certificate(&self) -> Option<&HeaderValue> {
        self.showed.get().and_then(|showed| showed.header())
    }

    /// Whether a request for `host` is for another listener than its connection was made
    /// for, among listeners that share the port; never where none do.
    #[must_use]
    pub fn misdirects(&self, host: &str) -> bool {
        self.asked.get().is_some_and(|asked| asked.misdirects(host))
    }

    /// The client at `address`, of a connection made from `peer`.
    #[must_use]
    pub fn connected(address: IpAddr, peer: SocketAddr) -> Self {
        Self {
            peer: Some(peer),
            ..Self::new(address)
        }
    }

    /// Its address, in its one form.
    #[must_use]
    pub fn address(&self) -> IpAddr {
        self.address
    }

    /// The address and port that connected, where the connection knows it.
    #[must_use]
    pub fn peer(&self) -> Option<SocketAddr> {
        self.peer
    }

    /// Notes that the gateway is closing the connection for `why`, cutting off what is
    /// under way on it: said before the requests' futures go, whose records end with them.
    pub(crate) fn cut(&self, why: Cut) {
        self.cut.set(Some(why));
    }

    /// Why the gateway closed the connection with requests under way, if it has.
    pub(crate) fn was_cut(&self) -> Option<Cut> {
        self.cut.get()
    }
}

/// Who a request is from, as forwarding works it out for that request (03 §11): what a
/// rate limit's key and match read of its addresses. One connection from a trusted proxy
/// carries many clients' requests, so this is the request's, not the connection's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Requester {
    /// The client: whom a trusted proxy names, or else the connection's client.
    pub(crate) address: IpAddr,
    /// The address that connected, where the connection knows it.
    pub(crate) peer: Option<IpAddr>,
}

/// Why the gateway closed a connection with requests under way: what their records say in
/// place of a client that left ([21 §3](../../docs/21-access-logs.md)), and what the
/// connections it closed so are counted by ([08](../../docs/08-observability.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cut {
    /// The drain's time was up.
    Drained,
    /// The worker's storage ran out: the connection held the most of it, or an HTTP/1
    /// answer could not be paid for part way.
    Exhausted,
    /// Its client had too many of its streams reset.
    TooManyResets,
    /// Its client went on opening streams past its stream limit.
    TooManyRefused,
    /// Its client did not acknowledge its settings in time.
    SettingsTimeout,
    /// Its client went on sending what asks for an answer — PINGs, SETTINGS, streams to
    /// refuse — while taking none of the answers.
    TooManyOwed,
    /// Its HTTP/1 client took nothing of its answer for the write's idle bound.
    WriteTimedOut,
    /// Its HTTP/1 answer's body failed upstream after the head had gone; its record says so
    /// as the body did.
    UpstreamFailed,
    /// Its HTTP/1 answer's deadline passed after the head had gone; its record says so as
    /// the body did.
    DeadlineExceeded,
}

impl Cut {
    /// Every one, in the order a scrape shows them.
    pub(crate) const ALL: [Self; 9] = [
        Self::Drained,
        Self::Exhausted,
        Self::TooManyResets,
        Self::TooManyRefused,
        Self::SettingsTimeout,
        Self::TooManyOwed,
        Self::WriteTimedOut,
        Self::UpstreamFailed,
        Self::DeadlineExceeded,
    ];

    /// Its name in a record, and in a scrape.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Drained => "drained",
            Self::Exhausted => "exhausted",
            Self::TooManyResets => "too_many_resets",
            Self::TooManyRefused => "too_many_refused",
            Self::SettingsTimeout => "settings_timeout",
            Self::TooManyOwed => "too_many_owed",
            Self::WriteTimedOut => "write_timed_out",
            Self::UpstreamFailed => "upstream_failed",
            Self::DeadlineExceeded => "deadline_exceeded",
        }
    }
}

/// Makes `head`, of a request from `client` that came in on `listener`, say what the
/// upstream is to be told of the client, and carry `id` if the request was given one; the
/// client's address, as worked out: whom a trusted proxy names, or else `client`'s.
///
/// # Errors
///
/// [`Rejection::Edits`] if the head cannot take the changes, which no config the gateway
/// takes comes to (14 §6).
pub(crate) fn forward<H: Head>(
    head: &mut H,
    listener: &CompiledListener,
    client: &Client,
    id: Option<&HeaderValue>,
) -> Result<IpAddr, Rejection> {
    let forwarding = &listener.forwarding;
    // QUIC is always over TLS, and only an `https` listener serves it.
    let proto = proto_value(listener.protocol == Protocol::Https);
    let address = if forwarding.trusted_proxies.trusts(client.address) {
        let found = from_trusted_proxy(head, listener, client, proto)?;
        if let Some(id) = id {
            head.set_field(request_id::HEADER, id.clone())?;
        }
        // Even a trusted proxy's is replaced: the certificate is the one shown here.
        if listener.forward_client_certificate {
            match client.certificate() {
                Some(value) => head.set_field(client_certificate::HEADER, value.clone())?,
                None if has(head, &client_certificate::HEADER) => {
                    head.remove_where(is_client_certificate)?;
                }
                None => {}
            }
        }
        found
    } else {
        // One pass over the names takes off what the client said of forwarding, its ID if
        // the gateway gives one, its certificate if the gateway tells of it, and what only
        // a trusted proxy may send; what the gateway says is then added, with nothing of
        // the same name left to look for.
        let only = &forwarding.trusted_only_headers;
        let ids = id.is_some();
        let certificates = listener.forward_client_certificate;
        head.remove_where(|name| {
            is_the_gateways(name)
                || (ids && is_request_id(name))
                || (certificates && is_client_certificate(name))
                || only.matches(name)
        })?;
        if let Some(id) = id {
            head.append_field(request_id::HEADER, id.clone())?;
        }
        if certificates && let Some(value) = client.certificate() {
            head.append_field(client_certificate::HEADER, value.clone())?;
        }
        head.append_field(FORWARDED_FOR, client.value.clone())?;
        head.append_field(FORWARDED_PROTO, proto)?;
        // No host to give, the request is refused for it as it is routed.
        if let Some(host) = head.host_value() {
            head.append_field(FORWARDED_HOST, host)?;
        }
        client.address
    };
    head.append_field(VIA, via_value(head.version()))?;
    Ok(address)
}

/// The same for a request from a trusted proxy: the client its chain names, and its scheme
/// and host as it said them, or the gateway's where it said none; that client's address.
fn from_trusted_proxy<H: Head>(
    head: &mut H,
    listener: &CompiledListener,
    client: &Client,
    proto: HeaderValue,
) -> Result<IpAddr, Rejection> {
    let found = client_address(
        client.address,
        head.fields().values(&FORWARDED_FOR),
        &listener.forwarding.trusted_proxies,
    );
    let forwarded_for = if found == client.address {
        client.value.clone()
    } else {
        address_value(found)
    };
    head.set_field(FORWARDED_FOR, forwarded_for)?;
    if !has(head, &FORWARDED_PROTO) {
        head.append_field(FORWARDED_PROTO, proto)?;
    }
    if !has(head, &FORWARDED_HOST)
        && let Some(host) = head.host_value()
    {
        head.append_field(FORWARDED_HOST, host)?;
    }
    Ok(found)
}

/// Whether `name`, in whatever case, is one of the three the gateway says itself.
fn is_the_gateways(name: &[u8]) -> bool {
    const FRONT: &[u8] = b"x-forwarded-";
    // Nearly every name is ruled out by its first byte.
    name.first()
        .is_some_and(|first| first.eq_ignore_ascii_case(&b'x'))
        && name
            .get(..FRONT.len())
            .is_some_and(|front| front.eq_ignore_ascii_case(FRONT))
        && name.get(FRONT.len()..).is_some_and(|rest| {
            rest.eq_ignore_ascii_case(b"for")
                || rest.eq_ignore_ascii_case(b"proto")
                || rest.eq_ignore_ascii_case(b"host")
        })
}

/// Whether `name`, in whatever case, is `X-Request-ID`.
fn is_request_id(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(request_id::HEADER.as_str().as_bytes())
}

/// Whether `name`, in whatever case, is `X-Forwarded-Client-Cert`.
fn is_client_certificate(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(client_certificate::HEADER.as_str().as_bytes())
}

/// Whether `head` has a field called `name`.
fn has<H: Head>(head: &H, name: &HeaderName) -> bool {
    head.fields().values(name).next().is_some()
}
