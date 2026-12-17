//! A worker's HTTP/3 listener: its UDP socket, the connections it holds and the IDs they
//! are known by ([16 §3, §4](../../../../../docs/16-http3.md)).
//!
//! Datagrams are read in bounded batches, and each goes straight to its connection's quiche,
//! found by the destination ID its first packet names. A version 1 Initial that names no
//! connection may start one: only in a datagram of the size RFC 9000 §14.1 requires, while
//! the worker is not draining and holds fewer connections than its bound, with room for it
//! in the worker's connections and in their memory, charged an HTTP/3 connection's cost
//! (03 §9), a few to a batch
//! as TCP's accept is paced, and — past a number of handshakes under way — only from a
//! client that has proved its address with a Retry token. A version the server does not
//! speak is answered with a version negotiation.
//!
//! A datagram whose ID names another worker's connection — one whose client's address
//! changed, so that the kernel's hash picked another socket — is handed to that worker's
//! inbox, once (16 §3). An inbox is bounded by count and by bytes; a datagram that finds it
//! full is dropped and counted, and QUIC sends it again.

use crate::connections::{Kind, Loads};
use crate::downstream::h1::connection::Answered;
use crate::downstream::h1::date::HttpDate;
use crate::downstream::h3::Settings;
use crate::downstream::h3::conn::Conn;
use crate::downstream::h3::connection::drive;
use crate::downstream::h3::send::Sending;
use crate::drain::Drain;
use crate::forwarding::{Client, Cut};
use crate::interim::Interim;
use crate::metrics::Quic;
use crate::quic::header::{self, Header, VERSION_1};
use crate::quic::id::{self, Codec, IdError, Keys, Nonces};
use crate::quic::token;
use crate::request_body::RequestBody;
use crate::storage::Storage;
use crate::timers::Timers;
use crate::tls::Tls;
use crate::unread::HeldBack;
use bytes::Bytes;
use http::Request;
use http_body::Body;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::error::Error as StdError;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// The smallest datagram a client's first Initial may come in (RFC 9000 §14.1).
const INITIAL_DATAGRAM: usize = 1_200;

/// The most a datagram can be.
const DATAGRAM: usize = 65_535;

/// The most datagrams waiting in one worker's inbox on one listener.
pub(crate) const INBOX_DATAGRAMS: usize = 1_024;

/// The most bytes waiting there.
pub(crate) const INBOX_BYTES: usize = 2 << 20;

/// A datagram received by one worker for another's connection.
pub(crate) struct Forwarded {
    datagram: Box<[u8]>,
    from: SocketAddr,
    /// The address it arrived on, for the owning worker to give quiche as the local one: a
    /// wildcard bind's real destination, which only the receiving worker learned (16 §3).
    to: SocketAddr,
}

/// One worker's inbox on a listener, as the other workers see it.
struct Inbox {
    sender: mpsc::Sender<Forwarded>,
    /// What waits in it, in bytes.
    bytes: AtomicUsize,
}

/// A worker's share of a listener's forwarding: its own inbox, and every worker's to hand
/// datagrams to.
pub struct Forwarding {
    worker: usize,
    inbox: mpsc::Receiver<Forwarded>,
    inboxes: Arc<[Inbox]>,
}

impl std::fmt::Debug for Forwarding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Forwarding")
            .field("worker", &self.worker)
            .field("workers", &self.inboxes.len())
            .finish_non_exhaustive()
    }
}

impl Forwarding {
    /// The shares of `workers` workers serving one listener, the `n`th worker's `n`th.
    #[must_use]
    pub fn group(workers: usize) -> Vec<Self> {
        let (inboxes, receivers): (Vec<Inbox>, Vec<_>) = (0..workers)
            .map(|_| {
                let (sender, receiver) = mpsc::channel(INBOX_DATAGRAMS);
                (
                    Inbox {
                        sender,
                        bytes: AtomicUsize::new(0),
                    },
                    receiver,
                )
            })
            .unzip();
        let inboxes: Arc<[Inbox]> = inboxes.into();
        receivers
            .into_iter()
            .enumerate()
            .map(|(worker, inbox)| Self {
                worker,
                inbox,
                inboxes: Arc::clone(&inboxes),
            })
            .collect()
    }

    /// How many workers share the listener.
    fn workers(&self) -> usize {
        self.inboxes.len()
    }

    /// Which of them this share is. Only tests ask: a worker's share is handed to it.
    #[cfg(test)]
    pub(crate) fn worker(&self) -> usize {
        self.worker
    }

    /// Hands `datagram`, which arrived from `from` on `on`, to worker `to`'s inbox: false if
    /// it is full. The address it arrived on is carried too, since the owning worker reads it
    /// from here, not from a socket of its own (16 §3).
    fn forward(&self, to: usize, datagram: &[u8], from: SocketAddr, on: SocketAddr) -> bool {
        let Some(inbox) = self.inboxes.get(to) else {
            return false;
        };
        let len = datagram.len();
        if inbox.bytes.fetch_add(len, Ordering::Relaxed) + len > INBOX_BYTES {
            inbox.bytes.fetch_sub(len, Ordering::Relaxed);
            return false;
        }
        let forwarded = Forwarded {
            datagram: datagram.into(),
            from,
            to: on,
        };
        if inbox.sender.try_send(forwarded).is_err() {
            inbox.bytes.fetch_sub(len, Ordering::Relaxed);
            return false;
        }
        true
    }

    /// Accounts for a datagram taken out of this worker's own inbox.
    fn taken(&self, forwarded: &Forwarded) {
        if let Some(inbox) = self.inboxes.get(self.worker) {
            inbox
                .bytes
                .fetch_sub(forwarded.datagram.len(), Ordering::Relaxed);
        }
    }
}

/// The keys a process's workers share for QUIC: made once at start and never shared with
/// another process (16 §3).
#[derive(Clone)]
pub(crate) struct Secrets {
    ids: Keys,
    retry: [u8; 32],
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secrets(..)")
    }
}

impl Secrets {
    /// Keys drawn from BoringSSL's generator.
    pub(crate) fn new() -> Result<Self, boring::error::ErrorStack> {
        let mut ids = [0; 16];
        let mut reset = [0; 32];
        let mut retry = [0; 32];
        boring::rand::rand_bytes(&mut ids)?;
        boring::rand::rand_bytes(&mut reset)?;
        boring::rand::rand_bytes(&mut retry)?;
        Ok(Self {
            ids: Keys::new(ids, reset),
            retry,
        })
    }
}

/// The IDs a worker issues, and their reset tokens.
pub(crate) struct Issuer {
    codec: Codec,
    nonces: Nonces,
    worker: u16,
}

impl Issuer {
    fn new(secrets: &Secrets, worker: u16) -> Result<Self, IdError> {
        let mut start = [0; 16];
        boring::rand::rand_bytes(&mut start).map_err(IdError::Crypto)?;
        Ok(Self {
            codec: Codec::new(&secrets.ids)?,
            nonces: Nonces::starting_at(u128::from_be_bytes(start)),
            worker,
        })
    }

    /// A new ID of this worker's, and its reset token.
    pub(crate) fn issue(&mut self) -> Result<([u8; id::LEN], u128), IdError> {
        let id = self.codec.encode(self.worker, &self.nonces.draw())?;
        let token = self.codec.reset_token(&id)?;
        Ok((id, token))
    }

    /// The worker `dcid` names, if it is an ID of this process's form.
    pub(crate) fn owner(&mut self, dcid: &[u8]) -> Option<usize> {
        self.codec.decode(dcid).ok().flatten().map(usize::from)
    }
}

/// Where a worker counts its connections, and which worker and listener these are: an HTTP/3
/// connection counts as one of the worker's connections, on its listener, for as long as it
/// lives, and is charged an HTTP/3 connection's cost of their memory (03 §9).
pub(crate) struct Room {
    pub(crate) loads: Arc<Loads>,
    pub(crate) worker: usize,
    pub(crate) listener: usize,
}

/// What a worker's HTTP/3 listeners share.
#[derive(Debug, Default)]
pub(crate) struct Common {
    /// Connections not yet through their handshake, on any of them: what the Retry
    /// threshold is held to, a worker's (16 §6).
    pub(crate) handshakes: Cell<usize>,
    /// A connection was closed to make room, and its driver has not yet ended: until it
    /// has, nobody else is closed, and no Initial and no request is taken (16 §6).
    pub(crate) closing: Cell<bool>,
    /// What connections closed to make room are still charged once their drivers have
    /// ended, until the last thing holding each lets go of it: room to come, which a
    /// shortage it covers waits for rather than closing anyone (16 §6).
    pub(crate) leaving: Cell<usize>,
}

/// What a worker's listener and its connections share.
pub(crate) struct Shared {
    pub(crate) socket: UdpSocket,
    pub(crate) local: SocketAddr,
    /// Whether the socket is bound to a wildcard address (`0.0.0.0` or `[::]`), where the
    /// datagram's real destination must be read and set back as the reply's source
    /// (16 §3): the plain path otherwise. Read only where that is done, on Linux.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) wildcard: bool,
    pub(crate) settings: Settings,
    pub(crate) h3: quiche::h3::Config,
    /// Every connection, by every ID it is known by.
    pub(crate) table: RefCell<HashMap<Vec<u8>, Rc<Conn>>>,
    pub(crate) issuer: RefCell<Issuer>,
    retry_key: [u8; 32],
    pub(crate) timers: Rc<Timers>,
    pub(crate) drain: Rc<Drain>,
    /// The worker's account of what it holds for requests, charged what quiche holds for
    /// the listener's connections (16 §6).
    pub(crate) storage: Rc<Storage>,
    /// What the worker's HTTP/3 listeners share.
    pub(crate) common: Rc<Common>,
    /// Connections held.
    pub(crate) connections: Cell<usize>,
    /// A connection ended while the worker drains: the listener looks whether it was the
    /// last.
    pub(crate) ended: tokio::sync::Notify,
    /// Datagrams handed to another worker's inbox.
    pub(crate) forwarded: Cell<u64>,
    /// Datagrams dropped, the inbox they were for being full.
    pub(crate) dropped: Cell<u64>,
    /// What its connections send through.
    pub(crate) sending: Sending,
    /// Where the worker counts its connections, if it does: a connection is admitted only
    /// with room for it there.
    room: Option<Room>,
    /// Where what the listener does is counted.
    count: Box<dyn Fn(Quic)>,
    /// Told of a request the driver answered itself, with the client it came from and why:
    /// for its access-log record and its count (21 §4, 08 §1).
    pub(crate) refused: Box<dyn Fn(Rc<Client>, Refusal)>,
    /// Told when the gateway closes one of the listener's connections with what was under
    /// way on it, and why.
    pub(crate) closed: Box<dyn Fn(Cut)>,
}

/// Why the driver answered a request itself, with no task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Its head was too large: 431.
    TooLarge,
    /// The worker had no storage for its task: 503 `exhausted`, or `RESOURCE_EXHAUSTED` to
    /// a gRPC call if it was one.
    Exhausted {
        /// Whether it was a gRPC call.
        call: bool,
    },
}

/// Why a listener cannot be served.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ListenerError {
    #[error("the socket has no address: {0}")]
    Address(#[from] io::Error),
    #[cfg(target_os = "linux")]
    #[error("the socket cannot report datagram destinations for a wildcard bind: {0}")]
    PacketInfo(io::Error),
    #[error(transparent)]
    Ids(#[from] IdError),
    #[error("HTTP/3 settings: {0}")]
    H3(#[from] quiche::h3::Error),
}

impl Shared {
    /// A listener on `socket`, as the `worker`th worker of those `secrets` are shared by,
    /// charging what its connections hold to `storage`, counting them in `room`, and
    /// sharing with the worker's other HTTP/3 listeners `common`.
    #[expect(
        clippy::too_many_arguments,
        reason = "each is the worker's, handed in once when the listener is made"
    )]
    pub(crate) fn new(
        socket: UdpSocket,
        settings: Settings,
        secrets: &Secrets,
        worker: u16,
        timers: Rc<Timers>,
        drain: Rc<Drain>,
        storage: Rc<Storage>,
        common: Rc<Common>,
        room: Option<Room>,
        count: Box<dyn Fn(Quic)>,
        refused: Box<dyn Fn(Rc<Client>, Refusal)>,
        closed: Box<dyn Fn(Cut)>,
    ) -> Result<Self, ListenerError> {
        let local = socket.local_addr()?;
        let wildcard = local.ip().is_unspecified();
        // On a wildcard bind, have the kernel report each datagram's destination, so a reply
        // can go from it (16 §3). Only on Linux; elsewhere a wildcard bind keeps the plain
        // path and the reply's source is the kernel's to choose.
        #[cfg(target_os = "linux")]
        if wildcard {
            super::pktinfo::enable(&socket, local.is_ipv6()).map_err(ListenerError::PacketInfo)?;
        }
        Ok(Self {
            local,
            wildcard,
            socket,
            settings,
            h3: settings.h3()?,
            table: RefCell::new(HashMap::new()),
            issuer: RefCell::new(Issuer::new(secrets, worker)?),
            retry_key: secrets.retry,
            timers,
            drain,
            storage,
            common,
            connections: Cell::new(0),
            ended: tokio::sync::Notify::new(),
            forwarded: Cell::new(0),
            dropped: Cell::new(0),
            sending: Sending::new(),
            room,
            count,
            refused,
            closed,
        })
    }
}

/// The quiche configuration a listener accepts with, for the TLS it was made from.
struct Accepting {
    tls: Arc<Tls>,
    config: quiche::Config,
}

/// What the config in force says a new connection to the listener is accepted with.
pub(crate) struct InForce {
    pub(crate) tls: Arc<Tls>,
    /// Every client proves its address with a Retry first, however few handshakes are under
    /// way.
    pub(crate) force_retry: bool,
    /// What a connection accepted with `tls` drains with: the worker's drain, and a reload
    /// that replaces the client validation it was accepted under (03 §3).
    pub(crate) drain: Rc<Drain>,
}

/// Serves the listener until the worker drains and its last connection is gone. `in_force`
/// says what the config in force accepts a connection with, read at each client's first
/// packet, so that a new config applies to the next; `respond` answers each request;
/// `date` dates an answer; what `opened` makes of a connection's drain is held by the
/// connection for as long as it lives; `forwarding` is this worker's share of the
/// listener's inboxes.
pub(crate) async fn serve<T, R, F, B, D, O, G>(
    shared: Rc<Shared>,
    in_force: T,
    respond: Rc<R>,
    date: Rc<D>,
    opened: O,
    mut forwarding: Forwarding,
) where
    T: Fn() -> Option<InForce>,
    R: Fn(Request<RequestBody>, Interim, Rc<Client>) -> F + 'static,
    F: Future<Output = Answered<B>> + 'static,
    B: Body<Data = Bytes> + HeldBack + 'static,
    B::Error: Into<Box<dyn StdError + Send + Sync>>,
    D: Fn() -> HttpDate + 'static,
    O: Fn(&Rc<Drain>) -> G,
    G: 'static,
{
    let mut buffer = vec![0; DATAGRAM];
    // Reused room for the control message that carries a datagram's destination on a
    // wildcard bind (16 §3); empty and untouched otherwise.
    let mut control: Vec<u8> = Vec::new();
    #[cfg(target_os = "linux")]
    if shared.wildcard {
        control = super::pktinfo::control_space();
    }
    let mut serving = Serving {
        shared: &shared,
        in_force: &in_force,
        respond: &respond,
        date: &date,
        opened: &opened,
        accepting: None,
        admitted: 0,
    };
    // A forwarded datagram the wait below took out of the inbox.
    let mut waiting: Option<Forwarded> = None;
    // Whether the connections were stirred to hear the listener's drain.
    let mut told = false;
    loop {
        if shared.drain.is_on() && shared.table.borrow().is_empty() {
            return;
        }
        if shared.drain.is_on() && !told {
            // Each hears it at its next turn, reading the flag: nothing for a connection to
            // watch while the listener does not drain.
            told = true;
            let connections: Vec<Rc<Conn>> = shared.table.borrow().values().cloned().collect();
            for conn in connections {
                conn.stir();
            }
        }
        serving.admitted = 0;
        let mut read = 0;
        while read < shared.settings.batch {
            let Some((len, from, to)) = recv_datagram(&shared, &mut buffer, &mut control) else {
                break;
            };
            read += 1;
            serving.datagram(&mut buffer[..len], from, to, Some(&forwarding));
        }
        let mut taken = 0;
        while taken < shared.settings.batch {
            let Some(mut forwarded) = waiting.take().or_else(|| forwarding.inbox.try_recv().ok())
            else {
                break;
            };
            taken += 1;
            forwarding.taken(&forwarded);
            // Forwarded once and no more: here it is found, admitted or dropped. Its
            // destination was read by the worker that received it (16 §3).
            let (from, to) = (forwarded.from, forwarded.to);
            serving.datagram(&mut forwarded.datagram, from, to, None);
        }
        if read == shared.settings.batch || taken == shared.settings.batch {
            // A full batch: everything else the worker has goes first.
            tokio::task::yield_now().await;
            continue;
        }
        let was_draining = shared.drain.is_on();
        let mut draining = std::pin::pin!(shared.drain.notified());
        let mut ended = std::pin::pin!(shared.ended.notified());
        std::future::poll_fn(|cx| {
            // When draining starts, and each time a connection ends after, the loop comes
            // round to see whether the last connection went.
            if !was_draining && shared.drain.poll_on(draining.as_mut(), cx).is_ready() {
                return Poll::Ready(());
            }
            if ended.as_mut().poll(cx).is_ready() {
                return Poll::Ready(());
            }
            if let Poll::Ready(Some(forwarded)) = forwarding.inbox.poll_recv(cx) {
                waiting = Some(forwarded);
                return Poll::Ready(());
            }
            shared.socket.poll_recv_ready(cx).map(|_| ())
        })
        .await;
    }
}

/// One datagram from the socket, with the address it arrived from and the one it arrived on
/// (`to`): the bound address, except on a wildcard bind, where the kernel reports the real
/// destination (16 §3). `None` once the socket has nothing more ready.
#[allow(
    clippy::ptr_arg,
    reason = "the control buffer is an owned Vec that nix's recvmsg fills (pktinfo::recv)"
)]
fn recv_datagram(
    shared: &Shared,
    buffer: &mut [u8],
    control: &mut Vec<u8>,
) -> Option<(usize, SocketAddr, SocketAddr)> {
    #[cfg(target_os = "linux")]
    if shared.wildcard {
        return match super::pktinfo::recv(&shared.socket, buffer, control) {
            Ok(Some((len, from, dst))) => {
                // An IPv4 peer on a dual-stack `[::]` socket is IPv4-mapped, and its IPv4
                // destination cannot be set back as an IPv6 source; so for it, and for any
                // datagram whose destination went unread, the reply is left to the kernel's
                // routing, the bound address given as before pktinfo (16 §3). A pure-family
                // wildcard (IPv4 on 0.0.0.0, IPv6 on `[::]`) uses the real destination.
                let mapped = shared.local.is_ipv6() && from.ip().to_canonical().is_ipv4();
                let to = match dst {
                    Some(dst) if !mapped => SocketAddr::new(dst, shared.local.port()),
                    _ => shared.local,
                };
                Some((len, from, to))
            }
            // Nothing ready, or a read error: the batch stops here.
            Ok(None) | Err(_) => None,
        };
    }
    let _ = control;
    loop {
        return match shared.socket.try_recv_from(buffer) {
            Ok((len, from)) => Some((len, from, shared.local)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => None,
            // An ICMP error for something sent earlier, which Windows reports on the next
            // read: about one datagram, and nothing to stop for.
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => continue,
            Err(_) => None,
        };
    }
}

/// What routing a datagram needs, for as long as the listener serves.
struct Serving<'a, T, R, D, O> {
    shared: &'a Rc<Shared>,
    in_force: &'a T,
    respond: &'a Rc<R>,
    date: &'a Rc<D>,
    opened: &'a O,
    accepting: Option<Accepting>,
    /// Connections admitted in this batch.
    admitted: usize,
}

impl<T, R, F, B, D, O, G> Serving<'_, T, R, D, O>
where
    T: Fn() -> Option<InForce>,
    R: Fn(Request<RequestBody>, Interim, Rc<Client>) -> F + 'static,
    F: Future<Output = Answered<B>> + 'static,
    B: Body<Data = Bytes> + HeldBack + 'static,
    B::Error: Into<Box<dyn StdError + Send + Sync>>,
    D: Fn() -> HttpDate + 'static,
    O: Fn(&Rc<Drain>) -> G,
    G: 'static,
{
    /// Routes one datagram: to its connection here; to another worker's inbox, if its ID
    /// names another worker and `forwarding` allows (not for one already forwarded); or to
    /// admission.
    fn datagram(
        &mut self,
        datagram: &mut [u8],
        from: SocketAddr,
        to: SocketAddr,
        forwarding: Option<&Forwarding>,
    ) {
        let shared = self.shared;
        let Some(dcid) = destination(datagram) else {
            return;
        };
        let found = dcid
            .as_ref()
            .and_then(|dcid| shared.table.borrow().get(dcid.as_slice()).cloned());
        if let Some(conn) = found {
            deliver(&conn, datagram, from, to);
            return;
        }
        if let (Some(forwarding), Some(dcid)) = (forwarding, &dcid) {
            let owner = shared.issuer.borrow_mut().owner(dcid.as_slice());
            if let Some(owner) =
                owner.filter(|&owner| owner != forwarding.worker && owner < forwarding.workers())
            {
                if forwarding.forward(owner, datagram, from, to) {
                    shared.forwarded.set(shared.forwarded.get() + 1);
                    (shared.count)(Quic::Forwarded);
                } else {
                    shared.dropped.set(shared.dropped.get() + 1);
                    (shared.count)(Quic::InboxFull);
                }
                return;
            }
        }
        if self.admitted >= shared.settings.admit_per_batch {
            return;
        }
        let Some(conn) = admit(
            shared,
            self.in_force,
            &mut self.accepting,
            datagram,
            from,
            to,
        ) else {
            return;
        };
        self.admitted += 1;
        deliver(&conn, datagram, from, to);
        let guard = (self.opened)(&conn.drain);
        let chosen = dcid
            .as_ref()
            .map_or_else(Vec::new, |dcid| dcid.as_slice().to_vec());
        let _detached = tokio::task::spawn_local(drive(
            conn,
            Rc::clone(shared),
            chosen,
            from,
            Rc::clone(self.respond),
            Rc::clone(self.date),
            guard,
        ));
    }
}

/// The destination ID of a datagram's first packet, copied out of it: `None` if there is no
/// header to read, or if the packet is an Initial in a datagram under 1,200 bytes, which is
/// discarded whichever connection it is for (RFC 9000 §14.1); `Some(None)` for an ID longer
/// than any connection is known by.
fn destination(datagram: &[u8]) -> Option<Option<Id>> {
    let dcid = match header::read(datagram, id::LEN)? {
        Header::Short { dcid } => dcid,
        Header::Long(long) if long.is_initial() && datagram.len() < INITIAL_DATAGRAM => {
            return None;
        }
        Header::Long(long) => long.dcid,
    };
    Some(Id::of(dcid))
}

/// Hands `datagram` to `conn`'s quiche and tells the connection's driver.
fn deliver(conn: &Rc<Conn>, datagram: &mut [u8], from: SocketAddr, to: SocketAddr) {
    conn.with(|state| {
        // What quiche cannot use it drops, and what ends the connection it acts on itself.
        if state
            .quic
            .recv(datagram, quiche::RecvInfo { from, to })
            .is_ok()
        {
            state.heard = state.heard.wrapping_add(1);
        }
    });
    conn.stir();
}

/// A connection for `datagram`, a client's first, if it may have one; a Retry or a version
/// negotiation sent back instead, where one is due.
fn admit<T: Fn() -> Option<InForce>>(
    shared: &Shared,
    in_force: &T,
    accepting: &mut Option<Accepting>,
    datagram: &mut [u8],
    from: SocketAddr,
    to: SocketAddr,
) -> Option<Rc<Conn>> {
    let Header::Long(long) = header::read(datagram, id::LEN)? else {
        // A short header for no connection of ours: one that is gone, or never was.
        return None;
    };
    if long.version != VERSION_1 {
        // A version negotiation is never answered, and a small datagram not either, so
        // that nothing sent back is larger than what came (RFC 9000 §6.1).
        if long.version != 0 && datagram.len() >= INITIAL_DATAGRAM {
            negotiate(shared, long.scid, long.dcid, from);
        }
        return None;
    }
    // A worker whose storage is full takes no one, as at its bound, nor one with a
    // connection closed to make room not yet gone (16 §6). An Initial too small to start one
    // never came this far (`destination`).
    if !long.is_initial()
        || shared.drain.is_on()
        || shared.connections.get() >= shared.settings.connections
        || shared.common.closing.get()
        || !shared.storage.has_room()
    {
        return None;
    }
    // A worker without room among its connections takes no one, as a TCP listener at its
    // cap accepts no one; the client sends its Initial again (03 §9). Counted, as a
    // listener's pause is: from outside, a refusal looks like a slow server.
    let held = match &shared.room {
        Some(room) => {
            let Some(held) = room.loads.take(room.worker, room.listener, Kind::Quic) else {
                (shared.count)(Quic::NoRoom);
                return None;
            };
            Some(held)
        }
        None => None,
    };
    // A listener the config no longer gives TLS takes no one.
    let in_force = in_force()?;
    // quiche's parser reads the token, which only an Initial carries.
    let header = quiche::Header::from_slice(datagram, id::LEN).ok()?;
    // The client's choice, or after a Retry the ID of this worker's it was sent to.
    let dcid = header.dcid.to_vec();
    let scid_of_client = header.scid.to_vec();
    let token = header.token.unwrap_or_default();
    let now = unix_now();
    let must_prove =
        in_force.force_retry || shared.common.handshakes.get() >= shared.settings.retry_above;
    let mut retried = None;
    if !token.is_empty() {
        match token::validate(&shared.retry_key, now, from, &token) {
            Some(original) => retried = Some(original.to_vec()),
            // A Retry token that fails — another address, too old, not ours — is told so at
            // once: its client will take no other Retry (RFC 9000 §8.1.3), and a handshake
            // without the Retry's parameters is one it must refuse.
            None if token::is_retry(&token) => {
                invalid_token(shared, &scid_of_client, &dcid, from);
                return None;
            }
            // A token of another kind: as if there were none.
            None => {}
        }
    }
    if retried.is_none() && must_prove {
        retry(shared, &scid_of_client, &dcid, now, from);
        return None;
    }

    let (scid, reset) = shared.issuer.borrow_mut().issue().ok()?;
    let sharing = in_force.tls.shared_by().cloned();
    let certifying = in_force
        .tls
        .validates_clients()
        .then(|| Arc::clone(&in_force.tls));
    let accepting = accepting_for(accepting, in_force.tls, &shared.settings)?;
    accepting.config.set_stateless_reset_token(Some(reset));
    let scid = quiche::ConnectionId::from_ref(&scid);
    let quic = match &retried {
        Some(original) => quiche::accept_with_retry(
            &scid,
            quiche::RetryConnectionIds {
                original_destination_cid: &quiche::ConnectionId::from_ref(original),
                retry_source_cid: &quiche::ConnectionId::from_ref(&dcid),
            },
            to,
            from,
            &mut accepting.config,
        ),
        None => quiche::accept(&scid, None, to, from, &mut accepting.config),
    }
    .ok()?;
    let conn = Conn::new(quic, sharing, certifying, in_force.drain, held);
    {
        let mut table = shared.table.borrow_mut();
        table.insert(scid.to_vec(), Rc::clone(&conn));
        // Until the handshake is done, a client may send its Initial again to the ID it
        // chose, which reaches this worker by the same addresses.
        table.insert(dcid, Rc::clone(&conn));
    }
    shared
        .common
        .handshakes
        .set(shared.common.handshakes.get() + 1);
    shared.connections.set(shared.connections.get() + 1);
    Some(conn)
}

/// The quiche configuration for the listener's TLS in force, `current`, made again if the
/// TLS changed.
fn accepting_for<'a>(
    accepting: &'a mut Option<Accepting>,
    current: Arc<Tls>,
    settings: &Settings,
) -> Option<&'a mut Accepting> {
    let stale = accepting
        .as_ref()
        .is_none_or(|kept| !Arc::ptr_eq(&kept.tls, &current));
    if stale {
        let context = current.quic_context().ok()?;
        let config = settings
            .transport(context, current.quic_ticket_key())
            .ok()?;
        *accepting = Some(Accepting {
            tls: current,
            config,
        });
    }
    accepting.as_mut()
}

/// Sends a version negotiation to a client whose Initial spoke a version not ours.
fn negotiate(shared: &Shared, scid: &[u8], dcid: &[u8], to: SocketAddr) {
    let mut out = [0; INITIAL_DATAGRAM];
    let written = quiche::negotiate_version(
        &quiche::ConnectionId::from_ref(scid),
        &quiche::ConnectionId::from_ref(dcid),
        &mut out,
    );
    if let Ok(written) = written {
        // Lost, the client sends its Initial again.
        let _sent = shared.socket.try_send_to(&out[..written], to);
        (shared.count)(Quic::Negotiation);
    }
}

/// Sends a Retry: the client is to send its Initial again, to a new ID of this worker's,
/// with a token that proves it received this at its address.
fn retry(shared: &Shared, scid: &[u8], odcid: &[u8], now: u64, to: SocketAddr) {
    let Some(minted) = token::mint(&shared.retry_key, now, to, odcid) else {
        return;
    };
    let Ok((retry_id, _)) = shared.issuer.borrow_mut().issue() else {
        return;
    };
    let mut out = [0; INITIAL_DATAGRAM];
    let written = quiche::retry(
        &quiche::ConnectionId::from_ref(scid),
        &quiche::ConnectionId::from_ref(odcid),
        &quiche::ConnectionId::from_ref(&retry_id),
        &minted,
        VERSION_1,
        &mut out,
    );
    if let Ok(written) = written {
        let _sent = shared.socket.try_send_to(&out[..written], to);
        (shared.count)(Quic::Retry);
    }
}

/// Tells a client whose Retry token failed, with a CONNECTION_CLOSE carrying INVALID_TOKEN in
/// an Initial made without a connection: smaller than the Initial it answers.
fn invalid_token(shared: &Shared, scid: &[u8], dcid: &[u8], to: SocketAddr) {
    let mut out = [0; INITIAL_DATAGRAM];
    let written = quiche::invalid_token_close(
        &quiche::ConnectionId::from_ref(scid),
        &quiche::ConnectionId::from_ref(dcid),
        VERSION_1,
        &mut out,
    );
    if let Ok(written) = written {
        let _sent = shared.socket.try_send_to(&out[..written], to);
        (shared.count)(Quic::InvalidToken);
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// A destination ID copied off a datagram, so that the datagram can be handed on.
struct Id {
    bytes: [u8; MOST_ID],
    len: usize,
}

/// The longest ID a connection is known by (RFC 9000 §17.2).
const MOST_ID: usize = 20;

impl Id {
    fn of(id: &[u8]) -> Option<Self> {
        let mut bytes = [0; MOST_ID];
        bytes.get_mut(..id.len())?.copy_from_slice(id);
        Some(Self {
            bytes,
            len: id.len(),
        })
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from() -> SocketAddr {
        "192.0.2.1:4433".parse().unwrap()
    }

    /// The address a forwarded datagram arrived on: any, for an inbox-bounds test.
    fn on() -> SocketAddr {
        "198.51.100.1:443".parse().unwrap()
    }

    /// An inbox takes datagrams up to its count and its bytes, and drops the rest; what is
    /// taken out of it makes room again.
    #[test]
    fn an_inbox_is_bounded_by_count_and_by_bytes() {
        let mut group = Forwarding::group(2);
        let mut owner = group.remove(1);
        let sender = group.remove(0);
        for _ in 0..INBOX_DATAGRAMS {
            assert!(sender.forward(1, &[0; 100], from(), on()));
        }
        assert!(
            !sender.forward(1, &[0; 100], from(), on()),
            "past the count"
        );
        let taken = owner.inbox.try_recv().unwrap();
        owner.taken(&taken);
        assert!(sender.forward(1, &[0; 100], from(), on()), "room made");

        let mut group = Forwarding::group(2);
        let mut owner = group.remove(1);
        let sender = group.remove(0);
        let big = vec![0; 60_000];
        let fits = INBOX_BYTES / big.len();
        for _ in 0..fits {
            assert!(sender.forward(1, &big, from(), on()));
        }
        assert!(!sender.forward(1, &big, from(), on()), "past the bytes");
        let taken = owner.inbox.try_recv().unwrap();
        owner.taken(&taken);
        assert!(sender.forward(1, &big, from(), on()), "room made");
        // No worker past the group.
        assert!(!sender.forward(2, &[0; 1], from(), on()));
    }
}
