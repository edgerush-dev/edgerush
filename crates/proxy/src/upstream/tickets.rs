//! The sessions an endpoint reached over TLS may be resumed with
//! ([03 §6](../../../../docs/03-data-plane.md)): a few, shared by every worker, each taken
//! or put with an atomic exchange and no lock.
//!
//! A TLS 1.3 session is a ticket to be used once (RFC 8446 §C.4: one used twice lets an
//! observer link the connections), so it is taken out; a TLS 1.2 session may be resumed by
//! any number of connections, so it is lent and left where it is. A session is offered
//! until it expires, as the TLS library and the endpoint bound it, and, where the upstream
//! says, no longer than a time after the full handshake it descends from, the one whose
//! check of the endpoint's certificate it stands on.

use arc_swap::ArcSwapOption;
use boring::ssl::{SslContext, SslContextRef, SslSession, SslSessionRef, SslVersion};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// How many sessions an endpoint holds. Measured with an endpoint that closes every
/// connection, 64 dials at once: 4 held resumed 0.99 to 1.00 of them, 8 no more, 2 only
/// 0.89 to 0.95 (03 §6).
pub const HELD: usize = 4;

/// A session to resume, and when the full handshake it descends from finished.
pub struct Ticket {
    session: SslSession,
    checked: Instant,
}

impl std::fmt::Debug for Ticket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ticket")
            .field("checked", &self.checked)
            .finish_non_exhaustive()
    }
}

impl Ticket {
    /// The session.
    pub fn session(&self) -> &SslSessionRef {
        &self.session
    }

    /// When the full handshake it descends from, the endpoint's certificate checked in it,
    /// finished.
    pub fn checked(&self) -> Instant {
        self.checked
    }
}

/// The sessions one endpoint may be resumed with.
pub struct Tickets {
    slots: [ArcSwapOption<Ticket>; HELD],
    /// The context whose connections' sessions these are, and the only one they may be
    /// offered on: a session from another is not the library's to resume.
    context: SslContext,
    /// The slot the next session goes into; the one before it holds the newest.
    turn: AtomicUsize,
    /// How long after its full handshake a session may be offered, in seconds; [`UNBOUND`]
    /// for as long as it has not expired, and 0 never, nothing then kept either. Set anew
    /// by a reload that changes it, which changes no destination (03 §6).
    resume_for: AtomicU64,
}

/// What `resume_for` holds for no bound of the data plane's own.
const UNBOUND: u64 = u64::MAX;

impl std::fmt::Debug for Tickets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tickets")
            .field("resume_for", &self.resume_for())
            .finish_non_exhaustive()
    }
}

impl Tickets {
    /// None held, for sessions of `context`'s connections, each to be offered for no
    /// longer than `resume_for` after its full handshake, if that is said.
    #[must_use]
    pub fn new(context: SslContext, resume_for: Option<Duration>) -> Self {
        Self {
            slots: std::array::from_fn(|_| ArcSwapOption::empty()),
            context,
            turn: AtomicUsize::new(0),
            resume_for: AtomicU64::new(seconds(resume_for)),
        }
    }

    /// How long after its full handshake a session may be offered: none, for as long as
    /// it has not expired; zero, never.
    pub fn resume_for(&self) -> Option<Duration> {
        match self.resume_for.load(Ordering::Relaxed) {
            UNBOUND => None,
            seconds => Some(Duration::from_secs(seconds)),
        }
    }

    /// Bounds them anew, as a reload says: those held are offered under the new bound,
    /// counted as before from their full handshakes. Zero lets them all go.
    pub fn bound(&self, resume_for: Option<Duration>) {
        self.resume_for
            .store(seconds(resume_for), Ordering::Relaxed);
        if resume_for == Some(Duration::ZERO) {
            self.clear();
        }
    }

    /// Whether these are sessions of `context`'s connections, and may be offered on one.
    pub fn are_of(&self, context: &SslContextRef) -> bool {
        std::ptr::eq::<SslContextRef>(&*self.context, context)
    }

    /// Holds `session`, whose full handshake finished at `checked`: in a free slot, the
    /// first from its turn on, or else in place of the oldest. One not yet used is never put
    /// over while a slot is free, which a dial taking one leaves.
    pub fn put(&self, session: SslSession, checked: Instant) {
        if self.resume_for() == Some(Duration::ZERO) {
            return;
        }
        // `HELD` divides the counter's range, so its wrapping never skips a slot.
        let turn = self.turn.fetch_add(1, Ordering::Relaxed);
        let ticket = Some(Arc::new(Ticket { session, checked }));
        for ahead in 0..HELD {
            let slot = &self.slots[turn.wrapping_add(ahead) % HELD];
            if slot.load().is_none() {
                let was = slot.compare_and_swap(std::ptr::null::<Ticket>(), ticket.clone());
                if was.is_none() {
                    return;
                }
            }
        }
        self.slots[turn % HELD].store(ticket);
    }

    /// A session to offer, the newest that may still be: at `now`, and at `unix` seconds
    /// since the Unix epoch, the clock sessions' lifetimes are kept in. One of TLS 1.3 is
    /// taken out, so that no other connection offers it; one of TLS 1.2 is lent. One that
    /// may not be offered any more is let go on the way.
    pub fn take(&self, now: Instant, unix: u64) -> Option<Arc<Ticket>> {
        let newest = self.turn.load(Ordering::Relaxed);
        for back in 1..=HELD {
            let slot = &self.slots[newest.wrapping_sub(back) % HELD];
            let held = slot.load_full();
            let Some(ticket) = &held else {
                continue;
            };
            if !self.offers(ticket, now, unix) {
                // Unless something new took its place meanwhile.
                let _gone = slot.compare_and_swap(&held, None);
                continue;
            }
            if ticket.session.protocol_version() != SslVersion::TLS1_3 {
                return held;
            }
            let was = slot.compare_and_swap(&held, None);
            if was.as_ref().is_some_and(|was| Arc::ptr_eq(was, ticket)) {
                return held;
            }
            // Another connection took it first, or a newer one took its place.
        }
        None
    }

    /// Lets every session go: a handshake to the endpoint did not finish.
    pub fn clear(&self) {
        for slot in &self.slots {
            if slot.load().is_some() {
                slot.store(None);
            }
        }
    }

    /// Whether `ticket` may still be offered.
    fn offers(&self, ticket: &Ticket, now: Instant, unix: u64) -> bool {
        let session = &ticket.session;
        unix < session.time().saturating_add(u64::from(session.timeout()))
            && self
                .resume_for()
                .is_none_or(|bound| now.saturating_duration_since(ticket.checked) < bound)
    }
}

/// `resume_for` as [`Tickets`] keeps it.
fn seconds(resume_for: Option<Duration>) -> u64 {
    resume_for.map_or(UNBOUND, |bound| bound.as_secs().min(UNBOUND - 1))
}

impl Tickets {
    /// How many are held.
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| slot.load().is_some())
            .count()
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! Sessions made on the spot, by real handshakes with a server of the tests' own.

    use boring::pkey::PKey;
    use boring::ssl::{
        SslAcceptor, SslConnector, SslMethod, SslSession, SslSessionCacheMode, SslVerifyMode,
        SslVersion,
    };
    use boring::x509::X509;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};

    /// At least `wanted` sessions of `version`, from as many handshakes with one server.
    pub(crate) fn sessions(version: SslVersion, wanted: usize) -> Vec<SslSession> {
        let certificate = crate::tls::testing::certificate(&["backend.test"]);
        let mut server = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        server
            .set_certificate(&X509::from_pem(certificate.chain.as_bytes()).unwrap())
            .unwrap();
        server
            .set_private_key(&PKey::private_key_from_pem(certificate.key.as_bytes()).unwrap())
            .unwrap();
        server.set_max_proto_version(Some(version)).unwrap();
        let server = server.build();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let serving = std::thread::spawn(move || {
            for _ in 0..wanted {
                let (stream, _) = listener.accept().unwrap();
                let mut secured = server.accept(stream).unwrap();
                secured.write_all(b"x").unwrap();
                let _closed = secured.shutdown();
            }
        });
        let mut client = SslConnector::builder(SslMethod::tls()).unwrap();
        client.set_verify(SslVerifyMode::NONE);
        client.set_max_proto_version(Some(version)).unwrap();
        client.set_session_cache_mode(SslSessionCacheMode::CLIENT);
        let made = Arc::new(Mutex::new(Vec::new()));
        let into = Arc::clone(&made);
        client.set_new_session_callback(move |_, session| into.lock().unwrap().push(session));
        let client = client.build();
        for _ in 0..wanted {
            let stream = TcpStream::connect(address).unwrap();
            let mut secured = client.connect("backend.test", stream).unwrap();
            // Reading is what takes in a TLS 1.3 server's tickets, sent after its handshake.
            let mut byte = [0];
            secured.read_exact(&mut byte).unwrap();
        }
        serving.join().unwrap();
        let made = std::mem::take(&mut *made.lock().unwrap());
        assert!(made.len() >= wanted, "{} sessions made", made.len());
        made
    }
}

#[cfg(test)]
mod tests {
    use super::testing::sessions;
    use super::{HELD, Tickets};
    use boring::ssl::{SslContext, SslMethod, SslSession, SslVersion};
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    fn unix() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn context() -> SslContext {
        SslContext::builder(SslMethod::tls()).unwrap().build()
    }

    fn id(session: &boring::ssl::SslSessionRef) -> Vec<u8> {
        session.to_der().unwrap()
    }

    /// A TLS 1.3 session is offered once and never again, the newest first.
    #[test]
    fn a_tls_1_3_session_is_taken_once_newest_first() {
        let made = sessions(SslVersion::TLS1_3, 2);
        let tickets = Tickets::new(context(), None);
        let now = Instant::now();
        assert!(tickets.take(now, unix()).is_none(), "none held yet");
        tickets.put(made[0].clone(), now);
        tickets.put(made[1].clone(), now);
        let first = tickets.take(now, unix()).unwrap();
        assert_eq!(id(first.session()), id(&made[1]), "the newest first");
        let second = tickets.take(now, unix()).unwrap();
        assert_eq!(id(second.session()), id(&made[0]));
        assert!(tickets.take(now, unix()).is_none(), "each offered once");
        assert_eq!(tickets.held(), 0);
    }

    /// A TLS 1.2 session is lent, and stays to be lent again.
    #[test]
    fn a_tls_1_2_session_is_lent_and_kept() {
        let made = sessions(SslVersion::TLS1_2, 1);
        let tickets = Tickets::new(context(), None);
        let now = Instant::now();
        tickets.put(made[0].clone(), now);
        for _ in 0..3 {
            let lent = tickets.take(now, unix()).unwrap();
            assert_eq!(id(lent.session()), id(&made[0]));
        }
        assert_eq!(tickets.held(), 1);
    }

    /// Sessions are of the one context they were made for, and no other.
    #[test]
    fn sessions_are_of_their_own_context_alone() {
        let own = context();
        let tickets = Tickets::new(own.clone(), None);
        assert!(tickets.are_of(&own));
        assert!(!tickets.are_of(&context()));
    }

    /// A session taken leaves its slot for the next put: one not yet used is never put
    /// over while a slot is free, so that an endpoint dialled again and again holds four.
    #[test]
    fn a_put_fills_a_free_slot_before_any_held() {
        let made = sessions(SslVersion::TLS1_3, HELD + 2);
        let tickets = Tickets::new(context(), None);
        let now = Instant::now();
        for session in &made[..HELD] {
            tickets.put(session.clone(), now);
        }
        assert!(tickets.take(now, unix()).is_some());
        assert_eq!(tickets.held(), HELD - 1);
        tickets.put(made[HELD].clone(), now);
        assert_eq!(tickets.held(), HELD, "a session not yet used was put over");
    }

    /// No more than `HELD` are held: a new one takes the oldest's place.
    #[test]
    fn the_newest_four_are_held() {
        let made = sessions(SslVersion::TLS1_3, HELD + 2);
        let tickets = Tickets::new(context(), None);
        let now = Instant::now();
        for session in &made[..HELD + 2] {
            tickets.put(session.clone(), now);
        }
        assert_eq!(tickets.held(), HELD);
        // Bounded, so that sessions offered again fail the test rather than hang it.
        let offered: Vec<Vec<u8>> = std::iter::from_fn(|| tickets.take(now, unix()))
            .take(HELD + 1)
            .map(|ticket| id(ticket.session()))
            .collect();
        let newest: Vec<Vec<u8>> = made[2..HELD + 2].iter().rev().map(|s| id(s)).collect();
        assert_eq!(offered, newest);
    }

    /// A session past its lifetime, as the library keeps it, is not offered, and is let go.
    #[test]
    fn an_expired_session_is_let_go() {
        let made = sessions(SslVersion::TLS1_3, 1);
        let session = &made[0];
        let tickets = Tickets::new(context(), None);
        let now = Instant::now();
        tickets.put(session.clone(), now);
        let end = session.time() + u64::from(session.timeout());
        assert!(tickets.take(now, end).is_none());
        assert_eq!(tickets.held(), 0, "let go");
        tickets.put(session.clone(), now);
        assert!(tickets.take(now, end - 1).is_some(), "a second before it");
    }

    /// Where the upstream bounds it, a session is offered only so long after the full
    /// handshake it descends from; 0, never.
    #[test]
    fn a_session_is_offered_only_within_the_upstreams_bound() {
        let made = sessions(SslVersion::TLS1_2, 1);
        let checked = Instant::now();
        let hour = Duration::from_secs(3600);
        let tickets = Tickets::new(context(), Some(hour));
        tickets.put(made[0].clone(), checked);
        assert!(
            tickets
                .take(checked + hour - Duration::from_secs(1), unix())
                .is_some()
        );
        assert!(tickets.take(checked + hour, unix()).is_none());
        assert_eq!(tickets.held(), 0, "let go");
        let never = Tickets::new(context(), Some(Duration::ZERO));
        never.put(made[0].clone(), checked);
        assert_eq!(never.held(), 0, "nothing kept");
        assert!(never.take(checked, unix()).is_none());
    }

    /// A reload's new bound applies to those held at once, counted from their full
    /// handshakes; zero lets them go and keeps none after; lifted, they are kept again.
    #[test]
    fn a_new_bound_applies_to_those_held() {
        let made = sessions(SslVersion::TLS1_2, 1);
        let checked = Instant::now();
        let tickets = Tickets::new(context(), None);
        tickets.put(made[0].clone(), checked);
        let later = checked + Duration::from_secs(120);
        assert!(tickets.take(later, unix()).is_some(), "no bound");
        tickets.bound(Some(Duration::from_secs(60)));
        assert!(tickets.take(later, unix()).is_none(), "past the new bound");
        tickets.put(made[0].clone(), checked);
        tickets.bound(Some(Duration::from_secs(600)));
        assert!(
            tickets.take(later, unix()).is_some(),
            "within the new bound"
        );
        tickets.bound(Some(Duration::ZERO));
        assert_eq!(tickets.held(), 0, "let go");
        tickets.put(made[0].clone(), checked);
        assert_eq!(tickets.held(), 0, "none kept");
        tickets.bound(None);
        tickets.put(made[0].clone(), checked);
        assert_eq!(tickets.held(), 1, "kept again");
    }

    /// A handshake that does not finish lets every session go.
    #[test]
    fn clearing_lets_every_session_go() {
        let made = sessions(SslVersion::TLS1_3, 3);
        let tickets = Tickets::new(context(), None);
        for session in &made[..3] {
            tickets.put(session.clone(), Instant::now());
        }
        tickets.clear();
        assert_eq!(tickets.held(), 0);
        assert!(tickets.take(Instant::now(), unix()).is_none());
    }

    /// Workers taking and putting at once never offer one TLS 1.3 session twice.
    #[test]
    fn no_tls_1_3_session_is_offered_twice_across_threads() {
        let made: Vec<SslSession> = sessions(SslVersion::TLS1_3, 40);
        let tickets = Arc::new(Tickets::new(context(), None));
        let now = Instant::now();
        let unix = unix();
        let chunks: Vec<Vec<SslSession>> = made.chunks(10).map(<[_]>::to_vec).collect();
        let workers: Vec<_> = chunks
            .into_iter()
            .map(|mine| {
                let tickets = Arc::clone(&tickets);
                std::thread::spawn(move || {
                    let mut taken = Vec::new();
                    for session in mine {
                        tickets.put(session, now);
                        for _ in 0..2 {
                            if let Some(ticket) = tickets.take(now, unix) {
                                taken.push(id(ticket.session()));
                            }
                        }
                    }
                    taken
                })
            })
            .collect();
        let mut seen = HashSet::new();
        for worker in workers {
            for taken in worker.join().unwrap() {
                assert!(seen.insert(taken), "a session offered twice");
            }
        }
        // Bounded, so that sessions offered again fail the test rather than hang it.
        for _ in 0..=HELD {
            let Some(ticket) = tickets.take(now, unix) else {
                break;
            };
            assert!(seen.insert(id(ticket.session())), "a session offered twice");
        }
    }
}
