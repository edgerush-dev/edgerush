//! The rate limits route rules are under (07 §2). The process is one participant of the
//! rate-limiting service's protocol (`edgerush_ratelimit::service::pooled`), on a thread of
//! its own ([`hub`]); each worker decides a request under all its limits at once from the
//! entries of its keys that the participant keeps and every worker shares, one
//! compare-and-swap a key, and asks the process only about what it cannot decide itself.
//!
//! Nothing here runs unless a rule limits: the worker makes its limiter the first time one
//! does, and makes it again when the service's settings change, which starts every key
//! afresh, as a change of what a limit applies to does; one of a limit's numbers carries
//! each key's count over (06 §2).

mod hub;
pub(crate) mod local;
pub(crate) mod synchronous;

#[cfg(test)]
pub(crate) use hub::REFUSE_START;
pub(crate) use hub::{Failed, Hub};

use crate::ProxyError;
use crate::forwarding::Requester;
use crate::request::NoTables;
use boring::ssl::SslConnector;
use edgerush_config::{
    Compiled, CompiledLimit, CompiledModel, CompiledRateLimitService, CompiledRateLimiting,
};
use edgerush_jwt::Verified;
use edgerush_ratelimit::local::{HANDLE_PARTS, Limit, Rolling, Window};
use edgerush_ratelimit::service::pooled::{
    self, Entry, Handle, Local as PooledLocal, Outcome as Pooled, Registry,
};
use edgerush_ratelimit::service::{Contract, Decided, Keyed};
use edgerush_rules::{Address, Context, KeyValue, Named, Outcome, Text};
use http::HeaderName;
use hub::SYNC;
pub(crate) use hub::{FromHub, ToHub};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::num::NonZeroU64;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, mpsc, oneshot};

/// How long the process waits for a pod's answer to an exchange before taking it as failed
/// and sending the next: long enough for TCP to send a lost segment again (some 200 ms on
/// Linux), as the comparison harness found that the protocol's own four cycles, 40 ms, were
/// not.
const EXCHANGE_TIMEOUT: u64 = 300_000_000;

/// What a worker's rate limiter holds, as its sweep says it (06 §8), counts all told since
/// the limiter was made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Usage {
    /// The bytes its keys hold.
    pub(crate) bytes: u64,
    /// How many keys it holds.
    pub(crate) keys: usize,
    /// Keys evicted to stay within the bytes they may hold.
    pub(crate) evicted: u64,
    /// Hits given up without being seen applied: of keys evicted, and of reports
    /// unanswered for their key's refill time.
    pub(crate) forgiven: u64,
}
/// Why a request was refused, as the worker's entries have it.
pub(crate) struct Refusal<'a> {
    /// The limits that refused it, bit `n` for the rule's `n`th: those out of room. None
    /// when the entries show room under every one, the service pod having refused it from
    /// counts the entries have yet to catch up with.
    pub(crate) by: u64,
    /// The limit that waits longest to admit it, the first of those that wait as long, and
    /// how long: when to come back.
    pub(crate) longest: Option<(&'a CompiledLimit, Duration)>,
}

/// Why a request was refused, as its decision read the limits, each by its place in the
/// rule: what its answer says and counts, never read again from keys that may have refilled
/// or been forgotten since.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Refused {
    /// The limits that refused it, bit `n` for the rule's `n`th.
    pub(crate) by: u64,
    /// The limit that waits longest to admit it, the first of those that wait as long, and
    /// how long.
    pub(crate) longest: Option<(usize, Duration)>,
}

impl Refused {
    /// As a refusal under `limits`, the rule's.
    pub(crate) fn of(self, limits: &[Arc<CompiledLimit>]) -> Refusal<'_> {
        Refusal {
            by: self.by,
            longest: self
                .longest
                .and_then(|(at, wait)| Some((&**limits.get(at)?, wait))),
        }
    }
}

/// The IETF `RateLimit` field (draft-ietf-httpapi-ratelimit-headers): on a refusal, the
/// limit that refused, none of it left, and for how long.
pub(crate) const RATELIMIT: HeaderName = HeaderName::from_static("ratelimit");

/// What a limit's key reads of a request: the client's address as forwarding worked it
/// out, what its authentication established, and, for the experiment, its fields.
struct ByKey<'f> {
    client: Requester,
    fields: Option<&'f dyn HeaderLookup>,
    established: Option<Established<'f>>,
    certificate: Option<&'f str>,
    external: Option<Given<'f>>,
}

/// What an external authorization service's allow gave that a request's limits read
/// (`auth.external[…]`): the names its rule's limits read, and each one's first value, if
/// the allow gave one, in the same order.
#[derive(Clone, Copy)]
pub(crate) struct Given<'f> {
    /// The names, lower case.
    pub(crate) names: &'f [Box<str>],
    /// Their values.
    pub(crate) values: &'f [Option<http::HeaderValue>],
}

/// What a request's authentication established, for its limits' keys.
#[derive(Clone, Copy)]
pub(crate) enum Established<'f> {
    /// A token's: what it established, with the claims its rule's check was asked for, in
    /// their order, so that a limit keyed by a claim finds it at the claim's place among
    /// them.
    Token {
        /// What the token established.
        verified: &'f Verified,
        /// The claims its check was asked for.
        claims: &'f [Box<str>],
    },
    /// An API key's: the name of the caller it is of.
    Key(&'f str),
    /// Basic credentials': the user.
    User(&'f str),
}

/// What a request's keys are read from: its client, and, where a limit may be keyed by a
/// header (07 §2), its fields.
#[derive(Clone, Copy)]
pub(crate) struct KeyedBy<'f> {
    /// The client, as forwarding worked it out.
    pub(crate) client: Requester,
    /// Its fields as they go upstream, if a key may read them.
    pub(crate) fields: Option<&'f dyn HeaderLookup>,
    /// What its authentication established, if it passed one.
    pub(crate) established: Option<Established<'f>>,
    /// The name its client certificate gives its client, where its rule asked one and it
    /// passed: `auth.certificate`, beside what a method established.
    pub(crate) certificate: Option<&'f str>,
    /// What its rule's external service's allow gave, where its rule asks one and it
    /// allowed: `auth.external[…]`, beside the rest.
    pub(crate) external: Option<Given<'f>>,
    /// Where the limits it has no key for are marked, bit `n` for the `n`th of those it is
    /// under, as its keys are made: each lets it through uncounted, and counts it so
    /// (06 §2).
    pub(crate) missing: Option<&'f Cell<u64>>,
}

impl From<Requester> for KeyedBy<'_> {
    fn from(client: Requester) -> Self {
        Self {
            client,
            fields: None,
            established: None,
            certificate: None,
            external: None,
            missing: None,
        }
    }
}

/// A request's fields, read by name, for a limit keyed by a header.
pub(crate) trait HeaderLookup {
    /// The first value of the field `name`, if it is text.
    fn header(&self, name: &str) -> Option<&str>;
}

/// Fields, as [`HeaderLookup`] reads them.
pub(crate) struct LookUp<'f, F: ?Sized>(pub(crate) &'f F);

impl<F: edgerush_router::Fields + ?Sized> HeaderLookup for LookUp<'_, F> {
    fn header(&self, name: &str) -> Option<&str> {
        // A header's name made for each request that reads one: only a limit keyed by a
        // header, which is experimental, does.
        let name = http::HeaderName::from_bytes(name.as_bytes()).ok()?;
        let value = self.0.values(&name).next()?;
        std::str::from_utf8(value).ok()
    }
}

impl Context for ByKey<'_> {
    fn text(&self, field: Text) -> Option<&str> {
        if field == Text::Certificate {
            return self.certificate;
        }
        match (field, self.established?) {
            (Text::ApiKey, Established::Key(name)) | (Text::User, Established::User(name)) => {
                Some(name)
            }
            _ => None,
        }
    }

    fn address(&self, field: Address) -> Option<IpAddr> {
        match field {
            Address::Client => Some(self.client.address),
            Address::Peer => self.client.peer,
        }
    }

    fn named(&self, field: Named, name: &str) -> Option<&str> {
        match field {
            Named::Header => self.fields?.header(name),
            // Among the few its rule's limits read, found by name: a limit keyed by a claim
            // reads one.
            Named::Claim => {
                let Established::Token { verified, claims } = self.established? else {
                    return None;
                };
                let at = claims.iter().position(|claim| **claim == *name)?;
                verified.claim(at)
            }
            Named::External => {
                let given = self.external?;
                let at = given.names.iter().position(|held| **held == *name)?;
                let value = given.values.get(at)?.as_ref()?;
                std::str::from_utf8(value.as_bytes()).ok()
            }
            Named::Query | Named::Cookie => None,
        }
    }

    fn principal(&self) -> Option<(&str, &str)> {
        match self.established? {
            Established::Token { verified, .. } => verified.principal(),
            Established::Key(_) | Established::User(_) => None,
        }
    }
}

/// The longest text a key holds as it is. A client may send a value as long as its
/// headers may be, 64 KiB, and a key is carried in every message about it and held on
/// every pod it reaches (06 §4): bounded here, it costs no more than an address does, and
/// the longest texts limits are commonly keyed by, API keys and account names, fit.
const LONGEST_TEXT: usize = 128;

/// Puts together in `buffer` the key a request is counted by under the limit `name`
/// defined as `definition` says: the name, a zero, the definition's digest, and the key's
/// value — an IPv6 client by its /64, not its whole address, which one client holds 2^64
/// of (06 §2), and a text longer than [`LONGEST_TEXT`] by its SHA-256, after a 0xFF, which
/// begins no UTF-8 character, so that no text is taken for a digest. A principal is its
/// issuer's length in four bytes, its issuer and its subject, so that no two principals
/// meet however their parts are spelled, and by its SHA-256 the same where that is longer
/// (its first byte is 0xFF only for an issuer of 4 GiB, which no head holds). A limit
/// applied otherwise — its condition, key or model changed — has keys of its own, which
/// start afresh; one whose numbers changed keeps its keys, which carry their counts over
/// (#690).
fn key_into(buffer: &mut Vec<u8>, name: &str, definition: [u8; 8], key: KeyValue<'_>) {
    buffer.clear();
    buffer.extend_from_slice(name.as_bytes());
    buffer.push(0);
    buffer.extend_from_slice(&definition);
    match key {
        KeyValue::Text(text) if text.len() > LONGEST_TEXT => {
            buffer.push(0xFF);
            buffer.extend_from_slice(&boring::sha::sha256(text.as_bytes()));
        }
        KeyValue::Text(text) => buffer.extend_from_slice(text.as_bytes()),
        KeyValue::Address(IpAddr::V4(v4)) => buffer.extend_from_slice(&v4.octets()),
        KeyValue::Address(IpAddr::V6(v6)) => buffer.extend_from_slice(&v6.octets()[..8]),
        KeyValue::Principal { issuer, subject } => {
            let length = u32::try_from(issuer.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes();
            if length.len() + issuer.len() + subject.len() > LONGEST_TEXT {
                let mut digest = boring::sha::Sha256::new();
                digest.update(&length);
                digest.update(issuer.as_bytes());
                digest.update(subject.as_bytes());
                buffer.push(0xFF);
                buffer.extend_from_slice(&digest.finish());
            } else {
                buffer.extend_from_slice(&length);
                buffer.extend_from_slice(issuer.as_bytes());
                buffer.extend_from_slice(subject.as_bytes());
            }
        }
    }
}

/// How long a request may wait on its rate limits in all, from when its worker's limiter
/// first meets it, wherever it waits — queued for the process, asked of the service.
/// Fixed, until measuring shows that setting it would be worth what it costs.
pub(crate) const WAIT: Duration = Duration::from_millis(400);

/// The most requests a worker has waiting on its rate limits at once, asked about, past
/// which a request is answered [`Undecided::Full`]. A place is held until
/// nothing is left of the request's wait: an ask's until the process answers it, even once
/// the request has gone, so that what its process holds of a worker's, queued or asking, is
/// within it too.
pub(crate) const MOST_WAITING: usize = 1_024;

/// The most bytes the requests in a worker's [`MOST_WAITING`] places carry at once — their
/// keys and the message each is asked in — past which a request is answered
/// [`Undecided::Full`] as one with no place is: a limit's name may be long, and its key with
/// it. Held as a place is.
pub(crate) const MOST_WAITING_BYTES: u64 = 1 << 20;

/// The most dry runs a worker has waiting on its rate limits at once, in places of their
/// own, held as [`MOST_WAITING`]'s are: however many wait, the limits that refuse keep all
/// of theirs. Past it, a dry run is not counted. In the synchronous mode too, where a dry
/// run's place is held until its owners answer or its time is up
/// ([`synchronous::SyncLimiter::decide_dry_run`]).
pub(crate) const MOST_DRY_RUNS_WAITING: usize = 256;

/// The most bytes the dry runs in a worker's [`MOST_DRY_RUNS_WAITING`] places carry at
/// once, as [`MOST_WAITING_BYTES`] for theirs.
const MOST_DRY_RUNS_WAITING_BYTES: u64 = 256 << 10;

/// The most keys a worker has made and handed its process, not yet taken in, and the most
/// bytes they hold, entries and messages: past either, a new client's key is not made but
/// its request asked of the process, which makes the key itself, within the places
/// ([`MOST_WAITING`]) and where its capacity holds. So a process held up has only so much of
/// a worker's new keys queued. Fixed, until measuring shows that setting them would be
/// worth what it costs.
pub(crate) const MOST_MADE: usize = 1_024;
pub(crate) const MOST_MADE_BYTES: u64 = 1 << 20;

/// The room a worker has for keys it made and handed its process, not yet taken in.
struct Room {
    keys: AtomicUsize,
    bytes: AtomicU64,
    most_keys: AtomicUsize,
    most_bytes: AtomicU64,
}

impl Room {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            keys: AtomicUsize::new(0),
            bytes: AtomicU64::new(0),
            most_keys: AtomicUsize::new(MOST_MADE),
            most_bytes: AtomicU64::new(MOST_MADE_BYTES),
        })
    }

    /// Room for an entry of `key`, if there is any. Taken by its worker alone and given back
    /// by its process, so what the worker reads is never less than is held: relaxed.
    fn take(self: &Arc<Self>, key: &[u8]) -> Option<Made> {
        let bytes = pooled::entry_bytes(key) + size_of::<ToHub>() as u64;
        let keys = self.keys.load(Ordering::Relaxed);
        let held = self.bytes.load(Ordering::Relaxed);
        if keys >= self.most_keys.load(Ordering::Relaxed)
            || held.saturating_add(bytes) > self.most_bytes.load(Ordering::Relaxed)
        {
            return None;
        }
        self.keys.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
        Some(Made {
            room: Arc::clone(self),
            bytes,
        })
    }
}

/// The room a key its worker made holds until its process takes it in: given back when
/// dropped, there or wherever the message goes.
pub(crate) struct Made {
    room: Arc<Room>,
    bytes: u64,
}

impl Drop for Made {
    fn drop(&mut self) {
        self.room.keys.fetch_sub(1, Ordering::Relaxed);
        self.room.bytes.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

/// The most entries a worker keeps signalled between syncs: a key signals at most once each
/// time its count starts, so a millisecond's worth for any worker; past it, the worker asks
/// its process to visit every key at the next cycle rather than keep more. A key's signal
/// on its way, from any worker, carries the rest until its process takes it, so what is
/// on its way is one signal a key at most, however long its process takes.
pub(crate) const MOST_SIGNALLED: usize = 4_096;

/// How a request fared against the limits it is under.
pub(crate) enum Limited {
    /// Within it.
    Admit,
    /// Over it: why, where its decision says (local mode), or for the worker's entries to
    /// say (the asynchronous mode).
    Refuse(Option<Refused>),
    /// Asked about: its decision comes, or why there is none.
    Later(Later),
    /// Not decided, and not to be: why.
    Undecided(Undecided),
}

/// A request's decision to come.
pub(crate) struct Later(Awaited);

/// What a request waits on for its decision.
pub(crate) enum Awaited {
    /// The process's thread, in the asynchronous mode, until `until`.
    Hub {
        decided: oneshot::Receiver<Result<Decided, Undecided>>,
        until: tokio::time::Instant,
    },
    /// Its keys' owners, in the synchronous mode.
    Owners(synchronous::Asked),
}

impl Later {
    /// The decision; or, once its time is up, [`Undecided::Timeout`], wherever the request
    /// waits — the place it holds is kept until what it waits on is done — and however
    /// ready its decision: one taken up after its time, its worker held up meanwhile, is out
    /// of time too, though it may have been charged; or, with its sender dropped unanswered,
    /// the limiter gone: [`Undecided::Unavailable`].
    ///
    /// In the synchronous mode, as its owners answer ([`synchronous::Asked::decided`]).
    pub(crate) async fn decided(self) -> Result<Decided, Undecided> {
        let (decided, until) = match self.0 {
            Awaited::Hub { decided, until } => (decided, until),
            Awaited::Owners(asked) => return asked.decided().await,
        };
        match tokio::time::timeout_at(until, decided).await {
            Ok(_) if tokio::time::Instant::now() >= until => Err(Undecided::Timeout),
            Ok(Ok(decided)) => decided,
            Ok(Err(_)) => Err(Undecided::Unavailable),
            Err(_) => Err(Undecided::Timeout),
        }
    }
}

/// So many places for requests to wait on a worker's rate limits in, and so many bytes for
/// what they carry; how many of each are held.
struct Places {
    held: Rc<Cell<usize>>,
    most: Cell<usize>,
    bytes: Rc<Cell<u64>>,
    most_bytes: Cell<u64>,
}

impl Places {
    fn new(most: usize, most_bytes: u64) -> Self {
        Self {
            held: Rc::new(Cell::new(0)),
            most: Cell::new(most),
            bytes: Rc::new(Cell::new(0)),
            most_bytes: Cell::new(most_bytes),
        }
    }

    /// A place for a request under `parts` to wait in, with room for what it carries, if
    /// both are left.
    fn take(&self, parts: &[(&[u8], Contract)]) -> Option<Reservation> {
        let bytes = parts
            .iter()
            .map(|(key, _)| (key.len() + size_of::<(Box<[u8]>, Contract)>()) as u64)
            .sum::<u64>()
            + size_of::<ToHub>() as u64;
        self.take_for(bytes)
    }

    /// A place for a request that carries `bytes` to wait in, if there is one left and room
    /// for them.
    fn take_for(&self, bytes: u64) -> Option<Reservation> {
        let (held, carried) = (self.held.get(), self.bytes.get());
        (held < self.most.get() && carried.saturating_add(bytes) <= self.most_bytes.get()).then(
            || {
                self.held.set(held + 1);
                self.bytes.set(carried + bytes);
                Reservation {
                    held: Rc::clone(&self.held),
                    carried: Rc::clone(&self.bytes),
                    bytes,
                }
            },
        )
    }
}

/// A place held among those a worker has for requests waiting on its rate limits, and the
/// bytes its request carries: given back when dropped.
struct Reservation {
    held: Rc<Cell<usize>>,
    carried: Rc<Cell<u64>>,
    bytes: u64,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.held.set(self.held.get().saturating_sub(1));
        self.carried
            .set(self.carried.get().saturating_sub(self.bytes));
    }
}

/// Where a waiting request's decision goes: closed once nothing waits for it, which is how
/// its process tells a request gone.
pub(crate) type Decision = oneshot::Sender<Result<Decided, Undecided>>;

/// Where a waiting request's decision goes, and the place it holds until then.
type Asked = (Decision, Reservation);

/// Why a request's rate limits did not decide it: each the gateway's own trouble, answered
/// 503, never as over a limit (06 §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Undecided {
    /// It could not take a place to wait in.
    Full,
    /// Its time to wait ran out, wherever it was waiting.
    Timeout,
    /// There is no thread to decide it: never started, or gone.
    Unavailable,
}

/// A worker's handles to its process's entries, found by key.
type Handles = pooled::Handles<Keyed>;

/// A worker's limiter: deciding from the entries its process's participant keeps.
pub(crate) struct Limiter {
    service: CompiledRateLimitService,
    hub: Arc<Hub>,
    /// Which of the process's workers it is.
    index: usize,
    /// Where it finds an entry of the process it holds no handle to.
    registry: Arc<Registry<Keyed>>,
    /// Its handles to entries, by key: one lookup a key a request.
    handles: RefCell<Handles>,
    /// The next ask's number.
    next: Cell<u64>,
    /// The places its asks hold until its process answers them, by number.
    asked: RefCell<HashMap<u64, Reservation>>,
    /// The places its requests wait on its rate limits in, and its dry runs, apart.
    waiting: Places,
    dry_runs: Places,
    /// Its room for keys it made, not yet taken in by its process.
    room: Arc<Room>,
    /// How long each may wait in all: [`WAIT`], but for a test.
    wait: Cell<Duration>,
    /// With keys visited only when they need it, the entries its decisions signalled since
    /// it last handed them to its process, each claimed: every sync, at most
    /// `most_signalled`, [`MOST_SIGNALLED`] but for a test. Those left when it stops go
    /// with its process, which only a new process replaces.
    signalled: RefCell<Vec<Arc<Entry>>>,
    most_signalled: Cell<usize>,
    /// Where each of a request's keys is put together, one for each limit it can be under,
    /// kept so that no request makes them afresh; and their contracts.
    keys: RefCell<Vec<Vec<u8>>>,
    contracts: RefCell<Vec<Contract>>,
    /// The clock: its process's.
    start: Instant,
    /// Wakes its task to stop.
    stopping: Notify,
    stopped: Cell<bool>,
}

impl Limiter {
    /// A limiter for worker `index` of the process `hub`, deciding from the shared entries
    /// its participant keeps, its task started.
    pub(crate) fn new(service: &CompiledRateLimitService, hub: Arc<Hub>, index: usize) -> Rc<Self> {
        let registry = hub.registry();
        let (answers, answered) = mpsc::unbounded_channel();
        let _gone = hub.to.send(ToHub::Join {
            worker: index,
            answers,
        });
        let entropy = RandomState::new();
        let hasher = Keyed::new([entropy.hash_one(0_u8), entropy.hash_one(1_u8)]);
        let start = hub.epoch();
        let limiter = Rc::new(Self {
            service: service.clone(),
            hub,
            index,
            handles: RefCell::new(Handles::new(Arc::clone(&registry), hasher)),
            registry,
            next: Cell::new(0),
            asked: RefCell::new(HashMap::new()),
            waiting: Places::new(MOST_WAITING, MOST_WAITING_BYTES),
            dry_runs: Places::new(MOST_DRY_RUNS_WAITING, MOST_DRY_RUNS_WAITING_BYTES),
            room: Room::new(),
            wait: Cell::new(WAIT),
            signalled: RefCell::new(Vec::new()),
            most_signalled: Cell::new(MOST_SIGNALLED),
            keys: RefCell::new(Vec::new()),
            contracts: RefCell::new(Vec::new()),
            start,
            stopping: Notify::new(),
            stopped: Cell::new(false),
        });
        tokio::task::spawn_local(Rc::clone(&limiter).run(answered));
        limiter
    }

    /// Whether it is a limiter of the process thread `hub`. The thread is kept while the
    /// service's seeds, secret, cycle and levers are; a change of what its keys may hold is taken as
    /// it is ([`Hub::set_capacity`]).
    pub(crate) fn is_on(&self, hub: &Arc<Hub>) -> bool {
        Arc::ptr_eq(&self.hub, hub)
    }

    /// What its process's keys hold: for the worker's sweep to say, by its first worker
    /// alone, so that the workers' sum is the process's.
    pub(crate) fn usage(&self) -> Usage {
        if self.index == 0 {
            self.hub.usage()
        } else {
            Usage::default()
        }
    }

    /// Stops its task: a limiter for other settings takes its place.
    pub(crate) fn stop(&self) {
        self.stopped.set(true);
        self.stopping.notify_one();
    }

    fn now(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    /// When a request the limiter meets at `now` must be decided by: in the process's clock,
    /// which every worker and the process read, and as an instant to wait until.
    fn deadline(&self, now: u64) -> (u64, tokio::time::Instant) {
        let wait = self.wait.get();
        let at = now.saturating_add(u64::try_from(wait.as_nanos()).unwrap_or(u64::MAX));
        let until = self.start + Duration::from_nanos(at);
        (at, tokio::time::Instant::from_std(until))
    }

    /// Decides a request from `client` under those of `limits` that `limited` marks, bit `n`
    /// for the `n`th: each counted by its key — the limit's name, a zero, the key's value —
    /// and all decided at once, admitted under all of them or none (06 §2). A limit the
    /// request has no key for lets it through, as one whose number came out below one.
    pub(crate) fn decide_all<'f>(
        self: &Rc<Self>,
        limits: &[Arc<CompiledLimit>],
        limited: u64,
        client: impl Into<KeyedBy<'f>>,
    ) -> Limited {
        self.decide_in(limits, limited, client.into(), &self.waiting)
    }

    /// Decides a request from `client` under the dry runs of `limits` that `limited` marks,
    /// as [`decide_all`](Self::decide_all) does, waiting, if it must, in the places dry runs
    /// have of their own.
    pub(crate) fn decide_dry_run<'f>(
        self: &Rc<Self>,
        limits: &[Arc<CompiledLimit>],
        limited: u64,
        client: impl Into<KeyedBy<'f>>,
    ) -> Limited {
        self.decide_in(limits, limited, client.into(), &self.dry_runs)
    }

    /// Decides a request as [`decide_all`](Self::decide_all) does, waiting, if it must, in
    /// one of `places`.
    fn decide_in(
        self: &Rc<Self>,
        limits: &[Arc<CompiledLimit>],
        limited: u64,
        client: KeyedBy<'_>,
        places: &Places,
    ) -> Limited {
        let now = self.now();
        self.with_keys(limits, limited, client, |parts, _| {
            if parts.is_empty() {
                return Limited::Admit;
            }
            let outcome = decide(&self.handles, &self.registry, self.making(), parts, now);
            self.signal(&outcome, parts);
            match outcome.local {
                PooledLocal::Admit => Limited::Admit,
                PooledLocal::Refuse => Limited::Refuse(None),
                PooledLocal::Ask => self.ask(parts, now, places),
            }
        })
    }

    /// Which of `limits` refused a request from `client` that was under those `limited`
    /// marks, and how long it should wait to be admitted under all of them (06 §2): as
    /// `told` says, by position among the request's keys, where a service pod decided it
    /// and said; otherwise as the worker's entries have them.
    pub(crate) fn refusal<'a, 'f>(
        &self,
        limits: &'a [Arc<CompiledLimit>],
        limited: u64,
        client: impl Into<KeyedBy<'f>>,
        told: &[(usize, u64)],
    ) -> Refusal<'a> {
        let now = self.now();
        self.with_keys(limits, limited, client.into(), |parts, first| {
            // A key begins with its limit's name and a zero.
            let at = |part: usize| {
                let (key, _) = parts.get(part)?;
                let name = key.split(|&byte| byte == 0).next()?;
                limits
                    .iter()
                    .position(|limit| limit.name.as_bytes() == name)
            };
            let mut by = 0;
            // The entries only where no pod said.
            let own: Vec<(usize, u64)> = if told.is_empty() {
                // The keys it holds entries of, each where it is among the request's.
                let handles = self.handles.borrow();
                let (at, held): (Vec<usize>, Vec<&Entry>) = parts
                    .iter()
                    .enumerate()
                    .filter_map(|(at, (key, contract))| {
                        let entry = handles.get(key)?.entry();
                        (entry.contract() == *contract).then_some((at, &**entry))
                    })
                    .unzip();
                pooled::waits(&held, now)
                    .filter_map(|(part, wait)| Some((*at.get(part)?, wait)))
                    .collect()
            } else {
                Vec::new()
            };
            let waits = own
                .into_iter()
                .chain(told.iter().copied())
                .inspect(|(part, _)| {
                    if let Some(bit) =
                        at(*part).and_then(|at| 1_u64.checked_shl(u32::try_from(at).ok()?))
                    {
                        by |= bit;
                    }
                });
            let longest = answering(waits, first).and_then(|(part, wait)| {
                let limit = limits.get(at(part)?)?;
                Some((&**limit, Duration::from_nanos(wait)))
            });
            Refusal { by, longest }
        })
    }

    /// Calls `then` with the keys of a request from `client` under those of `limits` that
    /// `limited` marks, put together in the worker's buffers ([`with_keys`]).
    fn with_keys<R>(
        &self,
        limits: &[Arc<CompiledLimit>],
        limited: u64,
        client: KeyedBy<'_>,
        then: impl FnOnce(&[(&[u8], Contract)], u64) -> R,
    ) -> R {
        with_keys(&self.keys, &self.contracts, limits, limited, client, then)
    }

    /// The worker's side of its process: the answers to its asks, with the entries of their
    /// keys; its signals handed over every sync; and its handles to entries its process has
    /// closed dropped a part at a time, every part within `HANDLES_PRUNED` — the time its
    /// process's eviction leaves room for (06 §8).
    async fn run(self: Rc<Self>, mut answered: mpsc::UnboundedReceiver<FromHub>) {
        let mut prune = tokio::time::interval(
            Duration::from_nanos(edgerush_ratelimit::HANDLES_PRUNED) / HANDLE_PARTS as u32,
        );
        prune.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut sync = tokio::time::interval(SYNC);
        sync.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = prune.tick() => {
                    self.handles.borrow_mut().prune_next();
                }
                // What its decisions signalled, handed over in one message a sync.
                _ = sync.tick(), if self.service.schedule_keys => {
                    let entries = std::mem::take(&mut *self.signalled.borrow_mut());
                    if !entries.is_empty() {
                        let _gone = self.hub.to.send(ToHub::Signals(entries));
                    }
                }
                message = answered.recv() => match message {
                    Some(FromHub { id, to, admitted, undecided, refused_by, entries }) => {
                        let mut handles = self.handles.borrow_mut();
                        for entry in entries {
                            handles.replace(Handle::new(entry));
                        }
                        drop(handles);
                        // Its place given back, the request there or gone.
                        drop(self.asked.borrow_mut().remove(&id));
                        if let Some(to) = to {
                            let decided = match undecided {
                                Some(why) => Err(why),
                                None => Ok(Decided {
                                    admitted,
                                    refused_by,
                                }),
                            };
                            let _gone = to.send(decided);
                        }
                    }
                    // The process is gone, and with it where its asks' decisions were to go:
                    // what waits on them is told it is unavailable, and their places freed.
                    None => {
                        self.asked.borrow_mut().clear();
                        return;
                    }
                },
                () = self.stopping.notified() => {}
            }
            if self.stopped.get() {
                return;
            }
        }
    }
}

/// A worker's own decision of a request under `parts` at `now`, from its handles to the
/// entries of its keys: those it holds none of under their contracts looked for in its
/// process's `registry` first — or made there while there is room for it — and asked about
/// if not there.
fn decide(
    handles: &RefCell<Handles>,
    registry: &Registry<Keyed>,
    (hub, cycle, room): (&Hub, u64, &Arc<Room>),
    parts: &[(&[u8], Contract)],
    now: u64,
) -> Pooled {
    let ask = Pooled {
        local: PooledLocal::Ask,
        signal: 0,
    };
    let held = |handles: &Handles, key: &[u8], contract| {
        handles
            .get(key)
            .is_some_and(|held| held.entry().contract() == contract)
    };
    {
        let mut handles = handles.borrow_mut();
        for (key, contract) in parts {
            if held(&handles, key, *contract) {
                continue;
            }
            // A key the process has not met is made here, at once, and handed to the
            // process to keep, holding room until it is taken in; with no room, only one
            // there already is found, and the request is asked about otherwise.
            let found = match room.take(key) {
                None => registry.find(key, *contract),
                Some(room) => {
                    registry
                        .find_or_make(key, *contract, cycle, now)
                        .map(|(entry, made)| {
                            if made {
                                let _gone = hub.to.send(ToHub::Adopt(Arc::clone(&entry), room));
                            }
                            entry
                        })
                }
            };
            let Some(entry) = found else {
                return ask;
            };
            handles.replace(Handle::new(entry));
        }
    }
    let handles = handles.borrow();
    let entry = |at: usize| {
        let (key, _) = parts.get(at)?;
        handles.get(key).map(|held| &**held.entry())
    };
    // The usual few at once without a list made for them.
    let Some(first) = entry(0) else {
        return ask;
    };
    if parts.len() <= 4 {
        let mut entries = [first; 4];
        for (at, slot) in entries.iter_mut().enumerate().take(parts.len()).skip(1) {
            let Some(entry) = entry(at) else {
                return ask;
            };
            *slot = entry;
        }
        return pooled::decide(&entries[..parts.len()], now);
    }
    let entries: Option<Vec<&Entry>> = (0..parts.len()).map(entry).collect();
    entries.map_or(ask, |entries| pooled::decide(&entries, now))
}

impl Limiter {
    /// Where a worker makes a key's entry: its process, the cycle, in nanoseconds, and its
    /// room for keys made.
    fn making(&self) -> (&Hub, u64, &Arc<Room>) {
        let cycle = u64::try_from(self.service.cycle.as_nanos()).unwrap_or(u64::MAX);
        (&*self.hub, cycle, &self.room)
    }

    /// What a decision asks of others: with keys visited only when they need it, the keys it
    /// signalled kept to hand over — or, with no room left to keep them, every key asked to
    /// be visited.
    fn signal(&self, outcome: &Pooled, parts: &[(&[u8], Contract)]) {
        if outcome.signal != 0 && self.service.schedule_keys {
            let handles = self.handles.borrow();
            let mut signalled = self.signalled.borrow_mut();
            for (at, (key, _)) in parts.iter().enumerate() {
                if outcome.signal & (1 << at) == 0 {
                    continue;
                }
                let Some(held) = handles.get(key) else {
                    continue;
                };
                let entry = held.entry();
                // One on its way already carries it.
                if !entry.claim_signal() {
                    continue;
                }
                if signalled.len() < self.most_signalled.get() {
                    signalled.push(Arc::clone(entry));
                } else {
                    // Given back before the scan is asked for: nothing carries it.
                    entry.unclaim_signal();
                    self.registry.require_scan();
                }
            }
        }
    }

    /// A request under `parts`, met at `now`, asked of the process; undecided if it has no
    /// place to wait in among `places`, or the process is gone.
    fn ask(&self, parts: &[(&[u8], Contract)], now: u64, places: &Places) -> Limited {
        let Some(place) = places.take(parts) else {
            return Limited::Undecided(Undecided::Full);
        };
        let (at, until) = self.deadline(now);
        let (decided, later) = oneshot::channel();
        if self.send_ask(parts, now, at, (decided, place)) {
            Limited::Later(Later(Awaited::Hub {
                decided: later,
                until,
            }))
        } else {
            Limited::Undecided(Undecided::Unavailable)
        }
    }

    /// Asks the process about a request under `parts`, met at `now`, to be decided by `at`:
    /// its decision sent with it, for the process to answer and to see the request gone by;
    /// its place kept until the process answers. False if the process is gone, its decision
    /// dropped with the message: what waits for it is told it is unavailable.
    fn send_ask(
        &self,
        parts: &[(&[u8], Contract)],
        now: u64,
        at: u64,
        (decided, place): Asked,
    ) -> bool {
        let id = self.next.get();
        self.next.set(id.wrapping_add(1));
        let keys = parts
            .iter()
            .map(|(key, contract)| ((*key).into(), *contract))
            .collect();
        let message = ToHub::Ask {
            worker: self.index,
            id,
            keys,
            sent: now,
            until: at,
            decided,
        };
        if self.hub.to.send(message).is_err() {
            return false;
        }
        self.asked.borrow_mut().insert(id, place);
        true
    }

    /// The most requests it may have waiting, for a test to fill.
    #[cfg(test)]
    pub(crate) fn set_most_waiting(&self, most: usize) {
        self.waiting.most.set(most);
    }

    /// The most dry runs it may have waiting, for a test to fill.
    #[cfg(test)]
    pub(crate) fn set_most_dry_runs_waiting(&self, most: usize) {
        self.dry_runs.most.set(most);
    }

    /// The most bytes the requests it has waiting may carry, for a test to fill.
    #[cfg(test)]
    pub(crate) fn set_most_waiting_bytes(&self, most: u64) {
        self.waiting.most_bytes.set(most);
    }

    /// The most bytes the dry runs it has waiting may carry, for a test to fill.
    #[cfg(test)]
    pub(crate) fn set_most_dry_runs_waiting_bytes(&self, most: u64) {
        self.dry_runs.most_bytes.set(most);
    }

    /// The bytes the requests it has waiting carry, for a test to fill its room with.
    #[cfg(test)]
    pub(crate) fn waiting_bytes(&self) -> u64 {
        self.waiting.bytes.get()
    }

    /// The most keys it may have made and not yet taken in, and the most bytes they may
    /// hold, for a test to fill.
    #[cfg(test)]
    pub(crate) fn set_most_made(&self, keys: usize, bytes: u64) {
        self.room.most_keys.store(keys, Ordering::Relaxed);
        self.room.most_bytes.store(bytes, Ordering::Relaxed);
    }

    /// The most entries it keeps signalled between syncs, for a test to fill.
    #[cfg(test)]
    pub(crate) fn set_most_signalled(&self, most: usize) {
        self.most_signalled.set(most);
    }

    /// How long each request may wait in all, for a test to run out.
    #[cfg(test)]
    pub(crate) fn set_wait(&self, wait: Duration) {
        self.wait.set(wait);
    }
}

impl std::fmt::Debug for Limiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Limiter")
            .field("service", &self.service)
            .field("asked", &self.asked.borrow().len())
            .finish_non_exhaustive()
    }
}

/// What a mode holds a key to, made from its limit and the count the request came out
/// with: a bucket's contract, or local mode's bucket or window.
pub(crate) trait Held: Copy {
    /// `limit`'s, at `count` a window; none for a model the mode does not decide, which its
    /// config was refused for (`edgerush_config`'s `LimitModelUnsupported`).
    fn of(limit: &CompiledLimit, count: NonZeroU64) -> Option<Self>;
}

impl Held for Contract {
    fn of(limit: &CompiledLimit, count: NonZeroU64) -> Option<Self> {
        let CompiledModel::Bucket { burst, .. } = limit.model else {
            return None;
        };
        Some(Self {
            limit: count,
            window: limit.window,
            burst,
        })
    }
}

impl Held for Limit {
    fn of(limit: &CompiledLimit, count: NonZeroU64) -> Option<Self> {
        match limit.model {
            CompiledModel::Bucket { .. } => Contract::of(limit, count).map(Self::Bucket),
            CompiledModel::FixedWindow { .. } => Some(Self::FixedWindow(Window {
                limit: count,
                window: limit.window,
            })),
            CompiledModel::RollingWindow { slots, .. } => Some(Self::RollingWindow(Rolling {
                limit: count,
                window: limit.window,
                slots,
            })),
        }
    }
}

/// Calls `then` with the keys of a request from `client` under
/// those of `limits` that `limited` marks, bit `n` for the `n`th: each the limit's name,
/// a zero and the key's value, with what it is held to, put together in a worker's buffers,
/// `keys` and `contracts`, whichever mode decides them. A limit the request has no key for
/// is left out, as one whose number came out below one: it lets the request through, and
/// is marked in `client`'s `missing`.
pub(crate) fn with_keys<R, H: Held>(
    keys: &RefCell<Vec<Vec<u8>>>,
    contracts: &RefCell<Vec<H>>,
    limits: &[Arc<CompiledLimit>],
    limited: u64,
    client: KeyedBy<'_>,
    then: impl FnOnce(&[(&[u8], H)], u64) -> R,
) -> R {
    let mut keys = keys.borrow_mut();
    let mut contracts = contracts.borrow_mut();
    contracts.clear();
    let context = ByKey {
        client: client.client,
        fields: client.fields,
        established: client.established,
        certificate: client.certificate,
        external: client.external,
    };
    let mut used = 0;
    // The keys of limits with no key, bit `n` for the `n`th: first, as the rule orders them.
    let mut first = 0_u64;
    for (at, limit) in limits.iter().enumerate() {
        let bit = 1_u64.checked_shl(u32::try_from(at).unwrap_or(u32::MAX));
        if bit.is_none_or(|bit| limited & bit == 0) {
            continue;
        }
        let (key, count) = match limit.rule.counted(&context, &NoTables) {
            Outcome::Applies { key, limit } => (key, limit),
            Outcome::Unkeyed => {
                if let (Some(missing), Some(bit)) = (client.missing, bit) {
                    missing.set(missing.get() | bit);
                }
                continue;
            }
            Outcome::NotApplicable | Outcome::Malformed => continue,
        };
        let Some(held) = NonZeroU64::new(count).and_then(|count| H::of(limit, count)) else {
            continue;
        };
        if keys.len() <= used {
            keys.push(Vec::new());
        }
        let Some(buffer) = keys.get_mut(used) else {
            continue;
        };
        key_into(buffer, &limit.name, limit.definition, key);
        contracts.push(held);
        if limit.keyless {
            first |= u32::try_from(used)
                .ok()
                .and_then(|at| 1_u64.checked_shl(at))
                .unwrap_or(0);
        }
        used += 1;
    }
    // The usual few at once without a list made for them.
    match (&keys[..used], &contracts[..]) {
        ([], _) => then(&[], first),
        ([a], [ca]) => then(&[(a, *ca)], first),
        ([a, b], [ca, cb]) => then(&[(a, *ca), (b, *cb)], first),
        ([a, b, c], [ca, cb, cc]) => then(&[(a, *ca), (b, *cb), (c, *cc)], first),
        ([a, b, c, d], [ca, cb, cc, cd]) => then(&[(a, *ca), (b, *cb), (c, *cc), (d, *cd)], first),
        (many, contracts) => {
            let parts: Vec<(&[u8], H)> = many
                .iter()
                .map(Vec::as_slice)
                .zip(contracts.iter().copied())
                .collect();
            then(&parts, first)
        }
    }
}

/// Of a refused request's `waits`, each by its key's place among the request's, the one that
/// answers it: the longest wait of a key `first` marks, bit `n` for the `n`th — a limit with
/// no key, whose refusal answers before any other's (06 §2) — if one refused; otherwise the
/// longest of all; the first of those that wait as long.
pub(crate) fn answering(
    waits: impl Iterator<Item = (usize, u64)>,
    first: u64,
) -> Option<(usize, u64)> {
    let marked = |part: usize| {
        u32::try_from(part)
            .ok()
            .and_then(|at| 1_u64.checked_shl(at))
            .is_some_and(|bit| first & bit != 0)
    };
    let mut all: Option<(usize, u64)> = None;
    let mut ahead: Option<(usize, u64)> = None;
    for (part, wait) in waits {
        if all.is_none_or(|(_, most)| wait > most) {
            all = Some((part, wait));
        }
        if marked(part) && ahead.is_none_or(|(_, most)| wait > most) {
            ahead = Some((part, wait));
        }
    }
    ahead.or(all)
}

/// What `config` reaches the rate-limiting service's pods with, if with TLS (06 §4): its
/// certificate shown, each pod checked against the authorities, its host and the pods' ID.
///
/// # Errors
///
/// [`ProxyError::RateLimitServiceTls`] for a certificate or an authority that cannot be
/// used.
pub(crate) fn service_tls(config: &Compiled) -> Result<Option<SslConnector>, ProxyError> {
    let tls = match config.rate_limiting() {
        CompiledRateLimiting::Synchronous(synchronous) => synchronous.tls.as_ref(),
        CompiledRateLimiting::Asynchronous(service) => service.tls.as_ref(),
        CompiledRateLimiting::Off | CompiledRateLimiting::Local { .. } => None,
    };
    tls.map(|tls| {
        edgerush_ratelimit_service::secure::data_plane(
            &tls.certificate.certificate,
            &tls.authorities,
            &tls.pod_id,
        )
        .map_err(|error| ProxyError::RateLimitServiceTls(error.to_string()))
    })
    .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A refusal is answered by the longest wait among the keys marked first — limits with
    /// no key — if any of them refused, whatever the others wait; otherwise by the longest
    /// of all; of those that wait as long, the first.
    #[test]
    fn a_refusal_is_answered_by_a_limit_with_no_key_first() {
        let waits = [(0, 10), (1, 100), (2, 40), (3, 40)];
        assert_eq!(answering(waits.into_iter(), 0), Some((1, 100)));
        assert_eq!(answering(waits.into_iter(), 0b1101), Some((2, 40)));
        assert_eq!(answering(waits.into_iter(), 0b0001), Some((0, 10)));
        assert_eq!(
            answering([(1, 100)].into_iter(), 0b0001),
            Some((1, 100)),
            "none marked refused: the longest of all"
        );
        assert_eq!(answering(std::iter::empty(), 0b1), None);
        assert_eq!(answering([(64, 7)].into_iter(), u64::MAX), Some((64, 7)));
    }

    /// A definition's digest for the tests: what it is matters only in being the same.
    const DEFINED: [u8; 8] = [7; 8];

    fn key(name: &str, value: KeyValue<'_>) -> Vec<u8> {
        let mut buffer = b"left over".to_vec();
        key_into(&mut buffer, name, DEFINED, value);
        buffer
    }

    fn address(text: &str) -> KeyValue<'static> {
        KeyValue::Address(text.parse().unwrap())
    }

    /// The asynchronous mode holds a bucket alone: a window, which that mode's config refuses,
    /// is no contract its owners could be sent (06 §4).
    #[test]
    fn the_asynchronous_mode_holds_a_bucket_alone() {
        let mut config: edgerush_config::Config = serde_saphyr::from_str(
            "listeners: {}
routes: []
upstreams: {}
",
        )
        .unwrap();
        config.limits = Some(
            serde_saphyr::from_str(
                "limits:
  - { name: b, key: client, model: { bucket: { rate: 10/s, burst: 20 } } }
  - { name: f, key: client, model: { fixed_window: { limit: 3, window: 1m } } }
  - { name: r, key: client, model: { rolling_window: { limit: 7, window: 1h } } }
",
            )
            .unwrap(),
        );
        let compiled = edgerush_config::compile(&config).unwrap();
        let held: Vec<_> = compiled
            .limits()
            .iter()
            .map(|limit| {
                (
                    limit.name.as_str(),
                    <Contract as Held>::of(limit, limit.count),
                )
            })
            .collect();
        let n = |n| NonZeroU64::new(n).unwrap();
        assert_eq!(
            held,
            [
                (
                    "b",
                    Some(Contract {
                        limit: n(10),
                        window: n(1_000_000_000),
                        burst: n(20),
                    })
                ),
                ("f", None),
                ("r", None),
            ]
        );
    }

    /// A key is the limit's name, a zero, its definition's digest and the value: another
    /// limit's key for the same client is another key, and so is the same limit's once it
    /// is defined otherwise.
    #[test]
    fn a_key_is_the_limits_name_a_zero_its_definition_and_the_value() {
        let mut expected = b"per-client\0".to_vec();
        expected.extend_from_slice(&DEFINED);
        expected.extend_from_slice(&[192, 0, 2, 10]);
        assert_eq!(key("per-client", address("192.0.2.10")), expected);
        let mut expected = b"acct\0".to_vec();
        expected.extend_from_slice(&DEFINED);
        expected.extend_from_slice(b"acme");
        assert_eq!(key("acct", KeyValue::Text("acme")), expected);
        assert_ne!(
            key("a", address("192.0.2.10")),
            key("b", address("192.0.2.10"))
        );
        // The same limit defined otherwise: another key.
        let mut other = Vec::new();
        key_into(&mut other, "a", [8; 8], address("192.0.2.10"));
        assert_ne!(key("a", address("192.0.2.10")), other);
    }

    /// A principal is its issuer's length, its issuer and its subject: two principals whose
    /// parts join alike are two keys, and one too long to keep as it is is its digest, the
    /// same each time.
    #[test]
    fn a_principal_is_a_key_of_two_parts_that_never_meet() {
        let principal = |issuer, subject| KeyValue::Principal { issuer, subject };
        let mut expected = b"per-caller\0".to_vec();
        expected.extend_from_slice(&DEFINED);
        expected.extend_from_slice(&[0, 0, 0, 5]);
        expected.extend_from_slice(b"https42");
        assert_eq!(key("per-caller", principal("https", "42")), expected);
        assert_ne!(
            key("per-caller", principal("https://a/b", "c")),
            key("per-caller", principal("https://a/", "bc"))
        );
        assert_ne!(
            key("per-caller", principal("https://idp/", "42")),
            key("per-caller", KeyValue::Text("https://idp/42"))
        );
        let long = "s".repeat(200);
        let digested = key("per-caller", principal("https://idp/", &long));
        let prefix = b"per-caller\0".len() + DEFINED.len();
        assert_eq!(digested.len(), prefix + 1 + 32);
        assert_eq!(digested[prefix], 0xFF);
        assert_eq!(
            digested,
            key("per-caller", principal("https://idp/", &long))
        );
        assert_ne!(
            digested,
            key("per-caller", principal("https://idp/s", &long[1..]))
        );
        // At the bound, kept as it is; one byte past it, digested.
        let fits = "s".repeat(LONGEST_TEXT - 4 - 3);
        assert_eq!(
            key("per-caller", principal("abc", &fits)).len(),
            prefix + LONGEST_TEXT
        );
        assert_eq!(
            key("per-caller", principal("abcd", &fits)).len(),
            prefix + 1 + 32
        );
    }

    /// An IPv6 client is counted by its /64: addresses in it are one client, the next /64
    /// another.
    #[test]
    fn an_ipv6_client_is_counted_by_its_slash_64() {
        let one = key("per-client", address("2001:db8:1:2::1"));
        assert_eq!(one.len(), "per-client".len() + 1 + DEFINED.len() + 8);
        assert_eq!(
            one,
            key("per-client", address("2001:db8:1:2:ffff:ffff:ffff:ffff"))
        );
        assert_ne!(one, key("per-client", address("2001:db8:1:3::1")));
    }

    /// A text of up to 128 bytes is the key's value as it is; a longer one is counted by
    /// its SHA-256, after a byte no text holds: one value, one key, on every data plane,
    /// never longer than a digest, and never another text's.
    #[test]
    fn a_long_text_is_counted_by_its_digest() {
        let front = "acct".len() + 1 + DEFINED.len();
        let longest = "a".repeat(128);
        let kept = key("acct", KeyValue::Text(&longest));
        assert_eq!(&kept[front..], longest.as_bytes());

        let long = "a".repeat(129);
        let counted = key("acct", KeyValue::Text(&long));
        let mut expected = b"acct\0".to_vec();
        expected.extend_from_slice(&DEFINED);
        expected.push(0xFF);
        expected.extend_from_slice(&boring::sha::sha256(long.as_bytes()));
        assert_eq!(counted, expected);
        assert_ne!(counted, key("acct", KeyValue::Text(&"a".repeat(130))));
        let huge = "b".repeat(64 * 1024);
        assert_eq!(key("acct", KeyValue::Text(&huge)).len(), front + 1 + 32);
        // No text is a digest: 0xFF begins no UTF-8 character.
        assert!(std::str::from_utf8(&counted[front..]).is_err());
    }
}
