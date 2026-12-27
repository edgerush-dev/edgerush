//! `edgerush tap`: requests shown to someone watching, as they end
//! ([08 §4](../../docs/08-observability.md)).
//!
//! A tap is attached to the data plane ([`Proxy::tap`]) and hears of the requests of every
//! worker. With none attached a request looks at one flag. With one, a request it may take
//! has a record made as one of a listener that logs has ([`super::logged`]), and its headers
//! kept beside it: from the head as it came, before routing changes any of it, and so before
//! it is known which route it is of; let go of once it is known to be of another.
//!
//! What is kept of a head is written as it is to be shown, the values a tap hides never
//! copied. No request waits for a tap or fails because of one: what there is no room for is
//! not shown, and counted.

use super::{Proxy, Snapshot, Worker};
use crate::downstream::h1::connection::Answered;
use crate::head::Forwarded;
use crate::storage::Charge;
use crate::upstream::h1::codec::OutgoingFields as _;
use edgerush_tap::{Ask, AskError, Filters, Hiding, Word, line};
use edgerush_telemetry::access_log::Record;
use http::HeaderName;
use std::cell::{Cell, RefCell};
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::time::Instant;

/// The most taps attached at once.
pub(crate) const MOST: usize = 4;

/// The most bytes of lines one tap's watcher may leave waiting.
const WAITING: usize = 1024 * 1024;

/// The most bytes of headers a worker keeps for taps, of all its requests under way.
pub(super) const KEPT: usize = 1024 * 1024;

/// The taps attached to a data plane.
#[derive(Debug, Default)]
pub(crate) struct Taps {
    /// Whether there is one: all a request looks at when there is not.
    on: AtomicBool,
    attached: arc_swap::ArcSwap<Vec<Arc<Tap>>>,
    /// Held while one is attached or let go of.
    changing: Mutex<()>,
}

impl Taps {
    /// Whether any tap is attached.
    pub(crate) fn on(&self) -> bool {
        self.on.load(Ordering::Relaxed)
    }

    /// How many are attached.
    pub(crate) fn count(&self) -> usize {
        self.attached.load().len()
    }

    /// Changes which are attached as `change` does, if it does.
    fn change<E>(&self, change: impl FnOnce(&mut Vec<Arc<Tap>>) -> Result<(), E>) -> Result<(), E> {
        let _changing = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut taps = Vec::clone(&self.attached.load());
        change(&mut taps)?;
        let on = !taps.is_empty();
        self.attached.store(Arc::new(taps));
        self.on.store(on, Ordering::Relaxed);
        Ok(())
    }
}

/// Why a request taken is not shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unshown {
    /// The tap has shown its most for this second.
    OverRate,
    /// There was no room to keep its headers.
    NoRoom,
    /// The watcher is slow: too many lines wait.
    Slow,
}

/// One tap, as the workers know it.
#[derive(Debug)]
struct Tap {
    filters: Filters,
    hiding: Hiding,
    /// The most requests shown a second.
    most: u32,
    began: Instant,
    /// Which second of its life it last showed a request in, in the upper half, and how many
    /// it has shown in it.
    shown: AtomicU64,
    lines: UnboundedSender<Vec<u8>>,
    /// The bytes of the lines its watcher has yet to take.
    waiting: AtomicUsize,
    over_rate: AtomicU64,
    no_room: AtomicU64,
    slow: AtomicU64,
}

impl Tap {
    fn second(&self) -> u64 {
        self.began.elapsed().as_secs() & u64::from(u32::MAX)
    }

    /// Whether it has shown its most for this second already.
    fn is_spent(&self) -> bool {
        let shown = self.shown.load(Ordering::Relaxed);
        shown >> 32 == self.second() && shown & u64::from(u32::MAX) >= u64::from(self.most)
    }

    /// Counts one more shown in this second, if it may be.
    fn may_show(&self) -> bool {
        let second = self.second();
        self.shown
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |shown| {
                if shown >> 32 != second {
                    return Some(second << 32 | 1);
                }
                (shown & u64::from(u32::MAX) < u64::from(self.most)).then_some(shown + 1)
            })
            .is_ok()
    }

    /// Shows `record` with its headers, if there is still a second and room for it.
    fn show(&self, record: &Record<'_>, heads: &Heads) -> Result<(), Unshown> {
        if !self.may_show() {
            return Err(Unshown::OverRate);
        }
        let path = record.path.map(|path| self.hiding.target(path));
        let record = Record {
            path: path.as_deref(),
            ..record.clone()
        };
        let mut out = Vec::with_capacity(512 + heads.request.len() + heads.response.len());
        let written = |head: &'_ [u8]| !head.is_empty();
        line(
            &mut out,
            &record,
            Some(&*heads.request).filter(|head| written(head)),
            Some(&*heads.response).filter(|head| written(head)),
        );
        let bytes = out.len();
        if self.waiting.fetch_add(bytes, Ordering::Relaxed) + bytes > WAITING {
            self.waiting.fetch_sub(bytes, Ordering::Relaxed);
            return Err(Unshown::Slow);
        }
        // A watcher that has gone takes no more, and is owed no count.
        let _gone = self.lines.send(out);
        Ok(())
    }

    fn unshown(&self, why: Unshown) {
        let count = match why {
            Unshown::OverRate => &self.over_rate,
            Unshown::NoRoom => &self.no_room,
            Unshown::Slow => &self.slow,
        };
        count.fetch_add(1, Ordering::Relaxed);
    }
}

/// Why a tap cannot be attached.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TapRefused {
    /// It asks for what it cannot have.
    #[error(transparent)]
    Ask(#[from] AskError),
    /// As many are attached as may be.
    #[error("{MOST} taps are attached to this data plane already, the most there may be")]
    Full,
}

/// A tap attached, for its watcher: the lines of the requests it takes, until it is let go
/// of, which ends it.
#[derive(Debug)]
pub struct Watching {
    proxy: Arc<Proxy>,
    tap: Arc<Tap>,
    lines: UnboundedReceiver<Vec<u8>>,
    route_unknown: bool,
}

impl Watching {
    /// The next request's line, its newline included, once there is one.
    pub async fn line(&mut self) -> Vec<u8> {
        match self.lines.recv().await {
            Some(line) => {
                self.tap.waiting.fetch_sub(line.len(), Ordering::Relaxed);
                line
            }
            // The tap it holds has the sender, so the channel is never closed.
            None => std::future::pending().await,
        }
    }

    /// How many requests it took and did not show since this was last asked, by why; none if
    /// there were none.
    #[must_use]
    pub fn skipped(&self) -> Option<Word> {
        let taken = |count: &AtomicU64| count.swap(0, Ordering::Relaxed);
        let (over_rate, no_room, slow) = (
            taken(&self.tap.over_rate),
            taken(&self.tap.no_room),
            taken(&self.tap.slow),
        );
        (over_rate + no_room + slow > 0).then_some(Word::Skipped {
            over_rate,
            no_room,
            slow,
        })
    }

    /// Whether the route it asked for was none of the config's as it was attached.
    #[must_use]
    pub fn is_route_unknown(&self) -> bool {
        self.route_unknown
    }
}

impl Drop for Watching {
    fn drop(&mut self) {
        let _always = self.proxy.taps.change::<()>(|taps| {
            taps.retain(|tap| !Arc::ptr_eq(tap, &self.tap));
            Ok(())
        });
    }
}

impl Proxy {
    /// Attaches a tap that asks for `ask`: from now on every worker shows it the requests it
    /// takes, those already under way excepted.
    ///
    /// # Errors
    ///
    /// [`TapRefused`], for an ask that cannot be had, or one tap too many.
    pub fn tap(self: &Arc<Self>, ask: &Ask) -> Result<Watching, TapRefused> {
        let (filters, hiding) = ask.checked()?;
        let route_unknown = {
            let config = Arc::clone(&self.current.load().config);
            // Known to carry credentials by the config alone. One a later config takes keys
            // in is hidden from then on.
            let is_key = |name: &&String| {
                let mut keys = config.key_headers().iter();
                keys.any(|key| name.eq_ignore_ascii_case(key.as_str()))
            };
            if let Some(name) = ask.show_headers.iter().find(is_key) {
                return Err(AskError::Credential(name.clone()).into());
            }
            ask.route.is_some()
                && !config
                    .route_names()
                    .iter()
                    .any(|name| filters.route(Some(name)))
        };
        let (sender, lines) = unbounded_channel();
        let tap = Arc::new(Tap {
            filters,
            hiding,
            most: ask.max_per_second,
            began: Instant::now(),
            shown: AtomicU64::new(0),
            lines: sender,
            waiting: AtomicUsize::new(0),
            over_rate: AtomicU64::new(0),
            no_room: AtomicU64::new(0),
            slow: AtomicU64::new(0),
        });
        self.taps.change(|taps| {
            if taps.len() >= MOST {
                return Err(TapRefused::Full);
            }
            taps.push(Arc::clone(&tap));
            Ok(())
        })?;
        Ok(Watching {
            proxy: Arc::clone(self),
            tap,
            lines,
            route_unknown,
        })
    }
}

/// What a worker keeps for taps, of all its requests under way.
#[derive(Debug, Default)]
pub(super) struct Keeping(pub(super) Rc<Cell<usize>>);

/// Room a request's headers are kept in: its part of the worker's [`KEPT`], paid for out of
/// the worker's storage, both given back as it is let go of.
struct Room {
    kept: Rc<Cell<usize>>,
    charge: Charge,
}

impl Room {
    /// Room for `bytes`, if the worker has it. The last eighth of its storage stays
    /// requests' (03 §9).
    fn of(worker: &Worker, bytes: usize) -> Option<Self> {
        let kept = &worker.keeping.0;
        if kept.get() + bytes > KEPT {
            return None;
        }
        let blocks = worker.blocks.try_borrow().ok()?;
        let charge = blocks.storage().reserve_within_seven_eighths(bytes).ok()?;
        kept.set(kept.get() + bytes);
        Some(Self {
            kept: Rc::clone(kept),
            charge,
        })
    }

    fn grow(&mut self, bytes: usize) -> bool {
        if self.kept.get() + bytes > KEPT || self.charge.grow(bytes).is_err() {
            return false;
        }
        self.kept.set(self.kept.get() + bytes);
        true
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        let bytes = self.charge.bytes();
        self.kept.set(self.kept.get().saturating_sub(bytes));
    }
}

/// A request's headers as a tap shows them: JSON arrays, each empty until it is known.
struct Heads {
    request: Box<[u8]>,
    response: Box<[u8]>,
    /// What they are kept in; none for a request refused with no headers known.
    room: Option<Room>,
}

/// A request a tap may take, until it ends.
struct Kept {
    tap: Arc<Tap>,
    heads: Result<Heads, Unshown>,
}

/// The taps that may take a request, and what each is to show of it.
pub(super) struct Tapped {
    each: RefCell<Vec<Kept>>,
    /// The headers the config that routes it takes API keys in.
    key_headers: Arc<[HeaderName]>,
}

impl Tapped {
    /// The taps that may take a request of `client`, by its head as it came; none if no tap
    /// may.
    pub(super) fn of<H: Forwarded>(
        worker: &Worker,
        snapshot: &Snapshot,
        client: IpAddr,
        head: &H,
    ) -> Option<Box<Self>> {
        let taps = worker.proxy.taps.attached.load();
        let target = head.uri().path_and_query();
        let target = target.map(http::uri::PathAndQuery::as_str);
        let key_headers = snapshot.config.key_headers();
        let each: Vec<Kept> = taps
            .iter()
            .filter(|tap| tap.filters.head(client, target))
            .map(|tap| Kept {
                heads: if tap.is_spent() {
                    // Nothing is kept of what will not be shown: what bounds the cost of a
                    // busy route.
                    Err(Unshown::OverRate)
                } else {
                    let request = hidden(&tap.hiding, key_headers, |visit| {
                        head.outgoing().each_field(visit);
                    });
                    Room::of(worker, request.len())
                        .map(|room| Heads {
                            request,
                            response: Box::default(),
                            room: Some(room),
                        })
                        .ok_or(Unshown::NoRoom)
                },
                tap: Arc::clone(tap),
            })
            .collect();
        (!each.is_empty()).then(|| {
            Box::new(Self {
                each: RefCell::new(each),
                key_headers: Arc::clone(key_headers),
            })
        })
    }

    /// Lets go of what is kept for the taps that take no request of `route`.
    pub(super) fn routed(&self, route: &str) {
        if let Ok(mut each) = self.each.try_borrow_mut() {
            each.retain(|kept| kept.tap.filters.route(Some(route)));
        }
    }

    /// Keeps the headers of `answered`, as the client is sent them, for the taps that take
    /// one of its status.
    pub(super) fn answered<B>(&self, answered: &Answered<B>) {
        let Ok(mut each) = self.each.try_borrow_mut() else {
            return;
        };
        let status = answered.status().as_u16();
        for kept in &mut *each {
            let Ok(heads) = &mut kept.heads else {
                continue;
            };
            if !kept.tap.filters.status(Some(status)) {
                continue;
            }
            let response = hidden(
                &kept.tap.hiding,
                &self.key_headers,
                |visit| match answered {
                    Answered::Raw(answer, _) => {
                        for (name, value) in answer.fields().iter() {
                            visit(name, value);
                        }
                    }
                    Answered::Map(answer) => {
                        for (name, value) in answer.headers() {
                            visit(name.as_str().as_bytes(), value.as_bytes());
                        }
                    }
                },
            );
            if heads
                .room
                .as_mut()
                .is_some_and(|room| room.grow(response.len()))
            {
                heads.response = response;
            } else {
                kept.heads = Err(Unshown::NoRoom);
            }
        }
    }

    /// Lets go of the answer's headers: the server put another answer in its place, whose
    /// headers nobody here has seen.
    pub(super) fn replaced(&self) {
        if let Ok(mut each) = self.each.try_borrow_mut() {
            for heads in each.iter_mut().filter_map(|kept| kept.heads.as_mut().ok()) {
                heads.response = Box::default();
            }
        }
    }

    /// Shows `record`, the request's now that it is over, or a WebSocket's either time, to
    /// the taps that take it.
    pub(super) fn show(&self, record: &Record<'_>) {
        if let Ok(each) = self.each.try_borrow() {
            for kept in &*each {
                show(&kept.tap, record, &kept.heads);
            }
        }
    }
}

/// Shows `record` to `tap` if it takes it, by everything now known of it.
fn show(tap: &Tap, record: &Record<'_>, heads: &Result<Heads, Unshown>) {
    if !tap.filters.route(record.route) || !tap.filters.status(record.status) {
        return;
    }
    let shown = match heads {
        Ok(heads) => tap.show(record, heads),
        Err(why) => Err(*why),
    };
    if let Err(why) = shown {
        tap.unshown(why);
    }
}

/// Shows the record of a head refused before the core had a request to the taps that take
/// it: it has no headers, path or route, nothing having been read that could be believed.
pub(super) fn show_refused(worker: &Worker, record: &Record<'_>, client: IpAddr) {
    let none = Ok(Heads {
        request: Box::default(),
        response: Box::default(),
        room: None,
    });
    for tap in &**worker.proxy.taps.attached.load() {
        if tap.filters.head(client, None) {
            show(tap, record, &none);
        }
    }
}

/// The headers `each` hands over as `hiding` shows them.
fn hidden(
    hiding: &Hiding,
    key_headers: &[HeaderName],
    each: impl FnOnce(&mut dyn FnMut(&[u8], &[u8])),
) -> Box<[u8]> {
    let mut out = Vec::with_capacity(512);
    let is_key = |name: &str| key_headers.iter().any(|key| key.as_str() == name);
    hiding.headers(&mut out, is_key, each);
    out.into_boxed_slice()
}
