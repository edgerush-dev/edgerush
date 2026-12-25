//! What a worker's HTTP/2 connections hold of what their peers sent, charged to the worker's
//! storage, and which of them is closed when it runs short
//! ([15 §3](../../docs/15-http2-and-grpc.md)).
//!
//! h2 reads every frame as it arrives, whichever stream it is for, and holds a stream's DATA
//! until it is read: up to the stream's window, and on a connection up to the connection's.
//! A request's body is read only as fast as its upstream takes it, and an answer only as
//! fast as its client does, so what a slow one was sent stays in h2 — 4 MiB a stream and
//! 16 MiB a connection on our server, 1 MiB and 16 MiB on our client. That is the worker's
//! memory as much as anything the storage account counts, so after each turn of its
//! driver a connection is charged what h2 says it holds: what it received and has not yet
//! given back as credit, and on a server what else h2 holds of what its client sent.
//!
//! The charge follows what came, since h2 takes a frame in before anyone can refuse it: a
//! turn reads no more than tokio's budget lets it, and never past the windows. So a charge
//! that does not fit is made all the same, past the limit, and the worker is short, as it is
//! when h2 refuses a server's allocation for want of room (`reclaim`). Then the connection
//! holding the most, if that could make the room, is closed — the one asking, if it is that
//! one — and stays charged until it goes, for marking it frees nothing. Holding counts, beside
//! what a connection was sent, the answers its client has not taken: each piece is charged to
//! storage by itself as it is handed to h2, and counted here until h2 lets it go ([`Payer`]),
//! so that a client that asks for much and reads nothing goes before one uploading. One at a time: a
//! shortage while one is going closes nobody else, and once it has gone the next is closed
//! only for a shortage seen after, so that nothing is closed that nobody is waiting for.
//! Where no connection could make the room, the shortage is held elsewhere and nobody is
//! closed; that is learned without looking at every connection each time, from the most any
//! may be charged ([`Received::short_by`]), as nothing else would stop a worker held at its
//! limit from looking at them all for every frame it refuses.
//!
//! One per worker, and it never leaves it. Nothing here does I/O or reads a clock.

#![cfg_attr(not(feature = "fuzzing"), allow(unreachable_pub))]

use crate::storage::{Charge, Exhausted, Storage};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::task::Waker;

/// The most replies an HTTP/2 connection, a client's or an upstream's, may owe its peer
/// unwritten — PING and SETTINGS acks, streams refused — before it is closed (03 §9). h2
/// reads on while its socket takes none of them, so that a peer that stops reading cannot
/// stop the connection reading; a healthy peer leaves ~100 owed at once at most (a refusal
/// for each stream to its limit, a PING's ack, a SETTINGS ack), and past this one is sending
/// what asks for an answer while taking none. About 17 KiB of frames.
pub(crate) const OWED: usize = 1_000;

/// A worker's HTTP/2 connections, server and client alike, and what each is charged.
pub struct Received {
    storage: Rc<Storage>,
    /// By a number of the table's own, for as long as each connection is driven.
    open: RefCell<HashMap<u64, Rc<Holding>>>,
    next: Cell<u64>,
    /// The connection closed to make room and not yet gone, by its number.
    closing: Cell<Option<u64>>,
    /// No connection that could be closed holds more than this: the most one did when they
    /// were last looked at, raised by any that has come to hold more since.
    most: Cell<usize>,
    /// How many times every connection has been looked at.
    #[cfg(test)]
    looks: Cell<usize>,
}

/// What one connection holds, and whether it was closed to make room.
#[derive(Debug, Default)]
struct Holding {
    /// For what its peer sent.
    charge: RefCell<Option<Charge>>,
    charged: Cell<usize>,
    /// Of the answers handed to h2 for its client, what h2 has not let go of. Each piece
    /// carries its own charge ([`Paid`]).
    unsent: Cell<usize>,
    shed: Cell<bool>,
    driver: RefCell<Option<Waker>>,
}

/// One connection's place in the table, for as long as it is driven; dropping it takes the
/// connection out, and its charge with it.
pub struct Account {
    table: Rc<Received>,
    number: u64,
    holding: Rc<Holding>,
}

impl std::fmt::Debug for Received {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Received")
            .field("connections", &self.open.borrow().len())
            .finish_non_exhaustive()
    }
}

impl Received {
    /// A worker's table, charging `storage`.
    pub fn new(storage: Rc<Storage>) -> Rc<Self> {
        Rc::new(Self {
            storage,
            open: RefCell::new(HashMap::new()),
            next: Cell::new(0),
            closing: Cell::new(None),
            most: Cell::new(0),
            #[cfg(test)]
            looks: Cell::new(0),
        })
    }

    /// The worker is `bytes` short: unless a connection is already going, the one holding
    /// the most is closed, if what it holds, with the room left, covers the shortage.
    /// If not, the shortage is held elsewhere, and nobody is; the connections are not
    /// looked at to find that where the most any may hold says it.
    fn short_by(&self, bytes: usize) {
        if self.closing.get().is_some() {
            return;
        }
        let room = self.storage.room();
        let covers = |held: usize| held > 0 && held.saturating_add(room) >= bytes;
        if !covers(self.most.get()) {
            return;
        }
        #[cfg(test)]
        self.looks.set(self.looks.get() + 1);
        let heaviest = self
            .open
            .borrow()
            .iter()
            .filter(|(_, holding)| !holding.shed.get())
            .max_by_key(|(_, holding)| holding.held())
            .map(|(number, holding)| (*number, Rc::clone(holding)));
        let held = heaviest.as_ref().map_or(0, |(_, holding)| holding.held());
        self.most.set(held);
        if let Some((number, holding)) = heaviest
            && covers(held)
        {
            self.closing.set(Some(number));
            holding.shed();
        }
    }

    /// A connection has come to hold `held`.
    fn may_hold(&self, held: usize) {
        if held > self.most.get() {
            self.most.set(held);
        }
    }

    /// A connection's account, charged nothing yet.
    pub fn open(self: &Rc<Self>) -> Account {
        let number = self.next.get();
        self.next.set(number.wrapping_add(1));
        let holding = Rc::new(Holding::default());
        self.open.borrow_mut().insert(number, Rc::clone(&holding));
        Account {
            table: Rc::clone(self),
            number,
            holding,
        }
    }
}

impl Account {
    /// Charges the connection what h2 says it holds now, `held`. What does not fit is
    /// charged past the limit all the same, since it is held already, and the worker is
    /// short by that much. A connection closed to make room keeps what it is charged until
    /// it goes.
    pub fn settle(&self, held: usize) {
        let holding = &self.holding;
        if holding.shed.get() {
            return;
        }
        let storage = &self.table.storage;
        let charged = holding.charged.get();
        // Whether or not the charge changes: a reservation absorbed may have made it `held`.
        self.table.may_hold(held + holding.unsent.get());
        if holding.charge_to(storage, held).is_err() {
            // Refused, so it is more than was charged and more than the room left.
            let short = held - charged - storage.room();
            {
                let mut charge = holding.charge.borrow_mut();
                match charge.as_mut() {
                    Some(charge) => charge.grow_past(held - charged),
                    None => *charge = Some(storage.reserve_past(held)),
                }
            }
            holding.charged.set(held);
            self.table.short_by(short);
        }
    }

    /// h2 refused an allocation of `wanted` bytes for want of room in the worker: the
    /// worker is short by that much, as when a charge does not fit.
    pub fn reclaim(&self, wanted: usize) {
        self.table.short_by(wanted);
    }

    /// Adds what `charge` reserves to the connection's charge, without letting go of it or
    /// reserving it again: a reservation made for what the connection may come to hold, to
    /// be settled to what it does hold.
    pub fn absorb(&self, charge: Charge) {
        let bytes = charge.bytes();
        let mut held = self.holding.charge.borrow_mut();
        match held.as_mut() {
            Some(held) => held.absorb(charge),
            None => *held = Some(charge),
        }
        self.holding.charged.set(self.holding.charged.get() + bytes);
    }

    /// Splits `bytes` of the connection's charge off into a charge of their own, for memory
    /// the connection hands over to whatever takes it on: what is held does not change, and
    /// nothing is let go of and reserved again. Never more than the connection is charged.
    pub fn split(&self, bytes: usize) -> Option<Charge> {
        let mut held = self.holding.charge.borrow_mut();
        let split = held.as_mut()?.split(bytes);
        self.holding
            .charged
            .set(self.holding.charged.get() - split.bytes());
        Some(split)
    }

    /// What pays for the answers sent on this connection, each piece counted as the
    /// connection's until h2 lets it go.
    pub fn payer(&self) -> Payer {
        Payer {
            storage: Rc::clone(&self.table.storage),
            counted: Some((Rc::clone(&self.table), Rc::clone(&self.holding))),
        }
    }

    /// What h2 has not let go of yet of the answers handed to it for this connection's
    /// client: what the client has still to take.
    pub fn unsent(&self) -> usize {
        self.holding.unsent.get()
    }

    /// Whether the connection was closed to make room: its driver closes it.
    pub fn is_shed(&self) -> bool {
        self.holding.shed.get()
    }

    /// The connection's driver is the one polling with `waker`: woken if it is shed.
    pub fn drive_with(&self, waker: &Waker) {
        let mut driver = self.holding.driver.borrow_mut();
        if !driver.as_ref().is_some_and(|kept| kept.will_wake(waker)) {
            *driver = Some(waker.clone());
        }
    }

    /// What the connection is charged.
    #[cfg(test)]
    pub fn charged(&self) -> usize {
        self.holding.charged.get()
    }

    /// What the connection holds: what it is charged, and its answers not yet sent.
    #[cfg(test)]
    pub fn held(&self) -> usize {
        self.holding.held()
    }
}

/// What pays for what is handed to h2 to send, for as long as h2 holds it: the worker's
/// storage; and, for answers to a client, what counts them as its connection's.
#[derive(Debug, Clone)]
pub struct Payer {
    storage: Rc<Storage>,
    counted: Option<(Rc<Received>, Rc<Holding>)>,
}

/// A piece handed to h2, paid for until this is dropped with it.
#[derive(Debug)]
pub struct Paid {
    charge: Charge,
    counted: Option<Rc<Holding>>,
}

impl Payer {
    /// One that counts what it pays for as no connection's: an upload to an upstream, whose
    /// connection carries many clients' requests.
    pub fn uncounted(storage: &Rc<Storage>) -> Self {
        Self {
            storage: Rc::clone(storage),
            counted: None,
        }
    }

    /// Pays for `bytes` about to be handed to h2.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] if the worker's storage has no room for them; nothing is counted.
    pub fn pay(&self, bytes: usize) -> Result<Paid, Exhausted> {
        let charge = self.storage.reserve(bytes)?;
        let counted = self.counted.as_ref().map(|(table, holding)| {
            holding.unsent.set(holding.unsent.get() + bytes);
            table.may_hold(holding.held());
            Rc::clone(holding)
        });
        Ok(Paid { charge, counted })
    }
}

impl Drop for Paid {
    fn drop(&mut self) {
        if let Some(holding) = &self.counted {
            holding
                .unsent
                .set(holding.unsent.get().saturating_sub(self.charge.bytes()));
        }
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        self.table.open.borrow_mut().remove(&self.number);
        // Its memory goes with it, and only now its charge.
        self.holding.charge.borrow_mut().take();
        self.holding.charged.set(0);
        if self.table.closing.get() == Some(self.number) {
            self.table.closing.set(None);
        }
    }
}

impl Holding {
    /// What would be let go of with the connection.
    fn held(&self) -> usize {
        self.charged.get() + self.unsent.get()
    }

    fn charge_to(&self, storage: &Rc<Storage>, held: usize) -> Result<(), Exhausted> {
        let charged = self.charged.get();
        let mut charge = self.charge.borrow_mut();
        match charge.as_mut() {
            _ if held == charged => {}
            Some(charge) if held > charged => charge.grow(held - charged)?,
            Some(charge) => charge.shrink(charged - held),
            None => *charge = Some(storage.reserve(held)?),
        }
        self.charged.set(held);
        Ok(())
    }

    fn shed(&self) {
        self.shed.set(true);
        if let Some(driver) = self.driver.borrow_mut().take() {
            driver.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::Wake;

    /// A waker that notes it was woken.
    struct Noted(AtomicBool);

    impl Wake for Noted {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    fn noted() -> (Arc<Noted>, Waker) {
        let noted = Arc::new(Noted(AtomicBool::new(false)));
        (Arc::clone(&noted), Waker::from(Arc::clone(&noted)))
    }

    /// A connection is charged what it holds now, up and down, and nothing once it goes.
    #[test]
    fn a_connection_is_charged_what_it_holds_and_nothing_once_it_goes() {
        let storage = Storage::with_provision(1 << 20, 0);
        let table = Received::new(Rc::clone(&storage));
        let account = table.open();
        account.settle(4096);
        assert_eq!((storage.used(), account.charged()), (4096, 4096));
        account.settle(100);
        assert_eq!(storage.used(), 100);
        account.settle(0);
        assert_eq!(storage.used(), 0);
        account.settle(5000);
        drop(account);
        assert_eq!(storage.used(), 0);
        assert!(table.open.borrow().is_empty());
    }

    /// What does not fit is charged past the limit all the same, since it is held already,
    /// and the connection charged the most is closed and woken. It keeps its charge until it
    /// goes, for closing it frees nothing; then the charge goes, and only then.
    #[test]
    fn at_the_limit_the_heaviest_is_closed_and_stays_charged_until_it_goes() {
        let storage = Storage::with_provision(1000, 0);
        let table = Received::new(Rc::clone(&storage));
        let (light, heavy, asking) = (table.open(), table.open(), table.open());
        let (woken, waker) = noted();
        heavy.drive_with(&waker);
        light.settle(200);
        heavy.settle(600);
        asking.settle(150);
        assert!(!heavy.is_shed());
        asking.settle(400);
        assert!(heavy.is_shed() && !light.is_shed() && !asking.is_shed());
        assert!(
            woken.0.load(Ordering::SeqCst),
            "the closed one was not woken"
        );
        assert_eq!((heavy.charged(), asking.charged()), (600, 400));
        assert_eq!(storage.used(), 1200);
        // Closing, it is charged no more and no less.
        heavy.settle(900);
        heavy.settle(0);
        assert_eq!(heavy.charged(), 600);
        drop(heavy);
        assert_eq!(storage.used(), 600);
    }

    /// One at a time: a shortage while a closed connection has not yet gone closes nobody
    /// else, however many come, so that a burst cannot close many before any room is made.
    #[test]
    fn a_shortage_while_one_is_going_closes_nobody_else() {
        let storage = Storage::with_provision(1000, 0);
        let table = Received::new(Rc::clone(&storage));
        let accounts: Vec<Account> = (0..5).map(|_| table.open()).collect();
        for (n, account) in accounts.iter().enumerate() {
            account.settle(100 + 50 * n);
        }
        // 1000 held of 1000: every further byte is a shortage.
        accounts[0].settle(250);
        let closed = || accounts.iter().filter(|account| account.is_shed()).count();
        assert_eq!(closed(), 1);
        assert!(accounts[4].is_shed(), "the heaviest goes first");
        for account in &accounts[..4] {
            account.reclaim(64);
        }
        accounts[1].settle(500);
        assert_eq!(closed(), 1, "a second closed before the first had gone");
    }

    /// Once the closed connection has gone, nobody more is closed until the worker is found
    /// short again: then the next charged the most is.
    #[test]
    fn once_the_closed_one_has_gone_the_next_is_closed_only_for_a_new_shortage() {
        let storage = Storage::with_provision(1000, 0);
        let table = Received::new(Rc::clone(&storage));
        let (a, b, c, asking) = (table.open(), table.open(), table.open(), table.open());
        a.settle(400);
        b.settle(300);
        c.settle(200);
        // 100 left; 250 asked: 150 short.
        asking.settle(250);
        assert!(a.is_shed() && !b.is_shed());
        drop(a);
        assert!(!b.is_shed() && !c.is_shed() && !asking.is_shed());
        assert_eq!(storage.used(), 750);
        // Short again: the next goes.
        asking.reclaim(300);
        assert!(b.is_shed() && !c.is_shed() && !asking.is_shed());
    }

    /// The one asking is closed when it is itself the heaviest: it may be the one holding
    /// what the worker is short of.
    #[test]
    fn the_one_asking_is_closed_when_it_is_the_heaviest() {
        let storage = Storage::with_provision(1000, 0);
        let table = Received::new(Rc::clone(&storage));
        let (other, asking) = (table.open(), table.open());
        other.settle(100);
        asking.settle(800);
        asking.settle(1200);
        assert!(asking.is_shed() && !other.is_shed());
        assert_eq!(storage.used(), 1300);
        drop(asking);
        assert_eq!(storage.used(), 100);
    }

    /// Where no connection's charge, with the room left, could make the room the worker is
    /// short of, the shortage is held elsewhere and nobody is closed.
    #[test]
    fn nobody_is_closed_when_no_connection_could_make_the_room() {
        let storage = Storage::with_provision(1000, 0);
        let table = Received::new(Rc::clone(&storage));
        let (small, smaller) = (table.open(), table.open());
        small.settle(50);
        smaller.settle(20);
        let elsewhere = storage.reserve(900).unwrap();
        small.reclaim(500);
        assert!(!small.is_shed() && !smaller.is_shed());
        // Nothing of it lingers: a connection that could have made the room, opened after,
        // is closed only for a shortage of its own.
        drop(elsewhere);
        let heavy = table.open();
        heavy.settle(600);
        assert!(!heavy.is_shed());
    }

    /// h2 refusing an allocation for want of room makes the worker as short as a charge that
    /// does not fit: the connection charged the most that could make the room is closed.
    #[test]
    fn a_refusal_for_want_of_room_closes_the_heaviest() {
        let storage = Storage::with_provision(1000, 0);
        let table = Received::new(Rc::clone(&storage));
        let (heavy, light, asking) = (table.open(), table.open(), table.open());
        heavy.settle(700);
        light.settle(250);
        asking.reclaim(300);
        assert!(heavy.is_shed() && !light.is_shed() && !asking.is_shed());
        assert_eq!(storage.used(), 950, "a refusal charges nothing");
    }

    /// A shortage no connection could cover is not looked into again while none is charged
    /// more: a worker held at its limit by something else would look at every connection for
    /// every allocation h2 is refused. One charged enough since is found.
    #[test]
    fn a_shortage_nobody_could_cover_is_looked_into_once() {
        let storage = Storage::with_provision(1000, 0);
        let table = Received::new(Rc::clone(&storage));
        let accounts: Vec<Account> = (0..5).map(|_| table.open()).collect();
        for account in &accounts {
            account.settle(50);
        }
        // One held more for a while, which nothing says has gone but a look.
        accounts[4].settle(400);
        accounts[4].settle(50);
        let elsewhere = storage.reserve(750).unwrap();
        for _ in 0..100 {
            accounts[0].reclaim(300);
        }
        assert_eq!(table.looks.get(), 1);
        drop(elsewhere);
        accounts[3].settle(300);
        let _elsewhere = storage.reserve(500).unwrap();
        accounts[0].reclaim(300);
        assert!(accounts[3].is_shed());
        assert_eq!(table.looks.get(), 2);
    }

    /// A reservation absorbed, and found to be just what is held, counts as a charge settled
    /// at that does.
    #[test]
    fn a_connection_charged_by_what_it_absorbed_is_found() {
        let storage = Storage::with_provision(1000, 0);
        let table = Received::new(Rc::clone(&storage));
        let (heavy, asking) = (table.open(), table.open());
        heavy.absorb(storage.reserve(600).unwrap());
        heavy.settle(600);
        asking.reclaim(900);
        assert!(heavy.is_shed());
    }

    /// Answers a client has not taken count for its connection as what it sent does, until h2
    /// lets go of them; and what is uncounted, an upload to an upstream, for none.
    #[test]
    fn answers_not_taken_count_for_their_connection() {
        let storage = Storage::with_provision(1000, 0);
        let table = Received::new(Rc::clone(&storage));
        let (unread, uploading) = (table.open(), table.open());
        let answers: Vec<Paid> = (0..5).map(|_| unread.payer().pay(100).unwrap()).collect();
        uploading.settle(300);
        assert_eq!((unread.held(), unread.charged()), (500, 0));
        assert_eq!(storage.used(), 800);
        // Taken, they count for nobody.
        drop(answers);
        assert_eq!((unread.held(), storage.used()), (0, 300));
        let uncounted = Payer::uncounted(&storage).pay(400).unwrap();
        assert_eq!((unread.held(), uploading.held()), (0, 300));
        drop(uncounted);
        // Not taken, their connection goes before one that sent less.
        let _answers: Vec<Paid> = (0..5).map(|_| unread.payer().pay(100).unwrap()).collect();
        assert!(unread.payer().pay(300).is_err());
        assert_eq!(unread.held(), 500, "a piece not paid for was counted");
        uploading.reclaim(300);
        assert!(unread.is_shed() && !uploading.is_shed());
    }

    /// What may happen to a table: connection `on` is settled at `bytes`, absorbs a
    /// reservation of them and is settled at half, hands them over, is refused them, is given
    /// them of an answer, or goes and another takes its place; or the oldest piece of an
    /// answer still held is taken.
    #[derive(Debug, Clone, Copy)]
    enum Step {
        Settle(usize, usize),
        Absorb(usize, usize),
        Split(usize, usize),
        Reclaim(usize, usize),
        Answer(usize, usize),
        Taken,
        Go(usize),
    }

    /// How many connections the property below has.
    const MANY: usize = 6;

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            4 => (0..MANY, 0..400_usize).prop_map(|(on, bytes)| Step::Settle(on, bytes)),
            2 => (0..MANY, 0..400_usize).prop_map(|(on, bytes)| Step::Absorb(on, bytes)),
            1 => (0..MANY, 0..400_usize).prop_map(|(on, bytes)| Step::Split(on, bytes)),
            4 => (0..MANY, 0..1200_usize).prop_map(|(on, bytes)| Step::Reclaim(on, bytes)),
            3 => (0..MANY, 0..400_usize).prop_map(|(on, bytes)| Step::Answer(on, bytes)),
            2 => Just(Step::Taken),
            1 => (0..MANY).prop_map(Step::Go),
        ]
    }

    proptest! {
        /// Whatever came before, a refusal closes a connection just when looking at every one
        /// says it should: when none is going and the one holding the most covers it.
        #[test]
        fn a_refusal_closes_just_whom_a_look_at_everyone_would(
            steps in proptest::collection::vec(step(), 1..80),
        ) {
            let storage = Storage::with_provision(1000, 0);
            let table = Received::new(Rc::clone(&storage));
            let mut accounts: Vec<Account> = (0..MANY).map(|_| table.open()).collect();
            let mut answers = std::collections::VecDeque::new();
            for step in steps {
                match step {
                    Step::Settle(on, bytes) => accounts[on].settle(bytes),
                    Step::Absorb(on, bytes) => {
                        if !accounts[on].is_shed() && let Ok(charge) = storage.reserve(bytes) {
                            accounts[on].absorb(charge);
                            accounts[on].settle(accounts[on].charged() - bytes / 2);
                        }
                    }
                    Step::Split(on, bytes) => drop(accounts[on].split(bytes)),
                    Step::Answer(on, bytes) => answers.extend(accounts[on].payer().pay(bytes)),
                    Step::Taken => drop(answers.pop_front()),
                    Step::Go(on) => accounts[on] = table.open(),
                    Step::Reclaim(on, bytes) => {
                        let going = accounts.iter().any(Account::is_shed);
                        let most = accounts.iter().map(Account::held).max().unwrap_or(0);
                        let closes = !going && most > 0 && most + storage.room() >= bytes;
                        accounts[on].reclaim(bytes);
                        let shed: Vec<usize> = accounts
                            .iter()
                            .filter(|account| account.is_shed())
                            .map(Account::held)
                            .collect();
                        if closes {
                            prop_assert_eq!(shed, vec![most]);
                        } else {
                            prop_assert_eq!(shed.len(), usize::from(going));
                        }
                    }
                }
            }
        }
    }
}
