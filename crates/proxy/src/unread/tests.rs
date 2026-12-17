use super::*;
use proptest::prelude::*;

/// A client socket's buffer starts at 32 KiB in a data plane's pod; an upstream socket held
/// to 1 MiB may hold 2 MiB.
const FIRST: usize = 32 * 1024;
const HELD: usize = 2 * 1024 * 1024;

fn account(limit: usize) -> (Rc<Storage>, Rc<Unread>) {
    let storage = Storage::new(limit);
    let unread = Unread::with(Rc::clone(&storage), FIRST, HELD, true);
    (storage, unread)
}

/// A read-back that must not happen.
fn never() -> Option<usize> {
    panic!("read back when nothing called for it")
}

/// A client socket the proxy stops reading is charged the buffer it started with, held
/// through every stop until a read finds nothing waiting, and only then given back.
#[test]
fn a_stopped_client_socket_is_charged_its_first_size_until_read_empty() {
    let (storage, unread) = account(64 << 20);
    let client = unread.client();
    client.held_back(Within::SevenEighths, never).unwrap();
    assert_eq!(
        (client.charged(), unread.charged(), storage.used()),
        (FIRST, FIRST, FIRST)
    );
    // Read again, and stopped again: still the one charge.
    client.read(1_000);
    client.held_back(Within::SevenEighths, never).unwrap();
    assert_eq!((unread.charged(), storage.used()), (FIRST, FIRST));
    client.read_empty();
    assert_eq!(
        (client.charged(), unread.charged(), storage.used()),
        (0, 0, 0)
    );
    // A read that found the end is one that found nothing more.
    client.held_back(Within::SevenEighths, never).unwrap();
    client.read(0);
    assert_eq!((unread.charged(), storage.used()), (0, 0));
}

/// Past its first size, a client socket's buffer is read back at a stop, once for what was
/// read since, and what autotuning grew it to is charged then.
#[test]
fn past_its_first_size_a_client_socket_is_read_back_and_its_growth_charged() {
    let (storage, unread) = account(64 << 20);
    let client = unread.client();
    client.read(FIRST * 2);
    client
        .held_back(Within::SevenEighths, || Some(100_000))
        .unwrap();
    assert_eq!((unread.charged(), storage.used()), (100_000, 100_000));
    // Nothing read since: not read back again.
    client.held_back(Within::SevenEighths, never).unwrap();
    client.read(10);
    client
        .held_back(Within::SevenEighths, || Some(250_000))
        .unwrap();
    assert_eq!((unread.charged(), storage.used()), (250_000, 250_000));
    // A buffer read back smaller is charged what it was: nothing is let go of but by a read
    // that finds it empty.
    client.read(10);
    client
        .held_back(Within::SevenEighths, || Some(50_000))
        .unwrap();
    assert_eq!(unread.charged(), 250_000);
}

/// A stop by what cannot read a socket back charges the size last known, and says a
/// read-back is owed where one was due, which what holds the socket then makes; one that
/// cannot be read back is owed no longer, so that nothing asks again for nothing. Reading
/// alone owes nothing: only a stop reads back.
#[test]
fn a_stop_that_cannot_read_back_charges_what_is_known_and_owes_it() {
    let (_storage, unread) = account(64 << 20);
    let client = unread.client();
    client.read(FIRST * 4);
    assert!(!client.owes(), "owed with no stop");
    client.held_back_as_known(Within::SevenEighths).unwrap();
    assert_eq!(unread.charged(), FIRST);
    assert!(client.owes());
    client
        .held_back(Within::SevenEighths, || Some(FIRST * 3))
        .unwrap();
    assert_eq!(unread.charged(), FIRST * 3);
    assert!(!client.owes());
    client.read(1);
    assert!(!client.owes(), "owed with no stop since");
    client.held_back_as_known(Within::SevenEighths).unwrap();
    assert!(client.owes());
    client.held_back(Within::SevenEighths, || None).unwrap();
    assert!(
        !client.owes(),
        "still owed after a read-back that could not be made"
    );
    assert_eq!(unread.charged(), FIRST * 3);
}

/// Nothing is owed by a socket read empty since its stop, nor by one whose stop was refused,
/// which ends its exchange: neither has a charge to read back for.
#[test]
fn a_socket_read_empty_or_refused_at_its_stop_owes_nothing() {
    let (_storage, unread) = account(64 << 20);
    let client = unread.client();
    client.read(FIRST * 4);
    client.held_back_as_known(Within::SevenEighths).unwrap();
    assert!(client.owes());
    client.read_empty();
    assert!(!client.owes(), "owed once read empty");
    let (_storage, unread) = account(FIRST / 2);
    let client = unread.client();
    client.read(FIRST * 4);
    assert!(client.held_back_as_known(Within::All).is_err());
    assert!(!client.owes(), "owed with nothing charged");
}

/// An upstream socket held to its buffer is charged all of it at a stop, with no read-back.
#[test]
fn a_stopped_upstream_socket_is_charged_its_held_buffer() {
    let (storage, unread) = account(64 << 20);
    let upstream = unread.upstream();
    upstream.read(10 << 20);
    upstream.held_back(Within::SevenEighths, never).unwrap();
    assert_eq!((unread.charged(), storage.used()), (HELD, HELD));
    upstream.read_empty();
    assert_eq!((unread.charged(), storage.used()), (0, 0));
}

/// A stop of a transfer may take storage to seven eighths, and no further; a request's own
/// may take all of it. Refused, nothing is charged.
#[test]
fn a_transfers_stop_stops_at_seven_eighths_and_a_requests_own_may_use_all() {
    let limit = 8 * FIRST;
    let (storage, unread) = account(limit);
    let _held = storage.reserve(6 * FIRST).unwrap();
    let one = unread.client();
    one.held_back(Within::SevenEighths, never).unwrap();
    let two = unread.client();
    assert!(two.held_back(Within::SevenEighths, never).is_err());
    assert_eq!((two.charged(), unread.charged()), (0, FIRST));
    two.held_back(Within::All, never).unwrap();
    assert_eq!((unread.charged(), storage.used()), (2 * FIRST, limit));
    let three = unread.client();
    assert!(three.held_back(Within::All, never).is_err());
}

/// A client socket's growth is refused where it does not fit, and what it held already is
/// kept: given back only as the socket is read empty.
#[test]
fn growth_that_does_not_fit_is_refused_and_the_charge_kept() {
    let (storage, unread) = account(8 * FIRST);
    let client = unread.client();
    client.held_back(Within::SevenEighths, never).unwrap();
    client.read(FIRST * 2);
    assert!(
        client
            .held_back(Within::SevenEighths, || Some(FIRST * 8))
            .is_err()
    );
    assert_eq!((client.charged(), storage.used()), (FIRST, FIRST));
}

/// A counted answer reserves what is left of it to come, never more than its socket's
/// buffer, and gives back as it is read what it reserves past what is left; dropped, all of
/// it goes.
#[test]
fn a_counted_answer_reserves_what_is_left_of_it_within_its_buffer() {
    let (storage, unread) = account(64 << 20);
    let upstream = unread.upstream();
    let mut small = upstream.reserve_answer(200_000).unwrap().unwrap();
    assert_eq!((small.bytes(), unread.charged()), (200_000, 200_000));
    let mut big = upstream.reserve_answer(10 << 20).unwrap().unwrap();
    assert_eq!((big.bytes(), unread.charged()), (HELD, 200_000 + HELD));
    big.left(3 << 20);
    assert_eq!(
        big.bytes(),
        HELD,
        "given back while more than the buffer is left"
    );
    big.left(1 << 20);
    small.left(50_000);
    assert_eq!(
        (unread.charged(), storage.used()),
        (50_000 + (1 << 20), 50_000 + (1 << 20))
    );
    drop((small, big));
    assert_eq!((unread.charged(), storage.used()), (0, 0));
}

/// A counted answer's reservation stops at seven eighths of storage.
#[test]
fn a_counted_answer_is_refused_past_seven_eighths() {
    let (storage, unread) = account(8 * HELD);
    let _held = storage.reserve(6 * HELD).unwrap();
    let upstream = unread.upstream();
    let _first = upstream.reserve_answer(HELD as u64).unwrap();
    assert!(upstream.reserve_answer(1).is_err());
    assert_eq!(unread.charged(), HELD);
}

/// A socket let go of gives back what is charged for it, and so does one dropped.
#[test]
fn a_socket_let_go_of_gives_its_charge_back() {
    let (storage, unread) = account(64 << 20);
    let client = unread.client();
    client.held_back(Within::All, never).unwrap();
    client.release();
    assert_eq!((unread.charged(), storage.used()), (0, 0));
    let upstream = unread.upstream();
    upstream.held_back(Within::SevenEighths, never).unwrap();
    drop(upstream);
    assert_eq!((unread.charged(), storage.used()), (0, 0));
}

/// An account that is off charges nothing, reserves nothing and refuses nothing.
#[test]
fn an_account_that_is_off_charges_nothing() {
    let storage = Storage::new(FIRST);
    let unread = Unread::with(Rc::clone(&storage), FIRST, HELD, false);
    let (client, upstream) = (unread.client(), unread.upstream());
    assert!(!client.is_on() && !upstream.is_on());
    client.read(10 << 20);
    client.held_back(Within::SevenEighths, never).unwrap();
    upstream.held_back(Within::SevenEighths, never).unwrap();
    assert!(upstream.reserve_answer(10 << 20).unwrap().is_none());
    assert!(!client.owes());
    assert_eq!((unread.charged(), storage.used()), (0, 0));
}

/// What a socket holds is charged where it says it is held: a type that holds one says so
/// through [`Receives`], and its buffer is read back from it.
#[test]
fn a_socket_held_back_charges_through_what_it_says() {
    struct Socket(Receiving);
    impl Receives for Socket {
        fn receiving(&self) -> Option<&Receiving> {
            Some(&self.0)
        }

        fn receive_buffer(&self) -> Option<usize> {
            Some(5 * FIRST)
        }
    }
    let (_storage, unread) = account(64 << 20);
    let socket = Socket(unread.client());
    socket.0.read(FIRST + 1);
    socket.held_back(Within::SevenEighths).unwrap();
    assert_eq!(unread.charged(), 5 * FIRST);
    struct Nothing;
    impl Receives for Nothing {}
    Nothing.held_back(Within::SevenEighths).unwrap();
}

#[derive(Debug, Clone)]
enum Step {
    /// One of four sockets, client or upstream, is read this much.
    Read(usize, usize),
    /// It is stopped, by what can read it back to this or cannot.
    Stop(usize, Option<usize>, bool),
    Empty(usize),
    Release(usize),
    /// A counted answer of this much is reserved on the upstream socket, or the last
    /// reserved has this much left, or goes.
    Reserve(u64),
    Left(u64),
    Done,
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        (0..4usize, 0..200_000usize).prop_map(|(at, read)| Step::Read(at, read)),
        (
            0..4usize,
            proptest::option::of(1..400_000usize),
            any::<bool>()
        )
            .prop_map(|(at, size, all)| Step::Stop(at, size, all)),
        (0..4usize).prop_map(Step::Empty),
        (0..4usize).prop_map(Step::Release),
        (0..4_000_000u64).prop_map(Step::Reserve),
        (0..4_000_000u64).prop_map(Step::Left),
        Just(Step::Done),
    ]
}

proptest! {
    /// Whatever is read, stopped, emptied, let go of and reserved, the account says what its
    /// sockets and answers are charged, storage holds exactly that, and nothing takes it past
    /// its limit.
    #[test]
    fn what_is_charged_is_what_storage_holds(steps in proptest::collection::vec(step(), 0..64)) {
        let limit = 3 << 20;
        let (storage, unread) = account(limit);
        let sockets = [unread.client(), unread.client(), unread.upstream(), unread.upstream()];
        let mut reserved: Vec<Reserved> = Vec::new();
        for step in steps {
            match step {
                Step::Read(at, read) => sockets[at].read(read),
                Step::Stop(at, size, all) => {
                    let within = if all { Within::All } else { Within::SevenEighths };
                    let _refused = sockets[at].held_back(within, || size);
                }
                Step::Empty(at) => sockets[at].read_empty(),
                Step::Release(at) => sockets[at].release(),
                Step::Reserve(left) => {
                    if let Ok(Some(made)) = sockets[2].reserve_answer(left) {
                        reserved.push(made);
                    }
                }
                Step::Left(left) => {
                    if let Some(last) = reserved.last_mut() {
                        last.left(left);
                    }
                }
                Step::Done => {
                    reserved.pop();
                }
            }
            let held: usize = sockets.iter().map(Receiving::charged).sum::<usize>()
                + reserved.iter().map(Reserved::bytes).sum::<usize>();
            prop_assert_eq!(unread.charged(), held);
            prop_assert_eq!(storage.used(), held);
            prop_assert!(held <= limit);
        }
    }
}
