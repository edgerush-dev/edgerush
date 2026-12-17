use super::*;
use crate::storage::LIMIT;
use proptest::prelude::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Wake;

/// A waker that counts how many times it was woken.
#[derive(Default)]
struct Counted(AtomicUsize);

impl Counted {
    fn get(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

impl Wake for Counted {
    fn wake(self: std::sync::Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn counted() -> (std::sync::Arc<Counted>, Waker) {
    let counted = std::sync::Arc::new(Counted::default());
    let waker = Waker::from(std::sync::Arc::clone(&counted));
    (counted, waker)
}

/// An account on `limit` bytes of storage, charging.
fn account(limit: usize) -> (Rc<Storage>, Rc<Unacked>) {
    let storage = Storage::new(limit);
    let unacked = Unacked::new(Rc::clone(&storage), true);
    (storage, unacked)
}

/// A socket of `unacked`'s, and what the kernel says of it.
fn socket(unacked: &Rc<Unacked>) -> (Sending, Rc<Told>) {
    let told = Rc::new(Told::default());
    (unacked.told(&told), told)
}

/// Asks once for room for `want` bytes, and says them written if it had any.
fn hand(sending: &mut Sending, waker: &Waker, want: usize) -> Poll<usize> {
    let mut cx = Context::from_waker(waker);
    let room = sending.poll_room(&mut cx, want);
    if let Poll::Ready(taken) = room {
        sending.wrote(taken, taken);
    }
    room
}

fn charged(sending: &Sending) -> (usize, usize) {
    let holder = sending.holder.as_ref().unwrap();
    let bytes =
        |charge: &RefCell<Option<Charge>>| charge.borrow().as_ref().map_or(0, Charge::bytes);
    (bytes(&holder.first), bytes(&holder.rest))
}

/// A socket's first 64 KiB may take storage to its limit; past them it stops at seven
/// eighths, everything else held counted toward them.
#[tokio::test(start_paused = true)]
async fn a_sockets_first_64_kib_may_use_all_of_storage_and_the_rest_seven_eighths() {
    let (storage, unacked) = account(1 << 20);
    let (_counted, waker) = counted();
    let requests = storage.reserve(900 << 10).unwrap();
    let (mut sending, _told) = socket(&unacked);
    assert_eq!(hand(&mut sending, &waker, 100 << 10), Poll::Ready(FIRST));
    assert_eq!(charged(&sending), (FIRST, 0));
    assert_eq!(
        hand(&mut sending, &waker, 1),
        Poll::Pending,
        "past seven eighths"
    );
    drop(requests);
    assert_eq!(
        hand(&mut sending, &waker, 100 << 10),
        Poll::Ready(100 << 10)
    );
    assert_eq!(charged(&sending), (FIRST, 100 << 10));
    assert_eq!(unacked.charged(), FIRST + (100 << 10));
    assert_eq!(storage.used(), unacked.charged());
    // Up to seven eighths and not a byte past them.
    let seven_eighths = (1 << 20) - (1 << 17);
    while hand(&mut sending, &waker, LOOK).is_ready() {}
    assert_eq!(storage.used(), seven_eighths);
    // A socket of its own still has its first 64 KiB, to the limit.
    let (mut other, _told) = socket(&unacked);
    assert_eq!(hand(&mut other, &waker, LOOK), Poll::Ready(FIRST));
    assert_eq!(storage.used(), seven_eighths + FIRST);
}

/// What the peer has acknowledged is given back, what was charged last first, so that the
/// first 64 KiB go last; never more than the socket holds.
#[tokio::test(start_paused = true)]
async fn what_the_peer_acknowledges_is_given_back_the_last_charged_first() {
    let (storage, unacked) = account(LIMIT);
    let (_counted, waker) = counted();
    let (mut sending, told) = socket(&unacked);
    assert_eq!(
        hand(&mut sending, &waker, 200 << 10),
        Poll::Ready(200 << 10)
    );
    assert_eq!(charged(&sending), (FIRST, (200 << 10) - FIRST));
    told.acknowledge(100 << 10);
    sending.holder.as_ref().unwrap().look();
    assert_eq!(charged(&sending), (FIRST, (100 << 10) - FIRST));
    told.acknowledge(90 << 10);
    sending.holder.as_ref().unwrap().look();
    assert_eq!(charged(&sending), (10 << 10, 0));
    // The kernel's count says the handshake too: no more than is held goes back.
    told.acknowledge((10 << 10) + 1);
    sending.holder.as_ref().unwrap().look();
    assert_eq!(charged(&sending), (0, 0));
    assert_eq!((unacked.charged(), storage.used()), (0, 0));
}

/// A socket asks every 256 KiB it is handed; an answer small enough never asks.
#[tokio::test(start_paused = true)]
async fn a_socket_asks_every_256_kib_and_a_small_answer_never() {
    let (_storage, unacked) = account(LIMIT);
    let (_counted, waker) = counted();
    let (mut small, small_told) = socket(&unacked);
    for _ in 0..10 {
        assert_eq!(hand(&mut small, &waker, 1000), Poll::Ready(1000));
    }
    assert_eq!(small_told.asked(), 0);
    let (mut big, told) = socket(&unacked);
    for _ in 0..8 {
        assert_eq!(hand(&mut big, &waker, 64 << 10), Poll::Ready(64 << 10));
        told.acknowledge(64 << 10);
    }
    assert_eq!(told.asked(), 1, "asked at the first write past 256 KiB");
    assert_eq!(hand(&mut big, &waker, 1), Poll::Ready(1));
    assert_eq!(told.asked(), 2);
    assert_eq!(charged(&big), (1, 0), "what was acknowledged went back");
}

/// Short of room, a socket asks what it has had acknowledged itself, then every socket
/// holding a charge is asked, but no more than once every 100 ms; a socket holding
/// nothing is not asked.
#[tokio::test(start_paused = true)]
async fn short_of_room_a_socket_asks_itself_then_every_socket_at_most_every_100_ms() {
    let (_storage, unacked) = account(1 << 20);
    let (_counted, waker) = counted();
    let (mut quiet, quiet_told) = socket(&unacked);
    assert_eq!(hand(&mut quiet, &waker, 200 << 10), Poll::Ready(200 << 10));
    let (_idle, idle_told) = socket(&unacked);
    // One that held a charge and has had it all acknowledged: nothing to ask it for.
    let (mut drained, drained_told) = socket(&unacked);
    assert_eq!(hand(&mut drained, &waker, 1000), Poll::Ready(1000));
    drained_told.acknowledge(1000);
    drained.holder.as_ref().unwrap().look();
    assert_eq!(drained_told.asked(), 1);
    let (mut busy, told) = socket(&unacked);
    while hand(&mut busy, &waker, LOOK).is_ready() {}
    let asked = told.asked();
    assert!(asked >= 1, "it asked itself");
    assert_eq!(
        quiet_told.asked(),
        1,
        "every socket holding a charge was asked"
    );
    assert_eq!(idle_told.asked(), 0, "a socket holding nothing was not");
    assert_eq!(
        drained_told.asked(),
        1,
        "nor one whose charge all went back"
    );
    // The quiet one's peer has acknowledged all of it: found at the next look at all of
    // them, not before.
    quiet_told.acknowledge(200 << 10);
    tokio::time::advance(Duration::from_millis(50)).await;
    assert_eq!(hand(&mut busy, &waker, LOOK), Poll::Pending);
    assert_eq!(quiet_told.asked(), 1);
    tokio::time::advance(Duration::from_millis(50)).await;
    assert_eq!(hand(&mut busy, &waker, LOOK), Poll::Ready(200 << 10));
    assert_eq!(quiet_told.asked(), 2);
    assert_eq!(charged(&quiet), (0, 0));
}

/// Anything else storage would refuse has every socket holding a charge asked first: a kept
/// connection gone quiet gives back what its peer has acknowledged, and the reservation is
/// taken. Not more often than every 100 ms.
#[tokio::test(start_paused = true)]
async fn a_reservation_storage_would_refuse_has_every_socket_asked_first() {
    let (storage, unacked) = account(1 << 20);
    let (_counted, waker) = counted();
    let (mut quiet, quiet_told) = socket(&unacked);
    assert_eq!(hand(&mut quiet, &waker, 200 << 10), Poll::Ready(200 << 10));
    quiet_told.acknowledge(200 << 10);
    let requests = storage.reserve(storage.room()).unwrap();
    let head = storage
        .reserve(100 << 10)
        .expect("the quiet socket was not asked");
    assert_eq!(quiet_told.asked(), 1);
    assert_eq!(charged(&quiet), (0, 0));
    drop(head);
    // Charged again, acknowledged again, and storage full again: asked again only 100 ms
    // after the last look.
    assert_eq!(hand(&mut quiet, &waker, FIRST), Poll::Ready(FIRST));
    quiet_told.acknowledge(64 << 10);
    let fill = storage.reserve(storage.room()).unwrap();
    assert!(storage.reserve(FIRST).is_err(), "asked again within 100 ms");
    assert_eq!(quiet_told.asked(), 1);
    tokio::time::advance(Duration::from_millis(100)).await;
    let head = storage
        .reserve(FIRST)
        .expect("the quiet socket was not asked again");
    assert_eq!(quiet_told.asked(), 2);
    drop((head, fill, requests));
}

/// A socket that waits asks again one round trip later, as the kernel last said it, and no
/// sooner than 1 ms; it goes on once what it holds is acknowledged. (The timer's grain is
/// 1 ms, so each is looked at a millisecond either side.)
#[tokio::test(start_paused = true)]
async fn a_socket_that_waits_asks_again_after_its_round_trip_at_least_1_ms() {
    for (round_trip, not_yet, by) in [
        (
            Duration::from_millis(40),
            Duration::from_millis(39),
            Duration::from_millis(41),
        ),
        (
            Duration::from_micros(100),
            Duration::from_micros(900),
            Duration::from_millis(2),
        ),
    ] {
        // The timer rounds a deadline up to its next millisecond, so a wait begun on one
        // would hide a wait shorter than 1 ms: each begins between two.
        tokio::time::advance(Duration::from_micros(300)).await;
        let (storage, unacked) = account(1 << 20);
        let _requests = storage.reserve((1 << 20) - (128 << 10)).unwrap();
        let (woken, waker) = counted();
        let (mut sending, told) = socket(&unacked);
        told.round_trip(round_trip);
        assert_eq!(hand(&mut sending, &waker, LOOK), Poll::Ready(FIRST));
        assert_eq!(hand(&mut sending, &waker, LOOK), Poll::Pending);
        let asked = told.asked();
        told.acknowledge(FIRST as u64);
        tokio::time::advance(not_yet).await;
        assert_eq!(
            woken.get(),
            0,
            "woken before its round trip, {round_trip:?}"
        );
        tokio::time::advance(by - not_yet).await;
        assert_eq!(
            woken.get(),
            1,
            "not woken after its round trip, {round_trip:?}"
        );
        assert_eq!(told.asked(), asked, "asked before it was polled again");
        assert_eq!(hand(&mut sending, &waker, LOOK), Poll::Ready(FIRST));
        assert!(told.asked() > asked);
    }
}

/// Bytes given back wake the socket that has waited longest, and it, finding room left,
/// wakes the next; a wait is counted once, however long it lasts.
#[tokio::test(start_paused = true)]
async fn bytes_given_back_wake_the_longest_waiting_and_it_the_next() {
    let (storage, unacked) = account(1 << 20);
    let requests = storage.reserve(1 << 20).unwrap();
    let (first, first_waker) = counted();
    let (second, second_waker) = counted();
    let (mut one, _one_told) = socket(&unacked);
    let (mut two, _two_told) = socket(&unacked);
    assert_eq!(hand(&mut one, &first_waker, 1000), Poll::Pending);
    assert_eq!(hand(&mut two, &second_waker, 1000), Poll::Pending);
    assert_eq!(hand(&mut one, &first_waker, 1000), Poll::Pending, "again");
    assert_eq!(unacked.waits(), 2);
    drop(requests);
    // Storage let go of by something else wakes nobody: each finds it at its own time.
    assert_eq!((first.get(), second.get()), (0, 0));
    let (mut giver, giver_told) = socket(&unacked);
    assert_eq!(hand(&mut giver, &first_waker, 5000), Poll::Ready(5000));
    giver_told.acknowledge(5000);
    giver.holder.as_ref().unwrap().look();
    assert_eq!(
        (first.get(), second.get()),
        (1, 0),
        "the longest waiting first"
    );
    assert_eq!(hand(&mut one, &first_waker, 1000), Poll::Ready(1000));
    assert_eq!(
        (first.get(), second.get()),
        (1, 1),
        "then the next, room being left"
    );
    assert_eq!(hand(&mut two, &second_waker, 1000), Poll::Ready(1000));
    assert_eq!(unacked.waits(), 2);
}

/// A socket let go of gives back all it held, and wakes the socket that waits.
#[tokio::test(start_paused = true)]
async fn a_socket_let_go_of_gives_back_all_it_held_and_wakes_the_next() {
    let (storage, unacked) = account(1 << 20);
    let (woken, waker) = counted();
    let (mut holding, _told) = socket(&unacked);
    while hand(&mut holding, &waker, LOOK).is_ready() {}
    let held = unacked.charged();
    let _requests = storage.reserve((1 << 20) - held).unwrap();
    let (mut waiting, _waiting_told) = socket(&unacked);
    assert_eq!(hand(&mut waiting, &waker, 1000), Poll::Pending);
    let before = woken.get();
    drop(holding);
    assert_eq!(unacked.charged(), 0);
    assert_eq!(storage.used(), (1 << 20) - held);
    assert_eq!(woken.get(), before + 1);
    assert_eq!(hand(&mut waiting, &waker, 1000), Poll::Ready(1000));
}

/// Off, nothing is charged, nothing is asked and nothing waits, whatever storage holds.
#[tokio::test(start_paused = true)]
async fn an_account_that_is_off_charges_nothing() {
    let storage = Storage::new(1000);
    let unacked = Unacked::new(Rc::clone(&storage), false);
    let _full = storage.reserve(1000).unwrap();
    let (_counted, waker) = counted();
    let (mut sending, told) = socket(&unacked);
    assert_eq!(hand(&mut sending, &waker, 10 << 20), Poll::Ready(10 << 20));
    assert_eq!(
        (unacked.charged(), storage.used(), told.asked()),
        (0, 1000, 0)
    );
}

/// What was charged and not taken by the socket is given back at once.
#[tokio::test(start_paused = true)]
async fn bytes_charged_and_not_written_are_given_back() {
    let (storage, unacked) = account(LIMIT);
    let (_counted, waker) = counted();
    let (mut sending, _told) = socket(&unacked);
    let mut cx = Context::from_waker(&waker);
    assert_eq!(
        sending.poll_room(&mut cx, 100 << 10),
        Poll::Ready(100 << 10)
    );
    sending.wrote(100 << 10, 30 << 10);
    assert_eq!((unacked.charged(), storage.used()), (30 << 10, 30 << 10));
    let mut sink = tokio::io::sink();
    let pending = sending.poll_write(Pin::new(&mut PendingWrite), &mut cx, &[0; 1000]);
    assert!(pending.is_pending());
    assert_eq!(unacked.charged(), 30 << 10, "nothing taken, nothing kept");
    let written = sending.poll_write(Pin::new(&mut sink), &mut cx, &[0; 1000]);
    assert!(matches!(written, Poll::Ready(Ok(1000))));
    assert_eq!(unacked.charged(), (30 << 10) + 1000);
}

/// A socket that takes nothing.
struct PendingWrite;

impl AsyncWrite for PendingWrite {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A write with room for part of its slices writes them in order as far as the room goes,
/// and is charged what went.
#[tokio::test(start_paused = true)]
async fn a_write_with_room_for_part_writes_its_slices_in_order() {
    let (storage, unacked) = account(1 << 20);
    let _requests = storage.reserve((1 << 20) - 1500).unwrap();
    let (_counted, waker) = counted();
    let (mut sending, _told) = socket(&unacked);
    let mut cx = Context::from_waker(&waker);
    let mut written = Vec::new();
    let bufs = [
        io::IoSlice::new(&[1; 1000]),
        io::IoSlice::new(&[2; 1000]),
        io::IoSlice::new(&[3; 1000]),
    ];
    let wrote = sending.poll_write_vectored(Pin::new(&mut written), &mut cx, &bufs);
    assert!(matches!(wrote, Poll::Ready(Ok(1500))));
    assert_eq!(written.len(), 1500);
    assert!(written[..1000].iter().all(|&byte| byte == 1));
    assert!(written[1000..].iter().all(|&byte| byte == 2));
    assert_eq!(unacked.charged(), 1500);
}

/// A socket written through its charge is charged what it is handed, plainly or in
/// slices, and read straight.
#[tokio::test(start_paused = true)]
async fn a_socket_written_through_its_charge_is_charged() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (storage, unacked) = account(LIMIT);
    let (sending, _told) = socket(&unacked);
    let mut charged = Charged::new(Vec::new(), sending, Receiving::off());
    charged.write_all(b"out").await.unwrap();
    let slices = [io::IoSlice::new(b" in"), io::IoSlice::new(b" slices")];
    assert_eq!(charged.write_vectored(&slices).await.unwrap(), 10);
    assert_eq!((unacked.charged(), storage.used()), (13, 13));
    assert_eq!(charged.stream, b"out in slices");
    let (mut near, far) = tokio::io::duplex(64);
    let (sending, _told) = socket(&unacked);
    let mut reading = Charged::new(far, sending, Receiving::off());
    near.write_all(b"back").await.unwrap();
    let mut four = [0; 4];
    reading.read_exact(&mut four).await.unwrap();
    assert_eq!(&four, b"back");
}

/// Short of room, a socket finds memory let go of since storage last looked, which a
/// piece of it held until then.
#[tokio::test(start_paused = true)]
async fn short_of_room_a_socket_finds_memory_let_go_of_since_storage_last_looked() {
    let (storage, unacked) = account(1 << 20);
    let (_counted, waker) = counted();
    let mut memory = bytes::BytesMut::zeroed(1 << 20);
    let mut charge = storage.reserve(1 << 20).unwrap();
    let piece = memory.split_to(10).freeze();
    charge.outlive(memory);
    drop((piece, charge));
    assert_eq!(storage.room(), 0, "not yet looked for");
    let (mut sending, _told) = socket(&unacked);
    assert_eq!(hand(&mut sending, &waker, 1000), Poll::Ready(1000));
}

/// The list kept for the look at all of them is cleared of sockets gone as it doubles.
#[tokio::test(start_paused = true)]
async fn sockets_gone_are_cleared_from_the_list() {
    let (_storage, unacked) = account(LIMIT);
    let (_counted, waker) = counted();
    for _ in 0..1000 {
        let (mut sending, _told) = socket(&unacked);
        assert_eq!(hand(&mut sending, &waker, 10), Poll::Ready(10));
    }
    assert!(
        unacked.holders.borrow().len() <= CLEARED,
        "{}",
        unacked.holders.borrow().len()
    );
}

#[derive(Debug, Clone)]
enum Step {
    /// A socket is handed bytes.
    Hand(usize, usize),
    /// A socket's peer acknowledges what it holds, or part of it, and the socket asks.
    Acknowledge(usize, usize),
    /// A socket is let go of, and a new one takes its place.
    Replace(usize),
    /// Something else takes, or lets go of, storage.
    Requests(usize),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        (0..4usize, 1..(300usize << 10)).prop_map(|(socket, bytes)| Step::Hand(socket, bytes)),
        (0..4usize, 0..(300usize << 10))
            .prop_map(|(socket, bytes)| Step::Acknowledge(socket, bytes)),
        (0..4usize).prop_map(Step::Replace),
        (0..(1usize << 20)).prop_map(Step::Requests),
    ]
}

proptest! {
    /// Whatever sockets are handed, acknowledged and let go of: the account is what they
    /// hold together; storage holds that and what else was taken, never past its limit; a
    /// socket holds past its first 64 KiB only once it holds all of them; and its charge
    /// past them grows only while storage stays within seven eighths.
    #[test]
    fn what_sockets_hold_stays_within_storage(steps in prop::collection::vec(step(), 1..80)) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        let _entered = runtime.enter();
        let limit: usize = 1 << 20;
        let seven_eighths = limit - limit / 8;
        let (storage, unacked) = account(limit);
        let (_counted, waker) = counted();
        let mut sockets: Vec<(Sending, Rc<Told>, u64)> = (0..4)
            .map(|_| {
                let (sending, told) = socket(&unacked);
                (sending, told, 0)
            })
            .collect();
        let mut requests: Option<Charge> = None;
        for step in steps {
            match step {
                Step::Hand(at, bytes) => {
                    let (sending, _, handed) = &mut sockets[at];
                    let rest = charged(sending).1;
                    if let Poll::Ready(taken) = hand(sending, &waker, bytes) {
                        *handed += taken as u64;
                    }
                    if charged(sending).1 > rest {
                        prop_assert!(storage.used() <= seven_eighths, "{}", storage.used());
                    }
                }
                Step::Acknowledge(at, bytes) => {
                    let (sending, told, handed) = &mut sockets[at];
                    let unseen = *handed - told.acknowledged.get();
                    told.acknowledge((bytes as u64).min(unseen));
                    sending.holder.as_ref().unwrap().look();
                }
                Step::Replace(at) => {
                    let (sending, told) = socket(&unacked);
                    sockets[at] = (sending, told, 0);
                }
                Step::Requests(bytes) => {
                    drop(requests.take());
                    requests = storage.reserve(bytes).ok();
                }
            }
            let mut held = 0;
            for (sending, _, _) in &sockets {
                let (first, rest) = charged(sending);
                prop_assert!(first <= FIRST);
                prop_assert!(rest == 0 || first == FIRST, "{first} {rest}");
                held += first + rest;
            }
            prop_assert_eq!(unacked.charged(), held);
            let others = requests.as_ref().map_or(0, Charge::bytes);
            prop_assert_eq!(storage.used(), held + others);
            prop_assert!(storage.used() <= limit);
        }
    }
}

/// What the kernel holds unread for a passed-through client's socket is charged while it is
/// held back: its first size until more than that has been read, then its buffer read back;
/// given back once a read finds it empty.
#[tokio::test]
async fn a_passed_through_client_held_back_is_charged_what_the_kernel_holds_unread() {
    use crate::unread::{Receives, Unread, Within};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut server, _) = listener.accept().await.unwrap();
    let storage = Storage::new(LIMIT);
    let unread = Unread::with(Rc::clone(&storage), 16, 4096, true);
    let buffer = server.receive_buffer().unwrap();
    let mut charged = Charged::new(&mut server, Sending::off(), unread.client());
    client.write_all(&[1; 100]).await.unwrap();
    let mut hundred = [0; 100];
    charged.read_exact(&mut hundred).await.unwrap();
    charged.held_back(Within::SevenEighths).unwrap();
    assert_eq!(
        unread.charged(),
        buffer,
        "its buffer, read past its first size"
    );
    let mut one = [0; 1];
    let waited = tokio::time::timeout(Duration::from_millis(50), charged.read(&mut one)).await;
    assert!(waited.is_err(), "read with nothing sent");
    assert_eq!(unread.charged(), 0, "kept once read empty");
}
