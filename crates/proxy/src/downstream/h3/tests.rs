//! The HTTP/3 server against quiche's own client over real UDP sockets
//! ([16 §7, step 2](../../../../../docs/16-http3.md)), with a request core that answers
//! from what it read: the transport's behaviour, apart from any upstream.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests: a helper that fails fails the test"
)]

use crate::downstream::h1::connection::Answered;
use crate::downstream::h1::date::HttpDate;
use crate::downstream::h3::Settings;
use crate::downstream::h3::body::IncomingH3;
use crate::downstream::h3::code;
use crate::downstream::h3::conn::{Conn, State};
use crate::downstream::h3::listener::{
    self, Common, Forwarding, InForce, Refusal, Secrets, Shared,
};
use crate::downstream::h3::testing::{Client, PATIENCE, get};
use crate::drain::Drain;
use crate::forwarding::Cut;
use crate::interim::Interim;
use crate::request_body::{RequestBody, RequestBodyError};
use crate::storage::{LIMIT, Storage};
use crate::timers::Timers;
use crate::tls::Tls;
use crate::tls::testing::{certificate, presented};
use bytes::Bytes;
use http::{Request, Response};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, Full, StreamBody};
use std::cell::{Cell, RefCell};
use std::convert::Infallible;
use std::error::Error as StdError;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio_stream::StreamExt;

/// How late a deadline may be seen to fire on a loaded machine.
const SLACK: Duration = Duration::from_millis(600);

type Answering = Pin<Box<dyn Future<Output = Answered<Full<Bytes>>>>>;

/// A listener served on the loopback, and what its tests reach into.
struct Server {
    address: SocketAddr,
    drain: Rc<Drain>,
    /// What a connection accepted now drains with: the listener's own at first, as a
    /// worker's connections drain when it does; a test may put another in its place, as a
    /// reload that replaces the client validation does (03 §3).
    accepted_with: Rc<RefCell<Rc<Drain>>>,
    shared: Rc<Shared>,
    /// The client each request was from, in the order the requests were taken.
    clients: Rc<RefCell<Vec<Rc<crate::forwarding::Client>>>>,
    /// Why each connection the server closed with what was under way on it was closed, as
    /// the listener counts them.
    closed: Rc<RefCell<Vec<Cut>>>,
    /// Why each request the driver answered itself was, as the listener records them.
    refused: Rc<RefCell<Vec<Refusal>>>,
}

impl Server {
    /// What `look` finds in the one connection the server holds.
    fn connection<T>(&self, look: impl FnOnce(&mut State) -> T) -> T {
        let table = self.shared.table.borrow();
        let conn = table.values().next().expect("a connection");
        conn.with(look)
    }

    /// quiche's counts for the one connection the server holds.
    fn stats(&self) -> quiche::Stats {
        self.connection(|state| state.quic.stats())
    }

    /// Every connection the server holds, once each: its table has one by each of its IDs.
    fn conns(&self) -> Vec<Rc<Conn>> {
        let mut conns: Vec<Rc<Conn>> = Vec::new();
        for conn in self.shared.table.borrow().values() {
            if !conns.iter().any(|kept| Rc::ptr_eq(kept, conn)) {
                conns.push(Rc::clone(conn));
            }
        }
        conns
    }
}

/// A request core whose every exchange waits for ever, as one on a stalled upstream does,
/// counting them: started, alive, and the most alive at once.
#[derive(Clone, Default)]
struct Exchanges {
    started: Rc<Cell<usize>>,
    alive: Rc<Cell<usize>>,
    most: Rc<Cell<usize>>,
}

/// One exchange, counted alive until it is dropped.
struct Alive(Exchanges);

impl Drop for Alive {
    fn drop(&mut self) {
        self.0.alive.set(self.0.alive.get() - 1);
    }
}

impl Exchanges {
    fn core(&self) -> impl Fn(Request<RequestBody>, Interim) -> Answering + 'static {
        let exchanges = self.clone();
        move |_request, _interim| {
            exchanges.started.set(exchanges.started.get() + 1);
            exchanges.alive.set(exchanges.alive.get() + 1);
            exchanges
                .most
                .set(exchanges.most.get().max(exchanges.alive.get()));
            let alive = Alive(exchanges.clone());
            Box::pin(async move {
                let _alive = alive;
                std::future::pending().await
            })
        }
    }
}

/// Runs `test` on a `LocalSet`, as a worker's tasks run.
fn locally<F: Future>(test: F) -> F::Output {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    tokio::task::LocalSet::new().block_on(&runtime, test)
}

/// Settings short enough for deadlines to be tested on real time.
fn short() -> Settings {
    Settings {
        first_request: Duration::from_millis(400),
        keep_alive: Duration::from_millis(600),
        stream_idle: Duration::from_millis(800),
        drain_within: Duration::from_millis(900),
        ..Settings::default()
    }
}

/// Serves a listener for `a.test` with `settings`, answering each request with `respond`.
async fn serving<F, B>(
    settings: Settings,
    respond: impl Fn(Request<RequestBody>, Interim) -> F + 'static,
) -> Server
where
    F: Future<Output = Answered<B>> + 'static,
    B: Body<Data = Bytes> + crate::unread::HeldBack + 'static,
    B::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    serving_as(
        settings,
        respond,
        &Secrets::new().unwrap(),
        Forwarding::group(1).remove(0),
    )
    .await
}

/// The same for a worker whose storage is `storage`.
async fn serving_in<F, B>(
    settings: Settings,
    storage: Rc<Storage>,
    respond: impl Fn(Request<RequestBody>, Interim) -> F + 'static,
) -> Server
where
    F: Future<Output = Answered<B>> + 'static,
    B: Body<Data = Bytes> + crate::unread::HeldBack + 'static,
    B::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    serving_on(
        settings,
        respond,
        &Secrets::new().unwrap(),
        Forwarding::group(1).remove(0),
        storage,
        Rc::default(),
    )
    .await
}

/// The same as the worker `forwarding` is the share of, among those `secrets` are shared by.
async fn serving_as<F, B>(
    settings: Settings,
    respond: impl Fn(Request<RequestBody>, Interim) -> F + 'static,
    secrets: &Secrets,
    forwarding: Forwarding,
) -> Server
where
    F: Future<Output = Answered<B>> + 'static,
    B: Body<Data = Bytes> + crate::unread::HeldBack + 'static,
    B::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    serving_on(
        settings,
        respond,
        secrets,
        forwarding,
        Storage::new(LIMIT),
        Rc::default(),
    )
    .await
}

/// The same, for a worker whose storage is `storage` and whose HTTP/3 listeners share
/// `common`.
async fn serving_on<F, B>(
    settings: Settings,
    respond: impl Fn(Request<RequestBody>, Interim) -> F + 'static,
    secrets: &Secrets,
    forwarding: Forwarding,
    storage: Rc<Storage>,
    common: Rc<Common>,
) -> Server
where
    F: Future<Output = Answered<B>> + 'static,
    B: Body<Data = Bytes> + crate::unread::HeldBack + 'static,
    B::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    serving_from(
        socket, settings, respond, secrets, forwarding, storage, common,
    )
}

/// The same on `socket`.
fn serving_from<F, B>(
    socket: UdpSocket,
    settings: Settings,
    respond: impl Fn(Request<RequestBody>, Interim) -> F + 'static,
    secrets: &Secrets,
    forwarding: Forwarding,
    storage: Rc<Storage>,
    common: Rc<Common>,
) -> Server
where
    F: Future<Output = Answered<B>> + 'static,
    B: Body<Data = Bytes> + crate::unread::HeldBack + 'static,
    B::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    let tls = Arc::new(
        Tls::new(&edgerush_config::CompiledTls {
            certificates: vec![presented("a", certificate(&["a.test"]))],
            without_sni: Some(0),
            refused: Vec::new(),
            client_validation: None,
            forwards_client_certificate: false,
            shared_by: None,
        })
        .unwrap(),
    );
    let address = socket.local_addr().unwrap();
    let timers = Timers::new();
    let running = Rc::clone(&timers);
    tokio::task::spawn_local(running.run());
    let drain = Rc::new(Drain::default());
    let closed = Rc::new(RefCell::new(Vec::new()));
    let closing = Rc::clone(&closed);
    let refused = Rc::new(RefCell::new(Vec::new()));
    let refusing = Rc::clone(&refused);
    let shared = Rc::new(
        Shared::new(
            socket,
            settings,
            secrets,
            u16::try_from(forwarding.worker()).unwrap(),
            timers,
            Rc::clone(&drain),
            storage,
            common,
            None,
            Box::new(|_| {}),
            Box::new(move |_, refusal| refusing.borrow_mut().push(refusal)),
            Box::new(move |why| closing.borrow_mut().push(why)),
        )
        .unwrap(),
    );
    let accepted_with = Rc::new(RefCell::new(Rc::clone(&drain)));
    let giving = Rc::clone(&accepted_with);
    let clients = Rc::new(RefCell::new(Vec::new()));
    let seen = Rc::clone(&clients);
    tokio::task::spawn_local(listener::serve(
        Rc::clone(&shared),
        move || {
            Some(InForce {
                tls: Arc::clone(&tls),
                force_retry: false,
                drain: Rc::clone(&giving.borrow()),
            })
        },
        // Who the client is, the request core's to act on, is nothing these cores look at;
        // only kept, for what the server tells it.
        Rc::new(move |request, interim, client| {
            seen.borrow_mut().push(client);
            respond(request, interim)
        }),
        Rc::new(|| HttpDate::from_unix(0)),
        |_: &Rc<Drain>| (),
        forwarding,
    ));
    Server {
        address,
        drain,
        accepted_with,
        shared,
        clients,
        closed,
        refused,
    }
}

/// Answers with what it read: the method, the path, the body's length and its trailers,
/// or what failed.
fn echo(request: Request<RequestBody>, _interim: Interim) -> Answering {
    Box::pin(async move {
        let (head, body) = request.into_parts();
        let said = match body.collect().await {
            Ok(collected) => {
                let trailers = collected.trailers().cloned();
                let sum = trailers
                    .as_ref()
                    .and_then(|trailers| trailers.get("x-sum"))
                    .map(|value| value.to_str().unwrap().to_owned());
                let length = collected.to_bytes().len();
                format!("{} {} {length} {sum:?}", head.method, head.uri.path())
            }
            Err(RequestBodyError::Invalid(error)) => format!("invalid: {error}"),
            Err(error) => format!("failed: {error}"),
        };
        Answered::Map(Response::new(Full::new(Bytes::from(said))))
    })
}

fn body_of(answer: &crate::downstream::h3::testing::Answer) -> String {
    String::from_utf8(answer.body.clone()).unwrap()
}

#[test]
fn a_get_is_answered() {
    locally(async {
        let server = serving(short(), echo).await;
        let mut client = Client::connect(server.address, "a.test").await;
        let answer = client.get("a.test", "/x").await;
        assert_eq!(answer.final_status(), Some("200"));
        assert_eq!(body_of(&answer), "GET /x 0 None");
        // A date on the answer, as over every other version.
        assert!(answer.heads[0].iter().any(|(name, _)| name == "date"));
    });
}

#[test]
fn many_requests_on_one_connection_are_each_answered() {
    locally(async {
        let server = serving(short(), echo).await;
        let mut client = Client::connect(server.address, "a.test").await;
        let ids: Vec<u64> = (0..20)
            .map(|at| client.request(&get("a.test", &format!("/{at}")), true))
            .collect();
        for (at, id) in ids.into_iter().enumerate() {
            let answer = client.answer(id).await;
            assert_eq!(body_of(&answer), format!("GET /{at} 0 None"));
        }
    });
}

/// A connection's record of the answers on their way, which a drain waits for, forgets them
/// as they arrive: however many a long-lived connection has answered, it holds no more than
/// twice the streams the client may have open.
#[test]
fn the_answers_on_their_way_are_forgotten_as_they_arrive() {
    locally(async {
        let settings = Settings {
            streams: 4,
            ..short()
        };
        let server = serving(settings, echo).await;
        let mut client = Client::connect(server.address, "a.test").await;
        for at in 0..20 {
            client.get("a.test", &format!("/{at}")).await;
        }
        let recorded = server.connection(|state| state.delivering.len());
        assert!(recorded <= 2 * 4, "{recorded} recorded");
    });
}

/// A request answered at once gets one datagram back, the answer with the request's ACK in
/// it: an ACK alone waits for something to go with (16 §2).
#[test]
fn an_answer_carries_the_ack_of_its_request() {
    locally(async {
        let server = serving(short(), echo).await;
        let mut client = Client::connect(server.address, "a.test").await;
        client.for_a_while(Duration::from_millis(100)).await;
        let before = client.received.len();
        let answer = client.get("a.test", "/x").await;
        assert_eq!(body_of(&answer), "GET /x 0 None");
        client.for_a_while(Duration::from_millis(100)).await;
        assert_eq!(client.received.len() - before, 1);
    });
}

/// An answer slow in coming does not hold back its request's ACK, which goes alone before it
/// once its wait is over (RFC 9000 §13.2.1). Only that it goes before the answer is held
/// here. When the wait ends is for quiche's own tests: on real time, the client's probe may
/// end it first (its PTO allows for the 25 ms the server may wait, and a coarse timer can
/// be later than that), and then its ACK is a second datagram.
#[test]
fn a_slow_answer_does_not_hold_back_the_ack() {
    locally(async {
        let server = serving(short(), |request, interim| -> Answering {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                echo(request, interim).await
            })
        })
        .await;
        let mut client = Client::connect(server.address, "a.test").await;
        client.for_a_while(Duration::from_millis(100)).await;
        let before = client.received.len();
        let id = client.request(&get("a.test", "/x"), true);
        client.for_a_while(Duration::from_millis(150)).await;
        let acknowledged = client.received.len() - before;
        assert!(acknowledged >= 1, "nothing came back in 150 ms");
        assert!(!client.answers.contains_key(&id), "the answer came early");
        let answer = client.answer(id).await;
        assert_eq!(body_of(&answer), "GET /x 0 None");
        assert!(client.received.len() - before > acknowledged);
    });
}

/// Four megabytes back, thousands of datagrams, sent in runs the kernel cuts apart where it
/// can (Linux), arrive whole and in order.
#[test]
fn a_large_answer_arrives_whole() {
    locally(async {
        const SIZE: usize = 4 << 20;
        let server = serving(short(), |_request, _interim| -> Answering {
            Box::pin(async move {
                // A pattern that no two nearby datagrams share, so that a run cut wrong or
                // out of order shows.
                let body: Vec<u8> = (0..SIZE).map(|at| (at % 251) as u8).collect();
                Answered::Map(Response::new(Full::new(Bytes::from(body))))
            })
        })
        .await;
        let mut client = Client::connect(server.address, "a.test").await;
        let answer = client.get("a.test", "/big").await;
        assert_eq!(answer.final_status(), Some("200"));
        assert_eq!(answer.body.len(), SIZE);
        assert!(
            answer
                .body
                .iter()
                .enumerate()
                .all(|(at, &byte)| usize::from(byte) == at % 251)
        );
    });
}

/// A connection that finds no room in the socket goes on at once if room is back by the time
/// it waits for it, as it may be: a wait that is over before it began is not lost. The client
/// gives the server's retransmission a long wait, so that it does not rescue the answer.
#[test]
fn room_back_before_the_wait_is_not_missed() {
    locally(async {
        let settings = Settings {
            keep_alive: Duration::from_secs(10),
            ..short()
        };
        let server = serving(settings, echo).await;
        let mut client = Client::connect_with(server.address, "a.test", |config| {
            config.set_max_ack_delay(2_000);
        })
        .await;
        client.for_a_while(Duration::from_millis(50)).await;
        server.shared.sending.refuse_briefly.set(1);
        let id = client.request(&get("a.test", "/x"), true);
        client.flush().await;
        let asked = tokio::time::Instant::now();
        while !client
            .answers
            .get(&id)
            .is_some_and(|answer| answer.finished)
            && asked.elapsed() < Duration::from_millis(500)
        {
            client.hear_for(Duration::from_millis(10)).await;
        }
        assert_eq!(server.shared.sending.refuse_briefly.get(), 0);
        let answer = client.answers.get(&id).cloned().unwrap_or_default();
        assert_eq!(
            body_of(&answer),
            "GET /x 0 None",
            "left waiting: {answer:?}"
        );
    });
}

/// Connections that find no room in the socket they share all go on once it has some
/// (16 §4): each waits for it on its own, where tokio keeps a single waker for
/// `poll_send_ready` and a connection that waited there before another was forgotten. On
/// Linux, where a send on the socket is what tells epoll it has room. The clients give the
/// server's retransmission a long wait, so that it does not rescue a connection left
/// waiting.
#[cfg(target_os = "linux")]
#[test]
fn connections_that_found_no_room_all_go_on_when_there_is() {
    locally(async {
        let started = Rc::new(Cell::new(0));
        let gate = Rc::new(Notify::new());
        let (counting, opening) = (Rc::clone(&started), Rc::clone(&gate));
        let settings = Settings {
            keep_alive: Duration::from_secs(10),
            ..short()
        };
        let server = serving(settings, move |request, interim| -> Answering {
            counting.set(counting.get() + 1);
            let gate = Rc::clone(&opening);
            Box::pin(async move {
                gate.notified().await;
                echo(request, interim).await
            })
        })
        .await;
        let patient = |config: &mut quiche::Config| config.set_max_ack_delay(2_000);
        let mut clients = [
            Client::connect_with(server.address, "a.test", patient).await,
            Client::connect_with(server.address, "a.test", patient).await,
        ];
        let mut ids = Vec::new();
        for client in &mut clients {
            ids.push(client.request(&get("a.test", "/x"), true));
            client.flush().await;
        }
        clients[0].until(|_| started.get() == 2).await;
        for client in &mut clients {
            client.for_a_while(Duration::from_millis(50)).await;
        }

        // Both answers are made while the socket is full, and wait.
        server.shared.sending.full.set(true);
        gate.notify_waiters();
        for client in &mut clients {
            client.hear_for(Duration::from_millis(50)).await;
        }
        let stalls = |clients: &[Client]| {
            clients
                .iter()
                .map(|client| client.stalls.note())
                .collect::<String>()
        };
        assert!(
            server.shared.sending.refused.get() >= 2,
            "the answers were not made while the socket was full{}",
            stalls(&clients)
        );
        assert!(clients.iter().all(|client| client.answers.is_empty()));

        // Room again: the kernel says so to whoever asked.
        server.shared.sending.full.set(false);
        let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket2::SockRef::from(&server.shared.socket)
            .send_to(b"room", &sink.local_addr().unwrap().into())
            .unwrap();
        let finished = |clients: &[Client]| {
            clients
                .iter()
                .zip(&ids)
                .all(|(client, id)| client.answers.get(id).is_some_and(|answer| answer.finished))
        };
        let room = tokio::time::Instant::now();
        while !finished(&clients) && room.elapsed() < Duration::from_millis(500) {
            for client in &mut clients {
                client.hear_for(Duration::from_millis(10)).await;
            }
        }
        for (client, id) in clients.iter().zip(&ids) {
            let answer = client.answers.get(id).cloned().unwrap_or_default();
            assert_eq!(
                body_of(&answer),
                "GET /x 0 None",
                "left waiting: {answer:?}{}",
                client.stalls.note()
            );
        }
    });
}

/// An answer crosses a path that carries no datagram larger than 1,232 bytes, IPv6's
/// minimum MTU of 1,280 less its headers, and so does the next after the client's NAT
/// rebinds it: every datagram is of a size every path carries (16 §6).
#[test]
fn an_answer_crosses_a_path_of_the_smallest_mtu() {
    locally(async {
        const SIZE: usize = 64 << 10;
        let server = serving(Settings::default(), |_request, _interim| -> Answering {
            Box::pin(async { Answered::Map(Response::new(Full::new(Bytes::from(vec![42; SIZE])))) })
        })
        .await;
        let mut client = Client::connect(server.address, "a.test").await;
        client.path_carries = Some(1_232);
        for path in ["/first", "/rebound"] {
            if path == "/rebound" {
                client.rebind().await;
            }
            let id = client.request(&get("a.test", path), true);
            client.flush().await;
            let asked = tokio::time::Instant::now();
            while !client
                .answers
                .get(&id)
                .is_some_and(|answer| answer.finished)
                && asked.elapsed() < Duration::from_secs(3)
            {
                client.for_a_while(Duration::from_millis(20)).await;
            }
            let answer = client.answers.get(&id).cloned().unwrap_or_default();
            let lost = client
                .received
                .iter()
                .filter(|datagram| datagram.len() > 1_232)
                .count();
            assert_eq!(
                answer.body.len(),
                SIZE,
                "{path}: {lost} datagrams too large for the path"
            );
        }
    });
}

/// A megabyte's upload, far past a single piece, reaches the core whole, and so does a
/// client's trailers after it.
#[test]
fn an_upload_and_its_trailers_reach_the_core() {
    locally(async {
        let server = serving(short(), echo).await;
        let mut client = Client::connect(server.address, "a.test").await;
        let mut head = get("a.test", "/up");
        head[0].1 = "POST";
        let id = client.request(&head, false);
        client.body(id, &vec![7; 1 << 20], false).await;
        client.trailers(id, &[("x-sum", "7")]).await;
        let answer = client.answer(id).await;
        assert_eq!(body_of(&answer), r#"POST /up 1048576 Some("7")"#);
    });
}

/// A body whose trailers the core does not want still reads them, to the message's end,
/// and ends where they were (03 §11).
#[test]
fn an_upload_whose_trailers_are_dropped_ends_where_they_were() {
    locally(async {
        let server = serving(short(), |request: Request<RequestBody>, interim| {
            let (head, mut body) = request.into_parts();
            body.drop_trailers();
            echo(Request::from_parts(head, body), interim)
        })
        .await;
        let mut client = Client::connect(server.address, "a.test").await;
        let mut head = get("a.test", "/up");
        head[0].1 = "POST";
        let id = client.request(&head, false);
        client.body(id, &vec![7; 1 << 16], false).await;
        client.trailers(id, &[("x-sum", "7")]).await;
        let answer = client.answer(id).await;
        assert_eq!(body_of(&answer), "POST /up 65536 None");
    });
}

/// The POST of a body that is to come.
fn post(path: &str) -> Vec<(&str, &str)> {
    let mut head = get("a.test", path);
    head[0].1 = "POST";
    head
}

/// A worker is charged what quiche holds for its connections — an upload not yet read, in
/// bytes and 128 bytes more for each piece it is held in — until it is read, and what is
/// left until the connection goes (16 §6).
#[test]
fn the_worker_is_charged_what_quiche_holds_for_it() {
    locally(async {
        const SIZE: usize = 100 << 10;
        let storage = Storage::new(LIMIT);
        let gate = Rc::new(Notify::new());
        let opening = Rc::clone(&gate);
        let server = serving_in(short(), Rc::clone(&storage), move |request, interim| {
            let gate = Rc::clone(&opening);
            Box::pin(async move {
                gate.notified().await;
                echo(request, interim).await
            })
        })
        .await;
        let mut client = Client::connect(server.address, "a.test").await;
        let id = client.request(&post("/up"), false);
        client.body(id, &vec![1; SIZE], true).await;
        client.until(|_| storage.used() >= SIZE + 128).await;
        let charged = storage.used();
        assert!(charged < SIZE + (64 << 10), "{charged} charged");

        // Read, it is quiche's no more.
        gate.notify_one();
        assert_eq!(
            body_of(&client.answer(id).await),
            format!("POST /up {SIZE} None")
        );
        client.until(|_| storage.used() < 4 << 10).await;

        client.quic.close(true, code::NO_ERROR, b"").unwrap();
        client.flush().await;
        client.until(|_| storage.used() == 0).await;
    });
}

/// A piece of a body read out of quiche and handed on is charged, the 16 KiB it was read
/// into, until the next is asked for, as h2's credit pays for an HTTP/2 body's frame: once
/// read, nothing else pays for it (14 §8).
#[test]
fn a_piece_handed_on_is_charged_until_the_next_is_asked_for() {
    locally(piece_in_hand(false));
}

/// The same until the body is let go of without asking for more.
#[test]
fn a_piece_handed_on_is_charged_until_its_body_goes() {
    locally(piece_in_hand(true));
}

/// A core that reads one piece of a small body and holds it; when told, asks for the next,
/// or lets go of the body if `dropped`, and holds on; when told again, answers. The piece is
/// charged while it is held, and not once it is let go of, though the request goes on.
async fn piece_in_hand(dropped: bool) {
    let storage = Storage::new(LIMIT);
    let step = Rc::new(Cell::new(0));
    let gate = Rc::new(Notify::new());
    let (stepping, opening) = (Rc::clone(&step), Rc::clone(&gate));
    let server = serving_in(
        short(),
        Rc::clone(&storage),
        move |request: Request<RequestBody>, _interim| -> Answering {
            let (stepping, opening) = (Rc::clone(&stepping), Rc::clone(&opening));
            Box::pin(async move {
                let mut body = request.into_body();
                let frame = body.frame().await.unwrap().unwrap();
                assert_eq!(frame.into_data().unwrap().len(), 12);
                stepping.set(1);
                opening.notified().await;
                if dropped {
                    drop(body);
                } else {
                    assert!(body.frame().await.is_none());
                }
                stepping.set(2);
                opening.notified().await;
                Answered::Map(Response::new(Full::new(Bytes::from_static(b"read"))))
            })
        },
    )
    .await;
    let mut client = Client::connect(server.address, "a.test").await;
    let id = client.request(&post("/up"), false);
    client.body(id, b"a small body", true).await;
    client.until(|_| step.get() == 1).await;
    // A turn of the driver, which charges what the connection holds.
    client.for_a_while(Duration::from_millis(50)).await;
    let in_hand = storage.used();
    assert!(
        in_hand >= IncomingH3::PIECE,
        "{in_hand} charged for a piece in hand"
    );

    gate.notify_one();
    client.until(|_| step.get() == 2).await;
    client.for_a_while(Duration::from_millis(50)).await;
    // The request's task is charged until it ends; the piece no longer.
    let charged = storage.used();
    assert!(
        charged + IncomingH3::PIECE < in_hand + (4 << 10),
        "{charged} charged for a piece let go of, {in_hand} while it was in hand"
    );
    gate.notify_one();
    assert_eq!(body_of(&client.answer(id).await), "read");
}

/// A head that has come in part is charged as it comes: quiche holds its frame whole until
/// it has all come.
#[test]
fn a_head_that_has_come_in_part_is_charged() {
    locally(async {
        let storage = Storage::new(LIMIT);
        let server = serving_in(short(), Rc::clone(&storage), echo).await;
        let mut client = Client::connect(server.address, "a.test").await;
        client.for_a_while(Duration::from_millis(50)).await;
        let before = storage.used();
        // A HEADERS frame of 100 KiB, of which 50 KiB have come.
        let mut part = vec![0x01, 0x80, 0x01, 0x90, 0x00];
        part.extend(vec![0; 50 << 10]);
        assert_eq!(client.quic.stream_send(0, &part, false), Ok(part.len()));
        client.flush().await;
        client
            .until(|_| storage.used() >= before + (50 << 10))
            .await;
    });
}

/// A worker whose storage is full admits no new QUIC connection: its Initial is dropped, as
/// at the connection bound, and the client comes in once there is room (16 §6).
#[test]
fn a_full_worker_admits_no_new_connection() {
    locally(async {
        let storage = Storage::new(1 << 20);
        let server = serving_in(short(), Rc::clone(&storage), echo).await;
        let full = storage.reserve(1 << 20).unwrap();
        let mut client = Client::new(server.address, "a.test").await;
        client.for_a_while(Duration::from_millis(300)).await;
        assert!(!client.quic.is_established());
        assert_eq!(server.shared.connections.get(), 0);

        drop(full);
        client.until(|client| client.quic.is_established()).await;
    });
}

/// A connection that asks for nothing more is not closed while the worker's own answers take
/// its storage past the limit, as they may (14 §8): only more is refused there.
#[test]
fn a_connection_asking_nothing_more_is_kept_past_the_limit() {
    locally(async {
        let storage = Storage::with_provision(1 << 20, 1 << 20);
        let server = serving_in(short(), Rc::clone(&storage), echo).await;
        let mut client = Client::connect(server.address, "a.test").await;
        assert_eq!(
            body_of(&client.get("a.test", "/one").await),
            "GET /one 0 None"
        );
        client.for_a_while(Duration::from_millis(50)).await;
        let _answers = storage
            .reserve_answer((1 << 20) - storage.used() + 1)
            .unwrap();
        client.quic.send_ack_eliciting().unwrap();
        client.for_a_while(Duration::from_millis(100)).await;
        assert_eq!(client.closed_by_server(), None);
    });
}

/// A worker that runs out closes its QUIC connection holding the most, with
/// H3_EXCESSIVE_LOAD: the connection that asked for more goes on (16 §6). The one closed
/// keeps its charge until it has gone, for closing it frees nothing, and what quiche holds
/// for the one asking is charged past the limit meanwhile, so that the ledger never reads
/// less than is held; once the closed one has gone, its charge goes with it.
#[test]
fn a_worker_that_runs_out_closes_its_heaviest_connection() {
    locally(async {
        let limit = 1 << 20;
        let storage = Storage::new(limit);
        let exchanges = Exchanges::default();
        let server = serving_in(short(), Rc::clone(&storage), exchanges.core()).await;
        let mut heavy = Client::connect(server.address, "a.test").await;
        let mut light = Client::connect(server.address, "a.test").await;
        let id = heavy.request(&post("/heavy"), false);
        heavy.body(id, &vec![1; 700 << 10], false).await;
        let heavier = charged_its_upload(&mut heavy, &server).await;

        // Both driven, so that what the server's socket had no room for is sent again.
        let id = light.request(&post("/light"), false);
        light.body(id, &vec![1; 400 << 10], false).await;
        let started = tokio::time::Instant::now();
        while heavy.closed_by_server().is_none() {
            assert!(started.elapsed() < PATIENCE, "the heaviest was not closed");
            light.for_a_while(Duration::from_millis(20)).await;
            heavy.for_a_while(Duration::from_millis(20)).await;
        }
        assert_eq!(heavy.closed_by_server(), Some((true, code::EXCESSIVE_LOAD)));
        assert!(heavier.is_shed());
        let asking = server
            .conns()
            .into_iter()
            .find(|conn| !Rc::ptr_eq(conn, &heavier))
            .unwrap();
        let (closed, asked) = (heavier.charged(), asking.charged());
        assert!(closed >= 700 << 10, "{closed} charged once closed");
        assert!(
            storage.used() > limit && storage.used() >= closed + asked,
            "{} held, {closed} and {asked} charged",
            storage.used()
        );
        // Gone from the server: only this holds it, and its charge goes with it.
        let started = tokio::time::Instant::now();
        while Rc::strong_count(&heavier) > 1 {
            assert!(started.elapsed() < PATIENCE, "the closed one did not go");
            light.for_a_while(Duration::from_millis(20)).await;
        }
        let closed = heavier.charged();
        assert!(closed > 0, "let go of before it went");
        let before = storage.used();
        drop(heavier);
        assert_eq!(storage.used(), before - closed);
        light.for_a_while(Duration::from_millis(100)).await;
        assert_eq!(light.closed_by_server(), None);
        assert!(storage.used() <= limit);
        // The heavy one's request, the first taken, is told it was cut for the worker's
        // storage; the light one's is not (21 §3).
        let cut: Vec<_> = server
            .clients
            .borrow()
            .iter()
            .map(|c| c.was_cut())
            .collect();
        assert_eq!(cut, [Some(Cut::Exhausted), None]);
        assert_eq!(*server.closed.borrow(), [Cut::Exhausted]);
    });
}

/// The connection of `heavy`, its 700 KiB upload under way, once it is charged 700 KiB:
/// held here as well as by the server, so that it cannot go while it is looked at. Its own
/// charge is waited on, not the worker's, which holds the request's task too: a connection
/// short of it has the rest of its upload still to come, which closing it would cut off.
async fn charged_its_upload(heavy: &mut Client, server: &Server) -> Rc<Conn> {
    heavy
        .until(|_| {
            server
                .conns()
                .iter()
                .any(|conn| conn.charged() >= 700 << 10)
        })
        .await;
    server
        .conns()
        .into_iter()
        .max_by_key(|conn| conn.charged())
        .unwrap()
}

/// A worker of 1 MiB whose heaviest connection, holding 700 KiB, was closed for a light one
/// asking 400 KiB more, and whose driver has ended while the test still holds it: the light
/// client, its request stream still open, and the closed one.
async fn closed_and_still_held(server: &Server) -> (Client, u64, Rc<Conn>) {
    let mut heavy = Client::connect(server.address, "a.test").await;
    let mut light = Client::connect(server.address, "a.test").await;
    let id = heavy.request(&post("/heavy"), false);
    heavy.body(id, &vec![1; 700 << 10], false).await;
    let heavier = charged_its_upload(&mut heavy, server).await;
    let id = light.request(&post("/light"), false);
    light.body(id, &vec![1; 400 << 10], false).await;
    let started = tokio::time::Instant::now();
    while heavy.closed_by_server().is_none() {
        assert!(started.elapsed() < PATIENCE, "the heaviest was not closed");
        light.for_a_while(Duration::from_millis(20)).await;
        heavy.for_a_while(Duration::from_millis(20)).await;
    }
    assert!(heavier.is_shed());
    // Out of the table once its driver has ended.
    let started = tokio::time::Instant::now();
    while server.conns().iter().any(|conn| Rc::ptr_eq(conn, &heavier)) {
        assert!(
            started.elapsed() < PATIENCE,
            "the closed one's driver did not end"
        );
        light.for_a_while(Duration::from_millis(20)).await;
    }
    assert!(!server.shared.common.closing.get());
    assert!(heavier.charged() >= 700 << 10);
    (light, id, heavier)
}

/// What a connection closed to make room still holds once its driver has ended goes when
/// the last thing holding it lets go of it: a shortage that will cover closes nobody else
/// meanwhile (16 §6).
#[test]
fn a_shortage_the_closed_one_will_cover_closes_nobody() {
    locally(async {
        let limit = 1 << 20;
        let storage = Storage::new(limit);
        let server = serving_in(short(), Rc::clone(&storage), Exchanges::default().core()).await;
        let (mut light, id, heavier) = closed_and_still_held(&server).await;

        let before = storage.used();
        light.body(id, &vec![1; 64 << 10], false).await;
        light
            .until(|light| {
                light.closed_by_server().is_some() || storage.used() >= before + (64 << 10)
            })
            .await;
        light.for_a_while(Duration::from_millis(100)).await;
        assert_eq!(light.closed_by_server(), None);
        assert_eq!(*server.closed.borrow(), [Cut::Exhausted]);

        drop(heavier);
        assert!(storage.used() <= limit);
    });
}

/// A shortage past what a connection closed to make room still holds is one its going
/// will not cover: the next is closed for it (16 §6).
#[test]
fn a_shortage_past_what_the_closed_one_holds_closes_the_next() {
    locally(async {
        let storage = Storage::new(1 << 20);
        let server = serving_in(short(), Rc::clone(&storage), Exchanges::default().core()).await;
        let (mut light, id, heavier) = closed_and_still_held(&server).await;

        // Sent as far as quiche takes it until the server closes the connection, which it
        // does before all of it has come.
        let more = vec![1; 1 << 20];
        let mut sent = 0;
        let started = tokio::time::Instant::now();
        while light.closed_by_server().is_none() {
            assert!(started.elapsed() < PATIENCE, "nobody was closed");
            let h3 = light.h3.as_mut().unwrap();
            if let Ok(written) = h3.send_body(&mut light.quic, id, &more[sent..], false) {
                sent += written;
            }
            light.for_a_while(Duration::from_millis(20)).await;
        }
        assert_eq!(light.closed_by_server(), Some((true, code::EXCESSIVE_LOAD)));
        assert_eq!(*server.closed.borrow(), [Cut::Exhausted, Cut::Exhausted]);
        drop(heavier);
    });
}

/// Two connections, each with an upload of its size held in quiche, and what the server
/// holds of each, the heavier first.
async fn two_holding(
    server: &Server,
    storage: &Storage,
    sizes: [usize; 2],
) -> (Client, Client, Rc<Conn>, Rc<Conn>) {
    let mut first = Client::connect(server.address, "a.test").await;
    let mut second = Client::connect(server.address, "a.test").await;
    for (client, size) in [(&mut first, sizes[0]), (&mut second, sizes[1])] {
        let id = client.request(&post("/up"), false);
        client.body(id, &vec![1; size], false).await;
    }
    // Both driven, so that what the server's socket had no room for is sent again.
    let started = tokio::time::Instant::now();
    while storage.used() < sizes[0] + sizes[1] {
        assert!(started.elapsed() < PATIENCE, "the uploads never came");
        first.for_a_while(Duration::from_millis(20)).await;
        second.for_a_while(Duration::from_millis(20)).await;
    }
    let mut conns = server.conns();
    conns.sort_by_key(|conn| std::cmp::Reverse(conn.charged()));
    let lighter = conns.pop().unwrap();
    let heavier = conns.pop().unwrap();
    (first, second, heavier, lighter)
}

/// One at a time: a shortage closes the QUIC connection charged the most, and another
/// while it has not gone closes nobody else, so that a burst cannot close many before any
/// room is made. Once it has gone, nobody more is closed until the worker is found short
/// again (16 §6).
#[test]
fn a_shortage_while_one_is_closing_closes_nobody_else() {
    use crate::downstream::h3::connection::short_by;
    locally(async {
        let storage = Storage::new(4 << 20);
        let server = serving_in(short(), Rc::clone(&storage), Exchanges::default().core()).await;
        let (_first, mut second, heavier, lighter) =
            two_holding(&server, &storage, [500 << 10, 300 << 10]).await;
        let held = storage.used();
        short_by(&server.shared, 64 << 10);
        assert!(heavier.is_shed() && !lighter.is_shed());
        assert_eq!(storage.used(), held, "closing one counted as room made");
        short_by(&server.shared, 64 << 10);
        assert!(
            !lighter.is_shed(),
            "a second closed before the first had gone"
        );
        let started = tokio::time::Instant::now();
        while server.shared.common.closing.get() {
            assert!(started.elapsed() < PATIENCE, "the closed one did not go");
            second.for_a_while(Duration::from_millis(20)).await;
        }
        assert!(!lighter.is_shed(), "closed ahead of a shortage");
        // Short again: the next goes.
        short_by(&server.shared, 64 << 10);
        assert!(lighter.is_shed());
        assert_eq!(*server.closed.borrow(), [Cut::Exhausted, Cut::Exhausted]);
    });
}

/// How long a connection closed to make room keeps the worker from taking anyone is not its
/// client's to choose: it goes once its CONNECTION_CLOSE is sent, not after a closing period
/// of three PTOs, which a client that is slow to acknowledge makes as long as it likes
/// (16 §6).
#[test]
fn a_slow_client_closed_to_make_room_goes_at_once() {
    use crate::downstream::h3::connection::short_by;
    locally(async {
        let storage = Storage::new(4 << 20);
        let settings = Settings::default();
        // An upload is never read, so that quiche holds it.
        let server = serving_in(settings, storage, |request, interim| -> Answering {
            if request.method() == http::Method::POST {
                return Box::pin(std::future::pending());
            }
            Box::pin(echo(request, interim))
        })
        .await;
        let mut slow = Client::new(server.address, "a.test").await;
        // A second and a half to acknowledge the server's first flight: a PTO of some
        // seconds. Not two: the server sends its handshake again at two PTOs of its first
        // guess, 1.998 s, and an acknowledgement just after that is of the new packet, a
        // round trip of milliseconds.
        slow.flush().await;
        slow.hear_for(Duration::from_millis(1_500)).await;
        let mut slow = slow.speaking_h3().await;
        let id = slow.request(&post("/up"), false);
        slow.body(id, &vec![1; 64 << 10], false).await;
        slow.until(|_| server.conns().iter().any(|conn| conn.charged() > 0))
            .await;
        let rtt = server.connection(|state| state.quic.path_stats().next().unwrap().rtt);
        assert!(rtt > Duration::from_millis(700), "not slow: {rtt:?}");

        short_by(&server.shared, 1);
        assert!(server.shared.common.closing.get(), "nobody was closed");
        let closed = tokio::time::Instant::now();
        while server.shared.common.closing.get() || !server.conns().is_empty() {
            assert!(
                closed.elapsed() < Duration::from_secs(1),
                "still going, its client's round trip {rtt:?}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Told why all the same, and the worker takes the next.
        slow.until(|slow| slow.closed_by_server().is_some()).await;
        assert_eq!(slow.closed_by_server(), Some((true, code::EXCESSIVE_LOAD)));
        let mut next = Client::connect(server.address, "a.test").await;
        assert_eq!(next.get("a.test", "/").await.final_status(), Some("200"));
    });
}

/// Where no connection's charge, with the room left, could make the room the worker is
/// short of, the shortage is held elsewhere and nobody is closed; one that could is closed
/// (16 §6).
#[test]
fn nobody_is_closed_when_no_connection_could_make_the_room() {
    use crate::downstream::h3::connection::short_by;
    locally(async {
        let storage = Storage::new(4 << 20);
        let server = serving_in(short(), Rc::clone(&storage), Exchanges::default().core()).await;
        let (_first, _second, heavier, lighter) =
            two_holding(&server, &storage, [500 << 10, 300 << 10]).await;
        let _elsewhere = storage.reserve(storage.room() - 1000).unwrap();
        short_by(&server.shared, heavier.charged() + 1001);
        assert!(!heavier.is_shed() && !lighter.is_shed());
        assert!(!server.shared.common.closing.get());
        assert!(server.closed.borrow().is_empty());
        short_by(&server.shared, lighter.charged() + 1000);
        assert!(heavier.is_shed() && !lighter.is_shed());
    });
}

/// While a connection closed to make room has not gone, the worker is short: a new
/// connection's Initial is dropped, as at the connection bound, and a new request is
/// answered 503 with no task, rather than another connection closed. Once it has gone, both
/// are taken (16 §6).
#[test]
fn while_one_is_closing_no_connection_and_no_request_is_taken() {
    use crate::downstream::h3::connection::MADE;
    locally(async {
        let storage = Storage::new(LIMIT);
        let server = serving_in(short(), Rc::clone(&storage), echo).await;
        let mut client = Client::connect(server.address, "a.test").await;
        assert_eq!(client.get("a.test", "/").await.final_status(), Some("200"));
        // As the closing of a connection elsewhere on the worker leaves it.
        server.shared.common.closing.set(true);
        let made = MADE.get();
        let answer = client.get("a.test", "/").await;
        assert_eq!(answer.final_status(), Some("503"), "{answer:?}");
        assert_eq!(MADE.get(), made, "a task was made while one is closing");
        assert_eq!(
            *server.refused.borrow(),
            [Refusal::Exhausted { call: false }]
        );
        let mut newcomer = Client::new(server.address, "a.test").await;
        newcomer.for_a_while(Duration::from_millis(300)).await;
        assert!(!newcomer.quic.is_established());
        assert_eq!(server.shared.connections.get(), 1);

        server.shared.common.closing.set(false);
        newcomer.until(|client| client.quic.is_established()).await;
        let config = quiche::h3::Config::new().unwrap();
        newcomer.h3 =
            Some(quiche::h3::Connection::with_transport(&mut newcomer.quic, &config).unwrap());
        assert_eq!(
            newcomer.get("a.test", "/").await.final_status(),
            Some("200")
        );
    });
}

/// An upload that waits in quiche is read out a piece of 16 KiB at a time, however much of
/// it has come: what one read takes, and the credit it gives back, stay within a piece.
#[test]
fn an_upload_is_read_a_piece_at_a_time() {
    locally(async {
        let server = serving(short(), |mut request, _interim| -> Answering {
            Box::pin(async move {
                // Everything is in quiche by the time the first piece is read.
                tokio::time::sleep(Duration::from_millis(200)).await;
                let frame = request.body_mut().frame().await.unwrap().unwrap();
                let length = frame.into_data().unwrap().len();
                Answered::Map(Response::new(Full::new(Bytes::from(length.to_string()))))
            })
        })
        .await;
        let mut client = Client::connect(server.address, "a.test").await;
        let mut head = get("a.test", "/up");
        head[0].1 = "POST";
        let id = client.request(&head, false);
        client.body(id, &vec![42; 64 << 10], true).await;
        let answer = client.answer(id).await;
        assert_eq!(body_of(&answer), (16 << 10).to_string());
    });
}

/// The echo core, which also keeps what it would have said, for a stream reset before its
/// answer could go.
fn heard_echo(
    heard: &Rc<RefCell<Vec<String>>>,
) -> impl Fn(Request<RequestBody>, Interim) -> Answering + 'static {
    let heard = Rc::clone(heard);
    move |request, interim| {
        let heard = Rc::clone(&heard);
        Box::pin(async move {
            let said = echo(request, interim)
                .await
                .into_response()
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes();
            heard
                .borrow_mut()
                .push(String::from_utf8(said.to_vec()).unwrap());
            Answered::Map(Response::new(Full::new(said)))
        })
    }
}

/// A body is held to the length its head declared, both ways, an empty DATA frame that ends
/// the stream short of it included, and its trailers are held to the rules of a head: a
/// body that breaks either is malformed (RFC 9114 §4.1.2). The core's read fails, and the
/// stream is reset with H3_MESSAGE_ERROR, as HTTP/2's is with PROTOCOL_ERROR.
#[test]
fn a_body_that_is_not_the_length_declared_fails() {
    locally(async {
        let heard = Rc::new(RefCell::new(Vec::new()));
        let server = serving(short(), heard_echo(&heard)).await;
        let mut client = Client::connect(server.address, "a.test").await;
        // The length declared, the bytes sent, and the trailers after them.
        type Case = (&'static str, usize, &'static [(&'static str, &'static str)]);
        let cases: [Case; 4] = [
            ("10", 11, &[]),
            ("10", 9, &[]),
            ("10", 0, &[]),
            ("1", 1, &[("connection", "close")]),
        ];
        for (at, (declared, sent, trailers)) in cases.into_iter().enumerate() {
            let mut head = get("a.test", "/up");
            head[0].1 = "POST";
            head.push(("content-length", declared));
            let id = client.request(&head, false);
            client.body(id, &vec![1; sent], trailers.is_empty()).await;
            if !trailers.is_empty() {
                client.trailers(id, trailers).await;
            }
            let answer = client.answer(id).await;
            let case = format!("{declared} declared, {sent} sent, trailers {trailers:?}");
            assert_eq!(answer.reset, Some(code::MESSAGE_ERROR), "{case}");
            client.until(|_| heard.borrow().len() > at).await;
            let said = heard.borrow()[at].clone();
            assert!(said.starts_with("invalid:"), "{case}: {said}");
        }
    });
}

/// A request whose head ends the stream while its `Content-Length` declares a body is
/// malformed (RFC 9114 §4.1.2): reset with H3_MESSAGE_ERROR before the core sees it, as
/// HTTP/2 resets one, and the connection goes on. A length of 0 declares none.
#[test]
fn a_request_whose_head_ends_it_but_declares_a_body_is_reset() {
    locally(async {
        let asked = Rc::new(Cell::new(0));
        let counting = Rc::clone(&asked);
        let server = serving(short(), move |request, interim| {
            counting.set(counting.get() + 1);
            echo(request, interim)
        })
        .await;
        let mut client = Client::connect(server.address, "a.test").await;
        let mut head = get("a.test", "/up");
        head[0].1 = "POST";
        head.push(("content-length", "10"));
        let id = client.request(&head, true);
        let answer = client.answer(id).await;
        assert_eq!(answer.reset, Some(code::MESSAGE_ERROR));
        assert!(answer.heads.is_empty());
        assert_eq!(asked.get(), 0, "the core was asked");

        head.last_mut().unwrap().1 = "0";
        let id = client.request(&head, true);
        assert_eq!(body_of(&client.answer(id).await), "POST /up 0 None");
    });
}

/// A head merely past the limit is answered 431, and the connection goes on; a malformed
/// one is reset, and the connection goes on.
#[test]
fn a_head_too_large_is_answered_431_and_a_malformed_one_reset() {
    locally(async {
        let server = serving(short(), echo).await;
        let mut client = Client::connect(server.address, "a.test").await;
        let large = "v".repeat(100 << 10);
        let mut head = get("a.test", "/big");
        head.push(("x-large", &large));
        let id = client.request(&head, true);
        let answer = client.answer(id).await;
        assert_eq!(answer.final_status(), Some("431"));

        // A field only a connection has, which HTTP/3 carries in no message (RFC 9114 §4.2).
        let mut head = get("a.test", "/connection");
        head.push(("connection", "close"));
        let id = client.request(&head, true);
        let answer = client.answer(id).await;
        assert_eq!(answer.reset, Some(code::MESSAGE_ERROR));
        assert!(answer.heads.is_empty());

        let answer = client.get("a.test", "/after").await;
        assert_eq!(body_of(&answer), "GET /after 0 None");
    });
}

/// A client that resets its request before it is answered takes the request's exchange
/// with it: the core's future is dropped where it stands.
#[test]
fn a_request_the_client_resets_is_let_go_of() {
    locally(async {
        let dropped = Rc::new(Cell::new(false));
        let seen = Rc::clone(&dropped);
        let server = serving(short(), move |_request, _interim| -> Answering {
            struct Flag(Rc<Cell<bool>>);
            impl Drop for Flag {
                fn drop(&mut self) {
                    self.0.set(true);
                }
            }
            let flag = Flag(Rc::clone(&seen));
            Box::pin(async move {
                let _flag = flag;
                std::future::pending::<()>().await;
                unreachable!()
            })
        })
        .await;
        let mut client = Client::connect(server.address, "a.test").await;
        let id = client.request(&get("a.test", "/never"), false);
        client.for_a_while(Duration::from_millis(100)).await;
        assert!(!dropped.get());
        client
            .quic
            .stream_shutdown(id, quiche::Shutdown::Write, code::REQUEST_CANCELLED)
            .unwrap();
        client
            .quic
            .stream_shutdown(id, quiche::Shutdown::Read, code::REQUEST_CANCELLED)
            .unwrap();
        client.for_a_while(Duration::from_millis(200)).await;
        assert!(dropped.get(), "the exchange outlived its request");
    });
}

/// A rapid reset (CVE-2023-44487): requests asked and given up at once, each let settle so
/// that the server gives the stream back. Once the connection has had its judged number of
/// requests, half or more of them given up before their answer's head, it is closed with
/// H3_EXCESSIVE_LOAD, as HTTP/2 closes one with ENHANCE_YOUR_CALM (15 §3).
#[test]
fn a_rapid_reset_is_cut_off_by_its_share_of_early_resets() {
    locally(async {
        let settings = Settings {
            reset_judged_after: 50,
            ..short()
        };
        let exchanges = Exchanges::default();
        let server = serving(settings, exchanges.core()).await;
        let mut client = Client::connect(server.address, "a.test").await;
        let mut cut_off = None;
        for asked in 1..=100 {
            client
                .until(|client| {
                    client.quic.peer_streams_left_bidi() > 0 || client.closed_by_server().is_some()
                })
                .await;
            if client.closed_by_server().is_some() {
                cut_off = Some(asked - 1);
                break;
            }
            let id = client.request(&get("a.test", "/held"), false);
            client.until(|_| exchanges.started.get() == asked).await;
            for side in [quiche::Shutdown::Write, quiche::Shutdown::Read] {
                client
                    .quic
                    .stream_shutdown(id, side, code::REQUEST_CANCELLED)
                    .unwrap();
            }
            client.for_a_while(Duration::from_millis(5)).await;
        }
        let asked = cut_off.expect("never cut off");
        assert!((50..=55).contains(&asked), "cut off after {asked} requests");
        assert_eq!(
            client.closed_by_server(),
            Some((true, code::EXCESSIVE_LOAD))
        );
        // What was under way is told it was cut for its client's resets (21 §3).
        let last = server
            .clients
            .borrow()
            .last()
            .map(|client| client.was_cut());
        assert_eq!(last, Some(Some(Cut::TooManyResets)));
        assert_eq!(*server.closed.borrow(), [Cut::TooManyResets]);
    });
}

/// A request still under way when the drain's time is up is cut off with its connection,
/// and told so: its record says the gateway drained it, not that its client left (21 §3).
#[test]
fn a_request_cut_at_the_drain_bound_is_told_it_was_drained() {
    locally(async {
        let exchanges = Exchanges::default();
        let server = serving(short(), exchanges.core()).await;
        let mut client = Client::connect(server.address, "a.test").await;
        let _id = client.request(&get("a.test", "/held"), true);
        client.until(|_| exchanges.alive.get() == 1).await;
        server.drain.start();
        client
            .until(|client| client.quic.is_closed() || client.quic.is_draining())
            .await;
        let cut: Vec<_> = server
            .clients
            .borrow()
            .iter()
            .map(|c| c.was_cut())
            .collect();
        assert_eq!(cut, [Some(Cut::Drained)]);
        assert_eq!(*server.closed.borrow(), [Cut::Drained]);
    });
}

/// A connection drained with nothing left under way is not cut: it went in order.
#[test]
fn a_connection_drained_in_order_is_not_told_it_was_cut() {
    locally(async {
        let server = serving(short(), echo).await;
        let mut client = Client::connect(server.address, "a.test").await;
        client.get("a.test", "/").await;
        server.drain.start();
        client
            .until(|client| client.quic.is_closed() || client.quic.is_draining())
            .await;
        let cut: Vec<_> = server
            .clients
            .borrow()
            .iter()
            .map(|c| c.was_cut())
            .collect();
        assert_eq!(cut, [None]);
        assert!(server.closed.borrow().is_empty());
    });
}

/// Half given up early is enough: a client that has every other request answered, and gives
/// up the rest, is closed once it has had the judged number.
#[test]
fn half_the_requests_given_up_early_is_a_rapid_reset() {
    locally(async {
        let settings = Settings {
            reset_judged_after: 50,
            ..short()
        };
        let server = serving(settings, |request, interim| -> Answering {
            if request.uri().path() == "/held" {
                return Box::pin(std::future::pending());
            }
            echo(request, interim)
        })
        .await;
        let mut client = Client::connect(server.address, "a.test").await;
        for asked in 1..=50 {
            if asked % 2 == 1 {
                client.get("a.test", "/").await;
                continue;
            }
            let id = client.request(&get("a.test", "/held"), true);
            client.for_a_while(Duration::from_millis(5)).await;
            client
                .quic
                .stream_shutdown(id, quiche::Shutdown::Read, code::REQUEST_CANCELLED)
                .unwrap();
        }
        client
            .until(|client| client.closed_by_server().is_some())
            .await;
        assert_eq!(
            client.closed_by_server(),
            Some((true, code::EXCESSIVE_LOAD))
        );
    });
}

/// A request the client stopped before the server had seen its head is given up all the
/// same: its exchange goes, and it counts towards a rapid reset. quiche tells of a stop
/// once, and here before the stream has a task to tell: the stop came with the head, or
/// the head's packet was lost and sent again after it. By the time the head is read,
/// quiche has let go of a stream the head ended, both its sides done, and still holds one
/// whose body is to follow.
#[test]
fn a_request_stopped_before_its_head_was_seen_is_given_up() {
    for (ended, head_lost) in [(true, false), (true, true), (false, true)] {
        locally(stopped_before_its_head(ended, head_lost));
    }
}

/// The client stops a request whose head `ended` the stream or had a body to follow: in
/// the same flush as the head, or after the head's packet was lost, which then goes again.
async fn stopped_before_its_head(ended: bool, head_lost: bool) {
    // The server's own deadlines, not the tests' short ones: a lost head goes again at the
    // client's loss timer, which a loaded machine stretches past a short first-request one.
    let settings = Settings {
        reset_judged_after: 1,
        ..Settings::default()
    };
    let exchanges = Exchanges::default();
    let server = serving(settings, exchanges.core()).await;
    let mut client = Client::connect(server.address, "a.test").await;
    let lost = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let method = if ended { "GET" } else { "POST" };
    let head = [
        (":method", method),
        (":scheme", "https"),
        (":authority", "a.test"),
        (":path", "/"),
    ];
    let id = client.request(&head, ended);
    if head_lost {
        client.send_to = Some(lost.local_addr().unwrap());
        client.flush().await;
        client.send_to = None;
    }
    client
        .quic
        .stream_shutdown(id, quiche::Shutdown::Read, code::REQUEST_CANCELLED)
        .unwrap();
    client
        .until(|client| client.closed_by_server().is_some())
        .await;
    let case = format!("ended: {ended}, head lost: {head_lost}");
    assert_eq!(
        client.closed_by_server(),
        Some((true, code::EXCESSIVE_LOAD)),
        "{case}"
    );
    assert_eq!(exchanges.alive.get(), 0, "the exchange went on; {case}");
}

/// A request given up while its answer's head waits for room to be sent is given up early
/// too: a client that grants an answer no room and then cancels is judged as one that
/// cancels at once.
#[test]
fn a_request_given_up_before_its_head_had_room_counts_as_early() {
    locally(async {
        let settings = Settings {
            reset_judged_after: 10,
            ..short()
        };
        let server = serving(settings, echo).await;
        let mut client = Client::connect_with(server.address, "a.test", |config| {
            // No room on the streams it opens for any answer.
            config.set_initial_max_stream_data_bidi_local(0);
        })
        .await;
        for _ in 0..10 {
            let id = client.request(&get("a.test", "/"), true);
            client.for_a_while(Duration::from_millis(20)).await;
            assert!(!client.answers.contains_key(&id), "the head went");
            client
                .quic
                .stream_shutdown(id, quiche::Shutdown::Read, code::REQUEST_CANCELLED)
                .unwrap();
        }
        client
            .until(|client| client.closed_by_server().is_some())
            .await;
        assert_eq!(
            client.closed_by_server(),
            Some((true, code::EXCESSIVE_LOAD))
        );
    });
}

/// An answer the server gives up, its head given no room for the stream's idle bound, is not
/// given up by the client, and does not count towards the rule.
#[test]
fn an_answer_the_server_gives_up_is_not_counted_against_the_client() {
    locally(async {
        let settings = Settings {
            reset_judged_after: 2,
            ..short()
        };
        let server = serving(settings, echo).await;
        let mut client = Client::connect_with(server.address, "a.test", |config| {
            config.set_initial_max_stream_data_bidi_local(0);
        })
        .await;
        let ids = [
            client.request(&get("a.test", "/"), true),
            client.request(&get("a.test", "/"), true),
        ];
        client
            .until(|client| {
                ids.iter().all(|id| {
                    client
                        .answers
                        .get(id)
                        .is_some_and(|answer| answer.reset.is_some())
                })
            })
            .await;
        client.for_a_while(Duration::from_millis(100)).await;
        assert_ne!(
            client.closed_by_server(),
            Some((true, code::EXCESSIVE_LOAD))
        );
    });
}

/// Resets a client provokes are bounded, as h2's `max_local_error_reset_streams` bounds them
/// over HTTP/2 (15 §3, "Resets we are made to send"). A request whose whole body reaches the
/// core and whose trailers then break a head's rules is malformed (RFC 9114 §4.1.2): the server
/// resets it with H3_MESSAGE_ERROR and the client gets its stream back, having had its request
/// acted on. A client that does so again and again is closed in the end with
/// H3_EXCESSIVE_LOAD, as HTTP/2 closes one with ENHANCE_YOUR_CALM (review A05-01).
#[test]
fn resets_a_client_provokes_are_bounded() {
    locally(async {
        // Requests whose whole body the core read before the stream failed under it.
        let whole = Rc::new(Cell::new(0_usize));
        let seen = Rc::clone(&whole);
        let server = serving(
            Settings::default(),
            move |request: Request<RequestBody>, _interim| -> Answering {
                let seen = Rc::clone(&seen);
                Box::pin(async move {
                    let mut body = std::pin::pin!(request.into_body());
                    let mut read = 0;
                    while let Some(Ok(frame)) = body.as_mut().frame().await {
                        if let Ok(data) = frame.into_data() {
                            read += data.len();
                        }
                    }
                    if read == 1 {
                        seen.set(seen.get() + 1);
                    }
                    Answered::Map(Response::new(Full::new(Bytes::new())))
                })
            },
        )
        .await;
        let mut client = Client::connect(server.address, "a.test").await;
        // Past HTTP/2's bound of 1,024 and the rapid-reset rule's 500.
        const PROVOKED: usize = 1_100;
        let mut cut_off = None;
        for provoked in 0..PROVOKED {
            client
                .until(|client| {
                    client.quic.peer_streams_left_bidi() > 0 || client.closed_by_server().is_some()
                })
                .await;
            if client.closed_by_server().is_some() {
                cut_off = Some(provoked);
                break;
            }
            let mut head = get("a.test", "/up");
            head[0].1 = "POST";
            head.push(("content-length", "1"));
            let id = client.request(&head, false);
            client.body(id, &[1], false).await;
            // A field only a connection has, which a trailer section may not carry either.
            client.trailers(id, &[("connection", "close")]).await;
            client
                .until(|client| {
                    client
                        .answers
                        .get(&id)
                        .is_some_and(|answer| answer.reset.is_some() || answer.finished)
                        || client.closed_by_server().is_some()
                })
                .await;
            if let Some(answer) = client.answers.remove(&id) {
                assert_eq!(
                    answer.reset,
                    Some(code::MESSAGE_ERROR),
                    "request {provoked}"
                );
            }
        }
        assert!(
            cut_off.is_some(),
            "{PROVOKED} resets provoked, {} of them after the core had the whole body, and the \
             connection is still open",
            whole.get()
        );
        assert_eq!(
            client.closed_by_server(),
            Some((true, code::EXCESSIVE_LOAD))
        );
    });
}

/// The ways a client can have its request refused for its own error.
#[derive(Clone, Copy, Debug)]
enum Provoked {
    /// A field only a connection has, which HTTP/3 carries in no message (RFC 9114 §4.2).
    Head,
    /// A head that ends the stream, declaring a body.
    EndedShort,
    /// A head between the 64 KiB limit and 128 KiB, answered 431: h2 counts that answer
    /// over HTTP/2, the stream reset after it.
    TooLarge,
    /// A body longer than its `Content-Length`.
    BodyLong,
    /// A body shorter than its `Content-Length`.
    BodyShort,
    /// Trailers that break a head's rules.
    Trailers,
}

impl Provoked {
    const ALL: [Self; 6] = [
        Self::Head,
        Self::EndedShort,
        Self::TooLarge,
        Self::BodyLong,
        Self::BodyShort,
        Self::Trailers,
    ];
}

/// Sends a request that the server refuses `how`, and sees it refused so, unless the
/// connection closes first.
async fn provoke(client: &mut Client, how: Provoked) {
    let large = "v".repeat(100 << 10);
    let mut head = get("a.test", "/up");
    head[0].1 = "POST";
    match how {
        Provoked::Head => head.push(("connection", "close")),
        Provoked::TooLarge => head.push(("x-large", &large)),
        Provoked::BodyShort => head.push(("content-length", "2")),
        _ => head.push(("content-length", "1")),
    }
    let ended = matches!(
        how,
        Provoked::Head | Provoked::EndedShort | Provoked::TooLarge
    );
    let id = client.request(&head, ended);
    match how {
        Provoked::BodyLong => client.body(id, &[1, 2], true).await,
        Provoked::BodyShort => client.body(id, &[1], true).await,
        Provoked::Trailers => {
            client.body(id, &[1], false).await;
            client.trailers(id, &[("connection", "close")]).await;
        }
        _ => {}
    }
    client
        .until(|client| {
            client
                .answers
                .get(&id)
                .is_some_and(|answer| answer.reset.is_some() || answer.finished)
                || client.closed_by_server().is_some()
        })
        .await;
    if let Some(answer) = client.answers.remove(&id) {
        match how {
            Provoked::TooLarge => assert_eq!(answer.final_status(), Some("431")),
            _ => assert_eq!(answer.reset, Some(code::MESSAGE_ERROR), "{how:?}"),
        }
    }
}

/// Each way a client can have its request refused counts towards the bound: up to it the
/// connection carries on and serves, and one past it, it is closed.
#[test]
fn every_request_refused_for_the_clients_error_counts_towards_the_bound() {
    locally(async {
        const MOST: u64 = 3;
        let settings = Settings {
            provoked_resets: MOST,
            ..short()
        };
        let server = serving(settings, echo).await;
        for how in Provoked::ALL {
            let mut client = Client::connect(server.address, "a.test").await;
            for _ in 0..MOST {
                provoke(&mut client, how).await;
            }
            let answer = client.get("a.test", "/after").await;
            assert_eq!(body_of(&answer), "GET /after 0 None", "{how:?}");
            assert_eq!(client.closed_by_server(), None, "{how:?}");
            provoke(&mut client, how).await;
            client
                .until(|client| client.closed_by_server().is_some())
                .await;
            assert_eq!(
                client.closed_by_server(),
                Some((true, code::EXCESSIVE_LOAD)),
                "{how:?}"
            );
        }
    });
}

/// A request rejected because it came after the GOAWAY is no fault of the client's, which
/// may have sent it before the GOAWAY reached it (RFC 9114 §5.2), and is not counted.
#[test]
fn a_request_rejected_after_the_goaway_is_not_counted() {
    locally(async {
        let settings = Settings {
            provoked_resets: 0,
            ..short()
        };
        let server = serving(settings, echo).await;
        let mut client = Client::connect(server.address, "a.test").await;
        // Seen, so that the GOAWAY names a stream past it; held open, so that the
        // connection waits for it before it closes.
        let held = client.request(&get("a.test", "/held"), false);
        client.for_a_while(Duration::from_millis(50)).await;
        // Sent before the GOAWAY has reached the client, whose quiche would send nothing new
        // after it, and seen by the server after it has sent the GOAWAY.
        server.drain.start();
        let rejected = client.request(&get("a.test", "/late"), true);
        let answer = client.answer(rejected).await;
        assert_eq!(client.goaway, Some(4));
        assert_eq!(answer.reset, Some(code::REQUEST_REJECTED));
        client.for_a_while(Duration::from_millis(50)).await;
        assert_eq!(client.closed_by_server(), None);
        client.body(held, &[], true).await;
        let answer = client.answer(held).await;
        assert_eq!(body_of(&answer), "GET /held 0 None");
    });
}

/// A client that gives up a request now and then — one in ten — is nowhere near the rule,
/// and keeps its connection.
#[test]
fn a_client_that_cancels_now_and_then_keeps_its_connection() {
    locally(async {
        let settings = Settings {
            reset_judged_after: 50,
            ..short()
        };
        let server = serving(settings, |request, interim| -> Answering {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                echo(request, interim).await
            })
        })
        .await;
        let mut client = Client::connect(server.address, "a.test").await;
        for asked in 0..100 {
            let id = client.request(&get("a.test", "/"), true);
            if asked % 10 == 0 {
                client.flush().await;
                client
                    .quic
                    .stream_shutdown(id, quiche::Shutdown::Read, code::REQUEST_CANCELLED)
                    .unwrap();
                client.for_a_while(Duration::from_millis(5)).await;
            } else {
                client.answer(id).await;
            }
        }
        assert_eq!(client.closed_by_server(), None);
    });
}

/// A client that stops reading an answer takes its exchange with it, whether or not its
/// request was whole (RFC 9114 §4.1.1): nothing waits on an upstream for an answer nobody
/// wants. quiche answers the STOP_SENDING with a RESET_STREAM of its own, with the client's
/// code, and the server sends no second one.
#[test]
fn an_answer_the_client_stops_reading_is_given_up() {
    locally(async {
        let exchanges = Exchanges::default();
        let server = serving(short(), exchanges.core()).await;
        let mut client = Client::connect(server.address, "a.test").await;
        for (asked, ended) in [(1, true), (2, false)] {
            let id = client.request(&get("a.test", "/never"), ended);
            client.until(|_| exchanges.started.get() == asked).await;
            let resets = server.stats().reset_stream_count_local;
            client
                .quic
                .stream_shutdown(id, quiche::Shutdown::Read, code::REQUEST_CANCELLED)
                .unwrap();
            client.until(|_| exchanges.alive.get() == 0).await;
            assert_eq!(
                server.stats().reset_stream_count_local,
                resets + 1,
                "request ended: {ended}"
            );
        }
    });
}

/// However often a client asks and then stops reading, it holds no more exchanges at once
/// than it has streams. quiche gives a stopped stream's credit back once its RESET_STREAM is
/// acknowledged, so the exchange has to go with it, or the stream bound bounds nothing.
#[test]
fn a_client_that_asks_and_stops_again_and_again_holds_no_more_than_its_streams() {
    locally(async {
        let settings = Settings {
            streams: 4,
            ..short()
        };
        let exchanges = Exchanges::default();
        let server = serving(settings, exchanges.core()).await;
        let mut client = Client::connect(server.address, "a.test").await;
        let asks = 3 * usize::try_from(settings.streams).unwrap();
        for asked in 1..=asks {
            client
                .until(|client| client.quic.peer_streams_left_bidi() > 0)
                .await;
            let id = client.request(&get("a.test", "/never"), true);
            client.until(|_| exchanges.started.get() == asked).await;
            client
                .quic
                .stream_shutdown(id, quiche::Shutdown::Read, code::REQUEST_CANCELLED)
                .unwrap();
        }
        assert!(
            exchanges.most.get() <= usize::try_from(settings.streams).unwrap(),
            "{} exchanges at once",
            exchanges.most.get()
        );
        client.until(|_| exchanges.alive.get() == 0).await;
    });
}

/// A client that resets its request has the answer's side of the stream reset too, so that
/// the stream ends both ways (RFC 9114 §4.1.1) and its credit comes back: however often it
/// does so, it is never left without a stream.
#[test]
fn a_request_the_client_resets_has_its_answer_reset_too() {
    locally(async {
        let settings = Settings {
            streams: 4,
            ..short()
        };
        let exchanges = Exchanges::default();
        let server = serving(settings, exchanges.core()).await;
        let mut client = Client::connect(server.address, "a.test").await;
        let asks = 3 * usize::try_from(settings.streams).unwrap();
        for asked in 1..=asks {
            client
                .until(|client| client.quic.peer_streams_left_bidi() > 0)
                .await;
            let id = client.request(&get("a.test", "/never"), false);
            client.until(|_| exchanges.started.get() == asked).await;
            client
                .quic
                .stream_shutdown(id, quiche::Shutdown::Write, code::REQUEST_CANCELLED)
                .unwrap();
            let answer = client.answer(id).await;
            assert_eq!(answer.reset, Some(code::REQUEST_CANCELLED));
        }
        assert_eq!(exchanges.alive.get(), 0);
    });
}

/// An answer the core gives without reading the upload, whole before its request is, ends
/// the stream's sending side as any answer does and is not reset with the rest: only
/// reading stops (RFC 9114 §4.1).
#[test]
fn an_answer_whole_before_its_upload_arrives_whole() {
    locally(async {
        const SIZE: usize = 100 << 10;
        let server = serving(short(), |_request, _interim| -> Answering {
            Box::pin(
                async move { Answered::Map(Response::new(Full::new(Bytes::from(vec![7; SIZE])))) },
            )
        })
        .await;
        let mut client = Client::connect(server.address, "a.test").await;
        let mut head = get("a.test", "/up");
        head[0].1 = "POST";
        let id = client.request(&head, false);
        client.body(id, &[1; 1_000], false).await;
        let answer = client.answer(id).await;
        assert_eq!(answer.reset, None);
        assert_eq!(answer.body.len(), SIZE);
    });
}

/// Answers whole before their uploads give their streams back once the client has ended its
/// side, however many there are: a client of four streams is not left without one.
#[test]
fn answers_whole_before_their_uploads_give_their_streams_back() {
    locally(async {
        let settings = Settings {
            streams: 4,
            ..short()
        };
        let server = serving(settings, |_request, _interim| -> Answering {
            Box::pin(async { Answered::Map(Response::new(Full::new(Bytes::from("early")))) })
        })
        .await;
        let mut client = Client::connect(server.address, "a.test").await;
        let mut head = get("a.test", "/up");
        head[0].1 = "POST";
        for _ in 0..3 * settings.streams {
            client
                .until(|client| client.quic.peer_streams_left_bidi() > 0)
                .await;
            let id = client.request(&head, false);
            client.body(id, &[1; 1_000], false).await;
            assert_eq!(body_of(&client.answer(id).await), "early");
        }
    });
}

/// A connection that sends no request is closed at its first-request deadline.
#[test]
fn a_connection_without_a_request_is_closed_at_its_deadline() {
    locally(async {
        let settings = short();
        let server = serving(settings, echo).await;
        let mut client = Client::connect(server.address, "a.test").await;
        let started = tokio::time::Instant::now();
        client
            .until(|client| client.quic.is_closed() || client.quic.is_draining())
            .await;
        let took = started.elapsed();
        assert!(took <= settings.first_request + SLACK, "{took:?}");
        assert_eq!(client.closed_by_server(), Some((true, code::NO_ERROR)));
    });
}

/// The time to the first request counts from the handshake's end, not from the first
/// packet: a handshake slowed by loss leaves the request all of its time (16 §6).
#[test]
fn the_first_request_clock_starts_when_the_handshake_ends() {
    locally(async {
        let settings = Settings {
            handshake: Duration::from_millis(2_000),
            ..short()
        };
        let server = serving(settings, echo).await;
        let mut client = Client::new(server.address, "a.test").await;
        client.flush().await;
        // The handshake takes longer than the first request is given.
        tokio::time::sleep(settings.first_request + Duration::from_millis(200)).await;
        client.until(|client| client.quic.is_established()).await;
        let config = quiche::h3::Config::new().unwrap();
        client.h3 =
            Some(quiche::h3::Connection::with_transport(&mut client.quic, &config).unwrap());
        tokio::time::sleep(settings.first_request / 2).await;
        let answer = client.get("a.test", "/late").await;
        assert_eq!(body_of(&answer), "GET /late 0 None");
    });
}

/// A client that does not finish its handshake is closed at the handshake's bound, however
/// long the first request is given after it.
#[test]
fn a_handshake_not_finished_in_time_is_closed() {
    locally(async {
        let settings = Settings {
            handshake: Duration::from_millis(800),
            first_request: Duration::from_millis(3_000),
            ..short()
        };
        let server = serving(settings, echo).await;
        let mut client = Client::new(server.address, "a.test").await;
        client.flush().await;
        let started = tokio::time::Instant::now();
        while client.closed_by_server().is_none() {
            assert!(
                started.elapsed() < settings.first_request,
                "not closed at the handshake's bound"
            );
            client.hear_for(Duration::from_millis(20)).await;
        }
        let took = started.elapsed();
        assert!(
            took >= settings.handshake - Duration::from_millis(50),
            "{took:?}"
        );
        assert!(took <= settings.handshake + SLACK, "{took:?}");
    });
}

/// A connection with no request open for its keep-alive time is told to go and closed.
#[test]
fn an_idle_connection_is_told_to_go_at_its_keep_alive_deadline() {
    locally(async {
        let settings = short();
        let server = serving(settings, echo).await;
        let mut client = Client::connect(server.address, "a.test").await;
        client.get("a.test", "/").await;
        let started = tokio::time::Instant::now();
        client
            .until(|client| client.quic.is_closed() || client.quic.is_draining())
            .await;
        let took = started.elapsed();
        assert!(
            took >= settings.keep_alive - Duration::from_millis(50),
            "{took:?}"
        );
        assert!(took <= settings.keep_alive + SLACK, "{took:?}");
        assert_eq!(client.goaway, Some(4));
        assert_eq!(client.closed_by_server(), Some((true, code::NO_ERROR)));
        // Nothing was under way to be cut off.
        assert!(server.closed.borrow().is_empty());
        let cut: Vec<_> = server
            .clients
            .borrow()
            .iter()
            .map(|c| c.was_cut())
            .collect();
        assert_eq!(cut, [None]);
    });
}

/// Settings whose QUIC idle timeout is short enough to outlast on real time, and whose
/// keep-alive is not: what ends a quiet connection here is the transport's timer.
fn idling() -> Settings {
    Settings {
        idle_timeout: Duration::from_millis(300),
        keep_alive: Duration::from_secs(30),
        stream_idle: Duration::from_secs(30),
        ..short()
    }
}

/// Waits, without driving any client, until the server holds no connection; panics if it
/// still does after `within`.
async fn let_go_within(server: &Server, within: Duration) {
    let until = tokio::time::Instant::now() + within;
    while !server.shared.table.borrow().is_empty() {
        assert!(
            tokio::time::Instant::now() < until,
            "the connection was not let go"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A connection with a request open is not idle, as an HTTP/2 one is not (15 §3): while
/// the request waits on its upstream with nothing sent either way, the server keeps the
/// transport's idle timer from ending it, for a client that sends nothing of its own
/// (16 §6; review A12-02, A07-01).
#[test]
fn a_connection_with_a_request_open_is_kept_past_its_idle_timeout() {
    locally(async {
        let server = serving(idling(), |request, interim| {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(1_200)).await;
                echo(request, interim).await
            })
        })
        .await;
        // It advertises no idle timeout, and so never sends a PING of its own.
        let mut client = Client::connect_with(server.address, "a.test", |config| {
            config.set_max_idle_timeout(0);
        })
        .await;
        let id = client.request(&get("a.test", "/slow"), true);
        let answer = client.answer(id).await;
        assert_eq!(body_of(&answer), "GET /slow 0 None");
        assert!(!client.quic.is_closed());
    });
}

/// A client that vanishes while its request is open is still let go: what keeps the
/// connection is the client answering, and one that answers nothing leaves the
/// transport's idle timer to run out.
#[test]
fn a_vanished_client_is_let_go_with_its_request_open() {
    locally(async {
        let exchanges = Exchanges::default();
        let server = serving(idling(), exchanges.core()).await;
        let mut client = Client::connect_with(server.address, "a.test", |config| {
            config.set_max_idle_timeout(0);
        })
        .await;
        let _id = client.request(&get("a.test", "/stalled"), true);
        client.for_a_while(Duration::from_millis(100)).await;
        assert_eq!(exchanges.alive.get(), 1);
        let_go_within(&server, Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
        assert_eq!(exchanges.alive.get(), 0, "its exchange outlived it");
    });
}

/// With nothing open, a quiet connection is not kept: it ends at the transport's idle
/// timeout, however willing its client is to answer.
#[test]
fn a_quiet_connection_with_nothing_open_is_not_kept() {
    locally(async {
        let server = serving(idling(), echo).await;
        let mut client = Client::connect_with(server.address, "a.test", |config| {
            config.set_max_idle_timeout(0);
        })
        .await;
        client.get("a.test", "/").await;
        client.for_a_while(Duration::from_millis(1_200)).await;
        assert!(
            server.shared.table.borrow().is_empty(),
            "a connection with nothing open was kept past its idle timeout"
        );
    });
}

/// Draining, a connection is told which requests were not seen, finishes those that were,
/// and closes; the listener takes no new connection meanwhile.
#[test]
fn a_draining_connection_finishes_its_requests_then_closes() {
    locally(async {
        let gate = Rc::new(tokio::sync::Notify::new());
        let opening = Rc::clone(&gate);
        let server = serving(short(), move |request, interim| {
            let gate = Rc::clone(&opening);
            Box::pin(async move {
                gate.notified().await;
                echo(request, interim).await
            })
        })
        .await;
        let mut client = Client::connect(server.address, "a.test").await;
        let id = client.request(&get("a.test", "/slow"), true);
        client.for_a_while(Duration::from_millis(100)).await;
        server.drain.start();
        client.until(|client| client.goaway.is_some()).await;
        assert_eq!(client.goaway, Some(4), "the request in hand was seen");
        gate.notify_one();
        let answer = client.answer(id).await;
        assert_eq!(body_of(&answer), "GET /slow 0 None");
        client
            .until(|client| client.quic.is_closed() || client.quic.is_draining())
            .await;

        let mut late = Client::new(server.address, "a.test").await;
        late.for_a_while(Duration::from_millis(300)).await;
        assert!(
            !late.quic.is_established(),
            "a draining listener took a connection"
        );
    });
}

/// A connection drained on its own — a reload replaced the client validation it was
/// accepted under (03 §3) — is told to go and closes, while the listener, not draining,
/// goes on taking connections under the validation in force.
#[test]
fn a_connection_drained_alone_goes_and_the_listener_takes_others() {
    locally(async {
        // Kept alive far longer than the test waits, so that only the drain tells it to go.
        let settings = Settings {
            keep_alive: Duration::from_secs(30),
            ..short()
        };
        let server = serving(settings, echo).await;
        let first = Rc::new(Drain::default());
        server.accepted_with.replace(Rc::clone(&first));
        let mut client = Client::connect(server.address, "a.test").await;
        let id = client.request(&get("a.test", "/before"), true);
        assert_eq!(body_of(&client.answer(id).await), "GET /before 0 None");

        server.accepted_with.replace(Rc::new(Drain::default()));
        first.start();
        client.until(|client| client.goaway.is_some()).await;
        client
            .until(|client| client.quic.is_closed() || client.quic.is_draining())
            .await;
        assert_eq!(client.closed_by_server(), Some((true, code::NO_ERROR)));

        let mut later = Client::connect(server.address, "a.test").await;
        let id = later.request(&get("a.test", "/after"), true);
        assert_eq!(body_of(&later.answer(id).await), "GET /after 0 None");
    });
}

/// An answer's body in pieces, each sent once its gate opens. A piece of no bytes sends
/// nothing, so that the body's end goes alone.
fn gated(
    pieces: Vec<(Rc<Notify>, Option<Bytes>)>,
) -> impl crate::unread::HeldBack<Data = Bytes, Error = Infallible> + 'static {
    StreamBody::new(
        tokio_stream::iter(pieces)
            .then(|(gate, piece)| async move {
                gate.notified().await;
                piece
            })
            .filter_map(|piece| piece.map(|bytes| Ok(Frame::data(bytes)))),
    )
}

/// Which packet of a drained answer is lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Loss {
    First,
    Last,
    EndAlone,
}

/// Draining, a connection closes once its answers have arrived, or at the drain's bound:
/// closing ends what quiche would send again, so an answer's lost packet — its first, its
/// last, or one carrying the stream's end alone — is sent again first (16 §4).
#[test]
fn a_draining_connection_closes_once_its_answers_have_arrived() {
    const PART: usize = 4_000;
    const TAIL: usize = 1_000;
    for loss in [Loss::First, Loss::Last, Loss::EndAlone] {
        locally(async move {
            let gates = [Rc::new(Notify::new()), Rc::new(Notify::new())];
            let mut pieces = vec![(Rc::clone(&gates[0]), Some(Bytes::from(vec![1; PART])))];
            let whole = match loss {
                Loss::First => PART,
                Loss::Last => {
                    pieces.push((Rc::clone(&gates[1]), Some(Bytes::from(vec![2; TAIL]))));
                    PART + TAIL
                }
                Loss::EndAlone => {
                    pieces.push((Rc::clone(&gates[1]), None));
                    PART
                }
            };
            let settings = Settings {
                drain_within: Duration::from_secs(5),
                ..short()
            };
            let server = serving(settings, move |_request, _interim| {
                let pieces = pieces.clone();
                async move { Answered::Map(Response::new(gated(pieces))) }
            })
            .await;
            let mut client = Client::connect(server.address, "a.test").await;
            let id = client.request(&get("a.test", "/drained"), true);
            client.for_a_while(Duration::from_millis(100)).await;
            server.drain.start();
            client.until(|client| client.goaway.is_some()).await;
            client.for_a_while(Duration::from_millis(50)).await;
            if loss != Loss::First {
                gates[0].notify_one();
                client
                    .until(|client| {
                        client
                            .answers
                            .get(&id)
                            .is_some_and(|answer| answer.body.len() == PART)
                    })
                    .await;
                client.for_a_while(Duration::from_millis(50)).await;
            }
            client.lose_next = true;
            gates[usize::from(loss != Loss::First)].notify_one();
            client
                .until(|client| {
                    client.quic.is_closed()
                        || client.quic.is_draining()
                        || client
                            .answers
                            .get(&id)
                            .is_some_and(|answer| answer.finished)
                })
                .await;
            let answer = client.answers.get(&id).cloned().unwrap_or_default();
            assert!(
                answer.finished,
                "{loss:?}: cut at {} bytes, closed with {:?}",
                answer.body.len(),
                client.closed_by_server()
            );
            assert_eq!(answer.body.len(), whole, "{loss:?}");
            client
                .until(|client| client.quic.is_closed() || client.quic.is_draining())
                .await;
            assert_eq!(client.closed_by_server(), Some((true, code::NO_ERROR)));
            // Its last connection gone, the listener ends and lets its socket go.
            client
                .until(|_| Rc::strong_count(&server.shared) == 1)
                .await;
        });
    }
}

/// Draining, a 431 the driver answered itself, with no task behind it, is waited for as any
/// answer is.
#[test]
fn a_draining_connection_waits_for_its_431_too() {
    locally(async {
        let settings = Settings {
            head_limit: 256,
            field_section: 1 << 10,
            drain_within: Duration::from_secs(5),
            ..short()
        };
        let server = serving(settings, echo).await;
        let mut client = Client::connect(server.address, "a.test").await;
        client.for_a_while(Duration::from_millis(50)).await;
        let large = "v".repeat(400);
        let mut head = get("a.test", "/large");
        head.push(("x-large", &large));
        client.lose_next = true;
        let id = client.request(&head, true);
        client.until(|client| !client.lose_next).await;
        server.drain.start();
        client
            .until(|client| {
                client.quic.is_closed()
                    || client.quic.is_draining()
                    || client
                        .answers
                        .get(&id)
                        .is_some_and(|answer| answer.finished)
            })
            .await;
        let answer = client.answers.get(&id).cloned().unwrap_or_default();
        assert_eq!(answer.final_status(), Some("431"));
        assert!(answer.finished);
    });
}

/// Draining, the listener reads its socket as it did before (16 §4): an upload under way
/// is read, and echoed back, a piece at a time without waiting.
#[test]
fn a_draining_listener_reads_what_comes_at_once() {
    locally(async {
        let settings = Settings {
            drain_within: Duration::from_secs(5),
            ..short()
        };
        let server = serving(
            settings,
            |request: Request<RequestBody>, _interim| async move {
                Answered::Map(Response::new(request.into_body()))
            },
        )
        .await;
        let mut client = Client::connect(server.address, "a.test").await;
        let mut head = get("a.test", "/echo");
        head[0].1 = "POST";
        let id = client.request(&head, false);
        let echoed = |client: &Client, length: usize| {
            client
                .answers
                .get(&id)
                .is_some_and(|answer| answer.body.len() == length)
        };
        client.body(id, b"0", false).await;
        client.until(|client| echoed(client, 1)).await;
        server.drain.start();
        client.until(|client| client.goaway.is_some()).await;
        let started = tokio::time::Instant::now();
        for length in 2..=11 {
            client.body(id, b"x", false).await;
            client.until(|client| echoed(client, length)).await;
        }
        let took = started.elapsed();
        assert!(
            took < Duration::from_millis(250),
            "ten round trips took {took:?}"
        );
        client.body(id, b"", true).await;
        assert_eq!(client.answer(id).await.body.len(), 11);
    });
}

/// A client's first datagram, of a version the server does not speak.
fn unknown_version() -> Vec<u8> {
    let mut datagram = vec![0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8];
    datagram.extend([0xd1; 8]);
    datagram.push(8);
    datagram.extend([0x51; 8]);
    datagram.resize(1_200, 0);
    datagram
}

/// A client that speaks a version the server does not is told which it does, and one whose
/// first datagram is smaller than QUIC allows is not answered at all.
#[test]
fn an_unknown_version_is_negotiated_and_a_short_initial_ignored() {
    locally(async {
        let server = serving(short(), echo).await;
        let mut client = Client::new(server.address, "a.test").await;
        client.send_raw(&unknown_version(), server.address).await;
        let answered = client.read_raw(Duration::from_millis(300)).await;
        assert_eq!(answered.len(), 1, "one version negotiation");
        let negotiation = &answered[0];
        assert_eq!(&negotiation[1..5], &[0, 0, 0, 0], "version 0");
        assert!(
            negotiation.windows(4).any(|word| word == [0, 0, 0, 1]),
            "offers version 1"
        );

        // A real client's first datagram, cut short of the 1,200 bytes RFC 9000 §14.1 asks.
        let mut out = vec![0; 1_500];
        let (len, _) = client.quic.send(&mut out).unwrap();
        assert!(len >= 1_200);
        client.send_raw(&out[..1_000], server.address).await;
        assert!(client.read_raw(Duration::from_millis(300)).await.is_empty());
        assert_eq!(server.shared.connections.get(), 0);
    });
}

/// The same rule holds for a connection that exists: an Initial in a datagram under 1,200
/// bytes is discarded before it is looked up (RFC 9000 §14.1), so the connection's quiche
/// never hears one, while a whole Initial sent again still reaches it.
#[test]
fn a_short_initial_never_reaches_a_connection_under_way() {
    locally(async {
        let server = serving(short(), echo).await;
        let mut client = Client::new(server.address, "a.test").await;
        let mut out = vec![0; 1_500];
        let (len, _) = client.quic.send(&mut out).unwrap();
        client.send_raw(&out[..len], server.address).await;
        client.hear_for(Duration::from_millis(300)).await;
        let before = server.connection(|state| state.heard);
        client.send_raw(&out[..1_000], server.address).await;
        client.send_raw(&out[..len], server.address).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while server.connection(|state| state.heard) == before {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the whole Initial never came"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(server.connection(|state| state.heard), before + 1);
    });
}

/// 0-RTT is refused (16 §1, RFC 9114 §10.9): a request sent in it could be replayed. A
/// client that would send early data, resuming a session from an earlier connection, is
/// never let: its ticket allows none. It does resume, so the ticket was taken.
#[test]
fn a_resumed_client_is_never_let_send_early_data() {
    locally(async {
        let server = serving(short(), echo).await;
        let mut first =
            Client::connect_with(server.address, "a.test", quiche::Config::enable_early_data).await;
        first.until(|client| client.quic.session().is_some()).await;
        let session = first.quic.session().unwrap().to_vec();
        let mut again = Client::resuming(server.address, "a.test", &session).await;
        again.flush().await;
        assert!(!again.quic.is_in_early_data());
        again.until(|client| client.quic.is_established()).await;
        assert!(again.quic.is_resumed());
        assert!(!again.quic.is_in_early_data());
    });
}

/// A client whose Retry token no longer holds — its NAT moved it to a new port between the
/// Retry and its next Initial, and the token binds the address it was sent to — is told at
/// once with INVALID_TOKEN (RFC 9000 §8.1.3), free to start a new connection, rather than
/// left to send the same token until its handshake timer gives up. Nothing is accepted.
#[test]
fn a_retry_token_that_fails_is_answered_invalid_token() {
    locally(async {
        let settings = Settings {
            retry_above: 0,
            ..short()
        };
        let server = serving(settings, echo).await;
        let mut client = Client::new(server.address, "a.test").await;
        client.flush().await;
        client.hear_for(Duration::from_millis(300)).await;
        client.rebind().await;
        client
            .until(|client| client.quic.peer_error().is_some())
            .await;
        let error = client.quic.peer_error().unwrap();
        assert_eq!((error.is_app, error.error_code), (false, 0xb));
        assert_eq!(server.shared.connections.get(), 0);
    });
}

/// The same when the worker no longer asks for a token, its handshakes under way having
/// fallen below the threshold meanwhile: a Retry token that fails is still told so, never
/// taken as no token, which would spend a handshake on a client that must refuse it for want
/// of the Retry's parameters.
#[test]
fn a_retry_token_that_fails_is_answered_invalid_token_below_the_threshold() {
    locally(async {
        let settings = Settings {
            retry_above: 1,
            ..short()
        };
        let server = serving(settings, echo).await;
        // A handshake left under way, so that the next client is asked to prove its address.
        let mut waiting = Client::new(server.address, "a.test").await;
        waiting.flush().await;
        waiting.hear_for(Duration::from_millis(300)).await;
        let mut client = Client::new(server.address, "a.test").await;
        client.flush().await;
        client.hear_for(Duration::from_millis(300)).await;
        assert!(
            client
                .received
                .iter()
                .any(|datagram| datagram[0] & 0xf0 == 0xf0),
            "no Retry"
        );
        // The first handshake done, none is under way: no token is asked any more.
        waiting.until(|waiting| waiting.quic.is_established()).await;
        waiting.for_a_while(Duration::from_millis(100)).await;
        assert_eq!(server.shared.common.handshakes.get(), 0);
        client.rebind().await;
        client
            .until(|client| client.quic.peer_error().is_some())
            .await;
        let error = client.quic.peer_error().unwrap();
        assert_eq!((error.is_app, error.error_code), (false, 0xb));
    });
}

/// The threshold is the worker's (16 §6): a handshake under way on one of its HTTP/3
/// listeners counts on the others, and a client of another listener proves its address
/// first.
#[test]
fn the_retry_threshold_counts_every_handshake_of_the_worker() {
    locally(async {
        let settings = Settings {
            retry_above: 1,
            ..short()
        };
        // Two HTTP/3 listeners of one worker: the same keys, worker, storage and count of
        // handshakes under way.
        let secrets = Secrets::new().unwrap();
        let storage = Storage::new(LIMIT);
        let common = Rc::new(Common::default());
        let alone = || Forwarding::group(1).remove(0);
        let first = serving_on(
            settings,
            echo,
            &secrets,
            alone(),
            Rc::clone(&storage),
            Rc::clone(&common),
        )
        .await;
        let second = serving_on(settings, echo, &secrets, alone(), storage, common).await;
        // A handshake begun on the first listener and left under way.
        let mut waiting = Client::new(first.address, "a.test").await;
        waiting.flush().await;
        waiting.hear_for(Duration::from_millis(300)).await;
        assert_eq!(first.shared.common.handshakes.get(), 1);
        let client = Client::connect(second.address, "a.test").await;
        let heard = &client.received[0];
        // A long header of version 1 whose type is Retry (RFC 9000 §17.2.5).
        assert_eq!(
            heard[0] & 0xf0,
            0xf0,
            "no Retry from the second listener with a handshake under way on the first \
             (first byte {:#x})",
            heard[0]
        );
    });
}

/// Past its handshakes' threshold, a listener sends a Retry first, and a client that comes
/// back with its token is served.
#[test]
fn past_the_threshold_a_client_proves_its_address_first() {
    locally(async {
        let settings = Settings {
            retry_above: 0,
            ..short()
        };
        let server = serving(settings, echo).await;
        let mut client = Client::connect(server.address, "a.test").await;
        let first = &client.received[0];
        // A long header of version 1 whose type is Retry (RFC 9000 §17.2.5).
        assert_eq!(first[0] & 0xf0, 0xf0, "{:#x}", first[0]);
        let answer = client.get("a.test", "/retried").await;
        assert_eq!(body_of(&answer), "GET /retried 0 None");
    });
}

/// Where a long header's destination ID starts: past its first byte, its version and the
/// ID's length.
const LONG_DCID: usize = 6;

/// A Retry token is good for the ID its Retry gave the client and no other (16 §4): sent
/// again under IDs of the client's own making, each would be a handshake more from one
/// proof of its address. Sent again as it was, it finds the handshake it began.
#[test]
fn a_retry_token_starts_one_handshake_at_a_time() {
    locally(async {
        let settings = Settings {
            retry_above: 0,
            ..short()
        };
        let server = serving(settings, echo).await;
        let mut client = Client::new(server.address, "a.test").await;
        client.flush().await;
        client.hear_for(Duration::from_millis(300)).await;
        let mut out = vec![0; 1_500];
        let (len, _) = client.quic.send(&mut out).unwrap();
        let proved = &out[..len];
        for made_up in 0..3 {
            let mut replayed = proved.to_vec();
            // Not of the form of the worker's IDs, so it is not another worker's.
            replayed[LONG_DCID] = 0xa0 | made_up;
            client.send_raw(&replayed, server.address).await;
        }
        let refused = client.read_raw(Duration::from_millis(300)).await;
        assert_eq!(refused.len(), 3, "each is told INVALID_TOKEN");
        assert_eq!(server.shared.connections.get(), 0);

        for _ in 0..3 {
            client.send_raw(proved, server.address).await;
        }
        client.until(|client| client.quic.is_established()).await;
        assert_eq!(server.shared.connections.get(), 1);
    });
}

/// An Initial sent again once its handshake is done begins another under the same ID, which
/// the first connection's end leaves alone: the ID went on finding the first only until its
/// handshake was done (16 §4). Taken away with it, one Initial would begin a handshake each
/// time it came.
#[test]
fn a_connection_s_end_leaves_a_later_handshake_its_id() {
    locally(async {
        let server = serving(Settings::default(), echo).await;
        let mut client = Client::new(server.address, "a.test").await;
        let mut out = vec![0; 1_500];
        let (len, _) = client.quic.send(&mut out).unwrap();
        let first = &out[..len];
        client.send_raw(first, server.address).await;
        client.until(|client| client.quic.is_established()).await;
        client.for_a_while(Duration::from_millis(100)).await;
        assert_eq!(server.shared.common.handshakes.get(), 0);

        client.send_raw(first, server.address).await;
        client.until(|_| server.shared.connections.get() == 2).await;
        client.quic.close(true, code::NO_ERROR, b"").unwrap();
        client.until(|_| server.shared.connections.get() == 1).await;
        client.send_raw(first, server.address).await;
        client.for_a_while(Duration::from_millis(200)).await;
        assert_eq!(server.shared.connections.get(), 1, "begun a second time");
    });
}

/// A client's first Initial names a destination ID of 8 bytes at the least (RFC 9000 §7.2):
/// one that names less begins nothing, not even a Retry.
#[test]
fn an_initial_with_too_short_an_id_is_not_answered() {
    locally(async {
        let settings = Settings {
            retry_above: 0,
            ..short()
        };
        let server = serving(settings, echo).await;
        let mut client = Client::new(server.address, "a.test").await;
        for (len, answers) in [(0, 0), (7, 0), (8, 1)] {
            let mut initial = vec![0xc0, 0, 0, 0, 1, len];
            initial.extend(vec![0xa5; usize::from(len)]);
            // No source ID, no token, and a length that takes in the rest of the datagram.
            initial.extend([0, 0, 0x44, 0x80]);
            initial.resize(1_200, 0);
            client.send_raw(&initial, server.address).await;
            let answered = client.read_raw(Duration::from_millis(200)).await;
            assert_eq!(answered.len(), answers, "{len} bytes");
        }
    });
}

/// A server on every address of the host, IPv4's alone or both families', and its address as
/// a client that reaches it on 127.0.0.2 knows it: not the one the kernel answers such a
/// client from unless told. The whole of 127.0.0.0/8 is loopback on Linux.
#[cfg(target_os = "linux")]
async fn serving_everywhere(bind: &str, settings: Settings) -> (Server, SocketAddr) {
    let server = serving_from(
        UdpSocket::bind(bind).await.unwrap(),
        settings,
        echo,
        &Secrets::new().unwrap(),
        Forwarding::group(1).remove(0),
        Storage::new(LIMIT),
        Rc::default(),
    );
    let reached = SocketAddr::from(([127, 0, 0, 2], server.address.port()));
    (server, reached)
}

/// The wildcard addresses a listener may be bound to.
#[cfg(target_os = "linux")]
const EVERYWHERE: [&str; 2] = ["0.0.0.0:0", "[::]:0"];

/// On a wildcard bind a client is served from the address it reached, over IPv4 on a
/// dual-stack one too, and whether or not it is sent a Retry first (16 §4): the Retry of a
/// connection that does not exist yet goes from there as the connection's datagrams do.
#[cfg(target_os = "linux")]
#[test]
fn a_wildcard_listener_serves_from_the_address_a_client_reached() {
    locally(async {
        for bind in EVERYWHERE {
            for retry_above in [Settings::default().retry_above, 0] {
                let settings = Settings {
                    retry_above,
                    ..short()
                };
                let (_server, reached) = serving_everywhere(bind, settings).await;
                let mut client = Client::new(reached, "a.test").await;
                client.take_only_from(reached).await;
                client
                    .until(|client| {
                        assert!(
                            !client.quic.is_closed(),
                            "{bind}, Retry above {retry_above}"
                        );
                        client.quic.is_established()
                    })
                    .await;
                let retried = client.received[0][0] & 0xf0 == 0xf0;
                assert_eq!(retried, retry_above == 0, "{bind}");
                let mut client = client.speaking_h3().await;
                let answer = client.get("a.test", "/reached").await;
                assert_eq!(body_of(&answer), "GET /reached 0 None", "{bind}");
            }
        }
    });
}

/// So do the other answers no connection stands behind: a version negotiation, and the
/// refusal of a Retry token that no longer holds.
#[cfg(target_os = "linux")]
#[test]
fn a_wildcard_listener_refuses_from_the_address_a_client_reached() {
    locally(async {
        for bind in EVERYWHERE {
            let settings = Settings {
                retry_above: 0,
                ..short()
            };
            let (_server, reached) = serving_everywhere(bind, settings).await;
            let mut client = Client::new(reached, "a.test").await;
            client.take_only_from(reached).await;
            client.send_raw(&unknown_version(), reached).await;
            let answered = client.read_raw(Duration::from_millis(300)).await;
            assert_eq!(answered.len(), 1, "{bind}: one version negotiation");
            assert_eq!(&answered[0][1..5], &[0, 0, 0, 0], "{bind}: version 0");

            client.flush().await;
            client.hear_for(Duration::from_millis(300)).await;
            client.rebind().await;
            client.take_only_from(reached).await;
            client
                .until(|client| client.quic.peer_error().is_some())
                .await;
            let error = client.quic.peer_error().unwrap();
            assert_eq!((error.is_app, error.error_code), (false, 0xb), "{bind}");
        }
    });
}

/// A client whose datagrams land on another worker's socket, from a new port as after a
/// NAT rebinding, is served by its own connection all the same: the other worker reads the
/// owner from the ID and hands each datagram over, once (16 §3). A NAT rebinds a client
/// most often once it has been quiet: this one, for a second. The workers keep their own
/// deadlines, not the tests' short ones: one that closed the connection meanwhile would
/// tell only the address the client had left.
#[test]
fn a_client_that_lands_on_another_worker_is_served_by_its_own() {
    locally(async {
        let secrets = Secrets::new().unwrap();
        let mut group = Forwarding::group(2);
        let other = group.remove(1);
        let owner = group.remove(0);
        let owner = serving_as(Settings::default(), echo, &secrets, owner).await;
        let other = serving_as(Settings::default(), echo, &secrets, other).await;
        let mut client = Client::connect(owner.address, "a.test").await;
        assert_eq!(
            body_of(&client.get("a.test", "/here").await),
            "GET /here 0 None"
        );

        tokio::time::sleep(Duration::from_secs(1)).await;
        client.rebind().await;
        client.send_to = Some(other.address);
        let answer = client.get("a.test", "/astray").await;
        assert_eq!(body_of(&answer), "GET /astray 0 None");
        assert!(other.shared.forwarded.get() > 0, "nothing was forwarded");
        assert_eq!(other.shared.dropped.get(), 0);
        assert_eq!(
            other.shared.connections.get(),
            0,
            "the other worker took it on"
        );
        assert_eq!(owner.shared.connections.get(), 1);
    });
}

/// A client whose NAT rebinds it again and again, the client none the wiser, is followed to
/// each new address (16 §3): quiche keeps two paths, and each new one takes the place of
/// the one before. This client has no spare ID to give, so each new path shares the ID of
/// the path it follows. A NAT rebinds a client most often once it has been quiet: once
/// here, for a second. The server keeps its own deadlines, not the tests' short ones: one
/// that closed the connection meanwhile would tell only the address the client had left.
#[test]
fn a_client_rebound_again_and_again_is_followed() {
    locally(async {
        let server = serving(Settings::default(), echo).await;
        let mut client = Client::connect(server.address, "a.test").await;
        for rebinding in 0..5 {
            if rebinding == 2 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            client.rebind().await;
            let path = format!("/{rebinding}");
            let answer = client.get("a.test", &path).await;
            assert_eq!(body_of(&answer), format!("GET {path} 0 None"));
        }
    });
}

/// A client rebound by its NAT while a large answer is on its way, the client none the
/// wiser, still gets all of it: what was in flight to the old address is sent again to
/// the new one.
#[test]
fn a_client_rebound_during_a_large_answer_gets_it_whole() {
    locally(async {
        const SIZE: usize = 4 << 20;
        let server = serving(short(), |_request, _interim| -> Answering {
            Box::pin(async move {
                let body: Vec<u8> = (0..SIZE).map(|at| (at % 251) as u8).collect();
                Answered::Map(Response::new(Full::new(Bytes::from(body))))
            })
        })
        .await;
        let mut client = Client::connect(server.address, "a.test").await;
        let id = client.request(&get("a.test", "/big"), true);
        client
            .until(|client| {
                client
                    .answers
                    .get(&id)
                    .is_some_and(|answer| answer.body.len() > 256 << 10)
            })
            .await;
        client.rebind().await;
        // The client says something from its new address, as a client does whose
        // acknowledgements are owed: nothing else would tell the server.
        client.quic.send_ack_eliciting().unwrap();
        client.flush().await;
        let answer = client.answer(id).await;
        assert_eq!(answer.body.len(), SIZE);
    });
}

/// The client notes a stretch in which the test did not run while it waited, for a failure
/// to say that the machine stood it still rather than that the server did nothing.
#[test]
fn the_client_notes_a_stall_while_it_waits() {
    locally(async {
        let server = serving(short(), echo).await;
        let mut client = Client::connect(server.address, "a.test").await;
        let id = client.request(&get("a.test", "/x"), true);
        let stood = Cell::new(false);
        client
            .until(|client| {
                // The thread put to sleep once mid-wait, as a stalled machine would hold it.
                if !stood.replace(true) {
                    std::thread::sleep(Duration::from_millis(400));
                }
                client
                    .answers
                    .get(&id)
                    .is_some_and(|answer| answer.finished)
            })
            .await;
        let pause = client.stalls.longest().expect("no stall noted");
        assert!(pause.gap >= Duration::from_millis(400), "{pause:?}");
        if cfg!(target_os = "linux") {
            assert!(client.stalls.note().contains("stood still"), "{pause:?}");
        }
    });
}

// HTTP/0.9 over QUIC, as quic-interop-runner's transport cases speak it (16 §8).

/// A GET's line goes to the core as an HTTP/3 GET of the name the client asked for, and the
/// answer's body comes back alone, then the stream's end.
#[test]
fn an_hq_get_is_answered_with_its_body_alone() {
    locally(async {
        let server = serving(short(), |request, _interim| -> Answering {
            let said = format!(
                "{} {} {:?}",
                request.method(),
                request.uri(),
                request.version()
            );
            Box::pin(async move { Answered::Map(Response::new(Full::new(Bytes::from(said)))) })
        })
        .await;
        let mut client = Client::connect_hq(server.address, "a.test").await;
        let id = client.hq_request(b"GET /x?y=1\r\n", true);
        let answer = client.answer(id).await;
        assert!(answer.finished);
        assert!(answer.heads.is_empty());
        assert_eq!(body_of(&answer), "GET https://a.test/x?y=1 HTTP/3.0");
    });
}

/// Requests on many streams at once are each answered on their own, and a line may come in
/// pieces, end with a bare line feed, or end with its stream.
#[test]
fn hq_requests_are_answered_however_their_lines_come() {
    locally(async {
        let server = serving(short(), echo).await;
        let mut client = Client::connect_hq(server.address, "a.test").await;
        let ids: Vec<u64> = (0..20)
            .map(|at| client.hq_request(format!("GET /{at}\r\n").as_bytes(), true))
            .collect();
        for (at, id) in ids.into_iter().enumerate() {
            let answer = client.answer(id).await;
            assert_eq!(body_of(&answer), format!("GET /{at} 0 None"));
        }

        let split = client.hq_request(b"GET /sp", false);
        client.for_a_while(Duration::from_millis(100)).await;
        assert!(
            !client.answers.contains_key(&split),
            "half a line was taken"
        );
        client.quic.stream_send(split, b"lit\n", true).unwrap();
        assert_eq!(body_of(&client.answer(split).await), "GET /split 0 None");

        let bare = client.hq_request(b"GET /bare", true);
        assert_eq!(body_of(&client.answer(bare).await), "GET /bare 0 None");
    });
}

/// A line that is not a GET of a path, or that runs on past any path's length, has its
/// stream reset as a malformed HTTP/3 request's is, and the connection goes on.
#[test]
fn a_malformed_hq_request_is_reset() {
    locally(async {
        let server = serving(short(), echo).await;
        let mut client = Client::connect_hq(server.address, "a.test").await;
        for line in [
            b"POST /x\r\n".as_slice(),
            b"GET x\r\n",
            b"GET /a b\r\n",
            b"GET /x HTTP/1.0\r\n",
            b"GET\r\n",
            b"\r\n",
            b"",
        ] {
            let id = client.hq_request(line, true);
            let answer = client.answer(id).await;
            let shown = String::from_utf8_lossy(line);
            assert_eq!(answer.reset, Some(code::MESSAGE_ERROR), "{shown:?}");
            assert!(answer.body.is_empty(), "{shown:?}");
        }
        // Not ended, and past any path's length: refused without waiting for the rest.
        let long = [b"GET /".as_slice(), &[b'a'; 9 << 10]].concat();
        let id = client.hq_request(&long, false);
        assert_eq!(client.answer(id).await.reset, Some(code::MESSAGE_ERROR));

        let id = client.hq_request(b"GET /after\r\n", true);
        assert_eq!(body_of(&client.answer(id).await), "GET /after 0 None");
    });
}

/// Four megabytes back, far past what quiche takes at once, arrive whole and in order: the
/// answer is sent as the stream makes room.
#[test]
fn a_large_hq_answer_arrives_whole() {
    locally(async {
        const SIZE: usize = 4 << 20;
        let server = serving(short(), |_request, _interim| -> Answering {
            Box::pin(async move {
                let body: Vec<u8> = (0..SIZE).map(|at| (at % 251) as u8).collect();
                Answered::Map(Response::new(Full::new(Bytes::from(body))))
            })
        })
        .await;
        let mut client = Client::connect_hq(server.address, "a.test").await;
        let id = client.hq_request(b"GET /big\r\n", true);
        let answer = client.answer(id).await;
        assert!(
            answer.finished,
            "reset {:?} after {} bytes{}",
            answer.reset,
            answer.body.len(),
            client.stalls.note()
        );
        assert_eq!(answer.body.len(), SIZE);
        assert!(
            answer
                .body
                .iter()
                .enumerate()
                .all(|(at, &byte)| usize::from(byte) == at % 251)
        );
    });
}

/// An answer whose body fails part way has its stream reset, never ended as if it were
/// whole.
#[test]
fn an_hq_answer_that_fails_is_reset() {
    locally(async {
        let server = serving(short(), |_request, _interim| async {
            let pieces = [
                Ok(Frame::data(Bytes::from_static(b"half"))),
                Err(std::io::Error::other("the upstream went")),
            ];
            Answered::Map(Response::new(StreamBody::new(tokio_stream::iter(pieces))))
        })
        .await;
        let mut client = Client::connect_hq(server.address, "a.test").await;
        let id = client.hq_request(b"GET /cut\r\n", true);
        let answer = client.answer(id).await;
        assert_eq!(answer.reset, Some(code::INTERNAL_ERROR));
        assert!(!answer.finished);
    });
}

/// A client that takes none of its answer for the stream's idle bound, once the stream's
/// window is full, has the stream reset.
#[test]
fn an_hq_answer_the_client_takes_none_of_is_reset() {
    locally(async {
        // Twice the client's stream window, which is all it grants while it reads nothing.
        const SIZE: usize = 8 << 20;
        let settings = short();
        let server = serving(settings, |_request, _interim| -> Answering {
            Box::pin(
                async move { Answered::Map(Response::new(Full::new(Bytes::from(vec![7; SIZE])))) },
            )
        })
        .await;
        let mut client = Client::connect_hq(server.address, "a.test").await;
        client.hq_unread = true;
        let id = client.hq_request(b"GET /big\r\n", true);
        client
            .until(|client| client.received.iter().map(Vec::len).sum::<usize>() >= 4 << 20)
            .await;
        client.for_a_while(settings.stream_idle + SLACK).await;
        client.hq_unread = false;
        let answer = client.answer(id).await;
        assert_eq!(answer.reset, Some(code::REQUEST_CANCELLED));
        assert!(answer.body.len() < SIZE);
    });
}

/// An HTTP/0.9 request the client stops is given up at once, as an HTTP/3 one is: its
/// exchange goes rather than running on until the answer finds no one to take it. The stop
/// may come once the line has been seen, or before: with the line in one flush, or after
/// the line's packet was lost, which then goes again.
#[test]
fn a_stopped_hq_request_lets_its_exchange_go() {
    for (line_seen, line_lost) in [(true, false), (false, false), (false, true)] {
        locally(stopped_hq_request(line_seen, line_lost));
    }
}

/// The client stops an HTTP/0.9 request once the core has it if `line_seen`, else in the
/// same flush as its line, or after the line's packet was lost if `line_lost`.
async fn stopped_hq_request(line_seen: bool, line_lost: bool) {
    // The server's own deadlines, not the tests' short ones: a lost line goes again at the
    // client's loss timer, which a loaded machine stretches past a short first-request one.
    let exchanges = Exchanges::default();
    let server = serving(Settings::default(), exchanges.core()).await;
    let mut client = Client::connect_hq(server.address, "a.test").await;
    let lost = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let id = client.hq_request(b"GET /\r\n", true);
    if line_seen {
        let started = exchanges.started.clone();
        client.until(move |_| started.get() == 1).await;
    } else if line_lost {
        client.send_to = Some(lost.local_addr().unwrap());
        client.flush().await;
        client.send_to = None;
    }
    client
        .quic
        .stream_shutdown(id, quiche::Shutdown::Read, code::REQUEST_CANCELLED)
        .unwrap();
    let (started, alive) = (exchanges.started.clone(), exchanges.alive.clone());
    client
        .until(move |_| started.get() == 1 && alive.get() == 0)
        .await;
}

/// An HTTP/0.9 connection with no request open is closed at its keep-alive deadline, with
/// no GOAWAY before it: HTTP/0.9 has none.
#[test]
fn an_idle_hq_connection_is_closed_at_its_keep_alive_deadline() {
    locally(async {
        let settings = short();
        let server = serving(settings, echo).await;
        let mut client = Client::connect_hq(server.address, "a.test").await;
        let id = client.hq_request(b"GET /\r\n", true);
        client.answer(id).await;
        let started = tokio::time::Instant::now();
        client
            .until(|client| client.quic.is_closed() || client.quic.is_draining())
            .await;
        let took = started.elapsed();
        assert!(
            took >= settings.keep_alive - Duration::from_millis(50),
            "{took:?}"
        );
        assert!(took <= settings.keep_alive + SLACK, "{took:?}");
        assert_eq!(client.closed_by_server(), Some((true, code::NO_ERROR)));
    });
}

/// How long apart the busy side of a tunnel sends its frames, in these tests.
const GAP: Duration = Duration::from_millis(100);

/// How long an HTTP/3 WebSocket's tunnel may carry nothing either way, in these tests:
/// longer than [`GAP`] by more than [`SLACK`], so that a frame a loaded machine sends late
/// still comes within the bound.
const TUNNEL_IDLE: Duration = Duration::from_secs(1);

/// How a WebSocket's tunnel ended, and when.
type Ending = Rc<Cell<Option<(crate::tunnel::Carried, std::time::Instant)>>>;

/// When a WebSocket's request was switched to its tunnel: no later than the tunnel's
/// clock starts, and after the connection's handshake, which a loaded machine may slow.
type Switching = Rc<Cell<Option<std::time::Instant>>>;

/// Serves a listener whose every request is taken for a WebSocket carried to the backend
/// at `backend`, held to [`TUNNEL_IDLE`], and opens one from a client: the server, the
/// client, the stream, when it was switched to its tunnel, and how that tunnel ends.
async fn websocket_to(backend: SocketAddr) -> (Server, Client, u64, Switching, Ending) {
    use crate::tunnel::{Backend, Bounds, Switched};
    use crate::upstream::h1::blocks::{Blocks, Sizes};
    let switching: Switching = Rc::new(Cell::new(None));
    let ended: Ending = Rc::new(Cell::new(None));
    let switched = Rc::clone(&switching);
    let told = Rc::clone(&ended);
    let server = serving(Settings::default(), move |_, interim| {
        let switched = Rc::clone(&switched);
        let told = Rc::clone(&told);
        async move {
            let socket = tokio::net::TcpStream::connect(backend).await.unwrap();
            let timers = Timers::new();
            tokio::task::spawn_local(Rc::clone(&timers).run());
            switched.set(Some(std::time::Instant::now()));
            interim.switch(Switched {
                backend: Backend::Socket(crate::upstream::secure::Socket::Plain(
                    crate::upstream::dial::Counted::uncounted(socket),
                )),
                leftover: None,
                bounds: Bounds {
                    idle: TUNNEL_IDLE,
                    drain_within: PATIENCE,
                    websocket: true,
                },
                blocks: Rc::new(RefCell::new(Blocks::new(
                    Sizes::default(),
                    Storage::new(LIMIT),
                ))),
                timers,
                route: Rc::new(Drain::default()),
                ended: Box::new(move |carried| {
                    told.set(Some((carried.how, std::time::Instant::now())));
                }),
                counted: None,
                held: None,
            });
            Answered::Map(Response::new(Full::new(Bytes::new())))
        }
    })
    .await;
    let mut client = Client::connect(server.address, "a.test").await;
    let id = client.request(
        &[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "https"),
            (":authority", "a.test"),
            (":path", "/chat"),
        ],
        false,
    );
    client
        .until(|client| {
            client
                .answers
                .get(&id)
                .is_some_and(|answer| answer.final_status().is_some())
        })
        .await;
    (server, client, id, switching, ended)
}

/// A WebSocket frame of one byte, as a server sends it.
const FROM_SERVER: &[u8] = b"\x81\x01x";
/// The same as a client sends it, masked.
const FROM_CLIENT: &[u8] = b"\x81\x81\0\0\0\0x";
/// How many frames the busy side of a tunnel sends, one every [`GAP`]: three idle bounds'
/// worth.
const FRAMES: usize = 30;

/// An HTTP/3 WebSocket is idle only when nothing moves either way (19 §5). One whose
/// backend sends every [`GAP`] is not closed while it does, however quiet its client, and
/// is closed as idle one bound after the backend stops.
#[test]
fn an_h3_websocket_the_backend_talks_on_is_not_idle() {
    locally(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let backend = tokio::task::spawn_local(async move {
            let (mut peer, _) = socket.accept().await.unwrap();
            for _ in 0..FRAMES {
                peer.write_all(FROM_SERVER).await.unwrap();
                tokio::time::sleep(GAP).await;
            }
            let stopped = std::time::Instant::now();
            // Held open, so that the tunnel's end is its own idle bound.
            let mut rest = Vec::new();
            let _read = tokio::time::timeout(PATIENCE, peer.read_to_end(&mut rest)).await;
            stopped
        });
        let (_server, mut client, id, _, ended) = websocket_to(address).await;
        client.until(|_| ended.get().is_some()).await;
        let (carried, at) = ended.get().unwrap();
        let stopped = backend.await.unwrap();
        assert_eq!(carried, crate::tunnel::Carried::Idle);
        assert!(
            at >= stopped,
            "ended {:?} before the backend stopped",
            stopped - at
        );
        assert!(at - stopped < TUNNEL_IDLE + SLACK, "{:?}", at - stopped);
        assert_eq!(client.answers[&id].body.len(), FROM_SERVER.len() * FRAMES);
    });
}

/// The same the other way: one whose client sends every [`GAP`], to a backend that says
/// nothing, is closed as idle one bound after the client stops.
#[test]
fn an_h3_websocket_the_client_talks_on_is_not_idle() {
    locally(async {
        use tokio::io::AsyncReadExt;
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let backend = tokio::task::spawn_local(async move {
            let (mut peer, _) = socket.accept().await.unwrap();
            let mut heard = Vec::new();
            let _read = tokio::time::timeout(PATIENCE, peer.read_to_end(&mut heard)).await;
            heard.len()
        });
        let (_server, mut client, id, _, ended) = websocket_to(address).await;
        for _ in 0..FRAMES {
            client.body(id, FROM_CLIENT, false).await;
            client.for_a_while(GAP).await;
        }
        let stopped = std::time::Instant::now();
        client.until(|_| ended.get().is_some()).await;
        let (carried, at) = ended.get().unwrap();
        assert_eq!(carried, crate::tunnel::Carried::Idle);
        assert!(
            at >= stopped,
            "ended {:?} before the client stopped",
            stopped - at
        );
        assert!(at - stopped < TUNNEL_IDLE + SLACK, "{:?}", at - stopped);
        assert_eq!(backend.await.unwrap(), FROM_CLIENT.len() * FRAMES);
    });
}

/// One that carries nothing either way is closed as idle, by the tunnel, at its bound: not
/// failed by a clock of one side's.
#[test]
fn a_quiet_h3_websocket_is_closed_as_idle() {
    locally(async {
        use tokio::io::AsyncReadExt;
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let _backend = tokio::task::spawn_local(async move {
            let (mut peer, _) = socket.accept().await.unwrap();
            let mut heard = Vec::new();
            let _read = tokio::time::timeout(PATIENCE, peer.read_to_end(&mut heard)).await;
        });
        let (_server, mut client, _, switching, ended) = websocket_to(address).await;
        client.until(|_| ended.get().is_some()).await;
        let (carried, at) = ended.get().unwrap();
        let began = switching.get().unwrap();
        assert_eq!(carried, crate::tunnel::Carried::Idle);
        assert!(at - began >= TUNNEL_IDLE, "{:?}", at - began);
        assert!(at - began < TUNNEL_IDLE + SLACK, "{:?}", at - began);
    });
}

/// A core that answers each request once `gate` lets it, an empty 200, and counts in
/// `asked` the requests it was asked.
fn held_at(
    gate: &Rc<tokio::sync::Semaphore>,
    asked: &Rc<Cell<usize>>,
) -> impl Fn(Request<RequestBody>, Interim) -> Answering + 'static {
    let (gate, asked) = (Rc::clone(gate), Rc::clone(asked));
    move |_, _| {
        asked.set(asked.get() + 1);
        let gate = Rc::clone(&gate);
        Box::pin(async move {
            gate.acquire().await.unwrap().forget();
            Answered::Map(Response::new(Full::new(Bytes::new())))
        })
    }
}

/// What `storage` holds once the client has heard nothing new for a while.
async fn settled_in(client: &mut Client, storage: &Storage) -> usize {
    let mut last = storage.used();
    for _ in 0..50 {
        client.for_a_while(Duration::from_millis(20)).await;
        let now = storage.used();
        if now == last {
            return now;
        }
        last = now;
    }
    last
}

/// A request's task is charged to the worker's storage from before it is made until it
/// ends: its answer's future, kilobytes, the task around it and its head (16 §6).
#[test]
fn a_requests_task_is_charged_while_it_lives_and_released_when_it_ends() {
    use crate::downstream::h3::connection::MADE;
    locally(async {
        let storage = Storage::new(LIMIT);
        let (gate, asked) = (Rc::new(tokio::sync::Semaphore::new(1)), Rc::default());
        let server = serving_in(short(), Rc::clone(&storage), held_at(&gate, &asked)).await;
        let mut client = Client::connect(server.address, "a.test").await;
        // One answered first: what the connection holds between requests settles.
        assert_eq!(client.get("a.test", "/").await.final_status(), Some("200"));
        let between = settled_in(&mut client, &storage).await;
        let made = MADE.get();
        let id = client.request(&get("a.test", "/"), true);
        client.until(|_| MADE.get() > made).await;
        let during = settled_in(&mut client, &storage).await;
        assert!(
            during >= between + 4096,
            "{during} held with a request under way, {between} between"
        );
        gate.add_permits(1);
        assert_eq!(client.answer(id).await.final_status(), Some("200"));
        let after = settled_in(&mut client, &storage).await;
        assert!(
            after + 4096 <= during,
            "{after} held once answered, {during} while under way"
        );
        drop(server);
    });
}

/// A request the client resets gives its task's charge back as the task goes.
#[test]
fn a_requests_charge_goes_back_when_the_client_resets_it() {
    use crate::downstream::h3::connection::MADE;
    locally(async {
        let storage = Storage::new(LIMIT);
        let (gate, asked) = (Rc::new(tokio::sync::Semaphore::new(1)), Rc::default());
        let server = serving_in(short(), Rc::clone(&storage), held_at(&gate, &asked)).await;
        let mut client = Client::connect(server.address, "a.test").await;
        assert_eq!(client.get("a.test", "/").await.final_status(), Some("200"));
        settled_in(&mut client, &storage).await;
        let made = MADE.get();
        let id = client.request(&get("a.test", "/"), true);
        client.until(|_| MADE.get() > made).await;
        let during = settled_in(&mut client, &storage).await;
        client
            .quic
            .stream_shutdown(id, quiche::Shutdown::Read, code::REQUEST_CANCELLED)
            .unwrap();
        client.flush().await;
        let after = settled_in(&mut client, &storage).await;
        assert!(
            after + 4096 <= during,
            "{after} held once reset, {during} while under way"
        );
        drop(server);
    });
}

/// A request the worker cannot pay a task for is answered at once, with no task and
/// without asking the core: 503, from the provision for the worker's own answers, dated,
/// and recorded as the core's own `503 exhausted` is (16 §6, 21 §3).
#[test]
fn a_request_the_worker_cannot_pay_for_is_answered_503_with_no_task() {
    use crate::downstream::h3::connection::MADE;
    locally(async {
        let storage = Storage::new(LIMIT);
        let (gate, asked) = (Rc::new(tokio::sync::Semaphore::new(1)), Rc::default());
        let server = serving_in(short(), Rc::clone(&storage), held_at(&gate, &asked)).await;
        let mut client = Client::connect(server.address, "a.test").await;
        assert_eq!(client.get("a.test", "/").await.final_status(), Some("200"));
        settled_in(&mut client, &storage).await;
        // Room for what quiche holds, and none for a request's task, nor for its refusal
        // but from the provision.
        let _elsewhere = storage.reserve(storage.room() - 512).unwrap();
        let made = MADE.get();
        let answer = client.get("a.test", "/").await;
        assert_eq!(answer.final_status(), Some("503"), "{answer:?}");
        assert!(answer.heads[0].iter().any(|(name, _)| name == "date"));
        assert_eq!(
            MADE.get(),
            made,
            "a task was made for a request not paid for"
        );
        assert_eq!(asked.get(), 1);
        assert_eq!(
            *server.refused.borrow(),
            [Refusal::Exhausted { call: false }]
        );
        assert_eq!(client.closed_by_server(), None);
        assert!(storage.used() <= LIMIT);
        // Nothing left of it in the connection: its slot went with the answer.
        assert!(server.connection(|state| state.streams.is_empty()));
    });
}

/// A request's head is charged with its task, by what it holds: one with a 16 KB field is
/// charged that much more than one without (16 §6). What quiche holds of the head while it
/// is decoded is charged apart, as quiche's.
#[test]
fn a_requests_head_is_charged_with_its_task() {
    use crate::downstream::h3::connection::{CHARGED, MADE};
    locally(async {
        let storage = Storage::new(LIMIT);
        let (gate, asked) = (Rc::new(tokio::sync::Semaphore::new(0)), Rc::default());
        let server = serving_in(short(), Rc::clone(&storage), held_at(&gate, &asked)).await;
        let mut client = Client::connect(server.address, "a.test").await;
        let made = MADE.get();
        let plain = client.request(&get("a.test", "/"), true);
        client.until(|_| MADE.get() > made).await;
        let small = CHARGED.get();
        let big = "a".repeat(16_000);
        let mut head = get("a.test", "/");
        head.push(("x-big", &big));
        let large = client.request(&head, true);
        client.until(|_| MADE.get() > made + 1).await;
        let charged = CHARGED.get();
        assert!(
            charged >= small + 16_000,
            "{charged} charged with a 16 KB field, {small} without"
        );
        gate.add_permits(2);
        assert_eq!(client.answer(plain).await.final_status(), Some("200"));
        assert_eq!(client.answer(large).await.final_status(), Some("200"));
        drop(server);
    });
}

/// A gRPC call the worker cannot pay a task for is told so as a call: `RESOURCE_EXHAUSTED`
/// in a trailers-only answer, as the core answers one it has no storage for (15 §6).
#[test]
fn a_grpc_call_the_worker_cannot_pay_for_is_told_resource_exhausted() {
    locally(async {
        let storage = Storage::new(LIMIT);
        let (gate, asked) = (Rc::new(tokio::sync::Semaphore::new(1)), Rc::default());
        let server = serving_in(short(), Rc::clone(&storage), held_at(&gate, &asked)).await;
        let mut client = Client::connect(server.address, "a.test").await;
        assert_eq!(client.get("a.test", "/").await.final_status(), Some("200"));
        settled_in(&mut client, &storage).await;
        let _elsewhere = storage.reserve(storage.room() - 512).unwrap();
        let call = [
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "a.test"),
            (":path", "/pkg.Service/Method"),
            ("content-type", "application/grpc"),
            ("te", "trailers"),
        ];
        let id = client.request(&call, true);
        let answer = client.answer(id).await;
        assert_eq!(answer.final_status(), Some("200"), "{answer:?}");
        assert!(
            answer.heads[0]
                .iter()
                .any(|(name, value)| name == "grpc-status" && value == "8"),
            "{answer:?}"
        );
        assert_eq!(asked.get(), 1);
        assert_eq!(
            *server.refused.borrow(),
            [Refusal::Exhausted { call: true }]
        );
    });
}

/// A worker short of even its provision for its own answers refuses the request with
/// `H3_REQUEST_REJECTED`, which says it was not processed: the client may send it again
/// (RFC 9114 §8.1). Nothing is answered, so nothing is recorded.
#[test]
fn a_worker_without_its_provision_rejects_the_request_it_cannot_pay_for() {
    use crate::downstream::h3::connection::MADE;
    locally(async {
        let storage = Storage::with_provision(LIMIT, 0);
        let (gate, asked) = (Rc::new(tokio::sync::Semaphore::new(1)), Rc::default());
        let server = serving_in(short(), Rc::clone(&storage), held_at(&gate, &asked)).await;
        let mut client = Client::connect(server.address, "a.test").await;
        assert_eq!(client.get("a.test", "/").await.final_status(), Some("200"));
        settled_in(&mut client, &storage).await;
        let _elsewhere = storage.reserve(storage.room() - 512).unwrap();
        let made = MADE.get();
        let answer = client.get("a.test", "/").await;
        assert_eq!(answer.reset, Some(code::REQUEST_REJECTED), "{answer:?}");
        assert_eq!(MADE.get(), made);
        assert_eq!(asked.get(), 1);
        assert!(server.refused.borrow().is_empty());
    });
}

/// An answer's body that hands over 16 KiB frames for ever, counting how many times it was
/// held back; `failing`, holding it back fails, its next poll saying so, as an answer's
/// whose socket storage had no room for.
struct Holding {
    held: Rc<Cell<usize>>,
    failing: bool,
    failed: bool,
}

impl crate::unread::HeldBack for Holding {
    fn held_back(self: Pin<&mut Self>) -> Result<(), crate::storage::Exhausted> {
        let this = self.get_mut();
        this.held.set(this.held.get() + 1);
        if this.failing {
            this.failed = true;
            return Err(crate::storage::Exhausted {
                wanted: 1,
                used: 0,
                limit: 0,
            });
        }
        Ok(())
    }
}

impl Body for Holding {
    type Data = Bytes;
    type Error = &'static str;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, &'static str>>> {
        if self.failed {
            return std::task::Poll::Ready(Some(Err("no room for its socket's buffer")));
        }
        std::task::Poll::Ready(Some(Ok(http_body::Frame::data(Bytes::from(vec![
            1;
            16 * 1024
        ])))))
    }
}

/// An answer its stream has no room for is held back while it waits: what its source's
/// socket goes on taking is charged (03 §9). One whose source storage has no room for fails,
/// and its stream is reset.
#[test]
fn an_answer_its_stream_has_no_room_for_is_held_back() {
    for failing in [false, true] {
        locally(async move {
            let held = Rc::new(Cell::new(0));
            let holding = Rc::clone(&held);
            let server = serving(short(), move |_request, _interim| {
                let held = Rc::clone(&holding);
                async move {
                    Answered::Map(Response::new(Holding {
                        held,
                        failing,
                        failed: false,
                    }))
                }
            })
            .await;
            let mut client = Client::connect_with(server.address, "a.test", |config| {
                // Room on the stream for little of the answer.
                config.set_initial_max_stream_data_bidi_local(1000);
            })
            .await;
            let id = client.request(&get("a.test", "/"), true);
            client.until(|_| held.get() > 0).await;
            if failing {
                client
                    .until(|client| {
                        client
                            .answers
                            .get(&id)
                            .is_some_and(|answer| answer.reset.is_some())
                    })
                    .await;
            }
        });
    }
}
