use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// Long enough for anything a test waits on to happen on a loaded machine.
const WAIT: Duration = Duration::from_secs(10);

/// The readiness serving on a port of its own.
struct Health {
    address: String,
    /// Whether the replica is ready: not, until a test says so.
    ready: watch::Sender<bool>,
    /// What its connections come to.
    connections: Arc<Connections>,
    stop: Option<oneshot::Sender<()>>,
    served: JoinHandle<()>,
}

impl Health {
    /// As a replica serves it, but for its `deadline`.
    async fn start(deadline: Duration) -> Self {
        Self::start_with(deadline, MOST).await
    }

    /// With `most` connections at once.
    async fn start_with(deadline: Duration, most: usize) -> Self {
        let listener = listen("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = TcpListener::from_std(listener).unwrap();
        Self::on(listener, deadline, most)
    }

    /// On `listener`, which may have connections waiting already.
    fn on(listener: TcpListener, deadline: Duration, most: usize) -> Self {
        let address = listener.local_addr().unwrap().to_string();
        let (ready, asked) = watch::channel(false);
        let (stop, stopped) = oneshot::channel();
        let connections = Connections::of(most);
        let counted = Arc::clone(&connections);
        let served = tokio::spawn(serve(listener, asked, deadline, counted, async move {
            let _ = stopped.await;
        }));
        Self {
            address,
            ready,
            connections,
            stop: Some(stop),
            served,
        }
    }

    /// A connection that sends nothing, once it is taken: `open` are then open.
    async fn idle(&self, open: usize) -> TcpStream {
        let stream = TcpStream::connect(&self.address).await.unwrap();
        self.until_open(open).await;
        stream
    }

    /// Waits until `open` connections are open.
    async fn until_open(&self, open: usize) {
        tokio::time::timeout(WAIT, async {
            while self.connections.open() != open {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{} open, not {open}", self.connections.open()));
    }

    /// The whole answer to `request`, asked on a connection of its own as a probe asks,
    /// without asking for it to be closed: it is, once answered.
    async fn ask(&self, method: &str, path: &str) -> String {
        let mut stream = TcpStream::connect(&self.address).await.unwrap();
        let request = format!("{method} {path} HTTP/1.1\r\nhost: health.test\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        tokio::time::timeout(WAIT, stream.read_to_string(&mut answer))
            .await
            .expect("the connection was not closed once answered")
            .unwrap();
        answer
    }
}

/// Whether `stream` is closed, by the server, within `within`: nothing more to read.
async fn closed_within(stream: &mut TcpStream, within: Duration) -> bool {
    let mut rest = Vec::new();
    matches!(
        tokio::time::timeout(within, stream.read_to_end(&mut rest)).await,
        Ok(Ok(_))
    )
}

/// Long enough for a connection that is to be closed to have been, and short enough to
/// wait out for each one that is not.
const STILL: Duration = Duration::from_millis(200);

/// Whether `stream` is still open after [`STILL`], nothing read from it.
async fn still_open(stream: &mut TcpStream) -> bool {
    let mut byte = [0];
    tokio::time::timeout(STILL, stream.read(&mut byte))
        .await
        .is_err()
}

/// A probe is answered 503 while the replica is not ready and 200 once it is, as it is
/// when asked; `HEAD` the same, its head alone. Each connection is closed once answered.
#[tokio::test]
async fn a_probe_is_told_whether_the_replica_is_ready() {
    let health = Health::start(DEADLINE).await;
    let unready = "HTTP/1.1 503 Service Unavailable\r\n";
    let answer = health.ask("GET", PATH).await;
    assert!(answer.starts_with(unready), "{answer}");
    let head = health.ask("HEAD", PATH).await;
    assert!(head.starts_with(unready), "{head}");
    health.ready.send_replace(true);
    let answer = health.ask("GET", PATH).await;
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    assert!(answer.ends_with("\r\n\r\nready\n"), "{answer}");
    let head = health.ask("HEAD", PATH).await;
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(head.ends_with("\r\n\r\n"), "{head}");
    // What makes it ready is the caller's: told it no longer is, it says so.
    health.ready.send_replace(false);
    let answer = health.ask("GET", PATH).await;
    assert!(answer.starts_with(unready), "{answer}");
}

/// Anywhere else is not found, and anything but `GET` and `HEAD` not allowed.
#[tokio::test]
async fn only_get_and_head_of_the_path_are_answered() {
    let health = Health::start(DEADLINE).await;
    let elsewhere = health.ask("GET", "/metrics").await;
    assert!(
        elsewhere.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "{elsewhere}"
    );
    let posted = health.ask("POST", PATH).await;
    assert!(
        posted.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
        "{posted}"
    );
    assert!(
        posted
            .to_ascii_lowercase()
            .contains("\r\nallow: get, head\r\n"),
        "{posted}"
    );
}

/// A connection that sends nothing is closed at the deadline, and so is one that sends
/// part of a head and no more.
#[tokio::test]
async fn a_connection_is_held_no_longer_than_the_deadline() {
    let health = Health::start(Duration::from_millis(200)).await;
    let mut silent = TcpStream::connect(&health.address).await.unwrap();
    assert!(closed_within(&mut silent, WAIT).await);
    let mut partial = TcpStream::connect(&health.address).await.unwrap();
    partial.write_all(b"GET /ready HTTP/1.1\r\n").await.unwrap();
    assert!(closed_within(&mut partial, WAIT).await);
}

/// However many connections are held open idle, a probe is answered: with the most open,
/// the oldest is closed for it.
#[tokio::test]
async fn idle_connections_do_not_keep_a_probe_out() {
    // A deadline far off, so that the idle ones stay for the whole test.
    let health = Health::start_with(Duration::from_secs(600), 8).await;
    health.ready.send_replace(true);
    let mut idle = Vec::new();
    for _ in 0..64 {
        idle.push(TcpStream::connect(&health.address).await.unwrap());
    }
    let answer = tokio::time::timeout(Duration::from_secs(5), health.ask("GET", PATH))
        .await
        .expect("a probe was kept out by idle connections");
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    assert!(health.connections.open() <= 8);
    drop(idle);
}

/// With the most open, the next connection taken closes the oldest, unanswered, and no
/// other: never more than the most are open, and each one closed so is counted.
#[tokio::test]
async fn at_the_most_open_the_oldest_is_given_up_for_the_next() {
    let health = Health::start_with(Duration::from_secs(600), 3).await;
    let mut first = health.idle(1).await;
    let mut second = health.idle(2).await;
    let mut third = health.idle(3).await;
    assert_eq!(health.connections.given_up(), 0);
    assert!(still_open(&mut first).await);
    let mut fourth = TcpStream::connect(&health.address).await.unwrap();
    assert!(closed_within(&mut first, WAIT).await);
    health.until_open(3).await;
    assert_eq!(health.connections.given_up(), 1);
    for open in [&mut second, &mut third, &mut fourth] {
        assert!(still_open(open).await);
    }
    // And the next the oldest then: the second.
    let mut fifth = TcpStream::connect(&health.address).await.unwrap();
    assert!(closed_within(&mut second, WAIT).await);
    health.until_open(3).await;
    assert_eq!(health.connections.given_up(), 2);
    for open in [&mut third, &mut fourth, &mut fifth] {
        assert!(still_open(open).await);
    }
}

/// A connection that has ended holds no place: with one of the most gone, the next is taken
/// and nobody closed for it; and the oldest given up after that is the oldest still open,
/// whatever ended between.
#[tokio::test]
async fn one_that_ended_holds_no_place_and_is_passed_over() {
    let health = Health::start_with(Duration::from_secs(600), 3).await;
    let first = health.idle(1).await;
    let mut second = health.idle(2).await;
    let mut third = health.idle(3).await;
    // The oldest leaves by itself.
    drop(first);
    health.until_open(2).await;
    let mut fourth = health.idle(3).await;
    assert_eq!(health.connections.given_up(), 0);
    let mut fifth = TcpStream::connect(&health.address).await.unwrap();
    assert!(closed_within(&mut second, WAIT).await);
    health.until_open(3).await;
    assert_eq!(health.connections.given_up(), 1);
    for open in [&mut third, &mut fourth, &mut fifth] {
        assert!(still_open(open).await);
    }
}

/// Connections that came and went behind an older one still open leave it open, and the
/// count of those open right.
#[tokio::test]
async fn many_come_and_gone_behind_an_old_one_leave_it_open() {
    let health = Health::start_with(Duration::from_secs(600), 4).await;
    health.ready.send_replace(true);
    let mut old = health.idle(1).await;
    for _ in 0..40 {
        let answer = health.ask("GET", PATH).await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    }
    health.until_open(1).await;
    assert_eq!(health.connections.given_up(), 0);
    assert!(still_open(&mut old).await);
}

/// What is kept of the connections taken is never more than twice the most, however many
/// end behind an older one still open; and the oldest still open is found past those that
/// ended before it, in the order they came.
#[tokio::test]
async fn what_is_kept_of_those_taken_is_bounded() {
    let mut tasks = JoinSet::new();
    let mut taken = Taken::new(4);
    let ended = tasks.spawn(async {});
    while !ended.is_finished() {
        tokio::task::yield_now().await;
    }
    taken.push(ended);
    let old = tasks.spawn(std::future::pending::<()>());
    let old_id = old.id();
    taken.push(old);
    for _ in 0..100 {
        let ended = tasks.spawn(async {});
        while !ended.is_finished() {
            tokio::task::yield_now().await;
        }
        taken.push(ended);
        assert!(taken.order.len() <= 8, "{}", taken.order.len());
    }
    let newer = tasks.spawn(std::future::pending::<()>());
    let newer_id = newer.id();
    taken.push(newer);
    assert_eq!(taken.oldest_open().map(|open| open.id()), Some(old_id));
    assert_eq!(taken.oldest_open().map(|open| open.id()), Some(newer_id));
    assert!(taken.oldest_open().is_none());
    assert!(taken.order.is_empty());
}

/// A connection whose request came with it is answered before a later one can close it,
/// even where one alone may be open: each connection taken has its turn before the next
/// is.
#[tokio::test]
async fn a_request_that_came_with_its_connection_is_answered_before_the_next_is_taken() {
    let listener = listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = listener.local_addr().unwrap();
    // All waiting in the backlog, their requests sent, before the first is taken.
    let waiting: Vec<std::net::TcpStream> = (0..20)
        .map(|_| {
            use std::io::Write;
            let mut stream = std::net::TcpStream::connect(address).unwrap();
            stream
                .write_all(b"GET /ready HTTP/1.1\r\nhost: health.test\r\n\r\n")
                .unwrap();
            stream
        })
        .collect();
    let listener = TcpListener::from_std(listener).unwrap();
    let health = Health::on(listener, Duration::from_secs(600), 1);
    health.ready.send_replace(true);
    for stream in waiting {
        stream.set_nonblocking(true).unwrap();
        let mut stream = TcpStream::from_std(stream).unwrap();
        let mut answer = String::new();
        tokio::time::timeout(WAIT, stream.read_to_string(&mut answer))
            .await
            .expect("the connection was not closed")
            .unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer:?}");
    }
    assert_eq!(health.connections.given_up(), 0);
}

/// A head longer than the longest allowed is answered 431 once that much of it has come,
/// and the connection closed: no more of it is read or held.
#[tokio::test]
async fn a_head_past_the_longest_is_refused() {
    let health = Health::start(Duration::from_secs(600)).await;
    let mut stream = TcpStream::connect(&health.address).await.unwrap();
    let head = format!(
        "GET /ready HTTP/1.1\r\nhost: health.test\r\nx-pad: {}",
        "a".repeat(HEAD)
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut answer = String::new();
    tokio::time::timeout(WAIT, stream.read_to_string(&mut answer))
        .await
        .expect("a head never ended was neither refused nor closed")
        .unwrap();
    assert!(
        answer.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
        "{answer}"
    );
    // One just within it is answered.
    let mut stream = TcpStream::connect(&health.address).await.unwrap();
    let head = format!(
        "GET /ready HTTP/1.1\r\nhost: health.test\r\nx-pad: {}\r\n\r\n",
        "a".repeat(HEAD - 100)
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut answer = String::new();
    tokio::time::timeout(WAIT, stream.read_to_string(&mut answer))
        .await
        .unwrap()
        .unwrap();
    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
}

/// Its listener gives each connection the small receive buffer, whatever the system's own.
#[test]
fn its_listener_gives_each_connection_the_small_receive_buffer() {
    let listener = listen("127.0.0.1:0".parse().unwrap()).unwrap();
    listener.set_nonblocking(false).unwrap();
    let _caller = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (taken, _) = listener.accept().unwrap();
    let held = socket2::SockRef::from(&taken).recv_buffer_size().unwrap();
    assert!(
        (RECEIVE_BUFFER..=2 * RECEIVE_BUFFER).contains(&held),
        "{held}"
    );
}

/// Its connections are shown under the names its process gives them: those open, and those
/// given up.
#[tokio::test]
async fn its_connections_are_shown() {
    let health = Health::start_with(Duration::from_secs(600), 2).await;
    let _first = health.idle(1).await;
    let _second = health.idle(2).await;
    let _third = TcpStream::connect(&health.address).await.unwrap();
    tokio::time::timeout(WAIT, async {
        while health.connections.given_up() != 1 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    health.until_open(2).await;
    assert_eq!(
        exposition("edgerush_test", &health.connections),
        "# HELP edgerush_test_readiness_connections Connections open on the readiness probe's \
         listener, at most 2: with that many, the next one taken closes the oldest.\n\
         # TYPE edgerush_test_readiness_connections gauge\n\
         edgerush_test_readiness_connections 2\n\
         # HELP edgerush_test_readiness_connections_given_up_total Connections on the readiness \
         probe's listener closed unanswered, the oldest each time, to take a newer one with the \
         most open.\n\
         # TYPE edgerush_test_readiness_connections_given_up_total counter\n\
         edgerush_test_readiness_connections_given_up_total 1\n"
    );
}

/// Told to stop, it stops, and its connections with it.
#[tokio::test]
async fn it_stops_when_told() {
    let mut health = Health::start(Duration::from_secs(600)).await;
    let mut open = TcpStream::connect(&health.address).await.unwrap();
    // Taken before it is told to stop: a probe on another connection answered.
    let answer = health.ask("GET", PATH).await;
    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
    let _ = health.stop.take().unwrap().send(());
    tokio::time::timeout(WAIT, &mut health.served)
        .await
        .unwrap()
        .unwrap();
    assert!(closed_within(&mut open, WAIT).await);
}
