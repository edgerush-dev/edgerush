use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// Long enough for anything a test waits on to happen on a loaded machine.
const WAIT: Duration = Duration::from_secs(10);

/// The metrics serving on a port of their own.
struct Metrics {
    address: String,
    text: watch::Sender<Bytes>,
    stop: Option<oneshot::Sender<()>>,
    served: JoinHandle<()>,
}

impl Metrics {
    async fn start(text: &'static str, deadline: Duration) -> Self {
        Self::reading(text, String::new, deadline).await
    }

    /// Serving `text`, then what `read` writes as each scrape asks.
    async fn reading(
        text: &'static str,
        read: impl Fn() -> String + Send + Sync + 'static,
        deadline: Duration,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let (text, reading) = watch::channel(Bytes::from_static(text.as_bytes()));
        let (stop, stopped) = oneshot::channel();
        let served = tokio::spawn(serve(listener, reading, read, deadline, async move {
            let _ = stopped.await;
        }));
        Self {
            address,
            text,
            stop: Some(stop),
            served,
        }
    }

    /// The whole answer to `request`, sent on a connection of its own that it closes.
    async fn ask(&self, method: &str, path: &str) -> String {
        let mut stream = TcpStream::connect(&self.address).await.unwrap();
        let request =
            format!("{method} {path} HTTP/1.1\r\nhost: metrics.test\r\nconnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        tokio::time::timeout(WAIT, stream.read_to_string(&mut answer))
            .await
            .unwrap()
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

/// A scrape is given the latest text, as the Prometheus text format; `HEAD` its head alone.
#[tokio::test]
async fn a_scrape_is_given_the_latest_text() {
    let metrics = Metrics::start("a 1\n", DEADLINE).await;
    let answer = metrics.ask("GET", PATH).await;
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    assert!(
        answer
            .to_ascii_lowercase()
            .contains("\r\ncontent-type: text/plain; version=0.0.4; charset=utf-8\r\n"),
        "{answer}"
    );
    assert!(answer.ends_with("\r\n\r\na 1\n"), "{answer}");
    metrics.text.send_replace(Bytes::from_static(b"a 2\n"));
    assert!(metrics.ask("GET", PATH).await.ends_with("\r\n\r\na 2\n"));
    let head = metrics.ask("HEAD", PATH).await;
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(head.ends_with("\r\n\r\n"), "{head}");
}

/// What changes too often to be handed on each change is read as each scrape asks, after
/// the text.
#[tokio::test]
async fn what_is_read_as_a_scrape_asks_follows_the_text() {
    let reads = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let counting = std::sync::Arc::clone(&reads);
    let read = move || {
        let read = counting.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        format!("b {read}\n")
    };
    let metrics = Metrics::reading("a 1\n", read, DEADLINE).await;
    assert!(
        metrics
            .ask("GET", PATH)
            .await
            .ends_with("\r\n\r\na 1\nb 1\n")
    );
    assert!(
        metrics
            .ask("GET", PATH)
            .await
            .ends_with("\r\n\r\na 1\nb 2\n")
    );
}

/// Anywhere else is not found, and anything but `GET` and `HEAD` not allowed.
#[tokio::test]
async fn only_get_and_head_of_the_path_are_answered() {
    let metrics = Metrics::start("a 1\n", DEADLINE).await;
    let elsewhere = metrics.ask("GET", "/").await;
    assert!(
        elsewhere.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "{elsewhere}"
    );
    let posted = metrics.ask("POST", PATH).await;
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

/// A connection that sends nothing is closed at the deadline, and so is one kept open
/// after a scrape that sends nothing more.
#[tokio::test]
async fn a_connection_that_sends_nothing_is_closed() {
    let metrics = Metrics::start("a 1\n", Duration::from_millis(200)).await;
    let mut silent = TcpStream::connect(&metrics.address).await.unwrap();
    assert!(closed_within(&mut silent, WAIT).await);
    let mut kept = TcpStream::connect(&metrics.address).await.unwrap();
    kept.write_all(b"HEAD /metrics HTTP/1.1\r\nhost: metrics.test\r\n\r\n")
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        tokio::time::timeout(WAIT, kept.read_exact(&mut byte))
            .await
            .unwrap()
            .unwrap();
        head.push(byte[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(closed_within(&mut kept, WAIT).await);
}

/// Past `MOST` connections, the next waits in the backlog, answered once one ends.
#[tokio::test]
async fn past_the_most_connections_the_next_waits() {
    let metrics = Metrics::start("a 1\n", Duration::from_secs(600)).await;
    let mut open = Vec::new();
    for _ in 0..MOST {
        open.push(TcpStream::connect(&metrics.address).await.unwrap());
    }
    // Each taken before the next is asked: one asked of each that is answered says so.
    for stream in &mut open {
        stream
            .write_all(b"HEAD /metrics HTTP/1.1\r\nhost: metrics.test\r\n\r\n")
            .await
            .unwrap();
        let mut first = [0; 12];
        tokio::time::timeout(WAIT, stream.read_exact(&mut first))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&first, b"HTTP/1.1 200");
    }
    let mut waiting = TcpStream::connect(&metrics.address).await.unwrap();
    waiting
        .write_all(b"GET /metrics HTTP/1.1\r\nhost: metrics.test\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut answer = String::new();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(300),
            waiting.read_to_string(&mut answer)
        )
        .await
        .is_err(),
        "answered past the most: {answer}"
    );
    drop(open.pop());
    tokio::time::timeout(WAIT, waiting.read_to_string(&mut answer))
        .await
        .unwrap()
        .unwrap();
    assert!(answer.ends_with("\r\n\r\na 1\n"), "{answer}");
}

/// Told to stop, it stops, and its connections with it.
#[tokio::test]
async fn it_stops_when_told() {
    let mut metrics = Metrics::start("a 1\n", Duration::from_secs(600)).await;
    let mut open = TcpStream::connect(&metrics.address).await.unwrap();
    // Taken before it is told to stop.
    open.write_all(b"HEAD /metrics HTTP/1.1\r\nhost: metrics.test\r\n\r\n")
        .await
        .unwrap();
    let mut first = [0; 12];
    tokio::time::timeout(WAIT, open.read_exact(&mut first))
        .await
        .unwrap()
        .unwrap();
    let _ = metrics.stop.take().unwrap().send(());
    tokio::time::timeout(WAIT, &mut metrics.served)
        .await
        .unwrap()
        .unwrap();
    assert!(closed_within(&mut open, WAIT).await);
}

/// A head past the longest is refused, 431, and its connection closed, where it was read
/// on to hyper's own bound, fifty times that; one within it is answered (#844).
#[tokio::test]
async fn a_head_past_the_longest_is_refused() {
    let metrics = Metrics::start("a 1\n", Duration::from_secs(600)).await;
    let mut stream = TcpStream::connect(&metrics.address).await.unwrap();
    let head = format!(
        "GET /metrics HTTP/1.1\r\nhost: metrics.test\r\nx-pad: {}",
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
    let mut stream = TcpStream::connect(&metrics.address).await.unwrap();
    let head = format!(
        "GET /metrics HTTP/1.1\r\nhost: metrics.test\r\nconnection: close\r\nx-pad: {}\r\n\r\n",
        "a".repeat(HEAD - 100)
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut answer = String::new();
    tokio::time::timeout(WAIT, stream.read_to_string(&mut answer))
        .await
        .unwrap()
        .unwrap();
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
}

/// The bound is on what is read, a request's head: a text many times as long is given
/// whole.
#[tokio::test]
async fn a_text_longer_than_a_head_is_given_whole() {
    let text: &'static str = "a 1\n".repeat(16 * HEAD).leak();
    let metrics = Metrics::start(text, DEADLINE).await;
    let answer = metrics.ask("GET", PATH).await;
    assert!(
        answer.starts_with("HTTP/1.1 200 OK\r\n"),
        "{}",
        &answer[..64]
    );
    let (_, body) = answer.split_once("\r\n\r\n").unwrap();
    assert_eq!(body.len(), text.len());
    assert!(body == text);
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
