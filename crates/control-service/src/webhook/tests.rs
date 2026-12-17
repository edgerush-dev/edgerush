use super::*;
use crate::{CertificateFiles, webhook_acceptor};
use boring::ssl::{SslConnector, SslMethod, SslVerifyMode};
use boring::x509::X509;
use boring::x509::store::X509StoreBuilder;
use edgerush_certificates::testing::Authority;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

/// Long enough for anything a test waits on to happen on a loaded machine.
const WAIT: Duration = Duration::from_secs(10);

/// A webhook serving on a port of its own, its answers each the length of the review it
/// was sent, and how many it was asked to answer.
struct Webhook {
    address: String,
    tls: watch::Sender<Arc<SslAcceptor>>,
    asked: Arc<AtomicUsize>,
    /// What its connections come to.
    connections: Arc<Connections>,
    /// The connections it gave up, as it told them.
    told: mpsc::UnboundedReceiver<GivenUp>,
    stop: Option<oneshot::Sender<()>>,
    served: JoinHandle<()>,
}

impl Webhook {
    async fn start(authority: &Authority, bounds: Bounds) -> Self {
        Self::start_with(authority, bounds, Connections::new()).await
    }

    /// With `connections`' bounds.
    async fn start_with(
        authority: &Authority,
        bounds: Bounds,
        connections: Arc<Connections>,
    ) -> Self {
        let listener = listen("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = TcpListener::from_std(listener).unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let acceptor = webhook_acceptor(&authority.issue(&["webhook.test"])).unwrap();
        let (tls, accepting) = watch::channel(Arc::new(acceptor));
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&asked);
        let (telling, told) = mpsc::unbounded_channel();
        let (stop, stopped) = oneshot::channel();
        let served = tokio::spawn(serve(
            listener,
            accepting,
            bounds,
            Arc::clone(&connections),
            move |given_up| {
                let _ = telling.send(given_up);
            },
            move |review| {
                counted.fetch_add(1, Ordering::SeqCst);
                Answer {
                    status: StatusCode::OK,
                    body: format!("{{\"length\":{}}}", review.len()).into_bytes(),
                }
            },
            async move {
                let _ = stopped.await;
            },
        ));
        Self {
            address,
            tls,
            asked,
            connections,
            told,
            stop: Some(stop),
            served,
        }
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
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

    /// Waits until the bodies being read count `held` bytes.
    async fn until_held(&self, held: usize) {
        let now = || self.connections.reading().held;
        tokio::time::timeout(WAIT, async {
            while now() != held {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{} bytes being read, not {held}", now()));
    }

    /// Waits until `reading` bodies are being read.
    async fn until_reading(&self, reading: usize) {
        let now = || self.connections.reading().order.len();
        tokio::time::timeout(WAIT, async {
            while now() != reading {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{} being read, not {reading}", now()));
    }

    async fn stop(mut self) {
        let _ = self.stop.take().unwrap().send(());
        tokio::time::timeout(Duration::from_secs(5), self.served)
            .await
            .expect("still serving after it was stopped")
            .unwrap();
    }
}

/// The API server's TLS as the test makes it: no certificate of its own, `authority`
/// trusted, offering `alpn`.
fn client(authority: &Authority, alpn: &[u8]) -> SslConnector {
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    let mut trusted = X509StoreBuilder::new().unwrap();
    for certificate in X509::stack_from_pem(authority.pem().as_bytes()).unwrap() {
        trusted.add_cert(certificate).unwrap();
    }
    builder.set_verify_cert_store(trusted.build()).unwrap();
    builder.set_verify(SslVerifyMode::PEER);
    if !alpn.is_empty() {
        builder.set_alpn_protos(alpn).unwrap();
    }
    builder.build()
}

const HTTP1: &[u8] = b"\x08http/1.1";
const H2: &[u8] = b"\x02h2";
/// As curl and Go's clients offer: HTTP/2 first.
const H2_THEN_HTTP1: &[u8] = b"\x02h2\x08http/1.1";

async fn secured(
    address: &str,
    tls: &SslConnector,
    name: &str,
) -> Result<tokio_boring::SslStream<TcpStream>, tokio_boring::HandshakeError<TcpStream>> {
    let socket = TcpStream::connect(address).await.unwrap();
    tokio_boring::connect(tls.configure().unwrap(), name, socket).await
}

/// What the webhook sends back to `request`, written as it is over HTTP/1.1, until it
/// closes the connection.
async fn http1(address: &str, tls: &SslConnector, request: &[u8]) -> String {
    let mut stream = secured(address, tls, "webhook.test").await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut read = Vec::new();
    let reading = async {
        let mut buffer = [0; 4096];
        // A close without TLS's own goodbye ends it as well as one with.
        while let Ok(count @ 1..) = stream.read(&mut buffer).await {
            read.extend_from_slice(&buffer[..count]);
        }
    };
    tokio::time::timeout(Duration::from_secs(5), reading)
        .await
        .expect("the connection was not closed");
    String::from_utf8_lossy(&read).into_owned()
}

fn post(path: &str, body: &str) -> Vec<u8> {
    format!(
        "POST {path} HTTP/1.1\r\nhost: webhook.test\r\ncontent-type: application/json\r\n\
         content-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_review_posted_is_answered_as_the_caller_says() {
    let authority = Authority::new("webhook");
    let webhook = Webhook::start(&authority, Bounds::default()).await;
    let said = http1(
        &webhook.address,
        &client(&authority, HTTP1),
        &post(PATH, "{\"a\":1}"),
    )
    .await;
    assert!(said.starts_with("HTTP/1.1 200 OK\r\n"), "{said}");
    assert!(
        said.contains("content-type: application/json\r\n"),
        "{said}"
    );
    assert!(said.ends_with("\r\n\r\n{\"length\":7}"), "{said}");
    // No ALPN offered at all, or only what the webhook does not speak: HTTP/1.1, as with
    // it offered.
    for offered in [&b""[..], b"\x08spdy/3.1"] {
        let said = http1(
            &webhook.address,
            &client(&authority, offered),
            &post(PATH, "{}"),
        )
        .await;
        assert!(said.ends_with("{\"length\":2}"), "{said}");
    }
    assert_eq!(webhook.asked(), 3);
    webhook.stop().await;
}

/// HTTP/2 is never chosen, whatever a client offers: one that offers it beside HTTP/1.1 has
/// HTTP/1.1, one that offers it alone has nothing named, and is spoken HTTP/1.1 to, so that
/// its HTTP/2 is never served (#846).
#[tokio::test(flavor = "multi_thread")]
async fn http2_is_never_chosen_whatever_is_offered() {
    let authority = Authority::new("webhook");
    let webhook = Webhook::start(&authority, Bounds::default()).await;
    let chosen = secured(
        &webhook.address,
        &client(&authority, H2_THEN_HTTP1),
        "webhook.test",
    )
    .await
    .unwrap()
    .ssl()
    .selected_alpn_protocol()
    .map(<[u8]>::to_vec);
    assert_eq!(chosen.as_deref(), Some(&b"http/1.1"[..]));
    let said = http1(
        &webhook.address,
        &client(&authority, H2_THEN_HTTP1),
        &post(PATH, "{}"),
    )
    .await;
    assert!(said.ends_with("{\"length\":2}"), "{said}");
    let alone = secured(&webhook.address, &client(&authority, H2), "webhook.test")
        .await
        .unwrap();
    assert_eq!(alone.ssl().selected_alpn_protocol(), None);
    drop(alone);
    // HTTP/2 spoken all the same, its preface and a request: never answered as one, and the
    // connection closed.
    let said = http1(
        &webhook.address,
        &client(&authority, H2),
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00",
    )
    .await;
    assert!(!said.contains(" 200 "), "{said:?}");
    assert_eq!(webhook.asked(), 1);
    webhook.stop().await;
}

/// A head of [`HEAD`] bytes is read; one longer is answered 431, never handed on, and the
/// connection closed.
#[tokio::test(flavor = "multi_thread")]
async fn a_head_past_its_bound_is_refused_and_never_handed_on() {
    let authority = Authority::new("webhook");
    let webhook = Webhook::start(&authority, Bounds::default()).await;
    let tls = client(&authority, HTTP1);
    let head = |padding: usize| {
        format!(
            "POST {PATH} HTTP/1.1\r\nhost: webhook.test\r\nx-padding: {}\r\n\
             content-length: 2\r\nconnection: close\r\n\r\n{{}}",
            "p".repeat(padding)
        )
        .into_bytes()
    };
    // Well within it, as a token an admission config gives the API server can make one.
    let said = http1(&webhook.address, &tls, &head(HEAD / 2)).await;
    assert!(said.ends_with("{\"length\":2}"), "{said}");
    let said = http1(&webhook.address, &tls, &head(HEAD)).await;
    assert!(
        said.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
        "{said}"
    );
    assert_eq!(webhook.asked(), 1);
    webhook.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn its_certificate_files_are_read_again_as_they_change() {
    let dir = std::env::temp_dir().join("edgerush-control-service-webhook-files");
    std::fs::create_dir_all(&dir).unwrap();
    let files = CertificateFiles {
        certificate: dir.join("tls.crt"),
        key: dir.join("tls.key"),
    };
    // Each file put in place whole, as Kubernetes swaps a mounted Secret's.
    let put = |path: &std::path::Path, contents: &str| {
        let beside = path.with_extension("partial");
        std::fs::write(&beside, contents).unwrap();
        std::fs::rename(&beside, path).unwrap();
    };
    put(&files.certificate, "first");
    put(&files.key, "key");
    let first = files.read().await.unwrap();
    assert_eq!((first.chain.as_str(), first.key.as_str()), ("first", "key"));
    let (seen, mut changes) = tokio::sync::mpsc::unbounded_channel();
    let rereading = tokio::spawn(crate::reread(
        files.clone(),
        first,
        Duration::from_millis(20),
        move |changed| {
            let _ = seen.send(changed.map(|now| now.chain.clone()).map_err(Clone::clone));
        },
    ));
    put(&files.certificate, "second");
    let changed = tokio::time::timeout(Duration::from_secs(5), changes.recv())
        .await
        .expect("no change handed on")
        .unwrap();
    assert_eq!(changed, Ok("second".to_owned()));
    rereading.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_other_than_200_goes_as_plain_text() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let authority = Authority::new("webhook");
    let acceptor = webhook_acceptor(&authority.issue(&["webhook.test"])).unwrap();
    let (_tls, accepting) = watch::channel(Arc::new(acceptor));
    let served = tokio::spawn(serve(
        listener,
        accepting,
        Bounds::default(),
        Connections::new(),
        |_| {},
        |_| Answer {
            status: StatusCode::SERVICE_UNAVAILABLE,
            body: b"not ready".to_vec(),
        },
        std::future::pending(),
    ));
    let said = http1(&address, &client(&authority, HTTP1), &post(PATH, "{}")).await;
    assert!(
        said.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
        "{said}"
    );
    assert!(
        said.contains("content-type: text/plain; charset=utf-8\r\n"),
        "{said}"
    );
    assert!(said.ends_with("\r\n\r\nnot ready"), "{said}");
    served.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn another_path_or_method_is_no_review_and_never_handed_on() {
    let authority = Authority::new("webhook");
    let webhook = Webhook::start(&authority, Bounds::default()).await;
    let tls = client(&authority, HTTP1);
    let said = http1(&webhook.address, &tls, &post("/validate/more", "{}")).await;
    assert!(said.starts_with("HTTP/1.1 404 Not Found\r\n"), "{said}");
    let said = http1(&webhook.address, &tls, &post("/", "{}")).await;
    assert!(said.starts_with("HTTP/1.1 404 Not Found\r\n"), "{said}");
    let get = b"GET /validate HTTP/1.1\r\nhost: webhook.test\r\nconnection: close\r\n\r\n";
    let said = http1(&webhook.address, &tls, get).await;
    assert!(
        said.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
        "{said}"
    );
    let put = b"PUT /validate HTTP/1.1\r\nhost: webhook.test\r\ncontent-length: 2\r\n\
                connection: close\r\n\r\n{}";
    let said = http1(&webhook.address, &tls, put).await;
    assert!(
        said.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
        "{said}"
    );
    assert_eq!(webhook.asked(), 0);
    webhook.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_over_the_bound_is_refused_and_never_handed_on() {
    let authority = Authority::new("webhook");
    let bounds = Bounds {
        most: 64,
        ..Bounds::default()
    };
    let webhook = Webhook::start(&authority, bounds).await;
    let at_most = "x".repeat(64);
    let said = http1(
        &webhook.address,
        &client(&authority, HTTP1),
        &post(PATH, &at_most),
    )
    .await;
    assert!(said.ends_with("{\"length\":64}"), "{said}");
    let over = "x".repeat(65);
    let said = http1(
        &webhook.address,
        &client(&authority, HTTP1),
        &post(PATH, &over),
    )
    .await;
    assert!(
        said.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
        "{said}"
    );
    // Without a length said first: chunked, the bound found as it is read.
    let chunked = format!(
        "POST {PATH} HTTP/1.1\r\nhost: webhook.test\r\ntransfer-encoding: chunked\r\n\
         connection: close\r\n\r\n20\r\n{0}\r\n20\r\n{0}\r\n20\r\n{0}\r\n0\r\n\r\n",
        "y".repeat(32)
    );
    let said = http1(
        &webhook.address,
        &client(&authority, HTTP1),
        chunked.as_bytes(),
    )
    .await;
    assert!(
        said.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
        "{said}"
    );
    assert_eq!(webhook.asked(), 1);
    webhook.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_head_or_body_that_does_not_come_in_time_is_given_up() {
    let authority = Authority::new("webhook");
    let bounds = Bounds {
        deadline: Duration::from_millis(300),
        ..Bounds::default()
    };
    let webhook = Webhook::start(&authority, bounds).await;
    let tls = client(&authority, HTTP1);
    // A body said to be ten bytes, of which one comes.
    let started = tokio::time::Instant::now();
    let said = http1(
        &webhook.address,
        &tls,
        format!("POST {PATH} HTTP/1.1\r\nhost: webhook.test\r\ncontent-length: 10\r\n\r\nx")
            .as_bytes(),
    )
    .await;
    assert!(
        said.starts_with("HTTP/1.1 408 Request Timeout\r\n"),
        "{said}"
    );
    assert!(started.elapsed() >= Duration::from_millis(300));
    // A head that never ends: the connection is closed.
    let said = http1(
        &webhook.address,
        &tls,
        b"POST /validate HTTP/1.1\r\nhost: webh",
    )
    .await;
    assert!(!said.contains(" 200 "), "{said}");
    assert_eq!(webhook.asked(), 0);
    webhook.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn its_client_needs_no_certificate_and_one_replaced_serves_the_next_connection() {
    let authority = Authority::new("webhook");
    let webhook = Webhook::start(&authority, Bounds::default()).await;
    let tls = client(&authority, HTTP1);
    // The test's client presents none: served all the same.
    let said = http1(&webhook.address, &tls, &post(PATH, "{}")).await;
    assert!(said.starts_with("HTTP/1.1 200 OK\r\n"), "{said}");
    webhook.tls.send_replace(Arc::new(
        webhook_acceptor(&authority.issue(&["renamed.test"])).unwrap(),
    ));
    assert!(
        secured(&webhook.address, &tls, "webhook.test")
            .await
            .is_err()
    );
    assert!(
        secured(&webhook.address, &tls, "renamed.test")
            .await
            .is_ok()
    );
    webhook.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn stopping_ends_the_connections_still_open() {
    let authority = Authority::new("webhook");
    let webhook = Webhook::start(&authority, Bounds::default()).await;
    // A connection kept open once answered, as the API server keeps its own.
    let mut stream = secured(&webhook.address, &client(&authority, HTTP1), "webhook.test")
        .await
        .unwrap();
    let kept =
        format!("POST {PATH} HTTP/1.1\r\nhost: webhook.test\r\ncontent-length: 2\r\n\r\n{{}}");
    stream.write_all(kept.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let mut buffer = [0; 4096];
    while !answer.ends_with(b"{\"length\":2}") {
        let count = stream.read(&mut buffer).await.unwrap();
        assert!(count > 0, "closed before its answer");
        answer.extend_from_slice(&buffer[..count]);
    }
    let connected = tokio::spawn(async move {
        // Until the webhook ends it, with TLS's goodbye or without.
        while let Ok(1..) = stream.read(&mut buffer).await {}
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!connected.is_finished());
    webhook.stop().await;
    tokio::time::timeout(Duration::from_secs(5), connected)
        .await
        .expect("the connection was left open")
        .unwrap();
}

/// Whether `stream` is closed, by the webhook, within `within`: nothing more to read.
async fn closed_within(stream: &mut TcpStream, within: Duration) -> bool {
    let mut rest = Vec::new();
    matches!(
        tokio::time::timeout(within, stream.read_to_end(&mut rest)).await,
        Ok(Ok(_))
    )
}

/// What `stream`, over TLS, was sent before the webhook closed it, if it did within
/// `within`: with TLS's goodbye or without, as a connection given up has none.
async fn secured_closed_within(
    stream: &mut tokio_boring::SslStream<TcpStream>,
    within: Duration,
) -> Option<Vec<u8>> {
    let mut said = Vec::new();
    let mut buffer = [0; 4096];
    let closed = async {
        while let Ok(count @ 1..) = stream.read(&mut buffer).await {
            said.extend_from_slice(&buffer[..count]);
        }
    };
    tokio::time::timeout(within, closed).await.ok()?;
    Some(said)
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

/// With the most open, the next connection taken closes the oldest, whatever it is doing
/// (here its handshake), and no other: never more than the most are open, and each one
/// closed so is counted and told, with where the newer one came from.
#[tokio::test(flavor = "multi_thread")]
async fn at_the_most_open_the_oldest_is_given_up_for_the_next_and_told() {
    let authority = Authority::new("webhook");
    let mut webhook =
        Webhook::start_with(&authority, Bounds::default(), Connections::of(3, BODIES)).await;
    let mut first = webhook.idle(1).await;
    let mut second = webhook.idle(2).await;
    let mut third = webhook.idle(3).await;
    assert_eq!(webhook.connections.given_up(Why::Connections), 0);
    assert!(still_open(&mut first).await);
    let mut fourth = TcpStream::connect(&webhook.address).await.unwrap();
    assert!(closed_within(&mut first, WAIT).await);
    webhook.until_open(3).await;
    assert_eq!(webhook.connections.given_up(Why::Connections), 1);
    let told = tokio::time::timeout(WAIT, webhook.told.recv())
        .await
        .expect("not told")
        .unwrap();
    assert_eq!(
        told,
        GivenUp {
            why: Why::Connections,
            newer: fourth.local_addr().unwrap(),
            given_up: 1,
            most: 3,
        }
    );
    for open in [&mut second, &mut third, &mut fourth] {
        assert!(still_open(open).await);
    }
    // And the next the oldest then: the second.
    let mut fifth = TcpStream::connect(&webhook.address).await.unwrap();
    assert!(closed_within(&mut second, WAIT).await);
    webhook.until_open(3).await;
    assert_eq!(webhook.connections.given_up(Why::Connections), 2);
    for open in [&mut third, &mut fourth, &mut fifth] {
        assert!(still_open(open).await);
    }
    webhook.stop().await;
}

/// Connections held idle do not keep a review out: each newer one closes the oldest, and
/// the review's, the newest, is answered.
#[tokio::test(flavor = "multi_thread")]
async fn idle_connections_do_not_keep_a_review_out() {
    let authority = Authority::new("webhook");
    let webhook =
        Webhook::start_with(&authority, Bounds::default(), Connections::of(8, BODIES)).await;
    let mut idle = Vec::new();
    for _ in 0..64 {
        idle.push(TcpStream::connect(&webhook.address).await.unwrap());
    }
    let said = tokio::time::timeout(
        Duration::from_secs(5),
        http1(
            &webhook.address,
            &client(&authority, HTTP1),
            &post(PATH, "{}"),
        ),
    )
    .await
    .expect("a review was kept out by idle connections");
    assert!(said.starts_with("HTTP/1.1 200 OK\r\n"), "{said}");
    assert!(webhook.connections.open() <= 8);
    assert!(webhook.connections.given_up(Why::Connections) >= 56);
    drop(idle);
    webhook.stop().await;
}

/// A request whose body has started and not all come: a review of 1 KiB, its first byte
/// sent.
fn started() -> String {
    started_with("content-length: 1024")
}

/// The rest of [`started`]'s body.
fn rest() -> String {
    "x".repeat(1023)
}

/// What the webhook answers on `stream` once the rest of its body is sent.
async fn answered(stream: &mut tokio_boring::SslStream<TcpStream>) -> String {
    stream.write_all(rest().as_bytes()).await.unwrap();
    let mut said = Vec::new();
    let mut buffer = [0; 4096];
    tokio::time::timeout(WAIT, async {
        while !said.ends_with(b"{\"length\":1024}") {
            let count = stream.read(&mut buffer).await.unwrap();
            assert!(count > 0, "closed before its answer");
            said.extend_from_slice(&buffer[..count]);
        }
    })
    .await
    .expect("not answered");
    String::from_utf8_lossy(&said).into_owned()
}

/// A request whose body has started and not all come, `head` saying how long it is: its
/// first byte sent.
fn started_with(head: &str) -> String {
    format!("POST {PATH} HTTP/1.1\r\nhost: webhook.test\r\n{head}\r\n\r\nx")
}

/// Bodies given far longer than a test waits, so that only a newer body ends one.
fn waiting_bounds() -> Bounds {
    Bounds {
        deadline: WAIT * 6,
        ..Bounds::default()
    }
}

/// With its bytes of bodies being read, the next body that does not fit closes the
/// connection of the one that started first, and no other: counted and told, with where the
/// newer body came from. The others' reviews are answered once their bodies come.
#[tokio::test(flavor = "multi_thread")]
async fn past_its_bytes_of_bodies_the_first_ones_connection_is_given_up_and_told() {
    let authority = Authority::new("webhook");
    let mut webhook =
        Webhook::start_with(&authority, waiting_bounds(), Connections::of(MOST, 2048)).await;
    let tls = client(&authority, HTTP1);
    let mut reading = Vec::new();
    for count in 1..=2 {
        let mut stream = secured(&webhook.address, &tls, "webhook.test")
            .await
            .unwrap();
        stream.write_all(started().as_bytes()).await.unwrap();
        webhook.until_reading(count).await;
        reading.push(stream);
    }
    assert_eq!(webhook.connections.given_up(Why::Bodies), 0);
    let mut third = secured(&webhook.address, &tls, "webhook.test")
        .await
        .unwrap();
    third.write_all(started().as_bytes()).await.unwrap();
    // Closed with no answer: its review is the API server's to admit.
    assert_eq!(
        secured_closed_within(&mut reading[0], WAIT).await,
        Some(Vec::new())
    );
    webhook.until_reading(2).await;
    assert_eq!(webhook.connections.given_up(Why::Bodies), 1);
    assert_eq!(webhook.connections.given_up(Why::Connections), 0);
    let told = tokio::time::timeout(WAIT, webhook.told.recv())
        .await
        .expect("not told")
        .unwrap();
    assert_eq!(
        told,
        GivenUp {
            why: Why::Bodies,
            newer: third.get_ref().local_addr().unwrap(),
            given_up: 1,
            most: 2048,
        }
    );
    for stream in [&mut reading[1], &mut third] {
        let said = answered(stream).await;
        assert!(said.starts_with("HTTP/1.1 200 OK\r\n"), "{said}");
    }
    webhook.until_reading(0).await;
    assert_eq!(webhook.connections.reading().held, 0);
    assert_eq!(webhook.asked(), 2);
    webhook.stop().await;
}

/// Each body counts the length it declares, past the most a body may hold that most, and
/// declaring none that most too; one that does not fit gives up as many of the oldest as it
/// needs to, and no more.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_counts_what_it_declares_and_gives_up_as_many_as_it_needs() {
    let authority = Authority::new("webhook");
    let bounds = Bounds {
        most: 2048,
        ..waiting_bounds()
    };
    let webhook = Webhook::start_with(&authority, bounds, Connections::of(MOST, 4096)).await;
    let tls = client(&authority, HTTP1);
    let mut streams = Vec::new();
    let chunked = format!(
        "POST {PATH} HTTP/1.1\r\nhost: webhook.test\r\ntransfer-encoding: chunked\r\n\r\n\
         10\r\nx"
    );
    for (request, held) in [
        (started(), 1024),
        (started(), 2048),
        // Chunked, its length said by none: the most a body holds.
        (chunked, 4096),
    ] {
        let mut stream = secured(&webhook.address, &tls, "webhook.test")
            .await
            .unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        webhook.until_held(held).await;
        streams.push(stream);
    }
    assert_eq!(webhook.connections.given_up(Why::Bodies), 0);
    // Declaring more than a body may hold, it counts that most: room for it is made by giving
    // up the two oldest, and not the chunked one after them.
    let mut last = secured(&webhook.address, &tls, "webhook.test")
        .await
        .unwrap();
    last.write_all(started_with("content-length: 100000").as_bytes())
        .await
        .unwrap();
    for given_up in &mut streams[..2] {
        assert_eq!(
            secured_closed_within(given_up, WAIT).await,
            Some(Vec::new())
        );
    }
    webhook.until_held(4096).await;
    webhook.until_reading(2).await;
    assert_eq!(webhook.connections.given_up(Why::Bodies), 2);
    for open in [&mut streams[2], &mut last] {
        assert_eq!(secured_closed_within(open, STILL).await, None);
    }
    webhook.stop().await;
}

/// Reviews as large as an Ingress's reach, sent at once with no flood on, are all answered
/// and none given up, though each is read over several turns (`max_buf_size`, [`HEAD`], at
/// a time). Counting four bodies at once, rather than their bytes, gave up 19 of these 32.
/// On one thread, as the webhook is served.
#[tokio::test(flavor = "current_thread")]
async fn reviews_as_large_as_an_ingresss_are_none_given_up_with_no_flood() {
    let authority = Authority::new("webhook");
    let webhook = Webhook::start(&authority, Bounds::default()).await;
    let tls = client(&authority, HTTP1);
    let review = post(PATH, &"x".repeat(64 << 10));
    let mut reviews = JoinSet::new();
    for _ in 0..32 {
        let (address, tls, review) = (webhook.address.clone(), tls.clone(), review.clone());
        reviews.spawn(async move { http1(&address, &tls, &review).await });
    }
    while let Some(said) = reviews.join_next().await {
        let said = said.unwrap();
        assert!(said.ends_with("{\"length\":65536}"), "{said}");
    }
    assert_eq!(webhook.connections.given_up(Why::Bodies), 0);
    assert_eq!(webhook.asked(), 32);
    webhook.stop().await;
}

/// Having taken a connection, it lets every other task that is ready have its turn before
/// it takes the next: with many waiting in the backlog, another task sees them taken a few
/// at a time, never all at once. On one thread, as the webhook is served; the runtime wakes
/// the tasks that let others go first in turn, last first, so that between two turns of the
/// one watching the loop may have had two, each taking one.
#[tokio::test(flavor = "current_thread")]
async fn one_connection_is_taken_a_turn() {
    let authority = Authority::new("webhook");
    let listener = listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = listener.local_addr().unwrap();
    // All waiting in the backlog before the first is taken.
    let waiting: Vec<std::net::TcpStream> = (0..32)
        .map(|_| std::net::TcpStream::connect(address).unwrap())
        .collect();
    let connections = Connections::new();
    let watched = Arc::clone(&connections);
    let watching = tokio::spawn(async move {
        let mut seen = vec![watched.open()];
        while watched.open() < 32 {
            tokio::task::yield_now().await;
            seen.push(watched.open());
        }
        seen
    });
    let acceptor = webhook_acceptor(&authority.issue(&["webhook.test"])).unwrap();
    let (_tls, accepting) = watch::channel(Arc::new(acceptor));
    let (stop, stopped) = oneshot::channel::<()>();
    let served = tokio::spawn(serve(
        TcpListener::from_std(listener).unwrap(),
        accepting,
        Bounds::default(),
        connections,
        |_| {},
        |_| unreachable!("no review is sent"),
        async move {
            let _ = stopped.await;
        },
    ));
    let seen = tokio::time::timeout(WAIT, watching)
        .await
        .expect("never all taken")
        .unwrap();
    for turns in seen.windows(2) {
        assert!(turns[1] <= turns[0] + 2, "taken in one turn: {turns:?}");
    }
    let _ = stop.send(());
    served.await.unwrap();
    drop(waiting);
}

/// Its listener gives each connection its receive buffer, which the kernel doubles on
/// Linux.
#[test]
fn its_listener_gives_each_connection_its_receive_buffer() {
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
/// given up, by why.
#[tokio::test(flavor = "multi_thread")]
async fn its_connections_are_shown() {
    let authority = Authority::new("webhook");
    let webhook =
        Webhook::start_with(&authority, Bounds::default(), Connections::of(2, BODIES)).await;
    let _first = webhook.idle(1).await;
    let _second = webhook.idle(2).await;
    let _third = TcpStream::connect(&webhook.address).await.unwrap();
    tokio::time::timeout(WAIT, async {
        while webhook.connections.given_up(Why::Connections) != 1 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    webhook.until_open(2).await;
    assert_eq!(
        exposition("edgerush_test", &webhook.connections),
        "# HELP edgerush_test_webhook_connections Connections open on the admission webhook's \
         listener, at most 2: with that many, the next one taken closes the oldest.\n\
         # TYPE edgerush_test_webhook_connections gauge\n\
         edgerush_test_webhook_connections 2\n\
         # HELP edgerush_test_webhook_connections_given_up_total Connections on the admission \
         webhook's listener it closed to make room, by why: connections, the oldest, to take a \
         newer one with the most open; bodies, the one whose body started first, to read a \
         newer body that did not fit beside those being read, 16 MiB as their lengths \
         declare. A review under way on one is admitted unchecked.\n\
         # TYPE edgerush_test_webhook_connections_given_up_total counter\n\
         edgerush_test_webhook_connections_given_up_total{why=\"connections\"} 1\n\
         edgerush_test_webhook_connections_given_up_total{why=\"bodies\"} 0\n"
    );
    webhook.stop().await;
}

/// Connections given up are told as the handshakes' refusals are: the first at once, those
/// after it within the minute held and told once it is up, by the listener itself, the last
/// with how many.
#[tokio::test(start_paused = true)]
async fn those_given_up_are_told_at_once_then_at_most_once_a_minute() {
    let connections = Connections::of(3, BODIES);
    let (telling, mut told) = mpsc::unbounded_channel();
    let told_to: Arc<Told> = Arc::new(move |given_up| {
        let _ = telling.send(given_up);
    });
    let newer = |port| SocketAddr::from(([10, 0, 0, 1], port));
    let started = tokio::time::Instant::now();
    for port in 1..=3 {
        connections.give_up(Why::Connections, newer(port), &told_to);
    }
    let given_up = |port, given_up| GivenUp {
        why: Why::Connections,
        newer: newer(port),
        given_up,
        most: 3,
    };
    // At once: told before any other task has had a turn.
    assert_eq!(told.try_recv(), Ok(given_up(1, 1)));
    // Time stands still but for timers: waited past the minute, with none told, it fails.
    let held = tokio::time::timeout(crate::telling::TOLD_AGAIN * 2, told.recv())
        .await
        .expect("the held not told");
    assert_eq!(started.elapsed(), crate::telling::TOLD_AGAIN);
    assert_eq!(held, Some(given_up(3, 2)));
    assert_eq!(connections.given_up(Why::Connections), 3);
}

/// One given up told alone is said as it was; those held, the last with how many and why.
#[test]
fn one_given_up_alone_is_said_as_it_was_and_those_held_with_how_many() {
    let mut given_up = GivenUp {
        why: Why::Connections,
        newer: SocketAddr::from(([10, 0, 0, 1], 4431)),
        given_up: 1,
        most: 256,
    };
    assert_eq!(
        given_up.to_string(),
        "the webhook gave up its oldest connection for a newer one from 10.0.0.1:4431, with 256 \
         open: a review under way on it is admitted unchecked"
    );
    given_up.given_up = 1_234;
    assert_eq!(
        given_up.to_string(),
        "the last of 1234 (connections) in the last minute: the webhook gave up its oldest \
         connection for a newer one from 10.0.0.1:4431, with 256 open: a review under way on it \
         is admitted unchecked"
    );
    let mut given_up = GivenUp {
        why: Why::Bodies,
        newer: SocketAddr::from(([10, 0, 0, 1], 4431)),
        given_up: 1,
        most: 16 << 20,
    };
    assert_eq!(
        given_up.to_string(),
        "the webhook gave up the connection of the oldest body it was reading for a newer body \
         from 10.0.0.1:4431, with 16 MiB of bodies being read: the review it carried is admitted \
         unchecked"
    );
    given_up.given_up = 56;
    assert_eq!(
        given_up.to_string(),
        "the last of 56 (bodies) in the last minute: the webhook gave up the connection of the \
         oldest body it was reading for a newer body from 10.0.0.1:4431, with 16 MiB of bodies \
         being read: the review it carried is admitted unchecked"
    );
}

/// A count of bytes is said in MiB or KiB where it is a whole number of them, else in bytes.
#[test]
fn sizes_are_said_in_whole_mib_or_kib_else_in_bytes() {
    let said = |bytes| Size(bytes).to_string();
    assert_eq!(said(16 << 20), "16 MiB");
    assert_eq!(said(2048), "2 KiB");
    assert_eq!(said(1536 << 10), "1536 KiB");
    assert_eq!(said(1000), "1000 bytes");
    assert_eq!(said(0), "0 bytes");
}
