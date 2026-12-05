//! Upstream TLS sessions resumed through a worker (03 §6): a dial after the first to an
//! endpoint resumes, in HTTP/1.1 and in HTTP/2, and the handshakes are counted.

use super::*;
use boring::pkey::PKey;
use boring::ssl::{AlpnError, SslAcceptor, SslMethod, select_next_proto};
use boring::x509::X509;
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A backend over TLS 1.3 showing `certificate`, that answers one request a connection
/// and closes it, as one that closes after every answer does: each request a dial. In
/// HTTP/2 it says GOAWAY before answering, so that its connection is not asked again.
/// What it gives is its address, and whether each handshake resumed, in turn.
async fn closing_backend(
    certificate: &edgerush_config::Certificate,
    protocol: UpstreamProtocol,
) -> (SocketAddr, Arc<Mutex<Vec<bool>>>) {
    let mut server = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    server
        .set_certificate(&X509::from_pem(certificate.chain.as_bytes()).unwrap())
        .unwrap();
    server
        .set_private_key(&PKey::private_key_from_pem(certificate.key.as_bytes()).unwrap())
        .unwrap();
    let speaks: &'static [u8] = match protocol {
        UpstreamProtocol::Http2 => b"\x02h2",
        UpstreamProtocol::Http1 | UpstreamProtocol::Udp => b"\x08http/1.1",
    };
    server.set_alpn_select_callback(move |_, offered| {
        select_next_proto(speaks, offered).ok_or(AlpnError::NOACK)
    });
    let server = Rc::new(server.build());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let resumed = Arc::new(Mutex::new(Vec::new()));
    let into = Arc::clone(&resumed);
    let _accepting = tokio::task::spawn_local(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let server = Rc::clone(&server);
            let into = Arc::clone(&into);
            let _serving = tokio::task::spawn_local(async move {
                let Ok(mut secured) = tokio_boring::accept(&server, stream).await else {
                    return;
                };
                into.lock().unwrap().push(secured.ssl().session_reused());
                if protocol == UpstreamProtocol::Http2 {
                    let Ok(mut connection) = ::h2::server::handshake(secured).await else {
                        return;
                    };
                    if let Some(Ok((_, mut respond))) = connection.accept().await {
                        connection.graceful_shutdown();
                        let head = Response::builder().status(200).body(()).unwrap();
                        if let Ok(mut sending) = respond.send_response(head, false) {
                            let _ = sending.send_data(Bytes::from_static(b"ok"), true);
                        }
                    }
                    while let Some(Ok(_)) = connection.accept().await {}
                    return;
                }
                let mut head = Vec::new();
                let mut byte = [0];
                while !head.ends_with(b"\r\n\r\n") {
                    if secured.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    head.push(byte[0]);
                }
                let _ = secured
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = secured.shutdown().await;
            });
        }
    });
    (address, resumed)
}

/// Requests one after another through a worker to an upstream that closes every
/// connection: the first dial is a full handshake, each after it resumed, in either
/// protocol, and the handshakes are counted as the backend saw them.
#[tokio::test]
async fn a_dial_after_the_first_resumes_in_either_protocol() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let certificate = crate::tls::testing::certificate(&["backend.test"]);
            for protocol in [UpstreamProtocol::Http1, UpstreamProtocol::Http2] {
                let (upstream, resumed) = closing_backend(&certificate, protocol).await;
                let mut config = everything_config(upstream);
                let up = config.upstreams.get_mut("up").unwrap();
                up.protocol = protocol;
                up.tls = Some(trusting("backend.test", &certificate));
                let proxy =
                    Arc::new(Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap());
                let worker = Worker::with_deadlines(Arc::clone(&proxy), H1Limits::default(), SHORT);
                let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let front = socket.local_addr().unwrap();
                let _serving = serving(&worker, socket);
                for _ in 0..3 {
                    let answer = h1_answer(front, CLOSING_GET).await;
                    assert!(
                        answer.starts_with("HTTP/1.1 200 OK\r\n"),
                        "{protocol:?}: {answer}"
                    );
                }
                assert_eq!(
                    *resumed.lock().unwrap(),
                    [false, true, true],
                    "{protocol:?}"
                );
                let scrape = proxy.metrics();
                for (series, count) in [
                    (
                        "edgerush_upstream_tls_handshakes_total{resumed=\"false\"} ",
                        "1",
                    ),
                    (
                        "edgerush_upstream_tls_handshakes_total{resumed=\"true\"} ",
                        "2",
                    ),
                ] {
                    assert!(
                        scrape
                            .lines()
                            .any(|line| line.strip_prefix(series) == Some(count)),
                        "{protocol:?}: {series}{count} in {scrape}"
                    );
                }
            }
        })
        .await;
}

/// An upstream that never resumes (`resume_for_seconds: 0`) makes every dial a full
/// handshake.
#[tokio::test]
async fn an_upstream_that_never_resumes_makes_full_handshakes() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let certificate = crate::tls::testing::certificate(&["backend.test"]);
            let (upstream, resumed) = closing_backend(&certificate, UpstreamProtocol::Http1).await;
            let mut config = everything_config(upstream);
            let mut tls = trusting("backend.test", &certificate);
            tls.resume_for_seconds = Some(0);
            config.upstreams.get_mut("up").unwrap().tls = Some(tls);
            let proxy = Arc::new(Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap());
            let worker = Worker::with_deadlines(Arc::clone(&proxy), H1Limits::default(), SHORT);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _serving = serving(&worker, socket);
            for _ in 0..3 {
                let answer = h1_answer(front, CLOSING_GET).await;
                assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            }
            assert_eq!(*resumed.lock().unwrap(), [false, false, false]);
        })
        .await;
}

/// A reload that changes only `resume_for_seconds` keeps the upstream's connections and
/// sessions, and the new bound applies at once: to 0, the next dial is a full handshake
/// and nothing is kept; back to unbounded, the dial after the next resumes again.
#[tokio::test]
async fn a_reload_of_the_bound_alone_applies_it_and_keeps_the_rest() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let certificate = crate::tls::testing::certificate(&["backend.test"]);
            let (upstream, resumed) = closing_backend(&certificate, UpstreamProtocol::Http1).await;
            let config = |resume_for_seconds: Option<u64>| {
                let mut config = everything_config(upstream);
                let mut tls = trusting("backend.test", &certificate);
                tls.resume_for_seconds = resume_for_seconds;
                config.upstreams.get_mut("up").unwrap().tls = Some(tls);
                compile(&config).unwrap()
            };
            let proxy = Arc::new(Proxy::new(config(None), NonZeroUsize::MIN).unwrap());
            let worker = Worker::with_deadlines(Arc::clone(&proxy), H1Limits::default(), SHORT);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _serving = serving(&worker, socket);
            let ask = || async {
                let answer = h1_answer(front, CLOSING_GET).await;
                assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            };
            ask().await;
            ask().await;
            proxy.reload(config(Some(0))).unwrap();
            ask().await;
            ask().await;
            proxy.reload(config(None)).unwrap();
            ask().await;
            ask().await;
            assert_eq!(
                *resumed.lock().unwrap(),
                [false, true, false, false, false, true]
            );
        })
        .await;
}
