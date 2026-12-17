//! The control plane's own metrics ([08 §1](../../../docs/08-observability.md)): plain
//! HTTP/1.1, as the data plane serves its own, `GET` or `HEAD` [`PATH`] answered with the
//! latest text it is handed and what is read as it is asked, in the Prometheus text format.
//! This knows nothing of what the text says.
//!
//! Anyone in the cluster can reach it, so what a client can make it hold is bounded, as the
//! data plane's scrape is: [`MOST`] connections at once, the next waiting in the backlog
//! until one ends, and each request's head within a deadline, the wait for the next one
//! on a connection kept open included. A head is [`HEAD`] bytes at the most, a longer one
//! answered 431 and closed, and its listener ([`listen`]) keeps a backlog of [`BACKLOG`]
//! and gives each connection a receive buffer of [`RECEIVE_BUFFER`] bytes, so that one
//! that sends what nobody reads, taken or still waiting to be, holds ~7 KiB of the
//! kernel's memory where it held 123 KiB (#844).

use crate::accept;
use bytes::Bytes;
use http::header::{ALLOW, CONTENT_TYPE, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;

/// Where the metrics are read.
pub const PATH: &str = "/metrics";

/// The most connections served at once: a scraper keeps one open, and a pair of them kept
/// for availability two, as the data plane's scrape counts them.
pub const MOST: usize = 10;

/// How long a request's head may take to come, the wait for it on a connection kept open
/// included: a scraper asks well within it, every 15 s to a minute, or connects again.
pub const DEADLINE: Duration = Duration::from_secs(10);

/// The longest head a request may have, in bytes (decided, #844): the least hyper takes. A
/// scraper's is under 1 KiB, 2 KiB with a token.
pub const HEAD: usize = 8192;

/// The receive buffer asked for on the listener, in bytes, and so each connection's
/// (decided, #844): room for a scraper's head in one window.
pub const RECEIVE_BUFFER: usize = 4096;

/// The listener's backlog: a scraper or two each keep a connection, so more than a few
/// waiting behind [`MOST`] served are not scrapers.
pub const BACKLOG: i32 = 16;

/// Listens for scrapes on `address`, for this server, a rate-limiting pod's or a data
/// plane's own: a backlog of [`BACKLOG`], and each connection's receive buffer
/// [`RECEIVE_BUFFER`] ([`listen`](crate::listening::listen)).
///
/// # Errors
///
/// When the socket cannot be made, bound or listened on.
pub fn listen(address: SocketAddr) -> io::Result<std::net::TcpListener> {
    crate::listening::listen(address, BACKLOG, Some(RECEIVE_BUFFER), None)
}

/// The Prometheus text format, as its scrapers ask to be told.
const TEXT_FORMAT: HeaderValue =
    HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8");

/// Serves the metrics on `listener` until `stop`: each scrape answered with the latest of
/// `text`, then what `read` writes as it is asked, for what changes too often to hand on
/// each change; each request's head within `deadline` ([`DEADLINE`] outside tests).
/// Connections still open end as it stops.
pub async fn serve(
    listener: TcpListener,
    text: watch::Receiver<Bytes>,
    read: impl Fn() -> String + Send + Sync + 'static,
    deadline: Duration,
    stop: impl Future<Output = ()>,
) {
    let read = std::sync::Arc::new(read);
    let mut connections = JoinSet::new();
    let mut stop = pin!(stop);
    loop {
        let room = connections.len() < MOST;
        let socket = tokio::select! {
            () = &mut stop => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
            (socket, _) = accept::next(|| listener.accept()), if room => socket,
        };
        let _nodelay = socket.set_nodelay(true);
        let text = text.clone();
        let read = std::sync::Arc::clone(&read);
        connections.spawn(async move {
            let service = service_fn(move |request| {
                let answer = scrape(&request, &text, &*read);
                async move { Ok::<_, Infallible>(answer) }
            });
            // An error is the connection's end, whoever ended it.
            let _ended = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(deadline)
                .max_buf_size(HEAD)
                .serve_connection(TokioIo::new(socket), service)
                .await;
        });
    }
}

/// The answer to one request: the text at [`PATH`], then what `read` writes, to `GET` or
/// `HEAD`.
fn scrape(
    request: &Request<Incoming>,
    text: &watch::Receiver<Bytes>,
    read: &dyn Fn() -> String,
) -> Response<Full<Bytes>> {
    if request.uri().path() != PATH {
        return empty(StatusCode::NOT_FOUND);
    }
    if request.method() != Method::GET && request.method() != Method::HEAD {
        let mut response = empty(StatusCode::METHOD_NOT_ALLOWED);
        response
            .headers_mut()
            .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
        return response;
    }
    let read = read();
    let body = if read.is_empty() {
        text.borrow().clone()
    } else {
        Bytes::from([&text.borrow()[..], read.as_bytes()].concat())
    };
    let mut response = Response::new(Full::new(body));
    response.headers_mut().insert(CONTENT_TYPE, TEXT_FORMAT);
    response
}

fn empty(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    response
}

#[cfg(test)]
mod tests;
