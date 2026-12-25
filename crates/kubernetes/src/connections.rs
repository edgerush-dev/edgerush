//! The connections to the API server: one while it has room, and another beside it once each
//! holds as many streams as the API server lets a connection have open, as Go's client opens
//! them. Every watch holds a stream for as long as it lasts, and an API server allows a
//! connection 100 by default, so what follows many namespaces needs more than one.
//!
//! A connection that has gone silent, as one through a node that is lost, says nothing of
//! it: the kernel gives up on it some 15 minutes later. So each is asked for a sign of life
//! by a PING every [`Timing::ping`](crate::Timing::ping), and one that gives none within
//! [`Timing::pong`](crate::Timing::pong) is closed, everything on it failing then; and one a
//! request took too long on takes no more, what is still on it left to end.

use crate::ApiError;
use bytes::Bytes;
use h2::client::SendRequest;
use h2::{Ping, PingPong, RecvStream};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};

/// The connections that take requests.
#[derive(Default)]
pub(crate) struct Connections {
    /// Oldest first, which are filled first: one that is no longer needed empties as the
    /// watches on it end, and the API server closes it once it has been idle.
    held: Mutex<Vec<Arc<Connection>>>,
    /// Held while another is opened, so that requests that find no room together open one
    /// between them.
    opening: tokio::sync::Mutex<()>,
}

/// One connection.
struct Connection {
    send: SendRequest<Bytes>,
    /// The streams open on it, or about to be.
    open: AtomicUsize,
    /// Whether it takes no more requests.
    left: AtomicBool,
}

impl Connection {
    /// Whether it takes requests: neither left, nor failed, nor told by the API server that
    /// it takes no more.
    fn is_usable(&self) -> bool {
        // A handle that has opened nothing waits for nothing: it is ready, or it has failed.
        let ready = self
            .send
            .clone()
            .poll_ready(&mut Context::from_waker(Waker::noop()));
        !self.left.load(Ordering::Relaxed) && !matches!(ready, Poll::Ready(Err(_)))
    }

    /// Whether the API server lets it have another stream open. One it allows none is held
    /// to have room for one, which waits, rather than another being opened for each request.
    fn has_room(&self) -> bool {
        self.open.load(Ordering::Relaxed) < self.send.current_max_send_streams().max(1)
    }
}

/// A stream's place on a connection, given back as it is dropped.
pub(crate) struct Place(Arc<Connection>);

impl std::fmt::Debug for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Place").finish_non_exhaustive()
    }
}

impl Place {
    /// What opens the stream.
    pub(crate) fn sender(&self) -> SendRequest<Bytes> {
        self.0.send.clone()
    }

    /// Has its connection take no more requests: something on it took too long, and it may
    /// have gone silent.
    pub(crate) fn leave(&self) {
        self.0.left.store(true, Ordering::Relaxed);
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Connections {
    /// A place for a stream: on the oldest connection with room, or on another that `open`
    /// opens.
    pub(crate) async fn place<F>(&self, open: impl FnOnce() -> F) -> Result<Place, ApiError>
    where
        F: Future<Output = Result<SendRequest<Bytes>, ApiError>>,
    {
        if let Some(place) = self.room() {
            return Ok(place);
        }
        let _opening = self.opening.lock().await;
        // Another request may have opened one meanwhile.
        if let Some(place) = self.room() {
            return Ok(place);
        }
        let connection = Arc::new(Connection {
            send: open().await?,
            open: AtomicUsize::new(1),
            left: AtomicBool::new(false),
        });
        self.held().push(Arc::clone(&connection));
        Ok(Place(connection))
    }

    /// A place on the oldest connection with room, those that take no more let go of: each
    /// closes once nothing is on it.
    fn room(&self) -> Option<Place> {
        let mut held = self.held();
        held.retain(|connection| connection.is_usable());
        let connection = held.iter().find(|connection| connection.has_room())?;
        // Counted under the lock, so that no two take the last place.
        connection.open.fetch_add(1, Ordering::Relaxed);
        Some(Place(Arc::clone(connection)))
    }

    fn held(&self) -> std::sync::MutexGuard<'_, Vec<Arc<Connection>>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// HTTP/2 over `secured`, driven by a task of its own until it ends, or gives no sign of life
/// within `pong` of a PING, sent every `ping`: its sender, once the API server's settings,
/// which say how many streams it may have open, have come.
pub(crate) async fn open<S>(
    secured: S,
    ping: Duration,
    pong: Duration,
) -> Result<SendRequest<Bytes>, ApiError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let failed = |error: h2::Error| ApiError::Http(error.to_string());
    let (send, mut connection) = h2::client::Builder::new()
        .enable_push(false)
        .max_concurrent_streams(0)
        .initial_max_send_streams(1)
        .initial_window_size(1 << 20)
        .initial_connection_window_size(4 << 20)
        .max_header_list_size(64 << 10)
        .header_table_size(4096)
        .max_frame_size(16_384)
        .max_send_buffer_size(64 << 10)
        .max_concurrent_reset_streams(50)
        .reset_stream_duration(Duration::from_secs(1))
        .handshake::<_, Bytes>(secured)
        .await
        .map_err(failed)?;
    let pings = connection.ping_pong();
    let (settled, settles) = oneshot::channel();
    tokio::spawn(async move {
        // It ends when the API server closes it, when it is silent, or when nothing holds or
        // is on it any more; how is seen by what is on it, and by the next request, which
        // opens another. Dropped, it fails what is still on it.
        tokio::select! {
            _ended = connection => {}
            () = until_silent(pings, ping, pong, settled) => {}
        }
    });
    settles
        .await
        .map_err(|_| ApiError::Http("the connection ended before its settings came".to_owned()))?;
    send.ready().await.map_err(failed)
}

/// Sends a PING at once, and then one every `ping`, until one is not answered within `pong`.
/// The first answer says the peer's settings have come, as a peer sends them before anything
/// else: `settled` is told so.
async fn until_silent(
    pings: Option<PingPong>,
    ping: Duration,
    pong: Duration,
    settled: oneshot::Sender<()>,
) {
    // None only where they were taken before, and nothing else takes them.
    let Some(mut pings) = pings else {
        return;
    };
    let mut settled = Some(settled);
    while let Ok(Ok(_)) = timeout(pong, pings.ping(Ping::opaque())).await {
        if let Some(settled) = settled.take() {
            // No one waits any more where the request ran out of time: nothing holds the
            // connection then, and it ends by itself.
            let _told = settled.send(());
        }
        sleep(ping).await;
    }
}

/// An answer's body, and its stream's place.
#[derive(Debug)]
pub(crate) struct Body {
    // Dropped before the place is given back, so that the stream has ended by then.
    stream: RecvStream,
    place: Place,
}

impl Body {
    pub(crate) fn new(stream: RecvStream, place: Place) -> Self {
        Self { stream, place }
    }

    /// The next of it, its room given back to the API server; none at its end.
    pub(crate) async fn data(&mut self) -> Option<Result<Bytes, ApiError>> {
        let chunk = self.stream.data().await?;
        Some(match chunk {
            Ok(chunk) => {
                let _released = self.stream.flow_control().release_capacity(chunk.len());
                Ok(chunk)
            }
            Err(error) => Err(ApiError::Http(error.to_string())),
        })
    }

    /// Has its connection take no more requests, as [`Place::leave`].
    pub(crate) fn leave(&self) {
        self.place.leave();
    }
}
