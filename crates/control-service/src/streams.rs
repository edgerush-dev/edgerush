//! What a caller may open on one connection to a gRPC server of EdgeRush's: the
//! rate-limiting service pod's ([06 §4](../../../docs/06-rate-limiting.md)), and the
//! control plane's stream and its replicas' ([04 §2](../../../docs/04-control-plane.md)).
//! tonic leaves both of HTTP/2's own bounds unset, which takes hyper's away with them, so
//! that one connection could open streams until the process was killed for memory: a pod
//! of 512 MiB at 18,000 of them, in two seconds (#858). Here they are stated:
//!
//! - **At most [`MOST`] streams open on a connection**, HTTP/2's own limit, said in the
//!   server's settings: a caller's next waits at its own end until one ends. No caller
//!   opens more than about ten.
//! - **At most [`RESETS`] streams reset for a caller's own protocol errors** kept track of,
//!   hyper's own bound: past it the connection is closed.
//! - **One stream where a caller keeps one** ([`One`]): a data plane's connection to a pod,
//!   and any connection to the control plane, each opened for the one stream it carries. A
//!   second is refused with a status, `RESOURCE_EXHAUSTED`, counted and told
//!   ([`Refused`]).

use crate::telling::{self, Tellings};
use edgerush_telemetry::{Exposition, Kind};
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tonic::Status;
use tonic::transport::Server;

/// The most streams a connection may have open at once (decided, #858): no caller opens
/// more than about ten, the controller's calls to a pod that has stopped answering, and each
/// further one a pod's peer holds open costs it 14 KiB, a data plane's 27 KiB.
pub const MOST: u32 = 16;

/// The most streams reset for their caller's own protocol errors a connection keeps track
/// of, past which it is closed: hyper's own, which tonic's unset value takes away.
pub const RESETS: usize = 1_024;

/// `server`, each of its connections held to [`MOST`] streams open and [`RESETS`] reset.
#[must_use]
pub fn bounded<L>(server: Server<L>) -> Server<L> {
    server
        .max_concurrent_streams(Some(MOST))
        .http2_max_local_error_reset_streams(Some(RESETS))
}

/// A connection's one stream: made with the connection, and handed to each of its requests.
#[derive(Debug, Clone, Default)]
pub struct One(Arc<AtomicBool>);

impl One {
    /// The connection's one stream, held until what is returned is dropped; none while
    /// another holds it.
    #[must_use]
    pub fn take(&self) -> Option<Held> {
        self.0
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
            .then(|| Held {
                one: Arc::clone(&self.0),
                kept: false,
            })
    }
}

/// A connection's one stream, held: given back as it is dropped, unless it is kept.
#[derive(Debug)]
pub struct Held {
    one: Arc<AtomicBool>,
    /// Whether it is never given back.
    kept: bool,
}

impl Held {
    /// Keeps the connection's one stream for good: no other is served on that connection,
    /// as none is after a stream cut for a message its caller did not read in time.
    pub fn keep(mut self) {
        self.kept = true;
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if !self.kept {
            self.one.store(false, Ordering::Release);
        }
    }
}

/// Streams refused told: where the last came from, if its listener knows, and how many
/// since the last told.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Second {
    /// Where the last refused came from.
    pub peer: Option<SocketAddr>,
    /// How many were refused since the last told, it among them: one for the first, told
    /// at once.
    pub refused: u64,
}

impl fmt::Display for Second {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let said = "a second stream on a connection that may hold one";
        if self.refused == 1 {
            f.write_str(said)
        } else {
            write!(f, "the last of {} in the last minute: {said}", self.refused)
        }
    }
}

/// A listener's streams refused as their connection held its one already: counted, and
/// told as the process's other events that repeat are, the first at once and then at most
/// once a minute with how many since ([`crate::handshakes::TOLD_AGAIN`]).
#[derive(Debug, Default)]
pub struct Refused {
    count: AtomicU64,
    /// When one was last told, and those since: where the last came from.
    tellings: Arc<Mutex<Tellings<Option<SocketAddr>, 1>>>,
}

impl Refused {
    /// A listener's, none refused yet.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// The streams refused.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    /// The one stream of a connection whose requests carry `one`, held until it is dropped.
    /// A request that carries none, as one made on no connection does, is held to nothing.
    ///
    /// # Errors
    ///
    /// The status a second stream is refused with, while another holds the connection's
    /// one: counted, and told to `told` now, or with the others once they are due. `peer`
    /// is where it came from, if known.
    pub fn take(
        &self,
        one: Option<&One>,
        peer: Option<SocketAddr>,
        told: impl FnOnce(Second) + Send + 'static,
    ) -> Result<Option<Held>, Status> {
        let Some(one) = one else {
            return Ok(None);
        };
        if let Some(held) = one.take() {
            return Ok(Some(held));
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        telling::tell(&self.tellings, 0, peer, move |peer, refused| {
            told(Second { peer, refused });
        });
        Err(Status::resource_exhausted(
            "this connection has a stream open already, and may hold one",
        ))
    }
}

/// The metric of `listeners`' streams refused, each listener's with its labels, named from
/// `prefix`: `<prefix>_streams_refused_total`.
#[must_use]
pub fn exposition(prefix: &str, listeners: &[(&[(&str, &str)], &Refused)]) -> String {
    let mut scrape = Exposition::new();
    let name = format!("{prefix}_streams_refused_total");
    let help = "Streams refused as their connection, which may hold one, had one open already.";
    scrape.family(&name, Kind::Counter, help);
    for (labels, refused) in listeners {
        scrape.sample(&name, labels, refused.count());
    }
    scrape.finish()
}

/// What the server on a connection says of it as it opens.
#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Told {
    /// The streams it may have open at once, HTTP/2's `SETTINGS_MAX_CONCURRENT_STREAMS`
    /// (RFC 9113 §6.5.2): none if the server states none.
    pub(crate) streams: Option<u32>,
    /// The window each of its streams is granted, `SETTINGS_INITIAL_WINDOW_SIZE`: none if
    /// the server states none.
    pub(crate) window: Option<u32>,
    /// The window the connection is granted: HTTP/2's first size (§6.9.2), and what the
    /// server added to it.
    pub(crate) connection: u32,
}

/// What the server on `stream` says of the connection, heard as a caller that has just sent
/// its preface and its own settings: its first settings, and what it adds to the
/// connection's window before it answers a ping sent once it has answered those settings,
/// which is after all it had to say unasked.
#[cfg(test)]
pub(crate) async fn told<T>(mut stream: T) -> Told
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const SETTINGS: u8 = 0x4;
    const PING: u8 = 0x6;
    const WINDOW_UPDATE: u8 = 0x8;
    const ACK: u8 = 0x1;
    stream.write_all(crate::preface::PREFACE).await.unwrap();
    stream
        .write_all(&[0, 0, 0, SETTINGS, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    stream.flush().await.unwrap();
    let mut told = Told {
        streams: None,
        window: None,
        connection: 65_535,
    };
    let heard = async {
        loop {
            let mut head = [0_u8; 9];
            stream.read_exact(&mut head).await.unwrap();
            let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
            let mut payload = vec![0_u8; usize::try_from(length).unwrap()];
            stream.read_exact(&mut payload).await.unwrap();
            let of_the_connection = head[5..] == [0; 4];
            match (head[3], head[4] & ACK) {
                // Each setting is its number, then its value: 3 is the streams open at
                // once, 4 a stream's window.
                (SETTINGS, 0) => {
                    let (settings, _) = payload.as_chunks::<6>();
                    for &[high, low, a, b, c, d] in settings {
                        let value = Some(u32::from_be_bytes([a, b, c, d]));
                        match [high, low] {
                            [0, 3] => told.streams = value,
                            [0, 4] => told.window = value,
                            _ => {}
                        }
                    }
                }
                (SETTINGS, _) => {
                    stream
                        .write_all(&[0, 0, 8, PING, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                        .await
                        .unwrap();
                    stream.flush().await.unwrap();
                }
                (WINDOW_UPDATE, _) if of_the_connection => {
                    let added = <[u8; 4]>::try_from(payload.as_slice()).unwrap();
                    told.connection += u32::from_be_bytes(added) & 0x7fff_ffff;
                }
                (PING, ACK) => break,
                _ => {}
            }
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), heard)
        .await
        .expect("no answer to a ping");
    told
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A connection's one stream is held by one at a time, and free again once dropped.
    #[test]
    fn a_connections_one_stream_is_held_by_one_at_a_time() {
        let one = One::default();
        let held = one.take().expect("the first");
        assert!(one.take().is_none());
        // What a request carries is the connection's own, not a copy.
        assert!(one.clone().take().is_none());
        drop(held);
        assert!(one.take().is_some());
    }

    /// A second stream is refused with `RESOURCE_EXHAUSTED`, counted, and the first told at
    /// once; one on no connection is held to nothing.
    #[tokio::test]
    async fn a_second_stream_is_refused_counted_and_told() {
        let refused = Refused::new();
        let one = One::default();
        let (told, mut tellings) = tokio::sync::mpsc::unbounded_channel();
        let tell = move |second| {
            let _sent = told.send(second);
        };
        let peer: Option<SocketAddr> = Some(([127, 0, 0, 1], 7000).into());
        let first = refused.take(Some(&one), peer, tell.clone()).expect("held");
        assert!(first.is_some());
        assert_eq!(refused.count(), 0);
        let second = refused
            .take(Some(&one), peer, tell.clone())
            .expect_err("refused");
        assert_eq!(second.code(), tonic::Code::ResourceExhausted);
        assert_eq!(refused.count(), 1);
        assert_eq!(tellings.recv().await, Some(Second { peer, refused: 1 }));
        // Given back, the next is held.
        drop(first);
        assert!(refused.take(Some(&one), peer, tell.clone()).is_ok());
        assert_eq!(refused.count(), 1);
        // No connection, no bound.
        assert!(matches!(refused.take(None, None, tell), Ok(None)));
    }

    /// The refusals after the first are told together, once a minute has passed.
    #[tokio::test(start_paused = true)]
    async fn later_refusals_are_told_together_a_minute_on() {
        let refused = Refused::new();
        let one = One::default();
        let _held = one.take().expect("the first");
        let (told, mut tellings) = tokio::sync::mpsc::unbounded_channel();
        let tell = move |second| {
            let _sent = told.send(second);
        };
        for _ in 0..4 {
            assert!(refused.take(Some(&one), None, tell.clone()).is_err());
        }
        assert_eq!(
            tellings.recv().await,
            Some(Second {
                peer: None,
                refused: 1
            })
        );
        assert!(tellings.try_recv().is_err());
        tokio::time::sleep(crate::handshakes::TOLD_AGAIN).await;
        let later = tellings.recv().await.expect("the rest");
        assert_eq!(later.refused, 3);
        assert_eq!(
            later.to_string(),
            "the last of 3 in the last minute: a second stream on a connection that may hold one"
        );
        assert_eq!(refused.count(), 4);
    }

    /// The count under its listener's labels.
    #[test]
    fn the_count_is_shown_under_its_listeners_labels() {
        let refused = Refused::new();
        let one = One::default();
        let _held = one.take();
        assert!(refused.take(Some(&one), None, |_| {}).is_err());
        let labels: &[(&str, &str)] = &[("listener", "stream")];
        let shown = exposition("edgerush_control_plane", &[(labels, &refused)]);
        assert!(
            shown.contains("# TYPE edgerush_control_plane_streams_refused_total counter\n"),
            "{shown}"
        );
        assert!(
            shown.contains(
                "\nedgerush_control_plane_streams_refused_total{listener=\"stream\"} 1\n"
            ),
            "{shown}"
        );
    }
}
