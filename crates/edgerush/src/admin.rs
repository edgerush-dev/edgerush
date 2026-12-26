//! The admin socket: a data plane asked about itself, from inside its pod
//! ([08 §4](../../../docs/08-observability.md)). A Unix socket, so that nothing on the
//! network can reach it, for the user the data plane runs as alone. What is asked is a line
//! of JSON, and what is answered lines of it; the connection closed ends whatever it asked.
//!
//! It is asked for a tap ([`edgerush_tap`]), by `edgerush tap`, which is the same binary: no
//! version of it is spoken with another's.
//!
//! No traffic waits on what watches it: a socket that cannot be had is said, and the data
//! plane serves without.

#![cfg_attr(
    not(unix),
    allow(
        dead_code,
        reason = "tested everywhere, and run only where there are Unix sockets"
    )
)]

use edgerush_proxy::{Proxy, Watching};
use edgerush_tap::{Ask, Ended, Word};
use serde::{Deserialize, Serialize};
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::{Instant, sleep_until, timeout, timeout_at};

/// Where a data plane's pod has its socket, which `edgerush tap` asks unless told another.
pub(crate) const SOCKET: &str = "/run/edgerush/admin.sock";

/// What a data plane is asked.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Asked {
    /// To be shown its requests.
    Tap(Ask),
}

/// How long a connection may take to ask.
const ASKED_WITHIN: Duration = Duration::from_secs(5);

/// The most a connection may say: far more than an ask of every name one may have.
const MOST_SAID: u64 = 64 * 1024;

/// How often a watcher is told of the requests it was not shown, while there are some.
const SKIPPED_EVERY: Duration = Duration::from_secs(1);

/// How long past its time a tap may take to write what it is in the middle of, and that it
/// is over.
const LAST_WORDS: Duration = Duration::from_secs(1);

/// The longest a tap goes on: a year, past which a clock's sums could overflow.
const LONGEST: u64 = 365 * 24 * 3600;

/// Answers one connection to the admin socket until it ends: `say` is told of each tap it
/// has, as it begins and as it ends.
async fn attend(
    proxy: &Arc<Proxy>,
    read: impl AsyncRead + Unpin,
    mut write: impl AsyncWrite + Unpin,
    say: &impl Fn(&str),
) {
    let mut read = BufReader::new(read.take(MOST_SAID));
    let mut line = String::new();
    // One that asks nothing, or nothing whole, is let go of.
    if !matches!(
        timeout(ASKED_WITHIN, read.read_line(&mut line)).await,
        Ok(Ok(1..))
    ) || !line.ends_with('\n')
    {
        return;
    }
    let attached = serde_json::from_str(&line)
        .map_err(|error| format!("not something a data plane is asked: {error}"))
        .and_then(|Asked::Tap(ask)| match proxy.tap(&ask) {
            Ok(watching) => Ok((ask, watching)),
            Err(why) => Err(why.to_string()),
        });
    let (ask, mut watching) = match attached {
        Ok(attached) => attached,
        Err(why) => {
            let _gone = timeout(LAST_WORDS, put(&mut write, &Word::Refused { why })).await;
            return;
        }
    };
    // As it was asked, on one line whatever is in it: JSON escapes what would break it.
    let asked = serde_json::to_string(&ask).unwrap_or_default();
    say(&format!("a tap was attached: {asked}"));
    let until = Instant::now() + Duration::from_secs(ask.for_seconds.min(LONGEST));
    let why = watch(&mut watching, &mut read, &mut write, until).await;
    drop(watching);
    say(&format!("a tap ended: {why}"));
}

/// Passes on what `watching` is shown until `until`, or until its watcher has gone; why it
/// ended.
async fn watch(
    watching: &mut Watching,
    read: &mut (impl AsyncRead + Unpin),
    write: &mut (impl AsyncWrite + Unpin),
    until: Instant,
) -> &'static str {
    const GONE: &str = "its watcher left";
    let started = Word::Started {
        route_unknown: watching.is_route_unknown(),
    };
    // Every write is held to the end of the tap: a watcher that takes nothing keeps it no
    // longer than one that does.
    let last = until + LAST_WORDS;
    if !matches!(timeout_at(last, put(write, &started)).await, Ok(Ok(()))) {
        return GONE;
    }
    let mut look = Instant::now() + SKIPPED_EVERY;
    loop {
        let written = match next(watching, read, look.min(until)).await {
            Next::Gone => return GONE,
            Next::Line(line) => timeout_at(last, write.write_all(&line)).await,
            Next::Due => {
                look = Instant::now() + SKIPPED_EVERY;
                match watching.skipped() {
                    Some(skipped) => timeout_at(last, put(write, &skipped)).await,
                    None => Ok(Ok(())),
                }
            }
        };
        if !matches!(written, Ok(Ok(()))) {
            return GONE;
        }
        if Instant::now() >= until {
            let ended = Word::Ended { why: Ended::Time };
            let _gone = timeout_at(last, put(write, &ended)).await;
            return "its time was up";
        }
    }
}

/// What a tap's connection hears next.
enum Next {
    /// A request's line.
    Line(Vec<u8>),
    /// `at` has come.
    Due,
    /// The watcher has closed its connection.
    Gone,
}

async fn next(watching: &mut Watching, read: &mut (impl AsyncRead + Unpin), at: Instant) -> Next {
    let mut line = pin!(watching.line());
    let mut gone = pin!(closed(read));
    let mut due = pin!(sleep_until(at));
    poll_fn(|cx| {
        if gone.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Next::Gone);
        }
        // Before the lines, so that a busy route cannot put it off.
        if due.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Next::Due);
        }
        line.as_mut().poll(cx).map(Next::Line)
    })
    .await
}

/// Until `read` ends: what a watcher says after it has asked is nothing to anyone.
async fn closed(read: &mut (impl AsyncRead + Unpin)) {
    let mut said = [0; 256];
    while matches!(read.read(&mut said).await, Ok(1..)) {}
}

/// Writes `word` as a line.
async fn put(write: &mut (impl AsyncWrite + Unpin), word: &Word) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(word)?;
    line.push(b'\n');
    write.write_all(&line).await
}

/// The socket itself, where there are any.
#[cfg(unix)]
mod socket {
    use super::{Proxy, attend};
    use std::cell::Cell;
    use std::fs::Permissions;
    use std::io;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;
    use tokio::runtime::Builder;

    /// The most connections attended at once: a tap for each a data plane may have, and as
    /// many again being refused one.
    const MOST: usize = 8;

    /// How long nothing is accepted after an accept that failed.
    const PAUSE: Duration = Duration::from_millis(100);

    /// Listens on `path`, for this user alone. A socket left there by a process that has
    /// gone is put out of the way: a pod's outlives the container that made it. Nothing else
    /// is.
    fn listen(path: &Path) -> io::Result<UnixListener> {
        if let Ok(there) = path.symlink_metadata() {
            if !there.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "a file that is no socket is there",
                ));
            }
            if UnixStream::connect(path).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "another process answers there",
                ));
            }
            std::fs::remove_file(path)?;
        }
        let socket = UnixListener::bind(path)?;
        std::fs::set_permissions(path, Permissions::from_mode(0o600))?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    }

    /// Answers whoever asks on `path`, on a small runtime and a thread of their own, as
    /// scrapes are; `say` is told of each tap.
    ///
    /// # Errors
    ///
    /// If it cannot be listened on, or a thread cannot be had.
    pub(crate) fn start(
        proxy: Arc<Proxy>,
        path: &Path,
        say: impl Fn(&str) + Send + 'static,
    ) -> io::Result<()> {
        let socket = listen(path)?;
        let runtime = Builder::new_current_thread().enable_all().build()?;
        let entered = runtime.enter();
        let socket = tokio::net::UnixListener::from_std(socket)?;
        drop(entered);
        thread::Builder::new()
            .name("admin".to_owned())
            .spawn(move || {
                tokio::task::LocalSet::new().block_on(&runtime, accept(proxy, socket, say));
            })?;
        Ok(())
    }

    async fn accept(
        proxy: Arc<Proxy>,
        socket: tokio::net::UnixListener,
        say: impl Fn(&str) + 'static,
    ) {
        let say = Rc::new(say);
        let open = Rc::new(Cell::new(0_usize));
        loop {
            let Ok((stream, _)) = socket.accept().await else {
                tokio::time::sleep(PAUSE).await;
                continue;
            };
            if open.get() >= MOST {
                continue;
            }
            let counted = Counted::one_more(&open);
            let (proxy, say) = (Arc::clone(&proxy), Rc::clone(&say));
            let _attending = tokio::task::spawn_local(async move {
                let _counted = counted;
                let (read, write) = stream.into_split();
                attend(&proxy, read, write, &*say).await;
            });
        }
    }

    /// One of the connections attended, until it is let go of.
    struct Counted(Rc<Cell<usize>>);

    impl Counted {
        fn one_more(open: &Rc<Cell<usize>>) -> Self {
            open.set(open.get() + 1);
            Self(Rc::clone(open))
        }
    }

    impl Drop for Counted {
        fn drop(&mut self) {
            self.0.set(self.0.get().saturating_sub(1));
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn place(name: &str) -> std::path::PathBuf {
            std::env::temp_dir().join(format!("edgerush-{name}-{}.sock", std::process::id()))
        }

        /// One a process left is taken over, one a process answers on is not, and the user
        /// alone may connect.
        #[test]
        fn a_socket_left_behind_is_taken_over_and_one_in_use_is_not() {
            let path = place("left");
            let _none = std::fs::remove_file(&path);
            let first = listen(&path).unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let refused = listen(&path).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::AddrInUse);
            drop(first);
            assert!(path.exists(), "left behind, as a killed process leaves it");
            let _second = listen(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
        }

        #[test]
        fn a_file_that_is_no_socket_is_left_alone() {
            let path = place("file");
            std::fs::write(&path, "someone's").unwrap();
            let refused = listen(&path).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "someone's");
            std::fs::remove_file(&path).unwrap();
        }
    }
}

#[cfg(unix)]
pub(crate) use socket::start;

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::num::NonZeroUsize;
    use tokio::io::{DuplexStream, ReadHalf, WriteHalf, duplex, split};

    fn proxy() -> Arc<Proxy> {
        let config = r#"
listeners:
  web: { address: "127.0.0.1:0", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes: []
upstreams: {}
"#;
        let config: edgerush_config::Config = serde_saphyr::from_str(config).unwrap();
        let config = edgerush_config::compile(&config).unwrap();
        Arc::new(Proxy::new(config, NonZeroUsize::MIN).unwrap())
    }

    /// A connection that said `asked`: its lines, and what it says more by.
    async fn asking(
        asked: &str,
        ours: DuplexStream,
    ) -> (BufReader<ReadHalf<DuplexStream>>, WriteHalf<DuplexStream>) {
        let (read, mut write) = split(ours);
        write.write_all(asked.as_bytes()).await.unwrap();
        (BufReader::new(read), write)
    }

    async fn word(lines: &mut BufReader<ReadHalf<DuplexStream>>) -> Option<Word> {
        let mut line = String::new();
        let read = lines.read_line(&mut line).await.unwrap();
        (read > 0).then(|| serde_json::from_str(&line).unwrap())
    }

    fn tap(change: impl FnOnce(&mut Ask)) -> String {
        let mut ask = Ask::default();
        change(&mut ask);
        serde_json::to_string(&Asked::Tap(ask)).unwrap() + "\n"
    }

    /// A tap goes on for as long as it asked, says it is over and why, and is let go of;
    /// both ends of it are said.
    #[tokio::test(start_paused = true)]
    async fn a_tap_ends_when_its_time_is_up() {
        let proxy = proxy();
        let said = RefCell::new(Vec::new());
        let say = |line: &str| said.borrow_mut().push(line.to_owned());
        let (ours, theirs) = duplex(4096);
        let (read, write) = split(theirs);
        let began = Instant::now();
        let watcher = async {
            let (mut lines, _open) = asking(&tap(|ask| ask.for_seconds = 90), ours).await;
            let started = word(&mut lines).await;
            assert_eq!(
                started,
                Some(Word::Started {
                    route_unknown: false
                })
            );
            assert!(proxy.metrics().contains("\nedgerush_taps 1\n"));
            assert_eq!(
                word(&mut lines).await,
                Some(Word::Ended { why: Ended::Time })
            );
            assert_eq!(began.elapsed().as_secs(), 90);
        };
        tokio::join!(attend(&proxy, read, write, &say), watcher);
        assert!(proxy.metrics().contains("\nedgerush_taps 0\n"));
        let said = said.into_inner();
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(
            said[0].starts_with(r#"a tap was attached: {"max_per_second":100,"for_seconds":90"#)
        );
        assert_eq!(said[1], "a tap ended: its time was up");
    }

    /// A watcher that closes its connection ends its tap at once, with nothing to show it.
    #[tokio::test(start_paused = true)]
    async fn a_tap_ends_as_its_watcher_leaves() {
        let proxy = proxy();
        let (ours, theirs) = duplex(4096);
        let (read, write) = split(theirs);
        let began = Instant::now();
        let watcher = async {
            let (mut lines, open) = asking(&tap(|_| {}), ours).await;
            assert!(word(&mut lines).await.is_some());
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop((lines, open));
        };
        tokio::join!(attend(&proxy, read, write, &|_| {}), watcher);
        assert_eq!(began.elapsed().as_secs(), 5);
        assert!(proxy.metrics().contains("\nedgerush_taps 0\n"));
    }

    /// A watcher that stops reading keeps its tap no longer than one that reads.
    #[tokio::test(start_paused = true)]
    async fn a_watcher_that_takes_nothing_keeps_its_tap_no_longer() {
        let proxy = proxy();
        // Too small for the first word: the data plane is held writing it.
        let (ours, theirs) = duplex(8);
        let (read, write) = split(theirs);
        let began = Instant::now();
        let watcher = async {
            let (_lines, _open) = asking(&tap(|ask| ask.for_seconds = 60), ours).await;
            tokio::time::sleep(Duration::from_secs(120)).await;
        };
        let attended = async {
            attend(&proxy, read, write, &|_| {}).await;
            assert_eq!(began.elapsed().as_secs(), 61);
        };
        tokio::join!(attended, watcher);
    }

    #[tokio::test(start_paused = true)]
    async fn what_cannot_be_had_is_refused_with_why() {
        let proxy = proxy();
        for (asked, why) in [
            (
                "nonsense\n".to_owned(),
                "not something a data plane is asked",
            ),
            (
                r#"{"explode":{}}"#.to_owned() + "\n",
                "not something a data plane is asked",
            ),
            (
                tap(|ask| ask.show_headers = vec!["Cookie".to_owned()]),
                "Cookie carries credentials, which are never shown",
            ),
        ] {
            let (ours, theirs) = duplex(4096);
            let (read, write) = split(theirs);
            let watcher = async {
                let (mut lines, _open) = asking(&asked, ours).await;
                let Some(Word::Refused { why: said }) = word(&mut lines).await else {
                    panic!("not refused: {asked}");
                };
                assert!(said.contains(why), "{said}");
                assert_eq!(word(&mut lines).await, None);
            };
            tokio::join!(attend(&proxy, read, write, &|_| {}), watcher);
        }
    }

    /// A connection that asks nothing, or never ends its line, is let go of.
    #[tokio::test(start_paused = true)]
    async fn one_that_does_not_ask_is_let_go_of() {
        let proxy = proxy();
        for (said, seconds) in [(String::new(), 5), ("x".repeat(70_000), 0)] {
            let (ours, theirs) = duplex(128 * 1024);
            let (read, write) = split(theirs);
            let (_lines, _open) = asking(&said, ours).await;
            let began = Instant::now();
            attend(&proxy, read, write, &|_| {}).await;
            assert_eq!(began.elapsed().as_secs(), seconds);
        }
    }
}
