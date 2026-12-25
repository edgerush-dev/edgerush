//! What a connection's driver sends: the datagrams quiche makes, handed to the socket in
//! batches where the kernel can cut them apart ([16 §4](../../../../../docs/16-http3.md)).
//!
//! A flush that finds quiche with much to send, a large answer's packets above all, would
//! otherwise make a system call for every packet. On Linux, UDP segmentation offload (GSO,
//! the `UDP_SEGMENT` control message) takes up to 64 datagrams of one size to one address
//! in a single call, the last of them shorter if it must be. HAProxy, NGINX (`quic_gso`),
//! quinn and tokio-quiche all send so. Elsewhere, and on a Linux whose kernel or network
//! card refuses to cut datagrams, each goes in a call of its own.
//!
//! One gathering buffer serves every connection of a worker: a flush never waits, so no
//! two overlap, and a buffer a connection would be 64 KiB for each of thousands.

use crate::downstream::h3::conn::Conn;
use crate::downstream::h3::listener::Shared;
use std::cell::{Cell, RefCell};
use std::io;
use std::net::SocketAddr;

/// The most datagrams one call may carry: Linux's `UDP_MAX_SEGMENTS`.
const MOST_SEGMENTS: usize = 64;

/// The most bytes one call may carry: a UDP datagram's, whose payload the kernel then cuts.
const MOST_BYTES: usize = 65_000;

/// What a worker's connections send through.
pub(crate) struct Sending {
    /// Where a flush gathers what quiche makes.
    gathered: RefCell<Vec<u8>>,
    /// How many datagrams one call may carry: 1 where the kernel does not cut them.
    segments: Cell<usize>,
    /// The socket's buffer is full, as the tests say: a loopback's never fills.
    #[cfg(test)]
    pub(crate) full: Cell<bool>,
    /// Sends refused while it was.
    #[cfg(test)]
    pub(crate) refused: Cell<usize>,
    /// Sends the tests refuse as a full buffer would, with room come back before anyone
    /// waits for it.
    #[cfg(test)]
    pub(crate) refuse_briefly: Cell<usize>,
}

impl Sending {
    /// Sending that cuts datagrams where the platform can.
    pub(crate) fn new() -> Self {
        Self {
            gathered: RefCell::new(Vec::with_capacity(MOST_BYTES)),
            segments: Cell::new(if cfg!(target_os = "linux") {
                MOST_SEGMENTS
            } else {
                1
            }),
            #[cfg(test)]
            full: Cell::new(false),
            #[cfg(test)]
            refused: Cell::new(0),
            #[cfg(test)]
            refuse_briefly: Cell::new(0),
        }
    }
}

/// Whether the tests have this send find no room. A refusal while the socket is full clears
/// tokio's readiness, as a real one does: there is room again only once the kernel says so.
#[cfg(test)]
fn refused(shared: &Shared) -> bool {
    let sending = &shared.sending;
    let briefly = sending.refuse_briefly.get();
    if briefly > 0 {
        sending.refuse_briefly.set(briefly - 1);
        return true;
    }
    if !sending.full.get() {
        return false;
    }
    sending.refused.set(sending.refused.get() + 1);
    let _cleared = shared.socket.try_io(tokio::io::Interest::WRITABLE, || {
        Err::<(), _>(io::Error::from(io::ErrorKind::WouldBlock))
    });
    true
}

/// Outside the tests, every send is tried.
#[cfg(not(test))]
const fn refused(_shared: &Shared) -> bool {
    false
}

/// The two addresses datagrams go between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Path {
    /// The listener's: what a datagram is sent from, which has to be said only on a
    /// wildcard bind (16 §4).
    pub(crate) local: SocketAddr,
    /// The client's.
    pub(crate) peer: SocketAddr,
}

/// Datagrams quiche made that the socket had no room for, kept in order for the next
/// flush: each a run of datagrams of `segment` bytes on one path, the last maybe shorter.
pub(crate) type Unsent = Vec<Run>;

/// Datagrams on one path, every one `segment` bytes but the last.
pub(crate) struct Run {
    bytes: Vec<u8>,
    segment: usize,
    path: Path,
}

/// Where the datagram quiche has just made goes, given the run gathered before it, and
/// what a run that is over is cut into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Joins {
    /// Into the run, which may take more.
    Run,
    /// Into the run, which it ends, being shorter or the run full: the run goes, cut into
    /// datagrams of `segment` bytes.
    RunAndEnds { segment: usize },
    /// Not into it, being on another path or longer than the run's datagrams: the run
    /// goes without it, cut into datagrams of `segment` bytes, on `path`, and it begins the
    /// next.
    Next { segment: usize, path: Path },
}

/// A run being gathered: how many datagrams, of what size, on which path.
#[derive(Debug, Default)]
struct Gathering {
    count: usize,
    segment: usize,
    path: Option<Path>,
}

impl Gathering {
    /// Where a datagram of `len` bytes on `path` goes, `most` datagrams being as many as a
    /// run may hold and `datagram` the largest quiche makes. A connection being moved to
    /// another path sends on both in one flush, and the two may differ in either address.
    fn admit(&mut self, len: usize, path: Path, most: usize, datagram: usize) -> Joins {
        let before = std::mem::take(self);
        if let Some(run_path) = before.path
            && (run_path != path || len > before.segment)
        {
            *self = Self {
                count: 1,
                segment: len,
                path: Some(path),
            };
            return Joins::Next {
                segment: before.segment,
                path: run_path,
            };
        }
        let run = Self {
            count: before.count + 1,
            segment: if before.count == 0 {
                len
            } else {
                before.segment
            },
            path: Some(path),
        };
        let full = run.count >= most || (run.count + 1) * datagram > MOST_BYTES;
        if len < run.segment || full {
            return Joins::RunAndEnds {
                segment: run.segment,
            };
        }
        *self = run;
        Joins::Run
    }
}

/// Sends what quiche wants sent, until it has nothing more or the socket has no room;
/// what was left unsent before goes first. `datagram` is the largest quiche makes. What is
/// left in `unsent` waits for the driver to find room.
pub(crate) fn flush(conn: &Conn, shared: &Shared, datagram: usize, unsent: &mut Unsent) {
    while !unsent.is_empty() {
        let run = &unsent[0];
        if !send(shared, &run.bytes, run.segment, run.path) {
            return;
        }
        unsent.remove(0);
    }
    let sending = &shared.sending;
    let mut gathered = sending.gathered.borrow_mut();
    gathered.clear();
    let mut gathering = Gathering::default();
    let most = sending.segments.get();
    loop {
        let start = gathered.len();
        gathered.resize(start + datagram, 0);
        let made = conn.with(|state| state.quic.send(&mut gathered[start..]));
        let Ok((len, info)) = made else {
            gathered.truncate(start);
            break;
        };
        let path = Path {
            local: info.from,
            peer: info.to,
        };
        gathered.truncate(start + len);
        match gathering.admit(len, path, most, datagram) {
            Joins::Run => {}
            Joins::RunAndEnds { segment } => {
                if !send_or_keep(shared, &gathered, segment, path, unsent) {
                    return;
                }
                gathered.clear();
            }
            Joins::Next { segment, path: run } => {
                if !send_or_keep(shared, &gathered[..start], segment, run, unsent) {
                    // The datagram that did not join is kept too, after the run.
                    unsent.push(Run {
                        bytes: gathered[start..].to_vec(),
                        segment: len,
                        path,
                    });
                    return;
                }
                gathered.copy_within(start.., 0);
                gathered.truncate(len);
            }
        }
    }
    if let Some(path) = gathering.path
        && !gathered.is_empty()
    {
        send_or_keep(shared, &gathered, gathering.segment, path, unsent);
    }
}

/// Sends a run, or keeps it for the next flush if the socket has no room: false then.
fn send_or_keep(
    shared: &Shared,
    bytes: &[u8],
    segment: usize,
    path: Path,
    unsent: &mut Unsent,
) -> bool {
    if send(shared, bytes, segment, path) {
        return true;
    }
    unsent.push(Run {
        bytes: bytes.to_vec(),
        segment,
        path,
    });
    false
}

/// Sends one datagram that no connection stands behind, on the path of the one it answers.
/// One the socket has no room for is lost, as it may be on any path: the client sends its
/// Initial again.
pub(crate) fn send_alone(shared: &Shared, bytes: &[u8], path: Path) {
    let _sent = send(shared, bytes, bytes.len(), path);
}

/// Sends a run: false if the socket has no room.
fn send(shared: &Shared, bytes: &[u8], segment: usize, path: Path) -> bool {
    if refused(shared) {
        return false;
    }
    let to = path.peer;
    // A wildcard bind sets the source, except where the kernel did not say which address
    // the client's datagram arrived on: the source is then the kernel's to choose (16 §4).
    #[cfg(target_os = "linux")]
    if shared.wildcard && !path.local.ip().is_unspecified() {
        return send_from(shared, bytes, segment, path);
    }
    let sent = if bytes.len() > segment {
        send_segmented(&shared.socket, bytes, segment, to)
    } else {
        shared.socket.try_send_to(bytes, to).map(drop)
    };
    match sent {
        Ok(()) => true,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => false,
        Err(error) if bytes.len() > segment && refused_segmenting(&error) => {
            // The kernel or the network card will not cut datagrams (quinn finds this the
            // same way): never ask again, and send these one at a time. Any the socket
            // has no room for are lost, as a datagram may be on any path; quiche sends
            // them again.
            shared.sending.segments.set(1);
            for one in bytes.chunks(segment) {
                let _sent = shared.socket.try_send_to(one, to);
            }
            true
        }
        // Lost, as a datagram may be on any path: quiche sends it again.
        Err(_) => true,
    }
}

/// Sends a run from its path's own address, for a wildcard bind: a packet-info control
/// message sets the source so the reply leaves from the address the client reached (16 §4).
/// The GSO fallback
/// is the plain path's, each datagram sent with its own source.
#[cfg(target_os = "linux")]
fn send_from(shared: &Shared, bytes: &[u8], segment: usize, path: Path) -> bool {
    let (to, from) = (path.peer, path.local.ip());
    let cut = (bytes.len() > segment)
        .then(|| u16::try_from(segment).ok())
        .flatten();
    match super::pktinfo::send(&shared.socket, bytes, to, from, cut) {
        Ok(()) => true,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => false,
        Err(error) if cut.is_some() && refused_segmenting(&error) => {
            shared.sending.segments.set(1);
            for one in bytes.chunks(segment) {
                let _sent = super::pktinfo::send(&shared.socket, one, to, from, None);
            }
            true
        }
        Err(_) => true,
    }
}

/// Whether a segmented send failed because segmenting is not to be had here.
fn refused_segmenting(error: &io::Error) -> bool {
    // EIO: a network card that cannot checksum what it cuts; EINVAL, ENOPROTOOPT: a
    // kernel without UDP_SEGMENT.
    matches!(error.raw_os_error(), Some(5 | 22 | 92))
}

/// The `level` and `type` of the control message that asks for datagrams to be cut
/// (`SOL_UDP`, `UDP_SEGMENT` in Linux's `linux/udp.h`).
#[cfg(target_os = "linux")]
const SOL_UDP: i32 = 17;
#[cfg(target_os = "linux")]
const UDP_SEGMENT: i32 = 103;

/// A control message's parts are aligned to the width of a `size_t`.
#[cfg(target_os = "linux")]
const WORD: usize = std::mem::size_of::<usize>();

#[cfg(target_os = "linux")]
const fn aligned(length: usize) -> usize {
    length.div_ceil(WORD) * WORD
}

/// `struct cmsghdr`: `cmsg_len` (a `size_t`), `cmsg_level` and `cmsg_type` (`int`s).
#[cfg(target_os = "linux")]
const HEADER: usize = aligned(WORD + 2 * 4);

/// `CMSG_SPACE(2)`: the header, then the segment size as a `u16`, padded.
#[cfg(target_os = "linux")]
const CONTROL: usize = HEADER + aligned(2);

/// The control message that asks the kernel to cut a datagram into ones of `segment`
/// bytes.
#[cfg(target_os = "linux")]
fn segment_control(segment: u16) -> [u8; CONTROL] {
    let mut control = [0; CONTROL];
    // `CMSG_LEN(2)`: the header and the data, without the padding after.
    control[..WORD].copy_from_slice(&(HEADER + 2).to_ne_bytes());
    control[WORD..WORD + 4].copy_from_slice(&SOL_UDP.to_ne_bytes());
    control[WORD + 4..WORD + 8].copy_from_slice(&UDP_SEGMENT.to_ne_bytes());
    control[HEADER..HEADER + 2].copy_from_slice(&segment.to_ne_bytes());
    control
}

/// Sends `bytes` to `to` in one call, for the kernel to cut into datagrams of `segment`
/// bytes.
#[cfg(target_os = "linux")]
fn send_segmented(
    socket: &tokio::net::UdpSocket,
    bytes: &[u8],
    segment: usize,
    to: SocketAddr,
) -> io::Result<()> {
    let segment = u16::try_from(segment).map_err(|_| io::ErrorKind::InvalidInput)?;
    let control = segment_control(segment);
    let address = socket2::SockAddr::from(to);
    let buffers = [io::IoSlice::new(bytes)];
    let message = socket2::MsgHdr::new()
        .with_addr(&address)
        .with_buffers(&buffers)
        .with_control(&control);
    socket
        .try_io(tokio::io::Interest::WRITABLE, || {
            socket2::SockRef::from(socket).sendmsg(&message, 0)
        })
        .map(drop)
}

/// Nowhere else are datagrams cut: a run there is always a single datagram.
#[cfg(not(target_os = "linux"))]
fn send_segmented(
    _socket: &tokio::net::UdpSocket,
    _bytes: &[u8],
    _segment: usize,
    _to: SocketAddr,
) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    /// The path to `port`, from the one address of a listener that has one.
    fn to(port: u16) -> Path {
        Path {
            local: at(443),
            peer: at(port),
        }
    }

    /// Where each of `datagrams` (length, port) goes, a run holding at most `most`.
    fn runs(datagrams: &[(usize, u16)], most: usize) -> Vec<Joins> {
        let mut gathering = Gathering::default();
        datagrams
            .iter()
            .map(|&(len, port)| gathering.admit(len, to(port), most, 1_350))
            .collect()
    }

    /// Full datagrams to one address make one run, which a shorter one ends.
    #[test]
    fn a_run_is_datagrams_of_one_size_to_one_address() {
        // Cut at the size of the full ones, the shorter last included.
        assert_eq!(
            runs(&[(1_350, 1), (1_350, 1), (1_350, 1), (400, 1)], 64),
            [
                Joins::Run,
                Joins::Run,
                Joins::Run,
                Joins::RunAndEnds { segment: 1_350 }
            ]
        );
        // A run is the size of its first: a small one first goes alone, since the full
        // ones after it cannot join its run, and they make the next.
        assert_eq!(
            runs(&[(200, 1), (1_350, 1), (1_350, 1)], 64),
            [
                Joins::Run,
                Joins::Next {
                    segment: 200,
                    path: to(1)
                },
                Joins::Run
            ]
        );
        // A datagram for another address sends the run before it as it was.
        assert_eq!(
            runs(&[(1_350, 1), (1_350, 1), (700, 2)], 64),
            [
                Joins::Run,
                Joins::Run,
                Joins::Next {
                    segment: 1_350,
                    path: to(1)
                }
            ]
        );
    }

    /// A datagram to another address, or larger than the run's, does not join it.
    #[test]
    fn a_datagram_that_cannot_join_begins_the_next_run() {
        assert_eq!(
            runs(&[(1_350, 1), (1_350, 2), (1_350, 2)], 64),
            [
                Joins::Run,
                Joins::Next {
                    segment: 1_350,
                    path: to(1)
                },
                Joins::Run
            ]
        );
        assert_eq!(
            runs(&[(1_000, 1), (1_000, 1), (1_350, 1), (1_350, 1)], 64),
            [
                Joins::Run,
                Joins::Run,
                Joins::Next {
                    segment: 1_000,
                    path: to(1)
                },
                Joins::Run
            ]
        );
    }

    /// A datagram sent from another of the listener's addresses does not join a run to the
    /// same client, and the run goes from the address it was gathered for, not the next's.
    #[test]
    fn a_run_goes_from_one_address() {
        let from = |ip: [u8; 4]| Path {
            local: SocketAddr::from((ip, 443)),
            peer: at(1),
        };
        let (first, second) = (from([127, 0, 0, 2]), from([127, 0, 0, 3]));
        let mut gathering = Gathering::default();
        let mut admit = |path| gathering.admit(1_350, path, 64, 1_350);
        assert_eq!(admit(first), Joins::Run);
        assert_eq!(
            admit(second),
            Joins::Next {
                segment: 1_350,
                path: first
            }
        );
        assert_eq!(admit(second), Joins::Run);
        assert_eq!(gathering.path, Some(second));
    }

    /// A run ends at as many datagrams as one call may carry, and before its bytes would
    /// pass what one UDP datagram holds; where nothing is cut, every datagram is a run.
    #[test]
    fn a_run_ends_where_one_call_can_carry_no_more() {
        let full = vec![(1_350, 1); 50];
        let ends: Vec<usize> = runs(&full, 64)
            .iter()
            .enumerate()
            .filter(|(_, joins)| **joins == Joins::RunAndEnds { segment: 1_350 })
            .map(|(at, _)| at)
            .collect();
        // 48 of 1,350 bytes are 64,800; a 49th would pass 65,000.
        assert_eq!(ends, [47]);
        let ends = Joins::RunAndEnds { segment: 1_350 };
        assert_eq!(runs(&[(1_350, 1); 3], 2), [Joins::Run, ends, Joins::Run]);
        assert_eq!(runs(&[(1_350, 1); 3], 1), [ends; 3]);
        // A shorter one alone, where nothing is cut, is a run of its own size.
        assert_eq!(runs(&[(400, 1)], 1), [Joins::RunAndEnds { segment: 400 }]);
    }

    /// One call with the segmenting control message arrives as separate datagrams of the
    /// size asked for, the last shorter, each with its own bytes.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_segmented_send_arrives_as_datagrams() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut bytes = Vec::new();
            for (at, len) in [1_000, 1_000, 1_000, 300].into_iter().enumerate() {
                bytes.extend(std::iter::repeat_n(u8::try_from(at).unwrap(), len));
            }
            // tokio says a socket it has not yet seen writable would block.
            sender.writable().await.unwrap();
            send_segmented(&sender, &bytes, 1_000, receiver.local_addr().unwrap()).unwrap();
            let mut buf = [0; 2_000];
            for (at, len) in [1_000, 1_000, 1_000, 300].into_iter().enumerate() {
                let (read, _) = receiver.recv_from(&mut buf).await.unwrap();
                assert_eq!(read, len, "datagram {at}");
                assert!(buf[..read].iter().all(|&b| usize::from(b) == at));
            }
        });
    }
}
