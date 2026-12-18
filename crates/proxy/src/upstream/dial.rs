//! A TCP connection opened to an endpoint, and whose doing it is when one cannot be
//! ([03 §6](../../../../docs/03-data-plane.md)).
//!
//! The socket is made apart from the connect, so that a failure to make one — the process
//! out of descriptors, the kernel out of buffers or memory — is known for the worker's own
//! shortage, which no endpoint caused and moving to another would not mend. A connect that
//! finds no local port free to the endpoint is the worker's too, but ports are counted per
//! destination, and another endpoint has ports of its own: it sets the endpoint aside, under
//! a name of its own. The rest — refused, reset, unreachable — is the endpoint's.

use crate::descriptors::{Descriptor, Descriptors};
use crate::unacked::{Sending, Unacked};
use crate::unread::{Receives, Receiving};
use crate::upstream::destination::Aside;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpSocket, TcpStream};

/// Why a connection to an endpoint was not opened.
#[derive(Debug, thiserror::Error)]
pub enum Unconnected {
    /// The worker could not make a socket to connect with: its own shortage, not the
    /// endpoint's ([14 §8](../../../../docs/14-downstream-server.md)).
    #[error("no socket could be made to connect with: {0}")]
    Short(#[source] io::Error),
    /// No local port was free to the endpoint.
    #[error("no local port was free to the endpoint: {0}")]
    NoPort(#[source] io::Error),
    /// The endpoint's: refused, reset, unreachable, out of time, or a handshake that failed
    /// over the connection.
    #[error("the endpoint could not be connected to: {0}")]
    Endpoint(#[source] io::Error),
    /// The endpoint's address is refused now, and none is made to it again, whatever drew
    /// it before ([03 §6](../../../../docs/03-data-plane.md)): nothing was tried.
    #[error("the endpoint's address is refused")]
    Refused,
}

impl Unconnected {
    /// What the endpoint is set aside for, if it is, as far as the failure goes: a connect
    /// that got through and failed after, in a handshake, is not, whatever this says.
    pub fn aside(&self) -> Option<Aside> {
        match self {
            Self::Short(_) | Self::Refused => None,
            Self::NoPort(_) => Some(Aside::NoPort),
            Self::Endpoint(_) => Some(Aside::Connect),
        }
    }
}

/// A socket of `address`'s family, for a connect, with the mark (03 §9).
///
/// # Errors
///
/// [`Unconnected::Short`], whatever the cause: nothing of the endpoint is asked yet.
pub fn socket(address: SocketAddr) -> Result<TcpSocket, Unconnected> {
    // A test's refusal is made as the operating system's would be, so that what is made of
    // it is what is made of a real one.
    let made = if refused_by_a_test() {
        Err(io::ErrorKind::OutOfMemory.into())
    } else if address.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    };
    let socket = made.map_err(Unconnected::Short)?;
    crate::sockets::mark(socket2::SockRef::from(&socket));
    Ok(socket)
}

/// Whose a failed connect is, `error` being what the connect said.
pub fn connect_failed(error: io::Error) -> Unconnected {
    match error.kind() {
        // EADDRNOTAVAIL, and EADDRINUSE from the port the connect picks itself.
        io::ErrorKind::AddrNotAvailable | io::ErrorKind::AddrInUse => Unconnected::NoPort(error),
        // ENOMEM, from the connect rather than the socket: the worker's all the same.
        io::ErrorKind::OutOfMemory => Unconnected::Short(error),
        _ => Unconnected::Endpoint(error),
    }
}

/// How much an upstream may send a connection ahead of the proxy reading it (03 §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Receive {
    /// Held to the receive buffer: a connection whose answers the proxy reads only as fast
    /// as its client takes them, an HTTP/1 upstream's or a tunnel's backend's.
    Held,
    /// The kernel's own, grown as the proxy reads: an HTTP/2 upstream's, whose every stream
    /// h2 holds to its window in buffers of its own, and a health probe's, which reads a
    /// head and closes.
    Autotuned,
}

/// Connects to `address`, its receive buffer the kernel's own.
///
/// # Errors
///
/// [`Unconnected`], saying whose the failure is.
pub async fn connect(address: SocketAddr) -> Result<TcpStream, Unconnected> {
    connect_receiving(address, Receive::Autotuned).await
}

/// Connects to `address`, its receive buffer as `receive` says, set before the connect.
async fn connect_receiving(
    address: SocketAddr,
    receive: Receive,
) -> Result<TcpStream, Unconnected> {
    #[cfg(test)]
    if let Some(held) = HELD.with_borrow(|held| held.get(&address).copied()) {
        tokio::time::sleep(held).await;
    }
    let socket = socket(address)?;
    if receive == Receive::Held {
        crate::sockets::hold_receive(socket2::SockRef::from(&socket));
    }
    let stream = socket.connect(address).await.map_err(connect_failed)?;
    #[cfg(all(test, target_os = "linux"))]
    if let Ok(size) = socket2::SockRef::from(&stream).recv_buffer_size() {
        RECEIVING.with_borrow_mut(|receiving| receiving.push(size));
    }
    Ok(stream)
}

/// The same, for a worker, counted against its share of the open files (03 §9): a socket
/// past the share, with no idle one to close for it, is not made, the worker's own
/// shortage. What it is handed is charged in `unacked` until acknowledged, and what the
/// kernel holds unread for it as `receiving` says; a reset as it is let go of is told to
/// `resets`, against the slot of `upstream`, whose connection it is.
///
/// # Errors
///
/// As [`connect`], and [`Unconnected::Short`] past the worker's share.
pub(crate) async fn connect_counted(
    address: SocketAddr,
    receive: Receive,
    files: &Rc<Descriptors>,
    unacked: &Rc<Unacked>,
    receiving: Receiving,
    resets: &Resets,
    upstream: usize,
) -> Result<Counted, Unconnected> {
    let Some(file) = files.take() else {
        return Err(Unconnected::Short(io::Error::other(
            "the worker's share of open files is spent",
        )));
    };
    let stream = connect_receiving(address, receive).await?;
    let sending = unacked.sending(&stream);
    Ok(Counted {
        sending,
        receiving,
        stream,
        _file: file,
        in_order: InOrder::default(),
        resets: Some((resets.clone(), upstream)),
    })
}

/// What a worker counts its upstream connections reset by, told of each as it is let go of,
/// with its upstream's slot: given every socket it dials, as its count of files and its
/// account of what is unacknowledged are.
#[derive(Clone)]
pub(crate) struct Resets(Rc<dyn Fn(usize)>);

impl Resets {
    /// Counting each reset with `count`, given its upstream's slot.
    pub(crate) fn new(count: impl Fn(usize) + 'static) -> Self {
        Self(Rc::new(count))
    }

    /// Counting nothing: a test's.
    #[cfg(test)]
    pub(crate) fn none() -> Self {
        Self::new(|_| {})
    }
}

impl std::fmt::Debug for Resets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Resets")
    }
}

/// A connection to an upstream, its file counted against its worker's share until it is
/// dropped, what it is handed charged to the worker's storage until the upstream has
/// acknowledged it, and what the kernel holds unread for it while it is not read. Dropped,
/// it is reset, unless whoever let go of it said it was closed in
/// order (03 §9): a connection dropped part way through an exchange — given up on, shed, its
/// client gone — would otherwise keep what the kernel holds for it behind a FIN, an orphan
/// nothing counts, for as long as the upstream takes to read it or to be found gone. Each
/// reset is told to its worker's [`Resets`].
#[derive(Debug)]
pub(crate) struct Counted {
    /// First, to go before the socket it asks of is closed.
    sending: Sending,
    receiving: Receiving,
    stream: TcpStream,
    _file: Descriptor,
    in_order: InOrder,
    /// What counts its reset, and its upstream's slot; none where it is no worker's.
    resets: Option<(Resets, usize)>,
}

/// Says a connection to an upstream is closed in order as it is dropped, rather than reset:
/// a handle for whoever hands the connection on, h2, and alone learns how it ended.
#[derive(Debug, Clone, Default)]
pub(crate) struct InOrder(Rc<std::cell::Cell<bool>>);

impl InOrder {
    /// The connection is closed in order as it is dropped.
    pub(crate) fn closes(&self) {
        self.0.set(true);
    }
}

impl Counted {
    /// `stream`, counted against no worker: a health probe's, which the process's reserve
    /// holds, or a test's.
    pub(crate) fn uncounted(stream: TcpStream) -> Self {
        Self {
            sending: Sending::off(),
            receiving: Receiving::off(),
            stream,
            _file: Descriptor::uncounted(),
            in_order: InOrder::default(),
            resets: None,
        }
    }

    /// Whether it is closed in order as it is dropped, let go of with nothing owing on it,
    /// rather than reset.
    pub(crate) fn closes_in_order(&self, in_order: bool) {
        self.in_order.0.set(in_order);
    }

    /// A handle that does the same once it has been handed on.
    pub(crate) fn in_order(&self) -> InOrder {
        self.in_order.clone()
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        #[cfg(test)]
        let _recorded = ENDED.try_with(|ended| ended.borrow_mut().push(self.in_order.0.get()));
        if self.in_order.0.get() {
            // Given the user timeout as it closes, so that it does not keep what it holds
            // for minutes behind an upstream that has gone.
            crate::sockets::let_go(socket2::SockRef::from(&self.stream));
        } else {
            // Reset: the kernel frees what it holds at once, and the upstream hears of it.
            let _abortive = self.stream.set_zero_linger();
            if let Some((resets, upstream)) = &self.resets {
                (resets.0)(*upstream);
            }
        }
    }
}

impl std::ops::Deref for Counted {
    type Target = TcpStream;

    fn deref(&self) -> &TcpStream {
        &self.stream
    }
}

impl AsyncRead for Counted {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let (before, room) = (buf.filled().len(), buf.remaining());
        let polled = Pin::new(&mut this.stream).poll_read(cx, buf);
        // What the kernel holds unread for it: nothing once a read finds nothing waiting.
        match polled {
            Poll::Ready(Ok(())) if room > 0 => this.receiving.read(buf.filled().len() - before),
            Poll::Pending => this.receiving.read_empty(),
            Poll::Ready(_) => {}
        }
        polled
    }
}

impl Receives for Counted {
    fn receiving(&self) -> Option<&Receiving> {
        Some(&self.receiving)
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.sending.poll_write(Pin::new(&mut this.stream), cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.sending
            .poll_write_vectored(Pin::new(&mut this.stream), cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

/// A UDP socket on `any`, an endpoint's family's unspecified address with no port, for a
/// `udp` listener's session to connect with (24 §3).
///
/// # Errors
///
/// [`Unconnected::Short`], whatever the cause: nothing of the endpoint is asked yet.
pub(crate) fn udp_socket(any: SocketAddr) -> Result<std::net::UdpSocket, Unconnected> {
    if refused_by_a_test() {
        return Err(Unconnected::Short(io::ErrorKind::OutOfMemory.into()));
    }
    std::net::UdpSocket::bind(any).map_err(Unconnected::Short)
}

/// Connects a session's `socket` to `endpoint`. Nothing is sent, but the kernel finds a
/// route and a local address to it, which fails as a TCP connect's would.
///
/// # Errors
///
/// [`Unconnected`], saying whose the failure is, as [`connect_failed`] tells it.
pub(crate) fn udp_connect(
    socket: &std::net::UdpSocket,
    endpoint: SocketAddr,
) -> Result<(), Unconnected> {
    #[cfg(test)]
    if UNREACHABLE.with_borrow(|unreachable| unreachable.contains(&endpoint)) {
        return Err(connect_failed(io::ErrorKind::NetworkUnreachable.into()));
    }
    socket.connect(endpoint).map_err(connect_failed)
}

/// Never, outside the tests.
#[cfg(not(test))]
const fn refused_by_a_test() -> bool {
    false
}

/// Whether a test has this thread short of sockets.
#[cfg(test)]
fn refused_by_a_test() -> bool {
    NO_SOCKETS.get()
}

#[cfg(test)]
thread_local! {
    /// Every socket this thread asks for is refused, as a process out of descriptors is.
    static NO_SOCKETS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Refuses every socket this thread asks for, or none, from now on: the worker's own
/// shortage, which no test can bring about for real without taking it from every test in
/// the process.
#[cfg(test)]
pub(crate) fn short_of_sockets(short: bool) {
    NO_SOCKETS.set(short);
}

#[cfg(test)]
thread_local! {
    /// How long a connect this thread makes to an address waits before it begins.
    static HELD: std::cell::RefCell<std::collections::HashMap<SocketAddr, std::time::Duration>> =
        std::cell::RefCell::default();
}

/// Has every connect this thread makes to `address` wait `held` before it begins, or none
/// from now on: an endpoint whose connects hang, as one whose node has gone does, which a
/// loopback cannot be made into.
#[cfg(test)]
pub(crate) fn hold_connects(address: SocketAddr, held: Option<std::time::Duration>) {
    HELD.with_borrow_mut(|holding| match held {
        Some(held) => holding.insert(address, held),
        None => holding.remove(&address),
    });
}

#[cfg(test)]
thread_local! {
    /// How every connection to an upstream dropped on this thread ended, in order: `true`
    /// closed in order, `false` reset.
    static ENDED: std::cell::RefCell<Vec<bool>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// How every connection to an upstream dropped on this thread since it last asked ended, in
/// order: `true` closed in order, `false` reset. What a test reads to see which, the proxy
/// keeping no handle on them, and a peer that has closed hearing neither.
#[cfg(test)]
pub(crate) fn ended() -> Vec<bool> {
    ENDED.take()
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    /// The receive buffer of every connection this thread has made, as the kernel reports
    /// it once connected, in order.
    static RECEIVING: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// The receive buffer of every connection this thread has made since it last asked, as the
/// kernel reports it once connected, in order: what a test reads to see which connections
/// were held, the proxy keeping no handle on them it could read.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn receiving() -> Vec<usize> {
    RECEIVING.take()
}

#[cfg(test)]
thread_local! {
    /// The endpoints a UDP connect this thread makes cannot reach.
    static UNREACHABLE: std::cell::RefCell<std::collections::HashSet<SocketAddr>> =
        std::cell::RefCell::default();
}

/// Has every UDP connect this thread makes to `address` find no route to it, or none from
/// now on: what a loopback cannot be made into.
#[cfg(test)]
pub(crate) fn unreachable(address: SocketAddr, unreachable: bool) {
    UNREACHABLE.with_borrow_mut(|addresses| {
        if unreachable {
            addresses.insert(address);
        } else {
            addresses.remove(&address);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the kernel holds unread for a connection to an upstream is charged its held
    /// buffer while it is held back, and given back once a read finds it empty.
    #[tokio::test]
    async fn a_connection_to_an_upstream_held_back_is_charged_its_buffer() {
        use crate::unread::{Receives, Unread, Within};
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let storage = crate::storage::Storage::new(crate::storage::LIMIT);
        let unread = Unread::with(Rc::clone(&storage), 16, 4096, true);
        let unacked = Unacked::new(Rc::clone(&storage), false);
        let mut counted = connect_counted(
            listener.local_addr().unwrap(),
            Receive::Held,
            &Descriptors::new(None),
            &unacked,
            unread.upstream(),
            &Resets::none(),
            0,
        )
        .await
        .unwrap();
        let (_upstream, _) = listener.accept().await.unwrap();
        counted.held_back(Within::SevenEighths).unwrap();
        assert_eq!((unread.charged(), storage.used()), (4096, 4096));
        let mut one = [0; 1];
        let waited =
            tokio::time::timeout(std::time::Duration::from_millis(50), counted.read(&mut one))
                .await;
        assert!(waited.is_err(), "read with nothing sent");
        assert_eq!((unread.charged(), storage.used()), (0, 0));
    }

    /// What a worker's connection to an upstream is handed, plainly or in slices, is charged
    /// to its storage, and given back as the connection is dropped.
    #[tokio::test]
    async fn what_a_connection_to_an_upstream_is_handed_is_charged() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let storage = crate::storage::Storage::new(crate::storage::LIMIT);
        let unacked = Unacked::new(Rc::clone(&storage), true);
        let files = Descriptors::new(None);
        let mut counted = connect_counted(
            listener.local_addr().unwrap(),
            Receive::Held,
            &files,
            &unacked,
            Receiving::off(),
            &Resets::none(),
            0,
        )
        .await
        .unwrap();
        let (mut upstream, _) = listener.accept().await.unwrap();
        counted.write_all(b"head").await.unwrap();
        let slices = [io::IoSlice::new(b" and"), io::IoSlice::new(b" body")];
        assert_eq!(counted.write_vectored(&slices).await.unwrap(), 9);
        assert_eq!((unacked.charged(), storage.used()), (13, 13));
        let mut thirteen = [0; 13];
        upstream.read_exact(&mut thirteen).await.unwrap();
        assert_eq!(&thirteen, b"head and body");
        drop(counted);
        assert_eq!((unacked.charged(), storage.used()), (0, 0));
    }

    /// A worker's connection to an upstream let go of other than in order is counted as
    /// reset, once, against its upstream; one closed in order, or taken back into order, is
    /// not, and a socket that is no worker's counts nothing.
    #[tokio::test]
    async fn a_workers_connection_reset_as_it_is_let_go_of_is_counted_against_its_upstream() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unacked = Unacked::new(crate::storage::Storage::new(crate::storage::LIMIT), false);
        let files = Descriptors::new(None);
        let counted = Rc::new(std::cell::RefCell::new(Vec::new()));
        let resets = {
            let counted = Rc::clone(&counted);
            Resets::new(move |upstream| counted.borrow_mut().push(upstream))
        };
        let connect = || {
            connect_counted(
                listener.local_addr().unwrap(),
                Receive::Held,
                &files,
                &unacked,
                Receiving::off(),
                &resets,
                7,
            )
        };
        for (in_order, reset) in [
            (&[][..], &[7][..]),
            (&[true][..], &[][..]),
            (&[false][..], &[7][..]),
            (&[true, false][..], &[7][..]),
            (&[false, true][..], &[][..]),
        ] {
            let connection = connect().await.unwrap();
            let _accepted = listener.accept().await.unwrap();
            for &in_order in in_order {
                connection.closes_in_order(in_order);
            }
            counted.borrow_mut().clear();
            drop(connection);
            assert_eq!(*counted.borrow(), reset, "{in_order:?}");
        }
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        counted.borrow_mut().clear();
        drop(Counted::uncounted(stream));
        assert!(counted.borrow().is_empty(), "a probe's counted");
    }

    #[test]
    fn a_connect_is_the_endpoints_but_for_ports_and_memory() {
        let whose = |kind: io::ErrorKind| connect_failed(kind.into());
        for kind in [
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::HostUnreachable,
            io::ErrorKind::NetworkUnreachable,
            io::ErrorKind::TimedOut,
        ] {
            assert!(matches!(whose(kind), Unconnected::Endpoint(_)), "{kind:?}");
        }
        for kind in [io::ErrorKind::AddrNotAvailable, io::ErrorKind::AddrInUse] {
            assert!(matches!(whose(kind), Unconnected::NoPort(_)), "{kind:?}");
        }
        assert!(matches!(
            whose(io::ErrorKind::OutOfMemory),
            Unconnected::Short(_)
        ));
    }

    /// Ports are per destination: another endpoint has its own, so their running out sets
    /// this one aside, under a name of its own. The worker's own shortage of sockets does
    /// not.
    #[test]
    fn only_the_workers_own_shortage_sets_nothing_aside() {
        let error = || io::Error::from(io::ErrorKind::Other);
        assert_eq!(Unconnected::Short(error()).aside(), None);
        assert_eq!(Unconnected::NoPort(error()).aside(), Some(Aside::NoPort));
        assert_eq!(Unconnected::Endpoint(error()).aside(), Some(Aside::Connect));
    }

    #[tokio::test]
    async fn a_socket_that_cannot_be_made_is_the_workers_shortage() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        short_of_sockets(true);
        let refused = connect(address).await;
        short_of_sockets(false);
        assert!(matches!(refused, Err(Unconnected::Short(_))));
        assert!(connect(address).await.is_ok());
    }

    /// The mark and the user timeout `socket` has.
    #[cfg(target_os = "linux")]
    fn asked(socket: socket2::SockRef<'_>) -> (u32, Option<std::time::Duration>) {
        (
            socket.tcp_notsent_lowat().unwrap(),
            socket.tcp_user_timeout().unwrap(),
        )
    }

    /// Every socket made to an upstream has the mark from the start, and no user timeout
    /// while it is used (03 §9).
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_socket_made_has_the_mark_and_no_user_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = connect(listener.local_addr().unwrap()).await.unwrap();
        assert_eq!(
            asked(socket2::SockRef::from(&stream)),
            (crate::sockets::MARK, None)
        );
    }

    /// A connection held has the receive buffer the node allows, set before it connected;
    /// one autotuned has the kernel's own.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_connection_held_has_the_receive_buffer_and_one_autotuned_the_kernels_own() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let held = 2 * crate::sockets::receive_buffer().unwrap();
        let size = |stream: &TcpStream| socket2::SockRef::from(stream).recv_buffer_size().unwrap();
        let stream = connect_receiving(address, Receive::Held).await.unwrap();
        assert_eq!(size(&stream), held);
        let stream = connect_receiving(address, Receive::Autotuned)
            .await
            .unwrap();
        assert_ne!(size(&stream), held);
        assert_eq!(receiving()[0], held, "as recorded for the tests");
    }

    /// A connection to an upstream and a second handle on its socket, which outlives the
    /// connection's drop.
    #[cfg(target_os = "linux")]
    fn handled() -> (Counted, std::net::TcpStream, std::net::TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        let kept = stream.try_clone().unwrap();
        stream.set_nonblocking(true).unwrap();
        let counted = Counted::uncounted(TcpStream::from_std(stream).unwrap());
        (counted, kept, peer)
    }

    /// A connection closed in order is given the user timeout as it is dropped, and not
    /// before, and is not reset (03 §9).
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_connection_closed_in_order_is_given_the_user_timeout_as_it_is_dropped() {
        let (counted, kept, _peer) = handled();
        let kept = || socket2::SockRef::from(&kept);
        assert_eq!(asked(kept()).1, None, "while it is used");
        counted.closes_in_order(true);
        drop(counted);
        assert_eq!(asked(kept()).1, Some(crate::sockets::USER_TIMEOUT));
        assert_eq!(kept().linger().unwrap(), None);
        assert_eq!(ended(), [true]);
    }

    /// A connection dropped otherwise — part way through an exchange — is reset as it is
    /// (03 §9): no user timeout, which a reset makes pointless.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_connection_dropped_otherwise_is_reset() {
        let (counted, kept, _peer) = handled();
        drop(counted);
        let kept = || socket2::SockRef::from(&kept);
        assert_eq!(kept().linger().unwrap(), Some(std::time::Duration::ZERO));
        assert_eq!(asked(kept()).1, None);
        assert_eq!(ended(), [false]);
    }

    /// What the upstream hears: an end from a connection closed in order, a reset from
    /// one dropped otherwise, and one taken back out of order is reset again.
    #[tokio::test]
    async fn the_upstream_hears_an_end_or_a_reset() {
        use std::io::Read;
        let heard = |in_order: &[bool]| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut peer, _) = listener.accept().unwrap();
            stream.set_nonblocking(true).unwrap();
            let counted = Counted::uncounted(TcpStream::from_std(stream).unwrap());
            for &in_order in in_order {
                counted.closes_in_order(in_order);
            }
            drop(counted);
            peer.set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            peer.read(&mut [0; 1]).map_err(|error| error.kind())
        };
        assert_eq!(heard(&[true]), Ok(0));
        assert_eq!(heard(&[]), Err(io::ErrorKind::ConnectionReset));
        assert_eq!(heard(&[true, false]), Err(io::ErrorKind::ConnectionReset));
    }
}
