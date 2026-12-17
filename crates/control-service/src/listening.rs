//! Opening the sockets this crate's listeners take their connections from, with a backlog
//! of their own and, where what a caller may leave unread is to be bounded, buffers of
//! their own too.

use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::SocketAddr;

/// Listens on `address` with a backlog of `backlog`, as std binds otherwise (the address
/// reused on Unix, so that a restart need not wait for the last process's connections to
/// leave TIME_WAIT), ready to be handed to the runtime.
///
/// With `receive`, that many bytes are asked for as the socket's receive buffer, which the
/// connections it takes have from the start, waiting to be taken or taken: the kernel then
/// holds no more than about twice that of what one of them sends and nobody reads, where
/// it holds its own first size otherwise, 128 KiB on most nodes, and never sizes it by
/// itself.
///
/// With `send`, that many are asked for as its send buffer, the connections' too: the
/// kernel then holds no more than about twice that of what is written to one of them and
/// its caller does not read, where it grows the buffer by itself otherwise, to 4 MiB on
/// most nodes.
///
/// # Errors
///
/// When the socket cannot be made, bound or listened on.
pub fn listen(
    address: SocketAddr,
    backlog: i32,
    receive: Option<usize>,
    send: Option<usize>,
) -> io::Result<std::net::TcpListener> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    // On Windows the option means something else, two processes on one port, and std leaves
    // it alone there too.
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    // Before it listens: a connection has what its listener had as it came.
    if let Some(receive) = receive {
        socket.set_recv_buffer_size(receive)?;
    }
    if let Some(send) = send {
        socket.set_send_buffer_size(send)?;
    }
    socket.bind(&address.into())?;
    socket.listen(backlog)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

#[cfg(test)]
mod tests;
