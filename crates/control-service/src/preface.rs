//! HTTP/2's connection preface, waited for before a connection is handed to gRPC's server
//! (#852). hyper's HTTP/2 server waits for it with no deadline, and starts its pings only
//! once it has come, so a connection that never sends it would be held for the process's
//! life, and would keep its stop waiting for it as long. Read here first, within a time the
//! caller sets, it is then given to the server as though it had read it itself.
//!
//! Every gRPC caller of EdgeRush's writes it as the first thing once its connection, and
//! TLS where there is one, is made, so a caller that waits on it is one that has vanished
//! or sends nothing on purpose.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// HTTP/2's connection preface (RFC 9113 §3.4), which a client sends before anything else.
pub const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// A connection whose preface has come, or whose first bytes show it is not HTTP/2: what was
/// read of it is given first to whoever reads it, then what follows, from the connection.
#[derive(Debug)]
pub struct Prefaced<S> {
    stream: S,
    /// What was read of it before it was handed on: the preface, or as much as shows it is
    /// not one.
    read: [u8; PREFACE.len()],
    /// How much of `read` holds what was read.
    len: usize,
    /// How much of that has been given.
    given: usize,
}

impl<S> Prefaced<S> {
    /// The connection.
    pub fn get_ref(&self) -> &S {
        &self.stream
    }
}

/// Reads `stream` until HTTP/2's preface has come, or a byte that differs from it has:
/// that one goes on at once with what was read, for the server to refuse as it would have
/// itself. Nothing past the preface is read.
///
/// # Errors
///
/// When the connection ends before either, `UnexpectedEof`; or reading it fails.
pub async fn read<S: AsyncRead + Unpin>(mut stream: S) -> io::Result<Prefaced<S>> {
    let mut read = [0; PREFACE.len()];
    let mut len = 0;
    while len < PREFACE.len() {
        let n = std::future::poll_fn(|cx| {
            let mut buf = ReadBuf::new(&mut read[len..]);
            Pin::new(&mut stream)
                .poll_read(cx, &mut buf)
                .map_ok(|()| buf.filled().len())
        })
        .await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        len += n;
        if read[..len] != PREFACE[..len] {
            break;
        }
    }
    Ok(Prefaced {
        stream,
        read,
        len,
        given: 0,
    })
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefaced<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.given < this.len {
            let left = &this.read[this.given..this.len];
            let giving = left.len().min(buf.remaining());
            buf.put_slice(&left[..giving]);
            this.given += giving;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefaced<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
