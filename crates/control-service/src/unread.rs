//! What a caller may leave unread on one connection to a gRPC server of EdgeRush's, either
//! way: the rate-limiting service pod's ([06 §4](../../../docs/06-rate-limiting.md)), and
//! the control plane's stream and its replicas' ([04 §2](../../../docs/04-control-plane.md)).
//! Left to hyper and the kernel it is some 4 MiB a connection for a caller that asks and
//! never reads its answers, most of it in the kernel's send buffer, which grows by itself:
//! 400 such callers had a pod of 1 GiB killed for memory in 204 s (#858). Here both are
//! stated:
//!
//! - **The windows the server grants are [`WINDOW`]**, a connection's and a stream's
//!   ([`windowed`]): HTTP/2's own first size, where hyper grants 1 MiB of each.
//! - **Its listener's sockets' buffers are [`BUFFER`]**, send and receive, which the
//!   connections it takes have from the start
//!   ([`handshakes::listen`](crate::handshakes::listen)): a buffer stated is one the
//!   kernel no longer sizes by itself.
//!
//! A message larger than a window then crosses a window a round trip. That costs nothing
//! seen up to a round trip of 5 ms; at 21 ms a store's pod catches a replaced one up ten to
//! twenty times slower, and a config of 16 MiB reaches a data plane 2.5 s later.

use tonic::transport::Server;

/// The window a server grants its caller, for a connection and for each of its streams
/// (decided, #858): HTTP/2's own first size (RFC 9113 §6.9.2), the least a caller must
/// be able to work with.
pub const WINDOW: u32 = 65_535;

/// What a gRPC listener asks for as its sockets' send buffer and as their receive buffer
/// (decided, #858). Linux keeps twice what is asked for, for its own bookkeeping.
pub const BUFFER: usize = 65_536;

/// `server`, granting each connection and each of its streams a window of [`WINDOW`].
#[must_use]
pub fn windowed<L>(server: Server<L>) -> Server<L> {
    server
        .initial_connection_window_size(Some(WINDOW))
        .initial_stream_window_size(Some(WINDOW))
}
