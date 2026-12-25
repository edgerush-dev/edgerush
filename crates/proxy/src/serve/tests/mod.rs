//! The tests of serving, by what they are about. What more than one of them uses is in
//! `workers`, `clients`, `upstreams` and `configs`.

use super::*;
use crate::connections::{Kind, Loads};
use crate::downstream::h1::deadlines::Bounds;
use crate::downstream::h3::listener::Forwarding;
use crate::forwarding::Client;
use crate::linger::Lent;
use crate::metrics::{Answer, Metrics, Stopped};
use crate::proxy_protocol;
use crate::tls::Tls;
use crate::upstream::destination::{Keys, ReuseIdentity};
use crate::upstream::h1::H1Limits;
use crate::upstream::h1::codec::Sending;
use crate::upstream::h1::exchange::{ExchangeError, H1Body};
use crate::upstream::secure::Socket as UpstreamSocket;
use crate::websocket::Key;
use bytes::Bytes;
use edgerush_config::{Compiled, CompiledRetry, Config, UpstreamProtocol, compile};
use http::uri::Authority;
use http::{HeaderValue, Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::Instant;

mod clients;
mod configs;
mod upstreams;
mod workers;

mod access_logs;
mod auth;
mod compression;
mod cors;
mod datagrams;
mod deadlines;
mod drain;
mod external_auth;
mod external_grpc;
mod grpc;
mod hashing;
mod headers;
mod health;
mod http2;
mod http3;
mod kubernetes;
mod local_limits;
mod mirrors;
mod passthrough;
mod persistence;
mod plane;
mod protection;
mod proxy_headers;
mod rate_limits;
mod resets;
mod resources;
mod resumption;
mod retries;
// What it asks of the kernel can be read back on Linux alone.
#[cfg(target_os = "linux")]
mod sockets;
mod spans;
mod stale;
mod sync_limits;
mod timeouts;
mod tls;
mod tracing;
mod upstream_h2;
mod upstream_tls;
mod websocket;

use clients::*;
use configs::*;
use upstreams::*;
use workers::*;
