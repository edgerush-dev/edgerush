//! The EdgeRush data plane.
//!
//! At its centre is the request core ([`decide`]): from the head of a request to where it
//! goes, on plain `http` types, whatever protocol the request came in by. Around it — and
//! nowhere else in EdgeRush — is the code that touches the HTTP engine.
//!
//! So far: the request core; [`Proxy`], one for the process, which holds the config every
//! worker serves — taking a new one while they run, without dropping a request — and the
//! counters they all add to, which it serves to a scraper; and [`Worker`], one for each
//! thread that serves, which forwards to upstreams over HTTP/1.1 on connections of its
//! own and never leaves the thread it was made on.

mod access_log;
mod api_key;
// Private, save when the fuzz targets are being built.
#[cfg(feature = "fuzzing")]
pub mod basic;
#[cfg(not(feature = "fuzzing"))]
mod basic;
pub mod sha_crypt;
// Private, save when the fuzz targets and benchmarks are being built.
#[cfg(feature = "fuzzing")]
pub mod balance;
#[cfg(not(feature = "fuzzing"))]
mod balance;
mod client_certificate;
// Private, save when the fuzz targets are being built.
#[cfg(feature = "fuzzing")]
pub mod client_name;
#[cfg(not(feature = "fuzzing"))]
mod client_name;
// Private, save when the benchmarks are being built, as `kept` is.
#[cfg(feature = "fuzzing")]
pub mod compression;
#[cfg(not(feature = "fuzzing"))]
mod compression;
pub mod connections;
mod cookies;
pub mod cors;
mod descriptors;
mod drain;
pub mod egress;
mod forwarding;
mod gathered;
mod grpc;
// Private, save when the fuzz targets are being built, as `upstream` is below.
#[cfg(feature = "fuzzing")]
pub mod downstream;
#[cfg(not(feature = "fuzzing"))]
mod downstream;
// Private, save when the fuzz targets and benchmarks are being built.
#[cfg(feature = "fuzzing")]
pub mod fields;
#[cfg(not(feature = "fuzzing"))]
mod fields;
mod h1;
mod h2_stream;
mod health;
// A scripted HTTP/2 peer, for tests here and for the probes in `tests/h2_library.rs`.
#[cfg(test)]
mod h2_peer;
// Two quiche connections joined in memory and a scripted HTTP/3 peer, for the probes in
// `tests/h3_library.rs` and the HTTP/3 tests to come.
#[cfg(test)]
mod h3_peer;
pub mod head;
#[cfg(feature = "fuzzing")]
pub mod hop_by_hop;
#[cfg(not(feature = "fuzzing"))]
mod hop_by_hop;
pub mod host;
mod interim;
mod jwt;
// What keeps a request's body for later, driven from frames given: for the benchmarks.
#[cfg(feature = "fuzzing")]
pub mod kept;
// Whether a failed test waited on the code or on a machine that stood it still.
#[cfg(test)]
mod stall;
// Private, save when the fuzz targets are being built.
#[cfg(feature = "fuzzing")]
pub mod l4;
#[cfg(not(feature = "fuzzing"))]
mod l4;
// Private, save when the fuzz targets and benchmarks are being built.
#[cfg(feature = "fuzzing")]
pub mod hashing;
#[cfg(not(feature = "fuzzing"))]
mod hashing;
mod linger;
// Private, save when the fuzz targets are being built.
#[cfg(feature = "fuzzing")]
pub mod offered;
#[cfg(not(feature = "fuzzing"))]
mod offered;
// Private, save when the fuzz targets and benchmarks are being built, as `raw` is.
#[cfg(feature = "fuzzing")]
pub mod map_head;
#[cfg(not(feature = "fuzzing"))]
mod map_head;
mod metrics;
mod mirror;
// Private, save when the fuzz targets and benchmarks are being built.
#[cfg(feature = "fuzzing")]
pub mod persistence;
#[cfg(not(feature = "fuzzing"))]
mod persistence;
// Private, save when the fuzz targets and benchmarks are being built.
#[cfg(feature = "fuzzing")]
pub mod places;
#[cfg(not(feature = "fuzzing"))]
mod places;
pub mod pod_sockets;
// Private, save when the fuzz targets and benchmarks are being built.
#[cfg(feature = "fuzzing")]
pub mod proxy_protocol;
#[cfg(not(feature = "fuzzing"))]
mod proxy_protocol;
// Private, save when the fuzz targets and benchmarks are being built.
#[cfg(feature = "fuzzing")]
pub mod quic;
#[cfg(not(feature = "fuzzing"))]
mod quic;
mod random;
// Private, save when the fuzz targets and benchmarks are being built.
#[cfg(feature = "fuzzing")]
pub mod received;
#[cfg(not(feature = "fuzzing"))]
mod received;
// Private, save when the fuzz targets and benchmarks are being built.
mod ratelimit;
#[cfg(feature = "fuzzing")]
pub mod raw;
#[cfg(not(feature = "fuzzing"))]
mod raw;
mod request;
mod request_body;
mod retry;
mod routed;
mod runs;
mod scrape;
mod serve;
pub mod share;
// Private, save when the fuzz targets and benchmarks are being built.
#[cfg(feature = "fuzzing")]
pub mod slots;
#[cfg(not(feature = "fuzzing"))]
mod slots;
pub mod sockets;
// Private, save when the fuzz targets are being built, for the blocks `upstream` lends.
#[cfg(feature = "fuzzing")]
pub mod storage;
#[cfg(not(feature = "fuzzing"))]
mod storage;
// Private, save when the fuzz targets are being built, for the timers an exchange keeps
// its deadlines in.
#[cfg(feature = "fuzzing")]
pub mod timers;
#[cfg(not(feature = "fuzzing"))]
mod timers;
mod tls;
mod tunnel;
// Private, save when the fuzz targets are being built: the session table's benchmark is
// built with them.
#[cfg(feature = "fuzzing")]
pub mod udp;
#[cfg(not(feature = "fuzzing"))]
mod udp;
mod unacked;
#[cfg(feature = "fuzzing")]
pub mod unread;
#[cfg(not(feature = "fuzzing"))]
mod unread;
// Private, save when the fuzz targets are being built: they are a crate of their own and
// cannot otherwise reach what they drive.
#[cfg(feature = "fuzzing")]
pub mod upstream;
#[cfg(not(feature = "fuzzing"))]
mod upstream;
pub mod way_back;
// Private, save when the fuzz targets are being built, for its frame reader.
#[cfg(feature = "fuzzing")]
pub mod websocket;
#[cfg(not(feature = "fuzzing"))]
mod websocket;

pub use api_key::ApiKeyRefusal;
pub use basic::BasicRefusal;
pub use client_name::CertificateRefusal;
pub use fields::OverlayFull;
pub use forwarding::{Asked, Client, Showed, Shown};
pub use hop_by_hop::ConnectionError;
pub use host::HostError;
pub use jwt::{JwtKeys, KeyRefused};
pub use metrics::AcceptPause;
pub use request::{
    Change, Checking, Copied, Decision, Forward, Mirroring, Opening, Preflighted, Redirected,
    Rejection, decide, decide_routed, resume,
};
pub use serve::{Changes, Forwarding, KeyCap, Opened, Proxy, ProxyError, Slotted, Unkeyed, Worker};
pub use serve::{TapRefused, Watching};
pub use tls::TlsError;
// What a worker will not go beyond. There is no configuration for these; what there
// is, is one value per worker, which whoever makes the workers hands them.
pub use upstream::h1::H1Limits;

/// The proxies its unit tests start run on the binary's allocator (`edgerush`'s `main.rs`),
/// as a data plane does, not the system's.
#[cfg(test)]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;
