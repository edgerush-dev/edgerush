//! EdgeRush's HTTP/2 client: requests to an upstream that speaks HTTP/2, many at once on
//! each connection, over `h2` used directly ([15](../../../../docs/15-http2-and-grpc.md)).
//! [`head`] is the head a request is sent with; [`pool`] decides which connection its
//! stream goes on and when another is opened; [`client`] opens and drives a worker's
//! connections, carrying out what the pool decides; and [`exchange`] sends one request and
//! reads its answer back.

pub(crate) mod client;
pub(crate) mod exchange;
pub(crate) mod head;
pub(crate) mod pool;
