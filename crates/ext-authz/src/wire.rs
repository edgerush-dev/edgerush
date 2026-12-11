//! The protocol's messages on the wire: protobuf, derived from these structs, each the
//! subset of an `envoy.service.auth.v3` message (or one it holds) that a data plane fills or
//! reads, at the field numbers Envoy's protos give them (`external_auth.proto`,
//! `attribute_context.proto`, `config/core/v3/base.proto` and `address.proto`). A field not
//! declared here is skipped as it is read, as protobuf skips any it does not know.

use std::collections::BTreeMap;

/// What a check asks: `CheckRequest`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct CheckRequest {
    /// The request, and who sent it to whom.
    #[prost(message, optional, tag = "1")]
    pub attributes: Option<AttributeContext>,
}

/// A request and the two ends of its connection: `AttributeContext`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct AttributeContext {
    /// The client's end.
    #[prost(message, optional, tag = "1")]
    pub source: Option<Peer>,
    /// The gateway's end, the listener's.
    #[prost(message, optional, tag = "2")]
    pub destination: Option<Peer>,
    /// The request itself.
    #[prost(message, optional, tag = "4")]
    pub request: Option<Request>,
}

/// One end of a connection: `AttributeContext.Peer`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Peer {
    /// Its address.
    #[prost(message, optional, tag = "1")]
    pub address: Option<Address>,
}

/// An address: `config.core.v3.Address`, of which only a socket's is sent.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Address {
    /// An IP address and port.
    #[prost(message, optional, tag = "1")]
    pub socket_address: Option<SocketAddress>,
}

/// An IP address and port: `config.core.v3.SocketAddress`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct SocketAddress {
    /// Its transport: [`TCP`], or [`UDP`] for QUIC's.
    #[prost(int32, tag = "1")]
    pub protocol: i32,
    /// The IP address, as text.
    #[prost(string, tag = "2")]
    pub address: String,
    /// The port. One of a pair of fields in the proto (`port_specifier`), the other a named
    /// port, never sent: written as any field is.
    #[prost(uint32, tag = "3")]
    pub port_value: u32,
}

/// [`SocketAddress::protocol`] for TCP.
pub const TCP: i32 = 0;

/// [`SocketAddress::protocol`] for UDP.
pub const UDP: i32 = 1;

/// The request: `AttributeContext.Request`, of which its HTTP attributes are sent.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Request {
    /// Its HTTP attributes.
    #[prost(message, optional, tag = "2")]
    pub http: Option<HttpRequest>,
}

/// A request's HTTP attributes: `AttributeContext.HttpRequest`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct HttpRequest {
    /// Its ID, `X-Request-ID`'s.
    #[prost(string, tag = "1")]
    pub id: String,
    /// Its method.
    #[prost(string, tag = "2")]
    pub method: String,
    /// Its headers by lower-case name, as an HTTP/2 request's: the pseudo-headers among
    /// them, and the values of a name given more than once joined by `,`.
    #[prost(btree_map = "string, string", tag = "3")]
    pub headers: BTreeMap<String, String>,
    /// Its target's path and query.
    #[prost(string, tag = "4")]
    pub path: String,
    /// Its host.
    #[prost(string, tag = "5")]
    pub host: String,
    /// Its scheme, `http` or `https`.
    #[prost(string, tag = "6")]
    pub scheme: String,
    /// Its body's length in bytes, -1 where that is not known.
    #[prost(int64, tag = "9")]
    pub size: i64,
    /// The version it came in: `HTTP/1.0`, `HTTP/1.1`, `HTTP/2` or `HTTP/3`.
    #[prost(string, tag = "10")]
    pub protocol: String,
    /// Its body, where the check is sent it, as bytes.
    #[prost(bytes = "vec", tag = "12")]
    pub raw_body: Vec<u8>,
}

/// What a service answers: `CheckResponse`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct CheckResponse {
    /// Its verdict: OK allows. Not given, which protobuf would read as OK, there is none,
    /// and the answer cannot be read.
    #[prost(message, optional, tag = "1")]
    pub status: Option<Status>,
    /// What goes with it.
    #[prost(oneof = "HttpResponse", tags = "2, 3, 5")]
    pub http_response: Option<HttpResponse>,
}

/// What goes with a verdict: `CheckResponse.http_response`.
#[derive(Clone, PartialEq, prost::Oneof)]
pub enum HttpResponse {
    /// A denial's answer to the client.
    #[prost(message, tag = "2")]
    DeniedResponse(DeniedHttpResponse),
    /// An allow's changes to the request.
    #[prost(message, tag = "3")]
    OkResponse(OkHttpResponse),
    /// The service's own failure.
    #[prost(message, tag = "5")]
    ErrorResponse(DeniedHttpResponse),
}

/// A gRPC status: `google.rpc.Status`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Status {
    /// Its code, 0 OK.
    #[prost(int32, tag = "1")]
    pub code: i32,
    /// What it says.
    #[prost(string, tag = "2")]
    pub message: String,
}

/// A denial's answer to the client, or a failure's: `DeniedHttpResponse`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct DeniedHttpResponse {
    /// Its status: 403 where not given.
    #[prost(message, optional, tag = "1")]
    pub status: Option<HttpStatus>,
    /// Its headers.
    #[prost(message, repeated, tag = "2")]
    pub headers: Vec<HeaderValueOption>,
    /// Its body.
    #[prost(string, tag = "3")]
    pub body: String,
}

/// An HTTP status: `type.v3.HttpStatus`, its code the status's number.
#[derive(Clone, PartialEq, prost::Message)]
pub struct HttpStatus {
    /// The status's number, 0 for none.
    #[prost(int32, tag = "1")]
    pub code: i32,
}

/// An allow's changes to the request: `OkHttpResponse`, of which its headers are read.
#[derive(Clone, PartialEq, prost::Message)]
pub struct OkHttpResponse {
    /// Headers set on the request, or appended to one it has.
    #[prost(message, repeated, tag = "2")]
    pub headers: Vec<HeaderValueOption>,
    /// Headers taken off it.
    #[prost(string, repeated, tag = "5")]
    pub headers_to_remove: Vec<String>,
}

/// A header and what is done with it: `config.core.v3.HeaderValueOption`, of which `append`
/// is read (Envoy reads no other here).
#[derive(Clone, PartialEq, prost::Message)]
pub struct HeaderValueOption {
    /// The header.
    #[prost(message, optional, tag = "1")]
    pub header: Option<HeaderValue>,
    /// Whether it is appended: true adds it to a header of its name the request has; false
    /// or not given sets it, in place of any the request has.
    #[prost(message, optional, tag = "2")]
    pub append: Option<BoolValue>,
}

/// A header: `config.core.v3.HeaderValue`, its value as text.
#[derive(Clone, PartialEq, prost::Message)]
pub struct HeaderValue {
    /// Its name.
    #[prost(string, tag = "1")]
    pub key: String,
    /// Its value.
    #[prost(string, tag = "2")]
    pub value: String,
}

/// A boolean that may be left out: `google.protobuf.BoolValue`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct BoolValue {
    /// The boolean.
    #[prost(bool, tag = "1")]
    pub value: bool,
}
