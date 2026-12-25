//! The messages of an export as `prost` has them, at the field numbers OpenTelemetry's
//! protos give them (`trace_service.proto`, `trace.proto`, `resource.proto` and
//! `common.proto`): what the bytes this crate writes by hand are read back as, and what
//! writing them the usual way costs. Built only for tests and behind the `reference`
//! feature.

use prost::Message;

/// What an export sends: `ExportTraceServiceRequest`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ExportRequest {
    /// The spans, by whose they are.
    #[prost(message, repeated, tag = "1")]
    pub resource_spans: Vec<ResourceSpans>,
}

/// One resource's spans: `ResourceSpans`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ResourceSpans {
    /// The resource.
    #[prost(message, optional, tag = "1")]
    pub resource: Option<Resource>,
    /// Its spans, by what made them.
    #[prost(message, repeated, tag = "2")]
    pub scope_spans: Vec<ScopeSpans>,
}

/// What spans come from: `Resource`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Resource {
    /// What describes it.
    #[prost(message, repeated, tag = "1")]
    pub attributes: Vec<KeyValue>,
}

/// One scope's spans: `ScopeSpans`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ScopeSpans {
    /// The scope.
    #[prost(message, optional, tag = "1")]
    pub scope: Option<Scope>,
    /// Its spans.
    #[prost(message, repeated, tag = "2")]
    pub spans: Vec<Span>,
}

/// What made spans: `InstrumentationScope`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Scope {
    /// Its name.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Its version.
    #[prost(string, tag = "2")]
    pub version: String,
}

/// A span: `Span`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Span {
    /// Its trace's ID.
    #[prost(bytes = "vec", tag = "1")]
    pub trace_id: Vec<u8>,
    /// Its own.
    #[prost(bytes = "vec", tag = "2")]
    pub span_id: Vec<u8>,
    /// The ID of the span it was made under, empty for none.
    #[prost(bytes = "vec", tag = "4")]
    pub parent_span_id: Vec<u8>,
    /// Its name.
    #[prost(string, tag = "5")]
    pub name: String,
    /// Which side of a call it is of: 2 the server's, 3 the client's.
    #[prost(int32, tag = "6")]
    pub kind: i32,
    /// When it began.
    #[prost(fixed64, tag = "7")]
    pub start_time_unix_nano: u64,
    /// When it ended.
    #[prost(fixed64, tag = "8")]
    pub end_time_unix_nano: u64,
    /// What describes it.
    #[prost(message, repeated, tag = "9")]
    pub attributes: Vec<KeyValue>,
    /// How what it is of went.
    #[prost(message, optional, tag = "15")]
    pub status: Option<Status>,
    /// Its trace's flags, and whether its parent is another service's.
    #[prost(fixed32, tag = "16")]
    pub flags: u32,
}

/// How what a span is of went: `Status`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Status {
    /// 2 for failed.
    #[prost(int32, tag = "3")]
    pub code: i32,
}

/// An attribute: `KeyValue`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct KeyValue {
    /// Its name.
    #[prost(string, tag = "1")]
    pub key: String,
    /// Its value.
    #[prost(message, optional, tag = "2")]
    pub value: Option<AnyValue>,
}

/// An attribute's value: `AnyValue`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct AnyValue {
    /// The value, of the kinds written here.
    #[prost(oneof = "Value", tags = "1, 3")]
    pub value: Option<Value>,
}

/// What an attribute's value may be: `AnyValue.value`.
#[derive(Clone, PartialEq, prost::Oneof)]
pub enum Value {
    /// Text.
    #[prost(string, tag = "1")]
    Text(String),
    /// A number.
    #[prost(int64, tag = "3")]
    Number(i64),
}

/// An attribute named `key`, of `value`.
#[must_use]
pub fn attribute(key: &str, value: Value) -> KeyValue {
    KeyValue {
        key: key.into(),
        value: Some(AnyValue { value: Some(value) }),
    }
}

/// The export `message` is, as a collector reads it; none if it is not one.
#[must_use]
pub fn read(message: &[u8]) -> Option<ExportRequest> {
    ExportRequest::decode(message).ok()
}

/// What a collector that rejected `spans` of an export answers, as its message.
#[must_use]
pub fn rejecting(spans: i64) -> Vec<u8> {
    let partial_success = (spans != 0).then(|| crate::PartialSuccess {
        rejected_spans: spans,
        error_message: "rejected".into(),
    });
    crate::ExportResponse { partial_success }.encode_to_vec()
}
