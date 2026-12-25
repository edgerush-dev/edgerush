use crate::reference::{
    self, ExportRequest, KeyValue, Resource, ResourceSpans, Scope, ScopeSpans, Status, Value,
    attribute,
};
use crate::{ExportResponse, Kind, Name, Parent, PartialSuccess, Source, Span, rejected};
use proptest::prelude::*;
use prost::Message;
use std::net::IpAddr;

/// An attribute as a span is given it.
#[derive(Debug, Clone)]
enum Given {
    Text(String),
    Number(u32),
    Address(IpAddr),
}

impl Given {
    fn read(&self) -> Value {
        match self {
            Self::Text(text) => Value::Text(text.clone()),
            Self::Number(number) => Value::Number(i64::from(*number)),
            Self::Address(address) => Value::Text(address.to_string()),
        }
    }
}

fn written(span: &Span<'_>, attributes: &[(String, Given)]) -> Vec<u8> {
    let mut batch = Vec::new();
    write_after(&mut batch, span, attributes);
    batch
}

fn write_after(batch: &mut Vec<u8>, span: &Span<'_>, attributes: &[(String, Given)]) {
    span.write(batch, |out| {
        for (key, value) in attributes {
            match value {
                Given::Text(text) => out.text(key, text),
                Given::Number(number) => out.number(key, *number),
                Given::Address(address) => out.address(key, *address),
            }
        }
    });
}

/// `span` as a message, made field by field.
fn message(span: &Span<'_>, attributes: &[(String, Given)]) -> reference::Span {
    let mut name = span.name.first.to_owned();
    if let Some(then) = span.name.then {
        name = format!("{name} {then}");
    }
    let remote = span.parent.is_some_and(|parent| parent.remote);
    reference::Span {
        trace_id: span.trace.to_vec(),
        span_id: span.id.to_vec(),
        parent_span_id: span.parent.map_or(Vec::new(), |parent| parent.id.to_vec()),
        name,
        kind: match span.kind {
            Kind::Server => 2,
            Kind::Client => 3,
        },
        start_time_unix_nano: span.start_ns,
        end_time_unix_nano: span.end_ns,
        attributes: attributes
            .iter()
            .map(|(key, value)| attribute(key, value.read()))
            .collect(),
        status: span.failed.then_some(Status { code: 2 }),
        flags: if remote { 0x301 } else { 0x101 },
    }
}

/// The spans of an export's call, `head` and `spans` its body, wrapped as `source` says.
fn read(source: &Source, spans: &[u8]) -> ExportRequest {
    let mut body = source.head(spans.len()).unwrap();
    body.extend_from_slice(spans);
    assert_eq!(body[0], 0, "not compressed");
    let said = u32::from_be_bytes(body[1..5].try_into().unwrap());
    assert_eq!(said as usize, body.len() - 5);
    let request = ExportRequest::decode(&body[5..]).unwrap();
    // As prost writes it, so that no length is spelled a longer way than it need be.
    assert_eq!(request.encode_to_vec(), &body[5..]);
    request
}

fn a_span() -> Span<'static> {
    Span {
        trace: [0x4b; 16],
        id: [0xf0; 8],
        parent: None,
        name: Name {
            first: "GET",
            then: Some("/orders"),
        },
        kind: Kind::Server,
        start_ns: 1_766_620_800_000_000_000,
        end_ns: 1_766_620_800_260_000_000,
        failed: false,
    }
}

#[test]
fn an_export_reads_as_whose_spans_they_are_and_the_spans() {
    let source = Source::new(
        &[("service.name", "shop.web"), ("k8s.pod.name", "web-7")],
        "1.2.3",
    );
    let first = a_span();
    let tried = Span {
        id: [1; 8],
        parent: Some(Parent {
            id: first.id,
            remote: false,
        }),
        name: Name {
            first: "GET",
            then: None,
        },
        kind: Kind::Client,
        failed: true,
        ..first
    };
    let status = [("http.response.status_code".to_owned(), Given::Number(503))];
    let mut spans = Vec::new();
    write_after(&mut spans, &tried, &status);
    write_after(&mut spans, &first, &[]);

    let expected = ExportRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource {
                attributes: vec![
                    attribute("service.name", Value::Text("shop.web".into())),
                    attribute("k8s.pod.name", Value::Text("web-7".into())),
                ],
            }),
            scope_spans: vec![ScopeSpans {
                scope: Some(Scope {
                    name: "edgerush".into(),
                    version: "1.2.3".into(),
                }),
                spans: vec![message(&tried, &status), message(&first, &[])],
            }],
        }],
    };
    assert_eq!(read(&source, &spans), expected);
}

#[test]
fn a_batch_too_long_for_a_message_has_no_head() {
    let source = Source::new(&[], "");
    assert!(source.head(1 << 20).is_some());
    if let Ok(four_gib) = usize::try_from(1_u64 << 32) {
        assert_eq!(source.head(four_gib), None);
    }
}

#[test]
fn a_spans_length_is_right_on_either_side_of_what_two_bytes_hold() {
    // Bare, a span is under 128 bytes; with a long path, past 16,383.
    for length in (0..200).chain(16_200..16_500) {
        let attributes = [("url.path".to_owned(), Given::Text("x".repeat(length)))];
        let span = a_span();
        let bytes = written(&span, &attributes);
        let message = message(&span, &attributes);
        let read = ScopeSpans::decode(bytes.as_slice()).unwrap();
        assert_eq!(read.spans, [message], "{length}");
        assert_eq!(read.encode_to_vec(), bytes, "{length}");
    }
}

#[test]
fn what_a_collector_rejected_is_counted() {
    let answer = |rejected_spans| {
        ExportResponse {
            partial_success: Some(PartialSuccess {
                rejected_spans,
                error_message: "too many".into(),
            }),
        }
        .encode_to_vec()
    };
    assert_eq!(rejected(&answer(3)), 3);
    assert_eq!(rejected(&answer(-3)), 0);
    // All taken: an answer that says nothing.
    assert_eq!(rejected(&[]), 0);
    // No answer of the protocol's.
    assert_eq!(rejected(b"<html>"), 0);
}

fn given() -> impl Strategy<Value = (String, Given)> {
    let value = prop_oneof![
        ".{0,300}".prop_map(Given::Text),
        any::<u32>().prop_map(Given::Number),
        any::<IpAddr>().prop_map(Given::Address),
    ];
    ("[a-z._]{1,200}", value)
}

fn parent() -> impl Strategy<Value = Option<Parent>> {
    proptest::option::of(
        (any::<[u8; 8]>(), any::<bool>()).prop_map(|(id, remote)| Parent { id, remote }),
    )
}

proptest! {
    #[test]
    fn a_span_is_written_as_prost_writes_it(
        (trace, id, parent) in (any::<[u8; 16]>(), any::<[u8; 8]>(), parent()),
        (first, then) in ("[A-Z]{1,9}", proptest::option::of(".{0,150}")),
        (server, failed) in (any::<bool>(), any::<bool>()),
        (start_ns, end_ns) in (any::<u64>(), any::<u64>()),
        attributes in proptest::collection::vec(given(), 0..12),
        before in proptest::collection::vec(any::<u8>(), 0..20),
    ) {
        let span = Span {
            trace,
            id,
            parent,
            name: Name { first: &first, then: then.as_deref() },
            kind: if server { Kind::Server } else { Kind::Client },
            // prost leaves out a time of 0, as protobuf may: no span has one.
            start_ns: start_ns.max(1),
            end_ns: end_ns.max(1),
            failed,
        };
        // Whatever the batch holds already stays as it is.
        let mut batch = before.clone();
        write_after(&mut batch, &span, &attributes);
        prop_assert_eq!(&batch[..before.len()], &before[..]);

        let alone = ScopeSpans { scope: None, spans: vec![message(&span, &attributes)] };
        prop_assert_eq!(&batch[before.len()..], &alone.encode_to_vec()[..]);
    }

    #[test]
    fn any_answer_is_read(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        let _count = rejected(&bytes);
    }

    #[test]
    fn a_source_is_read_back(
        attributes in proptest::collection::vec(("[a-z.]{1,40}", ".{1,200}"), 0..6),
        version in "[0-9.]{1,12}",
        spans in 0_usize..5,
    ) {
        let given: Vec<(&str, &str)> = attributes
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        let mut batch = Vec::new();
        for _ in 0..spans {
            write_after(&mut batch, &a_span(), &[]);
        }
        let request = read(&Source::new(&given, &version), &batch);
        let [resource] = request.resource_spans.as_slice() else {
            return Err(TestCaseError::fail("one resource"));
        };
        let [scope] = resource.scope_spans.as_slice() else {
            return Err(TestCaseError::fail("one scope"));
        };
        let expected: Vec<KeyValue> = attributes
            .iter()
            .map(|(key, value)| attribute(key, Value::Text(value.clone())))
            .collect();
        prop_assert_eq!(&resource.resource.as_ref().unwrap().attributes, &expected);
        prop_assert_eq!(&scope.scope.as_ref().unwrap().version, &version);
        prop_assert_eq!(scope.spans.len(), spans);
    }
}
