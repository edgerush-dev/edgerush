use super::wire::{
    AttributeContext, BoolValue, CheckRequest, CheckResponse, DeniedHttpResponse, HeaderValue,
    HeaderValueOption, HttpRequest, HttpResponse, HttpStatus, OkHttpResponse, Request, Status,
};
use super::{Allow, Denial, Unreadable, Verdict, decoded, framed, read, text, unframed};
use http::{HeaderName, StatusCode};
use proptest::prelude::*;
use prost::Message;

/// The names the gateway keeps for itself, in these tests.
fn kept(name: &HeaderName) -> bool {
    name == "host" || name == "x-request-id"
}

fn option(key: &str, value: &str, append: Option<bool>) -> HeaderValueOption {
    HeaderValueOption {
        header: Some(HeaderValue {
            key: key.into(),
            value: value.into(),
        }),
        append: append.map(|value| BoolValue { value }),
    }
}

fn ok(code: i32) -> Option<Status> {
    Some(Status {
        code,
        message: String::new(),
    })
}

fn read_back(response: &CheckResponse) -> Result<Verdict, Unreadable> {
    read(&response.encode_to_vec(), kept)
}

fn pair(name: &'static str, value: &'static str) -> (HeaderName, http::HeaderValue) {
    (
        HeaderName::from_static(name),
        http::HeaderValue::from_static(value),
    )
}

/// The messages are numbered as Envoy's protos number them: a check written by hand, field
/// by field, from `external_auth.proto` and `attribute_context.proto`, is the bytes the
/// structs write.
#[test]
fn a_check_is_written_at_the_field_numbers_envoy_gives() {
    let check = CheckRequest {
        attributes: Some(AttributeContext {
            source: None,
            destination: None,
            request: Some(Request {
                http: Some(HttpRequest {
                    method: "GET".into(),
                    size: 1,
                    raw_body: b"x".to_vec(),
                    ..HttpRequest::default()
                }),
            }),
        }),
    };
    // HttpRequest: method (2, text), size (9, varint), raw_body (12, bytes).
    let http = [0x12, 3, b'G', b'E', b'T', 0x48, 1, 0x62, 1, b'x'];
    // Request: http (2); AttributeContext: request (4); CheckRequest: attributes (1).
    let mut expected = vec![0x0a, 14, 0x22, 12, 0x12, 10];
    expected.extend_from_slice(&http);
    assert_eq!(check.encode_to_vec(), expected);
}

/// An answer is read at the field numbers Envoy gives: status (1) with its code (1), an
/// `ok_response` (3) with a header (2) of key (1) and value (2), and `append` (2) as a
/// `BoolValue`.
#[test]
fn an_answer_is_read_at_the_field_numbers_envoy_gives() {
    // HeaderValueOption: header { key "a", value "b" }, append { value true }.
    let option = [0x0a, 6, 0x0a, 1, b'a', 0x12, 1, b'b', 0x12, 2, 0x08, 1];
    let mut message = vec![0x0a, 2, 0x08, 0, 0x1a, 14, 0x12, 12];
    message.extend_from_slice(&option);
    let verdict = read(&message, kept).unwrap();
    assert_eq!(
        verdict,
        Verdict::Allowed(Allow {
            appended: vec![pair("a", "b")],
            ..Allow::default()
        })
    );
    // A `denied_response` (2) with a status (1) of 401 and a body (3); an
    // `error_response` (5).
    let denied = [0x12, 7, 0x0a, 3, 0x08, 0x91, 0x03, 0x1a, 0];
    let mut message = vec![0x0a, 2, 0x08, 16];
    message.extend_from_slice(&denied);
    let Verdict::Denied(denial) = read(&message, kept).unwrap() else {
        panic!("a denial");
    };
    assert_eq!(denial.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        read(&[0x0a, 2, 0x08, 14, 0x2a, 0], kept),
        Ok(Verdict::Failing)
    );
}

/// A message is framed as gRPC frames one, and only one whole, uncompressed message is
/// taken out of an answer's body.
#[test]
fn one_whole_uncompressed_message_is_taken_and_nothing_else() {
    let response = CheckResponse {
        status: ok(0),
        http_response: None,
    };
    let body = framed(&response).unwrap();
    assert_eq!(body[..5], [0, 0, 0, 0, 2]);
    assert_eq!(unframed(&body), Ok(&body[5..]));
    assert_eq!(
        decoded::<CheckResponse>(unframed(&body).unwrap()),
        Ok(response)
    );
    // Nothing, a framing cut short, a message cut short, one compressed, two.
    let mut compressed = body.clone();
    compressed[0] = 1;
    let mut two = body.clone();
    two.extend_from_slice(&body);
    for wrong in [&[][..], &body[..4], &body[..6], &compressed, &two] {
        assert_eq!(unframed(wrong), Err(Unreadable::Framing), "{wrong:?}");
    }
    // An empty message is a message.
    assert_eq!(unframed(&[0, 0, 0, 0, 0]), Ok(&[][..]));
}

/// A header's value that is not UTF-8 is sent with `!` for each byte that is not part of a
/// character, as Envoy's protos say.
#[test]
fn text_not_utf8_is_sent_with_a_mark_for_each_byte_that_is_not() {
    assert_eq!(text(b"plain"), "plain");
    assert_eq!(text("caf\u{e9}".as_bytes()), "caf\u{e9}");
    assert_eq!(text(b"a\xffb\xc3"), "a!b!");
    assert_eq!(text(b"\xe2\x82"), "!!");
}

/// An OK status allows, with nothing to change, or with a denial beside it, which it does
/// not read.
#[test]
fn an_ok_status_allows() {
    let nothing = Verdict::Allowed(Allow::default());
    for http_response in [
        None,
        Some(HttpResponse::DeniedResponse(DeniedHttpResponse::default())),
        Some(HttpResponse::ErrorResponse(DeniedHttpResponse::default())),
    ] {
        let response = CheckResponse {
            status: ok(0),
            http_response,
        };
        assert_eq!(read_back(&response), Ok(nothing.clone()));
    }
    // Code 0 written out is the same OK.
    assert_eq!(read(&[0x0a, 2, 0x08, 0], kept), Ok(nothing));
}

/// An answer that gives no status at all cannot be read, whatever goes with it: protobuf
/// would read the status left out as OK, as Envoy does, but a service that says nothing
/// has not allowed.
#[test]
fn an_answer_of_no_status_cannot_be_read() {
    assert_eq!(read(&[], kept), Err(Unreadable::NoStatus));
    for http_response in [
        None,
        Some(HttpResponse::OkResponse(OkHttpResponse {
            headers: vec![option("x-account", "7", None)],
            headers_to_remove: Vec::new(),
        })),
        Some(HttpResponse::DeniedResponse(DeniedHttpResponse::default())),
    ] {
        let response = CheckResponse {
            status: None,
            http_response,
        };
        assert_eq!(read_back(&response), Err(Unreadable::NoStatus));
    }
}

/// An allow's headers are set, or appended where `append` says, and its removals taken, each
/// kind in its order; a change naming a header the gateway keeps, or a pseudo-header, is
/// skipped and counted.
#[test]
fn an_allow_s_changes_are_read_and_the_gateway_s_own_headers_skipped() {
    let response = CheckResponse {
        status: ok(0),
        http_response: Some(HttpResponse::OkResponse(OkHttpResponse {
            headers: vec![
                option("X-Account", "7", None),
                option("x-tier", "gold", Some(false)),
                option("x-trace", "b", Some(true)),
                option("host", "elsewhere", None),
                option(":path", "/admin", None),
                option("x-request-id", "mine", Some(true)),
                option("x-account", "8", None),
            ],
            headers_to_remove: vec!["authorization".into(), ":authority".into(), "host".into()],
        })),
    };
    assert_eq!(
        read_back(&response),
        Ok(Verdict::Allowed(Allow {
            set: vec![
                pair("x-account", "7"),
                pair("x-tier", "gold"),
                pair("x-account", "8")
            ],
            appended: vec![pair("x-trace", "b")],
            removed: vec![HeaderName::from_static("authorization")],
            skipped: 5,
        }))
    );
}

/// A change naming no header, or with a value no header can have, makes the answer
/// unreadable: the service failing to say how the request goes on.
#[test]
fn a_change_no_header_can_be_makes_the_answer_unreadable() {
    let allowing = |headers: Vec<HeaderValueOption>, removed: Vec<String>| CheckResponse {
        status: ok(0),
        http_response: Some(HttpResponse::OkResponse(OkHttpResponse {
            headers,
            headers_to_remove: removed,
        })),
    };
    for response in [
        allowing(vec![option("", "x", None)], vec![]),
        allowing(vec![option("bad name", "x", None)], vec![]),
        allowing(vec![option("x-fine", "two\r\nlines", None)], vec![]),
        allowing(
            vec![HeaderValueOption {
                header: None,
                append: None,
            }],
            vec![],
        ),
        allowing(vec![], vec!["bad name".into()]),
    ] {
        assert_eq!(
            read_back(&response),
            Err(Unreadable::Header),
            "{response:?}"
        );
    }
}

/// A status other than OK denies: with the `denied_response`'s status, headers and body,
/// 403 where it gives no status, or where there is none at all.
#[test]
fn any_other_status_denies_with_what_the_denial_says() {
    let denying = |status: Option<HttpStatus>, headers: Vec<HeaderValueOption>| CheckResponse {
        status: ok(16),
        http_response: Some(HttpResponse::DeniedResponse(DeniedHttpResponse {
            status,
            headers,
            body: "who are you?".into(),
        })),
    };
    let response = denying(
        Some(HttpStatus { code: 401 }),
        vec![
            option("WWW-Authenticate", "Bearer", None),
            option("set-cookie", "a=1", Some(true)),
            option("set-cookie", "b=2", None),
            option(":status", "200", None),
        ],
    );
    assert_eq!(
        read_back(&response),
        Ok(Verdict::Denied(Denial {
            status: StatusCode::UNAUTHORIZED,
            headers: vec![
                pair("www-authenticate", "Bearer"),
                pair("set-cookie", "a=1"),
                pair("set-cookie", "b=2")
            ],
            body: "who are you?".into(),
            skipped: 1,
        }))
    );
    for status in [None, Some(HttpStatus { code: 0 })] {
        let Ok(Verdict::Denied(denial)) = read_back(&denying(status, vec![])) else {
            panic!("a denial");
        };
        assert_eq!(denial.status, StatusCode::FORBIDDEN);
    }
    let bare = CheckResponse {
        status: ok(7),
        http_response: None,
    };
    assert_eq!(
        read_back(&bare),
        Ok(Verdict::Denied(Denial {
            status: StatusCode::FORBIDDEN,
            headers: Vec::new(),
            body: String::new(),
            skipped: 0,
        }))
    );
    // A redirect to a sign-in page is a denial too.
    let Ok(Verdict::Denied(denial)) = read_back(&denying(Some(HttpStatus { code: 302 }), vec![]))
    else {
        panic!("a denial");
    };
    assert_eq!(denial.status, StatusCode::FOUND);
}

/// A denial's status is read as an HTTP check's answer is: a 5xx is the service failing,
/// and one that is no 3xx, 4xx or 5xx cannot be read; so is an `error_response`, whatever
/// it says.
#[test]
fn a_denial_s_5xx_or_an_error_is_the_service_failing() {
    let denying = |code: i32| CheckResponse {
        status: ok(7),
        http_response: Some(HttpResponse::DeniedResponse(DeniedHttpResponse {
            status: Some(HttpStatus { code }),
            ..DeniedHttpResponse::default()
        })),
    };
    for code in [500, 503, 599] {
        assert_eq!(read_back(&denying(code)), Ok(Verdict::Failing), "{code}");
    }
    for code in [-1, 100, 200, 204, 299, 600, 1_000] {
        assert_eq!(read_back(&denying(code)), Err(Unreadable::Status), "{code}");
    }
    let error = CheckResponse {
        status: ok(14),
        http_response: Some(HttpResponse::ErrorResponse(DeniedHttpResponse {
            status: Some(HttpStatus { code: 401 }),
            headers: vec![option("x-why", "down", None)],
            body: "down".into(),
        })),
    };
    assert_eq!(read_back(&error), Ok(Verdict::Failing));
}

/// What is not a `CheckResponse` is unreadable, and what the structs do not declare is
/// skipped: `dynamic_metadata` (4), a status's details (3), fields to come.
#[test]
fn what_is_not_a_check_response_is_unreadable_and_what_is_unknown_skipped() {
    assert_eq!(read(&[0xff, 0xff], kept), Err(Unreadable::Message));
    assert_eq!(read(&[0x0a, 5, 0x08], kept), Err(Unreadable::Message));
    // A status of code 0 with details (3), dynamic metadata (4) and a field 99.
    let message = [
        0x0a, 4, 0x08, 0, 0x1a, 0, 0x22, 2, 0x0a, 0, 0x9a, 0x06, 1, b'z',
    ];
    assert_eq!(read(&message, kept), Ok(Verdict::Allowed(Allow::default())));
    // A body that is not UTF-8 is no `string`.
    let denied = [0x0a, 2, 0x08, 7, 0x12, 3, 0x1a, 1, 0xff];
    assert_eq!(read(&denied, kept), Err(Unreadable::Message));
}

/// The names a generated change may have: plain, kept by the gateway, pseudo, or none.
fn names() -> impl Strategy<Value = String> {
    prop::sample::select(vec![
        "x-account",
        "X-Account",
        "authorization",
        "host",
        "x-request-id",
        ":path",
        "",
        "bad name",
    ])
    .prop_map(String::from)
}

fn values() -> impl Strategy<Value = String> {
    prop::sample::select(vec!["7", "", "a b", "caf\u{e9}", "two\nlines"]).prop_map(String::from)
}

fn options() -> impl Strategy<Value = HeaderValueOption> {
    (names(), values(), prop::option::of(any::<bool>()))
        .prop_map(|(key, value, append)| option(&key, &value, append))
}

/// Any denial's answer, or failure's: a status or none, headers and a body.
fn denials() -> impl Strategy<Value = DeniedHttpResponse> {
    (
        prop::option::of(prop::sample::select(vec![
            0, 200, 302, 401, 403, 429, 503, 600,
        ])),
        prop::collection::vec(options(), 0..4),
        values(),
    )
        .prop_map(|(code, headers, body)| DeniedHttpResponse {
            status: code.map(|code| HttpStatus { code }),
            headers,
            body,
        })
}

/// Any answer a service might give: a status or none, and an allow, a denial or an error
/// beside it, or nothing.
fn responses() -> impl Strategy<Value = CheckResponse> {
    let statuses = prop::option::of(prop::sample::select(vec![0, 7, 14, 16]));
    let changes = (
        prop::collection::vec(options(), 0..8),
        prop::collection::vec(names(), 0..4),
    )
        .prop_map(|(headers, headers_to_remove)| OkHttpResponse {
            headers,
            headers_to_remove,
        });
    let http_response = prop_oneof![
        Just(None),
        changes.prop_map(|changes| Some(HttpResponse::OkResponse(changes))),
        denials().prop_map(|denied| Some(HttpResponse::DeniedResponse(denied))),
        denials().prop_map(|error| Some(HttpResponse::ErrorResponse(error))),
    ];
    (statuses, http_response).prop_map(|(status, http_response)| CheckResponse {
        status: status.map(|code| Status {
            code,
            message: String::new(),
        }),
        http_response,
    })
}

proptest! {
    /// Any answer is read as the reference's plain reading of it, field by field, reads it,
    /// and no name the gateway keeps, nor any pseudo-header, is ever among an allow's
    /// changes.
    #[test]
    fn an_answer_is_read_as_its_fields_say(response in responses()) {
        let read = read_back(&response);
        prop_assert_eq!(&read, &crate::reference::read(&response, kept));
        if let Ok(Verdict::Allowed(allow)) = read {
            let names = allow.set.iter().chain(&allow.appended).map(|(name, _)| name);
            for name in names.chain(&allow.removed) {
                prop_assert!(!kept(name));
            }
        }
    }

    /// Any bytes are read without failing, and a message framed is taken out whole.
    #[test]
    fn any_bytes_are_read_without_failing(bytes in prop::collection::vec(any::<u8>(), 0..64)) {
        let _verdict = read(&bytes, kept);
        let _message = unframed(&bytes);
        let response = CheckResponse { status: ok(0), http_response: None };
        let body = framed(&response).unwrap();
        prop_assert_eq!(unframed(&body), Ok(&body[5..]));
    }
}
