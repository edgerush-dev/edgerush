//! A request's trace on its way through ([08 §3] in the docs): what `traceparent` and
//! `tracestate` each upstream is sent, for what the request came with.
//!
//! [08 §3]: ../../../../../docs/08-observability.md

use super::external_auth::auth_service;
use super::*;
use edgerush_config::{Fraction, Parents, Tracing};
use edgerush_filters::trace_context::{TraceParent, parse};

const SAMPLED: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
const UNSAMPLED: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00";

pub(super) const ALL: Fraction = Fraction {
    numerator: 1,
    denominator: 1,
};
pub(super) const NONE: Fraction = Fraction {
    numerator: 0,
    denominator: 1,
};

/// `config`, tracing: `rate` of new traces sampled, and callers' as `parents` says. Its
/// collector is never there to be sent anything.
pub(super) fn tracing(mut config: Config, rate: Fraction, parents: Parents) -> Config {
    let mut collector = config.upstreams["up"].clone();
    collector.protocol = UpstreamProtocol::Http2;
    collector.endpoints = edgerush_config::Endpoints::Listed(Vec::new());
    config.upstreams.insert("otel".to_owned(), collector);
    config.tracing = Some(Tracing {
        collector: "otel".to_owned(),
        service_name: "test".to_owned(),
        sampling_rate: rate,
        parents,
    });
    config
}

/// The filters of `config`'s one rule, `filters` added.
pub(super) fn filtered(mut config: Config, filters: &[&str]) -> Config {
    for filter in filters {
        let filter = serde_saphyr::from_str(filter).unwrap();
        config.routes[0].rules[0].filters.push(filter);
    }
    config
}

pub(super) fn get(fields: &str) -> Vec<u8> {
    format!("GET /a HTTP/1.1\r\nhost: a.test\r\nconnection: close\r\n{fields}\r\n").into_bytes()
}

/// The values of `name` in `head`, as an upstream records one: in lower case.
fn values<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    head.lines()
        .filter_map(|line| line.split_once(": "))
        .filter(|(named, _)| *named == name)
        .map(|(_, value)| value)
        .collect()
}

/// The one `traceparent` in `head`.
pub(super) fn parent(head: &str) -> TraceParent {
    let values = values(head, "traceparent");
    let [value] = values.as_slice() else {
        panic!("not one traceparent: {head}");
    };
    parse(value.as_bytes()).unwrap_or_else(|| panic!("no traceparent: {value}"))
}

/// Runs `test` where tasks that stay on their thread can be spawned.
pub(super) async fn on_one_thread(test: impl Future<Output = ()>) {
    tokio::task::LocalSet::new().run_until(test).await;
}

/// What an upstream is sent of a request with `fields`, by a data plane of `config`, given
/// the upstream's address.
async fn sent(config: impl FnOnce(SocketAddr) -> Config, fields: &str) -> String {
    let (upstream, heads) = recording_upstream("200 OK");
    let (front, _worker) = serving_config(&config(upstream)).await;
    let answer = h1_answer(front, &get(fields)).await;
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    heads.borrow()[0].clone()
}

/// A data plane that does not trace leaves the headers as they came, whatever they say.
#[tokio::test]
async fn untraced_the_headers_go_through_as_they_came() {
    on_one_thread(async {
        let head = sent(
            everything_config,
            "traceparent: junk\r\ntracestate: a=1\r\n",
        )
        .await;
        assert_eq!(values(&head, "traceparent"), ["junk"]);
        assert_eq!(values(&head, "tracestate"), ["a=1"]);
        let head = sent(everything_config, "").await;
        assert!(values(&head, "traceparent").is_empty(), "{head}");
    })
    .await;
}

/// A request with no trace starts one, sampled or not as the rate has it, each its own; a
/// `tracestate` alone says nothing, and goes no further.
#[tokio::test]
async fn a_request_with_no_trace_starts_one() {
    on_one_thread(async {
        for (rate, sampled) in [(ALL, true), (NONE, false)] {
            let config =
                |upstream| tracing(everything_config(upstream), rate, Parents::Obeyed(ALL));
            let one = sent(config, "tracestate: a=1\r\n").await;
            let other = sent(config, "").await;
            assert_eq!(parent(&one).sampled, sampled);
            assert_ne!(parent(&one).trace, parent(&other).trace);
            assert_ne!(parent(&one).span, parent(&other).span);
            assert!(values(&one, "tracestate").is_empty(), "{one}");
        }
    })
    .await;
}

/// A sampled caller's trace goes on under a span of the gateway's, with its `tracestate`.
#[tokio::test]
async fn a_sampled_callers_trace_goes_on() {
    on_one_thread(async {
        let came = parse(SAMPLED.as_bytes()).unwrap();
        let fields = format!("traceparent: {SAMPLED}\r\ntracestate: a=1\r\ntracestate: b=2\r\n");
        // Obeyed, though no new trace would be sampled; or not, and told so on.
        for (parents, sampled) in [(Parents::Obeyed(ALL), true), (Parents::Ignored, false)] {
            let head = sent(
                |upstream| tracing(everything_config(upstream), NONE, parents),
                &fields,
            )
            .await;
            let went = parent(&head);
            assert_eq!(went.trace, came.trace);
            assert_ne!(went.span, came.span);
            assert_eq!(went.sampled, sampled);
            assert_eq!(values(&head, "tracestate"), ["a=1", "b=2"]);
        }
    })
    .await;
}

/// A trace neither its caller nor the gateway samples goes on as it came.
#[tokio::test]
async fn an_unsampled_callers_trace_goes_on_as_it_came() {
    on_one_thread(async {
        let fields = format!("traceparent: {UNSAMPLED}\r\ntracestate: a=1\r\n");
        let head = sent(
            |upstream| tracing(everything_config(upstream), ALL, Parents::Obeyed(ALL)),
            &fields,
        )
        .await;
        assert_eq!(values(&head, "traceparent"), [UNSAMPLED]);
        assert_eq!(values(&head, "tracestate"), ["a=1"]);
    })
    .await;
}

/// What is no `traceparent`, or two of them, is no trace: the gateway starts one, and
/// nothing of theirs goes on.
#[tokio::test]
async fn a_trace_that_cannot_be_read_is_started_again() {
    on_one_thread(async {
        let came = parse(SAMPLED.as_bytes()).unwrap();
        for said in [
            "traceparent: junk\r\n".to_owned(),
            format!("traceparent: {SAMPLED}\r\ntraceparent: {SAMPLED}\r\n"),
        ] {
            for rate in [ALL, NONE] {
                let head = sent(
                    |upstream| tracing(everything_config(upstream), rate, Parents::Obeyed(ALL)),
                    &format!("{said}tracestate: a=1\r\n"),
                )
                .await;
                assert_ne!(parent(&head).trace, came.trace);
                assert!(values(&head, "tracestate").is_empty(), "{head}");
            }
        }
    })
    .await;
}

/// A client that has its `Connection` name `traceparent` keeps its own from going on, and
/// not the gateway's.
#[tokio::test]
async fn a_client_cannot_take_the_gateways_off() {
    on_one_thread(async {
        for rate in [ALL, NONE] {
            let (upstream, heads) = recording_upstream("200 OK");
            let config = tracing(everything_config(upstream), rate, Parents::Ignored);
            let (front, _worker) = serving_config(&config).await;
            let request = format!(
                "GET /a HTTP/1.1\r\nhost: a.test\r\nconnection: close, traceparent\r\n\
                 traceparent: {SAMPLED}\r\n\r\n"
            );
            let answer = h1_answer(front, request.as_bytes()).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            let head = heads.borrow()[0].clone();
            assert_eq!(parent(&head).sampled, rate == ALL);
        }
    })
    .await;
}

/// A rule whose changes name `traceparent` has the last word on it, a backend's own too.
#[tokio::test]
async fn a_rule_that_names_the_header_wins() {
    const REMOVE: &str = "{ type: request_header_modifier, remove: [traceparent] }";
    const SET: &str =
        "{ type: request_header_modifier, set: [{ name: traceparent, value: theirs }] }";
    on_one_thread(async {
        for rate in [ALL, NONE] {
            let traced =
                |upstream| tracing(everything_config(upstream), rate, Parents::Obeyed(ALL));
            let fields = format!("traceparent: {SAMPLED}\r\n");
            for came in ["", fields.as_str()] {
                let removed = sent(|upstream| filtered(traced(upstream), &[REMOVE]), came).await;
                assert!(values(&removed, "traceparent").is_empty(), "{removed}");
                let set = sent(|upstream| filtered(traced(upstream), &[SET]), came).await;
                assert_eq!(values(&set, "traceparent"), ["theirs"]);
                let own = |upstream| {
                    let mut config = traced(upstream);
                    let filter = serde_saphyr::from_str(REMOVE).unwrap();
                    let forward = config.routes[0].rules[0].forward.as_mut().unwrap();
                    forward.backends[0].filters.push(filter);
                    config
                };
                let by_backend = sent(own, came).await;
                assert!(
                    values(&by_backend, "traceparent").is_empty(),
                    "{by_backend}"
                );
            }
        }
    })
    .await;
}

/// Each try of a sampled request has a span of its own in the one trace; an unsampled one's
/// all go under the same.
#[tokio::test]
async fn each_try_has_a_span_of_its_own() {
    on_one_thread(async {
        for (rate, sampled) in [(ALL, true), (NONE, false)] {
            let (upstream, heads) = recording_upstream("503 Service Unavailable");
            let mut config = tracing(everything_config(upstream), rate, Parents::Ignored);
            let forward = config.routes[0].rules[0].forward.as_mut().unwrap();
            forward.retry = Some(retrying(2, &[503], &[], 1));
            let (front, _worker) = serving_config(&config).await;
            let answer = h1_answer(front, &get("")).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            let heads = heads.borrow();
            let [first, second] = heads.as_slice() else {
                panic!("not two tries: {heads:?}");
            };
            assert_eq!(parent(first).trace, parent(second).trace);
            assert_eq!(parent(first).span != parent(second).span, sampled);
        }
    })
    .await;
}

/// A mirror's copy goes in the request's trace, a sampled one's under a span of its own,
/// wherever in the rule it is made.
#[tokio::test]
async fn a_mirrors_copy_is_in_the_trace() {
    on_one_thread(async {
        for (rate, sampled) in [(ALL, true), (NONE, false)] {
            let (upstream, heads) = recording_upstream("200 OK");
            let (mirror, copied) = recording_upstream("200 OK");
            let mut config = tracing(everything_config(upstream), rate, Parents::Ignored);
            let mut copy = config.upstreams["up"].clone();
            copy.endpoints = edgerush_config::Endpoints::Listed(vec![mirror]);
            config.upstreams.insert("mirror".to_owned(), copy);
            let mirrored = "{ type: request_mirror, upstream: mirror, fraction: { numerator: 1, denominator: 1 } }";
            let changed = "{ type: request_header_modifier, set: [{ name: x-a, value: b }] }";
            let config = filtered(config, &[mirrored, changed, mirrored]);
            let (front, _worker) = serving_config(&config).await;
            let answer = h1_answer(front, &get("")).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            until(|| copied.borrow().len() == 2).await;
            let went = parent(&heads.borrow()[0]);
            let copied = copied.borrow();
            let copies = [parent(&copied[0]), parent(&copied[1])];
            for copy in copies {
                assert_eq!(copy.trace, went.trace);
                assert_eq!(copy.sampled, sampled);
                assert_eq!(copy.span != went.span, sampled);
            }
            assert_eq!(copies[0].span != copies[1].span, sampled);
        }
    })
    .await;
}

/// An external authorization service is asked in the request's trace, whether or not its
/// rule lists the header.
#[tokio::test]
async fn an_auth_check_is_in_the_trace() {
    on_one_thread(async {
        let unsampled = format!("traceparent: {UNSAMPLED}\r\ntracestate: a=1\r\n");
        for (rate, parents, fields) in [
            (ALL, Parents::Ignored, ""),
            (NONE, Parents::Ignored, ""),
            (ALL, Parents::Obeyed(ALL), unsampled.as_str()),
        ] {
            let (upstream, heads) = recording_upstream("200 OK");
            let (service, checks) = auth_service(Rc::new(|_: &str| {
                let allow = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                (Duration::ZERO, allow.to_vec())
            }));
            let mut config = tracing(everything_config(upstream), rate, parents);
            let mut authz = config.upstreams["up"].clone();
            authz.endpoints = edgerush_config::Endpoints::Listed(vec![service]);
            config.upstreams.insert("authz".to_owned(), authz);
            config.routes[0].rules[0].auth = Some(
                serde_saphyr::from_str(
                    "{ external: { upstream: authz, protocol: http, http: {} } }",
                )
                .unwrap(),
            );
            let (front, _worker) = serving_config(&config).await;
            let answer = h1_answer(front, &get(fields)).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            let (checked, went) = (checks.borrow()[0].clone(), heads.borrow()[0].clone());
            let (check, request) = (parent(&checked), parent(&went));
            assert_eq!(check.trace, request.trace);
            assert_eq!(check.sampled, request.sampled);
            assert_eq!(check.span != request.span, request.sampled);
            assert_eq!(values(&checked, "tracestate"), values(&went, "tracestate"));
        }
    })
    .await;
}

/// An upstream spoken to in HTTP/2 is told as one spoken to in HTTP/1.1 is.
#[tokio::test]
async fn an_http2_upstream_is_told_too() {
    on_one_thread(async {
        let told = Rc::new(RefCell::new(Vec::new()));
        let telling = Rc::clone(&told);
        let script: Script = Rc::new(move |request, mut respond| {
            let said = request.headers().get("traceparent").cloned();
            telling.borrow_mut().push(said);
            Box::pin(async move {
                let _sent = respond.send_response(Response::new(()), true);
            })
        });
        let upstream = scripted_h2_upstream(script).await;
        let mut config = tracing(everything_config(upstream), ALL, Parents::Obeyed(ALL));
        let up = config.upstreams.get_mut("up").unwrap();
        up.protocol = UpstreamProtocol::Http2;
        let (front, _worker) = serving_config(&config).await;
        let answer = h1_answer(front, &get(&format!("traceparent: {SAMPLED}\r\n"))).await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        let said = told.borrow()[0].clone().unwrap();
        let (came, went) = (
            parse(SAMPLED.as_bytes()).unwrap(),
            parse(said.as_bytes()).unwrap(),
        );
        assert_eq!(went.trace, came.trace);
        assert_ne!(went.span, came.span);
    })
    .await;
}
