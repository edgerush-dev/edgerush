use super::*;
use edgerush_kubernetes::Timing;
use edgerush_kubernetes::testing::{Fake, answer, silence, token};
use std::time::Duration;

/// Ingress `name` in `shop`, read at `version`, to say `address`.
fn ingress(name: &str, version: &str, address: &str) -> Wanted {
    Wanted {
        object: Object {
            kind: "Ingress",
            namespace: "shop".to_owned(),
            name: name.to_owned(),
        },
        version: Some(version.to_owned()),
        what: What::Addresses(vec![status::address(address)]),
    }
}

/// A condition `Accepted` of `status`, its last transition at `second`.
fn condition(status: &str, second: i64) -> Condition {
    Condition {
        last_transition_time: Time(Timestamp::from_second(second).unwrap()),
        message: String::new(),
        observed_generation: Some(1),
        reason: "Accepted".to_owned(),
        status: status.to_owned(),
        type_: "Accepted".to_owned(),
    }
}

/// GatewayClass `edge`, read at `version`, to say [`condition`].
fn class(version: &str, status: &str, second: i64) -> Wanted {
    Wanted {
        object: Object {
            kind: "GatewayClass",
            namespace: String::new(),
            name: "edge".to_owned(),
        },
        version: Some(version.to_owned()),
        what: What::Status(Status::Class(GatewayClassStatus {
            conditions: Some(vec![condition(status, second)]),
            ..GatewayClassStatus::default()
        })),
    }
}

/// The data plane's Service, the one there read at `version`, of `type_`.
fn service(version: &str, type_: &str, differs: bool) -> Wanted {
    let service: Service =
        serde_saphyr::from_str(&format!("{{ spec: {{ type: {type_} }} }}")).unwrap();
    Wanted {
        object: Object {
            kind: "Service",
            namespace: "edge".to_owned(),
            name: "edgerush-proxy-web".to_owned(),
        },
        version: Some(version.to_owned()),
        what: What::Service {
            service: Box::new(service),
            differs,
        },
    }
}

/// DataPlane `web`'s `Served`, or as it is.
fn served(status: Option<&str>) -> Wanted {
    Wanted {
        object: Object {
            kind: "DataPlane",
            namespace: "edge".to_owned(),
            name: "web".to_owned(),
        },
        version: None,
        what: status.map_or(What::AsItIs, |status| What::Served(condition(status, 0))),
    }
}

fn refused(code: u16, retry_after: Option<Duration>) -> ApiError {
    ApiError::Answered {
        code,
        message: String::new(),
        retry_after,
    }
}

const fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

#[test]
fn a_write_made_stands_until_its_object_is_seen_changed_or_is_to_say_something_else() {
    let mut ledger = Ledger::default();
    let now = Instant::now();
    let first = ingress("web", "5", "192.0.2.1");
    assert!(ledger.is_due(&first, now));
    ledger.done(&first, Ok(()), now);
    assert!(!ledger.is_due(&first, now), "again before it was seen");
    assert!(
        ledger.is_due(&ingress("web", "5", "192.0.2.2"), now),
        "something else to say was not written"
    );
    assert!(
        ledger.is_due(&ingress("web", "6", "192.0.2.1"), now),
        "changed by another, and left so"
    );
    assert!(ledger.is_due(&ingress("api", "5", "192.0.2.1"), now));
    assert_eq!(ledger.next(&[first], now), None);
}

#[test]
fn a_status_worked_out_again_with_a_later_time_is_the_same_write() {
    let mut ledger = Ledger::default();
    let now = Instant::now();
    ledger.done(&class("5", "True", 10), Ok(()), now);
    assert!(!ledger.is_due(&class("5", "True", 20), now));
    assert!(ledger.is_due(&class("5", "False", 20), now));
}

#[test]
fn the_times_of_every_kind_of_status_are_passed_over() {
    use edgerush_gateway_api::backend_tls_policy::BackendTLSPolicyStatusAncestors;
    use edgerush_gateway_api::gateway::GatewayStatusListeners;
    use edgerush_gateway_api::http_route::HTTPRouteStatusParents;
    use edgerush_gateway_api::listener_set::ListenerSetStatusListeners;
    let of = |status: &str, second| -> Vec<What> {
        let held = || vec![condition(status, second)];
        // Each place a kind holds conditions in, alone.
        [
            Status::Class(GatewayClassStatus {
                conditions: Some(held()),
                ..Default::default()
            }),
            Status::Gateway(GatewayStatus {
                conditions: Some(held()),
                ..Default::default()
            }),
            Status::Gateway(GatewayStatus {
                listeners: Some(vec![GatewayStatusListeners {
                    conditions: held(),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            Status::ListenerSet(ListenerSetStatus {
                conditions: Some(held()),
                ..Default::default()
            }),
            Status::ListenerSet(ListenerSetStatus {
                listeners: Some(vec![ListenerSetStatusListeners {
                    conditions: held(),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            Status::Route(HTTPRouteStatus {
                parents: vec![HTTPRouteStatusParents {
                    conditions: held(),
                    ..Default::default()
                }],
            }),
            Status::Policy(BackendTLSPolicyStatus {
                ancestors: vec![BackendTLSPolicyStatusAncestors {
                    conditions: held(),
                    ..Default::default()
                }],
            }),
        ]
        .into_iter()
        .map(What::Status)
        .chain([What::Served(condition(status, second))])
        .collect()
    };
    let (first, later, other) = (of("True", 10), of("True", 20), of("False", 10));
    for ((first, later), other) in first.iter().zip(&later).zip(&other) {
        assert!(first.says_as(later), "{first:?}");
        assert!(!first.says_as(other), "{first:?}");
    }
}

#[test]
fn a_write_that_failed_waits_longer_each_time_and_holds_up_no_other() {
    let mut ledger = Ledger::default();
    let start = Instant::now();
    let failing = ingress("web", "5", "192.0.2.1");
    let set = [failing.clone(), ingress("api", "5", "192.0.2.1")];
    let mut now = start;
    for wait in [800, 1_600, 3_200, 6_400, 12_800, 25_600, 30_000, 30_000] {
        assert!(ledger.is_due(&failing, now));
        ledger.done(&failing, Err(&refused(500, None)), now);
        assert!(!ledger.is_due(&failing, now + ms(wait - 1)), "{wait}");
        assert_eq!(ledger.next(&set, now), Some(now + ms(wait)));
        assert!(ledger.is_due(&set[1], now), "another was held up");
        now += ms(wait);
    }
    // Made, and then failing again, it starts from the first wait.
    ledger.done(&failing, Ok(()), now);
    assert_eq!(ledger.next(&set, now), None);
    let next = ingress("web", "6", "192.0.2.1");
    ledger.done(&next, Err(&ApiError::TimedOut), now);
    assert_eq!(ledger.next(&[next], now), Some(now + ms(800)));
}

#[test]
fn a_write_that_failed_is_due_at_once_when_it_is_worked_out_anew() {
    let mut ledger = Ledger::default();
    let now = Instant::now();
    ledger.done(
        &service("5", "LoadBalancer", true),
        Err(&refused(422, None)),
        now,
    );
    assert!(!ledger.is_due(&service("5", "LoadBalancer", true), now));
    let mended = service("5", "ClusterIP", true);
    assert!(
        ledger.is_due(&mended, now),
        "what its owner mended waited out the failure"
    );
    assert_eq!(
        ledger.next(&[mended], now),
        None,
        "woken for what is no longer wanted"
    );
}

#[test]
fn a_write_waits_as_long_as_the_api_server_asks_besides() {
    let mut ledger = Ledger::default();
    let now = Instant::now();
    let write = ingress("web", "5", "192.0.2.1");
    let asks = refused(503, Some(ms(5_000)));
    ledger.done(&write, Err(&asks), now);
    assert_eq!(ledger.next(&[write], now), Some(now + ms(5_800)));
}

#[test]
fn a_status_refused_for_its_version_waits_to_be_seen_as_it_now_is() {
    let mut ledger = Ledger::default();
    let now = Instant::now();
    let stale = class("5", "True", 0);
    ledger.done(&stale, Err(&refused(409, None)), now);
    assert!(!ledger.is_due(&stale, now + ms(3_600_000)));
    assert_eq!(ledger.next(&[stale], now), None);
    assert!(ledger.is_due(&class("6", "True", 0), now));
    // Of what is written over no version, a conflict is a failure as any other.
    let service = service("5", "ClusterIP", true);
    ledger.done(&service, Err(&refused(409, None)), now);
    assert_eq!(ledger.next(&[service], now), Some(now + ms(800)));
}

#[test]
fn nothing_is_written_to_an_api_server_away_or_too_busy_until_a_wait_is_over() {
    for error in [ApiError::Connect(String::new()), refused(429, None)] {
        let mut ledger = Ledger::default();
        let mut now = Instant::now();
        let set = [
            ingress("web", "5", "192.0.2.1"),
            ingress("api", "5", "192.0.2.1"),
        ];
        // Whichever is tried, the wait grows: it is the API server's, not theirs.
        for (wait, tried) in [(800, 0), (1_600, 1), (3_200, 0)] {
            ledger.done(&set[tried], Err(&error), now);
            for write in &set {
                assert!(!ledger.is_due(write, now + ms(wait - 1)), "{error}");
                assert!(ledger.is_due(write, now + ms(wait)), "{error}");
            }
            assert_eq!(ledger.next(&set, now), Some(now + ms(wait)));
            now += ms(wait);
        }
        assert_eq!(ledger.next(&[], now), None, "woken again and again");
        ledger.done(&set[0], Ok(()), now);
        ledger.done(&set[1], Err(&error), now);
        assert_eq!(ledger.next(&set, now), Some(now + ms(800)), "{error}");
    }
}

#[test]
fn a_service_applied_stands_while_the_one_there_does_not_differ() {
    let mut ledger = Ledger::default();
    let now = Instant::now();
    // Applied once even where the one there does not differ: what it no longer states is
    // taken away by the apply alone.
    assert!(ledger.is_due(&service("5", "ClusterIP", false), now));
    ledger.done(&service("5", "ClusterIP", true), Ok(()), now);
    assert!(
        !ledger.is_due(&service("5", "ClusterIP", true), now),
        "unseen"
    );
    assert!(!ledger.is_due(&service("6", "ClusterIP", false), now));
    assert!(
        ledger.is_due(&service("7", "ClusterIP", true), now),
        "changed by another, and left so"
    );
    assert!(ledger.is_due(&service("6", "NodePort", false), now));
}

#[test]
fn served_is_written_as_it_changes_and_keeps_its_time_while_its_status_holds() {
    let mut ledger = Ledger::default();
    let now = Instant::now();
    let at = |second| Timestamp::from_second(second).unwrap();
    let time = |wanted: &Wanted| match &wanted.what {
        What::Served(condition) => condition.last_transition_time.0,
        what => panic!("{what:?}"),
    };
    let first = ledger.timed(&served(Some("True")), at(10));
    assert_eq!(time(&first), at(10));
    ledger.done(&first, Ok(()), now);
    assert!(!ledger.is_due(&served(Some("True")), now));
    // Not known for a round: what was written is not forgotten.
    let unknown = [served(None)];
    ledger.keep(&unknown);
    assert!(!ledger.is_due(&unknown[0], now));
    assert!(!ledger.is_due(&served(Some("True")), now));
    let mut another = served(Some("True"));
    if let What::Served(condition) = &mut another.what {
        condition.message = "another".to_owned();
    }
    assert!(ledger.is_due(&another, now));
    assert_eq!(time(&ledger.timed(&another, at(20))), at(10));
    assert_eq!(time(&ledger.timed(&served(Some("False")), at(20))), at(20));
}

#[test]
fn what_is_no_longer_wanted_is_forgotten() {
    let mut ledger = Ledger::default();
    let now = Instant::now();
    let (web, api) = (
        ingress("web", "5", "192.0.2.1"),
        ingress("api", "5", "192.0.2.1"),
    );
    ledger.done(&web, Ok(()), now);
    ledger.done(&api, Ok(()), now);
    ledger.keep(std::slice::from_ref(&api));
    assert_eq!(ledger.of.len(), 1);
    assert!(ledger.is_due(&web, now));
    assert!(!ledger.is_due(&api, now));
}

/// Waits until `done` holds, or fails the test.
async fn until(what: &str, done: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !done() {
            tokio::time::sleep(ms(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never: {what}"));
}

/// A replica that stops leading and leads again, however soon, makes every write again:
/// another may have led, and written otherwise.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replica_that_leads_again_writes_again() {
    let fake = Fake::start(&["127.0.0.1"], |_| answer(200, "{}")).await;
    let api = Rc::new(fake.client(&token("writes-again", "secret"), Timing::default()));
    let (leads, leading) = watch::channel(true);
    let (_wanting, wanted) = watch::channel(Rc::new(vec![served(Some("True"))]));
    tokio::task::LocalSet::new()
        .run_until(async {
            let writing =
                tokio::task::spawn_local(write(api, wanted, Some(leading), Rc::new(|_| {})));
            until("written", || fake.seen().len() == 1).await;
            tokio::time::sleep(ms(100)).await;
            // Seen as one change, to what it was.
            leads.send_replace(false);
            leads.send_replace(true);
            until("written again", || fake.seen().len() == 2).await;
            tokio::time::sleep(ms(100)).await;
            assert_eq!(fake.seen().len(), 2);
            writing.abort();
        })
        .await;
}

/// A client of `fake` that gives an answer up after half a second.
fn impatient(fake: &Fake, name: &str) -> Rc<ApiServer> {
    let timing = Timing {
        answer: ms(500),
        ..Timing::default()
    };
    Rc::new(fake.client(&token(name, "secret"), timing))
}

/// The Ingresses the fake was asked to write the status of, in order, with what it was to
/// say.
fn asked(fake: &Fake) -> Vec<(String, String)> {
    fake.seen()
        .iter()
        .map(|seen| {
            let name = seen.path.rsplit('/').nth(1).unwrap().to_owned();
            let body: serde_json::Value = serde_json::from_str(&seen.body).unwrap();
            let ip = &body["status"]["loadBalancer"]["ingress"][0]["ip"];
            (name, ip.as_str().unwrap().to_owned())
        })
        .collect()
}

/// Once this replica no longer leads, none of the writes after the one under way is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_write_follows_the_one_under_way_once_another_leads() {
    let fake = Fake::start(&["127.0.0.1"], |_| silence()).await;
    let api = impatient(&fake, "writes-deposed");
    let (leads, leading) = watch::channel(true);
    let set = vec![
        ingress("a", "5", "192.0.2.1"),
        ingress("b", "5", "192.0.2.1"),
    ];
    let (_wanting, wanted) = watch::channel(Rc::new(set));
    tokio::task::LocalSet::new()
        .run_until(async {
            let writing =
                tokio::task::spawn_local(write(api, wanted, Some(leading), Rc::new(|_| {})));
            until("the first asked for", || fake.seen().len() == 1).await;
            leads.send_replace(false);
            tokio::time::sleep(ms(1_500)).await;
            writing.abort();
        })
        .await;
    assert_eq!(asked(&fake), [("a".to_owned(), "192.0.2.1".to_owned())]);
}

/// What is wanted changing while a write is under way, the ones after it are made of what is
/// wanted now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_not_yet_made_gives_way_to_the_newest() {
    let fake = Fake::start(&["127.0.0.1"], |path| {
        if path.contains("/ingresses/a/") {
            silence()
        } else {
            answer(200, "{}")
        }
    })
    .await;
    let api = impatient(&fake, "writes-newest");
    let set = |address| {
        Rc::new(vec![
            ingress("a", "5", "192.0.2.1"),
            ingress("b", "5", address),
        ])
    };
    let (wanting, wanted) = watch::channel(set("192.0.2.1"));
    let of_b = || -> Vec<String> {
        asked(&fake)
            .into_iter()
            .filter_map(|(name, ip)| (name == "b").then_some(ip))
            .collect()
    };
    tokio::task::LocalSet::new()
        .run_until(async {
            let writing = tokio::task::spawn_local(write(api, wanted, None, Rc::new(|_| {})));
            until("the first asked for", || fake.seen().len() == 1).await;
            wanting.send_replace(set("192.0.2.2"));
            until("the second written", || !of_b().is_empty()).await;
            writing.abort();
        })
        .await;
    assert_eq!(of_b(), ["192.0.2.2"]);
}

/// A DataPlane gone and made again under its name has its `Served` written again, though it
/// says what was last written: that was the one before's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_comes_to_be_wanted_again_is_written_again() {
    let fake = Fake::start(&["127.0.0.1"], |_| answer(200, "{}")).await;
    let api = Rc::new(fake.client(&token("writes-anew", "secret"), Timing::default()));
    let (wanting, wanted) = watch::channel(Rc::new(vec![served(Some("True"))]));
    tokio::task::LocalSet::new()
        .run_until(async {
            let writing = tokio::task::spawn_local(write(api, wanted, None, Rc::new(|_| {})));
            until("written", || fake.seen().len() == 1).await;
            wanting.send_replace(Rc::default());
            tokio::time::sleep(ms(100)).await;
            wanting.send_replace(Rc::new(vec![served(Some("True"))]));
            until("written again", || fake.seen().len() == 2).await;
            writing.abort();
        })
        .await;
}
