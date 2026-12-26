use super::*;
use edgerush_config::{Certificate, Config, Limits};
use proptest::prelude::*;
use prost::Message;
use std::collections::BTreeSet;

/// A config told apart by its port, with these certificates.
fn config(port: u16, certificates: &[(&str, &str)]) -> Config {
    let mut config: Config = serde_saphyr::from_str(&format!(
        "listeners:
  http:
    address: \"[::]:{port}\"
    protocol: http
    proxy_protocol: off
    forwarding: {{ trusted_proxies: [], trusted_only_headers: [Forwarded] }}
    request_id: generate
routes: []
upstreams: {{}}
"
    ))
    .unwrap();
    config.certificates = certificates
        .iter()
        .map(|(name, content)| {
            (
                (*name).to_owned(),
                Certificate {
                    chain: format!("chain {content}"),
                    key: format!("key {content}"),
                },
            )
        })
        .collect();
    config
}

/// Limits told apart by their burst: one limit, every request under it.
fn limits(burst: u64) -> Limits {
    serde_saphyr::from_str(&format!(
        "global: {{ rate_limits: [per-client] }}
limits:
  - {{ name: per-client, key: client, model: {{ bucket: {{ rate: 10/s, burst: {burst} }} }} }}
"
    ))
    .unwrap()
}

/// `config` with these sets of API keys and of users, each told apart by its content.
fn with_sets(mut config: Config, api_keys: &[(&str, &str)], users: &[(&str, &str)]) -> Config {
    config.api_keys = api_keys
        .iter()
        .map(|(name, content)| ((*name).to_owned(), format!("{name}:digest {content}\n")))
        .collect();
    config.users = users
        .iter()
        .map(|(name, content)| ((*name).to_owned(), format!("ann:hash {content}\n")))
        .collect();
    config
}

/// [`config`], with the limits of `burst`.
fn limited(port: u16, certificates: &[(&str, &str)], burst: u64) -> Config {
    let mut config = config(port, certificates);
    config.limits = Some(limits(burst));
    config
}

/// Each message sent, through the wire, taken.
fn take(staging: &mut Staging, messages: Vec<impl Into<Sent>>) -> Vec<Taken> {
    messages
        .into_iter()
        .map(|message| staging.take(message.into().read().unwrap()).unwrap())
        .collect()
}

fn hello(staging: &Staging) -> Session {
    let hello = staging.hello();
    Session::open(wire::FromDataPlane::decode(hello.encode_to_vec().as_slice()).unwrap()).unwrap()
}

/// A stream's first message: what is held, at a config version.
fn opening(
    held: Option<wire::Held>,
    config_version: u32,
    oldest_config_version: u32,
) -> wire::FromDataPlane {
    wire::FromDataPlane {
        said: Some(wire::Said::Hello(wire::Hello {
            held,
            config_version,
            oldest_config_version,
        })),
    }
}

fn served() -> ConfigVersion {
    ConfigVersion::served(CONFIG_VERSION).unwrap()
}

#[test]
fn a_config_is_written_at_the_older_end_and_refused_outside_either_window() {
    let open = |version, oldest| Session::open(opening(None, version, oldest));
    // At this control plane's own, and at each older one it still writes.
    for version in OLDEST_CONFIG_VERSION..=CONFIG_VERSION {
        let session = open(version, OLDEST_CONFIG_VERSION).unwrap();
        assert_eq!(session.version().get(), version);
        assert_eq!(session.reads(), version);
    }
    // A newer data plane that still reads this control plane's is written that.
    let session = open(CONFIG_VERSION + 2, CONFIG_VERSION).unwrap();
    assert_eq!(session.version(), served());
    assert_eq!(session.reads(), CONFIG_VERSION + 2);
    // One that no longer does is refused: this control plane is too old for it.
    assert_eq!(
        open(CONFIG_VERSION + 2, CONFIG_VERSION + 1).unwrap_err(),
        OpenError::ControlPlaneTooOld {
            oldest: CONFIG_VERSION + 1,
            newest: CONFIG_VERSION,
        }
    );
    // One older than this control plane writes for, or that does not say, is refused.
    for version in [0, OLDEST_CONFIG_VERSION - 1] {
        assert_eq!(
            open(version, 0).unwrap_err(),
            OpenError::DataPlaneTooOld {
                version,
                oldest: OLDEST_CONFIG_VERSION,
                newest: CONFIG_VERSION,
            }
        );
        assert_eq!(ConfigVersion::served(version), None);
    }
    // A data plane of this build opens at its own.
    let session = hello(&Staging::new());
    assert_eq!(session.version(), served());
    assert_eq!(session.reads(), CONFIG_VERSION);
}

#[test]
fn an_offer_is_written_for_every_config_version_served() {
    let offer = Offer::new(&config(80, &[]), None, &mut Versions::new(7)).unwrap();
    assert_eq!(offer.written.len(), ConfigVersion::all().count());
    for version in ConfigVersion::all() {
        let sent = Session::holding_nothing(version).send(&offer);
        assert!(sent[0].shares(&offer.written[version.index()]));
        let Some(wire::Resource::Config(config)) = sent[0].read().unwrap().resource else {
            panic!("no config")
        };
        assert_eq!(
            config.json,
            crate::encode::encode(&offer.config.value, version).unwrap()
        );
    }
}

/// A resource is written once, as its offer is made, and every stream it is sent on is
/// handed those same bytes (#858): a config sent to a fleet is held once, where each stream
/// was made a copy of its own. A resource the next offer keeps is still the same bytes.
#[test]
fn a_resource_is_written_once_and_shared_by_every_stream_it_is_sent_on() {
    let whole = with_sets(
        limited(80, &[("a", "1")], 20),
        &[("shop", "1")],
        &[("staff", "1")],
    );
    let mut versions = Versions::new(7);
    let offer = Offer::new(&whole, None, &mut versions).unwrap();
    let first = Session::holding_nothing(served()).send(&offer);
    let second = hello(&Staging::new()).send(&offer);
    assert_eq!(
        sent(&first),
        [
            "certificate a",
            "api keys shop",
            "users staff",
            "limits",
            "config"
        ]
    );
    assert_eq!(first.len(), second.len());
    for (one, other) in first.iter().zip(&second) {
        assert!(one.shares(other), "{:?}", sent(std::slice::from_ref(one)));
    }
    // Not the same bytes by being equal: a copy is told apart.
    let copy = Sent::from(first[0].read().unwrap());
    assert_eq!(copy, first[0]);
    assert!(!copy.shares(&first[0]));
    // The next offer changes the certificate alone: what it keeps is not written again.
    let mut changed = whole.clone();
    changed.certificates.insert(
        "a".to_owned(),
        Certificate {
            chain: "chain 2".to_owned(),
            key: "key 2".to_owned(),
        },
    );
    let next = Offer::new(&changed, Some(&offer), &mut versions).unwrap();
    let again = Session::holding_nothing(served()).send(&next);
    let shared: Vec<bool> = first
        .iter()
        .zip(&again)
        .map(|(one, other)| one.shares(other))
        .collect();
    assert_eq!(shared, [false, true, true, true, false]);
}

fn running(offer: &Offer) -> Held {
    Held {
        config: Some(offer.version().to_owned()),
        certificates: offer
            .certificates()
            .map(|(name, version)| (name.to_owned(), version.to_owned()))
            .collect(),
        sets: offer
            .sets()
            .map(|(name, version)| (name.clone(), version.to_owned()))
            .collect(),
        limits: offer.limits().map(str::to_owned),
    }
}

fn kinds(taken: &[Taken]) -> Vec<&'static str> {
    taken
        .iter()
        .map(|taken| match taken {
            Taken::Nothing => "nothing",
            Taken::Run(_) => "run",
            Taken::Say(_) => "say",
            Taken::Gateway(_) => "gateway",
        })
        .collect()
}

fn sent(messages: &[Sent]) -> Vec<String> {
    messages
        .iter()
        .map(|message| match &message.read().unwrap().resource {
            Some(wire::Resource::Certificate(certificate)) => {
                format!("certificate {}", certificate.name)
            }
            Some(wire::Resource::Config(_)) => "config".to_owned(),
            Some(wire::Resource::Limits(_)) => "limits".to_owned(),
            Some(wire::Resource::ApiKeys(set)) => format!("api keys {}", set.name),
            Some(wire::Resource::Users(set)) => format!("users {}", set.name),
            Some(wire::Resource::Removed(removed)) => {
                let names = removed.names.iter().cloned();
                let api_keys = removed
                    .api_keys
                    .iter()
                    .map(|name| format!("api keys {name}"));
                let users = removed.users.iter().map(|name| format!("users {name}"));
                let all: Vec<String> = names.chain(api_keys).chain(users).collect();
                format!("removed {}", all.join(" "))
            }
            Some(wire::Resource::Gateway(gateway)) => {
                format!("gateway {}", gateway.addresses.join(" "))
            }
            None => "none".to_owned(),
        })
        .collect()
}

#[test]
fn a_config_runs_once_its_certificates_are_there() {
    let mut versions = Versions::new(7);
    let whole = config(80, &[("a", "1"), ("b", "1")]);
    let offer = Offer::new(&whole, None, &mut versions).unwrap();
    let mut staging = Staging::new();
    let mut session = hello(&staging);
    let messages = session.send(&offer);
    assert_eq!(
        sent(&messages),
        ["certificate a", "certificate b", "config"]
    );
    let mut taken = take(&mut staging, messages);
    assert_eq!(kinds(&taken), ["nothing", "nothing", "run"]);
    let Some(Taken::Run(run)) = taken.pop() else {
        unreachable!()
    };
    assert_eq!(*run, whole);
    let report = staging.ran().unwrap();
    assert_eq!(report.running, running(&offer));
    assert_eq!(report.refused, None);
    // As the control plane hears it.
    assert_eq!(session.heard((&report).into()).unwrap(), Some(report));
    assert_eq!(session.held(), &running(&offer));
}

/// What a data plane serves of the listeners of what runs goes in every report from when it
/// is said, and makes a report of its own when it changes; as the control plane hears it,
/// and as one that predates it does, which skips it.
#[test]
fn what_a_data_plane_serves_of_its_listeners_is_reported_as_it_changes() {
    let mut versions = Versions::new(7);
    let offer = Offer::new(&config(80, &[]), None, &mut versions).unwrap();
    let mut staging = Staging::new();
    let mut session = hello(&staging);
    take(&mut staging, session.send(&offer));
    staging.ran().unwrap();
    let listening = Listening {
        unserved: vec![Unserved {
            listener: "api".to_owned(),
            why: "cannot listen on 127.0.0.1:8080".to_owned(),
        }],
        draining: vec!["admin".to_owned()],
    };
    let report = staging.listening(listening.clone()).unwrap();
    assert_eq!(report.running, running(&offer));
    assert_eq!(report.listening, listening);
    assert_eq!(
        staging.listening(listening.clone()),
        None,
        "said again unchanged"
    );
    assert_eq!(
        session.heard((&report).into()).unwrap(),
        Some(report.clone())
    );

    // A newer config's report says it too, until it changes.
    let next = Offer::new(&config(81, &[]), Some(&offer), &mut versions).unwrap();
    take(&mut staging, session.send(&next));
    assert_eq!(staging.ran().unwrap().listening, listening);
    let served = staging.listening(Listening::default()).unwrap();
    assert_eq!(served.listening, Listening::default());

    // The bytes a report is sent as, read without the two fields: what a control plane that
    // predates them makes of them.
    let bytes = wire::FromDataPlane::from(&report).encode_to_vec();
    #[derive(Clone, PartialEq, prost::Message)]
    struct Older {
        #[prost(message, optional, tag = "1")]
        running: Option<wire::Held>,
        #[prost(message, optional, tag = "2")]
        refused: Option<wire::Refusal>,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    struct OlderSaid {
        #[prost(message, optional, tag = "2")]
        report: Option<Older>,
    }
    let older = OlderSaid::decode(bytes.as_slice()).unwrap();
    let held: Held = older.report.unwrap().running.unwrap().try_into().unwrap();
    assert_eq!(held, running(&offer));
}

#[test]
fn a_config_waits_for_each_certificate_at_the_version_it_names() {
    let mut versions = Versions::new(7);
    let first = Offer::new(&config(80, &[("a", "1")]), None, &mut versions).unwrap();
    let second = Offer::new(&config(80, &[("a", "2")]), Some(&first), &mut versions).unwrap();
    let mut messages = hello(&Staging::new()).send(&second);
    assert_eq!(sent(&messages), ["certificate a", "config"]);
    let mut staging = Staging::new();
    // The config first, and an older version of its certificate.
    let config = messages.pop().unwrap();
    let older = hello(&Staging::new()).send(&first).remove(0);
    let taken = take(&mut staging, vec![config, older]);
    assert_eq!(kinds(&taken), ["nothing", "nothing"]);
    let taken = take(&mut staging, messages);
    assert_eq!(kinds(&taken), ["run"]);
}

#[test]
fn what_a_data_plane_holds_is_not_sent_again() {
    let mut versions = Versions::new(7);
    let whole = config(80, &[("a", "1")]);
    let offer = Offer::new(&whole, None, &mut versions).unwrap();
    let mut session = hello(&Staging::new());
    assert_eq!(session.send(&offer).len(), 2);
    assert!(session.send(&offer).is_empty());
    // The same config offered again keeps its versions.
    let again = Offer::new(&whole, Some(&offer), &mut versions).unwrap();
    assert_eq!(again, offer);
    assert!(session.send(&again).is_empty());
}

#[test]
fn a_certificate_changed_alone_is_sent_with_a_new_config_version() {
    let mut versions = Versions::new(7);
    let first = Offer::new(&config(80, &[("a", "1"), ("b", "1")]), None, &mut versions).unwrap();
    let rotated = config(80, &[("a", "1"), ("b", "2")]);
    let second = Offer::new(&rotated, Some(&first), &mut versions).unwrap();
    assert_ne!(second.version(), first.version());
    let a = |offer: &Offer| offer.certificates().next().unwrap().1.to_owned();
    assert_eq!(a(&second), a(&first));
    let mut staging = Staging::new();
    let mut session = hello(&staging);
    take(&mut staging, session.send(&first));
    staging.ran().unwrap();
    let messages = session.send(&second);
    assert_eq!(sent(&messages), ["certificate b", "config"]);
    let mut taken = take(&mut staging, messages);
    assert_eq!(kinds(&taken), ["nothing", "run"]);
    let Some(Taken::Run(run)) = taken.pop() else {
        unreachable!()
    };
    assert_eq!(*run, rotated);
}

#[test]
fn a_certificate_no_longer_offered_goes_last_and_stays_with_the_config_running() {
    let mut versions = Versions::new(7);
    let first = Offer::new(&config(80, &[("a", "1")]), None, &mut versions).unwrap();
    let second = Offer::new(&config(81, &[]), Some(&first), &mut versions).unwrap();
    let mut staging = Staging::new();
    let mut session = hello(&staging);
    take(&mut staging, session.send(&first));
    staging.ran().unwrap();
    let mut messages = session.send(&second);
    assert_eq!(sent(&messages), ["config", "removed a"]);
    // The new config fails to run, and the one running keeps its certificate.
    let removed = messages.pop().unwrap();
    assert_eq!(kinds(&take(&mut staging, messages)), ["run"]);
    staging.failed("no".to_owned()).unwrap();
    assert_eq!(kinds(&take(&mut staging, vec![removed])), ["nothing"]);
    assert_eq!(staging.report().running, running(&first));
    let mut fresh = hello(&staging);
    assert!(fresh.held().certificates.is_empty());
    assert!(fresh.send(&second).is_empty());
}

#[test]
fn a_config_equal_to_the_one_running_is_kept_under_its_new_versions() {
    let whole = limited(80, &[("a", "1")], 20);
    let before = Offer::new(&whole, None, &mut Versions::new(7)).unwrap();
    let mut staging = Staging::new();
    let messages = hello(&staging).send(&before);
    take(&mut staging, messages);
    staging.ran().unwrap();
    // A control plane started again names the same config anew.
    let after = Offer::new(&whole, None, &mut Versions::new(8)).unwrap();
    assert_ne!(after.version(), before.version());
    let mut session = hello(&staging);
    let mut taken = take(&mut staging, session.send(&after));
    assert_eq!(kinds(&taken), ["nothing", "nothing", "say"]);
    let Some(Taken::Say(report)) = taken.pop() else {
        unreachable!()
    };
    assert_eq!(report.running, running(&after));
    assert_eq!(staging.ran(), None);
}

#[test]
fn a_config_that_cannot_be_read_is_refused_and_the_last_runs_on() {
    let mut versions = Versions::new(7);
    let first = Offer::new(&config(80, &[]), None, &mut versions).unwrap();
    let mut staging = Staging::new();
    let messages = hello(&staging).send(&first);
    take(&mut staging, messages);
    staging.ran().unwrap();
    let unread = wire::ToDataPlane {
        resource: Some(wire::Resource::Config(wire::Config {
            version: "9.1".to_owned(),
            json: br#"{"listeners": {}, "routes": [], "upstreams": {}, "tomorrow": 1}"#.to_vec(),
            requires: BTreeMap::new(),
            limits: String::new(),
            api_keys: BTreeMap::new(),
            users: BTreeMap::new(),
        })),
    };
    let Taken::Say(report) = staging.take(unread).unwrap() else {
        panic!("not refused")
    };
    assert_eq!(report.running, running(&first));
    let refusal = report.refused.unwrap();
    assert_eq!(refusal.config, "9.1");
    assert!(refusal.why.contains("tomorrow"), "{}", refusal.why);
    // It is held, so that it is not sent again.
    assert_eq!(hello(&staging).held().config.as_deref(), Some("9.1"));
}

#[test]
fn a_config_that_fails_to_run_is_not_given_again_unchanged() {
    let mut versions = Versions::new(7);
    let first = Offer::new(&config(80, &[]), None, &mut versions).unwrap();
    let second = Offer::new(&config(81, &[("a", "1")]), Some(&first), &mut versions).unwrap();
    let mut staging = Staging::new();
    let mut session = hello(&staging);
    take(&mut staging, session.send(&first));
    staging.ran().unwrap();
    take(&mut staging, session.send(&second));
    let report = staging.failed("the port is taken".to_owned()).unwrap();
    assert_eq!(report.running, running(&first));
    assert_eq!(
        report.refused,
        Some(Refusal {
            config: second.version().to_owned(),
            why: "the port is taken".to_owned(),
        })
    );
    assert_eq!(staging.failed("again".to_owned()), None);
    // Its certificate again, as after a stream dialled again, gives nothing to run.
    let again = hello(&Staging::new()).send(&second).remove(0);
    assert_eq!(kinds(&take(&mut staging, vec![again])), ["nothing"]);
    // A config after it is given to run.
    let third = Offer::new(&config(82, &[("a", "1")]), Some(&second), &mut versions).unwrap();
    let taken = take(&mut staging, session.send(&third));
    assert_eq!(kinds(&taken), ["run"]);
    assert_eq!(staging.ran().unwrap().refused, None);
}

#[test]
fn a_newer_config_takes_the_place_of_one_waiting() {
    let mut versions = Versions::new(7);
    let waiting = Offer::new(&config(80, &[("a", "1")]), None, &mut versions).unwrap();
    let newer = Offer::new(&config(81, &[]), Some(&waiting), &mut versions).unwrap();
    let mut staging = Staging::new();
    let mut session = hello(&staging);
    let mut messages = session.send(&waiting);
    let config_alone = messages.pop().unwrap();
    assert_eq!(kinds(&take(&mut staging, vec![config_alone])), ["nothing"]);
    let messages = session.send(&newer);
    assert_eq!(sent(&messages), ["config", "removed a"]);
    let mut taken = take(&mut staging, messages);
    assert_eq!(kinds(&taken), ["run", "nothing"]);
    let Taken::Run(run) = taken.remove(0) else {
        unreachable!()
    };
    assert_eq!(*run, config(81, &[]));
}

#[test]
fn a_message_the_protocol_does_not_allow_ends_the_stream() {
    let report = wire::FromDataPlane::from(&Report::default());
    assert_eq!(
        Session::open(report.clone()).unwrap_err(),
        Malformed::NoHello.into()
    );
    assert_eq!(
        Session::open(wire::FromDataPlane::default()).unwrap_err(),
        Malformed::NoHello.into()
    );
    let session = Session::open(Staging::new().hello()).unwrap();
    assert_eq!(
        session.heard(Staging::new().hello()).unwrap_err(),
        Malformed::HelloAgain
    );
    let unversioned = wire::Held {
        certificates: [("a".to_owned(), String::new())].into(),
        ..Default::default()
    };
    let unnamed = wire::Held {
        certificates: [(String::new(), "1".to_owned())].into(),
        ..Default::default()
    };
    let set_unversioned = wire::Held {
        api_keys: [("shop".to_owned(), String::new())].into(),
        ..Default::default()
    };
    let set_unnamed = wire::Held {
        users: [(String::new(), "1".to_owned())].into(),
        ..Default::default()
    };
    for (held, expected) in [
        (unversioned, Malformed::Unversioned),
        (unnamed, Malformed::Unnamed),
        (set_unversioned, Malformed::Unversioned),
        (set_unnamed, Malformed::Unnamed),
    ] {
        assert_eq!(
            Session::open(opening(Some(held), CONFIG_VERSION, OLDEST_CONFIG_VERSION)).unwrap_err(),
            expected.into()
        );
    }
    let refused = wire::FromDataPlane {
        said: Some(wire::Said::Report(wire::Report {
            running: None,
            refused: Some(wire::Refusal::default()),
            ..Default::default()
        })),
    };
    assert_eq!(session.heard(refused).unwrap_err(), Malformed::Unversioned);
    let mut staging = Staging::new();
    let certificate = |name: &str, version: &str| wire::ToDataPlane {
        resource: Some(wire::Resource::Certificate(wire::Certificate {
            name: name.to_owned(),
            version: version.to_owned(),
            ..Default::default()
        })),
    };
    assert_eq!(
        staging.take(certificate("", "1")).unwrap_err(),
        Malformed::Unnamed
    );
    assert_eq!(
        staging.take(certificate("a", "")).unwrap_err(),
        Malformed::Unversioned
    );
    let set = |users: bool, name: &str, version: &str| {
        let set = wire::Set {
            name: name.to_owned(),
            version: version.to_owned(),
            text: String::new(),
        };
        wire::ToDataPlane {
            resource: Some(if users {
                wire::Resource::Users(set)
            } else {
                wire::Resource::ApiKeys(set)
            }),
        }
    };
    for users in [false, true] {
        assert_eq!(
            staging.take(set(users, "", "1")).unwrap_err(),
            Malformed::Unnamed
        );
        assert_eq!(
            staging.take(set(users, "a", "")).unwrap_err(),
            Malformed::Unversioned
        );
    }
    let config = wire::ToDataPlane {
        resource: Some(wire::Resource::Config(wire::Config::default())),
    };
    assert_eq!(staging.take(config).unwrap_err(), Malformed::Unversioned);
    let limits = wire::ToDataPlane {
        resource: Some(wire::Resource::Limits(wire::Limits::default())),
    };
    assert_eq!(staging.take(limits).unwrap_err(), Malformed::Unversioned);
}

#[test]
fn what_one_side_does_not_know_is_passed_over() {
    let mut staging = Staging::new();
    assert!(matches!(
        staging.take(wire::ToDataPlane::default()).unwrap(),
        Taken::Nothing
    ));
    let session = Session::open(Staging::new().hello()).unwrap();
    assert_eq!(session.heard(wire::FromDataPlane::default()).unwrap(), None);
}

/// Limits go after the certificates and before the config that names them, which waits for
/// them and runs with them.
#[test]
fn a_config_runs_with_its_limits_once_they_are_there() {
    let mut versions = Versions::new(7);
    let whole = limited(80, &[("a", "1")], 20);
    let offer = Offer::new(&whole, None, &mut versions).unwrap();
    assert!(offer.limits().is_some());
    let mut staging = Staging::new();
    let mut session = hello(&staging);
    let mut messages = session.send(&offer);
    assert_eq!(sent(&messages), ["certificate a", "limits", "config"]);
    let config = messages.pop().unwrap();
    let limits = messages.pop().unwrap();
    assert_eq!(kinds(&take(&mut staging, messages)), ["nothing"]);
    // The config, ahead of its limits, waits for them.
    assert_eq!(kinds(&take(&mut staging, vec![config])), ["nothing"]);
    let mut taken = take(&mut staging, vec![limits]);
    let Some(Taken::Run(run)) = taken.pop() else {
        panic!("not given to run")
    };
    assert_eq!(*run, whole);
    let report = staging.ran().unwrap();
    assert_eq!(report.running, running(&offer));
    assert_eq!(report.running.limits.as_deref(), offer.limits());
    assert_eq!(session.heard((&report).into()).unwrap(), Some(report));
    assert_eq!(session.held(), &running(&offer));
}

#[test]
fn a_config_waits_for_its_limits_at_the_version_it_names() {
    let mut versions = Versions::new(7);
    let first = Offer::new(&limited(80, &[], 20), None, &mut versions).unwrap();
    let second = Offer::new(&limited(80, &[], 21), Some(&first), &mut versions).unwrap();
    let mut messages = hello(&Staging::new()).send(&second);
    assert_eq!(sent(&messages), ["limits", "config"]);
    let mut staging = Staging::new();
    // The config first, and an older version of its limits.
    let config = messages.pop().unwrap();
    let older = hello(&Staging::new()).send(&first).remove(0);
    assert_eq!(
        kinds(&take(&mut staging, vec![config, older])),
        ["nothing", "nothing"]
    );
    let mut taken = take(&mut staging, messages);
    let Some(Taken::Run(run)) = taken.pop() else {
        panic!("not given to run")
    };
    assert_eq!(*run, limited(80, &[], 21));
}

#[test]
fn limits_held_are_not_sent_again() {
    let mut versions = Versions::new(7);
    let first = Offer::new(&limited(80, &[], 20), None, &mut versions).unwrap();
    let second = Offer::new(&limited(81, &[], 20), Some(&first), &mut versions).unwrap();
    assert_ne!(second.version(), first.version());
    assert_eq!(second.limits(), first.limits());
    let mut staging = Staging::new();
    let mut session = hello(&staging);
    take(&mut staging, session.send(&first));
    staging.ran().unwrap();
    let messages = session.send(&second);
    assert_eq!(sent(&messages), ["config"]);
    let mut taken = take(&mut staging, messages);
    let Some(Taken::Run(run)) = taken.pop() else {
        panic!("not given to run")
    };
    assert_eq!(*run, limited(81, &[], 20));
    staging.ran().unwrap();
    // A data plane that dials again says it holds them.
    let mut again = hello(&staging);
    assert_eq!(again.held().limits.as_deref(), first.limits());
    let third = Offer::new(&limited(82, &[], 20), Some(&second), &mut versions).unwrap();
    assert_eq!(sent(&again.send(&third)), ["config"]);
}

#[test]
fn limits_changed_alone_are_sent_with_a_new_config_version() {
    let mut versions = Versions::new(7);
    let first = Offer::new(&limited(80, &[], 20), None, &mut versions).unwrap();
    let second = Offer::new(&limited(80, &[], 21), Some(&first), &mut versions).unwrap();
    assert_ne!(second.version(), first.version());
    assert_ne!(second.limits(), first.limits());
    let mut staging = Staging::new();
    let mut session = hello(&staging);
    take(&mut staging, session.send(&first));
    staging.ran().unwrap();
    let messages = session.send(&second);
    assert_eq!(sent(&messages), ["limits", "config"]);
    let mut taken = take(&mut staging, messages);
    let Some(Taken::Run(run)) = taken.pop() else {
        panic!("not given to run")
    };
    assert_eq!(*run, limited(80, &[], 21));
    assert_eq!(staging.ran().unwrap().running, running(&second));
}

#[test]
fn a_config_without_limits_runs_without_them() {
    let mut versions = Versions::new(7);
    let first = Offer::new(&limited(80, &[], 20), None, &mut versions).unwrap();
    let second = Offer::new(&config(80, &[]), Some(&first), &mut versions).unwrap();
    assert_eq!(second.limits(), None);
    let mut staging = Staging::new();
    let mut session = hello(&staging);
    take(&mut staging, session.send(&first));
    staging.ran().unwrap();
    let messages = session.send(&second);
    assert_eq!(sent(&messages), ["config"]);
    let mut taken = take(&mut staging, messages);
    let Some(Taken::Run(run)) = taken.pop() else {
        panic!("not given to run")
    };
    assert_eq!(run.limits, None);
    assert_eq!(staging.ran().unwrap().running.limits, None);
}

#[test]
fn a_config_whose_limits_cannot_be_read_is_refused_and_the_last_runs_on() {
    let mut versions = Versions::new(7);
    let first = Offer::new(&config(80, &[]), None, &mut versions).unwrap();
    let mut staging = Staging::new();
    let messages = hello(&staging).send(&first);
    take(&mut staging, messages);
    staging.ran().unwrap();
    let unread = wire::ToDataPlane {
        resource: Some(wire::Resource::Limits(wire::Limits {
            version: "9.1".to_owned(),
            json: br#"{"limits": [], "tomorrow": 1}"#.to_vec(),
        })),
    };
    let naming = wire::ToDataPlane {
        resource: Some(wire::Resource::Config(wire::Config {
            version: "9.2".to_owned(),
            json: serde_json::to_vec(&config(81, &[])).unwrap(),
            requires: BTreeMap::new(),
            limits: "9.1".to_owned(),
            api_keys: BTreeMap::new(),
            users: BTreeMap::new(),
        })),
    };
    let mut taken = take(&mut staging, vec![unread.clone(), naming]);
    assert_eq!(kinds(&taken), ["nothing", "say"]);
    let Some(Taken::Say(report)) = taken.pop() else {
        unreachable!()
    };
    assert_eq!(report.running, running(&first));
    let refusal = report.refused.unwrap();
    assert_eq!(refusal.config, "9.2");
    assert!(refusal.why.contains("tomorrow"), "{}", refusal.why);
    // Said once: the same limits again leave nothing to do.
    assert_eq!(kinds(&take(&mut staging, vec![unread])), ["nothing"]);
    assert_eq!(staging.ran(), None);
}

#[test]
fn limits_longer_than_a_message_are_not_offered() {
    let mut whole = config(80, &[]);
    let many: String = (0..200)
        .map(|n| {
            format!(
                "  - {{ name: limit-{n}, key: client, model: {{ bucket: {{ rate: 10/s, burst: 20 }} }} }}\n"
            )
        })
        .collect();
    whole.limits = Some(serde_saphyr::from_str(&format!("limits:\n{many}")).unwrap());
    let mut versions = Versions::new(7);
    let lengths: Vec<usize> = Session::holding_nothing(served())
        .send(&Offer::new(&whole, None, &mut versions).unwrap())
        .iter()
        .map(Sent::len)
        .collect();
    let [limits, config] = lengths[..] else {
        panic!("{lengths:?}")
    };
    assert!(limits > config, "{lengths:?}");
    assert!(Offer::within(&whole, None, &mut versions, limits, MAX_FROM_DATA_PLANE).is_ok());
    match Offer::within(&whole, None, &mut versions, limits - 1, MAX_FROM_DATA_PLANE) {
        Err(OfferError::TooLarge { what, bytes, .. }) => {
            assert_eq!((what.as_str(), bytes), ("the limits", limits));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_resource_longer_than_a_message_is_not_offered() {
    let whole = config(80, &[("a", "1")]);
    let mut versions = Versions::new(7);
    let lengths: Vec<usize> = Session::holding_nothing(served())
        .send(&Offer::new(&whole, None, &mut versions).unwrap())
        .iter()
        .map(Sent::len)
        .collect();
    let (certificate, config) = (lengths[0], lengths[1]);
    let fits = certificate.max(config);
    assert!(Offer::within(&whole, None, &mut versions, fits, MAX_FROM_DATA_PLANE).is_ok());
    let too_large = |limit| match Offer::within(
        &whole,
        None,
        &mut versions.clone(),
        limit,
        MAX_FROM_DATA_PLANE,
    ) {
        Err(OfferError::TooLarge { what, bytes, .. }) => (what, bytes),
        other => panic!("{other:?}"),
    };
    let smaller = certificate.min(config);
    let (what, bytes) = too_large(fits - 1);
    assert_eq!(bytes, fits);
    let expected = if config > certificate {
        "the config"
    } else {
        "the certificate a"
    };
    assert_eq!(what, expected);
    // The certificate is sent first, so it is the one said.
    assert_eq!(
        too_large(smaller - 1),
        ("the certificate a".to_owned(), certificate)
    );
}

/// A config and all it names, limits among them: what a data plane says it holds of it
/// names each.
fn named() -> Config {
    with_sets(
        limited(80, &[("a", "1"), ("shop/secure", "2")], 20),
        &[("shop", "1")],
        &[("staff", "1")],
    )
}

/// A config is offered only if a data plane could say that it holds it, twice over, within
/// what its own message may be (#858): the control plane takes no longer one, and a config
/// no data plane could name back would leave each unable to open a stream.
#[test]
fn a_config_a_data_plane_could_not_say_it_holds_is_not_offered() {
    let whole = named();
    // Each time from the same versions: a version's length is part of what is said.
    let versions = Versions::new(7);
    let offer = Offer::new(&whole, None, &mut versions.clone()).unwrap();
    // As a data plane that holds all of it says so.
    let mut staging = Staging::new();
    take(
        &mut staging,
        Session::holding_nothing(served()).send(&offer),
    );
    let bytes = staging.hello().encoded_len();
    let within = |said| Offer::within(&whole, None, &mut versions.clone(), MAX_MESSAGE, said);
    assert_eq!(within(2 * bytes).unwrap(), offer);
    match within(2 * bytes - 1) {
        Err(OfferError::Unnameable { bytes: said, limit }) => {
            assert_eq!((said, limit), (bytes, 2 * bytes - 1));
        }
        other => panic!("{other:?}"),
    }
}

/// What is told to be offerable is offered, of as many names as can be, by a control plane
/// that starts in our time; one name more is told not to be.
#[test]
fn what_is_offerable_is_offered() {
    let mut whole = config(80, &[]);
    let certificate = Certificate {
        chain: "C".to_owned(),
        key: "K".to_owned(),
    };
    let name = |at: usize| format!("{:0>120}/secret-{at:05}", "shop");
    // Each 133 bytes, 30 for its version and 12 of marks.
    let most = (MAX_FROM_DATA_PLANE / 2 - 1024) / 175;
    for at in 0..most {
        whole.certificates.insert(name(at), certificate.clone());
    }
    offerable(&whole).unwrap();
    Offer::new(&whole, None, &mut Versions::new(1_798_000_000_000_000_000)).unwrap();
    whole.certificates.insert(name(most), certificate);
    assert!(matches!(
        offerable(&whole),
        Err(OfferError::Unnameable { .. })
    ));
}

/// Why twice over: a data plane taking an offer holds the last one's certificates and sets
/// with this one's until it is told which are no longer offered, and says them all if it
/// dials again meanwhile. Where a data plane's message is the least that has two offers
/// both offered, it can still say that it holds both.
#[test]
fn a_data_plane_between_two_offers_can_say_what_it_holds() {
    let first = named();
    let second = with_sets(
        limited(81, &[("b", "1"), ("shop/other", "2")], 30),
        &[("store", "1")],
        &[("guests", "1")],
    );
    let versions = Versions::new(7);
    // The least a data plane's message may be for `config` to be offered, found by trying.
    let least = |config: &Config, last: Option<&Offer>, versions: &Versions| {
        let offered = |said: &usize| {
            Offer::within(config, last, &mut versions.clone(), MAX_MESSAGE, *said).is_ok()
        };
        (0..4096).find(offered).expect("never offered")
    };
    let mut next = versions.clone();
    let before = Offer::new(&first, None, &mut next).unwrap();
    let said = least(&first, None, &versions).max(least(&second, Some(&before), &next));
    let after = Offer::within(&second, Some(&before), &mut next, MAX_MESSAGE, said).unwrap();
    // It took the first whole, and of the second all but which names are no longer offered.
    let mut staging = Staging::new();
    let mut session = hello(&staging);
    take(&mut staging, session.send(&before));
    let alone = staging.hello().encoded_len();
    let mut sent = session.send(&after);
    let last = sent.pop().unwrap();
    assert!(
        matches!(
            last.read().unwrap().resource,
            Some(wire::Resource::Removed(_))
        ),
        "{last:?}"
    );
    take(&mut staging, sent);
    let both = staging.hello().encoded_len();
    assert!(both > alone, "it names both");
    assert!(both <= said, "{both} of {said}");
}

#[test]
fn two_runs_of_a_control_plane_never_name_two_resources_alike() {
    let whole = with_sets(
        config(80, &[("a", "1"), ("b", "2")]),
        &[("shop", "1")],
        &[("shop", "1")],
    );
    let names = |start| {
        let offer = Offer::new(&whole, None, &mut Versions::new(start)).unwrap();
        let mut names: BTreeSet<String> = offer
            .certificates()
            .map(|(_, version)| version.to_owned())
            .chain(offer.sets().map(|(_, version)| version.to_owned()))
            .collect();
        names.insert(offer.version().to_owned());
        names
    };
    let (first, second) = (names(7), names(8));
    assert_eq!(first.len(), 5);
    assert!(first.is_disjoint(&second));
}

#[test]
fn a_certificate_key_is_never_printed() {
    let offer = Offer::new(&config(80, &[("a", "secret")]), None, &mut Versions::new(7)).unwrap();
    let messages = hello(&Staging::new()).send(&offer);
    let printed = format!("{messages:?}{offer:?}");
    assert!(!printed.contains("key secret"), "{printed}");
    assert!(printed.contains("chain secret"), "{printed}");
}

/// A set's text, keys' digests or passwords' hashes, is printed by nothing the stream holds,
/// at either end.
#[test]
fn a_set_is_never_printed() {
    let whole = with_sets(
        config(80, &[]),
        &[("shop", "secret")],
        &[("staff", "secret")],
    );
    let offer = Offer::new(&whole, None, &mut Versions::new(7)).unwrap();
    let mut staging = Staging::new();
    let messages = hello(&staging).send(&offer);
    take(&mut staging, messages.clone());
    staging.ran().unwrap();
    let printed = format!("{messages:?}{offer:?}{staging:?}");
    assert!(!printed.contains("secret"), "{printed}");
    assert!(printed.contains("shop"), "{printed}");
    assert!(printed.contains("staff"), "{printed}");
}

/// Each set goes after the certificates and before the config that names it, which runs
/// once they are all there, with them in it. A set of API keys and a set of users may bear
/// one name: they are two sets.
#[test]
fn a_config_runs_once_its_sets_are_there() {
    let mut versions = Versions::new(7);
    let whole = with_sets(
        config(80, &[("a", "1")]),
        &[("shop", "1")],
        &[("shop", "1")],
    );
    let offer = Offer::new(&whole, None, &mut versions).unwrap();
    let mut staging = Staging::new();
    let mut session = hello(&staging);
    let messages = session.send(&offer);
    assert_eq!(
        sent(&messages),
        ["certificate a", "api keys shop", "users shop", "config"]
    );
    let mut taken = take(&mut staging, messages);
    assert_eq!(kinds(&taken), ["nothing", "nothing", "nothing", "run"]);
    let Some(Taken::Run(run)) = taken.pop() else {
        unreachable!()
    };
    assert_eq!(*run, whole);
    let report = staging.ran().unwrap();
    assert_eq!(report.running, running(&offer));
    assert_eq!(report.running.sets.len(), 2);
    assert_eq!(session.heard((&report).into()).unwrap(), Some(report));
    assert_eq!(session.held(), &running(&offer));
    // Held, they are not sent again, on this stream or on one dialled again.
    assert!(session.send(&offer).is_empty());
    assert!(hello(&staging).send(&offer).is_empty());
}

#[test]
fn a_config_waits_for_each_set_at_the_version_it_names() {
    let mut versions = Versions::new(7);
    let first = Offer::new(
        &with_sets(config(80, &[]), &[], &[("staff", "1")]),
        None,
        &mut versions,
    )
    .unwrap();
    let second = Offer::new(
        &with_sets(config(80, &[]), &[], &[("staff", "2")]),
        Some(&first),
        &mut versions,
    )
    .unwrap();
    let mut messages = hello(&Staging::new()).send(&second);
    assert_eq!(sent(&messages), ["users staff", "config"]);
    let mut staging = Staging::new();
    // The config first, and an older version of its set.
    let config = messages.pop().unwrap();
    let older = hello(&Staging::new()).send(&first).remove(0);
    let taken = take(&mut staging, vec![config, older]);
    assert_eq!(kinds(&taken), ["nothing", "nothing"]);
    let taken = take(&mut staging, messages);
    assert_eq!(kinds(&taken), ["run"]);
}

/// A key added to a set is that set alone sent again, with a config naming its new
/// version.
#[test]
fn a_set_changed_alone_is_sent_with_a_new_config_version() {
    let mut versions = Versions::new(7);
    let first = Offer::new(
        &with_sets(config(80, &[]), &[("shop", "1"), ("partner", "1")], &[]),
        None,
        &mut versions,
    )
    .unwrap();
    let rotated = with_sets(config(80, &[]), &[("shop", "2"), ("partner", "1")], &[]);
    let second = Offer::new(&rotated, Some(&first), &mut versions).unwrap();
    assert_ne!(second.version(), first.version());
    let partner = |offer: &Offer| offer.sets().next().unwrap().1.to_owned();
    assert_eq!(partner(&second), partner(&first));
    let mut staging = Staging::new();
    let mut session = hello(&staging);
    take(&mut staging, session.send(&first));
    staging.ran().unwrap();
    let messages = session.send(&second);
    assert_eq!(sent(&messages), ["api keys shop", "config"]);
    let mut taken = take(&mut staging, messages);
    assert_eq!(kinds(&taken), ["nothing", "run"]);
    let Some(Taken::Run(run)) = taken.pop() else {
        unreachable!()
    };
    assert_eq!(*run, rotated);
}

#[test]
fn a_set_no_longer_offered_goes_last_and_stays_with_the_config_running() {
    let mut versions = Versions::new(7);
    let first = Offer::new(
        &with_sets(
            config(80, &[("a", "1")]),
            &[("shop", "1")],
            &[("staff", "1")],
        ),
        None,
        &mut versions,
    )
    .unwrap();
    let second = Offer::new(&config(81, &[]), Some(&first), &mut versions).unwrap();
    let mut staging = Staging::new();
    let mut session = hello(&staging);
    take(&mut staging, session.send(&first));
    staging.ran().unwrap();
    let mut messages = session.send(&second);
    assert_eq!(
        sent(&messages),
        ["config", "removed a api keys shop users staff"]
    );
    // The new config fails to run, and the one running keeps its sets.
    let removed = messages.pop().unwrap();
    assert_eq!(kinds(&take(&mut staging, messages)), ["run"]);
    staging.failed("no".to_owned()).unwrap();
    assert_eq!(kinds(&take(&mut staging, vec![removed])), ["nothing"]);
    assert_eq!(staging.report().running, running(&first));
    let mut fresh = hello(&staging);
    assert!(fresh.held().sets.is_empty());
    assert!(fresh.send(&second).is_empty());
}

#[test]
fn a_set_longer_than_a_message_is_not_offered() {
    let whole = with_sets(config(80, &[]), &[], &[("staff", &"x".repeat(4096))]);
    let mut versions = Versions::new(7);
    let lengths: Vec<usize> = Session::holding_nothing(served())
        .send(&Offer::new(&whole, None, &mut versions).unwrap())
        .iter()
        .map(Sent::len)
        .collect();
    let [set, config] = lengths[..] else {
        panic!("{lengths:?}")
    };
    assert!(set > config, "{lengths:?}");
    assert!(Offer::within(&whole, None, &mut versions, set, MAX_FROM_DATA_PLANE).is_ok());
    match Offer::within(&whole, None, &mut versions, set - 1, MAX_FROM_DATA_PLANE) {
        Err(OfferError::TooLarge { what, bytes, .. }) => {
            assert_eq!((what.as_str(), bytes), ("the set of users staff", set));
        }
        other => panic!("{other:?}"),
    }
}

/// Takes `messages`, and runs each config given to run, unless `fail` says it fails: checks
/// that it is an offer's config, whole, with that offer's own certificates.
fn deliver(
    staging: &mut Staging,
    messages: Vec<Sent>,
    offers: &[(Offer, Config)],
    failed: &mut BTreeSet<String>,
    fail: &mut dyn FnMut() -> bool,
) -> Result<(), TestCaseError> {
    // Each config given to run is said to run, or to have failed, before the next message.
    for message in messages {
        let Taken::Run(run) = take(staging, vec![message]).remove(0) else {
            continue;
        };
        let (version, report) = if fail() {
            let report = staging.failed("no".to_owned()).unwrap();
            let version = report.refused.clone().unwrap().config;
            failed.insert(version.clone());
            (version, report)
        } else {
            let report = staging.ran().unwrap();
            (report.running.config.clone().unwrap(), report)
        };
        let Some((offer, whole)) = offers.iter().find(|(offer, _)| offer.version() == version)
        else {
            return Err(TestCaseError::fail(format!("{version} was never offered")));
        };
        prop_assert_eq!(whole, &*run);
        if report.refused.is_none() {
            prop_assert_eq!(&report.running, &running(offer));
        }
    }
    Ok(())
}

/// What a step of the property test does.
#[derive(Debug, Clone)]
enum Step {
    /// The control plane offers this: a port, each certificate's content, each set's kind
    /// (users or not), name and content, and its limits' burst, if it has limits.
    Offer(u16, Vec<(u8, u8)>, Vec<(bool, u8, u8)>, Option<u8>),
    /// The data plane takes every message sent.
    Deliver,
    /// The stream breaks after this many messages of those not yet taken, and is dialled
    /// again.
    Break(usize),
    /// The data plane starts again, holding nothing.
    Restart,
}

/// The config a property test's step offers: on `port`, with each certificate's content,
/// each set's kind (users or not), name and content, and limits of `burst`, if any.
fn stepped(
    port: u16,
    certificates: &[(u8, u8)],
    sets: Vec<(bool, u8, u8)>,
    burst: Option<u8>,
) -> Config {
    let names = ["a", "b", "c"];
    let contents = ["0", "1", "2"];
    let certificates: Vec<(&str, &str)> = certificates
        .iter()
        .map(|&(name, content)| (names[name as usize], contents[content as usize]))
        .collect();
    let mut whole = config(port, &certificates);
    for (users, name, content) in sets {
        let text = format!("{}\n", contents[content as usize]);
        let name = names[name as usize].to_owned();
        if users {
            whole.users.insert(name, text);
        } else {
            whole.api_keys.insert(name, text);
        }
    }
    whole.limits = burst.map(|burst| limits(20 + u64::from(burst)));
    whole
}

/// What is sent for `offer` to a data plane that holds `held`, worked out the plain way, all
/// at once, as [`sent`] names messages: what [`Session::next`] is held to.
fn plainly_sent(held: &Held, offer: &Offer) -> Vec<String> {
    let mut all = Vec::new();
    for (name, version) in offer.certificates() {
        if held.certificates.get(name).map(String::as_str) != Some(version) {
            all.push(format!("certificate {name}"));
        }
    }
    for ((kind, name), version) in offer.sets() {
        if held.sets.get(&(*kind, name.clone())).map(String::as_str) != Some(version) {
            all.push(match kind {
                SetKind::ApiKeys => format!("api keys {name}"),
                SetKind::Users => format!("users {name}"),
            });
        }
    }
    if offer.limits().is_some() && held.limits.as_deref() != offer.limits() {
        all.push("limits".to_owned());
    }
    if held.config.as_deref() != Some(offer.version()) {
        all.push("config".to_owned());
    }
    let offered: BTreeSet<&str> = offer.certificates().map(|(name, _)| name).collect();
    let certificates = held
        .certificates
        .keys()
        .filter(|name| !offered.contains(name.as_str()))
        .cloned();
    let offered: BTreeSet<&SetName> = offer.sets().map(|(name, _)| name).collect();
    let gone = |kind: SetKind, said: &'static str| {
        let offered = &offered;
        held.sets
            .keys()
            .filter(move |key| key.0 == kind && !offered.contains(key))
            .map(move |(_, name)| format!("{said} {name}"))
    };
    let removed: Vec<String> = certificates
        .chain(gone(SetKind::ApiKeys, "api keys"))
        .chain(gone(SetKind::Users, "users"))
        .collect();
    if !removed.is_empty() {
        all.push(format!("removed {}", removed.join(" ")));
    }
    all
}

/// What a step of the property test of messages sent one at a time does.
#[derive(Debug, Clone)]
enum Turn {
    /// The control plane offers this, as [`Step::Offer`] has it: what is sent from now is
    /// from it.
    Offer(u16, Vec<(u8, u8)>, Vec<(bool, u8, u8)>, Option<u8>),
    /// The data plane is sent, and takes, at most this many messages more.
    Take(usize),
    /// The stream breaks, and is dialled again.
    Break,
    /// The data plane starts again, holding nothing.
    Restart,
}

fn turn() -> impl Strategy<Value = Turn> {
    prop_oneof![
        3 => (
            80u16..83,
            proptest::collection::vec((0u8..3, 0u8..3), 0..3),
            proptest::collection::vec((any::<bool>(), 0u8..2, 0u8..3), 0..3),
            proptest::option::of(0u8..2),
        )
            .prop_map(|(port, certificates, sets, limits)| Turn::Offer(port, certificates, sets, limits)),
        4 => (0usize..5).prop_map(Turn::Take),
        1 => Just(Turn::Break),
        1 => Just(Turn::Restart),
    ]
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        3 => (
            80u16..83,
            proptest::collection::vec((0u8..3, 0u8..3), 0..3),
            proptest::collection::vec((any::<bool>(), 0u8..2, 0u8..3), 0..3),
            proptest::option::of(0u8..2),
        )
            .prop_map(|(port, certificates, sets, limits)| Step::Offer(port, certificates, sets, limits)),
        2 => Just(Step::Deliver),
        1 => (0usize..4).prop_map(Step::Break),
        1 => Just(Step::Restart),
    ]
}

proptest! {
    /// Whatever is offered, however streams break and data planes start again, and
    /// whichever configs fail to run: a config runs only whole, as it was offered, and the
    /// data plane ends running the last offer, unless that very config failed to run.
    #[test]
    fn a_data_plane_runs_only_what_was_offered_and_ends_on_the_last(
        steps in proptest::collection::vec(step(), 1..24),
        failures in proptest::collection::vec(any::<bool>(), 24),
    ) {
        let mut versions = Versions::new(7);
        let mut offers: Vec<(Offer, Config)> = Vec::new();
        let mut staging = Staging::new();
        let mut session = hello(&staging);
        let mut queue: Vec<Sent> = Vec::new();
        let mut failed: BTreeSet<String> = BTreeSet::new();
        let mut failures = failures.into_iter().cycle();
        for step in steps {
            match step {
                Step::Offer(port, certificates, sets, burst) => {
                    let whole = stepped(port, &certificates, sets, burst);
                    let offer = Offer::new(&whole, offers.last().map(|(offer, _)| offer), &mut versions).unwrap();
                    queue.extend(session.send(&offer));
                    offers.push((offer, whole));
                }
                Step::Deliver => {
                    let delivered = std::mem::take(&mut queue);
                    deliver(&mut staging, delivered, &offers, &mut failed, &mut || failures.next().unwrap_or(false))?;
                }
                Step::Break(after) => {
                    let delivered: Vec<_> = queue.drain(..after.min(queue.len())).collect();
                    queue.clear();
                    deliver(&mut staging, delivered, &offers, &mut failed, &mut || failures.next().unwrap_or(false))?;
                    session = hello(&staging);
                    if let Some((offer, _)) = offers.last() {
                        queue.extend(session.send(offer));
                    }
                }
                Step::Restart => {
                    queue.clear();
                    staging = Staging::new();
                    failed.clear();
                    session = hello(&staging);
                    if let Some((offer, _)) = offers.last() {
                        queue.extend(session.send(offer));
                    }
                }
            }
        }
        // The stream lasts, and the rest is taken, each config running.
        let rest = std::mem::take(&mut queue);
        deliver(&mut staging, rest, &offers, &mut failed, &mut || false)?;
        let report = staging.report();
        if let Some((offer, _)) = offers.last() {
            if failed.contains(offer.version()) {
                prop_assert_eq!(report.refused.map(|refusal| refusal.config), Some(offer.version().to_owned()));
            } else {
                prop_assert_eq!(report.running, running(offer));
                prop_assert_eq!(report.refused, None);
            }
        } else {
            prop_assert_eq!(report, Report::default());
        }
    }
}

proptest! {
    /// Sent one message at a time, each from the latest offer, an offer replaced part-way
    /// through never sent on: whatever is offered and whenever, however streams break and
    /// data planes start again, a config runs only whole, as it was offered, and the data
    /// plane ends running the last offer, unless that very config failed to run. And what a
    /// stream sends of an offer from where it stands is what the plain way sends, in its
    /// order.
    #[test]
    fn sent_one_at_a_time_a_data_plane_ends_on_the_last_offer(
        turns in proptest::collection::vec(turn(), 1..32),
        failures in proptest::collection::vec(any::<bool>(), 32),
    ) {
        let mut versions = Versions::new(7);
        let mut offers: Vec<(Offer, Config)> = Vec::new();
        let mut staging = Staging::new();
        let mut session = hello(&staging);
        let mut failed: BTreeSet<String> = BTreeSet::new();
        let mut failures = failures.into_iter().cycle();
        // What the plain way leaves to send of the latest offer, until another is offered
        // or the stream is opened again.
        let mut expected: Option<Vec<String>> = None;
        for turn in turns {
            match turn {
                Turn::Offer(port, certificates, sets, burst) => {
                    let whole = stepped(port, &certificates, sets, burst);
                    let offer = Offer::new(&whole, offers.last().map(|(offer, _)| offer), &mut versions).unwrap();
                    offers.push((offer, whole));
                    expected = None;
                }
                Turn::Take(most) => {
                    let Some((offer, _)) = offers.last() else { continue };
                    for _ in 0..most {
                        let left = expected.get_or_insert_with(|| plainly_sent(session.held(), offer));
                        let Some(message) = session.next(offer) else {
                            prop_assert!(left.is_empty(), "not sent: {left:?}");
                            break;
                        };
                        prop_assert!(!left.is_empty(), "sent unasked: {:?}", sent(std::slice::from_ref(&message)));
                        prop_assert_eq!(sent(std::slice::from_ref(&message)), [left.remove(0)]);
                        deliver(&mut staging, vec![message], &offers, &mut failed, &mut || failures.next().unwrap_or(false))?;
                    }
                }
                Turn::Break => {
                    session = hello(&staging);
                    expected = None;
                }
                Turn::Restart => {
                    staging = Staging::new();
                    failed.clear();
                    session = hello(&staging);
                    expected = None;
                }
            }
        }
        // The stream lasts, and the rest of the last offer is taken, each config running.
        if let Some((offer, _)) = offers.last() {
            let rest = session.send(offer);
            deliver(&mut staging, rest, &offers, &mut failed, &mut || false)?;
            prop_assert!(session.next(offer).is_none());
        }
        let report = staging.report();
        if let Some((offer, _)) = offers.last() {
            if failed.contains(offer.version()) {
                prop_assert_eq!(report.refused.map(|refusal| refusal.config), Some(offer.version().to_owned()));
            } else {
                prop_assert_eq!(report.running, running(offer));
                prop_assert_eq!(report.refused, None);
            }
        } else {
            prop_assert_eq!(report, Report::default());
        }
    }
}

fn addresses(addresses: &[&str]) -> Vec<std::net::IpAddr> {
    addresses
        .iter()
        .map(|address| address.parse().unwrap())
        .collect()
}

/// The gateway's addresses are sent once on a stream, again only as they change, and whole;
/// none sent is sent as none, so that a stream that opens says them even if there are none.
#[test]
fn the_gateways_addresses_are_sent_once_and_again_as_they_change() {
    let mut session = hello(&Staging::new());
    let first = addresses(&["10.244.0.5", "fd00::5"]);
    let sent_first: Vec<_> = session.gateway(&first).into_iter().collect();
    assert_eq!(sent(&sent_first), ["gateway 10.244.0.5 fd00::5"]);
    assert!(session.gateway(&first).is_none(), "the same sent again");
    let more = addresses(&["10.244.0.5", "10.244.0.6", "fd00::5"]);
    let sent_more: Vec<_> = session.gateway(&more).into_iter().collect();
    assert_eq!(sent(&sent_more), ["gateway 10.244.0.5 10.244.0.6 fd00::5"]);
    // A stream opened afresh says them again, and says none, where there are none.
    let mut again = hello(&Staging::new());
    let none: Vec<_> = again.gateway(&[]).into_iter().collect();
    assert_eq!(sent(&none), ["gateway "]);
    // Taken through the wire, as they were sent.
    let mut staging = Staging::new();
    let taken = take(&mut staging, sent_more);
    let [Taken::Gateway(taken)] = taken.as_slice() else {
        panic!("{:?}", kinds(&taken))
    };
    assert_eq!(*taken, more);
}

#[test]
fn a_gateway_address_that_is_not_one_is_malformed() {
    let message = wire::ToDataPlane {
        resource: Some(wire::Resource::Gateway(wire::Gateway {
            addresses: vec!["10.244.0.5".to_owned(), "pod-5".to_owned()],
        })),
    };
    assert_eq!(
        Staging::new().take(message).unwrap_err(),
        Malformed::Address("pod-5".to_owned())
    );
}
