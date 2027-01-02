use super::*;
use crate::acks::{Pod, Pods};
use edgerush_translate::{ListenerStatus, ParentStatus, RouteStatus};

/// The time `seconds` after the epoch.
fn at(seconds: i64) -> Timestamp {
    Timestamp::from_second(seconds).unwrap()
}

/// A condition as status holds one.
fn condition(kind: &str, status: &str, reason: &str, generation: i64, since: i64) -> Condition {
    Condition {
        last_transition_time: Time(at(since)),
        message: String::new(),
        observed_generation: Some(generation),
        reason: reason.to_owned(),
        status: status.to_owned(),
        type_: kind.to_owned(),
    }
}

/// A condition translation says.
fn said(kind: &'static str, status: bool, reason: &'static str) -> translate::Condition {
    translate::Condition {
        kind,
        status,
        reason,
        message: String::new(),
    }
}

/// The type, status and time of each of `conditions`.
fn seen(conditions: &[Condition]) -> Vec<(String, String, i64)> {
    conditions
        .iter()
        .map(|c| {
            (
                c.type_.clone(),
                c.status.clone(),
                c.last_transition_time.0.as_second(),
            )
        })
        .collect()
}

#[test]
fn a_condition_keeps_its_time_while_its_status_holds_and_takes_now_as_it_changes() {
    let live = [
        condition("Accepted", "True", "Accepted", 1, 10),
        condition("ResolvedRefs", "True", "ResolvedRefs", 1, 10),
    ];
    let wanted = vec![
        Wanted::new("Accepted", "True", "Accepted", String::new()),
        Wanted::new(
            "ResolvedRefs",
            "False",
            "BackendNotFound",
            "gone".to_owned(),
        ),
    ];
    let merged = merged(&live, wanted, &PARENT_TYPES, 2, at(50));
    assert_eq!(
        seen(&merged),
        [
            ("Accepted".to_owned(), "True".to_owned(), 10),
            ("ResolvedRefs".to_owned(), "False".to_owned(), 50),
        ]
    );
    // Each says of the generation written, the reason and message as wanted.
    assert!(merged.iter().all(|c| c.observed_generation == Some(2)));
    assert_eq!(merged[1].reason, "BackendNotFound");
    assert_eq!(merged[1].message, "gone");
}

#[test]
fn others_conditions_are_kept_in_place_and_ours_not_wanted_taken_away() {
    let foreign = Condition {
        message: "theirs".to_owned(),
        ..condition("example.com/Stale", "True", "Stale", 1, 5)
    };
    let live = [
        condition("Conflicted", "True", "HostnameConflict", 1, 10),
        foreign.clone(),
        condition("Accepted", "False", "HostnameConflict", 1, 10),
    ];
    let wanted = vec![
        Wanted::new("Accepted", "True", "Accepted", String::new()),
        Wanted::new("ResolvedRefs", "True", "ResolvedRefs", String::new()),
    ];
    let merged = merged(&live, wanted, &LISTENER_TYPES, 2, at(50));
    assert_eq!(
        seen(&merged),
        [
            ("example.com/Stale".to_owned(), "True".to_owned(), 5),
            ("Accepted".to_owned(), "True".to_owned(), 50),
            ("ResolvedRefs".to_owned(), "True".to_owned(), 50),
        ]
    );
    assert_eq!(merged[0], foreign, "another's condition changed");
}

#[test]
fn a_condition_of_a_newer_generation_is_left_as_it_is() {
    let newer = condition("Accepted", "False", "NoMatchingParent", 7, 30);
    let merged = merged(
        std::slice::from_ref(&newer),
        vec![Wanted::new("Accepted", "True", "Accepted", String::new())],
        &PARENT_TYPES,
        6,
        at(50),
    );
    assert_eq!(merged, [newer]);
}

#[test]
fn the_class_says_whether_every_kinds_release_is_supported() {
    let served = |release: &str| {
        GatewayKind::ALL
            .into_iter()
            .map(|kind| {
                (
                    kind,
                    Served::Served {
                        release: Some(release.to_owned()),
                    },
                )
            })
            .collect::<Vec<_>>()
    };
    let version = |status: &GatewayClassStatus| {
        let conditions = status.conditions.as_deref().unwrap();
        let accepted = conditions.iter().find(|c| c.type_ == "Accepted").unwrap();
        assert_eq!(
            (accepted.status.as_str(), accepted.observed_generation),
            ("True", Some(3))
        );
        let version = conditions
            .iter()
            .find(|c| c.type_ == "SupportedVersion")
            .unwrap();
        (
            version.status.clone(),
            version.reason.clone(),
            version.message.clone(),
        )
    };
    for release in ["v1.7.0", "v1.6.2", "v1.7.0-rc.1"] {
        let status = class(None, 3, &served(release), &[], at(50));
        assert_eq!(
            version(&status),
            (
                "True".to_owned(),
                "SupportedVersion".to_owned(),
                String::new()
            ),
            "{release}"
        );
        assert_eq!(status.supported_features, None);
    }
    let mut older = served("v1.7.0");
    let of = |kind| GatewayKind::ALL.iter().position(|k| *k == kind).unwrap();
    older[of(GatewayKind::HTTPRoute)].1 = Served::Served {
        release: Some("v1.5.1".to_owned()),
    };
    older[of(GatewayKind::ReferenceGrant)].1 = Served::Missing;
    assert_eq!(
        version(&class(None, 3, &older, &[], at(50))),
        (
            "False".to_owned(),
            "UnsupportedVersion".to_owned(),
            "HTTPRoute served at v1 (Gateway API v1.5.1); ReferenceGrant not installed, so \
             taken as having no objects; supported: Gateway API v1.6, v1.7"
                .to_owned()
        )
    );
    let unnamed = vec![(GatewayKind::Gateway, Served::Served { release: None })];
    assert_eq!(
        version(&class(None, 3, &unnamed, &[], at(50))).0,
        "False",
        "a CRD naming no release"
    );
}

#[test]
fn the_class_claims_the_tables_features_and_only_those() {
    let served: Vec<_> = GatewayKind::ALL
        .iter()
        .map(|&kind| {
            (
                kind,
                Served::Served {
                    release: Some("v1.7.0".to_owned()),
                },
            )
        })
        .collect();
    let names = |status: &GatewayClassStatus| {
        status
            .supported_features
            .as_ref()
            .map(|features| features.iter().map(|f| f.name.clone()).collect::<Vec<_>>())
    };
    let table = ["GRPCRoute", "Gateway", "HTTPRoute"];
    let claimed = class(None, 3, &served, &table, at(50));
    assert_eq!(names(&claimed), Some(table.map(str::to_owned).to_vec()));
    assert_eq!(
        class(Some(&claimed), 3, &served, &table, at(60)),
        claimed,
        "unchanged, nothing to write"
    );
    let fewer = class(Some(&claimed), 3, &served, &table[1..], at(60));
    assert_eq!(
        names(&fewer),
        Some(vec!["Gateway".to_owned(), "HTTPRoute".to_owned()]),
        "a feature taken out of the table is no longer claimed"
    );
    // An empty table leaves the field out, and the status is replaced whole, so a class
    // that claimed features before claims none.
    let none = class(Some(&claimed), 3, &served, &[], at(60));
    assert_eq!(none.supported_features, None);
    assert_eq!(
        serde_json::to_value(&none)
            .unwrap()
            .get("supportedFeatures"),
        None
    );
}

#[test]
fn the_feature_table_is_sorted_each_name_once() {
    // Its length is bounded where it is declared, at compile time.
    assert!(
        SUPPORTED_FEATURES.windows(2).all(|pair| pair[0] < pair[1]),
        "sorted, each once: {SUPPORTED_FEATURES:?}"
    );
    assert!(SUPPORTED_FEATURES.iter().all(|name| !name.is_empty()));
}

#[test]
fn the_table_claims_the_gateway_http_profiles_core() {
    // GATEWAY-HTTP's core passes `kind/conformance.sh`, which tests what the table claims:
    // a core feature taken out would leave it untested.
    for core in ["Gateway", "HTTPRoute", "ReferenceGrant"] {
        assert!(SUPPORTED_FEATURES.contains(&core), "{core}");
    }
}

#[test]
fn the_table_claims_the_gateway_http_extended_features_that_pass() {
    // Each passes every test the suite has of it in GATEWAY-HTTP (#446); those that fail
    // stay out, as do those the suite has no test of.
    for extended in [
        "GatewayAddressEmpty",
        "GatewayBackendClientCertificate",
        "GatewayHTTPListenerIsolation",
        "GatewayHTTPSListenerDetectMisdirectedRequests",
        "GatewayInfrastructure",
        "GatewayPort8080",
        "HTTPRoute303RedirectStatusCode",
        "HTTPRoute307RedirectStatusCode",
        "HTTPRoute308RedirectStatusCode",
        "HTTPRouteBackendProtocolH2C",
        "HTTPRouteBackendProtocolWebSocket",
        "HTTPRouteBackendRequestHeaderModification",
        "HTTPRouteBackendTimeout",
        "HTTPRouteBackendURLRewrite",
        "HTTPRouteCORS",
        "HTTPRouteDestinationPortMatching",
        "HTTPRouteHostRewrite",
        "HTTPRouteMethodMatching",
        "HTTPRouteNamedRouteRule",
        "HTTPRouteParentRefPort",
        "HTTPRoutePathRedirect",
        "HTTPRoutePathRewrite",
        "HTTPRoutePortRedirect",
        "HTTPRouteQueryParamMatching",
        "HTTPRouteRequestMirror",
        "HTTPRouteRequestMultipleMirrors",
        "HTTPRouteRequestPercentageMirror",
        "HTTPRouteRequestTimeout",
        "HTTPRouteResponseHeaderModification",
        "HTTPRouteRetryCodes",
        "HTTPRouteRetryConnectionError",
        "HTTPRouteSchemeRedirect",
    ] {
        assert!(SUPPORTED_FEATURES.contains(&extended), "{extended}");
    }
}

#[test]
fn the_table_claims_client_certificate_validation_in_both_modes() {
    // Their four tests pass in GATEWAY-HTTP (#475).
    for feature in [
        "GatewayFrontendClientCertificateValidation",
        "GatewayFrontendClientCertificateValidationInsecureFallback",
    ] {
        assert!(SUPPORTED_FEATURES.contains(&feature), "{feature}");
    }
}

#[test]
fn the_table_claims_backend_tls_policies() {
    // Every test of theirs passes in GATEWAY-HTTP once a port of appProtocol HTTPS that a
    // policy covers is reached over its TLS (#477).
    for feature in ["BackendTLSPolicy", "BackendTLSPolicySANValidation"] {
        assert!(SUPPORTED_FEATURES.contains(&feature), "{feature}");
    }
}

#[test]
fn the_table_claims_listener_sets() {
    // Every test of theirs passes, in all five profiles; without the claim the suite would
    // skip them.
    assert!(SUPPORTED_FEATURES.contains(&"ListenerSet"));
}

#[test]
fn the_table_claims_the_gateway_grpc_profiles_core_and_grpcroutes_extended_features() {
    // GATEWAY-GRPC's core and GRPCRoute's two extended features pass every test the suite
    // has of them (#447); the profile's other extended features are the Gateway's and
    // BackendTLSPolicy's, claimed or not as GATEWAY-HTTP's run found them.
    for feature in [
        "GRPCRoute",
        "GRPCRouteNamedRouteRule",
        "GRPCRouteRequestHeaderModifier",
        "Gateway",
        "ReferenceGrant",
    ] {
        assert!(SUPPORTED_FEATURES.contains(&feature), "{feature}");
    }
}

#[test]
fn the_table_claims_the_gateway_tls_profiles_core_and_no_termination() {
    // GATEWAY-TLS's core passes every test the suite has of it (#448). TLSRoute's extended
    // features are both termination, which a TLS listener does not serve (04 §2): claiming
    // either would have the suite test it, and skip the test that it is refused.
    for core in ["Gateway", "ReferenceGrant", "TLSRoute"] {
        assert!(SUPPORTED_FEATURES.contains(&core), "{core}");
    }
    for termination in ["TLSRouteModeMixed", "TLSRouteModeTerminate"] {
        assert!(!SUPPORTED_FEATURES.contains(&termination), "{termination}");
    }
}

#[test]
fn the_table_claims_the_gateway_tcp_profiles_core() {
    // GATEWAY-TCP's core passes every test the suite has of it (#449). TCPRoute has no
    // extended feature of its own: the profile's others are the Gateway's, claimed or not as
    // GATEWAY-HTTP's run found them.
    for core in ["Gateway", "ReferenceGrant", "TCPRoute"] {
        assert!(SUPPORTED_FEATURES.contains(&core), "{core}");
    }
}

#[test]
fn the_table_claims_the_gateway_udp_profiles_core() {
    // GATEWAY-UDP's core passes every test the suite has of it (#294). UDPRoute has no
    // extended feature of its own: the profile's others are the Gateway's, claimed or not as
    // GATEWAY-HTTP's run found them.
    for core in ["Gateway", "ReferenceGrant", "UDPRoute"] {
        assert!(SUPPORTED_FEATURES.contains(&core), "{core}");
    }
}

/// What translation says of a Gateway of two listeners, `http` served and `secure` not.
fn wanted_gateway() -> translate::GatewayStatus {
    translate::GatewayStatus {
        generation: 4,
        conditions: vec![
            said("Accepted", true, "Accepted"),
            said("ResolvedRefs", false, "ListenersNotResolved"),
        ],
        programmable: true,
        listeners: vec![
            ListenerStatus {
                name: "http".to_owned(),
                supported_kinds: vec!["HTTPRoute"],
                attached_routes: 2,
                conditions: vec![
                    said("Accepted", true, "Accepted"),
                    said("ResolvedRefs", true, "ResolvedRefs"),
                ],
                programmable: Ok(vec!["port-80".to_owned()]),
            },
            ListenerStatus {
                name: "secure".to_owned(),
                supported_kinds: vec!["HTTPRoute"],
                attached_routes: 1,
                conditions: vec![
                    said("Accepted", true, "Accepted"),
                    said("ResolvedRefs", false, "InvalidCertificateRef"),
                ],
                programmable: Err(said("Programmed", false, "Invalid")),
            },
        ],
        attached_listener_sets: 1,
        listener_sets: Vec::new(),
    }
}

/// `RateLimitPolicyAffected`, `RoutePolicyAffected` and `AccessPolicyAffected` are this controller's on a Gateway,
/// its listeners and a ListenerSet: one no policy applies to any longer is taken away.
#[test]
fn a_policy_affected_no_longer_wanted_is_taken_away() {
    for affecting in [
        translate::AFFECTED,
        translate::ROUTE_AFFECTED,
        translate::ACCESS_AFFECTED,
    ] {
        let affected = || condition(affecting, "True", "Accepted", 3, 10);
        let live = GatewayStatus {
            conditions: Some(vec![affected()]),
            listeners: Some(vec![GatewayStatusListeners {
                conditions: vec![affected()],
                name: "http".to_owned(),
                ..GatewayStatusListeners::default()
            }]),
            ..GatewayStatus::default()
        };
        let unknown = Programmed::of(4, &Pods::new(), None, false);
        let status = gateway(Some(&live), &wanted_gateway(), &[], &unknown, at(50));
        let has = |conditions: &[Condition]| conditions.iter().any(|c| c.type_ == affecting);
        assert!(!has(status.conditions.as_deref().unwrap()), "the Gateway's");
        assert!(
            !has(&status.listeners.as_deref().unwrap()[0].conditions),
            "the listener's"
        );
        let set = translate::ListenerSetStatus {
            set: Object {
                kind: "ListenerSet",
                namespace: "shop".to_owned(),
                name: "team".to_owned(),
            },
            generation: 2,
            conditions: vec![said("Accepted", true, "Accepted")],
            programmable: Ok(()),
            listeners: Vec::new(),
        };
        let live = ListenerSetStatus {
            conditions: Some(vec![affected()]),
            ..ListenerSetStatus::default()
        };
        let status = listener_set(Some(&live), &set, &unknown, at(50));
        assert!(
            !has(status.conditions.as_deref().unwrap()),
            "the ListenerSet's"
        );
    }
}

/// `InsecureFrontendValidationMode` is this controller's: written while translation wants
/// it, and taken away once no port is in the insecure fallback.
#[test]
fn insecure_frontend_validation_mode_is_written_while_wanted_and_then_taken_away() {
    let unknown = Programmed::of(4, &Pods::new(), None, false);
    let mut wanted = wanted_gateway();
    wanted.conditions.push(said(
        "InsecureFrontendValidationMode",
        true,
        "ConfigurationChanged",
    ));
    let status = gateway(None, &wanted, &[], &unknown, at(50));
    let insecure = |conditions: &[Condition]| {
        conditions
            .iter()
            .find(|c| c.type_ == "InsecureFrontendValidationMode")
            .map(|c| (c.status.clone(), c.reason.clone()))
    };
    let written = status.conditions.as_deref().unwrap();
    assert_eq!(
        insecure(written),
        Some(("True".to_owned(), "ConfigurationChanged".to_owned()))
    );
    let status = gateway(Some(&status), &wanted_gateway(), &[], &unknown, at(60));
    assert_eq!(insecure(status.conditions.as_deref().unwrap()), None);
}

#[test]
fn a_gateway_says_its_listeners_as_wanted_and_keeps_what_is_not_ours() {
    let foreign = condition("example.com/Stale", "True", "Stale", 1, 5);
    let live = GatewayStatus {
        addresses: None,
        attached_listener_sets: Some(3),
        conditions: Some(vec![
            condition("Accepted", "True", "Accepted", 3, 10),
            condition("ResolvedRefs", "True", "ResolvedRefs", 3, 10),
        ]),
        listeners: Some(vec![
            GatewayStatusListeners {
                attached_routes: 1,
                conditions: vec![
                    foreign.clone(),
                    condition("Accepted", "True", "Accepted", 3, 10),
                ],
                name: "http".to_owned(),
                supported_kinds: None,
            },
            GatewayStatusListeners {
                name: "gone".to_owned(),
                ..GatewayStatusListeners::default()
            },
        ]),
    };
    let addresses = [GatewayStatusAddresses {
        r#type: Some("IPAddress".to_owned()),
        value: "192.0.2.10".to_owned(),
    }];
    let unknown = Programmed::of(4, &Pods::new(), None, false);
    let status = gateway(Some(&live), &wanted_gateway(), &addresses, &unknown, at(50));
    assert_eq!(status.addresses.as_deref(), Some(addresses.as_slice()));
    assert_eq!(
        status.attached_listener_sets,
        Some(1),
        "ours to say, as translation counts them"
    );
    assert_eq!(
        seen(status.conditions.as_deref().unwrap()),
        [
            ("Accepted".to_owned(), "True".to_owned(), 10),
            ("ResolvedRefs".to_owned(), "False".to_owned(), 50),
            ("Programmed".to_owned(), "Unknown".to_owned(), 50),
        ],
        "the Gateway's own ResolvedRefs is ours, its old one replaced"
    );
    let listeners = status.listeners.unwrap();
    let names: Vec<&str> = listeners.iter().map(|l| l.name.as_str()).collect();
    assert_eq!(names, ["http", "secure"], "a listener gone is said no more");
    let http = &listeners[0];
    assert_eq!(http.attached_routes, 2);
    assert_eq!(
        http.supported_kinds.as_deref(),
        Some(
            [GatewayStatusListenersSupportedKinds {
                group: Some(GROUP.to_owned()),
                kind: "HTTPRoute".to_owned()
            }]
            .as_slice()
        )
    );
    assert_eq!(http.conditions[0], foreign);
    assert_eq!(
        seen(&http.conditions[1..]),
        [
            ("Accepted".to_owned(), "True".to_owned(), 10),
            ("ResolvedRefs".to_owned(), "True".to_owned(), 50),
            ("Programmed".to_owned(), "Unknown".to_owned(), 50),
        ]
    );
    let programmed = listeners[1]
        .conditions
        .iter()
        .find(|c| c.type_ == "Programmed")
        .unwrap();
    assert_eq!(
        (programmed.status.as_str(), programmed.reason.as_str()),
        ("False", "Invalid")
    );
    assert!(
        listeners
            .iter()
            .flat_map(|l| &l.conditions)
            .filter(|c| c.type_ != "example.com/Stale")
            .all(|c| c.observed_generation == Some(4))
    );
}

/// A listener not served says the `Programmed` translation gives it, its reason and why:
/// a conflict's own reason, as conformance has it (#479), not `Invalid` whatever it is.
#[test]
fn a_listener_not_served_says_the_programmed_translation_gives_it() {
    let mut wanted = wanted_gateway();
    wanted.listeners[1].programmable = Err(translate::Condition {
        message: "listener http, which comes first, has its port".to_owned(),
        ..said("Programmed", false, "HostnameConflict")
    });
    let unknown = Programmed::of(4, &Pods::new(), None, false);
    let status = gateway(None, &wanted, &[], &unknown, at(50));
    let listeners = status.listeners.unwrap();
    let programmed = listeners[1]
        .conditions
        .iter()
        .find(|c| c.type_ == "Programmed")
        .unwrap();
    assert_eq!(
        (
            programmed.status.as_str(),
            programmed.reason.as_str(),
            programmed.message.as_str()
        ),
        (
            "False",
            "HostnameConflict",
            "listener http, which comes first, has its port"
        )
    );
}

/// A listener whose port a ready pod running the generation does not serve is not
/// programmed, saying that pod and why, while the Gateway and its other listeners are, as
/// the config runs on every pod; a pod still on an older generation says nothing of the
/// new one's ports; and a refusal says the same of every listener, as before.
#[test]
fn a_listener_is_programmed_only_where_every_ready_pod_on_the_generation_serves_its_port() {
    let pod = |last: u8| IpAddr::from([10, 0, 0, last]);
    let ready = [pod(1), pod(2)];
    let runs = |generation: i64, unserved: &[&str]| Pod {
        runs: Some(generation),
        unserved: unserved
            .iter()
            .map(|name| {
                (
                    (*name).to_owned(),
                    format!("listener \"{name}\": address in use"),
                )
            })
            .collect(),
        ..Pod::default()
    };
    let mut wanted = wanted_gateway();
    wanted.listeners[1] = ListenerStatus {
        name: "metrics".to_owned(),
        programmable: Ok(vec!["port-9100".to_owned()]),
        ..wanted.listeners[0].clone()
    };
    let programmed = |status: &GatewayStatus, listener: Option<usize>| {
        let conditions = match listener {
            Some(at) => &status.listeners.as_ref().unwrap()[at].conditions,
            None => status.conditions.as_ref().unwrap(),
        };
        let c = conditions.iter().find(|c| c.type_ == "Programmed").unwrap();
        (c.status.clone(), c.reason.clone(), c.message.clone())
    };
    let one_not = Pods::from([(pod(1), runs(4, &[])), (pod(2), runs(4, &["port-9100"]))]);
    let status = gateway(
        None,
        &wanted,
        &[],
        &Programmed::of(4, &one_not, Some(&ready), false),
        at(50),
    );
    let all = "2 of 2 data plane pods run generation 4".to_owned();
    assert_eq!(
        programmed(&status, None),
        ("True".to_owned(), "Programmed".to_owned(), all.clone())
    );
    assert_eq!(
        programmed(&status, Some(0)),
        ("True".to_owned(), "Programmed".to_owned(), all)
    );
    assert_eq!(
        programmed(&status, Some(1)),
        (
            "False".to_owned(),
            "Pending".to_owned(),
            "data plane 10.0.0.2: listener \"port-9100\": address in use".to_owned()
        )
    );
    // On an older generation, its ports are its config's: the listener waits as the
    // Gateway does.
    let older = Pods::from([(pod(1), runs(4, &[])), (pod(2), runs(3, &["port-9100"]))]);
    let status = gateway(
        None,
        &wanted,
        &[],
        &Programmed::of(4, &older, Some(&ready), false),
        at(50),
    );
    assert_eq!(programmed(&status, Some(1)), programmed(&status, None));
    assert_eq!(programmed(&status, None).0, "Unknown");
    // A refusal is said of every listener, before any port.
    let mut refusing = one_not.clone();
    refusing.get_mut(&pod(1)).unwrap().refused = Some("an unknown field".to_owned());
    let status = gateway(
        None,
        &wanted,
        &[],
        &Programmed::of(4, &refusing, Some(&ready), false),
        at(50),
    );
    for listener in [None, Some(0), Some(1)] {
        assert_eq!(programmed(&status, listener).1, "Invalid", "{listener:?}");
    }
    // A pod not ready is not counted.
    let status = gateway(
        None,
        &wanted,
        &[],
        &Programmed::of(4, &one_not, Some(&ready[..1]), false),
        at(50),
    );
    assert_eq!(programmed(&status, Some(1)).0, "True");
}

#[test]
fn a_gateway_of_nothing_served_is_not_programmed_and_says_no_address_of_none() {
    let wanted = translate::GatewayStatus {
        programmable: false,
        ..wanted_gateway()
    };
    let unknown = Programmed::of(4, &Pods::new(), None, false);
    let status = gateway(None, &wanted, &[], &unknown, at(50));
    assert_eq!(status.addresses, None);
    let programmed = status
        .conditions
        .as_deref()
        .unwrap()
        .iter()
        .find(|c| c.type_ == "Programmed")
        .unwrap();
    assert_eq!(
        (programmed.status.as_str(), programmed.reason.as_str()),
        ("False", "Invalid")
    );
}

/// The data plane's Gateway, `edge/web`.
fn web() -> Object {
    Object {
        kind: "Gateway",
        namespace: "edge".to_owned(),
        name: "web".to_owned(),
    }
}

/// A route's parent as status holds it, to `namespace`/`name` by `controller`.
fn parent(controller: &str, namespace: Option<&str>, name: &str) -> HTTPRouteStatusParents {
    HTTPRouteStatusParents {
        conditions: vec![condition("Accepted", "True", "Accepted", 1, 10)],
        controller_name: controller.to_owned(),
        parent_ref: HTTPRouteStatusParentsParentRef {
            group: Some(GROUP.to_owned()),
            kind: Some("Gateway".to_owned()),
            name: name.to_owned(),
            namespace: namespace.map(str::to_owned),
            port: None,
            section_name: None,
        },
    }
}

/// Of Gateways followed in no namespace: none can be told gone.
fn nothing_gone() -> Gateways<'static> {
    Gateways {
        namespaces: &[],
        there: &[],
    }
}

/// What translation says of a route of `shop` with one parent, `edge/web`.
fn wanted_route(generation: i64) -> RouteStatus {
    RouteStatus {
        route: Object {
            kind: "HTTPRoute",
            namespace: "shop".to_owned(),
            name: "app".to_owned(),
        },
        generation,
        parents: vec![ParentStatus {
            kind: "Gateway",
            namespace: Some("edge".to_owned()),
            name: "web".to_owned(),
            section_name: None,
            port: None,
            conditions: vec![
                said("Accepted", true, "Accepted"),
                said("ResolvedRefs", true, "ResolvedRefs"),
            ],
        }],
    }
}

#[test]
fn a_routes_parents_are_ours_of_our_gateway_in_place_beside_every_other_kept_whole() {
    let theirs = parent("example.com/other", Some("edge"), "web");
    let another_plane = parent(GATEWAY_CONTROLLER, Some("edge"), "other");
    let live = HTTPRouteStatus {
        parents: vec![
            theirs.clone(),
            parent(GATEWAY_CONTROLLER, Some("edge"), "web"),
            another_plane.clone(),
        ],
    };
    let status = route(
        Some(&live),
        "shop",
        &[web()],
        Some(&wanted_route(2)),
        nothing_gone(),
        at(50),
    );
    assert_eq!(status.parents.len(), 3);
    assert_eq!(status.parents[0], theirs, "another controller's changed");
    assert_eq!(
        status.parents[2], another_plane,
        "another data plane's changed or moved"
    );
    let ours = &status.parents[1];
    assert_eq!(ours.controller_name, GATEWAY_CONTROLLER);
    assert_eq!(ours.parent_ref.name, "web");
    assert_eq!(
        seen(&ours.conditions),
        [
            ("Accepted".to_owned(), "True".to_owned(), 10),
            ("ResolvedRefs".to_owned(), "True".to_owned(), 50),
        ]
    );
    // A route that no longer names the Gateway has no parent of ours there, the rest kept.
    let gone = route(Some(&live), "shop", &[web()], None, nothing_gone(), at(60));
    assert_eq!(gone.parents, [theirs, another_plane]);
}

/// `RateLimitPolicyAffected`, `RoutePolicyAffected` and `AccessPolicyAffected` are this controller's on a route's
/// parent: written where a policy applies, taken away once none does, another controller's type kept.
#[test]
fn a_routes_policy_affected_is_written_and_taken_away() {
    for affecting in [
        translate::AFFECTED,
        translate::ROUTE_AFFECTED,
        translate::ACCESS_AFFECTED,
    ] {
        let mut live = parent(GATEWAY_CONTROLLER, Some("edge"), "web");
        live.conditions
            .push(condition("example.com/Other", "True", "Other", 1, 10));
        let live = HTTPRouteStatus {
            parents: vec![live],
        };
        let mut affected = wanted_route(2);
        affected.parents[0]
            .conditions
            .push(said(affecting, true, "Accepted"));
        let written = route(
            Some(&live),
            "shop",
            &[web()],
            Some(&affected),
            nothing_gone(),
            at(50),
        );
        let types: Vec<String> = seen(&written.parents[0].conditions)
            .into_iter()
            .map(|(kind, ..)| kind)
            .collect();
        assert_eq!(
            types,
            ["Accepted", "example.com/Other", "ResolvedRefs", affecting]
        );
        let none = route(
            Some(&written),
            "shop",
            &[web()],
            Some(&wanted_route(2)),
            nothing_gone(),
            at(60),
        );
        let types: Vec<String> = seen(&none.parents[0].conditions)
            .into_iter()
            .map(|(kind, ..)| kind)
            .collect();
        assert_eq!(types, ["Accepted", "example.com/Other", "ResolvedRefs"]);
    }
}

/// Two data planes whose Gateways are both parents of a route each write its status as it
/// is: neither finds the other's write moved its own, so they settle.
#[test]
fn two_data_planes_writing_a_routes_status_in_turn_settle() {
    let other = Object {
        kind: "Gateway",
        namespace: "edge".to_owned(),
        name: "other".to_owned(),
    };
    let of_web = wanted_route(2);
    let mut of_other = wanted_route(2);
    of_other.parents[0].name = "other".to_owned();
    let by_web = route(
        None,
        "shop",
        &[web()],
        Some(&of_web),
        nothing_gone(),
        at(50),
    );
    let by_other = route(
        Some(&by_web),
        "shop",
        std::slice::from_ref(&other),
        Some(&of_other),
        nothing_gone(),
        at(51),
    );
    let again = route(
        Some(&by_other),
        "shop",
        &[web()],
        Some(&of_web),
        nothing_gone(),
        at(52),
    );
    assert_eq!(again, by_other, "the first wrote it again");
    let again = route(
        Some(&again),
        "shop",
        &[other],
        Some(&of_other),
        nothing_gone(),
        at(53),
    );
    assert_eq!(again, by_other, "the second wrote it again");
}

/// A parent of ours the status does not hold yet goes after the rest, one it holds staying
/// in its place.
#[test]
fn a_routes_new_parent_of_ours_goes_after_the_rest() {
    let set = Object {
        kind: "ListenerSet",
        namespace: "shop".to_owned(),
        name: "team".to_owned(),
    };
    let theirs = parent("example.com/other", Some("edge"), "web");
    let live = HTTPRouteStatus {
        parents: vec![
            parent(GATEWAY_CONTROLLER, Some("edge"), "web"),
            theirs.clone(),
        ],
    };
    let mut wanted = wanted_route(2);
    let mut of_set = wanted.parents[0].clone();
    of_set.kind = "ListenerSet";
    of_set.namespace = None;
    of_set.name = "team".to_owned();
    wanted.parents.insert(0, of_set);
    let status = route(
        Some(&live),
        "shop",
        &[web(), set],
        Some(&wanted),
        nothing_gone(),
        at(50),
    );
    let names: Vec<(&str, &str)> = status
        .parents
        .iter()
        .map(|p| (p.controller_name.as_str(), p.parent_ref.name.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            (GATEWAY_CONTROLLER, "web"),
            ("example.com/other", "web"),
            (GATEWAY_CONTROLLER, "team"),
        ]
    );
    assert_eq!(status.parents[1], theirs);
    assert_eq!(
        status.parents[0].conditions[0].last_transition_time,
        Time(at(10)),
        "the Gateway's taken for a new parent"
    );
}

/// A ListenerSet's status is of its own listeners, its `Programmed` the config's while one
/// is served, and each listener's as a Gateway's; one the Gateway does not take says so in
/// both.
#[test]
fn a_listener_sets_status_is_of_its_own_listeners() {
    let pod = IpAddr::from([10, 0, 0, 1]);
    let running = Pods::from([(
        pod,
        Pod {
            runs: Some(4),
            ..Pod::default()
        },
    )]);
    let programmed = Programmed::of(4, &running, Some(&[pod]), false);
    let set = Object {
        kind: "ListenerSet",
        namespace: "shop".to_owned(),
        name: "team".to_owned(),
    };
    let wanted = translate::ListenerSetStatus {
        set: set.clone(),
        generation: 2,
        conditions: vec![said("Accepted", true, "Accepted")],
        programmable: Ok(()),
        listeners: vec![wanted_gateway().listeners[0].clone()],
    };
    let status = listener_set(None, &wanted, &programmed, at(50));
    let types: Vec<(&str, &str)> = status
        .conditions
        .iter()
        .flatten()
        .map(|c| (c.type_.as_str(), c.status.as_str()))
        .collect();
    assert_eq!(types, [("Accepted", "True"), ("Programmed", "True")]);
    let listeners = status.listeners.unwrap();
    assert_eq!(listeners.len(), 1);
    assert_eq!(listeners[0].attached_routes, 2);
    assert!(
        listeners[0]
            .conditions
            .iter()
            .any(|c| c.type_ == "Programmed" && c.status == "True")
    );
    assert!(
        listeners[0]
            .conditions
            .iter()
            .all(|c| c.observed_generation == Some(2))
    );
    let refused = translate::ListenerSetStatus {
        conditions: vec![said("Accepted", false, "NotAllowed")],
        programmable: Err(said("Programmed", false, "NotAllowed")),
        listeners: Vec::new(),
        ..wanted
    };
    let status = listener_set(None, &refused, &programmed, at(50));
    let reasons: Vec<(&str, &str)> = status
        .conditions
        .iter()
        .flatten()
        .map(|c| (c.type_.as_str(), c.reason.as_str()))
        .collect();
    assert_eq!(
        reasons,
        [("Accepted", "NotAllowed"), ("Programmed", "NotAllowed")]
    );
}

/// A route's parent that is a ListenerSet naming the data plane's Gateway is written of that
/// kind, and is this controller's as the Gateway is.
#[test]
fn a_routes_parent_of_a_listener_set_is_ours_and_said_of_its_kind() {
    let set = Object {
        kind: "ListenerSet",
        namespace: "shop".to_owned(),
        name: "team".to_owned(),
    };
    let mut wanted = wanted_route(2);
    wanted.parents[0].kind = "ListenerSet";
    wanted.parents[0].namespace = None;
    wanted.parents[0].name = "team".to_owned();
    let status = route(
        None,
        "shop",
        &[web(), set.clone()],
        Some(&wanted),
        nothing_gone(),
        at(50),
    );
    let ours = &status.parents[0].parent_ref;
    assert_eq!(
        (ours.kind.as_deref(), ours.name.as_str()),
        (Some("ListenerSet"), "team")
    );
    // Written again, it is taken for the same parent, and no other added.
    let again = route(
        Some(&status),
        "shop",
        &[web(), set],
        Some(&wanted),
        nothing_gone(),
        at(60),
    );
    assert_eq!(again.parents.len(), 1);
    assert_eq!(
        again.parents[0].conditions[0].last_transition_time,
        Time(at(50))
    );
}

#[test]
fn a_parent_of_the_routes_own_namespace_is_the_same_written_either_way() {
    // A route of the Gateway's own namespace whose status names it with no namespace, twice,
    // and whose parentRef now names it with its namespace.
    let live = HTTPRouteStatus {
        parents: vec![
            parent(GATEWAY_CONTROLLER, None, "web"),
            parent(GATEWAY_CONTROLLER, None, "web"),
        ],
    };
    let wanted = wanted_route(2);
    let status = route(
        Some(&live),
        "edge",
        &[web()],
        Some(&wanted),
        nothing_gone(),
        at(50),
    );
    assert_eq!(status.parents.len(), 1);
    assert_eq!(
        status.parents[0].conditions[0].last_transition_time,
        Time(at(10)),
        "taken for another parent"
    );
}

#[test]
fn a_routes_parents_are_as_many_as_its_status_holds() {
    let live = HTTPRouteStatus {
        parents: (0..MOST_PARENTS)
            .map(|n| parent("example.com/other", Some("edge"), &format!("gateway-{n}")))
            .collect(),
    };
    let status = route(
        Some(&live),
        "shop",
        &[web()],
        Some(&wanted_route(2)),
        nothing_gone(),
        at(50),
    );
    assert_eq!(status.parents.len(), MOST_PARENTS);
    assert!(
        status
            .parents
            .iter()
            .all(|p| p.controller_name == "example.com/other")
    );
}

#[test]
fn an_address_is_an_ip_address_or_else_a_host_name() {
    let said = addresses(&[
        crate::status::address("192.0.2.10"),
        crate::status::address("2001:db8::1"),
        crate::status::address("lb.example.com"),
        IngressLoadBalancerIngress::default(),
    ]);
    let said: Vec<(Option<&str>, &str)> = said
        .iter()
        .map(|address| (address.r#type.as_deref(), address.value.as_str()))
        .collect();
    assert_eq!(
        said,
        [
            (Some("IPAddress"), "192.0.2.10"),
            (Some("IPAddress"), "2001:db8::1"),
            (Some("Hostname"), "lb.example.com"),
        ]
    );
}

#[test]
fn programmed_once_every_ready_pod_runs_the_generation_and_false_once_overdue_or_refused() {
    let pod = |last: u8| IpAddr::from([10, 0, 0, last]);
    let running = |generation: i64| Pod {
        runs: Some(generation),
        ..Pod::default()
    };
    let said = |p: &Programmed| (p.status, p.reason, p.message.clone());
    let pods = Pods::from([(pod(1), running(4)), (pod(2), running(3))]);
    let ready = [pod(1), pod(2)];
    assert_eq!(
        said(&Programmed::of(4, &pods, Some(&ready), false)),
        (
            "Unknown",
            "Pending",
            "1 of 2 data plane pods run generation 4".to_owned()
        )
    );
    assert_eq!(
        said(&Programmed::of(4, &pods, Some(&ready), true)).0,
        "False",
        "overdue"
    );
    assert_eq!(
        said(&Programmed::of(4, &pods, Some(&ready[..1]), false)).0,
        "True"
    );
    assert_eq!(
        said(&Programmed::of(4, &pods, Some(&ready[..1]), false)).1,
        "Programmed"
    );
    // A ready pod no replica reports runs nothing; without the ready pods known, those
    // reported are taken.
    assert_eq!(
        said(&Programmed::of(4, &pods, Some(&[pod(1), pod(9)]), false)).2,
        "1 of 2 data plane pods run generation 4"
    );
    let all = Pods::from([(pod(1), running(4)), (pod(2), running(4))]);
    assert_eq!(said(&Programmed::of(4, &all, None, false)).0, "True");
    assert_eq!(
        said(&Programmed::of(4, &Pods::new(), Some(&[]), true)),
        (
            "False",
            "Pending",
            "0 of 0 data plane pods run generation 4".to_owned()
        ),
        "no pod at all is not programmed"
    );
    // A ready pod that refused the latest config makes it invalid; one not ready, nothing.
    let refusing = Pods::from([
        (pod(1), running(4)),
        (
            pod(2),
            Pod {
                runs: Some(3),
                refused: Some("an unknown field".to_owned()),
                ..Pod::default()
            },
        ),
    ]);
    assert_eq!(
        said(&Programmed::of(4, &refusing, Some(&ready), false)),
        (
            "False",
            "Invalid",
            "data plane 10.0.0.2 refused the config: an unknown field".to_owned()
        )
    );
    assert_eq!(
        said(&Programmed::of(4, &refusing, Some(&ready[..1]), false)).0,
        "True"
    );
}

/// A policy's ancestor as status holds it, `namespace`/`name` by `controller`.
fn ancestor(
    controller: &str,
    namespace: Option<&str>,
    name: &str,
) -> BackendTLSPolicyStatusAncestors {
    BackendTLSPolicyStatusAncestors {
        ancestor_ref: BackendTLSPolicyStatusAncestorsAncestorRef {
            group: Some(GROUP.to_owned()),
            kind: Some("Gateway".to_owned()),
            name: name.to_owned(),
            namespace: namespace.map(str::to_owned),
            port: None,
            section_name: None,
        },
        conditions: vec![condition("Accepted", "True", "Accepted", 1, 10)],
        controller_name: controller.to_owned(),
    }
}

/// What translation says of the policy `shop/tls`.
fn wanted_policy(generation: i64) -> translate::PolicyStatus {
    translate::PolicyStatus {
        policy: Object {
            kind: "BackendTLSPolicy",
            namespace: "shop".to_owned(),
            name: "tls".to_owned(),
        },
        generation,
        conditions: vec![
            said("Accepted", true, "Accepted"),
            said("ResolvedRefs", true, "ResolvedRefs"),
        ],
    }
}

#[test]
fn a_policys_ancestor_of_ours_is_written_in_its_place_beside_every_other_kept_whole() {
    let theirs = ancestor("example.com/other", Some("edge"), "web");
    let another_plane = ancestor(GATEWAY_CONTROLLER, Some("edge"), "other");
    let mut ours = ancestor(GATEWAY_CONTROLLER, Some("edge"), "web");
    ours.conditions
        .push(condition("Example", "True", "Example", 1, 10));
    let live = BackendTLSPolicyStatus {
        ancestors: vec![theirs.clone(), ours, another_plane.clone()],
    };
    let status = policy(
        Some(&live),
        "shop",
        &[(&web(), Some(&wanted_policy(2)))],
        nothing_gone(),
        at(50),
    );
    assert_eq!(status.ancestors.len(), 3);
    assert_eq!(status.ancestors[0], theirs, "another controller's changed");
    assert_eq!(
        status.ancestors[2], another_plane,
        "another data plane's changed or moved"
    );
    let ours = &status.ancestors[1];
    assert_eq!(ours.controller_name, GATEWAY_CONTROLLER);
    assert_eq!(
        (
            ours.ancestor_ref.namespace.as_deref(),
            ours.ancestor_ref.name.as_str()
        ),
        (Some("edge"), "web")
    );
    assert_eq!(
        seen(&ours.conditions),
        [
            ("Accepted".to_owned(), "True".to_owned(), 10),
            ("Example".to_owned(), "True".to_owned(), 10),
            ("ResolvedRefs".to_owned(), "True".to_owned(), 50),
        ]
    );
    assert_eq!(ours.conditions[0].observed_generation, Some(2));
    // A policy no route of the Gateway reaches has no ancestor of ours, the rest kept.
    let gone = policy(
        Some(&live),
        "shop",
        &[(&web(), None)],
        nothing_gone(),
        at(60),
    );
    assert_eq!(gone.ancestors, [theirs, another_plane]);
}

#[test]
fn a_policys_ancestor_of_ours_is_added_after_the_rest_where_its_status_has_room() {
    let others = |n: usize| BackendTLSPolicyStatus {
        ancestors: (0..n)
            .map(|n| ancestor("example.com/other", Some("edge"), &format!("gateway-{n}")))
            .collect(),
    };
    let roomy = others(MOST_ANCESTORS - 1);
    let status = policy(
        Some(&roomy),
        "shop",
        &[(&web(), Some(&wanted_policy(2)))],
        nothing_gone(),
        at(50),
    );
    assert_eq!(status.ancestors.len(), MOST_ANCESTORS);
    assert_eq!(status.ancestors[..MOST_ANCESTORS - 1], roomy.ancestors[..]);
    assert_eq!(
        status.ancestors[MOST_ANCESTORS - 1].controller_name,
        GATEWAY_CONTROLLER
    );
    let full = others(MOST_ANCESTORS);
    let status = policy(
        Some(&full),
        "shop",
        &[(&web(), Some(&wanted_policy(2)))],
        nothing_gone(),
        at(50),
    );
    assert_eq!(status, full);
    assert_eq!(
        policy(
            None,
            "shop",
            &[(&web(), Some(&wanted_policy(2)))],
            nothing_gone(),
            at(50)
        )
        .ancestors
        .len(),
        1
    );
}

#[test]
fn a_policys_ancestor_of_its_own_namespace_is_ours_written_either_way_and_once() {
    // A policy of the Gateway's own namespace whose status names it with no group, kind or
    // namespace, and names it twice.
    let mut bare = ancestor(GATEWAY_CONTROLLER, None, "web");
    bare.ancestor_ref.group = None;
    bare.ancestor_ref.kind = None;
    let live = BackendTLSPolicyStatus {
        ancestors: vec![bare.clone(), bare],
    };
    let status = policy(
        Some(&live),
        "edge",
        &[(&web(), Some(&wanted_policy(2)))],
        nothing_gone(),
        at(50),
    );
    assert_eq!(status.ancestors.len(), 1);
    let ours = &status.ancestors[0];
    assert_eq!(
        ours.conditions[0].last_transition_time,
        Time(at(10)),
        "taken for another ancestor"
    );
    assert_eq!(ours.ancestor_ref.group.as_deref(), Some(GROUP));
    assert_eq!(ours.ancestor_ref.namespace.as_deref(), Some("edge"));
    // Of another namespace, the same bare ancestor is not ours.
    let elsewhere = policy(
        Some(&live),
        "shop",
        &[(&web(), None)],
        nothing_gone(),
        at(50),
    );
    assert_eq!(elsewhere, live);
}

/// Two data planes whose Gateways a policy's status holds each write it as it is: neither
/// finds the other's write moved its own, so they settle.
#[test]
fn two_data_planes_writing_a_policys_status_in_turn_settle() {
    let other = Object {
        kind: "Gateway",
        namespace: "edge".to_owned(),
        name: "other".to_owned(),
    };
    let wanted = wanted_policy(2);
    let by_web = policy(
        None,
        "shop",
        &[(&web(), Some(&wanted))],
        nothing_gone(),
        at(50),
    );
    let by_other = policy(
        Some(&by_web),
        "shop",
        &[(&other, Some(&wanted))],
        nothing_gone(),
        at(51),
    );
    let again = policy(
        Some(&by_other),
        "shop",
        &[(&web(), Some(&wanted))],
        nothing_gone(),
        at(52),
    );
    assert_eq!(again, by_other, "the first wrote it again");
    let again = policy(
        Some(&again),
        "shop",
        &[(&other, Some(&wanted))],
        nothing_gone(),
        at(53),
    );
    assert_eq!(again, by_other, "the second wrote it again");
}

/// An Ingress `shop/name` as an ancestor of `controller`'s, its one condition `Accepted`.
fn ingress_ancestor(controller: &str, name: &str) -> BackendTLSPolicyStatusAncestors {
    let mut ancestor = ancestor(controller, Some("shop"), name);
    ancestor.ancestor_ref.group = Some(INGRESS_GROUP.to_owned());
    ancestor.ancestor_ref.kind = Some("Ingress".to_owned());
    ancestor
}

/// The Ingress `shop/name`.
fn ingress_object(name: &str) -> Object {
    Object {
        kind: "Ingress",
        namespace: "shop".to_owned(),
        name: name.to_owned(),
    }
}

/// A RateLimitPolicy's Ingress ancestor of ours is written of Ingress's group, its
/// `Accepted` alone; one of ours of an Ingress of the policy's namespace that is not there
/// is taken away, and one of an Ingress there that the policy no longer reaches; another
/// controller's of an Ingress gone, and ours of another control plane's Gateway, are kept.
#[test]
fn a_rate_limit_policys_ingress_ancestors_are_written_and_ones_gone_taken_away() {
    let theirs_gone = ingress_ancestor("example.com/other", "gone");
    let another_plane = ancestor(GATEWAY_CONTROLLER, Some("edge"), "other");
    let live = BackendTLSPolicyStatus {
        ancestors: vec![
            ingress_ancestor(GATEWAY_CONTROLLER, "gone"),
            theirs_gone.clone(),
            ingress_ancestor(GATEWAY_CONTROLLER, "left"),
            another_plane.clone(),
        ],
    };
    let accepted = [said("Accepted", true, "Accepted")];
    let reached = OfAncestor {
        generation: 3,
        conditions: &accepted,
    };
    let (web, left) = (ingress_object("web"), ingress_object("left"));
    let there = BTreeSet::from([web.clone(), left.clone()]);
    let status = policy_status(
        Some(&live),
        "shop",
        &[(&web, Some(reached)), (&left, None)],
        &LIMIT_ANCESTOR_TYPES,
        (nothing_gone(), Some(&there)),
        at(50),
    );
    assert_eq!(status.ancestors.len(), 3);
    assert_eq!(status.ancestors[0], theirs_gone, "another controller's");
    assert_eq!(
        status.ancestors[1], another_plane,
        "another control plane's"
    );
    let ours = &status.ancestors[2];
    let to = &ours.ancestor_ref;
    assert_eq!(
        (
            to.group.as_deref(),
            to.kind.as_deref(),
            to.namespace.as_deref(),
            to.name.as_str()
        ),
        (Some(INGRESS_GROUP), Some("Ingress"), Some("shop"), "web")
    );
    assert_eq!(
        seen(&ours.conditions),
        [("Accepted".to_owned(), "True".to_owned(), 50)]
    );
    assert_eq!(ours.conditions[0].observed_generation, Some(3));
}

/// A RateLimitPolicy's status, merged as a BackendTLSPolicy's, is written as the same JSON.
#[test]
fn a_rate_limit_policys_status_is_merged_as_it_is_written() {
    let status: RateLimitPolicyStatus = serde_json::from_value(serde_json::json!({
        "ancestors": [{
            "ancestorRef": { "group": "networking.k8s.io", "kind": "Ingress", "name": "web",
                             "namespace": "shop", "port": 80, "sectionName": "http" },
            "conditions": [{ "type": "Accepted", "status": "True", "reason": "Accepted",
                             "message": "", "observedGeneration": 2,
                             "lastTransitionTime": "2026-01-01T00:00:00Z" }],
            "controllerName": GATEWAY_CONTROLLER
        }]
    }))
    .unwrap();
    assert_eq!(
        serde_json::to_value(limits_as_tls(&status)).unwrap(),
        serde_json::to_value(&status).unwrap()
    );
}

/// An AuthPolicy's status, merged as a BackendTLSPolicy's, is written as the same JSON.
#[test]
fn an_auth_policys_status_is_merged_as_it_is_written() {
    let status: AuthPolicyStatus = serde_json::from_value(serde_json::json!({
        "ancestors": [{
            "ancestorRef": { "group": "gateway.networking.k8s.io", "kind": "Gateway",
                             "name": "web", "namespace": "edge", "port": 80,
                             "sectionName": "http" },
            "conditions": [{ "type": "Overridden", "status": "True", "reason": "Overridden",
                             "message": "replaced", "observedGeneration": 2,
                             "lastTransitionTime": "2026-01-01T00:00:00Z" }],
            "controllerName": GATEWAY_CONTROLLER
        }]
    }))
    .unwrap();
    assert_eq!(
        serde_json::to_value(auth_as_tls(&status)).unwrap(),
        serde_json::to_value(&status).unwrap()
    );
}

/// A RoutePolicy's status, merged as a BackendTLSPolicy's, is written as the same JSON.
#[test]
fn a_route_policys_status_is_merged_as_it_is_written() {
    let status: RoutePolicyStatus = serde_json::from_value(serde_json::json!({
        "ancestors": [{
            "ancestorRef": { "group": "gateway.networking.k8s.io", "kind": "Gateway",
                             "name": "web", "namespace": "edge", "port": 80,
                             "sectionName": "http" },
            "conditions": [{ "type": "Overridden", "status": "True", "reason": "Overridden",
                             "message": "replaced", "observedGeneration": 2,
                             "lastTransitionTime": "2026-01-01T00:00:00Z" }],
            "controllerName": GATEWAY_CONTROLLER
        }]
    }))
    .unwrap();
    assert_eq!(
        serde_json::to_value(route_as_tls(&status)).unwrap(),
        serde_json::to_value(&status).unwrap()
    );
}

/// An AccessPolicy's status, merged as a BackendTLSPolicy's, is written as the same JSON.
#[test]
fn an_access_policys_status_is_merged_as_it_is_written() {
    let status: AccessPolicyStatus = serde_json::from_value(serde_json::json!({
        "ancestors": [{
            "ancestorRef": { "group": "gateway.networking.k8s.io", "kind": "Gateway",
                             "name": "web", "namespace": "edge", "port": 80,
                             "sectionName": "http" },
            "conditions": [{ "type": "Overridden", "status": "True", "reason": "Overridden",
                             "message": "replaced", "observedGeneration": 2,
                             "lastTransitionTime": "2026-01-01T00:00:00Z" }],
            "controllerName": GATEWAY_CONTROLLER
        }]
    }))
    .unwrap();
    assert_eq!(
        serde_json::to_value(access_as_tls(&status)).unwrap(),
        serde_json::to_value(&status).unwrap()
    );
}

/// A TrafficPolicy's status, merged as a BackendTLSPolicy's, is written as the same JSON.
#[test]
fn a_traffic_policys_status_is_merged_as_it_is_written() {
    let status: TrafficPolicyStatus = serde_json::from_value(serde_json::json!({
        "ancestors": [{
            "ancestorRef": { "group": "gateway.networking.k8s.io", "kind": "Gateway",
                             "name": "web", "namespace": "edge", "port": 80,
                             "sectionName": "http" },
            "conditions": [{ "type": "Overridden", "status": "True", "reason": "Overridden",
                             "message": "replaced", "observedGeneration": 2,
                             "lastTransitionTime": "2026-01-01T00:00:00Z" }],
            "controllerName": GATEWAY_CONTROLLER
        }]
    }))
    .unwrap();
    assert_eq!(
        serde_json::to_value(traffic_as_tls(&status)).unwrap(),
        serde_json::to_value(&status).unwrap()
    );
}

/// An AuthPolicy's ancestor of ours keeps only the conditions its translation wants: an
/// `Overridden` once nothing replaces it, and a `ResolvedRefs` once it asks no token, are
/// taken away; another controller's condition type is kept.
#[test]
fn an_auth_policys_conditions_no_longer_wanted_are_taken_away() {
    let mut ours = ancestor(GATEWAY_CONTROLLER, Some("edge"), "web");
    ours.conditions = vec![
        condition("Accepted", "True", "Accepted", 1, 10),
        condition("ResolvedRefs", "True", "ResolvedRefs", 1, 10),
        condition("Overridden", "True", "Overridden", 1, 10),
        condition("example.com/Other", "True", "Other", 1, 10),
    ];
    let live = BackendTLSPolicyStatus {
        ancestors: vec![ours],
    };
    let accepted = [said("Accepted", true, "Accepted")];
    let reached = OfAncestor {
        generation: 2,
        conditions: &accepted,
    };
    let status = policy_status(
        Some(&live),
        "edge",
        &[(&web(), Some(reached))],
        &AUTH_ANCESTOR_TYPES,
        (nothing_gone(), None),
        at(50),
    );
    assert_eq!(
        seen(&status.ancestors[0].conditions),
        [
            ("Accepted".to_owned(), "True".to_owned(), 10),
            ("example.com/Other".to_owned(), "True".to_owned(), 10),
        ]
    );
}

/// The Gateways of `edge`, the namespace Gateways are followed in, that are there: `web`
/// and `api`.
fn web_and_api_there() -> Vec<Object> {
    let api = Object {
        name: "api".to_owned(),
        ..web()
    };
    vec![web(), api]
}

/// Of this controller's entries, that of a Gateway gone from a namespace Gateways are
/// followed in is taken away, whoever wrote it; that of a Gateway there, or of a namespace
/// not followed, which another control plane may serve, is kept whole, as is every other
/// controller's.
#[test]
fn a_routes_parent_of_ours_of_a_gateway_gone_is_taken_away_and_no_other() {
    let there = web_and_api_there();
    let gateways = Gateways {
        namespaces: &["edge".to_owned()],
        there: &there,
    };
    let gone = parent(GATEWAY_CONTROLLER, Some("edge"), "gone");
    let gone_unnamed = parent(GATEWAY_CONTROLLER, None, "gone");
    let theirs_gone = parent("example.com/other", Some("edge"), "gone");
    let another_plane = parent(GATEWAY_CONTROLLER, Some("edge"), "api");
    let elsewhere = parent(GATEWAY_CONTROLLER, Some("teams"), "web");
    let live = HTTPRouteStatus {
        parents: vec![
            gone,
            theirs_gone.clone(),
            another_plane.clone(),
            elsewhere.clone(),
        ],
    };
    let status = route(Some(&live), "shop", &[web()], None, gateways, at(50));
    assert_eq!(status.parents, [theirs_gone, another_plane, elsewhere]);
    // A parent of the route's own namespace, written without one, is of that namespace.
    let live = HTTPRouteStatus {
        parents: vec![gone_unnamed],
    };
    let of_edge = route(Some(&live), "edge", &[web()], None, gateways, at(50));
    assert!(of_edge.parents.is_empty(), "{of_edge:?}");
    let of_shop = route(Some(&live), "shop", &[web()], None, gateways, at(50));
    assert_eq!(of_shop.parents.len(), 1, "of a namespace not followed");
}

/// A policy's ancestor of each data plane's Gateway is written of that Gateway, in the
/// place of the first the status holds for it, one wanted of none taken away; this
/// controller's of a Gateway gone is taken away, and every other kept whole.
#[test]
fn a_policys_ancestors_are_one_of_each_gateway_and_none_of_a_gateway_gone() {
    let there = web_and_api_there();
    let gateways = Gateways {
        namespaces: &["edge".to_owned()],
        there: &there,
    };
    let api = Object {
        name: "api".to_owned(),
        ..web()
    };
    let theirs = ancestor("example.com/other", Some("edge"), "web");
    let gone = ancestor(GATEWAY_CONTROLLER, Some("edge"), "gone");
    let elsewhere = ancestor(GATEWAY_CONTROLLER, Some("teams"), "gone");
    let old_api = ancestor(GATEWAY_CONTROLLER, Some("edge"), "api");
    let old_web = ancestor(GATEWAY_CONTROLLER, Some("edge"), "web");
    let live = BackendTLSPolicyStatus {
        ancestors: vec![theirs.clone(), gone, old_api, elsewhere.clone(), old_web],
    };
    // Reached from web's routes, and no longer from api's.
    let wanted = wanted_policy(2);
    let status = policy(
        Some(&live),
        "shop",
        &[(&web(), Some(&wanted)), (&api, None)],
        gateways,
        at(50),
    );
    let names: Vec<(&str, &str)> = status
        .ancestors
        .iter()
        .map(|ancestor| {
            (
                ancestor
                    .ancestor_ref
                    .namespace
                    .as_deref()
                    .unwrap_or_default(),
                ancestor.ancestor_ref.name.as_str(),
            )
        })
        .collect();
    assert_eq!(names, [("edge", "web"), ("teams", "gone"), ("edge", "web")]);
    assert_eq!(status.ancestors[0], theirs);
    assert_eq!(status.ancestors[1], elsewhere);
    assert_eq!(status.ancestors[2].controller_name, GATEWAY_CONTROLLER);
    assert_eq!(
        status.ancestors[2].conditions[0].observed_generation,
        Some(2)
    );
    // Both reached, and none there before: one each, in the order of the data planes.
    let both = policy(
        None,
        "shop",
        &[(&web(), Some(&wanted)), (&api, Some(&wanted))],
        gateways,
        at(50),
    );
    let names: Vec<&str> = both
        .ancestors
        .iter()
        .map(|ancestor| ancestor.ancestor_ref.name.as_str())
        .collect();
    assert_eq!(names, ["web", "api"]);
}
