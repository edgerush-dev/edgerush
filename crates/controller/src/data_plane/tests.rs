#![allow(
    clippy::unwrap_used,
    reason = "tests: a DataPlane that cannot be read is a broken test"
)]

use super::*;
use edgerush_config::{
    AccessLog, Forwarding, Http3, ListenerProxyProtocol, PathParameters, RequestId,
};
use edgerush_translate::{
    GatewayName, IpFamily, PlaneRateLimitMode, PlaneRateLimiting, PortSettings,
};

/// A DataPlane read from YAML, as the API server would give it.
fn data_plane(yaml: &str) -> DataPlane {
    serde_saphyr::from_str(yaml).unwrap()
}

/// `web` in `edge`, of ControlPlane `edge`, at `generation`, with `spec` and `status`.
fn web(generation: i64, spec: &str, status: &str) -> DataPlane {
    data_plane(&format!(
        "metadata: {{ name: web, namespace: edge, generation: {generation}, uid: u1, creationTimestamp: \"2026-11-12T10:00:00Z\" }}\nspec:\n  controlPlaneRef: {{ name: edge }}\n{spec}{status}"
    ))
}

/// A status of the operator's `Accepted`, `status` as of `generation`.
fn accepted(status: &str, generation: i64) -> String {
    format!(
        "status:\n  conditions:\n    - {{ type: Accepted, status: \"{status}\", reason: R, message: \"\", lastTransitionTime: \"2026-11-12T10:00:00Z\", observedGeneration: {generation} }}\n"
    )
}

fn own() -> Own {
    Own {
        control_plane: "edge".to_owned(),
        namespace: "edge".to_owned(),
        cluster_domain: "cluster.example".to_owned(),
        system_authorities: vec!["SYSTEM".to_owned()],
        sharing: None,
    }
}

const BOTH: &str = "  ingress: { httpPort: 8080, httpsPort: 8443, hostFallThrough: true, httpsRedirect: false, httpsRedirectMaxAge: 60 }\n  gateway:\n    listeners: [{ name: http, port: 80, protocol: HTTP }]\n    tls: { frontend: { default: {} } }\n  ipFamily: Dual\n";

#[test]
fn a_data_plane_serving_both_is_its_settings_field_by_field() {
    let plane = plane(&web(1, BOTH, ""), &own()).unwrap();
    // The stream knows its data plane by the ID the certificate written for it carries.
    let issuer = crate::issuing::Issuer {
        namespace: "edge".to_owned(),
        scope: crate::WatchScope::Parts(vec![edgerush_kubernetes::Scope::Cluster]),
        control_plane: "edge".to_owned(),
        cluster_domain: "cluster.example".to_owned(),
        authority: "edge-authority".to_owned(),
        kind: edgerush_certificates::authority::Kind::Made,
    };
    assert_eq!(
        plane.id.as_deref(),
        Some("spiffe://edge.cluster.example/ns/edge/sa/edgerush-proxy-web")
    );
    assert_eq!(
        plane.id,
        Some(issuer.data_plane_leaf("edge", "web").spiffe_id)
    );
    assert_eq!(plane.ingress_class.as_deref(), Some("edge.web"));
    assert_eq!(
        plane.gateway,
        Some(GatewayName {
            namespace: "edge".to_owned(),
            name: "web".to_owned()
        })
    );
    assert_eq!(plane.ip_family, IpFamily::Dual);
    assert_eq!(
        (plane.ingress_http_port, plane.ingress_https_port),
        (8080, 8443)
    );
    assert!(plane.ingress_hosts_fall_through);
    assert!(!plane.ingress_https_redirect);
    assert_eq!(plane.ingress_https_redirect_max_age, 60);
    assert_eq!(plane.cluster_domain, "cluster.example");
    assert_eq!(plane.system_authorities, ["SYSTEM"]);
    // What a DataPlane has no field for stays at its default (05 §3), but for the Service
    // of its own pods, its own Service.
    assert!(plane.backend_authorities.is_empty());
    assert_eq!(
        plane.data_plane,
        edgerush_config::DataPlane {
            own_service: Some("edgerush-proxy-web.edge.svc.cluster.example".to_owned()),
            ..edgerush_config::DataPlane::default()
        }
    );
    assert!(plane.ports.is_empty());
}

/// A DataPlane's settings say which DataPlane, and which generation of it, they are of: what
/// its `Served` says of (05 §1). They hold it too, as of that generation, as a snapshot
/// carries it (04 §2): what every write to it changes left out, its status, its
/// resourceVersion and its managedFields, so that a status written leaves them as they were.
#[test]
fn a_data_planes_settings_are_of_its_generation() {
    let of = settings(&web(3, BOTH, ""), &own()).unwrap();
    assert_eq!(
        of.data_plane,
        Some(crate::DataPlaneOf {
            namespace: "edge".to_owned(),
            name: "web".to_owned(),
            generation: 3,
            object: Arc::new(web(3, BOTH, "")),
        })
    );
    let mut written = web(3, BOTH, &accepted("True", 3));
    written.metadata.resource_version = Some("41".to_owned());
    written.metadata.managed_fields = Some(vec![Default::default()]);
    assert_eq!(settings(&written, &own()).unwrap(), of);
}

#[test]
fn a_data_plane_serves_only_the_apis_it_names() {
    let ingress = plane(
        &web(1, "  ingress: { httpPort: 80, httpsPort: 443 }\n", ""),
        &own(),
    )
    .unwrap();
    assert_eq!(ingress.ingress_class.as_deref(), Some("edge.web"));
    assert_eq!(ingress.gateway, None);
    // Of the defaults the CRD gives, as the API server would have written them.
    assert!(!ingress.ingress_hosts_fall_through);
    assert!(ingress.ingress_https_redirect);
    assert_eq!(ingress.ingress_https_redirect_max_age, 30);
    assert_eq!(ingress.ip_family, IpFamily::Ipv4);
    let gateway = plane(
        &web(
            1,
            "  gateway:\n    listeners: [{ name: http, port: 80, protocol: HTTP }]\n    tls: { frontend: { default: {} } }\n",
            "",
        ),
        &own(),
    )
    .unwrap();
    assert_eq!(gateway.ingress_class, None);
    assert!(gateway.gateway.is_some());
}

#[test]
fn each_ports_settings_are_its_listeners() {
    let plane = plane(
        &web(
            1,
            "  ingress: { httpPort: 80, httpsPort: 443 }\n  ports:\n    - port: 443\n      http3: { altSvcMaxAge: 600, forceRetry: true }\n      proxyProtocol: { senders: [10.0.0.0/16] }\n      forwarding: { trustedProxies: [10.1.0.0/16], trustedOnlyHeaders: [X-Real-IP] }\n      requestId: Pass\n      forwardClientCertificate: true\n      pathParameters: Ignore\n      accessLog: { type: File, path: /var/log/edge.log }\n      tunnelIdleSeconds: 120\n    - port: 53\n      accessLog: { type: Stdout }\n      sessionIdleSeconds: 30\n      sessionAnswers: 1\n      requestId: Generate\n",
            "",
        ),
        &own(),
    )
    .unwrap();
    assert_eq!(
        plane.ports.get(&443),
        Some(&PortSettings {
            http3: Some(Http3 {
                alt_svc_max_age: 600,
                force_retry: true
            }),
            proxy_protocol: Some(ListenerProxyProtocol::Senders(vec![
                "10.0.0.0/16".to_owned()
            ])),
            forwarding: Some(Forwarding {
                trusted_proxies: vec!["10.1.0.0/16".to_owned()],
                trusted_only_headers: vec!["X-Real-IP".to_owned()],
            }),
            request_id: Some(RequestId::Pass),
            forward_client_certificate: true,
            path_parameters: PathParameters::Ignore,
            access_log: Some(AccessLog::File("/var/log/edge.log".into())),
            tunnel_idle_seconds: Some(120),
            session_idle_seconds: None,
            session_answers: None,
        })
    );
    assert_eq!(
        plane.ports.get(&53),
        Some(&PortSettings {
            access_log: Some(AccessLog::Stdout),
            session_idle_seconds: Some(30),
            session_answers: Some(1),
            request_id: Some(RequestId::Generate),
            ..PortSettings::default()
        })
    );
    // HTTP/3 stated empty takes the data plane's own defaults.
    let defaults = super::plane(
        &web(
            1,
            "  ingress: { httpPort: 80, httpsPort: 443 }\n  ports: [{ port: 443, http3: {} }]\n",
            "",
        ),
        &own(),
    )
    .unwrap();
    let http3: Http3 = serde_saphyr::from_str("{}").unwrap();
    assert_eq!(defaults.ports[&443].http3, Some(http3));
}

#[test]
fn a_value_the_data_plane_cannot_take_is_said_by_its_field() {
    let unusable = |spec: &str| plane(&web(1, spec, ""), &own()).unwrap_err().to_string();
    let port = |settings: &str| {
        unusable(&format!(
            "  ingress: {{ httpPort: 80, httpsPort: 443 }}\n  ports: [{{ port: 443, {settings} }}]\n"
        ))
    };
    assert_eq!(
        port("requestId: Invent"),
        "DataPlane edge/web: ports[443].requestId: `Invent` is not Generate or Pass"
    );
    assert_eq!(
        port("accessLog: { type: Syslog }"),
        "DataPlane edge/web: ports[443].accessLog.type: `Syslog` is not Stdout or File"
    );
    assert_eq!(
        port("accessLog: { type: File }"),
        "DataPlane edge/web: ports[443].accessLog.path: a File needs one"
    );
    assert_eq!(
        port("tunnelIdleSeconds: -1"),
        "DataPlane edge/web: ports[443].tunnelIdleSeconds: -1 is out of range"
    );
    assert_eq!(
        port("http3: { altSvcMaxAge: 4294967296 }"),
        "DataPlane edge/web: ports[443].http3.altSvcMaxAge: 4294967296 is out of range"
    );
    assert_eq!(
        unusable("  ingress: { httpPort: 70000, httpsPort: 443 }\n"),
        "DataPlane edge/web: ingress.httpPort: 70000 is out of range"
    );
    assert_eq!(
        unusable("  ingress: { httpPort: 80, httpsPort: 443 }\n  ports: [{ port: 0 }]\n"),
        "DataPlane edge/web: ports[0].port: 0 is out of range"
    );
    assert_eq!(
        unusable("  ingress: { httpPort: 80, httpsPort: 443 }\n  ipFamily: IPv5\n"),
        "DataPlane edge/web: ipFamily: `IPv5` is not IPv4, IPv6 or Dual"
    );
}

/// A DataPlane's tracing is its plane's: its collector of its own namespace unless it says
/// another, named by itself unless it says a name, and its callers obeyed unless it says
/// otherwise. None, and the plane has none.
#[test]
fn a_data_planes_tracing_is_its_planes() {
    let of = |tracing: &str| {
        let spec = format!("  ingress: {{ httpPort: 80, httpsPort: 443 }}\n{tracing}");
        plane(&web(1, &spec, ""), &own())
            .map(|plane| plane.tracing.map(|tracing| *tracing))
            .map_err(|error| error.to_string())
    };
    let one = |numerator, denominator| Fraction {
        numerator,
        denominator,
    };
    assert_eq!(of(""), Ok(None));
    let collector = PlaneCollector {
        group: String::new(),
        kind: "Service".to_owned(),
        name: "otel".to_owned(),
        namespace: "edge".to_owned(),
        port: Some(4317),
        from: "edge".to_owned(),
    };
    assert_eq!(
        of(
            "  tracing: { provider: { backendRef: { name: otel, port: 4317 } }, samplingRate: { numerator: 5 } }\n"
        ),
        Ok(Some(PlaneTracing {
            collector: collector.clone(),
            service_name: "web.edge".to_owned(),
            sampling_rate: one(5, 100),
            parents: Parents::Obeyed(one(1, 1)),
        }))
    );
    assert_eq!(
        of(
            "  tracing: { provider: { backendRef: { name: otel, namespace: monitoring, port: 4317 } }, samplingRate: { numerator: 0, denominator: 1 }, serviceName: shop, parentBasedSampling: { samplingRate: { numerator: 1, denominator: 3 } } }\n"
        ),
        Ok(Some(PlaneTracing {
            collector: PlaneCollector {
                namespace: "monitoring".to_owned(),
                ..collector
            },
            service_name: "shop".to_owned(),
            sampling_rate: one(0, 1),
            parents: Parents::Obeyed(one(1, 3)),
        }))
    );
    let more = |more: &str| {
        of(&format!(
            "  tracing: {{ provider: {{ backendRef: {{ name: otel, port: 4317 }} }}, {more} }}\n"
        ))
    };
    let ignoring = more("samplingRate: { numerator: 1 }, parentBasedSampling: { mode: Disabled }");
    assert_eq!(ignoring.unwrap().unwrap().parents, Parents::Ignored);
    for (stated, why) in [
        (
            "samplingRate: { numerator: 101 }",
            "samplingRate: 101/100 is not a share",
        ),
        (
            "samplingRate: { numerator: -1 }",
            "samplingRate: -1/100 is not a share",
        ),
        (
            "samplingRate: { numerator: 0, denominator: 0 }",
            "samplingRate: 0/0 is not a share",
        ),
        (
            "samplingRate: { numerator: 1 }, parentBasedSampling: { samplingRate: { numerator: 2, denominator: 1 } }",
            "parentBasedSampling.samplingRate: 2/1 is not a share",
        ),
        (
            "samplingRate: { numerator: 1 }, parentBasedSampling: { mode: Perhaps }",
            "parentBasedSampling.mode: `Perhaps` is not Enabled or Disabled",
        ),
    ] {
        let said = format!("DataPlane edge/web: tracing.{why}");
        assert_eq!(more(stated), Err(said));
    }
}

/// A DataPlane's rate limiting is its plane's: its mode, the config's `off` for `Disabled`,
/// its bound on keys, and its global limits, each the limits file's own; none, and the plane
/// has none.
#[test]
fn a_data_planes_rate_limiting_is_its_planes() {
    let of = |rate_limiting: &str| {
        plane(
            &web(
                1,
                &format!(
                    "  ingress: {{ httpPort: 80, httpsPort: 443 }}
{rate_limiting}"
                ),
                "",
            ),
            &own(),
        )
        .unwrap()
        .rate_limiting
    };
    assert_eq!(of(""), None);
    assert_eq!(
        of("  rateLimiting: { mode: Disabled }
"),
        Some(PlaneRateLimiting {
            mode: PlaneRateLimitMode::Off,
            ..PlaneRateLimiting::default()
        })
    );
    let stated = of("  rateLimiting:
    mode: Local
    maxKeyBytes: 1048576
    global:
      - { name: per-client, key: Client, model: { bucket: { rate: 100/s, burst: 200 } } }
      - name: order-writes
        match: { methods: [POST, PUT], pathPrefix: /v1/orders/ }
        key: Client
        model: { fixedWindow: { limit: 1000, window: 1m } }
        dryRun: true
      - { name: hourly, key: Client, model: { rollingWindow: { limit: 100, window: 1h, slots: 60 } } }
      - { name: daily, match: { pathPrefix: /v1/ }, key: Client, model: { rollingWindow: { limit: 5000, window: 1d } } }
");
    let limits: edgerush_config::Limits = serde_saphyr::from_str(
        "limits:
  - { name: per-client, key: client, model: { bucket: { rate: 100/s, burst: 200 } } }
  - name: order-writes
    match: { methods: [POST, PUT], path_prefix: /v1/orders/ }
    key: client
    model: { fixed_window: { limit: 1000, window: 1m } }
    dry_run: true
  - { name: hourly, key: client, model: { rolling_window: { limit: 100, window: 1h, slots: 60 } } }
  - { name: daily, match: { path_prefix: /v1/ }, key: client, model: { rolling_window: { limit: 5000, window: 1d } } }
",
    )
    .unwrap();
    assert_eq!(
        stated,
        Some(PlaneRateLimiting {
            mode: PlaneRateLimitMode::Local,
            max_key_bytes: Some(1_048_576),
            global: limits.limits,
            ..PlaneRateLimiting::default()
        })
    );
}

/// A cap left out is stated all the same where keys are kept and the pods' memory limit is
/// declared: worked out from it and their workers as the proxy would from its cgroup
/// (06 §8), so that a proxy which cannot read its cgroup still runs the DataPlane's. With
/// no limit declared it stays left out, for each proxy to work out from the limit its cgroup
/// has, a LimitRange's perhaps, which the DataPlane does not say (#796).
#[test]
fn a_key_cap_left_out_is_worked_out_from_the_pods() {
    const MIB: u64 = 1024 * 1024;
    let cap = |resources: &str| {
        plane(
            &web(
                1,
                &format!(
                    "  ingress: {{ httpPort: 80, httpsPort: 443 }}
  rateLimiting: {{ mode: Local }}
{resources}"
                ),
                "",
            ),
            &own(),
        )
        .unwrap()
        .rate_limiting
        .unwrap()
        .max_key_bytes
    };
    assert_eq!(cap(""), None);
    assert_eq!(
        cap("  resources: { requests: { cpu: 4, memory: 512Mi } }\n"),
        None
    );
    // 512 MiB on 4 workers: a quarter.
    assert_eq!(
        cap("  resources: { requests: { cpu: 4 }, limits: { memory: 512Mi } }\n"),
        Some(128 * MIB)
    );
    // 16 GiB on 4: two thirds of what the workers' 5,120 MiB leave, as a quantity, as bytes
    // written as one, or as bytes written as an integer over 32 bits.
    for memory in ["16Gi", "\"17179869184\"", "17179869184"] {
        assert_eq!(
            cap(&format!(
                "  resources: {{ requests: {{ cpu: \"4\" }}, limits: {{ memory: {memory} }} }}\n"
            )),
            Some(11_264 * MIB * 2 / 3),
            "{memory}"
        );
    }
    // The same memory on 8 workers leaves the keys less: a quarter, more than two thirds
    // of what their 10,240 MiB leave.
    assert_eq!(
        cap("  resources: { requests: { cpu: 8 }, limits: { memory: 16Gi } }\n"),
        Some(4096 * MIB)
    );
}

/// What a DataPlane's rate limiting holds that its schema let through and the data plane
/// cannot take is said by its field, a limit by its name.
#[test]
fn a_rate_limiting_value_the_data_plane_cannot_take_is_said_by_its_field() {
    let unusable = |rate_limiting: &str| {
        plane(
            &web(
                1,
                &format!(
                    "  ingress: {{ httpPort: 80, httpsPort: 443 }}
  rateLimiting: {rate_limiting}
"
                ),
                "",
            ),
            &own(),
        )
        .unwrap_err()
        .to_string()
    };
    let limit = |limit: &str| {
        unusable(&format!(
            "{{ mode: Local, global: [{{ name: per-client, {limit} }}] }}"
        ))
    };
    assert_eq!(
        unusable("{ mode: Off }"),
        "DataPlane edge/web: rateLimiting.mode: `Off` is not Disabled, Local, Synchronous or Asynchronous"
    );
    // The modes that share counts, held to what their schema holds them to.
    assert_eq!(
        unusable("{ mode: Synchronous }"),
        "DataPlane edge/web: rateLimiting.synchronous: the Synchronous mode needs it"
    );
    assert_eq!(
        unusable(
            "{ mode: Synchronous, synchronous: { timeoutMs: 20, whenUnreachable: Retry, \
             healthCheck: { intervalMs: 100, timeoutMs: 1000, misses: 3 } } }"
        ),
        "DataPlane edge/web: rateLimiting.synchronous.whenUnreachable: `Retry` is not Allow, Deny or Local"
    );
    assert_eq!(
        unusable(
            "{ mode: Synchronous, synchronous: { timeoutMs: 20, whenUnreachable: Allow, \
             healthCheck: { intervalMs: 100, timeoutMs: 0, misses: 3 } } }"
        ),
        "DataPlane edge/web: rateLimiting.synchronous.healthCheck.timeoutMs: 0 is out of range"
    );
    assert_eq!(
        unusable("{ mode: Asynchronous, asynchronous: { cycleMs: 0 } }"),
        "DataPlane edge/web: rateLimiting.asynchronous.cycleMs: 0 is out of range"
    );
    assert_eq!(
        unusable("{ mode: Local, maxKeyBytes: 0 }"),
        "DataPlane edge/web: rateLimiting.maxKeyBytes: 0 is out of range"
    );
    assert_eq!(
        limit("key: Header, model: { bucket: { rate: 1/s, burst: 1 } }"),
        "DataPlane edge/web: rateLimiting.global[per-client].key: `Header` is not Client, None, \
         APIKey, User, Principal or Certificate"
    );
    assert_eq!(
        limit("key: Client, model: { bucket: { rate: 1/s, burst: 0 } }"),
        "DataPlane edge/web: rateLimiting.global[per-client].model.bucket.burst: 0 is out of range"
    );
    assert_eq!(
        limit("key: Client, model: { fixedWindow: { limit: -1, window: 1s } }"),
        "DataPlane edge/web: rateLimiting.global[per-client].model.fixedWindow.limit: -1 is out of range"
    );
    assert_eq!(
        limit("key: Client, model: { rollingWindow: { limit: 1, window: 1s, slots: 0 } }"),
        "DataPlane edge/web: rateLimiting.global[per-client].model.rollingWindow.slots: 0 is out of range"
    );
    for model in [
        "{}",
        "{ bucket: { rate: 1/s, burst: 1 }, fixedWindow: { limit: 1, window: 1s } }",
    ] {
        assert_eq!(
            limit(&format!("key: Client, model: {model}")),
            "DataPlane edge/web: rateLimiting.global[per-client].model: one of bucket, fixedWindow and rollingWindow is needed, and only one",
            "{model}"
        );
    }
}

#[test]
fn a_generation_is_acted_on_once_the_operator_accepted_it() {
    let spec = "  ingress: { httpPort: 80, httpsPort: 443 }\n";
    assert_eq!(
        verdict(&web(3, spec, &accepted("True", 3))),
        Verdict::Accepted
    );
    // An edit the operator has yet to look at.
    assert_eq!(
        verdict(&web(4, spec, &accepted("True", 3))),
        Verdict::Pending
    );
    assert_eq!(verdict(&web(4, spec, "")), Verdict::Pending);
    // One it refused, at this generation; one it refused before is not looked at yet.
    assert_eq!(
        verdict(&web(4, spec, &accepted("False", 4))),
        Verdict::Refused
    );
    assert_eq!(
        verdict(&web(4, spec, &accepted("False", 3))),
        Verdict::Pending
    );
    assert_eq!(
        verdict(&web(4, spec, &accepted("Unknown", 4))),
        Verdict::Pending
    );
}

/// What follows `data_planes` as they are, after `last`.
fn after(last: &Planes, data_planes: &[DataPlane]) -> Choice {
    let mut chooser = Chooser {
        last: last.clone(),
        ..Chooser::default()
    };
    chooser.next(data_planes, &own())
}

const WEB: &str = "DataPlane edge/web";
const API: &str = "DataPlane edge/api";

/// `api` in `edge`, of ControlPlane `edge`, made after `web`, at `generation`, with
/// `status`.
fn api(generation: i64, status: &str) -> DataPlane {
    data_plane(&format!(
        "metadata: {{ name: api, namespace: edge, generation: {generation}, uid: u2, creationTimestamp: \"2026-11-12T11:00:00Z\" }}\nspec:\n  controlPlaneRef: {{ name: edge }}\n  ingress: {{ httpPort: 80, httpsPort: 443 }}\n{status}"
    ))
}

#[test]
fn the_data_plane_served_is_the_last_generation_accepted() {
    let spec = |port: u16| format!("  ingress: {{ httpPort: {port}, httpsPort: 443 }}\n");
    let served = |port: u16, generation: i64| {
        let choice = after(
            &Planes::new(),
            &[web(generation, &spec(port), &accepted("True", generation))],
        );
        assert!(choice.waiting.is_empty(), "{choice:?}");
        choice.served[WEB].clone()
    };
    assert_eq!(served(80, 1).plane.ingress_http_port, 80);
    // An edit not yet accepted keeps the last, which is said as kept.
    let last = Planes::from([(WEB.to_owned(), served(80, 1))]);
    let kept = after(&last, &[web(2, &spec(8080), &accepted("True", 1))]);
    assert_eq!(
        kept,
        Choice {
            served: last.clone(),
            waiting: vec![Waiting::Pending(WEB.to_owned())],
        }
    );
    assert_eq!(
        kept.told(),
        [
            "DataPlane edge/web: the operator has yet to accept it; the DataPlane last accepted is served"
        ]
    );
    // With none before, as after a restart, it is waited on.
    let waited = after(&Planes::new(), &[web(2, &spec(8080), &accepted("True", 1))]);
    assert_eq!(
        waited,
        Choice {
            served: Planes::new(),
            waiting: vec![Waiting::Pending(WEB.to_owned())],
        }
    );
    assert_eq!(
        waited.told(),
        [
            "DataPlane edge/web: the operator has yet to accept it; it is not served until it is accepted"
        ]
    );
    // Once accepted, served.
    assert_eq!(
        after(&last, &[web(2, &spec(8080), &accepted("True", 2))]),
        Choice {
            served: Planes::from([(WEB.to_owned(), served(8080, 2))]),
            waiting: Vec::new(),
        }
    );
    // Refused, or gone, and it is not served.
    assert_eq!(
        after(&last, &[web(2, &spec(8080), &accepted("False", 2))]),
        Choice {
            served: Planes::new(),
            waiting: vec![Waiting::Refused(WEB.to_owned())],
        }
    );
    let none = after(&last, &[]);
    assert_eq!(
        none,
        Choice {
            served: Planes::new(),
            waiting: vec![Waiting::None],
        }
    );
    assert_eq!(
        none.told(),
        ["no DataPlane names this control plane; nothing is served until one is accepted"]
    );
    // Accepted, but of a value it cannot take: the last kept, and why said.
    let unusable = after(
        &last,
        &[web(
            2,
            "  ingress: { httpPort: 80, httpsPort: 443 }\n  ipFamily: IPv5\n",
            &accepted("True", 2),
        )],
    );
    assert_eq!(unusable.served, last);
    let [Waiting::Unusable(why)] = unusable.waiting.as_slice() else {
        panic!("not kept: {unusable:?}");
    };
    assert_eq!(why.data_plane, WEB);
    assert!(why.to_string().contains("ipFamily"), "{why}");
}

#[test]
fn only_a_data_plane_of_its_own_control_plane_is_served() {
    let other = data_plane(
        "metadata: { name: api, namespace: edge, generation: 1, uid: u2, creationTimestamp: \"2026-11-11T10:00:00Z\" }\nspec:\n  controlPlaneRef: { name: other }\n  ingress: { httpPort: 80, httpsPort: 443 }\nstatus:\n  conditions:\n    - { type: Accepted, status: \"True\", reason: R, message: \"\", lastTransitionTime: \"2026-11-12T10:00:00Z\", observedGeneration: 1 }\n",
    );
    assert_eq!(
        after(&Planes::new(), std::slice::from_ref(&other)),
        Choice {
            served: Planes::new(),
            waiting: vec![Waiting::None],
        }
    );
    let ours = web(
        1,
        "  ingress: { httpPort: 80, httpsPort: 443 }\n",
        &accepted("True", 1),
    );
    let choice = after(&Planes::new(), &[other, ours]);
    assert_eq!(choice.served.keys().collect::<Vec<_>>(), [WEB]);
    assert_eq!(
        choice.served[WEB].plane.ingress_class.as_deref(),
        Some("edge.web")
    );
}

/// Every DataPlane the operator accepted is served, each by its own last accepted
/// generation: one waiting on the operator, refused or gone changes nothing of another.
#[test]
fn every_data_plane_accepted_is_served_on_its_own() {
    let spec = "  ingress: { httpPort: 80, httpsPort: 443 }\n";
    let both = after(
        &Planes::new(),
        &[
            api(1, &accepted("True", 1)),
            web(1, spec, &accepted("True", 1)),
        ],
    );
    assert_eq!(both.served.keys().collect::<Vec<_>>(), [API, WEB]);
    assert!(both.waiting.is_empty(), "{both:?}");
    assert_eq!(
        both.served[API].plane.ingress_class.as_deref(),
        Some("edge.api")
    );
    assert_eq!(
        both.served[WEB].plane.ingress_class.as_deref(),
        Some("edge.web")
    );
    // An edit of one waiting on the operator keeps its last; the other is as it was.
    let edited = after(
        &both.served,
        &[
            api(2, &accepted("True", 1)),
            web(1, spec, &accepted("True", 1)),
        ],
    );
    assert_eq!(edited.served, both.served);
    assert_eq!(edited.waiting, [Waiting::Pending(API.to_owned())]);
    // One refused, or gone: the other served still. Said in the operator's order, the
    // oldest first.
    let refused = after(
        &both.served,
        &[
            api(2, &accepted("False", 2)),
            web(1, spec, &accepted("True", 1)),
        ],
    );
    assert_eq!(refused.served.keys().collect::<Vec<_>>(), [WEB]);
    assert_eq!(refused.served[WEB], both.served[WEB]);
    assert_eq!(refused.waiting, [Waiting::Refused(API.to_owned())]);
    let gone = after(&both.served, &[web(1, spec, &accepted("True", 1))]);
    assert_eq!(gone.served.keys().collect::<Vec<_>>(), [WEB]);
    assert!(gone.waiting.is_empty(), "{gone:?}");
    let both_waiting = after(&Planes::new(), &[api(1, ""), web(1, spec, "")]);
    assert_eq!(
        both_waiting.waiting,
        [
            Waiting::Pending(WEB.to_owned()),
            Waiting::Pending(API.to_owned())
        ]
    );
}

/// The classes kept are those a DataPlane naming this ControlPlane may still serve (04 §6):
/// each served one's, and that of each listed and not served, whose pods serve their last
/// config; not one served without `ingress`, nor another ControlPlane's.
#[test]
fn the_classes_kept_are_those_a_data_plane_may_still_serve() {
    let kept = |data_planes: &[DataPlane]| {
        let choice = after(&Planes::new(), data_planes);
        super::kept(data_planes, &choice.served, &own())
    };
    let classes = |names: &[&str]| -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    };
    let spec = "  ingress: { httpPort: 80, httpsPort: 443 }\n";
    // Served with `ingress`, waiting on the operator as after a restart, and refused.
    assert_eq!(
        kept(&[api(1, &accepted("True", 1)), web(1, spec, "")]),
        classes(&["edge.api", "edge.web"])
    );
    assert_eq!(
        kept(&[web(2, spec, &accepted("False", 2))]),
        classes(&["edge.web"])
    );
    // Served without `ingress`: no class of its own.
    let gateway_only = web(
        1,
        "  gateway:\n    listeners: [{ name: http, port: 80, protocol: HTTP }]\n    tls: { frontend: { default: {} } }\n",
        &accepted("True", 1),
    );
    assert_eq!(kept(&[gateway_only]), classes(&[]));
    // Another ControlPlane's, and none at all.
    let other = data_plane(
        "metadata: { name: api, namespace: edge, generation: 1, uid: u2 }\nspec:\n  controlPlaneRef: { name: other }\n  ingress: { httpPort: 80, httpsPort: 443 }\n",
    );
    assert_eq!(kept(&[other]), classes(&[]));
    assert_eq!(kept(&[]), classes(&[]));
}

#[test]
fn once_refused_nothing_is_kept_for_a_later_edit() {
    let spec = "  ingress: { httpPort: 80, httpsPort: 443 }\n";
    let mut chooser = Chooser::default();
    let first = chooser.next(&[web(1, spec, &accepted("True", 1))], &own());
    assert!(first.served.contains_key(WEB));
    assert_eq!(
        chooser.next(&[web(2, spec, &accepted("False", 2))], &own()),
        Choice {
            served: Planes::new(),
            waiting: vec![Waiting::Refused(WEB.to_owned())],
        }
    );
    // Refused, the last accepted is let go of: an edit the operator has yet to look at is
    // waited on, not served by what was refused before.
    assert_eq!(
        chooser.next(&[web(3, spec, &accepted("False", 2))], &own()),
        Choice {
            served: Planes::new(),
            waiting: vec![Waiting::Pending(WEB.to_owned())],
        }
    );
    assert!(chooser.last.is_empty());
}

/// `web-edge` in `shop`, as the operator generates it for Gateway `shop/web` of class
/// `edge` (05 §3), naming ControlPlane `edge` of namespace `controlPlaneNamespace`, at
/// generation 1, with `status`.
fn generated(control_plane_namespace: Option<&str>, status: &str) -> DataPlane {
    let namespace =
        control_plane_namespace.map_or_else(String::new, |ns| format!(", namespace: {ns}"));
    data_plane(&format!(
        "metadata: {{ name: web-edge, namespace: shop, generation: 1, uid: u3, creationTimestamp: \"2026-11-12T12:00:00Z\" }}\nspec:\n  controlPlaneRef: {{ name: edge{namespace} }}\n  gatewayRef: {{ name: web }}\n{status}"
    ))
}

const GENERATED: &str = "DataPlane shop/web-edge";

/// One generated for a Gateway of another namespace is served the Gateway it names, of its
/// namespace, known by its ServiceAccount there; and is never kept a class.
#[test]
fn a_generated_data_plane_is_served_the_gateway_it_names() {
    let data_planes = [generated(Some("edge"), &accepted("True", 1))];
    let choice = after(&Planes::new(), &data_planes);
    let settings = choice.served.get(GENERATED).unwrap();
    assert!(settings.generated);
    assert_eq!(
        settings.plane.gateway,
        Some(GatewayName {
            namespace: "shop".to_owned(),
            name: "web".to_owned()
        })
    );
    assert_eq!(
        settings.plane.id.as_deref(),
        Some("spiffe://edge.cluster.example/ns/shop/sa/edgerush-proxy-web-edge")
    );
    assert_eq!(settings.plane.ingress_class, None);
    assert_eq!(
        settings.service.as_ref().map(ProxyService::namespace),
        Some("shop")
    );
    assert!(super::kept(&data_planes, &choice.served, &own()).is_empty());
    // Waiting on the operator, it keeps no class either: it has none.
    let waiting = [generated(Some("edge"), "")];
    let choice = after(&Planes::new(), &waiting);
    assert_eq!(choice.waiting, [Waiting::Pending(GENERATED.to_owned())]);
    assert!(super::kept(&waiting, &choice.served, &own()).is_empty());
}

/// A DataPlane names this ControlPlane by its name and namespace: one of another namespace
/// naming no namespace names a ControlPlane of its own namespace, and one naming another
/// namespace another ControlPlane.
#[test]
fn a_data_plane_of_another_namespace_is_ours_only_naming_our_namespace() {
    assert!(names_us(&generated(Some("edge"), ""), &own()));
    assert!(!names_us(&generated(None, ""), &own()));
    assert!(!names_us(&generated(Some("blog"), ""), &own()));
    assert!(names_us(&web(1, "", ""), &own()));
    let elsewhere = data_plane(
        "metadata: { name: web, namespace: edge, generation: 1, uid: u4 }\nspec:\n  controlPlaneRef: { name: edge, namespace: blog }\n",
    );
    assert!(!names_us(&elsewhere, &own()));
    let choice = after(
        &Planes::new(),
        &[
            generated(None, &accepted("True", 1)),
            generated(Some("blog"), &accepted("True", 1)),
        ],
    );
    assert!(choice.served.is_empty());
    assert_eq!(choice.waiting, [Waiting::None]);
}

/// A DataPlane the operator has yet to look at is served as the leader's snapshot holds it
/// last accepted, where this replica has none of its own, as after a restart (04 §2); of
/// none, it is not served until it is accepted.
#[test]
fn one_waiting_on_the_operator_is_served_as_the_leader_accepted_it() {
    let pending = web(2, BOTH, &accepted("True", 1));
    let mut chooser = Chooser::default();
    assert!(
        chooser
            .next(std::slice::from_ref(&pending), &own())
            .served
            .is_empty()
    );
    let record = crate::snapshot::Record {
        accepted: Some(of_its_generation(&web(1, BOTH, ""))),
        ..crate::snapshot::Record::default()
    };
    let snapshot = Snapshot {
        count: 1,
        planes: BTreeMap::from([(WEB.to_owned(), record)]),
        keys: BTreeMap::new(),
    };
    chooser.leaders = leaders(Some(&snapshot), &own());
    let served = chooser.next(&[pending], &own()).served;
    assert_eq!(
        served.get(WEB),
        Some(&settings(&web(1, BOTH, ""), &own()).unwrap())
    );
    assert_eq!(leaders(None, &own()), Planes::new());
}

/// A DataPlane `web` of `edge`, accepted, of rate-limiting `rate_limiting`.
fn sharing_web(rate_limiting: &str) -> DataPlane {
    web(
        1,
        &format!(
            "  ingress: {{ httpPort: 80, httpsPort: 443 }}\n  rateLimiting: {rate_limiting}\n"
        ),
        &accepted("True", 1),
    )
}

const SYNCHRONOUS: &str = "{ mode: Synchronous, synchronous: { timeoutMs: 20, whenUnreachable: Local, healthCheck: { intervalMs: 100, timeoutMs: 1000, misses: 3 } } }";

/// The control plane's own, its ControlPlane declaring the service as `declared` says and
/// `web`'s Secrets holding `held`; with them its certificate.
fn sharing_own(declared: Option<bool>, held: Option<crate::issuing::Held>) -> Own {
    let planes = held
        .into_iter()
        .map(|held| (("edge".to_owned(), "web".to_owned()), held))
        .collect();
    Own {
        sharing: Some(Arc::new(Sharing { declared, planes })),
        ..own()
    }
}

/// `web`'s certificate, as the control plane's authority signs it, and its key secret.
fn held() -> crate::issuing::Held {
    use edgerush_certificates::authority::{Authority, Leaf};
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let authority = Authority::make("edge", now).unwrap();
    let identity = authority
        .issue(
            &Leaf {
                common_name: "edgerush-proxy-web".to_owned(),
                dns: Vec::new(),
                spiffe_id: "spiffe://edge.cluster.example/ns/edge/sa/edgerush-proxy-web".to_owned(),
            },
            now,
        )
        .unwrap();
    crate::issuing::Held {
        identity: Some(identity),
        key_secret: KeySecret::Held("0123456789abcdef0123456789abcdef".to_owned()),
    }
}

/// Where its ControlPlane declares the service, a DataPlane that shares counts is given it:
/// the ClusterIP Service it first asks, its key secret, and TLS to the pods by its own
/// certificate, checked for the pods' ID against its bundle (05 §2); and its config, made
/// of that, is one a data plane takes.
#[test]
fn a_data_plane_sharing_counts_is_given_its_control_planes_service() {
    let held = held();
    let identity = held.identity.clone().unwrap();
    let own = sharing_own(Some(true), Some(held));
    let plane = settings(&sharing_web(SYNCHRONOUS), &own).unwrap().plane;
    let limiting = plane.rate_limiting.clone().unwrap();
    assert_eq!(limiting.mode, PlaneRateLimitMode::Synchronous);
    assert_eq!(
        limiting.service,
        Some(RateLimitService {
            addresses: vec!["edgerush-ratelimit-edge.edge.svc.cluster.example:7000".to_owned()],
            cycle_ms: None,
            schedule_keys: None,
            tls: Some(RateLimitServiceTls {
                authorities: vec![identity.bundle.clone()],
                pod_id: "spiffe://edge.cluster.example/ns/edge/sa/edgerush-ratelimit-edge"
                    .to_owned(),
                certificate: "edge/edgerush-proxy-web-identity".to_owned(),
            }),
            key_secret: Some("0123456789abcdef0123456789abcdef".to_owned()),
        })
    );
    assert_eq!(
        limiting.synchronous,
        Some(RateLimitSynchronous {
            timeout_ms: 20,
            when_unreachable: WhenUnreachable::Local,
            timeouts_before_reconnect: Some(2),
            health_check: RateLimitHealthCheck {
                interval_ms: 100,
                timeout_ms: 1000,
                misses: 3,
            },
        })
    );
    assert_eq!(
        limiting.certificate,
        Some(Certificate {
            chain: identity.certificate.clone(),
            key: identity.key.clone(),
        })
    );
    // The config made of it holds the certificate its TLS names, and a data plane takes it.
    let translation =
        edgerush_translate::translate(&plane, &edgerush_translate::Cluster::default());
    let config = translation.config;
    assert_eq!(
        config.certificates.get("edge/edgerush-proxy-web-identity"),
        limiting.certificate.as_ref()
    );
    edgerush_config::compile(&config).unwrap();
    // The asynchronous mode's levers, as its DataPlane states them.
    let service = settings(
        &sharing_web("{ mode: Asynchronous, asynchronous: { cycleMs: 20, scheduleKeys: false } }"),
        &own,
    )
    .unwrap()
    .plane
    .rate_limiting
    .unwrap()
    .service
    .unwrap();
    assert_eq!(
        (service.cycle_ms, service.schedule_keys),
        (Some(20), Some(false))
    );
    assert!(service.tls.is_some() && service.key_secret.is_some());
}

/// A DataPlane of another mode is left as it is, whatever its ControlPlane declares.
#[test]
fn a_data_plane_of_local_mode_is_left_as_it_is_whatever_its_control_plane_declares() {
    for declared in [None, Some(false), Some(true)] {
        let limiting = settings(
            &sharing_web("{ mode: Local }"),
            &sharing_own(declared, None),
        )
        .unwrap()
        .plane
        .rate_limiting
        .unwrap();
        assert_eq!(limiting.mode, PlaneRateLimitMode::Local);
        assert_eq!(limiting.service, None);
    }
}

/// What it waits on is said, and the DataPlane last accepted is served meanwhile; of none,
/// it is not served until then.
#[test]
fn a_data_plane_sharing_counts_waits_on_what_its_service_needs() {
    let waits = |own: &Own| match settings(&sharing_web(SYNCHRONOUS), own) {
        Err(Unserved::Sharing(unshared)) => unshared.to_string(),
        other => panic!("{other:?}"),
    };
    let unsigned = Own {
        sharing: None,
        ..own()
    };
    assert_eq!(
        waits(&unsigned),
        "DataPlane edge/web: a mode that shares counts needs the control plane to sign certificates, which it does not here"
    );
    assert_eq!(
        waits(&sharing_own(None, Some(held()))),
        "DataPlane edge/web: whether its ControlPlane declares a rate-limiting service is not known yet"
    );
    // Never served as Local: one whose ControlPlane declares no service the operator
    // refuses (05 §1), and should it be accepted all the same, it waits.
    for rate_limiting in [SYNCHRONOUS, "{ mode: Asynchronous }"] {
        match settings(
            &sharing_web(rate_limiting),
            &sharing_own(Some(false), Some(held())),
        ) {
            Err(Unserved::Sharing(unshared)) => assert_eq!(
                unshared.to_string(),
                "DataPlane edge/web: its ControlPlane declares no rate-limiting service"
            ),
            other => panic!("{rate_limiting}: {other:?}"),
        }
    }
    assert_eq!(
        waits(&sharing_own(Some(true), None)),
        "DataPlane edge/web: its Secrets are not read yet"
    );
    let without = |identity: bool, key_secret: KeySecret| {
        let mut held = held();
        if !identity {
            held.identity = None;
        }
        held.key_secret = key_secret;
        waits(&sharing_own(Some(true), Some(held)))
    };
    assert_eq!(
        without(
            false,
            KeySecret::Held("0123456789abcdef0123456789abcdef".to_owned())
        ),
        "DataPlane edge/web: its certificate, Secret edge/edgerush-proxy-web-identity, is not written yet"
    );
    assert_eq!(
        without(true, KeySecret::Missing),
        "DataPlane edge/web: its key secret, Secret edge/edgerush-proxy-web-key-secret, is not made yet"
    );
    assert_eq!(
        without(true, KeySecret::Unreadable),
        "DataPlane edge/web: its key secret, Secret edge/edgerush-proxy-web-key-secret, holds no 32 hex digits under `key-secret`, and is never written again: delete it for one to be made afresh"
    );
    // Its last accepted served meanwhile; of none, nothing.
    let mut chooser = Chooser::default();
    let waiting = sharing_own(Some(true), None);
    let choice = chooser.next(&[sharing_web(SYNCHRONOUS)], &waiting);
    assert!(choice.served.is_empty());
    assert_eq!(
        choice.told(),
        ["DataPlane edge/web: its Secrets are not read yet; it is not served until then"]
    );
    let ready = sharing_own(Some(true), Some(held()));
    let served = chooser.next(&[sharing_web(SYNCHRONOUS)], &ready).served;
    assert_eq!(served.len(), 1);
    let choice = chooser.next(&[sharing_web(SYNCHRONOUS)], &waiting);
    assert_eq!(choice.served, served);
    assert_eq!(
        choice.told(),
        ["DataPlane edge/web: its Secrets are not read yet; the DataPlane last accepted is served"]
    );
}

#[test]
fn r33_a_foreign_data_plane_cannot_serve_a_local_ingress_class() {
    let mut other = generated(Some("edge"), &accepted("True", 1));
    other.spec.ingress = web(1, BOTH, "").spec.ingress;
    assert_eq!(plane(&other, &own()).unwrap_err().field, "ingress");
}
