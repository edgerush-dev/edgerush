//! Configs the tests serve.

use super::*;

/// A config for `upstream` whose `web` listener is `https`, for `a.test`, with `http3`.
pub(super) fn h3_config(
    upstream: SocketAddr,
    http3: edgerush_config::Http3,
) -> edgerush_config::Config {
    let mut config = everything_config(upstream);
    secured(
        &mut config,
        vec![crate::tls::testing::certificate(&["a.test"])],
        None,
    );
    config.listeners.get_mut("web").unwrap().http3 = Some(http3);
    config
}

/// A `tcp` listener `db` whose one route goes to `backend`, with `extra` in the
/// listener's settings.
pub(super) fn tcp_to(backend: SocketAddr, extra: &str) -> String {
    format!(
        "listeners: {{ db: {{ address: \"127.0.0.1:0\", protocol: tcp, proxy_protocol: off{extra} }} }}\n\
             routes: []\n\
             tcp_routes: [{{ name: db, listeners: [db], backends: [{{ upstream: up, weight: 1 }}] }}]\n\
             upstreams: {{ up: {{ load_balancer: p2c, endpoints: {{ listed: [\"{backend}\"] }} }} }}\n"
    )
}

/// `config` with its upstream `up` following Service `up` of `shop` instead, and the data
/// plane's own Service `edgerush` of `edge`, whose slices say its zone (03 §6). Loopback,
/// where the tests' backends are, is allowed to it.
pub(super) fn discovering_up(config: &mut Config) {
    config.upstreams.get_mut("up").unwrap().endpoints =
        edgerush_config::Endpoints::Kubernetes("up.shop.svc.cluster.local:http".to_owned());
    config.data_plane.own_service = Some("edgerush.edge.svc.cluster.local".to_owned());
    config.data_plane.experimental_unrestricted_egress = Some(true);
}

/// Tells `proxy`, made of a config [`discovering_up`] changed, that it is in zone `a`, and
/// that Service `up`'s endpoints are `127.0.0.<n>:<port>` for each `n` of `near`, hinted
/// for zone `a`, and of `far`, hinted for `b`: one port, as a Service's endpoints share.
pub(super) fn zoned(proxy: &Proxy, port: u16, near: &[u8], far: &[u8]) {
    proxy.deny(
        crate::egress::Denied {
            own: vec!["10.9.0.1".parse().unwrap()],
            ..crate::egress::Denied::default()
        },
        |_, _, _| {},
    );
    let slice = |namespace: &str, service: &str, endpoints: Vec<String>| {
        let slice: k8s_openapi::api::discovery::v1::EndpointSlice = serde_saphyr::from_str(&format!(
            "metadata: {{ name: {service}-1, namespace: {namespace}, labels: {{ kubernetes.io/service-name: {service} }} }}\naddressType: IPv4\nports: [{{ name: http, port: {port} }}]\nendpoints: [{}]\n",
            endpoints.join(", ")
        ))
        .unwrap();
        (namespace.to_owned(), Some(Arc::from(vec![slice])))
    };
    let hinted = |host: u8, zone: &str| {
        format!(
            "{{ addresses: [127.0.0.{host}], zone: {zone}, hints: {{ forZones: [{{ name: {zone} }}] }} }}"
        )
    };
    let endpoints = near
        .iter()
        .map(|&host| hinted(host, "a"))
        .chain(far.iter().map(|&host| hinted(host, "b")))
        .collect();
    let own = vec!["{ addresses: [10.9.0.1], zone: a }".to_owned()];
    proxy
        .rediscover([
            slice("shop", "up", endpoints),
            slice("edge", "edgerush", own),
        ])
        .unwrap();
}

/// `everything_config`, its `web` listener trusting `trusted` and taking off the control
/// plane's default trusted-only headers from anyone else.
pub(super) fn forwarding_config(upstream: SocketAddr, trusted: &[&str]) -> Config {
    let mut config = everything_config(upstream);
    config.listeners.get_mut("web").unwrap().forwarding = Some(edgerush_config::Forwarding {
        trusted_proxies: trusted.iter().map(|range| (*range).to_owned()).collect(),
        trusted_only_headers: ["Forwarded", "X-Real-IP", "X-Forwarded-*"]
            .map(str::to_owned)
            .to_vec(),
    });
    config
}

/// The trust domain of the rate-limiting service's pods in the tests, their ControlPlane's.
pub(super) const TRUST_DOMAIN: &str = "edge.cluster.test";

/// The SPIFFE ID the rate-limiting service's pods share in the tests.
pub(super) const POD_ID: &str = "spiffe://edge.cluster.test/ns/edge/sa/edgerush-ratelimit-edge";

/// The SPIFFE ID of the data plane the pods serve in the tests, one of their ControlPlane's.
pub(super) const PLANE_ID: &str = "spiffe://edge.cluster.test/ns/edge/sa/edgerush-proxy-plane";

/// The SPIFFE ID of the controller that forms the pods in the tests.
pub(super) const CONTROLLER_ID: &str =
    "spiffe://edge.cluster.test/ns/edge/sa/edgerush-controller-edge";

/// Pods served with mutual TLS in the tests: their TLS, their certificate from an authority
/// carrying [`POD_ID`] for `127.0.0.1`, and how the controller dials them to form them, with
/// a certificate of its own carrying [`CONTROLLER_ID`].
pub(super) struct SecuredPods {
    pub(super) tls: edgerush_ratelimit_service::secure::PodTls,
    pub(super) forming: edgerush_ratelimit_service::cluster::link::Dial,
}

/// Pods served with mutual TLS, their certificates and the controller's issued by `authority`.
pub(super) fn secured_pods(authority: &edgerush_certificates::testing::Authority) -> SecuredPods {
    use edgerush_ratelimit_service::secure::{self, PodCredentials, PodTls};
    let tls = PodTls::new(&PodCredentials {
        certificate: authority.issue(&["127.0.0.1", POD_ID]),
        authorities: authority.pem(),
        trust_domain: TRUST_DOMAIN.to_owned(),
    })
    .unwrap();
    let shown = authority.issue(&["controller", CONTROLLER_ID]);
    let connector = secure::controller(&shown, &[authority.pem()], POD_ID).unwrap();
    SecuredPods {
        tls,
        forming: edgerush_ratelimit_service::cluster::link::Dial::Secured(
            tokio::sync::watch::channel(connector).1,
        ),
    }
}

/// `config` reaching its rate-limiting service's pods with mutual TLS: trusting
/// `authority`, checking each pod for `pod_id`, and showing `shown`.
pub(super) fn service_tls(
    mut config: edgerush_config::Config,
    authority: &str,
    pod_id: &str,
    shown: edgerush_config::Certificate,
) -> edgerush_config::Config {
    config.certificates.insert("plane".to_owned(), shown);
    let service = config
        .rate_limiting
        .as_mut()
        .and_then(|limiting| limiting.service.as_mut())
        .unwrap();
    service.tls = Some(edgerush_config::RateLimitServiceTls {
        authorities: vec![authority.to_owned()],
        pod_id: pod_id.to_owned(),
        certificate: "plane".to_owned(),
    });
    config
}

pub(super) fn trusting(
    server_name: &str,
    authority: &edgerush_config::Certificate,
) -> edgerush_config::UpstreamTls {
    edgerush_config::UpstreamTls {
        server_name: server_name.to_owned(),
        verified_names: Vec::new(),
        authorities: vec![authority.chain.clone()],
        well_known_authorities: None,
        client_certificate: None,
        resume_for_seconds: None,
    }
}

/// A retry for `statuses` and `grpc` statuses, `attempts` times, waiting `backoff_ms`
/// at first and at most.
pub(super) fn retrying(
    attempts: u32,
    statuses: &[u16],
    grpc: &[&str],
    backoff_ms: u64,
) -> edgerush_config::Retry {
    edgerush_config::Retry {
        attempts,
        http_statuses: statuses.to_vec(),
        grpc_statuses: grpc.iter().map(|&name| name.to_owned()).collect(),
        on_timeout: false,
        backoff_base_ms: backoff_ms,
        backoff_max_ms: backoff_ms,
    }
}

pub(super) fn every_second_by(probe: edgerush_config::Probe) -> edgerush_config::HealthCheck {
    edgerush_config::HealthCheck {
        interval_seconds: 1,
        timeout_seconds: 1,
        healthy_threshold: 1,
        unhealthy_threshold: 1,
        port: None,
        probe,
    }
}

pub(super) fn healthz() -> edgerush_config::Probe {
    edgerush_config::Probe::Http {
        path: "/healthz".to_owned(),
    }
}

/// A config of one listener that sends everything to `upstream`.
pub(super) fn everything_to(upstream: SocketAddr) -> Compiled {
    compile(&everything_config(upstream)).unwrap()
}

/// The same, with `web` speaking TLS and presenting `certificates`.
pub(super) fn everything_secured_to(
    upstream: SocketAddr,
    certificates: Vec<edgerush_config::Certificate>,
) -> Compiled {
    let mut config = everything_config(upstream);
    secured(&mut config, certificates, None);
    compile(&config).unwrap()
}

/// `config`'s `web` listener made `https`, presenting `certificates`, each named for its
/// place (`web0`, `web1`, ...), the first for a client that asks for no name (none, with
/// none), and validating clients as `client_validation` says.
pub(super) fn secured(
    config: &mut Config,
    certificates: Vec<edgerush_config::Certificate>,
    client_validation: Option<edgerush_config::ClientValidation>,
) {
    let mut names = Vec::new();
    for (at, certificate) in certificates.into_iter().enumerate() {
        let name = format!("web{at}");
        config.certificates.insert(name.clone(), certificate);
        names.push(name);
    }
    let web = config.listeners.get_mut("web").unwrap();
    web.protocol = edgerush_config::Protocol::Https;
    web.tls = Some(edgerush_config::Tls {
        without_sni: names.first().cloned().unwrap_or_else(|| "none".to_owned()),
        certificates: names
            .into_iter()
            .map(edgerush_config::ListenerCertificate::Carried)
            .collect(),
        refused: Vec::new(),
        client_validation,
        shared_by: Vec::new(),
    });
}

pub(super) fn everything_config(upstream: SocketAddr) -> Config {
    let yaml = format!(
        r#"
listeners:
  web: {{ address: "127.0.0.1:0", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: everything
    listeners: [web]
    hostnames:
      - {{ name: "*", falls_through: true }}
    rules:
      - matches:
          - path: {{ prefix: / }}
        forward: {{ backends: [{{ upstream: up, weight: 1 }}] }}
upstreams:
  up: {{ load_balancer: p2c, endpoints: {{ listed: ["{upstream}"] }} }}
"#
    );
    serde_saphyr::from_str(&yaml).unwrap()
}

/// `yaml` with its upstream `up` sent a PROXY header of `version`.
pub(super) fn sending(yaml: &str, version: &str) -> String {
    yaml.replace(
        "up: { load_balancer: p2c,",
        &format!("up: {{ proxy_protocol: {version}, load_balancer: p2c,"),
    )
}

/// A change a reload makes to a config.
pub(super) type Change = Box<dyn Fn(&mut Config)>;

/// What reloads do to a client's spent limit, by what they change of it (06 §2, #690): its
/// limit as first written, each reload after it is spent, and the status of the client's
/// next request after each.
pub(super) struct Reload {
    pub(super) what: &'static str,
    pub(super) before: &'static str,
    pub(super) steps: Vec<(Change, u16)>,
}

/// `config` with `limit`, as written, its only limit, and its first route's first rule under
/// it.
pub(super) fn under(config: &mut Config, limit: &str) {
    let limits: edgerush_config::Limits =
        serde_saphyr::from_str(&format!("limits:\n  - {limit}\n")).unwrap();
    config.routes[0].rules[0].rate_limits = vec![limits.limits[0].name.clone()];
    config.limits = Some(limits);
}

/// A reload to `limit`, as written.
fn to(limit: &'static str) -> Change {
    Box::new(move |config| under(config, limit))
}

/// Ten an hour for each client, a bucket of ten.
pub(super) const BUCKET_PER_CLIENT: &str =
    "{ name: per-client, key: client, model: { bucket: { rate: 10/h, burst: 10 } } }";
/// Ten in each hour's window for each client.
const FIXED: &str =
    "{ name: per-client, key: client, model: { fixed_window: { limit: 10, window: 1h } } }";

/// The reloads every mode is held to, of a client that spent ten of ten: its numbers changed
/// carry over what it used — lowered, still refused; the bucket doubled, ten more — and so
/// does a turn as a dry run, which refuses nothing while it lasts; its condition or name
/// changed starts afresh. With `windows`, a mode that runs them: a fixed window lowered,
/// still refused, and a bucket made a window, another model, afresh.
pub(super) fn reloads(windows: bool) -> Vec<Reload> {
    let mut reloads = vec![
        Reload {
            what: "its rate lowered",
            before: BUCKET_PER_CLIENT,
            steps: vec![(
                to(
                    "{ name: per-client, key: client, model: { bucket: { rate: 5/h, burst: 10 } } }",
                ),
                429,
            )],
        },
        Reload {
            what: "its bucket doubled",
            before: BUCKET_PER_CLIENT,
            steps: vec![(
                to(
                    "{ name: per-client, key: client, model: { bucket: { rate: 10/h, burst: 20 } } }",
                ),
                200,
            )],
        },
        Reload {
            what: "a turn as a dry run",
            before: BUCKET_PER_CLIENT,
            steps: vec![
                (
                    to(
                        "{ name: per-client, key: client, model: { bucket: { rate: 10/h, burst: 10 } }, dry_run: true }",
                    ),
                    200,
                ),
                (to(BUCKET_PER_CLIENT), 429),
            ],
        },
        Reload {
            what: "its condition",
            before: BUCKET_PER_CLIENT,
            steps: vec![(
                to(
                    "{ name: per-client, match: { methods: [GET] }, key: client, model: { bucket: { rate: 10/h, burst: 10 } } }",
                ),
                200,
            )],
        },
        Reload {
            what: "its name",
            before: BUCKET_PER_CLIENT,
            steps: vec![(
                to(
                    "{ name: per-client-2, key: client, model: { bucket: { rate: 10/h, burst: 10 } } }",
                ),
                200,
            )],
        },
    ];
    if windows {
        reloads.extend([
            Reload {
                what: "a fixed window's limit lowered",
                before: FIXED,
                steps: vec![(
                    to("{ name: per-client, key: client, model: { fixed_window: { limit: 5, window: 1h } } }"),
                    429,
                )],
            },
            Reload {
                what: "its model",
                before: BUCKET_PER_CLIENT,
                steps: vec![(to(FIXED), 200)],
            },
        ]);
    }
    reloads
}

/// A limit with no key, refusing as it says, and how a request it refuses is answered
/// (06 §2, #266): its limits, as written, the rule under every one of them, the requests
/// admitted before the first refusal, and that refusal's status, `Retry-After` in seconds
/// (either of two, its wait rounded either way) and the limit `RateLimit` names, if any.
pub(super) struct Keyless {
    pub(super) what: &'static str,
    pub(super) limits: &'static [&'static str],
    pub(super) admitted: usize,
    pub(super) status: u16,
    pub(super) after: [&'static str; 2],
    pub(super) named: Option<&'static str>,
}

/// Everyone's ten an hour refusing with 503: no `RateLimit`, as a 503 is no client's quota;
/// saying nothing, with 429 and `RateLimit` naming it; and beside a client's own five an
/// hour, both out of room, the one with no key answering, though the client's own waits
/// ten times longer.
pub(super) fn keyless() -> [Keyless; 3] {
    const CEILING: &str =
        "{ name: ceiling, key: none, status: 503, model: { bucket: { rate: 10/h, burst: 10 } } }";
    [
        Keyless {
            what: "a ceiling saying 503",
            limits: &[CEILING],
            admitted: 10,
            status: 503,
            after: ["360", "361"],
            named: None,
        },
        Keyless {
            what: "a ceiling saying nothing",
            limits: &["{ name: ceiling, key: none, model: { bucket: { rate: 10/h, burst: 10 } } }"],
            admitted: 10,
            status: 429,
            after: ["360", "361"],
            named: Some("ceiling"),
        },
        Keyless {
            what: "a ceiling and a client's own",
            limits: &[
                "{ name: ceiling, key: none, status: 503, model: { bucket: { rate: 10/h, burst: 5 } } }",
                "{ name: own, key: client, model: { bucket: { rate: 1/h, burst: 5 } } }",
            ],
            admitted: 5,
            status: 503,
            after: ["360", "361"],
            named: None,
        },
    ]
}

/// `config` with `case`'s limits, its first route's first rule under every one.
pub(super) fn under_keyless(config: &mut Config, case: &Keyless) {
    let written: String = case
        .limits
        .iter()
        .map(|limit| format!("  - {limit}\n"))
        .collect();
    let limits: edgerush_config::Limits =
        serde_saphyr::from_str(&format!("limits:\n{written}")).unwrap();
    config.routes[0].rules[0].rate_limits = limits
        .limits
        .iter()
        .map(|limit| limit.name.clone())
        .collect();
    config.limits = Some(limits);
}

/// Requests on `send` until one is refused, held to `case`: as many admitted before it —
/// or, where an ask may be given up and its request counted twice (06 §4), `loose`, one
/// fewer — and the refusal answered as `case` says; then a gRPC call, refused with
/// `RESOURCE_EXHAUSTED` for a 429, or for a 503 `UNAVAILABLE` saying in
/// `grpc-retry-pushback-ms` when to come back, which a retrying client waits out (gRFC A6).
pub(super) async fn held_as(
    mut send: ::h2::client::SendRequest<Bytes>,
    case: &Keyless,
    loose: bool,
) {
    let what = case.what;
    let mut admitted = 0;
    let refusal = loop {
        send = within(send.ready()).await.unwrap();
        let request = Request::get("http://example.test/")
            .version(Version::HTTP_2)
            .body(())
            .unwrap();
        let (response, _) = send.send_request(request, true).unwrap();
        let response = within(response).await.unwrap();
        if response.status() != StatusCode::OK {
            break response;
        }
        admitted += 1;
        assert!(admitted <= case.admitted, "{what}: none refused");
    };
    let least = if loose {
        case.admitted - 1
    } else {
        case.admitted
    };
    assert!(
        (least..=case.admitted).contains(&admitted),
        "{what}: {admitted} admitted"
    );
    assert_eq!(refusal.status().as_u16(), case.status, "{what}");
    let headers = refusal.headers();
    let after = headers["retry-after"].to_str().unwrap();
    assert!(case.after.contains(&after), "{what}: retry-after {after}");
    match case.named {
        Some(name) => assert_eq!(
            headers["ratelimit"],
            format!(r#""{name}";r=0;t={after}"#).as_str(),
            "{what}"
        ),
        None => assert!(headers.get("ratelimit").is_none(), "{what}: {headers:?}"),
    }
    send = within(send.ready()).await.unwrap();
    let (answer, _) = send.send_request(grpc_call("/", None), true).unwrap();
    let answer = within(answer).await.unwrap();
    let headers = answer.headers();
    assert!(headers.get("retry-after").is_none(), "{what}");
    assert!(headers.get("ratelimit").is_none(), "{what}");
    if case.status == 503 {
        assert_eq!(headers["grpc-status"], "14", "{what}: UNAVAILABLE");
        let pushback: u64 = headers["grpc-retry-pushback-ms"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(
            (359_000..=361_000).contains(&pushback),
            "{what}: pushback {pushback}"
        );
    } else {
        assert_eq!(headers["grpc-status"], "8", "{what}: RESOURCE_EXHAUSTED");
        assert!(headers.get("grpc-retry-pushback-ms").is_none(), "{what}");
    }
}
