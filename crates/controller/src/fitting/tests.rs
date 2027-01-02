use super::{Room, written};
use edgerush_config::{Config, MOST_REGEX_BYTES, PatternSizes, Route, compile};
use edgerush_control_stream::{MOST_CONFIG, Offer, Versions, offerable};
use edgerush_translate::{AcceptedPolicy, Cluster, Plane, Translation, translate_from};
use k8s_openapi::api::core::v1::Secret;
use std::collections::BTreeMap;

pub(super) fn plane() -> Plane {
    serde_saphyr::from_str(
        "ingress_class: edge
gateway: edge/web
cluster_domain: cluster.local
ingress_hosts_fall_through: false
ingress_https_redirect: false
ingress_https_redirect_max_age: 30",
    )
    .unwrap()
}

/// [`super::fitted`] where the patterns fit.
fn fitted(
    plane: &Plane,
    cluster: &Cluster,
    accepted: &[AcceptedPolicy],
    most: usize,
) -> Translation {
    let room = Room {
        config: most,
        regexes: MOST_REGEX_BYTES,
    };
    super::fitted(plane, cluster, accepted, room, &mut PatternSizes::default())
}

/// The Gateway `edge/web`, and the Service `web` of each namespace the tests' routes are of.
pub(super) fn cluster() -> Cluster {
    let mut cluster = Cluster::default();
    cluster.gateway_classes.push(
        serde_saphyr::from_str(
            "metadata: { name: edgerush }
spec: { controllerName: edgerush.dev/gateway-controller }",
        )
        .unwrap(),
    );
    cluster.gateways.push(
        serde_saphyr::from_str(
            "metadata: { name: web, namespace: edge }
spec:
  gatewayClassName: edgerush
  allowedListeners: { namespaces: { from: All } }
  listeners:
    - { name: http, port: 80, protocol: HTTP, allowedRoutes: { namespaces: { from: All } } }",
        )
        .unwrap(),
    );
    for namespace in ["big", "small", "tiny"] {
        cluster.services.push(
            serde_saphyr::from_str(&format!(
                "{{ metadata: {{ name: web, namespace: {namespace} }}, spec: {{ ports: [{{ port: 80 }}] }} }}"
            ))
            .unwrap(),
        );
    }
    cluster
}

/// The HTTPRoute `namespace/name`, created on day `day`, one of whose header matches is
/// `long` bytes, on the Gateway or, where it says, a ListenerSet of its namespace.
fn route(cluster: &mut Cluster, (namespace, name): (&str, &str), day: u8, long: usize, on: &str) {
    let value = "v".repeat(long.min(4000));
    let matches: String = (0..long.div_ceil(4000).max(1))
        .map(|at| {
            format!(
                "{{ path: {{ type: PathPrefix, value: /{at} }}, headers: [{{ name: a, value: {value} }}] }}, "
            )
        })
        .collect();
    cluster.http_routes.push(
        serde_saphyr::from_str(&format!(
            "metadata: {{ name: {name}, namespace: {namespace}, creationTimestamp: 2026-01-{day:02}T00:00:00Z }}
spec:
  parentRefs: [{{ {on} }}]
  hostnames: [{name}.{namespace}.example.com]
  rules: [{{ matches: [{matches}], backendRefs: [{{ name: web, port: 80 }}] }}]"
        ))
        .unwrap(),
    );
}

pub(super) const ON_THE_GATEWAY: &str = "name: web, namespace: edge";

/// The HTTPRoutes served in `config`.
fn served(config: &Config) -> Vec<&str> {
    config
        .routes
        .iter()
        .filter_map(|route| route.name.strip_prefix("httproute/"))
        .collect()
}

/// What `translation` says of the routes left out.
fn left_out(translation: &Translation) -> Vec<String> {
    translation
        .route_statuses
        .iter()
        .map(ToString::to_string)
        .filter(|said| said.contains("Accepted=False/ConfigTooLarge"))
        .collect()
}

/// A config that is too long loses the youngest routes of the namespace whose routes take
/// the most, as few as will do, each said so; every other namespace keeps all of its own,
/// younger ones included. One that fits, to the byte, loses nothing.
#[test]
fn the_namespace_that_takes_the_most_gives_way_its_youngest_first() {
    let mut cluster = cluster();
    route(&mut cluster, ("big", "third"), 3, 4000, ON_THE_GATEWAY);
    route(&mut cluster, ("big", "first"), 1, 4000, ON_THE_GATEWAY);
    route(&mut cluster, ("big", "second"), 2, 4000, ON_THE_GATEWAY);
    route(&mut cluster, ("small", "young"), 9, 4000, ON_THE_GATEWAY);
    let whole = translate_from(&plane(), &cluster, &[]);
    let bytes = written(&whole.config);
    assert_eq!(fitted(&plane(), &cluster, &[], bytes), whole);
    let translation = fitted(&plane(), &cluster, &[], bytes - 1);
    assert!(written(&translation.config) < bytes);
    assert_eq!(
        served(&translation.config),
        ["big/first/http", "big/second/http", "small/young/http"]
    );
    let said = left_out(&translation);
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("big/third"), "{said:?}");
    assert!(compile(&translation.config).is_ok());
}

/// Once the namespace that took the most takes no more than another, the two give way in
/// turn, and one that takes little is untouched until nothing else is left.
#[test]
fn a_namespace_gives_way_only_while_it_takes_the_most() {
    let mut cluster = cluster();
    for (day, name) in ["a", "b", "c"].into_iter().enumerate() {
        let day = u8::try_from(day).unwrap() + 1;
        route(&mut cluster, ("big", name), day, 40_000, ON_THE_GATEWAY);
        if day < 3 {
            route(&mut cluster, ("small", name), day, 30_000, ON_THE_GATEWAY);
        }
    }
    route(&mut cluster, ("tiny", "only"), 9, 1, ON_THE_GATEWAY);
    let whole = written(&translate_from(&plane(), &cluster, &[]).config);
    let kept = |less: usize| -> Vec<String> {
        let translation = fitted(&plane(), &cluster, &[], whole - less);
        served(&translation.config)
            .iter()
            .map(|name| name.trim_end_matches("/http").to_owned())
            .collect()
    };
    assert_eq!(
        kept(40_000),
        ["big/a", "small/a", "big/b", "small/b", "tiny/only"]
    );
    assert_eq!(kept(80_000), ["big/a", "small/a", "small/b", "tiny/only"]);
    assert_eq!(kept(110_000), ["big/a", "small/a", "tiny/only"]);
    assert_eq!(kept(180_000), ["tiny/only"]);
}

/// Where more than routes makes a config too long, none pays for it: it is given back whole,
/// to be refused, though leaving every route out would have it fit.
#[test]
fn no_route_is_left_out_for_what_is_not_routes() {
    let mut cluster = cluster();
    let bare = written(&translate_from(&plane(), &cluster, &[]).config);
    route(&mut cluster, ("big", "only"), 1, 4000, ON_THE_GATEWAY);
    let whole = translate_from(&plane(), &cluster, &[]);
    assert!(written(&whole.config) > bare + 4000);
    assert_eq!(fitted(&plane(), &cluster, &[], bare + 100), whole);
    // Room for twice it, and the route is what makes it long.
    let translation = fitted(&plane(), &cluster, &[], 2 * bare + 100);
    assert_eq!(served(&translation.config), [""; 0]);
}

/// One HTTPRoute of half a MiB, on 128 listeners its own namespace adds, is a config longer
/// than a data plane is sent: it is left out, and what is left is offered, the other
/// namespace's route in it.
#[test]
fn a_route_written_for_every_listener_is_left_out_and_the_rest_offered() {
    let mut cluster = cluster();
    for set in 0..2 {
        let listeners: String = (0..64)
            .map(|at| {
                format!("    - {{ name: l{at}, port: 80, protocol: HTTP, hostname: l{at}.s{set}.example.com }}\n")
            })
            .collect();
        cluster.listener_sets.push(
            serde_saphyr::from_str(&format!(
                "metadata: {{ name: s{set}, namespace: big }}
spec:
  parentRef: {{ name: web, namespace: edge }}
  listeners:
{listeners}"
            ))
            .unwrap(),
        );
    }
    let on = "kind: ListenerSet, name: s0 }, { kind: ListenerSet, name: s1";
    route(&mut cluster, ("big", "huge"), 1, 512 << 10, on);
    cluster.http_routes[0].spec.hostnames = None;
    route(&mut cluster, ("small", "web"), 2, 1, ON_THE_GATEWAY);
    let whole = translate_from(&plane(), &cluster, &[]).config;
    let error = offerable(&whole).unwrap_err().to_string();
    assert!(error.starts_with("the config is "), "{error}");
    let translation = fitted(&plane(), &cluster, &[], MOST_CONFIG);
    assert_eq!(served(&translation.config), ["small/web/http"]);
    assert_eq!(left_out(&translation).len(), 1);
    offerable(&translation.config).unwrap();
    Offer::new(&translation.config, None, &mut Versions::new(7)).unwrap();
}

/// The BackendTLSPolicy of `big` whose authorities, `pem`, its Service `web` is reached by.
fn covered_by(cluster: &mut Cluster, pem: &str) {
    cluster.config_maps.push(
        serde_saphyr::from_str(&format!(
            "metadata: {{ name: ca, namespace: big }}\ndata: {{ ca.crt: {pem:?} }}"
        ))
        .unwrap(),
    );
    cluster.backend_tls_policies.push(
        serde_saphyr::from_str(
            "metadata: { name: web, namespace: big }
spec:
  targetRefs: [{ group: \"\", kind: Service, name: web }]
  validation:
    hostname: web.example.com
    caCertificateRefs: [{ group: \"\", kind: ConfigMap, name: ca }]",
        )
        .unwrap(),
    );
}

/// An upstream several routes name is written once, so leaving one of them out frees no
/// more than the route: it counts towards their namespace once, and goes with the last.
#[test]
fn an_upstream_shared_goes_with_the_last_route_that_names_it() {
    let mut cluster = cluster();
    let pem = edgerush_certificates::testing::Authority::new("ca").pem();
    covered_by(&mut cluster, &pem.repeat(20));
    route(&mut cluster, ("big", "first"), 1, 1, ON_THE_GATEWAY);
    route(&mut cluster, ("big", "second"), 2, 1, ON_THE_GATEWAY);
    route(&mut cluster, ("small", "web"), 3, 4000, ON_THE_GATEWAY);
    let whole = translate_from(&plane(), &cluster, &[]);
    let authorities = whole.config.upstreams["big/web/80"].tls.as_ref().unwrap();
    assert!(written(authorities) > 8000);
    let bytes = written(&whole.config);
    let little = fitted(&plane(), &cluster, &[], bytes - 1);
    assert_eq!(served(&little.config), ["big/first/http", "small/web/http"]);
    assert!(little.config.upstreams.contains_key("big/web/80"));
    let much = fitted(&plane(), &cluster, &[], bytes - 8000);
    assert_eq!(served(&much.config), ["small/web/http"]);
    assert!(!much.config.upstreams.contains_key("big/web/80"));
}

/// CORS several routes name is written once and counted so, as an upstream is: leaving one of
/// them out frees no more than the route, and it goes with the last.
#[test]
fn cors_shared_goes_with_the_last_route_that_names_it() {
    let mut cluster = cluster();
    let origins: Vec<String> = (0..60)
        .map(|n| format!("https://a-rather-long-name-{n}.of-many-origins.example.com"))
        .collect();
    cluster.filters.push(
        serde_saphyr::from_str(&format!(
            "metadata: {{ name: origins, namespace: big }}
spec: {{ cors: {{ allowOrigins: ['{}'] }} }}",
            origins.join("', '")
        ))
        .unwrap(),
    );
    for (name, day) in [("first", 1), ("second", 2)] {
        cluster.grpc_routes.push(
            serde_saphyr::from_str(&format!(
                "metadata: {{ name: {name}, namespace: big, creationTimestamp: \"2026-01-0{day}T00:00:00Z\" }}
spec:
  parentRefs: [{{ name: web, namespace: edge }}]
  hostnames: [{name}.example.com]
  rules:
    - filters: [{{ type: ExtensionRef, extensionRef: {{ group: gateway.edgerush.dev, kind: Filter, name: origins }} }}]
      backendRefs: [{{ name: web, port: 80 }}]"
            ))
            .unwrap(),
        );
    }
    let whole = translate_from(&plane(), &cluster, &[]);
    assert_eq!(
        whole.config.cors.keys().collect::<Vec<_>>(),
        ["filter/big/origins"]
    );
    let cors = written(&whole.config.cors);
    assert!(cors > 3000, "{cors}");
    let bytes = written(&whole.config);
    let little = fitted(&plane(), &cluster, &[], bytes - 1);
    assert_eq!(little.config.routes.len(), whole.config.routes.len() - 1);
    assert!(little.config.cors.contains_key("filter/big/origins"));
    // More than both routes are without it.
    let much = fitted(&plane(), &cluster, &[], bytes - cors);
    assert_eq!(served(&much.config), [] as [&str; 0]);
    assert!(much.config.cors.is_empty());
}

/// A list of addresses several routes are under is written once and counted so, as CORS is,
/// and goes with the last of them; a route under none costs it nothing.
#[test]
fn a_list_of_addresses_goes_with_the_last_route_under_it() {
    let mut cluster = cluster();
    route(&mut cluster, ("big", "first"), 1, 1, ON_THE_GATEWAY);
    route(&mut cluster, ("big", "second"), 2, 1, ON_THE_GATEWAY);
    let ranges: Vec<String> = (0..1000)
        .map(|n| format!("10.{}.{}.0/24", n / 256, n % 256))
        .collect();
    cluster.access_policies.push(
        serde_saphyr::from_str(&format!(
            "metadata: {{ name: office, namespace: big }}
spec:
  targetRefs: [{{ group: gateway.networking.k8s.io, kind: HTTPRoute, name: first }}, {{ group: gateway.networking.k8s.io, kind: HTTPRoute, name: second }}]
  allow: [{}]",
            ranges.join(", ")
        ))
        .unwrap(),
    );
    let whole = translate_from(&plane(), &cluster, &[]);
    let names = |config: &Config| config.address_lists.keys().cloned().collect::<Vec<_>>();
    assert_eq!(names(&whole.config), ["big/office/allow"]);
    let lists = written(&whole.config.address_lists);
    assert!(lists > 10_000, "{lists}");
    let bytes = written(&whole.config);
    let little = fitted(&plane(), &cluster, &[], bytes - 1);
    assert_eq!(served(&little.config), ["big/first/http"]);
    assert_eq!(names(&little.config), ["big/office/allow"]);
    // More than both routes are without it.
    let much = fitted(&plane(), &cluster, &[], bytes - lists);
    assert_eq!(served(&much.config), [] as [&str; 0]);
    assert_eq!(names(&much.config), [] as [&str; 0]);
}

/// An Ingress is left out as a route is, and told of in an Event, as its status says none
/// of it; it is no longer among those served, whose addresses are written.
#[test]
fn an_ingress_left_out_is_told_of() {
    let mut cluster = cluster();
    cluster.ingress_classes.push(
        serde_saphyr::from_str(
            "{ metadata: { name: edge }, spec: { controller: edgerush.dev/ingress-controller } }",
        )
        .unwrap(),
    );
    let paths: String = (0..100)
        .map(|at| {
            format!(
                "          - {{ path: /{at}, pathType: Prefix, backend: {{ service: {{ name: web, port: {{ number: 80 }} }} }} }}\n"
            )
        })
        .collect();
    cluster.ingresses.push(
        serde_saphyr::from_str(&format!(
            "metadata: {{ name: many, namespace: big }}
spec:
  ingressClassName: edge
  rules:
    - host: many.example.com
      http:
        paths:
{paths}"
        ))
        .unwrap(),
    );
    route(&mut cluster, ("small", "web"), 3, 1, ON_THE_GATEWAY);
    let whole = translate_from(&plane(), &cluster, &[]);
    assert_eq!(whole.served.len(), 1);
    let translation = fitted(&plane(), &cluster, &[], written(&whole.config) - 1);
    assert_eq!(served(&translation.config), ["small/web/http"]);
    assert!(translation.served.is_empty());
    let told: Vec<String> = translation.told().iter().map(ToString::to_string).collect();
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(
        told[0].starts_with("Warning Ingress big/many LeftOutForSize: left out: "),
        "{told:?}"
    );
}

/// The HTTPRoute `big/name`, created on day `day`, of `hostname` and the path prefix `path`,
/// which adds a header of `long` bytes to its answers.
fn on_path(
    cluster: &mut Cluster,
    name: &str,
    day: u8,
    (hostname, path): (&str, &str),
    long: usize,
) {
    let value = "v".repeat(long);
    cluster.http_routes.push(
        serde_saphyr::from_str(&format!(
            "metadata: {{ name: {name}, namespace: big, creationTimestamp: 2026-01-{day:02}T00:00:00Z }}
spec:
  parentRefs: [{{ {ON_THE_GATEWAY} }}]
  hostnames: ['{hostname}']
  rules:
    - matches: [{{ path: {{ type: PathPrefix, value: {path} }} }}]
      filters: [{{ type: ResponseHeaderModifier, responseHeaderModifier: {{ add: [{{ name: x-long, value: {value} }}] }} }}]
      backendRefs: [{{ name: web, port: 80 }}]"
        ))
        .unwrap(),
    );
}

/// Whether `route` answers an error and no more: it leads nowhere, and asks and does
/// nothing first.
fn answers_an_error(route: &Route) -> bool {
    route.rules.iter().all(|rule| {
        let nowhere = rule.forward.as_ref().is_some_and(|forward| {
            let mut backends = forward.backends.iter();
            backends.all(|backend| backend.invalid.is_some())
        });
        nowhere && rule.auth.is_none() && rule.filters.is_empty()
    })
}

/// What each route of `config` is: its name, and whether it only answers an error.
fn standing(config: &Config) -> Vec<(&str, bool)> {
    let routes = config.routes.iter();
    routes
        .filter(|route| !route.name.starts_with("gateway/"))
        .map(|route| (route.name.as_str(), answers_an_error(route)))
        .collect()
}

/// A route left out whose requests another of its namespace could take keeps its matches,
/// answering 500: `/admin`, which asks a key, is not served by `/`, which asks none. Once
/// that other is left out too, nothing of either is kept.
#[test]
fn a_route_left_out_is_not_served_by_another_of_its_namespace() {
    let mut cluster = cluster();
    on_path(&mut cluster, "site", 1, ("shop.example.com", "/"), 4000);
    on_path(
        &mut cluster,
        "admin",
        2,
        ("shop.example.com", "/admin"),
        4000,
    );
    route(&mut cluster, ("small", "web"), 3, 1, ON_THE_GATEWAY);
    cluster.auth_policies.push(
        serde_saphyr::from_str(
            "metadata: { name: admin, namespace: big }
spec:
  targetRefs: [{ group: gateway.networking.k8s.io, kind: HTTPRoute, name: admin }]
  apiKey: { secretRefs: [{ name: keys }] }",
        )
        .unwrap(),
    );
    let whole = translate_from(&plane(), &cluster, &[]);
    let bytes = written(&whole.config);
    let translation = fitted(&plane(), &cluster, &[], bytes - 1);
    assert_eq!(
        standing(&translation.config),
        [
            ("httproute/big/site/http", false),
            ("httproute/big/admin/http", true),
            ("httproute/small/web/http", false),
        ]
    );
    let matches = |config: &Config| config.routes[1].rules[0].matches.clone();
    assert_eq!(matches(&translation.config), matches(&whole.config));
    compile(&translation.config).unwrap();
    let said = left_out(&translation);
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("big/admin"), "{said:?}");
    assert!(
        said[0].contains("its requests are answered 500, as another route of its namespace"),
        "{said:?}"
    );
    let translation = fitted(&plane(), &cluster, &[], bytes - 5000);
    assert_eq!(
        standing(&translation.config),
        [("httproute/small/web/http", false)]
    );
    let said = left_out(&translation);
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(said.iter().all(|said| !said.contains("500")), "{said:?}");
}

/// One left out that no other of its namespace could stand in for goes whole: of a path or
/// a hostname apart from theirs. One whose hostname a wildcard of theirs takes in does not.
/// Another namespace's route is as it would be were the one left out not there.
#[test]
fn a_route_left_out_goes_whole_where_no_other_could_take_its_requests() {
    for (on, keeps) in [
        (("shop.example.com", "/cart"), false),
        (("shop.example.com", "/shopping"), false),
        (("shop.example.com", "/shop/new"), true),
        (("shop.example.com", "/%73hop"), true),
        (("other.example.com", "/shop"), false),
        (("a.wild.example.com", "/cart"), true),
        (("wild.example.com", "/cart"), false),
        (("small.example.com", "/cart"), false),
    ] {
        let mut cluster = cluster();
        on_path(&mut cluster, "a", 1, ("shop.example.com", "/shop"), 1);
        on_path(&mut cluster, "b", 2, ("*.wild.example.com", "/shop"), 1);
        on_path(&mut cluster, "last", 3, on, 4000);
        on_path(&mut cluster, "theirs", 4, ("small.example.com", "/"), 1);
        let theirs = cluster.http_routes.last_mut().unwrap();
        theirs.metadata.namespace = Some("small".to_owned());
        let bytes = written(&translate_from(&plane(), &cluster, &[]).config);
        let translation = fitted(&plane(), &cluster, &[], bytes - 1);
        let mut expected = vec![
            ("httproute/big/a/http", false),
            ("httproute/big/b/http", false),
        ];
        expected.extend(keeps.then_some(("httproute/big/last/http", true)));
        expected.push(("httproute/small/theirs/http", false));
        assert_eq!(standing(&translation.config), expected, "{on:?}");
        compile(&translation.config).unwrap();
    }
}

/// A GRPCRoute's calls are answered as a route's requests are, and a TLSRoute's connections
/// closed, where a wildcard of its namespace would take them.
#[test]
fn a_grpc_route_and_a_tls_route_left_out_are_not_served_by_another() {
    let mut cluster = cluster();
    let listeners = "- { name: tls, port: 443, protocol: TLS, tls: { mode: Passthrough }, allowedRoutes: { namespaces: { from: All } } }";
    let gateway = &mut cluster.gateways[0];
    gateway
        .spec
        .listeners
        .extend(serde_saphyr::from_str::<Vec<_>>(listeners).unwrap());
    let of = |name: &str, day: u8, hostname: &str, more: &str| {
        format!(
            "metadata: {{ name: {name}, namespace: big, creationTimestamp: 2026-01-{day:02}T00:00:00Z }}
spec:
  parentRefs: [{{ {ON_THE_GATEWAY}, sectionName: {more} }}]
  hostnames: ['{hostname}']
  rules: [{{ backendRefs: [{{ name: web, port: 80 }}, {{ name: web, port: 80 }}, {{ name: web, port: 80 }}] }}]"
        )
    };
    for (name, day, hostname) in [("wide", 1, "*.example.com"), ("one", 4, "a.example.com")] {
        let tls = of(name, day, hostname, "tls");
        cluster
            .tls_routes
            .push(serde_saphyr::from_str(&tls).unwrap());
        let grpc = of(name, day - 1 + day % 2, hostname, "http");
        cluster
            .grpc_routes
            .push(serde_saphyr::from_str(&grpc).unwrap());
    }
    let bytes = written(&translate_from(&plane(), &cluster, &[]).config);
    let translation = fitted(&plane(), &cluster, &[], bytes - 1);
    let tls = |config: &Config| -> Vec<(String, bool)> {
        let routes = config.tls_routes.iter();
        routes
            .filter(|route| route.name.starts_with("tlsroute/"))
            .map(|route| {
                let closed = route.backends.iter().all(|b| b.invalid.is_some());
                (route.name.clone(), closed)
            })
            .collect()
    };
    assert_eq!(
        tls(&translation.config),
        [
            ("tlsroute/big/wide/tls".to_owned(), false),
            ("tlsroute/big/one/tls".to_owned(), true)
        ]
    );
    assert!(left_out(&translation)[0].contains("its connections are closed"));
    let translation = fitted(&plane(), &cluster, &[], bytes - 200);
    assert_eq!(
        standing(&translation.config),
        [
            ("grpcroute/big/wide/http", false),
            ("grpcroute/big/one/http", true)
        ]
    );
    let said = left_out(&translation);
    assert!(
        said.iter()
            .any(|said| said.contains("answered UNAVAILABLE")),
        "{said:?}"
    );
    compile(&translation.config).unwrap();
}

/// An Ingress left out that holds the certificate of a host another of its namespace serves
/// keeps its claims, whatever their paths, and the certificate with them: the other is
/// served over HTTPS as it was, and sent there, never in the clear.
#[test]
fn an_ingress_left_out_leaves_its_hosts_certificate() {
    let mut cluster = cluster();
    cluster.ingress_classes.push(
        serde_saphyr::from_str(
            "{ metadata: { name: edge }, spec: { controller: edgerush.dev/ingress-controller } }",
        )
        .unwrap(),
    );
    let certificate = edgerush_certificates::testing::certificate(&["shop.example.com"]);
    let mut secret: Secret = serde_saphyr::from_str(
        "{ metadata: { name: shop, namespace: big }, type: kubernetes.io/tls }",
    )
    .unwrap();
    secret.string_data = Some(BTreeMap::from([
        ("tls.crt".to_owned(), certificate.chain),
        ("tls.key".to_owned(), certificate.key),
    ]));
    cluster.secrets.push(secret);
    for (name, day, path, tls) in [
        ("site", 1, "/site", ""),
        (
            "cart",
            2,
            "/cart",
            "tls: [{ hosts: [shop.example.com], secretName: shop }]",
        ),
    ] {
        cluster.ingresses.push(
            serde_saphyr::from_str(&format!(
                "metadata: {{ name: {name}, namespace: big, creationTimestamp: 2026-01-{day:02}T00:00:00Z }}
spec:
  ingressClassName: edge
  {tls}
  rules:
    - host: shop.example.com
      http: {{ paths: [{{ path: {path}, pathType: Prefix, backend: {{ service: {{ name: web, port: {{ number: 80 }} }} }} }}] }}"
            ))
            .unwrap(),
        );
    }
    let mut plane = plane();
    plane.ingress_https_redirect = true;
    let whole = translate_from(&plane, &cluster, &[]);
    let listeners = |config: &Config| {
        let site = config.routes.iter();
        site.filter(|route| route.name.starts_with("ingress/big/site/"))
            .map(|route| (route.name.clone(), route.listeners.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        listeners(&whole.config).len(),
        2,
        "{:?}",
        whole.config.routes
    );
    let translation = fitted(&plane, &cluster, &[], written(&whole.config) - 1);
    assert_eq!(listeners(&translation.config), listeners(&whole.config));
    assert_eq!(translation.config.listeners, whole.config.listeners);
    let cart: Vec<bool> = standing(&translation.config)
        .into_iter()
        .filter(|(name, _)| name.starts_with("ingress/big/cart/"))
        .map(|(_, error)| error)
        .collect();
    assert_eq!(cart, [true, true]);
    assert_eq!(translation.served.len(), 1);
    compile(&translation.config).unwrap();
}

/// Routes left out on one hostname, all of whose requests its `/` would take, are kept as
/// one route of all their matches, so that no more of them go than make the config fit,
/// and `/` is served on.
#[test]
fn the_claims_kept_on_one_hostname_are_one_route() {
    let mut cluster = cluster();
    let shop = |path| ("shop.example.com", path);
    on_path(&mut cluster, "site", 1, shop("/"), 1);
    let paths: Vec<String> = (2..28).map(|at| format!("/p{at}")).collect();
    for (day, path) in (2..).zip(&paths) {
        on_path(&mut cluster, &format!("r{day:02}"), day, shop(path), 1);
    }
    let whole = translate_from(&plane(), &cluster, &[]).config;
    let bytes = written(&whole);
    let each = written(&whole.routes[1]);
    let translation = fitted(&plane(), &cluster, &[], bytes - 4 * each);
    assert!(written(&translation.config) <= bytes - 4 * each);
    let standing = standing(&translation.config);
    let answered: Vec<&str> = standing
        .iter()
        .filter_map(|(name, error)| error.then_some(*name))
        .collect();
    assert_eq!(answered, ["httproute/big/r27/http"]);
    assert_eq!(standing[0], ("httproute/big/site/http", false));
    let left = left_out(&translation).len();
    assert!(
        (5..9).contains(&left),
        "{left} left out for four routes' bytes"
    );
    let kept = translation.config.routes.iter();
    let kept = kept.filter(|route| route.name == answered[0]);
    let matches = kept.flat_map(|route| &route.rules[0].matches).count();
    assert_eq!(matches, left);
    assert_eq!(standing.len() - 1 + left, whole_routes(&whole));
    compile(&translation.config).unwrap();
}

/// How many routes of `config` are of objects.
fn whole_routes(config: &Config) -> usize {
    standing(config).len()
}
