use super::{fitted, written};
use edgerush_config::{Config, compile};
use edgerush_control_stream::{MOST_CONFIG, Offer, Versions, offerable};
use edgerush_translate::{Cluster, Plane, Translation, translate_from};

fn plane() -> Plane {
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

/// The Gateway `edge/web`, and the Service `web` of each namespace the tests' routes are of.
fn cluster() -> Cluster {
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

const ON_THE_GATEWAY: &str = "name: web, namespace: edge";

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
