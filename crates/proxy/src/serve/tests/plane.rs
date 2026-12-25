//! The data plane: what a reload keeps, its listeners, and its own answers.

use super::*;
use k8s_openapi::api::discovery::v1::EndpointSlice;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;

/// A config with the named upstreams, each at the address given.
fn upstreams(named: &[(&str, &str)]) -> Compiled {
    let mut yaml = String::from("listeners: {}\nroutes: []\nupstreams:\n");
    for (name, address) in named {
        yaml += &format!(
            "  {name}: {{ load_balancer: p2c, endpoints: {{ listed: [\"{address}\"] }} }}\n"
        );
    }
    let config: Config = serde_saphyr::from_str(&yaml).unwrap();
    compile(&config).unwrap()
}

/// What a destination of the running config is filed under.
fn filed_under(proxy: &Proxy, upstream: usize) -> u64 {
    proxy
        .current
        .load()
        .destinations
        .at(upstream, 0)
        .expect("a destination")
        .key()
}

/// What the process counts outside the data plane is written at the end of every scrape, as
/// it is when the scrape is asked; the first given stays.
#[test]
fn what_the_process_counts_beside_it_ends_every_scrape() {
    let proxy = Proxy::new(upstreams(&[("web", "127.0.0.1:1")]), NonZeroUsize::MIN).unwrap();
    let own = proxy.metrics();
    assert!(!own.contains("beside"), "{own}");
    let counted = Arc::new(std::sync::atomic::AtomicU64::new(3));
    let read = Arc::clone(&counted);
    proxy.show_beside(move || {
        let counted = read.load(std::sync::atomic::Ordering::Relaxed);
        format!("edgerush_beside_total {counted}\n")
    });
    assert_eq!(proxy.metrics(), format!("{own}edgerush_beside_total 3\n"));
    counted.store(4, std::sync::atomic::Ordering::Relaxed);
    proxy.show_beside(|| "edgerush_another_total 1\n".to_owned());
    assert_eq!(proxy.metrics(), format!("{own}edgerush_beside_total 4\n"));
}

/// Reconciling happens where a config is published, so a real reload keeps what has
/// not changed and retires what has gone — not only the reconciler asked on its own.
#[test]
fn a_reload_keeps_what_has_not_changed_and_retires_what_has() {
    let proxy = Proxy::new(
        upstreams(&[("web", "127.0.0.1:1"), ("zed", "127.0.0.1:2")]),
        NonZeroUsize::MIN,
    )
    .unwrap();
    let web = filed_under(&proxy, 0);
    let zed = Arc::clone(proxy.current.load().destinations.at(1, 0).unwrap());

    // `aaa` sorts first, so every upstream after it moves along one, and `zed` goes.
    proxy
        .reload(upstreams(&[("aaa", "127.0.0.1:3"), ("web", "127.0.0.1:1")]))
        .unwrap();

    assert_eq!(filed_under(&proxy, 1), web, "web changed hands on a reload");
    assert_ne!(filed_under(&proxy, 0), web, "the newcomer took web's place");
    assert!(zed.is_retired(), "an upstream that is gone was left live");
}

/// A config whose upstream `web` follows `service`'s endpoints, and `listed` one at
/// `127.0.0.1:1`.
fn discovering(service: &str) -> Compiled {
    let yaml = format!(
        "listeners: {{}}
routes: []
upstreams:
  listed: {{ load_balancer: p2c, endpoints: {{ listed: [\"127.0.0.1:1\"] }} }}
  web: {{ load_balancer: p2c, endpoints: {{ kubernetes: \"{service}\" }} }}
"
    );
    let config: Config = serde_saphyr::from_str(&yaml).unwrap();
    compile(&config).unwrap()
}

/// A slice of Service `service` in `shop`, its port `port` (unnamed if empty) on 8080, of
/// these ready endpoints.
fn slice(service: &str, port: &str, addresses: &[&str]) -> EndpointSlice {
    let addresses: Vec<String> = addresses
        .iter()
        .map(|address| format!("{{ addresses: [\"{address}\"] }}"))
        .collect();
    serde_saphyr::from_str(&format!(
        "metadata: {{ name: {service}-1, namespace: shop, labels: {{ kubernetes.io/service-name: {service} }} }}\naddressType: IPv4\nports: [{{ name: \"{port}\", port: 8080 }}]\nendpoints: [{}]\n",
        addresses.join(", ")
    ))
    .unwrap()
}

fn shop(slices: Vec<EndpointSlice>) -> (String, Option<Arc<[EndpointSlice]>>) {
    ("shop".to_owned(), Some(slices.into()))
}

/// The destinations of the running config's upstream at `upstream`: address and key.
fn destinations_of(proxy: &Proxy, upstream: usize) -> Vec<(SocketAddr, u64)> {
    let snapshot = proxy.current.load();
    (0..)
        .map_while(|at| snapshot.destinations.at(upstream, at))
        .map(|identity| (identity.address(), identity.key()))
        .collect()
}

fn addresses_of(proxy: &Proxy, upstream: usize) -> Vec<String> {
    destinations_of(proxy, upstream)
        .into_iter()
        .map(|(address, _)| address.to_string())
        .collect()
}

/// An upstream that follows a Service has no endpoint until its namespace's slices are
/// told, and is then served with them as a reload serves a config: an endpoint kept keeps
/// what its connections are filed under, one gone is retired, and the config itself is the
/// same.
#[test]
fn discovered_endpoints_are_served_and_changed_as_a_reload_changes_them() {
    let proxy = Proxy::new(
        discovering("web.shop.svc.cluster.local:http"),
        NonZeroUsize::MIN,
    )
    .unwrap();
    assert!(destinations_of(&proxy, 1).is_empty());
    let listed = filed_under(&proxy, 0);

    let both = vec![slice("web", "http", &["10.0.0.1", "10.0.0.2"])];
    assert!(proxy.rediscover([shop(both.clone())]).unwrap());
    assert_eq!(addresses_of(&proxy, 1), ["10.0.0.1:8080", "10.0.0.2:8080"]);
    let first = destinations_of(&proxy, 1);
    let generation = proxy.current.load().generation;

    // The same again, or another Service's slices beside them, changes nothing running:
    // no snapshot is made.
    assert!(!proxy.rediscover([shop(both)]).unwrap());
    let beside = vec![
        slice("web", "http", &["10.0.0.1", "10.0.0.2"]),
        slice("api", "http", &["10.0.1.1"]),
    ];
    assert!(!proxy.rediscover([shop(beside)]).unwrap());
    assert_eq!(proxy.current.load().generation, generation);

    let gone = Arc::clone(proxy.current.load().destinations.at(1, 0).unwrap());
    let moved = vec![slice("web", "http", &["10.0.0.2", "10.0.0.3"])];
    assert!(proxy.rediscover([shop(moved)]).unwrap());
    let second = destinations_of(&proxy, 1);
    assert_eq!(second[0], first[1], "an endpoint kept changed hands");
    assert_ne!(second[1].1, first[0].1);
    assert!(gone.is_retired(), "an endpoint gone was left live");
    assert_eq!(
        filed_under(&proxy, 0),
        listed,
        "a listed upstream changed hands"
    );

    // A reload of a config that still names the Service keeps what was discovered of it.
    proxy
        .reload(discovering("web.shop.svc.cluster.local:http"))
        .unwrap();
    assert_eq!(destinations_of(&proxy, 1), second);

    // The namespace no longer followed: none served, and those there were retired.
    let last = Arc::clone(proxy.current.load().destinations.at(1, 0).unwrap());
    assert!(proxy.rediscover([("shop".to_owned(), None)]).unwrap());
    assert!(destinations_of(&proxy, 1).is_empty());
    assert!(last.is_retired());
}

/// A config whose upstreams `api` and `web` resolve `web.shop.svc.cluster.local`, on 9090
/// and on 8080, and `listed` one at `127.0.0.1:1`.
fn resolving() -> Compiled {
    let config: Config = serde_saphyr::from_str(
        "listeners: {}
routes: []
upstreams:
  api: { load_balancer: p2c, endpoints: { dns: \"web.shop.svc.cluster.local:9090\" } }
  listed: { load_balancer: p2c, endpoints: { listed: [\"127.0.0.1:1\"] } }
  web: { load_balancer: p2c, endpoints: { dns: \"Web.Shop.svc.cluster.local.:8080\" } }
",
    )
    .unwrap();
    compile(&config).unwrap()
}

const WEB: &str = "web.shop.svc.cluster.local";

fn at(addresses: &[&str]) -> Option<Vec<std::net::IpAddr>> {
    Some(
        addresses
            .iter()
            .map(|address| address.parse().unwrap())
            .collect(),
    )
}

/// An upstream that resolves a name has no endpoint until the name's addresses are told,
/// each upstream then served with them on its own port, as discovered endpoints are: an
/// address kept keeps what its connections are filed under, one gone is retired, the same
/// answer in another order changes nothing, and a name forgotten is to be looked up again.
#[test]
fn resolved_endpoints_are_served_on_each_upstreams_port_and_changed_as_a_reload_changes_them() {
    let proxy = Proxy::new(resolving(), NonZeroUsize::MIN).unwrap();
    let names = proxy.names();
    assert_eq!(names.borrow().iter().collect::<Vec<_>>(), [WEB]);
    assert_eq!(proxy.unresolved(), [WEB]);
    assert!(destinations_of(&proxy, 0).is_empty());
    assert!(destinations_of(&proxy, 2).is_empty());
    let listed = filed_under(&proxy, 1);

    assert!(
        proxy
            .reresolve([(WEB.to_owned(), at(&["10.0.0.2", "10.0.0.1"]))])
            .unwrap()
    );
    assert!(proxy.unresolved().is_empty());
    assert_eq!(addresses_of(&proxy, 0), ["10.0.0.1:9090", "10.0.0.2:9090"]);
    assert_eq!(addresses_of(&proxy, 2), ["10.0.0.1:8080", "10.0.0.2:8080"]);
    let first = destinations_of(&proxy, 2);
    let generation = proxy.current.load().generation;
    // The same answer in another order, or a name no upstream resolves: nothing changes.
    assert!(
        !proxy
            .reresolve([(WEB.to_owned(), at(&["10.0.0.1", "10.0.0.2"]))])
            .unwrap()
    );
    assert!(
        !proxy
            .reresolve([("other.example".to_owned(), at(&["10.0.9.9"]))])
            .unwrap()
    );
    assert_eq!(proxy.current.load().generation, generation);

    let gone = Arc::clone(proxy.current.load().destinations.at(2, 0).unwrap());
    assert!(
        proxy
            .reresolve([(WEB.to_owned(), at(&["10.0.0.2", "10.0.0.3"]))])
            .unwrap()
    );
    let second = destinations_of(&proxy, 2);
    assert_eq!(second[0], first[1], "an address kept changed hands");
    assert!(gone.is_retired(), "an address gone was left live");
    assert_eq!(
        filed_under(&proxy, 1),
        listed,
        "a listed upstream changed hands"
    );

    // A reload of a config that still resolves the name keeps what it resolved to, and so
    // does an EndpointSlice change.
    proxy.reload(resolving()).unwrap();
    assert_eq!(destinations_of(&proxy, 2), second);
    assert!(!proxy.rediscover([shop(Vec::new())]).unwrap());
    assert_eq!(destinations_of(&proxy, 2), second);

    // Looked up, it no longer resolves: none served, but it has been looked up.
    let last = Arc::clone(proxy.current.load().destinations.at(2, 0).unwrap());
    assert!(proxy.reresolve([(WEB.to_owned(), at(&[]))]).unwrap());
    assert!(destinations_of(&proxy, 2).is_empty());
    assert!(last.is_retired());
    assert!(proxy.unresolved().is_empty());
    // Forgotten, it is to be looked up again.
    assert!(!proxy.reresolve([(WEB.to_owned(), None)]).unwrap());
    assert_eq!(proxy.unresolved(), [WEB]);

    // A config that resolves no name: none to resolve.
    proxy.reload(upstreams(&[("web", "127.0.0.1:1")])).unwrap();
    assert!(names.has_changed().unwrap());
    assert!(proxy.names().borrow().is_empty());
    assert!(proxy.unresolved().is_empty());
}

/// What a scrape says of upstream `upstream`'s refused endpoints, by reason.
fn refused_of(proxy: &Proxy, upstream: &str) -> Vec<String> {
    let prefix = format!("edgerush_upstream_refused_endpoints{{upstream=\"{upstream}\",");
    proxy
        .metrics()
        .lines()
        .filter(|line| line.starts_with(&prefix))
        .map(|line| line[prefix.len()..].to_owned())
        .collect()
}

/// Of the addresses discovered or resolved, those in the ranges no data plane sends to, the
/// pod's own and the API server's are left out, the others served; each is told once, as it
/// comes to be refused, and counted. Addresses the config lists are kept whatever they are.
#[test]
fn addresses_discovered_or_resolved_that_are_denied_are_left_out_told_once_and_counted() {
    // Not a Service's name, of whose addresses those of one family are taken: this one's are
    // each looked at.
    const NAMED: &str = "web.example.com";
    let config: Config = serde_saphyr::from_str(
        "listeners: {}
routes: []
upstreams:
  listed: { load_balancer: p2c, endpoints: { listed: [\"127.0.0.1:1\"] } }
  named: { load_balancer: p2c, endpoints: { dns: \"web.example.com:8080\" } }
  web: { load_balancer: p2c, endpoints: { kubernetes: \"web.shop.svc.cluster.local:http\" } }
",
    )
    .unwrap();
    let proxy = Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap();
    let told: Arc<Mutex<Vec<String>>> = Arc::default();
    let telling = Arc::clone(&told);
    proxy.deny(
        crate::egress::Denied {
            own: vec!["10.0.0.9".parse().unwrap()],
            api_server: Some("10.96.0.1".parse().unwrap()),
            gateway: Vec::new(),
        },
        move |upstream, address, why| {
            telling
                .lock()
                .unwrap()
                .push(format!("{upstream} {address}: {why}"));
        },
    );
    let slices = vec![slice(
        "web",
        "http",
        &["10.0.0.1", "10.0.0.9", "169.254.169.254"],
    )];
    assert!(proxy.rediscover([shop(slices.clone())]).unwrap());
    assert_eq!(addresses_of(&proxy, 2), ["10.0.0.1:8080"]);
    assert!(
        proxy
            .reresolve([(NAMED.to_owned(), at(&["10.0.0.2", "10.96.0.1", "::1"]))])
            .unwrap()
    );
    assert_eq!(addresses_of(&proxy, 1), ["10.0.0.2:8080"]);
    assert_eq!(
        addresses_of(&proxy, 0),
        ["127.0.0.1:1"],
        "a listed address was refused"
    );
    assert_eq!(
        *told.lock().unwrap(),
        [
            "web 10.0.0.9:8080: one of the pod's own",
            "web 169.254.169.254:8080: link-local",
            "named 10.96.0.1:8080: the API server's",
            "named [::1]:8080: loopback",
        ]
    );
    assert_eq!(
        refused_of(&proxy, "web"),
        ["reason=\"link_local\"} 1", "reason=\"own\"} 1"]
    );
    assert_eq!(
        refused_of(&proxy, "named"),
        ["reason=\"loopback\"} 1", "reason=\"api_server\"} 1"]
    );
    assert!(refused_of(&proxy, "listed").is_empty());
    // Told once: not again as the same addresses come again, nor at a reload.
    told.lock().unwrap().clear();
    let more = vec![slice(
        "web",
        "http",
        &["10.0.0.1", "10.0.0.3", "10.0.0.9", "169.254.169.254"],
    )];
    assert!(proxy.rediscover([shop(more)]).unwrap());
    proxy.reload(compile(&config).unwrap()).unwrap();
    assert!(
        told.lock().unwrap().is_empty(),
        "{:?}",
        told.lock().unwrap()
    );
    // A reload that brings an upstream resolving the name on another port: its own told.
    let wider: Config = serde_saphyr::from_str(
        "listeners: {}
routes: []
upstreams:
  listed: { load_balancer: p2c, endpoints: { listed: [\"127.0.0.1:1\"] } }
  more: { load_balancer: p2c, endpoints: { dns: \"web.example.com:9090\" } }
  named: { load_balancer: p2c, endpoints: { dns: \"web.example.com:8080\" } }
  web: { load_balancer: p2c, endpoints: { kubernetes: \"web.shop.svc.cluster.local:http\" } }
",
    )
    .unwrap();
    proxy.reload(compile(&wider).unwrap()).unwrap();
    assert_eq!(
        *told.lock().unwrap(),
        [
            "more 10.96.0.1:9090: the API server's",
            "more [::1]:9090: loopback"
        ]
    );
    told.lock().unwrap().clear();
    proxy.reload(compile(&config).unwrap()).unwrap();
    // Gone, and back: told again.
    assert!(
        proxy
            .rediscover([shop(vec![slice("web", "http", &["10.0.0.1"])])])
            .unwrap()
    );
    assert!(refused_of(&proxy, "web").is_empty());
    assert!(proxy.rediscover([shop(slices)]).unwrap());
    assert_eq!(told.lock().unwrap().len(), 2);
}

/// The gateway's other pods, as the control plane names them, are refused from then on:
/// what was discovered is looked at again, an endpoint now refused retired and told, and
/// one no longer refused served again.
#[test]
fn the_gateways_own_pods_are_refused_as_they_are_named() {
    let proxy = Proxy::new(
        discovering("web.shop.svc.cluster.local:http"),
        NonZeroUsize::MIN,
    )
    .unwrap();
    let told: Arc<Mutex<Vec<String>>> = Arc::default();
    let telling = Arc::clone(&told);
    proxy.deny(
        crate::egress::Denied::default(),
        move |upstream, address, why| {
            telling
                .lock()
                .unwrap()
                .push(format!("{upstream} {address}: {why}"));
        },
    );
    assert!(
        proxy
            .rediscover([shop(vec![slice("web", "http", &["10.0.0.1", "10.0.0.2"])])])
            .unwrap()
    );
    let kept = Arc::clone(proxy.current.load().destinations.at(1, 1).unwrap());
    let gone = Arc::clone(proxy.current.load().destinations.at(1, 0).unwrap());
    assert!(proxy.gateway(vec!["10.0.0.1".parse().unwrap()]).unwrap());
    assert_eq!(addresses_of(&proxy, 1), ["10.0.0.2:8080"]);
    assert!(gone.is_retired(), "an endpoint now refused was left live");
    assert!(
        gone.is_refused() && !kept.is_refused(),
        "no connection is to be made to it again (03 §6)"
    );
    assert_eq!(
        destinations_of(&proxy, 1)[0].1,
        kept.key(),
        "one kept changed hands"
    );
    assert_eq!(
        *told.lock().unwrap(),
        ["web 10.0.0.1:8080: one of the gateway's own"]
    );
    assert_eq!(refused_of(&proxy, "web"), ["reason=\"gateway\"} 1"]);
    // Named again the same: nothing changes. Named no more: served again.
    assert!(!proxy.gateway(vec!["10.0.0.1".parse().unwrap()]).unwrap());
    assert!(proxy.gateway(Vec::new()).unwrap());
    assert_eq!(addresses_of(&proxy, 1), ["10.0.0.1:8080", "10.0.0.2:8080"]);
    let first = Arc::clone(proxy.current.load().destinations.at(1, 0).unwrap());
    // Still named across a rediscovery: the list is kept.
    assert!(proxy.gateway(vec!["10.0.0.2".parse().unwrap()]).unwrap());
    assert!(
        proxy
            .rediscover([shop(vec![slice("web", "http", &["10.0.0.2", "10.0.0.3"])])])
            .unwrap()
    );
    assert_eq!(addresses_of(&proxy, 1), ["10.0.0.3:8080"]);
    // One gone is retired, not refused: what drew it before still connects to it.
    assert!(first.is_retired() && !first.is_refused());
}

/// A slice of Service `service` in `namespace`, its port `http` on 8080, of these
/// endpoints, each written as YAML is.
fn written(namespace: &str, service: &str, endpoints: &str) -> EndpointSlice {
    serde_saphyr::from_str(&format!(
        "metadata: {{ name: {service}-1, namespace: {namespace}, labels: {{ kubernetes.io/service-name: {service} }} }}\naddressType: IPv4\nports: [{{ name: http, port: 8080 }}]\nendpoints: [{endpoints}]\n"
    ))
    .unwrap()
}

/// The running config's upstream at `upstream`: its endpoints, and how many of them, first,
/// are the zone's.
fn zoned_of(proxy: &Proxy, upstream: usize) -> (Vec<String>, usize) {
    (
        addresses_of(proxy, upstream),
        proxy.current.load().zoned[upstream],
    )
}

/// The data plane's zone is that of its own pod in its own Service's slices, whose
/// namespace is followed for it; an upstream's endpoints hinted for that zone come first,
/// to be preferred, until one in use carries no hint, or the zone's are all refused.
#[test]
fn endpoints_hinted_for_the_data_planes_zone_come_first() {
    let config: Config = serde_saphyr::from_str(
        "listeners: {}
routes: []
upstreams:
  listed: { load_balancer: p2c, endpoints: { listed: [\"127.0.0.1:1\", \"127.0.0.1:2\"] } }
  web: { load_balancer: p2c, endpoints: { kubernetes: \"web.shop.svc.cluster.local:http\" } }
data_plane: { own_service: edgerush.edge.svc.cluster.local }
",
    )
    .unwrap();
    let proxy = Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap();
    assert!(proxy.namespaces.borrow().contains("edge"));
    proxy.deny(
        crate::egress::Denied {
            own: vec!["10.9.0.1".parse().unwrap()],
            ..crate::egress::Denied::default()
        },
        |_, _, _| {},
    );
    let hinted = |address: &str, zone: &str| {
        format!(
            "{{ addresses: [{address}], zone: {zone}, hints: {{ forZones: [{{ name: {zone} }}] }} }}"
        )
    };
    let web = written(
        "shop",
        "web",
        &[
            hinted("10.0.0.1", "b"),
            hinted("10.0.0.2", "a"),
            hinted("10.0.0.3", "a"),
        ]
        .join(", "),
    );
    assert!(proxy.rediscover([shop(vec![web.clone()])]).unwrap());
    // No zone found yet: nothing is preferred.
    assert_eq!(
        zoned_of(&proxy, 1),
        (
            vec![
                "10.0.0.1:8080".to_owned(),
                "10.0.0.2:8080".to_owned(),
                "10.0.0.3:8080".to_owned()
            ],
            3
        )
    );
    // The pod is found in zone `a`, not ready yet and in another Service's namespace.
    let own = written(
        "edge",
        "edgerush",
        "{ addresses: [10.9.0.2], zone: b }, { addresses: [10.9.0.1], zone: a, conditions: { ready: false } }",
    );
    let edge = ("edge".to_owned(), Some(Arc::from(vec![own])));
    assert!(proxy.rediscover([edge]).unwrap());
    assert_eq!(
        zoned_of(&proxy, 1),
        (
            vec![
                "10.0.0.2:8080".to_owned(),
                "10.0.0.3:8080".to_owned(),
                "10.0.0.1:8080".to_owned()
            ],
            2
        )
    );
    // Listed endpoints are as listed, all alike.
    assert_eq!(zoned_of(&proxy, 0).1, 2);
    // The zone's endpoints all refused: none is preferred.
    assert!(
        proxy
            .gateway(vec![
                "10.0.0.2".parse().unwrap(),
                "10.0.0.3".parse().unwrap()
            ])
            .unwrap()
    );
    assert_eq!(zoned_of(&proxy, 1), (vec!["10.0.0.1:8080".to_owned()], 1));
    assert!(proxy.gateway(Vec::new()).unwrap());
    assert_eq!(zoned_of(&proxy, 1).1, 2);
    // One endpoint without a hint: none is preferred, in the order of their addresses.
    let partly = written(
        "shop",
        "web",
        &[
            hinted("10.0.0.1", "b"),
            hinted("10.0.0.2", "a"),
            "{ addresses: [10.0.0.4], zone: a }".to_owned(),
        ]
        .join(", "),
    );
    assert!(proxy.rediscover([shop(vec![partly])]).unwrap());
    assert_eq!(
        zoned_of(&proxy, 1),
        (
            vec![
                "10.0.0.1:8080".to_owned(),
                "10.0.0.2:8080".to_owned(),
                "10.0.0.4:8080".to_owned()
            ],
            3
        )
    );
}

/// The experimental switch: nothing discovered or resolved is refused.
#[test]
fn unrestricted_egress_refuses_nothing() {
    let config: Config = serde_saphyr::from_str(
        "listeners: {}
routes: []
upstreams:
  web: { load_balancer: p2c, endpoints: { kubernetes: \"web.shop.svc.cluster.local:http\" } }
data_plane: { experimental_unrestricted_egress: true }
",
    )
    .unwrap();
    let proxy = Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap();
    proxy.deny(
        crate::egress::Denied {
            own: vec!["10.0.0.9".parse().unwrap()],
            api_server: None,
            gateway: vec!["10.0.0.8".parse().unwrap()],
        },
        |_, _, _| panic!("refused, unrestricted"),
    );
    let slices = vec![slice(
        "web",
        "http",
        &["10.0.0.8", "10.0.0.9", "169.254.169.254"],
    )];
    assert!(proxy.rediscover([shop(slices)]).unwrap());
    assert_eq!(
        addresses_of(&proxy, 0),
        ["10.0.0.8:8080", "10.0.0.9:8080", "169.254.169.254:8080"]
    );
}

/// A config that comes to name another Service of a namespace followed has its endpoints
/// in the very snapshot that takes it in, the Service's only port unnamed as much as named.
#[test]
fn an_upstream_a_reload_adds_has_its_endpoints_at_once() {
    let proxy = Proxy::new(
        discovering("web.shop.svc.cluster.local:http"),
        NonZeroUsize::MIN,
    )
    .unwrap();
    let slices = vec![
        slice("web", "http", &["10.0.0.1"]),
        slice("api", "http", &["10.0.1.1"]),
        slice("only", "", &["10.0.2.1"]),
    ];
    assert!(proxy.rediscover([shop(slices)]).unwrap());

    proxy
        .reload(discovering("api.shop.svc.cluster.local:http"))
        .unwrap();
    assert_eq!(addresses_of(&proxy, 1), ["10.0.1.1:8080"]);
    proxy
        .reload(discovering("only.shop.svc.cluster.local:80"))
        .unwrap();
    assert_eq!(addresses_of(&proxy, 1), ["10.0.2.1:8080"]);
}

/// A reload and slices discovered, taken in at once from two threads, never undo each
/// other: the last of each is what runs.
#[test]
fn reloads_and_discoveries_at_once_lose_neither() {
    let proxy = Arc::new(
        Proxy::new(
            discovering("web.shop.svc.cluster.local:http"),
            NonZeroUsize::MIN,
        )
        .unwrap(),
    );
    let rounds = 200u16;
    let reloading = {
        let proxy = Arc::clone(&proxy);
        std::thread::spawn(move || {
            for _ in 0..rounds {
                proxy
                    .reload(discovering("web.shop.svc.cluster.local:http"))
                    .unwrap();
            }
        })
    };
    for round in 1..=rounds {
        let address = format!("10.0.{}.{}", round / 256, round % 256);
        proxy
            .rediscover([shop(vec![slice("web", "http", &[&address])])])
            .unwrap();
    }
    reloading.join().unwrap();
    assert_eq!(
        addresses_of(&proxy, 1),
        [format!("10.0.{}.{}:8080", rounds / 256, rounds % 256)],
        "a reload undid the last slices discovered"
    );
}
/// Reads a body to its end and says whether its connection went back.
async fn drain(
    mut body: H1Body<UpstreamSocket, http_body_util::Empty<Bytes>>,
    limits: &H1Limits,
) -> (Vec<u8>, bool) {
    use http_body_util::BodyExt;

    let mut data = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(bytes) = frame.unwrap().into_data() {
            data.extend_from_slice(bytes.as_ref());
        }
    }
    match body.take_if_reusable() {
        Some(kept) => {
            kept.put_back(limits);
            (data, true)
        }
        None => (data, false),
    }
}

/// **The whole path.** A request goes out on a connection opened for it, the answer
/// is read to its end, the connection goes back, and the next request is given the
/// same one — which the upstream can see, because it was only ever accepted once.
#[tokio::test]
async fn a_connection_that_finished_carries_the_next_request_too() {
    let (upstream, opened) = counting_upstream().await;
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async move {
            let config = upstreams(&[("web", &upstream.to_string())]);
            let proxy = Arc::new(Proxy::new(config, NonZeroUsize::MIN).unwrap());
            let worker = Worker::new(Arc::clone(&proxy));
            let identity = Arc::clone(proxy.current.load().destinations.at(0, 0).unwrap());

            for round in 0..3 {
                let (head, body) = worker
                    .through_h1(
                        &identity,
                        &Method::GET,
                        &"/x".parse().unwrap(),
                        &http::HeaderMap::new(),
                        &[],
                        Sending::None,
                        http_body_util::Empty::<Bytes>::new(),
                        None,
                        false,
                        false,
                        false,
                        &mut None,
                    )
                    .await
                    .unwrap();
                assert_eq!(head.status(), 200, "round {round}");

                let (data, went_back) = drain(*body, &worker.limits).await;
                assert_eq!(data, b"ok", "round {round}");
                assert!(went_back, "round {round} did not put its connection back");
                assert_eq!(worker.idle_connections(), 1, "round {round}");
            }

            assert_eq!(
                opened.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "the upstream was given a new connection for a later request"
            );
        })
        .await;
}

fn authorities(addresses: &[&str]) -> Vec<Authority> {
    addresses
        .iter()
        .map(|address| authority(&address.parse().unwrap()).unwrap())
        .collect()
}

/// A config with nothing but the named listeners.
fn config_with(listeners: &[&str]) -> Compiled {
    let mut yaml = String::from("routes: []\nupstreams: {}\nlisteners:\n");
    for (at, name) in listeners.iter().enumerate() {
        yaml += &format!(
            "  {name}: {{ address: \"127.0.0.1:{at}\", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}\n"
        );
    }
    let config: Config = serde_saphyr::from_str(&yaml).unwrap();
    compile(&config).unwrap()
}

#[test]
fn a_snapshot_knows_where_it_has_the_listeners_that_have_sockets() {
    // Two slots taken and one no listener has.
    let sockets: Arc<[Option<String>]> =
        [Some("admin".to_owned()), Some("web".to_owned()), None].into();
    let metrics = Metrics::new(NonZeroUsize::MIN, sockets.len());
    let listeners = |names: &[&str]| {
        Snapshot::new(
            Arc::new(config_with(names)),
            crate::serve::plane::Found {
                discovered: &HashMap::new(),
                named: &HashMap::new(),
                denied: &crate::egress::Denied::default(),
            },
            ListenerSlots {
                names: Arc::clone(&sockets),
                quic: vec![None; sockets.len()].into(),
                draining: vec![false; sockets.len()].into(),
                left: vec![None; sockets.len()].into(),
            },
            &metrics,
            None,
            &Keys::default(),
            vec![None; sockets.len()],
        )
        .unwrap()
        .0
        .listeners
    };

    assert_eq!(listeners(&["admin", "web"]), [Some(0), Some(1), None]);
    // Listeners are held in the order of their names, so one more moves the others.
    assert_eq!(
        listeners(&["aaa", "admin", "metrics", "web"]),
        [Some(1), Some(3), None]
    );
    assert_eq!(listeners(&["web"]), [None, Some(0), None]);
    assert_eq!(listeners(&["other"]), [None, None, None]);
}

#[test]
fn a_data_plane_serves_the_listeners_it_was_made_with() {
    let proxy = Proxy::new(config_with(&["web", "admin"]), NonZeroUsize::MIN).unwrap();
    let named = |listeners: &[Option<String>]| -> Vec<String> {
        listeners.iter().flatten().cloned().collect()
    };
    // A slot for every listener there can be, the first config's in the first of them.
    assert_eq!(proxy.listeners().len(), edgerush_config::MOST_LISTENERS);
    assert_eq!(
        proxy.listeners()[..2],
        [Some("admin".to_owned()), Some("web".to_owned())]
    );
    proxy.reload(config_with(&["later"])).unwrap();
    assert_eq!(named(&proxy.listeners()), ["admin", "web"]);
}

fn opened(name: &str) -> Opened {
    Opened {
        name: name.to_owned(),
        quic: None,
    }
}

/// The listener `name` opened, as a change.
fn opening(name: &str) -> Changes {
    Changes {
        opened: vec![opened(name)],
        ..Changes::default()
    }
}

/// The listener `name` closed, as a change.
fn closing(name: &str) -> Changes {
    Changes {
        closed: vec![name.to_owned()],
        ..Changes::default()
    }
}

/// A listener whose sockets are opened takes the first slot that is free, and is served
/// there; one said to be opened that has its sockets already is refused, and the data
/// plane runs on as it was.
#[test]
fn a_listener_whose_sockets_are_opened_takes_the_first_free_slot() {
    let proxy = Proxy::new(config_with(&["web", "admin"]), NonZeroUsize::MIN).unwrap();
    let after = config_with(&["admin", "api", "web"]);
    let slotted = proxy.reload_with(after, &opening("api")).unwrap();
    assert_eq!(slotted.opened, [2]);
    let named = |names: &[&str]| -> Vec<Option<String>> {
        names.iter().map(|name| Some((*name).to_owned())).collect()
    };
    assert_eq!(proxy.listeners()[..3], named(&["admin", "web", "api"]));
    assert_eq!(
        proxy.current.load().listeners[..3],
        [Some(0), Some(2), Some(1)]
    );

    let again = proxy
        .reload_with(config_with(&["api"]), &opening("api"))
        .unwrap_err();
    assert_eq!(again.to_string(), "listener `api` has its sockets already");
    assert_eq!(proxy.current.load().config.listeners().len(), 3);
}

/// A listener taken away drains in its slot, serving nothing and not to be opened again;
/// once freed, the slot is another listener's, its counters at zero.
#[test]
fn a_listener_taken_away_holds_its_slot_until_it_is_freed() {
    let proxy = Proxy::new(config_with(&["admin", "web"]), NonZeroUsize::MIN).unwrap();
    proxy.metrics.listener(0).unwrap().accepted.inc();
    let slotted = proxy
        .reload_with(config_with(&["web"]), &closing("admin"))
        .unwrap();
    assert_eq!(slotted.closed, [0]);
    assert_eq!(proxy.listeners()[0].as_deref(), Some("admin"));
    assert_eq!(proxy.current.load().listeners[..2], [None, Some(0)]);
    // Back in a config while it drains, it is still not served there.
    proxy.reload(config_with(&["admin", "web"])).unwrap();
    assert_eq!(proxy.current.load().listeners[..2], [None, Some(1)]);

    let again = proxy
        .reload_with(config_with(&["admin", "web"]), &opening("admin"))
        .unwrap_err();
    assert_eq!(
        again.to_string(),
        "listener `admin` has its sockets already"
    );
    let twice = proxy
        .reload_with(config_with(&["web"]), &closing("admin"))
        .unwrap_err();
    assert_eq!(
        twice.to_string(),
        "listener `admin` has no sockets to close"
    );
    let kept = proxy.free(1).unwrap_err();
    assert_eq!(kept.to_string(), "listener slot 1 is not draining");

    proxy.free(0).unwrap();
    assert_eq!(proxy.listeners()[0], None);
    assert_eq!(proxy.listen(&opening("admin")).unwrap().opened, [0]);
    assert_eq!(proxy.current.load().listeners[..2], [Some(0), Some(1)]);
    assert_eq!(proxy.metrics.listener(0).unwrap().accepted.get(), 0);
}

/// With every slot taken, a listener whose sockets are opened is refused, and takes none.
#[test]
fn a_listener_no_slot_is_free_for_is_refused() {
    let names: Vec<String> = (0..edgerush_config::MOST_LISTENERS)
        .map(|at| format!("l{at:02}"))
        .collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let proxy = Proxy::new(config_with(&names), NonZeroUsize::MIN).unwrap();
    let refused = proxy
        .reload_with(config_with(&["late"]), &opening("late"))
        .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "listener `late`: every listener's slot is taken"
    );
    assert!(proxy.listeners().iter().all(Option::is_some));
    assert!(
        !proxy
            .listeners()
            .iter()
            .flatten()
            .any(|name| name == "late")
    );
}

#[test]
fn an_endpoint_is_written_as_a_target_would_have_it() {
    assert_eq!(authorities(&["127.0.0.1:80"]), ["127.0.0.1:80"]);
    assert_eq!(authorities(&["[2001:db8::7]:8080"]), ["[2001:db8::7]:8080"]);
}

#[test]
fn the_target_keeps_its_path_and_query_at_the_endpoint() {
    let endpoint = &authorities(&["127.0.0.1:9002"])[0];
    for target in [
        "/cart/items?page=3",
        "http://shop.example.com/cart/items?page=3",
    ] {
        let target: Uri = target.parse().unwrap();
        assert_eq!(
            at_endpoint(&target, endpoint).unwrap(),
            "http://127.0.0.1:9002/cart/items?page=3"
        );
    }
}

/// A request a rule sends to an invalid backend is answered 500 by the data plane, and
/// counted under `invalid_backend`: Gateway API's answer for a reference the control plane
/// could not follow.
#[tokio::test]
async fn an_invalid_backend_is_answered_500_and_counted() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let config: Config = serde_saphyr::from_str(
                r#"
listeners: { web: { address: "127.0.0.1:0", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate } }
routes:
  - name: gone
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ invalid: "Service shop/gone does not exist", weight: 1 }] }
upstreams: {}
"#,
            )
            .unwrap();
            let (front, worker) = serving_config(&config).await;
            let answer = h1_answer(
                front,
                b"GET / HTTP/1.1\r\nhost: shop.example.com\r\nconnection: close\r\n\r\n",
            )
            .await;
            assert!(answer.starts_with("HTTP/1.1 500"), "{answer}");
            let counted = "edgerush_listener_local_answers_total{listener=\"web\",reason=\"invalid_backend\"} 1\n";
            assert!(worker.proxy.metrics().contains(counted));
        })
        .await;
}

#[test]
fn an_answer_of_our_own_is_a_status_and_nothing_else_and_is_counted() {
    let proxy = Proxy::new(config_with(&["web"]), NonZeroUsize::MIN).unwrap();
    let answer = proxy.answer(0, Answer::NoRoute);
    assert_eq!(answer.status(), 404);
    assert!(answer.headers().is_empty());
    let counted = "edgerush_listener_local_answers_total{listener=\"web\",reason=\"no_route\"} 1
";
    assert!(proxy.metrics().contains(counted));
}

#[test]
fn a_reload_is_counted_and_resets_nothing() {
    let proxy = Proxy::new(config_with(&["web"]), NonZeroUsize::MIN).unwrap();
    let _counted = proxy.answer(0, Answer::NoRoute);
    assert!(proxy.metrics().contains(
        "edgerush_config_reloads_total 0
"
    ));
    assert!(proxy.metrics().contains(
        "edgerush_config_last_reload_timestamp_seconds 0
"
    ));

    proxy.reload(config_with(&["web"])).unwrap();
    let scrape = proxy.metrics();
    assert!(
        scrape.contains(
            "edgerush_config_reloads_total 1
"
        ),
        "{scrape}"
    );
    assert!(
        !scrape.contains(
            "edgerush_config_last_reload_timestamp_seconds 0
"
        ),
        "{scrape}"
    );
    assert!(
        scrape.contains(
            "reason=\"no_route\"} 1
"
        ),
        "{scrape}"
    );
}

/// Requests held open across many reloads keep no superseded snapshot alive (10 §1, 13 §1):
/// what a request keeps across its waits is its endpoint and its rule, not the config it was
/// routed by. One waiting for its answer's head, one in the middle of an endless answer,
/// and an HTTP/2 stream waiting for its head, through twenty reloads: every snapshot a
/// reload replaced is gone while they are all still open.
#[tokio::test]
async fn requests_held_across_reloads_keep_no_superseded_snapshot() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, held) = scripted_upstream().await;
            let (front, worker) = serving_worker_and(upstream).await;
            let proxy = Arc::clone(worker.proxy());

            let mut waiting = TcpStream::connect(front).await.unwrap();
            waiting
                .write_all(b"GET /a/hold HTTP/1.1\r\nhost: a.test\r\n\r\n")
                .await
                .unwrap();
            let mut streaming = TcpStream::connect(front).await.unwrap();
            streaming
                .write_all(b"GET /a/endless HTTP/1.1\r\nhost: a.test\r\n\r\n")
                .await
                .unwrap();
            let mut some = [0; 4096];
            let read = within(streaming.read(&mut some)).await.unwrap();
            assert!(some[..read].starts_with(b"HTTP/1.1 200"));
            let mut send = h2_library_client(front, &::h2::client::Builder::new()).await;
            let request = Request::get("http://a.test/a/hold").body(()).unwrap();
            let (answer, _stream) = send.send_request(request, true).unwrap();
            until(|| held.borrow().len() == 2).await;

            let mut superseded = Vec::new();
            for _ in 0..20 {
                superseded.push(Arc::downgrade(&proxy.current.load_full()));
                proxy.reload(everything_to(upstream)).unwrap();
                // The streaming answer goes on meanwhile.
                let _read = within(streaming.read(&mut some)).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            let alive = superseded
                .iter()
                .filter(|snapshot| snapshot.strong_count() > 0)
                .count();
            assert_eq!(alive, 0, "superseded snapshots still alive");

            // All three still open.
            let mut nothing = [0; 1];
            let waited =
                tokio::time::timeout(Duration::from_millis(50), waiting.read(&mut nothing)).await;
            assert!(waited.is_err(), "the waiting request ended: {waited:?}");
            assert!(within(streaming.read(&mut some)).await.unwrap() > 0);
            let answered = tokio::time::timeout(Duration::from_millis(50), answer).await;
            assert!(answered.is_err(), "the HTTP/2 stream ended: {answered:?}");
        })
        .await;
}
