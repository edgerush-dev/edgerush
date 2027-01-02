//! Golden tests: manifests in, the config and report expected out.
//!
//! Each directory under `tests/golden/` is a case: `manifests.yaml`, the objects as
//! `kubectl apply` would take them; `config.yaml`, the config expected, written as the
//! development harness's file is, without the certificates' contents, which a config file
//! does not hold, nor its limits; where the case says, `limits.yaml`, the limits the config
//! carries, written as the limits file is (none otherwise); `report.txt`, the report expected, a finding a line, what was left out
//! first, then the paths whose backend is not there, then what of a `tls` is not served as
//! it lists it, then the paths shadowed; where the case says, `certificates.txt`, the names of the
//! certificates the config carries, a line each (none otherwise); where the case says,
//! `sets.txt`, the sets of API keys and of users the config carries, which a config file
//! does not hold either, each its kind and name on a line, then its lines, indented (none
//! otherwise); and, where the case says, `passed-over.txt`, how many Ingresses were another data plane's; and, where the case
//! says, `gateway.txt`, what was made of the data plane's Gateway's listeners, a line each
//! (none otherwise: the data plane is no Gateway, or names one not there or not ours); and,
//! where the case says, `routes.txt`, what became of each HTTPRoute's parents of that
//! Gateway, then each GRPCRoute's, then each TLSRoute's, each TCPRoute's and each UDPRoute's,
//! a line each (none otherwise); and, where the case says,
//! `status.txt`, what the
//! status of that Gateway, each of its listeners, each route's parent of it and each
//! BackendTLSPolicy of it as an ancestor is to say, then each RateLimitPolicy's of the
//! ancestors it reaches, then each AuthPolicy's, each RoutePolicy's, each
//! AccessPolicy's and each TrafficPolicy's,
//! a line each; and, where the case says, `accepted.txt`, the version of each RateLimitPolicy
//! that applies, a line each. The report's last lines are the hosts a claim of one API takes
//! from the other's, then why the data plane traces nothing though it is asked to. And `events.txt`, what the control plane tells in Events of the objects
//! with no status to say it in, a line each (none otherwise). The data plane's settings are
//! `tests/golden/plane.yaml`, unless the case has its own, and the control plane's system
//! trusts no authority, unless the case has `system.pem`, the certificates it does; the
//! objects of `tests/golden/shared.yaml` go with every case's. Every namespace is watched,
//! unless the case lists those that are in `watched.txt`, a line each. No RateLimitPolicy was
//! accepted before, unless the case has `accepted.yaml`, the versions that were, written as
//! their manifests are. Every config translated must also pass the data plane's own `compile`,
//! and, written as YAML as the control plane writes it, read back the same; and the Ingresses
//! it says it served must be those its config's routes are of.

use edgerush_config::{Config, compile};
use edgerush_gateway_api::backend_tls_policy::BackendTLSPolicy;
use edgerush_gateway_api::gateway::Gateway;
use edgerush_gateway_api::gateway_class::GatewayClass;
use edgerush_gateway_api::grpc_route::GRPCRoute;
use edgerush_gateway_api::http_route::HTTPRoute;
use edgerush_gateway_api::listener_set::ListenerSet;
use edgerush_gateway_api::reference_grant::ReferenceGrant;
use edgerush_gateway_api::tcp_route::TCPRoute;
use edgerush_gateway_api::tls_route::TLSRoute;
use edgerush_gateway_api::udp_route::UDPRoute;
use edgerush_planes::access_policy::AccessPolicy;
use edgerush_planes::auth_policy::AuthPolicy;
use edgerush_planes::filter::Filter;
use edgerush_planes::rate_limit_policy::RateLimitPolicy;
use edgerush_planes::route_policy::RoutePolicy;
use edgerush_planes::traffic_policy::TrafficPolicy;
use edgerush_translate::{AcceptedPolicy, Cluster, Plane, translate_from};
use k8s_openapi::api::core::v1::{ConfigMap, Namespace, Secret, Service};
use k8s_openapi::api::networking::v1::{Ingress, IngressClass};
use serde::Deserialize;
use std::fs;
use std::path::Path;

/// A manifest of a kind translation reads.
#[derive(Deserialize)]
#[serde(tag = "kind")]
enum Manifest {
    IngressClass(Box<IngressClass>),
    Ingress(Box<Ingress>),
    Service(Box<Service>),
    Secret(Box<Secret>),
    GatewayClass(Box<GatewayClass>),
    Gateway(Box<Gateway>),
    ListenerSet(Box<ListenerSet>),
    HTTPRoute(Box<HTTPRoute>),
    GRPCRoute(Box<GRPCRoute>),
    TLSRoute(Box<TLSRoute>),
    TCPRoute(Box<TCPRoute>),
    UDPRoute(Box<UDPRoute>),
    ReferenceGrant(Box<ReferenceGrant>),
    BackendTLSPolicy(Box<BackendTLSPolicy>),
    RateLimitPolicy(Box<RateLimitPolicy>),
    AuthPolicy(Box<AuthPolicy>),
    RoutePolicy(Box<RoutePolicy>),
    AccessPolicy(Box<AccessPolicy>),
    TrafficPolicy(Box<TrafficPolicy>),
    Filter(Box<Filter>),
    ConfigMap(Box<ConfigMap>),
    Namespace(Box<Namespace>),
}

#[test]
fn every_case_translates_to_its_config_and_report() {
    let read = |path: &Path| {
        fs::read_to_string(path)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
            .replace("\r\n", "\n")
    };
    let cluster = |manifests: &str| {
        let mut cluster = Cluster::default();
        for manifest in serde_saphyr::from_multiple::<Manifest>(manifests).unwrap() {
            match manifest {
                Manifest::IngressClass(class) => cluster.ingress_classes.push(*class),
                Manifest::Ingress(ingress) => cluster.ingresses.push(*ingress),
                Manifest::Service(service) => cluster.services.push(*service),
                Manifest::Secret(secret) => cluster.secrets.push(*secret),
                Manifest::GatewayClass(class) => cluster.gateway_classes.push(*class),
                Manifest::Gateway(gateway) => cluster.gateways.push(*gateway),
                Manifest::ListenerSet(set) => cluster.listener_sets.push(*set),
                Manifest::HTTPRoute(route) => cluster.http_routes.push(*route),
                Manifest::GRPCRoute(route) => cluster.grpc_routes.push(*route),
                Manifest::TLSRoute(route) => cluster.tls_routes.push(*route),
                Manifest::TCPRoute(route) => cluster.tcp_routes.push(*route),
                Manifest::UDPRoute(route) => cluster.udp_routes.push(*route),
                Manifest::ReferenceGrant(grant) => cluster.reference_grants.push(*grant),
                Manifest::BackendTLSPolicy(policy) => cluster.backend_tls_policies.push(*policy),
                Manifest::RateLimitPolicy(policy) => cluster.rate_limit_policies.push(*policy),
                Manifest::AuthPolicy(policy) => cluster.auth_policies.push(*policy),
                Manifest::RoutePolicy(policy) => cluster.route_policies.push(*policy),
                Manifest::AccessPolicy(policy) => cluster.access_policies.push(*policy),
                Manifest::TrafficPolicy(policy) => cluster.traffic_policies.push(*policy),
                Manifest::Filter(filter) => cluster.filters.push(*filter),
                Manifest::ConfigMap(map) => cluster.config_maps.push(*map),
                Manifest::Namespace(namespace) => cluster.namespaces.push(*namespace),
            }
        }
        cluster
    };
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    let shared: Plane = serde_saphyr::from_str(&read(&root.join("plane.yaml"))).unwrap();
    let mut cases: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_dir())
        .collect();
    cases.sort();
    assert!(!cases.is_empty(), "no cases under {}", root.display());
    for case in cases {
        let name = case.file_name().unwrap().to_string_lossy().into_owned();
        let own = case.join("plane.yaml");
        let mut plane: Plane = if own.exists() {
            serde_saphyr::from_str(&read(&own)).unwrap()
        } else {
            shared.clone()
        };
        let system = case.join("system.pem");
        if system.exists() {
            plane.system_authorities = vec![read(&system)];
        }
        // Every case has the objects every cluster of the tests has: an IngressClass `edge`
        // that names this controller.
        let manifests = format!(
            "{}---
{}",
            read(&root.join("shared.yaml")),
            read(&case.join("manifests.yaml"))
        );
        let mut cluster = cluster(&manifests);
        let watched = case.join("watched.txt");
        if watched.exists() {
            cluster.watched = Some(read(&watched).lines().map(str::to_owned).collect());
        }
        let accepted = case.join("accepted.yaml");
        let accepted: Vec<AcceptedPolicy> = if accepted.exists() {
            serde_saphyr::from_multiple::<RateLimitPolicy>(&read(&accepted))
                .unwrap_or_else(|error| panic!("{name}: accepted.yaml: {error}"))
                .iter()
                .map(AcceptedPolicy::of)
                .collect()
        } else {
            Vec::new()
        };
        let translation = translate_from(&plane, &cluster, &accepted);
        let listed = case.join("accepted.txt");
        if listed.exists() {
            let applied: Vec<String> = translation
                .rate_limit_policies
                .iter()
                .map(|applied| {
                    format!(
                        "RateLimitPolicy {}/{}: generation {}",
                        applied.namespace,
                        applied.name,
                        applied.generation.unwrap_or_default()
                    )
                })
                .collect();
            let expected: Vec<String> = read(&listed).lines().map(str::to_owned).collect();
            assert_eq!(applied, expected, "{name}: the RateLimitPolicies applied");
        }
        // How many Ingresses were another data plane's, where the case says.
        let passed_over = case.join("passed-over.txt");
        if passed_over.exists() {
            let expected: usize = read(&passed_over).trim().parse().unwrap();
            assert_eq!(translation.passed_over, expected, "{name}: passed over");
        }
        let mut expected: Config = serde_saphyr::from_str(&read(&case.join("config.yaml")))
            .unwrap_or_else(|error| panic!("{name}: config.yaml: {error}"));
        let limits = case.join("limits.yaml");
        if limits.exists() {
            expected.limits = Some(
                serde_saphyr::from_str(&read(&limits))
                    .unwrap_or_else(|error| panic!("{name}: limits.yaml: {error}")),
            );
        }
        let mut config = translation.config.clone();
        let certificates: Vec<String> = std::mem::take(&mut config.certificates)
            .into_keys()
            .collect();
        let mut sets = Vec::new();
        let held = [
            ("api keys", std::mem::take(&mut config.api_keys)),
            ("users", std::mem::take(&mut config.users)),
        ];
        for (kind, held) in held {
            for (set, text) in held {
                sets.push(format!("{kind} {set}"));
                sets.extend(text.lines().map(|line| format!("  {line}")));
            }
        }
        assert_eq!(config, expected, "{name}: config");
        let written = serde_saphyr::to_string(&config).unwrap();
        let read_back: Config = serde_saphyr::from_str(&written)
            .unwrap_or_else(|error| panic!("{name}: the config written: {error}\n{written}"));
        // Written, a config holds no limits, as a config file never does.
        let unlimited = Config {
            limits: None,
            ..config.clone()
        };
        assert_eq!(
            read_back, unlimited,
            "{name}: the config written, read back"
        );
        let listed = case.join("certificates.txt");
        let expected: Vec<String> = if listed.exists() {
            read(&listed).lines().map(str::to_owned).collect()
        } else {
            Vec::new()
        };
        assert_eq!(certificates, expected, "{name}: certificates");
        let listed = case.join("sets.txt");
        let expected: Vec<String> = if listed.exists() {
            read(&listed).lines().map(str::to_owned).collect()
        } else {
            Vec::new()
        };
        assert_eq!(sets, expected, "{name}: sets");
        let report: Vec<String> = translation
            .report
            .iter()
            .map(ToString::to_string)
            .chain(translation.unresolved.iter().map(ToString::to_string))
            .chain(translation.tls.iter().map(ToString::to_string))
            .chain(translation.shadowed.iter().map(ToString::to_string))
            .chain(translation.taken.iter().map(ToString::to_string))
            .chain(
                translation
                    .untraced
                    .iter()
                    .map(|why| format!("the data plane traces nothing: {why}")),
            )
            .collect();
        let expected: Vec<String> = read(&case.join("report.txt"))
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(report, expected, "{name}: report");
        let listed = case.join("events.txt");
        let told: Vec<String> = translation.told().iter().map(ToString::to_string).collect();
        let expected: Vec<String> = if listed.exists() {
            read(&listed).lines().map(str::to_owned).collect()
        } else {
            Vec::new()
        };
        assert_eq!(told, expected, "{name}: what Events tell");
        let listed = case.join("gateway.txt");
        let listeners: Option<Vec<String>> = translation
            .gateway
            .as_ref()
            .map(|gateway| gateway.listeners.iter().map(ToString::to_string).collect());
        let expected: Option<Vec<String>> = listed
            .exists()
            .then(|| read(&listed).lines().map(str::to_owned).collect());
        assert_eq!(listeners, expected, "{name}: the Gateway's listeners");
        let listed = case.join("routes.txt");
        let routes: Vec<String> = translation
            .http_routes
            .iter()
            .chain(&translation.grpc_routes)
            .chain(&translation.tls_routes)
            .chain(&translation.tcp_routes)
            .chain(&translation.udp_routes)
            .flat_map(|outcome| {
                outcome
                    .to_string()
                    .lines()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect();
        let expected: Vec<String> = if listed.exists() {
            read(&listed).lines().map(str::to_owned).collect()
        } else {
            Vec::new()
        };
        assert_eq!(routes, expected, "{name}: the routes' parents");
        let listed = case.join("status.txt");
        if listed.exists() {
            let said: Vec<String> = translation
                .gateway_status
                .iter()
                .map(ToString::to_string)
                .chain(translation.route_statuses.iter().map(ToString::to_string))
                .chain(translation.policy_statuses.iter().map(ToString::to_string))
                .chain(
                    translation
                        .limit_policy_statuses
                        .iter()
                        .map(ToString::to_string),
                )
                .chain(
                    translation
                        .auth_policy_statuses
                        .iter()
                        .map(ToString::to_string),
                )
                .chain(
                    translation
                        .route_policy_statuses
                        .iter()
                        .map(ToString::to_string),
                )
                .chain(
                    translation
                        .access_policy_statuses
                        .iter()
                        .map(ToString::to_string),
                )
                .chain(
                    translation
                        .traffic_policy_statuses
                        .iter()
                        .map(ToString::to_string),
                )
                .flat_map(|said| said.lines().map(str::to_owned).collect::<Vec<_>>())
                .collect();
            let expected: Vec<String> = read(&listed).lines().map(str::to_owned).collect();
            assert_eq!(said, expected, "{name}: status");
        }
        // The Ingresses served are those the config's routes are of, each route named
        // `ingress/<namespace>/<name>/...`.
        let mut of_routes: Vec<String> = translation
            .config
            .routes
            .iter()
            .filter_map(|route| {
                let mut parts = route.name.strip_prefix("ingress/")?.splitn(3, '/');
                Some(format!("{}/{}", parts.next()?, parts.next()?))
            })
            .collect();
        of_routes.sort();
        of_routes.dedup();
        let mut served: Vec<String> = translation
            .served
            .iter()
            .map(|object| {
                assert_eq!(object.kind, "Ingress", "{name}: served");
                format!("{}/{}", object.namespace, object.name)
            })
            .collect();
        served.sort();
        assert_eq!(served, of_routes, "{name}: the Ingresses served");
        // Every Ingress is claimed or passed over, and every one served is claimed.
        let ingresses = serde_saphyr::from_multiple::<Manifest>(&manifests)
            .unwrap()
            .into_iter()
            .filter(|manifest| matches!(manifest, Manifest::Ingress(_)))
            .count();
        assert_eq!(
            translation.claimed.len() + translation.passed_over,
            ingresses,
            "{name}: the Ingresses claimed and passed over"
        );
        for object in &translation.served {
            assert!(
                translation.claimed.contains(object),
                "{name}: {object} served, not claimed"
            );
        }
        if let Err(problems) = compile(&translation.config) {
            let problems: Vec<String> = problems.iter().map(ToString::to_string).collect();
            panic!("{name}: the data plane refuses its config: {problems:?}");
        }
    }
}
