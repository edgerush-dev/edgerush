//! The worked example of rate limits, `examples/kubernetes/rate-limits`, translated as its
//! README tells it: what the teams apply, with what the operator makes of their DataPlane
//! (`tests/rate-limits-example`), translates with nothing said; with the mistakes beside
//! them, each RateLimitPolicy refused is said with why, and a target not there or
//! forwarding nothing is a note. And that of clients kept on their pods,
//! `examples/kubernetes/session-persistence`, which `kind/discovery.sh` applies to a cluster.

#![allow(
    clippy::panic,
    reason = "test set-up: an example that cannot be read fails the test the way it would"
)]

use edgerush_config::compile;
use edgerush_gateway_api::gateway::Gateway;
use edgerush_gateway_api::gateway_class::GatewayClass;
use edgerush_gateway_api::grpc_route::GRPCRoute;
use edgerush_gateway_api::http_route::HTTPRoute;
use edgerush_gateway_api::listener_set::ListenerSet;
use edgerush_planes::filter::Filter;
use edgerush_planes::rate_limit_policy::RateLimitPolicy;
use edgerush_planes::traffic_policy::TrafficPolicy;
use edgerush_translate::{Cluster, Plane, Translation, translate};
use k8s_openapi::api::core::v1::{Namespace, Service};
use k8s_openapi::api::networking::v1::{Ingress, IngressClass};
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

/// A manifest of a kind the example holds that translation reads, or another, passed over:
/// the ControlPlane and DataPlane are the operator's to read.
#[derive(Deserialize)]
#[serde(tag = "kind")]
enum Manifest {
    IngressClass(Box<IngressClass>),
    Ingress(Box<Ingress>),
    Service(Box<Service>),
    GatewayClass(Box<GatewayClass>),
    Gateway(Box<Gateway>),
    ListenerSet(Box<ListenerSet>),
    HTTPRoute(Box<HTTPRoute>),
    GRPCRoute(Box<GRPCRoute>),
    RateLimitPolicy(Box<RateLimitPolicy>),
    TrafficPolicy(Box<TrafficPolicy>),
    Filter(Box<Filter>),
    Namespace(Box<Namespace>),
    #[serde(other)]
    Other,
}

/// Every finding, a line each, a note marked as one, in the order the control plane logs
/// them.
fn said(translation: &Translation) -> Vec<String> {
    translation
        .report
        .iter()
        .map(|finding| {
            if finding.problem.is_note() {
                format!("note: {finding}")
            } else {
                finding.to_string()
            }
        })
        .chain(translation.unresolved.iter().map(ToString::to_string))
        .chain(translation.tls.iter().map(ToString::to_string))
        .chain(translation.shadowed.iter().map(ToString::to_string))
        .chain(translation.taken.iter().map(ToString::to_string))
        .collect()
}

fn read(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
        .replace("\r\n", "\n")
}

/// Every object of `files` that translation reads.
fn cluster(files: &[PathBuf]) -> Cluster {
    let mut cluster = Cluster::default();
    for file in files {
        for manifest in serde_saphyr::from_multiple::<Manifest>(&read(file))
            .unwrap_or_else(|error| panic!("{}: {error}", file.display()))
        {
            match manifest {
                Manifest::IngressClass(class) => cluster.ingress_classes.push(*class),
                Manifest::Ingress(ingress) => cluster.ingresses.push(*ingress),
                Manifest::Service(service) => cluster.services.push(*service),
                Manifest::GatewayClass(class) => cluster.gateway_classes.push(*class),
                Manifest::Gateway(gateway) => cluster.gateways.push(*gateway),
                Manifest::ListenerSet(set) => cluster.listener_sets.push(*set),
                Manifest::HTTPRoute(route) => cluster.http_routes.push(*route),
                Manifest::GRPCRoute(route) => cluster.grpc_routes.push(*route),
                Manifest::RateLimitPolicy(policy) => cluster.rate_limit_policies.push(*policy),
                Manifest::TrafficPolicy(policy) => cluster.traffic_policies.push(*policy),
                Manifest::Filter(filter) => cluster.filters.push(*filter),
                Manifest::Namespace(namespace) => cluster.namespaces.push(*namespace),
                Manifest::Other => {}
            }
        }
    }
    cluster
}

#[test]
fn the_rate_limits_example_translates_and_its_mistakes_are_said() {
    // The example's translation, of its manifests, what the operator makes, and `more`.
    let translated = |more: &[PathBuf]| -> Translation {
        let example =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/kubernetes/rate-limits");
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rate-limits-example");
        let mut files: Vec<PathBuf> = fs::read_dir(example.join("manifests"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        files.sort();
        files.push(fixtures.join("made-by-the-operator.yaml"));
        files.extend(more.iter().map(|relative| example.join(relative)));
        let mut cluster = cluster(&files);
        // The Secrets the listeners name are cert-manager's, made in the cluster.
        cluster.secrets_assumed = true;
        let plane: Plane = serde_saphyr::from_str(&read(&fixtures.join("plane.yaml"))).unwrap();
        translate(&plane, &cluster)
    };
    let clean = translated(&[]);
    assert_eq!(said(&clean), Vec::<String>::new());
    assert_eq!(
        (
            clean.config.routes.len(),
            clean.config.upstreams.len(),
            clean.passed_over
        ),
        (11, 8, 0)
    );
    assert!(compile(&clean.config).is_ok());

    let mistaken = translated(&[PathBuf::from("mistakes.yaml")]);
    assert_eq!(
        said(&mistaken),
        [
            "RateLimitPolicy search/search-bad-rate: the data plane would refuse it: limit `search-suggest-per-ip`: `model.bucket.rate`: `100/sec` is not a rate: a number of at least 1, `/`, and `s`, `min`, `h` or `d`",
            "RateLimitPolicy shop/shop-products: refused: its limit `search-per-ip` has the name of RateLimitPolicy search/search's, which holds it",
            "note: RateLimitPolicy edge/platform-redirects: applies nothing to HTTPRoute edge/to-https section redirect, which forwards nothing: a rule that redirects is under no limits",
            "note: RateLimitPolicy legacy/legacy-billing-backend: applies nothing to Service legacy/billing: it is not there",
            "RateLimitPolicy legacy/legacy-billing-backend: none of its targets is there, so it applies nothing and has no status",
            "note: RateLimitPolicy shop/shop-checkout-typo: applies nothing to HTTPRoute shop/storefront section checkuot: it has no rule `checkuot`",
        ]
    );
    assert_eq!(
        (
            mistaken.config.routes.len(),
            mistaken.config.upstreams.len()
        ),
        (11, 8)
    );
    assert!(compile(&mistaken.config).is_ok());
}

#[test]
fn the_session_persistence_example_keeps_clients_by_a_cookie_of_the_services() {
    let example = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/kubernetes/session-persistence/manifests.yaml");
    let mut cluster = cluster(&[example]);
    // The class the operator makes of the DataPlane.
    cluster.ingress_classes = vec![
        serde_saphyr::from_str(
            "{ metadata: { name: edge.web }, spec: { controller: edgerush.dev/ingress-controller } }",
        )
        .unwrap(),
    ];
    let plane: Plane = serde_saphyr::from_str(
        "{ ingress_class: edge.web, cluster_domain: cluster.local, ingress_hosts_fall_through: false, ingress_https_redirect: true, ingress_https_redirect_max_age: 30 }",
    )
    .unwrap();
    let translation = translate(&plane, &cluster);
    assert_eq!(said(&translation), Vec::<String>::new());
    let kept: Vec<(&str, bool)> = translation
        .config
        .upstreams
        .iter()
        .map(|(name, upstream)| (name.as_str(), upstream.session_persistence.is_some()))
        .collect();
    assert_eq!(kept, [("shop/cart/http", true)]);
    let statuses: Vec<String> = translation
        .traffic_policy_statuses
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        statuses,
        ["TrafficPolicy shop/cart, generation 0, of IngressClass edge.web: Accepted=True/Accepted"]
    );
    assert!(compile(&translation.config).is_ok());
}
