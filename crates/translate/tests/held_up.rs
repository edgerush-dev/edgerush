//! No one object holds up a data plane's config: with each of these beside it, whoever may
//! write the one, another namespace's route is served, in a config the data plane takes
//! ([04 §2](../../../../docs/04-control-plane.md)).

#![allow(
    clippy::unwrap_used,
    reason = "a test's own objects that do not read are a broken test"
)]

use boring::nid::Nid;
use edgerush_certificates::testing::{certificate, certificate_on};
use edgerush_certificates::{Identity, testing};
use edgerush_config::{Certificate, Rule, compile};
use edgerush_planes::rate_limit_policy::RateLimitPolicy;
use edgerush_translate::{AcceptedPolicy, Cluster, Plane, Translation, translate_from};
use k8s_openapi::api::core::v1::Secret;
use std::collections::BTreeMap;

/// The data plane `edge/web`, a Gateway every namespace adds listeners and routes to, and
/// the route `blog/other`, which each test has served whatever `shop` does.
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
    cluster.services.push(
        serde_saphyr::from_str(
            "metadata: { name: other, namespace: blog }
spec: { ports: [{ port: 80 }] }",
        )
        .unwrap(),
    );
    cluster.http_routes.push(
        serde_saphyr::from_str(
            "metadata: { name: other, namespace: blog }
spec:
  parentRefs: [{ name: web, namespace: edge }]
  hostnames: [blog.example.com]
  rules: [{ matches: [{ path: { type: PathPrefix, value: / } }], backendRefs: [{ name: other, port: 80 }] }]",
        )
        .unwrap(),
    );
    cluster
}

/// `cluster` translated, once the data plane takes its config and `blog/other` is served in
/// it.
fn taken(cluster: &Cluster) -> Translation {
    taken_with(cluster, "")
}

/// The same, for a data plane of these more settings.
fn taken_with(cluster: &Cluster, more: &str) -> Translation {
    taken_from(cluster, more, &[])
}

/// The same, for one served a config `accepted` applied in.
fn taken_from(cluster: &Cluster, more: &str, accepted: &[AcceptedPolicy]) -> Translation {
    let plane: Plane = serde_saphyr::from_str(&format!(
        "gateway: edge/web
cluster_domain: cluster.local
ingress_hosts_fall_through: false
ingress_https_redirect: true
ingress_https_redirect_max_age: 30
{more}"
    ))
    .unwrap();
    let translation = translate_from(&plane, cluster, accepted);
    let config = &translation.config;
    let refused: Vec<String> = compile(config)
        .err()
        .iter()
        .flatten()
        .map(ToString::to_string)
        .collect();
    assert_eq!(refused, [""; 0], "the data plane refuses the config");
    // What compiling does not look at and the data plane refuses a config for.
    for (name, certificate) in &config.certificates {
        assert_eq!(Identity::read(certificate).err(), None, "{name}");
    }
    let other = config
        .routes
        .iter()
        .find(|route| route.name == "httproute/blog/other/http")
        .unwrap();
    let forward = other.rules[0].forward.as_ref().unwrap();
    assert_eq!(
        forward.backends[0].upstream.as_deref(),
        Some("blog/other/80")
    );
    translation
}

/// The Secret `shop/<name>` holding `certificate`.
fn secret(name: &str, certificate: &Certificate) -> Secret {
    let mut secret: Secret = serde_saphyr::from_str(&format!(
        "{{ metadata: {{ name: {name}, namespace: shop }}, type: kubernetes.io/tls }}"
    ))
    .unwrap();
    secret.string_data = Some(BTreeMap::from([
        ("tls.crt".to_owned(), certificate.chain.clone()),
        ("tls.key".to_owned(), certificate.key.clone()),
    ]));
    secret
}

/// A ListenerSet `shop/<name>` of HTTPS listeners on port 443, one for each `hostname`,
/// presenting the Secret beside it.
fn listener_set(cluster: &mut Cluster, name: &str, listeners: &[(String, &str)]) {
    let listeners: String = listeners
        .iter()
        .enumerate()
        .map(|(at, (hostname, secret))| {
            format!(
                "    - {{ name: l{at}, port: 443, protocol: HTTPS, hostname: {hostname}, \
                 tls: {{ certificateRefs: [{{ name: {secret} }}] }} }}\n"
            )
        })
        .collect();
    cluster.listener_sets.push(
        serde_saphyr::from_str(&format!(
            "metadata: {{ name: {name}, namespace: shop }}
spec:
  parentRef: {{ name: web, namespace: edge }}
  listeners:
{listeners}"
        ))
        .unwrap(),
    );
}

/// A Secret whose certificate TLS cannot present, though it and its key are a pair, is said
/// of the listener that names it, and the listener beside it is served.
#[test]
fn a_certificate_tls_cannot_present_is_left_out_alone() {
    let authority = testing::Authority::new("root").issue_authority("intermediate");
    let p224 = certificate_on(&["shop.example.com"], Nid::SECP224R1);
    for unpresentable in [authority, p224] {
        let mut cluster = cluster();
        cluster.secrets.push(secret("bad", &unpresentable));
        cluster
            .secrets
            .push(secret("good", &certificate(&["good.example.com"])));
        let bad = ("shop.example.com".to_owned(), "bad");
        let good = ("good.example.com".to_owned(), "good");
        listener_set(&mut cluster, "team", &[bad, good]);
        let translation = taken(&cluster);
        let certificates: Vec<&String> = translation.config.certificates.keys().collect();
        assert_eq!(certificates, ["shop/good"]);
        let said: Vec<String> = translation.report.iter().map(ToString::to_string).collect();
        assert!(
            said.iter().any(|said| said.starts_with(
                "ListenerSet shop/team: listener l0: a certificate cannot be used: \
                 Secret shop/bad cannot be used: TLS cannot present the certificate"
            )),
            "{said:?}"
        );
    }
}

/// A Gateway's ListenerSets share one HTTPS port among more listeners than a Gateway holds,
/// every one of them served.
#[test]
fn listener_sets_share_an_https_port_past_a_gateways_most_listeners() {
    let mut cluster = cluster();
    let names = |set: usize| (0..64).map(move |at| format!("l{at}.s{set}.example.com"));
    cluster
        .secrets
        .push(secret("own", &certificate(&["shop.example.com"])));
    for set in 0..5 {
        let listeners: Vec<(String, &str)> = names(set).map(|name| (name, "own")).collect();
        listener_set(&mut cluster, &format!("s{set}"), &listeners);
    }
    let translation = taken(&cluster);
    let tls = translation.config.listeners["port-443"]
        .tls
        .as_ref()
        .unwrap();
    assert_eq!(tls.shared_by.len(), 5 * 64);
}

/// A route the data plane would refuse is dropped by itself whatever each port's settings
/// say, a tunnel idle bound on an HTTPS port that passes nothing through among them: its own
/// check rests on listeners that compile, and without them every route went unchecked.
#[test]
fn a_route_is_checked_alone_whatever_its_ports_settings() {
    let mut cluster = cluster();
    cluster
        .secrets
        .push(secret("own", &certificate(&["shop.example.com"])));
    let listener = ("shop.example.com".to_owned(), "own");
    listener_set(&mut cluster, "team", &[listener]);
    cluster.http_routes.push(
        serde_saphyr::from_str(
            "metadata: { name: bad, namespace: shop }
spec:
  parentRefs: [{ kind: ListenerSet, name: team }]
  rules: [{ matches: [{ path: { type: RegularExpression, value: /( } }] }]",
        )
        .unwrap(),
    );
    for settings in [
        "",
        "ports: { 443: { tunnel_idle_seconds: 60 } }",
        "ports: { 443: { tunnel_idle_seconds: 60, http3: { alt_svc_max_age: 60 }, \
         forward_client_certificate: true, path_parameters: ignore, request_id: pass } }",
    ] {
        let translation = taken_with(&cluster, settings);
        let said: Vec<String> = translation.report.iter().map(ToString::to_string).collect();
        assert!(
            said.iter()
                .any(|said| said.starts_with("HTTPRoute shop/bad: rule 0")
                    && said.contains("invalid regular expression")),
            "{settings}: {said:?}"
        );
    }
}

/// Two policies accepted while each rule was under one of them, and a route's edit that
/// brings a rule under both, past the most limits a rule takes: neither policy is a change
/// to refuse, so that rule answers 500, saying why in the route's status, and the route's
/// other rule is served as every other route is.
#[test]
fn a_rule_a_routes_change_puts_over_the_most_limits_is_answered_500_alone() {
    let mut cluster = cluster();
    let policy = |name: &str, section: &str| -> RateLimitPolicy {
        let limits: String = (0..40)
            .map(|at| {
                format!(
                    "    - {{ name: {name}-{at}, key: Client, \
                     model: {{ bucket: {{ rate: 10/s, burst: 10 }} }} }}\n"
                )
            })
            .collect();
        serde_saphyr::from_str(&format!(
            "metadata: {{ name: {name}, namespace: shop, generation: 1 }}
spec:
  targetRefs: [{{ group: gateway.networking.k8s.io, kind: HTTPRoute, name: shop{section} }}]
  limits:
{limits}"
        ))
        .unwrap()
    };
    let policies = [
        policy("whole", ""),
        policy("checkout", ", sectionName: checkout"),
    ];
    let accepted: Vec<AcceptedPolicy> = policies.iter().map(AcceptedPolicy::of).collect();
    cluster.rate_limit_policies.extend(policies);
    cluster.services.push(
        serde_saphyr::from_str(
            "metadata: { name: shop, namespace: shop }\nspec: { ports: [{ port: 80 }] }",
        )
        .unwrap(),
    );
    cluster.http_routes.push(
        serde_saphyr::from_str(
            "metadata: { name: shop, namespace: shop }
spec:
  parentRefs: [{ name: web, namespace: edge }]
  hostnames: [shop.example.com]
  rules:
    - name: checkout
      matches: [{ path: { type: PathPrefix, value: /checkout } }]
      backendRefs: [{ name: shop, port: 80 }]
    - matches: [{ path: { type: PathPrefix, value: / } }]
      backendRefs: [{ name: shop, port: 80 }]",
        )
        .unwrap(),
    );
    let translation = taken_from(&cluster, "rate_limiting: { mode: local }", &accepted);
    let applied: Vec<&str> = translation
        .rate_limit_policies
        .iter()
        .map(|policy| policy.name.as_str())
        .collect();
    assert_eq!(applied, ["checkout", "whole"], "neither refused");
    let route = translation
        .config
        .routes
        .iter()
        .find(|route| route.name == "httproute/shop/shop/http")
        .unwrap();
    let [checkout, rest] = &route.rules[..] else {
        panic!("{:?}", route.rules);
    };
    let backend = |rule: &Rule| rule.forward.as_ref().unwrap().backends[0].clone();
    assert_eq!(backend(checkout).upstream, None);
    assert!(backend(checkout).invalid.is_some());
    assert_eq!(checkout.matches.len(), 1, "what it matched");
    assert_eq!(backend(rest).upstream.as_deref(), Some("shop/shop/80"));
    assert_eq!(rest.rate_limits.len(), 40);
    let said: Vec<String> = translation
        .route_statuses
        .iter()
        .map(ToString::to_string)
        .filter(|said| said.contains("shop/shop"))
        .collect();
    assert!(
        said.concat().contains(
            "PartiallyInvalid=True/UnsupportedValue (Dropped Rule: rule 0 of route \
             httproute/shop/shop/http answers 500 for all it matches: it is under 80 limits, \
             more than the 64 a rule takes)"
        ),
        "{said:?}"
    );
}
