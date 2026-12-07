use super::*;
use crate::{Plane, Translation, translate};
use edgerush_config::Route;
use edgerush_planes::platform_defaults::PlatformDefaultsKeyFetch;

/// A key set the data plane takes: one RSA key of 2048 bits.
fn good() -> String {
    format!(
        r#"{{"keys":[{{"kty":"RSA","n":"{}wQ","e":"AQAB"}}]}}"#,
        "wcHB".repeat(85)
    )
}

/// A key set whose one key is a point off its curve: the key set takes it, BoringSSL
/// does not.
const OFF_CURVE: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","x":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","y":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"}]}"#;

/// A key set holding private material, which the data plane refuses whole.
fn private() -> String {
    format!(
        r#"{{"keys":[{{"kty":"RSA","n":"{}wQ","e":"AQAB","d":"AQAB"}}]}}"#,
        "wcHB".repeat(85)
    )
}

/// The data plane: the Gateway shop/web, and Ingresses of class `edge`.
const PLANE: &str = "ingress_class: edge
gateway: shop/web
cluster_domain: cluster.local
ingress_hosts_fall_through: false
ingress_https_redirect: false
ingress_https_redirect_max_age: 30
";

/// The cluster: the Gateway shop/web with one listener; the HTTPRoute shop/web, its rule
/// `health` and a rule of no name, and the HTTPRoute shop/other, attached to it; the
/// Ingress shop/web of class `edge`; and `policies`, AuthPolicies written as YAML.
fn cluster(policies: &str) -> Cluster {
    fn one<T: serde::de::DeserializeOwned>(yaml: &str) -> T {
        serde_saphyr::from_str(yaml).unwrap()
    }
    Cluster {
        ingress_classes: vec![one(
            "{ metadata: { name: edge }, spec: { controller: edgerush.dev/ingress-controller } }",
        )],
        gateway_classes: vec![one(
            "{ metadata: { name: edgerush }, spec: { controllerName: edgerush.dev/gateway-controller } }",
        )],
        gateways: vec![one("metadata: { name: web, namespace: shop }
spec:
  gatewayClassName: edgerush
  listeners: [{ name: http, port: 8080, protocol: HTTP }]
")],
        http_routes: vec![
            one("metadata: { name: web, namespace: shop }
spec:
  parentRefs: [{ name: web }]
  hostnames: [web.example.com]
  rules:
    - name: health
      matches: [{ path: { type: PathPrefix, value: /health } }]
      backendRefs: [{ name: web, port: 80 }]
    - backendRefs: [{ name: web, port: 80 }]
"),
            one("metadata: { name: other, namespace: shop }
spec:
  parentRefs: [{ name: web }]
  hostnames: [other.example.com]
  rules: [{ backendRefs: [{ name: web, port: 80 }] }]
"),
        ],
        ingresses: vec![one("metadata: { name: web, namespace: shop }
spec:
  ingressClassName: edge
  rules:
    - host: shop.example.com
      http:
        paths:
          - { path: /, pathType: Prefix, backend: { service: { name: web, port: { number: 80 } } } }
")],
        services: vec![one(
            "{ metadata: { name: web, namespace: shop }, spec: { ports: [{ name: http, port: 80 }] } }",
        )],
        auth_policies: serde_saphyr::from_multiple(policies).unwrap(),
        ..Cluster::default()
    }
}

/// The AuthPolicy `name` of namespace `shop`, made on day `day` of 2026, on `targets`
/// (YAML), asking `asks` (YAML, `jwt:` or `anonymous:`).
fn policy(name: &str, day: u8, targets: &str, asks: &str) -> String {
    format!(
        "metadata:
  name: {name}
  namespace: shop
  generation: 1
  creationTimestamp: \"2026-01-{day:02}T00:00:00Z\"
spec:
  targetRefs: {targets}
  {asks}
---
"
    )
}

/// `jwt:` trusting `issuer` with the key set `keys`.
fn jwt(issuer: &str, keys: &str) -> String {
    format!("jwt: {{ issuers: [{{ issuer: '{issuer}', jwks: {{ inline: '{keys}' }} }}] }}")
}

/// A target of kind `kind` named `name`, with `section` if some.
fn on(kind: &str, name: &str, section: Option<&str>) -> String {
    let group = if kind == "Ingress" {
        "networking.k8s.io"
    } else {
        "gateway.networking.k8s.io"
    };
    match section {
        Some(section) => {
            format!("[{{ group: {group}, kind: {kind}, name: {name}, sectionName: {section} }}]")
        }
        None => format!("[{{ group: {group}, kind: {kind}, name: {name} }}]"),
    }
}

fn translated(policies: &str) -> Translation {
    let plane: Plane = serde_saphyr::from_str(PLANE).unwrap();
    let translation = translate(&plane, &cluster(policies));
    assert!(
        edgerush_config::compile(&translation.config).is_ok(),
        "the data plane takes the config: {:?}",
        edgerush_config::compile(&translation.config).err()
    );
    translation
}

/// The auth of each rule of the route whose name starts `route`, in order.
fn auth_of(translation: &Translation, route: &str) -> Vec<Option<RuleAuth>> {
    let routes: Vec<&Route> = translation
        .config
        .routes
        .iter()
        .filter(|config| config.name.starts_with(route))
        .collect();
    assert!(!routes.is_empty(), "no route {route}");
    routes[0]
        .rules
        .iter()
        .map(|rule| rule.auth.clone())
        .collect()
}

/// A rule's auth trusting the issuers named `names`.
fn trusting(names: &[&str]) -> Option<RuleAuth> {
    Some(RuleAuth::Jwt(JwtAuth {
        issuers: names.iter().map(|&name| name.to_owned()).collect(),
        forward_token: false,
    }))
}

fn report(translation: &Translation) -> Vec<String> {
    translation.report.iter().map(ToString::to_string).collect()
}

fn statuses(translation: &Translation) -> Vec<String> {
    translation
        .auth_policy_statuses
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// A rule's policy, else its route's, else the Gateway's, applies, whole: `anonymous` on a
/// rule opens it under the route's; the Gateway's covers the Ingress the data plane serves
/// and the route of no policy. Each replaced policy says which replace it.
#[test]
fn the_most_specific_applies_whole_and_the_gateways_covers_ingresses() {
    let keys = good();
    let policies = [
        policy(
            "gateway",
            1,
            &on("Gateway", "web", None),
            &jwt("https://gw.example/", &keys),
        ),
        policy(
            "route",
            2,
            &on("HTTPRoute", "web", None),
            &jwt("https://route.example/", &keys),
        ),
        policy(
            "health",
            3,
            &on("HTTPRoute", "web", Some("health")),
            "anonymous: {}",
        ),
    ]
    .concat();
    let translation = translated(&policies);
    assert_eq!(
        auth_of(&translation, "httproute/shop/web/"),
        [None, trusting(&["shop/route/0"])]
    );
    assert_eq!(
        auth_of(&translation, "httproute/shop/other/"),
        [trusting(&["shop/gateway/0"])]
    );
    assert_eq!(
        auth_of(&translation, "ingress/shop/web/"),
        [trusting(&["shop/gateway/0"])]
    );
    assert_eq!(
        translation.config.issuers.keys().collect::<Vec<_>>(),
        ["shop/gateway/0", "shop/route/0"]
    );
    assert_eq!(report(&translation), Vec::<String>::new());
    assert_eq!(
        statuses(&translation),
        [
            "AuthPolicy shop/gateway, generation 1, of Gateway shop/web: Accepted=True/Accepted; \
             ResolvedRefs=True/ResolvedRefs; Overridden=True/Overridden (replaced, whole, by \
             AuthPolicy shop/route, AuthPolicy shop/health)",
            "AuthPolicy shop/route, generation 1, of Gateway shop/web: Accepted=True/Accepted; \
             ResolvedRefs=True/ResolvedRefs; Overridden=True/Overridden (replaced, whole, by \
             AuthPolicy shop/health)",
            "AuthPolicy shop/health, generation 1, of Gateway shop/web: Accepted=True/Accepted",
        ]
    );
    // Each holder is said on what it targets: the rule's on its route.
    let gateway = translation.gateway_status.as_ref().unwrap();
    assert!(gateway.conditions.iter().any(|condition| {
        condition.kind == AUTH_AFFECTED
            && condition.message == "affected by AuthPolicy shop/gateway"
    }));
    let web = translation
        .route_statuses
        .iter()
        .find(|route| route.route.name == "web")
        .unwrap();
    assert!(web.parents[0].conditions.iter().any(|condition| {
        condition.kind == AUTH_AFFECTED
            && condition.message == "affected by AuthPolicy shop/route, AuthPolicy shop/health"
    }));
}

/// Of two on one target, the older holds it; the younger applies to its other targets
/// still, and says which it lost.
#[test]
fn of_two_on_one_target_the_older_holds_it_and_the_younger_its_others() {
    let keys = good();
    let both = "[{ group: gateway.networking.k8s.io, kind: HTTPRoute, name: web }, \
                { group: gateway.networking.k8s.io, kind: HTTPRoute, name: other }]";
    let policies = [
        policy("younger", 2, both, &jwt("https://young.example/", &keys)),
        policy(
            "older",
            1,
            &on("HTTPRoute", "web", None),
            &jwt("https://old.example/", &keys),
        ),
    ]
    .concat();
    let translation = translated(&policies);
    assert_eq!(
        auth_of(&translation, "httproute/shop/web/"),
        [trusting(&["shop/older/0"]), trusting(&["shop/older/0"])]
    );
    assert_eq!(
        auth_of(&translation, "httproute/shop/other/"),
        [trusting(&["shop/younger/0"])]
    );
    assert_eq!(
        report(&translation),
        [
            "AuthPolicy shop/younger: applies nothing to HTTPRoute shop/web: AuthPolicy \
          shop/older targets it, and is older"
        ]
    );
    assert_eq!(
        statuses(&translation)[1],
        "AuthPolicy shop/younger, generation 1, of Gateway shop/web: Accepted=False/Conflicted \
         (applies nothing to HTTPRoute shop/web: AuthPolicy shop/older targets it, and is \
         older); ResolvedRefs=True/ResolvedRefs"
    );
}

/// Age alone decides: an older policy none of whose issuers can be served holds its target,
/// whose rules answer 500, though a younger one there could be served.
#[test]
fn an_older_policy_that_cannot_be_served_holds_its_target() {
    let policies = [
        policy(
            "older",
            1,
            &on("HTTPRoute", "other", None),
            &jwt("https://old.example/", &private()),
        ),
        policy(
            "younger",
            2,
            &on("HTTPRoute", "other", None),
            &jwt("https://young.example/", &good()),
        ),
    ]
    .concat();
    let translation = translated(&policies);
    let why = "none of its issuers can be served (https://old.example/: key 0 holds private \
               material (d); a key set is public keys alone)";
    assert_eq!(
        auth_of(&translation, "httproute/shop/other/"),
        [Some(RuleAuth::Invalid(why.to_owned()))]
    );
    assert!(translation.config.issuers.is_empty());
    assert_eq!(
        report(&translation),
        [
            format!("AuthPolicy shop/older: what it applies to is answered 500: {why}"),
            "AuthPolicy shop/younger: applies nothing to HTTPRoute shop/other: AuthPolicy \
             shop/older targets it, and is older"
                .to_owned(),
        ]
    );
    assert_eq!(
        statuses(&translation)[0],
        format!(
            "AuthPolicy shop/older, generation 1, of Gateway shop/web: Accepted=False/Invalid \
             ({why}); ResolvedRefs=False/InvalidKeys (issuer https://old.example/: key 0 holds \
             private material (d); a key set is public keys alone)"
        )
    );
}

/// An issuer that cannot be served beside one that can is written without keys, so that its
/// tokens are answered 503 and the other's checked; the policy is accepted, its keys said
/// unresolved.
#[test]
fn an_issuer_that_cannot_be_served_is_written_without_keys() {
    let asks = format!(
        "jwt: {{ forwardToken: true, issuers: [{{ issuer: 'https://good.example/', audiences: [shop], \
         jwks: {{ inline: '{}' }} }}, {{ issuer: 'https://curveless.example/', jwks: {{ inline: '{OFF_CURVE}' }} }}] }}",
        good()
    );
    let policies = policy("two", 1, &on("HTTPRoute", "other", None), &asks);
    let translation = translated(&policies);
    assert_eq!(
        auth_of(&translation, "httproute/shop/other/"),
        [Some(RuleAuth::Jwt(JwtAuth {
            issuers: vec!["shop/two/0".to_owned(), "shop/two/1".to_owned()],
            forward_token: true,
        }))]
    );
    let issuers = &translation.config.issuers;
    assert_eq!(issuers["shop/two/0"].keys, IssuerKeys::Jwks(good()));
    assert_eq!(issuers["shop/two/0"].audiences, ["shop"]);
    assert_eq!(issuers["shop/two/1"].keys, IssuerKeys::Unknown);
    assert_eq!(issuers["shop/two/1"].issuer, "https://curveless.example/");
    let report = report(&translation);
    assert_eq!(report.len(), 1);
    assert!(
        report[0].starts_with(
            "AuthPolicy shop/two: tokens of its issuer https://curveless.example/ are answered \
             503: BoringSSL takes none of its keys (usable key 0: "
        ),
        "{report:?}"
    );
    let status = &translation.auth_policy_statuses[0];
    assert_eq!(status.conditions[0].to_string(), "Accepted=True/Accepted");
    assert!(
        status.conditions[1].to_string().starts_with(
            "ResolvedRefs=False/InvalidKeys (issuer https://curveless.example/: BoringSSL takes \
             none of its keys"
        ),
        "{status}"
    );
}

/// A policy whose status holds sixteen ancestors, none of them ours of this data plane's,
/// cannot be implemented here, and fails closed: what it targets answers 500, said in the
/// report, as its status has no room.
#[test]
fn a_policy_with_a_full_ancestor_list_fails_closed() {
    let ancestors: Vec<String> = (0..16)
        .map(|n| {
            format!(
                "{{ ancestorRef: {{ name: gw{n} }}, controllerName: example.com/other, \
                 conditions: [] }}"
            )
        })
        .collect();
    let policies = format!(
        "{}status: {{ ancestors: [{}] }}\n",
        policy(
            "full",
            1,
            &on("HTTPRoute", "other", None),
            &jwt("https://idp.example/", &good())
        )
        .trim_end_matches("---\n"),
        ancestors.join(", ")
    );
    let translation = translated(&policies);
    let why = "its status holds 16 ancestors already, none of them Gateway shop/web, so it \
               cannot be implemented there";
    assert_eq!(
        auth_of(&translation, "httproute/shop/other/"),
        [Some(RuleAuth::Invalid(why.to_owned()))]
    );
    assert_eq!(
        report(&translation),
        [format!(
            "AuthPolicy shop/full: what it targets is answered 500: {why}"
        )]
    );
    assert!(translation.auth_policy_statuses.is_empty());
}

/// A target not there is a note, the policy applying to it once it is; a policy none of
/// whose targets is there is told, as it has no status to say so.
#[test]
fn a_target_not_there_is_a_note_and_none_there_is_told() {
    let keys = good();
    let some = "[{ group: gateway.networking.k8s.io, kind: HTTPRoute, name: other }, \
                { group: gateway.networking.k8s.io, kind: HTTPRoute, name: gone }]";
    let policies = [
        policy("some", 1, some, &jwt("https://idp.example/", &keys)),
        policy(
            "none",
            2,
            &on("HTTPRoute", "web", Some("missing")),
            &jwt("https://idp.example/", &keys),
        ),
    ]
    .concat();
    let translation = translated(&policies);
    assert_eq!(
        report(&translation),
        [
            "AuthPolicy shop/some: applies nothing to HTTPRoute shop/gone: it is not there",
            "AuthPolicy shop/none: applies nothing to HTTPRoute shop/web section missing: it \
             has no rule `missing`",
        ]
    );
    assert!(translation.report[0].problem.is_note());
    let told: Vec<String> = translation.told().iter().map(ToString::to_string).collect();
    assert_eq!(told, Vec::<String>::new());
    let gone = policy(
        "lost",
        3,
        &on("HTTPRoute", "gone", None),
        &jwt("https://idp.example/", &keys),
    );
    let translation = translated(&gone);
    let told: Vec<String> = translation.told().iter().map(ToString::to_string).collect();
    assert_eq!(
        told,
        [
            "Warning AuthPolicy shop/lost AuthTargetsNoneThere: none of its targets is there, so \
          it applies nothing and has no status"
        ]
    );
}

/// Judged alone, as the admission webhook judges it: a policy with an issuer that cannot be
/// served is refused, and so is one saying both `jwt` and `anonymous`; one that can be
/// served is not.
#[test]
fn a_policy_alone_is_refused_where_an_issuer_cannot_be_served() {
    let spec = |asks: &str| -> AuthPolicySpec {
        serde_saphyr::from_str(&format!(
            "targetRefs: {}\n{asks}\n",
            on("HTTPRoute", "web", None)
        ))
        .unwrap()
    };
    assert_eq!(
        auth_policy_refused_alone(
            &spec(&jwt("https://idp.example/", &good())),
            &KeyFetch::default()
        ),
        None
    );
    assert_eq!(
        auth_policy_refused_alone(&spec("anonymous: {}"), &KeyFetch::default()),
        None
    );
    let two = format!(
        "jwt: {{ issuers: [{{ issuer: 'https://good.example/', jwks: {{ inline: '{}' }} }}, \
         {{ issuer: 'https://bad.example/', jwks: {{ inline: '{{}}' }} }}] }}",
        good()
    );
    assert_eq!(
        auth_policy_refused_alone(&spec(&two), &KeyFetch::default()),
        Some(
            "its issuer https://bad.example/ cannot be served: it is not a key set: no keys \
             array"
                .to_owned()
        )
    );
    assert_eq!(
        auth_policy_refused_alone(
            &spec(&format!(
                "{}\nanonymous: {{}}",
                jwt("https://idp.example/", &good())
            )),
            &KeyFetch::default()
        ),
        Some("it says both jwt and anonymous".to_owned())
    );
}

/// As [`translated`], the control plane holding `fetched` of the key sets it fetches.
fn translated_with(policies: &str, fetched: &[(&str, FetchedKeys)]) -> Translation {
    let plane: Plane = serde_saphyr::from_str(PLANE).unwrap();
    let mut cluster = cluster(policies);
    cluster.fetched = fetched
        .iter()
        .map(|(uri, held)| ((*uri).to_owned(), held.clone()))
        .collect();
    let translation = translate(&plane, &cluster);
    assert!(
        edgerush_config::compile(&translation.config).is_ok(),
        "the data plane takes the config: {:?}",
        edgerush_config::compile(&translation.config).err()
    );
    translation
}

/// `jwt:` trusting `issuer`, its key set fetched from `uri`.
fn fetched_jwt(issuer: &str, uri: &str) -> String {
    format!("jwt: {{ issuers: [{{ issuer: '{issuer}', jwks: {{ uri: '{uri}' }} }}] }}")
}

const KEYS_URI: &str = "https://idp.example/keys";

/// An issuer whose key set was never fetched is written without keys, so that its tokens
/// are answered 503, not 500: no fault of the policy's. Its status says so, and why.
#[test]
fn an_issuer_never_fetched_is_written_without_keys_and_said_unavailable() {
    let policies = policy(
        "fetched",
        1,
        &on("HTTPRoute", "other", None),
        &fetched_jwt("https://idp.example/", KEYS_URI),
    );
    for (fetched, why) in [
        (
            Vec::new(),
            format!("its keys at {KEYS_URI} are not fetched yet"),
        ),
        (
            vec![(
                KEYS_URI,
                FetchedKeys {
                    keys: None,
                    fetched: None,
                    failing: Some(Failing {
                        why: "it answered 404, not 200".to_owned(),
                        since: "2026-12-06T15:00:00Z".to_owned(),
                    }),
                },
            )],
            format!(
                "its keys at {KEYS_URI} were never fetched, failing since \
                 2026-12-06T15:00:00Z: it answered 404, not 200"
            ),
        ),
    ] {
        let translation = translated_with(&policies, &fetched);
        assert_eq!(
            auth_of(&translation, "httproute/shop/other/"),
            [trusting(&["shop/fetched/0"])]
        );
        assert_eq!(
            translation.config.issuers["shop/fetched/0"].keys,
            IssuerKeys::Unknown
        );
        assert_eq!(
            report(&translation),
            [format!(
                "AuthPolicy shop/fetched: tokens of its issuer https://idp.example/ are \
                 answered 503: {why}"
            )]
        );
        let status = &translation.auth_policy_statuses[0];
        assert_eq!(status.conditions[0].to_string(), "Accepted=True/Accepted");
        assert_eq!(
            status.conditions[1].to_string(),
            format!("ResolvedRefs=False/KeysUnavailable (issuer https://idp.example/: {why})")
        );
    }
}

/// An issuer's key set fetched is written as it was read; one whose refresh fails since
/// serves on, its status still true, saying since when and why, and a note in the report.
#[test]
fn a_key_set_fetched_is_written_and_serves_on_while_a_refresh_fails() {
    let policies = policy(
        "fetched",
        1,
        &on("HTTPRoute", "other", None),
        &fetched_jwt("https://idp.example/", KEYS_URI),
    );
    let held = FetchedKeys {
        keys: Some(good()),
        fetched: Some("2026-12-06T14:00:00Z".to_owned()),
        failing: None,
    };
    let translation = translated_with(&policies, &[(KEYS_URI, held.clone())]);
    assert_eq!(
        translation.config.issuers["shop/fetched/0"].keys,
        IssuerKeys::Jwks(good())
    );
    assert_eq!(report(&translation), Vec::<String>::new());
    assert_eq!(
        translation.auth_policy_statuses[0].conditions[1].to_string(),
        "ResolvedRefs=True/ResolvedRefs"
    );
    let failing = FetchedKeys {
        failing: Some(Failing {
            why: "no whole answer within 5 s".to_owned(),
            since: "2026-12-06T15:00:00Z".to_owned(),
        }),
        ..held
    };
    let translation = translated_with(&policies, &[(KEYS_URI, failing)]);
    assert_eq!(
        translation.config.issuers["shop/fetched/0"].keys,
        IssuerKeys::Jwks(good())
    );
    let said = format!(
        "its keys at {KEYS_URI}, fetched 2026-12-06T14:00:00Z, serve on: no refresh since \
         2026-12-06T15:00:00Z: no whole answer within 5 s"
    );
    assert_eq!(
        report(&translation),
        [format!(
            "AuthPolicy shop/fetched: the keys of its issuer https://idp.example/ serve on: \
             {said}"
        )]
    );
    assert!(translation.report[0].problem.is_note());
    assert_eq!(
        translation.auth_policy_statuses[0].conditions[1].to_string(),
        format!("ResolvedRefs=True/ResolvedRefs (issuer https://idp.example/: {said})")
    );
}

/// A fetched key set BoringSSL takes none of is the policy's to fix: it cannot be served,
/// and a policy of no other issuer answers 500.
#[test]
fn a_fetched_key_set_boringssl_refuses_cannot_be_served() {
    let policies = policy(
        "fetched",
        1,
        &on("HTTPRoute", "other", None),
        &fetched_jwt("https://idp.example/", KEYS_URI),
    );
    let held = FetchedKeys {
        keys: Some(OFF_CURVE.to_owned()),
        fetched: Some("2026-12-06T14:00:00Z".to_owned()),
        failing: None,
    };
    let translation = translated_with(&policies, &[(KEYS_URI, held)]);
    assert!(
        matches!(
            &auth_of(&translation, "httproute/shop/other/")[0],
            Some(RuleAuth::Invalid(why)) if why.starts_with("none of its issuers can be served")
        ),
        "{:?}",
        auth_of(&translation, "httproute/shop/other/")
    );
    assert!(
        translation.auth_policy_statuses[0].conditions[1]
            .to_string()
            .starts_with("ResolvedRefs=False/InvalidKeys (issuer https://idp.example/: BoringSSL"),
        "{}",
        translation.auth_policy_statuses[0]
    );
}

/// The webhook judges a fetched key set nowhere: a policy whose issuer's keys are fetched
/// is not refused for them.
#[test]
fn a_policy_of_fetched_keys_alone_is_not_refused_for_them() {
    let spec: AuthPolicySpec = serde_saphyr::from_str(&format!(
        "targetRefs: {}\n{}\n",
        on("HTTPRoute", "web", None),
        fetched_jwt("https://idp.example/", KEYS_URI)
    ))
    .unwrap();
    assert_eq!(auth_policy_refused_alone(&spec, &KeyFetch::default()), None);
}

/// The URLs fetched are every policy's, whether or not it applies anywhere, each once.
#[test]
fn every_policys_urls_are_fetched_each_once() {
    let policies: Vec<AuthPolicy> = serde_saphyr::from_multiple(&[
        policy(
            "one",
            1,
            &on("HTTPRoute", "gone", None),
            &fetched_jwt("https://idp.example/", KEYS_URI),
        ),
        policy(
            "two",
            2,
            &on("HTTPRoute", "web", None),
            &format!(
                "jwt: {{ issuers: [{{ issuer: 'https://idp.example/', jwks: {{ uri: '{KEYS_URI}' }} }}, \
                 {{ issuer: 'https://other.example/', jwks: {{ uri: 'https://other.example/jwks' }} }}, \
                 {{ issuer: 'https://inline.example/', jwks: {{ inline: '{}' }} }}] }}",
                good()
            ),
        ),
        policy("open", 3, &on("HTTPRoute", "web", Some("health")), "anonymous: {}"),
    ]
    .concat())
    .unwrap();
    assert_eq!(
        fetched_urls(&policies, &KeyFetch::default())
            .into_iter()
            .collect::<Vec<_>>(),
        [KEYS_URI, "https://other.example/jwks"]
    );
}

/// The platform's allowance: the hosts listed, plain http allowed or not.
fn platform(hosts: &[&str], plain_http: bool) -> KeyFetch {
    KeyFetch::of(Some(&PlatformDefaultsKeyFetch {
        hosts: Some(hosts.iter().map(|&host| host.to_owned()).collect()),
        plain_http: plain_http.then(|| "Allow".to_owned()),
    }))
}

/// An issuer whose URL the platform does not permit cannot be served: written without
/// keys, its tokens answered 503, ResolvedRefs false RefNotPermitted naming why; the
/// policy's other issuers checked as ever. Its URL is never fetched.
#[test]
fn an_issuer_the_platform_does_not_permit_cannot_be_served() {
    let asks = format!(
        "jwt: {{ issuers: [{{ issuer: 'https://inline.example/', jwks: {{ inline: '{}' }} }}, \
         {{ issuer: 'https://idp.example/', jwks: {{ uri: '{KEYS_URI}' }} }}] }}",
        good()
    );
    let policies = policy("two", 1, &on("HTTPRoute", "other", None), &asks);
    let plane: Plane = serde_saphyr::from_str(PLANE).unwrap();
    let mut cluster = cluster(&policies);
    cluster.key_fetch = platform(&["keycloak.auth.svc"], false);
    let translation = translate(&plane, &cluster);
    assert!(edgerush_config::compile(&translation.config).is_ok());
    assert_eq!(
        translation.config.issuers["shop/two/1"].keys,
        IssuerKeys::Unknown
    );
    assert_eq!(
        translation.config.issuers["shop/two/0"].keys,
        IssuerKeys::Jwks(good())
    );
    let why = format!(
        "its keys at {KEYS_URI} may not be fetched: idp.example is not one of the hosts the \
         platform lists"
    );
    assert_eq!(
        report(&translation),
        [format!(
            "AuthPolicy shop/two: tokens of its issuer https://idp.example/ are answered 503: \
             {why}"
        )]
    );
    let status = &translation.auth_policy_statuses[0];
    assert_eq!(status.conditions[0].to_string(), "Accepted=True/Accepted");
    assert_eq!(
        status.conditions[1].to_string(),
        format!("ResolvedRefs=False/RefNotPermitted (issuer https://idp.example/: {why})")
    );
    let policies: Vec<AuthPolicy> = serde_saphyr::from_multiple(&policies).unwrap();
    assert!(fetched_urls(&policies, &cluster.key_fetch).is_empty());
    assert_eq!(
        fetched_urls(&policies, &platform(&["*.example"], false))
            .into_iter()
            .collect::<Vec<_>>(),
        [KEYS_URI]
    );
}

/// A policy none of whose issuers the platform permits cannot be served: 500.
#[test]
fn a_policy_no_issuer_of_which_is_permitted_cannot_be_served() {
    let asks = "jwt: { issuers: [{ issuer: 'http://keycloak.auth.svc/realms/shop', jwks: \
                { uri: 'http://keycloak.auth.svc/certs', plainHttp: Allow } }] }";
    let policies = policy("plain", 1, &on("HTTPRoute", "other", None), asks);
    let plane: Plane = serde_saphyr::from_str(PLANE).unwrap();
    let cluster = cluster(&policies);
    let translation = translate(&plane, &cluster);
    let rules = auth_of(&translation, "httproute/shop/other/");
    assert!(
        matches!(&rules[0], Some(RuleAuth::Invalid(why)) if why.contains("plain http is not allowed by the platform")),
        "{rules:?}"
    );
    assert!(
        translation.auth_policy_statuses[0].conditions[1]
            .to_string()
            .starts_with("ResolvedRefs=False/RefNotPermitted"),
        "{}",
        translation.auth_policy_statuses[0]
    );
    // Allowed by the platform, and asked for by the issuer, it is fetched.
    let policies: Vec<AuthPolicy> = serde_saphyr::from_multiple(&policies).unwrap();
    assert_eq!(
        fetched_urls(&policies, &platform(&[], true))
            .into_iter()
            .collect::<Vec<_>>(),
        ["http://keycloak.auth.svc/certs"]
    );
}

/// The webhook refuses an issuer the platform does not permit, saying why.
#[test]
fn a_policy_alone_is_refused_where_the_platform_does_not_permit_an_issuer() {
    let spec: AuthPolicySpec = serde_saphyr::from_str(&format!(
        "targetRefs: {}\n{}\n",
        on("HTTPRoute", "web", None),
        fetched_jwt("https://idp.example/", KEYS_URI)
    ))
    .unwrap();
    assert_eq!(
        auth_policy_refused_alone(&spec, &platform(&["keycloak.auth.svc"], false)),
        Some(format!(
            "none of its issuers can be served (https://idp.example/: its keys at {KEYS_URI} \
             may not be fetched: idp.example is not one of the hosts the platform lists)"
        ))
    );
    assert_eq!(
        auth_policy_refused_alone(&spec, &platform(&["idp.example"], false)),
        None
    );
}

/// The data plane of [`PLANE`], limiting locally under the global limits `global`, written
/// as the limits file writes them.
fn limiting(global: &str) -> Plane {
    serde_saphyr::from_str(&format!(
        "{PLANE}rate_limiting: {{ mode: local, global: [{global}] }}\n"
    ))
    .unwrap()
}

/// The RateLimitPolicy `limits` of `shop`, made on day 1 of 2026, on the Gateway shop/web,
/// with a limit named `per-<key>` keyed by each of `keys`, in order.
fn limits_by(keys: &[&str]) -> edgerush_planes::rate_limit_policy::RateLimitPolicy {
    let limits: Vec<String> = keys
        .iter()
        .map(|key| {
            format!(
                "{{ name: per-{}, key: {key}, model: {{ bucket: {{ rate: 10/s, burst: 10 }} }} }}",
                key.to_lowercase()
            )
        })
        .collect();
    serde_saphyr::from_str(&format!(
        "metadata:
  name: limits
  namespace: shop
  uid: limits-uid
  generation: 1
  creationTimestamp: \"2026-01-01T00:00:00Z\"
spec:
  targetRefs: [{{ group: gateway.networking.k8s.io, kind: Gateway, name: web }}]
  limits: [{}]
",
        limits.join(", ")
    ))
    .unwrap()
}

/// `policies` (AuthPolicies) and `limits` translated for `plane`, the data plane taking the
/// config.
fn translated_limiting(
    plane: &Plane,
    policies: &str,
    limits: Vec<edgerush_planes::rate_limit_policy::RateLimitPolicy>,
) -> Translation {
    let cluster = Cluster {
        rate_limit_policies: limits,
        ..cluster(policies)
    };
    let translation = translate(plane, &cluster);
    assert!(
        edgerush_config::compile(&translation.config).is_ok(),
        "the data plane takes the config: {:?}",
        edgerush_config::compile(&translation.config).err()
    );
    translation
}

/// The limits each rule of the route whose name starts `route` is under, in order.
fn limits_of(translation: &Translation, route: &str) -> Vec<Vec<String>> {
    let routes: Vec<&Route> = translation
        .config
        .routes
        .iter()
        .filter(|config| config.name.starts_with(route))
        .collect();
    assert!(!routes.is_empty(), "no route {route}");
    routes[0]
        .rules
        .iter()
        .map(|rule| rule.rate_limits.clone())
        .collect()
}

/// What a RateLimitPolicy's limit, or a DataPlane's, on no route is said to need.
fn on_no_route(limit: &str, key: &str, check: &str) -> String {
    format!(
        "`{limit}` is on no route: keyed by {key}, it counts only requests that pass {check}, \
         and none of the rules it would be on checks one"
    )
}

/// A limit keyed by what an authentication establishes is on the rules whose AuthPolicy
/// asks for it alone, wherever it is named, the DataPlane's global ones too, and left off
/// every other: a rule opened by `anonymous`, a route of no policy, an Ingress. One on no
/// rule at all is said on its policy's `Accepted`, still true, and noted (04 §6).
#[test]
fn a_limit_keyed_by_what_auth_establishes_is_on_the_rules_that_ask_for_it_alone() {
    let keys = good();
    let plane = limiting(
        "{ name: platform-per-caller, key: auth.principal, model: { bucket: { rate: 100/s, burst: 100 } } }",
    );
    let policies = [
        policy(
            "route",
            1,
            &on("HTTPRoute", "web", None),
            &jwt("https://route.example/", &keys),
        ),
        policy(
            "health",
            2,
            &on("HTTPRoute", "web", Some("health")),
            "anonymous: {}",
        ),
    ]
    .concat();
    let translation = translated_limiting(
        &plane,
        &policies,
        vec![limits_by(&["Principal", "Client", "APIKey", "User"])],
    );
    assert_eq!(
        limits_of(&translation, "httproute/shop/web/"),
        [
            vec!["per-client"],
            vec!["platform-per-caller", "per-principal", "per-client"],
        ],
        "the rule opened by `anonymous`, then the one asking for a token"
    );
    assert_eq!(
        limits_of(&translation, "httproute/shop/other/"),
        [["per-client"]],
        "a route of no policy"
    );
    assert_eq!(
        limits_of(&translation, "ingress/shop/web/"),
        [Vec::<String>::new()],
        "an Ingress, of no policy"
    );
    let missing_key = on_no_route("per-apikey", "APIKey", "an API key's check");
    let missing_user = on_no_route("per-user", "User", "basic authentication's check");
    assert_eq!(
        report(&translation),
        [
            format!("RateLimitPolicy shop/limits: its limit {missing_key}"),
            format!("RateLimitPolicy shop/limits: its limit {missing_user}"),
        ]
    );
    assert!(
        translation
            .report
            .iter()
            .all(|finding| finding.problem.is_note())
    );
    let said: Vec<String> = translation
        .limit_policy_statuses
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        said,
        [format!(
            "RateLimitPolicy shop/limits, generation 1, of Gateway shop/web: \
             Accepted=True/Accepted (its limit {missing_key}; its limit {missing_user})"
        )]
    );
    assert_eq!(
        translation.global_on_no_route,
        [],
        "on the rule asking for a token"
    );
}

/// A rule whose AuthPolicy cannot be served, answered 500, establishes nothing: a limit
/// keyed by a token's principal is left off it, and on no rule at all it is said, a
/// policy's on its `Accepted` and the DataPlane's global one for its `Served`.
#[test]
fn a_rule_whose_auth_cannot_be_served_establishes_nothing() {
    let plane = limiting(
        "{ name: platform-per-caller, key: auth.principal, model: { bucket: { rate: 100/s, burst: 100 } } }",
    );
    let policies = policy(
        "route",
        1,
        &on("HTTPRoute", "web", None),
        &jwt("https://route.example/", &private()),
    );
    let translation =
        translated_limiting(&plane, &policies, vec![limits_by(&["Principal", "Client"])]);
    assert_eq!(
        auth_of(&translation, "httproute/shop/web/")
            .iter()
            .map(|auth| matches!(auth, Some(RuleAuth::Invalid(_))))
            .collect::<Vec<_>>(),
        [true, true]
    );
    assert_eq!(
        limits_of(&translation, "httproute/shop/web/"),
        [["per-client"], ["per-client"]]
    );
    assert_eq!(
        translation.global_on_no_route,
        [crate::OnNoRoute {
            limit: "platform-per-caller".to_owned(),
            needs: edgerush_config::AuthMethod::Jwt,
        }]
    );
    let missing = on_no_route("per-principal", "Principal", "a JSON Web Token's check");
    assert!(
        report(&translation).contains(&format!("RateLimitPolicy shop/limits: its limit {missing}")),
        "{:?}",
        report(&translation)
    );
}

/// An Ingress under a token, the Gateway's AuthPolicy covering it, is under the DataPlane's
/// limit keyed by a token's principal, as a route under one is.
#[test]
fn an_ingress_under_a_token_is_under_a_limit_keyed_by_its_principal() {
    let plane = limiting(
        "{ name: platform-per-caller, key: auth.principal, model: { bucket: { rate: 100/s, burst: 100 } } }",
    );
    let policies = policy(
        "gateway",
        1,
        &on("Gateway", "web", None),
        &jwt("https://gw.example/", &good()),
    );
    let translation = translated_limiting(&plane, &policies, Vec::new());
    assert_eq!(
        auth_of(&translation, "ingress/shop/web/"),
        [trusting(&["shop/gateway/0"])]
    );
    assert_eq!(
        limits_of(&translation, "ingress/shop/web/"),
        [["platform-per-caller"]]
    );
    assert_eq!(translation.global_on_no_route, []);
}
