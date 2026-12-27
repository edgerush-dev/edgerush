use super::*;
use crate::{Cluster, Plane, Translation, translate};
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
    Some(RuleAuth::method(RuleMethod::Jwt(JwtAuth {
        issuers: names.iter().map(|&name| name.to_owned()).collect(),
        forward_token: false,
    })))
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
        [Some(RuleAuth::invalid(why))]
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
        [Some(RuleAuth::method(RuleMethod::Jwt(JwtAuth {
            issuers: vec!["shop/two/0".to_owned(), "shop/two/1".to_owned()],
            forward_token: true,
        })))]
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
        [Some(RuleAuth::invalid(why))]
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
/// served is refused, and so is one saying two of `jwt`, `apiKey`, `basic` and `anonymous`,
/// or none, one whose key's header is `Authorization` or no field name, and one whose realm
/// a challenge cannot say; one that can be served is not, its Secret never looked at.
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
        Some("it says anonymous beside jwt, where anonymous stands alone".to_owned())
    );
    let refused = |asks: &str| auth_policy_refused_alone(&spec(asks), &KeyFetch::default());
    let key = |header: &str| {
        format!("apiKey: {{ header: '{header}', secretRef: {{ name: not-there }} }}")
    };
    let basic =
        |realm: &str| format!("basic: {{ realm: '{realm}', secretRef: {{ name: not-there }} }}");
    assert_eq!(refused(&key("X-Api-Key")), None);
    assert_eq!(refused(&basic("shop admin")), None);
    assert_eq!(
        refused(&format!("{}\n{}", key("x-api-key"), basic("shop"))),
        Some("it says apiKey and basic, where a policy says one of them".to_owned())
    );
    assert_eq!(
        refused(""),
        Some(
            "it says none of jwt, apiKey, basic, clientCertificate, external and anonymous"
                .to_owned()
        )
    );
    // A client certificate stands beside one method, never beside anonymous or two.
    let any = "clientCertificate: {}";
    assert_eq!(refused(any), None);
    assert_eq!(refused(&format!("{any}\n{}", key("x-api-key"))), None);
    assert_eq!(
        refused(&format!("{any}\nanonymous: {{}}")),
        Some("it says anonymous beside clientCertificate, where anonymous stands alone".to_owned())
    );
    assert_eq!(
        refused(&format!("{any}\n{}\n{}", key("x-api-key"), basic("shop"))),
        Some("it says apiKey and basic, where a policy says one of them".to_owned())
    );
    // A name the data plane would not take, refused as the CRD's rules would.
    for (names, why) in [
        (
            "[{ type: Hostname, hostname: UP.example }]",
            "its client certificate's name UP.example cannot be one",
        ),
        (
            "[{ type: URIPrefix, uri: 'spiffe://td/acme' }]",
            "its client certificate's name spiffe://td/acme cannot be one",
        ),
        (
            "[{ type: URI, hostname: a.example }]",
            "a name of its client certificate's of type URI says other than a hostname for a \
             Hostname, or a uri for a URI or a URIPrefix",
        ),
        (
            "[]",
            "its client certificate lists 0 names, where it lists 1 to 64, or none for any",
        ),
    ] {
        let said = refused(&format!(
            "clientCertificate: {{ subjectAltNames: {names} }}"
        ));
        assert!(
            said.as_deref().is_some_and(|said| said.starts_with(why)),
            "{names}: {said:?}"
        );
    }
    for header in ["Authorization", "x api key"] {
        assert_eq!(
            refused(&key(header)),
            Some(format!(
                "its header {header} is not a field name, or is Authorization"
            ))
        );
    }
    for realm in ["say \"hi\"", ""] {
        assert_eq!(
            refused(&basic(realm)),
            Some(
                "its realm is not 1 to 128 characters of visible ASCII and spaces, neither a \
                 double quote nor a backslash"
                    .to_owned()
            ),
            "{realm}"
        );
    }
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
            Some(auth) if auth.invalid_why().is_some_and(|why| why.starts_with("none of its issuers can be served"))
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
        matches!(&rules[0], Some(auth) if auth.invalid_why().is_some_and(|why| why.contains("plain http is not allowed by the platform"))),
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
            .map(|auth| auth
                .as_ref()
                .is_some_and(|auth| auth.invalid_why().is_some()))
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

/// As [`translated`], the cluster holding `secrets` (YAML) too.
fn translated_secrets(policies: &str, secrets: &str) -> Translation {
    let plane: Plane = serde_saphyr::from_str(PLANE).unwrap();
    let mut cluster = cluster(policies);
    cluster.secrets = serde_saphyr::from_multiple(secrets).unwrap();
    let translation = translate(&plane, &cluster);
    let compiled = edgerush_config::compile(&translation.config);
    assert!(
        compiled.is_ok(),
        "the data plane takes the config: {:?}",
        compiled.err()
    );
    translation
}

/// The Secret `name` of namespace `shop`, labelled as holding `kind`, if some, its
/// `stringData` `data` (YAML).
fn secret(name: &str, kind: Option<&str>, data: &str) -> String {
    let labels = kind
        .map(|kind| format!("\n  labels: {{ gateway.edgerush.dev/credentials: {kind} }}"))
        .unwrap_or_default();
    format!("metadata:\n  name: {name}\n  namespace: shop{labels}\nstringData: {data}\n---\n")
}

/// `apiKey:` from `X-Api-Key`, of the Secret `secret`.
fn api_key(secret: &str) -> String {
    format!("apiKey: {{ header: X-Api-Key, secretRef: {{ name: {secret} }} }}")
}

/// `basic:` in the realm `shop`, of the Secret `secret`.
fn basic(secret: &str) -> String {
    format!("basic: {{ realm: shop, secretRef: {{ name: {secret} }} }}")
}

/// `Hello world!` under the salt `saltstring`, by `openssl passwd -5`.
const HELLO: &str = "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5";

/// The caller a set's key `key` passes as, read as the data plane reads the set.
fn caller_of(set: &str, key: &str) -> Option<String> {
    let keys = edgerush_config::CompiledApiKeys::parse(set).unwrap();
    let caller = keys.find(&boring::sha::sha256(key.as_bytes()))?;
    keys.name(caller).map(str::to_owned)
}

/// A policy asking an API key sends its Secret's keys as their digests alone, a set named
/// as the Secret: a line a key, split at LF, a CR before it dropped, blank lines skipped,
/// a caller under several keys. The rules it applies to read the header it names, in lower
/// case, and take its key off; its status resolves.
#[test]
fn a_policy_asking_an_api_key_sends_its_secrets_keys_as_digests() {
    let secrets = secret(
        "keys",
        Some("api-keys"),
        r#"{ acme: "acme-key-0123456789\r\nacme-next-0123456789\n\n", partner: partner-key-0123456789 }"#,
    );
    let translation = translated_secrets(
        &policy("keys", 1, &on("HTTPRoute", "web", None), &api_key("keys")),
        &secrets,
    );
    let asks = Some(RuleAuth::method(RuleMethod::ApiKey(ApiKeyAuth {
        keys: "shop/keys".to_owned(),
        header: "x-api-key".to_owned(),
        forward_key: false,
    })));
    assert_eq!(
        auth_of(&translation, "httproute/shop/web/"),
        [asks.clone(), asks]
    );
    let sets = &translation.config.api_keys;
    assert_eq!(sets.keys().collect::<Vec<_>>(), ["shop/keys"]);
    let set = &sets["shop/keys"];
    for (key, caller) in [
        ("acme-key-0123456789", "acme"),
        ("acme-next-0123456789", "acme"),
        ("partner-key-0123456789", "partner"),
    ] {
        assert_eq!(caller_of(set, key).as_deref(), Some(caller), "{key}");
        assert!(!set.contains(key), "{set}");
    }
    assert_eq!(set.lines().count(), 3, "{set}");
    assert_eq!(
        statuses(&translation),
        [
            "AuthPolicy shop/keys, generation 1, of Gateway shop/web: Accepted=True/Accepted; \
          ResolvedRefs=True/ResolvedRefs"
        ]
    );
    assert_eq!(report(&translation), Vec::<String>::new());
}

/// A policy asking a user sends its Secret's users, under `auth`, the Secret's other data
/// keys not read, as a set named as the Secret; the rules it applies to challenge in its
/// realm, and keep the credentials where it says to.
#[test]
fn a_policy_asking_a_user_sends_its_secrets_users() {
    let secrets = secret(
        "admins",
        Some("users"),
        &format!(r##"{{ auth: "# admins\nann:{HELLO}\n", notes: not read }}"##),
    );
    let asks =
        "basic: { realm: shop admin, secretRef: { name: admins }, forwardCredentials: true }";
    let translation = translated_secrets(
        &policy("admins", 1, &on("Ingress", "web", None), asks),
        &secrets,
    );
    assert_eq!(
        auth_of(&translation, "ingress/shop/web/"),
        [Some(RuleAuth::method(RuleMethod::Basic(BasicAuth {
            users: "shop/admins".to_owned(),
            realm: "shop admin".to_owned(),
            forward_credentials: true,
        })))]
    );
    assert_eq!(
        translation.config.users,
        BTreeMap::from([("shop/admins".to_owned(), format!("ann:{HELLO}\n"))])
    );
    assert!(translation.config.api_keys.is_empty());
    assert_eq!(
        statuses(&translation),
        [
            "AuthPolicy shop/admins, generation 1, of Ingress shop/web: Accepted=True/Accepted; \
          ResolvedRefs=True/ResolvedRefs"
        ]
    );
}

/// However a policy that takes API keys comes not to be served, the config names their
/// header still: its clients send their keys all the same, and a tap must know to hide them.
#[test]
fn a_policy_that_cannot_be_served_still_names_its_keys_header() {
    let good = secret("keys", Some("api-keys"), "{ acme: acme-key-0123456789 }");
    let full = (0..16)
        .map(|n| {
            format!(
                "{{ ancestorRef: {{ name: gw{n} }}, controllerName: example.com/other, \
                 conditions: [] }}"
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let asking = |asks: &str| policy("keys", 1, &on("HTTPRoute", "web", None), asks);
    let key = api_key("keys");
    let named = "clientCertificate: { subjectAltNames: [{ type: URI, uri: no-scheme }] }";
    let nowhere = external("HTTP", "nowhere", None, 9001, ", http: {}");
    for (policies, secrets, why) in [
        (asking(&key), "", "does not exist"),
        (
            asking(&format!("{key}\n  {named}")),
            &*good,
            "its client certificate's name",
        ),
        (
            asking(&format!("{key}\n  {nowhere}")),
            &good,
            "its external service",
        ),
        (
            asking(&format!("{key}\n  {}", basic("keys"))),
            &good,
            "it says apiKey and basic",
        ),
        (
            asking(&format!("{key}\n  anonymous: {{}}")),
            &good,
            "it says anonymous beside",
        ),
        (
            format!(
                "{}status: {{ ancestors: [{full}] }}\n",
                asking(&key).trim_end_matches("---\n")
            ),
            &good,
            "its status holds 16 ancestors",
        ),
    ] {
        let translation = translated_secrets(&policies, secrets);
        let auth = auth_of(&translation, "httproute/shop/web/")[0].clone();
        let said = auth.as_ref().and_then(RuleAuth::invalid_why);
        assert!(
            said.is_some_and(|said| said.contains(why)),
            "{why}: {auth:?}"
        );
        let compiled = edgerush_config::compile(&translation.config).unwrap();
        assert_eq!(**compiled.key_headers(), ["x-api-key"], "{why}");
    }
    // One that cannot be a header would have the data plane refuse the whole config.
    let odd = "apiKey: { header: 'x api key', secretRef: { name: keys } }";
    let translation = translated_secrets(&asking(odd), &good);
    let compiled = edgerush_config::compile(&translation.config).unwrap();
    assert!(compiled.key_headers().is_empty());
}

/// A Secret that cannot be used, judged whole, answers 500 on what its policy applies to
/// and sends nothing of it: not there, not labelled or labelled for the other kind, a key
/// too short, too long or not of visible ASCII, a caller of no key, one key under two
/// callers, more than 1,024 keys; a users Secret of no `auth`, of a line the data plane
/// refuses. Its status is not accepted, its refs unresolved, each naming the Secret and
/// why, a caller or a user, never a key.
#[test]
fn a_secret_that_cannot_be_used_answers_500_and_says_why() {
    let many: String = (0..1025).map(|n| format!("key-{n:012}\\n")).collect();
    let keys = |secrets: &str, why: &str| (api_key("keys"), secrets.to_owned(), why.to_owned());
    let users = |secrets: &str, why: &str| (basic("keys"), secrets.to_owned(), why.to_owned());
    let labelled = |data: &str| secret("keys", Some("api-keys"), data);
    let cases = [
        keys("", "Secret shop/keys does not exist"),
        keys(
            &secret("keys", None, "{ acme: acme-key-0123456789 }"),
            "Secret shop/keys is not labelled gateway.edgerush.dev/credentials: api-keys",
        ),
        keys(
            &secret("keys", Some("users"), "{ acme: acme-key-0123456789 }"),
            "Secret shop/keys is labelled gateway.edgerush.dev/credentials: users, not api-keys",
        ),
        keys(
            &labelled(r#"{ acme: "acme-key-0123456789\nshort-key" }"#),
            "Secret shop/keys: line 2 of the caller `acme` is not a key of 16 to 256 \
             characters of visible ASCII",
        ),
        keys(
            &labelled(&format!("{{ acme: {} }}", "k".repeat(257))),
            "Secret shop/keys: line 1 of the caller `acme` is not a key of 16 to 256 \
             characters of visible ASCII",
        ),
        keys(
            &labelled(r#"{ acme: "acme key 0123456789" }"#),
            "Secret shop/keys: line 1 of the caller `acme` is not a key of 16 to 256 \
             characters of visible ASCII",
        ),
        keys(
            &labelled(r#"{ acme: "\n\r\n" }"#),
            "Secret shop/keys: the caller `acme` holds no key",
        ),
        keys(
            &labelled("{ acme: shared-key-0123456789, partner: shared-key-0123456789 }"),
            "Secret shop/keys: one key is both `acme`'s and `partner`'s",
        ),
        keys(
            &labelled(&format!(r#"{{ acme: "{many}" }}"#)),
            "Secret shop/keys holds 1025 keys, more than the 1024 a set may",
        ),
        users(
            &secret(
                "keys",
                Some("users"),
                &format!(r#"{{ htpasswd: "ann:{HELLO}" }}"#),
            ),
            "Secret shop/keys has no auth",
        ),
        users(
            &secret("keys", Some("users"), r#"{ auth: "ann:$apr1$x$y" }"#),
            "Secret shop/keys: line 1: the user `ann`: its hash is not SHA-crypt, `$5$` or \
             `$6$`: no other format is taken",
        ),
        users(
            &secret(
                "keys",
                Some("api-keys"),
                &format!(r#"{{ auth: "ann:{HELLO}" }}"#),
            ),
            "Secret shop/keys is labelled gateway.edgerush.dev/credentials: api-keys, not users",
        ),
    ];
    for (asks, secrets, why) in cases {
        let translation = translated_secrets(
            &policy("keys", 1, &on("HTTPRoute", "web", None), &asks),
            &secrets,
        );
        // The header keys are taken in is said still, so that a tap hides it.
        let header = asks.starts_with("apiKey").then_some("x-api-key");
        let invalid = Some(RuleAuth::invalid(why.clone()).keyed_in(header));
        assert_eq!(
            auth_of(&translation, "httproute/shop/web/"),
            [invalid.clone(), invalid],
            "{why}"
        );
        assert!(translation.config.api_keys.is_empty(), "{why}");
        assert!(translation.config.users.is_empty(), "{why}");
        assert_eq!(
            statuses(&translation),
            [format!(
                "AuthPolicy shop/keys, generation 1, of Gateway shop/web: \
                 Accepted=False/Invalid ({why}); ResolvedRefs=False/InvalidCredentials ({why})"
            )]
        );
        assert_eq!(
            report(&translation),
            [format!(
                "AuthPolicy shop/keys: what it applies to is answered 500: {why}"
            )]
        );
        assert!(!why.contains("0123456789"), "{why}");
    }
}

/// A Secret of none is served, refusing every request, 401: said in its status and as a
/// note.
#[test]
fn a_secret_of_none_refuses_everyone_and_says_so() {
    let translation = translated_secrets(
        &policy("keys", 1, &on("HTTPRoute", "web", None), &api_key("keys")),
        &secret("keys", Some("api-keys"), "{}"),
    );
    assert_eq!(
        translation.config.api_keys,
        BTreeMap::from([("shop/keys".to_owned(), String::new())])
    );
    assert_eq!(
        statuses(&translation),
        [
            "AuthPolicy shop/keys, generation 1, of Gateway shop/web: Accepted=True/Accepted; \
          ResolvedRefs=True/ResolvedRefs (Secret shop/keys holds no keys: every request is \
          answered 401)"
        ]
    );
    assert_eq!(
        report(&translation),
        [
            "AuthPolicy shop/keys: its Secret shop/keys holds no keys: every request it applies \
          to is answered 401"
        ]
    );
}

/// What the Secrets of two policies applied both hold is set aside in both before a data
/// plane sees it, as it would set it aside (#771 Q3a-c): a caller's name, all its keys; a
/// key under callers of their own, that key alone; a user. The rest of each is served, and
/// each policy's status says what of its Secret is set aside, and where else it is. A
/// policy applied nowhere sends nothing, so nothing of its Secret is set aside.
#[test]
fn what_two_policies_secrets_hold_is_set_aside_in_both_and_said() {
    let secrets = [
        secret(
            "keys",
            Some("api-keys"),
            "{ acme: acme-key-0123456789, partner: shared-key-0123456789 }",
        ),
        secret(
            "more",
            Some("api-keys"),
            "{ acme: acme-more-0123456789, other: shared-key-0123456789, solo: solo-key-0123456789 }",
        ),
        secret("unused", Some("api-keys"), "{ solo: solo-key-0123456789 }"),
        secret(
            "admins",
            Some("users"),
            &format!(r#"{{ auth: "ann:{HELLO}\nbob:{HELLO}\n" }}"#),
        ),
        secret(
            "staff",
            Some("users"),
            &format!(r#"{{ auth: "ann:{HELLO}\ncat:{HELLO}\n" }}"#),
        ),
    ]
    .concat();
    let policies = [
        policy("unused", 1, &on("Gateway", "web", None), &api_key("unused")),
        policy("keys", 2, &on("HTTPRoute", "web", None), &api_key("keys")),
        policy(
            "staff",
            3,
            &on("HTTPRoute", "web", Some("health")),
            &basic("staff"),
        ),
        policy("more", 4, &on("HTTPRoute", "other", None), &api_key("more")),
        policy("admins", 5, &on("Ingress", "web", None), &basic("admins")),
    ]
    .concat();
    let translation = translated_secrets(&policies, &secrets);
    let config = &translation.config;
    assert_eq!(
        config.api_keys.keys().collect::<Vec<_>>(),
        ["shop/keys", "shop/more"],
        "a policy applied nowhere sends nothing"
    );
    assert_eq!(config.api_keys["shop/keys"], "");
    assert_eq!(
        caller_of(&config.api_keys["shop/more"], "solo-key-0123456789").as_deref(),
        Some("solo")
    );
    assert_eq!(config.api_keys["shop/more"].lines().count(), 1);
    assert_eq!(config.users["shop/admins"], format!("bob:{HELLO}\n"));
    assert_eq!(config.users["shop/staff"], format!("cat:{HELLO}\n"));
    let compiled = edgerush_config::compile(config).unwrap();
    assert!(
        compiled.clashes().is_empty(),
        "nothing left for the data plane to set aside: {:?}",
        compiled.clashes()
    );
    let keys = "the caller `acme` is in Secret shop/more (AuthPolicy shop/more) too: set aside \
                in both, all its keys refused";
    let more = "the caller `acme` is in Secret shop/keys (AuthPolicy shop/keys) too: set aside \
                in both, all its keys refused";
    let shared = |caller: &str, other: &str, secret: &str| {
        format!(
            "a key of the caller `{caller}` is `{other}`'s in Secret shop/{secret} (AuthPolicy \
             shop/{secret}) too: that key set aside in both, `{caller}`'s other keys served"
        )
    };
    let user = |secret: &str| {
        format!(
            "the user `ann` is in Secret shop/{secret} (AuthPolicy shop/{secret}) too: set aside in both"
        )
    };
    let statuses = statuses(&translation);
    assert_eq!(
        statuses[1],
        format!(
            "AuthPolicy shop/keys, generation 1, of Gateway shop/web: Accepted=True/Accepted; \
             ResolvedRefs=True/ResolvedRefs ({keys}; {}); Overridden=True/Overridden \
             (replaced, whole, by AuthPolicy shop/staff)",
            shared("partner", "other", "more")
        )
    );
    assert_eq!(
        statuses[3],
        format!(
            "AuthPolicy shop/more, generation 1, of Gateway shop/web: Accepted=True/Accepted; \
             ResolvedRefs=True/ResolvedRefs ({more}; {})",
            shared("other", "partner", "keys")
        )
    );
    assert_eq!(
        statuses[2],
        format!(
            "AuthPolicy shop/staff, generation 1, of Gateway shop/web: Accepted=True/Accepted; \
             ResolvedRefs=True/ResolvedRefs ({})",
            user("admins")
        )
    );
    assert_eq!(
        statuses[4],
        format!(
            "AuthPolicy shop/admins, generation 1, of Ingress shop/web: Accepted=True/Accepted; \
             ResolvedRefs=True/ResolvedRefs ({})",
            user("staff")
        )
    );
    assert!(
        statuses[0].contains("ResolvedRefs=True/ResolvedRefs; Overridden"),
        "{}",
        statuses[0]
    );
    let notes: Vec<String> = report(&translation);
    for said in [
        format!("AuthPolicy shop/keys: {keys}"),
        format!(
            "AuthPolicy shop/keys: {}",
            shared("partner", "other", "more")
        ),
        format!("AuthPolicy shop/more: {more}"),
        format!("AuthPolicy shop/staff: {}", user("admins")),
        format!("AuthPolicy shop/admins: {}", user("staff")),
    ] {
        assert!(notes.contains(&said), "{said} not in {notes:#?}");
    }
    assert!(
        translation
            .report
            .iter()
            .all(|finding| finding.problem.is_note())
    );
}

/// Policies naming one Secret share one set: nothing of it is set aside.
#[test]
fn policies_naming_one_secret_share_its_set() {
    let translation = translated_secrets(
        &[
            policy("web", 1, &on("HTTPRoute", "web", None), &api_key("keys")),
            policy(
                "other",
                2,
                &on("HTTPRoute", "other", None),
                &api_key("keys"),
            ),
        ]
        .concat(),
        &secret("keys", Some("api-keys"), "{ acme: acme-key-0123456789 }"),
    );
    assert_eq!(
        translation.config.api_keys.keys().collect::<Vec<_>>(),
        ["shop/keys"]
    );
    assert_eq!(
        caller_of(
            &translation.config.api_keys["shop/keys"],
            "acme-key-0123456789"
        )
        .as_deref(),
        Some("acme")
    );
    assert_eq!(report(&translation), Vec::<String>::new());
}

/// A client certificate beside a token is written beside it on each rule the policy
/// applies to, its names as the data plane takes them; alone, it asks nothing more. A
/// policy listing none says it takes any certificate verified; one applying to a rule on a
/// port that validates no clients names the port, every request there refused, `Accepted`
/// still.
#[test]
fn a_client_certificate_is_written_beside_a_token_and_its_notes_said() {
    let names = "subjectAltNames: [{ type: URI, uri: 'spiffe://partners.example/acme/billing' }, \
                 { type: Hostname, hostname: '*.acme.example' }, \
                 { type: URIPrefix, uri: 'spiffe://partners.example/beta/' }]";
    let policies = [
        policy(
            "partners",
            1,
            &on("HTTPRoute", "other", None),
            &format!(
                "clientCertificate: {{ {names} }}\n  {}",
                jwt("https://idp.example/", &good())
            ),
        ),
        policy(
            "staff",
            2,
            &on("HTTPRoute", "web", None),
            "clientCertificate: {}",
        ),
    ]
    .concat();
    let translation = translated(&policies);
    let Some(RuleAuth {
        client_certificate: Some(certificate),
        method: Some(RuleMethod::Jwt(_)),
        external: None,
    }) = &auth_of(&translation, "httproute/shop/other/")[0]
    else {
        panic!("{:?}", auth_of(&translation, "httproute/shop/other/"));
    };
    assert_eq!(
        certificate.names,
        Some(vec![
            CertificateName::Uri("spiffe://partners.example/acme/billing".to_owned()),
            CertificateName::Hostname("*.acme.example".to_owned()),
            CertificateName::UriPrefix("spiffe://partners.example/beta/".to_owned()),
        ])
    );
    let any = Some(RuleAuth {
        client_certificate: Some(edgerush_config::ClientCertificateAuth { names: None }),
        method: None,
        external: None,
    });
    assert_eq!(
        auth_of(&translation, "httproute/shop/web/"),
        [any.clone(), any]
    );
    // The Gateway's one listener is plain HTTP on 8080: every request there is refused.
    let refusing =
        "refuses every request on port 8080 of Gateway shop/web, which validates no clients";
    let said = statuses(&translation);
    assert!(
        said.iter()
            .any(|status| status.contains("AuthPolicy shop/partners")
                && status.contains(&format!("Accepted=True/Accepted ({refusing})"))),
        "{said:#?}"
    );
    assert!(
        said.iter()
            .any(|status| status.contains("AuthPolicy shop/staff")
                && status.contains(&format!(
                    "Accepted=True/Accepted (takes any certificate its port verifies; {refusing})"
                ))),
        "{said:#?}"
    );
}

/// A name the data plane would not take cannot be served: 500 on what the policy applies
/// to, `Accepted` false, never a config the data plane refuses.
#[test]
fn a_client_certificate_name_that_cannot_be_one_cannot_be_served() {
    let translation = translated(&policy(
        "partners",
        1,
        &on("HTTPRoute", "other", None),
        "clientCertificate: { subjectAltNames: [{ type: URIPrefix, uri: 'spiffe://td/acme/../x/' }] }",
    ));
    assert!(
        matches!(
            &auth_of(&translation, "httproute/shop/other/")[0],
            Some(auth) if auth.invalid_why().is_some_and(|why| why.starts_with("its client certificate's name spiffe://td/acme/../x/ cannot be one"))
        ),
        "{:?}",
        auth_of(&translation, "httproute/shop/other/")
    );
    assert!(
        statuses(&translation)
            .iter()
            .any(|status| status.contains("Accepted=False/Invalid")),
        "{:#?}",
        statuses(&translation)
    );
}

/// A RateLimitPolicy's limit keyed by `Certificate` is on the rules whose AuthPolicy asks a
/// client certificate, beside a token or alone, written as the limits file writes it, and
/// left off every other; one on no rule says the check it waits for.
#[test]
fn a_limit_keyed_by_the_certificates_name_is_on_the_rules_that_ask_one() {
    let plane = limiting("");
    let policies = [
        policy(
            "partners",
            1,
            &on("HTTPRoute", "other", None),
            &format!(
                "clientCertificate: {{}}\n  {}",
                jwt("https://idp.example/", &good())
            ),
        ),
        policy("open", 2, &on("HTTPRoute", "web", None), "anonymous: {}"),
    ]
    .concat();
    let translation = translated_limiting(
        &plane,
        &policies,
        vec![limits_by(&["Certificate", "Principal"])],
    );
    assert_eq!(
        limits_of(&translation, "httproute/shop/other/"),
        [vec![
            "per-certificate".to_owned(),
            "per-principal".to_owned()
        ]]
    );
    assert_eq!(
        limits_of(&translation, "httproute/shop/web/"),
        [Vec::<String>::new(), Vec::new()]
    );
    let written = translation
        .config
        .limits
        .as_ref()
        .and_then(|limits| {
            limits
                .limits
                .iter()
                .find(|limit| limit.name == "per-certificate")
        })
        .map(|limit| limit.key.clone());
    assert_eq!(written.as_deref(), Some("auth.certificate"));
    let unplaced = translated_limiting(&plane, "", vec![limits_by(&["Certificate"])]);
    let said = report(&unplaced);
    let note = on_no_route(
        "per-certificate",
        "Certificate",
        "a client certificate's check",
    );
    assert!(said.iter().any(|line| line.contains(&note)), "{said:#?}");
}

/// The cluster of `policies`, with the Services `authz` of `shop` (port 9001, of no
/// `appProtocol`) and `authz` of `auth` (port 9002), and `grants`, ReferenceGrants written
/// as YAML.
fn translated_reaching(policies: &str, grants: &str) -> Translation {
    let plane: Plane = serde_saphyr::from_str(PLANE).unwrap();
    let mut cluster = cluster(policies);
    cluster.services.extend([
        serde_saphyr::from_str(
            "{ metadata: { name: authz, namespace: shop }, spec: { ports: [{ name: check, port: 9001 }] } }",
        )
        .unwrap(),
        serde_saphyr::from_str(
            "{ metadata: { name: authz, namespace: auth }, spec: { ports: [{ name: check, port: 9002 }] } }",
        )
        .unwrap(),
    ]);
    cluster.reference_grants = serde_saphyr::from_multiple(grants).unwrap();
    let translation = translate(&plane, &cluster);
    let compiled = edgerush_config::compile(&translation.config);
    assert!(
        compiled.is_ok(),
        "the data plane takes the config: {:?}",
        compiled.err()
    );
    translation
}

/// `external:` asking over `protocol` the Service `name` of `namespace`, if some, on port
/// `port`, with `more` (YAML, beginning `, `).
fn external(protocol: &str, name: &str, namespace: Option<&str>, port: u16, more: &str) -> String {
    let namespace = namespace
        .map(|namespace| format!(", namespace: {namespace}"))
        .unwrap_or_default();
    format!(
        "external: {{ protocol: {protocol}, backendRef: {{ name: {name}{namespace}, port: {port} }}{more} }}"
    )
}

/// The rule's external service as the config writes it, of the route whose name starts
/// `route`, at `at`.
fn external_of(translation: &Translation, route: &str, at: usize) -> Option<ExternalAuth> {
    auth_of(translation, route)[at]
        .as_ref()
        .and_then(|auth| auth.external.clone())
}

/// A policy asking a service over HTTP has its rules ask it: the service an upstream made
/// from its `backendRef` as a route's backend is, written into the config, with what the
/// policy says of the check; its status resolves. Over gRPC, the same Service's port is
/// spoken to in HTTP/2, an upstream of its own; its settings are gRPC's.
#[test]
fn a_policy_asking_a_service_has_its_rules_ask_it() {
    let asks = external(
        "HTTP",
        "authz",
        None,
        9001,
        ", timeoutMs: 50, http: { path: /check, allowedHeaders: [X-Tenant], allowedResponseHeaders: [x-account] }, forwardBody: { maxSize: 8192 }",
    );
    let translation = translated_reaching(
        &policy("checked", 1, &on("HTTPRoute", "web", None), &asks),
        "",
    );
    let asked = external_of(&translation, "httproute/shop/web/", 0).expect("a service asked");
    assert_eq!(asked.protocol, ExternalProtocol::Http);
    assert_eq!(asked.timeout_ms, Some(50));
    let http = asked.http.clone().unwrap();
    assert_eq!(http.path.as_deref(), Some("/check"));
    assert_eq!(http.allowed_headers, ["X-Tenant"]);
    assert_eq!(http.allowed_response_headers, ["x-account"]);
    assert_eq!(asked.forward_body.map(|body| body.max_size), Some(8192));
    assert!(asked.grpc.is_none());
    let upstream = &translation.config.upstreams[&asked.upstream];
    assert_eq!(upstream.protocol, edgerush_config::UpstreamProtocol::Http1);
    // Both rules of the route, and no other route's.
    assert_eq!(
        external_of(&translation, "httproute/shop/web/", 1),
        Some(asked)
    );
    assert!(auth_of(&translation, "httproute/shop/other/")[0].is_none());
    let said = statuses(&translation).join("\n");
    assert!(said.contains("ResolvedRefs=True/ResolvedRefs"), "{said}");
    assert!(said.contains("Accepted=True/Accepted"), "{said}");

    let asks = external(
        "GRPC",
        "authz",
        None,
        9001,
        ", grpc: { allowedHeaders: [authorization] }",
    );
    let translation = translated_reaching(
        &policy("checked", 1, &on("HTTPRoute", "web", None), &asks),
        "",
    );
    let asked = external_of(&translation, "httproute/shop/web/", 0).expect("a service asked");
    assert_eq!(asked.protocol, ExternalProtocol::Grpc);
    assert_eq!(
        asked.grpc.as_ref().map(|grpc| grpc.allowed_headers.clone()),
        Some(vec!["authorization".to_owned()])
    );
    assert!(asked.http.is_none());
    let upstream = &translation.config.upstreams[&asked.upstream];
    assert_eq!(upstream.protocol, edgerush_config::UpstreamProtocol::Http2);
}

/// A service beside a token asks both, the token first; one beside `anonymous` cannot be
/// served; one alone stands as a policy of its own.
#[test]
fn a_service_stands_beside_a_method_or_alone_and_never_beside_anonymous() {
    let asks = format!(
        "{}\n  {}",
        jwt("https://idp.example/", &good()),
        external("HTTP", "authz", None, 9001, ", http: {}")
    );
    let translation =
        translated_reaching(&policy("both", 1, &on("HTTPRoute", "web", None), &asks), "");
    let auth = auth_of(&translation, "httproute/shop/web/")[0]
        .clone()
        .unwrap();
    assert!(matches!(auth.method, Some(RuleMethod::Jwt(_))));
    assert!(auth.external.is_some());

    let asks = format!(
        "anonymous: {{}}\n  {}",
        external("HTTP", "authz", None, 9001, ", http: {}")
    );
    let translation =
        translated_reaching(&policy("open", 1, &on("HTTPRoute", "web", None), &asks), "");
    let auth = auth_of(&translation, "httproute/shop/web/")[0]
        .clone()
        .unwrap();
    assert_eq!(
        auth.invalid_why(),
        Some("it says anonymous beside external, where anonymous stands alone")
    );
}

/// A service that cannot be reached — no such Service, another namespace's that no
/// ReferenceGrant lets AuthPolicies reach, or not a Service — makes the policy one that
/// cannot be served: 500 on its rules, its status saying why as a route's backend's. A
/// grant from AuthPolicies of gateway.edgerush.dev lets it reach; one from HTTPRoutes does
/// not. Its upstream is written only where it can be served.
#[test]
fn a_service_that_cannot_be_reached_fails_the_policy_closed() {
    let refused = |asks: &str, grants: &str| {
        let translation = translated_reaching(
            &policy("checked", 1, &on("HTTPRoute", "web", None), asks),
            grants,
        );
        let auth = auth_of(&translation, "httproute/shop/web/")[0]
            .clone()
            .unwrap();
        assert!(auth.external.is_none());
        let why = auth.invalid_why().map(str::to_owned);
        (why, statuses(&translation).join("\n"), translation)
    };
    let (why, said, translation) =
        refused(&external("HTTP", "nowhere", None, 9001, ", http: {}"), "");
    assert!(
        why.unwrap()
            .starts_with("its external service cannot be reached")
    );
    assert!(
        said.contains("ResolvedRefs=False/BackendNotFound"),
        "{said}"
    );
    assert!(said.contains("Accepted=False/Invalid"), "{said}");
    assert!(
        !translation
            .config
            .upstreams
            .keys()
            .any(|name| name.contains("nowhere"))
    );

    let elsewhere = external("HTTP", "authz", Some("auth"), 9002, ", http: {}");
    let (_, said, _) = refused(&elsewhere, "");
    assert!(
        said.contains("ResolvedRefs=False/RefNotPermitted"),
        "{said}"
    );
    let routes_only = "metadata: { name: routes, namespace: auth }
spec:
  from: [{ group: gateway.networking.k8s.io, kind: HTTPRoute, namespace: shop }]
  to: [{ group: \"\", kind: Service }]
---
";
    let (_, said, _) = refused(&elsewhere, routes_only);
    assert!(
        said.contains("ResolvedRefs=False/RefNotPermitted"),
        "{said}"
    );
    let policies = "metadata: { name: policies, namespace: auth }
spec:
  from: [{ group: gateway.edgerush.dev, kind: AuthPolicy, namespace: shop }]
  to: [{ group: \"\", kind: Service, name: authz }]
---
";
    let translation = translated_reaching(
        &policy("checked", 1, &on("HTTPRoute", "web", None), &elsewhere),
        policies,
    );
    assert!(external_of(&translation, "httproute/shop/web/", 0).is_some());

    let (_, said, _) = refused(
        "external: { protocol: HTTP, backendRef: { group: example.com, kind: Thing, name: authz }, http: {} }",
        "",
    );
    assert!(said.contains("ResolvedRefs=False/InvalidKind"), "{said}");
}

/// What the data plane would refuse of a service's settings makes the policy one that
/// cannot be served, on its rules alone, the config served; and the webhook refuses it as
/// it is applied: a header that is the gateway's own, named twice, a path that is no
/// prefix.
#[test]
fn settings_the_data_plane_would_refuse_fail_the_policy_closed() {
    for (more, problem) in [
        (
            ", http: { allowedResponseHeaders: [X-Request-ID] }",
            "`X-Request-ID` is the gateway's own",
        ),
        (
            ", http: { allowedHeaders: [x-a, X-A] }",
            "names `X-A` twice",
        ),
        (", http: { path: /check/ }", "is not a path's prefix"),
    ] {
        let asks = external("HTTP", "authz", None, 9001, more);
        let translation = translated_reaching(
            &policy("checked", 1, &on("HTTPRoute", "web", None), &asks),
            "",
        );
        let auth = auth_of(&translation, "httproute/shop/web/")[0]
            .clone()
            .unwrap();
        let why = auth.invalid_why().unwrap_or_default().to_owned();
        assert!(why.contains(problem), "{why}");
        let spec: AuthPolicySpec = serde_saphyr::from_str(&format!(
            "targetRefs: {}\n{asks}",
            on("HTTPRoute", "web", None)
        ))
        .unwrap();
        let refused = auth_policy_refused_alone(&spec, &KeyFetch::default());
        assert!(refused.is_some_and(|why| why.contains(problem)), "{more}");
    }
}

/// A policy that names a target twice holds it. Its CRD refuses one, and one it let by
/// must not end the control plane.
#[test]
fn a_target_named_twice_is_held_once() {
    let target = "{ group: gateway.networking.k8s.io, kind: HTTPRoute, name: web }";
    let twice = policy(
        "twice",
        1,
        &format!("[{target}, {target}]"),
        "anonymous: {}",
    );
    let translation = translated(&twice);
    assert_eq!(translation.report, []);
    let statuses = &translation.auth_policy_statuses;
    assert_eq!(statuses.len(), 1);
    assert!(statuses[0].conditions[0].status);
}
