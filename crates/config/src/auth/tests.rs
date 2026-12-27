use crate::{Clash, CompiledAuth, CompiledMethod, Config, ConfigError, Object, Problem, compile};
use edgerush_jwt::KeySetError;
use edgerush_rules::Method;
use proptest::prelude::*;
use std::collections::BTreeMap;
use std::sync::Arc;

/// A key set of one RSA key of 2048 bits, its numbers made up, as JSON.
fn jwks() -> String {
    format!(
        r#"{{"keys":[{{"kty":"RSA","kid":"k","n":"{}wQ","e":"AQAB"}}]}}"#,
        "wcHB".repeat(85)
    )
}

/// A config of one route whose one rule says `auth`, and of the issuers `issuers`, each a
/// YAML mapping's entries.
fn config(issuers: &str, auth: &str) -> Config {
    let yaml = format!(
        r#"
listeners:
  web: {{ address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: shop
    listeners: [web]
    hostnames: [{{ name: shop.example.com, falls_through: false }}]
    rules:
      - matches: [{{ path: {{ prefix: /api }} }}]
        {auth}
        forward: {{ backends: [{{ upstream: u, weight: 1 }}] }}
      - matches: [{{ path: {{ prefix: /old }} }}]
        redirect: {{ status: 301, scheme: https, query: keep }}
        {auth}
upstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}
issuers: {{ {issuers} }}
"#
    );
    serde_saphyr::from_str(&yaml).unwrap_or_else(|error| panic!("{error}\n{yaml}"))
}

/// The method a rule's compiled auth asks, if any.
fn method(auth: &Option<CompiledAuth>) -> Option<&CompiledMethod> {
    auth.as_ref().and_then(|auth| auth.method.as_ref())
}

fn problems(config: &Config) -> Vec<(Object, Option<usize>, Problem)> {
    let Err(errors) = compile(config) else {
        panic!("compiled");
    };
    errors
        .into_iter()
        .map(|ConfigError { place, problem }| (place.object, place.rule, problem))
        .collect()
}

/// Issuers are known by their names' order; a rule shares each it trusts, keys and all.
#[test]
fn a_rule_trusts_the_issuers_it_names() {
    let jwks = jwks();
    let config = config(
        &format!(
            "idp: {{ issuer: 'https://idp.example.com/', audiences: [shop], keys: {{ jwks: '{jwks}' }} }}, \
             cold: {{ issuer: 'https://cold.example.com/', keys: unknown }}"
        ),
        "auth: { jwt: { issuers: [idp, cold] } }",
    );
    let compiled = compile(&config).unwrap();
    let issuers = compiled.issuers();
    assert_eq!(issuers.len(), 2);
    assert_eq!(compiled.issuer_name(0), Some("cold"));
    assert_eq!(compiled.issuer_name(1), Some("idp"));
    assert_eq!((issuers[0].id(), issuers[1].id()), (0, 1));
    assert!(issuers[0].keys().is_none());
    assert_eq!(issuers[1].keys().map(|keys| keys.keys().len()), Some(1));
    assert_eq!(issuers[1].audiences(), ["shop"]);
    for at in 0..2 {
        let rule = compiled.rules_of(0)[at].clone();
        let Some(CompiledMethod::Jwt {
            issuers: trusted,
            forward_token,
            claims,
        }) = method(&rule.auth)
        else {
            panic!("rule {at}: {:?}", rule.auth);
        };
        assert!(!forward_token, "left out, the token is taken off");
        assert!(claims.is_empty(), "no limit reads a claim");
        assert_eq!(trusted.len(), 2);
        assert!(Arc::ptr_eq(&trusted[0], &issuers[1]));
        assert!(Arc::ptr_eq(&trusted[1], &issuers[0]));
    }
}

#[test]
fn a_rule_may_forward_the_token_or_be_invalid_or_ask_nothing() {
    let issuers = format!("idp: {{ issuer: i, keys: {{ jwks: '{}' }} }}", jwks());
    let forwarding = compile(&config(
        &issuers,
        "auth: { jwt: { issuers: [idp], forward_token: true } }",
    ))
    .unwrap();
    assert!(matches!(
        method(&forwarding.rules_of(0)[0].auth),
        Some(CompiledMethod::Jwt {
            forward_token: true,
            ..
        })
    ));
    let invalid = compile(&config(
        "",
        r#"auth: { invalid: "AuthPolicy shop/api: no host allowed" }"#,
    ))
    .unwrap();
    let Some(CompiledMethod::Invalid { why, .. }) = method(&invalid.rules_of(0)[0].auth) else {
        panic!("{:?}", invalid.rules_of(0)[0].auth);
    };
    assert_eq!(&**why, "AuthPolicy shop/api: no host allowed");
    let open = compile(&config(&issuers, "")).unwrap();
    assert!(open.rules_of(0).iter().all(|rule| rule.auth.is_none()));
    // An issuer no rule trusts is still checked, and still known.
    assert_eq!(open.issuers().len(), 1);
}

#[test]
fn an_issuer_states_its_iss_and_a_key_set_that_can_be_used() {
    let private = r#"{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}"#;
    let unusable = r#"{"keys":[{"kty":"RSA","use":"enc","n":"AQAB","e":"AQAB"}]}"#;
    let config = config(
        &format!(
            "empty: {{ issuer: '', keys: unknown }}, \
             private: {{ issuer: p, keys: {{ jwks: '{private}' }} }}, \
             unusable: {{ issuer: u, keys: {{ jwks: '{unusable}' }} }}, \
             unread: {{ issuer: r, keys: {{ jwks: 'not json' }} }}"
        ),
        "",
    );
    let found = problems(&config);
    assert_eq!(found.len(), 4, "{found:?}");
    let issuer = |name: &str| Object::Issuer(name.to_owned());
    assert!(found.contains(&(issuer("empty"), None, Problem::IssuerEmpty)));
    assert!(found.contains(&(
        issuer("private"),
        None,
        Problem::KeySet(KeySetError::Private { at: 0, member: "k" })
    )));
    assert!(found.contains(&(
        issuer("unusable"),
        None,
        Problem::KeySet(KeySetError::NoUsableKey)
    )));
    assert!(
        found
            .iter()
            .any(|(object, _, problem)| *object == issuer("unread")
                && matches!(problem, Problem::KeySet(KeySetError::Json(_))))
    );
    assert_eq!(
        compile(&config).unwrap_err()[0].to_string(),
        "issuer `empty`: `issuer` is empty"
    );
}

#[test]
fn a_rule_names_issuers_there_are_each_once() {
    let jwks = jwks();
    let issuers: Vec<String> = (0..17)
        .map(|n| {
            format!("i{n:02}: {{ issuer: 'https://{n}.example.com/', keys: {{ jwks: '{jwks}' }} }}")
        })
        .chain(["twin: { issuer: 'https://0.example.com/', keys: unknown }".to_owned()])
        .collect();
    let issuers = issuers.join(", ");
    let named = |names: &str| {
        problems(&config(
            &issuers,
            &format!("auth: {{ jwt: {{ issuers: [{names}] }} }}"),
        ))
        .into_iter()
        .map(|(object, rule, problem)| {
            assert_eq!(object, Object::Route("shop".to_owned()));
            (rule, problem)
        })
        .collect::<Vec<_>>()
    };
    let both = |problem: Problem| vec![(Some(0), problem.clone()), (Some(1), problem)];
    assert_eq!(named(""), both(Problem::AuthNoIssuers));
    assert_eq!(
        named("gone"),
        both(Problem::UnknownIssuer("gone".to_owned()))
    );
    assert_eq!(
        named("i01, i01"),
        both(Problem::AuthIssuerTwice("i01".to_owned()))
    );
    assert_eq!(
        named("i00, twin"),
        both(Problem::AuthIssTwice("https://0.example.com/".to_owned()))
    );
    let all: Vec<String> = (0..17).map(|n| format!("i{n:02}")).collect();
    assert_eq!(
        named(&all.join(", ")),
        both(Problem::AuthIssuersTooMany(17))
    );
    assert!(
        compile(&config(
            &issuers,
            &format!("auth: {{ jwt: {{ issuers: [{}] }} }}", all[..16].join(", "))
        ))
        .is_ok()
    );
}

/// A config with issuers and rules under auth is written and read back the same; one with
/// neither writes nothing of them.
#[test]
fn auth_is_written_and_read_back() {
    let config = config(
        &format!(
            "idp: {{ issuer: i, audiences: [a, b], keys: {{ jwks: '{}' }} }}, cold: {{ issuer: c, keys: unknown }}",
            jwks()
        ),
        "auth: { jwt: { issuers: [idp, cold], forward_token: true } }",
    );
    let written = serde_saphyr::to_string(&config).unwrap();
    let read: Config = serde_saphyr::from_str(&written).unwrap();
    assert_eq!(read, config, "{written}");
    let open = self::config("", "");
    let written = serde_saphyr::to_string(&open).unwrap();
    assert!(
        !written.contains("issuers") && !written.contains("auth"),
        "{written}"
    );
}

/// A config of one route whose three forwarding rules are `/jwt`, under a JSON Web Token,
/// `/open`, under nothing, and `/broken`, whose auth cannot be served; the route names
/// `route` limits, `/jwt` `jwt`, `/open` `open`; the engine's limits are `limits`, with the
/// header keys' switch on.
fn limited(
    route: &str,
    jwt: &str,
    open: &str,
    limits: &str,
) -> Result<crate::Compiled, Vec<String>> {
    let yaml = format!(
        r#"
listeners:
  web: {{ address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: shop
    listeners: [web]
    hostnames: [{{ name: shop.example.com, falls_through: false }}]
    rate_limits: [{route}]
    rules:
      - matches: [{{ path: {{ prefix: /jwt }} }}]
        auth: {{ jwt: {{ issuers: [idp] }} }}
        forward: {{ backends: [{{ upstream: u, weight: 1 }}] }}
        rate_limits: [{jwt}]
      - matches: [{{ path: {{ prefix: /open }} }}]
        forward: {{ backends: [{{ upstream: u, weight: 1 }}] }}
        rate_limits: [{open}]
      - matches: [{{ path: {{ prefix: /broken }} }}]
        auth: {{ invalid: "AuthPolicy shop/api: no key can be used" }}
        forward: {{ backends: [{{ upstream: u, weight: 1 }}] }}
upstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}
issuers: {{ idp: {{ issuer: 'https://idp.example.com/', keys: {{ jwks: '{}' }} }} }}
rate_limiting: {{ mode: local, experimental_header_keys: true }}
"#,
        jwks()
    );
    let mut config: Config =
        serde_saphyr::from_str(&yaml).unwrap_or_else(|error| panic!("{error}\n{yaml}"));
    config.limits = Some(serde_saphyr::from_str(limits).unwrap());
    compile(&config).map_err(|errors| errors.iter().map(ToString::to_string).collect())
}

/// Each authentication result as a key, and the client's, each a bucket of its own size,
/// so that the order a rule takes them in is theirs.
const AUTH_LIMITS: &str = r#"
global: { rate_limits: [per-client, per-principal, per-tenant, per-key, per-user] }
limits:
  - { name: per-client, key: client, model: { bucket: { rate: 100/s, burst: 1 } } }
  - { name: per-principal, key: auth.principal, model: { bucket: { rate: 100/s, burst: 2 } } }
  - { name: per-tenant, key: 'auth.claims["tenant"]', model: { bucket: { rate: 100/s, burst: 3 } } }
  - { name: per-key, key: auth.api_key, model: { bucket: { rate: 100/s, burst: 4 } } }
  - { name: per-user, key: auth.user, model: { bucket: { rate: 100/s, burst: 5 } } }
  - { name: per-org, key: 'auth.claims["org"]', model: { bucket: { rate: 100/s, burst: 6 } } }
"#;

fn names(compiled: &crate::Compiled, at: usize) -> Vec<String> {
    compiled.rules_of(0)[at]
        .limits
        .iter()
        .map(|limit| limit.name.clone())
        .collect()
}

/// What a rule's auth establishes is the same as written and as compiled, so that the
/// control plane, naming a rule's limits before it is compiled, leaves off just what the
/// data plane would: a token's check, the principal; nothing, or auth that cannot be
/// served, nothing.
#[test]
fn a_rule_establishes_the_same_as_written_and_compiled() {
    let compiled = limited("", "", "", AUTH_LIMITS).unwrap();
    let written = [
        Some(crate::RuleAuth::method(crate::RuleMethod::Jwt(
            crate::JwtAuth {
                issuers: vec!["idp".to_owned()],
                forward_token: false,
            },
        ))),
        None,
        Some(crate::RuleAuth::invalid(
            "AuthPolicy shop/api: no key can be used",
        )),
    ];
    let methods = [Method::Jwt, Method::ApiKey, Method::Basic];
    let established: Vec<Vec<Method>> = written
        .iter()
        .map(|auth| {
            methods
                .into_iter()
                .filter(|needs| auth.as_ref().is_some_and(|auth| auth.establishes(*needs)))
                .collect()
        })
        .collect();
    assert_eq!(established, [vec![Method::Jwt], vec![], vec![]]);
    for (at, written) in established.iter().enumerate() {
        let rule = &compiled.rules_of(0)[at];
        let compiled: Vec<Method> = methods
            .into_iter()
            .filter(|needs| {
                rule.auth
                    .as_ref()
                    .is_some_and(|auth| auth.establishes(*needs))
            })
            .collect();
        assert_eq!(&compiled, written, "rule {at}");
    }
}

/// A limit keyed by what an authentication establishes counts only on rules whose requests
/// pass it, and is left off every other, wherever it is named; one left off every rule is
/// said, with the authentication it waits for (07 §2).
#[test]
fn a_limit_keyed_by_an_auth_result_is_only_on_rules_under_that_auth() {
    let compiled = limited("", "", "", AUTH_LIMITS).unwrap();
    assert_eq!(
        names(&compiled, 0),
        ["per-client", "per-principal", "per-tenant"]
    );
    assert_eq!(names(&compiled, 1), ["per-client"], "no auth");
    assert_eq!(
        names(&compiled, 2),
        ["per-client"],
        "auth that cannot be served"
    );
    assert_eq!(
        compiled.unplaced_limits(),
        [
            ("per-key".to_owned(), Method::ApiKey),
            ("per-user".to_owned(), Method::Basic),
        ]
    );
    // Named on a rule itself, or its route, it is left off a rule without that auth all the
    // same: a limit named nowhere is not said, one named only where it cannot count is.
    let named = limited("per-org", "", "per-principal", AUTH_LIMITS).unwrap();
    assert_eq!(names(&named, 1), ["per-client"]);
    assert_eq!(
        names(&named, 0),
        ["per-client", "per-principal", "per-tenant", "per-org"]
    );
    let nowhere = AUTH_LIMITS.replace(", per-key, per-user", "");
    let only_open = limited("", "", "per-org", &nowhere).unwrap();
    assert_eq!(
        only_open.unplaced_limits(),
        [("per-org".to_owned(), Method::Jwt)]
    );
    assert!(
        limited("", "", "", &nowhere)
            .unwrap()
            .unplaced_limits()
            .is_empty()
    );
}

/// A rule under a JSON Web Token asks its check for the claims its limits read, each once,
/// in the order its limits read them.
#[test]
fn a_rules_check_is_asked_for_the_claims_its_limits_read() {
    let limits = AUTH_LIMITS.replace(
        "per-org, key: 'auth.claims[\"org\"]'",
        "per-org, key: 'auth.claims[\"tenant\"]'",
    );
    let compiled = limited("per-org", "", "", &limits).unwrap();
    let Some(CompiledMethod::Jwt { claims, .. }) = method(&compiled.rules_of(0)[0].auth) else {
        panic!("{:?}", compiled.rules_of(0)[0].auth);
    };
    assert_eq!(&**claims, [Box::<str>::from("tenant")]);
    let with_org = limited("per-org", "", "", AUTH_LIMITS).unwrap();
    let Some(CompiledMethod::Jwt { claims, .. }) = method(&with_org.rules_of(0)[0].auth) else {
        panic!();
    };
    assert_eq!(&**claims, [Box::<str>::from("tenant"), "org".into()]);
}

/// The header a rule's token is read from is no key on that rule, forwarded or not: it would
/// count by the token itself, or, the token taken off, by nothing (#741's row 25). On a rule
/// without auth it is the experiment's header like any other.
#[test]
fn the_tokens_header_is_no_key_on_a_rule_under_it() {
    let limits = r#"
limits:
  - { name: by-token, key: 'headers["authorization"]', model: { bucket: { rate: 10/s, burst: 10 } } }
  - { name: by-other, key: 'headers["x-tenant"]', model: { bucket: { rate: 10/s, burst: 10 } } }
"#;
    assert_eq!(
        limited("", "by-token", "", limits).unwrap_err(),
        [
            r#"route `shop`, rules[0]: rate limit `by-token` is keyed by the header `authorization`, which this rule's authentication reads its credential from: it would count by the credential, or by nothing once that is taken off; key it by what the authentication establishes, `auth.principal`, or a claim, `auth.claims["sub"]`"#
        ]
    );
    assert!(limited("", "by-other", "by-token", limits).is_ok());
    // Named on the route, it is refused for the one rule under a token.
    assert_eq!(limited("by-token", "", "", limits).unwrap_err().len(), 1);
}

/// What an authentication establishes is a key a limit may have; anything else not the
/// client's is refused, naming what may be.
#[test]
fn auth_results_are_keys_and_nothing_else_is() {
    for key in [
        "auth.principal",
        "auth.api_key",
        "auth.user",
        r#"'auth.claims["tenant"]'"#,
        r#"'auth.claims["https://example.com/org"]'"#,
    ] {
        let limits = format!(
            "limits: [{{ name: k, key: {key}, model: {{ bucket: {{ rate: 1/s, burst: 1 }} }} }}]"
        );
        assert!(limited("", "", "", &limits).is_ok(), "{key}");
    }
    let refused = |key: &str| {
        let limits = format!(
            "limits: [{{ name: k, key: {key}, model: {{ bucket: {{ rate: 1/s, burst: 1 }} }} }}]"
        );
        limited("", "", "", &limits).unwrap_err()
    };
    assert_eq!(
        refused("auth.account"),
        [
            r#"limit `k`: `key`: `auth.account` is not a key: `client`; `auth.principal`, a claim, `auth.claims["tenant"]`, `auth.api_key`, `auth.user` or `auth.certificate`; or `none` for one count for every request"#
        ]
    );
    assert_eq!(refused(r#"'auth.claims[tenant]'"#).len(), 1);
}

/// A set of API keys of `count` keys, each a caller's of its own, `caller-<n>`.
fn api_keys(count: u32) -> String {
    (0..count)
        .map(|n| format!("caller-{n}:{n:064x}\n"))
        .collect()
}

/// A config whose rule `/api` takes keys of the set `shop`, of two keys, from `header`.
fn keyed(header: &str) -> Config {
    let mut config = config(
        "",
        &format!("auth: {{ api_key: {{ keys: shop, header: {header} }} }}"),
    );
    config.api_keys.insert("shop".to_owned(), api_keys(2));
    config
}

/// A rule takes the API keys of a set the config holds, from the header it names, by its
/// name in lower case; the key taken off unless it says to forward it. It establishes the
/// key's name, read from that header.
#[test]
fn a_rule_takes_api_keys_of_a_set_the_config_holds() {
    let compiled = compile(&keyed("X-Api-Key")).unwrap();
    let rule = compiled.rules_of(0)[0].clone();
    let Some(auth) = &rule.auth else {
        panic!("no auth");
    };
    let Some(CompiledMethod::ApiKey {
        keys,
        header,
        forward_key,
    }) = &auth.method
    else {
        panic!("{:?}", rule.auth);
    };
    assert_eq!(header.as_str(), "x-api-key");
    assert_eq!(keys.len(), 2);
    assert!(!forward_key, "left out, the key is taken off");
    assert!(auth.establishes(Method::ApiKey) && !auth.establishes(Method::Jwt));
    assert_eq!(auth.credential(), Some(("x-api-key", "`auth.api_key`")));
    let mut forwarding = keyed("x-api-key");
    if let Some(crate::RuleAuth {
        method: Some(crate::RuleMethod::ApiKey(api_key)),
        ..
    }) = &mut forwarding.routes[0].rules[0].auth
    {
        api_key.forward_key = true;
    }
    let compiled = compile(&forwarding).unwrap();
    assert!(matches!(
        method(&compiled.rules_of(0)[0].auth),
        Some(CompiledMethod::ApiKey {
            forward_key: true,
            ..
        })
    ));
}

/// A rule's key read from `Authorization`, or from no header, or of a set the config does
/// not hold, is refused; and so is a set that cannot be read, by its name.
#[test]
fn an_api_key_that_cannot_be_read_is_refused() {
    let rule = |problem: Problem| (Object::Route("shop".to_owned()), Some(0), problem);
    let redirect = |problem: Problem| (Object::Route("shop".to_owned()), Some(1), problem);
    assert_eq!(
        problems(&keyed("Authorization")),
        [
            rule(Problem::AuthKeyAuthorization),
            redirect(Problem::AuthKeyAuthorization)
        ]
    );
    assert_eq!(
        problems(&keyed("'x api key'")),
        [
            rule(Problem::AuthKeyHeader("x api key".to_owned())),
            redirect(Problem::AuthKeyHeader("x api key".to_owned()))
        ]
    );
    let mut other = keyed("x-api-key");
    other.api_keys.clear();
    assert_eq!(
        problems(&other),
        [
            rule(Problem::UnknownApiKeys("shop".to_owned())),
            redirect(Problem::UnknownApiKeys("shop".to_owned()))
        ]
    );
    let mut unread = keyed("x-api-key");
    unread
        .api_keys
        .insert("shop".to_owned(), "acme\n".to_owned());
    let said: Vec<String> = compile(&unread)
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        said,
        ["API keys `shop`: line 1 is not `name:digest`, the digest a key's SHA-256 in hex"],
        "said once, of the set"
    );
}

/// A limit keyed by an API key's name is on the rule that takes keys, and left off one that
/// asks for a token; a header key on the key's own header is refused there, as it would
/// count by the key itself, naming `auth.api_key` instead (#741's row 25).
#[test]
fn a_limit_keyed_by_an_api_keys_name_is_on_the_rule_that_takes_keys() {
    let limits = |config: &mut Config, keyed_by: &[(&str, &str)]| {
        let limits: Vec<String> = keyed_by
            .iter()
            .map(|(name, key)| {
                format!("{{ name: {name}, key: '{key}', model: {{ bucket: {{ rate: 10/s, burst: 10 }} }} }}")
            })
            .collect();
        config.limits =
            Some(serde_saphyr::from_str(&format!("limits: [{}]", limits.join(", "))).unwrap());
        config.rate_limiting = Some(
            serde_saphyr::from_str("{ mode: local, experimental_header_keys: true }").unwrap(),
        );
        config.routes[0].rules[0].rate_limits = keyed_by
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .collect();
    };
    let mut config = keyed("x-api-key");
    limits(
        &mut config,
        &[
            ("per-key", "auth.api_key"),
            ("per-principal", "auth.principal"),
        ],
    );
    let compiled = compile(&config).unwrap();
    let names: Vec<&str> = compiled.rules_of(0)[0]
        .limits
        .iter()
        .map(|limit| limit.name.as_str())
        .collect();
    assert_eq!(names, ["per-key"]);
    assert_eq!(
        compiled.unplaced_limits(),
        [("per-principal".to_owned(), Method::Jwt)]
    );
    let mut config = keyed("x-api-key");
    limits(&mut config, &[("per-header", r#"headers["x-api-key"]"#)]);
    assert_eq!(
        problems(&config),
        [(
            Object::Route("shop".to_owned()),
            Some(0),
            Problem::LimitKeyCredential {
                limit: "per-header".to_owned(),
                header: "x-api-key".to_owned(),
                instead: "`auth.api_key`",
            }
        )]
    );
}

/// `Hello world!` under the salt `saltstring`, by `openssl passwd -5`.
const HELLO: &str = "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5";

/// A config whose rule `/api` takes the users of the set `admins`, by basic authentication
/// in `realm`.
fn with_users(realm: &str) -> Config {
    let mut config = config(
        "",
        &format!("auth: {{ basic: {{ users: admins, realm: '{realm}' }} }}"),
    );
    config
        .users
        .insert("admins".to_owned(), format!("ann:{HELLO}\nbob:{HELLO}\n"));
    config
}

/// A config printed, as an error or a log prints one, names its sets of API keys and of
/// users, and never their digests or hashes.
#[test]
fn a_config_printed_names_its_sets_and_never_their_text() {
    let mut config = with_users("shop");
    config.api_keys.insert("shop".to_owned(), api_keys(2));
    let printed = format!("{config:?}");
    assert!(printed.contains("\"admins\""), "{printed}");
    assert!(printed.contains("\"shop\""), "{printed}");
    assert!(!printed.contains(HELLO), "{printed}");
    assert!(!printed.contains(&format!("{:064x}", 1)), "{printed}");
}

/// A rule takes the users of a set the config holds, its 401 challenging in the realm it
/// says; it establishes the user, read from `Authorization`, taken off unless it says to
/// forward it.
#[test]
fn a_rule_takes_basic_users_of_a_set_the_config_holds() {
    let compiled = compile(&with_users("shop admin")).unwrap();
    let rule = compiled.rules_of(0)[0].clone();
    let Some(auth) = &rule.auth else {
        panic!("no auth");
    };
    let Some(CompiledMethod::Basic {
        users,
        challenge,
        forward_credentials,
    }) = &auth.method
    else {
        panic!("{:?}", rule.auth);
    };
    assert_eq!(users.len(), 2);
    assert_eq!(challenge, "Basic realm=\"shop admin\", charset=\"UTF-8\"");
    assert!(
        !forward_credentials,
        "left out, the credentials are taken off"
    );
    assert!(auth.establishes(Method::Basic) && !auth.establishes(Method::ApiKey));
    assert_eq!(auth.credential(), Some(("authorization", "`auth.user`")));
}

/// A realm its challenge cannot say, a set the config does not hold, and a set that cannot
/// be read are refused; the last said once, of the set.
#[test]
fn basic_auth_that_cannot_be_served_is_refused() {
    let rule = |problem: Problem| (Object::Route("shop".to_owned()), Some(0), problem);
    let redirect = |problem: Problem| (Object::Route("shop".to_owned()), Some(1), problem);
    for realm in ["", "say \"hi\"", "back\\slash", &"r".repeat(129)] {
        assert_eq!(
            problems(&with_users(realm)),
            [rule(Problem::AuthRealm), redirect(Problem::AuthRealm)],
            "{realm}"
        );
    }
    assert!(compile(&with_users(&"r".repeat(128))).is_ok());
    let mut other = with_users("shop");
    other.users.clear();
    assert_eq!(
        problems(&other),
        [
            rule(Problem::UnknownUsers("admins".to_owned())),
            redirect(Problem::UnknownUsers("admins".to_owned()))
        ]
    );
    let mut unread = with_users("shop");
    unread
        .users
        .insert("admins".to_owned(), "ann:$apr1$x$y\n".to_owned());
    let said: Vec<String> = compile(&unread)
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        said,
        [
            "users `admins`: line 1: the user `ann`: its hash is not SHA-crypt, `$5$` or `$6$`: no other format is taken"
        ],
        "said once, of the set"
    );
}

/// A limit keyed by the user is on the rule that takes basic credentials, and left off one
/// that asks for a key; a header key on `Authorization` is refused there, naming
/// `auth.user` instead.
#[test]
fn a_limit_keyed_by_the_user_is_on_the_rule_that_takes_basic_credentials() {
    let limits = |config: &mut Config, keyed_by: &[(&str, &str)]| {
        let limits: Vec<String> = keyed_by
            .iter()
            .map(|(name, key)| {
                format!("{{ name: {name}, key: '{key}', model: {{ bucket: {{ rate: 10/s, burst: 10 }} }} }}")
            })
            .collect();
        config.limits =
            Some(serde_saphyr::from_str(&format!("limits: [{}]", limits.join(", "))).unwrap());
        config.rate_limiting = Some(
            serde_saphyr::from_str("{ mode: local, experimental_header_keys: true }").unwrap(),
        );
        config.routes[0].rules[0].rate_limits = keyed_by
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .collect();
    };
    let mut config = with_users("shop");
    limits(
        &mut config,
        &[("per-user", "auth.user"), ("per-key", "auth.api_key")],
    );
    let compiled = compile(&config).unwrap();
    let names: Vec<&str> = compiled.rules_of(0)[0]
        .limits
        .iter()
        .map(|limit| limit.name.as_str())
        .collect();
    assert_eq!(names, ["per-user"]);
    assert_eq!(
        compiled.unplaced_limits(),
        [("per-key".to_owned(), Method::ApiKey)]
    );
    let mut config = with_users("shop");
    limits(
        &mut config,
        &[("per-header", r#"headers["authorization"]"#)],
    );
    assert_eq!(
        problems(&config),
        [(
            Object::Route("shop".to_owned()),
            Some(0),
            Problem::LimitKeyCredential {
                limit: "per-header".to_owned(),
                header: "authorization".to_owned(),
                instead: "`auth.user`",
            }
        )]
    );
}

/// The SHA-256 `format!("{n:064x}")` writes.
fn digest(n: u32) -> [u8; 32] {
    let mut digest = [0; 32];
    digest[28..].copy_from_slice(&n.to_be_bytes());
    digest
}

/// A config whose rule `/api` takes keys of the set `shop`, and `/old` of the set `blog`.
fn two_sets(shop: &str, blog: &str) -> Config {
    let mut config = keyed("x-api-key");
    if let Some(crate::RuleAuth {
        method: Some(crate::RuleMethod::ApiKey(api_key)),
        ..
    }) = &mut config.routes[0].rules[1].auth
    {
        "blog".clone_into(&mut api_key.keys);
    }
    config.api_keys.insert("shop".to_owned(), shop.to_owned());
    config.api_keys.insert("blog".to_owned(), blog.to_owned());
    config
}

/// The set of API keys rule `at` takes.
fn keys_of(compiled: &crate::Compiled, at: usize) -> Arc<crate::CompiledApiKeys> {
    match method(&compiled.rules_of(0)[at].auth) {
        Some(CompiledMethod::ApiKey { keys, .. }) => Arc::clone(keys),
        other => panic!("{other:?}"),
    }
}

/// The caller a set's key `n` passes as, if it passes.
fn passes(keys: &crate::CompiledApiKeys, n: u32) -> Option<&str> {
    keys.find(&digest(n)).and_then(|caller| keys.name(caller))
}

/// A caller's name that two sets of API keys hold is set aside in both, all its keys
/// refused, and said; the config is served, and so is every other caller (#771 Q3a).
#[test]
fn a_caller_two_sets_hold_is_set_aside_in_both_and_the_rest_served() {
    let compiled = compile(&two_sets(
        &format!("acme:{:064x}\nacme:{:064x}\npartner:{:064x}\n", 1, 2, 3),
        &format!("acme:{:064x}\nother:{:064x}\n", 4, 5),
    ))
    .unwrap();
    let (shop, blog) = (keys_of(&compiled, 0), keys_of(&compiled, 1));
    assert_eq!(
        [passes(&shop, 1), passes(&shop, 2), passes(&blog, 4)],
        [None; 3]
    );
    assert_eq!(passes(&shop, 3), Some("partner"));
    assert_eq!(passes(&blog, 5), Some("other"));
    assert_eq!((shop.len(), blog.len()), (1, 1));
    assert_eq!(
        compiled.clashes(),
        [Clash::Caller {
            name: "acme".to_owned(),
            sets: vec!["blog".to_owned(), "shop".to_owned()],
        }]
    );
    assert_eq!(
        compiled.clashes()[0].to_string(),
        "the caller `acme` is in the sets of API keys `blog` and `shop`: set aside in both, its keys refused"
    );
}

/// A key that two sets hold under callers' names of their own is set aside in both, that
/// key alone, and said without the key; each caller goes on with its other keys (#771
/// Q3c). Under one name in both, it is that name that two sets hold.
#[test]
fn a_key_two_sets_hold_under_names_of_their_own_is_set_aside_alone() {
    let compiled = compile(&two_sets(
        &format!("partner:{:064x}\npartner:{:064x}\n", 1, 2),
        &format!("acme:{:064x}\nacme:{:064x}\n", 1, 3),
    ))
    .unwrap();
    let (shop, blog) = (keys_of(&compiled, 0), keys_of(&compiled, 1));
    assert_eq!([passes(&shop, 1), passes(&blog, 1)], [None; 2]);
    assert_eq!(passes(&shop, 2), Some("partner"));
    assert_eq!(passes(&blog, 3), Some("acme"));
    assert_eq!(
        compiled.clashes(),
        [Clash::Key {
            holders: vec![
                ("blog".to_owned(), "acme".to_owned()),
                ("shop".to_owned(), "partner".to_owned()),
            ],
        }]
    );
    let said = compiled.clashes()[0].to_string();
    assert_eq!(
        said,
        "one key is `acme`'s in the set of API keys `blog` and `partner`'s in the set of API keys `shop`: set aside in both, the callers keeping their other keys"
    );
    assert!(!said.contains("0000001"), "{said}");

    let same = format!("acme:{:064x}\n", 1);
    let compiled = compile(&two_sets(&same, &same)).unwrap();
    assert_eq!(
        compiled.clashes(),
        [Clash::Caller {
            name: "acme".to_owned(),
            sets: vec!["blog".to_owned(), "shop".to_owned()],
        }]
    );
}

/// What three sets hold is said of each, in a list; a set refused holds nothing, so that
/// nothing of it is set aside elsewhere.
#[test]
fn what_three_sets_hold_is_said_of_each_and_a_refused_set_holds_nothing() {
    let sets: BTreeMap<String, String> = [
        ("a", format!("acme:{:064x}\nx:{:064x}\n", 1, 9)),
        ("b", format!("acme:{:064x}\n", 2)),
        ("c", format!("acme:{:064x}\n", 3)),
        ("d", format!("x:{:064x}\nnot a line\n", 4)),
    ]
    .into_iter()
    .map(|(name, text)| (name.to_owned(), text))
    .collect();
    let (mut errors, mut clashes) = (Vec::new(), Vec::new());
    let read = super::compile_api_keys(&sets, &mut errors, &mut clashes);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(passes(&read.by_name["a"], 9), Some("x"));
    assert_eq!(
        clashes.iter().map(ToString::to_string).collect::<Vec<_>>(),
        [
            "the caller `acme` is in the sets of API keys `a`, `b` and `c`: set aside in each, its keys refused"
        ]
    );
}

/// A user that two sets of users hold is set aside in both, and said, whether or not a
/// rule names both sets; the rest are served, and a set refused holds nobody (#771 Q3b).
#[test]
fn a_user_two_sets_hold_is_set_aside_in_both() {
    let mut config = with_users("shop");
    config
        .users
        .insert("staff".to_owned(), format!("ann:{HELLO}\ncat:{HELLO}\n"));
    config
        .users
        .insert("ops".to_owned(), format!("bob:{HELLO}\nnot a line\n"));
    let Err(errors) = compile(&config) else {
        panic!("compiled with a set that cannot be read");
    };
    assert_eq!(errors.len(), 1, "{errors:?}");
    config.users.remove("ops");
    let compiled = compile(&config).unwrap();
    let Some(CompiledMethod::Basic { users, .. }) = method(&compiled.rules_of(0)[0].auth) else {
        panic!("{:?}", compiled.rules_of(0)[0].auth);
    };
    assert_eq!(users.find("ann"), None);
    assert!(users.find("bob").is_some());
    assert_eq!(users.len(), 1);
    assert_eq!(
        compiled.clashes(),
        [Clash::User {
            name: "ann".to_owned(),
            sets: vec!["admins".to_owned(), "staff".to_owned()],
        }]
    );
    assert_eq!(
        compiled.clashes()[0].to_string(),
        "the user `ann` is in the sets of users `admins` and `staff`: set aside in both"
    );

    let sets: BTreeMap<String, String> = [
        ("admins", format!("ann:{HELLO}\n")),
        ("ops", format!("ann:{HELLO}\nnot a line\n")),
    ]
    .into_iter()
    .map(|(name, text)| (name.to_owned(), text))
    .collect();
    let (mut errors, mut clashes) = (Vec::new(), Vec::new());
    let read = super::compile_users(&sets, &mut errors, &mut clashes);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(clashes.is_empty(), "{clashes:?}");
    assert!(read.by_name["admins"].find("ann").is_some());
}

proptest! {
    /// Whatever sets of API keys hold, a key passes, as its caller, exactly where a naive
    /// reading of every line says: its set read, its caller's name in no other set read,
    /// and the key itself in no other set read under a caller not set aside.
    #[test]
    fn nothing_two_sets_hold_passes_and_everything_else_does(
        sets in proptest::collection::btree_map(
            "[a-c]",
            proptest::collection::vec(("[p-s]", 0_u32..6), 0..5),
            0..4,
        ),
    ) {
        let texts: BTreeMap<String, String> = sets
            .iter()
            .map(|(set, lines)| {
                let text = lines
                    .iter()
                    .map(|(caller, n)| format!("{caller}:{n:064x}\n"))
                    .collect();
                (set.clone(), text)
            })
            .collect();
        let (mut errors, mut clashes) = (Vec::new(), Vec::new());
        let read = super::compile_api_keys(&texts, &mut errors, &mut clashes);
        // A set is refused whole for a key under two names of its own.
        let read_ok = |lines: &Vec<(String, u32)>| {
            lines.iter().all(|(caller, n)| {
                lines.iter().all(|(other, m)| m != n || other == caller)
            })
        };
        let held: Vec<(&String, &Vec<(String, u32)>)> =
            sets.iter().filter(|(_, lines)| read_ok(lines)).collect();
        let in_sets = |caller: &str| {
            held.iter()
                .filter(|(_, lines)| lines.iter().any(|(other, _)| other == caller))
                .count()
        };
        let key_in_sets = |n: u32| {
            held.iter()
                .filter(|(_, lines)| {
                    lines.iter().any(|(caller, m)| *m == n && in_sets(caller) < 2)
                })
                .count()
        };
        for (set, lines) in &sets {
            for (caller, n) in lines {
                let expected = (read_ok(lines) && in_sets(caller) < 2 && key_in_sets(*n) < 2)
                    .then_some(caller.as_str());
                let found = read.by_name.get(set).and_then(|keys| passes(keys, *n));
                prop_assert_eq!(found, expected, "{} {}:{}", set, caller, n);
            }
        }
        prop_assert_eq!(errors.len(), sets.len() - held.len());

        // The control plane's setting aside says the same, and leaves a data plane nothing
        // to set aside and the same keys passing; a set refused is left as it was.
        let mut written = texts.clone();
        let said = super::set_aside_shared(&mut written, &mut BTreeMap::new());
        prop_assert_eq!(&said, &clashes);
        let (mut errors_again, mut clashes_again) = (Vec::new(), Vec::new());
        let again = super::compile_api_keys(&written, &mut errors_again, &mut clashes_again);
        prop_assert!(clashes_again.is_empty(), "{:?}", clashes_again);
        prop_assert_eq!(errors_again.len(), errors.len());
        for (set, lines) in &sets {
            if !read_ok(lines) {
                prop_assert_eq!(&written[set], &texts[set]);
            }
            for (caller, n) in lines {
                let before = read.by_name.get(set).and_then(|keys| passes(keys, *n));
                let after = again.by_name.get(set).and_then(|keys| passes(keys, *n));
                prop_assert_eq!(after, before, "{} {}:{}", set, caller, n);
            }
        }
    }
}

/// The control plane sets aside what two sets hold as a config's compiling would, writing
/// each set again as the data plane reads it: a line a key or a user held, comments, blank
/// lines and CRLF dropped, a hash's rounds stated unless SHA-crypt's own; a set that cannot
/// be read is left as it was.
#[test]
fn the_control_plane_sets_aside_what_two_sets_hold_and_writes_the_rest() {
    let named = |sets: &[(&str, String)]| -> BTreeMap<String, String> {
        sets.iter()
            .map(|(name, text)| ((*name).to_owned(), text.clone()))
            .collect()
    };
    let mut api_keys = named(&[
        (
            "shop",
            format!(
                "# callers\r\npartner:{:064x}\r\n\r\nacme:{:064x}\npartner:{:064X}\n",
                3, 1, 2
            ),
        ),
        ("blog", format!("acme:{:064x}\nother:{:064x}\n", 4, 5)),
        ("old", "not a line\n".to_owned()),
    ]);
    let a_thousand = format!("$6$rounds=1000$pepper${}", "a".repeat(86));
    let stated = format!("$5$rounds=5000$saltstring${}", &HELLO[14..]);
    let mut users = named(&[
        (
            "admins",
            format!("# admins\nann:{HELLO}\r\nbob:{a_thousand}\n"),
        ),
        ("staff", format!("ann:{HELLO}\ncat:{stated}")),
    ]);
    let clashes = super::set_aside_shared(&mut api_keys, &mut users);
    assert_eq!(
        clashes,
        [
            Clash::Caller {
                name: "acme".to_owned(),
                sets: vec!["blog".to_owned(), "shop".to_owned()],
            },
            Clash::User {
                name: "ann".to_owned(),
                sets: vec!["admins".to_owned(), "staff".to_owned()],
            },
        ]
    );
    assert_eq!(
        api_keys["shop"],
        format!("partner:{:064x}\npartner:{:064x}\n", 2, 3)
    );
    assert_eq!(api_keys["blog"], format!("other:{:064x}\n", 5));
    assert_eq!(api_keys["old"], "not a line\n", "left as it was");
    assert_eq!(users["admins"], format!("bob:{a_thousand}\n"));
    assert_eq!(
        users["staff"],
        format!("cat:{HELLO}\n"),
        "5,000 rounds unsaid"
    );
    let read = crate::CompiledUsers::parse(&users["staff"]).unwrap();
    let cat = read.find("cat").unwrap();
    assert_eq!(
        read.hash(cat),
        Some(&crate::PasswordHash::parse(&stated).unwrap()),
        "the same hash"
    );
}

/// A key's header is a field name in any case, never `Authorization`.
#[test]
fn a_keys_header_is_a_field_name_and_never_authorization() {
    for header in ["x-api-key", "X-Api-Key", "apikey"] {
        assert!(super::is_key_header(header), "{header}");
    }
    for header in ["Authorization", "authorization", "x api key", "", "x-ключ"] {
        assert!(!super::is_key_header(header), "{header}");
    }
}

/// A rule asks a client certificate alone, or beside one method, the two compiled side by
/// side; listing no names takes any certificate its port verified. Written and read back
/// the same.
#[test]
fn a_client_certificate_stands_alone_or_beside_one_method() {
    let issuers = format!("idp: {{ issuer: i, keys: {{ jwks: '{}' }} }}", jwks());
    let both = config(
        &issuers,
        "auth: { client_certificate: { names: [{ uri: 'spiffe://partners.example/acme/billing' }, { hostname: '*.acme.example' }, { uri_prefix: 'spiffe://partners.example/acme/' }] }, jwt: { issuers: [idp] } }",
    );
    let compiled = compile(&both).unwrap();
    let Some(auth) = &compiled.rules_of(0)[0].auth else {
        panic!("no auth");
    };
    let certificate = auth
        .client_certificate
        .as_ref()
        .expect("a certificate asked");
    assert_eq!(certificate.len(), 3);
    assert!(matches!(auth.method, Some(CompiledMethod::Jwt { .. })));
    assert!(auth.establishes(Method::Jwt));
    let written = serde_saphyr::to_string(&both).unwrap();
    let read: Config = serde_saphyr::from_str(&written).unwrap();
    assert_eq!(read, both, "{written}");

    let alone = compile(&config("", "auth: { client_certificate: {} }")).unwrap();
    let Some(auth) = &alone.rules_of(0)[0].auth else {
        panic!("no auth");
    };
    assert!(auth.method.is_none());
    assert!(
        auth.client_certificate
            .as_ref()
            .is_some_and(crate::CompiledClientCertificate::takes_any)
    );
    assert!(!auth.establishes(Method::Jwt));
    assert_eq!(auth.credential(), None);
}

/// The headers a config takes API keys in are known of a rule that cannot be served too, each
/// once, and are written as they are read; one that cannot be a header is a problem.
#[test]
fn a_rule_that_cannot_be_served_names_its_keys_header() {
    let auth = "auth: { invalid: broken, key_header: X-Shop-Key }";
    let read = config("", auth);
    let compiled = compile(&read).unwrap();
    assert_eq!(**compiled.key_headers(), ["x-shop-key"]);
    let written = serde_saphyr::to_string(&read).unwrap();
    assert_eq!(serde_saphyr::from_str::<Config>(&written).unwrap(), read);
    assert!(
        compile(&config("", "auth: { invalid: broken }"))
            .unwrap()
            .key_headers()
            .is_empty()
    );
    let odd = config("", "auth: { invalid: broken, key_header: 'x shop key' }");
    assert!(
        problems(&odd)
            .iter()
            .any(|(.., problem)| *problem == Problem::AuthKeyHeader("x shop key".to_owned()))
    );
}

/// `auth` asks something, at most one method, and `invalid` alone: refused as it is read.
#[test]
fn auth_says_at_most_one_method_and_invalid_alone() {
    let issuers = format!("idp: {{ issuer: i, keys: {{ jwks: '{}' }} }}", jwks());
    for (auth, said) in [
        ("auth: {}", "asks nothing"),
        (
            "auth: { jwt: { issuers: [idp] }, basic: { users: u, realm: r } }",
            "more than one of",
        ),
        (
            "auth: { client_certificate: {}, invalid: broken }",
            "stands alone",
        ),
        (
            "auth: { client_certificate: {}, key_header: x-shop-key }",
            "beside `invalid` alone",
        ),
    ] {
        let yaml = format!(
            r#"
listeners:
  web: {{ address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: shop
    listeners: [web]
    hostnames: [{{ name: shop.example.com, falls_through: false }}]
    rules:
      - matches: [{{ path: {{ prefix: /api }} }}]
        {auth}
        forward: {{ backends: [{{ upstream: u, weight: 1 }}] }}
upstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}
issuers: {{ {issuers} }}
"#
        );
        let error = serde_saphyr::from_str::<Config>(&yaml).expect_err(auth);
        assert!(error.to_string().contains(said), "{auth}: {error}");
    }
}

/// Names that cannot be listed are problems of the rule, each with its text and why; an
/// empty list and one too long likewise.
#[test]
fn client_certificate_names_that_cannot_be_listed_are_problems() {
    let refused = config(
        "",
        "auth: { client_certificate: { names: [{ hostname: 'UP.example' }, { uri_prefix: 'spiffe://td/acme' }, { uri: 'spiffe://td/ok' }] } }",
    );
    let found = problems(&refused);
    let said: Vec<&str> = found
        .iter()
        .filter_map(|(_, _, problem)| match problem {
            Problem::CertificateName { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        said,
        [
            "UP.example",
            "spiffe://td/acme",
            "UP.example",
            "spiffe://td/acme"
        ]
    );
    assert!(found.iter().all(|(_, rule, _)| rule.is_some()), "{found:?}");
    let empty = config("", "auth: { client_certificate: { names: [] } }");
    assert!(
        problems(&empty)
            .iter()
            .any(|(_, _, problem)| *problem == Problem::CertificateNamesEmpty)
    );
}

/// A limit keyed by `auth.certificate` is on the rules asking a client certificate, beside
/// a method or alone, and left off every other; beside a token, the token's limits too.
#[test]
fn a_limit_keyed_by_the_certificates_name_is_only_on_rules_asking_one() {
    let yaml = format!(
        r#"
listeners:
  web: {{ address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: shop
    listeners: [web]
    hostnames: [{{ name: shop.example.com, falls_through: false }}]
    rules:
      - matches: [{{ path: {{ prefix: /both }} }}]
        auth: {{ client_certificate: {{}}, jwt: {{ issuers: [idp] }} }}
        forward: {{ backends: [{{ upstream: u, weight: 1 }}] }}
      - matches: [{{ path: {{ prefix: /certificate }} }}]
        auth: {{ client_certificate: {{}} }}
        forward: {{ backends: [{{ upstream: u, weight: 1 }}] }}
      - matches: [{{ path: {{ prefix: /jwt }} }}]
        auth: {{ jwt: {{ issuers: [idp] }} }}
        forward: {{ backends: [{{ upstream: u, weight: 1 }}] }}
      - matches: [{{ path: {{ prefix: /open }} }}]
        forward: {{ backends: [{{ upstream: u, weight: 1 }}] }}
upstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}
issuers: {{ idp: {{ issuer: 'https://idp.example.com/', keys: {{ jwks: '{}' }} }} }}
rate_limiting: {{ mode: local }}
"#,
        jwks()
    );
    let mut config: Config = serde_saphyr::from_str(&yaml).unwrap();
    config.limits = Some(
        serde_saphyr::from_str(
            r#"
global: { rate_limits: [per-certificate, per-principal] }
limits:
  - { name: per-certificate, key: auth.certificate, model: { bucket: { rate: 100/s, burst: 1 } } }
  - { name: per-principal, key: auth.principal, model: { bucket: { rate: 100/s, burst: 2 } } }
"#,
        )
        .unwrap(),
    );
    let compiled = compile(&config).unwrap();
    assert_eq!(names(&compiled, 0), ["per-certificate", "per-principal"]);
    assert_eq!(names(&compiled, 1), ["per-certificate"]);
    assert_eq!(names(&compiled, 2), ["per-principal"]);
    assert!(names(&compiled, 3).is_empty());
    assert!(compiled.unplaced_limits().is_empty());
}

/// A config of one route whose rule `/api` says `auth`, beside the issuer `idp`, the
/// upstreams `u` and `authz`, and `datagrams` (UDP) and `proxied` (PROXY headers), neither
/// of which an HTTP request can go to.
fn external_config(auth: &str) -> Config {
    let yaml = format!(
        r#"
listeners:
  web: {{ address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: shop
    listeners: [web]
    hostnames: [{{ name: shop.example.com, falls_through: false }}]
    rules:
      - matches: [{{ path: {{ prefix: /api }} }}]
        {auth}
        forward: {{ backends: [{{ upstream: u, weight: 1 }}] }}
upstreams:
  u: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }}
  authz: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }}
  authz-grpc: {{ protocol: http2, load_balancer: p2c, endpoints: {{ listed: [] }} }}
  datagrams: {{ protocol: udp, load_balancer: p2c, endpoints: {{ listed: [] }} }}
  proxied: {{ proxy_protocol: v1, load_balancer: p2c, endpoints: {{ listed: [] }} }}
issuers: {{ idp: {{ issuer: 'https://idp.example.com/', keys: {{ jwks: '{}' }} }} }}
"#,
        jwks()
    );
    serde_saphyr::from_str(&yaml).unwrap_or_else(|error| panic!("{error}\n{yaml}"))
}

/// A rule asks an external service alone, or beside a client certificate and a method: the
/// service by its upstream, waited for 200 ms unless the rule says, its headers by name.
#[test]
fn a_rule_asks_an_external_service_alone_or_beside_the_rest_of_its_auth() {
    let alone = compile(&external_config(
        "auth: { external: { upstream: authz, protocol: http } }",
    ))
    .unwrap();
    let Some(auth) = &alone.rules_of(0)[0].auth else {
        panic!("no auth");
    };
    assert!(auth.method.is_none() && auth.client_certificate.is_none());
    let external = auth.external.as_deref().expect("a service asked");
    assert_eq!(alone.upstreams()[external.upstream.0].name, "authz");
    assert_eq!(external.timeout, crate::EXTERNAL_TIMEOUT);
    assert_eq!(external.timeout, std::time::Duration::from_millis(200));
    assert!(external.path.is_none());
    assert!(external.allowed_headers.is_empty() && external.allowed_response_headers.is_empty());
    assert_eq!(external.forward_body, 0, "no body sent unless said");
    assert!(auth.establishes(Method::External) && !auth.establishes(Method::Jwt));

    let beside = external_config(
        "auth: { client_certificate: {}, jwt: { issuers: [idp] }, external: { upstream: authz, protocol: http, timeout_ms: 1500, http: { path: /check, allowed_headers: [X-Tenant, cookie], allowed_response_headers: [Authorization, X-Account] } } }",
    );
    let compiled = compile(&beside).unwrap();
    let Some(auth) = &compiled.rules_of(0)[0].auth else {
        panic!("no auth");
    };
    assert!(auth.client_certificate.is_some());
    assert!(matches!(auth.method, Some(CompiledMethod::Jwt { .. })));
    let external = auth.external.as_deref().expect("a service asked");
    assert_eq!(external.timeout, std::time::Duration::from_millis(1500));
    assert_eq!(external.path.as_deref(), Some("/check"));
    assert_eq!(
        external.allowed_headers.as_ref(),
        [
            http::HeaderName::from_static("x-tenant"),
            http::header::COOKIE
        ]
    );
    assert_eq!(
        external.allowed_response_headers.as_ref(),
        [
            http::header::AUTHORIZATION,
            http::HeaderName::from_static("x-account")
        ]
    );
    for method in [Method::Certificate, Method::Jwt, Method::External] {
        assert!(auth.establishes(method), "{method:?}");
    }
    // Written and read back the same.
    let written = serde_saphyr::to_string(&beside).unwrap();
    let read: Config = serde_saphyr::from_str(&written).unwrap();
    assert_eq!(read, beside, "{written}");
}

/// A rule sends its service the request's body up to the most it says, 64 KiB at most; 0
/// sends none, as GEP-1494's `maxSize` of 0 does. Written and read back the same.
#[test]
fn an_external_check_is_sent_the_body_up_to_its_most() {
    let forward_body = |max_size: &str| {
        let config = external_config(&format!(
            "auth: {{ external: {{ upstream: authz, protocol: http, forward_body: {{ max_size: {max_size} }} }} }}"
        ));
        let written = serde_saphyr::to_string(&config).unwrap();
        let read: Config = serde_saphyr::from_str(&written).unwrap();
        assert_eq!(read, config, "{written}");
        let compiled = compile(&config).unwrap();
        let Some(auth) = &compiled.rules_of(0)[0].auth else {
            panic!("no auth");
        };
        auth.external
            .as_deref()
            .expect("a service asked")
            .forward_body
    };
    assert_eq!(forward_body("8192"), 8192);
    assert_eq!(forward_body("65536"), 64 * 1024);
    assert_eq!(forward_body("0"), 0);
    assert_eq!(crate::MOST_FORWARDED_BODY, 65_536);
}

/// A rule asks a service over gRPC, Envoy's protocol, of an upstream spoken to in HTTP/2:
/// sending it the headers listed, or all where none are, and written and read back the same.
#[test]
fn a_rule_asks_a_service_over_grpc() {
    let asked = |grpc: &str| {
        let config = external_config(&format!(
            "auth: {{ external: {{ upstream: authz-grpc, protocol: grpc{grpc} }} }}"
        ));
        let written = serde_saphyr::to_string(&config).unwrap();
        let read: Config = serde_saphyr::from_str(&written).unwrap();
        assert_eq!(read, config, "{written}");
        let compiled = compile(&config).unwrap();
        let Some(auth) = &compiled.rules_of(0)[0].auth else {
            panic!("no auth");
        };
        let external = auth.external.as_deref().expect("a service asked").clone();
        assert_eq!(compiled.upstreams()[external.upstream.0].name, "authz-grpc");
        assert_eq!(external.protocol, crate::ExternalProtocol::Grpc);
        assert!(external.allowed_response_headers.is_empty());
        external
    };
    assert!(asked("").allowed_headers.is_empty());
    let listed = asked(", grpc: { allowed_headers: [X-Tenant, authorization] }");
    assert_eq!(&*listed.allowed_headers, ["x-tenant", "authorization"]);
    let with_body = asked(", forward_body: { max_size: 1024 }, timeout_ms: 50");
    assert_eq!(with_body.forward_body, 1024);
    assert_eq!(with_body.timeout, std::time::Duration::from_millis(50));
}

/// A check asked over gRPC is refused an upstream not spoken to in HTTP/2, and either
/// protocol is refused the other's settings, which would say what is never done; its list
/// of headers is held to what the HTTP check's is.
#[test]
fn a_grpc_check_is_held_to_what_grpc_can_do() {
    let problems_of = |external: &str| {
        problems(&external_config(&format!(
            "auth: {{ external: {external} }}"
        )))
        .into_iter()
        .map(|(_, rule, problem)| (rule, problem))
        .collect::<Vec<_>>()
    };
    let at_rule = |problem| vec![(Some(0), problem)];
    assert_eq!(
        problems_of("{ upstream: authz, protocol: grpc }"),
        at_rule(Problem::AuthExternalGrpcNeedsHttp2("authz".into()))
    );
    // Refused as any HTTP route's upstream is first.
    assert_eq!(
        problems_of("{ upstream: datagrams, protocol: grpc }"),
        at_rule(Problem::UdpUpstream("datagrams".into()))
    );
    assert_eq!(
        problems_of("{ upstream: authz-grpc, protocol: grpc, http: { path: /auth } }"),
        at_rule(Problem::AuthExternalOtherProtocol {
            given: "http",
            asked: "grpc"
        })
    );
    assert_eq!(
        problems_of("{ upstream: authz, protocol: http, grpc: { allowed_headers: [x-a] } }"),
        at_rule(Problem::AuthExternalOtherProtocol {
            given: "grpc",
            asked: "http"
        })
    );
    assert_eq!(
        problems_of(
            "{ upstream: authz-grpc, protocol: grpc, grpc: { allowed_headers: ['x y', host, x-a, X-A] } }"
        ),
        vec![
            (
                Some(0),
                Problem::AuthExternalHeader {
                    list: "grpc.allowed_headers",
                    name: "x y".into()
                }
            ),
            (
                Some(0),
                Problem::AuthExternalHeaderReserved {
                    list: "grpc.allowed_headers",
                    name: "host".into()
                }
            ),
            (
                Some(0),
                Problem::AuthExternalHeaderTwice {
                    list: "grpc.allowed_headers",
                    name: "X-A".into()
                }
            ),
        ]
    );
    let many = (0..65)
        .map(|n| format!("x-h{n}"))
        .collect::<Vec<_>>()
        .join(", ");
    assert_eq!(
        problems_of(&format!(
            "{{ upstream: authz-grpc, protocol: grpc, grpc: {{ allowed_headers: [{many}] }} }}"
        )),
        at_rule(Problem::AuthExternalHeadersTooMany {
            list: "grpc.allowed_headers",
            count: 65
        })
    );
}

/// An external check that cannot be served is refused, each problem with what it is: an
/// upstream there is not, or one no HTTP request can go to; a timeout of nothing; more of
/// the body than may be held; a path that is no prefix; headers that are no headers, the
/// gateway's own, named twice or too many.
#[test]
fn external_auth_that_cannot_be_served_is_refused() {
    let problems_of = |external: &str| {
        problems(&external_config(&format!(
            "auth: {{ external: {external} }}"
        )))
        .into_iter()
        .map(|(_, rule, problem)| (rule, problem))
        .collect::<Vec<_>>()
    };
    let at_rule = |problem| vec![(Some(0), problem)];
    assert_eq!(
        problems_of("{ upstream: nowhere, protocol: http }"),
        at_rule(Problem::UnknownUpstream("nowhere".into()))
    );
    assert_eq!(
        problems_of("{ upstream: datagrams, protocol: http }"),
        at_rule(Problem::UdpUpstream("datagrams".into()))
    );
    assert_eq!(
        problems_of("{ upstream: proxied, protocol: http }"),
        at_rule(Problem::ProxyProtocolToHttp("proxied".into()))
    );
    assert_eq!(
        problems_of("{ upstream: authz, protocol: http, timeout_ms: 0 }"),
        at_rule(Problem::AuthExternalTimeout)
    );
    assert_eq!(
        problems_of("{ upstream: authz, protocol: http, forward_body: { max_size: 65537 } }"),
        at_rule(Problem::AuthExternalBodyTooLarge(65_537))
    );
    // A size of less than nothing is no size at all: refused as the file is read.
    assert!(serde_saphyr::from_str::<crate::ForwardBody>("max_size: -1").is_err());
    assert!(serde_saphyr::from_str::<crate::ForwardBody>("max_size: 1").is_ok());
    for path in ["check", "/check/", "/", "/a b", "/%zz", "/a?b"] {
        assert_eq!(
            problems_of(&format!(
                "{{ upstream: authz, protocol: http, http: {{ path: '{path}' }} }}"
            )),
            at_rule(Problem::AuthExternalPath(path.into())),
            "{path}"
        );
    }
    assert_eq!(
        problems_of(
            "{ upstream: authz, protocol: http, http: { allowed_headers: ['x y', content-length, X-Tenant, x-tenant], allowed_response_headers: [host, X-Request-ID, transfer-encoding] } }"
        ),
        vec![
            (
                Some(0),
                Problem::AuthExternalHeader {
                    list: "http.allowed_headers",
                    name: "x y".into()
                }
            ),
            (
                Some(0),
                Problem::AuthExternalHeaderReserved {
                    list: "http.allowed_headers",
                    name: "content-length".into()
                }
            ),
            (
                Some(0),
                Problem::AuthExternalHeaderTwice {
                    list: "http.allowed_headers",
                    name: "x-tenant".into()
                }
            ),
            (
                Some(0),
                Problem::AuthExternalHeaderReserved {
                    list: "http.allowed_response_headers",
                    name: "host".into()
                }
            ),
            (
                Some(0),
                Problem::AuthExternalHeaderReserved {
                    list: "http.allowed_response_headers",
                    name: "X-Request-ID".into()
                }
            ),
            (
                Some(0),
                Problem::AuthExternalHeaderReserved {
                    list: "http.allowed_response_headers",
                    name: "transfer-encoding".into()
                }
            ),
        ]
    );
    let many = (0..65)
        .map(|n| format!("x-h{n}"))
        .collect::<Vec<_>>()
        .join(", ");
    assert_eq!(
        problems_of(&format!(
            "{{ upstream: authz, protocol: http, http: {{ allowed_response_headers: [{many}] }} }}"
        )),
        at_rule(Problem::AuthExternalHeadersTooMany {
            list: "http.allowed_response_headers",
            count: 65
        })
    );
}

/// `external` may stand beside anything but `invalid`, and `invalid` beside nothing.
#[test]
fn external_never_stands_beside_invalid() {
    let yaml = |auth: &str| {
        format!(
            r#"
listeners:
  web: {{ address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: shop
    listeners: [web]
    hostnames: [{{ name: shop.example.com, falls_through: false }}]
    rules:
      - matches: [{{ path: {{ prefix: /api }} }}]
        {auth}
        forward: {{ backends: [{{ upstream: u, weight: 1 }}] }}
upstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}
"#
        )
    };
    let refused = yaml("auth: { external: { upstream: u, protocol: http }, invalid: broken }");
    let error = serde_saphyr::from_str::<Config>(&refused).expect_err("refused");
    assert!(error.to_string().contains("stands alone"), "{error}");
    let unknown = yaml("auth: { external: { upstream: u, protocol: ldap } }");
    assert!(serde_saphyr::from_str::<Config>(&unknown).is_err());
}

/// A path's prefix starts with `/`, does not end with one, and holds what GEP-1494 lets a
/// path hold, escapes included; never more than 1,024 bytes.
#[test]
fn an_external_paths_prefix_is_a_path() {
    for path in [
        "/a",
        "/auth/check",
        "/a%2Fb",
        "/v1:check",
        "/~x/@y/!$&'()*+,;=",
    ] {
        assert!(crate::is_external_path(path), "{path}");
    }
    let longest = format!("/{}", "a".repeat(crate::LONGEST_EXTERNAL_PATH - 1));
    assert!(crate::is_external_path(&longest));
    for path in [
        "",
        "/",
        "a",
        "/a/",
        "/a b",
        "/a%",
        "/a%2",
        "/a%2g",
        "/a?q",
        "/a#f",
        "/é",
        &format!("{longest}a"),
    ] {
        assert!(!crate::is_external_path(path), "{path}");
    }
}

/// A limit keyed by what the service's allow gave is on the rules that ask one, and the
/// names it reads are what such a rule keeps of the allow, each once.
#[test]
fn a_limit_keyed_by_what_the_allow_gave_is_only_on_rules_asking_a_service() {
    let yaml = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: shop
    listeners: [web]
    hostnames: [{ name: shop.example.com, falls_through: false }]
    rules:
      - matches: [{ path: { prefix: /external } }]
        auth: { external: { upstream: authz, protocol: http, http: { allowed_response_headers: [x-account, x-tier] } } }
        forward: { backends: [{ upstream: u, weight: 1 }] }
      - matches: [{ path: { prefix: /open } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
upstreams:
  u: { load_balancer: p2c, endpoints: { listed: [] } }
  authz: { load_balancer: p2c, endpoints: { listed: [] } }
rate_limiting: { mode: local }
"#;
    let mut config: Config = serde_saphyr::from_str(yaml).unwrap();
    config.limits = Some(
        serde_saphyr::from_str(
            r#"
global: { rate_limits: [per-account, per-account-again, per-client] }
limits:
  - { name: per-account, key: 'auth.external["x-account"]', model: { bucket: { rate: 100/s, burst: 1 } } }
  - { name: per-account-again, key: 'auth.external["x-account"]', model: { bucket: { rate: 50/s, burst: 2 } } }
  - { name: per-client, key: client, model: { bucket: { rate: 100/s, burst: 3 } } }
"#,
        )
        .unwrap(),
    );
    let compiled = compile(&config).unwrap();
    assert_eq!(
        names(&compiled, 0),
        ["per-account", "per-account-again", "per-client"]
    );
    assert_eq!(names(&compiled, 1), ["per-client"]);
    let external = compiled.rules_of(0)[0]
        .auth
        .as_ref()
        .and_then(|auth| auth.external.as_deref())
        .expect("a service asked");
    assert_eq!(external.read.as_ref(), [Box::<str>::from("x-account")]);
    assert!(compiled.unplaced_limits().is_empty());
}
