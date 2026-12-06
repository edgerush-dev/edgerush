use crate::{CompiledAuth, Config, ConfigError, Object, Problem, compile};
use edgerush_jwt::KeySetError;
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
        let Some(CompiledAuth::Jwt {
            issuers: trusted,
            forward_token,
        }) = &rule.auth
        else {
            panic!("rule {at}: {:?}", rule.auth);
        };
        assert!(!forward_token, "left out, the token is taken off");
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
        forwarding.rules_of(0)[0].auth,
        Some(CompiledAuth::Jwt {
            forward_token: true,
            ..
        })
    ));
    let invalid = compile(&config(
        "",
        r#"auth: { invalid: "AuthPolicy shop/api: no host allowed" }"#,
    ))
    .unwrap();
    let Some(CompiledAuth::Invalid(why)) = &invalid.rules_of(0)[0].auth else {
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
