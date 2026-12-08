//! The rate limits route rules are under, in local mode (06 §4): each process on what it
//! sees, no service; and with rate limiting off, none enforced.

use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

/// `config` with its first route's first rule under ten requests an hour for each client,
/// a burst of ten, enforced as `section` says, or not at all if there is none.
fn limited_in(mut config: Config, section: Option<edgerush_config::RateLimiting>) -> Config {
    config.routes[0].rules[0].rate_limits = vec!["per-client".to_owned()];
    config.limits = Some(
        serde_saphyr::from_str(
            "limits:\n  - { name: per-client, key: client, model: { bucket: { rate: 10/h, burst: 10 } } }\n",
        )
        .unwrap(),
    );
    config.rate_limiting = section;
    config
}

fn local_mode() -> Option<edgerush_config::RateLimiting> {
    Some(edgerush_config::RateLimiting {
        mode: edgerush_config::RateLimitMode::Local,
        max_key_bytes: None,
        synchronous: None,
        experimental_header_keys: None,
        service: None,
    })
}

/// A refusal says why at its decision, and its answer goes by that: the key swept away
/// before the 429 is made — evicted here, past a one-byte cap — still leaves it counted
/// under its limit, with `Retry-After` and `RateLimit` (GitHub issue #80).
#[tokio::test]
async fn a_refusal_keeps_its_reason_once_its_key_is_evicted() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut config = limited_in(
                everything_config("127.0.0.1:9".parse().unwrap()),
                local_mode(),
            );
            config.limits = Some(
                serde_saphyr::from_str(
                    "limits:
  - { name: per-client, key: client, model: { bucket: { rate: 1/h, burst: 1 } } }
",
                )
                .unwrap(),
            );
            let compiled = compile(&config).unwrap();
            let rule = &compiled.rules_of(0)[0];
            let process = crate::ratelimit::local::Process::unswept(1);
            let limiter = crate::ratelimit::local::LocalLimiter::new(Arc::clone(&process), 0);
            let client = crate::forwarding::Requester {
                address: "203.0.113.7".parse().unwrap(),
                peer: None,
            };
            assert!(matches!(
                limiter.decide_all(&rule.limits, 1, client),
                crate::ratelimit::Limited::Admit
            ));
            let crate::ratelimit::Limited::Refuse(Some(said)) =
                limiter.decide_all(&rule.limits, 1, client)
            else {
                panic!("refused, saying why");
            };
            process.sweep_once();
            assert_eq!(process.usage().keys, 0, "the key is gone");
            let refusal = said.of(&rule.limits);
            assert_eq!(refusal.by, 1, "counted under the limit that refused it");
            let (limit, wait) = refusal.longest.expect("the 429 names its limit");
            assert_eq!(limit.name, "per-client");
            assert!(wait > Duration::from_secs(3_590), "{wait:?}");
        })
        .await;
}

/// A data plane for `config` on `workers`, its rate limits started as the binary starts
/// them.
fn started(config: &Config, workers: NonZeroUsize) -> Proxy {
    let proxy = Proxy::new(compile(config).unwrap(), workers).unwrap();
    proxy.start_rate_limits(|| {}).unwrap();
    proxy
}

/// `count` requests over HTTP/2, alternating between the workers that `sends` reach: each
/// one's status, and the headers of every refusal.
async fn send_round(
    sends: &mut Vec<::h2::client::SendRequest<Bytes>>,
    count: usize,
) -> (Vec<u16>, Vec<http::HeaderMap>) {
    let mut statuses = Vec::new();
    let mut refusals = Vec::new();
    for _ in 0..count {
        let send = sends.remove(0);
        let mut send = within(send.ready()).await.unwrap();
        let request = Request::get("http://example.test/")
            .version(Version::HTTP_2)
            .body(())
            .unwrap();
        let (response, _) = send.send_request(request, true).unwrap();
        let response = within(response).await.unwrap();
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            refusals.push(response.headers().clone());
        }
        statuses.push(response.status().as_u16());
        sends.push(send);
    }
    (statuses, refusals)
}

/// `workers` workers of a data plane for `config`, each serving a connection of its own:
/// the data plane, and a client's connection to each.
async fn serving_workers(
    config: &Config,
    workers: usize,
) -> (Arc<Proxy>, Vec<::h2::client::SendRequest<Bytes>>) {
    let proxy = Arc::new(started(config, NonZeroUsize::new(workers).unwrap()));
    let limits = H1Limits {
        sweep: Duration::from_millis(20),
        ..H1Limits::default()
    };
    let mut sends = Vec::new();
    for position in 0..u16::try_from(workers).unwrap() {
        let worker = Worker::made(Arc::clone(&proxy), limits, SHORT, position, None);
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front = socket.local_addr().unwrap();
        let _maintained = tokio::task::spawn_local(Rc::clone(&worker).maintain());
        let _serving = tokio::task::spawn_local(Rc::clone(&worker).serve(0, socket));
        sends.push(h2_library_client(front, &::h2::client::Builder::new()).await);
    }
    (proxy, sends)
}

/// Under ten an hour, a client is told to come back in six minutes, or a second more, and
/// the `RateLimit` field says the same.
fn comes_back(headers: &http::HeaderMap) {
    let after = headers["retry-after"].to_str().unwrap();
    assert!(after == "360" || after == "361", "retry-after {after}");
    assert_eq!(
        headers["ratelimit"],
        format!(r#""per-client";r=0;t={after}"#).as_str()
    );
}

/// Two workers of one process share a client's bucket in local mode: a client with a
/// connection to each is held to the one bucket of ten, refusals say when to come back,
/// and the process's one key is counted once.
#[tokio::test]
async fn local_mode_holds_a_client_to_one_bucket_across_workers() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            let config = limited_in(everything_config(upstream), local_mode());
            let (proxy, mut sends) = serving_workers(&config, 2).await;
            let (statuses, refusals) = send_round(&mut sends, 16).await;
            let admitted = statuses.iter().filter(|s| **s == 200).count();
            assert_eq!((admitted, refusals.len()), (10, 6), "{statuses:?}");
            refusals.iter().for_each(comes_back);
            let deadline = Instant::now() + Duration::from_secs(5);
            let scrape = loop {
                let scrape = proxy.metrics();
                if scrape.contains("edgerush_rate_limit_keys 1\n") || Instant::now() > deadline {
                    break scrape;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            };
            assert!(scrape.contains("edgerush_rate_limit_keys 1\n"), "{scrape}");
            assert!(
                scrape.contains(
                    r#"edgerush_rate_limit_decisions_total{limit="per-client",outcome="refused"} 6"#
                ),
                "{scrape}"
            );
        })
        .await;
}

/// Two workers of one process share a client's fixed window too: ten a day, the rest
/// refused until the window ends, which `Retry-After` and `RateLimit` say alike. Where in
/// the day it ends is the key's offset's, within a day of now.
#[tokio::test]
async fn local_mode_holds_a_client_to_one_fixed_window_across_workers() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            let mut config = limited_in(everything_config(upstream), local_mode());
            config.limits = Some(
                serde_saphyr::from_str(
                    "limits:\n  - { name: per-client, key: client, model: { fixed_window: { limit: 10, window: 1d } } }\n",
                )
                .unwrap(),
            );
            let (_proxy, mut sends) = serving_workers(&config, 2).await;
            let (statuses, refusals) = send_round(&mut sends, 16).await;
            let admitted = statuses.iter().filter(|s| **s == 200).count();
            assert_eq!((admitted, refusals.len()), (10, 6), "{statuses:?}");
            for headers in &refusals {
                let after = headers["retry-after"].to_str().unwrap();
                let seconds: u64 = after.parse().unwrap();
                assert!((1..=86_400).contains(&seconds), "retry-after {after}");
                assert_eq!(
                    headers["ratelimit"],
                    format!(r#""per-client";r=0;t={after}"#).as_str()
                );
            }
        })
        .await;
}

/// And a rolling window: ten an hour, counted in 60 slots, the rest refused until the
/// oldest admission's slot has left the window — up to a slot, a minute, early — which
/// `Retry-After` and `RateLimit` say alike.
#[tokio::test]
async fn local_mode_holds_a_client_to_one_rolling_window_across_workers() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            let mut config = limited_in(everything_config(upstream), local_mode());
            config.limits = Some(serde_saphyr::from_str("limits:\n  - { name: per-client, key: client, model: { rolling_window: { limit: 10, window: 1h, slots: 60 } } }\n").unwrap());
            let (_proxy, mut sends) = serving_workers(&config, 2).await;
            let (statuses, refusals) = send_round(&mut sends, 16).await;
            let admitted = statuses.iter().filter(|s| **s == 200).count();
            assert_eq!((admitted, refusals.len()), (10, 6), "{statuses:?}");
            for headers in &refusals {
                let after = headers["retry-after"].to_str().unwrap();
                let seconds: u64 = after.parse().unwrap();
                assert!((3_540..=3_600).contains(&seconds), "retry-after {after}");
                assert_eq!(
                    headers["ratelimit"],
                    format!(r#""per-client";r=0;t={after}"#).as_str()
                );
            }
        })
        .await;
}

/// With rate limiting off — its section left out, or its mode `off` — a rule's limits are
/// checked but none is enforced: every request goes on, and no limit is counted.
#[tokio::test]
async fn with_rate_limiting_off_every_request_goes_on() {
    let off = Some(edgerush_config::RateLimiting {
        mode: edgerush_config::RateLimitMode::Off,
        max_key_bytes: None,
        synchronous: None,
        experimental_header_keys: None,
        service: None,
    });
    for section in [None, off] {
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let (upstream, _) = counting_upstream().await;
                let config = limited_in(everything_config(upstream), section.clone());
                let (proxy, mut sends) = serving_workers(&config, 1).await;
                let (statuses, _) = send_round(&mut sends, 15).await;
                assert!(statuses.iter().all(|s| *s == 200), "{statuses:?}");
                assert!(!proxy.metrics().contains("edgerush_rate_limit"));
            })
            .await;
    }
}

/// A reload that stays in local mode keeps the keys, its cap changed or not: a client that
/// spent its bucket is still refused after it.
#[tokio::test]
async fn a_reload_in_local_mode_keeps_the_keys() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            let config = limited_in(everything_config(upstream), local_mode());
            let (proxy, mut sends) = serving_workers(&config, 1).await;
            let (statuses, _) = send_round(&mut sends, 10).await;
            assert!(statuses.iter().all(|s| *s == 200), "{statuses:?}");
            let mut bigger = config.clone();
            if let Some(limiting) = &mut bigger.rate_limiting {
                limiting.max_key_bytes = Some(1 << 30);
            }
            proxy.reload(compile(&bigger).unwrap()).unwrap();
            let (statuses, _) = send_round(&mut sends, 1).await;
            assert_eq!(statuses, [429]);
        })
        .await;
}

/// What a reload in local mode does to a client's spent limit, by what it changed (06 §2,
/// #690): its numbers changed carry over what the client used, its model, condition or name
/// changed starts it afresh ([`reloads`]).
#[tokio::test]
async fn a_reload_in_local_mode_carries_a_limits_count() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            for Reload {
                what,
                before,
                steps,
            } in reloads(true)
            {
                let mut config = limited_in(everything_config(upstream), local_mode());
                under(&mut config, before);
                let (proxy, mut sends) = serving_workers(&config, 1).await;
                let (statuses, _) = send_round(&mut sends, 11).await;
                assert_eq!(statuses[..10], [200; 10], "{what}: {statuses:?}");
                assert_eq!(statuses[10], 429, "{what}: {statuses:?}");
                let mut reloaded = config.clone();
                for (step, (change, after)) in steps.into_iter().enumerate() {
                    change(&mut reloaded);
                    proxy.reload(compile(&reloaded).unwrap()).unwrap();
                    let (statuses, _) = send_round(&mut sends, 1).await;
                    assert_eq!(
                        statuses,
                        [after],
                        "after a reload that changed {what}, {step}"
                    );
                }
            }
        })
        .await;
}

/// A limit with no key in local mode refuses as it says, before a client's own limit
/// ([`keyless`]).
#[tokio::test]
async fn a_limit_with_no_key_refuses_as_it_says_in_local_mode() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            for case in keyless() {
                let mut config = limited_in(everything_config(upstream), local_mode());
                under_keyless(&mut config, &case);
                let (_proxy, mut sends) = serving_workers(&config, 1).await;
                held_as(sends.remove(0), &case, false).await;
            }
        })
        .await;
}

/// A data plane never has its keys hold more than the cap it started with, beside which its
/// memory was shared out (06 §8): a reload asking for more is held to it, and says so; one
/// asking for less is taken at once. A cap left out is the data plane's own.
#[test]
fn a_reload_never_raises_the_keys_cap_past_the_start() {
    const MIB: u64 = 1024 * 1024;
    let with_cap = |max_key_bytes: Option<u64>| {
        let mut section = local_mode();
        if let Some(limiting) = &mut section {
            limiting.max_key_bytes = max_key_bytes;
        }
        compile(&limited_in(
            everything_config(([127, 0, 0, 1], 9).into()),
            section,
        ))
        .unwrap()
    };
    let cap_shown = |proxy: &Proxy| {
        let scrape = proxy.metrics();
        scrape
            .lines()
            .find_map(|line| line.strip_prefix("edgerush_rate_limit_max_key_bytes "))
            .map(|bytes| bytes.parse::<u64>().unwrap())
    };
    let key_cap = crate::KeyCap {
        default: MIB,
        most: 2 * MIB,
    };
    let proxy = Proxy::with_key_cap(with_cap(None), NonZeroUsize::MIN, key_cap).unwrap();
    proxy.start_rate_limits(|| {}).unwrap();
    assert_eq!(
        cap_shown(&proxy),
        Some(MIB),
        "left out, the data plane's own"
    );
    let more = with_cap(Some(4 * MIB));
    assert_eq!(proxy.key_cap_held_back(&more), Some((4 * MIB, 2 * MIB)));
    proxy.reload(more).unwrap();
    assert_eq!(cap_shown(&proxy), Some(2 * MIB), "held to the start's");
    let less = with_cap(Some(MIB / 2));
    assert_eq!(proxy.key_cap_held_back(&less), None);
    proxy.reload(less).unwrap();
    assert_eq!(cap_shown(&proxy), Some(MIB / 2), "lower, at once");
    // Started keeping no keys, it set nothing aside: its keys hold next to nothing.
    let off = crate::KeyCap {
        default: MIB,
        most: 0,
    };
    assert_eq!(off.of(None), 1);
    assert_eq!(off.held_back(Some(MIB)), Some(MIB));
}

/// `config` with its first route's first rule under `limits` (each `name: key` with ten an
/// hour and a bucket of `burst`), in local mode with header keys allowed.
fn keyed_by(mut config: Config, limits: &[(&str, &str, u64)]) -> Config {
    config.routes[0].rules[0].rate_limits = limits
        .iter()
        .map(|(name, _, _)| (*name).to_owned())
        .collect();
    let written: String = limits
        .iter()
        .map(|(name, key, burst)| {
            format!("  - {{ name: {name}, key: '{key}', model: {{ bucket: {{ rate: 10/h, burst: {burst} }} }} }}\n")
        })
        .collect();
    config.limits = Some(serde_saphyr::from_str(&format!("limits:\n{written}")).unwrap());
    config.rate_limiting = Some(edgerush_config::RateLimiting {
        mode: edgerush_config::RateLimitMode::Local,
        max_key_bytes: None,
        service: None,
        synchronous: None,
        experimental_header_keys: Some(true),
    });
    config
}

/// One request over `send`, with `x-api-key: key` if there is one: its status, and the
/// limit its `RateLimit` field names if it was refused.
async fn as_key(
    send: ::h2::client::SendRequest<Bytes>,
    key: Option<&str>,
) -> (::h2::client::SendRequest<Bytes>, u16, Option<String>) {
    let mut send = within(send.ready()).await.unwrap();
    let mut request = Request::get("http://example.test/").version(Version::HTTP_2);
    if let Some(key) = key {
        request = request.header("x-api-key", key);
    }
    let (response, _) = send.send_request(request.body(()).unwrap(), true).unwrap();
    let response = within(response).await.unwrap();
    let named = response.headers().get("ratelimit").map(|field| {
        field
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned()
    });
    (send, response.status().as_u16(), named)
}

/// A limit keyed by a header counts each value apart, the same client sending them all: two
/// keys each held to their bucket of two, and a request without the header let through.
#[tokio::test]
async fn a_limit_keyed_by_a_header_counts_each_value_apart() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            let config = keyed_by(
                everything_config(upstream),
                &[("per-key", r#"headers["x-api-key"]"#, 2)],
            );
            let (_proxy, mut sends) = serving_workers(&config, 1).await;
            let mut send = sends.remove(0);
            let mut statuses = Vec::new();
            for key in [
                Some("a"),
                Some("a"),
                Some("a"),
                Some("b"),
                Some("b"),
                None,
                None,
                None,
            ] {
                let (next, status, _) = as_key(send, key).await;
                send = next;
                statuses.push(status);
            }
            assert_eq!(statuses, [200, 200, 429, 200, 200, 200, 200, 200]);
        })
        .await;
}

/// A request under a limit by client and one by header is decided under both at once: the
/// client's bucket runs out across keys, and its refusal names the limit that refused.
#[tokio::test]
async fn limits_by_client_and_by_header_decide_a_request_together() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            let config = keyed_by(
                everything_config(upstream),
                &[
                    ("per-client", "client", 3),
                    ("per-key", r#"headers["x-api-key"]"#, 2),
                ],
            );
            let (_proxy, mut sends) = serving_workers(&config, 1).await;
            let mut send = sends.remove(0);
            let mut seen = Vec::new();
            for key in ["a", "a", "a", "b", "b"] {
                let (next, status, named) = as_key(send, Some(key)).await;
                send = next;
                seen.push((status, named));
            }
            let quoted = |name: &str| Some(format!(r#""{name}""#));
            assert_eq!(
                seen,
                [
                    (200, None),
                    (200, None),
                    // Its own key spent, the client's bucket still has one.
                    (429, quoted("per-key")),
                    (200, None),
                    // The client's three spent: refused by it, though `b` has one left.
                    (429, quoted("per-client")),
                ]
            );
        })
        .await;
}

/// A data plane whose `/orders` takes `idp`'s tokens, its keys `issuing`'s, and whose
/// `/open` asks for none, both under the data plane's limits of two an hour for each
/// principal and three for each tenant, enforced in local mode, and a dry run by a claim
/// no token states.
fn under_principal_limits(upstream: SocketAddr, issuing: &crate::jwt::testing::Issuing) -> Config {
    let yaml = format!(
        r#"
listeners:
  web: {{ address: "127.0.0.1:0", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: api
    listeners: [web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules:
      - matches: [{{ path: {{ prefix: /orders }} }}]
        auth: {{ jwt: {{ issuers: [idp] }} }}
        forward: {{ backends: [{{ upstream: up, weight: 1 }}] }}
      - matches: [{{ path: {{ prefix: /open }} }}]
        forward: {{ backends: [{{ upstream: up, weight: 1 }}] }}
upstreams:
  up: {{ load_balancer: p2c, endpoints: {{ listed: ["{upstream}"] }} }}
issuers:
  idp: {{ issuer: "https://idp.example.com/", keys: {{ jwks: '{}' }} }}
"#,
        issuing.jwks()
    );
    let mut config: Config = serde_saphyr::from_str(&yaml).unwrap();
    config.limits = Some(
        serde_saphyr::from_str(
            r#"global: { rate_limits: [per-principal, per-tenant, per-plan] }
limits:
  - { name: per-principal, key: auth.principal, model: { bucket: { rate: 2/h, burst: 2 } } }
  - { name: per-tenant, key: 'auth.claims["tenant"]', model: { bucket: { rate: 3/h, burst: 3 } } }
  - { name: per-plan, key: 'auth.claims["plan"]', dry_run: true, model: { bucket: { rate: 1/h, burst: 1 } } }
"#,
        )
        .unwrap(),
    );
    config.rate_limiting = local_mode();
    config
}

/// Limits keyed by a token's principal and by a claim count each caller by what its token
/// established, whatever comes after the token is taken off; a token without the claim a
/// limit reads passes it uncounted; a rule that asks for no token is under neither.
#[tokio::test]
async fn limits_keyed_by_a_tokens_principal_and_claims_count_each_caller() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let issuing = crate::jwt::testing::Issuing::new("k1");
            let (upstream, _) = counting_upstream().await;
            let config = under_principal_limits(upstream, &issuing);
            let proxy = Arc::new(started(&config, NonZeroUsize::MIN));
            let limits = H1Limits {
                sweep: Duration::from_millis(20),
                ..H1Limits::default()
            };
            let worker = Worker::made(Arc::clone(&proxy), limits, SHORT, 0, None);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _maintained = tokio::task::spawn_local(Rc::clone(&worker).maintain());
            let _serving = tokio::task::spawn_local(Rc::clone(&worker).serve(0, socket));
            let exp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 600;
            let token = |more: &str| {
                issuing.token(&format!(
                    r#"{{"iss":"https://idp.example.com/","exp":{exp}{more}}}"#
                ))
            };
            let ann = token(r#","sub":"ann","tenant":"acme""#);
            let bob = token(r#","sub":"bob","tenant":"acme""#);
            let nobody = token(r#","tenant":"solo""#);
            let get = |path: &str, token: &str| {
                let bearer = if token.is_empty() {
                    String::new()
                } else {
                    format!("authorization: Bearer {token}\r\n")
                };
                format!(
                    "GET {path} HTTP/1.1\r\nhost: api.example.com\r\nconnection: close\r\n{bearer}\r\n"
                )
                .into_bytes()
            };
            let status = |answer: &str| answer[9..12].to_owned();
            let refused_by = |answer: &str, limit: &str| {
                answer.starts_with("HTTP/1.1 429 ")
                    && answer.contains(&format!("\r\nratelimit: \"{limit}\";r=0;"))
            };
            // Ann's two, then her own bucket is empty.
            for _ in 0..2 {
                let answer = h1_answer(front, &get("/orders", &ann)).await;
                assert_eq!(status(&answer), "200", "{answer}");
            }
            let answer = h1_answer(front, &get("/orders", &ann)).await;
            assert!(refused_by(&answer, "per-principal"), "{answer}");
            // Bob is another principal, of the same tenant: the tenant's third, then none.
            let answer = h1_answer(front, &get("/orders", &bob)).await;
            assert_eq!(status(&answer), "200", "{answer}");
            let answer = h1_answer(front, &get("/orders", &bob)).await;
            assert!(refused_by(&answer, "per-tenant"), "{answer}");
            // No subject: no principal to count, its tenant counted alone.
            for _ in 0..3 {
                let answer = h1_answer(front, &get("/orders", &nobody)).await;
                assert_eq!(status(&answer), "200", "{answer}");
            }
            let answer = h1_answer(front, &get("/orders", &nobody)).await;
            assert!(refused_by(&answer, "per-tenant"), "{answer}");
            // A rule that asks for no token is under neither limit, token or none.
            for token in ["", ann.as_str(), ann.as_str(), ann.as_str()] {
                let answer = h1_answer(front, &get("/open", token)).await;
                assert_eq!(status(&answer), "200", "{answer}");
            }
            // A limit counts what it admitted and refused by its key, and what it had no key
            // for apart, whatever the other limit made of it (06 §2).
            let scrape = proxy.metrics();
            for (limit, outcome, count) in [
                ("per-principal", "admitted", 3),
                ("per-principal", "refused", 1),
                ("per-principal", "unkeyed", 4),
                ("per-tenant", "admitted", 6),
                ("per-tenant", "refused", 2),
                ("per-tenant", "unkeyed", 0),
                // Decided for those the others admitted, none with a plan.
                ("per-plan", "admitted", 0),
                ("per-plan", "unkeyed", 6),
            ] {
                let line = format!(
                    "edgerush_rate_limit_decisions_total{{limit=\"{limit}\",outcome=\"{outcome}\"}} {count}\n"
                );
                assert!(scrape.contains(&line), "{line}{scrape}");
            }
            // What is said of them once a minute: each limit, its key as written, its count.
            let said: Vec<(String, String, u64)> = proxy
                .unkeyed()
                .into_iter()
                .map(|limit| (limit.limit, limit.key, limit.count))
                .collect();
            assert_eq!(
                said,
                [
                    ("per-principal".into(), "auth.principal".into(), 4),
                    ("per-tenant".into(), r#"auth.claims["tenant"]"#.into(), 0),
                    ("per-plan".into(), r#"auth.claims["plan"]"#.into(), 6),
                ]
            );
        })
        .await;
}

/// A data plane whose `/orders` takes keys of the set `shop` from `x-api-key` — two of
/// `acme`'s and one of `partner`'s — and whose `/open` asks for none, both under the data
/// plane's limit of two an hour for each key's caller, enforced in local mode.
fn under_api_key_limits(upstream: SocketAddr) -> Config {
    let yaml = format!(
        r#"
listeners:
  web: {{ address: "127.0.0.1:0", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: api
    listeners: [web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules:
      - matches: [{{ path: {{ prefix: /orders }} }}]
        auth: {{ api_key: {{ keys: shop, header: x-api-key }} }}
        forward: {{ backends: [{{ upstream: up, weight: 1 }}] }}
      - matches: [{{ path: {{ prefix: /open }} }}]
        forward: {{ backends: [{{ upstream: up, weight: 1 }}] }}
upstreams:
  up: {{ load_balancer: p2c, endpoints: {{ listed: ["{upstream}"] }} }}
"#
    );
    let mut config: Config = serde_saphyr::from_str(&yaml).unwrap();
    let shop = [
        crate::api_key::line("acme", "acme-key-0123456789"),
        crate::api_key::line("acme", "acme-next-0123456789"),
        crate::api_key::line("partner", "partner-key-0123456789"),
    ]
    .concat();
    config.api_keys.insert("shop".to_owned(), shop);
    config.limits = Some(
        serde_saphyr::from_str(
            r#"global: { rate_limits: [per-caller] }
limits:
  - { name: per-caller, key: auth.api_key, model: { bucket: { rate: 2/h, burst: 2 } } }
"#,
        )
        .unwrap(),
    );
    config.rate_limiting = local_mode();
    config
}

/// A limit keyed by an API key's name counts each caller once, whichever of its keys it
/// brings, after the key is taken off; another caller has a count of its own; a rule that
/// asks for no key is not under it.
#[tokio::test]
async fn a_limit_keyed_by_an_api_keys_name_counts_each_caller() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            let config = under_api_key_limits(upstream);
            let proxy = Arc::new(started(&config, NonZeroUsize::MIN));
            let limits = H1Limits {
                sweep: Duration::from_millis(20),
                ..H1Limits::default()
            };
            let worker = Worker::made(Arc::clone(&proxy), limits, SHORT, 0, None);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _maintained = tokio::task::spawn_local(Rc::clone(&worker).maintain());
            let _serving = tokio::task::spawn_local(Rc::clone(&worker).serve(0, socket));
            let get = |path: &str, key: &str| {
                let key = if key.is_empty() {
                    String::new()
                } else {
                    format!("x-api-key: {key}\r\n")
                };
                format!(
                    "GET {path} HTTP/1.1\r\nhost: api.example.com\r\nconnection: close\r\n{key}\r\n"
                )
                .into_bytes()
            };
            let status = |answer: &str| answer[9..12].to_owned();
            // Acme's two, by each of its keys, then its bucket is empty, whichever it brings.
            for key in ["acme-key-0123456789", "acme-next-0123456789"] {
                let answer = h1_answer(front, &get("/orders", key)).await;
                assert_eq!(status(&answer), "200", "{answer}");
            }
            let answer = h1_answer(front, &get("/orders", "acme-key-0123456789")).await;
            assert!(
                answer.starts_with("HTTP/1.1 429 ")
                    && answer.contains("\r\nratelimit: \"per-caller\";r=0;"),
                "{answer}"
            );
            // Partner is another caller.
            let answer = h1_answer(front, &get("/orders", "partner-key-0123456789")).await;
            assert_eq!(status(&answer), "200", "{answer}");
            // A rule that asks for no key is not under the limit, key or none.
            for key in ["", "acme-key-0123456789"] {
                let answer = h1_answer(front, &get("/open", key)).await;
                assert_eq!(status(&answer), "200", "{answer}");
            }
            let scrape = proxy.metrics();
            for (outcome, count) in [("admitted", 3), ("refused", 1), ("unkeyed", 0)] {
                let line = format!(
                    "edgerush_rate_limit_decisions_total{{limit=\"per-caller\",outcome=\"{outcome}\"}} {count}\n"
                );
                assert!(scrape.contains(&line), "{line}{scrape}");
            }
        })
        .await;
}

/// A data plane whose `/orders` takes the users of the set `admins` — `ann` and `bob`, each
/// of password `Hello world!` — and whose `/open` asks for none, both under the data plane's
/// limit of two an hour for each user, enforced in local mode.
fn under_user_limits(upstream: SocketAddr) -> Config {
    let yaml = format!(
        r#"
listeners:
  web: {{ address: "127.0.0.1:0", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: api
    listeners: [web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules:
      - matches: [{{ path: {{ prefix: /orders }} }}]
        auth: {{ basic: {{ users: admins, realm: shop }} }}
        forward: {{ backends: [{{ upstream: up, weight: 1 }}] }}
      - matches: [{{ path: {{ prefix: /open }} }}]
        forward: {{ backends: [{{ upstream: up, weight: 1 }}] }}
upstreams:
  up: {{ load_balancer: p2c, endpoints: {{ listed: ["{upstream}"] }} }}
"#
    );
    let mut config: Config = serde_saphyr::from_str(&yaml).unwrap();
    let hash = "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5";
    config
        .users
        .insert("admins".to_owned(), format!("ann:{hash}\nbob:{hash}\n"));
    config.limits = Some(
        serde_saphyr::from_str(
            r#"global: { rate_limits: [per-user] }
limits:
  - { name: per-user, key: auth.user, model: { bucket: { rate: 2/h, burst: 2 } } }
"#,
        )
        .unwrap(),
    );
    config.rate_limiting = local_mode();
    config
}

/// A limit keyed by the user counts each user apart, after the credentials are taken off;
/// a rule that asks for none is not under it.
#[tokio::test]
async fn a_limit_keyed_by_the_user_counts_each_user() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (upstream, _) = counting_upstream().await;
            let config = under_user_limits(upstream);
            let proxy = Arc::new(started(&config, NonZeroUsize::MIN));
            let limits = H1Limits {
                sweep: Duration::from_millis(20),
                ..H1Limits::default()
            };
            let worker = Worker::made(Arc::clone(&proxy), limits, SHORT, 0, None);
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = socket.local_addr().unwrap();
            let _maintained = tokio::task::spawn_local(Rc::clone(&worker).maintain());
            let _serving = tokio::task::spawn_local(Rc::clone(&worker).serve(0, socket));
            let get = |path: &str, user: &str| {
                let field = if user.is_empty() {
                    String::new()
                } else {
                    format!(
                        "authorization: {}\r\n",
                        crate::basic::field(user, "Hello world!")
                    )
                };
                format!(
                    "GET {path} HTTP/1.1\r\nhost: api.example.com\r\nconnection: close\r\n{field}\r\n"
                )
                .into_bytes()
            };
            let status = |answer: &str| answer[9..12].to_owned();
            for _ in 0..2 {
                let answer = h1_answer(front, &get("/orders", "ann")).await;
                assert_eq!(status(&answer), "200", "{answer}");
            }
            let answer = h1_answer(front, &get("/orders", "ann")).await;
            assert!(
                answer.starts_with("HTTP/1.1 429 ")
                    && answer.contains("\r\nratelimit: \"per-user\";r=0;"),
                "{answer}"
            );
            let answer = h1_answer(front, &get("/orders", "bob")).await;
            assert_eq!(status(&answer), "200", "{answer}");
            for user in ["", "ann"] {
                let answer = h1_answer(front, &get("/open", user)).await;
                assert_eq!(status(&answer), "200", "{answer}");
            }
            let scrape = proxy.metrics();
            for (outcome, count) in [("admitted", 3), ("refused", 1), ("unkeyed", 0)] {
                let line = format!(
                    "edgerush_rate_limit_decisions_total{{limit=\"per-user\",outcome=\"{outcome}\"}} {count}\n"
                );
                assert!(scrape.contains(&line), "{line}{scrape}");
            }
        })
        .await;
}
