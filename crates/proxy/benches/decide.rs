//! Instruction counts for the request core: everything between a request's head and the
//! choice of its upstream — host, path normalisation, routing, hop-by-hop headers, header
//! changes, a rewrite, backend — or of a redirect.
//!
//! The head is a map with what the core adds kept beside it, as our HTTP/2 and HTTP/3 servers
//! hand heads over. The `shared_` cases are on a port listeners share, told apart by
//! hostname, where each request's host is checked against its connection's SNI (03 §3);
//! `tls_usual_form` is their usual form on a port of one, which checks nothing.
//!
//! Linux only (valgrind): `cargo bench -p edgerush-proxy --features fuzzing --bench decide`,
//! see the repository README.

#![allow(
    clippy::expect_used,
    reason = "benchmark set-up over fixed inputs, not production code"
)]
#![allow(
    missing_docs,
    reason = "the iai-callgrind macros generate public items without docs"
)]

/// What is measured runs on the binary's allocator (`edgerush`'s `main.rs`), as a data
/// plane does, not the system's.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use edgerush_config::ClientName;
use edgerush_config::{Compiled, Config, Outcome, RuleId, compile};
use edgerush_proxy::map_head::MapHead;
use edgerush_proxy::storage::{LIMIT, Storage};
use edgerush_proxy::upstream::h1::blocks::{Blocks, Sizes};
use edgerush_proxy::{Asked, Change, Client, Decision, JwtKeys, Showed, decide, resume};
use http::request::Parts;
use http::{HeaderName, HeaderValue, Request};
use iai_callgrind::{library_benchmark, library_benchmark_group, main};
use std::cell::RefCell;
use std::hint::black_box;
use std::rc::Rc;
use std::sync::Arc;

/// The ID a listener that generates them gives the request, made beforehand: making one is
/// the filters crate's `request_id` benchmark.
const ID: HeaderValue = HeaderValue::from_static("0199e8a4-7c1b-7d2e-9a57-3f1c2b4d5e6f");

/// What browsers say of codings.
const BROWSER_ACCEPTS: (&str, &str) = ("accept-encoding", "gzip, deflate, br, zstd");

const SHOP: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [Forwarded, X-Real-IP, "X-Forwarded-*"] }, request_id: generate }
routes:
  - name: shop
    listeners: [web]
    hostnames:
      - { name: shop.example.com, falls_through: true }
    rules:
      - matches:
          - path: { prefix: /cart }
        filters:
          - type: request_header_modifier
            set: [{ name: X-Gateway, value: edgerush }]
            remove: [x-debug]
        forward:
          backends:
            - { upstream: cart, weight: 9 }
            - { upstream: cart-canary, weight: 1 }
      - matches:
          - path: { prefix: /api }
        filters:
          - { type: url_rewrite, host: api.internal, path: { replace_prefix: /v2 } }
        forward:
          backends:
            - { upstream: pages, weight: 1 }
      - matches:
          - path: { prefix: /old }
        redirect: { status: 301, path: { replace_prefix: /new }, query: keep }
      - matches:
          - path: { prefix: / }
        forward:
          backends:
            - { upstream: pages, weight: 1 }
upstreams:
  cart: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9002"] } }
  cart-canary: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9003"] } }
  pages: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9004"] } }
"#;

/// A client that is no trusted proxy, as most are.
fn peer() -> Client {
    Client::new("203.0.113.7".parse().expect("an address"))
}

fn shop() -> Compiled {
    let config: Config = serde_saphyr::from_str(SHOP).expect("valid YAML");
    compile(&config).expect("valid config")
}

/// The shop, its pages from two backends of which the second, the one [`draw`] picks, has
/// filters of its own: header changes and a rewrite.
fn with_own_filters() -> Compiled {
    let config: Config = serde_saphyr::from_str(&SHOP.replace(
        "- path: { prefix: / }\n        forward:\n          backends:\n            - { upstream: pages, weight: 1 }\n",
        "- path: { prefix: / }
        forward:
          backends:
            - { upstream: cart, weight: 1 }
            - upstream: pages
              weight: 1
              filters:
                - { type: request_header_modifier, set: [{ name: X-Gateway, value: edgerush }], remove: [x-debug] }
                - { type: url_rewrite, host: pages.internal, path: { replace_prefix: /v2 } }
",
    ))
    .expect("valid YAML");
    let compiled = compile(&config).expect("valid config");
    let pages = compiled
        .rule(RuleId { route: 0, rule: 3 })
        .expect("the pages' rule");
    let Outcome::Forward { backends, .. } = &pages.outcome else {
        unreachable!("the pages are forwarded")
    };
    let (picked, _) = backends.pick_at(draw()).expect("a backend picked");
    assert!(
        pages.of_backend(picked).is_some(),
        "the backend with filters is picked"
    );
    compiled
}

/// The shop, the answers of every rule to its pages compressed for clients that accept it.
fn compressing() -> Compiled {
    let config: Config = serde_saphyr::from_str(&SHOP.replace(
        "backends:\n            - { upstream: pages, weight: 1 }\n",
        "backends: [{ upstream: pages, weight: 1 }]\n        compression: {}\n",
    ))
    .expect("valid YAML");
    compile(&config).expect("valid config")
}

/// The shop with a rule `/orders` taking API keys from `x-api-key`, of a set of 1,024, the
/// most a set holds: `caller-<n>`'s key `key-<n>`, `n` in 16 digits.
fn keyed() -> Compiled {
    let rule = "    rules:
      - matches:
          - path: { prefix: /orders }
        auth: { api_key: { keys: callers, header: x-api-key } }
        forward:
          backends:
            - { upstream: pages, weight: 1 }
";
    let yaml = SHOP.replacen("    rules:\n", rule, 1);
    let mut config: Config = serde_saphyr::from_str(&yaml).expect("valid YAML");
    let set: String = (0..1024)
        .map(|n| {
            let digest = boring::sha::sha256(format!("key-{n:016}").as_bytes());
            let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
            format!("caller-{n}:{hex}\n")
        })
        .collect();
    config.api_keys.insert("callers".to_owned(), set);
    compile(&config).expect("valid config")
}

/// The shop with a rule `/admin` taking basic credentials of a set of two: `ann`, hashed as
/// `$6$` of 5,000 rounds, the most taken, and `bob`, as `$5$` of 1,000, the fewest; each's
/// password `Hello world!`.
fn with_users() -> Compiled {
    let rule = "    rules:
      - matches:
          - path: { prefix: /admin }
        auth: { basic: { users: admins, realm: shop } }
        forward:
          backends:
            - { upstream: pages, weight: 1 }
";
    let yaml = SHOP.replacen("    rules:\n", rule, 1);
    let mut config: Config = serde_saphyr::from_str(&yaml).expect("valid YAML");
    config.users.insert(
        "admins".to_owned(),
        "ann:$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1
bob:$5$rounds=1000$saltstring$z/y8l95GSjij6uHx2xAJer7YCODLtrhIxItWC13D4g5
"
        .to_owned(),
    );
    compile(&config).expect("valid config")
}

/// The same over TLS, on a port two listeners share: the shop's, and a catch-all.
fn shared() -> Compiled {
    secured(r#"[{ hostnames: [{ name: shop.example.com }] }, { hostnames: [{ name: "*" }] }]"#)
}

/// The same over TLS, on a port of its own, which checks nothing.
fn alone() -> Compiled {
    secured("[]")
}

/// The shop over TLS, its port shared by the listeners `shared_by` says.
fn secured(shared_by: &str) -> Compiled {
    let yaml = SHOP.replace(
        "protocol: http, proxy_protocol: off,",
        &format!("protocol: https, tls: {{ certificates: [shop], without_sni: shop, shared_by: {shared_by} }}, proxy_protocol: off,"),
    );
    let mut config: Config = serde_saphyr::from_str(&yaml).expect("valid YAML");
    let certificate = edgerush_config::Certificate {
        chain: "C".to_owned(),
        key: "K".to_owned(),
    };
    config.certificates.insert("shop".to_owned(), certificate);
    compile(&config).expect("valid config")
}

/// A client whose connection to [`shared`]'s port asked for `name` in its handshake.
fn asked(name: &str) -> Client {
    let client = peer();
    let snapshot = shared();
    let tls = snapshot
        .listeners()
        .first()
        .and_then(|listener| listener.tls.as_ref());
    let shared_by = tls
        .and_then(|tls| tls.shared_by.as_ref())
        .expect("listeners sharing");
    client.asked(Asked::new(shared_by, Some(name)));
    client
}

/// A request with a browser's worth of headers.
/// `parts` as our HTTP/2 and HTTP/3 servers hand a head over: what the core adds kept beside
/// the map, in room lent by the worker's blocks, which have some to lend.
fn mapped(parts: Parts) -> MapHead {
    let blocks = Rc::new(RefCell::new(Blocks::new(
        Sizes::default(),
        Storage::new(LIMIT),
    )));
    blocks.borrow_mut().give_edits(Vec::with_capacity(8));
    MapHead::lent(parts, &blocks)
}

fn head(target: &str, host: Option<&str>) -> Parts {
    head_with(target, host, &[])
}

/// The same over HTTP/2: the host in the target, as `:authority`, and no `Host` field. (An
/// HTTP/1.1 request without one is refused, whatever its target says: RFC 9112 §3.2.)
fn h2_head(target: &str, more: &[(&'static str, &'static str)]) -> Parts {
    let mut head = head_with(target, None, more);
    head.version = http::Version::HTTP_2;
    head
}

fn head_with(target: &str, host: Option<&str>, more: &[(&'static str, &'static str)]) -> Parts {
    let fields = [
        (
            "user-agent",
            "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
        ),
        ("accept", "application/json, text/plain, */*"),
        ("accept-language", "en-GB,en;q=0.5"),
        ("accept-encoding", "gzip, deflate, br, zstd"),
        ("origin", "https://app.example.com"),
        ("referer", "https://app.example.com/orders"),
        ("x-request-id", "0199e8a4-7c1b-7d2e-9a57-3f1c2b4d5e6f"),
        (
            "cookie",
            "session=8f14e45fceea167a5a36dedd4bea2543; theme=dark",
        ),
    ];
    let mut request = Request::builder().uri(target);
    let fields = fields.into_iter().chain(more.iter().copied());
    for (name, value) in host.map(|host| ("host", host)).into_iter().chain(fields) {
        request = request.header(name, value);
    }
    request.body(()).expect("valid request").into_parts().0
}

/// The shop with a rule `/partner` taking client certificates of 64 names, the most a rule
/// lists: 63 URIs, `spiffe://partners.example/team-<n>/billing`, then a prefix,
/// `spiffe://partners.example/acme/`, last, so that a client it takes by the prefix is
/// matched against every name; and `/staff`, taking any certificate verified.
fn certified() -> Compiled {
    let names: String = (0..63)
        .map(|n| format!("{{ uri: \"spiffe://partners.example/team-{n}/billing\" }}, "))
        .collect();
    let rule = format!(
        "    rules:
      - matches:
          - path: {{ prefix: /partner }}
        auth: {{ client_certificate: {{ names: [{names}{{ uri_prefix: \"spiffe://partners.example/acme/\" }}] }} }}
        forward:
          backends:
            - {{ upstream: pages, weight: 1 }}
      - matches:
          - path: {{ prefix: /staff }}
        auth: {{ client_certificate: {{}} }}
        forward:
          backends:
            - {{ upstream: pages, weight: 1 }}
"
    );
    let yaml = SHOP.replacen("    rules:\n", &rule, 1);
    let config: Config = serde_saphyr::from_str(&yaml).expect("valid YAML");
    compile(&config).expect("valid config")
}

/// The shop with a rule `/office` allowing the most addresses a list may have, [`peer`]'s
/// among them, and denying as many others.
fn guarded() -> Compiled {
    let list = |first: u8| -> String {
        (0..1023)
            .map(|n| format!("{first}.{}.{}.0/25, ", n / 256, n % 256))
            .collect()
    };
    let rule = "    rules:
      - matches:
          - path: { prefix: /office }
        access: { allow: office, deny: [bad] }
        forward:
          backends:
            - { upstream: pages, weight: 1 }
";
    let lists = format!(
        "\naddress_lists:\n  office: [{}203.0.113.0/24]\n  bad: [{}198.51.100.0/24]\n",
        list(10),
        list(172)
    );
    let yaml = SHOP.replacen("    rules:\n", rule, 1) + &lists;
    let config: Config = serde_saphyr::from_str(&yaml).expect("valid YAML");
    compile(&config).expect("valid config")
}

/// The shop with a rule `/orders` that asks the service `authz`, its path after `/check`,
/// copying `x-account` from its allow.
fn asking() -> Compiled {
    let yaml = SHOP
        .replacen(
            "    rules:\n",
            "    rules:\n      - matches:\n          - path: { prefix: /orders }\n        auth: { external: { upstream: authz, protocol: http, http: { path: /check, allowed_response_headers: [x-account] } } }\n        forward:\n          backends:\n            - { upstream: pages, weight: 1 }\n",
            1,
        )
        .replacen(
            "upstreams:\n",
            "upstreams:\n  authz: { load_balancer: p2c, endpoints: { listed: [\"127.0.0.1:9001\"] } }\n",
            1,
        );
    let config: Config = serde_saphyr::from_str(&yaml).expect("valid YAML");
    compile(&config).expect("valid config")
}

/// The shop with a rule `/items` under CORS for 16 origins: the origin every head here says,
/// `https://app.example.com`, the last of them where `allows`, and none of them where not,
/// so that either way every one is compared.
fn corsed(allows: bool) -> Compiled {
    let last = if allows {
        "https://app.example.com"
    } else {
        "https://other.example.com"
    };
    let origins: String = (0..15)
        .map(|n| format!("\"https://tenant-{n}.example.com\", "))
        .collect();
    let rule = format!(
        "    rules:
      - matches:
          - path: {{ prefix: /items }}
        forward:
          backends:
            - {{ upstream: pages, weight: 1 }}
        cors: app
"
    );
    let cors = format!(
        "\ncors:\n  app: {{ allow_origins: [{origins}\"{last}\"], allow_methods: [GET, PUT], allow_headers: [content-type], expose_headers: [x-total], allow_credentials: true, max_age_s: 600 }}\n"
    );
    let yaml = SHOP.replacen("    rules:\n", &rule, 1) + &cors;
    let config: Config = serde_saphyr::from_str(&yaml).expect("valid YAML");
    compile(&config).expect("valid config")
}

/// A browser's preflight for a `PUT` of `/items/7` with a JSON body.
fn preflight() -> Parts {
    let mut head = head_with(
        "/items/7",
        Some("shop.example.com"),
        &[
            ("access-control-request-method", "PUT"),
            ("access-control-request-headers", "content-type"),
        ],
    );
    head.method = http::Method::OPTIONS;
    head
}

/// A client whose certificate verified at its handshake, giving it `name`.
fn verified(name: &str) -> Client {
    let client = peer();
    client.showed(Arc::new(Showed::verified(
        Some(ClientName::Uri(name.into())),
        None,
    )));
    client
}

/// The core's random draw. A function of its own, not a closure written in the benchmark:
/// the core is generic over it, and a closure's type would put the benchmark's path into the
/// names of the core's own functions, which iai-callgrind then stops counting in (10 §3).
fn draw() -> u64 {
    0x9E37_79B9_7F4A_7C15
}

/// The clock a rule with auth reads. A function of its own, as [`draw`] is: a closure written
/// in the benchmark named the request core's routing closure after the benchmark, which
/// stopped iai-callgrind counting inside it, and routing went uncounted.
fn clock() -> u64 {
    0
}

// The config and the head are handed back so that dropping them is not measured.
#[library_benchmark]
#[bench::usual_form(
    shop(),
    peer(),
    mapped(head("/pages/about?lang=en", Some("shop.example.com")))
)]
#[bench::with_header_changes(
    shop(),
    peer(),
    mapped(head("/cart/items?page=3", Some("shop.example.com")))
)]
#[bench::path_to_normalise(
    shop(),
    peer(),
    mapped(head("/pages/./a/../about?lang=en", Some("shop.example.com")))
)]
#[bench::host_in_the_target(shop(), peer(), mapped(h2_head("http://shop.example.com/pages/about?lang=en", &[])))]
#[bench::connection_header(
    shop(),
    peer(),
    mapped(head_with(
        "/pages/about?lang=en",
        Some("shop.example.com"),
        &[("connection", "keep-alive"), ("keep-alive", "timeout=5"), ("te", "trailers")]
    ))
)]
#[bench::grpc_says_te_trailers(
    shop(),
    peer(),
    mapped(h2_head(
        "http://shop.example.com/pages.Pages/About",
        &[("te", "trailers"), ("content-type", "application/grpc")]
    ))
)]
#[bench::no_route(
    shop(),
    peer(),
    mapped(head("/pages/about", Some("other.example.org")))
)]
#[bench::rewritten(
    shop(),
    peer(),
    mapped(head("/api/orders/42?expand=items", Some("shop.example.com")))
)]
#[bench::changed_for_its_backend(
    with_own_filters(),
    peer(),
    mapped(head("/pages/about?lang=en", Some("shop.example.com")))
)]
#[bench::redirected(
    shop(),
    peer(),
    mapped(head("/old/orders/42?expand=items", Some("shop.example.com")))
)]
#[bench::compressed(
    compressing(),
    peer(),
    mapped(head_with("/pages/about?lang=en", Some("shop.example.com"), &[BROWSER_ACCEPTS]))
)]
#[bench::compressed_and_signed_in(
    compressing(),
    peer(),
    mapped(head_with(
        "/pages/about?lang=en",
        Some("shop.example.com"),
        &[BROWSER_ACCEPTS, ("sec-fetch-site", "same-origin"), ("cookie", "session=42")]
    ))
)]
#[bench::accepting_without_compression(
    shop(),
    peer(),
    mapped(head_with("/pages/about?lang=en", Some("shop.example.com"), &[BROWSER_ACCEPTS]))
)]
#[bench::keyed_shop_without_auth(
    keyed(),
    peer(),
    mapped(head("/pages/about?lang=en", Some("shop.example.com")))
)]
#[bench::api_key_passes(
    keyed(),
    peer(),
    mapped(head_with(
        "/orders/42",
        Some("shop.example.com"),
        &[("x-api-key", "key-0000000000000512")]
    ))
)]
#[bench::api_key_unknown(
    keyed(),
    peer(),
    mapped(head_with(
        "/orders/42",
        Some("shop.example.com"),
        &[("x-api-key", "key-9999999999999999")]
    ))
)]
#[bench::basic_passes_5000_rounds(
    with_users(),
    peer(),
    mapped(head_with(
        "/admin/orders",
        Some("shop.example.com"),
        &[("authorization", "Basic YW5uOkhlbGxvIHdvcmxkIQ==")]
    ))
)]
#[bench::basic_passes_1000_rounds(
    with_users(),
    peer(),
    mapped(head_with(
        "/admin/orders",
        Some("shop.example.com"),
        &[("authorization", "Basic Ym9iOkhlbGxvIHdvcmxkIQ==")]
    ))
)]
#[bench::basic_unknown_user(
    with_users(),
    peer(),
    mapped(head_with(
        "/admin/orders",
        Some("shop.example.com"),
        &[("authorization", "Basic Y2Fyb2w6SGVsbG8gd29ybGQh")]
    ))
)]
#[bench::certified_shop_without_auth(
    certified(),
    verified("spiffe://partners.example/acme/billing"),
    mapped(head("/pages/about?lang=en", Some("shop.example.com")))
)]
#[bench::certificate_any_verified(
    certified(),
    verified("spiffe://partners.example/acme/billing"),
    mapped(head("/staff/rota", Some("shop.example.com")))
)]
#[bench::certificate_first_of_64(
    certified(),
    verified("spiffe://partners.example/team-0/billing"),
    mapped(head("/partner/invoices", Some("shop.example.com")))
)]
#[bench::certificate_by_prefix_last_of_64(
    certified(),
    verified("spiffe://partners.example/acme/billing"),
    mapped(head("/partner/invoices", Some("shop.example.com")))
)]
#[bench::certificate_not_taken_of_64(
    certified(),
    verified("spiffe://partners.example/other/billing"),
    mapped(head("/partner/invoices", Some("shop.example.com")))
)]
#[bench::guarded_shop_without_access(
    guarded(),
    peer(),
    mapped(head("/pages/about?lang=en", Some("shop.example.com")))
)]
#[bench::client_allowed_and_not_denied_of_1024(
    guarded(),
    peer(),
    mapped(head("/office/about?lang=en", Some("shop.example.com")))
)]
#[bench::cors_shop_without_cors(
    corsed(true),
    peer(),
    mapped(head("/pages/about?lang=en", Some("shop.example.com")))
)]
#[bench::cors_origin_allowed_last_of_16(
    corsed(true),
    peer(),
    mapped(head("/items/7", Some("shop.example.com")))
)]
#[bench::cors_origin_not_allowed_of_16(
    corsed(false),
    peer(),
    mapped(head("/items/7", Some("shop.example.com")))
)]
#[bench::cors_preflight_allowed(corsed(true), peer(), mapped(preflight()))]
#[bench::cors_preflight_refused(corsed(false), peer(), mapped(preflight()))]
#[bench::tls_usual_form(
    alone(),
    peer(),
    mapped(head("/pages/about?lang=en", Some("shop.example.com")))
)]
#[bench::shared_usual_form(
    shared(),
    asked("shop.example.com"),
    mapped(head("/pages/about?lang=en", Some("shop.example.com")))
)]
#[bench::shared_host_in_the_target(
    shared(),
    asked("shop.example.com"),
    mapped(h2_head("https://shop.example.com/pages/about?lang=en", &[]))
)]
#[bench::shared_misdirected(
    shared(),
    asked("shop.example.com"),
    mapped(head("/pages/about?lang=en", Some("other.example.org")))
)]
fn request_core(
    snapshot: Compiled,
    client: Client,
    mut head: MapHead,
) -> (Compiled, Client, MapHead, bool) {
    let forwarded = match snapshot.listeners().first() {
        Some(listener) => decide(
            black_box(&snapshot),
            &JwtKeys::default(),
            listener,
            black_box(&mut head),
            black_box(&client),
            &mut draw,
            &mut clock,
            Some(&ID),
        )
        .is_ok(),
        None => false,
    };
    (snapshot, client, head, forwarded)
}

/// What the service's allow changes, made beforehand: as the HTTP check's allow giving
/// `x-account`, which the rule copies, changes the request ([`Change::of_allow`]).
fn given() -> Vec<Change> {
    let name = HeaderName::from_static("x-account");
    vec![
        Change::Remove(name.clone()),
        Change::Add(name, HeaderValue::from_static("acme")),
    ]
}

// A request to a rule asking a service: deciding up to the check, and, where the service
// allowed it with `given`, the rest. The service itself is not asked: that is a request of
// its own, measured as any request is.
#[library_benchmark]
#[bench::external_rule_stops_to_ask(
    asking(),
    peer(),
    mapped(head("/orders/42?expand=items", Some("shop.example.com"))),
    None
)]
#[bench::external_rule_stops_and_goes_on(
    asking(),
    peer(),
    mapped(head_with(
        "/orders/42?expand=items",
        Some("shop.example.com"),
        &[("x-account", "forged")]
    )),
    Some(given())
)]
#[bench::asking_shop_without_auth(
    asking(),
    peer(),
    mapped(head("/pages/about?lang=en", Some("shop.example.com"))),
    None
)]
fn asked_core(
    snapshot: Compiled,
    client: Client,
    mut head: MapHead,
    given: Option<Vec<Change>>,
) -> (Compiled, Client, MapHead, bool) {
    let Some(listener) = snapshot.listeners().first() else {
        return (snapshot, client, head, false);
    };
    let decided = decide(
        black_box(&snapshot),
        &JwtKeys::default(),
        listener,
        black_box(&mut head),
        black_box(&client),
        &mut draw,
        &mut clock,
        Some(&ID),
    );
    let forwarded = match (decided, &given) {
        (Ok(Decision::Check(checking)), Some(given)) => resume(
            black_box(&snapshot),
            listener,
            black_box(&mut head),
            &mut draw,
            *checking,
            black_box(given),
        )
        .is_ok(),
        (decided, _) => decided.is_ok(),
    };
    (snapshot, client, head, forwarded)
}

library_benchmark_group!(name = core; benchmarks = request_core, asked_core);
main!(library_benchmark_groups = core);
