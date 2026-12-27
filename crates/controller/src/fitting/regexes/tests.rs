use super::{Paths, guards, literal};
use crate::fitting::tests::{ON_THE_GATEWAY, cluster, plane};
use crate::fitting::{Room, fitted, object_of};
use edgerush_config::{Config, MOST_REGEX_BYTES, PatternSizes, compile};
use edgerush_control_stream::MOST_CONFIG;
use edgerush_router::{PathPattern, RequestParts};
use edgerush_translate::{Cluster, Object, Plane, Translation, translate_from};
use http::{HeaderMap, HeaderValue, Method};
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

/// The HTTPRoute `namespace/name`, created on day `day`, of one rule of `matches` on
/// `hostnames`.
fn route(
    cluster: &mut Cluster,
    (namespace, name): (&str, &str),
    day: usize,
    hostnames: &str,
    matches: &str,
) {
    cluster.http_routes.push(
        serde_saphyr::from_str(&format!(
            "metadata: {{ name: {name}, namespace: {namespace}, creationTimestamp: 2026-01-{day:02}T00:00:00Z }}
spec:
  parentRefs: [{{ {ON_THE_GATEWAY} }}]
  hostnames: [{hostnames}]
  rules: [{{ matches: [{matches}], backendRefs: [{{ name: web, port: 80 }}] }}]"
        ))
        .unwrap(),
    );
}

/// The Ingress `namespace/name`, created on day `day`, of the prefix `path` on `hostnames`.
fn an_ingress(
    cluster: &mut Cluster,
    (namespace, name): (&str, &str),
    day: usize,
    hostnames: &[&str],
    path: &str,
) {
    let rule = |host: &&str| {
        format!(
            "{{ host: {host}, http: {{ paths: [{{ path: {path}, pathType: Prefix, backend: {{ service: {{ name: web, port: {{ number: 80 }} }} }} }}] }} }}"
        )
    };
    let rules: Vec<String> = hostnames.iter().map(rule).collect();
    if cluster.ingress_classes.is_empty() {
        cluster.ingress_classes.push(
            serde_saphyr::from_str(
                "{ metadata: { name: edge }, spec: { controller: edgerush.dev/ingress-controller } }",
            )
            .unwrap(),
        );
    }
    cluster.ingresses.push(
        serde_saphyr::from_str(&format!(
            "metadata: {{ name: {name}, namespace: {namespace}, creationTimestamp: 2026-01-{day:02}T00:00:00Z }}
spec: {{ ingressClassName: edge, rules: [{}] }}",
            rules.join(", ")
        ))
        .unwrap(),
    );
}

/// What `pattern` takes.
fn regex_bytes(pattern: &str) -> usize {
    PatternSizes::default().bytes(pattern).unwrap()
}

fn regex(pattern: &str) -> String {
    format!("{{ path: {{ type: RegularExpression, value: '{pattern}' }} }}")
}

fn prefix(path: &str) -> String {
    format!("{{ path: {{ type: PathPrefix, value: {path} }} }}")
}

/// `cluster` where a data plane has room for `regexes` bytes of patterns.
fn within(cluster: &Cluster, regexes: usize) -> Translation {
    within_on(&plane(), cluster, regexes)
}

fn within_on(plane: &Plane, cluster: &Cluster, regexes: usize) -> Translation {
    let room = Room {
        config: MOST_CONFIG,
        regexes,
    };
    fitted(plane, cluster, &[], room, &mut PatternSizes::default())
}

/// The object whose route of `config` serves a `GET` of `path` on `host`, and whether it
/// answers it an error.
fn serving(config: &Config, host: &str, path: &str) -> Option<(String, bool)> {
    serves(config, &[(Method::GET, None)], &[host], &[path])
        .remove(0)
        .map(|(object, error)| (object.name, error))
}

/// What serves a request of `method` and `headers` for `path` on `host`.
fn serves_with(
    config: &Config,
    method: &Method,
    headers: &HeaderMap,
    host: &str,
    path: &str,
) -> Option<(Object, bool)> {
    let compiled = compile(config).unwrap();
    let served = compiled.listeners()[0].router.route(&RequestParts {
        host,
        path,
        query: "",
        method,
        headers,
    });
    served.map(|id| {
        let route = &config.routes[id.route];
        let forward = route.rules[id.rule].forward.as_ref().unwrap();
        let error = forward.backends.iter().all(|to| to.invalid.is_some());
        (object_of(&route.name).unwrap(), error)
    })
}

/// What serves each request there is of `asked`, `hosts` and `paths`, in that order.
fn serves(
    config: &Config,
    asked: &[(Method, Option<&'static str>)],
    hosts: &[&str],
    paths: &[&str],
) -> Vec<Option<(Object, bool)>> {
    let compiled = compile(config).unwrap();
    // All are on the one port.
    assert_eq!(compiled.listeners().len(), 1);
    let router = &compiled.listeners()[0].router;
    let mut all = Vec::new();
    for (method, version) in asked {
        let mut headers = HeaderMap::new();
        if let Some(version) = version {
            headers.insert("x-version", HeaderValue::from_static(version));
        }
        for host in hosts {
            for path in paths {
                let served = router.route(&RequestParts {
                    host,
                    path,
                    query: "",
                    method,
                    headers: &headers,
                });
                all.push(served.map(|id| {
                    let route = &config.routes[id.route];
                    let forward = route.rules[id.rule].forward.as_ref().unwrap();
                    let error = forward.backends.iter().all(|to| to.invalid.is_some());
                    (object_of(&route.name).unwrap(), error)
                }));
            }
        }
    }
    all
}

fn said(translation: &Translation) -> Vec<String> {
    translation
        .route_statuses
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// The youngest route with patterns of the namespace whose patterns take the most goes, as
/// few as will do; one that fits, to the byte, loses nothing. A pattern counts once,
/// whatever names it.
#[test]
fn the_namespace_whose_patterns_take_the_most_gives_way_its_youngest_first() {
    let mut cluster = cluster();
    let host = |name: &str| format!("{name}.example.com");
    route(
        &mut cluster,
        ("big", "third"),
        3,
        &host("c"),
        &regex("/c[0-9]+"),
    );
    route(
        &mut cluster,
        ("big", "first"),
        1,
        &host("a"),
        &regex("/a[0-9]+"),
    );
    route(
        &mut cluster,
        ("big", "second"),
        2,
        &host("b"),
        &regex("/b[0-9]+"),
    );
    // Of no pattern, so nothing would be freed by it, and of one that is another's too.
    route(&mut cluster, ("big", "plain"), 8, &host("d"), &prefix("/"));
    route(
        &mut cluster,
        ("small", "young"),
        9,
        &host("e"),
        &regex("/a[0-9]+"),
    );
    let bytes = regex_bytes("/a[0-9]+") * 3;
    assert_eq!(
        within(&cluster, bytes),
        translate_from(&plane(), &cluster, &[])
    );
    let translation = within(&cluster, bytes - 1);
    let served: Vec<&str> = translation
        .config
        .routes
        .iter()
        .filter(|route| !route.rules.is_empty())
        .map(|route| route.name.as_str())
        .collect();
    assert_eq!(
        served,
        [
            "httproute/big/first/http",
            "httproute/big/second/http",
            "httproute/big/plain/http",
            "httproute/small/young/http"
        ]
    );
    let said = said(&translation);
    let out: Vec<&String> = said
        .iter()
        .filter(|said| said.contains("ConfigTooLarge"))
        .collect();
    assert_eq!(out.len(), 1, "{said:?}");
    assert!(out[0].contains("big/third"), "{said:?}");
}

/// What could take a request of a route left out answers it an error, and nothing else does:
/// its other paths and hostnames are served, and so are its namespace's other routes, and
/// another namespace's, whatever they take.
#[test]
fn only_what_could_take_a_request_of_one_left_out_answers_an_error() {
    let mut cluster = cluster();
    let shop = "shop.example.com";
    route(
        &mut cluster,
        ("big", "all"),
        1,
        "shop.example.com, blog.example.com",
        &format!("{}, {}, {}", prefix("/"), prefix("/adm"), prefix("/cart")),
    );
    route(
        &mut cluster,
        ("big", "users"),
        2,
        shop,
        &regex("/users/[0-9]+"),
    );
    route(&mut cluster, ("small", "all"), 3, shop, &prefix("/admin"));
    route(
        &mut cluster,
        ("big", "admin"),
        4,
        shop,
        &regex("/admin/[a-z]+"),
    );
    let translation = within(&cluster, regex_bytes("/users/[0-9]+"));
    let config = &translation.config;
    let is = |host: &str, path: &str, name: &str, error: bool| {
        assert_eq!(
            serving(config, host, path),
            Some((name.to_owned(), error)),
            "{host}{path}"
        );
    };
    is(shop, "/anything", "all", true);
    is(shop, "/cart/1", "all", false);
    is(shop, "/users/1", "users", false);
    // The other namespace's, which is no error.
    is(shop, "/admin/x", "all", false);
    is("blog.example.com", "/admin/x", "all", false);
    is("blog.example.com", "/", "all", false);
    let said = said(&translation);
    let all = said.iter().find(|said| said.contains("big/all")).unwrap();
    assert!(all.contains("Accepted=True"), "{all}");
    assert!(all.contains("PartiallyInvalid=True"), "{all}");
    assert!(
        all.contains("answers 500 for / (Prefix) on shop.example.com"),
        "{all}"
    );
    assert!(all.contains("big/admin"), "{all}");
}

/// A rule whose own patterns are more than there is room for is left out as the rest are,
/// guarded, and not as one that is wrong, whose requests are left to other rules.
#[test]
fn a_rule_too_large_alone_is_guarded() {
    let mut cluster = cluster();
    let shop = "shop.example.com";
    route(&mut cluster, ("big", "all"), 1, shop, &prefix("/"));
    let large = |n: usize| regex(&format!("/admin/x{n}(?:/[a-z]{{1,50}}){{1,44}}"));
    let each = regex_bytes("/admin/x100(?:/[a-z]{1,50}){1,44}");
    // One rule of an HTTPRoute can have as many, on its headers and query as well.
    let matches: Vec<String> = (100..=100 + MOST_REGEX_BYTES / each).map(large).collect();
    route(&mut cluster, ("big", "admin"), 2, shop, &matches.join(", "));
    let config = within(&cluster, MOST_REGEX_BYTES).config;
    let guarded = Some(("all".to_owned(), true));
    assert_eq!(serving(&config, shop, "/admin/x100/a"), guarded);
}

/// The headers of a request that asks for version 2.
fn version_two() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("x-version", HeaderValue::from_static("v2"));
    headers
}

/// Asked of requests for `path`, the route `older`, of the matches `theirs`, does not serve
/// what `gone`, of `ours`, did once that is left out.
fn guarded(
    (older, theirs): (&str, &str),
    (gone, ours): (&str, &str),
    path: &str,
    days: [usize; 2],
) {
    let mut cluster = cluster();
    let shop = "shop.example.com";
    route(&mut cluster, ("big", older), days[0], shop, theirs);
    route(&mut cluster, ("big", gone), days[1], shop, ours);
    let headers = version_two();
    let ask = |config: &Config| {
        let served = serves_with(config, &Method::GET, &headers, shop, path);
        served.map(|(object, error)| (object.name, error))
    };
    let whole = translate_from(&plane(), &cluster, &[]).config;
    assert_eq!(ask(&whole), Some((gone.to_owned(), false)), "{theirs}");
    let now = ask(&within(&cluster, 0).config);
    assert_eq!(now, Some((older.to_owned(), true)), "{theirs}");
}

/// What is judged here is judged as the router does it, or as if it could: a path the
/// router writes another way, a header named twice, and routes made in the same second.
#[test]
fn a_guard_stands_wherever_the_router_would_go() {
    let cafe = regex("/caf%C3%A9/.*");
    guarded(
        ("older", &prefix("/café")),
        ("gone", &cafe),
        "/caf%C3%A9/x",
        [1, 2],
    );
    let once = "{ path: { type: PathPrefix, value: /a }, headers: [{ type: RegularExpression, name: x-version, value: 'v[0-9]' }] }";
    let again = "{ path: { type: PathPrefix, value: /a }, headers: [{ name: x-version, value: v2 }, { name: X-Version, value: v9 }] }";
    guarded(("younger", again), ("gone", once), "/a/b", [2, 1]);
}

/// The GRPCRoute `big/name`, created on day `day`, of one match, `written`, on `host`.
fn grpc(cluster: &mut Cluster, name: &str, day: usize, host: &str, written: &str) {
    cluster.grpc_routes.push(
        serde_saphyr::from_str(&format!(
            "metadata: {{ name: {name}, namespace: big, creationTimestamp: 2026-01-{day:02}T00:00:00Z }}
spec:
  parentRefs: [{{ {ON_THE_GATEWAY} }}]
  hostnames: [{host}]
  rules: [{{ matches: [{written}], backendRefs: [{{ name: web, port: 80 }}] }}]"
        ))
        .unwrap(),
    );
}

/// Of two made in the same second the first by name is tried first, whatever their kinds.
#[test]
fn a_grpc_route_made_with_the_route_left_out_is_guarded() {
    let mut cluster = cluster();
    let host = "shop.example.com";
    let asking = "{ path: { type: PathPrefix, value: /shop.Cart }, headers: [{ type: RegularExpression, name: x-version, value: 'v[0-9]' }] }";
    route(&mut cluster, ("big", "a"), 1, host, asking);
    let service = "{ method: { service: shop.Cart }, headers: [{ name: x-version, value: v2 }] }";
    grpc(&mut cluster, "b", 1, host, service);
    let served = |config: &Config| {
        let served = serves_with(config, &Method::GET, &version_two(), host, "/shop.Cart/Add");
        served.map(|(object, error)| (object.name, error))
    };
    let whole = translate_from(&plane(), &cluster, &[]).config;
    assert_eq!(served(&whole), Some(("a".to_owned(), false)));
    let config = within(&cluster, 0).config;
    assert_eq!(served(&config), Some(("b".to_owned(), true)));
}

/// One left out whose path is written another way than the router has it is judged by
/// itself, beside another of which as little is known.
#[test]
fn an_escaped_path_left_out_with_another_is_guarded() {
    let mut cluster = cluster();
    let host = "shop.example.com";
    let asking = "headers: [{ type: RegularExpression, name: x-version, value: 'v[0-9]' }]";
    let plain = "{ path: { type: PathPrefix, value: /shop/items }, headers: [{ name: x-version, value: v2 }] }";
    route(&mut cluster, ("big", "items"), 1, host, plain);
    let escaped =
        format!("{{ path: {{ type: PathPrefix, value: /shop/items/%C3%A9 }}, {asking} }}");
    route(&mut cluster, ("big", "escaped"), 2, host, &escaped);
    let service = format!("{{ method: {{ service: a.B }}, {asking} }}");
    grpc(&mut cluster, "service", 3, host, &service);
    let served = |config: &Config| {
        let path = "/shop/items/%C3%A9/1";
        let served = serves_with(config, &Method::GET, &version_two(), host, path);
        served.map(|(object, error)| (object.name, error))
    };
    let whole = translate_from(&plane(), &cluster, &[]).config;
    assert_eq!(served(&whole), Some(("escaped".to_owned(), false)));
    let config = within(&cluster, 0).config;
    assert_eq!(served(&config), Some(("items".to_owned(), true)));
}

/// Past the most pairs compared, all that is still to be judged on the hostname answers an
/// error, and nothing of another hostname, which was never asked for its requests.
#[test]
fn what_is_not_compared_is_guarded() {
    let mut cluster = cluster();
    let shop = "shop.example.com";
    for at in 0..5 {
        route(
            &mut cluster,
            ("big", &format!("a{at}")),
            1,
            shop,
            &prefix(&format!("/a{at}")),
        );
    }
    route(
        &mut cluster,
        ("big", "wide"),
        1,
        "'*.example.com'",
        &prefix("/"),
    );
    route(
        &mut cluster,
        ("big", "gone"),
        2,
        shop,
        &format!("{}, {}", regex("/x/.*"), regex("/y/.*")),
    );
    let config = translate_from(&plane(), &cluster, &[]).config;
    let gone = Object {
        kind: "HTTPRoute",
        namespace: "big".to_owned(),
        name: "gone".to_owned(),
    };
    let guards = |most| {
        let guards = guards(&config, &BTreeSet::from([&gone]), most);
        guards.get(&gone).map_or(0, Vec::len)
    };
    // Two for each of the five, none of which could take a request of it.
    assert_eq!(guards(10), 0);
    assert_eq!(guards(6), 2);
    assert_eq!(guards(0), 5);
}

/// The hostname of one left out is still its own: what it did not take there goes to no
/// wider hostname's route, as it did not before.
#[test]
fn the_hostname_of_one_left_out_is_still_claimed() {
    let mut cluster = cluster();
    route(
        &mut cluster,
        ("big", "wide"),
        1,
        "'*.example.com'",
        &prefix("/"),
    );
    route(
        &mut cluster,
        ("big", "shop"),
        2,
        "shop.example.com",
        &regex("/a.*"),
    );
    let config = within(&cluster, 0).config;
    assert_eq!(serving(&config, "shop.example.com", "/b"), None);
    assert_eq!(serving(&config, "shop.example.com", "/a"), None);
    let wide = Some(("wide".to_owned(), false));
    assert_eq!(serving(&config, "blog.example.com", "/a"), wide);
}

/// An Ingress's wider hostname is given what a narrower one's routes do not take, where the
/// data plane says so, and then what one left out took could go there.
#[test]
fn what_falls_through_to_a_wider_hostname_is_guarded_there() {
    let mut cluster = cluster();
    let wide = &["'*.example.com'"];
    an_ingress(&mut cluster, ("big", "wide"), 1, wide, "/");
    route(
        &mut cluster,
        ("big", "shop"),
        2,
        "shop.example.com",
        &regex("/a.*"),
    );
    let plane = Plane {
        ingress_hosts_fall_through: true,
        ..plane()
    };
    let whole = translate_from(&plane, &cluster, &[]).config;
    let of_wide = |error| Some(("wide".to_owned(), error));
    assert_eq!(serving(&whole, "shop.example.com", "/b"), of_wide(false));
    assert_eq!(
        serving(&whole, "shop.example.com", "/a"),
        Some(("shop".to_owned(), false))
    );
    let config = within_on(&plane, &cluster, 0).config;
    assert_eq!(serving(&config, "shop.example.com", "/a"), of_wide(true));
}

/// A prefix is as long as the router has it, whatever `/` or escapes it is written with: one
/// that only looks the longer was not tried first.
#[test]
fn a_prefix_is_no_longer_for_how_it_is_written() {
    for written in ["/a/", "/%61"] {
        let mut cluster = cluster();
        let shop = "shop.example.com";
        route(&mut cluster, ("big", "older"), 1, shop, &prefix(written));
        let asking = "{ path: { type: PathPrefix, value: /a }, headers: [{ type: RegularExpression, name: x-version, value: 'v[0-9]' }] }";
        route(&mut cluster, ("big", "asking"), 2, shop, asking);
        let config = within(&cluster, 0).config;
        let served = serving(&config, shop, "/a/b");
        assert_eq!(served, Some(("older".to_owned(), true)), "{written}");
    }
}

/// What was tried before the one left out took none of its requests, and takes none now: so
/// it is served as it was, however alike their paths.
#[test]
fn what_was_tried_first_is_served_as_it_was() {
    let mut cluster = cluster();
    let shop = "shop.example.com";
    let exact = "{ path: { type: Exact, value: /admin/me } }";
    route(
        &mut cluster,
        ("big", "older"),
        1,
        shop,
        &regex("/admin/a.*"),
    );
    route(&mut cluster, ("big", "exact"), 3, shop, exact);
    route(
        &mut cluster,
        ("big", "admin"),
        2,
        shop,
        &regex("/admin/[a-z]+"),
    );
    let translation = within(&cluster, regex_bytes("/admin/a.*"));
    let config = &translation.config;
    for (path, name) in [("/admin/ab", "older"), ("/admin/me", "exact")] {
        let served = serving(config, shop, path);
        assert_eq!(served, Some((name.to_owned(), false)), "{path}");
    }
    assert_eq!(serving(config, shop, "/admin/b"), None);
}

/// One left out for its patterns that then makes way for the config's length as well still
/// has none of its requests served by its namespace.
#[test]
fn one_left_out_for_both_is_still_guarded() {
    let mut cluster = cluster();
    let shop = "shop.example.com";
    route(&mut cluster, ("big", "all"), 1, shop, &prefix("/"));
    route(
        &mut cluster,
        ("big", "admin"),
        2,
        shop,
        &regex("/admin/[a-z]+"),
    );
    route(
        &mut cluster,
        ("big", "other"),
        3,
        "other.example.com",
        &prefix("/"),
    );
    let patterns = within(&cluster, 0).config;
    let whole = crate::fitting::written(&patterns);
    for less in (0..whole / 2).step_by(whole / 40) {
        let room = Room {
            config: whole - less,
            regexes: 0,
        };
        let config = fitted(&plane(), &cluster, &[], room, &mut PatternSizes::default()).config;
        let admin = serving(&config, shop, "/admin/x");
        assert!(admin.is_none_or(|(_, error)| error), "{less} less");
    }
}

#[test]
fn what_a_pattern_begins_with_is_read_no_further_than_it_is_sure() {
    for (pattern, begins) in [
        ("/users/[0-9]+", "/users/"),
        ("/users", "/users"),
        ("^/users$", "/users"),
        ("/users?", "/user"),
        ("/users*", "/user"),
        ("/users{0,1}x", "/user"),
        ("/users+", "/user"),
        ("/users+*", "/user"),
        ("/a[[b](]|/x", ""),
        ("/a[]|]", ""),
        ("/a[^]|]", ""),
        ("/a(?x)#(\n|/b", ""),
        ("/a(?:b|c)d", "/a"),
        ("/a(?P<n>b)", ""),
        (r"/a[\]|]b|/c", ""),
        (r"/a[\]|(]b", "/a"),
        ("/a|/b", ""),
        ("/x/(a|b)", "/x/"),
        ("/x/[|]", "/x/"),
        (r"/x\|y", "/x"),
        ("/x/(a)|/y", ""),
        (r"/x\.y", "/x"),
        ("(?i)/x", ""),
        ("", ""),
        ("*", ""),
    ] {
        assert_eq!(literal(pattern), begins, "{pattern}");
    }
}

const HOSTNAMES: [&str; 4] = [
    "'*.example.com'",
    "a.example.com",
    "b.example.com",
    "'*.a.example.com'",
];
const HOSTS: [&str; 5] = [
    "a.example.com",
    "b.example.com",
    "c.example.com",
    "x.a.example.com",
    "other",
];
const PATTERNS: [&str; 9] = [
    "/a.*",
    "/a/[bc]",
    "/[ab]",
    "/a?b",
    "(?i)/B",
    "/b|/a/b",
    ".*",
    "/a{0,1}b/c",
    "/ab+",
];
const PATHS: [&str; 11] = [
    "/", "/a", "/a/", "/a/b", "/a/c", "/ab", "/abb", "/b", "/B", "/b/c", "/ab/c",
];

/// A match: its path's kind and which it is, and whether it asks for a method and a header,
/// and that by a pattern.
fn written() -> impl Strategy<Value = String> {
    let path = (
        0..4_u8,
        prop::sample::select(&PATHS[..]),
        prop::sample::select(&PATTERNS[..]),
    );
    (path, any::<bool>(), 0..6_u8).prop_map(|((kind, path, pattern), method, header)| {
        let path = match kind {
            0 => format!("{{ type: Exact, value: {path} }}"),
            1 => format!("{{ type: PathPrefix, value: {path} }}"),
            _ => format!("{{ type: RegularExpression, value: '{pattern}' }}"),
        };
        let method = if method { ", method: POST" } else { "" };
        let header = match header {
            0 => ", headers: [{ name: x-version, value: v2 }]",
            1 => ", headers: [{ type: RegularExpression, name: x-version, value: 'v[0-9]' }]",
            2 => ", headers: [{ name: x-version, value: v2 }, { name: X-Version, value: v9 }]",
            _ => "",
        };
        format!("{{ path: {path}{method}{header} }}")
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(192))]

    /// Whatever routes are left out, and of every request there is: one that such a route
    /// served is served by no other of its namespace; every other goes where it went, or
    /// is answered an error by the very route; and another namespace's are untouched, as is
    /// one that none served. What is left fits.
    #[test]
    fn no_request_of_a_route_left_out_is_served_by_its_namespace(
        routes in prop::collection::vec(
            (
                prop::sample::select(&["big", "small"][..]),
                prop::sample::subsequence(&HOSTNAMES[..], 1..3),
                prop::collection::vec(written(), 1..4),
                prop::option::weighted(0.3, prop::sample::select(&PATHS[..])),
                1..4_usize,
            ),
            2..8,
        ),
        share in 0..100_usize,
        falls_through in any::<bool>(),
    ) {
        let mut cluster = cluster();
        for (at, (namespace, hostnames, matches, ingress, day)) in routes.iter().enumerate() {
            let name = format!("r{at}");
            if let Some(path) = ingress {
                an_ingress(&mut cluster, (namespace, &name), *day, hostnames, path);
                continue;
            }
            route(&mut cluster, (namespace, &name), *day, &hostnames.join(", "), &matches.join(", "));
        }
        let plane = Plane { ingress_hosts_fall_through: falls_through, ..plane() };
        let whole = translate_from(&plane, &cluster, &[]).config;
        let patterns = |config: &Config| -> usize {
            let matches = config.routes.iter().flat_map(|route| &route.rules).flat_map(|rule| &rule.matches);
            let distinct: BTreeSet<&str> = matches.flat_map(super::patterns).collect();
            distinct.into_iter().map(regex_bytes).sum()
        };
        let room = patterns(&whole) * share / 100;
        let fitting = within_on(&plane, &cluster, room).config;
        prop_assert!(patterns(&fitting) <= room);
        let there: BTreeSet<Object> = fitting.routes.iter().filter(|r| !r.rules.is_empty()).filter_map(|r| object_of(&r.name)).collect();
        let losing: BTreeSet<String> = whole
            .routes
            .iter()
            .filter_map(|r| object_of(&r.name))
            .filter(|object| !there.contains(object))
            .map(|object| object.namespace)
            .collect();
        let asked = [
            (Method::GET, None),
            (Method::GET, Some("v2")),
            (Method::POST, None),
            (Method::POST, Some("v3")),
        ];
        let before = serves(&whole, &asked, &HOSTS, &PATHS);
        let after = serves(&fitting, &asked, &HOSTS, &PATHS);
        for (at, (before, after)) in before.into_iter().zip(after).enumerate() {
            match (before, after) {
                (None, after) => prop_assert_eq!(after, None),
                (Some((was, _)), after) if there.contains(&was) => {
                    let (now, error) = after.unwrap();
                    prop_assert!(now == was, "request {}: {} was, {} is", at, was, now);
                    prop_assert!(!error || losing.contains(&was.namespace), "{}", was);
                }
                (Some(_), None) => {}
                (Some((was, _)), Some((now, error))) => {
                    prop_assert!(error || now.namespace != was.namespace, "request {}: {} was, {} is", at, was, now);
                }
            }
        }
    }

    /// Every path a pattern matches begins as it is read to, whatever the pattern: those that
    /// read, of what the scan has to tell apart, against every short path of their letters.
    #[test]
    fn every_path_of_a_pattern_begins_as_it_is_read_to(
        pattern in prop::collection::vec(
            prop::sample::select(
                &["/", "a", "b", "|", "(", "(?:", "(?x)", "(?i:", ")", "[", "[^", "]", "\\", "*", "+", "?", "{0,1}", "{0}", "^", "$", "#", " ", "\n", "&&", "-", ".", "[:alpha:]"][..],
            ),
            1..10,
        ),
    ) {
        let pattern = format!("/{}", pattern.concat());
        if let Ok(regex) = PathPattern::regex(&pattern) {
            let mut paths = vec!["/".to_owned()];
            for _ in 0..4 {
                let longer: Vec<String> = paths.iter().flat_map(|path| ["/", "a", "b", "|"].map(|letter| format!("{path}{letter}"))).collect();
                paths.extend(longer);
                paths.sort();
                paths.dedup();
            }
            for path in paths.iter().filter(|path| regex.matches(path)) {
                prop_assert!(path.starts_with(literal(&pattern)), "{} takes {}, read as {}", pattern, path, literal(&pattern));
            }
        }
    }

    /// Of two matches whose paths are said not to meet, no path is taken by both.
    #[test]
    fn paths_said_not_to_meet_do_not(a in 0..20_usize, b in 0..20_usize) {
        let of = |at: usize| {
            let (paths, pattern) = match PATTERNS.get(at) {
                Some(pattern) => (
                    match literal(pattern) { "" => Paths::ANY, path => Paths::Beginning(path) },
                    PathPattern::regex(pattern).unwrap(),
                ),
                None => {
                    let path = PATHS[at - PATTERNS.len()];
                    (Paths::Below(path.trim_end_matches('/')), PathPattern::prefix(path).unwrap())
                }
            };
            (paths, pattern)
        };
        let ((a, takes_a), (b, takes_b)) = (of(a), of(b));
        if !a.meet(b) {
            let both = PATHS.iter().find(|path| takes_a.matches(path) && takes_b.matches(path));
            prop_assert_eq!(both, None);
        }
        prop_assert_eq!(a.meet(b), b.meet(a));
    }
}

/// Each route of a config has a name of its own, those that stand guard too.
#[test]
fn guards_are_told_apart_by_name() {
    let mut cluster = cluster();
    let hosts = "a.example.com, b.example.com";
    route(&mut cluster, ("big", "all"), 1, hosts, &prefix("/"));
    route(&mut cluster, ("big", "some"), 2, hosts, &regex("/a.*"));
    let config = within(&cluster, 0).config;
    let names: BTreeMap<&str, usize> = config
        .routes
        .iter()
        .map(|r| (r.name.as_str(), r.rules.len()))
        .collect();
    assert_eq!(names.len(), config.routes.len(), "{names:?}");
    // What is kept of `some`, `all`'s guard on each hostname, and `all`.
    assert_eq!(config.routes.len(), 4, "{names:?}");
}
