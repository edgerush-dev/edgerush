//! A config held to what a data plane can be sent ([04 §2](../../../docs/04-control-plane.md)).
//!
//! A config is sent whole in one message, which holds so much. One namespace's objects can
//! ask for more, a route being written once for each listener it is on, and a config that
//! cannot be sent would hold up every other namespace's changes, certificates renewed among
//! them. So routes are left out until it fits, each said so in its status: of the namespace
//! whose routes take the most, the youngest first, so that what others may write takes
//! nothing from a namespace that takes little. A config that fits is measured and no more.
//!
//! One left out goes whole, but where another route of its namespace, still served, could
//! take its requests ([`covering`]): `/admin` under an AuthPolicy would be served by `/`
//! under none. Such a one keeps what it claims and answers it an error, for as long as that
//! other is served.
//!
//! Only routes are left out, so only where routes are what makes it long: where all else, the
//! data plane's settings and its listeners, takes more than half of what may be sent, routes
//! that did nothing to it would pay for it, and the config is left too long, for the last to
//! be kept.

use claims::Places;
use covering::Covering;
use edgerush_config::{
    Backend, Config, Filter, PatternSizes, Route, RuleAccess, RuleMethod, TlsRoute,
};
use edgerush_control_stream::json_len;
use edgerush_translate::{
    AcceptedPolicy, Cluster, LeftOut, Object, Plane, Translation, translate_without,
};
use k8s_openapi::api::networking::v1::Ingress;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

mod claims;
mod covering;
mod regexes;

/// What there is room for in a data plane, in bytes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Room {
    /// For its config, as JSON.
    pub(crate) config: usize,
    /// For the config's regular expressions, compiled.
    pub(crate) regexes: usize,
}

/// `cluster` translated for `plane`, from the versions of RateLimitPolicies `accepted`, with
/// the routes left out that must be for its config to be no longer than there is `room` for. One
/// that is longer for more than its routes is as it is, for the caller to refuse. Before
/// that, with those left out that must be for its patterns to fit ([`regexes`]).
pub(crate) fn fitted(
    plane: &Plane,
    cluster: &Cluster,
    accepted: &[AcceptedPolicy],
    room: Room,
    sizes: &mut PatternSizes,
) -> Translation {
    let most = room.config;
    let nothing = BTreeMap::new();
    let mut whole = translate_without(plane, cluster, accepted, &nothing, sizes);
    let unfit = regexes::to_leave_out(&whole.config, cluster, sizes, room.regexes);
    if !unfit.is_empty() {
        whole = translate_without(plane, cluster, accepted, &unfit, sizes);
    }
    let bytes = written(&whole.config);
    if bytes <= most {
        return whole;
    }
    // Each pass leaves out as much as it is over by, as near as can be told from what each
    // route is written as, and one route more than the last, or is the last itself.
    let mut wanted = most;
    loop {
        let (mut left_out, left) = to_leave_out(&whole.config, cluster, bytes, wanted, most);
        if left_out.is_empty() {
            return whole;
        }
        for (object, left) in &unfit {
            let LeftOut::Guarded { claims, guards } = left else {
                continue;
            };
            // What is kept of its hostnames, all it had here, may be what makes way.
            let claims = match left_out.remove(object) {
                Some(LeftOut::Answering(kept)) => kept,
                Some(_) => Vec::new(),
                None => claims.clone(),
            };
            let guards = guards.clone();
            left_out.insert(object.clone(), LeftOut::Guarded { claims, guards });
        }
        let translation = translate_without(plane, cluster, accepted, &left_out, sizes);
        let over = written(&translation.config).saturating_sub(most);
        if over == 0 || left > wanted {
            return translation;
        }
        wanted = left.saturating_sub(over);
    }
}

/// How many bytes `value` is, written as JSON: a config, or a part of one, which always can
/// be; one that could not would be refused as it is offered.
fn written(value: &impl serde::Serialize) -> usize {
    json_len(value).unwrap_or_default()
}

/// What an object's routes write into the config.
#[derive(Default)]
struct Writes<'a> {
    /// Its own routes, and their bytes.
    routes: Vec<&'a Route>,
    tls_routes: Vec<&'a TlsRoute>,
    own: usize,
    /// What they name of what routes share, an upstream, an issuer, CORS or a list of addresses, each written
    /// once however many name it.
    shared: BTreeSet<Shared<'a>>,
}

/// What routes share, by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Shared<'a> {
    Upstream(&'a str),
    Issuer(&'a str),
    Cors(&'a str),
    AddressList(&'a str),
}

/// What a namespace's routes write.
#[derive(Default)]
struct Namespace<'a> {
    bytes: usize,
    /// How many of its objects name each shared part.
    naming: BTreeMap<Shared<'a>, usize>,
    /// Its objects still served, the oldest first.
    objects: Vec<&'a Object>,
    /// For each of its objects, the oldest first, the oldest of those older that could take
    /// its requests, by its place among them. Found once one of them is to be left out.
    covers: Option<Vec<Option<usize>>>,
    /// The objects left out whose claims are kept until the one at each place is left out
    /// too, as it is the last served that could take their requests; and the bytes of each.
    kept: BTreeMap<usize, Vec<(&'a Object, usize)>>,
}

/// The objects of `cluster` to leave out of `config`, of `bytes`, for it to be no longer than
/// `wanted`, each with what is kept of it, and how long it is then: one at a time the
/// youngest of the namespace whose objects write the most, until so much is no longer
/// written, or no object is left. None where what no object that may be left out writes
/// takes more than half of `most`, what may be sent.
fn to_leave_out(
    config: &Config,
    cluster: &Cluster,
    bytes: usize,
    wanted: usize,
    most: usize,
) -> (BTreeMap<Object, LeftOut>, usize) {
    let writes = writes(config);
    let created = created(cluster);
    let size = |shared: &Shared<'_>| match shared {
        Shared::Upstream(name) => config.upstreams.get(*name).map_or(0, written),
        Shared::Issuer(name) => config.issuers.get(*name).map_or(0, written),
        Shared::Cors(name) => config.cors.get(*name).map_or(0, written),
        Shared::AddressList(name) => config.address_lists.get(*name).map_or(0, written),
    };
    // Every shared part's size and how many objects name it.
    let mut parts: BTreeMap<Shared<'_>, (usize, usize)> = BTreeMap::new();
    let mut namespaces: BTreeMap<&str, Namespace<'_>> = BTreeMap::new();
    for (object, writes) in &writes {
        let namespace = namespaces.entry(&object.namespace).or_default();
        namespace.bytes += writes.own;
        namespace.objects.push(object);
        for shared in &writes.shared {
            let (bytes, naming) = parts.entry(*shared).or_insert_with(|| (size(shared), 0));
            *naming += 1;
            let here = namespace.naming.entry(*shared).or_default();
            if *here == 0 {
                namespace.bytes += *bytes;
            }
            *here += 1;
        }
    }
    let own: usize = writes.values().map(|writes| writes.own).sum();
    let shared: usize = parts.values().map(|(bytes, _)| bytes).sum();
    if bytes.saturating_sub(own + shared) > most / 2 {
        return (BTreeMap::new(), bytes);
    }
    let securing = securing(cluster);
    for namespace in namespaces.values_mut() {
        // As routes are ranked, so that the last is the one that gives way to every other.
        namespace
            .objects
            .sort_by_key(|object| (created.get(*object).cloned().flatten(), *object));
    }
    // By how much each writes; of two alike, the first by name.
    let mut by_bytes: BTreeSet<(usize, Reverse<&str>)> = namespaces
        .iter()
        .map(|(name, namespace)| (namespace.bytes, Reverse(*name)))
        .collect();
    // Each left out, in turn, and those of them that keep what they claim.
    let (mut left_out, mut keeping) = (Vec::new(), BTreeSet::new());
    let mut places = Places::default();
    let mut left = bytes;
    while left > wanted
        && let Some((_, Reverse(name))) = by_bytes.pop_last()
    {
        let Some(namespace) = namespaces.get_mut(name) else {
            continue;
        };
        if namespace.covers.is_none() {
            namespace.covers = Some(covers(&namespace.objects, &writes, &securing));
        }
        let Some(object) = namespace.objects.pop() else {
            continue;
        };
        let place = namespace.objects.len();
        let mut freed = 0;
        if let Some(writes) = writes.get(object) {
            freed += writes.own;
            namespace.bytes = namespace.bytes.saturating_sub(writes.own);
            for shared in &writes.shared {
                let Some((bytes, naming)) = parts.get_mut(shared) else {
                    continue;
                };
                *naming = naming.saturating_sub(1);
                if *naming == 0 {
                    freed += *bytes;
                }
                if let Some(here) = namespace.naming.get_mut(shared) {
                    *here = here.saturating_sub(1);
                    if *here == 0 {
                        namespace.bytes = namespace.bytes.saturating_sub(*bytes);
                    }
                }
            }
        }
        left = left.saturating_sub(freed);
        // Those that kept their claims from it alone need them no longer.
        for (kept, claims) in namespace.kept.remove(&place).unwrap_or_default() {
            keeping.remove(kept);
            left = left.saturating_sub(claims);
            namespace.bytes = namespace.bytes.saturating_sub(claims);
        }
        let covers = namespace.covers.as_deref().unwrap_or_default();
        if let (Some(last), Some(writes)) =
            (covers.get(place).copied().flatten(), writes.get(object))
        {
            let claims = places.cost(object, writes);
            keeping.insert(object);
            let kept = namespace.kept.entry(last).or_default();
            kept.push((object, claims));
            left += claims;
            namespace.bytes += claims;
        }
        left_out.push(object);
        by_bytes.insert((namespace.bytes, Reverse(name)));
    }
    let left_out: Vec<(&Object, bool)> = left_out
        .into_iter()
        .map(|object| (object, keeping.contains(object)))
        .collect();
    (claims::kept(&left_out, &writes), left)
}

/// For each of a namespace's `objects`, the oldest first, the place of the oldest of those
/// before it that could take its requests, were it not there. One of `securing` is taken to
/// be covered by any that shares a hostname with it: it holds the certificate that has the
/// other served over HTTPS and sent there.
fn covers(
    objects: &[&Object],
    writes: &BTreeMap<Object, Writes<'_>>,
    securing: &BTreeSet<Object>,
) -> Vec<Option<usize>> {
    let mut covering = Covering::default();
    let of = |(place, object): (usize, &&Object)| {
        let writes = writes.get(*object)?;
        let whole_hosts = securing.contains(*object);
        let oldest = covering.oldest(&writes.routes, &writes.tls_routes, whole_hosts);
        covering.add(place, &writes.routes, &writes.tls_routes);
        oldest
    };
    objects.iter().enumerate().map(of).collect()
}

/// The Ingresses of `cluster` that state a certificate for a host.
fn securing(cluster: &Cluster) -> BTreeSet<Object> {
    let secures = |ingress: &&Ingress| {
        let tls = ingress.spec.as_ref().and_then(|spec| spec.tls.as_ref());
        tls.is_some_and(|tls| !tls.is_empty())
    };
    cluster
        .ingresses
        .iter()
        .filter(secures)
        .map(|ingress| object("Ingress", &ingress.metadata))
        .collect()
}

/// What each object that may be left out writes into `config`: those whose names its routes
/// have, and not the Gateway's own claims.
fn writes(config: &Config) -> BTreeMap<Object, Writes<'_>> {
    let mut writes: BTreeMap<Object, Writes<'_>> = BTreeMap::new();
    for route in &config.routes {
        let Some(object) = object_of(&route.name) else {
            continue;
        };
        let entry = writes.entry(object).or_default();
        entry.own += written(route);
        entry.routes.push(route);
        for rule in &route.rules {
            let backends = rule.forward.iter().flat_map(|forward| &forward.backends);
            entry.shared.extend(backends.filter_map(upstream));
            entry
                .shared
                .extend(rule.filters.iter().filter_map(|filter| match filter {
                    Filter::RequestMirror(mirror) => Some(Shared::Upstream(&mirror.upstream)),
                    _ => None,
                }));
            entry
                .shared
                .extend(rule.cors.iter().map(|name| Shared::Cors(name)));
            entry.shared.extend(lists(rule.access.as_ref()));
            let Some(auth) = &rule.auth else {
                continue;
            };
            if let Some(external) = &auth.external {
                entry.shared.insert(Shared::Upstream(&external.upstream));
            }
            if let Some(RuleMethod::Jwt(jwt)) = &auth.method {
                let issuers = jwt.issuers.iter();
                entry
                    .shared
                    .extend(issuers.map(|name| Shared::Issuer(name)));
            }
        }
    }
    for route in &config.tls_routes {
        let Some(object) = object_of(&route.name) else {
            continue;
        };
        let entry = writes.entry(object).or_default();
        entry.own += written(route);
        entry.tls_routes.push(route);
        entry
            .shared
            .extend(route.backends.iter().filter_map(upstream));
        entry.shared.extend(lists(route.access.as_ref()));
    }
    writes
}

/// The lists of addresses `access` names.
fn lists(access: Option<&RuleAccess>) -> impl Iterator<Item = Shared<'_>> {
    access
        .into_iter()
        .flat_map(|access| access.allow.iter().chain(&access.deny))
        .map(|name| Shared::AddressList(name))
}

/// The upstream `backend` names, if it is not invalid.
fn upstream(backend: &Backend) -> Option<Shared<'_>> {
    backend.upstream.as_deref().map(Shared::Upstream)
}

/// The object a config's route of this name is of: `<kind>/<namespace>/<name>/…`, the kind
/// in lower case; none for one that is no object's.
fn object_of(route: &str) -> Option<Object> {
    let mut parts = route.split('/');
    let kind = match parts.next()? {
        "ingress" => "Ingress",
        "httproute" => "HTTPRoute",
        "grpcroute" => "GRPCRoute",
        "tlsroute" => "TLSRoute",
        _ => return None,
    };
    Some(Object {
        kind,
        namespace: parts.next()?.to_owned(),
        name: parts.next()?.to_owned(),
    })
}

/// The object of `kind` whose metadata is `metadata`.
fn object(kind: &'static str, metadata: &ObjectMeta) -> Object {
    Object {
        kind,
        namespace: metadata.namespace.clone().unwrap_or_default(),
        name: metadata.name.clone().unwrap_or_default(),
    }
}

/// When each object of `cluster` that may be left out was created, where it says.
fn created(cluster: &Cluster) -> BTreeMap<Object, Option<Time>> {
    let of = |kind: &'static str, metadata: &ObjectMeta| {
        (object(kind, metadata), metadata.creation_timestamp.clone())
    };
    let ingresses = cluster.ingresses.iter();
    let http = cluster.http_routes.iter();
    let grpc = cluster.grpc_routes.iter();
    let tls = cluster.tls_routes.iter();
    ingresses
        .map(|ingress| of("Ingress", &ingress.metadata))
        .chain(http.map(|route| of("HTTPRoute", &route.metadata)))
        .chain(grpc.map(|route| of("GRPCRoute", &route.metadata)))
        .chain(tls.map(|route| of("TLSRoute", &route.metadata)))
        .collect()
}

#[cfg(test)]
mod tests;
