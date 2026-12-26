//! A config held to what a data plane can be sent ([04 §2](../../../docs/04-control-plane.md)).
//!
//! A config is sent whole in one message, which holds so much. One namespace's objects can
//! ask for more, a route being written once for each listener it is on, and a config that
//! cannot be sent would hold up every other namespace's changes, certificates renewed among
//! them. So routes are left out until it fits, each said so in its status: of the namespace
//! whose routes take the most, the youngest first, so that what others may write takes
//! nothing from a namespace that takes little. A config that fits is measured and no more.
//!
//! Only routes are left out, so only where routes are what makes it long: where all else, the
//! data plane's settings and its listeners, takes more than half of what may be sent, routes
//! that did nothing to it would pay for it, and the config is left too long, for the last to
//! be kept.

use edgerush_config::{Backend, Config, Filter, RuleMethod};
use edgerush_control_stream::json_len;
use edgerush_translate::{
    AcceptedPolicy, Cluster, Object, Plane, Translation, translate_from, translate_without,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// `cluster` translated for `plane`, from the versions of RateLimitPolicies `accepted`, with
/// the routes left out that must be for its config to be at most `most` bytes of JSON. One
/// that is longer for more than its routes is as it is, for the caller to refuse.
pub(crate) fn fitted(
    plane: &Plane,
    cluster: &Cluster,
    accepted: &[AcceptedPolicy],
    most: usize,
) -> Translation {
    let mut translation = translate_from(plane, cluster, accepted);
    let mut left_out = BTreeSet::new();
    // Each pass leaves out as much as it is over by, as near as can be told from what each
    // route is written as, and one route at least, or is the last.
    loop {
        let bytes = written(&translation.config);
        if bytes <= most {
            return translation;
        }
        let more = to_leave_out(&translation.config, cluster, bytes, most);
        if more.is_empty() {
            return translation;
        }
        left_out.extend(more);
        translation = translate_without(plane, cluster, accepted, &left_out);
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
    /// Its own routes' bytes.
    own: usize,
    /// What they name of what routes share, an upstream or an issuer, each written once
    /// however many name it.
    shared: BTreeSet<Shared<'a>>,
}

/// What routes share, by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Shared<'a> {
    Upstream(&'a str),
    Issuer(&'a str),
}

/// What a namespace's routes write.
#[derive(Default)]
struct Namespace<'a> {
    bytes: usize,
    /// How many of its objects name each shared part.
    naming: BTreeMap<Shared<'a>, usize>,
    /// Its objects, the oldest first.
    objects: Vec<Object>,
}

/// The objects of `cluster` to leave out of `config`, of `bytes`, for it to be no longer than
/// `most`: one at a time the youngest of the namespace whose objects write the most, until
/// so much is no longer written, or no object is left. None where what no object that may be
/// left out writes takes more than half of `most`.
fn to_leave_out(config: &Config, cluster: &Cluster, bytes: usize, most: usize) -> BTreeSet<Object> {
    let writes = writes(config);
    let created = created(cluster);
    let size = |shared: &Shared<'_>| match shared {
        Shared::Upstream(name) => config.upstreams.get(*name).map_or(0, written),
        Shared::Issuer(name) => config.issuers.get(*name).map_or(0, written),
    };
    // Every shared part's size and how many objects name it.
    let mut parts: BTreeMap<Shared<'_>, (usize, usize)> = BTreeMap::new();
    let mut namespaces: BTreeMap<&str, Namespace<'_>> = BTreeMap::new();
    for (object, writes) in &writes {
        let namespace = namespaces.entry(&object.namespace).or_default();
        namespace.bytes += writes.own;
        namespace.objects.push(object.clone());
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
        return BTreeSet::new();
    }
    let over = bytes.saturating_sub(most);
    for namespace in namespaces.values_mut() {
        // As routes are ranked, so that the last is the one that gives way to every other.
        namespace
            .objects
            .sort_by_key(|object| (created.get(object).cloned().flatten(), object.clone()));
    }
    // By how much each writes; of two alike, the first by name.
    let mut by_bytes: BTreeSet<(usize, Reverse<&str>)> = namespaces
        .iter()
        .map(|(name, namespace)| (namespace.bytes, Reverse(*name)))
        .collect();
    let (mut left_out, mut freed) = (BTreeSet::new(), 0);
    while freed < over
        && let Some((_, Reverse(name))) = by_bytes.pop_last()
    {
        let Some(namespace) = namespaces.get_mut(name) else {
            continue;
        };
        let Some(object) = namespace.objects.pop() else {
            continue;
        };
        if let Some(writes) = writes.get(&object) {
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
        left_out.insert(object);
        by_bytes.insert((namespace.bytes, Reverse(name)));
    }
    left_out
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
        for rule in &route.rules {
            let backends = rule.forward.iter().flat_map(|forward| &forward.backends);
            entry.shared.extend(backends.filter_map(upstream));
            entry
                .shared
                .extend(rule.filters.iter().filter_map(|filter| match filter {
                    Filter::RequestMirror(mirror) => Some(Shared::Upstream(&mirror.upstream)),
                    _ => None,
                }));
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
        entry
            .shared
            .extend(route.backends.iter().filter_map(upstream));
    }
    writes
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

/// When each object of `cluster` that may be left out was created, where it says.
fn created(cluster: &Cluster) -> BTreeMap<Object, Option<Time>> {
    let of = |kind: &'static str, metadata: &ObjectMeta| {
        let object = Object {
            kind,
            namespace: metadata.namespace.clone().unwrap_or_default(),
            name: metadata.name.clone().unwrap_or_default(),
        };
        (object, metadata.creation_timestamp.clone())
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
