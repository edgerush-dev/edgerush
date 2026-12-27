//! A config held to the regular expressions a data plane compiles
//! ([04 §2](../../../../docs/04-control-plane.md)).
//!
//! A short pattern can compile to hundreds of kilobytes, and one route may state thousands,
//! so a config short enough to send could still take all of a data plane's memory. Routes
//! are left out until its patterns fit, as they are for its length: of the namespace whose
//! patterns take the most, the youngest that has any first.
//!
//! One left out keeps its hostnames alone, which no wider one's route then serves: its
//! patterns are what its matches are, so keeping those would free nothing. What its requests
//! would then go to in its own namespace, `/` for a pattern under `/admin`, answers them an
//! error instead: a [`Guard`] stands before each match that could take them, and the rest of
//! that route is served.

use super::covering::plain;
use super::{created, object_of};
use edgerush_config::{
    Config, Hostname, Match, PathMatch, PatternSizes, Route, Rule, ValueMatch, ValuePredicate,
};
use edgerush_translate::{Cluster, Guard, LeftOut, Object};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// The patterns of `written`.
fn patterns(written: &Match) -> impl Iterator<Item = &str> {
    let path = match &written.path {
        Some(PathMatch::Regex(pattern)) => Some(pattern.as_str()),
        _ => None,
    };
    let values = written.headers.iter().chain(&written.query);
    path.into_iter()
        .chain(values.filter_map(|predicate| match &predicate.value {
            ValueMatch::Regex(pattern) => Some(pattern.as_str()),
            ValueMatch::Exact(_) => None,
        }))
}

/// What a namespace's patterns take.
#[derive(Default)]
struct Namespace<'a> {
    bytes: usize,
    /// How many of its objects name each pattern.
    naming: BTreeMap<&'a str, usize>,
    /// Its objects that have patterns and are still served, the oldest first.
    objects: Vec<&'a Object>,
}

/// The objects of `cluster` to leave out of `config` for its patterns to take no more than
/// `most` bytes, each with what is kept of it. None where they fit.
pub(super) fn to_leave_out(
    config: &Config,
    cluster: &Cluster,
    sizes: &mut PatternSizes,
    most: usize,
) -> BTreeMap<Object, LeftOut> {
    let mut having: BTreeMap<Object, BTreeSet<&str>> = BTreeMap::new();
    for route in &config.routes {
        let matches = route.rules.iter().flat_map(|rule| &rule.matches);
        let mut stated = matches.flat_map(patterns).peekable();
        if stated.peek().is_some()
            && let Some(object) = object_of(&route.name)
        {
            having.entry(object).or_default().extend(stated);
        }
    }
    let distinct: BTreeSet<&str> = having.values().flatten().copied().collect();
    // None is refused: a rule with one that is was left out as it was translated.
    let sizes: BTreeMap<&str, usize> = distinct
        .into_iter()
        .map(|pattern| (pattern, sizes.bytes(pattern).unwrap_or_default()))
        .collect();
    let left: usize = sizes.values().sum();
    if left <= most {
        return BTreeMap::new();
    }
    let out = youngest_of_the_largest(&having, cluster, &sizes, left, most);
    let mut guarded = guards(config, &out, MOST_COMPARED);
    let mut claims: BTreeMap<Object, Vec<Route>> = BTreeMap::new();
    for route in &config.routes {
        if let Some(object) = object_of(&route.name).filter(|object| out.contains(object)) {
            claims.entry(object).or_default().push(Route {
                name: route.name.clone(),
                listeners: route.listeners.clone(),
                hostnames: route.hostnames.clone(),
                rules: Vec::new(),
                rate_limits: Vec::new(),
            });
        }
    }
    claims
        .into_iter()
        .map(|(object, claims)| {
            let guards = guarded.remove(&object).unwrap_or_default();
            (object, LeftOut::Guarded { claims, guards })
        })
        .collect()
}

/// One at a time the youngest object of the namespace whose patterns take the most, until
/// what is `left` is no more than `most`.
fn youngest_of_the_largest<'a>(
    having: &'a BTreeMap<Object, BTreeSet<&'a str>>,
    cluster: &Cluster,
    sizes: &BTreeMap<&str, usize>,
    mut left: usize,
    most: usize,
) -> BTreeSet<&'a Object> {
    let created = created(cluster);
    let size = |pattern: &str| sizes.get(pattern).copied().unwrap_or_default();
    // How many objects name each pattern.
    let mut naming: BTreeMap<&str, usize> = BTreeMap::new();
    let mut namespaces: BTreeMap<&str, Namespace<'_>> = BTreeMap::new();
    for (object, patterns) in having {
        let namespace = namespaces.entry(&object.namespace).or_default();
        namespace.objects.push(object);
        for pattern in patterns {
            *naming.entry(pattern).or_default() += 1;
            let here = namespace.naming.entry(pattern).or_default();
            if *here == 0 {
                namespace.bytes += size(pattern);
            }
            *here += 1;
        }
    }
    for namespace in namespaces.values_mut() {
        namespace
            .objects
            .sort_by_key(|object| (created.get(*object).cloned().flatten(), *object));
    }
    let mut by_bytes: BTreeSet<(usize, Reverse<&str>)> = namespaces
        .iter()
        .map(|(name, namespace)| (namespace.bytes, Reverse(*name)))
        .collect();
    let mut out = BTreeSet::new();
    while left > most
        && let Some((_, Reverse(name))) = by_bytes.pop_last()
    {
        let Some(namespace) = namespaces.get_mut(name) else {
            continue;
        };
        let Some(object) = namespace.objects.pop() else {
            continue;
        };
        for pattern in having.get(object).into_iter().flatten() {
            if let Some(everywhere) = naming.get_mut(pattern) {
                *everywhere = everywhere.saturating_sub(1);
                if *everywhere == 0 {
                    left = left.saturating_sub(size(pattern));
                }
            }
            if let Some(here) = namespace.naming.get_mut(pattern) {
                *here = here.saturating_sub(1);
                if *here == 0 {
                    namespace.bytes = namespace.bytes.saturating_sub(size(pattern));
                }
            }
        }
        out.insert(object);
        by_bytes.insert((namespace.bytes, Reverse(name)));
    }
    out
}

/// The most pairs of matches, one served and one left out, compared for a namespace: a tenth
/// of a second or so. Past it every match still to be judged stands for one that could take
/// a request of one left out: ten thousand beside a thousand left out come to it, and it is
/// their own namespace's requests that are answered an error.
const MOST_COMPARED: usize = 10_000_000;

/// Where the router tries a match: its path's kind and how long it is, whether it states a
/// method, how many headers and query parameters, and its route's place in the config, whose
/// order is what decides between two alike.
type Rank = (
    (u8, Reverse<usize>),
    Reverse<bool>,
    Reverse<usize>,
    Reverse<usize>,
    usize,
);

/// A match on one hostname of one listener, as the router ranks it.
struct Claim<'a> {
    object: Object,
    hostname: &'a Hostname,
    rule: &'a Rule,
    written: &'a Match,
    paths: Paths<'a>,
    rank: Rank,
    /// Whether its path is as the router compares it, so that its rank is what it says.
    plain: bool,
}

/// Which paths a match takes, as near as can be told without running a regex: more, never
/// fewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Paths<'a> {
    /// This one, with or without a `/` at its end.
    Exact(&'a str),
    /// This one and all below it, with no `/` at its end: every path is the empty one.
    Below(&'a str),
    /// Those that begin with this, in whichever segment it ends.
    Beginning(&'a str),
}

impl<'a> Paths<'a> {
    const ANY: Self = Self::Below("");

    fn of(written: &'a Match) -> Self {
        match &written.path {
            Some(PathMatch::Exact(path)) if plain(path) => Self::Exact(path.trim_end_matches('/')),
            Some(PathMatch::Prefix(path)) if plain(path) => Self::Below(path.trim_end_matches('/')),
            Some(PathMatch::Regex(pattern)) => match literal(pattern) {
                "" => Self::ANY,
                path => Self::Beginning(path),
            },
            _ => Self::ANY,
        }
    }

    /// Whether a path could be both one of these and one of `other`'s.
    fn meet(self, other: Self) -> bool {
        let below = |path: &str, above: &str| {
            path.strip_prefix(above)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        match (self, other) {
            (Self::Exact(a), Self::Exact(b)) => a == b,
            (Self::Exact(path), Self::Below(above)) | (Self::Below(above), Self::Exact(path)) => {
                below(path, above)
            }
            (Self::Below(a), Self::Below(b)) => below(a, b) || below(b, a),
            // Either may go on to be the other.
            (Self::Beginning(a), Self::Exact(b) | Self::Below(b) | Self::Beginning(b))
            | (Self::Exact(b) | Self::Below(b), Self::Beginning(a)) => {
                a.starts_with(b) || b.starts_with(a)
            }
        }
    }
}

/// How many names `predicates` have, each `read` as it is compared: the router keeps the
/// first predicate for each, and ranks a match by how many are left.
fn names(predicates: &[ValuePredicate], read: impl Fn(&str) -> String) -> usize {
    let names: BTreeSet<String> = predicates.iter().map(|p| read(&p.name)).collect();
    names.len()
}

/// What every path `pattern` matches begins with, as far as its first character that is not
/// taken as it stands; nothing where it is a choice of patterns, or is written in a way not
/// read here ([`one_sequence`]).
fn literal(pattern: &str) -> &str {
    let pattern = pattern.strip_prefix('^').unwrap_or(pattern);
    if !one_sequence(pattern) {
        return "";
    }
    let special = |character: char| r"\.+*?()|[]{}^$".contains(character) || !character.is_ascii();
    let Some(at) = pattern.find(special) else {
        return pattern;
    };
    let (before, after) = pattern.split_at_checked(at).unwrap_or((pattern, ""));
    // What says how often applies to the character before it, which may be there no times:
    // `+` may be said how often itself.
    if after.starts_with(['*', '?', '{', '+']) {
        before.get(..before.len().saturating_sub(1)).unwrap_or("")
    } else {
        before
    }
}

/// Whether `pattern` is sure to be one sequence, with no `|` but within groups. Not where it
/// has what would take the engine's own parser to tell: a flag, which can make a comment of
/// what follows, or a class with a `[` in it or a `]` first.
fn one_sequence(pattern: &str) -> bool {
    let mut depth = 0_usize;
    let mut rest = pattern.chars().peekable();
    while let Some(character) = rest.next() {
        match character {
            '\\' => {
                rest.next();
            }
            '(' => {
                depth += 1;
                if rest.next_if_eq(&'?').is_some() && rest.next() != Some(':') {
                    return false;
                }
            }
            ')' => depth = depth.saturating_sub(1),
            '|' if depth == 0 => return false,
            '[' => {
                rest.next_if_eq(&'^');
                let mut first = true;
                loop {
                    match rest.next() {
                        None | Some('[') => return false,
                        Some(']') if first => return false,
                        Some(']') => break,
                        Some('\\') => {
                            rest.next();
                        }
                        Some(_) => {}
                    }
                    first = false;
                }
            }
            _ => {}
        }
    }
    true
}

/// Where the router tries `written`, of the route at `place` of the config, the first the
/// least: an exact path, a regex, the longest prefix, a method of any gRPC service, `/`; then
/// one that states a method, more headers, more query parameters; then the earlier.
fn rank(written: &Match, place: usize) -> Rank {
    let path = match (&written.path, &written.grpc) {
        (Some(PathMatch::Exact(_)), _) => (0, Reverse(0)),
        (Some(PathMatch::Regex(_)), _) => (1, Reverse(0)),
        // A `/` at its end means nothing.
        (Some(PathMatch::Prefix(path)), _) => match path.trim_end_matches('/').len() {
            0 => (4, Reverse(0)),
            length => (2, Reverse(length)),
        },
        (None, None) => (4, Reverse(0)),
        (None, Some(grpc)) => match (&grpc.service, &grpc.method) {
            (Some(_), Some(_)) => (0, Reverse(0)),
            (Some(service), None) => (2, Reverse(service.len() + 1)),
            (None, _) => (3, Reverse(0)),
        },
    };
    (
        path,
        Reverse(written.method.is_some()),
        Reverse(names(&written.headers, |name| name.to_ascii_lowercase())),
        Reverse(names(&written.query, str::to_owned)),
        place,
    )
}

impl Claim<'_> {
    /// Whether it is ever asked for what `gone` took. The hostname of `gone` is still
    /// claimed, so one of a wider hostname is only where it is given what a narrower one's
    /// routes do not take.
    fn is_asked_after(&self, gone: &Claim<'_>) -> bool {
        self.hostname.name == gone.hostname.name || self.hostname.falls_through
    }

    /// Whether it could take a request that `gone`, which it is asked after, took: one it was
    /// not tried before for.
    fn could_take_from(&self, gone: &Claim<'_>) -> bool {
        let before =
            || self.hostname == gone.hostname && self.plain && gone.plain && self.rank < gone.rank;
        self.paths.meet(gone.paths) && !before()
    }
}

/// What stands before each match of the namespaces of `out` that could take a request of one
/// of them, by the first of them it could.
fn guards(config: &Config, out: &BTreeSet<&Object>, most: usize) -> BTreeMap<Object, Vec<Guard>> {
    let mut guards: BTreeMap<Object, Vec<Guard>> = BTreeMap::new();
    let namespaces: BTreeSet<&str> = out.iter().map(|gone| gone.namespace.as_str()).collect();
    for name in namespaces {
        // The matches of its routes, by listener and hostname, the gone apart.
        let mut gone: BTreeMap<&str, BTreeMap<&str, Vec<Claim<'_>>>> = BTreeMap::new();
        let mut there: BTreeMap<&str, BTreeMap<&str, Vec<Claim<'_>>>> = BTreeMap::new();
        for (place, route) in config.routes.iter().enumerate() {
            let Some(object) = object_of(&route.name).filter(|object| object.namespace == name)
            else {
                continue;
            };
            let claims = if out.contains(&object) {
                &mut gone
            } else {
                &mut there
            };
            for listener in &route.listeners {
                for hostname in &route.hostnames {
                    let claims = claims
                        .entry(listener)
                        .or_default()
                        .entry(&hostname.name)
                        .or_default();
                    let matches = route
                        .rules
                        .iter()
                        .flat_map(|rule| rule.matches.iter().map(move |written| (rule, written)));
                    claims.extend(matches.map(|(rule, written)| Claim {
                        object: object.clone(),
                        hostname,
                        rule,
                        written,
                        paths: Paths::of(written),
                        rank: rank(written, place),
                        plain: match &written.path {
                            Some(PathMatch::Exact(path) | PathMatch::Prefix(path)) => plain(path),
                            _ => true,
                        },
                    }));
                }
            }
        }
        let mut compared = 0;
        let gone = gone.iter_mut().flat_map(|(listener, hosts)| {
            hosts
                .iter_mut()
                .map(move |(host, claims)| (*listener, *host, claims))
        });
        for (listener, hostname, claims) in gone {
            // Of those that take the same paths, whatever could take a request of any could
            // take one of the first tried: so it alone is judged by.
            claims.sort_by_key(|claim| (claim.paths, claim.rank));
            claims.dedup_by(|a, b| a.paths == b.paths && a.hostname == b.hostname);
            let wider = super::covering::wider(hostname);
            for host in std::iter::once(hostname.to_owned()).chain(wider) {
                let Some(there) = there
                    .get_mut(listener)
                    .and_then(|hosts| hosts.get_mut(host.as_str()))
                else {
                    continue;
                };
                // One found to need a guard needs no other, so it is judged no more.
                there.retain(|claim| {
                    // All of those left out here are of the one hostname.
                    let asked = claims
                        .first()
                        .is_some_and(|gone| claim.is_asked_after(gone));
                    let mut left_out = claims.iter().filter(|_| asked);
                    let found = left_out.find(|gone| {
                        compared += 1;
                        compared > most || claim.could_take_from(gone)
                    });
                    let Some(gone) = found else {
                        return true;
                    };
                    guards
                        .entry(gone.object.clone())
                        .or_default()
                        .push(Guard::before(
                            &claim.object,
                            listener,
                            claim.hostname,
                            claim.rule,
                            claim.written,
                        ));
                    false
                });
            }
        }
    }
    guards
}

#[cfg(test)]
mod tests;
