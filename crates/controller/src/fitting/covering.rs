//! Which of a namespace's routes could take the requests of one left out of the config
//! ([04 §2](../../../../docs/04-control-plane.md)): `/` on a hostname takes what `/admin`
//! there no longer does, and would serve it with none of what `/admin` asked first. Judged by
//! listener, hostname and path alone, and where those do not tell, as if it could.

use edgerush_config::{Hostname, Match, PathMatch, Route, TlsRoute};
use std::collections::BTreeMap;

/// The routes of one namespace's objects, added the oldest first, each object by its place
/// in that order: for one left out, whose requests go to those older that are still served,
/// the last of them to be left out in its turn is the oldest.
#[derive(Default)]
pub(super) struct Covering<'a> {
    /// By listener and hostname.
    http: BTreeMap<(&'a str, &'a str), Paths<'a>>,
    tls: BTreeMap<(&'a str, &'a str), usize>,
}

/// The oldest object with each kind of path on a hostname.
struct Paths<'a> {
    any: usize,
    /// Of a path that says nothing of which it takes ([`At::Unknown`]).
    unknown: Option<usize>,
    prefix: BTreeMap<&'a str, usize>,
    exact: BTreeMap<&'a str, usize>,
}

/// Where a match's paths are.
enum At<'a> {
    Exact(&'a str),
    /// This path and all below it, with no `/` at its end: every path is the empty one.
    Below(&'a str),
    /// A regular expression's, a gRPC method's, or one written another way than it is
    /// compared: any path.
    Unknown,
}

impl<'a> At<'a> {
    fn of(written: &'a Match) -> Self {
        match (&written.path, &written.grpc) {
            (Some(PathMatch::Exact(path)), _) if plain(path) => {
                Self::Exact(path.trim_end_matches('/'))
            }
            (Some(PathMatch::Prefix(path)), _) if plain(path) => {
                Self::Below(path.trim_end_matches('/'))
            }
            _ => Self::Unknown,
        }
    }
}

impl<'a> Covering<'a> {
    /// Adds the object at `place`, younger than every one added, of `routes` and `tls_routes`.
    pub(super) fn add(&mut self, place: usize, routes: &[&'a Route], tls_routes: &[&'a TlsRoute]) {
        for route in routes {
            for (listener, hostname) in claims(&route.listeners, &route.hostnames) {
                let paths = self
                    .http
                    .entry((listener, hostname))
                    .or_insert_with(|| Paths {
                        any: place,
                        unknown: None,
                        prefix: BTreeMap::new(),
                        exact: BTreeMap::new(),
                    });
                for written in route.rules.iter().flat_map(|rule| &rule.matches) {
                    match At::of(written) {
                        At::Exact(path) => {
                            paths.exact.entry(path).or_insert(place);
                        }
                        At::Below(path) => {
                            paths.prefix.entry(path).or_insert(place);
                        }
                        At::Unknown => {
                            paths.unknown.get_or_insert(place);
                        }
                    }
                }
            }
        }
        for route in tls_routes {
            for claim in claims(&route.listeners, &route.hostnames) {
                self.tls.entry(claim).or_insert(place);
            }
        }
    }

    /// The oldest of the objects added that could take a request, or a connection, of an
    /// object of `routes` and `tls_routes`, were it not there: one on the same listener that
    /// claims the same hostname, on a path that takes in a path of it, or a hostname that
    /// takes in its own, whatever the path. With `whole_hosts`, one that claims the same
    /// hostname on any path.
    pub(super) fn oldest(
        &self,
        routes: &[&Route],
        tls_routes: &[&TlsRoute],
        whole_hosts: bool,
    ) -> Option<usize> {
        let http = routes.iter().flat_map(|route| {
            claims(&route.listeners, &route.hostnames).flat_map(move |(listener, hostname)| {
                let same = self.http.get(&(listener, hostname)).and_then(|paths| {
                    if whole_hosts {
                        return Some(paths.any);
                    }
                    let matches = route.rules.iter().flat_map(|rule| &rule.matches);
                    matches.filter_map(|written| paths.oldest(written)).min()
                });
                let wider = wider(hostname)
                    .filter_map(move |wider| Some(self.http.get(&(listener, wider.as_str()))?.any));
                same.into_iter().chain(wider)
            })
        });
        let tls = tls_routes.iter().flat_map(|route| {
            claims(&route.listeners, &route.hostnames).flat_map(move |(listener, hostname)| {
                let same = self.tls.get(&(listener, hostname)).copied();
                let wider = wider(hostname)
                    .filter_map(move |wider| self.tls.get(&(listener, wider.as_str())).copied());
                same.into_iter().chain(wider)
            })
        });
        http.chain(tls).min()
    }
}

impl Paths<'_> {
    /// The oldest object of a path that takes in one of `written`.
    fn oldest(&self, written: &Match) -> Option<usize> {
        let (path, exact) = match At::of(written) {
            At::Exact(path) | At::Below(path) => (path, self.exact.get(path).copied()),
            At::Unknown => return Some(self.any),
        };
        let above = std::iter::successors(Some(path), |path| {
            path.rfind('/').and_then(|at| path.get(..at))
        });
        above
            .filter_map(|path| self.prefix.get(path).copied())
            .chain(exact)
            .chain(self.unknown)
            .min()
    }
}

/// Whether `path` is written as the router compares it: of the characters that stand in a
/// path as they are, and so none that it would write another way (03 §11).
pub(super) fn plain(path: &str) -> bool {
    let stands = |byte: u8| byte.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=:@".contains(&byte);
    path.bytes().all(stands) && !path.contains("//")
}

/// Each listener with each hostname of a route.
fn claims<'a>(
    listeners: &'a [String],
    hostnames: &'a [Hostname],
) -> impl Iterator<Item = (&'a str, &'a str)> {
    listeners.iter().flat_map(move |listener| {
        hostnames
            .iter()
            .map(move |hostname| (listener.as_str(), hostname.name.as_str()))
    })
}

/// The hostnames that take in all `hostname` does and more: a wildcard at each label above
/// it, and `*`.
pub(super) fn wider(hostname: &str) -> impl Iterator<Item = String> + '_ {
    let name = hostname.strip_prefix("*.").unwrap_or(hostname);
    let above = name
        .match_indices('.')
        .filter_map(move |(at, _)| name.get(at + 1..))
        .map(|parent| format!("*.{parent}"));
    above.chain((hostname != "*").then(|| "*".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::Covering;
    use edgerush_config::{Hostname, Match, PathMatch, Route, Rule, Wildcard};
    use proptest::prelude::*;

    /// A route on `hostname` of the one match `path`.
    fn route(hostname: &str, path: PathMatch) -> Route {
        let matches = vec![Match {
            path: Some(path),
            grpc: None,
            method: None,
            headers: Vec::new(),
            query: Vec::new(),
        }];
        Route {
            name: String::new(),
            listeners: vec!["port-80".to_owned()],
            hostnames: vec![Hostname {
                name: hostname.to_owned(),
                wildcard: hostname.starts_with("*.").then_some(Wildcard::AnyLabels),
                falls_through: false,
            }],
            rules: vec![Rule {
                matches,
                filters: Vec::new(),
                forward: None,
                redirect: None,
                paths: None,
                rate_limits: Vec::new(),
                access: None,
                auth: None,
                cors: None,
                compression: None,
            }],
            rate_limits: Vec::new(),
        }
    }

    /// How specific `hostname` is, if it takes `host`.
    fn takes_host(hostname: &str, host: &str) -> Option<usize> {
        match hostname.strip_prefix('*') {
            None => (hostname == host).then_some(usize::MAX),
            Some(suffix) => host.ends_with(suffix).then_some(suffix.len()),
        }
    }

    /// How a path ranks among those of a hostname, if it takes `path`.
    fn takes_path(written: &PathMatch, path: &str) -> Option<(bool, usize)> {
        match written {
            PathMatch::Exact(exact) => (exact == path).then_some((true, exact.len())),
            PathMatch::Prefix(prefix) => {
                let prefix = prefix.trim_end_matches('/');
                let below = path.strip_prefix(prefix)?;
                (below.is_empty() || below.starts_with('/')).then_some((false, prefix.len()))
            }
            PathMatch::Regex(_) => Some((false, 1)),
        }
    }

    /// The place of the route of `routes` that serves `path` on `host`: of the most
    /// specific hostname that takes the host, whether or not a path there takes the path,
    /// the highest ranked, then the oldest.
    fn serves(routes: &[(usize, &Route)], host: &str, path: &str) -> Option<usize> {
        let named = |route: &Route| takes_host(&route.hostnames[0].name, host);
        let most = routes.iter().filter_map(|(_, route)| named(route)).max()?;
        let there = routes
            .iter()
            .filter(|(_, route)| named(route) == Some(most));
        there
            .filter_map(|(place, route)| {
                let written = route.rules[0].matches[0].path.as_ref().unwrap();
                Some((takes_path(written, path)?, std::cmp::Reverse(*place)))
            })
            .max()
            .map(|(_, place)| place.0)
    }

    const HOSTNAMES: [&str; 5] = [
        "*",
        "*.example.com",
        "*.a.example.com",
        "a.example.com",
        "b.a.example.com",
    ];
    const PATHS: [&str; 7] = ["/", "/a", "/a/", "/a/b", "/ab", "/a/b/c", "/b"];

    fn written() -> impl Strategy<Value = Route> {
        let hostname = prop::sample::select(&HOSTNAMES[..]);
        let path = prop::sample::select(&PATHS[..]);
        (hostname, path, 0..7u8).prop_map(|(hostname, path, kind)| {
            let path = match kind {
                0 => PathMatch::Regex(".*".to_owned()),
                1 | 2 => PathMatch::Exact(path.to_owned()),
                _ => PathMatch::Prefix(path.to_owned()),
            };
            route(hostname, path)
        })
    }

    /// A path the router writes another way is taken to be any: `/café` is `/caf%C3%A9` to
    /// it, and takes the requests of whatever is under that.
    #[test]
    fn a_path_written_another_way_could_take_any() {
        let prefix = |path: &str| route("a.example.com", PathMatch::Prefix(path.to_owned()));
        for (older, covers) in [("/café", true), ("/caf%c3%a9", true), ("/coffee", false)] {
            let (older, left) = (prefix(older), prefix("/caf%C3%A9/menu"));
            let plain = prefix("/tea");
            let mut covering = Covering::default();
            covering.add(0, &[&older], &[]);
            assert_eq!(covering.oldest(&[&plain], &[], false), covers.then_some(0));
            // Nor is it known what one so written is under.
            assert_eq!(covering.oldest(&[&left], &[], false), Some(0));
        }
    }

    proptest! {
        /// Whatever request the youngest route serves, whichever route would serve it were
        /// the youngest not there is found, or one older: asked of every host and path
        /// there is, of a router that looks through every route.
        #[test]
        fn whichever_route_would_serve_instead_is_found(
            routes in prop::collection::vec(written(), 1..6),
        ) {
            let all: Vec<(usize, &Route)> = routes.iter().enumerate().collect();
            let (last, older) = all.split_last().unwrap();
            let mut covering = Covering::default();
            for (place, route) in older {
                covering.add(*place, &[route], &[]);
            }
            let found = covering.oldest(&[last.1], &[], false);
            for host in ["example.com", "x.example.com", "a.example.com", "b.a.example.com", "x"] {
                for path in PATHS.iter().chain(&["/x", "/a/x"]) {
                    if serves(&all, host, path) != Some(last.0) {
                        continue;
                    }
                    if let Some(instead) = serves(older, host, path) {
                        prop_assert!(
                            found.is_some_and(|found| found <= instead),
                            "{host}{path}: {instead}, found {found:?}"
                        );
                    }
                }
            }
        }
    }
}
