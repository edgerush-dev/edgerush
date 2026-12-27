//! What is kept in the config of the objects left out of it whose requests another could
//! take ([04 §2](../../../../docs/04-control-plane.md)): what they claim, answered an error.
//!
//! An ordinary route is little but its claim, so one kept for each would free nothing, and
//! `/` on a hostname would have every other route there left out, then `/`, for the config to
//! be a little shorter. So those of one namespace on the same listeners and hostnames are
//! kept as one route, the youngest's, which has all their matches: each writes its matches
//! alone.

use super::{Writes, written};
use edgerush_config::Route;
use edgerush_translate::{LeftOut, Object, answering_in_place, closing_in_place};
use std::collections::{BTreeMap, BTreeSet};

/// What the claims kept as one route share: their kind, their namespace, and the listeners
/// and hostnames they are on.
type Place<'a> = (&'static str, &'a str, &'a [String], Vec<&'a str>);

/// Where `route`, `object`'s, is kept with others; none for an Ingress's, each made again as
/// it is translated, or for one of no matches.
fn place<'a>(object: &'a Object, route: &'a Route) -> Option<Place<'a>> {
    let hostnames = route.hostnames.iter();
    (object.kind != "Ingress" && !route.rules.is_empty()).then(|| {
        (
            object.kind,
            object.namespace.as_str(),
            route.listeners.as_slice(),
            hostnames.map(|hostname| hostname.name.as_str()).collect(),
        )
    })
}

/// The places something has been kept in, as each object is judged in turn.
#[derive(Default)]
pub(super) struct Places<'a>(BTreeSet<Place<'a>>);

impl<'a> Places<'a> {
    /// How many bytes keeping what `object` claims writes, beside what is kept before it.
    pub(super) fn cost(&mut self, object: &'a Object, writes: &Writes<'a>) -> usize {
        if object.kind == "TLSRoute" {
            let routes = writes.tls_routes.iter();
            return routes.map(|route| written(&closing_in_place(route))).sum();
        }
        let of = |route: &&'a Route| match place(object, route) {
            Some(place) if !self.0.insert(place.clone()) => {
                let matches = route.rules.iter().flat_map(|rule| &rule.matches);
                matches.map(|matched| written(matched) + 1).sum()
            }
            _ => written(&answering_in_place(route)),
        };
        writes.routes.iter().map(of).sum()
    }
}

/// What is kept of each of `left_out`, the youngest of a namespace first, those that keep
/// their claims so said.
pub(super) fn kept(
    left_out: &[(&Object, bool)],
    writes: &BTreeMap<Object, Writes<'_>>,
) -> BTreeMap<Object, LeftOut> {
    // Each route kept, by the object whose it is, and the matches it has.
    let mut routes: BTreeMap<&Object, Vec<Route>> = BTreeMap::new();
    let mut holders: BTreeMap<Place<'_>, (&Object, usize, BTreeSet<String>)> = BTreeMap::new();
    let mut all = BTreeMap::new();
    for (object, keeps) in left_out {
        let Some(writes) = writes.get(object).filter(|_| *keeps) else {
            all.insert((*object).clone(), LeftOut::Whole);
            continue;
        };
        if object.kind == "TLSRoute" {
            let closed = writes.tls_routes.iter().map(|r| closing_in_place(r));
            all.insert((*object).clone(), LeftOut::Closing(closed.collect()));
            continue;
        }
        routes.entry(object).or_default();
        for route in &writes.routes {
            let mut claims = answering_in_place(route);
            if let Some(place) = place(object, route) {
                let at = routes.get(object).map_or(0, Vec::len);
                let (holder, at, has) = holders
                    .entry(place)
                    .or_insert_with(|| (object, at, BTreeSet::new()));
                // Of two alike, one is enough: they are answered the same.
                for rule in &mut claims.rules {
                    rule.matches.retain(|matched| {
                        serde_json::to_string(matched).map_or(true, |matched| has.insert(matched))
                    });
                }
                let held = routes.get_mut(*holder).and_then(|held| held.get_mut(*at));
                if let Some(rule) = held.and_then(|held| held.rules.first_mut()) {
                    rule.matches
                        .extend(claims.rules.into_iter().flat_map(|rule| rule.matches));
                    continue;
                }
            }
            routes.entry(object).or_default().push(claims);
        }
    }
    let answering = routes.into_iter();
    all.extend(answering.map(|(object, routes)| (object.clone(), LeftOut::Answering(routes))));
    all
}
