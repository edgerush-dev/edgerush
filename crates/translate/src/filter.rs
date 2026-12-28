//! Filters ([04 §4](../../../docs/04-control-plane.md)): what a route's rule asks for by
//! naming them, in filters of type `ExtensionRef`, that Gateway API has no filter for; and
//! what an Ingress asks for on all its paths, by naming them in an annotation (04 §5).
//!
//! **Never skipped**: a rule naming one that is not there, or a kind EdgeRush does not have,
//! has a reference that cannot be followed, and answers an error for all it matches until it
//! can be; one naming what it cannot take is a rule with an invalid filter (04 §2).

use crate::cluster::Indexed;
use crate::{RefProblem, RefReason, http_route};
use edgerush_config::Cors;
use edgerush_filters::cors::CorsError;
use edgerush_gateway_api::http_route::{HTTPRoute, HTTPRouteRulesFiltersCors};
use edgerush_planes::filter::{Filter, FilterCors, FilterSpec};
use k8s_openapi::Resource;

/// A filter a rule names: its group, kind and name, in the rule's own namespace.
pub(crate) struct Naming<'a> {
    pub(crate) group: &'a str,
    pub(crate) kind: &'a str,
    pub(crate) name: &'a str,
}

impl<'a> Naming<'a> {
    /// The Filter `name`: all an Ingress says of one.
    pub(crate) fn ours(name: &'a str) -> Self {
        Self {
            group: Filter::GROUP,
            kind: Filter::KIND,
            name,
        }
    }
}

/// What a rule asks for by the Filters it names.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Asked {
    /// Browsers' grpc-web calls bridged to its backends.
    pub(crate) grpc_web: bool,
    /// The rule's CORS, and the name the config states it by: the Filter's, so that it is
    /// written once however many rules name it.
    pub(crate) cors: Option<(String, Cors)>,
}

/// Why a rule cannot have the filters it names.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unserved {
    /// Some are not there, or of a kind EdgeRush does not have, each said.
    Unresolved(Vec<RefProblem>),
    /// All are there, and one cannot be taken.
    Invalid(String),
}

impl Unserved {
    /// Why, whichever it is, no longer for many than for one: the first that is not there, and
    /// how many others are not. An Ingress says it of each of its paths, which are as many as
    /// fit in it.
    pub(crate) fn in_short(self) -> String {
        match self {
            Self::Unresolved(missing) => match missing.as_slice() {
                [first, others @ ..] if !others.is_empty() => {
                    format!("{}, nor {} more it names", first.why, others.len())
                }
                missing => missing.iter().map(|only| only.why.as_str()).collect(),
            },
            Self::Invalid(why) => why,
        }
    }
}

/// The one setting a Filter states.
enum Setting {
    GrpcWeb,
    Cors(Cors),
}

/// The setting `spec` states, or why it cannot be taken: its CRD has it state exactly one,
/// and the data plane would refuse some that the CRD's schema lets by.
fn setting(spec: &FilterSpec) -> Result<Setting, String> {
    let FilterSpec { cors, grpc_web } = spec;
    match (cors, grpc_web) {
        (Some(written), None) => {
            let cors = cors_of(written);
            match refused(&cors) {
                None => Ok(Setting::Cors(cors)),
                Some(why) => Err(format!(
                    "states cors that the data plane would refuse: {why}"
                )),
            }
        }
        (None, Some(_)) => Ok(Setting::GrpcWeb),
        (None, None) => Err("states no setting".to_owned()),
        (Some(_), Some(_)) => {
            Err("states cors and grpcWeb, and a filter states one setting".to_owned())
        }
    }
}

/// Why the data plane would refuse `cors`, if it would, judged by its own code.
fn refused(cors: &Cors) -> Option<CorsError> {
    fn list(list: &[String]) -> impl Iterator<Item = &str> {
        list.iter().map(String::as_str)
    }
    edgerush_filters::cors::Cors::new(
        list(&cors.allow_origins),
        list(&cors.allow_methods),
        list(&cors.allow_headers),
        list(&cors.expose_headers),
        cors.allow_credentials,
        cors.max_age_s,
    )
    .err()
}

/// A Filter's CORS as the config has it: an HTTPRoute's filter's fields, read as they are.
fn cors_of(written: &FilterCors) -> Cors {
    let FilterCors {
        allow_credentials,
        allow_headers,
        allow_methods,
        allow_origins,
        expose_headers,
        max_age,
    } = written.clone();
    http_route::cors(&HTTPRouteRulesFiltersCors {
        allow_credentials,
        allow_headers,
        allow_methods,
        allow_origins,
        expose_headers,
        max_age,
    })
}

/// Why the data plane would refuse the Filter `spec` says, alone, if it would: what the
/// admission webhook asks (04 §3). Which rules name it, and whether they can take it, is for
/// their routes' status to say.
#[must_use]
pub fn filter_refused_alone(spec: &FilterSpec) -> Option<String> {
    setting(spec).err()
}

/// What the filters `naming`, named by a rule of an object of `kind` and `namespace`, ask for
/// together; or why the rule cannot have them. Their order means nothing, as the data plane
/// does each thing in its own place (03 §5), so two of one setting are refused; and so is
/// CORS for an HTTPRoute, which has a filter of its own for it.
pub(crate) fn asked<'a>(
    naming: impl Iterator<Item = Naming<'a>>,
    (of, namespace): (&str, &str),
    cluster: &Indexed<'_>,
) -> Result<Asked, Unserved> {
    let mut found = Vec::new();
    let mut unresolved = Vec::new();
    for Naming { group, kind, name } in naming {
        if !is_ours(group, kind) {
            unresolved.push(RefProblem::new(
                RefReason::InvalidKind,
                not_ours(group, kind, name),
            ));
        } else if let Some(filter) = cluster.filter.get(namespace, name) {
            found.push((name, filter));
        } else {
            unresolved.push(RefProblem::new(
                RefReason::NotFound,
                format!("Filter {namespace}/{name} does not exist"),
            ));
        }
    }
    if !unresolved.is_empty() {
        return Err(Unserved::Unresolved(unresolved));
    }
    let mut asked = Asked::default();
    for (name, filter) in found {
        let invalid = |why: &str| Unserved::Invalid(format!("Filter {namespace}/{name} {why}"));
        match setting(&filter.spec).map_err(|why| invalid(&why))? {
            Setting::GrpcWeb if asked.grpc_web => {
                return Err(invalid("states grpcWeb, which another it names does too"));
            }
            Setting::GrpcWeb => asked.grpc_web = true,
            Setting::Cors(_) if of == HTTPRoute::KIND => {
                return Err(invalid(
                    "states cors, for which an HTTPRoute has a filter of its own, of type CORS",
                ));
            }
            Setting::Cors(_) if asked.cors.is_some() => {
                return Err(invalid("states cors, which another it names does too"));
            }
            Setting::Cors(cors) => {
                asked.cors = Some((format!("filter/{namespace}/{name}"), cors));
            }
        }
    }
    Ok(asked)
}

/// Why a backend cannot have the filter `naming`, whatever it is: a Filter is a rule's.
pub(crate) fn not_a_backends(naming: &Naming<'_>) -> String {
    let Naming { group, kind, name } = *naming;
    if is_ours(group, kind) {
        format!("Filter {name} is not one a backend may name, only its rule")
    } else {
        not_ours(group, kind, name)
    }
}

/// Whether a Filter can have `name`: a DNS subdomain, as Kubernetes asks of an object's.
pub(crate) fn is_name(name: &str) -> bool {
    (1..=253).contains(&name.len())
        && name.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

fn is_ours(group: &str, kind: &str) -> bool {
    group == Filter::GROUP && kind == Filter::KIND
}

fn not_ours(group: &str, kind: &str, name: &str) -> String {
    format!("a filter of {group}/{kind} {name} is not one EdgeRush has")
}

#[cfg(test)]
mod tests {
    use super::{Unserved, is_name};
    use crate::{RefProblem, RefReason};

    #[test]
    fn a_filter_is_named_by_a_dns_subdomain() {
        for name in ["a", "grpc-web", "a-b.c-d", "0.1", &"a".repeat(253)] {
            assert!(is_name(name), "{name}");
        }
        for name in [
            "",
            "Web",
            "a..b",
            ".a",
            "a.",
            "-a",
            "a-",
            "a/b",
            "a b",
            "a\nb",
            &"a".repeat(254),
        ] {
            assert!(!is_name(name), "{name}");
        }
    }

    #[test]
    fn many_that_are_not_there_are_said_in_no_more_than_one_is() {
        let missing = |count: usize| {
            let missing = |n| {
                RefProblem::new(
                    RefReason::NotFound,
                    format!("Filter shop/f{n} does not exist"),
                )
            };
            Unserved::Unresolved((0..count).map(missing).collect()).in_short()
        };
        assert_eq!(missing(1), "Filter shop/f0 does not exist");
        assert_eq!(
            missing(16),
            "Filter shop/f0 does not exist, nor 15 more it names"
        );
    }
}
