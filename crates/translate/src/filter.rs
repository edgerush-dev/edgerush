//! Filters ([04 §4](../../../docs/04-control-plane.md)): what a route's rule asks for by
//! naming them, in filters of type `ExtensionRef`, that Gateway API has no filter for.
//!
//! **Never skipped**: a rule naming one that is not there, or a kind EdgeRush does not have,
//! has a reference that cannot be followed, and answers an error for all it matches until it
//! can be; one naming what it cannot take is a rule with an invalid filter (04 §2).

use crate::cluster::Indexed;
use crate::{RefProblem, RefReason};
use edgerush_planes::filter::{Filter, FilterSpec};
use k8s_openapi::Resource;

/// A filter a rule names: its group, kind and name, in the rule's own namespace.
pub(crate) struct Naming<'a> {
    pub(crate) group: &'a str,
    pub(crate) kind: &'a str,
    pub(crate) name: &'a str,
}

/// What a rule asks for by the Filters it names.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Asked {
    /// Browsers' grpc-web calls bridged to its backends.
    pub(crate) grpc_web: bool,
}

/// Why a rule cannot have the filters it names.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unserved {
    /// Some are not there, or of a kind EdgeRush does not have, each said.
    Unresolved(Vec<RefProblem>),
    /// All are there, and one cannot be taken.
    Invalid(String),
}

/// The one setting a Filter states.
enum Setting {
    GrpcWeb,
}

/// The setting `spec` states, or why it cannot be taken: its CRD has it state exactly one.
fn setting(spec: &FilterSpec) -> Result<Setting, &'static str> {
    let FilterSpec { grpc_web } = spec;
    match grpc_web {
        Some(_) => Ok(Setting::GrpcWeb),
        None => Err("states no setting"),
    }
}

/// What the filters `naming`, named by a rule of an object of `namespace`, ask for together;
/// or why the rule cannot have them. Their order means nothing, as the data plane does each
/// thing in its own place (03 §5), so two of one setting are refused.
pub(crate) fn asked<'a>(
    naming: impl Iterator<Item = Naming<'a>>,
    namespace: &str,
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
        match setting(&filter.spec).map_err(invalid)? {
            Setting::GrpcWeb if asked.grpc_web => {
                return Err(invalid("states grpcWeb, which another it names does too"));
            }
            Setting::GrpcWeb => asked.grpc_web = true,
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

fn is_ours(group: &str, kind: &str) -> bool {
    group == Filter::GROUP && kind == Filter::KIND
}

fn not_ours(group: &str, kind: &str, name: &str) -> String {
    format!("a filter of {group}/{kind} {name} is not one EdgeRush has")
}
