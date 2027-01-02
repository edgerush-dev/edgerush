//! Which clients a rule's requests may come from, by address
//! ([03 §5](../../../docs/03-data-plane.md)): the lists a config states, by name, and what a
//! rule says of them.

use crate::ConfigError;
use crate::compile::{Object, Place, Problem};
use edgerush_filters::address_list::{AddressList, AddressListError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

/// Addresses, as ranges of them, in any order; they may overlap. A range is written in one
/// way only, as `trusted_proxies`' are: `10.0.0.0/8`, never `10.1.2.3/8`, `192.0.2.1/32` for
/// one address, IPv4 as IPv4. Every address is `0.0.0.0/0` and `::/0`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct AddressRanges(
    #[cfg_attr(
        feature = "schema",
        schemars(length(min = 1, max = edgerush_filters::address_list::MOST_RANGES))
    )]
    pub Vec<String>,
);

impl AddressRanges {
    /// The list of them, as the data plane keeps it.
    ///
    /// # Errors
    ///
    /// What is wrong with them, as [`AddressList::new`] says it.
    pub fn list(&self) -> Result<AddressList, AddressListError> {
        AddressList::new(self.0.iter().map(String::as_str))
    }
}

/// Which clients a rule's requests may come from, by address: the client's as the gateway
/// works it out (`forwarding`, `proxy_protocol`), which the access log says too. A client in
/// any list of `deny` is refused, whatever `allow` says; with `allow`, so is one not in it.
/// Asked before anything else the rule does, a redirect, CORS and `auth` among them. It says
/// at least one of the two, or `invalid` alone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RuleAccess {
    /// The one list its clients must be in, by its name in the config's `address_lists`;
    /// left out, any client may reach it but those of `deny`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<String>,
    /// The lists its clients must not be in, by name, each once.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
    pub deny: Vec<String>,
    /// Nothing can pass: a policy that would say who may cannot be served, and every request
    /// is answered 500 (a gRPC call `UNAVAILABLE`). Why, for `explain` and `test` to show.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid: Option<String>,
}

/// A rule's access, compiled: its lists shared with every other rule that names them.
#[derive(Debug)]
pub enum CompiledAccess {
    /// Judged by lists.
    Lists {
        /// The list a client must be in, if there is one.
        allow: Option<Arc<AddressList>>,
        /// The lists it must not be in.
        deny: Box<[Arc<AddressList>]>,
    },
    /// It cannot be served.
    Invalid,
}

/// Why a client is refused by its address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AccessRefusal {
    /// It is in a list its rule denies.
    #[error("the client's address is denied")]
    Denied,
    /// It is not in the list its rule allows.
    #[error("the client's address is not one allowed")]
    NotAllowed,
    /// The rule's access cannot be served, whoever the client is.
    #[error("access cannot be served")]
    Invalid,
}

impl CompiledAccess {
    /// Whether `client` may go on.
    ///
    /// # Errors
    ///
    /// Why it may not.
    pub fn check(&self, client: IpAddr) -> Result<(), AccessRefusal> {
        match self {
            Self::Lists { allow, deny } => {
                if deny.iter().any(|list| list.contains(client)) {
                    return Err(AccessRefusal::Denied);
                }
                if allow.as_ref().is_some_and(|list| !list.contains(client)) {
                    return Err(AccessRefusal::NotAllowed);
                }
                Ok(())
            }
            Self::Invalid => Err(AccessRefusal::Invalid),
        }
    }
}

/// The lists a config states, checked, by name: none for one that is refused, its problem
/// pushed to `errors`.
pub(crate) type CompiledAddressLists<'a> = BTreeMap<&'a str, Option<Arc<AddressList>>>;

pub(crate) fn compile_address_lists<'a>(
    stated: &'a BTreeMap<String, AddressRanges>,
    errors: &mut Vec<ConfigError>,
) -> CompiledAddressLists<'a> {
    let mut compiled = BTreeMap::new();
    for (name, ranges) in stated {
        let checked = ranges.list().map_err(|problem| {
            let place = Place::of(Object::AddressList(name.clone()));
            errors.push(place.problem(Problem::AddressList(problem)));
        });
        compiled.insert(name.as_str(), checked.ok().map(Arc::new));
    }
    compiled
}

/// A rule's access, its lists found by name; none for a rule that says nothing of it. What
/// is wrong is pushed to `errors`, and comes back as what lets nobody in.
pub(crate) fn rule_access(
    access: Option<&RuleAccess>,
    stated: &CompiledAddressLists<'_>,
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> Option<CompiledAccess> {
    let RuleAccess {
        allow,
        deny,
        invalid,
    } = access?;
    if invalid.is_some() {
        if allow.is_some() || !deny.is_empty() {
            errors.push(place.problem(Problem::AccessBesideInvalid));
        }
        return Some(CompiledAccess::Invalid);
    }
    if allow.is_none() && deny.is_empty() {
        errors.push(place.problem(Problem::AccessEmpty));
        return Some(CompiledAccess::Invalid);
    }
    let mut named = BTreeSet::new();
    let mut found = |name: &String| {
        if !named.insert(name.clone()) {
            errors.push(place.problem(Problem::AddressListTwice(name.clone())));
            return None;
        }
        let Some(list) = stated.get(name.as_str()) else {
            errors.push(place.problem(Problem::UnknownAddressList(name.clone())));
            return None;
        };
        // One refused is said once, where it is stated.
        list.clone()
    };
    // Each is looked for before any is given up on, so that every one missing is said.
    let denied: Vec<_> = deny.iter().map(&mut found).collect();
    let allowed = allow.as_ref().map(&mut found);
    match (denied.into_iter().collect(), allowed) {
        (Some(deny), None) => Some(CompiledAccess::Lists { allow: None, deny }),
        (Some(deny), Some(Some(allow))) => Some(CompiledAccess::Lists {
            allow: Some(allow),
            deny,
        }),
        _ => Some(CompiledAccess::Invalid),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, reason = "tests")]
mod tests {
    use super::*;
    use crate::{Compiled, Config, RuleId, compile};

    /// A config of one rule for each of `rules`' access, on `/0`, `/1` and so on, and `lists`.
    fn config(rules: &[&str], lists: &str) -> Config {
        let rules: String = rules
            .iter()
            .enumerate()
            .map(|(at, access)| {
                format!(
                    "      - matches: [{{ path: {{ prefix: /{at} }} }}]\n        forward: {{ \
                     backends: [{{ upstream: u, weight: 1 }}] }}\n        access: {access}\n"
                )
            })
            .collect();
        let yaml = format!(
            "listeners:\n  web: {{ address: \"[::]:80\", protocol: http, proxy_protocol: off, \
             forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: pass \
             }}\nroutes:\n  - name: a\n    listeners: [web]\n    hostnames: [{{ name: \"*\", \
             falls_through: true }}]\n    rules:\n{rules}upstreams: {{ u: {{ load_balancer: \
             p2c, endpoints: {{ listed: [] }} }} }}\naddress_lists: {lists}\n"
        );
        serde_saphyr::from_str(&yaml).unwrap()
    }

    fn access(compiled: &Compiled, rule: usize) -> &CompiledAccess {
        let id = RuleId { route: 0, rule };
        compiled.rule(id).unwrap().access.as_ref().unwrap()
    }

    /// A client denied is refused whatever is allowed; one not allowed is refused where
    /// anything is; and with nothing allowed by name, whoever is not denied passes.
    #[test]
    fn a_denied_client_is_refused_whatever_is_allowed() {
        let compiled = compile(&config(
            &[
                "{ allow: office }",
                "{ deny: [bad, worse] }",
                "{ allow: office, deny: [bad, worse] }",
                "{ invalid: \"AccessPolicy shop/office: no room in its status\" }",
            ],
            "{ office: [203.0.113.0/24, \"2001:db8:1::/48\"], bad: [203.0.113.66/32], worse: [198.51.100.0/24] }",
        ))
        .unwrap();
        use AccessRefusal::{Denied, Invalid, NotAllowed};
        for (client, verdicts) in [
            ("203.0.113.7", [Ok(()), Ok(()), Ok(()), Err(Invalid)]),
            (
                "203.0.113.66",
                [Ok(()), Err(Denied), Err(Denied), Err(Invalid)],
            ),
            (
                "198.51.100.1",
                [Err(NotAllowed), Err(Denied), Err(Denied), Err(Invalid)],
            ),
            (
                "192.0.2.1",
                [Err(NotAllowed), Ok(()), Err(NotAllowed), Err(Invalid)],
            ),
            ("2001:db8:1::7", [Ok(()), Ok(()), Ok(()), Err(Invalid)]),
        ] {
            let client: IpAddr = client.parse().unwrap();
            let said: Vec<_> = (0..4)
                .map(|rule| access(&compiled, rule).check(client))
                .collect();
            assert_eq!(said, verdicts, "{client}");
        }
    }

    /// A list is kept once, however many rules name it.
    #[test]
    fn rules_that_name_one_list_share_it() {
        let compiled = compile(&config(
            &["{ allow: office }", "{ deny: [office] }"],
            "{ office: [203.0.113.0/24] }",
        ))
        .unwrap();
        let (
            CompiledAccess::Lists {
                allow: Some(allowed),
                ..
            },
            CompiledAccess::Lists { deny, .. },
        ) = (access(&compiled, 0), access(&compiled, 1))
        else {
            panic!("not lists");
        };
        assert!(Arc::ptr_eq(allowed, &deny[0]));
    }

    #[test]
    fn every_problem_of_access_is_reported_with_its_place() {
        let problems = compile(&config(
            &[
                // Named by two rules, a list that is refused is said once.
                "{ allow: wide }",
                "{ deny: [wide] }",
                "{}",
                "{ allow: gone }",
                "{ deny: [office, gone, office] }",
                "{ allow: office, deny: [office] }",
                "{ invalid: no, allow: office }",
            ],
            "{ none: [], office: [203.0.113.0/24], wide: [10.1.2.3/8] }",
        ))
        .unwrap_err();
        let said: Vec<String> = problems.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "address list `none`: no ranges; a list has at least one, and every address is \
                 `0.0.0.0/0` and `::/0`",
                "address list `wide`: `10.1.2.3/8` has bits set past its prefix; the range is \
                 `10.0.0.0/8`",
                "route `a`, rules[2]: `access` says neither `allow` nor `deny`",
                "route `a`, rules[3]: there is no address list `gone`",
                "route `a`, rules[4]: there is no address list `gone`",
                "route `a`, rules[4]: `access` names the address list `office` twice",
                "route `a`, rules[5]: `access` names the address list `office` twice",
                "route `a`, rules[6]: `access.invalid` stands alone, never beside `allow` or \
                 `deny`",
            ]
        );
    }
}
