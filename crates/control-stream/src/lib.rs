//! The config stream between a control plane and its data planes
//! ([02 §4](../../../docs/02-architecture.md)): its messages, what the control plane sends
//! each data plane, and what a data plane makes of what it is sent.
//!
//! A pure crate: no I/O, no clocks. The stream itself, gRPC over mTLS, is its callers'.
//!
//! A data plane opens the stream by saying what it holds ([`Held`]), and the config versions
//! it reads: the control plane writes the one model at the older of its version and the
//! data plane's ([`CONFIG_VERSION`]), and refuses a stream at a version either end no
//! longer has. The control plane
//! sends it what it lacks of the latest [`Offer`], a resource a message: each certificate
//! at a version it does not hold, then each set of credentials, API keys or users (03 §5),
//! likewise, then the rate-limiting engine's limits, if the config has
//! them and the data plane does not hold them at their version (07 §2), then the config,
//! which names each certificate and set it needs and its limits, each at its version, then
//! the names of certificates and sets no longer offered ([`Session`]). A resource's message
//! is written once, as its offer is made, and every stream it is sent on is handed those
//! same bytes ([`Sent`]). The stream is ordered and lasts until it breaks, so what is sent
//! is taken as held; a data plane that dials again says again what it holds. The data
//! plane holds the latest config until it has every certificate and set the config names,
//! and its limits, at the version it names, then runs them together, whole, and answers with
//! what it runs and the config it refused, if it refused one ([`Report`], [`Staging`]). A
//! config equal to the one running, with certificates, sets and limits equal to its own, is
//! kept, and acked under its new version. A certificate or set the running config uses stays
//! with it until another config runs. Limits are one resource, never removed: those last
//! sent are held, and replaced by the next. A set is sent as a config file holds it, keys'
//! digests or passwords' hashes, and is never printed.
//!
//! Apart from the config, the control plane sends the addresses of the gateway's own pods,
//! which no route may send to (03 §6): whole, as a stream opens and each time they change.
//! They are taken in as they come, and neither staged nor acked.

use std::collections::BTreeMap;

mod encode;
mod offer;
mod session;
mod staging;
pub mod wire;

pub use encode::json_len;
pub use encode::{CONFIG_VERSION, ConfigVersion, OLDEST_CONFIG_VERSION};
pub use offer::{
    MAX_FROM_DATA_PLANE, MAX_MESSAGE, MOST_CONFIG, Offer, OfferError, Sent, Versioned, Versions,
    offerable,
};
pub use session::{OpenError, Session};
pub use staging::{Staging, Taken};

/// A kind of set of credentials rules take ([03 §5](../../../docs/03-data-plane.md)), each a
/// resource of its own, by name, as a certificate is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SetKind {
    /// API keys, each a key's digest under its caller's name: a config's `api_keys`.
    ApiKeys,
    /// Users, each a user's password hash: a config's `users`.
    Users,
}

impl SetKind {
    /// Every kind.
    pub(crate) const ALL: [Self; 2] = [Self::ApiKeys, Self::Users];

    /// The sets of this kind `config` holds, to change.
    pub(crate) fn of_mut(
        self,
        config: &mut edgerush_config::Config,
    ) -> &mut BTreeMap<String, String> {
        match self {
            Self::ApiKeys => &mut config.api_keys,
            Self::Users => &mut config.users,
        }
    }

    /// What a set of this kind is called, to say it.
    pub(crate) fn said(self) -> &'static str {
        match self {
            Self::ApiKeys => "the set of API keys",
            Self::Users => "the set of users",
        }
    }
}

/// A set, by its kind and the name configs give it.
pub type SetName = (SetKind, String);

/// A set's text: keys' digests or passwords' hashes, never printed, as a hash can be attacked
/// offline.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Hidden(pub(crate) String);

impl std::fmt::Debug for Hidden {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("(not shown)")
    }
}

/// `sets` as the wire carries them: those of API keys, then those of users, by name.
pub(crate) fn split<T: Clone>(
    sets: &BTreeMap<SetName, T>,
) -> (BTreeMap<String, T>, BTreeMap<String, T>) {
    let of = |kind: SetKind| {
        sets.iter()
            .filter(|((each, _), _)| *each == kind)
            .map(|((_, name), value)| (name.clone(), value.clone()))
            .collect()
    };
    (of(SetKind::ApiKeys), of(SetKind::Users))
}

/// The sets the wire carries as `api_keys` and `users`, by kind and name.
pub(crate) fn joined<T>(
    api_keys: BTreeMap<String, T>,
    users: BTreeMap<String, T>,
) -> BTreeMap<SetName, T> {
    let api_keys = api_keys
        .into_iter()
        .map(|(name, value)| ((SetKind::ApiKeys, name), value));
    let users = users
        .into_iter()
        .map(|(name, value)| ((SetKind::Users, name), value));
    api_keys.chain(users).collect()
}

/// What a data plane holds, or runs: a config's version, each certificate's, each set's and
/// the limits'.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Held {
    /// The config's version; none before any.
    pub config: Option<String>,
    /// Each certificate's version, by name.
    pub certificates: BTreeMap<String, String>,
    /// Each set's version, by its kind and name.
    pub sets: BTreeMap<SetName, String>,
    /// The limits' version; none where none are held, or the config run has none.
    pub limits: Option<String>,
}

/// What a data plane says after a config it was sent, and whenever what it serves of the
/// config it runs changes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// The config it runs, and the certificates, sets and limits that config uses.
    pub running: Held,
    /// The latest config, if it refused it.
    pub refused: Option<Refusal>,
    /// What it serves of the listeners of the config it runs.
    pub listening: Listening,
}

/// What of a config's listeners a data plane does not serve as it asks (03 §10): those
/// whose sockets it has not, and those taken away whose connections still drain. Each is
/// named as the config names it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Listening {
    /// Listeners of the config it runs that have no sockets served, and why: a port it
    /// cannot bind, a drain it waits for, or no slot.
    pub unserved: Vec<Unserved>,
    /// Listeners taken away whose sockets are closed and whose connections still drain.
    pub draining: Vec<String>,
}

/// A listener a data plane does not serve, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unserved {
    /// Its name in the config.
    pub listener: String,
    /// Why, as the data plane says it.
    pub why: String,
}

/// A config a data plane refused, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The config's version.
    pub config: String,
    /// Why.
    pub why: String,
}

/// A message the stream's protocol does not allow: the stream is given up, and dialled
/// again.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// The first message was not what the data plane holds.
    #[error("the stream did not open with what the data plane holds")]
    NoHello,
    /// What the data plane holds, said again.
    #[error("the data plane said again what it holds")]
    HelloAgain,
    /// A resource without its version.
    #[error("a resource without a version")]
    Unversioned,
    /// A certificate or a set without its name.
    #[error("a certificate or a set without a name")]
    Unnamed,
    /// One of the gateway's addresses that is not an address.
    #[error("a gateway address that is not one: {0:?}")]
    Address(String),
}

impl From<&Held> for wire::Held {
    fn from(held: &Held) -> Self {
        let (api_keys, users) = split(&held.sets);
        Self {
            config: held.config.clone().unwrap_or_default(),
            certificates: held.certificates.clone(),
            limits: held.limits.clone().unwrap_or_default(),
            api_keys,
            users,
        }
    }
}

impl TryFrom<wire::Held> for Held {
    type Error = Malformed;

    fn try_from(held: wire::Held) -> Result<Self, Malformed> {
        for (name, version) in held
            .certificates
            .iter()
            .chain(&held.api_keys)
            .chain(&held.users)
        {
            if name.is_empty() {
                return Err(Malformed::Unnamed);
            }
            if version.is_empty() {
                return Err(Malformed::Unversioned);
            }
        }
        Ok(Self {
            config: Some(held.config).filter(|version| !version.is_empty()),
            certificates: held.certificates,
            sets: joined(held.api_keys, held.users),
            limits: Some(held.limits).filter(|version| !version.is_empty()),
        })
    }
}

impl From<&Report> for wire::FromDataPlane {
    fn from(report: &Report) -> Self {
        Self {
            said: Some(wire::Said::Report(wire::Report {
                running: Some((&report.running).into()),
                refused: report.refused.as_ref().map(|refusal| wire::Refusal {
                    config: refusal.config.clone(),
                    why: refusal.why.clone(),
                }),
                unserved: report
                    .listening
                    .unserved
                    .iter()
                    .map(|unserved| wire::Unserved {
                        listener: unserved.listener.clone(),
                        why: unserved.why.clone(),
                    })
                    .collect(),
                draining: report.listening.draining.clone(),
            })),
        }
    }
}

impl TryFrom<wire::Report> for Report {
    type Error = Malformed;

    fn try_from(report: wire::Report) -> Result<Self, Malformed> {
        let refused = match report.refused {
            Some(refusal) if refusal.config.is_empty() => return Err(Malformed::Unversioned),
            Some(refusal) => Some(Refusal {
                config: refusal.config,
                why: refusal.why,
            }),
            None => None,
        };
        let unserved = report
            .unserved
            .into_iter()
            .map(|unserved| Unserved {
                listener: unserved.listener,
                why: unserved.why,
            })
            .collect();
        Ok(Self {
            running: report.running.unwrap_or_default().try_into()?,
            refused,
            listening: Listening {
                unserved,
                draining: report.draining,
            },
        })
    }
}

#[cfg(test)]
mod tests;
