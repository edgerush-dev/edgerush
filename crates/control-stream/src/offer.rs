//! What the control plane offers, and the versions it names it by.

use crate::encode::{CONFIG_VERSION, ConfigVersion, OLDEST_CONFIG_VERSION, encode};
use crate::{Held, Hidden, SetKind, SetName, wire};
use edgerush_config::{Certificate, Config, Limits};
use prost::Message;
use std::collections::BTreeMap;

/// The longest message the control plane sends and a data plane takes: 64 MiB, for a config
/// is sent whole, in one.
pub const MAX_MESSAGE: usize = 64 << 20;

/// The longest message of a data plane's the control plane takes: 4 MiB, as what it says
/// names what it holds and carries none of it (#858). A config whose names a data plane
/// could not say back within it is not offered ([`OfferError::Unnameable`]).
pub const MAX_FROM_DATA_PLANE: usize = 4 << 20;

/// Names resources' versions: a count from the control plane's start, marked with when
/// it started, so that two of its runs never name two resources alike (02 §4).
#[derive(Debug, Clone)]
pub struct Versions {
    start: u64,
    count: u64,
}

impl Versions {
    /// Versions for a control plane that started at `start`, in nanoseconds since the
    /// Unix epoch.
    pub fn new(start: u64) -> Self {
        Self { start, count: 0 }
    }

    fn next(&mut self) -> String {
        self.count += 1;
        format!("{}.{}", self.start, self.count)
    }
}

/// A resource at its version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Versioned<T> {
    /// Its version.
    pub version: String,
    /// The resource.
    pub value: T,
}

/// What the control plane offers its data planes: the latest config, and each certificate
/// and set it names, and its limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// The config, without its certificates, sets or limits.
    pub(crate) config: Versioned<Config>,
    /// The config as sent to each config version served, oldest first.
    pub(crate) json: Vec<Vec<u8>>,
    /// Its certificates, by name.
    pub(crate) certificates: BTreeMap<String, Versioned<Certificate>>,
    /// Its sets, by kind and name.
    pub(crate) sets: BTreeMap<SetName, Versioned<Hidden>>,
    /// Its limits, if it has them, and their JSON.
    pub(crate) limits: Option<(Versioned<Limits>, Vec<u8>)>,
}

/// A config that cannot be offered.
#[derive(Debug, thiserror::Error)]
pub enum OfferError {
    /// The config could not be written as JSON.
    #[error("the config cannot be written: {0}")]
    Written(#[from] serde_json::Error),
    /// A resource, written, is longer than a message may be.
    #[error("{what} is {bytes} bytes written, more than the {limit} a message may hold")]
    TooLarge {
        /// What: the config, its limits, or a certificate or a set by name.
        what: String,
        /// How long its message is.
        bytes: usize,
        /// How long one may be.
        limit: usize,
    },
    /// A data plane could not say that it holds it: the names and versions of the config,
    /// its certificates, its sets and its limits, twice over, as one holds the last offer's
    /// with this one's while it takes this one, are longer than its message may be.
    #[error(
        "a data plane says the names and versions of its certificates and sets in {bytes} \
         bytes, and must be able to say them twice over in the {limit} its message may hold"
    )]
    Unnameable {
        /// How long the message of a data plane that holds it all is.
        bytes: usize,
        /// How long a data plane's message may be.
        limit: usize,
    },
}

impl Offer {
    /// The offer of `config`: the versions of `last` for what has not changed since, and
    /// new ones from `versions` for what has.
    pub fn new(
        config: &Config,
        last: Option<&Offer>,
        versions: &mut Versions,
    ) -> Result<Self, OfferError> {
        Self::within(config, last, versions, MAX_MESSAGE, MAX_FROM_DATA_PLANE)
    }

    /// As [`Offer::new`], each message at most `limit` long, and a data plane's own at most
    /// `said`.
    pub(crate) fn within(
        config: &Config,
        last: Option<&Offer>,
        versions: &mut Versions,
        limit: usize,
        said: usize,
    ) -> Result<Self, OfferError> {
        let mut bare = config.clone();
        let mut certificates = BTreeMap::new();
        for (name, certificate) in std::mem::take(&mut bare.certificates) {
            let versioned = match last.and_then(|last| last.certificates.get(&name)) {
                Some(kept) if kept.value == certificate => kept.clone(),
                _ => Versioned {
                    version: versions.next(),
                    value: certificate,
                },
            };
            certificates.insert(name, versioned);
        }
        let mut sets = BTreeMap::new();
        for kind in SetKind::ALL {
            for (name, text) in std::mem::take(kind.of_mut(&mut bare)) {
                let key = (kind, name);
                let versioned = match last.and_then(|last| last.sets.get(&key)) {
                    Some(kept) if kept.value.0 == text => kept.clone(),
                    _ => Versioned {
                        version: versions.next(),
                        value: Hidden(text),
                    },
                };
                sets.insert(key, versioned);
            }
        }
        let limits = match bare.limits.take() {
            None => None,
            Some(limits) => match last.and_then(|last| last.limits.as_ref()) {
                Some(kept) if kept.0.value == limits => Some(kept.clone()),
                _ => {
                    let json = serde_json::to_vec(&limits)?;
                    let versioned = Versioned {
                        version: versions.next(),
                        value: limits,
                    };
                    Some((versioned, json))
                }
            },
        };
        // A config names the versions of its certificates, sets and limits, so one changed
        // is a new config.
        let (config, json) = match last {
            Some(last)
                if last.config.value == bare
                    && last.certificates == certificates
                    && last.sets == sets
                    && last.limits == limits =>
            {
                (last.config.clone(), last.json.clone())
            }
            _ => {
                let json = ConfigVersion::all()
                    .map(|version| encode(&bare, version))
                    .collect::<Result<_, _>>()?;
                let config = Versioned {
                    version: versions.next(),
                    value: bare,
                };
                (config, json)
            }
        };
        let offer = Self {
            config,
            json,
            certificates,
            sets,
            limits,
        };
        // Refused here, where it can be said, rather than by the stream as it is sent.
        let too_large = |what: String, bytes: usize| OfferError::TooLarge { what, bytes, limit };
        for version in ConfigVersion::all() {
            for message in crate::Session::holding_nothing(version).send(&offer) {
                let bytes = message.encoded_len();
                if bytes > limit {
                    return Err(match message.resource {
                        Some(wire::Resource::Certificate(certificate)) => {
                            too_large(format!("the certificate {}", certificate.name), bytes)
                        }
                        Some(wire::Resource::Limits(_)) => {
                            too_large("the limits".to_owned(), bytes)
                        }
                        Some(wire::Resource::ApiKeys(set)) => {
                            too_large(format!("{} {}", SetKind::ApiKeys.said(), set.name), bytes)
                        }
                        Some(wire::Resource::Users(set)) => {
                            too_large(format!("{} {}", SetKind::Users.said(), set.name), bytes)
                        }
                        _ => too_large("the config".to_owned(), bytes),
                    });
                }
            }
        }
        // Nor is one offered that a data plane could not say it holds: it opens each stream
        // with the names and versions of all it was offered, and while it takes an offer
        // those are the last one's too, until it is told which are no longer offered.
        let bytes = offer.said_held();
        if bytes.saturating_mul(2) > said {
            return Err(OfferError::Unnameable { bytes, limit: said });
        }
        Ok(offer)
    }

    /// How long the message is that a data plane holding all of this offer, and nothing
    /// else, opens a stream with ([`Staging::hello`](crate::Staging::hello)).
    fn said_held(&self) -> usize {
        let held = Held {
            config: Some(self.config.version.clone()),
            certificates: self
                .certificates()
                .map(|(name, version)| (name.to_owned(), version.to_owned()))
                .collect(),
            sets: self
                .sets()
                .map(|(name, version)| (name.clone(), version.to_owned()))
                .collect(),
            limits: self.limits().map(str::to_owned),
        };
        let hello = wire::FromDataPlane {
            said: Some(wire::Said::Hello(wire::Hello {
                held: Some((&held).into()),
                config_version: CONFIG_VERSION,
                oldest_config_version: OLDEST_CONFIG_VERSION,
            })),
        };
        hello.encoded_len()
    }

    /// The config's version.
    pub fn version(&self) -> &str {
        &self.config.version
    }

    /// The limits' version, if the config has limits.
    pub fn limits(&self) -> Option<&str> {
        self.limits
            .as_ref()
            .map(|(limits, _)| limits.version.as_str())
    }

    /// Each certificate's version, by name.
    pub fn certificates(&self) -> impl Iterator<Item = (&str, &str)> {
        self.certificates
            .iter()
            .map(|(name, certificate)| (name.as_str(), certificate.version.as_str()))
    }

    /// Each set's version, by kind and name.
    pub fn sets(&self) -> impl Iterator<Item = (&SetName, &str)> {
        self.sets
            .iter()
            .map(|(name, set)| (name, set.version.as_str()))
    }
}
