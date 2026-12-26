//! What the control plane offers, and the versions it names it by.

use crate::encode::{
    CONFIG_VERSION, ConfigVersion, OLDEST_CONFIG_VERSION, config_len, encode, json_len,
};
use crate::{Held, Hidden, SetKind, SetName, split, wire};
use bytes::Bytes;
use edgerush_config::{Certificate, Config, Limits};
use prost::Message;
use std::collections::BTreeMap;
use std::fmt;

/// The longest message the control plane sends and a data plane takes: 64 MiB, for a config
/// is sent whole, in one.
pub const MAX_MESSAGE: usize = 64 << 20;

/// The longest message of a data plane's the control plane takes: 4 MiB, as what it says
/// names what it holds and carries none of it (#858). A config whose names a data plane
/// could not say back within it is not offered ([`OfferError::Unnameable`]).
pub const MAX_FROM_DATA_PLANE: usize = 4 << 20;

/// The longest a config is to be, written as JSON, for its message to be within
/// [`MAX_MESSAGE`] whatever it names: beside it the message holds the names and versions of
/// its certificates and sets, which are at most half of [`MAX_FROM_DATA_PLANE`], or it is not
/// offered; and under 64 KiB of all else, its own version and its limits'.
pub const MOST_CONFIG: usize = MAX_MESSAGE - MAX_FROM_DATA_PLANE / 2 - (64 << 10);

/// The longest a version is, for a resource not named yet: when the control plane started,
/// 19 digits until the year 2286, and a count of ten.
const LONGEST_VERSION: usize = 30;

/// Whether `config` can be offered, told without making its messages, so that nothing is
/// said of it as served before it is: [`Offer::new`] refuses none this takes.
///
/// # Errors
///
/// An [`OfferError`] as [`Offer::new`]'s, the config judged by [`MOST_CONFIG`].
pub fn offerable(config: &Config) -> Result<(), OfferError> {
    let too_large = |what: &str, bytes, limit| {
        Err(OfferError::TooLarge {
            what: what.to_owned(),
            bytes,
            limit,
        })
    };
    let bytes = config_len(config)?;
    if bytes > MOST_CONFIG {
        return too_large("the config", bytes, MOST_CONFIG);
    }
    // A version and the fields' own marks beside each: under 1 KiB.
    let limit = MAX_MESSAGE - 1024;
    if let Some(limits) = &config.limits {
        let bytes = json_len(limits)?;
        if bytes > limit {
            return too_large("the limits", bytes, limit);
        }
    }
    let sets = config.api_keys.iter().chain(&config.users);
    for (name, bytes) in config
        .certificates
        .iter()
        .map(|(name, held)| (name, held.chain.len() + held.key.len()))
        .chain(sets.clone().map(|(name, text)| (name, text.len())))
    {
        if name.len() + bytes > limit {
            return too_large(name, bytes, limit);
        }
    }
    // Each name and version in an entry of a map, with at most 12 bytes of marks: two
    // strings' and the entry's own, each a tag and a length.
    let bytes = config
        .certificates
        .keys()
        .chain(sets.map(|(name, _)| name))
        .map(|name| name.len() + LONGEST_VERSION + 12)
        .sum::<usize>()
        + 1024;
    if bytes.saturating_mul(2) > MAX_FROM_DATA_PLANE {
        return Err(OfferError::Unnameable {
            bytes,
            limit: MAX_FROM_DATA_PLANE,
        });
    }
    Ok(())
}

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

/// A message for a data plane, as the bytes that are sent: a [`wire::ToDataPlane`], written
/// once. A resource's is its offer's own, shared by every stream it is sent on, so that a
/// config sent to a fleet is held once and not once a data plane (#858). Never printed, as
/// it may carry a certificate's key or a set's hashes: only its length is.
#[derive(Clone, PartialEq, Eq)]
pub struct Sent(Bytes);

impl Sent {
    /// `resource`, as the message that carries it.
    pub(crate) fn of(resource: wire::Resource) -> Self {
        Self::from(wire::ToDataPlane {
            resource: Some(resource),
        })
    }

    /// Its bytes, shared with whoever else holds the message.
    #[must_use]
    pub fn bytes(&self) -> Bytes {
        self.0.clone()
    }

    /// How long it is.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it is no bytes at all, as a message that carries nothing is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `other` is the same bytes in memory, not a copy of them.
    #[must_use]
    pub fn shares(&self, other: &Self) -> bool {
        self.0.as_ptr() == other.0.as_ptr() && self.0.len() == other.0.len()
    }

    /// The message it is.
    ///
    /// # Errors
    ///
    /// None for one this crate wrote: for a caller's own bytes read as one.
    pub fn read(&self) -> Result<wire::ToDataPlane, prost::DecodeError> {
        wire::ToDataPlane::decode(self.0.clone())
    }
}

impl From<wire::ToDataPlane> for Sent {
    /// `message`, written.
    fn from(message: wire::ToDataPlane) -> Self {
        Self(Bytes::from(message.encode_to_vec()))
    }
}

impl fmt::Debug for Sent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "(a message of {} bytes)", self.0.len())
    }
}

/// A resource at its version, and the message that carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Carried<T> {
    /// Its version.
    pub(crate) version: String,
    /// The resource.
    pub(crate) value: T,
    /// The message it is sent in.
    pub(crate) message: Sent,
}

impl Carried<Certificate> {
    /// The certificate `name` at `version`.
    fn certificate(name: &str, version: String, value: Certificate) -> Self {
        let message = Sent::of(wire::Resource::Certificate(wire::Certificate {
            name: name.to_owned(),
            version: version.clone(),
            chain: value.chain.clone(),
            key: value.key.clone(),
        }));
        Self {
            version,
            value,
            message,
        }
    }
}

impl Carried<Hidden> {
    /// The set of `kind` called `name`, at `version`.
    fn set(kind: SetKind, name: &str, version: String, value: Hidden) -> Self {
        let sent = wire::Set {
            name: name.to_owned(),
            version: version.clone(),
            text: value.0.clone(),
        };
        let message = Sent::of(match kind {
            SetKind::ApiKeys => wire::Resource::ApiKeys(sent),
            SetKind::Users => wire::Resource::Users(sent),
        });
        Self {
            version,
            value,
            message,
        }
    }
}

impl Carried<Limits> {
    /// The limits at `version`, written as `json`.
    fn limits(version: String, value: Limits, json: Vec<u8>) -> Self {
        let message = Sent::of(wire::Resource::Limits(wire::Limits {
            version: version.clone(),
            json,
        }));
        Self {
            version,
            value,
            message,
        }
    }
}

/// What the control plane offers its data planes: the latest config, and each certificate
/// and set it names, and its limits, each with the message that carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// The config, without its certificates, sets or limits.
    pub(crate) config: Versioned<Config>,
    /// The config's message for each config version served, oldest first.
    pub(crate) written: Vec<Sent>,
    /// Its certificates, by name.
    pub(crate) certificates: BTreeMap<String, Carried<Certificate>>,
    /// Its sets, by kind and name.
    pub(crate) sets: BTreeMap<SetName, Carried<Hidden>>,
    /// Its limits, if it has them.
    pub(crate) limits: Option<Carried<Limits>>,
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
            let carried = match last.and_then(|last| last.certificates.get(&name)) {
                Some(kept) if kept.value == certificate => kept.clone(),
                _ => Carried::certificate(&name, versions.next(), certificate),
            };
            certificates.insert(name, carried);
        }
        let mut sets = BTreeMap::new();
        for kind in SetKind::ALL {
            for (name, text) in std::mem::take(kind.of_mut(&mut bare)) {
                let key = (kind, name);
                let carried = match last.and_then(|last| last.sets.get(&key)) {
                    Some(kept) if kept.value.0 == text => kept.clone(),
                    _ => Carried::set(kind, &key.1, versions.next(), Hidden(text)),
                };
                sets.insert(key, carried);
            }
        }
        let limits = match bare.limits.take() {
            None => None,
            Some(limits) => match last.and_then(|last| last.limits.as_ref()) {
                Some(kept) if kept.value == limits => Some(kept.clone()),
                _ => {
                    let json = serde_json::to_vec(&limits)?;
                    Some(Carried::limits(versions.next(), limits, json))
                }
            },
        };
        // A config names the versions of its certificates, sets and limits, so one changed
        // is a new config.
        let (config, written) = match last {
            Some(last)
                if last.config.value == bare
                    && last.certificates == certificates
                    && last.sets == sets
                    && last.limits == limits =>
            {
                (last.config.clone(), last.written.clone())
            }
            _ => {
                let json: Vec<Vec<u8>> = ConfigVersion::all()
                    .map(|version| encode(&bare, version))
                    .collect::<Result<_, _>>()?;
                let version = versions.next();
                let named = sets
                    .iter()
                    .map(|(key, set)| (key.clone(), set.version.clone()))
                    .collect();
                let (api_keys, users) = split(&named);
                // One for each version served, so the version's place is in it.
                let written = json
                    .into_iter()
                    .map(|json| {
                        Sent::of(wire::Resource::Config(wire::Config {
                            version: version.clone(),
                            json,
                            requires: certificates
                                .iter()
                                .map(|(name, certificate)| {
                                    (name.clone(), certificate.version.clone())
                                })
                                .collect(),
                            limits: limits
                                .as_ref()
                                .map(|limits| limits.version.clone())
                                .unwrap_or_default(),
                            api_keys: api_keys.clone(),
                            users: users.clone(),
                        }))
                    })
                    .collect();
                let config = Versioned {
                    version,
                    value: bare,
                };
                (config, written)
            }
        };
        let offer = Self {
            config,
            written,
            certificates,
            sets,
            limits,
        };
        // Refused here, where it can be said, rather than by the stream as it is sent: in
        // the order a stream sends them.
        let certificates = offer
            .certificates
            .iter()
            .map(|(name, certificate)| (format!("the certificate {name}"), &certificate.message));
        let sets = offer
            .sets
            .iter()
            .map(|((kind, name), set)| (format!("{} {name}", kind.said()), &set.message));
        let limits = offer
            .limits
            .iter()
            .map(|limits| ("the limits".to_owned(), &limits.message));
        let configs = offer
            .written
            .iter()
            .map(|config| ("the config".to_owned(), config));
        for (what, message) in certificates.chain(sets).chain(limits).chain(configs) {
            let bytes = message.len();
            if bytes > limit {
                return Err(OfferError::TooLarge { what, bytes, limit });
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
        self.limits.as_ref().map(|limits| limits.version.as_str())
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
