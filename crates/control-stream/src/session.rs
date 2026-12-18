//! The control plane's side of one data plane's stream.

use crate::encode::{CONFIG_VERSION, ConfigVersion, OLDEST_CONFIG_VERSION};
use crate::{Held, Malformed, Offer, Report, Sent, SetKind, SetName, wire};

/// One data plane's stream, at the control plane: what the data plane is taken to hold,
/// and so what it is to be sent.
#[derive(Debug)]
pub struct Session {
    held: Held,
    /// The config version it is written: the data plane's, or this control plane's if
    /// that is older.
    version: ConfigVersion,
    /// The data plane's own config version.
    reads: u32,
    /// The gateway's addresses last sent, if any have been.
    gateway: Option<Vec<std::net::IpAddr>>,
    /// How far through the offer last sent from it is.
    place: Option<Place>,
}

/// How far a stream is through an offer: what comes before it is held already.
#[derive(Debug)]
struct Place {
    /// The offer's config's version: another's is another offer.
    offer: String,
    stage: Stage,
}

/// The part of an offer a stream is at, in the order its messages are sent.
#[derive(Debug)]
enum Stage {
    /// Its certificates, after this name.
    Certificates(Option<String>),
    /// Its sets, after this one.
    Sets(Option<SetName>),
    /// Its limits, its config, and the names no longer offered.
    Rest,
    /// Nothing is left of it to send.
    Done,
}

/// Why a control plane does not serve a stream a data plane opened.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpenError {
    /// What the protocol does not allow.
    #[error(transparent)]
    Malformed(#[from] Malformed),
    /// A data plane older than this control plane still writes for.
    #[error(
        "config version {version} is no longer written: this control plane writes {oldest} to {newest}"
    )]
    DataPlaneTooOld {
        /// The data plane's.
        version: u32,
        /// The oldest this control plane writes.
        oldest: u32,
        /// This control plane's own.
        newest: u32,
    },
    /// A data plane newer than this control plane can write for.
    #[error(
        "the data plane reads config version {oldest} and after, and this control plane writes {newest} at most"
    )]
    ControlPlaneTooOld {
        /// The oldest the data plane reads.
        oldest: u32,
        /// This control plane's own.
        newest: u32,
    },
}

impl Session {
    /// The stream a data plane opened with `first`, which says what it holds, its config
    /// version and the oldest it still reads. It is written at the older of its version and
    /// this control plane's, and refused if that is one either end no longer has.
    pub fn open(first: wire::FromDataPlane) -> Result<Self, OpenError> {
        let Some(wire::Said::Hello(hello)) = first.said else {
            return Err(Malformed::NoHello.into());
        };
        let written = hello.config_version.min(CONFIG_VERSION);
        if written < hello.oldest_config_version {
            return Err(OpenError::ControlPlaneTooOld {
                oldest: hello.oldest_config_version,
                newest: CONFIG_VERSION,
            });
        }
        let version = ConfigVersion::served(written).ok_or(OpenError::DataPlaneTooOld {
            version: hello.config_version,
            oldest: OLDEST_CONFIG_VERSION,
            newest: CONFIG_VERSION,
        })?;
        Ok(Self {
            held: hello.held.unwrap_or_default().try_into()?,
            version,
            reads: hello.config_version,
            gateway: None,
            place: None,
        })
    }

    /// A stream to a data plane at `version` that holds nothing.
    #[cfg(test)]
    pub(crate) fn holding_nothing(version: ConfigVersion) -> Self {
        Self {
            held: Held::default(),
            version,
            reads: version.get(),
            gateway: None,
            place: None,
        }
    }

    /// The config version the data plane is written.
    pub fn version(&self) -> ConfigVersion {
        self.version
    }

    /// The data plane's own config version.
    pub fn reads(&self) -> u32 {
        self.reads
    }

    /// What the data plane is taken to hold.
    pub fn held(&self) -> &Held {
        &self.held
    }

    /// What to send for `offer`, in order: each certificate the data plane does not hold
    /// at its version, then each set likewise, then the limits, if the config has them and
    /// the data plane does not hold them at their version, then the config, if it does not
    /// hold it, then the names of the certificates and sets no longer offered. Once sent, it
    /// is taken as held. All of [`Self::next`], at once.
    pub fn send(&mut self, offer: &Offer) -> Vec<Sent> {
        std::iter::from_fn(|| self.next(offer)).collect()
    }

    /// The next message to send for `offer`, in the order [`Self::send`] says, and none once
    /// the data plane holds all of it: taken as held once returned. One at a time, so that
    /// a stream waiting for its turn to write holds nothing of an offer, and one whose offer
    /// was replaced meanwhile goes on from the new one, sending no more of the old (#858).
    /// A resource's message is the offer's own, shared with every other stream it is sent
    /// on: nothing of a resource is copied to send it.
    pub fn next(&mut self, offer: &Offer) -> Option<Sent> {
        // Where it was, if this is the offer it was sending: each pass through an offer
        // looks at each name once.
        let mut stage = match self.place.take() {
            Some(place) if place.offer == offer.config.version => place.stage,
            _ => Stage::Certificates(None),
        };
        let sent = self.next_from(offer, &mut stage);
        self.place = Some(Place {
            offer: offer.config.version.clone(),
            stage,
        });
        sent
    }

    /// As [`Self::next`], from `stage`, which is moved on.
    fn next_from(&mut self, offer: &Offer, stage: &mut Stage) -> Option<Sent> {
        use std::ops::Bound::{Excluded, Unbounded};
        if let Stage::Certificates(after) = stage {
            let from = after.as_deref().map_or(Unbounded, Excluded);
            for (name, certificate) in offer.certificates.range::<str, _>((from, Unbounded)) {
                if self.held.certificates.get(name) == Some(&certificate.version) {
                    continue;
                }
                self.held
                    .certificates
                    .insert(name.clone(), certificate.version.clone());
                *stage = Stage::Certificates(Some(name.clone()));
                return Some(certificate.message.clone());
            }
            *stage = Stage::Sets(None);
        }
        if let Stage::Sets(after) = stage {
            let from = after.as_ref().map_or(Unbounded, Excluded);
            for (key, set) in offer.sets.range((from, Unbounded)) {
                if self.held.sets.get(key) == Some(&set.version) {
                    continue;
                }
                self.held.sets.insert(key.clone(), set.version.clone());
                *stage = Stage::Sets(Some(key.clone()));
                return Some(set.message.clone());
            }
            *stage = Stage::Rest;
        }
        if matches!(stage, Stage::Done) {
            return None;
        }
        if let Some(limits) = &offer.limits
            && self.held.limits.as_ref() != Some(&limits.version)
        {
            self.held.limits = Some(limits.version.clone());
            return Some(limits.message.clone());
        }
        if self.held.config.as_ref() != Some(&offer.config.version) {
            self.held.config = Some(offer.config.version.clone());
            // One for each version served, so the version's place is in it.
            return Some(offer.written[self.version.index()].clone());
        }
        *stage = Stage::Done;
        let removed: Vec<String> = self
            .held
            .certificates
            .keys()
            .filter(|name| !offer.certificates.contains_key(*name))
            .cloned()
            .collect();
        let sets_removed: Vec<_> = self
            .held
            .sets
            .keys()
            .filter(|key| !offer.sets.contains_key(*key))
            .cloned()
            .collect();
        if removed.is_empty() && sets_removed.is_empty() {
            return None;
        }
        for name in &removed {
            self.held.certificates.remove(name);
        }
        for key in &sets_removed {
            self.held.sets.remove(key);
        }
        let named = |kind: SetKind| {
            sets_removed
                .iter()
                .filter(|(each, _)| *each == kind)
                .map(|(_, name)| name.clone())
                .collect()
        };
        Some(Sent::of(wire::Resource::Removed(wire::Removed {
            names: removed,
            api_keys: named(SetKind::ApiKeys),
            users: named(SetKind::Users),
        })))
    }

    /// What to send of the gateway's `addresses`: all of them, once on a stream and again
    /// each time they are other than those last sent; none otherwise.
    pub fn gateway(&mut self, addresses: &[std::net::IpAddr]) -> Option<Sent> {
        if self.gateway.as_deref() == Some(addresses) {
            return None;
        }
        self.gateway = Some(addresses.to_vec());
        Some(Sent::of(wire::Resource::Gateway(wire::Gateway {
            addresses: addresses.iter().map(ToString::to_string).collect(),
        })))
    }

    /// What a message after the first says: none, from a data plane that says something
    /// this control plane does not know.
    pub fn heard(&self, message: wire::FromDataPlane) -> Result<Option<Report>, Malformed> {
        match message.said {
            Some(wire::Said::Report(report)) => Ok(Some(report.try_into()?)),
            Some(wire::Said::Hello(_)) => Err(Malformed::HelloAgain),
            None => Ok(None),
        }
    }
}
