//! The data plane as a whole: the snapshots it is made and reloaded with, its drain, and
//! what it tells a scrape and the health checker.

use super::{
    ACCEPT_PAUSE, KeyCap, ListenerSlots, Proxy, ProxyError, Snapshot, authority,
    is_about_one_connection,
};
use crate::access_log::{Logs, Sink};
use crate::downstream::h3::listener as h3_listener;
use crate::egress::{Denied, Refusal};
use crate::hashing::Hashing;
use crate::metrics::{AcceptPause, Metrics};
use crate::persistence::{Persisting, Pin};
use crate::routed::Routed;
use crate::tls::Tls;
use crate::upstream::balancing::Carry;
use crate::upstream::destination::{Aside, Destinations, Keys, Listed, Retiring, ReuseIdentity};
use crate::upstream::secure::{Secure, Stores};
use arc_swap::ArcSwap;
use edgerush_config::{Compiled, CompiledRateLimiting, CompiledUpstream, MOST_LISTENERS};
use edgerush_discovery::{Endpoints, Family, SERVICE_NAME_LABEL, Transport, pods_of, zone_of};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Refuses a config whose rate limits keep keys in one 128-bit word (06 §4) on a machine
/// without the native 128-bit compare-and-swap it needs (`supported` false): local mode's
/// keys, the asynchronous mode's entries, and the synchronous mode's own keys when it
/// decides itself where owners cannot be reached. A lock in its place would put one on
/// every request. A limit too large for what an asynchronous key's cycle holds is refused as
/// the config is compiled, by the control plane before it serves one.
pub(super) fn runs_rate_limits(config: &Compiled, supported: bool) -> Result<(), ProxyError> {
    let keeps_words = match config.rate_limiting() {
        CompiledRateLimiting::Off => false,
        CompiledRateLimiting::Local { .. } | CompiledRateLimiting::Asynchronous(_) => true,
        CompiledRateLimiting::Synchronous(synchronous) => {
            synchronous.when_unreachable == edgerush_config::WhenUnreachable::Local
        }
    };
    if keeps_words && !supported {
        return Err(ProxyError::RateLimitsUnsupported);
    }
    Ok(())
}

/// The namespaces `config`'s discovered upstreams are in, and the data plane's own
/// Service's, whose slices say its zone.
fn namespaces_of(config: &Compiled) -> BTreeSet<String> {
    config
        .upstreams()
        .iter()
        .filter_map(|upstream| Some(upstream.discovery.as_ref()?.namespace.clone()))
        .chain(
            config
                .data_plane()
                .own_service
                .as_ref()
                .map(|own| own.namespace.clone()),
        )
        .collect()
}

/// The names `config`'s upstreams resolve.
fn names_of(config: &Compiled) -> BTreeSet<String> {
    config
        .upstreams()
        .iter()
        .filter_map(|upstream| Some(upstream.dns.as_ref()?.host.clone()))
        .collect()
}

/// The EndpointSlices of each namespace followed, as last told, by namespace.
pub(crate) type Discovered = HashMap<String, ByService>;

/// What each name resolved to, as last told, in order and each once: none for a name that
/// has never resolved but has been looked up.
pub(crate) type Named = HashMap<String, Arc<[IpAddr]>>;

/// Where endpoints not listed come from: the slices of namespaces followed, and what names
/// resolved to; and which of their addresses are not sent to.
#[derive(Clone, Copy)]
pub(crate) struct Found<'a> {
    pub(crate) discovered: &'a Discovered,
    pub(crate) named: &'a Named,
    pub(crate) denied: &'a Denied,
}

/// How many requests a rate limit has let through without a key ([`Proxy::unkeyed`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unkeyed {
    /// The limit's name.
    pub limit: String,
    /// Its key as written.
    pub key: String,
    /// The requests it let through without one since the data plane started.
    pub count: u64,
}

/// Who is told of an address as it comes to be refused: its upstream's name, the address
/// and why.
pub(crate) type Told = Arc<dyn Fn(&str, SocketAddr, Refusal) + Send + Sync>;

/// What is refused beside the ranges no data plane sends to, and who is told.
#[derive(Clone, Default)]
pub(crate) struct Egress {
    denied: Denied,
    told: Option<Told>,
}

impl std::fmt::Debug for Egress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Egress")
            .field("denied", &self.denied)
            .field("told", &self.told.is_some())
            .finish()
    }
}

/// What writes, at each scrape, what the process counts outside the data plane
/// ([`Proxy::show_beside`]).
pub(crate) struct Beside(Box<dyn Fn() -> String + Send + Sync>);

impl std::fmt::Debug for Beside {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Beside").finish_non_exhaustive()
    }
}

/// Each upstream's endpoints, by position, and the addresses refused it, by position.
#[derive(PartialEq, Eq)]
struct Endpointed {
    /// Those requests are balanced over, then, for an upstream with session persistence, the
    /// pods that drain and still serve, for the clients pinned to them alone (03 §6).
    kept: Vec<Vec<SocketAddr>>,
    /// How many of each upstream's kept endpoints, first, requests are balanced over.
    taking: Vec<usize>,
    /// How many of those, first, are its zone's, to be preferred (03 §6): as many as there
    /// are when none is.
    zoned: Vec<usize>,
    /// What names each kept endpoint of an upstream with session persistence, for its
    /// cookies, or with a consistent hash, for its keys: none for one with neither.
    pins: Vec<Vec<Pin>>,
    /// The UID of the pod at each kept endpoint of a protected upstream, for its count (25
    /// §3): none for an endpoint that names no pod, nor any for an upstream not protected.
    uids: Vec<Vec<Option<Arc<str>>>>,
    refused: Vec<Vec<(SocketAddr, Refusal)>>,
}

/// One upstream's endpoints as they were found, before any is refused.
struct Gathered<'a> {
    /// Those preferred first, then the rest of those requests are balanced over, then the
    /// pods that drain.
    addresses: Vec<SocketAddr>,
    /// How many requests are balanced over.
    taking: usize,
    /// How many are preferred.
    preferred: usize,
    /// Whether they are checked against what is refused.
    checked: bool,
    /// The UID of the pod at each address that is one, for an upstream whose endpoints are
    /// named ([`Endpointed::pins`]) or counted ([`Endpointed::uids`]).
    pods: BTreeMap<SocketAddr, &'a str>,
}

impl Gathered<'_> {
    /// Requests balanced over all of `addresses`, none preferred.
    fn all_taking(addresses: Vec<SocketAddr>, checked: bool) -> Self {
        Self {
            taking: addresses.len(),
            addresses,
            preferred: 0,
            checked,
            pods: BTreeMap::new(),
        }
    }
}

/// A namespace's EndpointSlices by the Service each is labelled with, so that an upstream's
/// endpoints are worked out from its own Service's slices, not from every slice of the
/// namespace for every upstream in it.
pub(crate) type ByService = HashMap<String, Arc<[EndpointSlice]>>;

/// `slices`, by the Service each is labelled with; one of none is no Service's.
fn by_service(slices: &[EndpointSlice]) -> ByService {
    let mut grouped: HashMap<String, Vec<EndpointSlice>> = HashMap::new();
    for slice in slices {
        let Some(service) = slice
            .metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(SERVICE_NAME_LABEL))
        else {
            continue;
        };
        grouped
            .entry(service.clone())
            .or_default()
            .push(slice.clone());
    }
    grouped
        .into_iter()
        .map(|(service, slices)| (service, slices.into()))
        .collect()
}

/// Each upstream's endpoints, by position: those the config lists, those its Service's
/// slices say take requests (03 §6), none while its namespace is not followed, or what its
/// name resolved to, on its port, none until it has. Worked out whenever a snapshot is
/// made, so that a config that names another Service of a namespace followed, or a name
/// another upstream resolves, has its endpoints at once.
///
/// A discovered or resolved address that is not to be sent to is refused, not kept; one the
/// config lists is the operator's, and kept whatever it is.
///
/// A discovered upstream's endpoints hinted for the data plane's zone, if it has found its
/// zone and they are to be preferred, come first; and last, where it has session persistence,
/// its pods that drain beside others that are ready. A pod of a dual-stack Service is one of
/// them, at its address of the data plane's own family; and so is such a Service itself,
/// reached by its name, which resolves to a cluster IP of each.
fn resolved(config: &Compiled, found: Found<'_>) -> Endpointed {
    let Found {
        discovered,
        named,
        denied,
    } = found;
    let zone = config.data_plane().own_service.as_ref().and_then(|own| {
        let slices = discovered.get(&own.namespace)?.get(&own.service)?;
        zone_of(&own.namespace, &own.service, slices, &denied.own)
    });
    let family = Family::of(&denied.own);
    let all: Vec<Gathered<'_>> = config
        .upstreams()
        .iter()
        .map(|upstream| match (&upstream.discovery, &upstream.dns) {
            (Some(service), _) => {
                // A `udp` upstream's port is the Service's over UDP (24 §2).
                let transport = match upstream.protocol {
                    edgerush_config::UpstreamProtocol::Udp => Transport::Udp,
                    edgerush_config::UpstreamProtocol::Http1
                    | edgerush_config::UpstreamProtocol::Http2 => Transport::Tcp,
                };
                let slices = discovered
                    .get(&service.namespace)
                    .and_then(|services| services.get(&service.service))
                    .map_or(&[][..], |slices| slices);
                let endpoints = Endpoints::of_over(service, slices, transport, family);
                let preferred = zone
                    .and_then(|zone| endpoints.for_zone(zone))
                    .unwrap_or_default();
                let rest = endpoints
                    .in_use()
                    .iter()
                    .filter(|address| !preferred.contains(address));
                let mut addresses: Vec<SocketAddr> =
                    preferred.iter().chain(rest).copied().collect();
                let taking = addresses.len();
                let mut pods = BTreeMap::new();
                if upstream.session_persistence.is_some() {
                    // While none is ready these are the ones in use, and here already.
                    if !endpoints.ready().is_empty() {
                        addresses.extend(endpoints.terminating());
                    }
                }
                if names_endpoints(upstream) || upstream.protection.is_some() {
                    pods = pods_of(service, slices, transport, family);
                }
                Gathered {
                    addresses,
                    taking,
                    preferred: preferred.len(),
                    checked: true,
                    pods,
                }
            }
            (None, Some(name)) => {
                let addresses: Vec<SocketAddr> = named
                    .get(&name.host)
                    .map(|addresses| {
                        let addresses = if name.is_a_service() {
                            family.among(addresses)
                        } else {
                            addresses.to_vec()
                        };
                        addresses
                            .into_iter()
                            .map(|address| SocketAddr::new(address, name.port.get()))
                            .collect()
                    })
                    .unwrap_or_default();
                Gathered::all_taking(addresses, true)
            }
            (None, None) => Gathered::all_taking(upstream.endpoints.clone(), false),
        })
        .collect();
    let mut endpointed = Endpointed {
        kept: Vec::with_capacity(all.len()),
        taking: Vec::with_capacity(all.len()),
        zoned: Vec::with_capacity(all.len()),
        pins: Vec::with_capacity(all.len()),
        uids: Vec::with_capacity(all.len()),
        refused: Vec::with_capacity(all.len()),
    };
    for (gathered, upstream) in all.into_iter().zip(config.upstreams()) {
        let Gathered {
            addresses,
            taking: found_taking,
            preferred,
            checked,
            pods,
        } = gathered;
        let mut kept = Vec::with_capacity(addresses.len());
        let mut refused = Vec::new();
        let (mut taking, mut zoned) = (0, 0);
        // Unrestricted, by the experimental switch, nothing is checked.
        let checked = checked && !config.data_plane().unrestricted_egress;
        for (at, address) in addresses.into_iter().enumerate() {
            match denied.refusal(address.ip()).filter(|_| checked) {
                Some(why) => refused.push((address, why)),
                None => {
                    taking += usize::from(at < found_taking);
                    zoned += usize::from(at < preferred);
                    kept.push(address);
                }
            }
        }
        // None of the zone's kept, or all of them the zone's: none is preferred.
        endpointed
            .zoned
            .push(if zoned == 0 { taking } else { zoned });
        endpointed.taking.push(taking);
        let pin = |address: &SocketAddr| match pods.get(address) {
            Some(uid) => Pin::of_pod(uid),
            None => Pin::of_address(*address),
        };
        endpointed.pins.push(if names_endpoints(upstream) {
            kept.iter().map(pin).collect()
        } else {
            Vec::new()
        });
        endpointed.uids.push(if upstream.protection.is_some() {
            let uid = |address| pods.get(address).map(|uid| Arc::from(*uid));
            kept.iter().map(uid).collect()
        } else {
            Vec::new()
        });
        endpointed.kept.push(kept);
        endpointed.refused.push(refused);
    }
    endpointed
}

/// Whether what names each endpoint of `upstream` is worked out: for its clients' cookies or
/// its requests' keys.
fn names_endpoints(upstream: &CompiledUpstream) -> bool {
    upstream.session_persistence.is_some() || upstream.consistent_hash.is_some()
}

/// The addresses `next` refuses that `previous` did not, by upstream name: those to be
/// told of.
fn newly_refused(previous: &Snapshot, next: &Snapshot) -> Vec<(String, SocketAddr, Refusal)> {
    let before: BTreeSet<(&str, SocketAddr)> = previous
        .config
        .upstreams()
        .iter()
        .zip(&previous.refused)
        .flat_map(|(upstream, refused)| {
            refused
                .iter()
                .map(|(address, _)| (upstream.name.as_str(), *address))
        })
        .collect();
    next.config
        .upstreams()
        .iter()
        .zip(&next.refused)
        .flat_map(|(upstream, refused)| {
            refused
                .iter()
                .filter(|(address, _)| !before.contains(&(upstream.name.as_str(), *address)))
                .map(|(address, why)| (upstream.name.clone(), *address, *why))
        })
        .collect()
}

impl Snapshot {
    /// The snapshot of `config` with the endpoints `found` has for its discovered upstreams
    /// and those that resolve a name, after `previous` if there is one, and the
    /// destinations of `previous` it does not have, retired only once it is taken in.
    pub(super) fn new(
        config: Arc<Compiled>,
        found: Found<'_>,
        slots: ListenerSlots,
        metrics: &Metrics,
        previous: Option<&Snapshot>,
        keys: &Keys,
        logs: Vec<Option<Sink>>,
    ) -> Result<(Self, Retiring), ProxyError> {
        runs_rate_limits(&config, edgerush_ratelimit::supported())?;
        // Kept for the same config, made again by endpoints found.
        let service_tls = match previous {
            Some(previous) if Arc::ptr_eq(&previous.config, &config) => {
                previous.service_tls.clone()
            }
            _ => crate::ratelimit::service_tls(&config)?,
        };
        let spans_from = config.tracing().map(|tracing| {
            let name = [("service.name", tracing.service_name.as_str())];
            edgerush_otlp::Source::new(&name, env!("CARGO_PKG_VERSION"))
        });
        // Kept for the same config, as its TLS is. A key BoringSSL will not take is set
        // aside, as the key set's own unusable keys are, and an issuer it takes none of has
        // its rules answer 500; `explain` shows which.
        let jwt_keys = match previous {
            Some(previous) if Arc::ptr_eq(&previous.config, &config) => {
                Arc::clone(&previous.jwt_keys)
            }
            _ => {
                Arc::new(crate::jwt::JwtKeys::of(config.issuers().iter().map(|issuer| &**issuer)).0)
            }
        };
        let Endpointed {
            kept: resolved,
            taking,
            zoned,
            pins,
            uids,
            refused,
        } = resolved(&config, found);
        let endpoints = resolved
            .iter()
            .map(|endpoints| endpoints.iter().map(authority).collect())
            .collect::<Result<_, _>>()?;
        let nothing_routed = Routed::default();
        let previous_routed = previous.map_or(&nothing_routed, |previous| &previous.routed);
        let serving = slots.serving();
        let routed = Routed::reconcile(&config, &serving, previous_routed, keys);
        let listeners: Vec<Option<usize>> = serving
            .iter()
            .map(|name| {
                let name = name.as_ref()?;
                config.listeners().iter().position(|l| l.name == *name)
            })
            .collect();
        let tls = listeners
            .iter()
            .enumerate()
            .map(|(position, at)| {
                let Some(listener) = at.and_then(|at| config.listeners().get(at)) else {
                    return Ok(None);
                };
                let Some(source) = &listener.tls else {
                    return Ok(None);
                };
                let before = previous
                    .and_then(|previous| previous.tls.get(position))
                    .and_then(Option::as_ref);
                if let Some(kept) = before.filter(|kept| kept.is_for(source)) {
                    return Ok(Some(Arc::clone(kept)));
                }
                // New certificates behind the front the listener had, if it can keep it.
                before
                    .map_or_else(|| Tls::new(source), |before| Tls::after(before, source))
                    .map(|tls| Some(Arc::new(tls)))
                    .map_err(|error| ProxyError::Tls {
                        listener: listener.name.clone(),
                        error,
                    })
            })
            .collect::<Result<_, _>>()?;
        // Advertised only where a socket serves it, on the port it is on.
        let alt_svc = listeners
            .iter()
            .zip(slots.quic.iter())
            .map(|(at, port)| {
                crate::way_back::alt_svc(at.and_then(|at| config.listeners().get(at))?, (*port)?)
            })
            .collect();
        let upstream_slots: Vec<usize> = config
            .upstreams()
            .iter()
            .map(|upstream| metrics.upstream_slot(&upstream.name))
            .collect();
        let limit_slots = config
            .limits()
            .iter()
            .map(|limit| metrics.limit_slot(&limit.name))
            .collect();
        let mut stores = Stores::default();
        let secure: Vec<Option<Arc<Secure>>> = config
            .upstreams()
            .iter()
            .map(|upstream| {
                let Some(source) = &upstream.tls else {
                    return Ok(None);
                };
                let kept = previous
                    .into_iter()
                    .flat_map(|previous| previous.secure.iter().flatten())
                    .find(|kept| kept.is_for(source, upstream.protocol));
                match kept {
                    Some(kept) => Ok(Some(Arc::clone(kept))),
                    None => {
                        Secure::new(source, upstream.protocol, &mut stores, metrics.handshakes())
                            .map(|secure| Some(Arc::new(secure)))
                            .map_err(|error| ProxyError::UpstreamTls {
                                upstream: upstream.name.clone(),
                                error,
                            })
                    }
                }
            })
            .collect::<Result<_, _>>()?;
        let nothing_yet = Destinations::default();
        let previous_destinations =
            previous.map_or(&nothing_yet, |previous| &previous.destinations);
        let (destinations, retiring) = Destinations::prepare(
            &config,
            Listed {
                endpoints: &resolved,
                taking: &taking,
                refused: &refused,
            },
            previous_destinations,
            keys,
            &secure,
            &upstream_slots,
        );
        let (pods, protected) = crate::upstream::protected::protected(
            &config,
            &resolved,
            &uids,
            previous.map(|previous| &previous.pods),
        );
        let persisting = config
            .upstreams()
            .iter()
            .zip(&pins)
            .map(|(upstream, pins)| {
                let persistence = upstream.session_persistence.as_ref()?;
                Some(Arc::new(Persisting::new(persistence, pins.clone())))
            })
            .collect();
        let hashing = config
            .upstreams()
            .iter()
            .zip(pins)
            .map(|(upstream, pins)| {
                let source = upstream.consistent_hash.clone()?;
                Some(Arc::new(Hashing::new(source, pins)))
            })
            .collect();
        let carried = previous.map_or_else(
            || vec![Carry::New; config.upstreams().len()],
            |previous| {
                Carry::between(
                    &previous.config,
                    &previous.destinations,
                    &config,
                    &destinations,
                )
            },
        );
        let snapshot = Self {
            config,
            generation: previous.map_or(0, |previous| previous.generation + 1),
            slots,
            listeners,
            endpoints,
            zoned,
            refused,
            upstream_slots,
            protected,
            persisting,
            hashing,
            pods,
            limit_slots,
            carried,
            destinations,
            tls,
            alt_svc,
            secure,
            routed,
            logs,
            service_tls,
            jwt_keys,
            spans_from,
        };
        Ok((snapshot, retiring))
    }
}

impl ListenerSlots {
    /// By slot, the name of the listener it serves: none for a slot that drains.
    fn serving(&self) -> Vec<Option<String>> {
        self.names
            .iter()
            .zip(self.draining.iter())
            .map(|(name, draining)| name.clone().filter(|_| !draining))
            .collect()
    }

    /// These slots changed: `freed`, if it is given, free again; the listeners `closed`
    /// names draining; and those `opened` names in the first that are free. Which slots
    /// were opened and closed.
    fn changing(
        &self,
        running: &Arc<Compiled>,
        changes: &Changes,
        freed: Option<usize>,
    ) -> Result<(Self, Slotted), ProxyError> {
        let Changes {
            opened,
            closed,
            http3,
        } = changes;
        let mut names = self.names.to_vec();
        let mut quic = self.quic.to_vec();
        let mut draining = self.draining.to_vec();
        let mut left = self.left.to_vec();
        let mut slotted = Slotted::default();
        if let Some(slot) = freed {
            let at = (
                names.get_mut(slot),
                quic.get_mut(slot),
                draining.get_mut(slot),
            );
            let (Some(name), Some(port), Some(drains @ true)) = at else {
                return Err(ProxyError::NotDraining(slot));
            };
            (*name, *port, *drains) = (None, None, false);
            if let Some(gone) = left.get_mut(slot) {
                *gone = None;
            }
        }
        for listener in closed {
            let slot = names
                .iter()
                .zip(&draining)
                .position(|(name, draining)| !draining && name.as_ref() == Some(listener));
            let Some((slot, drains)) = slot.and_then(|slot| Some((slot, draining.get_mut(slot)?)))
            else {
                return Err(ProxyError::ListenerNotOpen(listener.clone()));
            };
            *drains = true;
            let at = running.listeners().iter().position(|l| l.name == *listener);
            if let (Some(gone), Some(at)) = (left.get_mut(slot), at) {
                *gone = Some((Arc::clone(running), at));
            }
            slotted.closed.push(slot);
        }
        for (listener, port) in http3 {
            let slot = names
                .iter()
                .zip(&draining)
                .position(|(name, draining)| !draining && name.as_ref() == Some(listener));
            let Some(served) = slot.and_then(|slot| quic.get_mut(slot)) else {
                return Err(ProxyError::ListenerNotOpen(listener.clone()));
            };
            *served = *port;
        }
        for listener in opened {
            if names.iter().flatten().any(|name| *name == listener.name) {
                return Err(ProxyError::ListenerOpen(listener.name.clone()));
            }
            let Some(slot) = names.iter().position(Option::is_none) else {
                return Err(ProxyError::NoSlot(listener.name.clone()));
            };
            if let (Some(name), Some(port)) = (names.get_mut(slot), quic.get_mut(slot)) {
                *name = Some(listener.name.clone());
                *port = listener.quic;
            }
            slotted.opened.push(slot);
        }
        let slots = Self {
            names: names.into(),
            quic: quic.into(),
            draining: draining.into(),
            left: left.into(),
        };
        Ok((slots, slotted))
    }
}

/// What a config changes of the listeners' sockets ([`Proxy::reload_with`]).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Changes {
    /// Listeners whose sockets have been opened, to be served from now on.
    pub opened: Vec<Opened>,
    /// Listeners whose sockets are to close, to drain in their slots.
    pub closed: Vec<String>,
    /// Listeners kept whose HTTP/3 is turned on, on the port of the UDP socket opened for
    /// it, or off: what `Alt-Svc` says from now on.
    pub http3: Vec<(String, Option<u16>)>,
}

/// The slots a change of listeners took and closed ([`Proxy::reload_with`]).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Slotted {
    /// The slot each listener opened took, in the order they were given.
    pub opened: Vec<usize>,
    /// The slot of each listener closed, in the order they were given.
    pub closed: Vec<usize>,
}

/// A listener whose sockets have been opened, for [`Proxy::reload_with`] to serve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The listener's name in the config.
    pub name: String,
    /// The port of its UDP socket, where it serves HTTP/3: what `Alt-Svc` tells clients.
    pub quic: Option<u16>,
}

impl Proxy {
    /// A data plane that runs `config` on `workers` of them. Nothing is listened on or
    /// connected to yet, and no worker exists until [`Worker::new`] makes one.
    ///
    /// The worker count is told, not guessed: it is what the counters are sharded by, and
    /// a process left to work it out for itself reads the machine rather than what it was
    /// given ([03 §2] in the docs).
    ///
    /// # Errors
    ///
    /// Returns a [`ProxyError`] for an endpoint address that cannot be part of a request
    /// target (one with an IPv6 zone).
    ///
    /// [`Worker::new`]: super::Worker::new
    pub fn new(config: Compiled, workers: NonZeroUsize) -> Result<Self, ProxyError> {
        Self::with_key_cap(config, workers, KeyCap::UNPLANNED)
    }

    /// A data plane as [`Proxy::new`] makes one, whose rate-limiting keys hold no more than
    /// `key_cap` allows, whatever a config asks.
    ///
    /// # Errors
    ///
    /// As [`Proxy::new`].
    pub fn with_key_cap(
        config: Compiled,
        workers: NonZeroUsize,
        key_cap: KeyCap,
    ) -> Result<Self, ProxyError> {
        // Every slot there will be, the first config's listeners in the first of them.
        let most = MOST_LISTENERS.max(config.listeners().len());
        let slots = ListenerSlots {
            names: config
                .listeners()
                .iter()
                .map(|listener| Some(listener.name.clone()))
                .chain(std::iter::repeat(None))
                .take(most)
                .collect(),
            // A port the operating system chose is one the config does not know.
            quic: config
                .listeners()
                .iter()
                .map(|listener| {
                    listener.http3?;
                    Some(listener.address.port()).filter(|port| *port != 0)
                })
                .chain(std::iter::repeat(None))
                .take(most)
                .collect(),
            draining: vec![false; most].into(),
            left: vec![None; most].into(),
        };
        // A shard for every worker, so that no two write to one line of cache.
        let metrics = Metrics::new(workers, most);
        for (slot, _) in slots
            .names
            .iter()
            .enumerate()
            .filter(|(_, name)| name.is_some())
        {
            metrics.listen(slot);
        }
        let keys = Keys::default();
        let logs = Logs::new(workers.get(), Arc::clone(&metrics.logs_dropped));
        let prepared = logs.prepare(&config, &slots.names)?;
        let (namespaces, _) = tokio::sync::watch::channel(namespaces_of(&config));
        let (names, _) = tokio::sync::watch::channel(names_of(&config));
        // After none, nothing to retire; and nothing discovered or resolved yet.
        let (snapshot, _none) = Snapshot::new(
            Arc::new(config),
            Found {
                discovered: &Discovered::new(),
                named: &Named::new(),
                denied: &Denied::default(),
            },
            slots,
            &metrics,
            None,
            &keys,
            prepared.by_listener(),
        )?;
        let quic =
            h3_listener::Secrets::new().map_err(|error| ProxyError::Random(error.to_string()))?;
        logs.commit(prepared);
        Ok(Self {
            current: ArcSwap::from_pointee(snapshot),
            metrics,
            workers,
            rate_limits: std::sync::Mutex::default(),
            keys,
            key_cap,
            draining: AtomicBool::new(false),
            quic,
            logs,
            taps: super::tapped::Taps::default(),
            discovered: Mutex::default(),
            named: Mutex::default(),
            making: Mutex::default(),
            namespaces,
            names,
            denied: Mutex::default(),
            beside: std::sync::OnceLock::new(),
        })
    }

    /// Has `shown` written at the end of every scrape from now on: what the data plane's
    /// process counts outside it, its readiness probe's connections, in the Prometheus text
    /// format, families no scrape of the data plane's own has. Asked at each scrape's
    /// rendering, away from the workers. The first given stays: a second is not taken.
    pub fn show_beside(&self, shown: impl Fn() -> String + Send + Sync + 'static) {
        let _first = self.beside.set(Beside(Box::new(shown)));
    }

    /// The listeners' slots, each named by the listener whose sockets it holds, if one's
    /// are: the config the data plane was made with has the first of them, in its order, and
    /// a listener whose sockets are opened later the first that is free
    /// ([`Proxy::reload_with`]).
    #[must_use]
    pub fn listeners(&self) -> Arc<[Option<String>]> {
        Arc::clone(&self.current.load().slots.names)
    }

    /// What `config` asks its rate-limiting keys to hold beyond what this data plane may, and
    /// what it would run them at instead: none if it asks for no more ([`KeyCap`]).
    #[must_use]
    pub fn key_cap_held_back(&self, config: &Compiled) -> Option<(u64, u64)> {
        let stated = config.rate_limiting().max_key_bytes()?;
        let wanted = self.key_cap.held_back(stated)?;
        Some((wanted, self.key_cap.of(stated)))
    }

    /// Drains the data plane: every worker, at its next sweep, stops accepting and lets its
    /// connections go as they finish (03 §10). It cannot be undone.
    pub fn drain(&self) {
        self.draining.store(true, Ordering::Release);
    }

    /// Runs `config` from now on. It is published whole and at once: every request is
    /// served by one config or by the other, none waits and none is dropped. Requests that
    /// are under way finish by the rule they began with; sockets stay open and upstream
    /// connections stay warm.
    ///
    /// A listener keeps its sockets by its name. While a config does not have it, nothing
    /// that comes in on its sockets has a route; a listener that has no sockets is not
    /// served until [`Proxy::reload_with`] is told they are open.
    ///
    /// # Errors
    ///
    /// Returns a [`ProxyError`] as [`Proxy::new`] does; the data plane then runs on as it
    /// was.
    pub fn reload(&self, config: Compiled) -> Result<(), ProxyError> {
        self.reload_with(config, &Changes::default()).map(|_| ())
    }

    /// Puts `snapshot` in force, and calls every request waiting in a protected backend's
    /// queue to pick again on it: a new config may make room with no slot given back — a
    /// cap raised, a pod added — and the line hears of room only from a slot given back
    /// otherwise (25 §7).
    fn install(&self, snapshot: Snapshot) {
        let snapshot = Arc::new(snapshot);
        self.current.store(Arc::clone(&snapshot));
        for protected in snapshot.protected.iter().flatten() {
            protected.line.call_all();
        }
    }

    /// Runs `config` from now on, as [`Proxy::reload`] does, with the listeners' sockets
    /// changed as `changes` says: each listener opened takes the first slot that is free,
    /// its counters at zero and its access log with it; each closed drains in its slot,
    /// serving nothing, until [`Proxy::free`] frees it; each whose HTTP/3 is turned on or
    /// off says so in its `Alt-Svc`. Their slots, for the sockets to be accepted on as those
    /// listeners and the workers to stop accepting on.
    ///
    /// # Errors
    ///
    /// Returns a [`ProxyError`] as [`Proxy::new`] does, and for a listener opened that has
    /// sockets or a slot that drains, or that no slot is free for, and for one closed or
    /// with HTTP/3 changed whose sockets are not served; the data plane then runs on as it
    /// was, and no slot changes.
    pub fn reload_with(&self, config: Compiled, changes: &Changes) -> Result<Slotted, ProxyError> {
        let slotted = self.publish(Some(Arc::new(config)), changes, None)?;
        self.metrics.reloads.inc();
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = now.map_or(0, |since_epoch| since_epoch.as_secs());
        self.metrics.last_reload.store(now, Ordering::Relaxed);
        Ok(slotted)
    }

    /// Changes the listeners' sockets as `changes` says, under the config that runs, as
    /// [`Proxy::reload_with`] changes them: for what waited for another's drain. Their slots.
    ///
    /// # Errors
    ///
    /// As [`Proxy::reload_with`]'s; the data plane then runs on as it was.
    pub fn listen(&self, changes: &Changes) -> Result<Slotted, ProxyError> {
        self.publish(None, changes, None)
    }

    /// Frees `slot`, whose listener's sockets are closed and whose connections have all
    /// ended: another listener may take it, its counters at zero.
    ///
    /// # Errors
    ///
    /// For a slot that is not draining, or as [`Proxy::reload_with`]'s; the data plane then
    /// runs on as it was.
    pub fn free(&self, slot: usize) -> Result<(), ProxyError> {
        self.publish(None, &Changes::default(), Some(slot))
            .map(drop)
    }

    /// Publishes `config`, or the config that runs again, with the slots changed as
    /// [`ListenerSlots::changing`] changes them.
    fn publish(
        &self,
        config: Option<Arc<Compiled>>,
        changes: &Changes,
        freed: Option<usize>,
    ) -> Result<Slotted, ProxyError> {
        let _making = self.making.lock().unwrap_or_else(PoisonError::into_inner);
        // Against the config on its way out, so that a destination which has not changed
        // keeps what its connections are filed under and one that has gone is retired.
        let previous = self.current.load();
        let config = config.unwrap_or_else(|| Arc::clone(&previous.config));
        let (slots, slotted) = previous.slots.changing(&previous.config, changes, freed)?;
        let mut prepared = self.logs.prepare(&config, &slots.serving())?;
        // A listener that drains logs where it did until it has drained.
        for (slot, _) in slots.draining.iter().enumerate().filter(|(_, d)| **d) {
            prepared.keep(slot, previous.logs.get(slot).copied().flatten());
        }
        let discovered = self
            .discovered
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let named = self.named.lock().unwrap_or_else(PoisonError::into_inner);
        let (denied, told) = self.denied();
        let (snapshot, retiring) = Snapshot::new(
            config,
            Found {
                discovered: &discovered,
                named: &named,
                denied: &denied,
            },
            slots,
            &self.metrics,
            Some(&previous),
            &self.keys,
            prepared.by_listener(),
        )?;
        let refusals = newly_refused(&previous, &snapshot);
        drop(named);
        drop(discovered);
        drop(previous);
        // Held until the config is in, so that no worker pairs either config with the
        // other's thread.
        let mut rate_limits = self
            .rate_limits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Not started yet, starting them starts it for whichever config runs then.
        let hub = match &rate_limits.failed {
            Some(failed) => self.hub_for(&snapshot, rate_limits.hub.as_ref(), failed)?,
            None => None,
        };
        let local = match &rate_limits.failed {
            Some(failed) => self.local_for(&snapshot.config, rate_limits.local.as_ref(), failed)?,
            None => None,
        };
        let synchronous = match &rate_limits.failed {
            Some(failed) => self.sync_for(&snapshot, rate_limits.synchronous.as_ref(), failed)?,
            None => None,
        };
        // Only now that all of it is accepted: a config refused for one listener must not
        // have changed the certificates of another, nor opened a file it logs to, nor let
        // go of the running config's connections.
        for tls in snapshot.tls.iter().flatten() {
            tls.install();
        }
        retiring.retire();
        // A thread kept keeps the keys it holds, now within this config's bound (06 §8), and
        // dials the pods with this config's certificate from now on; so does a synchronous
        // mode's process kept.
        if let (Some(hub), Some(service)) = (&hub, snapshot.config.rate_limit_service()) {
            hub.set_capacity(self.key_cap.of(service.max_key_bytes));
            hub.set_tls(snapshot.service_tls.clone());
        }
        if let Some(synchronous) = &synchronous {
            synchronous.set_tls(snapshot.service_tls.clone());
        }
        // Before any request of it can make a record, or be counted.
        self.logs.commit(prepared);
        for slot in &slotted.opened {
            self.metrics.listen(*slot);
        }
        let namespaces = namespaces_of(&snapshot.config);
        let names = names_of(&snapshot.config);
        self.install(snapshot);
        // Followed and resolved from now on, and those it no longer names forgotten.
        self.namespaces.send_if_modified(|followed| {
            let changed = *followed != namespaces;
            *followed = namespaces;
            changed
        });
        self.names.send_if_modified(|resolving| {
            let changed = *resolving != names;
            *resolving = names;
            changed
        });
        rate_limits.hub = hub;
        rate_limits.local = local;
        rate_limits.synchronous = synchronous;
        drop(rate_limits);
        tell(told.as_ref(), refusals);
        Ok(slotted)
    }

    /// Takes in the EndpointSlices of namespaces followed: for each, every slice it now
    /// has, or none when it is no longer followed. An upstream whose Service is in one is
    /// served with the endpoints they give it from now on, published as a reload publishes
    /// a config, the config itself as it was: an endpoint kept keeps its connections and
    /// what is known of it, one added slow-starts beside them, and one gone is retired, an
    /// exchange under way finishing (03 §6). The slices are kept, so that a config that
    /// comes to name another Service of the namespace has its endpoints at once. Whether
    /// the running config's endpoints changed.
    ///
    /// # Errors
    ///
    /// Returns a [`ProxyError`] as [`Proxy::new`] does; nothing is taken in then.
    pub fn rediscover(
        &self,
        changes: impl IntoIterator<Item = (String, Option<Arc<[EndpointSlice]>>)>,
    ) -> Result<bool, ProxyError> {
        let _making = self.making.lock().unwrap_or_else(PoisonError::into_inner);
        let previous = self.current.load();
        let mut discovered = self
            .discovered
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut next = discovered.clone();
        for (namespace, slices) in changes {
            match slices {
                Some(slices) => next.insert(namespace, by_service(&slices)),
                None => next.remove(&namespace),
            };
        }
        let named = self.named.lock().unwrap_or_else(PoisonError::into_inner);
        let (denied, told) = self.denied();
        let now = Found {
            discovered: &discovered,
            named: &named,
            denied: &denied,
        };
        let then = Found {
            discovered: &next,
            named: &named,
            denied: &denied,
        };
        if resolved(&previous.config, then) == resolved(&previous.config, now) {
            *discovered = next;
            return Ok(false);
        }
        // The running config's listeners, logs and TLS are as they were, and are kept.
        let (snapshot, retiring) = Snapshot::new(
            Arc::clone(&previous.config),
            then,
            previous.slots.clone(),
            &self.metrics,
            Some(&previous),
            &self.keys,
            previous.logs.clone(),
        )?;
        *discovered = next;
        let refusals = newly_refused(&previous, &snapshot);
        drop(named);
        drop(previous);
        // As a reload holds it, so that no worker makes its limiter between the two.
        let rate_limits = self
            .rate_limits
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        retiring.retire();
        self.install(snapshot);
        drop(rate_limits);
        tell(told.as_ref(), refusals);
        Ok(true)
    }

    /// Takes in what names resolved to: for each, every address it resolves to now, an
    /// empty list for one looked up that does not resolve, or none when it is no longer
    /// resolved. An upstream that resolves one is served with what it resolved to, on its
    /// port, from now on, as [`Proxy::rediscover`] serves discovered endpoints: an address
    /// kept keeps its connections, one added slow-starts, and one gone is retired. An
    /// answer's order is not kept, so that one that comes back in another order changes
    /// nothing. Whether the running config's endpoints changed.
    ///
    /// # Errors
    ///
    /// Returns a [`ProxyError`] as [`Proxy::new`] does; nothing is taken in then.
    pub fn reresolve(
        &self,
        changes: impl IntoIterator<Item = (String, Option<Vec<IpAddr>>)>,
    ) -> Result<bool, ProxyError> {
        let _making = self.making.lock().unwrap_or_else(PoisonError::into_inner);
        let previous = self.current.load();
        let discovered = self
            .discovered
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut named = self.named.lock().unwrap_or_else(PoisonError::into_inner);
        let (denied, told) = self.denied();
        let mut next = named.clone();
        for (name, addresses) in changes {
            match addresses {
                Some(addresses) => {
                    let ordered: BTreeSet<IpAddr> = addresses.into_iter().collect();
                    next.insert(name, ordered.into_iter().collect())
                }
                None => next.remove(&name),
            };
        }
        let now = Found {
            discovered: &discovered,
            named: &named,
            denied: &denied,
        };
        let then = Found {
            discovered: &discovered,
            named: &next,
            denied: &denied,
        };
        if resolved(&previous.config, then) == resolved(&previous.config, now) {
            *named = next;
            return Ok(false);
        }
        // The running config's listeners, logs and TLS are as they were, and are kept.
        let (snapshot, retiring) = Snapshot::new(
            Arc::clone(&previous.config),
            then,
            previous.slots.clone(),
            &self.metrics,
            Some(&previous),
            &self.keys,
            previous.logs.clone(),
        )?;
        *named = next;
        let refusals = newly_refused(&previous, &snapshot);
        drop(named);
        drop(discovered);
        drop(previous);
        // As a reload holds it, so that no worker makes its limiter between the two.
        let rate_limits = self
            .rate_limits
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        retiring.retire();
        self.install(snapshot);
        drop(rate_limits);
        tell(told.as_ref(), refusals);
        Ok(true)
    }

    /// Refuses, beside the ranges no data plane sends to, the addresses `denied` names, of
    /// every address discovered or resolved from now on, and tells `told` of each as it
    /// comes to be refused: its upstream, the address and why (03 §6). For the start, before
    /// anything is discovered or resolved: what was is looked at again only as it changes.
    pub fn deny(
        &self,
        denied: Denied,
        told: impl Fn(&str, SocketAddr, Refusal) + Send + Sync + 'static,
    ) {
        let mut held = self.denied.lock().unwrap_or_else(PoisonError::into_inner);
        *held = Egress {
            denied,
            told: Some(Arc::new(told)),
        };
    }

    /// Refuses `addresses` from now on, the gateway's other pods', as the control plane names
    /// them, in place of those it named before: every address discovered or resolved is
    /// looked at again, an endpoint now refused retired and one no longer refused served,
    /// as [`Proxy::rediscover`] serves endpoints that change. Whether the running config's
    /// endpoints changed.
    ///
    /// # Errors
    ///
    /// Returns a [`ProxyError`] as [`Proxy::new`] does; nothing is taken in then.
    pub fn gateway(&self, addresses: Vec<IpAddr>) -> Result<bool, ProxyError> {
        let _making = self.making.lock().unwrap_or_else(PoisonError::into_inner);
        let previous = self.current.load();
        let discovered = self
            .discovered
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let named = self.named.lock().unwrap_or_else(PoisonError::into_inner);
        let (denied, told) = self.denied();
        let mut next = denied.clone();
        next.gateway = addresses;
        let now = Found {
            discovered: &discovered,
            named: &named,
            denied: &denied,
        };
        let then = Found {
            discovered: &discovered,
            named: &named,
            denied: &next,
        };
        let changed = resolved(&previous.config, then) != resolved(&previous.config, now);
        if changed {
            // The running config's listeners, logs and TLS are as they were, and are kept.
            let (snapshot, retiring) = Snapshot::new(
                Arc::clone(&previous.config),
                then,
                previous.slots.clone(),
                &self.metrics,
                Some(&previous),
                &self.keys,
                previous.logs.clone(),
            )?;
            let refusals = newly_refused(&previous, &snapshot);
            // As a reload holds it, so that no worker makes its limiter between the two.
            let rate_limits = self
                .rate_limits
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            retiring.retire();
            self.install(snapshot);
            drop(rate_limits);
            tell(told.as_ref(), refusals);
        }
        self.denied
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .denied = next;
        Ok(changed)
    }

    /// What is refused, and who is told.
    fn denied(&self) -> (Denied, Option<Told>) {
        let held = self.denied.lock().unwrap_or_else(PoisonError::into_inner);
        (held.denied.clone(), held.told.clone())
    }

    /// The names the running config's upstreams resolve, for whoever resolves them: each
    /// change as a reload makes it, a name it no longer has to be forgotten
    /// ([`Proxy::reresolve`] with none).
    #[must_use]
    pub fn names(&self) -> tokio::sync::watch::Receiver<BTreeSet<String>> {
        self.names.subscribe()
    }

    /// The names the running config's upstreams resolve that have not been looked up yet,
    /// in order: what a data plane that has just started waits for before it serves, as it
    /// waits for the first EndpointSlices (03 §6).
    #[must_use]
    pub fn unresolved(&self) -> Vec<String> {
        let named = self.named.lock().unwrap_or_else(PoisonError::into_inner);
        self.names
            .borrow()
            .iter()
            .filter(|name| !named.contains_key(*name))
            .cloned()
            .collect()
    }

    /// Has the access logs' files opened again by their paths, for whoever moved them
    /// aside to rotate them: what `SIGUSR1` asks for, as it asks NGINX and Envoy.
    pub fn reopen_logs(&self) {
        self.logs.reopen();
    }

    /// Has every worker hand over the access-log records it holds, and waits up to `within`
    /// for all of them to be written: for the end of a drain, before the process exits.
    /// Whether everything was written in time.
    #[must_use]
    pub fn finish_logs(&self, within: Duration) -> bool {
        self.logs.finish(within)
    }

    /// Each rate limit of the current config whose counts are kept apart, with its key as
    /// written and the requests it has let through without a key since the data plane
    /// started: what is said of them once a minute (06 §2). For the main loop: it allocates.
    #[must_use]
    pub fn unkeyed(&self) -> Vec<Unkeyed> {
        let snapshot = self.current.load();
        snapshot
            .config
            .limits()
            .iter()
            .zip(snapshot.limit_slots.iter())
            .filter(|(_, slot)| !Metrics::is_overflow(**slot))
            .filter_map(|(limit, slot)| {
                Some(Unkeyed {
                    limit: limit.name.clone(),
                    key: limit.key.clone(),
                    count: self.metrics.unkeyed(*slot)?,
                })
            })
            .collect()
    }

    /// What has been counted, in the Prometheus text format: per listener and per upstream
    /// of the current config. Counters are kept outside the config, so a reload resets
    /// none of them. For scrapes: it adds up the shards of every series and allocates.
    #[must_use]
    pub fn metrics(&self) -> String {
        let snapshot = self.current.load();
        let upstreams: Vec<(&str, usize)> = snapshot
            .config
            .upstreams()
            .iter()
            .zip(&snapshot.upstream_slots)
            .map(|(upstream, slot)| (upstream.name.as_str(), *slot))
            .collect();
        // Read where the health checker and the workers write it, at the moment of the
        // scrape.
        let endpoints: Vec<(&str, usize, usize)> = snapshot
            .config
            .upstreams()
            .iter()
            .enumerate()
            .map(|(position, upstream)| {
                // Of those requests are balanced over: a pod that drains is shown apart.
                let taking = snapshot.destinations.taking(position);
                let destinations = snapshot.destinations.of(position);
                let count = |which: fn(&ReuseIdentity) -> bool| {
                    destinations
                        .iter()
                        .take(taking)
                        .filter(|destination| which(destination))
                        .count()
                };
                let serving = count(ReuseIdentity::is_healthy);
                let aside = count(|destination| destination.set_aside_for().is_some());
                (upstream.name.as_str(), serving, aside)
            })
            .collect();
        let limits: Vec<(&str, usize, bool)> = snapshot
            .config
            .limits()
            .iter()
            .zip(snapshot.limit_slots.iter())
            .map(|(limit, slot)| (limit.name.as_str(), *slot, limit.dry_run))
            .collect();
        let mut scrape = self
            .metrics
            .render(&snapshot.slots.names, &upstreams, &endpoints);
        let mut refused: Vec<(&str, &'static str, usize)> = Vec::new();
        for (upstream, addresses) in snapshot.config.upstreams().iter().zip(&snapshot.refused) {
            let mut by_why: BTreeMap<Refusal, usize> = BTreeMap::new();
            for (_, why) in addresses {
                *by_why.entry(*why).or_default() += 1;
            }
            for (why, count) in by_why {
                refused.push((upstream.name.as_str(), why.label(), count));
            }
        }
        scrape.push_str(&Metrics::render_refused(&refused));
        scrape.push_str(&Metrics::render_taps(self.taps.count()));
        // Read where the workers write them, at the moment of the scrape.
        let protected: Vec<(&str, usize, u64)> = snapshot
            .config
            .upstreams()
            .iter()
            .zip(&snapshot.upstream_slots)
            .zip(&snapshot.protected)
            .filter_map(|((upstream, slot), protected)| {
                let in_flight = protected
                    .as_ref()?
                    .counts
                    .iter()
                    .map(|pod| u64::from(pod.in_flight()))
                    .sum();
                Some((upstream.name.as_str(), *slot, in_flight))
            })
            .collect();
        scrape.push_str(&self.metrics.render_protected(&protected));
        let persisting: Vec<(&str, usize, usize)> = snapshot
            .config
            .upstreams()
            .iter()
            .zip(&snapshot.upstream_slots)
            .enumerate()
            .filter(|(_, (upstream, _))| upstream.session_persistence.is_some())
            .map(|(position, (upstream, slot))| {
                let destinations = &snapshot.destinations;
                let draining = destinations.of(position).len() - destinations.taking(position);
                (upstream.name.as_str(), *slot, draining)
            })
            .collect();
        scrape.push_str(&self.metrics.render_persisting(&persisting));
        let hashing: Vec<(&str, usize)> = snapshot
            .config
            .upstreams()
            .iter()
            .zip(&snapshot.upstream_slots)
            .filter(|(upstream, _)| upstream.consistent_hash.is_some())
            .map(|(upstream, slot)| (upstream.name.as_str(), *slot))
            .collect();
        scrape.push_str(&self.metrics.render_hashing(&hashing));
        // Only a config that enforces limits shows them.
        let max_key_bytes = snapshot
            .config
            .rate_limiting()
            .max_key_bytes()
            .map(|stated| self.key_cap.of(stated));
        if let Some(max_key_bytes) = max_key_bytes
            && !limits.is_empty()
        {
            scrape.push_str(&self.metrics.render_limits(&limits, max_key_bytes));
            // The process thread's own measures.
            let (_, hub) = self.hub();
            if let Some(hub) = hub {
                scrape.push_str(&hub.render_stats());
            }
            let (_, synchronous) = self.sync_limits();
            if let Some(synchronous) = synchronous {
                scrape.push_str(&synchronous.render_stats());
            }
        }
        if let Some(Beside(shown)) = self.beside.get() {
            scrape.push_str(&shown());
        }
        scrape
    }

    /// How many connections are open, on every listener and every worker, over TCP and
    /// QUIC alike: what a draining process waits on before it exits (03 §10).
    #[must_use]
    pub fn open_connections(&self) -> usize {
        self.metrics.open_connections()
    }

    /// Probes the endpoints of every upstream that asks for health checks, for as long as
    /// the data plane runs, and keeps those that fail them out of load balancing
    /// ([03 §6](../../docs/03-data-plane.md)). For a thread and runtime of its own, in a
    /// `LocalSet`: the probes must still run when the workers are saturated.
    pub async fn check_health(self: Arc<Self>) {
        crate::health::check(self).await;
    }

    /// The destinations of the running config that are set aside, and how long each waits
    /// for its connect probe: the data plane's `set_aside_ms`.
    pub(crate) fn set_aside(&self) -> (Vec<Arc<ReuseIdentity>>, Duration) {
        let snapshot = self.current.load();
        let aside = snapshot
            .destinations
            .all()
            .filter(|destination| destination.set_aside_for().is_some())
            .map(Arc::clone)
            .collect();
        (aside, snapshot.config.data_plane().set_aside)
    }

    /// The rate-limiting thread `config` decides its limits with: none without a service,
    /// `running` if it reaches the service as it is set, else one started, calling `failed`
    /// if it fails.
    fn hub_for(
        &self,
        snapshot: &Snapshot,
        running: Option<&Arc<crate::ratelimit::Hub>>,
        failed: &crate::ratelimit::Failed,
    ) -> Result<Option<Arc<crate::ratelimit::Hub>>, ProxyError> {
        let Some(service) = snapshot.config.rate_limit_service() else {
            return Ok(None);
        };
        if let Some(running) = running.filter(|running| running.serves(service)) {
            return Ok(Some(Arc::clone(running)));
        }
        crate::ratelimit::Hub::start(
            service,
            self.workers.get(),
            self.key_cap.of(service.max_key_bytes),
            Some(failed.clone()),
            snapshot.service_tls.clone(),
        )
        .map(Some)
    }

    /// The keys `config` decides its limits with in local mode: none in another mode;
    /// `running`, within the new cap, if there are some, so that a reload keeps them; else
    /// new ones, their sweep calling `failed` if it fails.
    fn local_for(
        &self,
        config: &Compiled,
        running: Option<&Arc<crate::ratelimit::local::Process>>,
        failed: &crate::ratelimit::Failed,
    ) -> Result<Option<Arc<crate::ratelimit::local::Process>>, ProxyError> {
        let CompiledRateLimiting::Local { max_key_bytes } = *config.rate_limiting() else {
            return Ok(None);
        };
        let max_key_bytes = self.key_cap.of(max_key_bytes);
        if let Some(running) = running {
            running.set_capacity(max_key_bytes);
            return Ok(Some(Arc::clone(running)));
        }
        crate::ratelimit::local::Process::start(max_key_bytes, Some(failed.clone()))
            .map(Some)
            .map_err(|error| ProxyError::RateLimitThread(format!("no thread: {error}")))
    }

    /// The synchronous mode's side of the process for `config`: none in another mode;
    /// `running`, if it asks as `config` says, so that its workers keep their streams; else
    /// a new one, carrying across what `running` knows of an outage, its threads calling
    /// `failed` if one fails.
    fn sync_for(
        &self,
        snapshot: &Snapshot,
        running: Option<&Arc<crate::ratelimit::synchronous::Process>>,
        failed: &crate::ratelimit::Failed,
    ) -> Result<Option<Arc<crate::ratelimit::synchronous::Process>>, ProxyError> {
        let CompiledRateLimiting::Synchronous(synchronous) = snapshot.config.rate_limiting() else {
            return Ok(None);
        };
        if let Some(running) = running
            && running.is_for(synchronous)
        {
            return Ok(Some(Arc::clone(running)));
        }
        crate::ratelimit::synchronous::Process::start(
            synchronous.clone(),
            self.key_cap.of(synchronous.max_key_bytes),
            self.workers,
            Some(failed.clone()),
            running.map(|running| &**running),
            snapshot.service_tls.clone(),
        )
        .map(Some)
        .map_err(|error| ProxyError::RateLimitThread(format!("no thread: {error}")))
    }

    /// The running config and the keys its limits are decided with in local mode, taken in
    /// together, as [`hub`](Self::hub) takes the thread.
    pub(super) fn local_limits(
        &self,
    ) -> (Arc<Snapshot>, Option<Arc<crate::ratelimit::local::Process>>) {
        let rate_limits = self
            .rate_limits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (self.current.load_full(), rate_limits.local.clone())
    }

    /// The running config and the synchronous mode's side of the process, taken in
    /// together, as [`hub`](Self::hub) takes the thread.
    pub(super) fn sync_limits(
        &self,
    ) -> (
        Arc<Snapshot>,
        Option<Arc<crate::ratelimit::synchronous::Process>>,
    ) {
        let rate_limits = self
            .rate_limits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (self.current.load_full(), rate_limits.synchronous.clone())
    }

    /// The running config and the rate-limiting thread its limits are decided with, which
    /// are always taken in together; no thread for a config with limits if they were not
    /// started ([`Proxy::start_rate_limits`]). For a worker making its limiter: it takes a
    /// lock.
    pub(super) fn hub(&self) -> (Arc<Snapshot>, Option<Arc<crate::ratelimit::Hub>>) {
        let rate_limits = self
            .rate_limits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (self.current.load_full(), rate_limits.hub.clone())
    }

    /// Starts the data plane's rate limits: the process's rate-limiting thread for the
    /// running config, if it has a rate-limiting service, and from now on for every config
    /// taken in whose service is set otherwise, a reload refused if its thread cannot be
    /// started ([06 §4](../../docs/06-rate-limiting.md)). Called before a request is
    /// served: until then a request under a limit is refused, as one its limits cannot
    /// decide (503).
    ///
    /// `failed` is called if a thread fails: it panics, or a task of its does
    /// ([03 §2](../../docs/03-data-plane.md)). Whoever runs the data plane fails the process
    /// then, as when a worker's thread fails: without the thread every request that asks it
    /// is refused and nothing more is reported to the service. A thread that ends because a
    /// reload replaced it, or the data plane went, has not failed.
    ///
    /// Once started, a later call does nothing.
    ///
    /// # Errors
    ///
    /// [`ProxyError::RateLimitThread`] if the thread cannot be started: the data plane
    /// cannot run its config.
    pub fn start_rate_limits(
        &self,
        failed: impl Fn() + Send + Sync + 'static,
    ) -> Result<(), ProxyError> {
        let mut rate_limits = self
            .rate_limits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if rate_limits.failed.is_some() {
            return Ok(());
        }
        let failed = crate::ratelimit::Failed(Arc::new(failed));
        let current = self.current.load();
        rate_limits.hub = self.hub_for(&current, None, &failed)?;
        rate_limits.local = self.local_for(&current.config, None, &failed)?;
        rate_limits.synchronous = self.sync_for(&current, None, &failed)?;
        rate_limits.failed = Some(failed);
        Ok(())
    }

    /// Counts `destination` as set aside, for its upstream. For the health checker, as it
    /// finds one: it takes a lock, which is why no worker counts it.
    pub(crate) fn count_set_aside(&self, destination: &ReuseIdentity) {
        let slot = self.metrics.upstream_slot(destination.upstream());
        if let Some(counters) = self.metrics.upstream(slot) {
            match destination.aside() {
                Some(Aside::NoPort) => counters.set_asides_no_port.inc(),
                _ => counters.set_asides.inc(),
            }
        }
    }

    /// The destinations of the running config whose endpoints are probed.
    pub(crate) fn checked(&self) -> impl Iterator<Item = Arc<ReuseIdentity>> + use<> {
        let snapshot = self.current.load();
        let checked: Vec<Arc<ReuseIdentity>> = snapshot
            .destinations
            .all()
            .filter(|destination| destination.health_check().is_some())
            .map(Arc::clone)
            .collect();
        checked.into_iter()
    }

    /// Counts a failure to accept on the socket of the listener at position `listener`,
    /// and says how long to wait before accepting again: not at all after the failure of
    /// the one connection that was next in line, a moment after one that is not about a
    /// connection — out of file descriptors, say — and would only happen again at once.
    /// For whoever accepts by themselves and serves with [`Worker::serve_connection`].
    ///
    /// [`Worker::serve_connection`]: super::Worker::serve_connection
    pub fn accept_failed(&self, listener: usize, error: &io::Error) -> Option<Duration> {
        if let Some(counters) = self.metrics.listener(listener) {
            counters.accept_errors.inc();
        }
        (!is_about_one_connection(error)).then_some(ACCEPT_PAUSE)
    }

    /// Counts the listener at position `listener` stopping accepting, for `why`
    /// ([03 §9](../../docs/03-data-plane.md)). For whoever accepts by themselves.
    pub fn accept_paused(&self, listener: usize, why: AcceptPause) {
        if let Some(counters) = self.metrics.listener(listener) {
            counters.paused(why);
        }
    }

    /// Shows that a worker gave its socket of the listener at position `listener` the
    /// backlog `now`, where it gave `was` (0 for a socket it had given none, and `now` 0
    /// for one that has closed) ([`crate::connections::Loads::backlog`]). For whoever
    /// accepts by themselves.
    pub fn backlog_given(&self, listener: usize, was: usize, now: usize) {
        if let Some(counters) = self.metrics.listener(listener) {
            counters.backlog_given(was, now);
        }
    }
}

/// Tells `told`, if anyone, of each address `refusals` holds.
fn tell(told: Option<&Told>, refusals: Vec<(String, SocketAddr, Refusal)>) {
    if let Some(told) = told {
        for (upstream, address, why) in refusals {
            told(&upstream, address, why);
        }
    }
}
