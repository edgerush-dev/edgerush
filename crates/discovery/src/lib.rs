//! A Kubernetes Service's endpoints, from its EndpointSlices
//! ([03 §6](../../../docs/03-data-plane.md)).
//!
//! A pure crate: the slices are passed in, as the data plane's watch has them, and
//! [`Endpoints::of`] says which addresses take requests. No I/O, no clocks.
//!
//! An endpoint's conditions are read as the API asks: `ready` unknown is ready, `serving`
//! unknown is `ready`'s value, `terminating` unknown is not terminating. A ready endpoint
//! takes requests. One that is terminating but still serving takes them only while the
//! Service has no ready endpoint, as kube-proxy has it, so that a Service of one pod being
//! replaced is not unreachable while the old pod finishes and the new one is not ready yet.
//! Any other takes none.
//!
//! An endpoint is its first address, which the API says the others are interchangeable
//! with, so that a pod is one endpoint however many addresses it lists. The port is the
//! slice's own for the Service's port, matched by its name, or, for the Service's only
//! port left unnamed, the one port without a name; over TCP, or over UDP for an upstream
//! that takes datagrams ([`Endpoints::of_over`], 24 §2). IPv4 and IPv6 slices both
//! count; FQDN slices do not, as endpoints are pod addresses. An address listed more than
//! once, as while slices are being replaced, is one endpoint, the readiest of its copies.
//!
//! A dual-stack Service lists each pod twice, in a slice of each family. The pod is still
//! one endpoint, at its address of the data plane's own [`Family`]: two would each take the
//! pod's cap (25 §3), and a retry kept from one would go to the same pod at the other. The
//! two are known for one pod by its UID, so an endpoint that names no pod is its own.
//!
//! Zone hints are followed as kube-proxy follows them: [`Endpoints::for_zone`] gives the
//! endpoints in use hinted for a zone only when every one in use carries a zone hint and at
//! least one names it. An address listed more than once is hinted only if every copy is,
//! for the zones of them all, so that a slice being replaced turns narrowing off rather
//! than half on. [`zone_of`] finds the data plane's own zone, that of the endpoint at one of
//! its own addresses in the slices of a Service that selects its pods.

use edgerush_config::{KubernetesService, ServicePort};
use k8s_openapi::api::discovery::v1::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice};
use std::collections::BTreeSet;
use std::collections::btree_map::{BTreeMap, Entry};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The transport a Service's port is matched over: an EndpointSlice says each port's,
/// TCP where it says none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// Every upstream's but a `udp` one's.
    Tcp,
    /// A `udp` upstream's ([24 §2](../../../docs/24-udp-proxying.md)).
    Udp,
}

impl Transport {
    /// Its name, as a slice's port says it.
    fn name(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

/// The family of address a pod of both is reached at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl Family {
    /// The data plane's own, whose addresses are `own`, its primary first, as Kubernetes
    /// lists a pod's: one it surely has a way out by, where it may have none by the other.
    /// IPv4 where it knows none of its own.
    #[must_use]
    pub fn of(own: &[IpAddr]) -> Self {
        match own.first().map(IpAddr::to_canonical) {
            Some(IpAddr::V6(_)) => Self::V6,
            Some(IpAddr::V4(_)) | None => Self::V4,
        }
    }

    /// Which of a Service's addresses it is reached at: those of this family, or all where
    /// it has none.
    #[must_use]
    pub fn among(self, addresses: &[IpAddr]) -> Vec<IpAddr> {
        let is_of = |address: &&IpAddr| address.is_ipv6() == (self == Self::V6);
        if addresses.iter().any(|address| is_of(&address)) {
            addresses.iter().filter(is_of).copied().collect()
        } else {
            addresses.to_vec()
        }
    }

    /// Whether a slice of this type is of its addresses.
    fn is_of(self, address_type: &str) -> bool {
        address_type
            == match self {
                Self::V4 => "IPv4",
                Self::V6 => "IPv6",
            }
    }
}

/// The label an EndpointSlice names its Service with.
pub const SERVICE_NAME_LABEL: &str = "kubernetes.io/service-name";

/// A Service's endpoints, for one of its ports: those ready, and those terminating that
/// still serve, and the zones each is hinted for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Endpoints {
    ready: BTreeSet<SocketAddr>,
    terminating: BTreeSet<SocketAddr>,
    /// The zones each is hinted for, those of every copy of it; none for one a copy of
    /// which carries no zone hint.
    zones: BTreeMap<SocketAddr, Option<BTreeSet<String>>>,
}

/// What an endpoint is fit for, readiest last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Fit {
    /// Terminating, and still serving.
    Terminating,
    /// Ready.
    Ready,
}

impl Endpoints {
    /// The endpoints of `service`'s port in those of `slices` that are its: in its
    /// namespace and labelled with its name. Others are passed over, as is whatever the
    /// data plane cannot use. Over TCP, a pod of both families at its IPv4 address.
    #[must_use]
    pub fn of(service: &KubernetesService, slices: &[EndpointSlice]) -> Self {
        Self::of_over(service, slices, Transport::Tcp, Family::V4)
    }

    /// The same, for the Service's port over `transport`, a pod of both families at its
    /// address of `family`.
    #[must_use]
    pub fn of_over(
        service: &KubernetesService,
        slices: &[EndpointSlice],
        transport: Transport,
        family: Family,
    ) -> Self {
        let mut fit: BTreeMap<SocketAddr, Fit> = BTreeMap::new();
        let mut zones: BTreeMap<SocketAddr, Option<BTreeSet<String>>> = BTreeMap::new();
        for (address, found, endpoint) in listed(service, slices, transport, family) {
            let hinted = hinted_zones(endpoint);
            match zones.entry(address) {
                Entry::Vacant(free) => {
                    free.insert(hinted);
                }
                Entry::Occupied(mut listed) => {
                    let both = listed.get_mut().take().zip(hinted).map(|(mut a, b)| {
                        a.extend(b);
                        a
                    });
                    listed.insert(both);
                }
            }
            match fit.entry(address) {
                Entry::Vacant(free) => {
                    free.insert(found);
                }
                Entry::Occupied(mut listed) => {
                    let readiest = found.max(*listed.get());
                    listed.insert(readiest);
                }
            }
        }
        let mut endpoints = Self {
            zones,
            ..Self::default()
        };
        for (address, fit) in fit {
            match fit {
                Fit::Ready => endpoints.ready.insert(address),
                Fit::Terminating => endpoints.terminating.insert(address),
            };
        }
        endpoints
    }

    /// Those ready.
    #[must_use]
    pub fn ready(&self) -> &BTreeSet<SocketAddr> {
        &self.ready
    }

    /// Those terminating that still serve.
    #[must_use]
    pub fn terminating(&self) -> &BTreeSet<SocketAddr> {
        &self.terminating
    }

    /// Those that take requests: the ready, or, while there are none, the terminating that
    /// still serve.
    #[must_use]
    pub fn in_use(&self) -> &BTreeSet<SocketAddr> {
        if self.ready.is_empty() {
            &self.terminating
        } else {
            &self.ready
        }
    }

    /// Of those in use, the ones hinted for `zone`, to be preferred (03 §6): only when every
    /// one in use carries a zone hint and at least one names `zone`, as kube-proxy has it,
    /// since hints are written after the endpoints and a Service partly hinted is one
    /// changing. Otherwise none, and all in use are used alike.
    #[must_use]
    pub fn for_zone(&self, zone: &str) -> Option<BTreeSet<SocketAddr>> {
        let mut preferred = BTreeSet::new();
        for address in self.in_use() {
            let zones = self.zones.get(address)?.as_ref()?;
            if zones.contains(zone) {
                preferred.insert(*address);
            }
        }
        (!preferred.is_empty()).then_some(preferred)
    }
}

/// The UID of the pod at each endpoint of `service`'s port over `transport` that says which
/// pod it is, among those [`Endpoints::of_over`] finds for the same `family`: a name for the
/// pod that no other ever has, where its address may be another's once it has gone. None for
/// an endpoint that names no pod, as one written by hand may not.
///
/// An address listed more than once is the pod its readiest copy says, as it is that copy's
/// readiness it has; and of two as ready, one of them, the same in every data plane whatever
/// order it was given the slices in.
#[must_use]
pub fn pods_of<'a>(
    service: &KubernetesService,
    slices: &'a [EndpointSlice],
    transport: Transport,
    family: Family,
) -> BTreeMap<SocketAddr, &'a str> {
    let mut pods: BTreeMap<SocketAddr, (Fit, Option<&'a str>)> = BTreeMap::new();
    for (address, fit, endpoint) in listed(service, slices, transport, family) {
        let copy = (fit, pod_uid(endpoint));
        pods.entry(address)
            .and_modify(|readiest| *readiest = copy.max(*readiest))
            .or_insert(copy);
    }
    pods.into_iter()
        .filter_map(|(address, (_, uid))| Some((address, uid?)))
        .collect()
}

/// The UID of the pod an endpoint is, if it says it is one.
fn pod_uid(endpoint: &Endpoint) -> Option<&str> {
    let target = endpoint.target_ref.as_ref()?;
    let uid = target
        .uid
        .as_deref()
        .filter(|_| target.kind.as_deref() == Some("Pod"))?;
    (!uid.is_empty()).then_some(uid)
}

/// Every endpoint that `slices` list for `service`'s port over `transport` and that takes
/// requests, with its address and what it is fit for: one listed twice, twice, but a pod
/// listed in both families only at its address of `family`.
///
/// That address decides whether the pod takes requests at all. The two slices are written
/// one after the other, and a pod whose address of `family` is no longer ready is not to
/// have new requests at the other in between.
fn listed<'a>(
    service: &KubernetesService,
    slices: &'a [EndpointSlice],
    transport: Transport,
    family: Family,
) -> impl Iterator<Item = (SocketAddr, Fit, &'a Endpoint)> {
    // A Service of one family, as most are, has no pod to look for in the other.
    let two_families = slices
        .iter()
        .any(|slice| !family.is_of(&slice.address_type));
    let at_family: BTreeSet<&str> = if two_families {
        addressed(service, slices, transport)
            .filter(|(of, _, _)| family.is_of(of))
            .filter_map(|(_, _, endpoint)| pod_uid(endpoint))
            .collect()
    } else {
        BTreeSet::new()
    };
    addressed(service, slices, transport)
        .filter(move |(of, _, endpoint)| {
            family.is_of(of) || pod_uid(endpoint).is_none_or(|uid| !at_family.contains(uid))
        })
        .filter_map(|(_, address, endpoint)| {
            Some((address, fit_of(endpoint.conditions.as_ref())?, endpoint))
        })
}

/// Every endpoint that `slices` list for `service`'s port over `transport`, whether it takes
/// requests or not, with its slice's address type and its address: one listed twice, twice.
fn addressed<'a>(
    service: &KubernetesService,
    slices: &'a [EndpointSlice],
    transport: Transport,
) -> impl Iterator<Item = (&'a str, SocketAddr, &'a Endpoint)> {
    slices
        .iter()
        .filter(|slice| is_of(&service.namespace, &service.service, slice))
        .filter_map(move |slice| {
            let port = slice
                .ports
                .iter()
                .flatten()
                .find(|port| is_port(&service.port, transport, port))
                .and_then(|port| u16::try_from(port.port?).ok())
                .filter(|port| *port != 0)?;
            Some((slice, port))
        })
        .flat_map(|(slice, port)| {
            slice
                .endpoints
                .iter()
                .flatten()
                .filter_map(move |endpoint| {
                    let ip = endpoint
                        .addresses
                        .first()
                        .and_then(|address| ip_of(&slice.address_type, address))?;
                    let of = slice.address_type.as_str();
                    Some((of, SocketAddr::new(ip, port), endpoint))
                })
        })
}

/// The zone of the endpoint at one of `own`, the data plane's own addresses, in the slices
/// of Service `service` of `namespace`, one that selects the data plane's pods: the zone the
/// EndpointSlice controller writes from the pod's node. Any port, and an endpoint whether
/// ready or not, as one not ready yet is still the pod. None if no such endpoint is listed
/// with a zone.
#[must_use]
pub fn zone_of<'a>(
    namespace: &str,
    service: &str,
    slices: &'a [EndpointSlice],
    own: &[IpAddr],
) -> Option<&'a str> {
    slices
        .iter()
        .filter(|slice| is_of(namespace, service, slice))
        .flat_map(|slice| {
            slice
                .endpoints
                .iter()
                .flatten()
                .map(move |endpoint| (slice, endpoint))
        })
        .find_map(|(slice, endpoint)| {
            let at_own = endpoint.addresses.iter().any(|address| {
                ip_of(&slice.address_type, address).is_some_and(|ip| own.contains(&ip))
            });
            endpoint.zone.as_deref().filter(|_| at_own)
        })
}

/// The zones an endpoint is hinted for; none if it carries no zone hint.
fn hinted_zones(endpoint: &Endpoint) -> Option<BTreeSet<String>> {
    let zones: BTreeSet<String> = endpoint
        .hints
        .as_ref()?
        .for_zones
        .iter()
        .flatten()
        .map(|zone| zone.name.clone())
        .collect();
    (!zones.is_empty()).then_some(zones)
}

/// Whether a slice is Service `service`'s of `namespace`: in it, and labelled with its name.
fn is_of(namespace: &str, service: &str, slice: &EndpointSlice) -> bool {
    let metadata = &slice.metadata;
    metadata.namespace.as_deref() == Some(namespace)
        && metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(SERVICE_NAME_LABEL))
            .is_some_and(|name| name == service)
}

/// Whether a slice's port is the Service's: the one of its name, or, for the Service's only
/// port, the one without a name; over `transport`, a port that does not say being TCP's.
fn is_port(wanted: &ServicePort, transport: Transport, port: &EndpointPort) -> bool {
    let name = port.name.as_deref().unwrap_or_default();
    let named = match wanted {
        ServicePort::Named(wanted) => name == wanted,
        ServicePort::Only(_) => name.is_empty(),
    };
    named && port.protocol.as_deref().unwrap_or("TCP") == transport.name()
}

/// An address of a slice of this type, if it is an IP address of the slice's family.
fn ip_of(address_type: &str, address: &str) -> Option<IpAddr> {
    match address_type {
        "IPv4" => address.parse::<Ipv4Addr>().ok().map(IpAddr::V4),
        "IPv6" => address.parse::<Ipv6Addr>().ok().map(IpAddr::V6),
        _ => None,
    }
}

/// What an endpoint of these conditions is fit for, read as the API asks; none if it takes
/// no requests at all.
fn fit_of(conditions: Option<&EndpointConditions>) -> Option<Fit> {
    let ready = conditions.and_then(|c| c.ready).unwrap_or(true);
    let serving = conditions.and_then(|c| c.serving).unwrap_or(ready);
    let terminating = conditions.and_then(|c| c.terminating).unwrap_or(false);
    if ready {
        Some(Fit::Ready)
    } else if serving && terminating {
        Some(Fit::Terminating)
    } else {
        None
    }
}

#[cfg(test)]
mod tests;
