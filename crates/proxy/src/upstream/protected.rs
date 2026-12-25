//! Backend protection's side of a config ([25](../../../docs/25-backend-protection.md)):
//! each protected upstream's bound, and the count of each of its endpoints, every worker's
//! requests together.
//!
//! **Counts outlive the config.** A reload swaps the config, not the requests in flight, so
//! the thread that builds a config finds each pod's count again from the config before
//! ([`Pods`]): a pod in both has one count, and a new config never starts it at zero beside
//! the old one's requests (25 §3).
//!
//! **A pod is whose it is.** A Kubernetes Service's pods are counted by UID, so that a pod
//! keeps its count at another address and one given a gone pod's address starts its own, or
//! by address alone where no pod is named; every upstream of the Service's ports shares a
//! pod's count. Any other endpoint is counted by its address and port, its upstream's own
//! (25 §3). So is a queue: one for a Service, every upstream of its ports waiting in it, and
//! one for any other upstream (25 §5). Every protected upstream has its backend's queue,
//! asked for or not: a slot given back calls the next in it, whatever config the slot was
//! taken under.

use edgerush_config::{Compiled, PodsOf, ProtectionQueue};
use edgerush_protection::{PodCount, Pods, Queue};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

/// What a pod's count is filed under.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PodKey {
    of: PodsOf,
    at: PodAt,
}

/// Which pod it is, as far as its count is concerned.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PodAt {
    /// A Service's pod, by its UID, whichever of its ports and addresses a request is for.
    Named(Arc<str>),
    /// A Service's endpoint that names no pod, whichever of its ports a request is for.
    Unnamed(IpAddr),
    /// Any other endpoint.
    Endpoint(SocketAddr),
}

impl PodKey {
    /// Of `pods_of`'s endpoint at `address`, the pod of UID `uid` if it names one.
    fn of(pods_of: &PodsOf, address: SocketAddr, uid: Option<&Arc<str>>) -> Self {
        let at = match (pods_of, uid) {
            (PodsOf::Service { .. }, Some(uid)) => PodAt::Named(Arc::clone(uid)),
            (PodsOf::Service { .. }, None) => PodAt::Unnamed(address.ip()),
            (PodsOf::Upstream(_), _) => PodAt::Endpoint(address),
        };
        Self {
            of: pods_of.clone(),
            at,
        }
    }
}

/// A protected upstream in one config: its bound, by position of the endpoint each one's
/// count, and its backend's queue.
#[derive(Debug)]
pub struct Protected {
    /// Requests in flight to one endpoint, every worker's together.
    pub cap: NonZeroU32,
    /// By position of the endpoint, as the config's endpoints are.
    pub counts: Box<[Arc<PodCount>]>,
    /// Its backend's line, which its endpoints' slots call the next of as they are given
    /// back.
    pub line: Arc<Queue>,
    /// What a request may wait in the line for, if it may.
    pub queue: Option<Terms>,
}

/// What a request may wait in its backend's line for (25 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Terms {
    /// How many may wait at once.
    pub size: NonZeroU32,
    /// How long one may.
    pub timeout: Duration,
}

impl From<ProtectionQueue> for Terms {
    fn from(queue: ProtectionQueue) -> Self {
        Self {
            size: queue.size,
            timeout: Duration::from_millis(queue.timeout_ms.get()),
        }
    }
}

/// Every pod's count and every backend's queue still held.
pub type Backends = Pods<PodsOf, PodKey>;

/// By position of the upstream of `config`, whose endpoints are `endpoints` and the UIDs of
/// the pods at them `uids`, by position too, its protection if it has one; and every pod's
/// count and backend's queue, found again from what the config before had (`previous`).
#[must_use]
pub fn protected(
    config: &Compiled,
    endpoints: &[Vec<SocketAddr>],
    uids: &[Vec<Option<Arc<str>>>],
    previous: Option<&Backends>,
) -> (Backends, Vec<Option<Arc<Protected>>>) {
    let mut pods = Pods::after(previous);
    let protected = config
        .upstreams()
        .iter()
        .enumerate()
        .map(|(position, upstream)| {
            let protection = upstream.protection.as_ref()?;
            let uids = uids.get(position).map_or(&[][..], |uids| uids);
            let counts = endpoints
                .get(position)
                .into_iter()
                .flatten()
                .enumerate()
                .map(|(at, &address)| {
                    let uid = uids.get(at).and_then(Option::as_ref);
                    pods.count(
                        &protection.pods_of,
                        PodKey::of(&protection.pods_of, address, uid),
                    )
                })
                .collect();
            Some(Arc::new(Protected {
                cap: protection.max_in_flight,
                counts,
                line: pods.queue(&protection.pods_of),
                queue: protection.queue.map(Terms::from),
            }))
        })
        .collect();
    (pods, protected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use edgerush_config::{Config, compile};

    fn config(upstreams: &str) -> Compiled {
        let yaml = format!("listeners: {{}}\nroutes: []\nupstreams:\n{upstreams}");
        compile(&serde_saphyr::from_str::<Config>(&yaml).unwrap()).unwrap()
    }

    fn address(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    const CAP: NonZeroU32 = NonZeroU32::new(1).unwrap();

    #[test]
    fn an_unprotected_upstream_has_no_counts() {
        let config =
            config("  plain: { load_balancer: p2c, endpoints: { listed: [\"127.0.0.1:81\"] } }\n");
        let (pods, protected) = protected(&config, &[vec![address("127.0.0.1:81")]], &[], None);
        assert!(protected[0].is_none());
        assert!(pods.is_empty());
    }

    #[test]
    fn a_services_ports_share_a_pods_count_and_listed_endpoints_are_their_own() {
        let config = config(concat!(
            "  http: { load_balancer: p2c, endpoints: { kubernetes: \"search.shop.svc.cluster.local:http\" }, protection: { max_in_flight: 2 } }\n",
            "  grpc: { load_balancer: p2c, endpoints: { kubernetes: \"search.shop.svc.cluster.local:grpc\" }, protection: { max_in_flight: 2 } }\n",
            "  listed: { load_balancer: p2c, endpoints: { listed: [\"10.0.0.1:80\", \"10.0.0.1:81\"] }, protection: { max_in_flight: 2 } }\n",
        ));
        // Upstreams are by name: `grpc`, `http`, `listed`.
        let endpoints = [
            vec![address("10.0.0.1:9000")],
            vec![address("10.0.0.1:8080")],
            vec![address("10.0.0.1:80"), address("10.0.0.1:81")],
        ];
        let (pods, protected) = protected(&config, &endpoints, &[], None);
        let counts = |at: usize| &protected[at].as_ref().unwrap().counts;
        assert!(
            Arc::ptr_eq(&counts(0)[0], &counts(1)[0]),
            "one pod, two ports"
        );
        assert!(
            !Arc::ptr_eq(&counts(2)[0], &counts(2)[1]),
            "two listed endpoints"
        );
        assert!(
            !Arc::ptr_eq(&counts(0)[0], &counts(2)[0]),
            "not the Service's"
        );
        assert_eq!(pods.len(), 3);
        let line = |at: usize| &protected[at].as_ref().unwrap().line;
        assert!(Arc::ptr_eq(line(0), line(1)), "one line for the Service");
        assert!(!Arc::ptr_eq(line(0), line(2)), "the listed upstream's own");
    }

    /// A named pod has one count on every port and at whatever address, and a pod given the
    /// address of one that has gone does not start with its requests.
    #[test]
    fn a_named_pod_is_counted_by_its_uid() {
        let config = config(concat!(
            "  grpc: { load_balancer: p2c, endpoints: { kubernetes: \"search.shop.svc.cluster.local:grpc\" }, protection: { max_in_flight: 2 } }\n",
            "  http: { load_balancer: p2c, endpoints: { kubernetes: \"search.shop.svc.cluster.local:http\" }, protection: { max_in_flight: 2 } }\n",
        ));
        let named = |uids: &[Option<&str>]| -> Vec<Option<Arc<str>>> {
            uids.iter().map(|uid| uid.map(Arc::from)).collect()
        };
        let (pods, before) = protected(
            &config,
            &[
                vec![address("[fd00::1]:9000")],
                vec![address("10.0.0.1:8080"), address("10.0.0.2:8080")],
            ],
            &[named(&[Some("a")]), named(&[Some("a"), None])],
            None,
        );
        let counts = |of: &[Option<Arc<Protected>>], at: usize| -> Vec<Arc<PodCount>> {
            of[at].as_ref().unwrap().counts.to_vec()
        };
        let (grpc, http) = (counts(&before, 0), counts(&before, 1));
        assert!(Arc::ptr_eq(&grpc[0], &http[0]), "one pod, two addresses");
        assert!(!Arc::ptr_eq(&http[0], &http[1]), "one that names none");
        let _held = PodCount::take(&http[0], CAP).unwrap();

        // Its address now another pod's, and it at a new one.
        let (_, after) = protected(
            &config,
            &[
                vec![],
                vec![address("10.0.0.1:8080"), address("10.0.0.3:8080")],
            ],
            &[vec![], named(&[Some("b"), Some("a")])],
            Some(&pods),
        );
        let after = counts(&after, 1);
        assert_eq!(after[0].in_flight(), 0, "another pod's request");
        assert_eq!(after[1].in_flight(), 1, "its request still counts");
    }

    #[test]
    fn a_pod_kept_by_the_next_config_keeps_its_count_whatever_its_cap() {
        let first = config(
            "  up: { load_balancer: p2c, endpoints: { listed: [\"127.0.0.1:81\"] }, protection: { max_in_flight: 1 } }\n",
        );
        let second = config(
            "  up: { load_balancer: p2c, endpoints: { listed: [\"127.0.0.1:81\", \"127.0.0.1:82\"] }, protection: { max_in_flight: 5 } }\n",
        );
        let (pods, before) = protected(&first, &[vec![address("127.0.0.1:81")]], &[], None);
        let held = PodCount::take(&before[0].as_ref().unwrap().counts[0], CAP).unwrap();
        let (_, after) = protected(
            &second,
            &[vec![address("127.0.0.1:81"), address("127.0.0.1:82")]],
            &[],
            Some(&pods),
        );
        let after = after[0].as_ref().unwrap();
        assert_eq!(after.cap.get(), 5);
        assert_eq!(after.counts[0].in_flight(), 1, "its request still counts");
        assert_eq!(after.counts[1].in_flight(), 0);
        drop(held);
        assert_eq!(after.counts[0].in_flight(), 0);
    }
}
