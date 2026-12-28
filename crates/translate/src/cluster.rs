//! The cluster's objects with those looked up by name found without a walk of them all: a
//! translation asks for a Service for every backend and an object for every route, so that
//! walking the lists made its cost grow as the square of the cluster.

use crate::{Cluster, namespace};
use edgerush_gateway_api::gateway::Gateway;
use edgerush_gateway_api::grpc_route::GRPCRoute;
use edgerush_gateway_api::http_route::HTTPRoute;
use edgerush_gateway_api::listener_set::ListenerSet;
use edgerush_gateway_api::reference_grant::ReferenceGrant;
use edgerush_gateway_api::tcp_route::TCPRoute;
use edgerush_gateway_api::tls_route::TLSRoute;
use edgerush_gateway_api::udp_route::UDPRoute;
use edgerush_planes::filter::Filter;
use edgerush_planes::rate_limit_policy::RateLimitPolicy;
use k8s_openapi::Metadata;
use k8s_openapi::api::core::v1::{ConfigMap, Namespace, Secret, Service};
use k8s_openapi::api::networking::v1::Ingress;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use std::collections::BTreeMap;
use std::ops::Deref;

/// Objects of one kind, by namespace and name.
#[derive(Debug)]
pub(crate) struct ByName<'a, T>(BTreeMap<(&'a str, &'a str), &'a T>);

impl<'a, T: Metadata<Ty = ObjectMeta>> ByName<'a, T> {
    /// `objects`, by name: the first of two of one name, which only files can hold.
    fn of(objects: &'a [T]) -> Self {
        let mut by_name = BTreeMap::new();
        for object in objects {
            let metadata = object.metadata();
            let name = metadata.name.as_deref().unwrap_or_default();
            by_name.entry((namespace(metadata), name)).or_insert(object);
        }
        Self(by_name)
    }

    /// The object `name` of `namespace`, if it is there.
    pub(crate) fn get(&self, namespace: &str, name: &str) -> Option<&'a T> {
        self.0.get(&(namespace, name)).copied()
    }
}

/// A [`Cluster`], and its objects by name.
#[derive(Debug)]
pub(crate) struct Indexed<'a> {
    cluster: &'a Cluster,
    pub(crate) ingress: ByName<'a, Ingress>,
    pub(crate) service: ByName<'a, Service>,
    pub(crate) secret: ByName<'a, Secret>,
    pub(crate) config_map: ByName<'a, ConfigMap>,
    pub(crate) gateway: ByName<'a, Gateway>,
    pub(crate) listener_set: ByName<'a, ListenerSet>,
    pub(crate) http_route: ByName<'a, HTTPRoute>,
    pub(crate) grpc_route: ByName<'a, GRPCRoute>,
    pub(crate) tls_route: ByName<'a, TLSRoute>,
    pub(crate) tcp_route: ByName<'a, TCPRoute>,
    pub(crate) udp_route: ByName<'a, UDPRoute>,
    pub(crate) rate_limit_policy: ByName<'a, RateLimitPolicy>,
    pub(crate) filter: ByName<'a, Filter>,
    /// The Namespaces, by name.
    namespace: BTreeMap<&'a str, &'a Namespace>,
    /// The ReferenceGrants of each namespace.
    grants: BTreeMap<&'a str, Vec<&'a ReferenceGrant>>,
}

impl<'a> Indexed<'a> {
    pub(crate) fn of(cluster: &'a Cluster) -> Self {
        let mut namespaces = BTreeMap::new();
        for object in &cluster.namespaces {
            if let Some(name) = object.metadata.name.as_deref() {
                namespaces.entry(name).or_insert(object);
            }
        }
        let mut grants: BTreeMap<&str, Vec<&ReferenceGrant>> = BTreeMap::new();
        for grant in &cluster.reference_grants {
            if let Some(namespace) = grant.metadata.namespace.as_deref() {
                grants.entry(namespace).or_default().push(grant);
            }
        }
        Self {
            cluster,
            ingress: ByName::of(&cluster.ingresses),
            service: ByName::of(&cluster.services),
            secret: ByName::of(&cluster.secrets),
            config_map: ByName::of(&cluster.config_maps),
            gateway: ByName::of(&cluster.gateways),
            listener_set: ByName::of(&cluster.listener_sets),
            http_route: ByName::of(&cluster.http_routes),
            grpc_route: ByName::of(&cluster.grpc_routes),
            tls_route: ByName::of(&cluster.tls_routes),
            tcp_route: ByName::of(&cluster.tcp_routes),
            udp_route: ByName::of(&cluster.udp_routes),
            rate_limit_policy: ByName::of(&cluster.rate_limit_policies),
            filter: ByName::of(&cluster.filters),
            namespace: namespaces,
            grants,
        }
    }

    /// The Namespace `name`, if it is there.
    pub(crate) fn namespace(&self, name: &str) -> Option<&'a Namespace> {
        self.namespace.get(name).copied()
    }

    /// The ReferenceGrants of `namespace`.
    pub(crate) fn grants(&self, namespace: &str) -> &[&'a ReferenceGrant] {
        self.grants.get(namespace).map_or(&[], Vec::as_slice)
    }
}

impl Deref for Indexed<'_> {
    type Target = Cluster;

    fn deref(&self) -> &Cluster {
        self.cluster
    }
}
