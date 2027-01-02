//! The kinds EdgeRush reads and writes, and what it asks of each: the data plane's
//! EndpointSlices; the control plane's Ingresses, IngressClasses, Services and Secrets, the
//! Gateway API's kinds and their CRDs ([04 §1](../../../docs/04-control-plane.md)), and the
//! Lease its replicas elect a leader by ([02 §3](../../../docs/02-architecture.md)); and the
//! ControlPlanes and DataPlanes the operator makes its objects for, and those objects, a
//! ControlPlane's webhook registration among them ([05 §2](../../../docs/05-operator.md)); the DataPlanes a control plane reads its data
//! plane's settings from (05 §3); and the Events the control plane writes on objects with
//! no status to say what it finds in them (04 §6).

use crate::ApiError;
use edgerush_gateway_api::backend_tls_policy::BackendTLSPolicy;
use edgerush_gateway_api::gateway::Gateway;
use edgerush_gateway_api::gateway_class::GatewayClass;
use edgerush_gateway_api::grpc_route::GRPCRoute;
use edgerush_gateway_api::http_route::HTTPRoute;
use edgerush_gateway_api::listener_set::ListenerSet;
use edgerush_gateway_api::reference_grant::ReferenceGrant;
use edgerush_gateway_api::tcp_route::TCPRoute;
use edgerush_gateway_api::tls_route::TLSRoute;
use edgerush_gateway_api::udp_route::UDPRoute;
use edgerush_planes::access_policy::AccessPolicy;
use edgerush_planes::auth_policy::AuthPolicy;
use edgerush_planes::control_plane::ControlPlane;
use edgerush_planes::credentials;
use edgerush_planes::data_plane::DataPlane;
use edgerush_planes::filter::Filter;
use edgerush_planes::platform_defaults::PlatformDefaults;
use edgerush_planes::rate_limit_policy::RateLimitPolicy;
use edgerush_planes::route_policy::RoutePolicy;
use edgerush_planes::traffic_policy::TrafficPolicy;
use k8s_openapi::api::admissionregistration::v1::{
    ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding, ValidatingWebhookConfiguration,
};
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::autoscaling::v2::HorizontalPodAutoscaler;
use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::api::core::v1::{ConfigMap, Namespace, Pod, Secret, Service, ServiceAccount};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use k8s_openapi::api::events::v1::Event;
use k8s_openapi::api::networking::v1::{Ingress, IngressClass};
use k8s_openapi::api::policy::v1::PodDisruptionBudget;
use k8s_openapi::api::rbac::v1::{ClusterRoleBinding, Role, RoleBinding};
use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use k8s_openapi::{ListableResource, Metadata};
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;

/// A kind EdgeRush lists and watches, or writes.
pub trait Kind:
    ListableResource + Metadata<Ty = ObjectMeta> + DeserializeOwned + Clone + PartialEq + Send + Sync
{
    /// Whether its objects are a namespace's, rather than the cluster's.
    const NAMESPACED: bool;

    /// The most objects a list's page asks for. A page that turns out larger than
    /// [`MOST_PAGE_BYTES`](crate::MOST_PAGE_BYTES) has [`follow`](crate::follow()) ask for
    /// fewer, so this need only suit the kind's usual objects.
    const PAGE: u32 = 500;

    /// The objects the API server is asked to send alone, as a field selector, if not all.
    const FIELDS: Option<&'static str> = None;

    /// The object as it is kept: without what EdgeRush never reads, so that a list of many
    /// holds no more than it must. Of every kind but Deployments, `managedFields` goes, the
    /// record of who set each field.
    fn trim(&mut self) {
        self.metadata_mut().managed_fields = None;
    }
}

impl Kind for EndpointSlice {
    const NAMESPACED: bool = true;
}

impl Kind for Lease {
    const NAMESPACED: bool = true;
}

impl Kind for Event {
    const NAMESPACED: bool = true;
}

/// A ConfigMap's keys that are kept: the CA certificates a BackendTLSPolicy or a Gateway
/// names it for, and what a replica of the control plane says its data planes' pods run.
const KEPT_CONFIG: [&str; 2] = ["ca.crt", "pods.json"];

impl Kind for ConfigMap {
    const NAMESPACED: bool = true;

    /// Every one in scope is followed for the few that are read, and any may be 1 MiB of
    /// another's config: only the keys EdgeRush reads are kept, and not kubectl's record of
    /// what it applied, which holds the whole ConfigMap again.
    fn trim(&mut self) {
        let metadata = self.metadata_mut();
        metadata.managed_fields = None;
        if let Some(annotations) = metadata.annotations.as_mut() {
            annotations.remove("kubectl.kubernetes.io/last-applied-configuration");
        }
        self.binary_data = None;
        if let Some(data) = self.data.as_mut() {
            data.retain(|key, _| KEPT_CONFIG.contains(&key.as_str()));
        }
    }
}

impl Kind for Ingress {
    const NAMESPACED: bool = true;
}

impl Kind for IngressClass {
    const NAMESPACED: bool = false;
}

impl Kind for Service {
    const NAMESPACED: bool = true;
}

impl Kind for Role {
    const NAMESPACED: bool = true;
}

impl Kind for RoleBinding {
    const NAMESPACED: bool = true;
}

/// The key a DataPlane's key secret is kept under in its Secret, which the control plane
/// makes (05 §2).
pub const KEY_SECRET: &str = "key-secret";

/// A Secret's keys that are kept: those a certificate is read from, and a DataPlane's key
/// secret. `ca.crt` is the authorities a Secret of cert-manager's shape names, which the
/// control plane's own authority and its workloads' certificates are kept with (05 §2).
const KEPT_KEYS: [&str; 4] = ["tls.crt", "tls.key", "ca.crt", KEY_SECRET];

impl Kind for Secret {
    const NAMESPACED: bool = true;

    /// Secrets are the kind whose objects are large: etcd keeps one of up to 1.5 MiB, which
    /// as JSON, its data in base64, is some 2 MiB at most. Twelve such fit a page with room
    /// to spare.
    const PAGE: u32 = 12;

    /// Helm keeps each release of each chart as a Secret, large and many, and every service
    /// account may have a token's; neither holds a certificate, so neither is sent.
    const FIELDS: Option<&'static str> =
        Some("type!=helm.sh/release.v1,type!=kubernetes.io/service-account-token");

    /// Only a certificate, its key and its authorities are kept, and a DataPlane's key
    /// secret, its 32 hex digits; and of a Secret labelled as an AuthPolicy's credentials
    /// (04 §1), its API keys, every data key, or its users, `auth`, beside those. Of the
    /// metadata only what names the Secret and that label: its annotations are dropped with
    /// the rest, kubectl's record of what it applied among them, which holds the whole
    /// Secret again.
    fn trim(&mut self) {
        let metadata = self.metadata_mut();
        metadata.managed_fields = None;
        metadata.annotations = None;
        let kind = metadata
            .labels
            .take()
            .and_then(|mut labels| labels.remove(credentials::LABEL));
        metadata.labels = kind
            .clone()
            .map(|kind| BTreeMap::from([(credentials::LABEL.to_owned(), kind)]));
        self.string_data = None;
        let credential = |key: &str| match kind.as_deref() {
            Some(credentials::API_KEYS) => true,
            Some(credentials::USERS) => key == credentials::USERS_KEY,
            _ => false,
        };
        if let Some(data) = self.data.as_mut() {
            data.retain(|key, _| KEPT_KEYS.contains(&key.as_str()) || credential(key));
        }
    }
}

impl Kind for Namespace {
    const NAMESPACED: bool = false;

    /// A Namespace is read for its labels, which a Gateway listener's selector of the
    /// namespaces it takes routes from matches: they alone are kept.
    fn trim(&mut self) {
        let metadata = self.metadata_mut();
        metadata.managed_fields = None;
        metadata.annotations = None;
        self.spec = None;
        self.status = None;
    }
}

impl Kind for GatewayClass {
    const NAMESPACED: bool = false;
}

impl Kind for Gateway {
    const NAMESPACED: bool = true;
}

impl Kind for ListenerSet {
    const NAMESPACED: bool = true;
}

impl Kind for HTTPRoute {
    const NAMESPACED: bool = true;
}

impl Kind for GRPCRoute {
    const NAMESPACED: bool = true;
}

impl Kind for TLSRoute {
    const NAMESPACED: bool = true;
}

impl Kind for TCPRoute {
    const NAMESPACED: bool = true;
}

impl Kind for UDPRoute {
    const NAMESPACED: bool = true;
}

impl Kind for ReferenceGrant {
    const NAMESPACED: bool = true;
}

impl Kind for BackendTLSPolicy {
    const NAMESPACED: bool = true;
}

impl Kind for DataPlane {
    const NAMESPACED: bool = true;
}

impl Kind for ControlPlane {
    const NAMESPACED: bool = true;
}

impl Kind for PlatformDefaults {
    const NAMESPACED: bool = false;
}

impl Kind for RateLimitPolicy {
    const NAMESPACED: bool = true;
}

impl Kind for AuthPolicy {
    const NAMESPACED: bool = true;
}

impl Kind for RoutePolicy {
    const NAMESPACED: bool = true;
}

impl Kind for AccessPolicy {
    const NAMESPACED: bool = true;
}

impl Kind for TrafficPolicy {
    const NAMESPACED: bool = true;
}

impl Kind for Filter {
    const NAMESPACED: bool = true;
}

impl Kind for ServiceAccount {
    const NAMESPACED: bool = true;
}

impl Kind for Pod {
    const NAMESPACED: bool = true;
}

impl Kind for Deployment {
    const NAMESPACED: bool = true;

    /// Kept whole, `managedFields` too: the operator reads who holds a Deployment's
    /// replicas, so as to hand them over to its autoscaler (05 §2). It follows only the
    /// Deployments it made, and nothing else reads Deployments.
    fn trim(&mut self) {}
}

impl Kind for HorizontalPodAutoscaler {
    const NAMESPACED: bool = true;
}

impl Kind for PodDisruptionBudget {
    const NAMESPACED: bool = true;
}

impl Kind for ClusterRoleBinding {
    const NAMESPACED: bool = false;
}

impl Kind for ValidatingAdmissionPolicy {
    const NAMESPACED: bool = false;
}

impl Kind for ValidatingAdmissionPolicyBinding {
    const NAMESPACED: bool = false;
}

impl Kind for ValidatingWebhookConfiguration {
    const NAMESPACED: bool = false;
}

/// The annotations of a CRD that are kept: the Gateway API's release and channel.
const CRD_ANNOTATIONS: [&str; 2] = [
    "gateway.networking.k8s.io/bundle-version",
    "gateway.networking.k8s.io/channel",
];

impl Kind for CustomResourceDefinition {
    const NAMESPACED: bool = false;

    /// A CRD is read for the versions it serves, and for the Gateway API's release, so that
    /// is all that is kept: its schemas, which run to hundreds of kilobytes, go.
    fn trim(&mut self) {
        let metadata = self.metadata_mut();
        metadata.managed_fields = None;
        metadata.labels = None;
        if let Some(annotations) = metadata.annotations.as_mut() {
            annotations.retain(|key, _| CRD_ANNOTATIONS.contains(&key.as_str()));
        }
        self.spec.conversion = None;
        for version in &mut self.spec.versions {
            version.schema = None;
            version.additional_printer_columns = None;
            version.selectable_fields = None;
        }
    }
}

/// What is listed and watched of a kind: every object in the cluster, a namespace's, or one
/// object by its name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Scope {
    /// Every object in the cluster.
    Cluster,
    /// A namespace's objects.
    Namespace(String),
    /// The object of this name, of a kind whose objects are the cluster's: what is asked
    /// for where only some objects of a kind may be read (RBAC's `resourceNames`), such as
    /// the CRDs of the Gateway API kinds followed (04 §9). Listed as the cluster's with a
    /// field selector on its name, which a list of no such object answers empty.
    Named(String),
    /// Every object in the cluster that a label selector matches, written as the API server
    /// reads one: by [`Scope::labelled`], what the operator made, which it alone follows
    /// ([05 §2](../../../docs/05-operator.md)); by [`Scope::selected`], the Namespaces of a
    /// watch scope's selector ([04 §1](../../../docs/04-control-plane.md)).
    Labelled(String),
    /// The objects of a namespace, the first, that a label selector, the second, matches:
    /// by [`Scope::labelled_in`], those of a workload in the namespace it may read, such as
    /// the rate-limiting service's pods its control plane forms (06 §4).
    LabelledIn(String, String),
}

impl Scope {
    /// The objects of namespace `name`.
    ///
    /// # Errors
    ///
    /// [`ApiError::Namespace`] for a name no namespace can have, which would not make a
    /// path.
    pub fn namespace(name: &str) -> Result<Self, ApiError> {
        if !is_namespace(name) {
            return Err(ApiError::Namespace(name.to_owned()));
        }
        Ok(Self::Namespace(name.to_owned()))
    }

    /// Every object in the cluster carrying each of `labels`.
    ///
    /// # Errors
    ///
    /// [`ApiError::NoLabels`] for no labels, which would be every object.
    pub fn labelled(labels: &BTreeMap<String, String>) -> Result<Self, ApiError> {
        if labels.is_empty() {
            return Err(ApiError::NoLabels);
        }
        Ok(Self::Labelled(selector(labels)))
    }

    /// The objects of namespace `namespace` carrying each of `labels`.
    ///
    /// # Errors
    ///
    /// [`ApiError::Namespace`] for a name no namespace can have; [`ApiError::NoLabels`] for
    /// no labels, which would be every object there.
    pub fn labelled_in(
        namespace: &str,
        labels: &BTreeMap<String, String>,
    ) -> Result<Self, ApiError> {
        if !is_namespace(namespace) {
            return Err(ApiError::Namespace(namespace.to_owned()));
        }
        if labels.is_empty() {
            return Err(ApiError::NoLabels);
        }
        Ok(Self::LabelledIn(namespace.to_owned(), selector(labels)))
    }

    /// Every object in the cluster that `selector` matches, written as the API server reads
    /// one (`team=payments,env in (canary,prod),!legacy`), and read by the API server alone,
    /// which refuses one it cannot read: the Namespaces a watch scope's selector follows
    /// (04 §1). Empty, it is every object.
    #[must_use]
    pub fn selected(selector: &str) -> Self {
        Self::Labelled(selector.to_owned())
    }

    /// The object named `name`.
    ///
    /// # Errors
    ///
    /// [`ApiError::Name`] for a name no object can have.
    pub fn named(name: &str) -> Result<Self, ApiError> {
        if !is_name(name) {
            return Err(ApiError::Name(name.to_owned()));
        }
        Ok(Self::Named(name.to_owned()))
    }
}

/// `labels` as a label selector asks for objects carrying each of them.
pub(crate) fn selector(labels: &BTreeMap<String, String>) -> String {
    let each: Vec<String> = labels
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect();
    each.join(",")
}

/// Whether `name` can be an object's: a DNS subdomain, as Kubernetes asks of most.
fn is_name(name: &str) -> bool {
    (1..=253).contains(&name.len())
        && name.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// Whether `name` can be a namespace's: a DNS label.
fn is_namespace(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// The path of `K`'s objects in `scope`.
pub(crate) fn collection<K: Kind>(scope: &Scope) -> Result<String, ApiError> {
    let group = if K::GROUP.is_empty() {
        format!("/api/{}", K::VERSION)
    } else {
        format!("/apis/{}/{}", K::GROUP, K::VERSION)
    };
    match scope {
        Scope::Cluster | Scope::Labelled(_) => Ok(format!("{group}/{}", K::URL_PATH_SEGMENT)),
        Scope::Named(name) => {
            if K::NAMESPACED {
                return Err(ApiError::Namespaced(K::KIND));
            }
            if !is_name(name) {
                return Err(ApiError::Name(name.clone()));
            }
            Ok(format!("{group}/{}", K::URL_PATH_SEGMENT))
        }
        Scope::Namespace(namespace) | Scope::LabelledIn(namespace, _) => {
            if !K::NAMESPACED {
                return Err(ApiError::NotNamespaced(K::KIND));
            }
            if !is_namespace(namespace) {
                return Err(ApiError::Namespace(namespace.clone()));
            }
            Ok(format!(
                "{group}/namespaces/{namespace}/{}",
                K::URL_PATH_SEGMENT
            ))
        }
    }
}
