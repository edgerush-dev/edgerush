//! `AccessPolicy`, `gateway.edgerush.dev/v1alpha1`. Written by `edgerush-crdgen` from
//! `install/gateway.edgerush.dev_accesspolicies.yaml`: not to be edited (the crate's docs say how it is written again).

use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, ObjectMeta};
use serde::{Deserialize, Serialize};

/// AccessPolicy says which clients may reach its targets, by address: the client's as
/// the gateway works it out, from the trustedProxies and proxyProtocol of its port's
/// settings on the DataPlane, which the access log says too. A client in the deny of any
/// policy over a rule or a route, its own, its listener's, its ListenerSet's or its
/// Gateway's, is refused. Where any of them has an allow, so is one not in the allow of
/// the most specific, which is in place of the others'. One refused is answered 403,
/// before anything else is asked of it or done for it; a connection to a TCPRoute or a
/// TLSRoute is closed, and a UDPRoute's datagrams are dropped. A Gateway's policy covers
/// the Ingresses its data plane serves too. Of two policies with an allow on one target,
/// the older's holds there, then the first by name; the deny of both does. One that
/// cannot be served lets nobody through.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
pub struct AccessPolicy {
    /// The object's metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec is where the policy applies and whom it allows or denies there, one of the two at least.
    #[serde(default)]
    pub spec: AccessPolicySpec,
    /// Status is what each controller reports of the policy, by ancestor, as Gateway
    /// API's PolicyStatus has it (GEP-713): for EdgeRush, each DataPlane's Gateway its
    /// targets reach, and an Ingress it targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<AccessPolicyStatus>,
}

/// Spec is where the policy applies and whom it allows or denies there, one of the two at least.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AccessPolicySpec {
    /// Allow is the clients that may reach the targets, as ranges of their addresses:
    /// 10.0.0.0/8, 2001:db8::/32, 192.0.2.1/32 for one; 0.0.0.0/0 and ::/0 for every
    /// client, as on a route under a Gateway's narrower allow. Left out, whoever is
    /// not denied, or not kept out by a less specific policy's allow. Whoever may
    /// write an AccessPolicy may so open a route wider than its Gateway's allow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<Vec<String>>,
    /// Deny is the clients that may not, whatever any policy allows, written as allow
    /// is. A less specific policy's deny holds beside it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny: Option<Vec<String>>,
    /// TargetRefs is what the policy applies to, in its own namespace: Gateways,
    /// ListenerSets, routes of any kind or Ingresses, each whole or, with a
    /// sectionName, one listener of a Gateway or ListenerSet, or one rule of an
    /// HTTPRoute or a GRPCRoute. They are all of one level: Gateways, ListenerSets,
    /// routes or Ingresses, each with a sectionName or each without. A target or
    /// section not there is no fault: the policy applies to it once it is.
    #[serde(rename = "targetRefs")]
    #[serde(default)]
    pub target_refs: Vec<AccessPolicyTargetRefs>,
}

/// TargetRef is one object the policy applies to, or one section of it, as
/// Gateway API's LocalPolicyTargetReferenceWithSectionName has it (GEP-713).
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AccessPolicyTargetRefs {
    /// Group is the target's API group, gateway.networking.k8s.io, or networking.k8s.io for an Ingress.
    #[serde(default)]
    pub group: String,
    /// Kind is the target's kind, Gateway, ListenerSet, HTTPRoute, GRPCRoute, TCPRoute, TLSRoute, UDPRoute or Ingress.
    #[serde(default)]
    pub kind: String,
    /// Name is the target's name.
    #[serde(default)]
    pub name: String,
    /// SectionName is one listener's name, of a Gateway or ListenerSet, or one
    /// rule's, of an HTTPRoute or a GRPCRoute; left out, the whole object. An
    /// Ingress has none, and a TCPRoute, a TLSRoute or a UDPRoute is one rule.
    #[serde(rename = "sectionName")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_name: Option<String>,
}

/// Status is what each controller reports of the policy, by ancestor, as Gateway
/// API's PolicyStatus has it (GEP-713): for EdgeRush, each DataPlane's Gateway its
/// targets reach, and an Ingress it targets.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AccessPolicyStatus {
    /// Ancestors is a list of ancestor resources (usually Gateways) that are
    /// associated with the policy, and the status of the policy with respect to
    /// each ancestor. When this policy attaches to a parent, the controller that
    /// manages the parent and the ancestors MUST add an entry to this list when
    /// the controller first sees the policy and SHOULD update the entry as
    /// appropriate when the relevant ancestor is modified.
    ///
    /// Note that choosing the relevant ancestor is left to the Policy designers;
    /// an important part of Policy design is designing the right object level at
    /// which to namespace this status.
    ///
    /// Note also that implementations MUST ONLY populate ancestor status for
    /// the Ancestor resources they are responsible for. Implementations MUST
    /// use the ControllerName field to uniquely identify the entries in this list
    /// that they are responsible for.
    ///
    /// Note that to achieve this, the list of PolicyAncestorStatus structs
    /// MUST be treated as a map with a composite key, made up of the AncestorRef
    /// and ControllerName fields combined.
    ///
    /// A maximum of 16 ancestors will be represented in this list. An empty list
    /// means the Policy is not relevant for any ancestors.
    ///
    /// If this slice is full, implementations MUST NOT add further entries.
    /// Instead they MUST consider the policy unimplementable and signal that
    /// on any related resources such as the ancestor that would be referenced
    /// here. For example, if this list was full on BackendTLSPolicy, no
    /// additional Gateways would be able to reference the Service targeted by
    /// the BackendTLSPolicy.
    #[serde(default)]
    pub ancestors: Vec<AccessPolicyStatusAncestors>,
}

/// PolicyAncestorStatus describes the status of a route with respect to an
/// associated Ancestor.
///
/// Ancestors refer to objects that are either the Target of a policy or above it
/// in terms of object hierarchy. For example, if a policy targets a Service, the
/// Policy's Ancestors are, in order, the Service, the HTTPRoute, the Gateway, and
/// the GatewayClass. Almost always, in this hierarchy, the Gateway will be the most
/// useful object to place Policy status on, so we recommend that implementations
/// SHOULD use Gateway as the PolicyAncestorStatus object unless the designers
/// have a _very_ good reason otherwise.
///
/// In the context of policy attachment, the Ancestor is used to distinguish which
/// resource results in a distinct application of this policy. For example, if a policy
/// targets a Service, it may have a distinct result per attached Gateway.
///
/// Policies targeting the same resource may have different effects depending on the
/// ancestors of those resources. For example, different Gateways targeting the same
/// Service may have different capabilities, especially if they have different underlying
/// implementations.
///
/// For example, in BackendTLSPolicy, the Policy attaches to a Service that is
/// used as a backend in a HTTPRoute that is itself attached to a Gateway.
/// In this case, the relevant object for status is the Gateway, and that is the
/// ancestor object referred to in this status.
///
/// Note that a parent is also an ancestor, so for objects where the parent is the
/// relevant object for status, this struct SHOULD still be used.
///
/// This struct is intended to be used in a slice that's effectively a map,
/// with a composite key made up of the AncestorRef and the ControllerName.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AccessPolicyStatusAncestors {
    /// AncestorRef corresponds with a ParentRef in the spec that this
    /// PolicyAncestorStatus struct describes the status of.
    #[serde(rename = "ancestorRef")]
    #[serde(default)]
    pub ancestor_ref: AccessPolicyStatusAncestorsAncestorRef,
    /// Conditions describes the status of the Policy with respect to the given Ancestor.
    #[serde(default)]
    pub conditions: Vec<Condition>,
    /// ControllerName is a domain/path string that indicates the name of the
    /// controller that wrote this status. This corresponds with the
    /// controllerName field on GatewayClass.
    ///
    /// Example: "example.net/gateway-controller".
    ///
    /// The format of this field is DOMAIN "/" PATH, where DOMAIN and PATH are
    /// valid Kubernetes names
    /// (<https://kubernetes.io/docs/concepts/overview/working-with-objects/names/#names>).
    ///
    /// Controllers MUST populate this field when writing status. Controllers should ensure that
    /// entries to status populated with their ControllerName are cleaned up when they are no
    /// longer necessary.
    #[serde(rename = "controllerName")]
    #[serde(default)]
    pub controller_name: String,
}

/// AncestorRef corresponds with a ParentRef in the spec that this
/// PolicyAncestorStatus struct describes the status of.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AccessPolicyStatusAncestorsAncestorRef {
    /// Group is the group of the referent.
    /// When unspecified, "gateway.networking.k8s.io" is inferred.
    /// To set the core API group (such as for a "Service" kind referent),
    /// Group must be explicitly set to "" (empty string).
    ///
    /// Support: Core
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Kind is kind of the referent.
    ///
    /// There are two kinds of parent resources with "Core" support:
    ///
    /// * Gateway (Gateway conformance profile)
    /// * Service (Mesh conformance profile, ClusterIP Services only)
    ///
    /// Support for other resources is Implementation-Specific.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Name is the name of the referent.
    ///
    /// Support: Core
    #[serde(default)]
    pub name: String,
    /// Namespace is the namespace of the referent. When unspecified, this refers
    /// to the local namespace of the Route.
    ///
    /// Note that there are specific rules for ParentRefs which cross namespace
    /// boundaries. Cross-namespace references are only valid if they are explicitly
    /// allowed by something in the namespace they are referring to. For example:
    /// Gateway has the AllowedRoutes field, and ReferenceGrant provides a
    /// generic way to enable any other kind of cross-namespace reference.
    ///
    /// Support: Core
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Port is the network port this Route targets. It can be interpreted
    /// differently based on the type of parent resource.
    ///
    /// When the parent resource is a Gateway, this targets all listeners
    /// listening on the specified port that also support this kind of Route(and
    /// select this Route). It's not recommended to set `Port` unless the
    /// networking behaviors specified in a Route must apply to a specific port
    /// as opposed to a listener(s) whose port(s) may be changed. When both Port
    /// and SectionName are specified, the name and port of the selected listener
    /// must match both specified values.
    ///
    /// Implementations MAY choose to support other parent resources.
    /// Implementations supporting other types of parent resources MUST clearly
    /// document how/if Port is interpreted.
    ///
    /// For the purpose of status, an attachment is considered successful as
    /// long as the parent resource accepts it partially. For example, Gateway
    /// listeners can restrict which Routes can attach to them by Route kind,
    /// namespace, or hostname. If 1 of 2 Gateway listeners accept attachment
    /// from the referencing Route, the Route MUST be considered successfully
    /// attached. If no Gateway listeners accept attachment from this Route,
    /// the Route MUST be considered detached from the Gateway.
    ///
    /// Support: Extended
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<i32>,
    /// SectionName is the name of a section within the target resource. In the
    /// following resources, SectionName is interpreted as the following:
    ///
    /// * Gateway: Listener name. When both Port (experimental) and SectionName
    /// are specified, the name and port of the selected listener must match
    /// both specified values.
    /// * Service: Port name. When both Port (experimental) and SectionName
    /// are specified, the name and port of the selected listener must match
    /// both specified values.
    ///
    /// Implementations MAY choose to support attaching Routes to other resources.
    /// If that is the case, they MUST clearly document how SectionName is
    /// interpreted.
    ///
    /// When unspecified (empty string), this will reference the entire resource.
    /// For the purpose of status, an attachment is considered successful if at
    /// least one section in the parent resource accepts it. For example, Gateway
    /// listeners can restrict which Routes can attach to them by Route kind,
    /// namespace, or hostname. If 1 of 2 Gateway listeners accept attachment from
    /// the referencing Route, the Route MUST be considered successfully
    /// attached. If no Gateway listeners accept attachment from this Route, the
    /// Route MUST be considered detached from the Gateway.
    ///
    /// Support: Core
    #[serde(rename = "sectionName")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_name: Option<String>,
}

impl k8s_openapi::Resource for AccessPolicy {
    const API_VERSION: &'static str = "gateway.edgerush.dev/v1alpha1";
    const GROUP: &'static str = "gateway.edgerush.dev";
    const KIND: &'static str = "AccessPolicy";
    const VERSION: &'static str = "v1alpha1";
    const URL_PATH_SEGMENT: &'static str = "accesspolicies";
    type Scope = k8s_openapi::NamespaceResourceScope;
}

impl k8s_openapi::ListableResource for AccessPolicy {
    const LIST_KIND: &'static str = "AccessPolicyList";
}

impl k8s_openapi::Metadata for AccessPolicy {
    type Ty = ObjectMeta;

    fn metadata(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn metadata_mut(&mut self) -> &mut ObjectMeta {
        &mut self.metadata
    }
}
