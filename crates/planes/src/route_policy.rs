//! `RoutePolicy`, `gateway.edgerush.dev/v1alpha1`. Written by `edgerush-crdgen` from
//! `install/gateway.edgerush.dev_routepolicies.yaml`: not to be edited (the crate's docs say how it is written again).

use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, ObjectMeta};
use serde::{Deserialize, Serialize};

/// RoutePolicy says what is done with the requests its targets serve, and with their
/// answers, between the client's connection and the backend's. Each setting is
/// inherited by itself: a rule has it from the most specific policy that states it, a
/// rule's own, then its route's, its listener's, its ListenerSet's and its Gateway's,
/// whole, nothing of a less specific one merged into it. An Ingress has only the
/// policies that name it, never a Gateway's. Of two policies stating one setting on
/// one target, the older holds it there, then the first by name.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
pub struct RoutePolicy {
    /// The object's metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec is where the policy applies and what it states there, at least one setting.
    #[serde(default)]
    pub spec: RoutePolicySpec,
    /// Status is what each controller reports of the policy, by ancestor, as Gateway
    /// API's PolicyStatus has it (GEP-713): for EdgeRush, each DataPlane's Gateway its
    /// targets reach, and an Ingress it targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<RoutePolicyStatus>,
}

/// Spec is where the policy applies and what it states there, at least one setting.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct RoutePolicySpec {
    /// Compression has answers compressed, in zstd or gzip, for the clients whose
    /// `Accept-Encoding` takes it; {} is with every default. An answer goes as its
    /// backend sent it where it is a 204, 206 or 304, or has a `Content-Encoding`, a
    /// `Cache-Control: no-transform`, a digest of its bytes or no `Content-Type`; and
    /// gRPC's always does. One that is compressed has its `ETag` made weak, so that a
    /// client's `If-Match` fails: disable it for an API whose clients save that way.
    /// A request that carries a `Cookie`, an `Authorization` or a client certificate
    /// and that its browser says another site made is answered uncompressed, as the
    /// size of its answer could tell that site what is in it (BREACH).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression: Option<RoutePolicyCompression>,
    /// TargetRefs is what the policy applies to, in its own namespace: Gateways,
    /// ListenerSets, HTTPRoutes or Ingresses, each whole or, with a sectionName, one
    /// listener of a Gateway or ListenerSet, or one rule of an HTTPRoute. They are
    /// all of one level: of one kind, each with a sectionName or each without. A
    /// target or section not there is no fault: the policy applies to it once it is.
    #[serde(rename = "targetRefs")]
    #[serde(default)]
    pub target_refs: Vec<RoutePolicyTargetRefs>,
}

/// Compression has answers compressed, in zstd or gzip, for the clients whose
/// `Accept-Encoding` takes it; {} is with every default. An answer goes as its
/// backend sent it where it is a 204, 206 or 304, or has a `Content-Encoding`, a
/// `Cache-Control: no-transform`, a digest of its bytes or no `Content-Type`; and
/// gRPC's always does. One that is compressed has its `ETag` made weak, so that a
/// client's `If-Match` fails: disable it for an API whose clients save that way.
/// A request that carries a `Cookie`, an `Authorization` or a client certificate
/// and that its browser says another site made is answered uncompressed, as the
/// size of its answer could tell that site what is in it (BREACH).
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct RoutePolicyCompression {
    /// ContentTypes is the content types compressed, each `type/subtype` in lower
    /// case, with no parameters and no `*`, and none of gRPC's. Left out: HTML,
    /// CSS, plain text, JavaScript, JSON, XML, SVG, and every `+json` and `+xml`.
    /// A list is in place of all of those. `text/event-stream` is compressed only
    /// where it is listed.
    #[serde(rename = "contentTypes")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_types: Option<Vec<String>>,
    /// Disabled, true, has no answer compressed, under a less specific policy that
    /// would have it so; it stands alone. False is as left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    /// MinLength is the fewest bytes of an answer that is compressed, 1024 where
    /// left out. One whose length its backend does not state is compressed
    /// whatever this says, and one of none never is.
    #[serde(rename = "minLength")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_length: Option<i64>,
}

/// TargetRef is one object the policy applies to, or one section of it, as
/// Gateway API's LocalPolicyTargetReferenceWithSectionName has it (GEP-713).
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct RoutePolicyTargetRefs {
    /// Group is the target's API group, gateway.networking.k8s.io, or networking.k8s.io for an Ingress.
    #[serde(default)]
    pub group: String,
    /// Kind is the target's kind, Gateway, ListenerSet, HTTPRoute or Ingress.
    #[serde(default)]
    pub kind: String,
    /// Name is the target's name.
    #[serde(default)]
    pub name: String,
    /// SectionName is one listener's name, of a Gateway or ListenerSet, or one
    /// rule's, of an HTTPRoute; left out, the whole object. An Ingress has none.
    #[serde(rename = "sectionName")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_name: Option<String>,
}

/// Status is what each controller reports of the policy, by ancestor, as Gateway
/// API's PolicyStatus has it (GEP-713): for EdgeRush, each DataPlane's Gateway its
/// targets reach, and an Ingress it targets.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct RoutePolicyStatus {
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
    pub ancestors: Vec<RoutePolicyStatusAncestors>,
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
pub struct RoutePolicyStatusAncestors {
    /// AncestorRef corresponds with a ParentRef in the spec that this
    /// PolicyAncestorStatus struct describes the status of.
    #[serde(rename = "ancestorRef")]
    #[serde(default)]
    pub ancestor_ref: RoutePolicyStatusAncestorsAncestorRef,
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
pub struct RoutePolicyStatusAncestorsAncestorRef {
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

impl k8s_openapi::Resource for RoutePolicy {
    const API_VERSION: &'static str = "gateway.edgerush.dev/v1alpha1";
    const GROUP: &'static str = "gateway.edgerush.dev";
    const KIND: &'static str = "RoutePolicy";
    const VERSION: &'static str = "v1alpha1";
    const URL_PATH_SEGMENT: &'static str = "routepolicies";
    type Scope = k8s_openapi::NamespaceResourceScope;
}

impl k8s_openapi::ListableResource for RoutePolicy {
    const LIST_KIND: &'static str = "RoutePolicyList";
}

impl k8s_openapi::Metadata for RoutePolicy {
    type Ty = ObjectMeta;

    fn metadata(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn metadata_mut(&mut self) -> &mut ObjectMeta {
        &mut self.metadata
    }
}
