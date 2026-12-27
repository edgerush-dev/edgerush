//! `TrafficPolicy`, `gateway.edgerush.dev/v1alpha1`. Written by `edgerush-crdgen` from
//! `install/gateway.edgerush.dev_trafficpolicies.yaml`: not to be edited (the crate's docs say how it is written again).

use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, ObjectMeta};
use serde::{Deserialize, Serialize};

/// TrafficPolicy says how requests are sent to the Services it targets: which pod of
/// a Service each goes to, how many a pod has at once, and which pods are well. It applies to every HTTP
/// and gRPC request sent to them, whichever Gateway's route or Ingress sends it, and
/// loadBalancing's slowStart to what TCP, TLS and UDP routes send them too;
/// proxyProtocol is for TCP and TLS routes alone. Of two policies stating one setting
/// on one Service, the older holds it there, then the first by name.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
pub struct TrafficPolicy {
    /// The object's metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec is the Services the policy applies to and what it states of them, at least one setting.
    #[serde(default)]
    pub spec: TrafficPolicySpec,
    /// Status is what each controller reports of the policy, by ancestor, as Gateway
    /// API's PolicyStatus has it (GEP-713): for EdgeRush, each DataPlane's Gateway, where
    /// a route of it sends requests to a target, and its IngressClass, where an Ingress
    /// of it does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<TrafficPolicyStatus>,
}

/// Spec is the Services the policy applies to and what it states of them, at least one setting.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TrafficPolicySpec {
    /// HealthCheck has each pod of the gateway ask each pod of a Service whether it is
    /// well, beside the readiness probe Kubernetes asks it: one that fails so many
    /// times in a row is sent nothing more until it passes again. With fewer than half
    /// of the pods well, all are sent requests, as a check that is wrong would
    /// otherwise stop everything. It states one of http, grpc and tcp. Left out, a pod
    /// is sent requests while Kubernetes says it is ready, but for one that cannot be
    /// connected to, which is passed over until it can be, with a check or without.
    #[serde(rename = "healthCheck")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check: Option<TrafficPolicyHealthCheck>,
    /// LoadBalancing is which pod of a Service each request is sent to. Left out, two
    /// pods are drawn at random and the one with fewer requests under way is taken.
    /// It states consistentHash or slowStart, not both: a key's pod is not drawn, so
    /// there is no draw for a new pod to have a smaller part of.
    #[serde(rename = "loadBalancing")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_balancing: Option<TrafficPolicyLoadBalancing>,
    /// Protection bounds the requests each pod of a Service has in flight, so that one
    /// that slows down is not buried under work it cannot finish. A pod at its bound
    /// is passed over for one with room; with every pod at its bound a request is
    /// answered 503, or waits in the queue, where there is one. Each pod of the
    /// gateway counts its own requests, so a pod of the Service has at most the bound
    /// times the gateway's pods. An Ingress that reaches the Service by its cluster IP
    /// bounds the whole Service so, as if it were one pod. Left out, there is no bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection: Option<TrafficPolicyProtection>,
    /// ProxyProtocol tells a Service's pods who the client is, by a PROXY protocol
    /// header ahead of the bytes of each connection a TCP or TLS route sends them:
    /// the client's address and port, and those it connected to. Every port of the
    /// Service such a route reaches is sent it, and must expect it: a pod that does
    /// not takes the header for the client's first bytes. Requests of HTTP and gRPC
    /// routes and Ingresses are never sent one, as their connections carry many
    /// clients', nor are a UDP route's datagrams. Left out, none is sent.
    #[serde(rename = "proxyProtocol")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_protocol: Option<TrafficPolicyProxyProtocol>,
    /// SessionPersistence keeps each client on the pod that answered it first, by a
    /// cookie that names the pod, given with that answer; its fields are Gateway
    /// API's of the same name (GEP-1619). A client is moved to another pod, and kept
    /// there, once its own has gone, fails its checks, cannot be connected to or is
    /// at its `maxInFlightPerPod`; a pod told to stop keeps its clients while it
    /// still serves, and is given no others. A session a pod holds in its memory
    /// does not move with the client. Where a route shares its requests out between
    /// Services by weight, a client goes between them, kept on one pod of each. The
    /// cookie is always `HttpOnly` and `SameSite=Lax`, and `Secure` where the
    /// client's connection to the gateway is HTTPS.
    #[serde(rename = "sessionPersistence")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_persistence: Option<TrafficPolicySessionPersistence>,
    /// TargetRefs is the Services the policy applies to, in its own namespace, each
    /// whole, whatever its port. A Service not there is no fault: the policy applies
    /// to it once it is.
    #[serde(rename = "targetRefs")]
    #[serde(default)]
    pub target_refs: Vec<TrafficPolicyTargetRefs>,
}

/// HealthCheck has each pod of the gateway ask each pod of a Service whether it is
/// well, beside the readiness probe Kubernetes asks it: one that fails so many
/// times in a row is sent nothing more until it passes again. With fewer than half
/// of the pods well, all are sent requests, as a check that is wrong would
/// otherwise stop everything. It states one of http, grpc and tcp. Left out, a pod
/// is sent requests while Kubernetes says it is ready, but for one that cannot be
/// connected to, which is passed over until it can be, with a check or without.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TrafficPolicyHealthCheck {
    /// Grpc asks by the gRPC health checking protocol, which answers SERVING. It
    /// goes where requests are spoken in HTTP/2, a GRPCRoute's among them, or to
    /// port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc: Option<TrafficPolicyHealthCheckGrpc>,
    /// HealthyThreshold is how many times in a row a pod must pass to be sent requests again, 2 where left out.
    #[serde(rename = "healthyThreshold")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub healthy_threshold: Option<i32>,
    /// Http is a GET, which an answer of any 2xx status passes. It goes where
    /// HTTPRoutes and Ingresses send their requests, or to port. Its Host is the
    /// pod's address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<TrafficPolicyHealthCheckHttp>,
    /// Interval is how often each pod is asked, in whole seconds, such as `5s` or
    /// `1m`, 5s where left out. Each pod of the gateway asks for itself, and for
    /// each port and protocol its routes reach the Service by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<String>,
    /// Port is the pod's own port that is asked, which need not be one of the
    /// Service's; left out, it is the one requests go to. It is always asked in the
    /// clear, whatever TLS requests use, and what it says holds for every route to
    /// the Service, of whichever kind. A flood on the port requests go to does not
    /// fail a check of another.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<i32>,
    /// Tcp is a connection made, and its TLS handshake where requests use TLS;
    /// nothing is asked. It goes where requests and the connections of TCP and TLS
    /// routes do, or to port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp: Option<TrafficPolicyHealthCheckTcp>,
    /// Timeout is how long an answer is waited for, in whole seconds, no longer
    /// than interval; 2s where left out, or interval if that is shorter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<String>,
    /// UnhealthyThreshold is how many times in a row a pod must fail to be sent nothing more, 3 where left out.
    #[serde(rename = "unhealthyThreshold")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unhealthy_threshold: Option<i32>,
}

/// Grpc asks by the gRPC health checking protocol, which answers SERVING. It
/// goes where requests are spoken in HTTP/2, a GRPCRoute's among them, or to
/// port.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TrafficPolicyHealthCheckGrpc {
    /// Service is the gRPC service asked about; left out, the server as a whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
}

/// Http is a GET, which an answer of any 2xx status passes. It goes where
/// HTTPRoutes and Ingresses send their requests, or to port. Its Host is the
/// pod's address.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TrafficPolicyHealthCheckHttp {
    /// Path is the path asked for, and its query, if any, such as `/healthz`.
    #[serde(default)]
    pub path: String,
}

/// Tcp is a connection made, and its TLS handshake where requests use TLS;
/// nothing is asked. It goes where requests and the connections of TCP and TLS
/// routes do, or to port.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TrafficPolicyHealthCheckTcp {}

/// LoadBalancing is which pod of a Service each request is sent to. Left out, two
/// pods are drawn at random and the one with fewer requests under way is taken.
/// It states consistentHash or slowStart, not both: a key's pod is not drawn, so
/// there is no draw for a new pod to have a smaller part of.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TrafficPolicyLoadBalancing {
    /// ConsistentHash sends requests of one key to one pod, whichever pod of the
    /// gateway they come by: a cache kept warm, or a tenant's or a room's state
    /// in one place. Nothing is kept of a key: as pods come and go some keys move
    /// to another, which sessionPersistence avoids for clients that keep a
    /// cookie; with both, a client's cookie comes first and the key chooses the
    /// pod it is first given. While a key's pod fails its checks or is at its
    /// `maxInFlightPerPod`, its requests go to another, always the same one.
    /// One far busier than the rest is spread by that limit alone. A key has one
    /// pod among every zone's, whatever the Service's `trafficDistribution`. A
    /// request without the key, or with an empty one, is balanced as any other.
    #[serde(rename = "consistentHash")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistent_hash: Option<TrafficPolicyLoadBalancingConsistentHash>,
    /// SlowStart gives a pod that joins a Service the gateway already sends to, or
    /// one that passes its healthCheck or can be connected to again, a small part
    /// of the requests at first: a tenth of the part it would have, rising to all
    /// of it over the window, for an application that is slow until it has warmed
    /// up. Its `maxInFlightPerPod` rises with it. Pods that all begin together, as
    /// the Service's first do, have their whole part at once. It holds for the
    /// connections of TCP and TLS routes and the sessions of UDP routes too. Not
    /// for an Ingress that reaches the Service by its cluster IP, behind which the
    /// gateway chooses no pod.
    #[serde(rename = "slowStart")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slow_start: Option<TrafficPolicyLoadBalancingSlowStart>,
}

/// ConsistentHash sends requests of one key to one pod, whichever pod of the
/// gateway they come by: a cache kept warm, or a tenant's or a room's state
/// in one place. Nothing is kept of a key: as pods come and go some keys move
/// to another, which sessionPersistence avoids for clients that keep a
/// cookie; with both, a client's cookie comes first and the key chooses the
/// pod it is first given. While a key's pod fails its checks or is at its
/// `maxInFlightPerPod`, its requests go to another, always the same one.
/// One far busier than the rest is spread by that limit alone. A key has one
/// pod among every zone's, whatever the Service's `trafficDistribution`. A
/// request without the key, or with an empty one, is balanced as any other.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TrafficPolicyLoadBalancingConsistentHash {
    /// Header is the request header whose value is the key, with type Header,
    /// as the pod is sent it: after the route's changes, and with what an
    /// external authorization service has added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<TrafficPolicyLoadBalancingConsistentHashHeader>,
    /// QueryParameter is the query parameter whose value is the key, with
    /// type QueryParameter, decoded: of several, the first. A browser can
    /// give one with a WebSocket, which it can give no header.
    #[serde(rename = "queryParameter")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_parameter: Option<TrafficPolicyLoadBalancingConsistentHashQueryParameter>,
    /// Type is what the key is: a Header's value, a QueryParameter's, or
    /// Client, the client's address as the gateway works it out, which many
    /// clients may share.
    ///
    /// The schema's values: `Header`, `QueryParameter`, `Client`. Another is read as it is.
    #[serde(default)]
    pub r#type: String,
}

/// Header is the request header whose value is the key, with type Header,
/// as the pod is sent it: after the route's changes, and with what an
/// external authorization service has added.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TrafficPolicyLoadBalancingConsistentHashHeader {
    /// Name is the header's name, in any case.
    #[serde(default)]
    pub name: String,
}

/// QueryParameter is the query parameter whose value is the key, with
/// type QueryParameter, decoded: of several, the first. A browser can
/// give one with a WebSocket, which it can give no header.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TrafficPolicyLoadBalancingConsistentHashQueryParameter {
    /// Name is the parameter's name, decoded, in its own case.
    #[serde(default)]
    pub name: String,
}

/// SlowStart gives a pod that joins a Service the gateway already sends to, or
/// one that passes its healthCheck or can be connected to again, a small part
/// of the requests at first: a tenth of the part it would have, rising to all
/// of it over the window, for an application that is slow until it has warmed
/// up. Its `maxInFlightPerPod` rises with it. Pods that all begin together, as
/// the Service's first do, have their whole part at once. It holds for the
/// connections of TCP and TLS routes and the sessions of UDP routes too. Not
/// for an Ingress that reaches the Service by its cluster IP, behind which the
/// gateway chooses no pod.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TrafficPolicyLoadBalancingSlowStart {
    /// Window is how long a pod takes to come to its whole part, such as `30s` or `2m`.
    #[serde(default)]
    pub window: String,
}

/// Protection bounds the requests each pod of a Service has in flight, so that one
/// that slows down is not buried under work it cannot finish. A pod at its bound
/// is passed over for one with room; with every pod at its bound a request is
/// answered 503, or waits in the queue, where there is one. Each pod of the
/// gateway counts its own requests, so a pod of the Service has at most the bound
/// times the gateway's pods. An Ingress that reaches the Service by its cluster IP
/// bounds the whole Service so, as if it were one pod. Left out, there is no bound.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TrafficPolicyProtection {
    /// MaxInFlightPerPod is how many requests from one pod of the gateway a pod may
    /// have in flight, each until its answer ends: a WebSocket or a gRPC stream
    /// counts for as long as it is open.
    #[serde(rename = "maxInFlightPerPod")]
    #[serde(default)]
    pub max_in_flight_per_pod: i32,
    /// Queue is where requests wait while every pod is at its bound, first come,
    /// first served, one for the Service in each pod of the gateway. Left out, such a
    /// request is answered 503 at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue: Option<TrafficPolicyProtectionQueue>,
}

/// Queue is where requests wait while every pod is at its bound, first come,
/// first served, one for the Service in each pod of the gateway. Left out, such a
/// request is answered 503 at once.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TrafficPolicyProtectionQueue {
    /// Size is how many requests may wait at once. One that finds the queue full
    /// is answered 503.
    #[serde(default)]
    pub size: i32,
    /// Timeout is how long a request may wait, such as `2s` or `500ms`, before it
    /// is answered 503. The wait counts towards its route's own request timeout.
    #[serde(default)]
    pub timeout: String,
}

/// ProxyProtocol tells a Service's pods who the client is, by a PROXY protocol
/// header ahead of the bytes of each connection a TCP or TLS route sends them:
/// the client's address and port, and those it connected to. Every port of the
/// Service such a route reaches is sent it, and must expect it: a pod that does
/// not takes the header for the client's first bytes. Requests of HTTP and gRPC
/// routes and Ingresses are never sent one, as their connections carry many
/// clients', nor are a UDP route's datagrams. Left out, none is sent.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TrafficPolicyProxyProtocol {
    /// Version is the header's form, V1, a line of text, or V2, binary.
    ///
    /// The schema's values: `V1`, `V2`. Another is read as it is.
    #[serde(default)]
    pub version: String,
}

/// SessionPersistence keeps each client on the pod that answered it first, by a
/// cookie that names the pod, given with that answer; its fields are Gateway
/// API's of the same name (GEP-1619). A client is moved to another pod, and kept
/// there, once its own has gone, fails its checks, cannot be connected to or is
/// at its `maxInFlightPerPod`; a pod told to stop keeps its clients while it
/// still serves, and is given no others. A session a pod holds in its memory
/// does not move with the client. Where a route shares its requests out between
/// Services by weight, a client goes between them, kept on one pod of each. The
/// cookie is always `HttpOnly` and `SameSite=Lax`, and `Secure` where the
/// client's connection to the gateway is HTTPS.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TrafficPolicySessionPersistence {
    /// AbsoluteTimeout is how long a Permanent cookie lasts, counted from when
    /// the client was given it, in whole seconds, such as `24h` or `1h30m`, at
    /// most `99999h`. Required with a Permanent cookie, and taken with no other.
    #[serde(rename = "absoluteTimeout")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub absolute_timeout: Option<String>,
    /// Cookie is the cookie that keeps a client on its pod; {} is with every default.
    #[serde(default)]
    pub cookie: TrafficPolicySessionPersistenceCookie,
    /// Type is what keeps a client on its pod, a Cookie, the one type there is; Cookie where left out.
    ///
    /// The schema's values: `Cookie`. Another is read as it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
}

/// Cookie is the cookie that keeps a client on its pod; {} is with every default.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TrafficPolicySessionPersistenceCookie {
    /// LifetimeType is how long the client keeps the cookie: Session, until
    /// its browser ends the session, where left out; or Permanent, for
    /// absoluteTimeout.
    ///
    /// The schema's values: `Session`, `Permanent`. Another is read as it is.
    #[serde(rename = "lifetimeType")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifetime_type: Option<String>,
    /// Name is the cookie's name. Left out, it is `edgerush-` and a hash of
    /// the Service's namespace and name, so no two Services share one. Two
    /// Services reached on one hostname by cookies of one name and path
    /// overwrite each other's, and neither keeps its clients: the policy's
    /// status says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Path is the path the cookie is for, and every path under it, `/`
    /// where left out. A client asking outside it is not kept on a pod.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// TargetRef is one Service the policy applies to, as Gateway API's
/// LocalPolicyTargetReference has it (GEP-713).
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TrafficPolicyTargetRefs {
    /// Group is the target's API group, "" for a Service.
    #[serde(default)]
    pub group: String,
    /// Kind is the target's kind, Service.
    #[serde(default)]
    pub kind: String,
    /// Name is the target's name.
    #[serde(default)]
    pub name: String,
}

/// Status is what each controller reports of the policy, by ancestor, as Gateway
/// API's PolicyStatus has it (GEP-713): for EdgeRush, each DataPlane's Gateway, where
/// a route of it sends requests to a target, and its IngressClass, where an Ingress
/// of it does.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TrafficPolicyStatus {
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
    pub ancestors: Vec<TrafficPolicyStatusAncestors>,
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
pub struct TrafficPolicyStatusAncestors {
    /// AncestorRef corresponds with a ParentRef in the spec that this
    /// PolicyAncestorStatus struct describes the status of.
    #[serde(rename = "ancestorRef")]
    #[serde(default)]
    pub ancestor_ref: TrafficPolicyStatusAncestorsAncestorRef,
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
pub struct TrafficPolicyStatusAncestorsAncestorRef {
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

impl k8s_openapi::Resource for TrafficPolicy {
    const API_VERSION: &'static str = "gateway.edgerush.dev/v1alpha1";
    const GROUP: &'static str = "gateway.edgerush.dev";
    const KIND: &'static str = "TrafficPolicy";
    const VERSION: &'static str = "v1alpha1";
    const URL_PATH_SEGMENT: &'static str = "trafficpolicies";
    type Scope = k8s_openapi::NamespaceResourceScope;
}

impl k8s_openapi::ListableResource for TrafficPolicy {
    const LIST_KIND: &'static str = "TrafficPolicyList";
}

impl k8s_openapi::Metadata for TrafficPolicy {
    type Ty = ObjectMeta;

    fn metadata(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn metadata_mut(&mut self) -> &mut ObjectMeta {
        &mut self.metadata
    }
}
