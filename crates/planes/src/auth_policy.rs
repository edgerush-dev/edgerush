//! `AuthPolicy`, `gateway.edgerush.dev/v1alpha1`. Written by `edgerush-crdgen` from
//! `install/gateway.edgerush.dev_authpolicies.yaml`: not to be edited (the crate's docs say how it is written again).

use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, ObjectMeta};
use serde::{Deserialize, Serialize};

/// AuthPolicy says who the requests its targets serve must be: a JSON Web Token of an
/// issuer it trusts, an API key of a caller its Secret holds, or a user its Secret
/// holds, by basic authentication; a client certificate its port verified, of a name
/// it lists, alone or beside one of those; what an external service says of each,
/// asked last, beside them or alone; or, under a less specific policy, anyone
/// (`anonymous`). The most specific policy applies, whole: a rule's, then its route's
/// or Ingress's, then its Gateway's; nothing is merged between them. A Gateway's
/// covers the Ingresses its data plane serves too, as their least specific. A policy
/// that cannot be served answers 500 on what it applies to, never letting a request
/// through unasked.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
pub struct AuthPolicy {
    /// The object's metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec is where the policy applies and what it asks there: `anonymous` alone;
    /// or any of `clientCertificate`, one of `jwt`, `apiKey` and `basic`, and
    /// `external`, all needed, the service asked last.
    #[serde(default)]
    pub spec: AuthPolicySpec,
    /// Status is what each controller reports of the policy, by ancestor, as Gateway
    /// API's PolicyStatus has it (GEP-713): for EdgeRush, each DataPlane's Gateway its
    /// targets reach, and an Ingress it targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<AuthPolicyStatus>,
}

/// Spec is where the policy applies and what it asks there: `anonymous` alone;
/// or any of `clientCertificate`, one of `jwt`, `apiKey` and `basic`, and
/// `external`, all needed, the service asked last.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AuthPolicySpec {
    /// Anonymous asks nothing: every request goes on, as it came, under a less
    /// specific policy that would ask a credential. An empty object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anonymous: Option<AuthPolicyAnonymous>,
    /// APIKey asks a key of one of the callers its Secret holds, in the request's
    /// one field of the header it names, the whole of its value the key. None, a
    /// key no caller holds, or one longer than 256 bytes is answered 401.
    #[serde(rename = "apiKey")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<AuthPolicyApiKey>,
    /// Basic asks a user its Secret holds, and their password, by basic
    /// authentication (RFC 7617) in the request's one Authorization field. None,
    /// a user not held, or a wrong password is answered 401, challenging in its
    /// realm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basic: Option<AuthPolicyBasic>,
    /// ClientCertificate asks a certificate the port's client validation (the
    /// Gateway's spec.tls.frontend) verified at the handshake, of a name it
    /// takes, checked before any jwt, apiKey or basic beside it, both then
    /// needed. A client's name is its certificate's first URI SAN, else its first
    /// DNS SAN, 1 to 2,048 bytes of visible ASCII, or it has none. No
    /// certificate, one that did not verify, or one of a name not taken is
    /// answered 403; on a port that validates no clients, every request is.
    #[serde(rename = "clientCertificate")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_certificate: Option<AuthPolicyClientCertificate>,
    /// External asks a service whether each request may go on, last, once the
    /// rest of the policy has passed, spelled as Gateway API's ExternalAuth filter
    /// (GEP-1494): over HTTP, a request of the client's method and path, which a
    /// 200 allows; over gRPC, Envoy's ext_authz protocol, which an OK allows. A
    /// denial is passed to the client as the service gave it. A service that
    /// cannot answer in time, cannot be reached or answers what cannot be read
    /// refuses the request 503: it fails closed, never open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external: Option<AuthPolicyExternal>,
    /// JWT asks a bearer token of one of the issuers it trusts, in the request's
    /// one Authorization field: signed with a key pair by a key of its issuer, of
    /// RS256/384/512, PS256/384/512, ES256/384 or EdDSA; stating an expiry not
    /// past, and any not-before passed, give or take 60 s; and, where the issuer
    /// lists audiences, for one of them. A wrong audience is answered 403, every
    /// other fault 401, and a token of an issuer whose keys cannot be had 503.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt: Option<AuthPolicyJwt>,
    /// TargetRefs is what the policy applies to, in its own namespace: Gateways,
    /// HTTPRoutes and GRPCRoutes, or Ingresses, each whole or, with a sectionName,
    /// one rule of a route. They are all of one level, Gateways, routes or
    /// Ingresses, each with a sectionName or each without. A target or section
    /// not there is no fault: the policy applies to it once it is.
    #[serde(rename = "targetRefs")]
    #[serde(default)]
    pub target_refs: Vec<AuthPolicyTargetRefs>,
}

/// Anonymous asks nothing: every request goes on, as it came, under a less
/// specific policy that would ask a credential. An empty object.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AuthPolicyAnonymous {}

/// APIKey asks a key of one of the callers its Secret holds, in the request's
/// one field of the header it names, the whole of its value the key. None, a
/// key no caller holds, or one longer than 256 bytes is answered 401.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AuthPolicyApiKey {
    /// ForwardKey keeps the key's header on a request that passed. Left out,
    /// it is taken off before the request goes to a backend or a mirror.
    #[serde(rename = "forwardKey")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_key: Option<bool>,
    /// Header is the field the key is read from: a field name, in any case,
    /// and never Authorization, which is a token's.
    #[serde(default)]
    pub header: String,
    /// SecretRef names a Secret in the policy's namespace holding the callers'
    /// keys, labelled gateway.edgerush.dev/credentials: api-keys: each data
    /// key a caller's name, its value the caller's keys, one a line, each 16
    /// to 256 characters of visible ASCII; at most 1,024 keys. Data planes are
    /// sent each key's SHA-256 alone. A Secret that cannot be used answers 500
    /// on what the policy applies to; one of no keys refuses every request.
    #[serde(rename = "secretRef")]
    #[serde(default)]
    pub secret_ref: AuthPolicyApiKeySecretRef,
}

/// SecretRef names a Secret in the policy's namespace holding the callers'
/// keys, labelled gateway.edgerush.dev/credentials: api-keys: each data
/// key a caller's name, its value the caller's keys, one a line, each 16
/// to 256 characters of visible ASCII; at most 1,024 keys. Data planes are
/// sent each key's SHA-256 alone. A Secret that cannot be used answers 500
/// on what the policy applies to; one of no keys refuses every request.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AuthPolicyApiKeySecretRef {
    /// Name is the Secret's name.
    #[serde(default)]
    pub name: String,
}

/// Basic asks a user its Secret holds, and their password, by basic
/// authentication (RFC 7617) in the request's one Authorization field. None,
/// a user not held, or a wrong password is answered 401, challenging in its
/// realm.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AuthPolicyBasic {
    /// ForwardCredentials keeps the Authorization field on a request that
    /// passed. Left out, it is taken off before the request goes to a backend
    /// or a mirror.
    #[serde(rename = "forwardCredentials")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_credentials: Option<bool>,
    /// Realm is what a 401's challenge names the policy's place: visible ASCII
    /// and spaces, but neither a double quote nor a backslash.
    #[serde(default)]
    pub realm: String,
    /// SecretRef names a Secret in the policy's namespace holding its users,
    /// labelled gateway.edgerush.dev/credentials: users: under the data key
    /// auth, a line a user, user:hash, each hash SHA-crypt's, $5$ or $6$, of at
    /// most 5,000 rounds, as htpasswd -5 and mkpasswd write it; at most 1,024
    /// users. Its other data keys are not read. A Secret that cannot be used
    /// answers 500 on what the policy applies to; one of no users refuses every
    /// request.
    #[serde(rename = "secretRef")]
    #[serde(default)]
    pub secret_ref: AuthPolicyBasicSecretRef,
}

/// SecretRef names a Secret in the policy's namespace holding its users,
/// labelled gateway.edgerush.dev/credentials: users: under the data key
/// auth, a line a user, user:hash, each hash SHA-crypt's, $5$ or $6$, of at
/// most 5,000 rounds, as htpasswd -5 and mkpasswd write it; at most 1,024
/// users. Its other data keys are not read. A Secret that cannot be used
/// answers 500 on what the policy applies to; one of no users refuses every
/// request.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AuthPolicyBasicSecretRef {
    /// Name is the Secret's name.
    #[serde(default)]
    pub name: String,
}

/// ClientCertificate asks a certificate the port's client validation (the
/// Gateway's spec.tls.frontend) verified at the handshake, of a name it
/// takes, checked before any jwt, apiKey or basic beside it, both then
/// needed. A client's name is its certificate's first URI SAN, else its first
/// DNS SAN, 1 to 2,048 bytes of visible ASCII, or it has none. No
/// certificate, one that did not verify, or one of a name not taken is
/// answered 403; on a port that validates no clients, every request is.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AuthPolicyClientCertificate {
    /// SubjectAltNames are the names it takes, 1 to 64: a Hostname, exact or
    /// under a leftmost `*.` (one label or more, never the domain itself),
    /// case ignored; a URI, byte for byte; or a URIPrefix ending in `/`, taking
    /// a URI that goes on with one or more segments, none empty, `.` or `..`,
    /// and no `%`, `?` or `#`. Left out, any certificate the port verified
    /// passes, one of no name too.
    #[serde(rename = "subjectAltNames")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_alt_names: Option<Vec<AuthPolicyClientCertificateSubjectAltNames>>,
}

/// SubjectAltName is one name a client may have.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AuthPolicyClientCertificateSubjectAltNames {
    /// Hostname is a DNS name, as Gateway API writes a hostname: lower
    /// case, a leftmost `*.` at most. With type Hostname alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Type is the kind of name: Hostname, URI or URIPrefix.
    ///
    /// The schema's values: `Hostname`, `URI`, `URIPrefix`. Another is read as it is.
    #[serde(default)]
    pub r#type: String,
    /// URI is a URI with a scheme and an authority, of visible ASCII;
    /// for URIPrefix, the start of URIs, ending in `/`. With type URI or
    /// URIPrefix alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
}

/// External asks a service whether each request may go on, last, once the
/// rest of the policy has passed, spelled as Gateway API's ExternalAuth filter
/// (GEP-1494): over HTTP, a request of the client's method and path, which a
/// 200 allows; over gRPC, Envoy's ext_authz protocol, which an OK allows. A
/// denial is passed to the client as the service gave it. A service that
/// cannot answer in time, cannot be reached or answers what cannot be read
/// refuses the request 503: it fails closed, never open.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AuthPolicyExternal {
    /// BackendRef is the service: a Service and its port, as a route's backend
    /// is reached, its endpoints, TLS (BackendTLSPolicy) and protection a
    /// route's backend's. One in another namespace needs a ReferenceGrant there
    /// from AuthPolicies of gateway.edgerush.dev. Over gRPC it is spoken to in
    /// HTTP/2, whatever its port's appProtocol says. One not there, not
    /// permitted or not a Service answers 500 on what the policy applies to.
    #[serde(rename = "backendRef")]
    #[serde(default)]
    pub backend_ref: AuthPolicyExternalBackendRef,
    /// ForwardBody sends the service the request's body: read whole once the
    /// rest of the policy has passed, then sent to the service and, once it
    /// allows, to the backend. Left out, none is sent.
    #[serde(rename = "forwardBody")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_body: Option<AuthPolicyExternalForwardBody>,
    /// GRPC is how a service asked over gRPC is asked; required with protocol
    /// GRPC, and only then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc: Option<AuthPolicyExternalGrpc>,
    /// HTTP is how a service asked over HTTP is asked, and what of its allow
    /// goes on; required with protocol HTTP, and only then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<AuthPolicyExternalHttp>,
    /// Protocol is how the service is asked: HTTP, or GRPC, Envoy's
    /// envoy.service.auth.v3.Authorization.
    ///
    /// The schema's values: `HTTP`, `GRPC`. Another is read as it is.
    #[serde(default)]
    pub protocol: String,
    /// TimeoutMs is milliseconds the service is waited for, from the check's
    /// sending, a place on its upstream and a connection included, to its
    /// answer's end; never past the request's own deadline. 200 left out.
    #[serde(rename = "timeoutMs")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<i64>,
}

/// BackendRef is the service: a Service and its port, as a route's backend
/// is reached, its endpoints, TLS (BackendTLSPolicy) and protection a
/// route's backend's. One in another namespace needs a ReferenceGrant there
/// from AuthPolicies of gateway.edgerush.dev. Over gRPC it is spoken to in
/// HTTP/2, whatever its port's appProtocol says. One not there, not
/// permitted or not a Service answers 500 on what the policy applies to.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AuthPolicyExternalBackendRef {
    /// Group is the referent's API group, empty for core.
    #[serde(default = "default_auth_policy_external_backend_ref_group")]
    pub group: String,
    /// Kind is the referent's kind, Service unless said.
    #[serde(default = "default_auth_policy_external_backend_ref_kind")]
    pub kind: String,
    /// Name is the referent's name.
    #[serde(default)]
    pub name: String,
    /// Namespace is the referent's namespace, the policy's left out; another
    /// needs a ReferenceGrant there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Port is the Service's port, not its target port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<i32>,
}

/// ForwardBody sends the service the request's body: read whole once the
/// rest of the policy has passed, then sent to the service and, once it
/// allows, to the backend. Left out, none is sent.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AuthPolicyExternalForwardBody {
    /// MaxSize is the most of the body sent, in bytes, at most 65,536: a
    /// request whose body is longer is refused 413, never sent in part. 0,
    /// none is.
    #[serde(rename = "maxSize")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_size: Option<i32>,
}

/// GRPC is how a service asked over gRPC is asked; required with protocol
/// GRPC, and only then.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AuthPolicyExternalGrpc {
    /// AllowedHeaders are the request's headers the service is sent. Empty,
    /// all but those of hop and framing. None of the gateway's own
    /// (Content-Length, Connection, ...).
    #[serde(rename = "allowedHeaders")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_headers: Option<Vec<String>>,
}

/// HTTP is how a service asked over HTTP is asked, and what of its allow
/// goes on; required with protocol HTTP, and only then.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AuthPolicyExternalHttp {
    /// AllowedHeaders are the request's headers the service is sent beside
    /// Host and Authorization, which it always is. None of the gateway's own
    /// (Content-Length, Connection, ...).
    #[serde(rename = "allowedHeaders")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_headers: Option<Vec<String>>,
    /// AllowedResponseHeaders are the allow's headers copied onto the
    /// request to the backend, each in place of the client's of its name,
    /// which is taken off whether or not the allow has one. Each is also
    /// what the request establishes for rate limits' keys. Empty, none is
    /// copied (not all, as GEP-1494 says: a backend would be given the
    /// service's Content-Type, Date and Server). None of the gateway's own
    /// (Host, Content-Length, X-Request-ID, ...).
    #[serde(rename = "allowedResponseHeaders")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_response_headers: Option<Vec<String>>,
    /// Path is a prefix the check's path is given before the request's own
    /// (/auth asks /auth/orders/7 of /orders/7): starting with / and not
    /// ending with one. Left out, the request's path as it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// JWT asks a bearer token of one of the issuers it trusts, in the request's
/// one Authorization field: signed with a key pair by a key of its issuer, of
/// RS256/384/512, PS256/384/512, ES256/384 or EdDSA; stating an expiry not
/// past, and any not-before passed, give or take 60 s; and, where the issuer
/// lists audiences, for one of them. A wrong audience is answered 403, every
/// other fault 401, and a token of an issuer whose keys cannot be had 503.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AuthPolicyJwt {
    /// ForwardToken keeps the token on a request that passed. Left out, its
    /// Authorization field is taken off before it goes to a backend or a
    /// mirror.
    #[serde(rename = "forwardToken")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_token: Option<bool>,
    /// Issuers are those whose tokens the policy takes: a token of any one of
    /// them passes. Each is named once, by its issuer.
    #[serde(default)]
    pub issuers: Vec<AuthPolicyJwtIssuers>,
}

/// Issuer is one issuer whose tokens the policy takes, and its keys.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AuthPolicyJwtIssuers {
    /// Audiences are those its tokens may be for: a token passes if any
    /// one of its own is one of these, matched exactly. Left out or
    /// empty, a token for any audience, or none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audiences: Option<Vec<String>>,
    /// Issuer is the `iss` of its tokens, matched exactly: no slash
    /// dropped or added, no case folded.
    #[serde(default)]
    pub issuer: String,
    /// Jwks is where its keys come from: written inline, or fetched
    /// from a URL, exactly one of the two.
    #[serde(default)]
    pub jwks: AuthPolicyJwtIssuersJwks,
}

/// Jwks is where its keys come from: written inline, or fetched
/// from a URL, exactly one of the two.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AuthPolicyJwtIssuersJwks {
    /// Inline is its key set as it publishes it, a JWK Set in JSON
    /// (RFC 7517). Keys of other uses, kinds and algorithms are set
    /// aside; one that holds private material, or none that can
    /// check a token, cannot be served.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline: Option<String>,
    /// PlainHTTP Allow lets an http URI be fetched, where the
    /// platform's PlatformDefaults allows plain http too; left out,
    /// https alone. Beside an https URI it changes nothing.
    ///
    /// The schema's values: `Allow`. Another is read as it is.
    #[serde(rename = "plainHttp")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plain_http: Option<String>,
    /// URI is where the issuer publishes its key set: an https URL,
    /// or an http one beside plainHttp Allow, naming no user and no
    /// fragment. The control plane fetches it, every 5 minutes,
    /// each minute after a failure, and writes the keys into its
    /// data planes' configs; a data plane never fetches. No
    /// redirect is followed, and no address the gateway never
    /// sends to is connected to: loopback, link-local, the API
    /// server's and the gateway's own pods'. Its host must be one
    /// the platform's PlatformDefaults lists, where it lists any.
    /// Until its keys are first fetched, a token of the issuer is
    /// answered 503; keys fetched once serve on while a refresh
    /// fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
}

/// TargetRef is one object the policy applies to, or one rule of it, as
/// Gateway API's LocalPolicyTargetReferenceWithSectionName has it (GEP-713).
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AuthPolicyTargetRefs {
    /// Group is the target's API group, gateway.networking.k8s.io, or networking.k8s.io for an Ingress.
    #[serde(default)]
    pub group: String,
    /// Kind is the target's kind, Gateway, HTTPRoute, GRPCRoute or Ingress.
    #[serde(default)]
    pub kind: String,
    /// Name is the target's name.
    #[serde(default)]
    pub name: String,
    /// SectionName is one rule's name, of an HTTPRoute or GRPCRoute; left
    /// out, the whole object. A Gateway and an Ingress have none.
    #[serde(rename = "sectionName")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_name: Option<String>,
}

/// Status is what each controller reports of the policy, by ancestor, as Gateway
/// API's PolicyStatus has it (GEP-713): for EdgeRush, each DataPlane's Gateway its
/// targets reach, and an Ingress it targets.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct AuthPolicyStatus {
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
    pub ancestors: Vec<AuthPolicyStatusAncestors>,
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
pub struct AuthPolicyStatusAncestors {
    /// AncestorRef corresponds with a ParentRef in the spec that this
    /// PolicyAncestorStatus struct describes the status of.
    #[serde(rename = "ancestorRef")]
    #[serde(default)]
    pub ancestor_ref: AuthPolicyStatusAncestorsAncestorRef,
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
pub struct AuthPolicyStatusAncestorsAncestorRef {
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

/// The schema's default.
#[rustfmt::skip]
fn default_auth_policy_external_backend_ref_group() -> String {
    String::from("")
}

/// The schema's default.
#[rustfmt::skip]
fn default_auth_policy_external_backend_ref_kind() -> String {
    String::from("Service")
}

impl k8s_openapi::Resource for AuthPolicy {
    const API_VERSION: &'static str = "gateway.edgerush.dev/v1alpha1";
    const GROUP: &'static str = "gateway.edgerush.dev";
    const KIND: &'static str = "AuthPolicy";
    const VERSION: &'static str = "v1alpha1";
    const URL_PATH_SEGMENT: &'static str = "authpolicies";
    type Scope = k8s_openapi::NamespaceResourceScope;
}

impl k8s_openapi::ListableResource for AuthPolicy {
    const LIST_KIND: &'static str = "AuthPolicyList";
}

impl k8s_openapi::Metadata for AuthPolicy {
    type Ty = ObjectMeta;

    fn metadata(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn metadata_mut(&mut self) -> &mut ObjectMeta {
        &mut self.metadata
    }
}
