//! EdgeRush's own kinds, `ControlPlane` and `DataPlane`, `gateway.edgerush.dev/v1alpha1`
//! ([05 §1](../../../docs/05-operator.md)), the platform's `PlatformDefaults`
//! ([05 §4](../../../docs/05-operator.md)), the policies `RateLimitPolicy`, `AuthPolicy`,
//! `RoutePolicy`, `AccessPolicy` and `TrafficPolicy`, and the `Filter` a route's rule names ([04
//! §4](../../../docs/04-control-plane.md)), and what the install ships beside them.
//!
//! `install/` holds what is applied as the operator is installed: the nine CRDs; the five
//! ClusterRoles the operator binds alongside per-DataPlane name grants (05 §2); the
//! admission policies, that refuse `externalIPs` on a Service a control plane writes, any
//! Service or Secret it writes beyond its own namespace that is not its own, a
//! generated DataPlane written by anyone but the operator, a DataPlane whose key cap
//! its memory limit cannot hold, and pods' resources requesting more than their limit;
//! and the operator itself, its rights and its Deployment. The
//! CRDs are written by hand, and the types here are written from them by `edgerush-crdgen`,
//! as Gateway API's are ([02 §7](../../../docs/02-architecture.md)); the DataPlane's
//! `spec.gateway` holds the Gateway's own fields, copied from Gateway API's CRD, and a
//! RateLimitPolicy's limits are the DataPlane's own, and every policy's status
//! Gateway API's PolicyStatus, copied likewise. The modules are written, never edited, with
//! `EDGERUSH_WRITE_TYPES=1 cargo test -p edgerush-planes --test generated`, which otherwise
//! fails when they, or the copies, are not what the CRDs make.
//!
//! A resource that cannot be served is refused as it is applied, by its CRD's schema and
//! CEL rules (05 §1): the types read what the API server admitted.
//!
//! [`objects`] is what the operator makes for each resource, and [`gateway_first`] the
//! DataPlane it generates for a Gateway written alone: pure functions, no I/O.
//! [`credentials`] is how a Secret an AuthPolicy names is labelled and laid out.

// The CRDs' own prose continues list items without indenting them.
#[allow(clippy::doc_lazy_continuation)]
pub mod access_policy;
pub mod admission;
#[allow(clippy::doc_lazy_continuation)]
pub mod auth_policy;
#[allow(clippy::doc_lazy_continuation)]
pub mod control_plane;
pub mod credentials;
#[allow(clippy::doc_lazy_continuation)]
pub mod data_plane;
#[allow(clippy::doc_lazy_continuation)]
pub mod filter;
pub mod gateway_first;
pub mod objects;
#[allow(clippy::doc_lazy_continuation)]
pub mod platform_defaults;
#[allow(clippy::doc_lazy_continuation)]
pub mod rate_limit_policy;
#[allow(clippy::doc_lazy_continuation)]
pub mod route_policy;
#[allow(clippy::doc_lazy_continuation)]
pub mod traffic_policy;
mod workers;

pub use workers::{memory_limit, workers};
