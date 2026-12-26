//! A data plane's tracing: a DataPlane's `tracing` ([05 §1](../../../docs/05-operator.md)),
//! its collector reached as a route's backend is.

use crate::backend_tls::Policies;
use crate::cluster::Indexed;
use crate::http_route::{Reference, service_backend};
use crate::protection::Unprotected;
use crate::{Calls, Plane};
use edgerush_config::{Fraction, Parents, Tracing, Upstream};
use serde::Deserialize;

/// How a data plane traces its requests, as its DataPlane states it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaneTracing {
    /// The Service that is the collector.
    pub collector: PlaneCollector,
    /// OpenTelemetry's `service.name`.
    pub service_name: String,
    /// The share of new traces sampled.
    pub sampling_rate: Fraction,
    /// What is made of a caller's word on whether its trace is sampled.
    pub parents: Parents,
}

/// The Service a data plane's spans are sent to, over gRPC.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaneCollector {
    /// The API group of what is named; empty for core.
    #[serde(default)]
    pub group: String,
    /// Its kind: only a Service is one.
    pub kind: String,
    /// Its name.
    pub name: String,
    /// Its namespace.
    pub namespace: String,
    /// The Service's port.
    pub port: Option<i32>,
    /// The DataPlane's own namespace: a collector in another is reached only where a
    /// ReferenceGrant there lets DataPlanes of this one.
    pub from: String,
}

/// The config's tracing `asked` for, and its collector's upstream with its name, found in
/// `cluster` as a GRPCRoute's backend is; or why the collector cannot be used.
pub(crate) fn traced(
    asked: &PlaneTracing,
    plane: &Plane,
    cluster: &Indexed<'_>,
    policies: &Policies<'_>,
    unprotected: &Unprotected,
) -> Result<(Tracing, (String, Upstream)), String> {
    let collector = &asked.collector;
    let reference = Reference {
        group: &collector.group,
        kind: &collector.kind,
        name: &collector.name,
        namespace: Some(&collector.namespace),
        port: collector.port,
    };
    let (name, upstream) = service_backend(
        &reference,
        ("gateway.edgerush.dev", "DataPlane", &collector.from),
        Calls::Grpc,
        plane,
        cluster,
        policies,
        unprotected,
    )
    .map_err(|problem| problem.why)?;
    let tracing = Tracing {
        collector: name.clone(),
        service_name: asked.service_name.clone(),
        sampling_rate: asked.sampling_rate,
        parents: asked.parents,
    };
    Ok((tracing, (name, upstream)))
}
