//! `Filter`, `gateway.edgerush.dev/v1alpha1`. Written by `edgerush-crdgen` from
//! `install/gateway.edgerush.dev_filters.yaml`: not to be edited (the crate's docs say how it is written again).

use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use serde::{Deserialize, Serialize};

/// Filter is something done to a rule's requests and their answers that Gateway API
/// has no filter for. A rule of an HTTPRoute or a GRPCRoute of its namespace asks for
/// it by naming it, in a filter of type ExtensionRef, whose group is
/// gateway.edgerush.dev and whose kind is Filter; it does nothing until one does. It
/// holds one setting, and a rule names as many Filters as it needs, in any order, no
/// two of the same setting. A rule naming one that is not there answers every request
/// with an error until it is, and its route says so.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
pub struct Filter {
    /// The object's metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec is what the filter does, exactly one setting.
    #[serde(default)]
    pub spec: FilterSpec,
}

/// Spec is what the filter does, exactly one setting.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct FilterSpec {
    /// GRPCWeb bridges browsers' grpc-web calls: each is turned into native gRPC
    /// for the rule's backends, and its answer back into grpc-web; other requests
    /// go on as they came. An empty object. The rule's backends, and its mirrors',
    /// must be spoken to in HTTP/2, as a GRPCRoute's are; an HTTPRoute's are where
    /// their Service's port has the appProtocol kubernetes.io/h2c, and one that is
    /// not answers 500. A page of another origin needs CORS on the rule too,
    /// allowing the headers content-type, x-grpc-web, x-user-agent and
    /// grpc-timeout, and exposing grpc-status and grpc-message.
    #[serde(rename = "grpcWeb")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_web: Option<FilterGrpcWeb>,
}

/// GRPCWeb bridges browsers' grpc-web calls: each is turned into native gRPC
/// for the rule's backends, and its answer back into grpc-web; other requests
/// go on as they came. An empty object. The rule's backends, and its mirrors',
/// must be spoken to in HTTP/2, as a GRPCRoute's are; an HTTPRoute's are where
/// their Service's port has the appProtocol kubernetes.io/h2c, and one that is
/// not answers 500. A page of another origin needs CORS on the rule too,
/// allowing the headers content-type, x-grpc-web, x-user-agent and
/// grpc-timeout, and exposing grpc-status and grpc-message.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct FilterGrpcWeb {}

impl k8s_openapi::Resource for Filter {
    const API_VERSION: &'static str = "gateway.edgerush.dev/v1alpha1";
    const GROUP: &'static str = "gateway.edgerush.dev";
    const KIND: &'static str = "Filter";
    const VERSION: &'static str = "v1alpha1";
    const URL_PATH_SEGMENT: &'static str = "filters";
    type Scope = k8s_openapi::NamespaceResourceScope;
}

impl k8s_openapi::ListableResource for Filter {
    const LIST_KIND: &'static str = "FilterList";
}

impl k8s_openapi::Metadata for Filter {
    type Ty = ObjectMeta;

    fn metadata(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn metadata_mut(&mut self) -> &mut ObjectMeta {
        &mut self.metadata
    }
}
