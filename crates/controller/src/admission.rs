//! The admission webhook ([04 §3](../../../docs/04-control-plane.md)): an `AdmissionReview`
//! the API server sends, read; the Ingress, or the policy of EdgeRush's own, it asks about,
//! judged; and the review answered. Pure: the listener that takes reviews is elsewhere.
//!
//! An Ingress is judged alone, translated with no other Ingress, Service or Secret, and
//! refused only where it does not translate into something the proxy accepts. A
//! RateLimitPolicy is judged alone likewise, with no other policy, no target and no
//! DataPlane, and refused only where its limits do not compile; an AuthPolicy alike, but
//! for what the platform's PlatformDefaults allows of the key sets fetched, and refused
//! only where an issuer of it cannot be served or may not be fetched from where it says; and
//! a RoutePolicy, an AccessPolicy, a TrafficPolicy or a Filter, where the data plane would
//! refuse a setting of it. So nothing is said of what hangs on other objects, and nothing
//! answered names one: anyone who can reach the webhook can send it a review, not only the
//! API server. For the same reason what is read is untrusted. A review that is not one is
//! an error, which the listener answers as a bad request; the API server, for its part,
//! then admits the object as it would through an outage. An error never repeats what it
//! was sent.

use edgerush_planes::access_policy::AccessPolicy;
use edgerush_planes::auth_policy::AuthPolicy;
use edgerush_planes::filter::Filter;
use edgerush_planes::rate_limit_policy::RateLimitPolicy;
use edgerush_planes::route_policy::RoutePolicy;
use edgerush_planes::traffic_policy::TrafficPolicy;
use edgerush_translate::key_fetch::KeyFetch;
use edgerush_translate::{
    Cluster, Plane, access_policy_refused_alone, auth_policy_refused_alone, filter_refused_alone,
    policy_refused_alone, route_policy_refused_alone, traffic_policy_refused_alone, translate,
};
use k8s_openapi::Resource;
use k8s_openapi::api::networking::v1::{Ingress, IngressClass};
use serde::Deserialize;
use serde_json::json;

/// The version of the review read and written: the one the API server sends a webhook
/// registered with `admissionReviewVersions: [v1]`.
const API_VERSION: &str = "admission.k8s.io/v1";
const KIND: &str = "AdmissionReview";

/// A review, as read.
#[derive(Debug, Clone, PartialEq)]
pub struct Review {
    /// The request's own id, which its answer carries.
    pub uid: String,
    /// What it asks about.
    pub asked: Asked,
}

/// What a review asks about.
#[derive(Debug, Clone, PartialEq)]
pub enum Asked {
    /// An Ingress, as it is to be made or changed to.
    Ingress(Box<Ingress>),
    /// A RateLimitPolicy, as it is to be made or changed to.
    RateLimitPolicy(Box<RateLimitPolicy>),
    /// An AuthPolicy, as it is to be made or changed to.
    AuthPolicy(Box<AuthPolicy>),
    /// A RoutePolicy, as it is to be made or changed to.
    RoutePolicy(Box<RoutePolicy>),
    /// An AccessPolicy, as it is to be made or changed to.
    AccessPolicy(Box<AccessPolicy>),
    /// A TrafficPolicy, as it is to be made or changed to.
    TrafficPolicy(Box<TrafficPolicy>),
    /// A Filter, as it is to be made or changed to.
    Filter(Box<Filter>),
    /// Anything else, or nothing (a deletion carries no object): not the webhook's to judge.
    Other,
}

/// Why a review could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReviewError {
    /// It is not JSON, or not a review's.
    #[error("not an AdmissionReview: malformed at line {line}, column {column}")]
    Malformed {
        /// Where, as serde_json counts.
        line: usize,
        /// Where on that line.
        column: usize,
    },
    /// It is a review of another version, or not a review.
    #[error("not an AdmissionReview of admission.k8s.io/v1")]
    Version,
    /// It is a review with nothing asked.
    #[error("an AdmissionReview with no request")]
    NoRequest,
}

impl From<serde_json::Error> for ReviewError {
    fn from(error: serde_json::Error) -> Self {
        Self::Malformed {
            line: error.line(),
            column: error.column(),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Received {
    api_version: String,
    kind: String,
    request: Option<Request>,
}

#[derive(Deserialize)]
struct Request {
    uid: String,
    kind: GroupVersionKind,
    object: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct GroupVersionKind {
    group: String,
    version: String,
    kind: String,
}

impl GroupVersionKind {
    /// Whether this is `R`'s group, version and kind.
    fn is<R: Resource>(&self) -> bool {
        self.group == R::GROUP && self.version == R::VERSION && self.kind == R::KIND
    }
}

/// The review `body` holds.
///
/// # Errors
///
/// If it is not an `admission.k8s.io/v1` review with a request, or the Ingress,
/// RateLimitPolicy, AuthPolicy, RoutePolicy, AccessPolicy, TrafficPolicy or Filter it asks
/// about is not one.
pub fn read(body: &[u8]) -> Result<Review, ReviewError> {
    let received: Received = serde_json::from_slice(body)?;
    if received.api_version != API_VERSION || received.kind != KIND {
        return Err(ReviewError::Version);
    }
    let request = received.request.ok_or(ReviewError::NoRequest)?;
    let asked = match request.object {
        Some(object) if request.kind.is::<Ingress>() => {
            Asked::Ingress(Box::new(serde_json::from_value(object)?))
        }
        Some(object) if request.kind.is::<RateLimitPolicy>() => {
            Asked::RateLimitPolicy(Box::new(serde_json::from_value(object)?))
        }
        Some(object) if request.kind.is::<AuthPolicy>() => {
            Asked::AuthPolicy(Box::new(serde_json::from_value(object)?))
        }
        Some(object) if request.kind.is::<RoutePolicy>() => {
            Asked::RoutePolicy(Box::new(serde_json::from_value(object)?))
        }
        Some(object) if request.kind.is::<AccessPolicy>() => {
            Asked::AccessPolicy(Box::new(serde_json::from_value(object)?))
        }
        Some(object) if request.kind.is::<TrafficPolicy>() => {
            Asked::TrafficPolicy(Box::new(serde_json::from_value(object)?))
        }
        Some(object) if request.kind.is::<Filter>() => {
            Asked::Filter(Box::new(serde_json::from_value(object)?))
        }
        _ => Asked::Other,
    };
    Ok(Review {
        uid: request.uid,
        asked,
    })
}

/// Why `ingress` is refused, if it is: of the class of the data plane `plane` describes,
/// as `classes` say, it does not translate into something the proxy accepts. Its Secrets
/// are taken as they will be there.
#[must_use]
pub fn judge(plane: &Plane, classes: &[IngressClass], ingress: &Ingress) -> Option<String> {
    let cluster = Cluster {
        ingress_classes: classes.to_vec(),
        ingresses: vec![ingress.clone()],
        services: Vec::new(),
        secrets: Vec::new(),
        secrets_assumed: true,
        ..Cluster::default()
    };
    // Alone, whatever is said of an Ingress is said of this one. What is said of an
    // IngressClass is that none is the data plane's, and what is said of the config as a
    // whole is of the data plane's own settings: neither is this Ingress's fault. Nor is the
    // Gateway there: Ingress is served on its own ports all the same.
    let problems: Vec<String> = translate(plane, &cluster)
        .report
        .iter()
        .filter(|finding| finding.object.kind == "Ingress")
        .map(|finding| finding.problem.to_string())
        .collect();
    (!problems.is_empty()).then(|| problems.join("; "))
}

/// Why `policy` is refused, if it is: alone, its limits do not compile. Whose data plane
/// it is for, and in what mode, is not asked: every data plane's would refuse it alike,
/// and whatever else hangs on its data plane is for its status to say.
#[must_use]
pub fn judge_policy(policy: &RateLimitPolicy) -> Option<String> {
    policy_refused_alone(&policy.spec).map(|problem| problem.to_string())
}

/// Why `policy` is refused, if it is: alone, it says both `jwt` and `anonymous`, or
/// neither, or an issuer of it cannot be served, as its key set is not one the data plane
/// takes or BoringSSL takes none of its keys, or may not be fetched from where it says, as
/// `platform`, what the platform's PlatformDefaults allows, has it. Its targets, and whose
/// they are, are for its status to say.
#[must_use]
pub fn judge_auth_policy(policy: &AuthPolicy, platform: &KeyFetch) -> Option<String> {
    auth_policy_refused_alone(&policy.spec, platform)
}

/// Why `policy` is refused, if it is: alone, a setting of it is one the data plane would
/// refuse. Its targets, and which policy holds each, are for its status to say.
#[must_use]
pub fn judge_route_policy(policy: &RoutePolicy) -> Option<String> {
    route_policy_refused_alone(&policy.spec)
}

/// Why `policy` is refused, if it is: alone, a setting of it is one the data plane would
/// refuse. Its targets, and which policy holds each, are for its status to say.
#[must_use]
pub fn judge_access_policy(policy: &AccessPolicy) -> Option<String> {
    access_policy_refused_alone(&policy.spec)
}

/// Why `policy` is refused, if it is: alone, a setting of it is one the data plane would
/// refuse. Its targets, and which policy holds each, are for its status to say.
#[must_use]
pub fn judge_traffic_policy(policy: &TrafficPolicy) -> Option<String> {
    traffic_policy_refused_alone(&policy.spec)
}

/// Why `filter` is refused, if it is: alone, its setting is one the data plane would refuse.
/// The rules that name it, and whether they can take it, are for their routes' status to say.
#[must_use]
pub fn judge_filter(filter: &Filter) -> Option<String> {
    filter_refused_alone(&filter.spec)
}

/// The answer to the review `uid`: admitted, or refused for the reason given.
#[must_use]
pub fn answer(uid: &str, refused: Option<&str>) -> Vec<u8> {
    let mut response = json!({ "uid": uid, "allowed": refused.is_none() });
    if let Some(refused) = refused {
        // Without a code, the API server says 403, Forbidden, as for any refusal.
        response["status"] = json!({ "message": refused });
    }
    json!({ "apiVersion": API_VERSION, "kind": KIND, "response": response })
        .to_string()
        .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use edgerush_translate::GatewayName;
    use proptest::prelude::*;
    use serde_json::Value;

    /// A review as the API server sends one, of an Ingress made.
    fn review_of(kind: Value, object: Value) -> Value {
        json!({
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "705ab4f5-6393-11e8-b7cc-42010a800002",
                "kind": kind,
                "resource": { "group": "networking.k8s.io", "version": "v1", "resource": "ingresses" },
                "requestKind": kind,
                "requestResource": { "group": "networking.k8s.io", "version": "v1", "resource": "ingresses" },
                "name": "web",
                "namespace": "shop",
                "operation": "CREATE",
                "userInfo": { "username": "admin", "uid": "014fbff9a07c", "groups": ["system:authenticated"] },
                "object": object,
                "oldObject": null,
                "dryRun": false,
                "options": { "apiVersion": "meta.k8s.io/v1", "kind": "CreateOptions" }
            }
        })
    }

    fn ingress_kind() -> Value {
        json!({ "group": "networking.k8s.io", "version": "v1", "kind": "Ingress" })
    }

    /// Ingress `web` in `shop`, of class `edge`: its `/` on `shop.example` to Service
    /// `shop`'s port 80, the host secured by Secret `shop-tls`.
    fn web() -> Value {
        json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "Ingress",
            "metadata": { "name": "web", "namespace": "shop" },
            "spec": {
                "ingressClassName": "edge",
                "tls": [{ "hosts": ["shop.example"], "secretName": "shop-tls" }],
                "rules": [{ "host": "shop.example", "http": { "paths": [{
                    "path": "/", "pathType": "Prefix",
                    "backend": { "service": { "name": "shop", "port": { "number": 80 } } }
                }] } }]
            }
        })
    }

    fn policy_kind() -> Value {
        json!({ "group": "gateway.edgerush.dev", "version": "v1alpha1", "kind": "RateLimitPolicy" })
    }

    /// RateLimitPolicy `checkout` in `shop`, on HTTPRoute `shop`'s rule `checkout`: a limit
    /// per client on its POSTs, `platform-per-ip` ignored.
    fn checkout() -> Value {
        json!({
            "apiVersion": "gateway.edgerush.dev/v1alpha1",
            "kind": "RateLimitPolicy",
            "metadata": { "name": "checkout", "namespace": "shop" },
            "spec": {
                "targetRefs": [{
                    "group": "gateway.networking.k8s.io", "kind": "HTTPRoute",
                    "name": "shop", "sectionName": "checkout"
                }],
                "limits": [{
                    "name": "shop-checkout-per-client", "key": "Client",
                    "match": { "methods": ["POST"] },
                    "model": { "bucket": { "rate": "10/s", "burst": 10 } }
                }],
                "ignore": ["platform-per-ip"]
            }
        })
    }

    fn bytes(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }

    #[test]
    fn a_rate_limit_policy_asked_about_is_read_with_the_requests_uid() {
        let review = read(&bytes(&review_of(policy_kind(), checkout()))).unwrap();
        assert_eq!(review.uid, "705ab4f5-6393-11e8-b7cc-42010a800002");
        let Asked::RateLimitPolicy(policy) = review.asked else {
            panic!("not read as a RateLimitPolicy: {:?}", review.asked);
        };
        assert_eq!(policy.metadata.name.as_deref(), Some("checkout"));
        assert_eq!(policy.metadata.namespace.as_deref(), Some("shop"));
        let limits = policy.spec.limits.unwrap();
        assert_eq!(limits[0].name, "shop-checkout-per-client");
        assert_eq!(policy.spec.ignore.unwrap(), ["platform-per-ip"]);
    }

    fn policy(change: impl FnOnce(&mut Value)) -> RateLimitPolicy {
        let mut policy = checkout();
        change(&mut policy);
        serde_json::from_value(policy).unwrap()
    }

    #[test]
    fn a_rate_limit_policy_whose_limits_compile_is_admitted_whatever_else_is_missing() {
        // Its route is not there, and the name it ignores is nowhere: alone, they never are.
        assert_eq!(judge_policy(&policy(|_| {})), None);
        // A window, which the asynchronous mode does not run: its data plane's mode is for
        // its status to say.
        let window = policy(|policy| {
            policy["spec"]["limits"][0]["model"] =
                json!({ "fixedWindow": { "limit": 100, "window": "1m" } });
        });
        assert_eq!(judge_policy(&window), None);
        // An ignore rule, adding no limit.
        let ignoring = policy(|policy| {
            policy["spec"].as_object_mut().unwrap().remove("limits");
        });
        assert_eq!(judge_policy(&ignoring), None);
    }

    /// Refused for what the CRD's schema, which the API server checks first, lets by.
    #[test]
    fn a_rate_limit_policy_whose_limits_do_not_compile_is_refused_with_why() {
        let long = policy(|policy| {
            policy["spec"]["limits"][0]["model"] =
                json!({ "fixedWindow": { "limit": 10, "window": "300000d" } });
        });
        let fast = policy(|policy| {
            policy["spec"]["limits"][0]["model"]["bucket"]["rate"] =
                json!("99999999999999999999999/s");
        });
        for (policy, why) in [
            (
                long,
                "the data plane would refuse it: limit `shop-checkout-per-client`: \
                 `model.fixed_window.window`: `300000d` is not a window: a whole number of at \
                 least 1 and `ms`, `s`, `m`, `h` or `d`, under 213,503 days",
            ),
            (
                fast,
                "the data plane would refuse it: limit `shop-checkout-per-client`: \
                 `model.bucket.rate`: `99999999999999999999999/s` is not a rate: a number of at \
                 least 1, `/`, and `s`, `min`, `h` or `d`",
            ),
        ] {
            assert_eq!(judge_policy(&policy).as_deref(), Some(why));
        }
    }

    fn auth_kind() -> Value {
        json!({ "group": "gateway.edgerush.dev", "version": "v1alpha1", "kind": "AuthPolicy" })
    }

    /// AuthPolicy `shop` in `shop`, on HTTPRoute `shop`: a token of an issuer whose key set
    /// is `keys`.
    fn shop_auth(keys: &str) -> Value {
        json!({
            "apiVersion": "gateway.edgerush.dev/v1alpha1",
            "kind": "AuthPolicy",
            "metadata": { "name": "shop", "namespace": "shop" },
            "spec": {
                "targetRefs": [{
                    "group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "shop"
                }],
                "jwt": { "issuers": [{
                    "issuer": "https://idp.example/", "jwks": { "inline": keys }
                }] }
            }
        })
    }

    /// A key set the data plane takes: one RSA key of 2048 bits.
    fn good_keys() -> String {
        format!(
            r#"{{"keys":[{{"kty":"RSA","n":"{}wQ","e":"AQAB"}}]}}"#,
            "wcHB".repeat(85)
        )
    }

    /// An AuthPolicy is read, and admitted where each of its issuers can be served, its
    /// target not looked for; refused, saying why, where one cannot.
    #[test]
    fn an_auth_policy_is_admitted_where_its_issuers_can_be_served() {
        let review = read(&bytes(&review_of(auth_kind(), shop_auth(&good_keys())))).unwrap();
        let Asked::AuthPolicy(policy) = review.asked else {
            panic!("not read as an AuthPolicy: {:?}", review.asked);
        };
        assert_eq!(policy.metadata.name.as_deref(), Some("shop"));
        assert_eq!(judge_auth_policy(&policy, &KeyFetch::default()), None);
        let private = good_keys().replace(r#""e":"AQAB""#, r#""e":"AQAB","d":"AQAB""#);
        let refused: AuthPolicy = serde_json::from_value(shop_auth(&private)).unwrap();
        assert_eq!(
            judge_auth_policy(&refused, &KeyFetch::default()).as_deref(),
            Some(
                "none of its issuers can be served (https://idp.example/: key 0 holds private \
                 material (d); a key set is public keys alone)"
            )
        );
    }

    /// A RoutePolicy is read, and admitted whatever of its targets is there; and refused,
    /// with why, where the data plane would refuse its setting.
    #[test]
    fn a_route_policy_is_refused_only_for_what_the_data_plane_would_refuse() {
        let kind = json!({ "group": "gateway.edgerush.dev", "version": "v1alpha1", "kind": "RoutePolicy" });
        let of = |compression: Value| {
            let policy = json!({
                "apiVersion": "gateway.edgerush.dev/v1alpha1",
                "kind": "RoutePolicy",
                "metadata": { "name": "shop", "namespace": "shop" },
                "spec": {
                    "targetRefs": [{
                        "group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "shop"
                    }],
                    "compression": compression
                }
            });
            let review = read(&bytes(&review_of(kind.clone(), policy))).unwrap();
            let Asked::RoutePolicy(policy) = review.asked else {
                panic!("not read as a RoutePolicy: {:?}", review.asked);
            };
            judge_route_policy(&policy)
        };
        assert_eq!(of(json!({ "contentTypes": ["text/html"] })), None);
        assert_eq!(
            of(json!({ "contentTypes": ["text/html", "text/html"] })).as_deref(),
            Some("compression content type `text/html` is listed twice")
        );
    }

    /// An AccessPolicy is read, and admitted whatever of its targets is there; and refused,
    /// with why, where the data plane would refuse a list of it.
    #[test]
    fn an_access_policy_is_refused_only_for_what_the_data_plane_would_refuse() {
        let kind = json!({ "group": "gateway.edgerush.dev", "version": "v1alpha1", "kind": "AccessPolicy" });
        let of = |allow: Value| {
            let policy = json!({
                "apiVersion": "gateway.edgerush.dev/v1alpha1",
                "kind": "AccessPolicy",
                "metadata": { "name": "office", "namespace": "shop" },
                "spec": {
                    "targetRefs": [{
                        "group": "gateway.networking.k8s.io", "kind": "TCPRoute", "name": "db"
                    }],
                    "allow": allow
                }
            });
            let review = read(&bytes(&review_of(kind.clone(), policy))).unwrap();
            let Asked::AccessPolicy(policy) = review.asked else {
                panic!("not read as an AccessPolicy: {:?}", review.asked);
            };
            judge_access_policy(&policy)
        };
        assert_eq!(of(json!(["203.0.113.0/24", "2001:db8::/32"])), None);
        assert_eq!(
            of(json!(["10.1.2.3/8"])).as_deref(),
            Some("allow: `10.1.2.3/8` has bits set past its prefix; the range is `10.0.0.0/8`")
        );
    }

    /// A TrafficPolicy is read, and admitted whatever of its targets is there; and refused,
    /// with why, where the data plane would refuse its setting.
    #[test]
    fn a_traffic_policy_is_refused_only_for_what_the_data_plane_would_refuse() {
        let kind = json!({ "group": "gateway.edgerush.dev", "version": "v1alpha1", "kind": "TrafficPolicy" });
        let of = |cookie: Value| {
            let policy = json!({
                "apiVersion": "gateway.edgerush.dev/v1alpha1",
                "kind": "TrafficPolicy",
                "metadata": { "name": "shop", "namespace": "shop" },
                "spec": {
                    "targetRefs": [{
                        "group": "", "kind": "Service", "name": "shop"
                    }],
                    "sessionPersistence": { "cookie": cookie }
                }
            });
            let review = read(&bytes(&review_of(kind.clone(), policy))).unwrap();
            let Asked::TrafficPolicy(policy) = review.asked else {
                panic!("not read as a TrafficPolicy: {:?}", review.asked);
            };
            judge_traffic_policy(&policy)
        };
        assert_eq!(of(json!({ "name": "cart" })), None);
        assert_eq!(
            of(json!({ "lifetimeType": "Permanent" })).as_deref(),
            Some("a Permanent cookie needs an absoluteTimeout")
        );
    }

    /// A Filter is read, and admitted whether a rule names it or not; and refused, with why,
    /// where the data plane would refuse its setting: a port no origin has, which its CRD's
    /// schema lets by.
    #[test]
    fn a_filter_is_refused_only_for_what_the_data_plane_would_refuse() {
        let kind =
            json!({ "group": "gateway.edgerush.dev", "version": "v1alpha1", "kind": "Filter" });
        let of = |spec: Value| {
            let filter = json!({
                "apiVersion": "gateway.edgerush.dev/v1alpha1",
                "kind": "Filter",
                "metadata": { "name": "app-origin", "namespace": "shop" },
                "spec": spec
            });
            let review = read(&bytes(&review_of(kind.clone(), filter))).unwrap();
            let Asked::Filter(filter) = review.asked else {
                panic!("not read as a Filter: {:?}", review.asked);
            };
            judge_filter(&filter)
        };
        assert_eq!(of(json!({ "grpcWeb": {} })), None);
        // In any case, and with its scheme's own port, as Gateway API has an origin.
        let origin = |origin: &str| of(json!({ "cors": { "allowOrigins": [origin] } }));
        assert_eq!(origin("https://App.example:443"), None);
        assert_eq!(
            origin("https://app.example:99999").as_deref(),
            Some(
                "states cors that the data plane would refuse: cors origin \
                 `https://app.example:99999`: `*`, or `http://` or `https://`, a host in lower \
                 case (a DNS name or an IPv4 address, one of those after `*.`, or `*`) and a \
                 port unless it is the scheme's own"
            )
        );
        assert_eq!(of(json!({})).as_deref(), Some("states no setting"));
        assert_eq!(
            of(json!({ "cors": {}, "grpcWeb": {} })).as_deref(),
            Some("states cors and grpcWeb, and a filter states one setting")
        );
    }

    /// An AuthPolicy asking an API key is read, and admitted without its Secret looked for,
    /// which the webhook never sees; refused, saying why, where its header is
    /// `Authorization`.
    #[test]
    fn an_auth_policy_asking_a_key_is_admitted_without_its_secret() {
        let asking = |header: &str| {
            let mut policy = shop_auth("");
            policy["spec"] = json!({
                "targetRefs": [{
                    "group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "shop"
                }],
                "apiKey": { "header": header, "secretRef": { "name": "not-there" } }
            });
            policy
        };
        let review = read(&bytes(&review_of(auth_kind(), asking("x-api-key")))).unwrap();
        let Asked::AuthPolicy(policy) = review.asked else {
            panic!("not read as an AuthPolicy: {:?}", review.asked);
        };
        assert_eq!(judge_auth_policy(&policy, &KeyFetch::default()), None);
        let refused: AuthPolicy = serde_json::from_value(asking("Authorization")).unwrap();
        assert_eq!(
            judge_auth_policy(&refused, &KeyFetch::default()).as_deref(),
            Some("its header Authorization is not a field name, or is Authorization")
        );
    }

    #[test]
    fn an_ingress_asked_about_is_read_with_the_requests_uid() {
        let review = read(&bytes(&review_of(ingress_kind(), web()))).unwrap();
        assert_eq!(review.uid, "705ab4f5-6393-11e8-b7cc-42010a800002");
        let Asked::Ingress(ingress) = review.asked else {
            panic!("not read as an Ingress: {:?}", review.asked);
        };
        assert_eq!(ingress.metadata.name.as_deref(), Some("web"));
        assert_eq!(ingress.metadata.namespace.as_deref(), Some("shop"));
        let rules = ingress.spec.unwrap().rules.unwrap();
        assert_eq!(rules[0].host.as_deref(), Some("shop.example"));
    }

    /// An Ingress that names Filters is admitted, whether they are there or not, as the
    /// webhook never sees them: its paths answer 500 until they are, and Events say so. One
    /// whose annotation holds a name no Filter can have, or more than a rule may, is refused.
    #[test]
    fn an_ingress_naming_filters_is_admitted_without_them() {
        let named = |filters: &str| {
            let mut ingress = web();
            ingress["metadata"]["annotations"] = json!({ "gateway.edgerush.dev/filters": filters });
            judge(&plane(), &ours(), &serde_json::from_value(ingress).unwrap())
        };
        assert_eq!(named("grpc-web, app-origin"), None);
        let sixteen = vec!["a"; 16].join(",");
        assert_eq!(named(&sixteen), None);
        assert_eq!(
            named(&format!("{sixteen},a")).as_deref(),
            Some("invalid: more than 16 names in the `gateway.edgerush.dev/filters` annotation")
        );
        for garbled in [
            "",
            "grpc-web,",
            "grpc_web",
            "a\nIngress shop/other: left out",
        ] {
            assert_eq!(
                named(garbled).as_deref(),
                Some(
                    "invalid: a name in the `gateway.edgerush.dev/filters` annotation that is \
                     empty, or that no Filter can have"
                ),
                "{garbled:?}"
            );
        }
    }

    #[test]
    fn another_kind_group_or_version_or_no_object_is_not_judged() {
        let service = json!({ "group": "", "version": "v1", "kind": "Service" });
        let beta = json!({ "group": "networking.k8s.io", "version": "v1beta1", "kind": "Ingress" });
        let class =
            json!({ "group": "networking.k8s.io", "version": "v1", "kind": "IngressClass" });
        let elsewhere = json!({ "group": "example.com", "version": "v1", "kind": "Ingress" });
        let policy_later =
            json!({ "group": "gateway.edgerush.dev", "version": "v1", "kind": "RateLimitPolicy" });
        let policy_elsewhere =
            json!({ "group": "kuadrant.io", "version": "v1alpha1", "kind": "RateLimitPolicy" });
        for (kind, object) in [
            (service, json!({ "metadata": { "name": "shop" } })),
            (beta, web()),
            (elsewhere, web()),
            (class, json!({ "metadata": { "name": "edgerush" } })),
            (policy_later, checkout()),
            (policy_elsewhere, checkout()),
            // A deletion's.
            (ingress_kind(), Value::Null),
            (policy_kind(), Value::Null),
        ] {
            let review = read(&bytes(&review_of(kind.clone(), object))).unwrap();
            assert_eq!(review.asked, Asked::Other, "{kind}");
            assert_eq!(review.uid, "705ab4f5-6393-11e8-b7cc-42010a800002");
        }
        // No object at all, rather than null.
        let mut review = review_of(ingress_kind(), web());
        review["request"].as_object_mut().unwrap().remove("object");
        assert_eq!(read(&bytes(&review)).unwrap().asked, Asked::Other);
    }

    #[test]
    fn what_is_not_a_v1_review_with_a_request_is_an_error_that_repeats_none_of_it() {
        let mut beta = review_of(ingress_kind(), web());
        beta["apiVersion"] = json!("admission.k8s.io/v1beta1");
        let mut other = review_of(ingress_kind(), web());
        other["kind"] = json!("TokenReview");
        let mut no_request = review_of(ingress_kind(), web());
        no_request.as_object_mut().unwrap().remove("request");
        let mut no_uid = review_of(ingress_kind(), web());
        no_uid["request"].as_object_mut().unwrap().remove("uid");
        let mut not_an_ingress = review_of(ingress_kind(), web());
        not_an_ingress["request"]["object"]["spec"]["rules"] = json!("secret-token-in-a-rule");
        let mut not_a_policy = review_of(policy_kind(), checkout());
        not_a_policy["request"]["object"]["spec"]["limits"] = json!("secret-token-in-a-limit");
        for (body, error) in [
            (b"secret-token".to_vec(), "malformed"),
            (b"{\"apiVersion\": \"secret-token\"".to_vec(), "malformed"),
            (bytes(&beta), "admission.k8s.io/v1"),
            (bytes(&other), "admission.k8s.io/v1"),
            (bytes(&no_request), "no request"),
            (bytes(&no_uid), "malformed"),
            (bytes(&not_an_ingress), "malformed"),
            (bytes(&not_a_policy), "malformed"),
        ] {
            let told = read(&body).unwrap_err().to_string();
            assert!(told.contains(error), "{told}");
            assert!(!told.contains("secret-token"), "{told}");
        }
    }

    /// The data plane: class `edge`, of no Gateway, so plain HTTP and HTTPS.
    fn plane() -> Plane {
        serde_saphyr::from_str(
            r#"
ingress_class: edge
cluster_domain: cluster.local
ingress_hosts_fall_through: false
ingress_https_redirect: true
ingress_https_redirect_max_age: 30
"#,
        )
        .unwrap()
    }

    /// IngressClass `name`, of `controller`, the cluster's default or not.
    fn class(name: &str, controller: &str, default: bool) -> IngressClass {
        serde_json::from_value(json!({
            "metadata": {
                "name": name,
                "annotations": { "ingressclass.kubernetes.io/is-default-class": default.to_string() }
            },
            "spec": { "controller": controller }
        }))
        .unwrap()
    }

    fn ours() -> Vec<IngressClass> {
        vec![class("edge", "edgerush.dev/ingress-controller", false)]
    }

    fn ingress(change: impl FnOnce(&mut Value)) -> Ingress {
        let mut ingress = web();
        change(&mut ingress);
        serde_json::from_value(ingress).unwrap()
    }

    #[test]
    fn an_ingress_of_the_class_that_translates_is_admitted_whatever_else_is_missing() {
        // Its Service and its Secret are not there: alone, they never are.
        assert_eq!(judge(&plane(), &ours(), &ingress(|_| {})), None);
        // A path it has twice, the second never taking a request: shadowed, not refused.
        let twice = ingress(|ingress| {
            let path = ingress["spec"]["rules"][0]["http"]["paths"][0].clone();
            ingress["spec"]["rules"][0]["http"]["paths"] = json!([path.clone(), path]);
        });
        assert_eq!(judge(&plane(), &ours(), &twice), None);
    }

    #[test]
    fn an_ingress_is_judged_whatever_its_data_planes_gateway_says() {
        // Alone, the Gateway the data plane is is not there either.
        let of_a_gateway = Plane {
            gateway: Some(GatewayName {
                namespace: "edge".to_owned(),
                name: "web".to_owned(),
            }),
            ..plane()
        };
        assert_eq!(judge(&of_a_gateway, &ours(), &ingress(|_| {})), None);
        let climbing = ingress(|ingress| {
            ingress["spec"]["rules"][0]["http"]["paths"][0]["path"] = json!("/a/../admin");
        });
        assert!(judge(&plane(), &ours(), &climbing).is_some());
        assert_eq!(
            judge(&of_a_gateway, &ours(), &climbing),
            judge(&plane(), &ours(), &climbing)
        );
    }

    #[test]
    fn an_ingress_of_the_class_that_does_not_translate_is_refused_with_why() {
        let annotated = ingress(|ingress| {
            ingress["metadata"]["annotations"] =
                json!({ "nginx.ingress.kubernetes.io/rewrite-target": "/" });
        });
        let climbing = ingress(|ingress| {
            ingress["spec"]["rules"][0]["http"]["paths"][0]["path"] = json!("/a/../admin");
        });
        let address = ingress(|ingress| {
            ingress["spec"]["rules"][0]["host"] = json!("192.0.2.1");
            ingress["spec"]["tls"] = json!([]);
        });
        let by_annotation = ingress(|ingress| {
            ingress["spec"]
                .as_object_mut()
                .unwrap()
                .remove("ingressClassName");
            ingress["metadata"]["annotations"] = json!({ "kubernetes.io/ingress.class": "edge" });
        });
        for (ingress, why) in [
            (annotated, "not supported yet: annotations"),
            (
                climbing,
                "the data plane would refuse it: route `ingress/shop/web/shop.example`, rules[0], \
                 matches[0]: path: path contains a `.` or `..` segment",
            ),
            (address, "invalid: a host that is an IP address"),
            (
                by_annotation,
                "not supported yet: the `kubernetes.io/ingress.class` annotation",
            ),
        ] {
            assert_eq!(judge(&plane(), &ours(), &ingress).as_deref(), Some(why));
        }
    }

    #[test]
    fn an_ingress_not_of_the_class_is_admitted_however_it_is() {
        let bad = |class: Option<&str>| {
            ingress(|ingress| {
                ingress["metadata"]["annotations"] = json!({ "x": "y" });
                match class {
                    Some(class) => ingress["spec"]["ingressClassName"] = json!(class),
                    None => {
                        ingress["spec"]
                            .as_object_mut()
                            .unwrap()
                            .remove("ingressClassName");
                    }
                }
            })
        };
        let theirs = class("nginx", "k8s.io/ingress-nginx", true);
        let both = vec![ours()[0].clone(), theirs.clone()];
        // Of another class.
        assert_eq!(judge(&plane(), &both, &bad(Some("nginx"))), None);
        // Of none, where the default class is another's.
        assert_eq!(judge(&plane(), &both, &bad(None)), None);
        // Of the class, where it is not there or is another controller's: nothing is ours.
        assert_eq!(judge(&plane(), &[theirs], &bad(Some("edge"))), None);
        let taken = vec![class("edge", "k8s.io/ingress-nginx", false)];
        assert_eq!(judge(&plane(), &taken, &bad(Some("edge"))), None);
        // Of none, where the default class is ours, among others: judged.
        let default = vec![
            class("nginx", "k8s.io/ingress-nginx", false),
            class("edge", "edgerush.dev/ingress-controller", true),
        ];
        assert_eq!(
            judge(&plane(), &default, &bad(None)).as_deref(),
            Some("not supported yet: annotations")
        );
    }

    #[test]
    fn an_answer_admits_or_refuses_with_why_and_the_reviews_uid() {
        let admitted: Value = serde_json::from_slice(&answer("u-1", None)).unwrap();
        assert_eq!(
            admitted,
            json!({
                "apiVersion": "admission.k8s.io/v1",
                "kind": "AdmissionReview",
                "response": { "uid": "u-1", "allowed": true }
            })
        );
        let refused = answer("u-2", Some("not supported yet: annotations"));
        let refused: Value = serde_json::from_slice(&refused).unwrap();
        assert_eq!(
            refused,
            json!({
                "apiVersion": "admission.k8s.io/v1",
                "kind": "AdmissionReview",
                "response": {
                    "uid": "u-2",
                    "allowed": false,
                    "status": { "message": "not supported yet: annotations" }
                }
            })
        );
    }

    proptest! {
        /// Whatever a uid or a reason holds, quotes, escapes and control characters among
        /// it, the answer carries it as it is.
        #[test]
        fn an_answer_carries_what_it_is_given_as_it_is(
            uid in any::<String>(),
            refused in proptest::option::of(any::<String>()),
        ) {
            let sent: Value = serde_json::from_slice(&answer(&uid, refused.as_deref())).unwrap();
            let response = &sent["response"];
            prop_assert_eq!(&response["uid"], &json!(uid));
            prop_assert_eq!(&response["allowed"], &json!(refused.is_none()));
            prop_assert_eq!(response["status"]["message"].as_str(), refused.as_deref());
        }

        /// A review's uid is read as it was sent, whatever it holds.
        #[test]
        fn a_reviews_uid_is_read_as_it_was_sent(uid in any::<String>()) {
            let mut review = review_of(ingress_kind(), web());
            review["request"]["uid"] = json!(uid);
            prop_assert_eq!(read(&bytes(&review)).unwrap().uid, uid);
        }
    }
}
