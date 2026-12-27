#![allow(
    clippy::unwrap_used,
    reason = "tests: an object that cannot be read is a broken test"
)]

use super::*;
use crate::data_plane::{Own, settings};
use edgerush_planes::data_plane::DataPlane;

/// An EndpointSlice of namespace `edge` of Service `service` (none: unlabelled) holding
/// `endpoints`, YAML each.
fn slice(name: &str, service: Option<&str>, endpoints: &[&str]) -> EndpointSlice {
    slice_in("edge", name, service, endpoints)
}

/// [`slice`], of namespace `namespace`.
fn slice_in(
    namespace: &str,
    name: &str,
    service: Option<&str>,
    endpoints: &[&str],
) -> EndpointSlice {
    let labels = service.map_or_else(String::new, |service| {
        format!(", labels: {{ kubernetes.io/service-name: {service} }}")
    });
    serde_saphyr::from_str(&format!(
        "metadata: {{ name: {name}, namespace: {namespace}{labels} }}\naddressType: IPv4\nendpoints: [{}]\n",
        endpoints.join(", ")
    ))
    .unwrap()
}

/// Service `name` of namespace `namespace`, its spec and its status YAML.
fn service_in(namespace: &str, name: &str, spec: &str, status: &str) -> Service {
    serde_saphyr::from_str(&format!(
        "metadata: {{ name: {name}, namespace: {namespace} }}\nspec: {spec}\nstatus: {status}\n"
    ))
    .unwrap()
}

fn named(names: &[&str]) -> BTreeSet<Named> {
    names
        .iter()
        .map(|&name| ("edge".to_owned(), name.to_owned()))
        .collect()
}

fn ips(addresses: &[&str]) -> Arc<[IpAddr]> {
    addresses.iter().map(|a| a.parse().unwrap()).collect()
}

/// A ServiceList of `items`, as the API server answers a list.
fn services_list(items: &[Service]) -> String {
    serde_json::json!({
        "apiVersion": "v1",
        "kind": "ServiceList",
        "metadata": { "resourceVersion": "5" },
        "items": items,
    })
    .to_string()
}

const OURS: [&str; 2] = ["edgerush-controller-edge", "edgerush-proxy-web"];

#[test]
fn every_endpoint_of_both_services_is_the_gateways_ready_or_not() {
    let slices = [
        slice(
            "edgerush-controller-edge-a1",
            Some("edgerush-controller-edge"),
            &[
                "{ addresses: [10.0.0.2], conditions: { ready: true } }",
                "{ addresses: [10.0.0.3], conditions: { ready: false } }",
            ],
        ),
        slice(
            "edgerush-proxy-web-b2",
            Some("edgerush-proxy-web"),
            &[
                "{ addresses: [10.0.1.2], conditions: { ready: false, serving: true, terminating: true } }",
                "{ addresses: [10.0.1.3] }",
            ],
        ),
    ];
    assert_eq!(
        addresses(&slices, &[], &named(&OURS)),
        ips(&["10.0.0.2", "10.0.0.3", "10.0.1.2", "10.0.1.3"])
    );
}

#[test]
fn another_services_endpoints_and_an_unlabelled_slice_are_not_the_gateways() {
    let slices = [
        slice(
            "web-c3",
            Some("web"),
            &["{ addresses: [10.0.2.2], conditions: { ready: true } }"],
        ),
        slice("loose", None, &["{ addresses: [10.0.2.3] }"]),
        slice(
            "edgerush-proxy-web-b2",
            Some("edgerush-proxy-web"),
            &["{ addresses: [10.0.1.2] }"],
        ),
    ];
    assert_eq!(addresses(&slices, &[], &named(&OURS)), ips(&["10.0.1.2"]));
}

/// A Service of a data plane's name in another namespace is not its: only the one of its
/// DataPlane's namespace is.
#[test]
fn a_service_of_the_same_name_in_another_namespace_is_not_the_gateways() {
    let slices = [
        slice_in(
            "blog",
            "edgerush-proxy-web-b2",
            Some("edgerush-proxy-web"),
            &["{ addresses: [10.0.3.2] }"],
        ),
        slice(
            "edgerush-proxy-web-b2",
            Some("edgerush-proxy-web"),
            &["{ addresses: [10.0.1.2] }"],
        ),
    ];
    assert_eq!(addresses(&slices, &[], &named(&OURS)), ips(&["10.0.1.2"]));
}

#[test]
fn an_address_in_several_slices_is_said_once_and_in_order() {
    let slices = [
        slice(
            "edgerush-proxy-web-b2",
            Some("edgerush-proxy-web"),
            &["{ addresses: [10.0.1.9] }", "{ addresses: [10.0.1.2] }"],
        ),
        slice(
            "edgerush-proxy-web-b3",
            Some("edgerush-proxy-web"),
            &["{ addresses: [10.0.1.2] }"],
        ),
        slice(
            "edgerush-proxy-web-v6",
            Some("edgerush-proxy-web"),
            &["{ addresses: [\"fd00::2\"] }"],
        ),
    ];
    assert_eq!(
        addresses(&slices, &[], &named(&OURS)),
        ips(&["10.0.1.2", "10.0.1.9", "fd00::2"])
    );
}

#[test]
fn a_slice_with_no_endpoints_gives_none() {
    let slices = [slice(
        "edgerush-controller-edge-a1",
        Some("edgerush-controller-edge"),
        &[],
    )];
    assert!(addresses(&slices, &[], &named(&OURS)).is_empty());
}

/// The addresses that lead to the gateway's Services' pods are the gateway's too, as
/// kube-proxy carries them there: each cluster IP, of either family, each external IP and
/// each address of its load balancer. A headless Service has none, a load balancer named by
/// host none, and another Service's, or one of the same name in another namespace, are not
/// the gateway's (03 §6).
#[test]
fn the_addresses_that_lead_to_the_gateways_services_are_the_gateways() {
    let slices = [slice(
        "edgerush-proxy-web-b2",
        Some("edgerush-proxy-web"),
        &["{ addresses: [10.0.1.2] }"],
    )];
    let listed = [
        service_in(
            "edge",
            "edgerush-controller-edge",
            "{ clusterIP: 10.96.0.10, clusterIPs: [10.96.0.10, \"fd00:96::10\"] }",
            "{}",
        ),
        service_in(
            "edge",
            "edgerush-proxy-web",
            "{ type: LoadBalancer, clusterIP: 10.96.1.1, externalIPs: [192.0.2.7] }",
            "{ loadBalancer: { ingress: [{ ip: 203.0.113.5 }, { hostname: lb.example }] } }",
        ),
        service_in(
            "edge",
            "edgerush-ratelimit-edge-peers",
            "{ clusterIP: \"None\", clusterIPs: [\"None\"] }",
            "{}",
        ),
        service_in("edge", "web", "{ clusterIP: 10.96.2.2 }", "{}"),
        service_in(
            "blog",
            "edgerush-proxy-web",
            "{ clusterIP: 10.96.3.3 }",
            "{}",
        ),
    ];
    let mut ours = named(&OURS);
    ours.extend(named(&["edgerush-ratelimit-edge-peers"]));
    assert_eq!(
        addresses(&slices, &listed, &ours),
        ips(&[
            "10.0.1.2",
            "10.96.0.10",
            "10.96.1.1",
            "192.0.2.7",
            "203.0.113.5",
            "fd00:96::10"
        ])
    );
}

/// DataPlane `name` of ControlPlane `edge`.
fn data_plane(name: &str) -> DataPlane {
    serde_saphyr::from_str(&format!(
        "metadata: {{ name: {name}, namespace: edge, generation: 1, uid: u-{name} }}\nspec:\n  controlPlaneRef: {{ name: edge }}\n  ingress: {{ httpPort: 80, httpsPort: 443 }}\n",
    ))
    .unwrap()
}

fn own() -> Own {
    Own {
        control_plane: "edge".to_owned(),
        namespace: "edge".to_owned(),
        cluster_domain: "cluster.local".to_owned(),
        system_authorities: Vec::new(),
        sharing: None,
    }
}

/// The Services of ControlPlane `edge` itself: its controller's and its rate-limiting
/// service's two, whether it declares the service or not.
const OF_THE_CONTROL_PLANE: [&str; 3] = [
    "edgerush-controller-edge",
    "edgerush-ratelimit-edge",
    "edgerush-ratelimit-edge-peers",
];

/// The control plane's Service, its rate-limiting service's, and every data plane's it
/// serves: each data plane refuses the others' pods as its own (03 §6).
#[test]
fn the_services_are_the_control_planes_and_every_data_planes() {
    assert_eq!(
        services("edge", "edge", &Planes::new()),
        named(&OF_THE_CONTROL_PLANE)
    );
    let web = Planes::from([(
        "DataPlane edge/web".to_owned(),
        settings_of(&data_plane("web"), &own()),
    )]);
    let mut with_web = named(&OF_THE_CONTROL_PLANE);
    with_web.extend(named(&["edgerush-proxy-web"]));
    assert_eq!(services("edge", "edge", &web), with_web);
    let mut both = web;
    both.insert(
        "DataPlane edge/api".to_owned(),
        settings_of(&data_plane("api"), &own()),
    );
    let mut with_both = with_web;
    with_both.extend(named(&["edgerush-proxy-api"]));
    assert_eq!(services("edge", "edge", &both), with_both);
}

/// The rate-limiting service's pods are the gateway's, ready or not, through either of its
/// Services: the headless one, which lists them all, and the one data planes first ask.
/// Services of the same names in another namespace are not its.
#[test]
fn the_rate_limiting_services_pods_are_the_gateways_ready_or_not() {
    let slices = [
        slice(
            "edgerush-ratelimit-edge-peers-e5",
            Some("edgerush-ratelimit-edge-peers"),
            &[
                "{ addresses: [10.0.5.2], conditions: { ready: true } }",
                "{ addresses: [10.0.5.3], conditions: { ready: false } }",
            ],
        ),
        slice(
            "edgerush-ratelimit-edge-f6",
            Some("edgerush-ratelimit-edge"),
            &["{ addresses: [10.0.5.4], conditions: { ready: true } }"],
        ),
        slice_in(
            "shop",
            "edgerush-ratelimit-edge-peers-g7",
            Some("edgerush-ratelimit-edge-peers"),
            &["{ addresses: [10.0.6.2] }"],
        ),
    ];
    assert_eq!(
        addresses(&slices, &[], &services("edge", "edge", &Planes::new())),
        ips(&["10.0.5.2", "10.0.5.3", "10.0.5.4"])
    );
}

/// A DataPlane generated for Gateway `web` of namespace `shop` (05 §3), of ControlPlane
/// `edge` of namespace `edge`.
fn generated() -> DataPlane {
    serde_saphyr::from_str(
        "metadata: { name: web-edge, namespace: shop, generation: 1, uid: u-web-edge }\nspec:\n  controlPlaneRef: { name: edge, namespace: edge }\n  gatewayRef: { name: web }\n",
    )
    .unwrap()
}

/// A generated DataPlane's Service is of its own namespace, the Gateway's.
#[test]
fn a_generated_data_planes_service_is_of_its_gateways_namespace() {
    let planes = Planes::from([(
        "DataPlane shop/web-edge".to_owned(),
        settings_of(&generated(), &own()),
    )]);
    let mut want = named(&OF_THE_CONTROL_PLANE);
    want.insert(("shop".to_owned(), "edgerush-proxy-web-edge".to_owned()));
    assert_eq!(services("edge", "edge", &planes), want);
}

/// The follow: the control plane's pods and its rate-limiting service's once its namespace
/// is listed, and the data plane's
/// too once the settings name its Service, with no restart; a generated one's in its own
/// namespace, followed once it is named. Each Service's own address comes with its pods'.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_data_planes_service_named_later_is_followed_with_no_restart() {
    use edgerush_kubernetes::Timing;
    use edgerush_kubernetes::testing::{Answer, Fake, answer, token};
    use std::time::Duration;

    let slices = serde_json::json!({
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSliceList",
        "metadata": { "resourceVersion": "5" },
        "items": [
            slice("edgerush-controller-edge-a1", Some("edgerush-controller-edge"), &["{ addresses: [10.0.0.2], targetRef: { kind: Pod, name: controller-a } }"]),
            slice("edgerush-proxy-web-b2", Some("edgerush-proxy-web"), &["{ addresses: [10.0.1.2] }"]),
            slice("edgerush-ratelimit-edge-peers-e5", Some("edgerush-ratelimit-edge-peers"), &["{ addresses: [10.0.5.2], conditions: { ready: false } }"]),
        ],
    })
    .to_string();
    let shop = serde_json::json!({
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSliceList",
        "metadata": { "resourceVersion": "5" },
        "items": [
            slice_in("shop", "edgerush-proxy-web-edge-c3", Some("edgerush-proxy-web-edge"), &["{ addresses: [10.0.4.2] }"]),
            slice_in("shop", "edgerush-proxy-web-d4", Some("edgerush-proxy-web"), &["{ addresses: [10.0.4.3] }"]),
        ],
    })
    .to_string();
    let edge_services = services_list(&[
        service_in(
            "edge",
            "edgerush-controller-edge",
            "{ clusterIP: 10.96.0.10 }",
            "{}",
        ),
        service_in(
            "edge",
            "edgerush-proxy-web",
            "{ clusterIP: 10.96.1.1 }",
            "{}",
        ),
    ]);
    let shop_services = services_list(&[service_in(
        "shop",
        "edgerush-proxy-web-edge",
        "{ clusterIP: 10.96.4.2 }",
        "{}",
    )]);
    let fake = Fake::start(&["127.0.0.1"], move |path| {
        if path.contains("watch=true") {
            return Answer {
                status: 200,
                chunks: vec![bytes::Bytes::from_static(b"\n")],
                pause: Duration::from_secs(60),
            };
        }
        if path.starts_with("/apis/discovery.k8s.io/v1/namespaces/edge/endpointslices?") {
            answer(200, &slices)
        } else if path.starts_with("/apis/discovery.k8s.io/v1/namespaces/shop/endpointslices?") {
            answer(200, &shop)
        } else if path.starts_with("/api/v1/namespaces/edge/services?") {
            answer(200, &edge_services)
        } else if path.starts_with("/api/v1/namespaces/shop/services?") {
            answer(200, &shop_services)
        } else {
            answer(500, "")
        }
    })
    .await;
    let api = fake.client(&token("controller-own-pods", "secret"), Timing::default());
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (settings, planes) = watch::channel(Planes::new());
            let (out, found) = watch::channel::<Option<Arc<[IpAddr]>>>(None);
            let (replicas_out, mut replicas_found) = watch::channel::<Option<Arc<[Replica]>>>(None);
            let _following = tokio::task::spawn_local(follow_own_pods(
                api,
                "edge".to_owned(),
                "edge".to_owned(),
                planes,
                None,
                out,
                Some(replicas_out),
                |_| {},
            ));
            let replicas = tokio::time::timeout(
                Duration::from_secs(5),
                replicas_found.wait_for(Option::is_some),
            )
            .await
            .expect("no replica found")
            .unwrap()
            .clone();
            assert_eq!(
                replicas.as_deref(),
                Some(
                    &[Replica {
                        pod: "controller-a".to_owned(),
                        address: "10.0.0.2".parse().unwrap(),
                        ready: true,
                    }][..]
                )
            );
            let until = |found: &watch::Receiver<Option<Arc<[IpAddr]>>>, want: Arc<[IpAddr]>| {
                let mut found = found.clone();
                async move {
                    tokio::time::timeout(
                        Duration::from_secs(5),
                        found.wait_for(|now| now.as_ref() == Some(&want)),
                    )
                    .await
                    .is_ok()
                }
            };
            assert!(
                until(&found, ips(&["10.0.0.2", "10.0.5.2", "10.96.0.10"])).await,
                "{:?}",
                *found.borrow()
            );
            settings.send_replace(Planes::from([(
                "DataPlane edge/web".to_owned(),
                settings_of(&data_plane("web"), &own()),
            )]));
            assert!(
                until(
                    &found,
                    ips(&[
                        "10.0.0.2",
                        "10.0.1.2",
                        "10.0.5.2",
                        "10.96.0.10",
                        "10.96.1.1"
                    ])
                )
                .await,
                "{:?}",
                *found.borrow()
            );
            settings.send_modify(|planes| {
                planes.insert(
                    "DataPlane shop/web-edge".to_owned(),
                    settings_of(&generated(), &own()),
                );
            });
            assert!(
                until(
                    &found,
                    ips(&[
                        "10.0.0.2",
                        "10.0.1.2",
                        "10.0.4.2",
                        "10.0.5.2",
                        "10.96.0.10",
                        "10.96.1.1",
                        "10.96.4.2"
                    ])
                )
                .await,
                "{:?}",
                *found.borrow()
            );
        })
        .await;
}

/// While a namespace first followed cannot be listed, nothing is published: the addresses
/// stay unknown, not none, however long it takes (03 §6).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_published_until_the_namespaces_are_listed() {
    use edgerush_kubernetes::Timing;
    use edgerush_kubernetes::testing::{Fake, answer, token};
    use std::time::Duration;

    let fake = Fake::start(&["127.0.0.1"], |_path| answer(500, "")).await;
    let api = fake.client(
        &token("controller-own-pods-unlisted", "secret"),
        Timing::default(),
    );
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_settings, planes) = watch::channel(Planes::new());
            let (out, mut found) = watch::channel::<Option<Arc<[IpAddr]>>>(None);
            let (said, mut saying) = tokio::sync::mpsc::unbounded_channel();
            let _following = tokio::task::spawn_local(follow_own_pods(
                api,
                "edge".to_owned(),
                "edge".to_owned(),
                planes,
                None,
                out,
                None,
                move |line| {
                    let _ = said.send(line.to_owned());
                },
            ));
            // Once the list has failed, and a while after.
            let failed = tokio::time::timeout(Duration::from_secs(5), saying.recv()).await;
            assert!(failed.is_ok(), "the list never failed");
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(!found.has_changed().unwrap(), "{:?}", *found.borrow());
            assert!(found.borrow_and_update().is_none());
        })
        .await;
}

/// The Services are waited on as their EndpointSlices are: while a namespace's Services
/// cannot be listed, nothing is published, its slices listed or not, and once they are,
/// their own addresses come with their pods' (03 §6).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_published_until_the_services_are_listed_too() {
    use edgerush_kubernetes::Timing;
    use edgerush_kubernetes::testing::{Answer, Fake, answer, token};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let services_listed = Arc::new(AtomicBool::new(false));
    let listing = Arc::clone(&services_listed);
    let slices = serde_json::json!({
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSliceList",
        "metadata": { "resourceVersion": "5" },
        "items": [slice(
            "edgerush-controller-edge-a1",
            Some("edgerush-controller-edge"),
            &["{ addresses: [10.0.0.2] }"],
        )],
    })
    .to_string();
    let services = services_list(&[service_in(
        "edge",
        "edgerush-controller-edge",
        "{ clusterIP: 10.96.0.10 }",
        "{}",
    )]);
    let fake = Fake::start(&["127.0.0.1"], move |path| {
        if path.contains("watch=true") {
            return Answer {
                status: 200,
                chunks: vec![bytes::Bytes::from_static(b"\n")],
                pause: Duration::from_secs(60),
            };
        }
        if path.starts_with("/apis/discovery.k8s.io/v1/namespaces/edge/endpointslices?") {
            answer(200, &slices)
        } else if path.starts_with("/api/v1/namespaces/edge/services?")
            && listing.load(Ordering::SeqCst)
        {
            answer(200, &services)
        } else {
            answer(500, "")
        }
    })
    .await;
    let api = fake.client(
        &token("controller-own-pods-services", "secret"),
        Timing::default(),
    );
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_settings, planes) = watch::channel(Planes::new());
            let (out, found) = watch::channel::<Option<Arc<[IpAddr]>>>(None);
            let (said, mut saying) = tokio::sync::mpsc::unbounded_channel::<String>();
            let _following = tokio::task::spawn_local(follow_own_pods(
                api,
                "edge".to_owned(),
                "edge".to_owned(),
                planes,
                None,
                out,
                None,
                move |line| {
                    let _ = said.send(line.to_owned());
                },
            ));
            // The Services' list failing, and a while after.
            loop {
                let line = tokio::time::timeout(Duration::from_secs(5), saying.recv())
                    .await
                    .expect("the Services' list never failed")
                    .unwrap();
                if line.contains("services in edge") {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(found.borrow().is_none(), "{:?}", *found.borrow());
            services_listed.store(true, Ordering::SeqCst);
            assert!(
                found_within(&found, &["10.0.0.2", "10.96.0.10"]).await,
                "{:?}",
                *found.borrow()
            );
        })
        .await;
}

/// A fake API server listing the control plane's namespace `edge` at once, its own pod at
/// 10.0.0.2 and data plane `api`'s at 10.0.1.3, and namespace `shop`, a generated data
/// plane's pod at 10.0.4.2, only once `shop_listed`, the Services of each, none with an
/// address, as their slices are; every watch open and quiet.
async fn edge_and_shop(
    shop_listed: Arc<std::sync::atomic::AtomicBool>,
) -> edgerush_kubernetes::testing::Fake {
    use edgerush_kubernetes::testing::{Answer, Fake, answer};
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    let list = |items: Vec<EndpointSlice>| {
        serde_json::json!({
            "apiVersion": "discovery.k8s.io/v1",
            "kind": "EndpointSliceList",
            "metadata": { "resourceVersion": "5" },
            "items": items,
        })
        .to_string()
    };
    let edge = list(vec![
        slice(
            "edgerush-controller-edge-a1",
            Some("edgerush-controller-edge"),
            &["{ addresses: [10.0.0.2] }"],
        ),
        slice(
            "edgerush-proxy-api-b3",
            Some("edgerush-proxy-api"),
            &["{ addresses: [10.0.1.3] }"],
        ),
    ]);
    let shop = list(vec![slice_in(
        "shop",
        "edgerush-proxy-web-edge-c3",
        Some("edgerush-proxy-web-edge"),
        &["{ addresses: [10.0.4.2] }"],
    )]);
    let none = services_list(&[]);
    Fake::start(&["127.0.0.1"], move |path| {
        if path.contains("watch=true") {
            return Answer {
                status: 200,
                chunks: vec![bytes::Bytes::from_static(b"\n")],
                pause: Duration::from_secs(60),
            };
        }
        let shop_listed = shop_listed.load(Ordering::SeqCst);
        if path.starts_with("/apis/discovery.k8s.io/v1/namespaces/edge/endpointslices?") {
            answer(200, &edge)
        } else if path.starts_with("/apis/discovery.k8s.io/v1/namespaces/shop/endpointslices?")
            && shop_listed
        {
            answer(200, &shop)
        } else if path.starts_with("/api/v1/namespaces/edge/services?")
            || path.starts_with("/api/v1/namespaces/shop/services?") && shop_listed
        {
            answer(200, &none)
        } else {
            answer(500, "")
        }
    })
    .await
}

/// Waits until `found` holds `want`, for at most a few seconds: whether it came to.
async fn found_within(found: &watch::Receiver<Option<Arc<[IpAddr]>>>, want: &[&str]) -> bool {
    let want = ips(want);
    let mut found = found.clone();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        found.wait_for(|now| now.as_ref() == Some(&want)),
    )
    .await
    .is_ok()
}

/// The first addresses wait for every namespace of the data planes served once they are
/// known, the DataPlanes listed, a generated one's elsewhere among them: until then none are
/// published, however long it takes, as a data plane may hold any of their pods (03 §6).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_addresses_wait_for_every_namespace_of_the_data_planes_first_served() {
    use edgerush_kubernetes::Timing;
    use edgerush_kubernetes::testing::token;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let shop_listed = Arc::new(AtomicBool::new(false));
    let fake = edge_and_shop(Arc::clone(&shop_listed)).await;
    let api = fake.client(
        &token("controller-own-pods-first", "secret"),
        Timing::default(),
    );
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (settings, planes) = watch::channel(Planes::new());
            let (listing, listed) = watch::channel(None::<BTreeSet<String>>);
            let (out, found) = watch::channel::<Option<Arc<[IpAddr]>>>(None);
            let (said, mut saying) = tokio::sync::mpsc::unbounded_channel::<String>();
            let _following = tokio::task::spawn_local(follow_own_pods(
                api,
                "edge".to_owned(),
                "edge".to_owned(),
                planes,
                Some(listed),
                out,
                None,
                move |line| {
                    let _ = said.send(line.to_owned());
                },
            ));
            // The control plane's namespace listed, but whom it serves not known yet.
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert!(found.borrow().is_none(), "{:?}", *found.borrow());
            // Known, as follow_data_planes says it: the settings, and that they are listed.
            settings.send_replace(Planes::from([(
                "DataPlane shop/web-edge".to_owned(),
                settings_of(&generated(), &own()),
            )]));
            listing.send_replace(Some(BTreeSet::new()));
            // Its namespace failing, and a while after.
            loop {
                let line = tokio::time::timeout(Duration::from_secs(5), saying.recv())
                    .await
                    .expect("shop's list never failed")
                    .unwrap();
                if line.contains("shop") {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(found.borrow().is_none(), "{:?}", *found.borrow());
            shop_listed.store(true, Ordering::SeqCst);
            assert!(
                found_within(&found, &["10.0.0.2", "10.0.4.2"]).await,
                "{:?}",
                *found.borrow()
            );
        })
        .await;
}

/// A namespace the first addresses wait on stops being waited on once it is no longer
/// followed, its DataPlane gone before it could be listed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_namespace_no_longer_followed_is_no_longer_waited_on() {
    use edgerush_kubernetes::Timing;
    use edgerush_kubernetes::testing::token;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    let fake = edge_and_shop(Arc::new(AtomicBool::new(false))).await;
    let api = fake.client(
        &token("controller-own-pods-gone", "secret"),
        Timing::default(),
    );
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (settings, planes) = watch::channel(Planes::from([(
                "DataPlane shop/web-edge".to_owned(),
                settings_of(&generated(), &own()),
            )]));
            let (_listing, listed) = watch::channel(Some(BTreeSet::<String>::new()));
            let (out, found) = watch::channel::<Option<Arc<[IpAddr]>>>(None);
            let (said, mut saying) = tokio::sync::mpsc::unbounded_channel::<String>();
            let _following = tokio::task::spawn_local(follow_own_pods(
                api,
                "edge".to_owned(),
                "edge".to_owned(),
                planes,
                Some(listed),
                out,
                None,
                move |line| {
                    let _ = said.send(line.to_owned());
                },
            ));
            loop {
                let line = tokio::time::timeout(Duration::from_secs(5), saying.recv())
                    .await
                    .expect("shop's list never failed")
                    .unwrap();
                if line.contains("shop") {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(found.borrow().is_none(), "{:?}", *found.borrow());
            settings.send_replace(Planes::new());
            assert!(
                found_within(&found, &["10.0.0.2"]).await,
                "{:?}",
                *found.borrow()
            );
        })
        .await;
}

/// A namespace followed after the first addresses, of a DataPlane added, is not waited on:
/// while it cannot be listed, the addresses go on changing without it, as no data plane
/// holds its pods yet (03 §6).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_namespace_followed_later_is_not_waited_on() {
    use edgerush_kubernetes::Timing;
    use edgerush_kubernetes::testing::token;
    use std::sync::atomic::AtomicBool;

    let fake = edge_and_shop(Arc::new(AtomicBool::new(false))).await;
    let api = fake.client(
        &token("controller-own-pods-later", "secret"),
        Timing::default(),
    );
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (settings, planes) = watch::channel(Planes::new());
            let (_listing, listed) = watch::channel(Some(BTreeSet::<String>::new()));
            let (out, found) = watch::channel::<Option<Arc<[IpAddr]>>>(None);
            let _following = tokio::task::spawn_local(follow_own_pods(
                api,
                "edge".to_owned(),
                "edge".to_owned(),
                planes,
                Some(listed),
                out,
                None,
                |_| {},
            ));
            assert!(
                found_within(&found, &["10.0.0.2"]).await,
                "{:?}",
                *found.borrow()
            );
            // A Gateway's DataPlane in `shop`, which cannot be listed, and one in `edge`,
            // whose pods are listed already.
            settings.send_replace(Planes::from([
                (
                    "DataPlane shop/web-edge".to_owned(),
                    settings_of(&generated(), &own()),
                ),
                (
                    "DataPlane edge/api".to_owned(),
                    settings_of(&data_plane("api"), &own()),
                ),
            ]));
            assert!(
                found_within(&found, &["10.0.0.2", "10.0.1.3"]).await,
                "{:?}",
                *found.borrow()
            );
        })
        .await;
}

fn settings_of(data_plane: &DataPlane, own: &Own) -> crate::Settings {
    settings(data_plane, own).unwrap()
}

/// The control plane's replicas are the endpoints of its own Service that name their pod,
/// each by that pod, with whether it is ready: one that says nothing of it taken as ready.
/// A data plane's endpoints, and one of another namespace's Service of the same name, are
/// none of them.
#[test]
fn the_replicas_are_the_control_planes_endpoints_by_pod() {
    let slices = [
        slice(
            "edgerush-controller-edge-a1",
            Some("edgerush-controller-edge"),
            &[
                "{ addresses: [10.0.0.3], conditions: { ready: false }, targetRef: { kind: Pod, name: controller-b } }",
                "{ addresses: [10.0.0.2, 10.0.0.9], conditions: { ready: true }, targetRef: { kind: Pod, name: controller-a } }",
                "{ addresses: [10.0.0.4], targetRef: { kind: Pod, name: controller-c } }",
                "{ addresses: [10.0.0.5] }",
                "{ addresses: [10.0.0.6], targetRef: { kind: Node, name: node-a } }",
            ],
        ),
        slice(
            "edgerush-controller-edge-a2",
            Some("edgerush-controller-edge"),
            &[
                "{ addresses: [10.0.0.2], conditions: { ready: true }, targetRef: { kind: Pod, name: controller-a } }",
            ],
        ),
        slice(
            "edgerush-proxy-web-b2",
            Some("edgerush-proxy-web"),
            &["{ addresses: [10.0.1.2], targetRef: { kind: Pod, name: proxy-a } }"],
        ),
        slice_in(
            "shop",
            "edgerush-controller-edge-c3",
            Some("edgerush-controller-edge"),
            &["{ addresses: [10.0.4.2], targetRef: { kind: Pod, name: elsewhere } }"],
        ),
    ];
    let replica = |pod: &str, address: &str, ready: bool| Replica {
        pod: pod.to_owned(),
        address: address.parse().unwrap(),
        ready,
    };
    assert_eq!(
        replicas(&slices, "edge", "edge"),
        [
            replica("controller-a", "10.0.0.2", true),
            replica("controller-b", "10.0.0.3", false),
            replica("controller-c", "10.0.0.4", true),
        ]
    );
}
