use super::*;
use crate::testing::*;
use edgerush_gateway_api::gateway::Gateway;
use edgerush_gateway_api::gateway_class::GatewayClass;
use edgerush_gateway_api::http_route::HTTPRoute;
use edgerush_gateway_api::reference_grant::ReferenceGrant;
use k8s_openapi::ByteString;
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::api::core::v1::{ConfigMap, Namespace, Pod, Secret, Service};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use k8s_openapi::api::networking::v1::{Ingress, IngressClass};
use k8s_openapi::api::rbac::v1::RoleBinding;
use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::watch;

/// A namespace's scope.
fn namespace(name: &str) -> Scope {
    Scope::Namespace(name.to_owned())
}

#[tokio::test]
async fn a_list_is_asked_for_with_the_token_and_read() {
    let fake = Fake::start(&["127.0.0.1"], |_| answer(200, &list("5", Some("a/b=")))).await;
    let client = fake.client(&token("list", "secret\n"), Timing::default());
    let page = client
        .list::<EndpointSlice>(&namespace("shop"), EndpointSlice::PAGE, None)
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].metadata.name.as_deref(), Some("web-1"));
    assert_eq!(page.metadata.resource_version.as_deref(), Some("5"));
    assert_eq!(page.metadata.continue_.as_deref(), Some("a/b="));
    client
        .list::<EndpointSlice>(&namespace("shop"), EndpointSlice::PAGE, Some("a/b="))
        .await
        .unwrap();

    let seen = fake.seen();
    assert_eq!(
        seen[0].path,
        "/apis/discovery.k8s.io/v1/namespaces/shop/endpointslices?limit=500"
    );
    // The token goes as written in its file, without the line's end; a list's token is
    // percent-encoded.
    assert_eq!(seen[0].authorization.as_deref(), Some("Bearer secret"));
    assert_eq!(
        seen[1].path,
        "/apis/discovery.k8s.io/v1/namespaces/shop/endpointslices?limit=500&continue=a%2Fb%3D"
    );
    // Both over one connection.
    assert_eq!(fake.connections.load(Ordering::SeqCst), 1);
}

/// What the operator made, followed over the cluster by its labels alone (05 §2).
#[tokio::test]
async fn a_labelled_scope_is_listed_and_watched_over_the_cluster_by_its_labels() {
    let fake = Fake::start(&["127.0.0.1"], |_| answer(200, &list("5", None))).await;
    let client = fake.client(&token("labelled", "secret"), Timing::default());
    let labels = BTreeMap::from([
        (
            "app.kubernetes.io/managed-by".to_owned(),
            "edgerush-operator".to_owned(),
        ),
        (
            "gateway.edgerush.dev/control-plane".to_owned(),
            "edge".to_owned(),
        ),
    ]);
    let managed = Scope::labelled(&labels).unwrap();
    client
        .list::<EndpointSlice>(&managed, EndpointSlice::PAGE, None)
        .await
        .unwrap();
    client
        .list::<EndpointSlice>(&managed, EndpointSlice::PAGE, Some("a"))
        .await
        .unwrap();
    // The watch's answer is not read: what was asked is.
    drop(client.watch::<EndpointSlice>(&managed, "5").await);
    let paths: Vec<String> = fake.seen().into_iter().map(|seen| seen.path).collect();
    let selector = "labelSelector=app.kubernetes.io%2Fmanaged-by%3Dedgerush-operator%2Cgateway.edgerush.dev%2Fcontrol-plane%3Dedge";
    assert_eq!(
        paths,
        [
            format!("/apis/discovery.k8s.io/v1/endpointslices?limit=500&{selector}"),
            format!("/apis/discovery.k8s.io/v1/endpointslices?limit=500&{selector}&continue=a"),
            format!(
                "/apis/discovery.k8s.io/v1/endpointslices?watch=true&allowWatchBookmarks=true&timeoutSeconds=300&{selector}&resourceVersion=5"
            ),
        ]
    );
    // No labels would be every object.
    assert_eq!(Scope::labelled(&BTreeMap::new()), Err(ApiError::NoLabels));
}

/// A namespace's objects carrying labels are asked for in that namespace by those labels:
/// what may be read there alone, as a control plane its rate-limiting service's pods.
#[tokio::test]
async fn a_namespace_labelled_scope_is_asked_for_there_by_its_labels() {
    let none =
        r#"{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"5"},"items":[]}"#;
    let fake = Fake::start(&["127.0.0.1"], move |_| answer(200, none)).await;
    let client = fake.client(&token("labelled-in", "secret"), Timing::default());
    let labels = BTreeMap::from([
        (
            "app.kubernetes.io/component".to_owned(),
            "ratelimit".to_owned(),
        ),
        (
            "gateway.edgerush.dev/control-plane".to_owned(),
            "edge".to_owned(),
        ),
    ]);
    let pods = Scope::labelled_in("edge", &labels).unwrap();
    client.list::<Pod>(&pods, Pod::PAGE, None).await.unwrap();
    drop(client.watch::<Pod>(&pods, "5").await);
    let paths: Vec<String> = fake.seen().into_iter().map(|seen| seen.path).collect();
    let selector = "labelSelector=app.kubernetes.io%2Fcomponent%3Dratelimit%2Cgateway.edgerush.dev%2Fcontrol-plane%3Dedge";
    assert_eq!(
        paths,
        [
            format!("/api/v1/namespaces/edge/pods?limit=500&{selector}"),
            format!(
                "/api/v1/namespaces/edge/pods?watch=true&allowWatchBookmarks=true&timeoutSeconds=300&{selector}&resourceVersion=5"
            ),
        ]
    );
    assert_eq!(
        Scope::labelled_in("edge", &BTreeMap::new()),
        Err(ApiError::NoLabels)
    );
    assert_eq!(
        Scope::labelled_in("Edge", &labels),
        Err(ApiError::Namespace("Edge".to_owned()))
    );
}

#[tokio::test]
async fn a_selected_scope_is_asked_for_by_its_selector_as_written() {
    let none = r#"{"apiVersion":"v1","kind":"NamespaceList","metadata":{"resourceVersion":"5"},"items":[]}"#;
    let fake = Fake::start(&["127.0.0.1"], move |_| answer(200, none)).await;
    let client = fake.client(&token("selected", "secret"), Timing::default());
    let selected = Scope::selected("team=payments,env in (canary,prod),!legacy");
    client
        .list::<Namespace>(&selected, Namespace::PAGE, None)
        .await
        .unwrap();
    drop(client.watch::<Namespace>(&selected, "5").await);
    // No requirement is every Namespace.
    client
        .list::<Namespace>(&Scope::selected(""), Namespace::PAGE, None)
        .await
        .unwrap();
    let paths: Vec<String> = fake.seen().into_iter().map(|seen| seen.path).collect();
    let selector = "labelSelector=team%3Dpayments%2Cenv%20in%20%28canary%2Cprod%29%2C%21legacy";
    assert_eq!(
        paths,
        [
            format!("/api/v1/namespaces?limit=500&{selector}"),
            format!(
                "/api/v1/namespaces?watch=true&allowWatchBookmarks=true&timeoutSeconds=300&{selector}&resourceVersion=5"
            ),
            "/api/v1/namespaces?limit=500&labelSelector=".to_owned(),
        ]
    );
}

#[tokio::test]
async fn a_watch_is_asked_from_its_version_and_read_an_event_a_line() {
    let added = format!(r#"{{"type":"ADDED","object":{SLICE}}}"#);
    let bookmark = r#"{"type":"BOOKMARK","object":{"kind":"EndpointSlice","apiVersion":"discovery.k8s.io/v1","metadata":{"resourceVersion":"9"}}}"#;
    // Events split across chunks however the server sends them.
    let whole = format!("{added}\n\n{bookmark}\n");
    let (first, rest) = whole.split_at(added.len() - 7);
    let (second, third) = rest.split_at(20);
    let chunks = [first, second, third]
        .map(|part| Bytes::copy_from_slice(part.as_bytes()))
        .to_vec();
    let fake = Fake::start(&["127.0.0.1"], move |_| Answer {
        status: 200,
        chunks: chunks.clone(),
        pause: Duration::from_millis(5),
    })
    .await;
    let client = fake.client(&token("watch", "secret"), Timing::default());
    let mut events = client
        .watch::<EndpointSlice>(&namespace("shop"), "7+x")
        .await
        .unwrap();
    match events.next().await {
        Some(Ok(WatchEvent::Added(slice))) => {
            assert_eq!(slice.metadata.name.as_deref(), Some("web-1"));
        }
        other => panic!("{other:?}"),
    }
    match events.next().await {
        Some(Ok(WatchEvent::Bookmark {
            resource_version, ..
        })) => assert_eq!(resource_version, "9"),
        other => panic!("{other:?}"),
    }
    assert!(events.next().await.is_none());
    assert_eq!(
        fake.seen()[0].path,
        "/apis/discovery.k8s.io/v1/namespaces/shop/endpointslices?watch=true&allowWatchBookmarks=true&timeoutSeconds=300&resourceVersion=7%2Bx"
    );
}

#[tokio::test]
async fn another_status_is_said_with_its_message_and_410_is_gone() {
    let status = r#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"too old resource version: 7 (12)","reason":"Expired","code":410}"#;
    let fake = Fake::start(&["127.0.0.1"], move |path| {
        if path.contains("watch") {
            answer(410, status)
        } else {
            answer(403, "not JSON")
        }
    })
    .await;
    let client = fake.client(&token("status", "secret"), Timing::default());
    let gone = client
        .watch::<EndpointSlice>(&namespace("shop"), "7")
        .await
        .unwrap_err();
    assert_eq!(
        gone,
        ApiError::Answered {
            code: 410,
            message: "too old resource version: 7 (12)".to_owned(),
            retry_after: None,
        }
    );
    assert!(gone.is_gone());
    let refused = client
        .list::<EndpointSlice>(&namespace("shop"), EndpointSlice::PAGE, None)
        .await
        .unwrap_err();
    assert_eq!(
        refused,
        ApiError::Answered {
            code: 403,
            message: String::new(),
            retry_after: None,
        }
    );
    assert!(!refused.is_gone());
}

#[tokio::test]
async fn a_certificate_not_for_the_address_or_not_trusted_is_refused() {
    let elsewhere = Fake::start(&["127.0.0.2", "kubernetes.default.svc"], |_| {
        answer(200, &list("1", None))
    })
    .await;
    let client = elsewhere.client(&token("elsewhere", "secret"), Timing::default());
    assert!(
        matches!(
            client
                .list::<EndpointSlice>(&namespace("shop"), EndpointSlice::PAGE, None)
                .await,
            Err(ApiError::Connect(_))
        ),
        "a certificate for another address"
    );

    let fake = Fake::start(&["127.0.0.1"], |_| answer(200, &list("1", None))).await;
    let other = edgerush_certificates::testing::certificate(&["127.0.0.1"]);
    let untrusting = ApiServer::new(
        "127.0.0.1",
        fake.address.port(),
        &other.chain,
        token("untrusting", "secret"),
        Timing::default(),
    )
    .unwrap();
    assert!(
        matches!(
            untrusting
                .list::<EndpointSlice>(&namespace("shop"), EndpointSlice::PAGE, None)
                .await,
            Err(ApiError::Connect(_))
        ),
        "a certificate no trusted authority signed"
    );
    assert!(fake.seen().is_empty());
}

/// Each token file is its call's own, whatever name it is given: tests run each in a
/// process of its own, side by side, and two that shared one would read the other's token
/// half written, empty between its truncate and its write.
#[test]
fn each_token_file_is_its_calls_own() {
    let first = token("shared", "one");
    let second = token("shared", "two");
    assert_ne!(first, second);
    assert_eq!(std::fs::read_to_string(&first).unwrap(), "one");
    assert_eq!(std::fs::read_to_string(&second).unwrap(), "two");
    let process = std::process::id().to_string();
    for path in [&first, &second] {
        let name = path.file_name().unwrap().to_str().unwrap();
        assert!(name.contains(&process), "{name}");
    }
}

#[tokio::test]
async fn the_token_is_read_again_once_it_is_old_and_kept_if_it_cannot_be() {
    let fake = Fake::start(&["127.0.0.1"], |_| answer(200, &list("1", None))).await;
    let path = token("reread", "first");
    let every_time = Timing {
        token_reread: Duration::ZERO,
        ..Timing::default()
    };
    let client = fake.client(&path, every_time);
    client
        .list::<EndpointSlice>(&namespace("shop"), EndpointSlice::PAGE, None)
        .await
        .unwrap();
    std::fs::write(&path, "second").unwrap();
    client
        .list::<EndpointSlice>(&namespace("shop"), EndpointSlice::PAGE, None)
        .await
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    client
        .list::<EndpointSlice>(&namespace("shop"), EndpointSlice::PAGE, None)
        .await
        .unwrap();

    let held_path = token("held", "first");
    let held = fake.client(&held_path, Timing::default());
    held.list::<EndpointSlice>(&namespace("shop"), EndpointSlice::PAGE, None)
        .await
        .unwrap();
    std::fs::write(&held_path, "second").unwrap();
    held.list::<EndpointSlice>(&namespace("shop"), EndpointSlice::PAGE, None)
        .await
        .unwrap();

    let tokens: Vec<Option<String>> = fake.seen().into_iter().map(|s| s.authorization).collect();
    let bearer = |token: &str| Some(format!("Bearer {token}"));
    assert_eq!(
        tokens,
        [
            bearer("first"),
            bearer("second"),
            bearer("second"),
            bearer("first"),
            bearer("first")
        ]
    );

    let none = fake.client(&token("none", "  \n"), Timing::default());
    assert!(matches!(
        none.list::<EndpointSlice>(&namespace("shop"), EndpointSlice::PAGE, None)
            .await,
        Err(ApiError::Token(_))
    ));
}

#[tokio::test]
async fn answers_are_bounded_in_size_and_time() {
    let fake = Fake::start(&["127.0.0.1"], |path| {
        if path.contains("namespaces/large/") && path.contains("watch") {
            // An event that never ends its line.
            answer(200, &"x".repeat(MOST_EVENT_BYTES + 1))
        } else if path.contains("namespaces/large/") {
            Answer {
                status: 200,
                chunks: vec![Bytes::from(vec![b' '; 1 << 20]); (MOST_PAGE_BYTES >> 20) + 1],
                pause: Duration::ZERO,
            }
        } else if path.contains("watch") {
            Answer {
                status: 200,
                chunks: vec![Bytes::from_static(b"\n"), Bytes::from_static(b"\n")],
                pause: Duration::from_secs(5),
            }
        } else {
            Answer {
                status: 200,
                chunks: vec![Bytes::from_static(b"{"), Bytes::from_static(b"}")],
                pause: Duration::from_secs(5),
            }
        }
    })
    .await;
    // The sizes are bounded under deadlines far longer than reading past them takes, even on
    // a loaded machine: it is not the deadlines being tested there.
    let roomy = Timing {
        answer: Duration::from_secs(30),
        quiet: Duration::from_secs(30),
        ..Timing::default()
    };
    let client = fake.client(&token("bounded", "secret"), roomy);
    assert_eq!(
        client
            .list::<EndpointSlice>(&namespace("large"), EndpointSlice::PAGE, None)
            .await
            .unwrap_err(),
        ApiError::TooLarge("a list's page", MOST_PAGE_BYTES)
    );
    let mut events = client
        .watch::<EndpointSlice>(&namespace("large"), "1")
        .await
        .unwrap();
    assert!(matches!(
        events.next().await,
        Some(Err(ApiError::TooLarge("a watch's event", MOST_EVENT_BYTES)))
    ));
    let quick = Timing {
        answer: Duration::from_millis(500),
        quiet: Duration::from_millis(300),
        ..Timing::default()
    };
    let client = fake.client(&token("bounded", "secret"), quick);
    assert_eq!(
        client
            .list::<EndpointSlice>(&namespace("slow"), EndpointSlice::PAGE, None)
            .await
            .unwrap_err(),
        ApiError::TimedOut
    );
    let mut quiet = client
        .watch::<EndpointSlice>(&namespace("slow"), "1")
        .await
        .unwrap();
    assert_eq!(quiet.next().await.unwrap().unwrap_err(), ApiError::TimedOut);
}

#[test]
fn the_server_is_what_the_environment_names() {
    assert_eq!(
        server(Some("10.96.0.1"), Some("443")),
        Ok(("10.96.0.1".to_owned(), 443))
    );
    for (host, port) in [
        (None, Some("443")),
        (Some(""), Some("443")),
        (Some("10.96.0.1"), None),
    ] {
        assert_eq!(
            server(host, port),
            Err(ApiError::NoServer),
            "{host:?} {port:?}"
        );
    }
    for port in ["0", "x", "70000", ""] {
        assert_eq!(
            server(Some("10.96.0.1"), Some(port)),
            Err(ApiError::Port(port.to_owned()))
        );
    }
    let authority = |host: &str| {
        let certificate = edgerush_certificates::testing::certificate(&[host]);
        ApiServer::new(
            host,
            443,
            &certificate.chain,
            PathBuf::new(),
            Timing::default(),
        )
        .unwrap()
        .authority
    };
    assert_eq!(authority("fd00::1"), "[fd00::1]:443");
    assert_eq!(authority("10.96.0.1"), "10.96.0.1:443");
}

#[test]
fn a_namespace_is_a_label_and_nothing_else() {
    for namespace in [
        "",
        "Shop",
        "../x",
        "shop/x",
        "-shop",
        "shop-",
        &"a".repeat(64),
    ] {
        assert_eq!(
            kind::collection::<EndpointSlice>(&Scope::Namespace(namespace.to_owned())),
            Err(ApiError::Namespace(namespace.to_owned()))
        );
        assert_eq!(
            Scope::namespace(namespace),
            Err(ApiError::Namespace(namespace.to_owned()))
        );
    }
    assert!(kind::collection::<EndpointSlice>(&self::namespace("shop-2")).is_ok());
    assert_eq!(
        Scope::namespace("shop-2"),
        Ok(Scope::Namespace("shop-2".to_owned()))
    );
}

#[test]
fn each_kind_is_asked_for_at_its_own_path_in_the_cluster_or_a_namespace() {
    let shop = namespace("shop");
    for (path, expected) in [
        (
            kind::collection::<Ingress>(&Scope::Cluster),
            "/apis/networking.k8s.io/v1/ingresses",
        ),
        (
            kind::collection::<Ingress>(&shop),
            "/apis/networking.k8s.io/v1/namespaces/shop/ingresses",
        ),
        (
            kind::collection::<IngressClass>(&Scope::Cluster),
            "/apis/networking.k8s.io/v1/ingressclasses",
        ),
        // The core group has a path of its own.
        (
            kind::collection::<Service>(&Scope::Cluster),
            "/api/v1/services",
        ),
        (
            kind::collection::<Secret>(&shop),
            "/api/v1/namespaces/shop/secrets",
        ),
        (
            kind::collection::<EndpointSlice>(&Scope::Cluster),
            "/apis/discovery.k8s.io/v1/endpointslices",
        ),
        (
            kind::collection::<GatewayClass>(&Scope::Cluster),
            "/apis/gateway.networking.k8s.io/v1/gatewayclasses",
        ),
        (
            kind::collection::<Gateway>(&shop),
            "/apis/gateway.networking.k8s.io/v1/namespaces/shop/gateways",
        ),
        (
            kind::collection::<HTTPRoute>(&shop),
            "/apis/gateway.networking.k8s.io/v1/namespaces/shop/httproutes",
        ),
        (
            kind::collection::<ReferenceGrant>(&shop),
            "/apis/gateway.networking.k8s.io/v1/namespaces/shop/referencegrants",
        ),
        (
            kind::collection::<edgerush_planes::data_plane::DataPlane>(&shop),
            "/apis/gateway.edgerush.dev/v1alpha1/namespaces/shop/dataplanes",
        ),
        // One object by its name is the cluster's, selected by its name (below).
        (
            kind::collection::<CustomResourceDefinition>(&Scope::Named(
                "httproutes.gateway.networking.k8s.io".to_owned(),
            )),
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        ),
    ] {
        assert_eq!(path.as_deref(), Ok(expected));
    }
    assert_eq!(
        kind::collection::<IngressClass>(&shop),
        Err(ApiError::NotNamespaced("IngressClass"))
    );
    assert_eq!(
        kind::collection::<HTTPRoute>(&Scope::Named("web".to_owned())),
        Err(ApiError::Namespaced("HTTPRoute"))
    );
}

#[test]
fn an_object_is_named_by_a_dns_subdomain() {
    for name in [
        "",
        "Web",
        "a..b",
        ".a",
        "a.",
        "-a",
        "a-",
        "a/b",
        "a b",
        &"a".repeat(254),
    ] {
        assert_eq!(Scope::named(name), Err(ApiError::Name(name.to_owned())));
        assert_eq!(
            kind::collection::<CustomResourceDefinition>(&Scope::Named(name.to_owned())),
            Err(ApiError::Name(name.to_owned()))
        );
    }
    for name in [
        "httproutes.gateway.networking.k8s.io",
        "a",
        "a-b.c-d",
        "0.1",
    ] {
        assert_eq!(Scope::named(name), Ok(Scope::Named(name.to_owned())));
    }
}

/// HTTPRoute's CRD as the API server sends it, cut short: its schema stands for the hundreds
/// of kilobytes a whole one is.
const HTTPROUTE_CRD: &str = r#"{"metadata":{"name":"httproutes.gateway.networking.k8s.io","resourceVersion":"7","labels":{"app":"x"},"annotations":{"gateway.networking.k8s.io/bundle-version":"v1.7.0","gateway.networking.k8s.io/channel":"standard","kubectl.kubernetes.io/last-applied-configuration":"{}"},"managedFields":[{"manager":"kubectl"}]},"spec":{"group":"gateway.networking.k8s.io","names":{"kind":"HTTPRoute","plural":"httproutes"},"scope":"Namespaced","versions":[{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object"}},"additionalPrinterColumns":[{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}]},{"name":"v1beta1","served":true,"storage":false,"schema":{"openAPIV3Schema":{"type":"object"}}}]}}"#;

#[tokio::test]
async fn a_crd_is_asked_for_by_its_name_and_kept_without_its_schemas() {
    let fake = Fake::start(&["127.0.0.1"], |path| {
        if path.contains("watch=true") {
            answer(
                200,
                &format!("{{\"type\":\"ADDED\",\"object\":{HTTPROUTE_CRD}}}\n"),
            )
        } else {
            answer(
                200,
                &format!(r#"{{"metadata":{{"resourceVersion":"7"}},"items":[{HTTPROUTE_CRD}]}}"#),
            )
        }
    })
    .await;
    let client = fake.client(&token("crds", "secret"), Timing::default());
    let named = Scope::named("httproutes.gateway.networking.k8s.io").unwrap();
    let page = client
        .list::<CustomResourceDefinition>(&named, CustomResourceDefinition::PAGE, None)
        .await
        .unwrap();
    let mut events = client
        .watch::<CustomResourceDefinition>(&named, "7")
        .await
        .unwrap();
    let Some(Ok(WatchEvent::Added(watched))) = events.next().await else {
        panic!("the CRD is watched");
    };
    for crd in [&page.items[0], &watched] {
        assert_eq!(crd.metadata.managed_fields, None);
        assert_eq!(crd.metadata.labels, None);
        assert_eq!(
            crd.metadata.annotations,
            Some(BTreeMap::from([
                (
                    "gateway.networking.k8s.io/bundle-version".to_owned(),
                    "v1.7.0".to_owned()
                ),
                (
                    "gateway.networking.k8s.io/channel".to_owned(),
                    "standard".to_owned()
                ),
            ]))
        );
        let versions: Vec<_> = crd
            .spec
            .versions
            .iter()
            .map(|v| {
                (
                    v.name.as_str(),
                    v.served,
                    v.schema.is_none(),
                    v.additional_printer_columns.is_none(),
                )
            })
            .collect();
        assert_eq!(
            versions,
            [("v1", true, true, true), ("v1beta1", true, true, true)]
        );
    }

    let seen = fake.seen();
    let selector = "fieldSelector=metadata.name%3Dhttproutes.gateway.networking.k8s.io";
    assert_eq!(
        seen[0].path,
        format!("/apis/apiextensions.k8s.io/v1/customresourcedefinitions?limit=500&{selector}")
    );
    assert_eq!(
        seen[1].path,
        format!(
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions?watch=true&allowWatchBookmarks=true&timeoutSeconds=300&{selector}&resourceVersion=7"
        )
    );
}

/// A Secret as `kubectl apply` leaves it: a certificate, its key, a key secret, a key
/// besides, and the whole again in kubectl's annotation.
const SECRET: &str = r#"{"metadata":{"name":"tls","namespace":"shop","resourceVersion":"3","labels":{"app":"web"},"annotations":{"kubectl.kubernetes.io/last-applied-configuration":"{\"data\":{\"password\":\"aHVudGVyMg==\"}}"},"managedFields":[{"manager":"kubectl"}]},"type":"kubernetes.io/tls","data":{"tls.crt":"Y2VydA==","tls.key":"a2V5","ca.crt":"Y2E=","key-secret":"czM=","password":"aHVudGVyMg=="}}"#;

/// A Secret labelled as an AuthPolicy's credentials keeps that label alone of its labels,
/// and beside a certificate's keys, every data key where it holds API keys, and `auth`
/// alone where it holds users; one labelled otherwise keeps a certificate's keys alone,
/// and the label, so that what it is labelled is said.
#[test]
fn a_secret_of_credentials_keeps_its_label_and_its_credentials() {
    let kept = |kind: &str| -> (Option<BTreeMap<String, String>>, Vec<String>) {
        let mut secret = Secret {
            metadata: ObjectMeta {
                name: Some("keys".to_owned()),
                labels: Some(BTreeMap::from([
                    ("app".to_owned(), "shop".to_owned()),
                    (
                        "gateway.edgerush.dev/credentials".to_owned(),
                        kind.to_owned(),
                    ),
                ])),
                annotations: Some(BTreeMap::from([("a".to_owned(), "b".to_owned())])),
                ..ObjectMeta::default()
            },
            data: Some(
                ["acme", "auth", "tls.crt", "password"]
                    .into_iter()
                    .map(|key| (key.to_owned(), ByteString(b"x".to_vec())))
                    .collect(),
            ),
            string_data: Some(BTreeMap::from([("auth".to_owned(), "y".to_owned())])),
            ..Secret::default()
        };
        secret.trim();
        assert_eq!(secret.metadata.annotations, None);
        assert_eq!(secret.string_data, None);
        let keys = secret.data.unwrap_or_default().into_keys().collect();
        (secret.metadata.labels, keys)
    };
    let label = |kind: &str| {
        Some(BTreeMap::from([(
            "gateway.edgerush.dev/credentials".to_owned(),
            kind.to_owned(),
        )]))
    };
    assert_eq!(
        kept("api-keys"),
        (
            label("api-keys"),
            vec![
                "acme".to_owned(),
                "auth".to_owned(),
                "password".to_owned(),
                "tls.crt".to_owned()
            ]
        )
    );
    assert_eq!(
        kept("users"),
        (
            label("users"),
            vec!["auth".to_owned(), "tls.crt".to_owned()]
        )
    );
    assert_eq!(kept("keys"), (label("keys"), vec!["tls.crt".to_owned()]));
}

/// [`SECRET`] as it is kept.
fn trimmed_secret() -> Secret {
    Secret {
        metadata: ObjectMeta {
            name: Some("tls".to_owned()),
            namespace: Some("shop".to_owned()),
            resource_version: Some("3".to_owned()),
            ..ObjectMeta::default()
        },
        type_: Some("kubernetes.io/tls".to_owned()),
        data: Some(BTreeMap::from([
            ("tls.crt".to_owned(), ByteString(b"cert".to_vec())),
            ("tls.key".to_owned(), ByteString(b"key".to_vec())),
            ("ca.crt".to_owned(), ByteString(b"ca".to_vec())),
            ("key-secret".to_owned(), ByteString(b"s3".to_vec())),
        ])),
        ..Secret::default()
    }
}

#[tokio::test]
async fn secrets_are_asked_for_without_helms_and_tokens_and_kept_as_certificates_and_key_secrets_alone()
 {
    let fake = Fake::start(&["127.0.0.1"], |path| {
        if path.contains("watch=true") {
            answer(
                200,
                &format!("{{\"type\":\"MODIFIED\",\"object\":{SECRET}}}\n"),
            )
        } else {
            answer(
                200,
                &format!(r#"{{"metadata":{{"resourceVersion":"3"}},"items":[{SECRET}]}}"#),
            )
        }
    })
    .await;
    let client = fake.client(&token("secrets", "secret"), Timing::default());
    let page = client
        .list::<Secret>(&Scope::Cluster, Secret::PAGE, None)
        .await
        .unwrap();
    assert_eq!(page.items, [trimmed_secret()]);
    let mut events = client.watch::<Secret>(&Scope::Cluster, "3").await.unwrap();
    assert_eq!(
        events.next().await.unwrap().unwrap(),
        WatchEvent::Modified(trimmed_secret())
    );

    let seen = fake.seen();
    let selector = "fieldSelector=type%21%3Dhelm.sh%2Frelease.v1%2Ctype%21%3Dkubernetes.io%2Fservice-account-token";
    assert_eq!(seen[0].path, format!("/api/v1/secrets?limit=12&{selector}"));
    assert_eq!(
        seen[1].path,
        format!(
            "/api/v1/secrets?watch=true&allowWatchBookmarks=true&timeoutSeconds=300&{selector}&resourceVersion=3"
        )
    );
}

#[tokio::test]
async fn a_namespace_is_kept_for_its_labels_alone() {
    let namespace = r#"{"metadata":{"name":"shop","resourceVersion":"2","labels":{"team":"shop"},"annotations":{"kubectl.kubernetes.io/last-applied-configuration":"{}"},"managedFields":[{"manager":"kubectl"}]},"spec":{"finalizers":["kubernetes"]},"status":{"phase":"Active"}}"#;
    let fake = Fake::start(&["127.0.0.1"], move |_| {
        answer(
            200,
            &format!(r#"{{"metadata":{{"resourceVersion":"2"}},"items":[{namespace}]}}"#),
        )
    })
    .await;
    let client = fake.client(&token("namespaces", "secret"), Timing::default());
    let page = client
        .list::<k8s_openapi::api::core::v1::Namespace>(&Scope::Cluster, 500, None)
        .await
        .unwrap();
    let kept = &page.items[0];
    assert_eq!(
        kept.metadata.labels,
        Some(BTreeMap::from([("team".to_owned(), "shop".to_owned())]))
    );
    assert_eq!(kept.metadata.annotations, None);
    assert_eq!(kept.metadata.managed_fields, None);
    assert_eq!((kept.spec.is_none(), kept.status.is_none()), (true, true));
    assert_eq!(fake.seen()[0].path, "/api/v1/namespaces?limit=500");
}

/// Every ConfigMap in scope is followed for its CA certificates: another's config, of up to
/// 1 MiB, is not kept, nor kubectl's copy of it.
#[test]
fn a_config_map_is_kept_with_what_is_read_of_it_alone() {
    let mut config_map: ConfigMap = serde_json::from_value(serde_json::json!({
        "metadata": {
            "name": "ca",
            "namespace": "shop",
            "resourceVersion": "2",
            "labels": { "app": "web" },
            "annotations": {
                "a": "b",
                "kubectl.kubernetes.io/last-applied-configuration": "all of it again",
            },
            "managedFields": [{ "manager": "kubectl" }],
        },
        "data": { "ca.crt": "PEM", "dashboard.json": "large" },
        "binaryData": { "logo.png": "bGFyZ2U=" },
    }))
    .unwrap();
    config_map.trim();
    assert_eq!(
        serde_json::to_value(&config_map).unwrap(),
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "ca",
                "namespace": "shop",
                "resourceVersion": "2",
                "labels": { "app": "web" },
                "annotations": { "a": "b" },
            },
            "data": { "ca.crt": "PEM" },
        })
    );
}

#[tokio::test]
async fn a_kind_is_kept_without_its_managed_fields() {
    let ingress = r#"{"metadata":{"name":"web","namespace":"shop","resourceVersion":"2","annotations":{"a":"b"},"managedFields":[{"manager":"kubectl"}]},"spec":{}}"#;
    let fake = Fake::start(&["127.0.0.1"], move |_| {
        answer(
            200,
            &format!(r#"{{"metadata":{{"resourceVersion":"2"}},"items":[{ingress}]}}"#),
        )
    })
    .await;
    let client = fake.client(&token("managed", "secret"), Timing::default());
    let page = client
        .list::<Ingress>(&Scope::Cluster, Ingress::PAGE, None)
        .await
        .unwrap();
    let metadata = &page.items[0].metadata;
    assert_eq!(metadata.managed_fields, None);
    // An Ingress's annotations are read: they stay.
    assert_eq!(
        metadata.annotations,
        Some(BTreeMap::from([("a".to_owned(), "b".to_owned())]))
    );
    assert_eq!(
        fake.seen()[0].path,
        "/apis/networking.k8s.io/v1/ingresses?limit=500"
    );
}

#[tokio::test]
async fn a_deployment_is_kept_with_its_managed_fields() {
    let deployment = r#"{"metadata":{"name":"web","namespace":"shop","resourceVersion":"2","managedFields":[{"manager":"edgerush-operator","operation":"Apply","fieldsType":"FieldsV1","fieldsV1":{"f:spec":{"f:replicas":{}}}}]},"spec":{"replicas":3,"selector":{},"template":{}}}"#;
    let fake = Fake::start(&["127.0.0.1"], move |_| answer(200, deployment)).await;
    let client = fake.client(&token("deployment", "secret"), Timing::default());
    let kept = client
        .object::<Deployment>("shop", "web")
        .await
        .unwrap()
        .unwrap();
    let managed = kept.metadata.managed_fields.unwrap();
    assert_eq!(managed.len(), 1);
    assert_eq!(managed[0].manager.as_deref(), Some("edgerush-operator"));
    assert_eq!(
        managed[0].fields_v1.as_ref().map(|fields| &fields.0),
        Some(&serde_json::json!({ "f:spec": { "f:replicas": {} } }))
    );
    assert_eq!(
        fake.seen()[0].path,
        "/apis/apps/v1/namespaces/shop/deployments/web"
    );
}

#[test]
fn authorities_that_are_not_certificates_are_refused() {
    for authorities in ["", "not PEM"] {
        assert!(matches!(
            ApiServer::new(
                "10.96.0.1",
                443,
                authorities,
                PathBuf::new(),
                Timing::default()
            ),
            Err(ApiError::Authorities(_))
        ));
    }
}

#[tokio::test]
async fn a_status_is_merged_into_its_objects_and_a_refusal_said() {
    let fake = Fake::start(&["127.0.0.1"], |path| {
        if path.contains("/gone/") {
            answer(
                404,
                r#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"ingresses.networking.k8s.io \"gone\" not found","code":404}"#,
            )
        } else {
            answer(200, "{}")
        }
    })
    .await;
    let client = fake.client(&token("patch", "secret"), Timing::default());
    let patch = serde_json::json!({
        "status": { "loadBalancer": { "ingress": [{ "ip": "203.0.113.7" }] } }
    });
    client
        .patch_status::<Ingress>("shop", "web", &patch)
        .await
        .unwrap();
    let seen = fake.seen();
    assert_eq!(seen[0].method, "PATCH");
    assert_eq!(
        seen[0].path,
        "/apis/networking.k8s.io/v1/namespaces/shop/ingresses/web/status"
    );
    assert_eq!(
        seen[0].content_type.as_deref(),
        Some("application/merge-patch+json")
    );
    assert_eq!(seen[0].authorization.as_deref(), Some("Bearer secret"));
    let sent: serde_json::Value = serde_json::from_str(&seen[0].body).unwrap();
    assert_eq!(sent, patch);
    assert_eq!(
        client
            .patch_status::<Ingress>("shop", "gone", &patch)
            .await
            .unwrap_err(),
        ApiError::Answered {
            code: 404,
            message: "ingresses.networking.k8s.io \"gone\" not found".to_owned(),
            retry_after: None,
        }
    );
    // A namespace that cannot be one, or a kind that is in none, is refused unasked.
    assert_eq!(
        client
            .patch_status::<Ingress>("Shop", "web", &patch)
            .await
            .unwrap_err(),
        ApiError::Namespace("Shop".to_owned())
    );
    assert_eq!(
        client
            .patch_status::<IngressClass>("shop", "edge", &patch)
            .await
            .unwrap_err(),
        ApiError::NotNamespaced("IngressClass")
    );
    assert_eq!(fake.seen().len(), 2);
}

/// A list written whole, as of the version read: a resource's finalizers.
#[tokio::test]
async fn an_object_is_merged_as_of_its_version_and_a_conflict_said() {
    let fake = Fake::start(&["127.0.0.1"], |path| {
        if path.contains("/moved") {
            answer(
                409,
                r#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"the object has been modified","code":409}"#,
            )
        } else {
            answer(200, "{}")
        }
    })
    .await;
    let client = fake.client(&token("patch-object", "secret"), Timing::default());
    let patch = serde_json::json!({
        "metadata": { "resourceVersion": "7", "finalizers": ["other.example/keep"] }
    });
    client
        .patch::<Service>("shop", "web", &patch)
        .await
        .unwrap();
    let seen = fake.seen();
    assert_eq!(seen[0].method, "PATCH");
    assert_eq!(seen[0].path, "/api/v1/namespaces/shop/services/web");
    assert_eq!(
        seen[0].content_type.as_deref(),
        Some("application/merge-patch+json")
    );
    let sent: serde_json::Value = serde_json::from_str(&seen[0].body).unwrap();
    assert_eq!(sent, patch);
    let moved = client
        .patch::<Service>("shop", "moved", &patch)
        .await
        .unwrap_err();
    assert!(moved.is_conflict(), "{moved:?}");
}

/// Lease `edgerush` in `edge`, held by `holder`, at `version`.
fn lease(holder: &str, version: &str) -> Lease {
    serde_json::from_value(serde_json::json!({
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": { "name": "edgerush", "namespace": "edge", "resourceVersion": version },
        "spec": { "holderIdentity": holder, "leaseDurationSeconds": 15 },
    }))
    .unwrap()
}

#[tokio::test]
async fn an_object_is_read_created_and_replaced_as_of_its_version() {
    let fake = Fake::start_by_method(&["127.0.0.1"], |method, path| {
        let object = |holder: &str, version: &str| {
            answer(200, &serde_json::to_string(&lease(holder, version)).unwrap())
        };
        match (method, path) {
            ("GET", "/apis/coordination.k8s.io/v1/namespaces/edge/leases/edgerush") => {
                object("one", "7")
            }
            ("GET", _) => answer(
                404,
                r#"{"kind":"Status","code":404,"message":"leases.coordination.k8s.io \"gone\" not found"}"#,
            ),
            ("POST", "/apis/coordination.k8s.io/v1/namespaces/edge/leases") => Answer {
                status: 201,
                ..object("two", "8")
            },
            ("PUT", "/apis/coordination.k8s.io/v1/namespaces/edge/leases/edgerush") => {
                object("three", "9")
            }
            _ => answer(
                409,
                r#"{"kind":"Status","code":409,"message":"the object has been modified"}"#,
            ),
        }
    })
    .await;
    let client = fake.client(&token("objects", "secret"), Timing::default());
    let read: Lease = client.object("edge", "edgerush").await.unwrap().unwrap();
    assert_eq!(read, lease("one", "7"));
    assert_eq!(client.object::<Lease>("edge", "gone").await.unwrap(), None);
    let created = client.create("edge", &lease("two", "")).await.unwrap();
    assert_eq!(created, lease("two", "8"));
    let replaced = client
        .replace("edge", "edgerush", &lease("three", "8"))
        .await
        .unwrap();
    assert_eq!(replaced, lease("three", "9"));
    let conflict = client
        .replace("edge", "other", &lease("four", "8"))
        .await
        .unwrap_err();
    assert!(conflict.is_conflict(), "{conflict:?}");
    assert!(
        !ApiError::Answered {
            code: 404,
            message: String::new(),
            retry_after: None,
        }
        .is_conflict()
    );
    let seen = fake.seen();
    let writes: Vec<(&str, &str, Option<&str>)> = seen
        .iter()
        .filter(|seen| seen.method != "GET")
        .map(|seen| {
            (
                seen.method.as_str(),
                seen.path.as_str(),
                seen.content_type.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        writes,
        [
            (
                "POST",
                "/apis/coordination.k8s.io/v1/namespaces/edge/leases",
                Some("application/json")
            ),
            (
                "PUT",
                "/apis/coordination.k8s.io/v1/namespaces/edge/leases/edgerush",
                Some("application/json")
            ),
            (
                "PUT",
                "/apis/coordination.k8s.io/v1/namespaces/edge/leases/other",
                Some("application/json")
            ),
        ]
    );
    // What is written is the object whole, its version among it.
    let put: Lease =
        serde_json::from_str(&seen.iter().find(|seen| seen.method == "PUT").unwrap().body).unwrap();
    assert_eq!(put, lease("three", "8"));
}

#[tokio::test]
async fn a_status_is_replaced_as_of_its_version_in_a_namespace_or_the_cluster() {
    let fake = Fake::start_by_method(&["127.0.0.1"], |method, path| match (method, path) {
        (
            "PUT",
            "/apis/gateway.networking.k8s.io/v1/gatewayclasses/edgerush/status"
            | "/apis/gateway.networking.k8s.io/v1/namespaces/shop/httproutes/web/status",
        ) => answer(200, "{}"),
        _ => answer(
            409,
            r#"{"kind":"Status","code":409,"message":"the object has been modified"}"#,
        ),
    })
    .await;
    let client = fake.client(&token("statuses", "secret"), Timing::default());
    let status = serde_json::json!({ "conditions": [] });
    client
        .replace_status::<GatewayClass>("", "edgerush", "7", &status)
        .await
        .unwrap();
    client
        .replace_status::<HTTPRoute>("shop", "web", "3", &status)
        .await
        .unwrap();
    let conflict = client
        .replace_status::<HTTPRoute>("shop", "other", "3", &status)
        .await
        .unwrap_err();
    assert!(conflict.is_conflict(), "{conflict:?}");
    // A cluster's kind is named in no namespace, and a namespace's in one.
    assert_eq!(
        client
            .replace_status::<GatewayClass>("shop", "edgerush", "7", &status)
            .await
            .unwrap_err(),
        ApiError::NotNamespaced("GatewayClass")
    );
    assert_eq!(
        client
            .replace_status::<HTTPRoute>("", "web", "3", &status)
            .await
            .unwrap_err(),
        ApiError::Namespace(String::new())
    );
    let seen = fake.seen();
    assert_eq!(seen.len(), 3, "a refused name was sent");
    // What is written is the object's kind, name and version, and its status.
    let bodies: Vec<serde_json::Value> = seen
        .iter()
        .map(|seen| {
            assert_eq!(seen.content_type.as_deref(), Some("application/json"));
            serde_json::from_str(&seen.body).unwrap()
        })
        .collect();
    assert_eq!(
        bodies[0],
        serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "edgerush", "resourceVersion": "7" },
            "status": { "conditions": [] },
        })
    );
    assert_eq!(
        bodies[1]["metadata"],
        serde_json::json!({ "name": "web", "namespace": "shop", "resourceVersion": "3" })
    );
}

/// The API server's refusal of a write, with `code`.
fn refusal(code: u16, message: &str) -> Answer {
    answer(
        code,
        &format!(
            r#"{{"kind":"Status","apiVersion":"v1","status":"Failure","code":{code},"message":"{message}"}}"#
        ),
    )
}

#[tokio::test]
async fn an_object_is_applied_by_its_manager_with_force_and_read_back() {
    let fake = Fake::start_by_method(&["127.0.0.1"], |method, path| match (method, path) {
        (
            "PATCH",
            "/api/v1/namespaces/edge/services/web?fieldManager=edgerush-operator&force=true",
        ) => answer(
            200,
            r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"web","namespace":"edge","resourceVersion":"5","labels":{"team":"shop"},"managedFields":[{"manager":"edgerush-operator","operation":"Apply"}]},"spec":{"ports":[{"port":443}]}}"#,
        ),
        (
            "PATCH",
            "/apis/networking.k8s.io/v1/ingressclasses/edge?fieldManager=edgerush-operator&force=true",
        ) => answer(
            200,
            r#"{"apiVersion":"networking.k8s.io/v1","kind":"IngressClass","metadata":{"name":"edge","resourceVersion":"2"}}"#,
        ),
        (_, path) if path.contains("/invalid?") => refusal(422, "spec.ports: Required value"),
        _ => refusal(403, "services is forbidden"),
    })
    .await;
    let client = fake.client(&token("apply", "secret"), Timing::default());
    let stated = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": { "name": "web", "namespace": "edge" },
        "spec": { "ports": [{ "port": 443 }] },
    });
    let applied: Service = client
        .apply("edgerush-operator", "edge", "web", &stated)
        .await
        .unwrap();
    // What comes back is the object as it now is, others' fields with it, trimmed as a
    // list's would be.
    let mut expected: Service = serde_json::from_value(stated.clone()).unwrap();
    expected.metadata.resource_version = Some("5".to_owned());
    expected.metadata.labels = Some(BTreeMap::from([("team".to_owned(), "shop".to_owned())]));
    assert_eq!(applied, expected);
    let class = serde_json::json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "IngressClass",
        "metadata": { "name": "edge" },
    });
    let applied: IngressClass = client
        .apply("edgerush-operator", "", "edge", &class)
        .await
        .unwrap();
    assert_eq!(applied.metadata.resource_version.as_deref(), Some("2"));
    let seen = fake.seen();
    assert_eq!(seen.len(), 2);
    for seen in &seen {
        assert_eq!(seen.method, "PATCH");
        assert_eq!(
            seen.content_type.as_deref(),
            Some("application/apply-patch+yaml")
        );
        assert_eq!(seen.authorization.as_deref(), Some("Bearer secret"));
    }
    // What is sent is the object as stated, and nothing else: JSON, which is YAML.
    let sent: serde_json::Value = serde_json::from_str(&seen[0].body).unwrap();
    assert_eq!(sent, stated);
    // A refusal is said, and told apart.
    let invalid = client
        .apply::<Service>("edgerush-operator", "edge", "invalid", &stated)
        .await
        .unwrap_err();
    assert!(
        invalid.is_invalid() && !invalid.is_forbidden(),
        "{invalid:?}"
    );
    assert_eq!(
        invalid,
        ApiError::Answered {
            code: 422,
            message: "spec.ports: Required value".to_owned(),
            retry_after: None,
        }
    );
    let forbidden = client
        .apply::<Service>("edgerush-operator", "shop", "web", &stated)
        .await
        .unwrap_err();
    assert!(
        forbidden.is_forbidden() && !forbidden.is_invalid(),
        "{forbidden:?}"
    );
    // A namespace that cannot be one, or a kind that is in none, is refused unasked.
    assert_eq!(
        client
            .apply::<Service>("edgerush-operator", "Edge", "web", &stated)
            .await
            .unwrap_err(),
        ApiError::Namespace("Edge".to_owned())
    );
    assert_eq!(
        client
            .apply::<IngressClass>("edgerush-operator", "edge", "edge", &class)
            .await
            .unwrap_err(),
        ApiError::NotNamespaced("IngressClass")
    );
    assert_eq!(fake.seen().len(), 4);
}

#[tokio::test]
async fn a_status_is_applied_by_its_manager_in_a_namespace_or_the_cluster() {
    let fake = Fake::start_by_method(&["127.0.0.1"], |method, path| match (method, path) {
        (
            "PATCH",
            "/apis/gateway.networking.k8s.io/v1/namespaces/edge/gateways/edge/status?fieldManager=edgerush-control-plane&force=true"
            | "/apis/gateway.networking.k8s.io/v1/gatewayclasses/edge/status?fieldManager=edgerush-operator&force=true",
        ) => answer(200, "{}"),
        _ => refusal(404, "not found"),
    })
    .await;
    let client = fake.client(&token("apply-status", "secret"), Timing::default());
    let status = serde_json::json!({ "conditions": [{ "type": "Accepted", "status": "True" }] });
    client
        .apply_status::<Gateway>("edgerush-control-plane", "edge", "edge", &status)
        .await
        .unwrap();
    client
        .apply_status::<GatewayClass>("edgerush-operator", "", "edge", &status)
        .await
        .unwrap();
    let gone = client
        .apply_status::<Gateway>("edgerush-control-plane", "edge", "gone", &status)
        .await
        .unwrap_err();
    assert!(gone.is_not_found(), "{gone:?}");
    assert_eq!(
        client
            .apply_status::<GatewayClass>("edgerush-operator", "edge", "edge", &status)
            .await
            .unwrap_err(),
        ApiError::NotNamespaced("GatewayClass")
    );
    let seen = fake.seen();
    assert_eq!(seen.len(), 3, "a refused name was sent");
    // What is sent is the object's kind and name, and its status alone: no version, as an
    // apply is of the fields it states whatever the object's version.
    let bodies: Vec<serde_json::Value> = seen
        .iter()
        .map(|seen| {
            assert_eq!(seen.method, "PATCH");
            assert_eq!(
                seen.content_type.as_deref(),
                Some("application/apply-patch+yaml")
            );
            serde_json::from_str(&seen.body).unwrap()
        })
        .collect();
    assert_eq!(
        bodies[0],
        serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": { "name": "edge", "namespace": "edge" },
            "status": status,
        })
    );
    assert_eq!(bodies[1]["metadata"], serde_json::json!({ "name": "edge" }));
}

/// A status applied as of a version sends that version, for the API server to refuse the
/// apply with a conflict where the object has moved past it.
#[tokio::test]
async fn a_status_applied_as_of_a_version_is_refused_once_the_object_has_moved_on() {
    let fake = Fake::start_by_method(&["127.0.0.1"], |method, path| match (method, path) {
        (
            "PATCH",
            "/apis/gateway.networking.k8s.io/v1/namespaces/edge/gateways/edge/status?fieldManager=edgerush-control-plane&force=true",
        ) => answer(200, "{}"),
        (
            "PATCH",
            "/apis/gateway.networking.k8s.io/v1/namespaces/edge/gateways/moved/status?fieldManager=edgerush-control-plane&force=true",
        ) => refusal(409, "the object has been modified"),
        _ => refusal(404, "not found"),
    })
    .await;
    let client = fake.client(&token("apply-status-at", "secret"), Timing::default());
    let status = serde_json::json!({ "conditions": [{ "type": "Accepted", "status": "True" }] });
    client
        .apply_status_at::<Gateway>("edgerush-control-plane", "edge", "edge", "41", &status)
        .await
        .unwrap();
    let moved = client
        .apply_status_at::<Gateway>("edgerush-control-plane", "edge", "moved", "41", &status)
        .await
        .unwrap_err();
    assert!(moved.is_conflict(), "{moved:?}");
    let seen = fake.seen();
    assert_eq!(seen.len(), 2);
    let body: serde_json::Value = serde_json::from_str(&seen[0].body).unwrap();
    assert_eq!(
        seen[0].content_type.as_deref(),
        Some("application/apply-patch+yaml")
    );
    assert_eq!(
        body,
        serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": { "name": "edge", "namespace": "edge", "resourceVersion": "41" },
            "status": status,
        })
    );
}

#[tokio::test]
async fn an_object_is_deleted_in_the_background_and_one_gone_is_no_error() {
    let fake = Fake::start_by_method(&["127.0.0.1"], |method, path| match (method, path) {
        ("DELETE", "/api/v1/namespaces/edge/services/web?propagationPolicy=Background") => {
            answer(200, r#"{"kind":"Status","apiVersion":"v1","status":"Success"}"#)
        }
        // One whose finalizers have yet to run is answered as accepted.
        (
            "DELETE",
            "/apis/networking.k8s.io/v1/ingressclasses/edge?propagationPolicy=Background",
        ) => answer(
            202,
            r#"{"apiVersion":"networking.k8s.io/v1","kind":"IngressClass","metadata":{"name":"edge"}}"#,
        ),
        ("DELETE", path) if path.contains("/gone?") => refusal(404, "not found"),
        _ => refusal(403, "services is forbidden"),
    })
    .await;
    let client = fake.client(&token("delete", "secret"), Timing::default());
    assert!(client.delete::<Service>("edge", "web").await.unwrap());
    assert!(client.delete::<IngressClass>("", "edge").await.unwrap());
    assert!(!client.delete::<Service>("edge", "gone").await.unwrap());
    let forbidden = client.delete::<Service>("shop", "web").await.unwrap_err();
    assert!(forbidden.is_forbidden(), "{forbidden:?}");
    assert_eq!(
        client.delete::<Service>("", "web").await.unwrap_err(),
        ApiError::Namespace(String::new())
    );
    let seen = fake.seen();
    assert_eq!(seen.len(), 4, "a refused name was sent");
    assert!(
        seen.iter()
            .all(|seen| seen.method == "DELETE" && seen.body.is_empty())
    );
}

#[tokio::test]
async fn objects_are_deleted_by_their_labels_and_never_unselected() {
    let fake = Fake::start_by_method(&["127.0.0.1"], |method, path| match (method, path) {
        (
            "DELETE",
            "/apis/rbac.authorization.k8s.io/v1/namespaces/shop/rolebindings?labelSelector=app.kubernetes.io%2Fmanaged-by%3Dedgerush-operator%2Cgateway.edgerush.dev%2Fcontrol-plane%3Dedge&propagationPolicy=Background"
            | "/apis/networking.k8s.io/v1/ingressclasses?labelSelector=gateway.edgerush.dev%2Fcontrol-plane%3Dedge&propagationPolicy=Background"
            | "/apis/networking.k8s.io/v1/ingressclasses?labelSelector=gateway.edgerush.dev%2Fcontrol-plane%3Dedge&fieldSelector=metadata.name%3Dedge.web&propagationPolicy=Background"
            | "/apis/networking.k8s.io/v1/ingressclasses?labelSelector=gateway.edgerush.dev%2Fcontrol-plane%3Dedge%2Capp.kubernetes.io%2Fmanaged-by%3Dedgerush-operator&propagationPolicy=Background",
        ) => answer(
            200,
            r#"{"kind":"IngressClassList","apiVersion":"networking.k8s.io/v1","metadata":{},"items":[]}"#,
        ),
        _ => refusal(403, "deletecollection is forbidden"),
    })
    .await;
    let client = fake.client(&token("delete-all", "secret"), Timing::default());
    let labels = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    };
    let control_plane = labels(&[("gateway.edgerush.dev/control-plane", "edge")]);
    client
        .delete_all::<RoleBinding>(
            &namespace("shop"),
            &labels(&[
                ("app.kubernetes.io/managed-by", "edgerush-operator"),
                ("gateway.edgerush.dev/control-plane", "edge"),
            ]),
        )
        .await
        .unwrap();
    client
        .delete_all::<IngressClass>(&Scope::Cluster, &control_plane)
        .await
        .unwrap();
    // One object named alone is selected by its name too.
    client
        .delete_all::<IngressClass>(&Scope::named("edge.web").unwrap(), &control_plane)
        .await
        .unwrap();
    // A labelled scope's labels narrow it further.
    let managed = Scope::labelled(&labels(&[(
        "app.kubernetes.io/managed-by",
        "edgerush-operator",
    )]))
    .unwrap();
    client
        .delete_all::<IngressClass>(&managed, &control_plane)
        .await
        .unwrap();
    let forbidden = client
        .delete_all::<RoleBinding>(&namespace("other"), &control_plane)
        .await
        .unwrap_err();
    assert!(forbidden.is_forbidden(), "{forbidden:?}");
    // Every object of the kind, which no label narrows, is never asked for.
    assert_eq!(
        client
            .delete_all::<RoleBinding>(&namespace("shop"), &BTreeMap::new())
            .await
            .unwrap_err(),
        ApiError::NoLabels
    );
    assert_eq!(
        client
            .delete_all::<RoleBinding>(&Scope::Cluster, &control_plane)
            .await
            .unwrap_err(),
        ApiError::Namespaced("RoleBinding")
    );
    assert_eq!(
        client
            .delete_all::<RoleBinding>(&managed, &control_plane)
            .await
            .unwrap_err(),
        ApiError::Namespaced("RoleBinding")
    );
    let seen = fake.seen();
    assert!(seen.iter().all(|seen| seen.method == "DELETE"));
    let paths: Vec<&str> = seen.iter().map(|seen| seen.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/apis/rbac.authorization.k8s.io/v1/namespaces/shop/rolebindings?labelSelector=app.kubernetes.io%2Fmanaged-by%3Dedgerush-operator%2Cgateway.edgerush.dev%2Fcontrol-plane%3Dedge&propagationPolicy=Background",
            "/apis/networking.k8s.io/v1/ingressclasses?labelSelector=gateway.edgerush.dev%2Fcontrol-plane%3Dedge&propagationPolicy=Background",
            "/apis/networking.k8s.io/v1/ingressclasses?labelSelector=gateway.edgerush.dev%2Fcontrol-plane%3Dedge&fieldSelector=metadata.name%3Dedge.web&propagationPolicy=Background",
            "/apis/networking.k8s.io/v1/ingressclasses?labelSelector=gateway.edgerush.dev%2Fcontrol-plane%3Dedge%2Capp.kubernetes.io%2Fmanaged-by%3Dedgerush-operator&propagationPolicy=Background",
            "/apis/rbac.authorization.k8s.io/v1/namespaces/other/rolebindings?labelSelector=gateway.edgerush.dev%2Fcontrol-plane%3Dedge&propagationPolicy=Background",
        ],
        "a refused delete was sent, or one asked for other than it should be"
    );
}

/// Until `done`, or a panic naming `what` after ten seconds.
async fn until(what: &str, done: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never: {what}"));
}

/// No Lease: one is made and held, and renewed; renewals refused, leading stops within the
/// renew deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replica_makes_the_lease_leads_renews_and_stops_when_it_cannot() {
    let made = Arc::new(AtomicBool::new(false));
    let refusing = Arc::new(AtomicBool::new(false));
    let (was_made, refused) = (Arc::clone(&made), Arc::clone(&refusing));
    let fake = Fake::start_by_method(&["127.0.0.1"], move |method, path| {
        let held: Lease = serde_json::from_value(serde_json::json!({
            "apiVersion": "coordination.k8s.io/v1",
            "kind": "Lease",
            "metadata": { "name": "edgerush", "namespace": "edge", "resourceVersion": "2" },
            "spec": { "holderIdentity": "me", "leaseDurationSeconds": 1 },
        }))
        .unwrap();
        let body = serde_json::to_string(&held).unwrap();
        assert!(
            path.starts_with("/apis/coordination.k8s.io/v1/namespaces/edge/leases"),
            "{path}"
        );
        match method {
            "GET" if !was_made.load(Ordering::SeqCst) => {
                answer(404, r#"{"kind":"Status","code":404}"#)
            }
            "GET" => answer(200, &body),
            "POST" => {
                was_made.store(true, Ordering::SeqCst);
                Answer {
                    status: 201,
                    ..answer(200, &body)
                }
            }
            "PUT" if refused.load(Ordering::SeqCst) => {
                answer(409, r#"{"kind":"Status","code":409,"message":"modified"}"#)
            }
            _ => answer(200, &body),
        }
    })
    .await;
    let api = fake.client(&token("controller-lease", "secret"), Timing::default());
    let timing = crate::lease::Timing {
        duration: Duration::from_millis(600),
        renew_deadline: Duration::from_millis(400),
        retry: Duration::from_millis(50),
    };
    let (leading, mut leads) = watch::channel(false);
    let (holding, holder) = watch::channel(None);
    let electing = tokio::spawn(async move {
        crate::lease::elect(
            api,
            "edge",
            "edgerush",
            "me",
            timing,
            &leading,
            Some(&holding),
            |_| {},
            std::future::pending(),
        )
        .await;
    });
    tokio::time::timeout(Duration::from_secs(5), leads.wait_for(|leads| *leads))
        .await
        .expect("never led")
        .unwrap();
    // The holder it wrote, which followers find the leader by.
    assert_eq!(holder.borrow().as_deref(), Some("me"));
    until("renewed", || {
        fake.seen()
            .iter()
            .filter(|seen| seen.method == "PUT")
            .count()
            >= 2
    })
    .await;
    refusing.store(true, Ordering::SeqCst);
    let refused_at = Instant::now();
    tokio::time::timeout(Duration::from_secs(5), leads.wait_for(|leads| !*leads))
        .await
        .expect("led on, its renewals refused")
        .unwrap();
    // Not before its last renewal's deadline.
    assert!(
        refused_at.elapsed() >= Duration::from_millis(300),
        "stopped after {:?}",
        refused_at.elapsed()
    );
    electing.abort();
    let created = fake
        .seen()
        .into_iter()
        .find(|seen| seen.method == "POST")
        .unwrap();
    let created: Lease = serde_json::from_str(&created.body).unwrap();
    assert_eq!(created.spec.unwrap().holder_identity.as_deref(), Some("me"));
}

/// The Lease as the API server answers it, held by `me`.
fn held_by_me() -> String {
    serde_json::to_string(&lease("me", "2")).unwrap()
}

/// Runs an election as `me` against `fake`, held as `timing` says: whether it leads, and the
/// task it runs on.
fn electing(
    fake: &Fake,
    name: &str,
    timing: crate::lease::Timing,
) -> (watch::Receiver<bool>, tokio::task::JoinHandle<()>) {
    let api = fake.client(&token(name, "secret"), Timing::default());
    let (leading, leads) = watch::channel(false);
    let electing = tokio::spawn(async move {
        crate::lease::elect(
            api,
            "edge",
            "edgerush",
            "me",
            timing,
            &leading,
            None,
            |_| {},
            std::future::pending(),
        )
        .await;
    });
    (leads, electing)
}

/// Leading ends at the renew deadline by itself, not at the next look at the Lease: here a
/// minute away, as it is behind a request the API server is slow to answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leading_ends_at_the_renew_deadline_whatever_the_election_waits_on() {
    let fake = Fake::start_by_method(&["127.0.0.1"], |method, _| match method {
        "GET" => answer(404, r#"{"kind":"Status","code":404}"#),
        _ => answer(201, &held_by_me()),
    })
    .await;
    let timing = crate::lease::Timing {
        duration: Duration::from_secs(120),
        renew_deadline: Duration::from_millis(500),
        retry: Duration::from_secs(60),
    };
    let (mut leads, electing) = electing(&fake, "lease-deadline", timing);
    for led in [true, false] {
        tokio::time::timeout(
            Duration::from_secs(5),
            leads.wait_for(|leads| *leads == led),
        )
        .await
        .unwrap_or_else(|_| panic!("never: leading {led}"))
        .unwrap();
    }
    electing.abort();
}

/// The renew deadline counts from when the renewal was sent: the API server may have taken
/// it then, and another replica counts from there, however late the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_renew_deadline_counts_from_when_the_renewal_was_sent() {
    let fake = Fake::start_by_method(&["127.0.0.1"], |method, _| match method {
        "GET" => answer(404, r#"{"kind":"Status","code":404}"#),
        _ => Answer {
            pause: Duration::from_millis(1_200),
            ..answer(201, &held_by_me())
        },
    })
    .await;
    let timing = crate::lease::Timing {
        duration: Duration::from_secs(120),
        renew_deadline: Duration::from_secs(3),
        retry: Duration::from_secs(60),
    };
    let (mut leads, electing) = electing(&fake, "lease-sent", timing);
    tokio::time::timeout(Duration::from_secs(5), leads.wait_for(|leads| *leads))
        .await
        .expect("never led")
        .unwrap();
    let led = Instant::now();
    tokio::time::timeout(Duration::from_secs(5), leads.wait_for(|leads| !*leads))
        .await
        .expect("led on")
        .unwrap();
    // 1.8 s are left of the three; from the answer, it would be all three.
    assert!(
        led.elapsed() < Duration::from_millis(2_500),
        "led for {:?}",
        led.elapsed()
    );
    electing.abort();
}

/// One request the API server never answers does not cost the lead: it is given up in time
/// for another, on another connection, to renew.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lease_request_never_answered_is_given_up_in_time_to_renew() {
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let read = Arc::clone(&reads);
    let fake = Fake::start_by_method(&["127.0.0.1"], move |method, _| match method {
        // The third read hangs.
        "GET" if read.fetch_add(1, Ordering::SeqCst) == 2 => silence(),
        _ => answer(200, &held_by_me()),
    })
    .await;
    let timing = crate::lease::Timing {
        duration: Duration::from_secs(6),
        renew_deadline: Duration::from_secs(4),
        retry: Duration::from_millis(100),
    };
    let (mut leads, electing) = electing(&fake, "lease-hung", timing);
    tokio::time::timeout(Duration::from_secs(5), leads.wait_for(|leads| *leads))
        .await
        .expect("never led")
        .unwrap();
    // Past the hung read, renewed again, and never without the lead meanwhile.
    let renewed = until("renewed past the read that hung", || {
        reads.load(Ordering::SeqCst) >= 6
    });
    tokio::select! {
        () = renewed => {}
        _ = leads.wait_for(|leads| !*leads) => panic!("lost the lead to one hung read"),
    }
    electing.abort();
}

/// Runs an election against `fake` until it leads, then stops it: how long it took to end,
/// and what it failed at.
async fn stopped_leading(fake: &Fake, name: &str) -> (Duration, Vec<ApiError>) {
    let api = fake.client(&token(name, "secret"), Timing::default());
    let timing = crate::lease::Timing {
        duration: Duration::from_secs(6),
        renew_deadline: Duration::from_secs(2),
        retry: Duration::from_secs(60),
    };
    let (leading, mut leads) = watch::channel(false);
    let failures = std::sync::Mutex::new(Vec::new());
    let (stopping, stopped) = tokio::sync::oneshot::channel::<()>();
    let electing = crate::lease::elect(
        api,
        "edge",
        "edgerush",
        "me",
        timing,
        &leading,
        None,
        |error| failures.lock().unwrap().push(error.clone()),
        async {
            let _ = stopped.await;
        },
    );
    let (ended, told) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            async {
                electing.await;
                Instant::now()
            },
            async {
                leads.wait_for(|leads| *leads).await.unwrap();
                stopping.send(()).unwrap();
                Instant::now()
            }
        )
    })
    .await
    .expect("never ended");
    assert!(!*leading.borrow(), "leads on, stopped");
    (ended.duration_since(told), failures.into_inner().unwrap())
}

/// Stopped, a leader gives up the Lease, for another to take at once; written over
/// meanwhile, it reads it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leader_stopped_gives_up_the_lease() {
    let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fake = Fake::start_by_method(&["127.0.0.1"], move |method, _| match method {
        // The first renews; the second, giving it up, is refused.
        "PUT" if writes.fetch_add(1, Ordering::SeqCst) == 1 => {
            answer(409, r#"{"kind":"Status","code":409,"message":"modified"}"#)
        }
        _ => answer(200, &held_by_me()),
    })
    .await;
    let (_, failures) = stopped_leading(&fake, "lease-given-up").await;
    assert_eq!(failures, []);
    let holders: Vec<Option<String>> = fake
        .seen()
        .iter()
        .filter(|seen| seen.method == "PUT")
        .map(|seen| {
            let written: Lease = serde_json::from_str(&seen.body).unwrap();
            written.spec.unwrap().holder_identity
        })
        .collect();
    let holders: Vec<&str> = holders.iter().flatten().map(String::as_str).collect();
    assert_eq!(holders, ["me", "", ""]);
}

/// Stopped with the Lease another's by then, a replica leaves it be.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replica_stopped_leaves_anothers_lease_alone() {
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fake = Fake::start_by_method(&["127.0.0.1"], move |method, _| match method {
        "GET" if reads.fetch_add(1, Ordering::SeqCst) > 0 => {
            answer(200, &serde_json::to_string(&lease("them", "3")).unwrap())
        }
        _ => answer(200, &held_by_me()),
    })
    .await;
    let (_, failures) = stopped_leading(&fake, "lease-anothers").await;
    assert_eq!(failures, []);
    assert_eq!(
        fake.seen()
            .iter()
            .filter(|seen| seen.method == "PUT")
            .count(),
        1
    );
}

/// An API server that no longer answers does not hold up the stop past what a request is
/// given: the Lease then runs out by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lease_that_cannot_be_given_up_holds_up_the_stop_no_longer_than_a_request() {
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fake = Fake::start_by_method(&["127.0.0.1"], move |method, _| match method {
        "GET" if reads.fetch_add(1, Ordering::SeqCst) > 0 => silence(),
        _ => answer(200, &held_by_me()),
    })
    .await;
    let (took, failures) = stopped_leading(&fake, "lease-kept").await;
    assert_eq!(failures, [ApiError::TimedOut]);
    assert!(took < Duration::from_secs(3), "took {took:?}");
}

/// What a leader does is given up as it stops leading, at whatever it waits on, and as the
/// lead goes and comes back; without an election, it is done.
#[tokio::test]
async fn what_a_leader_does_is_given_up_as_it_stops_leading() {
    use crate::lease::while_leading;
    let (leads, mut leading) = watch::channel(true);
    leading.mark_unchanged();
    let some = Some(leading.clone());
    assert_eq!(while_leading(some.as_ref(), async { 7 }).await, Some(7));
    assert_eq!(while_leading(None, async { 7 }).await, Some(7));
    let never = std::future::pending::<u8>;
    let (gone, ()) = tokio::join!(while_leading(some.as_ref(), never()), async {
        leads.send_replace(false);
    });
    assert_eq!(gone, None);
    // Not leading to begin with: not begun.
    let some = Some(leads.subscribe());
    assert_eq!(while_leading(some.as_ref(), async { 7 }).await, None);
    leads.send_replace(true);
    // Lost and won again before it looks: another may have led between.
    let some = Some(leads.subscribe());
    let (gone, ()) = tokio::join!(while_leading(some.as_ref(), never()), async {
        leads.send_replace(false);
        leads.send_replace(true);
    });
    assert_eq!(gone, None);
}

/// A watch held open, saying nothing.
fn held_open() -> Answer {
    Answer {
        status: 200,
        chunks: vec![Bytes::from_static(b"\n")],
        pause: Duration::from_secs(60),
    }
}

/// `api`'s first page of slices in `shop`.
async fn listed(api: &ApiServer) -> Result<List<EndpointSlice>, ApiError> {
    api.list(&namespace("shop"), EndpointSlice::PAGE, None)
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_connection_is_opened_once_each_is_at_its_stream_limit() {
    let fake = Fake::start_with_streams(&["127.0.0.1"], 10, |_, path| {
        if path.contains("watch=true") {
            held_open()
        } else {
            answer(200, &list("7", None))
        }
    })
    .await;
    let api = fake.client(&token("streams", "secret"), Timing::default());
    let opened = || fake.connections.load(Ordering::SeqCst);
    let watch = || async {
        api.watch::<EndpointSlice>(&namespace("shop"), "7")
            .await
            .unwrap()
    };
    // Asked for together, before there is a connection: one is opened for them all.
    let together = tokio::join!(watch(), watch(), watch(), watch(), watch());
    assert_eq!(opened(), 1);
    let mut watches = Vec::from(<[_; 5]>::from(together));
    for _ in 0..5 {
        watches.push(watch().await);
    }
    assert_eq!(opened(), 1, "opened another while the first had room");
    // The first is full: a list, a write's kind of request, opens another, and the watches
    // after it share that one.
    listed(&api).await.unwrap();
    assert_eq!(opened(), 2);
    for _ in 0..10 {
        watches.push(watch().await);
    }
    assert_eq!(opened(), 2);
    // A stream ended leaves its place to the next.
    watches.remove(0);
    listed(&api).await.unwrap();
    watches.push(watch().await);
    assert_eq!(opened(), 2);
    listed(&api).await.unwrap();
    assert_eq!(opened(), 3);
}

/// The port of a path to `to` that carries connections until it is told to go silent: those
/// on it then carry nothing more, and are not closed, as through a node that is lost; those
/// made after are carried.
async fn path_that_goes_silent(to: std::net::SocketAddr) -> (u16, tokio::sync::watch::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (silence, silent) = tokio::sync::watch::channel(());
    tokio::spawn(async move {
        loop {
            let (mut near, _) = listener.accept().await.unwrap();
            let mut far = tokio::net::TcpStream::connect(to).await.unwrap();
            let mut silent = silent.clone();
            silent.borrow_and_update();
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut near, &mut far) => {}
                    _ = silent.changed() => std::future::pending::<()>().await,
                }
            });
        }
    });
    (port, silence)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_a_request_took_too_long_on_takes_no_more() {
    let fake = Fake::start(&["127.0.0.1"], |_| answer(200, &list("7", None))).await;
    let (port, silence) = path_that_goes_silent(fake.address).await;
    // The PINGs too far apart to find it first.
    let timing = Timing {
        answer: Duration::from_secs(2),
        ..Timing::default()
    };
    let token = token("silent", "secret");
    let api = ApiServer::new("127.0.0.1", port, &fake.authority, token, timing).unwrap();
    listed(&api).await.unwrap();
    silence.send_replace(());
    assert_eq!(listed(&api).await.unwrap_err(), ApiError::TimedOut);
    listed(&api).await.unwrap();
    assert_eq!(fake.connections.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_on_a_connection_left_goes_on() {
    let fake = Fake::start(&["127.0.0.1"], |path| {
        if path.contains("watch=true") {
            Answer {
                status: 200,
                chunks: vec![Bytes::from(format!(
                    "{{\"type\":\"ADDED\",\"object\":{SLICE}}}\n"
                ))],
                pause: Duration::from_secs(3),
            }
        } else {
            held_open()
        }
    })
    .await;
    let timing = Timing {
        answer: Duration::from_secs(1),
        ..Timing::default()
    };
    let api = fake.client(&token("left", "secret"), timing);
    let mut events = api
        .watch::<EndpointSlice>(&namespace("shop"), "3")
        .await
        .unwrap();
    // Its head comes, and its body never does.
    assert_eq!(listed(&api).await.unwrap_err(), ApiError::TimedOut);
    assert!(matches!(
        events.next().await,
        Some(Ok(WatchEvent::Added(_)))
    ));
    let _another = api
        .watch::<EndpointSlice>(&namespace("shop"), "3")
        .await
        .unwrap();
    assert_eq!(fake.connections.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_connection_is_found_by_its_ping_and_what_is_on_it_fails() {
    let fake = Fake::start(&["127.0.0.1"], |path| {
        if path.contains("watch=true") {
            held_open()
        } else {
            answer(200, &list("7", None))
        }
    })
    .await;
    let (port, silence) = path_that_goes_silent(fake.address).await;
    let timing = Timing {
        ping: Duration::from_millis(100),
        pong: Duration::from_secs(2),
        ..Timing::default()
    };
    let token = token("ping", "secret");
    let api = ApiServer::new("127.0.0.1", port, &fake.authority, token, timing).unwrap();
    let mut events = api
        .watch::<EndpointSlice>(&namespace("shop"), "7")
        .await
        .unwrap();
    // Answered, PINGs leave it be.
    timeout(Duration::from_secs(1), events.next())
        .await
        .unwrap_err();
    silence.send_replace(());
    let failed = timeout(Duration::from_secs(20), events.next())
        .await
        .expect("a watch on a silent connection went on");
    assert!(matches!(failed, Some(Err(ApiError::Http(_)))), "{failed:?}");
    listed(&api).await.unwrap();
    assert_eq!(fake.connections.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_event_is_bounded_wherever_its_line_ends() {
    // One byte more than an event may be, its line's end with the last of it or after.
    let whole = [vec![b' '; MOST_EVENT_BYTES + 1], b"\n".to_vec()].concat();
    for at in [MOST_EVENT_BYTES, MOST_EVENT_BYTES + 1] {
        let (first, rest) = whole.split_at(at);
        let chunks = vec![Bytes::copy_from_slice(first), Bytes::copy_from_slice(rest)];
        let fake = Fake::start(&["127.0.0.1"], move |_| Answer {
            status: 200,
            chunks: chunks.clone(),
            pause: Duration::from_millis(100),
        })
        .await;
        let api = fake.client(&token("line", "secret"), Timing::default());
        let mut events = api
            .watch::<EndpointSlice>(&namespace("shop"), "1")
            .await
            .unwrap();
        assert!(matches!(
            events.next().await,
            Some(Err(ApiError::TooLarge("a watch's event", MOST_EVENT_BYTES)))
        ));
    }
}

#[test]
fn retry_after_is_read_in_seconds_of_a_busy_or_failing_answer() {
    let said = |status: u16, value: &'static str| {
        let headers = [(RETRY_AFTER, http::HeaderValue::from_static(value))]
            .into_iter()
            .collect();
        retry_after(StatusCode::from_u16(status).unwrap(), &headers)
    };
    assert_eq!(said(429, "1"), Some(Duration::from_secs(1)));
    assert_eq!(said(503, "30"), Some(Duration::from_secs(30)));
    assert_eq!(said(403, "30"), None);
    // A minute is the most it is heeded for, however long it says.
    assert_eq!(said(429, "60"), Some(Duration::from_secs(60)));
    assert_eq!(said(429, "61"), Some(Duration::from_secs(60)));
    assert_eq!(
        said(503, "18446744073709551615"),
        Some(Duration::from_secs(60))
    );
    // A date, which the API server never writes, or anything else.
    assert_eq!(said(429, "Fri, 25 Dec 2026 00:00:00 GMT"), None);
    assert_eq!(said(429, "-1"), None);
    assert_eq!(
        retry_after(StatusCode::TOO_MANY_REQUESTS, &HeaderMap::new()),
        None
    );
}
