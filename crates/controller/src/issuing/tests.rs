#![allow(
    clippy::unwrap_used,
    reason = "tests: an authority that cannot be made is a broken test"
)]

use super::*;
use edgerush_certificates::authority::{AUTHORITY_SECONDS, LEAF_SECONDS};
use edgerush_certificates::{Identity, spiffe_id as id_of};
use edgerush_kubernetes::Timing;
use edgerush_kubernetes::testing::{Answer, Fake, answer, silence, token};
use std::cell::RefCell;

fn issuer(kind: Kind) -> Issuer {
    Issuer {
        namespace: "edge".to_owned(),
        scope: crate::WatchScope::Parts(vec![
            Scope::Namespace("edge".to_owned()),
            Scope::Namespace("shop".to_owned()),
        ]),
        control_plane: "payments".to_owned(),
        cluster_domain: "cluster.local".to_owned(),
        authority: "edgerush-controller-payments-authority".to_owned(),
        kind,
    }
}

/// Now, a few seconds on: the test's own certificates are valid from the second they are
/// made, which may come after the clock was read.
fn now() -> i64 {
    unix_now() + 5
}

/// DataPlane `name` of ControlPlane `control_plane`, its Accepted condition `accepted` if
/// any, as of generation 1, at generation 2.
fn data_plane(name: &str, control_plane: &str, accepted: Option<&str>) -> DataPlane {
    let status = accepted.map_or(String::new(), |status| {
        format!(
            "status:\n  conditions:\n    - {{ type: Accepted, status: \"{status}\", reason: R, message: \"\", lastTransitionTime: \"2026-11-13T10:00:00Z\", observedGeneration: 1 }}\n"
        )
    });
    serde_saphyr::from_str(&format!(
        "metadata: {{ name: {name}, namespace: edge, generation: 2, uid: uid-{name} }}\nspec:\n  controlPlaneRef: {{ name: {control_plane} }}\n  ingress: {{ httpPort: 80, httpsPort: 443 }}\n{status}"
    ))
    .unwrap()
}

#[test]
fn each_workload_is_known_by_its_service_accounts_id_in_its_control_planes_trust_domain() {
    let issuer = issuer(Kind::Made);
    let own = issuer.own_leaf();
    assert_eq!(own.common_name, "edgerush-controller-payments");
    assert_eq!(
        own.dns,
        [
            "edgerush-controller-payments.edge.svc",
            "edgerush-controller-payments.edge.svc.cluster.local"
        ]
    );
    assert_eq!(
        own.spiffe_id,
        "spiffe://payments.cluster.local/ns/edge/sa/edgerush-controller-payments"
    );
    let web = issuer.data_plane_leaf("edge", "web");
    assert!(web.dns.is_empty());
    assert_eq!(
        web.spiffe_id,
        "spiffe://payments.cluster.local/ns/edge/sa/edgerush-proxy-web"
    );
}

/// One generated for a Gateway of another namespace (05 §3) is known by its
/// ServiceAccount there.
#[test]
fn a_generated_data_plane_is_known_by_its_service_account_in_its_gateways_namespace() {
    let web = issuer(Kind::Made).data_plane_leaf("shop", "web-payments");
    assert_eq!(
        web.spiffe_id,
        "spiffe://payments.cluster.local/ns/shop/sa/edgerush-proxy-web-payments"
    );
}

/// What the shipped admission policy lets it write beyond its own namespace (05 §2).
#[test]
fn a_secret_is_labelled_with_its_control_planes_name_and_namespace() {
    let authority = Authority::make("payments", now()).unwrap();
    let object = secret(
        &issuer(Kind::Made),
        "s",
        "shop",
        &authority.written(),
        None,
        None,
    );
    assert_eq!(
        object.metadata.labels.unwrap(),
        BTreeMap::from([
            (
                "app.kubernetes.io/managed-by".to_owned(),
                "edgerush-controller".to_owned()
            ),
            (
                "gateway.edgerush.dev/control-plane".to_owned(),
                "payments".to_owned()
            ),
            (
                "gateway.edgerush.dev/control-plane-namespace".to_owned(),
                "edge".to_owned()
            ),
        ])
    );
}

#[test]
fn a_secret_holds_what_is_written_as_cert_manager_writes_one() {
    let authority = Authority::make("payments", now()).unwrap();
    let held = authority.written();
    let object = secret(
        &issuer(Kind::Made),
        "s",
        "edge",
        &held,
        None,
        Some("7".to_owned()),
    );
    assert_eq!(object.type_.as_deref(), Some("kubernetes.io/tls"));
    assert_eq!(object.metadata.resource_version.as_deref(), Some("7"));
    let keys: Vec<&String> = object.data.as_ref().unwrap().keys().collect();
    assert_eq!(keys, ["ca.crt", "tls.crt", "tls.key"]);
    assert_eq!(written(&object), Some(held));
    let mut missing = object;
    missing.data.as_mut().unwrap().remove("ca.crt");
    assert_eq!(written(&missing), None);
}

#[test]
fn only_a_leader_makes_or_signs_again_and_a_provided_authority_is_only_read() {
    let now = now();
    let made = issuer(Kind::Made);
    assert!(matches!(step(&made, None, now, true), Step::Make(_)));
    let Step::Wait(why) = step(&made, None, now, false) else {
        panic!("a follower made it");
    };
    assert!(why.contains("which the leader makes"), "{why}");
    let Step::Wait(why) = step(&issuer(Kind::Provided), None, now, true) else {
        panic!("a provided authority made");
    };
    assert!(why.contains("the authority provided is not there"), "{why}");
    // There, it is read; due, the leader alone signs it again, as of its version.
    let fresh = Authority::make("payments", now).unwrap().written();
    let found = secret(
        &made,
        &made.authority,
        "edge",
        &fresh,
        None,
        Some("3".to_owned()),
    );
    assert!(matches!(
        step(&made, Some(&found), now, true),
        Step::Ready(_)
    ));
    let old = Authority::make("payments", now - AUTHORITY_SECONDS + 86_400)
        .unwrap()
        .written();
    let old = secret(
        &made,
        &made.authority,
        "edge",
        &old,
        None,
        Some("4".to_owned()),
    );
    let Step::Resign(again, version) = step(&made, Some(&old), now, true) else {
        panic!("not signed again");
    };
    assert_eq!(version.as_deref(), Some("4"));
    assert!(!again.due(now));
    assert!(matches!(
        step(&made, Some(&old), now, false),
        Step::Ready(_)
    ));
    // What cannot be read is said, and nothing written over it.
    let mut broken = found;
    broken.data.as_mut().unwrap().remove("tls.key");
    let Step::Wait(why) = step(&made, Some(&broken), now, true) else {
        panic!("an unreadable authority used");
    };
    assert!(why.contains("cannot be read"), "{why}");
}

#[test]
fn a_certificate_is_issued_again_at_half_its_life_or_once_its_bundle_changes() {
    let now = now();
    let authority = Authority::make("payments", now).unwrap();
    let leaf = issuer(Kind::Made).data_plane_leaf("edge", "web");
    assert!(reissue(None, &authority, now));
    let issued = authority.issue(&leaf, now).unwrap();
    assert!(!reissue(Some(&issued), &authority, now));
    assert!(reissue(Some(&issued), &authority, now + LEAF_SECONDS / 2));
    // Another authority's, or of another bundle, as once the authority is signed again.
    let other = Authority::make("payments", now).unwrap();
    assert!(reissue(Some(&issued), &other, now));
    let again = authority.resign(now).unwrap();
    assert!(reissue(Some(&issued), &again, now));
}

/// A provided authority replaced by one of a new key: the control plane's own certificate
/// of the one before is kept, trusting both, until the switch, and only then signed anew,
/// so that a workload still trusting the one before alone never refuses it.
#[test]
fn its_own_certificate_of_a_replaced_authority_is_kept_until_the_switch() {
    let now = now();
    let root = edgerush_certificates::testing::Authority::new("platform root");
    let provided = |name: &str| {
        let intermediate = root.issue_authority(name);
        Authority::read(
            &Written {
                certificate: intermediate.chain,
                key: intermediate.key,
                bundle: root.pem(),
            },
            Kind::Provided,
            now,
        )
        .unwrap()
    };
    let old = provided("payments");
    let leaf = issuer(Kind::Provided).own_leaf();
    let held = old.issue(&leaf, now).unwrap();
    assert_eq!(own_step(Some(&held), &old, now, None), Own::Keep);
    assert_eq!(own_step(None, &old, now, None), Own::Issue);
    let new = provided("payments").trusting(&[&held.bundle], now);
    let switch_at = Some(now + SWITCH_AFTER);
    let Own::Rebundle(kept) = own_step(Some(&held), &new, now, switch_at) else {
        panic!("not kept");
    };
    assert_eq!(
        (&kept.certificate, &kept.key),
        (&held.certificate, &held.key)
    );
    assert_eq!(kept.bundle, new.trusted_pem());
    assert_eq!(own_step(Some(&kept), &new, now + 60, switch_at), Own::Keep);
    assert_eq!(
        own_step(Some(&kept), &new, now + SWITCH_AFTER, switch_at),
        Own::Issue
    );
    // Of an authority it no longer trusts at all, signed anew at once.
    let unrelated = provided("payments");
    assert_eq!(
        own_step(Some(&held), &unrelated, now, switch_at),
        Own::Issue
    );
}

#[test]
fn the_data_planes_kept_are_its_own_control_planes_ever_accepted() {
    let planes = [
        data_plane("web", "payments", Some("True")),
        data_plane("api", "payments", None),
        data_plane("refused", "payments", Some("False")),
        data_plane("other", "shop", Some("True")),
    ];
    let names: Vec<&str> = served(&issuer(Kind::Made), &planes)
        .iter()
        .map(|data_plane| data_plane.metadata.name.as_deref().unwrap())
        .collect();
    // Accepted as of generation 1, at 2: still served, so still kept.
    assert_eq!(names, ["web"]);
}

/// One of another namespace is its only where it names the ControlPlane's namespace too,
/// as one generated for a Gateway there does (05 §3).
#[test]
fn a_data_plane_of_another_namespace_is_kept_where_it_names_the_control_planes_namespace() {
    let of = |name: &str, control_plane: &str| -> DataPlane {
        serde_saphyr::from_str(&format!(
            "metadata: {{ name: {name}, namespace: shop, generation: 1, uid: uid-{name} }}\nspec:\n  controlPlaneRef: {control_plane}\n  gatewayRef: {{ name: web }}\nstatus:\n  conditions:\n    - {{ type: Accepted, status: \"True\", reason: R, message: \"\", lastTransitionTime: \"2026-11-13T10:00:00Z\", observedGeneration: 1 }}\n"
        ))
        .unwrap()
    };
    let planes = [
        of("web-payments", "{ name: payments, namespace: edge }"),
        of("shops-own", "{ name: payments }"),
        of("elsewhere", "{ name: payments, namespace: blog }"),
    ];
    let names: Vec<&str> = served(&issuer(Kind::Made), &planes)
        .iter()
        .map(|data_plane| data_plane.metadata.name.as_deref().unwrap())
        .collect();
    assert_eq!(names, ["web-payments"]);
}

/// A list of `items`, of `kind`.
fn page(kind: &str, items: &[serde_json::Value]) -> Answer {
    answer(
        200,
        &serde_json::json!({ "kind": format!("{kind}List"), "metadata": { "resourceVersion": "5" }, "items": items }).to_string(),
    )
}

fn open() -> Answer {
    Answer {
        status: 200,
        chunks: vec![bytes::Bytes::from_static(b"\n")],
        pause: Duration::from_secs(60),
    }
}

/// Runs [`issue`] against a fake that lists `secrets` and `planes` in `edge` and answers
/// every write 201, and the ControlPlane's status applied 200, until `done` holds of what it
/// said and what it was asked.
async fn run(
    name: &str,
    secrets: Vec<serde_json::Value>,
    planes: Vec<serde_json::Value>,
    leads: bool,
    done: impl Fn(&[String], &Fake, &Option<Written>) -> bool,
) -> (Fake, Vec<String>, Option<Written>) {
    run_as(name, Kind::Made, secrets, planes, leads, done).await
}

/// [`run`], of an authority of `kind`.
async fn run_as(
    name: &str,
    kind: Kind,
    secrets: Vec<serde_json::Value>,
    planes: Vec<serde_json::Value>,
    leads: bool,
    done: impl Fn(&[String], &Fake, &Option<Written>) -> bool,
) -> (Fake, Vec<String>, Option<Written>) {
    let (fake, said, own, _) = run_sharing(
        name,
        kind,
        (secrets, planes, Vec::new()),
        leads,
        |said, fake, own, _| done(said, fake, own),
    )
    .await;
    (fake, said, own)
}

/// What [`run_sharing`] lists: Secrets, DataPlanes and ControlPlanes.
type Listing = (
    Vec<serde_json::Value>,
    Vec<serde_json::Value>,
    Vec<serde_json::Value>,
);

/// [`run_as`], its namespace's ControlPlanes listed too, until `done` holds of what was
/// handed on for the configs that share counts as well; and that too.
async fn run_sharing(
    name: &str,
    kind: Kind,
    (secrets, planes, control_planes): Listing,
    leads: bool,
    done: impl Fn(&[String], &Fake, &Option<Written>, &Sharing) -> bool,
) -> (Fake, Vec<String>, Option<Written>, Arc<Sharing>) {
    let fake = Fake::start_by_method(&["127.0.0.1"], move |method, path| {
        if path.contains("watch=true") {
            return open();
        }
        // Each object in its namespace's list: `edge`, the control plane's, or `shop`.
        let of = |objects: &[serde_json::Value], namespace: &str| -> Vec<serde_json::Value> {
            objects
                .iter()
                .filter(|object| object["metadata"]["namespace"] == namespace)
                .cloned()
                .collect()
        };
        match (method, path) {
            ("GET", path) if path.starts_with("/api/v1/namespaces/edge/secrets?") => {
                page("Secret", &of(&secrets, "edge"))
            }
            ("GET", path) if path.starts_with("/api/v1/namespaces/shop/secrets?") => {
                page("Secret", &of(&secrets, "shop"))
            }
            ("GET", path)
                if path.starts_with(
                    "/apis/gateway.edgerush.dev/v1alpha1/namespaces/edge/dataplanes?",
                ) =>
            {
                page("DataPlane", &of(&planes, "edge"))
            }
            ("GET", path)
                if path.starts_with(
                    "/apis/gateway.edgerush.dev/v1alpha1/namespaces/shop/dataplanes?",
                ) =>
            {
                page("DataPlane", &of(&planes, "shop"))
            }
            ("GET", path)
                if path.starts_with(
                    "/apis/gateway.edgerush.dev/v1alpha1/namespaces/edge/controlplanes?",
                ) =>
            {
                page("ControlPlane", &control_planes)
            }
            ("POST" | "PUT", _) => answer(201, "{}"),
            ("PATCH", path) if path.starts_with(STATUS) => answer(200, "{}"),
            _ => answer(500, ""),
        }
    })
    .await;
    let api = fake.client(&token(name, "secret"), Timing::default());
    let lines: Rc<RefCell<Vec<String>>> = Rc::default();
    let (own, mut held) = watch::channel(None);
    let (sharing_out, mut shared) = watch::channel(Arc::new(Sharing::default()));
    let (_lead, leading) = watch::channel(leads);
    let local = tokio::task::LocalSet::new();
    let heard = Rc::clone(&lines);
    let owned = local
        .run_until(async {
            let issuing = tokio::task::spawn_local(issue(
                api,
                issuer(kind),
                Some(leading),
                own,
                sharing_out,
                move |line| heard.borrow_mut().push(line.to_owned()),
            ));
            tokio::time::timeout(Duration::from_secs(10), async {
                while !done(
                    &lines.borrow(),
                    &fake,
                    &held.borrow_and_update().clone(),
                    &shared.borrow_and_update(),
                ) {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("never done: {:?}", lines.borrow()));
            issuing.abort();
            (held.borrow().clone(), Arc::clone(&shared.borrow()))
        })
        .await;
    let said = lines.borrow().clone();
    (fake, said, owned.0, owned.1)
}

fn json<T: serde::Serialize>(value: &T) -> serde_json::Value {
    serde_json::to_value(value).unwrap()
}

/// Where its ControlPlane's status is applied.
const STATUS: &str = "/apis/gateway.edgerush.dev/v1alpha1/namespaces/edge/controlplanes/payments/status?fieldManager=edgerush-controller&force=true";

/// The bundles published in its ControlPlane's status, each as applied.
fn published(fake: &Fake) -> Vec<String> {
    fake.seen()
        .into_iter()
        .filter(|seen| seen.method == "PATCH" && seen.path == STATUS)
        .map(|seen| {
            let body: serde_json::Value = serde_json::from_str(&seen.body).unwrap();
            assert_eq!(body["kind"], "ControlPlane");
            // Nothing but its own field: the operator's conditions are left to it.
            assert_eq!(
                body["status"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .collect::<Vec<_>>(),
                ["authority"]
            );
            body["status"]["authority"]["bundle"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_leader_alone_publishes_its_authority_s_bundle_once() {
    let authority = Authority::make("payments", now()).unwrap();
    let stored = secret(
        &issuer(Kind::Made),
        "edgerush-controller-payments-authority",
        "edge",
        &authority.written(),
        None,
        Some("2".to_owned()),
    );
    let (fake, said, own) = run(
        "issuing-publish",
        vec![json(&stored)],
        Vec::new(),
        true,
        |said, _, own| own.is_some() && said.iter().any(|line| line.contains("published")),
    )
    .await;
    assert_eq!(
        said.iter()
            .filter(|line| line.contains("published"))
            .collect::<Vec<_>>(),
        ["authority's bundle published in the status of ControlPlane edge/payments"]
    );
    // What its own certificate is trusted by, which the webhook is served with.
    let bundle = authority.trusted_pem();
    assert_eq!(published(&fake), std::slice::from_ref(&bundle));
    assert_eq!(own.unwrap().bundle, bundle);
    let (fake, said, own) = run(
        "issuing-publish-follower",
        vec![json(&stored)],
        Vec::new(),
        false,
        |_, _, own| own.is_some(),
    )
    .await;
    assert!(
        published(&fake).is_empty(),
        "a follower published: {said:?}"
    );
    assert!(own.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leader_makes_the_authority_and_a_follower_waits_on_it() {
    let posted = |fake: &Fake| {
        fake.seen()
            .into_iter()
            .filter(|seen| seen.method == "POST")
            .collect::<Vec<_>>()
    };
    let (fake, _, own) = run(
        "issuing-make",
        Vec::new(),
        Vec::new(),
        true,
        |_, fake, _| !posted(fake).is_empty(),
    )
    .await;
    let posts = posted(&fake);
    assert_eq!(posts[0].path, "/api/v1/namespaces/edge/secrets");
    let made: Secret = serde_json::from_str(&posts[0].body).unwrap();
    assert_eq!(
        made.metadata.name.as_deref(),
        Some("edgerush-controller-payments-authority")
    );
    let held = written(&made).unwrap();
    assert!(Authority::read(&held, Kind::Made, now()).is_ok());
    // Nothing is signed with an authority not yet read back.
    assert_eq!(own, None);
    let (fake, said, own) = run(
        "issuing-follow",
        Vec::new(),
        Vec::new(),
        false,
        |said, _, _| {
            said.iter()
                .any(|line| line.contains("which the leader makes"))
        },
    )
    .await;
    assert!(posted(&fake).is_empty(), "a follower wrote: {said:?}");
    assert_eq!(own, None);
}

/// A DataPlane generated for a Gateway of namespace `shop` (05 §3) has its certificate
/// written there, of its ServiceAccount there, labelled as the admission policy asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_generated_data_planes_certificate_is_written_in_its_gateways_namespace() {
    let authority = Authority::make("payments", now()).unwrap();
    let stored = secret(
        &issuer(Kind::Made),
        "edgerush-controller-payments-authority",
        "edge",
        &authority.written(),
        None,
        Some("2".to_owned()),
    );
    let planes = vec![json(&serde_json::json!({
        "metadata": { "name": "web-payments", "namespace": "shop", "generation": 1, "uid": "uid-web" },
        "spec": { "controlPlaneRef": { "name": "payments", "namespace": "edge" }, "gatewayRef": { "name": "web" } },
        "status": { "conditions": [{ "type": "Accepted", "status": "True", "reason": "R", "message": "", "lastTransitionTime": "2026-11-13T10:00:00Z", "observedGeneration": 1 }] },
    }))];
    let (fake, said, _) = run(
        "issuing-generated",
        vec![json(&stored)],
        planes,
        true,
        |said, _, _| {
            said.iter()
                .any(|line| line.contains("certificate of DataPlane shop/web-payments written"))
        },
    )
    .await;
    let posts: Vec<_> = fake
        .seen()
        .into_iter()
        .filter(|seen| seen.method == "POST")
        .collect();
    // As with the key secrets below, a pass that a listing coming late sets off writes it
    // again, which an API server would refuse as a conflict: the first is the one looked at.
    let Some(post) = posts.first() else {
        panic!("no Secret made: {said:?}");
    };
    let made: Secret = serde_json::from_str(&post.body).unwrap();
    assert!(
        posts.iter().all(|again| again.path == post.path)
            && posted_secrets(&fake)
                .iter()
                .all(|again| again.metadata.name == made.metadata.name),
        "{posts:?} {said:?}"
    );
    assert_eq!(post.path, "/api/v1/namespaces/shop/secrets");
    assert_eq!(
        made.metadata.name.as_deref(),
        Some("edgerush-proxy-web-payments-identity")
    );
    let labels = made.metadata.labels.clone().unwrap();
    assert_eq!(labels["gateway.edgerush.dev/control-plane"], "payments");
    assert_eq!(
        labels["gateway.edgerush.dev/control-plane-namespace"],
        "edge"
    );
    let issued = written(&made).unwrap();
    let leaf = Identity::read(&edgerush_config::Certificate {
        chain: issued.certificate,
        key: issued.key,
    })
    .unwrap()
    .leaf;
    assert_eq!(
        id_of(&leaf).as_deref(),
        Some("spiffe://payments.cluster.local/ns/shop/sa/edgerush-proxy-web-payments")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn its_own_certificate_is_signed_and_each_data_planes_written_by_the_leader() {
    let authority = Authority::make("payments", now()).unwrap();
    let stored = secret(
        &issuer(Kind::Made),
        "edgerush-controller-payments-authority",
        "edge",
        &authority.written(),
        None,
        Some("2".to_owned()),
    );
    let planes = vec![json(&serde_json::json!({
        "metadata": { "name": "web", "namespace": "edge", "generation": 1, "uid": "uid-web" },
        "spec": { "controlPlaneRef": { "name": "payments" }, "ingress": { "httpPort": 80, "httpsPort": 443 } },
        "status": { "conditions": [{ "type": "Accepted", "status": "True", "reason": "R", "message": "", "lastTransitionTime": "2026-11-13T10:00:00Z", "observedGeneration": 1 }] },
    }))];
    let wrote = |fake: &Fake| fake.seen().into_iter().any(|seen| seen.method == "POST");
    let (fake, said, own) = run(
        "issuing-identities",
        vec![json(&stored)],
        planes.clone(),
        true,
        |said, _, own| {
            own.is_some()
                && said
                    .iter()
                    .any(|line| line.contains("certificate of DataPlane edge/web written"))
        },
    )
    .await;
    // Its own: of its Service's names and its ID, trusted by the authority.
    let own = own.unwrap();
    assert!(authority.trusts(&own, now()));
    let identity = Identity::read(&edgerush_config::Certificate {
        chain: own.certificate.clone(),
        key: own.key.clone(),
    })
    .unwrap();
    assert!(identity.covers("edgerush-controller-payments.edge.svc"));
    // The DataPlane's, owned by it, of its own ID.
    let post = fake
        .seen()
        .into_iter()
        .find(|seen| seen.method == "POST")
        .unwrap();
    assert_eq!(post.path, "/api/v1/namespaces/edge/secrets");
    let written_secret: Secret = serde_json::from_str(&post.body).unwrap();
    assert_eq!(
        written_secret.metadata.name.as_deref(),
        Some("edgerush-proxy-web-identity")
    );
    let owners = written_secret.metadata.owner_references.clone().unwrap();
    assert_eq!(
        (owners[0].kind.as_str(), owners[0].uid.as_str()),
        ("DataPlane", "uid-web")
    );
    let issued = written(&written_secret).unwrap();
    assert!(authority.trusts(&issued, now()));
    let leaf = Identity::read(&edgerush_config::Certificate {
        chain: issued.certificate.clone(),
        key: issued.key.clone(),
    })
    .unwrap()
    .leaf;
    assert_eq!(
        id_of(&leaf).as_deref(),
        Some("spiffe://payments.cluster.local/ns/edge/sa/edgerush-proxy-web")
    );
    assert!(
        said.iter()
            .any(|line| line.contains("certificate of DataPlane edge/web written")),
        "{said:?}"
    );
    // A follower signs its own, and writes nothing.
    let (fake, said, own) = run(
        "issuing-identities-follower",
        vec![json(&stored)],
        planes,
        false,
        |_, _, own| own.is_some(),
    )
    .await;
    assert!(!wrote(&fake), "a follower wrote: {said:?}");
    assert!(own.is_some());
}

/// The platform's authority replaced by one of a new key, a DataPlane's Secret holding a
/// certificate of the one before: the one before is remembered from that Secret and trusted
/// beside the new, by the stream and in the DataPlane's certificate written again (05 §2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_provided_authority_is_remembered_from_its_workloads_secrets() {
    let now = now();
    let root = edgerush_certificates::testing::Authority::new("platform root");
    let intermediate = |name: &str| {
        let made = root.issue_authority(name);
        Written {
            certificate: made.chain,
            key: made.key,
            bundle: root.pem(),
        }
    };
    let old = Authority::read(&intermediate("payments"), Kind::Provided, now).unwrap();
    let held = old
        .issue(&issuer(Kind::Provided).data_plane_leaf("edge", "web"), now)
        .unwrap();
    let replaced = intermediate("payments");
    let secrets = vec![
        json(&secret(
            &issuer(Kind::Made),
            "edgerush-controller-payments-authority",
            "edge",
            &replaced,
            None,
            Some("9".to_owned()),
        )),
        json(&secret(
            &issuer(Kind::Made),
            "edgerush-proxy-web-identity",
            "edge",
            &held,
            None,
            Some("3".to_owned()),
        )),
    ];
    let planes = vec![json(&serde_json::json!({
        "metadata": { "name": "web", "namespace": "edge", "generation": 1, "uid": "uid-web" },
        "spec": { "controlPlaneRef": { "name": "payments" }, "ingress": { "httpPort": 80, "httpsPort": 443 } },
        "status": { "conditions": [{ "type": "Accepted", "status": "True", "reason": "R", "message": "", "lastTransitionTime": "2026-11-13T10:00:00Z", "observedGeneration": 1 }] },
    }))];
    let (fake, said, own) = run_as(
        "issuing-rotation",
        Kind::Provided,
        secrets,
        planes,
        true,
        |said, fake, own| {
            own.is_some()
                && said
                    .iter()
                    .any(|line| line.contains("certificate of DataPlane edge/web written"))
                // Not before its ControlPlanes are listed, which may be after that.
                && !published(fake).is_empty()
        },
    )
    .await;
    let new = Authority::read(&replaced, Kind::Provided, now).unwrap();
    // The stream trusts both: the DataPlane's certificate of the one before is let in.
    let own = own.unwrap();
    let both = Authority::read(&replaced, Kind::Provided, now)
        .unwrap()
        .trusting(&[&held.bundle], now)
        .trusted_pem();
    assert_eq!(own.bundle, both, "{said:?}");
    // And so does the webhook's registration, by the bundle published.
    assert_eq!(published(&fake), std::slice::from_ref(&both));
    // Its certificate, written again of the new, trusting both until it is mounted.
    let put = fake
        .seen()
        .into_iter()
        .find(|seen| seen.method == "PUT")
        .unwrap();
    let rewritten: Secret = serde_json::from_str(&put.body).unwrap();
    let rewritten = written(&rewritten).unwrap();
    assert_eq!(rewritten.bundle, both);
    assert!(new.signed(&rewritten, now));
}

/// ControlPlane `payments` of `edge`, at generation 2, declaring the rate-limiting service
/// or not, the operator's `Accepted` of status `accepted` as of `observed`, if any.
fn control_plane(service: bool, accepted: Option<(&str, i64)>) -> serde_json::Value {
    let mut spec = serde_json::json!({});
    if service {
        spec = serde_json::json!({ "rateLimiting": { "service": {} } });
    }
    let mut object = serde_json::json!({
        "apiVersion": "gateway.edgerush.dev/v1alpha1",
        "kind": "ControlPlane",
        "metadata": { "name": "payments", "namespace": "edge", "generation": 2, "uid": "uid-payments" },
        "spec": spec,
    });
    if let Some((status, observed)) = accepted {
        object["status"] = serde_json::json!({ "conditions": [{ "type": "Accepted", "status": status, "reason": "R", "message": "", "lastTransitionTime": "2026-11-13T10:00:00Z", "observedGeneration": observed }] });
    }
    object
}

fn read_control_plane(value: serde_json::Value) -> ControlPlane {
    serde_json::from_value(value).unwrap()
}

/// DataPlane `name` of `edge`, of ControlPlane `payments`, accepted, of rate-limiting mode
/// `mode` if any.
fn plane_json(name: &str, mode: Option<&str>) -> serde_json::Value {
    let mut spec = serde_json::json!({ "controlPlaneRef": { "name": "payments" }, "ingress": { "httpPort": 80, "httpsPort": 443 } });
    if let Some(mode) = mode {
        spec["rateLimiting"] = serde_json::json!({ "mode": mode });
    }
    serde_json::json!({
        "metadata": { "name": name, "namespace": "edge", "generation": 1, "uid": format!("uid-{name}") },
        "spec": spec,
        "status": { "conditions": [{ "type": "Accepted", "status": "True", "reason": "R", "message": "", "lastTransitionTime": "2026-11-13T10:00:00Z", "observedGeneration": 1 }] },
    })
}

#[test]
fn the_services_certificate_names_both_services_and_carries_its_service_accounts_id() {
    let leaf = issuer(Kind::Made).service_leaf();
    assert_eq!(leaf.common_name, "edgerush-ratelimit-payments");
    assert_eq!(
        leaf.dns,
        [
            "edgerush-ratelimit-payments-peers.edge.svc",
            "edgerush-ratelimit-payments-peers.edge.svc.cluster.local",
            "edgerush-ratelimit-payments.edge.svc",
            "edgerush-ratelimit-payments.edge.svc.cluster.local",
        ]
    );
    assert_eq!(
        leaf.spiffe_id,
        "spiffe://payments.cluster.local/ns/edge/sa/edgerush-ratelimit-payments"
    );
}

#[test]
fn only_the_synchronous_and_asynchronous_modes_share_counts() {
    for (mode, shares) in [
        (None, false),
        (Some("Disabled"), false),
        (Some("Local"), false),
        (Some("Synchronous"), true),
        (Some("Asynchronous"), true),
    ] {
        let data_plane: DataPlane = serde_json::from_value(plane_json("web", mode)).unwrap();
        assert_eq!(shares_counts(&data_plane), shares, "{mode:?}");
    }
}

#[test]
fn a_key_secret_is_kept_immutable_owned_by_its_data_plane_and_read_back() {
    let issuer = issuer(Kind::Made);
    let data_plane = data_plane("web", "payments", Some("True"));
    let value = "0123456789abcdef0123456789ABCDEF";
    let object = key_secret_object(
        &issuer,
        "edgerush-proxy-web-key-secret",
        "edge",
        value,
        owner(&data_plane),
    );
    assert_eq!(object.type_.as_deref(), Some("Opaque"));
    assert_eq!(object.immutable, Some(true));
    assert_eq!(object.metadata.labels, Some(issuer.labels()));
    let owners = object.metadata.owner_references.clone().unwrap();
    assert_eq!(
        (owners[0].kind.as_str(), owners[0].uid.as_str()),
        ("DataPlane", "uid-web")
    );
    assert_eq!(
        key_secret_of(Some(&object)),
        KeySecret::Held(value.to_owned())
    );
    // Never shown, whatever prints it.
    assert_eq!(
        format!("{:?}", key_secret_of(Some(&object))),
        "Held(not shown)"
    );
    assert_eq!(key_secret_of(None), KeySecret::Missing);
    for held in [
        "0123456789abcdef0123456789abcde",
        "0123456789abcdef0123456789abcdeg",
        "",
    ] {
        let unreadable = key_secret_object(&issuer, "k", "edge", held, None);
        assert_eq!(
            key_secret_of(Some(&unreadable)),
            KeySecret::Unreadable,
            "{held}"
        );
    }
    let mut empty = object;
    empty.data = None;
    assert_eq!(key_secret_of(Some(&empty)), KeySecret::Unreadable);
}

/// The service is there once the operator accepted the generation declaring it, as it makes
/// it of that generation; what was found before is kept while a generation waits or is
/// refused, and nothing is known until one is accepted.
#[test]
fn the_service_is_declared_as_of_the_generation_the_operator_accepted() {
    let issuer = issuer(Kind::Made);
    let of = |service: bool, accepted: Option<(&str, i64)>| {
        vec![read_control_plane(control_plane(service, accepted))]
    };
    for last in [None, Some(false), Some(true)] {
        assert_eq!(
            declared(&issuer, &of(true, Some(("True", 2))), last),
            Some(true)
        );
        assert_eq!(
            declared(&issuer, &of(false, Some(("True", 2))), last),
            Some(false)
        );
        // Of an earlier generation, refused, or not looked at.
        assert_eq!(declared(&issuer, &of(true, Some(("True", 1))), last), last);
        assert_eq!(declared(&issuer, &of(true, Some(("False", 2))), last), last);
        assert_eq!(declared(&issuer, &of(true, None), last), last);
        // Gone, or another's.
        assert_eq!(declared(&issuer, &[], last), Some(false));
        let mut other = read_control_plane(control_plane(true, Some(("True", 2))));
        other.metadata.name = Some("orders".to_owned());
        assert_eq!(declared(&issuer, &[other], last), Some(false));
    }
}

#[test]
fn what_sharing_holds_is_each_kept_data_planes_certificate_and_key_secret() {
    let issuer = issuer(Kind::Made);
    let authority = Authority::make("payments", now()).unwrap();
    let identity = authority
        .issue(&issuer.data_plane_leaf("edge", "web"), now())
        .unwrap();
    let web = data_plane("web", "payments", Some("True"));
    let api = data_plane("api", "payments", Some("True"));
    let mut elsewhere = data_plane("shop", "payments", Some("True"));
    elsewhere.metadata.namespace = Some("shop".to_owned());
    let secrets = [
        secret(
            &issuer,
            "edgerush-proxy-web-identity",
            "edge",
            &identity,
            None,
            None,
        ),
        key_secret_object(
            &issuer,
            "edgerush-proxy-web-key-secret",
            "edge",
            "0123456789abcdef0123456789abcdef",
            None,
        ),
    ];
    let shared = sharing(
        &[&web, &api, &elsewhere],
        &secrets,
        |namespace| namespace == "edge",
        Some(true),
    );
    assert_eq!(shared.declared, Some(true));
    // That of a namespace whose Secrets are not listed yet is not taken for missing.
    assert_eq!(
        shared.planes.keys().collect::<Vec<_>>(),
        [
            &("edge".to_owned(), "api".to_owned()),
            &("edge".to_owned(), "web".to_owned())
        ]
    );
    let held = &shared.planes[&("edge".to_owned(), "web".to_owned())];
    assert_eq!(held.identity.as_ref(), Some(&identity));
    assert_eq!(
        held.key_secret,
        KeySecret::Held("0123456789abcdef0123456789abcdef".to_owned())
    );
    let none = &shared.planes[&("edge".to_owned(), "api".to_owned())];
    assert_eq!(
        (&none.identity, &none.key_secret),
        (&None, &KeySecret::Missing)
    );
}

/// The Secrets `fake` was asked to create, each as written.
fn posted_secrets(fake: &Fake) -> Vec<Secret> {
    fake.seen()
        .into_iter()
        .filter(|seen| seen.method == "POST")
        .map(|seen| serde_json::from_str(&seen.body).unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_leader_writes_the_services_certificate_while_its_control_plane_declares_it() {
    let authority = Authority::make("payments", now()).unwrap();
    let stored = secret(
        &issuer(Kind::Made),
        "edgerush-controller-payments-authority",
        "edge",
        &authority.written(),
        None,
        Some("2".to_owned()),
    );
    let written_said = |said: &[String]| {
        said.iter().any(|line| {
            line == "certificate of the rate-limiting service of ControlPlane edge/payments written, Secret edgerush-ratelimit-payments-identity"
        })
    };
    let (fake, said, _, shared) = run_sharing(
        "issuing-service",
        Kind::Made,
        (
            vec![json(&stored)],
            Vec::new(),
            vec![control_plane(true, Some(("True", 2)))],
        ),
        true,
        |said, _, _, _| written_said(said),
    )
    .await;
    assert_eq!(shared.declared, Some(true));
    // As with the key secrets below, a pass that a listing coming late sets off writes it
    // again, which an API server would refuse as a conflict: the first is the one looked at.
    let posted = posted_secrets(&fake);
    let Some(service) = posted.first() else {
        panic!("{said:?}");
    };
    assert!(
        posted
            .iter()
            .all(|again| again.metadata.name == service.metadata.name),
        "{said:?}"
    );
    assert_eq!(
        (
            service.metadata.namespace.as_deref(),
            service.metadata.name.as_deref()
        ),
        (Some("edge"), Some("edgerush-ratelimit-payments-identity"))
    );
    let owners = service.metadata.owner_references.clone().unwrap();
    assert_eq!(
        (owners[0].kind.as_str(), owners[0].uid.as_str()),
        ("ControlPlane", "uid-payments")
    );
    let issued = written(service).unwrap();
    assert!(authority.trusts(&issued, now()));
    let identity = Identity::read(&edgerush_config::Certificate {
        chain: issued.certificate.clone(),
        key: issued.key.clone(),
    })
    .unwrap();
    assert!(identity.covers("edgerush-ratelimit-payments-peers.edge.svc"));
    assert!(identity.covers("edgerush-ratelimit-payments.edge.svc.cluster.local"));
    assert_eq!(
        id_of(&identity.leaf).as_deref(),
        Some("spiffe://payments.cluster.local/ns/edge/sa/edgerush-ratelimit-payments")
    );
    // Declaring none, none is written, though the DataPlane's is, which shows the loop got
    // that far; and a follower writes none at all.
    for (control_plane, leads) in [
        (control_plane(false, Some(("True", 2))), true),
        (control_plane(true, Some(("True", 2))), false),
    ] {
        let (fake, said, _, shared) = run_sharing(
            "issuing-service-none",
            Kind::Made,
            (
                vec![json(&stored)],
                vec![plane_json("web", None)],
                vec![control_plane],
            ),
            leads,
            |said, _, own, shared| {
                !shared.planes.is_empty()
                    && own.is_some()
                    // Its ControlPlane read, which may be after the rest.
                    && shared.declared.is_some()
                    && (!leads
                        || said
                            .iter()
                            .any(|line| line.contains("DataPlane edge/web written")))
            },
        )
        .await;
        assert!(!written_said(&said), "{said:?}");
        assert!(
            posted_secrets(&fake).iter().all(|posted| {
                posted.metadata.name.as_deref() != Some("edgerush-ratelimit-payments-identity")
            }),
            "{said:?}"
        );
        assert_eq!(shared.declared, Some(!leads), "{said:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_leader_makes_a_key_secret_once_for_each_data_plane_that_shares_counts() {
    let made = |said: &[String]| {
        said.iter()
            .filter(|line| line.contains("key secret of DataPlane"))
            .cloned()
            .collect::<Vec<_>>()
    };
    let planes = vec![
        plane_json("web", Some("Synchronous")),
        plane_json("api", Some("Local")),
        plane_json("batch", Some("Asynchronous")),
    ];
    // The fake lists none of the Secrets it is sent and answers each create 201, so a pass
    // that a listing coming late sets off makes them all again, where an API server would
    // refuse each as a conflict, which is passed over. The first pass is the one looked at;
    // that one there is never made again is the case below.
    let (fake, said, _, _) = run_sharing(
        "issuing-key-secrets",
        Kind::Made,
        (Vec::new(), planes, Vec::new()),
        true,
        |said, _, _, _| made(said).len() >= 2,
    )
    .await;
    assert_eq!(
        made(&said)[..2],
        [
            "key secret of DataPlane edge/batch made, Secret edgerush-proxy-batch-key-secret",
            "key secret of DataPlane edge/web made, Secret edgerush-proxy-web-key-secret",
        ]
    );
    let mut drawn = Vec::new();
    for posted in posted_secrets(&fake)
        .iter()
        .filter(|posted| posted.type_.as_deref() == Some("Opaque"))
        .take(2)
    {
        let name = posted.metadata.name.clone().unwrap();
        let data_plane = name
            .strip_prefix("edgerush-proxy-")
            .and_then(|rest| rest.strip_suffix("-key-secret"))
            .unwrap()
            .to_owned();
        assert_eq!(posted.immutable, Some(true));
        let owners = posted.metadata.owner_references.clone().unwrap();
        assert_eq!(
            (owners[0].kind.as_str(), owners[0].uid.clone()),
            ("DataPlane", format!("uid-{data_plane}"))
        );
        let KeySecret::Held(value) = key_secret_of(Some(posted)) else {
            panic!("{name}: no key secret");
        };
        drawn.push(value);
    }
    assert_eq!(drawn.len(), 2);
    assert_ne!(drawn[0], drawn[1]);
    // One there is never written again, but read for the configs; and a follower makes
    // none.
    let kept = key_secret_object(
        &issuer(Kind::Made),
        "edgerush-proxy-web-key-secret",
        "edge",
        "0123456789abcdef0123456789abcdef",
        None,
    );
    for leads in [true, false] {
        let (fake, said, _, shared) = run_sharing(
            "issuing-key-secret-kept",
            Kind::Made,
            (
                vec![json(&kept)],
                vec![plane_json("web", Some("Synchronous"))],
                Vec::new(),
            ),
            leads,
            |_, _, _, shared| !shared.planes.is_empty(),
        )
        .await;
        assert!(made(&said).is_empty(), "{said:?}");
        assert!(
            posted_secrets(&fake)
                .iter()
                .all(|posted| posted.type_.as_deref() != Some("Opaque")),
            "{said:?}"
        );
        assert_eq!(
            shared.planes[&("edge".to_owned(), "web".to_owned())].key_secret,
            KeySecret::Held("0123456789abcdef0123456789abcdef".to_owned())
        );
    }
}

/// Where the authority's Secret of [`issuer`] is, `authority`'s, as it is listed.
fn stored(authority: &Authority) -> serde_json::Value {
    json(&secret(
        &issuer(Kind::Made),
        "edgerush-controller-payments-authority",
        "edge",
        &authority.written(),
        None,
        Some("2".to_owned()),
    ))
}

/// Runs [`issue`], leading as `leads` says, against `fake`, for as long as `test` takes.
async fn issuing(
    fake: &Fake,
    name: &str,
    leads: &watch::Sender<bool>,
    test: impl Future<Output = ()>,
) {
    let timing = Timing {
        answer: Duration::from_millis(500),
        ..Timing::default()
    };
    let api = fake.client(&token(name, "secret"), timing);
    let (own, _held) = watch::channel(None);
    let (sharing_out, _shared) = watch::channel(Arc::new(Sharing::default()));
    let leading = leads.subscribe();
    tokio::task::LocalSet::new()
        .run_until(async {
            let issuing = tokio::task::spawn_local(issue(
                api,
                issuer(Kind::Made),
                Some(leading),
                own,
                sharing_out,
                |_| {},
            ));
            test.await;
            issuing.abort();
        })
        .await;
}

/// An empty list, of the kind `path` lists.
fn none_of(path: &str) -> Answer {
    let kind = if path.contains("/secrets?") {
        "Secret"
    } else if path.contains("/dataplanes?") {
        "DataPlane"
    } else {
        "ControlPlane"
    };
    page(kind, &[])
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

/// Once this replica no longer leads, no Secret is written after the one under way: neither
/// the next DataPlane's key secret, nor any certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_secret_is_written_after_the_one_under_way_once_another_leads() {
    let secrets = vec![stored(&Authority::make("payments", now()).unwrap())];
    // With key secrets to make, and with none, the certificates alone.
    for (name, counts) in [
        ("issuing-deposed-keys", Some("Synchronous")),
        ("issuing-deposed-certificates", None),
    ] {
        let secrets = secrets.clone();
        let planes = vec![plane_json("api", counts), plane_json("web", counts)];
        let fake = Fake::start_by_method(&["127.0.0.1"], move |method, path| match method {
            "GET" if path.contains("watch=true") => open(),
            "GET" if path.contains("/namespaces/edge/secrets?") => page("Secret", &secrets),
            "GET" if path.contains("/namespaces/edge/dataplanes?") => page("DataPlane", &planes),
            "GET" => none_of(path),
            // Its bundle published; no Secret's write ever answered.
            "PATCH" => answer(200, "{}"),
            _ => silence(),
        })
        .await;
        let (leads, _leading) = watch::channel(true);
        let written = || {
            fake.seen()
                .iter()
                .filter(|seen| seen.method == "POST" || seen.method == "PUT")
                .count()
        };
        issuing(&fake, name, &leads, async {
            until("the first asked for", || written() == 1).await;
            leads.send_replace(false);
            tokio::time::sleep(Duration::from_millis(1_500)).await;
        })
        .await;
        assert_eq!(written(), 1, "{name}");
    }
}

/// A bundle written over by what a leader before this one had under way is published again,
/// once: its own is what the ControlPlane then says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bundle_written_over_by_another_is_published_again() {
    let authority = Authority::make("payments", now()).unwrap();
    let secrets = vec![stored(&authority)];
    let says = |version: &str, bundle: &str| {
        let mut plane = control_plane(false, Some(("True", 2)));
        plane["metadata"]["resourceVersion"] = version.into();
        plane["status"]["authority"] = serde_json::json!({ "bundle": bundle });
        plane
    };
    let (listed, late) = (says("5", ""), says("9", "another's"));
    let fake = Fake::start_by_method(&["127.0.0.1"], move |method, path| match method {
        "GET" if path.contains("/controlplanes?") && path.contains("watch=true") => Answer {
            status: 200,
            chunks: vec![bytes::Bytes::from(format!(
                "{}\n",
                serde_json::json!({ "type": "MODIFIED", "object": late })
            ))],
            pause: Duration::from_millis(700),
        },
        "GET" if path.contains("watch=true") => open(),
        "GET" if path.contains("/namespaces/edge/secrets?") => page("Secret", &secrets),
        "GET" if path.contains("/controlplanes?") => {
            page("ControlPlane", std::slice::from_ref(&listed))
        }
        "GET" => none_of(path),
        _ => answer(200, "{}"),
    })
    .await;
    let (leads, _leading) = watch::channel(true);
    issuing(&fake, "issuing-written-over", &leads, async {
        until("published again", || published(&fake).len() == 2).await;
        // Seen again at the version it was last published over: not published again.
        tokio::time::sleep(Duration::from_millis(1_500)).await;
    })
    .await;
    let bundle = authority.trusted_pem();
    assert_eq!(published(&fake), [bundle.clone(), bundle]);
}

/// A bundle is published once its ControlPlane has been read, however late that is: published
/// before, the ControlPlane as first read would pass for one written over since, and it would
/// be published again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bundle_waits_for_its_control_plane_to_be_read() {
    let authority = Authority::make("payments", now()).unwrap();
    let secrets = vec![stored(&authority)];
    let mut listed = control_plane(false, Some(("True", 2)));
    listed["metadata"]["resourceVersion"] = "5".into();
    let fake = Fake::start_by_method(&["127.0.0.1"], move |method, path| match method {
        "GET" if path.contains("watch=true") => open(),
        "GET" if path.contains("/namespaces/edge/secrets?") => page("Secret", &secrets),
        "GET" if path.contains("/controlplanes?") => Answer {
            // Within the client's wait for an answer.
            pause: Duration::from_millis(250),
            ..page("ControlPlane", std::slice::from_ref(&listed))
        },
        "GET" => none_of(path),
        _ => answer(200, "{}"),
    })
    .await;
    let (leads, _leading) = watch::channel(true);
    issuing(&fake, "issuing-read-late", &leads, async {
        until("published", || !published(&fake).is_empty()).await;
        tokio::time::sleep(Duration::from_millis(1_500)).await;
    })
    .await;
    assert_eq!(published(&fake), [authority.trusted_pem()]);
}
