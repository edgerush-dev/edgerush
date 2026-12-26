#![allow(
    clippy::unwrap_used,
    reason = "tests: a fixture that cannot be made is a broken test"
)]

use super::*;
use edgerush_kubernetes::Timing;
use edgerush_kubernetes::testing::{Answer, Fake, answer, silence, token};
use std::sync::atomic::{AtomicBool, Ordering};

/// Lease `edgerush-operator`, held by `holder`.
fn lease_of(holder: &str) -> Answer {
    let lease = serde_json::json!({
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": { "name": "edgerush-operator", "namespace": "ops", "resourceVersion": "2" },
        "spec": { "holderIdentity": holder, "leaseDurationSeconds": 15 },
    });
    answer(200, &lease.to_string())
}

/// ControlPlane `name` of the namespace of its name, yet to be given its finalizer.
fn control_plane(name: &str) -> serde_json::Value {
    serde_json::json!({
        "metadata": {
            "name": name, "namespace": name, "uid": format!("uid-{name}"),
            "generation": 1, "resourceVersion": "4",
            "creationTimestamp": "2027-01-15T08:00:00Z",
        },
        "spec": { "watch": { "namespaces": { "from": "Same" } } },
    })
}

/// A fake API server with two ControlPlanes to make something of, whose Lease is this
/// replica's until `taken`, and which answers no write but the Lease's.
async fn unanswering(taken: &Arc<AtomicBool>) -> Fake {
    let theirs = Arc::clone(taken);
    Fake::start_by_method(&["127.0.0.1"], move |method, path| {
        if path.contains("/leases/") {
            let theirs = theirs.load(Ordering::SeqCst);
            return lease_of(if theirs { "them" } else { "me" });
        }
        match method {
            "GET" if path.contains("watch=true") => Answer {
                pause: Duration::from_secs(60),
                ..answer(200, "\n")
            },
            "GET" if path.contains("/controlplanes?") => answer(
                200,
                &serde_json::json!({
                    "metadata": { "resourceVersion": "5" },
                    "items": [control_plane("edge"), control_plane("other")],
                })
                .to_string(),
            ),
            "GET" if path.contains('?') => {
                answer(200, r#"{"metadata":{"resourceVersion":"5"},"items":[]}"#)
            }
            "GET" => answer(404, r#"{"kind":"Status","code":404}"#),
            // No write is ever answered.
            _ => silence(),
        }
    })
    .await
}

/// Runs the operator against `fake` until `stop` is done.
async fn operating(fake: &Fake, stop: impl Future<Output = ()>) {
    // Each write given up on soon, so that the next would follow.
    let impatient = Timing {
        answer: Duration::from_millis(500),
        ..Timing::default()
    };
    let settings = Settings {
        install: Install {
            image: "edgerush:test".to_owned(),
            cluster_domain: "cluster.local".to_owned(),
        },
        namespace: "ops".to_owned(),
        lease: "edgerush-operator".to_owned(),
        identity: "me".to_owned(),
        timing: lease::Timing {
            retry: Duration::from_millis(50),
            ..lease::Timing::default()
        },
        retry: Retry::default(),
    };
    operate(
        fake.client(&token("operate", "secret"), impatient),
        fake.client(&token("operate-lease", "secret"), Timing::default()),
        settings,
        stop,
        |_| {},
    )
    .await;
}

/// The writes asked of `fake` but the Lease's, in order.
fn written(fake: &Fake) -> Vec<String> {
    fake.seen()
        .iter()
        .filter(|seen| seen.method != "GET" && !seen.path.contains("/leases/"))
        .map(|seen| format!("{} {}", seen.method, seen.path))
        .collect()
}

/// Until something is written to `fake`.
async fn first_written(fake: &Fake) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while written(fake).is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("nothing written");
}

/// A step under way is given up as this replica stops leading: none of the writes after the
/// one it waits on is made, the second ControlPlane's among them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_step_is_given_up_once_another_leads() {
    let taken = Arc::new(AtomicBool::new(false));
    let fake = unanswering(&taken).await;
    tokio::task::LocalSet::new()
        .run_until(operating(&fake, async {
            first_written(&fake).await;
            taken.store(true, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(1_500)).await;
        }))
        .await;
    assert_eq!(written(&fake).len(), 1, "{:?}", written(&fake));
}

/// Told to stop in the middle of a step, the operator writes nothing more but the Lease,
/// given up for another to lead at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operator_told_to_stop_gives_up_its_step_and_then_the_lease() {
    let fake = unanswering(&Arc::new(AtomicBool::new(false))).await;
    let local = tokio::task::LocalSet::new();
    local
        .run_until(operating(&fake, first_written(&fake)))
        .await;
    // What a task of its left behind would yet write.
    local
        .run_until(tokio::time::sleep(Duration::from_millis(700)))
        .await;
    assert_eq!(written(&fake).len(), 1, "{:?}", written(&fake));
    let last = fake.seen().into_iter().rfind(|seen| seen.method != "GET");
    let last = last.unwrap();
    assert!(last.path.contains("/leases/"), "{}", last.path);
    let last: serde_json::Value = serde_json::from_str(&last.body).unwrap();
    assert_eq!(last["spec"]["holderIdentity"], "");
}
