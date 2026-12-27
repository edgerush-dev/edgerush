//! What the data-plane pods a replica serves run ([04 §6](../../../docs/04-control-plane.md)):
//! for each, by its address, the generation of the data plane's Gateway in the config it
//! runs, the listeners of that config it does not serve, and the latest config if it
//! refused it. What `Programmed` is said from, once the
//! leader has merged every replica's. Pure: the versions offered and what each pod says are
//! passed in.

use crate::events::cut_to;
use edgerush_config::MOST_LISTENERS;
use edgerush_kubernetes::{ApiError, ApiServer};
use k8s_openapi::api::core::v1::ConfigMap;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, OwnerReference};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::time::Duration;
use tokio::sync::watch;

/// What one pod runs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pod {
    /// The generation of the Gateway in the config it runs: none before it runs one, or
    /// where that config serves no Gateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runs: Option<i64>,
    /// Why it refused the latest config, if it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
    /// The listeners of the config it runs that it does not serve, by name, each with why,
    /// as it says them: a port it cannot bind, a drain it waits for, no slot.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unserved: BTreeMap<String, String>,
}

/// How many of the versions offered last to a data plane are kept, though no pod says it
/// runs them: a pod may take one, and say so, after later ones are offered.
const KEPT: usize = 8;

/// The most bytes kept of each reason a pod gives: what a pod says is its own to write, and
/// is kept for as long as its stream lasts.
const MOST_REASON: usize = 1024;

/// The most bytes of a listener's name, which the control plane gives it, a port's at the
/// longest (`port-65535-udp`): one longer is no listener of a config offered.
const MOST_NAME: usize = 14;

/// The most bytes of reasons a report holds, shared among them all, so that however many
/// pods refuse a config at once the report is one the API server takes: a ConfigMap holds
/// 1 MiB, and written as JSON a reason is at most twice as long ([`kept`]).
const MOST_REASONS: usize = 256 << 10;

/// `said` as it is kept: at most [`MOST_REASON`] bytes, with no control character but a
/// line's end or a tab, which JSON writes six bytes for.
fn kept(said: &str) -> String {
    cut_to(said, MOST_REASON).replace(
        |c: char| c.is_control() && !matches!(c, '\n' | '\r' | '\t'),
        " ",
    )
}

/// What the pods a replica serves run, as they have said it.
#[derive(Debug, Default)]
pub struct Runs {
    /// The generation of the Gateway in each config version offered and still of use: the
    /// last [`KEPT`] offered to each data plane, which a pod may run before it says so, and
    /// those a pod runs. None where the config serves no Gateway.
    versions: BTreeMap<String, Option<i64>>,
    /// The versions offered to each data plane, by the ID its certificate carries (none: to
    /// any the stream serves), the latest last: the last [`KEPT`] of each, so that however
    /// many are offered to the others, none is forgotten before its pods can say they run
    /// it.
    offered: BTreeMap<Option<String>, VecDeque<String>>,
    /// What each pod says it runs: the version, and the latest it refused, if it did.
    said: BTreeMap<IpAddr, Said>,
}

/// What a pod says: the config version it runs, the listeners of it that it does not serve,
/// and the latest it refused, if it did, with why.
#[derive(Debug)]
struct Said {
    running: Option<String>,
    refused: Option<(String, String)>,
    unserved: BTreeMap<String, String>,
}

impl Runs {
    /// The config `version` offered to the data plane whose certificate carries `to` (none:
    /// to any the stream serves), the Gateway at `generation` in it.
    pub fn offered(&mut self, to: Option<&str>, version: &str, generation: Option<i64>) {
        self.versions.insert(version.to_owned(), generation);
        let offered = self.offered.entry(to.map(str::to_owned)).or_default();
        offered.push_back(version.to_owned());
        if offered.len() > KEPT {
            offered.pop_front();
        }
        self.prune();
    }

    /// The stream serves the data planes whose certificates carry `ids` (none: any): what
    /// was offered to any other is forgotten, but what a pod says it runs.
    pub fn serving<'a>(&mut self, ids: impl IntoIterator<Item = Option<&'a str>>) {
        let ids: Vec<Option<&str>> = ids.into_iter().collect();
        self.offered.retain(|id, _| ids.contains(&id.as_deref()));
        self.prune();
    }

    /// `pod` says it runs `running`, serving none of it of `unserved` (by listener, with
    /// why), and refused `refused` (the version, and why), if it did. Kept as `kept` has
    /// it, and of no more listeners than a config has nor of a name none has.
    pub fn reported(
        &mut self,
        pod: IpAddr,
        running: Option<&str>,
        refused: Option<(&str, &str)>,
        unserved: BTreeMap<String, String>,
    ) {
        self.said.insert(
            pod,
            Said {
                running: running.map(str::to_owned),
                refused: refused.map(|(version, why)| (version.to_owned(), kept(why))),
                unserved: unserved
                    .iter()
                    .filter(|(listener, _)| listener.len() <= MOST_NAME)
                    .take(MOST_LISTENERS)
                    .map(|(listener, why)| (kept(listener), kept(why)))
                    .collect(),
            },
        );
        self.prune();
    }

    /// `pod`'s stream has ended: it is another replica's to say, if any's.
    pub fn closed(&mut self, pod: IpAddr) {
        self.said.remove(&pod);
        self.prune();
    }

    /// What each pod runs, by its address: a refusal only of the latest config offered to
    /// a data plane, as one of an earlier is no longer what it is offered.
    #[must_use]
    pub fn pods(&self) -> BTreeMap<IpAddr, Pod> {
        self.said
            .iter()
            .map(|(pod, said)| {
                let Said {
                    running,
                    refused,
                    unserved,
                } = said;
                let runs = running
                    .as_ref()
                    .and_then(|version| self.versions.get(version).copied().flatten());
                let refused = refused
                    .as_ref()
                    .filter(|(version, _)| {
                        self.offered
                            .values()
                            .any(|offered| offered.back() == Some(version))
                    })
                    .map(|(_, why)| why.clone());
                let unserved = unserved.clone();
                (
                    *pod,
                    Pod {
                        runs,
                        refused,
                        unserved,
                    },
                )
            })
            .collect()
    }

    /// Forgets the versions no pod runs, but the last [`KEPT`] offered to each data plane.
    fn prune(&mut self) {
        let (offered, said) = (&self.offered, &self.said);
        self.versions.retain(|version, _| {
            offered.values().any(|offered| offered.contains(version))
                || said
                    .values()
                    .any(|said| said.running.as_ref() == Some(version))
        });
    }
}

/// The label of each replica's report, its value the Lease the replicas share: what the
/// leader lists them by.
pub const REPORT_LABEL: &str = "gateway.edgerush.dev/acks";

/// The key of a report's data that says what each pod runs, as JSON.
const PODS: &str = "pods.json";

/// The least time between two writes of a report.
const PACE: Duration = Duration::from_secs(1);

/// What each pod runs, by address.
pub type Pods = BTreeMap<IpAddr, Pod>;

/// `pods`, their reasons cut to the same length where together they are longer than
/// [`MOST_REASONS`].
fn shared(pods: &Pods) -> Pods {
    let mut pods = pods.clone();
    let mut reasons: Vec<&mut String> = pods
        .values_mut()
        .flat_map(|pod| pod.refused.iter_mut().chain(pod.unserved.values_mut()))
        .collect();
    let bytes: usize = reasons.iter().map(|reason| reason.len()).sum();
    if bytes > MOST_REASONS {
        let each = MOST_REASONS / reasons.len();
        for reason in &mut reasons {
            let end = cut_to(reason, each).len();
            reason.truncate(end);
        }
    }
    pods
}

/// A replica that reports what its pods run: in a ConfigMap of its namespace, owned by its
/// Pod, so that the report goes with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reporter {
    /// The replicas' namespace.
    pub namespace: String,
    /// The Lease the replicas share.
    pub lease: String,
    /// Its Pod's name.
    pub pod: String,
    /// Its Pod's UID, which the report is owned by.
    pub uid: String,
}

impl Reporter {
    /// The name of its report.
    #[must_use]
    pub fn name(&self) -> String {
        format!("{}-acks-{}", self.lease, self.pod)
    }

    /// Its report, saying `pods`, their reasons cut to share `MOST_REASONS` where they
    /// are longer together.
    ///
    /// # Errors
    ///
    /// If `pods` cannot be written as JSON, which they always can.
    pub fn report(&self, pods: &Pods) -> Result<ConfigMap, serde_json::Error> {
        let pods = &shared(pods);
        Ok(ConfigMap {
            metadata: ObjectMeta {
                name: Some(self.name()),
                namespace: Some(self.namespace.clone()),
                labels: Some(BTreeMap::from([(
                    REPORT_LABEL.to_owned(),
                    self.lease.clone(),
                )])),
                owner_references: Some(vec![OwnerReference {
                    api_version: "v1".to_owned(),
                    kind: "Pod".to_owned(),
                    name: self.pod.clone(),
                    uid: self.uid.clone(),
                    ..OwnerReference::default()
                }]),
                ..ObjectMeta::default()
            },
            data: Some(BTreeMap::from([(
                PODS.to_owned(),
                serde_json::to_string(pods)?,
            )])),
            ..ConfigMap::default()
        })
    }

    /// Writes its report each time `pods` changes, at most once a second, for as long as
    /// it is polled: made where there is none, replaced as of the version read where it
    /// says otherwise. A write that fails is said to `failed` and tried again.
    pub async fn publish(
        &self,
        api: &ApiServer,
        mut pods: watch::Receiver<Pods>,
        failed: impl Fn(&ApiError),
    ) {
        loop {
            let wanted = pods.borrow_and_update().clone();
            match self.write(api, &wanted).await {
                Ok(()) => {
                    if pods.changed().await.is_err() {
                        return;
                    }
                }
                Err(error) => failed(&error),
            }
            tokio::time::sleep(PACE).await;
        }
    }

    /// Has its report say `pods`.
    async fn write(&self, api: &ApiServer, pods: &Pods) -> Result<(), ApiError> {
        let mut report = self
            .report(pods)
            .map_err(|error| ApiError::Unreadable(error.to_string()))?;
        let name = self.name();
        match api.object::<ConfigMap>(&self.namespace, &name).await? {
            None => api.create(&self.namespace, &report).await.map(|_| ()),
            Some(current) if current.data == report.data => Ok(()),
            Some(current) => {
                report.metadata.resource_version = current.metadata.resource_version;
                api.replace(&self.namespace, &name, &report)
                    .await
                    .map(|_| ())
            }
        }
    }
}

/// What a replica's report says each pod runs; none where it says it unreadably.
#[must_use]
pub fn read(report: &ConfigMap) -> Option<Pods> {
    let pods = report.data.as_ref()?.get(PODS)?;
    serde_json::from_str(pods).ok()
}

#[cfg(test)]
mod tests {
    use super::{MOST_LISTENERS, MOST_REASON, Pod, Pods, Reporter, Runs, read};
    use std::collections::BTreeMap;
    use std::net::IpAddr;

    fn pod(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, last])
    }

    /// What a pod says is kept no longer than a reason need be, of no more listeners than a
    /// config has, and with nothing JSON writes at six bytes a byte.
    #[test]
    fn a_pods_reasons_are_kept_short() {
        let mut runs = Runs::default();
        runs.offered(None, "a-1", Some(3));
        let long = "\u{1}é\n".repeat(1 << 18);
        let unserved = (0..1000).map(|at| (format!("port-{at}"), long.clone()));
        runs.reported(pod(1), None, Some(("a-1", &long)), unserved.collect());
        let said = runs.pods().remove(&pod(1)).unwrap();
        assert_eq!(said.refused.unwrap(), " é\n".repeat(256));
        assert_eq!(said.unserved.len(), MOST_LISTENERS);
        assert!(said.unserved.values().all(|why| why.len() <= MOST_REASON));
    }

    /// However many pods refuse a config at once, and however long the reason, their report
    /// is one the API server takes, a reason still in it for each.
    #[test]
    fn a_report_of_many_refusals_is_one_the_api_server_takes() {
        let reporter = Reporter {
            namespace: "edge".to_owned(),
            lease: "control".to_owned(),
            pod: "one".to_owned(),
            uid: "5e1f".to_owned(),
        };
        let mut runs = Runs::default();
        runs.offered(None, "a-1", Some(3));
        let why = "\"\n".repeat(4096);
        for n in 0..3000u32 {
            let pod = IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + n));
            runs.reported(pod, None, Some(("a-1", &why)), BTreeMap::new());
        }
        let report = reporter.report(&runs.pods()).unwrap();
        let bytes = report.data.as_ref().unwrap()["pods.json"].len();
        assert!(bytes < 1 << 20, "{bytes} bytes");
        let read = read(&report).unwrap();
        assert_eq!(read.len(), 3000);
        assert!(
            read.values()
                .all(|pod| pod.refused.as_ref().unwrap().starts_with("\"\n"))
        );
    }

    /// What a pod says it does not serve is kept of listeners a config can have, whose names
    /// the control plane gives them: a pod that says others, however long, makes no report
    /// longer for it.
    #[test]
    fn a_listener_no_config_has_is_not_kept() {
        let reporter = Reporter {
            namespace: "edge".to_owned(),
            lease: "control".to_owned(),
            pod: "one".to_owned(),
            uid: "5e1f".to_owned(),
        };
        let mut runs = Runs::default();
        runs.offered(None, "a-1", Some(3));
        let long = "\"".repeat(2000);
        for n in 0..200 {
            let mut unserved: BTreeMap<String, String> = (0..1000)
                .map(|at| (format!("{at:03}{long}"), long.clone()))
                .collect();
            unserved.insert("port-65535-udp".to_owned(), "in use".to_owned());
            runs.reported(pod(n), Some("a-1"), None, unserved);
        }
        let pods = runs.pods();
        assert_eq!(pods.len(), 200);
        for said in pods.values() {
            let kept: Vec<&str> = said.unserved.keys().map(String::as_str).collect();
            assert_eq!(kept, ["port-65535-udp"]);
        }
        let report = reporter.report(&pods).unwrap();
        let bytes = report.data.as_ref().unwrap()["pods.json"].len();
        assert!(bytes < 1 << 20, "{bytes} bytes");
    }

    #[test]
    fn each_pod_runs_the_generation_of_the_config_it_says() {
        let mut runs = Runs::default();
        runs.offered(None, "a-1", Some(3));
        runs.reported(pod(1), Some("a-1"), None, BTreeMap::new());
        runs.reported(pod(2), None, None, BTreeMap::new());
        runs.offered(None, "a-2", Some(4));
        assert_eq!(
            runs.pods().into_iter().collect::<Vec<_>>(),
            [
                (
                    pod(1),
                    Pod {
                        runs: Some(3),
                        refused: None,
                        ..Pod::default()
                    }
                ),
                (pod(2), Pod::default()),
            ]
        );
        runs.reported(pod(1), Some("a-2"), None, BTreeMap::new());
        assert_eq!(runs.pods()[&pod(1)].runs, Some(4));
        // A config of no Gateway runs none.
        runs.offered(None, "a-3", None);
        runs.reported(pod(2), Some("a-3"), None, BTreeMap::new());
        assert_eq!(runs.pods()[&pod(2)].runs, None);
    }

    #[test]
    fn a_refusal_is_said_only_of_the_latest_config() {
        let mut runs = Runs::default();
        runs.offered(None, "a-1", Some(3));
        runs.offered(None, "a-2", Some(4));
        runs.reported(
            pod(1),
            Some("a-1"),
            Some(("a-2", "an unknown field")),
            BTreeMap::new(),
        );
        assert_eq!(
            runs.pods()[&pod(1)],
            Pod {
                runs: Some(3),
                refused: Some("an unknown field".to_owned()),
                ..Pod::default()
            }
        );
        runs.offered(None, "a-3", Some(5));
        assert_eq!(
            runs.pods()[&pod(1)].refused,
            None,
            "refused what is no longer offered"
        );
    }

    /// Each data plane keeps the versions offered to it last, however many are offered to
    /// the others meanwhile, as when fifty Gateways are made at once: a pod saying it runs
    /// one after others' offers runs its generation, and a refusal of its data plane's
    /// latest is said. What was offered to a data plane no longer served is forgotten, but
    /// what a pod runs.
    #[test]
    fn the_versions_offered_to_each_data_plane_are_kept_apart() {
        let mut runs = Runs::default();
        runs.offered(Some("web"), "w-1", Some(3));
        for n in 1..=20 {
            runs.offered(Some("api"), &format!("a-{n}"), Some(n));
        }
        runs.reported(pod(1), Some("w-1"), None, BTreeMap::new());
        assert_eq!(runs.pods()[&pod(1)].runs, Some(3), "w-1 forgotten");
        runs.offered(Some("web"), "w-2", Some(4));
        runs.offered(Some("api"), "a-21", Some(21));
        runs.reported(
            pod(1),
            Some("w-1"),
            Some(("w-2", "an unknown field")),
            BTreeMap::new(),
        );
        assert_eq!(
            runs.pods()[&pod(1)].refused.as_deref(),
            Some("an unknown field"),
            "a refusal of web's latest config, though api was offered one since"
        );
        runs.serving([Some("api")]);
        assert_eq!(runs.pods()[&pod(1)].runs, Some(3), "w-1 is run by a pod");
        assert!(
            !runs.versions.contains_key("w-2"),
            "web is no longer served"
        );
        assert_eq!(runs.versions.len(), 9, "api's last eight, and w-1");
    }

    /// What a pod does not serve of the config it runs is said with it, by listener, and
    /// read back as written; a report that says none, as an older replica's, reads as none.
    #[test]
    fn the_listeners_a_pod_does_not_serve_are_said_with_what_it_runs() {
        let mut runs = Runs::default();
        runs.offered(None, "a-1", Some(3));
        let unserved = BTreeMap::from([(
            "port-9100".to_owned(),
            "listener \"port-9100\": address in use".to_owned(),
        )]);
        runs.reported(pod(1), Some("a-1"), None, unserved.clone());
        let pods = runs.pods();
        assert_eq!(pods[&pod(1)].unserved, unserved);
        runs.reported(pod(1), Some("a-1"), None, BTreeMap::new());
        assert!(runs.pods()[&pod(1)].unserved.is_empty(), "served since");
        let reporter = Reporter {
            namespace: "edge".to_owned(),
            lease: "control".to_owned(),
            pod: "one".to_owned(),
            uid: "5e1f".to_owned(),
        };
        assert_eq!(read(&reporter.report(&pods).unwrap()), Some(pods));
        let older: Pods = serde_json::from_str(r#"{"10.0.0.1":{"runs":3}}"#).unwrap();
        assert!(older[&pod(1)].unserved.is_empty());
    }

    #[test]
    fn a_pod_whose_stream_ends_is_said_no_more_and_versions_run_by_none_are_forgotten() {
        let mut runs = Runs::default();
        runs.offered(None, "a-1", Some(3));
        runs.reported(pod(1), Some("a-1"), None, BTreeMap::new());
        runs.offered(None, "a-2", Some(4));
        for n in 3..=10 {
            runs.offered(None, &format!("a-{n}"), Some(n));
        }
        assert_eq!(
            runs.versions.len(),
            9,
            "the last eight kept, and a-1, run by a pod"
        );
        assert!(!runs.versions.contains_key("a-2"));
        runs.closed(pod(1));
        assert!(runs.pods().is_empty());
        assert_eq!(runs.versions.len(), 8);
        assert!(!runs.versions.contains_key("a-1"));
    }

    #[test]
    fn a_report_is_owned_by_its_pod_and_read_back_as_it_was_written() {
        let reporter = Reporter {
            namespace: "edge".to_owned(),
            lease: "edgerush-control".to_owned(),
            pod: "edgerush-control-7c9-x2".to_owned(),
            uid: "0b6c".to_owned(),
        };
        let pods: Pods = [
            (
                pod(1),
                Pod {
                    runs: Some(4),
                    refused: None,
                    ..Pod::default()
                },
            ),
            (
                "fd00::7".parse().unwrap(),
                Pod {
                    runs: None,
                    refused: Some("an unknown field".to_owned()),
                    ..Pod::default()
                },
            ),
        ]
        .into_iter()
        .collect();
        let report = reporter.report(&pods).unwrap();
        assert_eq!(
            report.metadata.name.as_deref(),
            Some("edgerush-control-acks-edgerush-control-7c9-x2")
        );
        let owner = &report.metadata.owner_references.as_ref().unwrap()[0];
        assert_eq!(
            (owner.kind.as_str(), owner.name.as_str(), owner.uid.as_str()),
            ("Pod", "edgerush-control-7c9-x2", "0b6c")
        );
        assert_eq!(
            report.metadata.labels.as_ref().unwrap()["gateway.edgerush.dev/acks"],
            "edgerush-control"
        );
        // As another replica follows it, too: a ConfigMap is kept without most of its keys.
        let mut kept = report.clone();
        edgerush_kubernetes::Kind::trim(&mut kept);
        assert_eq!(read(&kept).as_ref(), Some(&pods));
        assert_eq!(read(&report), Some(pods));
        assert_eq!(
            read(&k8s_openapi::api::core::v1::ConfigMap::default()),
            None
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_report_is_made_replaced_as_of_its_version_or_left_as_it_says() {
        use edgerush_kubernetes::Timing;
        use edgerush_kubernetes::testing::{Fake, answer, token};
        let reporter = Reporter {
            namespace: "edge".to_owned(),
            lease: "control".to_owned(),
            pod: "one".to_owned(),
            uid: "5e1f".to_owned(),
        };
        let path = "/api/v1/namespaces/edge/configmaps/control-acks-one";
        let saying = |runs: i64, version: &str| {
            let mut report = reporter
                .report(&Pods::from([(
                    pod(1),
                    Pod {
                        runs: Some(runs),
                        refused: None,
                        ..Pod::default()
                    },
                )]))
                .unwrap();
            report.metadata.resource_version = Some(version.to_owned());
            serde_json::to_string(&report).unwrap()
        };
        // Its report says generation 4 in the namespace `edge`; there is none in `blog`.
        let (now, made) = (saying(4, "11"), saying(5, "12"));
        let fake =
            Fake::start_by_method(&["127.0.0.1"], move |method, asked| match (method, asked) {
                ("GET", p) if p == path => answer(200, &now),
                ("GET", _) => answer(404, r#"{"kind":"Status","code":404,"message":"not found"}"#),
                (_, _) => answer(201, &made),
            })
            .await;
        let api = fake.client(&token("acks", "secret"), Timing::default());
        let runs = |runs: i64| {
            Pods::from([(
                pod(1),
                Pod {
                    runs: Some(runs),
                    refused: None,
                    ..Pod::default()
                },
            )])
        };
        reporter.write(&api, &runs(4)).await.unwrap();
        reporter.write(&api, &runs(5)).await.unwrap();
        let elsewhere = Reporter {
            namespace: "blog".to_owned(),
            ..reporter.clone()
        };
        elsewhere.write(&api, &runs(5)).await.unwrap();
        let writes: Vec<(String, String)> = fake
            .seen()
            .iter()
            .filter(|seen| seen.method != "GET")
            .map(|seen| (seen.method.clone(), seen.path.clone()))
            .collect();
        assert_eq!(
            writes,
            [
                ("PUT".to_owned(), path.to_owned()),
                (
                    "POST".to_owned(),
                    "/api/v1/namespaces/blog/configmaps".to_owned()
                ),
            ],
            "written though it said the same, or not as asked"
        );
        let put = fake
            .seen()
            .into_iter()
            .find(|seen| seen.method == "PUT")
            .unwrap();
        let put: k8s_openapi::api::core::v1::ConfigMap = serde_json::from_str(&put.body).unwrap();
        assert_eq!(put.metadata.resource_version.as_deref(), Some("11"));
        assert_eq!(read(&put), Some(runs(5)));
    }
}
