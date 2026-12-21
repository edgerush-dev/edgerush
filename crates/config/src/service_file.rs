//! What a pod of the rate-limiting service reads from its config file
//! ([06 §4](../../../docs/06-rate-limiting.md)): the pod itself, the store's settings, what
//! its keys may hold and the files its mutual TLS is read from. Every pod serves both modes,
//! so the file names none. Each setting left out has its value, which the service gives it;
//! the service checks what the types cannot, such as a pod's timings against each other.

use serde::Deserialize;
use std::net::SocketAddr;
use std::path::PathBuf;

/// A rate-limiting service pod's config file, as `edgerush-ratelimit-service --config`
/// reads it once, at the start; its certificate files are read again every second.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(title = "EdgeRush rate-limiting service config file")
)]
#[serde(deny_unknown_fields)]
pub struct ServiceFile {
    /// The pod itself.
    pub pod: ServicePod,
    /// The store's settings, which every pod of a cluster is to share. Both modes run on
    /// them, and need them.
    #[serde(default)]
    pub store: Option<ServiceStore>,
    /// What the pod's keys may hold; left out, each has its value.
    #[serde(default)]
    pub keys: ServiceKeys,
    /// The files of the pod's mutual TLS, with data planes and with the other pods alike;
    /// left out, the pod is served plain, to anyone.
    #[serde(default)]
    pub tls: Option<ServicePodTls>,
}

/// A service pod: where it serves and where it is reached. It takes a member id of its own
/// each time it starts.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ServicePod {
    /// Where it serves data planes and the other pods, `host:port`.
    pub listen: SocketAddr,
    /// Where the other pods and data planes reach it, `host:port`, as it tells them in its
    /// hellos and as it asks to join the store. Needed with a store; left out, the pod takes
    /// the address in its `POD_IP` environment variable, with `listen`'s port, as a pod in
    /// Kubernetes is given its own, every pod reading one file.
    #[serde(default)]
    pub address: Option<String>,
    /// Where `/metrics` shows the pod's store and what each mode counts; nowhere when left
    /// out.
    #[serde(default)]
    pub metrics: Option<SocketAddr>,
    /// Where `/ready` says whether the pod is ready, for a readiness probe: a listener of
    /// its own, apart from the metrics', so that connections held open there cannot keep
    /// the probe out; nowhere when left out.
    #[serde(default)]
    pub health: Option<SocketAddr>,
    /// Seconds the pod has to stop once told to (SIGTERM), as Kubernetes gives it in its
    /// `terminationGracePeriodSeconds`: it drains, handing its shards on, and ends its whole
    /// stop 2 s inside this, what its streams and connections still send among it. A drain
    /// not over by then is cut short: the pod stops as one gone, says how many shards it had
    /// not handed on, and ends failed. 30 when left out, as Kubernetes' default.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub grace_seconds: Option<u64>,
}

/// The most milliseconds any of the store's timings may be: an hour, far past any use, and
/// short of where a time on the store's clock, in nanoseconds, would overflow.
pub const STORE_MOST_MS: u64 = 3_600_000;

/// The store's settings: the pods a new one asks first, and how every pod of the cluster
/// watches the others and shapes it. The service checks the timings against each other.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ServiceStore {
    /// Pods' addresses, `host:port`, or names that reach them, which a pod starting asks who
    /// answers there until it is a member. Only through them does it join a cluster that
    /// already runs, so one is needed at least: the other pods, or one name for them all. A
    /// lone pod names its own address.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub seeds: Vec<String>,
    /// The number of shards keys are split into, fixed for the cluster's life: a pod of
    /// another number does not join. 256 when left out, 4096 at most.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 4096)))]
    pub shards: Option<u16>,
    /// Replicas each shard keeps beside its owner, as far as there are pods for them. 2 when
    /// left out.
    #[serde(default)]
    pub replicas: Option<usize>,
    /// Milliseconds between a pod's heartbeats to every other. 100 when left out.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = STORE_MOST_MS)))]
    pub heartbeat_ms: Option<u64>,
    /// Milliseconds a pod goes without hearing a majority of the voting pods before it stops
    /// serving: more than a heartbeat, and two heartbeats less than `silence_ms` at least, so
    /// that a pod cut off stops before the others take its shards. 400 when left out.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(range(max = STORE_MOST_MS)))]
    pub stop_serving_ms: Option<u64>,
    /// Milliseconds a pod goes unheard before the leader takes it out, or a voting pod takes
    /// its leader for gone; and that one heard but not hearing the leader says it holds no
    /// lease before the leader takes it out. 600 when left out.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(range(max = STORE_MOST_MS)))]
    pub silence_ms: Option<u64>,
    /// The most milliseconds a pod waits, beyond `silence_ms`, before it stands for leader:
    /// each waits a part of it of its own, so that two rarely stand together. 200 when left
    /// out.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(range(max = STORE_MOST_MS)))]
    pub election_jitter_ms: Option<u64>,
    /// Milliseconds between an owner's copies of what changed to its replicas. 10 when left
    /// out.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = STORE_MOST_MS)))]
    pub cycle_ms: Option<u64>,
    /// Milliseconds a peer's wall clock may be off from a pod's before the pod warns of it.
    /// 250 when left out.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(range(max = STORE_MOST_MS)))]
    pub skew_warning_ms: Option<u64>,
    /// Whether a pod a synchronous data plane asks about a key whose owner it has not heard
    /// for `stop_serving_ms` decides the key itself, from its copy, rather than forward the ask
    /// to an owner it cannot reach: so that an owner gone has its keys held to their limits
    /// while a replica takes over, the charges lost if another replica takes them. A replica
    /// only, holding its own lease, and for at most `silence_ms` and `election_jitter_ms` from
    /// the first it so decides, by when a failover has named another owner. True when left
    /// out.
    #[serde(default)]
    pub forwarder_decides: Option<bool>,
}

/// What a service pod's keys may hold.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ServiceKeys {
    /// Bytes the keys may take in memory, worked out from what each key keeps, past which
    /// those that may be forgotten soonest are evicted, down to nine tenths, a bounded number
    /// each cycle. Never more than half the memory limit the pod's cgroup sets it, the other
    /// half kept for what copying to the other pods holds beside the keys: a cap past that is
    /// cut to it, and the start says so. Half that limit when left out; 256 MiB where the pod
    /// has none.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub max_bytes: Option<u64>,
}

/// The files of a service pod's mutual TLS, each PEM and read again every second, each
/// relative to the config file's directory unless it is absolute.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ServicePodTls {
    /// The certificate the pod presents to data planes and to the other pods, then the
    /// intermediates.
    pub certificate: PathBuf,
    /// Its private key.
    pub key: PathBuf,
    /// The authorities trusted to vouch for every caller.
    pub authorities: PathBuf,
    /// The trust domain of the ControlPlane whose workloads call the pod, by which a caller
    /// is told apart by the SPIFFE ID its certificate carries: the pod's own is the pods',
    /// which must be of this domain; any
    /// `spiffe://<trust domain>/ns/<namespace>/sa/edgerush-proxy-<dataplane>` a data plane's;
    /// any `spiffe://<trust domain>/ns/<namespace>/sa/edgerush-controller-<controlplane>`
    /// the controller's; and any other is refused.
    pub trust_domain: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(yaml: &str) -> Result<ServiceFile, serde_saphyr::Error> {
        serde_saphyr::from_str(yaml)
    }

    const LEAST: &str = "pod: { listen: 0.0.0.0:7000 }\n";

    #[test]
    fn a_file_with_every_section_is_read_as_it_says() {
        let yaml = "\
pod:
  listen: 0.0.0.0:7000
  address: rl-1:7000
  metrics: 0.0.0.0:9090
  health: 0.0.0.0:8081
  grace_seconds: 138
store:
  seeds: [rl-0:7000, rl-2:7000]
  shards: 64
  replicas: 1
  heartbeat_ms: 50
  stop_serving_ms: 200
  silence_ms: 300
  election_jitter_ms: 100
  cycle_ms: 20
  skew_warning_ms: 500
  forwarder_decides: true
keys:
  max_bytes: 1048576
tls:
  certificate: pod.pem
  key: pod.key
  authorities: ca.pem
  trust_domain: edge.cluster.local
";
        assert_eq!(
            read(yaml).unwrap(),
            ServiceFile {
                pod: ServicePod {
                    listen: "0.0.0.0:7000".parse().unwrap(),
                    address: Some("rl-1:7000".to_owned()),
                    metrics: Some("0.0.0.0:9090".parse().unwrap()),
                    health: Some("0.0.0.0:8081".parse().unwrap()),
                    grace_seconds: Some(138),
                },
                store: Some(ServiceStore {
                    seeds: vec!["rl-0:7000".to_owned(), "rl-2:7000".to_owned()],
                    shards: Some(64),
                    replicas: Some(1),
                    heartbeat_ms: Some(50),
                    stop_serving_ms: Some(200),
                    silence_ms: Some(300),
                    election_jitter_ms: Some(100),
                    cycle_ms: Some(20),
                    skew_warning_ms: Some(500),
                    forwarder_decides: Some(true),
                }),
                keys: ServiceKeys {
                    max_bytes: Some(1 << 20),
                },
                tls: Some(ServicePodTls {
                    certificate: "pod.pem".into(),
                    key: "pod.key".into(),
                    authorities: "ca.pem".into(),
                    trust_domain: "edge.cluster.local".to_owned(),
                }),
            }
        );
    }

    #[test]
    fn what_is_left_out_is_left_to_the_service() {
        let file = read(LEAST).unwrap();
        assert_eq!((file.pod.metrics, file.pod.health), (None, None));
        assert_eq!(file.pod.grace_seconds, None);
        // Where it is reached and the store too: that a pod needs them the service says.
        assert_eq!((file.pod.address, file.store), (None, None));
        assert_eq!(file.keys, ServiceKeys::default());
        assert_eq!(file.tls, None);
        let file = read(&format!("{LEAST}store: {{ seeds: [rl-1:7000] }}\n")).unwrap();
        assert_eq!(
            file.store,
            Some(ServiceStore {
                seeds: vec!["rl-1:7000".to_owned()],
                shards: None,
                replicas: None,
                heartbeat_ms: None,
                stop_serving_ms: None,
                silence_ms: None,
                election_jitter_ms: None,
                cycle_ms: None,
                skew_warning_ms: None,
                forwarder_decides: None,
            })
        );
    }

    #[test]
    fn a_setting_it_does_not_know_or_one_missing_is_refused() {
        for yaml in [
            // Unknown, at the top and within a section.
            format!("{LEAST}shards: 256\n"),
            "pod: { listen: 0.0.0.0:7000, port: 7000 }\n".to_owned(),
            // What the asynchronous mode's pods agreed by before they ran on the store.
            "pod: { id: 0, listen: 0.0.0.0:7000 }\n".to_owned(),
            format!("{LEAST}membership: {{ pods: {{ 0: rl-0:7000 }} }}\n"),
            // A mode: every pod serves both, and the file names none.
            format!("{LEAST}mode: asynchronous\n"),
            format!("{LEAST}mode: local\n"),
            // The pod, or where it listens, not said.
            "store: {}\n".to_owned(),
            "pod: { address: rl-0:7000 }\n".to_owned(),
            // Not an address.
            "pod: { listen: nowhere }\n".to_owned(),
            // The store's: one it does not know, the control plane's own, a count of shards
            // past what a cluster can have, seeds not a list, and no seeds said, which a
            // store needs (#838).
            format!("{LEAST}store: {{ moves: 4 }}\n"),
            format!("{LEAST}store: {{ form_wait_ms: 5000 }}\n"),
            format!("{LEAST}store: {{ shards: 65536 }}\n"),
            format!("{LEAST}store: {{ seeds: rl-0:7000 }}\n"),
            format!("{LEAST}store: {{}}\n"),
            format!("{LEAST}store: {{ shards: 64 }}\n"),
            // The TLS files go together.
            format!("{LEAST}tls: {{ certificate: pod.pem, key: pod.key, authorities: ca.pem }}\n"),
        ] {
            assert!(read(&yaml).is_err(), "{yaml}");
        }
    }
}
