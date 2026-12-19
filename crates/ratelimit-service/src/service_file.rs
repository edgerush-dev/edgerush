//! What a pod runs as, from its config file (`edgerush_config::ServiceFile`): the file's
//! bytes read, what the types cannot check of them checked, and the values of what they
//! leave out filled in.
//!
//! Here rather than in the binary so that a fuzz target can reach the reading and checking
//! as the binary does them: whatever bytes it is given, neither may fail, and a refusal is
//! told without failing.

use crate::cluster::settings::{Settings, SettingsError, settings};
use crate::secure::PodFiles;
use edgerush_config::ServiceFile;
use edgerush_control_service::memory_limit::Memory;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

/// What `keys.max_bytes` is when left out with no memory limit to work from: 256 MiB.
pub const MAX_KEY_BYTES: u64 = 256 << 20;

/// What `pod.grace_seconds` is when left out: 30 s, Kubernetes' default grace period.
pub const GRACE: Duration = Duration::from_secs(30);

/// What a pod runs as: both modes, on its store.
#[derive(Debug, PartialEq, Eq)]
pub struct PodSettings {
    /// Where it serves data planes and the other pods.
    pub listen: SocketAddr,
    /// Where it serves its metrics, if anywhere.
    pub metrics: Option<SocketAddr>,
    /// Where it answers its readiness probe, if anywhere: apart from its metrics.
    pub health: Option<SocketAddr>,
    /// How long it has to stop once told to, which it ends its stop inside (#883).
    pub grace: Duration,
    /// Its credentials, or none to be served plain.
    pub tls: Option<PodFiles>,
    /// Its keys' cap, which the store runs at, and where it came from.
    pub keys: Keys,
    /// The store it serves both modes on.
    pub store: Settings,
}

/// A pod's keys' cap, where it came from, and the file's where that was cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keys {
    /// The cap, in bytes.
    pub bytes: u64,
    /// Where it came from, as the start says it.
    pub whence: &'static str,
    /// The file's cap, where it was more than half the pod's memory limit and was cut.
    pub cut_from: Option<u64>,
}

/// The keys' cap of a pod whose file states `stated`, under a memory limit of `limit` bytes:
/// never more than half of it, the other half kept for what copying to the other pods holds
/// beside the keys, which the cap does not count and a pod paused or replaced has been seen
/// to take about as much again of ([05 §1](../../../docs/05-operator.md), #796). Left out,
/// half the limit; with no limit, the file's, or else [`MAX_KEY_BYTES`].
#[must_use]
pub fn keys(stated: Option<u64>, limit: Option<u64>) -> Keys {
    let half = limit.map(|limit| (limit / 2).max(1));
    let (bytes, whence, cut_from) = match (stated, half) {
        (Some(stated), Some(half)) if stated > half => (half, "half the limit", Some(stated)),
        (Some(stated), _) => (stated, "the file's", None),
        (None, Some(half)) => (half, "half the limit", None),
        (None, None) => (MAX_KEY_BYTES, "no limit to work from", None),
    };
    Keys {
        bytes,
        whence,
        cut_from,
    }
}

/// What the start says of the pod's `memory` and its `keys`.
#[must_use]
pub fn described(memory: Memory, keys: Keys) -> String {
    const MIB: u64 = 1024 * 1024;
    let held = match keys.cut_from {
        None => format!("keys {} MiB ({})", keys.bytes / MIB, keys.whence),
        Some(stated) => format!(
            "keys {} MiB (the file's {} MiB, cut to {})",
            keys.bytes / MIB,
            stated / MIB,
            keys.whence
        ),
    };
    match memory {
        Memory::NoLimit => format!("memory: no limit; {held}"),
        Memory::Limit { bytes, from } => {
            format!("memory: limit {} MiB ({from}); {held}", bytes / MIB)
        }
    }
}

/// Why a pod's file cannot be run, each naming what is wrong.
#[derive(Debug, thiserror::Error)]
pub enum FileError {
    /// The file is not YAML, or not a pod's file, told by the line and column of the mistake
    /// and never by quoting the lines around it. In a box, as the parser's error is large.
    #[error("{0}")]
    Parse(Box<serde_saphyr::Error>),
    /// Keys that may hold nothing.
    #[error("`keys.max_bytes`: a number of bytes, at least 1")]
    KeyBytes,
    /// No time to stop in.
    #[error("`pod.grace_seconds`: a number of seconds, at least 1")]
    GraceSeconds,
    /// No store to run the modes on.
    #[error("a pod runs on the store: it needs `store`, and `pod.address` or `POD_IP`")]
    NoStore,
    /// A store the pod could not run on.
    #[error("{0}")]
    Store(#[from] SettingsError),
}

/// What a pod runs as, from the file `yaml` states, its TLS files relative to `directory`
/// unless absolute, reached at `own`, the address it was given, where the file says no
/// `pod.address`, and under `limit`, the memory limit its cgroup sets it, if it has one
/// ([`keys`]).
///
/// # Errors
///
/// The first [`FileError`] the file has.
pub fn parsed(
    yaml: &[u8],
    directory: &Path,
    own: Option<IpAddr>,
    limit: Option<u64>,
) -> Result<PodSettings, FileError> {
    // Without the lines around a mistake, which the parser quotes by default: what is said
    // of a file refused goes to the log, as the data plane's does.
    let options = serde_saphyr::options! { with_snippet: false };
    let file: ServiceFile = serde_saphyr::from_slice_with_options(yaml, options)
        .map_err(|error| FileError::Parse(Box::new(error)))?;
    checked(file, directory, own, limit)
}

/// What the types cannot check of `file`, and the values of what it leaves out.
fn checked(
    file: ServiceFile,
    directory: &Path,
    own: Option<IpAddr>,
    limit: Option<u64>,
) -> Result<PodSettings, FileError> {
    if file.keys.max_bytes == Some(0) {
        return Err(FileError::KeyBytes);
    }
    if file.pod.grace_seconds == Some(0) {
        return Err(FileError::GraceSeconds);
    }
    let grace = file.pod.grace_seconds.map_or(GRACE, Duration::from_secs);
    let keys = keys(file.keys.max_bytes, limit);
    let store = settings(&file, keys.bytes, own)?.ok_or(FileError::NoStore)?;
    let tls = file.tls.map(|tls| PodFiles {
        certificate: directory.join(tls.certificate),
        key: directory.join(tls.key),
        authorities: directory.join(tls.authorities),
        trust_domain: tls.trust_domain,
    });
    Ok(PodSettings {
        listen: file.pod.listen,
        metrics: file.pod.metrics,
        health: file.pod.health,
        grace,
        tls,
        keys,
        store,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The settings from `yaml`, its TLS files relative to `/etc/edgerush`, a refusal as it
    /// is told.
    fn parsed_from(yaml: &str) -> Result<PodSettings, String> {
        parsed(yaml.as_bytes(), Path::new("/etc/edgerush"), None, None)
            .map_err(|error| error.to_string())
    }

    /// A store of its defaults, asking one seed.
    const STORE: &str = "store: { seeds: [rl-1.rl:7000] }\n";

    /// A pod's file, on the store, with `more` after its sections.
    fn with(more: &str) -> String {
        sections("", &format!("{STORE}{more}"))
    }

    /// A pod's file with its `pod` section's `more`, and `rest` after it.
    fn sections(pod: &str, rest: &str) -> String {
        format!("pod: {{ listen: 0.0.0.0:7000, address: rl-0.rl:7000{pod} }}\n{rest}")
    }

    /// A pod runs on the store, and is refused without it.
    #[test]
    fn a_pod_runs_on_the_store() {
        assert_eq!(
            parsed_from(&with("")).unwrap().store.address,
            "rl-0.rl:7000"
        );
        assert_eq!(
            parsed_from("pod: { listen: 0.0.0.0:7000 }\n").err(),
            Some(
                "a pod runs on the store: it needs `store`, and `pod.address` or `POD_IP`"
                    .to_owned()
            )
        );
    }

    /// A pod in Kubernetes reads the one file every pod does, and is reached at the address
    /// it was given.
    #[test]
    fn a_file_without_the_pods_address_takes_the_one_it_was_given() {
        let yaml = b"pod: { listen: 0.0.0.0:7000 }
store: { seeds: [rl-1.rl:7000] }
";
        let own = Some("10.1.2.3".parse().unwrap());
        let settings = parsed(yaml, Path::new("/etc/edgerush"), own, None).unwrap();
        assert_eq!(settings.store.address, "10.1.2.3:7000");
    }

    #[test]
    fn a_mistake_is_told_without_the_lines_around_it() {
        let said = parsed_from(&with("shards: 256\n")).unwrap_err();
        assert!(said.contains("shards"), "{said}");
        assert!(!said.contains("rl-0.rl:7000"), "{said}");
    }

    /// Every pod serves both modes: the file names none, and the synchronous mode's switch is
    /// read beside the store's other settings, on whatever pod.
    #[test]
    fn the_file_names_no_mode_and_reads_every_setting() {
        assert!(
            !parsed_from(&sections(
                "",
                "store: { seeds: [rl-1.rl:7000], forwarder_decides: false }\n"
            ))
            .unwrap()
            .store
            .forwarder_decides
        );
        assert!(parsed_from(&with("")).unwrap().store.forwarder_decides);
        // What a pod served before it served both, what the asynchronous mode's pods agreed by
        // before they ran on the store, and the data planes' cycle, which each batch says, are
        // no fields the file knows.
        for gone in [
            with("mode: asynchronous\n"),
            with("mode: synchronous\n"),
            sections(", id: 0", STORE),
            with("membership: { pods: { 0: rl-0:7000 } }\n"),
            sections(", cycle_ms: 10", STORE),
        ] {
            let said = parsed_from(&gone).unwrap_err();
            assert!(said.contains("unknown field"), "{said}");
        }
    }

    /// A pod has the grace its file says to stop in, else Kubernetes' default, and none it
    /// could not stop in at all (#883).
    #[test]
    fn a_pods_grace_is_said_or_left_out() {
        assert_eq!(parsed_from(&with("")).unwrap().grace, GRACE);
        assert_eq!(GRACE, Duration::from_secs(30));
        assert_eq!(
            parsed_from(&sections(", grace_seconds: 138", STORE))
                .unwrap()
                .grace,
            Duration::from_secs(138)
        );
        assert_eq!(
            parsed_from(&sections(", grace_seconds: 0", STORE)).err(),
            Some("`pod.grace_seconds`: a number of seconds, at least 1".to_owned())
        );
    }

    #[test]
    fn what_keys_may_hold_and_where_metrics_go_are_said_or_left_out() {
        let plain = parsed_from(&with("")).unwrap();
        assert_eq!((plain.metrics, plain.health), (None, None));
        assert_eq!(plain.store.config.max_key_bytes, Some(256 << 20));
        let said = parsed_from(&format!(
            "keys: {{ max_bytes: 1048576 }}\n{}",
            sections(", metrics: 127.0.0.1:9090, health: 127.0.0.1:8081", STORE)
        ))
        .unwrap();
        assert_eq!(said.metrics, Some("127.0.0.1:9090".parse().unwrap()));
        assert_eq!(said.health, Some("127.0.0.1:8081".parse().unwrap()));
        assert_eq!(said.store.config.max_key_bytes, Some(1 << 20));
        assert_eq!(
            parsed_from(&with("keys: { max_bytes: 0 }\n")),
            Err("`keys.max_bytes`: a number of bytes, at least 1".to_owned())
        );
        assert!(parsed_from(&with("keys: { max_bytes: lots }\n")).is_err());
        assert!(parsed_from(&sections(", metrics: nowhere", STORE)).is_err());
        assert!(parsed_from(&sections(", health: nowhere", STORE)).is_err());
    }

    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;

    /// A pod's keys never take more than half its memory limit: the file's cap cut to that,
    /// and half of it where the file leaves the cap out; with no limit, the file's or 256 MiB
    /// (#796).
    #[test]
    fn the_keys_cap_is_never_more_than_half_the_pods_limit() {
        let file = |bytes| Keys {
            bytes,
            whence: "the file's",
            cut_from: None,
        };
        let half = |bytes, cut_from| Keys {
            bytes,
            whence: "half the limit",
            cut_from,
        };
        assert_eq!(keys(None, Some(512 * MIB)), half(256 * MIB, None));
        assert_eq!(keys(Some(100 * MIB), Some(512 * MIB)), file(100 * MIB));
        assert_eq!(keys(Some(256 * MIB), Some(512 * MIB)), file(256 * MIB));
        assert_eq!(
            keys(Some(256 * MIB + 1), Some(512 * MIB)),
            half(256 * MIB, Some(256 * MIB + 1))
        );
        // 05 §1's example of old: 12 GiB of a 16 GiB pod.
        assert_eq!(
            keys(Some(12 * GIB), Some(16 * GIB)),
            half(8 * GIB, Some(12 * GIB))
        );
        assert_eq!(
            keys(None, None),
            Keys {
                bytes: MAX_KEY_BYTES,
                whence: "no limit to work from",
                cut_from: None
            }
        );
        assert_eq!(keys(Some(GIB), None), file(GIB));
        // However small the limit, a byte.
        assert_eq!(keys(None, Some(1)).bytes, 1);
        // As the pod runs it, from its file.
        let pod = parsed(
            with("keys: { max_bytes: 1073741824 }\n").as_bytes(),
            Path::new("/etc/edgerush"),
            None,
            Some(512 * MIB),
        )
        .unwrap();
        assert_eq!(pod.store.config.max_key_bytes, Some(256 * MIB));
        assert_eq!(pod.keys, half(256 * MIB, Some(GIB)));
        let left_out = parsed(
            with("").as_bytes(),
            Path::new("/etc/edgerush"),
            None,
            Some(GIB),
        )
        .unwrap();
        assert_eq!(left_out.store.config.max_key_bytes, Some(512 * MIB));
    }

    #[test]
    fn the_start_says_the_limit_and_the_keys_cap() {
        let pod = Memory::Limit {
            bytes: 512 * MIB,
            from: "memory.max",
        };
        assert_eq!(
            described(pod, keys(None, Some(512 * MIB))),
            "memory: limit 512 MiB (memory.max); keys 256 MiB (half the limit)"
        );
        assert_eq!(
            described(pod, keys(Some(GIB), Some(512 * MIB))),
            "memory: limit 512 MiB (memory.max); keys 256 MiB (the file's 1024 MiB, cut to half the limit)"
        );
        assert_eq!(
            described(Memory::NoLimit, keys(None, None)),
            "memory: no limit; keys 256 MiB (no limit to work from)"
        );
        assert_eq!(
            described(Memory::NoLimit, keys(Some(MIB), None)),
            "memory: no limit; keys 1 MiB (the file's)"
        );
    }

    #[test]
    fn a_store_the_pod_could_not_run_on_is_refused_as_the_file_is_read() {
        assert_eq!(
            parsed_from(&sections("", "")).err(),
            Some("`pod.address` is for the store, and there is no `store` section".to_owned())
        );
        assert_eq!(
            parsed_from(&format!("pod: {{ listen: 0.0.0.0:7000 }}\n{STORE}")).err(),
            Some(
                "`pod.address`, or an address in `POD_IP`, is needed with a `store` section"
                    .to_owned()
            )
        );
        assert_eq!(
            parsed_from(&with("")).map(|_| ()).err(),
            None,
            "a store of its defaults"
        );
        assert_eq!(
            parsed_from(&sections(
                "",
                "store: { seeds: [rl-1.rl:7000], stop_serving_ms: 500 }\n"
            ))
            .err(),
            Some(
                "`store.stop_serving_ms` 500 must be more than a heartbeat (100 ms) and at \
                 least 200 ms less than `store.silence_ms` 600"
                    .to_owned()
            )
        );
    }

    /// A store section names its seeds, one at least: with none a pod no forming named would
    /// never join (#838).
    #[test]
    fn a_store_with_no_seeds_is_refused_as_the_file_is_read() {
        assert_eq!(
            parsed_from(&sections("", "store: { seeds: [] }\n")).err(),
            Some(
                "`store.seeds`: at least one address, which a pod asks to join a cluster \
                 that already runs; a lone pod names its own"
                    .to_owned()
            )
        );
        let left_out = parsed_from(&sections("", "store: {}\n")).unwrap_err();
        assert!(left_out.contains("missing field `seeds`"), "{left_out}");
        // A lone pod's, its own address its seed.
        let lone = parsed_from(&sections("", "store: { seeds: [rl-0.rl:7000] }\n")).unwrap();
        assert_eq!(lone.store.seeds, [lone.store.address.as_str()]);
    }

    #[test]
    fn the_certificate_files_go_together_or_the_pod_is_served_plain() {
        assert_eq!(parsed_from(&with("")).unwrap().tls, None);
        let files = [
            "certificate: pod.pem",
            "key: pod.key",
            "authorities: ca.pem",
            "trust_domain: edge.cluster.local",
        ];
        let tls =
            |given: &[&str]| parsed_from(&with(&format!("tls: {{ {} }}\n", given.join(", "))));
        assert_eq!(
            tls(&files).unwrap().tls,
            Some(PodFiles {
                certificate: "/etc/edgerush/pod.pem".into(),
                key: "/etc/edgerush/pod.key".into(),
                authorities: "/etc/edgerush/ca.pem".into(),
                trust_domain: "edge.cluster.local".to_owned(),
            })
        );
        for left_out in 0..files.len() {
            let mut given = files.to_vec();
            given.remove(left_out);
            assert!(tls(&given).is_err(), "{given:?}");
        }
    }

    /// The file the operator writes for a ControlPlane's service, `service` as it declares
    /// it, as the pod at `10.1.2.3` runs it.
    fn the_operators(service: &str) -> PodSettings {
        use edgerush_planes::objects::{Install, Object, for_control_plane};
        let control_plane = serde_saphyr::from_str(&format!(
            "apiVersion: gateway.edgerush.dev/v1alpha1
kind: ControlPlane
metadata: {{ name: payments, namespace: edge, uid: uid-of-payments }}
spec:
  watch: {{ namespaces: {{ from: Same }} }}
  rateLimiting: {{ service: {service} }}
"
        ))
        .unwrap();
        let install = Install {
            image: "edgerush:test".to_owned(),
            cluster_domain: "cluster.local".to_owned(),
        };
        let objects = for_control_plane(&control_plane, &Default::default(), &install).unwrap();
        let file = objects
            .iter()
            .find_map(|object| match object {
                Object::ConfigMap(config_map) => config_map.data.as_ref()?.get("service.yaml"),
                _ => None,
            })
            .unwrap();
        let own = Some("10.1.2.3".parse().unwrap());
        parsed(
            file.as_bytes(),
            Path::new("/etc/edgerush/ratelimit"),
            own,
            None,
        )
        .unwrap()
    }

    /// What the operator writes is a file a pod runs, as the ControlPlane declares it: each
    /// pod at its own address, finding the others through their headless Service, its
    /// certificate the one the control plane writes.
    #[test]
    fn a_pod_runs_the_file_the_operator_writes() {
        let settings = the_operators("{ shards: 64, copies: 1, maxKeyBytes: 1048576 }");
        assert_eq!(settings.listen, "0.0.0.0:7000".parse().unwrap());
        assert_eq!(settings.metrics, Some("0.0.0.0:9090".parse().unwrap()));
        // Its readiness on a port of its own, which its probe asks.
        assert_eq!(settings.health, Some("0.0.0.0:8081".parse().unwrap()));
        assert_eq!(settings.store.address, "10.1.2.3:7000");
        assert_eq!(
            settings.store.seeds,
            ["edgerush-ratelimit-payments-peers.edge.svc:7000"]
        );
        assert_eq!(settings.store.config.shards, 64);
        assert_eq!(settings.store.config.replicas, 1);
        assert_eq!(settings.store.config.max_key_bytes, Some(1 << 20));
        assert!(settings.store.forwarder_decides);
        assert_eq!(settings.grace, Duration::from_secs(30));
        assert_eq!(
            settings.tls,
            Some(PodFiles {
                certificate: "/etc/edgerush/identity/tls.crt".into(),
                key: "/etc/edgerush/identity/tls.key".into(),
                authorities: "/etc/edgerush/identity/ca.crt".into(),
                trust_domain: "payments.cluster.local".to_owned(),
            })
        );
        let defaults = the_operators("{}");
        assert_eq!(defaults.store.config.shards, 256);
        assert_eq!(defaults.store.config.replicas, 2);
        assert_eq!(defaults.store.config.max_key_bytes, Some(MAX_KEY_BYTES));
        assert!(
            !the_operators("{ forwarderDecides: false }")
                .store
                .forwarder_decides
        );
        // Its keys copied whole as it stops: 3 GiB at the pace, 128 s, and 10 (#883).
        assert_eq!(
            the_operators("{ copies: 0, maxKeyBytes: 3221225472 }").grace,
            Duration::from_secs(138)
        );
    }

    /// The pace the operator gives a pod as long to stop by as its keys take copied at is
    /// the store's (#883).
    #[test]
    fn the_operator_sizes_a_pods_grace_by_the_stores_pace() {
        assert_eq!(
            edgerush_planes::objects::ratelimit::STORE_PACE_BYTES,
            edgerush_cluster::Config::defaults().pace_bytes
        );
    }
}
