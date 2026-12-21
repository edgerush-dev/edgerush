//! What a pod runs the store with, from its file's `pod.address` and `store` section
//! (`edgerush_config::ServiceStore`), and the member id it takes for each life. A file
//! without `pod.address` gives the pod the address it was given in its environment, as
//! Kubernetes gives each pod its own while every pod reads one file (06 §4).
//!
//! The section names its seeds, one at least: only by asking them does a pod join a cluster
//! that already runs, and a lone pod names its own address. Every other setting left out has
//! the store's default (`Config::defaults`), and the timings are
//! checked against each other as the store checks them. The keys' cap is the file's
//! `keys.max_bytes`, as today's modes have it; how big a copy's part is, how many bytes of
//! parts go unanswered, and how fast whole copies go, are the service's to fix, not the file's.

use super::pod::CLIENTS;
use edgerush_cluster::{Config, ConfigError, NodeId, SHARDS_MOST, Time, ms};
use edgerush_config::{STORE_MOST_MS, ServiceFile};
use std::net::{IpAddr, SocketAddr};

/// What a pod runs the store with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Where the other pods reach it, as it tells them.
    pub address: String,
    /// Addresses it asks as it starts, until it is a member: one at least.
    pub seeds: Vec<String>,
    /// What every pod of the cluster is to share.
    pub config: Config,
    /// Whether it decides a key it would forward from its copy, its owner unheard.
    pub forwarder_decides: bool,
}

/// Why a file's store settings cannot be used, each naming the setting.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SettingsError {
    /// A `store` section, but nowhere for the other pods to reach this one.
    #[error("`pod.address`, or an address in `POD_IP`, is needed with a `store` section")]
    NoAddress,
    /// An address, but no store to give it in.
    #[error("`pod.address` is for the store, and there is no `store` section")]
    NoStore,
    /// No seeds: only by asking them does a pod join a cluster that already runs, so one no
    /// forming named, as one that answered late or one restarted, would stay out for good.
    #[error(
        "`store.seeds`: at least one address, which a pod asks to join a cluster that already \
         runs; a lone pod names its own"
    )]
    NoSeeds,
    /// A timing past [`STORE_MOST_MS`].
    #[error("`store.{0}`: at most an hour, {STORE_MOST_MS} ms")]
    TooLong(&'static str),
    /// A heartbeat of nothing.
    #[error("`store.heartbeat_ms`: a number of milliseconds, at least 1")]
    Heartbeat,
    /// A pod would stop between two heartbeats that both came, or one cut off would serve on
    /// after the others took its shards.
    #[error(
        "`store.stop_serving_ms` {stop_serving} must be more than a heartbeat ({heartbeat} ms) \
         and at least {spare} ms less than `store.silence_ms` {silence}"
    )]
    StopServing {
        /// `store.stop_serving_ms`.
        stop_serving: u64,
        /// `store.heartbeat_ms`.
        heartbeat: u64,
        /// Two heartbeats.
        spare: u64,
        /// `store.silence_ms`.
        silence: u64,
    },
    /// No shards, or more than a table names in one message.
    #[error("`store.shards`: a number of shards, from 1 to {SHARDS_MOST}")]
    Shards,
    /// Copies sent without end.
    #[error("`store.cycle_ms`: a number of milliseconds, at least 1")]
    Cycle,
    /// One of the service's own settings, which no file sets.
    #[error("the store's settings the service fixes cannot be used: {0:?}")]
    Fixed(ConfigError),
}

/// The store's settings in `file`, its keys capped at `max_key_bytes`: none when it has no
/// `store` section. Where the file says no `pod.address`, the pod is reached at `own`, the
/// address it was given, on the port it listens on.
///
/// # Errors
///
/// The first [`SettingsError`] the file has.
pub fn settings(
    file: &ServiceFile,
    max_key_bytes: u64,
    own: Option<IpAddr>,
) -> Result<Option<Settings>, SettingsError> {
    let given = own.map(|ip| SocketAddr::new(ip, file.pod.listen.port()).to_string());
    let (address, store) = match (file.pod.address.clone().or(given), &file.store) {
        (None, None) => return Ok(None),
        (None, Some(_)) => return Err(SettingsError::NoAddress),
        // Only an address the file says is one without a store; one given is not its to say.
        (Some(_), None) if file.pod.address.is_some() => return Err(SettingsError::NoStore),
        (Some(_), None) => return Ok(None),
        (Some(address), Some(store)) => (address, store),
    };
    if store.seeds.is_empty() {
        return Err(SettingsError::NoSeeds);
    }
    let defaults = Config::defaults();
    let millis = |name, set: Option<u64>, default: Time| match set {
        None => Ok(default),
        Some(set) if set <= STORE_MOST_MS => Ok(ms(set)),
        Some(_) => Err(SettingsError::TooLong(name)),
    };
    let config = Config {
        heartbeat: millis("heartbeat_ms", store.heartbeat_ms, defaults.heartbeat)?,
        stop_serving: millis(
            "stop_serving_ms",
            store.stop_serving_ms,
            defaults.stop_serving,
        )?,
        silence: millis("silence_ms", store.silence_ms, defaults.silence)?,
        election_jitter: millis(
            "election_jitter_ms",
            store.election_jitter_ms,
            defaults.election_jitter,
        )?,
        cycle: millis("cycle_ms", store.cycle_ms, defaults.cycle)?,
        skew_warning: millis(
            "skew_warning_ms",
            store.skew_warning_ms,
            defaults.skew_warning,
        )?,
        shards: store.shards.unwrap_or(defaults.shards),
        replicas: store.replicas.unwrap_or(defaults.replicas),
        max_key_bytes: Some(max_key_bytes),
        ..defaults
    };
    config.check().map_err(|error| match error {
        ConfigError::Heartbeat => SettingsError::Heartbeat,
        ConfigError::StopServing => {
            let heartbeat = config.heartbeat / ms(1);
            SettingsError::StopServing {
                stop_serving: config.stop_serving / ms(1),
                heartbeat,
                spare: heartbeat.saturating_mul(2),
                silence: config.silence / ms(1),
            }
        }
        ConfigError::Shards => SettingsError::Shards,
        ConfigError::Cycle => SettingsError::Cycle,
        ConfigError::PartBytes | ConfigError::PaceBytes => SettingsError::Fixed(error),
    })?;
    Ok(Some(Settings {
        address,
        seeds: store.seeds.clone(),
        config,
        forwarder_decides: store.forwarder_decides.unwrap_or(true),
    }))
}

/// A member id for this life of the pod: a restarted pod is a new member, which no earlier
/// life's id may name. 63 random bits, below every client's id ([`CLIENTS`]) and the control
/// plane's: two lives share one only by a chance of one in 2^63, and no clock set back can
/// give one an earlier life's.
///
/// # Errors
///
/// BoringSSL's, when its generator fails.
pub fn member_id() -> Result<NodeId, boring::error::ErrorStack> {
    let mut bytes = [0; 8];
    boring::rand::rand_bytes(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes) % CLIENTS)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file with `pod`'s more and `store`'s section, if any.
    fn file(pod: &str, store: Option<&str>) -> ServiceFile {
        let store = store.map_or(String::new(), |store| format!("store: {{ {store} }}\n"));
        serde_saphyr::from_str(&format!("pod: {{ listen: 0.0.0.0:7000{pod} }}\n{store}")).unwrap()
    }

    const ADDRESS: &str = ", address: rl-0.rl:7000";

    /// A seed, which a store section needs.
    const SEEDED: &str = "seeds: [rl-1.rl:7000]";

    #[test]
    fn a_file_without_a_store_has_none() {
        assert_eq!(settings(&file("", None), 1 << 20, None), Ok(None));
    }

    #[test]
    fn what_is_left_out_has_the_stores_default_and_the_keys_their_cap() {
        let settings = settings(&file(ADDRESS, Some(SEEDED)), 1 << 20, None)
            .unwrap()
            .unwrap();
        assert_eq!(
            settings,
            Settings {
                address: "rl-0.rl:7000".to_owned(),
                seeds: vec!["rl-1.rl:7000".to_owned()],
                config: Config {
                    max_key_bytes: Some(1 << 20),
                    ..Config::defaults()
                },
                forwarder_decides: true,
            }
        );
    }

    #[test]
    fn each_setting_said_is_the_stores() {
        let store = "seeds: [rl-1:7000, rl-2:7000], shards: 64, replicas: 1, heartbeat_ms: 50, \
                     stop_serving_ms: 200, silence_ms: 300, election_jitter_ms: 100, \
                     cycle_ms: 20, skew_warning_ms: 500, forwarder_decides: false";
        let settings = settings(&file(ADDRESS, Some(store)), 1 << 30, None)
            .unwrap()
            .unwrap();
        assert_eq!(settings.seeds, ["rl-1:7000", "rl-2:7000"]);
        assert!(!settings.forwarder_decides);
        assert_eq!(
            settings.config,
            Config {
                heartbeat: ms(50),
                stop_serving: ms(200),
                silence: ms(300),
                election_jitter: ms(100),
                cycle: ms(20),
                shards: 64,
                replicas: 1,
                max_key_bytes: Some(1 << 30),
                skew_warning: ms(500),
                ..Config::defaults()
            }
        );
    }

    #[test]
    fn an_address_goes_with_a_store_and_a_store_with_an_address() {
        assert_eq!(
            settings(&file("", Some(SEEDED)), 1, None),
            Err(SettingsError::NoAddress)
        );
        assert_eq!(
            settings(&file(ADDRESS, None), 1, None),
            Err(SettingsError::NoStore)
        );
    }

    /// Only by asking its seeds does a pod join a cluster that already runs, so a store with
    /// none is refused: named by no forming, as one that answered late or one restarted, it
    /// would stay out for good (#838). A lone pod names its own address.
    #[test]
    fn a_store_names_at_least_one_seed() {
        assert_eq!(
            settings(&file(ADDRESS, Some("seeds: []")), 1, None),
            Err(SettingsError::NoSeeds)
        );
        let lone = settings(&file(ADDRESS, Some("seeds: [rl-0.rl:7000]")), 1, None);
        assert_eq!(lone.unwrap().unwrap().seeds, ["rl-0.rl:7000"]);
    }

    #[test]
    fn a_pod_without_an_address_takes_its_own_ip_with_the_port_it_listens_on() {
        let own = |ip: &str| settings(&file("", Some(SEEDED)), 1, Some(ip.parse().unwrap()));
        assert_eq!(own("10.1.2.3").unwrap().unwrap().address, "10.1.2.3:7000");
        assert_eq!(own("fd00::1").unwrap().unwrap().address, "[fd00::1]:7000");
        // An address the file says is the pod's, whatever it was given.
        let said = settings(
            &file(ADDRESS, Some(SEEDED)),
            1,
            Some("10.1.2.3".parse().unwrap()),
        );
        assert_eq!(said.unwrap().unwrap().address, "rl-0.rl:7000");
        // No store, no address needed: the pod refuses a file without one elsewhere.
        assert_eq!(
            settings(&file("", None), 1, Some("10.1.2.3".parse().unwrap())),
            Ok(None)
        );
    }

    #[test]
    fn timings_that_cannot_be_used_are_refused_by_name() {
        for (store, refused) in [
            ("heartbeat_ms: 0", SettingsError::Heartbeat),
            ("cycle_ms: 0", SettingsError::Cycle),
            ("shards: 0", SettingsError::Shards),
            ("shards: 4097", SettingsError::Shards),
            // A buffer short of two heartbeats, and a stop no longer than a heartbeat.
            (
                "stop_serving_ms: 401",
                SettingsError::StopServing {
                    stop_serving: 401,
                    heartbeat: 100,
                    spare: 200,
                    silence: 600,
                },
            ),
            (
                "heartbeat_ms: 400",
                SettingsError::StopServing {
                    stop_serving: 400,
                    heartbeat: 400,
                    spare: 800,
                    silence: 600,
                },
            ),
            // Past an hour, which would overflow the store's clock if it were let through.
            ("silence_ms: 3600001", SettingsError::TooLong("silence_ms")),
            (
                "election_jitter_ms: 18446744073709551615",
                SettingsError::TooLong("election_jitter_ms"),
            ),
        ] {
            assert_eq!(
                settings(&file(ADDRESS, Some(&format!("{SEEDED}, {store}"))), 1, None),
                Err(refused),
                "{store}"
            );
        }
        // At the edges: an hour, and a stop exactly two heartbeats short.
        let edge = |store: &str| file(ADDRESS, Some(&format!("{SEEDED}, {store}")));
        assert!(settings(&edge("skew_warning_ms: 3600000"), 1, None).is_ok());
        assert!(settings(&edge("stop_serving_ms: 400"), 1, None).is_ok());
        assert!(settings(&edge("shards: 4096"), 1, None).is_ok());
    }

    #[test]
    fn a_member_id_is_new_each_life_and_never_a_clients() {
        let ids: Vec<NodeId> = (0..64).map(|_| member_id().unwrap()).collect();
        assert!(ids.iter().all(|id| *id < CLIENTS), "{ids:?}");
        let mut apart = ids.clone();
        apart.sort_unstable();
        apart.dedup();
        assert_eq!(apart.len(), ids.len(), "{ids:?}");
        // Not stuck below half the range either: 64 ids all under 2^62 is one in 2^64.
        assert!(ids.iter().any(|id| *id >= CLIENTS / 2), "{ids:?}");
    }
}
