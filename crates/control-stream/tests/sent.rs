//! A config sent arrives the same: every example config, and every config the golden
//! translation cases expect, with certificates of its own, and one with limits of every
//! kind, through the wire and run.

use edgerush_config::{Certificate, Config, HarnessFile};
use edgerush_control_stream::{Offer, Session, Staging, Taken, Versions, wire};
use prost::Message;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[test]
fn every_config_sent_arrives_the_same() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |path: &Path| fs::read_to_string(path).unwrap().replace("\r\n", "\n");
    let mut configs: Vec<(String, Config)> = Vec::new();
    for path in [
        "examples/all-features.yaml",
        "examples/dev-harness.yaml",
        "examples/grpc.yaml",
        "examples/docker-compose/config/edgerush.yaml",
    ] {
        let file: HarnessFile = serde_saphyr::from_str(&read(&root.join(path))).unwrap();
        configs.push((
            path.to_owned(),
            file.into_config(
                BTreeMap::new(),
                None,
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
            ),
        ));
    }
    let golden = root.join("crates/translate/tests/golden");
    let mut cases: Vec<_> = fs::read_dir(&golden)
        .unwrap()
        .map(|entry| entry.unwrap().path().join("config.yaml"))
        .filter(|path| path.exists())
        .collect();
    cases.sort();
    assert!(!cases.is_empty(), "no golden cases");
    for path in cases {
        let config: Config = serde_saphyr::from_str(&read(&path)).unwrap();
        configs.push((path.display().to_string(), config));
    }
    let mut versions = Versions::new(7);
    for (name, mut config) in configs {
        config.certificates = (0..2)
            .map(|n| {
                let certificate = Certificate {
                    chain: format!("chain {n}"),
                    key: format!("key {n}"),
                };
                (format!("shop/secret-{n}"), certificate)
            })
            .collect();
        let offer = Offer::new(&config, None, &mut versions).unwrap();
        let mut staging = Staging::new();
        let mut session = Session::open(staging.hello()).unwrap();
        let mut ran = None;
        for message in session.send(&offer) {
            let message = wire::ToDataPlane::decode(message.encode_to_vec().as_slice()).unwrap();
            match staging.take(message).unwrap() {
                Taken::Run(run) => ran = Some(*run),
                Taken::Nothing => {}
                Taken::Say(report) => panic!("{name}: {report:?}"),
                // No offer sends the gateway's addresses.
                Taken::Gateway(addresses) => panic!("{name}: {addresses:?}"),
            }
        }
        assert_eq!(ran.as_ref(), Some(&config), "{name}");
    }
}

/// Limits sent arrive the same, every field of their model stated or left out.
#[test]
fn limits_sent_arrive_the_same() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let yaml = fs::read_to_string(root.join("examples/dev-harness.yaml")).unwrap();
    let file: HarnessFile = serde_saphyr::from_str(&yaml).unwrap();
    let limits = serde_saphyr::from_str(
        "global: { rate_limits: [per-client, hourly] }
limits:
  - { name: per-client, key: client, model: { bucket: { rate: 100/s, burst: 100 } } }
  - name: order-writes
    match: { methods: [POST, PUT], path_prefix: /v1/orders/ }
    key: client
    model: { fixed_window: { limit: 1000, window: 1m } }
    dry_run: true
  - { name: hourly, match: { methods: [GET] }, key: client, model: { rolling_window: { limit: 100, window: 1h, slots: 60 } } }
  - { name: daily, key: client, model: { rolling_window: { limit: 5000, window: 1d } } }
",
    )
    .unwrap();
    let config = file.into_config(
        BTreeMap::new(),
        Some(limits),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    );
    let offer = Offer::new(&config, None, &mut Versions::new(7)).unwrap();
    let mut staging = Staging::new();
    let mut session = Session::open(staging.hello()).unwrap();
    let mut ran = None;
    for message in session.send(&offer) {
        let message = wire::ToDataPlane::decode(message.encode_to_vec().as_slice()).unwrap();
        if let Taken::Run(run) = staging.take(message).unwrap() {
            ran = Some(*run);
        }
    }
    assert_eq!(ran.as_ref(), Some(&config));
}
