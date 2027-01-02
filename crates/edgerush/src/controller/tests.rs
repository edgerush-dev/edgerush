use super::*;
use edgerush_certificates::testing::Authority;
use edgerush_config::{Config, HarnessFile};
use edgerush_control_service::Unserved;
use edgerush_control_stream::Staging;
use edgerush_controller::status::address;
use edgerush_kubernetes::Timing;
use edgerush_kubernetes::testing::{Answer, Fake, answer, token};
use edgerush_planes::platform_defaults::PlatformDefaults;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;

fn parsed(args: &[&str]) -> Result<Parsed, UsageError> {
    parse(args.iter().map(ToString::to_string))
}

#[test]
fn it_needs_its_data_plane_and_watches_the_cluster_or_each_namespace_given() {
    assert_eq!(
        parsed(&["--data-plane", "p"]),
        Ok(Parsed::Control(Box::new(Options {
            settings: Settings::File(PathBuf::from("p")),
            scope: WatchScope::Parts(vec![Scope::Cluster]),
            write_config: None,
            stream: None,
            leader: None,
            webhook: None,
            metrics: None,
            health: None,
            peers: None,
        })))
    );
    assert_eq!(
        parsed(&[
            "--namespace",
            "shop",
            "--data-plane",
            "p",
            "--namespace",
            "blog",
            "--write-config",
            "c"
        ]),
        Ok(Parsed::Control(Box::new(Options {
            settings: Settings::File(PathBuf::from("p")),
            scope: WatchScope::Parts(vec![
                Scope::Namespace("shop".to_owned()),
                Scope::Namespace("blog".to_owned())
            ]),
            write_config: Some(PathBuf::from("c")),
            stream: None,
            leader: None,
            webhook: None,
            metrics: None,
            health: None,
            peers: None,
        })))
    );
    assert_eq!(parsed(&["--help"]), Ok(Parsed::Help));
    assert_eq!(
        parsed(&["--namespace", "shop"]),
        Err(UsageError::Required(
            "--data-plane <FILE> or --control-plane <NAME>"
        ))
    );
    assert_eq!(
        parsed(&["--data-plane", "p", "--data-plane", "q"]),
        Err(UsageError::Twice("--data-plane"))
    );
    assert_eq!(
        parsed(&["--write-config", "c", "--write-config", "d"]),
        Err(UsageError::Twice("--write-config"))
    );
    assert_eq!(
        parsed(&["--namespace", "shop", "--namespace", "shop"]),
        Err(UsageError::NamespaceTwice("shop".to_owned()))
    );
    assert_eq!(
        parsed(&["--namespace", "Shop"]),
        Err(UsageError::Namespace(
            "Shop".to_owned(),
            ApiError::Namespace("Shop".to_owned())
        ))
    );
    assert_eq!(
        parsed(&["--namespace"]),
        Err(UsageError::NoValue("--namespace"))
    );
    assert_eq!(parsed(&["p"]), Err(UsageError::Unexpected("p".to_owned())));
}

#[test]
fn a_selector_of_namespaces_is_followed_instead_of_namespaces_given() {
    let scope = |args: &[&str]| match parsed(args) {
        Ok(Parsed::Control(options)) => Ok(options.scope),
        Ok(Parsed::Help) => panic!("help"),
        Err(error) => Err(error),
    };
    assert_eq!(
        scope(&[
            "--data-plane",
            "p",
            "--namespace-selector",
            "team=payments,env in (canary,prod)"
        ]),
        Ok(WatchScope::Selector(
            "team=payments,env in (canary,prod)".to_owned()
        ))
    );
    // No requirement is every namespace, each followed as it comes and goes.
    assert_eq!(
        scope(&["--data-plane", "p", "--namespace-selector", ""]),
        Ok(WatchScope::Selector(String::new()))
    );
    assert_eq!(
        scope(&[
            "--data-plane",
            "p",
            "--namespace-selector",
            "a",
            "--namespace-selector",
            "b"
        ]),
        Err(UsageError::Twice("--namespace-selector"))
    );
    for args in [
        [
            "--namespace",
            "shop",
            "--namespace-selector",
            "team=payments",
        ],
        [
            "--namespace-selector",
            "team=payments",
            "--namespace",
            "shop",
        ],
    ] {
        let mut args = args.to_vec();
        args.extend(["--data-plane", "p"]);
        assert_eq!(scope(&args), Err(UsageError::NamespacesAndSelector));
    }
}

/// A file of the tests' own, `name`, holding `contents`.
fn file(name: &str, contents: &str) -> PathBuf {
    let dir = std::env::temp_dir().join("edgerush-controller-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, contents).unwrap();
    path
}

/// A data plane of class `edge`, of no Gateway, with these more settings.
fn plane_with(more: &str) -> String {
    format!(
        r#"
ingress_class: edge
cluster_domain: cluster.local
ingress_hosts_fall_through: false
ingress_https_redirect: false
ingress_https_redirect_max_age: 30
{more}"#
    )
}

fn plane() -> String {
    plane_with("")
}

/// Outside a cluster, there is no API server to follow the cluster through, and it says so.
#[test]
fn outside_a_cluster_it_does_not_start() {
    let plane = file("outside-plane.yaml", &plane());
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let status = command(
        ["--data-plane", plane.to_str().unwrap()]
            .into_iter()
            .map(ToOwned::to_owned),
        &mut stdout,
        &mut stderr,
    );
    let stderr = String::from_utf8(stderr).unwrap();
    assert_eq!(status, crate::EXIT_USAGE, "{stderr}");
    assert!(
        stderr.starts_with("error: the API server cannot be reached as a pod reaches it: "),
        "{stderr}"
    );
}

#[test]
fn settings_that_cannot_be_read_stop_it_before_it_looks_for_a_cluster() {
    let plane = file("unreadable-plane.yaml", "ingress_class: [");
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let status = command(
        ["--data-plane", plane.to_str().unwrap()]
            .into_iter()
            .map(ToOwned::to_owned),
        &mut stdout,
        &mut stderr,
    );
    let stderr = String::from_utf8(stderr).unwrap();
    assert_eq!(status, crate::EXIT_USAGE, "{stderr}");
    assert!(stderr.contains("is not what was expected"), "{stderr}");
}

/// It raises its soft open-file limit to the hard one before it opens anything, as the
/// data plane does: a container's soft limit of 1,024 would leave it a thousand files for
/// every data plane's stream, the webhook, its probes and its watches of the API server.
/// Raised, it says nothing of it.
#[cfg(unix)]
#[test]
fn it_raises_its_open_file_limit_as_it_starts() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let before = getrlimit(Resource::Nofile);
    // One below what it can be raised to: harmless to tests beside it in one process.
    let lowered = before.maximum.unwrap_or(1 << 20) - 1;
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(lowered),
            maximum: before.maximum,
        },
    )
    .unwrap();
    let plane = file("raising-plane.yaml", "ingress_class: [");
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let status = command(
        ["--data-plane", plane.to_str().unwrap()]
            .into_iter()
            .map(ToOwned::to_owned),
        &mut stdout,
        &mut stderr,
    );
    let stderr = String::from_utf8(stderr).unwrap();
    assert_eq!(status, crate::EXIT_USAGE, "{stderr}");
    let now = getrlimit(Resource::Nofile);
    match now.maximum {
        Some(hard) => assert_eq!(now.current, Some(hard)),
        None => assert!(now.current >= Some(1 << 20), "{now:?}"),
    }
    assert!(!stderr.contains("open files"), "{stderr}");
}

/// A fake API server of IngressClass `edge`, Ingress `shop/web` on `shop.example`,
/// Service `shop/web` and no Secrets, each kind's watch open and quiet.
async fn cluster() -> Fake {
    Fake::start(&["127.0.0.1"], cluster_answer).await
}

/// What [`cluster`] answers `path` with.
fn cluster_answer(path: &str) -> Answer {
    if path.contains("watch=true") {
        return Answer {
            status: 200,
            chunks: vec!["\n".into()],
            pause: Duration::from_secs(60),
        };
    }
    let list = |kind: &str, version: &str, item: &str| {
        answer(
            200,
            &format!(
                r#"{{"apiVersion":"{version}","kind":"{kind}List","metadata":{{"resourceVersion":"5"}},"items":[{item}]}}"#
            ),
        )
    };
    match path.split('?').next().unwrap_or_default() {
        "/apis/networking.k8s.io/v1/ingressclasses" => list(
            "IngressClass",
            "networking.k8s.io/v1",
            r#"{"metadata":{"name":"edge"},"spec":{"controller":"edgerush.dev/ingress-controller"}}"#,
        ),
        "/apis/networking.k8s.io/v1/ingresses" => list(
            "Ingress",
            "networking.k8s.io/v1",
            r#"{"metadata":{"name":"web","namespace":"shop"},"spec":{"ingressClassName":"edge","rules":[{"host":"shop.example","http":{"paths":[{"path":"/","pathType":"Prefix","backend":{"service":{"name":"web","port":{"number":80}}}}]}}]}}"#,
        ),
        "/api/v1/services" => list(
            "Service",
            "v1",
            r#"{"metadata":{"name":"web","namespace":"shop"},"spec":{"ports":[{"name":"http","port":80}]}}"#,
        ),
        "/api/v1/secrets" => list("Secret", "v1", ""),
        "/apis/gateway.edgerush.dev/v1alpha1/ratelimitpolicies" => {
            list("RateLimitPolicy", "gateway.edgerush.dev/v1alpha1", "")
        }
        "/apis/gateway.edgerush.dev/v1alpha1/authpolicies" => {
            list("AuthPolicy", "gateway.edgerush.dev/v1alpha1", "")
        }
        "/apis/gateway.edgerush.dev/v1alpha1/routepolicies" => {
            list("RoutePolicy", "gateway.edgerush.dev/v1alpha1", "")
        }
        "/apis/gateway.edgerush.dev/v1alpha1/accesspolicies" => {
            list("AccessPolicy", "gateway.edgerush.dev/v1alpha1", "")
        }
        "/apis/gateway.edgerush.dev/v1alpha1/trafficpolicies" => {
            list("TrafficPolicy", "gateway.edgerush.dev/v1alpha1", "")
        }
        "/apis/gateway.edgerush.dev/v1alpha1/filters" => {
            list("Filter", "gateway.edgerush.dev/v1alpha1", "")
        }
        "/apis/gateway.edgerush.dev/v1alpha1/platformdefaults" => {
            list("PlatformDefaults", "gateway.edgerush.dev/v1alpha1", "")
        }
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions" => {
            list("CustomResourceDefinition", "apiextensions.k8s.io/v1", "")
        }
        // The control plane's own Service's endpoints, one not ready, and another
        // Service's, which are not the gateway's.
        "/apis/discovery.k8s.io/v1/namespaces/edge/endpointslices" => list(
            "EndpointSlice",
            "discovery.k8s.io/v1",
            r#"{"metadata":{"name":"edgerush-controller-edge-a1","namespace":"edge","labels":{"kubernetes.io/service-name":"edgerush-controller-edge"}},"addressType":"IPv4","endpoints":[{"addresses":["10.244.0.6"],"conditions":{"ready":true}},{"addresses":["10.244.0.5"],"conditions":{"ready":false}}]},{"metadata":{"name":"web-b2","namespace":"edge","labels":{"kubernetes.io/service-name":"web"}},"addressType":"IPv4","endpoints":[{"addresses":["10.244.0.9"]}]}"#,
        ),
        // The control plane's own Service, by its cluster IP, and another, which is not the
        // gateway's.
        "/api/v1/namespaces/edge/services" => list(
            "Service",
            "v1",
            r#"{"metadata":{"name":"edgerush-controller-edge","namespace":"edge"},"spec":{"clusterIP":"10.96.0.20","ports":[{"port":443}]}},{"metadata":{"name":"web","namespace":"edge"},"spec":{"clusterIP":"10.96.0.30","ports":[{"port":80}]}}"#,
        ),
        _ => answer(500, ""),
    }
}

/// Runs the control plane against `fake` for `plane` until `done` holds of what it said,
/// or fails the test. What it said, a line each.
async fn run_until(
    fake: &Fake,
    name: &str,
    plane: &str,
    write_config: Option<PathBuf>,
    listeners: Listeners,
    done: impl Fn(&[String]) -> bool,
) -> Vec<String> {
    run_holding_until(fake, name, plane, write_config, listeners, || {}, done).await
}

/// As [`run_until`], with `hold` run on the control plane's own thread when it first waits
/// to be stopped: its listeners started, and none of its local tasks run yet.
async fn run_holding_until(
    fake: &Fake,
    name: &str,
    plane: &str,
    write_config: Option<PathBuf>,
    listeners: Listeners,
    hold: impl FnOnce(),
    done: impl Fn(&[String]) -> bool,
) -> Vec<String> {
    let api = fake.client(&token(name, "secret"), Timing::default());
    let plane: Plane = serde_saphyr::from_str(plane).unwrap();
    let lines: Rc<RefCell<Vec<String>>> = Rc::default();
    let heard = Rc::clone(&lines);
    let options = Options {
        settings: Settings::File(PathBuf::new()),
        scope: WatchScope::Parts(vec![Scope::Cluster]),
        write_config,
        stream: None,
        leader: None,
        webhook: None,
        metrics: None,
        health: None,
        peers: None,
    };
    let stop = {
        let lines = Rc::clone(&lines);
        async move {
            hold();
            tokio::time::timeout(Duration::from_secs(10), async {
                while !done(&lines.borrow()) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("never done: {:?}", lines.borrow()));
            Ok(())
        }
    };
    tokio::task::LocalSet::new()
        .run_until(control_until(
            api,
            options,
            Source::Fixed(plane),
            listeners,
            None,
            stop,
            move |line| {
                heard
                    .borrow_mut()
                    .extend(line.lines().map(ToOwned::to_owned));
            },
        ))
        .await
        .unwrap();
    lines.take()
}

/// What it waits on is said, then each translation, which `--write-config` writes whole as
/// the development harness reads a file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_translation_is_said_and_written_as_a_harness_file() {
    let fake = cluster().await;
    let written = std::env::temp_dir()
        .join("edgerush-controller-tests")
        .join("written.yaml");
    let _gone = std::fs::remove_file(&written);
    let lines = run_until(
        &fake,
        "controller-writes",
        &plane(),
        Some(written.clone()),
        Listeners {
            stream: None,
            webhook: None,
            metrics: None,
            health: None,
            peers: None,
        },
        |lines| lines.iter().any(|line| line.starts_with("written to ")),
    )
    .await;
    // The Gateway API's CRDs after them.
    assert!(
        lines[0].starts_with(
            "waiting to have listed ingressclasses in the cluster, ingresses in the cluster, \
             services in the cluster, secrets in the cluster, ratelimitpolicies in the \
             cluster, authpolicies in the cluster, routepolicies in the cluster, \
             accesspolicies in the cluster, trafficpolicies in the cluster, \
             filters in the cluster, \
             platformdefaults in the cluster, customresourcedefinitions named "
        ),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|line| line.starts_with(
            "1 routes and 1 upstreams translated; 0 left out; 0 paths without their backend;"
        )),
        "{lines:?}"
    );
    let file: HarnessFile =
        serde_saphyr::from_str(&std::fs::read_to_string(&written).unwrap()).unwrap();
    let config: Config = file.into_config(
        BTreeMap::new(),
        None,
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    );
    let routes: Vec<&str> = config
        .routes
        .iter()
        .map(|route| route.name.as_str())
        .collect();
    assert_eq!(routes, ["ingress/shop/web/shop.example"]);
    assert_eq!(
        config.upstreams.keys().collect::<Vec<_>>(),
        ["shop/web/http"]
    );
}

/// A config the data plane would refuse is said, with why, and not written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_config_the_data_plane_would_refuse_is_said_and_not_written() {
    let fake = cluster().await;
    let written = std::env::temp_dir()
        .join("edgerush-controller-tests")
        .join("refused.yaml");
    let _gone = std::fs::remove_file(&written);
    let lines = run_until(
        &fake,
        "controller-refuses",
        &plane_with(
            "ports:
  80: { forwarding: { trusted_proxies: [\"10.1.2.3/8\"], trusted_only_headers: [] } }",
        ),
        Some(written.clone()),
        Listeners {
            stream: None,
            webhook: None,
            metrics: None,
            health: None,
            peers: None,
        },
        |lines| lines.iter().any(|line| line.contains("listener `port-80`")),
    )
    .await;
    assert!(
        lines
            .iter()
            .any(|line| line == "the data plane would refuse the config, which is not handed on:"),
        "{lines:?}"
    );
    assert!(!written.exists(), "a refused config written");
}

/// With --authority, the stream's certificate is signed from the authority that Secret
/// holds, the control plane's own or the platform's, in place of files; never both, and
/// only for a ControlPlane, whose trust domain it signs in.
#[test]
fn the_streams_certificate_is_signed_from_an_authority_instead_of_files() {
    let stream_of = |args: &[&str]| match parsed(args) {
        Ok(Parsed::Control(options)) => options.stream.map(|stream| stream.credentials),
        other => panic!("not parsed: {other:?}"),
    };
    let base = ["--control-plane", "edge", "--listen", "[::]:9443"];
    let with = |more: &[&'static str]| {
        let mut args = base.to_vec();
        args.extend(more);
        args
    };
    assert_eq!(
        stream_of(&with(&[
            "--authority",
            "edgerush-controller-edge-authority"
        ])),
        Some(StreamCredentials::Authority {
            secret: "edgerush-controller-edge-authority".to_owned(),
            kind: Kind::Made
        })
    );
    assert_eq!(
        stream_of(&with(&[
            "--authority-provided",
            "--authority",
            "platform-ca"
        ])),
        Some(StreamCredentials::Authority {
            secret: "platform-ca".to_owned(),
            kind: Kind::Provided
        })
    );
    assert_eq!(
        parsed(&with(&["--authority", "a", "--certificate", "c"])),
        Err(UsageError::Together)
    );
    assert_eq!(
        parsed(&["--control-plane", "edge", "--authority", "a"]),
        Err(UsageError::Together)
    );
    assert_eq!(
        parsed(&with(&["--authority-provided"])),
        Err(UsageError::AuthorityProvidedAlone)
    );
    assert_eq!(
        parsed(&with(&[
            "--authority",
            "a",
            "--authority-provided",
            "--authority-provided"
        ])),
        Err(UsageError::Twice("--authority-provided"))
    );
    assert_eq!(
        parsed(&with(&["--authority", "Not_A_Name"])),
        Err(UsageError::Authority("Not_A_Name".to_owned()))
    );
    // The webhook served with the control plane's own certificate, which it signs, as the
    // stream is (05 §2); or with files all the same.
    let webhook_of = |args: &[&str]| match parsed(args) {
        Ok(Parsed::Control(options)) => options.webhook,
        other => panic!("not parsed: {other:?}"),
    };
    assert_eq!(
        webhook_of(&with(&[
            "--authority",
            "a",
            "--webhook-listen",
            "[::]:8443"
        ])),
        Some(Box::new(Webhook {
            listen: "[::]:8443".parse().unwrap(),
            files: None,
        }))
    );
    assert_eq!(
        webhook_of(&with(&[
            "--authority",
            "a",
            "--webhook-listen",
            "[::]:8443",
            "--webhook-certificate",
            "c",
            "--webhook-key",
            "k"
        ]))
        .and_then(|webhook| webhook.files),
        Some(CertificateFiles {
            certificate: PathBuf::from("c"),
            key: PathBuf::from("k"),
        })
    );
    // Not with the stream's files, which sign nothing.
    assert_eq!(
        parsed(&[
            "--control-plane",
            "edge",
            "--listen",
            "[::]:9443",
            "--certificate",
            "c",
            "--key",
            "k",
            "--authorities",
            "a",
            "--webhook-listen",
            "[::]:8443"
        ]),
        Err(UsageError::WebhookTogether)
    );
    assert_eq!(
        parsed(&[
            "--data-plane",
            "p",
            "--listen",
            "[::]:9443",
            "--authority",
            "a"
        ]),
        Err(UsageError::AuthorityWithoutControlPlane)
    );
}

/// Each certificate the issuer signs is taken once: none is waited for, and one taken is
/// not taken again until another is signed.
#[tokio::test]
async fn each_certificate_signed_is_taken_once() {
    let written = |bundle: &str| Written {
        certificate: "chain".to_owned(),
        key: "key".to_owned(),
        bundle: bundle.to_owned(),
    };
    let quiet = Duration::from_millis(50);
    let (signs, mut signed) = watch::channel(None);
    assert!(
        tokio::time::timeout(quiet, next_signed(&mut signed))
            .await
            .is_err(),
        "taken before one was signed"
    );
    signs.send_replace(Some(written("first")));
    let first = next_signed(&mut signed).await.unwrap();
    assert_eq!(first.authorities, "first");
    assert!(
        tokio::time::timeout(quiet, next_signed(&mut signed))
            .await
            .is_err(),
        "the same taken again"
    );
    signs.send_replace(Some(written("second")));
    assert_eq!(
        next_signed(&mut signed).await.unwrap().authorities,
        "second"
    );
    drop(signs);
    assert!(next_signed(&mut signed).await.is_none());
}

#[test]
fn the_stream_is_given_whole_or_not_at_all() {
    let stream = [
        "--listen",
        "[::]:9443",
        "--certificate",
        "c",
        "--key",
        "k",
        "--authorities",
        "a",
    ];
    let mut args = vec!["--data-plane", "p"];
    args.extend(stream);
    assert_eq!(
        parsed(&args),
        Ok(Parsed::Control(Box::new(Options {
            settings: Settings::File(PathBuf::from("p")),
            scope: WatchScope::Parts(vec![Scope::Cluster]),
            write_config: None,
            stream: Some(Box::new(Stream {
                listen: "[::]:9443".parse().unwrap(),
                credentials: StreamCredentials::Files(Files {
                    certificate: PathBuf::from("c"),
                    key: PathBuf::from("k"),
                    authorities: PathBuf::from("a"),
                }),
            })),
            leader: None,
            webhook: None,
            metrics: None,
            health: None,
            peers: None,
        })))
    );
    // Each of the four left out.
    for left_out in [0, 2, 4, 6] {
        let mut args = vec!["--data-plane", "p"];
        for (i, pair) in stream.chunks(2).enumerate() {
            if i * 2 != left_out {
                args.extend(pair);
            }
        }
        assert_eq!(parsed(&args), Err(UsageError::Together), "{args:?}");
    }
    assert_eq!(
        parsed(&["--listen", "9443"]),
        Err(UsageError::Listen("9443".to_owned()))
    );
    assert_eq!(
        parsed(&["--listen", "[::]:1", "--listen", "[::]:2"]),
        Err(UsageError::Twice("--listen"))
    );
}

#[test]
fn the_webhook_is_given_whole_or_not_at_all() {
    let webhook = [
        "--webhook-listen",
        "[::]:8443",
        "--webhook-certificate",
        "c",
        "--webhook-key",
        "k",
    ];
    let mut args = vec!["--data-plane", "p"];
    args.extend(webhook);
    assert_eq!(
        parsed(&args),
        Ok(Parsed::Control(Box::new(Options {
            settings: Settings::File(PathBuf::from("p")),
            scope: WatchScope::Parts(vec![Scope::Cluster]),
            write_config: None,
            stream: None,
            leader: None,
            webhook: Some(Box::new(Webhook {
                listen: "[::]:8443".parse().unwrap(),
                files: Some(CertificateFiles {
                    certificate: PathBuf::from("c"),
                    key: PathBuf::from("k"),
                }),
            })),
            metrics: None,
            health: None,
            peers: None,
        })))
    );
    // Each of the three left out, the certificate's two too where nothing else signs one.
    assert_eq!(
        parsed(&["--data-plane", "p", "--webhook-listen", "[::]:8443"]),
        Err(UsageError::WebhookTogether)
    );
    for left_out in [0, 2, 4] {
        let mut args = vec!["--data-plane", "p"];
        for (i, pair) in webhook.chunks(2).enumerate() {
            if i * 2 != left_out {
                args.extend(pair);
            }
        }
        assert_eq!(parsed(&args), Err(UsageError::WebhookTogether), "{args:?}");
    }
    assert_eq!(
        parsed(&["--webhook-listen", "8443"]),
        Err(UsageError::WebhookListen("8443".to_owned()))
    );
    for twice in [
        ["--webhook-listen", "[::]:1", "--webhook-listen", "[::]:2"],
        ["--webhook-certificate", "a", "--webhook-certificate", "b"],
        ["--webhook-key", "a", "--webhook-key", "b"],
    ] {
        assert_eq!(
            parsed(&twice),
            Err(UsageError::Twice(twice[0])),
            "{twice:?}"
        );
    }
}

#[test]
fn a_webhook_certificate_that_cannot_be_used_stops_it_before_it_looks_for_a_cluster() {
    let plane = file("webhook-plane.yaml", &plane());
    let missing = std::env::temp_dir()
        .join("edgerush-controller-tests")
        .join("missing-webhook.crt");
    let junk = file("junk-webhook.crt", "not a certificate");
    for (path, said) in [
        (missing.as_path(), "missing-webhook.crt"),
        (junk.as_path(), "the certificate: "),
    ] {
        let path = path.to_str().unwrap();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let status = command(
            [
                "--data-plane",
                plane.to_str().unwrap(),
                "--webhook-listen",
                "127.0.0.1:0",
                "--webhook-certificate",
                path,
                "--webhook-key",
                path,
            ]
            .into_iter()
            .map(ToOwned::to_owned),
            &mut stdout,
            &mut stderr,
        );
        let stderr = String::from_utf8(stderr).unwrap();
        assert_eq!(status, crate::EXIT_USAGE, "{stderr}");
        assert!(
            stderr.starts_with("error: the webhook's certificate: ") && stderr.contains(said),
            "{stderr}"
        );
    }
}

/// A review of an Ingress, of class `edge` and annotated as `annotations` says.
fn review_of(uid: &str, annotations: &str) -> Vec<u8> {
    format!(
        r#"{{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{{"uid":"{uid}","kind":{{"group":"networking.k8s.io","version":"v1","kind":"Ingress"}},"operation":"CREATE","object":{{"metadata":{{"name":"web","namespace":"shop","annotations":{annotations}}},"spec":{{"ingressClassName":"edge","rules":[{{"host":"shop.example","http":{{"paths":[{{"path":"/","pathType":"Prefix","backend":{{"service":{{"name":"web","port":{{"number":80}}}}}}}}]}}}}]}}}}}}}}"#
    )
    .into_bytes()
}

fn classes(listed: bool) -> Listed<IngressClass> {
    Listed {
        listed,
        objects: vec![
            serde_json::from_str(
                r#"{"metadata":{"name":"edge"},"spec":{"controller":"edgerush.dev/ingress-controller"}}"#,
            )
            .unwrap(),
        ],
    }
}

/// The platform's PlatformDefaults, `default`, listed or not, its `keyFetch` the YAML
/// `key_fetch`.
fn defaults(listed: bool, key_fetch: &str) -> Listed<PlatformDefaults> {
    Listed {
        listed,
        objects: vec![
            serde_saphyr::from_str(&format!(
                "metadata: {{ name: default }}\nspec: {{ keyFetch: {key_fetch} }}\n"
            ))
            .unwrap(),
        ],
    }
}

/// A review of AuthPolicy `shop`, its one issuer's key set fetched from `uri`.
fn auth_review_of(uid: &str, uri: &str) -> Vec<u8> {
    format!(
        r#"{{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{{"uid":"{uid}","kind":{{"group":"gateway.edgerush.dev","version":"v1alpha1","kind":"AuthPolicy"}},"operation":"CREATE","object":{{"metadata":{{"name":"shop","namespace":"shop"}},"spec":{{"targetRefs":[{{"group":"gateway.networking.k8s.io","kind":"HTTPRoute","name":"shop"}}],"jwt":{{"issuers":[{{"issuer":"https://idp.example/","jwks":{{"uri":"{uri}"}}}}]}}}}}}}}}}"#
    )
    .into_bytes()
}

/// An AuthPolicy is judged by what the platform's PlatformDefaults allows of the key sets
/// fetched: 503 until they are listed, as there is nothing yet to judge it by; refused
/// with why where its URL's host is off the platform's list, admitted where it is on it.
#[test]
fn an_auth_policy_is_judged_by_the_platforms_list() {
    let planes = harness_planes(&[("", &plane())]);
    let answer = review(
        &planes,
        &classes(true),
        &defaults(false, "{}"),
        &auth_review_of("u-1", "https://idp.example/keys"),
    );
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        String::from_utf8(answer.body).unwrap(),
        "the PlatformDefaults are not listed yet"
    );
    let listing = defaults(true, "{ hosts: [keycloak.auth.svc] }");
    let answered = |uri: &str| {
        let answer = review(
            &planes,
            &classes(true),
            &listing,
            &auth_review_of("u-2", uri),
        );
        assert_eq!(answer.status, StatusCode::OK);
        serde_json::from_slice::<serde_json::Value>(&answer.body).unwrap()
    };
    let refused = answered("https://idp.example/keys");
    assert_eq!(refused["response"]["allowed"], false);
    assert_eq!(
        refused["response"]["status"]["message"],
        "none of its issuers can be served (https://idp.example/: its keys at \
         https://idp.example/keys may not be fetched: idp.example is not one of the hosts the \
         platform lists)"
    );
    let admitted = answered("https://keycloak.auth.svc/certs");
    assert_eq!(admitted["response"]["allowed"], true);
}

/// With --control-plane, the data plane's settings are its DataPlane's, in the cluster's
/// own domain unless one is given; never with --data-plane too.
#[test]
fn a_control_plane_reads_its_data_plane_or_a_file_is_given_but_not_both() {
    let Ok(Parsed::Control(options)) = parsed(&["--control-plane", "edge"]) else {
        panic!("not parsed");
    };
    assert_eq!(
        options.settings,
        Settings::DataPlane {
            control_plane: "edge".to_owned(),
            cluster_domain: "cluster.local".to_owned()
        }
    );
    let Ok(Parsed::Control(options)) = parsed(&[
        "--cluster-domain",
        "cluster.example",
        "--control-plane",
        "edge",
    ]) else {
        panic!("not parsed");
    };
    assert_eq!(
        options.settings,
        Settings::DataPlane {
            control_plane: "edge".to_owned(),
            cluster_domain: "cluster.example".to_owned()
        }
    );
    assert_eq!(
        parsed(&["--data-plane", "p", "--control-plane", "edge"]),
        Err(UsageError::Settings)
    );
    assert_eq!(
        parsed(&["--data-plane", "p", "--cluster-domain", "cluster.example"]),
        Err(UsageError::ClusterDomainWithoutControlPlane)
    );
    assert_eq!(
        parsed(&["--control-plane", "edge.web"]),
        Err(UsageError::ControlPlane("edge.web".to_owned()))
    );
    assert_eq!(
        parsed(&["--control-plane", "edge", "--control-plane", "other"]),
        Err(UsageError::Twice("--control-plane"))
    );
    assert!(matches!(
        parsed(&["--control-plane", "edge", "--cluster-domain", "a b"]),
        Err(UsageError::ClusterDomain(..))
    ));
}

/// Until the data plane's settings are known, as while its DataPlane waits on the operator,
/// a review is answered 503, as there is nothing to judge it for.
#[test]
fn a_review_waits_on_the_data_planes_settings() {
    let answer = review(
        &Planes::new(),
        &classes(true),
        &defaults(true, "{}"),
        &review_of("u-1", "{}"),
    );
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        String::from_utf8(answer.body).unwrap(),
        "the data plane's settings are not known yet"
    );
}

#[test]
fn a_review_is_answered_once_the_classes_are_listed_and_what_is_none_is_a_bad_request() {
    let planes = harness_planes(&[("", &plane())]);
    let answered = |listed: bool, body: &[u8]| {
        let answer = review(&planes, &classes(listed), &defaults(true, "{}"), body);
        (answer.status, String::from_utf8(answer.body).unwrap())
    };
    let (status, body) = answered(false, &review_of("u-1", "{}"));
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, "the IngressClasses are not listed yet");
    let (status, body) = answered(true, &review_of("u-2", "{}"));
    assert_eq!(status, StatusCode::OK);
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["response"]["uid"], "u-2");
    assert_eq!(body["response"]["allowed"], true);
    let (status, body) = answered(true, &review_of("u-3", r#"{"x":"y"}"#));
    assert_eq!(status, StatusCode::OK);
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["response"]["allowed"], false);
    assert_eq!(
        body["response"]["status"]["message"],
        "not supported yet: annotations"
    );
    let (status, body) = answered(true, b"not a review");
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.starts_with("not an AdmissionReview"), "{body}");
}

/// A review of RateLimitPolicy `checkout`, its one limit a bucket of burst `burst`.
fn policy_review_of(uid: &str, burst: u32) -> Vec<u8> {
    format!(
        r#"{{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{{"uid":"{uid}","kind":{{"group":"gateway.edgerush.dev","version":"v1alpha1","kind":"RateLimitPolicy"}},"operation":"CREATE","object":{{"metadata":{{"name":"checkout","namespace":"shop"}},"spec":{{"targetRefs":[{{"group":"gateway.networking.k8s.io","kind":"HTTPRoute","name":"shop"}}],"limits":[{{"name":"per-client","key":"Client","model":{{"bucket":{{"rate":"10/s","burst":{burst}}}}}}}]}}}}}}}}"#
    )
    .into_bytes()
}

/// A RateLimitPolicy is judged alone, with no DataPlane, so it is answered whether or not
/// the data plane's settings are known and the IngressClasses listed: admitted where its
/// limits compile, refused with why where they do not.
#[test]
fn a_rate_limit_policy_is_judged_without_waiting_on_settings_or_classes() {
    let planes = harness_planes(&[("", &plane())]);
    for (planes, listed) in [(&Planes::new(), false), (&planes, false), (&planes, true)] {
        let answered = |body: &[u8]| {
            let answer = review(planes, &classes(listed), &defaults(true, "{}"), body);
            assert_eq!(answer.status, StatusCode::OK);
            serde_json::from_slice::<serde_json::Value>(&answer.body).unwrap()
        };
        let admitted = answered(&policy_review_of("u-1", 10));
        assert_eq!(admitted["response"]["uid"], "u-1");
        assert_eq!(admitted["response"]["allowed"], true);
        let refused = answered(&policy_review_of("u-2", 0));
        assert_eq!(refused["response"]["uid"], "u-2");
        assert_eq!(refused["response"]["allowed"], false);
        assert_eq!(
            refused["response"]["status"]["message"],
            "the data plane would refuse it: limits[per-client].model.bucket.burst: 0 is out of range"
        );
    }
}

/// A RoutePolicy is judged alone, with nothing waited on: admitted where the data plane
/// would take its setting, refused with why where it would not.
#[test]
fn a_route_policy_is_judged_without_waiting_on_anything() {
    let answered = |types: &str| {
        let body = format!(
            r#"{{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{{"uid":"u-1","kind":{{"group":"gateway.edgerush.dev","version":"v1alpha1","kind":"RoutePolicy"}},"operation":"CREATE","object":{{"metadata":{{"name":"shop","namespace":"shop"}},"spec":{{"targetRefs":[{{"group":"gateway.networking.k8s.io","kind":"HTTPRoute","name":"shop"}}],"compression":{{"contentTypes":["{types}"]}}}}}}}}}}"#
        );
        let answer = review(
            &Planes::new(),
            &classes(false),
            &defaults(false, "{}"),
            body.as_bytes(),
        );
        assert_eq!(answer.status, StatusCode::OK);
        serde_json::from_slice::<serde_json::Value>(&answer.body).unwrap()
    };
    assert_eq!(answered("text/html")["response"]["allowed"], true);
    let refused = answered("text/*");
    assert_eq!(refused["response"]["allowed"], false);
    assert_eq!(
        refused["response"]["status"]["message"],
        "compression content type `text/*`: `type/subtype` in lower case, with no parameters \
         and no `*`"
    );
}

/// An AccessPolicy is judged alone, with nothing waited on: admitted where the data plane
/// would take its lists, refused with why where it would not.
#[test]
fn an_access_policy_is_judged_without_waiting_on_anything() {
    let answered = |range: &str| {
        let body = format!(
            r#"{{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{{"uid":"u-1","kind":{{"group":"gateway.edgerush.dev","version":"v1alpha1","kind":"AccessPolicy"}},"operation":"CREATE","object":{{"metadata":{{"name":"office","namespace":"shop"}},"spec":{{"targetRefs":[{{"group":"gateway.networking.k8s.io","kind":"HTTPRoute","name":"shop"}}],"deny":["{range}"]}}}}}}}}"#
        );
        let answer = review(
            &Planes::new(),
            &classes(false),
            &defaults(false, "{}"),
            body.as_bytes(),
        );
        assert_eq!(answer.status, StatusCode::OK);
        serde_json::from_slice::<serde_json::Value>(&answer.body).unwrap()
    };
    assert_eq!(answered("203.0.113.0/24")["response"]["allowed"], true);
    let refused = answered("10.1.2.3/8");
    assert_eq!(refused["response"]["allowed"], false);
    assert_eq!(
        refused["response"]["status"]["message"],
        "deny: `10.1.2.3/8` has bits set past its prefix; the range is `10.0.0.0/8`"
    );
}

/// A TrafficPolicy is judged alone, with nothing waited on: admitted where the data plane
/// would take its setting, refused with why where it would not.
#[test]
fn a_traffic_policy_is_judged_without_waiting_on_anything() {
    let answered = |name: &str| {
        let body = format!(
            r#"{{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{{"uid":"u-1","kind":{{"group":"gateway.edgerush.dev","version":"v1alpha1","kind":"TrafficPolicy"}},"operation":"CREATE","object":{{"metadata":{{"name":"shop","namespace":"shop"}},"spec":{{"targetRefs":[{{"group":"","kind":"Service","name":"shop"}}],"sessionPersistence":{{"cookie":{{"name":"{name}"}}}}}}}}}}}}"#
        );
        let answer = review(
            &Planes::new(),
            &classes(false),
            &defaults(false, "{}"),
            body.as_bytes(),
        );
        assert_eq!(answer.status, StatusCode::OK);
        serde_json::from_slice::<serde_json::Value>(&answer.body).unwrap()
    };
    assert_eq!(answered("cart")["response"]["allowed"], true);
    let refused = answered("a b");
    assert_eq!(refused["response"]["allowed"], false);
    assert_eq!(
        refused["response"]["status"]["message"],
        "`session_persistence.cookie` is `a b`: not a cookie's name"
    );
}

/// A Filter is judged alone, with nothing waited on: admitted where the data plane would
/// take its setting, refused with why where it would not.
#[test]
fn a_filter_is_judged_without_waiting_on_anything() {
    let answered = |origin: &str| {
        let body = format!(
            r#"{{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{{"uid":"u-1","kind":{{"group":"gateway.edgerush.dev","version":"v1alpha1","kind":"Filter"}},"operation":"CREATE","object":{{"metadata":{{"name":"app-origin","namespace":"shop"}},"spec":{{"cors":{{"allowOrigins":["{origin}"]}}}}}}}}}}"#
        );
        let answer = review(
            &Planes::new(),
            &classes(false),
            &defaults(false, "{}"),
            body.as_bytes(),
        );
        assert_eq!(answer.status, StatusCode::OK);
        serde_json::from_slice::<serde_json::Value>(&answer.body).unwrap()
    };
    assert_eq!(answered("https://app.example")["response"]["allowed"], true);
    let refused = answered("https://app.example:99999");
    assert_eq!(refused["response"]["allowed"], false);
    let why = refused["response"]["status"]["message"].as_str().unwrap();
    assert!(
        why.contains("cors origin `https://app.example:99999`: "),
        "{why}"
    );
}

/// The data planes `planes` names, each of these settings in YAML, of no Service.
fn harness_planes(planes: &[(&str, &str)]) -> Planes {
    planes
        .iter()
        .map(|(name, yaml)| {
            let settings = edgerush_controller::Settings {
                plane: serde_saphyr::from_str(yaml).unwrap(),
                service: None,
                generated: false,
                data_plane: None,
            };
            ((*name).to_owned(), settings)
        })
        .collect()
}

/// Of several data planes, an Ingress is judged by the one whose class it is: refused
/// where that one would leave it out, whatever the others are, and admitted where none is
/// of its class.
#[test]
fn a_review_is_judged_by_the_data_plane_of_the_ingresss_class() {
    let other = plane_with("").replace("ingress_class: edge", "ingress_class: other");
    let judged = |planes: &Planes, uid: &str, annotations: &str| {
        let answer = review(
            planes,
            &classes(true),
            &defaults(true, "{}"),
            &review_of(uid, annotations),
        );
        assert_eq!(answer.status, StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&answer.body).unwrap();
        body["response"]["allowed"].as_bool().unwrap()
    };
    let both = harness_planes(&[
        ("DataPlane edge/api", &other),
        ("DataPlane edge/web", &plane()),
    ]);
    assert!(
        !judged(&both, "u-1", r#"{"x":"y"}"#),
        "of edge, which refuses it"
    );
    assert!(judged(&both, "u-2", "{}"));
    let other_alone = harness_planes(&[("DataPlane edge/api", &other)]);
    assert!(
        judged(&other_alone, "u-3", r#"{"x":"y"}"#),
        "of a class no data plane served is"
    );
}

/// The webhook's files, of `authority`'s certificate for `name`, in `dir`, each put in
/// place whole, as Kubernetes swaps a mounted Secret's.
fn webhook_files(dir: &str, authority: &Authority, name: &str) -> CertificateFiles {
    let dir = std::env::temp_dir()
        .join("edgerush-controller-tests")
        .join(dir);
    std::fs::create_dir_all(&dir).unwrap();
    let files = CertificateFiles {
        certificate: dir.join("tls.crt"),
        key: dir.join("tls.key"),
    };
    put_webhook_files(&files, authority, name);
    files
}

fn put_webhook_files(files: &CertificateFiles, authority: &Authority, name: &str) {
    let put = |path: &Path, contents: &str| {
        let beside = path.with_extension("partial");
        std::fs::write(&beside, contents).unwrap();
        std::fs::rename(&beside, path).unwrap();
    };
    let issued = authority.issue(&[name]);
    put(&files.key, &issued.key);
    put(&files.certificate, &issued.chain);
}

/// What the webhook at `address`, named `name`, answers `body` POSTed to it over HTTP/1.1,
/// `authority` trusted: its status line and its body.
async fn posted(address: &str, authority: &Authority, name: &str, body: &[u8]) -> (String, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut builder = boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls()).unwrap();
    let mut trusted = boring::x509::store::X509StoreBuilder::new().unwrap();
    for certificate in boring::x509::X509::stack_from_pem(authority.pem().as_bytes()).unwrap() {
        trusted.add_cert(certificate).unwrap();
    }
    builder.set_verify_cert_store(trusted.build()).unwrap();
    let connector = builder.build();
    let socket = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut stream = tokio_boring::connect(connector.configure().unwrap(), name, socket)
        .await
        .unwrap();
    let mut request = format!(
        "POST /validate HTTP/1.1\r\nhost: {name}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    stream.write_all(&request).await.unwrap();
    let mut read = Vec::new();
    let mut buffer = [0; 4096];
    while let Ok(count @ 1..) = stream.read(&mut buffer).await {
        read.extend_from_slice(&buffer[..count]);
    }
    let read = String::from_utf8(read).unwrap();
    let (head, body) = read.split_once("\r\n\r\n").unwrap();
    (head.lines().next().unwrap().to_owned(), body.to_owned())
}

/// The webhook answers each review as the IngressClasses it follows say, refusing an
/// Ingress of the class that does not translate, on a thread of its own: a review is
/// answered while the control plane's own thread is held up. Its certificate files
/// replaced are put to use for the next connection. On one thread, as `edgerush controller`
/// runs, the reviews asked from another.
#[tokio::test(flavor = "current_thread")]
async fn the_webhook_answers_reviews_and_its_certificate_replaced_serves_the_next() {
    let fake = cluster().await;
    let authority = Authority::new("webhook");
    let files = webhook_files("webhook", &authority, "webhook.test");
    let certificate = files.read().await.unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let hooking = Hooking {
        api: fake.client(
            &token("controller-webhook-follows", "secret"),
            Timing::default(),
        ),
        listener,
        certifying: Certifying::Files {
            files: files.clone(),
            certificate,
            reread: Duration::from_millis(20),
        },
    };
    // The control plane runs until the test is done with it, and holds up its own thread
    // once when asked.
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let finished = Arc::clone(&done);
    let hold = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let holding = Arc::clone(&hold);
    let reviewer = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let reviewing = std::thread::spawn(move || {
        reviewer.block_on(async move {
            // Until its IngressClasses are listed, it has nothing to judge by.
            let admitted = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let (status, body) = posted(
                        &address,
                        &authority,
                        "webhook.test",
                        &review_of("u-1", "{}"),
                    )
                    .await;
                    if status != "HTTP/1.1 503 Service Unavailable" {
                        return (status, body);
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("never answered but 503");
            let refused = posted(
                &address,
                &authority,
                "webhook.test",
                &review_of("u-2", r#"{"x":"y"}"#),
            )
            .await;
            // The control plane's thread held up for 1.5 s: a review is answered all the same.
            holding.store(true, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(200)).await;
            let asked = std::time::Instant::now();
            let (status, _) = posted(
                &address,
                &authority,
                "webhook.test",
                &review_of("u-3", "{}"),
            )
            .await;
            let answered_in = asked.elapsed();
            assert_eq!(status, "HTTP/1.1 200 OK");
            assert!(
                answered_in < Duration::from_millis(800),
                "answered in {answered_in:?}, the control plane's thread held up"
            );
            put_webhook_files(&files, &authority, "renamed.test");
            let renamed = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let socket = tokio::net::TcpStream::connect(&address).await.unwrap();
                    let mut builder =
                        boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls()).unwrap();
                    let mut trusted = boring::x509::store::X509StoreBuilder::new().unwrap();
                    for certificate in
                        boring::x509::X509::stack_from_pem(authority.pem().as_bytes()).unwrap()
                    {
                        trusted.add_cert(certificate).unwrap();
                    }
                    builder.set_verify_cert_store(trusted.build()).unwrap();
                    let connector = builder.build();
                    let connected = tokio_boring::connect(
                        connector.configure().unwrap(),
                        "renamed.test",
                        socket,
                    )
                    .await;
                    if connected.is_ok() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            });
            renamed
                .await
                .expect("the certificate replaced never served");
            finished.store(true, std::sync::atomic::Ordering::SeqCst);
            (admitted, refused)
        })
    });
    let lines = run_until(
        &fake,
        "controller-webhook",
        &plane(),
        None,
        Listeners {
            stream: None,
            webhook: Some(hooking),
            metrics: None,
            health: None,
            peers: None,
        },
        move |lines| {
            if hold.swap(false, std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1500));
            }
            // The line comes from the webhook's thread through a channel, so it can be heard
            // after the replaced certificate has already served a connection.
            done.load(std::sync::atomic::Ordering::SeqCst)
                && lines
                    .iter()
                    .any(|line| line == "the webhook's certificate is replaced")
        },
    )
    .await;
    let (admitted, refused) = reviewing.join().unwrap();
    assert_eq!(admitted.0, "HTTP/1.1 200 OK");
    let admitted: serde_json::Value = serde_json::from_str(&admitted.1).unwrap();
    assert_eq!(admitted["response"]["allowed"], true, "{admitted}");
    assert_eq!(refused.0, "HTTP/1.1 200 OK");
    let refused: serde_json::Value = serde_json::from_str(&refused.1).unwrap();
    assert_eq!(refused["response"]["uid"], "u-2");
    assert_eq!(refused["response"]["allowed"], false, "{refused}");
    assert_eq!(
        refused["response"]["status"]["message"],
        "not supported yet: annotations"
    );
    assert!(
        lines
            .iter()
            .any(|line| line == "the webhook's certificate is replaced"),
        "{lines:?}"
    );
    assert!(
        !lines.iter().any(|line| line.contains("for the webhook")),
        "{lines:?}"
    );
}

#[test]
fn certificates_that_cannot_be_read_stop_it_before_it_looks_for_a_cluster() {
    let plane = file("stream-plane.yaml", &plane());
    let missing = std::env::temp_dir()
        .join("edgerush-controller-tests")
        .join("missing.crt");
    let missing = missing.to_str().unwrap();
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let status = command(
        [
            "--data-plane",
            plane.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
            "--certificate",
            missing,
            "--key",
            missing,
            "--authorities",
            missing,
        ]
        .into_iter()
        .map(ToOwned::to_owned),
        &mut stdout,
        &mut stderr,
    );
    let stderr = String::from_utf8(stderr).unwrap();
    assert_eq!(status, crate::EXIT_USAGE, "{stderr}");
    assert!(
        stderr.starts_with("error: the stream's certificates: ") && stderr.contains("missing.crt"),
        "{stderr}"
    );
    // Files that can be read, but not used.
    let junk = file("junk.crt", "not a certificate");
    let junk = junk.to_str().unwrap();
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let status = command(
        [
            "--data-plane",
            plane.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
            "--certificate",
            junk,
            "--key",
            junk,
            "--authorities",
            junk,
        ]
        .into_iter()
        .map(ToOwned::to_owned),
        &mut stdout,
        &mut stderr,
    );
    let stderr = String::from_utf8(stderr).unwrap();
    assert_eq!(status, crate::EXIT_USAGE, "{stderr}");
    assert!(
        stderr.starts_with("error: the stream's certificates: the certificate: "),
        "{stderr}"
    );
}

/// The stream's files, of `authority`'s certificate for `name`, in `dir`.
fn stream_files(dir: &str, authority: &Authority, name: &str) -> Files {
    let dir = std::env::temp_dir()
        .join("edgerush-controller-tests")
        .join(dir);
    std::fs::create_dir_all(&dir).unwrap();
    let files = Files {
        certificate: dir.join("tls.crt"),
        key: dir.join("tls.key"),
        authorities: dir.join("ca.crt"),
    };
    let issued = authority.issue(&[name]);
    std::fs::write(&files.certificate, issued.chain).unwrap();
    std::fs::write(&files.key, issued.key).unwrap();
    std::fs::write(&files.authorities, authority.pem()).unwrap();
    files
}

/// A data plane that dials the control plane is sent each config translated, and what it
/// says of it is said; certificate files replaced are put to use, or said not to be.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_config_translated_is_sent_to_a_data_plane_and_what_it_says_is_said() {
    let fake = cluster().await;
    let authority = Authority::new("stream");
    let files = stream_files("served", &authority, "control.test");
    let credentials = files.read().await.unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let serving = Serving {
        listener,
        credentials: Credentialing::Files {
            files: files.clone(),
            credentials,
            reread: Duration::from_millis(20),
        },
        versions: Versions::new(7),
        // The gateway's own pods: the control plane's Service's endpoints, ready or not,
        // and its cluster IP.
        own: Some(OwnPods {
            api: fake.client(&token("controller-serves-own", "secret"), Timing::default()),
            namespace: "edge".to_owned(),
            control_plane: "edge".to_owned(),
        }),
    };
    // The data plane, dialling as one does.
    let (ran, mut running) = tokio::sync::mpsc::unbounded_channel();
    let (named, mut naming) = tokio::sync::mpsc::unbounded_channel();
    let tls = edgerush_control_service::connector(&Credentials {
        certificate: authority.issue(&["data-plane"]),
        authorities: authority.pem(),
    })
    .unwrap();
    let following = tokio::spawn(async move {
        let mut staging = Staging::new();
        edgerush_control_service::follow(
            &address,
            "control.test",
            &tls,
            &mut staging,
            |config| {
                let _ = ran.send(*config);
                std::future::ready(Ok(()))
            },
            move |addresses| {
                let _ = named.send(addresses);
            },
            None,
        )
        .await
    });
    // Files that cannot be used, then another authority's, once the data plane runs its
    // config; and then a data plane that trusts that authority alone, which is served.
    let replacing = files.clone();
    let address = serving.listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let config = running.recv().await.unwrap();
        let routes: Vec<String> = config
            .routes
            .iter()
            .map(|route| route.name.clone())
            .collect();
        assert_eq!(routes, ["ingress/shop/web/shop.example"]);
        std::fs::write(&replacing.key, "not a key").unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let renamed = Authority::new("renamed");
        let issued = renamed.issue(&["control.test"]);
        std::fs::write(&replacing.certificate, issued.chain).unwrap();
        std::fs::write(&replacing.key, issued.key).unwrap();
        std::fs::write(&replacing.authorities, renamed.pem()).unwrap();
        let tls = edgerush_control_service::connector(&Credentials {
            certificate: renamed.issue(&["data-plane"]),
            authorities: renamed.pem(),
        })
        .unwrap();
        // Refused until the control plane has taken up the new authority, which under load
        // can take a while: dialled again, as a data plane does.
        loop {
            let mut staging = Staging::new();
            let ended = edgerush_control_service::follow(
                &address,
                "control.test",
                &tls,
                &mut staging,
                |_| std::future::ready(Ok(())),
                |_| {},
                None,
            )
            .await;
            if !matches!(ended, edgerush_control_service::Ended::Unreachable(_)) {
                break ended;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let runs = |lines: &[String]| {
        lines
            .iter()
            .filter(|line| {
                line.starts_with("data plane 127.0.0.1:") && line.contains(": runs config 7.")
            })
            .count()
    };
    let lines = run_until(
        &fake,
        "controller-serves",
        &plane(),
        None,
        Listeners {
            stream: Some(serving),
            webhook: None,
            metrics: None,
            health: None,
            peers: None,
        },
        |lines| runs(lines) == 2,
    )
    .await;
    assert!(
        lines
            .iter()
            .any(|line| line == "the stream's certificates are replaced"),
        "{lines:?}"
    );
    let said = |start: &str| lines.iter().any(|line| line.starts_with(start));
    assert!(said("offered as config 7."), "{lines:?}");
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("data plane 127.0.0.1:")
                && line.ends_with(": opened at config version 1, holding no config")),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("data plane 127.0.0.1:")
                && line.contains(": runs config 7.")),
        "{lines:?}"
    );
    assert!(
        said("the stream's certificates cannot be used, and the last are kept: "),
        "{lines:?}"
    );
    // The gateway's own addresses were sent, whatever the stream sent first.
    let mut gateway = Vec::new();
    while let Ok(addresses) = naming.try_recv() {
        gateway = addresses;
    }
    assert_eq!(
        gateway,
        [
            "10.96.0.20".parse::<std::net::IpAddr>().unwrap(),
            "10.244.0.5".parse().unwrap(),
            "10.244.0.6".parse().unwrap()
        ]
    );
    // Stopping ends the data plane's stream.
    let ended = tokio::time::timeout(Duration::from_secs(5), following)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        ended,
        edgerush_control_service::Ended::Ended("the control plane is stopping".to_owned())
    );
}

/// A control plane that has not yet listed the gateway's own pods sends a data plane that
/// dials it nothing, neither their addresses nor a config, however long the list takes, so
/// that one reconnecting keeps the addresses it holds; once they are listed, they come
/// first and the config after (03 §6).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_data_plane_is_sent_nothing_until_the_gateways_pods_are_listed() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Instant;

    const OWN_PODS: &str = "/apis/discovery.k8s.io/v1/namespaces/edge/endpointslices";
    // The own pods' list fails until `listed`; `asked` counts its tries.
    let listed = Arc::new(AtomicBool::new(false));
    let asked = Arc::new(AtomicUsize::new(0));
    let (listing, asking) = (Arc::clone(&listed), Arc::clone(&asked));
    let fake = Fake::start(&["127.0.0.1"], move |path| {
        if !path.contains("watch=true") && path.split('?').next() == Some(OWN_PODS) {
            asking.fetch_add(1, Ordering::SeqCst);
            if !listing.load(Ordering::SeqCst) {
                return answer(500, "");
            }
        }
        cluster_answer(path)
    })
    .await;
    let authority = Authority::new("stream");
    let files = stream_files("unlisted", &authority, "control.test");
    let credentials = files.read().await.unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let serving = Serving {
        listener,
        credentials: Credentialing::Files {
            files,
            credentials,
            reread: Duration::from_secs(60),
        },
        versions: Versions::new(7),
        own: Some(OwnPods {
            api: fake.client(
                &token("controller-unlisted-own", "secret"),
                Timing::default(),
            ),
            namespace: "edge".to_owned(),
            control_plane: "edge".to_owned(),
        }),
    };
    // What the data plane is handed, when: a config (none), or the gateway's addresses.
    let (handed, mut handing) =
        tokio::sync::mpsc::unbounded_channel::<(Instant, Option<Vec<std::net::IpAddr>>)>();
    let tls = edgerush_control_service::connector(&Credentials {
        certificate: authority.issue(&["data-plane"]),
        authorities: authority.pem(),
    })
    .unwrap();
    let _following = tokio::spawn(async move {
        let mut staging = Staging::new();
        let configs = handed.clone();
        edgerush_control_service::follow(
            &address,
            "control.test",
            &tls,
            &mut staging,
            move |_config| {
                let _ = configs.send((Instant::now(), None));
                std::future::ready(Ok(()))
            },
            move |addresses| {
                let _ = handed.send((Instant::now(), Some(addresses)));
            },
            None,
        )
        .await
    });
    // The list is let through a while after it was first tried: by then the config has
    // long been translated, and would have been sent.
    let let_through: Arc<Mutex<Option<Instant>>> = Arc::default();
    let letting = Arc::clone(&let_through);
    tokio::spawn(async move {
        while asked.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        *letting.lock().unwrap() = Some(Instant::now());
        listed.store(true, Ordering::SeqCst);
    });
    let lines = run_until(
        &fake,
        "controller-unlisted",
        &plane(),
        None,
        Listeners {
            stream: Some(serving),
            webhook: None,
            metrics: None,
            health: None,
            peers: None,
        },
        |lines| {
            lines.iter().any(|line| {
                line.starts_with("data plane 127.0.0.1:") && line.contains(": runs config 7.")
            })
        },
    )
    .await;
    let let_through = let_through
        .lock()
        .unwrap()
        .unwrap_or_else(|| panic!("the list was never let through: {lines:?}"));
    let mut all = Vec::new();
    while let Ok(one) = handing.try_recv() {
        all.push(one);
    }
    assert!(
        all.iter().all(|(when, _)| *when >= let_through),
        "handed before the gateway's pods were listed: {all:?}"
    );
    let what: Vec<_> = all.into_iter().map(|(_, what)| what).collect();
    assert_eq!(
        what,
        [
            Some(vec![
                "10.96.0.20".parse::<std::net::IpAddr>().unwrap(),
                "10.244.0.5".parse().unwrap(),
                "10.244.0.6".parse().unwrap()
            ]),
            None
        ],
        "{lines:?}"
    );
}

/// The leader fetches no issuer's key set until it has listed the gateway's own pods: one
/// at the address of a pod of the control plane's own Service is refused as theirs, never
/// connected to (03 §6).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_key_set_is_fetched_until_the_gateways_pods_are_listed() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const OWN_PODS: &str = "/apis/discovery.k8s.io/v1/namespaces/edge/endpointslices";
    // Over plain http, which the platform and the issuer both allow, as no authority is
    // trusted here.
    const KEYS: &str = "http://10.244.0.5/keys";
    // The own pods' list fails until `listed`; `asked` counts its tries.
    let listed = Arc::new(AtomicBool::new(false));
    let asked = Arc::new(AtomicUsize::new(0));
    let (listing, asking) = (Arc::clone(&listed), Arc::clone(&asked));
    let fake = Fake::start(&["127.0.0.1"], move |path| {
        let list = |kind: &str, item: &str| {
            answer(
                200,
                &format!(
                    r#"{{"apiVersion":"gateway.edgerush.dev/v1alpha1","kind":"{kind}List","metadata":{{"resourceVersion":"5"}},"items":[{item}]}}"#
                ),
            )
        };
        if path.contains("watch=true") {
            return cluster_answer(path);
        }
        match path.split('?').next().unwrap_or_default() {
            OWN_PODS => {
                asking.fetch_add(1, Ordering::SeqCst);
                if listing.load(Ordering::SeqCst) {
                    cluster_answer(path)
                } else {
                    answer(500, "")
                }
            }
            "/apis/gateway.edgerush.dev/v1alpha1/authpolicies" => list(
                "AuthPolicy",
                &format!(
                    r#"{{"metadata":{{"name":"shop","namespace":"shop","uid":"shop-uid","generation":1}},"spec":{{"targetRefs":[{{"group":"networking.k8s.io","kind":"Ingress","name":"web"}}],"jwt":{{"issuers":[{{"issuer":"https://idp.example/","jwks":{{"uri":"{KEYS}","plainHttp":"Allow"}}}}]}}}}}}"#
                ),
            ),
            "/apis/gateway.edgerush.dev/v1alpha1/platformdefaults" => list(
                "PlatformDefaults",
                r#"{"metadata":{"name":"default"},"spec":{"keyFetch":{"plainHttp":"Allow"}}}"#,
            ),
            _ => cluster_answer(path),
        }
    })
    .await;
    let authority = Authority::new("stream");
    let files = stream_files("unlisted-keys", &authority, "control.test");
    let credentials = files.read().await.unwrap();
    let serving = Serving {
        listener: std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        credentials: Credentialing::Files {
            files,
            credentials,
            reread: Duration::from_secs(60),
        },
        versions: Versions::new(7),
        own: Some(OwnPods {
            api: fake.client(
                &token("controller-unlisted-keys-own", "secret"),
                Timing::default(),
            ),
            namespace: "edge".to_owned(),
            control_plane: "edge".to_owned(),
        }),
    };
    // The list is let through a while after it was first tried: by then the key set would
    // long have been fetched.
    tokio::spawn(async move {
        while asked.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        listed.store(true, Ordering::SeqCst);
    });
    let fetched = format!("the key set at {KEYS} ");
    let lines = run_until(
        &fake,
        "controller-unlisted-keys",
        &plane(),
        None,
        Listeners {
            stream: Some(serving),
            webhook: None,
            metrics: None,
            health: None,
            peers: None,
        },
        |lines| lines.iter().any(|line| line.starts_with(&fetched)),
    )
    .await;
    let first = lines.iter().find(|line| line.starts_with(&fetched));
    assert_eq!(
        first.map(String::as_str),
        Some(
            "the key set at http://10.244.0.5/keys not fetched: its host gave no address that \
             may be connected to: 10.244.0.5 (one of the gateway's own)"
        ),
        "{lines:?}"
    );
}

/// Each translation is offered to the data plane it was made for alone, built on what that
/// one was offered last, and every other's offer left as it was; the stream serves whom the
/// settings say, none without them, and lets go of a data plane no longer served.
#[test]
fn a_translation_is_offered_to_the_data_plane_it_was_made_for_alone() {
    const WEB: &str = "spiffe://edge.cluster.local/ns/edge/sa/edgerush-proxy-web";
    const API: &str = "spiffe://edge.cluster.local/ns/edge/sa/edgerush-proxy-api";
    let web = plane_with(&format!("id: {WEB}"));
    let api = plane_with(&format!("id: {API}"));
    assert!(matches!(whom(&Planes::new()), Served::Ids(ids) if ids.is_empty()));
    assert!(matches!(
        whom(&harness_planes(&[("", &plane())])),
        Served::Anyone(None)
    ));
    let both = whom(&harness_planes(&[
        ("DataPlane edge/api", &api),
        ("DataPlane edge/web", &web),
    ]));
    assert_eq!(both.offer_to(Some(WEB)), Ok(None));
    assert_eq!(both.offer_to(Some(API)), Ok(None));
    let (served, offered) = watch::channel(both);
    let offering = Offering {
        versions: RefCell::new(Versions::new(7)),
        served,
        runs: Rc::default(),
        pods: watch::channel(edgerush_controller::acks::Pods::new()).0,
    };
    let plain: Plane = serde_saphyr::from_str(&plane()).unwrap();
    let translation =
        edgerush_translate::translate(&plain, &edgerush_translate::Cluster::default());
    let version_of = |id: &str| {
        offered
            .borrow()
            .offer_to(Some(id))
            .unwrap()
            .map(|offer| offer.version().to_owned())
    };
    let first = offering.offer(&translation, Some(WEB)).unwrap();
    assert_eq!(version_of(WEB).as_deref(), Some(first.as_str()));
    assert_eq!(version_of(API), None, "offered to another");
    // The same config again, for the same data plane, is built on what it holds.
    assert_eq!(offering.offer(&translation, Some(WEB)).unwrap(), first);
    // For the other: an offer of its own, built on nothing of the first's.
    let other = offering.offer(&translation, Some(API)).unwrap();
    assert_ne!(other, first);
    assert_eq!(version_of(API).as_deref(), Some(other.as_str()));
    assert_eq!(version_of(WEB).as_deref(), Some(first.as_str()));
    // One let go of: refused from now on, the other's offer kept.
    let mut served = offered.borrow().clone();
    assert!(served.serve(whom(&harness_planes(&[("DataPlane edge/api", &api)]))));
    assert!(served.offer_to(Some(WEB)).is_err());
    assert_eq!(
        served
            .offer_to(Some(API))
            .unwrap()
            .map(|offer| offer.version()),
        Some(other.as_str())
    );
}

/// A data plane the settings serve is served from the stream's start: one judged before the
/// control plane has done anything else is let in, not refused for want of whom it serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_data_plane_dialling_as_the_stream_starts_is_served() {
    const WEB: &str = "spiffe://edge.cluster.local/ns/edge/sa/edgerush-proxy-web";
    let fake = cluster().await;
    let authority = Authority::new("stream");
    let files = stream_files("served-from-the-start", &authority, "control.test");
    let credentials = files.read().await.unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let serving = Serving {
        listener,
        credentials: Credentialing::Files {
            files,
            credentials,
            reread: Duration::from_secs(1),
        },
        versions: Versions::new(7),
        own: None,
    };
    let tls = edgerush_control_service::connector(&Credentials {
        certificate: authority.issue(&["data-plane", WEB]),
        authorities: authority.pem(),
    })
    .unwrap();
    let (ran, mut running) = tokio::sync::mpsc::unbounded_channel();
    let (ending, ended) = std::sync::mpsc::channel();
    // It dials now, and waits in the listener's backlog until the stream accepts it.
    let following = tokio::spawn(async move {
        let mut staging = Staging::new();
        let end = edgerush_control_service::follow(
            &address,
            "control.test",
            &tls,
            &mut staging,
            |config| {
                let _ = ran.send(*config);
                std::future::ready(Ok(()))
            },
            |_| {},
            None,
        )
        .await;
        let _ = ending.send(());
        end
    });
    let lines = run_holding_until(
        &fake,
        "controller-serves-from-the-start",
        &plane_with(&format!("id: {WEB}")),
        None,
        Listeners {
            stream: Some(serving),
            webhook: None,
            metrics: None,
            health: None,
            peers: None,
        },
        // The stream judges it on another thread meanwhile: a refusal ends its stream at once,
        // and a second is ample for one to come.
        || {
            let _ = ended.recv_timeout(Duration::from_secs(1));
        },
        |lines| {
            lines.iter().any(|line| {
                line.contains(": runs config 7.") || line.contains(": the stream ended: ")
            })
        },
    )
    .await;
    let config = running
        .try_recv()
        .unwrap_or_else(|_| panic!("never served: {lines:?}"));
    let routes: Vec<&str> = config
        .routes
        .iter()
        .map(|route| route.name.as_str())
        .collect();
    assert_eq!(routes, ["ingress/shop/web/shop.example"], "{lines:?}");
    let _stopped = tokio::time::timeout(Duration::from_secs(5), following).await;
}

/// Where the settings state the ID their data plane's certificate carries, the data plane
/// that carries it is sent each config, and one that does not is refused, which both say.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_data_plane_is_served_only_where_its_certificate_carries_the_id_stated() {
    const WEB: &str = "spiffe://edge.cluster.local/ns/edge/sa/edgerush-proxy-web";
    let fake = cluster().await;
    let authority = Authority::new("stream");
    let files = stream_files("served-by-id", &authority, "control.test");
    let credentials = files.read().await.unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let serving = Serving {
        listener,
        credentials: Credentialing::Files {
            files,
            credentials,
            reread: Duration::from_secs(1),
        },
        versions: Versions::new(7),
        own: None,
    };
    let dialling = |names: &[&str]| {
        let tls = edgerush_control_service::connector(&Credentials {
            certificate: authority.issue(names),
            authorities: authority.pem(),
        })
        .unwrap();
        let (ran, running) = tokio::sync::mpsc::unbounded_channel();
        let address = address.clone();
        let following = tokio::spawn(async move {
            let mut staging = Staging::new();
            edgerush_control_service::follow(
                &address,
                "control.test",
                &tls,
                &mut staging,
                |config| {
                    let _ = ran.send(*config);
                    std::future::ready(Ok(()))
                },
                |_| {},
                None,
            )
            .await
        });
        (running, following)
    };
    let (mut running, served) = dialling(&["data-plane", WEB]);
    let (mut refused_running, refused) = dialling(&["data-plane"]);
    let why = "the data plane's certificate carries no SPIFFE ID, or more than one";
    let lines = run_until(
        &fake,
        "controller-serves-by-id",
        &plane_with(&format!("id: {WEB}")),
        None,
        Listeners {
            stream: Some(serving),
            webhook: None,
            metrics: None,
            health: None,
            peers: None,
        },
        |lines| {
            let said = |end: &str| {
                lines
                    .iter()
                    .any(|line| line.starts_with("data plane 127.0.0.1:") && line.ends_with(end))
            };
            lines.iter().any(|line| line.contains(": runs config 7."))
                && said(&format!(": the stream ended: {why}"))
        },
    )
    .await;
    let config = running.try_recv().unwrap();
    let routes: Vec<&str> = config
        .routes
        .iter()
        .map(|route| route.name.as_str())
        .collect();
    assert_eq!(routes, ["ingress/shop/web/shop.example"], "{lines:?}");
    assert!(refused_running.try_recv().is_err(), "{lines:?}");
    let ended = tokio::time::timeout(Duration::from_secs(5), refused)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        ended,
        edgerush_control_service::Ended::Ended(why.to_owned())
    );
    let _stopped = tokio::time::timeout(Duration::from_secs(5), served).await;
}

#[test]
fn the_leader_lease_is_a_namespace_and_a_name() {
    let leader = |args: &[&str]| {
        let mut all = vec!["--data-plane", "p"];
        all.extend(args);
        parsed(&all).map(|parsed| match parsed {
            Parsed::Control(options) => options.leader,
            Parsed::Help => panic!("help"),
        })
    };
    assert_eq!(leader(&[]), Ok(None));
    assert_eq!(
        leader(&["--leader-lease", "edge/edgerush-control"]),
        Ok(Some(("edge".to_owned(), "edgerush-control".to_owned())))
    );
    for named in ["edge", "Edge/edgerush", "edge/", "edge/a/b"] {
        assert_eq!(
            leader(&["--leader-lease", named]),
            Err(UsageError::LeaderLease(named.to_owned())),
            "{named}"
        );
    }
    assert_eq!(
        leader(&["--leader-lease", "edge/a", "--leader-lease", "edge/b"]),
        Err(UsageError::Twice("--leader-lease"))
    );
}

/// A replica that elects a leader knows its Pod's name and UID, or does not start: its
/// report is named for that Pod and owned by it, and one owned by none would outlive it,
/// saying what its pods ran long after they moved to another replica (04 §6).
#[test]
fn a_replica_electing_a_leader_needs_its_pods_name_and_uid() {
    let of = |hostname: Option<&str>, uid: Option<&str>| {
        OwnPod::of(|name| match name {
            "HOSTNAME" => hostname.map(str::to_owned),
            "EDGERUSH_POD_UID" => uid.map(str::to_owned),
            _ => None,
        })
    };
    assert_eq!(
        of(Some("edgerush-control-7c9-x2"), Some("0b6c")),
        Ok(OwnPod {
            name: "edgerush-control-7c9-x2".to_owned(),
            uid: "0b6c".to_owned(),
        })
    );
    for hostname in [None, Some("")] {
        assert_eq!(
            of(hostname, Some("0b6c")),
            Err(UsageError::NoPodName),
            "{hostname:?}"
        );
    }
    for uid in [None, Some("")] {
        assert_eq!(
            of(Some("edgerush-control-7c9-x2"), uid),
            Err(UsageError::NoPodUid),
            "{uid:?}"
        );
    }
}

#[test]
fn the_addresses_statuses_say_are_never_given_on_the_command_line() {
    // The data plane's Service the control plane writes gives them (05 §2).
    for option in ["--status-service", "--status-address"] {
        assert_eq!(
            parsed(&["--control-plane", "edge", option, "edge/edgerush"]),
            Err(UsageError::Unexpected(option.to_owned())),
            "{option}"
        );
    }
}

#[test]
fn what_is_said_of_a_status_names_the_ingress_and_its_addresses() {
    let ingress = edgerush_translate::Object {
        kind: "Ingress",
        namespace: "shop".to_owned(),
        name: "web".to_owned(),
    };
    let addresses = [address("203.0.113.7"), address("lb.example")];
    let said = |addresses: &[_], written| {
        told(
            &Said::Status {
                ingress: &ingress,
                addresses,
                written,
            },
            None,
        )
    };
    assert_eq!(
        said(&addresses, Ok(())),
        "status of Ingress shop/web: 203.0.113.7, lb.example"
    );
    assert_eq!(said(&[], Ok(())), "status of Ingress shop/web: no address");
    let refused = edgerush_kubernetes::ApiError::Answered {
        code: 403,
        message: "forbidden".to_owned(),
        retry_after: None,
    };
    let not = said(&addresses[..1], Err(&refused));
    assert!(
        not.starts_with("status of Ingress shop/web cannot be written (203.0.113.7): "),
        "{not}"
    );
}

/// What a data plane says it does not serve of the config it runs is taken into what its
/// pod runs, as `Programmed` reads it; a stream newly opened says nothing of it yet.
#[test]
fn the_listeners_a_data_plane_does_not_serve_reach_what_its_pod_runs() {
    use edgerush_control_stream::{Held, Listening, Report, Unserved};
    let peer: SocketAddr = "10.0.0.1:41000".parse().unwrap();
    let held = Held {
        config: Some("a-1".to_owned()),
        certificates: BTreeMap::new(),
        sets: BTreeMap::new(),
        limits: None,
    };
    let mut runs = Runs::default();
    runs.offered(None, "a-1", Some(3));
    let report = Report {
        running: held.clone(),
        refused: None,
        listening: Listening {
            unserved: vec![Unserved {
                listener: "port-9100".to_owned(),
                why: "listener \"port-9100\": address in use".to_owned(),
            }],
            draining: vec!["port-8080".to_owned()],
        },
    };
    ran(peer, &Heard::Reported(report)).unwrap().into(&mut runs);
    let pods = runs.pods();
    assert_eq!(
        pods[&peer.ip()].unserved,
        BTreeMap::from([(
            "port-9100".to_owned(),
            "listener \"port-9100\": address in use".to_owned()
        )])
    );
    assert_eq!(pods[&peer.ip()].runs, Some(3));
    let opened = Heard::Opened {
        held,
        version: 1,
        written: 1,
    };
    ran(peer, &opened).unwrap().into(&mut runs);
    assert!(runs.pods()[&peer.ip()].unserved.is_empty());
}

/// `--metrics` is an address and a port, given once.
#[test]
fn metrics_are_served_where_given() {
    match parsed(&["--data-plane", "p", "--metrics", "[::]:9090"]) {
        Ok(Parsed::Control(options)) => {
            assert_eq!(options.metrics, Some("[::]:9090".parse().unwrap()));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        parsed(&["--data-plane", "p", "--metrics", "9090"]),
        Err(UsageError::Metrics("9090".to_owned()))
    );
    assert_eq!(
        parsed(&["--metrics", "[::]:1", "--metrics", "[::]:2"]),
        Err(UsageError::Twice("--metrics"))
    );
}

/// `--health` is an address and a port, given once, apart from the metrics'.
#[test]
fn readiness_is_answered_where_given() {
    match parsed(&[
        "--data-plane",
        "p",
        "--health",
        "[::]:8081",
        "--metrics",
        "[::]:9090",
    ]) {
        Ok(Parsed::Control(options)) => {
            assert_eq!(options.health, Some("[::]:8081".parse().unwrap()));
            assert_eq!(options.metrics, Some("[::]:9090".parse().unwrap()));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        parsed(&["--data-plane", "p", "--health", "8081"]),
        Err(UsageError::Health("8081".to_owned()))
    );
    assert_eq!(
        parsed(&["--health", "[::]:1", "--health", "[::]:2"]),
        Err(UsageError::Twice("--health"))
    );
}

/// A fake API server as [`cluster`]'s, its Ingress securing `shop.example` with Secret
/// `shop/tls`, which holds `certificate`.
async fn secured_cluster(certificate: &Certificate) -> Fake {
    let mut secret: k8s_openapi::api::core::v1::Secret = serde_json::from_str(
        r#"{"metadata":{"name":"tls","namespace":"shop"},"type":"kubernetes.io/tls"}"#,
    )
    .unwrap();
    secret.data = Some(BTreeMap::from([
        (
            "tls.crt".to_owned(),
            k8s_openapi::ByteString(certificate.chain.clone().into_bytes()),
        ),
        (
            "tls.key".to_owned(),
            k8s_openapi::ByteString(certificate.key.clone().into_bytes()),
        ),
    ]));
    let secret = serde_json::to_string(&secret).unwrap();
    Fake::start(&["127.0.0.1"], move |path| {
        if path.contains("watch=true") {
            return Answer {
                status: 200,
                chunks: vec!["\n".into()],
                pause: Duration::from_secs(60),
            };
        }
        let list = |kind: &str, version: &str, item: &str| {
            answer(
                200,
                &format!(
                    r#"{{"apiVersion":"{version}","kind":"{kind}List","metadata":{{"resourceVersion":"5"}},"items":[{item}]}}"#
                ),
            )
        };
        match path.split('?').next().unwrap_or_default() {
            "/apis/networking.k8s.io/v1/ingressclasses" => list(
                "IngressClass",
                "networking.k8s.io/v1",
                r#"{"metadata":{"name":"edge"},"spec":{"controller":"edgerush.dev/ingress-controller"}}"#,
            ),
            "/apis/networking.k8s.io/v1/ingresses" => list(
                "Ingress",
                "networking.k8s.io/v1",
                r#"{"metadata":{"name":"web","namespace":"shop"},"spec":{"ingressClassName":"edge","tls":[{"hosts":["shop.example"],"secretName":"tls"}],"rules":[{"host":"shop.example","http":{"paths":[{"path":"/","pathType":"Prefix","backend":{"service":{"name":"web","port":{"number":80}}}}]}}]}}"#,
            ),
            "/api/v1/services" => list(
                "Service",
                "v1",
                r#"{"metadata":{"name":"web","namespace":"shop"},"spec":{"ports":[{"name":"http","port":80}]}}"#,
            ),
            "/api/v1/secrets" => list("Secret", "v1", &secret),
            "/apis/gateway.edgerush.dev/v1alpha1/ratelimitpolicies" => {
                list("RateLimitPolicy", "gateway.edgerush.dev/v1alpha1", "")
            }
            "/apis/gateway.edgerush.dev/v1alpha1/authpolicies" => {
                list("AuthPolicy", "gateway.edgerush.dev/v1alpha1", "")
            }
            "/apis/gateway.edgerush.dev/v1alpha1/routepolicies" => {
                list("RoutePolicy", "gateway.edgerush.dev/v1alpha1", "")
            }
            "/apis/gateway.edgerush.dev/v1alpha1/accesspolicies" => {
                list("AccessPolicy", "gateway.edgerush.dev/v1alpha1", "")
            }
            "/apis/gateway.edgerush.dev/v1alpha1/trafficpolicies" => {
                list("TrafficPolicy", "gateway.edgerush.dev/v1alpha1", "")
            }
            "/apis/gateway.edgerush.dev/v1alpha1/filters" => {
                list("Filter", "gateway.edgerush.dev/v1alpha1", "")
            }
            "/apis/gateway.edgerush.dev/v1alpha1/platformdefaults" => {
                list("PlatformDefaults", "gateway.edgerush.dev/v1alpha1", "")
            }
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions" => {
                list("CustomResourceDefinition", "apiextensions.k8s.io/v1", "")
            }
            _ => answer(500, ""),
        }
    })
    .await
}

/// A certificate handed out expired is still handed out, and said, by its name, common name
/// and expiry, once; and `/metrics` says when it expires.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_certificate_handed_out_expired_is_said_and_its_expiry_scraped() {
    use std::io::{Read as _, Write as _};
    // 2017-07-14T02:40:00Z.
    let expired = edgerush_certificates::testing::dated(
        &["shop.example"],
        Some("shop.example"),
        1_000_000_000,
        1_500_000_000,
    );
    let fake = secured_cluster(&expired).await;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    // Scraped from a thread of its own, until the certificate is there.
    let scraped: Arc<std::sync::Mutex<Option<String>>> = Arc::default();
    let scraping = Arc::clone(&scraped);
    let scraper = std::thread::spawn(move || {
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < until {
            if let Ok(mut stream) = std::net::TcpStream::connect(address) {
                let asked = stream.write_all(
                    b"GET /metrics HTTP/1.1\r\nhost: metrics.test\r\nconnection: close\r\n\r\n",
                );
                let mut answer = String::new();
                if asked.is_ok()
                    && stream.read_to_string(&mut answer).is_ok()
                    && answer.contains("certificate=\"shop/tls\"")
                {
                    *scraping.lock().unwrap() = Some(answer);
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    let waiting = Arc::clone(&scraped);
    let lines = run_until(
        &fake,
        "controller-expiry",
        &plane(),
        None,
        Listeners {
            stream: None,
            webhook: None,
            metrics: Some(listener),
            health: Some(health::listen("127.0.0.1:0".parse().unwrap()).unwrap()),
            peers: None,
        },
        move |lines| {
            lines.iter().any(|line| line.contains("expired at"))
                && waiting.lock().unwrap().is_some()
        },
    )
    .await;
    scraper.join().unwrap();
    let said: Vec<&String> = lines
        .iter()
        .filter(|line| line.contains("expired at"))
        .collect();
    assert_eq!(
        said,
        [
            "certificate shop/tls (common name shop.example) expired at 2017-07-14T02:40:00Z: it \
          is served, and clients will refuse it"
        ],
        "{lines:?}"
    );
    let scraped = scraped.lock().unwrap().take().unwrap();
    assert!(scraped.starts_with("HTTP/1.1 200 OK\r\n"), "{scraped}");
    assert!(
        scraped.contains(
            "\nedgerush_certificate_expiry_timestamp_seconds{certificate=\"shop/tls\",\
             common_name=\"shop.example\"} 1500000000\n"
        ),
        "{scraped}"
    );
    // Its readiness probe's connections, where it answers one (#844).
    assert!(
        scraped.contains("\nedgerush_control_plane_readiness_connections 0\n"),
        "{scraped}"
    );
    assert!(
        scraped.contains("\nedgerush_control_plane_readiness_connections_given_up_total 0\n"),
        "{scraped}"
    );
}

/// The config stream holds twice the pods its DataPlanes may run and sixteen over, each
/// DataPlane's most its `max`, or its `min` where that is left out; and the fixed number
/// where a plane is a settings file's, of no DataPlane (#858).
#[test]
fn the_streams_most_connections_follows_the_data_planes_served() {
    use edgerush_planes::data_plane::DataPlaneReplicas;
    let fixed = DataPlaneReplicas { max: None, min: 2 };
    let scaled = DataPlaneReplicas {
        max: Some(20),
        min: 1,
    };
    // Stated under its least, as no API server lets it be: the least stands.
    let under = DataPlaneReplicas {
        max: Some(1),
        min: 3,
    };
    assert_eq!(stream_most([]), 16);
    assert_eq!(stream_most([Some(&fixed)]), 20);
    assert_eq!(stream_most([Some(&fixed), Some(&scaled)]), 60);
    assert_eq!(stream_most([Some(&under)]), 22);
    assert_eq!(stream_most([None]), 256);
    assert_eq!(stream_most([Some(&scaled), None]), 256);
}

/// A listener's most connections is what is made of what it follows, from the start and at
/// each change, and stays as it last was once that is followed no more (#858).
#[tokio::test]
async fn a_listeners_most_follows_what_it_is_made_from() {
    let cap = caps::Cap::new(1);
    let (found, followed) = watch::channel(3_usize);
    let following = tokio::spawn(follow_most(Arc::clone(&cap), followed, |found: &usize| {
        caps::fleet(*found)
    }));
    let becomes = async |most: usize| {
        let waited = tokio::time::timeout(Duration::from_secs(5), async {
            while cap.most() != most {
                tokio::task::yield_now().await;
            }
        });
        assert!(waited.await.is_ok(), "never {most}: {}", cap.most());
    };
    becomes(22).await;
    found.send_replace(10);
    becomes(36).await;
    drop(found);
    following.await.unwrap();
    assert_eq!(cap.most(), 36);
}

/// What is read as the metrics are asked shows each listener's handshakes, the streams it
/// refused, the connections it holds, the bytes its streams hold and the connections it let
/// go of for their writes, the readiness probe's connections and the webhook's, each only
/// where it is served.
#[test]
fn only_what_is_served_is_read_as_the_metrics_are_asked() {
    let (stream, peers) = (ListenerCounts::default(), ListenerCounts::default());
    let stalls = || Stalls::new(edgerush_control_service::stalls::WITHIN, |_| {});
    let (stream_stalls, peers_stalls) = (stalls(), stalls());
    let stream = (&stream, &*stream_stalls);
    let peers = (&peers, &*peers_stalls);
    let probes = health::Connections::new();
    let hooks = webhook::Connections::new();
    assert_eq!(read_as_asked(None, None, None, None), "");
    let read = read_as_asked(None, None, Some(&probes), None);
    assert!(
        read.starts_with("# HELP edgerush_control_plane_readiness_connections "),
        "{read}"
    );
    assert!(!read.contains("handshakes"), "{read}");
    assert!(!read.contains("stalled"), "{read}");
    assert!(!read.contains("webhook"), "{read}");
    let read = read_as_asked(Some(stream), None, None, None);
    assert!(
        read.contains("\nedgerush_control_plane_handshakes{listener=\"stream\"} 0\n"),
        "{read}"
    );
    assert!(
        read.contains(
            "\nedgerush_control_plane_connections_stalled_total{listener=\"stream\"} 0\n"
        ),
        "{read}"
    );
    assert!(!read.contains("peers"), "{read}");
    assert!(!read.contains("readiness"), "{read}");
    let read = read_as_asked(None, None, None, Some(&hooks));
    assert!(
        read.starts_with("# HELP edgerush_control_plane_webhook_connections "),
        "{read}"
    );
    assert!(!read.contains("readiness"), "{read}");
    let read = read_as_asked(Some(stream), Some(peers), Some(&probes), Some(&hooks));
    for shown in [
        "\nedgerush_control_plane_handshakes{listener=\"stream\"} 0\n",
        "\nedgerush_control_plane_handshakes{listener=\"peers\"} 0\n",
        "\nedgerush_control_plane_connections_stalled_total{listener=\"stream\"} 0\n",
        "\nedgerush_control_plane_connections_stalled_total{listener=\"peers\"} 0\n",
        "\nedgerush_control_plane_streams_refused_total{listener=\"stream\"} 0\n",
        "\nedgerush_control_plane_streams_refused_total{listener=\"peers\"} 0\n",
        "\nedgerush_control_plane_connections{listener=\"stream\"} 0\n",
        "\nedgerush_control_plane_connections_most{listener=\"peers\"} 256\n",
        "\nedgerush_control_plane_stream_bytes{listener=\"stream\"} 0\n",
        "\nedgerush_control_plane_stream_bytes_most{listener=\"peers\"} 16777216\n",
        "\nedgerush_control_plane_streams_ended_total{listener=\"stream\"} 0\n",
        "\nedgerush_control_plane_writes{listener=\"stream\"} 0\n",
        "\nedgerush_control_plane_writes_most{listener=\"stream\"} 16\n",
        "\nedgerush_control_plane_writes_waiting{listener=\"stream\"} 0\n",
        "\nedgerush_control_plane_writes_timed_out_total{listener=\"stream\"} 0\n",
        "\nedgerush_control_plane_readiness_connections 0\n",
        "\nedgerush_control_plane_readiness_connections_given_up_total 0\n",
        "\nedgerush_control_plane_webhook_connections 0\n",
        "\nedgerush_control_plane_webhook_connections_given_up_total{why=\"connections\"} 0\n",
        "\nedgerush_control_plane_webhook_connections_given_up_total{why=\"bodies\"} 0\n",
    ] {
        assert!(read.contains(shown), "{shown}: {read}");
    }
}

/// Whether a TLS connection to the webhook at `address`, trusting `authority`, is made to
/// `name` within `within`.
async fn handshakes(address: &str, authority: &Authority, name: &str, within: Duration) -> bool {
    let mut builder = boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls()).unwrap();
    let mut trusted = boring::x509::store::X509StoreBuilder::new().unwrap();
    for certificate in boring::x509::X509::stack_from_pem(authority.pem().as_bytes()).unwrap() {
        trusted.add_cert(certificate).unwrap();
    }
    builder.set_verify_cert_store(trusted.build()).unwrap();
    let connector = builder.build();
    let socket = tokio::net::TcpStream::connect(address).await.unwrap();
    let connecting = tokio_boring::connect(connector.configure().unwrap(), name, socket);
    matches!(tokio::time::timeout(within, connecting).await, Ok(Ok(_)))
}

/// The control plane's own certificate for `name`, as the issuer hands it out, signed by
/// `authority`.
fn own_written(authority: &Authority, name: &str) -> Written {
    let issued = authority.issue(&[name]);
    Written {
        certificate: issued.chain,
        key: issued.key,
        bundle: authority.pem(),
    }
}

/// Served with the control plane's own certificate, the webhook takes no connection until
/// the issuer signs the first, and each one signed after it serves the next (05 §2).
#[tokio::test(flavor = "current_thread")]
async fn the_webhook_is_served_with_each_certificate_the_issuer_signs() {
    let fake = cluster().await;
    let authority = Authority::new("own");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let (own, signed) = watch::channel(None);
    let hooking = Hooking {
        api: fake.client(
            &token("controller-webhook-signed", "secret"),
            Timing::default(),
        ),
        listener,
        certifying: Certifying::Signed(signed),
    };
    let (_settings, planes) = watch::channel(Planes::new());
    let (said, mut hearing) = mpsc::unbounded_channel();
    let (stopping, stop) = oneshot::channel();
    let (ending, ended) = oneshot::channel();
    hook(
        hooking,
        webhook::Connections::new(),
        planes,
        said,
        stop,
        ending,
    )
    .unwrap();
    let service = "edgerush-controller-edge.edge.svc";
    // Long past what serving takes, so that only a webhook that never serves reaches it: a
    // machine that stalls for seconds is no failure. A try has long enough to end too, since
    // one given up is begun again, and none that is slower than its time ever ends.
    let (served_within, tried_for) = (Duration::from_secs(30), Duration::from_secs(10));
    assert!(
        !handshakes(&address, &authority, service, Duration::from_millis(500)).await,
        "served before a certificate was signed"
    );
    own.send_replace(Some(own_written(&authority, service)));
    let served = tokio::time::timeout(served_within, async {
        while !handshakes(&address, &authority, service, tried_for).await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    served.await.expect("never served with its own certificate");
    // Signed again, for another name: the next connection is served with it.
    own.send_replace(Some(own_written(&authority, "renamed.test")));
    let renamed = tokio::time::timeout(served_within, async {
        while !handshakes(&address, &authority, "renamed.test", tried_for).await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    renamed
        .await
        .expect("the certificate signed again never served");
    let _ = stopping.send(());
    ended.await.unwrap();
    let mut lines = Vec::new();
    while let Ok(line) = hearing.try_recv() {
        lines.push(line);
    }
    assert!(
        lines
            .iter()
            .any(|line| line == "the webhook's certificate is replaced"),
        "{lines:?}"
    );
}

/// With the most connections open, the webhook gives up the oldest for the next one taken,
/// counts it, and says so in the control plane's lines (#846).
#[tokio::test(flavor = "current_thread")]
async fn the_webhook_says_each_connection_it_gives_up() {
    let fake = cluster().await;
    let authority = Authority::new("webhook");
    let files = webhook_files("webhook-gives-up", &authority, "webhook.test");
    let certificate = files.read().await.unwrap();
    let listener = webhook::listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = listener.local_addr().unwrap();
    let hooking = Hooking {
        api: fake.client(
            &token("controller-webhook-gives-up", "secret"),
            Timing::default(),
        ),
        listener,
        certifying: Certifying::Files {
            files,
            certificate,
            reread: Duration::from_secs(60),
        },
    };
    let connections = webhook::Connections::new();
    let (_settings, planes) = watch::channel(Planes::new());
    let (said, mut hearing) = mpsc::unbounded_channel();
    let (stopping, stop) = oneshot::channel();
    let (ending, ended) = oneshot::channel();
    hook(
        hooking,
        Arc::clone(&connections),
        planes,
        said,
        stop,
        ending,
    )
    .unwrap();
    // The most, each silent in its handshake, then one more: taken a few at a time, so that
    // the backlog never fills.
    let mut silent = Vec::new();
    for taken in (32..=webhook::MOST).step_by(32) {
        while silent.len() < taken {
            silent.push(tokio::net::TcpStream::connect(address).await.unwrap());
        }
        until_open(&connections, taken).await;
    }
    let newer = tokio::net::TcpStream::connect(address).await.unwrap();
    let from = newer.local_addr().unwrap();
    let said = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let line = hearing.recv().await.unwrap();
            if line.starts_with("the webhook gave up") {
                return line;
            }
        }
    })
    .await
    .expect("none said given up");
    assert_eq!(
        said,
        format!(
            "the webhook gave up its oldest connection for a newer one from {from}, with 256 \
             open: a review under way on it is admitted unchecked"
        )
    );
    assert_eq!(connections.given_up(webhook::Why::Connections), 1);
    // Said with the oldest gone, on the webhook's own thread, before the newer one is
    // counted: one fewer than the most open for a moment.
    until_open(&connections, webhook::MOST).await;
    let _ = stopping.send(());
    ended.await.unwrap();
}

/// Waits until `open` connections are open on the webhook that counts them in `connections`.
async fn until_open(connections: &webhook::Connections, open: usize) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while connections.open() != open {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{} open, not {open}", connections.open()));
}

/// The status line `/ready` at `address` is answered with, if it is answered.
fn probed(address: std::net::SocketAddr) -> Option<String> {
    use std::io::{Read as _, Write as _};
    let mut stream = std::net::TcpStream::connect(address).ok()?;
    stream
        .write_all(b"GET /ready HTTP/1.1\r\nhost: health.test\r\nconnection: close\r\n\r\n")
        .ok()?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).ok()?;
    answer.lines().next().map(ToOwned::to_owned)
}

/// Asks `/ready` at `address` until it is answered 200, within ten seconds: whether it was,
/// and every answer's status line, in turn.
fn probed_until_ready(address: std::net::SocketAddr) -> (bool, Vec<String>) {
    let until = std::time::Instant::now() + Duration::from_secs(10);
    let mut said = Vec::new();
    while std::time::Instant::now() < until {
        if let Some(status) = probed(address) {
            let ready = status == "HTTP/1.1 200 OK";
            said.push(status);
            if ready {
                return (true, said);
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    (false, said)
}

/// What a probe was told before a replica's first certificate and after it.
struct Told {
    /// Each status line before.
    before: Vec<String>,
    /// Whether it was told 200 after.
    ready: bool,
    /// Each status line after.
    after: Vec<String>,
}

/// A replica whose stream is signed for is not ready until the first certificate is: its
/// probe is told 503 until then, and 200 once the stream serves with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replica_is_ready_once_its_stream_serves_with_its_first_certificate() {
    let fake = cluster().await;
    let authority = Authority::new("own");
    let health = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = health.local_addr().unwrap();
    let (own, _signed) = watch::channel(None);
    let serving = Serving {
        listener: std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        credentials: Credentialing::Signed {
            api: Box::new(fake.client(&token("controller-ready", "secret"), Timing::default())),
            // The platform's authority, which is never there: the issuer signs nothing,
            // and the certificate comes from the test.
            issuer: Issuer {
                namespace: "edge".to_owned(),
                scope: WatchScope::Parts(vec![Scope::Cluster]),
                control_plane: "edge".to_owned(),
                cluster_domain: "cluster.local".to_owned(),
                authority: "platform-ca".to_owned(),
                kind: Kind::Provided,
            },
            own: own.clone(),
        },
        versions: Versions::new(7),
        own: None,
    };
    let done: Arc<std::sync::Mutex<Option<Told>>> = Arc::default();
    let telling = Arc::clone(&done);
    let prober = std::thread::spawn(move || {
        // What it is answered for a while before the certificate.
        let mut before = Vec::new();
        let until = std::time::Instant::now() + Duration::from_millis(300);
        while std::time::Instant::now() < until {
            before.extend(probed(address));
            std::thread::sleep(Duration::from_millis(20));
        }
        own.send_replace(Some(own_written(
            &authority,
            "edgerush-controller-edge.edge.svc",
        )));
        let (after, said) = probed_until_ready(address);
        *telling.lock().unwrap() = Some(Told {
            before,
            ready: after,
            after: said,
        });
    });
    let waiting = Arc::clone(&done);
    run_until(
        &fake,
        "controller-ready",
        &plane(),
        None,
        Listeners {
            stream: Some(serving),
            webhook: None,
            metrics: None,
            health: Some(health),
            peers: None,
        },
        move |_| waiting.lock().unwrap().is_some(),
    )
    .await;
    prober.join().unwrap();
    let told = done.lock().unwrap().take().unwrap();
    assert!(
        !told.before.is_empty()
            && told
                .before
                .iter()
                .all(|status| status == "HTTP/1.1 503 Service Unavailable"),
        "{:?}",
        told.before
    );
    assert!(
        told.ready,
        "never ready with its certificate: {:?}",
        told.after
    );
}

/// A replica that serves no stream, or one from certificate files, is ready at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replica_of_no_stream_or_of_certificate_files_is_ready_at_once() {
    let fake = cluster().await;
    let authority = Authority::new("ready-files");
    let files = stream_files("ready-files", &authority, "control.test");
    for stream in [false, true] {
        let health = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = health.local_addr().unwrap();
        let serving = if stream {
            Some(Serving {
                listener: std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
                credentials: Credentialing::Files {
                    files: files.clone(),
                    credentials: files.read().await.unwrap(),
                    reread: Duration::from_secs(1),
                },
                versions: Versions::new(7),
                own: None,
            })
        } else {
            None
        };
        let prober = std::thread::spawn(move || probed_until_ready(address));
        let probing = Arc::new(std::sync::Mutex::new(Some(prober)));
        let (said, telling) = (Arc::new(std::sync::Mutex::new(None)), Arc::clone(&probing));
        let heard = Arc::clone(&said);
        run_until(
            &fake,
            "controller-ready-at-once",
            &plane(),
            None,
            Listeners {
                stream: serving,
                webhook: None,
                metrics: None,
                health: Some(health),
                peers: None,
            },
            move |_| {
                let mut prober = telling.lock().unwrap();
                if prober
                    .as_ref()
                    .is_some_and(std::thread::JoinHandle::is_finished)
                {
                    *heard.lock().unwrap() = prober.take().map(|p| p.join().unwrap());
                }
                heard.lock().unwrap().is_some()
            },
        )
        .await;
        let (ready, answers) = said.lock().unwrap().take().unwrap();
        assert!(ready, "stream {stream}: {answers:?}");
    }
}

/// A name that holds the end of a line, which Gateway API's schema lets by, is said on the
/// line of what names it: nothing an object holds writes a line of the log's own.
#[test]
fn what_an_object_holds_never_writes_a_line_of_its_own() {
    let plain: Plane = serde_saphyr::from_str(&plane()).unwrap();
    let mut translation =
        edgerush_translate::translate(&plain, &edgerush_translate::Cluster::default());
    let before = described(&translation).lines().count();
    let object = |kind| edgerush_translate::Object {
        kind,
        namespace: "shop".to_owned(),
        name: "web".to_owned(),
    };
    let forged = "gone\nIngress shop/other: left out\r\u{1b}[2K";
    translation.report.push(edgerush_translate::Finding {
        object: object("HTTPRoute"),
        problem: edgerush_translate::Problem::RouteRefused(format!("Filter shop/{forged}")),
    });
    translation.unresolved.push(edgerush_translate::Unresolved {
        object: object("Ingress"),
        host: "*".to_owned(),
        path: None,
        reason: format!("Filter shop/{forged}"),
    });
    let said = described(&translation);
    assert_eq!(said.lines().count(), before + 2, "{said}");
    assert!(
        !said.contains(['\r', '\u{1b}']) && !said.contains("\nIngress shop/other"),
        "{said}"
    );
    assert!(
        said.contains("Filter shop/gone\\nIngress shop/other: left out\\r\\u{1b}[2K"),
        "{said}"
    );
}

/// The leader's config kept in place of a follower's translation is said under its data
/// plane, and written to `--write-config` as a translation's config is, which the
/// development harness reads back as it was.
#[test]
fn the_leaders_config_kept_is_said_and_written_as_a_translation_is() {
    let plain: Plane = serde_saphyr::from_str(&plane()).unwrap();
    let config =
        edgerush_translate::translate(&plain, &edgerush_translate::Cluster::default()).config;
    let kept = Said::Kept {
        data_plane: "DataPlane edge/web",
        config: &config,
        id: None,
    };
    assert_eq!(
        told(&kept, None),
        "DataPlane edge/web:\nthe leader's config last handed on is handed on in place of this \
         replica's translation, refused whole, or of its Gateway, held"
    );
    let path = std::env::temp_dir()
        .join("edgerush-controller-tests")
        .join("kept.yaml");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let _ = std::fs::remove_file(&path);
    let said = told(&kept, Some(&path));
    assert!(
        said.ends_with(&format!("; written to {}", path.display())),
        "{said}"
    );
    let file: HarnessFile =
        serde_saphyr::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        file.into_config(
            BTreeMap::new(),
            None,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new()
        ),
        config
    );
}

/// The replicas share their snapshots only where they know each other by certificates
/// their authority signs, and elect a leader to follow: `--peers` is for `--authority` and
/// `--leader-lease`.
#[test]
fn the_replicas_share_snapshots_with_an_authority_and_a_lease() {
    let base = [
        "--control-plane",
        "edge",
        "--listen",
        "[::]:9443",
        "--authority",
        "edgerush-controller-edge-authority",
        "--leader-lease",
        "edge/edgerush-controller-edge",
    ];
    let with =
        |more: &[&'static str]| -> Vec<&'static str> { base.iter().chain(more).copied().collect() };
    let Ok(Parsed::Control(options)) = parsed(&with(&["--peers", "[::]:9444"])) else {
        panic!("not parsed");
    };
    assert_eq!(options.peers, Some("[::]:9444".parse().unwrap()));
    assert_eq!(
        parsed(&with(&["--peers", "9444"])),
        Err(UsageError::Peers("9444".to_owned()))
    );
    assert_eq!(
        parsed(&with(&["--peers", "[::]:9444", "--peers", "[::]:9445"])),
        Err(UsageError::Twice("--peers"))
    );
    let without_lease: Vec<&str> = base[..6]
        .iter()
        .chain(&["--peers", "[::]:9444"])
        .copied()
        .collect();
    assert_eq!(parsed(&without_lease), Err(UsageError::PeersAlone));
    assert_eq!(
        parsed(&[
            "--data-plane",
            "p",
            "--leader-lease",
            "edge/lease",
            "--peers",
            "[::]:9444"
        ]),
        Err(UsageError::PeersAlone)
    );
}

/// A replica is ready once its stream serves and, where the replicas share a snapshot,
/// once it holds one; once the stream is done saying, the last it said stands.
#[tokio::test]
async fn a_replica_sharing_snapshots_is_ready_once_it_holds_one() {
    let wait = |ready: &watch::Receiver<bool>, want: bool| {
        let mut ready = ready.clone();
        async move {
            tokio::time::timeout(Duration::from_secs(5), ready.wait_for(|now| *now == want))
                .await
                .is_ok()
        }
    };
    let (streams, streaming) = watch::channel(false);
    let (snapshot, holding) = watch::channel(None::<Arc<Snapshot>>);
    let (readies, ready) = watch::channel(false);
    let _readying = tokio::spawn(readiness(streaming, None, Some(holding), None, readies));
    streams.send_replace(true);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!*ready.borrow(), "ready before it holds a snapshot");
    snapshot.send_replace(Some(Arc::new(Snapshot::default())));
    assert!(wait(&ready, true).await, "not ready once it holds one");
    drop(streams);
    snapshot.send_replace(None);
    assert!(wait(&ready, false).await);
    snapshot.send_replace(Some(Arc::new(Snapshot::default())));
    assert!(
        wait(&ready, true).await,
        "not ready once the stream is done saying"
    );
    // Not sharing them: ready once the stream serves.
    let (streams, streaming) = watch::channel(false);
    let (readies, ready) = watch::channel(false);
    let _readying = tokio::spawn(readiness(streaming, None, None, None, readies));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!*ready.borrow());
    streams.send_replace(true);
    assert!(wait(&ready, true).await);
}

/// A replica whose stream serves is ready only once whom it serves is known: until then a
/// data plane its Service sent it would be refused.
#[tokio::test]
async fn a_replica_is_ready_once_whom_its_stream_serves_is_known() {
    let (_streams, streaming) = watch::channel(true);
    let (offers, served) = watch::channel(Served::Unknown);
    let (readies, mut ready) = watch::channel(false);
    let _readying = tokio::spawn(readiness(streaming, Some(served), None, None, readies));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!*ready.borrow(), "ready before whom it serves is known");
    // Known to be nobody yet is known: each data plane is judged.
    offers.send_replace(Served::default());
    let readied = tokio::time::timeout(Duration::from_secs(5), ready.wait_for(|now| *now)).await;
    assert!(readied.is_ok(), "not ready once whom it serves is known");
}

/// A replica whose stream serves is ready only once it has listed the gateway's own pods,
/// which its stream sends nothing before (03 §6): known to be none is known. One whose list
/// can no longer come is never ready.
#[tokio::test]
async fn a_replica_is_ready_once_it_has_listed_the_gateways_pods() {
    let (_streams, streaming) = watch::channel(true);
    let (gateway, knowing) = watch::channel(None::<Arc<[IpAddr]>>);
    let (readies, mut ready) = watch::channel(false);
    let _readying = tokio::spawn(readiness(streaming, None, None, Some(knowing), readies));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !*ready.borrow(),
        "ready before the gateway's pods are listed"
    );
    gateway.send_replace(Some(Arc::from([])));
    let readied = tokio::time::timeout(Duration::from_secs(5), ready.wait_for(|now| *now)).await;
    assert!(
        readied.is_ok(),
        "not ready once the gateway's pods are listed"
    );
    // Whoever lists them gone before they were: never ready, and the probe is still served.
    let (_streams, streaming) = watch::channel(true);
    let (gateway, knowing) = watch::channel(None::<Arc<[IpAddr]>>);
    let (readies, ready) = watch::channel(false);
    let readying = tokio::spawn(readiness(streaming, None, None, Some(knowing), readies));
    drop(gateway);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !*ready.borrow(),
        "ready though the gateway's pods were never listed"
    );
    assert!(!readying.is_finished(), "readiness stopped");
}

/// Where the settings are of DataPlanes, whom the stream serves is not known until they
/// are listed, each data plane refused meanwhile as the control plane is not ready, and
/// then follows them; fixed settings are known from the start.
#[tokio::test]
async fn whom_the_stream_serves_is_known_once_the_data_planes_are_listed() {
    const WEB: &str = "spiffe://edge.cluster.local/ns/edge/sa/edgerush-proxy-web";
    const API: &str = "spiffe://edge.cluster.local/ns/edge/sa/edgerush-proxy-api";
    let web = harness_planes(&[("DataPlane edge/web", &plane_with(&format!("id: {WEB}")))]);
    let api = harness_planes(&[("DataPlane edge/api", &plane_with(&format!("id: {API}")))]);
    assert_eq!(whom_once_listed(&web, None).offer_to(Some(WEB)), Ok(None));
    let (settings, planes) = watch::channel(Planes::new());
    let (listing, listed) = watch::channel(None::<BTreeSet<String>>);
    let (offers, mut offered) = watch::channel(whom_once_listed(&planes.borrow(), Some(&listed)));
    let (pods, _running) = watch::channel(Pods::new());
    tokio::task::LocalSet::new()
        .run_until(async move {
            let _following = tokio::task::spawn_local(follow_served(
                planes,
                Some(listed),
                offers,
                Rc::default(),
                pods,
            ));
            // Settings and listing are handed on in either order.
            settings.send_replace(web);
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(
                offered.borrow().offer_to(Some(WEB)),
                Err(Unserved::NotReady),
                "known before the DataPlanes are listed"
            );
            listing.send_replace(Some(BTreeSet::new()));
            let known =
                |id: &'static str| move |served: &Served| served.offer_to(Some(id)) == Ok(None);
            let waited = Duration::from_secs(5);
            let served = tokio::time::timeout(waited, offered.wait_for(known(WEB)))
                .await
                .is_ok();
            assert!(served, "not served once listed");
            settings.send_replace(api);
            let served = tokio::time::timeout(waited, offered.wait_for(known(API)))
                .await
                .is_ok();
            assert!(served, "not following the settings once listed");
        })
        .await;
}

/// The leader's config kept in place of a follower's translation is offered to the data
/// plane it is of alone, as a translation is.
#[test]
fn the_leaders_config_kept_is_offered_as_a_translation_is() {
    const WEB: &str = "spiffe://edge.cluster.local/ns/edge/sa/edgerush-proxy-web";
    const API: &str = "spiffe://edge.cluster.local/ns/edge/sa/edgerush-proxy-api";
    let web = plane_with(&format!("id: {WEB}"));
    let api = plane_with(&format!("id: {API}"));
    let both = whom(&harness_planes(&[
        ("DataPlane edge/api", &api),
        ("DataPlane edge/web", &web),
    ]));
    let (served, offered) = watch::channel(both);
    let offering = Offering {
        versions: RefCell::new(Versions::new(7)),
        served,
        runs: Rc::default(),
        pods: watch::channel(edgerush_controller::acks::Pods::new()).0,
    };
    let plain: Plane = serde_saphyr::from_str(&plane()).unwrap();
    let config =
        edgerush_translate::translate(&plain, &edgerush_translate::Cluster::default()).config;
    let version = offering.offer_config(&config, None, Some(WEB)).unwrap();
    let offered_to = |id: &str| {
        offered
            .borrow()
            .offer_to(Some(id))
            .unwrap()
            .map(|offer| offer.version().to_owned())
    };
    assert_eq!(offered_to(WEB), Some(version));
    assert_eq!(offered_to(API), None, "offered to another");
}

/// The stream's server and the replicas' are both told to stop before either is waited
/// for, so that the time each gives its connections to end is waited once (#857): the first
/// here ends only once the second has been told, which it never is if the first is waited
/// for before it.
#[tokio::test]
async fn two_servers_are_told_to_stop_before_either_is_waited_for() {
    let (stop_first, first_told) = oneshot::channel::<()>();
    let (stop_second, second_told) = oneshot::channel::<()>();
    let (hearing, heard) = oneshot::channel::<()>();
    let first = tokio::spawn(async move {
        let _ = first_told.await;
        let _ = heard.await;
        "first"
    });
    let second = tokio::spawn(async move {
        let _ = second_told.await;
        let _ = hearing.send(());
        "second"
    });
    let both = stop_both(Some((stop_first, first)), Some((stop_second, second)));
    let ended = tokio::time::timeout(Duration::from_secs(5), both)
        .await
        .expect("the second was not told while the first was waited for");
    assert_eq!(ended, (Some("first"), Some("second")));

    // One that is not served has nothing to end with, and the other is stopped all the same.
    let (stop, told) = oneshot::channel::<()>();
    let only = tokio::spawn(async move {
        let _ = told.await;
        "only"
    });
    let ended = stop_both(None::<Stopped<()>>, Some((stop, only)));
    let ended = tokio::time::timeout(Duration::from_secs(5), ended)
        .await
        .expect("not stopped");
    assert_eq!(ended, (None, Some("only")));
}

/// Told to stop, a leader gives up the Lease as its last write to it, for another replica to
/// lead at once (02 §3).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leader_told_to_stop_gives_up_the_lease() {
    let fake = Fake::start_by_method(&["127.0.0.1"], |_, path| {
        if path.contains("/leases/edgerush") {
            return answer(
                200,
                r#"{"apiVersion":"coordination.k8s.io/v1","kind":"Lease","metadata":{"name":"edgerush","namespace":"edge","resourceVersion":"2"},"spec":{"holderIdentity":"control-0"}}"#,
            );
        }
        cluster_answer(path)
    })
    .await;
    let client = |name: &str| fake.client(&token(name, "secret"), Timing::default());
    let plane: Plane = serde_saphyr::from_str(&plane()).unwrap();
    let options = Options {
        settings: Settings::File(PathBuf::new()),
        scope: WatchScope::Parts(vec![Scope::Cluster]),
        write_config: None,
        stream: None,
        leader: Some(("edge".to_owned(), "edgerush".to_owned())),
        webhook: None,
        metrics: None,
        health: None,
        peers: None,
    };
    let elector = Elector {
        api: client("stop-lease"),
        reports: client("stop-reports"),
        pod: OwnPod {
            name: "control-0".to_owned(),
            uid: "uid-0".to_owned(),
        },
        identity: "control-0".to_owned(),
        timing: lease::Timing::default(),
    };
    let lines: Rc<RefCell<Vec<String>>> = Rc::default();
    let (heard, said) = (Rc::clone(&lines), Rc::clone(&lines));
    let stop = async move {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !said
                .borrow()
                .iter()
                .any(|line| line == "leading, by Lease edge/edgerush")
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("never led");
        Ok(())
    };
    tokio::task::LocalSet::new()
        .run_until(control_until(
            client("stop"),
            options,
            Source::Fixed(plane),
            Listeners {
                stream: None,
                webhook: None,
                metrics: None,
                health: None,
                peers: None,
            },
            Some(elector),
            stop,
            move |line| heard.borrow_mut().push(line.to_owned()),
        ))
        .await
        .unwrap();
    let holders: Vec<String> = fake
        .seen()
        .iter()
        .filter(|seen| seen.method == "PUT" && seen.path.contains("/leases/"))
        .map(|seen| {
            let written: serde_json::Value = serde_json::from_str(&seen.body).unwrap();
            written["spec"]["holderIdentity"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(holders, ["control-0", ""], "{:?}", lines.borrow());
}
