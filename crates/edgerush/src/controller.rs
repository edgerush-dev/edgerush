//! `edgerush controller`: the command line around `edgerush_controller`
//! ([04](../../../docs/04-control-plane.md)) — its arguments, the data plane's settings,
//! the API server found as a pod finds it, the config stream and the admission webhook it
//! serves, and what is said of each translation and each data plane. A translation is said
//! a line for each finding, and with `--write-config` written to a file.

use bytes::Bytes;
use edgerush_certificates::authority::{Kind, Written};
use edgerush_config::{Certificate, Config};
use edgerush_control_service::account;
use edgerush_control_service::caps;
use edgerush_control_service::cpus;
use edgerush_control_service::handshakes;
use edgerush_control_service::open_files::{self, OpenFiles};
use edgerush_control_service::stalls::{self, Stalls};
use edgerush_control_service::streams;
use edgerush_control_service::webhook::{self, Bounds};
use edgerush_control_service::writes;
use edgerush_control_service::{
    CertificateFiles, Credentials, Files, FilesError, Heard, ListenerCounts, Served, SslAcceptor,
    acceptor, reread, serve, webhook_acceptor,
};
use edgerush_control_service::{health, metrics};
use edgerush_control_stream::{Offer, OfferError, Versions};
use edgerush_controller::acks::{Pods, Reporter, Runs};
use edgerush_controller::admission::{self, Asked};
use edgerush_controller::data_plane::{self, follow_data_planes};
use edgerush_controller::events::{EventsWritten, Written as EventWritten};
use edgerush_controller::expiry::Expiry;
use edgerush_controller::forming;
use edgerush_controller::issuing::{self, Issuer};
use edgerush_controller::keys::{Fetching, Metrics as KeyMetrics};
use edgerush_controller::own_pods::{Replica, follow_own_pods};
use edgerush_controller::snapshot::Snapshot;
use edgerush_controller::unimplementable::Unimplementable;
use edgerush_controller::unprotected::Unprotected;
use edgerush_controller::{
    Acks, Classes, Debounce, Membership, Planes, Reports, Said, ServiceNow, SettingsOf, Snapshots,
    WatchScope, control,
};
use edgerush_key_fetch::Fetcher;
use edgerush_kubernetes::lease::{self, elect};
use edgerush_kubernetes::{ApiError, ApiServer, Listed, Retry, SERVICE_ACCOUNT, Scope, follow};
use edgerush_planes::data_plane::{DataPlane, DataPlaneReplicas};
use edgerush_planes::platform_defaults::PlatformDefaults;
use edgerush_translate::key_fetch::KeyFetch;
use edgerush_translate::{Plane, Translation};
use http::StatusCode;
use k8s_openapi::api::networking::v1::IngressClass;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::future::{Future, poll_fn};
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::runtime::Builder;
use tokio::sync::{mpsc, oneshot, watch};

pub(crate) const USAGE: &str = "\
Usage: edgerush controller (--data-plane <FILE> | --control-plane <NAME> [--cluster-domain <DOMAIN>])
         [--namespace <NAME>... | --namespace-selector <SELECTOR>] [--write-config <FILE>]
         [--listen <ADDRESS> (--certificate <FILE> --key <FILE> --authorities <FILE>
                              | --authority <SECRET> [--authority-provided])]
         [--leader-lease <NAMESPACE>/<NAME>]
         [--webhook-listen <ADDRESS> [--webhook-certificate <FILE> --webhook-key <FILE>]]
         [--metrics <ADDRESS>] [--health <ADDRESS>] [--peers <ADDRESS>]

Runs a control plane for its data planes, in a cluster: follows the IngressClasses,
Ingresses, Services and Secrets of its scope through the API server, found as a pod finds
it, and translates them for each data plane on its own each time they change, once every
kind has been listed whole. What each translation came to is said on stderr, a line for
each finding, under the DataPlane it is of.
The data planes' settings are a file's, one, with --data-plane, or, with --control-plane,
those of every DataPlane of the pod's own namespace that names that ControlPlane, followed:
a generation of each is acted on once the operator's Accepted condition is of it, its last
accepted kept meanwhile, and nothing is translated for it until one is. One added, edited
or let go of leaves the others as they were. What a DataPlane has no field for takes
its default: no authorities for wss backends, the data plane's own settings left out.
With --listen, it serves the config stream there, gRPC over mutual TLS that data planes
dial: each config translated is offered to the data plane whose certificate carries the
SPIFFE ID the settings state, its DataPlane's with --control-plane, or to any where a file
states none, and what each says of it is said on stderr; another is refused, and told
why. The certificate, key and authorities are PEM files, read again every second, so that
ones replaced serve the next connection. With --control-plane, the
addresses of the gateway's own pods, every endpoint of its own Service and of each data
plane's, ready or not, as the EndpointSlices of the pod's own namespace say them, and
those Services' own addresses, cluster, external and load balancer, are sent on the
stream too, for data planes never to send a request to.
Where a data plane is a Gateway, its GatewayClass, the Gateway and each HTTPRoute of it
say in their status what is served of them, the Gateway programmed once every ready pod of
that data plane runs its generation, as the data planes say on the stream.
With --control-plane, it writes each data plane's Service, edgerush-proxy-<DATAPLANE>, as
its DataPlane shapes it, listing the ports each config handed on binds and Ingress's two;
each Ingress served says that Service's addresses in its status, each of the class that is
not says none, and the Gateway says them: a LoadBalancer's, once its load balancer gives
them, any other's its cluster IPs. Each Ingress of a class <CONTROLPLANE>.<NAME> that no
DataPlane of that name naming the ControlPlane may still serve says none too, its scope
followed while no DataPlane is served. With --data-plane there is no such Service, and no
status says an address. With --leader-lease, the replicas elect one by that Lease, which
alone writes the Service and status; every one serves, and reports what its data planes run in a ConfigMap of the
Lease's namespace, <LEASE>-acks-<HOSTNAME>, for the leader to merge, owned by its Pod,
whose UID EDGERUSH_POD_UID gives (the downward API's metadata.uid), so that it goes with
the Pod: without HOSTNAME or EDGERUSH_POD_UID, a replica does not start.
With --webhook-listen, it serves the admission webhook there, HTTPS, reviews POSTed to
/validate: an Ingress of a data plane's class is refused where, alone, it does not
translate into something the data plane accepts. Its certificate and key are files read
again every second, or, with --authority and no files, the control plane's own certificate,
as the stream is served with, each one signed taking the next connection; nothing is
answered until the first is. Until the IngressClasses are listed it answers 503, which the
API server takes as an outage, admitting the Ingress where the webhook fails open.
A BackendTLSPolicy's `wellKnownCACertificates: System` trusts the authorities its own
system does, read as it starts: the PEM file SSL_CERT_FILE names, else the system's bundle,
/etc/ssl/certs/ca-certificates.crt, /etc/ssl/cert.pem or /etc/pki/tls/certs/ca-bundle.crt,
the first there is. With none, the backends of such a policy fail closed.
A certificate handed to the data plane expired or not yet valid is served as any other,
and said on stderr, once for each version of it handed out, by the leader alone where
replicas elect one, and again by each new leader. With --metrics, every replica serves its
own metrics there, plain HTTP, at /metrics: when each certificate handed out expires.
With --health, every replica answers its readiness probe there, plain HTTP, at /ready:
503 until it is ready, once the stream serves with its first certificate or at once
without --listen, and 200 from then on; each connection one request, done within a second.
With --peers, the replicas share what translation cannot read back from the objects (04
§2): each serves the snapshot it holds there, gRPC over mutual TLS with its own certificate,
taking the control plane's own identity alone; one that follows finds the leader, the pod
the Lease names among the endpoints of its own Service, follows its snapshot, and translates
from it; and none is ready until it holds one.
Runs until Ctrl-C, or SIGTERM on Unix, and then exits 0; exits 2 when the command line, the
data plane's settings, the system's authorities or the stream's or the webhook's
certificates cannot be used, or it is not in a cluster.

Options:
      --data-plane <FILE>    The data plane's settings, in YAML: `ingress_class`,
                             `cluster_domain`, `ingress_hosts_fall_through`,
                             `ingress_https_redirect`,
                             `ingress_https_redirect_max_age` and, optionally,
                             `gateway`, `ingress_http_port`, `ingress_https_port`,
                             `ports`, `ip_family`, `backend_authorities`,
                             `data_plane`, the data plane's own settings, written
                             into the config as they are, and `rate_limiting`: its
                             `mode`, `off` or `local`, its `max_key_bytes` and its
                             `global` limits, each written as in a limits file
      --control-plane <NAME> The ControlPlane this is, whose DataPlane, in the pod's own
                             namespace, says the data plane's settings; instead of
                             --data-plane
      --cluster-domain <DOMAIN>
                             The cluster's DNS domain, with --control-plane;
                             cluster.local when left out
      --namespace <NAME>     A namespace to watch, given once for each; left out, the
                             whole cluster. IngressClasses are the cluster's, and are
                             followed in it either way
      --namespace-selector <SELECTOR>
                             Instead of --namespace: the namespaces whose labels
                             SELECTOR matches, written as the API server reads one,
                             such as team=payments,env in (canary,prod),!legacy;
                             followed as they come to match, each taken in once every
                             kind of it has been listed, and stop; empty, every
                             namespace
      --write-config <FILE>  Write each config translated to FILE, replacing it whole:
                             YAML as `edgerush proxy --config` reads it, every field
                             stated, without the certificates it names or the
                             rate-limiting engine's limits, which a config file never
                             holds
      --listen <ADDRESS>     Serve the config stream on ADDRESS, such as [::]:9443; given
                             with the three below
      --certificate <FILE>   The control plane's certificate on the stream, then its
                             intermediates
      --key <FILE>           Its private key
      --authorities <FILE>   The stream's authorities, which every data plane's
                             certificate must be signed by
      --authority <SECRET>   Instead of those three, with --control-plane: the Secret of
                             the pod's own namespace that holds the authority it signs
                             with, made by the leader if it is not there; each replica
                             signs its own certificate from it, and the leader writes
                             each DataPlane's into a Secret its pods mount
      --authority-provided   The authority is the platform's, never made or written
      --leader-lease <NAMESPACE>/<NAME>
                             The Lease the controller's replicas elect a leader by, which
                             alone writes the Service and status; left out, there is no
                             election
      --webhook-listen <ADDRESS>
                             Serve the admission webhook on ADDRESS, such as [::]:8443;
                             given with the two below, or with --authority alone
      --webhook-certificate <FILE>
                             The webhook's certificate, then its intermediates
      --webhook-key <FILE>   Its private key
      --metrics <ADDRESS>    Serve /metrics on ADDRESS, such as [::]:9090
      --health <ADDRESS>     Serve /ready on ADDRESS, such as [::]:8081
      --peers <ADDRESS>      Serve the replicas' snapshots on ADDRESS, such as [::]:9444,
                             and follow the leader's there; with --authority and
                             --leader-lease
  -h, --help                 Print help
";

/// How often the stream's and the webhook's certificate files are read again.
const REREAD: Duration = Duration::from_secs(1);

/// Runs `edgerush controller` with the arguments after its name. Returns the exit status.
pub(crate) fn command(
    args: impl Iterator<Item = String>,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> u8 {
    let options = match parse(args) {
        Ok(Parsed::Help) => return write!(stdout, "{USAGE}").map_or(1, |()| 0),
        Ok(Parsed::Control(options)) => options,
        Err(error) => {
            return write!(stderr, "error: {error}\n\n{USAGE}").map_or(1, |()| crate::EXIT_USAGE);
        }
    };
    // Before anything is reached: without its Pod, a replica's report would outlive it (04 §6).
    let own_pod = match options.leader {
        Some(_) => match OwnPod::of(|name| std::env::var(name).ok()) {
            Ok(pod) => Some(pod),
            Err(error) => {
                return writeln!(stderr, "error: {error}").map_or(1, |()| crate::EXIT_USAGE);
            }
        },
        None => None,
    };
    // Before a file is opened, its runtime's own among them, as the data plane does: under
    // containerd 2.x the soft limit is 1,024, for every data plane's stream, the webhook,
    // the probes and the API server's watches. Said only where it could not be raised, as
    // nothing here is sized by it.
    let open_files = open_files::raise();
    if let (OpenFiles::Kept { .. }, Some(files)) = (open_files, open_files.described()) {
        let _nobody_reads = writeln!(stderr, "warning: {files}");
    }
    let runtime = match Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(error) => return writeln!(stderr, "error: {error}").map_or(1, |()| 1),
    };
    let started = crate::system_authorities::read()
        .map_err(|error| format!("the system's authorities: {error}"))
        .and_then(|system_authorities| {
            let plane = match &options.settings {
                Settings::File(path) => {
                    let plane = read_plane(path)?;
                    Source::Fixed(Plane {
                        system_authorities,
                        ..plane
                    })
                }
                Settings::DataPlane {
                    control_plane,
                    cluster_domain,
                } => Source::Followed {
                    api: ApiServer::in_cluster().map_err(|error| outside(&error))?,
                    namespace_name: own_namespace_name()?,
                    own: data_plane::Own {
                        control_plane: control_plane.clone(),
                        namespace: own_namespace_name()?,
                        cluster_domain: cluster_domain.clone(),
                        system_authorities,
                        sharing: None,
                    },
                },
            };
            let stream = match options.stream.as_deref() {
                Some(Stream {
                    credentials: StreamCredentials::Files(files),
                    ..
                }) => Some(Initial::Files(runtime.block_on(credentials(files))?)),
                Some(Stream {
                    credentials: StreamCredentials::Authority { secret, kind },
                    ..
                }) => {
                    let Settings::DataPlane {
                        control_plane,
                        cluster_domain,
                    } = &options.settings
                    else {
                        return Err(UsageError::AuthorityWithoutControlPlane.to_string());
                    };
                    Some(Initial::Signed {
                        api: Box::new(ApiServer::in_cluster().map_err(|error| outside(&error))?),
                        issuer: Issuer {
                            namespace: own_namespace_name()?,
                            scope: options.scope.clone(),
                            control_plane: control_plane.clone(),
                            cluster_domain: cluster_domain.clone(),
                            authority: secret.clone(),
                            kind: *kind,
                        },
                    })
                }
                None => None,
            };
            let webhook = match options.webhook.as_deref() {
                Some(Webhook {
                    files: Some(files), ..
                }) => Some(runtime.block_on(webhook_certificate(files))?),
                _ => None,
            };
            let api = ApiServer::in_cluster().map_err(|error| outside(&error))?;
            // The gateway's own pods, where the stream is served of a followed DataPlane, on
            // a client of their own.
            let own_pods = match (&options.settings, &options.stream) {
                (Settings::DataPlane { control_plane, .. }, Some(_)) => Some(OwnPods {
                    api: ApiServer::in_cluster().map_err(|error| outside(&error))?,
                    namespace: own_namespace_name()?,
                    control_plane: control_plane.clone(),
                }),
                _ => None,
            };
            Ok((plane, stream, webhook, api, own_pods))
        });
    let (plane, credentials, webhook_certificate, api, own_pods) = match started {
        Ok(started) => started,
        Err(failure) => {
            return writeln!(stderr, "error: {failure}").map_or(1, |()| crate::EXIT_USAGE);
        }
    };
    // The election's own client, so that its writes never wait behind the follows'.
    let elector = match own_pod {
        Some(pod) => match ApiServer::in_cluster() {
            Ok(api) => match ApiServer::in_cluster() {
                Ok(reports) => Some(Elector {
                    api,
                    reports,
                    identity: identity_of(&pod.name),
                    pod,
                    timing: lease::Timing::default(),
                }),
                Err(error) => {
                    return writeln!(stderr, "error: {}", outside(&error))
                        .map_or(1, |()| crate::EXIT_USAGE);
                }
            },
            Err(error) => {
                return writeln!(stderr, "error: {}", outside(&error))
                    .map_or(1, |()| crate::EXIT_USAGE);
            }
        },
        None => None,
    };
    // The stream's and the replicas' listeners' backlog: what the one thread clears in about
    // half a data plane's dial (#832).
    let backlog = handshakes::backlog(cpus::quota());
    let serving = match (&options.stream, credentials) {
        (Some(stream), Some(credentials)) => {
            let listener = match handshakes::listen(stream.listen, backlog) {
                Ok(listener) => listener,
                Err(error) => {
                    return writeln!(stderr, "error: {}: {error}", stream.listen).map_or(1, |()| 1);
                }
            };
            Some(Serving {
                listener,
                credentials: match (credentials, &stream.credentials) {
                    (Initial::Files(credentials), StreamCredentials::Files(files)) => {
                        Credentialing::Files {
                            files: files.clone(),
                            credentials,
                            reread: REREAD,
                        }
                    }
                    (Initial::Signed { api, issuer }, _) => Credentialing::Signed {
                        api,
                        issuer,
                        own: watch::channel(None).0,
                    },
                    (Initial::Files(_), StreamCredentials::Authority { .. }) => {
                        return writeln!(stderr, "error: the stream's credentials are not its own")
                            .map_or(1, |()| 1);
                    }
                },
                versions: Versions::new(started_at()),
                own: own_pods,
            })
        }
        _ => None,
    };
    let certifying = match (options.webhook.as_deref(), webhook_certificate) {
        (
            Some(Webhook {
                files: Some(files), ..
            }),
            Some(certificate),
        ) => Some(Certifying::Files {
            files: files.clone(),
            certificate,
            reread: REREAD,
        }),
        // The control plane's own certificate, which the issuer signs for the stream too.
        (Some(Webhook { files: None, .. }), _) => match serving.as_ref().map(|s| &s.credentials) {
            Some(Credentialing::Signed { own, .. }) => Some(Certifying::Signed(own.subscribe())),
            _ => {
                return writeln!(
                    stderr,
                    "error: the webhook's certificate is not signed here"
                )
                .map_or(1, |()| 1);
            }
        },
        _ => None,
    };
    let hooking = match (&options.webhook, certifying) {
        (Some(webhook), Some(certifying)) => {
            // Its backlog and its connections' receive buffer its own (#846).
            let listener = match webhook::listen(webhook.listen) {
                Ok(listener) => listener,
                Err(error) => {
                    return writeln!(stderr, "error: {}: {error}", webhook.listen)
                        .map_or(1, |()| 1);
                }
            };
            // The webhook's own client, so that its follow waits behind no other.
            let api = match ApiServer::in_cluster() {
                Ok(api) => api,
                Err(error) => {
                    return writeln!(stderr, "error: {}", outside(&error))
                        .map_or(1, |()| crate::EXIT_USAGE);
                }
            };
            Some(Hooking {
                api,
                listener,
                certifying,
            })
        }
        _ => None,
    };
    // Its backlog and its connections' receive buffer the scrape's own (#844).
    let metrics = match options.metrics {
        Some(address) => match metrics::listen(address) {
            Ok(listener) => Some(listener),
            Err(error) => return writeln!(stderr, "error: {address}: {error}").map_or(1, |()| 1),
        },
        None => None,
    };
    // Its backlog and its connections' receive buffer the readiness probe's own (#844).
    let health = match options.health {
        Some(address) => match health::listen(address) {
            Ok(listener) => Some(listener),
            Err(error) => return writeln!(stderr, "error: {address}: {error}").map_or(1, |()| 1),
        },
        None => None,
    };
    let peers = match options.peers {
        Some(address) => match handshakes::listen(address, backlog) {
            Ok(listener) => Some(listener),
            Err(error) => return writeln!(stderr, "error: {address}: {error}").map_or(1, |()| 1),
        },
        None => None,
    };
    let stopped = tokio::task::LocalSet::new().block_on(
        &runtime,
        control_until(
            api,
            *options,
            plane,
            Listeners {
                stream: serving,
                webhook: hooking,
                metrics,
                health,
                peers,
            },
            elector,
            told_to_stop(),
            |line: &str| {
                let _nobody_reads = writeln!(io::stderr(), "{line}");
            },
        ),
    );
    match stopped {
        Ok(()) => 0,
        Err(error) => writeln!(stderr, "error: {error}").map_or(1, |()| 1),
    }
}

/// When this control plane started, in nanoseconds since the Unix epoch, which marks the
/// versions it names: a clock before the epoch counts from it.
fn started_at() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_nanos()).unwrap_or(u64::MAX)
        })
}

/// Now, in seconds since the Unix epoch: a clock before the epoch counts from it.
fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// The stream's credentials, read and checked to be usable.
async fn credentials(files: &Files) -> Result<Credentials, String> {
    let failed = |error: String| format!("the stream's certificates: {error}");
    let credentials = files
        .read()
        .await
        .map_err(|error| failed(error.to_string()))?;
    acceptor(&credentials).map_err(|error| failed(error.to_string()))?;
    Ok(credentials)
}

/// The webhook's certificate, read and checked to be usable.
async fn webhook_certificate(files: &CertificateFiles) -> Result<Certificate, String> {
    let failed = |error: String| format!("the webhook's certificate: {error}");
    let certificate = files
        .read()
        .await
        .map_err(|error| failed(error.to_string()))?;
    webhook_acceptor(&certificate).map_err(|error| failed(error.to_string()))?;
    Ok(certificate)
}

/// Why a control plane cannot run here.
pub(crate) fn outside(error: &ApiError) -> String {
    format!("the API server cannot be reached as a pod reaches it: {error}")
}

#[derive(Debug, PartialEq)]
enum Parsed {
    Help,
    Control(Box<Options>),
}

#[derive(Debug, PartialEq)]
struct Options {
    settings: Settings,
    /// The scope: its namespaces, the cluster, or a selector's namespaces.
    scope: WatchScope,
    write_config: Option<PathBuf>,
    stream: Option<Box<Stream>>,
    /// The Lease a leader is elected by, as its namespace and name, if one is.
    leader: Option<(String, String)>,
    webhook: Option<Box<Webhook>>,
    /// Where its own metrics are served, if they are.
    metrics: Option<SocketAddr>,
    /// Where its readiness probe is answered, if it is.
    health: Option<SocketAddr>,
    /// Where it serves the replicas' snapshots, and follows the leader's, if it does.
    peers: Option<SocketAddr>,
}

/// Where the data plane's settings come from.
#[derive(Debug, PartialEq, Eq)]
enum Settings {
    /// A file, as the development harness has them.
    File(PathBuf),
    /// The DataPlane of the pod's own namespace that names this ControlPlane (05 §3).
    DataPlane {
        control_plane: String,
        cluster_domain: String,
    },
}

/// The data plane's settings, ready to be served.
enum Source {
    /// As they are, for good.
    Fixed(Plane),
    /// As the DataPlanes of the pod's own namespace and of its watch scope say them,
    /// followed on a client of their own.
    Followed {
        api: ApiServer,
        /// That namespace's name, the ControlPlane's.
        namespace_name: String,
        own: data_plane::Own,
    },
}

/// The name of the pod's own namespace, as its service account says it.
pub(crate) fn own_namespace_name() -> Result<String, String> {
    let path = Path::new(SERVICE_ACCOUNT).join("namespace");
    let written = std::fs::read_to_string(&path)
        .map_err(|error| format!("the pod's namespace, {}: {error}", path.display()))?;
    let name = written.trim().to_owned();
    Scope::namespace(&name).map_err(|error| format!("the pod's namespace: {error}"))?;
    Ok(name)
}

/// The next certificate the issuer signs that has not been taken yet, waited for until it
/// signs one; none once it is gone. Each is taken once.
async fn next_written(signed: &mut watch::Receiver<Option<Written>>) -> Option<Written> {
    loop {
        // At once for one not yet seen; else once another comes.
        signed.changed().await.ok()?;
        if let Some(written) = signed.borrow_and_update().clone() {
            return Some(written);
        }
    }
}

/// [`next_written`], as the stream's credentials.
async fn next_signed(signed: &mut watch::Receiver<Option<Written>>) -> Option<Credentials> {
    next_written(signed).await.map(|written| Credentials {
        certificate: Certificate {
            chain: written.certificate,
            key: written.key,
        },
        authorities: written.bundle,
    })
}

/// The config stream, as the command line gives it.
#[derive(Debug, PartialEq, Eq)]
struct Stream {
    listen: SocketAddr,
    credentials: StreamCredentials,
}

/// Where the stream's certificate comes from.
#[derive(Debug, PartialEq, Eq)]
enum StreamCredentials {
    /// Files, read again every second.
    Files(Files),
    /// Signed by the control plane from its authority, kept in this Secret (05 §2).
    Authority { secret: String, kind: Kind },
}

/// The admission webhook, as the command line gives it.
#[derive(Debug, PartialEq, Eq)]
struct Webhook {
    listen: SocketAddr,
    /// Its certificate's files; none for the control plane's own, which it signs (05 §2).
    files: Option<CertificateFiles>,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
enum UsageError {
    #[error("unexpected argument '{0}'")]
    Unexpected(String),
    #[error("'{0}' needs a value")]
    NoValue(&'static str),
    #[error("'{0}' is given twice")]
    Twice(&'static str),
    #[error("'{0}' is required")]
    Required(&'static str),
    #[error("'--data-plane' and '--control-plane' are not given together")]
    Settings,
    #[error("'--control-plane {0}' is not a ControlPlane's name, a DNS label")]
    ControlPlane(String),
    #[error("'--cluster-domain {0}': {1}")]
    ClusterDomain(String, edgerush_config::DnsNameError),
    #[error("'--cluster-domain' is for '--control-plane'")]
    ClusterDomainWithoutControlPlane,
    #[error("namespace '{0}' is given twice")]
    NamespaceTwice(String),
    #[error("'--namespace' and '--namespace-selector' are not given together")]
    NamespacesAndSelector,
    #[error("'--namespace {0}': {1}")]
    Namespace(String, ApiError),
    #[error("'--listen {0}' is not an address and a port, such as [::]:9443")]
    Listen(String),
    #[error(
        "'--listen' is given with '--certificate', '--key' and '--authorities', or with '--authority'"
    )]
    Together,
    #[error("'--authority {0}' is not a Secret's name")]
    Authority(String),
    #[error("'--authority-provided' is for '--authority'")]
    AuthorityProvidedAlone,
    #[error("'--authority' signs in its ControlPlane's trust domain, and needs '--control-plane'")]
    AuthorityWithoutControlPlane,
    #[error("'--leader-lease {0}' is not a namespace and a name, as edge/edgerush-control")]
    LeaderLease(String),
    #[error("'--webhook-listen {0}' is not an address and a port, such as [::]:8443")]
    WebhookListen(String),
    #[error("'--metrics {0}' is not an address and a port, such as [::]:9090")]
    Metrics(String),
    #[error("'--health {0}' is not an address and a port, such as [::]:8081")]
    Health(String),
    #[error("'--peers {0}' is not an address and a port, such as [::]:9444")]
    Peers(String),
    #[error(
        "'--peers' is for '--authority', whose certificates the replicas know each other by, and '--leader-lease'"
    )]
    PeersAlone,
    #[error(
        "'--webhook-listen' is given with '--webhook-certificate' and '--webhook-key', or alone with '--authority'"
    )]
    WebhookTogether,
    #[error("'--leader-lease' needs HOSTNAME, its Pod's name, as Kubernetes sets it")]
    NoPodName,
    #[error(
        "'--leader-lease' needs EDGERUSH_POD_UID, its Pod's UID, from the downward API's metadata.uid"
    )]
    NoPodUid,
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Parsed, UsageError> {
    let mut data_plane = None;
    let mut control_plane = None;
    let mut cluster_domain = None;
    let mut write_config = None;
    let mut listen = None;
    let mut certificate = None;
    let mut key = None;
    let mut authorities = None;
    let mut authority = None;
    let mut provided = false;
    let mut leader = None;
    let mut webhook_listen = None;
    let mut webhook_certificate = None;
    let mut webhook_key = None;
    let mut metrics = None;
    let mut health = None;
    let mut peers = None;
    let mut scope = Vec::new();
    let mut selector = None;
    while let Some(arg) = args.next() {
        let option = match arg.as_str() {
            "-h" | "--help" => return Ok(Parsed::Help),
            "--data-plane" => "--data-plane",
            "--control-plane" => "--control-plane",
            "--cluster-domain" => "--cluster-domain",
            "--write-config" => "--write-config",
            "--namespace" => "--namespace",
            "--namespace-selector" => "--namespace-selector",
            "--listen" => "--listen",
            "--certificate" => "--certificate",
            "--key" => "--key",
            "--authorities" => "--authorities",
            "--authority" => "--authority",
            "--authority-provided" => {
                if provided {
                    return Err(UsageError::Twice("--authority-provided"));
                }
                provided = true;
                continue;
            }
            "--leader-lease" => "--leader-lease",
            "--webhook-listen" => "--webhook-listen",
            "--webhook-certificate" => "--webhook-certificate",
            "--webhook-key" => "--webhook-key",
            "--metrics" => "--metrics",
            "--health" => "--health",
            "--peers" => "--peers",
            _ => return Err(UsageError::Unexpected(arg)),
        };
        let value = args.next().ok_or(UsageError::NoValue(option))?;
        let slot = match option {
            "--namespace" => {
                let namespace = Scope::namespace(&value)
                    .map_err(|error| UsageError::Namespace(value.clone(), error))?;
                if scope.contains(&namespace) {
                    return Err(UsageError::NamespaceTwice(value));
                }
                scope.push(namespace);
                continue;
            }
            // The API server reads it, and says why where it cannot (04 §1).
            "--namespace-selector" => {
                if selector.replace(value).is_some() {
                    return Err(UsageError::Twice(option));
                }
                continue;
            }
            "--control-plane" => {
                // A ControlPlane's name is a DNS label, as a namespace's is (05 §3).
                if Scope::namespace(&value).is_err() {
                    return Err(UsageError::ControlPlane(value));
                }
                if control_plane.replace(value).is_some() {
                    return Err(UsageError::Twice(option));
                }
                continue;
            }
            "--cluster-domain" => {
                let domain = edgerush_config::DnsName::host(&value)
                    .map_err(|error| UsageError::ClusterDomain(value.clone(), error))?;
                if cluster_domain.replace(domain).is_some() {
                    return Err(UsageError::Twice(option));
                }
                continue;
            }
            "--authority" => {
                if Scope::named(&value).is_err() {
                    return Err(UsageError::Authority(value));
                }
                if authority.replace(value).is_some() {
                    return Err(UsageError::Twice(option));
                }
                continue;
            }
            "--leader-lease" => {
                let named = named(&value).ok_or_else(|| UsageError::LeaderLease(value.clone()))?;
                if leader.replace(named).is_some() {
                    return Err(UsageError::Twice(option));
                }
                continue;
            }
            "--listen" => {
                let address = value.parse().map_err(|_| UsageError::Listen(value))?;
                if listen.replace(address).is_some() {
                    return Err(UsageError::Twice(option));
                }
                continue;
            }
            "--webhook-listen" => {
                let address = value
                    .parse()
                    .map_err(|_| UsageError::WebhookListen(value))?;
                if webhook_listen.replace(address).is_some() {
                    return Err(UsageError::Twice(option));
                }
                continue;
            }
            "--metrics" => {
                let address = value.parse().map_err(|_| UsageError::Metrics(value))?;
                if metrics.replace(address).is_some() {
                    return Err(UsageError::Twice(option));
                }
                continue;
            }
            "--health" => {
                let address = value.parse().map_err(|_| UsageError::Health(value))?;
                if health.replace(address).is_some() {
                    return Err(UsageError::Twice(option));
                }
                continue;
            }
            "--peers" => {
                let address = value.parse().map_err(|_| UsageError::Peers(value))?;
                if peers.replace(address).is_some() {
                    return Err(UsageError::Twice(option));
                }
                continue;
            }
            "--data-plane" => &mut data_plane,
            "--certificate" => &mut certificate,
            "--key" => &mut key,
            "--authorities" => &mut authorities,
            "--webhook-certificate" => &mut webhook_certificate,
            "--webhook-key" => &mut webhook_key,
            _ => &mut write_config,
        };
        if slot.replace(PathBuf::from(value)).is_some() {
            return Err(UsageError::Twice(option));
        }
    }
    let scope = match (selector, scope.is_empty()) {
        (Some(_), false) => return Err(UsageError::NamespacesAndSelector),
        (Some(selector), true) => WatchScope::Selector(selector),
        (None, true) => WatchScope::Parts(vec![Scope::Cluster]),
        (None, false) => WatchScope::Parts(scope),
    };
    if provided && authority.is_none() {
        return Err(UsageError::AuthorityProvidedAlone);
    }
    let stream = match (listen, certificate, key, authorities, authority) {
        (Some(listen), Some(certificate), Some(key), Some(authorities), None) => {
            Some(Box::new(Stream {
                listen,
                credentials: StreamCredentials::Files(Files {
                    certificate,
                    key,
                    authorities,
                }),
            }))
        }
        (Some(listen), None, None, None, Some(secret)) => Some(Box::new(Stream {
            listen,
            credentials: StreamCredentials::Authority {
                secret,
                kind: if provided { Kind::Provided } else { Kind::Made },
            },
        })),
        (None, None, None, None, None) => None,
        _ => return Err(UsageError::Together),
    };
    let signs = matches!(
        stream.as_deref(),
        Some(Stream {
            credentials: StreamCredentials::Authority { .. },
            ..
        })
    );
    let webhook = match (webhook_listen, webhook_certificate, webhook_key) {
        (Some(listen), Some(certificate), Some(key)) => Some(Box::new(Webhook {
            listen,
            files: Some(CertificateFiles { certificate, key }),
        })),
        // Served with the control plane's own certificate, as the stream is.
        (Some(listen), None, None) if signs => Some(Box::new(Webhook {
            listen,
            files: None,
        })),
        (None, None, None) => None,
        _ => return Err(UsageError::WebhookTogether),
    };
    let settings = match (data_plane, control_plane, cluster_domain) {
        (Some(_), Some(_), _) => return Err(UsageError::Settings),
        (Some(_), None, Some(_)) => return Err(UsageError::ClusterDomainWithoutControlPlane),
        (Some(path), None, None) => Settings::File(path),
        (None, Some(control_plane), domain) => Settings::DataPlane {
            control_plane,
            cluster_domain: domain.unwrap_or_else(|| "cluster.local".to_owned()),
        },
        (None, None, _) => {
            return Err(UsageError::Required(
                "--data-plane <FILE> or --control-plane <NAME>",
            ));
        }
    };
    if let (
        Some(Stream {
            credentials: StreamCredentials::Authority { .. },
            ..
        }),
        Settings::File(_),
    ) = (stream.as_deref(), &settings)
    {
        return Err(UsageError::AuthorityWithoutControlPlane);
    }
    if peers.is_some() && !(signs && leader.is_some()) {
        return Err(UsageError::PeersAlone);
    }
    Ok(Parsed::Control(Box::new(Options {
        settings,
        scope,
        write_config,
        stream,
        leader,
        webhook,
        metrics,
        health,
        peers,
    })))
}

/// A namespace and a name, as `<namespace>/<name>` says them.
fn named(value: &str) -> Option<(String, String)> {
    value
        .split_once('/')
        .filter(|(namespace, name)| {
            Scope::namespace(namespace).is_ok() && !name.is_empty() && !name.contains('/')
        })
        .map(|(namespace, name)| (namespace.to_owned(), name.to_owned()))
}

/// This replica's Pod, where the replicas elect a leader: what its report of what its
/// data planes run is named for and owned by, so that the report goes with the Pod (04 §6).
#[derive(Debug, Clone, PartialEq, Eq)]
struct OwnPod {
    name: String,
    uid: String,
}

impl OwnPod {
    /// As `var` reads the environment: `HOSTNAME` and `EDGERUSH_POD_UID`, each there and
    /// not empty.
    fn of(var: impl Fn(&str) -> Option<String>) -> Result<Self, UsageError> {
        let given = |name: &str, missing: UsageError| {
            var(name).filter(|value| !value.is_empty()).ok_or(missing)
        };
        Ok(Self {
            name: given("HOSTNAME", UsageError::NoPodName)?,
            uid: given("EDGERUSH_POD_UID", UsageError::NoPodUid)?,
        })
    }
}

/// The election, ready to be run.
struct Elector {
    /// A client of its own, so that its writes never wait behind the follows'.
    api: ApiServer,
    /// Another, for the report of what this replica's data planes run (04 §6).
    reports: ApiServer,
    /// This replica's Pod.
    pod: OwnPod,
    /// This replica, as the Lease names its holder.
    identity: String,
    timing: lease::Timing,
}

/// This replica, as a Lease names its holder: its pod's name, and when it started, so that
/// a pod started again is another.
pub(crate) fn identity() -> String {
    identity_of(&pod_name())
}

/// [`identity`], of the pod named `pod`.
fn identity_of(pod: &str) -> String {
    format!("{pod}_{}", started_at())
}

/// The pod's name, which the environment gives as its host name, as the Events it writes
/// name their reporting instance (04 §6).
fn pod_name() -> String {
    std::env::var("HOSTNAME").unwrap_or_else(|_| "edgerush".to_owned())
}

/// The admission webhook, ready to be served.
struct Hooking {
    /// A client of its own, for the IngressClasses it follows.
    api: ApiServer,
    listener: std::net::TcpListener,
    certifying: Certifying,
}

/// Where the webhook's certificate comes from.
enum Certifying {
    /// Files, what they held as it started, and how often they are read again.
    Files {
        files: CertificateFiles,
        certificate: Certificate,
        reread: Duration,
    },
    /// The control plane's own, each as the issuer signs it (05 §2).
    Signed(watch::Receiver<Option<Written>>),
}

/// The stream's credentials as it starts.
enum Initial {
    /// What its files held.
    Files(Credentials),
    /// None yet: signed once the authority is read, through a client of their own.
    Signed { api: Box<ApiServer>, issuer: Issuer },
}

/// The stream's credentials, ready to be kept.
enum Credentialing {
    /// Its files, what they held as it started, and how often they are read again.
    Files {
        files: Files,
        credentials: Credentials,
        reread: Duration,
    },
    /// Signed from the authority, by the issuer (05 §2), each handed to `own`, which the
    /// webhook too may be served from.
    Signed {
        api: Box<ApiServer>,
        issuer: Issuer,
        own: watch::Sender<Option<Written>>,
    },
}

/// The config stream, ready to be served.
struct Serving {
    listener: std::net::TcpListener,
    credentials: Credentialing,
    versions: Versions,
    /// Where the gateway's own pods are followed, if they are.
    own: Option<OwnPods>,
}

/// Where the gateway's own pods are followed: the EndpointSlices and Services of the pod's
/// own namespace, for the Services of `control_plane` and its data planes, and of each data
/// plane's own namespace, for its Service (03 §6).
struct OwnPods {
    api: ApiServer,
    namespace: String,
    control_plane: String,
}

/// The most pods a DataPlane of `replicas` runs: its `max`, or its `min` where that is
/// left out, as its autoscaler has it.
fn most_replicas(replicas: &DataPlaneReplicas) -> usize {
    let most = replicas
        .max
        .map_or(replicas.min, |max| max.max(replicas.min));
    usize::try_from(most).unwrap_or(0)
}

/// The most connections the config stream holds (#858), `planes` each data plane's
/// DataPlane's replicas: twice the pods they may run in all, and sixteen over. One of no
/// DataPlane is a settings file's, which states no replicas: the fixed number then.
fn stream_most<'a>(planes: impl IntoIterator<Item = Option<&'a DataPlaneReplicas>>) -> usize {
    let mut pods = 0_usize;
    for replicas in planes {
        let Some(replicas) = replicas else {
            return caps::FIXED;
        };
        pods = pods.saturating_add(most_replicas(replicas));
    }
    caps::fleet(pods)
}

/// Keeps `cap`'s most what `most` makes of `followed`, as it is and at each change, for as
/// long as it is followed: a listener's most connections follow what the control plane
/// serves (#858).
async fn follow_most<T>(
    cap: Arc<caps::Cap>,
    mut followed: watch::Receiver<T>,
    most: impl Fn(&T) -> usize,
) {
    loop {
        cap.set_most(most(&followed.borrow_and_update()));
        if followed.changed().await.is_err() {
            break;
        }
    }
}

/// Each of `planes`' DataPlane's replicas, none for one of no DataPlane.
fn replicas_of(planes: &Planes) -> impl Iterator<Item = Option<&DataPlaneReplicas>> {
    planes.values().map(|settings| {
        settings
            .data_plane
            .as_ref()
            .map(|of| &of.object.spec.replicas)
    })
}

/// The metrics read as they are asked, of what changes too often to hand on each change:
/// the handshakes of the `stream`'s listener and of the replicas' (`peers`), each with the
/// streams it refused, the connections it holds, the bytes its streams hold of messages not
/// yet whole and the connections it let go of for their writes, the readiness
/// probe's connections (`probes`) and the webhook's (`hooks`), each where it is served.
fn read_as_asked(
    stream: Option<(&ListenerCounts, &Stalls)>,
    peers: Option<(&ListenerCounts, &Stalls)>,
    probes: Option<&health::Connections>,
    hooks: Option<&webhook::Connections>,
) -> String {
    let of_stream: &[(&str, &str)] = &[("listener", "stream")];
    let of_peers: &[(&str, &str)] = &[("listener", "peers")];
    let (mut shaken, mut refused, mut stalled) = (Vec::new(), Vec::new(), Vec::new());
    let (mut held, mut bytes) = (Vec::new(), Vec::new());
    for (labels, listener) in [(of_stream, stream), (of_peers, peers)] {
        if let Some((counts, stalls)) = listener {
            shaken.push((labels, &*counts.handshakes));
            refused.push((labels, &*counts.streams));
            held.push((labels, &*counts.connections));
            bytes.push((labels, &*counts.bytes));
            stalled.push((labels, stalls));
        }
    }
    let mut read = if shaken.is_empty() {
        String::new()
    } else {
        let mut read = handshakes::exposition("edgerush_control_plane", &shaken);
        read.push_str(&stalls::exposition("edgerush_control_plane", &stalled));
        read.push_str(&streams::exposition("edgerush_control_plane", &refused));
        read.push_str(&caps::exposition("edgerush_control_plane", &held));
        read.push_str(&account::held::exposition("edgerush_control_plane", &bytes));
        // The config stream's alone: a replica's snapshot waits for no turn.
        if let Some((counts, _)) = stream {
            let written = [(of_stream, &*counts.writes)];
            read.push_str(&writes::exposition("edgerush_control_plane", &written));
        }
        read
    };
    if let Some(probes) = probes {
        read.push_str(&health::exposition("edgerush_control_plane", probes));
    }
    if let Some(hooks) = hooks {
        read.push_str(&webhook::exposition("edgerush_control_plane", hooks));
    }
    read
}

/// What the control plane serves, besides writing status.
struct Listeners {
    /// The config stream, if it is served.
    stream: Option<Serving>,
    /// The admission webhook, if it is served.
    webhook: Option<Hooking>,
    /// The control plane's own metrics, if they are served.
    metrics: Option<std::net::TcpListener>,
    /// Its readiness, if its probe is answered.
    health: Option<std::net::TcpListener>,
    /// The replicas' snapshots, if they share them.
    peers: Option<std::net::TcpListener>,
}

/// Runs the control plane through `api` until `stop` is done, serving what `listeners`
/// holds too, each line of what it says given to `say`.
async fn control_until(
    api: ApiServer,
    options: Options,
    source: Source,
    listeners: Listeners,
    elector: Option<Elector>,
    stop: impl Future<Output = io::Result<()>>,
    say: impl Fn(&str) + 'static,
) -> io::Result<()> {
    let say: Rc<dyn Fn(&str)> = Rc::new(say);
    let write_config = options.write_config;
    let mut electing = Vec::new();
    // The election, told to stop once nothing this replica writes as the leader still runs.
    let mut elected_by = None;
    // What each data plane this replica serves runs, as it says it (04 §6).
    let runs: Rc<RefCell<Runs>> = Rc::default();
    let (pods, running) = watch::channel(Pods::new());
    let mut reports = None;
    // Whom the Lease names its holder, where the replicas share a snapshot: the leader a
    // follower follows (04 §2).
    let mut holder = None;
    // Where the replicas share a snapshot: whether this one leads, and whether it is elected.
    let mut taking = None;
    let leading = match (options.leader, elector) {
        (Some((namespace, name)), Some(elector)) => {
            let (leads, leading) = watch::channel(false);
            let lease = format!("Lease {namespace}/{name}");
            // Every replica reports what its data planes run, for the leader to merge.
            let reporter = Reporter {
                namespace: namespace.clone(),
                lease: name.clone(),
                pod: elector.pod.name.clone(),
                uid: elector.pod.uid.clone(),
            };
            reports = Some(Reports {
                namespace: namespace.clone(),
                lease: name.clone(),
                own: reporter.name(),
            });
            let (reporting, telling) = (elector.reports, Rc::clone(&say));
            let (running, failed) = (running.clone(), format!("report {}", reporter.name()));
            electing.push(tokio::task::spawn_local(async move {
                reporter
                    .publish(&reporting, running, |error| {
                        telling(&format!("{failed} cannot be written: {error}"));
                    })
                    .await;
            }));
            let telling = Rc::clone(&say);
            let failed = lease.clone();
            let (holding, held) = watch::channel(None);
            let sharing = options.peers.is_some();
            // Where the replicas share a snapshot, one elected leads only once it has taken
            // the newest there is (04 §2): until then, the election's word is its own.
            let elected_out = if sharing {
                holder = Some(held);
                let (elected_out, elected) = watch::channel(false);
                taking = Some((leads, elected, elector.pod.name.clone()));
                elected_out
            } else {
                leads
            };
            let (stopping, stopped) = oneshot::channel::<()>();
            let election = tokio::task::spawn_local(async move {
                elect(
                    elector.api,
                    &namespace,
                    &name,
                    &elector.identity,
                    elector.timing,
                    &elected_out,
                    sharing.then_some(&holding),
                    |error| telling(&format!("{failed}: {error}")),
                    async {
                        let _ = stopped.await;
                    },
                )
                .await;
            });
            elected_by = Some((stopping, election));
            let (mut told, telling) = (leading.clone(), Rc::clone(&say));
            electing.push(tokio::task::spawn_local(async move {
                while told.changed().await.is_ok() {
                    let leads = *told.borrow_and_update();
                    telling(&if leads {
                        format!("leading, by {lease}")
                    } else {
                        "no longer leading".to_owned()
                    });
                }
            }));
            Some(leading)
        }
        _ => None,
    };
    let scope = options.scope;
    let mut tasks = Vec::new();
    // The connections each of the stream's and the replicas' listeners let go of for their
    // writes (#868) and the streams each ended for the room of the bytes it held (#858),
    // said as the process says its other events, on its own thread, where `say` lives: each
    // is told at once the first time, then at most once a minute.
    let (stalled, mut stalling) = mpsc::unbounded_channel::<String>();
    let stalls_of = |listener: &'static str| {
        let stalled = stalled.clone();
        Stalls::new(stalls::WITHIN, move |told| {
            let _gone = stalled.send(format!("{listener}: {told}"));
        })
    };
    // Each listener's handshakes (#832), the streams it refused, the connections it holds
    // and the bytes its streams hold of messages not yet whole (#858), shown with the
    // metrics where each listens.
    let counts_of = |listener: &'static str| {
        let stalled = stalled.clone();
        ListenerCounts::telling(move |told| {
            let _gone = stalled.send(format!("{listener}: {told}"));
        })
    };
    let stream_counts = counts_of("the stream's listener");
    let peers_counts = counts_of("the replicas' listener");
    let stream_stalls = stalls_of("the stream's listener");
    let peers_stalls = stalls_of("the replicas' listener");
    drop(stalled);
    let telling = Rc::clone(&say);
    tasks.push(tokio::task::spawn_local(async move {
        while let Some(line) = stalling.recv().await {
            telling(&line);
        }
    }));
    // The readiness probe's connections, shown with them where it is answered (#844), and
    // the webhook's where it is served (#846).
    let probes = health::Connections::new();
    let hooks = webhook::Connections::new();
    let read_as_asked = {
        let (stream, peers, probes, hooks) = (
            (stream_counts.clone(), Arc::clone(&stream_stalls)),
            (peers_counts.clone(), Arc::clone(&peers_stalls)),
            Arc::clone(&probes),
            Arc::clone(&hooks),
        );
        let (streaming, sharing, probed, hooked) = (
            listeners.stream.is_some(),
            listeners.peers.is_some(),
            listeners.health.is_some(),
            listeners.webhook.is_some(),
        );
        move || {
            read_as_asked(
                streaming.then_some((&stream.0, &*stream.1)),
                sharing.then_some((&peers.0, &*peers.1)),
                probed.then_some(&*probes),
                hooked.then_some(&*hooks),
            )
        }
    };
    // The data planes' settings, as they are or as their DataPlanes say them. Held for as
    // long as the control plane runs, as nothing more is said of fixed ones.
    let (settings, planes) = watch::channel(Planes::new());
    // The most connections the stream holds follows the data planes it serves (#858): from
    // its first turn, which comes once the settings below are in place.
    tasks.push(tokio::task::spawn_local(follow_most(
        Arc::clone(&stream_counts.connections),
        planes.clone(),
        |planes: &Planes| stream_most(replicas_of(planes)),
    )));
    // What the configs of DataPlanes that share counts need of the certificates' Secrets and
    // of their ControlPlane (05 §2), as the issuing follows them: only where this replica
    // signs certificates, and so has its DataPlanes' to give.
    let (sharing, shared) = watch::channel(Arc::new(issuing::Sharing::default()));
    let signs = matches!(
        listeners.stream.as_ref().map(|stream| &stream.credentials),
        Some(Credentialing::Signed { .. })
    );
    let shared = signs.then_some(shared);
    // A ControlPlane's classes, by which the Ingresses no DataPlane may still serve lose
    // their address (04 §6); the development harness has none.
    // The replicas' snapshot, where they share one (04 §2): the leader takes its records
    // into it, a follower the leader's; and the settings a record's DataPlane is served with.
    let snapshot = options
        .peers
        .map(|_| watch::channel(None::<Arc<Snapshot>>).0);
    let mut settings_of: Option<Rc<SettingsOf>> = None;
    let mut peers_listener = listeners.peers;
    // What fetches an issuer's key set (04 §4), trusting the system's authorities: made
    // here, before any listener is served, as reading them takes a while.
    let fetcher = Fetcher::new(&match &source {
        Source::Fixed(plane) => plane.system_authorities.concat(),
        Source::Followed { own, .. } => own.system_authorities.concat(),
    });
    let (_fixed, classes) = match source {
        Source::Fixed(plane) => {
            // The development harness's one data plane, of no name: no Service is written
            // (05 §2).
            settings.send_replace(Planes::from([(
                String::new(),
                edgerush_controller::Settings {
                    plane,
                    service: None,
                    generated: false,
                    data_plane: None,
                },
            )]));
            (Some(settings), None)
        }
        Source::Followed {
            api,
            namespace_name,
            own,
        } => {
            let (keeping, kept) = watch::channel(None);
            let classes = Classes {
                control_plane: own.control_plane.clone(),
                namespace: namespace_name,
                kept,
            };
            let (made, sharing_now) = (own.clone(), shared.clone());
            settings_of = Some(Rc::new(move |data_plane: &DataPlane| {
                let own = data_plane::Own {
                    sharing: sharing_now
                        .as_ref()
                        .map(|sharing| Arc::clone(&sharing.borrow())),
                    ..made.clone()
                };
                data_plane::settings(data_plane, &own).ok()
            }));
            let telling = Rc::clone(&say);
            tasks.push(tokio::task::spawn_local(follow_data_planes(
                api,
                scope.clone(),
                own,
                settings,
                keeping,
                snapshot.as_ref().map(watch::Sender::subscribe),
                shared,
                move |line| telling(line),
            )));
            (None, Some(classes))
        }
    };
    // The dates of the certificates handed out (04 §2, 08 §1): every replica keeps them
    // for its gauge, and the leader says those out of date.
    let expiry = Rc::new(RefCell::new(Expiry::new()));
    // The RateLimitPolicies each data plane leaves out, of every replica's translations
    // (04 §6): served beside the certificates'.
    let unimplementable = RefCell::new(Unimplementable::new());
    // The Services each data plane serves unprotected, their protection annotations not
    // read (25 §2): served beside them.
    let unprotected = RefCell::new(Unprotected::new());
    // The Events the leader writes (04 §6, 08 §1), by outcome.
    let events_written = RefCell::new(EventsWritten::new());
    // The key sets fetched (04 §4, 08 §1): the leader's fetches, and every replica's keys.
    let key_metrics = RefCell::new(KeyMetrics::new());
    let exposed_text = |expiry: &Expiry,
                        unimplementable: &Unimplementable,
                        unprotected: &Unprotected,
                        events_written: &EventsWritten,
                        key_metrics: &KeyMetrics| {
        Bytes::from(
            expiry.exposition()
                + &unimplementable.exposition()
                + &unprotected.exposition()
                + &events_written.exposition()
                + &key_metrics.exposition(),
        )
    };
    let (exposed, exposition) = watch::channel(exposed_text(
        &expiry.borrow(),
        &unimplementable.borrow(),
        &unprotected.borrow(),
        &events_written.borrow(),
        &key_metrics.borrow(),
    ));
    // Whether this replica is ready, for its readiness probe: once the stream serves, with
    // its first certificate, and knows the gateway's own pods, or at once where it serves
    // none.
    let (readies, ready) = watch::channel(false);
    // Whether the stream serves, which readiness waits on.
    let (streams, streaming) = watch::channel(false);
    let mut probed = None;
    // The replicas' listener, where they share a snapshot.
    let mut shared = None;
    if let Some(listener) = listeners.health {
        listener.set_nonblocking(true)?;
        let listener = tokio::net::TcpListener::from_std(listener)?;
        let (stopping, stopped) = oneshot::channel::<()>();
        probed = Some((
            stopping,
            tokio::spawn(health::serve(
                listener,
                ready,
                health::DEADLINE,
                probes,
                async move {
                    let _ = stopped.await;
                },
            )),
        ));
    }
    let mut measured = None;
    if let Some(listener) = listeners.metrics {
        listener.set_nonblocking(true)?;
        let listener = tokio::net::TcpListener::from_std(listener)?;
        let (stopping, stopped) = oneshot::channel::<()>();
        measured = Some((
            stopping,
            tokio::spawn(metrics::serve(
                listener,
                exposition,
                read_as_asked,
                metrics::DEADLINE,
                async move {
                    let _ = stopped.await;
                },
            )),
        ));
    }
    if let Some(mut told) = leading.clone() {
        let (held, telling) = (Rc::clone(&expiry), Rc::clone(&say));
        tasks.push(tokio::task::spawn_local(async move {
            while told.changed().await.is_ok() {
                if *told.borrow_and_update() {
                    for line in held.borrow().led(unix_now()) {
                        telling(&line);
                    }
                }
            }
        }));
    }
    let leads = leading.clone();
    let mut served = None;
    // The addresses of the gateway's own pods, where the stream serves: never an issuer's.
    let mut gateway_addresses = None;
    let offering = match listeners.stream {
        Some(serving) => {
            // It starts as the settings are now: the stream judges data planes on other
            // threads from the moment it starts, which may be before the task that follows
            // them has run.
            let listing = classes.as_ref().map(|classes| classes.kept.clone());
            let (offers, offered) =
                watch::channel(whom_once_listed(&planes.borrow(), listing.as_ref()));
            tasks.push(tokio::task::spawn_local(follow_served(
                planes.clone(),
                listing.clone(),
                offers.clone(),
                Rc::clone(&runs),
                pods.clone(),
            )));
            // Not known until the gateway's own pods are listed, where they are followed, and
            // the stream sends nothing meanwhile (03 §6); known to be none where they are not.
            let known = serving.own.is_none().then(|| Arc::from([]));
            let (gateway, addresses) = watch::channel::<Option<Arc<[IpAddr]>>>(known);
            gateway_addresses = Some(addresses.clone());
            let (replicas_out, replicas) = watch::channel::<Option<Arc<[Replica]>>>(None);
            // The most connections the replicas' listener holds follows the replicas found,
            // its own Service's pods (#858).
            tasks.push(tokio::task::spawn_local(follow_most(
                Arc::clone(&peers_counts.connections),
                replicas.clone(),
                |found: &Option<Arc<[Replica]>>| {
                    caps::fleet(found.as_ref().map_or(0, |found| found.len()))
                },
            )));
            if let Some(own) = serving.own {
                let telling = Rc::clone(&say);
                tasks.push(tokio::task::spawn_local(follow_own_pods(
                    own.api,
                    own.namespace,
                    own.control_plane,
                    planes.clone(),
                    // The first addresses wait for the namespaces of the data planes served
                    // once whom it serves is known.
                    listing,
                    gateway,
                    snapshot.is_some().then_some(replicas_out),
                    move |line| telling(line),
                )));
            }
            let (stopping, stopped) = oneshot::channel::<()>();
            serving.listener.set_nonblocking(true)?;
            let listener = tokio::net::TcpListener::from_std(serving.listener)?;
            // Heard on the server's own tasks, and said here, where `say` lives: as many
            // wait as the stream gives room, its streams reading no further past it (#858).
            let (hear, mut hearing) = mpsc::channel(edgerush_control_service::HEARD);
            let until = async move {
                let _ = stopped.await;
            };
            match serving.credentials {
                Credentialing::Files {
                    files,
                    credentials,
                    reread: every,
                } => {
                    let tls = watch::Sender::new(Arc::new(
                        acceptor(&credentials).map_err(io::Error::other)?,
                    ));
                    streams.send_replace(true);
                    served = Some((
                        stopping,
                        tokio::spawn(serve(
                            listener,
                            tls.subscribe(),
                            stream_counts,
                            stream_stalls,
                            offered,
                            addresses,
                            hear,
                            until,
                        )),
                    ));
                    let telling = Rc::clone(&say);
                    tasks.push(tokio::task::spawn_local(reread(
                        files,
                        credentials,
                        every,
                        move |changed| telling(&replaced(changed, &tls)),
                    )));
                }
                Credentialing::Signed { api, issuer, own } => {
                    // Its own certificate, as the issuer signs it: the stream is served from
                    // the first on, each after it taking the next connection (05 §2).
                    let mut signed = own.subscribe();
                    // The replicas' snapshots, served with that certificate too, and the
                    // leader's followed (04 §2).
                    if let (Some(snapshot), Some(listener), Some(holder)) =
                        (&snapshot, peers_listener.take(), holder.take())
                    {
                        let leaf = issuer.own_leaf();
                        let peers = peers::Peers {
                            id: leaf.spiffe_id.clone(),
                            name: leaf.dns.first().cloned().unwrap_or_default(),
                            port: listener.local_addr()?.port(),
                        };
                        // One that cannot follow the leader at all starts clean in time.
                        tasks.push(tokio::task::spawn_local(peers::clean_after(
                            peers::CLEAN_AFTER,
                            snapshot.clone(),
                            Rc::clone(&say),
                        )));
                        let (credentialing, credentials) = watch::channel(None);
                        tasks.push(tokio::task::spawn_local(peers::credentials(
                            own.subscribe(),
                            credentialing,
                        )));
                        listener.set_nonblocking(true)?;
                        let listener = tokio::net::TcpListener::from_std(listener)?;
                        let (stopping, stopped) = oneshot::channel::<()>();
                        shared = Some((
                            stopping,
                            tokio::task::spawn_local(peers::serve_snapshot(
                                listener,
                                peers_counts.clone(),
                                Arc::clone(&peers_stalls),
                                credentials.clone(),
                                peers.id.clone(),
                                snapshot.subscribe(),
                                Rc::clone(&say),
                                async move {
                                    let _ = stopped.await;
                                },
                            )),
                        ));
                        if let Some((leads, elected, pod)) = taking.take() {
                            tasks.push(tokio::task::spawn_local(peers::take_over(
                                peers.clone(),
                                pod,
                                peers::GATHER,
                                elected.clone(),
                                replicas.clone(),
                                credentials.clone(),
                                snapshot.clone(),
                                leads,
                                Rc::clone(&say),
                            )));
                            // Followed until elected, not until it leads: one elected asks
                            // the others itself.
                            tasks.push(tokio::task::spawn_local(peers::follow_leader(
                                peers,
                                elected,
                                holder,
                                replicas.clone(),
                                credentials,
                                snapshot.clone(),
                                Rc::clone(&say),
                            )));
                        }
                    }
                    // Its rate-limiting service's cluster formed by the leader, dialled with
                    // the same certificate (06 §4), on a client of its own, so that its follows
                    // wait behind no other.
                    match ApiServer::in_cluster() {
                        Ok(client) => {
                            let telling = Rc::clone(&say);
                            tasks.push(tokio::task::spawn_local(forming::form_signed(
                                client,
                                issuer.clone(),
                                own.subscribe(),
                                leading.clone(),
                                move |line| telling(line),
                            )));
                        }
                        Err(error) => say(&format!(
                            "the rate-limiting service's cluster cannot be formed: {error}"
                        )),
                    }
                    let telling = Rc::clone(&say);
                    tasks.push(tokio::task::spawn_local(issuing::issue(
                        *api,
                        issuer,
                        leading.clone(),
                        own,
                        sharing.clone(),
                        move |line| telling(line),
                    )));
                    let telling = Rc::clone(&say);
                    served = Some((
                        stopping,
                        tokio::task::spawn_local(async move {
                            let (counts, stalls) = (stream_counts, stream_stalls);
                            // The first it can serve with: one it cannot is said, and the
                            // next waited for.
                            let tls = loop {
                                let Some(first) = next_signed(&mut signed).await else {
                                    return Ok(None);
                                };
                                match acceptor(&first) {
                                    Ok(first) => break watch::Sender::new(Arc::new(first)),
                                    Err(error) => telling(&format!(
                                        "the stream's certificate cannot be used: {error}"
                                    )),
                                }
                            };
                            streams.send_replace(true);
                            let accepting = tls.subscribe();
                            tokio::task::spawn_local(async move {
                                while let Some(next) = next_signed(&mut signed).await {
                                    match acceptor(&next) {
                                        Ok(next) => {
                                            tls.send_replace(Arc::new(next));
                                            telling("the stream's certificate replaced");
                                        }
                                        Err(error) => telling(&format!(
                                            "the stream's certificate cannot be used: {error}"
                                        )),
                                    }
                                }
                            });
                            serve(
                                listener, accepting, counts, stalls, offered, addresses, hear,
                                until,
                            )
                            .await
                        }),
                    ));
                }
            }
            let (telling, taking, telling_pods) = (Rc::clone(&say), Rc::clone(&runs), pods.clone());
            tasks.push(tokio::task::spawn_local(async move {
                while let Some((peer, said)) = hearing.recv().await {
                    telling(&told_of(peer, &said));
                    if let Some(ran) = ran(peer, &said) {
                        let mut runs = taking.borrow_mut();
                        ran.into(&mut runs);
                        said_runs(&telling_pods, &runs);
                    }
                }
            }));
            Some(Offering {
                versions: RefCell::new(serving.versions),
                served: offers,
                runs: Rc::clone(&runs),
                pods: pods.clone(),
            })
        }
        None => {
            streams.send_replace(true);
            None
        }
    };
    tasks.push(tokio::task::spawn_local(readiness(
        streaming,
        offering
            .as_ref()
            .map(|offering| offering.served.subscribe()),
        snapshot.as_ref().map(watch::Sender::subscribe),
        gateway_addresses.clone(),
        readies,
    )));
    // The webhook, on a thread of its own: what it says is said here, where `say` lives.
    let mut hooked = None;
    if let Some(hooking) = listeners.webhook {
        let (said, mut hearing) = mpsc::unbounded_channel();
        let (stopping, stopped) = oneshot::channel::<()>();
        let (ending, ended) = oneshot::channel::<()>();
        hooked = Some((stopping, ended));
        hook(hooking, hooks, planes.clone(), said, stopped, ending)?;
        let telling = Rc::clone(&say);
        tasks.push(tokio::task::spawn_local(async move {
            while let Some(line) = hearing.recv().await {
                telling(&line);
            }
        }));
    }
    // The key sets AuthPolicies' issuers are fetched from (04 §4), by the leader: over
    // https, trusting the system's authorities, never from an address the gateway never
    // sends to, the gateway's own pods' among them, nor before those are known (03 §6).
    let fetching = match fetcher {
        Ok(fetcher) => {
            let api_server = std::env::var("KUBERNETES_SERVICE_HOST")
                .ok()
                .and_then(|host| host.parse().ok());
            let gateway = gateway_addresses.clone();
            Some(Fetching {
                fetcher,
                gateway,
                refusal: Box::new(move |address| {
                    let denied = edgerush_proxy::egress::Denied {
                        own: Vec::new(),
                        api_server,
                        gateway: gateway_addresses
                            .as_ref()
                            .and_then(|gateway| gateway.borrow().as_deref().map(<[_]>::to_vec))
                            .unwrap_or_default(),
                    };
                    denied.refusal(address)
                }),
                clock: unix_now,
            })
        }
        Err(error) => {
            say(&format!("no issuer's key set is fetched: {error}"));
            None
        }
    };
    let telling = Rc::clone(&say);
    tasks.push(tokio::task::spawn_local(async move {
        control(
            api,
            &scope,
            planes,
            classes,
            Debounce::default(),
            leading,
            Acks {
                own: running,
                reports,
            },
            snapshot
                .clone()
                .zip(settings_of)
                .map(|(snapshot, settings)| Snapshots { snapshot, settings }),
            fetching,
            pod_name(),
            move |said| {
                // The key sets held, for the gauge alone; a fetch, counted and said.
                if let Said::KeysHeld(held) = &said {
                    key_metrics.borrow_mut().held(held);
                    exposed.send_replace(exposed_text(
                        &expiry.borrow(),
                        &unimplementable.borrow(),
                        &unprotected.borrow(),
                        &events_written.borrow(),
                        &key_metrics.borrow(),
                    ));
                    return;
                }
                if let Said::KeysFetched { outcome, .. } = &said {
                    key_metrics.borrow_mut().fetch(outcome.map(|_| ()));
                    exposed.send_replace(exposed_text(
                        &expiry.borrow(),
                        &unimplementable.borrow(),
                        &unprotected.borrow(),
                        &events_written.borrow(),
                        &key_metrics.borrow(),
                    ));
                }
                // An Event written, or not, is counted; one refused for want of the rights
                // is said once, as that starts, not at every try.
                if let Said::Event { forbidden, .. } = &said {
                    events_written.borrow_mut().take(&said);
                    exposed.send_replace(exposed_text(
                        &expiry.borrow(),
                        &unimplementable.borrow(),
                        &unprotected.borrow(),
                        &events_written.borrow(),
                        &key_metrics.borrow(),
                    ));
                    if *forbidden {
                        return;
                    }
                }
                let mut text = told(&said, write_config.as_deref());
                let offered = match (&said, &offering) {
                    (
                        Said::Translated {
                            translation, id, ..
                        },
                        Some(offering),
                    ) => Some(offering.offer(translation, *id)),
                    // The leader's: of no generation this replica knows its Gateway's to be.
                    (Said::Kept { config, id, .. }, Some(offering)) => {
                        Some(offering.offer_config(config, None, *id))
                    }
                    _ => None,
                };
                // Writing to a `String` cannot fail.
                let _ = match offered {
                    Some(Ok(version)) => write!(text, "\noffered as config {version}"),
                    Some(Err(error)) => write!(text, "\nnot offered: {error}"),
                    None => Ok(()),
                };
                telling(&text);
                // The certificates handed on, the leader's kept among them, for the gauge.
                let handed = match &said {
                    Said::Translated {
                        translation,
                        data_plane,
                        ..
                    } => {
                        unimplementable.borrow_mut().take(data_plane, translation);
                        unprotected.borrow_mut().take(data_plane, translation);
                        Some(&translation.config)
                    }
                    Said::Kept { config, .. } => Some(*config),
                    _ => None,
                };
                if let Some(config) = handed {
                    // Without an election, this replica is the only one, and leads.
                    let leading = leads.as_ref().is_none_or(|leads| *leads.borrow());
                    let out_of_date =
                        expiry
                            .borrow_mut()
                            .take(&config.certificates, unix_now(), leading);
                    exposed.send_replace(exposed_text(
                        &expiry.borrow(),
                        &unimplementable.borrow(),
                        &unprotected.borrow(),
                        &events_written.borrow(),
                        &key_metrics.borrow(),
                    ));
                    for line in out_of_date {
                        telling(&line);
                    }
                }
            },
        )
        .await;
    }));
    let stopped = stop.await;
    let (served, shared) = stop_both(served, shared).await;
    match served {
        Some(Ok(Some(left))) => say(&format!("the stream {left}")),
        Some(Err(error)) => say(&format!("error: {error}")),
        Some(Ok(None)) | None => {}
    }
    if let Some(Err(error)) = shared {
        say(&format!("error: {error}"));
    }
    if let Some((stopping, server)) = measured {
        let _ = stopping.send(());
        let _ended = server.await;
    }
    if let Some((stopping, server)) = probed {
        let _ = stopping.send(());
        let _ended = server.await;
    }
    if let Some((stopping, ended)) = hooked {
        let _ = stopping.send(());
        let _ended = ended.await;
    }
    // Whatever writes as the leader ends before the Lease is given up, as another may lead
    // from then on (02 §3).
    for task in &tasks {
        task.abort();
    }
    for task in tasks {
        let _aborted = task.await;
    }
    if let Some((stopping, election)) = elected_by {
        let _ = stopping.send(());
        let _ended = election.await;
    }
    for task in electing {
        task.abort();
    }
    stopped
}

/// A server told to stop by what it is given, and what it ends with.
type Stopped<T> = (oneshot::Sender<()>, tokio::task::JoinHandle<T>);

/// Stops two servers together: both are told before either is waited for, so that two that
/// each give their connections a time to end (`edgerush_control_service::stopping`) take
/// that time once between them, not one after the other (#857). What each ended with, if it
/// was served and its task ended as a task does.
async fn stop_both<A, B>(
    first: Option<Stopped<A>>,
    second: Option<Stopped<B>>,
) -> (Option<A>, Option<B>) {
    fn told<T>(server: Option<Stopped<T>>) -> Option<tokio::task::JoinHandle<T>> {
        server.map(|(stopping, server)| {
            let _ended = stopping.send(());
            server
        })
    }
    let (first, second) = (told(first), told(second));
    let first = match first {
        Some(server) => server.await.ok(),
        None => None,
    };
    let second = match second {
        Some(server) => server.await.ok(),
        None => None,
    };
    (first, second)
}

/// Publishes on `readies` whether this replica is ready, as each part changes: once the
/// stream serves, as `streaming` says, once whom it serves is known, as `served` says,
/// and, where the replicas share a snapshot, once this one holds one in `holding` (04 §2),
/// the leader its own, taken as it translates, a follower the leader's; and, where the
/// stream serves, once the gateway's own pods are known, as `gateway` says, which it sends
/// nothing before (03 §6), never if whoever says them is gone first. Once the stream is
/// done saying, the last it said stands.
async fn readiness(
    mut streaming: watch::Receiver<bool>,
    mut served: Option<watch::Receiver<Served>>,
    mut holding: Option<watch::Receiver<Option<Arc<Snapshot>>>>,
    mut gateway: Option<watch::Receiver<Option<Arc<[IpAddr]>>>>,
    readies: watch::Sender<bool>,
) {
    let mut open = true;
    // Once known, it stays known: no offer after it need be looked at.
    let mut known = served.is_none();
    // Likewise the gateway's own pods: the stream sends what it has from then on.
    let mut listed = gateway.is_none();
    loop {
        if let Some(now) = &mut served
            && !matches!(*now.borrow_and_update(), Served::Unknown)
        {
            known = true;
            served = None;
        }
        if let Some(now) = &mut gateway
            && now.borrow_and_update().is_some()
        {
            listed = true;
            gateway = None;
        }
        let holds = holding
            .as_mut()
            .is_none_or(|holding| holding.borrow_and_update().is_some());
        let now = *streaming.borrow_and_update() && known && holds && listed;
        readies.send_if_modified(|ready| std::mem::replace(ready, now) != now);
        let knowing = async {
            match served.as_mut() {
                Some(served) => served.changed().await.is_ok(),
                None => std::future::pending().await,
            }
        };
        let held = async {
            match holding.as_mut() {
                Some(holding) => holding.changed().await.is_ok(),
                None => std::future::pending().await,
            }
        };
        let listing = async {
            match gateway.as_mut() {
                Some(gateway) => gateway.changed().await.is_ok(),
                None => std::future::pending().await,
            }
        };
        let mut unknown_for_good = false;
        let mut unlisted_for_good = false;
        tokio::select! {
            changed = streaming.changed(), if open => open = changed.is_ok(),
            still = knowing => unknown_for_good = !still,
            still = held => if !still { return },
            still = listing => unlisted_for_good = !still,
            () = readies.closed() => return,
        }
        if unknown_for_good {
            served = None;
        }
        if unlisted_for_good {
            // The last said stands: listed if they were known by then, and never otherwise.
            listed |= gateway
                .as_ref()
                .is_some_and(|gateway| gateway.borrow().is_some());
            gateway = None;
        }
    }
}

/// The latest offer, as data planes are sent it.
struct Offering {
    versions: RefCell<Versions>,
    /// Whom the stream serves, and what it offers them.
    served: watch::Sender<Served>,
    /// What each data plane runs, each version offered among it.
    runs: Rc<RefCell<Runs>>,
    pods: watch::Sender<Pods>,
}

impl Offering {
    /// Offers `translation`'s config to the data plane whose certificate carries `id`, or to
    /// any the stream serves where it is none, built on what it was offered last: its
    /// version, said as offered. Every other data plane's offer is left as it was.
    fn offer(&self, translation: &Translation, id: Option<&str>) -> Result<String, OfferError> {
        let generation = translation.gateway_status.as_ref().map(|s| s.generation);
        self.offer_config(&translation.config, generation, id)
    }

    /// Offers `config` as [`Self::offer`] does a translation's: of its Gateway's
    /// `generation`, where it serves one whose generation it is known to be of.
    fn offer_config(
        &self,
        config: &Config,
        generation: Option<i64>,
        id: Option<&str>,
    ) -> Result<String, OfferError> {
        // Never a data plane no longer served: a config is said only for those `control`
        // serves now.
        let mut served = self.served.borrow().clone();
        let last = served.offer_to(id).ok().flatten().cloned();
        let offer = Offer::new(config, last.as_deref(), &mut self.versions.borrow_mut())?;
        let version = offer.version().to_owned();
        let mut runs = self.runs.borrow_mut();
        runs.offered(id, &version, generation);
        said_runs(&self.pods, &runs);
        served.offered(id, Arc::new(offer));
        self.served.send_replace(served);
        Ok(version)
    }
}

/// Whom the stream serves of `planes`: each data plane whose certificate carries the ID
/// its settings state, any the stream's authorities vouch for where a settings file states
/// none, and none without settings (05 §3).
fn whom(planes: &Planes) -> Served {
    Served::of(planes.values().map(|settings| settings.plane.id.as_deref()))
}

/// Says whether the DataPlanes the settings are made of have been listed: [`Classes`]'s
/// `kept`, none until they are.
type Listing = watch::Receiver<Option<BTreeSet<String>>>;

/// Whom the stream serves of `planes`, as [`whom`] has it, once it is known: not while
/// `listing` says the DataPlanes they are made of are yet to be listed, as `planes` say
/// nothing of them then; fixed settings, of no `listing`, are known from the start.
fn whom_once_listed(planes: &Planes, listing: Option<&Listing>) -> Served {
    match listing {
        Some(listing) if listing.borrow().is_none() => Served::Unknown,
        _ => whom(planes),
    }
}

/// Follows whom the stream serves into `served` as the settings `told` change, once known
/// ([`whom_once_listed`]), so that a data plane is let in or refused as its DataPlane is
/// served or not, before anything is translated for it; what was offered to one no longer
/// served is forgotten with it, of `runs` too, as `pods` say. Runs until the settings are
/// no longer said. For a `LocalSet`.
async fn follow_served(
    mut told: watch::Receiver<Planes>,
    mut listing: Option<Listing>,
    served: watch::Sender<Served>,
    runs: Rc<RefCell<Runs>>,
    pods: watch::Sender<Pods>,
) {
    loop {
        let next = {
            let now = told.borrow_and_update();
            let mut runs = runs.borrow_mut();
            runs.serving(now.values().map(|settings| settings.plane.id.as_deref()));
            said_runs(&pods, &runs);
            let next = whom_once_listed(&now, listing.as_ref());
            if !matches!(next, Served::Unknown) {
                // Listed once is listed for good.
                listing = None;
            }
            next
        };
        served.send_if_modified(|served| served.serve(next));
        let listed = async {
            match listing.as_mut() {
                Some(listing) => listing.changed().await.is_ok(),
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            changed = told.changed() => if changed.is_err() { return },
            still = listed => if !still { return },
        }
    }
}

/// What a data plane said of the config it holds or runs.
enum Ran {
    /// It runs this, serves none of it of these listeners (each with why), and refused
    /// that, if it did.
    Runs {
        pod: IpAddr,
        running: Option<String>,
        refused: Option<(String, String)>,
        unserved: BTreeMap<String, String>,
    },
    /// Its stream ended.
    Closed(IpAddr),
}

impl Ran {
    /// Takes it into `runs`.
    fn into(self, runs: &mut Runs) {
        match self {
            Self::Runs {
                pod,
                running,
                refused,
                unserved,
            } => runs.reported(
                pod,
                running.as_deref(),
                refused
                    .as_ref()
                    .map(|(version, why)| (version.as_str(), why.as_str())),
                unserved,
            ),
            Self::Closed(pod) => runs.closed(pod),
        }
    }
}

/// What `heard` of the data plane at `peer` says of the config it runs, if anything.
fn ran(peer: SocketAddr, heard: &Heard) -> Option<Ran> {
    let pod = peer.ip();
    match heard {
        Heard::Refused(_) | Heard::Second(_) => None,
        // What it serves of the config it holds comes in a report after.
        Heard::Opened { held, .. } => Some(Ran::Runs {
            pod,
            running: held.config.clone(),
            refused: None,
            unserved: BTreeMap::new(),
        }),
        Heard::Reported(report) => Some(Ran::Runs {
            pod,
            running: report.running.config.clone(),
            refused: report
                .refused
                .as_ref()
                .map(|refused| (refused.config.clone(), refused.why.clone())),
            unserved: report
                .listening
                .unserved
                .iter()
                .map(|unserved| (unserved.listener.clone(), unserved.why.clone()))
                .collect(),
        }),
        Heard::Closed(_) => Some(Ran::Closed(pod)),
    }
}

/// Hands on what each data plane runs, as `runs` has it, where it changed.
fn said_runs(pods: &watch::Sender<Pods>, runs: &Runs) {
    let now = runs.pods();
    pods.send_if_modified(|said| {
        let changed = *said != now;
        *said = now.clone();
        changed
    });
}

/// Serves the webhook `hooking` holds on a thread and runtime of its own (04 §3), so that a
/// flood of reviews, which anyone in the cluster can send, costs only its answers: the
/// IngressClasses followed on its own client, each review judged for the data plane the
/// settings `planes` holds as it comes describe, and its certificate files read again, or
/// each certificate the issuer signs taken, nothing answered until the first. Its
/// connections are counted in `connections`. What it says goes to `said`, a line each, the
/// connections it gives up among it; it stops once `stop` is done, or dropped, and tells
/// `ended` as it ends.
///
/// # Errors
///
/// If its certificate files cannot be used, its listener cannot be made, or the thread or
/// its runtime cannot be started.
fn hook(
    hooking: Hooking,
    connections: Arc<webhook::Connections>,
    planes: watch::Receiver<Planes>,
    said: mpsc::UnboundedSender<String>,
    mut stop: oneshot::Receiver<()>,
    ended: oneshot::Sender<()>,
) -> io::Result<()> {
    let from_files = match &hooking.certifying {
        Certifying::Files { certificate, .. } => {
            Some(webhook_acceptor(certificate).map_err(io::Error::other)?)
        }
        Certifying::Signed(_) => None,
    };
    hooking.listener.set_nonblocking(true)?;
    let runtime = Builder::new_current_thread().enable_all().build()?;
    std::thread::Builder::new()
        .name("webhook".to_owned())
        .spawn(move || {
            let serving = async move {
                let (listed, classes) = watch::channel(Arc::new(Listed::<IngressClass>::default()));
                let failed = said.clone();
                let api = Rc::new(hooking.api);
                let following = tokio::task::spawn_local({
                    let api = Rc::clone(&api);
                    async move {
                        follow(&api, &Scope::Cluster, Retry::default(), listed, |failure| {
                            let _gone = failed.send(format!(
                                "ingressclasses in the cluster, for the webhook: {failure}"
                            ));
                        })
                        .await;
                    }
                });
                // What the platform allows of the key sets AuthPolicies' issuers are fetched
                // from (05 §4), which an AuthPolicy is judged by.
                let (listed, defaults) =
                    watch::channel(Arc::new(Listed::<PlatformDefaults>::default()));
                let failed = said.clone();
                let following_defaults = tokio::task::spawn_local(async move {
                    follow(&api, &Scope::Cluster, Retry::default(), listed, |failure| {
                        let _gone = failed.send(format!(
                            "platformdefaults in the cluster, for the webhook: {failure}"
                        ));
                    })
                    .await;
                });
                let replacing = said.clone();
                let (accepting, rereading) = match (hooking.certifying, from_files) {
                    (
                        Certifying::Files {
                            files,
                            certificate,
                            reread: every,
                        },
                        Some(acceptor),
                    ) => {
                        let tls = watch::Sender::new(Arc::new(acceptor));
                        let accepting = tls.subscribe();
                        let rereading = tokio::task::spawn_local(reread(
                            files,
                            certificate,
                            every,
                            move |changed| {
                                let _gone = replacing.send(webhook_replaced(changed, &tls));
                            },
                        ));
                        (accepting, rereading)
                    }
                    (Certifying::Signed(mut signed), _) => {
                        // Nothing taken from the listener until the first it can serve with:
                        // the API server, unanswered, admits as for an outage.
                        let first = tokio::select! {
                            first = first_signed(&mut signed, &replacing) => first,
                            _ = &mut stop => None,
                        };
                        let Some(first) = first else {
                            following.abort();
                            following_defaults.abort();
                            return;
                        };
                        let tls = watch::Sender::new(Arc::new(first));
                        let accepting = tls.subscribe();
                        let rereading = tokio::task::spawn_local(async move {
                            while let Some(next) = next_written(&mut signed).await {
                                let _gone = replacing.send(webhook_signed(&next, &tls));
                            }
                        });
                        (accepting, rereading)
                    }
                    (Certifying::Files { .. }, None) => {
                        following.abort();
                        following_defaults.abort();
                        return;
                    }
                };
                match tokio::net::TcpListener::from_std(hooking.listener) {
                    Ok(listener) => {
                        let giving_up = said.clone();
                        webhook::serve(
                            listener,
                            accepting,
                            Bounds::default(),
                            connections,
                            move |given_up| {
                                let _gone = giving_up.send(given_up.to_string());
                            },
                            move |body| {
                                review(
                                    &planes.borrow(),
                                    &classes.borrow(),
                                    &defaults.borrow(),
                                    body,
                                )
                            },
                            async move {
                                let _ = stop.await;
                            },
                        )
                        .await;
                    }
                    Err(error) => {
                        let _gone = said.send(format!("error: the webhook's listener: {error}"));
                    }
                }
                following.abort();
                following_defaults.abort();
                rereading.abort();
            };
            tokio::task::LocalSet::new().block_on(&runtime, serving);
            let _ = ended.send(());
        })?;
    Ok(())
}

/// The webhook's answer to the review `body`: an Ingress of the data plane `plane`
/// describes judged alone, as `classes` say which is its, 503 until there are settings and
/// the classes are listed, as there is nothing to say which is; a RateLimitPolicy, a
/// RoutePolicy or a TrafficPolicy judged alone, which needs neither; an AuthPolicy judged
/// alone but for what the platform's PlatformDefaults, of `defaults`, allows of the key sets
/// fetched, 503 until they are listed; 400 for what is not a review.
fn review(
    planes: &Planes,
    classes: &Listed<IngressClass>,
    defaults: &Listed<PlatformDefaults>,
    body: &[u8],
) -> webhook::Answer {
    let answer = |status, body: Vec<u8>| webhook::Answer { status, body };
    let review = match admission::read(body) {
        Ok(review) => review,
        Err(error) => return answer(StatusCode::BAD_REQUEST, error.to_string().into_bytes()),
    };
    let refused = match &review.asked {
        Asked::Ingress(_) if planes.is_empty() => {
            let why = "the data plane's settings are not known yet";
            return answer(StatusCode::SERVICE_UNAVAILABLE, why.as_bytes().to_vec());
        }
        Asked::Ingress(_) if !classes.listed => {
            let why = "the IngressClasses are not listed yet";
            return answer(StatusCode::SERVICE_UNAVAILABLE, why.as_bytes().to_vec());
        }
        // Only the data plane whose class it is says anything of it.
        Asked::Ingress(ingress) => planes
            .values()
            .find_map(|settings| admission::judge(&settings.plane, &classes.objects, ingress)),
        Asked::RateLimitPolicy(policy) => admission::judge_policy(policy),
        Asked::AuthPolicy(_) if !defaults.listed => {
            let why = "the PlatformDefaults are not listed yet";
            return answer(StatusCode::SERVICE_UNAVAILABLE, why.as_bytes().to_vec());
        }
        Asked::AuthPolicy(policy) => {
            let said = defaults
                .objects
                .iter()
                .find(|defaults| defaults.metadata.name.as_deref() == Some("default"))
                .and_then(|defaults| defaults.spec.key_fetch.as_ref());
            admission::judge_auth_policy(policy, &KeyFetch::of(said))
        }
        Asked::RoutePolicy(policy) => admission::judge_route_policy(policy),
        Asked::TrafficPolicy(policy) => admission::judge_traffic_policy(policy),
        Asked::Other => None,
    };
    answer(
        StatusCode::OK,
        admission::answer(&review.uid, refused.as_deref()),
    )
}

/// The first certificate the issuer signs that the webhook can serve with, those it cannot
/// said to `said`; none once the issuer is gone.
async fn first_signed(
    signed: &mut watch::Receiver<Option<Written>>,
    said: &mpsc::UnboundedSender<String>,
) -> Option<SslAcceptor> {
    loop {
        let written = next_written(signed).await?;
        match webhook_acceptor(&own_certificate(&written)) {
            Ok(acceptor) => return Some(acceptor),
            Err(error) => {
                let _gone = said.send(format!("the webhook's certificate cannot be used: {error}"));
            }
        }
    }
}

/// The certificate and key of the control plane's own certificate `written`.
fn own_certificate(written: &Written) -> Certificate {
    Certificate {
        chain: written.certificate.clone(),
        key: written.key.clone(),
    }
}

/// What is said of the issuer signing the control plane's own certificate again: put to use
/// for the webhook's next connection, or kept from it if it cannot be used.
fn webhook_signed(written: &Written, tls: &watch::Sender<Arc<SslAcceptor>>) -> String {
    match webhook_acceptor(&own_certificate(written)) {
        Ok(replaced) => {
            tls.send_replace(Arc::new(replaced));
            "the webhook's certificate is replaced".to_owned()
        }
        Err(error) => {
            format!("the webhook's certificate cannot be used, and the last is kept: {error}")
        }
    }
}

/// What is said of the webhook's certificate files changing: the new ones put to use for
/// the next connection, or kept from it if they cannot be used.
fn webhook_replaced(
    changed: Result<&Certificate, &FilesError>,
    tls: &watch::Sender<Arc<SslAcceptor>>,
) -> String {
    let kept = "and the last is kept";
    match changed.map(webhook_acceptor) {
        Ok(Ok(replaced)) => {
            tls.send_replace(Arc::new(replaced));
            "the webhook's certificate is replaced".to_owned()
        }
        Ok(Err(error)) => format!("the webhook's certificate cannot be used, {kept}: {error}"),
        Err(error) => format!("the webhook's certificate cannot be read, {kept}: {error}"),
    }
}

/// What is said of the stream's certificate files changing: the new ones put to use for the
/// next connection, or kept from it if they cannot be used.
fn replaced(
    changed: Result<&Credentials, &FilesError>,
    tls: &watch::Sender<Arc<SslAcceptor>>,
) -> String {
    let kept = "and the last are kept";
    match changed.map(acceptor) {
        Ok(Ok(replaced)) => {
            tls.send_replace(Arc::new(replaced));
            "the stream's certificates are replaced".to_owned()
        }
        Ok(Err(error)) => format!("the stream's certificates cannot be used, {kept}: {error}"),
        Err(error) => format!("the stream's certificates cannot be read, {kept}: {error}"),
    }
}

/// What is said of what was heard of the data plane at `peer`.
fn told_of(peer: SocketAddr, heard: &Heard) -> String {
    let what = match heard {
        Heard::Refused(why) => format!("refused in the handshake: {why}"),
        Heard::Second(second) => format!("refused {second}"),
        Heard::Opened {
            held,
            version,
            written,
        } => {
            let holding = held.config.as_deref().unwrap_or("no config");
            if version == written {
                format!("opened at config version {version}, holding {holding}")
            } else {
                format!("opened at config version {version}, written {written}, holding {holding}")
            }
        }
        Heard::Reported(report) => {
            let running = report.running.config.as_deref().unwrap_or("no config");
            match &report.refused {
                Some(refused) => format!(
                    "refused config {}: {}; runs {running}",
                    refused.config, refused.why
                ),
                None => format!("runs config {running}"),
            }
        }
        Heard::Closed(None) => "closed the stream".to_owned(),
        Heard::Closed(Some(why)) => format!("the stream ended: {why}"),
    };
    format!("data plane {peer}: {what}")
}

/// The line that says which data plane a translation is of, where it is of one of several
/// DataPlanes: none for the development harness's one.
fn of_data_plane(data_plane: &str) -> String {
    if data_plane.is_empty() {
        String::new()
    } else {
        format!(
            "{data_plane}:
"
        )
    }
}

/// The data plane's settings, from the YAML file at `path`, as a config file is read: no
/// lines quoted around a mistake.
fn read_plane(path: &Path) -> Result<Plane, String> {
    let bytes = std::fs::read(path)
        .map_err(|error| format!("{} cannot be read: {error}", path.display()))?;
    let options = serde_saphyr::options! { with_snippet: false };
    serde_saphyr::from_slice_with_options(&bytes, options)
        .map_err(|error| format!("{} is not what was expected: {error}", path.display()))
}

/// What a translation came to, a line each: what was left out, the paths without their
/// backend, what of a `tls` is not served as listed and the paths shadowed, then how many
/// of each, as the control plane logs it.
fn described(translation: &Translation) -> String {
    let mut text = String::new();
    for finding in &translation.report {
        // Writing to a `String` cannot fail.
        let _ = if finding.problem.is_note() {
            writeln!(text, "note: {finding}")
        } else {
            writeln!(text, "{finding}")
        };
    }
    for unresolved in &translation.unresolved {
        let _ = writeln!(text, "{unresolved}");
    }
    for tls in &translation.tls {
        let _ = writeln!(text, "{tls}");
    }
    for shadowed in &translation.shadowed {
        let _ = writeln!(text, "{shadowed}");
    }
    for taken in &translation.taken {
        let _ = writeln!(text, "{taken}");
    }
    let config = &translation.config;
    let notes = translation
        .report
        .iter()
        .filter(|finding| finding.problem.is_note())
        .count();
    let _ = write!(
        text,
        "{} routes and {} upstreams translated; {} left out; {} paths without their backend; \
         {} TLS hosts or entries not served as listed; {} paths shadowed; {} Ingresses of other classes \
         or none passed over",
        config.routes.len(),
        config.upstreams.len(),
        translation.report.len() - notes,
        translation.unresolved.len(),
        translation.tls.len(),
        translation.shadowed.len(),
        translation.passed_over
    );
    // Said only where there are any, as they fail nothing.
    if notes > 0 {
        let _ = write!(text, "; {notes} notes");
    }
    let _ = writeln!(text);
    text
}

/// What is said of `said`, the translation written to `write_config` first if it is one.
fn told(said: &Said<'_>, write_config: Option<&Path>) -> String {
    match said {
        Said::Waiting(unlisted) => {
            format!("waiting to have listed {}", unlisted.join(", "))
        }
        Said::GatewayApi(served) => {
            let kinds: Vec<String> = served
                .iter()
                .map(|(kind, served)| format!("\n  {}: {served}", kind.crd()))
                .collect();
            format!("the Gateway API's kinds:{}", kinds.concat())
        }
        Said::Failed { followed, failure } => format!("{followed}: {failure}"),
        Said::Namespace { namespace, now } => match now {
            Membership::Joining => {
                format!("namespace {namespace} matches; taken in once every kind of it is listed")
            }
            Membership::Joined => format!("namespace {namespace} taken in"),
            Membership::Left => format!("namespace {namespace} no longer matches; dropped"),
        },
        Said::GatewayApiStatus { object, written } => match written {
            Ok(()) => format!("status of {object} written"),
            Err(error) => format!("status of {object} cannot be written: {error}"),
        },
        Said::Service { service, now } => match now {
            ServiceNow::Applied(ports) => {
                format!("Service {service} written: {}", ports.join(", "))
            }
            ServiceNow::Refused(error) => format!("Service {service} cannot be written: {error}"),
            ServiceNow::NotOurs => format!(
                "Service {service} is not its DataPlane's, and is left alone; no status says its addresses"
            ),
            ServiceNow::NoPort => format!(
                "Service {service} is left as it is: the config binds no port, and no Service is without one"
            ),
        },
        Said::Status {
            ingress,
            addresses,
            written,
        } => {
            let said: Vec<String> = addresses
                .iter()
                .filter_map(|address| address.ip.clone().or_else(|| address.hostname.clone()))
                .collect();
            let said = if said.is_empty() {
                "no address".to_owned()
            } else {
                said.join(", ")
            };
            match written {
                Ok(()) => format!("status of {ingress}: {said}"),
                Err(error) => format!("status of {ingress} cannot be written ({said}): {error}"),
            }
        }
        Said::Event { told, written, .. } => {
            let kind = if told.warning { "Warning" } else { "Normal" };
            let (object, reason) = (&told.object, told.reason);
            match written {
                Ok(EventWritten::Created) => format!("{kind} Event on {object} created: {reason}"),
                Ok(EventWritten::Refreshed) => {
                    format!("{kind} Event on {object} refreshed: {reason}")
                }
                Err(error) => format!(
                    "{kind} Event on {object} cannot be written ({reason}), tried again in a minute: {error}"
                ),
            }
        }
        Said::EventsForbidden(refused) => match refused {
            Some(error) => format!(
                "Events cannot be written, for want of the rights, until a write succeeds: {error}"
            ),
            None => "Events are written again".to_owned(),
        },
        Said::Translated {
            data_plane,
            translation,
            ..
        } => {
            let mut text = of_data_plane(data_plane);
            text.push_str(&described(translation));
            if let Some(path) = write_config {
                // Writing to a `String` cannot fail.
                let _ = match written(&translation.config, path) {
                    Ok(()) => write!(text, "written to {}", path.display()),
                    Err(error) => {
                        write!(text, "error: {} cannot be written: {error}", path.display())
                    }
                };
            }
            text.trim_end().to_owned()
        }
        Said::Refused {
            data_plane,
            translation,
            problems,
        } => {
            let mut text = of_data_plane(data_plane);
            text.push_str(&described(translation));
            let _ = write!(
                text,
                "the data plane would refuse the config, which is not handed on:"
            );
            for problem in *problems {
                let _ = write!(text, "\n  {problem}");
            }
            text
        }
        Said::Kept {
            data_plane, config, ..
        } => {
            let mut text = of_data_plane(data_plane);
            text.push_str(
                "the leader's config last handed on is handed on in place of this replica's \
                 translation, refused whole, or of its Gateway, held",
            );
            if let Some(path) = write_config {
                let _ = match written(config, path) {
                    Ok(()) => write!(text, "; written to {}", path.display()),
                    Err(error) => {
                        write!(
                            text,
                            "; error: {} cannot be written: {error}",
                            path.display()
                        )
                    }
                };
            }
            text
        }
        Said::HeldBack { data_plane, why } => format!(
            "{}its DataPlane as it now is is held back, the generation before served: {why}",
            of_data_plane(data_plane)
        ),
        Said::KeysFetched { uri, outcome } => match outcome {
            Ok([]) => format!("the key set at {uri} fetched"),
            Ok(passed_over) => {
                let passed: Vec<String> = passed_over
                    .iter()
                    .map(|(address, why)| format!("{address} ({why})"))
                    .collect();
                format!(
                    "the key set at {uri} fetched, its host's addresses never connected to \
                     passed over: {}",
                    passed.join(", ")
                )
            }
            Err(failure) => format!("the key set at {uri} not fetched: {failure}"),
        },
        // Shown in the gauge alone, and never come to here.
        Said::KeysHeld(_) => String::new(),
    }
}

/// Writes `config` to `path` whole: into a file beside it, then put in its place, so that
/// nothing reading `path` ever finds half of one.
fn written(config: &Config, path: &Path) -> io::Result<()> {
    let yaml = serde_saphyr::to_string(config).map_err(io::Error::other)?;
    let mut beside = path.as_os_str().to_owned();
    beside.push(".partial");
    std::fs::write(&beside, yaml)?;
    std::fs::rename(&beside, path)
}

/// Done when the process is told to stop: Ctrl-C, or on Unix SIGTERM, which is how
/// Kubernetes asks.
pub(crate) async fn told_to_stop() -> io::Result<()> {
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = pin!(tokio::signal::ctrl_c());
    poll_fn(|cx| {
        #[cfg(unix)]
        if terminate.poll_recv(cx).is_ready() {
            return std::task::Poll::Ready(Ok(()));
        }
        interrupt.as_mut().poll(cx)
    })
    .await
}

mod peers;

#[cfg(test)]
mod tests;
