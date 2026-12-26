//! `edgerush proxy`: a data plane, its config from a file, a harness for development and
//! tests, or from the control plane's config stream ([`crate::stream`]).
//!
//! The file is the config model as it is, nothing added; what is about the process and not
//! about routing (where `/metrics` is served, how many workers there are, whose a new
//! connection is) is on the command line. Listeners are bound once, at the start: from the
//! file, or from the stream's first config, which is waited for. After that the file is
//! read again every [`POLL`], or the stream looked at every [`STREAM_POLL`], and a config
//! that has changed takes over without dropping a request, while one that cannot be run is
//! told and changes nothing.
//!
//! Requests are served thread-per-core ([`crate::per_core`]), the model that was chosen
//! from the benchmark ([03 §2] in the docs): one data plane for the process, whose config
//! and counters every worker shares, and upstream connections that belong to a worker
//! alone. Scrapes are answered away from the workers, on a runtime of their own.
//!
//! Told to stop — Ctrl-C, or SIGTERM on Unix, which is how Kubernetes asks — the data
//! plane drains ([03 §10] in the docs): nothing new is accepted, what is under way is
//! finished, and the process exits once every connection has gone or [`DRAIN`] is up. A
//! second signal while draining exits at once.
//!
//! With `--health`, a readiness probe is answered at `/ready` ([03 §10] in the docs), on a
//! thread of its own as scrapes are: 503 until every listener of the first config is open
//! and its workers accept on them, and from the stream until that config has been said to
//! run; 200 from then on, whatever comes after, the control plane lost and a config refused
//! among it; and 503 again from the moment the data plane is told to stop.
//!
//! Workers past the first share the port of every listener (`SO_REUSEPORT`), which only
//! Unix has; a single worker has the port to itself and needs nothing of the kind, so
//! that is the shape the harness runs in on Windows.

use crate::bind::{
    Port, Refused, datagrams, listen, listen_both, listen_for_probes, listen_for_scrapes,
};
use crate::config_file::Problems;
use crate::config_file::{ConfigFile, Rejected};
use crate::essential::{Ended, Essential, Told};
use crate::per_core::{self, Accept, Closed, Sockets, Workers};
use crate::stream::{FromStream, Stream, StreamError};
use edgerush_config::{Compiled, Config, compile};
use edgerush_control_service::Files;
use edgerush_control_stream::{Listening as Served, Unserved};
use edgerush_kubernetes::{ApiError, ApiServer};
use edgerush_proxy::{Changes, H1Limits, Opened, Proxy, ProxyError};
use std::collections::HashMap;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::runtime::Builder;

pub(crate) const USAGE: &str = "\
Usage: edgerush proxy --config <FILE> [OPTIONS]
       edgerush proxy --control-plane <ADDRESS> --certificate <FILE> --key <FILE>
                      --authorities <FILE> [OPTIONS]

Runs a data plane. With --config, from a config file, without Kubernetes: a harness for
development. The file, and the certificate files it names, are read again every second,
and a change takes over without dropping a request. With --control-plane, from the config
stream that control plane serves: nothing is bound or served until its first config runs,
which is waited for, and each config after it takes over as a file's does; the certificate,
key and authorities are PEM files, read again every second. A listener that is new is
listened on as its config takes over; one that is gone or has moved is drained, and one
that waits for its name or address is listened on once that drain ends; HTTP/3 turned on
or off opens or drains a listener's UDP sockets alone.
Ctrl-C or SIGTERM drains it: what is under way is finished, for up to 29 seconds; a
second one stops it at once. SIGUSR1 opens the access logs' files again, for rotation.

Options:
      --config <FILE>      The config, in YAML
      --control-plane <ADDRESS>
                           The control plane's config stream, as host:port; its
                           certificate must name the host
      --certificate <FILE> The data plane's certificate on the stream, then its
                           intermediates
      --key <FILE>         Its private key
      --authorities <FILE> The stream's authorities, which the control plane's
                           certificate must be signed by
      --metrics <ADDRESS>  Serve /metrics there, as in 127.0.0.1:9090 [default: nowhere]
      --health <ADDRESS>   Answer readiness probes at /ready there, as in 127.0.0.1:9091:
                           503 until the first config's listeners are accepted on, then
                           200 until told to stop [default: nowhere]
      --admin <PATH>       Answer `edgerush tap` on a Unix socket there, for this user alone
                           [default: nowhere]
      --accept <BY>        Whose a new connection is. balanced: the worker that holds the
                           fewest; kernel: the one the kernel gave it to, by its hash of
                           the addresses [default: balanced]
      --workers <N>        How many threads serve requests. More than one shares every
                           listener's port, which needs SO_REUSEPORT (Unix)
                           [default: one for every CPU]
      --idle-per-destination <N>
                           How many idle connections a worker keeps to one destination.
                           For benchmarks at stated bounds; there is no configuration
                           for these [default: 1024]
      --idle-total <N>     How many it keeps in all, the same way [default: 1024]
      --accept-batch <N>   How many connections a worker accepts before its other work
                           goes first, the same way [default: 1]
  -h, --help               Print help
";

/// How often the file is looked at. It is a small file, read by the thread that has
/// nothing else to do.
const POLL: Duration = Duration::from_secs(1);

/// How often the config stream is looked at for a config to run: what it hands over waits
/// in a channel, so looking costs nothing.
const STREAM_POLL: Duration = Duration::from_millis(50);

/// How long a draining process waits for its connections before it exits anyway: inside
/// Kubernetes' default 30 s grace, and past the 25 s a worker gives its connections, the
/// sweep that brings the drain to it and the flush of what it then closes.
const DRAIN: Duration = Duration::from_secs(29);

/// How often a draining process looks at what its workers still hold.
const DRAIN_POLL: Duration = Duration::from_millis(100);

/// How long a drained process waits for its access-log records to be written: what is left
/// of Kubernetes' grace after [`DRAIN`], less the exit itself. Writing what the workers hold
/// takes a few batches' writes.
const LOGS: Duration = Duration::from_millis(500);

/// Runs `edgerush proxy` with the arguments after its name. Returns the exit status: once
/// the data plane has drained, or at once when there is nothing to run or no way to.
pub(crate) fn command(
    args: impl Iterator<Item = String>,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> u8 {
    let written = match parse(args) {
        Ok(Parsed::Help) => write!(stdout, "{USAGE}").map(|()| 0),
        Ok(Parsed::Run(options)) => match run(*options, stderr) {
            Ok(()) => Ok(0),
            Err(failure) => writeln!(stderr, "error: {failure}").map(|()| 1),
        },
        Err(error) => write!(stderr, "error: {error}\n\n{USAGE}").map(|()| crate::EXIT_USAGE),
    };
    written.unwrap_or(1)
}

#[derive(Debug, PartialEq, Eq)]
enum Parsed {
    Help,
    /// Boxed because it is much the larger of the two and a `Parsed` is passed by
    /// value; the bounds a worker runs under are most of its size.
    Run(Box<Options>),
}

#[derive(Debug, PartialEq, Eq)]
struct Options {
    source: Source,
    metrics: Option<SocketAddr>,
    /// Where readiness probes are answered.
    health: Option<SocketAddr>,
    /// Where its admin socket is, if it has one (08 §4).
    admin: Option<PathBuf>,
    /// `None` is one for every CPU the process may use.
    workers: Option<NonZeroUsize>,
    accept: Accept,
    /// What a worker will not go beyond. There is no configuration for these; what a
    /// benchmark needs is a way to say which it held the worker to
    /// ([13 §7](../../../docs/13-http1-upstream.md)).
    limits: H1Limits,
}

/// Where the config comes from.
#[derive(Debug, PartialEq, Eq)]
enum Source {
    File(PathBuf),
    ControlPlane(Stream),
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
enum UsageError {
    #[error("unexpected argument '{0}'")]
    Unexpected(String),
    #[error("'{0}' needs a value")]
    NoValue(&'static str),
    #[error("'{0}' is given twice")]
    Twice(&'static str),
    #[error("'--config <FILE>' or '--control-plane <ADDRESS>' is required")]
    NoConfig,
    #[error("'--config' and '--control-plane' are not given together")]
    Both,
    #[error("'{0}' is not a control plane's address and port, such as edgerush-control:9443")]
    ControlPlane(String),
    #[error(
        "'--control-plane' needs '--certificate', '--key' and '--authorities', and they need it"
    )]
    Stream,
    #[error("'{0}' is not an address to listen on, such as 127.0.0.1:9090")]
    Address(String),
    #[error("'{0}' is not a number of workers: 1 or more")]
    Workers(String),
    #[error("'{0}' is not a way to place connections: balanced or kernel")]
    Accept(String),
    #[error("'{1}' is not a number of idle connections for '{0}': 0 or more")]
    Idle(&'static str, String),
    #[error("'{0}' is not a number of connections to accept at once: 1 or more")]
    AcceptBatch(String),
    #[error("'--admin' is a Unix socket, which this system has none of")]
    Admin,
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Parsed, UsageError> {
    let mut config = None;
    let mut control_plane = None;
    let (mut certificate, mut key, mut authorities) = (None, None, None);
    let mut metrics: Option<SocketAddr> = None;
    let mut health: Option<SocketAddr> = None;
    let mut admin = None;
    let mut workers = None;
    let mut accept = None;
    let mut limits = H1Limits::default();
    let (mut per_destination, mut total, mut batch) = (false, false, false);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Parsed::Help),
            "--config" => {
                let file = args.next().ok_or(UsageError::NoValue("--config"))?;
                if config.replace(PathBuf::from(file)).is_some() {
                    return Err(UsageError::Twice("--config"));
                }
            }
            "--control-plane" => {
                let address = args.next().ok_or(UsageError::NoValue("--control-plane"))?;
                let port = address
                    .rsplit_once(':')
                    .map(|(_, port)| port.parse::<u16>());
                if !matches!(port, Some(Ok(_))) {
                    return Err(UsageError::ControlPlane(address));
                }
                if control_plane.replace(address).is_some() {
                    return Err(UsageError::Twice("--control-plane"));
                }
            }
            option @ ("--certificate" | "--key" | "--authorities") => {
                let (slot, option) = match option {
                    "--certificate" => (&mut certificate, "--certificate"),
                    "--key" => (&mut key, "--key"),
                    _ => (&mut authorities, "--authorities"),
                };
                let file = args.next().ok_or(UsageError::NoValue(option))?;
                if slot.replace(PathBuf::from(file)).is_some() {
                    return Err(UsageError::Twice(option));
                }
            }
            "--metrics" => {
                let address = args.next().ok_or(UsageError::NoValue("--metrics"))?;
                let address = address.parse().map_err(|_| UsageError::Address(address))?;
                if metrics.replace(address).is_some() {
                    return Err(UsageError::Twice("--metrics"));
                }
            }
            "--health" => {
                let address = args.next().ok_or(UsageError::NoValue("--health"))?;
                let address = address.parse().map_err(|_| UsageError::Address(address))?;
                if health.replace(address).is_some() {
                    return Err(UsageError::Twice("--health"));
                }
            }
            "--admin" => {
                let path = args.next().ok_or(UsageError::NoValue("--admin"))?;
                if !cfg!(unix) {
                    return Err(UsageError::Admin);
                }
                if admin.replace(PathBuf::from(path)).is_some() {
                    return Err(UsageError::Twice("--admin"));
                }
            }
            "--workers" => {
                let count = args.next().ok_or(UsageError::NoValue("--workers"))?;
                let count = count.parse().map_err(|_| UsageError::Workers(count))?;
                if workers.replace(count).is_some() {
                    return Err(UsageError::Twice("--workers"));
                }
            }
            "--idle-per-destination" => {
                let many = args
                    .next()
                    .ok_or(UsageError::NoValue("--idle-per-destination"))?;
                limits.idle_per_destination = many
                    .parse()
                    .map_err(|_| UsageError::Idle("--idle-per-destination", many))?;
                if std::mem::replace(&mut per_destination, true) {
                    return Err(UsageError::Twice("--idle-per-destination"));
                }
            }
            "--idle-total" => {
                let many = args.next().ok_or(UsageError::NoValue("--idle-total"))?;
                limits.idle_total = many
                    .parse()
                    .map_err(|_| UsageError::Idle("--idle-total", many))?;
                if std::mem::replace(&mut total, true) {
                    return Err(UsageError::Twice("--idle-total"));
                }
            }
            "--accept-batch" => {
                let many = args.next().ok_or(UsageError::NoValue("--accept-batch"))?;
                limits.accept_batch = many
                    .parse()
                    .ok()
                    .filter(|&many: &usize| many > 0)
                    .ok_or(UsageError::AcceptBatch(many))?;
                if std::mem::replace(&mut batch, true) {
                    return Err(UsageError::Twice("--accept-batch"));
                }
            }
            "--accept" => {
                let by = args.next().ok_or(UsageError::NoValue("--accept"))?;
                let by = match by.as_str() {
                    "balanced" => Accept::Balanced,
                    "kernel" => Accept::Kernel,
                    _ => return Err(UsageError::Accept(by)),
                };
                if accept.replace(by).is_some() {
                    return Err(UsageError::Twice("--accept"));
                }
            }
            _ => return Err(UsageError::Unexpected(arg)),
        }
    }
    let stream = match (control_plane, certificate, key, authorities) {
        (Some(address), Some(certificate), Some(key), Some(authorities)) => Some(Stream {
            address,
            files: Files {
                certificate,
                key,
                authorities,
            },
        }),
        (None, None, None, None) => None,
        _ => return Err(UsageError::Stream),
    };
    let source = match (config, stream) {
        (Some(file), None) => Source::File(file),
        (None, Some(stream)) => Source::ControlPlane(stream),
        (Some(_), Some(_)) => return Err(UsageError::Both),
        (None, None) => return Err(UsageError::NoConfig),
    };
    Ok(Parsed::Run(Box::new(Options {
        source,
        metrics,
        health,
        admin,
        workers,
        accept: accept.unwrap_or(Accept::Balanced),
        limits,
    })))
}

/// Why there is no data plane to run.
#[derive(Debug, thiserror::Error)]
enum Failure {
    #[error("config {} cannot be run:\n{rejected}", path.display())]
    Config { path: PathBuf, rejected: Rejected },
    #[error("{config} cannot be run:\n{error}")]
    Proxy { config: String, error: ProxyError },
    #[error(
        "config {} cannot be run:\nupstream `{upstream}`: its endpoints come from Kubernetes, and {why}",
        path.display()
    )]
    Unfollowable {
        path: PathBuf,
        upstream: String,
        why: ApiError,
    },
    #[error(transparent)]
    Stream(#[from] StreamError),
    #[error("cannot listen on {address} for {what}: {error}")]
    Listen {
        what: String,
        address: SocketAddr,
        error: io::Error,
    },
    #[error("cannot start the runtime: {0}")]
    Runtime(io::Error),
    #[error(transparent)]
    Workers(#[from] per_core::NotStarted),
    #[error("{0}: the data plane stops, to be started afresh")]
    Ended(Ended),
    #[error("{0} while the data plane drained")]
    PanickedDraining(Ended),
}

/// How long a data plane with discovered upstreams, or upstreams that resolve a name, waits
/// for the first list of every namespace it follows and the first answer for every name
/// before it serves anyway, as Envoy waits for its clusters (03 §6).
const FIRST_LISTS: Duration = Duration::from_secs(15);

/// How often that wait looks.
const FIRST_LISTS_POLL: Duration = Duration::from_millis(20);

/// The first upstream of `config` whose endpoints come from Kubernetes, if `outside` says
/// why there is no cluster's API server to follow them through: such an upstream would
/// never have an endpoint.
fn unfollowable<'a>(config: &'a Compiled, outside: Option<&ApiError>) -> Option<&'a str> {
    outside?;
    config
        .upstreams()
        .iter()
        .find(|upstream| upstream.discovery.is_some())
        .map(|upstream| upstream.name.as_str())
}

fn run(options: Options, stderr: &mut impl Write) -> Result<(), Failure> {
    let Options {
        source,
        metrics,
        health,
        admin,
        workers,
        accept,
        limits,
    } = options;
    let workers = workers
        .or_else(|| thread::available_parallelism().ok())
        .unwrap_or(NonZeroUsize::MIN);
    // Before a socket is opened, as every socket is an open file.
    let open_files = edgerush_control_service::open_files::raise();
    let memory = crate::limits::memory();
    // One worker is alone on every listener's port and needs nothing of the kernel; it is
    // from the second on that they share one, which is what SO_REUSEPORT is for.
    let port = if workers == NonZeroUsize::MIN {
        Port::Own
    } else {
        Port::Shared
    };

    // The cluster's API server, if the data plane is in one: what discovered upstreams are
    // followed through, a config with one refused without it.
    let cluster = ApiServer::in_cluster();
    let outside = cluster.as_ref().err().cloned();
    // Listened for before anything else, so that no signal finds the default action, which
    // is to die on the spot, a data plane waiting for its first config among them. The
    // access logs are opened again once there is a proxy to have them.
    let (stopping, stop) = mpsc::channel();
    let logged: Arc<OnceLock<Arc<Proxy>>> = Arc::default();
    let logs = Arc::clone(&logged);
    signals(stopping.clone(), move || {
        if let Some(proxy) = logs.get() {
            proxy.reopen_logs();
        }
    })
    .map_err(Failure::Runtime)?;
    // Before anything is waited for, the first config above all, so that a probe is
    // answered 503 meanwhile rather than refused, and a port that is taken stops the process
    // before it has waited for anything.
    let (ready, probes) = match health {
        Some(address) => {
            let socket = listen_for_probes(address).map_err(|error| Failure::Listen {
                what: "readiness".to_owned(),
                address,
                error,
            })?;
            let address = socket.local_addr().map_err(Failure::Runtime)?;
            let (ready, probes) = readiness(socket, &stopping).map_err(Failure::Runtime)?;
            say(stderr, format_args!("readiness is on {address}"));
            (Some(ready), Some(probes))
        }
        None => (None, None),
    };
    let mut gateway: Vec<std::net::IpAddr> = Vec::new();
    // Where the stream, if the config comes from one, hears what is served of its listeners.
    let mut reporting: Option<tokio::sync::watch::Sender<Served>> = None;
    let (mut configs, config, named, first_ran) = match source {
        Source::File(path) => {
            let (file, config) = match ConfigFile::open(path.clone()) {
                Ok(opened) => opened,
                Err(rejected) => return Err(Failure::Config { path, rejected }),
            };
            if let Some(upstream) = unfollowable(&config, outside.as_ref()) {
                return Err(Failure::Unfollowable {
                    path,
                    upstream: upstream.to_owned(),
                    why: outside.unwrap_or(ApiError::NoServer),
                });
            }
            let named = format!("config {}", path.display());
            (Configs::File(file), config, named, None)
        }
        Source::ControlPlane(stream) => {
            let (handing, saying) = crate::stream::start(&stream, &stopping)?;
            reporting = Some(saying);
            // What the control plane names as the gateway's own before the first config,
            // which it sends first, for the proxy to refuse from its start.
            say(
                stderr,
                format_args!(
                    "waiting for the first config from the control plane at {}",
                    stream.address
                ),
            );
            match first(&handing, &stop, outside.as_ref(), &mut gateway, stderr) {
                First::Config(config, ran) => {
                    let named = "the control plane's config".to_owned();
                    (Configs::Stream(handing), *config, named, Some(ran))
                }
                First::Stop => return Ok(()),
                First::Failed(ended) => return Err(Failure::Ended(ended)),
            }
        }
    };
    // Sized once the first config is in, as the keys' cap it states comes first.
    let keys = crate::limits::key_cap(config.rate_limiting().max_key_bytes(), memory, workers);
    let beside_keys = crate::limits::beside_keys(memory, keys.cap.most);
    let connections = crate::limits::connections_per_worker(open_files, beside_keys, workers);
    let mut limits = limits;
    limits.storage = crate::limits::storage_per_worker(beside_keys, workers);
    limits.descriptors = crate::limits::descriptors_per_worker(open_files, workers);
    // In the slots the data plane gives the first config's listeners: in its order.
    let mut bound: Vec<Bound> = config.listeners().iter().map(Bound::from).collect();
    for (slot, listener) in bound.iter_mut().enumerate() {
        listener.slot = slot;
    }
    let wanted: Vec<Bound> = config.listeners().iter().map(Bound::from).collect();
    // Limits checked but enforced in none is said once, so that a mode left out is seen.
    let unenforced = (!config.rate_limiting().enforces()).then_some(config.limits().len());
    let warned_from_start = warnings_of(&config);
    let proxy = Proxy::with_key_cap(config, workers, keys.cap)
        .map(Arc::new)
        .map_err(|error| Failure::Proxy {
            config: named.clone(),
            error,
        })?;
    let _first = logged.set(Arc::clone(&proxy));
    // The readiness probe's connections, which its own thread counts, in every scrape (#844).
    if let Some(probes) = probes {
        proxy
            .show_beside(move || edgerush_control_service::health::exposition("edgerush", &probes));
    }
    // Before anything is discovered or resolved, so that nothing is sent to these first.
    let pod_ips = std::env::var("POD_IPS").ok();
    let mut denied = denied(
        pod_ips.as_deref(),
        std::env::var("KUBERNETES_SERVICE_HOST").ok().as_deref(),
    );
    denied.gateway = gateway;
    for warning in own_unknown(pod_ips.as_deref(), cluster.is_ok()) {
        say(stderr, format_args!("{warning}"));
    }
    for warning in warned_from_start {
        say(stderr, format_args!("warning: {warning}"));
    }
    proxy.deny(denied, |upstream, address, why| {
        say(
            &mut io::stderr(),
            format_args!("upstream {upstream}: {address} is not sent to, as {why}"),
        );
    });

    // Every socket is open before a request is served on any, so that a port that is
    // taken stops a harness that has done nothing yet.
    let mut sockets: Vec<Vec<Sockets>> = (0..workers.get())
        .map(|_| Vec::with_capacity(bound.len()))
        .collect();
    for listener in &mut bound {
        for (of_this_one, socket) in sockets.iter_mut().zip(opened(listener, workers, port)?) {
            of_this_one.push(socket);
        }
    }
    // Its backlog and its connections' receive buffer the scrape's own (#844).
    let metrics = metrics
        .map(|address| {
            listen_for_scrapes(address).map_err(|error| Failure::Listen {
                what: "metrics".to_owned(),
                address,
                error,
            })
        })
        .transpose()?;

    for listener in &bound {
        say(
            stderr,
            format_args!(
                "listener \"{}\" is on {}{}",
                listener.name,
                listener.listens_on,
                listener.also()
            ),
        );
    }
    if let Some(limits @ 1..) = unenforced {
        say(
            stderr,
            format_args!(
                "rate limiting is off: {limits} limit{} checked, none enforced",
                if limits == 1 { "" } else { "s" }
            ),
        );
    }
    proxy
        .start_rate_limits(rate_limits_failed(&stopping))
        .map_err(|error| Failure::Proxy {
            config: named,
            error,
        })?;
    if let Ok(api) = cluster {
        kubernetes(Arc::clone(&proxy), api, &stopping).map_err(Failure::Runtime)?;
    }
    resolver(Arc::clone(&proxy), &stopping).map_err(Failure::Runtime)?;
    // Nothing accepted until every namespace followed has been listed once and every name
    // looked up once, so that a client waits rather than be answered 503 for want of a
    // list or an answer; for so long at most.
    match first_lists(&proxy, &stop, FIRST_LISTS) {
        Next::Look => {}
        Next::Stop => return Ok(()),
        Next::Failed(ended) => return Err(Failure::Ended(ended)),
    }
    let unlisted = proxy.unlisted();
    if !unlisted.is_empty() {
        say(
            stderr,
            format_args!(
                "serving before the first EndpointSlices of {}: their upstreams answer 503 until they come",
                unlisted.join(", ")
            ),
        );
    }
    let unresolved = proxy.unresolved();
    if !unresolved.is_empty() {
        say(
            stderr,
            format_args!(
                "serving before the first answers for {}: their upstreams answer 503 until they come",
                unresolved.join(", ")
            ),
        );
    }
    // Read as the process starts, as the open files are: a pod's range is set with it.
    let local_ports = crate::limits::local_ports();
    let udp_sessions = local_ports.map(crate::limits::udp_sessions);
    // Every worker runs on a thread of its own, which stays for as long as the process.
    let running = per_core::start(
        &proxy,
        sockets,
        accept,
        limits,
        connections,
        udp_sessions,
        &stopping,
    )?;
    // What the pod's sockets hold past the workers' own charges, under a memory limit: taken
    // up by the workers at their next sweep (03 §9).
    let pod_sockets = crate::limits::pod_sockets(memory);
    if let Some(stat) = &pod_sockets {
        running.loads.count_sockets(stat.clone());
    }
    let listening = Listening {
        proxy: &proxy,
        workers: &running,
        count: workers,
        port,
        keys_fit: keys.fits,
    };
    let mut listeners = Listeners {
        bound,
        wanted,
        unserved: std::collections::BTreeMap::new(),
    };
    health_checks(Arc::clone(&proxy), &stopping).map_err(Failure::Runtime)?;
    if let Some(socket) = metrics {
        let address = socket.local_addr().map_err(Failure::Runtime)?;
        scrapes(Arc::clone(&proxy), socket, &stopping).map_err(Failure::Runtime)?;
        say(stderr, format_args!("metrics are on {address}"));
    }
    if let Some(path) = admin {
        administered(&proxy, &path, stderr);
    }
    let plural = if workers == NonZeroUsize::MIN {
        ""
    } else {
        "s"
    };
    say(
        stderr,
        format_args!("{workers} worker{plural}, thread-per-core"),
    );
    say(
        stderr,
        format_args!("{}", crate::limits::described(open_files, connections)),
    );
    say(
        stderr,
        format_args!(
            "{}",
            crate::limits::described_memory(memory, keys, limits.storage)
        ),
    );
    say(
        stderr,
        format_args!(
            "{}",
            crate::limits::described_sockets(memory, pod_sockets.as_deref())
        ),
    );
    say(
        stderr,
        format_args!("{}", crate::limits::described_udp_sessions(local_ports)),
    );
    let receive_buffer = edgerush_proxy::sockets::receive_buffer();
    if let Some(said) = edgerush_proxy::sockets::described_receive_buffer(receive_buffer) {
        say(stderr, format_args!("{said}"));
    }
    let first_receive = edgerush_proxy::sockets::first_receive();
    if let Some(said) = edgerush_proxy::sockets::described_first_receive(first_receive) {
        say(stderr, format_args!("{said}"));
    }

    let streamed = match first_ran {
        Some(ran) => {
            let _gone = ran.send(Ok(()));
            true
        }
        None => false,
    };
    // Ready from here, for as long as the data plane runs: every listener of the first config
    // is open and its workers accept on them, and the stream has been told that it runs,
    // which is what has its Gateway programmed (03 §10). Nothing that comes after, a control
    // plane lost or a config refused, takes it back; the rate-limiting service is not waited
    // on, as an unreachable one is `when_unreachable`'s to answer for.
    if let Some(ready) = &ready {
        ready.send_replace(true);
    }
    if streamed {
        say(stderr, format_args!("config from the control plane runs"));
    }

    let mut unkeyed = Unkeyed::from(Instant::now());
    // Until told to stop; `stopping` is still held here, so the channel cannot close.
    loop {
        match next(&stop, configs.poll()) {
            Next::Look => {}
            Next::Stop => break,
            Next::Failed(ended) => return Err(Failure::Ended(ended)),
        }
        listening.tend(&mut listeners).say(stderr);
        report(reporting.as_ref(), &listeners);
        unkeyed.say(&proxy.unkeyed(), Instant::now(), stderr);
        match &mut configs {
            Configs::File(file) => {
                let Some(changed) = file.changed() else {
                    continue;
                };
                let config = match changed {
                    Ok(config) => config,
                    Err(rejected) => {
                        say(
                            stderr,
                            format_args!("config rejected, the one before it runs on:\n{rejected}"),
                        );
                        continue;
                    }
                };
                let reloaded = runnable(&config, outside.as_ref())
                    .and_then(|()| listening.reloaded(&mut listeners, config));
                match reloaded {
                    Ok(reloaded) => {
                        say(stderr, format_args!("config reloaded"));
                        reloaded.say(stderr);
                    }
                    Err(why) => say(
                        stderr,
                        format_args!("config rejected, the one before it runs on:\n{why}"),
                    ),
                }
            }
            Configs::Stream(handing) => {
                while let Ok(from) = handing.try_recv() {
                    let (config, ran) = match from {
                        FromStream::Said(line) => {
                            say(stderr, format_args!("{line}"));
                            continue;
                        }
                        FromStream::Gateway(addresses) => {
                            if let Err(error) = proxy.gateway(addresses) {
                                say(stderr, format_args!("the gateway's own addresses: {error}"));
                            }
                            continue;
                        }
                        FromStream::Run { config, ran } => (config, ran),
                    };
                    let reloaded = compiled(&config).and_then(|config| {
                        runnable(&config, outside.as_ref())?;
                        listening.reloaded(&mut listeners, config)
                    });
                    // Before the outcome goes, so that its report says what it serves.
                    report(reporting.as_ref(), &listeners);
                    match &reloaded {
                        Ok(reloaded) => {
                            say(stderr, format_args!("config from the control plane runs"));
                            reloaded.say(stderr);
                        }
                        Err(why) => say(
                            stderr,
                            format_args!(
                                "config from the control plane refused, the one before it runs on:\n{why}"
                            ),
                        ),
                    }
                    let _gone = ran.send(reloaded.map(|_| ()));
                }
            }
        }
    }
    // A config handed over from here on is refused as the data plane stops.
    drop(configs);
    drop(stopping);
    // Not ready from the moment it is told to stop: each worker stops accepting at its next
    // sweep.
    if let Some(ready) = &ready {
        ready.send_replace(false);
    }
    say(stderr, format_args!("draining"));
    proxy.drain();
    // The workers' TCP connections, and every connection the data plane counts open,
    // HTTP/3's included, whose QUIC connections the balancer never sees: whichever is more.
    let held = || {
        running
            .loads
            .now()
            .iter()
            .sum::<usize>()
            .max(proxy.open_connections())
    };
    let (how, panicked) = drained(held, &stop, DRAIN);
    match how {
        Drained::Empty => say(stderr, format_args!("drained")),
        Drained::OutOfTime(held) => say(
            stderr,
            format_args!("out of time draining: {held} connections cut off"),
        ),
        Drained::Stopped(held) => say(
            stderr,
            format_args!("stopped while draining: {held} connections cut off"),
        ),
    }
    let finishing = Arc::clone(&proxy);
    match logs_written(&how, &stop, LOGS, move |within| {
        finishing.finish_logs(within)
    }) {
        Logged::Written => {}
        Logged::OutOfTime => say(
            stderr,
            format_args!("out of time writing the access logs: what was left is lost"),
        ),
        Logged::Stopped => say(
            stderr,
            format_args!("stopped: the access logs' records not yet written are lost"),
        ),
    }
    // A panic as the workers drained fails the process all the same, once the drain has let
    // the other workers' requests finish (03 §2): an exit status of 0 would hide it.
    match panicked {
        Some(ended) => Err(Failure::PanickedDraining(ended)),
        None => Ok(()),
    }
}

/// Where the configs after the first come from.
enum Configs {
    File(ConfigFile),
    Stream(Receiver<FromStream>),
}

impl Configs {
    /// How often the main loop looks for one.
    fn poll(&self) -> Duration {
        match self {
            Self::File(_) => POLL,
            Self::Stream(_) => STREAM_POLL,
        }
    }
}

/// How the wait for the stream's first config ended.
enum First {
    /// With it, compiled, and where to say whether it runs.
    Config(
        Box<Compiled>,
        tokio::sync::oneshot::Sender<Result<(), String>>,
    ),
    Stop,
    Failed(Ended),
}

/// Waits for the stream's first config that can be run, saying what the stream says
/// meanwhile, and each config refused, here and on the stream.
fn first(
    handing: &Receiver<FromStream>,
    told: &Receiver<Told>,
    outside: Option<&ApiError>,
    gateway: &mut Vec<std::net::IpAddr>,
    stderr: &mut impl Write,
) -> First {
    loop {
        match next(told, STREAM_POLL) {
            Next::Look => {}
            Next::Stop => return First::Stop,
            Next::Failed(ended) => return First::Failed(ended),
        }
        while let Ok(from) = handing.try_recv() {
            let (config, ran) = match from {
                FromStream::Said(line) => {
                    say(stderr, format_args!("{line}"));
                    continue;
                }
                FromStream::Gateway(addresses) => {
                    *gateway = addresses;
                    continue;
                }
                FromStream::Run { config, ran } => (config, ran),
            };
            let runs = compiled(&config).and_then(|config| {
                runnable(&config, outside)?;
                Ok(config)
            });
            match runs {
                Ok(config) => return First::Config(Box::new(config), ran),
                Err(why) => {
                    say(
                        stderr,
                        format_args!("config from the control plane refused:\n{why}"),
                    );
                    let _gone = ran.send(Err(why));
                }
            }
        }
    }
}

/// A config from the stream, compiled as a file's is.
fn compiled(config: &Config) -> Result<Compiled, String> {
    compile(config).map_err(|problems| Problems(problems).to_string())
}

/// Whether `config` can be run here: not with an upstream whose endpoints come from
/// Kubernetes, where `outside` says why there is no cluster to follow them through.
fn runnable(config: &Compiled, outside: Option<&ApiError>) -> Result<(), String> {
    match (unfollowable(config, outside), outside) {
        (Some(upstream), Some(why)) => Err(format!(
            "upstream `{upstream}`: its endpoints come from Kubernetes, and {why}"
        )),
        _ => Ok(()),
    }
}

/// What the main loop reloads with: the data plane, its workers, how many there are and
/// how they share a port, and the most its keys' cap fits in its memory.
struct Listening<'a> {
    proxy: &'a Proxy,
    workers: &'a Workers,
    count: NonZeroUsize,
    port: Port,
    /// [`crate::limits::Keys::fits`]: what a restart could raise a cap held back to.
    keys_fit: Option<u64>,
}

/// The listeners the main loop keeps sockets for, and those it is to.
struct Listeners {
    /// Every listener with sockets: served, or taken away and draining.
    bound: Vec<Bound>,
    /// The listeners of the config that runs, as it has them: what is opened once what held
    /// its name or address has drained.
    wanted: Vec<Bound>,
    /// Why each of `wanted` that has no sockets served has none, as it was said, by name.
    unserved: std::collections::BTreeMap<String, String>,
}

/// What the data plane serves of the listeners of the config that runs, as its report on
/// the stream says it (03 §10): those with no sockets served, and why, and those draining.
fn served(listeners: &Listeners) -> Served {
    let has = |name: &str| {
        listeners
            .bound
            .iter()
            .any(|bound| bound.name == name && bound.draining.is_none() && !bound.failed)
    };
    Served {
        unserved: listeners
            .wanted
            .iter()
            .filter(|wanted| !has(&wanted.name))
            .map(|wanted| Unserved {
                listener: wanted.name.clone(),
                why: listeners
                    .unserved
                    .get(&wanted.name)
                    .cloned()
                    .unwrap_or_else(|| "not listened on yet".to_owned()),
            })
            .collect(),
        draining: listeners
            .bound
            .iter()
            .filter(|bound| bound.draining.is_some())
            .map(|bound| bound.name.clone())
            .collect(),
    }
}

/// Has the stream, if the config comes from one, report what the data plane serves of its
/// listeners, if that changed.
fn report(reporting: Option<&tokio::sync::watch::Sender<Served>>, listeners: &Listeners) {
    let Some(reporting) = reporting else {
        return;
    };
    let now = served(listeners);
    reporting.send_if_modified(|said| {
        let changed = *said != now;
        if changed {
            *said = now;
        }
        changed
    });
}

/// What a reload, or a drain that ended, did that is said: the listeners it opened, those
/// that drained, and its warnings.
#[derive(Debug, Default)]
struct Reloaded {
    /// Each with what [`Bound::also`] says of it.
    opened: Vec<(String, SocketAddr, &'static str)>,
    drained: Vec<String>,
    /// What else changed of the listeners' sockets, as it is said.
    said: Vec<String>,
    warnings: Vec<String>,
}

/// Listeners opened, ready to be served, and why others are not.
#[derive(Debug, Default)]
struct Opening {
    sockets: Vec<(Bound, Vec<Sockets>)>,
    /// Those that wait for a listener's drain, by name, and what is said of each.
    waiting: Vec<(String, String)>,
    /// Those that cannot be served until a restart or the next config, the same.
    refused: Vec<(String, String)>,
}

impl Opening {
    /// Why each listener it did not open is not, by name.
    fn unserved(&self) -> std::collections::BTreeMap<String, String> {
        self.waiting.iter().chain(&self.refused).cloned().collect()
    }
}

impl Reloaded {
    fn say(&self, stderr: &mut impl Write) {
        for name in &self.drained {
            say(stderr, format_args!("listener \"{name}\" has drained"));
        }
        for (name, address, also) in &self.opened {
            say(
                stderr,
                format_args!("listener \"{name}\" is on {address}{also}"),
            );
        }
        for line in &self.said {
            say(stderr, format_args!("{line}"));
        }
        for warning in &self.warnings {
            say(stderr, format_args!("warning: {warning}"));
        }
    }
}

impl Listening<'_> {
    /// Has the data plane run `config`, published once, for every worker at once, so that
    /// none of them sees the old config after another has seen the new one; with it the
    /// listeners it has that have no sockets yet, theirs opened on every worker before
    /// anything changes and accepted on once it is published, and without those it takes
    /// away or moves, whose sockets close and whose connections drain (03 §10). A listener
    /// whose sockets cannot be opened is said not to be served, and tried again at the next
    /// config; one whose name or address a draining listener holds waits for that drain
    /// ([`Listening::tend`]); one with no slot free, or that no worker could take on, is
    /// tried again at the next config too, and one on an address a listener kept holds is
    /// not served until a restart. A listener kept whose HTTP/3 it turns on has its UDP
    /// sockets opened, and one whose HTTP/3 it turns off has them closed once its QUIC
    /// connections have drained, `Alt-Svc` saying so at once. What it did, or why the config
    /// was refused.
    fn reloaded(&self, listeners: &mut Listeners, config: Compiled) -> Result<Reloaded, String> {
        let mut warnings = warnings_of(&config);
        // Its memory was shared out beside the cap it started with (06 §8).
        if let Some((wanted, running)) = self.proxy.key_cap_held_back(&config) {
            warnings.push(crate::limits::held_back(wanted, running, self.keys_fit));
        }
        let turned = http3_turned(&listeners.bound, &config);
        // Taken away: gone from the config, or moved, which is gone and added.
        let closing: Vec<String> = listeners
            .bound
            .iter()
            .filter(|bound| bound.draining.is_none())
            .filter(|bound| {
                let kept = config.listeners().iter().find(|l| l.name == bound.name);
                kept.is_none_or(|kept| !bound.keeps_its_sockets_as(kept))
            })
            .map(|bound| bound.name.clone())
            .collect();
        let wanted: Vec<Bound> = config.listeners().iter().map(Bound::from).collect();
        let opening = self.opening(&listeners.bound, &closing, &wanted);
        let unserved = opening.unserved();
        warnings.extend(opening.waiting.iter().map(|(_, said)| said.clone()));
        warnings.extend(opening.refused.iter().map(|(_, said)| said.clone()));
        let mut changes = Changes {
            opened: to_open(&opening.sockets),
            closed: closing.clone(),
            http3: Vec::new(),
        };
        let mut serving: Vec<(String, Vec<std::net::UdpSocket>)> = Vec::new();
        for (name, on) in &turned {
            let Some(bound) = listeners.bound.iter().find(|bound| bound.name == *name) else {
                continue;
            };
            if !on {
                changes.http3.push((name.clone(), None));
            } else if bound.http3_draining.is_some() {
                warnings.push(format!(
                    "listener \"{name}\" has HTTP/3 turned on: it waits for its earlier HTTP/3 to drain"
                ));
            } else {
                match all_datagrams(name, bound.listens_on, self.count, self.port) {
                    Ok(sockets) => {
                        changes
                            .http3
                            .push((name.clone(), Some(bound.listens_on.port())));
                        serving.push((name.clone(), sockets));
                    }
                    Err(failure) => warnings.push(format!(
                        "{failure}: its HTTP/3 is not served, and is tried again at the next config"
                    )),
                }
            }
        }
        let slotted = self
            .proxy
            .reload_with(config, &changes)
            .map_err(|error| error.to_string())?;
        listeners.wanted = wanted;
        listeners.unserved = unserved;
        for (name, slot) in closing.iter().zip(&slotted.closed) {
            self.workers.stop(*slot);
            if let Some(bound) = listeners.bound.iter_mut().find(|b| b.name == *name) {
                bound.draining = Some(0);
            }
        }
        let mut reloaded = Reloaded {
            warnings,
            ..Reloaded::default()
        };
        for (name, port) in &changes.http3 {
            if port.is_some() {
                continue;
            }
            if let Some(bound) = listeners.bound.iter_mut().find(|b| b.name == *name) {
                self.workers.stop_http3(bound.slot);
                bound.http3 = false;
                bound.http3_draining = Some(0);
                reloaded
                    .said
                    .push(format!("listener \"{name}\" no longer serves HTTP/3"));
            }
        }
        for (name, sockets) in serving {
            self.add_http3(listeners, &name, sockets, &mut reloaded);
        }
        self.add(listeners, opening.sockets, &slotted.opened, &mut reloaded);
        Ok(reloaded)
    }

    /// Has the workers serve HTTP/3 on `sockets` for the kept listener `name`.
    fn add_http3(
        &self,
        listeners: &mut Listeners,
        name: &str,
        sockets: Vec<std::net::UdpSocket>,
        reloaded: &mut Reloaded,
    ) {
        let Some(bound) = listeners.bound.iter_mut().find(|b| b.name == name) else {
            return;
        };
        reloaded
            .warnings
            .extend(self.workers.add_http3(bound.slot, name, sockets));
        bound.http3 = true;
        reloaded.said.push(format!(
            "listener \"{name}\" serves HTTP/3 on {}",
            bound.listens_on
        ));
    }

    /// Looks after the listeners that drain: once every worker has closed one's sockets and
    /// none holds a connection of it, its slot is freed, and the listeners that waited for
    /// it are opened and served. What it did.
    fn tend(&self, listeners: &mut Listeners) -> Reloaded {
        for (_, slot, what) in self.workers.closed() {
            let bound = listeners.bound.iter_mut().find(|bound| bound.slot == slot);
            let draining = bound.and_then(|bound| match what {
                Closed::Listener => bound.draining.as_mut(),
                Closed::Http3 => bound.http3_draining.as_mut(),
            });
            if let Some(closed) = draining {
                *closed += 1;
            }
        }
        let mut reloaded = Reloaded::default();
        self.tend_http3(listeners, &mut reloaded);
        let mut freed: Vec<Bound> = Vec::new();
        let drained: Vec<usize> = listeners
            .bound
            .iter()
            .filter(|bound| {
                bound.draining == Some(self.workers.count())
                    && !self.workers.loads.holds_on(bound.slot)
            })
            .map(|bound| bound.slot)
            .collect();
        for slot in drained {
            match self.proxy.free(slot) {
                Ok(()) => {
                    if let Some(at) = listeners.bound.iter().position(|b| b.slot == slot) {
                        let gone = listeners.bound.remove(at);
                        reloaded.drained.push(gone.name.clone());
                        freed.push(gone);
                    }
                }
                Err(error) => reloaded.warnings.push(error.to_string()),
            }
        }
        if freed.is_empty() {
            return reloaded;
        }
        // Only those that waited for what was freed, its name or its address: one refused
        // for want of its port is tried again at the next config, as it was told. Said to
        // wait at the reload, what still waits for another is not said again.
        let waited: Vec<Bound> = listeners
            .wanted
            .iter()
            .filter(|listener| {
                freed.iter().any(|gone| {
                    gone.name == listener.name
                        || (listener.address.port() != 0
                            && (gone.address == listener.address
                                || gone.listens_on == listener.address)
                            && gone.clashes_with(listener))
                })
            })
            .cloned()
            .collect();
        let opening = self.opening(&listeners.bound, &[], &waited);
        listeners.unserved.extend(opening.unserved());
        reloaded
            .warnings
            .extend(opening.refused.iter().map(|(_, said)| said.clone()));
        let changes = Changes {
            opened: to_open(&opening.sockets),
            ..Changes::default()
        };
        match self.proxy.listen(&changes) {
            Ok(slotted) => self.add(listeners, opening.sockets, &slotted.opened, &mut reloaded),
            Err(error) => reloaded.warnings.push(error.to_string()),
        }
        reloaded
    }

    /// Looks after HTTP/3 turned off: once every worker has closed a listener's UDP
    /// sockets, its HTTP/3 has drained, and is opened again if the config that runs wants it.
    fn tend_http3(&self, listeners: &mut Listeners, reloaded: &mut Reloaded) {
        let count = self.workers.count();
        let mut again = Vec::new();
        for bound in &mut listeners.bound {
            if bound.http3_draining != Some(count) {
                continue;
            }
            bound.http3_draining = None;
            reloaded
                .said
                .push(format!("listener \"{}\"'s HTTP/3 has drained", bound.name));
            let wanted = listeners
                .wanted
                .iter()
                .any(|wanted| wanted.name == bound.name && wanted.http3);
            if wanted && bound.draining.is_none() {
                again.push((bound.name.clone(), bound.listens_on));
            }
        }
        for (name, address) in again {
            let sockets = match all_datagrams(&name, address, self.count, self.port) {
                Ok(sockets) => sockets,
                Err(failure) => {
                    reloaded.warnings.push(format!(
                        "{failure}: its HTTP/3 is not served, and is tried again at the next config"
                    ));
                    continue;
                }
            };
            let changes = Changes {
                http3: vec![(name.clone(), Some(address.port()))],
                ..Changes::default()
            };
            match self.proxy.listen(&changes) {
                Ok(_) => self.add_http3(listeners, &name, sockets, reloaded),
                Err(error) => reloaded.warnings.push(error.to_string()),
            }
        }
    }

    /// The listeners of `wanted` that have no sockets served, opened on every worker: none
    /// whose name or address one of `bound` holds, those `closing` names among them.
    fn opening(&self, bound: &[Bound], closing: &[String], wanted: &[Bound]) -> Opening {
        let mut free = self
            .proxy
            .listeners()
            .iter()
            .filter(|slot| slot.is_none())
            .count();
        let goes = |bound: &Bound| bound.draining.is_some() || closing.contains(&bound.name);
        let mut opening = Opening::default();
        for listener in wanted {
            let served = bound
                .iter()
                .any(|bound| bound.name == listener.name && !goes(bound));
            if served {
                continue;
            }
            if bound.iter().any(|bound| bound.name == listener.name) {
                opening.waiting.push((
                    listener.name.clone(),
                    format!(
                        "listener \"{}\" waits for its earlier sockets to drain",
                        listener.name
                    ),
                ));
                continue;
            }
            // A port left to the operating system is one nobody holds yet.
            let held = bound.iter().find(|bound| {
                listener.address.port() != 0
                    && (bound.address == listener.address || bound.listens_on == listener.address)
                    && bound.clashes_with(listener)
            });
            if let Some(holder) = held {
                if goes(holder) {
                    let said = format!(
                        "listener \"{}\" is on {}, which listener \"{}\" holds: it waits for that one to drain",
                        listener.name, listener.address, holder.name
                    );
                    opening.waiting.push((listener.name.clone(), said));
                } else {
                    let said = format!(
                        "listener \"{}\" is on {}, which listener \"{}\" keeps: it is not served until a restart",
                        listener.name, listener.address, holder.name
                    );
                    opening.refused.push((listener.name.clone(), said));
                }
                continue;
            }
            let Some(left) = free.checked_sub(1) else {
                opening.refused.push((
                    listener.name.clone(),
                    format!(
                        "listener \"{}\": every listener's slot is taken: it is not served, and is tried again at the next config",
                        listener.name
                    ),
                ));
                continue;
            };
            let mut added = Bound {
                slot: 0,
                draining: None,
                ..listener.clone()
            };
            match opened(&mut added, self.count, self.port) {
                Ok(sockets) => {
                    free = left;
                    opening.sockets.push((added, sockets));
                }
                Err(failure) => opening.refused.push((
                    listener.name.clone(),
                    format!("{failure}: it is not served, and is tried again at the next config"),
                )),
            }
        }
        opening
    }

    /// Has the workers accept on `opening`'s sockets, in the slots the data plane gave
    /// them, `slots`, and keeps them among `listeners`.
    fn add(
        &self,
        listeners: &mut Listeners,
        opening: Vec<(Bound, Vec<Sockets>)>,
        slots: &[usize],
        reloaded: &mut Reloaded,
    ) {
        for ((mut added, sockets), slot) in opening.into_iter().zip(slots) {
            let taken_on = self.workers.add(*slot, &added.name, sockets);
            added.slot = *slot;
            added.failed = !taken_on.served;
            if taken_on.served {
                listeners.unserved.remove(&added.name);
                reloaded
                    .opened
                    .push((added.name.clone(), added.listens_on, added.also()));
                reloaded.warnings.extend(taken_on.failed);
            } else {
                let why = format!(
                    "listener \"{}\" is not served, and is tried again at the next config: {}",
                    added.name,
                    taken_on.failed.join("; ")
                );
                reloaded.warnings.push(why.clone());
                listeners.unserved.insert(added.name.clone(), why);
            }
            listeners.bound.push(added);
        }
    }
}

/// What the data plane is told of the listeners `opening` opened.
fn to_open(opening: &[(Bound, Vec<Sockets>)]) -> Vec<Opened> {
    opening
        .iter()
        .map(|(added, _)| Opened {
            name: added.name.clone(),
            quic: added.http3.then_some(added.listens_on.port()),
        })
        .collect()
}

/// How a drain ended.
#[derive(Debug, PartialEq, Eq)]
enum Drained {
    /// Every connection went.
    Empty,
    /// Time was up with this many still held.
    OutOfTime(usize),
    /// Told to stop again, with this many still held.
    Stopped(usize),
}

/// What became of the access logs' last records.
#[derive(Debug, PartialEq, Eq)]
enum Logged {
    /// Written.
    Written,
    /// Not all written within the wait.
    OutOfTime,
    /// Not waited for: told to stop again (03 §10).
    Stopped,
}

/// Has the access logs' last records written by `finish`, given up to `within`, unless told
/// to stop: after a drain a second signal stopped, not at all, and while they are being
/// written, at once. A second signal exits at once (03 §10); whatever was not written is
/// lost, and said to be.
fn logs_written(
    how: &Drained,
    stop: &Receiver<Told>,
    within: Duration,
    finish: impl FnOnce(Duration) -> bool + Send + 'static,
) -> Logged {
    if matches!(how, Drained::Stopped(_)) {
        return Logged::Stopped;
    }
    let (done, written) = mpsc::channel();
    // On a thread of its own, so that this one still hears a signal; left behind if one
    // comes, and ended with the process.
    let _writing = thread::spawn(move || {
        let _told = done.send(finish(within));
    });
    let mut listening = true;
    loop {
        match written.recv_timeout(DRAIN_POLL) {
            Ok(true) => return Logged::Written,
            Ok(false) | Err(RecvTimeoutError::Disconnected) => return Logged::OutOfTime,
            Err(RecvTimeoutError::Timeout) => {}
        }
        // With nobody left to say stop, the wait runs its course.
        while listening {
            match stop.try_recv() {
                Ok(Told::Stop) => return Logged::Stopped,
                Ok(Told::Ended(_)) => {}
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => listening = false,
            }
        }
    }
}

/// What the main loop does next.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    /// Looks at the config file again: `every` passed with nothing said.
    Look,
    /// Stops: a signal came.
    Stop,
    /// Fails: something the data plane cannot do without ended ([`crate::essential`]).
    Failed(Ended),
}

/// What `told` says within `every`.
fn next(told: &Receiver<Told>, every: Duration) -> Next {
    match told.recv_timeout(every) {
        Err(RecvTimeoutError::Timeout) => Next::Look,
        Ok(Told::Stop) => Next::Stop,
        Ok(Told::Ended(ended)) => Next::Failed(ended),
        // Never while the loop holds a sender of its own; were it to, nothing could stop it.
        Err(RecvTimeoutError::Disconnected) => Next::Stop,
    }
}

/// Waits until nothing is `held` — no connection, over TCP or QUIC — `within` is up, or
/// `stop` says to stop again; and says the first watched task or thread that panicked
/// meanwhile, which does not cut the drain short.
fn drained(
    held: impl Fn() -> usize,
    stop: &Receiver<Told>,
    within: Duration,
) -> (Drained, Option<Ended>) {
    let until = Instant::now() + within;
    let mut panicked = None;
    loop {
        let held = held();
        if held == 0 {
            return (Drained::Empty, panicked);
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return (Drained::OutOfTime(held), panicked);
        }
        match stop.recv_timeout(DRAIN_POLL.min(left)) {
            Ok(Told::Stop) => return (Drained::Stopped(held), panicked),
            // A panic is remembered; the other workers' requests still finish.
            Ok(Told::Ended(ended)) if !ended.finished => {
                panicked.get_or_insert(ended);
            }
            // With nobody left to say stop, the drain runs its course.
            // What ends as the workers drain, their accepting first, was meant to.
            Ok(Told::Ended(_))
            | Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {}
        }
    }
}

/// Says on `stopping`, from a thread of its own, every time the process is told to stop:
/// Ctrl-C, and on Unix SIGTERM, which is how Kubernetes asks. On Unix it also calls
/// `reopen` at every SIGUSR1, which asks for the access logs' files to be opened again
/// once they have been moved aside, as it asks NGINX and Envoy ([21 §4] in the docs). All
/// are listened for before this returns.
///
/// [21 §4]: ../../../docs/21-access-logs.md
fn signals(stopping: Sender<Told>, reopen: impl Fn() + Send + 'static) -> io::Result<()> {
    let runtime = Builder::new_current_thread().enable_io().build()?;
    let entered = runtime.enter();
    // Each is listened for from here on, between one signal and the next too. A listener
    // made afresh after each signal would miss one sent just after it: a second signal,
    // which is to exit at once, would go unheard.
    #[cfg(unix)]
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    #[cfg(not(unix))]
    let mut interrupt = tokio::signal::windows::ctrl_c()?;
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let mut rotate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1())?;
    #[cfg(not(unix))]
    drop(reopen);
    drop(entered);
    thread::Builder::new()
        .name("signals".to_owned())
        .spawn(move || {
            runtime.block_on(async move {
                loop {
                    std::future::poll_fn(|cx| {
                        #[cfg(unix)]
                        while let std::task::Poll::Ready(Some(())) = rotate.poll_recv(cx) {
                            reopen();
                        }
                        // A signal no longer listened for is one that is not heard; the
                        // others still are, and so is being killed.
                        #[cfg(unix)]
                        if let std::task::Poll::Ready(Some(())) = terminate.poll_recv(cx) {
                            return std::task::Poll::Ready(());
                        }
                        if let std::task::Poll::Ready(Some(())) = interrupt.poll_recv(cx) {
                            return std::task::Poll::Ready(());
                        }
                        std::task::Poll::Pending
                    })
                    .await;
                    if stopping.send(Told::Stop).is_err() {
                        return;
                    }
                }
            });
        })?;
    Ok(())
}

/// Answers scrapes on `socket`, on a small runtime and a thread of their own: what a
/// scraper asks for is added up over every worker's shard, and no worker's time goes on
/// it ([03 §2] in the docs). Our own server serves them, so the thread runs a `LocalSet`
/// as a worker's does. Told on `tell` if it ever ends ([`crate::essential`]).
fn scrapes(
    proxy: Arc<Proxy>,
    socket: std::net::TcpListener,
    tell: &Sender<Told>,
) -> io::Result<()> {
    let runtime = Builder::new_current_thread().enable_all().build()?;
    // The socket is handed to the runtime that is entered, as a worker's are.
    let entered = runtime.enter();
    let socket = TcpListener::from_std(socket)?;
    drop(entered);
    let tell = tell.clone();
    thread::Builder::new()
        .name("metrics".to_owned())
        .spawn(move || {
            let mut essential = Essential::new("the scrape".to_owned(), &tell);
            tokio::task::LocalSet::new().block_on(&runtime, proxy.serve_metrics(socket));
            essential.finished();
        })?;
    Ok(())
}

/// Answers `edgerush tap` on a socket at `path` ([`crate::admin`]), saying each tap as it
/// begins and ends. One that cannot be had is said, and traffic served without: it does not
/// wait on what watches it (08 §4).
#[cfg(unix)]
fn administered(proxy: &Arc<Proxy>, path: &std::path::Path, stderr: &mut impl Write) {
    let shown = path.display();
    let told = |line: &str| say(&mut io::stderr(), format_args!("{line}"));
    match crate::admin::start(Arc::clone(proxy), path, told) {
        Ok(()) => say(stderr, format_args!("the admin socket is {shown}")),
        Err(error) => say(
            stderr,
            format_args!("warning: no admin socket at {shown}, so no `edgerush tap`: {error}"),
        ),
    }
}

/// None is asked for where there are no Unix sockets ([`UsageError::Admin`]).
#[cfg(not(unix))]
fn administered(_proxy: &Arc<Proxy>, _path: &std::path::Path, _stderr: &mut impl Write) {}

/// Answers readiness probes on `socket` ([`edgerush_control_service::health`]), on a small
/// runtime and a thread of their own, as scrapes are, so that a worker saturated with
/// requests cannot make the data plane look unready; 503 until the sender returned says
/// otherwise, and what its connections come to. Told on `tell` if it ever ends
/// ([`crate::essential`]).
fn readiness(
    socket: std::net::TcpListener,
    tell: &Sender<Told>,
) -> io::Result<(
    tokio::sync::watch::Sender<bool>,
    Arc<edgerush_control_service::health::Connections>,
)> {
    let runtime = Builder::new_current_thread().enable_all().build()?;
    // The socket is handed to the runtime that is entered, as the scrapes' is.
    let entered = runtime.enter();
    let socket = TcpListener::from_std(socket)?;
    drop(entered);
    let (ready, answered) = tokio::sync::watch::channel(false);
    let connections = edgerush_control_service::health::Connections::new();
    let counted = Arc::clone(&connections);
    let tell = tell.clone();
    thread::Builder::new()
        .name("readiness".to_owned())
        .spawn(move || {
            let mut essential = Essential::new("the readiness probe's listener".to_owned(), &tell);
            runtime.block_on(edgerush_control_service::health::serve(
                socket,
                answered,
                edgerush_control_service::health::DEADLINE,
                counted,
                std::future::pending(),
            ));
            essential.finished();
        })?;
    Ok((ready, connections))
}

/// Probes the upstreams that ask for health checks, on a runtime and a thread of their
/// own: a worker saturated with requests must not starve the checks that decide where
/// its requests go ([03 §6] in the docs). Told on `tell` if it ever ends
/// ([`crate::essential`]).
fn health_checks(proxy: Arc<Proxy>, tell: &Sender<Told>) -> io::Result<()> {
    let runtime = Builder::new_current_thread().enable_all().build()?;
    let tell = tell.clone();
    thread::Builder::new()
        .name("health".to_owned())
        .spawn(move || {
            let mut essential = Essential::new("the health checker".to_owned(), &tell);
            tokio::task::LocalSet::new().block_on(&runtime, proxy.check_health());
            essential.finished();
        })?;
    Ok(())
}

/// Follows the namespaces the running config's discovered upstreams are in, through `api`,
/// on a thread and runtime of its own, as the health checks are (03 §6); what fails is said
/// on stderr with its namespace.
fn kubernetes(proxy: Arc<Proxy>, api: ApiServer, tell: &Sender<Told>) -> io::Result<()> {
    let runtime = Builder::new_current_thread().enable_all().build()?;
    let tell = tell.clone();
    thread::Builder::new()
        .name("kubernetes".to_owned())
        .spawn(move || {
            let mut essential = Essential::new("the EndpointSlice watch".to_owned(), &tell);
            let follows = proxy.follow_kubernetes(api, |namespace, failure| {
                say(
                    &mut io::stderr(),
                    format_args!("EndpointSlices of namespace {namespace}: {failure}"),
                );
            });
            tokio::task::LocalSet::new().block_on(&runtime, follows);
            essential.finished();
        })?;
    Ok(())
}

/// What the data plane refuses to send to beside the ranges none sends to (03 §6): the pod's
/// own addresses, `pod_ips` as the Downward API gives `status.podIPs`, comma-separated; and
/// the API server's, `api_server` as a pod is given it. What is not an address is passed
/// over: outside a cluster there are none, and in `pod_ips` it is said ([`own_unknown`]).
fn denied(pod_ips: Option<&str>, api_server: Option<&str>) -> edgerush_proxy::egress::Denied {
    edgerush_proxy::egress::Denied {
        own: pod_ips
            .into_iter()
            .flat_map(|ips| ips.split(','))
            .filter_map(|ip| ip.trim().parse().ok())
            .collect(),
        api_server: api_server.and_then(|host| host.trim().parse().ok()),
        gateway: Vec::new(),
    }
}

/// What is said of a config that sets the experimental switch off default-deny egress, at
/// each config that sets it (03 §6).
fn unrestricted(config: &Compiled) -> Option<&'static str> {
    config.data_plane().unrestricted_egress.then_some(
        "data_plane.experimental_unrestricted_egress is set: addresses discovered or resolved are sent to whatever they are, loopback, link-local and the gateway's own pods among them; for development alone",
    )
}

/// How often the requests a limit let through without a key are said, at most (06 §2).
const UNKEYED_EVERY: Duration = Duration::from_secs(60);

/// What was last said of the requests each limit let through without a key: when, and how
/// many each had let through by then.
struct Unkeyed {
    said: Instant,
    counts: HashMap<String, u64>,
}

impl From<Instant> for Unkeyed {
    fn from(now: Instant) -> Self {
        Self {
            said: now,
            counts: HashMap::new(),
        }
    }
}

impl Unkeyed {
    /// Says, once [`UNKEYED_EVERY`] has gone by, each limit of `now_counts` that let
    /// requests through without a key since: a line a limit, however many there were.
    fn say(&mut self, now_counts: &[edgerush_proxy::Unkeyed], now: Instant, out: &mut impl Write) {
        if now.duration_since(self.said) < UNKEYED_EVERY {
            return;
        }
        let minutes = now.duration_since(self.said).as_secs() / 60;
        self.said = now;
        for limit in now_counts {
            let before = self.counts.insert(limit.limit.clone(), limit.count);
            let since = limit.count.saturating_sub(before.unwrap_or(0));
            if since == 0 {
                continue;
            }
            let plural = if since == 1 { "" } else { "s" };
            let span = if minutes <= 1 {
                "the last minute".to_owned()
            } else {
                format!("the last {minutes} minutes")
            };
            say(
                out,
                format_args!(
                    "rate limit \"{}\": {since} request{plural} in {span} had no {}; let through uncounted",
                    limit.limit, limit.key
                ),
            );
        }
    }
}

/// What a config is warned of whenever it runs, at the start or a reload: egress left
/// unrestricted, each limit that counts nothing, and what two of its sets both hold, set
/// aside in each (03 §5).
fn warnings_of(config: &Compiled) -> Vec<String> {
    let mut warnings: Vec<String> = unrestricted(config)
        .map(ToOwned::to_owned)
        .into_iter()
        .collect();
    warnings.extend(unplaced(config));
    warnings.extend(config.clashes().iter().map(ToString::to_string));
    warnings
}

/// What is said of each limit keyed by what an authentication establishes that is on no
/// rule whose requests pass it: left off every other rule, it counts nothing (07 §2).
fn unplaced(config: &Compiled) -> Vec<String> {
    config
        .unplaced_limits()
        .iter()
        .map(|(limit, needs)| {
            let what = match needs {
                edgerush_config::AuthMethod::Jwt => "a JSON Web Token",
                edgerush_config::AuthMethod::ApiKey => "an API key",
                edgerush_config::AuthMethod::Basic => "basic authentication",
                edgerush_config::AuthMethod::Certificate => "a client certificate",
                edgerush_config::AuthMethod::External => "an external authorization service",
            };
            format!(
                "rate limit \"{limit}\" is keyed by what {what} establishes, and no rule it is named for asks for one: it counts nothing"
            )
        })
        .collect()
}

/// What is said of the pod's own addresses as `pod_ips` gives them (03 §6): each entry that
/// is not an IP address, which is passed over; and, for a data plane in a cluster that read
/// none, that it sends to its own until something else names them. Outside a cluster there
/// is no pod, and nothing in `POD_IPS` is expected.
fn own_unknown(pod_ips: Option<&str>, in_cluster: bool) -> Vec<String> {
    let (read, unread): (Vec<&str>, Vec<&str>) = pod_ips
        .into_iter()
        .flat_map(|ips| ips.split(','))
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .partition(|entry| entry.parse::<std::net::IpAddr>().is_ok());
    let mut said: Vec<String> = unread
        .iter()
        .map(|entry| {
            format!(
                "POD_IPS holds `{entry}`, which is not an IP address: it is passed over (03 §6)"
            )
        })
        .collect();
    if in_cluster && read.is_empty() {
        let given = if unread.is_empty() {
            "is not set"
        } else {
            "holds no IP address"
        };
        said.push(format!(
            "POD_IPS {given}: the pod's own addresses are not refused as upstream endpoints until the control plane names them; set it from status.podIPs (03 §6)"
        ));
    }
    said
}

/// Resolves the names the running config's upstreams resolve, of the nameservers
/// `/etc/resolv.conf` lists, on a thread and runtime of its own, as EndpointSlices are
/// followed (03 §6); what fails is said on stderr with its name.
fn resolver(proxy: Arc<Proxy>, tell: &Sender<Told>) -> io::Result<()> {
    let runtime = Builder::new_current_thread().enable_all().build()?;
    let tell = tell.clone();
    thread::Builder::new()
        .name("resolver".to_owned())
        .spawn(move || {
            let mut essential = Essential::new("the resolver".to_owned(), &tell);
            let wanted = proxy.names();
            let resolving = crate::resolver::resolve_names(
                wanted,
                crate::resolver::system_nameservers(),
                crate::resolver::Pace::default(),
                move |name, addresses| {
                    proxy
                        .reresolve([(name.to_owned(), addresses)])
                        .map(|_| ())
                        .map_err(|error| error.to_string())
                },
                |name, failure| {
                    say(&mut io::stderr(), format_args!("name {name}: {failure}"));
                },
            );
            tokio::task::LocalSet::new().block_on(&runtime, resolving);
            essential.finished();
        })?;
    Ok(())
}

/// Waits until every namespace the running config follows has been listed once, and every
/// name it resolves looked up once, or for `most` at most, [`FIRST_LISTS`] when it runs:
/// [`Next::Look`] then, or what the main loop was told meanwhile.
fn first_lists(proxy: &Proxy, told: &Receiver<Told>, most: Duration) -> Next {
    let until = Instant::now() + most;
    while (!proxy.unlisted().is_empty() || !proxy.unresolved().is_empty()) && Instant::now() < until
    {
        match next(told, FIRST_LISTS_POLL) {
            Next::Look => {}
            other => return other,
        }
    }
    Next::Look
}

/// What the proxy calls if its rate-limiting thread fails, a thread it starts itself when a
/// rule first limits: the main loop told, as a guard tells it ([`crate::essential`]).
fn rate_limits_failed(tell: &Sender<Told>) -> impl Fn() + Send + Sync + 'static {
    let tell = tell.clone();
    move || {
        let ended = Ended {
            what: "the rate-limiting thread".to_owned(),
            finished: false,
        };
        // With nobody left to tell, the process is ending anyway.
        let _told = tell.send(Told::Ended(ended));
    }
}

/// A listener that has sockets, or that a config has and is to.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Bound {
    name: String,
    /// Its slot ([`Proxy::listeners`]).
    slot: usize,
    /// Taken away and draining: how many workers have closed its sockets.
    draining: Option<usize>,
    /// Its HTTP/3 turned off and draining: how many workers have closed its UDP sockets.
    http3_draining: Option<usize>,
    /// No worker could take its sockets on, which are closed: it holds its slot and is not
    /// served, until the next config takes it away and has it opened again.
    failed: bool,
    /// The address the config gave it then: what a later config's is compared with.
    address: SocketAddr,
    /// The address its socket has, which is another when the config left the port to the
    /// operating system.
    listens_on: SocketAddr,
    /// It serves HTTP/3 as well, on the same port over UDP.
    http3: bool,
    /// A `udp` listener, whose one socket is UDP's (24 §3).
    udp: bool,
}

impl From<&edgerush_config::CompiledListener> for Bound {
    fn from(listener: &edgerush_config::CompiledListener) -> Self {
        Self {
            name: listener.name.clone(),
            slot: 0,
            draining: None,
            http3_draining: None,
            failed: false,
            address: listener.address,
            listens_on: listener.address,
            http3: listener.http3.is_some(),
            udp: listener.protocol == edgerush_config::Protocol::Udp,
        }
    }
}

impl Bound {
    /// Whether `listener`, of its name in a new config, is served on its sockets: on the
    /// same address and the same transport. One moved, or turned between `udp` and a
    /// TCP-based protocol, is one gone and one added (03 §10), as is one that failed.
    fn keeps_its_sockets_as(&self, listener: &edgerush_config::CompiledListener) -> bool {
        !self.failed
            && self.address == listener.address
            && self.udp == (listener.protocol == edgerush_config::Protocol::Udp)
    }

    /// Whether its sockets and `other`'s, on one address, would be on one port of one
    /// transport: TCP for every listener but a `udp` one, UDP for that one and for HTTP/3,
    /// draining HTTP/3 among it. A `udp` listener and a TCP-based one share an address
    /// (24 §2).
    fn clashes_with(&self, other: &Self) -> bool {
        let tcp = |bound: &Self| !bound.udp;
        let udp = |bound: &Self| bound.udp || bound.http3 || bound.http3_draining.is_some();
        (tcp(self) && tcp(other)) || (udp(self) && udp(other))
    }

    /// What is said of it after its address: the transport it is on, where that is not
    /// TCP's alone.
    fn also(&self) -> &'static str {
        if self.udp {
            ", over UDP"
        } else if self.http3 {
            ", HTTP/3 too"
        } else {
            ""
        }
    }
}

/// Every worker's sockets for `listener`, in the workers' order: a port the operating
/// system chose for the first is the port of those after it, which `listener` is told.
fn opened(
    listener: &mut Bound,
    workers: NonZeroUsize,
    port: Port,
) -> Result<Vec<Sockets>, Failure> {
    let mut sockets = Vec::with_capacity(workers.get());
    for _ in 0..workers.get() {
        let what = format!("listener \"{}\"", listener.name);
        let asked = listener.listens_on;
        if listener.udp {
            let socket = datagrams(asked, port).map_err(|error| Failure::Listen {
                what,
                address: asked,
                error,
            })?;
            listener.listens_on = socket.local_addr().unwrap_or(asked);
            sockets.push(Sockets::Datagrams(socket));
            continue;
        }
        let (socket, udp) = if listener.http3 {
            let (socket, udp) = listen_both(asked, port).map_err(|refused| match refused {
                Refused::Tcp(error) => Failure::Listen {
                    what,
                    address: asked,
                    error,
                },
                Refused::Udp(address, error) => Failure::Listen {
                    what: format!("listener \"{}\" (HTTP/3)", listener.name),
                    address,
                    error,
                },
            })?;
            (socket, Some(udp))
        } else {
            (open(what, asked, port)?, None)
        };
        listener.listens_on = socket.local_addr().unwrap_or(asked);
        sockets.push(Sockets::Stream(socket, udp));
    }
    Ok(sockets)
}

fn open(what: String, address: SocketAddr, port: Port) -> Result<std::net::TcpListener, Failure> {
    listen(address, port).map_err(|error| Failure::Listen {
        what,
        address,
        error,
    })
}

/// The listeners `config` keeps where they were whose HTTP/3 it turns on (`true`) or off:
/// their UDP sockets alone are opened or closed. One it moves is drained and opened anew,
/// HTTP/3 and all.
fn http3_turned(bound: &[Bound], config: &Compiled) -> Vec<(String, bool)> {
    config
        .listeners()
        .iter()
        .filter_map(|listener| {
            let kept = bound.iter().find(|bound| {
                bound.name == listener.name
                    && bound.draining.is_none()
                    && bound.keeps_its_sockets_as(listener)
            })?;
            let on = listener.http3.is_some();
            (kept.http3 != on).then(|| (listener.name.clone(), on))
        })
        .collect()
}

/// Every worker's UDP socket for the listener `name`'s HTTP/3, on `address`, the port its
/// TCP sockets have, in the workers' order.
fn all_datagrams(
    name: &str,
    address: SocketAddr,
    workers: NonZeroUsize,
    port: Port,
) -> Result<Vec<std::net::UdpSocket>, Failure> {
    (0..workers.get())
        .map(|_| {
            datagrams(address, port).map_err(|error| Failure::Listen {
                what: format!("listener \"{name}\" (HTTP/3)"),
                address,
                error,
            })
        })
        .collect()
}

/// A line for whoever runs the harness. With nobody there to read it, it runs on.
fn say(stderr: &mut impl Write, line: std::fmt::Arguments<'_>) {
    let _nobody_reads = writeln!(stderr, "{line}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use edgerush_config::{Config, compile};
    use edgerush_proxy::connections::Loads;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn parsed(args: &[&str]) -> Result<Parsed, UsageError> {
        parse(args.iter().map(ToString::to_string))
    }

    /// The first receive size the start takes for a data plane's pod's is the one the
    /// operator has the pod set.
    #[test]
    fn the_start_expects_the_first_receive_size_the_pod_sets() {
        let rmem = edgerush_planes::objects::PROXY_TCP_RMEM;
        let second: usize = rmem.split(' ').nth(1).unwrap().parse().unwrap();
        assert_eq!(second, edgerush_proxy::sockets::FIRST_RECEIVE);
    }

    #[test]
    fn a_config_that_unrestricts_egress_says_so() {
        let config = |data_plane: &str| {
            let config: Config = serde_saphyr::from_str(&format!(
                "listeners: {{}}
routes: []
upstreams: {{}}
{data_plane}"
            ))
            .unwrap();
            compile(&config).unwrap()
        };
        assert_eq!(unrestricted(&config("")), None);
        assert_eq!(
            unrestricted(&config(
                "data_plane: { experimental_unrestricted_egress: false }"
            )),
            None
        );
        let on = config("data_plane: { experimental_unrestricted_egress: true }");
        assert_eq!(
            unrestricted(&on),
            Some(
                "data_plane.experimental_unrestricted_egress is set: addresses discovered or resolved are sent to whatever they are, loopback, link-local and the gateway's own pods among them; for development alone"
            )
        );
    }

    /// The requests a limit let through without a key are said once a minute at most, a line
    /// a limit that let any through since, and nothing for one that let none.
    #[test]
    fn requests_let_through_without_a_key_are_said_once_a_minute() {
        let start = Instant::now();
        let mut unkeyed = Unkeyed::from(start);
        let counts = |tenant: u64, other: u64| {
            vec![
                edgerush_proxy::Unkeyed {
                    limit: "per-tenant".to_owned(),
                    key: r#"auth.claims["tenant"]"#.to_owned(),
                    count: tenant,
                },
                edgerush_proxy::Unkeyed {
                    limit: "per-client".to_owned(),
                    key: "client".to_owned(),
                    count: other,
                },
            ]
        };
        let said = |unkeyed: &mut Unkeyed, counts: &[edgerush_proxy::Unkeyed], at: u64| {
            let mut out = Vec::new();
            unkeyed.say(counts, start + Duration::from_secs(at), &mut out);
            String::from_utf8(out).unwrap()
        };
        assert_eq!(
            said(&mut unkeyed, &counts(37, 0), 30),
            "",
            "not yet a minute"
        );
        assert_eq!(
            said(&mut unkeyed, &counts(37, 0), 60),
            "rate limit \"per-tenant\": 37 requests in the last minute had no auth.claims[\"tenant\"]; let through uncounted\n"
        );
        assert_eq!(said(&mut unkeyed, &counts(37, 0), 125), "", "none since");
        assert_eq!(
            said(&mut unkeyed, &counts(38, 0), 186),
            "rate limit \"per-tenant\": 1 request in the last minute had no auth.claims[\"tenant\"]; let through uncounted\n"
        );
        assert_eq!(
            said(&mut unkeyed, &counts(40, 0), 330),
            "rate limit \"per-tenant\": 2 requests in the last 2 minutes had no auth.claims[\"tenant\"]; let through uncounted\n"
        );
    }

    /// A limit keyed by what an authentication establishes, named only where none is asked
    /// for, is said to count nothing, with the authentication it waits for.
    #[test]
    fn a_limit_left_off_every_rule_says_so() {
        let yaml = r#"
listeners: { web: { address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate } }
routes:
  - name: api
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
upstreams: { u: { load_balancer: p2c, endpoints: { listed: [] } } }
"#;
        let mut config: Config = serde_saphyr::from_str(yaml).unwrap();
        config.limits = Some(
            serde_saphyr::from_str(
                "global: { rate_limits: [per-client, per-key] }
limits:
  - { name: per-client, key: client, model: { bucket: { rate: 1/s, burst: 1 } } }
  - { name: per-key, key: auth.api_key, model: { bucket: { rate: 1/s, burst: 1 } } }
",
            )
            .unwrap(),
        );
        assert_eq!(
            unplaced(&compile(&config).unwrap()),
            [
                "rate limit \"per-key\" is keyed by what an API key establishes, and no rule it is named for asks for one: it counts nothing"
            ]
        );
    }

    /// What two of a config's sets both hold is warned of, at the start and at each
    /// reload: those requests are refused, the rest served (03 §5).
    #[test]
    fn what_two_sets_hold_is_warned_of() {
        let yaml = r#"
listeners: { web: { address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate } }
routes:
  - name: api
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
upstreams: { u: { load_balancer: p2c, endpoints: { listed: [] } } }
"#;
        let mut config: Config = serde_saphyr::from_str(yaml).unwrap();
        for set in ["blog", "shop"] {
            config
                .api_keys
                .insert(set.to_owned(), format!("acme:{:064x}\n", set.len()));
        }
        assert_eq!(
            warnings_of(&compile(&config).unwrap()),
            [
                "the caller `acme` is in the sets of API keys `blog` and `shop`: set aside in both, its keys refused"
            ]
        );
    }

    #[test]
    fn a_data_plane_in_a_cluster_not_given_its_own_addresses_says_so() {
        let unset = [
            "POD_IPS is not set: the pod's own addresses are not refused as upstream endpoints until the control plane names them; set it from status.podIPs (03 §6)",
        ];
        assert_eq!(own_unknown(None, true), unset);
        assert_eq!(own_unknown(Some(" , "), true), unset);
        assert!(own_unknown(None, false).is_empty());
        assert!(own_unknown(Some("10.244.0.5"), true).is_empty());
    }

    /// An entry of `POD_IPS` that is not an IP address is said and passed over: the others
    /// are still refused, and with none left the pod's own are said not to be.
    #[test]
    fn an_entry_of_pod_ips_that_is_not_an_address_is_said() {
        let unread =
            "POD_IPS holds `10.244.0.6/24`, which is not an IP address: it is passed over (03 §6)";
        let pod_ips = Some("10.244.0.5, 10.244.0.6/24,,fd00:10:244::5");
        assert_eq!(own_unknown(pod_ips, true), [unread]);
        assert_eq!(denied(pod_ips, None).own.len(), 2);
        assert_eq!(
            own_unknown(Some("10.244.0.6/24"), true),
            [
                unread,
                "POD_IPS holds no IP address: the pod's own addresses are not refused as upstream endpoints until the control plane names them; set it from status.podIPs (03 §6)",
            ]
        );
        assert_eq!(own_unknown(Some("10.244.0.6/24"), false), [unread]);
    }

    #[test]
    fn the_pods_own_and_the_api_servers_addresses_are_read_from_the_environment() {
        let both = denied(Some("10.244.0.5,fd00:10:244::5"), Some("10.96.0.1"));
        assert_eq!(
            both.own,
            [
                "10.244.0.5".parse::<std::net::IpAddr>().unwrap(),
                "fd00:10:244::5".parse().unwrap()
            ]
        );
        assert_eq!(both.api_server, Some("10.96.0.1".parse().unwrap()));
        let one = denied(Some("10.244.0.5"), Some("fd00::1"));
        assert_eq!(one.own.len(), 1);
        assert_eq!(one.api_server, Some("fd00::1".parse().unwrap()));
        assert_eq!(
            denied(None, None),
            edgerush_proxy::egress::Denied::default()
        );
        assert_eq!(
            denied(Some(" , not-an-address,"), Some("kubernetes.default")),
            edgerush_proxy::egress::Denied::default()
        );
    }

    /// A data plane holds until each name it resolves has been looked up, for so long at
    /// most, and then holds no more.
    #[test]
    fn it_holds_for_the_first_answer_for_each_name_for_so_long_at_most() {
        let config: Config = serde_saphyr::from_str(
            "listeners: {}\nroutes: []\nupstreams:\n  web: { load_balancer: p2c, endpoints: { dns: \"web.shop.svc.cluster.local:8080\" } }\n",
        )
        .unwrap();
        let proxy = Proxy::new(compile(&config).unwrap(), NonZeroUsize::MIN).unwrap();
        let (_tell, told) = mpsc::channel();
        let held = Instant::now();
        assert!(matches!(
            first_lists(&proxy, &told, Duration::from_millis(300)),
            Next::Look
        ));
        assert!(
            held.elapsed() >= Duration::from_millis(300),
            "it did not hold"
        );
        proxy
            .reresolve([("web.shop.svc.cluster.local".to_owned(), Some(Vec::new()))])
            .unwrap();
        let held = Instant::now();
        assert!(matches!(
            first_lists(&proxy, &told, Duration::from_secs(10)),
            Next::Look
        ));
        assert!(held.elapsed() < Duration::from_secs(1), "it held on");
    }

    #[test]
    fn a_config_is_all_that_is_needed() {
        let options = Options {
            source: Source::File(PathBuf::from("dev.yaml")),
            metrics: None,
            health: None,
            admin: None,
            workers: None,
            accept: Accept::Balanced,
            limits: H1Limits::default(),
        };
        assert_eq!(
            parsed(&["--config", "dev.yaml"]),
            Ok(Parsed::Run(Box::new(options)))
        );
    }

    #[test]
    fn the_bounds_on_idle_connections_are_as_the_command_line_says() {
        // There is no configuration for these; what a benchmark needs is to hold both
        // clients to the same ones, and to be able to say which they were.
        let options = Options {
            source: Source::File(PathBuf::from("dev.yaml")),
            metrics: None,
            health: None,
            admin: None,
            workers: None,
            accept: Accept::Balanced,
            limits: H1Limits {
                idle_per_destination: 64,
                idle_total: 512,
                ..H1Limits::default()
            },
        };
        assert_eq!(
            parsed(&[
                "--config",
                "dev.yaml",
                "--idle-per-destination",
                "64",
                "--idle-total",
                "512",
            ]),
            Ok(Parsed::Run(Box::new(options)))
        );
        // Keeping none is a number like any other; a number it is not, is not.
        assert!(matches!(
            parsed(&["--config", "dev.yaml", "--idle-per-destination", "0"]),
            Ok(Parsed::Run(_))
        ));
        assert_eq!(
            parsed(&["--config", "dev.yaml", "--idle-total", "many"]),
            Err(UsageError::Idle("--idle-total", "many".to_owned()))
        );
        assert_eq!(
            parsed(&[
                "--config",
                "dev.yaml",
                "--idle-total",
                "1",
                "--idle-total",
                "2"
            ]),
            Err(UsageError::Twice("--idle-total"))
        );
    }

    #[test]
    fn the_workers_are_as_the_command_line_says() {
        let options = Options {
            source: Source::File(PathBuf::from("dev.yaml")),
            metrics: None,
            health: None,
            admin: None,
            workers: NonZeroUsize::new(4),
            accept: Accept::Balanced,
            limits: H1Limits::default(),
        };
        assert_eq!(
            parsed(&["--config", "dev.yaml", "--workers", "4"]),
            Ok(Parsed::Run(Box::new(options)))
        );
    }

    #[test]
    fn metrics_are_served_where_the_command_line_says() {
        let options = Options {
            source: Source::File(PathBuf::from("dev.yaml")),
            metrics: Some("[::]:9090".parse().unwrap()),
            health: None,
            admin: None,
            workers: None,
            accept: Accept::Balanced,
            limits: H1Limits::default(),
        };
        assert_eq!(
            parsed(&["--metrics", "[::]:9090", "--config", "dev.yaml"]),
            Ok(Parsed::Run(Box::new(options)))
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_admin_socket_is_where_the_command_line_says() {
        let Ok(Parsed::Run(options)) = parsed(&["--admin", "a.sock", "--config", "dev.yaml"])
        else {
            panic!("not taken");
        };
        assert_eq!(options.admin, Some(PathBuf::from("a.sock")));
        assert_eq!(
            parsed(&["--config", "dev.yaml", "--admin", "a", "--admin", "b"]),
            Err(UsageError::Twice("--admin"))
        );
    }

    #[cfg(not(unix))]
    #[test]
    fn an_admin_socket_is_refused_where_there_are_none() {
        assert_eq!(
            parsed(&["--config", "dev.yaml", "--admin", "a.sock"]),
            Err(UsageError::Admin)
        );
    }

    #[test]
    fn readiness_is_answered_where_the_command_line_says() {
        let options = Options {
            source: Source::File(PathBuf::from("dev.yaml")),
            metrics: None,
            health: Some("[::]:9091".parse().unwrap()),
            admin: None,
            workers: None,
            accept: Accept::Balanced,
            limits: H1Limits::default(),
        };
        assert_eq!(
            parsed(&["--health", "[::]:9091", "--config", "dev.yaml"]),
            Ok(Parsed::Run(Box::new(options)))
        );
        assert_eq!(
            parsed(&["--config", "dev.yaml", "--health", "localhost:9091"]),
            Err(UsageError::Address("localhost:9091".to_owned()))
        );
        assert_eq!(
            parsed(&["--config", "dev.yaml", "--health"]),
            Err(UsageError::NoValue("--health"))
        );
        assert_eq!(
            parsed(&[
                "--config",
                "dev.yaml",
                "--health",
                "[::]:9091",
                "--health",
                "[::]:9092"
            ]),
            Err(UsageError::Twice("--health"))
        );
    }

    #[test]
    fn connections_are_balanced_unless_they_are_left_to_the_kernel() {
        let config = ["--config", "dev.yaml"];
        let Ok(Parsed::Run(options)) = parsed(&[&config[..], &["--accept", "kernel"]].concat())
        else {
            panic!("a command line that can be run");
        };
        assert_eq!(options.accept, Accept::Kernel);
        let Ok(Parsed::Run(options)) = parsed(&[&config[..], &["--accept", "balanced"]].concat())
        else {
            panic!("a command line that can be run");
        };
        assert_eq!(options.accept, Accept::Balanced);
        assert_eq!(
            parsed(&[&config[..], &["--accept", "luck"]].concat()),
            Err(UsageError::Accept("luck".to_owned()))
        );
    }

    #[test]
    fn an_address_that_cannot_be_listened_on_is_refused() {
        assert_eq!(
            parsed(&["--config", "dev.yaml", "--metrics", "localhost:9090"]),
            Err(UsageError::Address("localhost:9090".to_owned()))
        );
    }

    #[test]
    fn the_config_comes_from_a_file_or_a_control_plane_never_both() {
        let stream = [
            "--control-plane",
            "edgerush-control.edgerush.svc:9443",
            "--certificate",
            "c",
            "--key",
            "k",
            "--authorities",
            "a",
        ];
        let Ok(Parsed::Run(options)) = parsed(&stream) else {
            panic!("not run")
        };
        assert_eq!(
            options.source,
            Source::ControlPlane(Stream {
                address: "edgerush-control.edgerush.svc:9443".to_owned(),
                files: Files {
                    certificate: PathBuf::from("c"),
                    key: PathBuf::from("k"),
                    authorities: PathBuf::from("a"),
                },
            })
        );
        let mut both = vec!["--config", "a.yaml"];
        both.extend(stream);
        assert_eq!(parsed(&both), Err(UsageError::Both));
        // Each of the stream's four left out.
        for left_out in 0..4 {
            let args: Vec<&str> = stream
                .chunks(2)
                .enumerate()
                .filter(|(i, _)| *i != left_out)
                .flat_map(|(_, pair)| pair.iter().copied())
                .collect();
            assert_eq!(parsed(&args), Err(UsageError::Stream), "{args:?}");
        }
        for address in ["edgerush-control", "edgerush-control:port", "[::1]:99999"] {
            assert_eq!(
                parsed(&["--control-plane", address]),
                Err(UsageError::ControlPlane(address.to_owned()))
            );
        }
        assert_eq!(
            parsed(&["--key", "k", "--key", "l"]),
            Err(UsageError::Twice("--key"))
        );
    }

    #[test]
    fn help_is_help_wherever_it_stands() {
        assert_eq!(parsed(&["--help"]), Ok(Parsed::Help));
        assert_eq!(parsed(&["--config", "dev.yaml", "-h"]), Ok(Parsed::Help));
    }

    #[test]
    fn a_command_line_that_cannot_be_acted_on_is_refused() {
        assert_eq!(parsed(&[]), Err(UsageError::NoConfig));
        assert_eq!(
            parsed(&["--metrics", "[::]:9090"]),
            Err(UsageError::NoConfig)
        );
        assert_eq!(parsed(&["--config"]), Err(UsageError::NoValue("--config")));
        assert_eq!(
            parsed(&["--config", "a.yaml", "--metrics"]),
            Err(UsageError::NoValue("--metrics"))
        );
        assert_eq!(
            parsed(&["--config", "a.yaml", "--config", "b.yaml"]),
            Err(UsageError::Twice("--config"))
        );
        assert_eq!(
            parsed(&["a.yaml"]),
            Err(UsageError::Unexpected("a.yaml".to_owned()))
        );
        assert_eq!(
            parsed(&["--config", "a.yaml", "--accept"]),
            Err(UsageError::NoValue("--accept"))
        );
        assert_eq!(
            parsed(&["--config", "a.yaml", "--workers", "1", "--workers", "2"]),
            Err(UsageError::Twice("--workers"))
        );
        for workers in ["0", "-1", "many"] {
            assert_eq!(
                parsed(&["--config", "a.yaml", "--workers", workers]),
                Err(UsageError::Workers(workers.to_owned()))
            );
        }
    }

    #[test]
    fn a_usage_error_comes_with_the_usage_and_its_exit_status() {
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let status = command(["--bogus".to_owned()].into_iter(), &mut stdout, &mut stderr);
        assert_eq!(status, crate::EXIT_USAGE);
        assert!(stdout.is_empty());
        let stderr = String::from_utf8(stderr).unwrap();
        assert!(stderr.starts_with("error: unexpected argument '--bogus'"));
        assert!(stderr.contains(USAGE));
    }

    fn listeners(listeners: &[(&str, &str)]) -> Compiled {
        let mut yaml = String::from("routes: []\nupstreams: {}\nlisteners:\n");
        for (name, address) in listeners {
            yaml += &format!(
                "  {name}: {{ address: \"{address}\", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}\n"
            );
        }
        let config: Config = serde_saphyr::from_str(&yaml).unwrap();
        compile(&config).unwrap()
    }

    /// Whether the UDP socket at `address` answers a QUIC client with a version negotiation
    /// within `wait`: what an HTTP/3 listener answers a version nobody speaks.
    fn negotiates(address: SocketAddr, wait: Duration) -> bool {
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_read_timeout(Some(wait)).unwrap();
        let mut datagram = vec![0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8];
        datagram.extend([1; 8]);
        datagram.push(8);
        datagram.extend([2; 8]);
        datagram.resize(1200, 0);
        if client.send_to(&datagram, address).is_err() {
            return false;
        }
        let mut answer = [0; 1500];
        let Ok((read, _)) = client.recv_from(&mut answer) else {
            return false;
        };
        read > 5 && answer[0] & 0x80 != 0 && answer[1..5] == [0; 4]
    }

    fn with_http3(address: SocketAddr) -> Bound {
        Bound {
            name: "secure".to_owned(),
            slot: 0,
            draining: None,
            http3_draining: None,
            failed: false,
            address,
            listens_on: address,
            http3: true,
            udp: false,
        }
    }

    /// A listener whose HTTP/3 cannot have its port is refused as HTTP/3, at that port.
    #[test]
    fn a_listener_whose_udp_port_is_taken_is_refused_for_http3() {
        // A port free over TCP as well, its TCP side let go just before the listener takes
        // it: a UDP port drawn alone may be one whose TCP side another test holds, which
        // refuses the listener for its TCP port first (#318).
        let (tcp, taken) = listen_both("127.0.0.1:0".parse().unwrap(), Port::Own).unwrap();
        drop(tcp);
        let named = taken.local_addr().unwrap();
        let refused = opened(&mut with_http3(named), NonZeroUsize::MIN, Port::Own).unwrap_err();
        let Failure::Listen { what, address, .. } = refused else {
            panic!("not refused a socket: {refused}");
        };
        assert_eq!(what, "listener \"secure\" (HTTP/3)");
        assert_eq!(address, named);
    }

    /// One whose TCP port is taken is refused as the listener, HTTP/3 or not.
    #[test]
    fn a_listener_whose_tcp_port_is_taken_is_refused_for_itself() {
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let named = taken.local_addr().unwrap();
        let refused = opened(&mut with_http3(named), NonZeroUsize::MIN, Port::Own).unwrap_err();
        let Failure::Listen { what, address, .. } = refused else {
            panic!("not refused a socket: {refused}");
        };
        assert_eq!(what, "listener \"secure\"");
        assert_eq!(address, named);
    }

    /// A listener serving HTTP/3 that a config turns to `udp` on its address is taken away
    /// whole, its HTTP/3 with it: not turned off as well, as if its TCP side were kept.
    #[test]
    fn http3_is_not_turned_off_for_a_listener_turned_to_udp() {
        let address: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let yaml = format!(
            "routes: []\nupstreams: {{}}\nlisteners:\n  secure: {{ address: \"{address}\", protocol: udp, session_idle_seconds: 1 }}\n"
        );
        let config = compile(&serde_saphyr::from_str(&yaml).unwrap()).unwrap();
        let bound = with_http3(address);
        assert!(!bound.keeps_its_sockets_as(&config.listeners()[0]));
        assert_eq!(http3_turned(&[bound], &config), Vec::new());
    }

    /// HTTP/3 turned on again while its drain from being turned off is under way waits for
    /// that drain, and is served on its port once every worker has closed its UDP socket
    /// (03 §10): a config read before the workers have said so finds it draining.
    #[test]
    fn http3_turned_on_while_it_drains_waits_for_the_drain() {
        let authority = edgerush_certificates::testing::Authority::new("waits");
        let issued = authority.issue(&["localhost"]);
        let with = |http3: bool| -> Compiled {
            let http3 = if http3 {
                ", http3: { alt_svc_max_age: 60, force_retry: false }"
            } else {
                ""
            };
            let yaml = format!(
                "routes: []\nupstreams: {{}}\nlisteners:\n  secure: {{ address: \"127.0.0.1:0\", protocol: https, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate, tls: {{ certificates: [server], without_sni: server }}{http3} }}\n"
            );
            let mut config: Config = serde_saphyr::from_str(&yaml).unwrap();
            config.certificates.insert(
                "server".to_owned(),
                edgerush_config::Certificate {
                    chain: issued.chain.clone(),
                    key: issued.key.clone(),
                },
            );
            compile(&config).unwrap()
        };
        let first = with(true);
        let mut bound: Vec<Bound> = first.listeners().iter().map(Bound::from).collect();
        let sockets = opened(&mut bound[0], NonZeroUsize::MIN, Port::Own).unwrap();
        let address = bound[0].listens_on;
        let proxy = Arc::new(Proxy::new(first, NonZeroUsize::MIN).unwrap());
        let (tell, _told) = mpsc::channel();
        let connections = crate::limits::Connections {
            each: 64,
            set_by: "the test",
            memory: None,
        };
        let running = per_core::start(
            &proxy,
            vec![sockets],
            Accept::Balanced,
            H1Limits::default(),
            connections,
            None,
            &tell,
        )
        .unwrap();
        let listening = Listening {
            proxy: &proxy,
            workers: &running,
            count: NonZeroUsize::MIN,
            port: Port::Own,
            keys_fit: None,
        };
        let wanted = bound.clone();
        let mut listeners = Listeners {
            bound,
            wanted,
            unserved: std::collections::BTreeMap::new(),
        };
        assert!(negotiates(address, Duration::from_secs(10)));

        let off = listening.reloaded(&mut listeners, with(false)).unwrap();
        assert_eq!(off.said, ["listener \"secure\" no longer serves HTTP/3"]);
        let on = listening.reloaded(&mut listeners, with(true)).unwrap();
        assert_eq!(
            on.warnings,
            ["listener \"secure\" has HTTP/3 turned on: it waits for its earlier HTTP/3 to drain"]
        );
        assert!(on.said.is_empty(), "{:?}", on.said);

        let began = Instant::now();
        let mut said = Vec::new();
        while said.len() < 2 && began.elapsed() < Duration::from_secs(10) {
            said.extend(listening.tend(&mut listeners).said);
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            said,
            [
                "listener \"secure\"'s HTTP/3 has drained".to_owned(),
                format!("listener \"secure\" serves HTTP/3 on {address}"),
            ]
        );
        assert!(negotiates(address, Duration::from_secs(10)));
    }

    /// A listener moved while it drains onto the address a listener kept holds is said, once
    /// its drain ends, not to be served until a restart: not left unsaid, as one that still
    /// waits for another's drain is.
    #[test]
    fn a_listener_moved_onto_a_kept_ones_address_is_said_unserved_once_it_has_drained() {
        let first = listeners(&[("api", "127.0.0.2:0"), ("web", "127.0.0.1:0")]);
        let mut bound: Vec<Bound> = first.listeners().iter().map(Bound::from).collect();
        let sockets: Vec<Sockets> = bound
            .iter_mut()
            .map(|listener| {
                opened(listener, NonZeroUsize::MIN, Port::Own)
                    .unwrap()
                    .remove(0)
            })
            .collect();
        let web = bound.iter().find(|b| b.name == "web").unwrap().listens_on;
        let proxy = Arc::new(Proxy::new(first, NonZeroUsize::MIN).unwrap());
        let (tell, _told) = mpsc::channel();
        let connections = crate::limits::Connections {
            each: 64,
            set_by: "the test",
            memory: None,
        };
        let running = per_core::start(
            &proxy,
            vec![sockets],
            Accept::Balanced,
            H1Limits::default(),
            connections,
            None,
            &tell,
        )
        .unwrap();
        let listening = Listening {
            proxy: &proxy,
            workers: &running,
            count: NonZeroUsize::MIN,
            port: Port::Own,
            keys_fit: None,
        };
        let wanted = bound.clone();
        let mut state = Listeners {
            bound,
            wanted,
            unserved: std::collections::BTreeMap::new(),
        };

        // Taken away, and back at once on `web`'s address, before its drain could end.
        let gone = listening
            .reloaded(&mut state, listeners(&[("web", "127.0.0.1:0")]))
            .unwrap();
        assert!(gone.warnings.is_empty(), "{:?}", gone.warnings);
        let back = listening
            .reloaded(
                &mut state,
                listeners(&[("api", &web.to_string()), ("web", "127.0.0.1:0")]),
            )
            .unwrap();
        assert_eq!(
            back.warnings,
            ["listener \"api\" waits for its earlier sockets to drain"]
        );

        let began = Instant::now();
        let mut tended = Reloaded::default();
        while tended.drained.is_empty() && began.elapsed() < Duration::from_secs(10) {
            tended = listening.tend(&mut state);
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(tended.drained, ["api"]);
        assert!(tended.opened.is_empty(), "{:?}", tended.opened);
        assert_eq!(
            tended.warnings,
            [format!(
                "listener \"api\" is on {web}, which listener \"web\" keeps: it is not served until a restart"
            )]
        );
    }

    /// A listener whose sockets were opened and that no worker could take on is not said to
    /// be served, on the stream or as opened, and is opened again at the next config, even
    /// one that has it as it was (03 §10). A regular file stands for a socket the runtime
    /// will not take: epoll refuses it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_listener_no_worker_could_take_on_is_said_unserved_and_opened_at_the_next_config() {
        let first = listeners(&[("web", "127.0.0.1:0")]);
        let mut bound: Vec<Bound> = first.listeners().iter().map(Bound::from).collect();
        let sockets = opened(&mut bound[0], NonZeroUsize::MIN, Port::Own).unwrap();
        let proxy = Arc::new(Proxy::new(first, NonZeroUsize::MIN).unwrap());
        let (tell, _told) = mpsc::channel();
        let connections = crate::limits::Connections {
            each: 64,
            set_by: "the test",
            memory: None,
        };
        let running = per_core::start(
            &proxy,
            vec![sockets],
            Accept::Balanced,
            H1Limits::default(),
            connections,
            None,
            &tell,
        )
        .unwrap();
        let listening = Listening {
            proxy: &proxy,
            workers: &running,
            count: NonZeroUsize::MIN,
            port: Port::Own,
            keys_fit: None,
        };
        let both = || listeners(&[("api", "127.0.0.2:0"), ("web", "127.0.0.1:0")]);
        let wanted: Vec<Bound> = both().listeners().iter().map(Bound::from).collect();
        let api = wanted.iter().find(|b| b.name == "api").unwrap().clone();
        let mut state = Listeners {
            bound,
            wanted,
            unserved: std::collections::BTreeMap::new(),
        };

        // As a reload does, but for the socket it opened.
        let changes = Changes {
            opened: vec![Opened {
                name: "api".to_owned(),
                quic: None,
            }],
            ..Changes::default()
        };
        let slotted = proxy.reload_with(both(), &changes).unwrap();
        let file = std::fs::File::open("Cargo.toml").unwrap();
        let refused = std::net::TcpListener::from(std::os::fd::OwnedFd::from(file));
        refused.set_nonblocking(true).unwrap();
        let mut reloaded = Reloaded::default();
        listening.add(
            &mut state,
            vec![(api, vec![Sockets::Stream(refused, None)])],
            &slotted.opened,
            &mut reloaded,
        );
        assert!(reloaded.opened.is_empty(), "{:?}", reloaded.opened);
        let [why] = &reloaded.warnings[..] else {
            panic!("not said once: {:?}", reloaded.warnings);
        };
        assert!(why.contains("worker 0 cannot accept on"), "{why}");
        let unserved = Unserved {
            listener: "api".to_owned(),
            why: why.clone(),
        };
        assert_eq!(served(&state).unserved, [unserved]);

        // The same config again.
        let again = listening.reloaded(&mut state, both()).unwrap();
        assert_eq!(
            again.warnings,
            ["listener \"api\" waits for its earlier sockets to drain"]
        );
        let began = Instant::now();
        let mut opened = Vec::new();
        while opened.is_empty() && began.elapsed() < Duration::from_secs(10) {
            opened = listening.tend(&mut state).opened;
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(opened.len(), 1, "not opened again");
        assert_eq!(served(&state), Served::default());
        std::net::TcpStream::connect(opened[0].1).unwrap();
    }

    /// What the stream is told the data plane serves: each listener of the config that runs
    /// with no sockets served, with why as it was said, and those that drain.
    #[test]
    fn what_is_served_of_the_listeners_is_said_by_name() {
        let config = listeners(&[
            ("admin", "127.0.0.1:81"),
            ("api", "127.0.0.1:82"),
            ("web", "[::]:80"),
        ]);
        let wanted: Vec<Bound> = config.listeners().iter().map(Bound::from).collect();
        // `api` not listened on; `admin` taken away and back, waiting for its drain.
        let mut bound: Vec<Bound> = wanted.iter().filter(|b| b.name != "api").cloned().collect();
        bound[0].draining = Some(0);
        let waits = "listener \"admin\" waits for its earlier sockets to drain".to_owned();
        let listeners = Listeners {
            bound,
            wanted,
            unserved: [("admin".to_owned(), waits.clone())].into(),
        };
        assert_eq!(
            served(&listeners),
            Served {
                unserved: vec![
                    Unserved {
                        listener: "admin".to_owned(),
                        why: waits,
                    },
                    Unserved {
                        listener: "api".to_owned(),
                        why: "not listened on yet".to_owned(),
                    },
                ],
                draining: vec!["admin".to_owned()],
            }
        );
    }

    #[test]
    fn listeners_that_are_as_they_were_turn_no_http3_on_or_off() {
        let config = listeners(&[("admin", "127.0.0.1:81"), ("web", "[::]:80")]);
        let bound: Vec<Bound> = config.listeners().iter().map(Bound::from).collect();
        assert_eq!(http3_turned(&bound, &config), []);
    }

    #[test]
    fn http3_is_turned_on_or_off_only_where_a_listener_is_kept() {
        let before = listeners(&[("admin", "127.0.0.1:81"), ("web", "[::]:80")]);
        let mut bound: Vec<Bound> = before.listeners().iter().map(Bound::from).collect();
        for listener in &mut bound {
            listener.http3 = true;
        }
        // `admin` gone and `api` new are drained and opened; `web` moved is both, its
        // HTTP/3 with it.
        let moved = listeners(&[("api", "[::]:8080"), ("web", "[::]:8000")]);
        assert_eq!(http3_turned(&bound, &moved), []);
        let kept = listeners(&[("web", "[::]:80")]);
        assert_eq!(http3_turned(&bound, &kept), [("web".to_owned(), false)]);
        bound[1].http3 = false;
        assert_eq!(http3_turned(&bound, &kept), []);
        // Draining, it is not kept.
        bound[1].http3 = true;
        bound[1].draining = Some(0);
        assert_eq!(http3_turned(&bound, &kept), []);
    }

    /// A drain ends as soon as the last connection goes.
    #[test]
    fn a_drain_ends_when_the_last_connection_goes() {
        let loads = Loads::new(2, 8, None, 1);
        let (one, two) = (loads.hold(0, 0), loads.hold(1, 0));
        let (_stopping, stop) = mpsc::channel();
        let going = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            drop(one);
            thread::sleep(Duration::from_millis(50));
            drop(two);
        });
        let began = Instant::now();
        assert_eq!(
            drained(|| loads.now().iter().sum(), &stop, Duration::from_secs(10)),
            (Drained::Empty, None)
        );
        assert!(began.elapsed() < Duration::from_secs(2));
        going.join().unwrap();
    }

    /// A drain waits on whatever is held, connections the balancer never sees (HTTP/3's)
    /// as well as those it does.
    #[test]
    fn a_drain_waits_on_connections_the_balancer_does_not_see() {
        let loads = Loads::new(1, 8, None, 1);
        let quic = Arc::new(AtomicUsize::new(1));
        let going = Arc::clone(&quic);
        let (_stopping, stop) = mpsc::channel();
        let gone = thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            going.store(0, Ordering::SeqCst);
        });
        let began = Instant::now();
        let held = || {
            let tcp: usize = loads.now().iter().sum();
            tcp.max(quic.load(Ordering::SeqCst))
        };
        assert_eq!(
            drained(held, &stop, Duration::from_secs(10)),
            (Drained::Empty, None)
        );
        assert!(began.elapsed() >= Duration::from_millis(200));
        gone.join().unwrap();
    }

    /// A connection that outlasts the drain is not waited for.
    #[test]
    fn a_drain_ends_when_time_is_up() {
        let loads = Loads::new(1, 8, None, 1);
        let _held = loads.hold(0, 0);
        let (_stopping, stop) = mpsc::channel();
        let began = Instant::now();
        let within = Duration::from_millis(300);
        assert_eq!(
            drained(|| loads.now().iter().sum(), &stop, within),
            (Drained::OutOfTime(1), None)
        );
        let took = began.elapsed();
        assert!(took >= within && took < within * 3, "{took:?}");
    }

    /// Told to stop again, a drain ends at once, and so does one nobody can stop.
    #[test]
    fn a_drain_ends_when_told_to_stop_again() {
        let loads = Loads::new(1, 8, None, 1);
        let _held = loads.hold(0, 0);
        let (stopping, stop) = mpsc::channel();
        stopping.send(Told::Stop).unwrap();
        let began = Instant::now();
        assert_eq!(
            drained(|| loads.now().iter().sum(), &stop, Duration::from_secs(10)),
            (Drained::Stopped(1), None)
        );
        assert!(began.elapsed() < Duration::from_secs(1));
        drop(stopping);
        let within = Duration::from_millis(200);
        assert_eq!(
            drained(|| loads.now().iter().sum(), &stop, within),
            (Drained::OutOfTime(1), None)
        );
    }

    /// After a drain a second signal stopped, the access logs are not waited for: the
    /// process goes at once, what was not written lost (03 §10, C42).
    #[test]
    fn after_a_stopped_drain_the_logs_are_not_waited_for() {
        let (_stopping, stop) = mpsc::channel();
        let asked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let asking = Arc::clone(&asked);
        let began = Instant::now();
        let logged = logs_written(
            &Drained::Stopped(3),
            &stop,
            Duration::from_secs(5),
            move |_| {
                asking.store(true, std::sync::atomic::Ordering::SeqCst);
                true
            },
        );
        assert_eq!(logged, Logged::Stopped);
        assert!(
            !asked.load(std::sync::atomic::Ordering::SeqCst),
            "waited for the logs"
        );
        assert!(began.elapsed() < Duration::from_millis(100));
    }

    /// A signal while the logs are being written cuts the wait short; otherwise the wait
    /// says whether they were written in time.
    #[test]
    fn a_signal_while_the_logs_are_written_cuts_the_wait_short() {
        let (stopping, stop) = mpsc::channel();
        let began = Instant::now();
        let saying = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            stopping.send(Told::Stop).unwrap();
            stopping
        });
        let logged = logs_written(&Drained::Empty, &stop, Duration::from_secs(5), |_| {
            thread::sleep(Duration::from_secs(3));
            true
        });
        assert_eq!(logged, Logged::Stopped);
        let took = began.elapsed();
        assert!(took < Duration::from_secs(1), "{took:?}");
        let stopping = saying.join().unwrap();

        let written = logs_written(&Drained::Empty, &stop, Duration::from_secs(5), |_| true);
        assert_eq!(written, Logged::Written);
        let late = logs_written(
            &Drained::OutOfTime(1),
            &stop,
            Duration::from_secs(5),
            |_| false,
        );
        assert_eq!(late, Logged::OutOfTime);
        drop(stopping);
        // With nobody left to say stop, the wait runs its course.
        let alone = logs_written(&Drained::Empty, &stop, Duration::from_secs(5), |_| {
            thread::sleep(Duration::from_millis(50));
            true
        });
        assert_eq!(alone, Logged::Written);
    }

    /// What ends as the workers drain — their accepting first of all — was meant to: the
    /// drain goes on until the last connection goes.
    #[test]
    fn a_drain_is_not_cut_short_by_what_ends_as_it_drains() {
        let loads = Loads::new(1, 8, None, 1);
        let held = loads.hold(0, 0);
        let (stopping, stop) = mpsc::channel();
        let accepting = Ended {
            what: "worker 0's accepting on listener \"web\"".to_owned(),
            finished: true,
        };
        stopping.send(Told::Ended(accepting)).unwrap();
        let going = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            drop(held);
        });
        assert_eq!(
            drained(|| loads.now().iter().sum(), &stop, Duration::from_secs(10)),
            (Drained::Empty, None)
        );
        going.join().unwrap();
    }

    /// A watched thread that panics as the workers drain does not cut the drain short — the
    /// other workers' requests still finish — but is remembered, the first of them, for the
    /// process to fail with once the drain is done (03 §2; review A01-02, C3).
    #[test]
    fn a_panic_as_the_workers_drain_is_remembered_and_the_drain_goes_on() {
        let loads = Loads::new(1, 8, None, 1);
        let held = loads.hold(0, 0);
        let (stopping, stop) = mpsc::channel();
        let panicked = |what: &str| Ended {
            what: what.to_owned(),
            finished: false,
        };
        stopping
            .send(Told::Ended(panicked("worker 1's sweep and timers")))
            .unwrap();
        stopping
            .send(Told::Ended(Ended {
                what: "worker 0's accepting on listener \"web\"".to_owned(),
                finished: true,
            }))
            .unwrap();
        stopping
            .send(Told::Ended(panicked("the health checker")))
            .unwrap();
        let going = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            drop(held);
        });
        let (how, first) = drained(|| loads.now().iter().sum(), &stop, Duration::from_secs(10));
        going.join().unwrap();
        assert_eq!(how, Drained::Empty);
        assert_eq!(first, Some(panicked("worker 1's sweep and timers")));
        assert_eq!(
            Failure::PanickedDraining(panicked("worker 1's sweep and timers")).to_string(),
            "worker 1's sweep and timers panicked while the data plane drained"
        );
    }

    /// The main loop looks at the config again while nothing is said, stops when a signal
    /// comes, and fails at once when something the data plane cannot do without ends.
    #[test]
    fn the_main_loop_fails_when_something_essential_ends() {
        let (tell, told) = mpsc::channel();
        assert_eq!(next(&told, Duration::from_millis(10)), Next::Look);
        tell.send(Told::Stop).unwrap();
        assert_eq!(next(&told, Duration::from_secs(5)), Next::Stop);
        let sweep = Ended {
            what: "worker 0's sweep and timers".to_owned(),
            finished: false,
        };
        tell.send(Told::Ended(sweep.clone())).unwrap();
        assert_eq!(
            next(&told, Duration::from_secs(5)),
            Next::Failed(sweep.clone())
        );
        assert_eq!(
            Failure::Ended(sweep).to_string(),
            "worker 0's sweep and timers panicked: the data plane stops, to be started afresh"
        );
    }

    /// The rate-limiting thread failing, as the proxy tells it, fails the main loop as a
    /// worker's sweep does.
    #[test]
    fn the_rate_limiting_thread_failing_fails_the_main_loop() {
        let (tell, told) = mpsc::channel();
        rate_limits_failed(&tell)();
        let Next::Failed(ended) = next(&told, Duration::from_secs(5)) else {
            panic!("the main loop goes on");
        };
        assert_eq!(
            Failure::Ended(ended).to_string(),
            "the rate-limiting thread panicked: the data plane stops, to be started afresh"
        );
    }
}
