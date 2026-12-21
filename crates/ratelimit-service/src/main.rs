//! The rate-limiting service pod (a prototype):
//!
//! ```text
//! edgerush-ratelimit-service --config service.yaml
//! ```
//!
//! The file (`edgerush_config::ServiceFile`, its schema `schema/ratelimit-service.schema.json`)
//! is read once, at the start, and checked (`edgerush_ratelimit_service::service_file`):
//!
//! ```yaml
//! pod:
//!   listen: 0.0.0.0:7000
//!   address: rl-0.rl:7000     # POD_IP with listen's port when left out
//!   metrics: 0.0.0.0:9090     # nowhere when left out
//!   health: 0.0.0.0:8081      # nowhere when left out
//!   grace_seconds: 30         # its grace period, to stop in; 30 when left out
//! store:
//!   seeds: [rl-0:7000]        # needed, one at least: a lone pod names its own address
//!   shards: 256               # each as the store's defaults when left out
//!   replicas: 2
//!   heartbeat_ms: 100
//!   stop_serving_ms: 400
//!   silence_ms: 600
//!   election_jitter_ms: 200
//!   cycle_ms: 10
//!   skew_warning_ms: 250
//!   forwarder_decides: true   # a replica decides an unheard owner's synchronous keys from
//!                             # its copy
//! keys:
//!   max_bytes: 268435456      # half the memory limit when left out, 256 MiB with none
//! tls:                        # served plain, to anyone, when left out
//!   certificate: pod.pem
//!   key: pod.key
//!   authorities: ca.pem
//!   trust_domain: edge.cluster.local
//! ```
//!
//! A pod serves both modes, on one cluster store (`edgerush_cluster`, the pod of both modes
//! `edgerush_cluster_modes`): each data plane's stream is its mode's, `Decide` or `Exchange`,
//! and each key's top bit says its mode, so the file names none. `store` is what it runs the
//! store with, which every pod of a cluster is to share, and `pod.address` where the other
//! pods and data planes reach it; both are needed (`edgerush_ratelimit_service::cluster::settings`),
//! the address, left out, taken from the environment's `POD_IP`, an IP, with `pod.listen`'s
//! port, as Kubernetes gives each pod its own while every pod reads one file.
//! A pod takes a member id of its own each time it starts, shows its store's `/metrics` and what
//! each mode counts at `pod.metrics`, says at `/ready` whether it is ready at `pod.health`, a
//! listener of its own (`edgerush_control_service::health`) so that the metrics' few
//! connections at once, held open by whoever reaches them, cannot keep its readiness probe
//! out (#830), and, told to stop, hands its shards on before it does, its whole stop ended 2 s
//! inside `pod.grace_seconds`, its grace period: a drain not over by then is cut short, the pod
//! stopping as one gone and ending failed, saying how many shards it had not handed on (#883).
//! Should its store's task end untold, or before it has drained, which only a panic does, the pod ends
//! too, failed, for Kubernetes to restart it; and so it does, saying which turn, should the
//! task, stuck within one, begin none for 10 s, never less than twice `store.silence_ms`: its
//! readiness, answered as the task last said, would not show it (#885). `keys.max_bytes` is what its keys of both modes may hold, past which those
//! that may be forgotten soonest are evicted, whatever their mode: never more than half the
//! memory limit its cgroup sets it, which it reads as it starts and says with the cap it runs
//! at (`edgerush_ratelimit_service::service_file::keys`).
//!
//! The asynchronous mode applies each data plane's batch to the keys it owns, by the data
//! planes' cycle the batch says, forwards the entries of keys another pod owns to it and
//! relays its answers back. The synchronous mode forwards a request for a key not its own to
//! the key's owner, which a replica holding its lease decides itself, from its copy, while the
//! owner is unheard, for as long as a failover takes at most, unless `store.forwarder_decides`
//! says not.
//!
//! `tls`'s files, relative to the config file's directory unless absolute, are read again
//! every second, and serve the service with mutual TLS (`edgerush_ratelimit_service::secure`):
//! the pod presents `certificate` to data planes and to the other pods alike, trusts the
//! `authorities` to vouch for every caller, and tells them apart by the SPIFFE ID their
//! certificate carries: its own is the pods', of `trust_domain`; a data plane's of that
//! domain (`…/sa/edgerush-proxy-<dataplane>`) any of its ControlPlane's data planes'; the
//! controller's (`…/sa/edgerush-controller-<controlplane>`) the one that forms the store; and
//! any other is refused. It dials the other pods checking theirs for its own ID, and for the
//! name dialled unless it dials an IP.

use boring::ssl::SslConnector;
use edgerush_cluster_modes::Pod;
use edgerush_control_service::cpus::Quota;
use edgerush_control_service::handshakes;
use edgerush_control_service::health;
use edgerush_control_service::memory_limit::{self, Memory};
use edgerush_control_service::metrics;
use edgerush_control_service::open_files::{self, OpenFiles};
use edgerush_control_service::reread;
use edgerush_control_service::stalls::{self, Stalls};
use edgerush_control_service::stopping::Left;
use edgerush_ratelimit_service::cluster::link::Dial;
use edgerush_ratelimit_service::cluster::pod::{Drain, StorePod, StoreServer};
use edgerush_ratelimit_service::cluster::settings::member_id;
use edgerush_ratelimit_service::cluster::watchdog::{Turn, stuck_after};
use edgerush_ratelimit_service::connections;
use edgerush_ratelimit_service::grpc::CALL_TIMEOUT;
use edgerush_ratelimit_service::scrape;
use edgerush_ratelimit_service::secure::{self, PodFiles, PodTls};
use edgerush_ratelimit_service::service_file::{PodSettings, described, parsed};
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tonic::server::NamedService;

/// The pod's allocator: mimalloc, not the system's, as the data plane's is too (02 §). A pod
/// letting go of its shards frees their keys about four times as fast as under glibc, for
/// 7-8% less CPU at the same load (#618). What it frees once the pod has gone quiet it hands
/// back only when asked, and the pod asks once a second from a thread of its own
/// (`edgerush_allocator`, #814). It marks none of its memory for transparent huge pages (the
/// crate's `no_thp`), and the pod turns them off for itself as it starts ([`huge_pages_off`]).
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Transparent huge pages off for the whole process, whatever the node gives (#618). A fault
/// in memory that may take a huge page has the kernel compact memory first to find one, on
/// the faulting thread: under mimalloc with them on, pods waited up to 137 ms on it.
#[cfg(target_os = "linux")]
fn huge_pages_off() -> std::io::Result<()> {
    rustix::thread::disable_transparent_huge_pages(true).map_err(std::io::Error::from)
}

/// How often the certificate files are read again, to take in a Secret replaced.
const REREAD: Duration = Duration::from_secs(1);

const USAGE: &str = "usage: edgerush-ratelimit-service --config <file>";

/// The config file the command line names: `--config <file>`, and nothing else.
fn config_path(mut args: impl Iterator<Item = String>) -> Result<PathBuf, String> {
    match (args.next().as_deref(), args.next(), args.next()) {
        (Some("--config"), Some(path), None) => Ok(path.into()),
        _ => Err(USAGE.to_owned()),
    }
}

/// The pod's own address, from its environment's `POD_IP`, `value`: none if unset, as
/// outside Kubernetes.
fn own_address(value: Option<std::ffi::OsString>) -> Result<Option<IpAddr>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    value
        .to_str()
        .and_then(|value| value.parse().ok())
        .map(Some)
        .ok_or_else(|| format!("POD_IP `{}` is not an IP address", value.to_string_lossy()))
}

/// The pod's settings from the config file at `path`, reached at `own` where the file says
/// no `pod.address`, its keys' cap held to `memory`, the limit its cgroup sets it.
fn read(path: &Path, own: Option<IpAddr>, memory: Memory) -> Result<PodSettings, String> {
    let yaml = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let directory = path.parent().unwrap_or(Path::new(""));
    parsed(&yaml, directory, own, memory.bytes())
        .map_err(|error| format!("{}: {error}", path.display()))
}

/// How a pod lays out its work over its threads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Layout {
    /// Its store's task and its streams on one thread.
    One,
    /// Its store's task on a thread of its own, and its streams on another.
    Apart,
}

/// What a pod is given to run on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cpus {
    /// The CPUs it may run on: its affinity where its cgroup's quota was read, else what
    /// `available_parallelism` says, which rounds a quota down.
    on: usize,
    /// Its cgroup v2's quota of their time, where one is set and could be read.
    quota: Option<Quota>,
}

impl std::fmt::Display for Cpus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.quota {
            Some(Quota { time, period }) => {
                let tenths = time.saturating_mul(10) / period.max(1);
                write!(
                    f,
                    "{}.{} CPUs by its cgroup's quota, of {} it may run on",
                    tenths / 10,
                    tenths % 10,
                    self.on
                )
            }
            None => write!(f, "{} CPUs", self.on),
        }
    }
}

/// The layout for a pod given `cpus` (decided, #616 and #662): its store's task on a thread of
/// its own once it may run on two CPUs and has more than one CPU's time, and its streams on
/// one beside it however many more it has, which kept up with a catch-up measured; one thread
/// for everything with one CPU or less. A quota between one CPU and two counts as two: at 1.2
/// and 1.5 CPUs, the thread apart ended the stall and the dropped messages of a pod refilled
/// after a pause, which one thread, still at one CPU's worth, kept (#662). At one CPU, two
/// threads taking turns raised a steady request's worst wait from 2-8 ms to 28-53 ms.
const fn layout(cpus: Cpus) -> Layout {
    let above_one = match cpus.quota {
        Some(Quota { time, period }) => time > period,
        None => true,
    };
    if cpus.on >= 2 && above_one {
        Layout::Apart
    } else {
        Layout::One
    }
}

/// What the pod is given to run on: its cgroup v2's quota where one is set (Linux), with the
/// CPUs it may run on; else what `available_parallelism` says, which reads cgroup v1 too.
fn cpus() -> Cpus {
    let parallelism = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    #[cfg(target_os = "linux")]
    if let Some(quota) = edgerush_control_service::cpus::quota() {
        let on = rustix::thread::sched_getaffinity(None)
            .ok()
            .and_then(|set| usize::try_from(set.count()).ok())
            .unwrap_or(parallelism);
        return Cpus {
            on,
            quota: Some(quota),
        };
    }
    Cpus {
        on: parallelism,
        quota: None,
    }
}

/// The runtime a pod's streams run on, one thread whatever its layout. A stream's answers
/// still go out together, a write for many, beside a store's task on a thread of its own:
/// the task hands them over together (`edgerush_ratelimit_service::cluster::pod`, #253).
fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

fn main() -> ExitCode {
    run(std::env::args().skip(1))
}

/// The pod, from its command line `args` to its end.
fn run(args: impl Iterator<Item = String>) -> ExitCode {
    let path = match config_path(args) {
        Ok(path) => path,
        Err(error) => {
            eprintln!("edgerush-ratelimit-service: {error}");
            return ExitCode::from(2);
        }
    };
    // Before its keys take their memory. A kernel without the switch leaves them as the node
    // has them: said, not refused.
    #[cfg(target_os = "linux")]
    if let Err(error) = huge_pages_off() {
        eprintln!("edgerush-ratelimit-service: warning: transparent huge pages left on: {error}");
    }
    // Before it frees what it took. A thread that could not be made leaves what the pod frees
    // to mimalloc's own purges: said, not refused.
    if let Err(error) = edgerush_allocator::hand_back_freed_memory(&ALLOCATOR) {
        eprintln!(
            "edgerush-ratelimit-service: warning: memory freed is kept while the pod is quiet: \
             {error}"
        );
    }
    // Before a file is opened, its config and its runtime's own among them, as the data
    // plane does: under containerd 2.x the soft limit is 1,024, for every data plane's
    // connection, the other pods', and the scrape's. Said only where it could not be raised,
    // as nothing here is sized by it.
    let open_files = open_files::raise();
    if let (OpenFiles::Kept { .. }, Some(files)) = (open_files, open_files.described()) {
        eprintln!("edgerush-ratelimit-service: warning: {files}");
    }
    // Its keys' cap is held to what its cgroup allows, whatever the file says (#796).
    let memory = memory_limit::memory();
    let args =
        match own_address(std::env::var_os("POD_IP")).and_then(|own| read(&path, own, memory)) {
            Ok(args) => args,
            Err(error) => {
                eprintln!("edgerush-ratelimit-service: {error}");
                return ExitCode::from(2);
            }
        };
    eprintln!(
        "edgerush-ratelimit-service: {}",
        described(memory, args.keys)
    );
    let cpus = cpus();
    let layout = layout(cpus);
    let runtime = match runtime() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("edgerush-ratelimit-service: no runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(serve(args, layout, cpus, memory)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("edgerush-ratelimit-service: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn serve(
    args: PodSettings,
    layout: Layout,
    cpus: Cpus,
    memory: Memory,
) -> Result<(), Box<dyn std::error::Error>> {
    let tls = match &args.tls {
        Some(files) => Some(secured(files.clone()).await?),
        None => None,
    };
    // Its backlog what its one thread clears in about half a caller's second (#832).
    let listener = handshakes::listen(args.listen, handshakes::backlog(cpus.quota))?;
    let listener = TcpListener::from_std(listener)?;
    // Its backlog and its connections' receive buffer the control plane's metrics' (#844).
    let metrics = bound("metrics", args.metrics, metrics::listen)?;
    // Its backlog and its connections' receive buffer the readiness probe's own (#844).
    let health = bound("readiness", args.health, health::listen)?;
    let (serving, dial) = match tls {
        Some((serving, dialling)) => (Some(serving), Dial::Secured(dialling)),
        None => (None, Dial::Plain),
    };
    let id = member_id()?;
    let stop = Running {
        listener,
        serving,
        memory,
        // Said as its refusals are, at most once a minute (#868).
        stalls: Stalls::new(stalls::WITHIN, |stalled| {
            eprintln!("edgerush-ratelimit-service: {stalled}");
        }),
        metrics,
        health,
        grace: args.grace,
    };
    let store = args.store;
    let stuck = stuck_after(&store.config);
    let address = store.address.clone();
    let mut node = Pod::new(id, address.clone(), store.config, []);
    // A pod is a member in one life only: its id, new each start, serves as its life, never
    // 0, which would leave its asynchronous answers unnumbered.
    node.set_life(id.max(1));
    // Always on (decided): a synchronous data plane out of reach of a key's owner asks another
    // pod.
    node.set_forwarding(true);
    node.set_forwarder_decides(store.forwarder_decides);
    // What its streams may hold for their callers follows its memory limit (#858).
    let held = connections::held_bytes(memory.bytes());
    let (pod, threads) = match layout {
        Layout::One => (
            StorePod::start(node, store.address, dial, store.seeds)?.held_to(held),
            "one thread".to_owned(),
        ),
        Layout::Apart => (
            StorePod::start_apart(node, store.address, dial, store.seeds)?.held_to(held),
            "its store's thread and one for its streams".to_owned(),
        ),
    };
    // Its store's task stuck within a turn ends the process, failed, for Kubernetes to restart
    // it: nothing else would, its readiness kept as the task last said. Named, the turn shows
    // where it hung; exited, not aborted, which writes nothing more, and whose core, where a
    // node keeps one, is gigabytes to write before the restart (#885).
    pod.watch(stuck, move |turn: Option<Turn>| {
        let after = stuck.as_millis();
        match turn {
            Some(turn) => eprintln!(
                "edgerush-ratelimit-service: its store's task has begun no turn for {after} ms, \
                 stuck {turn}"
            ),
            None => eprintln!(
                "edgerush-ratelimit-service: its store's task has begun no turn for {after} ms, \
                 stuck before its first"
            ),
        }
        std::process::exit(1);
    })?;
    eprintln!(
        "edgerush-ratelimit-service: pod, member {id}, on {}, reached at {address}, on {threads} ({cpus})",
        args.listen
    );
    stop.run(pod).await
}

/// A listener for `what` at `at`, if the file says one, opened by `listen` and said as it
/// is.
fn bound(
    what: &str,
    at: Option<SocketAddr>,
    listen: impl FnOnce(SocketAddr) -> std::io::Result<std::net::TcpListener>,
) -> std::io::Result<Option<TcpListener>> {
    let Some(at) = at else {
        return Ok(None);
    };
    let listener = TcpListener::from_std(listen(at)?)?;
    eprintln!("edgerush-ratelimit-service: {what} on {at}");
    Ok(Some(listener))
}

/// Where a store pod serves, its metrics, and its readiness.
struct Running {
    listener: TcpListener,
    serving: Option<watch::Receiver<Arc<PodTls>>>,
    /// The memory limit its cgroup sets it, which the most data planes' connections it holds
    /// follows (#858).
    memory: Memory,
    /// Its connections let go of for their writes, served with TLS or plain.
    stalls: Arc<Stalls>,
    /// Where its metrics are scraped, if anywhere.
    metrics: Option<TcpListener>,
    /// Where its readiness probe is answered, if anywhere: never where its metrics are,
    /// whose few connections at once anyone who reaches them can hold (#830).
    health: Option<TcpListener>,
    /// How long it has to stop once told to, its grace period (#883).
    grace: Duration,
}

impl Running {
    /// Serves `pod`, its metrics and its readiness too where either is said, until told to
    /// stop: it then hands its shards on while it still serves, and stops once drained, or
    /// once its drain is cut short by its grace period, failed. A store's task that ends
    /// untold, or before it has drained, ends it too, failed ([`until_ended`]).
    async fn run(self, pod: StorePod) -> Result<(), Box<dyn std::error::Error>> {
        // Its readiness probe's connections, shown with its metrics where it answers one.
        let probes = self.health.as_ref().map(|_| health::Connections::new());
        // The connections its listener holds, the store's own sized by the table the pod
        // has committed (#858).
        let pods = {
            let pod = pod.clone();
            move || pod.pods()
        };
        let counts = match self.serving {
            Some(_) => secure::Listening::secured(self.memory.bytes(), pods),
            None => secure::Listening::plain(self.memory.bytes(), pods),
        };
        if let Some(listener) = self.metrics {
            let probes = probes.clone();
            tokio::spawn(scrape::serve_store(
                listener,
                pod.clone(),
                counts.clone(),
                Arc::clone(&self.stalls),
                probes,
            ));
        }
        if let (Some(listener), Some(probes)) = (self.health, probes) {
            // Answered as its store's task last said, for as long as the process runs.
            tokio::spawn(health::serve(
                listener,
                pod.readiness(),
                health::DEADLINE,
                probes,
                std::future::pending(),
            ));
        }
        let (said, ended) = oneshot::channel();
        let ending = pod.clone();
        let stop = async move {
            let _gone = said.send(until_ended(&ending, stopped(), self.grace).await);
        };
        let service = StoreServer::new(pod);
        let left = serve_on(
            self.listener,
            self.serving,
            counts,
            self.stalls,
            service,
            stop,
        )
        .await?;
        // A caller that had not ended its connection a call's time after being told to
        // (#857): vanished, or holding it open.
        if let Some(left) = left {
            eprintln!("edgerush-ratelimit-service: {left}");
        }
        match ended.await {
            Ok(Ended::StoreGone) => Err("its store's task ended without draining".into()),
            Ok(Ended::Cut { shards }) => Err(cut_short(shards).into()),
            Ok(Ended::Drained) | Err(_) => Ok(()),
        }
    }
}

/// What a pod whose drain was cut short says as it ends, with `shards`, those its table still
/// had it own (#883).
fn cut_short(shards: usize) -> String {
    format!("its drain was cut short by its grace period, {shards} shards not handed on")
}

/// How a pod's serving came to its end.
#[derive(Debug, PartialEq, Eq)]
enum Ended {
    /// Told to stop, and drained.
    Drained,
    /// Told to stop, and not drained by its deadline: stopped as a pod gone, `shards` its
    /// table still had it own not handed on (#883).
    Cut { shards: usize },
    /// Its store's task ended untold, or before it had drained.
    StoreGone,
}

/// How long before its grace period ends a pod's whole stop ends (#883): its drain, what its
/// streams send then, and its connections' last call, so that it is never killed mid-way.
const GRACE_LEFT: Duration = Duration::from_secs(2);

/// The deadline of the drain of a pod told to stop at `told` with `grace` to stop in: its
/// connections' last call after it, [`CALL_TIMEOUT`], and [`GRACE_LEFT`] inside the grace;
/// none past what the clock can say (#883).
fn drain_by(told: Instant, grace: Duration) -> Option<Instant> {
    told.checked_add(grace.saturating_sub(GRACE_LEFT + CALL_TIMEOUT))
}

/// Waits until `pod` is to stop serving: told to stop, by `told`, and then drained, or its
/// drain cut short as its grace period, `grace`, from then nears its end ([`drain_by`],
/// #883); or its store's task ended untold, or before it had drained, which only a panic
/// does, so that the process ends failed: for Kubernetes to restart it, rather than serve
/// with no store, never ready again (#616), and, told to stop, rather than say it drained
/// (#878).
async fn until_ended(pod: &StorePod, told: impl Future<Output = ()>, grace: Duration) -> Ended {
    tokio::select! {
        () = told => {
            eprintln!("edgerush-ratelimit-service: draining");
            match pod.drain(drain_by(Instant::now(), grace)).await {
                Drain::Drained => Ended::Drained,
                Drain::Cut { shards } => Ended::Cut { shards },
                Drain::Gone => Ended::StoreGone,
            }
        }
        () = pod.ended() => Ended::StoreGone,
    }
}

/// The pod's TLS from `files`, as it serves and as it dials, each replaced as the files
/// change: a change that cannot be used is said, and the last that could is kept.
async fn secured(
    files: PodFiles,
) -> Result<(watch::Receiver<Arc<PodTls>>, watch::Receiver<SslConnector>), String> {
    let credentials = files.read().await.map_err(|error| error.to_string())?;
    let tls = PodTls::new(&credentials).map_err(|error| error.to_string())?;
    let (dial, dialling) = watch::channel(tls.connector().clone());
    let (serve, serving) = watch::channel(Arc::new(tls));
    tokio::spawn(reread(
        files,
        credentials,
        REREAD,
        move |changed| match changed.map(PodTls::new) {
            Ok(Ok(tls)) => {
                dial.send_replace(tls.connector().clone());
                serve.send_replace(Arc::new(tls));
                eprintln!("edgerush-ratelimit-service: certificates replaced");
            }
            Ok(Err(error)) => eprintln!("edgerush-ratelimit-service: certificates kept: {error}"),
            Err(error) => eprintln!("edgerush-ratelimit-service: certificates kept: {error}"),
        },
    ));
    Ok((serving, dialling))
}

/// Serves `service` on `listener` until `stop` resolves: with TLS if given, else plain, its
/// handshakes and the connections it holds counted in `counts`, each it refuses said, and
/// its connections let go of for their writes counted in `stalls`. The connections it did
/// not wait for as it stopped, if any ([`secure::serve`]).
async fn serve_on<S>(
    listener: TcpListener,
    tls: Option<watch::Receiver<Arc<PodTls>>>,
    counts: secure::Listening,
    stalls: Arc<Stalls>,
    service: S,
    stop: impl Future<Output = ()> + Send,
) -> Result<Option<Left>, tonic::transport::Error>
where
    S: tower_service::Service<
            http::Request<tonic::body::Body>,
            Response = http::Response<tonic::body::Body>,
            Error = Infallible,
        > + NamedService
        + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send + 'static,
{
    let refused = |refused: secure::Refused| {
        let peer = refused.peer;
        eprintln!("edgerush-ratelimit-service: {peer} refused: {refused}");
    };
    match tls {
        Some(tls) => secure::serve(listener, tls, counts, stalls, service, refused, stop).await,
        None => secure::serve_plain(listener, counts, stalls, service, refused, stop).await,
    }
}

/// Resolves when the process is told to stop: Ctrl-C, or SIGTERM, which is how Docker and
/// Kubernetes say it.
async fn stopped() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use edgerush_ratelimit_service::service_file::GRACE;

    /// A pod's file, on the store, with `more` after its sections.
    fn with(more: &str) -> String {
        sections("", &format!("store: {{ seeds: [rl-1.rl:7000] }}\n{more}"))
    }

    /// A pod's file with its `pod` section's `more`, and `rest` after it.
    fn sections(pod: &str, rest: &str) -> String {
        format!("pod: {{ listen: 0.0.0.0:7000, address: rl-0.rl:7000{pod} }}\n{rest}")
    }

    #[test]
    fn the_command_line_names_the_config_file_and_nothing_else() {
        let given = |args: &[&str]| config_path(args.iter().map(|arg| (*arg).to_owned()));
        assert_eq!(
            given(&["--config", "service.yaml"]),
            Ok(PathBuf::from("service.yaml"))
        );
        for args in [
            &[][..],
            &["--config"][..],
            &["service.yaml"][..],
            &["--config", "service.yaml", "--id"][..],
            &["--id", "0"][..],
        ] {
            assert_eq!(given(args), Err(USAGE.to_owned()), "{args:?}");
        }
    }

    /// It raises its soft open-file limit to the hard one before it opens anything, its
    /// config file first, as the data plane does: a container's soft limit of 1,024 would
    /// leave it a thousand files for every data plane's connection, the other pods' and
    /// the scrape's.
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
        let missing = std::env::temp_dir().join("edgerush-no-such-service.yaml");
        let args = ["--config".to_owned(), missing.display().to_string()];
        assert_eq!(run(args.into_iter()), ExitCode::from(2));
        let now = getrlimit(Resource::Nofile);
        match now.maximum {
            Some(hard) => assert_eq!(now.current, Some(hard)),
            None => assert!(now.current >= Some(1 << 20), "{now:?}"),
        }
    }

    /// It turns transparent huge pages off for its process as it starts, before its config
    /// file is read, whatever the process had (#618).
    #[cfg(target_os = "linux")]
    #[test]
    fn it_turns_huge_pages_off_as_it_starts() {
        use rustix::thread::{disable_transparent_huge_pages, transparent_huge_pages_are_disabled};
        disable_transparent_huge_pages(false).unwrap();
        assert_eq!(transparent_huge_pages_are_disabled(), Ok(false));
        let missing = std::env::temp_dir().join("edgerush-no-such-service.yaml");
        let args = ["--config".to_owned(), missing.display().to_string()];
        assert_eq!(run(args.into_iter()), ExitCode::from(2));
        assert_eq!(transparent_huge_pages_are_disabled(), Ok(true));
    }

    /// It starts the thread that has the allocator hand back what was freed as it starts,
    /// before its config file is read (#814).
    #[cfg(target_os = "linux")]
    #[test]
    fn it_starts_handing_freed_memory_back_as_it_starts() {
        let missing = std::env::temp_dir().join("edgerush-no-such-service.yaml");
        let args = ["--config".to_owned(), missing.display().to_string()];
        assert_eq!(run(args.into_iter()), ExitCode::from(2));
        // The thread names itself as it starts, which may come after `run` has returned.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while threads_named("allocator") == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(threads_named("allocator"), 1);
    }

    /// How many of the process's threads have this name.
    #[cfg(target_os = "linux")]
    fn threads_named(name: &str) -> usize {
        std::fs::read_dir("/proc/self/task")
            .unwrap()
            .filter(|task| {
                let comm = task.as_ref().unwrap().path().join("comm");
                std::fs::read_to_string(comm).is_ok_and(|named| named.trim_end() == name)
            })
            .count()
    }

    #[test]
    fn a_file_is_read_and_its_tls_files_found_beside_it() {
        let directory =
            std::env::temp_dir().join(format!("edgerush-ratelimit-service-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("service.yaml");
        // An absolute path is taken as it is.
        let elsewhere = std::env::temp_dir().join("elsewhere").join("pod.key");
        std::fs::write(
            &path,
            with(&format!(
                "tls:\n  certificate: pod.pem\n  key: '{}'\n  authorities: ca.pem\n  \
                 trust_domain: edge.cluster.local\n",
                elsewhere.display()
            )),
        )
        .unwrap();
        let file = read(&path, None, Memory::NoLimit);
        let missing = directory.join("missing.yaml");
        let not_read = read(&missing, None, Memory::NoLimit);
        std::fs::remove_dir_all(&directory).unwrap();
        let tls = file.unwrap().tls.unwrap();
        assert_eq!(
            (tls.certificate, tls.key, tls.authorities),
            (
                directory.join("pod.pem"),
                elsewhere,
                directory.join("ca.pem")
            )
        );
        let said = not_read.unwrap_err();
        assert!(
            said.starts_with(&format!("{}: ", missing.display())),
            "{said}"
        );
    }

    /// Kubernetes gives a pod its own address in `POD_IP` (06 §4); one that is no IP is
    /// refused as the pod starts, not dialled.
    #[test]
    fn its_own_address_is_the_ip_in_pod_ip() {
        assert_eq!(own_address(None), Ok(None));
        assert_eq!(
            own_address(Some("10.1.2.3".into())),
            Ok(Some("10.1.2.3".parse().unwrap()))
        );
        assert_eq!(
            own_address(Some("fd00::1".into())),
            Ok(Some("fd00::1".parse().unwrap()))
        );
        assert_eq!(
            own_address(Some("rl-0.rl".into())),
            Err("POD_IP `rl-0.rl` is not an IP address".to_owned())
        );
    }

    #[test]
    fn a_file_refused_is_said_with_its_path() {
        let directory = std::env::temp_dir().join(format!(
            "edgerush-ratelimit-service-refused-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("service.yaml");
        std::fs::write(&path, with("shards: 256\n")).unwrap();
        let refused = read(&path, None, Memory::NoLimit);
        std::fs::remove_dir_all(&directory).unwrap();
        let said = refused.unwrap_err();
        assert!(
            said.starts_with(&format!("{}: ", path.display())) && said.contains("shards"),
            "{said}"
        );
    }

    /// A lone pod on its store, beside its streams or apart.
    fn lone(apart: bool) -> StorePod {
        let address = "127.0.0.1:7000".to_owned();
        let node = Pod::new(1, address.clone(), edgerush_cluster::Config::defaults(), []);
        if apart {
            StorePod::start_apart(node, address, Dial::Plain, Vec::new()).unwrap()
        } else {
            StorePod::start(node, address, Dial::Plain, Vec::new()).unwrap()
        }
    }

    /// A pod whose store's task panics, beside its streams or on a thread of its own, ends
    /// its serving as a store gone, never told to stop.
    #[tokio::test]
    async fn a_pod_whose_store_panics_stops_serving() {
        for apart in [false, true] {
            let pod = lone(apart);
            let gone = pod.with::<()>(|_, _| panic!("a store gone")).await;
            assert_eq!(gone, None);
            let ended = tokio::time::timeout(
                Duration::from_secs(5),
                until_ended(&pod, std::future::pending(), GRACE),
            )
            .await;
            assert_eq!(ended, Ok(Ended::StoreGone), "apart: {apart}");
        }
    }

    /// Told to stop, a pod drains, and its store's task ending then is no failure.
    #[tokio::test]
    async fn a_pod_told_to_stop_drains_and_ends() {
        for apart in [false, true] {
            let pod = lone(apart);
            let ended =
                tokio::time::timeout(Duration::from_secs(5), until_ended(&pod, async {}, GRACE))
                    .await;
            assert_eq!(ended, Ok(Ended::Drained), "apart: {apart}");
            assert!(!pod.ready().await, "apart: {apart}: still serving");
        }
    }

    /// A drain's deadline is the pod's grace less its connections' last call and 2 s, so that
    /// its whole stop ends 2 s before the kubelet's kill; at once where the grace is too short
    /// for any; and none past what the clock can say (#883).
    #[test]
    fn a_drain_ends_three_seconds_inside_its_grace() {
        let told = Instant::now();
        let after = |seconds| Some(told + Duration::from_secs(seconds));
        assert_eq!(drain_by(told, GRACE), after(27));
        assert_eq!(drain_by(told, Duration::from_secs(138)), after(135));
        assert_eq!(drain_by(told, Duration::from_secs(3)), after(0));
        assert_eq!(drain_by(told, Duration::from_secs(1)), after(0));
        assert_eq!(drain_by(told, Duration::MAX), None);
    }

    /// The address of a listener that takes connections and never answers on them: a peer
    /// whose streams never end.
    async fn silent() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((connection, _)) = listener.accept().await {
                held.push(connection);
            }
        });
        address
    }

    /// Gives lone pod `pod`, pod 1, the table its leader would commit for it among two more,
    /// reached at `peers`, or, `drained`, with those two alone after it has drained: the
    /// shards it owns there.
    async fn table_of_three(pod: &StorePod, peers: String, drained: bool) -> usize {
        use edgerush_cluster::Message;
        let ours = || (1, "127.0.0.1:7000".to_owned());
        pod.with(move |node, now| {
            let shards = node.config().shards;
            let mut members: std::collections::BTreeMap<_, _> =
                (2..=3).map(|id| (id, peers.clone())).collect();
            if !drained {
                members.insert(ours().0, ours().1);
            }
            let mut table = edgerush_cluster::table::first(&members, shards, 2, 1);
            if drained {
                // Draining, owning nothing, voting nowhere: a table later than the first.
                table.members.insert(ours().0, ours().1);
                table.draining.push(1);
                table.version += 1;
            }
            let owned = table.owned_by(1).count();
            let _sent = node.receive(2, Message::TableReply { table }, now);
            owned
        })
        .await
        .unwrap()
    }

    /// Told to stop with no majority to drain with, a pod has its drain cut short 3 s inside
    /// its grace, and ends failed, saying how many shards it had not handed on (#883).
    #[tokio::test]
    async fn a_pod_that_cannot_drain_is_cut_short_inside_its_grace() {
        for apart in [false, true] {
            let pod = lone(apart);
            let owned = table_of_three(&pod, silent().await, false).await;
            assert!(owned > 0);
            let told = Instant::now();
            let grace = Duration::from_secs(4);
            let ended =
                tokio::time::timeout(Duration::from_secs(10), until_ended(&pod, async {}, grace))
                    .await;
            let took = told.elapsed();
            assert_eq!(ended, Ok(Ended::Cut { shards: owned }), "apart: {apart}");
            assert!(
                took >= Duration::from_secs(1) && took < Duration::from_secs(3),
                "apart: {apart}: cut after {took:?}"
            );
        }
        assert_eq!(
            cut_short(5),
            "its drain was cut short by its grace period, 5 shards not handed on"
        );
    }

    /// A pod drained near its drain's deadline stops by it, whatever its streams still hold:
    /// to peers that never read what it sent, it held its stop 5 s ([`STREAMS_IDLE`]) past
    /// the drain, and so past its grace (#883).
    ///
    /// [`STREAMS_IDLE`]: edgerush_ratelimit_service::cluster::pod::STREAMS_IDLE
    #[tokio::test]
    async fn a_pod_drained_near_its_deadline_waits_for_its_streams_no_longer() {
        for apart in [false, true] {
            let pod = lone(apart);
            let peers = silent().await;
            let _owned = table_of_three(&pod, peers.clone(), false).await;
            // Its links dialled, and holding what it sent its peers.
            tokio::time::sleep(Duration::from_millis(300)).await;
            let told = Instant::now();
            let grace = Duration::from_secs(4);
            let drained = async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                table_of_three(&pod, peers, true).await
            };
            let (ended, owned) = tokio::join!(
                tokio::time::timeout(Duration::from_secs(10), until_ended(&pod, async {}, grace)),
                drained,
            );
            let took = told.elapsed();
            assert_eq!(owned, 0);
            assert_eq!(ended, Ok(Ended::Drained), "apart: {apart}");
            assert!(
                took < Duration::from_millis(1_500),
                "apart: {apart}: stopped after {took:?}"
            );
        }
    }

    /// Told to stop as its store's task panics, a pod ends failed, as it does serving: not
    /// as drained, which it is not (#878).
    #[tokio::test]
    async fn a_pod_whose_store_panics_as_it_is_told_to_stop_ends_failed() {
        for apart in [false, true] {
            let pod = lone(apart);
            // Told once the panic is on its way to the store's task, which takes it before
            // the drain.
            let told = async {
                let mut panicking = std::pin::pin!(pod.with::<()>(|_, _| panic!("a store gone")));
                std::future::poll_fn(|cx| {
                    let _sent = panicking.as_mut().poll(cx);
                    std::task::Poll::Ready(())
                })
                .await;
            };
            let ended =
                tokio::time::timeout(Duration::from_secs(5), until_ended(&pod, told, GRACE)).await;
            assert_eq!(ended, Ok(Ended::StoreGone), "apart: {apart}");
        }
    }

    /// Serving, a pod whose store's task panics stops serving and ends failed, for its
    /// process to exit so and be restarted.
    #[tokio::test]
    async fn a_serving_pod_whose_store_panics_ends_failed() {
        let pod = lone(true);
        let running = Running {
            listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            serving: None,
            memory: Memory::NoLimit,
            stalls: Stalls::new(stalls::WITHIN, |_| {}),
            metrics: None,
            health: None,
            grace: GRACE,
        };
        let (ended, gone) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(5), running.run(pod.clone())),
            async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                pod.with::<()>(|_, _| panic!("a store gone")).await
            },
        );
        assert_eq!(gone, None);
        let said = ended.unwrap().unwrap_err().to_string();
        assert!(said.contains("store's task ended"), "{said}");
    }

    /// The status `GET path` is answered with at `address`, asked on a connection of its
    /// own as a probe or a scrape asks; none if the connection is closed unanswered.
    async fn asked(address: SocketAddr, path: &str) -> Option<u16> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let asking = async {
            let mut stream = tokio::net::TcpStream::connect(address).await.ok()?;
            let request = format!("GET {path} HTTP/1.1\r\nhost: pod\r\n\r\n");
            stream.write_all(request.as_bytes()).await.ok()?;
            let mut answer = Vec::new();
            // Closed by a reset where the listener had no room, as by an end.
            let _ended = stream.read_to_end(&mut answer).await;
            let answer = String::from_utf8(answer).ok()?;
            answer.split(' ').nth(1)?.parse().ok()
        };
        tokio::time::timeout(Duration::from_secs(10), asking)
            .await
            .unwrap_or_else(|_| panic!("{path} at {address}: neither answered nor closed"))
    }

    /// Whoever reaches a pod's metrics can hold every connection they take at once, and
    /// leaves its readiness probe answered all the same, on a listener of its own: with the
    /// two on one, ten idle connections kept a healthy pod's probe out, and the pod out of
    /// its Service (#830). A scrape that comes while they are held waits for one to end, as
    /// a data plane's and the control plane's do, where it was closed unanswered (#844).
    #[tokio::test]
    async fn connections_held_on_its_metrics_leave_its_readiness_probe_answered() {
        let pod = lone(false);
        let listener = || async { TcpListener::bind("127.0.0.1:0").await.unwrap() };
        let (metrics, health) = (listener().await, listener().await);
        let scraped_at = metrics.local_addr().unwrap();
        let probed_at = health.local_addr().unwrap();
        let running = Running {
            listener: listener().await,
            memory: Memory::NoLimit,
            stalls: Stalls::new(stalls::WITHIN, |_| {}),
            serving: None,
            metrics: Some(metrics),
            health: Some(health),
            grace: GRACE,
        };
        let asking = async {
            let mut held = Vec::new();
            for _ in 0..10 {
                held.push(tokio::net::TcpStream::connect(scraped_at).await.unwrap());
            }
            // Its metrics have no room left: a scrape waits, neither answered nor closed.
            let mut waiting = std::pin::pin!(asked(scraped_at, "/metrics"));
            assert!(
                tokio::time::timeout(Duration::from_millis(300), &mut waiting)
                    .await
                    .is_err(),
                "a scrape past the most at once was answered or closed"
            );
            // Its probe is answered: not ready, a pod no table names.
            assert_eq!(asked(probed_at, "/ready").await, Some(503));
            // Let go of, the scrape that waited is answered, and says nothing of its
            // readiness.
            drop(held);
            assert_eq!(waiting.await, Some(200));
            assert_eq!(asked(scraped_at, "/ready").await, Some(404));
            assert_eq!(asked(probed_at, "/metrics").await, Some(404));
        };
        tokio::select! {
            ended = running.run(pod) => panic!(
                "the pod stopped serving: {:?}",
                ended.map_err(|error| error.to_string())
            ),
            () = asking => {}
        }
    }

    fn on(on: usize) -> Cpus {
        Cpus { on, quota: None }
    }

    fn quota(on: usize, time: u64) -> Cpus {
        Cpus {
            on,
            quota: Some(Quota {
                time,
                period: 100_000,
            }),
        }
    }

    /// Without a quota read, its store's task gets a thread of its own once the pod may run
    /// on two CPUs, however many; with one or none, everything shares one thread.
    #[test]
    fn a_pods_store_gets_a_thread_of_its_own_from_two_cpus() {
        assert_eq!(layout(on(0)), Layout::One);
        assert_eq!(layout(on(1)), Layout::One);
        assert_eq!(layout(on(2)), Layout::Apart);
        assert_eq!(layout(on(64)), Layout::Apart);
    }

    /// A quota above one CPU's time counts as two, not rounded down to one as
    /// `available_parallelism` rounds it (#662); one CPU's time or less shares one thread
    /// however many CPUs the pod may run on, and so does a pod held to one CPU whatever its
    /// quota.
    #[test]
    fn a_quota_above_one_cpu_gives_its_store_a_thread_of_its_own() {
        assert_eq!(layout(quota(8, 50_000)), Layout::One);
        assert_eq!(layout(quota(8, 100_000)), Layout::One);
        assert_eq!(layout(quota(8, 100_001)), Layout::Apart);
        assert_eq!(layout(quota(8, 120_000)), Layout::Apart);
        assert_eq!(layout(quota(8, 150_000)), Layout::Apart);
        assert_eq!(layout(quota(8, 400_000)), Layout::Apart);
        assert_eq!(layout(quota(1, 150_000)), Layout::One);
    }

    #[test]
    fn what_a_pod_runs_on_is_said() {
        assert_eq!(on(8).to_string(), "8 CPUs");
        assert_eq!(
            quota(8, 150_000).to_string(),
            "1.5 CPUs by its cgroup's quota, of 8 it may run on"
        );
        assert_eq!(
            quota(4, 120_000).to_string(),
            "1.2 CPUs by its cgroup's quota, of 4 it may run on"
        );
    }

    #[test]
    fn a_pods_streams_run_on_one_thread() {
        use tokio::runtime::RuntimeFlavor;
        assert_eq!(
            runtime().unwrap().handle().runtime_flavor(),
            RuntimeFlavor::CurrentThread
        );
    }
}
