//! The open files and the memory the process may hold, and what that allows each worker:
//! connections, and storage for requests ([03 §9] in the docs).
//!
//! The process raises its soft open-file limit to its hard limit as it starts, before it
//! opens a socket ([`edgerush_control_service::open_files`]): under containerd 2.x a
//! container is given 1,024, about a thousand sockets for clients and upstreams together.
//! What a worker may then hold follows from what was got, so that a worker stops at its
//! cap — where the fair share between listeners and the pause that costs nothing are —
//! rather than at the descriptors running out, where accepting fails and is tried again.
//!
//! A pod's memory limit is enforced by the kernel through its cgroup: at `memory.max` the
//! OOM killer ends the process, every connection with it, and at `memory.high`, where one
//! is set, the pod is throttled with reclaim. A worker's storage for requests is a fixed
//! number that knows nothing of either, so it is sized from the lower of the two as the
//! process starts, as Envoy Gateway sizes Envoy's heap from the pod's limit.
//!
//! The rate limits' keys come first ([`edgerush_config::memory`]): their cap, the config's
//! or else worked out from the limit, and half as much again, are set aside. Of what is
//! left, half, shared among the workers, is for what the storage account counts, never more
//! than a worker's own bound, which is also what it has without a limit; the rest is for
//! what it does not — connection and TLS state, the kernel's socket buffers, what the
//! allocator keeps. The cap is never more than leaves each worker its floors, storage's and
//! one connection's, within the limit: one beyond that, as a limit the config did not know
//! of (a LimitRange's) can make it, is cut to the most that does.
//!
//! That rest holds the connections, which no storage account counts: so it is shared out as
//! the memory each worker's connections may be charged, each kind at what it was measured
//! to cost the pod, beside the cap on how many it may hold, which open files set.
//!
//! [03 §9]: ../../../docs/03-data-plane.md

use crate::per_core::CONNECTIONS_PER_WORKER;
use edgerush_config::memory::{default_max_key_bytes, set_aside};
pub(crate) use edgerush_control_service::memory_limit::{Memory, memory};
use edgerush_control_service::open_files::OpenFiles;
use edgerush_proxy::{H1Limits, KeyCap};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

/// The least storage a worker is given, however small the limit: room for 128 heads of the
/// largest size, so that no limit leaves a worker unable to read a request.
const STORAGE_FLOOR: usize = 8 * 1024 * 1024;

/// What the dearest kind of connection costs the pod, an HTTP/3 connection
/// ([`edgerush_config::memory`]): a worker's connections may always be charged at least
/// that, so that a worker can always take one of any kind.
const CONNECTION_FLOOR: u64 = {
    use edgerush_config::memory::{CONNECTION_COST, QUIC_CONNECTION_COST, UDP_SESSION_COST};
    let dearer = if QUIC_CONNECTION_COST > CONNECTION_COST {
        QUIC_CONNECTION_COST
    } else {
        CONNECTION_COST
    };
    if UDP_SESSION_COST > dearer {
        UDP_SESSION_COST
    } else {
        dearer
    }
};

/// Open files kept for what is not a client's connection: the listening sockets, the
/// scrape's, the health checker's probes, files. Never more than half of a small limit.
const RESERVE: u64 = 1024;

/// Open files a client's connection takes: its own, and in most cases one to its upstream.
const PER_CONNECTION: u64 = 2;

/// The rate limits' keys as the data plane starts: the cap `stated` by its first config
/// (the outer none where the mode keeps no keys, the inner where it leaves the cap to the
/// data plane), and the cap a config leaving it out runs at, worked out from `memory` and
/// `workers`; either cut to what fits beside the workers' floors ([`fitting`]). The cap it
/// starts with is the most any later config has it hold.
pub(crate) fn key_cap(stated: Option<Option<u64>>, memory: Memory, workers: NonZeroUsize) -> Keys {
    let limit = match memory {
        Memory::NoLimit => None,
        Memory::Limit { bytes, .. } => Some(bytes),
    };
    let count = std::num::NonZeroU64::try_from(workers).unwrap_or(std::num::NonZeroU64::MIN);
    let default = default_max_key_bytes(limit, count);
    let (wanted, whence) = match (stated, limit) {
        (None, _) => (0, OFF),
        (Some(Some(stated)), _) => (stated, "the config's"),
        (Some(None), None) => (default, "no limit to work from"),
        (Some(None), Some(limit)) if default == limit / 4 => (default, "a quarter of the limit"),
        (Some(None), Some(_)) => (default, "what the workers leave, less half again"),
    };
    let fits = limit.map(|bytes| fitting(bytes, workers));
    let most = fits.map_or(wanted, |fits| wanted.min(fits));
    Keys {
        cap: KeyCap { default, most },
        whence,
        cut_from: (most < wanted).then_some(wanted),
        fits,
    }
}

/// The largest key cap whose share of a limit of `bytes`, the cap and half again
/// ([`set_aside`]), leaves each of `workers` its floors: storage's and the dearest
/// connection's. Nothing where the floors alone take the limit.
pub(crate) fn fitting(bytes: u64, workers: NonZeroUsize) -> u64 {
    let storage = STORAGE_FLOOR.min(H1Limits::default().storage);
    let floor = u64::try_from(storage)
        .unwrap_or(u64::MAX)
        .saturating_add(CONNECTION_FLOOR);
    let count = u64::try_from(workers.get()).unwrap_or(u64::MAX);
    let room = bytes.saturating_sub(count.saturating_mul(floor));
    // The most whose half again is within `room`, two thirds of it: of each whole three,
    // two, and of the one or two bytes left over, the one that integer halving lets in.
    room / 3 * 2 + (room % 3 * 2 + 1) / 3
}

/// Where a key cap comes from when the mode keeps no keys.
const OFF: &str = "rate limiting off";

/// The rate limits' keys as the data plane starts: what they may hold, where the cap it
/// started with came from, and the most the pod's memory holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Keys {
    pub(crate) cap: KeyCap,
    pub(crate) whence: &'static str,
    /// The cap, stated or worked out, that was cut to what fits; none where it fit.
    pub(crate) cut_from: Option<u64>,
    /// The most that fits beside the workers' floors ([`fitting`]); none with no limit.
    pub(crate) fits: Option<u64>,
}

/// What a reload asking its keys to hold `wanted` bytes, which the data plane runs at
/// `running` instead, is warned of: a restart raises the cap only up to what the pod's
/// memory fits beside the workers' floors (`fits`), so not at all where it holds that.
pub(crate) fn held_back(wanted: u64, running: u64, fits: Option<u64>) -> String {
    match fits {
        Some(fits) if fits <= running => format!(
            "the keys' cap of {wanted} bytes is more than the pod's memory holds beside each worker's floors: they hold {running}"
        ),
        _ => format!(
            "the keys' cap of {wanted} bytes is more than the data plane started with: they hold {running} until it restarts"
        ),
    }
}

/// What `memory` leaves storage and connections once what a key cap of `most` sets aside
/// is taken out, or nothing if it takes all.
pub(crate) fn beside_keys(memory: Memory, most: u64) -> Memory {
    match memory {
        Memory::NoLimit => Memory::NoLimit,
        Memory::Limit { bytes, from } => Memory::Limit {
            bytes: bytes.saturating_sub(set_aside(most)),
            from,
        },
    }
}

/// How many connections each of `workers` may hold, and what set it: under `open_files`,
/// what the limit leaves after the reserve, two open files to a connection, shared out,
/// never more than [`CONNECTIONS_PER_WORKER`] and never none. And under `memory`, what its
/// connections may be charged: what storage leaves of it ([`storage_per_worker`]), shared
/// out, never less than the dearest kind's cost; none with no limit.
pub(crate) fn connections_per_worker(
    open_files: OpenFiles,
    memory: Memory,
    workers: NonZeroUsize,
) -> Connections {
    let workers = u64::try_from(workers.get()).unwrap_or(u64::MAX);
    let by_files = open_files.limit().map(|limit| {
        usize::try_from((limit - RESERVE.min(limit / 2)) / PER_CONNECTION / workers)
            .unwrap_or(usize::MAX)
            .clamp(1, CONNECTIONS_PER_WORKER)
    });
    let (each, set_by) = match by_files {
        Some(files) if files < CONNECTIONS_PER_WORKER => (files, "open files"),
        _ => (CONNECTIONS_PER_WORKER, "a worker's bound"),
    };
    let memory = match memory {
        Memory::NoLimit => None,
        Memory::Limit { .. } => Some(
            usize::try_from((beside_storage(memory, workers) / workers).max(CONNECTION_FLOOR))
                .unwrap_or(usize::MAX),
        ),
    };
    Connections {
        each,
        set_by,
        memory,
    }
}

/// What storage leaves of `memory`'s limit on `workers` workers: storage takes half up to
/// its ceiling, and what it cannot use is left with the rest.
fn beside_storage(memory: Memory, workers: u64) -> u64 {
    let Memory::Limit { bytes, .. } = memory else {
        return u64::MAX;
    };
    let count = usize::try_from(workers)
        .ok()
        .and_then(NonZeroUsize::new)
        .unwrap_or(NonZeroUsize::MIN);
    let storage = u64::try_from(storage_per_worker(memory, count)).unwrap_or(u64::MAX);
    bytes.saturating_sub(storage.saturating_mul(workers))
}

/// Each of `workers`' share of the open files: the limit less the reserve, divided among
/// them. Its client connections and its sockets to upstreams count against it together, so
/// that what the connection cap leaves of it goes to upstream sockets and no worker runs
/// the process out of files under its cap (03 §9). None where there is no limit.
pub(crate) fn descriptors_per_worker(
    open_files: OpenFiles,
    workers: NonZeroUsize,
) -> Option<usize> {
    let workers = u64::try_from(workers.get()).unwrap_or(u64::MAX);
    open_files.limit().map(|limit| {
        usize::try_from((limit - RESERVE.min(limit / 2)) / workers).unwrap_or(usize::MAX)
    })
}

/// Where the pod's socket memory is read under `memory`: its cgroup's `memory.stat`, where
/// it says it (03 §9). None with no limit, or where it does not.
pub(crate) fn pod_sockets(memory: Memory) -> Option<PathBuf> {
    memory.bytes()?;
    edgerush_control_service::memory_limit::memory_stat()
        .filter(|stat| edgerush_proxy::pod_sockets::read(stat).is_some())
}

/// What the start says of the kernel's memory for the sockets under `memory`: counted, the
/// pod's read from `stat`, or why not.
pub(crate) fn described_sockets(memory: Memory, stat: Option<&Path>) -> String {
    match (memory, stat) {
        (Memory::NoLimit, _) => "kernel socket memory: not counted, no memory limit".to_owned(),
        (Memory::Limit { .. }, Some(stat)) => format!(
            "kernel socket memory: counted; the pod's read from {} each second",
            stat.display()
        ),
        (Memory::Limit { .. }, None) => "kernel socket memory: counted as the workers' sockets \
                                          hold it; the pod's not read, no sock in its cgroup's \
                                          memory.stat"
            .to_owned(),
    }
}

/// The local ports the kernel gives out in this network namespace, which UDP sessions hold
/// one each of ([24 §7](../../../docs/24-udp-proxying.md)): its range, IPv4's and IPv6's
/// alike, less those reserved within it. None where it cannot be read, as off Linux.
pub(crate) fn local_ports() -> Option<usize> {
    let read = |name| std::fs::read_to_string(Path::new("/proc/sys/net/ipv4").join(name)).ok();
    // A kernel that does not say what is reserved is taken to reserve nothing.
    let reserved = read("ip_local_reserved_ports").unwrap_or_default();
    ports_of(&read("ip_local_port_range")?, &reserved)
}

/// How many ports `range`, as `ip_local_port_range` says it (two numbers, both within),
/// leaves of what `reserved`, as `ip_local_reserved_ports` says it (numbers and ranges
/// between commas), keeps out of it. None for a range that is not one.
fn ports_of(range: &str, reserved: &str) -> Option<usize> {
    let mut ends = range.split_whitespace().map(str::parse::<u16>);
    let (Some(Ok(low)), Some(Ok(high)), None) = (ends.next(), ends.next(), ends.next()) else {
        return None;
    };
    if low > high {
        return None;
    }
    // The kernel says them in order, each once, joined where they touch.
    let kept: usize = reserved
        .trim()
        .split(',')
        .filter_map(|part| {
            let (from, to) = part.split_once('-').unwrap_or((part, part));
            let from = from.parse::<u16>().ok()?.max(low);
            let to = to.parse::<u16>().ok()?.min(high);
            (from <= to).then(|| usize::from(to - from) + 1)
        })
        .sum();
    Some((usize::from(high - low) + 1).saturating_sub(kept))
}

/// How many UDP sessions the workers may hold together, of `ports` local ports: all but a
/// sixteenth, and never none. The kernel looks for a free port by trying them, which costs
/// a new session twice what it does in an empty range with fifteen sixteenths held, and two
/// hundred times with every one; and what is left is what the resolver asks its questions
/// from.
pub(crate) fn udp_sessions(ports: usize) -> usize {
    (ports - ports / 16).max(1)
}

/// What the start says of the UDP sessions there may be, of `ports` local ports.
pub(crate) fn described_udp_sessions(ports: Option<usize>) -> String {
    match ports {
        Some(ports) => format!(
            "UDP sessions: at most {} together, of {ports} local ports",
            udp_sessions(ports)
        ),
        None => "UDP sessions: bounded as connections alone, the local ports not read".to_owned(),
    }
}

/// How many connections a worker may hold, which limit set it, and how much memory they
/// may be charged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Connections {
    pub(crate) each: usize,
    pub(crate) set_by: &'static str,
    /// In bytes; none with no memory limit.
    pub(crate) memory: Option<usize>,
}

/// What each of `workers` may hold for requests under `memory`, what the keys leave of the
/// limit ([`beside_keys`]): half of it shared out, never more than a worker's own bound nor
/// less than [`STORAGE_FLOOR`].
pub(crate) fn storage_per_worker(memory: Memory, workers: NonZeroUsize) -> usize {
    let ceiling = H1Limits::default().storage;
    let Memory::Limit { bytes, .. } = memory else {
        return ceiling;
    };
    let workers = u64::try_from(workers.get()).unwrap_or(u64::MAX);
    let each = bytes / 2 / workers;
    usize::try_from(each)
        .unwrap_or(usize::MAX)
        .clamp(STORAGE_FLOOR.min(ceiling), ceiling)
}

/// What the start says of the pod's `memory`, the keys' cap and what it sets aside, and
/// the storage it allows each worker.
pub(crate) fn described_memory(memory: Memory, keys: Keys, storage: usize) -> String {
    const MIB: u64 = 1024 * 1024;
    let each = format!("{} MiB storage a worker", storage / (1024 * 1024));
    let cap = keys.cap.most;
    let held = match keys.cut_from {
        _ if keys.whence == OFF => format!("no keys ({OFF})"),
        None => format!("keys {} MiB ({})", cap / MIB, keys.whence),
        Some(wanted) if cap == 0 => format!(
            "no room for keys ({}, {} MiB, cut: each worker's floors alone take the limit)",
            keys.whence,
            wanted / MIB
        ),
        Some(wanted) => format!(
            "keys {} MiB ({}, {} MiB, cut to what fits beside each worker's floors)",
            cap / MIB,
            keys.whence,
            wanted / MIB
        ),
    };
    match memory {
        Memory::NoLimit => format!("memory: no limit; {held}; {each}"),
        Memory::Limit { bytes, from } => {
            // Never all of the limit: the cap leaves every worker its floors (`fitting`).
            let aside = match cap {
                0 => String::new(),
                _ => format!(", {} MiB set aside", set_aside(cap) / MIB),
            };
            format!(
                "memory: limit {} MiB ({from}); {held}{aside}; {each}",
                bytes / MIB
            )
        }
    }
}

/// What the start says of the open files, and the connections each worker may hold, what
/// set that, and the memory they may be charged.
pub(crate) fn described(open_files: OpenFiles, connections: Connections) -> String {
    let mut each = format!(
        "{} connections a worker, by {}",
        connections.each, connections.set_by
    );
    if let Some(memory) = connections.memory {
        const KIB: usize = 1024;
        let memory = match memory / (KIB * KIB) {
            0 => format!("{} KiB", memory / KIB),
            mebibytes => format!("{mebibytes} MiB"),
        };
        each.push_str(&format!(", charged at most {memory} of memory"));
    }
    match open_files.described() {
        Some(files) => format!("{files}; {each}"),
        None => each,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workers(count: usize) -> NonZeroUsize {
        NonZeroUsize::new(count).unwrap()
    }

    fn limit(now: u64) -> OpenFiles {
        OpenFiles::Raised {
            was: Some(1024),
            now: Some(now),
        }
    }

    fn bound(each: usize, set_by: &'static str, memory: Option<u64>) -> Connections {
        let memory = memory.map(|bytes| usize::try_from(bytes).unwrap());
        Connections {
            each,
            set_by,
            memory,
        }
    }

    /// Open files, or a worker's bound, set how many connections a worker may hold, and
    /// memory, apart, what they may be charged: what storage leaves, shared out.
    #[test]
    fn the_cap_is_from_open_files_and_the_memory_from_what_storage_leaves() {
        // 512 MiB, 4 workers: storage 64 MiB each, and 256 MiB left, 64 MiB each: 2,048
        // TCP connections at 32 KiB, or 1,365 HTTP/3 at 48 KiB.
        assert_eq!(
            connections_per_worker(limit(524_288), limited(512 * MIB), workers(4)),
            bound(CONNECTIONS_PER_WORKER, "a worker's bound", Some(64 * MIB))
        );
        // 1 GiB beside a hard limit of 65,536 open files: the files' 8,064, and 128 MiB.
        assert_eq!(
            connections_per_worker(limit(65_536), limited(1024 * MIB), workers(4)),
            bound(8_064, "open files", Some(128 * MIB))
        );
        // 8 GiB: storage at its ceiling, 1 GiB, and 7 GiB left, 1,792 MiB each.
        assert_eq!(
            connections_per_worker(limit(524_288), limited(8192 * MIB), workers(4)),
            bound(CONNECTIONS_PER_WORKER, "a worker's bound", Some(1792 * MIB))
        );
        // A small memory limit with no open-file limit to speak of: 64 MiB on 2 workers,
        // storage 16 MiB each, 16 MiB left each.
        assert_eq!(
            connections_per_worker(OpenFiles::NoLimit, limited(64 * MIB), workers(2)),
            bound(CONNECTIONS_PER_WORKER, "a worker's bound", Some(16 * MIB))
        );
        // Open files fewer than memory allows, far fewer.
        assert_eq!(
            connections_per_worker(limit(4_096), limited(8192 * MIB), workers(1)),
            bound(1_536, "open files", Some(7936 * MIB))
        );
        // However small, room for one connection of the dearest kind, HTTP/3.
        assert_eq!(
            connections_per_worker(OpenFiles::NoLimit, limited(0), workers(1)),
            bound(CONNECTIONS_PER_WORKER, "a worker's bound", Some(48 * 1024))
        );
    }

    /// A worker's share of the files is the limit less the reserve (half of a small limit),
    /// divided among the workers: twice its cap where open files set the cap, so that
    /// what the cap leaves goes to its upstream sockets. None with no limit.
    #[test]
    fn a_workers_share_of_the_files_is_the_limit_less_the_reserve_shared_out() {
        assert_eq!(descriptors_per_worker(limit(1_024), workers(1)), Some(512));
        assert_eq!(
            descriptors_per_worker(limit(4_096), workers(2)),
            Some(1_536)
        );
        assert_eq!(
            descriptors_per_worker(limit(65_536), workers(8)),
            Some(8_064)
        );
        assert_eq!(
            descriptors_per_worker(limit(524_288), workers(8)),
            Some(65_408)
        );
        assert_eq!(descriptors_per_worker(OpenFiles::NoLimit, workers(4)), None);
        let cap = connections_per_worker(limit(4_096), Memory::NoLimit, workers(2));
        assert_eq!(
            Some(cap.each * 2),
            descriptors_per_worker(limit(4_096), workers(2))
        );
    }

    /// With no memory limit nothing is charged.
    #[test]
    fn with_no_memory_limit_nothing_is_charged() {
        for files in [
            limit(1024),
            limit(65_536),
            limit(524_288),
            OpenFiles::NoLimit,
        ] {
            let cap = connections_per_worker(files, Memory::NoLimit, workers(4));
            assert_eq!(cap.memory, None, "{cap:?}");
        }
    }

    /// Under a memory limit, the pod's socket memory is read from its cgroup's `memory.stat`
    /// wherever there is one: a cgroup v2's says its sockets' memory.
    #[cfg(target_os = "linux")]
    #[test]
    fn under_a_memory_limit_the_pods_socket_memory_is_read_from_its_cgroup() {
        let there =
            edgerush_control_service::memory_limit::memory_stat().filter(|stat| stat.exists());
        assert_eq!(pod_sockets(limited(512 * MIB)), there);
    }

    /// The local ports are the range's, both ends within, less those reserved in it.
    #[test]
    fn the_local_ports_are_the_range_less_those_reserved() {
        assert_eq!(ports_of("32768\t60999\n", "\n"), Some(28_232));
        assert_eq!(
            ports_of("32768\t60999\n", "40000,50000-50009\n"),
            Some(28_221)
        );
        assert_eq!(
            ports_of("1000 1999", "80,990-1009,1990-2100,9000"),
            Some(980),
            "only what is reserved within it counts"
        );
        assert_eq!(ports_of("5000 5000", "5000"), Some(0));
        for bad in ["", "32768", "60999 32768", "1 2 3", "a b", "1 70000"] {
            assert_eq!(ports_of(bad, ""), None, "{bad:?}");
        }
    }

    /// The sessions leave a sixteenth of the ports, and are never none.
    #[test]
    fn udp_sessions_leave_a_sixteenth_of_the_local_ports() {
        assert_eq!(udp_sessions(28_232), 26_468);
        assert_eq!(udp_sessions(16), 15);
        assert_eq!(udp_sessions(1), 1);
        assert_eq!(udp_sessions(0), 1);
        assert_eq!(
            described_udp_sessions(Some(28_232)),
            "UDP sessions: at most 26468 together, of 28232 local ports"
        );
        assert_eq!(
            described_udp_sessions(None),
            "UDP sessions: bounded as connections alone, the local ports not read"
        );
    }

    /// Linux says its range wherever this runs.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_local_ports_are_read_from_the_kernel() {
        assert!(local_ports().is_some_and(|ports| ports > 0));
    }

    /// The pod's socket memory is read only under a memory limit, and the start says whether
    /// the kernel's memory for the sockets is counted, and where the pod's is read.
    #[test]
    fn the_start_says_whether_the_kernels_socket_memory_is_counted() {
        assert_eq!(pod_sockets(Memory::NoLimit), None);
        assert_eq!(
            described_sockets(Memory::NoLimit, Some(Path::new("/x/memory.stat"))),
            "kernel socket memory: not counted, no memory limit"
        );
        assert_eq!(
            described_sockets(limited(512 * MIB), Some(Path::new("/x/memory.stat"))),
            "kernel socket memory: counted; the pod's read from /x/memory.stat each second"
        );
        assert_eq!(
            described_sockets(limited(512 * MIB), None),
            "kernel socket memory: counted as the workers' sockets hold it; the pod's not read, \
             no sock in its cgroup's memory.stat"
        );
    }

    proptest::proptest! {
        /// Whatever the limits, the workers' connections together are charged no more than
        /// storage leaves, unless that is less than a TCP connection each, which each always
        /// has; and the cap on how many is the open files' alone.
        #[test]
        fn the_workers_are_charged_no_more_than_storage_leaves(
            mebibytes in 0_u64..65_536,
            files in proptest::option::of(0_u64..2_000_000),
            count in 1_usize..64,
        ) {
            let files = match files {
                Some(now) => limit(now),
                None => OpenFiles::NoLimit,
            };
            let pod = limited(mebibytes * MIB);
            let cap = connections_per_worker(files, pod, workers(count));
            let each = cap.memory.unwrap() as u64;
            let left = beside_storage(pod, count as u64);
            proptest::prop_assert!(each >= CONNECTION_FLOOR, "{:?}", cap);
            proptest::prop_assert!(
                each * count as u64 <= left || each == CONNECTION_FLOOR,
                "{} each of {}: {:?}", each, left, cap
            );
            proptest::prop_assert_eq!(
                cap.each,
                connections_per_worker(files, Memory::NoLimit, workers(count)).each
            );
        }
    }

    #[test]
    fn a_limit_high_enough_leaves_the_cap_as_it_is() {
        // containerd 2.x's hard limit, raised to: room for the whole cap on up to seven
        // workers, and on eight a little less, (524,288 - 1,024) / 2 / 8.
        assert_eq!(
            connections_per_worker(limit(524_288), Memory::NoLimit, workers(7)).each,
            CONNECTIONS_PER_WORKER
        );
        assert_eq!(
            connections_per_worker(limit(524_288), Memory::NoLimit, workers(8)).each,
            32_704
        );
        assert_eq!(
            connections_per_worker(OpenFiles::NoLimit, Memory::NoLimit, workers(64)).each,
            CONNECTIONS_PER_WORKER
        );
        let unlimited = OpenFiles::Raised {
            was: None,
            now: None,
        };
        assert_eq!(
            connections_per_worker(unlimited, Memory::NoLimit, workers(4)).each,
            CONNECTIONS_PER_WORKER
        );
    }

    #[test]
    fn a_lower_limit_is_shared_out_after_the_reserve_two_files_to_a_connection() {
        // (65,536 - 1,024) / 2 / 4
        assert_eq!(
            connections_per_worker(limit(65_536), Memory::NoLimit, workers(4)).each,
            8_064
        );
        // More workers than that leaves less to each.
        assert_eq!(
            connections_per_worker(limit(524_288), Memory::NoLimit, workers(16)).each,
            16_352
        );
    }

    #[test]
    fn a_small_limit_keeps_half_for_the_reserve_and_never_leaves_a_worker_none() {
        // The 1,024 a process is given if it cannot raise it: 512 kept, 256 connections.
        assert_eq!(
            connections_per_worker(limit(1024), Memory::NoLimit, workers(1)).each,
            256
        );
        assert_eq!(
            connections_per_worker(limit(1024), Memory::NoLimit, workers(4)).each,
            64
        );
        let kept = OpenFiles::Kept {
            now: Some(16),
            why: std::io::ErrorKind::PermissionDenied,
        };
        assert_eq!(
            connections_per_worker(kept, Memory::NoLimit, workers(64)).each,
            1
        );
        assert_eq!(
            connections_per_worker(limit(0), Memory::NoLimit, workers(1)).each,
            1
        );
    }

    #[test]
    fn the_start_says_what_became_of_the_limit_and_what_each_worker_may_hold() {
        assert_eq!(
            described(limit(524_288), bound(32_768, "a worker's bound", None)),
            "open files: soft limit 1024 raised to 524288; 32768 connections a worker, by a worker's bound"
        );
        let same = OpenFiles::Raised {
            was: Some(4096),
            now: Some(4096),
        };
        assert_eq!(
            described(same, bound(1_792, "open files", None)),
            "open files: soft limit 4096; 1792 connections a worker, by open files"
        );
        let kept = OpenFiles::Kept {
            now: Some(1024),
            why: std::io::ErrorKind::PermissionDenied,
        };
        assert_eq!(
            described(kept, bound(256, "open files", None)),
            "open files: soft limit 1024, not raised (permission denied); 256 connections a worker, by open files"
        );
        assert_eq!(
            described(
                OpenFiles::NoLimit,
                bound(32_768, "a worker's bound", Some(64 * MIB))
            ),
            "32768 connections a worker, by a worker's bound, charged at most 64 MiB of memory"
        );
        assert_eq!(
            described(limit(4_096), bound(1_536, "open files", Some(32 * 1024))),
            "open files: soft limit 1024 raised to 4096; 1536 connections a worker, by open files, charged at most 32 KiB of memory"
        );
    }

    const MIB: u64 = 1024 * 1024;

    fn limited(bytes: u64) -> Memory {
        Memory::Limit {
            bytes,
            from: "memory.max",
        }
    }

    const GIB: u64 = 1024 * MIB;

    #[test]
    fn storage_is_half_the_limit_shared_out_within_the_floor_and_the_ceiling() {
        let ceiling = H1Limits::default().storage;
        assert_eq!(storage_per_worker(Memory::NoLimit, workers(4)), ceiling);
        // 512 MiB, 4 workers: 64 MiB each.
        assert_eq!(storage_per_worker(limited(512 * MIB), workers(4)), 64 << 20);
        // 2 GiB, 4 workers: 256 MiB each, the ceiling.
        assert_eq!(storage_per_worker(limited(2 * GIB), workers(4)), ceiling);
        // 8 GiB, 4 workers: still the ceiling.
        assert_eq!(storage_per_worker(limited(8 * GIB), workers(4)), ceiling);
        // 64 MiB, 16 workers: 2 MiB each, raised to the floor.
        assert_eq!(
            storage_per_worker(limited(64 * MIB), workers(16)),
            STORAGE_FLOOR
        );
        assert_eq!(storage_per_worker(limited(0), workers(1)), STORAGE_FLOOR);
    }

    /// Storage takes half of what the keys leave up to its ceiling, and the connections
    /// what storage leaves: past the ceiling, all of it.
    #[test]
    fn the_connections_have_what_storage_leaves() {
        let charged = |pod, count| {
            connections_per_worker(OpenFiles::NoLimit, pod, workers(count))
                .memory
                .map(|bytes| bytes as u64)
        };
        // 1 GiB, 4 workers: storage 128 MiB each, half; the connections the other half,
        // 512 MiB, 128 MiB each.
        assert_eq!(charged(limited(GIB), 4), Some(128 * MIB));
        // 6 GiB: storage at its ceiling, 1 GiB in all; the connections 5 GiB, 1,280 MiB
        // each.
        assert_eq!(charged(limited(6 * GIB), 4), Some(1280 * MIB));
        // Storage raised to its floor takes from the connections: 64 MiB on 16 workers,
        // 8 MiB each, 128 MiB, leaves none, and a worker still one HTTP/3 connection's cost.
        assert_eq!(charged(limited(64 * MIB), 16), Some(48 * 1024));
    }

    /// The figures #609's default was chosen by, on 4 workers: the keys' cap, what it sets
    /// aside, storage and the connections, from what the cgroup says.
    #[test]
    fn the_keys_come_out_of_the_limit_first() {
        let four = workers(4);
        let planned = |limit: u64| {
            let keys = key_cap(Some(None), limited(limit), four);
            let rest = beside_keys(limited(limit), keys.cap.most);
            let connections = connections_per_worker(OpenFiles::NoLimit, rest, four);
            (
                keys.cap.most,
                storage_per_worker(rest, four),
                connections.memory.map(|bytes| bytes as u64),
            )
        };
        // 512 MiB: a quarter, 128 MiB, and 192 MiB set aside; of the 320 MiB left, 40 MiB
        // storage each, and 160 MiB of connections, 40 MiB each: 1,280 TCP connections.
        assert_eq!(planned(512 * MIB), (128 * MIB, 40 << 20, Some(40 * MIB)));
        // 2 GiB: 512 MiB, 768 MiB set aside; 160 MiB each, 640 MiB of connections, 160
        // MiB each: 5,120 TCP connections.
        assert_eq!(planned(2 * GIB), (512 * MIB, 160 << 20, Some(160 * MIB)));
        // 16 GiB: two thirds of what the workers' 5,120 MiB leave; the workers then have
        // 1,024 MiB each, a worker's bound of TCP connections.
        assert_eq!(
            planned(16 * GIB),
            (11_264 * MIB * 2 / 3, 256 << 20, Some(1024 * MIB))
        );
    }

    #[test]
    fn the_cap_the_data_plane_starts_with_is_the_configs_or_worked_out() {
        let four = workers(4);
        let default = 128 * MIB;
        let cap = |most| KeyCap { default, most };
        assert_eq!(
            key_cap(None, limited(512 * MIB), four),
            Keys {
                cap: cap(0),
                whence: OFF,
                cut_from: None,
                fits: Some(fitting(512 * MIB, four)),
            },
            "keeping no keys, it keeps no room for them"
        );
        assert_eq!(
            key_cap(Some(Some(MIB)), limited(512 * MIB), four).cap,
            cap(MIB)
        );
        assert_eq!(
            key_cap(Some(None), limited(512 * MIB), four).cap,
            cap(default)
        );
        assert_eq!(
            key_cap(Some(None), Memory::NoLimit, four).cap,
            KeyCap {
                default: 256 * MIB,
                most: 256 * MIB
            }
        );
        // A cap that takes all leaves nothing, never less.
        assert_eq!(beside_keys(limited(GIB), GIB), limited(0));
        assert_eq!(beside_keys(Memory::NoLimit, GIB), Memory::NoLimit);
    }

    #[test]
    fn the_start_says_what_the_pod_may_use_and_what_each_worker_may_hold() {
        let four = workers(4);
        let keys = |stated, memory| key_cap(stated, memory, four);
        let pod = limited(512 * MIB);
        assert_eq!(
            described_memory(pod, keys(None, pod), 64 << 20),
            "memory: limit 512 MiB (memory.max); no keys (rate limiting off); 64 MiB storage a worker"
        );
        assert_eq!(
            described_memory(pod, keys(Some(None), pod), 40 << 20),
            "memory: limit 512 MiB (memory.max); keys 128 MiB (a quarter of the limit), 192 MiB set aside; 40 MiB storage a worker"
        );
        assert_eq!(
            described_memory(
                limited(16 * GIB),
                keys(Some(None), limited(16 * GIB)),
                256 << 20
            ),
            "memory: limit 16384 MiB (memory.max); keys 7509 MiB (what the workers leave, less half again), 11263 MiB set aside; 256 MiB storage a worker"
        );
        // Cut: 400 MiB and half again would take 600 MiB of 512.
        assert_eq!(
            described_memory(pod, keys(Some(Some(400 * MIB)), pod), 8 << 20),
            "memory: limit 512 MiB (memory.max); keys 319 MiB (the config's, 400 MiB, cut to what fits beside each worker's floors), 479 MiB set aside; 8 MiB storage a worker"
        );
        // A default cut: 16 workers' floors take all of 128 MiB.
        let small = limited(128 * MIB);
        assert_eq!(
            described_memory(small, key_cap(Some(None), small, workers(16)), 8 << 20),
            "memory: limit 128 MiB (memory.max); no room for keys (a quarter of the limit, 32 MiB, cut: each worker's floors alone take the limit); 8 MiB storage a worker"
        );
        assert_eq!(
            described_memory(
                Memory::NoLimit,
                keys(Some(None), Memory::NoLimit),
                256 << 20
            ),
            "memory: no limit; keys 256 MiB (no limit to work from); 256 MiB storage a worker"
        );
    }

    /// What every worker keeps however small the limit: storage's floor and one HTTP/3
    /// connection's cost.
    const WORKER_FLOOR: u64 = STORAGE_FLOOR as u64 + CONNECTION_FLOOR;

    /// The case #796 was found by: a DataPlane stating a cap of 256 MiB and no memory
    /// limit, whose pods a LimitRange gave 256 MiB. The cap and half again would have taken
    /// 384 MiB; it is cut to what leaves the four workers their floors, which is where
    /// storage and connections then are.
    #[test]
    fn a_cap_the_limit_cannot_hold_is_cut_to_what_fits_beside_the_floors() {
        let four = workers(4);
        let pod = limited(256 * MIB);
        let keys = key_cap(Some(Some(256 * MIB)), pod, four);
        // Two thirds of 256 MiB less four floors of 8 MiB 48 KiB: 149 MiB and some.
        assert_eq!(keys.cap.most, 156_456_277);
        assert_eq!(keys.cut_from, Some(256 * MIB));
        assert_eq!(keys.fits, Some(156_456_277));
        let rest = beside_keys(pod, keys.cap.most);
        assert_eq!(storage_per_worker(rest, four), STORAGE_FLOOR);
        assert_eq!(
            connections_per_worker(OpenFiles::NoLimit, rest, four).memory,
            Some(48 * 1024)
        );
        // A cap that fits is left as it is, and so is any cap with no limit to fit.
        let fits = key_cap(Some(Some(100 * MIB)), pod, four);
        assert_eq!((fits.cap.most, fits.cut_from), (100 * MIB, None));
        let unlimited = key_cap(Some(Some(256 * MIB)), Memory::NoLimit, four);
        assert_eq!(
            (unlimited.cap.most, unlimited.cut_from, unlimited.fits),
            (256 * MIB, None, None)
        );
    }

    /// Where the floors alone take the limit, no cap fits: the keys get none, the least,
    /// however the cap came.
    #[test]
    fn where_the_floors_take_the_limit_the_keys_have_no_room() {
        let sixteen = workers(16);
        for limit in [16 * WORKER_FLOOR, 16 * WORKER_FLOOR - 1, 128 * MIB, 0] {
            assert_eq!(fitting(limit, sixteen), 0, "{limit}");
            for stated in [Some(Some(GIB)), Some(Some(1)), Some(None)] {
                let keys = key_cap(stated, limited(limit), sixteen);
                assert_eq!(keys.cap.most, 0, "{limit} {stated:?}");
            }
        }
        // One byte past the floors fits a cap of one byte, whose half again is none.
        assert_eq!(fitting(16 * WORKER_FLOOR + 1, sixteen), 1);
        assert_eq!(fitting(16 * WORKER_FLOOR + 2, sixteen), 1);
        assert_eq!(fitting(16 * WORKER_FLOOR + 3, sixteen), 2);
    }

    #[test]
    fn a_reload_held_back_says_whether_a_restart_would_raise_it() {
        assert_eq!(
            held_back(2 * MIB, MIB, None),
            "the keys' cap of 2097152 bytes is more than the data plane started with: they hold 1048576 until it restarts"
        );
        // Started lower than the memory fits: a restart raises it.
        assert_eq!(
            held_back(2 * MIB, MIB, Some(3 * MIB)),
            "the keys' cap of 2097152 bytes is more than the data plane started with: they hold 1048576 until it restarts"
        );
        // Started at what the memory fits, or above what fits none: a restart does not.
        for (running, fits) in [(MIB, MIB), (1, 0)] {
            assert_eq!(
                held_back(2 * MIB, running, Some(fits)),
                format!(
                    "the keys' cap of 2097152 bytes is more than the pod's memory holds beside each worker's floors: they hold {running}"
                )
            );
        }
    }

    proptest::proptest! {
        /// The most that fits, fits, and a byte more does not, whatever the limit and
        /// workers, up to the largest numbers.
        #[test]
        fn fitting_is_the_most_that_fits(
            bytes in proptest::prelude::any::<u64>(),
            count in 1_usize..100_000,
        ) {
            let fits = fitting(bytes, workers(count));
            let floors = count as u64 * WORKER_FLOOR;
            proptest::prop_assume!(floors <= bytes);
            proptest::prop_assert!(set_aside(fits) <= bytes - floors);
            proptest::prop_assert!(set_aside(fits + 1) > bytes - floors);
        }

        /// #796's guarantee: wherever the workers' floors fit, the keys' share, every
        /// worker's storage and what its connections may be charged are within the limit,
        /// whatever cap the config states or leaves to the data plane; a cap cut is cut no
        /// further than that needs; and one that fits is not cut.
        #[test]
        fn the_keys_storage_and_connections_fit_the_limit(
            mebibytes in 0_u64..65_536,
            bytes in 0_u64..MIB,
            count in 1_usize..64,
            stated in proptest::option::of(proptest::option::of(0_u64..128 * GIB)),
        ) {
            let limit = mebibytes * MIB + bytes;
            let pod = limited(limit);
            let each = workers(count);
            let keys = key_cap(stated, pod, each);
            let rest = beside_keys(pod, keys.cap.most);
            let storage = storage_per_worker(rest, each) as u64;
            let connections = connections_per_worker(OpenFiles::NoLimit, rest, each)
                .memory
                .unwrap() as u64;
            let floors = count as u64 * WORKER_FLOOR;
            let used = set_aside(keys.cap.most) + count as u64 * (storage + connections);
            if floors <= limit {
                proptest::prop_assert!(used <= limit, "{} of {}: {:?}", used, limit, keys);
            }
            match keys.cut_from {
                Some(wanted) => {
                    proptest::prop_assert!(keys.cap.most < wanted);
                    proptest::prop_assert!(
                        set_aside(keys.cap.most + 1) + floors > limit,
                        "cut further than needed: {:?}", keys
                    );
                }
                None => proptest::prop_assert!(
                    set_aside(keys.cap.most) + floors <= limit || keys.cap.most == 0,
                    "not cut, and does not fit: {:?}", keys
                ),
            }
        }
    }
}
