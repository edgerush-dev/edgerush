//! The memory limit a pod's cgroup sets its process, read as it starts, for the data plane
//! and the rate-limiting service to size their keys and storage by
//! ([03 §9](../../../docs/03-data-plane.md), [06 §8](../../../docs/06-rate-limiting.md)).
//!
//! A pod's memory limit is enforced by the kernel through its cgroup: at `memory.max` the
//! OOM killer ends the process, and at `memory.high`, where one is set, the pod is throttled
//! with reclaim. Whatever set it — the pod's own spec, or a LimitRange that filled in what
//! the spec left out — the cgroup has it, so it is read there rather than taken from what a
//! control plane was told.

/// Where the pod's limit is read, in a cgroup namespace or not.
#[cfg(target_os = "linux")]
const CGROUPS: &str = "/sys/fs/cgroup";

/// What memory the pod may use, as its cgroup says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Memory {
    /// No limit, or none that could be read: no cgroup v2, a platform without cgroups, or
    /// `max` in both files.
    NoLimit,
    /// The lower of `memory.max` and `memory.high`, and which of them it is.
    Limit {
        /// The limit, in bytes.
        bytes: u64,
        /// The file it was read from.
        from: &'static str,
    },
}

impl Memory {
    /// The limit in bytes; none with no limit.
    #[must_use]
    pub fn bytes(self) -> Option<u64> {
        match self {
            Self::NoLimit => None,
            Self::Limit { bytes, .. } => Some(bytes),
        }
    }
}

/// The pod's memory limit, read from the process's own cgroup (Linux, cgroup v2).
#[cfg(target_os = "linux")]
#[must_use]
pub fn memory() -> Memory {
    let Some(directory) = own_cgroup() else {
        return Memory::NoLimit;
    };
    let read = |file: &str| {
        std::fs::read_to_string(directory.join(file))
            .ok()
            .and_then(|written| limit_in(&written))
    };
    lower(read("memory.max"), read("memory.high"))
}

/// There are no cgroups to read.
#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn memory() -> Memory {
    Memory::NoLimit
}

/// Where the process's own cgroup (Linux, cgroup v2) says what memory it holds, its
/// sockets' among it: its `memory.stat`. Nothing is read here.
#[cfg(target_os = "linux")]
#[must_use]
pub fn memory_stat() -> Option<std::path::PathBuf> {
    own_cgroup().map(|directory| directory.join("memory.stat"))
}

/// There are no cgroups to read.
#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn memory_stat() -> Option<std::path::PathBuf> {
    None
}

/// The process's own cgroup's directory, if it is in a cgroup v2.
#[cfg(target_os = "linux")]
fn own_cgroup() -> Option<std::path::PathBuf> {
    let cgroups = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let own = cgroup_of(&cgroups)?;
    Some(std::path::Path::new(CGROUPS).join(own.trim_start_matches('/')))
}

/// The process's cgroup v2 path in what `/proc/self/cgroup` says: the line `0::<path>`,
/// `/` inside a cgroup namespace. None where there is no cgroup v2.
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only Linux has cgroups to read")
)]
pub(crate) fn cgroup_of(cgroups: &str) -> Option<&str> {
    cgroups.lines().find_map(|line| line.strip_prefix("0::"))
}

/// The limit a cgroup's `memory.max` or `memory.high` says, none for `max`. What cannot be
/// read is taken as no limit, never as a small one.
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only Linux has cgroups to read")
)]
fn limit_in(written: &str) -> Option<u64> {
    written.trim().parse().ok()
}

/// The lower of the two limits that are there, and which it is.
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only Linux has cgroups to read")
)]
fn lower(max: Option<u64>, high: Option<u64>) -> Memory {
    match (max, high) {
        (None, None) => Memory::NoLimit,
        (Some(bytes), None) => Memory::Limit {
            bytes,
            from: "memory.max",
        },
        (Some(max), Some(high)) if max <= high => Memory::Limit {
            bytes: max,
            from: "memory.max",
        },
        (_, Some(bytes)) => Memory::Limit {
            bytes,
            from: "memory.high",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;

    fn limited(bytes: u64) -> Memory {
        Memory::Limit {
            bytes,
            from: "memory.max",
        }
    }

    #[test]
    fn the_cgroup_is_the_v2_line_of_proc_self_cgroup() {
        // In a cgroup namespace, as a pod's container is.
        assert_eq!(cgroup_of("0::/\n"), Some("/"));
        assert_eq!(
            cgroup_of("0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-2.scope\n"),
            Some("/kubepods.slice/kubepods-pod1.slice/cri-containerd-2.scope")
        );
        // Hybrid hierarchies list v1 controllers before it.
        assert_eq!(
            cgroup_of("12:memory:/docker/abc\n0::/docker/abc\n"),
            Some("/docker/abc")
        );
        // cgroup v1 only: no limit is read.
        assert_eq!(cgroup_of("4:memory:/docker/abc\n"), None);
        assert_eq!(cgroup_of(""), None);
    }

    #[test]
    fn a_limit_is_a_number_and_max_or_anything_else_is_none() {
        assert_eq!(limit_in("536870912\n"), Some(512 * MIB));
        assert_eq!(limit_in("max\n"), None);
        assert_eq!(limit_in(""), None);
        assert_eq!(limit_in("-1\n"), None);
    }

    #[test]
    fn the_limit_is_the_lower_of_max_and_high() {
        assert_eq!(lower(None, None), Memory::NoLimit);
        assert_eq!(lower(Some(GIB), None), limited(GIB));
        assert_eq!(
            lower(Some(GIB), Some(900 * MIB)),
            Memory::Limit {
                bytes: 900 * MIB,
                from: "memory.high"
            }
        );
        assert_eq!(lower(Some(GIB), Some(2 * GIB)), limited(GIB));
        assert_eq!(
            lower(None, Some(GIB)),
            Memory::Limit {
                bytes: GIB,
                from: "memory.high"
            }
        );
        assert_eq!(limited(GIB).bytes(), Some(GIB));
        assert_eq!(Memory::NoLimit.bytes(), None);
    }

    /// What is read from the process's own cgroup agrees with its files, read by hand.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_pods_limit_is_what_its_cgroup_files_say() {
        let cgroups = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
        let expected = cgroup_of(&cgroups).map_or(Memory::NoLimit, |own| {
            let directory = std::path::Path::new(CGROUPS).join(own.trim_start_matches('/'));
            let file = |name: &str| {
                std::fs::read_to_string(directory.join(name))
                    .ok()
                    .and_then(|text| text.trim().parse::<u64>().ok())
            };
            lower(file("memory.max"), file("memory.high"))
        });
        assert_eq!(memory(), expected);
    }

    /// The `memory.stat` given is the process's own cgroup's, beside its limits, where it is
    /// in a cgroup v2.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_pods_memory_stat_is_its_own_cgroups() {
        let cgroups = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
        let expected = cgroup_of(&cgroups).map(|own| {
            std::path::Path::new(CGROUPS)
                .join(own.trim_start_matches('/'))
                .join("memory.stat")
        });
        assert_eq!(memory_stat(), expected);
    }
}
