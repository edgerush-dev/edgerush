//! The CPU time a process's cgroup grants it, read as it starts: the rate-limiting service
//! lays its threads out by it, and each listener whose connections wait their turn for a
//! handshake sizes its backlog by it ([`handshakes::backlog`](crate::handshakes::backlog)).
//!
//! A pod's CPU limit is enforced through its cgroup's `cpu.max`, as a quota of time in
//! every period; `std::thread::available_parallelism` reads it too, but rounds it down to
//! whole CPUs, so that a quarter of one reads as one and one and a half as one (#662).

#[cfg(target_os = "linux")]
use crate::memory_limit::cgroup_of;

/// A cgroup's quota of CPU time: `time` microseconds in every `period`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quota {
    /// The microseconds of CPU time granted in each period.
    pub time: u64,
    /// The period, in microseconds.
    pub period: u64,
}

/// The process's own cgroup's CPU quota, from `cpu.max` (cgroup v2), as its memory limit is
/// read: none where there is none or it cannot be read.
#[cfg(target_os = "linux")]
#[must_use]
pub fn quota() -> Option<Quota> {
    let cgroups = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let own = cgroup_of(&cgroups)?;
    let file = std::path::Path::new("/sys/fs/cgroup")
        .join(own.trim_start_matches('/'))
        .join("cpu.max");
    quota_in(&std::fs::read_to_string(file).ok()?)
}

/// There are no cgroups to read.
#[cfg(not(target_os = "linux"))]
#[must_use]
pub const fn quota() -> Option<Quota> {
    None
}

/// The quota a cgroup's `cpu.max` says, `<time> <period>` in microseconds: none for `max`, no
/// limit, and none for what cannot be read, which leaves the process to what it may run on.
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only Linux has cgroups to read")
)]
fn quota_in(written: &str) -> Option<Quota> {
    let mut fields = written.split_whitespace();
    let time = fields.next()?.parse().ok()?;
    let period = fields.next()?.parse().ok()?;
    (period > 0 && fields.next().is_none()).then_some(Quota { time, period })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cgroups_cpu_quota_is_read_from_cpu_max() {
        let read = |time, period| Some(Quota { time, period });
        assert_eq!(quota_in("150000 100000\n"), read(150_000, 100_000));
        assert_eq!(quota_in("50000 50000"), read(50_000, 50_000));
        assert_eq!(quota_in("max 100000\n"), None);
        assert_eq!(quota_in(""), None);
        assert_eq!(quota_in("150000"), None);
        assert_eq!(quota_in("150000 0"), None);
        assert_eq!(quota_in("150000 100000 7"), None);
        assert_eq!(quota_in("1.5 100000"), None);
    }
}
