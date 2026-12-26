//! The EdgeRush binary.
//!
//! One executable carries every role (operator, control plane, data plane) as
//! subcommands: `operator`, which turns ControlPlanes and DataPlanes into what runs them,
//! `proxy`, a data plane, its config from a control plane or from a file (the development
//! harness), `controller`, a control plane for its data planes, `explain`, which says where
//! a request would go and why, `test`, which checks a file of such requests and what is
//! expected of them, and `hash-password`, for a set of users.

mod admin;
mod bind;
mod config_file;
mod controller;
mod essential;
mod explain;
mod harness;
mod hash_password;
mod limits;
mod operator;
mod per_core;
mod resolver;
mod stream;
mod system_authorities;
mod tap;
mod testing;

use std::io::{self, Write};
use std::process::ExitCode;

/// Name and version, as printed by `--version`.
const VERSION: &str = concat!(env!("CARGO_PKG_NAME"), " ", env!("CARGO_PKG_VERSION"));

const USAGE: &str = "\
Usage: edgerush [OPTIONS] [COMMAND]

Commands:
  operator    Run the operator, which makes what runs each ControlPlane and DataPlane, in a cluster
  proxy       Run a data plane, its config from a control plane or from a file (development harness)
  controller  Run a control plane for its data planes, in a cluster
  explain     Say where a request to a listener goes, and why no other match took it
  test        Check where requests go against a file of tests, without running a data plane
  tap         Show a data plane's requests as they end, from inside its pod
  hash-password
              Write a password's hash, as a set of users for basic authentication takes it

Options:
  -V, --version  Print version
  -h, --help     Print help
";

/// Exit status for a command line the binary does not understand (the conventional
/// "usage error" code).
const EXIT_USAGE: u8 = 2;

/// The binary's allocator, for every role it carries: mimalloc, as the rate-limiting
/// service's (02 §). Against glibc a data plane hands back what a burst took (after large
/// HTTP/3 answers, 40-50 MiB held where glibc kept 268), evicts a flood of new rate-limit
/// keys in half the time, and serves HTTP/3 2-5% faster, for 2.5% more CPU a plain HTTP/1
/// request and about 0.5 KB more an idle connection. What it frees once the process has
/// gone quiet it hands back only when asked, and the process asks once a second from a
/// thread of its own (`edgerush_allocator`, #814). It marks none of its memory for
/// transparent huge pages (the crate's `no_thp`), and the process turns them off for itself
/// as it starts, on Linux (`huge_pages_off`).
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Transparent huge pages off for the whole process, whatever the node gives (#618). A fault
/// in memory that may take a huge page has the kernel compact memory first to find one, on
/// the faulting thread: under mimalloc with them on, rate-limiting pods waited up to 137 ms
/// on it, and a data plane took 15-18 MiB more at start.
#[cfg(target_os = "linux")]
fn huge_pages_off() -> io::Result<()> {
    rustix::thread::disable_transparent_huge_pages(true).map_err(io::Error::from)
}

fn main() -> ExitCode {
    let args = std::env::args().skip(1);
    ExitCode::from(run(args, &mut io::stdout(), &mut io::stderr()))
}

/// Runs the command line and returns the process exit status.
///
/// Output streams are parameters so the behaviour can be tested without spawning a
/// process.
fn run(
    mut args: impl Iterator<Item = String>,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> u8 {
    // Before any role takes its memory. A kernel without the switch leaves them as the node
    // has them: said, not refused.
    #[cfg(target_os = "linux")]
    if let Err(error) = huge_pages_off() {
        let _nobody_reads = writeln!(stderr, "warning: transparent huge pages left on: {error}");
    }
    // Before any role frees what it took. A thread that could not be made leaves what the
    // process frees to mimalloc's own purges: said, not refused.
    if let Err(error) = edgerush_allocator::hand_back_freed_memory(&ALLOCATOR) {
        let _nobody_reads = writeln!(
            stderr,
            "warning: memory freed is kept while the process is quiet: {error}"
        );
    }
    let written = match args.next().as_deref() {
        None | Some("-h" | "--help") => write!(stdout, "{USAGE}").map(|()| 0),
        Some("-V" | "--version") => writeln!(stdout, "{VERSION}").map(|()| 0),
        Some("proxy") => return harness::command(args, stdout, stderr),
        Some("operator") => return operator::command(args, stdout, stderr),
        Some("controller") => return controller::command(args, stdout, stderr),
        Some("explain") => return explain::command(args, stdout, stderr),
        Some("test") => return testing::command(args, stdout, stderr),
        Some("tap") => return tap::command(args, stdout, stderr),
        Some("hash-password") => {
            return hash_password::command(args, &mut io::stdin().lock(), stdout, stderr);
        }
        Some(other) => {
            write!(stderr, "error: unexpected argument '{other}'\n\n{USAGE}").map(|()| EXIT_USAGE)
        }
    };
    // A closed or broken output stream is a failure, not a reason to panic.
    written.unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_with(args: &[&str]) -> (u8, String, String) {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let status = run(
            args.iter().map(ToString::to_string),
            &mut stdout,
            &mut stderr,
        );
        (
            status,
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        )
    }

    #[test]
    fn version_flag_prints_name_and_version() {
        for flag in ["--version", "-V"] {
            let (status, stdout, stderr) = run_with(&[flag]);
            assert_eq!(status, 0);
            assert_eq!(stdout, format!("edgerush {}\n", env!("CARGO_PKG_VERSION")));
            assert!(stderr.is_empty());
        }
    }

    #[test]
    fn help_flag_and_no_arguments_print_usage() {
        for args in [&["--help"][..], &["-h"][..], &[][..]] {
            let (status, stdout, stderr) = run_with(args);
            assert_eq!(status, 0);
            assert_eq!(stdout, USAGE);
            assert!(stderr.is_empty());
        }
    }

    #[test]
    fn unknown_argument_is_a_usage_error_on_stderr() {
        let (status, stdout, stderr) = run_with(&["--bogus"]);
        assert_eq!(status, EXIT_USAGE);
        assert!(stdout.is_empty());
        assert!(stderr.starts_with("error: unexpected argument '--bogus'"));
        assert!(stderr.contains(USAGE));
    }

    /// It turns transparent huge pages off for its process as it starts, whatever the command
    /// and whatever the process had (#618).
    #[cfg(target_os = "linux")]
    #[test]
    fn it_turns_huge_pages_off_as_it_starts() {
        use rustix::thread::{disable_transparent_huge_pages, transparent_huge_pages_are_disabled};
        disable_transparent_huge_pages(false).unwrap();
        assert_eq!(transparent_huge_pages_are_disabled(), Ok(false));
        let (status, _, stderr) = run_with(&["--version"]);
        assert_eq!(status, 0, "{stderr}");
        assert_eq!(transparent_huge_pages_are_disabled(), Ok(true));
    }

    /// It starts the thread that has the allocator hand back what was freed as it starts,
    /// whatever the command (#814).
    #[cfg(target_os = "linux")]
    #[test]
    fn it_starts_handing_freed_memory_back_as_it_starts() {
        let (status, _, stderr) = run_with(&["--version"]);
        assert_eq!(status, 0, "{stderr}");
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
    fn broken_output_stream_is_reported_as_failure() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let status = run(
            ["--version".to_string()].into_iter(),
            &mut Broken,
            &mut Vec::new(),
        );
        assert_eq!(status, 1);
    }
}
