//! What the binaries ask of their allocator, mimalloc, beyond allocating: that what a
//! process freed is handed back to the system once it goes quiet (#814, 03 §9).
//!
//! mimalloc hands a freed range back (purges it) once it has been free for a second, but
//! only when one of its own slow paths next runs: a page freed whole, or ten thousand
//! allocations that found their page full. A process gone quiet after a burst takes
//! neither, so it keeps what the burst's last moments freed for as long as it stays quiet:
//! after a burst of HTTP/2 uploads, a data plane held 230 MiB for minutes, and with this
//! thread 21 MiB two seconds on. That memory is free inside mimalloc, and the process's own
//! next burst reuses it, but the pod's limit counts it and the kernel's socket buffers
//! cannot have it.
//! [`hand_back_freed_memory`] starts a thread that asks mimalloc once a second to purge what
//! is due, as Envoy can have tcmalloc release memory in the background.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use mimalloc::MiMalloc;

/// How often the thread asks: mimalloc's own wait before it hands back a freed range
/// (`purge_delay`, 1 s), so that what is freed is handed back within about two.
const EVERY: Duration = Duration::from_secs(1);

/// Whether this process has started the thread.
static STARTED: AtomicBool = AtomicBool::new(false);

// Two of mimalloc's own functions (`mimalloc.h`), from the C library the `mimalloc` crate
// builds and links. libmimalloc-sys declares them too, but only with its `extended` feature,
// which brings in another crate.
//
// SAFETY: both are declared as mimalloc 3 has them in `mimalloc.h`, `void mi_collect(bool)`
// and `void mi_thread_init(void)`, and C's `bool` is Rust's. Neither takes a pointer or asks
// anything of its caller: any thread may call either at any time, as often as it likes, and
// mimalloc takes its own locks.
#[allow(unsafe_code)]
unsafe extern "C" {
    /// Collects the calling thread's heap, and hands back to the system every freed range
    /// whose wait is over, whichever thread freed it; `force` hands back all at once.
    safe fn mi_collect(force: bool);
    /// Makes the calling thread's heap, which a thread otherwise gets with its first
    /// allocation: on a thread without one, `mi_collect` returns at once, handing back
    /// nothing. Rust's start of a thread allocates as things stand, so no test shows this
    /// call is needed; it is made so as not to count on that.
    safe fn mi_thread_init();
}

/// Starts, once for the process, a thread named `allocator` that has `_allocator`, the
/// binary's own, hand back to the system each second what has been free for a second: a
/// quiet process keeps no more than its last two seconds freed.
///
/// A later call does nothing. An error is the thread not made: the process then runs as it
/// would without it, keeping what it frees until mimalloc next purges, and a later call
/// tries again.
pub fn hand_back_freed_memory(_allocator: &'static MiMalloc) -> io::Result<()> {
    if STARTED.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    let made = thread::Builder::new()
        .name("allocator".to_owned())
        .spawn(|| {
            mi_thread_init();
            loop {
                thread::sleep(EVERY);
                mi_collect(false);
            }
        });
    if made.is_err() {
        STARTED.store(false, Ordering::Release);
    }
    made.map(drop)
}
