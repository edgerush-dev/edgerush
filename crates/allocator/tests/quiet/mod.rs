//! A burst of allocations on a thread that then stays quiet, as a worker does after a
//! burst of requests, and the process's resident anonymous memory read without allocating,
//! so that reading it never runs mimalloc's slow paths.

use std::fs::File;
use std::io::Read;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

/// What the burst takes: enough that what mimalloc keeps of its own is a small part of it.
pub(crate) const TAKEN: usize = 64 << 20;

/// Each allocation of the burst: one of mimalloc's medium blocks, from pages of 512 KiB.
const BLOCK: usize = 16 << 10;

/// The thread that took and freed the burst, kept quiet until it is let go.
pub(crate) struct Quiet {
    thread: Option<JoinHandle<()>>,
    end: mpsc::Sender<()>,
}

impl Drop for Quiet {
    fn drop(&mut self) {
        let _ = self.end.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Takes [`TAKEN`] in blocks on a thread of its own, writing every byte so that the system
/// backs it, frees it all, and returns once it is freed with the thread then waiting,
/// allocating nothing.
pub(crate) fn burst() -> Quiet {
    let (freed, done) = mpsc::channel();
    let (end, ended) = mpsc::channel::<()>();
    let thread = thread::spawn(move || {
        let blocks: Vec<Vec<u8>> = (0..TAKEN / BLOCK).map(|_| vec![1; BLOCK]).collect();
        drop(blocks);
        freed.send(()).unwrap();
        let _ = ended.recv();
    });
    done.recv().unwrap();
    Quiet {
        thread: Some(thread),
        end,
    }
}

/// The process's resident anonymous memory, in bytes (`RssAnon` in `/proc/self/status`),
/// read into a buffer on the stack.
pub(crate) fn resident() -> usize {
    let mut status = [0; 8192];
    let read = File::open("/proc/self/status")
        .unwrap()
        .read(&mut status)
        .unwrap();
    let text = std::str::from_utf8(&status[..read]).unwrap();
    let line = text
        .lines()
        .find(|line| line.starts_with("RssAnon:"))
        .unwrap();
    let kib: usize = line.split_whitespace().nth(1).unwrap().parse().unwrap();
    kib << 10
}
