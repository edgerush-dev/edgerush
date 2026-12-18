use super::*;
use proptest::prelude::*;

/// What a cgroup v2 `memory.stat` says, its `sock` line among the others.
const STAT: &str = "anon 50429952\nfile 1310720\nkernel 3907584\nkernel_stack 393216\n\
                    pagetables 667648\nsec_pagetables 0\npercpu 1944\nsock 1859584\nvmalloc 0\n\
                    shmem 0\n";

/// A `memory.stat` of the test's own, saying `sock` bytes.
fn stat(name: &str, sock: usize) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "edgerush-pod-sockets-{name}-{}",
        std::process::id()
    ));
    write(&path, sock);
    path
}

fn write(path: &Path, sock: usize) {
    std::fs::write(path, STAT.replace("sock 1859584", &format!("sock {sock}"))).unwrap();
}

/// The `sock` line is read wherever it is among the others; a file without one, or with
/// one that is not a number, says nothing, never a small number.
#[test]
fn the_pods_socket_memory_is_its_sock_line() {
    assert_eq!(sock_in(STAT), Some(1_859_584));
    assert_eq!(sock_in("anon 5\nsock 7\n"), Some(7));
    assert_eq!(sock_in("anon 5\nsock_other 7\n"), None);
    assert_eq!(sock_in("anon 5\nsock many\n"), None);
    assert_eq!(sock_in(""), None);
    assert_eq!(
        read(Path::new("/no/such/cgroup/memory.stat")),
        None,
        "a file that is not there"
    );
}

/// What the pod's sockets hold past what every worker charges for its sockets is shared
/// among the workers; what the workers charge covers it all, and as it falls, so do their
/// parts. A read that fails keeps what was last read.
#[test]
fn what_the_pods_sockets_hold_past_the_workers_charges_is_shared_among_them() {
    let path = stat("shared", 10_000);
    let sockets = PodSockets::new(path.clone(), 3);
    sockets.charges(0, 1_000);
    sockets.charges(1, 2_000);
    sockets.charges(2, 0);
    sockets.read();
    assert_eq!(sockets.rest(), 7_000);
    assert_eq!(
        [sockets.part(0), sockets.part(1), sockets.part(2)],
        [2_334, 2_333, 2_333]
    );
    // The workers charge more than the pod's sockets hold: nothing more.
    sockets.charges(2, 9_000);
    sockets.read();
    assert_eq!((sockets.rest(), sockets.part(0)), (0, 0));
    write(&path, 30_000);
    sockets.read();
    assert_eq!(sockets.rest(), 18_000);
    std::fs::remove_file(&path).unwrap();
    sockets.read();
    assert_eq!(sockets.rest(), 18_000, "a read that failed");
}

proptest! {
    /// The workers' parts add up to what is to be shared, and none differs from another
    /// by more than a byte.
    #[test]
    fn the_parts_add_up_to_the_whole(rest in 0..usize::MAX / 2, workers in 1..64usize) {
        let parts: Vec<usize> = (0..workers).map(|at| share(rest, workers, at)).collect();
        prop_assert_eq!(parts.iter().sum::<usize>(), rest);
        let (least, most) = (parts.iter().min().unwrap(), parts.iter().max().unwrap());
        prop_assert!(most - least <= 1);
    }
}
