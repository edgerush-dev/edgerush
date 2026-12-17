use super::*;
use proptest::prelude::*;

const MIB: u64 = 1 << 20;

/// The data planes' most is an eighth of the pod's memory limit at 512 KiB a connection,
/// and a pod of 512 MiB's where it has no limit.
#[test]
fn the_data_planes_most_follows_the_memory_limit() {
    for (memory, most) in [
        (Some(64 * MIB), 16),
        (Some(256 * MIB), 64),
        (Some(512 * MIB), 128),
        (Some(1024 * MIB), 256),
        (Some(2048 * MIB), 512),
        (Some(32 * 1024 * MIB), 8_192),
        (Some(MIB), 0),
        (None, 128),
    ] {
        assert_eq!(data_planes(memory), most, "{memory:?}");
    }
}

/// What a pod's streams may hold for their callers is a sixteenth of its memory limit, a pod
/// of 512 MiB's where it has none, and never under 16 MiB.
#[test]
fn the_bytes_streams_may_hold_follow_the_memory_limit() {
    for (memory, most) in [
        (Some(64 * MIB), 16 * MIB),
        (Some(256 * MIB), 16 * MIB),
        (Some(512 * MIB), 32 * MIB),
        (Some(2048 * MIB), 128 * MIB),
        (None, 32 * MIB),
    ] {
        assert_eq!(held_bytes(memory), most, "{memory:?}");
    }
}

/// The store's own most is six a pod in the table and sixteen over, never under 32.
#[test]
fn the_stores_own_most_follows_its_table() {
    for (pods, most) in [
        (0, 32),
        (1, 32),
        (3, 34),
        (5, 46),
        (10, 76),
        (20, 136),
        (50, 316),
    ] {
        assert_eq!(store(pods), most, "{pods}");
    }
    assert_eq!(store(usize::MAX), usize::MAX);
}

/// Callers' kinds with TLS: a pod's connection and the controller's are the store's own.
#[test]
fn a_pods_and_the_controllers_connections_are_the_stores_own() {
    assert_eq!(Kind::from(Caller::DataPlane), Kind::DataPlane);
    assert_eq!(Kind::from(Caller::Pod), Kind::Store);
    assert_eq!(Kind::from(Caller::Controller), Kind::Store);
}

/// One past a kind's most is refused, with how many are held, and none held is ended for
/// it; a place comes back as one held is dropped.
#[test]
fn one_past_the_most_is_refused_until_one_held_is_dropped() {
    let connections = Connections::with(true, 2, || 1);
    let first = connections.take(Kind::DataPlane).expect("the first");
    let _second = connections.take(Kind::DataPlane).expect("the second");
    let full = connections.take(Kind::DataPlane).expect_err("a third");
    assert_eq!(
        full,
        Full {
            kind: Kind::DataPlane,
            held: 2
        }
    );
    assert_eq!(
        full.to_string(),
        "the most data planes' connections are held, 2"
    );
    assert_eq!(connections.held(Kind::DataPlane), 2);
    drop(first);
    assert_eq!(connections.held(Kind::DataPlane), 1);
    assert!(connections.take(Kind::DataPlane).is_ok());
}

/// Data planes at their most keep none of the store's own out, nor the other way about.
#[test]
fn each_kind_is_counted_apart() {
    let connections = Connections::with(true, 1, || 1);
    let _plane = connections.take(Kind::DataPlane).expect("a data plane's");
    assert!(connections.take(Kind::DataPlane).is_err());
    let _own = connections.take(Kind::Store).expect("the store's own");
    assert!(connections.take(Kind::Store).is_err());
    assert_eq!(connections.kinds(), [Kind::DataPlane, Kind::Store]);
}

/// The store's own most is asked each time, so that it follows the pod's table.
#[test]
fn the_stores_own_most_moves_with_its_table() {
    let pods = Arc::new(AtomicUsize::new(0));
    let said = Arc::clone(&pods);
    let connections = Connections::secured(None, move || said.load(Ordering::Relaxed));
    assert_eq!(connections.most(Kind::Store), 32);
    pods.store(10, Ordering::Relaxed);
    assert_eq!(connections.most(Kind::Store), 76);
    assert_eq!(connections.most(Kind::DataPlane), 128);
}

/// Served plain there is one kind and one most, the two added.
#[test]
fn served_plain_one_most_holds_every_caller() {
    let connections = Connections::plain(Some(256 * MIB), || 3);
    assert!(!connections.is_secured());
    assert_eq!(connections.kinds(), [Kind::Any]);
    assert_eq!(connections.most(Kind::Any), 64 + 34);
    let two = Connections::with(false, 1, || 1);
    let _first = two.take(Kind::Any).expect("the first");
    let _second = two.take(Kind::Any).expect("the second");
    let full = two.take(Kind::Any).expect_err("a third");
    assert_eq!(full.to_string(), "the most connections are held, 2");
}

proptest! {
    /// Whatever is taken and dropped, in whatever order, no more are held than the most, a
    /// take is refused exactly when the most are held, and the count is those not dropped.
    #[test]
    fn never_more_are_held_than_the_most(
        most in 0_usize..8,
        steps in proptest::collection::vec(any::<bool>(), 0..64),
    ) {
        let connections = Connections::with(true, most, || 0);
        let mut held = Vec::new();
        for take in steps {
            if take {
                match connections.take(Kind::DataPlane) {
                    Ok(one) => {
                        prop_assert!(held.len() < most);
                        held.push(one);
                    }
                    Err(full) => {
                        prop_assert_eq!(held.len(), most);
                        prop_assert_eq!(full.held, most);
                    }
                }
            } else {
                held.pop();
            }
            prop_assert_eq!(connections.held(Kind::DataPlane), held.len());
            prop_assert!(connections.held(Kind::DataPlane) <= most);
        }
    }
}
