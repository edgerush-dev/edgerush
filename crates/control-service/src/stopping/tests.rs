//! A serving's wait bounded from the moment it is told to stop, on a paused clock; and its
//! connections counted.

use super::*;
use tokio::time::Instant;

/// How long a serving is given once told.
const WAIT: Duration = Duration::from_secs(5);

/// A serving that ends `after` it is told to stop, as one whose connections take that long
/// to end; and what tells it.
fn ending(
    after: Duration,
) -> (
    impl Future<Output = &'static str>,
    Told,
    oneshot::Sender<()>,
) {
    let (stop, stopped) = oneshot::channel::<()>();
    let (stop_given, told) = telling(async {
        let _ = stopped.await;
    });
    let served = async move {
        stop_given.await;
        tokio::time::sleep(after).await;
        "ended"
    };
    (served, told, stop)
}

/// A serving whose connections end within the wait is waited for, and is not said to have
/// been given up.
#[tokio::test(start_paused = true)]
async fn a_serving_that_ends_within_the_wait_is_waited_for() {
    let (served, told, stop) = ending(WAIT - Duration::from_millis(1));
    let _ = stop.send(());
    let started = Instant::now();
    assert_eq!(within(served, told, WAIT).await, Some("ended"));
    assert_eq!(started.elapsed(), WAIT - Duration::from_millis(1));
}

/// One whose connections do not end is given up once the wait has passed, and no sooner.
#[tokio::test(start_paused = true)]
async fn a_serving_that_does_not_end_is_given_up_at_the_wait() {
    let (served, told, stop) = ending(Duration::from_secs(3600));
    let _ = stop.send(());
    let started = Instant::now();
    assert_eq!(within(served, told, WAIT).await, None);
    assert_eq!(started.elapsed(), WAIT);
}

/// The wait is counted from the moment it is told, not from when it began to serve: one
/// told an hour in has its whole wait still.
#[tokio::test(start_paused = true)]
async fn the_wait_is_counted_from_when_it_is_told() {
    let (served, told, stop) = ending(WAIT - Duration::from_millis(1));
    let hour = Duration::from_secs(3600);
    tokio::spawn(async move {
        tokio::time::sleep(hour).await;
        let _ = stop.send(());
    });
    let started = Instant::now();
    assert_eq!(within(served, told, WAIT).await, Some("ended"));
    assert_eq!(started.elapsed(), hour + WAIT - Duration::from_millis(1));
}

/// Until it is told, a serving is waited for however long it takes.
#[tokio::test(start_paused = true)]
async fn a_serving_not_told_to_stop_is_not_given_up() {
    let (served, told, _stop) = ending(Duration::ZERO);
    let waited = tokio::time::timeout(Duration::from_secs(24 * 3600), within(served, told, WAIT));
    assert!(waited.await.is_err(), "given up untold");
}

/// A serving that ends by itself, its stop never told and dropped with it, is what it
/// ended with.
#[tokio::test(start_paused = true)]
async fn a_serving_that_ends_untold_is_not_given_up() {
    let (stop_given, told) = telling(std::future::pending());
    let served = async move {
        // Ended as a server that failed is: its stop dropped, never having resolved.
        drop(stop_given);
        tokio::time::sleep(2 * WAIT).await;
        "failed"
    };
    assert_eq!(within(served, told, WAIT).await, Some("failed"));
}

/// A connection is counted from when it is taken until it is dropped.
#[test]
fn connections_are_counted_while_they_are_held() {
    let open = Open::new();
    assert_eq!(open.count(), 0);
    let (first, second) = (open.one(), open.one());
    assert_eq!(open.count(), 2);
    drop(first);
    assert_eq!(open.count(), 1);
    drop(second);
    assert_eq!(open.count(), 0);
}

/// A server that gave up waiting says how many connections were still open and how long
/// they had been given; with none open, it has nothing to say.
#[test]
fn what_was_not_waited_for_is_said() {
    let open = Open::new();
    assert_eq!(open.left(WAIT), None);
    let _first = open.one();
    let one = open.left(WAIT).unwrap();
    assert_eq!(
        one,
        Left {
            connections: 1,
            after: WAIT
        }
    );
    assert_eq!(
        one.to_string(),
        "stopped with 1 connection still open 5s after being told to end, and did not wait for more"
    );
    let _second = open.one();
    assert_eq!(
        open.left(Duration::from_secs(1)).unwrap().to_string(),
        "stopped with 2 connections still open 1s after being told to end, and did not wait for more"
    );
}
