use super::*;

/// The first of a kind is told at once; those after it within the minute are held, and
/// told together once the minute is up, the last with how many; each kind apart.
#[test]
fn the_first_of_a_kind_is_told_at_once_then_at_most_once_a_minute() {
    let start = Instant::now();
    let at = |seconds| start + Duration::from_secs(seconds);
    let (closed, timed_out) = (0, 1);
    let mut tellings = Tellings::<&str, 2>::default();
    assert_eq!(
        tellings.happened(closed, "first", at(0)),
        Telling::Now("first", 1)
    );
    // The next within the minute held, the first of them saying when they are due.
    assert_eq!(
        tellings.happened(closed, "second", at(1)),
        Telling::Held(Some(at(60)))
    );
    assert_eq!(
        tellings.happened(closed, "third", at(2)),
        Telling::Held(None)
    );
    // Another kind apart.
    assert_eq!(
        tellings.happened(timed_out, "too long", at(3)),
        Telling::Now("too long", 1)
    );
    assert_eq!(tellings.due(closed, at(59)), None);
    assert_eq!(tellings.due(closed, at(60)), Some(("third", 2)));
    assert_eq!(tellings.due(closed, at(60)), None);
    assert_eq!(tellings.due(timed_out, at(60)), None);
    // Held again, a minute from when the held were told.
    assert_eq!(
        tellings.happened(closed, "fourth", at(61)),
        Telling::Held(Some(at(120)))
    );
    // One past the minute is told at once, with any held not yet told.
    assert_eq!(
        tellings.happened(closed, "fifth", at(200)),
        Telling::Now("fifth", 2)
    );
    assert_eq!(tellings.due(closed, at(200)), None);
    assert_eq!(
        tellings.happened(closed, "sixth", at(300)),
        Telling::Now("sixth", 1)
    );
}

/// Those held are told once their minute is up, by a timer of their own, with no later one
/// to tell them.
#[tokio::test(start_paused = true)]
async fn those_held_are_told_once_their_minute_is_up() {
    let tellings = Arc::new(Mutex::new(Tellings::<&str, 1>::default()));
    let (telling, mut told) = tokio::sync::mpsc::unbounded_channel();
    let started = Instant::now();
    for last in ["first", "second", "third"] {
        let telling = telling.clone();
        tell(&tellings, 0, last, move |last, since| {
            let _ = telling.send((last, since));
        });
    }
    // At once: told before any other task has had a turn.
    assert_eq!(told.try_recv(), Ok(("first", 1)));
    // Time stands still but for timers: waited past the minute, with none told, it fails.
    let held = tokio::time::timeout(TOLD_AGAIN * 2, told.recv())
        .await
        .expect("the held not told");
    assert_eq!(started.elapsed(), TOLD_AGAIN);
    assert_eq!(held, Some(("third", 2)));
}
