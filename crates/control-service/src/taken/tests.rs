use super::*;

/// What is kept of the connections taken is never more than twice the most, however many
/// end behind an older one still open; and the oldest still open is found past those that
/// ended before it, in the order they came.
#[tokio::test]
async fn what_is_kept_of_those_taken_is_bounded() {
    let mut tasks = JoinSet::new();
    let mut taken = Taken::new(4);
    let ended = tasks.spawn(async {});
    while !ended.is_finished() {
        tokio::task::yield_now().await;
    }
    taken.push(ended);
    let old = tasks.spawn(std::future::pending::<()>());
    let old_id = old.id();
    taken.push(old);
    for _ in 0..100 {
        let ended = tasks.spawn(async {});
        while !ended.is_finished() {
            tokio::task::yield_now().await;
        }
        taken.push(ended);
        assert!(taken.order.len() <= 8, "{}", taken.order.len());
    }
    let newer = tasks.spawn(std::future::pending::<()>());
    let newer_id = newer.id();
    taken.push(newer);
    assert_eq!(taken.oldest_open().map(|open| open.id()), Some(old_id));
    assert_eq!(taken.oldest_open().map(|open| open.id()), Some(newer_id));
    assert!(taken.oldest_open().is_none());
    assert!(taken.order.is_empty());
}

/// Room for one more is made by giving up the oldest still open, only with the most open,
/// and each given up is gone, and counted, by the time it returns.
#[tokio::test]
async fn room_is_made_by_giving_up_the_oldest_open() {
    let mut serving = JoinSet::new();
    let mut taken = Taken::new(2);
    taken.push(serving.spawn(std::future::pending::<()>()));
    assert_eq!(taken.room(&mut serving).await, 0);
    assert_eq!(serving.len(), 1);
    let second = serving.spawn(std::future::pending::<()>());
    let second_id = second.id();
    taken.push(second);
    assert_eq!(taken.room(&mut serving).await, 1);
    assert_eq!(serving.len(), 1);
    // The first was the one given up: the second is the oldest open now.
    assert_eq!(taken.oldest_open().map(|open| open.id()), Some(second_id));
    assert!(taken.oldest_open().is_none());
}
