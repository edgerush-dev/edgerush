use super::*;
use edgerush_jwt::KeySet;

fn urls(urls: &[&str]) -> BTreeSet<String> {
    urls.iter().map(|&url| url.to_owned()).collect()
}

/// A URL first wanted is due at once; one done is due a refresh on, or a retry on after a
/// failure; one no longer wanted is let go of, and its fetch ending is not taken up.
#[test]
fn each_url_keeps_a_schedule_of_its_own() {
    let start = Instant::now();
    let mut schedule = Schedule::default();
    schedule.want(&urls(&["https://a/", "https://b/"]), start);
    assert_eq!(schedule.take(start), ["https://a/", "https://b/"]);
    assert_eq!(schedule.wake(), None, "both being fetched");
    assert!(schedule.take(start).is_empty(), "none twice");
    schedule.done("https://a/", true, start);
    schedule.done("https://b/", false, start);
    assert_eq!(schedule.wake(), Some(start + RETRY));
    assert!(
        schedule
            .take(start + RETRY - Duration::from_secs(1))
            .is_empty()
    );
    assert_eq!(schedule.take(start + RETRY), ["https://b/"]);
    schedule.done("https://b/", true, start + RETRY);
    assert_eq!(schedule.wake(), Some(start + REFRESH));
    assert_eq!(schedule.take(start + REFRESH), ["https://a/"]);
    // Let go of while it is fetched: its end is not taken up again.
    schedule.want(&urls(&["https://b/"]), start + REFRESH);
    schedule.done("https://a/", true, start + REFRESH);
    assert_eq!(schedule.wake(), Some(start + RETRY + REFRESH));
    assert!(
        schedule
            .take(start + RETRY + REFRESH + REFRESH)
            .iter()
            .all(|url| url == "https://b/")
    );
}

/// At most 16 URLs are fetched at once, the longest due first; the rest wait their turn.
#[test]
fn at_most_sixteen_are_fetched_at_once() {
    let start = Instant::now();
    let mut schedule = Schedule::default();
    let many: Vec<String> = (0..20).map(|n| format!("https://{n:02}/")).collect();
    schedule.want(&many.iter().cloned().collect(), start);
    let first = schedule.take(start);
    assert_eq!(first.len(), AT_ONCE);
    assert!(schedule.take(start).is_empty(), "no room");
    schedule.done(&first[0], true, start);
    let next = schedule.take(start);
    assert_eq!(next.len(), 1);
    assert!(!first.contains(&next[0]));
}

fn fetched() -> Fetched {
    let set = KeySet::parse(&format!(
        r#"{{"keys":[{{"kty":"RSA","kid":"k1","n":"{}wQ","e":"AQAB","x5t":"abc"}}]}}"#,
        "wcHB".repeat(85)
    ))
    .unwrap();
    Fetched {
        keys: set,
        passed_over: Vec::new(),
    }
}

/// A fetch's keys are held as written back; a failure keeps the keys fetched before, and
/// the time failures began.
#[test]
fn a_failure_keeps_the_keys_fetched_before_and_since_when() {
    let mut held = BTreeMap::new();
    let uri = "https://idp.example/keys";
    record(&mut held, uri, &Err(Failure::Timeout), 100);
    assert_eq!(
        held[uri],
        HeldKeys {
            keys: None,
            fetched: None,
            failing: Some(Failing {
                why: Failure::Timeout.to_string(),
                since: 100,
            }),
        }
    );
    record(&mut held, uri, &Ok(fetched()), 200);
    let keys = fetched().keys.document();
    assert_eq!(
        held[uri],
        HeldKeys {
            keys: Some(keys.clone()),
            fetched: Some(200),
            failing: None,
        }
    );
    assert!(!keys.contains("x5t"));
    record(&mut held, uri, &Err(Failure::Status(503)), 300);
    record(&mut held, uri, &Err(Failure::TooLarge), 360);
    assert_eq!(held[uri].keys, Some(keys));
    assert_eq!(held[uri].fetched, Some(200));
    assert_eq!(
        held[uri].failing,
        Some(Failing {
            why: Failure::TooLarge.to_string(),
            since: 300,
        })
    );
}

/// Translation is given each URL's keys, and its times as status says them.
#[test]
fn translation_is_given_the_keys_and_their_times() {
    let held = BTreeMap::from([(
        "https://idp.example/keys".to_owned(),
        HeldKeys {
            keys: Some("{}".to_owned()),
            fetched: Some(1_765_033_200),
            failing: Some(Failing {
                why: "it answered 503, not 200".to_owned(),
                since: 1_765_033_500,
            }),
        },
    )]);
    let given = translated(&held);
    let keys = &given["https://idp.example/keys"];
    assert_eq!(keys.keys.as_deref(), Some("{}"));
    assert_eq!(keys.fetched.as_deref(), Some("2025-12-06T15:00:00Z"));
    let failing = keys.failing.as_ref().unwrap();
    assert_eq!(failing.since, "2025-12-06T15:05:00Z");
    assert_eq!(failing.why, "it answered 503, not 200");
}

/// The fetches are counted by outcome, and when each key set held was fetched shown by
/// its URL.
#[test]
fn fetches_are_counted_and_each_key_sets_time_shown() {
    let mut metrics = Metrics::new();
    metrics.fetch(Ok(()));
    metrics.fetch(Ok(()));
    metrics.fetch(Err(&Failure::Timeout));
    metrics.held(&BTreeMap::from([
        (
            "https://a/keys".to_owned(),
            HeldKeys {
                keys: Some("{}".to_owned()),
                fetched: Some(1_765_033_200),
                failing: None,
            },
        ),
        ("https://b/keys".to_owned(), HeldKeys::default()),
    ]));
    let text = metrics.exposition();
    assert!(
        text.contains(&format!("{FETCHES}{{result=\"ok\"}} 2\n")),
        "{text}"
    );
    assert!(
        text.contains(&format!("{FETCHES}{{result=\"timeout\"}} 1\n")),
        "{text}"
    );
    assert!(
        text.contains(&format!("{FETCHED}{{uri=\"https://a/keys\"}} 1765033200\n")),
        "{text}"
    );
    assert!(!text.contains("https://b/keys"), "{text}");
}
