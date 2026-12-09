//! The key sets AuthPolicies' issuers are fetched from
//! ([04 §4](../../../docs/04-control-plane.md)): the leader fetches every URL a policy
//! followed names, whether or not the policy applies anywhere yet, and holds what it read;
//! every replica translates from it, a follower as the leader's snapshot carries it
//! ([04 §2](../../../docs/04-control-plane.md)). A data plane never fetches.
//!
//! Each URL has a schedule of its own, so that one issuer failing slows no other: fetched
//! as it is first named, then every 5 minutes, and each minute after a failure, one attempt
//! at a time, at most 16 URLs at once. A key set fetched once serves on while its refresh
//! fails, said; one never fetched has its issuer's tokens answered 503. A URL no policy
//! names any more is let go of at once, and what was held of it with it.
//!
//! What is held is the key set as it was read and written back (`KeySet::document`, of
//! `edgerush-jwt`), never the bytes sent. A replica coming to lead
//! starts from the snapshot it holds, and fetches every URL afresh.

use crate::Said;
use crate::snapshot::Snapshot;
use edgerush_egress::Refusal;
use edgerush_key_fetch::{Failure, Fetched, Fetcher};
use edgerush_telemetry::access_log::utc;
use edgerush_telemetry::{Exposition, Kind};
use edgerush_translate::FetchedKeys;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::future::pending;
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;

/// How long a key set fetched serves before it is fetched again.
pub const REFRESH: Duration = Duration::from_secs(300);

/// How long after a failure a key set is fetched again.
pub const RETRY: Duration = Duration::from_secs(60);

/// The most URLs fetched at once.
pub const AT_ONCE: usize = 16;

/// How long translation waits for a URL's first attempt once a policy names it, so that
/// the config that brings the policy brings its keys: as long as an attempt may take.
pub const FIRST_WAIT: Duration = edgerush_key_fetch::TIME;

/// The counter of fetches, by their outcome.
pub const FETCHES: &str = "edgerush_jwks_fetches_total";

/// The gauge of when each key set held was fetched.
pub const FETCHED: &str = "edgerush_jwks_fetched_timestamp_seconds";

/// What is held of the key set at a URL.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeldKeys {
    /// The key set last fetched, as it was read and written back; none before one is.
    pub keys: Option<String>,
    /// When it was fetched, in seconds since the Unix epoch.
    pub fetched: Option<i64>,
    /// Why its fetches fail, since the last that did not; none where the last did not.
    pub failing: Option<Failing>,
}

/// Why a key set's fetches fail, and since when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Failing {
    /// Why the last failed: its kind, never what was sent.
    pub why: String,
    /// When the first of those failing failed, in seconds since the Unix epoch.
    pub since: i64,
}

/// What translation is given of `held`, its times as status says them.
#[must_use]
pub fn translated(held: &BTreeMap<String, HeldKeys>) -> BTreeMap<String, FetchedKeys> {
    let when = |seconds: i64| utc(u64::try_from(seconds).unwrap_or(0));
    held.iter()
        .map(|(uri, held)| {
            let fetched = FetchedKeys {
                keys: held.keys.clone(),
                fetched: held.fetched.map(when),
                failing: held
                    .failing
                    .as_ref()
                    .map(|failing| edgerush_translate::Failing {
                        why: failing.why.clone(),
                        since: when(failing.since),
                    }),
            };
            (uri.clone(), fetched)
        })
        .collect()
}

/// What the leader fetches with: whom it trusts, the addresses it never connects to, and
/// the wall clock it says when by.
pub struct Fetching {
    /// What fetches.
    pub fetcher: Fetcher,
    /// Why an address is never connected to, if it is not (03 §6).
    pub refusal: Box<dyn Fn(IpAddr) -> Option<Refusal> + Sync>,
    /// The addresses of the gateway's own pods, which `refusal` refuses, where they are
    /// followed: none until they are first known, and nothing is fetched before then,
    /// however long that takes (03 §6).
    pub gateway: Option<watch::Receiver<Option<Arc<[IpAddr]>>>>,
    /// The time now, in seconds since the Unix epoch.
    pub clock: fn() -> i64,
}

/// When each URL is next fetched, and which are being fetched now.
#[derive(Debug, Default)]
pub(crate) struct Schedule {
    due: BTreeMap<String, Instant>,
    running: BTreeSet<String>,
}

impl Schedule {
    /// The URLs `urls` are the ones wanted at `now`: one new is due at once, and one no
    /// longer wanted let go of.
    pub(crate) fn want(&mut self, urls: &BTreeSet<String>, now: Instant) {
        self.due.retain(|url, _| urls.contains(url));
        self.running.retain(|url| urls.contains(url));
        for url in urls {
            self.due.entry(url.clone()).or_insert(now);
        }
    }

    /// The URLs to fetch now, at `now`: those due and not being fetched, the longest due
    /// first, as many as there is room for beside those being fetched; each taken as being
    /// fetched.
    pub(crate) fn take(&mut self, now: Instant) -> Vec<String> {
        let room = AT_ONCE.saturating_sub(self.running.len());
        let mut ready: Vec<(&String, &Instant)> = self
            .due
            .iter()
            .filter(|(url, at)| **at <= now && !self.running.contains(*url))
            .collect();
        ready.sort_by_key(|(_, at)| **at);
        let taken: Vec<String> = ready
            .into_iter()
            .take(room)
            .map(|(url, _)| url.clone())
            .collect();
        self.running.extend(taken.iter().cloned());
        taken
    }

    /// The fetch of `url` ended at `now`, `fetched` or not: it is due again a refresh on,
    /// or a retry on. One let go of meanwhile is not taken up again.
    pub(crate) fn done(&mut self, url: &str, fetched: bool, now: Instant) {
        if self.running.remove(url)
            && let Some(at) = self.due.get_mut(url)
        {
            *at = now + if fetched { REFRESH } else { RETRY };
        }
    }

    /// When the next URL not being fetched is due, if any is.
    pub(crate) fn wake(&self) -> Option<Instant> {
        self.due
            .iter()
            .filter(|(url, _)| !self.running.contains(*url))
            .map(|(_, at)| *at)
            .min()
    }
}

/// What a fetch of `uri` at `now` makes of what `held` holds of it: the keys read, or the
/// failure, the keys fetched before kept.
pub(crate) fn record(
    held: &mut BTreeMap<String, HeldKeys>,
    uri: &str,
    outcome: &Result<Fetched, Failure>,
    now: i64,
) {
    let entry = held.entry(uri.to_owned()).or_default();
    match outcome {
        Ok(fetched) => {
            entry.keys = Some(fetched.keys.document());
            entry.fetched = Some(now);
            entry.failing = None;
        }
        Err(failure) => {
            let since = entry.failing.as_ref().map_or(now, |failing| failing.since);
            entry.failing = Some(Failing {
                why: failure.to_string(),
                since,
            });
        }
    }
}

/// The leader's fetching, run for as long as it is polled: every URL of `wanted` fetched on
/// its schedule while this replica leads, as `leading` says (always, without it), what it
/// read held in `held`, each fetch said. Coming to lead, it starts from `snapshot`'s keys,
/// where there is one; while it follows, nothing is fetched, nor before the gateway's own
/// pods are first known, where they are followed.
pub(crate) async fn fetch(
    fetching: Rc<Fetching>,
    mut wanted: watch::Receiver<BTreeSet<String>>,
    mut leading: Option<watch::Receiver<bool>>,
    snapshot: Option<watch::Receiver<Option<Arc<Snapshot>>>>,
    held: watch::Sender<BTreeMap<String, HeldKeys>>,
    said: Rc<dyn Fn(Said<'_>)>,
) {
    let mut schedule = Schedule::default();
    let mut running: JoinSet<(String, Result<Fetched, Failure>)> = JoinSet::new();
    let mut led = false;
    let mut gateway = fetching.gateway.clone();
    loop {
        let leads = leading.as_ref().is_none_or(|leads| *leads.borrow());
        let known = gateway
            .as_ref()
            .is_none_or(|gateway| gateway.borrow().is_some());
        if leads && !led {
            // Every URL afresh, from the keys the newest snapshot holds.
            schedule = Schedule::default();
            if let Some(taken) = snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.borrow().clone())
            {
                held.send_replace(taken.keys.clone());
            }
        }
        if !leads && led {
            running.abort_all();
            schedule = Schedule::default();
        }
        led = leads;
        if leads {
            let urls = wanted.borrow_and_update().clone();
            schedule.want(&urls, Instant::now());
            held.send_if_modified(|held| {
                let before = held.len();
                held.retain(|url, _| urls.contains(url));
                held.len() != before
            });
            let taken = if known {
                schedule.take(Instant::now())
            } else {
                Vec::new()
            };
            for url in taken {
                let fetching = Rc::clone(&fetching);
                running.spawn_local(async move {
                    // Every URL wanted is one the platform and its issuer permit, plain
                    // http among them (`fetched_urls`).
                    let outcome = fetching.fetcher.fetch(&url, &*fetching.refusal, true).await;
                    (url, outcome)
                });
            }
        }
        let wake = schedule.wake().filter(|_| leads && known);
        tokio::select! {
            Some(ended) = running.join_next(), if !running.is_empty() => {
                // A fetch aborted as this replica stopped leading says nothing.
                let Ok((url, outcome)) = ended else { continue };
                if !wanted.borrow().contains(&url) {
                    continue;
                }
                schedule.done(&url, outcome.is_ok(), Instant::now());
                let now = (fetching.clock)();
                held.send_modify(|held| record(held, &url, &outcome, now));
                said(Said::KeysFetched {
                    uri: &url,
                    outcome: outcome.as_ref().map(|fetched| fetched.passed_over.as_slice()),
                });
            }
            changed = wanted.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            () = changed(&mut leading) => {}
            () = first_known(&mut gateway), if !known => {}
            () = sleep_until(wake) => {}
        }
    }
}

/// Done once `gateway` holds addresses; never without it, nor once its sender is gone.
async fn first_known(gateway: &mut Option<watch::Receiver<Option<Arc<[IpAddr]>>>>) {
    if let Some(gateway) = gateway
        && gateway.wait_for(Option::is_some).await.is_ok()
    {
        return;
    }
    pending::<()>().await;
}

/// Done once `leading` changes; never without it, nor once its sender is gone.
async fn changed(leading: &mut Option<watch::Receiver<bool>>) {
    if let Some(leads) = leading
        && leads.changed().await.is_ok()
    {
        return;
    }
    pending::<()>().await;
}

/// Done at `wake`; never without one.
async fn sleep_until(wake: Option<Instant>) {
    match wake {
        Some(at) => tokio::time::sleep_until(at).await,
        None => pending::<()>().await,
    }
}

/// What is shown of the fetches: how many there were, by outcome, the leader's alone, and
/// when each key set held was fetched, every replica's.
#[derive(Debug, Default)]
pub struct Metrics {
    fetches: BTreeMap<&'static str, u64>,
    fetched: BTreeMap<String, i64>,
}

impl Metrics {
    /// None yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A fetch ended, its outcome `outcome`.
    pub fn fetch(&mut self, outcome: Result<(), &Failure>) {
        let label = outcome.map_or_else(Failure::label, |()| "ok");
        *self.fetches.entry(label).or_default() += 1;
    }

    /// The key sets held are `held`.
    pub fn held(&mut self, held: &BTreeMap<String, HeldKeys>) {
        self.fetched = held
            .iter()
            .filter_map(|(uri, held)| Some((uri.clone(), held.fetched?)))
            .collect();
    }

    /// The counter and the gauge, in the Prometheus text format.
    #[must_use]
    pub fn exposition(&self) -> String {
        let mut exposition = Exposition::new();
        exposition.family(
            FETCHES,
            Kind::Counter,
            "How many fetches of an issuer's key set the leader made, by outcome: ok, or the kind of failure.",
        );
        for (outcome, count) in &self.fetches {
            exposition.sample(FETCHES, &[("result", outcome)], count);
        }
        exposition.family(
            FETCHED,
            Kind::Gauge,
            "When each issuer's key set held was fetched, in seconds since the Unix epoch.",
        );
        for (uri, fetched) in &self.fetched {
            exposition.sample(FETCHED, &[("uri", uri)], fetched);
        }
        exposition.finish()
    }
}

#[cfg(test)]
mod tests;
