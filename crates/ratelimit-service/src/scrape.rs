//! A pod of the store's (`cluster`) metrics served at `/metrics` where its file says, in the
//! text format a data plane's scrape uses: whether it serves, its keys and what they hold
//! against what they may (06 §8), each mode's keys beside them and what each mode counts, its
//! peers' clocks, what it dropped, the messages it refused and the table it follows. Each mode's own are named with
//! it, beside the totals, never a label of theirs.
//!
//! Whoever reaches its listener can connect, so what its connections can make the pod hold
//! is bounded as the control plane's metrics' are (`edgerush_control_service::metrics`,
//! whose listener it has): ten served at once, each one scrape within five seconds, the
//! next waiting in the listener's backlog until one ends, and a head of 8 KiB at the most
//! (#844).
//!
//! Its readiness is not answered here: whoever reaches this listener can hold its few
//! connections at once, and would keep the pod's readiness probe out with them (#830). The
//! probe is answered on a listener of its own (`edgerush_control_service::health`).

use crate::cluster::mode::{BothCounted, KindCounted};
use crate::cluster::pod::{Observed, StorePod};
use crate::connections::Connections;
use crate::secure::Listening;
use bytes::Bytes;
use edgerush_cluster_asynchronous::TurnedAway;
use edgerush_control_service::accept;
use edgerush_control_service::account::held::{self, Holds};
use edgerush_control_service::handshakes::{self, Handshakes};
use edgerush_control_service::health;
use edgerush_control_service::metrics;
use edgerush_control_service::reading::Why;
use edgerush_control_service::stalls::{self, Stalls};
use edgerush_control_service::streams;
use edgerush_telemetry::{Exposition, Kind};
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

/// Scrapes served at once: the next waits in the listener's backlog until one ends, as a
/// data plane's and the control plane's do.
const MOST: usize = metrics::MOST;

/// How long a scrape has, from its connection to its answer sent.
const WITHIN: Duration = Duration::from_secs(5);

/// The synchronous mode's requests decided from a copy, `decided`, added to `scrape`.
fn render_decided_from_copy(scrape: &mut Exposition, decided: u64) {
    let name = "edgerush_rate_limit_synchronous_decided_from_copy_total";
    let help = "Synchronous requests from data planes the pod decided from its copy of the \
                    key, the key's owner unheard for the store's stop_serving_ms, rather than \
                    forward them.";
    scrape.family(name, Kind::Counter, help);
    scrape.sample(name, &[], decided);
}

/// What the asynchronous mode turned away, `turned`, added to `scrape`.
fn render_turned_away(scrape: &mut Exposition, turned: TurnedAway) {
    let whys = [
        ("elsewhere", turned.elsewhere),
        ("not_serving", turned.not_serving),
    ];
    let name = "edgerush_rate_limit_asynchronous_turned_away_entries_total";
    let help = "Entries of data planes' batches the pod applied none of, by why: its table \
                    names another pod their key's owner, or none; or names it, while it is not \
                    serving. Each data plane sends them again to the owner its table names.";
    scrape.family(name, Kind::Counter, help);
    for (why, turned) in whys {
        scrape.sample(name, &[("why", why)], turned.entries);
    }
    let name = "edgerush_rate_limit_asynchronous_turned_away_hits_total";
    let help = "The hits those entries reported, by why.";
    scrape.family(name, Kind::Counter, help);
    for (why, turned) in whys {
        scrape.sample(name, &[("why", why)], turned.hits);
    }
}

/// What a pod counts of itself, `counted`, added to `scrape`: each mode's keys, then each
/// mode's own counts, and what neither served.
fn render_counted(scrape: &mut Exposition, counted: &BothCounted) {
    render_kind(scrape, "synchronous", counted.synchronous);
    render_kind(scrape, "asynchronous", counted.asynchronous);
    render_decided_from_copy(scrape, counted.decided_from_copy);
    render_turned_away(scrape, counted.turned_away);
    let name = "edgerush_rate_limit_wrong_mode_total";
    let help = "Requests, and entries of batches, the pod did not serve, their keys of the \
                    other mode's than the stream they came on: a data plane's mistake, answered \
                    as not served.";
    scrape.family(name, Kind::Counter, help);
    scrape.sample(name, &[], counted.wrong_kind);
}

/// `mode`'s keys, as its own families beside the totals.
fn render_kind(scrape: &mut Exposition, mode: &str, counted: KindCounted) {
    let families = [
        (
            "keys",
            Kind::Gauge,
            "keys held, owned and copies",
            counted.keys,
        ),
        (
            "key_bytes",
            Kind::Gauge,
            "bytes its keys hold, owned and copies, as the total's estimate counts them",
            counted.key_bytes,
        ),
        (
            "keys_forgotten_total",
            Kind::Counter,
            "keys forgotten, their time come",
            counted.forgotten,
        ),
        (
            "keys_evicted_total",
            Kind::Counter,
            "keys evicted to keep within the bytes all keys may hold",
            counted.evicted,
        ),
    ];
    for (family, kind, what, value) in families {
        let name = format!("edgerush_rate_limit_{mode}_{family}");
        let help = format!("The {mode} mode's {what}.");
        scrape.family(&name, kind, &help);
        scrape.sample(&name, &[], value);
    }
}

/// The text of a store pod's scrape, of what `observed` says of it: whether it serves, its keys
/// and those it owns against their cap, what its mode counts, its peers' clocks, what its
/// sending dropped, the messages its streams refused, and the table it follows.
#[must_use]
pub fn render_store(observed: Observed) -> String {
    let mut scrape = Exposition::new();
    let name = "edgerush_rate_limit_pod_serving";
    let help = "1 while the pod serves data planes: its table names it and it holds its lease.";
    scrape.family(name, Kind::Gauge, help);
    scrape.sample(name, &[], u8::from(observed.ready));
    let name = "edgerush_rate_limit_key_bytes";
    let help = "Bytes the keys take in memory, owned and copies, worked out from what each key \
                keeps, its place in the schedule of when it may be forgotten with it.";
    scrape.family(name, Kind::Gauge, help);
    scrape.sample(name, &[], observed.key_bytes);
    let name = "edgerush_rate_limit_reserved_bytes";
    let help = "Bytes reserved for whole copies of shards on their way to the pod and not yet \
                taken in, counted with the keys' bytes against their cap: a pod taking copies \
                in evicts to make room for them before they come.";
    scrape.family(name, Kind::Gauge, help);
    scrape.sample(name, &[], observed.reserved_bytes);
    if let Some(most) = observed.max_key_bytes {
        let name = "edgerush_rate_limit_max_key_bytes";
        scrape.family(name, Kind::Gauge, "Bytes the keys may hold.");
        scrape.sample(name, &[], most);
    }
    let name = "edgerush_rate_limit_keys";
    scrape.family(name, Kind::Gauge, "Keys held, owned and copies.");
    scrape.sample(name, &[], observed.keys);
    let name = "edgerush_rate_limit_keys_owned";
    let help = "Keys held of the shards the table the pod follows names it the owner of.";
    scrape.family(name, Kind::Gauge, help);
    scrape.sample(name, &[], observed.owned_keys);
    let name = "edgerush_rate_limit_keys_evicted_total";
    let help = "Keys evicted, those that may be forgotten soonest first, to keep within the \
                bytes they may hold; each starts again full.";
    scrape.family(name, Kind::Counter, help);
    scrape.sample(name, &[], observed.evicted);
    let name = "edgerush_rate_limit_keys_forgotten_total";
    let help = "Keys forgotten, their time come: full again, or their window over.";
    scrape.family(name, Kind::Counter, help);
    scrape.sample(name, &[], observed.forgotten);
    let name = "edgerush_rate_limit_paced_copy_bytes_sent_total";
    let help = "Bytes, by the store's count, of whole copies and copies in parts sent to \
                replicas, parts sent again among them: a catch-up shows as a rate held at the \
                pace, 24 MiB a second, for as long as it lasts.";
    scrape.family(name, Kind::Counter, help);
    scrape.sample(name, &[], observed.paced_sent);
    let name = "edgerush_rate_limit_paced_copy_bytes_taken_total";
    let help = "Bytes, by the store's count, of whole copies and copies in parts taken in from \
                owners: held to the pace whoever sends them.";
    scrape.family(name, Kind::Counter, help);
    scrape.sample(name, &[], observed.paced_taken);
    render_counted(&mut scrape, &observed.mode);
    let name = "edgerush_rate_limit_peers_skewed";
    let help = "Peers whose wall clocks are off from the pod's past the store's skew warning.";
    scrape.family(name, Kind::Gauge, help);
    scrape.sample(name, &[], observed.skewed);
    let name = "edgerush_rate_limit_messages_dropped_total";
    let help = "Messages dropped, by why: to another pod, full, past what their queue holds, \
                lost, their connection lost or the peer's address unknown, or too_long, longer \
                than a receiver takes; unread, answers past what waits for a data plane to read.";
    scrape.family(name, Kind::Counter, help);
    let dropped = observed.dropped;
    for (why, count) in [
        ("full", dropped.full),
        ("lost", dropped.lost),
        ("too_long", dropped.too_long),
        ("unread", dropped.unread),
    ] {
        scrape.sample(name, &[("why", why)], count);
    }
    let name = "edgerush_rate_limit_pod_messages_refused_total";
    let help = "Messages its streams refused, a data plane's or another pod's, their stream \
                ended with why: too_long, longer than a call takes; undecodable, not the \
                message their stream carries. None of EdgeRush's own callers sends either.";
    scrape.family(name, Kind::Counter, help);
    let refused = observed.refused;
    for (why, count) in [
        (Why::TooLong, refused.too_long),
        (Why::Undecodable, refused.undecodable),
    ] {
        scrape.sample(name, &[("why", why.label())], count);
    }
    let name = "edgerush_rate_limit_pod_store_busy_seconds_total";
    let help = "Seconds the pod's store spent taking messages, requests and ticks rather than \
                waiting for them: a rate near 1 says the store's thread is what limits the pod.";
    scrape.family(name, Kind::Counter, help);
    scrape.sample(name, &[], observed.store_busy.as_secs_f64());
    let name = "edgerush_rate_limit_pod_streams_waiting_seconds_total";
    let help = "Seconds the pod's streams spent waiting for room in its store's queue, unable \
                to read on: growing once the store falls behind, little while it keeps up.";
    scrape.family(name, Kind::Counter, help);
    scrape.sample(name, &[], observed.streams_waiting.as_secs_f64());
    let name = "edgerush_rate_limit_leader";
    scrape.family(
        name,
        Kind::Gauge,
        "1 while the pod leads the store's cluster.",
    );
    scrape.sample(name, &[], u8::from(observed.leader));
    let name = "edgerush_rate_limit_table_term";
    let help = "The term of the table the pod has committed, 0 for none: its generation in \
                the upper half.";
    scrape.family(name, Kind::Gauge, help);
    scrape.sample(name, &[], observed.table.0);
    let name = "edgerush_rate_limit_table_version";
    let help = "The version of the table the pod has committed, rising with every table.";
    scrape.family(name, Kind::Gauge, help);
    scrape.sample(name, &[], observed.table.1);
    scrape.finish()
}

/// Serves a store `pod`'s scrape on `listener` for as long as it runs, `GET /metrics`, each
/// connection one scrape, at most ten at once, the next waiting for one to end, each given
/// five seconds; with what its service's listener counts (`listening`): the connections it
/// holds and their mosts, and its handshakes where it takes them, with TLS, or served plain
/// the connections it refused alone; the connections it let go of for their writes
/// (`stalls`); and its readiness probe's connections (`probes`),
/// where it answers one.
pub async fn serve_store(
    listener: TcpListener,
    pod: StorePod,
    listening: Listening,
    stalls: Arc<Stalls>,
    probes: Option<Arc<health::Connections>>,
) {
    serve_with(listener, move || {
        let pod = pod.clone();
        let (listening, stalls, probes) = (listening.clone(), stalls.clone(), probes.clone());
        async move {
            let mut scrape = pod.observed().await.map(render_store)?;
            scrape.push_str(&render_streams(pod.streams()));
            scrape.push_str(&render_held(pod.holds()));
            scrape.push_str(&render_connections(&listening.connections));
            if listening.connections.is_secured() {
                scrape.push_str(&render_handshakes(&listening.handshakes));
            } else {
                scrape.push_str(&render_refused_full(&listening.handshakes));
            }
            scrape.push_str(&render_stalls(&stalls));
            if let Some(probes) = probes {
                scrape.push_str(&render_probes(&probes));
            }
            Some(scrape)
        }
    })
    .await;
}

/// What a pod's readiness probe's connections come to: those open, and those closed
/// unanswered to make room for newer ones (#844).
#[must_use]
pub fn render_probes(probes: &health::Connections) -> String {
    health::exposition("edgerush_rate_limit_pod", probes)
}

/// The connections a pod's listener let go of because their socket took nothing written to
/// it in time (#868), served with TLS or plain.
#[must_use]
pub fn render_stalls(stalls: &Stalls) -> String {
    stalls::exposition("edgerush_rate_limit_pod", &[(&[], stalls)])
}

/// What a pod's streams hold for their callers, the most they may, and the streams ended at
/// it (#858): the most shown as it follows the pod's memory limit, and is in no file.
#[must_use]
pub fn render_held(holds: &Holds) -> String {
    held::exposition("edgerush_rate_limit_pod", &[(&[], holds)])
}

/// The data planes' streams a pod refused as their connection held its one already (#858).
#[must_use]
pub fn render_streams(refused: &streams::Refused) -> String {
    streams::exposition("edgerush_rate_limit_pod", &[(&[], refused)])
}

/// The connections a pod's listener holds, by kind, and the most of each it holds (#858):
/// shown as each most follows the pod's memory limit or its table, and is in no file of its
/// own.
#[must_use]
pub fn render_connections(connections: &Connections) -> String {
    let mut scrape = Exposition::new();
    let name = "edgerush_rate_limit_pod_connections";
    let help = "Connections its service's listener holds, by kind: data_plane, a data \
                plane's; store, another pod's or the controller's; any, served plain, where \
                nothing tells a caller's kind.";
    scrape.family(name, Kind::Gauge, help);
    for kind in connections.kinds() {
        scrape.sample(name, &[("kind", kind.label())], connections.held(*kind));
    }
    let name = "edgerush_rate_limit_pod_connections_most";
    let help = "The most connections of each kind its listener holds, one past it refused \
                (edgerush_rate_limit_pod_handshakes_refused_total, why full): the data planes' \
                an eighth of the pod's memory limit at 512 KiB each, the store's own six a pod \
                in its table and sixteen over, at least 32; served plain, the two added.";
    scrape.family(name, Kind::Gauge, help);
    for kind in connections.kinds() {
        scrape.sample(name, &[("kind", kind.label())], connections.most(*kind));
    }
    scrape.finish()
}

/// The connections a pod served plain refused as it held the most (#858): of a listener's
/// refusals, the one why it has, as it takes no handshake.
#[must_use]
pub fn render_refused_full(handshakes: &Handshakes) -> String {
    handshakes::refusals(
        "edgerush_rate_limit_pod",
        &[(&[], handshakes)],
        &[handshakes::Why::Full],
    )
}

/// What a pod's listener's handshakes come to: those under way, the times it stopped
/// accepting with the most under way, and the connections it refused, by why.
#[must_use]
pub fn render_handshakes(handshakes: &Handshakes) -> String {
    handshakes::exposition("edgerush_rate_limit_pod", &[(&[], handshakes)])
}

/// Serves on `listener` the scrape `scraped` gives each request, none once its pod has
/// stopped: `GET /metrics`, each connection one request, its head `metrics::HEAD` bytes
/// at the most, at most ten at once, each given five seconds.
async fn serve_with<F, S>(listener: TcpListener, scraped: F)
where
    F: Fn() -> S + Clone + Send + Sync + 'static,
    S: Future<Output = Option<String>> + Send,
{
    let room = Arc::new(Semaphore::new(MOST));
    loop {
        // With the most being served none is taken: the next waits in the backlog until
        // one ends, so a flood here costs the pod's streams' thread nothing past them.
        // The semaphore is never closed.
        let Ok(permit) = Arc::clone(&room).acquire_owned().await else {
            return;
        };
        // A connection that cannot be taken, out of files most likely, is tried again only
        // after a pause, as on the pod's gRPC listener.
        let (stream, _) = accept::next(|| listener.accept()).await;
        let scraped = scraped.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let answering = service_fn(move |request: Request<Incoming>| {
                let scraped = scraped.clone();
                async move { Ok::<_, Infallible>(answer(&request, scraped).await) }
            });
            let mut http1 = hyper::server::conn::http1::Builder::new();
            http1
                .timer(TokioTimer::new())
                .header_read_timeout(WITHIN)
                .max_buf_size(metrics::HEAD)
                .keep_alive(false);
            let serving = http1.serve_connection(TokioIo::new(stream), answering);
            let _ended = tokio::time::timeout(WITHIN, serving).await;
        });
    }
}

/// The answer to `request`: the scrape `scraped` gives for `GET /metrics`, 503 if the pod has
/// stopped; 404 for anything else, the pod's readiness among it.
async fn answer<F, S>(request: &Request<Incoming>, scraped: F) -> Response<Full<Bytes>>
where
    F: Fn() -> S,
    S: Future<Output = Option<String>>,
{
    let mut response = Response::new(Full::new(Bytes::new()));
    if (request.method(), request.uri().path()) != (&Method::GET, "/metrics") {
        *response.status_mut() = StatusCode::NOT_FOUND;
        return response;
    }
    match scraped().await {
        Some(scrape) => {
            *response.body_mut() = Full::new(Bytes::from(scrape));
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            );
        }
        None => *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE,
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::link::Dropped;
    use crate::cluster::refusals::Refused;
    use edgerush_cluster_asynchronous::Turned;

    /// A pod's handshakes under its own names, beside its other metrics (#832).
    #[test]
    fn a_pods_handshakes_are_shown_under_its_own_names() {
        let shown = render_handshakes(&Handshakes::new());
        assert!(
            shown.contains("# TYPE edgerush_rate_limit_pod_handshakes gauge\n"),
            "{shown}"
        );
        assert!(
            shown.contains("\nedgerush_rate_limit_pod_handshakes 0\n"),
            "{shown}"
        );
        assert!(
            shown.contains("\nedgerush_rate_limit_pod_accept_paused_total 0\n"),
            "{shown}"
        );
        assert!(
            shown.contains(
                "\nedgerush_rate_limit_pod_handshakes_refused_total{why=\"timed_out\"} 0\n"
            ),
            "{shown}"
        );
    }

    /// The connections a pod let go of for their writes, under its own names (#868).
    #[test]
    fn a_pods_connections_let_go_of_for_their_writes_are_shown_under_its_own_names() {
        let shown = render_stalls(&Stalls::new(stalls::WITHIN, |_| {}));
        assert!(
            shown.contains("# TYPE edgerush_rate_limit_pod_connections_stalled_total counter\n"),
            "{shown}"
        );
        assert!(
            shown.contains("\nedgerush_rate_limit_pod_connections_stalled_total 0\n"),
            "{shown}"
        );
    }

    /// The connections a pod's listener holds and the most of each, by kind (#858): with
    /// TLS the data planes' and the store's own, which follows its table.
    #[test]
    fn a_pods_connections_and_their_mosts_are_shown_by_kind() {
        let connections = Connections::secured(Some(256 << 20), || 3);
        let _held = connections
            .take(crate::connections::Kind::DataPlane)
            .unwrap();
        let shown = render_connections(&connections);
        for line in [
            "# TYPE edgerush_rate_limit_pod_connections gauge\n",
            "\nedgerush_rate_limit_pod_connections{kind=\"data_plane\"} 1\n",
            "\nedgerush_rate_limit_pod_connections{kind=\"store\"} 0\n",
            "# TYPE edgerush_rate_limit_pod_connections_most gauge\n",
            "\nedgerush_rate_limit_pod_connections_most{kind=\"data_plane\"} 64\n",
            "\nedgerush_rate_limit_pod_connections_most{kind=\"store\"} 34\n",
        ] {
            assert!(shown.contains(line), "{line}: {shown}");
        }
        assert!(!shown.contains("kind=\"any\""), "{shown}");
    }

    /// Served plain a pod shows one kind, and of its refusals those past its most alone: it
    /// takes no handshake to count (#858).
    #[test]
    fn a_plain_pods_connections_are_one_kind_and_its_refusals_those_past_its_most() {
        let connections = Connections::plain(Some(256 << 20), || 3);
        let shown = render_connections(&connections);
        for line in [
            "\nedgerush_rate_limit_pod_connections{kind=\"any\"} 0\n",
            "\nedgerush_rate_limit_pod_connections_most{kind=\"any\"} 98\n",
        ] {
            assert!(shown.contains(line), "{line}: {shown}");
        }
        assert!(!shown.contains("kind=\"store\""), "{shown}");
        let shown = render_refused_full(&Handshakes::new());
        assert!(
            shown.contains("\nedgerush_rate_limit_pod_handshakes_refused_total{why=\"full\"} 0\n"),
            "{shown}"
        );
        assert_eq!(shown.matches("why=").count(), 1, "{shown}");
    }

    /// What a pod's streams hold for their callers, under its own names (#858).
    #[test]
    fn what_a_pods_streams_hold_is_shown_under_its_own_names() {
        let shown = render_held(&Holds::new(32 << 20, |_| {}));
        for line in [
            "# TYPE edgerush_rate_limit_pod_stream_bytes gauge\n",
            "\nedgerush_rate_limit_pod_stream_bytes 0\n",
            "\nedgerush_rate_limit_pod_stream_bytes_most 33554432\n",
            "# TYPE edgerush_rate_limit_pod_streams_ended_total counter\n",
            "\nedgerush_rate_limit_pod_streams_ended_total 0\n",
        ] {
            assert!(shown.contains(line), "{line}: {shown}");
        }
    }

    /// The data planes' streams a pod refused, under its own name (#858).
    #[test]
    fn a_pods_streams_refused_are_shown_under_its_own_name() {
        let shown = render_streams(&streams::Refused::new());
        assert!(
            shown.contains("# TYPE edgerush_rate_limit_pod_streams_refused_total counter\n"),
            "{shown}"
        );
        assert!(
            shown.contains("\nedgerush_rate_limit_pod_streams_refused_total 0\n"),
            "{shown}"
        );
    }

    /// A pod's readiness probe's connections under its own names (#844).
    #[test]
    fn a_pods_readiness_connections_are_shown_under_its_own_names() {
        let shown = render_probes(&health::Connections::new());
        assert!(
            shown.contains("# TYPE edgerush_rate_limit_pod_readiness_connections gauge\n"),
            "{shown}"
        );
        assert!(
            shown.contains("\nedgerush_rate_limit_pod_readiness_connections 0\n"),
            "{shown}"
        );
        assert!(
            shown.contains("\nedgerush_rate_limit_pod_readiness_connections_given_up_total 0\n"),
            "{shown}"
        );
    }

    /// The whole answer to `request`, sent to a scrape of `text` served on a listener of its
    /// own, on a connection the server closes.
    async fn answered(text: &'static str, request: String) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let serving = tokio::spawn(serve_with(listener, move || async move {
            Some(text.to_owned())
        }));
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        tokio::time::timeout(Duration::from_secs(10), stream.read_to_string(&mut answer))
            .await
            .expect("neither answered nor closed")
            .unwrap();
        serving.abort();
        answer
    }

    /// A head past the longest is refused, 431, and its connection closed, where it was
    /// read on to hyper's own bound, fifty times that; one within it is answered (#844).
    #[tokio::test]
    async fn a_head_past_the_longest_is_refused() {
        let past = format!(
            "GET /metrics HTTP/1.1\r\nhost: pod\r\nx-pad: {}",
            "a".repeat(metrics::HEAD)
        );
        let answer = answered("a 1\n", past).await;
        assert!(
            answer.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
            "{answer}"
        );
        let within = format!(
            "GET /metrics HTTP/1.1\r\nhost: pod\r\nx-pad: {}\r\n\r\n",
            "a".repeat(metrics::HEAD - 100)
        );
        let answer = answered("a 1\n", within).await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        assert!(answer.ends_with("\r\n\r\na 1\n"), "{answer}");
    }

    /// The bound is on what is read, a request's head: a scrape many times as long is given
    /// whole.
    #[tokio::test]
    async fn a_scrape_longer_than_a_head_is_given_whole() {
        let text: &'static str = "a 1\n".repeat(16 * metrics::HEAD).leak();
        let request = "GET /metrics HTTP/1.1\r\nhost: pod\r\n\r\n".to_owned();
        let answer = answered(text, request).await;
        assert!(
            answer.starts_with("HTTP/1.1 200 OK\r\n"),
            "{}",
            &answer[..64]
        );
        let (_, body) = answer.split_once("\r\n\r\n").unwrap();
        assert_eq!(body.len(), text.len());
        assert!(body == text);
    }

    #[test]
    fn a_store_pods_scrape_says_whether_it_serves_and_what_it_holds_drops_and_follows() {
        let observed = Observed {
            ready: true,
            leader: false,
            table: (4_294_967_297, 12),
            keys: 10,
            owned_keys: 7,
            key_bytes: 9_710,
            reserved_bytes: 2_048,
            max_key_bytes: Some(1 << 20),
            forgotten: 5,
            evicted: 4,
            paced_sent: 3_145_728,
            paced_taken: 1_048_576,
            skewed: 1,
            dropped: Dropped {
                full: 3,
                lost: 2,
                too_long: 1,
                unread: 4,
            },
            refused: Refused {
                too_long: 8,
                undecodable: 9,
            },
            mode: BothCounted {
                decided_from_copy: 6,
                ..BothCounted::default()
            },
            store_busy: Duration::from_millis(1_500),
            streams_waiting: Duration::from_millis(250),
        };
        let scrape = render_store(observed);
        for line in [
            "edgerush_rate_limit_pod_serving 1\n",
            "edgerush_rate_limit_key_bytes 9710\n",
            "edgerush_rate_limit_reserved_bytes 2048\n",
            "edgerush_rate_limit_max_key_bytes 1048576\n",
            "edgerush_rate_limit_keys 10\n",
            "edgerush_rate_limit_keys_owned 7\n",
            "edgerush_rate_limit_keys_evicted_total 4\n",
            "edgerush_rate_limit_keys_forgotten_total 5\n",
            "edgerush_rate_limit_paced_copy_bytes_sent_total 3145728\n",
            "# TYPE edgerush_rate_limit_paced_copy_bytes_sent_total counter\n",
            "edgerush_rate_limit_paced_copy_bytes_taken_total 1048576\n",
            "# TYPE edgerush_rate_limit_paced_copy_bytes_taken_total counter\n",
            "edgerush_rate_limit_synchronous_decided_from_copy_total 6\n",
            "edgerush_rate_limit_peers_skewed 1\n",
            "edgerush_rate_limit_messages_dropped_total{why=\"full\"} 3\n",
            "edgerush_rate_limit_messages_dropped_total{why=\"lost\"} 2\n",
            "edgerush_rate_limit_messages_dropped_total{why=\"too_long\"} 1\n",
            "edgerush_rate_limit_messages_dropped_total{why=\"unread\"} 4\n",
            "edgerush_rate_limit_pod_messages_refused_total{why=\"too_long\"} 8\n",
            "edgerush_rate_limit_pod_messages_refused_total{why=\"undecodable\"} 9\n",
            "# TYPE edgerush_rate_limit_pod_messages_refused_total counter\n",
            "edgerush_rate_limit_pod_store_busy_seconds_total 1.5\n",
            "# TYPE edgerush_rate_limit_pod_store_busy_seconds_total counter\n",
            "edgerush_rate_limit_pod_streams_waiting_seconds_total 0.25\n",
            "# TYPE edgerush_rate_limit_pod_streams_waiting_seconds_total counter\n",
            "edgerush_rate_limit_leader 0\n",
            "edgerush_rate_limit_table_term 4294967297\n",
            "edgerush_rate_limit_table_version 12\n",
        ] {
            assert!(scrape.contains(line), "{line}{scrape}");
        }
    }

    /// A pod's scrape says the asynchronous mode's entries it turned away and their hits, by
    /// why.
    #[test]
    fn a_pods_scrape_says_what_it_turned_away_by_why() {
        let scrape = render_store(Observed {
            mode: BothCounted {
                turned_away: TurnedAway {
                    elsewhere: Turned {
                        entries: 3,
                        hits: 7,
                    },
                    not_serving: Turned {
                        entries: 1,
                        hits: 2,
                    },
                },
                ..BothCounted::default()
            },
            ..Observed::default()
        });
        for line in [
            "edgerush_rate_limit_asynchronous_turned_away_entries_total{why=\"elsewhere\"} 3\n",
            "edgerush_rate_limit_asynchronous_turned_away_entries_total{why=\"not_serving\"} 1\n",
            "edgerush_rate_limit_asynchronous_turned_away_hits_total{why=\"elsewhere\"} 7\n",
            "edgerush_rate_limit_asynchronous_turned_away_hits_total{why=\"not_serving\"} 2\n",
            "edgerush_rate_limit_pod_serving 0\n",
        ] {
            assert!(scrape.contains(line), "{line}{scrape}");
        }
    }

    /// A pod of both modes' scrape says each mode's keys beside the totals, each mode's own
    /// counts named with it, and what it did not serve.
    #[test]
    fn a_pod_of_both_modes_says_each_modes_keys_and_counts() {
        let kind = |n| KindCounted {
            keys: n,
            key_bytes: 100 * n,
            forgotten: n + 1,
            evicted: n + 2,
        };
        let scrape = render_store(Observed {
            keys: 7,
            mode: BothCounted {
                decided_from_copy: 6,
                turned_away: TurnedAway {
                    elsewhere: Turned {
                        entries: 3,
                        hits: 7,
                    },
                    not_serving: Turned::default(),
                },
                wrong_kind: 9,
                synchronous: kind(3),
                asynchronous: kind(4),
            },
            ..Observed::default()
        });
        for line in [
            "edgerush_rate_limit_keys 7\n",
            "edgerush_rate_limit_synchronous_keys 3\n",
            "edgerush_rate_limit_synchronous_key_bytes 300\n",
            "edgerush_rate_limit_synchronous_keys_forgotten_total 4\n",
            "edgerush_rate_limit_synchronous_keys_evicted_total 5\n",
            "edgerush_rate_limit_asynchronous_keys 4\n",
            "edgerush_rate_limit_asynchronous_key_bytes 400\n",
            "edgerush_rate_limit_asynchronous_keys_forgotten_total 5\n",
            "edgerush_rate_limit_asynchronous_keys_evicted_total 6\n",
            "edgerush_rate_limit_synchronous_decided_from_copy_total 6\n",
            "edgerush_rate_limit_asynchronous_turned_away_entries_total{why=\"elsewhere\"} 3\n",
            "edgerush_rate_limit_asynchronous_turned_away_hits_total{why=\"elsewhere\"} 7\n",
            "edgerush_rate_limit_wrong_mode_total 9\n",
            "# TYPE edgerush_rate_limit_synchronous_keys gauge\n",
            "# TYPE edgerush_rate_limit_asynchronous_keys_evicted_total counter\n",
        ] {
            assert!(scrape.contains(line), "{line}{scrape}");
        }
    }

    #[test]
    fn a_store_pod_leading_not_ready_with_no_cap_or_table_says_so() {
        let scrape = render_store(Observed {
            leader: true,
            ..Observed::default()
        });
        for line in [
            "edgerush_rate_limit_pod_serving 0\n",
            "edgerush_rate_limit_leader 1\n",
            "edgerush_rate_limit_table_term 0\n",
            "edgerush_rate_limit_table_version 0\n",
        ] {
            assert!(scrape.contains(line), "{line}{scrape}");
        }
        assert!(!scrape.contains("max_key_bytes"), "{scrape}");
    }
}
