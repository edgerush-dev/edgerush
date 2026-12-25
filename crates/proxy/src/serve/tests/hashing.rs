//! Consistent hashing ([03 §6](../../../../docs/03-data-plane.md)): requests of one key sent to
//! one endpoint, and to the next in line for it while its own cannot take them.

use super::persistence::{
    Asked, DRAINING, fields, followed, found, hold, naming, one_each, persisting, pod, pod_at,
};
use super::*;
use crate::hashing::Hashing;
use edgerush_config::ConsistentHash;

/// `up` at `endpoints`, each in turn for a request without a key, by a hash of `x-tenant`.
fn hashing(endpoints: &[SocketAddr]) -> Config {
    hashing_by(ConsistentHash::Header("x-tenant".to_owned()), endpoints)
}

/// [`hashing`], by `source`.
fn hashing_by(source: ConsistentHash, endpoints: &[SocketAddr]) -> Config {
    let mut config = persisting(endpoints);
    let up = config.upstreams.get_mut("up").unwrap();
    up.session_persistence = None;
    up.consistent_hash = Some(source);
    config
}

/// The positions of the endpoints of `upstream` in line for the key `tenant`, its own first,
/// as its snapshot scores them.
fn line_of(proxy: &Proxy, upstream: usize, tenant: &str) -> Vec<usize> {
    let snapshot = proxy.current.load();
    let hashing: &Arc<Hashing> = snapshot.hashing[upstream].as_ref().unwrap();
    let scores: Vec<u64> = hashing
        .scores(crate::hashing::Key::of(tenant.as_bytes()))
        .collect();
    let mut line: Vec<usize> = (0..scores.len()).collect();
    line.sort_by_key(|at| std::cmp::Reverse(scores[*at]));
    line
}

/// A key whose own endpoint of `up` is the one at `at`.
fn key_of(proxy: &Proxy, at: usize) -> String {
    (0..)
        .map(|n| format!("tenant-{n}"))
        .find(|tenant| line_of(proxy, 0, tenant)[0] == at)
        .unwrap()
}

/// The answer to a GET of `target` with `head`, further fields each ended by a line's end.
async fn asks(front: SocketAddr, target: &str, head: &str) -> String {
    let request =
        format!("GET {target} HTTP/1.1\r\nhost: example.test\r\n{head}connection: close\r\n\r\n");
    let answer = h1_answer(front, request.as_bytes()).await;
    assert_eq!(fields(&answer, "x-tenant"), [""; 0], "{answer}");
    answer
}

/// The status of the answer to a request of the key `tenant`.
async fn asks_as(front: SocketAddr, tenant: &str) -> u16 {
    let answer = asks(front, "/", &format!("x-tenant: {tenant}\r\n")).await;
    answer[9..12].parse().unwrap()
}

/// How many requests each of `pods` has been sent.
fn sent(pods: &[(SocketAddr, Asked)]) -> Vec<usize> {
    pods.iter().map(|(_, asked)| asked.borrow().len()).collect()
}

/// How many requests of `upstream` the scrape says went as `outcome`.
fn went(proxy: &Proxy, upstream: &str, outcome: &str) -> u64 {
    let name = format!(
        "edgerush_upstream_consistent_hash_total{{upstream=\"{upstream}\",outcome=\"{outcome}\"}} "
    );
    let scrape = proxy.metrics();
    scrape
        .lines()
        .find_map(|line| line.strip_prefix(&name)?.parse().ok())
        .unwrap_or_else(|| panic!("no {name} in {scrape}"))
}

/// Requests of one key all go to one pod, whatever else is asked meanwhile, and keys are
/// shared between the pods; a request without the key, or with an empty one, is balanced as
/// any other.
#[tokio::test]
async fn requests_of_a_key_go_to_its_own_pod() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let pods = [pod(200, "").await, pod(200, "").await, pod(200, "").await];
            let addresses = pods.each_ref().map(|(address, _)| *address);
            let (front, worker) = serving_config(&hashing(&addresses)).await;
            let proxy = worker.proxy();
            for at in 0..3 {
                let tenant = key_of(proxy, at);
                let before = sent(&pods);
                for _ in 0..4 {
                    assert_eq!(asks_as(front, &tenant).await, 200);
                }
                let mut expected = before;
                expected[at] += 4;
                assert_eq!(sent(&pods), expected);
            }
            let before = sent(&pods);
            for head in ["", "x-tenant: \r\n", "x-other: a\r\n"] {
                asks(front, "/", head).await;
            }
            let each: Vec<usize> = before.iter().map(|before| before + 1).collect();
            assert_eq!(sent(&pods), each, "each in turn");
            assert_eq!(went(proxy, "up", "own"), 12);
            assert_eq!(went(proxy, "up", "no_key"), 3);
        })
        .await;
}

/// The key is read as its pod is sent it: a header its rule sets is the key, and one its rule
/// takes off is none; and one its rule's external service gives is.
#[tokio::test]
async fn a_key_is_read_as_the_pod_is_sent_it() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let pods = [pod(200, "").await, pod(200, "").await];
            let addresses = pods.each_ref().map(|(address, _)| *address);
            for (change, outcome) in [("set: [{ name: x-tenant, value: acme }]", "own"), ("remove: [x-tenant]", "no_key")] {
                let mut config = hashing(&addresses);
                config.routes[0].rules[0].filters.push(
                    serde_saphyr::from_str(&format!("{{ type: request_header_modifier, {change} }}")).unwrap(),
                );
                let (front, worker) = serving_config(&config).await;
                let acme = line_of(worker.proxy(), 0, "acme")[0];
                let another = key_of(worker.proxy(), 1 - acme);
                let before = sent(&pods);
                for _ in 0..4 {
                    assert_eq!(asks_as(front, &another).await, 200);
                }
                assert_eq!(went(worker.proxy(), "up", outcome), 4, "{change}");
                if outcome == "own" {
                    assert_eq!(sent(&pods)[acme], before[acme] + 4, "{change}");
                }
            }

            let (service, _) = external_auth::auth_service(external_auth::answering(
                "HTTP/1.1 200 OK\r\nx-tenant: acme\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            ));
            let mut config = external_auth::asking(
                addresses[0],
                service,
                "http: { allowed_response_headers: [x-tenant] }",
                "",
            );
            let up = config.upstreams.get_mut("up").unwrap();
            *up = hashing(&addresses).upstreams["up"].clone();
            let (front, worker) = serving_config(&config).await;
            // Its upstreams are by name: `authz`, then `up`.
            let acme = line_of(worker.proxy(), 1, "acme")[0];
            let before = sent(&pods)[acme];
            for n in 0..6 {
                assert_eq!(asks_as(front, &format!("forged-{n}")).await, 200);
            }
            assert_eq!(sent(&pods)[acme], before + 6);
        })
        .await;
}

/// A query parameter and the client's address are keys as a header is; a rewrite of the path
/// leaves the query, and the key, as it came.
#[tokio::test]
async fn a_query_parameter_or_the_clients_address_is_a_key() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let pods = [pod(200, "").await, pod(200, "").await, pod(200, "").await];
            let addresses = pods.each_ref().map(|(address, _)| *address);
            let room = ConsistentHash::QueryParameter("room".to_owned());
            let mut config = hashing_by(room, &addresses);
            config.routes[0].rules[0].filters.push(
                serde_saphyr::from_str("{ type: url_rewrite, path: { replace_full: /chat } }")
                    .unwrap(),
            );
            let (front, worker) = serving_config(&config).await;
            for at in 0..3 {
                let room = key_of(worker.proxy(), at);
                let before = sent(&pods)[at];
                for target in [
                    format!("/a?room={room}"),
                    format!("/b?x=1&room={room}&room=z"),
                ] {
                    asks(front, &target, "").await;
                }
                assert_eq!(sent(&pods)[at], before + 2);
                assert!(
                    pods[at]
                        .1
                        .borrow()
                        .last()
                        .unwrap()
                        .starts_with("GET /chat?x=1&room=")
                );
            }
            asks(front, "/a", "").await;
            assert_eq!(went(worker.proxy(), "up", "own"), 6);
            assert_eq!(went(worker.proxy(), "up", "no_key"), 1);

            let before = sent(&pods);
            let (front, worker) =
                serving_config(&hashing_by(ConsistentHash::Client, &addresses)).await;
            for n in 0..6 {
                assert_eq!(asks_as(front, &format!("{n}")).await, 200);
            }
            let after = sent(&pods);
            let grown: Vec<usize> = (0..3)
                .map(|at| after[at] - before[at])
                .filter(|grown| *grown > 0)
                .collect();
            assert_eq!(grown, [6], "one client, one pod");
            assert_eq!(went(worker.proxy(), "up", "own"), 6);
        })
        .await;
}

/// A key's requests go to its pod whatever protocol its client and its pod speak, and a
/// WebSocket's by its handshake.
#[tokio::test]
async fn a_key_is_read_over_every_protocol() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (h1, _) = pod(200, "").await;
            let (h2, _, _) = h2_upstream(UpstreamH2::default()).await;
            for (address, protocol) in
                [(h1, UpstreamProtocol::Http1), (h2, UpstreamProtocol::Http2)]
            {
                // One that is never sent to beside it.
                let (_held, dead) = refusing();
                let room = ConsistentHash::QueryParameter("room".to_owned());
                let mut config = hashing_by(room, &[address, dead]);
                config.upstreams.get_mut("up").unwrap().protocol = protocol;
                let (front, worker) = serving_config(&config).await;
                let target = format!("/?room={}", key_of(worker.proxy(), 0));
                for _ in 0..3 {
                    let answer = asks(front, &target, "").await;
                    assert!(answer.starts_with("HTTP/1.1 200"), "{protocol:?}: {answer}");
                    let mut client = h2_library_client(front, &::h2::client::Builder::new()).await;
                    let request = Request::get(format!("http://example.test{target}"))
                        .body(())
                        .unwrap();
                    let (answer, _) = client.send_request(request, true).unwrap();
                    assert_eq!(within(answer).await.unwrap().status(), 200, "{protocol:?}");
                }
                assert_eq!(went(worker.proxy(), "up", "own"), 6, "{protocol:?}");

                secured(
                    &mut config,
                    vec![crate::tls::testing::certificate(&["a.test"])],
                    None,
                );
                config.listeners.get_mut("web").unwrap().http3 = Some(edgerush_config::Http3 {
                    alt_svc_max_age: 60,
                    force_retry: false,
                });
                let (front, proxy) = serving_h3(&config).await;
                let mut client =
                    crate::downstream::h3::testing::Client::connect(front, "a.test").await;
                for _ in 0..3 {
                    let answer = client.get("a.test", &target).await;
                    assert!(
                        answer.heads[0]
                            .iter()
                            .any(|(name, value)| name == ":status" && value == "200")
                    );
                }
                assert_eq!(went(&proxy, "up", "own"), 3, "{protocol:?}");
            }

            let (_held, dead) = refusing();
            let echoing = echoing_websocket_backend().await;
            let room = ConsistentHash::QueryParameter("room".to_owned());
            let (front, worker) = serving_config(&hashing_by(room, &[dead, echoing])).await;
            let request = format!(
                "GET /?room={} HTTP/1.1\r\nhost: example.test\r\nupgrade: websocket\r\n\
                 connection: upgrade\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 sec-websocket-version: 13\r\n\r\n",
                key_of(worker.proxy(), 1)
            );
            for _ in 0..3 {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut client = TcpStream::connect(front).await.unwrap();
                client.write_all(request.as_bytes()).await.unwrap();
                let mut head = [0; 12];
                within(client.read_exact(&mut head)).await.unwrap();
                assert_eq!(&head, b"HTTP/1.1 101");
            }
        })
        .await;
}

/// While a key's pod is full its requests go to the next in line for the key, always the same
/// one, and back once it has room; every pod full, they are refused as any request is. So too
/// where a rate limit has a request look before it takes its slot.
#[tokio::test]
async fn a_key_whose_pod_is_full_goes_to_the_next_in_line() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            for limited in [false, true] {
                let pods = [pod(200, "").await, pod(200, "").await, pod(200, "").await];
                let addresses = pods.each_ref().map(|(address, _)| *address);
                let mut config = one_each(hashing(&addresses), false);
                if limited {
                    under(&mut config, "{ name: all, key: client, model: { bucket: { rate: 100/h, burst: 100 } } }");
                    config.rate_limiting = Some(edgerush_config::RateLimiting {
                        mode: edgerush_config::RateLimitMode::Local,
                        max_key_bytes: None,
                        synchronous: None,
                        experimental_header_keys: None,
                        service: None,
                    });
                }
                let (front, worker) = serving_config(&config).await;
                let proxy = worker.proxy();
                proxy.start_rate_limits(|| {}).unwrap();
                let line = line_of(proxy, 0, "acme");

                let slot = hold(proxy, line[0]);
                for _ in 0..4 {
                    assert_eq!(asks_as(front, "acme").await, 200, "limited {limited}");
                }
                assert_eq!(pods[line[1]].1.borrow().len(), 4, "limited {limited}");
                assert_eq!(went(proxy, "up", "full"), 4);
                let passed = "edgerush_upstream_protection_passed_over_total{upstream=\"up\"} 4";
                assert!(proxy.metrics().contains(passed), "{}", proxy.metrics());

                let next = hold(proxy, line[1]);
                assert_eq!(asks_as(front, "acme").await, 200);
                assert_eq!(pods[line[2]].1.borrow().len(), 1);
                let last = hold(proxy, line[2]);
                assert_eq!(asks_as(front, "acme").await, 503);

                drop((slot, next, last));
                assert_eq!(asks_as(front, "acme").await, 200);
                assert_eq!(pods[line[0]].1.borrow().len(), 1, "back to its own");
            }
        })
        .await;
}

/// A request that waits in its backend's queue is called to its key's own pod when that has
/// room; and after a reload, by the pods and the key's source there are then.
#[tokio::test]
async fn a_request_that_waited_goes_to_its_keys_pod_if_it_can() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let pods = [pod(200, "").await, pod(200, "").await];
            let addresses = pods.each_ref().map(|(address, _)| *address);
            let config = one_each(hashing(&addresses), true);
            let (front, worker) = serving_config(&config).await;
            let proxy = Arc::clone(worker.proxy());
            let waiting = || {
                let snapshot = proxy.current.load();
                snapshot.protected[0].as_ref().unwrap().line.waiting()
            };
            let asking = || tokio::task::spawn_local(async move { asks_as(front, "acme").await });
            let own = line_of(&proxy, 0, "acme")[0];
            for n in 1..=4 {
                let slots = [hold(&proxy, 0), hold(&proxy, 1)];
                let asked = asking();
                until(|| waiting() == 1).await;
                drop(slots);
                assert_eq!(asked.await.unwrap(), 200);
                assert_eq!(pods[own].1.borrow().len(), n, "to its own");
            }

            // The reload lists them the other way about: the key's pod is where the other was.
            let slots = [hold(&proxy, 0), hold(&proxy, 1)];
            let asked = asking();
            until(|| waiting() == 1).await;
            let reloaded = one_each(hashing(&[addresses[1], addresses[0]]), true);
            proxy.reload(compile(&reloaded).unwrap()).unwrap();
            assert_eq!(line_of(&proxy, 0, "acme")[0], 1 - own);
            drop(slots);
            assert_eq!(asked.await.unwrap(), 200);
            assert_eq!(pods[own].1.borrow().len(), 5, "found where it is now");

            // One that reads its key from something else balances it.
            let slots = [hold(&proxy, 0), hold(&proxy, 1)];
            let asked = asking();
            until(|| waiting() == 1).await;
            let reloaded = one_each(hashing_by(ConsistentHash::Client, &addresses), true);
            proxy.reload(compile(&reloaded).unwrap()).unwrap();
            drop(slots);
            assert_eq!(asked.await.unwrap(), 200);
        })
        .await;
}

/// A key whose pod cannot be connected to has its request answered 502, and its next go to
/// the next in line, the pod set aside; under a rule's retry it goes there at once, and a
/// retry of an answer goes there too, the pod that gave it kept away from.
#[tokio::test]
async fn a_key_whose_pod_fails_goes_to_the_next_in_line() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let live = [pod(200, "").await, pod(200, "").await];
            let (_held, dead) = refusing();
            let addresses = [live[0].0, live[1].0, dead];
            let (front, worker) = serving_config(&hashing(&addresses)).await;
            let tenant = key_of(worker.proxy(), 2);
            let next = line_of(worker.proxy(), 0, &tenant)[1];
            assert_eq!(asks_as(front, &tenant).await, 502);
            for _ in 0..4 {
                assert_eq!(asks_as(front, &tenant).await, 200);
            }
            assert_eq!(live[next].1.borrow().len(), 4);
            assert_eq!(went(worker.proxy(), "up", "own"), 1);
            assert_eq!(went(worker.proxy(), "up", "not_serving"), 4);

            let (_held, dead) = refusing();
            let failing = pod(503, "").await;
            for (away, statuses) in [(dead, &[][..]), (failing.0, &[503][..])] {
                let mut config = hashing(&[live[0].0, live[1].0, away]);
                config.routes[0].rules[0].forward.as_mut().unwrap().retry =
                    Some(retrying(1, statuses, &[], 1));
                let (front, worker) = serving_config(&config).await;
                let tenant = key_of(worker.proxy(), 2);
                let next = line_of(worker.proxy(), 0, &tenant)[1];
                let before = sent(&live);
                assert_eq!(asks_as(front, &tenant).await, 200);
                assert_eq!(sent(&live)[next], before[next] + 1);
            }
        })
        .await;
}

/// With most of an upstream unreachable, when health is ignored, a key is still not sent to a
/// pod nothing connects to: it would be failed for as long as the outage lasted.
#[tokio::test]
async fn a_key_is_not_sent_to_an_unreachable_pod_when_most_are() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let dead = [refusing(), refusing(), refusing()];
            let live = pod(200, "").await;
            let addresses = [dead[0].1, dead[1].1, dead[2].1, live.0];
            let (front, worker) = serving_config(&hashing(&addresses)).await;
            for at in 0..3 {
                worker.proxy().current.load().destinations.of(0)[at]
                    .set_aside(crate::upstream::destination::Aside::Connect);
            }
            for at in 0..4 {
                let tenant = key_of(worker.proxy(), at);
                assert_eq!(asks_as(front, &tenant).await, 200);
            }
            assert_eq!(live.1.borrow().len(), 4);
        })
        .await;
}

/// Beside session persistence a client's cookie comes first, and its key chooses the pod it
/// is pinned to while it has none (GEP-1619).
#[tokio::test]
async fn a_clients_cookie_comes_before_its_key() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let pods = [pod(200, "").await, pod(200, "").await];
            let addresses = pods.each_ref().map(|(address, _)| *address);
            let mut config = hashing(&addresses);
            config.upstreams.get_mut("up").unwrap().session_persistence = persisting(&addresses)
                .upstreams["up"]
                .session_persistence
                .clone();
            let (front, worker) = serving_config(&config).await;
            for at in 0..2 {
                let tenant = key_of(worker.proxy(), at);
                let key = format!("x-tenant: {tenant}\r\n");
                let answer = asks(front, "/", &key).await;
                let given = fields(&answer, "set-cookie")[0].to_owned();
                assert!(given.starts_with(&naming(addresses[at])), "{answer}");

                let other = naming(addresses[1 - at]);
                let before = sent(&pods)[1 - at];
                let answer = asks(front, "/", &format!("{key}cookie: {other}\r\n")).await;
                assert!(fields(&answer, "set-cookie").is_empty(), "{answer}");
                assert_eq!(sent(&pods)[1 - at], before + 1);
            }
            assert_eq!(went(worker.proxy(), "up", "own"), 2);
            assert_eq!(went(worker.proxy(), "up", "pinned"), 2);
        })
        .await;
}

/// A copy goes to its key's pod of its own upstream, by the key as it stood at its mirror's
/// place, and is counted there; the upstream its client is answered from, of no hash, shows
/// none.
#[tokio::test]
async fn a_mirrors_copy_goes_by_its_own_key() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            for before_change in [true, false] {
                let (primary, _) = pod(200, "").await;
                let copies = [pod(200, "").await, pod(200, "").await];
                let mut config = hashing(&copies.each_ref().map(|(address, _)| *address));
                let copied = config.upstreams["up"].clone();
                config.upstreams.insert("copies".to_owned(), copied);
                let up = config.upstreams.get_mut("up").unwrap();
                up.endpoints = edgerush_config::Endpoints::Listed(vec![primary]);
                up.consistent_hash = None;
                let mut filters = [
                    "{ type: request_mirror, upstream: copies, fraction: { numerator: 1, denominator: 1 } }",
                    "{ type: request_header_modifier, set: [{ name: x-tenant, value: changed }] }",
                ];
                if !before_change {
                    filters.reverse();
                }
                config.routes[0].rules[0].filters = filters
                    .iter()
                    .map(|filter| serde_saphyr::from_str(filter).unwrap())
                    .collect();
                let (front, worker) = serving_config(&config).await;
                // By name: `copies`, then `up`.
                let changed = line_of(worker.proxy(), 0, "changed")[0];
                let tenant = key_of(worker.proxy(), 1 - changed);
                for _ in 0..4 {
                    assert_eq!(asks_as(front, &tenant).await, 200);
                }
                until(|| sent(&copies).iter().sum::<usize>() == 4).await;
                let at = if before_change { 1 - changed } else { changed };
                assert_eq!(copies[at].1.borrow().len(), 4, "before {before_change}");
                assert_eq!(went(worker.proxy(), "copies", "own"), 4);
                let scrape = worker.proxy().metrics();
                assert!(!scrape.contains("consistent_hash_total{upstream=\"up\""), "{scrape}");
            }
        })
        .await;
}

/// A pod is known by its UID: its keys follow it to another address, and one that drains is
/// sent none, though its Service's others are.
#[tokio::test]
async fn a_pods_keys_are_its_uids_and_go_as_it_drains() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let pods = [
                pod_at([127, 0, 0, 1], 200, "").await,
                pod_at([127, 0, 0, 2], 200, "").await,
            ];
            let [first, second] = pods.each_ref().map(|(address, _)| *address);
            let (front, worker) = serving_config(&followed(hashing(&[]))).await;
            let proxy = worker.proxy();
            let own = |tenant: &str| {
                let at = line_of(proxy, 0, tenant)[0];
                proxy.current.load().destinations.of(0)[at].address()
            };
            found(proxy, &[(first, "a", ""), (second, "b", "")]);
            let tenant = (0..)
                .map(|n| format!("tenant-{n}"))
                .find(|tenant| own(tenant) == first)
                .unwrap();
            assert_eq!(asks_as(front, &tenant).await, 200);
            assert_eq!(sent(&pods), [1, 0]);

            found(proxy, &[(second, "a", ""), (first, "b", "")]);
            assert_eq!(asks_as(front, &tenant).await, 200);
            assert_eq!(sent(&pods), [1, 1], "its pod, at another address");

            found(proxy, &[(second, "a", DRAINING), (first, "b", "")]);
            assert_eq!(asks_as(front, &tenant).await, 200);
            assert_eq!(sent(&pods), [2, 1], "sent to a pod that drains");
            assert_eq!(went(proxy, "up", "own"), 3);
        })
        .await;
}
