use super::*;
use crate::handshakes::Why;
use crate::stalls::{self, Stalls};
use boring::ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode, SslVersion};
use boring::x509::X509;
use boring::x509::store::X509StoreBuilder;
use edgerush_certificates::Identity;
use edgerush_certificates::testing::Authority;
use edgerush_config::{Certificate, Config};
use edgerush_control_stream::{
    CONFIG_VERSION, MAX_FROM_DATA_PLANE, Malformed, Offer, Refusal, Report, Staging, Versions, wire,
};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

/// A config told apart by its port, with a certificate, a set of API keys and a set of
/// users, each of the port too.
fn config(port: u16) -> Config {
    let mut config: Config = serde_saphyr::from_str(&format!(
        "listeners:
  http:
    address: \"[::]:{port}\"
    protocol: http
    proxy_protocol: off
    forwarding: {{ trusted_proxies: [], trusted_only_headers: [Forwarded] }}
    request_id: generate
routes: []
upstreams: {{}}
"
    ))
    .unwrap();
    config.certificates = [(
        "shop/secure".to_owned(),
        Certificate {
            chain: format!("chain {port}"),
            key: format!("key {port}"),
        },
    )]
    .into();
    config.api_keys = [(
        "shop".to_owned(),
        format!(
            "acme:{port:064x}
"
        ),
    )]
    .into();
    config.users = [(
        "staff".to_owned(),
        format!(
            "ann:hash {port}
"
        ),
    )]
    .into();
    config
}

fn credentials(authority: &Authority, names: &[&str]) -> Credentials {
    Credentials {
        certificate: authority.issue(names),
        authorities: authority.pem(),
    }
}

/// A control plane serving on a port of its own, and what it hears.
struct Plane {
    address: String,
    heard: mpsc::UnboundedReceiver<Heard>,
    offers: watch::Sender<Served>,
    /// The gateway's addresses: none known until they are, known to be none at the start.
    gateway: watch::Sender<Option<Arc<[IpAddr]>>>,
    tls: watch::Sender<Arc<SslAcceptor>>,
    /// The streams it refused as their connection held its one.
    streams: Arc<streams::Refused>,
    /// What its listener counts, the connections it holds and their most among it.
    counts: ListenerCounts,
    stop: Option<oneshot::Sender<()>>,
    served: JoinHandle<Result<Option<stopping::Left>, ServeError>>,
}

impl Plane {
    /// One serving any data plane its authorities vouch for, offering `offer`.
    async fn start(credentials: &Credentials, offer: Option<Offer>) -> Self {
        Self::serving(credentials, Served::Anyone(offer.map(Arc::new)))
    }

    /// One serving as `served` says.
    fn serving(credentials: &Credentials, served: Served) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        Self::serving_on(listener, credentials, served)
    }

    /// One serving any data plane on `listener`, which may have served another before.
    fn start_on(
        listener: std::net::TcpListener,
        credentials: &Credentials,
        offer: Option<Offer>,
    ) -> Self {
        Self::serving_on(listener, credentials, Served::Anyone(offer.map(Arc::new)))
    }

    fn serving_on(
        listener: std::net::TcpListener,
        credentials: &Credentials,
        served: Served,
    ) -> Self {
        Self::watched_on(
            listener,
            credentials,
            served,
            Stalls::new(stalls::WITHIN, |_| {}),
        )
    }

    /// One serving any data plane, offering nothing, its connections' writes watched as
    /// `stalls` has it.
    fn stalling(credentials: &Credentials, stalls: Arc<Stalls>) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        Self::watched_on(listener, credentials, Served::Anyone(None), stalls)
    }

    fn watched_on(
        listener: std::net::TcpListener,
        credentials: &Credentials,
        served: Served,
        stalls: Arc<Stalls>,
    ) -> Self {
        Self::counted_on(
            listener,
            credentials,
            served,
            stalls,
            ListenerCounts::default(),
        )
    }

    /// One serving any data plane, offering nothing, its listener counting in `counts`.
    fn counting(credentials: &Credentials, counts: ListenerCounts) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stalls = Stalls::new(stalls::WITHIN, |_| {});
        Self::counted_on(listener, credentials, Served::Anyone(None), stalls, counts)
    }

    fn counted_on(
        listener: std::net::TcpListener,
        credentials: &Credentials,
        served: Served,
        stalls: Arc<Stalls>,
        counts: ListenerCounts,
    ) -> Self {
        listener.set_nonblocking(true).unwrap();
        let listener = TcpListener::from_std(listener).unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let (tls, accepting) = watch::channel(Arc::new(acceptor(credentials).unwrap()));
        let (offers, offered) = watch::channel(served);
        let (gateway, addresses) = watch::channel::<Option<Arc<[IpAddr]>>>(Some(Arc::from([])));
        // What it hears is taken as it comes, as its caller takes it, and kept for the test.
        let (said, heard) = mpsc::unbounded_channel();
        let (hearing, mut taking) = mpsc::channel(HEARD);
        tokio::spawn(async move {
            while let Some((_peer, heard)) = taking.recv().await {
                let _ = said.send(heard);
            }
        });
        let (stop, stopped) = oneshot::channel::<()>();
        let streams = Arc::clone(&counts.streams);
        let served = tokio::spawn(serve(
            listener,
            accepting,
            counts.clone(),
            stalls,
            offered,
            addresses,
            hearing,
            async move {
                let _ = stopped.await;
            },
        ));
        Self {
            address,
            heard,
            offers,
            gateway,
            tls,
            streams,
            counts,
            stop: Some(stop),
            served,
        }
    }

    /// The next thing heard, within a few seconds.
    async fn next(&mut self) -> Heard {
        tokio::time::timeout(Duration::from_secs(5), self.heard.recv())
            .await
            .expect("nothing heard")
            .expect("the server is gone")
    }

    /// Offers `offer` to any data plane, in place of what it offered.
    fn offer(&self, offer: Offer) {
        self.offers
            .send_modify(|served| served.offered(None, Arc::new(offer)));
    }

    /// Tells it to stop.
    fn signal(&mut self) {
        let _ = self.stop.take().unwrap().send(());
    }

    /// Waits for it to have stopped, every connection ended, none given up on.
    async fn join(self) {
        assert_eq!(self.left(Duration::from_secs(5)).await, None);
    }

    /// Waits for it to have stopped, `within` at most: the connections it did not wait
    /// for, if any.
    async fn left(self, within: Duration) -> Option<stopping::Left> {
        tokio::time::timeout(within, self.served)
            .await
            .expect("the server did not stop")
            .unwrap()
            .unwrap()
    }
}

/// A data plane following the control plane at `address`, each config it runs sent on,
/// failing those `fail` says.
fn follower(
    address: &str,
    name: &str,
    tls: SslConnector,
    fail: impl Fn(&Config) -> bool + Send + Sync + 'static,
) -> (mpsc::UnboundedReceiver<Config>, JoinHandle<Ended>) {
    let (ran, running) = mpsc::unbounded_channel();
    let (address, name) = (address.to_owned(), name.to_owned());
    let following = tokio::spawn(async move {
        let mut staging = Staging::new();
        follow(
            &address,
            &name,
            &tls,
            &mut staging,
            |config| {
                let ran = if fail(&config) {
                    Err("the port is taken".to_owned())
                } else {
                    let _ = ran.send(*config);
                    Ok(())
                };
                std::future::ready(ran)
            },
            |_| {},
            None,
        )
        .await
    });
    (running, following)
}

/// How the stream `following` follows ended, within a few seconds; `what` says which
/// stream it was, if one did not.
async fn ended(following: JoinHandle<Ended>, what: &str) -> Ended {
    tokio::time::timeout(Duration::from_secs(5), following)
        .await
        .unwrap_or_else(|_| panic!("{what}: the stream did not end"))
        .unwrap()
}

async fn ran(running: &mut mpsc::UnboundedReceiver<Config>) -> Config {
    tokio::time::timeout(Duration::from_secs(5), running.recv())
        .await
        .expect("nothing ran")
        .unwrap()
}

/// A data plane's TLS as the test makes it: `certificate` presented, if any, `authorities`
/// trusted, TLS `most` at most.
fn own_connector(
    certificate: Option<&Certificate>,
    authorities: &str,
    most: SslVersion,
) -> SslConnector {
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    builder.set_max_proto_version(Some(most)).unwrap();
    if let Some(certificate) = certificate {
        let identity = Identity::read(certificate).unwrap();
        builder.set_certificate(&identity.leaf).unwrap();
        builder.set_private_key(&identity.key).unwrap();
    }
    let mut trusted = X509StoreBuilder::new().unwrap();
    for authority in X509::stack_from_pem(authorities.as_bytes()).unwrap() {
        trusted.add_cert(authority).unwrap();
    }
    builder.set_verify_cert_store(trusted.build()).unwrap();
    builder.set_verify(SslVerifyMode::PEER);
    builder.set_alpn_protos(b"\x02h2").unwrap();
    builder.build()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_data_plane_runs_each_offer_and_says_so() {
    let authority = Authority::new("stream");
    let mut versions = Versions::new(7);
    let first = Offer::new(&config(80), None, &mut versions).unwrap();
    let mut plane = Plane::start(
        &credentials(&authority, &["control.test"]),
        Some(first.clone()),
    )
    .await;
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    let (mut running, following) = follower(&plane.address, "control.test", tls, |config| {
        config
            .listeners
            .values()
            .any(|listener| listener.address.port() == 82)
    });
    let opened = Heard::Opened {
        held: Default::default(),
        version: CONFIG_VERSION,
        written: CONFIG_VERSION,
    };
    assert_eq!(plane.next().await, opened);
    assert_eq!(ran(&mut running).await, config(80));
    let Heard::Reported(report) = plane.next().await else {
        panic!("no report")
    };
    assert_eq!(report.running.config.as_deref(), Some(first.version()));
    // Each later offer.
    let second = Offer::new(&config(81), Some(&first), &mut versions).unwrap();
    plane.offer(second.clone());
    assert_eq!(ran(&mut running).await, config(81));
    let Heard::Reported(report) = plane.next().await else {
        panic!("no report")
    };
    assert_eq!(report.running.config.as_deref(), Some(second.version()));
    // One that fails to run is said to have.
    let third = Offer::new(&config(82), Some(&second), &mut versions).unwrap();
    plane.offer(third.clone());
    let Heard::Reported(report) = plane.next().await else {
        panic!("no report")
    };
    assert_eq!(report.running.config.as_deref(), Some(second.version()));
    let refused = report.refused.unwrap();
    assert_eq!(refused.config, third.version());
    assert_eq!(refused.why, "the port is taken");
    // Stopping ends the stream, and says so to the data plane.
    plane.signal();
    let stopping = "the control plane is stopping".to_owned();
    assert_eq!(
        ended(following, "the stream stopped").await,
        Ended::Ended(stopping.clone())
    );
    assert_eq!(plane.next().await, Heard::Closed(Some(stopping)));
    plane.join().await;
}

/// Each refused in its handshake, by why: a control plane apiece, as one would tell the
/// second of a why only a minute after the first.
#[tokio::test(flavor = "multi_thread")]
async fn a_data_plane_the_authorities_do_not_vouch_for_is_refused() {
    let authority = Authority::new("stream");
    let other = Authority::new("other");
    let offer = Offer::new(&config(80), None, &mut Versions::new(7)).unwrap();
    let another_authoritys = Credentials {
        certificate: other.issue(&["data-plane"]),
        authorities: authority.pem(),
    };
    let without = own_connector(None, &authority.pem(), SslVersion::TLS1_3);
    let tls_1_2 = own_connector(
        Some(&authority.issue(&["data-plane"])),
        &authority.pem(),
        SslVersion::TLS1_2,
    );
    for (what, tls, why) in [
        (
            "another authority's",
            connector(&another_authoritys).unwrap(),
            Why::Certificate,
        ),
        ("none", without, Why::Certificate),
        ("TLS 1.2", tls_1_2, Why::Tls),
    ] {
        let credentials = credentials(&authority, &["control.test"]);
        let mut plane = Plane::start(&credentials, Some(offer.clone())).await;
        let (_, following) = follower(&plane.address, "control.test", tls, |_| false);
        assert!(
            matches!(ended(following, what).await, Ended::Unreachable(_)),
            "{what}"
        );
        let heard = plane.next().await;
        assert!(
            matches!(&heard, Heard::Refused(refused) if refused.refusal.why == why),
            "{what}: {heard:?}"
        );
        plane.signal();
        plane.join().await;
    }
}

/// The stream's own credentials of `authority`, a ControlPlane's, for `names`: what it
/// issues, and what its workloads trust.
fn signed(authority: &edgerush_certificates::authority::Authority, names: &[&str]) -> Credentials {
    let issued = authority
        .issue(
            &edgerush_certificates::authority::Leaf {
                common_name: names[0].to_owned(),
                dns: names.iter().map(|name| (*name).to_owned()).collect(),
                spiffe_id: format!("spiffe://edge.cluster.local/ns/edge/sa/{}", names[0]),
            },
            now(),
        )
        .unwrap();
    Credentials {
        certificate: Certificate {
            chain: issued.certificate,
            key: issued.key,
        },
        authorities: issued.bundle,
    }
}

/// Now, a few seconds on: the test's own certificates are valid from the second they are
/// made, which may come after the clock was read.
fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
        + 5
}

/// Two ControlPlanes' authorities that a platform's one root signs: each end of a stream
/// trusts its own ControlPlane's authority alone, an intermediate it anchors at, and what
/// the other's issues is refused though it leads to the same root (05 §2).
#[tokio::test(flavor = "multi_thread")]
async fn a_provided_authority_is_trusted_alone_and_not_its_siblings() {
    use edgerush_certificates::authority::{Authority as Issuing, Kind, Written};
    let root = Authority::new("platform root");
    let provided = |name: &str| {
        let intermediate = root.issue_authority(name);
        Issuing::read(
            &Written {
                certificate: intermediate.chain,
                key: intermediate.key,
                bundle: root.pem(),
            },
            Kind::Provided,
            now(),
        )
        .unwrap()
    };
    let (ours, theirs) = (provided("edge"), provided("shop"));
    let offer = Offer::new(&config(80), None, &mut Versions::new(7)).unwrap();
    let mut plane = Plane::start(&signed(&ours, &["control.test"]), Some(offer)).await;
    // Of its own authority: served.
    let tls = connector(&signed(&ours, &["data-plane"])).unwrap();
    let (mut running, _following) = follower(&plane.address, "control.test", tls, |_| false);
    ran(&mut running).await;
    // Of the other ControlPlane's, of the same root: refused.
    let tls = connector(&signed(&theirs, &["data-plane"])).unwrap();
    let (_, following) = follower(&plane.address, "control.test", tls, |_| false);
    assert!(matches!(
        ended(following, "the other ControlPlane's").await,
        Ended::Unreachable(_)
    ));
    plane.signal();
    plane.join().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_control_plane_the_authorities_do_not_vouch_for_or_of_another_name_is_refused() {
    let authority = Authority::new("stream");
    let other = Authority::new("other");
    let offer = Offer::new(&config(80), None, &mut Versions::new(7)).unwrap();
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    // Another authority's certificate, though the data plane's own is trusted.
    let another_authoritys = Credentials {
        certificate: other.issue(&["control.test"]),
        authorities: authority.pem(),
    };
    for (what, credentials) in [
        ("another authority's", another_authoritys),
        ("another name", credentials(&authority, &["elsewhere.test"])),
    ] {
        let mut plane = Plane::start(&credentials, Some(offer.clone())).await;
        let (_, following) = follower(&plane.address, "control.test", tls.clone(), |_| false);
        let Ended::Unreachable(why) = ended(following, what).await else {
            panic!("{what}: not refused")
        };
        assert!(why.contains("CERTIFICATE_VERIFY_FAILED"), "{what}: {why}");
        // The control plane hears the data plane give up, in its own words.
        assert!(matches!(plane.next().await, Heard::Refused(_)), "{what}");
        plane.signal();
        plane.join().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn certificates_replaced_serve_the_next_connection() {
    let authority = Authority::new("stream");
    let offer = Offer::new(&config(80), None, &mut Versions::new(7)).unwrap();
    let mut plane = Plane::start(&credentials(&authority, &["control.test"]), Some(offer)).await;
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    let (mut running, first) = follower(&plane.address, "control.test", tls.clone(), |_| false);
    assert_eq!(ran(&mut running).await, config(80));
    assert!(matches!(plane.next().await, Heard::Opened { .. }));
    assert!(matches!(plane.next().await, Heard::Reported(_)));
    plane.tls.send_replace(Arc::new(
        acceptor(&credentials(&authority, &["renamed.test"])).unwrap(),
    ));
    let (_, refused) = follower(&plane.address, "control.test", tls.clone(), |_| false);
    assert!(matches!(
        ended(refused, "the old name").await,
        Ended::Unreachable(_)
    ));
    let (mut running, second) = follower(&plane.address, "renamed.test", tls, |_| false);
    assert_eq!(ran(&mut running).await, config(80));
    // The stream opened before goes on.
    assert!(!first.is_finished());
    plane.signal();
    ended(first, "the first").await;
    ended(second, "the second").await;
    plane.join().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_data_plane_that_dials_again_is_sent_only_what_it_lacks() {
    let authority = Authority::new("stream");
    let offer = Offer::new(&config(80), None, &mut Versions::new(7)).unwrap();
    let mut plane = Plane::start(
        &credentials(&authority, &["control.test"]),
        Some(offer.clone()),
    )
    .await;
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    let address = plane.address.clone();
    let mut staging = Staging::new();
    let runs = std::cell::Cell::new(0);
    let run = |_| {
        runs.set(runs.get() + 1);
        std::future::ready(Ok(()))
    };
    // What the control plane hears next, the stream followed meanwhile.
    async fn hear(plane: &mut Plane, following: Pin<&mut impl Future<Output = Ended>>) -> Heard {
        tokio::select! {
            ended = following => panic!("{ended}"),
            heard = plane.next() => heard,
        }
    }
    {
        // Followed until the config runs and is reported, then dropped, as a connection
        // lost.
        let following = follow(
            &address,
            "control.test",
            &tls,
            &mut staging,
            run,
            |_| {},
            None,
        );
        tokio::pin!(following);
        let heard = hear(&mut plane, following.as_mut()).await;
        assert!(matches!(heard, Heard::Opened { .. }), "{heard:?}");
        let heard = hear(&mut plane, following.as_mut()).await;
        assert!(matches!(heard, Heard::Reported(_)), "{heard:?}");
    }
    assert!(matches!(plane.next().await, Heard::Closed(_)));
    {
        let following = follow(
            &address,
            "control.test",
            &tls,
            &mut staging,
            run,
            |_| {},
            None,
        );
        tokio::pin!(following);
        let heard = hear(&mut plane, following.as_mut()).await;
        let Heard::Opened { held, .. } = heard else {
            panic!("{heard:?}")
        };
        assert_eq!(held.config.as_deref(), Some(offer.version()));
        plane.signal();
        let stopping = "the control plane is stopping".to_owned();
        let ended = tokio::time::timeout(Duration::from_secs(5), following)
            .await
            .expect("the stream did not end");
        assert_eq!(ended, Ended::Ended(stopping));
    }
    // Nothing was sent again, and nothing ran again.
    assert_eq!(runs.get(), 1);
    plane.join().await;
}

/// What the data plane says it serves of its listeners goes with the report of the config
/// it runs, is reported on its own whenever it changes, and is reported again as a stream
/// opens anew, for a control plane that has just started.
#[tokio::test(flavor = "multi_thread")]
async fn what_the_data_plane_serves_of_its_listeners_is_reported_as_it_changes() {
    use edgerush_control_stream::{Listening, Unserved};
    let authority = Authority::new("stream");
    let offer = Offer::new(&config(80), None, &mut Versions::new(7)).unwrap();
    let mut plane = Plane::start(
        &credentials(&authority, &["control.test"]),
        Some(offer.clone()),
    )
    .await;
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    let address = plane.address.clone();
    let mut staging = Staging::new();
    let unserved = Listening {
        unserved: vec![Unserved {
            listener: "api".to_owned(),
            why: "its port is taken".to_owned(),
        }],
        draining: Vec::new(),
    };
    let (saying, mut watched) = tokio::sync::watch::channel(Listening::default());
    // Said as the config runs, so that its report says it.
    let said = saying.clone();
    let with = unserved.clone();
    let run = move |_| {
        said.send_replace(with.clone());
        std::future::ready(Ok(()))
    };
    async fn hear(plane: &mut Plane, following: Pin<&mut impl Future<Output = Ended>>) -> Heard {
        tokio::select! {
            ended = following => panic!("{ended}"),
            heard = plane.next() => heard,
        }
    }
    let reported = |heard: Heard| match heard {
        Heard::Reported(report) => report,
        other => panic!("{other:?}"),
    };
    {
        let following = follow(
            &address,
            "control.test",
            &tls,
            &mut staging,
            run,
            |_| {},
            Some(&mut watched),
        );
        tokio::pin!(following);
        let heard = hear(&mut plane, following.as_mut()).await;
        assert!(matches!(heard, Heard::Opened { .. }), "{heard:?}");
        let report = reported(hear(&mut plane, following.as_mut()).await);
        assert_eq!(report.running.config.as_deref(), Some(offer.version()));
        assert_eq!(report.listening, unserved, "the run's report");

        let draining = Listening {
            unserved: Vec::new(),
            draining: vec!["admin".to_owned()],
        };
        saying.send_replace(draining.clone());
        let report = reported(hear(&mut plane, following.as_mut()).await);
        assert_eq!(report.listening, draining, "a report of its own");
        assert_eq!(report.running.config.as_deref(), Some(offer.version()));
    }
    assert!(matches!(plane.next().await, Heard::Closed(_)));
    {
        let following = follow(
            &address,
            "control.test",
            &tls,
            &mut staging,
            |_| std::future::ready(Ok(())),
            |_| {},
            Some(&mut watched),
        );
        tokio::pin!(following);
        assert!(matches!(
            hear(&mut plane, following.as_mut()).await,
            Heard::Opened { .. }
        ));
        let report = reported(hear(&mut plane, following.as_mut()).await);
        assert_eq!(
            report.listening.draining,
            ["admin"],
            "said again as it opened"
        );
    }
    plane.signal();
    plane.join().await;
}

/// Sends bytes as they are, each a message, and reads what the control plane sends.
struct Raw;

impl Codec for Raw {
    type Encode = Vec<u8>;
    type Decode = wire::ToDataPlane;
    type Encoder = Self;
    type Decoder = Prost<(), wire::ToDataPlane>;

    fn encoder(&mut self) -> Self {
        Self
    }

    fn decoder(&mut self) -> Self::Decoder {
        Prost::default()
    }
}

impl Encoder for Raw {
    type Item = Vec<u8>;
    type Error = Status;

    fn encode(&mut self, item: Vec<u8>, dst: &mut EncodeBuf<'_>) -> Result<(), Status> {
        bytes::BufMut::put_slice(dst, &item);
        Ok(())
    }
}

/// A stream to `plane` that opens with `first`, as no data plane of this build's would: how
/// the control plane refuses it.
async fn refused(plane: &Plane, tls: &SslConnector, first: wire::FromDataPlane) -> tonic::Status {
    ended_on(plane, tls, vec![prost::Message::encode_to_vec(&first)]).await
}

/// A stream to `plane` on which `said` is sent, each a message's bytes as they are: the
/// status the control plane ends it with.
async fn ended_on(plane: &Plane, tls: &SslConnector, said: Vec<Vec<u8>>) -> tonic::Status {
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{}", plane.address))
        .unwrap()
        .connect_with_connector(client::Dialler::new(&plane.address, "control.test", tls))
        .await
        .unwrap();
    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready().await.unwrap();
    let (up, sending) = mpsc::channel(said.len());
    for message in said {
        up.send(message).await.unwrap();
    }
    let response = grpc
        .streaming(
            tonic::Request::new(Received(sending)),
            http::uri::PathAndQuery::from_static(SUBSCRIBE),
            Raw,
        )
        .await;
    // Refused as the stream opens, or after what it was sent first.
    let refused = async {
        match response {
            Err(status) => status,
            Ok(response) => {
                let mut down = response.into_inner();
                loop {
                    match down.message().await {
                        Ok(Some(_)) => {}
                        Ok(None) => panic!("ended as if all were well"),
                        Err(status) => break status,
                    }
                }
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), refused)
        .await
        .expect("not refused")
}

/// A connection holds one stream (#858): a second on it is refused with a status, counted
/// and told, the first served on; once the first has ended the connection's next is served.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_stream_on_a_connection_is_refused() {
    let authority = Authority::new("stream");
    let offer = Offer::new(&config(80), None, &mut Versions::new(7)).unwrap();
    let mut plane = Plane::start(&credentials(&authority, &["control.test"]), Some(offer)).await;
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{}", plane.address))
        .unwrap()
        .connect_with_connector(client::Dialler::new(&plane.address, "control.test", &tls))
        .await
        .unwrap();
    // Each stream on the one connection, opened with what a data plane of this build says.
    let open = async || {
        let mut grpc = tonic::client::Grpc::new(channel.clone());
        grpc.ready().await.unwrap();
        let (up, sending) = mpsc::channel(1);
        let hello = wire::Hello {
            held: None,
            config_version: CONFIG_VERSION,
            oldest_config_version: CONFIG_VERSION,
        };
        up.send(wire::FromDataPlane {
            said: Some(wire::Said::Hello(hello)),
        })
        .await
        .unwrap();
        let opened = grpc.streaming(
            tonic::Request::new(Received(sending)),
            http::uri::PathAndQuery::from_static(SUBSCRIBE),
            Prost::<wire::FromDataPlane, wire::ToDataPlane>::default(),
        );
        let opened = tokio::time::timeout(Duration::from_secs(5), opened)
            .await
            .expect("no answer");
        opened.map(|response| (up, response.into_inner()))
    };
    let (up, mut first) = open().await.expect("the first is served");
    assert!(matches!(plane.next().await, Heard::Opened { .. }));
    let second = open().await.expect_err("the second is refused");
    assert_eq!(second.code(), tonic::Code::ResourceExhausted);
    assert_eq!(plane.streams.count(), 1);
    assert!(
        matches!(plane.next().await, Heard::Second(second) if second.refused == 1),
        "told at once"
    );
    // The first is served on: it is sent what is offered.
    let sent = tokio::time::timeout(Duration::from_secs(5), first.message())
        .await
        .expect("nothing sent");
    assert!(sent.unwrap().is_some());
    // Ended, it gives the connection's one stream back. What it is sent is read to its end:
    // dropped before, it would end as either side came to see it first.
    drop(up);
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Ok(Some(_)) = first.message().await {}
    })
    .await
    .expect("it never ended");
    assert_eq!(plane.next().await, Heard::Closed(None));
    let _third = open().await.expect("the next is served");
    assert!(matches!(plane.next().await, Heard::Opened { .. }));
    assert_eq!(plane.streams.count(), 1);
    plane.signal();
    plane.join().await;
}

/// The stream tells each connection, in its settings, the streams it may have open at once
/// (#858): tonic's server left to itself states none, and takes any number.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_is_told_the_streams_it_may_have_open() {
    let authority = Authority::new("stream");
    let mut plane = Plane::start(&credentials(&authority, &["control.test"]), None).await;
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    let socket = tokio::net::TcpStream::connect(&plane.address)
        .await
        .unwrap();
    let secured = tokio_boring::connect(tls.configure().unwrap(), "control.test", socket)
        .await
        .unwrap();
    assert_eq!(streams::told(secured).await.streams, Some(streams::MOST));
    plane.signal();
    plane.join().await;
}

/// The stream holds the most connections it may and refuses the next once its TLS is done,
/// `full`, counted and heard, with no wait for its preface; none held is ended for it, and
/// the place of one that ends is the next's (#858).
#[tokio::test(flavor = "multi_thread")]
async fn one_past_the_most_connections_is_refused_full() {
    use tokio::io::AsyncReadExt;
    let authority = Authority::new("stream");
    let mut plane = Plane::start(&credentials(&authority, &["control.test"]), None).await;
    plane.counts.connections.set_most(1);
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    let dial = || async {
        let socket = tokio::net::TcpStream::connect(&plane.address)
            .await
            .unwrap();
        tokio_boring::connect(tls.configure().unwrap(), "control.test", socket)
            .await
            .unwrap()
    };
    let held = async |most: usize| {
        let waited = tokio::time::timeout(Duration::from_secs(5), async {
            while plane.counts.connections.held() != most {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        assert!(waited.await.is_ok(), "never held {most}");
    };
    let first = dial().await;
    held(1).await;
    // One past the most: closed by the stream, having sent no preface.
    let mut second = dial().await;
    let closed = tokio::time::timeout(Duration::from_secs(2), second.read(&mut [0; 1])).await;
    assert!(
        matches!(closed, Ok(Ok(0) | Err(_))),
        "not closed at once: {closed:?}"
    );
    assert_eq!(plane.counts.handshakes.refused(handshakes::Why::Full), 1);
    assert_eq!(plane.counts.connections.held(), 1, "one held was ended");
    drop(first);
    held(0).await;
    let _next = dial().await;
    held(1).await;
    assert_eq!(plane.counts.handshakes.refused(handshakes::Why::Full), 1);
    // What was heard of the one refused says why, and how many are held.
    let refused = loop {
        match plane.next().await {
            Heard::Refused(refused) if refused.refusal.why == handshakes::Why::Full => {
                break refused;
            }
            _ => {}
        }
    };
    assert_eq!(refused.refusal.said, "the most connections are held, 1");
    plane.signal();
    plane.join().await;
}

/// The stream grants each connection, and each of its streams, the window stated (#858):
/// hyper's server left to itself grants 1 MiB of each, which a data plane that reports and
/// is not read may fill.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_is_granted_the_windows_stated() {
    let authority = Authority::new("stream");
    let mut plane = Plane::start(&credentials(&authority, &["control.test"]), None).await;
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    let socket = tokio::net::TcpStream::connect(&plane.address)
        .await
        .unwrap();
    let secured = tokio_boring::connect(tls.configure().unwrap(), "control.test", socket)
        .await
        .unwrap();
    let told = streams::told(secured).await;
    assert_eq!(told.window, Some(unread::WINDOW));
    assert_eq!(told.connection, unread::WINDOW);
    plane.signal();
    plane.join().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_that_does_not_open_with_what_the_data_plane_holds_is_refused() {
    let authority = Authority::new("stream");
    let mut plane = Plane::start(&credentials(&authority, &["control.test"]), None).await;
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    let status = refused(&plane, &tls, wire::FromDataPlane::from(&Report::default())).await;
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    let why = Malformed::NoHello.to_string();
    assert_eq!(status.message(), why);
    assert_eq!(plane.next().await, Heard::Closed(Some(why)));
    plane.signal();
    plane.join().await;
}

/// A stream's first message that is no hello, as bytes: a first field that does not decode
/// as the message it is.
const UNDECODABLE: [u8; 3] = [0x0a, 0x01, 0xff];

/// A hello of this build's data plane, holding nothing, as bytes.
fn hello() -> Vec<u8> {
    prost::Message::encode_to_vec(&wire::FromDataPlane {
        said: Some(wire::Said::Hello(wire::Hello {
            held: None,
            config_version: CONFIG_VERSION,
            oldest_config_version: CONFIG_VERSION,
        })),
    })
}

/// A stream whose first message does not decode is ended with why, `INTERNAL` as gRPC says
/// a request that does not parse, not as if all were well (#867).
#[tokio::test(flavor = "multi_thread")]
async fn a_stream_whose_first_message_does_not_decode_is_ended_with_why() {
    let authority = Authority::new("stream");
    let mut plane = Plane::start(&credentials(&authority, &["control.test"]), None).await;
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    let status = ended_on(&plane, &tls, vec![UNDECODABLE.to_vec()]).await;
    assert_eq!(status.code(), tonic::Code::Internal, "{status}");
    assert_eq!(
        plane.next().await,
        Heard::Closed(Some(status.message().to_owned()))
    );
    plane.signal();
    plane.join().await;
}

/// So is one whose later message does not decode (#867).
#[tokio::test(flavor = "multi_thread")]
async fn a_stream_whose_later_message_does_not_decode_is_ended_with_why() {
    let authority = Authority::new("stream");
    let mut plane = Plane::start(&credentials(&authority, &["control.test"]), None).await;
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    let status = ended_on(&plane, &tls, vec![hello(), UNDECODABLE.to_vec()]).await;
    assert_eq!(status.code(), tonic::Code::Internal, "{status}");
    assert!(matches!(plane.next().await, Heard::Opened { .. }));
    assert_eq!(
        plane.next().await,
        Heard::Closed(Some(status.message().to_owned()))
    );
    plane.signal();
    plane.join().await;
}

/// A message longer than the stream takes ends it with `RESOURCE_EXHAUSTED`, as gRPC's
/// implementations say it, first on its stream or later (#867).
#[tokio::test(flavor = "multi_thread")]
async fn a_stream_with_a_message_too_long_is_ended_with_why() {
    let authority = Authority::new("stream");
    let mut plane = Plane::start(&credentials(&authority, &["control.test"]), None).await;
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    let too_long = || vec![0; MAX_FROM_DATA_PLANE + 1];
    for (said, opened) in [(vec![too_long()], false), (vec![hello(), too_long()], true)] {
        let status = ended_on(&plane, &tls, said).await;
        assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status}");
        assert!(status.message().contains("too large"), "{status}");
        if opened {
            assert!(matches!(plane.next().await, Heard::Opened { .. }));
        }
        assert_eq!(
            plane.next().await,
            Heard::Closed(Some(status.message().to_owned()))
        );
    }
    plane.signal();
    plane.join().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_data_plane_this_control_plane_is_too_old_for_is_refused() {
    let authority = Authority::new("stream");
    let offer = Offer::new(&config(80), None, &mut Versions::new(7)).unwrap();
    let mut plane = Plane::start(&credentials(&authority, &["control.test"]), Some(offer)).await;
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    let newer = wire::FromDataPlane {
        said: Some(wire::Said::Hello(wire::Hello {
            held: None,
            config_version: CONFIG_VERSION + 2,
            oldest_config_version: CONFIG_VERSION + 1,
        })),
    };
    let status = refused(&plane, &tls, newer).await;
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    let why = format!(
        "the data plane reads config version {} and after, and this control plane writes {} at most",
        CONFIG_VERSION + 1,
        CONFIG_VERSION
    );
    assert_eq!(status.message(), why);
    assert_eq!(plane.next().await, Heard::Closed(Some(why)));
    plane.signal();
    plane.join().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_files_are_read_again_and_each_change_handed_on_once() {
    let dir = std::env::temp_dir().join("edgerush-control-service-files");
    std::fs::create_dir_all(&dir).unwrap();
    let files = Files {
        certificate: dir.join("tls.crt"),
        key: dir.join("tls.key"),
        authorities: dir.join("ca.crt"),
    };
    // Each file put in place whole, as Kubernetes swaps a mounted Secret's: one written in
    // place could be read half written.
    let put = |path: &std::path::Path, contents: &str| {
        let beside = path.with_extension("partial");
        std::fs::write(&beside, contents).unwrap();
        std::fs::rename(&beside, path).unwrap();
    };
    let write = |chain: &str| {
        put(&files.certificate, chain);
        put(&files.key, "key");
        put(&files.authorities, "authorities");
    };
    write("first");
    let first = files.read().await.unwrap();
    assert_eq!(first.certificate.chain, "first");
    let (seen, mut changes) = mpsc::unbounded_channel();
    let rereading = tokio::spawn(reread(
        files.clone(),
        first,
        Duration::from_millis(20),
        move |changed| {
            let _ = seen.send(
                changed
                    .map(|now| now.certificate.chain.clone())
                    .map_err(Clone::clone),
            );
        },
    ));
    let next = async |changes: &mut mpsc::UnboundedReceiver<_>| {
        tokio::time::timeout(Duration::from_secs(5), changes.recv())
            .await
            .expect("no change handed on")
            .unwrap()
    };
    write("second");
    assert_eq!(next(&mut changes).await, Ok("second".to_owned()));
    std::fs::remove_file(&files.key).unwrap();
    let Err(failed) = next(&mut changes).await else {
        panic!("no failure handed on")
    };
    assert!(failed.path.ends_with("tls.key"), "{failed}");
    // Said once, not on every read; and put back as it was, nothing has changed.
    tokio::time::sleep(Duration::from_millis(100)).await;
    put(&files.key, "key");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(changes.try_recv().is_err());
    write("third");
    assert_eq!(next(&mut changes).await, Ok("third".to_owned()));
    rereading.abort();
}

/// The data plane's certificate files, of `authority`'s certificate for it, the stream's
/// authorities `trusted`, in `dir`.
fn data_plane_files(dir: &str, authority: &Authority, trusted: &Authority) -> Files {
    let dir = std::env::temp_dir()
        .join("edgerush-control-service-subscribe")
        .join(dir);
    std::fs::create_dir_all(&dir).unwrap();
    let files = Files {
        certificate: dir.join("tls.crt"),
        key: dir.join("tls.key"),
        authorities: dir.join("ca.crt"),
    };
    put_files(&files, authority, trusted);
    files
}

/// Each file put in place whole, as Kubernetes swaps a mounted Secret's.
fn put_files(files: &Files, authority: &Authority, trusted: &Authority) {
    let put = |path: &std::path::Path, contents: &str| {
        let beside = path.with_extension("partial");
        std::fs::write(&beside, contents).unwrap();
        std::fs::rename(&beside, path).unwrap();
    };
    let issued = authority.issue(&["data-plane"]);
    put(&files.authorities, &trusted.pem());
    put(&files.key, &issued.key);
    put(&files.certificate, &issued.chain);
}

/// A data plane subscribed to the control plane at `address`, each config it runs and
/// what it says as it goes sent on.
fn subscriber(
    address: &str,
    files: Files,
    credentials: Credentials,
    backoff: Backoff,
) -> (
    mpsc::UnboundedReceiver<Config>,
    mpsc::UnboundedReceiver<Following>,
    JoinHandle<()>,
) {
    let (ran, running) = mpsc::unbounded_channel();
    let (said, told) = mpsc::unbounded_channel();
    let subscription = Subscription {
        address: address.to_owned(),
        files,
        credentials,
        reread: Duration::from_millis(20),
        backoff,
    };
    let subscribing = tokio::spawn(async move {
        let mut staging = Staging::new();
        let _never = subscribe(
            subscription,
            &mut staging,
            |config| {
                let _ = ran.send(*config);
                std::future::ready(Ok(()))
            },
            |_| {},
            None,
            |following| {
                let _ = said.send(following);
            },
        )
        .await;
    });
    (running, told, subscribing)
}

/// What `receiver` sends next, within a few seconds; `what` says what was waited for, if
/// nothing came.
async fn within<T>(receiver: &mut mpsc::UnboundedReceiver<T>, what: &str) -> T {
    tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await
        .unwrap_or_else(|_| panic!("{what}: nothing came"))
        .unwrap()
}

fn quick() -> Backoff {
    Backoff {
        base: Duration::from_millis(50),
        most: Duration::from_millis(400),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_data_plane_dials_again_after_its_stream_ends_and_holds_what_it_was_sent() {
    let authority = Authority::new("stream");
    let offer = Offer::new(&config(80), None, &mut Versions::new(7)).unwrap();
    // An address where each connection is dropped as it is taken, so that each dial fails
    // at once; the control plane takes the socket over afterwards.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let dropping = listener.try_clone().unwrap();
    dropping.set_nonblocking(true).unwrap();
    let refusing = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let refuser = {
        let refusing = Arc::clone(&refusing);
        std::thread::spawn(move || {
            while refusing.load(std::sync::atomic::Ordering::Relaxed) {
                match dropping.accept() {
                    Ok((connection, _)) => drop(connection),
                    Err(_) => std::thread::sleep(Duration::from_millis(2)),
                }
            }
        })
    };
    let files = data_plane_files("again", &authority, &authority);
    let presented = files.read().await.unwrap();
    let backoff = Backoff {
        base: Duration::from_millis(10),
        most: Duration::from_millis(640),
    };
    let (mut running, mut told, subscribing) =
        subscriber(&address.to_string(), files, presented, backoff);
    // Each dial fails, and the bound the waits are drawn below grows to 64 times the first.
    for _ in 0..7 {
        let Following::Ended { ended, .. } = within(&mut told, "a dial dropped").await else {
            panic!("not ended")
        };
        assert!(matches!(ended, Ended::Unreachable(_)), "{ended:?}");
    }
    refusing.store(false, std::sync::atomic::Ordering::Relaxed);
    refuser.join().unwrap();
    let again = listener.try_clone().unwrap();
    let server = credentials(&authority, &["127.0.0.1"]);
    let mut plane = Plane::start_on(listener, &server, Some(offer.clone()));
    assert_eq!(within(&mut running, "the config served").await, config(80));
    assert!(matches!(plane.next().await, Heard::Opened { .. }));
    assert!(matches!(plane.next().await, Heard::Reported(_)));
    plane.signal();
    plane.join().await;
    // The stream carried a config, so the wait is drawn below the first bound again.
    let ending = async {
        loop {
            match within(&mut told, "the stream ended").await {
                Following::Ended {
                    ended: ended @ Ended::Ended(_),
                    wait,
                } => break (ended, wait),
                Following::Ended { .. } => {}
                other => panic!("{other:?}"),
            }
        }
    };
    let ended = tokio::time::timeout(Duration::from_secs(5), ending)
        .await
        .expect("the stream did not end");
    assert_eq!(
        ended.0,
        Ended::Ended("the control plane is stopping".to_owned())
    );
    assert!(ended.1 < backoff.base, "{:?}", ended.1);
    // The control plane back on its address: the data plane says what it holds, and is
    // sent nothing to run again.
    let mut plane = Plane::start_on(again, &server, Some(offer.clone()));
    let Heard::Opened { held, .. } = plane.next().await else {
        panic!("not opened")
    };
    assert_eq!(held.config.as_deref(), Some(offer.version()));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(running.try_recv().is_err());
    subscribing.abort();
    plane.signal();
    plane.join().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_files_replaced_are_presented_on_the_next_dial() {
    let authority = Authority::new("stream");
    let untrusted = Authority::new("other");
    let offer = Offer::new(&config(80), None, &mut Versions::new(7)).unwrap();
    let mut plane = Plane::start(&credentials(&authority, &["127.0.0.1"]), Some(offer)).await;
    // A certificate the control plane does not trust: each dial refused.
    let files = data_plane_files("replaced", &untrusted, &authority);
    let credentials = files.read().await.unwrap();
    let (mut running, mut told, subscribing) =
        subscriber(&plane.address.clone(), files.clone(), credentials, quick());
    for _ in 0..2 {
        let Following::Ended { ended, .. } = within(&mut told, "a dial refused").await else {
            panic!("not refused")
        };
        assert!(matches!(ended, Ended::Unreachable(_)), "{ended:?}");
    }
    // Files that cannot be used are said so, and the last kept. Dials go on failing
    // meanwhile, so each wait has a deadline of its own.
    std::fs::write(&files.key, "not a key").unwrap();
    let unusable = async {
        loop {
            match within(&mut told, "the files said unusable").await {
                Following::Unusable(_) => break,
                Following::Ended { .. } => {}
                Following::Replaced => panic!("unusable files put to use"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), unusable)
        .await
        .expect("not said to be unusable");
    put_files(&files, &authority, &authority);
    let replaced = async {
        loop {
            match within(&mut told, "the files said replaced").await {
                Following::Replaced => break,
                Following::Ended { .. } | Following::Unusable(_) => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), replaced)
        .await
        .expect("not said to be replaced");
    assert_eq!(
        within(&mut running, "the config, the files replaced").await,
        config(80)
    );
    subscribing.abort();
    plane.signal();
    plane.join().await;
}

/// While a config waits to run — a data plane starting, say, its first EndpointSlices
/// listed — the stream goes on: here, its certificate files are read again meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn the_stream_goes_on_while_a_config_waits_to_run() {
    let authority = Authority::new("stream");
    let offer = Offer::new(&config(80), None, &mut Versions::new(7)).unwrap();
    let mut plane = Plane::start(&credentials(&authority, &["127.0.0.1"]), Some(offer)).await;
    let files = data_plane_files("waits", &authority, &authority);
    let presented = files.read().await.unwrap();
    let subscription = Subscription {
        address: plane.address.clone(),
        files: files.clone(),
        credentials: presented,
        reread: Duration::from_millis(20),
        backoff: quick(),
    };
    let (started, mut starting) = mpsc::unbounded_channel();
    let (said, mut told) = mpsc::unbounded_channel();
    let release = Arc::new(tokio::sync::Notify::new());
    let released = Arc::clone(&release);
    let subscribing = tokio::spawn(async move {
        let mut staging = Staging::new();
        let _never = subscribe(
            subscription,
            &mut staging,
            |_config| {
                let _ = started.send(());
                let released = Arc::clone(&released);
                async move {
                    released.notified().await;
                    Ok(())
                }
            },
            |_| {},
            None,
            |following| {
                let _ = said.send(following);
            },
        )
        .await;
    });
    within(&mut starting, "the config to wait on").await;
    put_files(&files, &authority, &authority);
    let replaced = async {
        loop {
            if within(&mut told, "the files said replaced").await == Following::Replaced {
                break;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), replaced)
        .await
        .expect("not read again while the config waited");
    // Let go, it runs, and is reported.
    release.notify_one();
    assert!(matches!(plane.next().await, Heard::Opened { .. }));
    assert!(matches!(plane.next().await, Heard::Reported(_)));
    subscribing.abort();
    plane.signal();
    plane.join().await;
}

/// A control plane with no gateway's addresses to say, its sender of them gone, serves its
/// stream all the same: the last addresses, none, are all there are.
#[tokio::test(flavor = "multi_thread")]
async fn a_stream_goes_on_once_the_gateways_addresses_can_no_longer_change() {
    let authority = Authority::new("stream");
    let offer = Offer::new(&config(80), None, &mut Versions::new(7)).unwrap();
    let mut plane = Plane::start(&credentials(&authority, &["control.test"]), Some(offer)).await;
    drop(std::mem::replace(
        &mut plane.gateway,
        watch::channel::<Option<Arc<[IpAddr]>>>(Some(Arc::from([]))).0,
    ));
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    let (mut running, following) = follower(&plane.address, "control.test", tls, |_| false);
    assert_eq!(ran(&mut running).await, config(80));
    assert!(matches!(plane.next().await, Heard::Opened { .. }));
    assert!(matches!(plane.next().await, Heard::Reported(_)));
    plane.offer(Offer::new(&config(81), None, &mut Versions::new(8)).unwrap());
    assert_eq!(ran(&mut running).await, config(81));
    assert!(!following.is_finished());
    plane.signal();
    ended(following, "the stream stopped").await;
    plane.join().await;
}

/// What a data plane is handed, in the order it is handed it.
#[derive(Debug, PartialEq)]
enum Handed {
    Config,
    Gateway(Vec<IpAddr>),
}

/// A data plane following `plane`, as one trusting `authority` dials it, and what it is
/// handed, in order.
fn handed_over(
    plane: &Plane,
    authority: &Authority,
) -> (JoinHandle<Ended>, mpsc::UnboundedReceiver<Handed>) {
    let tls = connector(&credentials(authority, &["data-plane"])).unwrap();
    let (handed, handing) = mpsc::unbounded_channel();
    let address = plane.address.clone();
    let following = tokio::spawn(async move {
        let mut staging = Staging::new();
        let running = handed.clone();
        follow(
            &address,
            "control.test",
            &tls,
            &mut staging,
            move |_config| {
                let _ = running.send(Handed::Config);
                std::future::ready(Ok(()))
            },
            move |addresses| {
                let _ = handed.send(Handed::Gateway(addresses));
            },
            None,
        )
        .await
    });
    (following, handing)
}

/// A control plane that has not listed the gateway's own pods yet sends a data plane that
/// dials it nothing, neither addresses nor config, so that one reconnecting keeps the
/// addresses it holds; once they are known, they come first and the config after (03 §6).
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_sent_until_the_gateways_addresses_are_known() {
    let authority = Authority::new("stream");
    let offer = Offer::new(&config(80), None, &mut Versions::new(7)).unwrap();
    let mut plane = Plane::start(&credentials(&authority, &["control.test"]), Some(offer)).await;
    plane.gateway.send_replace(None);
    let (following, mut handing) = handed_over(&plane, &authority);
    assert!(matches!(plane.next().await, Heard::Opened { .. }));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        handing.try_recv().is_err(),
        "sent before the gateway's addresses were known"
    );
    let first: Vec<IpAddr> = vec!["10.244.0.5".parse().unwrap()];
    plane.gateway.send_replace(Some(Arc::from(first.clone())));
    assert_eq!(
        within(&mut handing, "the first addresses").await,
        Handed::Gateway(first)
    );
    assert_eq!(within(&mut handing, "the config").await, Handed::Config);
    plane.signal();
    ended(following, "the stream stopped").await;
    plane.join().await;
}

/// A control plane whose gateway's addresses can no longer become known, whoever says them
/// gone first, sends nothing at all, however long the stream lasts, and keeps it.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_ever_sent_where_the_gateways_addresses_can_never_be_known() {
    let authority = Authority::new("stream");
    let offer = Offer::new(&config(80), None, &mut Versions::new(7)).unwrap();
    let mut plane = Plane::start(&credentials(&authority, &["control.test"]), Some(offer)).await;
    plane.gateway.send_replace(None);
    drop(std::mem::replace(
        &mut plane.gateway,
        watch::channel::<Option<Arc<[IpAddr]>>>(None).0,
    ));
    let (following, mut handing) = handed_over(&plane, &authority);
    assert!(matches!(plane.next().await, Heard::Opened { .. }));
    plane.offer(Offer::new(&config(81), None, &mut Versions::new(8)).unwrap());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(handing.try_recv().is_err(), "sent with no addresses known");
    assert!(!following.is_finished(), "the stream ended");
    plane.signal();
    ended(following, "the stream stopped").await;
    plane.join().await;
}

/// The gateway's addresses reach a data plane before the config it runs, and again each
/// time they change, while the config is not sent again.
#[tokio::test(flavor = "multi_thread")]
async fn the_gateways_addresses_come_before_the_config_and_again_as_they_change() {
    let authority = Authority::new("stream");
    let offer = Offer::new(&config(80), None, &mut Versions::new(7)).unwrap();
    let mut plane = Plane::start(&credentials(&authority, &["control.test"]), Some(offer)).await;
    let first: Vec<IpAddr> = vec!["10.244.0.5".parse().unwrap()];
    plane.gateway.send_replace(Some(Arc::from(first.clone())));
    let (following, mut handing) = handed_over(&plane, &authority);
    assert_eq!(
        within(&mut handing, "the first addresses").await,
        Handed::Gateway(first)
    );
    assert_eq!(within(&mut handing, "the config").await, Handed::Config);
    // Once the data plane has reported, so that nothing but the change sends more.
    assert!(matches!(plane.next().await, Heard::Opened { .. }));
    assert!(matches!(plane.next().await, Heard::Reported(_)));
    let more: Vec<IpAddr> = vec!["10.244.0.5".parse().unwrap(), "fd00::6".parse().unwrap()];
    plane.gateway.send_replace(Some(Arc::from(more.clone())));
    assert_eq!(
        within(&mut handing, "the addresses changed").await,
        Handed::Gateway(more)
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        handing.try_recv().is_err(),
        "more was sent than the addresses"
    );
    plane.signal();
    ended(following, "the stream stopped").await;
    plane.join().await;
}

/// The ID of DataPlane `web`, of ControlPlane `edge`, as its certificate carries it.
const WEB: &str = "spiffe://edge.cluster.local/ns/edge/sa/edgerush-proxy-web";

/// The ID of DataPlane `api`, of the same ControlPlane.
const API: &str = "spiffe://edge.cluster.local/ns/edge/sa/edgerush-proxy-api";

/// The data planes of these IDs, each offered as given.
fn ids(served: &[(&str, Option<Arc<Offer>>)]) -> Served {
    Served::Ids(
        served
            .iter()
            .map(|(id, offer)| ((*id).to_owned(), offer.clone()))
            .collect(),
    )
}

/// Each data plane is offered what is offered to its own ID, and nothing of another's; one
/// whose ID is not served, or that carries none, is told why. Whom it serves changes only
/// as data planes come and go, each kept with what it was offered.
#[test]
fn a_data_plane_is_offered_its_own_or_told_why_not() {
    let web_offer = Arc::new(Offer::new(&config(80), None, &mut Versions::new(7)).unwrap());
    let api_offer = Arc::new(Offer::new(&config(81), None, &mut Versions::new(8)).unwrap());
    let other_domain = "spiffe://other.cluster.local/ns/edge/sa/edgerush-proxy-web";
    let not_served = |id: &str| Err(Unserved::NotServed(id.to_owned()));
    let both = ids(&[
        (WEB, Some(Arc::clone(&web_offer))),
        (API, Some(Arc::clone(&api_offer))),
    ]);
    assert_eq!(both.offer_to(Some(WEB)), Ok(Some(&web_offer)));
    assert_eq!(both.offer_to(Some(API)), Ok(Some(&api_offer)));
    assert_eq!(both.offer_to(Some(other_domain)), not_served(other_domain));
    assert_eq!(both.offer_to(None), Err(Unserved::NoId));
    assert_eq!(Served::of([Some(WEB)]).offer_to(Some(WEB)), Ok(None));
    let nobody = Served::default();
    assert_eq!(nobody.offer_to(Some(WEB)), not_served(WEB));
    assert_eq!(nobody.offer_to(None), Err(Unserved::NoId));
    assert!(matches!(Served::of([]), Served::Ids(ids) if ids.is_empty()));
    let anyone = Served::Anyone(Some(Arc::clone(&web_offer)));
    for id in [Some(WEB), Some(API), None] {
        assert_eq!(anyone.offer_to(id), Ok(Some(&web_offer)), "{id:?}");
    }
    assert_eq!(Served::of([None]).offer_to(None), Ok(None));
    assert!(matches!(
        Served::of([Some(WEB), None]),
        Served::Anyone(None)
    ));
    // The same data planes: what each was offered stays.
    let mut served = both.clone();
    assert!(!served.serve(Served::of([Some(API), Some(WEB)])));
    assert_eq!(served.offer_to(Some(WEB)), Ok(Some(&web_offer)));
    let mut served = anyone.clone();
    assert!(!served.serve(Served::of([None])));
    assert_eq!(served.offer_to(None), Ok(Some(&web_offer)));
    // One goes, one comes: the one that stays keeps its own, the new one has nothing yet.
    let other = "spiffe://edge.cluster.local/ns/edge/sa/edgerush-proxy-other";
    let mut served = both.clone();
    assert!(served.serve(Served::of([Some(WEB), Some(other)])));
    assert_eq!(served.offer_to(Some(WEB)), Ok(Some(&web_offer)));
    assert_eq!(served.offer_to(Some(other)), Ok(None));
    assert_eq!(served.offer_to(Some(API)), not_served(API));
    // Any instead, or nobody: nothing kept.
    for next in [Served::of([None]), Served::default()] {
        let mut served = both.clone();
        assert!(served.serve(next.clone()), "{next:?}");
        assert!(served.offer_to(None).ok().flatten().is_none(), "{next:?}");
        assert!(
            served.offer_to(Some(WEB)).ok().flatten().is_none(),
            "{next:?}"
        );
    }
    let mut served = anyone;
    assert!(served.serve(Served::of([Some(WEB)])));
    assert_eq!(served.offer_to(Some(WEB)), Ok(None));
    // An offer for one data plane is its alone.
    let mut served = Served::of([Some(WEB), Some(API)]);
    served.offered(Some(WEB), Arc::clone(&web_offer));
    assert_eq!(served.offer_to(Some(WEB)), Ok(Some(&web_offer)));
    assert_eq!(served.offer_to(Some(API)), Ok(None));
    let mut served = Served::default();
    served.offered(Some(WEB), Arc::clone(&web_offer));
    assert_eq!(served.offer_to(Some(WEB)), Ok(Some(&web_offer)));
    let mut served = Served::default();
    served.offered(None, Arc::clone(&web_offer));
    assert_eq!(served.offer_to(Some(API)), Ok(Some(&web_offer)));
}

/// Two data planes of two IDs dial one control plane: each runs its own config, and a
/// third of another ID, refused, changes nothing for either.
#[tokio::test(flavor = "multi_thread")]
async fn two_data_planes_each_run_their_own_config() {
    let authority = Authority::new("stream");
    let web_offer = Offer::new(&config(80), None, &mut Versions::new(7)).unwrap();
    let api_offer = Offer::new(&config(81), None, &mut Versions::new(8)).unwrap();
    let mut plane = Plane::serving(
        &credentials(&authority, &["control.test"]),
        ids(&[
            (WEB, Some(Arc::new(web_offer))),
            (API, Some(Arc::new(api_offer))),
        ]),
    );
    let carrying = |names: &[&str]| connector(&credentials(&authority, names)).unwrap();
    let (mut web_running, web) = follower(
        &plane.address,
        "control.test",
        carrying(&["data-plane", WEB]),
        |_| false,
    );
    let (mut api_running, api) = follower(
        &plane.address,
        "control.test",
        carrying(&["data-plane", API]),
        |_| false,
    );
    assert_eq!(ran(&mut web_running).await, config(80));
    assert_eq!(ran(&mut api_running).await, config(81));
    let other = "spiffe://edge.cluster.local/ns/edge/sa/edgerush-proxy-other";
    let (_, refused) = follower(
        &plane.address,
        "control.test",
        carrying(&["data-plane", other]),
        |_| false,
    );
    assert_eq!(
        ended(refused, other).await,
        Ended::Ended(format!("{other} is no DataPlane this control plane serves"))
    );
    // Another config for one reaches it alone.
    let next = Offer::new(&config(82), None, &mut Versions::new(9)).unwrap();
    plane
        .offers
        .send_modify(|served| served.offered(Some(API), Arc::new(next)));
    assert_eq!(ran(&mut api_running).await, config(82));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        web_running.try_recv().is_err(),
        "the other was sent something"
    );
    assert!(!web.is_finished() && !api.is_finished());
    // What was heard: two opened and reported, the third closed, in whatever order.
    let mut heard = Vec::new();
    while let Ok(Some(said)) =
        tokio::time::timeout(Duration::from_millis(200), plane.heard.recv()).await
    {
        heard.push(said);
    }
    let opened = heard
        .iter()
        .filter(|said| matches!(said, Heard::Opened { .. }))
        .count();
    assert_eq!(opened, 2, "{heard:?}");
    plane.signal();
    ended(web, "web").await;
    ended(api, "api").await;
    plane.join().await;
}

/// A data plane is served by the ID its certificate carries: the one served runs its
/// config, and one of another ID, of another trust domain or of none is refused, told why,
/// and that is heard.
#[tokio::test(flavor = "multi_thread")]
async fn each_data_plane_is_known_by_the_id_its_certificate_carries() {
    let authority = Authority::new("stream");
    let offer = Offer::new(&config(80), None, &mut Versions::new(7)).unwrap();
    let mut plane = Plane::serving(
        &credentials(&authority, &["control.test"]),
        ids(&[(WEB, Some(Arc::new(offer)))]),
    );
    let carrying = |names: &[&str]| connector(&credentials(&authority, names)).unwrap();
    let (mut running, following) = follower(
        &plane.address,
        "control.test",
        carrying(&["data-plane", WEB]),
        |_| false,
    );
    assert_eq!(ran(&mut running).await, config(80));
    assert!(matches!(plane.next().await, Heard::Opened { .. }));
    assert!(matches!(plane.next().await, Heard::Reported(_)));
    let other_domain = "spiffe://other.cluster.local/ns/edge/sa/edgerush-proxy-web";
    for (names, why) in [
        (
            vec!["data-plane", API],
            format!("{API} is no DataPlane this control plane serves"),
        ),
        (
            vec!["data-plane", other_domain],
            format!("{other_domain} is no DataPlane this control plane serves"),
        ),
        (
            vec!["data-plane"],
            "the data plane's certificate carries no SPIFFE ID, or more than one".to_owned(),
        ),
        (
            vec!["data-plane", WEB, API],
            "the data plane's certificate carries no SPIFFE ID, or more than one".to_owned(),
        ),
    ] {
        let (mut refused_running, refusing) =
            follower(&plane.address, "control.test", carrying(&names), |_| false);
        assert_eq!(
            ended(refusing, &format!("{names:?}")).await,
            Ended::Ended(why.clone()),
            "{names:?}"
        );
        assert_eq!(plane.next().await, Heard::Closed(Some(why)), "{names:?}");
        assert!(refused_running.try_recv().is_err(), "{names:?}");
        let status = refused(&plane, &carrying(&names), staging_hello()).await;
        assert_eq!(status.code(), tonic::Code::PermissionDenied, "{names:?}");
        assert!(
            matches!(plane.next().await, Heard::Closed(Some(_))),
            "{names:?}"
        );
    }
    // The one served is served on.
    assert!(!following.is_finished());
    plane.signal();
    ended(following, "the stream stopped").await;
    plane.join().await;
}

/// The hello a data plane that holds nothing opens its stream with.
fn staging_hello() -> wire::FromDataPlane {
    Staging::new().hello()
}

/// A data plane that dials before whom the stream serves is known is refused as the control
/// plane is not ready, not judged, and dials again on its backoff: served once it is known.
#[tokio::test(flavor = "multi_thread")]
async fn a_data_plane_dialling_before_whom_it_serves_is_known_is_served_once_it_is() {
    let authority = Authority::new("stream");
    let mut plane = Plane::serving(&credentials(&authority, &["127.0.0.1"]), Served::Unknown);
    let files = data_plane_files("served-once-known", &authority, &authority);
    let issued = authority.issue(&["data-plane", WEB]);
    std::fs::write(&files.certificate, &issued.chain).unwrap();
    std::fs::write(&files.key, &issued.key).unwrap();
    let presented = files.read().await.unwrap();
    let (mut running, mut told, subscribing) =
        subscriber(&plane.address, files, presented, quick());
    let not_ready = Unserved::NotReady.to_string();
    let Following::Ended { ended, .. } = within(&mut told, "a dial refused, not ready").await
    else {
        panic!("not ended")
    };
    assert_eq!(ended, Ended::Ended(not_ready.clone()));
    assert_eq!(plane.next().await, Heard::Closed(Some(not_ready)));
    let offer = Offer::new(&config(80), None, &mut Versions::new(7)).unwrap();
    plane
        .offers
        .send_replace(ids(&[(WEB, Some(Arc::new(offer)))]));
    assert_eq!(
        within(&mut running, "the config, once known").await,
        config(80)
    );
    subscribing.abort();
    plane.signal();
    plane.join().await;
}

/// Until whom the stream serves is known, every data plane is refused as the control plane
/// is not ready, whatever its certificate carries; then each is judged as it is served.
#[test]
fn until_whom_it_serves_is_known_no_data_plane_is_judged() {
    for id in [Some(WEB), None] {
        assert_eq!(
            Served::Unknown.offer_to(id),
            Err(Unserved::NotReady),
            "{id:?}"
        );
    }
    let mut served = Served::Unknown;
    assert!(!served.serve(Served::Unknown));
    assert!(served.serve(Served::of([Some(WEB)])));
    assert_eq!(served.offer_to(Some(WEB)), Ok(None));
    let mut served = Served::Unknown;
    assert!(served.serve(Served::default()));
    assert_eq!(
        served.offer_to(Some(WEB)),
        Err(Unserved::NotServed(WEB.to_owned()))
    );
    let mut served = Served::Unknown;
    assert!(served.serve(Served::of([None])));
    assert_eq!(served.offer_to(None), Ok(None));
}

/// A data plane refused, as its DataPlane is not served, dials again on its backoff and is
/// served once it is; and once it is served no longer, its stream is ended, told why, and
/// what is offered to another never reaches it.
#[tokio::test(flavor = "multi_thread")]
async fn a_data_plane_is_served_once_its_data_plane_is_and_no_longer_once_it_is_not() {
    let authority = Authority::new("stream");
    let mut plane = Plane::serving(&credentials(&authority, &["127.0.0.1"]), Served::default());
    let files = data_plane_files("served-by-id", &authority, &authority);
    let issued = authority.issue(&["data-plane", WEB]);
    std::fs::write(&files.certificate, &issued.chain).unwrap();
    std::fs::write(&files.key, &issued.key).unwrap();
    let presented = files.read().await.unwrap();
    let (mut running, mut told, subscribing) =
        subscriber(&plane.address, files, presented, quick());
    let not_served = format!("{WEB} is no DataPlane this control plane serves");
    let Following::Ended { ended, .. } = within(&mut told, "a dial refused, not served").await
    else {
        panic!("not ended")
    };
    assert_eq!(ended, Ended::Ended(not_served.clone()));
    assert_eq!(plane.next().await, Heard::Closed(Some(not_served.clone())));
    // Its DataPlane served: on its next dial, it runs its config.
    let offer = Offer::new(&config(80), None, &mut Versions::new(7)).unwrap();
    plane
        .offers
        .send_replace(ids(&[(WEB, Some(Arc::new(offer)))]));
    assert_eq!(
        within(&mut running, "the config, once served").await,
        config(80)
    );
    // What was told of the dials before it.
    while told.try_recv().is_ok() {}
    // Another served in its place, with a config of its own.
    let another = Offer::new(&config(81), None, &mut Versions::new(8)).unwrap();
    plane
        .offers
        .send_replace(ids(&[(API, Some(Arc::new(another)))]));
    let ending = async {
        loop {
            if let Following::Ended { ended, .. } = within(&mut told, "the stream ended").await
                && ended == Ended::Ended(not_served.clone())
            {
                break;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), ending)
        .await
        .expect("its stream was not ended");
    // Its next dials are refused as well, and nothing of the other's reaches it.
    let Following::Ended { ended, .. } =
        within(&mut told, "a dial refused, served no longer").await
    else {
        panic!("not ended")
    };
    assert_eq!(ended, Ended::Ended(not_served));
    assert!(running.try_recv().is_err());
    subscribing.abort();
    plane.signal();
    plane.join().await;
}

/// A caller silent in its handshake is refused once a data plane's own dial would have
/// given up on it, and no later (#832).
#[tokio::test(start_paused = true)]
async fn a_caller_silent_in_its_handshake_is_refused_once_a_data_planes_dial_gives_up() {
    let authority = Authority::new("stream");
    let mut plane = Plane::start(&credentials(&authority, &["control.test"]), None).await;
    let _silent = tokio::net::TcpStream::connect(&plane.address)
        .await
        .unwrap();
    let started = tokio::time::Instant::now();
    let heard = plane.heard.recv().await.unwrap();
    assert!(matches!(heard, Heard::Refused(_)), "{heard:?}");
    let waited = started.elapsed();
    assert!(
        waited >= client::DIAL && waited < client::DIAL + Duration::from_secs(1),
        "refused after {waited:?}"
    );
}

/// A data plane secured but sending no HTTP/2 preface keeps the stream's stop waiting on it
/// not at all: until its preface comes it is in its handshake, not the server's, which
/// would have waited on it for good (#852).
#[tokio::test]
async fn a_stop_waits_on_no_caller_secured_but_short_of_its_preface() {
    let authority = Authority::new("stream");
    let mut plane = Plane::start(&credentials(&authority, &["control.test"]), None).await;
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    let socket = tokio::net::TcpStream::connect(&plane.address)
        .await
        .unwrap();
    let _silent = tokio_boring::connect(tls.configure().unwrap(), "control.test", socket)
        .await
        .unwrap();
    plane.signal();
    plane.join().await;
}

/// A data plane that opens its stream and says nothing on it, answering its pings all the
/// while, would keep the stream's stop waiting for good: it is given a data plane's time to
/// dial from the stop, and then not waited for (#857).
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_gives_up_on_a_stream_held_open_and_silent() {
    let authority = Authority::new("stream");
    let mut plane = Plane::start(&credentials(&authority, &["control.test"]), None).await;
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{}", plane.address))
        .unwrap()
        .connect_with_connector(client::Dialler::new(&plane.address, "control.test", &tls))
        .await
        .unwrap();
    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready().await.unwrap();
    // Kept open, and nothing ever sent on it: not even what the data plane holds.
    let (_up, sending) = mpsc::channel::<wire::FromDataPlane>(1);
    let opened = grpc.streaming(
        tonic::Request::new(Received(sending)),
        http::uri::PathAndQuery::from_static(SUBSCRIBE),
        Prost::<wire::FromDataPlane, wire::ToDataPlane>::default(),
    );
    let _held = tokio::time::timeout(Duration::from_secs(5), opened)
        .await
        .expect("the stream did not open")
        .unwrap();
    let started = std::time::Instant::now();
    plane.signal();
    let left = plane.left(client::DIAL + Duration::from_secs(3)).await;
    assert_eq!(
        left,
        Some(stopping::Left {
            connections: 1,
            after: client::DIAL
        })
    );
    let waited = started.elapsed();
    assert!(waited >= client::DIAL, "given up after {waited:?}");
}

/// A data plane that reads nothing, its socket full of what the stream wrote it, is let go of
/// once a write has waited its time, where the GOAWAY of its pings' let-go would have waited
/// for good, counted and told with the ID its certificate carries; one that reads all it is
/// sent is kept (#868).
#[tokio::test(flavor = "multi_thread")]
async fn a_data_plane_that_reads_nothing_is_let_go_of() {
    let authority = Authority::new("stream");
    let (stalls, mut told) = stalls::tests::told();
    let plane = Plane::stalling(
        &credentials(&authority, &["control.test"]),
        Arc::clone(&stalls),
    );
    let tls = connector(&credentials(&authority, &["data-plane", WEB])).unwrap();
    let dial = || async {
        let socket = tokio::net::TcpStream::connect(&plane.address)
            .await
            .unwrap();
        tokio_boring::connect(tls.configure().unwrap(), "control.test", socket)
            .await
            .unwrap()
    };
    let (unread, read) = (dial().await, dial().await);
    let peer = unread.get_ref().local_addr().unwrap();
    let (unread, kept) = tokio::join!(
        stalls::tests::flooded(unread),
        stalls::tests::flooding_and_reading(read)
    );
    assert!(kept, "the data plane that reads was let go of");
    stalls::tests::let_go_of_once(&stalls, &mut told, peer, Some(WEB), unread).await;
}

/// A hello of this build's data plane that is `length` bytes as a message: what it says it
/// holds is a config whose version makes up the length.
fn hello_of(length: usize) -> Vec<u8> {
    let of = |version: usize| {
        prost::Message::encode_to_vec(&wire::FromDataPlane {
            said: Some(wire::Said::Hello(wire::Hello {
                held: Some(wire::Held {
                    config: "v".repeat(version),
                    ..wire::Held::default()
                }),
                config_version: CONFIG_VERSION,
                oldest_config_version: CONFIG_VERSION,
            })),
        })
    };
    // What wraps the version is a few bytes, the same for any version about as long.
    let around = of(length).len() - length;
    let hello = of(length - around);
    assert_eq!(hello.len(), length);
    hello
}

/// A data plane's message may be 4 MiB, as a call on a rate-limiting pod may (#858): what
/// it says names what it holds, and carries none of it. One as long opens its stream, and
/// one a byte longer is refused before any of it is kept, where 64 MiB were taken.
#[tokio::test(flavor = "multi_thread")]
async fn a_data_planes_message_may_be_four_mebibytes() {
    assert_eq!(MAX_FROM_DATA_PLANE, 4 << 20);
    let authority = Authority::new("stream");
    let mut plane = Plane::start(&credentials(&authority, &["control.test"]), None).await;
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    // As long as it may be: taken, and the stream then ended for its next, which is no
    // message.
    let said = vec![hello_of(MAX_FROM_DATA_PLANE), UNDECODABLE.to_vec()];
    let status = ended_on(&plane, &tls, said).await;
    assert_eq!(status.code(), tonic::Code::Internal, "{status}");
    let Heard::Opened { held, .. } = plane.next().await else {
        panic!("not opened");
    };
    assert!(held.config.is_some_and(|version| version.len() > 4_000_000));
    assert!(matches!(plane.next().await, Heard::Closed(Some(_))));
    // A byte longer: refused.
    let status = ended_on(&plane, &tls, vec![hello_of(MAX_FROM_DATA_PLANE + 1)]).await;
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status}");
    assert!(status.message().contains("too large"), "{status}");
    assert_eq!(
        plane.next().await,
        Heard::Closed(Some(status.message().to_owned()))
    );
    plane.signal();
    plane.join().await;
}

/// A stream on `path` to the server at `address`, dialled as `name` with `tls` on a
/// connection of its own, sent the first `sent` bytes of a message of `declared` and then
/// nothing: what feeds its body, kept to hold the stream open, and what the server ends it
/// with.
pub(crate) async fn short_of_its_end(
    address: &str,
    name: &str,
    tls: &SslConnector,
    path: &'static str,
    declared: u32,
    sent: usize,
) -> (
    mpsc::Sender<Result<hyper::body::Frame<bytes::Bytes>, Status>>,
    JoinHandle<Status>,
) {
    use http_body_util::BodyExt;
    let mut channel = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
        .unwrap()
        .connect_with_connector(client::Dialler::new(address, name, tls))
        .await
        .unwrap();
    // As it is on the wire: a flag, its length, and what there is of it.
    let mut message = vec![0];
    message.extend_from_slice(&declared.to_be_bytes());
    message.resize(sent, 7);
    let (feed, fed) = mpsc::channel(4);
    feed.send(Ok(hyper::body::Frame::data(message.into())))
        .await
        .unwrap();
    let body = http_body_util::StreamBody::new(Received(fed));
    let request = http::Request::post(format!("http://{address}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(tonic::body::Body::new(body))
        .unwrap();
    std::future::poll_fn(|cx| tower_service::Service::poll_ready(&mut channel, cx))
        .await
        .unwrap();
    let answered = tower_service::Service::call(&mut channel, request);
    let ended = tokio::spawn(async move {
        let response = match answered.await {
            Ok(response) => response,
            Err(error) => return Status::from_error(Box::new(error)),
        };
        if let Some(status) = Status::from_header_map(response.headers()) {
            return status;
        }
        match response.into_body().collect().await {
            Ok(read) => read
                .trailers()
                .and_then(Status::from_header_map)
                .unwrap_or_else(|| Status::unknown("ended with no status")),
            Err(status) => status,
        }
    });
    (feed, ended)
}

/// Waits until `met`, at most five seconds: `what` it waited for, if it never was.
pub(crate) async fn until(what: &str, met: impl Fn() -> bool) {
    let waited = tokio::time::timeout(Duration::from_secs(5), async {
        while !met() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    assert!(waited.await.is_ok(), "never: {what}");
}

/// A listener's counts whose account takes `limit` bytes, and each stream it ends as it is
/// told.
pub(crate) fn held_to(
    limit: u64,
) -> (
    ListenerCounts,
    mpsc::UnboundedReceiver<account::held::Ended>,
) {
    let (tell, told) = mpsc::unbounded_channel();
    let counts = ListenerCounts {
        bytes: account::held::Holds::new(limit, move |ended| {
            let _ = tell.send(ended);
        }),
        ..ListenerCounts::default()
    };
    (counts, told)
}

/// A listener's account is 16 MiB, and a stream it ends is told where its caller says
/// ([`ListenerCounts::telling`]).
#[tokio::test]
async fn a_listeners_account_takes_sixteen_mebibytes_and_tells_the_streams_it_ends() {
    assert_eq!(STREAM_BYTES, 16 << 20);
    assert_eq!(ListenerCounts::default().bytes.limit(), STREAM_BYTES);
    let (tell, told) = std::sync::mpsc::channel();
    let counts = ListenerCounts::telling(move |ended| {
        let _ = tell.send(ended);
    });
    assert_eq!(counts.bytes.limit(), STREAM_BYTES);
    let stream = counts.bytes.stream(SUBSCRIBE, None);
    stream.keeps(STREAM_BYTES);
    assert!(told.try_recv().is_err(), "ended within the most");
    stream.keeps(STREAM_BYTES + 1);
    let Notice::Ended(ended) = told.try_recv().expect("not told") else {
        panic!("not a stream ended for room");
    };
    assert_eq!((ended.call, ended.ended), (SUBSCRIBE, 1));
    assert_eq!(counts.bytes.ended(), 1);
    assert_eq!(counts.writes.at_once(), writes::AT_ONCE);
}

/// On real sockets, what has come of a message a data plane sends and does not finish is
/// held in the stream's account, and once the account is past its most the stream that has
/// held its own the longest is ended with `RESOURCE_EXHAUSTED` and why, counted, told and
/// heard as closed; the stream whose bytes came last is kept (#858). Tonic keeps those
/// bytes out of sight: sixteen such streams of 64 MiB had a controller of 1 GiB killed.
#[tokio::test(flavor = "multi_thread")]
async fn a_data_plane_holding_a_message_back_is_ended_once_it_is_the_longest_held() {
    let authority = Authority::new("stream");
    let (counts, mut told) = held_to(1_000);
    let mut plane = Plane::counting(&credentials(&authority, &["control.test"]), counts);
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    let hold = || short_of_its_end(&plane.address, "control.test", &tls, SUBSCRIBE, 900, 600);
    let (_first_fed, first) = hold().await;
    until("the first held", || plane.counts.bytes.held() == 600).await;
    let (second_fed, mut second) = hold().await;
    let ended = tokio::time::timeout(Duration::from_secs(5), first)
        .await
        .expect("not ended")
        .unwrap();
    assert_eq!(ended.code(), tonic::Code::ResourceExhausted, "{ended}");
    assert!(
        ended.message().contains("held its own the longest"),
        "{ended}"
    );
    assert_eq!(plane.counts.bytes.ended(), 1);
    assert_eq!(plane.counts.bytes.held(), 600, "the newcomer's");
    let said = tokio::time::timeout(Duration::from_secs(5), told.recv())
        .await
        .expect("not told")
        .unwrap();
    assert_eq!((said.call, said.ended), (SUBSCRIBE, 1));
    assert!(said.peer.is_some(), "{said:?}");
    assert_eq!(
        plane.next().await,
        Heard::Closed(Some(ended.message().to_owned()))
    );
    // None held is ended but for room: the newcomer stays.
    let kept = tokio::time::timeout(Duration::from_millis(300), &mut second).await;
    assert!(kept.is_err(), "the newcomer was ended: {kept:?}");
    // Its caller gone, it holds nothing.
    drop(second_fed);
    until("the newcomer's let go of", || {
        plane.counts.bytes.held() == 0
    })
    .await;
    assert_eq!(plane.counts.bytes.ended(), 1);
    plane.signal();
    plane.join().await;
}

/// What the stream hears of its data planes waits in a queue as long as its caller makes
/// it, [`HEARD`], and a stream that finds it full reads no further until one is taken: a
/// data plane reporting without pause is held to its caller's pace, where every report was
/// kept, however many, in a queue with no end (#858). Nothing it says is lost, or heard out
/// of its order.
#[tokio::test(flavor = "multi_thread")]
async fn a_stream_waits_to_read_on_while_as_many_as_may_wait_are_heard() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    const REPORTS: usize = 300;
    let authority = Authority::new("stream");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let presented = credentials(&authority, &["control.test"]);
    let (_tls, accepting) = watch::channel(Arc::new(acceptor(&presented).unwrap()));
    let (_offers, offered) = watch::channel(Served::Anyone(None));
    let (_gateway, addresses) = watch::channel::<Option<Arc<[IpAddr]>>>(Some(Arc::from([])));
    // Heard by nobody, until the test takes from it.
    let (hearing, mut heard) = mpsc::channel(HEARD);
    let (stop, stopped) = oneshot::channel::<()>();
    let served = tokio::spawn(serve(
        listener,
        accepting,
        ListenerCounts::default(),
        Stalls::new(stalls::WITHIN, |_| {}),
        offered,
        addresses,
        hearing,
        async move {
            let _ = stopped.await;
        },
    ));
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
        .unwrap()
        .connect_with_connector(client::Dialler::new(&address, "control.test", &tls))
        .await
        .unwrap();
    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready().await.unwrap();
    // Each report told apart by the config it says was refused, and long enough that those
    // the stream does not read fill what the connection may leave unread.
    let report = |index: usize| {
        wire::FromDataPlane::from(&Report {
            refused: Some(Refusal {
                config: index.to_string(),
                why: "w".repeat(16 << 10),
            }),
            ..Report::default()
        })
    };
    let (up, sending) = mpsc::channel(1);
    let taken = Arc::new(AtomicUsize::new(0));
    let saying = {
        let taken = Arc::clone(&taken);
        tokio::spawn(async move {
            let hello = wire::FromDataPlane {
                said: Some(wire::Said::Hello(wire::Hello {
                    held: None,
                    config_version: CONFIG_VERSION,
                    oldest_config_version: CONFIG_VERSION,
                })),
            };
            up.send(hello).await.unwrap();
            for index in 0..REPORTS {
                up.send(report(index)).await.unwrap();
                taken.fetch_add(1, Ordering::Relaxed);
            }
            // Kept open, so that the stream ends only as the test has it.
            up
        })
    };
    let _down = grpc
        .streaming(
            tonic::Request::new(Received(sending)),
            http::uri::PathAndQuery::from_static(SUBSCRIBE),
            Prost::<wire::FromDataPlane, wire::ToDataPlane>::default(),
        )
        .await
        .unwrap()
        .into_inner();
    // As many wait as may, and the data plane's next are left with it: what it has handed
    // over stops short of all it has to say, and stays there.
    until("as many heard as may wait", || heard.len() == HEARD).await;
    let settled = async {
        let mut last = taken.load(Ordering::Relaxed);
        loop {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let now = taken.load(Ordering::Relaxed);
            if now == last {
                break now;
            }
            last = now;
        }
    };
    let handed = tokio::time::timeout(Duration::from_secs(5), settled)
        .await
        .expect("it never stopped saying");
    assert!(handed < REPORTS, "all {REPORTS} were read with none taken");
    assert_eq!(heard.len(), HEARD);
    // Taken, each is heard, in its order.
    let mut next = async || {
        tokio::time::timeout(Duration::from_secs(5), heard.recv())
            .await
            .expect("nothing heard")
            .expect("the server is gone")
            .1
    };
    assert!(matches!(next().await, Heard::Opened { .. }));
    for index in 0..REPORTS {
        let Heard::Reported(report) = next().await else {
            panic!("not a report");
        };
        let refused = report.refused.expect("a refusal");
        assert_eq!(refused.config, index.to_string());
    }
    assert_eq!(taken.load(Ordering::Relaxed), REPORTS);
    drop(saying.await.unwrap());
    assert_eq!(next().await, Heard::Closed(None));
    let _ = stop.send(());
    let left = tokio::time::timeout(Duration::from_secs(5), served)
        .await
        .expect("the server did not stop")
        .unwrap()
        .unwrap();
    assert_eq!(left, None);
}

/// On real sockets, a data plane that opens its stream and does not read it has the stream
/// cut once the message being written to it has had its time, counted, told and heard, and
/// is given no other stream on that connection; the turn it held passes to the data plane
/// that waited for it, which is sent the offer whole (#858). Left alone it held its offer
/// for good, and with as many as there are turns no other data plane was written to.
#[tokio::test(flavor = "multi_thread")]
async fn a_data_plane_that_does_not_read_is_cut_at_its_time_and_its_turn_passes() {
    let authority = Authority::new("stream");
    // One turn, and two seconds for a message: an offer whose certificate is more than
    // a caller that does not read leaves room for.
    let (tell, mut told) = mpsc::unbounded_channel();
    let counts = ListenerCounts {
        writes: writes::Turns::paced(
            1,
            |_| Duration::from_secs(2),
            move |late| {
                let _ = tell.send(late);
            },
        ),
        ..ListenerCounts::default()
    };
    let mut plane = Plane::counting(&credentials(&authority, &["control.test"]), counts);
    let mut large = config(80);
    let certificate = large.certificates.get_mut("shop/secure").unwrap();
    certificate.chain = "c".repeat(1 << 20);
    plane.offer(Offer::new(&large, None, &mut Versions::new(7)).unwrap());
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    // It grants the windows HTTP/2 starts with, and reads nothing of its stream.
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{}", plane.address))
        .unwrap()
        .initial_stream_window_size(65_535)
        .initial_connection_window_size(65_535)
        .connect_with_connector(client::Dialler::new(&plane.address, "control.test", &tls))
        .await
        .unwrap();
    let open = async || {
        let mut grpc = tonic::client::Grpc::new(channel.clone());
        grpc.ready().await.unwrap();
        let (up, sending) = mpsc::channel(1);
        up.send(prost::Message::decode(hello().as_slice()).unwrap())
            .await
            .unwrap();
        let opened = grpc.streaming(
            tonic::Request::new(Received(sending)),
            http::uri::PathAndQuery::from_static(SUBSCRIBE),
            Prost::<wire::FromDataPlane, wire::ToDataPlane>::default(),
        );
        let opened = tokio::time::timeout(Duration::from_secs(5), opened)
            .await
            .expect("no answer");
        opened.map(|response| (up, response.into_inner()))
    };
    let (_up, mut unread) = open().await.expect("served");
    assert!(matches!(plane.next().await, Heard::Opened { .. }));
    until("the certificate being written", || {
        plane.counts.writes.writing() == 1
    })
    .await;
    // Another data plane dials meanwhile, and waits its turn.
    let (mut running, _following) =
        follower(&plane.address, "control.test", tls.clone(), |_| false);
    until("the next waiting its turn", || {
        plane.counts.writes.waiting() == 1
    })
    .await;
    let late = tokio::time::timeout(Duration::from_secs(5), told.recv())
        .await
        .expect("not told")
        .unwrap();
    assert!(late.bytes > 1 << 20, "{late:?}");
    assert!(late.written < late.bytes, "{late:?}");
    assert_eq!((late.late, late.within), (1, Duration::from_secs(2)));
    assert!(late.peer.is_some(), "{late:?}");
    assert_eq!(plane.counts.writes.late(), 1);
    // Its turn is the next's: that data plane runs the offer, whole.
    assert_eq!(ran(&mut running).await, large);
    let closed = loop {
        if let Heard::Closed(Some(why)) = plane.next().await {
            break why;
        }
    };
    assert!(closed.contains("had not left in 2 s"), "{closed}");
    // Reading on, it finds its stream reset, part-way through the message.
    let reset = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match unread.message().await {
                Ok(Some(_)) => {}
                Ok(None) => panic!("ended as if all were well"),
                Err(status) => break status,
            }
        }
    })
    .await
    .expect("not reset");
    assert_ne!(reset.code(), tonic::Code::Ok, "{reset}");
    // And its connection is given no other stream.
    let again = open().await.expect_err("served again");
    assert_eq!(again.code(), tonic::Code::ResourceExhausted, "{again}");
    plane.signal();
    plane.join().await;
}

/// A call that says its messages are compressed is refused as gRPC's server refuses it,
/// `UNIMPLEMENTED`, saying what is taken: the stream reads its messages itself, and takes
/// none compressed.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_that_is_compressed_is_refused() {
    let authority = Authority::new("stream");
    let mut plane = Plane::start(&credentials(&authority, &["control.test"]), None).await;
    let tls = connector(&credentials(&authority, &["data-plane"])).unwrap();
    let mut channel = tonic::transport::Endpoint::from_shared(format!("http://{}", plane.address))
        .unwrap()
        .connect_with_connector(client::Dialler::new(&plane.address, "control.test", &tls))
        .await
        .unwrap();
    let request = http::Request::post(format!("http://{}{SUBSCRIBE}", plane.address))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("grpc-encoding", "gzip")
        .body(tonic::body::Body::empty())
        .unwrap();
    std::future::poll_fn(|cx| tower_service::Service::poll_ready(&mut channel, cx))
        .await
        .unwrap();
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        tower_service::Service::call(&mut channel, request),
    )
    .await
    .expect("no answer")
    .unwrap();
    let refused = Status::from_header_map(response.headers()).expect("no status");
    assert_eq!(refused.code(), tonic::Code::Unimplemented, "{refused}");
    assert!(refused.message().contains("gzip"), "{refused}");
    assert_eq!(response.headers()["grpc-accept-encoding"], "identity");
    plane.signal();
    plane.join().await;
}
