//! Where a request goes and why, worked out as the data plane would work it out, without
//! running one: what `edgerush explain` prints and `edgerush test` checks
//! ([22](../../../docs/22-explain-and-test.md)).
//!
//! The request is decided by the core the proxy runs, with its routing passed in: the
//! listener's router decides, and the router crate's walk over every match runs beside it on
//! the very request routed. The text is made from what that gives and from the config as
//! written.

use crate::asked::{Asked, Invalid, Said, Shown};
use edgerush_config::{
    BackendFilter, CertificateName, Compiled, CompiledApiKeys, CompiledLimit, CompiledListener,
    CompiledMethod, CompiledModel, CompiledRule, CompiledUsers, Compression, Config, ConfigError,
    EXTERNAL_TIMEOUT, EncodedSlash, ExternalAuth, ExternalProtocol, Filter, HeaderChanges, MatchId,
    Matches, PathChange, Protocol, RequestId, Rule, RuleAccess, RuleAuth, RuleMethod, Scheme,
    UrlRewrite, compile_with_matches,
};
use edgerush_filters::compression::{self, MIN_LENGTH};
use edgerush_proxy::Asked as Handshake;
use edgerush_proxy::way_back;
use edgerush_proxy::{
    CertificateRefusal, Change, Client, Decision, JwtKeys, KeyRefused, Rejection, decide_routed,
    resume,
};
use edgerush_router::{Explanation, Failure, Key, Seen, Verdict, Wanted, explain};
use http::header::{HeaderMap, HeaderValue};
use http::{Method, Version};
use std::net::IpAddr;
use std::sync::Arc;

/// A config as `explain` and `test` read it: compiled, with every listener's matches kept,
/// and its issuers' keys made BoringSSL's, as a data plane makes them.
#[derive(Debug)]
pub struct Snapshot {
    pub(crate) config: Config,
    pub(crate) compiled: Compiled,
    pub(crate) matches: Matches,
    pub(crate) keys: JwtKeys,
    /// The keys the key sets took and BoringSSL did not, set aside as a data plane sets
    /// them aside.
    pub(crate) refused: Vec<KeyRefused>,
}

/// Why a request could not be explained.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unexplained {
    /// A listener the config does not have.
    #[error("there is no listener {0}")]
    NoListener(String),
    /// A request to a `tcp` or `tls` listener, which takes connections.
    #[error("listener {0} is a {1} listener: it takes connections, not requests")]
    NotHttp(String, &'static str),
    /// A connection to an `http` or `https` listener, which takes requests.
    #[error("listener {0} is an {1} listener: it takes requests, not bare connections")]
    NotPassthrough(String, &'static str),
    /// A request or connection to a `udp` listener, which takes datagrams.
    #[error("listener {0} is a udp listener: it takes datagrams, not requests or connections")]
    Udp(String),
    /// A connection or datagrams that reach a route that says which clients may reach it,
    /// without the client.
    #[error("route {0} says which clients may reach it: say the client's address")]
    NoClient(String),
    /// Datagrams to a listener that is not `udp`.
    #[error("listener {0} is not a udp listener: it takes no datagrams of its own")]
    NotUdp(String),
    /// The request cannot be made into a head for the listener.
    #[error(transparent)]
    Invalid(#[from] Invalid),
    /// The walk named another winner than the router: a bug.
    #[error("explain and the router chose differently, which is a bug; please report it")]
    Disagreed,
    /// A request that reached a rule with auth without saying when it is asked: a token's
    /// times are checked against it ([22 §2](../../../docs/22-explain-and-test.md)).
    #[error(
        "the request reaches a rule with auth, which checks a token's times: say when it is asked (seconds since the epoch)"
    )]
    Untimed,
    /// A request that reached a rule asking a client certificate, on a listener that
    /// validates clients, without saying what its client showed
    /// ([22 §2](../../../docs/22-explain-and-test.md)).
    #[error(
        "the request reaches a rule asking a client certificate: say what its client showed (none, unverified, nameless, a uri or a dns name)"
    )]
    Uncertified,
    /// A request that reached a rule asking an external authorization service without
    /// saying what the service answers: nothing here asks one
    /// ([22 §2](../../../docs/22-explain-and-test.md)).
    #[error(
        "the request reaches a rule asking an authorization service, which is not asked here: say what it answers (allow, or deny and a 3xx or 4xx status)"
    )]
    Unasked,
}

impl Snapshot {
    /// Compiles `config` as the harness compiles it, keeping every listener's matches, and
    /// makes its issuers' keys BoringSSL's.
    ///
    /// # Errors
    ///
    /// Every problem the config has, as [`edgerush_config::compile`] gives them.
    pub fn new(config: Config) -> Result<Self, Vec<ConfigError>> {
        let (compiled, matches) = compile_with_matches(&config)?;
        let (keys, refused) = JwtKeys::of(compiled.issuers().iter().map(|issuer| &**issuer));
        Ok(Self {
            config,
            compiled,
            matches,
            keys,
            refused,
        })
    }

    /// The config, compiled.
    #[must_use]
    pub fn compiled(&self) -> &Compiled {
        &self.compiled
    }

    /// The listener called `name`, if there is one.
    #[must_use]
    pub fn listener(&self, name: &str) -> Option<&CompiledListener> {
        self.compiled
            .listeners()
            .iter()
            .find(|listener| listener.name == name)
    }

    /// Decides `asked` as `listener` would, with the walk beside its routing.
    ///
    /// # Errors
    ///
    /// For a listener that is not `http` or `https`, a request that cannot be its head, or
    /// a walk that disagrees with the router.
    pub fn explain<'s>(
        &'s self,
        listener: &'s CompiledListener,
        asked: &Asked,
    ) -> Result<Explained<'s>, Unexplained> {
        if listener.protocol == Protocol::Udp {
            return Err(Unexplained::Udp(listener.name.clone()));
        }
        if matches!(listener.protocol, Protocol::Tcp | Protocol::Tls) {
            return Err(Unexplained::NotHttp(
                listener.name.clone(),
                protocol_name(listener.protocol),
            ));
        }
        let Self {
            compiled,
            matches,
            keys,
            ..
        } = self;
        let mut head = asked.head(listener)?;
        let before = head.headers.clone();
        let id = match listener.request_id {
            RequestId::Generate => Some(STAND_IN_ID),
            RequestId::Pass => None,
        };
        let mut walk = None;
        let mut routed = None;
        let client = Client::new(asked.client);
        // Said where listeners share the port, and checked so by `head` above.
        let shared = listener.tls.as_ref().and_then(|tls| tls.shared_by.as_ref());
        if let (Some(shared), Some(sni)) = (shared, &asked.sni) {
            client.asked(Handshake::new(shared, sni.as_deref()));
        }
        // Said only for a listener that validates clients, and checked so by `head` above.
        if let Some(shown) = &asked.client_certificate {
            client.showed(Arc::new(shown.showed()));
        }
        // Asked only of a rule with auth, which checks a token's times against it.
        let mut asked_the_time = false;
        let mut clock = || {
            asked_the_time = true;
            asked.at.unwrap_or(0)
        };
        let decided = decide_routed(
            compiled,
            keys,
            listener,
            &mut head,
            &client,
            &mut draw,
            &mut clock,
            id.as_ref(),
            |request| {
                routed = listener.router.route(request).copied();
                walk = Some(Walk {
                    explanation: explain(
                        matches.of(&listener.name),
                        matches.claims_of(&listener.name),
                        request,
                    ),
                    path: request.path.to_owned(),
                    method: request.method.clone(),
                });
                routed
            },
        );
        if let Some(walk) = &walk
            && walk.explanation.chosen().map(|chosen| chosen.value.rule) != routed
        {
            return Err(Unexplained::Disagreed);
        }
        if asked_the_time && asked.at.is_none() {
            return Err(Unexplained::Untimed);
        }
        // Refused for showing none, which was never said: on a listener that validates
        // clients, what the client showed decides.
        let validates = listener
            .tls
            .as_ref()
            .is_some_and(|tls| tls.client_validation.is_some());
        if validates
            && asked.client_certificate.is_none()
            && matches!(
                decided,
                Err(Rejection::Certificate(CertificateRefusal::Missing))
            )
        {
            return Err(Unexplained::Uncertified);
        }
        // Its rule's service is not asked: what the request says it answers stands in. An
        // allow goes on as the data plane goes on, with what the service gave that the rule
        // copies; a denial is the answer.
        let decided = match decided {
            Ok(Decision::Check(checking)) => match &asked.external {
                None => return Err(Unexplained::Unasked),
                Some(Said::Allow(given)) => {
                    // What the allow changes, as the data plane reads it of the service.
                    let changes = checking
                        .rule(compiled)
                        .map(|(_, external)| Change::of_allow(external, given))
                        .unwrap_or_default();
                    resume(
                        compiled, listener, &mut head, &mut draw, *checking, &changes,
                    )
                }
                Some(Said::Deny(_)) => Ok(Decision::Check(checking)),
            },
            decided => decided,
        };
        Ok(Explained {
            snapshot: self,
            listener,
            asked: asked.clone(),
            walk,
            decided,
            before,
            after: head,
        })
    }
}

/// What the core made of a request, and the walk beside its routing.
#[derive(Debug)]
pub struct Explained<'s> {
    snapshot: &'s Snapshot,
    listener: &'s CompiledListener,
    asked: Asked,
    /// `None` if the request was refused before it was routed.
    walk: Option<Walk<'s>>,
    decided: Result<Decision<'s>, Rejection>,
    /// The fields as the request came with them, and as the upstream would be sent them.
    before: HeaderMap,
    after: http::request::Parts,
}

impl<'s> Explained<'s> {
    /// The explanation, as text.
    #[must_use]
    pub fn text(&self) -> String {
        let snapshot = self.snapshot;
        text(snapshot, self.listener, &self.asked, self)
    }

    /// The route the request was routed to, by name, and its rule as the config states it,
    /// with its position in the route; `None` for a request that was not routed.
    #[must_use]
    pub fn routed(&self) -> Option<(&'s str, &'s Rule, usize)> {
        let snapshot = self.snapshot;
        let id = self.walk.as_ref()?.explanation.chosen()?.value.rule;
        let route = snapshot.config.routes.get(id.route)?;
        Some((route.name.as_str(), route.rules.get(id.rule)?, id.rule))
    }

    /// What the core decided: where the request goes, or why the gateway answers it. A
    /// request its rule's service denied is left at [`Decision::Check`], its answer the
    /// service's ([`Self::denied`]).
    pub fn decided(&self) -> Result<&Decision<'s>, Rejection> {
        self.decided.as_ref().map_err(|rejection| *rejection)
    }

    /// The client's address, as the gateway works it out (03 §11): what the upstream is told
    /// of it, before the rule changes anything.
    fn client(&self) -> IpAddr {
        if let Ok(Decision::Forward(forward)) = &self.decided {
            return forward.client;
        }
        self.after
            .headers
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok()?.parse().ok())
            .unwrap_or(self.asked.client)
    }

    /// The status its rule's external service denied it with, as the request said it would,
    /// where it reached one that did.
    #[must_use]
    pub fn denied(&self) -> Option<http::StatusCode> {
        match (&self.decided, &self.asked.external) {
            (Ok(Decision::Check(_)), Some(Said::Deny(status))) => Some(*status),
            _ => None,
        }
    }

    /// Whether the request is a gRPC call, or one its rule makes of a grpc-web call, which
    /// is answered as gRPC answers and is never compressed whole.
    pub(crate) fn is_call(&self) -> bool {
        let native =
            |version| way_back::is_grpc_call(version, &self.asked.method, &self.after.headers);
        // Bridged, it is a native call's head that goes upstream, in whatever version it came.
        let bridges = self.routed().is_some_and(|(_, rule, _)| {
            rule.forward
                .as_ref()
                .is_some_and(|forward| forward.grpc_web)
        });
        way_back::is_grpc_call(self.asked.protocol, &self.asked.method, &self.before)
            || (bridges && native(Version::HTTP_2))
    }

    /// The head as the upstream would be sent it, for a request that goes to one.
    #[must_use]
    pub fn upstream(&self) -> &http::request::Parts {
        &self.after
    }
}

#[derive(Debug)]
struct Walk<'c> {
    explanation: Explanation<'c, MatchId>,
    /// The path routed on, normalised.
    path: String,
    method: Method,
}

/// The ID a listener that generates them gives the request explained: a UUIDv7 of time 0,
/// in place of a random one ([22 §3](../../../docs/22-explain-and-test.md)).
pub const STAND_IN_ID: HeaderValue =
    HeaderValue::from_static("00000000-0000-7000-8000-000000000000");

/// The core's random draw: always the first of what it draws among. What a rule draws
/// among is shown whole.
fn draw() -> u64 {
    0
}

/// The explanation, as text.
fn text(
    snapshot: &Snapshot,
    listener: &CompiledListener,
    asked: &Asked,
    outcome: &Explained<'_>,
) -> String {
    let Snapshot {
        config, compiled, ..
    } = snapshot;
    let mut sni = match &asked.sni {
        None => String::new(),
        Some(None) => "  no SNI".to_owned(),
        Some(Some(name)) => format!("  SNI {name}"),
    };
    if let Some(shown) = &asked.client_certificate {
        sni.push_str(&format!("  {shown}"));
    }
    let mut lines = vec![
        format!(
            "{} ({})  {} {}  {}  from {}{sni}",
            listener.name,
            protocol_name(listener.protocol),
            asked.method,
            asked.url(),
            version_name(asked.protocol),
            asked.client
        ),
        String::new(),
    ];
    let label = |id: MatchId| {
        format!(
            "{} rule {} match {}",
            compiled.route_name(id.rule.route).unwrap_or("?"),
            id.rule.rule,
            id.position
        )
    };
    let chosen = outcome
        .walk
        .as_ref()
        .and_then(|walk| walk.explanation.chosen())
        .map(|chosen| chosen.value);
    match &outcome.walk {
        None => lines.push("  refused before it is routed".to_owned()),
        Some(walk) => {
            // Said only of a path that had some: what the verdicts below call the path
            // is then not the one asked for.
            if listener.path_parameters == edgerush_router::PathParameters::Ignore
                && asked.target.path().contains(';')
            {
                lines.push(format!(
                    "  path parameters ignored: routed as {}",
                    walk.path
                ));
            }
            let considered = &walk.explanation.considered;
            let width = considered
                .iter()
                .map(|considered| label(considered.route_match.value).len())
                .max()
                .unwrap_or(0);
            for considered in considered {
                let marker = if matches!(considered.verdict, Verdict::Chosen) {
                    '→'
                } else {
                    ' '
                };
                let why = verdict(
                    &considered.verdict,
                    &walk.path,
                    &walk.method,
                    chosen.map(&label),
                    "match",
                );
                lines.push(format!(
                    "{marker} {:<width$}  {why}",
                    label(considered.route_match.value)
                ));
            }
            if considered.is_empty() {
                lines.push("  no match is for this host".to_owned());
            }
            if walk.explanation.claimed > 0 {
                lines.push(
                    "  a route of no rules claims this host, and serves nothing on it".to_owned(),
                );
            }
            match walk.explanation.other_hosts {
                0 => {}
                1 => lines.push("  1 match for other hosts".to_owned()),
                many => lines.push(format!("  {many} matches for other hosts")),
            }
        }
    }
    lines.push(String::new());

    let rule = chosen.and_then(|id| {
        let rule = config.routes.get(id.rule.route)?.rules.get(id.rule.rule)?;
        Some((id, rule))
    });
    if let Some((id, rule)) = rule {
        lines.push(format!("{:<10}{}", "rule", label(id)));
        field(&mut lines, "filters", filters(rule));
        if let Some(paths) = &rule.paths {
            let said = match paths.encoded_slash {
                EncodedSlash::Keep => "encoded slash kept",
                EncodedSlash::Refuse => "encoded slash refused",
            };
            field(&mut lines, "paths", vec![said.to_owned()]);
        }
        if let Some(access) = &rule.access {
            field(
                &mut lines,
                "access",
                access_said(config, access, outcome.client()),
            );
        }
        if let Some(auth) = &rule.auth {
            let mut said = auth_said(snapshot, listener, rule, auth, asked);
            if matches!(outcome.decided, Ok(Decision::Preflight(_))) {
                said.insert(
                    0,
                    "not asked: a preflight, which the rule's cors answers".to_owned(),
                );
            }
            field(&mut lines, "auth", said);
        }
        if let Some(cors) = rule.cors.as_ref().and_then(|name| config.cors.get(name)) {
            let origins = if cors.allow_origins.is_empty() {
                "none".to_owned()
            } else {
                cors.allow_origins.join(", ")
            };
            let mut said = vec![format!("origins {origins}")];
            // Whether this request's origin is one of them, as its answer will say.
            if let Some(checked) = compiled.rule(id.rule).and_then(|rule| rule.cors.as_deref()) {
                let fields: HeaderMap = asked.headers.iter().cloned().collect();
                let origins: Vec<&HeaderValue> =
                    fields.get_all(http::header::ORIGIN).iter().collect();
                said.push(match origins.as_slice() {
                    [] => "the request says no origin".to_owned(),
                    [origin] => {
                        let allowed = edgerush_proxy::cors::allow_origin(checked, &fields);
                        format!(
                            "origin {}: {}",
                            String::from_utf8_lossy(origin.as_bytes()),
                            if allowed.is_some() {
                                "allowed"
                            } else {
                                "not allowed"
                            }
                        )
                    }
                    _ => "the request says more than one origin: not allowed".to_owned(),
                });
            }
            field(&mut lines, "cors", said);
        }
        if let Some(compression) = &rule.compression {
            field(
                &mut lines,
                "compress",
                compression_said(compression, outcome),
            );
        }
        if let Some(forward) = &rule.forward {
            if let Some(timeouts) = &forward.timeouts {
                let stated = [
                    ("request", timeouts.request_ms),
                    ("backend request", timeouts.backend_request_ms),
                    ("tunnel idle", timeouts.tunnel_idle_ms),
                ];
                let said: Vec<String> = stated
                    .iter()
                    .filter_map(|(what, ms)| Some(format!("{what} {}", millis((*ms)?))))
                    .collect();
                field(&mut lines, "timeouts", vec![said.join(", ")]);
            }
            if let Some(retry) = &forward.retry {
                let mut on: Vec<String> = retry.http_statuses.iter().map(u16::to_string).collect();
                on.extend(retry.grpc_statuses.iter().cloned());
                if retry.on_timeout {
                    on.push("timeout".to_owned());
                }
                let said = format!(
                    "{} more on {}, backoff {} to {} ms",
                    retry.attempts,
                    if on.is_empty() {
                        "nothing".to_owned()
                    } else {
                        on.join(", ")
                    },
                    retry.backoff_base_ms,
                    retry.backoff_max_ms
                );
                field(&mut lines, "retry", vec![said]);
            }
        }
    }
    match &outcome.decided {
        Ok(Decision::Forward(forward)) => {
            let target = outcome
                .after
                .uri
                .path_and_query()
                .map_or("/", http::uri::PathAndQuery::as_str);
            let mut upstream = vec![format!("{} {target}", outcome.after.method)];
            upstream.extend(changes(&outcome.before, &outcome.after.headers));
            let backends = rule
                .and_then(|(_, rule)| rule.forward.as_ref())
                .map_or(&[][..], |forward| &forward.backends);
            // What a backend's own filters do is done for it alone, so which one this is of
            // matters: the draw is always the first with a share.
            if backends.iter().any(|backend| !backend.filters.is_empty())
                && let Some(first) = backends.iter().find(|backend| backend.weight > 0)
            {
                upstream.push(format!(
                    "as sent to {first}, the first of its backends with a share"
                ));
            }
            field(&mut lines, "upstream", upstream);
            if let Some(opening) = &forward.websocket {
                let how = match opening {
                    edgerush_proxy::Opening::Upgrade(_) => "opening, by HTTP/1.1's upgrade",
                    edgerush_proxy::Opening::Connect => "opening, by an extended CONNECT",
                };
                field(&mut lines, "websocket", vec![how.to_owned()]);
            }
            if let Some((_, rule)) = rule {
                let names: Vec<String> = backends.iter().map(ToString::to_string).collect();
                let mut said = vec![names.join(", ")];
                for backend in backends {
                    said.extend(backend.filters.iter().map(|filter| {
                        let filter = match filter {
                            BackendFilter::RequestHeaderModifier(changes) => {
                                request_headers(changes)
                            }
                            BackendFilter::ResponseHeaderModifier(changes) => {
                                response_headers(changes)
                            }
                            BackendFilter::UrlRewrite(rewrite) => url_rewrite(rewrite),
                        };
                        format!("{backend}: {filter}")
                    }));
                }
                field(&mut lines, "backends", said);
                let mirrors: Vec<String> = rule
                    .filters
                    .iter()
                    .filter_map(|filter| match filter {
                        Filter::RequestMirror(mirror) => Some(format!(
                            "{} ({}/{})",
                            mirror.upstream, mirror.fraction.numerator, mirror.fraction.denominator
                        )),
                        _ => None,
                    })
                    .collect();
                let mirrors = if mirrors.is_empty() {
                    "none".to_owned()
                } else {
                    mirrors.join(", ")
                };
                field(&mut lines, "mirrors", vec![mirrors]);
            }
            // A rule under no limit says nothing of limits.
            if !forward.rule.limits.is_empty() {
                let under: Vec<String> = limits_under(forward)
                    .map(|limit| {
                        let dry_run = if limit.dry_run { ", a dry run" } else { "" };
                        let model = match &limit.model {
                            CompiledModel::Bucket { rate, burst } => {
                                format!("{rate}, a bucket of {burst}")
                            }
                            CompiledModel::FixedWindow { window } => {
                                format!("{} in each {window} window", limit.count)
                            }
                            CompiledModel::RollingWindow { window, slots } => {
                                format!("{} in any {window}, in {slots} slots", limit.count)
                            }
                        };
                        format!("{} ({model}{dry_run})", limit.name)
                    })
                    .collect();
                let under = if under.is_empty() {
                    "none of the rule's applies".to_owned()
                } else {
                    under.join(", ")
                };
                // Checked, and named as in any mode, but enforced in none (07 §1).
                let under = if compiled.rate_limiting().enforces() {
                    under
                } else {
                    format!("{under}; rate limiting is off, none enforced")
                };
                field(&mut lines, "limits", vec![under]);
            }
            // What the token established, as a limit keyed by it counts the request.
            if let Some(verified) = &forward.verified {
                field(&mut lines, "passed", passed(forward.rule, verified));
            }
            // And the API key's caller or the user, by name, never the credential.
            let passed = match forward
                .rule
                .auth
                .as_ref()
                .and_then(|auth| auth.method.as_ref())
            {
                Some(CompiledMethod::ApiKey { keys, .. }) => forward
                    .caller
                    .and_then(|at| keys.name(at))
                    .map(|name| format!("api key of {name}")),
                Some(CompiledMethod::Basic { users, .. }) => forward
                    .caller
                    .and_then(|at| users.name(at))
                    .map(|name| format!("user {name}")),
                _ => None,
            };
            if let Some(passed) = passed {
                field(&mut lines, "passed", vec![passed]);
            }
            // And the name its client certificate gave it, where its rule asked one.
            let certified = forward
                .rule
                .auth
                .as_ref()
                .is_some_and(|auth| auth.client_certificate.is_some());
            if certified
                && let Some(Shown::Uri(name) | Shown::Dns(name)) = &asked.client_certificate
            {
                field(
                    &mut lines,
                    "passed",
                    vec![format!("client certificate {name}")],
                );
            }
        }
        Ok(Decision::Redirect(redirected)) => {
            let location = String::from_utf8_lossy(redirected.location.as_bytes());
            let said = format!("{} to {location}", redirected.status.as_u16());
            field(&mut lines, "redirect", vec![said]);
        }
        Ok(Decision::Check(_)) => {
            let status = outcome.denied().map_or(0, |status| status.as_u16());
            let said = format!("{status} auth_external_denied, the service's own answer");
            field(&mut lines, "answer", vec![said]);
        }
        // A preflight's answer, with every header its rule's CORS gives it.
        Ok(Decision::Preflight(preflighted)) => {
            let mut answer = http::Response::new(());
            if let Some(cors) = &preflighted.rule.cors {
                // A map takes every field it is given: nothing fails.
                let _made = edgerush_proxy::way_back::preflight_answer(
                    &mut answer,
                    cors,
                    &preflighted.preflight,
                );
            }
            let mut said = vec![format!(
                "{} {}",
                answer.status().as_u16(),
                preflighted.preflight.reason()
            )];
            said.extend(answer.headers().iter().map(|(name, value)| {
                format!("{name}: {}", String::from_utf8_lossy(value.as_bytes()))
            }));
            field(&mut lines, "answer", said);
        }
        Err(rejection) => {
            let said = format!("{} {}", rejection.status().as_u16(), rejection.reason());
            field(&mut lines, "answer", vec![said]);
        }
    }
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

/// Which of a rule's answers are compressed, and whether this request's may be: what its
/// answer is then decides, which only a test can say.
fn compression_said(compression: &Compression, outcome: &Explained<'_>) -> Vec<String> {
    let types = compression.content_types.as_ref().map_or_else(
        || "HTML, CSS, plain text, JavaScript, JSON, XML and SVG".to_owned(),
        |types| types.join(", "),
    );
    let least = compression.min_length.unwrap_or(MIN_LENGTH);
    let mut said = vec![format!("{types}, from {least} bytes")];
    if let Ok(Decision::Forward(forward)) = &outcome.decided {
        said.push(if outcome.is_call() {
            "not this answer: the request is a gRPC call".to_owned()
        } else if forward.websocket.is_some() {
            "not this answer: the request opens a WebSocket".to_owned()
        } else {
            let certified = outcome.asked.client_certificate.as_ref();
            let certified = certified.is_some_and(|shown| *shown != Shown::None);
            match compression::asked(outcome.asked.protocol, &outcome.before, certified) {
                Ok(coding) => format!("this answer: {}, if it is one of those", coding.name()),
                Err(why) => format!("not this answer: {why}"),
            }
        });
    }
    said
}

/// What a request's token established under `rule`, a line each: its principal, and each
/// claim the rule's limits read, as a limit keyed by one counts the request.
fn passed(rule: &CompiledRule, verified: &edgerush_jwt::Verified) -> Vec<String> {
    let mut said = vec![match verified.principal() {
        Some((issuer, subject)) => format!("principal {issuer}/{subject}"),
        None => "no subject, so no principal".to_owned(),
    }];
    if let Some(CompiledMethod::Jwt { claims, .. }) =
        rule.auth.as_ref().and_then(|auth| auth.method.as_ref())
    {
        for (at, name) in claims.iter().enumerate() {
            said.push(match verified.claim(at) {
                Some(value) => format!("claims[{name:?}] {value:?}"),
                None => format!("claims[{name:?}] not stated as a text"),
            });
        }
    }
    said
}

/// What each list a rule's access names makes of `client`, a line each, those it denies
/// first, as the data plane looks at them; or why it cannot be served.
pub(crate) fn access_said(config: &Config, access: &RuleAccess, client: IpAddr) -> Vec<String> {
    if let Some(why) = &access.invalid {
        return vec![format!("cannot be served: {why}")];
    }
    let denied = access.deny.iter().map(|name| ("denies", name));
    let allowed = access.allow.iter().map(|name| ("allows", name));
    denied
        .chain(allowed)
        .map(|(what, name)| {
            let inside = config
                .address_lists
                .get(name)
                .and_then(|ranges| ranges.list().ok())
                .is_some_and(|list| list.contains(client));
            let is = if inside { "is" } else { "is not" };
            format!("{what} {name}: {client} {is} in it")
        })
        .collect()
}

/// What a rule's auth asks of a request on `listener`, a line each: the client certificate
/// it takes, whether the listener asks for one; the issuers it trusts, with their keys and
/// those set aside, or the header and the set of its API keys, and whether the credential
/// goes on.
fn auth_said(
    snapshot: &Snapshot,
    listener: &CompiledListener,
    rule: &Rule,
    auth: &RuleAuth,
    asked: &Asked,
) -> Vec<String> {
    let mut said = methods_said(snapshot, listener, rule, auth);
    if let Some(external) = &auth.external {
        said.extend(external_said(external, asked.external.as_ref()));
    }
    said
}

/// What a rule's external authorization asks, last, and what the request says its service
/// answers.
fn external_said(external: &ExternalAuth, answered: Option<&Said>) -> Vec<String> {
    let http = external.http.clone().unwrap_or_default();
    let timeout = external
        .timeout_ms
        .unwrap_or(u64::try_from(EXTERNAL_TIMEOUT.as_millis()).unwrap_or(u64::MAX));
    let (over, path) = match external.protocol {
        ExternalProtocol::Http => (
            "http",
            http.path
                .clone()
                .map_or(String::new(), |prefix| format!(", its path after {prefix}")),
        ),
        ExternalProtocol::Grpc => ("grpc (envoy.service.auth.v3)", String::new()),
    };
    let mut said = vec![format!(
        "external, asked last: {} over {over} within {}{path}",
        external.upstream,
        millis(timeout)
    )];
    let lower = |names: &[String]| -> Vec<String> {
        names.iter().map(|name| name.to_ascii_lowercase()).collect()
    };
    let sent = match external.protocol {
        ExternalProtocol::Http => {
            let mut sent = vec!["host".to_owned(), "authorization".to_owned()];
            sent.extend(lower(&http.allowed_headers));
            sent.join(", ")
        }
        ExternalProtocol::Grpc => {
            let listed = external
                .grpc
                .as_ref()
                .map_or(&[][..], |grpc| &grpc.allowed_headers[..]);
            if listed.is_empty() {
                "the request described, all its headers".to_owned()
            } else {
                format!(
                    "the request described, its headers {}",
                    lower(listed).join(", ")
                )
            }
        }
    };
    let body = match external.forward_body.map_or(0, |body| body.max_size) {
        0 => String::new(),
        most => format!(", and the body up to {most} bytes (a longer one 413)"),
    };
    said.push(format!("  sends {sent}{body}"));
    if external.protocol == ExternalProtocol::Grpc {
        said.push(
            "  makes the changes its allow says, but to the gateway's own headers".to_owned(),
        );
    }
    if !http.allowed_response_headers.is_empty() {
        let copied: Vec<String> = http
            .allowed_response_headers
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        said.push(format!(
            "  copies {} from its allow, the client's own taken off",
            copied.join(", ")
        ));
    }
    if let Some(answered) = answered {
        said.push(format!("  the service {answered}, as the request says"));
    }
    said
}

/// What a rule's client certificate and method ask.
fn methods_said(
    snapshot: &Snapshot,
    listener: &CompiledListener,
    rule: &Rule,
    auth: &RuleAuth,
) -> Vec<String> {
    if let Some(why) = auth.invalid_why() {
        return vec![format!("cannot be served: {why}")];
    }
    let mut said = Vec::new();
    if let Some(certificate) = &auth.client_certificate {
        let taken = match certificate.names.as_deref() {
            None => "any certificate the listener verifies".to_owned(),
            Some(names) => {
                let names: Vec<String> = names
                    .iter()
                    .map(|name| match name {
                        CertificateName::Hostname(host) => host.clone(),
                        CertificateName::Uri(uri) => uri.clone(),
                        CertificateName::UriPrefix(prefix) => format!("{prefix}…"),
                    })
                    .collect();
                format!("a certificate of {}", names.join(", "))
            }
        };
        said.push(format!("client certificate: {taken}"));
        if listener
            .tls
            .as_ref()
            .is_none_or(|tls| tls.client_validation.is_none())
        {
            said.push("the listener validates no clients, so every request answers 403".to_owned());
        }
    }
    let to_https = listener.protocol == Protocol::Http
        && rule
            .redirect
            .as_ref()
            .is_some_and(|redirect| redirect.scheme == Some(Scheme::Https));
    if to_https {
        said.push("not asked: plain HTTP sent to https".to_owned());
    }
    let jwt = match &auth.method {
        Some(RuleMethod::Jwt(jwt)) => jwt,
        Some(RuleMethod::ApiKey(api_key)) => {
            let held = snapshot
                .config
                .api_keys
                .get(&api_key.keys)
                .and_then(|text| CompiledApiKeys::parse(text).ok())
                .map_or(0, |keys| keys.len());
            let keys = match held {
                0 => "no keys, so every request answers 401".to_owned(),
                1 => "1 key".to_owned(),
                many => format!("{many} keys"),
            };
            said.push(format!(
                "api key in {}, of {}: {keys}",
                api_key.header.to_ascii_lowercase(),
                api_key.keys
            ));
            said.push(
                if api_key.forward_key {
                    "the key goes on to the backend"
                } else {
                    "the key is taken off"
                }
                .to_owned(),
            );
            return said;
        }
        Some(RuleMethod::Basic(basic)) => {
            let held = snapshot
                .config
                .users
                .get(&basic.users)
                .and_then(|text| CompiledUsers::parse(text).ok())
                .map_or(0, |users| users.len());
            let users = match held {
                0 => "no users, so every request answers 401".to_owned(),
                1 => "1 user".to_owned(),
                many => format!("{many} users"),
            };
            said.push(format!(
                "basic, of {}: {users}, realm {:?}",
                basic.users, basic.realm
            ));
            said.push(
                if basic.forward_credentials {
                    "the credentials go on to the backend"
                } else {
                    "the credentials are taken off"
                }
                .to_owned(),
            );
            return said;
        }
        Some(RuleMethod::Invalid { .. }) | None => return said,
    };
    let compiled = &snapshot.compiled;
    for name in &jwt.issuers {
        let Some(issuer) = (0..compiled.issuers().len())
            .find(|id| compiled.issuer_name(*id) == Some(name.as_str()))
            .and_then(|id| compiled.issuers().get(id))
        else {
            continue;
        };
        let audiences = if issuer.audiences().is_empty() {
            "any audience".to_owned()
        } else {
            format!("for {}", issuer.audiences().join(", "))
        };
        let keys = match issuer.keys() {
            None => "keys not known yet, its tokens 503".to_owned(),
            Some(keys) => match keys.keys().len() {
                1 => "1 key".to_owned(),
                many => format!("{many} keys"),
            },
        };
        said.push(format!(
            "jwt {name}: {}, {audiences}, {keys}",
            issuer.issuer()
        ));
        if snapshot.keys.none_taken(issuer.id()) {
            said.push("  BoringSSL takes none of its keys: its tokens answer 503".to_owned());
        }
        for aside in issuer.keys().iter().flat_map(|keys| keys.set_aside()) {
            said.push(format!("  set aside: {aside}"));
        }
        for refused in snapshot
            .refused
            .iter()
            .filter(|refused| refused.issuer == issuer.issuer())
        {
            let kid = refused
                .kid
                .as_ref()
                .map_or(String::new(), |kid| format!(" (kid {kid:?})"));
            said.push(format!(
                "  set aside by BoringSSL: usable key {}{kid}: {}",
                refused.key, refused.why
            ));
        }
    }
    let trusted: Vec<usize> = jwt
        .issuers
        .iter()
        .filter_map(|name| {
            (0..compiled.issuers().len())
                .find(|id| compiled.issuer_name(*id) == Some(name.as_str()))
        })
        .collect();
    if trusted.iter().all(|id| snapshot.keys.none_taken(*id)) {
        said.push("none of its issuers can be served: the rule answers 500".to_owned());
    }
    said.push(
        if jwt.forward_token {
            "the token goes on to the backend"
        } else {
            "the token is taken off"
        }
        .to_owned(),
    );
    said
}

/// The rate limits a forwarded request is under, of its rule's, in the order they are
/// decided.
pub(crate) fn limits_under<'a>(
    forward: &'a edgerush_proxy::Forward<'_>,
) -> impl Iterator<Item = &'a CompiledLimit> {
    forward
        .rule
        .limits
        .iter()
        .enumerate()
        .filter(|(at, _)| {
            1_u64
                .checked_shl(u32::try_from(*at).unwrap_or(u32::MAX))
                .is_some_and(|bit| forward.limited & bit != 0)
        })
        .map(|(_, limit)| &**limit)
}

/// Adds a field of the rule's: its name, then its lines beside it.
pub(crate) fn field(lines: &mut Vec<String>, name: &str, said: Vec<String>) {
    for (at, line) in said.into_iter().enumerate() {
        let name = if at == 0 { name } else { "" };
        lines.push(format!("{name:<10}{line}").trim_end().to_owned());
    }
}

/// Why a match did or did not take the request.
/// Why something the walk ranked did or did not take what was asked, by the `path` and
/// `method` routed on; `what` it is (a match, a route), and the label of the one `chosen`.
pub(crate) fn verdict(
    verdict: &Verdict<'_>,
    path: &str,
    method: &Method,
    chosen: Option<String>,
    what: &str,
) -> String {
    match verdict {
        Verdict::Chosen => "chosen".to_owned(),
        Verdict::Outranked(key) => {
            let key = match key {
                Key::Host => "host",
                Key::Path => "path",
                Key::Method => "method",
                Key::Headers => "headers",
                Key::Query => "query",
                Key::Order => "order",
            };
            format!("outranked by {} ({key})", chosen.unwrap_or_default())
        }
        Verdict::Overshadowed { by } => {
            format!("{by} claims this host, and this {what}'s hostname does not fall through")
        }
        Verdict::Failed(failure) => match failure {
            Failure::Path(pattern) => {
                if pattern.is_regex() {
                    format!("path {path} does not match {}", pattern.as_str())
                } else if pattern.is_grpc_method() {
                    format!("path {path} does not call method {}", pattern.as_str())
                } else if pattern.is_prefix() {
                    let prefix = if pattern.as_str().is_empty() {
                        "/"
                    } else {
                        pattern.as_str()
                    };
                    format!("path {path} is not under {prefix}")
                } else {
                    format!("path {path} is not {}", pattern.as_str())
                }
            }
            Failure::Method(wanted) => format!("method {method}, wanted {wanted}"),
            Failure::Header { predicate, seen } => {
                let name = predicate.name().as_str();
                format!(
                    "{}, wanted {}",
                    seen_as("header", name, seen),
                    wanted(predicate.wanted())
                )
            }
            Failure::Query { predicate, seen } => {
                let name = String::from_utf8_lossy(predicate.name());
                format!(
                    "{}, wanted {}",
                    seen_as("query", &name, seen),
                    wanted(predicate.wanted())
                )
            }
        },
    }
}

/// What a request has for a header or query parameter.
fn seen_as(kind: &str, name: &str, seen: &Seen) -> String {
    match seen {
        Seen::Absent => format!("{kind} {name} absent"),
        Seen::Value(value) => format!("{kind} {name}: {}", quoted(value)),
        Seen::Undecodable(raw) => format!("{kind} {name}: {} cannot be decoded", quoted(raw)),
    }
}

fn wanted(wanted: Wanted<'_>) -> String {
    match wanted {
        Wanted::Exact(value) => quoted(value),
        Wanted::Regex(pattern) => format!("a match for {}", quoted(pattern.as_bytes())),
    }
}

/// Bytes in quotes, anything but printable ASCII escaped.
fn quoted(bytes: &[u8]) -> String {
    format!("\"{}\"", bytes.escape_ascii())
}

/// Each header the core added, changed or took away: what it had taken away, then what it
/// has, in the order the upstream is sent them.
fn changes(before: &HeaderMap, after: &HeaderMap) -> Vec<String> {
    let line = |sign: char, name: &http::HeaderName, value: &HeaderValue| {
        format!("{sign} {name}: {}", value.as_bytes().escape_ascii())
    };
    let mut lines = Vec::new();
    for name in after.keys() {
        let had: Vec<&HeaderValue> = before.get_all(name).iter().collect();
        let has: Vec<&HeaderValue> = after.get_all(name).iter().collect();
        if had != has {
            lines.extend(had.into_iter().map(|value| line('-', name, value)));
            lines.extend(has.into_iter().map(|value| line('+', name, value)));
        }
    }
    for name in before.keys().filter(|name| !after.contains_key(*name)) {
        lines.extend(
            before
                .get_all(name)
                .iter()
                .map(|value| line('-', name, value)),
        );
    }
    lines
}

/// The rule's filters, a line each, in the order they are written.
fn filters(rule: &Rule) -> Vec<String> {
    if rule.filters.is_empty() {
        return vec!["none".to_owned()];
    }
    rule.filters
        .iter()
        .map(|filter| match filter {
            Filter::RequestHeaderModifier(changes) => request_headers(changes),
            Filter::ResponseHeaderModifier(changes) => response_headers(changes),
            Filter::RequestMirror(mirror) => format!(
                "request_mirror: {} ({}/{})",
                mirror.upstream, mirror.fraction.numerator, mirror.fraction.denominator
            ),
            Filter::UrlRewrite(rewrite) => url_rewrite(rewrite),
        })
        .collect()
}

fn request_headers(changes: &HeaderChanges) -> String {
    format!("request_header_modifier: {}", header_changes(changes))
}

fn response_headers(changes: &HeaderChanges) -> String {
    format!("response_header_modifier: {}", header_changes(changes))
}

fn url_rewrite(rewrite: &UrlRewrite) -> String {
    let mut said = Vec::new();
    if let Some(host) = &rewrite.host {
        said.push(format!("host {host}"));
    }
    if let Some(path) = &rewrite.path {
        said.push(path_change(path));
    }
    format!("url_rewrite: {}", said.join(", "))
}

fn header_changes(changes: &HeaderChanges) -> String {
    let pairs = |headers: &[edgerush_config::Header]| {
        headers
            .iter()
            .map(|header| format!("{}: {}", header.name, header.value))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut said = Vec::new();
    if !changes.set.is_empty() {
        said.push(format!("set {}", pairs(&changes.set)));
    }
    if !changes.add.is_empty() {
        said.push(format!("add {}", pairs(&changes.add)));
    }
    if !changes.remove.is_empty() {
        said.push(format!("remove {}", changes.remove.join(", ")));
    }
    said.join("; ")
}

fn path_change(change: &PathChange) -> String {
    match change {
        PathChange::ReplaceFull(path) => format!("path replace_full {path}"),
        PathChange::ReplacePrefix(path) => format!("path replace_prefix {path}"),
    }
}

fn millis(ms: u64) -> String {
    if ms == 0 {
        "no limit".to_owned()
    } else {
        format!("{ms} ms")
    }
}

/// What a listener of `protocol` is called in the config.
#[must_use]
pub fn protocol_name(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Http => "http",
        Protocol::Https => "https",
        Protocol::Tcp => "tcp",
        Protocol::Tls => "tls",
        Protocol::Udp => "udp",
    }
}

fn version_name(version: Version) -> &'static str {
    match version {
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2",
        _ => "HTTP/3",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asked;

    /// Every kind of verdict and outcome: precedence by host, path and method; a header
    /// against a regex; a query decoded; a hostname that does not fall through; a redirect,
    /// a rewrite, a mirror, timeouts and a retry; a WebSocket; a rule with nowhere to send;
    /// a listener that passes request IDs on; and a `tcp` listener.
    const CONFIG: &str = r#"listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [Forwarded, X-Real-IP, "X-Forwarded-*"] }, request_id: generate }
  passing: { address: "[::]:8081", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: pass }
  ignoring: { address: "[::]:8082", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: pass, path_parameters: ignore }
  db: { address: "[::]:5432", protocol: tcp, proxy_protocol: off }
routes:
  - name: shop
    listeners: [web]
    hostnames:
      - { name: shop.example.com, falls_through: true }
    rules:
      - matches:
          - path: { prefix: /cart }
        filters:
          - type: request_header_modifier
            set: [{ name: X-Gateway, value: edgerush }]
            remove: [x-debug]
          - { type: request_mirror, upstream: shadow, fraction: { numerator: 1, denominator: 10 } }
        forward:
          backends:
            - { upstream: cart, weight: 9 }
            - { upstream: cart-canary, weight: 1 }
          timeouts: { request_ms: 5000, backend_request_ms: 1000 }
          retry: { attempts: 2, http_statuses: [502, 503], on_timeout: true, backoff_base_ms: 25, backoff_max_ms: 250 }
      - matches:
          - path: { exact: /closed }
        redirect: { status: 301, path: { replace_full: /open }, query: keep }
      - matches:
          - path: { prefix: /search }
            query: [{ name: q, value: { exact: "a b" } }]
        forward: { backends: [{ upstream: api, weight: 1 }] }
      - matches:
          - path: { regex: "/v[0-9]+/.*" }
            headers: [{ name: X-Env, value: { regex: "canary|beta" } }]
          - path: { prefix: /admin }
            method: POST
        filters:
          - { type: url_rewrite, host: api.internal, path: { replace_full: /api } }
        forward: { backends: [{ upstream: api, weight: 1 }] }
      - matches:
          - path: { prefix: /chat }
        forward: { backends: [{ upstream: chat, weight: 1 }] }
  - name: wild
    listeners: [web]
    hostnames: [{ name: "*.example.com", wildcard: any_labels, falls_through: false }]
    rules:
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: fallback, weight: 1 }] }
  - name: passed
    listeners: [passing, ignoring]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /git } }]
        paths: { encoded_slash: keep }
        forward: { backends: [{ upstream: fallback, weight: 1 }] }
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: fallback, weight: 1 }] }
  - name: everything-else
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /static } }]
        forward: { backends: [{ upstream: fallback, weight: 0 }] }
upstreams:
  api: { load_balancer: p2c, endpoints: { listed: [] } }
  cart: { load_balancer: p2c, endpoints: { listed: [] } }
  cart-canary: { load_balancer: p2c, endpoints: { listed: [] } }
  chat: { load_balancer: p2c, endpoints: { listed: [] } }
  fallback: { load_balancer: p2c, endpoints: { listed: [] } }
  shadow: { load_balancer: p2c, endpoints: { listed: [] } }
tcp_routes:
  - { name: postgres, listeners: [db], backends: [{ upstream: fallback, weight: 1 }] }
"#;

    fn snapshot() -> Snapshot {
        Snapshot::new(serde_saphyr::from_str(CONFIG).unwrap()).unwrap()
    }

    /// A request from 203.0.113.7.
    fn asked(protocol: &str, method: &str, url: &str, headers: &[&str]) -> Asked {
        let (scheme, authority, target) = asked::url(url).unwrap();
        Asked {
            client: "203.0.113.7".parse().unwrap(),
            protocol: asked::protocol(protocol).unwrap(),
            method: asked::method(method).unwrap(),
            scheme,
            authority,
            target,
            headers: headers
                .iter()
                .map(|line| asked::header_line(line).unwrap())
                .collect(),
            connect_protocol: None,
            sni: None,
            at: None,
            client_certificate: None,
            external: None,
        }
    }

    /// Explains a request from 203.0.113.7 to `listener`; the text.
    fn explained(
        listener: &str,
        protocol: &str,
        method: &str,
        url: &str,
        headers: &[&str],
    ) -> String {
        let snapshot = snapshot();
        let listener = snapshot.listener(listener).unwrap();
        snapshot
            .explain(listener, &asked(protocol, method, url, headers))
            .unwrap()
            .text()
    }

    /// Explains a GET over HTTP/1.1 to `web`; the text.
    fn explained_get(url: &str, headers: &[&str]) -> String {
        explained("web", "1.1", "GET", url, headers)
    }

    #[test]
    fn every_match_for_the_host_says_why_it_did_not_take_a_request_nothing_takes() {
        let text = explained_get("http://shop.example.com/search?q=a+c", &[]);
        assert_eq!(
            text,
            "\
web (http)  GET http://shop.example.com/search?q=a+c  HTTP/1.1  from 203.0.113.7

  shop rule 1 match 0             path /search is not /closed
  shop rule 3 match 0             path /search does not match /v[0-9]+/.*
  shop rule 2 match 0             query q: \"a c\", wanted \"a b\"
  shop rule 3 match 1             path /search is not under /admin
  shop rule 0 match 0             path /search is not under /cart
  shop rule 4 match 0             path /search is not under /chat
  wild rule 0 match 0             shop.example.com claims this host, and this match's hostname does not fall through
  everything-else rule 0 match 0  path /search is not under /static

answer    404 no_route
"
        );
    }

    #[test]
    fn a_forwarded_request_shows_its_rule_and_what_goes_upstream() {
        let text = explained(
            "web",
            "2",
            "GET",
            "http://shop.example.com/cart?id=7",
            &["X-Debug: 1"],
        );
        assert_eq!(
            text,
            "\
web (http)  GET http://shop.example.com/cart?id=7  HTTP/2  from 203.0.113.7

  shop rule 1 match 0             path /cart is not /closed
  shop rule 3 match 0             path /cart does not match /v[0-9]+/.*
  shop rule 2 match 0             path /cart is not under /search
  shop rule 3 match 1             path /cart is not under /admin
→ shop rule 0 match 0             chosen
  shop rule 4 match 0             path /cart is not under /chat
  wild rule 0 match 0             shop.example.com claims this host, and this match's hostname does not fall through
  everything-else rule 0 match 0  path /cart is not under /static

rule      shop rule 0 match 0
filters   request_header_modifier: set X-Gateway: edgerush; remove x-debug
          request_mirror: shadow (1/10)
timeouts  request 5000 ms, backend request 1000 ms
retry     2 more on 502, 503, timeout, backoff 25 to 250 ms
upstream  GET /cart?id=7
          + via: 2 edgerush
          + host: shop.example.com
          + x-request-id: 00000000-0000-7000-8000-000000000000
          + x-forwarded-for: 203.0.113.7
          + x-forwarded-proto: http
          + x-forwarded-host: shop.example.com
          + x-gateway: edgerush
          - x-debug: 1
backends  cart (weight 9), cart-canary (weight 1)
mirrors   shadow (1/10)
"
        );
    }

    /// An invalid backend is shown with why it is, for its share of the rule's requests is
    /// answered 500.
    #[test]
    fn an_invalid_backend_is_shown_with_why() {
        let config = r#"
listeners: { web: { address: "127.0.0.1:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate } }
routes:
  - name: half
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: up, weight: 1 }, { invalid: "Service shop/gone does not exist", weight: 1 }] }
upstreams:
  up: { load_balancer: p2c, endpoints: { listed: [] } }
"#;
        let snapshot = Snapshot::new(serde_saphyr::from_str(config).unwrap()).unwrap();
        let listener = snapshot.listener("web").unwrap();
        let text = snapshot
            .explain(
                listener,
                &asked("1.1", "GET", "http://shop.example.com/", &[]),
            )
            .unwrap()
            .text();
        assert!(
            text.contains(
                "
backends  up (weight 1), invalid: Service shop/gone does not exist (weight 1)
"
            ),
            "{text}"
        );
    }

    /// A backend's own filters are shown with it, and what goes upstream with the backend it
    /// goes to, the first with a share: another would be sent something else.
    #[test]
    fn a_backends_own_filters_are_shown_with_it() {
        let config = r#"
listeners: { web: { address: "127.0.0.1:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: pass } }
routes:
  - name: split
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /shop } }]
        forward:
          backends:
            - { upstream: idle, weight: 0 }
            - { upstream: canary, weight: 1, filters: [{ type: request_header_modifier, set: [{ name: x-to, value: canary }] }, { type: url_rewrite, path: { replace_prefix: /v2 } }] }
            - { upstream: stable, weight: 9, filters: [{ type: response_header_modifier, remove: [server] }] }
upstreams:
  idle: { load_balancer: p2c, endpoints: { listed: [] } }
  canary: { load_balancer: p2c, endpoints: { listed: [] } }
  stable: { load_balancer: p2c, endpoints: { listed: [] } }
"#;
        let snapshot = Snapshot::new(serde_saphyr::from_str(config).unwrap()).unwrap();
        let listener = snapshot.listener("web").unwrap();
        let text = snapshot
            .explain(
                listener,
                &asked("1.1", "GET", "http://shop.example.com/shop/a", &[]),
            )
            .unwrap()
            .text();
        for shown in [
            "\nupstream  GET /v2/a\n",
            "\n          + x-to: canary\n          as sent to canary (weight 1), the first of its backends with a share\n",
            "\nbackends  idle (weight 0), canary (weight 1), stable (weight 9)\
             \n          canary (weight 1): request_header_modifier: set x-to: canary\
             \n          canary (weight 1): url_rewrite: path replace_prefix /v2\
             \n          stable (weight 9): response_header_modifier: remove server\n",
        ] {
            assert!(text.contains(shown), "{shown}\nin\n{text}");
        }
    }

    #[test]
    fn a_redirect_says_where_the_client_is_sent() {
        let text = explained_get("http://shop.example.com/closed?x=1", &[]);
        assert!(
            text.contains("\n→ shop rule 1 match 0             chosen\n"),
            "{text}"
        );
        assert!(
            text.ends_with(
                "\n\nrule      shop rule 1 match 0\nfilters   none\nredirect  301 to /open?x=1\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn a_request_refused_before_it_is_routed_says_the_answer() {
        let text = explained_get("http://shop.example.com/a/%2e%2e/b", &[]);
        assert_eq!(
            text,
            "\
web (http)  GET http://shop.example.com/a/%2e%2e/b  HTTP/1.1  from 203.0.113.7

  refused before it is routed

answer    400 bad_path
"
        );
    }

    /// On an `https` listener whose port listeners share, the connection's SNI is said with
    /// the request, and a request for another listener's host than the SNI's is refused 421
    /// before it is routed (03 §3); one for its own listener's host is routed.
    #[test]
    fn a_request_misdirected_among_listeners_sharing_a_port_says_so() {
        let config = r#"
listeners:
  secure: { address: "[::]:8443", protocol: https, proxy_protocol: off, tls: { certificates: [site], without_sni: site, shared_by: [{ hostnames: [{ name: a.example.com }] }, { hostnames: [{ name: "*" }] }] }, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: pass }
routes:
  - name: a
    listeners: [secure]
    hostnames: [{ name: a.example.com, falls_through: false }]
    rules:
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: web, weight: 1 }] }
upstreams:
  web: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000"] } }
"#;
        let mut config: edgerush_config::Config = serde_saphyr::from_str(config).unwrap();
        let site = edgerush_config::Certificate {
            chain: String::new(),
            key: String::new(),
        };
        config.certificates.insert("site".to_owned(), site);
        let snapshot = Snapshot::new(config).unwrap();
        let listener = snapshot.listener("secure").unwrap();
        let mut asked = asked("2", "GET", "https://a.example.com/x", &[]);
        asked.sni = Some(None);
        let text = snapshot.explain(listener, &asked).unwrap().text();
        assert_eq!(
            text,
            "\
secure (https)  GET https://a.example.com/x  HTTP/2  from 203.0.113.7  no SNI

  refused before it is routed

answer    421 misdirected
"
        );
        asked.sni = Some(Some("a.example.com".to_owned()));
        let text = snapshot.explain(listener, &asked).unwrap().text();
        assert!(
            text.starts_with(
                "secure (https)  GET https://a.example.com/x  HTTP/2  from 203.0.113.7  SNI a.example.com\n\n→ a rule 0 match 0  chosen\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn a_failed_predicate_says_what_was_seen_and_what_was_wanted() {
        let text = explained_get("http://shop.example.com/v2/orders", &["X-Env: prod"]);
        assert!(
            text.contains(
                "\n  shop rule 3 match 0             header x-env: \"prod\", wanted a match for \"canary|beta\"\n"
            ),
            "{text}"
        );
        let text = explained_get("http://shop.example.com/v2/orders", &[]);
        assert!(
            text.contains(" header x-env absent, wanted a match for "),
            "{text}"
        );
        let text = explained("web", "1.1", "PUT", "http://shop.example.com/admin/x", &[]);
        assert!(
            text.contains("\n  shop rule 3 match 1             method PUT, wanted POST\n"),
            "{text}"
        );
        let text = explained_get("http://shop.example.com/search?q=%zz", &[]);
        assert!(
            text.contains(" query q: \"%zz\" cannot be decoded, wanted \"a b\"\n"),
            "{text}"
        );
    }

    /// GRPCRoute's order: both names, then the service, then the method in any service.
    #[test]
    fn grpc_matches_rank_service_before_method() {
        let config = r#"
listeners: { web: { address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate } }
routes:
  - name: rpc
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ grpc: { method: Do } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
      - matches: [{ grpc: { service: pkg.Svc } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
      - matches: [{ grpc: { service: pkg.Svc, method: Do } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
upstreams: { u: { load_balancer: p2c, endpoints: { listed: [] } } }
"#;
        let snapshot = Snapshot::new(serde_saphyr::from_str(config).unwrap()).unwrap();
        let listener = snapshot.listener("web").unwrap();
        let call = |url: &str| {
            let asked = asked("2", "POST", url, &["content-type: application/grpc"]);
            snapshot.explain(listener, &asked).unwrap().text()
        };
        let text = call("http://a.test/pkg.Svc/Do");
        assert!(
            text.contains(
                "\n→ rpc rule 2 match 0  chosen\n  rpc rule 1 match 0  outranked by rpc rule 2 match 0 (path)\n  rpc rule 0 match 0  outranked by rpc rule 2 match 0 (path)\n"
            ),
            "{text}"
        );
        let text = call("http://a.test/pkg.Svc/Other");
        assert!(
            text.contains(
                "\n  rpc rule 2 match 0  path /pkg.Svc/Other is not /pkg.Svc/Do\n→ rpc rule 1 match 0  chosen\n  rpc rule 0 match 0  path /pkg.Svc/Other does not call method Do\n"
            ),
            "{text}"
        );
    }

    /// A forwarded request under rate limits says which, in the order they are decided,
    /// a limit narrower than its rule only when it matches; a rule under limits none of
    /// which applies says so.
    #[test]
    fn a_request_under_limits_says_which() {
        let yaml = r#"
listeners: { web: { address: "[::]:80", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate } }
routes:
  - name: api
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /api } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
        rate_limits: [per-client, writes]
      - matches: [{ path: { prefix: /admin } }]
        forward: { backends: [{ upstream: u, weight: 1 }] }
        rate_limits: [writes]
upstreams: { u: { load_balancer: p2c, endpoints: { listed: [] } } }
rate_limiting: { mode: asynchronous, service: { addresses: ["rl-0:7000"], key_secret: 00112233445566778899aabbccddeeff } }
"#;
        let limits = "limits:
  - { name: per-client, key: client, model: { bucket: { rate: 100/s, burst: 100 } } }
  - { name: writes, key: client, match: { methods: [POST] }, model: { bucket: { rate: 10/min, burst: 5 } }, dry_run: true }
";
        let mut config: edgerush_config::Config = serde_saphyr::from_str(yaml).unwrap();
        config.limits = Some(serde_saphyr::from_str(limits).unwrap());
        let snapshot = Snapshot::new(config).unwrap();
        let listener = snapshot.listener("web").unwrap();
        let line = |method: &str, path: &str| {
            let asked = asked("1.1", method, &format!("http://a.test{path}"), &[]);
            let text = snapshot.explain(listener, &asked).unwrap().text();
            text.lines()
                .find(|line| line.starts_with("limits"))
                .map(str::to_owned)
        };
        assert_eq!(
            line("GET", "/api/x").as_deref(),
            Some("limits    per-client (100/s, a bucket of 100)")
        );
        assert_eq!(
            line("POST", "/api/x").as_deref(),
            Some(
                "limits    writes (10/min, a bucket of 5, a dry run), per-client (100/s, a bucket of 100)"
            )
        );
        assert_eq!(
            line("GET", "/admin").as_deref(),
            Some("limits    none of the rule's applies")
        );
        // Rate limiting off: the same limits named, and said to be enforced in none.
        let mut off: edgerush_config::Config = serde_saphyr::from_str(&yaml.replace(
            r#"rate_limiting: { mode: asynchronous, service: { addresses: ["rl-0:7000"], key_secret: 00112233445566778899aabbccddeeff } }"#,
            "",
        ))
        .unwrap();
        off.limits = Some(serde_saphyr::from_str(limits).unwrap());
        let snapshot = Snapshot::new(off).unwrap();
        let listener = snapshot.listener("web").unwrap();
        let asked = asked("1.1", "GET", "http://a.test/api/x", &[]);
        let text = snapshot.explain(listener, &asked).unwrap().text();
        assert!(
            text.contains(
                "limits    per-client (100/s, a bucket of 100); rate limiting is off, none enforced"
            ),
            "{text}"
        );
        // Windows say their count and their window as written; off, a rolling one too.
        let mut windows: edgerush_config::Config = serde_saphyr::from_str(&yaml.replace(
            r#"rate_limiting: { mode: asynchronous, service: { addresses: ["rl-0:7000"], key_secret: 00112233445566778899aabbccddeeff } }"#,
            "",
        ))
        .unwrap();
        windows.limits = Some(
            serde_saphyr::from_str(
                "limits:
  - { name: per-client, key: client, model: { fixed_window: { limit: 1000, window: 1m } } }
  - { name: writes, key: client, model: { rolling_window: { limit: 10, window: 1h } } }
",
            )
            .unwrap(),
        );
        let snapshot = Snapshot::new(windows).unwrap();
        let listener = snapshot.listener("web").unwrap();
        let text = snapshot.explain(listener, &asked).unwrap().text();
        assert!(
            text.contains(
                "limits    writes (10 in any 1h, in 1000 slots), per-client (1000 in each 1m window); rate limiting is off, none enforced"
            ),
            "{text}"
        );
    }

    #[test]
    fn a_more_specific_host_outranks_and_other_hosts_are_counted() {
        let text = explained_get("http://a.example.com/static/x", &[]);
        assert!(
            text.contains(
                "\n→ wild rule 0 match 0             chosen\n  everything-else rule 0 match 0  outranked by wild rule 0 match 0 (host)\n  6 matches for other hosts\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn a_rewrite_shows_the_host_and_target_the_upstream_is_sent() {
        let text = explained_get("http://shop.example.com/v2/x", &["X-Env: canary"]);
        assert!(
            text.contains(
                "\nfilters   url_rewrite: host api.internal, path replace_full /api\nupstream  GET /api\n          - host: shop.example.com\n          + host: api.internal\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn a_websocket_opening_is_said() {
        let opening = [
            "Connection: Upgrade",
            "Upgrade: websocket",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
        ];
        let text = explained_get("http://shop.example.com/chat", &opening);
        assert!(
            text.contains("\nwebsocket opening, by HTTP/1.1's upgrade\n"),
            "{text}"
        );
        assert!(
            text.contains("\n          - upgrade: websocket\n"),
            "{text}"
        );
    }

    #[test]
    fn a_host_a_route_of_no_rules_claims_is_said_and_answered_404() {
        let config = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: wild
    listeners: [web]
    hostnames: [{ name: "*.example.com", wildcard: any_labels, falls_through: false }]
    rules:
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: web, weight: 1 }] }
  - name: claimed
    listeners: [web]
    hostnames: [{ name: api.example.com, falls_through: false }]
    rules: []
upstreams:
  web: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000"] } }
"#;
        let snapshot = Snapshot::new(serde_saphyr::from_str(config).unwrap()).unwrap();
        let listener = snapshot.listener("web").unwrap();
        let asked = asked("1.1", "GET", "http://api.example.com/x", &[]);
        let text = snapshot.explain(listener, &asked).unwrap().text();
        assert!(
            text.contains(
                "  wild rule 0 match 0  api.example.com claims this host, and this match's hostname does not fall through\n  a route of no rules claims this host, and serves nothing on it\n"
            ),
            "{text}"
        );
        assert!(text.ends_with("answer    404 no_route\n"), "{text}");
    }

    #[test]
    fn a_rule_with_nowhere_to_send_is_answered_by_the_gateway() {
        let text = explained_get("http://shop.example.com/static/x", &[]);
        assert!(
            text.ends_with(
                "\n→ everything-else rule 0 match 0  chosen\n\nrule      everything-else rule 0 match 0\nfilters   none\nanswer    500 no_backend\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn the_stand_in_id_is_given_only_where_the_listener_generates_ids() {
        let generated = explained_get("http://shop.example.com/chat", &["X-Request-ID: abc"]);
        assert!(
            generated.contains(
                "\n          - x-request-id: abc\n          + x-request-id: 00000000-0000-7000-8000-000000000000\n"
            ),
            "{generated}"
        );
        let passed = explained(
            "passing",
            "1.1",
            "GET",
            "http://x.example.net/",
            &["X-Request-ID: abc"],
        );
        assert!(!passed.contains("x-request-id"), "{passed}");
        assert!(
            passed.contains("\n          + x-forwarded-for: 203.0.113.7\n"),
            "{passed}"
        );
    }

    /// On a listener that ignores path parameters, a request with some is said to be
    /// routed without them, the verdicts name the path it was routed as, and what goes
    /// upstream keeps them (03 §11). One with none, and any on a listener that matches
    /// them, is explained as ever.
    #[test]
    fn ignored_path_parameters_are_said_with_the_path_routed_on() {
        let ignored = explained(
            "ignoring",
            "1.1",
            "GET",
            "http://x.example.net/git;v=2/a;b",
            &[],
        );
        assert!(
            ignored.contains(
                "

  path parameters ignored: routed as /git/a
→ passed rule 0 match 0  chosen
"
            ),
            "{ignored}"
        );
        assert!(
            ignored.contains(
                "
upstream  GET /git;v=2/a;b
"
            ),
            "{ignored}"
        );
        let none = explained("ignoring", "1.1", "GET", "http://x.example.net/git/a", &[]);
        assert!(!none.contains("path parameters"), "{none}");
        let matched = explained(
            "passing",
            "1.1",
            "GET",
            "http://x.example.net/git;v=2/a;b",
            &[],
        );
        assert!(!matched.contains("path parameters"), "{matched}");
        assert!(
            matched.contains(
                "  passed rule 0 match 0  path /git;v=2/a;b is not under /git
"
            ),
            "{matched}"
        );
    }

    /// A rule that keeps an encoded slash says so, and sends it on as `%2F`; a request with
    /// one that reaches a rule that does not is refused after it is routed, below the rule
    /// that refused it (03 §11).
    #[test]
    fn an_encoded_slash_is_explained_by_the_rule_it_reaches() {
        let explained_get = |url: &str| explained("passing", "1.1", "GET", url, &[]);
        let kept = explained_get("http://x.example.net/git/group%2fproject");
        assert!(
            kept.contains(
                "\nrule      passed rule 0 match 0\nfilters   none\npaths     encoded slash kept\n"
            ),
            "{kept}"
        );
        assert!(
            kept.contains("\nupstream  GET /git/group%2Fproject\n"),
            "{kept}"
        );
        let refused = explained_get("http://x.example.net/other%2Fproject");
        assert!(
            refused.ends_with(
                "\nrule      passed rule 1 match 0\nfilters   none\nanswer    400 bad_path\n"
            ),
            "{refused}"
        );
    }

    #[test]
    fn a_listener_that_is_not_http_or_https_is_not_explained_yet() {
        let snapshot = snapshot();
        let db = snapshot.listener("db").unwrap();
        let asked = asked("1.1", "GET", "http://db.example.com/", &[]);
        assert_eq!(
            snapshot.explain(db, &asked).err(),
            Some(Unexplained::NotHttp("db".to_owned(), "tcp"))
        );
    }

    #[test]
    fn a_request_that_cannot_be_the_listeners_head_is_not_explained() {
        let snapshot = snapshot();
        let web = snapshot.listener("web").unwrap();
        let asked = asked("3", "GET", "http://shop.example.com/", &[]);
        assert_eq!(
            snapshot.explain(web, &asked).err(),
            Some(Unexplained::Invalid(Invalid::NoHttp3("web".to_owned())))
        );
        assert!(snapshot.listener("nowhere").is_none());
    }

    use crate::fixtures::{FOR_MAIL, FOR_ORDERS, JWKS, WITH_SUBJECT};

    /// A request that passed with a token is shown with what the token established: its
    /// principal, and the claims its rule's limits read, as they count it.
    #[test]
    fn a_request_that_passed_shows_what_its_token_established() {
        let yaml = format!(
            r#"
listeners:
  web: {{ address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: api
    listeners: [web]
    hostnames: [{{ name: api.example.com, falls_through: false }}]
    rules:
      - matches: [{{ path: {{ prefix: /orders }} }}]
        auth: {{ jwt: {{ issuers: [idp] }} }}
        forward: {{ backends: [{{ upstream: orders, weight: 1 }}] }}
        rate_limits: [per-principal, per-tenant, per-plan]
      - matches: [{{ path: {{ prefix: /open }} }}]
        forward: {{ backends: [{{ upstream: orders, weight: 1 }}] }}
        rate_limits: [per-principal]
upstreams:
  orders: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }}
issuers:
  idp: {{ issuer: "https://idp.example.com/", audiences: [orders], keys: {{ jwks: '{JWKS}' }} }}
rate_limiting: {{ mode: local }}
"#
        );
        let mut config: edgerush_config::Config = serde_saphyr::from_str(&yaml).unwrap();
        config.limits = Some(
            serde_saphyr::from_str(
                r#"limits:
  - { name: per-principal, key: auth.principal, model: { bucket: { rate: 10/s, burst: 1 } } }
  - { name: per-tenant, key: 'auth.claims["tenant"]', model: { bucket: { rate: 10/s, burst: 2 } } }
  - { name: per-plan, key: 'auth.claims["plan"]', model: { bucket: { rate: 10/s, burst: 3 } } }
"#,
            )
            .unwrap(),
        );
        let snapshot = Snapshot::new(config).unwrap();
        let web = snapshot.listener("web").unwrap();
        let explained = |path: &str, token: &str| {
            let bearer = format!("Authorization: Bearer {token}");
            let asked = Asked {
                at: Some(1_800_000_000),
                client_certificate: None,
                external: None,
                ..asked(
                    "1.1",
                    "GET",
                    &format!("http://api.example.com{path}"),
                    &[&bearer],
                )
            };
            snapshot.explain(web, &asked).unwrap().text()
        };
        let text = explained("/orders/7", WITH_SUBJECT);
        assert!(
            text.contains(
                "\npassed    principal https://idp.example.com//248289761001\n          claims[\"tenant\"] \"acme\"\n          claims[\"plan\"] not stated as a text\n"
            ),
            "{text}"
        );
        assert!(
            explained("/orders/7", FOR_ORDERS)
                .contains("\npassed    no subject, so no principal\n"),
            "a token without `sub`"
        );
        // A rule asking for no token is under none of them, and says nothing of one.
        let open = explained("/open", WITH_SUBJECT);
        assert!(!open.contains("passed"), "{open}");
        assert!(!open.contains("limits"), "{open}");
    }

    /// A rule taking basic credentials is shown with its set of users, how many it holds,
    /// its realm and whether the credentials go on; a request that passed, with its user;
    /// one refused, by its reason.
    #[test]
    fn a_rule_taking_basic_credentials_shows_its_users_and_the_user_that_passed() {
        let yaml = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: api
    listeners: [web]
    hostnames: [{ name: api.example.com, falls_through: false }]
    rules:
      - matches: [{ path: { prefix: /orders } }]
        auth: { basic: { users: admins, realm: shop admin } }
        forward: { backends: [{ upstream: orders, weight: 1 }] }
upstreams:
  orders: { load_balancer: p2c, endpoints: { listed: [] } }
"#;
        let mut config: edgerush_config::Config = serde_saphyr::from_str(yaml).unwrap();
        // `Hello world!` under the salt `saltstring`, by `openssl passwd -5`.
        config.users.insert(
            "admins".to_owned(),
            "ann:$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5\n".to_owned(),
        );
        let snapshot = Snapshot::new(config).unwrap();
        let web = snapshot.listener("web").unwrap();
        let explained = |fields: &[&str]| {
            let asked = asked("1.1", "GET", "http://api.example.com/orders/7", fields);
            snapshot.explain(web, &asked).unwrap().text()
        };
        // `ann:Hello world!`, in base64.
        let passed = explained(&["Authorization: Basic YW5uOkhlbGxvIHdvcmxkIQ=="]);
        assert!(
            passed.contains(
                "\nauth      basic, of admins: 1 user, realm \"shop admin\"\n          the credentials are taken off\n"
            ),
            "{passed}"
        );
        assert!(passed.contains("\npassed    user ann\n"), "{passed}");
        // `ann:Hello`.
        let refused = explained(&["Authorization: Basic YW5uOkhlbGxv"]);
        assert!(
            refused.ends_with("answer    401 auth_basic_wrong_password\n"),
            "{refused}"
        );
    }

    /// A rule taking API keys is shown with the header and the set it reads, how many keys
    /// that holds, and whether the key goes on; a request that passed with one, with its
    /// caller's name, never the key; one with none, by its reason.
    #[test]
    fn a_rule_taking_api_keys_shows_its_set_and_the_caller_that_passed() {
        let yaml = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: api
    listeners: [web]
    hostnames: [{ name: api.example.com, falls_through: false }]
    rules:
      - matches: [{ path: { prefix: /orders } }]
        auth: { api_key: { keys: shop, header: X-Api-Key } }
        forward: { backends: [{ upstream: orders, weight: 1 }] }
upstreams:
  orders: { load_balancer: p2c, endpoints: { listed: [] } }
"#;
        let mut config: edgerush_config::Config = serde_saphyr::from_str(yaml).unwrap();
        // The SHA-256 of `acme-key-0123456789`, and a key of no one's known.
        config.api_keys.insert(
            "shop".to_owned(),
            format!(
                "acme:a3c69185a3add9800cdd7372609c466230b71cc509d46597adf484e0a7851795\npartner:{}\n",
                "0".repeat(64)
            ),
        );
        let snapshot = Snapshot::new(config).unwrap();
        let web = snapshot.listener("web").unwrap();
        let explained = |fields: &[&str]| {
            let asked = asked("1.1", "GET", "http://api.example.com/orders/7", fields);
            snapshot.explain(web, &asked).unwrap().text()
        };
        let passed = explained(&["X-Api-Key: acme-key-0123456789"]);
        assert!(
            passed.contains(
                "\nauth      api key in x-api-key, of shop: 2 keys\n          the key is taken off\n"
            ),
            "{passed}"
        );
        // The caller by its name; the key is the asker's own, shown only as it is taken off.
        assert!(passed.contains("\npassed    api key of acme\n"), "{passed}");
        assert!(
            passed.contains("\n          - x-api-key: acme-key-0123456789\n"),
            "{passed}"
        );
        let refused = explained(&[]);
        assert!(
            refused.ends_with("answer    401 auth_api_key_missing\n"),
            "{refused}"
        );
    }

    /// A config whose `/orders` takes `idp`'s tokens for `orders`, and whose `/old` sends
    /// plain HTTP to https under the same auth.
    fn under_auth() -> Snapshot {
        let yaml = format!(
            r#"
listeners:
  web: {{ address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: api
    listeners: [web]
    hostnames: [{{ name: api.example.com, falls_through: false }}]
    rules:
      - matches: [{{ path: {{ prefix: /orders }} }}]
        auth: {{ jwt: {{ issuers: [idp, cold] }} }}
        forward: {{ backends: [{{ upstream: orders, weight: 1 }}] }}
      - matches: [{{ path: {{ prefix: /old }} }}]
        auth: {{ jwt: {{ issuers: [idp], forward_token: true }} }}
        redirect: {{ status: 308, scheme: https, query: keep }}
      - matches: [{{ path: {{ prefix: /broken }} }}]
        auth: {{ invalid: "AuthPolicy api/orders: no host allowed" }}
        forward: {{ backends: [{{ upstream: orders, weight: 1 }}] }}
upstreams:
  orders: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }}
issuers:
  idp: {{ issuer: "https://idp.example.com/", audiences: [orders], keys: {{ jwks: '{JWKS}' }} }}
  cold: {{ issuer: "https://cold.example.com/", keys: unknown }}
"#
        );
        Snapshot::new(serde_saphyr::from_str(&yaml).unwrap()).unwrap()
    }

    /// A rule's auth is shown with its issuers and keys; the request is decided at the time
    /// it states, its token checked as a data plane checks it, and taken off.
    #[test]
    fn a_rule_with_auth_shows_its_issuers_and_checks_the_token_at_the_time_stated() {
        let snapshot = under_auth();
        let web = snapshot.listener("web").unwrap();
        let bearer = format!("Authorization: Bearer {FOR_ORDERS}");
        let asked_at = |token: &str, at: Option<u64>| Asked {
            at,
            client_certificate: None,
            external: None,
            ..asked("1.1", "GET", "http://api.example.com/orders/7", &[token])
        };
        let text = snapshot
            .explain(web, &asked_at(&bearer, Some(1_800_000_000)))
            .unwrap()
            .text();
        let auth = "\
auth      jwt idp: https://idp.example.com/, for orders, 1 key
          jwt cold: https://cold.example.com/, any audience, keys not known yet, its tokens 503
          the token is taken off
";
        assert!(text.contains(auth), "{text}");
        assert!(text.contains("\n          - authorization: "), "{text}");
        assert!(
            text.ends_with(
                "backends  orders (weight 1)\nmirrors   none\npassed    no subject, so no principal\n"
            ),
            "{text}"
        );
        // Past its expiry, and a minute more.
        let expired = snapshot
            .explain(web, &asked_at(&bearer, Some(1_800_003_660)))
            .unwrap()
            .text();
        assert!(
            expired.ends_with("answer    401 auth_expired\n"),
            "{expired}"
        );
        let elsewhere = format!("Authorization: Bearer {FOR_MAIL}");
        let forbidden = snapshot
            .explain(web, &asked_at(&elsewhere, Some(1_800_000_000)))
            .unwrap()
            .text();
        assert!(
            forbidden.ends_with("answer    403 auth_audience\n"),
            "{forbidden}"
        );
        assert_eq!(
            snapshot.explain(web, &asked_at(&bearer, None)).err(),
            Some(Unexplained::Untimed)
        );
    }

    /// A plain-HTTP request sent to https is not asked who it is, nor when; auth that
    /// cannot be served says why.
    #[test]
    fn a_redirect_to_https_asks_nothing_and_broken_auth_says_why() {
        let snapshot = under_auth();
        let web = snapshot.listener("web").unwrap();
        let old = snapshot
            .explain(web, &asked("1.1", "GET", "http://api.example.com/old", &[]))
            .unwrap()
            .text();
        assert!(
            old.contains("\nauth      not asked: plain HTTP sent to https\n"),
            "{old}"
        );
        assert!(old.contains("the token goes on to the backend\n"), "{old}");
        assert!(
            old.ends_with("redirect  308 to https://api.example.com/old\n"),
            "{old}"
        );
        let broken = snapshot
            .explain(
                web,
                &asked("1.1", "GET", "http://api.example.com/broken", &[]),
            )
            .unwrap()
            .text();
        assert!(
            broken
                .contains("\nauth      cannot be served: AuthPolicy api/orders: no host allowed\n"),
            "{broken}"
        );
        assert!(broken.ends_with("answer    500 auth_invalid\n"), "{broken}");
    }

    /// Keys a key set publishes and cannot use are shown set aside, with why.
    #[test]
    fn keys_set_aside_are_shown_with_why() {
        let jwks = JWKS.replace(
            "]}",
            r#",{"kty":"RSA","kid":"old","use":"enc","n":"AQAB","e":"AQAB"}]}"#,
        );
        let config: Config = serde_saphyr::from_str(&format!(
            "listeners: {{ web: {{ address: \"[::]:8080\", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }} }}\nroutes: [{{ name: r, listeners: [web], hostnames: [{{ name: a.example.com, falls_through: false }}], rules: [{{ matches: [{{ path: {{ prefix: / }} }}], auth: {{ jwt: {{ issuers: [idp] }} }}, forward: {{ backends: [{{ upstream: u, weight: 1 }}] }} }}] }}]\nupstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}\nissuers: {{ idp: {{ issuer: i, keys: {{ jwks: '{jwks}' }} }} }}\n"
        ))
        .unwrap();
        let snapshot = Snapshot::new(config).unwrap();
        let web = snapshot.listener("web").unwrap();
        let text = snapshot
            .explain(web, &asked("1.1", "GET", "http://a.example.com/", &[]))
            .unwrap()
            .text();
        assert!(
            text.contains(
                "jwt idp: i, any audience, 1 key\n            set aside: key 1 (kid \"old\"): it is not for checking signatures\n"
            ),
            "{text}"
        );
        assert!(text.ends_with("answer    401 auth_missing\n"), "{text}");
    }

    /// An issuer of whose keys BoringSSL takes none is shown so, the key it set aside with
    /// why; its tokens answer 503, and a rule that trusts it alone answers 500.
    #[test]
    fn an_issuer_boringssl_takes_no_key_of_is_shown_and_answers_500() {
        let off = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
        let yaml = format!(
            "listeners: {{ web: {{ address: \"[::]:8080\", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }} }}\nroutes: [{{ name: r, listeners: [web], hostnames: [{{ name: a.example.com, falls_through: false }}], rules: [{{ matches: [{{ path: {{ prefix: / }} }}], auth: {{ jwt: {{ issuers: [idp] }} }}, forward: {{ backends: [{{ upstream: u, weight: 1 }}] }} }}] }}]\nupstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}\nissuers: {{ idp: {{ issuer: i, keys: {{ jwks: '{{\"keys\":[{{\"kty\":\"EC\",\"kid\":\"off\",\"crv\":\"P-256\",\"x\":\"{off}\",\"y\":\"{off}\"}}]}}' }} }} }}\n"
        );
        let snapshot = Snapshot::new(serde_saphyr::from_str(&yaml).unwrap()).unwrap();
        let web = snapshot.listener("web").unwrap();
        let text = snapshot
            .explain(web, &asked("1.1", "GET", "http://a.example.com/", &[]))
            .unwrap()
            .text();
        assert!(
            text.contains(
                "\n            BoringSSL takes none of its keys: its tokens answer 503\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("\n          none of its issuers can be served: the rule answers 500\n"),
            "{text}"
        );
        assert!(
            text.contains("\n            set aside by BoringSSL: usable key 0 (kid \"off\"): "),
            "{text}"
        );
        assert!(text.ends_with("answer    500 auth_invalid\n"), "{text}");
    }

    /// A config of an `https` listener `secure`, validating clients in `mode`, whose
    /// `/partner` takes acme's billing certificate, and of an `http` listener `web` under
    /// the same rules, which validates none.
    fn under_certificates(mode: &str) -> Snapshot {
        let yaml = format!(
            r#"
listeners:
  secure: {{ address: "[::]:8443", protocol: https, proxy_protocol: off, tls: {{ certificates: [site], without_sni: site, client_validation: {{ authorities: [ca], mode: {mode} }} }}, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: pass }}
  web: {{ address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: pass }}
routes:
  - name: api
    listeners: [secure, web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules:
      - matches: [{{ path: {{ prefix: /partner }} }}]
        auth: {{ client_certificate: {{ names: [{{ uri: "spiffe://partners.example/acme/billing" }}] }} }}
        forward: {{ backends: [{{ upstream: web, weight: 1 }}] }}
      - matches: [{{ path: {{ prefix: / }} }}]
        forward: {{ backends: [{{ upstream: web, weight: 1 }}] }}
upstreams:
  web: {{ load_balancer: p2c, endpoints: {{ listed: ["127.0.0.1:9000"] }} }}
"#
        );
        let mut config: edgerush_config::Config = serde_saphyr::from_str(&yaml).unwrap();
        let site = edgerush_config::Certificate {
            chain: String::new(),
            key: String::new(),
        };
        config.certificates.insert("site".to_owned(), site);
        Snapshot::new(config).unwrap()
    }

    /// A request reaching a rule asking a client certificate is decided by what it says its
    /// client showed, which the first line names, and the rule shows the names it takes; one
    /// that says nothing is not explained, one that reaches no such rule needs say nothing.
    #[test]
    fn a_client_certificate_said_decides_a_rule_asking_one() {
        let snapshot = under_certificates("allow_insecure_fallback");
        let secure = snapshot.listener("secure").unwrap();
        let showing = |shown: Option<Shown>, url: &str| Asked {
            client_certificate: shown,
            external: None,
            ..asked("1.1", "GET", url, &[])
        };
        let billing = Shown::Uri("spiffe://partners.example/acme/billing".to_owned());
        let text = snapshot
            .explain(
                secure,
                &showing(Some(billing), "https://a.example.com/partner"),
            )
            .unwrap()
            .text();
        assert!(
            text.starts_with(
                "secure (https)  GET https://a.example.com/partner  HTTP/1.1  from 203.0.113.7  client certificate spiffe://partners.example/acme/billing\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("auth      client certificate: a certificate of spiffe://partners.example/acme/billing\n"),
            "{text}"
        );
        assert!(text.contains("backends  web (weight 1)"), "{text}");
        assert!(
            text.ends_with("passed    client certificate spiffe://partners.example/acme/billing\n"),
            "{text}"
        );
        for (shown, answer) in [
            (Shown::None, "403 auth_certificate_missing"),
            (Shown::Unverified, "403 auth_certificate_unverified"),
            (Shown::Nameless, "403 auth_certificate_not_taken"),
            (
                Shown::Dns("billing.acme.example".to_owned()),
                "403 auth_certificate_not_taken",
            ),
        ] {
            let text = snapshot
                .explain(
                    secure,
                    &showing(Some(shown), "https://a.example.com/partner"),
                )
                .unwrap()
                .text();
            assert!(text.ends_with(&format!("answer    {answer}\n")), "{text}");
        }
        assert!(matches!(
            snapshot.explain(secure, &showing(None, "https://a.example.com/partner")),
            Err(Unexplained::Uncertified)
        ));
        assert!(
            snapshot
                .explain(secure, &showing(None, "https://a.example.com/open"))
                .is_ok()
        );
    }

    /// A config of an `http` listener `web` whose `/orders` asks the service `authz`, its
    /// path after `/check`, sending it the body up to 8 KiB, copying `x-account` from its
    /// allow.
    fn under_a_service() -> Snapshot {
        let yaml = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: pass }
routes:
  - name: api
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /orders } }]
        auth: { external: { upstream: authz, protocol: http, http: { path: /check, allowed_response_headers: [x-account] }, forward_body: { max_size: 8192 } } }
        forward: { backends: [{ upstream: orders, weight: 1 }] }
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: orders, weight: 1 }] }
upstreams:
  orders: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000"] } }
  authz: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9001"] } }
"#;
        Snapshot::new(serde_saphyr::from_str(yaml).unwrap()).unwrap()
    }

    /// A request reaching a rule asking a service is decided by what it says the service
    /// answers, since none is asked: an allow goes on with what the rule copies of what it
    /// gave, the client's own of those names gone; a denial is the answer. One that says
    /// nothing is not explained; one that reaches no such rule needs say nothing.
    #[test]
    fn what_the_service_answers_decides_a_rule_asking_one() {
        let snapshot = under_a_service();
        let web = snapshot.listener("web").unwrap();
        let saying = |said: Option<Said>, url: &str| Asked {
            external: said,
            ..asked("1.1", "GET", url, &["X-Account: forged", "X-Other: kept"])
        };
        let allowed = Said::Allow(vec![
            (
                http::HeaderName::from_static("x-account"),
                HeaderValue::from_static("acme"),
            ),
            (
                http::HeaderName::from_static("x-not-copied"),
                HeaderValue::from_static("no"),
            ),
        ]);
        let explained = snapshot
            .explain(web, &saying(Some(allowed), "http://a.example.com/orders/1"))
            .unwrap();
        let text = explained.text();
        assert!(
            text.contains(
                "external, asked last: authz over http within 200 ms, its path after /check
"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "  sends host, authorization, and the body up to 8192 bytes (a longer one 413)
"
            ),
            "{text}"
        );
        assert!(text.contains("copies x-account from its allow"), "{text}");
        assert!(
            text.contains("the service allows, giving x-account: acme, x-not-copied: no"),
            "{text}"
        );
        let upstream = &explained.upstream().headers;
        assert_eq!(upstream["x-account"], "acme");
        assert_eq!(upstream["x-other"], "kept");
        assert!(upstream.get("x-not-copied").is_none());
        assert!(matches!(explained.decided(), Ok(Decision::Forward(_))));

        let denying = Said::Deny(http::StatusCode::UNAUTHORIZED);
        let explained = snapshot
            .explain(web, &saying(Some(denying), "http://a.example.com/orders/1"))
            .unwrap();
        assert_eq!(explained.denied(), Some(http::StatusCode::UNAUTHORIZED));
        let text = explained.text();
        assert!(
            text.ends_with(
                "answer    401 auth_external_denied, the service's own answer
"
            ),
            "{text}"
        );

        assert!(matches!(
            snapshot.explain(web, &saying(None, "http://a.example.com/orders/1")),
            Err(Unexplained::Unasked)
        ));
        assert!(
            snapshot
                .explain(web, &saying(None, "http://a.example.com/open"))
                .is_ok()
        );
    }

    /// A rule asking a service over gRPC is said so, with the headers it is sent; an allow
    /// said of it sets each header it gives, but the gateway's own, as the data plane makes
    /// a gRPC allow's.
    #[test]
    fn a_grpc_service_s_allow_sets_what_it_gives() {
        let yaml = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: pass }
routes:
  - name: api
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /orders } }]
        auth: { external: { upstream: authz, protocol: grpc, grpc: { allowed_headers: [x-tenant] } } }
        forward: { backends: [{ upstream: orders, weight: 1 }] }
      - matches: [{ path: { prefix: / } }]
        auth: { external: { upstream: authz, protocol: grpc, timeout_ms: 50 } }
        forward: { backends: [{ upstream: orders, weight: 1 }] }
upstreams:
  orders: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000"] } }
  authz: { protocol: http2, load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9001"] } }
"#;
        let snapshot = Snapshot::new(serde_saphyr::from_str(yaml).unwrap()).unwrap();
        let web = snapshot.listener("web").unwrap();
        let allowed = Said::Allow(vec![
            (
                http::HeaderName::from_static("x-account"),
                HeaderValue::from_static("acme"),
            ),
            (
                http::HeaderName::from_static("host"),
                HeaderValue::from_static("evil.example.com"),
            ),
        ]);
        let saying = |url: &str| Asked {
            external: Some(allowed.clone()),
            ..asked("1.1", "GET", url, &["X-Account: forged"])
        };
        let explained = snapshot
            .explain(web, &saying("http://a.example.com/orders/1"))
            .unwrap();
        let text = explained.text();
        for said in [
            "external, asked last: authz over grpc (envoy.service.auth.v3) within 200 ms\n",
            "  sends the request described, its headers x-tenant\n",
            "  makes the changes its allow says, but to the gateway's own headers\n",
        ] {
            assert!(text.contains(said), "{said} not in {text}");
        }
        let upstream = &explained.upstream().headers;
        assert_eq!(upstream["x-account"], "acme");
        assert_eq!(upstream.get_all("x-account").iter().count(), 1);
        assert!(
            upstream
                .get_all("host")
                .iter()
                .all(|host| host != "evil.example.com")
        );
        let text = snapshot
            .explain(web, &saying("http://a.example.com/open"))
            .unwrap()
            .text();
        assert!(
            text.contains("  sends the request described, all its headers\n"),
            "{text}"
        );
        assert!(text.contains("within 50 ms\n"), "{text}");
    }

    /// What a client showed is said only to a listener that validates clients, and never as
    /// what that listener's handshake refuses; a name is one a certificate can give.
    #[test]
    fn a_client_certificate_is_said_only_where_it_can_be_shown() {
        let fallback = under_certificates("allow_insecure_fallback");
        let web = fallback.listener("web").unwrap();
        let said = Asked {
            client_certificate: Some(Shown::Nameless),
            external: None,
            ..asked("1.1", "GET", "http://a.example.com/partner", &[])
        };
        assert!(matches!(
            fallback.explain(web, &said),
            Err(Unexplained::Invalid(Invalid::ClientCertificateUnwanted(_)))
        ));
        // No certificate said, on a listener asking none: refused 403, as a data plane does.
        let text = fallback
            .explain(
                web,
                &asked("1.1", "GET", "http://a.example.com/partner", &[]),
            )
            .unwrap()
            .text();
        assert!(
            text.contains("the listener validates no clients, so every request answers 403"),
            "{text}"
        );
        assert!(
            text.ends_with("answer    403 auth_certificate_missing\n"),
            "{text}"
        );
        let strict = under_certificates("allow_valid_only");
        let secure = strict.listener("secure").unwrap();
        for shown in [Shown::None, Shown::Unverified] {
            let said = Asked {
                client_certificate: Some(shown),
                external: None,
                ..asked("1.1", "GET", "https://a.example.com/partner", &[])
            };
            assert!(matches!(
                strict.explain(secure, &said),
                Err(Unexplained::Invalid(Invalid::ClientCertificateRefused(_)))
            ));
        }
        let said = Asked {
            client_certificate: Some(Shown::Uri("spiffe://a b".to_owned())),
            external: None,
            ..asked("1.1", "GET", "https://a.example.com/partner", &[])
        };
        assert!(matches!(
            strict.explain(secure, &said),
            Err(Unexplained::Invalid(Invalid::ClientCertificateName(_)))
        ));
    }

    /// Rules that say which clients may reach them, behind a trusted proxy or not.
    const GUARDED: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [10.0.0.0/8], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: api
    listeners: [web]
    hostnames: [{ name: api.example.com, falls_through: false }]
    rules:
      - matches: [{ path: { prefix: /items } }]
        access: { allow: office, deny: [bad] }
        filters: [{ type: request_header_modifier, set: [{ name: x-forwarded-for, value: 192.0.2.9 }] }]
        forward: { backends: [{ upstream: items, weight: 1 }] }
      - matches: [{ path: { prefix: /broken } }]
        access: { invalid: "AccessPolicy shop/office: no room in its status" }
        forward: { backends: [{ upstream: items, weight: 1 }] }
address_lists:
  office: [203.0.113.0/24]
  bad: [203.0.113.66/32]
upstreams:
  items: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000"] } }
"#;

    /// A rule's access says what each of its lists makes of the client, as the gateway works
    /// the client out, and why one that cannot be served is not.
    #[test]
    fn a_rule_s_access_says_what_its_lists_make_of_the_client() {
        let snapshot = Snapshot::new(serde_saphyr::from_str(GUARDED).unwrap()).unwrap();
        let web = snapshot.listener("web").unwrap();
        let guarded = |client: &str, path: &str, headers: &[&str]| {
            let url = format!("http://api.example.com{path}");
            let asked = Asked {
                client: client.parse().unwrap(),
                ..asked("1.1", "GET", &url, headers)
            };
            snapshot.explain(web, &asked).unwrap().text()
        };
        let inside = guarded("203.0.113.7", "/items", &[]);
        assert!(
            inside.contains(
                "
access    denies bad: 203.0.113.7 is not in it
          allows office: 203.0.113.7 is in it
upstream  GET /items
"
            ),
            "{inside}"
        );
        let denied = guarded("203.0.113.66", "/items", &[]);
        assert!(
            denied.ends_with(
                "
access    denies bad: 203.0.113.66 is in it
          allows office: 203.0.113.66 is in it
answer    403 access_denied
"
            ),
            "{denied}"
        );
        // The client a trusted proxy names, not the proxy.
        let outside = guarded("10.0.0.1", "/items", &["X-Forwarded-For: 198.51.100.9"]);
        assert!(
            outside.ends_with(
                "
          allows office: 198.51.100.9 is not in it
answer    403 access_not_allowed
"
            ),
            "{outside}"
        );
        let broken = guarded("203.0.113.7", "/broken", &[]);
        assert!(
            broken.ends_with(
                "
access    cannot be served: AccessPolicy shop/office: no room in its status
answer    500 access_invalid
"
            ),
            "{broken}"
        );
    }

    /// Two rules with CORS: `/items`, of the origins it lists, and `/orders`, the same under
    /// a service's auth.
    const CORSED: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: api
    listeners: [web]
    hostnames: [{ name: api.example.com, falls_through: false }]
    rules:
      - matches: [{ path: { prefix: /items } }]
        forward: { backends: [{ upstream: items, weight: 1 }] }
        cors: app
      - matches: [{ path: { prefix: /orders } }]
        auth: { external: { upstream: authz, protocol: http, http: { allowed_response_headers: [] } } }
        forward: { backends: [{ upstream: items, weight: 1 }] }
        cors: any
cors:
  app: { allow_origins: ["https://app.example", "https://*.corp.example"], allow_methods: [PUT], allow_credentials: false, max_age_s: 60 }
  any: { allow_origins: ["*"], allow_credentials: false, max_age_s: 5 }
upstreams:
  items: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000"] } }
  authz: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9001"] } }
"#;

    fn corsed(method: &str, path: &str, headers: &[&str]) -> String {
        let snapshot = Snapshot::new(serde_saphyr::from_str(CORSED).unwrap()).unwrap();
        let web = snapshot.listener("web").unwrap();
        let url = format!("http://api.example.com{path}");
        snapshot
            .explain(web, &asked("1.1", method, &url, headers))
            .unwrap()
            .text()
    }

    /// A rule's CORS says the origins it allows and what it makes of the request's; a
    /// preflight's answer is told whole, every header of it.
    #[test]
    fn a_rule_s_cors_says_what_it_makes_of_the_request_s_origin() {
        let asks = "Access-Control-Request-Method: PUT";
        let preflight = corsed(
            "OPTIONS",
            "/items/7",
            &["Origin: https://app.example", asks],
        );
        assert!(
            preflight.ends_with(
                "\n\nrule      api rule 0 match 0
filters   none
cors      origins https://app.example, https://*.corp.example
          origin https://app.example: allowed
answer    200 cors_preflight
          access-control-allow-origin: https://app.example
          access-control-allow-methods: PUT
          access-control-max-age: 60
          vary: Origin
"
            ),
            "{preflight}"
        );
        let refused = corsed(
            "OPTIONS",
            "/items/7",
            &["Origin: https://evil.example", asks],
        );
        assert!(
            refused.ends_with(
                "
          origin https://evil.example: not allowed
answer    200 cors_preflight_refused
          vary: Origin
"
            ),
            "{refused}"
        );
        // Any other request goes on, whatever CORS makes of its origin, and says which.
        let get = corsed("GET", "/items/7", &["Origin: https://evil.example"]);
        assert!(
            get.contains(
                "\n          origin https://evil.example: not allowed\nupstream  GET /items/7\n"
            ),
            "{get}"
        );
        let get = corsed("GET", "/items/7", &["Origin: https://a.b.corp.example"]);
        assert!(
            get.contains("\n          origin https://a.b.corp.example: allowed\n"),
            "{get}"
        );
        let get = corsed("GET", "/items/7", &[]);
        assert!(
            get.contains("\n          the request says no origin\n"),
            "{get}"
        );
        let twice = &["Origin: https://app.example", "Origin: https://app.example"];
        let get = corsed("GET", "/items/7", twice);
        assert!(
            get.contains("\n          the request says more than one origin: not allowed\n"),
            "{get}"
        );
    }

    /// A preflight is answered before its rule's auth is asked, and its explanation says
    /// so, needing none of what the service would answer.
    #[test]
    fn a_preflight_s_explanation_says_its_rule_s_auth_is_not_asked() {
        let asks = "Access-Control-Request-Method: PUT";
        let preflight = corsed("OPTIONS", "/orders", &["Origin: https://app.example", asks]);
        assert!(
            preflight
                .contains("\nauth      not asked: a preflight, which the rule's cors answers\n"),
            "{preflight}"
        );
        assert!(
            preflight.ends_with(
                "
cors      origins *
          origin https://app.example: allowed
answer    200 cors_preflight
          access-control-allow-origin: *
          access-control-max-age: 5
"
            ),
            "{preflight}"
        );
    }

    /// Rules with compression: `/usual`, with every default; `/listed`, of a type and a
    /// length of its own; and `/calls`, whose grpc-web calls are bridged.
    const COMPRESSED: &str = r#"
listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: api
    listeners: [web]
    hostnames: [{ name: api.example.com, falls_through: false }]
    rules:
      - matches: [{ path: { prefix: /usual } }]
        filters: [{ type: request_header_modifier, remove: [accept-encoding] }]
        forward: { backends: [{ upstream: items, weight: 1 }] }
        compression: {}
      - matches: [{ path: { prefix: /listed } }]
        forward: { backends: [{ upstream: items, weight: 1 }] }
        compression: { content_types: [application/json, text/event-stream], min_length: 5000 }
      - matches: [{ path: { prefix: /calls } }]
        forward: { backends: [{ upstream: calls, weight: 1 }], grpc_web: true }
        compression: {}
upstreams:
  items: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000"] } }
  calls: { load_balancer: p2c, protocol: http2, endpoints: { listed: ["127.0.0.1:9001"] } }
"#;

    /// What is said of compression for a request to a rule with it: its lines, trimmed.
    fn compression_of(protocol: &str, method: &str, path: &str, headers: &[&str]) -> Vec<String> {
        let snapshot = Snapshot::new(serde_saphyr::from_str(COMPRESSED).unwrap()).unwrap();
        let web = snapshot.listener("web").unwrap();
        let url = format!("http://api.example.com{path}");
        let text = snapshot
            .explain(web, &asked(protocol, method, &url, headers))
            .unwrap()
            .text();
        let from = text
            .lines()
            .skip_while(|line| !line.starts_with("compress "));
        let lines: Vec<String> = from
            .enumerate()
            .take_while(|(at, line)| *at == 0 || line.starts_with("          "))
            .map(|(_, line)| line.trim_start_matches("compress").trim().to_owned())
            .collect();
        assert!(!lines.is_empty(), "{text}");
        lines
    }

    /// A rule's compression says which answers it is for, and whether this request's may be
    /// one, read of the request as its client sent it; or why it is not, whatever the answer.
    #[test]
    fn a_rule_s_compression_says_whether_the_answer_may_be_compressed() {
        const USUAL: &str = "HTML, CSS, plain text, JavaScript, JSON, XML and SVG, from 1024 bytes";
        const TAKES: &str = "Accept-Encoding: gzip, br";
        const YES: &str = "this answer: gzip, if it is one of those";
        assert_eq!(
            compression_of("1.1", "GET", "/usual", &[TAKES]),
            [USUAL, YES]
        );
        assert_eq!(
            compression_of("2", "GET", "/listed", &[TAKES]),
            ["application/json, text/event-stream, from 5000 bytes", YES]
        );
        for (protocol, headers, why) in [
            (
                "1.1",
                &["Accept-Encoding: br"][..],
                "its Accept-Encoding asks for no coding the gateway has",
            ),
            (
                "1.1",
                &[],
                "its Accept-Encoding asks for no coding the gateway has",
            ),
            ("1.0", &[TAKES], "its client speaks HTTP/1.0"),
            (
                "2",
                &[TAKES, "Sec-Fetch-Site: cross-site", "Cookie: a=1"],
                "another site may have made it, with its client's credentials",
            ),
            (
                "2",
                &[TAKES, "Content-Type: application/grpc"],
                "the request is a gRPC call",
            ),
            (
                "1.1",
                &[
                    TAKES,
                    "Upgrade: websocket",
                    "Connection: upgrade",
                    "Sec-WebSocket-Version: 13",
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
                ],
                "the request opens a WebSocket",
            ),
        ] {
            assert_eq!(
                compression_of(protocol, "GET", "/usual", headers),
                [USUAL.to_owned(), format!("not this answer: {why}")]
            );
        }
        // A grpc-web call is a call where its rule bridges it, and nowhere else.
        let web = [TAKES, "Content-Type: application/grpc-web+proto"];
        assert_eq!(
            compression_of("1.1", "POST", "/calls/pages.Pages/About", &web),
            [USUAL, "not this answer: the request is a gRPC call"]
        );
        assert_eq!(compression_of("1.1", "POST", "/usual", &web), [USUAL, YES]);
    }
}
