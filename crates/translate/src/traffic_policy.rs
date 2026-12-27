//! TrafficPolicies ([04 §4](../../../docs/04-control-plane.md)): how requests are sent to the
//! pods of the Services they target, by `sessionPersistence` and `loadBalancing`, and how
//! many each pod has at once, by `protection` ([25](../../../docs/25-backend-protection.md)).
//!
//! **A setting is the Service's own**: every upstream an HTTPRoute, a GRPCRoute or an Ingress
//! reaches the Service by has it, whichever port. Not a TLS, TCP or UDP route's, which sees
//! no requests, so no cookies and no keys, and nothing to count. One reached by the
//! Service's cluster IP, behind which the gateway chooses no pod, has `protection` alone, its
//! one endpoint bounded as a pod is.
//!
//! **Each setting is held by itself.** Of two policies stating one setting on one Service the
//! older holds it there, then the first by name; the other's other settings and Services are
//! its own still.
//!
//! **One that cannot be served applies nothing**, none of its settings, and holds them on
//! its Services all the same, as a RoutePolicy does: its status says why.

use crate::auth::full_elsewhere;
use crate::cluster::Indexed;
use crate::http_route::milliseconds;
use crate::status::{Condition, TrafficPolicyStatus};
use crate::{Finding, Object, Problem, namespace};
use edgerush_config::{
    Config, ConsistentHash, Endpoints, Filter, HashKey, Protection, ProtectionQueue, Rule,
    SessionPersistence, session_persistence_problems,
};
use edgerush_planes::traffic_policy::{
    TrafficPolicy, TrafficPolicyLoadBalancing, TrafficPolicyProtection,
    TrafficPolicySessionPersistence, TrafficPolicySpec,
};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU32, NonZeroU64};

/// How many hostnames, Services or Ingresses a message names before it counts the rest.
const MOST_NAMED: usize = 5;

/// A setting a policy may state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Setting {
    LoadBalancing,
    Protection,
    SessionPersistence,
}

impl Setting {
    const ALL: [Self; 3] = [
        Self::LoadBalancing,
        Self::Protection,
        Self::SessionPersistence,
    ];

    /// As a policy writes it.
    fn written(self) -> &'static str {
        match self {
            Self::LoadBalancing => "loadBalancing",
            Self::Protection => "protection",
            Self::SessionPersistence => "sessionPersistence",
        }
    }

    /// Whether `spec` states it, whether or not it can be served.
    fn stated_in(self, spec: &TrafficPolicySpec) -> bool {
        match self {
            Self::LoadBalancing => spec.load_balancing.is_some(),
            Self::Protection => spec.protection.is_some(),
            Self::SessionPersistence => spec.session_persistence.is_some(),
        }
    }
}

/// What a policy asks: each setting it states.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Asked {
    persistence: Option<Persistence>,
    hash: Option<ConsistentHash>,
    protection: Option<Protection>,
}

/// What a policy asks of `sessionPersistence`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Persistence {
    /// The cookie's name: none for one of each Service's own.
    cookie: Option<String>,
    path: String,
    max_age_seconds: Option<NonZeroU64>,
}

impl Persistence {
    /// It, of the Service `service` of `namespace`.
    fn of(&self, namespace: &str, service: &str) -> SessionPersistence {
        SessionPersistence {
            cookie: self
                .cookie
                .clone()
                .unwrap_or_else(|| own_cookie(namespace, service)),
            path: self.path.clone(),
            max_age_seconds: self.max_age_seconds,
        }
    }
}

/// The cookie of the Service `service` of `namespace` where its policy names none:
/// `edgerush-` and the first 32 bits of a SHA-256 of `<namespace>/<service>`, the same in
/// every data plane, and no other Service's.
fn own_cookie(namespace: &str, service: &str) -> String {
    let digest = boring::sha::sha256(format!("{namespace}/{service}").as_bytes());
    let [a, b, c, d, ..] = digest;
    format!("edgerush-{:08x}", u32::from_be_bytes([a, b, c, d]))
}

/// What `spec` asks.
///
/// # Errors
///
/// Why it cannot be served: what its CRD refuses first, and what the data plane would, by
/// the code it checks its config with.
fn asked(spec: &TrafficPolicySpec) -> Result<Asked, String> {
    if !Setting::ALL.iter().any(|setting| setting.stated_in(spec)) {
        return Err("it states no setting".to_owned());
    }
    Ok(Asked {
        persistence: spec
            .session_persistence
            .as_ref()
            .map(asked_persistence)
            .transpose()?,
        hash: spec.load_balancing.as_ref().map(asked_hash).transpose()?,
        protection: spec.protection.as_ref().map(asked_protection).transpose()?,
    })
}

/// What `protection` asks.
///
/// # Errors
///
/// As [`asked`].
fn asked_protection(protection: &TrafficPolicyProtection) -> Result<Protection, String> {
    let count = |field: &str, stated: i32| {
        u32::try_from(stated)
            .ok()
            .and_then(NonZeroU32::new)
            .ok_or_else(|| format!("its protection's {field} is {stated}: at least 1"))
    };
    let queue = protection.queue.as_ref().map(|queue| {
        let timeout_ms = NonZeroU64::new(milliseconds(&queue.timeout)?).ok_or_else(|| {
            format!(
                "its protection's queue.timeout is `{}`: longer than zero",
                queue.timeout
            )
        })?;
        Ok::<_, String>(ProtectionQueue {
            size: count("queue.size", queue.size)?,
            timeout_ms,
        })
    });
    Ok(Protection {
        max_in_flight: count("maxInFlightPerPod", protection.max_in_flight_per_pod)?,
        queue: queue.transpose()?,
    })
}

/// What `balancing` asks.
///
/// # Errors
///
/// As [`asked`].
fn asked_hash(balancing: &TrafficPolicyLoadBalancing) -> Result<ConsistentHash, String> {
    let hash = &balancing.consistent_hash;
    let (header, parameter) = (hash.header.as_ref(), hash.query_parameter.as_ref());
    let asked = match (hash.r#type.as_str(), header, parameter) {
        ("Header", Some(header), None) => ConsistentHash::Header(header.name.clone()),
        ("QueryParameter", None, Some(parameter)) => {
            ConsistentHash::QueryParameter(parameter.name.clone())
        }
        ("Client", None, None) => ConsistentHash::Client,
        ("Header" | "QueryParameter" | "Client", _, _) => {
            return Err(format!(
                "a consistentHash of type {} states what that type reads, and nothing else",
                hash.r#type
            ));
        }
        (other, _, _) => {
            return Err(format!(
                "its consistentHash's type is {other}: Header, QueryParameter or Client"
            ));
        }
    };
    match HashKey::of(&asked) {
        Ok(_) => Ok(asked),
        Err(problem) => Err(problem.to_string()),
    }
}

/// What `persistence` asks.
///
/// # Errors
///
/// As [`asked`].
fn asked_persistence(persistence: &TrafficPolicySessionPersistence) -> Result<Persistence, String> {
    if let Some(other) = persistence
        .r#type
        .as_deref()
        .filter(|kind| *kind != "Cookie")
    {
        return Err(format!("its type is {other}: there is Cookie alone"));
    }
    let cookie = &persistence.cookie;
    let permanent = match cookie.lifetime_type.as_deref() {
        None | Some("Session") => false,
        Some("Permanent") => true,
        Some(other) => {
            return Err(format!(
                "its cookie's lifetimeType is {other}, neither Session nor Permanent"
            ));
        }
    };
    let max_age_seconds = match (&persistence.absolute_timeout, permanent) {
        (None, false) => None,
        (None, true) => return Err("a Permanent cookie needs an absoluteTimeout".to_owned()),
        (Some(_), false) => {
            return Err("absoluteTimeout is a Permanent cookie's alone".to_owned());
        }
        (Some(written), true) => {
            let timeout = milliseconds(written)?;
            let seconds = NonZeroU64::new(timeout / 1_000).filter(|_| timeout % 1_000 == 0);
            Some(seconds.ok_or_else(|| {
                format!("absoluteTimeout `{written}` is not a whole number of seconds from 1")
            })?)
        }
    };
    let asked = Persistence {
        cookie: cookie.name.clone(),
        path: cookie.path.clone().unwrap_or_else(|| "/".to_owned()),
        max_age_seconds,
    };
    // Of any Service: a name of its own is always one a cookie can have.
    match session_persistence_problems(&asked.of("", "")).first() {
        Some(problem) => Err(problem.to_string()),
        None => Ok(asked),
    }
}

/// Why a TrafficPolicy of `spec`, judged alone, could not be served, if it could not: the
/// reason its status would give. What its webhook refuses it for (04 §3).
#[must_use]
pub fn traffic_policy_refused_alone(spec: &TrafficPolicySpec) -> Option<String> {
    asked(spec).err()
}

/// What became of one of a policy's targets.
#[derive(Debug)]
enum CameTo {
    /// It is there: the settings of the policy's that an older one states on it too, and holds
    /// there, with that policy. The policy holds its others.
    There(Vec<(Setting, Object)>),
    /// It is not there, and why.
    NotFound(String),
}

/// One of a policy's targets.
#[derive(Debug)]
struct Target {
    /// The Service's name, where it is one's.
    service: String,
    /// The target, as it is written.
    written: String,
    came_to: CameTo,
}

/// A policy, judged.
#[derive(Debug)]
struct Judged {
    object: Object,
    generation: i64,
    /// What the Services it holds have, or why it cannot be served.
    asked: Result<Asked, String>,
    /// Why it cannot be implemented here, if it cannot.
    unimplementable: Option<String>,
    targets: Vec<Target>,
}

/// The policies, judged, and which holds each Service.
#[derive(Debug, Default)]
pub(crate) struct TrafficPolicies {
    /// What their status is said of: the data plane's Gateway, and its IngressClass.
    ancestors: Vec<Object>,
    /// Every policy, oldest first, then by namespace and name.
    judged: Vec<Judged>,
    /// The policy whose settings each Service there has, by its position in `judged`: by the
    /// Service's namespace, then name, and the setting.
    holding: BTreeMap<(String, String), BTreeMap<Setting, usize>>,
}

/// A Service requests are sent to, by namespace and name.
type Service<'a> = (&'a str, &'a str);

/// What the config sends to Services on behalf of one ancestor: the Gateway's routes, or the
/// class's Ingresses.
#[derive(Debug, Default)]
struct Sends<'a> {
    /// The Services sent any request: a client's, a mirror's copy, or an external
    /// authorization's check.
    reached: BTreeSet<Service<'a>>,
    /// The Ingresses that reach each by its cluster IP.
    by_address: BTreeMap<Service<'a>, BTreeSet<String>>,
    /// The hostnames each persistent one is reached on.
    hosts: BTreeMap<Service<'a>, BTreeSet<String>>,
}

impl TrafficPolicies {
    /// Every TrafficPolicy of `cluster`, judged, oldest first, then by namespace and name:
    /// what each states and which Services it holds, their status said of `ancestors`, the
    /// data plane's Gateway and its IngressClass, those of the two it has.
    pub(crate) fn of(cluster: &Indexed<'_>, ancestors: Vec<Object>) -> Self {
        let mut policies: Vec<&TrafficPolicy> = cluster.traffic_policies.iter().collect();
        policies.sort_by_key(|policy| {
            let metadata = &policy.metadata;
            (
                metadata.creation_timestamp.clone(),
                namespace(metadata).to_owned(),
                metadata.name.clone(),
            )
        });
        let mut all = Self {
            ancestors,
            ..Self::default()
        };
        for policy in policies {
            let at = all.judged.len();
            let object = Object::of("TrafficPolicy", &policy.metadata);
            let targets = policy
                .spec
                .target_refs
                .iter()
                .map(|target| {
                    let is_service = target.group.is_empty() && target.kind == "Service";
                    let there = is_service
                        && cluster
                            .service
                            .get(&object.namespace, &target.name)
                            .is_some();
                    let came_to = if there {
                        let holding = all
                            .holding
                            .entry((object.namespace.clone(), target.name.clone()))
                            .or_default();
                        let stated = Setting::ALL
                            .into_iter()
                            .filter(|setting| setting.stated_in(&policy.spec));
                        let mut conflicted = Vec::new();
                        for setting in stated {
                            match holding.entry(setting) {
                                Entry::Vacant(free) => {
                                    free.insert(at);
                                }
                                // Not found where one policy names it twice, which its CRD
                                // refuses.
                                Entry::Occupied(held) => conflicted.extend(
                                    all.judged
                                        .get(*held.get())
                                        .map(|by| (setting, by.object.clone())),
                                ),
                            }
                        }
                        CameTo::There(conflicted)
                    } else if is_service {
                        CameTo::NotFound("it is not there".to_owned())
                    } else {
                        CameTo::NotFound("a target is a Service".to_owned())
                    };
                    Target {
                        service: target.name.clone(),
                        written: format!("{} {}/{}", target.kind, object.namespace, target.name),
                        came_to,
                    }
                })
                .collect();
            let held = policy
                .status
                .as_ref()
                .map(|status| status.ancestors.as_slice())
                .unwrap_or_default()
                .iter()
                .map(|ancestor| {
                    let to = &ancestor.ancestor_ref;
                    let of = (
                        to.kind.as_deref(),
                        to.namespace.as_deref(),
                        to.name.as_str(),
                    );
                    (ancestor.controller_name.as_str(), of)
                });
            all.judged.push(Judged {
                generation: policy.metadata.generation.unwrap_or_default(),
                asked: asked(&policy.spec),
                unimplementable: full_elsewhere(&object.namespace, held, &all.ancestors),
                object,
                targets,
            });
        }
        all
    }

    /// The `session_persistence` of an upstream that reaches the Service `service` of
    /// `namespace` by its endpoints for an HTTP or gRPC route: none without a policy that
    /// holds it there and can be served.
    pub(crate) fn persistence(&self, namespace: &str, service: &str) -> Option<SessionPersistence> {
        let asked = self.asked(Setting::SessionPersistence, namespace, service)?;
        Some(asked.persistence.as_ref()?.of(namespace, service))
    }

    /// The `consistent_hash` of such an upstream, likewise.
    pub(crate) fn consistent_hash(&self, namespace: &str, service: &str) -> Option<ConsistentHash> {
        self.asked(Setting::LoadBalancing, namespace, service)?
            .hash
            .clone()
    }

    /// The `protection` of an upstream that reaches the Service `service` of `namespace` for
    /// an HTTP or gRPC route, by its endpoints or by its cluster IP: none without a policy
    /// that holds it there and can be served.
    pub(crate) fn protection(&self, namespace: &str, service: &str) -> Option<Protection> {
        self.asked(Setting::Protection, namespace, service)?
            .protection
    }

    /// What is asked by the policy that holds `setting` on the Service `service` of
    /// `namespace`, if one does and can be served.
    fn asked(&self, setting: Setting, namespace: &str, service: &str) -> Option<&Asked> {
        // No policy at all is the common case.
        if self.holding.is_empty() {
            return None;
        }
        let holder = self
            .holding
            .get(&(namespace.to_owned(), service.to_owned()))?
            .get(&setting)?;
        let judged = &self.judged[*holder];
        if judged.unimplementable.is_some() {
            return None;
        }
        judged.asked.as_ref().ok()
    }

    /// Says in `report` what keeps each policy from applying, and what it cannot do where it
    /// does; and what the status of each is to say of each ancestor `config`, what the data
    /// plane is given, sends requests to a target of it for, oldest first, then by namespace
    /// and name: none for one that cannot be implemented here, whose status has no room to
    /// say so (04 §6).
    pub(crate) fn statuses(
        &self,
        config: &Config,
        report: &mut Vec<Finding>,
    ) -> Vec<TrafficPolicyStatus> {
        if self.judged.is_empty() {
            return Vec::new();
        }
        let sends: Vec<(&Object, Sends<'_>)> = self
            .ancestors
            .iter()
            .map(|ancestor| (ancestor, sent(config, ancestor.kind == "IngressClass")))
            .collect();
        let given = given(config);
        let mut statuses = Vec::new();
        for judged in &self.judged {
            let mut say = |problem| {
                report.push(Finding {
                    object: judged.object.clone(),
                    problem,
                });
            };
            for target in &judged.targets {
                for problem in target.problems() {
                    say(problem);
                }
            }
            // None there at all is likely a mistake, and no status can say it: reached by
            // nothing, the policy has none, as a RateLimitPolicy's.
            if !judged.targets.is_empty()
                && judged
                    .targets
                    .iter()
                    .all(|target| matches!(target.came_to, CameTo::NotFound(_)))
            {
                say(Problem::TrafficTargetsNoneThere);
            }
            let unserved = judged.unimplementable.as_ref();
            if let Some(why) = unserved.or(judged.asked.as_ref().err()) {
                say(Problem::TrafficPolicyUnserved(why.clone()));
            }
            let mut noted = BTreeSet::new();
            for (ancestor, sends) in &sends {
                let namespace = judged.object.namespace.as_str();
                let reached = judged.targets.iter().any(|target| {
                    !matches!(target.came_to, CameTo::NotFound(_))
                        && sends
                            .reached
                            .contains(&(namespace, target.service.as_str()))
                });
                if !reached || judged.unimplementable.is_some() {
                    continue;
                }
                let notes = judged.notes(sends, &given);
                statuses.push(TrafficPolicyStatus {
                    policy: judged.object.clone(),
                    generation: judged.generation,
                    ancestor: (*ancestor).clone(),
                    conditions: vec![judged.accepted(&notes)],
                });
                noted.extend(notes);
            }
            for note in noted {
                say(Problem::TrafficNotKept(note));
            }
        }
        statuses
    }
}

/// The Service an upstream translation names is of: `<namespace>/<service>/<port>`, and
/// after it what sets it apart from the port's others.
fn service_of(upstream: &str) -> Option<Service<'_>> {
    let mut parts = upstream.split('/');
    Some((parts.next()?, parts.next()?))
}

/// The upstreams `rule` sends requests to beside the backends that answer its clients: its
/// mirrors', and its external authorization's.
fn beside(rule: &Rule) -> impl Iterator<Item = &str> {
    let mirrors = rule.filters.iter().filter_map(|filter| match filter {
        Filter::RequestMirror(mirror) => Some(mirror.upstream.as_str()),
        _ => None,
    });
    let external = rule.auth.as_ref().and_then(|auth| auth.external.as_ref());
    mirrors.chain(external.map(|external| external.upstream.as_str()))
}

/// What the routes of `config` send to Services: its Ingresses', where `of_ingresses`, else
/// its Gateway's.
fn sent(config: &Config, of_ingresses: bool) -> Sends<'_> {
    let mut sends = Sends::default();
    for route in &config.routes {
        let ingress = crate::events::ingress_of(&route.name);
        if ingress.is_some() != of_ingresses {
            continue;
        }
        sends
            .reached
            .extend(route.rules.iter().flat_map(beside).filter_map(service_of));
        let backends = route
            .rules
            .iter()
            .filter_map(|rule| rule.forward.as_ref())
            .flat_map(|forward| &forward.backends);
        let names: BTreeSet<&str> = backends
            .filter_map(|backend| backend.upstream.as_deref())
            .collect();
        for name in names {
            let (Some(service), Some(upstream)) = (service_of(name), config.upstreams.get(name))
            else {
                continue;
            };
            sends.reached.insert(service);
            if let (Endpoints::Dns(_), Some(ingress)) = (&upstream.endpoints, &ingress) {
                let by = sends.by_address.entry(service).or_default();
                by.insert(ingress.to_string());
            }
            if upstream.session_persistence.is_some() {
                let hosts = sends.hosts.entry(service).or_default();
                hosts.extend(route.hostnames.iter().map(|host| host.name.clone()));
            }
        }
    }
    sends
}

/// The Services whose cookie each hostname, cookie's name and path is, of every route of
/// `config`: a browser keeps one cookie for the three.
fn given(config: &Config) -> BTreeMap<(String, &str, &str), BTreeSet<Service<'_>>> {
    let mut given: BTreeMap<(String, &str, &str), BTreeSet<Service<'_>>> = BTreeMap::new();
    for route in &config.routes {
        let backends = route
            .rules
            .iter()
            .filter_map(|rule| rule.forward.as_ref())
            .flat_map(|forward| &forward.backends);
        for name in backends.filter_map(|backend| backend.upstream.as_deref()) {
            let Some(service) = service_of(name) else {
                continue;
            };
            let Some(persistence) = config
                .upstreams
                .get(name)
                .and_then(|upstream| upstream.session_persistence.as_ref())
            else {
                continue;
            };
            for hostname in &route.hostnames {
                given
                    .entry((
                        hostname.name.clone(),
                        persistence.cookie.as_str(),
                        persistence.path.as_str(),
                    ))
                    .or_default()
                    .insert(service);
            }
        }
    }
    given
}

/// `names`, the first few of them, and how many more there are.
fn some(names: &BTreeSet<String>) -> String {
    let first: Vec<&str> = names.iter().take(MOST_NAMED).map(String::as_str).collect();
    let more = names.len().saturating_sub(MOST_NAMED);
    if more == 0 {
        first.join(", ")
    } else {
        format!("{} and {more} more", first.join(", "))
    }
}

impl Target {
    /// Why the policy, or a setting of it, applies nothing to it, if it does not.
    fn problems(&self) -> Vec<Problem> {
        match &self.came_to {
            CameTo::There(conflicted) => conflicted
                .iter()
                .map(|(setting, by)| Problem::TrafficConflicted {
                    target: self.written.clone(),
                    setting: setting.written(),
                    by: by.clone(),
                })
                .collect(),
            CameTo::NotFound(why) => vec![Problem::TrafficTargetNotFound {
                target: self.written.clone(),
                why: why.clone(),
            }],
        }
    }

    /// Whether the policy, which states `setting`, holds it here.
    fn holds(&self, setting: Setting) -> bool {
        match &self.came_to {
            CameTo::There(conflicted) => conflicted.iter().all(|(held, _)| *held != setting),
            CameTo::NotFound(_) => false,
        }
    }
}

impl Judged {
    /// What it does not do for some of what `sends` sends to the Services it holds: nothing
    /// for an Ingress that reaches one by its cluster IP; and keep no client of one whose
    /// cookie, as `given` has them, is another Service's too.
    fn notes(
        &self,
        sends: &Sends<'_>,
        given: &BTreeMap<(String, &str, &str), BTreeSet<Service<'_>>>,
    ) -> Vec<String> {
        let Ok(asked) = &self.asked else {
            return Vec::new();
        };
        let namespace = self.object.namespace.as_str();
        let mut notes = Vec::new();
        for target in &self.targets {
            let service = (namespace, target.service.as_str());
            let hashes = asked.hash.is_some() && target.holds(Setting::LoadBalancing);
            let persistence = asked
                .persistence
                .as_ref()
                .filter(|_| target.holds(Setting::SessionPersistence));
            if let Some(by) = sends.by_address.get(&service) {
                let done = match (persistence.is_some(), hashes) {
                    (true, true) => "keeps no client, and hashes no request,",
                    (true, false) => "keeps no client",
                    (false, true) => "hashes no request",
                    (false, false) => continue,
                };
                notes.push(format!(
                    "{done} of {}, which reaches {} by its cluster IP",
                    some(by),
                    target.written
                ));
            }
            let Some(persistence) = persistence else {
                continue;
            };
            let persistence = persistence.of(namespace, &target.service);
            let mut others = BTreeSet::new();
            let mut shared = BTreeSet::new();
            for host in sends.hosts.get(&service).into_iter().flatten() {
                let cookie = (
                    host.clone(),
                    persistence.cookie.as_str(),
                    persistence.path.as_str(),
                );
                for (namespace, name) in given.get(&cookie).into_iter().flatten() {
                    if (*namespace, *name) != service {
                        others.insert(format!("Service {namespace}/{name}"));
                        shared.insert(host.clone());
                    }
                }
            }
            if !others.is_empty() {
                notes.push(format!(
                    "keeps no client of {} on {}: its cookie `{}` is that of {} there too, and \
                     each overwrites the other's",
                    target.written,
                    some(&shared),
                    persistence.cookie,
                    some(&others)
                ));
            }
        }
        notes
    }

    /// Its `Accepted`: false `Invalid` where it cannot be served, else `Conflicted`, naming
    /// each setting an older policy states on a Service of its, and that policy, of its own
    /// namespace, else `TargetNotFound`, else true; `notes`, what it does not do, said with it.
    fn accepted(&self, notes: &[String]) -> Condition {
        if let Err(why) = &self.asked {
            return Condition::new("Accepted", false, "Invalid", why.clone());
        }
        let of = |wanted: fn(&CameTo) -> bool| -> Vec<String> {
            self.targets
                .iter()
                .filter(|target| wanted(&target.came_to))
                .flat_map(Target::problems)
                .map(|problem| problem.to_string())
                .collect()
        };
        let conflicted =
            of(|came_to| matches!(came_to, CameTo::There(conflicted) if !conflicted.is_empty()));
        let not_found = of(|came_to| matches!(came_to, CameTo::NotFound(_)));
        let (accepted, reason, mut whys) = if !conflicted.is_empty() {
            (false, "Conflicted", conflicted)
        } else if !not_found.is_empty() {
            (false, "TargetNotFound", not_found)
        } else {
            (true, "Accepted", Vec::new())
        };
        whys.extend(notes.iter().cloned());
        Condition::new("Accepted", accepted, reason, whys.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(persistence: &str) -> TrafficPolicySpec {
        serde_saphyr::from_str(&format!("{{ targetRefs: [], {persistence} }}")).unwrap()
    }

    /// What the data plane is given of what a policy states, its fields as Gateway API has
    /// them: a cookie of the Service's own, for every path and until the browser's session
    /// ends, unless it says otherwise.
    #[test]
    fn a_policy_asks_for_what_the_data_plane_is_given() {
        let of = |persistence: &str| {
            let asked = asked(&spec(persistence)).unwrap();
            asked.persistence.unwrap().of("shop", "cart")
        };
        let plain = of("sessionPersistence: { cookie: {} }");
        // Clients hold it: a change of it moves every one of them.
        assert_eq!(plain.cookie, "edgerush-5f34a271");
        assert_eq!((plain.path.as_str(), plain.max_age_seconds), ("/", None));
        let of_each = |namespace, service| {
            let asked = asked(&spec("sessionPersistence: { cookie: {} }")).unwrap();
            asked.persistence.unwrap().of(namespace, service).cookie
        };
        assert_ne!(of_each("shop", "orders"), plain.cookie);
        assert_ne!(of_each("blog", "cart"), plain.cookie);
        assert_eq!(
            of(
                "sessionPersistence: { type: Cookie, absoluteTimeout: 1h30m, cookie: { name: cart, path: /cart, lifetimeType: Permanent } }"
            ),
            SessionPersistence {
                cookie: "cart".to_owned(),
                path: "/cart".to_owned(),
                max_age_seconds: NonZeroU64::new(5_400),
            }
        );
    }

    /// A consistent hash is by the one key its type names.
    #[test]
    fn a_hash_is_by_the_key_its_type_names() {
        let of = |hash: &str| {
            let spec = spec(&format!("loadBalancing: {{ consistentHash: {hash} }}"));
            asked(&spec).map(|asked| {
                assert_eq!(asked.persistence, None);
                asked.hash.unwrap()
            })
        };
        assert_eq!(
            of("{ type: Header, header: { name: X-Tenant } }"),
            Ok(ConsistentHash::Header("X-Tenant".to_owned()))
        );
        assert_eq!(
            of("{ type: QueryParameter, queryParameter: { name: room } }"),
            Ok(ConsistentHash::QueryParameter("room".to_owned()))
        );
        assert_eq!(of("{ type: Client }"), Ok(ConsistentHash::Client));
        for (refused, why) in [
            (
                "{ type: Header }",
                "a consistentHash of type Header states what that type reads, and nothing else",
            ),
            (
                "{ type: Client, header: { name: a } }",
                "a consistentHash of type Client states what that type reads, and nothing else",
            ),
            (
                "{ type: Cookie }",
                "its consistentHash's type is Cookie: Header, QueryParameter or Client",
            ),
            (
                "{ type: Header, header: { name: a b } }",
                "`consistent_hash.header` is `a b`: not a header's name",
            ),
            (
                "{ type: QueryParameter, queryParameter: { name: '' } }",
                "`consistent_hash.query_parameter` is empty: the parameter's name",
            ),
        ] {
            assert_eq!(of(refused), Err(why.to_owned()), "{refused}");
        }
    }

    /// Protection is a bound alone, or with a queue, whose size and wait are both stated:
    /// each at least one, whatever the CRD has let through.
    #[test]
    fn protection_is_a_bound_and_a_queue_where_one_is_asked() {
        let of = |protection: &str| {
            asked(&spec(&format!("protection: {protection}"))).map(|asked| {
                assert_eq!((asked.persistence, asked.hash), (None, None));
                let Protection {
                    max_in_flight,
                    queue,
                } = asked.protection.unwrap();
                let queue = queue.map(|queue| (queue.size.get(), queue.timeout_ms.get()));
                (max_in_flight.get(), queue)
            })
        };
        assert_eq!(of("{ maxInFlightPerPod: 20 }"), Ok((20, None)));
        assert_eq!(
            of("{ maxInFlightPerPod: 2147483647, queue: { size: 100, timeout: 1m2s500ms } }"),
            Ok((2_147_483_647, Some((100, 62_500))))
        );
        for (refused, why) in [
            (
                "{ maxInFlightPerPod: 0 }",
                "its protection's maxInFlightPerPod is 0: at least 1",
            ),
            (
                "{ maxInFlightPerPod: -1 }",
                "its protection's maxInFlightPerPod is -1: at least 1",
            ),
            (
                "{ queue: { size: 10, timeout: 2s } }",
                "its protection's maxInFlightPerPod is 0: at least 1",
            ),
            (
                "{ maxInFlightPerPod: 20, queue: { size: 0, timeout: 2s } }",
                "its protection's queue.size is 0: at least 1",
            ),
            (
                "{ maxInFlightPerPod: 20, queue: { size: 10, timeout: 0s } }",
                "its protection's queue.timeout is `0s`: longer than zero",
            ),
            (
                "{ maxInFlightPerPod: 20, queue: { size: 10, timeout: 2 } }",
                "a duration of `2` is not one translation reads",
            ),
        ] {
            assert_eq!(of(refused), Err(why.to_owned()), "{refused}");
        }
    }

    /// A policy judged alone is refused for what the data plane would refuse, as its status
    /// says it, and for what its CRD refuses first; never for a setting it does not know.
    #[test]
    fn a_policy_alone_is_refused_for_what_the_data_plane_would_refuse() {
        for served in [
            "cookie: {}",
            "cookie: { lifetimeType: Session }",
            "absoluteTimeout: 99999h, cookie: { lifetimeType: Permanent }",
        ] {
            let spec = spec(&format!("sessionPersistence: {{ {served} }}"));
            assert_eq!(traffic_policy_refused_alone(&spec), None, "{served}");
        }
        assert_eq!(
            traffic_policy_refused_alone(&spec("")).as_deref(),
            Some("it states no setting")
        );
        for (refused, why) in [
            (
                "type: Header, cookie: {}",
                "its type is Header: there is Cookie alone",
            ),
            (
                "cookie: { lifetimeType: Forever }",
                "its cookie's lifetimeType is Forever, neither Session nor Permanent",
            ),
            (
                "cookie: { lifetimeType: Permanent }",
                "a Permanent cookie needs an absoluteTimeout",
            ),
            (
                "absoluteTimeout: 1h, cookie: {}",
                "absoluteTimeout is a Permanent cookie's alone",
            ),
            (
                "absoluteTimeout: 0s, cookie: { lifetimeType: Permanent }",
                "absoluteTimeout `0s` is not a whole number of seconds from 1",
            ),
            (
                "absoluteTimeout: 1s500ms, cookie: { lifetimeType: Permanent }",
                "absoluteTimeout `1s500ms` is not a whole number of seconds from 1",
            ),
            (
                "absoluteTimeout: 1d, cookie: { lifetimeType: Permanent }",
                "a duration of `1d` is not one translation reads",
            ),
            (
                "absoluteTimeout: 99999h1s, cookie: { lifetimeType: Permanent }",
                "`session_persistence.max_age_seconds` is 359996401: at most 359996400, 99,999 \
                 hours",
            ),
            (
                "cookie: { name: a b }",
                "`session_persistence.cookie` is `a b`: not a cookie's name",
            ),
            (
                "cookie: { path: cart }",
                "`session_persistence.path` is `cart`: a path from `/`, visible ASCII without `;`",
            ),
        ] {
            let spec = spec(&format!("sessionPersistence: {{ {refused} }}"));
            assert_eq!(
                traffic_policy_refused_alone(&spec).as_deref(),
                Some(why),
                "{refused}"
            );
        }
    }

    /// A Service not there is a note, as it may come to be; what the policy's writer is to
    /// mend is not.
    #[test]
    fn only_what_may_mend_itself_is_a_note() {
        let target = || "Service shop/cart".to_owned();
        let not_there = Problem::TrafficTargetNotFound {
            target: target(),
            why: "it is not there".to_owned(),
        };
        assert!(not_there.is_note());
        assert!(!Problem::TrafficTargetsNoneThere.is_note());
        assert!(!Problem::TrafficPolicyUnserved("why".to_owned()).is_note());
        assert!(!Problem::TrafficNotKept("why".to_owned()).is_note());
    }

    /// A message names a few and counts the rest, so that a policy of a great many
    /// hostnames has a status that can be read, and written.
    #[test]
    fn a_long_list_is_counted_after_its_first_few() {
        let names = |n: usize| (0..n).map(|n| format!("h{n}")).collect::<BTreeSet<_>>();
        assert_eq!(some(&names(5)), "h0, h1, h2, h3, h4");
        assert_eq!(some(&names(7)), "h0, h1, h2, h3, h4 and 2 more");
    }
}
