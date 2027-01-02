//! The control plane's writes, of status and of the data planes' Services
//! ([04 §6](../../../docs/04-control-plane.md)), on a task of their own, so that a slow API
//! server holds up no config. The control loop works out every write that is wanted and
//! hands them over whole, each round's in place of the last's: so nothing queues, and what
//! is written is always what the newest round wants.
//!
//! They are made one at a time, in the order given, while this replica leads. One made is
//! not made again until its object is seen to have changed, or it is to say something else;
//! one that failed is made again after a wait, the others going on meanwhile.
//!
//! [`Ledger`] decides what is due, and holds no clock of its own; [`write()`] does it.

use crate::{Said, ServiceNow, service, status};
use edgerush_gateway_api::backend_tls_policy::{BackendTLSPolicy, BackendTLSPolicyStatus};
use edgerush_gateway_api::gateway::{Gateway, GatewayStatus};
use edgerush_gateway_api::gateway_class::{GatewayClass, GatewayClassStatus};
use edgerush_gateway_api::grpc_route::GRPCRoute;
use edgerush_gateway_api::http_route::{HTTPRoute, HTTPRouteStatus};
use edgerush_gateway_api::listener_set::{ListenerSet, ListenerSetStatus};
use edgerush_gateway_api::tcp_route::TCPRoute;
use edgerush_gateway_api::tls_route::TLSRoute;
use edgerush_gateway_api::udp_route::UDPRoute;
use edgerush_kubernetes::{ApiError, ApiServer, Kind, Retry, lease};
use edgerush_planes::access_policy::AccessPolicy;
use edgerush_planes::auth_policy::AuthPolicy;
use edgerush_planes::data_plane::DataPlane;
use edgerush_planes::objects::SERVICE_MANAGED_BY;
use edgerush_planes::rate_limit_policy::RateLimitPolicy;
use edgerush_planes::route_policy::RoutePolicy;
use edgerush_planes::traffic_policy::TrafficPolicy;
use edgerush_translate::Object;
use k8s_openapi::api::core::v1::Service;
use k8s_openapi::api::networking::v1::{Ingress, IngressLoadBalancerIngress};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, ObjectMeta, Time};
use k8s_openapi::jiff::Timestamp;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use tokio::sync::watch;
use tokio::time::Instant;

/// What an object is to say.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Wanted {
    /// The object.
    pub(crate) object: Object,
    /// The `resourceVersion` it was read at, which this was worked out from: none for one
    /// that is not there, or is not followed.
    pub(crate) version: Option<String>,
    /// What it is to say.
    pub(crate) what: What,
}

/// What is written.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum What {
    /// A Gateway API object's or a policy's status, written over the version it was worked
    /// out from and no other.
    Status(Status),
    /// The addresses an Ingress's status says, none taking them away.
    Addresses(Vec<IngressLoadBalancerIngress>),
    /// A data plane's Service, applied.
    Service {
        /// The Service.
        service: Box<Service>,
        /// Whether the one there says otherwise, or there is none.
        differs: bool,
    },
    /// A DataPlane's `Served`, applied; the time of its last transition is given it as it is
    /// written.
    Served(Condition),
    /// Nothing for now, what was last written to stand: what the object is to say is not
    /// known this round.
    AsItIs,
}

/// A status, of the kind its object is.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Status {
    /// A GatewayClass's.
    Class(GatewayClassStatus),
    /// A Gateway's.
    Gateway(GatewayStatus),
    /// A ListenerSet's.
    ListenerSet(ListenerSetStatus),
    /// A route's, of any kind: one type in the spec.
    Route(HTTPRouteStatus),
    /// A policy's, of any kind: Gateway API's one `PolicyStatus`.
    Policy(BackendTLSPolicyStatus),
}

impl Status {
    /// Each of its conditions.
    fn conditions(&mut self) -> Vec<&mut Condition> {
        match self {
            Self::Class(status) => status.conditions.iter_mut().flatten().collect(),
            Self::Gateway(status) => status
                .conditions
                .iter_mut()
                .flatten()
                .chain(
                    status
                        .listeners
                        .iter_mut()
                        .flatten()
                        .flat_map(|listener| &mut listener.conditions),
                )
                .collect(),
            Self::ListenerSet(status) => status
                .conditions
                .iter_mut()
                .flatten()
                .chain(
                    status
                        .listeners
                        .iter_mut()
                        .flatten()
                        .flat_map(|listener| &mut listener.conditions),
                )
                .collect(),
            Self::Route(status) => status
                .parents
                .iter_mut()
                .flat_map(|parent| &mut parent.conditions)
                .collect(),
            Self::Policy(status) => status
                .ancestors
                .iter_mut()
                .flat_map(|ancestor| &mut ancestor.conditions)
                .collect(),
        }
    }
}

impl What {
    /// Whether it says what `other` does, but for the times of its conditions: each round
    /// that wants a condition changed gives it the time of that round.
    fn says_as(&self, other: &Self) -> bool {
        let timeless = |what: &Self| {
            let mut what = what.clone();
            let conditions = match &mut what {
                Self::Status(status) => status.conditions(),
                Self::Served(condition) => vec![condition],
                Self::Addresses(_) | Self::Service { .. } | Self::AsItIs => Vec::new(),
            };
            for condition in conditions {
                condition.last_transition_time = Time(Timestamp::UNIX_EPOCH);
            }
            what
        };
        match (self, other) {
            (Self::Service { service, .. }, Self::Service { service: other, .. }) => {
                service == other
            }
            _ => timeless(self) == timeless(other),
        }
    }
}

impl Wanted {
    /// `status` for `object`, whose `metadata` is as it was read.
    pub(crate) fn status(object: Object, metadata: &ObjectMeta, status: Status) -> Self {
        Self {
            object,
            version: metadata.resource_version.clone(),
            what: What::Status(status),
        }
    }

    /// Makes the write on `api`.
    pub(crate) async fn make(&self, api: &ApiServer) -> Result<(), ApiError> {
        let (namespace, name) = (&self.object.namespace, &self.object.name);
        match &self.what {
            What::Status(status) => self.replace(api, status).await,
            What::Addresses(addresses) => {
                let patch = status::patch(addresses)
                    .map_err(|error| ApiError::Unreadable(error.to_string()))?;
                api.patch_status::<Ingress>(namespace, name, &patch).await
            }
            What::Service { service, .. } => api
                .apply::<Service>(SERVICE_MANAGED_BY, namespace, name, service)
                .await
                .map(|_applied| ()),
            What::Served(condition) => {
                api.apply_status::<DataPlane>(
                    SERVICE_MANAGED_BY,
                    namespace,
                    name,
                    &serde_json::json!({ "conditions": [condition] }),
                )
                .await
            }
            What::AsItIs => Ok(()),
        }
    }

    /// Writes `status` over the version it was worked out from.
    async fn replace(&self, api: &ApiServer, status: &Status) -> Result<(), ApiError> {
        match status {
            Status::Class(status) => self.replace_as::<GatewayClass>(api, status).await,
            Status::Gateway(status) => self.replace_as::<Gateway>(api, status).await,
            Status::ListenerSet(status) => self.replace_as::<ListenerSet>(api, status).await,
            Status::Route(status) => match self.object.kind {
                "GRPCRoute" => self.replace_as::<GRPCRoute>(api, status).await,
                "TLSRoute" => self.replace_as::<TLSRoute>(api, status).await,
                "TCPRoute" => self.replace_as::<TCPRoute>(api, status).await,
                "UDPRoute" => self.replace_as::<UDPRoute>(api, status).await,
                _ => self.replace_as::<HTTPRoute>(api, status).await,
            },
            Status::Policy(status) => match self.object.kind {
                "RateLimitPolicy" => self.replace_as::<RateLimitPolicy>(api, status).await,
                "AuthPolicy" => self.replace_as::<AuthPolicy>(api, status).await,
                "RoutePolicy" => self.replace_as::<RoutePolicy>(api, status).await,
                "AccessPolicy" => self.replace_as::<AccessPolicy>(api, status).await,
                "TrafficPolicy" => self.replace_as::<TrafficPolicy>(api, status).await,
                _ => self.replace_as::<BackendTLSPolicy>(api, status).await,
            },
        }
    }

    async fn replace_as<K: Kind>(
        &self,
        api: &ApiServer,
        status: &impl serde::Serialize,
    ) -> Result<(), ApiError> {
        let version = self.version.as_deref().unwrap_or_default();
        api.replace_status::<K>(&self.object.namespace, &self.object.name, version, status)
            .await
    }

    /// Says what became of the write.
    pub(crate) fn say(&self, made: Result<(), &ApiError>, said: &dyn Fn(Said<'_>)) {
        match &self.what {
            What::Status(_) | What::Served(_) => said(Said::GatewayApiStatus {
                object: &self.object,
                written: made,
            }),
            What::Addresses(addresses) => said(Said::Status {
                ingress: &self.object,
                addresses,
                written: made,
            }),
            What::Service { service, .. } => {
                let ports = service::listed(service);
                said(Said::Service {
                    service: &format!("{}/{}", self.object.namespace, self.object.name),
                    now: match made {
                        Ok(()) => ServiceNow::Applied(&ports),
                        Err(error) => ServiceNow::Refused(error),
                    },
                });
            }
            What::AsItIs => {}
        }
    }
}

/// What was made of the writes wanted, and what of them is due.
#[derive(Debug, Default)]
struct Ledger {
    /// Of each object still wanted to say something.
    of: BTreeMap<Object, Made>,
    /// Until when no write is made, and how many in a row were not taken: the API server not
    /// connected to, or too busy, which every other write would find alike.
    away: Option<(Instant, u32)>,
}

/// What was made of an object's writes.
#[derive(Debug, Default)]
struct Made {
    /// The last made: the version it was worked out from, and what it says.
    written: Option<(Option<String>, What)>,
    /// The last, if it failed.
    failed: Option<Failed>,
}

/// A write that failed.
#[derive(Debug)]
struct Failed {
    version: Option<String>,
    what: What,
    /// How many times in a row.
    times: u32,
    /// When it is made again: none where the object has moved past its version, and is
    /// waited on to be seen as it now is.
    due: Option<Instant>,
}

impl Failed {
    /// Whether it was this very write: of the same version, to say the same.
    fn is_of(&self, wanted: &Wanted) -> bool {
        self.version == wanted.version && self.what.says_as(&wanted.what)
    }
}

impl Ledger {
    /// Forgets the objects `wanted` does not name.
    fn keep(&mut self, wanted: &[Wanted]) {
        let named: BTreeSet<&Object> = wanted.iter().map(|wanted| &wanted.object).collect();
        self.of.retain(|object, _| named.contains(object));
    }

    /// Whether `wanted` is to be made at `now`.
    fn is_due(&self, wanted: &Wanted, now: Instant) -> bool {
        if matches!(wanted.what, What::AsItIs) || self.away.is_some_and(|(until, _)| until > now) {
            return false;
        }
        let Some(made) = self.of.get(&wanted.object) else {
            return true;
        };
        if let Some(failed) = &made.failed
            && failed.is_of(wanted)
        {
            return failed.due.is_some_and(|due| due <= now);
        }
        let Some((version, what)) = &made.written else {
            return true;
        };
        // Whether the object, as it was read, is as the write found it: what the write made
        // of it is yet to be seen. Something else to say is written all the same: over a
        // version it has moved past, the API server refuses it, and nothing is lost.
        let unseen = *version == wanted.version;
        let stands = match &wanted.what {
            What::Service { differs, .. } => unseen || !differs,
            // Not followed: what was written is all that is known.
            What::Served(_) => true,
            What::Status(_) | What::Addresses(_) | What::AsItIs => unseen,
        };
        !(stands && what.says_as(&wanted.what))
    }

    /// Takes what became of `wanted`, made at `now`.
    fn done(&mut self, wanted: &Wanted, made: Result<(), &ApiError>, now: Instant) {
        let of = self.of.entry(wanted.object.clone()).or_default();
        let error = match made {
            Ok(()) => {
                of.written = Some((wanted.version.clone(), wanted.what.clone()));
                of.failed = None;
                self.away = None;
                return;
            }
            Err(error) => error,
        };
        let retry = Retry::default();
        let asked = error.retry_after().unwrap_or_default();
        let not_taken = matches!(
            error,
            ApiError::Connect(_) | ApiError::Answered { code: 429, .. }
        );
        if not_taken {
            let before = self.away.map_or(0, |(_, times)| times);
            let until = now + retry.wait(before) + asked;
            self.away = Some((until, before.saturating_add(1)));
            // It was no fault of this one's, which is due as the others are.
            return;
        }
        self.away = None;
        let before = of
            .failed
            .take()
            .filter(|failed| failed.is_of(wanted))
            .map_or(0, |failed| failed.times);
        let moved = error.is_conflict() && matches!(wanted.what, What::Status(_));
        of.failed = Some(Failed {
            version: wanted.version.clone(),
            what: wanted.what.clone(),
            times: before.saturating_add(1),
            due: (!moved).then(|| now + retry.wait(before) + asked),
        });
    }

    /// When the first of `wanted` that waits at `now` is next due, if any does.
    fn next(&self, wanted: &[Wanted], now: Instant) -> Option<Instant> {
        if let Some((until, _)) = self.away
            && until > now
        {
            return Some(until);
        }
        wanted
            .iter()
            .filter_map(|wanted| {
                let failed = self.of.get(&wanted.object)?.failed.as_ref()?;
                failed.is_of(wanted).then_some(failed.due)?
            })
            .min()
    }

    /// `wanted` with the time of its last transition, where that is given as it is written:
    /// the last one written's while its status holds, else `now`.
    fn timed(&self, wanted: &Wanted, now: Timestamp) -> Wanted {
        let mut wanted = wanted.clone();
        if let What::Served(condition) = &mut wanted.what {
            let last =
                self.of
                    .get(&wanted.object)
                    .and_then(|made| match &made.written.as_ref()?.1 {
                        What::Served(last) if last.status == condition.status => {
                            Some(last.last_transition_time.clone())
                        }
                        _ => None,
                    });
            condition.last_transition_time = last.unwrap_or(Time(now));
        }
        wanted
    }
}

/// Makes, through `api`, the writes `wanted` holds, as far as `leading` says this replica
/// leads (always, without it), and says each to `said`. What was made of them is forgotten
/// as this replica stops leading, as another may write otherwise meanwhile. Runs for as long
/// as it is polled, or until `wanted`'s sender is gone.
pub(crate) async fn write(
    api: Rc<ApiServer>,
    mut wanted: watch::Receiver<Rc<Vec<Wanted>>>,
    mut leading: Option<watch::Receiver<bool>>,
    said: Rc<dyn Fn(Said<'_>)>,
) {
    let mut ledger = Ledger::default();
    // Whether the leadership changed since the last round: whatever it is now, another may
    // have led meanwhile.
    let mut turned = false;
    loop {
        let mut leads = true;
        if let Some(leading) = &mut leading {
            turned |= leading.has_changed().unwrap_or(true);
            leads = *leading.borrow_and_update();
        }
        if std::mem::take(&mut turned) || !leads {
            ledger = Ledger::default();
        }
        let set = Rc::clone(&wanted.borrow_and_update());
        if leads {
            ledger.keep(&set);
            for write in set.iter() {
                if !ledger.is_due(write, Instant::now()) {
                    continue;
                }
                let write = ledger.timed(write, lease::wall_clock());
                let made = write.make(&api).await;
                write.say(made.as_ref().map(|_| ()), &*said);
                ledger.done(&write, made.as_ref().map(|_| ()), Instant::now());
                // The rest is made of the newest there is, and by the leader alone.
                let superseded = wanted.has_changed().unwrap_or(true);
                let deposed = leading
                    .as_ref()
                    .is_some_and(|leading| leading.has_changed().unwrap_or(true));
                if superseded || deposed {
                    break;
                }
            }
        }
        // Until what is wanted changes, the leadership does, or a write is due again.
        let next = ledger.next(&set, Instant::now()).filter(|_| leads);
        let leadership = async {
            match leading.as_mut() {
                Some(leading) => leading.changed().await.is_ok(),
                None => std::future::pending().await,
            }
        };
        let due = async {
            match next {
                Some(next) => tokio::time::sleep_until(next).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            changed = wanted.changed() => if changed.is_err() { return },
            // The election gone, this replica no longer knows that it leads.
            changed = leadership => {
                if !changed {
                    return;
                }
                turned = true;
            }
            () = due => {}
        }
    }
}

#[cfg(test)]
mod tests;
