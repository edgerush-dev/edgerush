//! EdgeRush's operator ([05](../../../docs/05-operator.md)): `ControlPlane` and `DataPlane`
//! resources turned into running infrastructure, and kept so. It never sees traffic
//! configuration, and has no part in a plane's day-to-day running.
//!
//! [`judge`] says which resources are accepted, by the checks only the cluster can make,
//! [`allowance`] among them, what `PlatformDefaults` lets a ControlPlane watch;
//! [`status`] what their conditions say; [`Operator::step`] applies what each accepted one
//! asks for, as `edgerush-planes` makes it, and deletes what no owner reference reaches of
//! one deleted. [`operate`] follows every ControlPlane and DataPlane in the cluster, the
//! `PlatformDefaults`, every Namespace for its labels, and every object the operator made, elects a leader among the replicas by a Lease, and has
//! the leader step each time any of them changes. GatewayClasses and Gateways it follows,
//! and makes, only while the cluster serves them: Ingress alone needs no Gateway API CRDs
//! ([05 §6](../../../docs/05-operator.md)). It follows every GatewayClass, not only those it
//! made, as [`classes`] refuses those naming EdgeRush's controller that no ControlPlane made,
//! and every Gateway, as [`gateway_first`] generates a DataPlane for one written alone.

pub mod allowance;
pub mod classes;
pub mod gateway_first;
pub mod judge;
pub mod status;
mod step;

pub use step::{Child, GatewayApi, Operator, Seen};

use edgerush_gateway_api::gateway::Gateway;
use edgerush_gateway_api::gateway_class::GatewayClass;
use edgerush_kubernetes::gateway_api::{GatewayKind, Served};
use edgerush_kubernetes::lease::{self, elect, while_leading};
use edgerush_kubernetes::{ApiServer, Kind, Listed, Retry, Scope, follow};
use edgerush_planes::admission;
use edgerush_planes::control_plane::ControlPlane;
use edgerush_planes::data_plane::DataPlane;
use edgerush_planes::objects::{Install, MANAGED_BY, MANAGED_BY_LABEL};
use edgerush_planes::platform_defaults::PlatformDefaults;
use k8s_openapi::api::admissionregistration::v1::{
    ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding, ValidatingWebhookConfiguration,
};
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::autoscaling::v2::HorizontalPodAutoscaler;
use k8s_openapi::api::core::v1::{ConfigMap, Namespace, Service, ServiceAccount};
use k8s_openapi::api::networking::v1::IngressClass;
use k8s_openapi::api::policy::v1::PodDisruptionBudget;
use k8s_openapi::api::rbac::v1::{ClusterRoleBinding, Role, RoleBinding};
use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Notify, oneshot, watch};
use tokio::task::JoinSet;

/// The field manager the operator applies under, the value of the label it marks what it
/// makes with.
pub const MANAGER: &str = MANAGED_BY;

/// The finalizer it puts on a resource before it makes anything for it, and takes away
/// once what no owner reference reaches is deleted.
pub const FINALIZER: &str = "gateway.edgerush.dev/operator";

/// How long changes are gathered before a step: a resource applied changes several
/// objects at once.
const GATHER: Duration = Duration::from_millis(100);

/// What the operator is told.
#[derive(Debug, Clone)]
pub struct Settings {
    /// What every object takes from the install.
    pub install: Install,
    /// The namespace its Lease is in, its own.
    pub namespace: String,
    /// The Lease its replicas elect a leader by.
    pub lease: String,
    /// This replica, as the Lease names its holder.
    pub identity: String,
    /// How the Lease is held.
    pub timing: lease::Timing,
    /// How long a step that left something undone is waited out before another: from the
    /// first, doubling to the most.
    pub retry: Retry,
}

/// A kind's objects, as their follow last published them.
type Followed<K> = watch::Receiver<Arc<Listed<K>>>;

/// Follows `K`'s objects in `scope` through `api` in a task of `tasks`, each change told to
/// `changed`, each failure said to `say`.
fn followed<K: Kind + 'static>(
    tasks: &mut JoinSet<()>,
    api: &Rc<ApiServer>,
    scope: Scope,
    changed: &Rc<Notify>,
    say: &Rc<dyn Fn(&str)>,
) -> Followed<K> {
    let (out, listed) = watch::channel(Arc::new(Listed::<K>::default()));
    let (client, failing) = (Rc::clone(api), Rc::clone(say));
    tasks.spawn_local(async move {
        follow(&client, &scope, Retry::default(), out, |failure| {
            failing(&format!("{}: {failure}", K::URL_PATH_SEGMENT));
        })
        .await;
    });
    let (mut told, notify) = (listed.clone(), Rc::clone(changed));
    tasks.spawn_local(async move {
        while told.changed().await.is_ok() {
            notify.notify_one();
        }
    });
    listed
}

/// `followed`'s objects added to `into` as children: whether they are listed whole.
fn each<K: Kind>(followed: &Followed<K>, into: &mut Vec<Child>) -> bool {
    let listed = followed.borrow();
    into.extend(listed.objects.iter().map(Child::of));
    listed.listed
}

/// A kind of the Gateway API's the operator makes: its CRD followed by name, and the
/// objects of it the operator made only while the CRD serves the version read.
struct WhileServed<K: Kind> {
    kind: GatewayKind,
    crd: Followed<CustomResourceDefinition>,
    /// What was last said of the kind.
    last: Option<Served>,
    /// The follow of its objects, and its tasks, aborted when dropped.
    objects: Option<(Followed<K>, JoinSet<()>)>,
}

impl<K: Kind + 'static> WhileServed<K> {
    /// Follows `kind`'s CRD in a task of `tasks`, its objects waiting on what it says.
    fn start(
        kind: GatewayKind,
        tasks: &mut JoinSet<()>,
        api: &Rc<ApiServer>,
        changed: &Rc<Notify>,
        say: &Rc<dyn Fn(&str)>,
    ) -> Self {
        let crd = followed(
            tasks,
            api,
            Scope::Named(kind.crd().to_owned()),
            changed,
            say,
        );
        Self {
            kind,
            crd,
            last: None,
            objects: None,
        }
    }

    /// Whether the kind is served, once its CRD is listed: its objects in `scope` followed
    /// from when it is, and no longer from when it is not, each change said to `say`.
    fn keep(
        &mut self,
        api: &Rc<ApiServer>,
        scope: &Scope,
        changed: &Rc<Notify>,
        say: &Rc<dyn Fn(&str)>,
    ) -> Option<bool> {
        let served = {
            let listed = self.crd.borrow();
            if !listed.listed {
                return None;
            }
            Served::of(&listed.objects)
        };
        if self.last.as_ref() != Some(&served) {
            say(&format!("Gateway API's {}: {served}", self.kind.name()));
            if served.is_served() != self.objects.is_some() {
                self.objects = served.is_served().then(|| {
                    let mut tasks = JoinSet::new();
                    let objects = followed(&mut tasks, api, scope.clone(), changed, say);
                    (objects, tasks)
                });
            }
            self.last = Some(served);
        }
        Some(self.objects.is_some())
    }

    /// Those of its objects the operator made, by their label, added to `into` as
    /// children, none while it is not served: whether they are listed whole.
    fn seen(&self, into: &mut Vec<Child>) -> bool {
        self.objects.as_ref().is_none_or(|(objects, _)| {
            let listed = objects.borrow();
            into.extend(
                listed
                    .objects
                    .iter()
                    .filter(|object| {
                        object
                            .metadata()
                            .labels
                            .as_ref()
                            .and_then(|labels| labels.get(MANAGED_BY_LABEL))
                            .is_some_and(|by| by == MANAGED_BY)
                    })
                    .map(Child::of),
            );
            listed.listed
        })
    }

    /// Every one of its objects followed, whoever made it; none while it is not served.
    fn all(&self) -> Vec<K> {
        self.objects
            .as_ref()
            .map(|(objects, _)| objects.borrow().objects.clone())
            .unwrap_or_default()
    }
}

/// Every object of a kind the operator makes, followed.
struct Children {
    service_accounts: Followed<ServiceAccount>,
    roles: Followed<Role>,
    role_bindings: Followed<RoleBinding>,
    cluster_role_bindings: Followed<ClusterRoleBinding>,
    deployments: Followed<Deployment>,
    services: Followed<Service>,
    config_maps: Followed<ConfigMap>,
    autoscalers: Followed<HorizontalPodAutoscaler>,
    disruption_budgets: Followed<PodDisruptionBudget>,
    ingress_classes: Followed<IngressClass>,
    registrations: Followed<ValidatingWebhookConfiguration>,
    gateway_classes: WhileServed<GatewayClass>,
    gateways: WhileServed<Gateway>,
}

impl Children {
    /// Each kind's objects, as listed so far: none until every kind is listed whole.
    fn seen(&self) -> Option<Vec<Child>> {
        let mut children = Vec::new();
        let deployments = self.deployments.borrow();
        children.extend(deployments.objects.iter().map(Child::of_deployment));
        let listed = [
            deployments.listed,
            each(&self.service_accounts, &mut children),
            each(&self.roles, &mut children),
            each(&self.role_bindings, &mut children),
            each(&self.cluster_role_bindings, &mut children),
            each(&self.services, &mut children),
            each(&self.config_maps, &mut children),
            each(&self.autoscalers, &mut children),
            each(&self.disruption_budgets, &mut children),
            each(&self.ingress_classes, &mut children),
            each(&self.registrations, &mut children),
            self.gateway_classes.seen(&mut children),
            self.gateways.seen(&mut children),
        ];
        listed.iter().all(|listed| *listed).then_some(children)
    }
}

/// Runs the operator through `api`, and `elector`, a client of its own for the Lease, so
/// that its writes never wait behind the follows', as `settings` say, until `stop` is done:
/// what it does and what fails said to `say`. Stopped, it gives up at once whatever it was
/// doing, and only then the Lease, if it holds it. For a `LocalSet`.
pub async fn operate(
    api: ApiServer,
    elector: ApiServer,
    settings: Settings,
    stop: impl Future<Output = ()>,
    say: impl Fn(&str) + 'static,
) {
    let say: Rc<dyn Fn(&str)> = Rc::new(say);
    let (leading_out, leading) = watch::channel(false);
    let (stopping, stopped) = oneshot::channel::<()>();
    let electing = elect(
        elector,
        &settings.namespace,
        &settings.lease,
        &settings.identity,
        settings.timing,
        &leading_out,
        None,
        |error| say(&format!("lease {}: {error}", settings.lease)),
        async {
            let _ = stopped.await;
        },
    );
    let stepping = async {
        // Dropped as `stop` is done, at whatever it waits on, before the Lease is given up.
        tokio::select! {
            () = stepped(api, &settings, leading, Rc::clone(&say)) => {}
            () = stop => {}
        }
        let _ended = stopping.send(());
    };
    tokio::join!(electing, stepping);
}

/// [`operate`] but for the election: follows what it makes objects of, and steps while this
/// replica leads, as `leading` says. Runs for as long as it is polled.
async fn stepped(
    api: ApiServer,
    settings: &Settings,
    mut leading: watch::Receiver<bool>,
    say: Rc<dyn Fn(&str)>,
) {
    let api = Rc::new(api);
    let changed = Rc::new(Notify::new());
    let mut tasks = JoinSet::new();
    let made = BTreeMap::from([(MANAGED_BY_LABEL.to_owned(), MANAGED_BY.to_owned())]);
    let Ok(made) = Scope::labelled(&made) else {
        return;
    };
    let control_planes: Followed<ControlPlane> =
        followed(&mut tasks, &api, Scope::Cluster, &changed, &say);
    let data_planes: Followed<DataPlane> =
        followed(&mut tasks, &api, Scope::Cluster, &changed, &say);
    let platform_defaults: Followed<PlatformDefaults> = followed(
        &mut tasks,
        &api,
        Scope::Named(allowance::NAME.to_owned()),
        &changed,
        &say,
    );
    let namespaces: Followed<Namespace> =
        followed(&mut tasks, &api, Scope::Cluster, &changed, &say);
    let mut children = Children {
        service_accounts: followed(&mut tasks, &api, made.clone(), &changed, &say),
        roles: followed(&mut tasks, &api, made.clone(), &changed, &say),
        role_bindings: followed(&mut tasks, &api, made.clone(), &changed, &say),
        cluster_role_bindings: followed(&mut tasks, &api, made.clone(), &changed, &say),
        deployments: followed(&mut tasks, &api, made.clone(), &changed, &say),
        services: followed(&mut tasks, &api, made.clone(), &changed, &say),
        config_maps: followed(&mut tasks, &api, made.clone(), &changed, &say),
        autoscalers: followed(&mut tasks, &api, made.clone(), &changed, &say),
        disruption_budgets: followed(&mut tasks, &api, made.clone(), &changed, &say),
        ingress_classes: followed(&mut tasks, &api, made.clone(), &changed, &say),
        registrations: followed(&mut tasks, &api, made.clone(), &changed, &say),
        gateway_classes: WhileServed::start(
            GatewayKind::GatewayClass,
            &mut tasks,
            &api,
            &changed,
            &say,
        ),
        gateways: WhileServed::start(GatewayKind::Gateway, &mut tasks, &api, &changed, &say),
    };
    {
        let (mut told, notify) = (leading.clone(), Rc::clone(&changed));
        tasks.spawn_local(async move {
            while told.changed().await.is_ok() {
                notify.notify_one();
            }
        });
    }
    let shipped = admission::policies();
    let safeguards: Vec<_> = admission::REQUIRED
        .into_iter()
        .map(|name| {
            let scope = Scope::Named(name.to_owned());
            let policy = followed::<ValidatingAdmissionPolicy>(
                &mut tasks,
                &api,
                scope.clone(),
                &changed,
                &say,
            );
            let binding = followed::<ValidatingAdmissionPolicyBinding>(
                &mut tasks, &api, scope, &changed, &say,
            );
            (name, policy, binding)
        })
        .collect();
    let mut operator = Operator::new(settings.install.clone());
    let mut led = false;
    // How long to wait before stepping again what a step left undone; none while all is
    // done.
    let mut again: Option<Duration> = None;
    loop {
        match again {
            Some(wait) => {
                tokio::select! {
                    () = changed.notified() => {}
                    () = tokio::time::sleep(wait) => {}
                }
            }
            None => changed.notified().await,
        }
        tokio::time::sleep(GATHER).await;
        // Lost and won again since the last look, another may have led between.
        let turned = leading.has_changed().unwrap_or(true);
        let leads = *leading.borrow_and_update();
        if turned || leads != led {
            if leads != led {
                say(if leads {
                    "leading"
                } else {
                    "no longer leading"
                });
            }
            led = leads;
            operator.forget();
            again = None;
        }
        if !leads {
            continue;
        }
        let (control_planes_now, data_planes_now, platform_now, namespaces_now) = (
            Arc::clone(&control_planes.borrow()),
            Arc::clone(&data_planes.borrow()),
            Arc::clone(&platform_defaults.borrow()),
            Arc::clone(&namespaces.borrow()),
        );
        // Every class, those no ControlPlane made among them, and every Gateway, those
        // written alone among them; its children are those it made, by their label.
        let (Some(gateway_classes), Some(gateways)) = (
            children
                .gateway_classes
                .keep(&api, &Scope::Cluster, &changed, &say),
            children
                .gateways
                .keep(&api, &Scope::Cluster, &changed, &say),
        ) else {
            continue;
        };
        let Some(children_now) = children.seen() else {
            continue;
        };
        if !control_planes_now.listed
            || !data_planes_now.listed
            || !platform_now.listed
            || !namespaces_now.listed
        {
            continue;
        }
        // Wait for the first lists together, as for the planes. A listed but
        // absent policy or binding, or one changed from Deny, withdraws rights.
        if safeguards
            .iter()
            .any(|(_, policy, binding)| !policy.borrow().listed || !binding.borrow().listed)
        {
            continue;
        }
        let admission_failure = safeguards.iter().find_map(|(name, policy, binding)| {
            let valid = shipped.iter().find(|p| p.metadata.name.as_deref() == Some(*name))
                .zip(policy.borrow().objects.first()).zip(binding.borrow().objects.first())
                .is_some_and(|((expected, policy), binding)| admission::protects(expected, policy, binding));
            (!valid).then(|| format!("Admission policy {name} or its Deny binding is missing or differs from the install. RBAC grants are withdrawn."))
        });
        let seen = Seen {
            admission_failure,
            control_planes: control_planes_now.objects.clone(),
            data_planes: data_planes_now.objects.clone(),
            platform_defaults: platform_now.objects.first().cloned(),
            namespaces: namespaces_now
                .objects
                .iter()
                .filter_map(|namespace| {
                    let metadata = &namespace.metadata;
                    Some((
                        metadata.name.clone()?,
                        metadata.labels.clone().unwrap_or_default(),
                    ))
                })
                .collect(),
            children: children_now,
            gateway_classes: children.gateway_classes.all(),
            gateways: children.gateways.all(),
            gateway_api: GatewayApi {
                gateway_classes,
                gateways,
            },
        };
        let now = Time(lease::wall_clock());
        // Given up where it is as this replica stops leading, which the next look finds.
        let stepping = operator.step(&api, &seen, &now, &*say);
        let Some(done) = while_leading(Some(&leading), stepping).await else {
            continue;
        };
        again = if done {
            None
        } else {
            Some(again.map_or(settings.retry.first, |wait| {
                (wait * 2).min(settings.retry.most)
            }))
        };
    }
}

#[cfg(test)]
mod tests;
