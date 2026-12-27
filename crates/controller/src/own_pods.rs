//! The gateway's own pods, which no data plane may send to
//! ([03 §6](../../../docs/03-data-plane.md)): the control plane's replicas, its rate-limiting
//! service's pods and the pods of every data plane it serves, read from the EndpointSlices of
//! their Services, in the control plane's own namespace and in that of each DataPlane
//! generated elsewhere ([05 §3](../../../docs/05-operator.md)), every endpoint, ready or
//! not; and the addresses of those Services that lead to them, read from the Services
//! themselves. The addresses are found without I/O by [`addresses`]; [`follow_own_pods`] is
//! the follow that hands them on. The same slices say the control plane's [`replicas`],
//! which a follower finds the leader among and the replica taking the lease asks for their
//! snapshots ([04 §2](../../../docs/04-control-plane.md)).

use edgerush_kubernetes::{ApiServer, Scope};
use edgerush_planes::objects::controller_name;
use edgerush_planes::objects::ratelimit::{ratelimit_name, ratelimit_peers};
use k8s_openapi::api::core::v1::Service;
use k8s_openapi::api::discovery::v1::EndpointSlice;

use crate::Planes;
use crate::across::{Across, follow_across};
use crate::data_plane::in_part;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::Arc;
use tokio::sync::watch;

/// The label the EndpointSlice controller names a slice's Service by.
const SERVICE_NAME: &str = "kubernetes.io/service-name";

/// A Service, by its namespace and name.
pub type Named = (String, String);

/// The addresses of every endpoint of `slices` whose Service, of its namespace, is one of
/// `services`, ready, not ready or terminating alike, and of each of those Services `listed`
/// holds that lead to them, as kube-proxy carries them there: its cluster IPs, its external
/// IPs and its load balancer's, sorted and each once. An address that is not one is left
/// out: a headless Service's cluster IP, `None`, and those the API server checks, so that
/// no other is expected.
#[must_use]
pub fn addresses(
    slices: &[EndpointSlice],
    listed: &[Service],
    services: &BTreeSet<Named>,
) -> Arc<[IpAddr]> {
    let of_pods = slices
        .iter()
        .filter(|slice| of(slice, services))
        .flat_map(|slice| slice.endpoints.iter().flatten())
        .flat_map(|endpoint| &endpoint.addresses);
    let of_services = listed
        .iter()
        .filter(|service| {
            let metadata = &service.metadata;
            let named = (
                metadata.namespace.clone().unwrap_or_default(),
                metadata.name.clone().unwrap_or_default(),
            );
            services.contains(&named)
        })
        .flat_map(leading_to);
    of_pods
        .chain(of_services)
        .filter_map(|address| address.parse().ok())
        .collect::<BTreeSet<IpAddr>>()
        .into_iter()
        .collect()
}

/// The addresses of `service` that lead to its pods: each cluster IP, of either family,
/// each external IP, and each address its load balancer has (one named by host has none).
fn leading_to(service: &Service) -> impl Iterator<Item = &String> {
    let spec = service.spec.as_ref();
    let cluster = spec
        .and_then(|spec| spec.cluster_ips.as_ref())
        .into_iter()
        .flatten()
        .chain(spec.and_then(|spec| spec.cluster_ip.as_ref()));
    let external = spec
        .and_then(|spec| spec.external_ips.as_ref())
        .into_iter()
        .flatten();
    let balanced = service
        .status
        .as_ref()
        .and_then(|status| status.load_balancer.as_ref())
        .and_then(|balancer| balancer.ingress.as_ref())
        .into_iter()
        .flatten()
        .filter_map(|ingress| ingress.ip.as_ref());
    cluster.chain(external).chain(balanced)
}

/// One of the control plane's replicas, as its own Service's EndpointSlices say it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Replica {
    /// Its pod's name, which the Lease names its holder by.
    pub pod: String,
    /// Its pod's address.
    pub address: IpAddr,
    /// Whether it is ready: where its endpoint says nothing of it, taken as ready, as the
    /// API says an endpoint of no `ready` is to be.
    pub ready: bool,
}

/// The control plane's replicas: each endpoint of `slices` of its own Service, of the name
/// the operator gives it for `control_plane`, in its own namespace `namespace`, that names
/// the pod it is of, by that pod's name, with its first address, sorted and each once.
#[must_use]
pub fn replicas(slices: &[EndpointSlice], namespace: &str, control_plane: &str) -> Vec<Replica> {
    let own = BTreeSet::from([(namespace.to_owned(), controller_name(control_plane))]);
    slices
        .iter()
        .filter(|slice| of(slice, &own))
        .flat_map(|slice| slice.endpoints.iter().flatten())
        .filter_map(|endpoint| {
            let pod = endpoint
                .target_ref
                .as_ref()
                .filter(|target| target.kind.as_deref() == Some("Pod"))?
                .name
                .clone()?;
            let address = endpoint.addresses.first()?.parse().ok()?;
            let ready = endpoint
                .conditions
                .as_ref()
                .and_then(|conditions| conditions.ready)
                .unwrap_or(true);
            Some(Replica {
                pod,
                address,
                ready,
            })
        })
        .collect::<BTreeSet<Replica>>()
        .into_iter()
        .collect()
}

/// Whether `slice` is of one of `services`, of its namespace.
fn of(slice: &EndpointSlice, services: &BTreeSet<Named>) -> bool {
    let namespace = slice.metadata.namespace.clone().unwrap_or_default();
    slice
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(SERVICE_NAME))
        .is_some_and(|service| services.contains(&(namespace, service.clone())))
}

/// The Services whose pods, and own addresses, are the gateway's: the control plane's and
/// its rate-limiting service's two, of the names the operator gives them for
/// `control_plane`, in its own namespace `namespace`, and that of every data plane `planes`
/// has with one, of its DataPlane's namespace, each refused by every other as by itself
/// (03 §6). The rate-limiting service's are named whether the ControlPlane declares it or
/// not: where it does not, there are none, nor EndpointSlices of them.
#[must_use]
pub fn services(namespace: &str, control_plane: &str, planes: &Planes) -> BTreeSet<Named> {
    let mut services: BTreeSet<Named> = [
        controller_name(control_plane),
        ratelimit_name(control_plane),
        ratelimit_peers(control_plane),
    ]
    .into_iter()
    .map(|name| (namespace.to_owned(), name))
    .collect();
    for service in planes
        .values()
        .filter_map(|settings| settings.service.as_ref())
    {
        services.insert((service.namespace().to_owned(), service.name().to_owned()));
    }
    services
}

/// The namespaces whose EndpointSlices and Services are followed for `services`: each of
/// theirs once.
fn parts(services: &BTreeSet<Named>) -> BTreeSet<Scope> {
    services
        .iter()
        .map(|(namespace, _)| Scope::Namespace(namespace.clone()))
        .collect()
}

/// Follows on `api` the EndpointSlices and Services of `namespace`, the control plane's own,
/// and of the namespace of each data plane's Service `planes` says, and publishes on `out`
/// the [`addresses`] of [`services`], for `control_plane`, its rate-limiting service and
/// those data planes, each time they change, until no one holds a receiver of `out`.
/// Nothing is published until whom the control plane serves is known, once `served` holds
/// something (without it, `planes` are fixed and known from the start), and every
/// namespace of the data planes it then serves, while still followed, has had both listed
/// whole: `out` is left as it was, none known, however long that takes, as a data plane may
/// already hold any of their pods (03 §6). A namespace followed after that, of a DataPlane
/// added, is not waited on, and is taken in once it is listed: no data plane holds its pods
/// yet. While a follow fails, the last addresses of its namespace are kept. With `replicas`,
/// the control plane's [`replicas`] are published on it once the namespaces first followed
/// have been listed, and as they change. Each failure is said to `say`. For a `LocalSet`.
#[expect(
    clippy::too_many_arguments,
    reason = "each a follow it takes or hands on"
)]
pub async fn follow_own_pods(
    api: ApiServer,
    namespace: String,
    control_plane: String,
    mut planes: watch::Receiver<Planes>,
    mut served: Option<watch::Receiver<Option<BTreeSet<String>>>>,
    out: watch::Sender<Option<Arc<[IpAddr]>>>,
    replicas_out: Option<watch::Sender<Option<Arc<[Replica]>>>>,
    say: impl Fn(&str) + 'static,
) {
    let mut wanted = services(&namespace, &control_plane, &planes.borrow_and_update());
    let (parting, held) = watch::channel(Some(parts(&wanted)));
    let (api, say) = (Rc::new(api), Rc::new(say));
    let (listing, mut listed) = watch::channel(Arc::new(Across::<EndpointSlice>::default()));
    let telling = Rc::clone(&say);
    let _following = tokio::task::spawn_local(follow_across(
        Rc::clone(&api),
        held.clone(),
        listing,
        move |part, failure| {
            telling(&format!(
                "the gateway's own pods: endpointslices {}: {failure}",
                in_part(part)
            ));
        },
    ));
    let (naming, mut named) = watch::channel(Arc::new(Across::<Service>::default()));
    let _naming =
        tokio::task::spawn_local(follow_across(api, held, naming, move |part, failure| {
            say(&format!(
                "the gateway's own pods: services {}: {failure}",
                in_part(part)
            ));
        }));
    // The namespaces the first addresses wait on, once whom the control plane serves is
    // known; and whether they have been published.
    let mut awaited: Option<BTreeSet<Scope>> = None;
    let mut published = false;
    // Whether `served` can still change.
    let mut serving = true;
    loop {
        tokio::select! {
            changed = listed.changed() => if changed.is_err() { return },
            changed = named.changed() => if changed.is_err() { return },
            changed = planes.changed() => if changed.is_err() { return },
            changed = told(&mut served), if serving => serving = changed,
            () = out.closed() => return,
        }
        // Whatever woke it, the settings are read: `served` is said beside them, in either
        // order.
        wanted = services(&namespace, &control_plane, &planes.borrow_and_update());
        let following = parts(&wanted);
        parting.send_if_modified(|held| {
            let changed = held.as_ref() != Some(&following);
            if changed {
                *held = Some(following.clone());
            }
            changed
        });
        if awaited.is_none()
            && served
                .as_ref()
                .is_none_or(|served| served.borrow().is_some())
        {
            awaited = Some(following.clone());
        }
        let now = Arc::clone(&listed.borrow_and_update());
        let known = Arc::clone(&named.borrow_and_update());
        published = published
            || awaited.as_ref().is_some_and(|awaited| {
                awaited
                    .intersection(&following)
                    .all(|part| now.listed_in(part) && known.listed_in(part))
            });
        let objects = now.objects();
        if published {
            let found = Some(addresses(&objects, &known.objects(), &wanted));
            out.send_if_modified(|sent| {
                let changed = *sent != found;
                sent.clone_from(&found);
                changed
            });
        }
        if now.listed
            && let Some(replicas_out) = &replicas_out
        {
            let found: Option<Arc<[Replica]>> =
                Some(replicas(&objects, &namespace, &control_plane).into());
            replicas_out.send_if_modified(|sent| {
                let changed = *sent != found;
                sent.clone_from(&found);
                changed
            });
        }
    }
}

/// Whether `served` changed, once it does: false once nobody says it, and never without it.
async fn told(served: &mut Option<watch::Receiver<Option<BTreeSet<String>>>>) -> bool {
    match served {
        Some(served) => served.changed().await.is_ok(),
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests;
