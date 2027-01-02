use std::collections::{BTreeMap, BTreeSet};

use k8s_openapi::api::admissionregistration::v1::{
    ValidatingWebhook, ValidatingWebhookConfiguration,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{
    LabelSelector, LabelSelectorRequirement, ObjectMeta,
};

use super::{Error, Install, Object, ProxyService, Transports, for_control_plane, for_data_plane};
use crate::control_plane::{ControlPlane, ControlPlaneStatus, ControlPlaneStatusAuthority};
use crate::data_plane::{DataPlane, DataPlaneIngress, DataPlaneRateLimiting, DataPlaneResources};

fn install() -> Install {
    Install {
        cluster_domain: "cluster.local".to_owned(),
        image: "edgerush:test".to_owned(),
    }
}

fn meta(name: &str, namespace: &str) -> ObjectMeta {
    ObjectMeta {
        name: Some(name.to_owned()),
        namespace: Some(namespace.to_owned()),
        uid: Some(format!("uid-of-{name}")),
        ..ObjectMeta::default()
    }
}

fn control_plane() -> ControlPlane {
    ControlPlane {
        metadata: meta("payments", "edge"),
        ..ControlPlane::default()
    }
}

fn data_plane() -> DataPlane {
    let mut dp = DataPlane {
        metadata: meta("public", "edge"),
        ..DataPlane::default()
    };
    dp.spec.control_plane_ref.name = "payments".to_owned();
    // The schema's default, which `Default` does not know.
    dp.spec.ip_family = "IPv4".to_owned();
    dp.spec.ingress = Some(DataPlaneIngress {
        http_port: 80,
        https_port: 443,
        ..DataPlaneIngress::default()
    });
    dp
}

#[test]
fn a_resource_without_a_uid_makes_nothing() {
    let mut cp = control_plane();
    cp.metadata.uid = None;
    assert_eq!(
        for_control_plane(&cp, &BTreeSet::new(), &install()),
        Err(Error::Missing {
            kind: "ControlPlane",
            what: "UID"
        })
    );
    let mut dp = data_plane();
    dp.metadata.namespace = None;
    assert_eq!(
        for_data_plane(&dp, &control_plane(), &BTreeSet::new(), &install()),
        Err(Error::Missing {
            kind: "DataPlane",
            what: "namespace"
        })
    );
}

/// The admin socket is in a directory mounted for it, the one its pod may write to.
#[test]
fn a_data_planes_admin_socket_is_where_its_pod_may_write() {
    let objects = for_data_plane(
        &data_plane(),
        &control_plane(),
        &BTreeSet::new(),
        &install(),
    )
    .unwrap();
    let pod = objects
        .iter()
        .find_map(|object| match object {
            Object::Deployment(deployment) => deployment.spec.template.spec.as_ref(),
            _ => None,
        })
        .unwrap();
    let container = &pod.containers[0];
    let args = container.args.as_ref().unwrap();
    let at = args.iter().position(|arg| arg == "--admin").unwrap();
    let directory = args[at + 1].rsplit_once('/').unwrap().0;
    let writable: Vec<(&str, &str)> = container
        .volume_mounts
        .iter()
        .flatten()
        .filter(|mount| mount.read_only != Some(true))
        .map(|mount| (mount.name.as_str(), mount.mount_path.as_str()))
        .collect();
    assert_eq!(writable, [("admin", directory)]);
    let volumes = pod.volumes.as_ref().unwrap();
    let volume = volumes
        .iter()
        .find(|volume| volume.name == "admin")
        .unwrap();
    assert!(volume.empty_dir.is_some());
}

#[test]
fn a_data_plane_of_another_control_plane_makes_nothing() {
    let mut dp = data_plane();
    dp.spec.control_plane_ref.name = "orders".to_owned();
    let not_its = Err(Error::NotItsControlPlane {
        data_plane: "edge/public".to_owned(),
        control_plane: "edge/payments".to_owned(),
    });
    assert_eq!(
        for_data_plane(&dp, &control_plane(), &BTreeSet::new(), &install()),
        not_its
    );
    // One of the same name in another namespace is not it either.
    let mut dp = data_plane();
    dp.metadata.namespace = Some("elsewhere".to_owned());
    assert!(matches!(
        for_data_plane(&dp, &control_plane(), &BTreeSet::new(), &install()),
        Err(Error::NotItsControlPlane { .. })
    ));
}

/// The annotations of the pods of the data plane `objects` are made for.
fn pod_annotations(objects: &[Object]) -> Option<BTreeMap<String, String>> {
    objects
        .iter()
        .find_map(|object| match object {
            Object::Deployment(deployment) => deployment.spec.template.metadata.as_ref(),
            _ => None,
        })
        .unwrap()
        .annotations
        .clone()
}

/// The mode and a stated cap are on the pods, where keys are kept, so that changing either
/// rolls them: a proxy plans its memory beside the cap it started with (06 §8).
#[test]
fn a_changed_mode_or_key_cap_rolls_the_pods() {
    let annotated = |limiting: Option<(&str, Option<i64>)>| {
        let mut dp = data_plane();
        dp.spec.rate_limiting = limiting.map(|(mode, max_key_bytes)| DataPlaneRateLimiting {
            mode: mode.to_owned(),
            max_key_bytes,
            ..DataPlaneRateLimiting::default()
        });
        let objects = for_data_plane(&dp, &control_plane(), &BTreeSet::new(), &install()).unwrap();
        pod_annotations(&objects)
            .and_then(|annotations| annotations.get(super::RATE_LIMITING_ANNOTATION).cloned())
    };
    assert_eq!(annotated(None), None);
    assert_eq!(annotated(Some(("Disabled", None))), None);
    assert_eq!(annotated(Some(("Local", None))), Some("Local".to_owned()));
    assert_eq!(
        annotated(Some(("Local", Some(1_048_576)))),
        Some("Local, maxKeyBytes 1048576".to_owned())
    );
}

#[test]
fn a_cpu_quantity_not_read_makes_nothing() {
    let mut dp = data_plane();
    dp.spec.resources = Some(DataPlaneResources {
        requests: Some(BTreeMap::from([(
            "cpu".to_owned(),
            Quantity("lots".to_owned()),
        )])),
        ..DataPlaneResources::default()
    });
    assert_eq!(
        for_data_plane(&dp, &control_plane(), &BTreeSet::new(), &install()),
        Err(Error::Cpu("lots".to_owned()))
    );
}

#[test]
fn a_watch_scope_not_known_is_taken_as_the_narrowest() {
    let mut cp = control_plane();
    cp.spec.watch.namespaces.from = "Elsewhere".to_owned();
    let objects = for_control_plane(&cp, &BTreeSet::from(["shop".to_owned()]), &install());
    let watch_bindings: Vec<_> = objects
        .unwrap()
        .into_iter()
        .filter_map(|object| match object {
            Object::RoleBinding(binding) if binding.role_ref.name == super::CONTROL_PLANE_ROLE => {
                binding.metadata.namespace
            }
            Object::ClusterRoleBinding(binding)
                if binding.role_ref.name == super::CONTROL_PLANE_ROLE =>
            {
                Some("the cluster".to_owned())
            }
            _ => None,
        })
        .collect();
    assert_eq!(watch_bindings, ["edge"]);
}

#[test]
fn nothing_is_bound_but_the_five_shipped_roles() {
    let dp = data_plane();
    let every = [
        for_control_plane(&control_plane(), &BTreeSet::new(), &install()),
        for_data_plane(&dp, &control_plane(), &BTreeSet::new(), &install()),
    ];
    for object in every.into_iter().flat_map(Result::unwrap) {
        let role = match object {
            Object::RoleBinding(binding) => binding.role_ref,
            Object::ClusterRoleBinding(binding) => binding.role_ref,
            _ => continue,
        };
        assert_eq!(role.kind, "ClusterRole");
        assert!(super::ROLES.contains(&role.name.as_str()), "{}", role.name);
    }
}

/// A ControlPlane watching the namespaces `selector` selects, written as YAML.
fn selecting(selector: &str) -> ControlPlane {
    let mut cp = control_plane();
    cp.spec.watch.namespaces.from = "Selector".to_owned();
    cp.spec.watch.namespaces.selector = Some(serde_saphyr::from_str(selector).unwrap());
    cp
}

/// The arguments of the controller of `objects`.
fn controller_args(objects: &[Object]) -> Vec<String> {
    objects
        .iter()
        .find_map(|object| match object {
            Object::Deployment(deployment) => deployment.spec.template.spec.as_ref(),
            _ => None,
        })
        .and_then(|pod| pod.containers[0].args.clone())
        .unwrap()
}

/// What `--namespace-selector` says in `args`, and whether `--namespace` is among them.
fn selector_arg(args: &[String]) -> (Option<&str>, bool) {
    let selector = args
        .iter()
        .position(|arg| arg == "--namespace-selector")
        .map(|at| args[at + 1].as_str());
    (selector, args.iter().any(|arg| arg == "--namespace"))
}

#[test]
fn a_selector_scope_reaches_the_controller_as_its_selector_not_its_namespaces() {
    let cp = selecting(
        "matchLabels: { tier: web, team: payments }
matchExpressions:
  - { key: zone, operator: NotIn, values: [b, a] }
  - { key: owner, operator: Exists }
  - { key: legacy, operator: DoesNotExist }
  - { key: env, operator: In, values: [prod, canary, prod] }",
    );
    let some = for_control_plane(&cp, &BTreeSet::from(["shop".to_owned()]), &install()).unwrap();
    assert_eq!(
        selector_arg(&controller_args(&some)),
        (
            Some("env in (canary,prod),!legacy,owner,team=payments,tier=web,zone notin (a,b)"),
            false
        )
    );
    // A namespace labelled in or out changes the bindings alone, never the controller, so
    // that it is not rolled (04 §1).
    let more = for_control_plane(
        &cp,
        &BTreeSet::from(["shop".to_owned(), "blog".to_owned()]),
        &install(),
    )
    .unwrap();
    let deployment = |objects: &[Object]| {
        objects
            .iter()
            .find(|object| matches!(object, Object::Deployment(_)))
            .cloned()
    };
    assert_eq!(deployment(&some), deployment(&more));
    assert_ne!(some, more, "the bindings did not follow the namespaces");
    // No requirement is every namespace, followed one at a time as any selector's.
    let every = for_control_plane(&selecting("{}"), &BTreeSet::new(), &install()).unwrap();
    assert_eq!(selector_arg(&controller_args(&every)), (Some(""), false));
}

#[test]
fn a_scope_of_its_own_namespace_or_the_cluster_takes_no_selector() {
    let own = for_control_plane(&control_plane(), &BTreeSet::new(), &install()).unwrap();
    let args = controller_args(&own);
    assert_eq!(selector_arg(&args), (None, true));
    let at = args.iter().position(|arg| arg == "--namespace").unwrap();
    assert_eq!(args[at + 1], "edge");
    let mut cp = control_plane();
    cp.spec.watch.namespaces.from = "All".to_owned();
    let all = for_control_plane(&cp, &BTreeSet::new(), &install()).unwrap();
    assert_eq!(selector_arg(&controller_args(&all)), (None, false));
}

#[test]
fn a_selector_the_api_server_would_not_read_makes_nothing() {
    for (selector, why) in [
        (
            "matchExpressions: [{ key: env, operator: In }]",
            "In of key env has no values",
        ),
        (
            "matchExpressions: [{ key: env, operator: NotIn, values: [] }]",
            "NotIn of key env has no values",
        ),
        (
            "matchExpressions: [{ key: env, operator: Exists, values: [prod] }]",
            "Exists of key env has values",
        ),
        (
            "matchExpressions: [{ key: env, operator: Gt, values: ['1'] }]",
            "Gt of key env is not an operator Kubernetes has",
        ),
    ] {
        assert_eq!(
            for_control_plane(&selecting(selector), &BTreeSet::new(), &install()),
            Err(Error::Selector(why.to_owned())),
            "{selector}"
        );
    }
}

/// The ports of a data plane's Service, as `(name, port, protocol)`.
fn service_ports(
    bound: &[(u16, Transports)],
    dp: &DataPlane,
) -> Option<Vec<(String, i32, String)>> {
    let bound: BTreeMap<u16, Transports> = bound.iter().copied().collect();
    let service = ProxyService::of(dp).unwrap().service(&bound)?;
    Some(
        service
            .spec
            .unwrap()
            .ports
            .unwrap()
            .into_iter()
            .map(|port| (port.name.unwrap(), port.port, port.protocol.unwrap()))
            .collect(),
    )
}

const TCP: Transports = Transports {
    tcp: true,
    udp: false,
};
const UDP: Transports = Transports {
    tcp: false,
    udp: true,
};
const BOTH: Transports = Transports {
    tcp: true,
    udp: true,
};

fn port(name: &str, port: i32, protocol: &str) -> (String, i32, String) {
    (name.to_owned(), port, protocol.to_owned())
}

#[test]
fn ingress_ports_are_listed_whatever_is_bound_and_once_beside_a_listener_of_theirs() {
    let dp = data_plane();
    assert_eq!(
        service_ports(&[], &dp),
        Some(vec![
            port("port-80", 80, "TCP"),
            port("port-443", 443, "TCP")
        ])
    );
    assert_eq!(
        service_ports(&[(443, BOTH), (8080, TCP)], &dp),
        Some(vec![
            port("port-80", 80, "TCP"),
            port("port-443", 443, "TCP"),
            port("port-443-udp", 443, "UDP"),
            port("port-8080", 8080, "TCP"),
        ])
    );
}

#[test]
fn a_data_plane_with_no_port_bound_and_no_ingress_has_no_service() {
    let mut dp = data_plane();
    dp.spec.ingress = None;
    assert_eq!(service_ports(&[], &dp), None);
    assert_eq!(
        service_ports(&[(53, UDP)], &dp),
        Some(vec![port("port-53-udp", 53, "UDP")])
    );
}

#[test]
fn a_service_is_owned_by_its_data_plane_and_named_as_its_deployment() {
    let dp = data_plane();
    let shaped = ProxyService::of(&dp).unwrap();
    assert_eq!(
        (shaped.name(), shaped.namespace(), shaped.owner_uid()),
        ("edgerush-proxy-public", "edge", "uid-of-public")
    );
    let objects = for_data_plane(&dp, &control_plane(), &BTreeSet::new(), &install()).unwrap();
    let pods = objects
        .iter()
        .find_map(|object| match object {
            Object::Deployment(deployment) => deployment
                .spec
                .template
                .metadata
                .as_ref()
                .and_then(|metadata| metadata.labels.clone()),
            _ => None,
        })
        .unwrap();
    let service = shaped.service(&BTreeMap::new()).unwrap();
    assert_eq!(service.spec.unwrap().selector, Some(pods));
}

#[test]
fn an_ip_family_its_schema_does_not_hold_makes_no_service() {
    let mut dp = data_plane();
    dp.spec.ip_family = "IPv5".to_owned();
    assert_eq!(
        ProxyService::of(&dp),
        Err(Error::IpFamily("IPv5".to_owned()))
    );
}

/// A certificate as PEM, as a bundle holds one; its body is never read here.
const BUNDLE: &str = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

/// `cp` with its webhook on, its status publishing `bundle`, if any.
fn hooked(mut cp: ControlPlane, bundle: Option<&str>) -> ControlPlane {
    cp.spec.webhook.enabled = true;
    cp.status = bundle.map(|bundle| ControlPlaneStatus {
        authority: Some(ControlPlaneStatusAuthority {
            bundle: Some(bundle.to_owned()),
        }),
        ..ControlPlaneStatus::default()
    });
    cp
}

/// The webhook registration among `objects`, if there is one.
fn registration(objects: &[Object]) -> Option<&ValidatingWebhookConfiguration> {
    objects.iter().find_map(|object| match object {
        Object::ValidatingWebhookConfiguration(registration) => Some(&**registration),
        _ => None,
    })
}

#[test]
fn a_webhook_is_registered_only_once_its_authority_s_bundle_is_published() {
    for bundle in [None, Some(""), Some("not a certificate")] {
        let objects = for_control_plane(
            &hooked(control_plane(), bundle),
            &BTreeSet::new(),
            &install(),
        )
        .unwrap();
        assert_eq!(registration(&objects), None, "{bundle:?}");
        // Its listener and its Service's port are there all the same, for the API server to
        // reach once it is registered.
        assert!(controller_args(&objects).contains(&"--webhook-listen".to_owned()));
    }
    let objects = for_control_plane(
        &hooked(control_plane(), Some(BUNDLE)),
        &BTreeSet::new(),
        &install(),
    )
    .unwrap();
    let registered = registration(&objects).unwrap();
    assert_eq!(
        registered.metadata.name.as_deref(),
        Some("edgerush-controller-payments")
    );
    // The cluster's, so owned by nothing: found by its labels, as the classes are.
    assert_eq!(registered.metadata.namespace, None);
    assert_eq!(registered.metadata.owner_references, None);
    let labels = registered.metadata.labels.as_ref().unwrap();
    assert_eq!(labels[super::CONTROL_PLANE_LABEL], "payments");
    assert_eq!(labels[super::NAMESPACE_LABEL], "edge");
    let webhooks = registered.webhooks.as_deref().unwrap();
    // A webhook of each kind judged, so that a refusal names which (04 §3).
    let names: Vec<_> = webhooks
        .iter()
        .map(|webhook| webhook.name.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "payments.ingresses.gateway.edgerush.dev",
            "payments.ratelimitpolicies.gateway.edgerush.dev",
            "payments.authpolicies.gateway.edgerush.dev",
            "payments.routepolicies.gateway.edgerush.dev",
            "payments.accesspolicies.gateway.edgerush.dev",
            "payments.trafficpolicies.gateway.edgerush.dev",
            "payments.filters.gateway.edgerush.dev"
        ]
    );
    for (webhook, (group, version, resource)) in webhooks.iter().zip([
        ("networking.k8s.io", "v1", "ingresses"),
        ("gateway.edgerush.dev", "v1alpha1", "ratelimitpolicies"),
        ("gateway.edgerush.dev", "v1alpha1", "authpolicies"),
        ("gateway.edgerush.dev", "v1alpha1", "routepolicies"),
        ("gateway.edgerush.dev", "v1alpha1", "accesspolicies"),
        ("gateway.edgerush.dev", "v1alpha1", "trafficpolicies"),
        ("gateway.edgerush.dev", "v1alpha1", "filters"),
    ]) {
        a_webhook_reviewing(webhook, group, version, resource);
    }
}

/// That `webhook` asks the control plane's Service to review `resource` of `group` and
/// `version` made or changed, its status not, trusting the bundle published, and fails
/// open.
fn a_webhook_reviewing(webhook: &ValidatingWebhook, group: &str, version: &str, resource: &str) {
    assert_eq!(
        webhook
            .client_config
            .ca_bundle
            .as_ref()
            .map(|bytes| &bytes.0[..]),
        Some(BUNDLE.as_bytes())
    );
    let service = webhook.client_config.service.as_ref().unwrap();
    assert_eq!(
        (
            service.namespace.as_str(),
            service.name.as_str(),
            service.path.as_deref(),
            service.port
        ),
        (
            "edge",
            "edgerush-controller-payments",
            Some("/validate"),
            Some(443)
        )
    );
    assert_eq!(webhook.client_config.url, None);
    // Fails open, so that a control-plane outage never blocks a deploy (04 §3).
    assert_eq!(webhook.failure_policy.as_deref(), Some("Ignore"));
    assert_eq!(webhook.side_effects, "None");
    assert_eq!(webhook.timeout_seconds, Some(10));
    let rules = webhook.rules.as_deref().unwrap();
    assert_eq!(rules.len(), 1, "{resource}");
    assert_eq!(
        rules[0].api_groups.as_deref(),
        Some(&[group.to_owned()][..])
    );
    assert_eq!(
        rules[0].api_versions.as_deref(),
        Some(&[version.to_owned()][..])
    );
    assert_eq!(
        rules[0].resources.as_deref(),
        Some(&[resource.to_owned()][..])
    );
    assert_eq!(
        rules[0].operations.as_deref(),
        Some(&["CREATE".to_owned(), "UPDATE".to_owned()][..])
    );
    assert_eq!(rules[0].scope.as_deref(), Some("Namespaced"));
}

#[test]
fn a_webhook_turned_off_is_neither_registered_nor_listened_for() {
    let mut cp = hooked(control_plane(), Some(BUNDLE));
    cp.spec.webhook.enabled = false;
    let objects = for_control_plane(&cp, &BTreeSet::new(), &install()).unwrap();
    assert_eq!(registration(&objects), None);
    assert!(!controller_args(&objects).contains(&"--webhook-listen".to_owned()));
    let ports: Vec<_> = objects
        .iter()
        .find_map(|object| match object {
            Object::Service(service) => service.spec.as_ref()?.ports.clone(),
            _ => None,
        })
        .unwrap()
        .into_iter()
        .filter_map(|port| port.name)
        .collect();
    assert_eq!(ports, ["stream"]);
}

/// What the registration of `cp`'s webhooks select namespaces by, each alike.
fn scoped(cp: ControlPlane) -> Option<LabelSelector> {
    let objects = for_control_plane(
        &hooked(cp, Some(BUNDLE)),
        &BTreeSet::from(["shop".to_owned()]),
        &install(),
    )
    .unwrap();
    let webhooks = registration(&objects).unwrap().webhooks.as_deref().unwrap();
    let selectors: BTreeSet<_> = webhooks
        .iter()
        .map(|webhook| format!("{:?}", webhook.namespace_selector))
        .collect();
    assert_eq!(selectors.len(), 1, "{selectors:?}");
    webhooks[0].namespace_selector.clone()
}

#[test]
fn a_webhook_is_asked_of_its_watch_scope_alone() {
    let by_name = Some(LabelSelector {
        match_labels: Some(BTreeMap::from([(
            "kubernetes.io/metadata.name".to_owned(),
            "edge".to_owned(),
        )])),
        ..LabelSelector::default()
    });
    assert_eq!(scoped(control_plane()), by_name);
    // A scope not known, as the narrowest.
    let mut cp = control_plane();
    cp.spec.watch.namespaces.from = "Elsewhere".to_owned();
    assert_eq!(scoped(cp), by_name);
    // A selector's, as the selector, never as the namespaces it selects now: one labelled in
    // or out is asked of or not with no new registration.
    let selector = "matchLabels: { team: payments }
matchExpressions: [{ key: env, operator: In, values: [prod] }]";
    assert_eq!(
        scoped(selecting(selector)),
        Some(LabelSelector {
            match_labels: Some(BTreeMap::from([("team".to_owned(), "payments".to_owned())])),
            match_expressions: Some(vec![LabelSelectorRequirement {
                key: "env".to_owned(),
                operator: "In".to_owned(),
                values: Some(vec!["prod".to_owned()]),
            }]),
        })
    );
    let mut cp = control_plane();
    cp.spec.watch.namespaces.from = "All".to_owned();
    assert_eq!(scoped(cp), None);
}

/// `data_plane()` as one the operator generates for Gateway `web` of namespace `shop`
/// (05 §3), or of the ControlPlane's own namespace.
fn generated(namespace: &str) -> DataPlane {
    let mut dp = data_plane();
    dp.metadata = meta("web-payments", namespace);
    dp.spec.ingress = None;
    dp.spec.control_plane_ref.namespace = Some("edge".to_owned());
    dp.spec.gateway_ref = Some(crate::data_plane::DataPlaneGatewayRef {
        name: "web".to_owned(),
    });
    dp
}

/// What the control plane writes for a DataPlane generated beyond its namespace is bound
/// there, owned by that DataPlane, to the control plane's ServiceAccount; one generated in
/// its own namespace needs nothing more than its own role (05 §2).
#[test]
fn a_data_plane_generated_beyond_the_control_planes_namespace_binds_it_the_generated_role() {
    let generated_bindings = |namespace: &str| -> Vec<k8s_openapi::api::rbac::v1::RoleBinding> {
        for_data_plane(
            &generated(namespace),
            &control_plane(),
            &BTreeSet::new(),
            &install(),
        )
        .unwrap()
        .into_iter()
        .filter_map(|object| match object {
            Object::RoleBinding(binding)
                if binding.role_ref.name == super::CONTROL_PLANE_GENERATED_ROLE =>
            {
                Some(binding)
            }
            _ => None,
        })
        .collect()
    };
    let [binding] = generated_bindings("shop").try_into().unwrap();
    assert_eq!(
        (
            binding.metadata.name.as_deref(),
            binding.metadata.namespace.as_deref()
        ),
        (
            Some("edgerush-controller-payments-generated.web-payments"),
            Some("shop")
        )
    );
    let owners = binding.metadata.owner_references.unwrap();
    assert_eq!(
        (owners[0].kind.as_str(), owners[0].uid.as_str()),
        ("DataPlane", "uid-of-web-payments")
    );
    let subjects = binding.subjects.unwrap();
    assert_eq!(
        (subjects[0].name.as_str(), subjects[0].namespace.as_deref()),
        ("edgerush-controller-payments", Some("edge"))
    );
    assert!(generated_bindings("edge").is_empty());
    assert!(
        for_data_plane(
            &data_plane(),
            &control_plane(),
            &BTreeSet::new(),
            &install()
        )
        .unwrap()
        .iter()
        .all(|object| !matches!(object, Object::RoleBinding(binding)
                if binding.role_ref.name == super::CONTROL_PLANE_GENERATED_ROLE))
    );
}

/// The data plane's Service names its ControlPlane's namespace, which the admission policy
/// checks its writer by, beside the DataPlane's own; never on its selector.
#[test]
fn a_service_is_labelled_with_its_control_planes_namespace_off_its_selector() {
    let service = ProxyService::of(&generated("shop"))
        .unwrap()
        .service(&BTreeMap::from([(
            80,
            Transports {
                tcp: true,
                udp: false,
            },
        )]))
        .unwrap();
    let labels = service.metadata.labels.unwrap();
    assert_eq!(labels[super::CONTROL_PLANE_LABEL], "payments");
    assert_eq!(labels[super::CONTROL_PLANE_NAMESPACE_LABEL], "edge");
    assert_eq!(labels[super::NAMESPACE_LABEL], "shop");
    let selector = service.spec.unwrap().selector.unwrap();
    assert!(!selector.contains_key(super::CONTROL_PLANE_NAMESPACE_LABEL));
    // One of the ControlPlane's own namespace names it too.
    let own = ProxyService::of(&data_plane())
        .unwrap()
        .service(&BTreeMap::new())
        .unwrap();
    assert_eq!(
        own.metadata.labels.unwrap()[super::CONTROL_PLANE_NAMESPACE_LABEL],
        "edge"
    );
}

#[test]
fn r33_only_the_named_service_and_secrets_are_authorized() {
    use super::{identity_secret, key_secret_secret, proxy_name};
    let dp = generated("shop");
    let objects = for_data_plane(&dp, &control_plane(), &BTreeSet::new(), &install()).unwrap();
    let role = objects.iter().find(|o| o.kind() == "Role").unwrap();
    let written = serde_json::to_value(role).unwrap();
    assert_eq!(
        written["rules"][0]["resourceNames"],
        serde_json::json!([proxy_name("web-payments")])
    );
    assert_eq!(
        written["rules"][1]["resourceNames"],
        serde_json::json!([
            identity_secret("web-payments"),
            key_secret_secret("web-payments")
        ])
    );
    assert!(objects.iter().any(|o| matches!(o, Object::RoleBinding(b) if b.role_ref.kind == "Role" && Some(&b.role_ref.name) == role.metadata().name.as_ref() && b.subjects.as_ref().unwrap()[0].namespace.as_deref() == Some("edge"))));
}
