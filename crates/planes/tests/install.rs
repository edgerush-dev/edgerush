//! What `install/` ships: the CRDs' bound on a name, as the code names Services by it; the
//! DataPlane's rule keeping its Ingress ports off its pods' health port, as the code has
//! the port; the five ClusterRoles the operator binds, the control plane's rights on RateLimitPolicies
//! among them, the admission policies on a control plane's
//! Services, as the code names them, on generated DataPlanes, as `operator.yaml` names
//! the operator's ServiceAccount, on a DataPlane's and a Gateway-first entry's key cap,
//! and on requests above their limits; and the operator itself,
//! which grants by binding those five alone.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a file that cannot be read fails the test"
)]

use edgerush_planes::objects::ratelimit::{ratelimit_name, ratelimit_peers};
use edgerush_planes::objects::{
    CONTROL_PLANE_GENERATED_ROLE, CONTROL_PLANE_LABEL, CONTROL_PLANE_NAMESPACE_LABEL,
    DATA_PLANE_LABEL, GATEWAY_CONTROLLER, INGRESS_CONTROLLER, NAMESPACE_LABEL, PROXY_HEALTH_PORT,
    ROLES, controller_name, identity_secret, key_secret_secret, proxy_name,
};
use k8s_openapi::api::admissionregistration::v1::{
    ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding,
};
use k8s_openapi::api::rbac::v1::ClusterRole;
use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use serde::Deserialize;

fn read(file: &str) -> String {
    std::fs::read_to_string(format!("{}/install/{file}", env!("CARGO_MANIFEST_DIR")))
        .expect("the file is there")
        .replace("\r\n", "\n")
}

/// The longest name the CRD in `file` admits, by its rule on `metadata.name`.
fn longest_name(file: &str) -> usize {
    read(file)
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("rule: size(self.metadata.name) <= ")
        })
        .and_then(|rule| rule.split_once(' '))
        .and_then(|(longest, _)| longest.parse().ok())
        .expect("the CRD bounds the name")
}

/// A Service's name is a DNS-1035 label: what each kind's Services are named must fit, for
/// the longest name its CRD admits, and the CRD must admit every name that fits, or a
/// resource is admitted whose Service the API server then refuses (05 §1). A ControlPlane's
/// are its controller's and its rate-limiting service's two.
#[test]
fn the_longest_names_admitted_name_services_of_63_characters() {
    let control_plane = "a".repeat(longest_name("gateway.edgerush.dev_controlplanes.yaml"));
    let services = [
        controller_name(&control_plane),
        ratelimit_name(&control_plane),
        ratelimit_peers(&control_plane),
    ];
    assert_eq!(
        services.iter().map(String::len).max(),
        Some(63),
        "a ControlPlane's Services: {services:?}"
    );
    let data_plane = longest_name("gateway.edgerush.dev_dataplanes.yaml");
    assert_eq!(
        proxy_name(&"a".repeat(data_plane)).len(),
        63,
        "a DataPlane's Service"
    );
}

/// A DataPlane's Ingress ports are bound in its pods, beside the port they answer their
/// readiness probe on: the CRD refuses either there, by its number written out, which must
/// be the port's, and says so.
#[test]
fn the_data_plane_crd_keeps_its_ingress_ports_off_the_health_port() {
    let crd = read("gateway.edgerush.dev_dataplanes.yaml");
    let lines: Vec<&str> = crd.lines().map(str::trim).collect();
    let rule = format!(
        "rule: self.httpPort != {PROXY_HEALTH_PORT} && self.httpsPort != {PROXY_HEALTH_PORT}"
    );
    let at = lines
        .iter()
        .position(|line| *line == rule)
        .unwrap_or_else(|| panic!("the CRD has `{rule}`"));
    assert!(
        lines[at - 1].starts_with("- message: ")
            && lines[at - 1].contains(&format!(" {PROXY_HEALTH_PORT},")),
        "its message names the port: {}",
        lines[at - 1]
    );
}

#[test]
fn the_roles_shipped_are_the_five_the_operator_binds() {
    let roles: Vec<ClusterRole> = serde_saphyr::from_multiple(&read("roles.yaml")).unwrap();
    let names: Vec<_> = roles
        .iter()
        .map(|role| role.metadata.name.as_deref().unwrap_or_default())
        .collect();
    assert_eq!(names, ROLES);
}

#[test]
fn only_the_control_plane_cluster_role_reads_cluster_scoped_kinds() {
    // Bound by RoleBindings, a role grants nothing of a cluster-scoped kind; and the one
    // bound by a ClusterRoleBinding whatever the scope must grant nothing namespaced, or it
    // would grant it in every namespace (05 §2).
    let cluster_scoped = [
        "ingressclasses",
        "gatewayclasses",
        "gatewayclasses/status",
        "namespaces",
        "customresourcedefinitions",
        "platformdefaults",
    ];
    let roles: Vec<ClusterRole> = serde_saphyr::from_multiple(&read("roles.yaml")).unwrap();
    for role in roles {
        let name = role.metadata.name.unwrap_or_default();
        for rule in role.rules.unwrap_or_default() {
            for resource in rule.resources.unwrap_or_default() {
                let is_cluster_scoped = cluster_scoped.contains(&resource.as_str());
                assert_eq!(
                    is_cluster_scoped,
                    name == "edgerush-control-plane-cluster",
                    "{name} holds {resource}"
                );
            }
        }
    }
}

/// Each policy's CRD is labelled as GEP-713 has a policy that its targets' lower levels
/// inherit, which is how tools find them.
#[test]
fn every_policy_s_crd_says_it_is_inherited() {
    for kind in [
        "ratelimitpolicies",
        "authpolicies",
        "routepolicies",
        "accesspolicies",
    ] {
        let crd: CustomResourceDefinition =
            serde_saphyr::from_str(&read(&format!("gateway.edgerush.dev_{kind}.yaml"))).unwrap();
        let labels = crd.metadata.labels.unwrap_or_default();
        assert_eq!(
            labels
                .get("gateway.networking.k8s.io/policy")
                .map(String::as_str),
            Some("Inherited"),
            "{kind}"
        );
    }
}

/// A TrafficPolicy's is labelled as GEP-713 has one that applies to its target alone; the
/// control plane reads it and writes its status in its watch scope, where the Services it
/// targets are, and has no right to it in its own namespace beyond that.
#[test]
fn a_traffic_policy_is_direct_and_read_where_services_are() {
    let crd: CustomResourceDefinition =
        serde_saphyr::from_str(&read("gateway.edgerush.dev_trafficpolicies.yaml")).unwrap();
    let labels = crd.metadata.labels.unwrap_or_default();
    let policy = labels.get("gateway.networking.k8s.io/policy");
    assert_eq!(policy.map(String::as_str), Some("Direct"));
    let roles: Vec<ClusterRole> = serde_saphyr::from_multiple(&read("roles.yaml")).unwrap();
    let mut granted = Vec::new();
    for role in roles {
        for rule in role.rules.unwrap_or_default() {
            for resource in rule.resources.unwrap_or_default() {
                if resource.starts_with("trafficpolicies") {
                    let name = role.metadata.name.clone().unwrap_or_default();
                    granted.push((name, resource, rule.verbs.join(" ")));
                }
            }
        }
    }
    let grant = |resource: &str, verbs: &str| {
        let role = "edgerush-control-plane".to_owned();
        (role, resource.to_owned(), verbs.to_owned())
    };
    assert_eq!(
        granted,
        [
            grant("trafficpolicies", "list watch"),
            grant("trafficpolicies/status", "update"),
        ]
    );
}

/// A Filter is read in the watch scope, where the routes that name it are, and never written:
/// it has no status, and its spec is the team's.
#[test]
fn a_filter_is_read_where_routes_are_and_has_no_status() {
    let crd: CustomResourceDefinition =
        serde_saphyr::from_str(&read("gateway.edgerush.dev_filters.yaml")).unwrap();
    assert!(crd.spec.versions.iter().all(|v| v.subresources.is_none()));
    let labels = crd.metadata.labels.unwrap_or_default();
    assert_eq!(labels.get("gateway.networking.k8s.io/policy"), None);
    let roles: Vec<ClusterRole> = serde_saphyr::from_multiple(&read("roles.yaml")).unwrap();
    let mut granted = Vec::new();
    for role in roles {
        for rule in role.rules.unwrap_or_default() {
            for resource in rule.resources.unwrap_or_default() {
                if resource.starts_with("filters") {
                    let name = role.metadata.name.clone().unwrap_or_default();
                    granted.push((name, resource, rule.verbs.join(" ")));
                }
            }
        }
    }
    let read = "edgerush-control-plane".to_owned();
    assert_eq!(
        granted,
        [(read, "filters".to_owned(), "list watch".to_owned())]
    );
}

#[test]
fn the_control_plane_reads_policies_and_writes_their_status_alone() {
    for kind in [
        "ratelimitpolicies",
        "authpolicies",
        "routepolicies",
        "accesspolicies",
    ] {
        // A policy is in its targets' namespace: the watch scope, and the control plane's own
        // namespace, where its Gateways and their ListenerSets are, which the scope need not
        // hold (04 §1). The leader writes its ancestors by read-modify-write, as a route's
        // parents (04 §6); its spec is the team's.
        let roles: Vec<ClusterRole> = serde_saphyr::from_multiple(&read("roles.yaml")).unwrap();
        let mut granted = Vec::new();
        for role in roles {
            let name = role.metadata.name.unwrap_or_default();
            for rule in role.rules.unwrap_or_default() {
                for resource in rule.resources.unwrap_or_default() {
                    if resource.starts_with(kind) {
                        granted.push((
                            name.clone(),
                            rule.api_groups.clone().unwrap_or_default(),
                            resource,
                            rule.verbs.clone(),
                        ));
                    }
                }
            }
        }
        let grant = |role: &str, resource: &str, verbs: &[&str]| {
            (
                role.to_owned(),
                vec!["gateway.edgerush.dev".to_owned()],
                resource.to_owned(),
                verbs
                    .iter()
                    .map(|&verb| verb.to_owned())
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(
            granted,
            [
                grant("edgerush-control-plane", kind, &["list", "watch"]),
                grant(
                    "edgerush-control-plane",
                    &format!("{kind}/status"),
                    &["update"]
                ),
                grant("edgerush-control-plane-own", kind, &["list", "watch"]),
                grant(
                    "edgerush-control-plane-own",
                    &format!("{kind}/status"),
                    &["update"]
                ),
            ],
            "{kind}"
        );
    }
}

#[test]
fn the_control_plane_reads_the_pods_of_its_own_namespace_alone() {
    // Its rate-limiting service's pods, which its leader forms into a cluster (06 §4), are in
    // its own namespace: listed and watched there, through the role bound there alone, and
    // never written.
    let roles: Vec<ClusterRole> = serde_saphyr::from_multiple(&read("roles.yaml")).unwrap();
    let mut granted = Vec::new();
    for role in roles {
        let name = role.metadata.name.unwrap_or_default();
        for rule in role.rules.unwrap_or_default() {
            for resource in rule.resources.unwrap_or_default() {
                if resource == "pods" || resource.starts_with("pods/") {
                    granted.push((
                        name.clone(),
                        rule.api_groups.clone().unwrap_or_default(),
                        resource,
                        rule.verbs.clone(),
                    ));
                }
            }
        }
    }
    assert_eq!(
        granted,
        [(
            "edgerush-control-plane-own".to_owned(),
            vec![String::new()],
            "pods".to_owned(),
            vec!["list".to_owned(), "watch".to_owned()],
        )]
    );
}

#[test]
fn the_control_plane_writes_events_where_it_reads_what_they_tell_of() {
    // Created, and their series refreshed by a merge patch, never read back (04 §6): where
    // it reads the Ingresses, Services and RateLimitPolicies told of, the watch scope, and
    // its own namespace, where policies on its Gateways are.
    let roles: Vec<ClusterRole> = serde_saphyr::from_multiple(&read("roles.yaml")).unwrap();
    let mut granted = Vec::new();
    for role in roles {
        let name = role.metadata.name.unwrap_or_default();
        for rule in role.rules.unwrap_or_default() {
            for resource in rule.resources.unwrap_or_default() {
                if resource == "events" {
                    granted.push((
                        name.clone(),
                        rule.api_groups.clone().unwrap_or_default(),
                        rule.verbs.clone(),
                    ));
                }
            }
        }
    }
    let grant = |role: &str| {
        (
            role.to_owned(),
            vec!["events.k8s.io".to_owned()],
            vec!["create".to_owned(), "patch".to_owned()],
        )
    };
    assert_eq!(
        granted,
        [
            grant("edgerush-control-plane"),
            grant("edgerush-control-plane-own")
        ]
    );
}

#[test]
fn the_control_plane_reads_data_planes_and_applies_their_status_alone() {
    // Its own DataPlanes, in its namespace, and those generated for Gateways of its class,
    // in the watch scope (05 §3): read, and their `Served` applied under a field manager of
    // its own (05 §1), the operator's conditions left to it; their spec is never its own.
    let roles: Vec<ClusterRole> = serde_saphyr::from_multiple(&read("roles.yaml")).unwrap();
    let mut granted = Vec::new();
    for role in roles {
        let name = role.metadata.name.unwrap_or_default();
        for rule in role.rules.unwrap_or_default() {
            for resource in rule.resources.unwrap_or_default() {
                if resource.starts_with("dataplanes") {
                    granted.push((name.clone(), resource, rule.verbs.clone()));
                }
            }
        }
    }
    let grant = |role: &str, resource: &str, verbs: &[&str]| {
        (
            role.to_owned(),
            resource.to_owned(),
            verbs
                .iter()
                .map(|&verb| verb.to_owned())
                .collect::<Vec<_>>(),
        )
    };
    assert_eq!(
        granted,
        [
            grant("edgerush-control-plane", "dataplanes", &["list", "watch"]),
            grant("edgerush-control-plane", "dataplanes/status", &["patch"]),
            grant(
                "edgerush-control-plane-own",
                "dataplanes",
                &["list", "watch"]
            ),
            grant(
                "edgerush-control-plane-own",
                "dataplanes/status",
                &["patch"]
            ),
        ]
    );
}

/// The admission policy and its binding, as `admission.yaml` holds them.
#[derive(Deserialize)]
#[serde(tag = "kind")]
enum Admission {
    ValidatingAdmissionPolicy(Box<ValidatingAdmissionPolicy>),
    ValidatingAdmissionPolicyBinding(Box<ValidatingAdmissionPolicyBinding>),
}

/// The policies `admission.yaml` ships, each by its name with the expressions of its
/// match conditions, every one bound to deny.
fn admission_policies() -> Vec<(String, Vec<String>)> {
    let shipped: Vec<Admission> = serde_saphyr::from_multiple(&read("admission.yaml")).unwrap();
    let mut policies = Vec::new();
    let mut bound = Vec::new();
    for object in shipped {
        match object {
            Admission::ValidatingAdmissionPolicy(policy) => {
                let conditions = policy
                    .spec
                    .and_then(|spec| spec.match_conditions)
                    .expect("each policy matches by condition");
                policies.push((
                    policy.metadata.name.expect("a policy is named"),
                    conditions.into_iter().map(|c| c.expression).collect(),
                ));
            }
            Admission::ValidatingAdmissionPolicyBinding(binding) => {
                assert_eq!(binding.spec.validation_actions, ["Deny"]);
                bound.push(binding.spec.policy_name);
            }
        }
    }
    let mut names: Vec<String> = policies.iter().map(|(name, _)| name.clone()).collect();
    names.sort();
    bound.sort();
    assert_eq!(names, bound, "each policy is bound, once");
    policies
}

#[test]
fn the_service_policy_matches_the_control_planes_service_accounts_and_is_bound() {
    let policies = admission_policies();
    let (_, conditions) = policies
        .iter()
        .find(|(name, _)| name == "edgerush-control-plane-services")
        .expect("the policy on a control plane's Services");
    // The control plane's ServiceAccount is named as the policy expects.
    let prefix = controller_name("");
    assert!(
        conditions
            .iter()
            .any(|c| c.contains(&format!(":{prefix}[^:]+$"))),
        "no condition matches {prefix}<controlplane>"
    );
}

#[test]
fn the_data_plane_status_policy_judges_the_control_planes_status_writes_and_is_bound() {
    let policies = admission_policies();
    let (_, conditions) = policies
        .iter()
        .find(|(name, _)| name == "edgerush-control-plane-data-plane-status")
        .expect("the policy on a control plane's DataPlane status writes");
    // The control plane's ServiceAccount is named as the policy expects.
    let prefix = controller_name("");
    assert!(
        conditions
            .iter()
            .any(|c| c.contains(&format!(":{prefix}[^:]+$"))),
        "no condition matches {prefix}<controlplane>"
    );
    // What it judges: the status a control plane applies, as its roles grant the patch.
    let shipped: Vec<Admission> = serde_saphyr::from_multiple(&read("admission.yaml")).unwrap();
    let rules = shipped
        .into_iter()
        .find_map(|object| match object {
            Admission::ValidatingAdmissionPolicy(policy)
                if policy.metadata.name.as_deref()
                    == Some("edgerush-control-plane-data-plane-status") =>
            {
                policy.spec?.match_constraints?.resource_rules
            }
            _ => None,
        })
        .expect("its rules");
    let [rule] = rules.as_slice() else {
        panic!("one rule: {rules:?}");
    };
    assert_eq!(
        rule.resources.as_deref(),
        Some(&["dataplanes/status".to_owned()][..])
    );
    assert_eq!(rule.operations.as_deref(), Some(&["UPDATE".to_owned()][..]));
}

/// The key cap's policy judges every DataPlane written that states a cap beside a memory
/// limit, by whomever: what a team writes is what it guards against.
#[test]
fn the_key_cap_policy_judges_every_data_plane_stating_a_cap_and_a_limit_and_is_bound() {
    let policies = admission_policies();
    let (_, conditions) = policies
        .iter()
        .find(|(name, _)| name == "edgerush-data-plane-key-cap")
        .expect("the policy on a DataPlane's key cap");
    let [condition] = conditions.as_slice() else {
        panic!("one condition: {conditions:?}");
    };
    assert!(
        condition.contains("maxKeyBytes") && condition.contains("limits.memory"),
        "{condition}"
    );
    assert!(!condition.contains("userInfo"), "whoever writes it");
    let shipped: Vec<Admission> = serde_saphyr::from_multiple(&read("admission.yaml")).unwrap();
    let rules = shipped
        .into_iter()
        .find_map(|object| match object {
            Admission::ValidatingAdmissionPolicy(policy)
                if policy.metadata.name.as_deref() == Some("edgerush-data-plane-key-cap") =>
            {
                policy.spec?.match_constraints?.resource_rules
            }
            _ => None,
        })
        .expect("its rules");
    let [rule] = rules.as_slice() else {
        panic!("one rule: {rules:?}");
    };
    assert_eq!(
        rule.resources.as_deref(),
        Some(&["dataplanes".to_owned()][..])
    );
    assert_eq!(
        rule.operations.as_deref(),
        Some(&["CREATE".to_owned(), "UPDATE".to_owned()][..])
    );
}

/// The entries' key cap's policy judges every PlatformDefaults written with Gateway-first
/// entries, by whomever, each entry's cap as the DataPlane's policy judges a DataPlane's:
/// a DataPlane generated from an entry it would refuse would be refused as the operator
/// writes it (#861).
#[test]
fn the_entries_key_cap_policy_judges_each_entry_as_a_data_planes_and_is_bound() {
    let policies = admission_policies();
    let (_, conditions) = policies
        .iter()
        .find(|(name, _)| name == "edgerush-platform-defaults-key-cap")
        .expect("the policy on a Gateway-first entry's key cap");
    let [condition] = conditions.as_slice() else {
        panic!("one condition: {conditions:?}");
    };
    assert!(condition.contains("spec.gatewayClasses"), "{condition}");
    assert!(!condition.contains("userInfo"), "whoever writes it");
    let shipped: Vec<Admission> = serde_saphyr::from_multiple(&read("admission.yaml")).unwrap();
    let spec = shipped
        .iter()
        .find_map(|object| match object {
            Admission::ValidatingAdmissionPolicy(policy)
                if policy.metadata.name.as_deref()
                    == Some("edgerush-platform-defaults-key-cap") =>
            {
                policy.spec.as_ref()
            }
            _ => None,
        })
        .expect("its spec");
    assert_eq!(spec.failure_policy.as_deref(), Some("Fail"));
    let rules = spec
        .match_constraints
        .as_ref()
        .and_then(|constraints| constraints.resource_rules.as_deref())
        .expect("its rules");
    let [rule] = rules else {
        panic!("one rule: {rules:?}");
    };
    assert_eq!(
        rule.resources.as_deref(),
        Some(&["platformdefaults".to_owned()][..])
    );
    assert_eq!(
        rule.operations.as_deref(),
        Some(&["CREATE".to_owned(), "UPDATE".to_owned()][..])
    );
    // The DataPlane's sum: the limit less the cap above half the cap, as quantities.
    let judged: Vec<&str> = spec
        .variables
        .iter()
        .flatten()
        .map(|variable| variable.expression.as_str())
        .collect();
    let [over] = judged.as_slice() else {
        panic!("one variable: {judged:?}");
    };
    assert!(
        over.contains("limits.memory")
            && over.contains("maxKeyBytes")
            && over.contains(".sub(")
            && over.contains(".isGreaterThan(")
            && over.contains("maxKeyBytes / 2"),
        "{over}"
    );
}

/// The service's key cap's policy judges every ControlPlane written that states a cap for
/// its rate-limiting service beside the service's memory limit, by whomever (#796).
#[test]
fn the_service_key_cap_policy_judges_every_control_plane_stating_a_cap_and_a_limit_and_is_bound() {
    let policies = admission_policies();
    let (_, conditions) = policies
        .iter()
        .find(|(name, _)| name == "edgerush-rate-limiting-service-key-cap")
        .expect("the policy on a rate-limiting service's key cap");
    let [condition] = conditions.as_slice() else {
        panic!("one condition: {conditions:?}");
    };
    assert!(
        condition.contains("service.maxKeyBytes") && condition.contains("limits.memory"),
        "{condition}"
    );
    assert!(!condition.contains("userInfo"), "whoever writes it");
    let shipped: Vec<Admission> = serde_saphyr::from_multiple(&read("admission.yaml")).unwrap();
    let rules = shipped
        .into_iter()
        .find_map(|object| match object {
            Admission::ValidatingAdmissionPolicy(policy)
                if policy.metadata.name.as_deref()
                    == Some("edgerush-rate-limiting-service-key-cap") =>
            {
                policy.spec?.match_constraints?.resource_rules
            }
            _ => None,
        })
        .expect("its rules");
    let [rule] = rules.as_slice() else {
        panic!("one rule: {rules:?}");
    };
    assert_eq!(
        rule.resources.as_deref(),
        Some(&["controlplanes".to_owned()][..])
    );
    assert_eq!(
        rule.operations.as_deref(),
        Some(&["CREATE".to_owned(), "UPDATE".to_owned()][..])
    );
}

/// The resources' policies judge every DataPlane, PlatformDefaults and ControlPlane written
/// that could state a request above its limit, by whomever, the operator among them: a
/// pod asking for more than it may use is refused whoever wrote its resources (#856).
#[test]
fn the_resources_policies_judge_each_kind_stating_requests_beside_limits_and_are_bound() {
    let policies = admission_policies();
    let shipped: Vec<Admission> = serde_saphyr::from_multiple(&read("admission.yaml")).unwrap();
    for (name, kind, states) in [
        (
            "edgerush-data-plane-resources",
            "dataplanes",
            "spec.resources.requests",
        ),
        (
            "edgerush-platform-defaults-resources",
            "platformdefaults",
            "spec.gatewayClasses",
        ),
        (
            "edgerush-rate-limiting-service-resources",
            "controlplanes",
            "service.resources.requests",
        ),
    ] {
        let (_, conditions) = policies
            .iter()
            .find(|(policy, _)| policy == name)
            .unwrap_or_else(|| panic!("the policy {name}"));
        let [condition] = conditions.as_slice() else {
            panic!("one condition: {conditions:?}");
        };
        assert!(condition.contains(states), "{name}: {condition}");
        assert!(!condition.contains("userInfo"), "{name}: whoever writes it");
        let spec = shipped
            .iter()
            .find_map(|object| match object {
                Admission::ValidatingAdmissionPolicy(policy)
                    if policy.metadata.name.as_deref() == Some(name) =>
                {
                    policy.spec.as_ref()
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("{name}'s spec"));
        assert_eq!(spec.failure_policy.as_deref(), Some("Fail"), "{name}");
        let rules = spec
            .match_constraints
            .as_ref()
            .and_then(|constraints| constraints.resource_rules.as_deref())
            .unwrap_or_else(|| panic!("{name}'s rules"));
        let [rule] = rules else {
            panic!("one rule: {rules:?}");
        };
        assert_eq!(rule.resources.as_deref(), Some(&[kind.to_owned()][..]));
        assert_eq!(
            rule.operations.as_deref(),
            Some(&["CREATE".to_owned(), "UPDATE".to_owned()][..])
        );
        // Each compares a request with the limit of its own name, as quantities.
        let judged: Vec<&str> = spec
            .variables
            .iter()
            .flatten()
            .map(|variable| variable.expression.as_str())
            .collect();
        let [above] = judged.as_slice() else {
            panic!("one variable: {judged:?}");
        };
        assert!(
            above.contains("requests[name]")
                && above.contains("limits[name]")
                && above.contains("isGreaterThan"),
            "{name}: {above}"
        );
    }
}

#[test]
fn the_generated_data_plane_policy_lets_through_the_operator_alone_and_is_bound() {
    let policies = admission_policies();
    let (_, conditions) = policies
        .iter()
        .find(|(name, _)| name == "edgerush-generated-data-planes")
        .expect("the policy on generated DataPlanes");
    // The operator's ServiceAccount, by its namespace and name as operator.yaml installs
    // it: one of its name in another namespace is let through nothing.
    let shipped: Vec<OperatorInstall> =
        serde_saphyr::from_multiple(&read("operator.yaml")).unwrap();
    let (namespace, name) = shipped
        .iter()
        .find_map(|object| match object {
            OperatorInstall::ServiceAccount(account) => Some((
                account.metadata.namespace.clone().unwrap(),
                account.metadata.name.clone().unwrap(),
            )),
            _ => None,
        })
        .expect("the operator's ServiceAccount");
    let operator = format!("'system:serviceaccount:{namespace}:{name}'");
    assert_eq!(
        conditions,
        &[format!("request.userInfo.username != {operator}")],
        "the policy is to judge everyone but {operator}"
    );
}

#[test]
fn the_policy_beyond_its_namespace_reads_the_control_planes_labels_as_the_code_writes_them() {
    let shipped: Vec<Admission> = serde_saphyr::from_multiple(&read("admission.yaml")).unwrap();
    let spec = shipped
        .into_iter()
        .find_map(|object| match object {
            Admission::ValidatingAdmissionPolicy(policy)
                if policy.metadata.name.as_deref()
                    == Some("edgerush-control-plane-beyond-its-namespace") =>
            {
                policy.spec
            }
            _ => None,
        })
        .expect("the policy on what a control plane writes beyond its namespace");
    // Services and Secrets, made, changed and deleted.
    let rules = spec
        .match_constraints
        .and_then(|constraints| constraints.resource_rules)
        .unwrap();
    let [rule] = rules.as_slice() else {
        panic!("one rule: {rules:?}");
    };
    assert_eq!(
        rule.resources.as_deref(),
        Some(&["services".to_owned(), "secrets".to_owned()][..])
    );
    assert_eq!(
        rule.operations.as_deref(),
        Some(
            &[
                "CREATE".to_owned(),
                "UPDATE".to_owned(),
                "DELETE".to_owned()
            ][..]
        )
    );
    // The control plane's ServiceAccount, as the operator names it, outside its namespace.
    let prefix = controller_name("");
    let conditions: Vec<String> = spec
        .match_conditions
        .unwrap()
        .into_iter()
        .map(|condition| condition.expression)
        .collect();
    assert!(
        conditions
            .iter()
            .any(|c| c.contains(&format!(":{prefix}[^:]+$"))),
        "no condition matches {prefix}<controlplane>"
    );
    assert!(
        conditions
            .iter()
            .any(|c| c == "request.namespace != request.userInfo.username.split(':')[2]"),
        "no condition leaves its own namespace out: {conditions:?}"
    );
    let variables: Vec<(String, String)> = spec
        .variables
        .unwrap()
        .into_iter()
        .map(|variable| (variable.name, variable.expression))
        .collect();
    let variable = |name: &str| {
        variables
            .iter()
            .find(|(each, _)| each == name)
            .map(|(_, expression)| expression.clone())
            .unwrap_or_else(|| panic!("no variable {name}"))
    };
    // Its ControlPlane's name is what follows the prefix.
    assert!(
        variable("controlPlane").ends_with(&format!(".substring({})", prefix.len())),
        "{}",
        variable("controlPlane")
    );
    // Both labels, on the object and on the one it replaces, as the code writes them.
    for name in ["newIsOurs", "oldIsOurs"] {
        let expression = variable(name);
        for label in [CONTROL_PLANE_LABEL, CONTROL_PLANE_NAMESPACE_LABEL] {
            assert!(
                expression.contains(&format!("'{label}' in ")),
                "{name} does not check {label}: {expression}"
            );
        }
    }
    // And shaped as the code writes them: a data plane's identity Secret and key secret,
    // its Service selecting its pods by the labels the operator gives them.
    let shaped = variable("shapedAsItsOwn");
    let identity = identity_secret("");
    let (prefix, suffix) = identity.split_at(proxy_name("").len());
    let key_secret = key_secret_secret("");
    let (_, key_suffix) = key_secret.split_at(proxy_name("").len());
    for written in [
        format!("startsWith('{prefix}')"),
        format!("endsWith('{suffix}')"),
        format!("endsWith('{key_suffix}')"),
        "'kubernetes.io/tls'".to_owned(),
        "object.type == 'Opaque'".to_owned(),
        "object.immutable".to_owned(),
        "'ExternalName'".to_owned(),
        format!(
            "'{}' + object.spec.selector['{DATA_PLANE_LABEL}']",
            proxy_name("")
        ),
        format!("object.spec.selector['{CONTROL_PLANE_LABEL}'] == variables.controlPlane"),
        format!("object.spec.selector['{NAMESPACE_LABEL}'] == request.namespace"),
    ] {
        assert!(
            shaped.contains(&written),
            "shapedAsItsOwn does not hold {written}: {shaped}"
        );
    }
    let validations: Vec<String> = spec
        .validations
        .unwrap()
        .into_iter()
        .map(|validation| validation.expression)
        .collect();
    assert_eq!(validations.len(), 3);
    assert_eq!(validations[0], "variables.newIsOurs && variables.oldIsOurs");
    assert!(validations[1].contains(".namespace(request.namespace).name(object.metadata.name)"));
    assert!(validations[1].contains("'publish-' + object.spec.type.lowerAscii()"));
    assert_eq!(validations[2], "variables.shapedAsItsOwn");
}

#[test]
fn the_generated_role_writes_services_and_secrets_alone() {
    // What the control plane writes for a DataPlane generated beyond its namespace, and
    // nothing it reads there, which edgerush-control-plane holds over the watch scope.
    let roles: Vec<ClusterRole> = serde_saphyr::from_multiple(&read("roles.yaml")).unwrap();
    let role = roles
        .iter()
        .find(|role| role.metadata.name.as_deref() == Some(CONTROL_PLANE_GENERATED_ROLE))
        .expect("the role");
    let rules: Vec<(Vec<String>, Vec<String>, Vec<String>)> = role
        .rules
        .iter()
        .flatten()
        .map(|rule| {
            (
                rule.api_groups.clone().unwrap_or_default(),
                rule.resources.clone().unwrap_or_default(),
                rule.verbs.clone(),
            )
        })
        .collect();
    let owned = |items: &[&str]| items.iter().map(|&item| item.to_owned()).collect();
    assert_eq!(
        rules,
        [
            (
                owned(&[""]),
                owned(&["services"]),
                owned(&["create", "patch"])
            ),
            (
                owned(&[""]),
                owned(&["secrets"]),
                owned(&["create", "update"])
            ),
        ]
    );
}

#[test]
fn the_classes_name_the_controllers_translation_serves() {
    assert_eq!(INGRESS_CONTROLLER, edgerush_translate::CONTROLLER);
    assert_eq!(GATEWAY_CONTROLLER, edgerush_translate::GATEWAY_CONTROLLER);
}

/// The operator's install, as `operator.yaml` holds it.
#[derive(Deserialize)]
#[serde(tag = "kind")]
enum OperatorInstall {
    Namespace(Box<k8s_openapi::api::core::v1::Namespace>),
    ServiceAccount(Box<k8s_openapi::api::core::v1::ServiceAccount>),
    ClusterRole(Box<ClusterRole>),
    ClusterRoleBinding(Box<k8s_openapi::api::rbac::v1::ClusterRoleBinding>),
    Role(Box<k8s_openapi::api::rbac::v1::Role>),
    RoleBinding(Box<k8s_openapi::api::rbac::v1::RoleBinding>),
    Deployment(Box<k8s_openapi::api::apps::v1::Deployment>),
}

#[test]
fn the_operator_binds_five_cluster_roles_and_manages_named_grants_without_secret_access() {
    let shipped: Vec<OperatorInstall> =
        serde_saphyr::from_multiple(&read("operator.yaml")).unwrap();
    let rules: Vec<_> = shipped
        .iter()
        .filter_map(|object| match object {
            OperatorInstall::ClusterRole(role) => role.rules.clone(),
            OperatorInstall::Role(role) => role.rules.clone(),
            _ => None,
        })
        .flatten()
        .collect();
    let binds: Vec<_> = rules
        .iter()
        .filter(|rule| {
            rule.verbs
                .iter()
                .any(|verb| verb == "bind" || verb == "escalate")
        })
        .collect();
    let [bind] = binds.as_slice() else {
        panic!("one rule binds: {binds:?}");
    };
    assert_eq!(bind.verbs, ["bind"]);
    assert_eq!(
        bind.resources.as_deref(),
        Some(&["clusterroles".to_owned()][..])
    );
    assert_eq!(
        bind.resource_names.as_deref(),
        Some(&ROLES.map(str::to_owned)[..])
    );
    // Only the per-DataPlane grant is a Role. No bind or escalate on Roles,
    // no permission to change ClusterRoles or write admission policies.
    let for_resource = |name: &str| {
        rules
            .iter()
            .filter(|rule| {
                rule.resources
                    .iter()
                    .flatten()
                    .any(|resource| resource == name)
            })
            .collect::<Vec<_>>()
    };
    let roles = for_resource("roles");
    assert_eq!(roles.len(), 1);
    assert_eq!(
        roles[0].verbs,
        ["get", "list", "watch", "create", "patch", "delete"]
    );
    assert_eq!(
        roles[0].api_groups.as_deref().unwrap(),
        ["rbac.authorization.k8s.io"]
    );
    let grants = for_resource("dataplanes");
    assert!(grants.iter().any(|rule| rule.verbs
        == [
            "issue",
            "publish-clusterip",
            "publish-nodeport",
            "publish-loadbalancer"
        ]));
    for resource in [
        "validatingadmissionpolicies",
        "validatingadmissionpolicybindings",
    ] {
        let reads = for_resource(resource);
        assert_eq!(reads.len(), 1);
        assert_eq!(reads[0].verbs, ["list", "watch"]);
        assert_eq!(
            reads[0].resource_names.as_deref().unwrap(),
            edgerush_planes::admission::REQUIRED
        );
    }
    for rule in &rules {
        for resource in rule.resources.iter().flatten() {
            assert!(
                !["secrets", "clusterroles", "ingresses", "httproutes"]
                    .contains(&resource.as_str())
                    || rule.verbs == ["bind"],
                "the operator holds {:?} on {resource}",
                rule.verbs
            );
            assert!(!resource.contains('*'), "a wildcard: {resource}");
        }
    }
}

#[test]
fn the_operator_reads_the_crds_of_the_two_kinds_it_makes_alone() {
    let shipped: Vec<OperatorInstall> =
        serde_saphyr::from_multiple(&read("operator.yaml")).unwrap();
    let crds: Vec<_> = shipped
        .iter()
        .filter_map(|object| match object {
            OperatorInstall::ClusterRole(role) => role.rules.clone(),
            _ => None,
        })
        .flatten()
        .filter(|rule| {
            rule.resources
                .iter()
                .flatten()
                .any(|resource| resource == "customresourcedefinitions")
        })
        .collect();
    let [crds] = crds.as_slice() else {
        panic!("one rule reads CRDs: {crds:?}");
    };
    assert_eq!(
        crds.resources.as_deref(),
        Some(&["customresourcedefinitions".to_owned()][..])
    );
    assert_eq!(crds.verbs, ["get", "list", "watch"]);
    assert_eq!(
        crds.resource_names.as_deref(),
        Some(
            &[
                "gatewayclasses.gateway.networking.k8s.io".to_owned(),
                "gateways.gateway.networking.k8s.io".to_owned(),
            ][..]
        )
    );
}

#[test]
fn the_operator_writes_the_status_of_gateway_classes_and_gateways_by_patch_alone() {
    // A class naming EdgeRush's controller that no ControlPlane made is refused in its
    // status, and so is a Gateway written alone that sets parameters (05 §3); no other
    // Gateway API status is the operator's.
    let shipped: Vec<OperatorInstall> =
        serde_saphyr::from_multiple(&read("operator.yaml")).unwrap();
    let rules: Vec<_> = shipped
        .iter()
        .filter_map(|object| match object {
            OperatorInstall::ClusterRole(role) => role.rules.clone(),
            OperatorInstall::Role(role) => role.rules.clone(),
            _ => None,
        })
        .flatten()
        .filter(|rule| {
            rule.resources
                .iter()
                .flatten()
                .any(|resource| resource.ends_with("/status") && !resource.contains("planes"))
        })
        .collect();
    let mut resources: Vec<&str> = rules
        .iter()
        .flat_map(|rule| {
            assert_eq!(
                rule.api_groups.as_deref(),
                Some(&["gateway.networking.k8s.io".to_owned()][..])
            );
            assert_eq!(rule.verbs, ["patch"]);
            rule.resources.iter().flatten().map(String::as_str)
        })
        .collect();
    resources.sort_unstable();
    assert_eq!(resources, ["gatewayclasses/status", "gateways/status"]);
}

#[test]
fn the_operator_reads_platform_defaults_and_never_writes_them() {
    // What the platform allows is the platform's to write (05 §4).
    let shipped: Vec<OperatorInstall> =
        serde_saphyr::from_multiple(&read("operator.yaml")).unwrap();
    let rules: Vec<_> = shipped
        .iter()
        .filter_map(|object| match object {
            OperatorInstall::ClusterRole(role) => role.rules.clone(),
            OperatorInstall::Role(role) => role.rules.clone(),
            _ => None,
        })
        .flatten()
        .filter(|rule| {
            rule.resources
                .iter()
                .flatten()
                .any(|resource| resource.starts_with("platformdefaults"))
        })
        .collect();
    let [read_only] = rules.as_slice() else {
        panic!("one rule holds PlatformDefaults: {rules:?}");
    };
    assert_eq!(
        read_only.resources.as_deref(),
        Some(&["platformdefaults".to_owned()][..])
    );
    assert_eq!(read_only.verbs, ["get", "list", "watch"]);
}

#[test]
fn the_operator_runs_as_the_planes_do_on_the_image_it_gives_them() {
    let shipped: Vec<OperatorInstall> =
        serde_saphyr::from_multiple(&read("operator.yaml")).unwrap();
    let deployment = shipped
        .iter()
        .find_map(|object| match object {
            OperatorInstall::Deployment(deployment) => Some(deployment),
            _ => None,
        })
        .expect("a Deployment");
    let pod = deployment.spec.template.spec.as_ref().unwrap();
    let container = &pod.containers[0];
    let args = container.args.clone().unwrap();
    assert_eq!(args[0], "operator");
    let image = args
        .iter()
        .position(|arg| arg == "--image")
        .map(|at| args[at + 1].clone());
    assert_eq!(image, container.image, "the planes run another image");
    let security = pod.security_context.as_ref().unwrap();
    assert_eq!(security.run_as_non_root, Some(true));
    let own = container.security_context.as_ref().unwrap();
    assert_eq!(own.read_only_root_filesystem, Some(true));
    assert_eq!(own.allow_privilege_escalation, Some(false));
}

#[test]
fn the_operator_runs_as_its_service_account_which_its_bindings_name() {
    let shipped: Vec<OperatorInstall> =
        serde_saphyr::from_multiple(&read("operator.yaml")).unwrap();
    let mut namespace = None;
    let mut account = None;
    let mut subjects = Vec::new();
    let mut runs_as = None;
    for object in &shipped {
        match object {
            OperatorInstall::Namespace(made) => namespace = made.metadata.name.clone(),
            OperatorInstall::ServiceAccount(made) => {
                account = Some((made.metadata.namespace.clone(), made.metadata.name.clone()));
            }
            OperatorInstall::ClusterRoleBinding(binding) => {
                subjects.extend(binding.subjects.clone().unwrap_or_default());
            }
            OperatorInstall::RoleBinding(binding) => {
                assert_eq!(binding.metadata.namespace, namespace, "its Lease's binding");
                subjects.extend(binding.subjects.clone().unwrap_or_default());
            }
            OperatorInstall::Deployment(deployment) => {
                assert_eq!(deployment.metadata.namespace, namespace);
                runs_as = deployment
                    .spec
                    .template
                    .spec
                    .as_ref()
                    .and_then(|pod| pod.service_account_name.clone());
            }
            OperatorInstall::ClusterRole(_) | OperatorInstall::Role(_) => {}
        }
    }
    let (account_namespace, account_name) = account.expect("a ServiceAccount");
    assert_eq!(account_namespace, namespace);
    assert_eq!(runs_as, account_name);
    assert_eq!(subjects.len(), 2);
    for subject in subjects {
        assert_eq!(subject.kind, "ServiceAccount");
        assert_eq!(Some(subject.name), account_name);
        assert_eq!(subject.namespace, namespace);
    }
}

#[test]
fn r33_cross_namespace_writes_require_a_named_grant() {
    let manifest = read("admission.yaml");
    for required in [
        "!has(object.spec.loadBalancerIP)",
        "authorizer.group(",
        ".name(object.metadata.name)",
        "object.metadata.ownerReferences == oldObject.metadata.ownerReferences",
        "edgerush-operator-rbac",
    ] {
        assert!(manifest.contains(required), "{required}");
    }
}
