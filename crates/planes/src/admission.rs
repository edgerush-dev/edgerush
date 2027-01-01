//! The admission safeguards a controller's permissions depend on (05 §2).
use k8s_openapi::api::admissionregistration::v1::{
    ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding, ValidatingAdmissionPolicySpec,
};

/// Each is bound under the same name, without selectors, with Deny.
pub const REQUIRED: [&str; 5] = [
    "edgerush-control-plane-services",
    "edgerush-control-plane-beyond-its-namespace",
    "edgerush-generated-data-planes",
    "edgerush-control-plane-data-plane-status",
    "edgerush-operator-rbac",
];

/// The shipped policies. Read once at startup. A policy of the right name with
/// a missing rule or a narrower selector cannot stand in for the shipped one.
#[must_use]
pub fn policies() -> Vec<ValidatingAdmissionPolicy> {
    let Ok(shipped) =
        serde_saphyr::from_multiple::<serde_json::Value>(include_str!("../install/admission.yaml"))
    else {
        // No controller is granted rights without every expected policy.
        return Vec::new();
    };
    shipped
        .into_iter()
        .filter(|value| value["kind"] == "ValidatingAdmissionPolicy")
        .filter_map(|value| serde_json::from_value(value).ok())
        .collect()
}

// Fill the defaults the API server writes on read.
fn defaulted(mut spec: ValidatingAdmissionPolicySpec) -> ValidatingAdmissionPolicySpec {
    if let Some(resources) = &mut spec.match_constraints {
        resources
            .match_policy
            .get_or_insert_with(|| "Equivalent".to_owned());
        resources.namespace_selector.get_or_insert_default();
        resources.object_selector.get_or_insert_default();
        for rule in resources.resource_rules.iter_mut().flatten() {
            rule.scope.get_or_insert_with(|| "*".to_owned());
        }
    }
    spec
}

/// Whether the required policy and its binding are in force as shipped.
#[must_use]
pub fn protects(
    expected: &ValidatingAdmissionPolicy,
    policy: &ValidatingAdmissionPolicy,
    binding: &ValidatingAdmissionPolicyBinding,
) -> bool {
    let spec = &binding.spec;
    expected.metadata.name.as_ref() == Some(&spec.policy_name)
        && policy.metadata.name == expected.metadata.name
        && policy.metadata.deletion_timestamp.is_none()
        && binding.metadata.deletion_timestamp.is_none()
        && binding.metadata.name == expected.metadata.name
        && spec.validation_actions == ["Deny"]
        && spec.match_resources.is_none()
        && spec.param_ref.is_none()
        && expected.spec.is_some()
        && policy.spec.clone().map(defaulted) == expected.spec.clone().map(defaulted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r33_a_name_alone_does_not_make_a_guard() {
        let policies = policies();
        for name in REQUIRED {
            let expected = policies
                .iter()
                .find(|p| p.metadata.name.as_deref() == Some(name))
                .unwrap();
            let mut binding = ValidatingAdmissionPolicyBinding::default();
            binding.metadata.name = Some(name.to_owned());
            binding.spec.policy_name = name.to_owned();
            binding.spec.validation_actions = vec!["Deny".to_owned()];
            let mut served = expected.clone();
            served.spec = served.spec.map(defaulted);
            assert!(protects(expected, &served, &binding));
            binding.spec.validation_actions = vec!["Warn".to_owned()];
            assert!(!protects(expected, &served, &binding));
            binding.spec.validation_actions = vec!["Deny".to_owned()];
            served.spec.as_mut().unwrap().validations = None;
            assert!(!protects(expected, &served, &binding));
        }
    }
}
