#![allow(
    clippy::unwrap_used,
    reason = "tests: a fixture that cannot be made is a broken test"
)]

use super::*;
use edgerush_planes::objects::control_plane_labels;
use k8s_openapi::jiff::Timestamp;

fn time(at: i64) -> Time {
    Time(Timestamp::from_second(1_800_000_000 + at).unwrap())
}

/// ControlPlane `edge` of namespace `edge-system`, watching `from`.
fn control_plane(from: &str) -> ControlPlane {
    serde_json::from_value(serde_json::json!({
        "metadata": { "name": "edge", "namespace": "edge-system", "uid": "cp-uid" },
        "spec": { "watch": { "namespaces": { "from": from } } },
    }))
    .unwrap()
}

/// The class the operator made for [`control_plane`].
fn class() -> GatewayClass {
    serde_json::from_value(serde_json::json!({
        "metadata": { "name": "edge", "labels": control_plane_labels("edge-system", "edge") },
        "spec": { "controllerName": "edgerush.dev/gateway-controller" },
    }))
    .unwrap()
}

/// The PlatformDefaults, with an entry for each of `classes`.
fn platform(classes: &[&str]) -> PlatformDefaults {
    let entries: Vec<_> = classes
        .iter()
        .map(|class| serde_json::json!({ "name": class, "dataPlane": {} }))
        .collect();
    serde_json::from_value(serde_json::json!({
        "metadata": { "name": "default" },
        "spec": { "gatewayClasses": entries },
    }))
    .unwrap()
}

/// Gateway `name` of namespace `shop`, of class `class`, at generation 3.
fn gateway(name: &str, class: &str) -> Gateway {
    serde_json::from_value(serde_json::json!({
        "metadata": {
            "name": name, "namespace": "shop", "uid": format!("uid-of-{name}"), "generation": 3,
        },
        "spec": {
            "gatewayClassName": class,
            "listeners": [{ "name": "http", "port": 80, "protocol": "HTTP" }],
        },
    }))
    .unwrap()
}

/// `gateway` with a `parametersRef`.
fn with_parameters(mut gateway: Gateway) -> Gateway {
    gateway.spec.infrastructure = Some(
        serde_json::from_value(serde_json::json!({
            "parametersRef": { "group": "", "kind": "ConfigMap", "name": "params" },
        }))
        .unwrap(),
    );
    gateway
}

/// What `gateways` make, of [`control_plane`] watching `from`, accepted or not, its class
/// made, the PlatformDefaults having entries for `entries`, beside `data_planes`.
fn generation_of<'a>(
    gateways: &'a [Gateway],
    data_planes: &'a [DataPlane],
    from: &str,
    accepted: bool,
    entries: &[&str],
) -> Generation<'a> {
    let control_plane = control_plane(from);
    let platform = platform(entries);
    let namespaces = BTreeMap::from([
        (
            "shop".to_owned(),
            Labels::from([("team".to_owned(), "shop".to_owned())]),
        ),
        ("edge-system".to_owned(), Labels::new()),
    ]);
    generation(
        gateways,
        data_planes,
        &[(&control_plane, accepted)],
        &[class()],
        Some(&platform),
        &namespaces,
        &time(0),
    )
}

/// The names of the DataPlanes `generation` applies.
fn names(generation: &Generation<'_>) -> Vec<String> {
    generation
        .data_planes
        .iter()
        .map(|(_, data_plane)| data_plane.metadata.name.clone().unwrap())
        .collect()
}

#[test]
fn a_gateway_of_a_class_with_an_entry_in_scope_gets_a_data_plane() {
    let gateways = [gateway("web", "edge")];
    let made = generation_of(&gateways, &[], "All", true, &["edge"]);
    assert_eq!(names(&made), ["web-edge"]);
    let (of, data_plane) = &made.data_planes[0];
    assert_eq!(of.metadata.name.as_deref(), Some("web"));
    assert_eq!(data_plane.metadata.namespace.as_deref(), Some("shop"));
    assert!(made.refused.is_empty() && made.released.is_empty() && made.stale.is_empty());
}

#[test]
fn a_gateway_gets_none_without_an_entry_scope_its_class_made_or_an_accepted_control_plane() {
    let gateways = [gateway("web", "edge")];
    // No entry: Gateway-first is the platform's to turn on.
    assert!(names(&generation_of(&gateways, &[], "All", true, &["other"])).is_empty());
    // Beyond the scope: `Same` is the ControlPlane's own namespace alone.
    assert!(names(&generation_of(&gateways, &[], "Same", true, &["edge"])).is_empty());
    // A ControlPlane not accepted.
    assert!(names(&generation_of(&gateways, &[], "All", false, &["edge"])).is_empty());
    // Another class.
    let other = [gateway("web", "other")];
    assert!(names(&generation_of(&other, &[], "All", true, &["edge", "other"])).is_empty());
}

#[test]
fn a_selector_scope_takes_the_gateways_of_the_namespaces_it_selects() {
    let mut control_plane = control_plane("Selector");
    control_plane.spec.watch.namespaces.selector = Some(
        serde_json::from_value(serde_json::json!({ "matchLabels": { "team": "shop" } })).unwrap(),
    );
    let namespaces = BTreeMap::from([(
        "shop".to_owned(),
        Labels::from([("team".to_owned(), "shop".to_owned())]),
    )]);
    let gateways = [gateway("web", "edge")];
    let platform = platform(&["edge"]);
    let made = generation(
        &gateways,
        &[],
        &[(&control_plane, true)],
        &[class()],
        Some(&platform),
        &namespaces,
        &time(0),
    );
    assert_eq!(names(&made), ["web-edge"]);
}

#[test]
fn a_class_of_the_control_planes_name_the_operator_did_not_make_gets_none() {
    let mut hand_made = class();
    hand_made.metadata.labels = None;
    let gateways = [gateway("web", "edge")];
    let control_plane = control_plane("All");
    let platform = platform(&["edge"]);
    let made = generation(
        &gateways,
        &[],
        &[(&control_plane, true)],
        &[hand_made],
        Some(&platform),
        &BTreeMap::new(),
        &time(0),
    );
    assert!(names(&made).is_empty());
}

#[test]
fn a_gateway_the_operator_made_from_a_data_plane_gets_none_of_its_own() {
    let mut made_one = gateway("web", "edge");
    made_one.metadata.labels = Some(BTreeMap::from([(
        MANAGED_BY_LABEL.to_owned(),
        MANAGED_BY.to_owned(),
    )]));
    // A label supplied by the Gateway writer says nothing about ownership.
    let labelled = [made_one.clone()];
    assert_eq!(
        generation_of(&labelled, &[], "All", true, &["edge"])
            .data_planes
            .len(),
        1
    );
    made_one.metadata.owner_references = Some(vec![
        serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.edgerush.dev/v1alpha1", "kind": "DataPlane",
            "name": "web", "uid": "dp-uid", "controller": true
        }))
        .unwrap(),
    ]);
    made_one.metadata.labels = None;
    let gateways = [made_one];
    assert!(names(&generation_of(&gateways, &[], "All", true, &["edge"])).is_empty());
}

#[test]
fn a_gateway_with_parameters_gets_none_and_is_refused_of_its_generation_once() {
    let gateways = [with_parameters(gateway("web", "edge"))];
    let made = generation_of(&gateways, &[], "All", true, &["edge"]);
    assert!(names(&made).is_empty());
    let [(refused, conditions)] = made.refused.as_slice() else {
        panic!("one refused: {:?}", made.refused);
    };
    assert_eq!(refused.metadata.name.as_deref(), Some("web"));
    let said: Vec<_> = conditions
        .iter()
        .map(|c| {
            (
                c.type_.as_str(),
                c.status.as_str(),
                c.reason.as_str(),
                c.observed_generation,
            )
        })
        .collect();
    assert_eq!(
        said,
        [
            ("Accepted", "False", INVALID_PARAMETERS, Some(3)),
            ("Programmed", "False", INVALID_PARAMETERS, Some(3)),
        ]
    );
    // Its status saying so, nothing is written again.
    let mut told = gateways[0].clone();
    told.status =
        Some(serde_json::from_value(serde_json::json!({ "conditions": conditions })).unwrap());
    let told = [told];
    let again = generation_of(&told, &[], "All", true, &["edge"]);
    assert!(again.refused.is_empty() && again.released.is_empty());
}

#[test]
fn a_data_plane_generated_before_the_parameters_is_kept_and_not_applied_again() {
    let before = [gateway("web", "edge")];
    let made = generation_of(&before, &[], "All", true, &["edge"]);
    let generated = vec![stored(&made.data_planes[0].1)];
    let after = [with_parameters(gateway("web", "edge"))];
    let now = generation_of(&after, &generated, "All", true, &["edge"]);
    assert!(names(&now).is_empty(), "not applied again");
    assert!(now.stale.is_empty(), "not deleted");
    assert_eq!(now.refused.len(), 1);
}

#[test]
fn a_gateway_whose_parameters_are_taken_away_has_its_refusal_taken_back() {
    let refused = [with_parameters(gateway("web", "edge"))];
    let conditions = generation_of(&refused, &[], "All", true, &["edge"]).refused[0]
        .1
        .clone();
    let mut fixed = gateway("web", "edge");
    fixed.status =
        Some(serde_json::from_value(serde_json::json!({ "conditions": conditions })).unwrap());
    let fixed = [fixed];
    let made = generation_of(&fixed, &[], "All", true, &["edge"]);
    assert_eq!(names(&made), ["web-edge"]);
    // Taken back once its DataPlane is applied, not before: its apply may be refused.
    assert!(made.released.is_empty());
    assert_eq!(
        conditions_after(&fixed[0], &Applied::Done, &time(1)),
        Some(Vec::new())
    );
}

/// The type, status, reason and generation of each of `conditions`.
fn said(conditions: &[Condition]) -> Vec<(&str, &str, &str, Option<i64>)> {
    conditions
        .iter()
        .map(|c| {
            (
                c.type_.as_str(),
                c.status.as_str(),
                c.reason.as_str(),
                c.observed_generation,
            )
        })
        .collect()
}

/// `gateway` with `conditions` on its status.
fn told(mut gateway: Gateway, conditions: &[Condition]) -> Gateway {
    gateway.status =
        Some(serde_json::from_value(serde_json::json!({ "conditions": conditions })).unwrap());
    gateway
}

/// The one Gateway `generation` refuses, with its conditions.
fn refused_one<'a>(generation: &'a Generation<'_>) -> &'a [Condition] {
    let [(refused, conditions)] = generation.refused.as_slice() else {
        panic!("one refused: {:?}", generation.refused);
    };
    assert_eq!(refused.metadata.name.as_deref(), Some("web"));
    conditions
}

#[test]
fn a_gateway_of_a_class_with_no_entry_and_no_data_plane_is_refused_invalid() {
    let gateways = [gateway("web", "edge")];
    let made = generation_of(&gateways, &[], "All", true, &["other"]);
    assert!(names(&made).is_empty());
    let conditions = refused_one(&made);
    assert_eq!(
        said(conditions),
        [
            ("Accepted", "False", INVALID, Some(3)),
            ("Programmed", "False", INVALID, Some(3)),
        ]
    );
    assert!(conditions.iter().all(|c| c.message == NO_ENTRY));
    // No PlatformDefaults at all is no entry either.
    let control_plane = control_plane("All");
    let none = generation(
        &gateways,
        &[],
        &[(&control_plane, true)],
        &[class()],
        None,
        &BTreeMap::new(),
        &time(0),
    );
    assert_eq!(refused_one(&none)[0].message, NO_ENTRY);
    // Its status saying so, nothing is written again.
    let again = [told(gateway("web", "edge"), conditions)];
    let again = generation_of(&again, &[], "All", true, &["other"]);
    assert!(again.refused.is_empty() && again.released.is_empty());
}

#[test]
fn a_gateway_beyond_the_scope_is_refused_invalid_whatever_its_entry() {
    let gateways = [gateway("web", "edge")];
    let made = generation_of(&gateways, &[], "Same", true, &["edge"]);
    assert!(names(&made).is_empty());
    let conditions = refused_one(&made);
    assert_eq!(
        said(conditions),
        [
            ("Accepted", "False", INVALID, Some(3)),
            ("Programmed", "False", INVALID, Some(3)),
        ]
    );
    assert!(conditions.iter().all(|c| c.message == BEYOND_SCOPE));
    // Before its parameters, which its control plane could not hold it for.
    let with = [with_parameters(gateway("web", "edge"))];
    let made = generation_of(&with, &[], "Same", true, &["edge"]);
    assert_eq!(refused_one(&made)[0].message, BEYOND_SCOPE);
}

#[test]
fn a_data_plane_generated_before_its_namespace_left_the_scope_is_kept_not_applied_again() {
    let gateways = [gateway("web", "edge")];
    let made = generation_of(&gateways, &[], "All", true, &["edge"]);
    let generated = vec![stored(&made.data_planes[0].1)];
    let now = generation_of(&gateways, &generated, "Same", true, &["edge"]);
    assert!(names(&now).is_empty(), "not applied again");
    assert!(now.stale.is_empty(), "not deleted");
    assert_eq!(refused_one(&now)[0].message, BEYOND_SCOPE);
}

#[test]
fn a_data_plane_generated_before_its_entry_was_removed_is_kept_and_its_gateway_not_refused() {
    let gateways = [gateway("web", "edge")];
    let made = generation_of(&gateways, &[], "All", true, &["edge"]);
    let generated = vec![stored(&made.data_planes[0].1)];
    let now = generation_of(&gateways, &generated, "All", true, &["other"]);
    assert!(names(&now).is_empty(), "not applied again");
    assert!(now.stale.is_empty(), "not deleted");
    assert!(now.refused.is_empty(), "its status its controller's");
    // One being deleted is not kept for it.
    let mut going = generated[0].clone();
    going.metadata.deletion_timestamp = Some(time(1));
    let going = [going];
    let now = generation_of(&gateways, &going, "All", true, &["other"]);
    assert_eq!(refused_one(&now)[0].message, NO_ENTRY);
}

#[test]
fn a_gateway_with_parameters_and_no_entry_is_refused_for_its_parameters() {
    let gateways = [with_parameters(gateway("web", "edge"))];
    let made = generation_of(&gateways, &[], "All", true, &["other"]);
    assert_eq!(
        said(refused_one(&made)),
        [
            ("Accepted", "False", INVALID_PARAMETERS, Some(3)),
            ("Programmed", "False", INVALID_PARAMETERS, Some(3)),
        ]
    );
    // Nor where it has a data plane, which its controller holds for it.
    let before = [gateway("web", "edge")];
    let generated = vec![stored(
        &generation_of(&before, &[], "All", true, &["edge"]).data_planes[0].1,
    )];
    let made = generation_of(&gateways, &generated, "All", true, &["other"]);
    assert_eq!(refused_one(&made)[0].reason, INVALID_PARAMETERS);
}

#[test]
fn a_gateway_allowed_again_has_its_refusal_taken_back() {
    // No entry, then one written.
    let no_entry = [gateway("web", "edge")];
    let conditions = generation_of(&no_entry, &[], "All", true, &[]).refused[0]
        .1
        .clone();
    let allowed = [told(gateway("web", "edge"), &conditions)];
    let made = generation_of(&allowed, &[], "All", true, &["edge"]);
    assert_eq!(names(&made), ["web-edge"]);
    assert!(made.released.is_empty(), "taken back once applied");
    assert_eq!(
        conditions_after(&allowed[0], &Applied::Done, &time(1)),
        Some(Vec::new())
    );
    // Beyond the scope, then within it.
    let conditions = generation_of(&no_entry, &[], "Same", true, &["edge"]).refused[0]
        .1
        .clone();
    let allowed = [told(gateway("web", "edge"), &conditions)];
    let made = generation_of(&allowed, &[], "All", true, &["edge"]);
    assert_eq!(names(&made), ["web-edge"]);
    assert!(made.released.is_empty(), "taken back once applied");
    assert_eq!(
        conditions_after(&allowed[0], &Applied::Done, &time(1)),
        Some(Vec::new())
    );
    // Within it, its data plane kept and its entry gone: its controller's again.
    let generated = vec![stored(&made.data_planes[0].1)];
    let made = generation_of(&allowed, &generated, "All", true, &[]);
    assert_eq!(made.released.len(), 1);
    assert!(made.refused.is_empty());
}

#[test]
fn a_refusal_for_another_cause_is_written_over_the_one_held() {
    let gateways = [gateway("web", "edge")];
    let mut conditions = generation_of(&gateways, &[], "All", true, &[]).refused[0]
        .1
        .clone();
    for condition in &mut conditions {
        condition.last_transition_time = time(-5);
    }
    let held = [told(gateway("web", "edge"), &conditions)];
    let made = generation_of(&held, &[], "Same", true, &[]);
    assert_eq!(refused_one(&made)[0].message, BEYOND_SCOPE);
    assert!(made.released.is_empty());
    // Kept as false since it first was.
    assert_eq!(
        refused_one(&made)[0].last_transition_time,
        conditions[0].last_transition_time
    );
}

#[test]
fn a_gateway_of_a_control_plane_not_accepted_or_of_another_class_is_not_refused() {
    let gateways = [gateway("web", "edge")];
    assert!(
        generation_of(&gateways, &[], "Same", false, &[])
            .refused
            .is_empty()
    );
    let other = [gateway("web", "other")];
    assert!(
        generation_of(&other, &[], "Same", true, &[])
            .refused
            .is_empty()
    );
}

/// `data_plane` as the API server stores it: with a UID, and, as its spec says, of its
/// namespace.
fn stored(data_plane: &DataPlane) -> DataPlane {
    let mut stored = data_plane.clone();
    stored.metadata.uid = Some("dp-uid".to_owned());
    stored
}

#[test]
fn a_generated_data_plane_is_told_apart_by_its_owner_name_and_control_plane() {
    let gateways = [gateway("web", "edge")];
    let made = generation_of(&gateways, &[], "All", true, &["edge"]);
    let generated = stored(&made.data_planes[0].1);
    assert!(is_generated(&generated, &gateways));

    let mut renamed = generated.clone();
    renamed.metadata.name = Some("web".to_owned());
    assert!(!is_generated(&renamed, &gateways), "of another name");

    let mut other_owner = generated.clone();
    other_owner.metadata.owner_references.as_mut().unwrap()[0].uid = "another".to_owned();
    assert!(
        !is_generated(&other_owner, &gateways),
        "owned by no Gateway there"
    );

    let mut unlabelled = generated.clone();
    unlabelled.metadata.labels = None;
    assert!(
        !is_generated(&unlabelled, &gateways),
        "not made by the operator"
    );

    let mut other_control_plane = generated.clone();
    other_control_plane.spec.control_plane_ref.name = "payments".to_owned();
    assert!(
        !is_generated(&other_control_plane, &gateways),
        "of another ControlPlane than the class's"
    );

    let mut no_gateway = generated;
    no_gateway.spec.gateway_ref = None;
    assert!(!is_generated(&no_gateway, &gateways), "naming no Gateway");
}

#[test]
fn a_generated_data_plane_whose_gateway_moved_to_another_class_is_stale() {
    let gateways = [gateway("web", "edge")];
    let made = generation_of(&gateways, &[], "All", true, &["edge"]);
    let generated = vec![stored(&made.data_planes[0].1)];
    // Its Gateway as it is: not stale.
    assert!(
        generation_of(&gateways, &generated, "All", true, &["edge"])
            .stale
            .is_empty()
    );
    let moved = [gateway("web", "other")];
    let now = generation_of(&moved, &generated, "All", true, &["edge"]);
    assert_eq!(now.stale.len(), 1);
    // Its Gateway gone: its owner reference takes it, not the operator.
    assert!(
        generation_of(&[], &generated, "All", true, &["edge"])
            .stale
            .is_empty()
    );
}

/// What the API server says of a DataPlane refused, as the operator reads it.
const QUOTA: &str = "the API server answered 403: dataplanes.gateway.edgerush.dev \"web-edge\" is \
                     forbidden: exceeded quota: dataplanes, requested: count/dataplanes.gateway.\
                     edgerush.dev=1, used: count/dataplanes.gateway.edgerush.dev=1, limited: \
                     count/dataplanes.gateway.edgerush.dev=1";

#[test]
fn a_gateway_whose_data_plane_cannot_be_created_is_not_programmed_for_want_of_resources() {
    let web = gateway("web", "edge");
    let conditions =
        conditions_after(&web, &Applied::NotCreated(QUOTA.to_owned()), &time(1)).unwrap();
    // Its Accepted left as it is: no control plane has judged its listeners.
    assert_eq!(
        said(&conditions),
        [("Programmed", "False", NO_RESOURCES, Some(3))]
    );
    let message = &conditions[0].message;
    assert!(message.starts_with(NOT_CREATED), "{message}");
    assert!(message.contains("DataPlane shop/web-edge"), "{message}");
    assert!(message.contains(QUOTA), "{message}");
    assert_eq!(conditions[0].last_transition_time, time(1));
    // Its status saying so, nothing is written again.
    let held = told(gateway("web", "edge"), &conditions);
    assert_eq!(
        conditions_after(&held, &Applied::NotCreated(QUOTA.to_owned()), &time(2)),
        None
    );
    // Refused for another reason: written again, false since it first was.
    let again =
        conditions_after(&held, &Applied::NotCreated("denied".to_owned()), &time(2)).unwrap();
    assert!(again[0].message.contains("denied"));
    assert_eq!(again[0].last_transition_time, time(1));
}

#[test]
fn a_gateway_whose_data_plane_cannot_be_updated_is_told_so_beside_its_controllers_conditions() {
    let web = gateway("web", "edge");
    let conditions = conditions_after(
        &web,
        &Applied::NotUpdated("denied by a policy".to_owned()),
        &time(1),
    )
    .unwrap();
    // Its Programmed left to its controller, which serves it as last applied.
    assert_eq!(
        said(&conditions),
        [(NOT_APPLIED, "True", APPLY_REFUSED, Some(3))]
    );
    let message = &conditions[0].message;
    assert!(message.contains("DataPlane shop/web-edge"), "{message}");
    assert!(message.contains("denied by a policy"), "{message}");
    assert!(message.contains("as last applied"), "{message}");
    // Held beside its controller's, nothing is written again.
    let controllers: Condition = serde_json::from_value(serde_json::json!({
        "type": "Programmed", "status": "True", "reason": "Programmed", "message": "Served.",
        "observedGeneration": 3, "lastTransitionTime": time(0),
    }))
    .unwrap();
    let both = [controllers.clone(), conditions[0].clone()];
    let held = told(gateway("web", "edge"), &both);
    assert_eq!(
        conditions_after(
            &held,
            &Applied::NotUpdated("denied by a policy".to_owned()),
            &time(2)
        ),
        None
    );
    // Applied at last: the operator's taken back, which leaves its controller's.
    assert_eq!(
        conditions_after(&held, &Applied::Done, &time(3)),
        Some(Vec::new())
    );
    // Its controller's alone: nothing to take back.
    let served = told(gateway("web", "edge"), &[controllers]);
    assert_eq!(conditions_after(&served, &Applied::Done, &time(3)), None);
}

#[test]
fn a_data_plane_created_at_last_has_the_operators_condition_taken_back() {
    let web = gateway("web", "edge");
    let conditions =
        conditions_after(&web, &Applied::NotCreated(QUOTA.to_owned()), &time(1)).unwrap();
    let held = told(gateway("web", "edge"), &conditions);
    assert_eq!(
        conditions_after(&held, &Applied::Done, &time(2)),
        Some(Vec::new())
    );
    // A Programmed of that reason not the operator's is its controller's to change.
    let mut theirs = conditions[0].clone();
    theirs.message = "Envoy replicas unavailable".to_owned();
    let theirs = told(gateway("web", "edge"), &[theirs]);
    assert_eq!(conditions_after(&theirs, &Applied::Done, &time(2)), None);
    // Nothing held: nothing written.
    assert_eq!(conditions_after(&web, &Applied::Done, &time(2)), None);
}

#[test]
fn a_condition_of_the_operators_for_another_cause_is_written_over() {
    // Not created, then there and not updated: the one wanted alone, so that its apply
    // takes the other away.
    let web = gateway("web", "edge");
    let not_created =
        conditions_after(&web, &Applied::NotCreated(QUOTA.to_owned()), &time(1)).unwrap();
    let held = told(gateway("web", "edge"), &not_created);
    let now = conditions_after(&held, &Applied::NotUpdated("denied".to_owned()), &time(2)).unwrap();
    assert_eq!(said(&now), [(NOT_APPLIED, "True", APPLY_REFUSED, Some(3))]);
    // Refused, then allowed and not created.
    let no_entry = [gateway("web", "edge")];
    let refusal = generation_of(&no_entry, &[], "All", true, &[]).refused[0]
        .1
        .clone();
    let held = told(gateway("web", "edge"), &refusal);
    let now = conditions_after(&held, &Applied::NotCreated(QUOTA.to_owned()), &time(2)).unwrap();
    assert_eq!(said(&now), [("Programmed", "False", NO_RESOURCES, Some(3))]);
    // Not updated, held, then refused: the refusal alone.
    let not_updated =
        conditions_after(&web, &Applied::NotUpdated("denied".to_owned()), &time(1)).unwrap();
    let held = [told(gateway("web", "edge"), &not_updated)];
    let made = generation_of(&held, &[], "Same", true, &["edge"]);
    assert_eq!(
        said(refused_one(&made)),
        [
            ("Accepted", "False", INVALID, Some(3)),
            ("Programmed", "False", INVALID, Some(3)),
        ]
    );
}

#[test]
fn a_data_plane_kept_without_its_entry_has_the_operators_condition_taken_back() {
    let gateways = [gateway("web", "edge")];
    let made = generation_of(&gateways, &[], "All", true, &["edge"]);
    let generated = vec![stored(&made.data_planes[0].1)];
    let not_updated = conditions_after(
        &gateways[0],
        &Applied::NotUpdated("denied".to_owned()),
        &time(1),
    )
    .unwrap();
    let held = [told(gateway("web", "edge"), &not_updated)];
    // No longer applied: its status its controller's.
    let now = generation_of(&held, &generated, "All", true, &[]);
    assert!(names(&now).is_empty());
    assert!(now.refused.is_empty());
    assert_eq!(now.released.len(), 1);
}

#[test]
fn a_message_is_cut_to_what_a_condition_holds() {
    // Three bytes a character, so that the bound falls within one.
    let long = "€".repeat(20_000);
    let web = gateway("web", "edge");
    for applied in [Applied::NotCreated(long.clone()), Applied::NotUpdated(long)] {
        let conditions = conditions_after(&web, &applied, &time(1)).unwrap();
        let message = &conditions[0].message;
        assert!(message.len() <= MOST_MESSAGE, "{}", message.len());
        assert!(message.len() > MOST_MESSAGE - 4, "{}", message.len());
    }
    let not_created =
        conditions_after(&web, &Applied::NotCreated("€".repeat(20_000)), &time(1)).unwrap();
    assert!(not_created[0].message.starts_with(NOT_CREATED));
}

#[test]
fn a_gateway_whose_data_planes_name_another_holds_is_not_programmed_for_want_of_resources() {
    let web = gateway("web", "edge");
    let by_hand = conditions_after(&web, &Applied::Taken(None), &time(1)).unwrap();
    // As one that cannot be created: its Accepted left as it is.
    assert_eq!(
        said(&by_hand),
        [("Programmed", "False", NO_RESOURCES, Some(3))]
    );
    let message = &by_hand[0].message;
    assert!(message.starts_with(NOT_CREATED), "{message}");
    assert!(message.contains("DataPlane shop/web-edge"), "{message}");
    assert!(message.contains("written by hand"), "{message}");
    assert!(message.contains("another name"), "{message}");
    let generated =
        conditions_after(&web, &Applied::Taken(Some("a-b".to_owned())), &time(1)).unwrap();
    let message = &generated[0].message;
    assert!(
        message.contains("generated for Gateway shop/a-b"),
        "{message}"
    );
    // Its status saying so, nothing is written again; its own made at last, taken back.
    let held = told(gateway("web", "edge"), &by_hand);
    assert_eq!(
        conditions_after(&held, &Applied::Taken(None), &time(2)),
        None
    );
    assert_eq!(
        conditions_after(&held, &Applied::Done, &time(2)),
        Some(Vec::new())
    );
    // Held by another Gateway's now: written again, false since it first was.
    let again = conditions_after(&held, &Applied::Taken(Some("a-b".to_owned())), &time(2)).unwrap();
    assert!(again[0].message.contains("Gateway shop/a-b"));
    assert_eq!(again[0].last_transition_time, time(1));
    // Told it could not be updated, then its name another's: the one wanted alone.
    let not_updated =
        conditions_after(&web, &Applied::NotUpdated("denied".to_owned()), &time(1)).unwrap();
    let held = told(gateway("web", "edge"), &not_updated);
    let now = conditions_after(&held, &Applied::Taken(None), &time(2)).unwrap();
    assert_eq!(said(&now), [("Programmed", "False", NO_RESOURCES, Some(3))]);
}

#[test]
fn the_data_plane_of_a_gateways_name_is_its_own_another_s_or_on_its_way_out() {
    let gateways = [gateway("web", "edge"), gateway("a-b", "edge")];
    let made = generation_of(&gateways, &[], "All", true, &["edge"]);
    let own = stored(&made.data_planes[0].1);
    let web = &gateways[0];
    assert_eq!(holder(&own, web, &gateways), Holder::Own);
    let mut unrelated = own.clone();
    unrelated.metadata.owner_references.as_mut().unwrap()[0].controller = Some(false);
    assert_ne!(holder(&unrelated, web, &gateways), Holder::Own);

    let mut own_going = own.clone();
    own_going.metadata.deletion_timestamp = Some(time(1));
    assert_eq!(holder(&own_going, web, &gateways), Holder::Leaving);

    // Written by hand: no owner, naming no Gateway.
    let mut by_hand = own.clone();
    by_hand.metadata.owner_references = None;
    by_hand.metadata.labels = None;
    by_hand.spec.gateway_ref = None;
    assert_eq!(holder(&by_hand, web, &gateways), Holder::Other(None));
    let mut by_hand_going = by_hand.clone();
    by_hand_going.metadata.deletion_timestamp = Some(time(1));
    assert_eq!(holder(&by_hand_going, web, &gateways), Holder::Leaving);

    // Generated for another Gateway there, whose name and class make the same.
    let mut another_s = stored(&made.data_planes[1].1);
    another_s.metadata.name = own.metadata.name.clone();
    assert_eq!(
        holder(&another_s, web, &gateways),
        Holder::Other(Some("a-b".to_owned()))
    );

    // Generated for an earlier Gateway of this name, deleted: the garbage collector's.
    let mut earlier = own.clone();
    earlier.metadata.owner_references.as_mut().unwrap()[0].uid = "earlier".to_owned();
    assert_eq!(holder(&earlier, web, &gateways), Holder::Leaving);
    // So is one of another Gateway gone, of whatever name.
    assert_eq!(holder(&another_s, web, &gateways[..1]), Holder::Leaving);

    // Owned by something besides, which the garbage collector does not take it for.
    let mut held_besides = earlier;
    held_besides
        .metadata
        .owner_references
        .as_mut()
        .unwrap()
        .push(
            serde_json::from_value(serde_json::json!({
                "apiVersion": "v1", "kind": "ConfigMap", "name": "keep", "uid": "cm-uid",
            }))
            .unwrap(),
        );
    assert_eq!(
        holder(&held_besides, web, &gateways),
        Holder::Other(Some("web".to_owned()))
    );
}
