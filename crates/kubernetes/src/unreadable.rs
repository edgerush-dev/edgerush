//! Which object of an answer its type cannot read: named, so that whoever is to mend it can
//! find it, where the error of the answer as a whole says a line and a column of what no one
//! sees. Looked for only once the answer could not be read.

use crate::{ApiError, Kind};
use serde::Deserialize;
use serde_json::value::RawValue;

/// A list's page, its items unread.
#[derive(Deserialize)]
struct Page<'a> {
    #[serde(borrow, default)]
    items: Vec<&'a RawValue>,
}

/// A watch's event, its object unread.
#[derive(Deserialize)]
struct Event<'a> {
    #[serde(borrow)]
    object: &'a RawValue,
}

/// What names an object, whatever else is in it.
#[derive(Deserialize)]
struct Named {
    metadata: Name,
}

#[derive(Deserialize)]
struct Name {
    namespace: Option<String>,
    name: String,
}

/// Why `page`, a page of `K`'s objects, cannot be read: the first of them that cannot be, or
/// `error`, the page's as a whole, where that is not it.
pub(crate) fn page<K: Kind>(page: &[u8], error: &serde_json::Error) -> ApiError {
    serde_json::from_slice::<Page<'_>>(page)
        .ok()
        .and_then(|page| page.items.into_iter().find_map(object::<K>))
        .unwrap_or_else(|| ApiError::Unreadable(error.to_string()))
}

/// Why `event`, of a watch of `K`'s objects, cannot be read: its object, or `error`, the
/// event's as a whole, where that is not it.
pub(crate) fn event<K: Kind>(event: &[u8], error: &serde_json::Error) -> ApiError {
    serde_json::from_slice::<Event<'_>>(event)
        .ok()
        .and_then(|event| object::<K>(event.object))
        .unwrap_or_else(|| ApiError::Unreadable(error.to_string()))
}

/// Why `K` cannot read `object`, if it cannot and `object` says its name.
fn object<K: Kind>(object: &RawValue) -> Option<ApiError> {
    let error = serde_json::from_str::<K>(object.get()).err()?;
    let Name { namespace, name } = serde_json::from_str::<Named>(object.get()).ok()?.metadata;
    let named = match namespace {
        Some(namespace) => format!("{} {namespace}/{name}", K::KIND),
        None => format!("{} {name}", K::KIND),
    };
    Some(ApiError::UnreadableObject(named, error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::List;
    use k8s_openapi::api::core::v1::{Namespace, Service};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::WatchEvent;

    fn of_page<K: Kind + std::fmt::Debug>(text: &str) -> String {
        let error = serde_json::from_slice::<List<K>>(text.as_bytes()).unwrap_err();
        page::<K>(text.as_bytes(), &error).to_string()
    }

    fn of_event<K: Kind + std::fmt::Debug>(text: &str) -> String {
        let error = serde_json::from_slice::<WatchEvent<K>>(text.as_bytes()).unwrap_err();
        event::<K>(text.as_bytes(), &error).to_string()
    }

    #[test]
    fn the_first_object_that_cannot_be_read_is_named() {
        let said = of_page::<Service>(
            r#"{"kind":"ServiceList","apiVersion":"v1","metadata":{"resourceVersion":"5"},"items":[
                {"metadata":{"name":"a","namespace":"shop"}},
                {"metadata":{"name":"b","namespace":"shop"},"spec":{"ports":7}},
                {"metadata":{"name":"c","namespace":"shop"},"spec":7}]}"#,
        );
        assert!(
            said.starts_with("Service shop/b cannot be read, "),
            "{said}"
        );
    }

    #[test]
    fn an_object_of_the_clusters_is_named_without_a_namespace() {
        let said = of_event::<Namespace>(
            r#"{"type":"MODIFIED","object":{"kind":"Namespace","apiVersion":"v1","metadata":{"name":"shop"},"spec":7}}"#,
        );
        assert!(
            said.starts_with("Namespace shop cannot be read, "),
            "{said}"
        );
    }

    #[test]
    fn what_names_no_object_is_said_as_it_was() {
        let whole = "an answer that cannot be read: ";
        // No JSON at all; a page wrong but for its objects; an object of no name.
        for said in [
            of_page::<Service>("<html>"),
            of_page::<Service>(
                r#"{"kind":"ServiceList","apiVersion":"v1","metadata":7,"items":[{"metadata":{"name":"a"}}]}"#,
            ),
            of_page::<Service>(
                r#"{"kind":"ServiceList","apiVersion":"v1","metadata":{},"items":[{"spec":7}]}"#,
            ),
            of_event::<Service>(r#"{"type":"ADDED"}"#),
            of_event::<Service>("<html>"),
        ] {
            assert!(said.starts_with(whole), "{said}");
        }
    }
}
