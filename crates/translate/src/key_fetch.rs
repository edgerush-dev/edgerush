//! Where an AuthPolicy's issuer's key set may be fetched from
//! ([05 §4](../../../docs/05-operator.md), [04 §4](../../../docs/04-control-plane.md)): the
//! platform's PlatformDefaults may list the hosts, and allow plain http, which an issuer
//! must ask for too. Judged of the URL as written, before anything is dialled: a URL not
//! permitted is never fetched, and its issuer cannot be served. What the host resolves to
//! is the fetch's own rules' to judge, whatever the list says.

use edgerush_planes::platform_defaults::PlatformDefaultsKeyFetch;

/// What the platform allows of the key sets fetched.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyFetch {
    /// The hosts a key set may be fetched from, each an exact name or one whose leftmost
    /// label is `*`, lower case; none for any host.
    hosts: Vec<String>,
    /// Whether plain http is allowed, where an issuer asks for it too.
    plain_http: bool,
}

impl KeyFetch {
    /// What `spec`, a PlatformDefaults' `keyFetch`, allows: none, as with no
    /// PlatformDefaults, any host over https alone.
    #[must_use]
    pub fn of(spec: Option<&PlatformDefaultsKeyFetch>) -> Self {
        Self {
            hosts: spec
                .and_then(|spec| spec.hosts.as_ref())
                .map(|hosts| hosts.iter().map(|host| host.to_ascii_lowercase()).collect())
                .unwrap_or_default(),
            plain_http: spec.and_then(|spec| spec.plain_http.as_deref()) == Some("Allow"),
        }
    }

    /// Whether the key set at `uri` may be fetched, its issuer allowing plain http where
    /// `plain_http`; or why not.
    ///
    /// # Errors
    ///
    /// Why not, where it may not: plain http that the platform or the issuer does not
    /// allow, a host off the platform's list, or a URL that names no host.
    pub fn permits(&self, uri: &str, plain_http: bool) -> Result<(), String> {
        let (http, host) = scheme_and_host(uri).ok_or("it names no host")?;
        if http && !self.plain_http {
            return Err("plain http is not allowed by the platform".to_owned());
        }
        if http && !plain_http {
            return Err("plain http is not allowed by its issuer".to_owned());
        }
        if !self.hosts.is_empty() && !self.hosts.iter().any(|allowed| matches(allowed, &host)) {
            return Err(format!("{host} is not one of the hosts the platform lists"));
        }
        Ok(())
    }
}

/// Whether `uri` is plain http, and its host, lower case, without its port or brackets.
fn scheme_and_host(uri: &str) -> Option<(bool, String)> {
    let (http, rest) = if let Some(rest) = uri.strip_prefix("http://") {
        (true, rest)
    } else {
        (false, uri.strip_prefix("https://")?)
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // Its CRD has it name no user; one that did is not judged by what follows its `@`.
    if authority.contains('@') {
        return None;
    }
    let host = match authority.strip_prefix('[') {
        Some(bracketed) => bracketed.split(']').next().unwrap_or_default(),
        None => authority.split(':').next().unwrap_or_default(),
    };
    (!host.is_empty()).then(|| (http, host.trim_end_matches('.').to_ascii_lowercase()))
}

/// Whether `host` is the one `allowed` names, as Gateway API matches a hostname: exactly,
/// or, for `*.<suffix>`, any name of one or more labels before that suffix.
fn matches(allowed: &str, host: &str) -> bool {
    match allowed.strip_prefix("*.") {
        Some(suffix) => host
            .strip_suffix(suffix)
            .and_then(|before| before.strip_suffix('.'))
            .is_some_and(|labels| !labels.is_empty()),
        None => allowed == host,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn allowing(hosts: &[&str], plain_http: bool) -> KeyFetch {
        KeyFetch::of(Some(&PlatformDefaultsKeyFetch {
            hosts: Some(hosts.iter().map(|&host| host.to_owned()).collect()),
            plain_http: plain_http.then(|| "Allow".to_owned()),
        }))
    }

    /// With no PlatformDefaults, any host, over https alone.
    #[test]
    fn none_said_is_any_host_over_https() {
        let platform = KeyFetch::of(None);
        assert_eq!(platform.permits("https://idp.example/keys", false), Ok(()));
        assert_eq!(
            platform.permits("https://10.0.0.5:8443/keys", false),
            Ok(())
        );
        assert_eq!(
            platform.permits("http://idp.example/keys", true),
            Err("plain http is not allowed by the platform".to_owned())
        );
    }

    /// Plain http takes two yeses: the platform's and the issuer's.
    #[test]
    fn plain_http_takes_the_platform_and_the_issuer() {
        let platform = allowing(&[], true);
        assert_eq!(
            platform.permits("http://keycloak.auth.svc/certs", true),
            Ok(())
        );
        assert_eq!(
            platform.permits("http://keycloak.auth.svc/certs", false),
            Err("plain http is not allowed by its issuer".to_owned())
        );
        assert_eq!(
            platform.permits("https://keycloak.auth.svc/certs", false),
            Ok(())
        );
    }

    /// A host is one the list names exactly, case ignored, its port and a trailing dot
    /// aside; or one below a wildcard's suffix, by one label or more, never the suffix
    /// itself.
    #[test]
    fn a_host_is_matched_as_a_gateway_api_hostname() {
        let platform = allowing(&["idp.example.com", "*.okta.com", "10.0.0.5", "::1"], false);
        for allowed in [
            "https://idp.example.com/keys",
            "https://IDP.Example.com:8443/keys?v=1",
            "https://idp.example.com./keys",
            "https://dev-123.okta.com/oauth2/v1/keys",
            "https://a.b.okta.com/keys",
            "https://10.0.0.5/keys",
            "https://[::1]:8443/keys",
        ] {
            assert_eq!(platform.permits(allowed, false), Ok(()), "{allowed}");
        }
        for refused in [
            "https://okta.com/keys",
            "https://evilokta.com/keys",
            "https://idp.example.com.evil/keys",
            "https://other.example.com/keys",
            "https://10.0.0.6/keys",
        ] {
            let why = platform.permits(refused, false).unwrap_err();
            assert!(
                why.ends_with("is not one of the hosts the platform lists"),
                "{refused}: {why}"
            );
        }
    }

    /// A URL that names no host, or that names a user, is never fetched.
    #[test]
    fn a_url_of_no_host_or_a_user_is_never_fetched() {
        let platform = KeyFetch::of(None);
        for uri in [
            "https:///keys",
            "https://user@idp.example/keys",
            "ftp://idp.example/",
            "keys",
        ] {
            assert!(platform.permits(uri, true).is_err(), "{uri}");
        }
    }

    /// The match restated plainly: a wildcard's host is its suffix with labels before it.
    fn by_labels(allowed: &str, host: &str) -> bool {
        let (wild, suffix) = match allowed.strip_prefix("*.") {
            Some(suffix) => (true, suffix),
            None => (false, allowed),
        };
        let host_labels: Vec<&str> = host.split('.').collect();
        let suffix_labels: Vec<&str> = suffix.split('.').collect();
        if !wild {
            return host_labels == suffix_labels;
        }
        host_labels.len() > suffix_labels.len()
            && host_labels[host_labels.len() - suffix_labels.len()..] == suffix_labels[..]
            && host_labels[..host_labels.len() - suffix_labels.len()]
                .iter()
                .all(|label| !label.is_empty())
    }

    proptest! {
        /// The match agrees with the plain restatement, label by label.
        #[test]
        fn the_match_agrees_with_labels(
            wild in any::<bool>(),
            suffix in "[a-c]{1,2}(\\.[a-c]{1,2}){0,2}",
            host in "[a-c]{1,2}(\\.[a-c]{1,2}){0,4}",
        ) {
            let allowed = if wild { format!("*.{suffix}") } else { suffix };
            prop_assert_eq!(matches(&allowed, &host), by_labels(&allowed, &host));
        }
    }
}
