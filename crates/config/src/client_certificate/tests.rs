use super::*;
use proptest::prelude::*;

fn compiled(names: &[CertificateName]) -> CompiledClientCertificate {
    let mut faults = Vec::new();
    let compiled = compile_names(Some(names), &mut faults);
    assert!(faults.is_empty(), "{faults:?}");
    compiled
}

fn host(name: &str) -> CertificateName {
    CertificateName::Hostname(name.to_owned())
}

fn uri(name: &str) -> CertificateName {
    CertificateName::Uri(name.to_owned())
}

fn prefix(name: &str) -> CertificateName {
    CertificateName::UriPrefix(name.to_owned())
}

fn dns(name: &str) -> ClientName {
    ClientName::Dns(name.into())
}

fn uri_name(name: &str) -> ClientName {
    ClientName::Uri(name.into())
}

/// A hostname is matched with case ignored, a leftmost `*.` taking one label or more and
/// never the rest itself; a URI byte for byte; a prefix with whole segments after it. A
/// DNS entry never takes a URI client, nor a URI entry a DNS one.
#[test]
fn names_are_matched_as_listed() {
    let cases = [
        (
            host("billing.acme.example"),
            dns("billing.acme.example"),
            true,
        ),
        (
            host("billing.acme.example"),
            dns("Billing.ACME.example"),
            true,
        ),
        (host("billing.acme.example"), dns("api.acme.example"), false),
        (host("*.acme.example"), dns("billing.acme.example"), true),
        (host("*.acme.example"), dns("a.b.acme.example"), true),
        (host("*.acme.example"), dns("A.ACME.EXAMPLE"), true),
        (host("*.acme.example"), dns("acme.example"), false),
        (host("*.acme.example"), dns(".acme.example"), false),
        (host("*.acme.example"), dns("a..acme.example"), false),
        (host("*.acme.example"), dns("xacme.example"), false),
        // The certificate's own `*` is text, taken by a wildcard and never by an exact name.
        (host("*.acme.example"), dns("*.acme.example"), true),
        (host("billing.acme.example"), dns("*.acme.example"), false),
        (
            host("billing.acme.example"),
            uri_name("billing.acme.example"),
            false,
        ),
        (
            uri("spiffe://partners.example/acme/billing"),
            uri_name("spiffe://partners.example/acme/billing"),
            true,
        ),
        (
            uri("spiffe://partners.example/acme/billing"),
            uri_name("spiffe://partners.example/acme/Billing"),
            false,
        ),
        (
            uri("spiffe://partners.example/acme/billing"),
            dns("spiffe://partners.example/acme/billing"),
            false,
        ),
        (
            prefix("spiffe://partners.example/acme/"),
            uri_name("spiffe://partners.example/acme/billing"),
            true,
        ),
        (
            prefix("spiffe://partners.example/acme/"),
            uri_name("spiffe://partners.example/acme/billing/eu"),
            true,
        ),
        (
            prefix("spiffe://partners.example/acme/"),
            uri_name("spiffe://partners.example/acme/"),
            false,
        ),
        (
            prefix("spiffe://partners.example/acme/"),
            uri_name("spiffe://partners.example/acme-evil/x"),
            false,
        ),
        (
            prefix("spiffe://partners.example/acme/"),
            uri_name("spiffe://partners.example/acme/../other/x"),
            false,
        ),
        (
            prefix("spiffe://partners.example/acme/"),
            uri_name("spiffe://partners.example/acme/./x"),
            false,
        ),
        (
            prefix("spiffe://partners.example/acme/"),
            uri_name("spiffe://partners.example/acme/%2e%2e/other"),
            false,
        ),
        (
            prefix("spiffe://partners.example/acme/"),
            uri_name("spiffe://partners.example/acme//x"),
            false,
        ),
        (
            prefix("spiffe://partners.example/acme/"),
            uri_name("spiffe://partners.example/acme/x/"),
            false,
        ),
        (
            prefix("spiffe://partners.example/acme/"),
            uri_name("spiffe://partners.example/acme/x?y"),
            false,
        ),
        (
            prefix("spiffe://partners.example/acme/"),
            uri_name("spiffe://partners.example/acme/x#y"),
            false,
        ),
        // What never matches a prefix may still be listed exactly.
        (
            uri("spiffe://partners.example/acme/../other/x"),
            uri_name("spiffe://partners.example/acme/../other/x"),
            true,
        ),
        (
            prefix("spiffe://partners.example/"),
            uri_name("spiffe://partners.example/acme/billing"),
            true,
        ),
    ];
    for (entry, name, takes) in cases {
        assert_eq!(
            compiled(std::slice::from_ref(&entry)).takes(Some(&name)),
            takes,
            "{entry:?} {name:?}"
        );
    }
}

/// With no names listed, any certificate its port verified passes, one of no name too;
/// with names, a certificate of no name never does.
#[test]
fn no_names_take_any_verified_certificate_and_a_list_takes_only_its_own() {
    let mut faults = Vec::new();
    let any = compile_names(None, &mut faults);
    assert!(faults.is_empty());
    assert!(any.takes_any());
    assert!(any.takes(None));
    assert!(any.takes(Some(&dns("anyone.example"))));
    let listed = compiled(&[host("billing.acme.example")]);
    assert!(!listed.takes_any());
    assert!(!listed.takes(None));
    assert_eq!(listed.len(), 1);
}

/// Each name is refused for what Gateway API and the design rule out, with why.
#[test]
fn a_name_that_cannot_be_listed_is_refused_with_why() {
    let refused = [
        host("Billing.acme.example"),
        host("*.acme..example"),
        host("acme.*.example"),
        host("*"),
        host("10.0.0.1"),
        host(&format!("{}.example", "a".repeat(250))),
        uri("urn:acme:billing"),
        uri("spiffe:///acme"),
        uri("spiffe://partners.example/a b"),
        uri("not a uri"),
        uri(&format!("spiffe://p/{}", "a".repeat(2048))),
        prefix("spiffe://partners.example/acme"),
        prefix("spiffe://partners.example//"),
        prefix("spiffe://partners.example//acme/"),
        prefix("spiffe://partners.example/acme//"),
        prefix("spiffe://partners.example/./"),
        prefix("spiffe://partners.example/../"),
        prefix("spiffe://partners.example/%61/"),
        prefix("spiffe://partners.example/a?/"),
        prefix("spiffe://partners.example/a#/"),
        prefix("spiffe:///"),
        prefix("urn:a/"),
    ];
    for name in refused {
        assert!(certificate_name_fault(&name).is_some(), "{name:?}");
    }
    let taken = [
        host("billing.acme.example"),
        host("*.acme.example"),
        host("*.example"),
        host("localhost"),
        uri("spiffe://partners.example/acme/billing"),
        uri("https://partners.example:8443/acme?x#y"),
        prefix("spiffe://partners.example/"),
        prefix("spiffe://partners.example/acme/billing/"),
    ];
    for name in taken {
        assert_eq!(certificate_name_fault(&name), None, "{name:?}");
    }
}

/// An empty list and one too long are refused; each name that cannot be listed is said
/// with its text, the rest still checked.
#[test]
fn a_list_of_none_or_too_many_is_refused() {
    let mut faults = Vec::new();
    compile_names(Some(&[]), &mut faults);
    assert_eq!(faults, [NameFault::Empty]);
    let many: Vec<_> = (0..=MOST_CERTIFICATE_NAMES)
        .map(|at| host(&format!("c{at}.example")))
        .collect();
    let mut faults = Vec::new();
    compile_names(Some(&many), &mut faults);
    assert_eq!(faults, [NameFault::TooMany(MOST_CERTIFICATE_NAMES + 1)]);
    let mut faults = Vec::new();
    let compiled = compile_names(Some(&[host("UP.example"), host("ok.example")]), &mut faults);
    assert!(
        matches!(&faults[..], [NameFault::Name { name, .. }] if name == "UP.example"),
        "{faults:?}"
    );
    assert!(compiled.takes(Some(&dns("ok.example"))));
}

/// A client's name is 1 to 2,048 bytes of visible ASCII.
#[test]
fn a_readable_name_is_visible_ascii_of_a_length_a_name_can_be() {
    assert!(ClientName::is_readable(b"spiffe://a/b"));
    assert!(ClientName::is_readable(&[b'a'; LONGEST_CLIENT_NAME]));
    assert!(!ClientName::is_readable(&[b'a'; LONGEST_CLIENT_NAME + 1]));
    assert!(!ClientName::is_readable(b""));
    for bad in [&b"a b"[..], b"a\0b", b"a\x7fb", b"caf\xc3\xa9", b"a\x80"] {
        assert!(!ClientName::is_readable(bad), "{bad:?}");
    }
}

fn label() -> impl Strategy<Value = String> {
    "[a-z0-9]{1,6}"
}

proptest! {
    /// A wildcard takes exactly the names of one label or more, none empty, before its rest,
    /// whatever their case, as a reference written with labels says.
    #[test]
    fn a_wildcard_takes_what_a_reference_says(
        rest in prop::collection::vec(label(), 1..4),
        name in prop::collection::vec("[a-zA-Z0-9]{0,3}", 1..6),
    ) {
        let rest = rest.join(".");
        let name = name.join(".");
        let reference = {
            let lower = name.to_ascii_lowercase();
            lower
                .strip_suffix(&rest)
                .and_then(|before| before.strip_suffix('.'))
                .is_some_and(|before| !before.is_empty() && before.split('.').all(|l| !l.is_empty()))
        };
        let taken = compiled(&[host(&format!("*.{rest}"))]).takes(Some(&dns(&name)));
        prop_assert_eq!(taken, reference, "{} under *.{}", name, rest);
    }

    /// Whatever follows a prefix, it is taken only as whole segments, none `.` or `..`, of
    /// no `%`, `?` or `#`.
    #[test]
    fn a_prefix_takes_only_whole_segments(rest in "[a-z./%?#]{0,12}") {
        let name = format!("spiffe://td/acme/{rest}");
        let taken = compiled(&[prefix("spiffe://td/acme/")]).takes(Some(&uri_name(&name)));
        let whole = !rest.is_empty()
            && !rest.contains(['%', '?', '#'])
            && rest.split('/').all(|segment| !matches!(segment, "" | "." | ".."));
        prop_assert_eq!(taken, whole, "{}", name);
    }
}
