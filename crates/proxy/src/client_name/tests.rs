use super::*;
use edgerush_certificates::testing::certificate;
use proptest::prelude::*;

/// DER's length for `length` bytes of content.
fn length(length: usize) -> Vec<u8> {
    if length < 0x80 {
        return vec![u8::try_from(length).unwrap()];
    }
    let bytes: Vec<u8> = length
        .to_be_bytes()
        .into_iter()
        .skip_while(|byte| *byte == 0)
        .collect();
    let mut written = vec![0x80 | u8::try_from(bytes.len()).unwrap()];
    written.extend(bytes);
    written
}

/// The element of `tag` holding `content`.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut written = vec![tag];
    written.extend(length(content.len()));
    written.extend(content);
    written
}

fn joined(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

/// A GeneralName of `tag` (`0x86` a URI, `0x82` a DNS name, `0x81` an email, `0x88` a
/// registered ID, `0xa0` an otherName) holding `content`.
fn name(tag: u8, content: &[u8]) -> Vec<u8> {
    der(tag, content)
}

/// An extension of `oid`'s content, critical or not, holding `value`.
fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut fields = der(OID, oid);
    if critical {
        fields.extend(der(0x01, &[0xff]));
    }
    fields.extend(der(OCTET_STRING, value));
    der(SEQUENCE, &fields)
}

/// The subject alternative names extension of `names`.
fn san(names: &[Vec<u8>]) -> Vec<u8> {
    extension(SUBJECT_ALT_NAME, false, &der(SEQUENCE, &joined(names)))
}

/// A certificate's DER, as far as what is walked: a TBSCertificate of every field before
/// the extensions, its extensions `extensions`, a signature that is never checked.
fn certificate_of(extensions: &[Vec<u8>]) -> Vec<u8> {
    let algorithm = der(
        SEQUENCE,
        &der(OID, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
    );
    let name = der(SEQUENCE, &[]);
    let tbs = joined(&[
        der(0xa0, &der(0x02, &[2])),
        der(0x02, &[1]),
        algorithm.clone(),
        name.clone(),
        der(
            SEQUENCE,
            &joined(&[der(0x17, b"260101000000Z"), der(0x17, b"270101000000Z")]),
        ),
        name,
        der(
            SEQUENCE,
            &joined(&[algorithm.clone(), der(0x03, &[0, 4, 1, 2])]),
        ),
        der(EXTENSIONS, &der(SEQUENCE, &joined(extensions))),
    ]);
    der(
        SEQUENCE,
        &joined(&[der(SEQUENCE, &tbs), algorithm, der(0x03, &[0, 1])]),
    )
}

fn uri(text: &str) -> Vec<u8> {
    name(URI, text.as_bytes())
}

fn dns(text: &str) -> Vec<u8> {
    name(DNS_NAME, text.as_bytes())
}

/// The first URI SAN is the name, else the first DNS SAN; an unreadable first one of its
/// kind leaves no name, the next never looked at; SANs of other kinds are passed over.
#[test]
fn the_first_uri_else_the_first_dns_name_is_the_client() {
    let email = name(0x81, b"ops@acme.example");
    let rid = name(0x88, &[0x2a, 0x03]);
    let other = name(
        0xa0,
        &joined(&[der(OID, &[0x2b, 0x06, 0x01]), der(0xa0, &der(0x0c, b"x"))]),
    );
    let cases: [(Vec<Vec<u8>>, Option<ClientName>); 9] = [
        (
            vec![dns("a.example"), uri("spiffe://td/a"), uri("spiffe://td/b")],
            Some(ClientName::Uri("spiffe://td/a".into())),
        ),
        (
            vec![
                email.clone(),
                rid.clone(),
                dns("a.example"),
                dns("b.example"),
            ],
            Some(ClientName::Dns("a.example".into())),
        ),
        (
            vec![other.clone(), dns("a.example")],
            Some(ClientName::Dns("a.example".into())),
        ),
        // A URI of bytes that are not UTF-8, or not visible ASCII: no name, the next URI and
        // every DNS name not looked at.
        (
            vec![name(URI, b"spiffe://td/\x80"), uri("spiffe://td/b")],
            None,
        ),
        (vec![name(URI, b"spiffe://td/a b"), dns("a.example")], None),
        (vec![name(URI, b""), dns("a.example")], None),
        (
            vec![name(DNS_NAME, b"a.example\0.evil"), dns("b.example")],
            None,
        ),
        (vec![email, rid, other], None),
        (vec![name(URI, &[b'a'; LONGEST + 1])], None),
    ];
    for (names, expected) in cases {
        assert_eq!(of(&certificate_of(&[san(&names)])), expected, "{names:?}");
    }
    let longest = "a".repeat(LONGEST);
    assert_eq!(
        of(&certificate_of(&[san(&[uri(&longest)])])),
        Some(ClientName::Uri(longest.into()))
    );
}

const LONGEST: usize = edgerush_config::LONGEST_CLIENT_NAME;

/// A certificate of no SAN extension, of two, or whose names cannot be walked has no name;
/// other extensions around the one, a critical one, are passed over.
#[test]
fn a_certificate_of_none_or_two_san_extensions_has_no_name() {
    let key_usage = extension(&[0x55, 0x1d, 0x0f], true, &der(0x03, &[0x07, 0x80]));
    assert_eq!(of(&certificate_of(std::slice::from_ref(&key_usage))), None);
    assert_eq!(
        of(&certificate_of(&[
            key_usage.clone(),
            extension(
                SUBJECT_ALT_NAME,
                true,
                &der(SEQUENCE, &uri("spiffe://td/a"))
            ),
            key_usage.clone(),
        ])),
        Some(ClientName::Uri("spiffe://td/a".into()))
    );
    assert_eq!(
        of(&certificate_of(&[
            san(&[uri("spiffe://td/a")]),
            san(&[uri("spiffe://td/b")]),
        ])),
        None
    );
    // The names' list cut short: what was read before is not taken.
    let mut cut = der(SEQUENCE, &joined(&[uri("spiffe://td/a"), dns("a.example")]));
    cut.truncate(cut.len() - 3);
    assert_eq!(
        of(&certificate_of(&[extension(SUBJECT_ALT_NAME, false, &cut)])),
        None
    );
    assert_eq!(of(&[]), None);
    assert_eq!(of(&[0x30, 0x80]), None);
}

/// Of certificates BoringSSL makes, the name is the one its own reading of the names says,
/// wherever they are readable: the first URI, else the first DNS name.
#[test]
fn the_name_is_what_boringssl_reads_of_its_own_certificates() {
    for names in [
        &["spiffe://td/a"][..],
        &["a.example", "spiffe://td/a", "spiffe://td/b"],
        &["a.example", "b.example"],
        &["10.0.0.1", "a.example"],
        &["10.0.0.1"],
    ] {
        let made = certificate(names);
        let x509 = boring::x509::X509::from_pem(made.chain.as_bytes()).unwrap();
        let alternatives = x509.subject_alt_names().unwrap();
        let reference = alternatives
            .iter()
            .find_map(|name| name.uri())
            .map(|uri| ClientName::Uri(uri.into()))
            .or_else(|| {
                alternatives
                    .iter()
                    .find_map(|name| name.dnsname())
                    .map(|dns| ClientName::Dns(dns.into()))
            });
        assert_eq!(of(&x509.to_der().unwrap()), reference, "{names:?}");
    }
}

fn general_name() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        "[a-z]{1,8}(\\.[a-z]{1,8}){0,2}".prop_map(|text| dns(&text)),
        "spiffe://[a-z]{1,6}(/[a-z]{1,6}){0,2}".prop_map(|text| uri(&text)),
        "[a-z]{1,6}@[a-z]{1,6}".prop_map(|text| name(0x81, text.as_bytes())),
        prop::collection::vec(any::<u8>(), 0..6).prop_map(|bytes| name(URI, &bytes)),
        prop::collection::vec(any::<u8>(), 0..6).prop_map(|bytes| name(DNS_NAME, &bytes)),
        prop::collection::vec(any::<u8>(), 4..=4).prop_map(|bytes| name(0x87, &bytes)),
    ]
}

proptest! {
    /// Whatever the SANs, the name is the first URI's if there is one, readable, and else
    /// the first DNS name's, readable, as a reference over the raw entries says.
    #[test]
    fn the_name_is_what_a_reference_over_the_entries_says(
        names in prop::collection::vec(general_name(), 0..6),
    ) {
        let entries: Vec<(u8, Vec<u8>)> = names
            .iter()
            .map(|written| {
                let (element, _) = element(written).unwrap();
                (element.tag, element.content.to_vec())
            })
            .collect();
        let readable = |bytes: &[u8]| {
            (1..=LONGEST).contains(&bytes.len()) && bytes.iter().all(u8::is_ascii_graphic)
        };
        let text = |bytes: &[u8]| -> Box<str> { std::str::from_utf8(bytes).unwrap().into() };
        let reference = match entries.iter().find(|(tag, _)| *tag == URI) {
            Some((_, bytes)) => readable(bytes).then(|| ClientName::Uri(text(bytes))),
            None => entries
                .iter()
                .find(|(tag, _)| *tag == DNS_NAME)
                .and_then(|(_, bytes)| readable(bytes).then(|| ClientName::Dns(text(bytes)))),
        };
        prop_assert_eq!(of(&certificate_of(&[san(&names)])), reference);
    }

    /// Any bytes at all: read without failing, and a name read is readable.
    #[test]
    fn any_bytes_are_read_without_failing(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
        if let Some(name) = of(&bytes) {
            prop_assert!(ClientName::is_readable(name.as_str().as_bytes()));
        }
    }
}
