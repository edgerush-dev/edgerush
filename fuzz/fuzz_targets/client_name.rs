//! Fuzzes reading the name a client's certificate gives it from its DER
//! ([03 §5](../../../docs/03-data-plane.md)): any bytes at all, as a certificate a
//! handshake verified.
//!
//! Whatever it is given, reading never fails, and a name read is 1 to 2,048 bytes of
//! visible ASCII. Where BoringSSL reads the bytes as a certificate too, and every SAN it
//! holds is one BoringSSL reads as text or an address, the name is BoringSSL's first URI
//! SAN, else its first DNS SAN, if that is readable.
//!
//! `cargo fuzz run client_name corpus/client_name seeds/client_name`.

#![no_main]

use boring::x509::X509;
use edgerush_config::ClientName;
use edgerush_proxy::client_name::of;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|der: &[u8]| {
    let name = of(der);
    if let Some(name) = &name {
        assert!(
            ClientName::is_readable(name.as_str().as_bytes()),
            "{name:?}"
        );
    }
    let Ok(certificate) = X509::from_der(der) else {
        return;
    };
    // Only where BoringSSL reads the whole certificate as these bytes: trailing bytes, and
    // SANs it cannot read as text, are left out of the comparison.
    if certificate.to_der().ok().as_deref() != Some(der) {
        return;
    }
    let Some(alternatives) = certificate.subject_alt_names() else {
        return;
    };
    let every_one_read = alternatives.iter().all(|alternative| {
        alternative.uri().is_some()
            || alternative.dnsname().is_some()
            || alternative.email().is_some()
            || alternative.ipaddress().is_some()
    });
    if !every_one_read {
        return;
    }
    let readable = |text: &str| ClientName::is_readable(text.as_bytes());
    let reference = match alternatives
        .iter()
        .find_map(|alternative| alternative.uri())
    {
        Some(uri) => readable(uri).then(|| ClientName::Uri(uri.into())),
        None => alternatives
            .iter()
            .find_map(|alternative| alternative.dnsname())
            .and_then(|dns| readable(dns).then(|| ClientName::Dns(dns.into()))),
    };
    assert_eq!(name, reference);
});
