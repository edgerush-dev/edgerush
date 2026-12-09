//! The name a client's certificate gives it ([03 §5](../../docs/03-data-plane.md)): its
//! first URI SAN, else its first DNS SAN, read from the certificate's DER.
//!
//! Read here rather than through BoringSSL's names: a SAN of bytes that are not UTF-8 is
//! one `boring` cannot tell from a SAN of another kind, so the first URI SAN could not be
//! told for certain, and a bad first entry would shift who the client is. The DER is
//! walked as far as the subject alternative names alone: a certificate BoringSSL has
//! already parsed and verified, read once a connection, at its handshake.
//!
//! If the first URI SAN is not 1 to 2,048 bytes of visible ASCII, the certificate has no
//! name, its DNS SANs not looked at; with no URI SAN, the first DNS SAN alike. A
//! certificate of two SAN extensions, or one that cannot be walked, has none.

#![cfg_attr(not(feature = "fuzzing"), allow(unreachable_pub))]

use crate::forwarding::Shown;
use edgerush_config::{ClientName, CompiledClientCertificate};

/// Why a request's client certificate does not let it through its rule: each answered
/// 403, and counted by its reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CertificateRefusal {
    /// No certificate: none shown, or a listener that validates no clients.
    #[error("no client certificate")]
    Missing,
    /// A certificate its listener's validation did not vouch for.
    #[error("a client certificate that did not verify")]
    Unverified,
    /// A certificate that verified, of a name the rule does not take, or of none.
    #[error("a client certificate of a name not taken")]
    NotTaken,
}

/// Whether a client that showed `shown` at its handshake passes `taken`, a rule's client
/// certificate: none where its listener validates no clients.
///
/// # Errors
///
/// No certificate; one that did not verify; one of a name `taken` does not list.
pub fn check(
    shown: Option<&Shown>,
    taken: &CompiledClientCertificate,
) -> Result<(), CertificateRefusal> {
    match shown {
        None | Some(Shown::Nothing) => Err(CertificateRefusal::Missing),
        Some(Shown::Unverified) => Err(CertificateRefusal::Unverified),
        Some(Shown::Verified(name)) if taken.takes(name.as_ref()) => Ok(()),
        Some(Shown::Verified(_)) => Err(CertificateRefusal::NotTaken),
    }
}

/// A DER element: its tag, and the bytes it holds.
struct Element<'a> {
    tag: u8,
    content: &'a [u8],
}

/// The element `der` starts with, and what follows it; none where it cannot be read: a
/// tag of more than one byte, an indefinite length, or a length past the end.
fn element(der: &[u8]) -> Option<(Element<'_>, &[u8])> {
    let (&tag, rest) = der.split_first()?;
    // A tag number of 31 or more takes more bytes, which nothing walked here uses.
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        // Indefinite (0x80), or longer than any certificate.
        if count == 0 || count > 4 {
            return None;
        }
        let (bytes, rest) = rest.split_at_checked(count)?;
        let length = bytes
            .iter()
            .fold(0_usize, |length, byte| (length << 8) | usize::from(*byte));
        (length, rest)
    };
    let (content, rest) = rest.split_at_checked(length)?;
    Some((Element { tag, content }, rest))
}

/// The elements `der` holds one after another, until one cannot be read.
fn elements(mut der: &[u8]) -> impl Iterator<Item = Option<Element<'_>>> {
    let mut failed = false;
    std::iter::from_fn(move || {
        if der.is_empty() || failed {
            return None;
        }
        match element(der) {
            Some((element, rest)) => {
                der = rest;
                Some(Some(element))
            }
            None => {
                failed = true;
                Some(None)
            }
        }
    })
}

/// `SEQUENCE`.
const SEQUENCE: u8 = 0x30;
/// `OBJECT IDENTIFIER`.
const OID: u8 = 0x06;
/// `[3] EXPLICIT`, a TBSCertificate's extensions.
const EXTENSIONS: u8 = 0xa3;
/// `OCTET STRING`.
const OCTET_STRING: u8 = 0x04;
/// id-ce-subjectAltName, 2.5.29.17, as its OID's content.
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
/// `[2] IMPLICIT IA5String`, a GeneralName's dNSName.
const DNS_NAME: u8 = 0x82;
/// `[6] IMPLICIT IA5String`, a GeneralName's uniformResourceIdentifier.
const URI: u8 = 0x86;

/// The name of the client whose certificate's DER is `der`, if it has one.
#[must_use]
pub fn of(der: &[u8]) -> Option<ClientName> {
    let names = subject_alt_names(der)?;
    let mut dns = None;
    for name in elements(names) {
        let name = name?;
        match name.tag {
            URI => {
                return ClientName::is_readable(name.content)
                    .then(|| ClientName::Uri(text(name.content)));
            }
            DNS_NAME if dns.is_none() => dns = Some(name.content),
            _ => {}
        }
    }
    let dns = dns?;
    ClientName::is_readable(dns).then(|| ClientName::Dns(text(dns)))
}

/// `bytes`, visible ASCII, as text.
fn text(bytes: &[u8]) -> Box<str> {
    // Visible ASCII, checked by `is_readable`, is UTF-8.
    String::from_utf8_lossy(bytes).into()
}

/// The content of the subject alternative names' `GeneralNames` in the certificate `der`;
/// none where it has none, has two, or cannot be walked to them.
fn subject_alt_names(der: &[u8]) -> Option<&[u8]> {
    let (certificate, _) = element(der)?;
    if certificate.tag != SEQUENCE {
        return None;
    }
    let (tbs, _) = element(certificate.content)?;
    if tbs.tag != SEQUENCE {
        return None;
    }
    // Extensions are the TBSCertificate's last field, and its only `[3]`.
    let extensions = elements(tbs.content)
        .find(|field| field.as_ref().is_none_or(|field| field.tag == EXTENSIONS))??;
    let (list, _) = element(extensions.content)?;
    if list.tag != SEQUENCE {
        return None;
    }
    let mut found = None;
    for extension in elements(list.content) {
        let extension = extension?;
        if extension.tag != SEQUENCE {
            return None;
        }
        let mut fields = elements(extension.content);
        let oid = fields.next()??;
        if oid.tag != OID || oid.content != SUBJECT_ALT_NAME {
            continue;
        }
        // `critical` may come between, then the value, an OCTET STRING holding the DER of
        // `GeneralNames`.
        let value =
            fields.find(|field| field.as_ref().is_none_or(|field| field.tag == OCTET_STRING))??;
        let (names, _) = element(value.content)?;
        if names.tag != SEQUENCE || found.is_some() {
            return None;
        }
        found = Some(names.content);
    }
    found
}

#[cfg(test)]
mod tests;
