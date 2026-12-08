//! A rule's basic authentication, checked ([03 §5](../../../docs/03-data-plane.md), RFC
//! 7617): the one `Authorization` field, scheme `Basic` in any case, its credentials
//! decoded on the stack and split at the first colon, the user looked up in the rule's set
//! and the password hashed as the user's hash says, then compared. An unknown user is
//! refused at once, unhashed (#741: as Envoy and NGINX refuse one).

#![cfg_attr(not(feature = "fuzzing"), allow(unreachable_pub))]

use crate::sha_crypt::{self, LONGEST_PASSWORD};
use base64::Engine;
use edgerush_config::{Caller, CompiledUsers};

/// The longest credentials decoded: a user of 253 bytes, a colon and the longest password
/// hashed. Longer ones are refused undecoded.
const LONGEST_CREDENTIALS: usize = 253 + 1 + LONGEST_PASSWORD;

/// The longest field value's credentials, in base64.
const LONGEST_ENCODED: usize = LONGEST_CREDENTIALS.div_ceil(3) * 4;

/// Why a request's basic credentials do not let it through its rule: each answered 401,
/// alike, and counted by its reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BasicRefusal {
    /// No `Authorization` field, or one of another scheme.
    #[error("no basic credentials")]
    Missing,
    /// More than one `Authorization` field.
    #[error("more than one Authorization field")]
    Repeated,
    /// Credentials that are not base64, hold no colon, no user, or a user not of UTF-8.
    #[error("basic credentials that cannot be read")]
    Malformed,
    /// Credentials, or a password, longer than any checked, not hashed.
    #[error("basic credentials longer than any checked")]
    TooLong,
    /// A user the set does not hold, refused unhashed.
    #[error("a user the rule's set does not hold")]
    UnknownUser,
    /// A password that is not the user's.
    #[error("a password that is not the user's")]
    WrongPassword,
}

/// The user in `users` whose credentials `values`, the fields of `Authorization`, bring.
///
/// # Errors
///
/// No field, or one of another scheme; more than one field; credentials that cannot be
/// read; credentials or a password longer than any checked, unhashed; a user `users` does
/// not hold, unhashed; a password that is not the user's.
pub fn check<'a>(
    mut values: impl Iterator<Item = &'a [u8]>,
    users: &CompiledUsers,
) -> Result<Caller, BasicRefusal> {
    let value = values.next().ok_or(BasicRefusal::Missing)?.trim_ascii();
    if values.next().is_some() {
        return Err(BasicRefusal::Repeated);
    }
    let space = value
        .iter()
        .position(|byte| *byte == b' ')
        .unwrap_or(value.len());
    let (scheme, rest) = value.split_at(space);
    if !scheme.eq_ignore_ascii_case(b"Basic") {
        return Err(BasicRefusal::Missing);
    }
    let encoded = rest.trim_ascii_start();
    if encoded.is_empty() {
        return Err(BasicRefusal::Malformed);
    }
    if encoded.len() > LONGEST_ENCODED {
        return Err(BasicRefusal::TooLong);
    }
    let mut decoded = [0; LONGEST_ENCODED / 4 * 3];
    let length = base64::engine::general_purpose::STANDARD
        .decode_slice(encoded, &mut decoded)
        .map_err(|_| BasicRefusal::Malformed)?;
    let credentials = &decoded[..length];
    let colon = credentials
        .iter()
        .position(|byte| *byte == b':')
        .ok_or(BasicRefusal::Malformed)?;
    let (user, password) = (&credentials[..colon], &credentials[colon + 1..]);
    let user = std::str::from_utf8(user).map_err(|_| BasicRefusal::Malformed)?;
    if user.is_empty() {
        return Err(BasicRefusal::Malformed);
    }
    if password.len() > LONGEST_PASSWORD {
        return Err(BasicRefusal::TooLong);
    }
    let caller = users.find(user).ok_or(BasicRefusal::UnknownUser)?;
    let hash = users.hash(caller).ok_or(BasicRefusal::UnknownUser)?;
    if sha_crypt::matches(hash, password) {
        Ok(caller)
    } else {
        Err(BasicRefusal::WrongPassword)
    }
}

/// `Authorization`'s value for `user` and `password`, as a client sends it.
#[cfg(test)]
pub(crate) fn field(user: &str, password: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
    format!("Basic {encoded}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Hello world!` under the salt `saltstring`, by `openssl passwd -5`.
    const HELLO: &str = "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5";

    fn users() -> CompiledUsers {
        CompiledUsers::parse(&format!("ann:{HELLO}\nbob o'brien:{HELLO}\n")).unwrap()
    }

    fn checked(values: &[&str]) -> Result<String, BasicRefusal> {
        let users = users();
        let caller = check(values.iter().map(|value| value.as_bytes()), &users)?;
        Ok(users.name(caller).unwrap().to_owned())
    }

    /// A user's password lets their request through as them, the scheme in any case, a
    /// user with spaces, a password with colons after the first.
    #[test]
    fn a_users_password_passes_as_that_user() {
        assert_eq!(
            checked(&[&field("ann", "Hello world!")]).as_deref(),
            Ok("ann")
        );
        let lower = field("bob o'brien", "Hello world!").replacen("Basic", "bAsIc", 1);
        assert_eq!(checked(&[&lower]).as_deref(), Ok("bob o'brien"));
        let colons = CompiledUsers::parse(
            "c:$6$rounds=1000$x$y2rf05WJqK2.v6W..veN4kjo0KuuISDGKXcPCYbItNdMwb5FzDRcZbCyCEmFDsbC/IBWpTeCqt5TzKIVJHUI20",
        )
        .unwrap();
        let value = field("c", "pässwörd:with:colons");
        let caller = check([value.as_bytes()].into_iter(), &colons).unwrap();
        assert_eq!(colons.name(caller), Some("c"));
    }

    /// Each fault of the field is a refusal of its own: none, of another scheme, two, not
    /// base64, no colon, no user, too long, an unknown user, a wrong password.
    #[test]
    fn basic_credentials_are_refused_for_what_is_wrong_with_them() {
        let too_long = "p".repeat(LONGEST_PASSWORD + 1);
        for (values, refusal) in [
            (vec![], BasicRefusal::Missing),
            (vec!["Bearer a.b.c".to_owned()], BasicRefusal::Missing),
            (vec!["Basicx".to_owned()], BasicRefusal::Missing),
            (
                vec![field("ann", "Hello world!"), field("ann", "Hello world!")],
                BasicRefusal::Repeated,
            ),
            (vec!["Basic".to_owned()], BasicRefusal::Malformed),
            (vec!["Basic !!!!".to_owned()], BasicRefusal::Malformed),
            (
                vec!["Basic YW5uSGVsbG8gd29ybGQh".to_owned()],
                BasicRefusal::Malformed,
            ),
            (vec![field("", "Hello world!")], BasicRefusal::Malformed),
            (vec![field("ann", &too_long)], BasicRefusal::TooLong),
            (
                vec![format!("Basic {}", "A".repeat(LONGEST_ENCODED + 4))],
                BasicRefusal::TooLong,
            ),
            (
                vec![field("carol", "Hello world!")],
                BasicRefusal::UnknownUser,
            ),
            (
                vec![field("Ann", "Hello world!")],
                BasicRefusal::UnknownUser,
            ),
            (
                vec![field("ann", "Hello world")],
                BasicRefusal::WrongPassword,
            ),
            (vec![field("ann", "")], BasicRefusal::WrongPassword),
        ] {
            let values: Vec<&str> = values.iter().map(String::as_str).collect();
            assert_eq!(checked(&values), Err(refusal), "{values:?}");
        }
    }
}
