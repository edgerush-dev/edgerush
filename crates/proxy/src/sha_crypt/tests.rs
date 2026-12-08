use super::*;
use proptest::prelude::*;

/// Lines `openssl passwd -5` and `-6` wrote, each with its password (on standard input, as
/// its bytes): the specification's
/// own vectors among them, a salt cut at 16, a password over a digest's length, one of
/// 128 bytes, the most hashed, and one of UTF-8 holding colons.
fn vectors() -> Vec<(&'static str, String)> {
    vec![
        (
            "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5",
            "Hello world!".to_owned(),
        ),
        (
            "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
            "Hello world!".to_owned(),
        ),
        (
            "$5$rounds=1000$roundstoolow$yfvwcWrQ8l/K0DAWyuPMDNHpIVlTQebY9l/gL972bIC",
            "the minimum number is still observed".to_owned(),
        ),
        (
            "$6$rounds=1400$anotherlongsalts$POfYwTEok97VWcjxIiSOjiykti.o/pQs.wPvMxQ6Fm7I6IoYN3CmLs66x9t0oSwbtEW7o7UmJEiDwGqd8p4ur1",
            "a very much longer text to encrypt.  This one even stretches over morethan one line."
                .to_owned(),
        ),
        (
            "$5$rounds=1000$abcdefghijklmnop$YV74YSZiwe9re4cchCI60egqyuNOczE8qm5UNCWDR59",
            "p".repeat(100),
        ),
        (
            "$6$rounds=1000$saltsalt$dUwUXSrwq1Qp2gBKJyQx4LyaItrdIQuyWOJ1T4Sn4ygcIubZ1DEfgPrqAGIicPuhH6YJfMVkqSqprTM3XjOYV/",
            "k".repeat(128),
        ),
        (
            "$6$rounds=1000$x$y2rf05WJqK2.v6W..veN4kjo0KuuISDGKXcPCYbItNdMwb5FzDRcZbCyCEmFDsbC/IBWpTeCqt5TzKIVJHUI20",
            "pässwörd:with:colons".to_owned(),
        ),
    ]
}

/// The salt and rounds `line` states, for [`super::line`].
fn parts(line: &str) -> (Digest, String, u32) {
    let hash = PasswordHash::parse(line).unwrap();
    (hash.digest, hash.salt.to_string(), hash.rounds)
}

/// Each line `openssl passwd` wrote is made again as it was, and its password matches it
/// while another, or one of its own a byte short, does not.
#[test]
fn sha_crypt_makes_what_openssl_makes() {
    for (written, password) in vectors() {
        let (digest, salt, rounds) = parts(written);
        assert_eq!(
            line(digest, password.as_bytes(), &salt, rounds).as_deref(),
            Some(written),
            "{written}"
        );
        let hash = PasswordHash::parse(written).unwrap();
        assert!(matches(&hash, password.as_bytes()), "{written}");
        assert!(!matches(&hash, b"Hello world"), "{written}");
        let short = &password.as_bytes()[..password.len() - 1];
        assert!(!matches(&hash, short), "{written}");
    }
}

/// A salt is cut at 16 characters, as the specification has it.
#[test]
fn a_salt_is_cut_at_16() {
    let made = line(
        Digest::Sha512,
        b"This is just a test",
        "toolongsaltstring",
        5000,
    );
    assert_eq!(
        made.as_deref(),
        Some(
            "$6$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0"
        )
    );
}

/// A password longer than 128 bytes is not hashed, and matches nothing.
#[test]
fn a_password_over_128_bytes_is_not_hashed() {
    let long = "k".repeat(LONGEST_PASSWORD + 1);
    assert_eq!(line(Digest::Sha256, long.as_bytes(), "salt", 1000), None);
    let hash = PasswordHash::parse(&line(Digest::Sha256, b"k", "salt", 1000).unwrap()).unwrap();
    assert!(!matches(&hash, long.as_bytes()));
}

/// A salt made from random bytes is 16 of SHA-crypt's characters, each byte's low six bits.
#[test]
fn a_salt_is_16_characters_of_the_alphabet() {
    let made = salt([0, 1, 63, 64, 255, 12, 37, 38, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert_eq!(made, "./z.zAZa01234567");
    assert_eq!(salt([200; 16]).len(), 16);
}

proptest! {
    /// Any password up to the most hashed, under any salt and either digest, matches the
    /// line made of it, which reads back as a hash; another password does not.
    #[test]
    fn a_password_matches_the_line_made_of_it(
        password in proptest::collection::vec(any::<u8>(), 0..=LONGEST_PASSWORD),
        random in any::<[u8; 16]>(),
        long in any::<bool>(),
        rounds in 1000u32..1010,
    ) {
        let digest = if long { Digest::Sha512 } else { Digest::Sha256 };
        let made = line(digest, &password, &salt(random), rounds).unwrap();
        let hash = PasswordHash::parse(&made).unwrap();
        prop_assert_eq!(hash.rounds, rounds);
        prop_assert!(matches(&hash, &password));
        let mut other = password.clone();
        other.push(b'x');
        prop_assert!(!matches(&hash, &other));
    }
}
