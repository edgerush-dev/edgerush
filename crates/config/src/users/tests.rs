use super::*;
use proptest::prelude::*;

/// `Hello world!` under the salt `saltstring`, by `openssl passwd -5`.
const SHA256: &str = "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5";
/// The same by `openssl passwd -6`.
const SHA512: &str = "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1";
/// A hash stating its rounds, as `openssl passwd -5 -salt 'rounds=1000$roundstoolow'` writes it.
const ROUNDS: &str = "$5$rounds=1000$roundstoolow$yfvwcWrQ8l/K0DAWyuPMDNHpIVlTQebY9l/gL972bIC";

/// A hash reads its digest, its rounds, 5,000 where it states none, its salt and the hash.
#[test]
fn a_hash_reads_as_sha_crypt_writes_it() {
    let hash = PasswordHash::parse(SHA512).unwrap();
    assert_eq!(hash.digest, Digest::Sha512);
    assert_eq!(hash.rounds, 5000);
    assert_eq!(&*hash.salt, "saltstring");
    assert_eq!(hash.hash.len(), 86);
    let hash = PasswordHash::parse(ROUNDS).unwrap();
    assert_eq!((hash.digest, hash.rounds), (Digest::Sha256, 1000));
    assert_eq!(&*hash.salt, "roundstoolow");
    assert_eq!(&*hash.hash, "yfvwcWrQ8l/K0DAWyuPMDNHpIVlTQebY9l/gL972bIC");
    let most = SHA256.replace("$5$", "$5$rounds=5000$");
    assert_eq!(PasswordHash::parse(&most).unwrap().rounds, 5000);
}

/// No format but SHA-crypt is taken, nor rounds outside 1,000 to 5,000, a salt of none or
/// over 16 characters, or a hash of another length or alphabet.
#[test]
fn a_hash_that_cannot_be_taken_says_why() {
    for (text, why) in [
        ("$apr1$salt$3Uq2mIiAFS3D2sxJ6x0lI1", HashError::Format),
        ("{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=", HashError::Format),
        (
            "$2y$05$abcdefghijklmnopqrstuuCkxHTwdBWmTPZ3BD0XcrmqzDgJqVZyy",
            HashError::Format,
        ),
        ("plain-password", HashError::Format),
        ("$5$rounds=abc$salt$hash", HashError::Format),
        ("$5$rounds=$salt$hash", HashError::Format),
        ("$5$rounds=1000", HashError::Format),
        ("$5$saltonly", HashError::Format),
        (
            &*SHA256.replace("$5$", "$5$rounds=999$"),
            HashError::Rounds(999),
        ),
        (
            &*SHA256.replace("$5$", "$5$rounds=5001$"),
            HashError::Rounds(5001),
        ),
        (
            &*SHA256.replace("$5$", "$5$rounds=99999999999999999999$"),
            HashError::Rounds(u64::MAX),
        ),
        (&*SHA256.replace("saltstring", ""), HashError::Salt),
        (
            &*SHA256.replace("saltstring", "salt string"),
            HashError::Salt,
        ),
        (
            &*SHA256.replace("saltstring", "seventeen-letters"),
            HashError::Salt,
        ),
        (&SHA256[..SHA256.len() - 1], HashError::Hash),
        (&format!("{SHA256}A"), HashError::Hash),
        (&*SHA256.replace("5B8v", "5B8-"), HashError::Hash),
        (&*SHA512.replace("$6$", "$5$"), HashError::Hash),
    ] {
        assert_eq!(PasswordHash::parse(text), Err(why), "{text}");
    }
}

/// A set reads a user a line, `#` lines, blank lines and CRLF skipped or taken as LF, and
/// a last line with no newline.
#[test]
fn a_set_holds_each_user_with_their_hash() {
    let text = format!(
        "# the shop's admins\r\nann:{SHA256}\r\n\r\n  \nbob o'brien:{SHA512}\nrounds:{ROUNDS}"
    );
    let users = CompiledUsers::parse(&text).unwrap();
    assert_eq!(users.len(), 3);
    let ann = users.find("ann").unwrap();
    assert_eq!(users.name(ann), Some("ann"));
    assert_eq!(users.hash(ann).unwrap().digest, Digest::Sha256);
    let bob = users.find("bob o'brien").unwrap();
    assert_eq!(users.hash(bob).unwrap().digest, Digest::Sha512);
    assert_eq!(
        users.hash(users.find("rounds").unwrap()).unwrap().rounds,
        1000
    );
    assert_eq!(users.find("Ann"), None, "users are matched exactly");
    assert_eq!(users.find("carol"), None);
    let empty = CompiledUsers::parse("# nobody yet\n").unwrap();
    assert!(empty.is_empty(), "a set of none refuses everyone");
}

/// A line that is no user, a user that cannot be one, a user twice or a hash that cannot be
/// taken refuses the set whole, saying the line and the user, and never the hash.
#[test]
fn a_set_with_a_line_it_cannot_take_is_refused_whole() {
    let good = format!("ann:{SHA256}\n");
    for (line, why) in [
        ("ann".to_owned(), "line 2 is not `user:hash`".to_owned()),
        (
            format!(":{SHA256}"),
            "line 2: its user is empty, longer than 253 bytes, or holds a control character"
                .to_owned(),
        ),
        (
            format!("a\tb:{SHA256}"),
            "line 2: its user is empty, longer than 253 bytes, or holds a control character"
                .to_owned(),
        ),
        (
            format!("ann:{SHA512}"),
            "line 2: the user `ann` is on line 1 too".to_owned(),
        ),
        (
            "bob:$apr1$salt$3Uq2mIiAFS3D2sxJ6x0lI1".to_owned(),
            "line 2: the user `bob`: its hash is not SHA-crypt, `$5$` or `$6$`: no other format is taken"
                .to_owned(),
        ),
        (
            format!("bob:{}", SHA256.replace("$5$", "$5$rounds=10000$")),
            "line 2: the user `bob`: its hash is of 10000 rounds, where 1000 to 5000 are taken"
                .to_owned(),
        ),
    ] {
        let text = format!("{good}{line}\n");
        let refused = CompiledUsers::parse(&text).unwrap_err().to_string();
        assert_eq!(refused, why, "{line}");
        assert!(!refused.contains("5B8vYYiY"), "a hash said");
    }
    let long = "u".repeat(254);
    assert_eq!(
        CompiledUsers::parse(&format!("{long}:{SHA256}")).unwrap_err(),
        UsersError::User(1)
    );
    assert!(CompiledUsers::parse(&format!("{}:{SHA256}", "u".repeat(253))).is_ok());
}

/// A set holds at most 1,024 users.
#[test]
fn a_set_holds_at_most_1024_users() {
    let set =
        |count: usize| -> String { (0..count).map(|n| format!("user-{n}:{SHA256}\n")).collect() };
    assert_eq!(
        CompiledUsers::parse(&set(MOST_USERS)).unwrap().len(),
        MOST_USERS
    );
    assert_eq!(
        CompiledUsers::parse(&set(MOST_USERS + 1)).unwrap_err(),
        UsersError::TooMany
    );
}

proptest! {
    /// Any users, each a hash of either digest, written a line each with skipped lines
    /// between and either line end, read back as written.
    #[test]
    fn a_set_reads_back_what_is_written(
        users in proptest::collection::btree_map("[^\\p{Cc}:#\\s][^\\p{Cc}:]{0,20}", any::<bool>(), 0..30),
        skipped in proptest::collection::vec(prop_oneof![Just(""), Just("# a note"), Just("  ")], 0..5),
        crlf in any::<bool>(),
    ) {
        let end = if crlf { "\r\n" } else { "\n" };
        let mut text = String::new();
        for (at, (user, long)) in users.iter().enumerate() {
            if let Some(line) = skipped.get(at) {
                text.push_str(line);
                text.push_str(end);
            }
            let hash = if *long { SHA512 } else { SHA256 };
            text.push_str(&format!("{user}:{hash}{end}"));
        }
        let read = CompiledUsers::parse(&text).unwrap();
        prop_assert_eq!(read.len(), users.len());
        for (user, long) in &users {
            let found = read.find(user).unwrap();
            prop_assert_eq!(read.name(found), Some(user.as_str()));
            let digest = if *long { Digest::Sha512 } else { Digest::Sha256 };
            prop_assert_eq!(read.hash(found).unwrap().digest, digest);
        }
    }
}
