//! Fuzzes reading a set of users, as htpasswd writes one: whatever a config file names,
//! reading it never fails; a set taken holds at most 1,024 users, each line that is a user
//! found under its own name with the hash it states, of SHA-crypt's form, rounds 1,000 to
//! 5,000; a set refused never says a hash.
//!
//! Input: the set, as its file holds it.

#![no_main]

use edgerush_config::{CompiledUsers, FEWEST_ROUNDS, MOST_ROUNDS, MOST_USERS, PasswordHash};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let lines: Vec<(&str, &str)> = text
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .filter_map(|line| line.split_once(':'))
        .collect();
    let users = match CompiledUsers::parse(text) {
        Ok(users) => users,
        Err(refused) => {
            let said = refused.to_string();
            for (_, hash) in &lines {
                let Ok(taken) = PasswordHash::parse(hash) else {
                    continue;
                };
                // A user may be spelt as a hash is, and is said: only a hash said apart is one.
                if !lines.iter().any(|(user, _)| user.contains(&*taken.hash)) {
                    assert!(!said.contains(&*taken.hash), "a hash said");
                }
            }
            return;
        }
    };
    assert!(users.len() <= MOST_USERS);
    assert_eq!(users.len(), lines.len(), "each line a user");
    for (user, hash) in lines {
        let found = users.find(user).expect("each user found");
        assert_eq!(users.name(found), Some(user));
        let taken = users.hash(found).expect("its hash");
        assert_eq!(Ok(taken), PasswordHash::parse(hash).as_ref(), "{user}");
        assert!((FEWEST_ROUNDS..=MOST_ROUNDS).contains(&taken.rounds));
        assert_eq!(taken.hash.len(), taken.digest.hash_length());
        assert!(!user.chars().any(char::is_control) && !user.contains(':'));
    }
});
