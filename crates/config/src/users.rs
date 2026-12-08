//! Users a rule takes by basic authentication ([03 §5](../../../docs/03-data-plane.md)):
//! each user's password as an htpasswd line holds it, hashed with SHA-crypt, `$5$` over
//! SHA-256 or `$6$` over SHA-512, of 1,000 to 5,000 rounds. The data plane hashes the
//! password a request brings in the same way, and compares.
//!
//! A set is written a line a user, `user:hash`, as `htpasswd -5` and `edgerush
//! hash-password --user` write it; `#` lines and blank lines are skipped, a line ending in
//! CRLF is read as one ending in LF, and a last line with no newline is read.

use crate::Caller;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::num::NonZeroU32;

/// The most users a set holds; larger sets are Tables' ([07 §3](../../../docs/07-config-and-dsl.md)).
pub const MOST_USERS: usize = 1024;

/// The fewest rounds SHA-crypt takes, its own least.
pub const FEWEST_ROUNDS: u32 = 1000;

/// The most rounds a hash may be of: what one check may cost a worker (#741's Q3).
pub const MOST_ROUNDS: u32 = 5000;

/// SHA-crypt's rounds where a hash states none.
const DEFAULT_ROUNDS: u32 = 5000;

/// The longest a user may be.
const LONGEST_USER: usize = 253;

/// The longest salt SHA-crypt takes.
const LONGEST_SALT: usize = 16;

/// The characters SHA-crypt writes a hash in.
pub(crate) const ALPHABET: &[u8; 64] =
    b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// The digest a SHA-crypt hash is made over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Digest {
    /// SHA-256: `$5$`.
    Sha256,
    /// SHA-512: `$6$`.
    Sha512,
}

impl Digest {
    /// How many characters it writes a hash in.
    #[must_use]
    pub fn hash_length(self) -> usize {
        match self {
            Self::Sha256 => 43,
            Self::Sha512 => 86,
        }
    }

    /// How its hashes begin.
    #[must_use]
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Sha256 => "$5$",
            Self::Sha512 => "$6$",
        }
    }
}

/// A password, as SHA-crypt hashed it: what a password a request brings is hashed with
/// and compared to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordHash {
    /// Its digest.
    pub digest: Digest,
    /// Its rounds.
    pub rounds: u32,
    /// Its salt, as written.
    pub salt: Box<str>,
    /// The hash, as written: [`Digest::hash_length`] characters of SHA-crypt's alphabet.
    pub hash: Box<str>,
}

/// Why a hash cannot be taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HashError {
    /// Not SHA-crypt: another format, or none.
    #[error("its hash is not SHA-crypt, `$5$` or `$6$`: no other format is taken")]
    Format,
    /// Rounds outside what is taken.
    #[error("its hash is of {0} rounds, where {FEWEST_ROUNDS} to {MOST_ROUNDS} are taken")]
    Rounds(u64),
    /// No salt, or one too long.
    #[error("its hash's salt is not 1 to {LONGEST_SALT} characters")]
    Salt,
    /// A hash of the wrong length or characters.
    #[error("its hash is not of the length and characters SHA-crypt writes")]
    Hash,
}

impl PasswordHash {
    /// The hash `text` writes: `$5$` or `$6$`, then `rounds=N$` unless it is of 5,000,
    /// its salt, `$` and the hash.
    ///
    /// # Errors
    ///
    /// Another format, rounds outside 1,000 to 5,000, a salt of none or more than 16
    /// characters, or a hash of the wrong length or characters.
    pub fn parse(text: &str) -> Result<Self, HashError> {
        let (digest, rest) = if let Some(rest) = text.strip_prefix("$5$") {
            (Digest::Sha256, rest)
        } else if let Some(rest) = text.strip_prefix("$6$") {
            (Digest::Sha512, rest)
        } else {
            return Err(HashError::Format);
        };
        let (rounds, rest) = match rest.strip_prefix("rounds=") {
            Some(stated) => {
                let (number, rest) = stated.split_once('$').ok_or(HashError::Format)?;
                if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(HashError::Format);
                }
                let rounds: u64 = number.parse().unwrap_or(u64::MAX);
                let taken = u32::try_from(rounds)
                    .ok()
                    .filter(|rounds| (FEWEST_ROUNDS..=MOST_ROUNDS).contains(rounds))
                    .ok_or(HashError::Rounds(rounds))?;
                (taken, rest)
            }
            None => (DEFAULT_ROUNDS, rest),
        };
        let (salt, hash) = rest.split_once('$').ok_or(HashError::Format)?;
        if salt.is_empty()
            || salt.len() > LONGEST_SALT
            || !salt.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(HashError::Salt);
        }
        if hash.len() != digest.hash_length() || !hash.bytes().all(|byte| ALPHABET.contains(&byte))
        {
            return Err(HashError::Hash);
        }
        Ok(Self {
            digest,
            rounds,
            salt: salt.into(),
            hash: hash.into(),
        })
    }
}

/// A set of users, read: each user's name and password hash.
#[derive(Debug, Default)]
pub struct CompiledUsers {
    /// Each user's name, and its place in `users`, after one.
    by_name: BTreeMap<Box<str>, Caller>,
    /// Each user, in the order they are written.
    users: Box<[(Box<str>, PasswordHash)]>,
}

/// Why a set of users cannot be used: the set is refused whole, never line by line. A
/// hash is never said.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UsersError {
    /// A line that is neither `user:hash`, nor skipped.
    #[error("line {0} is not `user:hash`")]
    Shape(usize),
    /// A user that is empty, too long, or holds a control character.
    #[error(
        "line {0}: its user is empty, longer than {LONGEST_USER} bytes, or holds a control character"
    )]
    User(usize),
    /// A user on two lines, so that which hash is theirs could not be told.
    #[error("line {line}: the user `{user}` is on line {at} too")]
    Twice {
        /// The line, from 1.
        line: usize,
        /// The user.
        user: String,
        /// The line it is on first.
        at: usize,
    },
    /// A user whose hash cannot be taken.
    #[error("line {line}: the user `{user}`: {why}")]
    Hash {
        /// The line, from 1.
        line: usize,
        /// The user.
        user: String,
        /// Why.
        why: HashError,
    },
    /// More users than a set holds.
    #[error("more than {MOST_USERS} users")]
    TooMany,
}

impl CompiledUsers {
    /// The set `text` writes.
    ///
    /// # Errors
    ///
    /// The first line that is neither a user nor skipped, a user that cannot be one, a user
    /// twice, a hash that cannot be taken, or more than [`MOST_USERS`] users.
    pub fn parse(text: &str) -> Result<Self, UsersError> {
        let mut by_name: BTreeMap<Box<str>, (Caller, usize)> = BTreeMap::new();
        let mut users: Vec<(Box<str>, PasswordHash)> = Vec::new();
        for (at, line) in text.split('\n').enumerate() {
            let line_number = at + 1;
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let (user, hash) = line.split_once(':').ok_or(UsersError::Shape(line_number))?;
            if user.is_empty() || user.len() > LONGEST_USER || user.chars().any(char::is_control) {
                return Err(UsersError::User(line_number));
            }
            if let Some((_, first)) = by_name.get(user) {
                return Err(UsersError::Twice {
                    line: line_number,
                    user: user.to_owned(),
                    at: *first,
                });
            }
            let hash = PasswordHash::parse(hash).map_err(|why| UsersError::Hash {
                line: line_number,
                user: user.to_owned(),
                why,
            })?;
            if users.len() == MOST_USERS {
                return Err(UsersError::TooMany);
            }
            // At most MOST_USERS users, so one past a place fits, and is not 0.
            let place = u32::try_from(users.len() + 1)
                .ok()
                .and_then(NonZeroU32::new)
                .ok_or(UsersError::TooMany)?;
            by_name.insert(user.into(), (Caller(place), line_number));
            users.push((user.into(), hash));
        }
        Ok(Self {
            by_name: by_name
                .into_iter()
                .map(|(name, (user, _))| (name, user))
                .collect(),
            users: users.into(),
        })
    }

    /// The user of this name, if the set holds one.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<Caller> {
        self.by_name.get(name).copied()
    }

    /// The name of `user`, as [`find`](Self::find) gives it.
    #[must_use]
    pub fn name(&self, user: Caller) -> Option<&str> {
        self.entry(user).map(|(name, _)| &**name)
    }

    /// The password hash of `user`, as [`find`](Self::find) gives it.
    #[must_use]
    pub fn hash(&self, user: Caller) -> Option<&PasswordHash> {
        self.entry(user).map(|(_, hash)| hash)
    }

    fn entry(&self, user: Caller) -> Option<&(Box<str>, PasswordHash)> {
        let place = usize::try_from(user.0.get() - 1).ok()?;
        self.users.get(place)
    }

    /// Each user's name.
    pub(crate) fn names(&self) -> impl Iterator<Item = &str> {
        self.by_name.keys().map(|name| &**name)
    }

    /// Sets aside each user `aside` says of, by name: found no longer, as a user the set
    /// does not hold.
    pub(crate) fn set_aside(&mut self, aside: impl Fn(&str) -> bool) {
        self.by_name.retain(|name, _| !aside(name));
    }

    /// The set as [`parse`](Self::parse) reads it, of the users it holds: a line a user, in
    /// the order they are written, each hash as SHA-crypt writes it, its rounds stated
    /// unless they are its own 5,000, which hash alike either way.
    pub(crate) fn written(&self) -> String {
        let mut text = String::new();
        let held = self
            .users
            .iter()
            .filter(|(name, _)| self.by_name.contains_key(name));
        for (name, hash) in held {
            text.push_str(name);
            text.push(':');
            text.push_str(hash.digest.prefix());
            if hash.rounds != DEFAULT_ROUNDS {
                // Writing to a String does not fail.
                let _ = write!(text, "rounds={}$", hash.rounds);
            }
            text.push_str(&hash.salt);
            text.push('$');
            text.push_str(&hash.hash);
            text.push('\n');
        }
        text
    }

    /// How many users it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    /// Whether it holds none, and so refuses every request.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }
}

#[cfg(test)]
mod tests;
