//! API keys a rule takes ([03 §5](../../../docs/03-data-plane.md)): each key a caller's,
//! by the caller's name, held as the key's SHA-256 alone, so that no data plane holds a
//! key in any mode. A caller may hold several keys, each on a line of its own, so that a
//! key is changed under the same name.
//!
//! A set is written a line a key, `name:digest`, the digest the key's SHA-256 in hex, as
//! `printf %s "$key" | sha256sum` prints it; `#` lines and blank lines are skipped, a line
//! ending in CRLF is read as one ending in LF, and a last line with no newline is read. A
//! name is of a Kubernetes Secret's data key's characters, letters, digits, `-`, `_` and
//! `.`, so that a Secret's entries map onto a set's.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt::Write as _;
use std::num::NonZeroU32;

/// The most keys a set holds; larger sets are Tables' ([07 §3](../../../docs/07-config-and-dsl.md)).
pub const MOST_API_KEYS: usize = 1024;

/// The longest a caller's name may be, a Secret's data key's.
const MOST_NAME: usize = 253;

/// A caller of a set, an API key's or a user's, as [`CompiledApiKeys::find`] and
/// [`crate::CompiledUsers::find`] give it, by its place in the set: what a request keeps of
/// who it passed as. Four bytes, an `Option` of it no larger, so that a request's state
/// holds it without growing; a rule takes one method, so one is enough.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caller(pub(crate) NonZeroU32);

/// A set of API keys, read: each key's digest, and the caller it is of.
#[derive(Debug, Default)]
pub struct CompiledApiKeys {
    /// Each key's SHA-256, and its caller: the position of its name in `names`, after one.
    by_digest: HashMap<[u8; 32], Caller>,
    /// The callers' names, each once, in the order they are first written.
    names: Box<[Box<str>]>,
}

/// Why a set of API keys cannot be used: the set is refused whole, never line by line.
/// A digest is never said.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApiKeysError {
    /// A line that is neither `name:digest`, nor skipped.
    #[error("line {0} is not `name:digest`, the digest a key's SHA-256 in hex")]
    Shape(usize),
    /// A caller's name of other characters, or too long.
    #[error(
        "line {line}: the name `{name}` is not of letters, digits, `-`, `_` and `.`, at most {MOST_NAME}"
    )]
    Name {
        /// The line, from 1.
        line: usize,
        /// The name, as written.
        name: String,
    },
    /// One key under two callers' names, so that which passed could not be told.
    #[error("line {line}: its key is `{first}`'s too, on line {at}")]
    TwoNames {
        /// The line, from 1.
        line: usize,
        /// The name the key is under first.
        first: String,
        /// That line.
        at: usize,
    },
    /// More keys than a set holds.
    #[error("more than {MOST_API_KEYS} keys")]
    TooMany,
}

impl CompiledApiKeys {
    /// The set `text` writes.
    ///
    /// # Errors
    ///
    /// The first line that is neither a key nor skipped, a name that cannot be one, a key
    /// under two names, or more than [`MOST_API_KEYS`] keys.
    pub fn parse(text: &str) -> Result<Self, ApiKeysError> {
        let mut by_digest: HashMap<[u8; 32], (u32, usize)> = HashMap::new();
        let mut names: Vec<Box<str>> = Vec::new();
        for (at, line) in text.split('\n').enumerate() {
            let line_number = at + 1;
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let (name, digest) = line
                .split_once(':')
                .ok_or(ApiKeysError::Shape(line_number))?;
            let digest = digest_of(digest).ok_or(ApiKeysError::Shape(line_number))?;
            if !is_name(name) {
                return Err(ApiKeysError::Name {
                    line: line_number,
                    name: name.to_owned(),
                });
            }
            let position = match names.iter().position(|held| **held == *name) {
                Some(position) => position,
                None => {
                    names.push(name.into());
                    names.len() - 1
                }
            };
            // At most MOST_API_KEYS keys, so at most as many names: a position fits.
            let position = u32::try_from(position).map_err(|_| ApiKeysError::TooMany)?;
            match by_digest.entry(digest) {
                // The same key again under the same name is written twice, not two keys.
                Entry::Occupied(held) if held.get().0 == position => {}
                Entry::Occupied(held) => {
                    let (first, at) = *held.get();
                    return Err(ApiKeysError::TwoNames {
                        line: line_number,
                        first: names
                            .get(first as usize)
                            .map_or_else(String::new, ToString::to_string),
                        at,
                    });
                }
                Entry::Vacant(vacant) => {
                    vacant.insert((position, line_number));
                }
            }
            if by_digest.len() > MOST_API_KEYS {
                return Err(ApiKeysError::TooMany);
            }
        }
        Ok(Self {
            by_digest: by_digest
                .into_iter()
                // At most MOST_API_KEYS names, so one past a position fits, and is not 0.
                .filter_map(|(digest, (position, _))| {
                    Some((digest, Caller(NonZeroU32::new(position.checked_add(1)?)?)))
                })
                .collect(),
            names: names.into(),
        })
    }

    /// The caller whose key has this SHA-256, if one has.
    #[must_use]
    pub fn find(&self, digest: &[u8; 32]) -> Option<Caller> {
        self.by_digest.get(digest).copied()
    }

    /// The name of `caller`, as [`find`](Self::find) gives it.
    #[must_use]
    pub fn name(&self, caller: Caller) -> Option<&str> {
        let position = usize::try_from(caller.0.get() - 1).ok()?;
        self.names.get(position).map(|name| &**name)
    }

    /// Each key's SHA-256, and the name of its caller.
    pub(crate) fn keys(&self) -> impl Iterator<Item = (&[u8; 32], &str)> {
        self.by_digest
            .iter()
            .filter_map(|(digest, caller)| Some((digest, self.name(*caller)?)))
    }

    /// Each caller's name.
    pub(crate) fn callers(&self) -> impl Iterator<Item = &str> {
        self.names.iter().map(|name| &**name)
    }

    /// Sets aside each key `aside` says of, by its SHA-256 and its caller's name: it passes
    /// no longer, as a key the set does not hold.
    pub(crate) fn set_aside(&mut self, aside: impl Fn(&[u8; 32], &str) -> bool) {
        let names = &self.names;
        self.by_digest.retain(|digest, caller| {
            let name = usize::try_from(caller.0.get() - 1)
                .ok()
                .and_then(|position| names.get(position));
            !name.is_some_and(|name| aside(digest, name))
        });
    }

    /// The set as [`parse`](Self::parse) reads it, of the keys it holds: a line a key, the
    /// callers in the order they are first written, each one's keys by digest, so that one
    /// set is always written alike.
    pub(crate) fn written(&self) -> String {
        let mut keys: Vec<(Caller, &[u8; 32])> = self
            .by_digest
            .iter()
            .map(|(digest, caller)| (*caller, digest))
            .collect();
        keys.sort_by_key(|(caller, digest)| (caller.0, **digest));
        let mut text = String::new();
        for (caller, digest) in keys {
            let Some(name) = self.name(caller) else {
                continue;
            };
            text.push_str(name);
            text.push(':');
            for byte in digest {
                // Writing to a String does not fail.
                let _ = write!(text, "{byte:02x}");
            }
            text.push('\n');
        }
        text
    }

    /// How many keys it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_digest.len()
    }

    /// Whether it holds none, and so refuses every request.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_digest.is_empty()
    }
}

/// The SHA-256 `hex` writes, in either case, if it is one.
fn digest_of(hex: &str) -> Option<[u8; 32]> {
    let hex = hex.as_bytes();
    if hex.len() != 64 {
        return None;
    }
    let mut digest = [0; 32];
    let (pairs, _) = hex.as_chunks::<2>();
    for (byte, [high, low]) in digest.iter_mut().zip(pairs) {
        let high = char::from(*high).to_digit(16)?;
        let low = char::from(*low).to_digit(16)?;
        // Two digits of 16 make a byte.
        *byte = u8::try_from(high * 16 + low).ok()?;
    }
    Some(digest)
}

/// Whether `name` can be a caller's: a Secret's data key's characters, and not too long.
fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MOST_NAME
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod tests;
