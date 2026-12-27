//! The regular expressions of the routing contract: RE2-style syntax, matched in linear
//! time against the **whole** value — a path, a header value, a query parameter value.
//!
//! The engine behind the contract is a detail of this module and appears nowhere in the
//! crate's interface, so it can be replaced by anything that honours the contract.

use crate::hash::Keys;
use regex_automata::Input;
use regex_automata::meta::{BuildError, Cache, Config, Regex};
use regex_automata::util::syntax;
use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::BuildHasherDefault;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// The most memory one compiled regex may take. Far more than any sane pattern needs; a
/// pattern that repeats large groups a large number of times is refused.
const SIZE_LIMIT: usize = 256 * 1024;
/// What a compiled regex takes beside what the engine counts of it: 4.2 KiB of the heap for
/// every pattern measured, from `/a` to one near [`SIZE_LIMIT`], and its place in a config.
const BESIDE: usize = 5 * 1024;
/// The most memory the engine may use to speed up matching one regex, per thread that
/// matches it. Ordinary patterns take under 30 KiB. Going without only makes matching
/// slower, never wrong.
const CACHE_LIMIT: usize = 64 * 1024;
/// The most memory all the regexes a thread matches may take for matching, together, but
/// for the last to grow: over a hundred ordinary ones. Past it all of it is given up, and
/// each regex takes what it needs again as it is next matched.
const MOST_CACHED: usize = 4 * 1024 * 1024;

/// A compiled regular expression that matches whole values only: `/users/\d+` matches
/// `/users/42` but not `/users/42/edit`; whoever wants less writes `.*`. Case-sensitive
/// unless the pattern says otherwise (`(?i)`). A clone is the same one.
#[derive(Debug, Clone)]
pub(crate) struct WholeRegex(Arc<Compiled>);

#[derive(Debug)]
struct Compiled {
    regex: Regex,
    /// The pattern as it was written, which the engine does not keep.
    pattern: Box<str>,
    /// This one's alone in the process, for a thread to know its cache by: a cache is of
    /// use to the regex it was made for and no other.
    id: u64,
}

impl WholeRegex {
    /// Compiles `pattern`. No look-around and no backreferences, which is what makes
    /// linear-time matching possible; Unicode support is off, as in RE2's defaults, so
    /// `\d` and `\w` are the ASCII classes. The pattern itself has to be ASCII: the values
    /// it is matched against are (normalised paths) or should be (header values).
    pub(crate) fn new(pattern: &str) -> Result<Self, RegexError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        if !pattern.is_ascii() {
            return Err(RegexError::NotAscii);
        }
        // Bytes, not text: a header's value need not be UTF-8.
        let syntax = syntax::Config::new().unicode(false).utf8(false);
        // Read on its own first: a pattern such as `a)|(b` must not be able to close the
        // group that holds it to the whole value, and syntax errors should quote the user's
        // text.
        syntax::parse_with(pattern, &syntax)
            .map_err(|error| RegexError::Syntax(error.to_string()))?;
        let config = Config::new()
            .utf8_empty(false)
            .nfa_size_limit(Some(SIZE_LIMIT))
            .hybrid_cache_capacity(CACHE_LIMIT);
        let regex = Regex::builder()
            .configure(config)
            .syntax(syntax)
            .build(&format!("^(?:{pattern})$"))
            .map_err(|error| refused(&error))?;
        Ok(Self(Arc::new(Compiled {
            regex,
            pattern: pattern.into(),
            id: NEXT.fetch_add(1, Ordering::Relaxed),
        })))
    }

    /// Whether the whole of `value` matches. Never allocates once the engine has warmed
    /// up for this regex on this thread, until the thread's regexes together have taken
    /// [`MOST_CACHED`].
    pub(crate) fn is_match(&self, value: &[u8]) -> bool {
        thread_local! {
            static CACHES: RefCell<Caches> = RefCell::default();
        }
        CACHES.with_borrow_mut(|caches| caches.is_match(&self.0, value))
    }

    /// What it takes, near enough: the engine's own count leaves out what is of a size for
    /// every pattern ([`BESIDE`]).
    fn bytes(&self) -> usize {
        BESIDE + self.0.pattern.len() + self.0.regex.memory_usage()
    }

    /// The pattern as it was written.
    pub(crate) fn as_str(&self) -> &str {
        &self.0.pattern
    }
}

/// Why the engine would not compile a pattern that reads.
fn refused(error: &BuildError) -> RegexError {
    match (error.size_limit(), error.syntax_error()) {
        (Some(_), _) => RegexError::TooLarge,
        (None, Some(error)) => RegexError::Syntax(error.to_string()),
        (None, None) => RegexError::Syntax(error.to_string()),
    }
}

/// What one thread's regexes match with. The engine would keep as much for each regex and
/// thread, however many the config has; here a thread's share one bound, so that what a
/// config's patterns make a data plane hold does not grow with their number.
#[derive(Default)]
struct Caches {
    /// By [`Compiled::id`]. Those of regexes since dropped go with the rest.
    of: HashMap<u64, Box<Held>, BuildHasherDefault<Keys>>,
    /// What they take together.
    bytes: usize,
}

struct Held {
    cache: Cache,
    /// What it took when it was last used.
    bytes: usize,
}

impl Caches {
    fn is_match(&mut self, compiled: &Compiled, value: &[u8]) -> bool {
        let held = self.of.entry(compiled.id).or_insert_with(|| {
            Box::new(Held {
                cache: compiled.regex.create_cache(),
                bytes: 0,
            })
        });
        let matched = compiled
            .regex
            .is_match_with(&mut held.cache, &Input::new(value));
        let bytes = size_of::<Held>() + held.cache.memory_usage();
        self.bytes = self.bytes - held.bytes + bytes;
        held.bytes = bytes;
        if self.bytes > MOST_CACHED {
            *self = Self::default();
        }
        matched
    }
}

/// The regular expressions of one config, each compiled once however many matches name it: a
/// route is written once for each listener it is on, and one compiled regex can take
/// hundreds of kilobytes.
#[derive(Debug, Default)]
pub struct Regexes<'a> {
    of: HashMap<Box<str>, Result<WholeRegex, RegexError>>,
    /// What they take together.
    bytes: usize,
    room: Room<'a>,
    full: bool,
}

#[derive(Debug, Default)]
enum Room<'a> {
    /// For every one there is.
    #[default]
    All,
    /// For so many bytes of them.
    Within(usize),
    /// For none: what each takes is told, and it goes.
    None(&'a mut PatternSizes),
}

impl<'a> Regexes<'a> {
    /// Takes no more than `most` bytes, all together: one that would pass it is refused
    /// ([`RegexError::NoRoom`]), and so is every new one after it, uncompiled.
    #[must_use]
    pub fn within(most: usize) -> Self {
        Self {
            room: Room::Within(most),
            ..Self::default()
        }
    }

    /// For a config that is only checked: each is compiled where `sizes` does not know it,
    /// and none is kept, so what is built with them serves nothing.
    #[must_use]
    pub fn checked(sizes: &'a mut PatternSizes) -> Self {
        Self {
            room: Room::None(sizes),
            ..Self::default()
        }
    }

    /// Whether one was refused for want of room.
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.full
    }

    /// `pattern` compiled, now or before.
    pub(crate) fn get(&mut self, pattern: &str) -> Result<WholeRegex, RegexError> {
        let pattern = match &mut self.room {
            Room::None(sizes) => {
                sizes.bytes(pattern)?;
                // One stands for all.
                ""
            }
            Room::All | Room::Within(_) => pattern,
        };
        if let Some(compiled) = self.of.get(pattern) {
            return compiled.clone();
        }
        if self.full {
            return Err(RegexError::NoRoom);
        }
        let compiled = WholeRegex::new(pattern);
        if let Ok(compiled) = &compiled {
            self.bytes += compiled.bytes();
            if matches!(self.room, Room::Within(most) if self.bytes > most) {
                self.full = true;
                return Err(RegexError::NoRoom);
            }
        }
        self.of.insert(pattern.into(), compiled.clone());
        compiled
    }
}

/// What each pattern takes once compiled, as [`Regexes::within`] counts it, or why it is
/// refused: known from one config to the next, so that a pattern is compiled once to be
/// judged, and not each time anything about it changes.
#[derive(Debug, Default)]
pub struct PatternSizes(HashMap<Box<str>, Judged>);

#[derive(Debug)]
struct Judged {
    bytes: Result<usize, RegexError>,
    /// Whether it was asked of since those that were not were last forgotten.
    asked: bool,
}

impl PatternSizes {
    /// What `pattern` takes.
    ///
    /// # Errors
    ///
    /// Why it is refused by itself.
    pub fn bytes(&mut self, pattern: &str) -> Result<usize, RegexError> {
        if let Some(judged) = self.0.get_mut(pattern) {
            judged.asked = true;
            return judged.bytes.clone();
        }
        let bytes = WholeRegex::new(pattern).map(|compiled| compiled.bytes());
        let judged = Judged {
            bytes: bytes.clone(),
            asked: true,
        };
        self.0.insert(pattern.into(), judged);
        bytes
    }

    /// Forgets each pattern not asked of since this was last called.
    pub fn forget_unasked(&mut self) {
        self.0.retain(|_, judged| std::mem::take(&mut judged.asked));
    }
}

/// Why a regular expression was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegexError {
    /// Not valid RE2-style syntax; the text says what is wrong.
    #[error("invalid regular expression: {0}")]
    Syntax(String),
    /// Contains something other than ASCII.
    #[error("regular expression is not ASCII; write other characters percent-encoded")]
    NotAscii,
    /// Compiles to more than the size allowed for one pattern.
    #[error("regular expression is too large once compiled")]
    TooLarge,
    /// There is no room for it beside the others compiled ([`Regexes::within`]).
    #[error("no room for this regular expression beside the others")]
    NoRoom,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regex(pattern: &str) -> WholeRegex {
        WholeRegex::new(pattern).unwrap()
    }

    #[test]
    fn the_whole_value_must_match() {
        let user = regex(r"/users/\d+");
        assert!(user.is_match(b"/users/42"));
        assert!(!user.is_match(b"/users/42/edit"));
        assert!(!user.is_match(b"/x/users/42"));
        assert!(regex(r"/users/\d+(/.*)?").is_match(b"/users/42/edit"));
        assert!(regex(r".*/users/\d+").is_match(b"/x/users/42"));
    }

    #[test]
    fn anchors_the_user_writes_change_nothing() {
        let user = regex(r"^/users/\d+$");
        assert!(user.is_match(b"/users/42"));
        assert!(!user.is_match(b"/users/42/edit"));
    }

    #[test]
    fn every_branch_of_an_alternation_is_held_to_the_whole_value() {
        let either = regex("/a|/ab");
        assert!(either.is_match(b"/a"));
        assert!(either.is_match(b"/ab"));
        assert!(!either.is_match(b"/abc"));
        assert!(!either.is_match(b"/x/a"));
    }

    #[test]
    fn matching_is_case_sensitive_unless_the_pattern_says_otherwise() {
        assert!(!regex("/shop").is_match(b"/Shop"));
        assert!(regex("(?i)/shop").is_match(b"/SHOP"));
    }

    #[test]
    fn the_pattern_reads_back_as_it_was_written() {
        for pattern in [r"/users/\d+", "/a|/ab", r"^/x$", r"\)$", "(?i)a.*", ""] {
            assert_eq!(regex(pattern).as_str(), pattern);
        }
    }

    #[test]
    fn a_pattern_named_again_is_the_same_regex() {
        let mut regexes = Regexes::default();
        let first = regexes.get("/a+").unwrap();
        let again = regexes.get("/a+").unwrap();
        let other = regexes.get("/a*").unwrap();
        assert!(Arc::ptr_eq(&first.0, &again.0));
        assert!(Arc::ptr_eq(&first.0, &first.clone().0));
        assert!(!Arc::ptr_eq(&first.0, &other.0));
        assert!(!other.is_match(b"/b") && other.is_match(b"/"));
        // One refused is refused each time, for the same reason.
        let refused = regexes.get("(").err();
        assert!(matches!(refused, Some(RegexError::Syntax(_))));
        assert_eq!(regexes.get("(").err(), refused);
    }

    /// A pattern whose every match fills what one regex may take for it.
    fn hungry(n: usize) -> WholeRegex {
        regex(&format!("/[ab]*a[ab]{{16}}x{n}"))
    }

    fn a_thousand_letters() -> Vec<u8> {
        let mut state = 9_u64;
        let mut letter = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            if state >> 40 & 1 == 0 { b'a' } else { b'b' }
        };
        std::iter::once(b'/')
            .chain(std::iter::repeat_with(&mut letter).take(1_000))
            .collect()
    }

    #[test]
    fn what_a_thread_takes_to_match_is_bounded_however_many_the_regexes() {
        let value = a_thousand_letters();
        let mut caches = Caches::default();
        let mut most = 0;
        for n in 0..200 {
            assert!(!caches.is_match(&hungry(n).0, &value));
            let held: usize = caches.of.values().map(|held| held.bytes).sum();
            assert_eq!(caches.bytes, held);
            most = most.max(held);
        }
        assert!(most <= MOST_CACHED, "{most} bytes");
        // They would have taken several times as much, had each kept its own.
        assert!(most > MOST_CACHED / 2, "{most} bytes");
    }

    #[test]
    fn regexes_answer_the_same_however_their_caches_come_and_go() {
        let users = regex(r"/users/\d+");
        let either = regex("/a|/ab");
        let value = a_thousand_letters();
        let mut caches = Caches::default();
        let mut given_up = 0;
        for n in 0..200 {
            let before = caches.of.len();
            caches.is_match(&hungry(n).0, &value);
            given_up += usize::from(caches.of.len() < before);
            assert!(caches.is_match(&users.0, b"/users/42"));
            assert!(!caches.is_match(&users.0, b"/users/42/edit"));
            assert!(caches.is_match(&either.0, b"/ab"));
            assert!(!caches.is_match(&either.0, b"/users/42"));
        }
        assert!(given_up > 1, "given up {given_up} times");
    }

    #[test]
    fn those_with_no_room_for_them_are_refused_and_those_before_are_not() {
        let one = PatternSizes::default().bytes("/a+").unwrap();
        let mut regexes = Regexes::within(2 * one);
        assert!(regexes.get("/a+").is_ok());
        assert!(regexes.get("/b+").is_ok());
        assert!(!regexes.is_full());
        assert_eq!(regexes.get("/c+").err(), Some(RegexError::NoRoom));
        assert!(regexes.is_full());
        // Not even looked at, but those there are still named again.
        assert_eq!(regexes.get("(").err(), Some(RegexError::NoRoom));
        assert!(regexes.get("/a+").is_ok());
    }

    #[test]
    fn a_pattern_only_checked_is_judged_the_same_and_not_kept() {
        let mut sizes = PatternSizes::default();
        let mut regexes = Regexes::checked(&mut sizes);
        assert!(regexes.get("/a+").is_ok());
        assert!(regexes.get("/b+").is_ok());
        assert!(matches!(regexes.get("("), Err(RegexError::Syntax(_))));
        assert_eq!(regexes.of.len(), 1);
        assert_eq!(sizes.0.len(), 3);
        assert!(sizes.bytes("/a+").is_ok_and(|bytes| bytes > BESIDE));
    }

    #[test]
    fn a_pattern_no_longer_asked_of_is_forgotten() {
        let mut sizes = PatternSizes::default();
        for pattern in ["/a+", "("] {
            let _ = sizes.bytes(pattern);
        }
        sizes.forget_unasked();
        assert_eq!(sizes.0.len(), 2);
        let _ = sizes.bytes("(");
        sizes.forget_unasked();
        assert!(sizes.0.contains_key("(") && sizes.0.len() == 1);
    }

    #[test]
    fn values_that_are_not_text_are_matched_as_bytes() {
        assert!(regex("a.b").is_match(b"a\xffb"));
        assert!(!regex(r"a\wb").is_match(b"a\xffb"));
    }

    #[test]
    fn patterns_outside_the_contract_are_rejected() {
        // Broken syntax, an attempt to break out of the anchoring, and the two features
        // that cannot be matched in linear time: look-around and backreferences.
        for pattern in ["/a(", "/a)|(/b", "/a(?=b)", r"/(a)\1"] {
            assert!(
                matches!(WholeRegex::new(pattern), Err(RegexError::Syntax(_))),
                "{pattern:?}"
            );
        }
        assert_eq!(WholeRegex::new("/café").err(), Some(RegexError::NotAscii));
        assert_eq!(
            WholeRegex::new("(?:/[a-z]{1,500}){1,500}").err(),
            Some(RegexError::TooLarge)
        );
    }

    #[test]
    fn hostile_pattern_and_value_are_matched_in_linear_time() {
        // Catastrophic for a backtracking engine; a test that finishes is the assertion.
        let pattern = regex("/(a+)+b");
        let value = format!("/{}", "a".repeat(100_000));
        assert!(!pattern.is_match(value.as_bytes()));
    }
}
