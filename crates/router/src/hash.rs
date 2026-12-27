//! The hash map the indexes are built on.

use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, BuildHasherDefault, Hasher};

/// A map from bytes, built once and then looked up in, by an unseeded hash instead of the
/// randomly seeded default: a pure crate takes no randomness, and benchmarks that count
/// instructions need identical runs.
///
/// Seeding defends against keys chosen to collide. A request chooses none here, its host or
/// path being only looked up, but the keys are of routes, which any namespace may write:
/// 40,000 paths made to share a hash took three seconds to index, on every pod that compiles
/// the config, and 70 µs to look up. So a map whose keys crowd together is not hashed at all
/// but kept in order, and searched by halves: some twenty comparisons at the most.
#[derive(Debug)]
pub(crate) enum Map<V> {
    Hashed(HashMap<Box<[u8]>, V, BuildHasherDefault<Keys>>),
    /// By key, in order.
    Sorted(Box<[(Box<[u8]>, V)]>),
}

impl<V> Default for Map<V> {
    fn default() -> Self {
        Self::Hashed(HashMap::default())
    }
}

impl<V> Map<V> {
    #[inline]
    pub(crate) fn get(&self, key: &[u8]) -> Option<&V> {
        match self {
            Self::Hashed(map) => map.get(key),
            Self::Sorted(entries) => Self::search(entries, key),
        }
    }

    /// Kept out of [`Map::get`], which is inlined for the maps there usually are.
    #[cold]
    fn search<'a>(entries: &'a [(Box<[u8]>, V)], key: &[u8]) -> Option<&'a V> {
        let at = entries
            .binary_search_by(|(theirs, _)| (**theirs).cmp(key))
            .ok()?;
        entries.get(at).map(|(_, value)| value)
    }

    pub(crate) fn is_empty(&self) -> bool {
        match self {
            Self::Hashed(map) => map.is_empty(),
            Self::Sorted(entries) => entries.is_empty(),
        }
    }
}

impl<V> From<BTreeMap<Box<[u8]>, V>> for Map<V> {
    fn from(entries: BTreeMap<Box<[u8]>, V>) -> Self {
        if crowded(entries.keys()) {
            Self::Sorted(entries.into_iter().collect())
        } else {
            Self::Hashed(entries.into_iter().collect())
        }
    }
}

/// How many slots of its table a hash map looks at together.
const TOGETHER: usize = 16;
/// The most keys that may belong in the same [`TOGETHER`] slots, which have room for at most
/// 14 of an even spread's: far more than chance has there.
const MOST_TOGETHER: usize = 128;

/// Whether so many of `keys` belong in one part of the table a hash map makes for them that
/// they would be looked at one after the other: they share a hash, or the low bits of it that
/// say where a key goes.
fn crowded<'a>(keys: impl ExactSizeIterator<Item = &'a Box<[u8]>>) -> bool {
    if keys.len() <= MOST_TOGETHER {
        return false;
    }
    // As the map sizes its table: a power of two, an eighth of it empty at the least.
    let slots = (keys.len() * 8 / 7).next_power_of_two();
    let mut parts = vec![0_usize; slots / TOGETHER];
    let hasher = BuildHasherDefault::<Keys>::default();
    keys.into_iter().any(|key| {
        let slot = usize::try_from(hasher.hash_one(key) % slots as u64).unwrap_or_default();
        parts.get_mut(slot / TOGETHER).is_some_and(|part| {
            *part += 1;
            *part > MOST_TOGETHER
        })
    })
}

/// Hashes a key eight bytes at a time with a rotate, an exclusive or and a multiply each,
/// the scheme of rustc's `FxHasher`. A keyed hash would buy nothing here (see [`Map`]), and
/// is several times the work on every lookup a request makes.
#[derive(Debug, Default)]
pub(crate) struct Keys(u64);

/// An odd constant whose bits are well mixed: what the multiply spreads each word with.
const MIX: u64 = 0xf135_7aea_2e62_a9c5;

impl Keys {
    fn add(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(MIX);
    }
}

impl Hasher for Keys {
    fn write(&mut self, bytes: &[u8]) {
        let (words, tail) = bytes.as_chunks::<8>();
        for word in words {
            self.add(u64::from_le_bytes(*word));
        }
        if !tail.is_empty() {
            // Padded with zeroes; the length a slice is hashed with tells a key from the
            // same key padded.
            let mut last = [0; 8];
            last[..tail.len()].copy_from_slice(tail);
            self.add(u64::from_le_bytes(last));
        }
    }

    fn write_usize(&mut self, number: usize) {
        self.add(number as u64);
    }

    fn finish(&self) -> u64 {
        // A multiply mixes upwards only, so its low bits are its weakest; the map files
        // entries by the low bits, and turning the word brings the well mixed high ones down.
        self.0.rotate_left(26)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::HashSet;

    fn hash(key: &[u8]) -> u64 {
        BuildHasherDefault::<Keys>::default().hash_one(key)
    }

    /// Paths of 16 bytes that share one hash: the second word undoes the first's.
    fn colliding(count: usize) -> Vec<Box<[u8]>> {
        const LETTERS: &[u8; 64] =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
        let after = |word: u64| {
            let mut keys = Keys::default();
            keys.write_usize(16);
            keys.add(word);
            keys.0.rotate_left(5)
        };
        let mut found = Vec::new();
        for n in 0_u64.. {
            let mut first = *b"/.......";
            for (at, byte) in first.iter_mut().enumerate().skip(1) {
                *byte = LETTERS[(n >> (6 * (at - 1)) & 63) as usize];
            }
            let second = after(u64::from_le_bytes(first)) ^ 0x1234_5678_9abc_def0;
            found.push([first, second.to_le_bytes()].concat().into());
            if found.len() == count {
                break;
            }
        }
        found
    }

    fn map_of(keys: impl IntoIterator<Item = Box<[u8]>>) -> Map<usize> {
        let entries: BTreeMap<_, _> = keys.into_iter().zip(0..).collect();
        entries.into()
    }

    #[test]
    fn keys_made_to_collide_are_searched_and_not_hashed() {
        let keys = colliding(5_000);
        let hashes: HashSet<u64> = keys.iter().map(|key| hash(key)).collect();
        assert_eq!(hashes.len(), 1);
        let map = map_of(keys.clone());
        assert!(matches!(map, Map::Sorted(_)));
        for (at, key) in keys.iter().enumerate() {
            assert_eq!(map.get(key), Some(&at));
        }
        assert_eq!(map.get(b"/not/one/of/them"), None);
        // So are those whose hashes differ, but not in what says where a key goes.
        let near: Vec<Box<[u8]>> = (0_u32..)
            .map(|n| format!("/{n}").into_bytes().into_boxed_slice())
            .filter(|key| hash(key) % 1024 < 16)
            .take(500)
            .collect();
        assert!(matches!(map_of(near), Map::Sorted(_)));
    }

    #[test]
    fn keys_a_config_would_have_are_hashed() {
        for count in [0, 1, 128, 129, 1_000, 50_000] {
            for name in [
                |n: usize| format!("/pages/page-{n}.html"),
                |n: usize| format!("/{n}"),
                |n: usize| format!("service-{n:08}.example.com"),
                |n: usize| format!("/api/v1/tenants/{n:x}/orders"),
            ] {
                let keys = (0..count).map(|n| name(n).into_bytes().into_boxed_slice());
                let map = map_of(keys);
                assert!(matches!(map, Map::Hashed(_)), "{count} of {}", name(1));
                assert_eq!(map.is_empty(), count == 0);
            }
        }
    }

    proptest! {
        /// However it is kept, a map has what it was made of and nothing else.
        #[test]
        fn a_map_has_what_it_was_made_of(
            keys in prop::collection::btree_set(prop::collection::vec(any::<u8>(), 0..20), 0..40),
            others in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..20), 0..10),
        ) {
            let entries: Vec<(Box<[u8]>, usize)> =
                keys.iter().map(|key| key.clone().into()).zip(0..).collect();
            let hashed = Map::Hashed(entries.iter().cloned().collect());
            let sorted = Map::Sorted(entries.iter().cloned().collect());
            for key in keys.iter().chain(&others) {
                let expected = keys.iter().position(|theirs| theirs == key);
                prop_assert_eq!(hashed.get(key).copied(), expected);
                prop_assert_eq!(sorted.get(key).copied(), expected);
            }
        }
    }

    /// A map looks a key up by a slice and stores it boxed; both must hash alike.
    #[test]
    fn a_key_hashes_the_same_however_it_is_held() {
        for key in [
            &b""[..],
            b"a",
            b"example.com",
            b"a-name-longer-than-sixteen-bytes",
        ] {
            let boxed: Box<[u8]> = key.into();
            assert_eq!(
                BuildHasherDefault::<Keys>::default().hash_one(&boxed),
                hash(key),
                "{key:?}"
            );
        }
    }

    /// Bytes past the end of a key are not the key: a padded tail must not make them equal.
    #[test]
    fn a_key_does_not_hash_as_its_padded_self() {
        for (short, long) in [
            (&b""[..], &b"\0"[..]),
            (b"ab", b"ab\0"),
            (b"abcdefgh", b"abcdefgh\0"),
        ] {
            assert_ne!(hash(short), hash(long), "{short:?}");
        }
    }

    /// Keys as configs have them — host names and path segments that differ in a few
    /// characters — land apart both in the bits the map files entries by and in the top
    /// seven it tells them apart with.
    #[test]
    fn keys_a_config_would_have_hash_apart() {
        let mut keys: Vec<Vec<u8>> = Vec::new();
        for i in 0..512 {
            keys.push(format!("service-{i}.example.com").into_bytes());
            keys.push(format!("{i}").into_bytes());
            keys.push(format!("v{i}").into_bytes());
        }
        let hashes: Vec<u64> = keys.iter().map(|key| hash(key)).collect();
        let whole: HashSet<u64> = hashes.iter().copied().collect();
        assert_eq!(whole.len(), keys.len(), "whole hashes collide");
        // 1,536 keys in 2,048 buckets: an even spread leaves about 55% of them used.
        let buckets: HashSet<u64> = hashes.iter().map(|hash| hash & 2047).collect();
        assert!(buckets.len() > 900, "{} buckets used", buckets.len());
        let tags: HashSet<u64> = hashes.iter().map(|hash| hash >> 57).collect();
        assert_eq!(tags.len(), 128, "{} of 128 tags used", tags.len());
    }
}
