//! Consistent hashing: requests of one key sent to one endpoint, by every data plane alike
//! ([03 §6](../../docs/03-data-plane.md)).
//!
//! **Rendezvous hashing** (highest random weight): each endpoint is scored by the key and by
//! what names it ([`Pin`], a pod's by its UID), and the key's is the highest. There is no
//! table to make at a reload or to hold, the order endpoints are listed in is nothing to it,
//! and an endpoint that goes takes no key but its own with it, each to the endpoint that
//! scored next: which is where a key's requests go too while its own cannot take them
//! ([`crate::balance::hashed`]).
//!
//! Neither the key's hash nor the score is a secret or a defence: a client that can choose
//! its key can choose its endpoint, as it could by repeating a key it has seen go there.
//!
//! Pure: a request's fields, query and address are passed in.

// What is here is `pub` so that the benchmarks, which are a crate of their own, can name it.
#![cfg_attr(not(feature = "fuzzing"), allow(unreachable_pub))]

use crate::balance::{self, Candidates, Tried, Unkept};
use crate::persistence::Pin;
use edgerush_config::HashKey;
use edgerush_router::Fields;
use std::borrow::Cow;
use std::cell::Cell;
use std::net::IpAddr;
use std::sync::Arc;

/// SplitMix64's finaliser: every bit of what it gives hangs on every bit of what it is given.
const fn mixed(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// A key, hashed: the same for the same bytes in every data plane, of this version and the
/// next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Key(u64);

impl Key {
    /// The key `bytes` are.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        let mut hash = mixed(bytes.len() as u64);
        let (words, rest) = bytes.as_chunks::<8>();
        for word in words {
            hash = mixed(hash ^ u64::from_le_bytes(*word));
        }
        if !rest.is_empty() {
            let mut last = [0; 8];
            for (byte, said) in last.iter_mut().zip(rest) {
                *byte = *said;
            }
            hash = mixed(hash ^ u64::from_le_bytes(last));
        }
        Self(hash)
    }

    /// How `pin`'s endpoint scores for it: both are hashes already, so one multiplication,
    /// its two halves folded together, shares keys out as evenly as [`mixed`] would, at half
    /// the cost, for every endpoint of every request.
    fn score(self, pin: Pin) -> u64 {
        // The golden ratio's bits.
        const ODD: u128 = 0x9e37_79b9_7f4a_7c15;
        let product = u128::from(self.0 ^ pin.bits()) * ODD;
        // Its low half, and its high.
        (product as u64) ^ ((product >> 64) as u64)
    }
}

/// An upstream's consistent hash in one config: what its key is read from, and its
/// endpoints' pins.
#[derive(Debug)]
pub struct Hashing {
    source: HashKey,
    /// By position of the endpoint.
    pins: Box<[Pin]>,
}

impl Hashing {
    /// By `source`, among the endpoints `pins` names, by position.
    #[must_use]
    pub fn new(source: HashKey, pins: Vec<Pin>) -> Self {
        Self {
            source,
            pins: pins.into(),
        }
    }

    /// The key of a request of `fields` and `query`, as its endpoint is sent them, from the
    /// client at `client`: none where what it is read from is absent or empty, or, of a
    /// query parameter, does not decode.
    pub fn key(&self, fields: &impl Fields, query: Option<&str>, client: IpAddr) -> Option<Key> {
        match &self.source {
            HashKey::Header(name) => {
                let mut values = fields.values(name);
                let first = values.next()?;
                let mut whole = Cow::Borrowed(first);
                // Several fields are one list, however it was split (RFC 9110 §5.3).
                for value in values {
                    let whole = whole.to_mut();
                    whole.extend_from_slice(b", ");
                    whole.extend_from_slice(value);
                }
                (!whole.is_empty()).then(|| Key::of(&whole))
            }
            HashKey::QueryParameter(name) => {
                let value = edgerush_router::query::first(query?, name.as_bytes())?;
                (!value.is_empty()).then(|| Key::of(&value))
            }
            HashKey::Client => Some(match client.to_canonical() {
                IpAddr::V4(client) => Key::of(&client.octets()),
                IpAddr::V6(client) => Key::of(&client.octets()),
            }),
        }
    }

    /// How each endpoint scores for `key`, by position.
    pub fn scores(&self, key: Key) -> impl Iterator<Item = u64> + Clone + '_ {
        self.pins.iter().map(move |pin| key.score(*pin))
    }
}

/// Where a request to an upstream with a consistent hash went (03 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hashed {
    /// To its key's own endpoint.
    Own,
    /// To the next in line for its key: its own has as many requests in flight as its
    /// protection allows.
    Full,
    /// To the next in line for its key: its own fails its checks or was set aside.
    NotServing,
    /// Wherever the balancer chose: it has no key.
    NoKey,
    /// To the endpoint its client is pinned to by session persistence, whatever its key.
    Pinned,
}

impl Hashed {
    /// Each of them, in the order they are counted in.
    pub(crate) const ALL: [Self; 5] = [
        Self::Own,
        Self::Full,
        Self::NotServing,
        Self::NoKey,
        Self::Pinned,
    ];

    /// What the scrape calls it.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Own => "own",
            Self::Full => "full",
            Self::NotServing => "not_serving",
            Self::NoKey => "no_key",
            Self::Pinned => "pinned",
        }
    }
}

/// A request to an upstream with a consistent hash: its key, and where it went.
#[derive(Debug)]
pub struct Keyed {
    /// The upstream's, of the snapshot the request's endpoint is of.
    hashing: Arc<Hashing>,
    key: Option<Key>,
    /// Where its last pick sent it: until there is one, where its client is pinned.
    went: Cell<Hashed>,
}

impl Keyed {
    /// A request of `fields` and `query`, as they go on, from the client at `client`, to the
    /// upstream `hashing` is of.
    pub fn of(
        hashing: &Arc<Hashing>,
        fields: &impl Fields,
        query: Option<&str>,
        client: IpAddr,
    ) -> Self {
        Self {
            hashing: Arc::clone(hashing),
            key: hashing.key(fields, query, client),
            went: Cell::new(Hashed::Pinned),
        }
    }

    /// The same request, to the same upstream of a newer snapshot, whose hash is `hashing`:
    /// none if that reads its key from something else, which is not looked for again.
    #[must_use]
    pub fn on(&self, hashing: &Arc<Hashing>) -> Option<Self> {
        (self.hashing.source == hashing.source).then(|| Self {
            hashing: Arc::clone(hashing),
            key: self.key,
            went: Cell::new(Hashed::Pinned),
        })
    }

    /// Its key's endpoint among `candidates`, those in `tried` kept away from, where it has a
    /// key ([`balance::hashed`]); otherwise what `balanced` picks.
    pub fn pick(
        &self,
        candidates: &impl Candidates,
        tried: &Tried,
        balanced: impl FnOnce() -> Option<usize>,
    ) -> Option<usize> {
        let Some(key) = self.key else {
            self.went.set(Hashed::NoKey);
            return balanced();
        };
        let (at, passed) = balance::hashed(candidates, tried, self.hashing.scores(key))?;
        self.went.set(match passed {
            None => Hashed::Own,
            Some(Unkept::Full) => Hashed::Full,
            Some(Unkept::NotServing) => Hashed::NotServing,
        });
        Some(at)
    }

    /// Where it went.
    pub fn went(&self) -> Hashed {
        self.went.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderMap;
    use http::header::{HeaderName, HeaderValue};
    use proptest::prelude::*;

    const CLIENT: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7));

    fn pods(count: usize) -> Vec<Pin> {
        (0..count)
            .map(|n| Pin::of_pod(&format!("pod-{n}")))
            .collect()
    }

    /// Whose key it is, of `pins`, by position.
    fn own(pins: &[Pin], key: Key) -> usize {
        let scores: Vec<u64> = pins.iter().map(|pin| key.score(*pin)).collect();
        (0..pins.len()).max_by_key(|at| scores[*at]).unwrap()
    }

    fn header(values: &[&str]) -> Option<Key> {
        let mut fields = HeaderMap::new();
        for value in values {
            fields.append("x-tenant", HeaderValue::from_str(value).unwrap());
        }
        let source = HashKey::Header(HeaderName::from_static("x-tenant"));
        Hashing::new(source, Vec::new()).key(&fields, Some("x-tenant=query"), CLIENT)
    }

    fn parameter(query: &str) -> Option<Key> {
        let source = HashKey::QueryParameter("room".to_owned());
        Hashing::new(source, Vec::new()).key(&HeaderMap::new(), Some(query), CLIENT)
    }

    /// Every data plane, of this version and the next, sends a key to the same endpoint: the
    /// hash and the score may not change without most keys changing theirs in an upgrade.
    /// Worked out apart, in Python.
    #[test]
    fn a_key_and_its_scores_are_the_same_everywhere() {
        assert_eq!(Key::of(b"").0, 0x0000_0000_0000_0000);
        assert_eq!(Key::of(b"acme").0, 0x2351_cd05_aea5_1db6);
        assert_eq!(Key::of(b"0123456789abcdef").0, 0xb0a4_d402_1b9b_415a);
        assert_eq!(Key::of(b"0123456789abcdefg").0, 0xc15c_925a_6162_cd4c);
        let pod = Pin::of_pod("6e0c8a52-7f0b-4a43-9d4e-2f9f5c1b7a10");
        assert_eq!(Key::of(b"acme").score(pod), 0x20be_93d2_d323_9ca3);
    }

    #[test]
    fn a_header_is_a_key_as_the_list_it_is() {
        assert_eq!(header(&["acme"]), Some(Key::of(b"acme")));
        assert_eq!(header(&["a", "b"]), Some(Key::of(b"a, b")));
        assert_eq!(header(&["a, b"]), header(&["a", "b"]));
        assert_ne!(header(&["Acme"]), header(&["acme"]));
        assert_eq!(header(&[]), None);
        assert_eq!(header(&[""]), None);
    }

    #[test]
    fn a_query_parameter_is_a_key_by_its_first_decoded_value() {
        assert_eq!(parameter("a=1&room=42&room=43"), Some(Key::of(b"42")));
        assert_eq!(parameter("r%6fom=4%32"), Some(Key::of(b"42")));
        assert_eq!(parameter("room=a+b"), Some(Key::of(b"a b")));
        for none in ["", "room", "room=", "Room=42", "room=%4", "rooms=42"] {
            assert_eq!(parameter(none), None, "{none}");
        }
        let source = HashKey::QueryParameter("room".to_owned());
        let hashing = Hashing::new(source, Vec::new());
        assert_eq!(hashing.key(&HeaderMap::new(), None, CLIENT), None);
    }

    /// The client by its address, one kind of it however its connection writes it.
    #[test]
    fn a_client_is_a_key_by_its_address() {
        let hashing = Hashing::new(HashKey::Client, Vec::new());
        let of = |client: &str| hashing.key(&HeaderMap::new(), None, client.parse().unwrap());
        assert_eq!(of("203.0.113.7"), Some(Key::of(&[203, 0, 113, 7])));
        assert_eq!(of("::ffff:203.0.113.7"), of("203.0.113.7"));
        assert_ne!(of("203.0.113.8"), of("203.0.113.7"));
        assert_ne!(of("2001:db8::1"), of("2001:db8::2"));
    }

    /// Keys that differ in little, as tenants' numbers do, are shared out as evenly as chance
    /// has it: of 40,000 among 8, each has 5,000 give or take five of its deviations (66).
    #[test]
    fn keys_are_shared_out_evenly() {
        let pins = pods(8);
        for name in ["", "tenant-", "0123456789"] {
            let mut kept = [0_i32; 8];
            for n in 0..40_000 {
                kept[own(&pins, Key::of(format!("{name}{n}").as_bytes()))] += 1;
            }
            assert!(
                kept.iter().all(|kept| (kept - 5_000).abs() < 331),
                "{kept:?}"
            );
        }
    }

    /// A pod that goes moves its own keys alone, and evenly: a pod that comes takes its share
    /// and moves no other.
    #[test]
    fn only_a_changed_pods_keys_move() {
        let all = pods(8);
        let without: Vec<Pin> = all[..7].to_vec();
        let mut moved = [0_i32; 7];
        for n in 0..40_000 {
            let key = Key::of(format!("tenant-{n}").as_bytes());
            let (before, after) = (own(&all, key), own(&without, key));
            if before == 7 {
                moved[after] += 1;
            } else {
                assert_eq!(before, after);
            }
        }
        // About 5,000, 714 to each: five deviations are 134.
        assert!(
            moved.iter().all(|moved| (moved - 714).abs() < 134),
            "{moved:?}"
        );
    }

    #[test]
    fn a_reload_keeps_a_key_unless_it_is_read_from_something_else() {
        let by = |source: HashKey| Arc::new(Hashing::new(source, pods(2)));
        let header = |name| HashKey::Header(HeaderName::from_static(name));
        let mut fields = HeaderMap::new();
        fields.insert("x-tenant", HeaderValue::from_static("acme"));
        let keyed = Keyed::of(&by(header("x-tenant")), &fields, None, CLIENT);
        let again = keyed.on(&by(header("x-tenant"))).unwrap();
        assert_eq!(again.key, Some(Key::of(b"acme")));
        assert!(keyed.on(&by(header("x-other"))).is_none());
        assert!(keyed.on(&by(HashKey::Client)).is_none());
    }

    proptest! {
        /// The order endpoints are listed in is nothing to a key.
        #[test]
        fn a_keys_endpoint_is_the_same_in_any_order(
            key in proptest::collection::vec(any::<u8>(), 0..40),
            count in 1_usize..12,
            turn in 0_usize..12,
        ) {
            let pins = pods(count);
            let mut turned = pins.clone();
            turned.rotate_left(turn % count);
            let key = Key::of(&key);
            prop_assert_eq!(pins[own(&pins, key)], turned[own(&turned, key)]);
        }
    }
}
