//! Session persistence: a client kept on the endpoint its first request went to, by a cookie
//! that names it ([03 §6](../../docs/03-data-plane.md)).
//!
//! **The cookie names the endpoint, never its place in a list.** Its value is a [`Pin`], a
//! hash that every data plane works out alike, so that any of them, and any config, finds
//! the endpoint again, and one that has gone is found nowhere rather than mistaken for
//! another. It is not a secret and is no credential: a client that makes one up is sent to
//! an endpoint it could have been sent to anyway.
//!
//! Pure: a request's cookies are passed in, and what an answer is to say is handed back.

// What is here is `pub` so that the benchmarks, which are a crate of their own, can name it.
#![cfg_attr(not(feature = "fuzzing"), allow(unreachable_pub))]

use edgerush_config::SessionPersistence;
use http::HeaderValue;
use std::net::{IpAddr, SocketAddr};

/// How a cookie says which endpoint its client is pinned to: the first 64 bits of a SHA-256
/// of what names the endpoint, written as sixteen hexadecimal digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pin(u64);

impl Pin {
    /// How long one is, written.
    const LEN: usize = 16;

    /// The pin of the pod whose UID is `uid`, at whichever address and port: a name no other
    /// pod ever has, so that one given its address once it has gone is not taken for it.
    #[must_use]
    pub fn of_pod(uid: &str) -> Self {
        let mut hash = boring::sha::Sha256::new();
        // What is hashed says what it is, so that no two kinds of name hash alike.
        hash.update(b"pod\0");
        hash.update(uid.as_bytes());
        Self::first_of(hash)
    }

    /// The pin of the endpoint at `address`, for one that is no pod known by its UID.
    #[must_use]
    pub fn of_address(address: SocketAddr) -> Self {
        let mut hash = boring::sha::Sha256::new();
        hash.update(b"address\0");
        match address.ip() {
            IpAddr::V4(ip) => hash.update(&ip.octets()),
            IpAddr::V6(ip) => hash.update(&ip.octets()),
        }
        hash.update(&address.port().to_be_bytes());
        Self::first_of(hash)
    }

    fn first_of(hash: boring::sha::Sha256) -> Self {
        let [a, b, c, d, e, f, g, h, ..] = hash.finish();
        Self(u64::from_be_bytes([a, b, c, d, e, f, g, h]))
    }

    /// The hash it is.
    pub(crate) fn bits(self) -> u64 {
        self.0
    }

    /// As the cookie has it.
    fn written(self) -> [u8; Self::LEN] {
        let mut digits = [0; Self::LEN];
        for (at, digit) in digits.iter_mut().enumerate() {
            let nibble = (self.0 >> (60 - 4 * at)) as u8 & 0xf;
            *digit = match nibble {
                0..=9 => b'0' + nibble,
                _ => b'a' + nibble - 10,
            };
        }
        digits
    }

    /// The pin `value` is, if it is one as [`Self::written`] writes it and nothing else.
    fn read(value: &[u8]) -> Option<Self> {
        if value.len() != Self::LEN {
            return None;
        }
        value
            .iter()
            .try_fold(0, |read, digit| {
                let nibble = match digit {
                    b'0'..=b'9' => digit - b'0',
                    b'a'..=b'f' => digit - b'a' + 10,
                    _ => return None,
                };
                Some(read << 4 | u64::from(nibble))
            })
            .map(Self)
    }
}

/// The pins a request's cookies of one name say, in the order they came, the first
/// [`Self::MOST`]. A client has more than one where the cookie's path was changed while it
/// held the one before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pins {
    at: [Pin; Self::MOST],
    len: usize,
}

impl Pins {
    /// How many are read: past these a client is only making the gateway work.
    const MOST: usize = 4;

    /// The pins of the cookies called `name` in `fields`, each a `Cookie` field's value. One
    /// whose value is no pin is passed over: another's cookie of the same name, say.
    pub fn read<'a>(fields: impl Iterator<Item = &'a [u8]>, name: &[u8]) -> Self {
        let mut pins = Self {
            at: [Pin(0); Self::MOST],
            len: 0,
        };
        let said = fields
            .flat_map(|field| field.split(|&byte| byte == b';'))
            .filter_map(|pair| {
                let value = pair.trim_ascii().strip_prefix(name)?.strip_prefix(b"=")?;
                Pin::read(value)
            });
        for (slot, pin) in pins.at.iter_mut().zip(said) {
            *slot = pin;
            pins.len += 1;
        }
        pins
    }

    fn as_slice(&self) -> &[Pin] {
        self.at.get(..self.len).unwrap_or_default()
    }

    /// Whether there is none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// An upstream's session persistence in one config: its cookie, and its endpoints' pins.
#[derive(Debug)]
pub struct Persisting {
    /// What the cookie says before its pin: `<name>=`.
    before: Box<[u8]>,
    /// What it says after: its attributes, but `Secure`.
    after: Box<[u8]>,
    /// By position of the endpoint.
    pins: Box<[Pin]>,
    /// Each pin with the position of its endpoint, by pin: found by halving, since a client
    /// may make up pins, and an upstream have thousands of endpoints.
    by_pin: Box<[(Pin, usize)]>,
}

impl Persisting {
    /// For an upstream with `persistence`, whose endpoints are pinned as `pins` says, by
    /// position.
    #[must_use]
    pub fn new(persistence: &SessionPersistence, pins: Vec<Pin>) -> Self {
        let mut by_pin: Vec<(Pin, usize)> = pins
            .iter()
            .enumerate()
            .map(|(position, pin)| (*pin, position))
            .collect();
        by_pin.sort_unstable();
        // A pod at two addresses, one of each family, say, is found at its first position.
        by_pin.dedup_by_key(|(pin, _)| *pin);
        let age = persistence
            .max_age_seconds
            .map_or_else(String::new, |seconds| format!("; Max-Age={seconds}"));
        Self {
            before: format!("{}=", persistence.cookie).into_bytes().into(),
            after: format!("; Path={}{age}; HttpOnly; SameSite=Lax", persistence.path)
                .into_bytes()
                .into(),
            pins: pins.into(),
            by_pin: by_pin.into(),
        }
    }

    /// The position of the endpoint `pins` name: the first of them that is one of this
    /// upstream's.
    #[must_use]
    pub fn find(&self, pins: &Pins) -> Option<usize> {
        pins.as_slice().iter().find_map(|pin| {
            let found = self
                .by_pin
                .binary_search_by_key(pin, |(pin, _)| *pin)
                .ok()?;
            self.by_pin.get(found).map(|(_, position)| *position)
        })
    }

    /// Whether one of `pins` names the endpoint at `at`.
    #[must_use]
    pub fn names(&self, pins: &Pins, at: usize) -> bool {
        self.pins
            .get(at)
            .is_some_and(|pin| pins.as_slice().contains(pin))
    }

    /// The `Set-Cookie` that pins a client that sent `pins` to the endpoint at `at`,
    /// `Secure` if the client came by HTTPS; none if one of its pins says so already.
    #[must_use]
    pub fn set_cookie(&self, pins: &Pins, at: usize, secure: bool) -> Option<HeaderValue> {
        const SECURE: &[u8] = b"; Secure";
        let pin = self.pins.get(at)?;
        if self.names(pins, at) {
            return None;
        }
        let secure = if secure { SECURE } else { b"" };
        let parts = [&*self.before, &pin.written(), &self.after, secure];
        // A cookie's name and path the config was checked for, and digits: always a value.
        HeaderValue::from_maybe_shared(bytes::Bytes::from(parts.concat())).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::num::NonZeroU64;

    fn persistence(max_age: Option<u64>) -> SessionPersistence {
        SessionPersistence {
            cookie: "cart".to_owned(),
            path: "/shop".to_owned(),
            max_age_seconds: max_age.and_then(NonZeroU64::new),
        }
    }

    fn pin(address: &str) -> Pin {
        Pin::of_address(address.parse().unwrap())
    }

    fn written(pin: Pin) -> String {
        String::from_utf8(pin.written().to_vec()).unwrap()
    }

    fn read(cookies: &[&str]) -> Vec<Pin> {
        Pins::read(cookies.iter().map(|field| field.as_bytes()), b"cart")
            .as_slice()
            .to_vec()
    }

    /// Every data plane, of this version and the next, finds the same endpoint by a cookie:
    /// what a pin is may not change without the cookies out there naming nothing.
    #[test]
    fn a_pin_is_the_same_everywhere() {
        // printf 'address\0\x0a\x00\x00\x01\x00\x50' | sha256sum
        assert_eq!(written(pin("10.0.0.1:80")), "fe841fd234b027cf");
        assert_eq!(written(pin("[2001:db8::1]:80")), "b5aaf18100ba6b29");
        // The same of `pod\0` and the UID.
        let pod = Pin::of_pod("6e0c8a52-7f0b-4a43-9d4e-2f9f5c1b7a10");
        assert_eq!(written(pod), "74e96691ff1275bc");
    }

    #[test]
    fn a_pin_is_of_the_address_and_the_port() {
        let pins = [pin("10.0.0.1:80"), pin("10.0.0.1:81"), pin("10.0.0.2:80")];
        assert!(pins[0] != pins[1] && pins[0] != pins[2] && pins[1] != pins[2]);
    }

    #[test]
    fn only_a_whole_pin_under_the_whole_name_is_read() {
        let one = written(Pin(1));
        assert_eq!(read(&[&format!("cart={one}")]), [Pin(1)]);
        assert_eq!(
            read(&[&format!("a=b; cart={one} ;c")]),
            [Pin(1)],
            "among others"
        );
        for other in [
            String::new(),
            ";;=;".to_owned(),
            "cart".to_owned(),
            "cart=".to_owned(),
            format!("Cart={one}"),
            format!("cart2={one}"),
            format!("xcart={one}"),
            format!("cart=\"{one}\""),
            format!("cart={one}0"),
            format!("cart={}", &one[1..]),
            "cart=000000000000000G".to_owned(),
            "cart=000000000000000A".to_owned(),
            "cart=+00000000000000a".to_owned(),
        ] {
            assert_eq!(read(&[&other]), [], "{other}");
        }
    }

    #[test]
    fn the_first_four_pins_are_read_in_order() {
        let cookies: Vec<String> = (1..=6)
            .map(|pin| format!("cart=no; cart={}", written(Pin(pin))))
            .collect();
        let cookies: Vec<&str> = cookies.iter().map(String::as_str).collect();
        assert_eq!(read(&cookies), [Pin(1), Pin(2), Pin(3), Pin(4)]);
        assert_eq!(read(&[&cookies.join("; ")]), read(&cookies));
    }

    #[test]
    fn the_first_pin_that_names_an_endpoint_finds_it() {
        let addresses = ["10.0.0.3:80", "10.0.0.1:80", "10.0.0.2:80"];
        let persisting = Persisting::new(&persistence(None), addresses.map(pin).to_vec());
        let find = |cookies: &[Pin]| {
            let cookies: Vec<String> = cookies
                .iter()
                .map(|pin| format!("cart={}", written(*pin)))
                .collect();
            persisting.find(&Pins::read(
                cookies.iter().map(|field| field.as_bytes()),
                b"cart",
            ))
        };
        for (position, address) in addresses.iter().enumerate() {
            assert_eq!(find(&[pin(address)]), Some(position));
        }
        let gone = pin("10.0.0.9:80");
        assert_eq!(find(&[gone, pin(addresses[2]), pin(addresses[0])]), Some(2));
        assert_eq!(find(&[gone]), None);
        assert_eq!(find(&[]), None);
    }

    #[test]
    fn a_cookie_is_said_only_to_a_client_not_yet_pinned_there() {
        let addresses = ["10.0.0.1:80", "10.0.0.2:80"];
        let pins = addresses.map(pin).to_vec();
        let session = Persisting::new(&persistence(None), pins.clone());
        let kept = Persisting::new(&persistence(Some(3600)), pins);
        let first = written(pin(addresses[0]));
        let has = |cookies: &str| Pins::read([cookies.as_bytes()].into_iter(), b"cart");

        assert_eq!(
            session.set_cookie(&has(""), 0, false).unwrap(),
            format!("cart={first}; Path=/shop; HttpOnly; SameSite=Lax").as_str()
        );
        assert_eq!(
            kept.set_cookie(&has(""), 0, true).unwrap(),
            format!("cart={first}; Path=/shop; Max-Age=3600; HttpOnly; SameSite=Lax; Secure")
                .as_str()
        );
        let pinned = has(&format!("cart={first}"));
        assert_eq!(session.set_cookie(&pinned, 0, false), None);
        assert!(session.set_cookie(&pinned, 1, false).is_some(), "moved");
        assert_eq!(session.set_cookie(&has(""), 2, false), None, "no endpoint");
    }

    proptest! {
        #[test]
        fn a_pin_reads_back_as_written(pin in any::<u64>()) {
            prop_assert_eq!(Pin::read(&Pin(pin).written()), Some(Pin(pin)));
        }

        /// Whatever a client sends is read without a panic, and what is read is said again
        /// in what came.
        #[test]
        fn any_cookie_is_read(field in proptest::collection::vec(any::<u8>(), 0..200)) {
            let pins = Pins::read([field.as_slice()].into_iter(), b"c");
            for pin in pins.as_slice() {
                let said = pin.written();
                prop_assert!(field.windows(said.len()).any(|window| window == said));
            }
        }

        /// Finding by halving is finding by looking at each.
        #[test]
        fn an_endpoint_is_found_as_a_plain_search_finds_it(
            pins in proptest::collection::vec(0_u64..12, 0..12),
            asked in proptest::collection::vec(0_u64..14, 0..4),
        ) {
            let pins: Vec<Pin> = pins.into_iter().map(Pin).collect();
            let field: String = asked
                .iter()
                .map(|pin| format!("cart={};", written(Pin(*pin))))
                .collect();
            let plain = asked
                .iter()
                .find_map(|asked| pins.iter().position(|pin| *pin == Pin(*asked)));
            let persisting = Persisting::new(&persistence(None), pins);
            let read = Pins::read([field.as_bytes()].into_iter(), b"cart");
            prop_assert_eq!(persisting.find(&read), plain);
        }
    }
}
