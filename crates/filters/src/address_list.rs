//! Lists of client addresses, as ranges: what a rule's access is decided by (03 §5 in the
//! docs).
//!
//! A list is kept sorted, its ranges that touch or overlap made one, and searched by halves:
//! a list of the most it may have takes ten comparisons, where looking at each range in turn
//! would take a thousand of every request. IPv4's and IPv6's are kept apart, so that each
//! is compared at its own width.

use crate::forwarding::{AddressRange, ForwardingError, Span};
use std::net::IpAddr;

/// The most ranges one list may have: an office's, partners', webhook senders' and a CDN's
/// fit several times over. Lists of threats, longer and changing by the day, are not for a
/// config.
pub const MOST_RANGES: usize = 1024;

/// Addresses, as ranges of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressList {
    /// The first and last address of each range, in order, none touching the next.
    v4: Box<[(u32, u32)]>,
    v6: Box<[(u128, u128)]>,
}

impl AddressList {
    /// The addresses in any of `ranges` ([`AddressRange::new`]), in any order; they may
    /// overlap, as published lists do.
    ///
    /// # Errors
    ///
    /// [`AddressListError::Range`] for the first that is not a range,
    /// [`AddressListError::Empty`] for none, which could be read as every address or as no
    /// address, and [`AddressListError::TooMany`] for more than [`MOST_RANGES`].
    pub fn new<'a>(ranges: impl IntoIterator<Item = &'a str>) -> Result<Self, AddressListError> {
        let (mut v4, mut v6, mut count) = (Vec::new(), Vec::new(), 0);
        for text in ranges {
            count += 1;
            match AddressRange::new(text)?.span() {
                Span::V4(first, last) => v4.push((first, last)),
                Span::V6(first, last) => v6.push((first, last)),
            }
        }
        match count {
            0 => Err(AddressListError::Empty),
            1..=MOST_RANGES => Ok(Self {
                v4: merged(v4, |last| last.checked_add(1)),
                v6: merged(v6, |last| last.checked_add(1)),
            }),
            _ => Err(AddressListError::TooMany(count)),
        }
    }

    /// Whether `address` is in the list: an IPv4 one written as IPv6, as a dual-stack socket
    /// gives it, as the IPv4 one it is.
    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        match address.to_canonical() {
            IpAddr::V4(address) => holds(&self.v4, u32::from(address)),
            IpAddr::V6(address) => holds(&self.v6, u128::from(address)),
        }
    }
}

/// `ranges` in order, those that touch or overlap made one; `after` is the address after
/// one, none after the last there is.
fn merged<T: Copy + Ord>(mut ranges: Vec<(T, T)>, after: impl Fn(T) -> Option<T>) -> Box<[(T, T)]> {
    ranges.sort_unstable();
    let mut kept: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for (first, last) in ranges {
        match kept.last_mut() {
            Some((_, end)) if after(*end).is_none_or(|next| first <= next) => {
                *end = last.max(*end);
            }
            _ => kept.push((first, last)),
        }
    }
    kept.into()
}

/// Whether one of `ranges`, in order and apart, holds `address`: the last that starts no
/// later is the only one that can.
#[inline]
fn holds<T: Copy + Ord>(ranges: &[(T, T)], address: T) -> bool {
    ranges
        .partition_point(|(first, _)| *first <= address)
        .checked_sub(1)
        .and_then(|at| ranges.get(at))
        .is_some_and(|(_, last)| address <= *last)
}

/// Why a list of addresses cannot be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AddressListError {
    /// An entry that is not a range, or not written as one is.
    #[error(transparent)]
    Range(#[from] ForwardingError),
    /// No ranges.
    #[error("no ranges; a list has at least one, and every address is `0.0.0.0/0` and `::/0`")]
    Empty,
    /// More ranges than a list may have.
    #[error("{0} ranges; a list has at most 1024")]
    TooMany(usize),
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn list(ranges: &[&str]) -> AddressList {
        AddressList::new(ranges.iter().copied()).unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_list_holds_what_its_ranges_say_to_the_last_address() {
        let office = list(&["203.0.113.0/24", "198.51.100.7/32", "2001:db8:1::/48"]);
        for inside in [
            "203.0.113.0",
            "203.0.113.255",
            "198.51.100.7",
            "2001:db8:1::",
            "2001:db8:1:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert!(office.contains(ip(inside)), "{inside}");
        }
        for outside in [
            "203.0.112.255",
            "203.0.114.0",
            "198.51.100.6",
            "198.51.100.8",
            "2001:db8:0:ffff:ffff:ffff:ffff:ffff",
            "2001:db8:2::",
            "0.0.0.0",
            "::",
        ] {
            assert!(!office.contains(ip(outside)), "{outside}");
        }
    }

    /// Every IPv4 address says nothing of IPv6's, and the other way about: both are written
    /// to let everyone in.
    #[test]
    fn every_address_of_one_family_is_none_of_the_other() {
        let v4 = list(&["0.0.0.0/0"]);
        assert!(v4.contains(ip("0.0.0.0")) && v4.contains(ip("255.255.255.255")));
        assert!(!v4.contains(ip("::1")));
        let v6 = list(&["::/0"]);
        assert!(v6.contains(ip("::")));
        assert!(v6.contains(ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")));
        assert!(!v6.contains(ip("192.0.2.1")));
    }

    /// An IPv4 client of a dual-stack socket is compared as IPv4, and so is never let in, or
    /// kept out, by a range of IPv6.
    #[test]
    fn an_ipv4_client_of_a_dual_stack_socket_is_compared_as_ipv4() {
        let client = ip("::ffff:192.0.2.1");
        assert!(list(&["192.0.2.0/24"]).contains(client));
        assert!(!list(&["::/0"]).contains(client));
    }

    /// Ranges that overlap, touch or are said twice are one, whatever their order; those
    /// with an address between them are not.
    #[test]
    fn ranges_that_touch_or_overlap_are_one() {
        let one = list(&["10.0.0.0/8"]);
        assert_eq!(list(&["10.128.0.0/9", "10.0.0.0/9"]), one);
        assert_eq!(
            list(&["10.1.2.0/24", "10.0.0.0/8", "10.0.0.0/8", "10.9.0.0/16"]),
            one
        );
        let apart = list(&["10.0.0.0/32", "10.0.0.2/32"]);
        assert_eq!(apart.v4.len(), 2);
        assert!(!apart.contains(ip("10.0.0.1")));
        // The last address there is has none after it.
        let all = list(&["0.0.0.0/0", "255.255.255.255/32"]);
        assert_eq!(all, list(&["0.0.0.0/0"]));
        assert_eq!(list(&["::/0", "ff00::/8"]), list(&["::/0"]));
    }

    #[test]
    fn a_list_has_bounds() {
        let ranges = |count: usize| {
            let ranges: Vec<String> = (0..count)
                .map(|n| format!("10.{}.{}.0/24", n / 256, n % 256))
                .collect();
            AddressList::new(ranges.iter().map(String::as_str))
        };
        assert!(ranges(MOST_RANGES).is_ok());
        let problem = ranges(MOST_RANGES + 1).unwrap_err();
        assert_eq!(problem, AddressListError::TooMany(1025));
        assert_eq!(
            problem.to_string(),
            format!("1025 ranges; a list has at most {MOST_RANGES}")
        );
        assert_eq!(ranges(0), Err(AddressListError::Empty));
    }

    #[test]
    fn a_range_is_written_in_one_way_only() {
        for (written, said) in [
            (
                "10.1.2.3",
                "`10.1.2.3` is not an address range such as `10.0.0.0/8` or `2001:db8::/32`",
            ),
            (
                "10.1.2.3/8",
                "`10.1.2.3/8` has bits set past its prefix; the range is `10.0.0.0/8`",
            ),
            (
                "::ffff:10.0.0.0/104",
                "`::ffff:10.0.0.0/104` is IPv4 written as IPv6; write it as IPv4, which is how \
                 clients are compared",
            ),
        ] {
            let problem = AddressList::new(["192.0.2.0/24", written]).unwrap_err();
            assert_eq!(problem.to_string(), said);
        }
    }

    /// Ranges and addresses crowded into a few bits, so that they overlap, touch and miss by
    /// one; some at the top of their family, where no address comes after.
    fn a_range() -> impl Strategy<Value = String> {
        let top = prop_oneof![Just(0u32), Just(0xffff_ff00)];
        prop_oneof![
            (top.clone(), 0u32..256, 24u32..=32).prop_map(|(top, low, prefix)| {
                let kept = (top | low) & (u32::MAX << (32 - prefix));
                format!("{}/{prefix}", Ipv4Addr::from(kept))
            }),
            (top, 0u32..256, 120u32..=128).prop_map(|(top, low, prefix)| {
                let high = if top == 0 {
                    0x2001 << 112
                } else {
                    u128::MAX << 8
                };
                let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
                format!(
                    "{}/{prefix}",
                    Ipv6Addr::from((high | u128::from(low)) & mask)
                )
            }),
        ]
    }

    proptest! {
        /// The search comes to what looking at each range in turn does.
        #[test]
        fn the_search_agrees_with_looking_at_each_range(
            ranges in proptest::collection::vec(a_range(), 1..24),
        ) {
            let list = AddressList::new(ranges.iter().map(String::as_str)).unwrap();
            let each: Vec<AddressRange> =
                ranges.iter().map(|range| AddressRange::new(range).unwrap()).collect();
            for low in 0..256u32 {
                for address in [
                    IpAddr::V4(Ipv4Addr::from(low)),
                    IpAddr::V4(Ipv4Addr::from(0xffff_ff00 | low)),
                    IpAddr::V6(Ipv6Addr::from((0x2001 << 112) | u128::from(low))),
                    IpAddr::V6(Ipv6Addr::from((u128::MAX << 8) | u128::from(low))),
                ] {
                    prop_assert_eq!(
                        list.contains(address),
                        each.iter().any(|range| range.contains(address)),
                        "{} in {:?}", address, ranges
                    );
                }
            }
        }
    }
}
