//! Default-deny egress ([03 §6](../../../docs/03-data-plane.md), 09 §2): the addresses the
//! gateway never sends to, of those it discovers or resolves. A data plane holds its
//! upstreams' addresses to it, and the control plane the addresses it fetches an issuer's
//! keys from ([04 §4](../../../docs/04-control-plane.md)): the same rules, for the same
//! reasons. Addresses a config lists are the operator's own, and are not looked at.
//!
//! A pure crate: no I/O; the addresses of the pod, the API server and the gateway's other
//! pods and their Services are passed in.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Why an address is not sent to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Refusal {
    /// `0.0.0.0` or `::`, which reaches this host, or another of `0.0.0.0/8`, this network.
    Unspecified,
    /// This host's own.
    Loopback,
    /// On the link alone, a cloud's metadata service among them.
    LinkLocal,
    /// A group's, not one host's.
    Multicast,
    /// A cloud's metadata service, at an address that is not link-local.
    Metadata,
    /// One of the pod's own.
    Own,
    /// The API server's.
    ApiServer,
    /// One of the gateway's other pods: a data plane's, the control plane's or the
    /// rate-limiting service's; or one of their Services' addresses that lead to them.
    Gateway,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unspecified => "unspecified",
            Self::Loopback => "loopback",
            Self::LinkLocal => "link-local",
            Self::Multicast => "multicast",
            Self::Metadata => "a cloud's metadata service's",
            Self::Own => "one of the pod's own",
            Self::ApiServer => "the API server's",
            Self::Gateway => "one of the gateway's own",
        })
    }
}

impl Refusal {
    /// The name a metric's label gives it.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::Loopback => "loopback",
            Self::LinkLocal => "link_local",
            Self::Multicast => "multicast",
            Self::Metadata => "metadata",
            Self::Own => "own",
            Self::ApiServer => "api_server",
            Self::Gateway => "gateway",
        }
    }
}

/// The addresses that are this pod's in particular, beside the ranges no pod of the gateway
/// sends to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Denied {
    /// The pod's own addresses.
    pub own: Vec<IpAddr>,
    /// The API server's, as the pod is given it.
    pub api_server: Option<IpAddr>,
    /// The gateway's other pods' and their Services', as the control plane names them.
    pub gateway: Vec<IpAddr>,
}

impl Denied {
    /// Why `address` is not sent to, if it is not: an IPv4 address carried in IPv6 is
    /// looked at as the IPv4 address it is, whether IPv4-mapped, IPv4-compatible, under
    /// NAT64's well-known prefix, 6to4 or Teredo (the client's).
    #[must_use]
    pub fn refusal(&self, address: IpAddr) -> Option<Refusal> {
        let address = read_as(address);
        let ours = |ours: &IpAddr| read_as(*ours) == address;
        special(address)
            .or_else(|| self.own.iter().any(ours).then_some(Refusal::Own))
            .or_else(|| {
                self.api_server
                    .as_ref()
                    .is_some_and(ours)
                    .then_some(Refusal::ApiServer)
            })
            .or_else(|| self.gateway.iter().any(ours).then_some(Refusal::Gateway))
    }
}

/// Clouds' metadata services at IPv4 addresses that are not link-local: Alibaba Cloud's.
const METADATA_V4: [Ipv4Addr; 1] = [Ipv4Addr::new(100, 100, 100, 200)];

/// Clouds' metadata services at IPv6 addresses that are not link-local, beside AWS's
/// `fd00:ec2::/32` (`is_metadata_v6`): Google's and Oracle's, for IPv6-only machines.
const METADATA_V6: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254),
    Ipv6Addr::new(0xfd00, 0xc1, 0, 0, 0, 0, 0xa9fe, 0xa9fe),
];

/// Whether `v6` is a cloud's metadata service's. AWS keeps all of `fd00:ec2::/32` for its
/// instance services (metadata at `::254`, DNS and time beside it), so all of it is
/// refused, as Istio refuses it.
fn is_metadata_v6(v6: Ipv6Addr) -> bool {
    matches!(v6.segments(), [0xfd00, 0x0ec2, ..]) || METADATA_V6.contains(&v6)
}

/// Why no pod of the gateway sends to `address`, whoever it is, if none does.
fn special(address: IpAddr) -> Option<Refusal> {
    match address {
        // All of `0.0.0.0/8`, this network: Linux routes it since 5.3.
        IpAddr::V4(v4) if v4.octets()[0] == 0 => Some(Refusal::Unspecified),
        IpAddr::V4(v4) if v4.is_loopback() => Some(Refusal::Loopback),
        IpAddr::V4(v4) if v4.is_link_local() => Some(Refusal::LinkLocal),
        IpAddr::V4(v4) if v4.is_multicast() || v4.is_broadcast() => Some(Refusal::Multicast),
        IpAddr::V4(v4) if METADATA_V4.contains(&v4) => Some(Refusal::Metadata),
        IpAddr::V6(v6) if v6.is_unspecified() => Some(Refusal::Unspecified),
        IpAddr::V6(v6) if v6.is_loopback() => Some(Refusal::Loopback),
        IpAddr::V6(v6) if v6.is_unicast_link_local() => Some(Refusal::LinkLocal),
        IpAddr::V6(v6) if v6.is_multicast() => Some(Refusal::Multicast),
        IpAddr::V6(v6) if is_metadata_v6(v6) => Some(Refusal::Metadata),
        _ => None,
    }
}

/// `address`, or the IPv4 address it carries.
fn read_as(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => carried(v6).map_or(address, IpAddr::V4),
        IpAddr::V4(_) => address,
    }
}

/// The IPv4 address `v6` carries, where it is of a form that puts one at a place the form
/// fixes. A network-specific NAT64 prefix is not one: where it puts the address depends on
/// its length, which only the network knows.
fn carried(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let [a, b, c, d, e, f, g, h] = v6.segments();
    let last = Ipv4Addr::from((u32::from(g) << 16) | u32::from(h));
    match (a, b, c, d, e, f) {
        // IPv4-mapped.
        (0, 0, 0, 0, 0, 0xffff) => Some(last),
        // IPv4-compatible, but for `::` and `::1`, which are IPv6's own.
        (0, 0, 0, 0, 0, 0) if g != 0 || h > 1 => Some(last),
        // NAT64's well-known prefix, `64:ff9b::/96` (RFC 6052).
        (0x64, 0xff9b, 0, 0, 0, 0) => Some(last),
        // 6to4, `2002::/16` (RFC 3056): the address follows the prefix.
        (0x2002, ..) => Some(Ipv4Addr::from((u32::from(b) << 16) | u32::from(c))),
        // Teredo, `2001::/32` (RFC 4380): the client's address, its bits inverted, ends it.
        (0x2001, 0, ..) => Some(!last),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(address: &str) -> IpAddr {
        address.parse().unwrap()
    }

    #[test]
    fn the_special_ranges_are_refused_whichever_way_they_are_written() {
        let denied = Denied::default();
        for (address, why) in [
            ("0.0.0.0", Refusal::Unspecified),
            ("::", Refusal::Unspecified),
            ("127.0.0.1", Refusal::Loopback),
            ("127.255.0.9", Refusal::Loopback),
            ("::1", Refusal::Loopback),
            ("::ffff:127.0.0.1", Refusal::Loopback),
            ("169.254.169.254", Refusal::LinkLocal),
            ("::ffff:169.254.169.254", Refusal::LinkLocal),
            ("fe80::1", Refusal::LinkLocal),
            ("febf::1", Refusal::LinkLocal),
            ("224.0.0.1", Refusal::Multicast),
            ("239.255.255.250", Refusal::Multicast),
            ("255.255.255.255", Refusal::Multicast),
            ("ff02::1", Refusal::Multicast),
        ] {
            assert_eq!(denied.refusal(ip(address)), Some(why), "{address}");
        }
        for address in [
            "10.0.0.1",
            "192.0.2.1",
            "169.253.255.255",
            "169.255.0.1",
            "128.0.0.1",
            "1.0.0.0",
            "fd00::1",
            "fd00:10:244::5",
            "fec0::1",
            "2001:db8::1",
            "::ffff:10.0.0.1",
        ] {
            assert_eq!(denied.refusal(ip(address)), None, "{address}");
        }
    }

    #[test]
    fn all_of_this_network_is_unspecified() {
        let denied = Denied::default();
        for address in ["0.0.0.1", "0.1.2.3", "0.255.255.255", "::ffff:0.1.2.3"] {
            assert_eq!(
                denied.refusal(ip(address)),
                Some(Refusal::Unspecified),
                "{address}"
            );
        }
    }

    #[test]
    fn the_metadata_services_outside_link_local_are_refused() {
        let denied = Denied::default();
        for address in [
            "100.100.100.200",
            "::ffff:100.100.100.200",
            "fd00:ec2::254",
            "fd00:ec2::23",
            "fd00:ec2:ffff:ffff:ffff:ffff:ffff:ffff",
            "fd20:ce::254",
            "fd00:c1::a9fe:a9fe",
        ] {
            assert_eq!(
                denied.refusal(ip(address)),
                Some(Refusal::Metadata),
                "{address}"
            );
        }
        // Their neighbours are any other address.
        for address in [
            "100.100.100.199",
            "100.100.100.201",
            "fd00:ec1:ffff:ffff:ffff:ffff:ffff:ffff",
            "fd00:ec3::",
            "fd20:ce::253",
            "fd00:c1::a9fe:a9ff",
        ] {
            assert_eq!(denied.refusal(ip(address)), None, "{address}");
        }
    }

    #[test]
    fn ipv4_carried_in_ipv6_is_read_as_the_ipv4_it_is() {
        let denied = Denied::default();
        for (address, why) in [
            // IPv4-compatible.
            ("::127.0.0.1", Refusal::Loopback),
            ("::169.254.169.254", Refusal::LinkLocal),
            ("::0.1.2.3", Refusal::Unspecified),
            // NAT64's well-known prefix.
            ("64:ff9b::127.0.0.1", Refusal::Loopback),
            ("64:ff9b::a9fe:a9fe", Refusal::LinkLocal),
            ("64:ff9b::100.100.100.200", Refusal::Metadata),
            ("64:ff9b::224.0.0.1", Refusal::Multicast),
            // 6to4: the address follows the prefix.
            ("2002:7f00:1::", Refusal::Loopback),
            ("2002:a9fe:a9fe::1", Refusal::LinkLocal),
            ("2002:a9fe:a9fe:1:2:3:4:5", Refusal::LinkLocal),
            // Teredo: the client's address, its bits inverted, ends it.
            ("2001:0:4136:e378:8000:63bf:80ff:fffe", Refusal::Loopback),
            ("2001:0:4136:e378:8000:63bf:5601:5601", Refusal::LinkLocal),
        ] {
            assert_eq!(denied.refusal(ip(address)), Some(why), "{address}");
        }
        // IPv6's own meaning comes first: `::1` is not `0.0.0.1`.
        assert_eq!(denied.refusal(ip("::1")), Some(Refusal::Loopback));
        assert_eq!(denied.refusal(ip("::")), Some(Refusal::Unspecified));
        for address in [
            "::10.0.0.1",
            "64:ff9b::8.8.8.8",
            "64:ff9b::a00:1",
            "2002:808:808::1",
            "2001:0:4136:e378:8000:63bf:f7f7:f7f7",
            // A network-specific NAT64 prefix says nowhere where the address sits.
            "64:ff9b:1::a9fe:a9fe",
        ] {
            assert_eq!(denied.refusal(ip(address)), None, "{address}");
        }
    }

    #[test]
    fn whose_an_address_is_is_found_whichever_way_it_is_written() {
        let denied = Denied {
            own: vec![ip("10.244.0.5")],
            api_server: Some(ip("::ffff:10.96.0.1")),
            gateway: vec![ip("10.244.1.7")],
        };
        for (address, why) in [
            ("64:ff9b::10.244.0.5", Refusal::Own),
            ("2002:af4:5::", Refusal::Own),
            ("::10.96.0.1", Refusal::ApiServer),
            ("10.96.0.1", Refusal::ApiServer),
            ("2001:0:4136:e378:8000:63bf:f50b:fef8", Refusal::Gateway),
        ] {
            assert_eq!(denied.refusal(ip(address)), Some(why), "{address}");
        }
    }

    #[test]
    fn the_pods_own_and_the_api_servers_are_refused() {
        let denied = Denied {
            own: vec![ip("10.244.0.5"), ip("fd00:10:244::5")],
            api_server: Some(ip("10.96.0.1")),
            gateway: vec![ip("10.244.1.7")],
        };
        assert_eq!(denied.refusal(ip("10.244.0.5")), Some(Refusal::Own));
        assert_eq!(denied.refusal(ip("::ffff:10.244.0.5")), Some(Refusal::Own));
        assert_eq!(denied.refusal(ip("fd00:10:244::5")), Some(Refusal::Own));
        assert_eq!(denied.refusal(ip("10.96.0.1")), Some(Refusal::ApiServer));
        assert_eq!(denied.refusal(ip("10.244.1.7")), Some(Refusal::Gateway));
        assert_eq!(
            denied.refusal(ip("::ffff:10.244.1.7")),
            Some(Refusal::Gateway)
        );
        assert_eq!(denied.refusal(ip("10.244.0.6")), None);
        // A range is said before whose the address is.
        let looped = Denied {
            own: vec![ip("127.0.0.1")],
            api_server: None,
            gateway: Vec::new(),
        };
        assert_eq!(looped.refusal(ip("127.0.0.1")), Some(Refusal::Loopback));
    }
}
