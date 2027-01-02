//! Where a `udp` listener's sessions go and why
//! ([22 §4](../../../docs/22-explain-and-test.md)): the listener's one UDP route, whose
//! backends a new client's first datagram picks from by weight, as the proxy picks it
//! ([24 §3](../../../docs/24-udp-proxying.md)); or, where nothing can be carried, why every
//! datagram is dropped, by the name the metrics give it.

use crate::connected::refusal;
use crate::explained::{Snapshot, Unexplained, access_said, field};
use edgerush_config::{AccessRefusal, Backend, CompiledListener, L4Route, Protocol, UdpRoute};
use std::net::IpAddr;

/// What becomes of the datagrams a `udp` listener is sent.
#[derive(Debug)]
pub struct Datagrams<'s> {
    snapshot: &'s Snapshot,
    listener: &'s CompiledListener,
    route: Option<&'s L4Route>,
    /// The client, where the request says it.
    client: Option<IpAddr>,
    /// Why its route refuses the client, if it does.
    access: Option<AccessRefusal>,
}

impl Snapshot {
    /// Decides what becomes of the datagrams sent to `listener`, a `udp` one, from
    /// `client`: its route alone decides, whoever the client but where the route says which
    /// may reach it.
    ///
    /// # Errors
    ///
    /// For a listener that is not `udp`, or a route that needs a client not said.
    pub fn explain_datagrams<'s>(
        &'s self,
        listener: &'s CompiledListener,
        client: Option<IpAddr>,
    ) -> Result<Datagrams<'s>, Unexplained> {
        if listener.protocol != Protocol::Udp {
            return Err(Unexplained::NotUdp(listener.name.clone()));
        }
        let route = listener.udp.as_ref();
        let access = refusal(route, client)?;
        Ok(Datagrams {
            snapshot: self,
            listener,
            route,
            client,
            access,
        })
    }
}

impl<'s> Datagrams<'s> {
    /// The route sessions go by, by name.
    #[must_use]
    pub fn route(&self) -> Option<&'s str> {
        self.route.map(|route| route.name.as_str())
    }

    /// The route's backends as the config states them; none without a route.
    #[must_use]
    pub fn backends(&self) -> &'s [Backend] {
        self.stated().map_or(&[], |route| route.backends.as_slice())
    }

    /// The route as the config states it.
    fn stated(&self) -> Option<&'s UdpRoute> {
        let name = self.route()?;
        let routes = &self.snapshot.config.udp_routes;
        routes.iter().find(|route| route.name == name)
    }

    /// Why every datagram is dropped, by the name the metrics give it: `access_denied`,
    /// `access_not_allowed` or `access_invalid` for a client the route refuses, `no_route` for a
    /// listener no route serves, `invalid_backend` for a route with no valid backend that
    /// has a share; `None` where sessions are made, if only for the share an invalid
    /// backend drops.
    #[must_use]
    pub fn dropped(&self) -> Option<&'static str> {
        if let Some(refusal) = self.access {
            return Some(refusal.reason());
        }
        match self.route {
            None => Some("no_route"),
            Some(route) if route.backends.upstreams().next().is_none() => Some("invalid_backend"),
            Some(_) => None,
        }
    }

    /// The explanation, as text.
    #[must_use]
    pub fn text(&self) -> String {
        let from = self
            .client
            .map(|client| format!("  from {client}"))
            .unwrap_or_default();
        let mut lines = vec![format!("{} (udp){from}", self.listener.name), String::new()];
        match self.route() {
            Some(route) => lines.push(format!("→ {route}  the listener's one route")),
            None => lines.push("  no route serves this listener".to_owned()),
        }
        lines.push(String::new());
        if let Some(route) = self.route() {
            field(&mut lines, "route", vec![route.to_owned()]);
        }
        let access = self.stated().and_then(|route| route.access.as_ref());
        if let (Some(access), Some(client)) = (access, self.client) {
            let said = access_said(&self.snapshot.config, access, client);
            field(&mut lines, "access", said);
        }
        match self.dropped() {
            Some(reason) => field(&mut lines, "dropped", vec![reason.to_owned()]),
            None => {
                let backends: Vec<String> =
                    self.backends().iter().map(ToString::to_string).collect();
                field(&mut lines, "backends", vec![backends.join(", ")]);
            }
        }
        let mut text = lines.join("\n");
        text.push('\n');
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `udp` listeners: one served by a weighted route, one by a route whose one backend is
    /// invalid, one by a route whose every weight is 0, one no route serves; a `tcp` one.
    const CONFIG: &str = r#"
listeners:
  dns: { address: "[::]:53", protocol: udp }
  gone: { address: "[::]:54", protocol: udp }
  idle: { address: "[::]:55", protocol: udp }
  bare: { address: "[::]:56", protocol: udp }
  db: { address: "[::]:5432", protocol: tcp, proxy_protocol: off }
routes: []
tcp_routes:
  - { name: postgres, listeners: [db], backends: [{ upstream: pg, weight: 1 }] }
udp_routes:
  - { name: resolvers, listeners: [dns], backends: [{ upstream: dns-a, weight: 3 }, { upstream: dns-b, weight: 1 }, { upstream: dns-old, weight: 0 }] }
  - { name: missing, listeners: [gone], backends: [{ invalid: "Service shop/dns does not exist", weight: 1 }] }
  - { name: kept, listeners: [idle], backends: [{ upstream: dns-a, weight: 0 }] }
upstreams:
  dns-a: { protocol: udp, load_balancer: p2c, endpoints: { listed: [] } }
  dns-b: { protocol: udp, load_balancer: p2c, endpoints: { listed: [] } }
  dns-old: { protocol: udp, load_balancer: p2c, endpoints: { listed: [] } }
  pg: { load_balancer: p2c, endpoints: { listed: [] } }
"#;

    fn snapshot() -> Snapshot {
        Snapshot::new(serde_saphyr::from_str(CONFIG).unwrap()).unwrap()
    }

    /// The text for datagrams to `listener`.
    fn explained(listener: &str) -> String {
        let snapshot = snapshot();
        let listener = snapshot.listener(listener).unwrap();
        snapshot.explain_datagrams(listener, None).unwrap().text()
    }

    #[test]
    fn a_udp_listeners_sessions_go_by_its_one_route() {
        assert_eq!(
            explained("dns"),
            "\
dns (udp)

→ resolvers  the listener's one route

route     resolvers
backends  dns-a (weight 3), dns-b (weight 1), dns-old (weight 0)
"
        );
    }

    #[test]
    fn datagrams_with_no_route_or_no_backend_are_dropped() {
        assert_eq!(
            explained("bare"),
            "\
bare (udp)

  no route serves this listener

dropped   no_route
"
        );
        // A route whose one backend is invalid, or whose every weight is 0, makes no
        // session: each datagram is dropped.
        assert_eq!(
            explained("gone"),
            "\
gone (udp)

→ missing  the listener's one route

route     missing
dropped   invalid_backend
"
        );
        assert_eq!(
            explained("idle"),
            "\
idle (udp)

→ kept  the listener's one route

route     kept
dropped   invalid_backend
"
        );
    }

    #[test]
    fn what_a_test_reads_of_datagrams_is_their_route_backends_and_drop() {
        let snapshot = snapshot();
        let dns = snapshot.listener("dns").unwrap();
        let sessions = snapshot.explain_datagrams(dns, None).unwrap();
        assert_eq!(sessions.route(), Some("resolvers"));
        let backends: Vec<(&str, u32)> = sessions
            .backends()
            .iter()
            .map(|backend| {
                (
                    backend.upstream.as_deref().unwrap_or_default(),
                    backend.weight,
                )
            })
            .collect();
        assert_eq!(backends, [("dns-a", 3), ("dns-b", 1), ("dns-old", 0)]);
        assert_eq!(sessions.dropped(), None);
        let bare = snapshot.listener("bare").unwrap();
        let none = snapshot.explain_datagrams(bare, None).unwrap();
        assert_eq!((none.route(), none.dropped()), (None, Some("no_route")));
        assert!(none.backends().is_empty());
    }

    #[test]
    fn only_a_udp_listener_takes_datagrams_and_takes_nothing_else() {
        let snapshot = snapshot();
        let db = snapshot.listener("db").unwrap();
        assert_eq!(
            snapshot.explain_datagrams(db, None).err(),
            Some(Unexplained::NotUdp("db".to_owned()))
        );
        let dns = snapshot.listener("dns").unwrap();
        assert_eq!(
            snapshot.explain_connection(dns, None, None).err(),
            Some(Unexplained::Udp("dns".to_owned()))
        );
    }

    /// A route that says which clients may reach it drops every datagram of one it does not
    /// take, and is not explained without one.
    #[test]
    fn datagrams_are_dropped_by_their_clients_address() {
        let config = CONFIG.replacen(
            "- { name: resolvers, listeners: [dns],",
            "- { name: resolvers, listeners: [dns], access: { allow: office },",
            1,
        ) + "address_lists: { office: [203.0.113.0/24] }\n";
        let snapshot = Snapshot::new(serde_saphyr::from_str(&config).unwrap()).unwrap();
        let dns = snapshot.listener("dns").unwrap();
        let from = |client: &str| {
            let client = Some(client.parse().unwrap());
            snapshot.explain_datagrams(dns, client).unwrap()
        };
        assert_eq!(from("203.0.113.7").dropped(), None);
        assert_eq!(
            from("198.51.100.9").text(),
            "\
dns (udp)  from 198.51.100.9

→ resolvers  the listener's one route

route     resolvers
access    allows office: 198.51.100.9 is not in it
dropped   access_not_allowed
"
        );
        assert_eq!(
            snapshot.explain_datagrams(dns, None).err(),
            Some(Unexplained::NoClient("resolvers".to_owned()))
        );
    }
}
