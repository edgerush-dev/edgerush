//! Where a connection to a `tcp` or `tls` listener goes and why
//! ([22 §4](../../../docs/22-explain-and-test.md)): a `tcp` listener's one route; a `tls`
//! listener's, and one an `https` listener passes through, by the name its ClientHello
//! asks for, chosen as the passthrough path chooses it ([`L4::route`]), every route for the
//! name listed as the router crate's walk ranks them, which is held to that choice.

use crate::explained::{Snapshot, Unexplained, access_said, field, protocol_name, verdict};
use edgerush_config::{
    AccessRefusal, Backend, CompiledListener, L4, L4Route, Protocol, RuleAccess,
};
use edgerush_router::{Explanation, RequestParts, Verdict, explain};
use http::Method;
use http::header::HeaderMap;
use std::net::IpAddr;

/// What became of a connection, and the walk beside its routing.
#[derive(Debug)]
pub struct Connected<'s> {
    snapshot: &'s Snapshot,
    listener: &'s CompiledListener,
    l4: &'s L4,
    /// The name the ClientHello asked for, if it asked for one; always `None` for `tcp`.
    sni: Option<String>,
    /// The walk over a `tls` listener's routes, for a ClientHello that asks for a name.
    walk: Option<Explanation<'s, usize>>,
    route: Option<&'s L4Route>,
    /// The client, where the request says it.
    client: Option<IpAddr>,
    /// Why its route refuses the client, if it does.
    access: Option<AccessRefusal>,
}

impl Snapshot {
    /// Decides a connection to `listener`, a `tcp` or `tls` one, or an `https` one that
    /// passes it through, whose ClientHello asks for `sni`, from `client`: as the passthrough
    /// path decides it, with the walk beside. The client is needed only by a route that says
    /// which clients may reach it.
    ///
    /// # Errors
    ///
    /// For a listener that does not carry such a connection, a route that needs a client not
    /// said, or a walk that disagrees with the route chosen.
    pub fn explain_connection<'s>(
        &'s self,
        listener: &'s CompiledListener,
        sni: Option<&str>,
        client: Option<IpAddr>,
    ) -> Result<Connected<'s>, Unexplained> {
        if listener.protocol == Protocol::Udp {
            return Err(Unexplained::Udp(listener.name.clone()));
        }
        let carried = listener.l4.as_ref().filter(|_| listener.carries(sni));
        let Some(l4) = carried else {
            return Err(Unexplained::NotPassthrough(
                listener.name.clone(),
                protocol_name(listener.protocol),
            ));
        };
        let sni = match l4 {
            L4::Tcp(_) => None,
            L4::Tls(_) => sni,
        };
        let none = HeaderMap::new();
        let walk = sni.map(|name| {
            let asked = RequestParts {
                host: name,
                path: "/",
                query: "",
                method: &Method::GET,
                headers: &none,
            };
            explain(self.matches.sni_of(&listener.name), &[], &asked)
        });
        let routed = l4.route(sni);
        if let Some(walk) = &walk
            && walk.chosen().map(|chosen| chosen.value) != routed.and_then(|(at, _)| at)
        {
            return Err(Unexplained::Disagreed);
        }
        let route = routed.map(|(_, route)| route);
        let access = refusal(route, client)?;
        Ok(Connected {
            snapshot: self,
            listener,
            l4,
            sni: sni.map(str::to_owned),
            walk,
            route,
            client,
            access,
        })
    }
}

/// Why `route` refuses `client`, if it does.
///
/// # Errors
///
/// For a route that says which clients may reach it, and no client.
pub(crate) fn refusal(
    route: Option<&L4Route>,
    client: Option<IpAddr>,
) -> Result<Option<AccessRefusal>, Unexplained> {
    let Some((route, access)) = route.and_then(|route| Some((route, route.access.as_ref()?)))
    else {
        return Ok(None);
    };
    let client = client.ok_or_else(|| Unexplained::NoClient(route.name.clone()))?;
    Ok(access.check(client).err())
}

impl<'s> Connected<'s> {
    /// The route the connection goes by, by name.
    #[must_use]
    pub fn route(&self) -> Option<&'s str> {
        self.route.map(|route| route.name.as_str())
    }

    /// The route's backends as the config states them; none without a route.
    #[must_use]
    pub fn backends(&self) -> &'s [Backend] {
        let Some(name) = self.route() else {
            return &[];
        };
        let config = &self.snapshot.config;
        let tcp = config.tcp_routes.iter().find(|route| route.name == name);
        let tls = config.tls_routes.iter().find(|route| route.name == name);
        tcp.map(|route| route.backends.as_slice())
            .or_else(|| tls.map(|route| route.backends.as_slice()))
            .unwrap_or(&[])
    }

    /// Which clients its route says may reach it, if it says, as the config states it.
    fn access(&self) -> Option<&'s RuleAccess> {
        let name = self.route()?;
        let config = &self.snapshot.config;
        let tcp = config.tcp_routes.iter().find(|route| route.name == name);
        let tls = config.tls_routes.iter().find(|route| route.name == name);
        tcp.and_then(|route| route.access.as_ref())
            .or_else(|| tls.and_then(|route| route.access.as_ref()))
    }

    /// Why the connection is refused, by the name the metrics give it: `access_denied`,
    /// `access_not_allowed` or `access_invalid` for a client its route refuses, `no_route`
    /// for one no route is for, `no_backend` for a route with no valid backend that has a share of
    /// its connections; `None` for one that goes on, if only to the share an invalid backend
    /// refuses.
    #[must_use]
    pub fn refused(&self) -> Option<&'static str> {
        if let Some(refusal) = self.access {
            return Some(refusal.reason());
        }
        match self.route {
            None => Some("no_route"),
            Some(route) if route.backends.upstreams().next().is_none() => Some("no_backend"),
            Some(_) => None,
        }
    }

    /// The explanation, as text.
    #[must_use]
    pub fn text(&self) -> String {
        let listener = self.listener;
        let kind = protocol_name(listener.protocol);
        let asked = match (self.l4, &self.sni) {
            (L4::Tcp(_), _) => String::new(),
            (L4::Tls(_), Some(name)) => format!("  SNI {name}"),
            (L4::Tls(_), None) => "  no SNI".to_owned(),
        };
        let from = self
            .client
            .map(|client| format!("  from {client}"))
            .unwrap_or_default();
        let mut lines = vec![
            format!("{} ({kind}){asked}{from}", listener.name),
            String::new(),
        ];
        match (self.l4, &self.walk) {
            (L4::Tcp(route), _) => {
                lines.push(format!("→ {}  the listener's one route", route.name));
            }
            (L4::Tls(_), None) => {
                lines.push("  a ClientHello that asks for no name has no route".to_owned());
            }
            (L4::Tls(router), Some(walk)) => {
                let label = |at: usize| {
                    router
                        .routes()
                        .get(at)
                        .map_or("?", |route| route.name.as_str())
                };
                let chosen = walk.chosen().map(|chosen| label(chosen.value).to_owned());
                let width = walk
                    .considered
                    .iter()
                    .map(|considered| label(considered.route_match.value).len())
                    .max()
                    .unwrap_or(0);
                for considered in &walk.considered {
                    let marker = if matches!(considered.verdict, Verdict::Chosen) {
                        '→'
                    } else {
                        ' '
                    };
                    let why = verdict(
                        &considered.verdict,
                        "/",
                        &Method::GET,
                        chosen.clone(),
                        "route",
                    );
                    lines.push(format!(
                        "{marker} {:<width$}  {why}",
                        label(considered.route_match.value)
                    ));
                }
                if walk.considered.is_empty() {
                    lines.push("  no route is for this name".to_owned());
                }
                match walk.other_hosts {
                    0 => {}
                    1 => lines.push("  1 route for other hosts".to_owned()),
                    many => lines.push(format!("  {many} routes for other hosts")),
                }
            }
        }
        lines.push(String::new());
        if let Some(route) = self.route() {
            field(&mut lines, "route", vec![route.to_owned()]);
        }
        if let (Some(access), Some(client)) = (self.access(), self.client) {
            let said = access_said(&self.snapshot.config, access, client);
            field(&mut lines, "access", said);
        }
        match self.refused() {
            Some(reason) => field(&mut lines, "refused", vec![reason.to_owned()]),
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

    /// A tcp listener; a tls one whose routes are chosen by exact name, by wildcard, by a
    /// wildcard that does not fall through, and one with nowhere to send; an http one.
    const CONFIG: &str = r#"
listeners:
  db: { address: "[::]:5432", protocol: tcp, proxy_protocol: off }
  gone: { address: "[::]:5433", protocol: tcp, proxy_protocol: off }
  sni: { address: "[::]:443", protocol: tls, proxy_protocol: off }
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
  shared: { address: "[::]:8443", protocol: https, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate, tls: { certificates: [], without_sni: none, shared_by: [{ hostnames: [{ name: "*" }] }, { hostnames: [{ name: "*.example.net", wildcard: any_labels }], passes_through: true }] } }
routes: []
tcp_routes:
  - { name: postgres, listeners: [db], backends: [{ upstream: pg, weight: 1 }] }
  - { name: missing, listeners: [gone], backends: [{ invalid: "Service shop/pg does not exist", weight: 1 }] }
tls_routes:
  - { name: rest, listeners: [sni], hostnames: [{ name: "*.example.com", wildcard: any_labels, falls_through: true }], backends: [{ upstream: api, weight: 1 }] }
  - { name: api, listeners: [sni], hostnames: [{ name: api.example.com, falls_through: true }], backends: [{ upstream: api, weight: 3 }, { upstream: api-canary, weight: 1 }] }
  - { name: kept, listeners: [sni], hostnames: [{ name: "*.example.org", wildcard: one_label, falls_through: false }], backends: [{ upstream: api, weight: 0 }] }
  - { name: org, listeners: [sni], hostnames: [{ name: www.example.org, falls_through: true }], backends: [{ upstream: api, weight: 1 }] }
  - { name: passed, listeners: [shared], hostnames: [{ name: api.example.net, falls_through: true }], backends: [{ upstream: api, weight: 1 }] }
upstreams:
  api: { load_balancer: p2c, endpoints: { listed: [] } }
  api-canary: { load_balancer: p2c, endpoints: { listed: [] } }
  pg: { load_balancer: p2c, endpoints: { listed: [] } }
"#;

    fn snapshot() -> Snapshot {
        Snapshot::new(serde_saphyr::from_str(CONFIG).unwrap()).unwrap()
    }

    /// The text for a connection to `listener` asking for `sni`.
    fn explained(listener: &str, sni: Option<&str>) -> String {
        let snapshot = snapshot();
        let listener = snapshot.listener(listener).unwrap();
        snapshot
            .explain_connection(listener, sni, None)
            .unwrap()
            .text()
    }

    #[test]
    fn a_tcp_listeners_connection_goes_by_its_one_route() {
        let text = "\
db (tcp)

→ postgres  the listener's one route

route     postgres
backends  pg (weight 1)
";
        assert_eq!(explained("db", None), text);
        // A name means nothing to a tcp listener.
        assert_eq!(explained("db", Some("api.example.com")), text);
    }

    #[test]
    fn a_tls_listeners_routes_for_the_name_are_ranked_and_the_rest_counted() {
        assert_eq!(
            explained("sni", Some("api.example.com")),
            "\
sni (tls)  SNI api.example.com

→ api   chosen
  rest  outranked by api (host)
  2 routes for other hosts

route     api
backends  api (weight 3), api-canary (weight 1)
"
        );
        assert_eq!(
            explained("sni", Some("WWW.example.org")),
            "\
sni (tls)  SNI WWW.example.org

→ org   chosen
  kept  www.example.org claims this host, and this route's hostname does not fall through
  2 routes for other hosts

route     org
backends  api (weight 1)
"
        );
    }

    #[test]
    fn a_connection_with_no_route_or_no_backend_is_refused() {
        assert_eq!(
            explained("sni", Some("elsewhere.test")),
            "\
sni (tls)  SNI elsewhere.test

  no route is for this name
  4 routes for other hosts

refused   no_route
"
        );
        assert_eq!(
            explained("sni", None),
            "\
sni (tls)  no SNI

  a ClientHello that asks for no name has no route

refused   no_route
"
        );
        assert_eq!(
            explained("sni", Some("a.example.org")),
            "\
sni (tls)  SNI a.example.org

→ kept  chosen
  3 routes for other hosts

route     kept
refused   no_backend
"
        );
        // A route whose one backend is invalid refuses every connection.
        assert_eq!(
            explained("gone", None),
            "\
gone (tcp)

→ missing  the listener's one route

route     missing
refused   no_backend
"
        );
    }

    #[test]
    fn what_a_test_reads_of_a_connection_is_its_route_backends_and_refusal() {
        let snapshot = snapshot();
        let sni = snapshot.listener("sni").unwrap();
        let api = snapshot
            .explain_connection(sni, Some("api.example.com"), None)
            .unwrap();
        assert_eq!(api.route(), Some("api"));
        let backends: Vec<(&str, u32)> = api
            .backends()
            .iter()
            .map(|backend| {
                (
                    backend.upstream.as_deref().unwrap_or_default(),
                    backend.weight,
                )
            })
            .collect();
        assert_eq!(backends, [("api", 3), ("api-canary", 1)]);
        assert_eq!(api.refused(), None);
        let none = snapshot.explain_connection(sni, None, None).unwrap();
        assert_eq!((none.route(), none.refused()), (None, Some("no_route")));
        assert!(none.backends().is_empty());
    }

    /// An `https` listener's connection whose name is for a listener sharing its port that
    /// passes its connections through is carried, and explained as a `tls` listener's is;
    /// one for another listener's name, or for none, is handshaken and takes requests.
    #[test]
    fn an_https_listener_carries_the_names_it_passes_through() {
        assert_eq!(
            explained("shared", Some("api.example.net")),
            "\
shared (https)  SNI api.example.net

→ passed  chosen

route     passed
backends  api (weight 1)
"
        );
        assert_eq!(
            explained("shared", Some("www.example.net")),
            "\
shared (https)  SNI www.example.net

  no route is for this name
  1 route for other hosts

refused   no_route
"
        );
        let snapshot = snapshot();
        let shared = snapshot.listener("shared").unwrap();
        for sni in [Some("www.example.com"), None] {
            assert_eq!(
                snapshot.explain_connection(shared, sni, None).err(),
                Some(Unexplained::NotPassthrough("shared".to_owned(), "https")),
                "{sni:?}"
            );
        }
    }

    /// A route that says which clients may reach it refuses one it does not take, whatever
    /// its backends, and is not explained without one.
    #[test]
    fn a_connection_is_refused_by_its_clients_address() {
        let config = CONFIG
            .replacen(
                "- { name: postgres, listeners: [db],",
                "- { name: postgres, listeners: [db], access: { allow: office },",
                1,
            )
            .replacen(
                "- { name: api, listeners: [sni],",
                "- { name: api, listeners: [sni], access: { deny: [bad] },",
                1,
            )
            + "address_lists: { office: [203.0.113.0/24], bad: [203.0.113.66/32] }\n";
        let snapshot = Snapshot::new(serde_saphyr::from_str(&config).unwrap()).unwrap();
        let from = |listener: &str, sni: Option<&str>, client: &str| {
            let listener = snapshot.listener(listener).unwrap();
            let client = Some(client.parse().unwrap());
            snapshot.explain_connection(listener, sni, client).unwrap()
        };
        assert_eq!(
            from("db", None, "203.0.113.7").text(),
            "\
db (tcp)  from 203.0.113.7

→ postgres  the listener's one route

route     postgres
access    allows office: 203.0.113.7 is in it
backends  pg (weight 1)
"
        );
        let outside = from("db", None, "198.51.100.9");
        assert_eq!(outside.refused(), Some("access_not_allowed"));
        assert!(
            outside.text().ends_with(
                "\naccess    allows office: 198.51.100.9 is not in it\nrefused   access_not_allowed\n"
            ),
            "{}",
            outside.text()
        );
        let api = Some("api.example.com");
        assert_eq!(
            from("sni", api, "203.0.113.66").refused(),
            Some("access_denied")
        );
        assert_eq!(from("sni", api, "198.51.100.9").refused(), None);
        // A route beside it that says nothing of clients takes any, said or not.
        let rest = Some("www.example.com");
        assert_eq!(from("sni", rest, "203.0.113.66").refused(), None);
        let sni = snapshot.listener("sni").unwrap();
        assert!(snapshot.explain_connection(sni, rest, None).is_ok());
        assert_eq!(
            snapshot.explain_connection(sni, api, None).err(),
            Some(Unexplained::NoClient("api".to_owned()))
        );
    }

    #[test]
    fn an_http_listener_takes_requests_not_bare_connections() {
        let snapshot = snapshot();
        let web = snapshot.listener("web").unwrap();
        assert_eq!(
            snapshot.explain_connection(web, None, None).err(),
            Some(Unexplained::NotPassthrough("web".to_owned(), "http"))
        );
    }
}
