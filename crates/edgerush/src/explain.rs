//! `edgerush explain`: the command line around `edgerush_explain`
//! ([22 §4](../../../docs/22-explain-and-test.md)) — its flags, reading the config, and
//! printing what the library says.

use crate::config_file::{self, Rejected};
use edgerush_config::Protocol;
use edgerush_explain::{Asked, Invalid, Unexplained, asked};
use std::io::Write;
use std::net::IpAddr;
use std::path::PathBuf;

pub(crate) const USAGE: &str = "\
Usage: edgerush explain --config <FILE> --listener <NAME> [REQUEST]

Says where a request to a listener goes and why every other match did not take it, as the
data plane would decide it, without running one. The config is read as the harness reads
it; the files of its certificates are not.

Request, every part of it required for an http or https listener:
      --client <ADDRESS>         The IP address it came from
      --protocol <VERSION>       The HTTP version it came by: 1.0, 1.1, 2 or 3
      --method <METHOD>          Its method, as sent
      --url <URL>                Its scheme (the listener's), host and port, path and query
      --header <'NAME: VALUE'>   A field line, in order: once for each, or not at all
      --connect-protocol <NAME>  An extended CONNECT's protocol, over HTTP/2 or HTTP/3
      --at <SECONDS>             When it is asked, in seconds since the epoch: needed where
                                 a rule with auth checks a token's times against it
      --client-certificate <SHOWN>
                                 What its client showed at the handshake, on an https
                                 listener that validates clients: none, unverified,
                                 nameless, uri:NAME or dns:NAME; needed where a rule asks
                                 a client certificate
      --external <ANSWER>        What a rule's authorization service answers it, since
                                 none is asked: allow, or deny:STATUS (a 3xx or 4xx);
                                 needed where a rule asks one

Connection to a tls listener, or to an https one whose port listeners share, one of the
two (a tcp listener's takes neither, nor do a udp listener's datagrams; one whose name an
https listener passes through is carried as a tls listener's):
      --sni <NAME>               The name its ClientHello asks for
      --no-sni                   A ClientHello that asks for no name
      --client <ADDRESS>         The IP address it came from: needed where its route says
                                 which clients may reach it, and taken by a listener with
                                 such a route alone, a tcp or udp one's too

Options:
      --config <FILE>            The config, in YAML
      --listener <NAME>          The listener the request comes to
  -h, --help                     Print help
";

/// Runs `edgerush explain` with the arguments after its name. Returns the exit status: 0
/// for a request explained, whatever became of it; 2 for one that could not be.
pub(crate) fn command(
    args: impl Iterator<Item = String>,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> u8 {
    let written = match parse(args) {
        Ok(Parsed::Help) => write!(stdout, "{USAGE}").map(|()| 0),
        Ok(Parsed::Explain(options)) => match run(&options) {
            Ok(text) => write!(stdout, "{text}").map(|()| 0),
            Err(failure) => writeln!(stderr, "error: {failure}").map(|()| crate::EXIT_USAGE),
        },
        Err(error) => write!(stderr, "error: {error}\n\n{USAGE}").map(|()| crate::EXIT_USAGE),
    };
    written.unwrap_or(1)
}

#[derive(Debug, PartialEq, Eq)]
enum Parsed {
    Help,
    /// Boxed: much the larger of the two, and passed by value.
    Explain(Box<Options>),
}

/// The command line, as given.
#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    config: PathBuf,
    listener: String,
    client: Option<String>,
    protocol: Option<String>,
    method: Option<String>,
    url: Option<String>,
    headers: Vec<String>,
    connect_protocol: Option<String>,
    at: Option<String>,
    client_certificate: Option<String>,
    external: Option<String>,
    sni: Option<String>,
    no_sni: bool,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
enum UsageError {
    #[error("unexpected argument '{0}'")]
    Unexpected(String),
    #[error("'{0}' needs a value")]
    NoValue(&'static str),
    #[error("'{0}' is given twice")]
    Twice(&'static str),
    #[error("'{0}' is required")]
    Required(&'static str),
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Parsed, UsageError> {
    let mut config = None;
    let mut listener = None;
    let mut options = Options::default();
    while let Some(arg) = args.next() {
        let flag: &'static str = match arg.as_str() {
            "-h" | "--help" => return Ok(Parsed::Help),
            "--no-sni" => {
                if std::mem::replace(&mut options.no_sni, true) {
                    return Err(UsageError::Twice("--no-sni"));
                }
                continue;
            }
            "--config" => "--config",
            "--listener" => "--listener",
            "--client" => "--client",
            "--protocol" => "--protocol",
            "--method" => "--method",
            "--url" => "--url",
            "--header" => "--header",
            "--connect-protocol" => "--connect-protocol",
            "--at" => "--at",
            "--client-certificate" => "--client-certificate",
            "--external" => "--external",
            "--sni" => "--sni",
            _ => return Err(UsageError::Unexpected(arg)),
        };
        let value = args.next().ok_or(UsageError::NoValue(flag))?;
        let once = match flag {
            "--config" => &mut config,
            "--listener" => &mut listener,
            "--client" => &mut options.client,
            "--protocol" => &mut options.protocol,
            "--method" => &mut options.method,
            "--url" => &mut options.url,
            "--connect-protocol" => &mut options.connect_protocol,
            "--at" => &mut options.at,
            "--client-certificate" => &mut options.client_certificate,
            "--external" => &mut options.external,
            "--sni" => &mut options.sni,
            _ => {
                options.headers.push(value);
                continue;
            }
        };
        if once.replace(value).is_some() {
            return Err(UsageError::Twice(flag));
        }
    }
    options.config = config
        .map(PathBuf::from)
        .ok_or(UsageError::Required("--config <FILE>"))?;
    options.listener = listener.ok_or(UsageError::Required("--listener <NAME>"))?;
    Ok(Parsed::Explain(Box::new(options)))
}

/// Why a request could not be explained.
#[derive(Debug, thiserror::Error)]
enum Failed {
    #[error("config {} cannot be read:\n{rejected}", path.display())]
    Config { path: PathBuf, rejected: Rejected },
    #[error("there is no listener {0}")]
    NoListener(String),
    #[error("'{0}' is required for {1} listener")]
    Required(&'static str, &'static str),
    #[error("'{0}' does not apply to {1} listener")]
    Unwanted(&'static str, &'static str),
    #[error("'--sni' and '--no-sni' are given together: a ClientHello asks for a name or none")]
    SniTwice,
    #[error("'--at' is seconds since the epoch, not '{0}'")]
    At(String),
    #[error(transparent)]
    Invalid(#[from] Invalid),
    #[error(transparent)]
    Unexplained(#[from] Unexplained),
}

fn run(options: &Options) -> Result<String, Failed> {
    let snapshot = config_file::offline(&options.config).map_err(|rejected| Failed::Config {
        path: options.config.clone(),
        rejected,
    })?;
    let listener = snapshot
        .listener(&options.listener)
        .ok_or_else(|| Failed::NoListener(options.listener.clone()))?;
    // The listener's kind, as the errors below name it.
    let kind = match listener.protocol {
        Protocol::Http => "an http",
        Protocol::Https => "an https",
        Protocol::Tcp => "a tcp",
        Protocol::Tls => "a tls",
        Protocol::Udp => "a udp",
    };
    // What the listener's kind takes, and nothing else.
    let http = [
        ("--protocol", options.protocol.is_some()),
        ("--method", options.method.is_some()),
        ("--url", options.url.is_some()),
        ("--header", !options.headers.is_empty()),
        ("--connect-protocol", options.connect_protocol.is_some()),
        ("--at", options.at.is_some()),
        ("--client-certificate", options.client_certificate.is_some()),
        ("--external", options.external.is_some()),
    ];
    let sni = [
        ("--sni", options.sni.is_some()),
        ("--no-sni", options.no_sni),
    ];
    let unwanted = |given: &[(&'static str, bool)]| {
        given
            .iter()
            .find(|(_, given)| *given)
            .map_or(Ok(()), |(flag, _)| Err(Failed::Unwanted(flag, kind)))
    };
    let named = || match (&options.sni, options.no_sni) {
        (Some(name), false) => Ok(Some(Some(name.clone()))),
        (None, true) => Ok(Some(None)),
        (Some(_), true) => Err(Failed::SniTwice),
        (None, false) => Ok(None),
    };
    // A connection's client, or a datagram's, which decides something only where a route of
    // the listener's says which clients may reach it.
    let from = |kind| match &options.client {
        Some(_) if !listener.judges_clients() => Err(Failed::Unwanted("--client", kind)),
        Some(client) => match client.parse::<IpAddr>() {
            Ok(client) => Ok(Some(client)),
            Err(_) => Err(Failed::Invalid(Invalid::Client(client.clone()))),
        },
        None => Ok(None),
    };
    // Whether an https listener's port is shared, and so wants one, is the request's to
    // check.
    let mut said = None;
    match listener.protocol {
        Protocol::Http => unwanted(&sni)?,
        Protocol::Https => {
            said = named()?;
            // A name the listener passes through is carried, as a `tls` listener's is.
            if let Some(name) = &said
                && listener.carries(name.as_deref())
            {
                let passed = "a name passed through by an https";
                let client = from(passed)?;
                if let Some((flag, _)) = http.iter().find(|(_, given)| *given) {
                    return Err(Failed::Unwanted(flag, passed));
                }
                return Ok(snapshot
                    .explain_connection(listener, name.as_deref(), client)?
                    .text());
            }
        }
        Protocol::Tcp => {
            let client = from(kind)?;
            unwanted(&http)?;
            unwanted(&sni)?;
            return Ok(snapshot.explain_connection(listener, None, client)?.text());
        }
        Protocol::Udp => {
            let client = from(kind)?;
            unwanted(&http)?;
            unwanted(&sni)?;
            return Ok(snapshot.explain_datagrams(listener, client)?.text());
        }
        Protocol::Tls => {
            let client = from(kind)?;
            unwanted(&http)?;
            let Some(name) = named()? else {
                return Err(Failed::Required("--sni <NAME>' or '--no-sni", kind));
            };
            return Ok(snapshot
                .explain_connection(listener, name.as_deref(), client)?
                .text());
        }
    }
    let required = |given: &Option<String>, flag| given.clone().ok_or(Failed::Required(flag, kind));
    let (scheme, authority, target) = asked::url(&required(&options.url, "--url")?)?;
    let client = required(&options.client, "--client")?;
    let asked = Asked {
        client: client.parse().map_err(|_| Invalid::Client(client))?,
        protocol: asked::protocol(&required(&options.protocol, "--protocol")?)?,
        method: asked::method(&required(&options.method, "--method")?)?,
        scheme,
        authority,
        target,
        headers: options
            .headers
            .iter()
            .map(|line| asked::header_line(line))
            .collect::<Result<_, _>>()?,
        connect_protocol: options.connect_protocol.clone(),
        sni: said,
        at: options
            .at
            .as_deref()
            .map(|at| at.parse().map_err(|_| Failed::At(at.to_owned())))
            .transpose()?,
        client_certificate: options
            .client_certificate
            .as_deref()
            .map(asked::client_certificate)
            .transpose()?,
        external: options
            .external
            .as_deref()
            .map(asked::external)
            .transpose()?,
    };
    Ok(snapshot.explain(listener, &asked)?.text())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Every kind of verdict and outcome: precedence by host, path and method; a header
    /// against a regex; a query decoded; a hostname that does not fall through; a redirect,
    /// a rewrite, a mirror, timeouts and a retry; a WebSocket; a rule with nowhere to send;
    /// a listener that passes request IDs on; and a `tcp` listener.
    const CONFIG: &str = r#"listeners:
  web: { address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [Forwarded, X-Real-IP, "X-Forwarded-*"] }, request_id: generate }
  passing: { address: "[::]:8081", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: pass }
  db: { address: "[::]:5432", protocol: tcp, proxy_protocol: off }
routes:
  - name: shop
    listeners: [web]
    hostnames:
      - { name: shop.example.com, falls_through: true }
    rules:
      - matches:
          - path: { prefix: /cart }
        filters:
          - type: request_header_modifier
            set: [{ name: X-Gateway, value: edgerush }]
            remove: [x-debug]
          - { type: request_mirror, upstream: shadow, fraction: { numerator: 1, denominator: 10 } }
        forward:
          backends:
            - { upstream: cart, weight: 9 }
            - { upstream: cart-canary, weight: 1 }
          timeouts: { request_ms: 5000, backend_request_ms: 1000 }
          retry: { attempts: 2, http_statuses: [502, 503], on_timeout: true, backoff_base_ms: 25, backoff_max_ms: 250 }
      - matches:
          - path: { exact: /closed }
        redirect: { status: 301, path: { replace_full: /open }, query: keep }
      - matches:
          - path: { prefix: /search }
            query: [{ name: q, value: { exact: "a b" } }]
        forward: { backends: [{ upstream: api, weight: 1 }] }
      - matches:
          - path: { regex: "/v[0-9]+/.*" }
            headers: [{ name: X-Env, value: { regex: "canary|beta" } }]
          - path: { prefix: /admin }
            method: POST
        filters:
          - { type: url_rewrite, host: api.internal, path: { replace_full: /api } }
        forward: { backends: [{ upstream: api, weight: 1 }] }
      - matches:
          - path: { prefix: /chat }
        forward: { backends: [{ upstream: chat, weight: 1 }] }
  - name: wild
    listeners: [web]
    hostnames: [{ name: "*.example.com", wildcard: any_labels, falls_through: false }]
    rules:
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: fallback, weight: 1 }] }
  - name: passed
    listeners: [passing]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: / } }]
        forward: { backends: [{ upstream: fallback, weight: 1 }] }
  - name: everything-else
    listeners: [web]
    hostnames: [{ name: "*", falls_through: true }]
    rules:
      - matches: [{ path: { prefix: /static } }]
        forward: { backends: [{ upstream: fallback, weight: 0 }] }
upstreams:
  api: { load_balancer: p2c, endpoints: { listed: [] } }
  cart: { load_balancer: p2c, endpoints: { listed: [] } }
  cart-canary: { load_balancer: p2c, endpoints: { listed: [] } }
  chat: { load_balancer: p2c, endpoints: { listed: [] } }
  fallback: { load_balancer: p2c, endpoints: { listed: [] } }
  shadow: { load_balancer: p2c, endpoints: { listed: [] } }
tcp_routes:
  - { name: postgres, listeners: [db], backends: [{ upstream: fallback, weight: 1 }] }
"#;

    /// A file of the test's own in the system's temporary directory, gone with the test.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(test: &str, content: &str) -> Self {
            let name = format!("edgerush-{}-explain-{test}.yaml", std::process::id());
            let path = std::env::temp_dir().join(name);
            fs::write(&path, content).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _gone_already = fs::remove_file(&self.0);
        }
    }

    /// Runs the command on `config`, saved under the test's name, with `args` after
    /// `--config`; its exit status, stdout and stderr.
    fn explain_on(config: &str, test: &str, args: &[&str]) -> (u8, String, String) {
        let file = Scratch::new(test, config);
        let path = file.0.to_str().unwrap().to_owned();
        let all = ["--config", path.as_str()]
            .into_iter()
            .chain(args.iter().copied());
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let status = command(all.map(str::to_owned), &mut stdout, &mut stderr);
        (
            status,
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        )
    }

    /// The flags of a request from 203.0.113.7 to `listener`.
    fn request<'a>(
        listener: &'a str,
        protocol: &'a str,
        method: &'a str,
        url: &'a str,
    ) -> Vec<&'a str> {
        vec![
            "--listener",
            listener,
            "--client",
            "203.0.113.7",
            "--protocol",
            protocol,
            "--method",
            method,
            "--url",
            url,
        ]
    }

    #[test]
    fn a_request_explained_exits_0_with_its_text() {
        let args = request("web", "1.1", "GET", "http://shop.example.com/closed");
        let (status, text, stderr) = explain_on(CONFIG, "explained", &args);
        assert_eq!((status, stderr.as_str()), (0, ""));
        assert!(
            text.starts_with(
                "web (http)  GET http://shop.example.com/closed  HTTP/1.1  from 203.0.113.7

"
            ),
            "{text}"
        );
        assert!(
            text.ends_with(
                "
redirect  301 to /open
"
            ),
            "{text}"
        );
    }

    /// A connection's client is taken where its listener's route says which clients may reach
    /// it, and asked for there; anywhere else it is refused.
    #[test]
    fn a_connection_s_client_is_taken_where_its_route_judges_it() {
        let route = "- { name: postgres, listeners: [db],";
        assert!(CONFIG.contains(route), "{CONFIG}");
        let judging = CONFIG.replacen(
            route,
            "- { name: postgres, listeners: [db], access: { allow: office },",
            1,
        ) + "address_lists: { office: [203.0.113.0/24] }\n";
        let db = ["--listener", "db"];
        let from = |config: &str, test: &str, client: &[&str]| {
            explain_on(config, test, &[&db[..], client].concat())
        };
        let outside = ["--client", "198.51.100.9"];
        let (status, text, stderr) = from(&judging, "judged", &outside);
        assert_eq!((status, stderr.as_str()), (0, ""));
        assert!(text.starts_with("db (tcp)  from 198.51.100.9\n"), "{text}");
        assert!(text.ends_with("\nrefused   access_not_allowed\n"), "{text}");
        let (status, _, stderr) = from(&judging, "judged-unsaid", &[]);
        assert_eq!(status, 2);
        assert!(
            stderr.contains("route postgres says which clients may reach it"),
            "{stderr}"
        );
        let (status, _, stderr) = from(CONFIG, "unjudged", &outside);
        assert_eq!(status, 2);
        assert!(
            stderr.contains("'--client' does not apply to a tcp listener"),
            "{stderr}"
        );
    }

    /// A name an `https` listener passes through is a connection, explained as a `tls`
    /// listener's is, and takes nothing of a request's.
    #[test]
    fn a_name_an_https_listener_passes_through_is_explained_as_a_connection() {
        let secure = "  secure: { address: \"[::]:8443\", protocol: https, proxy_protocol: off, tls: { certificates: [site], without_sni: site, shared_by: [{ hostnames: [{ name: \"*\" }] }, { hostnames: [{ name: api.example.net }], passes_through: true }] }, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }\n  db: {";
        let mut https = CONFIG.replace("  db: {", secure);
        https.push_str("tls_routes:\n  - { name: carried, listeners: [secure], hostnames: [{ name: api.example.net, falls_through: true }], backends: [{ upstream: fallback, weight: 1 }] }\n");
        https.push_str("certificates:\n  site: { chain_file: /nowhere/site.pem, key_file: /nowhere/site.key }\n");
        let args = ["--listener", "secure", "--sni", "api.example.net"];
        let (status, text, stderr) = explain_on(&https, "passed", &args);
        assert_eq!((status, stderr.as_str()), (0, ""));
        assert!(
            text.starts_with("secure (https)  SNI api.example.net\n"),
            "{text}"
        );
        assert!(text.contains("\nroute     carried\n"), "{text}");
        let mut asked = request("secure", "2", "GET", "https://api.example.net/");
        asked.extend_from_slice(&["--sni", "api.example.net"]);
        let (status, _, stderr) = explain_on(&https, "passed_request", &asked);
        assert_eq!(status, 2);
        assert!(
            stderr.starts_with(
                "error: '--client' does not apply to a name passed through by an https listener"
            ),
            "{stderr}"
        );
    }

    /// What a rule's authorization service answers is said as `allow` or `deny:STATUS`,
    /// and needed where a rule asking one is reached, since none is asked.
    #[test]
    fn what_a_service_answers_is_said_where_a_rule_asks_one() {
        let asking = CONFIG.replacen(
            "    rules:\n",
            "    rules:\n      - matches: [{ path: { prefix: /checked } }]\n        auth: { external: { upstream: fallback, protocol: http } }\n        forward: { backends: [{ upstream: fallback, weight: 1 }] }\n",
            1,
        );
        let run = |test: &str, more: &[&str]| {
            let mut args = request("web", "1.1", "GET", "http://shop.example.com/checked");
            args.extend_from_slice(more);
            explain_on(&asking, test, &args)
        };
        let (status, text, stderr) = run("allowed", &["--external", "allow"]);
        assert_eq!((status, stderr.as_str()), (0, ""), "{text}");
        assert!(
            text.contains("the service allows, as the request says"),
            "{text}"
        );
        let (status, text, _) = run("denied", &["--external", "deny:403"]);
        assert_eq!(status, 0);
        assert!(
            text.ends_with("answer    403 auth_external_denied, the service's own answer\n"),
            "{text}"
        );
        let (status, _, stderr) = run("unasked", &[]);
        assert_eq!(status, 2);
        assert!(
            stderr.starts_with("error: the request reaches a rule asking an authorization service"),
            "{stderr}"
        );
        for bogus in ["deny", "deny:200", "deny:500", "maybe"] {
            let (status, _, stderr) = run("bogus", &["--external", bogus]);
            assert_eq!(status, 2, "{bogus}");
            assert!(
                stderr.starts_with(&format!(
                    "error: '{bogus}' is not what an authorization service answers"
                )),
                "{bogus}: {stderr}"
            );
        }
    }

    /// An `https` listener that validates clients takes what a request's client showed,
    /// in a word or by its name, and needs it where a rule asking a certificate is reached;
    /// a listener that validates none takes none.
    #[test]
    fn a_client_certificate_is_said_where_a_rule_asks_one() {
        let secure = "  secure: { address: \"[::]:8443\", protocol: https, proxy_protocol: off, tls: { certificates: [site], without_sni: site, client_validation: { authorities: [ca], mode: allow_insecure_fallback } }, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }\n  db: {";
        let mut https = CONFIG.replace("  db: {", secure).replacen(
            "    listeners: [web]\n",
            "    listeners: [web, secure]\n",
            1,
        );
        https = https.replacen(
            "    rules:\n",
            "    rules:\n      - matches: [{ path: { prefix: /partner } }]\n        auth: { client_certificate: { names: [{ uri: \"spiffe://partners.example/acme/billing\" }] } }\n        forward: { backends: [{ upstream: fallback, weight: 1 }] }\n",
            1,
        );
        https.push_str("certificates:\n  site: { chain_file: /nowhere/site.pem, key_file: /nowhere/site.key }\n");
        let run = |test: &str, listener: &str, url: &str, more: &[&str]| {
            let mut args = request(listener, "1.1", "GET", url);
            args.extend_from_slice(more);
            explain_on(&https, test, &args)
        };
        let partner = "https://shop.example.com/partner";
        let shown = [
            "--client-certificate",
            "uri:spiffe://partners.example/acme/billing",
        ];
        let (status, text, stderr) = run("certified", "secure", partner, &shown);
        assert_eq!((status, stderr.as_str()), (0, ""), "{text}");
        assert!(
            text.contains("  client certificate spiffe://partners.example/acme/billing\n"),
            "{text}"
        );
        let (status, text, _) = run(
            "unverified",
            "secure",
            partner,
            &["--client-certificate", "unverified"],
        );
        assert_eq!(status, 0);
        assert!(
            text.ends_with("answer    403 auth_certificate_unverified\n"),
            "{text}"
        );
        let (status, _, stderr) = run("uncertified", "secure", partner, &[]);
        assert_eq!(status, 2);
        assert!(
            stderr.starts_with("error: the request reaches a rule asking a client certificate"),
            "{stderr}"
        );
        let (status, _, stderr) = run(
            "bogus",
            "secure",
            partner,
            &["--client-certificate", "spiffe://x"],
        );
        assert_eq!(status, 2);
        assert!(
            stderr.starts_with("error: 'spiffe://x' is not a client certificate"),
            "{stderr}"
        );
        let plain = "http://shop.example.com/partner";
        let (status, _, stderr) = run("plain", "web", plain, &["--client-certificate", "nameless"]);
        assert_eq!(status, 2);
        assert!(
            stderr.starts_with("error: listener web validates no clients"),
            "{stderr}"
        );
    }

    #[test]
    fn certificate_files_are_never_opened() {
        let secure = "  secure: { address: \"[::]:8443\", protocol: https, proxy_protocol: off, tls: { certificates: [site], without_sni: site }, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }\n  db: {";
        let mut https = CONFIG.replace("  db: {", secure);
        https.push_str("certificates:\n  site: { chain_file: /nowhere/site.pem, key_file: /nowhere/site.key }\n");
        let args = request("secure", "1.1", "GET", "https://shop.example.com/");
        let (status, text, stderr) = explain_on(&https, "certificates", &args);
        assert_eq!((status, stderr.as_str()), (0, ""));
        assert!(
            text.starts_with("secure (https)  GET https://shop.example.com/"),
            "{text}"
        );
    }

    /// An `https` listener whose port listeners share takes the connection's SNI, a name or
    /// none, and needs it; one whose port none share takes neither (03 §3).
    #[test]
    fn an_https_listener_takes_a_name_or_none_where_listeners_share_its_port() {
        let secure = "  secure: { address: \"[::]:8443\", protocol: https, proxy_protocol: off, tls: { certificates: [site], without_sni: site, shared_by: [{ hostnames: [{ name: shop.example.com }] }, { hostnames: [{ name: \"*\" }] }] }, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }\n  alone: { address: \"[::]:9443\", protocol: https, proxy_protocol: off, tls: { certificates: [site], without_sni: site }, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }\n  db: {";
        let mut https = CONFIG.replace("  db: {", secure);
        https.push_str("certificates:\n  site: { chain_file: /nowhere/site.pem, key_file: /nowhere/site.key }\n");
        let run = |test: &str, more: &[&str]| {
            let mut args = request("secure", "2", "GET", "https://shop.example.com/");
            args.extend_from_slice(more);
            explain_on(&https, test, &args)
        };
        let (status, text, _) = run("https_named", &["--sni", "other.example.com"]);
        assert_eq!(status, 0);
        assert!(
            text.contains("from 203.0.113.7  SNI other.example.com\n"),
            "{text}"
        );
        assert!(text.ends_with("answer    421 misdirected\n"), "{text}");
        let (status, text, _) = run("https_unnamed", &["--no-sni"]);
        assert_eq!(status, 0);
        assert!(text.contains("from 203.0.113.7  no SNI\n"), "{text}");
        let (status, _, stderr) = run("https_unsaid", &[]);
        assert_eq!(status, 2);
        assert!(
            stderr.starts_with("error: listeners share the port of listener secure"),
            "{stderr}"
        );
        let (status, _, stderr) = run("https_twice", &["--sni", "a", "--no-sni"]);
        assert_eq!(status, 2);
        assert!(
            stderr.starts_with("error: '--sni' and '--no-sni' are given together"),
            "{stderr}"
        );
        let mut alone = request("alone", "2", "GET", "https://shop.example.com/");
        alone.push("--no-sni");
        let (status, _, stderr) = explain_on(&https, "https_alone", &alone);
        assert_eq!(status, 2);
        assert!(
            stderr.starts_with("error: no listeners share the port of listener alone"),
            "{stderr}"
        );
    }

    #[test]
    fn what_cannot_be_explained_exits_2_and_says_why() {
        let failed = |test: &str, config: &str, args: &[&str]| {
            let (status, stdout, stderr) = explain_on(config, test, args);
            assert_eq!(status, 2, "{test}: {stdout}");
            assert!(stdout.is_empty(), "{test}");
            stderr
        };
        let url = "http://shop.example.com/";
        assert_eq!(
            failed(
                "no_listener",
                CONFIG,
                &request("nowhere", "1.1", "GET", url)
            ),
            "error: there is no listener nowhere\n"
        );
        // A tcp listener takes a connection and nothing of a request.
        assert_eq!(
            failed("tcp", CONFIG, &request("db", "1.1", "GET", url)),
            "error: '--client' does not apply to a tcp listener\n"
        );
        let mut no_client = request("web", "1.1", "GET", url);
        no_client.drain(2..4);
        assert_eq!(
            failed("no_client", CONFIG, &no_client),
            "error: '--client' is required for an http listener\n"
        );
        assert_eq!(
            failed(
                "bad_url",
                CONFIG,
                &request("web", "1.1", "GET", "shop.example.com/")
            ),
            "error: 'shop.example.com/' is not a URL with a scheme, a host and a path\n"
        );
        let mut host = request("web", "1.1", "GET", url);
        host.extend(["--header", "Host: elsewhere"]);
        assert_eq!(
            failed("host", CONFIG, &host),
            "error: Host is the URL's to give: write it in the URL\n"
        );
        assert_eq!(
            failed("http3", CONFIG, &request("web", "3", "GET", url)),
            "error: listener web does not serve HTTP/3\n"
        );
        let invalid = failed(
            "invalid",
            "listeners: {}\n",
            &request("web", "1.1", "GET", url),
        );
        assert!(invalid.starts_with("error: config "), "{invalid}");
        assert!(invalid.contains("cannot be read"), "{invalid}");
    }

    #[test]
    fn a_config_file_that_is_not_there_exits_2() {
        let missing = std::env::temp_dir().join("edgerush-explain-no-such-file.yaml");
        let args = ["--config", missing.to_str().unwrap(), "--listener", "web"];
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let status = command(
            args.iter().map(ToString::to_string),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(status, 2);
        assert!(stdout.is_empty());
        assert!(
            String::from_utf8(stderr)
                .unwrap()
                .contains("cannot be read")
        );
    }

    #[test]
    fn the_command_line_is_read_flag_by_flag() {
        let parsed = |args: &[&str]| parse(args.iter().map(ToString::to_string));
        assert_eq!(parsed(&["--listener", "web", "-h"]), Ok(Parsed::Help));
        assert_eq!(
            parsed(&["--listener", "web"]),
            Err(UsageError::Required("--config <FILE>"))
        );
        assert_eq!(
            parsed(&["--config", "a.yaml"]),
            Err(UsageError::Required("--listener <NAME>"))
        );
        assert_eq!(
            parsed(&["--config", "a.yaml", "--config", "b.yaml"]),
            Err(UsageError::Twice("--config"))
        );
        assert_eq!(parsed(&["--url"]), Err(UsageError::NoValue("--url")));
        assert_eq!(
            parsed(&["--cookie", "a=1"]),
            Err(UsageError::Unexpected("--cookie".to_owned()))
        );
        let headers = [
            "--config",
            "a.yaml",
            "--header",
            "A: 1",
            "--listener",
            "web",
            "--header",
            "B: 2",
            "--header",
            "A: 3",
        ];
        let Ok(Parsed::Explain(options)) = parsed(&headers) else {
            panic!("parsed");
        };
        assert_eq!(options.headers, ["A: 1", "B: 2", "A: 3"]);
        assert_eq!(options.listener, "web");
    }

    #[test]
    fn a_tls_listener_takes_a_name_or_none_and_nothing_else() {
        let tls = CONFIG.replace(
            "  db: {",
            "  sni: { address: \"[::]:443\", protocol: tls, proxy_protocol: off }\n  db: {",
        ) + "tls_routes:\n  - { name: api, listeners: [sni], hostnames: [{ name: api.example.com, falls_through: true }], backends: [{ upstream: api, weight: 1 }] }\n";
        let run = |test: &str, args: &[&str]| explain_on(&tls, test, args);
        let (status, text, _) = run(
            "tls_named",
            &["--listener", "sni", "--sni", "api.example.com"],
        );
        assert_eq!(status, 0);
        assert!(
            text.starts_with("sni (tls)  SNI api.example.com\n\n→ api  chosen\n"),
            "{text}"
        );
        let (status, text, _) = run("tls_unnamed", &["--listener", "sni", "--no-sni"]);
        assert_eq!(status, 0);
        assert!(
            text.starts_with("sni (tls)  no SNI\n\n  a ClientHello that asks for no name"),
            "{text}"
        );
        assert!(text.ends_with("\nrefused   no_route\n"), "{text}");
        let (status, text, _) = run("tls_tcp", &["--listener", "db"]);
        assert_eq!(status, 0);
        assert!(text.starts_with("db (tcp)\n\n→ "), "{text}");

        let failed = |test: &str, args: &[&str]| {
            let (status, stdout, stderr) = run(test, args);
            assert_eq!((status, stdout.as_str()), (2, ""), "{test}");
            stderr
        };
        assert_eq!(
            failed("tls_neither", &["--listener", "sni"]),
            "error: '--sni <NAME>' or '--no-sni' is required for a tls listener\n"
        );
        assert_eq!(
            failed(
                "tls_both",
                &["--listener", "sni", "--sni", "a.test", "--no-sni"]
            ),
            "error: '--sni' and '--no-sni' are given together: a ClientHello asks for a name or none\n"
        );
        assert_eq!(
            failed(
                "tls_http_flag",
                &["--listener", "sni", "--no-sni", "--method", "GET"]
            ),
            "error: '--method' does not apply to a tls listener\n"
        );
        assert_eq!(
            failed("tls_sni_on_tcp", &["--listener", "db", "--sni", "a.test"]),
            "error: '--sni' does not apply to a tcp listener\n"
        );
        let mut http = request("web", "1.1", "GET", "http://shop.example.com/");
        http.push("--no-sni");
        assert_eq!(
            failed("tls_sni_on_http", &http),
            "error: '--no-sni' does not apply to an http listener\n"
        );
        let parsed = |args: &[&str]| parse(args.iter().map(ToString::to_string));
        assert_eq!(
            parsed(&["--no-sni", "--no-sni"]),
            Err(UsageError::Twice("--no-sni"))
        );
        assert_eq!(parsed(&["--sni"]), Err(UsageError::NoValue("--sni")));
    }

    #[test]
    fn a_udp_listener_takes_its_name_alone() {
        let udp = CONFIG
            .replace(
                "  db: {",
                "  dns: { address: \"[::]:53\", protocol: udp }\n  bare: { address: \"[::]:54\", protocol: udp }\n  db: {",
            )
            .replace(
                "upstreams:\n",
                "upstreams:\n  resolver: { protocol: udp, load_balancer: p2c, endpoints: { listed: [] } }\n",
            )
            + "udp_routes:\n  - { name: resolvers, listeners: [dns], backends: [{ upstream: resolver, weight: 1 }] }\n";
        let run = |test: &str, args: &[&str]| explain_on(&udp, test, args);
        let (status, text, _) = run("udp_routed", &["--listener", "dns"]);
        assert_eq!(
            (status, text.as_str()),
            (
                0,
                "dns (udp)\n\n→ resolvers  the listener's one route\n\nroute     resolvers\nbackends  resolver (weight 1)\n"
            )
        );
        let (status, text, _) = run("udp_bare", &["--listener", "bare"]);
        assert_eq!(status, 0);
        assert!(text.ends_with("\ndropped   no_route\n"), "{text}");

        let failed = |test: &str, args: &[&str]| {
            let (status, stdout, stderr) = run(test, args);
            assert_eq!((status, stdout.as_str()), (2, ""), "{test}");
            stderr
        };
        assert_eq!(
            failed(
                "udp_client",
                &["--listener", "dns", "--client", "192.0.2.1"]
            ),
            "error: '--client' does not apply to a udp listener\n"
        );
        assert_eq!(
            failed("udp_sni", &["--listener", "dns", "--no-sni"]),
            "error: '--no-sni' does not apply to a udp listener\n"
        );
    }

    #[test]
    fn help_is_the_usage_on_stdout() {
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let status = command(["--help".to_owned()].into_iter(), &mut stdout, &mut stderr);
        assert_eq!(
            (status, String::from_utf8(stdout).unwrap()),
            (0, USAGE.to_owned())
        );
        assert!(stderr.is_empty());
    }
}
