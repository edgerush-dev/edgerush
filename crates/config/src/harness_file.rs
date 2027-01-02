//! What the development harness reads from its config file: a config as the model states it,
//! the files its certificates are read from ([07 §1](../../../docs/07-config-and-dsl.md)),
//! the file of the rate-limiting engine's limits (07 §2), and the files of its issuers' key
//! sets.
//!
//! Certificates are a resource of their own, which a [`Config`] never reads with the rest.
//! The harness stands in for the control plane, which will read them from Secrets, by
//! reading them from the files named here: the file itself holds no key. The engine's
//! limits are a resource of their own too, read from the file named here.

use crate::{
    AddressRanges, Certificate, Config, Cors, DataPlane, IssuerKeys, JwtIssuer, Limits, Listener,
    RateLimiting, Route, TcpRoute, TlsRoute, Tracing, UdpRoute, Upstream,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// A data plane's config file, as the development harness (`edgerush proxy --config`) reads
/// it: the config's sections, and the files of the certificates they name. The file and
/// those certificate files are read again every second; a change takes over without
/// dropping a request, and a file that is not valid leaves the config before it running.
/// Listeners are bound at the start: one that is new or has moved, or HTTP/3 turned on or
/// off, takes a restart.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(title = "EdgeRush config file"))]
#[serde(deny_unknown_fields)]
pub struct HarnessFile {
    /// Where requests come in, by name.
    #[cfg_attr(
        feature = "schema",
        schemars(extend("maxProperties" = crate::compile::MOST_LISTENERS))
    )]
    pub listeners: BTreeMap<String, Listener>,
    /// The routes of `http` and `https` listeners, in order of precedence among otherwise
    /// equal matches; empty for none.
    pub routes: Vec<Route>,
    /// The routes of `tcp` listeners: one for each.
    #[serde(default)]
    pub tcp_routes: Vec<TcpRoute>,
    /// The routes of `tls` listeners, in order of precedence among equally specific
    /// hostnames.
    #[serde(default)]
    pub tls_routes: Vec<TlsRoute>,
    /// The routes of `udp` listeners: at most one for each.
    #[serde(default)]
    pub udp_routes: Vec<UdpRoute>,
    /// The upstreams that backends and mirrors name, by name.
    pub upstreams: BTreeMap<String, Upstream>,
    /// The data plane's own settings; left out, each has its value.
    #[serde(default)]
    pub data_plane: DataPlane,
    /// How the data plane enforces the rate limits its rules are under; left out, it
    /// enforces none, though it checks them.
    #[serde(default)]
    pub rate_limiting: Option<RateLimiting>,
    /// How the data plane traces its requests; left out, it traces none.
    #[serde(default)]
    pub tracing: Option<Tracing>,
    /// The files of each certificate that listeners and upstreams name, by its name. A key
    /// is never written into the config file itself.
    #[serde(default)]
    pub certificates: BTreeMap<String, CertificateFiles>,
    /// The file of the rate-limiting engine's limits, which routes and route rules name,
    /// relative to the config file's directory unless it is absolute: read and looked at
    /// again with the config file. Left out, rate limiting is off and no limit can be named.
    #[serde(default)]
    pub limits_file: Option<PathBuf>,
    /// The issuers of JSON Web Tokens that rules trust, by name, each naming the file of its
    /// key set.
    #[serde(default)]
    pub issuers: BTreeMap<String, IssuerFile>,
    /// Which origins' pages may read the answers of the rules that name each (CORS), by
    /// name.
    #[serde(default)]
    pub cors: BTreeMap<String, Cors>,
    /// Lists of client addresses that rules allow or deny, by name.
    #[serde(default)]
    pub address_lists: BTreeMap<String, AddressRanges>,
    /// The sets of API keys that rules take, by name, each naming its file: read again
    /// with the config file.
    #[serde(default)]
    pub api_keys: BTreeMap<String, ApiKeysFile>,
    /// The sets of users that rules take by basic authentication, by name, each naming its
    /// file: read again with the config file.
    #[serde(default)]
    pub users: BTreeMap<String, UsersFile>,
}

/// A set of users as the harness file states one: the file it is written in, as htpasswd
/// writes one, a user a line as `user:hash`, each hash SHA-crypt's (`$5$` or `$6$`); `#`
/// lines and blank lines skipped.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UsersFile {
    /// The file, relative to the config file's directory unless it is absolute.
    pub file: PathBuf,
}

/// A set of API keys as the harness file states one: the file it is written in, a key a
/// line as `name:<the key's SHA-256 in hex>`, never the key; `#` lines and blank lines
/// skipped.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ApiKeysFile {
    /// The file, relative to the config file's directory unless it is absolute.
    pub file: PathBuf,
}

/// An issuer of JSON Web Tokens as the harness file states one: as the config states it,
/// its keys inline, or read from the file of its key set, one of the two, as Envoy's
/// `local_jwks` takes either. The harness reads that file again, as it reads a
/// certificate's, so that keys rotated into it are taken; a standalone data plane can have
/// it kept current by whatever fetches the issuer's keys. A config written as YAML, its keys
/// inline, is a harness file again.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct IssuerFile {
    /// The `iss` of its tokens, matched exactly.
    pub issuer: String,
    /// The audiences its tokens may be for, any one of them; left out or empty, any.
    #[serde(default)]
    pub audiences: Vec<String>,
    /// The file of its key set, a JWK Set in JSON (RFC 7517 §5), relative to the config
    /// file's directory unless it is absolute; in place of `keys`.
    #[serde(default)]
    pub jwks_file: Option<PathBuf>,
    /// Its keys, as the config states them; in place of `jwks_file`.
    #[serde(default)]
    pub keys: Option<IssuerKeys>,
}

/// The two files a certificate is read from, each relative to the config file's directory
/// unless it is absolute.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CertificateFiles {
    /// The certificate, then the intermediates that lead from it towards a root, in PEM.
    pub chain_file: PathBuf,
    /// Its private key, in PEM.
    pub key_file: PathBuf,
}

impl HarnessFile {
    /// The config the file states, with the certificates `read` from their files, the
    /// engine's `limits` read from theirs, and the key set of each issuer that names a file,
    /// in `key_sets` by the issuer's name, and each set of API keys read from its file, in
    /// `api_keys` by its name, and each set of users read from its file, in `users` by its
    /// name. An issuer that states neither its keys nor a key set there has no keys known.
    #[must_use]
    pub fn into_config(
        self,
        read: BTreeMap<String, Certificate>,
        limits: Option<Limits>,
        mut key_sets: BTreeMap<String, String>,
        api_keys: BTreeMap<String, String>,
        users: BTreeMap<String, String>,
    ) -> Config {
        // Every section by name, so that one the model gains cannot be left out here.
        Config {
            listeners: self.listeners,
            routes: self.routes,
            tcp_routes: self.tcp_routes,
            tls_routes: self.tls_routes,
            udp_routes: self.udp_routes,
            upstreams: self.upstreams,
            data_plane: self.data_plane,
            rate_limiting: self.rate_limiting,
            tracing: self.tracing,
            // The harness reads no system's store: an upstream of a file lists its own.
            system_authorities: Vec::new(),
            certificates: read,
            api_keys,
            users,
            limits,
            cors: self.cors,
            address_lists: self.address_lists,
            issuers: self
                .issuers
                .into_iter()
                .map(|(name, file)| {
                    let read = key_sets.remove(&name).map(IssuerKeys::Jwks);
                    let keys = file.keys.or(read).unwrap_or(IssuerKeys::Unknown);
                    let issuer = JwtIssuer {
                        issuer: file.issuer,
                        audiences: file.audiences,
                        keys,
                    };
                    (name, issuer)
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECTIONS: &str = r#"
listeners:
  web: { address: "[::]:443", protocol: https, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate, tls: { certificates: [shop], without_sni: shop } }
routes: []
tcp_routes: []
tls_routes: []
udp_routes: []
upstreams: { u: { load_balancer: p2c, endpoints: { listed: [] } } }
data_plane: { set_aside_ms: 7 }
cors: { app: { allow_origins: ["https://app.example"], allow_credentials: false, max_age_s: 5 } }
address_lists: { office: [203.0.113.0/24] }
"#;

    /// The file states a config, section for section, and names each certificate's two
    /// files; the config it makes has the certificates the harness read.
    #[test]
    fn a_harness_file_states_a_config_and_names_its_certificates_files() {
        let yaml = format!(
            "{SECTIONS}certificates: {{ shop: {{ chain_file: shop.crt, key_file: /keys/shop.key }} }}\n"
        );
        let file: HarnessFile = serde_saphyr::from_str(&yaml).unwrap();
        assert_eq!(
            file.certificates["shop"],
            CertificateFiles {
                chain_file: "shop.crt".into(),
                key_file: "/keys/shop.key".into(),
            }
        );
        let shop = Certificate {
            chain: "C".to_owned(),
            key: "K".to_owned(),
        };
        let config = file.into_config(
            BTreeMap::from([("shop".to_owned(), shop.clone())]),
            None,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        );
        let mut stated: Config = serde_saphyr::from_str(SECTIONS).unwrap();
        stated.certificates.insert("shop".to_owned(), shop);
        assert_eq!(config, stated);
    }

    /// An issuer names the file of its key set, and the config it makes holds the set as
    /// read; or it states its keys as the config does.
    #[test]
    fn a_harness_file_names_each_issuers_key_set_file() {
        let yaml = format!(
            "{SECTIONS}issuers: {{ idp: {{ issuer: https://idp.example.com/, audiences: [shop], jwks_file: keys/idp.json }}, other: {{ issuer: o, jwks_file: o.json }} }}\n"
        );
        let file: HarnessFile = serde_saphyr::from_str(&yaml).unwrap();
        assert_eq!(
            file.issuers["idp"].jwks_file,
            Some(PathBuf::from("keys/idp.json"))
        );
        let config = file.into_config(
            BTreeMap::new(),
            None,
            BTreeMap::from([("idp".to_owned(), r#"{"keys":[]}"#.to_owned())]),
            BTreeMap::new(),
            BTreeMap::new(),
        );
        assert_eq!(
            config.issuers["idp"],
            JwtIssuer {
                issuer: "https://idp.example.com/".to_owned(),
                audiences: vec!["shop".to_owned()],
                keys: IssuerKeys::Jwks(r#"{"keys":[]}"#.to_owned()),
            }
        );
        assert_eq!(config.issuers["other"].keys, IssuerKeys::Unknown);
        let inline = format!(
            "{SECTIONS}issuers: {{ idp: {{ issuer: i, keys: {{ jwks: '{{\"keys\":[]}}' }} }} }}\n"
        );
        let file: HarnessFile = serde_saphyr::from_str(&inline).unwrap();
        let config = file.into_config(
            BTreeMap::new(),
            None,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        );
        assert_eq!(
            config.issuers["idp"].keys,
            IssuerKeys::Jwks(r#"{"keys":[]}"#.to_owned())
        );
    }

    /// A set of API keys names its file, and the config it makes holds the set as read.
    #[test]
    fn a_harness_file_names_each_sets_api_keys_file() {
        let yaml = format!("{SECTIONS}api_keys: {{ shop: {{ file: keys/shop.keys }} }}\n");
        let file: HarnessFile = serde_saphyr::from_str(&yaml).unwrap();
        assert_eq!(file.api_keys["shop"].file, PathBuf::from("keys/shop.keys"));
        let read = BTreeMap::from([("shop".to_owned(), "acme:ab\n".to_owned())]);
        let config = file.into_config(
            BTreeMap::new(),
            None,
            BTreeMap::new(),
            read.clone(),
            BTreeMap::new(),
        );
        assert_eq!(config.api_keys, read);
    }

    /// A set of users names its file, and the config it makes holds the set as read.
    #[test]
    fn a_harness_file_names_each_sets_users_file() {
        let yaml = format!("{SECTIONS}users: {{ admins: {{ file: admins.htpasswd }} }}\n");
        let file: HarnessFile = serde_saphyr::from_str(&yaml).unwrap();
        assert_eq!(file.users["admins"].file, PathBuf::from("admins.htpasswd"));
        let read = BTreeMap::from([("admins".to_owned(), "ann:$5$x$y\n".to_owned())]);
        let config = file.into_config(
            BTreeMap::new(),
            None,
            BTreeMap::new(),
            BTreeMap::new(),
            read.clone(),
        );
        assert_eq!(config.users, read);
    }

    /// A certificate is its two files, both named; a key written into the file is refused.
    #[test]
    fn a_harness_file_cannot_hold_a_key() {
        let with = |certificates: &str| {
            let yaml = format!("{SECTIONS}certificates: {{ shop: {certificates} }}\n");
            serde_saphyr::from_str::<HarnessFile>(&yaml).map(|_| ())
        };
        assert!(with("{ chain_file: a, key_file: b }").is_ok());
        assert!(with("{ chain: C, key: K }").is_err());
        assert!(with("{ chain_file: a, key: K }").is_err());
        assert!(with("{ chain_file: a }").is_err());
    }
}
