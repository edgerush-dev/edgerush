//! Who a request must be ([03 §5](../../../docs/03-data-plane.md)): the issuers of JSON Web
//! Tokens a config knows, by name, and what a rule asks of its requests.
//!
//! An issuer's keys travel in the config as its key set, the JSON it publishes (RFC 7517),
//! as a certificate travels as PEM: public material, which every data plane needs to check
//! a token, and no key that can sign, which a set holding one is refused for. A new key set
//! is a new config.

use crate::client_certificate::{
    ClientCertificateAuth, CompiledClientCertificate, NameFault, compile_names,
};
use crate::compile::{Object, Place, Problem};
use crate::{CompiledApiKeys, CompiledUsers, ConfigError, UpstreamId};
use edgerush_jwt::{Issuer, KeySet};
use edgerush_rules::Method;
use http::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

/// The most issuers a rule may trust: a token of any one of them passes.
pub const MOST_ISSUERS: usize = 16;

/// The most headers each of an external check's lists may name, as GEP-1494's.
pub const MOST_EXTERNAL_HEADERS: usize = 64;

/// The longest prefix an HTTP check's path may be given, as GEP-1494's.
pub const LONGEST_EXTERNAL_PATH: usize = 1024;

/// How long an external authorization service is waited for, unless a rule says: Envoy's
/// default, well inside what a service answering from memory takes (03 §5).
pub const EXTERNAL_TIMEOUT: Duration = Duration::from_millis(200);

/// The most of a request's body an external check may be sent, 64 KiB: held whole until
/// the service answers, as a retry's copy is held, and so to the same bound (03 §5, §6).
pub const MOST_FORWARDED_BODY: u32 = 64 * 1024;

/// An issuer of JSON Web Tokens that rules may trust ([03 §5](../../../docs/03-data-plane.md)).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct JwtIssuer {
    /// The `iss` of its tokens, matched exactly: no slash dropped or added, no case folded.
    pub issuer: String,
    /// The audiences its tokens may be for: a token is taken if any one of its own is one of
    /// these. Left out or empty, a token for any audience, or none, is taken.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audiences: Vec<String>,
    /// Its keys, or that none are known yet.
    pub keys: IssuerKeys,
}

/// An issuer's keys.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum IssuerKeys {
    /// Its key set as it publishes it: a JWK Set, in JSON (RFC 7517 §5). Keys that cannot
    /// check a token are set aside; one that holds private material refuses the config.
    Jwks(String),
    /// None known yet, as before the control plane first fetched them: a token of this
    /// issuer is answered 503, not looked at further.
    Unknown,
}

/// What a rule asks of its requests before they go on: a client certificate, a method of
/// authentication, an external service's leave, or any of them together, the certificate
/// checked first and the service asked last; or that it cannot be served. Written as one
/// mapping (`auth: { client_certificate: {...}, jwt: {...}, external: {...} }`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(try_from = "AuthFields", into = "AuthFields")]
pub struct RuleAuth {
    /// The client certificate its requests' connections must have shown, if any.
    pub client_certificate: Option<ClientCertificateAuth>,
    /// The method its requests must pass beside it, if any.
    pub method: Option<RuleMethod>,
    /// The service asked, once the rest has passed, whether a request may go on, if any.
    pub external: Option<ExternalAuth>,
}

/// A rule's method of authentication, or that its auth cannot be served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleMethod {
    /// A JSON Web Token of an issuer it trusts.
    Jwt(JwtAuth),
    /// An API key of a set it names.
    ApiKey(ApiKeyAuth),
    /// A user of a set it names, by basic authentication.
    Basic(BasicAuth),
    /// Nothing can pass: the policy that would say what cannot be served, and every request
    /// is answered 500 (a gRPC call `UNAVAILABLE`), as a backend the control plane could not
    /// follow is. Alone, never beside a client certificate.
    Invalid {
        /// Why, for `explain` and `test` to show; nothing acts on it.
        why: String,
        /// The header it takes API keys in, where it is known to: clients send their keys
        /// there all the same, so its value is never shown.
        key_header: Option<String>,
    },
}

impl RuleAuth {
    /// A rule asking `method` alone.
    #[must_use]
    pub fn method(method: RuleMethod) -> Self {
        Self {
            client_certificate: None,
            method: Some(method),
            external: None,
        }
    }

    /// A rule whose auth cannot be served, for `why`.
    #[must_use]
    pub fn invalid(why: impl Into<String>) -> Self {
        Self::method(RuleMethod::Invalid {
            why: why.into(),
            key_header: None,
        })
    }

    /// This, known now not to be one that can be served, for `why`: of what it asked, only
    /// the header it takes API keys in is kept.
    #[must_use]
    pub fn invalidated(&self, why: impl Into<String>) -> Self {
        Self::invalid(why).keyed_in(self.key_header())
    }

    /// This, where it cannot be served, taking API keys in `header`; one that cannot be such
    /// a header is left out, as the data plane would refuse the whole config for it.
    #[must_use]
    pub fn keyed_in(mut self, header: Option<&str>) -> Self {
        if let Some(RuleMethod::Invalid { key_header, .. }) = &mut self.method {
            *key_header = header
                .filter(|header| is_key_header(header))
                .map(str::to_ascii_lowercase);
        }
        self
    }

    /// The header it takes API keys in, if it takes any, whether or not it can be served.
    fn key_header(&self) -> Option<&str> {
        match self.method.as_ref()? {
            RuleMethod::ApiKey(api_key) => Some(&api_key.header),
            RuleMethod::Invalid { key_header, .. } => key_header.as_deref(),
            RuleMethod::Jwt(_) | RuleMethod::Basic(_) => None,
        }
    }

    /// Why it cannot be served, if it cannot.
    #[must_use]
    pub fn invalid_why(&self) -> Option<&str> {
        match &self.method {
            Some(RuleMethod::Invalid { why, .. }) => Some(why),
            _ => None,
        }
    }

    /// Whether its requests pass `needs`, the authentication that establishes the fields a
    /// limit's key may read. As it compiles ([`CompiledAuth::establishes`]), for whoever
    /// names a rule's limits before it is compiled: the control plane.
    #[must_use]
    pub fn establishes(&self, needs: Method) -> bool {
        match needs {
            Method::Certificate => self.client_certificate.is_some(),
            Method::External => self.external.is_some(),
            Method::Jwt | Method::ApiKey | Method::Basic => matches!(
                (&self.method, needs),
                (Some(RuleMethod::Jwt(_)), Method::Jwt)
                    | (Some(RuleMethod::ApiKey(_)), Method::ApiKey)
                    | (Some(RuleMethod::Basic(_)), Method::Basic)
            ),
        }
    }
}

/// A rule's `auth` as it is written: a client certificate, one method, an external service,
/// or any of them together; or `invalid` alone.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct AuthFields {
    /// A client certificate its port verified, of a name it takes, checked before any
    /// method beside it: on a port that validates no clients, every request is refused.
    /// No certificate, one that did not verify, or a name not taken is answered 403 (a gRPC
    /// call `PERMISSION_DENIED`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_certificate: Option<ClientCertificateAuth>,
    /// A JSON Web Token of an issuer it trusts. At most one of `jwt`, `api_key` and
    /// `basic`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    jwt: Option<JwtAuth>,
    /// An API key of a set it names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    api_key: Option<ApiKeyAuth>,
    /// A user of a set it names, by basic authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    basic: Option<BasicAuth>,
    /// A service asked whether each request may go on, once the rest of `auth` has passed:
    /// alone, or beside a client certificate and one method.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    external: Option<ExternalAuth>,
    /// Nothing can pass: the policy that would say what cannot be served, and every request
    /// is answered 500 (a gRPC call `UNAVAILABLE`), as a backend the control plane could not
    /// follow is. Why, for `explain` and `test` to show; nothing acts on it. Alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invalid: Option<String>,
    /// Beside `invalid` alone: the header it takes API keys in, where it is known to.
    /// Clients send their keys there all the same, so its value is never shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_header: Option<String>,
}

impl TryFrom<AuthFields> for RuleAuth {
    type Error = String;

    fn try_from(fields: AuthFields) -> Result<Self, String> {
        let AuthFields {
            client_certificate,
            jwt,
            api_key,
            basic,
            external,
            invalid,
            key_header,
        } = fields;
        if key_header.is_some() && invalid.is_none() {
            return Err(
                "`auth.key_header` is said beside `invalid` alone: `api_key` says its own"
                    .to_owned(),
            );
        }
        let mut methods = [
            jwt.map(RuleMethod::Jwt),
            api_key.map(RuleMethod::ApiKey),
            basic.map(RuleMethod::Basic),
            invalid.map(|why| RuleMethod::Invalid { why, key_header }),
        ]
        .into_iter()
        .flatten();
        let method = methods.next();
        if methods.next().is_some() {
            return Err(
                "`auth` says more than one of `jwt`, `api_key`, `basic` and `invalid`".to_owned(),
            );
        }
        if matches!(method, Some(RuleMethod::Invalid { .. }))
            && (client_certificate.is_some() || external.is_some())
        {
            return Err(
                "`auth.invalid` stands alone, never beside `client_certificate` or `external`"
                    .to_owned(),
            );
        }
        if method.is_none() && client_certificate.is_none() && external.is_none() {
            return Err(
                "`auth` asks nothing: say `client_certificate`, one of `jwt`, `api_key` and \
                 `basic`, `external`, or several; left out, anyone passes"
                    .to_owned(),
            );
        }
        Ok(Self {
            client_certificate,
            method,
            external,
        })
    }
}

impl From<RuleAuth> for AuthFields {
    fn from(auth: RuleAuth) -> Self {
        let mut fields = Self {
            client_certificate: auth.client_certificate,
            external: auth.external,
            ..Self::default()
        };
        match auth.method {
            Some(RuleMethod::Jwt(jwt)) => fields.jwt = Some(jwt),
            Some(RuleMethod::ApiKey(api_key)) => fields.api_key = Some(api_key),
            Some(RuleMethod::Basic(basic)) => fields.basic = Some(basic),
            Some(RuleMethod::Invalid { why, key_header }) => {
                fields.invalid = Some(why);
                fields.key_header = key_header;
            }
            None => {}
        }
        fields
    }
}

/// A rule's external authorization ([03 §5](../../../docs/03-data-plane.md)): a service asked
/// whether each request may go on, once the rest of its rule's auth has passed, spelled as
/// Gateway API's `ExternalAuth` filter (GEP-1494). The service allows, and the request goes
/// on; denies with a 3xx or 4xx, which its client is answered with; and one that cannot
/// answer in time, or answers what cannot be read, refuses the request 503: it fails closed,
/// never open.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ExternalAuth {
    /// The service, by the name of one of the config's upstreams: its endpoints, balancing,
    /// connections, TLS and protection are that upstream's, as any request to it has them.
    pub upstream: String,
    /// How it is asked: `http` or `grpc`.
    pub protocol: ExternalProtocol,
    /// Milliseconds it is waited for, from the check's sending, a place on its upstream and
    /// a connection included, to its answer's end; never past the request's own deadline.
    /// 200 unless said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub timeout_ms: Option<u64>,
    /// How an HTTP service is asked, and what of its allow goes on: for `http` alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<ExternalHttp>,
    /// How a gRPC service is asked: for `grpc` alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc: Option<ExternalGrpc>,
    /// The request's body, sent to the service with the check. Left out, none is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_body: Option<ForwardBody>,
}

/// A request's body sent to its external authorization service, as GEP-1494's
/// `forwardBody`: read whole once the rest of the rule's auth has passed, and sent to the
/// service and then, once it allows, to the backend.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ForwardBody {
    /// The most of it, in bytes, the service is sent, at most 65,536: a request whose body
    /// is longer is refused 413, never sent in part. 0, none is.
    #[cfg_attr(feature = "schema", schemars(range(max = MOST_FORWARDED_BODY)))]
    pub max_size: u32,
}

/// How an external authorization service is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ExternalProtocol {
    /// A request of the client's method and path, with no body unless its rule forwards
    /// the request's, which a 200 allows.
    Http,
    /// Envoy's external authorization protocol (`envoy.service.auth.v3.Authorization`),
    /// to an upstream spoken to in HTTP/2: the request described in a `CheckRequest`, which
    /// an OK status allows, the request changed as its `ok_response` says.
    Grpc,
}

/// How a gRPC external authorization service is asked.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ExternalGrpc {
    /// The request's headers the service is sent. Left out, all but those of hop and
    /// framing, and the pseudo-headers an HTTP/2 request has: at most 64, each once, none of
    /// the gateway's own (`Content-Length`, `Connection`, …).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "schema", schemars(length(max = MOST_EXTERNAL_HEADERS)))]
    pub allowed_headers: Vec<String>,
}

/// How an HTTP external authorization service is asked, and what of its allow goes on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ExternalHttp {
    /// A prefix the check's path is given before the request's own (`/auth` asks
    /// `/auth/orders/7` of `/orders/7`): starting with `/` and not ending with one, at most
    /// 1,024 bytes of what a path may hold. Left out, the request's path as it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The request's headers the service is sent beside `Host` and `Authorization`, which it
    /// always is; at most 64, each once, none of the gateway's own (`Content-Length`,
    /// `Connection`, …).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "schema", schemars(length(max = MOST_EXTERNAL_HEADERS)))]
    pub allowed_headers: Vec<String>,
    /// The allow's headers copied onto the request to the backend, each in place of the
    /// client's of its name, which is taken off whether or not the allow has one: a header
    /// named here comes from the service or not at all. Each is also what the request
    /// establishes as `auth.external["name"]`, for its limits. Left out, none: at most 64,
    /// each once, none of the gateway's own (`Host`, `Content-Length`, `X-Request-ID`, …).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "schema", schemars(length(max = MOST_EXTERNAL_HEADERS)))]
    pub allowed_response_headers: Vec<String>,
}

/// A rule's basic authentication: of which set of users, the realm it says it is, and
/// whether the backend is sent the credentials.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BasicAuth {
    /// The set its users are of, by its name among the config's `users`.
    pub users: String,
    /// The realm a 401 names in its challenge (RFC 7617): visible ASCII and spaces but
    /// neither `"` nor `\`, at most 128 bytes.
    pub realm: String,
    /// Whether a request that passed is sent on with its `Authorization` field. Left out,
    /// the field is taken off before it goes to a backend or a mirror.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forward_credentials: bool,
}

/// A rule's API key: from which header, of which set, and whether the backend is sent it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ApiKeyAuth {
    /// The set its keys are of, by its name among the config's `api_keys`.
    pub keys: String,
    /// The header a request brings its key in, the whole of its value the key: never
    /// `Authorization`, which is a token's (03 §5).
    pub header: String,
    /// Whether a request that passed is sent on with its key. Left out, the header is
    /// taken off before it goes to a backend or a mirror.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forward_key: bool,
}

/// A rule's JSON Web Token: whose, and whether the backend is sent it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct JwtAuth {
    /// The issuers trusted, by their names in the config's `issuers`: a token of any one of
    /// them passes. At least one, and at most 16, each once, no two of one `issuer`.
    #[cfg_attr(
        feature = "schema",
        schemars(length(min = 1, max = crate::auth::MOST_ISSUERS))
    )]
    pub issuers: Vec<String>,
    /// Whether a request that passed is sent on with its token. Left out, its
    /// `Authorization` field is taken off before it goes to a backend or a mirror.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forward_token: bool,
}

/// What a rule asks of its requests, checked: a client certificate, a method, an external
/// service, or any of them together.
#[derive(Debug, Clone)]
pub struct CompiledAuth {
    /// The client certificate its requests' connections must have shown, checked first.
    pub client_certificate: Option<CompiledClientCertificate>,
    /// The method its requests must pass beside it.
    pub method: Option<CompiledMethod>,
    /// The service asked last, once the rest has passed.
    pub external: Option<Box<CompiledExternal>>,
}

/// A rule's external authorization, checked.
#[derive(Debug, Clone)]
pub struct CompiledExternal {
    /// The service's upstream.
    pub upstream: UpstreamId,
    /// How it is asked.
    pub protocol: ExternalProtocol,
    /// How long it is waited for.
    pub timeout: Duration,
    /// The prefix its check's path is given, if any.
    pub path: Option<Box<str>>,
    /// The request's headers it is sent: over HTTP beside `Host` and `Authorization`; over
    /// gRPC these alone, or all where there are none.
    pub allowed_headers: Box<[HeaderName]>,
    /// The allow's headers copied onto the request in place of the client's, over HTTP.
    pub allowed_response_headers: Box<[HeaderName]>,
    /// Those of them its rule's limits read, by lower-case name, each once: all that is
    /// kept of the allow for a request ([07 §2](../../../docs/07-config-and-dsl.md)).
    pub read: Box<[Box<str>]>,
    /// The most of the request's body it is sent, in bytes: 0, none.
    pub forward_body: usize,
}

/// A rule's method of authentication, checked.
#[derive(Debug, Clone)]
pub enum CompiledMethod {
    /// A JSON Web Token of one of these issuers.
    Jwt {
        /// The issuers, as the config names them.
        issuers: Box<[Arc<Issuer>]>,
        /// Whether a request that passed keeps its `Authorization` field.
        forward_token: bool,
        /// The claims the rule's limits' keys read, each once: what a token's check is
        /// asked for, a key finding its claim at the claim's place here.
        claims: Box<[Box<str>]>,
    },
    /// An API key of this set, read from this header.
    ApiKey {
        /// The set: each key's digest, and its caller's name.
        keys: Arc<CompiledApiKeys>,
        /// The header the key is read from.
        header: HeaderName,
        /// Whether a request that passed keeps that header.
        forward_key: bool,
    },
    /// A user of this set, by basic authentication.
    Basic {
        /// The set: each user's name and password hash.
        users: Arc<CompiledUsers>,
        /// What a 401 says in `WWW-Authenticate`: `Basic realm="…", charset="UTF-8"`.
        challenge: HeaderValue,
        /// Whether a request that passed keeps its `Authorization` field.
        forward_credentials: bool,
    },
    /// Nothing passes: answered 500.
    Invalid {
        /// Why.
        why: Arc<str>,
        /// The header it takes API keys in, where it is known to.
        key_header: Option<HeaderName>,
    },
}

impl CompiledMethod {
    /// One that cannot be served, for `why`, of no known header.
    fn invalid(why: &str) -> Self {
        Self::Invalid {
            why: why.into(),
            key_header: None,
        }
    }
}

impl CompiledAuth {
    /// Whether a rule's requests pass `needs`, the authentication that establishes the
    /// fields a limit's key may read.
    #[must_use]
    pub fn establishes(&self, needs: Method) -> bool {
        match needs {
            Method::Certificate => self.client_certificate.is_some(),
            Method::External => self.external.is_some(),
            Method::Jwt | Method::ApiKey | Method::Basic => matches!(
                (&self.method, needs),
                (Some(CompiledMethod::Jwt { .. }), Method::Jwt)
                    | (Some(CompiledMethod::ApiKey { .. }), Method::ApiKey)
                    | (Some(CompiledMethod::Basic { .. }), Method::Basic)
            ),
        }
    }

    /// The header its method's credential is read from, by its lower-case name, and what a
    /// limit is keyed by instead of it.
    #[must_use]
    pub fn credential(&self) -> Option<(&str, &'static str)> {
        match self.method.as_ref()? {
            CompiledMethod::Jwt { .. } => Some((
                "authorization",
                "`auth.principal`, or a claim, `auth.claims[\"sub\"]`",
            )),
            CompiledMethod::ApiKey { header, .. } => Some((header.as_str(), "`auth.api_key`")),
            CompiledMethod::Basic { .. } => Some(("authorization", "`auth.user`")),
            CompiledMethod::Invalid { .. } => None,
        }
    }

    /// The header its rule's requests carry API keys in, whether or not it can be served.
    #[must_use]
    pub fn key_header(&self) -> Option<&HeaderName> {
        match self.method.as_ref()? {
            CompiledMethod::ApiKey { header, .. } => Some(header),
            CompiledMethod::Invalid { key_header, .. } => key_header.as_ref(),
            CompiledMethod::Jwt { .. } | CompiledMethod::Basic { .. } => None,
        }
    }

    /// Why nothing passes, where it cannot be served.
    #[must_use]
    pub fn invalid(&self) -> Option<&str> {
        match &self.method {
            Some(CompiledMethod::Invalid { why, .. }) => Some(why),
            _ => None,
        }
    }
}

/// The issuers of a config, compiled: by position among their names, which is each one's
/// [`Issuer::id`].
#[derive(Debug, Default)]
pub(crate) struct CompiledIssuers {
    by_name: BTreeMap<String, Arc<Issuer>>,
}

impl CompiledIssuers {
    /// Every issuer, by its id.
    pub(crate) fn all(&self) -> Vec<Arc<Issuer>> {
        self.by_name.values().cloned().collect()
    }

    /// Every issuer's name, by its id.
    pub(crate) fn names(&self) -> Vec<String> {
        self.by_name.keys().cloned().collect()
    }
}

/// The issuers `issuers` states, with their key sets read; every problem pushed to `errors`.
pub(crate) fn compile_issuers(
    issuers: &BTreeMap<String, JwtIssuer>,
    errors: &mut Vec<ConfigError>,
) -> CompiledIssuers {
    let mut by_name = BTreeMap::new();
    for (id, (name, issuer)) in issuers.iter().enumerate() {
        let place = Place::of(Object::Issuer(name.clone()));
        if issuer.issuer.is_empty() {
            errors.push(place.problem(Problem::IssuerEmpty));
        }
        let keys = match &issuer.keys {
            IssuerKeys::Unknown => None,
            IssuerKeys::Jwks(document) => match KeySet::parse(document) {
                Ok(keys) => Some(keys),
                Err(error) => {
                    errors.push(place.problem(Problem::KeySet(error)));
                    None
                }
            },
        };
        by_name.insert(
            name.clone(),
            Arc::new(Issuer::new(
                id,
                issuer.issuer.clone(),
                issuer.audiences.clone(),
                keys,
            )),
        );
    }
    CompiledIssuers { by_name }
}

/// The sets of API keys of a config, read, by name; and the names of those refused, which
/// a rule naming one says nothing more of.
#[derive(Debug, Default)]
pub(crate) struct CompiledApiKeySets {
    by_name: BTreeMap<String, Arc<CompiledApiKeys>>,
    refused: BTreeSet<String>,
}

/// The sets `sets` writes, by name; every problem pushed to `errors`, and each caller's name
/// or key in two of them set aside in each, pushed to `clashes`.
pub(crate) fn compile_api_keys(
    sets: &BTreeMap<String, String>,
    errors: &mut Vec<ConfigError>,
    clashes: &mut Vec<Clash>,
) -> CompiledApiKeySets {
    let mut read = BTreeMap::new();
    let mut refused = BTreeSet::new();
    for (name, text) in sets {
        match CompiledApiKeys::parse(text) {
            Ok(keys) => {
                read.insert(name.clone(), keys);
            }
            Err(error) => {
                errors.push(
                    Place::of(Object::ApiKeys(name.clone())).problem(Problem::ApiKeys(error)),
                );
                refused.insert(name.clone());
            }
        }
    }
    set_aside_api_keys(&mut read, clashes);
    CompiledApiKeySets {
        by_name: read
            .into_iter()
            .map(|(name, keys)| (name, Arc::new(keys)))
            .collect(),
        refused,
    }
}

/// Sets aside, in each set, a caller's name that two sets hold, all its keys; then a key
/// that two sets hold under callers' names of their own, that key alone, its callers going
/// on with their other keys (03 §5). Each pushed to `clashes`, as the sets' names, the
/// callers' and never the key.
fn set_aside_api_keys(sets: &mut BTreeMap<String, CompiledApiKeys>, clashes: &mut Vec<Clash>) {
    // Each caller's name, and the sets that hold it.
    let mut callers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (set, keys) in &*sets {
        for caller in keys.callers() {
            callers
                .entry(caller.to_owned())
                .or_default()
                .push(set.clone());
        }
    }
    callers.retain(|_, holding| holding.len() > 1);
    // Each key of a caller not set aside, and where it is: the set and the caller.
    let mut keys: HashMap<[u8; 32], Vec<(String, String)>> = HashMap::new();
    for (set, held) in &*sets {
        for (digest, caller) in held.keys() {
            if !callers.contains_key(caller) {
                keys.entry(*digest)
                    .or_default()
                    .push((set.clone(), caller.to_owned()));
            }
        }
    }
    keys.retain(|_, holding| holding.len() > 1);
    for held in sets.values_mut() {
        held.set_aside(|digest, caller| callers.contains_key(caller) || keys.contains_key(digest));
    }
    clashes.extend(
        callers
            .into_iter()
            .map(|(name, sets)| Clash::Caller { name, sets }),
    );
    let mut keys: Vec<Vec<(String, String)>> = keys.into_values().collect();
    keys.sort();
    clashes.extend(keys.into_iter().map(|holders| Clash::Key { holders }));
}

/// The sets of users of a config, read, by name; and the names of those refused, which a
/// rule naming one says nothing more of.
#[derive(Debug, Default)]
pub(crate) struct CompiledUserSets {
    by_name: BTreeMap<String, Arc<CompiledUsers>>,
    refused: BTreeSet<String>,
}

/// The sets of users `sets` writes, by name; every problem pushed to `errors`, and each user
/// in two of them set aside in each, pushed to `clashes`.
pub(crate) fn compile_users(
    sets: &BTreeMap<String, String>,
    errors: &mut Vec<ConfigError>,
    clashes: &mut Vec<Clash>,
) -> CompiledUserSets {
    let mut read = BTreeMap::new();
    let mut refused = BTreeSet::new();
    for (name, text) in sets {
        match CompiledUsers::parse(text) {
            Ok(users) => {
                read.insert(name.clone(), users);
            }
            Err(error) => {
                errors.push(Place::of(Object::Users(name.clone())).problem(Problem::Users(error)));
                refused.insert(name.clone());
            }
        }
    }
    set_aside_users(&mut read, clashes);
    CompiledUserSets {
        by_name: read
            .into_iter()
            .map(|(name, users)| (name, Arc::new(users)))
            .collect(),
        refused,
    }
}

/// Sets aside, in each set, a user that two sets hold (03 §5), each pushed to `clashes`, as
/// the sets' names and the user's.
fn set_aside_users(sets: &mut BTreeMap<String, CompiledUsers>, clashes: &mut Vec<Clash>) {
    // Each user, and the sets that hold it.
    let mut users: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (set, held) in &*sets {
        for user in held.names() {
            users.entry(user.to_owned()).or_default().push(set.clone());
        }
    }
    users.retain(|_, holding| holding.len() > 1);
    for held in sets.values_mut() {
        held.set_aside(|user| users.contains_key(user));
    }
    clashes.extend(
        users
            .into_iter()
            .map(|(name, sets)| Clash::User { name, sets }),
    );
}

/// Sets aside what two of the sets of API keys `api_keys`, or two of the sets of users
/// `users`, both hold, as a config's compiling does (03 §5), and writes each set again
/// without it: what the control plane does to the sets it sends, so that what two of its
/// policies' Secrets both hold is set aside before a data plane sees it, as their status
/// says (04 §4). Each set is written again as the data plane reads it, its comments and
/// blank lines dropped; one that cannot be read is left as it is, and sets nothing aside
/// in the others. What was set aside is returned, as compiling says it.
pub fn set_aside_shared(
    api_keys: &mut BTreeMap<String, String>,
    users: &mut BTreeMap<String, String>,
) -> Vec<Clash> {
    let mut clashes = Vec::new();
    let mut read: BTreeMap<String, CompiledApiKeys> = api_keys
        .iter()
        .filter_map(|(name, text)| Some((name.clone(), CompiledApiKeys::parse(text).ok()?)))
        .collect();
    set_aside_api_keys(&mut read, &mut clashes);
    for (name, keys) in read {
        api_keys.insert(name, keys.written());
    }
    let mut read: BTreeMap<String, CompiledUsers> = users
        .iter()
        .filter_map(|(name, text)| Some((name.clone(), CompiledUsers::parse(text).ok()?)))
        .collect();
    set_aside_users(&mut read, &mut clashes);
    for (name, held) in read {
        users.insert(name, held.written());
    }
    clashes
}

/// Whether `header` can be the header a rule's API key is read from: a field name, in any
/// case, and never `Authorization`, which is a token's (03 §5).
#[must_use]
pub fn is_key_header(header: &str) -> bool {
    HeaderName::from_bytes(header.as_bytes())
        .is_ok_and(|header| header != http::header::AUTHORIZATION)
}

/// Whether `realm` can be the realm a rule's basic authentication says in its challenge
/// (RFC 7617): 1 to 128 bytes of visible ASCII and spaces, neither `"` nor `\`.
#[must_use]
pub fn is_realm(realm: &str) -> bool {
    !realm.is_empty()
        && realm.len() <= LONGEST_REALM
        && realm
            .bytes()
            .all(|byte| (byte == b' ' || byte.is_ascii_graphic()) && byte != b'"' && byte != b'\\')
}

/// What two of a config's sets both hold, and so is set aside in each, the rest of them
/// served (03 §5): a request carrying it is refused as one the set does not hold. Who
/// passed must be one caller, whichever rule it passed on, so that a limit keyed by
/// `auth.api_key` or `auth.user` counts one client as one. Nothing of a key is said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Clash {
    /// A caller's name that sets of API keys both hold: all its keys, in each.
    Caller {
        /// The caller's name.
        name: String,
        /// The sets, by name, in order.
        sets: Vec<String>,
    },
    /// A key that sets of API keys both hold, under callers' names of their own: that key
    /// alone, its callers going on with their other keys.
    Key {
        /// Each set holding it, by name, in order, and its caller there.
        holders: Vec<(String, String)>,
    },
    /// A user that sets of users both hold, in each.
    User {
        /// The user.
        name: String,
        /// The sets, by name, in order.
        sets: Vec<String>,
    },
}

impl fmt::Display for Clash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Caller { name, sets } => write!(
                f,
                "the caller `{name}` is in the sets of API keys {}: set aside in {}, its keys refused",
                Listed(sets),
                each(sets.len()),
            ),
            Self::Key { holders } => {
                f.write_str("one key is ")?;
                for (at, (set, caller)) in holders.iter().enumerate() {
                    f.write_str(joint(at, holders.len()))?;
                    write!(f, "`{caller}`'s in the set of API keys `{set}`")?;
                }
                write!(
                    f,
                    ": set aside in {}, the callers keeping their other keys",
                    each(holders.len())
                )
            }
            Self::User { name, sets } => write!(
                f,
                "the user `{name}` is in the sets of users {}: set aside in {}",
                Listed(sets),
                each(sets.len()),
            ),
        }
    }
}

/// Names written as a list: `a` and `b`, or `a`, `b` and `c`.
struct Listed<'a>(&'a [String]);

impl fmt::Display for Listed<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (at, name) in self.0.iter().enumerate() {
            f.write_str(joint(at, self.0.len()))?;
            write!(f, "`{name}`")?;
        }
        Ok(())
    }
}

/// What goes before the item at `at` of a list of `of`.
fn joint(at: usize, of: usize) -> &'static str {
    match at {
        0 => "",
        _ if at + 1 == of => " and ",
        _ => ", ",
    }
}

/// "both" for two, "each" for more.
fn each(of: usize) -> &'static str {
    if of == 2 { "both" } else { "each" }
}

/// The longest realm a rule may say.
const LONGEST_REALM: usize = 128;

/// What `auth` asks of a rule's requests, checked against `issuers`, `api_keys`, `users`
/// and the config's upstreams, `upstream_ids`; every problem pushed to `errors` at `place`,
/// the rule's.
pub(crate) fn rule_auth(
    auth: Option<&RuleAuth>,
    issuers: &CompiledIssuers,
    api_keys: &CompiledApiKeySets,
    users: &CompiledUserSets,
    upstream_ids: &BTreeMap<&str, UpstreamId>,
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> Option<CompiledAuth> {
    let auth = auth?;
    let method = auth
        .method
        .as_ref()
        .map(|method| rule_method(method, issuers, api_keys, users, place, errors));
    let external = match &auth.external {
        Some(external) => match rule_external(external, upstream_ids, place, errors) {
            Some(compiled) => Some(Box::new(compiled)),
            None => {
                return Some(CompiledAuth {
                    client_certificate: None,
                    method: Some(CompiledMethod::invalid(
                        "external authorization that cannot be served",
                    )),
                    external: None,
                });
            }
        },
        None => None,
    };
    let Some(certificate) = &auth.client_certificate else {
        return Some(CompiledAuth {
            client_certificate: None,
            method,
            external,
        });
    };
    let mut faults = Vec::new();
    let compiled = compile_names(certificate.names.as_deref(), &mut faults);
    if faults.is_empty() {
        return Some(CompiledAuth {
            client_certificate: Some(compiled),
            method,
            external,
        });
    }
    errors.extend(faults.into_iter().map(|fault| {
        place.problem(match fault {
            NameFault::Empty => Problem::CertificateNamesEmpty,
            NameFault::TooMany(count) => Problem::CertificateNamesTooMany(count),
            NameFault::Name { name, why } => Problem::CertificateName { name, why },
        })
    }));
    Some(CompiledAuth {
        client_certificate: None,
        method: Some(CompiledMethod::invalid(
            "client certificate names that cannot be listed",
        )),
        external: None,
    })
}

/// Whether `name` is one of the gateway's own headers, which no external service's allow
/// may change ([03 §5](../../../docs/03-data-plane.md)): the ones no rule may change
/// ([`edgerush_filters::RESERVED`]), and the request's ID, which is the gateway's to give.
/// An HTTP check may not copy one; a gRPC allow's change to one is skipped.
#[must_use]
pub fn is_gateways_own(name: &HeaderName) -> bool {
    edgerush_filters::RESERVED.contains(name) || *name == edgerush_filters::request_id::HEADER
}

/// What the compiler refuses of `external` of itself, whatever its upstream: what a control
/// plane checks of an AuthPolicy's `external` before it writes it into a config
/// ([04 §4](../../../docs/04-control-plane.md)), so that a policy the data plane would
/// refuse fails closed on its own rules alone.
#[must_use]
pub fn external_problems(external: &ExternalAuth) -> Vec<Problem> {
    let upstreams = BTreeMap::from([(external.upstream.as_str(), UpstreamId(0))]);
    let mut errors = Vec::new();
    let _compiled = rule_external(external, &upstreams, &Place::route(""), &mut errors);
    errors.into_iter().map(|error| error.problem).collect()
}

/// `external` checked against the config's upstreams, `upstream_ids`; every problem pushed to
/// `errors` at `place`, and none compiled if there was one.
fn rule_external(
    external: &ExternalAuth,
    upstream_ids: &BTreeMap<&str, UpstreamId>,
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> Option<CompiledExternal> {
    let had = errors.len();
    let upstream = upstream_ids.get(external.upstream.as_str()).copied();
    if upstream.is_none() {
        errors.push(place.problem(Problem::UnknownUpstream(external.upstream.clone())));
    }
    if external.timeout_ms == Some(0) {
        errors.push(place.problem(Problem::AuthExternalTimeout));
    }
    let forward_body = external.forward_body.unwrap_or_default().max_size;
    if forward_body > MOST_FORWARDED_BODY {
        errors.push(place.problem(Problem::AuthExternalBodyTooLarge(forward_body)));
    }
    // Settings for the protocol it is not asked over would say what is never done.
    let other = match external.protocol {
        ExternalProtocol::Http => external.grpc.is_some().then_some(("grpc", "http")),
        ExternalProtocol::Grpc => external.http.is_some().then_some(("http", "grpc")),
    };
    if let Some((given, asked)) = other {
        errors.push(place.problem(Problem::AuthExternalOtherProtocol { given, asked }));
    }
    let http = external.http.clone().unwrap_or_default();
    if let Some(path) = &http.path
        && !is_external_path(path)
    {
        errors.push(place.problem(Problem::AuthExternalPath(path.clone())));
    }
    let grpc = external.grpc.clone().unwrap_or_default();
    let (sent, list) = match external.protocol {
        ExternalProtocol::Http => (&http.allowed_headers, "http.allowed_headers"),
        ExternalProtocol::Grpc => (&grpc.allowed_headers, "grpc.allowed_headers"),
    };
    let allowed_headers = external_headers(
        sent,
        list,
        |name| edgerush_filters::RESERVED.contains(name),
        place,
        errors,
    );
    let allowed_response_headers = external_headers(
        &http.allowed_response_headers,
        "http.allowed_response_headers",
        is_gateways_own,
        place,
        errors,
    );
    if errors.len() > had {
        return None;
    }
    Some(CompiledExternal {
        upstream: upstream?,
        protocol: external.protocol,
        timeout: external
            .timeout_ms
            .map_or(EXTERNAL_TIMEOUT, Duration::from_millis),
        path: http.path.map(String::into_boxed_str),
        allowed_headers,
        allowed_response_headers,
        // Its rule's limits are known only once they are gathered.
        read: Box::default(),
        // At most 64 KiB, checked above, which any `usize` holds.
        forward_body: usize::try_from(forward_body).unwrap_or(usize::MAX),
    })
}

/// The headers `list` names, the list `which` of an external check: each a header's name,
/// named once, none that `reserved` refuses, and no more than 64 of them; every problem
/// pushed to `errors` at `place`.
fn external_headers(
    list: &[String],
    which: &'static str,
    reserved: impl Fn(&HeaderName) -> bool,
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> Box<[HeaderName]> {
    if list.len() > MOST_EXTERNAL_HEADERS {
        errors.push(place.problem(Problem::AuthExternalHeadersTooMany {
            list: which,
            count: list.len(),
        }));
    }
    let mut headers: Vec<HeaderName> = Vec::with_capacity(list.len());
    for written in list {
        let Ok(name) = HeaderName::from_bytes(written.as_bytes()) else {
            errors.push(place.problem(Problem::AuthExternalHeader {
                list: which,
                name: written.clone(),
            }));
            continue;
        };
        if reserved(&name) {
            errors.push(place.problem(Problem::AuthExternalHeaderReserved {
                list: which,
                name: written.clone(),
            }));
        } else if headers.contains(&name) {
            errors.push(place.problem(Problem::AuthExternalHeaderTwice {
                list: which,
                name: written.clone(),
            }));
        } else {
            headers.push(name);
        }
    }
    headers.into()
}

/// Whether `path` can be the prefix an HTTP check's path is given: starting with `/` and not
/// ending with one, at most 1,024 bytes, of what GEP-1494 lets a path hold — unreserved and
/// sub-delimiting characters, `/`, `:`, `@`, and `%` with two hex digits.
#[must_use]
pub fn is_external_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() > LONGEST_EXTERNAL_PATH
        || bytes.first() != Some(&b'/')
        || bytes.last() == Some(&b'/')
    {
        return false;
    }
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'%' {
            let escaped = bytes
                .get(at + 1..at + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit));
            if !escaped {
                return false;
            }
            at += 3;
            continue;
        }
        if !(byte.is_ascii_alphanumeric() || b"-/._~!$&'()*+,;=:@".contains(&byte)) {
            return false;
        }
        at += 1;
    }
    true
}

/// What `method` asks of a rule's requests, checked as [`rule_auth`] has it.
fn rule_method(
    method: &RuleMethod,
    issuers: &CompiledIssuers,
    api_keys: &CompiledApiKeySets,
    users: &CompiledUserSets,
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> CompiledMethod {
    match method {
        RuleMethod::Invalid { why, key_header } => CompiledMethod::Invalid {
            why: why.as_str().into(),
            key_header: key_header.as_ref().and_then(|name| {
                let header = HeaderName::from_bytes(name.as_bytes()).ok();
                if header.is_none() {
                    errors.push(place.problem(Problem::AuthKeyHeader(name.clone())));
                }
                header
            }),
        },
        RuleMethod::Basic(basic) => {
            let realm = &basic.realm;
            let challenge = is_realm(realm)
                .then(|| {
                    HeaderValue::try_from(format!("Basic realm=\"{realm}\", charset=\"UTF-8\""))
                        .ok()
                })
                .flatten();
            let Some(challenge) = challenge else {
                errors.push(place.problem(Problem::AuthRealm));
                return CompiledMethod::invalid("no realm");
            };
            let Some(set) = users.by_name.get(&basic.users) else {
                // A set refused is said once, of the set.
                if !users.refused.contains(&basic.users) {
                    errors.push(place.problem(Problem::UnknownUsers(basic.users.clone())));
                }
                return CompiledMethod::invalid("no users");
            };
            CompiledMethod::Basic {
                users: Arc::clone(set),
                challenge,
                forward_credentials: basic.forward_credentials,
            }
        }
        RuleMethod::ApiKey(api_key) => {
            let header = HeaderName::from_bytes(api_key.header.as_bytes());
            let Ok(header) = header else {
                errors.push(place.problem(Problem::AuthKeyHeader(api_key.header.clone())));
                return CompiledMethod::invalid("no header");
            };
            if header == http::header::AUTHORIZATION {
                errors.push(place.problem(Problem::AuthKeyAuthorization));
            }
            let Some(keys) = api_keys.by_name.get(&api_key.keys) else {
                // A set refused is said once, of the set.
                if !api_keys.refused.contains(&api_key.keys) {
                    errors.push(place.problem(Problem::UnknownApiKeys(api_key.keys.clone())));
                }
                return CompiledMethod::invalid("no keys");
            };
            CompiledMethod::ApiKey {
                keys: Arc::clone(keys),
                header,
                forward_key: api_key.forward_key,
            }
        }
        RuleMethod::Jwt(jwt) => {
            if jwt.issuers.is_empty() {
                errors.push(place.problem(Problem::AuthNoIssuers));
            }
            if jwt.issuers.len() > MOST_ISSUERS {
                errors.push(place.problem(Problem::AuthIssuersTooMany(jwt.issuers.len())));
            }
            let mut named = HashSet::new();
            let mut iss = HashSet::new();
            let mut trusted = Vec::with_capacity(jwt.issuers.len());
            for name in &jwt.issuers {
                if !named.insert(name.as_str()) {
                    errors.push(place.problem(Problem::AuthIssuerTwice(name.clone())));
                    continue;
                }
                let Some(issuer) = issuers.by_name.get(name) else {
                    errors.push(place.problem(Problem::UnknownIssuer(name.clone())));
                    continue;
                };
                // The first of two would always be the one a token was checked against.
                if !iss.insert(issuer.issuer()) {
                    errors.push(place.problem(Problem::AuthIssTwice(issuer.issuer().to_owned())));
                }
                trusted.push(Arc::clone(issuer));
            }
            CompiledMethod::Jwt {
                issuers: trusted.into(),
                forward_token: jwt.forward_token,
                // Its rule's limits are known only once they are gathered.
                claims: Box::default(),
            }
        }
    }
}

#[cfg(test)]
mod tests;
