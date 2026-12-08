//! Who a request must be ([03 §5](../../../docs/03-data-plane.md)): the issuers of JSON Web
//! Tokens a config knows, by name, and what a rule asks of its requests.
//!
//! An issuer's keys travel in the config as its key set, the JSON it publishes (RFC 7517),
//! as a certificate travels as PEM: public material, which every data plane needs to check
//! a token, and no key that can sign, which a set holding one is refused for. A new key set
//! is a new config.

use crate::compile::{Object, Place, Problem};
use crate::{CompiledApiKeys, CompiledUsers, ConfigError};
use edgerush_jwt::{Issuer, KeySet};
use edgerush_rules::Method;
use http::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

/// The most issuers a rule may trust: a token of any one of them passes.
pub const MOST_ISSUERS: usize = 16;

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

/// What a rule asks of its requests before they go on.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RuleAuth {
    /// A JSON Web Token of an issuer it trusts.
    Jwt(JwtAuth),
    /// An API key of a set it names.
    ApiKey(ApiKeyAuth),
    /// A user of a set it names, by basic authentication.
    Basic(BasicAuth),
    /// Nothing can pass: the policy that would say what cannot be served, and every request
    /// is answered 500 (a gRPC call `UNAVAILABLE`), as a backend the control plane could not
    /// follow is. Why, for `explain` and `test` to show; nothing acts on it.
    Invalid(String),
}

impl RuleAuth {
    /// The authentication its requests pass, which establishes the fields a limit's key may
    /// read; none where nothing passes. As it compiles to ([`CompiledAuth::establishes`]),
    /// for whoever names a rule's limits before it is compiled: the control plane.
    #[must_use]
    pub fn establishes(&self) -> Option<Method> {
        match self {
            Self::Jwt(_) => Some(Method::Jwt),
            Self::ApiKey(_) => Some(Method::ApiKey),
            Self::Basic(_) => Some(Method::Basic),
            Self::Invalid(_) => None,
        }
    }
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

/// What a rule asks of its requests, checked.
#[derive(Debug, Clone)]
pub enum CompiledAuth {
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
    Invalid(Arc<str>),
}

impl CompiledAuth {
    /// The authentication a rule's requests pass, which establishes the fields a limit's
    /// key may read; none where nothing passes.
    #[must_use]
    pub fn establishes(&self) -> Option<Method> {
        match self {
            Self::Jwt { .. } => Some(Method::Jwt),
            Self::ApiKey { .. } => Some(Method::ApiKey),
            Self::Basic { .. } => Some(Method::Basic),
            Self::Invalid(_) => None,
        }
    }

    /// The header its credential is read from, by its lower-case name, and what a limit is
    /// keyed by instead of it.
    #[must_use]
    pub fn credential(&self) -> Option<(&str, &'static str)> {
        match self {
            Self::Jwt { .. } => Some((
                "authorization",
                "`auth.principal`, or a claim, `auth.claims[\"sub\"]`",
            )),
            Self::ApiKey { header, .. } => Some((header.as_str(), "`auth.api_key`")),
            Self::Basic { .. } => Some(("authorization", "`auth.user`")),
            Self::Invalid(_) => None,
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

/// What `auth` asks of a rule's requests, checked against `issuers`, `api_keys` and
/// `users`; every problem pushed to `errors` at `place`, the rule's.
pub(crate) fn rule_auth(
    auth: Option<&RuleAuth>,
    issuers: &CompiledIssuers,
    api_keys: &CompiledApiKeySets,
    users: &CompiledUserSets,
    place: &Place,
    errors: &mut Vec<ConfigError>,
) -> Option<CompiledAuth> {
    match auth? {
        RuleAuth::Invalid(why) => Some(CompiledAuth::Invalid(why.as_str().into())),
        RuleAuth::Basic(basic) => {
            let realm = &basic.realm;
            let challenge = is_realm(realm)
                .then(|| {
                    HeaderValue::try_from(format!("Basic realm=\"{realm}\", charset=\"UTF-8\""))
                        .ok()
                })
                .flatten();
            let Some(challenge) = challenge else {
                errors.push(place.problem(Problem::AuthRealm));
                return Some(CompiledAuth::Invalid("no realm".into()));
            };
            let Some(set) = users.by_name.get(&basic.users) else {
                // A set refused is said once, of the set.
                if !users.refused.contains(&basic.users) {
                    errors.push(place.problem(Problem::UnknownUsers(basic.users.clone())));
                }
                return Some(CompiledAuth::Invalid("no users".into()));
            };
            Some(CompiledAuth::Basic {
                users: Arc::clone(set),
                challenge,
                forward_credentials: basic.forward_credentials,
            })
        }
        RuleAuth::ApiKey(api_key) => {
            let header = HeaderName::from_bytes(api_key.header.as_bytes());
            let Ok(header) = header else {
                errors.push(place.problem(Problem::AuthKeyHeader(api_key.header.clone())));
                return Some(CompiledAuth::Invalid("no header".into()));
            };
            if header == http::header::AUTHORIZATION {
                errors.push(place.problem(Problem::AuthKeyAuthorization));
            }
            let Some(keys) = api_keys.by_name.get(&api_key.keys) else {
                // A set refused is said once, of the set.
                if !api_keys.refused.contains(&api_key.keys) {
                    errors.push(place.problem(Problem::UnknownApiKeys(api_key.keys.clone())));
                }
                return Some(CompiledAuth::Invalid("no keys".into()));
            };
            Some(CompiledAuth::ApiKey {
                keys: Arc::clone(keys),
                header,
                forward_key: api_key.forward_key,
            })
        }
        RuleAuth::Jwt(jwt) => {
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
            Some(CompiledAuth::Jwt {
                issuers: trusted.into(),
                forward_token: jwt.forward_token,
                // Its rule's limits are known only once they are gathered.
                claims: Box::default(),
            })
        }
    }
}

#[cfg(test)]
mod tests;
