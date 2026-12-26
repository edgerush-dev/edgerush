//! EdgeRush's client of the Kubernetes API: it lists and watches the kinds EdgeRush reads,
//! and writes what EdgeRush keeps. The data plane follows the EndpointSlices of the
//! namespaces its upstreams name ([02 §4](../../../docs/02-architecture.md),
//! [03 §6](../../../docs/03-data-plane.md)); the control plane, Ingresses, IngressClasses,
//! Services and Secrets ([04 §1](../../../docs/04-control-plane.md)). [`Kind`] says what is
//! asked of each, [`Watch`] what to ask next, and [`follow`] keeps asking.
//!
//! What the operator makes it keeps by server-side apply with force, under a field manager
//! of its own, and deletes by name or by label ([05 §2](../../../docs/05-operator.md)):
//! [`ApiServer::apply`], [`ApiServer::apply_status`], [`ApiServer::delete`] and
//! [`ApiServer::delete_all`]; and takes its finalizer off a resource by
//! [`ApiServer::patch`], as of the version read. Others write what they own with a field manager of their own
//! beside it, as the control plane does its authority's bundle in a ControlPlane's status.
//!
//! In a cluster it is [`ApiServer::in_cluster`]: the API server the pod's environment names,
//! as Kubernetes' own clients find it, its certificate checked against the address it is
//! reached by and trusted only if the service account's authority signed it; and the
//! service account's token, read again a minute after it was last read, as the kubelet
//! replaces it before it expires. A token that cannot be read again keeps the last one.
//!
//! Lists, watches and writes share one HTTP/2 connection, opened when first needed and again
//! once it has failed, and another beside it once each has as many streams open as the API
//! server allows, as Kubernetes' own clients do. Every answer is bounded: a
//! list's page in size and time, a watch's event in size, a watch in how long it may go
//! without a byte.

use boring::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use boring::x509::X509;
use boring::x509::store::X509StoreBuilder;
use bytes::{Bytes, BytesMut};
use connections::{Body, Connections};
use h2::client::SendRequest;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER, USER_AGENT};
use http::{HeaderMap, Method, StatusCode};
use k8s_openapi::List;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Status, WatchEvent};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::{Instant, timeout};

/// Where a pod's service account is mounted: its token and its cluster's authority.
pub const SERVICE_ACCOUNT: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

/// The most a list's page may be.
pub const MOST_PAGE_BYTES: usize = 32 << 20;

/// The most one event of a watch may be: etcd keeps an object of at most 1.5 MiB, some
/// 2 MiB as JSON.
pub const MOST_EVENT_BYTES: usize = 4 << 20;

/// The most of an error's body that is read for its message.
const MOST_ERROR_BYTES: usize = 64 << 10;

/// The content type of a server-side apply: YAML, of which JSON is a part, and JSON is sent.
const APPLY: &str = "application/apply-patch+yaml";

/// How a delete is asked to go: the object at once, what it owns after it, as `kubectl`
/// deletes by default; not waiting on what it owns, nor leaving that behind.
const BACKGROUND: &str = "propagationPolicy=Background";

/// How long the API server is asked to keep a watch open before it ends it, after which it
/// is begun again from where it was.
const WATCH_SECONDS: u32 = 300;

/// How long things may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// Connecting, the handshakes included; an answer's head; and a list's page whole.
    pub answer: Duration,
    /// The most a watch may go without a byte, bookmarks included, which the API server
    /// sends about once a minute, before it is taken to have failed.
    pub quiet: Duration,
    /// How long a token read is used before it is read again.
    pub token_reread: Duration,
    /// How often a connection is sent a PING, and so asked whether it still lives.
    pub ping: Duration,
    /// The most a PING may go unanswered before its connection is taken to have gone
    /// silent, and closed.
    pub pong: Duration,
}

impl Default for Timing {
    /// The PINGs as Kubernetes' own clients send them: every 30 s, 15 s to answer.
    fn default() -> Self {
        Self {
            answer: Duration::from_secs(30),
            quiet: Duration::from_secs(360),
            token_reread: Duration::from_secs(60),
            ping: Duration::from_secs(30),
            pong: Duration::from_secs(15),
        }
    }
}

/// Why the API server could not be asked, or what it answered instead.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApiError {
    /// The environment names no API server.
    #[error(
        "the environment names no API server: KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT"
    )]
    NoServer,
    /// `KUBERNETES_SERVICE_PORT` is not a port.
    #[error("KUBERNETES_SERVICE_PORT `{0}` is not a port from 1 to 65535")]
    Port(String),
    /// The authorities trusted to sign the API server's certificate cannot be read.
    #[error("the API server's authorities: {0}")]
    Authorities(String),
    /// TLS could not be set up.
    #[error("TLS: {0}")]
    Tls(String),
    /// The service account's token cannot be read, and none was read before.
    #[error("the service account's token: {0}")]
    Token(String),
    /// A namespace that is not a namespace's name, which would not make a path.
    #[error("`{0}` is not a namespace's name")]
    Namespace(String),
    /// A namespace's objects asked for of a kind whose objects are the cluster's.
    #[error("a {0} is the cluster's, not a namespace's")]
    NotNamespaced(&'static str),
    /// A name that no object can have, which would not make a field selector.
    #[error("`{0}` is not an object's name")]
    Name(String),
    /// An object asked for by its name alone of a kind whose objects are a namespace's.
    #[error("a {0} is a namespace's, and has no name of its own in the cluster")]
    Namespaced(&'static str),
    /// The API server could not be connected to, or its certificate is not trusted.
    #[error("connecting to the API server: {0}")]
    Connect(String),
    /// HTTP/2 failed on the connection or the stream.
    #[error("HTTP/2: {0}")]
    Http(String),
    /// The API server took longer than it may.
    #[error("the API server took too long")]
    TimedOut,
    /// The API server answered with a status other than 200: 410 for a version, or a
    /// list's token, that it no longer has.
    #[error("the API server answered {code}: {message}")]
    Answered {
        /// The status.
        code: u16,
        /// What it said, if anything.
        message: String,
        /// How long it asks to be left before it is asked again (`Retry-After`), if it is
        /// too busy (429) or failing (5xx) and says so.
        retry_after: Option<Duration>,
    },
    /// An answer larger than it may be.
    #[error("{0} larger than {1} bytes")]
    TooLarge(&'static str, usize),
    /// An answer that is not what was asked for.
    #[error("an answer that cannot be read: {0}")]
    Unreadable(String),
    /// An object of a list or a watch that its type cannot read, by its kind, namespace and
    /// name, and why. Nothing of the list, or after it in the watch, is taken: going on
    /// without an object, a policy that guards a route say, would be to serve what no one
    /// asked for.
    #[error("{0} cannot be read, and no change to its kind is taken until it is mended: {1}")]
    UnreadableObject(String, String),
    /// Objects asked for by label, of no label, which would be every object of a kind
    /// there.
    #[error("objects asked for by label, of no label")]
    NoLabels,
}

impl ApiError {
    /// Whether the API server no longer has what was asked from (410 Gone), and the objects
    /// must be listed afresh.
    #[must_use]
    pub fn is_gone(&self) -> bool {
        matches!(self, Self::Answered { code: 410, .. })
    }

    /// How long the API server asks to be left before it is asked again, if it does.
    #[must_use]
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Answered { retry_after, .. } => *retry_after,
            _ => None,
        }
    }

    /// Whether this is the API server's 409: an object written as of a version it has
    /// moved past, or created where there is one already.
    #[must_use]
    pub fn is_conflict(&self) -> bool {
        matches!(self, Self::Answered { code: 409, .. })
    }

    /// Whether this is the API server's 404: no such object, or no such namespace.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::Answered { code: 404, .. })
    }

    /// Whether this is the API server's 403: a right the service account does not hold, or
    /// a namespace being deleted, where nothing new may be made.
    #[must_use]
    pub fn is_forbidden(&self) -> bool {
        matches!(self, Self::Answered { code: 403, .. })
    }

    /// Whether this is the API server's 422: an object it refuses as written, by its schema,
    /// its CEL rules or an admission policy's.
    #[must_use]
    pub fn is_invalid(&self) -> bool {
        matches!(self, Self::Answered { code: 422, .. })
    }
}

/// The API server, and what it is asked with.
pub struct ApiServer {
    /// Its host, an address or a name, which its certificate must carry.
    host: String,
    /// Its port.
    port: u16,
    /// `host:port`, an IPv6 address in brackets.
    authority: String,
    connector: SslConnector,
    token: Token,
    timing: Timing,
    connections: Connections,
}

impl std::fmt::Debug for ApiServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiServer")
            .field("authority", &self.authority)
            .finish_non_exhaustive()
    }
}

/// The service account's token, and when it was read.
struct Token {
    path: PathBuf,
    held: Mutex<Option<(String, Instant)>>,
}

impl ApiServer {
    /// The API server of the cluster the pod is in, as its environment and service account
    /// name it.
    ///
    /// # Errors
    ///
    /// An [`ApiError`] for an environment that names no API server, or authorities that
    /// cannot be read.
    pub fn in_cluster() -> Result<Self, ApiError> {
        let host = std::env::var("KUBERNETES_SERVICE_HOST").ok();
        let port = std::env::var("KUBERNETES_SERVICE_PORT").ok();
        let (host, port) = server(host.as_deref(), port.as_deref())?;
        let account = Path::new(SERVICE_ACCOUNT);
        let authorities = std::fs::read_to_string(account.join("ca.crt"))
            .map_err(|error| ApiError::Authorities(error.to_string()))?;
        Self::new(
            &host,
            port,
            &authorities,
            account.join("token"),
            Timing::default(),
        )
    }

    /// The API server at `host` and `port`, its certificate signed by one of `authorities`
    /// (PEM) for `host`, asked with the token in the file at `token`.
    ///
    /// # Errors
    ///
    /// An [`ApiError`] for authorities that cannot be read, or TLS that cannot be set up.
    pub fn new(
        host: &str,
        port: u16,
        authorities: &str,
        token: PathBuf,
        timing: Timing,
    ) -> Result<Self, ApiError> {
        let setup = |error: boring::error::ErrorStack| ApiError::Tls(error.to_string());
        let mut builder = SslConnector::builder(SslMethod::tls()).map_err(setup)?;
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .map_err(setup)?;
        builder.set_verify(SslVerifyMode::PEER);
        let read = X509::stack_from_pem(authorities.as_bytes())
            .map_err(|error| ApiError::Authorities(error.to_string()))?;
        if read.is_empty() {
            return Err(ApiError::Authorities("no certificate in them".to_owned()));
        }
        let mut trusted = X509StoreBuilder::new().map_err(setup)?;
        for authority in read {
            trusted.add_cert(authority).map_err(setup)?;
        }
        // These alone: the machine's own store is not consulted.
        builder
            .set_verify_cert_store(trusted.build())
            .map_err(setup)?;
        builder.set_alpn_protos(b"\x02h2").map_err(setup)?;
        let authority = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        Ok(Self {
            host: host.to_owned(),
            port,
            authority,
            connector: builder.build(),
            token: Token {
                path: token,
                held: Mutex::new(None),
            },
            timing,
            connections: Connections::default(),
        })
    }

    /// The same, each answer waited for at most `most`.
    pub(crate) fn answering_within(mut self, most: Duration) -> Self {
        self.timing.answer = self.timing.answer.min(most);
        self
    }

    /// A page of `K`'s objects in `scope`, of at most `limit`: the first, or the one
    /// `continue_from` continues to, each object trimmed as [`Kind::trim`] keeps it.
    ///
    /// # Errors
    ///
    /// An [`ApiError`]: [`ApiError::is_gone`] when the token is too old,
    /// [`ApiError::TooLarge`] for a page larger than [`MOST_PAGE_BYTES`].
    pub async fn list<K: Kind>(
        &self,
        scope: &Scope,
        limit: u32,
        continue_from: Option<&str>,
    ) -> Result<List<K>, ApiError> {
        let mut path = format!("{}?limit={limit}", kind::collection::<K>(scope)?);
        fields_into::<K>(scope, &mut path);
        labels_into(scope, &mut path);
        if let Some(token) = continue_from {
            path.push_str("&continue=");
            encode_into(&mut path, token);
        }
        let deadline = Instant::now() + self.timing.answer;
        let body = self.get(&path, deadline).await?;
        let page = read_whole(body, MOST_PAGE_BYTES, "a list's page", deadline).await?;
        let mut page: List<K> =
            serde_json::from_slice(&page).map_err(|error| unreadable::page::<K>(&page, &error))?;
        page.items.iter_mut().for_each(K::trim);
        Ok(page)
    }

    /// A watch of `K`'s objects in `scope` from version `from`, with bookmarks.
    ///
    /// # Errors
    ///
    /// An [`ApiError`]: [`ApiError::is_gone`] when the version is too old.
    pub async fn watch<K: Kind>(&self, scope: &Scope, from: &str) -> Result<Events<K>, ApiError> {
        let mut path = format!(
            "{}?watch=true&allowWatchBookmarks=true&timeoutSeconds={WATCH_SECONDS}",
            kind::collection::<K>(scope)?
        );
        fields_into::<K>(scope, &mut path);
        labels_into(scope, &mut path);
        path.push_str("&resourceVersion=");
        encode_into(&mut path, from);
        let body = self.get(&path, Instant::now() + self.timing.answer).await?;
        Ok(Events {
            body,
            pending: BytesMut::new(),
            quiet: self.timing.quiet,
            kind: PhantomData,
        })
    }

    /// Merges `patch`, JSON, into `K`'s object `name` in `namespace`, as `kubectl patch
    /// --type merge` does (RFC 7386): a field it states takes the place of the one there, a
    /// list whole, and one it leaves out is left as it is. A `metadata.resourceVersion` it
    /// states makes it wait on that version: what a list is written whole by, such as a
    /// resource's finalizers, whoever set each.
    ///
    /// # Errors
    ///
    /// An [`ApiError`]: [`ApiError::is_conflict`] when the object has changed since the
    /// version stated, [`ApiError::is_not_found`] for an object gone.
    pub async fn patch<K: Kind>(
        &self,
        namespace: &str,
        name: &str,
        patch: &serde_json::Value,
    ) -> Result<(), ApiError> {
        let path = object_path::<K>(namespace, name)?;
        self.merge(&path, patch).await
    }

    /// Merges `patch`, JSON, into the status of `K`'s object `name` in `namespace`, as
    /// `kubectl patch --subresource status --type merge` does (RFC 7386): a field it states
    /// takes the place of the one there, a list whole, and one it leaves out is left as it
    /// is. Nothing but the status is changed, whatever the patch says of the rest.
    ///
    /// # Errors
    ///
    /// An [`ApiError`]: what the API server answered if not 200, such as 403 without the
    /// permission to update the status, or 404 for an object gone.
    pub async fn patch_status<K: Kind>(
        &self,
        namespace: &str,
        name: &str,
        patch: &serde_json::Value,
    ) -> Result<(), ApiError> {
        let mut path = object_path::<K>(namespace, name)?;
        path.push_str("/status");
        self.merge(&path, patch).await
    }

    /// Merges `patch` into what `path` names.
    async fn merge(&self, path: &str, patch: &serde_json::Value) -> Result<(), ApiError> {
        let body = serde_json::to_vec(patch).map_err(|error| ApiError::Http(error.to_string()))?;
        let deadline = Instant::now() + self.timing.answer;
        let merge = ("application/merge-patch+json", Bytes::from(body));
        // What it answers, the object as it now is, is not needed.
        let _object = self
            .send(Method::PATCH, path, Some(merge), deadline)
            .await?;
        Ok(())
    }

    /// `K`'s object `name` in `namespace`, as it is now; none if there is none.
    ///
    /// # Errors
    ///
    /// An [`ApiError`] for anything the API server answers but the object or 404.
    pub async fn object<K: Kind>(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<Option<K>, ApiError> {
        let path = object_path::<K>(namespace, name)?;
        let deadline = Instant::now() + self.timing.answer;
        match self.get(&path, deadline).await {
            Ok(body) => self.read_object(body, deadline).await.map(Some),
            Err(ApiError::Answered { code: 404, .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Creates `object`, `K`'s, in `namespace`: the object as the API server has made it.
    ///
    /// # Errors
    ///
    /// An [`ApiError`]: [`ApiError::is_conflict`] when there is one of its name already.
    pub async fn create<K: Kind + serde::Serialize>(
        &self,
        namespace: &str,
        object: &K,
    ) -> Result<K, ApiError> {
        let path = kind::collection::<K>(&Scope::namespace(namespace)?)?;
        self.write(Method::POST, &path, object).await
    }

    /// Replaces `K`'s object `name` in `namespace` with `object`, as of the version its
    /// metadata says it was read at: the object as the API server now has it.
    ///
    /// # Errors
    ///
    /// An [`ApiError`]: [`ApiError::is_conflict`] when it has changed since that version.
    pub async fn replace<K: Kind + serde::Serialize>(
        &self,
        namespace: &str,
        name: &str,
        object: &K,
    ) -> Result<K, ApiError> {
        let path = object_path::<K>(namespace, name)?;
        self.write(Method::PUT, &path, object).await
    }

    /// Replaces the status of `K`'s object `name` in `namespace` (`""` for a kind whose
    /// objects are the cluster's) with `status`, as of `version`, the `resourceVersion` it
    /// was read at: the object is sent with its metadata and status alone, as the API server
    /// takes nothing else of it there.
    ///
    /// # Errors
    ///
    /// An [`ApiError`]: [`ApiError::is_conflict`] when it has changed since that version.
    pub async fn replace_status<K: Kind>(
        &self,
        namespace: &str,
        name: &str,
        version: &str,
        status: &impl serde::Serialize,
    ) -> Result<(), ApiError> {
        let mut path = object_path::<K>(namespace, name)?;
        path.push_str("/status");
        let body = status_object::<K>(namespace, name, Some(version), status)?;
        let deadline = Instant::now() + self.timing.answer;
        // What it answers, the object as it now is, is not needed.
        let _object = self
            .send(
                Method::PUT,
                &path,
                Some(("application/json", Bytes::from(body))),
                deadline,
            )
            .await?;
        Ok(())
    }

    /// Applies `object`, `K`'s object `name` in `namespace` (`""` for a kind whose objects
    /// are the cluster's), by server-side apply with force under field manager `manager`:
    /// the object is made if there is none, and of one there, the fields `object` states
    /// become `manager`'s and take the values it gives them, whoever set them before. Fields
    /// `manager` stated in its last apply and `object` leaves out are removed, unless
    /// another manager holds them too; fields others alone set are left as they are.
    /// `object` states its `apiVersion`, `kind` and `metadata.name`, as every apply must,
    /// and no `resourceVersion`, which would make the apply wait on a version: the object as
    /// it now is comes back.
    ///
    /// # Errors
    ///
    /// An [`ApiError`]: [`ApiError::is_invalid`] for an object the API server refuses as
    /// written, [`ApiError::is_forbidden`] without the right to write it.
    pub async fn apply<K: Kind>(
        &self,
        manager: &str,
        namespace: &str,
        name: &str,
        object: &impl serde::Serialize,
    ) -> Result<K, ApiError> {
        let mut path = object_path::<K>(namespace, name)?;
        manager_into(&mut path, manager);
        let body = serde_json::to_vec(object).map_err(|error| ApiError::Http(error.to_string()))?;
        let deadline = Instant::now() + self.timing.answer;
        let answered = self
            .send(
                Method::PATCH,
                &path,
                Some((APPLY, Bytes::from(body))),
                deadline,
            )
            .await?;
        self.read_object(answered, deadline).await
    }

    /// Applies `status` as the status of `K`'s object `name` in `namespace` (`""` for a
    /// kind whose objects are the cluster's), as [`ApiServer::apply`] does an object, under
    /// field manager `manager`: the fields of the status it states are `manager`'s, and
    /// those another manager states are left to it, as the operator's conditions are beside
    /// the control plane's bundle in a ControlPlane's. Nothing but the status is changed.
    ///
    /// # Errors
    ///
    /// An [`ApiError`]: [`ApiError::is_not_found`] for an object gone, as a status is never
    /// made without its object.
    pub async fn apply_status<K: Kind>(
        &self,
        manager: &str,
        namespace: &str,
        name: &str,
        status: &impl serde::Serialize,
    ) -> Result<(), ApiError> {
        self.apply_status_of::<K>(manager, namespace, name, None, status)
            .await
    }

    /// Applies `status` as [`ApiServer::apply_status`] does, as of `version`, the
    /// `resourceVersion` the object was read at: applied only while the object is still at
    /// that version, so that what it was decided from is what it changes.
    ///
    /// # Errors
    ///
    /// An [`ApiError`]: [`ApiError::is_conflict`] where the object has moved past that
    /// version, nothing applied.
    pub async fn apply_status_at<K: Kind>(
        &self,
        manager: &str,
        namespace: &str,
        name: &str,
        version: &str,
        status: &impl serde::Serialize,
    ) -> Result<(), ApiError> {
        self.apply_status_of::<K>(manager, namespace, name, Some(version), status)
            .await
    }

    /// Applies `status`, as of `version` where there is one.
    async fn apply_status_of<K: Kind>(
        &self,
        manager: &str,
        namespace: &str,
        name: &str,
        version: Option<&str>,
        status: &impl serde::Serialize,
    ) -> Result<(), ApiError> {
        let mut path = object_path::<K>(namespace, name)?;
        path.push_str("/status");
        manager_into(&mut path, manager);
        let body = status_object::<K>(namespace, name, version, status)?;
        let deadline = Instant::now() + self.timing.answer;
        // What it answers, the object as it now is, is not needed.
        let _object = self
            .send(
                Method::PATCH,
                &path,
                Some((APPLY, Bytes::from(body))),
                deadline,
            )
            .await?;
        Ok(())
    }

    /// Deletes `K`'s object `name` in `namespace` (`""` for a kind whose objects are the
    /// cluster's), and what it owns after it, in the background: whether there was one. One
    /// with finalizers is gone once they have run.
    ///
    /// # Errors
    ///
    /// An [`ApiError`] for anything the API server answers but a deletion or 404, such as
    /// [`ApiError::is_forbidden`] without the right to delete it.
    pub async fn delete<K: Kind>(&self, namespace: &str, name: &str) -> Result<bool, ApiError> {
        let mut path = object_path::<K>(namespace, name)?;
        path.push('?');
        path.push_str(BACKGROUND);
        let deadline = Instant::now() + self.timing.answer;
        // What it answers, the object as its deletion leaves it or a status, is not needed.
        match self.send(Method::DELETE, &path, None, deadline).await {
            Ok(_answered) => Ok(true),
            Err(error) if error.is_not_found() => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Deletes every object of `K`'s in `scope` that carries each of `labels`, as
    /// [`ApiServer::delete`] does one, by one request the API server answers once it has
    /// deleted them: what the operator made where no owner reference reaches. A kind whose
    /// objects are a namespace's is deleted a namespace at a time, as the API server deletes
    /// no collection across them.
    ///
    /// # Errors
    ///
    /// [`ApiError::NoLabels`] for no labels, asking nothing, as that would delete every
    /// object of the kind there; an [`ApiError`] for anything the API server answers but a
    /// deletion, such as [`ApiError::is_forbidden`] without `deletecollection` on the kind.
    pub async fn delete_all<K: Kind>(
        &self,
        scope: &Scope,
        labels: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), ApiError> {
        if labels.is_empty() {
            return Err(ApiError::NoLabels);
        }
        if K::NAMESPACED && matches!(scope, Scope::Cluster | Scope::Labelled(_)) {
            return Err(ApiError::Namespaced(K::KIND));
        }
        let mut path = kind::collection::<K>(scope)?;
        path.push_str("?labelSelector=");
        let mut selector = kind::selector(labels);
        if let Scope::Labelled(more) | Scope::LabelledIn(_, more) = scope {
            selector.push(',');
            selector.push_str(more);
        }
        encode_into(&mut path, &selector);
        fields_into::<K>(scope, &mut path);
        path.push('&');
        path.push_str(BACKGROUND);
        let deadline = Instant::now() + self.timing.answer;
        // What it answers, the list of what it deleted, is not needed.
        let _deleted = self.send(Method::DELETE, &path, None, deadline).await?;
        Ok(())
    }

    /// Sends `object` with `method` to `path`, and reads back what the API server made of
    /// it.
    async fn write<K: Kind + serde::Serialize>(
        &self,
        method: Method,
        path: &str,
        object: &K,
    ) -> Result<K, ApiError> {
        let body = serde_json::to_vec(object).map_err(|error| ApiError::Http(error.to_string()))?;
        let deadline = Instant::now() + self.timing.answer;
        let answered = self
            .send(
                method,
                path,
                Some(("application/json", Bytes::from(body))),
                deadline,
            )
            .await?;
        self.read_object(answered, deadline).await
    }

    /// The object `body` holds, trimmed as [`Kind::trim`] keeps it.
    async fn read_object<K: Kind>(&self, body: Body, deadline: Instant) -> Result<K, ApiError> {
        let read = read_whole(body, MOST_PAGE_BYTES, "an object", deadline).await?;
        let mut object: K = serde_json::from_slice(&read)
            .map_err(|error| ApiError::Unreadable(error.to_string()))?;
        object.trim();
        Ok(object)
    }

    /// The body of what `path` answers with 200, its head by `deadline`; or what it
    /// answered instead.
    async fn get(&self, path: &str, deadline: Instant) -> Result<Body, ApiError> {
        self.send(Method::GET, path, None, deadline).await
    }

    /// The body of what `path` answers `method` with, with `body` of its content type if
    /// any, with 200, its head by `deadline`; or what it answered instead.
    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<(&'static str, Bytes)>,
        deadline: Instant,
    ) -> Result<Body, ApiError> {
        let token = self.token.read(self.timing.token_reread).await?;
        let mut request = http::Request::builder()
            .method(method)
            .uri(format!("https://{}{path}", self.authority))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(ACCEPT, "application/json")
            .header(USER_AGENT, "edgerush");
        if let Some((content_type, _)) = &body {
            request = request.header(CONTENT_TYPE, *content_type);
        }
        let request = request
            .body(())
            .map_err(|error| ApiError::Http(error.to_string()))?;
        let place = tokio::time::timeout_at(deadline, self.connections.place(|| self.connect()))
            .await
            .map_err(|_| ApiError::TimedOut)??;
        let answered = async {
            let (answer, mut stream) = place
                .sender()
                .send_request(request, body.is_none())
                .map_err(|error| ApiError::Http(error.to_string()))?;
            if let Some((_, body)) = body {
                stream
                    .send_data(body, true)
                    .map_err(|error| ApiError::Http(error.to_string()))?;
            }
            answer
                .await
                .map_err(|error| ApiError::Http(error.to_string()))
        };
        let answer = tokio::time::timeout_at(deadline, answered)
            .await
            .map_err(|_| {
                place.leave();
                ApiError::TimedOut
            })??;
        let (head, body) = answer.into_parts();
        let body = Body::new(body, place);
        // A create is answered 201, and a delete whose finalizers have yet to run may be
        // answered 202: successes as 200 is.
        if matches!(
            head.status,
            StatusCode::OK | StatusCode::CREATED | StatusCode::ACCEPTED
        ) {
            return Ok(body);
        }
        let said = read_whole(body, MOST_ERROR_BYTES, "an error", deadline)
            .await
            .unwrap_or_default();
        let message = serde_json::from_slice::<Status>(&said)
            .ok()
            .and_then(|status| status.message)
            .unwrap_or_default();
        Err(ApiError::Answered {
            code: head.status.as_u16(),
            message,
            retry_after: retry_after(head.status, &head.headers),
        })
    }

    /// A new connection.
    async fn connect(&self) -> Result<SendRequest<Bytes>, ApiError> {
        let connect = |error: String| ApiError::Connect(error);
        let socket = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|error| connect(error.to_string()))?;
        let configured = self
            .connector
            .configure()
            .map_err(|error| ApiError::Tls(error.to_string()))?;
        // The certificate is checked against the host as the environment names it, an
        // address as an address.
        let secured = tokio_boring::connect(configured, &self.host, socket)
            .await
            .map_err(|error| connect(format!("{error:?}")))?;
        if secured.ssl().selected_alpn_protocol() != Some(&b"h2"[..]) {
            return Err(connect("the API server did not agree on HTTP/2".to_owned()));
        }
        connections::open(secured, self.timing.ping, self.timing.pong).await
    }
}

/// `manager`, as the field manager of a server-side apply with force, written into the query
/// of a path that has none yet.
fn manager_into(path: &mut String, manager: &str) {
    path.push_str("?fieldManager=");
    encode_into(path, manager);
    path.push_str("&force=true");
}

/// `K`'s object `name` in `namespace` (`""` for the cluster's) with `status` and nothing else,
/// as of `version` if a version is asked for, as JSON: what is sent for its status alone,
/// which the API server takes nothing else of.
fn status_object<K: Kind>(
    namespace: &str,
    name: &str,
    version: Option<&str>,
    status: &impl serde::Serialize,
) -> Result<Vec<u8>, ApiError> {
    let api_version = if K::GROUP.is_empty() {
        K::VERSION.to_owned()
    } else {
        format!("{}/{}", K::GROUP, K::VERSION)
    };
    let mut metadata = serde_json::json!({ "name": name });
    if let Some(version) = version {
        metadata["resourceVersion"] = serde_json::Value::from(version);
    }
    if !namespace.is_empty() {
        metadata["namespace"] = serde_json::Value::from(namespace);
    }
    let object = serde_json::json!({
        "apiVersion": api_version,
        "kind": K::KIND,
        "metadata": metadata,
        "status": status,
    });
    serde_json::to_vec(&object).map_err(|error| ApiError::Http(error.to_string()))
}

/// The path of `K`'s object `name` in `namespace`.
fn object_path<K: Kind>(namespace: &str, name: &str) -> Result<String, ApiError> {
    // A kind whose objects are the cluster's is named in no namespace.
    let scope = match (K::NAMESPACED, namespace) {
        (false, "") => Scope::Cluster,
        (false, _) => return Err(ApiError::NotNamespaced(K::KIND)),
        (true, namespace) => Scope::namespace(namespace)?,
    };
    let mut path = kind::collection::<K>(&scope)?;
    path.push('/');
    encode_into(&mut path, name);
    Ok(path)
}

/// A watch's events, as the API server sends them.
#[derive(Debug)]
pub struct Events<K> {
    body: Body,
    /// What has come of an event not yet whole.
    pending: BytesMut,
    quiet: Duration,
    kind: PhantomData<fn() -> K>,
}

impl<K: Kind> Events<K> {
    /// The next event, its object trimmed as [`Kind::trim`] keeps it, or none when the API
    /// server has ended the watch.
    ///
    /// # Errors
    ///
    /// An [`ApiError`] for an event too large or unreadable, a watch quiet too long, or one
    /// that failed; the watch is begun again then.
    pub async fn next(&mut self) -> Option<Result<WatchEvent<K>, ApiError>> {
        loop {
            // One event a line.
            while let Some(end) = self.pending.iter().position(|b| *b == b'\n') {
                if end > MOST_EVENT_BYTES {
                    return Some(Err(ApiError::TooLarge("a watch's event", MOST_EVENT_BYTES)));
                }
                let line = self.pending.split_to(end + 1);
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                return Some(
                    serde_json::from_slice::<WatchEvent<K>>(&line)
                        .map(|mut event| {
                            if let WatchEvent::Added(object)
                            | WatchEvent::Modified(object)
                            | WatchEvent::Deleted(object) = &mut event
                            {
                                object.trim();
                            }
                            event
                        })
                        .map_err(|error| unreadable::event::<K>(&line, &error)),
                );
            }
            if self.pending.len() > MOST_EVENT_BYTES {
                return Some(Err(ApiError::TooLarge("a watch's event", MOST_EVENT_BYTES)));
            }
            match timeout(self.quiet, self.body.data()).await {
                Err(_) => {
                    self.body.leave();
                    return Some(Err(ApiError::TimedOut));
                }
                Ok(None) => return None,
                Ok(Some(Err(error))) => return Some(Err(error)),
                Ok(Some(Ok(chunk))) => self.pending.extend_from_slice(&chunk),
            }
        }
    }
}

impl Token {
    /// The token: as last read, or read again if that was `reread` ago or longer, the last
    /// kept if it cannot be.
    async fn read(&self, reread: Duration) -> Result<String, ApiError> {
        let mut held = self.held.lock().await;
        if let Some((token, at)) = held.as_ref()
            && at.elapsed() < reread
        {
            return Ok(token.clone());
        }
        let read = std::fs::read_to_string(&self.path)
            .map_err(|error| error.to_string())
            .and_then(|token| {
                let token = token.trim().to_owned();
                if token.is_empty() {
                    Err("it is empty".to_owned())
                } else {
                    Ok(token)
                }
            });
        match (read, held.take()) {
            (Ok(token), _) => {
                *held = Some((token.clone(), Instant::now()));
                Ok(token)
            }
            // Kept, and tried again next time.
            (Err(_), Some((token, at))) => {
                *held = Some((token.clone(), at));
                Ok(token)
            }
            (Err(why), None) => Err(ApiError::Token(why)),
        }
    }
}

/// The API server's host and port, from what the environment says of them.
fn server(host: Option<&str>, port: Option<&str>) -> Result<(String, u16), ApiError> {
    let (Some(host), Some(port)) = (host.filter(|h| !h.is_empty()), port) else {
        return Err(ApiError::NoServer);
    };
    let number = port
        .parse::<u16>()
        .ok()
        .filter(|number| *number != 0)
        .ok_or_else(|| ApiError::Port(port.to_owned()))?;
    Ok((host.to_owned(), number))
}

/// The field selectors of `K` and of `scope`, if either has one, written into a query: an
/// object named alone is selected by its name.
fn fields_into<K: Kind>(scope: &Scope, query: &mut String) {
    let named = match scope {
        Scope::Named(name) => Some(format!("metadata.name={name}")),
        _ => None,
    };
    let fields: Vec<&str> = K::FIELDS.into_iter().chain(named.as_deref()).collect();
    if !fields.is_empty() {
        query.push_str("&fieldSelector=");
        encode_into(query, &fields.join(","));
    }
}

/// The label selector of a labelled `scope`, written into a query.
fn labels_into(scope: &Scope, query: &mut String) {
    if let Scope::Labelled(selector) | Scope::LabelledIn(_, selector) = scope {
        query.push_str("&labelSelector=");
        encode_into(query, selector);
    }
}

/// `value` written into a query, every byte but RFC 3986's unreserved percent-encoded:
/// versions and list tokens are opaque.
fn encode_into(query: &mut String, value: &str) {
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            query.push(char::from(byte));
        } else {
            query.push_str(&format!("%{byte:02X}"));
        }
    }
}

/// A body whole, if it is no larger than `most` and comes by `deadline`.
async fn read_whole(
    mut body: Body,
    most: usize,
    what: &'static str,
    deadline: Instant,
) -> Result<Bytes, ApiError> {
    let mut whole = BytesMut::new();
    let read = async {
        while let Some(chunk) = body.data().await {
            let chunk = chunk?;
            if whole.len() + chunk.len() > most {
                return Err(ApiError::TooLarge(what, most));
            }
            whole.extend_from_slice(&chunk);
        }
        Ok(())
    };
    let read = tokio::time::timeout_at(deadline, read).await;
    let Ok(read) = read else {
        body.leave();
        return Err(ApiError::TimedOut);
    };
    read?;
    Ok(whole.freeze())
}

/// The longest [`retry_after`] heeds. The API server asks for 32 s at most; what asks for
/// more is something else on the way to it, and may ask for more than a clock can hold.
const MOST_RETRY_AFTER: Duration = Duration::from_secs(60);

/// How long an answer of `status` with these headers asks to be left before it is asked
/// again: its `Retry-After`, in seconds as the API server writes it, of a 429 or a 5xx, those
/// Kubernetes' own clients heed it of; [`MOST_RETRY_AFTER`] if it asks for longer.
fn retry_after(status: StatusCode, headers: &HeaderMap) -> Option<Duration> {
    if status != StatusCode::TOO_MANY_REQUESTS && !status.is_server_error() {
        return None;
    }
    let seconds = headers
        .get(RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()?;
    Some(Duration::from_secs(seconds).min(MOST_RETRY_AFTER))
}

mod connections;
mod follow;
pub mod gateway_api;
mod kind;
pub mod lease;
mod unreadable;
mod watch;

pub use follow::{Failure, Listed, Retry, follow};
pub use kind::{KEY_SECRET, Kind, Scope};
pub use watch::{Request, Watch, WatchError};

#[cfg(any(test, feature = "testing"))]
pub mod testing;
#[cfg(test)]
mod tests;
