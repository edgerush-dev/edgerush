//! The Secrets an AuthPolicy's `apiKey` and `basic` name
//! ([04 §1](../../../docs/04-control-plane.md)): labelled, so that the control plane keeps
//! their data, which it keeps of no other Secret but a certificate's.

/// The label a Secret of credentials carries, its value [`API_KEYS`] or [`USERS`].
pub const LABEL: &str = "gateway.edgerush.dev/credentials";

/// [`LABEL`]'s value on a Secret of API keys: each data key a caller's name, its value the
/// caller's keys, one a line.
pub const API_KEYS: &str = "api-keys";

/// [`LABEL`]'s value on a Secret of users, held under [`USERS_KEY`].
pub const USERS: &str = "users";

/// The data key a Secret of users holds them under, as htpasswd's lines; its other data
/// keys are not read.
pub const USERS_KEY: &str = "auth";
