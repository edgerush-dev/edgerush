//! `edgerush explain` and `edgerush test` without their command lines
//! ([22](../../../docs/22-explain-and-test.md)): a request as they state it ([`asked`]), and
//! where the data plane would send it and why ([`Snapshot::explain`]), and a connection to a
//! `tcp` or `tls` listener ([`Snapshot::explain_connection`]) and datagrams to a `udp` one
//! ([`Snapshot::explain_datagrams`]); the file of tests and
//! what makes it valid ([`test_file`]). Nothing here reads a file or writes to a stream; the
//! binary does that.

pub mod asked;
mod connected;
mod datagrams;
mod explained;
#[cfg(test)]
mod fixtures;
pub mod runner;
pub mod test_file;

pub use asked::{Asked, Invalid, Shown};
pub use connected::Connected;
pub use datagrams::Datagrams;
pub use explained::{Explained, STAND_IN_ID, Snapshot, Unexplained, protocol_name};
