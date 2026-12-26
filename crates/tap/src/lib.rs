//! `edgerush tap`: a data plane's requests, watched as they end.
//!
//! A pure crate: no I/O, no clock. It holds what someone watching asks for ([`Ask`]), what
//! of a request they are shown ([`Hiding`]), the lines a data plane answers with ([`line()`],
//! [`Word`]) and how `edgerush tap` lays them out to be read ([`text`]).
//!
//! What is shown of a request is what its access-log record says and its headers, which the
//! log leaves out. Headers and queries are where secrets travel, so every name is shown and
//! a value only where it is known to be safe, or was asked for by name; credentials never
//! are. A hidden value is never copied: what is written of it is its length.

mod ask;
mod hide;
mod line;
mod text;

pub use ask::{Ask, AskError, Filters, MOST_NAMES, Status, seconds};
pub use hide::{Hiding, is_credential};
pub use line::{Ended, Word, line};
pub use text::text;
