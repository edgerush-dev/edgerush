//! Default-deny egress ([03 §6](../../../docs/03-data-plane.md), 09 §2): the addresses a
//! data plane never sends to, of those it discovers or resolves, as `edgerush-egress`
//! states them for the gateway's every pod.

pub use edgerush_egress::{Denied, Refusal};
