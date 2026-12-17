//! gRPC's messages followed through a request's body as its bytes pass, to know how much of
//! a message not yet whole has come. tonic keeps those bytes, out of sight, until the
//! message is whole; what passes on its way there is what can be counted.
//!
//! A message on the wire is a prefix of five bytes, a flag and its length, big-endian, then
//! that many bytes (gRPC over HTTP/2, "Length-Prefixed-Message"). Nothing here checks a
//! length against what a call takes: tonic refuses a message longer than that as it reads
//! the prefix, and the body is read no further.

/// The length of a message's prefix: a flag, and four bytes of length.
const PREFIX: usize = 5;

/// What passing some bytes of a body came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Passed {
    /// Whether a message became whole with them, one at least.
    pub whole: bool,
    /// The bytes that have come of the message under way, its prefix among them: none
    /// between messages.
    pub under_way: u64,
}

/// Where a body is among its messages.
#[derive(Debug, Clone, Copy, Default)]
pub struct Framing {
    /// The prefix of the message under way, as far as it has come.
    prefix: [u8; PREFIX],
    /// How many bytes of that prefix have come.
    prefixed: usize,
    /// The bytes still to come of the message under way, once its prefix has.
    left: u64,
    /// The bytes that have come of it, its prefix among them.
    under_way: u64,
}

impl Framing {
    /// A body at its start.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `bytes` pass, the body's next: whether a message became whole with them, and how
    /// much has come of the one then under way.
    pub fn pass(&mut self, mut bytes: &[u8]) -> Passed {
        let mut whole = false;
        while !bytes.is_empty() {
            if self.prefixed < PREFIX {
                let take = (PREFIX - self.prefixed).min(bytes.len());
                let (taken, rest) = bytes.split_at(take);
                self.prefix[self.prefixed..self.prefixed + take].copy_from_slice(taken);
                self.prefixed += take;
                self.under_way += take as u64;
                bytes = rest;
                if self.prefixed < PREFIX {
                    break;
                }
                let [_, a, b, c, d] = self.prefix;
                self.left = u64::from(u32::from_be_bytes([a, b, c, d]));
            } else {
                let take = usize::try_from(self.left)
                    .unwrap_or(usize::MAX)
                    .min(bytes.len());
                self.left -= take as u64;
                self.under_way += take as u64;
                bytes = &bytes[take..];
            }
            if self.left == 0 {
                // An empty message is whole with its prefix.
                *self = Self::default();
                whole = true;
            }
        }
        Passed {
            whole,
            under_way: self.under_way,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// A message of `length` bytes as it is on the wire.
    fn framed(length: usize) -> Vec<u8> {
        let mut message = vec![0];
        message.extend_from_slice(&u32::try_from(length).unwrap().to_be_bytes());
        message.resize(PREFIX + length, 7);
        message
    }

    /// A message that comes whole in one read leaves nothing under way: what a synchronous
    /// data plane's ask is.
    #[test]
    fn a_message_come_whole_leaves_nothing_under_way() {
        let mut framing = Framing::new();
        let passed = framing.pass(&framed(100));
        assert_eq!(
            passed,
            Passed {
                whole: true,
                under_way: 0
            }
        );
    }

    /// A message short of its last byte is under way for all that has come, its prefix
    /// among it, and whole with that byte.
    #[test]
    fn a_message_short_of_its_end_is_under_way_until_its_last_byte() {
        let mut framing = Framing::new();
        let message = framed(1_000);
        let (most, last) = message.split_at(message.len() - 1);
        assert_eq!(
            framing.pass(most),
            Passed {
                whole: false,
                under_way: 1_004
            }
        );
        assert_eq!(
            framing.pass(last),
            Passed {
                whole: true,
                under_way: 0
            }
        );
    }

    /// A prefix that comes in parts is read across them, and counted as it comes.
    #[test]
    fn a_prefix_come_in_parts_is_read_across_them() {
        let mut framing = Framing::new();
        let message = framed(3);
        assert_eq!(framing.pass(&message[..2]).under_way, 2);
        assert_eq!(framing.pass(&message[2..6]).under_way, 6);
        assert!(framing.pass(&message[6..]).whole);
    }

    /// An empty message is whole with its prefix; the next starts after it.
    #[test]
    fn an_empty_message_is_whole_with_its_prefix() {
        let mut framing = Framing::new();
        let mut bytes = framed(0);
        bytes.extend_from_slice(&framed(4)[..7]);
        assert_eq!(
            framing.pass(&bytes),
            Passed {
                whole: true,
                under_way: 7
            }
        );
    }

    proptest! {
        /// However messages are cut into reads, after each read what is under way is what
        /// has come since the last message's end, and a read says a message whole exactly
        /// when one ended within it.
        #[test]
        fn what_is_under_way_is_what_came_since_the_last_message_ended(
            lengths in proptest::collection::vec(0_usize..300, 1..12),
            cuts in proptest::collection::vec(1_usize..200, 1..40),
        ) {
            let bytes: Vec<u8> = lengths.iter().flat_map(|&length| framed(length)).collect();
            // Where each message ends, in the body.
            let ends: Vec<usize> = lengths
                .iter()
                .scan(0, |at, &length| {
                    *at += PREFIX + length;
                    Some(*at)
                })
                .collect();
            let mut framing = Framing::new();
            let mut at = 0;
            for cut in cuts.iter().cycle() {
                if at == bytes.len() {
                    break;
                }
                let to = (at + cut).min(bytes.len());
                let passed = framing.pass(&bytes[at..to]);
                let ended_within = ends.iter().any(|&end| at < end && end <= to);
                let last_end = ends.iter().rev().find(|&&end| end <= to).copied().unwrap_or(0);
                prop_assert_eq!(passed.whole, ended_within);
                prop_assert_eq!(passed.under_way, (to - last_end) as u64);
                at = to;
            }
        }
    }
}
