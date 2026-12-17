//! Reading a caller's messages on a gRPC stream: what the stream ends with when its next
//! one cannot be read (#867). A stream whose server stops reading and says nothing ends as
//! gRPC's streams do with no status of their own, `OK`: a caller whose message was refused
//! read that all was well, and dialled again. So each server that reads a stream ends it
//! with the status the read came to, as [`ended_with`] has it: the config stream's
//! ([04 §2](../../../docs/04-control-plane.md)), and the rate-limiting service pod's, its
//! data planes' and its peers' ([06 §4](../../../docs/06-rate-limiting.md)). A pod counts
//! those of its messages it refused, by why ([`refused`]), apart from the streams that
//! broke.

use std::error::Error;
use tonic::{Code, Status};

/// Why a stream's message was refused, as refusals are counted and told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// It is longer than the stream takes.
    TooLong,
    /// It does not decode: not the message its stream carries, marked compressed, or cut
    /// short by its stream's end.
    Undecodable,
}

impl Why {
    /// Every why, in the order the metrics show them.
    pub const ALL: [Self; 2] = [Self::TooLong, Self::Undecodable];

    /// Its name in the metrics' `why` label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::TooLong => "too_long",
            Self::Undecodable => "undecodable",
        }
    }
}

/// Why the message was refused that reading a stream came to `error` for; none for a
/// stream that broke, reset by its caller or its connection lost, which is no message
/// refused.
#[must_use]
pub fn refused(error: &Status) -> Option<Why> {
    // What tonic makes of a transport's error carries that error as its source; what
    // reading a message comes to, tonic's or a codec's, carries none.
    if error.source().is_some() {
        return None;
    }
    Some(match error.code() {
        Code::OutOfRange | Code::ResourceExhausted => Why::TooLong,
        _ => Why::Undecodable,
    })
}

/// The status a stream ends with, reading its caller's next message having come to `error`:
/// `error` itself, but for a message longer than the stream takes, which is
/// `RESOURCE_EXHAUSTED`, as gRPC's implementations say it (its `doc/statuscodes.md`), where
/// tonic says `OUT_OF_RANGE`, a code gRPC leaves to applications. One that does not decode is
/// `INTERNAL` there, which is what the services' codecs make of it.
///
/// A stream that broke (reset by its caller, or its connection lost) comes to an error
/// too, and is ended with it as well: nobody is left to read it.
#[must_use]
pub fn ended_with(error: Status) -> Status {
    // Only tonic's check of a message's declared length makes this code: no transport
    // error is read as it, and none of EdgeRush's services answers with it.
    if error.code() == Code::OutOfRange {
        Status::resource_exhausted(error.message())
    } else {
        error
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A message longer than the stream takes, as tonic refuses it, is told as gRPC's
    /// implementations tell it, in tonic's words.
    #[test]
    fn a_message_too_long_is_resource_exhausted() {
        let said = "Error, decoded message length too large: found 5 bytes, the limit is: 4 bytes";
        let ended = ended_with(Status::out_of_range(said));
        assert_eq!(ended.code(), Code::ResourceExhausted);
        assert_eq!(ended.message(), said);
    }

    /// A message too long or one that does not decode is a message refused, by its why; a
    /// stream that broke is none, whatever its code.
    #[test]
    fn a_message_refused_is_told_from_a_stream_that_broke() {
        let too_long = Status::out_of_range("longer than the limit");
        assert_eq!(refused(&too_long), Some(Why::TooLong));
        assert_eq!(refused(&ended_with(too_long)), Some(Why::TooLong));
        for undecodable in [
            Status::internal("failed to decode Protobuf message"),
            Status::internal("Unexpected EOF decoding stream."),
            Status::unimplemented("a compression not taken"),
        ] {
            assert_eq!(refused(&undecodable), Some(Why::Undecodable));
        }
        let lost = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        let broke = Status::from_error(Box::new(lost));
        assert_eq!(refused(&broke), None, "{broke:?}");
    }

    /// Each why has a label of its own.
    #[test]
    fn each_why_has_its_label() {
        assert_eq!(Why::ALL.map(Why::label), ["too_long", "undecodable"]);
    }

    /// Every other error is told as it is.
    #[test]
    fn any_other_error_is_told_as_it_is() {
        for error in [
            Status::internal("a message that does not decode"),
            Status::cancelled("reset"),
            Status::unavailable("the connection was lost"),
            Status::resource_exhausted("as it is already"),
        ] {
            let ended = ended_with(error.clone());
            assert_eq!(ended.code(), error.code());
            assert_eq!(ended.message(), error.message());
        }
    }
}
