//! The messages a pod's streams refused (#867): one longer than a call takes, or one that
//! does not decode, on a data plane's stream or another pod's. None of EdgeRush's own callers
//! sends either, so each is a caller of another build, or no caller of EdgeRush's at all.
//! The stream is ended with why ([`reading::ended_with`]); the pod counts the message by
//! why, for its scrape, and tells of it as it tells its other events that repeat
//! ([`telling`]): the first of a why at once, then at most once a minute, the last with how
//! many since. A stream that broke, reset by its caller or its connection lost, is no
//! message refused, and is neither counted nor told.

use edgerush_control_service::reading::{self, Why};
use edgerush_control_service::telling::{self, Tellings};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tonic::Status;

/// The messages a pod's streams refused, by why, since it started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Refused {
    /// Messages longer than a call takes.
    pub too_long: u64,
    /// Messages that do not decode.
    pub undecodable: u64,
}

/// A message refused: the call it came on, where from, and what its caller was told.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Last {
    call: &'static str,
    peer: Option<SocketAddr>,
    said: String,
}

/// What is told of the refusals of `why` since the last told, `since` of them, `last` the
/// last: one alone as it is.
fn line(why: Why, last: &Last, since: u64) -> String {
    let Last { call, peer, said } = last;
    // The method alone, of the call's path.
    let call = call.rsplit('/').next().unwrap_or(call);
    let from = peer.map_or_else(
        || "a caller of no address known".to_owned(),
        |peer| peer.to_string(),
    );
    if since == 1 {
        format!("a message from {from} on {call} refused: {said}")
    } else {
        let why = why.label();
        format!(
            "a message from {from} on {call} refused, the last of {since} ({why}) in the last \
             minute: {said}"
        )
    }
}

/// Where a pod tells of the messages it refused: a line each time.
type Told = Arc<dyn Fn(String) + Send + Sync>;

/// [`Refused`], counted as the pod's streams are read, and told.
pub(crate) struct Refusals {
    /// Those refused, by why, in [`Why::ALL`]'s order.
    counts: [AtomicU64; Why::ALL.len()],
    /// When each why's were last told, and those since.
    tellings: Arc<Mutex<Tellings<Last, { Why::ALL.len() }>>>,
    told: Told,
}

impl Default for Refusals {
    /// A pod's, told on stderr as its other events are.
    fn default() -> Self {
        Self::told(|line| eprintln!("edgerush-ratelimit-service: {line}"))
    }
}

impl Refusals {
    /// Those told to `told`.
    pub(crate) fn told(told: impl Fn(String) + Send + Sync + 'static) -> Self {
        Self {
            counts: Default::default(),
            tellings: Arc::default(),
            told: Arc::new(told),
        }
    }

    /// What they come to.
    pub(crate) fn refused(&self) -> Refused {
        let count = |why: Why| self.counts[why as usize].load(Ordering::Relaxed);
        Refused {
            too_long: count(Why::TooLong),
            undecodable: count(Why::Undecodable),
        }
    }

    /// One stream's reading: `call`, its method's path, from `peer`, its refusals counted
    /// and told with these.
    pub(crate) fn reader(self: &Arc<Self>, call: &'static str, peer: Option<SocketAddr>) -> Reader {
        Reader {
            refusals: Arc::clone(self),
            call,
            peer,
        }
    }
}

/// A stream as the pod reads it: the call it is, where its caller is, and the pod's
/// refusals, with which its own are counted.
pub(crate) struct Reader {
    refusals: Arc<Refusals>,
    call: &'static str,
    peer: Option<SocketAddr>,
}

impl Reader {
    /// The status the stream ends with, reading its caller's next message having come to
    /// `error` ([`reading::ended_with`]): counted and told, if a message was refused.
    pub(crate) fn ended_with(&self, error: Status) -> Status {
        if let Some(why) = reading::refused(&error) {
            let refusals = &self.refusals;
            refusals.counts[why as usize].fetch_add(1, Ordering::Relaxed);
            let last = Last {
                call: self.call,
                peer: self.peer,
                said: error.message().to_owned(),
            };
            let told = Arc::clone(&refusals.told);
            telling::tell(
                &refusals.tellings,
                why as usize,
                last,
                move |last, since| told(line(why, &last, since)),
            );
        }
        reading::ended_with(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tonic::Code;

    const DECIDE: &str = "/edgerush.cluster.v1.Cluster/Decide";

    fn peer() -> Option<SocketAddr> {
        Some(SocketAddr::from(([10, 0, 0, 7], 40_000)))
    }

    /// Refusals whose lines are kept.
    fn kept() -> (Arc<Refusals>, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let told = Arc::clone(&lines);
        let refusals = Refusals::told(move |line| told.lock().unwrap().push(line));
        (Arc::new(refusals), lines)
    }

    /// A message refused is counted by its why, and its stream ended with what gRPC's
    /// implementations say of it.
    #[tokio::test]
    async fn a_message_refused_is_counted_by_why() {
        let (refusals, _lines) = kept();
        let reader = refusals.reader(DECIDE, peer());
        let ended = reader.ended_with(Status::out_of_range("too large"));
        assert_eq!(ended.code(), Code::ResourceExhausted);
        for _ in 0..2 {
            let ended = reader.ended_with(Status::internal("does not decode"));
            assert_eq!(ended.code(), Code::Internal);
        }
        assert_eq!(
            refusals.refused(),
            Refused {
                too_long: 1,
                undecodable: 2
            }
        );
    }

    /// A stream that broke is ended with its error, and is no message refused: not counted,
    /// not told.
    #[tokio::test]
    async fn a_stream_that_broke_is_neither_counted_nor_told() {
        let (refusals, lines) = kept();
        let lost = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        let broke = Status::from_error(Box::new(lost));
        let code = broke.code();
        let ended = refusals.reader(DECIDE, peer()).ended_with(broke);
        assert_eq!(ended.code(), code);
        assert_eq!(refusals.refused(), Refused::default());
        assert!(lines.lock().unwrap().is_empty());
    }

    /// The first of a why is told at once, with its caller, its call and what it was told;
    /// those after it within the minute are held, each why apart, and counted all the same.
    #[tokio::test]
    async fn the_first_of_a_why_is_told_at_once_and_those_after_it_held() {
        let (refusals, lines) = kept();
        let reader = refusals.reader(DECIDE, peer());
        let _ended = reader.ended_with(Status::internal("does not decode"));
        let first = "a message from 10.0.0.7:40000 on Decide refused: does not decode";
        assert_eq!(*lines.lock().unwrap(), [first]);
        for _ in 0..3 {
            let _ended = reader.ended_with(Status::internal("does not decode either"));
        }
        let _ended = reader.ended_with(Status::out_of_range("too large"));
        let other = "a message from 10.0.0.7:40000 on Decide refused: too large";
        assert_eq!(*lines.lock().unwrap(), [first, other]);
        assert_eq!(
            refusals.refused(),
            Refused {
                too_long: 1,
                undecodable: 4
            }
        );
    }

    /// Those held are told together, the last of them with how many and their why.
    #[test]
    fn those_held_are_told_as_the_last_of_so_many() {
        let last = Last {
            call: DECIDE,
            peer: peer(),
            said: "does not decode either".to_owned(),
        };
        assert_eq!(
            line(Why::Undecodable, &last, 3),
            "a message from 10.0.0.7:40000 on Decide refused, the last of 3 (undecodable) in \
             the last minute: does not decode either"
        );
    }

    /// A caller whose address is not known is told as that.
    #[test]
    fn a_caller_of_no_address_known_is_told_as_that() {
        let last = Last {
            call: DECIDE,
            peer: None,
            said: "too large".to_owned(),
        };
        assert_eq!(
            line(Why::TooLong, &last, 1),
            "a message from a caller of no address known on Decide refused: too large"
        );
    }
}
