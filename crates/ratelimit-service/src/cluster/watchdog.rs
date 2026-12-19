//! A pod's watchdog (#885): a thread of its own that sees the pod's task take its turns, and
//! calls the pod stuck once the task, taking them, has taken none for [`stuck_after`]. The
//! pod's readiness, said by the task at its ticks, would keep the answer it last gave.
//!
//! It counts its checks rather than timing turns, so that a process paused whole and resumed,
//! stopped or its node frozen, is not called stuck as it resumes: the pause holds up its checks
//! too, and counts as one. It watches only while the task takes turns, from its start until it
//! leaves its loop to stop, drained or not: what the task does then, its streams sending what
//! they hold, takes none. And it names the turn the task is stuck in ([`Turn`]): what the turn
//! was taking, which the task records as it begins each, so that a hang is narrowed to a code
//! path without a core or a stack.

use edgerush_cluster::{Config, Message, NodeId};
use edgerush_cluster_asynchronous::Message as AsyncMessage;
use edgerush_cluster_modes::Message as PodMessage;
use edgerush_cluster_synchronous::Message as SyncMessage;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

/// The least time a pod's task, taking turns, may go without one before its watchdog calls
/// the pod stuck (decided, #885): some fifty times the longest gap between turns measured,
/// 203 ms, a pod given its shards back after a pause on one busy CPU; and short enough that
/// Kubernetes does not count a pod hung ready, nor available to its disruption budget, for
/// long. Its peers have failed it over long before, at `silence`.
pub const STUCK_AFTER: Duration = Duration::from_secs(10);

/// How many checks in a row a pod's watchdog finds its task taking no turn before it calls the
/// pod stuck, a check every tenth of [`stuck_after`]. Counted, not timed, so that a process
/// paused whole and resumed is not called stuck as it resumes: the pause holds up its
/// watchdog's checks too, and counts as one.
const CHECKS: u32 = 10;

/// The thread a pod's watchdog runs on.
pub const WATCHDOG: &str = "watchdog";

/// How long a pod's task, its store run with `config`, may go without a turn while taking them
/// before its watchdog calls the pod stuck (decided, #885): [`STUCK_AFTER`], and never less than
/// twice its store's `silence`, so that no pod is called stuck that its peers still count.
#[must_use]
pub fn stuck_after(config: &Config) -> Duration {
    STUCK_AFTER.max(Duration::from_nanos(config.silence).saturating_mul(2))
}

/// The turn a pod's task is stuck in, as its watchdog names it: `in a tick`, or what it was
/// taking, as `taking Heartbeat from member 3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Turn(Took);

impl fmt::Display for Turn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Took::Tick => f.write_str("in a tick"),
            Took::Received { kind, from } => write!(f, "taking {kind:?} from member {from}"),
            Took::Asked { kind, client } => write!(f, "taking {kind:?} from client {client}"),
            Took::Control(kind) => write!(f, "taking the control plane's {kind:?}"),
            Took::Greeted(from) => write!(f, "taking a hello from member {from}"),
            Took::Run => f.write_str("running something on its store"),
            Took::Client => f.write_str("taking a new client"),
            Took::Check => f.write_str("taking a client's check"),
            Took::Drain => f.write_str("taking a drain"),
            Took::Built => f.write_str("taking a part of a whole copy built apart"),
            Took::Stop => f.write_str("taking a stop"),
        }
    }
}

/// What a turn of a pod's task takes: a tick, or a command, with the kind of message it
/// carries, and whom from, where it carries one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Took {
    Tick,
    /// A peer's message.
    Received {
        kind: Kind,
        from: NodeId,
    },
    /// A client's message: a data plane's, through its stream.
    Asked {
        kind: Kind,
        client: NodeId,
    },
    /// The control plane's message.
    Control(Kind),
    /// A peer's hello.
    Greeted(NodeId),
    /// Something run on its store.
    Run,
    /// A client to be answered.
    Client,
    /// A client's check.
    Check,
    Drain,
    /// A part of a whole copy, built on its own thread.
    Built,
    Stop,
}

impl Took {
    /// Its code and whom it is from, to be read back by [`Self::decoded`]: what a kind is in
    /// the low byte, what took it in the high, never 0, which stands for no turn yet.
    const fn code(self) -> (u16, NodeId) {
        match self {
            Self::Tick => (1 << 8, 0),
            Self::Received { kind, from } => ((2 << 8) | kind as u16, from),
            Self::Asked { kind, client } => ((3 << 8) | kind as u16, client),
            Self::Control(kind) => ((4 << 8) | kind as u16, 0),
            Self::Greeted(from) => (5 << 8, from),
            Self::Run => (6 << 8, 0),
            Self::Client => (7 << 8, 0),
            Self::Check => (8 << 8, 0),
            Self::Drain => (9 << 8, 0),
            Self::Built => (10 << 8, 0),
            Self::Stop => (11 << 8, 0),
        }
    }

    /// What `code` and `from` say, as [`Self::code`] gave them: none for 0, before any turn.
    fn decoded(code: u16, from: NodeId) -> Option<Self> {
        let kind = || KINDS.get(usize::from(code & 0xff)).copied();
        Some(match code >> 8 {
            1 => Self::Tick,
            2 => Self::Received {
                kind: kind()?,
                from,
            },
            3 => Self::Asked {
                kind: kind()?,
                client: from,
            },
            4 => Self::Control(kind()?),
            5 => Self::Greeted(from),
            6 => Self::Run,
            7 => Self::Client,
            8 => Self::Check,
            9 => Self::Drain,
            10 => Self::Built,
            11 => Self::Stop,
            _ => return None,
        })
    }
}

/// The kind of a message a turn takes, named as its variant is: the store's, either mode's
/// own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Kind {
    Heartbeat,
    TableRequest,
    TableReply,
    PreVote,
    PreVoteReply,
    StartJoin,
    Join,
    Publish,
    PublishChanges,
    PublishAck,
    Commit,
    JoinCluster,
    Probe,
    Report,
    Form,
    Drain,
    Replicate,
    Replicated,
    Took,
    Lacking,
    Coming,
    Reserved,
    Handoff,
    Continue,
    CaughtUp,
    HandedOff,
    Request,
    Gather,
    Reply,
    Batch,
    Answers,
    Forwarded,
    Relayed,
}

/// Every kind, each at its code: what a code is read back by.
const KINDS: [Kind; 33] = [
    Kind::Heartbeat,
    Kind::TableRequest,
    Kind::TableReply,
    Kind::PreVote,
    Kind::PreVoteReply,
    Kind::StartJoin,
    Kind::Join,
    Kind::Publish,
    Kind::PublishChanges,
    Kind::PublishAck,
    Kind::Commit,
    Kind::JoinCluster,
    Kind::Probe,
    Kind::Report,
    Kind::Form,
    Kind::Drain,
    Kind::Replicate,
    Kind::Replicated,
    Kind::Took,
    Kind::Lacking,
    Kind::Coming,
    Kind::Reserved,
    Kind::Handoff,
    Kind::Continue,
    Kind::CaughtUp,
    Kind::HandedOff,
    Kind::Request,
    Kind::Gather,
    Kind::Reply,
    Kind::Batch,
    Kind::Answers,
    Kind::Forwarded,
    Kind::Relayed,
];

// A kind added after the last is to be added to the table too.
const _: () = assert!(KINDS.len() == Kind::Relayed as usize + 1);

impl Kind {
    /// The kind of `message`, whichever mode's it is.
    pub(crate) const fn of(message: &PodMessage) -> Self {
        match message {
            PodMessage::Store(message)
            | PodMessage::Synchronous(SyncMessage::Store(message))
            | PodMessage::Asynchronous(AsyncMessage::Store(message)) => Self::of_store(message),
            PodMessage::Synchronous(SyncMessage::Request { .. }) => Self::Request,
            PodMessage::Synchronous(SyncMessage::Gather { .. }) => Self::Gather,
            PodMessage::Synchronous(SyncMessage::Reply { .. }) => Self::Reply,
            PodMessage::Asynchronous(AsyncMessage::Batch(_)) => Self::Batch,
            PodMessage::Asynchronous(AsyncMessage::Answers(_)) => Self::Answers,
            PodMessage::Asynchronous(AsyncMessage::Forwarded { .. }) => Self::Forwarded,
            PodMessage::Asynchronous(AsyncMessage::Relayed { .. }) => Self::Relayed,
        }
    }

    /// The kind of `message`, the store's.
    pub(crate) const fn of_store<V>(message: &Message<V>) -> Self {
        match message {
            Message::Heartbeat { .. } => Self::Heartbeat,
            Message::TableRequest => Self::TableRequest,
            Message::TableReply { .. } => Self::TableReply,
            Message::PreVote { .. } => Self::PreVote,
            Message::PreVoteReply { .. } => Self::PreVoteReply,
            Message::StartJoin { .. } => Self::StartJoin,
            Message::Join { .. } => Self::Join,
            Message::Publish { .. } => Self::Publish,
            Message::PublishChanges { .. } => Self::PublishChanges,
            Message::PublishAck { .. } => Self::PublishAck,
            Message::Commit { .. } => Self::Commit,
            Message::JoinCluster { .. } => Self::JoinCluster,
            Message::Probe { .. } => Self::Probe,
            Message::Report { .. } => Self::Report,
            Message::Form { .. } => Self::Form,
            Message::Drain => Self::Drain,
            Message::Replicate { .. } => Self::Replicate,
            Message::Replicated { .. } => Self::Replicated,
            Message::Took { .. } => Self::Took,
            Message::Lacking { .. } => Self::Lacking,
            Message::Coming { .. } => Self::Coming,
            Message::Reserved { .. } => Self::Reserved,
            Message::Handoff { .. } => Self::Handoff,
            Message::Continue { .. } => Self::Continue,
            Message::CaughtUp { .. } => Self::CaughtUp,
            Message::HandedOff { .. } => Self::HandedOff,
        }
    }
}

/// The turns a pod's task takes, as its watchdog sees them.
#[derive(Debug, Default)]
pub(crate) struct Turns {
    /// Turns begun, ticks and commands, since it started.
    taken: AtomicU64,
    /// Whether it is taking them: from when its task starts to when it leaves its loop, to
    /// stop, drained or not, after which it takes none, and needs none to end.
    taking: AtomicBool,
    /// What the turn last begun takes, as [`Took::code`] gives it: 0 before the first.
    took: AtomicU16,
    /// Whom from, where it says.
    from: AtomicU64,
}

impl Turns {
    /// Counts a turn begun, taking `took`: what it takes is recorded first, so that a watchdog
    /// that sees it counted sees what it takes too.
    pub(crate) fn turned(&self, took: Took) {
        let (code, from) = took.code();
        self.took.store(code, Ordering::Relaxed);
        self.from.store(from, Ordering::Relaxed);
        self.taken.fetch_add(1, Ordering::Release);
    }

    /// The turns its task has begun, while it is taking them.
    fn seen(&self) -> Option<u64> {
        self.taking
            .load(Ordering::Relaxed)
            .then(|| self.taken.load(Ordering::Acquire))
    }

    /// The turn last begun, as of the count last seen: none before the first.
    fn last(&self) -> Option<Turn> {
        let (code, from) = (
            self.took.load(Ordering::Relaxed),
            self.from.load(Ordering::Relaxed),
        );
        Took::decoded(code, from).map(Turn)
    }
}

/// A pod's task taking turns, as its watchdog sees from the moment it is made until it is
/// dropped, however the task leaves its loop: with a panic too.
pub(crate) struct Taking(Arc<Turns>);

impl Taking {
    pub(crate) fn new(turns: &Arc<Turns>) -> Self {
        turns.taking.store(true, Ordering::Relaxed);
        Self(Arc::clone(turns))
    }
}

impl Drop for Taking {
    fn drop(&mut self) {
        self.0.taking.store(false, Ordering::Relaxed);
    }
}

/// What a pod's watchdog has seen of its task's turns, check by check.
#[derive(Debug, Default)]
struct Watched {
    /// The turns begun, as last seen.
    taken: u64,
    /// The checks in a row since that saw its task taking turns and none begun.
    missed: u32,
}

impl Watched {
    /// Takes a check that saw `seen`, the turns its task has begun while it takes them: true
    /// once [`CHECKS`] checks in a row have seen it taking turns and none begun.
    fn check(&mut self, seen: Option<u64>) -> bool {
        match seen {
            Some(taken) if taken == self.taken => self.missed = self.missed.saturating_add(1),
            Some(taken) => {
                self.taken = taken;
                self.missed = 0;
            }
            None => self.missed = 0,
        }
        self.missed >= CHECKS
    }
}

/// Watches `turns`, a pod's task's, from a thread of its own, named [`WATCHDOG`]: once the
/// task, taking turns, has begun none for `after`, checked every tenth of it, [`CHECKS`] checks
/// in a row, calls `stuck` there with the turn it is stuck in, none before its first, and
/// ends. Ends too once `turns` has gone, with the pod.
pub(crate) fn watch(
    turns: Weak<Turns>,
    after: Duration,
    stuck: impl FnOnce(Option<Turn>) + Send + 'static,
) -> std::io::Result<()> {
    let every = after / CHECKS;
    std::thread::Builder::new()
        .name(WATCHDOG.to_owned())
        .spawn(move || {
            let mut watched = Watched::default();
            loop {
                std::thread::sleep(every);
                let Some(turns) = turns.upgrade() else {
                    return;
                };
                if watched.check(turns.seen()) {
                    stuck(turns.last());
                    return;
                }
            }
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use edgerush_cluster::ms;
    use edgerush_cluster_asynchronous::Answers;

    /// Its watchdog calls a pod stuck at the tenth check in a row that sees its task taking
    /// turns and none begun, a turn begun or the task out of its loop counting afresh, and
    /// never while the task is out of it.
    #[test]
    fn a_pod_is_called_stuck_at_the_tenth_check_in_a_row_that_sees_no_turn() {
        let mut watched = Watched::default();
        // Taking turns, none begun yet: missed from the first check.
        for check in 1..CHECKS {
            assert!(!watched.check(Some(0)), "check {check}");
        }
        // A turn begun: counted afresh.
        assert!(!watched.check(Some(3)));
        for check in 1..CHECKS {
            assert!(!watched.check(Some(3)), "check {check}");
        }
        assert!(watched.check(Some(3)), "the tenth");
        // Out of its loop: counted afresh, and never stuck, however long.
        let mut watched = Watched::default();
        for _ in 1..CHECKS {
            watched.check(Some(0));
        }
        for _ in 0..100 {
            assert!(!watched.check(None));
        }
        for check in 1..CHECKS {
            assert!(!watched.check(Some(0)), "check {check}");
        }
        assert!(watched.check(Some(0)), "the tenth");
    }

    /// A task is called stuck after 10 s without a turn, and never sooner than twice its
    /// store's `silence`, so that no pod its peers still count is.
    #[test]
    fn a_pod_is_called_stuck_after_ten_seconds_or_twice_its_silence() {
        let silent = |silence| Config {
            silence: ms(silence),
            ..Config::defaults()
        };
        assert_eq!(stuck_after(&Config::defaults()), Duration::from_secs(10));
        assert_eq!(stuck_after(&silent(5_000)), Duration::from_secs(10));
        assert_eq!(stuck_after(&silent(6_000)), Duration::from_secs(12));
        assert_eq!(stuck_after(&silent(3_600_000)), Duration::from_secs(7_200));
    }

    /// The turn last begun is read back as it was taken, and named as the watchdog says it;
    /// none before the first.
    #[test]
    fn the_turn_last_begun_is_read_back_and_named() {
        let turns = Turns::default();
        assert_eq!(turns.last(), None);
        let member = 1 << 40;
        let client = (1 << 63) + 4;
        for (took, named) in [
            (Took::Tick, "in a tick".to_owned()),
            (
                Took::Received {
                    kind: Kind::Heartbeat,
                    from: member,
                },
                format!("taking Heartbeat from member {member}"),
            ),
            (
                Took::Asked {
                    kind: Kind::Batch,
                    client,
                },
                format!("taking Batch from client {client}"),
            ),
            (
                Took::Control(Kind::Form),
                "taking the control plane's Form".to_owned(),
            ),
            (
                Took::Greeted(member),
                format!("taking a hello from member {member}"),
            ),
            (Took::Run, "running something on its store".to_owned()),
            (Took::Client, "taking a new client".to_owned()),
            (Took::Check, "taking a client's check".to_owned()),
            (Took::Drain, "taking a drain".to_owned()),
            (
                Took::Built,
                "taking a part of a whole copy built apart".to_owned(),
            ),
            (Took::Stop, "taking a stop".to_owned()),
        ] {
            turns.turned(took);
            assert_eq!(turns.last(), Some(Turn(took)));
            assert_eq!(Turn(took).to_string(), named);
        }
    }

    /// Every kind is read back at its code, however a message carrying it was taken.
    #[test]
    fn every_kind_is_read_back_at_its_code() {
        for (code, kind) in KINDS.into_iter().enumerate() {
            assert_eq!(kind as usize, code, "{kind:?}");
            for took in [
                Took::Received { kind, from: 7 },
                Took::Asked { kind, client: 7 },
                Took::Control(kind),
            ] {
                let (code, from) = took.code();
                assert_eq!(Took::decoded(code, from), Some(took));
            }
        }
        assert_eq!(Took::decoded(0, 0), None);
    }

    /// A message is named by its own kind, a store's whichever mode carries it.
    #[test]
    fn a_message_is_named_by_its_kind_whichever_mode_carries_it() {
        let gather = SyncMessage::Gather {
            client: 1,
            id: 1,
            keys: vec![7],
        };
        let answers = AsyncMessage::Answers(Answers {
            life: 1,
            number: 1,
            made: 0,
            entries: Vec::new(),
            unserved: Vec::new(),
            table: None,
        });
        for (message, kind) in [
            (PodMessage::Store(Message::TableRequest), Kind::TableRequest),
            (
                PodMessage::Synchronous(SyncMessage::Store(Message::Drain)),
                Kind::Drain,
            ),
            (
                PodMessage::Asynchronous(AsyncMessage::Store(Message::TableRequest)),
                Kind::TableRequest,
            ),
            (PodMessage::Synchronous(gather), Kind::Gather),
            (PodMessage::Asynchronous(answers), Kind::Answers),
        ] {
            assert_eq!(Kind::of(&message), kind, "{message:?}");
        }
    }
}
