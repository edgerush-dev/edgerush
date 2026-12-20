//! Forming the cluster: the store's `Authority` run against pods at addresses it is given.
//! [`Formation`] decides and [`Asker`] asks. The controller runs them against the pods the API
//! shows, its naming kept in the ControlPlane's status; [`Forming`] runs them against addresses
//! given, its naming kept in a file of its own: test tooling, for the bench's example program
//! and the socket tests (`examples/form.rs`).
//!
//! A naming is kept before any pod is told of it: one sent and not kept could be named again,
//! under the same generation, to other pods.

use super::link::Dial;
use super::pod::{CLIENTS, TICK, ask};
use crate::grpc::{Client, Error};
use edgerush_cluster::{Authority, Config, Message, Naming, NodeId, Time};
use edgerush_cluster_modes::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// Why forming cannot go on.
#[derive(Debug, thiserror::Error)]
pub enum FormingError {
    /// The file could not be read or written.
    #[error("{path}: {error}")]
    File {
        /// The file.
        path: PathBuf,
        /// What failed.
        error: std::io::Error,
    },
    /// The file holds something other than a naming: its line, from 1.
    #[error("{path}, line {line}: not a naming")]
    Malformed {
        /// The file.
        path: PathBuf,
        /// The line.
        line: usize,
    },
}

/// The naming kept in the file at `path`; none if there is no file, as before any cluster was
/// formed.
///
/// # Errors
///
/// A file that cannot be read, or that holds something other than a naming.
pub fn read(path: &Path) -> Result<Option<Naming>, FormingError> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(FormingError::File {
                path: path.to_owned(),
                error,
            });
        }
    };
    parse(&text)
        .map(Some)
        .map_err(|line| FormingError::Malformed {
            path: path.to_owned(),
            line,
        })
}

/// Keeps `naming` in the file at `path`: written whole beside it, synced, then put in its
/// place, so that a stop part-way leaves the naming before it.
///
/// # Errors
///
/// When the file cannot be written.
pub fn write(path: &Path, naming: &Naming) -> Result<(), FormingError> {
    let failed = |error| FormingError::File {
        path: path.to_owned(),
        error,
    };
    let mut beside = OsString::from(path.as_os_str());
    beside.push(".new");
    let beside = PathBuf::from(beside);
    let mut file = std::fs::File::create(&beside).map_err(failed)?;
    file.write_all(text(naming).as_bytes()).map_err(failed)?;
    file.sync_all().map_err(failed)?;
    drop(file);
    std::fs::rename(&beside, path).map_err(failed)
}

/// A naming as the file has it: a line each, `generation`, `latest` with the table's term and
/// version, and `named` with a member's id and address.
fn text(naming: &Naming) -> String {
    let mut text = format!(
        "generation {}\nlatest {} {}\n",
        naming.generation, naming.latest.0, naming.latest.1
    );
    for (member, address) in &naming.named {
        // Writing to a string cannot fail.
        let _ = writeln!(text, "named {member} {address}");
    }
    text
}

/// The naming `text` holds, or the line, from 1, that is not one of its.
fn parse(text: &str) -> Result<Naming, usize> {
    let mut naming = Naming::default();
    let (mut generation, mut latest) = (false, false);
    for (at, line) in text.lines().enumerate() {
        let line_number = at + 1;
        let words: Vec<&str> = line.split(' ').collect();
        let number = |word: &str| word.parse::<u64>().map_err(|_| line_number);
        match words.as_slice() {
            ["generation", value] if !generation => {
                naming.generation = number(value)?;
                generation = true;
            }
            ["latest", term, version] if !latest => {
                naming.latest = (number(term)?, number(version)?);
                latest = true;
            }
            ["named", member, address] if !address.is_empty() => {
                let member: NodeId = number(member)?;
                if naming.named.insert(member, (*address).to_owned()).is_some() {
                    return Err(line_number);
                }
            }
            [""] => {}
            _ => return Err(line_number),
        }
    }
    if generation && latest {
        Ok(naming)
    } else {
        Err(text.lines().count() + 1)
    }
}

/// What came back of asking an address.
#[derive(Debug)]
pub enum Heard {
    /// An answer from the member there, and what it said, if anything.
    Answer {
        /// The address asked.
        address: String,
        /// The member that answered.
        from: NodeId,
        /// Its answer.
        message: Option<Message<Value>>,
    },
    /// No answer, the address refusing connections: its process gone.
    Refused {
        /// The address asked.
        address: String,
    },
    /// No answer, the address not refusing: cut off, or slow.
    Silent {
        /// The address asked.
        address: String,
    },
}

/// Messages, each with the address it is sent to.
pub type Sent = Vec<(String, Message<Value>)>;

/// Where the ids a [`Formation`] gives the `Authority` for pods it knows no member of start:
/// no pod's member id, each below it ([`member_id`](super::settings::member_id)).
const STAND_INS: NodeId = CLIENTS;

/// What one tick of a [`Formation`] says to do.
#[derive(Debug, Default)]
pub struct Tick {
    /// What to send now.
    pub send: Sent,
    /// A naming to keep where it outlives the control plane, before anyone is told of it:
    /// what the `Authority` said with it is held until [`Formation::kept`] says it is kept.
    pub keep: Option<Naming>,
}

/// The control plane's part in forming, as decided, against pods at the addresses it is
/// given: the `Authority`, and what each address runs. One that answers runs the member that
/// answered, until the address refuses connections, its process gone, answers as another
/// member, restarted, or is no longer given. One refusing runs none, whether its process is
/// gone or not listening yet, as a pod just started: it holds no counts, and is not waited on,
/// so that one that never comes up cannot keep the cluster from forming; it is asked again
/// each heartbeat, and joins once it answers (06 §4). Any other — not answered yet, or
/// answering nothing but not refusing: slow, cut off or hung — runs a pod, as a pod cut off
/// stays in the API, and the `Authority` waits on it as it does on any pod running that has not
/// answered, at a first install as when resumed: it may run a member of a cluster that runs.
/// Keeping a naming, and sending, are the caller's.
pub struct Formation {
    authority: Authority,
    /// The generation last kept.
    kept: u64,
    heartbeat: Time,
    /// The member each address runs, from its first answer.
    members: BTreeMap<String, NodeId>,
    /// Addresses refusing connections at their last asking, which run nothing.
    refused: BTreeSet<String>,
    /// Addresses with no member yet, being asked who they are, and when each was last asked.
    asking: BTreeSet<String>,
    asked: BTreeMap<String, Time>,
    /// What the `Authority` said with a naming not yet kept, sent once it is.
    held: Option<Sent>,
}

impl Formation {
    /// For pods started with `config`, resumed from `naming` where one was kept, as the control
    /// plane restarted.
    #[must_use]
    pub fn new(config: &Config, naming: Option<Naming>) -> Self {
        let authority = match naming {
            Some(naming) => Authority::resumed(config, naming),
            None => Authority::new(config),
        };
        Self {
            kept: authority.generation(),
            authority,
            heartbeat: config.heartbeat,
            members: BTreeMap::new(),
            refused: BTreeSet::new(),
            asking: BTreeSet::new(),
            asked: BTreeMap::new(),
            held: None,
        }
    }

    /// The generation last named, 0 for none.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.authority.generation()
    }

    /// One tick at `now`, `addresses` those of the pods running: who each new address runs
    /// asked, and the `Authority` ticked with the pods running. A new naming is handed back to
    /// keep, and again at each tick until it is, the `Authority` not ticked meanwhile.
    pub fn tick(&mut self, now: Time, addresses: &[String]) -> Tick {
        let given: BTreeSet<&str> = addresses.iter().map(String::as_str).collect();
        // An address no longer given runs nothing: one given again, as a pod's IP reused, is
        // asked afresh who it runs.
        self.members
            .retain(|address, _| given.contains(address.as_str()));
        self.asked
            .retain(|address, _| given.contains(address.as_str()));
        self.refused
            .retain(|address| given.contains(address.as_str()));
        let mut send = Sent::new();
        for address in addresses {
            let due = self
                .asked
                .get(address)
                .is_none_or(|at| now.saturating_sub(*at) >= self.heartbeat);
            if !self.members.contains_key(address) && !self.asking.contains(address) && due {
                self.asking.insert(address.clone());
                self.asked.insert(address.clone(), now);
                // Any probe names the member that answers it; what it reports is of no life of
                // the `Authority`'s, and is not handed to it.
                send.push((address.clone(), Message::Probe { life: 0, round: 0 }));
            }
        }
        if self.held.is_some() {
            return Tick {
                send,
                keep: Some(self.authority.naming()),
            };
        }
        let members: BTreeMap<NodeId, String> = self
            .members
            .iter()
            .map(|(address, member)| (*member, address.clone()))
            .collect();
        // An address with no member, not refusing, runs a pod whose member is not known yet:
        // the `Authority` is given a stand-in for it, which never answers, so that it waits on
        // it as on any pod running that has not answered.
        let mut running = members.clone();
        let mut stand_in = STAND_INS;
        for address in &given {
            if self.members.contains_key(*address) || self.refused.contains(*address) {
                continue;
            }
            // Apart from every member, whatever id a pod answered with.
            while running.contains_key(&stand_in) {
                stand_in += 1;
            }
            running.insert(stand_in, (*address).to_owned());
        }
        // A stand-in's address is asked who it runs, above, and nothing else.
        let said: Sent = self
            .authority
            .tick::<Value>(now, &running)
            .into_iter()
            .filter_map(|(to, message)| members.get(&to).map(|address| (address.clone(), message)))
            .collect();
        if self.authority.generation() == self.kept {
            send.extend(said);
            Tick { send, keep: None }
        } else {
            self.held = Some(said);
            Tick {
                send,
                keep: Some(self.authority.naming()),
            }
        }
    }

    /// The naming last handed back is kept: what the `Authority` said with it, to send.
    pub fn kept(&mut self) -> Sent {
        self.kept = self.authority.generation();
        self.held.take().unwrap_or_default()
    }

    /// Goes on from `naming`, kept by another, in place of any naming of its own, which is told
    /// to no one: as [`Authority::resume`].
    pub fn resume(&mut self, naming: Naming) {
        self.authority.resume(naming);
        self.kept = self.authority.generation();
        self.held = None;
    }

    /// Takes in what came of asking an address.
    pub fn hear(&mut self, news: Heard) {
        match news {
            Heard::Answer {
                address,
                from,
                message,
            } => {
                self.asking.remove(&address);
                self.refused.remove(&address);
                // An address answering as another member: its pod restarted, the member before
                // gone with its life.
                let before = self.members.insert(address, from);
                if let Some(message) = message
                    && before == Some(from)
                {
                    self.authority.receive(from, message);
                }
            }
            Heard::Refused { address } => {
                self.asking.remove(&address);
                self.members.remove(&address);
                self.refused.insert(address);
            }
            // Not refusing: a pod is there, if cut off, hung or slow.
            Heard::Silent { address } => {
                self.asking.remove(&address);
                self.refused.remove(&address);
            }
        }
    }
}

/// Asks the pods at their addresses what the control plane would, each answer, or the want of
/// one, heard in turn.
pub struct Asker {
    clients: BTreeMap<String, Client>,
    /// How it dials the pods.
    dial: Dial,
    heard: mpsc::UnboundedSender<Heard>,
    hearing: mpsc::UnboundedReceiver<Heard>,
}

impl Asker {
    /// Dialling the pods as `dial` says.
    #[must_use]
    pub fn new(dial: Dial) -> Self {
        let (heard, hearing) = mpsc::unbounded_channel();
        Self {
            clients: BTreeMap::new(),
            dial,
            heard,
            hearing,
        }
    }

    /// Asks each address what `sent` has for it.
    pub fn send(&mut self, sent: Sent) {
        for (address, message) in sent {
            self.ask(&address, message);
        }
    }

    /// Lets go of its connection to each address but those of `addresses`.
    pub fn keep_only(&mut self, addresses: &[String]) {
        let given: BTreeSet<&str> = addresses.iter().map(String::as_str).collect();
        self.clients
            .retain(|address, _| given.contains(address.as_str()));
    }

    /// What came of the next question, in the order they come; cancel-safe.
    pub async fn heard(&mut self) -> Heard {
        match self.hearing.recv().await {
            Some(news) => news,
            // It holds a sender itself, so the channel never closes.
            None => std::future::pending().await,
        }
    }

    /// Asks the address `address` `message`, what comes of it to be heard.
    fn ask(&mut self, address: &str, message: Message<Value>) {
        let client = match self.clients.get(address) {
            Some(client) => client.clone(),
            None => match match &self.dial {
                Dial::Plain => Client::new(address),
                Dial::Secured(tls) => Client::secured(address, tls.clone()),
            } {
                Ok(client) => {
                    self.clients.insert(address.to_owned(), client.clone());
                    client
                }
                Err(_) => {
                    let _ended = self.heard.send(Heard::Refused {
                        address: address.to_owned(),
                    });
                    return;
                }
            },
        };
        let (address, heard) = (address.to_owned(), self.heard.clone());
        tokio::spawn(async move {
            let news = match ask::<Value>(&client, message).await {
                Ok((from, message)) => Heard::Answer {
                    address,
                    from,
                    message,
                },
                Err(Error::Status(_) | Error::Address(_)) if refuses(&address).await => {
                    Heard::Refused { address }
                }
                Err(_) => Heard::Silent { address },
            };
            let _ended = heard.send(news);
        });
    }
}

/// The control plane's part in forming, against pods at the addresses it is given, its naming
/// kept in a file of its own.
pub struct Forming {
    formation: Formation,
    file: PathBuf,
    /// How it dials the pods: plain, unless told otherwise.
    dial: Dial,
}

impl Forming {
    /// For pods started with `config`, its naming kept in the file at `file`: resumed from it if
    /// there is one, as the control plane restarted.
    ///
    /// # Errors
    ///
    /// When the file cannot be read, or holds no naming.
    pub fn new(config: &Config, file: PathBuf) -> Result<Self, FormingError> {
        Ok(Self {
            formation: Formation::new(config, read(&file)?),
            file,
            dial: Dial::Plain,
        })
    }

    /// The same, dialling the pods as `dial` says: with TLS, as a pod, for pods served so.
    #[must_use]
    pub fn dialling(self, dial: Dial) -> Self {
        Self { dial, ..self }
    }

    /// The generation last named, 0 for none.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.formation.generation()
    }

    /// Forms the cluster of the pods at `addresses`, as the API would show them running, for as
    /// long as it is left to: every [`TICK`], asking each address with no member yet who it is,
    /// and doing as the `Authority` says, a new naming kept in the file before it is told.
    ///
    /// # Errors
    ///
    /// When a naming cannot be kept in the file: nothing is told of it, and forming stops.
    pub async fn run(self, addresses: Vec<String>) -> Result<(), FormingError> {
        let Self {
            mut formation,
            file,
            dial,
        } = self;
        let mut asker = Asker::new(dial);
        let started = Instant::now();
        let mut ticks = tokio::time::interval(TICK);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = ticks.tick() => {
                    let now = Time::try_from(started.elapsed().as_nanos()).unwrap_or(Time::MAX);
                    let tick = formation.tick(now, &addresses);
                    asker.send(tick.send);
                    if let Some(naming) = tick.keep {
                        write(&file, &naming)?;
                        asker.send(formation.kept());
                    }
                }
                news = asker.heard() => formation.hear(news),
            }
        }
    }
}

/// How long a refusal is waited for: on Windows a connection to a port nothing listens on is
/// refused only after its tries over some two seconds, where Linux refuses at once.
const REFUSED_WITHIN: std::time::Duration = std::time::Duration::from_secs(5);

/// Whether `address` refuses a plain TCP connection: nothing listens there, its process gone.
async fn refuses(address: &str) -> bool {
    matches!(
        tokio::time::timeout(REFUSED_WITHIN, TcpStream::connect(address)).await,
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use edgerush_cluster::{first_term, ms};

    /// Three pods' addresses, and the member each runs.
    fn pods() -> (Vec<String>, BTreeMap<String, NodeId>) {
        let addresses: Vec<String> = (1..=3).map(|at| format!("10.0.0.{at}:7000")).collect();
        let members = addresses
            .iter()
            .zip(1..)
            .map(|(address, member)| (address.clone(), member))
            .collect();
        (addresses, members)
    }

    /// Each message of `sent` to an address of `members` answered by the member there: a
    /// question with no table applied, a naming with nothing.
    fn answer(formation: &mut Formation, sent: &Sent, members: &BTreeMap<String, NodeId>) {
        report(formation, sent, members, (0, 0), &[]);
    }

    /// The same, each question answered with the table `committed` applied, its voting set
    /// `voting`.
    fn report(
        formation: &mut Formation,
        sent: &Sent,
        members: &BTreeMap<String, NodeId>,
        committed: (u64, u64),
        voting: &[NodeId],
    ) {
        for (address, message) in sent {
            let Some(from) = members.get(address) else {
                continue;
            };
            let message = match message {
                Message::Probe { life, round } => Some(Message::Report {
                    life: *life,
                    round: *round,
                    committed,
                    voting: voting.to_vec(),
                    accepted: committed,
                    accepted_voting: voting.to_vec(),
                    leads: false,
                    may_stand: committed > (0, 0),
                }),
                _ => None,
            };
            formation.hear(Heard::Answer {
                address: address.clone(),
                from: *from,
                message,
            });
        }
    }

    /// The namings in `sent`: to which address, of which generation, naming which members.
    fn namings(sent: &Sent) -> Vec<(String, u64, Vec<NodeId>)> {
        sent.iter()
            .filter_map(|(address, message)| match message {
                Message::Form {
                    generation, voters, ..
                } => Some((
                    address.clone(),
                    *generation,
                    voters.keys().copied().collect(),
                )),
                _ => None,
            })
            .collect()
    }

    /// Ticks once a heartbeat from heartbeat `from` until a naming is handed back to keep,
    /// every pod answering: that naming, and the heartbeat after.
    fn until_named(
        formation: &mut Formation,
        from: u64,
        addresses: &[String],
        members: &BTreeMap<String, NodeId>,
    ) -> (Naming, u64) {
        for beat in from..from + 50 {
            let tick = formation.tick(ms(100 * beat), addresses);
            assert!(namings(&tick.send).is_empty(), "told before it was kept");
            if let Some(naming) = tick.keep {
                return (naming, beat + 1);
            }
            answer(formation, &tick.send, members);
        }
        panic!("never named");
    }

    /// A naming is handed back to keep, and again at each tick until it is, no pod told of it
    /// meanwhile; once kept, each pod named is told.
    #[test]
    fn a_naming_is_told_only_once_it_is_kept() {
        let (addresses, members) = pods();
        let mut formation = Formation::new(&Config::defaults(), None);
        let (naming, next) = until_named(&mut formation, 1, &addresses, &members);
        assert_eq!(naming.generation, 1);
        assert_eq!(naming.named.keys().copied().collect::<Vec<_>>(), [1, 2, 3]);
        for beat in next..next + 10 {
            let tick = formation.tick(ms(100 * beat), &addresses);
            assert_eq!(tick.keep.as_ref(), Some(&naming), "not handed back again");
            assert!(namings(&tick.send).is_empty(), "told before it was kept");
            answer(&mut formation, &tick.send, &members);
        }
        let told = namings(&formation.kept());
        assert_eq!(
            told.iter()
                .map(|(address, _, _)| address.clone())
                .collect::<Vec<_>>(),
            addresses
        );
        assert!(
            told.iter()
                .all(|(_, generation, named)| *generation == 1 && *named == [1, 2, 3])
        );
        let tick = formation.tick(ms(100 * (next + 10)), &addresses);
        assert_eq!(tick.keep, None);
    }

    /// Its naming not kept — another replica kept one first — and resumed from that one in its
    /// place, it tells no pod of its own, and goes on from the other's.
    #[test]
    fn a_naming_resumed_from_another_in_its_place_is_never_told() {
        let (addresses, members) = pods();
        let mut formation = Formation::new(&Config::defaults(), None);
        let (_, next) = until_named(&mut formation, 1, &addresses, &members);
        let theirs = Naming {
            generation: 1,
            named: [(1, addresses[0].clone()), (2, addresses[1].clone())].into(),
            latest: (0, 0),
        };
        formation.resume(theirs);
        let mut told = Vec::new();
        for beat in next..next + 20 {
            let tick = formation.tick(ms(100 * beat), &addresses);
            assert_eq!(tick.keep, None, "named while the one kept may form");
            told.extend(namings(&tick.send));
            answer(&mut formation, &tick.send, &members);
        }
        assert!(!told.is_empty());
        assert!(
            told.iter()
                .all(|(_, generation, named)| *generation == 1 && *named == [1, 2]),
            "told other than the naming kept: {told:?}"
        );
    }

    /// An address refusing connections, its pod not listening yet, runs no member and is not
    /// waited on: those answering are named without it; it is asked again, and once it
    /// answers it runs a member, not named, to join the cluster formed.
    #[test]
    fn an_address_refusing_connections_is_not_waited_on() {
        let (addresses, members) = pods();
        let mut formation = Formation::new(&Config::defaults(), None);
        let up: BTreeMap<String, NodeId> = members
            .iter()
            .filter(|(address, _)| **address != addresses[2])
            .map(|(address, member)| (address.clone(), *member))
            .collect();
        let mut asked_again = 0;
        let naming = (1..50)
            .find_map(|beat| {
                let tick = formation.tick(ms(100 * beat), &addresses);
                for (address, _) in &tick.send {
                    if *address == addresses[2] {
                        asked_again += 1;
                        formation.hear(Heard::Refused {
                            address: address.clone(),
                        });
                    }
                }
                answer(&mut formation, &tick.send, &up);
                tick.keep
            })
            .expect("waited on the address refusing");
        assert_eq!(naming.named.keys().copied().collect::<Vec<_>>(), [1, 2]);
        assert!(asked_again > 1, "asked once only");
        let _ = formation.kept();
        let tick = formation.tick(ms(100 * 60), &addresses);
        answer(&mut formation, &tick.send, &members);
        let tick = formation.tick(ms(100 * 61), &addresses);
        assert!(
            tick.send
                .iter()
                .any(|(address, message)| *address == addresses[2]
                    && matches!(message, Message::Probe { round, .. } if *round > 0)),
            "not asked as a member once it answers: {:?}",
            tick.send
        );
        assert_eq!(formation.generation(), 1, "named again for it");
    }

    /// Each message of `sent` to an address of `silent` unanswered, the address not refusing.
    fn silence(formation: &mut Formation, sent: &Sent, silent: &[&String]) {
        for (address, _) in sent {
            if silent.contains(&address) {
                formation.hear(Heard::Silent {
                    address: address.clone(),
                });
            }
        }
    }

    /// `members` but the one at `address`.
    fn but(members: &BTreeMap<String, NodeId>, address: &str) -> BTreeMap<String, NodeId> {
        members
            .iter()
            .filter(|(at, _)| *at != address)
            .map(|(at, member)| (at.clone(), *member))
            .collect()
    }

    /// Resumed from a naming, as restarted or taking the lead, it waits on each address that
    /// has neither answered nor refused, as on any pod running that has not answered: it may
    /// run a member of the cluster that runs. One answering with the naming's table, the rest
    /// of whose voting set has not answered, is no cause to name another (#842).
    #[test]
    fn resumed_it_waits_on_the_addresses_that_have_not_answered() {
        let (addresses, members) = pods();
        let kept = Naming {
            generation: 1,
            named: members
                .iter()
                .map(|(address, member)| (*member, address.clone()))
                .collect(),
            latest: (0, 0),
        };
        let mut formation = Formation::new(&Config::defaults(), Some(kept));
        let table = (first_term(1), 4);
        let answering: BTreeMap<String, NodeId> = [(addresses[1].clone(), 2)].into();
        let silent = [&addresses[0], &addresses[2]];
        // Ten seconds, longer than any wait of its own.
        for beat in 1..100 {
            let tick = formation.tick(ms(100 * beat), &addresses);
            assert_eq!(
                tick.keep, None,
                "named at heartbeat {beat}, pods 1 and 3 unheard"
            );
            report(&mut formation, &tick.send, &answering, table, &[1, 2, 3]);
            silence(&mut formation, &tick.send, &silent);
        }
        // The others answering at last, with the same table: it runs, and nothing is named.
        for beat in 100..120 {
            let tick = formation.tick(ms(100 * beat), &addresses);
            assert_eq!(tick.keep, None, "named a cluster that runs");
            report(&mut formation, &tick.send, &members, table, &[1, 2, 3]);
        }
        assert_eq!(formation.generation(), 1);
    }

    /// At a first install as when resumed, an address that answers nothing but does not
    /// refuse — cut off, hung or slow — is waited on: the pods answering are named only once it
    /// has answered too.
    #[test]
    fn an_address_answering_nothing_is_waited_on_at_a_first_install() {
        let (addresses, members) = pods();
        let mut formation = Formation::new(&Config::defaults(), None);
        let up = but(&members, &addresses[2]);
        for beat in 1..50 {
            let tick = formation.tick(ms(100 * beat), &addresses);
            assert_eq!(
                tick.keep, None,
                "named without the address answering nothing"
            );
            answer(&mut formation, &tick.send, &up);
            silence(&mut formation, &tick.send, &[&addresses[2]]);
        }
        let (naming, _) = until_named(&mut formation, 50, &addresses, &members);
        assert_eq!(naming.named.keys().copied().collect::<Vec<_>>(), [1, 2, 3]);
    }

    /// An address asked who it runs and not answered yet — its first answer slow, as under
    /// load — is waited on as one that answers nothing: the pods answering first are not
    /// named without it. Meanwhile it is asked nothing more, the `Authority`'s questions to
    /// the pod it stands in for included.
    #[test]
    fn an_address_not_answered_yet_is_waited_on() {
        let (addresses, members) = pods();
        let mut formation = Formation::new(&Config::defaults(), None);
        let up = but(&members, &addresses[2]);
        let mut unanswered = Sent::new();
        for beat in 1..30 {
            let tick = formation.tick(ms(100 * beat), &addresses);
            assert_eq!(
                tick.keep, None,
                "named without the address not answered yet"
            );
            answer(&mut formation, &tick.send, &up);
            unanswered.extend(
                tick.send
                    .into_iter()
                    .filter(|(address, _)| *address == addresses[2]),
            );
        }
        assert_eq!(
            unanswered,
            [(addresses[2].clone(), Message::Probe { life: 0, round: 0 })],
            "asked more than who it runs"
        );
        answer(&mut formation, &unanswered, &members);
        let (naming, _) = until_named(&mut formation, 30, &addresses, &members);
        assert_eq!(naming.named.keys().copied().collect::<Vec<_>>(), [1, 2, 3]);
    }

    /// An address that refused connections, then answers nothing without refusing — its pod
    /// listening now, but hung or slow — is waited on again.
    #[test]
    fn an_address_refusing_then_answering_nothing_is_waited_on_again() {
        let (addresses, members) = pods();
        let mut formation = Formation::new(&Config::defaults(), None);
        let up = but(&members, &addresses[2]);
        let mut refused = false;
        for beat in 1..50 {
            let tick = formation.tick(ms(100 * beat), &addresses);
            assert_eq!(
                tick.keep, None,
                "named without the address answering nothing"
            );
            answer(&mut formation, &tick.send, &up);
            if refused {
                silence(&mut formation, &tick.send, &[&addresses[2]]);
            } else if tick
                .send
                .iter()
                .any(|(address, _)| *address == addresses[2])
            {
                formation.hear(Heard::Refused {
                    address: addresses[2].clone(),
                });
                refused = true;
            }
        }
        assert!(refused, "never asked");
    }

    /// An address given again, as a pod's IP reused, is waited on until it answers or refuses
    /// anew: a refusal before it went counts for nothing.
    #[test]
    fn an_address_given_again_is_waited_on_afresh() {
        let (addresses, members) = pods();
        let mut formation = Formation::new(&Config::defaults(), None);
        let up = but(&members, &addresses[2]);
        let tick = formation.tick(ms(100), &addresses);
        assert!(
            tick.send
                .iter()
                .any(|(address, _)| *address == addresses[2]),
            "not asked who it runs"
        );
        answer(&mut formation, &tick.send, &up);
        formation.hear(Heard::Refused {
            address: addresses[2].clone(),
        });
        let tick = formation.tick(ms(200), &addresses[..2]);
        answer(&mut formation, &tick.send, &up);
        // Given again, its question out and not answered.
        for beat in 3..30 {
            let tick = formation.tick(ms(100 * beat), &addresses);
            assert_eq!(tick.keep, None, "named without the address given again");
            answer(&mut formation, &tick.send, &up);
        }
    }

    /// An address no longer given runs nothing, and is asked nothing; given again, as a pod's
    /// IP reused, it is asked afresh who it runs.
    #[test]
    fn an_address_no_longer_given_runs_nothing() {
        let (addresses, members) = pods();
        let mut formation = Formation::new(&Config::defaults(), None);
        let (_, next) = until_named(&mut formation, 1, &addresses, &members);
        let _ = formation.kept();
        let two = &addresses[..2];
        for beat in next..next + 10 {
            let tick = formation.tick(ms(100 * beat), two);
            assert!(
                tick.send.iter().all(|(address, _)| two.contains(address)),
                "asked an address not given: {:?}",
                tick.send
            );
            answer(&mut formation, &tick.send, &members);
        }
        let tick = formation.tick(ms(100 * (next + 10)), &addresses);
        assert!(
            tick.send
                .iter()
                .any(|(address, message)| *address == addresses[2]
                    && *message == Message::Probe { life: 0, round: 0 }),
            "not asked who it runs: {:?}",
            tick.send
        );
    }

    fn naming() -> Naming {
        Naming {
            generation: 3,
            named: [
                (17, "127.0.0.1:7001".to_owned()),
                (42, "rl-1.rl:7000".to_owned()),
            ]
            .into(),
            latest: (12_884_901_888, 7),
        }
    }

    /// A file of the scratch directory of its own, for one test.
    fn path(name: &str) -> PathBuf {
        let directory =
            std::env::temp_dir().join(format!("edgerush-forming-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        directory.join(name)
    }

    #[test]
    fn a_naming_written_is_read_back_whole() {
        let file = path("whole");
        write(&file, &naming()).unwrap();
        assert_eq!(read(&file).unwrap(), Some(naming()));
        let none = Naming::default();
        write(&file, &none).unwrap();
        assert_eq!(read(&file).unwrap(), Some(none));
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn no_file_is_no_naming() {
        assert_eq!(read(&path("never-written")).unwrap(), None);
    }

    #[test]
    fn a_write_stopped_part_way_leaves_the_naming_before() {
        let file = path("torn");
        write(&file, &naming()).unwrap();
        let mut beside = OsString::from(file.as_os_str());
        beside.push(".new");
        std::fs::write(&beside, "generation 4\nlat").unwrap();
        assert_eq!(read(&file).unwrap(), Some(naming()));
        std::fs::remove_file(&file).unwrap();
        std::fs::remove_file(&beside).unwrap();
    }

    #[test]
    fn anything_but_a_naming_is_refused_at_its_line() {
        for (text, line) in [
            ("", 1),
            ("generation 3\n", 2),
            ("latest 1 2\n", 2),
            ("generation 3\nlatest 1 2\ngeneration 4\n", 3),
            ("generation x\nlatest 1 2\n", 1),
            ("generation 3\nlatest 1\n", 2),
            ("generation 3\nlatest 1 2\nnamed 5\n", 3),
            ("generation 3\nlatest 1 2\nnamed 5 a:1\nnamed 5 b:1\n", 4),
            ("generation 3\nlatest 1 2\nwho 5 a:1\n", 3),
        ] {
            assert_eq!(parse(text), Err(line), "{text:?}");
        }
        assert_eq!(parse(&text(&naming())), Ok(naming()));
    }
}
