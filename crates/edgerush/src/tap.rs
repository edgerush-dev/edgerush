//! `edgerush tap`: a data plane's requests, watched live from inside its pod
//! ([07 §5](../../../docs/07-config-and-dsl.md)). It asks the data plane over its admin
//! socket ([`crate::admin`]) and writes what it is shown, to be read or as JSON, until its
//! time is up or it is stopped.

#[cfg(any(unix, test))]
use crate::admin::Asked;
use edgerush_planes::objects::ADMIN_SOCKET;
use edgerush_tap::{Ask, AskError, seconds};
#[cfg(any(unix, test))]
use edgerush_tap::{Word, text};
#[cfg(any(unix, test))]
use std::io::BufRead;
use std::io::Write;
use std::path::PathBuf;

const USAGE: &str = "\
Usage: edgerush tap [OPTIONS]

Shows a data plane's HTTP requests as they end, from inside its pod:
  kubectl exec <pod> -- edgerush tap --route httproute/shop/orders

Of a request it shows what the access log says and its headers, as the client sent them and
as it was answered. A header's value is shown where it is known to be safe, and otherwise
its length; so are a query's. Credentials are never shown. Every filter given must match.

Options:
      --route <NAME>         Requests of this route, by its name in the config or the parts
                             it begins with: httproute/shop/orders is every listener's
      --path <PREFIX>        Requests whose path begins with these segments
      --status <STATUS>      Requests answered so, as in 401 or 5xx
      --client <ADDRESS>     Requests of this client, or of a range, as in 10.0.0.0/8
      --show-header <NAME>   Show this header's value; may be given again
      --show-query <NAME>    Show this query parameter's value; may be given again
      --max-per-second <N>   The most shown a second; the rest are counted [default: 100]
      --for <TIME>           How long to go on, as in 30s, 10m or 2h [default: 10m]
      --json                 Write each request as a line of JSON
      --socket <PATH>        The data plane's admin socket
                             [default: /run/edgerush/admin.sock]
  -h, --help                 Print help
";

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
struct Options {
    ask: Ask,
    json: bool,
    socket: PathBuf,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
enum UsageError {
    #[error("unexpected argument '{0}'")]
    Unexpected(String),
    #[error("'{0}' needs a value")]
    NoValue(String),
    #[error("'{0}' is given twice")]
    Twice(String),
    #[error("'{0}' is not a number of requests")]
    Number(String),
    #[error(transparent)]
    Ask(#[from] AskError),
}

/// Runs `edgerush tap` with `args`; the exit status: 0 once its time is up, 1 where the
/// data plane cannot be asked, refuses or ends it.
pub(crate) fn command(
    args: impl Iterator<Item = String>,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> u8 {
    match parse(args) {
        Ok(None) => write!(stdout, "{USAGE}").map_or(1, |()| 0),
        Ok(Some(options)) => run(&options, stdout, stderr),
        Err(why) => write!(stderr, "error: {why}\n\n{USAGE}").map_or(1, |()| crate::EXIT_USAGE),
    }
}

/// What `args` ask for; none for help.
fn parse(mut args: impl Iterator<Item = String>) -> Result<Option<Options>, UsageError> {
    let (mut route, mut path, mut status, mut client) = (None, None, None, None);
    let (mut most, mut time, mut socket) = (None, None, None);
    let mut ask = Ask::default();
    let mut json = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--json" => {
                if std::mem::replace(&mut json, true) {
                    return Err(UsageError::Twice(arg));
                }
                continue;
            }
            _ => {}
        }
        let slot = match arg.as_str() {
            "--route" => &mut route,
            "--path" => &mut path,
            "--status" => &mut status,
            "--client" => &mut client,
            "--max-per-second" => &mut most,
            "--for" => &mut time,
            "--socket" => &mut socket,
            "--show-header" | "--show-query" => {
                let names = if arg == "--show-header" {
                    &mut ask.show_headers
                } else {
                    &mut ask.show_query
                };
                names.push(args.next().ok_or(UsageError::NoValue(arg))?);
                continue;
            }
            _ => return Err(UsageError::Unexpected(arg)),
        };
        let value = args
            .next()
            .ok_or_else(|| UsageError::NoValue(arg.clone()))?;
        if slot.replace(value).is_some() {
            return Err(UsageError::Twice(arg));
        }
    }
    (ask.route, ask.path, ask.client) = (route, path, client);
    ask.status = status.map(|status| status.parse()).transpose()?;
    if let Some(most) = most {
        ask.max_per_second = most.parse().map_err(|_| UsageError::Number(most))?;
    }
    if let Some(time) = time {
        ask.for_seconds = seconds(&time)?;
    }
    // As the data plane checks it, so that what it would refuse is a usage error here.
    let _checked = ask.checked()?;
    Ok(Some(Options {
        ask,
        json,
        socket: socket.map_or_else(|| PathBuf::from(ADMIN_SOCKET), PathBuf::from),
    }))
}

#[cfg(not(unix))]
fn run(options: &Options, _stdout: &mut impl Write, stderr: &mut impl Write) -> u8 {
    let _nobody_reads = writeln!(
        stderr,
        "error: {}: a data plane is asked over a Unix socket, which this system has none of",
        options.socket.display()
    );
    1
}

#[cfg(unix)]
fn run(options: &Options, stdout: &mut impl Write, stderr: &mut impl Write) -> u8 {
    use std::io::BufReader;
    let asked = std::os::unix::net::UnixStream::connect(&options.socket).and_then(|stream| {
        let mut asking = &stream;
        asking.write_all(&asked(&options.ask)?)?;
        Ok(stream)
    });
    match asked {
        Ok(stream) => follow(BufReader::new(stream), options.json, stdout, stderr),
        Err(error) => {
            let _nobody_reads = writeln!(
                stderr,
                "error: the data plane cannot be asked on {}: {error}",
                options.socket.display()
            );
            1
        }
    }
}

/// `ask` as the admin socket is asked it.
#[cfg(any(unix, test))]
fn asked(ask: &Ask) -> std::io::Result<Vec<u8>> {
    let mut line = serde_json::to_vec(&Asked::Tap(ask.clone()))?;
    line.push(b'\n');
    Ok(line)
}

/// Writes the requests the data plane answers with to `stdout`, and what else it says to
/// `stderr`, so that what is piped on is requests alone; the exit status.
#[cfg(any(unix, test))]
fn follow(
    answers: impl BufRead,
    json: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> u8 {
    for line in answers.lines() {
        let Ok(line) = line else {
            break;
        };
        if let Ok(word) = serde_json::from_str::<Word>(&line) {
            if let Some(said) = text(&line) {
                let _nobody_reads = write!(stderr, "{said}");
            }
            match word {
                Word::Ended { .. } => return 0,
                Word::Refused { .. } => return 1,
                Word::Started { .. } | Word::Skipped { .. } => continue,
            }
        }
        let shown = if json { Some(line + "\n") } else { text(&line) };
        let written = shown.map_or(Ok(()), |shown| {
            stdout.write_all(shown.as_bytes())?;
            // Watched live, whatever it is piped to.
            stdout.flush()
        });
        // Whatever took them has gone, as `head` does: there is nobody to go on for.
        if written.is_err() {
            return 1;
        }
    }
    let _nobody_reads = writeln!(stderr, "error: the data plane ended the connection");
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use edgerush_tap::Status;

    fn parsed(args: &[&str]) -> Result<Option<Options>, UsageError> {
        parse(args.iter().map(ToString::to_string))
    }

    #[test]
    fn a_tap_is_asked_for_by_its_options() {
        assert_eq!(
            parsed(&[]),
            Ok(Some(Options {
                ask: Ask::default(),
                json: false,
                socket: PathBuf::from("/run/edgerush/admin.sock"),
            }))
        );
        let options = [
            "--route",
            "httproute/shop/orders",
            "--path",
            "/a",
            "--status",
            "5xx",
            "--client",
            "10.0.0.0/8",
            "--show-header",
            "X-Tenant",
            "--show-header",
            "x-b",
            "--show-query",
            "page",
            "--max-per-second",
            "7",
            "--for",
            "2h",
            "--json",
            "--socket",
            "a.sock",
        ];
        assert_eq!(
            parsed(&options),
            Ok(Some(Options {
                ask: Ask {
                    route: Some("httproute/shop/orders".to_owned()),
                    path: Some("/a".to_owned()),
                    status: Some(Status::Class(5)),
                    client: Some("10.0.0.0/8".to_owned()),
                    show_headers: vec!["X-Tenant".to_owned(), "x-b".to_owned()],
                    show_query: vec!["page".to_owned()],
                    max_per_second: 7,
                    for_seconds: 7200,
                },
                json: true,
                socket: PathBuf::from("a.sock"),
            }))
        );
        assert_eq!(parsed(&["--route", "a", "--help"]), Ok(None));
    }

    #[test]
    fn what_cannot_be_asked_for_is_a_usage_error() {
        let own = str::to_owned;
        for (args, why) in [
            (&["orders"][..], UsageError::Unexpected(own("orders"))),
            (&["--route"], UsageError::NoValue(own("--route"))),
            (&["--show-query"], UsageError::NoValue(own("--show-query"))),
            (&["--json", "--json"], UsageError::Twice(own("--json"))),
            (
                &["--for", "1m", "--for", "2m"],
                UsageError::Twice(own("--for")),
            ),
            (&["--max-per-second", "x"], UsageError::Number(own("x"))),
            (&["--max-per-second", "0"], AskError::PerSecond.into()),
            (&["--for", "soon"], AskError::Time.into()),
            (&["--status", "4"], AskError::Status(own("4")).into()),
            (
                &["--show-header", "authorization"],
                AskError::Credential(own("authorization")).into(),
            ),
        ] {
            assert_eq!(parsed(args), Err(why), "{args:?}");
        }
    }

    fn followed(answers: &str, json: bool) -> (u8, String, String) {
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let status = follow(answers.as_bytes(), json, &mut stdout, &mut stderr);
        (
            status,
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        )
    }

    const REQUEST: &str = r#"{"time":"2026-12-26T14:03:22.417Z","kind":"request","listener":"web","method":"GET","host":"a","path":"/","status":200}"#;

    /// Requests go to stdout and the rest to stderr, laid out or as they came.
    #[test]
    fn requests_and_words_are_written_apart() {
        let answers = format!(
            "{{\"tap\":\"started\",\"route_unknown\":true}}\n{REQUEST}\n\
             {{\"tap\":\"skipped\",\"over_rate\":3,\"no_room\":0,\"slow\":0}}\n\
             {{\"tap\":\"ended\",\"why\":\"time\"}}\n"
        );
        let (status, stdout, stderr) = followed(&answers, true);
        assert_eq!((status, stdout), (0, format!("{REQUEST}\n")));
        assert_eq!(stderr.lines().count(), 3, "{stderr}");
        assert!(stderr.contains("not shown: 3 over"), "{stderr}");
        let (status, stdout, _) = followed(&answers, false);
        assert_eq!(status, 0);
        assert!(
            stdout.starts_with("14:03:22.417  GET a/  200\n"),
            "{stdout}"
        );
    }

    #[test]
    fn a_tap_refused_or_cut_off_exits_with_1() {
        let (status, stdout, stderr) =
            followed("{\"tap\":\"refused\",\"why\":\"four taps\"}\n", false);
        assert_eq!((status, &*stdout), (1, ""));
        assert_eq!(stderr, "-- refused: four taps\n");
        let (status, _, stderr) = followed(&format!("{REQUEST}\n"), false);
        assert_eq!(status, 1);
        assert_eq!(stderr, "error: the data plane ended the connection\n");
    }

    /// Whatever its output was piped to has gone.
    #[test]
    fn it_ends_with_whoever_reads_it() {
        struct Gone;
        impl Write for Gone {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut stderr = Vec::new();
        let answers = format!("{REQUEST}\n").repeat(3);
        assert_eq!(follow(answers.as_bytes(), true, &mut Gone, &mut stderr), 1);
        assert!(stderr.is_empty());
    }

    #[test]
    fn it_asks_in_one_line() {
        let line = asked(&Ask::default()).unwrap();
        assert!(line.ends_with(b"\n") && line.iter().filter(|b| **b == b'\n').count() == 1);
        let Asked::Tap(ask) = serde_json::from_slice(&line).unwrap();
        assert_eq!(ask, Ask::default());
    }
}
