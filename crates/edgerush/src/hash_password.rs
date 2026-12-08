//! `edgerush hash-password`: a password's SHA-crypt hash, as a set of users takes it
//! ([03 §5](../../../docs/03-data-plane.md)): `$6$` unless `$5$` is asked for, 5,000 rounds
//! unless fewer are, down to 1,000, the rounds being what a check costs a worker; a salt of
//! 16 characters from BoringSSL's random bytes. The password is the first line of standard
//! input, never an argument, which a shell's history and the process list would keep.

use edgerush_config::{CompiledUsers, Digest, FEWEST_ROUNDS, MOST_ROUNDS};
use edgerush_proxy::sha_crypt;
use std::io::{BufRead, Write};

const USAGE: &str = "\
Usage: edgerush hash-password [OPTIONS] < PASSWORD

Writes a password's SHA-crypt hash, as a set of users takes it. The password is the first
line of standard input, never an argument.

Options:
      --rounds <N>   The rounds, 1000 to 5000: what a check costs [default: 5000]
      --sha256       $5$, over SHA-256 [default: $6$, over SHA-512]
      --user <NAME>  Write `NAME:hash`, a line of a set of users
  -h, --help         Print help
";

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
struct Asked {
    rounds: u32,
    digest: Digest,
    user: Option<String>,
}

/// Runs `edgerush hash-password` with `args`, the password read from `stdin`; the exit
/// status.
pub(crate) fn command(
    args: impl Iterator<Item = String>,
    stdin: &mut impl BufRead,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> u8 {
    let written = match parse(args) {
        Ok(None) => write!(stdout, "{USAGE}").map(|()| 0),
        Ok(Some(asked)) => match hashed(&asked, stdin) {
            Ok(line) => writeln!(stdout, "{line}").map(|()| 0),
            Err(why) => writeln!(stderr, "error: {why}").map(|()| crate::EXIT_USAGE),
        },
        Err(why) => write!(stderr, "error: {why}\n\n{USAGE}").map(|()| crate::EXIT_USAGE),
    };
    written.unwrap_or(1)
}

/// What `args` ask for; none for help.
fn parse(mut args: impl Iterator<Item = String>) -> Result<Option<Asked>, String> {
    let mut asked = Asked {
        rounds: MOST_ROUNDS,
        digest: Digest::Sha512,
        user: None,
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--sha256" => asked.digest = Digest::Sha256,
            "--rounds" => {
                let value = args.next().ok_or("--rounds needs a number")?;
                asked.rounds = value
                    .parse()
                    .ok()
                    .filter(|rounds| (FEWEST_ROUNDS..=MOST_ROUNDS).contains(rounds))
                    .ok_or_else(|| {
                        format!("--rounds {value}: {FEWEST_ROUNDS} to {MOST_ROUNDS} are taken")
                    })?;
            }
            "--user" => {
                let user = args.next().ok_or("--user needs a name")?;
                if user.is_empty() || user.contains(':') || user.chars().any(char::is_control) {
                    return Err(format!(
                        "--user {user:?}: a user is not empty, and holds no colon or control character"
                    ));
                }
                asked.user = Some(user);
            }
            other => {
                return Err(format!(
                    "unexpected argument '{other}': the password is read from standard input"
                ));
            }
        }
    }
    Ok(Some(asked))
}

/// The line `asked` asks for, of the password, the first line of `stdin`.
fn hashed(asked: &Asked, stdin: &mut impl BufRead) -> Result<String, String> {
    let mut password = String::new();
    stdin
        .read_line(&mut password)
        .map_err(|error| format!("standard input cannot be read: {error}"))?;
    let password = password
        .strip_suffix('\n')
        .map_or(password.as_str(), |line| {
            line.strip_suffix('\r').unwrap_or(line)
        });
    if password.is_empty() {
        return Err("no password on standard input".to_owned());
    }
    let salt =
        sha_crypt::random_salt().map_err(|error| format!("no random bytes for a salt: {error}"))?;
    let hash = sha_crypt::line(asked.digest, password.as_bytes(), &salt, asked.rounds).ok_or_else(
        || {
            format!(
                "the password is longer than {} bytes, the most checked",
                sha_crypt::LONGEST_PASSWORD
            )
        },
    )?;
    let line = match &asked.user {
        Some(user) => format!("{user}:{hash}"),
        None => hash,
    };
    // What is written is a line a set of users takes, always.
    let user = asked.user.as_deref().unwrap_or("user");
    let hash = line
        .rsplit_once(':')
        .map_or(line.as_str(), |(_, hash)| hash);
    CompiledUsers::parse(&format!("{user}:{hash}"))
        .map_err(|why| format!("the hash made cannot be taken: {why}"))?;
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use edgerush_config::PasswordHash;

    fn hashed_by(args: &[&str], stdin: &str) -> (u8, String, String) {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let status = command(
            args.iter().map(ToString::to_string),
            &mut stdin.as_bytes(),
            &mut stdout,
            &mut stderr,
        );
        (
            status,
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        )
    }

    /// The hash a line states, made again of `password` under its own salt and rounds.
    fn made_again(written: &str, password: &str) -> String {
        let hash = PasswordHash::parse(written).unwrap();
        sha_crypt::line(hash.digest, password.as_bytes(), &hash.salt, hash.rounds).unwrap()
    }

    /// Unless asked, a `$6$` hash of 5,000 rounds, not said, under a salt of 16; the
    /// password the first line of standard input, its line end not part of it.
    #[test]
    fn a_password_is_hashed_as_sha_crypt_6_of_5000_rounds() {
        let (status, stdout, stderr) = hashed_by(&[], "Hello world!\r\nnot read\n");
        assert_eq!((status, stderr.as_str()), (0, ""));
        let written = stdout.strip_suffix('\n').unwrap();
        let hash = PasswordHash::parse(written).unwrap();
        assert_eq!(
            (hash.digest, hash.rounds, hash.salt.len()),
            (Digest::Sha512, 5000, 16)
        );
        assert!(!written.contains("rounds="));
        assert_eq!(made_again(written, "Hello world!"), written);
        let (_, again, _) = hashed_by(&[], "Hello world!\n");
        assert_ne!(again, stdout, "a salt of its own each time");
    }

    /// `--sha256`, `--rounds` and `--user` make a line a set of users takes, the rounds
    /// said where they are not 5,000.
    #[test]
    fn a_line_of_a_set_of_users_is_written_as_asked() {
        let (status, stdout, _) = hashed_by(
            &["--sha256", "--rounds", "1000", "--user", "bob o'brien"],
            "secret",
        );
        assert_eq!(status, 0);
        let line = stdout.strip_suffix('\n').unwrap();
        let users = CompiledUsers::parse(line).unwrap();
        let bob = users.find("bob o'brien").unwrap();
        let hash = users.hash(bob).unwrap();
        assert_eq!((hash.digest, hash.rounds), (Digest::Sha256, 1000));
        let (_, written) = line.split_once(':').unwrap();
        assert!(written.starts_with("$5$rounds=1000$"), "{written}");
        assert_eq!(made_again(written, "secret"), written);
    }

    /// Rounds outside 1,000 to 5,000, a user that cannot be one, a password given as an
    /// argument, none on standard input or one too long are refused, exit 2, nothing
    /// written.
    #[test]
    fn what_cannot_be_hashed_is_refused() {
        for (args, stdin, said) in [
            (
                vec!["--rounds", "999"],
                "x",
                "--rounds 999: 1000 to 5000 are taken",
            ),
            (
                vec!["--rounds", "5001"],
                "x",
                "--rounds 5001: 1000 to 5000 are taken",
            ),
            (
                vec!["--rounds", "many"],
                "x",
                "--rounds many: 1000 to 5000 are taken",
            ),
            (vec!["--rounds"], "x", "--rounds needs a number"),
            (vec!["--user", "a:b"], "x", "a user is not empty"),
            (
                vec!["secret"],
                "x",
                "unexpected argument 'secret': the password is read from standard input",
            ),
            (vec![], "", "no password on standard input"),
            (vec![], "\n", "no password on standard input"),
        ] {
            let (status, stdout, stderr) = hashed_by(&args, stdin);
            assert_eq!(status, crate::EXIT_USAGE, "{args:?}");
            assert!(stdout.is_empty(), "{args:?}");
            assert!(stderr.contains(said), "{args:?}: {stderr}");
        }
        let long = "p".repeat(sha_crypt::LONGEST_PASSWORD + 1);
        let (status, _, stderr) = hashed_by(&[], &long);
        assert_eq!(status, crate::EXIT_USAGE);
        assert!(stderr.contains("longer than 128 bytes"), "{stderr}");
        let (status, stdout, _) = hashed_by(&["--help"], "");
        assert_eq!(status, 0);
        assert!(stdout.starts_with("Usage: edgerush hash-password"));
    }
}
