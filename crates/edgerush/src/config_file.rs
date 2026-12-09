//! The harness's config file: read, compiled, and looked at again for changes.
//!
//! The file names the files of each certificate rather than holding it
//! ([07 §1](../../../docs/07-config-and-dsl.md)): the harness reads them, as the control
//! plane will read Secrets, each relative to the config file's directory unless its path
//! is absolute. So it names the file of the rate-limiting engine's limits (07 §2), and the
//! file of each issuer's key set (03 §5), read the same way.
//!
//! A change is a change of the bytes of the file, or of a file it names: that is how a
//! certificate is rotated, a limit changed or an issuer's keys taken in, with the config
//! file untouched. Time stamps are not
//! trusted: they are coarse on some file systems and a restored file brings its old one
//! along.

use edgerush_config::{
    ApiKeysFile, Certificate, CertificateFiles, Compiled, ConfigError, HarnessFile, IssuerFile,
    Limits, UsersFile, compile,
};
use edgerush_explain::Snapshot;
use std::collections::BTreeMap;
use std::fmt::{self, Display, Formatter};
use std::path::{Path, PathBuf};
use std::{fs, io};

/// A config file, and what it and the files it named held when last looked at.
#[derive(Debug)]
pub(crate) struct ConfigFile {
    path: PathBuf,
    /// The config file's bytes, or why there were none.
    seen: Result<Vec<u8>, io::ErrorKind>,
    /// Each file the config named — certificates', the limits', key sets' — as it was read
    /// for it.
    named: Vec<Seen>,
}

/// A file the config named, as it was last read: where from, and its bytes or why there
/// were none.
struct Seen {
    path: PathBuf,
    bytes: Result<Vec<u8>, io::ErrorKind>,
}

impl fmt::Debug for Seen {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        // The bytes may be a private key's: whatever prints this must not print them.
        f.debug_struct("Seen")
            .field("path", &self.path)
            .field("bytes", &self.bytes.as_ref().map(Vec::len))
            .finish()
    }
}

/// Whether what was read now is what was read before.
fn same(now: &io::Result<Vec<u8>>, before: &Result<Vec<u8>, io::ErrorKind>) -> bool {
    match (now, before) {
        (Ok(now), Ok(before)) => now == before,
        (Err(now), Err(before)) => now.kind() == *before,
        _ => false,
    }
}

impl ConfigFile {
    /// Reads the file for the first time.
    pub(crate) fn open(path: PathBuf) -> Result<(Self, Compiled), Rejected> {
        let bytes = fs::read(&path).map_err(Rejected::Read)?;
        let (named, compiled) = compiled(&bytes, directory(&path));
        let compiled = compiled?;
        let seen = Ok(bytes);
        let file = Self { path, seen, named };
        Ok((file, compiled))
    }

    /// Reads the file again, and the files it named. `None` while all are as
    /// they were the last time — whether that was a config, one that was rejected or no
    /// file at all, so that nothing is said twice. A file caught half written is rejected,
    /// and read again when it is whole; so is a certificate caught half rotated, which the
    /// data plane refuses as a key that is not its certificate's.
    pub(crate) fn changed(&mut self) -> Option<Result<Compiled, Rejected>> {
        let read = fs::read(&self.path);
        let as_it_was = same(&read, &self.seen)
            && self
                .named
                .iter()
                .all(|seen| same(&fs::read(&seen.path), &seen.bytes));
        if as_it_was {
            return None;
        }
        let (seen, named, outcome) = match read {
            Ok(bytes) => {
                let (named, outcome) = compiled(&bytes, directory(&self.path));
                (Ok(bytes), named, outcome)
            }
            Err(error) => (Err(error.kind()), Vec::new(), Err(Rejected::Read(error))),
        };
        self.seen = seen;
        self.named = named;
        Some(outcome)
    }
}

/// The directory a config file's relative paths are taken from: its own.
fn directory(path: &Path) -> &Path {
    path.parent().unwrap_or(Path::new(""))
}

/// Compiles the config `yaml` states, with the certificates and the limits read from the
/// files it names, relative to `directory`; and says what was read of each of those files,
/// for the next look to compare with. What compiles is what was read: a file that changes
/// after is another change.
fn compiled(yaml: &[u8], directory: &Path) -> (Vec<Seen>, Result<Compiled, Rejected>) {
    let file = match parsed(yaml) {
        Ok(file) => file,
        Err(rejected) => return (Vec::new(), Err(rejected)),
    };
    let (mut seen, certificates) = certificates(&file.certificates, directory);
    let limits = limits(file.limits_file.as_deref(), directory, &mut seen);
    let key_sets = key_sets(&file.issuers, directory, &mut seen);
    let api_keys = api_keys(&file.api_keys, directory, &mut seen);
    let users = users(&file.users, directory, &mut seen);
    let outcome = certificates.and_then(|certificates| {
        let config = file.into_config(certificates, limits?, key_sets?, api_keys?, users?);
        compile(&config).map_err(|problems| Rejected::Invalid(Problems(problems)))
    });
    (seen, outcome)
}

/// The engine's limits from the file `named`, relative to `directory`, if the config names
/// one; what was read of it pushed to `seen`.
fn limits(
    named: Option<&Path>,
    directory: &Path,
    seen: &mut Vec<Seen>,
) -> Result<Option<Limits>, Rejected> {
    let Some(file) = named else {
        return Ok(None);
    };
    let path = directory.join(file);
    let bytes = fs::read(&path);
    seen.push(Seen {
        path: path.clone(),
        bytes: bytes.as_ref().map(Clone::clone).map_err(io::Error::kind),
    });
    let bytes = bytes.map_err(|error| Rejected::LimitsRead {
        path: path.clone(),
        error,
    })?;
    // As a config file is read: no lines quoted around a mistake.
    let options = serde_saphyr::options! { with_snippet: false };
    serde_saphyr::from_slice_with_options(&bytes, options)
        .map(Some)
        .map_err(|error| Rejected::LimitsParse {
            path,
            error: Box::new(error),
        })
}

/// The file `yaml` states.
fn parsed(yaml: &[u8]) -> Result<HarnessFile, Rejected> {
    // Without the lines around a mistake, which the parser quotes by default: what a
    // rejection says goes to the log, and a key pasted into the file would go with it. The
    // fuzz target `config` reads with these same options: change both.
    let options = serde_saphyr::options! { with_snippet: false };
    serde_saphyr::from_slice_with_options(yaml, options)
        .map_err(|error| Rejected::Parse(Box::new(error)))
}

/// The config at `path` as `edgerush explain` and `edgerush test` read it: compiled as the
/// harness compiles it, with every listener's matches kept, and its certificates known by
/// name alone. No certificate file is opened, so a config can be explained where its keys
/// are not ([22 §3](../../../docs/22-explain-and-test.md)); its issuers' key sets, which
/// are public, are read, so that a token is checked as the data plane checks it.
pub(crate) fn offline(path: &Path) -> Result<Snapshot, Rejected> {
    let yaml = fs::read(path).map_err(Rejected::Read)?;
    let file = parsed(&yaml)?;
    let named = file
        .certificates
        .keys()
        .map(|name| {
            let unread = Certificate {
                chain: String::new(),
                key: String::new(),
            };
            (name.clone(), unread)
        })
        .collect();
    let limits = limits(
        file.limits_file.as_deref(),
        directory(path),
        &mut Vec::new(),
    )?;
    let key_sets = key_sets(&file.issuers, directory(path), &mut Vec::new())?;
    let api_keys = api_keys(&file.api_keys, directory(path), &mut Vec::new())?;
    let users = users(&file.users, directory(path), &mut Vec::new())?;
    let config = file.into_config(named, limits, key_sets, api_keys, users);
    Snapshot::new(config).map_err(|problems| Rejected::Invalid(Problems(problems)))
}

/// Reads each set of API keys from the file `named` for it, relative to `directory`; what
/// was read of each file pushed to `seen`. Whether it is a set is the compiler's to say.
fn api_keys(
    named: &BTreeMap<String, ApiKeysFile>,
    directory: &Path,
    seen: &mut Vec<Seen>,
) -> Result<BTreeMap<String, String>, Rejected> {
    let mut read = BTreeMap::new();
    let mut unread = Vec::new();
    for (name, set) in named {
        let path = directory.join(&set.file);
        let bytes = fs::read(&path);
        seen.push(Seen {
            path: path.clone(),
            bytes: bytes.as_ref().map(Clone::clone).map_err(io::Error::kind),
        });
        let text = bytes.and_then(|bytes| {
            String::from_utf8(bytes)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "it is not UTF-8"))
        });
        match text {
            Ok(text) => {
                read.insert(name.clone(), text);
            }
            Err(error) => unread.push(Unread {
                of: "API keys",
                name: name.clone(),
                path,
                error,
            }),
        }
    }
    if unread.is_empty() {
        Ok(read)
    } else {
        Err(Rejected::ApiKeys(Unreadable(unread)))
    }
}

/// Reads each set of users from the file `named` for it, relative to `directory`; what was
/// read of each file pushed to `seen`. Whether it is a set is the compiler's to say.
fn users(
    named: &BTreeMap<String, UsersFile>,
    directory: &Path,
    seen: &mut Vec<Seen>,
) -> Result<BTreeMap<String, String>, Rejected> {
    let mut read = BTreeMap::new();
    let mut unread = Vec::new();
    for (name, set) in named {
        let path = directory.join(&set.file);
        let bytes = fs::read(&path);
        seen.push(Seen {
            path: path.clone(),
            bytes: bytes.as_ref().map(Clone::clone).map_err(io::Error::kind),
        });
        let text = bytes.and_then(|bytes| {
            String::from_utf8(bytes)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "it is not UTF-8"))
        });
        match text {
            Ok(text) => {
                read.insert(name.clone(), text);
            }
            Err(error) => unread.push(Unread {
                of: "users",
                name: name.clone(),
                path,
                error,
            }),
        }
    }
    if unread.is_empty() {
        Ok(read)
    } else {
        Err(Rejected::Users(Unreadable(unread)))
    }
}

/// Reads each issuer's key set from the file `named` for it, relative to `directory`, for an
/// issuer that names one rather than stating its keys; what was read of each file pushed to
/// `seen`. Whether it is a key set is the compiler's to say.
fn key_sets(
    named: &BTreeMap<String, IssuerFile>,
    directory: &Path,
    seen: &mut Vec<Seen>,
) -> Result<BTreeMap<String, String>, Rejected> {
    let mut read = BTreeMap::new();
    let mut unread = Vec::new();
    for (name, issuer) in named {
        let file = match (&issuer.jwks_file, &issuer.keys) {
            (Some(file), None) => file,
            (None, Some(_)) => continue,
            (Some(_), Some(_)) | (None, None) => {
                return Err(Rejected::IssuerKeys(name.clone()));
            }
        };
        let path = directory.join(file);
        let bytes = fs::read(&path);
        seen.push(Seen {
            path: path.clone(),
            bytes: bytes.as_ref().map(Clone::clone).map_err(io::Error::kind),
        });
        let text = bytes.and_then(|bytes| {
            String::from_utf8(bytes)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "it is not UTF-8"))
        });
        match text {
            Ok(text) => {
                read.insert(name.clone(), text);
            }
            Err(error) => unread.push(Unread {
                of: "issuer",
                name: name.clone(),
                path,
                error,
            }),
        }
    }
    if unread.is_empty() {
        Ok(read)
    } else {
        Err(Rejected::KeySets(Unreadable(unread)))
    }
}

/// Reads each certificate from the files `named` for it, relative to `directory`; and says
/// what was read of each file.
fn certificates(
    named: &BTreeMap<String, CertificateFiles>,
    directory: &Path,
) -> (Vec<Seen>, Result<BTreeMap<String, Certificate>, Rejected>) {
    let mut seen = Vec::new();
    let mut read = BTreeMap::new();
    let mut unread = Vec::new();
    for (name, files) in named {
        let mut text = |file: &Path| {
            let path = directory.join(file);
            let bytes = fs::read(&path);
            seen.push(Seen {
                path: path.clone(),
                bytes: bytes.as_ref().map(Clone::clone).map_err(io::Error::kind),
            });
            let text = bytes.and_then(|bytes| {
                String::from_utf8(bytes)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "it is not UTF-8"))
            });
            text.map_err(|error| {
                unread.push(Unread {
                    of: "certificate",
                    name: name.clone(),
                    path,
                    error,
                });
            })
            .ok()
        };
        let chain = text(&files.chain_file);
        let key = text(&files.key_file);
        if let (Some(chain), Some(key)) = (chain, key) {
            read.insert(name.clone(), Certificate { chain, key });
        }
    }
    let read = if unread.is_empty() {
        Ok(read)
    } else {
        Err(Rejected::Certificates(Unreadable(unread)))
    };
    (seen, read)
}

/// Why a config file cannot be run.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Rejected {
    /// The file cannot be read.
    #[error("it cannot be read: {0}")]
    Read(io::Error),
    /// The file is not YAML, or not a config, told by the line and column of the mistake
    /// and never by quoting the lines around it. In a box, as the parser's error is large
    /// and would be carried by every result on the way.
    #[error("{0}")]
    Parse(Box<serde_saphyr::Error>),
    /// Files of its certificates cannot be read.
    #[error("{0}")]
    Certificates(Unreadable),
    /// Files of its issuers' key sets cannot be read.
    #[error("{0}")]
    KeySets(Unreadable),
    /// Files of its sets of API keys cannot be read.
    #[error("{0}")]
    ApiKeys(Unreadable),
    /// Files of its sets of users cannot be read.
    #[error("{0}")]
    Users(Unreadable),
    /// An issuer that states both its keys and the file of its key set, or neither.
    #[error("issuer `{0}`: state its `keys` or its `jwks_file`, one of the two")]
    IssuerKeys(String),
    /// The file of its limits cannot be read.
    #[error("limits file {}: it cannot be read: {error}", path.display())]
    LimitsRead {
        /// Where it was looked for.
        path: PathBuf,
        /// Why it could not be read.
        error: io::Error,
    },
    /// The file of its limits is not YAML, or not limits.
    #[error("limits file {}: {error}", path.display())]
    LimitsParse {
        /// Where it was read from.
        path: PathBuf,
        /// The mistake, told by its line and column.
        error: Box<serde_saphyr::Error>,
    },
    /// The config has problems.
    #[error("{0}")]
    Invalid(Problems),
}

/// Every certificate's or key set's file that cannot be read, a line each, told by its path.
#[derive(Debug)]
pub(crate) struct Unreadable(Vec<Unread>);

/// A certificate's or key set's file that cannot be read.
#[derive(Debug)]
struct Unread {
    /// What it is a file of: `certificate`, `issuer`, `API keys` or `users`.
    of: &'static str,
    /// The certificate's or issuer's name.
    name: String,
    /// Where the file was looked for.
    path: PathBuf,
    error: io::Error,
}

impl Display for Unreadable {
    fn fmt(&self, to: &mut Formatter<'_>) -> fmt::Result {
        for (at, unread) in self.0.iter().enumerate() {
            if at > 0 {
                writeln!(to)?;
            }
            write!(
                to,
                "{} `{}`: {} cannot be read: {}",
                unread.of,
                unread.name,
                unread.path.display(),
                unread.error
            )?;
        }
        Ok(())
    }
}

/// Every problem of a config, a line each.
#[derive(Debug)]
pub(crate) struct Problems(pub(crate) Vec<ConfigError>);

impl Display for Problems {
    fn fmt(&self, to: &mut Formatter<'_>) -> fmt::Result {
        for (at, problem) in self.0.iter().enumerate() {
            if at > 0 {
                writeln!(to)?;
            }
            write!(to, "{problem}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOTHING: &str = "listeners: {}\nroutes: []\nupstreams: {}\n";
    const ONE_UPSTREAM: &str = "listeners: {}\nroutes: []\nupstreams: { web: { load_balancer: p2c, endpoints: { listed: [] } } }\n";

    /// A file of the test's own in the system's temporary directory, gone with the test.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(test: &str, content: &str) -> Self {
            let name = format!("edgerush-{}-config_file-{test}.yaml", std::process::id());
            let path = std::env::temp_dir().join(name);
            fs::write(&path, content).unwrap();
            Self(path)
        }

        fn open(&self) -> Result<(ConfigFile, Compiled), Rejected> {
            ConfigFile::open(self.0.clone())
        }

        fn write(&self, content: &str) {
            fs::write(&self.0, content).unwrap();
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _gone_already = fs::remove_file(&self.0);
        }
    }

    #[test]
    fn a_file_is_compiled_when_it_is_opened() {
        let (_, compiled) = Scratch::new("opened", ONE_UPSTREAM).open().unwrap();
        assert_eq!(compiled.upstreams().len(), 1);
    }

    #[test]
    fn a_changed_file_is_compiled_again() {
        let scratch = Scratch::new("changed-again", NOTHING);
        let (mut file, compiled) = scratch.open().unwrap();
        assert_eq!(compiled.upstreams().len(), 0);
        scratch.write(ONE_UPSTREAM);
        let compiled = file.changed().unwrap().unwrap();
        assert_eq!(compiled.upstreams().len(), 1);
    }

    #[test]
    fn a_file_that_is_not_there_cannot_be_opened() {
        let scratch = Scratch::new("never-there", "");
        fs::remove_file(&scratch.0).unwrap();
        let rejected = scratch.open().unwrap_err();
        assert!(matches!(rejected, Rejected::Read(_)), "{rejected}");
        assert!(rejected.to_string().starts_with("it cannot be read: "));
    }

    #[test]
    fn what_is_not_a_config_is_rejected_with_its_place() {
        let scratch = Scratch::new("not-a-config", "listeners: {}\nroutes: 7\n");
        let rejected = scratch.open().unwrap_err();
        assert!(matches!(rejected, Rejected::Parse(_)), "{rejected}");
        assert!(rejected.to_string().contains("line 2"), "{rejected}");
    }

    /// A key pasted into the config file is refused, and told by the place of the mistake,
    /// not by quoting the lines around it: those are the key's, and what is told goes to
    /// the log.
    #[test]
    fn a_rejected_config_does_not_repeat_its_private_keys() {
        let yaml = r#"
listeners: {}
routes: []
upstreams: {}
certificates:
  shop:
    chain_file: shop.crt
    key: |
      -----BEGIN PRIVATE KEY-----
      NOTAKEYNOTAKEYNOTAKEYNOTAKEYNOTAKEYNOTAKEYNOTAKEYNOTAKEYNOTAKEY0
      NOTAKEYNOTAKEYNOTAKEYNOTAKEYNOTAKEYNOTAKEYNOTAKEYNOTAKEYNOTAKEY1
      -----END PRIVATE KEY-----
"#;
        let rejected = Scratch::new("keys", yaml).open().unwrap_err();
        assert!(matches!(rejected, Rejected::Parse(_)), "{rejected}");
        let told = rejected.to_string();
        assert!(told.contains("line 8"), "{told}");
        assert!(!told.contains("NOTAKEY"), "{told}");
    }

    /// A directory of the test's own in the system's temporary directory, for a config file
    /// and the files it names; what is written into it goes with the test.
    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(test: &str) -> Self {
            let name = format!("edgerush-{}-config_file-{test}", std::process::id());
            let path = std::env::temp_dir().join(name);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        /// Writes `content` to the file `name` in it, and says where that is.
        fn write(&self, name: &str, content: &str) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, content).unwrap();
            path
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            // The files in it one by one, then the directory itself, which is refused if
            // anything else is left in it.
            if let Ok(entries) = fs::read_dir(&self.0) {
                for entry in entries.flatten() {
                    let _gone_already = fs::remove_file(entry.path());
                }
            }
            let _gone_already = fs::remove_dir(&self.0);
        }
    }

    /// A config whose `https` listener presents the certificate `shop`, read from
    /// `chain_file` and `key_file`.
    fn presenting_shop(chain_file: &str, key_file: &str) -> String {
        format!(
            r#"listeners:
  web: {{ address: "127.0.0.1:8443", protocol: https, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate, tls: {{ certificates: [shop], without_sni: shop }} }}
routes: []
upstreams: {{}}
certificates:
  shop: {{ chain_file: '{chain_file}', key_file: '{key_file}' }}
"#
        )
    }

    /// A certificate is read from the two files the config file names for it: a path
    /// relative to the config file's directory, wherever the harness was started from, or
    /// an absolute one.
    #[test]
    fn a_certificate_is_read_from_its_files_relative_to_the_config_file() {
        let scratch = ScratchDir::new("certificate-files");
        scratch.write("shop.crt", "the chain");
        let key = scratch.write("shop.key", "the key");
        let yaml = presenting_shop("shop.crt", &key.display().to_string());
        let (_, compiled) = ConfigFile::open(scratch.write("config.yaml", &yaml)).unwrap();
        let shop = &compiled.listeners()[0].tls.as_ref().unwrap().certificates[0].certificate;
        assert_eq!(shop.name, "shop");
        assert_eq!(shop.certificate.chain, "the chain");
        assert_eq!(shop.certificate.key, "the key");
    }

    /// A certificate file that cannot be read refuses the config, told by its path; every
    /// such file is told.
    #[test]
    fn a_certificate_file_that_cannot_be_read_is_refused_by_its_path() {
        let scratch = ScratchDir::new("certificate-unread");
        let yaml = presenting_shop("shop.crt", "shop.key");
        let rejected = ConfigFile::open(scratch.write("config.yaml", &yaml)).unwrap_err();
        assert!(matches!(rejected, Rejected::Certificates(_)), "{rejected}");
        let told = rejected.to_string();
        assert_eq!(told.lines().count(), 2, "{told}");
        for file in ["shop.crt", "shop.key"] {
            let path = scratch.0.join(file);
            let unread = format!("certificate `shop`: {} cannot be read", path.display());
            assert!(told.contains(&unread), "{told}");
        }
    }

    /// A config presenting `shop` from `shop.crt` and `shop.key` in a directory of its own,
    /// opened.
    fn opened_with_shop(scratch: &ScratchDir) -> ConfigFile {
        scratch.write("shop.crt", "chain 1");
        scratch.write("shop.key", "key 1");
        let yaml = presenting_shop("shop.crt", "shop.key");
        let (file, _) = ConfigFile::open(scratch.write("config.yaml", &yaml)).unwrap();
        file
    }

    /// What `shop` is in what `file` compiled now that it has changed.
    fn shop_after_change(file: &mut ConfigFile) -> (String, String) {
        let compiled = file.changed().expect("a change").unwrap();
        let shop = &compiled.listeners()[0].tls.as_ref().unwrap().certificates[0].certificate;
        (shop.certificate.chain.clone(), shop.certificate.key.clone())
    }

    /// A certificate whose files change is read again with the config file untouched:
    /// that is how one is rotated. Files as they were are no change.
    #[test]
    fn a_certificate_whose_files_change_is_read_again() {
        let scratch = ScratchDir::new("certificate-rotated");
        let mut file = opened_with_shop(&scratch);
        assert!(file.changed().is_none());
        scratch.write("shop.key", "key 1");
        assert!(file.changed().is_none());

        scratch.write("shop.crt", "chain 2");
        scratch.write("shop.key", "key 2");
        assert_eq!(
            shop_after_change(&mut file),
            ("chain 2".into(), "key 2".into())
        );
        assert!(file.changed().is_none());
    }

    /// A certificate caught half way through its rotation, its chain new and its key not
    /// yet, is read as it is, for the data plane to refuse the pair; the rest of the
    /// rotation is a change of its own, and the whole pair is read.
    #[test]
    fn a_certificate_caught_half_rotated_is_read_again_when_it_is_whole() {
        let scratch = ScratchDir::new("certificate-half-rotated");
        let mut file = opened_with_shop(&scratch);
        scratch.write("shop.crt", "chain 2");
        assert_eq!(
            shop_after_change(&mut file),
            ("chain 2".into(), "key 1".into())
        );
        assert!(file.changed().is_none());
        scratch.write("shop.key", "key 2");
        assert_eq!(
            shop_after_change(&mut file),
            ("chain 2".into(), "key 2".into())
        );
    }

    /// A config whose route forwards to nothing in particular under the limit `per-client`,
    /// its limits in `limits_file`.
    fn limited(limits_file: &str) -> String {
        format!(
            r#"listeners:
  web: {{ address: "127.0.0.1:8080", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: api
    listeners: [web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules: [{{ matches: [{{ path: {{ prefix: / }} }}], forward: {{ backends: [{{ upstream: u, weight: 1 }}] }}, rate_limits: [per-client] }}]
upstreams: {{ u: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}
rate_limiting: {{ mode: asynchronous, service: {{ addresses: ["rl-0:7000"], key_secret: 00112233445566778899aabbccddeeff }} }}
limits_file: '{limits_file}'
"#
        )
    }

    /// The limit `per-client` with a bucket of `burst`.
    fn per_client(burst: u64) -> String {
        format!(
            "limits:
  - {{ name: per-client, key: client, model: {{ bucket: {{ rate: 10/s, burst: {burst} }} }} }}
"
        )
    }

    /// The bucket of the first limit of the first rule.
    fn burst(compiled: &Compiled) -> u64 {
        let id = edgerush_config::RuleId { route: 0, rule: 0 };
        match compiled.rule(id).unwrap().limits[0].model {
            edgerush_config::CompiledModel::Bucket { burst, .. } => burst.get(),
            ref other => panic!("not a bucket: {other:?}"),
        }
    }

    /// The limits are read from the file the config names, relative to its directory, and a
    /// change to that file alone is a change; files as they were are none.
    #[test]
    fn the_limits_file_is_read_and_looked_at_again() {
        let scratch = ScratchDir::new("limits-file");
        scratch.write("limits.yaml", &per_client(10));
        let config = scratch.write("config.yaml", &limited("limits.yaml"));
        let (mut file, compiled) = ConfigFile::open(config).unwrap();
        assert_eq!(burst(&compiled), 10);
        assert!(file.changed().is_none());
        scratch.write("limits.yaml", &per_client(20));
        let compiled = file.changed().expect("a change").unwrap();
        assert_eq!(burst(&compiled), 20);
        assert!(file.changed().is_none());
    }

    /// A limits file that cannot be read, or is not limits, refuses the config, told by its
    /// path and, for a mistake, its line, the lines around it not quoted.
    #[test]
    fn a_limits_file_that_cannot_be_read_or_is_not_limits_is_refused_by_its_path() {
        let scratch = ScratchDir::new("limits-unread");
        let config = scratch.write("config.yaml", &limited("limits.yaml"));
        let rejected = ConfigFile::open(config.clone()).unwrap_err();
        assert!(
            matches!(rejected, Rejected::LimitsRead { .. }),
            "{rejected}"
        );
        let path = scratch.0.join("limits.yaml");
        assert!(
            rejected.to_string().contains(&path.display().to_string()),
            "{rejected}"
        );
        scratch.write(
            "limits.yaml",
            "limits:
  - { name: per-client, SECRETWORD: 1 }
",
        );
        let rejected = ConfigFile::open(config).unwrap_err();
        assert!(
            matches!(rejected, Rejected::LimitsParse { .. }),
            "{rejected}"
        );
        let told = rejected.to_string();
        assert!(told.contains(&path.display().to_string()), "{told}");
        assert!(told.contains("line 2"), "{told}");
        assert!(!told.contains("SECRETWORD:"), "{told}");
    }

    /// What the harness holds of a certificate's files, to compare with, is printed without
    /// them: one of them is a private key.
    #[test]
    fn what_is_held_of_a_certificate_is_printed_without_it() {
        let scratch = ScratchDir::new("certificate-printed");
        let file = opened_with_shop(&scratch);
        let printed = format!("{file:?}");
        assert!(printed.contains("shop.key"), "{printed}");
        // "key 1", the key file's bytes as a `Vec<u8>` prints them.
        assert!(!printed.contains("107, 101, 121, 32, 49"), "{printed}");
    }

    /// A certificate file that goes away is told once, as the config file's going is, and
    /// is a change again when it is back.
    #[test]
    fn a_certificate_file_that_goes_away_is_told_once_and_is_a_change_when_it_is_back() {
        let scratch = ScratchDir::new("certificate-removed");
        let mut file = opened_with_shop(&scratch);
        fs::remove_file(scratch.0.join("shop.key")).unwrap();
        assert!(matches!(
            file.changed(),
            Some(Err(Rejected::Certificates(_)))
        ));
        assert!(file.changed().is_none());
        scratch.write("shop.key", "key 2");
        assert_eq!(
            shop_after_change(&mut file),
            ("chain 1".into(), "key 2".into())
        );
    }

    /// A key set of one RSA key of 2048 bits, its numbers made up, under `kid`.
    fn jwks(kid: &str) -> String {
        format!(
            r#"{{"keys":[{{"kty":"RSA","kid":"{kid}","n":"{}wQ","e":"AQAB"}}]}}"#,
            "wcHB".repeat(85)
        )
    }

    /// A config of the issuer `idp`, its key set in `jwks_file`.
    fn trusting(jwks_file: &str) -> String {
        format!(
            "{NOTHING}issuers: {{ idp: {{ issuer: 'https://idp.example.com/', jwks_file: '{jwks_file}' }} }}\n"
        )
    }

    /// The `kid` of `compiled`'s one issuer's one key.
    fn kid(compiled: &Compiled) -> String {
        let keys = compiled.issuers()[0].keys().unwrap();
        keys.keys()[0].kid().unwrap().to_owned()
    }

    /// An issuer's key set is read from the file the config names, relative to its
    /// directory, and a change to that file alone is a change: that is how keys an issuer
    /// rotates are taken in.
    #[test]
    fn a_key_set_is_read_from_its_file_and_looked_at_again() {
        let scratch = ScratchDir::new("key-set-file");
        scratch.write("idp.json", &jwks("one"));
        let config = scratch.write("config.yaml", &trusting("idp.json"));
        let (mut file, compiled) = ConfigFile::open(config.clone()).unwrap();
        assert_eq!(kid(&compiled), "one");
        assert!(file.changed().is_none());
        scratch.write("idp.json", &jwks("two"));
        let compiled = file.changed().expect("a change").unwrap();
        assert_eq!(kid(&compiled), "two");
        assert!(file.changed().is_none());
        // `explain` and `test` read it too: a token is checked as the data plane checks it.
        assert_eq!(kid(offline(&config).unwrap().compiled()), "two");
    }

    /// A key-set file that cannot be read refuses the config, told by its path; one that
    /// is no key set is the compiler's to refuse, told by the issuer.
    #[test]
    fn a_key_set_file_that_cannot_be_read_or_is_none_is_refused() {
        let scratch = ScratchDir::new("key-set-unread");
        let config = scratch.write("config.yaml", &trusting("idp.json"));
        let rejected = ConfigFile::open(config.clone()).unwrap_err();
        assert!(matches!(rejected, Rejected::KeySets(_)), "{rejected}");
        let path = scratch.0.join("idp.json");
        let told = rejected.to_string();
        assert!(
            told.starts_with(&format!(
                "issuer `idp`: {} cannot be read: ",
                path.display()
            )),
            "{told}"
        );
        assert!(matches!(offline(&config), Err(Rejected::KeySets(_))));
        scratch.write("idp.json", r#"{"keys":[]}"#);
        let rejected = ConfigFile::open(config).unwrap_err();
        assert!(matches!(rejected, Rejected::Invalid(_)), "{rejected}");
        assert_eq!(
            rejected.to_string(),
            "issuer `idp`: keys: none of its keys can check a token"
        );
    }

    /// An issuer states its keys or the file of its key set: one of the two.
    #[test]
    fn an_issuer_states_its_keys_or_their_file() {
        let scratch = ScratchDir::new("key-set-inline");
        scratch.write("idp.json", &jwks("file"));
        let inline = format!(
            "{NOTHING}issuers: {{ idp: {{ issuer: i, keys: {{ jwks: '{}' }} }} }}\n",
            jwks("inline")
        );
        let (_, compiled) = ConfigFile::open(scratch.write("config.yaml", &inline)).unwrap();
        assert_eq!(kid(&compiled), "inline");
        let both = format!(
            "{NOTHING}issuers: {{ idp: {{ issuer: i, jwks_file: idp.json, keys: unknown }} }}\n"
        );
        let neither = format!("{NOTHING}issuers: {{ idp: {{ issuer: i }} }}\n");
        for yaml in [both, neither] {
            let rejected = ConfigFile::open(scratch.write("config.yaml", &yaml)).unwrap_err();
            assert_eq!(
                rejected.to_string(),
                "issuer `idp`: state its `keys` or its `jwks_file`, one of the two"
            );
        }
    }

    /// A config whose one rule takes the API keys of the set `shop`, read from `file`.
    fn keyed(file: &str) -> String {
        format!(
            r#"
listeners:
  web: {{ address: "127.0.0.1:8080", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes:
  - name: shop
    listeners: [web]
    hostnames: [{{ name: "*", falls_through: true }}]
    rules:
      - matches: [{{ path: {{ prefix: / }} }}]
        auth: {{ api_key: {{ keys: shop, header: x-api-key }} }}
        forward: {{ backends: [{{ upstream: up, weight: 1 }}] }}
upstreams: {{ up: {{ load_balancer: p2c, endpoints: {{ listed: [] }} }} }}
api_keys: {{ shop: {{ file: '{file}' }} }}
"#
        )
    }

    /// How many keys `compiled`'s one rule takes.
    fn keys_taken(compiled: &Compiled) -> usize {
        match compiled.rules_of(0)[0]
            .auth
            .as_ref()
            .and_then(|auth| auth.method.as_ref())
        {
            Some(edgerush_config::CompiledMethod::ApiKey { keys, .. }) => keys.len(),
            other => panic!("{other:?}"),
        }
    }

    /// A set of API keys is read from the file the config names, relative to its directory,
    /// and a change to that file alone is a change: that is how keys are added, changed and
    /// taken back. `explain` and `test` read it too.
    #[test]
    fn a_set_of_api_keys_is_read_from_its_file_and_looked_at_again() {
        let scratch = ScratchDir::new("api-keys-file");
        let one = format!("acme:{}\n", "a".repeat(64));
        scratch.write("shop.keys", &one);
        let config = scratch.write("config.yaml", &keyed("shop.keys"));
        let (mut file, compiled) = ConfigFile::open(config.clone()).unwrap();
        assert_eq!(keys_taken(&compiled), 1);
        assert!(file.changed().is_none());
        scratch.write("shop.keys", &format!("{one}acme:{}\n", "b".repeat(64)));
        let compiled = file.changed().expect("a change").unwrap();
        assert_eq!(keys_taken(&compiled), 2);
        assert!(file.changed().is_none());
        assert_eq!(keys_taken(offline(&config).unwrap().compiled()), 2);
    }

    /// A config whose one rule takes the users of the set `admins`, read from `file`.
    fn with_users(file: &str) -> String {
        keyed("unused")
            .replace(
                "auth: { api_key: { keys: shop, header: x-api-key } }",
                "auth: { basic: { users: admins, realm: shop } }",
            )
            .replace(
                "api_keys: { shop: { file: 'unused' } }",
                &format!("users: {{ admins: {{ file: '{file}' }} }}"),
            )
    }

    /// How many users `compiled`'s one rule takes.
    fn users_taken(compiled: &Compiled) -> usize {
        match compiled.rules_of(0)[0]
            .auth
            .as_ref()
            .and_then(|auth| auth.method.as_ref())
        {
            Some(edgerush_config::CompiledMethod::Basic { users, .. }) => users.len(),
            other => panic!("{other:?}"),
        }
    }

    /// A set of users is read from the file the config names, and a change to that file
    /// alone is a change; one that cannot be read refuses the config, told by its path, and
    /// one that is no set is the compiler's to refuse, told by the set.
    #[test]
    fn a_set_of_users_is_read_from_its_file_and_refused_where_it_cannot_be() {
        let scratch = ScratchDir::new("users-file");
        let config = scratch.write("config.yaml", &with_users("admins.htpasswd"));
        let rejected = ConfigFile::open(config.clone()).unwrap_err();
        assert!(matches!(rejected, Rejected::Users(_)), "{rejected}");
        let path = scratch.0.join("admins.htpasswd");
        assert!(
            rejected.to_string().starts_with(&format!(
                "users `admins`: {} cannot be read: ",
                path.display()
            )),
            "{rejected}"
        );
        let hash = "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5";
        scratch.write("admins.htpasswd", &format!("ann:{hash}\n"));
        let (mut file, compiled) = ConfigFile::open(config.clone()).unwrap();
        assert_eq!(users_taken(&compiled), 1);
        scratch.write("admins.htpasswd", &format!("ann:{hash}\nbob:{hash}\n"));
        let compiled = file.changed().expect("a change").unwrap();
        assert_eq!(users_taken(&compiled), 2);
        assert_eq!(users_taken(offline(&config).unwrap().compiled()), 2);
        scratch.write("admins.htpasswd", "ann:$apr1$x$y\n");
        let rejected = ConfigFile::open(config).unwrap_err();
        assert_eq!(
            rejected.to_string(),
            "users `admins`: line 1: the user `ann`: its hash is not SHA-crypt, `$5$` or `$6$`: no other format is taken"
        );
    }

    /// A set's file that cannot be read refuses the config, told by its path; one that is
    /// no set is the compiler's to refuse, told by the set.
    #[test]
    fn a_set_of_api_keys_that_cannot_be_read_or_is_none_is_refused() {
        let scratch = ScratchDir::new("api-keys-unread");
        let config = scratch.write("config.yaml", &keyed("shop.keys"));
        let rejected = ConfigFile::open(config.clone()).unwrap_err();
        assert!(matches!(rejected, Rejected::ApiKeys(_)), "{rejected}");
        let path = scratch.0.join("shop.keys");
        let told = rejected.to_string();
        assert!(
            told.starts_with(&format!(
                "API keys `shop`: {} cannot be read: ",
                path.display()
            )),
            "{told}"
        );
        assert!(matches!(offline(&config), Err(Rejected::ApiKeys(_))));
        scratch.write("shop.keys", "acme\n");
        let rejected = ConfigFile::open(config).unwrap_err();
        assert!(matches!(rejected, Rejected::Invalid(_)), "{rejected}");
        assert_eq!(
            rejected.to_string(),
            "API keys `shop`: line 1 is not `name:digest`, the digest a key's SHA-256 in hex"
        );
    }

    #[test]
    fn every_problem_of_a_config_is_told() {
        let yaml = r#"
listeners:
  web: { address: "127.0.0.1:8080", protocol: http, proxy_protocol: off, forwarding: { trusted_proxies: [], trusted_only_headers: [] }, request_id: generate }
routes:
  - name: shop
    listeners: [web, nowhere]
    hostnames:
      - { name: "*", falls_through: true }
    rules:
      - matches:
          - path: { prefix: / }
        forward: { backends: [{ upstream: gone, weight: 1 }] }
upstreams: {}
"#;
        let rejected = Scratch::new("problems", yaml).open().unwrap_err();
        assert!(matches!(rejected, Rejected::Invalid(_)), "{rejected}");
        let told = rejected.to_string();
        assert_eq!(told.lines().count(), 2, "{told}");
        assert!(told.contains("nowhere") && told.contains("gone"), "{told}");
    }

    #[test]
    fn a_file_that_stays_as_it_is_has_not_changed() {
        let scratch = Scratch::new("unchanged", NOTHING);
        let (mut file, _) = scratch.open().unwrap();
        assert!(file.changed().is_none());
        // Written again with the same bytes: a new time stamp is not a change.
        scratch.write(NOTHING);
        assert!(file.changed().is_none());
    }

    #[test]
    fn other_bytes_are_a_change_and_are_told_once() {
        let scratch = Scratch::new("changed", NOTHING);
        let (mut file, _) = scratch.open().unwrap();
        scratch.write(ONE_UPSTREAM);
        let compiled = file.changed().unwrap().unwrap();
        assert_eq!(compiled.upstreams().len(), 1);
        assert!(file.changed().is_none());
    }

    #[test]
    fn a_change_for_the_worse_is_rejected_once_and_a_repair_is_a_change_again() {
        let scratch = Scratch::new("broken", NOTHING);
        let (mut file, _) = scratch.open().unwrap();
        scratch.write("routes: [");
        assert!(matches!(file.changed(), Some(Err(Rejected::Parse(_)))));
        assert!(file.changed().is_none());

        // Back to the very bytes that are running: compiled again all the same, as what
        // was seen last is the broken file.
        scratch.write(NOTHING);
        assert!(matches!(file.changed(), Some(Ok(_))));
        assert!(file.changed().is_none());
    }

    #[test]
    fn a_file_that_goes_away_is_rejected_once_and_is_a_change_when_it_is_back() {
        let scratch = Scratch::new("removed", NOTHING);
        let (mut file, _) = scratch.open().unwrap();
        fs::remove_file(&scratch.0).unwrap();
        assert!(matches!(file.changed(), Some(Err(Rejected::Read(_)))));
        assert!(file.changed().is_none());
        scratch.write(NOTHING);
        assert!(matches!(file.changed(), Some(Ok(_))));
    }
}
